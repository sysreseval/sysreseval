"""Anycast lab: one DNS service address announced from several sites, by OSPF and by BGP.

IPv4 only.  Nine independent sites, one per part (completing a part gives all its points whatever
the others), each one with its own copy of the service.  The instances are ``netdev13``
containers ``*_dnsN`` running FRR and unbound; unbound answers ``id.server`` (class CH, type TXT)
with the name of the machine, so ``dig @<service> id.server CH TXT`` tells which instance
answered.

- ``near`` (OSPF): a line of three routers, an instance behind each end; the students announce the
  service address from both servers (address on ``lo``, ospfd, router-id) and observe the nearest
  instance and the ECMP route of the router in the middle;
- ``prim`` (OSPF): two routers, an instance behind each; the students announce the address as an
  external route, type 2, with a larger metric on the backup instance;
- ``hc`` (OSPF): the address is announced; the students write the health check that withdraws it
  when unbound stops answering.  Each evaluation freezes unbound on ``hc_dns1``, then stops it on
  ``hc_dns2``, and follows the routes;
- ``ofix`` (OSPF troubleshooting): the ``near`` design shipped with four faults (duplicate
  router-id = the service address, replies sent from the unicast address, a stale copy of the
  address on a router, a typo in an instance's address);
- ``bgp``: two providers, an instance at each; the students announce the anycast /24 from both;
- ``te`` (BGP): three providers and three instances; the students make one instance a backup
  (AS-path prepending) and another one a local node (``no-export``);
- ``bfix`` (BGP troubleshooting): the ``bgp`` design shipped with four faults;
- ``bfd`` (bonus): BFD between a router and an instance; each evaluation silently cuts the
  instance 4 s and counts the lost pings;
- ``ecmp`` (bonus): per-flow hashing on the ports, so that one client reaches both instances.

Grading reads ospfd / bgpd / bfdd (lib/frr.py), the kernel routes, the identity of the instance
answering real queries (lib/dns.py), ping series (lib/ping.py).  The states ``solve_<part>`` apply
the reference solution of one part, ``final`` all of them.  ``save`` / ``restore`` carry the work
across ``sre save`` / ``sre restore``: the running configuration of FRR written to frr.conf, the
addresses of ``lo`` (state_helpers, ``addresses=('lo',)``), the hash policy of ``ecmp_r1``, the
health checks that ran; unbound and FRR are started again from the saved files.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Callable, Dict, List, Optional, Union

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import set_net_config_entry, set_ip_forward
from state_helpers import restore_network_state, save_network_state
from dns import get_dns_identities, get_dns_identity
from ping import get_ping_series
from frr import (
    bfd_detection_time, bgp_best_path, bgp_paths, get_bfd_peers, get_bgp_advertised_routes, get_bgp_prefix,
    get_bgp_routes, get_bgp_summary, get_kernel_routes, get_ospf_external_lsas, get_ospf_info, get_ospf_neighbors,
    get_ospf_routes, kernel_route_gateways, neighbor_is_full,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("Anycast : un service annoncé depuis plusieurs sites (OSPF et BGP)",
           en="Anycast: one service announced from several sites (OSPF and BGP)",
           de="Anycast: ein Dienst, der von mehreren Standorten aus angekündigt wird (OSPF und BGP)")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False
# no save_key: the Data holds addresses and AS numbers that the session sheet gives anyway
allow_save_restore = True

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------

# FRR machines (routers, operators' routers, instances) in ethN order: the network of each interface
ROUTER_IFACES = {
    'near_r1': ['near_lan1', 'near_l12'],
    'near_r2': ['near_l12', 'near_l23'],
    'near_r3': ['near_lan3', 'near_l23'],
    'near_dns1': ['near_lan1'],
    'near_dns2': ['near_lan3'],
    'prim_r1': ['prim_lan1', 'prim_l12'],
    'prim_r2': ['prim_lan2', 'prim_l12'],
    'prim_dns1': ['prim_lan1'],
    'prim_dns2': ['prim_lan2'],
    'hc_r1': ['hc_lan1', 'hc_l12'],
    'hc_r2': ['hc_lan2', 'hc_l12'],
    'hc_dns1': ['hc_lan1'],
    'hc_dns2': ['hc_lan2'],
    'ofix_r1': ['ofix_lan1', 'ofix_l12'],
    'ofix_r2': ['ofix_l12', 'ofix_l23'],
    'ofix_r3': ['ofix_lan3', 'ofix_l23'],
    'ofix_dns1': ['ofix_lan1'],
    'ofix_dns2': ['ofix_lan3'],
    'bgp_ispa': ['bgp_lana', 'bgp_lab', 'bgp_ld1'],
    'bgp_ispb': ['bgp_lanb', 'bgp_lab', 'bgp_ld2'],
    'bgp_dns1': ['bgp_ld1'],
    'bgp_dns2': ['bgp_ld2'],
    'te_ispa': ['te_lab', 'te_lac', 'te_ld1'],
    'te_ispb': ['te_lanb', 'te_lab', 'te_lbc', 'te_ld2'],
    'te_ispc': ['te_lanc', 'te_lac', 'te_lbc', 'te_ld3'],
    'te_dns1': ['te_ld1'],
    'te_dns2': ['te_ld2'],
    'te_dns3': ['te_ld3'],
    'bfix_ispa': ['bfix_lana', 'bfix_lab', 'bfix_ld1'],
    'bfix_ispb': ['bfix_lanb', 'bfix_lab', 'bfix_ld2'],
    'bfix_dns1': ['bfix_ld1'],
    'bfix_dns2': ['bfix_ld2'],
    'bfd_r1': ['bfd_lan1', 'bfd_lan2'],
    'bfd_dns1': ['bfd_lan1'],
    'bfd_dns2': ['bfd_lan2'],
    'ecmp_r1': ['ecmp_lanc', 'ecmp_lan1', 'ecmp_lan2'],
    'ecmp_dns1': ['ecmp_lan1'],
    'ecmp_dns2': ['ecmp_lan2'],
}
# client hosts (one interface, eth0): their network and the router of their default route
HOSTS = {
    'bgp_ca': ('bgp_lana', 'bgp_ispa'),
    'bgp_cb': ('bgp_lanb', 'bgp_ispb'),
    'te_cb': ('te_lanb', 'te_ispb'),
    'te_cc': ('te_lanc', 'te_ispc'),
    'bfix_ca': ('bfix_lana', 'bfix_ispa'),
    'bfix_cb': ('bfix_lanb', 'bfix_ispb'),
    'ecmp_c1': ('ecmp_lanc', 'ecmp_r1'),
}
# point-to-point links (/30): the first machine gets .1, the second .2
LINKS = {
    'near_l12': ('near_r1', 'near_r2'), 'near_l23': ('near_r2', 'near_r3'),
    'prim_l12': ('prim_r1', 'prim_r2'),
    'hc_l12': ('hc_r1', 'hc_r2'),
    'ofix_l12': ('ofix_r1', 'ofix_r2'), 'ofix_l23': ('ofix_r2', 'ofix_r3'),
    'bgp_lab': ('bgp_ispa', 'bgp_ispb'), 'bgp_ld1': ('bgp_ispa', 'bgp_dns1'), 'bgp_ld2': ('bgp_ispb', 'bgp_dns2'),
    'te_lab': ('te_ispa', 'te_ispb'), 'te_lac': ('te_ispa', 'te_ispc'), 'te_lbc': ('te_ispb', 'te_ispc'),
    'te_ld1': ('te_ispa', 'te_dns1'), 'te_ld2': ('te_ispb', 'te_dns2'), 'te_ld3': ('te_ispc', 'te_dns3'),
    'bfix_lab': ('bfix_ispa', 'bfix_ispb'), 'bfix_ld1': ('bfix_ispa', 'bfix_dns1'),
    'bfix_ld2': ('bfix_ispb', 'bfix_dns2'),
}
# broadcast networks (/24): FRR machines get .1, .2... in the order of ROUTER_IFACES, hosts a random address
LANS = [n for n in dict.fromkeys(n for nets in ROUTER_IFACES.values() for n in nets) if n not in LINKS]

SERVERS = [m for m in ROUTER_IFACES if '_dns' in m]
ROUTERS = [m for m in ROUTER_IFACES if m not in SERVERS]        # OSPF routers and operators' routers
ISPS = [m for m in ROUTERS if '_isp' in m]
OSPF_SITES = ('near', 'prim', 'hc', 'ofix', 'bfd', 'ecmp')
BGP_SITES = ('bgp', 'te', 'bfix')
ISP_AS = {'ispa': 65010, 'ispb': 65020, 'ispc': 65030}

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_m] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
MACHINES = list(ROUTER_IFACES) + list(HOSTS)

SITE_NUMBER = {'near': 1, 'prim': 2, 'hc': 3, 'ofix': 4, 'bgp': 5, 'te': 6, 'bfix': 7, 'bfd': 8, 'ecmp': 9}
SITE_COLORS = {'near': 'lightblue', 'prim': 'palegreen', 'hc': 'khaki', 'ofix': 'lightsalmon', 'bgp': 'plum',
               'te': 'lightcyan', 'bfix': 'mistyrose', 'bfd': 'lightgrey', 'ecmp': 'wheat'}
LOOPBACK_OCTET = 15

OSPF_SERVICE_POOL = IPv4Network("172.16.0.0/12")     # the service address of the OSPF sites: x.y.z.53
BGP_SERVICE_POOL = IPv4Network("198.18.0.0/15")      # the anycast /24 of the BGP sites, service at .53
SERVICE_HOST = 53
ISP_FILTER = f"ip prefix-list FROM-ANYCAST seq 10 permit {BGP_SERVICE_POOL} le 24"

# waits of the reference states: on a fresh project the broadcast interfaces of OSPF stay in the
# Waiting state for a dead interval (40 s) before the DR election, so the states wait until every
# router of the site has all its neighbours Full (at most OSPF_CONVERGE_MAX s), then OSPF_SETTLE s
# (SPF, routes); BGP: sessions, then the route-map delay timer (5 s)
OSPF_CONVERGE_MAX = 90
OSPF_SETTLE = 5
BGP_WAIT = 20
# the health check part: wait after freezing / stopping unbound, after thawing / starting it
HC_DOWN_WAIT = 7
HC_UP_WAIT = 8
# the BFD bonus: pings every 50 ms during 6 s from bfd_r1, the instance cut 4 s after 1 s
BFD_PINGS = 120
BFD_INTERVAL = 0.05
BFD_CUT = 4
BFD_MAX_LOST = 30
BFD_MAX_DETECTION = 300
BFD_HELLO, BFD_DEAD = 2, 8
BFD_BACKUP_COST = 100
# the ECMP bonus: queries of ecmp_c1, each from a new source port
ECMP_QUERIES = 16
# OSPF: a loopback address is a host route of cost 0 in the router LSA (checked live)
LOOPBACK_STUB_COST = 0
DEFAULT_COST = 10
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
UNBOUND_DEFAULTS = "ROOT_TRUST_ANCHOR_UPDATE=false\n"
HEALTH_SCRIPT = "/usr/local/sbin/anycast-health"
HEALTH_UNIT = "/etc/systemd/system/anycast-health.service"
# step 1 of each evaluation: an interrupted evaluation may have left unbound frozen or stopped
UNBOUND_RESTORE = "pkill -CONT -x unbound; pgrep -x unbound >/dev/null || systemctl start unbound; true"
# save / restore: a save keeps files only; save() records whether a health check runs on an instance
# (the process of the script is named after it), restore() starts it again, through systemctl when the
# unit of part 3 exists, else as the script alone
HEALTH_MARK = "/var/lib/sre_anycast_health"
HEALTH_RECORD = f"if pgrep -x anycast-health >/dev/null; then touch {HEALTH_MARK}; else rm -f {HEALTH_MARK}; fi"
HEALTH_RESTART = (f"[ ! -f {HEALTH_MARK} ] || {{ if [ -f {HEALTH_UNIT} ]; then systemctl start anycast-health; "
                  f"else setsid -f {HEALTH_SCRIPT}; fi; }}; rm -f {HEALTH_MARK}")
ECMP_SYSCTL = 'net.ipv4.fib_multipath_hash_policy'


def site_of(machine: str) -> str:
    return machine.split('_', 1)[0]


def role_of(machine: str) -> str:
    return machine.split('_', 1)[1]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{ROUTER_IFACES[machine].index(net)}"


def machine_number(machine: str) -> int:
    """1 for ``*_r1`` / ``*_ispa`` / ``*_dns1``, 2 for ``*_r2`` / ``*_ispb``..."""
    role = role_of(machine)
    if role.startswith('isp'):
        return ord(role[3]) - ord('a') + 1
    return int(''.join(c for c in role if c.isdigit()) or 0)


def server_net(server: str) -> str:
    return ROUTER_IFACES[server][0]


def server_gateway(server: str) -> str:
    """The router (or operator's router) on the network of *server*."""
    net = server_net(server)
    return next(m for m in ROUTERS if net in ROUTER_IFACES[m])


def isp_of(server: str) -> str:
    return server_gateway(server)


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


def _frr_daemons(enabled: tuple) -> str:
    lines = ["# /etc/frr/daemons -- généré par le TP",
             "# (zebra, mgmtd, staticd et watchfrr démarrent toujours)"]
    lines += [f"{name}={'yes' if name in enabled else 'no'}" for name in _FRR_DAEMON_NAMES]
    return "\n".join(lines) + "\n" + _FRR_DAEMON_OPTIONS


def unbound_conf(server: str, automatic: bool = True) -> str:
    """/etc/unbound/unbound.conf of an instance: every address, every client, its name as identity."""
    lines = ["# /etc/unbound/unbound.conf -- instance du service anycast (généré par le TP)",
             "server:",
             "    interface: 0.0.0.0"]
    if automatic:
        lines.append("    interface-automatic: yes")
    lines += ["    access-control: 0.0.0.0/0 allow",
              "    do-ip6: no",
              "    hide-identity: no",
              f'    identity: "{server}"',
              f'    nsid: "ascii_{server}"',
              "    verbosity: 1"]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    asn: int = 0               # AS of the anycast operator (BGP sites)
    prim_metric1: int = 0      # part 2: external metric of the primary instance
    prim_metric2: int = 0      # part 2: external metric of the backup instance

    @classmethod
    def generate(cls):
        data = cls()
        data.asn = random.randint(64512, 64999)
        data.prim_metric1 = 10 * random.randint(2, 9)
        data.prim_metric2 = 10 * random.randint(15, 50)

        # the service address of the OSPF sites, and its typo (the next /24) for the ofix site
        ospf_block = random_ipv4networks(24, from_network=OSPF_SERVICE_POOL,
                                         exclude=[IPv4Network("172.31.255.0/24")])[0]
        data.ips.service_ospf = IPv4Interface((int(ospf_block.network_address) + SERVICE_HOST, 32))
        data.ips.service_typo = IPv4Interface((int(ospf_block.network_address) + 256 + SERVICE_HOST, 32))
        data.nets.anycast = random_ipv4networks(24, from_network=BGP_SERVICE_POOL)[0]
        data.ips.service_bgp = IPv4Interface((int(data.nets.anycast.network_address) + SERVICE_HOST, 32))

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            links = [n for n in LINKS if site_of(n) == site]
            for k, net in enumerate(links):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            lans = [n for n in LANS if site_of(n) == site]
            for j, net in enumerate(lans):
                setattr(data.nets, net, _subnet(data.nets.instance, base + 1 + j))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET))
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for net in LANS:
            network = getattr(data.nets, net)
            members = [m for m, nets in ROUTER_IFACES.items() if net in nets]
            for k, m in enumerate(members):
                setattr(data.ips, f"{m}_{net}", IPv4Interface((int(network.network_address) + 1 + k, 24)))
        for host, (net, _gw) in HOSTS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, host, IPv4Interface((int(network.network_address) + random.randint(10, 250), 24)))
        for router in ROUTERS:
            block = getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + machine_number(router), 32)))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in ROUTER_IFACES:
        spec['image'] = sre_docker_image("netdev13")
    if machine in ROUTERS:
        spec['shape'] = 'box'
    if machine in ISPS:
        spec['allow_connection'] = False
    return spec


def _block_lines(lines: List[str], indent_unit: str = " ") -> List[str]:
    """Indent vtysh lines by block (``router``, ``interface``, ``route-map``, ``bfd``, ``profile``,
    ``address-family``): what both frr.conf and the solution texts show."""
    out, depth = [], 0
    for line in lines:
        if line in ("exit", "exit-address-family"):
            depth = max(0, depth - 1)
            out.append(indent_unit * depth + line)
            continue
        out.append(indent_unit * depth + line)
        if line.startswith(("router ", "interface ", "route-map ", "address-family ", "profile ")) or line == "bfd":
            depth += 1
    return out


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # every network joins two machines: a cable, each end sees the other one go down
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        self.net_config = {}
        for m, nets in ROUTER_IFACES.items():
            routes = [(default, self.addr(server_gateway(m), server_net(m)))] if m in SERVERS else []
            self.net_config[m] = [([getattr(d.ips, f"{m}_{net}")], routes if i == 0 else [])
                                  for i, net in enumerate(nets)]
        for h, (net, gw) in HOSTS.items():
            self.net_config[h] = [([getattr(d.ips, h)], [(default, self.addr(gw, net))])]

        # /etc/hosts, one per site: every interface gets m-ethN (the first one also m), loopbacks m-lo
        self.hosts_by_site: Dict[str, str] = {}
        for site in SITE_NUMBER:
            lines = []
            for m, nets in ROUTER_IFACES.items():
                if site_of(m) != site:
                    continue
                for i, net in enumerate(nets):
                    names = f"{m}-eth{i}" if i else f"{m}\t{m}-eth{i}"
                    lines.append(f"{self.addr(m, net)}\t{names}")
                if m in ROUTERS:
                    lines.append(f"{self.lo(m)}\t{m}-lo")
            for h in HOSTS:
                if site_of(h) == site:
                    lines.append(f"{getattr(d.ips, h).ip}\t{h}")
            lines.append(f"{self.service(site)}\tanycast")
            self.hosts_by_site[site] = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses -------------------------------------------------------------------

    def addr(self, machine: str, net: str) -> IPv4Address:
        """Address (without prefix) of *machine* on *net*."""
        return getattr(self.data.ips, f"{machine}_{net}").ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def unicast(self, server: str) -> IPv4Address:
        """The unicast address of an instance (its only interface): its router-id too."""
        return self.addr(server, server_net(server))

    def service(self, site: str) -> IPv4Address:
        """The service address of *site*."""
        return (self.data.ips.service_bgp if site in BGP_SITES else self.data.ips.service_ospf).ip

    @property
    def s_ospf(self) -> IPv4Address:
        return self.data.ips.service_ospf.ip

    @property
    def s_bgp(self) -> IPv4Address:
        return self.data.ips.service_bgp.ip

    @property
    def prefix(self) -> IPv4Network:
        return self.data.nets.anycast

    @property
    def typo(self) -> IPv4Address:
        return self.data.ips.service_typo.ip

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("L'anycast"), tag="principle")
            + tr("""
Une adresse IP désigne d'ordinaire **une** interface : c'est l'**unicast**. Le **broadcast**
désigne toutes les machines d'un réseau, le **multicast** tous les membres d'un groupe. L'**anycast**
désigne **n'importe laquelle** d'un ensemble de machines : la même adresse est configurée sur
plusieurs serveurs, à des endroits différents du réseau, et chaque paquet est livré à **un seul**
d'entre eux, celui que le **routage** juge le plus proche.

| mode | destinataires d'un paquet |
|------|---------------------------|
| unicast | une interface |
| broadcast | toutes les machines du réseau local |
| multicast | les membres d'un groupe |
| anycast | **une** des machines qui portent l'adresse, la plus proche |

En IPv4, rien ne distingue une adresse anycast d'une adresse unicast : c'est une adresse unicast
ordinaire, simplement **annoncée depuis plusieurs endroits** par un protocole de routage (OSPF
dans un domaine, BGP sur Internet). Aucun protocole nouveau, aucune modification des clients : le
client envoie ses paquets à une adresse, et les routeurs, qui connaissent plusieurs chemins vers
elle, choisissent comme d'habitude le meilleur. Chaque copie du serveur est une **instance**.
L'architecture est décrite par la RFC 4786 (*Operation of Anycast Services*) et la RFC 7094. IPv6
définit en plus des adresses anycast propres (RFC 4291, par exemple l'adresse *subnet-router*
d'un préfixe), mais en pratique on y fait de l'anycast comme en IPv4.

« Le plus proche » s'entend **au sens du routage** : le plus petit coût OSPF dans un domaine, la
meilleure route BGP (souvent le chemin d'AS le plus court) sur Internet. Ce n'est pas forcément
l'instance la plus proche en kilomètres ni la moins chargée.
""")
            + info_subtitle(tr("Usages (pour aller plus loin)"), tag="uses")
            + tr("""
- **DNS** : les 13 noms des serveurs racine (`a` à `m.root-servers.net`) sont servis par plus de
  1900 instances dans le monde ; les résolveurs publics `1.1.1.1`, `8.8.8.8` ou `9.9.9.9` sont des
  adresses anycast ; de nombreux serveurs faisant autorité aussi. Le DNS s'y prête bien : un échange
  est une question et une réponse en UDP.
- **CDN** et grands services web : l'utilisateur est servi par le centre le plus proche.
- **Résistance aux attaques par déni de service** : le trafic d'une attaque se répartit entre les
  instances au lieu de converger sur une seule ; une instance saturée n'affecte que sa région.
- **AS112** (RFC 7534) : des serveurs anycast répondent aux requêtes inverses des adresses privées
  (`10.in-addr.arpa`…) qui fuient sur Internet.
- **Autres** : serveurs NTP, relais 6to4 `192.88.99.1` (abandonné, RFC 7526), point de rendez-vous
  multicast (*anycast RP*, RFC 4610), puits (*sinkhole*) qui attirent un trafic indésirable.

La **passerelle anycast** (*anycast gateway*) d'un réseau EVPN est autre chose : la même adresse
de passerelle (et la même adresse MAC) sur tous les commutateurs d'accès d'un même réseau local,
pour que chaque hôte trouve sa passerelle sur le commutateur où il est branché.
""")
            + info_subtitle(tr("Le service et ses instances"), tag="service")
            + tr("""
Comme deux paquets successifs d'un même client peuvent atteindre deux instances différentes si le
routage change entre-temps, l'anycast convient aux services :

- **sans état** ou à échanges courts : une requête DNS (UDP), une requête NTP ; TCP fonctionne tant
  que les routes sont stables (une connexion qui change d'instance reçoit un `RST`) ;
- dont **toutes les instances donnent la même réponse** : mêmes zones, même contenu.

Chaque instance a donc deux adresses : l'**adresse du service** (anycast), la même partout, et une
**adresse unicast** propre, pour l'administrer, la superviser et lui servir d'identifiant
(router-id). L'adresse du service est posée sur une interface qui ne tombe jamais : `lo` ou une
interface `dummy`, en /32.

Une instance doit **répondre depuis l'adresse que le client a interrogée**. Un serveur UDP qui
écoute sur toutes les adresses (`0.0.0.0`) et laisse le noyau choisir l'adresse source répond
depuis son adresse unicast : le client, qui attend une réponse de l'adresse du service, l'ignore.
`dig` finit par afficher `timed out`, alors que `tcpdump` montre bien la réponse, partie de
l'adresse unicast de l'instance. Les serveurs DNS savent l'éviter : unbound avec
`interface-automatic: yes` (option `IP_PKTINFO` du socket), BIND en ouvrant un socket par adresse.

Pour savoir **quelle instance a répondu**, les serveurs DNS donnent leur nom dans la classe
`CHAOS` (`id.server` ou `hostname.bind`, type TXT, RFC 4892) ou dans l'option EDNS **NSID**
(RFC 5001) :

```
dig @192.0.2.53 id.server CH TXT +short
dig @192.0.2.53 example.org +nsid
```

Dans ce TP, unbound tourne sur chaque instance (`/etc/unbound/unbound.conf`) et donne comme
identité le nom de la machine.
""")
            + info_subtitle(tr("Anycast dans OSPF"), tag="ospf")
            + tr("""
Dans un domaine OSPF, chaque instance annonce l'adresse du service, en /32 :

- le plus simple : l'instance fait elle-même tourner OSPF (FRR, BIRD…) avec son routeur, et
  annonce l'adresse posée sur `lo` comme un réseau OSPF ordinaire (`network <préfixe> area <aire>`, par exemple `network 192.0.2.53/32 area 0`).
  Elle apparaît dans la LSA de routeur de l'instance (`show ip ospf database router`), comme un
  lien *stub* ; une adresse de `lo` est annoncée avec le coût **0** ;
- ou bien comme une **route externe** (LSA de type 5), par `redistribute connected` filtré par une
  route-map (section @@ref:external@@) ;
- ou encore par le routeur, avec une route statique vers l'adresse unicast de l'instance,
  redistribuée : simple, mais le routeur n'apprend rien si le serveur tombe.

Chaque routeur calcule ses plus courts chemins comme d'habitude et trouve l'adresse du service
derrière **plusieurs** routeurs : il garde le moins coûteux. Le domaine se partage ainsi en zones
d'attraction, une par instance. Un routeur à **égale distance** de deux instances installe une
route **ECMP** à deux prochains sauts (section @@ref:ecmp@@).

### @@sec:router-id@@ Le piège du router-id

Le router-id identifie un routeur OSPF : il doit être **unique** dans le domaine. Sans
`ospf router-id`, FRR choisit la plus grande adresse des interfaces de bouclage, sinon la plus
grande adresse des autres interfaces. Sur une instance anycast, c'est souvent… l'adresse du
service, **la même sur toutes les instances**. Deux routeurs de même router-id ne forment pas
forcément d'adjacence entre eux, mais leurs LSA portent le même identifiant : chacun reçoit la
LSA de l'autre, la prend pour une version de la sienne, et la réémet avec un numéro de séquence
plus grand ; les deux s'écrasent sans fin, et les routes vers l'une puis l'autre instance
apparaissent et disparaissent. FRR ne le signale pas dans son journal : c'est `show ip ospf database
router ID` qui le montre, avec une LSA dont l'âge repart sans cesse à zéro et dont le contenu change
d'une lecture à l'autre. **Fixez toujours le router-id** d'une instance
à son adresse unicast (`ospf router-id <adresse>` sous `router ospf`). Un changement de router-id ne prend effet qu'après
`clear ip ospf process` (FRR le rappelle).
""")
            + info_subtitle(tr("Instance principale et secours : routes externes"), tag="external")
            + tr("""
Annoncer l'adresse comme un lien de l'instance envoie chaque client vers l'instance **la plus
proche**. On peut au contraire vouloir une instance **principale** qui reçoit tout le trafic, et
une instance de **secours** qui ne sert que si la principale disparaît. Les routes externes d'OSPF
le permettent. Une route externe (LSA de type 5, émise par un **ASBR**) porte une métrique et un
type :

| type | coût comparé entre deux ASBR | effet en anycast |
|------|------------------------------|------------------|
| **E2** (`metric-type 2`, défaut de FRR) | la métrique externe **seule** ; à égalité, le coût jusqu'à l'ASBR départage | la plus petite métrique gagne partout : principale / secours |
| **E1** (`metric-type 1`) | métrique externe **+** coût interne jusqu'à l'ASBR | l'instance la plus proche, corrigée par la métrique |

La forme générale (dans `vtysh`, après `configure terminal`) :

```
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit <n>
 match ip address prefix-list <nom>
 set metric <métrique>
 set metric-type type-1|type-2
 exit
router ospf
 redistribute connected route-map <nom>
 exit
```

Par exemple, sur une instance :

```
ip prefix-list ANYCAST seq 10 permit 192.0.2.53/32
route-map ANYCAST permit 10
 match ip address prefix-list ANYCAST
 set metric 20
 set metric-type type-2
 exit
router ospf
 redistribute connected route-map ANYCAST
 exit
```

La route-map est indispensable : elle fixe la métrique et le type, et sans elle `redistribute
connected` annoncerait **tous** les réseaux connectés de l'instance qu'OSPF ne couvre pas déjà, pas
seulement l'adresse du service. `show ip ospf database external` montre les LSA de type 5 (qui les
émet, avec quelle métrique et quel type), `show ip ospf route` les routes choisies : `N E2 …
[20/30]` se lit « coût jusqu'à l'ASBR 20, métrique externe 30 ».
""")
            + info_subtitle(tr("Suivre l'état du service"), tag="health")
            + tr("""
Le routage ne sait rien du service : si unbound s'arrête ou se bloque sur une instance, celle-ci
continue d'annoncer l'adresse et **tous les clients de sa zone d'attraction sont privés de
service** (un *trou noir*), alors que les autres instances fonctionnent. L'annonce doit donc
suivre l'état du service : un **health check** interroge le service régulièrement, **retire
l'adresse** (ou l'annonce) quand il ne répond plus et la remet quand il répond de nouveau.

```
#!/bin/sh
# /usr/local/sbin/anycast-health : n'annoncer le service que s'il répond
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        …   # le service répond : l'adresse doit être sur lo (ip addr add, si elle n'y est pas)
    else
        …   # il ne répond pas : retirer l'adresse (ip addr del)
    fi
    sleep 1
done
```

- **Interrogez le service comme un client** (une vraie requête, avec un délai) : un processus
  présent mais figé passe les tests `pidof` ou `systemctl is-active` et ne répond plus.
- **N'interrogez pas l'adresse du service** : une fois l'adresse retirée, la requête part vers une
  autre instance, qui répond ; le script remet l'adresse, la requête suivante échoue de nouveau…
  l'annonce oscille. Interrogez `127.0.0.1` ou l'adresse unicast.
- Le script ne doit pas « réparer » le service (le redémarrer) : c'est un autre rôle.
- Rendez-le exécutable (`chmod 755 /usr/local/sbin/anycast-health`) : un service dont le
  programme n'est pas exécutable ne démarre pas (dans les conteneurs du TP, `systemctl start`
  affiche `WARNING:systemctl:simple start not active` et `systemctl status` montre `failed`).
- Lancez-le pour qu'il tourne en permanence, par exemple comme service systemd :

```
# /etc/systemd/system/anycast-health.service
[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart=/usr/local/sbin/anycast-health
Restart=always

[Install]
WantedBy=multi-user.target
```

puis `systemctl daemon-reload` et `systemctl enable --now anycast-health` (dans les conteneurs du
TP, `systemctl` est un remplaçant qui lance le processus : `systemctl status anycast-health` le
montre ; `daemon-reload` n'y est pas nécessaire et affiche une longue liste de lignes
`ERROR:systemctl:` sur les autres services du conteneur, sans conséquence).

Retirer l'adresse de `lo` suffit : ospfd retire le lien de sa LSA de routeur, les autres routeurs
recalculent leurs routes et choisissent l'instance suivante. Le **délai de bascule** est la somme
de l'intervalle du test, de son délai d'attente, du délai avant la nouvelle LSA (OSPF ne réémet
pas la même LSA plus d'une fois toutes les **5 s**, *MinLSInterval*) et du calcul SPF. En
production, on ajoute de l'hystérésis (plusieurs échecs avant de retirer, plusieurs succès avant de
remettre) pour éviter les oscillations.
""")
            + info_subtitle(tr("Anycast entre domaines : BGP"), tag="bgp")
            + tr("""
Sur Internet, chaque site de l'opérateur du service annonce **le même préfixe** en BGP à ses
fournisseurs et à ses pairs. Les autres AS reçoivent plusieurs chemins vers ce préfixe et en
choisissent un avec le processus de décision de BGP (préférence locale, puis **chemin d'AS le plus
court**, origine, MED, eBGP plutôt qu'iBGP, coût IGP jusqu'au prochain saut…).

- **Un /24 au moins** : les opérateurs filtrent les préfixes IPv4 plus longs qu'un /24 (/48 en
  IPv6). On annonce donc un /24 dont l'adresse du service fait partie, et pas le /32 du service.
- **Une route pour `network`** : FRR n'annonce un préfixe déclaré par `network` que si une route
  identique existe dans sa table (`bgp network import-check`) ; sinon le préfixe apparaît sans `*`
  (non valide) dans `show bgp ipv4 unicast`. On crée une route sans issue :
  `ip route <préfixe> blackhole` (par exemple `ip route 198.51.100.0/24 blackhole`). L'adresse du service, posée sur `lo`, est plus précise et
  reste livrée localement ; les autres adresses du /24 partent à la poubelle.
- **Une politique explicite** : FRR applique la RFC 8212 (`bgp ebgp-requires-policy`) : sans
  route-map (ou prefix-list) en sortie vers un pair eBGP, il ne lui envoie rien ; sans politique
  en entrée, il n'accepte rien. `show bgp summary` affiche alors `(Policy)`. N'annoncez que le
  préfixe du service : une instance n'a pas à transporter le trafic des autres (elle n'est pas un
  AS de transit).
- **Le même AS d'origine** sur tous les sites (le cas le plus courant) : un site ne reçoit jamais
  la route d'un autre site, car tout routeur BGP rejette une route dont le chemin d'AS contient
  son propre AS (détection de boucle). Les sites ne peuvent donc pas se secourir par BGP ; ils
  utilisent leurs adresses unicast pour communiquer. Avec des AS d'origine différents, le préfixe
  a plusieurs origines (*MOAS*) : il faut alors une ROA RPKI pour chacune.
- Une instance qui n'a qu'un fournisseur n'a besoin d'aucune route : une route par défaut vers
  lui suffit ; elle refuse tout en entrée (`route-map DENY-ALL deny 10`).

« Le plus proche » devient « le chemin d'AS le plus court » : un client peut être servi par une
instance lointaine si elle est à moins d'AS que l'instance voisine.
""")
            + info_subtitle(tr("Ingénierie du trafic"), tag="te")
            + tr("""
L'opérateur influence le choix des autres AS par ce qu'il annonce, avec une route-map de sortie :

- **Allonger le chemin d'AS** (*AS-path prepending*) : `set as-path prepend <AS> [<AS>…]`
  (par exemple `set as-path prepend 64500 64500 64500`) répète son propre AS. Les AS qui ont un chemin plus court préfèrent l'autre site : on en fait
  un site de **secours**, qui ne reçoit le trafic que si les autres disparaissent. À longueur
  égale, d'autres critères départagent (origine, MED, router-id…) : un seul ajout ne suffit pas
  toujours. Un fournisseur qui donne une préférence locale plus forte aux routes de ses clients
  ignore le prepending ; beaucoup proposent des **communautés** pour la faire baisser.
- **Les communautés bien connues** (RFC 1997) : `no-export` (`65535:65281`) demande au voisin
  d'utiliser la route et de la diffuser dans son AS, mais de **ne l'annoncer à aucun pair eBGP** ;
  `no-advertise` interdit même de la diffuser. Les serveurs racine s'en servent pour leurs
  **nœuds locaux** : une instance installée chez un opérateur ou à un point d'échange, annoncée
  avec `no-export`, ne sert que cet opérateur et ses utilisateurs, tandis que les **nœuds
  globaux** sont annoncés à tout Internet. Forme générale : `set community <communauté>` dans
  la route-map de sortie (`no-export`, `no-advertise` ou `AS:n`), par exemple :

```
route-map TO-ISP permit 10
 match ip address prefix-list ANYCAST
 set community no-export
 exit
```

FRR envoie les communautés à ses voisins sans réglage particulier. Une modification de route-map
est appliquée aux annonces au bout de quelques secondes (`bgp route-map delay-timer`, 5 s) ;
`clear bgp * soft out` force une nouvelle annonce. `show bgp ipv4 unicast PRÉFIXE` détaille chaque
chemin, avec ses communautés.

Un routeur met **toujours son propre AS en tête** du chemin quand il annonce une route à un
voisin eBGP : annoncée avec `set as-path prepend 64500 64500 64500`, une route d'origine locale
arrive chez le voisin avec le chemin `64500 64500 64500 64500`.
`show bgp ipv4 unicast neighbors X advertised-routes` montre ce qui est annoncé à X après la
route-map de sortie, mais sans cet AS ajouté à l'envoi ; et son tableau n'affiche pas le chemin
allongé d'une route d'origine locale :
`show bgp ipv4 unicast neighbors X advertised-routes detail` (ou `json`) l'affiche.
""")
            + info_subtitle(tr("Panne d'un serveur : BFD"), tag="bfd")
            + tr("""
Le health check (section @@ref:health@@) couvre la panne du **service**. Si l'instance entière disparaît sans prévenir
(panne, câble, carte réseau figée), son routeur ne s'en aperçoit qu'à l'expiration du *dead
interval* OSPF (40 s par défaut) : pendant ce temps, il continue de lui envoyer le trafic.
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) détecte la perte d'un voisin en
quelques centaines de millisecondes : les deux extrémités s'échangent de petits paquets UDP (port
3784) à un rythme rapide, et déclarent la session morte après `detect-multiplier` paquets
manqués. Le temps de détection vaut l'intervalle de réception négocié multiplié par le
multiplicateur du voisin : 100 ms × 3 = 300 ms. OSPF s'abonne à BFD et abandonne aussitôt
l'adjacence.

Avec FRR (démon `bfdd`), sur **les deux** extrémités, la forme générale :

```
bfd
 profile <nom>
  receive-interval <ms>
  transmit-interval <ms>
  detect-multiplier <n>
  exit
 exit
interface <interface>
 ip ospf bfd
 ip ospf bfd profile <nom>
 exit
```

puis, par exemple, 100 ms × 3 sur `eth0` :

```
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
  exit
 exit
interface eth0
 ip ospf bfd
 ip ospf bfd profile fast
 exit
```

`show bfd peers` liste les sessions, leur état et les intervalles négociés.
""")
            + info_subtitle(tr("ECMP et flux"), tag="ecmp")
            + tr("""
Un routeur qui a deux routes de même coût vers l'adresse du service (**ECMP**) répartit le trafic
**par flux** et non par paquet : il calcule une empreinte (*hash*) des en-têtes et l'associe à un
prochain saut. Tous les paquets d'un même flux suivent ainsi le même chemin, ce qui est
indispensable en anycast (une connexion TCP coupée en deux instances ne fonctionne pas). Sous
Linux, `net.ipv4.fib_multipath_hash_policy` choisit les champs du calcul :

| valeur | champs | effet pour un client |
|--------|--------|----------------------|
| `0` (défaut) | adresses source et destination (L3) | toutes ses requêtes vont à la **même** instance |
| `1` | adresses **et ports**, protocole (L4) | chaque flux (port source différent) peut aller à une instance différente |

`sysctl -w net.ipv4.fib_multipath_hash_policy=<valeur>` (ici `1`) s'applique aussitôt (dans un fichier de
`/etc/sysctl.d/` pour le garder au redémarrage). `ip route get <adresse> ipproto udp sport N dport
53` montre le prochain saut choisi pour un flux donné. Quand une instance disparaît ou revient, les
flux sont redistribués : des connexions TCP en cours peuvent changer d'instance et être coupées.
""")
            + info_subtitle(tr("FRR : rappels"), tag="frr")
            + tr("""
Les routeurs et les instances font tourner **FRRouting** ; on le configure avec `vtysh`
(`configure terminal`, les commandes, `end`, puis `write` pour enregistrer dans
`/etc/frr/frr.conf`). Une commande se supprime en la préfixant par `no`, et peut être passée depuis
le shell : `vtysh -c "show ip route"`. Les démons actifs sont dans `/etc/frr/daemons`.

OSPF, la forme générale (dans `vtysh`, après `configure terminal`) :

```
router ospf
 ospf router-id <adresse>
 network <préfixe> area <aire>
 exit
```

Par exemple, sur une instance (l'adresse du service sur `lo`, l'adresse unicast `203.0.113.2`
sur `eth0`) :

```
ip addr add 192.0.2.53/32 dev lo                 # shell
vtysh
configure terminal
 router ospf
  ospf router-id 203.0.113.2
  network 203.0.113.0/24 area 0
  network 192.0.2.53/32 area 0
  exit
 end
write
```

FRR refuse de mélanger les instructions `network` et `ip ospf area` (mode interface) dans un même
processus : choisissez l'une des deux formes.

BGP, la forme générale :

```
ip route <préfixe> blackhole
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit|deny <n>
 match ip address prefix-list <nom>
 exit
router bgp <AS>
 bgp router-id <adresse>
 neighbor <adresse> remote-as <AS du voisin>
 address-family ipv4 unicast
  network <préfixe>
  neighbor <adresse> route-map <nom> in|out
  exit-address-family
 exit
```

Par exemple, sur une instance (AS 64500, fournisseur `203.0.113.5` dans l'AS 65010) :

```
configure terminal
 ip route 198.51.100.0/24 blackhole
 ip prefix-list ANYCAST seq 10 permit 198.51.100.0/24
 route-map TO-ISP permit 10
  match ip address prefix-list ANYCAST
  exit
 route-map DENY-ALL deny 10
  exit
 router bgp 64500
  bgp router-id 203.0.113.6
  neighbor 203.0.113.5 remote-as 65010
  address-family ipv4 unicast
   network 198.51.100.0/24
   neighbor 203.0.113.5 route-map DENY-ALL in
   neighbor 203.0.113.5 route-map TO-ISP out
   exit-address-family
  exit
 end
write
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip ospf neighbor` | les adjacences |
| `show ip ospf` | le router-id, ASBR ou non |
| `show ip ospf database router` / `external` | les LSA de routeur (liens *stub*) / de type 5 |
| `show ip ospf route` | les routes d'OSPF, leur coût et leur type |
| `show bgp summary` | les sessions BGP, les préfixes reçus et envoyés, `(Policy)` |
| `show bgp ipv4 unicast [PRÉFIXE]` | la table BGP, le détail des chemins d'un préfixe |
| `show bgp ipv4 unicast neighbors X advertised-routes [detail]` | ce qui est annoncé au voisin X (`detail` : avec le chemin d'AS, section @@ref:te@@) |
| `show bfd peers` | les sessions BFD |
| `show ip route` | la table de zebra |

Documentation : [FRR — OSPF](https://docs.frrouting.org/en/latest/ospfd.html),
[BGP](https://docs.frrouting.org/en/latest/bgp.html), [BFD](https://docs.frrouting.org/en/latest/bfd.html).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `dig @ADRESSE id.server CH TXT +short` : quelle instance répond ;
- `ip route get ADRESSE`, `traceroute -n ADRESSE` : le prochain saut choisi, le chemin suivi ;
- `ip -br addr show dev lo` : les adresses de bouclage d'une instance ;
- `tcpdump -ni eth0 port 53` : les requêtes qui arrivent et l'adresse source des réponses ;
- `/var/log/frr/frr.log` : le journal de FRR ; au démarrage, il peut contenir des lignes `ERROR`
  de zebra sans conséquence (`NB_OP_CHANGE: oper_walk_done: ERROR: …`, `can't send message on
  closed connection`) : cherchez les lignes d'OSPF et de BGP ;
- `unbound-checkconf` : vérifie la configuration d'unbound ; les conteneurs n'ont pas de syslog :
  pour voir le journal d'unbound, arrêtez-le (`systemctl stop unbound`) et relancez-le au premier
  plan avec `unbound -dd -v` (`-dd` : journal sur la sortie d'erreur).

| symptôme | causes à vérifier |
|----------|-------------------|
| une route vers le service mais pas de réponse | service arrêté ou bloqué sur l'instance choisie (health check), instance parasite qui annonce l'adresse sans service, adresse du service absente de l'instance |
| `dig` sans réponse (`timed out`) alors que `tcpdump` voit passer la réponse | l'instance répond depuis son adresse unicast (serveur UDP sans `IP_PKTINFO`) |
| routes vers le service qui apparaissent et disparaissent | router-id dupliqué, health check qui interroge l'adresse du service |
| une instance n'attire aucun client | adresse mal saisie, réseau non annoncé, adjacence absente, métrique externe |
| préfixe BGP absent chez le fournisseur | `(Policy)` dans `show bgp summary`, préfixe non valide (`network` sans route), préfixe trop long filtré, session non établie |
""")
        )

    # -- FRR configurations -------------------------------------------------------------

    def ospf_router_lines(self, router: str, extra_networks: tuple = ()) -> List[str]:
        """OSPF of a router of an OSPF site: every network in area 0, router-id = loopback."""
        lines = ["router ospf", f"ospf router-id {self.lo(router)}"]
        lines += [f"network {self.net(n)} area 0" for n in ROUTER_IFACES[router]]
        lines += [f"network {self.lo(router)}/32 area 0"]
        lines += [f"network {x}/32 area 0" for x in extra_networks]
        return lines + ["exit"]

    def ospf_server_lines(self, server: str, router_id=None, announce=None) -> List[str]:
        """OSPF of an instance: its network in area 0 and, when *announce* is given, that /32."""
        lines = ["router ospf", f"ospf router-id {router_id or self.unicast(server)}",
                 f"network {self.net(server_net(server))} area 0"]
        if announce is not None:
            lines.append(f"network {announce}/32 area 0")
        return lines + ["exit"]

    def bgp_isp_lines(self, isp: str) -> List[str]:
        """BGP of an operator's router: peers with the other operators of its site (everything
        accepted and sent) and with the instance it connects (only ≤ /24 of 198.18.0.0/15 accepted)."""
        site, d = site_of(isp), self.data
        lines = [ISP_FILTER, "route-map FROM-ANYCAST permit 10", "match ip address prefix-list FROM-ANYCAST", "exit",
                 f"router bgp {ISP_AS[role_of(isp)]}", f"bgp router-id {self.lo(isp)}",
                 "no bgp ebgp-requires-policy", "bgp bestpath compare-routerid"]
        server = None
        for net in ROUTER_IFACES[isp]:
            if net not in LINKS:
                continue
            other = next(m for m in LINKS[net] if m != isp)
            if other in ISPS:
                lines.append(f"neighbor {self.addr(other, net)} remote-as {ISP_AS[role_of(other)]}")
            else:
                server = other
                lines += [f"neighbor {self.addr(other, net)} remote-as {d.asn}",
                          f"neighbor {self.addr(other, net)} description anycast-{other}"]
        lines.append("address-family ipv4 unicast")
        lines += [f"network {self.net(n)}" for n in ROUTER_IFACES[isp] if n in LANS]
        if server:
            lines.append(f"neighbor {self.unicast(server)} route-map FROM-ANYCAST in")
        return lines + ["exit-address-family", "exit"]

    def bgp_server_lines(self, server: str, network=None, prefix_list=None, prepend: int = 0,
                         community: str = None, out_policy: bool = True) -> List[str]:
        """BGP of an instance: announce *network* (default: the anycast /24) to its operator, refuse
        everything in."""
        d = self.data
        isp = isp_of(server)
        peer = self.addr(isp, server_net(server))
        network = network or self.prefix
        prefix_list = prefix_list or network
        rm = [f"ip prefix-list ANYCAST seq 10 permit {prefix_list}", "route-map TO-ISP permit 10",
              "match ip address prefix-list ANYCAST"]
        if prepend:
            rm.append("set as-path prepend " + " ".join([str(d.asn)] * prepend))
        if community:
            rm.append(f"set community {community}")
        lines = rm + ["exit", "route-map DENY-ALL deny 10", "exit",
                      f"router bgp {d.asn}", f"bgp router-id {self.unicast(server)}",
                      f"neighbor {peer} remote-as {ISP_AS[role_of(isp)]}",
                      "address-family ipv4 unicast", f"network {network}",
                      f"neighbor {peer} route-map DENY-ALL in"]
        if out_policy:
            lines.append(f"neighbor {peer} route-map TO-ISP out")
        return lines + ["exit-address-family", "exit"]

    def bfd_lines(self, machine: str, net: str) -> List[str]:
        return ["bfd", "profile fast", "receive-interval 100", "transmit-interval 100", "detect-multiplier 3",
                "exit", "exit", f"interface {iface(machine, net)}", "ip ospf bfd", "ip ospf bfd profile fast", "exit"]

    def _given_lines(self, m: str) -> List[str]:
        """The FRR configuration of *m* at start (``[]`` when the students write it all)."""
        site, d = site_of(m), self.data
        s = self.s_ospf
        if m in ISPS:
            return self.bgp_isp_lines(m)
        if site in OSPF_SITES and m in ROUTERS:
            if m == 'ofix_r2':
                return self.ospf_router_lines(m, extra_networks=(s,))
            lines = self.ospf_router_lines(m)
            if m == 'bfd_r1':
                lines += [f"interface {iface(m, 'bfd_lan1')}", f"ip ospf hello-interval {BFD_HELLO}",
                          f"ip ospf dead-interval {BFD_DEAD}", "exit",
                          f"interface {iface(m, 'bfd_lan2')}", f"ip ospf cost {BFD_BACKUP_COST}", "exit"]
            return lines
        if site == 'near':
            return []
        if site == 'prim':
            return self.ospf_server_lines(m)
        if site in ('hc', 'ecmp'):
            return self.ospf_server_lines(m, announce=s)
        if site == 'bfd':
            lines = self.ospf_server_lines(m, announce=s)
            if m == 'bfd_dns1':
                lines += ["interface eth0", f"ip ospf hello-interval {BFD_HELLO}",
                          f"ip ospf dead-interval {BFD_DEAD}", "exit"]
            return lines
        if site == 'ofix':
            return self.ospf_server_lines(m, router_id=s, announce=self.typo if m == 'ofix_dns1' else s)
        if site == 'te':
            return self.bgp_server_lines(m)
        if m == 'bfix_dns1':
            return self.bgp_server_lines(m, network=f"{self.s_bgp}/32", out_policy=False)
        if m == 'bfix_dns2':
            return self.bgp_server_lines(m)
        return []

    def static_lines(self, m: str) -> List[str]:
        """FRR static routes at start: the blackhole of the anycast /24 on the instances of the te site
        (bfix_dns2 lacks it: a fault)."""
        if site_of(m) == 'te' and m in SERVERS:
            return [f"ip route {self.prefix} blackhole"]
        return []

    def frr_daemons_of(self, m: str) -> tuple:
        site = site_of(m)
        if site in BGP_SITES:
            return ('bgpd',)
        if site == 'bfd':
            return ('ospfd', 'bfdd')
        return ('ospfd',)

    def _frr_conf(self, m: str) -> str:
        """Initial /etc/frr/frr.conf of *m*."""
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {m}", "log file /var/log/frr/frr.log", "!"]
        statics = self.static_lines(m)
        if statics:
            lines += statics + ["!"]
        for line in _block_lines(self._given_lines(m)):
            lines.append(line)
            if line == "exit":
                lines.append("!")
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step)

    # -- reference solutions: {machine: [(kind, payload)]}; kinds: sh, vtysh, exec, file ------

    def initial_service_address(self, server: str) -> Optional[IPv4Address]:
        """The address an instance has on lo at start."""
        site = site_of(server)
        if site == 'near' or server == 'bfix_dns2':
            return None
        if server == 'ofix_dns1':
            return self.typo
        return self.service(site)

    def solution_near(self) -> Dict[str, list]:
        s = self.s_ospf
        return {m: [('sh', f"ip addr add {s}/32 dev lo"), ('vtysh', self.ospf_server_lines(m, announce=s))]
                for m in ('near_dns1', 'near_dns2')}

    def solution_prim(self) -> Dict[str, list]:
        d, s = self.data, self.s_ospf
        result = {}
        for m, metric in (('prim_dns1', d.prim_metric1), ('prim_dns2', d.prim_metric2)):
            result[m] = [('vtysh', [f"ip prefix-list ANYCAST seq 10 permit {s}/32",
                                    "route-map ANYCAST permit 10", "match ip address prefix-list ANYCAST",
                                    f"set metric {metric}", "set metric-type type-2", "exit",
                                    "router ospf", "redistribute connected route-map ANYCAST", "exit"])]
        return result

    def health_script(self, lang: str = 'fr') -> str:
        """The health check script; *lang* only changes its comment (what the solution texts show)."""
        s = self.s_ospf
        comment = {'fr': f"{HEALTH_SCRIPT} : n'annoncer l'adresse du service que tant qu'unbound répond",
                   'en': f"{HEALTH_SCRIPT}: only announce the service address while unbound answers",
                   'de': f"{HEALTH_SCRIPT}: die Dienstadresse nur ankündigen, solange unbound antwortet"}[lang]
        return f"""#!/bin/sh
# {comment}
SERVICE={s}
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        ip -o addr show dev lo | grep -q " $SERVICE/32" || ip addr add $SERVICE/32 dev lo
    else
        ip addr del $SERVICE/32 dev lo 2>/dev/null
    fi
    sleep 1
done
"""

    @staticmethod
    def health_unit() -> str:
        return f"""[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart={HEALTH_SCRIPT}
Restart=always

[Install]
WantedBy=multi-user.target
"""

    def solution_hc(self, lang: str = 'fr') -> Dict[str, list]:
        return {m: [('file', HEALTH_SCRIPT, self.health_script(lang), 0o755),
                    ('file', HEALTH_UNIT, self.health_unit(), 0o644),
                    # the mode in the text too: written from the text alone, the script is 644 and the
                    # unit fails (simple start not active); daemon-reload: not needed by the systemctl
                    # of the images, which prints ~225 ERROR lines about the other units
                    ('sh', f"chmod 755 {HEALTH_SCRIPT}\nsystemctl enable --now anycast-health")]
                for m in ('hc_dns1', 'hc_dns2')}

    def solution_ofix(self) -> Dict[str, list]:
        s, typo = self.s_ospf, self.typo
        return {
            'ofix_dns1': [('sh', f"ip addr del {typo}/32 dev lo; ip addr add {s}/32 dev lo"),
                          ('vtysh', ["router ospf", f"ospf router-id {self.unicast('ofix_dns1')}",
                                     f"no network {typo}/32 area 0", f"network {s}/32 area 0", "exit"]),
                          ('exec', "clear ip ospf process")],
            'ofix_dns2': [('sh', "sed -i 's/^    interface: 0.0.0.0$/    interface: 0.0.0.0\\n    "
                                 "interface-automatic: yes/' /etc/unbound/unbound.conf; systemctl restart unbound"),
                          ('vtysh', ["router ospf", f"ospf router-id {self.unicast('ofix_dns2')}", "exit"]),
                          ('exec', "clear ip ospf process")],
            'ofix_r2': [('vtysh', ["router ospf", f"no network {s}/32 area 0", "exit"]),
                        ('sh', f"ip addr del {s}/32 dev lo")],
        }

    def solution_bgp(self) -> Dict[str, list]:
        return {m: [('vtysh', [f"ip route {self.prefix} blackhole"] + self.bgp_server_lines(m))]
                for m in ('bgp_dns1', 'bgp_dns2')}

    def solution_te(self) -> Dict[str, list]:
        d = self.data
        return {
            'te_dns2': [('vtysh', ["route-map TO-ISP permit 10",
                                   "set as-path prepend " + " ".join([str(d.asn)] * 3), "exit"])],
            'te_dns3': [('vtysh', ["route-map TO-ISP permit 10", "set community no-export", "exit"])],
        }

    def solution_bfix(self) -> Dict[str, list]:
        peer1 = self.addr('bfix_ispa', 'bfix_ld1')
        return {
            'bfix_dns1': [('vtysh', [f"ip route {self.prefix} blackhole",
                                     f"no ip prefix-list ANYCAST seq 10 permit {self.s_bgp}/32",
                                     f"ip prefix-list ANYCAST seq 10 permit {self.prefix}",
                                     f"router bgp {self.data.asn}", "address-family ipv4 unicast",
                                     f"no network {self.s_bgp}/32", f"network {self.prefix}",
                                     f"neighbor {peer1} route-map TO-ISP out", "exit-address-family", "exit"])],
            'bfix_dns2': [('vtysh', [f"ip route {self.prefix} blackhole"]),
                          ('sh', f"ip addr add {self.s_bgp}/32 dev lo")],
        }

    def solution_bfd(self) -> Dict[str, list]:
        return {'bfd_r1': [('vtysh', self.bfd_lines('bfd_r1', 'bfd_lan1'))],
                'bfd_dns1': [('vtysh', self.bfd_lines('bfd_dns1', 'bfd_lan1'))]}

    @staticmethod
    def solution_ecmp() -> Dict[str, list]:
        return {'ecmp_r1': [('sh', "sysctl -w net.ipv4.fib_multipath_hash_policy=1"),
                            ('file', "/etc/sysctl.d/90-ecmp.conf", "net.ipv4.fib_multipath_hash_policy = 1\n",
                             0o644)]}

    def _wait_ospf(self, sites: tuple, step: int = 2):
        """Register, on every router of *sites*, a wait until all its OSPF neighbours are Full
        (the routers of a site wait at the same time: the step lasts as long as the slowest)."""
        for r in ROUTERS:
            if site_of(r) not in sites:
                continue
            expected = len({m for net in ROUTER_IFACES[r] for m in ROUTER_IFACES if m != r and net in ROUTER_IFACES[m]})
            self.cmd(r, f"for i in $(seq {OSPF_CONVERGE_MAX}); do "
                        f"[ $(vtysh -c 'show ip ospf neighbor' | grep -c Full) -ge {expected} ] && break; sleep 1; done; "
                        f"sleep {OSPF_SETTLE}", step=step, timeout=OSPF_CONVERGE_MAX + OSPF_SETTLE + 15)

    def _apply(self, solution: Dict[str, list], step: int = 1):
        for m, items in solution.items():
            for item in items:
                kind = item[0]
                if kind == 'sh':
                    self.cmd(m, item[1], step=step)
                elif kind == 'vtysh':
                    self._vtysh(m, *item[1], step=step)
                elif kind == 'exec':
                    self.cmd(m, f'vtysh -c "{item[1]}"', step=step)
                elif kind == 'file':
                    self.file(m, item[1], item[2], permissions=item[3], step=step)

    # -- states ------------------------------------------------------------------

    def _start_network(self):
        """What the machines need at start, set again by restore(): a save keeps files only (no address,
        route, kernel parameter or process), and Kathara's diff leaves /etc/hosts out.  The service
        addresses are not set here: initial() puts those of the start, restore() those save() found."""
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTERS))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_by_site[site_of(m)])
        for r in ROUTERS:
            self.cmd(r, f"ip addr add {self.lo(r)}/32 dev lo")

    @sre_state(user_allowed=False)
    def initial(self):
        self._start_network()
        for srv in SERVERS:
            address = self.initial_service_address(srv)
            if address is not None:
                self.cmd(srv, f"ip addr add {address}/32 dev lo")
        # the stale copy of the service on a router of the ofix site (a fault)
        self.cmd('ofix_r2', f"ip addr add {self.s_ospf}/32 dev lo")
        for srv in SERVERS:
            self.file(srv, "/etc/default/unbound", UNBOUND_DEFAULTS, step=2)
            self.file(srv, "/etc/unbound/unbound.conf", unbound_conf(srv, automatic=(srv != 'ofix_dns2')), step=2)
            self.cmd(srv, "systemctl start unbound", step=2)
        for m in ROUTER_IFACES:
            self.file(m, "/etc/frr/daemons", _frr_daemons(self.frr_daemons_of(m)), permissions=0o640,
                      owner="frr:frr", step=2)
            self.file(m, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(m, "/etc/frr/frr.conf", self._frr_conf(m), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(m, "systemctl start frr", step=2)

    @sre_state(user_allowed=False)
    def save(self):
        """The work of the students lives in the running configuration of FRR, in the addresses of `lo`
        (the service address an instance announces, the copy removed from ofix_r2, the address
        bfix_dns2 lacks), in unbound.conf, in the health check of part 3 and, on ecmp_r1, in a kernel
        parameter.  Every FRR machine writes its running configuration to /etc/frr/frr.conf (a
        configuration typed without `write` is kept too) and records the addresses of its `lo`;
        ecmp_r1 records its hash policy; each instance records whether its health check runs.  The
        routes are not recorded: OSPF, BGP and staticd compute them again."""
        for m in ROUTER_IFACES:
            self.cmd(m, 'vtysh -c "write memory"', allow_error=True)
            save_network_state(self, m, routes=False, addresses=('lo',),
                               sysctls=(ECMP_SYSCTL,) if m == 'ecmp_r1' else ())
        for srv in SERVERS:
            self.cmd(srv, HEALTH_RECORD)

    @sre_state(user_allowed=False)
    def restore(self):
        """The network of the start, then (step 2) on every FRR machine the addresses of `lo` and the
        kernel parameter save() recorded, unbound on the instances (it reads the saved unbound.conf)
        and FRR (the saved frr.conf); the records are removed; (step 3) the health checks that ran.
        The broadcast networks wait one dead interval (40 s) before their DR election: the OSPF
        routes come back within about 45 s, the BGP routes a little later."""
        self._start_network()
        for m in ROUTER_IFACES:
            restore_network_state(self, m, step=2, addresses=True)
            if m in SERVERS:
                self.cmd(m, "systemctl start unbound", step=2)
            self.cmd(m, "systemctl start frr", step=2)
        for srv in SERVERS:
            self.cmd(srv, HEALTH_RESTART, step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (instance la plus proche)",
                                                  en="Part 1: solution (nearest instance)",
                                                  de="Teil 1: Lösung (nächstgelegene Instanz)"))
    def solve_near(self):
        self._apply(self.solution_near())
        self._wait_ospf(('near',))

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (principale et secours)",
                                                  en="Part 2: solution (primary and backup)",
                                                  de="Teil 2: Lösung (primär und Backup)"))
    def solve_prim(self):
        self._apply(self.solution_prim())
        self._wait_ospf(('prim',))

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (health check)",
                                                  en="Part 3: solution (health check)",
                                                  de="Teil 3: Lösung (Health Check)"))
    def solve_hc(self):
        self._apply(self.solution_hc())
        self._wait_ospf(('hc',))

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (dépannage OSPF)",
                                                  en="Part 4: solution (OSPF troubleshooting)",
                                                  de="Teil 4: Lösung (OSPF-Fehlersuche)"))
    def solve_ofix(self):
        self._apply(self.solution_ofix())
        self._wait_ospf(('ofix',))

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (BGP)",
                                                  en="Part 5: solution (BGP)",
                                                  de="Teil 5: Lösung (BGP)"))
    def solve_bgp(self):
        self._apply(self.solution_bgp())
        self.cmd('bgp_ca', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 6 : solution (ingénierie du trafic)",
                                                  en="Part 6: solution (traffic engineering)",
                                                  de="Teil 6: Lösung (Traffic Engineering)"))
    def solve_te(self):
        self._apply(self.solution_te())
        self.cmd('te_cb', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 7 : solution (dépannage BGP)",
                                                  en="Part 7: solution (BGP troubleshooting)",
                                                  de="Teil 7: Lösung (BGP-Fehlersuche)"))
    def solve_bfix(self):
        self._apply(self.solution_bfix())
        self.cmd('bfix_ca', f"sleep {BGP_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Bonus : solution (BFD)",
                                                  en="Bonus: solution (BFD)",
                                                  de="Bonus: Lösung (BFD)"))
    def solve_bfd(self):
        self._apply(self.solution_bfd())
        self._wait_ospf(('bfd',))

    @sre_state(user_allowed=False, description=tr("Bonus : solution (ECMP par flux)",
                                                  en="Bonus: solution (per-flow ECMP)",
                                                  de="Bonus: Lösung (ECMP pro Flow)"))
    def solve_ecmp(self):
        self._apply(self.solution_ecmp())
        self._wait_ospf(('ecmp',))

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : toutes les parties, bonus compris, formulaires remplis",
                              en="Reference solution: every part, bonuses included, forms filled",
                              de="Referenzlösung: alle Teile, Boni inbegriffen, Formulare ausgefüllt"))
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns.  Form questions are filled through cheat_answers."""
        for solution in (self.solution_near(), self.solution_prim(), self.solution_hc(), self.solution_ofix(),
                         self.solution_bgp(), self.solution_te(), self.solution_bfix(), self.solution_bfd(),
                         self.solution_ecmp()):
            self._apply(solution)
        self._wait_ospf(OSPF_SITES)
        self.cmd('bgp_ca', f"sleep {BGP_WAIT}", step=2)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return " ".join((s or "").strip().lower().rstrip('.').split())


def _int(s):
    try:
        return int(_norm(s).replace(' ', ''))
    except ValueError:
        return None


def _solution_text(solution: Dict[str, list], lang: str = 'fr') -> str:
    """The reference solution of a part, machine by machine: shell commands, vtysh sessions,
    files (``machine :`` in French, ``machine:`` in English and German)."""
    colon = " :" if lang == 'fr' else ":"
    blocks = []
    for m, items in solution.items():
        parts = []
        for item in items:
            kind = item[0]
            if kind == 'sh':
                parts.append(f"```\n{item[1]}\n```")
            elif kind == 'exec':
                parts.append(f"```\nvtysh -c \"{item[1]}\"\n```")
            elif kind == 'vtysh':
                body = ["configure terminal"] + [" " + x for x in _block_lines(item[1])] + ["end", "write"]
                parts.append("```\n" + "\n".join(body) + "\n```")
            elif kind == 'file':
                parts.append(f"`{item[1]}`{colon}\n\n```\n{item[2].rstrip()}\n```")
        blocks.append(f"`{m}`{colon}\n\n" + "\n\n".join(parts))
    return "\n\n".join(blocks)


def _solution_texts(solution: Union[Dict[str, list], Callable[[str], Dict[str, list]]]) -> Dict[str, str]:
    """The solution text of each language (a value of _by_language()); *solution*: the solution, or a
    function of the language giving it when its files carry comments in that language."""
    return {lang: _solution_text(solution(lang) if callable(solution) else solution, lang)
            for lang in ('fr', 'en', 'de')}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the
    solution texts, the rows of the sites table, the options of a dropdown)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        addr, net, unicast, lo = ns.addr, ns.net, ns.unicast, ns.lo
        s_o, s_b, prefix = ns.s_ospf, ns.s_bgp, ns.prefix
        host_o, host_b = f"{s_o}/32", f"{s_b}/32"

        def gws(routes: Dict, prefix_text: str) -> List[str]:
            """The gateways of an OSPF kernel route."""
            return sorted(str(g) for g in kernel_route_gateways(routes, prefix_text))

        def ident(machine: str, server, step: int = 1) -> Optional[str]:
            return get_dns_identity(self, machine, server, step=step)

        # ---------------- diagnostics kept in the archive -------------------------
        for m in ROUTER_IFACES:
            if m not in ISPS:
                self.test(m, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        near_nb = {r: get_ospf_neighbors(self, r, allow_error=True) for r in ('near_r1', 'near_r3')}
        near_info = {m: get_ospf_info(self, m, allow_error=True) for m in ('near_dns1', 'near_dns2')}
        near_k = {r: get_kernel_routes(self, r, allow_error=True) for r in ('near_r1', 'near_r2', 'near_r3')}
        near_id = {r: ident(r, s_o) for r in ('near_r1', 'near_r2', 'near_r3')}

        prim_ext = get_ospf_external_lsas(self, 'prim_r2')
        prim_or = get_ospf_routes(self, 'prim_r2', allow_error=True)
        prim_k1 = get_kernel_routes(self, 'prim_r1', allow_error=True)
        prim_id = {r: ident(r, s_o) for r in ('prim_r1', 'prim_r2')}

        ofix_info = {m: get_ospf_info(self, m, allow_error=True) for m in ('ofix_dns1', 'ofix_dns2')}
        ofix_k = {r: get_kernel_routes(self, r, allow_error=True) for r in ('ofix_r1', 'ofix_r2', 'ofix_r3')}
        ofix_id = {r: ident(r, s_o) for r in ('ofix_r1', 'ofix_r3')}

        bgp_sum = {i: get_bgp_summary(self, i, allow_error=True) for i in ('bgp_ispa', 'bgp_ispb')}
        bgp_rt = {i: get_bgp_routes(self, i, allow_error=True) for i in ('bgp_ispa', 'bgp_ispb')}
        bgp_adv = {m: get_bgp_advertised_routes(self, m, addr(isp_of(m), server_net(m)), allow_error=True)
                   for m in ('bgp_dns1', 'bgp_dns2')}
        bgp_id = {c: ident(c, s_b) for c in ('bgp_ca', 'bgp_cb')}

        te_rt = {i: get_bgp_routes(self, i, allow_error=True) for i in ('te_ispa', 'te_ispb', 'te_ispc')}
        te_pfx_c = get_bgp_prefix(self, 'te_ispc', prefix, allow_error=True)
        te_id = {c: ident(c, s_b) for c in ('te_cb', 'te_cc')}

        bfix_rt = {i: get_bgp_routes(self, i, allow_error=True) for i in ('bfix_ispa', 'bfix_ispb')}
        bfix_id = {c: ident(c, s_b) for c in ('bfix_ca', 'bfix_cb')}

        bfd_peers = get_bfd_peers(self, 'bfd_r1')
        ecmp_policy, _code = self.test('ecmp_r1', "sysctl -n net.ipv4.fib_multipath_hash_policy", allow_error=True)
        ecmp_ids = get_dns_identities(self, 'ecmp_c1', s_o, count=ECMP_QUERIES)

        # ---------------- the dynamic tests (steps 2 to 7) ------------------------
        # step 1: undo what an interrupted evaluation may have left
        for m in ('hc_dns1', 'hc_dns2'):
            self.test(m, UNBOUND_RESTORE, allow_error=True)
        self.test('bfd_dns1', "tc qdisc del dev eth0 root 2>/dev/null; true", allow_error=True)
        # hc: unbound frozen on hc_dns1, then stopped on hc_dns2
        self.test('hc_dns1', f"pkill -STOP -x unbound; sleep {HC_DOWN_WAIT}", step=2, timeout=HC_DOWN_WAIT + 5,
                  allow_error=True)
        hc_k3 = get_kernel_routes(self, 'hc_r1', step=3, allow_error=True)
        hc_id3 = ident('hc_r1', s_o, step=3)
        self.test('hc_dns1', "pkill -CONT -x unbound", step=4, allow_error=True)
        self.test('hc_dns2', f"systemctl stop unbound; sleep {HC_UP_WAIT}", step=4, timeout=HC_UP_WAIT + 5,
                  allow_error=True)
        hc_k5 = {r: get_kernel_routes(self, r, step=5, allow_error=True) for r in ('hc_r1', 'hc_r2')}
        hc_id5 = {r: ident(r, s_o, step=5) for r in ('hc_r1', 'hc_r2')}
        self.test('hc_dns2', f"systemctl start unbound; sleep {HC_UP_WAIT}", step=6, timeout=HC_UP_WAIT + 5,
                  allow_error=True)
        hc_k7 = get_kernel_routes(self, 'hc_r2', step=7, allow_error=True)
        hc_id7 = ident('hc_r2', s_o, step=7)
        # bfd: bfd_dns1 silent 4 s while bfd_r1 pings the service every 50 ms
        self.test('bfd_dns1', f"sleep 1; tc qdisc add dev eth0 root netem loss 100%; sleep {BFD_CUT}; "
                              f"tc qdisc del dev eth0 root", step=2, timeout=BFD_CUT + 8, allow_error=True)
        bfd_sent, bfd_received = get_ping_series(self, 'bfd_r1', s_o, BFD_PINGS, BFD_INTERVAL, step=2)

        # ---------------- texts shared by the questions ---------------------------
        sites = [('near', "1 — OSPF : l'instance la plus proche", "`near_r1` à `near_r3`, `near_dns1`, `near_dns2`"),
                 ('prim', "2 — OSPF : principale et secours", "`prim_r1`, `prim_r2`, `prim_dns1`, `prim_dns2`"),
                 ('hc', "3 — OSPF : health check", "`hc_r1`, `hc_r2`, `hc_dns1`, `hc_dns2`"),
                 ('ofix', "4 — OSPF : dépannage", "`ofix_r1` à `ofix_r3`, `ofix_dns1`, `ofix_dns2`"),
                 ('bgp', "5 — BGP : un préfixe, deux sites",
                  "`bgp_dns1`, `bgp_dns2`, les clients `bgp_ca`, `bgp_cb` ; `bgp_ispa`, `bgp_ispb` sans terminal"),
                 ('te', "6 — BGP : ingénierie du trafic",
                  "`te_dns1` à `te_dns3`, les clients `te_cb`, `te_cc` ; `te_ispa` à `te_ispc` sans terminal"),
                 ('bfix', "7 — BGP : dépannage",
                  "`bfix_dns1`, `bfix_dns2`, les clients `bfix_ca`, `bfix_cb` ; `bfix_ispa`, `bfix_ispb` sans terminal"),
                 ('bfd', "bonus — BFD", "`bfd_r1`, `bfd_dns1`, `bfd_dns2`"),
                 ('ecmp', "bonus — ECMP par flux", "`ecmp_r1`, `ecmp_dns1`, `ecmp_dns2`, le client `ecmp_c1`")]
        sites_en = [("1 — OSPF: the nearest instance", "`near_r1` to `near_r3`, `near_dns1`, `near_dns2`"),
                    ("2 — OSPF: primary and backup", "`prim_r1`, `prim_r2`, `prim_dns1`, `prim_dns2`"),
                    ("3 — OSPF: health check", "`hc_r1`, `hc_r2`, `hc_dns1`, `hc_dns2`"),
                    ("4 — OSPF: troubleshooting", "`ofix_r1` to `ofix_r3`, `ofix_dns1`, `ofix_dns2`"),
                    ("5 — BGP: one prefix, two sites",
                     "`bgp_dns1`, `bgp_dns2`, the clients `bgp_ca`, `bgp_cb`; `bgp_ispa`, `bgp_ispb` without a "
                     "terminal"),
                    ("6 — BGP: traffic engineering",
                     "`te_dns1` to `te_dns3`, the clients `te_cb`, `te_cc`; `te_ispa` to `te_ispc` without a terminal"),
                    ("7 — BGP: troubleshooting",
                     "`bfix_dns1`, `bfix_dns2`, the clients `bfix_ca`, `bfix_cb`; `bfix_ispa`, `bfix_ispb` without a "
                     "terminal"),
                    ("bonus — BFD", "`bfd_r1`, `bfd_dns1`, `bfd_dns2`"),
                    ("bonus — per-flow ECMP", "`ecmp_r1`, `ecmp_dns1`, `ecmp_dns2`, the client `ecmp_c1`")]
        sites_de = [("1 — OSPF: die nächstgelegene Instanz", "`near_r1` bis `near_r3`, `near_dns1`, `near_dns2`"),
                    ("2 — OSPF: primär und Backup", "`prim_r1`, `prim_r2`, `prim_dns1`, `prim_dns2`"),
                    ("3 — OSPF: Health Check", "`hc_r1`, `hc_r2`, `hc_dns1`, `hc_dns2`"),
                    ("4 — OSPF: Fehlersuche", "`ofix_r1` bis `ofix_r3`, `ofix_dns1`, `ofix_dns2`"),
                    ("5 — BGP: ein Präfix, zwei Standorte",
                     "`bgp_dns1`, `bgp_dns2`, die Clients `bgp_ca`, `bgp_cb`; `bgp_ispa`, `bgp_ispb` ohne Terminal"),
                    ("6 — BGP: Traffic Engineering",
                     "`te_dns1` bis `te_dns3`, die Clients `te_cb`, `te_cc`; `te_ispa` bis `te_ispc` ohne Terminal"),
                    ("7 — BGP: Fehlersuche",
                     "`bfix_dns1`, `bfix_dns2`, die Clients `bfix_ca`, `bfix_cb`; `bfix_ispa`, `bfix_ispb` ohne "
                     "Terminal"),
                    ("Bonus — BFD", "`bfd_r1`, `bfd_dns1`, `bfd_dns2`"),
                    ("Bonus — ECMP pro Flow", "`ecmp_r1`, `ecmp_dns1`, `ecmp_dns2`, der Client `ecmp_c1`")]
        site_rows = {'fr': "\n".join(f"| {part} | `{site}_*` | {machines} |" for site, part, machines in sites)}
        for lang, translated in (('en', sites_en), ('de', sites_de)):
            site_rows[lang] = "\n".join(f"| {part} | `{site}_*` | {machines} |"
                                         for (site, _part, _machines), (part, machines) in zip(sites, translated))
        members: Dict[str, List[str]] = {n: [] for n in list(LINKS) + LANS}
        for m, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                members[n].append(f"`{m}` eth{i} (`{addr(m, n)}`)")
        for h, (n, _gw) in HOSTS.items():
            members[n].append(f"`{h}` (`{getattr(d.ips, h).ip}`)")
        rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in list(LINKS) + LANS]
        rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                 + ", ".join(f"`{r}` `{lo(r)}`" for r in ROUTERS if site_of(r) == site) + " |"
                 for site in SITE_NUMBER if any(site_of(r) == site for r in ROUTERS)]
        addressing = "\n".join(rows)

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="9538818d40a2b427",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente l'anycast, ses usages, son fonctionnement avec OSPF
puis avec BGP, le suivi de l'état du service, BFD, ECMP, et rappelle la configuration de FRR.

**Le réseau.** Il est fait de **neuf sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma. Chaque site héberge son propre exemplaire du service : un service DNS (unbound)
installé sur plusieurs **instances** `*_dnsN`.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- **Adresse du service** : `{s_o}` dans les sites OSPF (`near`, `prim`, `hc`, `ofix`, `bfd`,
  `ecmp`) ; préfixe anycast `{prefix}` et adresse `{s_b}` dans les sites BGP (`bgp`, `te`,
  `bfix`). Le nom `anycast` la désigne dans les fichiers `/etc/hosts`.
- Sur chaque instance, unbound répond à `dig @ADRESSE id.server CH TXT +short` par le nom de la
  machine (section @@ref:service@@).
- Les routeurs et les instances font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`
  (section @@ref:frr@@). Les routeurs des sites OSPF sont configurés (aire 0, router-id = adresse
  de bouclage) ; les routeurs des opérateurs (`*_isp*`) n'ont pas de terminal.
- Toutes les adresses unicast sont en place ; chaque instance a une route par défaut vers son
  routeur.
- Les fichiers `/etc/hosts` contiennent les noms : `near_r2-eth1` désigne l'adresse de
  l'interface `eth1` de `near_r2`, `near_r2-lo` son adresse de bouclage.
- AS de l'opérateur du service : **{asn}** ; opérateurs A, B, C : AS 65010, 65020, 65030.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPF, de BGP et de BFD, les tables de
routage, et interroge le service depuis les routeurs et les clients pour savoir quelle instance
répond. Elle **perturbe deux sites** pendant une vingtaine de secondes : elle fige puis arrête
unbound sur `hc_dns1` et `hc_dns2` (partie 3) et coupe `bfd_dns1` pendant {cut} s (bonus BFD) ; elle
remet tout en place ensuite.
"""), site_rows=site_rows, addressing=addressing, s_o=s_o, s_b=s_b, prefix=prefix, asn=d.asn, cut=BFD_CUT)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_near`, `solve_prim`, `solve_hc`, `solve_ofix`, `solve_bgp`,
`solve_te`, `solve_bfix`, `solve_bfd` et `solve_ecmp` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes et attend la convergence d'OSPF (toutes les adjacences `Full`, jusqu'à
{wait} s sur un projet qui vient de démarrer) : une évaluation lancée dès son retour donne tous les
points, bonus compris.

Les pannes du site `ofix` : `ospf router-id {s_o}` sur `ofix_dns1` et `ofix_dns2` ; unbound de
`ofix_dns2` sans `interface-automatic` ; `{s_o}/32` sur `lo` de `ofix_r2`, annoncée ; `{typo}` au
lieu de `{s_o}` sur `ofix_dns1`. Celles du site `bfix` : `bfix_dns1` sans route-map de sortie et
annonçant `{s_b}/32` ; `bfix_dns2` sans route `blackhole` pour `{prefix}` et sans `{s_b}` sur `lo`.
""").format(wait=OSPF_CONVERGE_MAX, s_o=s_o, typo=ns.typo, s_b=s_b, prefix=prefix)),
        )

        # =====================================================================
        # Part 1 — the nearest instance (near)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("near"), tr("Partie 1 — OSPF : l'instance la plus proche (site near)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Anycast dans OSPF : l'instance la plus proche"),
            hash="026d8e164ca9a517",
            description=tr("""
Les routeurs `near_r1`, `near_r2` et `near_r3` forment une ligne et font tourner OSPF (aire 0).
L'instance `near_dns1` est derrière `near_r1`, l'instance `near_dns2` derrière `near_r3`. Les deux
instances ont unbound, et FRR avec le démon `ospfd`, mais rien de configuré.

1. Sur `near_dns1` et `near_dns2` : posez l'adresse du service `{s}/32` sur `lo`, puis configurez
   OSPF (sections @@ref:ospf@@ et @@ref:frr@@) : **router-id = l'adresse unicast de l'instance**
   (section @@ref:router-id@@), son réseau et l'adresse du service dans l'aire 0.
2. Vérifiez les adjacences, puis, depuis chaque routeur, quelle instance répond
   (`dig @{s} id.server CH TXT +short`) et par quel chemin (`ip route get {s}`, `show ip ospf
   route`).
3. Regardez la route de `near_r2` vers `{s}` : combien de prochains sauts ? Lancez plusieurs fois
   `dig` depuis `near_r2` : est-ce toujours la même instance qui répond ?
""").format(s=s_o)
            + hint(tr("""
**Indice 1.** L'annonce de l'adresse par une instance est le premier cas de la section @@ref:ospf@@ ;
l'exemple OSPF de la section @@ref:frr@@ montre la suite complète des commandes, du shell à `write`. Les
réseaux et les adresses unicast sont dans le plan d'adressage de la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Écrivez `ospf router-id` **avant** les lignes `network`. Changé plus tard, il reste sans effet : FRR
  répond `For this router-id change to take effect, use "clear ip ospf process" command`.
- Il faut les deux : l'adresse sur `lo` (dans le shell) et sa ligne `network {s}/32 area 0`. Une ligne
  `network` ne crée pas d'adresse, elle annonce celles qui existent.
- `show ip ospf neighbor` sur le routeur : l'instance reste une dizaine de secondes à `Init/DROther`,
  puis passe à `Full` ; la route vers le service suit quelques secondes après.
- La route de `near_r2` n'est complète qu'une fois les **deux** instances configurées.
""").format(s=s_o), level=2)
            + hint(tr("""
**Indice 3.** Sur `near_dns1` **et** sur `near_dns2`, dans le shell :

```
ip addr add {s}/32 dev lo
```

Puis dans `vtysh`, après `configure terminal`, sur `near_dns1` :

```
{dns1}
```

et sur `near_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""").format(s=s_o, dns1="\n".join(_block_lines(ns.solution_near()['near_dns1'][1][1])),
                  dns2="\n".join(_block_lines(ns.solution_near()['near_dns2'][1][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`near_r1` est servi par `near_dns1`, `near_r3` par `near_dns2` ; `near_r2` est à égale distance
(coût {cost} : {dc} jusqu'au routeur voisin, {dc} jusqu'à l'instance, 0 pour une adresse de `lo`) et
sa route a deux prochains sauts. Ses propres requêtes partent toujours vers la même instance
(empreinte calculée sur les adresses : section @@ref:ecmp@@).

Évaluation : `near_adj` (2 : `near_dns1` et `near_dns2` voisins `Full` de leur routeur),
`near_rid` (2 : router-id = adresse unicast), `near_r1`, `near_r3` (3 chacun : route OSPF vers
l'instance voisine et réponse de cette instance), `near_ecmp` (4 : deux prochains sauts sur
`near_r2`), `near_r2` (2 : `near_r2` obtient une réponse).
"""), solution=_solution_texts(ns.solution_near()), cost=2 * DEFAULT_COST + LOOPBACK_STUB_COST,
            dc=DEFAULT_COST)),
        )
        cheat_near = {'cost': str(2 * DEFAULT_COST + LOOPBACK_STUB_COST), 'hops': '2', 'nearest': 'cost',
                      'rid': 'duplicate'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site near"),
            hash="b9a1417f53b5f87a",
            description=tr("""
- coût de la route de `near_r2` vers l'adresse du service (`show ip ospf route`) : @@{cost:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{hops:[0-9]+}@@
- un routeur envoie les paquets destinés à l'adresse du service vers l'instance :
  @@{nearest:>la moins coûteuse au sens d'OSPF>>>cost|la plus proche géographiquement>>>geo|la première configurée>>>first|choisie au hasard pour chaque paquet>>>random}@@
- on fixe le router-id des instances parce que :
  @@{rid:>sinon FRR peut prendre l'adresse du service, la même sur toutes les instances>>>duplicate|le router-id doit être l'adresse annoncée>>>announced|OSPF ne démarre pas sans router-id>>>required|cela accélère la convergence>>>faster}@@
""")
            + hint(tr("""
**Indice 1.** Le coût et les prochains sauts se lisent sur `near_r2`, dans `show ip ospf route`, à la
ligne de l'adresse du service. Les deux choix sont expliqués dans les sections @@ref:ospf@@ et
@@ref:router-id@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez la route quand les deux instances du site sont `Full` : avant, elle n'a pas sa forme définitive.
- Le coût est entre crochets dans `show ip ospf route`. Le `metric` de `ip route show` n'est pas ce
  coût : FRR y met la même valeur pour toutes les routes d'OSPF.
- Un coût OSPF est une somme : celui de chaque interface de **sortie** sur le chemin, plus celui du lien
  *stub* qui porte l'adresse (section @@ref:ospf@@). Refaites-la pour vérifier votre lecture.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `near_r2` :

```
vtysh -c "show ip ospf route"
vtysh -c "show ip ospf interface"
```

Dans le premier affichage, prenez la ligne `N    {s}/32` : le nombre entre crochets est le coût, et
chaque ligne `via` qui la suit est un prochain saut. Le second donne le coût (`Cost`) de chaque
interface, pour refaire la somme.

Pour les choix, regardez vers quelle instance `near_r1` et `near_r3` envoient leurs paquets
(`ip route get {s}`). Pour le router-id, retirez-le un instant sur `near_dns1` (`no ospf router-id` sous
`router ospf`, `end`, `clear ip ospf process`), lisez la première ligne de `show ip ospf`, puis
remettez-le, avec un nouveau `clear ip ospf process`.
""").format(s=s_o), level=3)
            + instructor(tr("""
**Solution.** Coût **{cost}** ; **2** prochains sauts ; **la moins coûteuse au sens d'OSPF** ;
**sinon FRR peut prendre l'adresse du service** (la plus grande adresse de bouclage), la même sur
toutes les instances : router-id dupliqué.

Évaluation : `near_q_cost`, `near_q_hops` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `near_q_nearest`, `near_q_rid` (1 chacun).
""").format(cost=2 * DEFAULT_COST + LOOPBACK_STUB_COST)),
            cheat_answers={"final": cheat_near, "solve_near": cheat_near},
        )
        near_adj = [neighbor_is_full(near_nb['near_r1'], address=unicast('near_dns1')),
                    neighbor_is_full(near_nb['near_r3'], address=unicast('near_dns2'))]
        self.add_grade_element(title=no_tr("near_adj"), max_grade=2, grade_part=part1, grade=sum(near_adj),
                               description=tr("adjacences des instances avec leur routeur"))
        self.add_grade_element(
            title=no_tr("near_rid"), max_grade=2, grade_part=part1,
            grade=sum(int(near_info[m].get('router_id') == str(unicast(m))) for m in ('near_dns1', 'near_dns2')),
            description=tr("router-id des instances = leur adresse unicast"),
        )
        self.add_grade_element(
            title=no_tr("near_r1"), max_grade=3, grade_part=part1,
            grade=3 * int(gws(near_k['near_r1'], host_o) == [str(unicast('near_dns1'))]
                          and near_id['near_r1'] == 'near_dns1'),
            description=tr("near_r1 servi par near_dns1"),
        )
        self.add_grade_element(
            title=no_tr("near_r3"), max_grade=3, grade_part=part1,
            grade=3 * int(gws(near_k['near_r3'], host_o) == [str(unicast('near_dns2'))]
                          and near_id['near_r3'] == 'near_dns2'),
            description=tr("near_r3 servi par near_dns2"),
        )
        self.add_grade_element(
            title=no_tr("near_ecmp"), max_grade=4, grade_part=part1,
            grade=4 * int(gws(near_k['near_r2'], host_o)
                          == sorted([str(addr('near_r1', 'near_l12')), str(addr('near_r3', 'near_l23'))])),
            description=tr("deux prochains sauts de near_r2 vers le service"),
        )
        self.add_grade_element(
            title=no_tr("near_r2"), max_grade=2, grade_part=part1,
            grade=2 * int(near_id['near_r2'] in ('near_dns1', 'near_dns2')),
            description=tr("near_r2 obtient une réponse"),
        )
        self.add_grade_element(title=no_tr("near_q_cost"), max_grade=1, grade_part=part1,
                               grade=int(_int(q1.get('cost')) == int(cheat_near['cost'])),
                               description=tr("coût de la route de near_r2"))
        self.add_grade_element(title=no_tr("near_q_hops"), max_grade=1, grade_part=part1,
                               grade=int(_int(q1.get('hops')) == 2), description=tr("nombre de prochains sauts"))
        self.add_grade_element(title=no_tr("near_q_nearest"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(_norm(q1.get('nearest')) == 'cost'),
                               description=tr("choix de l'instance"))
        self.add_grade_element(title=no_tr("near_q_rid"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(_norm(q1.get('rid')) == 'duplicate'), description=tr("rôle du router-id"))

        # =====================================================================
        # Part 2 — primary and backup instances (prim)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("prim"), tr("Partie 2 — OSPF : principale et secours (site prim)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Instance principale et instance de secours"),
            hash="a282a13aabc8b93b",
            description=tr("""
Les routeurs `prim_r1` et `prim_r2` sont reliés ; l'instance `prim_dns1` est derrière `prim_r1`,
l'instance `prim_dns2` derrière `prim_r2`. Les instances font déjà tourner OSPF avec leur routeur
(router-id = leur adresse unicast) et portent l'adresse du service `{s}/32` sur `lo`, **sans
l'annoncer**.

On veut que **`prim_dns1` reçoive tout le trafic**, `prim_r2` compris, et que `prim_dns2` ne
serve que de secours. Faites annoncer l'adresse du service par chaque instance comme une **route
externe de type 2** (section @@ref:external@@) : métrique **{m1}** sur `prim_dns1`, **{m2}** sur
`prim_dns2`, et rien d'autre que `{s}/32`.

Vérifiez les LSA de type 5 (`show ip ospf database external`), la route de `prim_r2`
(`show ip ospf route`) et quelle instance répond à `prim_r2`.
""").format(s=s_o, m1=d.prim_metric1, m2=d.prim_metric2)
            + hint(tr("""
**Indice 1.** La prefix-list, la route-map et la ligne `redistribute` sont dans la section
@@ref:external@@, avec un exemple pour une instance, et la façon de lire les LSA de type 5 et les routes
`N E2`.
"""))
            + hint(tr("""
**Indice 2.**

- N'ajoutez pas `{s}/32` par une ligne `network`, comme dans la partie 1 : l'adresse deviendrait une
  route interne, préférée à toute route externe, et `prim_r2` irait à l'instance la plus proche.
- Le nom de la route-map doit être le même dans `redistribute connected route-map …` : si elle n'existe
  pas, l'instance n'annonce rien.
- `show ip ospf database external` sur `prim_r2` doit montrer deux LSA, une par instance. Une métrique
  20 que vous n'avez pas demandée est la valeur par défaut : la route-map n'est pas appliquée, ou n'a
  pas de `set metric`.
""").format(s=s_o), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `prim_dns1` :

```
{dns1}
```

et sur `prim_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""").format(dns1="\n".join(_block_lines(ns.solution_prim()['prim_dns1'][0][1])),
                  dns2="\n".join(_block_lines(ns.solution_prim()['prim_dns2'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`prim_r2` voit deux LSA de type 5 pour `{s}/32` ; en E2 seule la métrique externe compte : il
prend celle de `prim_dns1` ({m1} < {m2}), à {fwd} de coût (via `prim_r1`), bien que `prim_dns2` soit
plus proche. En E1, avec la même métrique sur les deux instances, il prendrait `prim_dns2`.

Évaluation : `prim_ext1`, `prim_ext2` (3 chacun : LSA de type 5 de l'instance, E2, bonne
métrique), `prim_only` (2 : aucune autre route externe), `prim_r2` (4 : route E2 de `prim_r2` par
`prim_r1` et réponse de `prim_dns1`), `prim_r1` (1 : `prim_r1` servi par `prim_dns1`).
"""), solution=_solution_texts(ns.solution_prim()), s=s_o, m1=d.prim_metric1, m2=d.prim_metric2,
            fwd=2 * DEFAULT_COST)),
        )
        cheat_prim = {'fwd': str(2 * DEFAULT_COST), 'e1': 'dns2', 'e2': 'external'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site prim"),
            hash="f91c9740c6eb0180",
            description=tr("""
- coût de `prim_r2` jusqu'à l'ASBR `prim_dns1` (`show ip ospf route`, ligne `R`) : @@{fwd:[0-9]+}@@
- avec `metric-type 1` et la **même** métrique sur les deux instances, `prim_r2` serait servi par :
  @@{e1:>prim_dns2>>>dns2|prim_dns1>>>dns1|les deux (ECMP)>>>both|aucune>>>none}@@
- entre deux routes E2, OSPF compare :
  @@{e2:>la métrique externe seule (le coût jusqu'à l'ASBR départage les égalités)>>>external|la métrique externe plus le coût jusqu'à l'ASBR>>>sum|le coût jusqu'à l'ASBR seul>>>internal|le nombre de routeurs traversés>>>hops}@@
""")
            + hint(tr("""
**Indice 1.** Le coût jusqu'à l'ASBR se lit sur `prim_r2`, dans le deuxième tableau de
`show ip ospf route` (*OSPF router routing table*), à la ligne `R` de `prim_dns1`. Les deux choix se
déduisent du tableau des types E1 et E2 de la section @@ref:external@@.
"""))
            + hint(tr("""
**Indice 2.**

- Il y a une ligne `R` par ASBR, désigné par son router-id : l'adresse unicast de l'instance. Ne prenez
  pas la ligne de l'autre instance.
- Pour le premier choix, calculez le coût que `prim_r2` donnerait à chaque instance avec une même
  métrique : le tableau de la section @@ref:external@@ dit ce qu'une route E1 additionne.
- Pour le second, comparez les deux nombres entre crochets de la route `N E2` choisie avec ceux
  qu'aurait la route de l'autre instance.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `prim_r2`, une fois la partie 2 configurée :

```
vtysh -c "show ip ospf route"
```

- Les lignes `R    {id1}` (`prim_dns1`) et `R    {id2}` (`prim_dns2`) donnent, entre crochets, le coût
  jusqu'à chaque ASBR.
- En E1, ajoutez la même métrique à ces deux coûts : la plus petite somme gagne.
- En E2, la ligne `N E2 {s}/32` se lit « coût jusqu'à l'ASBR / métrique ». L'autre instance aurait le
  coût de sa ligne `R` et la métrique {m2}, au lieu de {m1} : voyez lequel des deux nombres a décidé.
""").format(id1=unicast('prim_dns1'), id2=unicast('prim_dns2'), m1=d.prim_metric1,
                  m2=d.prim_metric2, s=s_o), level=3)
            + instructor(tr("""
**Solution.** **{fwd}** ; **`prim_dns2`** (E1 : {dc} + métrique contre {fwd} + métrique) ; **la métrique
externe seule**.

Évaluation : `prim_q_fwd` (1) et, pour l'enseignant seulement, `prim_q_e1`, `prim_q_e2` (1 chacun).
""").format(fwd=2 * DEFAULT_COST, dc=DEFAULT_COST)),
            cheat_answers={"final": cheat_prim, "solve_prim": cheat_prim},
        )
        ext1 = prim_ext.get((host_o, str(unicast('prim_dns1')))) or {}
        ext2 = prim_ext.get((host_o, str(unicast('prim_dns2')))) or {}
        server_ids = {str(unicast('prim_dns1')), str(unicast('prim_dns2'))}
        self.add_grade_element(
            title=no_tr("prim_ext1"), max_grade=3, grade_part=part2,
            grade=3 * int(ext1.get('metric_type') == 2 and ext1.get('metric') == d.prim_metric1),
            description=tr("route externe E2 de prim_dns1"),
        )
        self.add_grade_element(
            title=no_tr("prim_ext2"), max_grade=3, grade_part=part2,
            grade=3 * int(ext2.get('metric_type') == 2 and ext2.get('metric') == d.prim_metric2),
            description=tr("route externe E2 de prim_dns2"),
        )
        self.add_grade_element(
            title=no_tr("prim_only"), max_grade=2, grade_part=part2,
            grade=2 * int(bool(ext1) and bool(ext2)
                          and all(p == host_o for (p, adv) in prim_ext if adv in server_ids)),
            description=tr("seule l'adresse du service est redistribuée"),
        )
        r2_route = prim_or.get(host_o) or {}
        self.add_grade_element(
            title=no_tr("prim_r2"), max_grade=4, grade_part=part2,
            grade=4 * int(r2_route.get('type') == 'E2'
                          and [g for g, _i in r2_route.get('nexthops', [])] == [str(addr('prim_r1', 'prim_l12'))]
                          and prim_id['prim_r2'] == 'prim_dns1'),
            description=tr("prim_r2 servi par prim_dns1"),
        )
        self.add_grade_element(
            title=no_tr("prim_r1"), max_grade=1, grade_part=part2,
            grade=int(gws(prim_k1, host_o) == [str(unicast('prim_dns1'))] and prim_id['prim_r1'] == 'prim_dns1'),
            description=tr("prim_r1 servi par prim_dns1"),
        )
        self.add_grade_element(title=no_tr("prim_q_fwd"), max_grade=1, grade_part=part2,
                               grade=int(_int(q2.get('fwd')) == 2 * DEFAULT_COST),
                               description=tr("coût jusqu'à l'ASBR"))
        self.add_grade_element(title=no_tr("prim_q_e1"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(_norm(q2.get('e1')) == 'dns2'), description=tr("effet d'E1"))
        self.add_grade_element(title=no_tr("prim_q_e2"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(_norm(q2.get('e2')) == 'external'), description=tr("comparaison des E2"))

        # =====================================================================
        # Part 3 — health check (hc)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("hc"), tr("Partie 3 — OSPF : health check (site hc)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Suivre l'état du service"),
            hash="dd29d7d1dbd42982",
            description=tr("""
Les routeurs `hc_r1` et `hc_r2` sont reliés ; l'instance `hc_dns1` est derrière `hc_r1`,
l'instance `hc_dns2` derrière `hc_r2`. Tout est configuré : chaque instance annonce `{s}/32` (sur
`lo`) dans OSPF, `hc_r1` est servi par `hc_dns1` et `hc_r2` par `hc_dns2`.

1. **Le trou noir.** Arrêtez unbound sur `hc_dns1` (`systemctl stop unbound`) : que répond le
   service à `hc_r1` ? Que devient sa route vers `{s}` ? Redémarrez unbound.
2. **Le health check.** Sur `hc_dns1` **et** `hc_dns2`, écrivez le script `{script}` qui,
   **toutes les secondes**, interroge unbound sur l'instance elle-même et retire `{s}/32` de `lo`
   quand il ne répond plus, puis la remet quand il répond de nouveau (section @@ref:health@@). Il
   ne doit pas redémarrer unbound. Faites-le tourner en permanence (service systemd
   `anycast-health`).
3. Recommencez l'expérience du 1 et suivez la bascule depuis `hc_r1` (`ip route get {s}`, `dig`).

**Ce que fait l'évaluation.** Elle **fige** unbound sur `hc_dns1` (`kill -STOP` : le processus
existe mais ne répond plus), attend {down} s, vérifie que `hc_r1` est servi par `hc_dns2`, débloque
unbound puis l'**arrête** sur `hc_dns2`, attend {up} s, vérifie que `hc_r1` est de nouveau servi par
`hc_dns1` et que `hc_r2` l'est aussi, redémarre unbound sur `hc_dns2`, attend {up} s et vérifie que
`hc_r2` est de nouveau servi par `hc_dns2`.
""").format(s=s_o, script=HEALTH_SCRIPT, down=HC_DOWN_WAIT, up=HC_UP_WAIT)
            + hint(tr("""
**Indice 1.** Le squelette du script, l'unité systemd et la liste des précautions sont dans la section
@@ref:health@@ ; il reste à écrire les deux branches du `if`.
"""))
            + hint(tr("""
**Indice 2.**

- Essayez les deux branches à la main avant d'écrire le script. Ajouter une adresse déjà présente échoue
  (`Error: ipv4: Address already assigned.`) : cherchez-la d'abord dans `ip -o addr show dev lo`.
- L'oubli courant est `chmod 755` : `systemctl enable --now anycast-health` affiche alors
  `WARNING:systemctl:simple start not active`, et `systemctl status anycast-health` montre `failed`.
- Pour tester, sur `hc_dns1` : `systemctl stop unbound`, et une ou deux secondes après
  `ip -br addr show dev lo` ne montre plus l'adresse du service ; elle revient après
  `systemctl start unbound`. Refaites l'essai avec `pkill -STOP -x unbound`, puis
  `pkill -CONT -x unbound`.
- Le script va sur les **deux** instances : l'évaluation les met en panne l'une après l'autre.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `hc_dns1` **et** sur `hc_dns2`, dans `{script}` :

```
#!/bin/sh
{body}
```

dans `{unit}` :

```
{service}
```

puis dans le shell :

```
{start}
```
""").format(script=HEALTH_SCRIPT, body=ns.health_script().split("\n", 2)[2].rstrip(),
                  unit=HEALTH_UNIT, service=ns.health_unit().rstrip(),
                  start=ns.solution_hc()['hc_dns1'][2][1]), level=3)
            + instructor(_by_language(tr("""
**Solution.** Sur les deux instances :

{solution}

Unbound arrêté : `dig` depuis `hc_r1` affiche
`communications error to {s}#53: connection refused` (le noyau de `hc_dns1` refuse le port 53),
puis `no servers could be reached` ; `hc_r1` garde sa route vers `hc_dns1`, qui annonce toujours
l'adresse : c'est un trou noir pour toute sa zone d'attraction. Un unbound figé (`kill -STOP`)
donnerait `timed out`. Avec le health check, l'adresse disparaît de `lo`, ospfd retire le lien de
sa LSA de routeur, et `hc_r1` passe par `hc_r2` vers `hc_dns2` en moins de 2 s (1,7 s mesurées avec
unbound arrêté ; figé, unbound n'est vu qu'à la fin du délai de `dig` : l'adresse disparaît au bout
de 1,8 s environ).

Évaluation : `hc_withdraw1` (3 : `hc_r1` passe par `hc_r2` quand unbound est figé sur `hc_dns1`),
`hc_failover1` (2 : `hc_r1` servi alors par `hc_dns2`), `hc_return1` (2 : retour vers `hc_dns1`
une fois débloqué), `hc_withdraw2` (3 : `hc_r2` passe par `hc_r1` quand unbound est arrêté sur
`hc_dns2`), `hc_failover2` (2), `hc_return2` (2) ; les retours ne comptent qu'après la bascule
correspondante.
"""), solution=_solution_texts(lambda lang: {'hc_dns1': ns.solution_hc(lang)['hc_dns1']}), s=s_o)),
        )
        cheat_hc = {'anycast': 'flapping', 'frozen': 'query', 'lsa': '5'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Le health check"),
            hash="8876c6aa336a510c",
            description=tr("""
- le script ne doit pas interroger l'adresse du service parce que :
  @@{anycast:>une fois l'adresse retirée, la requête atteint une autre instance qui répond : le script remet l'adresse et l'annonce oscille>>>flapping|unbound n'écoute pas sur cette adresse>>>listen|la requête serait refusée par access-control>>>refused|ce serait plus lent>>>slow}@@
- un unbound figé (processus présent qui ne répond plus) est détecté par :
  @@{frozen:>une vraie requête DNS avec un délai d'attente>>>query|systemctl is-active unbound>>>active|pidof unbound>>>pidof|ss -lun>>>ss}@@
- délai minimal (en secondes) entre deux émissions d'une même LSA par OSPF : @@{lsa:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les trois réponses sont dans la section @@ref:health@@ : les deux premières dans la liste
qui suit le script, la dernière dans le paragraphe sur le délai de bascule. `show ip ospf` sur un
routeur donne aussi ce délai.
"""))
            + hint(tr("""
**Indice 2.**

- Pour la première question, jouez le script à la main sur `hc_dns1`, avec l'adresse du service à la
  place de `127.0.0.1` : adresse retirée de `lo`, qui reçoit la requête, et que fait le script au tour
  suivant ?
- Pour la deuxième, figez unbound et essayez les quatre moyens proposés : un moyen dont le résultat ne
  change pas ne détecte rien.
- Pour la dernière, `show ip ospf` compte en millisecondes (`msecs`) : convertissez.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `hc_dns1`, arrêtez d'abord votre script s'il tourne
(`systemctl stop anycast-health`). L'adresse du service retirée, quelques secondes après, qui répond ?
La dernière ligne remet l'adresse :

```
ip addr del {s}/32 dev lo
sleep 8
dig +time=1 +tries=1 @{s} id.server CH TXT +short
ip addr add {s}/32 dev lo
```

Unbound figé, puis débloqué par la dernière ligne :

```
pkill -STOP -x unbound
systemctl is-active unbound
pidof unbound
ss -lun
dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT
pkill -CONT -x unbound
```

Le délai d'OSPF est à la ligne `LSA minimum interval` de `vtysh -c "show ip ospf"`. Relancez ensuite le
script (`systemctl start anycast-health`).
""").format(s=s_o), level=3)
            + instructor(tr("""
**Solution.** L'annonce oscillerait ; **une vraie requête DNS** ; **5** s (*MinLSInterval*).

Évaluation : `hc_q_lsa` (1) et, pour l'enseignant seulement, `hc_q_anycast`, `hc_q_frozen` (1 chacun).
""")),
            cheat_answers={"final": cheat_hc, "solve_hc": cheat_hc},
        )
        via_r2 = [str(addr('hc_r2', 'hc_l12'))]
        via_r1 = [str(addr('hc_r1', 'hc_l12'))]
        withdraw1 = gws(hc_k3, host_o) == via_r2
        withdraw2 = gws(hc_k5['hc_r2'], host_o) == via_r1
        self.add_grade_element(title=no_tr("hc_withdraw1"), max_grade=3, grade_part=part3, grade=3 * int(withdraw1),
                               description=tr("annonce retirée par hc_dns1 (unbound figé)"))
        self.add_grade_element(title=no_tr("hc_failover1"), max_grade=2, grade_part=part3,
                               grade=2 * int(hc_id3 == 'hc_dns2'), description=tr("hc_r1 servi par hc_dns2"))
        self.add_grade_element(
            title=no_tr("hc_return1"), max_grade=2, grade_part=part3,
            grade=2 * int(withdraw1 and gws(hc_k5['hc_r1'], host_o) == [str(unicast('hc_dns1'))]
                          and hc_id5['hc_r1'] == 'hc_dns1'),
            description=tr("retour vers hc_dns1"),
        )
        self.add_grade_element(title=no_tr("hc_withdraw2"), max_grade=3, grade_part=part3, grade=3 * int(withdraw2),
                               description=tr("annonce retirée par hc_dns2 (unbound arrêté)"))
        self.add_grade_element(title=no_tr("hc_failover2"), max_grade=2, grade_part=part3,
                               grade=2 * int(hc_id5['hc_r2'] == 'hc_dns1'), description=tr("hc_r2 servi par hc_dns1"))
        self.add_grade_element(
            title=no_tr("hc_return2"), max_grade=2, grade_part=part3,
            grade=2 * int(withdraw2 and gws(hc_k7, host_o) == [str(unicast('hc_dns2'))] and hc_id7 == 'hc_dns2'),
            description=tr("retour vers hc_dns2"),
        )
        self.add_grade_element(title=no_tr("hc_q_lsa"), max_grade=1, grade_part=part3,
                               grade=int(_int(q3.get('lsa')) == 5), description=tr("MinLSInterval"))
        self.add_grade_element(title=no_tr("hc_q_anycast"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                               grade=int(_norm(q3.get('anycast')) == 'flapping'),
                               description=tr("pourquoi ne pas interroger l'adresse du service"))
        self.add_grade_element(title=no_tr("hc_q_frozen"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                               grade=int(_norm(q3.get('frozen')) == 'query'),
                               description=tr("détection d'un processus figé"))

        # =====================================================================
        # Part 4 — OSPF troubleshooting (ofix)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("ofix"), tr("Partie 4 — OSPF : dépannage (site ofix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Dépannage d'un service anycast dans OSPF"),
            hash="9a351b87219b84f3",
            description=tr("""
Le site `ofix` reprend le plan du site `near` : les routeurs `ofix_r1`, `ofix_r2` et `ofix_r3` en
ligne, l'instance `ofix_dns1` derrière `ofix_r1`, l'instance `ofix_dns2` derrière `ofix_r3`, qui
annoncent toutes deux `{s}/32` dans OSPF. Le résultat attendu : `ofix_r1` servi par `ofix_dns1`,
`ofix_r3` par `ofix_dns2`, et `ofix_r2` avec une route à deux prochains sauts vers les deux
instances.

Ce site a été livré avec **quatre pannes**. Trouvez-les et corrigez-les sans changer le plan
(section @@ref:diagnostic@@) : interrogez le service depuis chaque routeur, lisez les routes
(`show ip ospf route`, `show ip ospf database router`), les adresses de `lo`, les router-id, la
configuration d'unbound, les paquets (`tcpdump`) et le journal `/var/log/frr/frr.log`.
""").format(s=s_o)
            + hint(tr("""
**Indice 1.** Partez du tableau des symptômes à la fin de la section @@ref:diagnostic@@ : une ligne par
symptôme, avec ses causes possibles. Les sections @@ref:service@@ et @@ref:router-id@@ décrivent deux
des pièges d'une instance.
"""))
            + hint(tr("""
**Indice 2.**

- Commencez par les deux commandes qui décrivent une machine, sur les cinq machines du site :
  `ip -br addr show dev lo` et la première ligne de `show ip ospf`. Comparez avec le plan d'adressage :
  ce qu'un routeur ne doit pas avoir, ce que chaque instance doit avoir en propre, ce qu'elles ont en
  commun.
- `dig` distingue deux échecs : `connection refused`, le paquet est arrivé sur une machine où rien
  n'écoute (suivez-le avec `ip route get {s}` de routeur en routeur) ; `timed out`, aucune réponse
  acceptable : lancez `tcpdump -ni eth0 port 53` sur l'instance et lisez les **deux** adresses de chaque
  ligne.
- Une panne en cache une autre : après chaque correction, attendez une dizaine de secondes et refaites
  `dig` depuis les trois routeurs.
- Un router-id corrigé ne sert qu'après `clear ip ospf process` sur l'instance.
""").format(s=s_o), level=2)
            + hint(tr("""
**Indice 3.** Mettez chaque machine dans l'état attendu, qu'elle soit en panne ou non.

Sur un **routeur**, `lo` ne porte que `127.0.0.1` et son adresse de bouclage. S'il porte aussi celle du
service, dans `vtysh` : `no network {s}/32 area 0` sous `router ospf` ; puis dans le shell :
`ip addr del {s}/32 dev lo`.

Sur une **instance**, `lo` porte `{s}/32` et aucune autre adresse que `127.0.0.1` : `ip addr del` pour
l'intruse, `ip addr add {s}/32 dev lo` pour celle qui manque.

Dans `/etc/unbound/unbound.conf` de chaque instance, le début de la section `server:` ; puis
`systemctl restart unbound` :

```
server:
    interface: 0.0.0.0
    interface-automatic: yes
```

OSPF de `ofix_dns1`, dans `vtysh`, après `configure terminal` :

```
{dns1}
```

et de `ofix_dns2` :

```
{dns2}
```

Toute autre ligne `network` se retire avec `no`. Terminez sur chaque instance par `end`, `write` et
`clear ip ospf process`.
""").format(s=s_o, dns1="\n".join(_block_lines(ns.ospf_server_lines('ofix_dns1', announce=s_o))),
                  dns2="\n".join(_block_lines(ns.ospf_server_lines('ofix_dns2', announce=s_o)))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les pannes : router-id `{s}` (l'adresse du service) sur les deux instances, qui écrasent sans fin
leurs LSA de routeur ; unbound de `ofix_dns2` sans `interface-automatic` (ses réponses partent de
son adresse unicast : `dig` depuis `ofix_r3` finit en `timed out`, `tcpdump` montre la réponse) ;
une copie de `{s}/32` sur `lo` de `ofix_r2`, annoncée (une
instance sans service : `ofix_r2` et ses voisins la choisissent) ; `{typo}` au lieu de `{s}` sur
`ofix_dns1`.

Évaluation : `ofix_rid` (4 : 2 par instance, router-id = adresse unicast), `ofix_address` (3 :
`ofix_dns1` parmi les prochains sauts de `ofix_r1`), `ofix_r1` (2 : `ofix_r1` servi par `ofix_dns1`
seule), `ofix_source` (4 : `ofix_r3` servi par `ofix_dns2`), `ofix_rogue` (3 : `ofix_r2` n'est plus une
instance, route à deux prochains sauts).
"""), solution=_solution_texts(ns.solution_ofix()), s=s_o, typo=ns.typo)),
        )
        cheat_ofix = {'flap': 'rid', 'missing': 'address', 'r3': 'source', 'r2': 'rogue'}
        causes = ("router-id dupliqué>>>rid|adresse du service mal saisie>>>address|réponses envoyées depuis "
                  "l'adresse unicast>>>source|instance parasite sans service>>>rogue|aires OSPF différentes>>>area|"
                  "MTU différentes>>>mtu")
        causes_en = ("duplicate router-id>>>rid|mistyped service address>>>address|answers sent from the unicast "
                     "address>>>source|rogue instance without the service>>>rogue|different OSPF areas>>>area|"
                     "different MTUs>>>mtu")
        causes_de = ("doppelte Router-ID>>>rid|falsch eingegebene Dienstadresse>>>address|Antworten von der "
                     "Unicast-Adresse aus gesendet>>>source|unerwünschte Instanz ohne Dienst>>>rogue|"
                     "unterschiedliche OSPF-Areas>>>area|unterschiedliche MTUs>>>mtu")
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Les causes des pannes"),
            hash="4493f7fc4cdc6408",
            description=_by_language(tr("""
- cause des routes vers le service qui changent sans cesse : @@{{flap:>{causes}}}@@
- cause de l'absence de `ofix_dns1` parmi les instances : @@{{missing:>{causes}}}@@
- une fois `ofix_r3` routé vers `ofix_dns2`, cause de ses requêtes sans réponse alors que `tcpdump`
  montre les réponses : @@{{r3:>{causes}}}@@
- cause des requêtes sans réponse depuis `ofix_r2` : @@{{r2:>{causes}}}@@
"""), causes={'fr': causes, 'en': causes_en, 'de': causes_de})
            + hint(tr("""
**Indice 1.** Le tableau des symptômes de la section @@ref:diagnostic@@ relie chaque symptôme à ses
causes ; les sections @@ref:router-id@@ et @@ref:service@@ donnent le détail. Chaque cause correspond à
l'une de vos corrections de la partie 4.
"""))
            + hint(tr("""
**Indice 2.**

- Pour chaque correction, notez la machine touchée et ce qui a changé aussitôt après : la route d'un
  routeur, ou la réponse à `dig`. Le symptôme qui a disparu désigne la cause.
- Il y a quatre symptômes et quatre corrections : une même cause ne sert pas deux fois.
- Les deux causes qui restent toucheraient l'adjacence elle-même : regardez l'état des voisins
  (`show ip ospf neighbor`) sur `ofix_r1` et `ofix_r3`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Une observation par symptôme, à faire avant d'en corriger la cause.

Les routes qui changent, sur `ofix_r1` : à qui appartient la LSA, et de quelle machine viennent les
adresses d'interface (`Router Interface address`) d'une lecture à l'autre ?

```
vtysh -c "show ip ospf database router {s}"
sleep 4
vtysh -c "show ip ospf database router {s}"
```

L'absence de `ofix_dns1`, sur `ofix_dns1` : comparez à l'adresse du service de l'énoncé.

```
ip -br addr show dev lo
```

Les réponses que `ofix_r3` n'accepte pas, une fois ses requêtes routées vers `ofix_dns2` : sur
`ofix_dns2`, pendant un `dig` lancé depuis `ofix_r3`, comparez l'adresse interrogée et celle qui répond.

```
tcpdump -ni eth0 port 53
```

L'échec depuis `ofix_r2`, sur `ofix_r2` : quelle machine reçoit la requête ?

```
ip route get {s}
```
""").format(s=s_o), level=3)
            + instructor(tr("""
**Solution.** Router-id dupliqué ; adresse du service mal saisie ; réponses envoyées depuis
l'adresse unicast ; instance parasite sans service.

Évaluation, pour l'enseignant seulement : `ofix_q_flap`, `ofix_q_missing`, `ofix_q_r3`, `ofix_q_r2` (1
chacun).
""")),
            cheat_answers={"final": cheat_ofix, "solve_ofix": cheat_ofix},
        )
        self.add_grade_element(
            title=no_tr("ofix_rid"), max_grade=4, grade_part=part4,
            grade=2 * sum(int(ofix_info[m].get('router_id') == str(unicast(m))) for m in ('ofix_dns1', 'ofix_dns2')),
            description=tr("router-id des instances"),
        )
        r1_gws = gws(ofix_k['ofix_r1'], host_o)
        self.add_grade_element(
            title=no_tr("ofix_address"), max_grade=3, grade_part=part4,
            grade=3 * int(str(unicast('ofix_dns1')) in r1_gws), description=tr("ofix_dns1 annonce l'adresse du service"),
        )
        self.add_grade_element(
            title=no_tr("ofix_r1"), max_grade=2, grade_part=part4,
            grade=2 * int(r1_gws == [str(unicast('ofix_dns1'))] and ofix_id['ofix_r1'] == 'ofix_dns1'),
            description=tr("ofix_r1 servi par ofix_dns1"),
        )
        self.add_grade_element(
            title=no_tr("ofix_source"), max_grade=4, grade_part=part4,
            grade=4 * int(ofix_id['ofix_r3'] == 'ofix_dns2'), description=tr("ofix_r3 servi par ofix_dns2"),
        )
        self.add_grade_element(
            title=no_tr("ofix_rogue"), max_grade=3, grade_part=part4,
            grade=3 * int(gws(ofix_k['ofix_r2'], host_o)
                          == sorted([str(addr('ofix_r1', 'ofix_l12')), str(addr('ofix_r3', 'ofix_l23'))])),
            description=tr("ofix_r2 n'est plus une instance"),
        )
        for key, title_key, text in (('flap', 'ofix_q_flap', tr("cause des routes instables")),
                                     ('missing', 'ofix_q_missing', tr("cause de l'absence de ofix_dns1")),
                                     ('r3', 'ofix_q_r3', tr("cause de l'échec depuis ofix_r3")),
                                     ('r2', 'ofix_q_r2', tr("cause de l'échec depuis ofix_r2"))):
            self.add_grade_element(title=no_tr(title_key), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                                   grade=int(_norm(q4.get(key)) == cheat_ofix[key]), description=text)

        # =====================================================================
        # Part 5 — BGP: one prefix from two sites (bgp)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("bgp"), tr("Partie 5 — BGP : un préfixe, deux sites (site bgp)"))
        peer_a, peer_b = addr('bgp_ispa', 'bgp_ld1'), addr('bgp_ispb', 'bgp_ld2')
        self.question_dummy(
            section=self.section(0),
            title=tr("Anycast entre domaines : BGP"),
            hash="47692e5f94a512ae",
            description=tr("""
Deux opérateurs sont reliés : A (AS 65010, routeur `bgp_ispa`, client `bgp_ca`) et B (AS 65020,
routeur `bgp_ispb`, client `bgp_cb`). L'opérateur du service (AS **{asn}**) a une instance chez
chacun : `bgp_dns1` reliée à `bgp_ispa` ({peer_a}), `bgp_dns2` reliée à `bgp_ispb` ({peer_b}).
Chaque instance porte `{s}/32` sur `lo` et a une route par défaut vers son opérateur. Les
opérateurs sont configurés pour une session BGP avec l'instance qu'ils relient, et n'acceptent de
l'AS {asn} que des préfixes de longueur **24 au plus**.

Sur `bgp_dns1` et `bgp_dns2` (section @@ref:bgp@@) : annoncez le préfixe anycast **`{prefix}`**
(et lui seul) à l'opérateur en BGP, avec la route `blackhole` dont `network` a besoin, une
route-map de sortie, et une route-map d'entrée qui refuse tout. Vérifiez ensuite quelle instance
répond à `bgp_ca` et à `bgp_cb` (`dig @{s} id.server CH TXT +short`).
""").format(asn=d.asn, peer_a=peer_a, peer_b=peer_b, s=s_b, prefix=prefix)
            + hint(tr("""
**Indice 1.** Ce qu'il faut à une annonce (une route, une politique, un préfixe assez court) est dans
la liste de la section @@ref:bgp@@ ; la configuration complète d'une instance est l'exemple BGP de la
section @@ref:frr@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp summary` : `(Policy)` dans une des deux dernières colonnes de nombres (`State/PfxRcd`,
  `PfxSnt`) veut dire qu'aucune route-map n'est attachée dans ce sens. Attachez-les sous
  `address-family ipv4 unicast`.
- `show bgp ipv4 unicast` : la ligne de `{prefix}` doit commencer par `*>`. Sans ces signes, la route
  `blackhole` manque ou n'est pas exactement ce préfixe.
- Les deux instances n'ont ni le même voisin ni le même AS voisin : `bgp_dns2` parle à B, AS {b}.
- `show bgp ipv4 unicast neighbors X advertised-routes` doit montrer un seul préfixe. Une route-map
  modifiée n'agit qu'au bout de quelques secondes.
""").format(prefix=prefix, b=ISP_AS['ispb']), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bgp_dns1` :

```
{dns1}
```

et sur `bgp_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""").format(dns1="\n".join(_block_lines(ns.solution_bgp()['bgp_dns1'][0][1])),
                  dns2="\n".join(_block_lines(ns.solution_bgp()['bgp_dns2'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Chaque opérateur reçoit deux chemins pour `{prefix}` : `{asn}` (son instance, le plus court) et
`650x0 {asn}` (par l'autre opérateur). `bgp_ca` est servi par `bgp_dns1`, `bgp_cb` par `bgp_dns2`.

Évaluation : `bgp_sessions` (2 : session de chaque instance établie), `bgp_ispa`, `bgp_ispb` (3
chacun : meilleur chemin de l'opérateur = son instance), `bgp_second` (2 : chaque opérateur a aussi
le chemin par l'autre), `bgp_only` (2 : les instances n'annoncent que `{prefix}`), `bgp_ca`, `bgp_cb`
(3 chacun : réponse de l'instance voisine).
"""), solution=_solution_texts(ns.solution_bgp()), prefix=prefix, asn=d.asn)),
        )
        cheat_bgp = {'aspath': f"65020 {d.asn}", 'length': 'filter', 'loop': 'loop'}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site bgp"),
            hash="b7671bce68250520",
            description=tr("""
- chemin d'AS du **second** chemin de l'opérateur A vers le préfixe anycast (celui qui passe par
  B ; les AS séparés par des espaces) : @@{aspath:[0-9 ]+}@@
- on annonce un /24 plutôt que le /32 du service parce que :
  @@{length:>les opérateurs filtrent les préfixes plus longs qu'un /24>>>filter|BGP ne sait pas annoncer un /32>>>cannot|cela économise des adresses>>>save|BGP agrège tout seul les /32>>>aggregate}@@
- même sans filtre en entrée, `bgp_dns1` n'apprendrait jamais la route annoncée par `bgp_dns2`
  parce que :
  @@{loop:>son propre AS figure dans le chemin d'AS : détection de boucle>>>loop|l'opérateur A la filtre>>>isp|ebgp-requires-policy l'en empêche>>>policy|les deux instances ont le même router-id>>>rid}@@
""")
            + hint(tr("""
**Indice 1.** Le chemin d'AS se déduit : la fin de la section @@ref:te@@ dit ce qu'un routeur ajoute au
chemin quand il annonce une route à un voisin eBGP. Les deux choix sont expliqués dans la liste de la
section @@ref:bgp@@.
"""))
            + hint(tr("""
**Indice 2.**

- `bgp_ispa` n'a pas de terminal : suivez l'annonce de `bgp_dns2` sur le schéma, d'un AS à l'autre
  jusqu'à A, et écrivez le chemin au fur et à mesure.
- Un chemin d'AS se lit de gauche à droite, du voisin qui a donné la route jusqu'à l'AS d'origine.
- Pour la dernière question, faites le même exercice jusqu'à `bgp_dns1` et regardez ce que la route
  porte à son arrivée ; la section @@ref:bgp@@ dit ce qu'un routeur en fait.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `bgp_dns2`, le point de départ :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

`Local`, à la place du chemin, veut dire que la route n'a encore traversé aucun AS. Appliquez ensuite la
règle à chaque passage : `bgp_dns2` (AS {asn}) annonce à B, puis B (son numéro est dans l'énoncé de la
partie) annonce à A ; chacun écrit son AS **devant** ce qu'il a reçu. A garde le chemin tel qu'il l'a
reçu.

Pour le /24, relisez ce que l'énoncé de la partie 5 dit de ce que les opérateurs acceptent.
""").format(peer=addr('bgp_ispb', 'bgp_ld2'), asn=d.asn), level=3)
            + instructor(tr("""
**Solution.** **`65020 {asn}`** ; les opérateurs filtrent les préfixes plus longs qu'un /24 ;
détection de boucle (l'AS {asn} est dans le chemin).

Évaluation : `bgp_q_aspath` (1) et, pour l'enseignant seulement, `bgp_q_length`, `bgp_q_loop` (1
chacun).
""").format(asn=d.asn)),
            cheat_answers={"final": cheat_bgp, "solve_bgp": cheat_bgp},
        )
        sessions = [bool(((bgp_sum['bgp_ispa'].get('peers') or {}).get(str(unicast('bgp_dns1'))) or {})
                         .get('established')),
                    bool(((bgp_sum['bgp_ispb'].get('peers') or {}).get(str(unicast('bgp_dns2'))) or {})
                         .get('established'))]
        self.add_grade_element(title=no_tr("bgp_sessions"), max_grade=2, grade_part=part5, grade=sum(sessions),
                               description=tr("sessions BGP des instances établies"))
        best_a = bgp_best_path(bgp_rt['bgp_ispa'], prefix)
        best_b = bgp_best_path(bgp_rt['bgp_ispb'], prefix)
        self.add_grade_element(
            title=no_tr("bgp_ispa"), max_grade=3, grade_part=part5,
            grade=3 * int(best_a.get('as_list') == [d.asn] and best_a.get('peer') == str(unicast('bgp_dns1'))),
            description=tr("l'opérateur A passe par bgp_dns1"),
        )
        self.add_grade_element(
            title=no_tr("bgp_ispb"), max_grade=3, grade_part=part5,
            grade=3 * int(best_b.get('as_list') == [d.asn] and best_b.get('peer') == str(unicast('bgp_dns2'))),
            description=tr("l'opérateur B passe par bgp_dns2"),
        )
        second = [any(p['as_list'] == [65020, d.asn] and p['valid'] for p in bgp_paths(bgp_rt['bgp_ispa'], prefix)),
                  any(p['as_list'] == [65010, d.asn] and p['valid'] for p in bgp_paths(bgp_rt['bgp_ispb'], prefix))]
        self.add_grade_element(title=no_tr("bgp_second"), max_grade=2, grade_part=part5, grade=2 * int(all(second)),
                               description=tr("chaque opérateur connaît aussi l'autre instance"))
        self.add_grade_element(
            title=no_tr("bgp_only"), max_grade=2, grade_part=part5,
            grade=2 * int(all(set(bgp_adv[m]) == {str(prefix)} for m in ('bgp_dns1', 'bgp_dns2'))),
            description=tr("seul le préfixe anycast est annoncé"),
        )
        self.add_grade_element(title=no_tr("bgp_ca"), max_grade=3, grade_part=part5,
                               grade=3 * int(bgp_id['bgp_ca'] == 'bgp_dns1'), description=tr("bgp_ca servi par bgp_dns1"))
        self.add_grade_element(title=no_tr("bgp_cb"), max_grade=3, grade_part=part5,
                               grade=3 * int(bgp_id['bgp_cb'] == 'bgp_dns2'), description=tr("bgp_cb servi par bgp_dns2"))
        self.add_grade_element(title=no_tr("bgp_q_aspath"), max_grade=1, grade_part=part5,
                               grade=int(_norm(q5.get('aspath')) == cheat_bgp['aspath']),
                               description=tr("chemin d'AS du second chemin"))
        self.add_grade_element(title=no_tr("bgp_q_length"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(_norm(q5.get('length')) == 'filter'), description=tr("pourquoi un /24"))
        self.add_grade_element(title=no_tr("bgp_q_loop"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(_norm(q5.get('loop')) == 'loop'), description=tr("détection de boucle"))

        # =====================================================================
        # Part 6 — BGP traffic engineering (te)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("te"), tr("Partie 6 — BGP : ingénierie du trafic (site te)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Site de secours et nœud local"),
            hash="2b70509e20d64a9d",
            description=tr("""
Trois opérateurs sont reliés deux à deux : A (AS 65010, `te_ispa`), B (AS 65020, `te_ispb`, client
`te_cb`) et C (AS 65030, `te_ispc`, client `te_cc`). L'opérateur du service (AS {asn}) a une
instance chez chacun : `te_dns1` chez A, `te_dns2` chez B, `te_dns3` chez C. Les trois annoncent
déjà `{prefix}` de la même façon (route-map de sortie `TO-ISP`) : `te_cb` est servi par
`te_dns2`, et la route de `te_dns3` se propage chez A et B.

On veut que (section @@ref:te@@) :

1. `te_dns2` soit un site de **secours** : ajoutez **trois fois** l'AS {asn} au chemin d'AS de ses
   annonces. `te_cb` doit alors être servi par `te_dns1`, et B garder le chemin par `te_dns2`.
2. `te_dns3` soit un **nœud local** de C : ses annonces portent la communauté `no-export`. C et ses
   clients l'utilisent, mais A et B ne doivent plus apprendre de chemin par C.

Les routeurs des opérateurs n'ont pas de terminal : observez depuis les clients (`dig`,
`traceroute -n {s}`) et sur les instances (`show bgp ipv4 unicast neighbors X advertised-routes`).
""").format(asn=d.asn, prefix=prefix, s=s_b)
            + hint(tr("""
**Indice 1.** Les deux lignes à ajouter (`set as-path prepend`, `set community`) sont dans la section
@@ref:te@@, avec la commande qui montre ce qu'une instance annonce vraiment.
"""))
            + hint(tr("""
**Indice 2.**

- Rouvrez l'entrée existante, `route-map TO-ISP permit 10`, et ajoutez-y une ligne `set` : son `match`
  reste. Rien d'autre ne change, ni la session ni `network`.
- Le changement met environ 5 s à partir (section @@ref:te@@) : répétez `dig` depuis `te_cb` avant de
  conclure.
- `advertised-routes` seul ne montre pas la différence. Avec `detail`, la ligne des AS apparaît sur
  `te_dns2`, et la ligne `Community:` sur `te_dns3`.
- `traceroute -n` depuis `te_cb` doit compter un routeur de plus qu'avant : le trafic passe maintenant
  par A.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `te_dns2` :

```
{dns2}
```

et sur `te_dns3` :

```
{dns3}
```

Terminez par `end` et `write`, puis attendez quelques secondes.
""").format(dns2="\n".join(_block_lines(ns.solution_te()['te_dns2'][0][1])),
                  dns3="\n".join(_block_lines(ns.solution_te()['te_dns3'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

B reçoit `{asn} {asn} {asn} {asn}` de `te_dns2` (quatre AS : les trois de la route-map, plus
celui que `te_dns2` met en tête en annonçant la route à un voisin eBGP ;
`show bgp ipv4 unicast neighbors {peer} advertised-routes detail` sur `te_dns2` montre les trois
premiers) contre `65010 {asn}` par A : il passe par A.
C n'annonce plus la route de `te_dns3` (marquée `no-export`) à A ni à B, mais l'utilise lui-même :
`te_cc` est servi par `te_dns3`. Sans le `no-export`, B aurait deux chemins de deux AS (par A et
par C) départagés par le router-id.

Évaluation : `te_prepend` (3 : B garde le chemin de `te_dns2`, avec au moins trois répétitions de
l'AS), `te_cb` (4 : meilleur chemin de B par A et `te_cb` servi par `te_dns1`), `te_noexport` (3 : la
route de `te_dns3` porte `no-export` chez C), `te_contained` (3 : ni A ni B n'a de chemin par C),
`te_cc` (3 : `te_cc` servi par `te_dns3`, avec `no-export`).
"""), solution=_solution_texts(ns.solution_te()), asn=d.asn, peer=addr('te_ispb', 'te_ld2'))),
        )
        cheat_te = {'aspath': " ".join([str(d.asn)] * 4), 'noexport': 'local', 'tie': 'tie'}
        q6 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site te"),
            hash="97714934ff34a77c",
            description=tr("""
- chemin d'AS de la route que `te_ispb` reçoit de `te_dns2` (les AS séparés par des espaces ;
  `te_ispb` n'a pas de terminal : déduisez-le des annonces de `te_dns2`, section @@ref:te@@) :
  @@{aspath:[0-9 ]+}@@
- un opérateur qui reçoit une route marquée `no-export` :
  @@{noexport:>l'utilise et la diffuse dans son AS, mais ne l'annonce à aucun pair eBGP>>>local|la rejette>>>reject|ne l'annonce qu'à ses clients>>>customers|l'annonce avec une préférence basse>>>lowpref}@@
- un seul ajout de l'AS ne suffit pas toujours à faire de `te_dns2` un secours parce que :
  @@{tie:>à longueur de chemin égale, d'autres critères départagent et peuvent garder te_dns2>>>tie|un prepend unique est ignoré>>>ignored|il faut répéter un autre AS que le sien>>>other|il faut un prepend par opérateur>>>each}@@
""")
            + hint(tr("""
**Indice 1.** Le chemin d'AS se lit sur `te_dns2`, dans `advertised-routes detail`, puis se complète
avec la règle donnée à la fin de la section @@ref:te@@. Les deux choix sont dans la même section : les
communautés bien connues, et l'allongement du chemin.
"""))
            + hint(tr("""
**Indice 2.**

- Sans `detail`, la colonne `Path` de `te_dns2` est vide : ce n'est pas une erreur de votre route-map.
- `te_dns2` affiche ce que sa route-map a produit, pas ce que `te_ispb` reçoit : il reste une étape, à
  l'envoi.
- Pour la dernière question, écrivez les deux chemins que B aurait avec **un seul** ajout, celui de
  `te_dns2` et celui qui passe par A, et comptez leurs AS.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `te_dns2`, une fois la partie 6 configurée :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

La ligne d'AS est sous `Advertised to non peer-group peers:` et l'adresse du voisin. Recopiez-la, puis
ajoutez **devant** l'AS que `te_dns2` met lui-même en annonçant la route à un voisin eBGP ; séparez les
AS par des espaces.

Pour la dernière question, refaites ce compte avec un seul ajout dans la route-map, comparez avec le
nombre d'AS du chemin par A, et cherchez dans la section @@ref:bgp@@ ce que BGP compare, et dans quel
ordre.
""").format(peer=addr('te_ispb', 'te_ld2')), level=3)
            + instructor(tr("""
**Solution.** **`{aspath}`** (les trois ajouts et l'AS que `te_dns2` ajoute à l'envoi) ; elle est utilisée et diffusée dans l'AS mais annoncée à aucun pair
eBGP ; à longueur égale, d'autres critères départagent.

Évaluation : `te_q_aspath` (1) et, pour l'enseignant seulement, `te_q_noexport`, `te_q_tie` (1
chacun).
""").format(aspath=cheat_te['aspath'])),
            cheat_answers={"final": cheat_te, "solve_te": cheat_te},
        )
        dns2_paths = bgp_paths(te_rt['te_ispb'], prefix, peer=str(unicast('te_dns2')))
        prepended = any(len(p['as_list']) >= 4 and set(p['as_list']) == {d.asn} for p in dns2_paths)
        self.add_grade_element(title=no_tr("te_prepend"), max_grade=3, grade_part=part6, grade=3 * int(prepended),
                               description=tr("te_dns2 annonce un chemin allongé"))
        best_tb = bgp_best_path(te_rt['te_ispb'], prefix)
        self.add_grade_element(
            title=no_tr("te_cb"), max_grade=4, grade_part=part6,
            grade=4 * int(prepended and best_tb.get('as_list') == [65010, d.asn] and te_id['te_cb'] == 'te_dns1'),
            description=tr("te_cb servi par te_dns1"),
        )
        dns3_paths = [p for p in te_pfx_c['paths'] if p.get('peer') == str(unicast('te_dns3'))]
        noexport = any(any(c.replace('-', '').replace('_', '').lower() in ('noexport', '65535:65281')
                           for c in p.get('communities', [])) for p in dns3_paths)
        self.add_grade_element(title=no_tr("te_noexport"), max_grade=3, grade_part=part6, grade=3 * int(noexport),
                               description=tr("te_dns3 marque ses annonces no-export"))
        leaked = any(p['as_list'][:1] == [65030] for i in ('te_ispa', 'te_ispb')
                     for p in bgp_paths(te_rt[i], prefix))
        self.add_grade_element(title=no_tr("te_contained"), max_grade=3, grade_part=part6,
                               grade=3 * int(bool(dns3_paths) and not leaked),
                               description=tr("ni A ni B n'apprend de chemin par C"))
        self.add_grade_element(title=no_tr("te_cc"), max_grade=3, grade_part=part6,
                               grade=3 * int(noexport and te_id['te_cc'] == 'te_dns3'),
                               description=tr("te_cc servi par te_dns3"))
        self.add_grade_element(title=no_tr("te_q_aspath"), max_grade=1, grade_part=part6,
                               grade=int(_norm(q6.get('aspath')) == cheat_te['aspath']),
                               description=tr("chemin d'AS allongé"))
        self.add_grade_element(title=no_tr("te_q_noexport"), max_grade=1, grade_part=part6, scope=CHOICE_SCOPE,
                               grade=int(_norm(q6.get('noexport')) == 'local'), description=tr("rôle de no-export"))
        self.add_grade_element(title=no_tr("te_q_tie"), max_grade=1, grade_part=part6, scope=CHOICE_SCOPE,
                               grade=int(_norm(q6.get('tie')) == 'tie'), description=tr("limite du prepending"))

        # =====================================================================
        # Part 7 — BGP troubleshooting (bfix)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("bfix"), tr("Partie 7 — BGP : dépannage (site bfix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Dépannage d'un service anycast en BGP"),
            hash="ec85de6aea4ca6fa",
            description=tr("""
Le site `bfix` reprend le plan du site `bgp` : les opérateurs A (`bfix_ispa`, client `bfix_ca`) et
B (`bfix_ispb`, client `bfix_cb`), l'instance `bfix_dns1` chez A, l'instance `bfix_dns2` chez B,
qui devraient annoncer toutes deux `{prefix}` (AS {asn}) pour servir l'adresse `{s}`. Le résultat
attendu : `bfix_ca` servi par `bfix_dns1`, `bfix_cb` par `bfix_dns2`. Les opérateurs n'acceptent
de l'AS {asn} que des préfixes de longueur 24 au plus.

Ce site a été livré avec **quatre pannes**, deux sur chaque instance. Trouvez-les et corrigez-les
(section @@ref:diagnostic@@) : `show bgp summary`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast
neighbors X advertised-routes`, `show running-config`, les adresses de `lo`, et `dig` depuis les
clients.
""").format(prefix=prefix, asn=d.asn, s=s_b)
            + hint(tr("""
**Indice 1.** La liste de la section @@ref:bgp@@ donne tout ce qu'il faut pour qu'un préfixe parte et
soit accepté : vérifiez-la point par point sur chaque instance. La dernière ligne du tableau de la
section @@ref:diagnostic@@ en est le résumé.
"""))
            + hint(tr("""
**Indice 2.**

- Travaillez dans l'ordre du trajet : la route est-elle valide (`*>` dans `show bgp ipv4 unicast`) ?
  part-elle (colonne `PfxSnt` de `show bgp summary`) ? est-ce bien `{prefix}` (`advertised-routes`) ? et
  enfin, l'instance répond-elle ?
- `dig` depuis un client dit où l'on en est : `network unreachable`, son opérateur n'a pas de route vers
  le service ; `timed out`, il en a une, mais l'instance ne répond pas.
- Chaque instance a **deux** pannes, et la seconde ne se voit qu'une fois la première corrigée. Pour
  `bfix_dns1`, comparez avec la configuration de `bfix_dns2`, et inversement.
""").format(prefix=prefix), level=2)
            + hint(tr("""
**Indice 3.** Mettez chaque instance dans l'état attendu ; ce qui y est déjà ne change pas.

Dans le shell, si `ip -br addr show dev lo` ne montre pas l'adresse du service :
`ip addr add {s}/32 dev lo`.

Dans `vtysh`, après `configure terminal`, sur `bfix_dns1` :

```
{dns1}
```

et sur `bfix_dns2` :

```
{dns2}
```

Si `show running-config` montre encore une ligne `network {s}/32`, retirez-la : `no network {s}/32`,
sous `router bgp {asn}` puis `address-family ipv4 unicast`. Terminez par `end` et `write`.
""").format(s=s_b, asn=d.asn, dns1="\n".join(_block_lines(ns.solution_bfix()['bfix_dns2'][0][1] +
                  ns.bgp_server_lines('bfix_dns1'))),
                  dns2="\n".join(_block_lines(ns.solution_bfix()['bfix_dns2'][0][1] +
                  ns.bgp_server_lines('bfix_dns2')))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les pannes : `bfix_dns1` n'a pas de route-map de sortie (`(Policy)` : rien n'est envoyé) et annonce
`{s}/32` (filtré par l'opérateur) au lieu de `{prefix}` ; `bfix_dns2` déclare `network {prefix}` sans
route correspondante (préfixe non valide : rien n'est annoncé) et n'a pas `{s}` sur `lo` (les
requêtes partent dans la route `blackhole`).

Évaluation : `bfix_ispa`, `bfix_ispb` (4 chacun : meilleur chemin de l'opérateur = son instance),
`bfix_ca`, `bfix_cb` (3 chacun : réponse de l'instance voisine).
"""), solution=_solution_texts(ns.solution_bfix()), s=s_b, prefix=prefix)),
        )
        cheat_bfix = {'d1send': 'policy', 'd1isp': 'long', 'd2send': 'importcheck', 'd2answer': 'noaddr'}
        bcauses = ("pas de politique de sortie (ebgp-requires-policy)>>>policy|préfixe trop long, filtré par "
                   "l'opérateur>>>long|network sans route correspondante>>>importcheck|adresse du service absente de "
                   "l'instance>>>noaddr|mauvais numéro d'AS du voisin>>>asn|session non établie>>>session")
        bcauses_en = ("no outbound policy (ebgp-requires-policy)>>>policy|prefix too long, filtered by the "
                      "operator>>>long|network without a matching route>>>importcheck|service address missing from "
                      "the instance>>>noaddr|wrong AS number for the neighbour>>>asn|session not established>>>session")
        bcauses_de = ("keine ausgehende Policy (ebgp-requires-policy)>>>policy|Präfix zu lang, vom Provider "
                      "gefiltert>>>long|network ohne passende Route>>>importcheck|Dienstadresse fehlt auf der "
                      "Instanz>>>noaddr|falsche AS-Nummer des Nachbarn>>>asn|Sitzung nicht aufgebaut>>>session")
        q7 = self.question_form(
            section=self.section(1),
            title=tr("Les causes des pannes"),
            hash="db8932f94bfaba96",
            description=_by_language(tr("""
- cause de l'absence de toute annonce de `bfix_dns1` : @@{{d1send:>{causes}}}@@
- une fois les annonces rétablies, cause du rejet de l'annonce de `bfix_dns1` par l'opérateur A :
  @@{{d1isp:>{causes}}}@@
- cause de l'absence d'annonce de `bfix_dns2`, dont la session est pourtant établie :
  @@{{d2send:>{causes}}}@@
- une fois l'annonce rétablie, cause des requêtes de `bfix_cb` restées sans réponse :
  @@{{d2answer:>{causes}}}@@
"""), causes={'fr': bcauses, 'en': bcauses_en, 'de': bcauses_de})
            + hint(tr("""
**Indice 1.** Les symptômes et leurs causes sont dans la liste de la section @@ref:bgp@@ et dans le
tableau de la section @@ref:diagnostic@@. Chaque cause correspond à l'une de vos corrections de la
partie 7.
"""))
            + hint(tr("""
**Indice 2.**

- Écartez d'abord ce que `show bgp summary` contredit : un temps dans la colonne `Up/Down` et une valeur
  dans `State/PfxRcd` décrivent une session qui fonctionne.
- Les deux instances n'annoncent rien, mais pas pour la même raison : comparez chez les deux la colonne
  `PfxSnt` et le début de la ligne du préfixe dans `show bgp ipv4 unicast`.
- Les deux autres symptômes viennent après : l'un se joue chez l'opérateur (que laisse-t-il entrer ?),
  l'autre sur l'instance (que devient le paquet qui arrive ?).
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `bfix_dns1` puis sur `bfix_dns2`, avant la correction :

```
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show running-config"
```

- Le silence de `bfix_dns1` : la colonne `PfxSnt`, puis les lignes `neighbor` de la configuration, à
  comparer à celles de `bfix_dns2`.
- Le rejet par l'opérateur A : la longueur du préfixe déclaré par `network` sur `bfix_dns1`, et la
  dernière phrase du premier paragraphe de l'énoncé de la partie 7.
- Le silence de `bfix_dns2` : le début de la ligne du préfixe, et la liste de `show ip route`.
- Les requêtes sans réponse de `bfix_cb` : sur `bfix_dns2`, une fois l'annonce rétablie,
  `ip -br addr show dev lo` et `ip route get {s}` (`Invalid argument` : le paquet est jeté).
""").format(s=s_b), level=3)
            + instructor(tr("""
**Solution.** Pas de politique de sortie ; préfixe trop long ; `network` sans route
correspondante ; adresse du service absente de l'instance.

Évaluation, pour l'enseignant seulement : `bfix_q_d1send`, `bfix_q_d1isp`, `bfix_q_d2send`,
`bfix_q_d2answer` (1 chacun).
""")),
            cheat_answers={"final": cheat_bfix, "solve_bfix": cheat_bfix},
        )
        best_fa = bgp_best_path(bfix_rt['bfix_ispa'], prefix)
        best_fb = bgp_best_path(bfix_rt['bfix_ispb'], prefix)
        self.add_grade_element(
            title=no_tr("bfix_ispa"), max_grade=4, grade_part=part7,
            grade=4 * int(best_fa.get('as_list') == [d.asn] and best_fa.get('peer') == str(unicast('bfix_dns1'))),
            description=tr("l'opérateur A passe par bfix_dns1"),
        )
        self.add_grade_element(
            title=no_tr("bfix_ispb"), max_grade=4, grade_part=part7,
            grade=4 * int(best_fb.get('as_list') == [d.asn] and best_fb.get('peer') == str(unicast('bfix_dns2'))),
            description=tr("l'opérateur B passe par bfix_dns2"),
        )
        self.add_grade_element(title=no_tr("bfix_ca"), max_grade=3, grade_part=part7,
                               grade=3 * int(bfix_id['bfix_ca'] == 'bfix_dns1'),
                               description=tr("bfix_ca servi par bfix_dns1"))
        self.add_grade_element(title=no_tr("bfix_cb"), max_grade=3, grade_part=part7,
                               grade=3 * int(bfix_id['bfix_cb'] == 'bfix_dns2'),
                               description=tr("bfix_cb servi par bfix_dns2"))
        for key, text in (('d1send', tr("cause du silence de bfix_dns1")),
                          ('d1isp', tr("cause du rejet par l'opérateur A")),
                          ('d2send', tr("cause du silence de bfix_dns2")),
                          ('d2answer', tr("cause des requêtes sans réponse"))):
            self.add_grade_element(title=no_tr(f"bfix_q_{key}"), max_grade=1, grade_part=part7, scope=CHOICE_SCOPE,
                                   grade=int(_norm(q7.get(key)) == cheat_bfix[key]), description=text)

        # =====================================================================
        # Bonus — BFD (bfd)
        # =====================================================================
        part8 = self.add_grade_part(no_tr("bfd"), tr("Bonus — BFD (site bfd)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Panne silencieuse d'une instance : BFD (bonus)"),
            hash="0b2a4a73fd1bfc5d",
            description=tr("""
Le routeur `bfd_r1` relie deux instances qui annoncent `{s}/32` dans OSPF : `bfd_dns1` (coût 10) et
`bfd_dns2` (coût {cost} sur l'interface de `bfd_r1`, une instance de secours). Entre `bfd_r1` et
`bfd_dns1`, les temporisateurs OSPF sont de {hello} s (hello) et {dead} s (dead).

**Ce que fait l'évaluation.** Pendant que `bfd_r1` envoie un `ping` vers `{s}` toutes les 50 ms
pendant 6 s, `bfd_dns1` devient muet pendant {cut} s (plus rien ne sort de son interface : une panne
silencieuse, que `bfd_r1` ne peut pas voir sur son interface). Sans BFD, `bfd_r1` attend la fin du
*dead interval* et perd tous les paquets de la coupure.

Configurez BFD entre `bfd_r1` et `bfd_dns1` (démon `bfdd` déjà activé), avec des intervalles de
**100 ms** et un multiplicateur de **3**, et associez-le à OSPF des deux côtés (section
@@ref:bfd@@). Reproduisez la coupure vous-même pour mesurer la différence :
`tc qdisc add dev eth0 root netem loss 100%` sur `bfd_dns1`, puis `tc qdisc del dev eth0 root`.
""").format(s=s_o, cost=BFD_BACKUP_COST, hello=BFD_HELLO, dead=BFD_DEAD, cut=BFD_CUT)
            + hint(tr("""
**Indice 1.** Le profil BFD, son association à OSPF et la commande de contrôle sont dans la section
@@ref:bfd@@. L'interface de `bfd_r1` vers `bfd_dns1` est dans le plan d'adressage de la question
« Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- `Status: down` dans `show bfd peers` : l'autre côté n'est pas encore configuré. La session ne monte
  que si les **deux** machines ont `ip ospf bfd` sur leur interface.
- `ip ospf bfd` sans la ligne du profil garde les intervalles par défaut (300 ms). Le bloc
  `Remote timers` montre ceux de l'autre machine : les deux blocs doivent annoncer 100 ms.
- Pour mesurer, lancez `ping -i 0.05 -c 120 -q {s}` sur `bfd_r1`, et pendant ce temps la coupure de 4 s
  sur `bfd_dns1` ; comparez les pertes avec et sans BFD.
""").format(s=s_o), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` :

```
{r1}
```

et sur `bfd_dns1` :

```
{dns1}
```

Terminez par `end` et `write`.
""").format(r1="\n".join(_block_lines(ns.solution_bfd()['bfd_r1'][0][1])),
                  dns1="\n".join(_block_lines(ns.solution_bfd()['bfd_dns1'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Avec BFD, `bfd_r1` déclare `bfd_dns1` mort en 300 ms, OSPF abandonne l'adjacence et la route passe
par `bfd_dns2` : quelques paquets perdus au lieu de 70 à {lost}.

Évaluation (bonus) : `bfd_session` (2 : session BFD de `bfd_r1` avec `bfd_dns1` active, détection en
{det} ms au plus), `bfd_failover` (4 : au plus {maxlost} pings perdus sur {pings} pendant la coupure).
"""), solution=_solution_texts(ns.solution_bfd()), lost=int(BFD_CUT / BFD_INTERVAL), det=BFD_MAX_DETECTION,
            maxlost=BFD_MAX_LOST, pings=BFD_PINGS)),
        )
        peer = bfd_peers.get(str(unicast('bfd_dns1'))) or {}
        detection = bfd_detection_time(peer)
        self.add_grade_element(
            title=no_tr("bfd_session"), max_grade=2, grade_part=part8, bonus=True,
            grade=2 * int(bool(peer.get('up')) and detection is not None and detection <= BFD_MAX_DETECTION),
            description=tr("session BFD rapide entre bfd_r1 et bfd_dns1"),
        )
        self.add_grade_element(
            title=no_tr("bfd_failover"), max_grade=4, grade_part=part8, bonus=True,
            grade=4 * int(bfd_sent == BFD_PINGS and bfd_received is not None
                          and bfd_sent - bfd_received <= BFD_MAX_LOST),
            description=tr("bascule rapide pendant la coupure"),
        )

        # =====================================================================
        # Bonus — per-flow ECMP (ecmp)
        # =====================================================================
        part9 = self.add_grade_part(no_tr("ecmp"), tr("Bonus — ECMP par flux (site ecmp)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Répartir les flux d'un client (bonus)"),
            hash="6730f8dfb6bda553",
            description=tr("""
Le routeur `ecmp_r1` relie deux instances à égale distance, `ecmp_dns1` et `ecmp_dns2`, qui
annoncent `{s}/32` dans OSPF, et le client `ecmp_c1`. La route de `ecmp_r1` vers `{s}` a deux
prochains sauts, mais toutes les requêtes de `ecmp_c1` sont servies par la même instance :
vérifiez-le en lançant plusieurs fois `dig @{s} id.server CH TXT +short` depuis `ecmp_c1`.

Faites en sorte que `ecmp_r1` répartisse **chaque flux** (adresses, protocole et ports) entre les
deux instances (section @@ref:ecmp@@) : les requêtes successives de `ecmp_c1`, qui partent chacune
d'un port source différent, doivent être servies tantôt par l'une, tantôt par l'autre.
""").format(s=s_o)
            + hint(tr("""
**Indice 1.** Le réglage du noyau, ses deux valeurs et la commande qui l'applique sont dans la section
@@ref:ecmp@@.
"""))
            + hint(tr("""
**Indice 2.**

- C'est la machine qui a deux prochains sauts qui choisit : le réglage se fait sur `ecmp_r1`, pas sur le
  client. OSPF ne change pas.
- Sur `ecmp_r1`, `ip route get {s} ipproto udp sport N dport 53` avec six ou sept valeurs de `N` :
  avant, toujours le même `via` ; après, tantôt l'un, tantôt l'autre.
- `dig` prend un nouveau port source à chaque requête : quelques-unes de suite depuis `ecmp_c1`
  suffisent. Deux ou trois réponses de la même instance ne prouvent rien, le hasard peut les réunir.
""").format(s=s_o), level=2)
            + hint(tr("""
**Indice 3.** Sur `ecmp_r1` :

```
{cmd}
```

et, pour garder le réglage au redémarrage, dans `{file}` :

```
{line}
```
""").format(cmd=ns.solution_ecmp()['ecmp_r1'][0][1], file=ns.solution_ecmp()['ecmp_r1'][1][1],
                  line=ns.solution_ecmp()['ecmp_r1'][1][2].rstrip()), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation (bonus) : `ecmp_policy` (2 : `net.ipv4.fib_multipath_hash_policy` = 1 sur `ecmp_r1`),
`ecmp_spread` (4 : {n} requêtes de `ecmp_c1` servies par les deux instances).
"""), solution=_solution_texts(ns.solution_ecmp()), n=ECMP_QUERIES)),
        )
        self.add_grade_element(title=no_tr("ecmp_policy"), max_grade=2, grade_part=part9, bonus=True,
                               grade=2 * int((ecmp_policy or '').strip() == '1'),
                               description=tr("empreinte ECMP calculée sur les ports"))
        self.add_grade_element(title=no_tr("ecmp_spread"), max_grade=4, grade_part=part9, bonus=True,
                               grade=4 * int({'ecmp_dns1', 'ecmp_dns2'} <= set(ecmp_ids)),
                               description=tr("les requêtes de ecmp_c1 servies par les deux instances"))


_TRANSLATIONS = {'en': {
    "Anycast : un service annoncé depuis plusieurs sites (OSPF et BGP)": "Anycast: one service announced from several sites (OSPF and BGP)",
    """
**Sommaire**
""": """
**Contents**
""",
    "L'anycast": "Anycast",
    """
Une adresse IP désigne d'ordinaire **une** interface : c'est l'**unicast**. Le **broadcast**
désigne toutes les machines d'un réseau, le **multicast** tous les membres d'un groupe. L'**anycast**
désigne **n'importe laquelle** d'un ensemble de machines : la même adresse est configurée sur
plusieurs serveurs, à des endroits différents du réseau, et chaque paquet est livré à **un seul**
d'entre eux, celui que le **routage** juge le plus proche.

| mode | destinataires d'un paquet |
|------|---------------------------|
| unicast | une interface |
| broadcast | toutes les machines du réseau local |
| multicast | les membres d'un groupe |
| anycast | **une** des machines qui portent l'adresse, la plus proche |

En IPv4, rien ne distingue une adresse anycast d'une adresse unicast : c'est une adresse unicast
ordinaire, simplement **annoncée depuis plusieurs endroits** par un protocole de routage (OSPF
dans un domaine, BGP sur Internet). Aucun protocole nouveau, aucune modification des clients : le
client envoie ses paquets à une adresse, et les routeurs, qui connaissent plusieurs chemins vers
elle, choisissent comme d'habitude le meilleur. Chaque copie du serveur est une **instance**.
L'architecture est décrite par la RFC 4786 (*Operation of Anycast Services*) et la RFC 7094. IPv6
définit en plus des adresses anycast propres (RFC 4291, par exemple l'adresse *subnet-router*
d'un préfixe), mais en pratique on y fait de l'anycast comme en IPv4.

« Le plus proche » s'entend **au sens du routage** : le plus petit coût OSPF dans un domaine, la
meilleure route BGP (souvent le chemin d'AS le plus court) sur Internet. Ce n'est pas forcément
l'instance la plus proche en kilomètres ni la moins chargée.
""": """
An IP address normally designates **one** interface: that is **unicast**. **Broadcast**
designates every machine of a network, **multicast** every member of a group. **Anycast**
designates **any one** of a set of machines: the same address is configured on several servers,
at different places in the network, and each packet is delivered to **only one** of them, the one
that **routing** considers the nearest.

| mode | recipients of a packet |
|------|------------------------|
| unicast | one interface |
| broadcast | every machine of the local network |
| multicast | the members of a group |
| anycast | **one** of the machines that carry the address, the nearest |

In IPv4, nothing distinguishes an anycast address from a unicast address: it is an ordinary
unicast address, simply **announced from several places** by a routing protocol (OSPF within a
domain, BGP on the Internet). No new protocol, no change on the clients: the client sends its
packets to an address, and the routers, which know several paths to it, choose the best one as
usual. Each copy of the server is an **instance**. The architecture is described by RFC 4786
(*Operation of Anycast Services*) and RFC 7094. IPv6 also defines anycast addresses of its own
(RFC 4291, for instance the *subnet-router* address of a prefix), but in practice anycast is done
there as in IPv4.

"The nearest" is meant **in the routing sense**: the lowest OSPF cost within a domain, the best
BGP route (often the shortest AS path) on the Internet. It is not necessarily the instance nearest
in kilometres, nor the least loaded one.
""",
    "Usages (pour aller plus loin)": "Uses (going further)",
    """
- **DNS** : les 13 noms des serveurs racine (`a` à `m.root-servers.net`) sont servis par plus de
  1900 instances dans le monde ; les résolveurs publics `1.1.1.1`, `8.8.8.8` ou `9.9.9.9` sont des
  adresses anycast ; de nombreux serveurs faisant autorité aussi. Le DNS s'y prête bien : un échange
  est une question et une réponse en UDP.
- **CDN** et grands services web : l'utilisateur est servi par le centre le plus proche.
- **Résistance aux attaques par déni de service** : le trafic d'une attaque se répartit entre les
  instances au lieu de converger sur une seule ; une instance saturée n'affecte que sa région.
- **AS112** (RFC 7534) : des serveurs anycast répondent aux requêtes inverses des adresses privées
  (`10.in-addr.arpa`…) qui fuient sur Internet.
- **Autres** : serveurs NTP, relais 6to4 `192.88.99.1` (abandonné, RFC 7526), point de rendez-vous
  multicast (*anycast RP*, RFC 4610), puits (*sinkhole*) qui attirent un trafic indésirable.

La **passerelle anycast** (*anycast gateway*) d'un réseau EVPN est autre chose : la même adresse
de passerelle (et la même adresse MAC) sur tous les commutateurs d'accès d'un même réseau local,
pour que chaque hôte trouve sa passerelle sur le commutateur où il est branché.
""": """
- **DNS**: the 13 names of the root servers (`a` to `m.root-servers.net`) are served by more than
  1900 instances around the world; the public resolvers `1.1.1.1`, `8.8.8.8` or `9.9.9.9` are
  anycast addresses; so are many authoritative servers. DNS lends itself well to it: an exchange
  is one question and one answer over UDP.
- **CDNs** and large web services: the user is served by the nearest data centre.
- **Resistance to denial-of-service attacks**: the traffic of an attack is spread over the
  instances instead of converging on a single one; a saturated instance only affects its region.
- **AS112** (RFC 7534): anycast servers answer the reverse queries for private addresses
  (`10.in-addr.arpa`…) that leak onto the Internet.
- **Others**: NTP servers, 6to4 relays `192.88.99.1` (deprecated, RFC 7526), multicast rendezvous
  point (*anycast RP*, RFC 4610), *sinkholes* that attract unwanted traffic.

The **anycast gateway** of an EVPN network is something else: the same gateway address (and the
same MAC address) on every access switch of one local network, so that each host finds its
gateway on the switch it is plugged into.
""",
    "Le service et ses instances": "The service and its instances",
    """
Comme deux paquets successifs d'un même client peuvent atteindre deux instances différentes si le
routage change entre-temps, l'anycast convient aux services :

- **sans état** ou à échanges courts : une requête DNS (UDP), une requête NTP ; TCP fonctionne tant
  que les routes sont stables (une connexion qui change d'instance reçoit un `RST`) ;
- dont **toutes les instances donnent la même réponse** : mêmes zones, même contenu.

Chaque instance a donc deux adresses : l'**adresse du service** (anycast), la même partout, et une
**adresse unicast** propre, pour l'administrer, la superviser et lui servir d'identifiant
(router-id). L'adresse du service est posée sur une interface qui ne tombe jamais : `lo` ou une
interface `dummy`, en /32.

Une instance doit **répondre depuis l'adresse que le client a interrogée**. Un serveur UDP qui
écoute sur toutes les adresses (`0.0.0.0`) et laisse le noyau choisir l'adresse source répond
depuis son adresse unicast : le client, qui attend une réponse de l'adresse du service, l'ignore.
`dig` finit par afficher `timed out`, alors que `tcpdump` montre bien la réponse, partie de
l'adresse unicast de l'instance. Les serveurs DNS savent l'éviter : unbound avec
`interface-automatic: yes` (option `IP_PKTINFO` du socket), BIND en ouvrant un socket par adresse.

Pour savoir **quelle instance a répondu**, les serveurs DNS donnent leur nom dans la classe
`CHAOS` (`id.server` ou `hostname.bind`, type TXT, RFC 4892) ou dans l'option EDNS **NSID**
(RFC 5001) :

```
dig @192.0.2.53 id.server CH TXT +short
dig @192.0.2.53 example.org +nsid
```

Dans ce TP, unbound tourne sur chaque instance (`/etc/unbound/unbound.conf`) et donne comme
identité le nom de la machine.
""": """
Since two successive packets of one client may reach two different instances if the routing
changes in between, anycast suits services:

- that are **stateless** or have short exchanges: a DNS query (UDP), an NTP query; TCP works as
  long as the routes are stable (a connection that changes instance receives an `RST`);
- where **every instance gives the same answer**: same zones, same content.

Each instance therefore has two addresses: the **service address** (anycast), the same
everywhere, and a **unicast address** of its own, to administer it, monitor it and serve as its
identifier (router-id). The service address is put on an interface that never goes down: `lo` or
a `dummy` interface, as a /32.

An instance must **answer from the address the client queried**. A UDP server that listens on
every address (`0.0.0.0`) and lets the kernel choose the source address answers from its unicast
address: the client, which expects an answer from the service address, ignores it. `dig` ends up
printing `timed out`, while `tcpdump` does show the answer, sent from the unicast address of the
instance. DNS servers know how to avoid this: unbound with `interface-automatic: yes` (socket
option `IP_PKTINFO`), BIND by opening one socket per address.

To know **which instance answered**, DNS servers give their name in the `CHAOS` class
(`id.server` or `hostname.bind`, type TXT, RFC 4892) or in the EDNS **NSID** option
(RFC 5001):

```
dig @192.0.2.53 id.server CH TXT +short
dig @192.0.2.53 example.org +nsid
```

In this lab, unbound runs on each instance (`/etc/unbound/unbound.conf`) and gives the name of
the machine as its identity.
""",
    "Anycast dans OSPF": "Anycast in OSPF",
    """
Dans un domaine OSPF, chaque instance annonce l'adresse du service, en /32 :

- le plus simple : l'instance fait elle-même tourner OSPF (FRR, BIRD…) avec son routeur, et
  annonce l'adresse posée sur `lo` comme un réseau OSPF ordinaire (`network <préfixe> area <aire>`, par exemple `network 192.0.2.53/32 area 0`).
  Elle apparaît dans la LSA de routeur de l'instance (`show ip ospf database router`), comme un
  lien *stub* ; une adresse de `lo` est annoncée avec le coût **0** ;
- ou bien comme une **route externe** (LSA de type 5), par `redistribute connected` filtré par une
  route-map (section @@ref:external@@) ;
- ou encore par le routeur, avec une route statique vers l'adresse unicast de l'instance,
  redistribuée : simple, mais le routeur n'apprend rien si le serveur tombe.

Chaque routeur calcule ses plus courts chemins comme d'habitude et trouve l'adresse du service
derrière **plusieurs** routeurs : il garde le moins coûteux. Le domaine se partage ainsi en zones
d'attraction, une par instance. Un routeur à **égale distance** de deux instances installe une
route **ECMP** à deux prochains sauts (section @@ref:ecmp@@).

### @@sec:router-id@@ Le piège du router-id

Le router-id identifie un routeur OSPF : il doit être **unique** dans le domaine. Sans
`ospf router-id`, FRR choisit la plus grande adresse des interfaces de bouclage, sinon la plus
grande adresse des autres interfaces. Sur une instance anycast, c'est souvent… l'adresse du
service, **la même sur toutes les instances**. Deux routeurs de même router-id ne forment pas
forcément d'adjacence entre eux, mais leurs LSA portent le même identifiant : chacun reçoit la
LSA de l'autre, la prend pour une version de la sienne, et la réémet avec un numéro de séquence
plus grand ; les deux s'écrasent sans fin, et les routes vers l'une puis l'autre instance
apparaissent et disparaissent. FRR ne le signale pas dans son journal : c'est `show ip ospf database
router ID` qui le montre, avec une LSA dont l'âge repart sans cesse à zéro et dont le contenu change
d'une lecture à l'autre. **Fixez toujours le router-id** d'une instance
à son adresse unicast (`ospf router-id <adresse>` sous `router ospf`). Un changement de router-id ne prend effet qu'après
`clear ip ospf process` (FRR le rappelle).
""": """
In an OSPF domain, each instance announces the service address, as a /32:

- the simplest: the instance runs OSPF itself (FRR, BIRD…) with its router, and announces the
  address put on `lo` as an ordinary OSPF network (`network <prefix> area <area>`, for example `network 192.0.2.53/32 area 0`). It appears
  in the router LSA of the instance (`show ip ospf database router`), as a *stub* link; an
  address of `lo` is announced with cost **0**;
- or as an **external route** (type 5 LSA), through `redistribute connected` filtered by a
  route-map (section @@ref:external@@);
- or else by the router, with a static route to the unicast address of the instance,
  redistributed: simple, but the router learns nothing if the server goes down.

Each router computes its shortest paths as usual and finds the service address behind
**several** routers: it keeps the cheapest one. The domain is thus divided into catchment areas,
one per instance. A router at **equal distance** from two instances installs an **ECMP** route
with two next hops (section @@ref:ecmp@@).

### @@sec:router-id@@ The router-id trap

The router-id identifies an OSPF router: it must be **unique** in the domain. Without
`ospf router-id`, FRR chooses the highest address of the loopback interfaces, otherwise the
highest address of the other interfaces. On an anycast instance, that is often… the service
address, **the same on every instance**. Two routers with the same router-id do not necessarily
form an adjacency with each other, but their LSAs carry the same identifier: each one receives the
LSA of the other, takes it for a version of its own, and re-originates it with a higher sequence
number; the two overwrite each other endlessly, and the routes to one instance, then to the
other, appear and disappear. FRR does not report it in its log: `show ip ospf database
router ID` shows it, with an LSA whose age keeps going back to zero and whose content changes
from one reading to the next. **Always set the router-id** of an instance
to its unicast address (`ospf router-id <address>` under `router ospf`). A change of router-id only takes effect after
`clear ip ospf process` (FRR reminds you).
""",
    "Instance principale et secours : routes externes": "Primary and backup instances: external routes",
    """
Annoncer l'adresse comme un lien de l'instance envoie chaque client vers l'instance **la plus
proche**. On peut au contraire vouloir une instance **principale** qui reçoit tout le trafic, et
une instance de **secours** qui ne sert que si la principale disparaît. Les routes externes d'OSPF
le permettent. Une route externe (LSA de type 5, émise par un **ASBR**) porte une métrique et un
type :

| type | coût comparé entre deux ASBR | effet en anycast |
|------|------------------------------|------------------|
| **E2** (`metric-type 2`, défaut de FRR) | la métrique externe **seule** ; à égalité, le coût jusqu'à l'ASBR départage | la plus petite métrique gagne partout : principale / secours |
| **E1** (`metric-type 1`) | métrique externe **+** coût interne jusqu'à l'ASBR | l'instance la plus proche, corrigée par la métrique |

La forme générale (dans `vtysh`, après `configure terminal`) :

```
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit <n>
 match ip address prefix-list <nom>
 set metric <métrique>
 set metric-type type-1|type-2
 exit
router ospf
 redistribute connected route-map <nom>
 exit
```

Par exemple, sur une instance :

```
ip prefix-list ANYCAST seq 10 permit 192.0.2.53/32
route-map ANYCAST permit 10
 match ip address prefix-list ANYCAST
 set metric 20
 set metric-type type-2
 exit
router ospf
 redistribute connected route-map ANYCAST
 exit
```

La route-map est indispensable : elle fixe la métrique et le type, et sans elle `redistribute
connected` annoncerait **tous** les réseaux connectés de l'instance qu'OSPF ne couvre pas déjà, pas
seulement l'adresse du service. `show ip ospf database external` montre les LSA de type 5 (qui les
émet, avec quelle métrique et quel type), `show ip ospf route` les routes choisies : `N E2 …
[20/30]` se lit « coût jusqu'à l'ASBR 20, métrique externe 30 ».
""": """
Announcing the address as a link of the instance sends each client to the **nearest**
instance. One may instead want a **primary** instance that receives all the traffic, and a
**backup** instance that only serves if the primary disappears. OSPF external routes make this
possible. An external route (type 5 LSA, originated by an **ASBR**) carries a metric and a
type:

| type | cost compared between two ASBRs | effect for anycast |
|------|---------------------------------|--------------------|
| **E2** (`metric-type 2`, FRR's default) | the external metric **alone**; on a tie, the cost to the ASBR decides | the smallest metric wins everywhere: primary / backup |
| **E1** (`metric-type 1`) | external metric **+** internal cost to the ASBR | the nearest instance, corrected by the metric |

The general form (in `vtysh`, after `configure terminal`):

```
ip prefix-list <name> seq <n> permit <prefix>
route-map <name> permit <n>
 match ip address prefix-list <name>
 set metric <metric>
 set metric-type type-1|type-2
 exit
router ospf
 redistribute connected route-map <name>
 exit
```

For example, on an instance:

```
ip prefix-list ANYCAST seq 10 permit 192.0.2.53/32
route-map ANYCAST permit 10
 match ip address prefix-list ANYCAST
 set metric 20
 set metric-type type-2
 exit
router ospf
 redistribute connected route-map ANYCAST
 exit
```

The route-map is essential: it sets the metric and the type, and without it `redistribute connected`
would announce **all** the connected networks of the instance that OSPF does not already cover, not
only the address of the service. `show ip ospf database external` shows the type 5 LSAs (who
originates them, with which metric and which type), `show ip ospf route` the chosen routes:
`N E2 … [20/30]` reads "cost to the ASBR 20, external metric 30".
""",
    "Suivre l'état du service": "Tracking the state of the service",
    """
Le routage ne sait rien du service : si unbound s'arrête ou se bloque sur une instance, celle-ci
continue d'annoncer l'adresse et **tous les clients de sa zone d'attraction sont privés de
service** (un *trou noir*), alors que les autres instances fonctionnent. L'annonce doit donc
suivre l'état du service : un **health check** interroge le service régulièrement, **retire
l'adresse** (ou l'annonce) quand il ne répond plus et la remet quand il répond de nouveau.

```
#!/bin/sh
# /usr/local/sbin/anycast-health : n'annoncer le service que s'il répond
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        …   # le service répond : l'adresse doit être sur lo (ip addr add, si elle n'y est pas)
    else
        …   # il ne répond pas : retirer l'adresse (ip addr del)
    fi
    sleep 1
done
```

- **Interrogez le service comme un client** (une vraie requête, avec un délai) : un processus
  présent mais figé passe les tests `pidof` ou `systemctl is-active` et ne répond plus.
- **N'interrogez pas l'adresse du service** : une fois l'adresse retirée, la requête part vers une
  autre instance, qui répond ; le script remet l'adresse, la requête suivante échoue de nouveau…
  l'annonce oscille. Interrogez `127.0.0.1` ou l'adresse unicast.
- Le script ne doit pas « réparer » le service (le redémarrer) : c'est un autre rôle.
- Rendez-le exécutable (`chmod 755 /usr/local/sbin/anycast-health`) : un service dont le
  programme n'est pas exécutable ne démarre pas (dans les conteneurs du TP, `systemctl start`
  affiche `WARNING:systemctl:simple start not active` et `systemctl status` montre `failed`).
- Lancez-le pour qu'il tourne en permanence, par exemple comme service systemd :

```
# /etc/systemd/system/anycast-health.service
[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart=/usr/local/sbin/anycast-health
Restart=always

[Install]
WantedBy=multi-user.target
```

puis `systemctl daemon-reload` et `systemctl enable --now anycast-health` (dans les conteneurs du
TP, `systemctl` est un remplaçant qui lance le processus : `systemctl status anycast-health` le
montre ; `daemon-reload` n'y est pas nécessaire et affiche une longue liste de lignes
`ERROR:systemctl:` sur les autres services du conteneur, sans conséquence).

Retirer l'adresse de `lo` suffit : ospfd retire le lien de sa LSA de routeur, les autres routeurs
recalculent leurs routes et choisissent l'instance suivante. Le **délai de bascule** est la somme
de l'intervalle du test, de son délai d'attente, du délai avant la nouvelle LSA (OSPF ne réémet
pas la même LSA plus d'une fois toutes les **5 s**, *MinLSInterval*) et du calcul SPF. En
production, on ajoute de l'hystérésis (plusieurs échecs avant de retirer, plusieurs succès avant de
remettre) pour éviter les oscillations.
""": """
Routing knows nothing about the service: if unbound stops or hangs on an instance, the instance
keeps announcing the address and **every client of its catchment area is left without
service** (a *black hole*), while the other instances work. The announcement must therefore
follow the state of the service: a **health check** queries the service regularly, **withdraws
the address** (or the announcement) when it no longer answers and puts it back when it answers
again.

```
#!/bin/sh
# /usr/local/sbin/anycast-health: only announce the service if it answers
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        …   # the service answers: the address must be on lo (ip addr add, if it is not there)
    else
        …   # it does not answer: withdraw the address (ip addr del)
    fi
    sleep 1
done
```

- **Query the service as a client would** (a real query, with a timeout): a process that is
  present but frozen passes the `pidof` or `systemctl is-active` tests and no longer answers.
- **Do not query the service address**: once the address is withdrawn, the query goes to another
  instance, which answers; the script puts the address back, the next query fails again… the
  announcement flaps. Query `127.0.0.1` or the unicast address.
- The script must not "repair" the service (restart it): that is another role.
- Make it executable (`chmod 755 /usr/local/sbin/anycast-health`): a service whose program is
  not executable does not start (in the containers of the lab, `systemctl start` prints
  `WARNING:systemctl:simple start not active` and `systemctl status` shows `failed`).
- Start it so that it runs permanently, for instance as a systemd service:

```
# /etc/systemd/system/anycast-health.service
[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart=/usr/local/sbin/anycast-health
Restart=always

[Install]
WantedBy=multi-user.target
```

then `systemctl daemon-reload` and `systemctl enable --now anycast-health` (in the containers of
the lab, `systemctl` is a replacement that starts the process: `systemctl status anycast-health`
shows it; `daemon-reload` is not needed there and prints a long list of `ERROR:systemctl:` lines
about the other services of the container, which do no harm).

Removing the address from `lo` is enough: ospfd removes the link from its router LSA, the other
routers recompute their routes and choose the next instance. The **failover delay** is the sum
of the test interval, its timeout, the delay before the new LSA (OSPF does not re-originate the
same LSA more than once every **5 s**, *MinLSInterval*) and the SPF computation. In production,
hysteresis is added (several failures before withdrawing, several successes before putting the
address back) to avoid flapping.
""",
    "Panne d'un serveur : BFD": "Failure of a server: BFD",
    """
Le health check (section @@ref:health@@) couvre la panne du **service**. Si l'instance entière disparaît sans prévenir
(panne, câble, carte réseau figée), son routeur ne s'en aperçoit qu'à l'expiration du *dead
interval* OSPF (40 s par défaut) : pendant ce temps, il continue de lui envoyer le trafic.
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) détecte la perte d'un voisin en
quelques centaines de millisecondes : les deux extrémités s'échangent de petits paquets UDP (port
3784) à un rythme rapide, et déclarent la session morte après `detect-multiplier` paquets
manqués. Le temps de détection vaut l'intervalle de réception négocié multiplié par le
multiplicateur du voisin : 100 ms × 3 = 300 ms. OSPF s'abonne à BFD et abandonne aussitôt
l'adjacence.

Avec FRR (démon `bfdd`), sur **les deux** extrémités, la forme générale :

```
bfd
 profile <nom>
  receive-interval <ms>
  transmit-interval <ms>
  detect-multiplier <n>
  exit
 exit
interface <interface>
 ip ospf bfd
 ip ospf bfd profile <nom>
 exit
```

puis, par exemple, 100 ms × 3 sur `eth0` :

```
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
  exit
 exit
interface eth0
 ip ospf bfd
 ip ospf bfd profile fast
 exit
```

`show bfd peers` liste les sessions, leur état et les intervalles négociés.
""": """
The health check (section @@ref:health@@) covers the failure of the **service**. If the whole instance disappears without
warning (crash, cable, frozen network card), its router only notices when the OSPF *dead
interval* expires (40 s by default): in the meantime, it keeps sending it the traffic.
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) detects the loss of a neighbour within
a few hundred milliseconds: the two ends exchange small UDP packets (port 3784) at a fast rate,
and declare the session dead after `detect-multiplier` missed packets. The detection time is the
negotiated receive interval multiplied by the neighbour's multiplier: 100 ms × 3 = 300 ms. OSPF
subscribes to BFD and drops the adjacency at once.

With FRR (daemon `bfdd`), on **both** ends, the general form:

```
bfd
 profile <name>
  receive-interval <ms>
  transmit-interval <ms>
  detect-multiplier <n>
  exit
 exit
interface <interface>
 ip ospf bfd
 ip ospf bfd profile <name>
 exit
```

then, for example, 100 ms × 3 on `eth0`:

```
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
  exit
 exit
interface eth0
 ip ospf bfd
 ip ospf bfd profile fast
 exit
```

`show bfd peers` lists the sessions, their state and the negotiated intervals.
""",
    "ECMP et flux": "ECMP and flows",
    """
Un routeur qui a deux routes de même coût vers l'adresse du service (**ECMP**) répartit le trafic
**par flux** et non par paquet : il calcule une empreinte (*hash*) des en-têtes et l'associe à un
prochain saut. Tous les paquets d'un même flux suivent ainsi le même chemin, ce qui est
indispensable en anycast (une connexion TCP coupée en deux instances ne fonctionne pas). Sous
Linux, `net.ipv4.fib_multipath_hash_policy` choisit les champs du calcul :

| valeur | champs | effet pour un client |
|--------|--------|----------------------|
| `0` (défaut) | adresses source et destination (L3) | toutes ses requêtes vont à la **même** instance |
| `1` | adresses **et ports**, protocole (L4) | chaque flux (port source différent) peut aller à une instance différente |

`sysctl -w net.ipv4.fib_multipath_hash_policy=<valeur>` (ici `1`) s'applique aussitôt (dans un fichier de
`/etc/sysctl.d/` pour le garder au redémarrage). `ip route get <adresse> ipproto udp sport N dport
53` montre le prochain saut choisi pour un flux donné. Quand une instance disparaît ou revient, les
flux sont redistribués : des connexions TCP en cours peuvent changer d'instance et être coupées.
""": """
A router that has two routes of equal cost to the service address (**ECMP**) spreads the traffic
**per flow** and not per packet: it computes a *hash* of the headers and maps it to a next hop.
All the packets of one flow thus follow the same path, which is essential for anycast (a TCP
connection split between two instances does not work). On Linux,
`net.ipv4.fib_multipath_hash_policy` chooses the fields of the computation:

| value | fields | effect for a client |
|-------|--------|---------------------|
| `0` (default) | source and destination addresses (L3) | all its queries go to the **same** instance |
| `1` | addresses **and ports**, protocol (L4) | each flow (different source port) may go to a different instance |

`sysctl -w net.ipv4.fib_multipath_hash_policy=<value>` (here `1`) applies at once (put it in a file of
`/etc/sysctl.d/` to keep it across a reboot). `ip route get <address> ipproto udp sport N dport
53` shows the next hop chosen for a given flow. When an instance disappears or comes back, the
flows are redistributed: TCP connections in progress may change instance and be cut.
""",
    "Anycast entre domaines : BGP": "Anycast between domains: BGP",
    """
Sur Internet, chaque site de l'opérateur du service annonce **le même préfixe** en BGP à ses
fournisseurs et à ses pairs. Les autres AS reçoivent plusieurs chemins vers ce préfixe et en
choisissent un avec le processus de décision de BGP (préférence locale, puis **chemin d'AS le plus
court**, origine, MED, eBGP plutôt qu'iBGP, coût IGP jusqu'au prochain saut…).

- **Un /24 au moins** : les opérateurs filtrent les préfixes IPv4 plus longs qu'un /24 (/48 en
  IPv6). On annonce donc un /24 dont l'adresse du service fait partie, et pas le /32 du service.
- **Une route pour `network`** : FRR n'annonce un préfixe déclaré par `network` que si une route
  identique existe dans sa table (`bgp network import-check`) ; sinon le préfixe apparaît sans `*`
  (non valide) dans `show bgp ipv4 unicast`. On crée une route sans issue :
  `ip route <préfixe> blackhole` (par exemple `ip route 198.51.100.0/24 blackhole`). L'adresse du service, posée sur `lo`, est plus précise et
  reste livrée localement ; les autres adresses du /24 partent à la poubelle.
- **Une politique explicite** : FRR applique la RFC 8212 (`bgp ebgp-requires-policy`) : sans
  route-map (ou prefix-list) en sortie vers un pair eBGP, il ne lui envoie rien ; sans politique
  en entrée, il n'accepte rien. `show bgp summary` affiche alors `(Policy)`. N'annoncez que le
  préfixe du service : une instance n'a pas à transporter le trafic des autres (elle n'est pas un
  AS de transit).
- **Le même AS d'origine** sur tous les sites (le cas le plus courant) : un site ne reçoit jamais
  la route d'un autre site, car tout routeur BGP rejette une route dont le chemin d'AS contient
  son propre AS (détection de boucle). Les sites ne peuvent donc pas se secourir par BGP ; ils
  utilisent leurs adresses unicast pour communiquer. Avec des AS d'origine différents, le préfixe
  a plusieurs origines (*MOAS*) : il faut alors une ROA RPKI pour chacune.
- Une instance qui n'a qu'un fournisseur n'a besoin d'aucune route : une route par défaut vers
  lui suffit ; elle refuse tout en entrée (`route-map DENY-ALL deny 10`).

« Le plus proche » devient « le chemin d'AS le plus court » : un client peut être servi par une
instance lointaine si elle est à moins d'AS que l'instance voisine.
""": """
On the Internet, each site of the operator of the service announces **the same prefix** in BGP to
its providers and its peers. The other ASes receive several paths to this prefix and choose one
with the BGP decision process (local preference, then **shortest AS path**, origin, MED, eBGP
rather than iBGP, IGP cost to the next hop…).

- **At least a /24**: operators filter IPv4 prefixes longer than a /24 (/48 in IPv6). So one
  announces a /24 that contains the service address, and not the /32 of the service.
- **A route for `network`**: FRR only announces a prefix declared by `network` if an identical
  route exists in its table (`bgp network import-check`); otherwise the prefix appears without
  `*` (not valid) in `show bgp ipv4 unicast`. One creates a dead-end route:
  `ip route <prefix> blackhole` (for example `ip route 198.51.100.0/24 blackhole`). The service address, put on `lo`, is more specific and
  is still delivered locally; the other addresses of the /24 go to the bin.
- **An explicit policy**: FRR applies RFC 8212 (`bgp ebgp-requires-policy`): without an outbound
  route-map (or prefix-list) towards an eBGP peer, it sends it nothing; without an inbound
  policy, it accepts nothing. `show bgp summary` then shows `(Policy)`. Only announce the prefix
  of the service: an instance has no business carrying the traffic of others (it is not a
  transit AS).
- **The same origin AS** at every site (the most common case): a site never receives the route
  of another site, since every BGP router rejects a route whose AS path contains its own AS (loop
  detection). The sites therefore cannot back each other up through BGP; they use their unicast
  addresses to communicate. With different origin ASes, the prefix has several origins (*MOAS*):
  an RPKI ROA is then needed for each of them.
- An instance that has only one provider needs no route: a default route to it is enough; it
  refuses everything inbound (`route-map DENY-ALL deny 10`).

"The nearest" becomes "the shortest AS path": a client may be served by a distant instance if it
is fewer ASes away than the neighbouring instance.
""",
    "Ingénierie du trafic": "Traffic engineering",
    """
L'opérateur influence le choix des autres AS par ce qu'il annonce, avec une route-map de sortie :

- **Allonger le chemin d'AS** (*AS-path prepending*) : `set as-path prepend <AS> [<AS>…]`
  (par exemple `set as-path prepend 64500 64500 64500`) répète son propre AS. Les AS qui ont un chemin plus court préfèrent l'autre site : on en fait
  un site de **secours**, qui ne reçoit le trafic que si les autres disparaissent. À longueur
  égale, d'autres critères départagent (origine, MED, router-id…) : un seul ajout ne suffit pas
  toujours. Un fournisseur qui donne une préférence locale plus forte aux routes de ses clients
  ignore le prepending ; beaucoup proposent des **communautés** pour la faire baisser.
- **Les communautés bien connues** (RFC 1997) : `no-export` (`65535:65281`) demande au voisin
  d'utiliser la route et de la diffuser dans son AS, mais de **ne l'annoncer à aucun pair eBGP** ;
  `no-advertise` interdit même de la diffuser. Les serveurs racine s'en servent pour leurs
  **nœuds locaux** : une instance installée chez un opérateur ou à un point d'échange, annoncée
  avec `no-export`, ne sert que cet opérateur et ses utilisateurs, tandis que les **nœuds
  globaux** sont annoncés à tout Internet. Forme générale : `set community <communauté>` dans
  la route-map de sortie (`no-export`, `no-advertise` ou `AS:n`), par exemple :

```
route-map TO-ISP permit 10
 match ip address prefix-list ANYCAST
 set community no-export
 exit
```

FRR envoie les communautés à ses voisins sans réglage particulier. Une modification de route-map
est appliquée aux annonces au bout de quelques secondes (`bgp route-map delay-timer`, 5 s) ;
`clear bgp * soft out` force une nouvelle annonce. `show bgp ipv4 unicast PRÉFIXE` détaille chaque
chemin, avec ses communautés.

Un routeur met **toujours son propre AS en tête** du chemin quand il annonce une route à un
voisin eBGP : annoncée avec `set as-path prepend 64500 64500 64500`, une route d'origine locale
arrive chez le voisin avec le chemin `64500 64500 64500 64500`.
`show bgp ipv4 unicast neighbors X advertised-routes` montre ce qui est annoncé à X après la
route-map de sortie, mais sans cet AS ajouté à l'envoi ; et son tableau n'affiche pas le chemin
allongé d'une route d'origine locale :
`show bgp ipv4 unicast neighbors X advertised-routes detail` (ou `json`) l'affiche.
""": """
The operator influences the choice of the other ASes through what it announces, with an outbound
route-map:

- **Lengthen the AS path** (*AS-path prepending*): `set as-path prepend <AS> [<AS>…]`
  (for example `set as-path prepend 64500 64500 64500`) repeats its own AS. The ASes that have a shorter path prefer the other site: this makes it a
  **backup** site, which only receives the traffic if the others disappear. With equal lengths,
  other criteria decide (origin, MED, router-id…): a single addition is not always enough. A
  provider that gives a higher local preference to the routes of its customers ignores the
  prepending; many offer **communities** to lower it.
- **The well-known communities** (RFC 1997): `no-export` (`65535:65281`) asks the neighbour to
  use the route and to spread it within its AS, but to **announce it to no eBGP peer**;
  `no-advertise` even forbids spreading it. The root servers use it for their **local nodes**:
  an instance installed at an operator or at an exchange point, announced with `no-export`, only
  serves that operator and its users, while the **global nodes** are announced to the whole
  Internet. General form: `set community <community>` in the outbound route-map
  (`no-export`, `no-advertise` or `AS:n`), for example:

```
route-map TO-ISP permit 10
 match ip address prefix-list ANYCAST
 set community no-export
 exit
```

FRR sends communities to its neighbours without any particular setting. A route-map change is
applied to the announcements after a few seconds (`bgp route-map delay-timer`, 5 s);
`clear bgp * soft out` forces a new announcement. `show bgp ipv4 unicast PREFIX` details each
path, with its communities.

A router **always puts its own AS first** in the path when it announces a route to an eBGP
neighbour: announced with `set as-path prepend 64500 64500 64500`, a locally originated route
reaches the neighbour with the path `64500 64500 64500 64500`.
`show bgp ipv4 unicast neighbors X advertised-routes` shows what is announced to X after the
outbound route-map, but without that AS added when sending; and its table does not show the
lengthened path of a locally originated route:
`show bgp ipv4 unicast neighbors X advertised-routes detail` (or `json`) shows it.
""",
    "FRR : rappels": "FRR: reminders",
    """
Les routeurs et les instances font tourner **FRRouting** ; on le configure avec `vtysh`
(`configure terminal`, les commandes, `end`, puis `write` pour enregistrer dans
`/etc/frr/frr.conf`). Une commande se supprime en la préfixant par `no`, et peut être passée depuis
le shell : `vtysh -c "show ip route"`. Les démons actifs sont dans `/etc/frr/daemons`.

OSPF, la forme générale (dans `vtysh`, après `configure terminal`) :

```
router ospf
 ospf router-id <adresse>
 network <préfixe> area <aire>
 exit
```

Par exemple, sur une instance (l'adresse du service sur `lo`, l'adresse unicast `203.0.113.2`
sur `eth0`) :

```
ip addr add 192.0.2.53/32 dev lo                 # shell
vtysh
configure terminal
 router ospf
  ospf router-id 203.0.113.2
  network 203.0.113.0/24 area 0
  network 192.0.2.53/32 area 0
  exit
 end
write
```

FRR refuse de mélanger les instructions `network` et `ip ospf area` (mode interface) dans un même
processus : choisissez l'une des deux formes.

BGP, la forme générale :

```
ip route <préfixe> blackhole
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit|deny <n>
 match ip address prefix-list <nom>
 exit
router bgp <AS>
 bgp router-id <adresse>
 neighbor <adresse> remote-as <AS du voisin>
 address-family ipv4 unicast
  network <préfixe>
  neighbor <adresse> route-map <nom> in|out
  exit-address-family
 exit
```

Par exemple, sur une instance (AS 64500, fournisseur `203.0.113.5` dans l'AS 65010) :

```
configure terminal
 ip route 198.51.100.0/24 blackhole
 ip prefix-list ANYCAST seq 10 permit 198.51.100.0/24
 route-map TO-ISP permit 10
  match ip address prefix-list ANYCAST
  exit
 route-map DENY-ALL deny 10
  exit
 router bgp 64500
  bgp router-id 203.0.113.6
  neighbor 203.0.113.5 remote-as 65010
  address-family ipv4 unicast
   network 198.51.100.0/24
   neighbor 203.0.113.5 route-map DENY-ALL in
   neighbor 203.0.113.5 route-map TO-ISP out
   exit-address-family
  exit
 end
write
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip ospf neighbor` | les adjacences |
| `show ip ospf` | le router-id, ASBR ou non |
| `show ip ospf database router` / `external` | les LSA de routeur (liens *stub*) / de type 5 |
| `show ip ospf route` | les routes d'OSPF, leur coût et leur type |
| `show bgp summary` | les sessions BGP, les préfixes reçus et envoyés, `(Policy)` |
| `show bgp ipv4 unicast [PRÉFIXE]` | la table BGP, le détail des chemins d'un préfixe |
| `show bgp ipv4 unicast neighbors X advertised-routes [detail]` | ce qui est annoncé au voisin X (`detail` : avec le chemin d'AS, section @@ref:te@@) |
| `show bfd peers` | les sessions BFD |
| `show ip route` | la table de zebra |

Documentation : [FRR — OSPF](https://docs.frrouting.org/en/latest/ospfd.html),
[BGP](https://docs.frrouting.org/en/latest/bgp.html), [BFD](https://docs.frrouting.org/en/latest/bfd.html).
""": """
The routers and the instances run **FRRouting**; it is configured with `vtysh`
(`configure terminal`, the commands, `end`, then `write` to save into
`/etc/frr/frr.conf`). A command is removed by prefixing it with `no`, and can be passed from
the shell: `vtysh -c "show ip route"`. The active daemons are in `/etc/frr/daemons`.

OSPF, the general form (in `vtysh`, after `configure terminal`):

```
router ospf
 ospf router-id <address>
 network <prefix> area <area>
 exit
```

For example, on an instance (the service address on `lo`, the unicast address `203.0.113.2`
on `eth0`):

```
ip addr add 192.0.2.53/32 dev lo                 # shell
vtysh
configure terminal
 router ospf
  ospf router-id 203.0.113.2
  network 203.0.113.0/24 area 0
  network 192.0.2.53/32 area 0
  exit
 end
write
```

FRR refuses to mix `network` statements and `ip ospf area` (interface mode) in the same
process: choose one of the two forms.

BGP, the general form:

```
ip route <prefix> blackhole
ip prefix-list <name> seq <n> permit <prefix>
route-map <name> permit|deny <n>
 match ip address prefix-list <name>
 exit
router bgp <AS>
 bgp router-id <address>
 neighbor <address> remote-as <AS of the neighbour>
 address-family ipv4 unicast
  network <prefix>
  neighbor <address> route-map <name> in|out
  exit-address-family
 exit
```

For example, on an instance (AS 64500, provider `203.0.113.5` in AS 65010):

```
configure terminal
 ip route 198.51.100.0/24 blackhole
 ip prefix-list ANYCAST seq 10 permit 198.51.100.0/24
 route-map TO-ISP permit 10
  match ip address prefix-list ANYCAST
  exit
 route-map DENY-ALL deny 10
  exit
 router bgp 64500
  bgp router-id 203.0.113.6
  neighbor 203.0.113.5 remote-as 65010
  address-family ipv4 unicast
   network 198.51.100.0/24
   neighbor 203.0.113.5 route-map DENY-ALL in
   neighbor 203.0.113.5 route-map TO-ISP out
   exit-address-family
  exit
 end
write
```

| command | what it shows |
|---------|---------------|
| `show ip ospf neighbor` | the adjacencies |
| `show ip ospf` | the router-id, ASBR or not |
| `show ip ospf database router` / `external` | the router LSAs (*stub* links) / the type 5 LSAs |
| `show ip ospf route` | the OSPF routes, their cost and their type |
| `show bgp summary` | the BGP sessions, the prefixes received and sent, `(Policy)` |
| `show bgp ipv4 unicast [PREFIX]` | the BGP table, the details of the paths of a prefix |
| `show bgp ipv4 unicast neighbors X advertised-routes [detail]` | what is announced to neighbour X (`detail`: with the AS path, section @@ref:te@@) |
| `show bfd peers` | the BFD sessions |
| `show ip route` | the zebra table |

Documentation: [FRR — OSPF](https://docs.frrouting.org/en/latest/ospfd.html),
[BGP](https://docs.frrouting.org/en/latest/bgp.html), [BFD](https://docs.frrouting.org/en/latest/bfd.html).
""",
    "Diagnostic": "Diagnostics",
    """
- `dig @ADRESSE id.server CH TXT +short` : quelle instance répond ;
- `ip route get ADRESSE`, `traceroute -n ADRESSE` : le prochain saut choisi, le chemin suivi ;
- `ip -br addr show dev lo` : les adresses de bouclage d'une instance ;
- `tcpdump -ni eth0 port 53` : les requêtes qui arrivent et l'adresse source des réponses ;
- `/var/log/frr/frr.log` : le journal de FRR ; au démarrage, il peut contenir des lignes `ERROR`
  de zebra sans conséquence (`NB_OP_CHANGE: oper_walk_done: ERROR: …`, `can't send message on
  closed connection`) : cherchez les lignes d'OSPF et de BGP ;
- `unbound-checkconf` : vérifie la configuration d'unbound ; les conteneurs n'ont pas de syslog :
  pour voir le journal d'unbound, arrêtez-le (`systemctl stop unbound`) et relancez-le au premier
  plan avec `unbound -dd -v` (`-dd` : journal sur la sortie d'erreur).

| symptôme | causes à vérifier |
|----------|-------------------|
| une route vers le service mais pas de réponse | service arrêté ou bloqué sur l'instance choisie (health check), instance parasite qui annonce l'adresse sans service, adresse du service absente de l'instance |
| `dig` sans réponse (`timed out`) alors que `tcpdump` voit passer la réponse | l'instance répond depuis son adresse unicast (serveur UDP sans `IP_PKTINFO`) |
| routes vers le service qui apparaissent et disparaissent | router-id dupliqué, health check qui interroge l'adresse du service |
| une instance n'attire aucun client | adresse mal saisie, réseau non annoncé, adjacence absente, métrique externe |
| préfixe BGP absent chez le fournisseur | `(Policy)` dans `show bgp summary`, préfixe non valide (`network` sans route), préfixe trop long filtré, session non établie |
""": """
- `dig @ADDRESS id.server CH TXT +short`: which instance answers;
- `ip route get ADDRESS`, `traceroute -n ADDRESS`: the chosen next hop, the path followed;
- `ip -br addr show dev lo`: the loopback addresses of an instance;
- `tcpdump -ni eth0 port 53`: the queries that arrive and the source address of the answers;
- `/var/log/frr/frr.log`: the FRR log; at start, it may hold harmless `ERROR` lines of zebra
  (`NB_OP_CHANGE: oper_walk_done: ERROR: …`, `can't send message on closed connection`): look
  for the lines of OSPF and BGP;
- `unbound-checkconf`: checks the configuration of unbound; the containers have no syslog: to
  see the log of unbound, stop it (`systemctl stop unbound`) and start it again in the
  foreground with `unbound -dd -v` (`-dd`: log on standard error).

| symptom | causes to check |
|---------|-----------------|
| a route to the service but no answer | service stopped or hung on the chosen instance (health check), rogue instance announcing the address without the service, service address missing from the instance |
| `dig` without an answer (`timed out`) while `tcpdump` sees the answer go by | the instance answers from its unicast address (UDP server without `IP_PKTINFO`) |
| routes to the service that appear and disappear | duplicate router-id, health check that queries the service address |
| an instance attracts no client | mistyped address, network not announced, missing adjacency, external metric |
| BGP prefix missing at the provider | `(Policy)` in `show bgp summary`, prefix not valid (`network` without a route), prefix too long and filtered, session not established |
""",
    "Partie 1 : solution (instance la plus proche)": "Part 1: solution (nearest instance)",
    "Partie 2 : solution (principale et secours)": "Part 2: solution (primary and backup)",
    "Partie 3 : solution (health check)": "Part 3: solution (health check)",
    "Partie 4 : solution (dépannage OSPF)": "Part 4: solution (OSPF troubleshooting)",
    "Partie 5 : solution (BGP)": "Part 5: solution (BGP)",
    "Partie 6 : solution (ingénierie du trafic)": "Part 6: solution (traffic engineering)",
    "Partie 7 : solution (dépannage BGP)": "Part 7: solution (BGP troubleshooting)",
    "Bonus : solution (BFD)": "Bonus: solution (BFD)",
    "Bonus : solution (ECMP par flux)": "Bonus: solution (per-flow ECMP)",
    "Solution de référence : toutes les parties, bonus compris, formulaires remplis": "Reference solution: every part, bonuses included, forms filled",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente l'anycast, ses usages, son fonctionnement avec OSPF
puis avec BGP, le suivi de l'état du service, BFD, ECMP, et rappelle la configuration de FRR.

**Le réseau.** Il est fait de **neuf sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma. Chaque site héberge son propre exemplaire du service : un service DNS (unbound)
installé sur plusieurs **instances** `*_dnsN`.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- **Adresse du service** : `{s_o}` dans les sites OSPF (`near`, `prim`, `hc`, `ofix`, `bfd`,
  `ecmp`) ; préfixe anycast `{prefix}` et adresse `{s_b}` dans les sites BGP (`bgp`, `te`,
  `bfix`). Le nom `anycast` la désigne dans les fichiers `/etc/hosts`.
- Sur chaque instance, unbound répond à `dig @ADRESSE id.server CH TXT +short` par le nom de la
  machine (section @@ref:service@@).
- Les routeurs et les instances font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`
  (section @@ref:frr@@). Les routeurs des sites OSPF sont configurés (aire 0, router-id = adresse
  de bouclage) ; les routeurs des opérateurs (`*_isp*`) n'ont pas de terminal.
- Toutes les adresses unicast sont en place ; chaque instance a une route par défaut vers son
  routeur.
- Les fichiers `/etc/hosts` contiennent les noms : `near_r2-eth1` désigne l'adresse de
  l'interface `eth1` de `near_r2`, `near_r2-lo` son adresse de bouclage.
- AS de l'opérateur du service : **{asn}** ; opérateurs A, B, C : AS 65010, 65020, 65030.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPF, de BGP et de BFD, les tables de
routage, et interroge le service depuis les routeurs et les clients pour savoir quelle instance
répond. Elle **perturbe deux sites** pendant une vingtaine de secondes : elle fige puis arrête
unbound sur `hc_dns1` et `hc_dns2` (partie 3) et coupe `bfd_dns1` pendant {cut} s (bonus BFD) ; elle
remet tout en place ensuite.
""": """
Read the **Informations** tab: it presents anycast, its uses, how it works with OSPF then with
BGP, tracking the state of the service, BFD, ECMP, and recalls the configuration of FRR.

**The network.** It is made of **nine independent sites**, one per part, each with its colour
on the schema. Each site hosts its own copy of the service: a DNS service (unbound) installed on
several **instances** `*_dnsN`.

| part | site | machines |
|------|------|----------|
{site_rows}

- **Service address**: `{s_o}` in the OSPF sites (`near`, `prim`, `hc`, `ofix`, `bfd`,
  `ecmp`); anycast prefix `{prefix}` and address `{s_b}` in the BGP sites (`bgp`, `te`,
  `bfix`). The name `anycast` designates it in the `/etc/hosts` files.
- On each instance, unbound answers `dig @ADDRESS id.server CH TXT +short` with the name of the
  machine (section @@ref:service@@).
- The routers and the instances run **FRRouting** (FRR): configure them with `vtysh`
  (section @@ref:frr@@). The routers of the OSPF sites are configured (area 0, router-id =
  loopback address); the routers of the operators (`*_isp*`) have no terminal.
- All the unicast addresses are in place; each instance has a default route to its
  router.
- The `/etc/hosts` files contain the names: `near_r2-eth1` designates the address of
  interface `eth1` of `near_r2`, `near_r2-lo` its loopback address.
- AS of the operator of the service: **{asn}**; operators A, B, C: AS 65010, 65020, 65030.

**Addressing plan.** The links between two machines are /30s, the other networks /24s.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`).

**Evaluation.** Each evaluation reads your answers, the state of OSPF, BGP and BFD, the routing
tables, and queries the service from the routers and the clients to find out which instance
answers. It **disturbs two sites** for about twenty seconds: it freezes then stops unbound on
`hc_dns1` and `hc_dns2` (part 3) and cuts `bfd_dns1` off for {cut} s (BFD bonus); it puts
everything back in place afterwards.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_near`, `solve_prim`, `solve_hc`, `solve_ofix`, `solve_bgp`,
`solve_te`, `solve_bfix`, `solve_bfd` et `solve_ecmp` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes et attend la convergence d'OSPF (toutes les adjacences `Full`, jusqu'à
{wait} s sur un projet qui vient de démarrer) : une évaluation lancée dès son retour donne tous les
points, bonus compris.

Les pannes du site `ofix` : `ospf router-id {s_o}` sur `ofix_dns1` et `ofix_dns2` ; unbound de
`ofix_dns2` sans `interface-automatic` ; `{s_o}/32` sur `lo` de `ofix_r2`, annoncée ; `{typo}` au
lieu de `{s_o}` sur `ofix_dns1`. Celles du site `bfix` : `bfix_dns1` sans route-map de sortie et
annonçant `{s_b}/32` ; `bfix_dns2` sans route `blackhole` pour `{prefix}` et sans `{s_b}` sur `lo`.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance.
The states `solve_near`, `solve_prim`, `solve_hc`, `solve_ofix`, `solve_bgp`, `solve_te`,
`solve_bfix`, `solve_bfd` and `solve_ecmp` (*Apply Configuration* tab) apply the solution of a
single part and fill in its forms. The state `final` applies them all and waits for OSPF to
converge (every adjacency `Full`, up to {wait} s on a project that has just started): an
evaluation launched as soon as it returns gives every point, bonuses included.

The faults of the `ofix` site: `ospf router-id {s_o}` on `ofix_dns1` and `ofix_dns2`; unbound of
`ofix_dns2` without `interface-automatic`; `{s_o}/32` on `lo` of `ofix_r2`, announced; `{typo}`
instead of `{s_o}` on `ofix_dns1`. Those of the `bfix` site: `bfix_dns1` without an outbound
route-map and announcing `{s_b}/32`; `bfix_dns2` without a `blackhole` route for `{prefix}` and
without `{s_b}` on `lo`.
""",
    "Partie 1 — OSPF : l'instance la plus proche (site near)": "Part 1 — OSPF: the nearest instance (site near)",
    "Anycast dans OSPF : l'instance la plus proche": "Anycast in OSPF: the nearest instance",
    """
Les routeurs `near_r1`, `near_r2` et `near_r3` forment une ligne et font tourner OSPF (aire 0).
L'instance `near_dns1` est derrière `near_r1`, l'instance `near_dns2` derrière `near_r3`. Les deux
instances ont unbound, et FRR avec le démon `ospfd`, mais rien de configuré.

1. Sur `near_dns1` et `near_dns2` : posez l'adresse du service `{s}/32` sur `lo`, puis configurez
   OSPF (sections @@ref:ospf@@ et @@ref:frr@@) : **router-id = l'adresse unicast de l'instance**
   (section @@ref:router-id@@), son réseau et l'adresse du service dans l'aire 0.
2. Vérifiez les adjacences, puis, depuis chaque routeur, quelle instance répond
   (`dig @{s} id.server CH TXT +short`) et par quel chemin (`ip route get {s}`, `show ip ospf
   route`).
3. Regardez la route de `near_r2` vers `{s}` : combien de prochains sauts ? Lancez plusieurs fois
   `dig` depuis `near_r2` : est-ce toujours la même instance qui répond ?
""": """
The routers `near_r1`, `near_r2` and `near_r3` form a line and run OSPF (area 0). The instance
`near_dns1` is behind `near_r1`, the instance `near_dns2` behind `near_r3`. Both instances have
unbound, and FRR with the `ospfd` daemon, but nothing is configured.

1. On `near_dns1` and `near_dns2`: put the service address `{s}/32` on `lo`, then configure
   OSPF (sections @@ref:ospf@@ and @@ref:frr@@): **router-id = the unicast address of the
   instance** (section @@ref:router-id@@), its network and the service address in area 0.
2. Check the adjacencies, then, from each router, which instance answers
   (`dig @{s} id.server CH TXT +short`) and through which path (`ip route get {s}`, `show ip ospf
   route`).
3. Look at the route of `near_r2` to `{s}`: how many next hops? Run `dig` several times from
   `near_r2`: is it always the same instance that answers?
""",
    """
**Indice 1.** L'annonce de l'adresse par une instance est le premier cas de la section @@ref:ospf@@ ;
l'exemple OSPF de la section @@ref:frr@@ montre la suite complète des commandes, du shell à `write`. Les
réseaux et les adresses unicast sont dans le plan d'adressage de la question « Organisation du TP ».
""": """
**Hint 1.** The announcement of the address by an instance is the first case of section @@ref:ospf@@;
the OSPF example of section @@ref:frr@@ shows the whole sequence of commands, from the shell to `write`.
The networks and the unicast addresses are in the addressing plan of the question "Organisation of the
lab".
""",
    """
**Indice 2.**

- Écrivez `ospf router-id` **avant** les lignes `network`. Changé plus tard, il reste sans effet : FRR
  répond `For this router-id change to take effect, use "clear ip ospf process" command`.
- Il faut les deux : l'adresse sur `lo` (dans le shell) et sa ligne `network {s}/32 area 0`. Une ligne
  `network` ne crée pas d'adresse, elle annonce celles qui existent.
- `show ip ospf neighbor` sur le routeur : l'instance reste une dizaine de secondes à `Init/DROther`,
  puis passe à `Full` ; la route vers le service suit quelques secondes après.
- La route de `near_r2` n'est complète qu'une fois les **deux** instances configurées.
""": """
**Hint 2.**

- Write `ospf router-id` **before** the `network` lines. Changed later, it has no effect: FRR answers
  `For this router-id change to take effect, use "clear ip ospf process" command`.
- Both are needed: the address on `lo` (in the shell) and its line `network {s}/32 area 0`. A `network`
  line creates no address, it announces those that exist.
- `show ip ospf neighbor` on the router: the instance stays at `Init/DROther` for about ten seconds,
  then goes to `Full`; the route to the service follows a few seconds later.
- The route of `near_r2` is complete only once **both** instances are configured.
""",
    """
**Indice 3.** Sur `near_dns1` **et** sur `near_dns2`, dans le shell :

```
ip addr add {s}/32 dev lo
```

Puis dans `vtysh`, après `configure terminal`, sur `near_dns1` :

```
{dns1}
```

et sur `near_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** On `near_dns1` **and** on `near_dns2`, in the shell:

```
ip addr add {s}/32 dev lo
```

Then in `vtysh`, after `configure terminal`, on `near_dns1`:

```
{dns1}
```

and on `near_dns2`:

```
{dns2}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

`near_r1` est servi par `near_dns1`, `near_r3` par `near_dns2` ; `near_r2` est à égale distance
(coût {cost} : {dc} jusqu'au routeur voisin, {dc} jusqu'à l'instance, 0 pour une adresse de `lo`) et
sa route a deux prochains sauts. Ses propres requêtes partent toujours vers la même instance
(empreinte calculée sur les adresses : section @@ref:ecmp@@).

Évaluation : `near_adj` (2 : `near_dns1` et `near_dns2` voisins `Full` de leur routeur),
`near_rid` (2 : router-id = adresse unicast), `near_r1`, `near_r3` (3 chacun : route OSPF vers
l'instance voisine et réponse de cette instance), `near_ecmp` (4 : deux prochains sauts sur
`near_r2`), `near_r2` (2 : `near_r2` obtient une réponse).
""": """
**Solution.**

{solution}

`near_r1` is served by `near_dns1`, `near_r3` by `near_dns2`; `near_r2` is at equal distance
(cost {cost}: {dc} to the neighbouring router, {dc} to the instance, 0 for an address of `lo`)
and its route has two next hops. Its own queries always go to the same instance (hash computed on
the addresses: section @@ref:ecmp@@).

Evaluation: `near_adj` (2: `near_dns1` and `near_dns2` `Full` neighbours of their router),
`near_rid` (2: router-id = unicast address), `near_r1`, `near_r3` (3 each: OSPF route to the
neighbouring instance and answer from that instance), `near_ecmp` (4: two next hops on
`near_r2`), `near_r2` (2: `near_r2` gets an answer).
""",
    "Observations sur le site near": "Observations on the near site",
    """
- coût de la route de `near_r2` vers l'adresse du service (`show ip ospf route`) : @@{cost:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{hops:[0-9]+}@@
- un routeur envoie les paquets destinés à l'adresse du service vers l'instance :
  @@{nearest:>la moins coûteuse au sens d'OSPF>>>cost|la plus proche géographiquement>>>geo|la première configurée>>>first|choisie au hasard pour chaque paquet>>>random}@@
- on fixe le router-id des instances parce que :
  @@{rid:>sinon FRR peut prendre l'adresse du service, la même sur toutes les instances>>>duplicate|le router-id doit être l'adresse annoncée>>>announced|OSPF ne démarre pas sans router-id>>>required|cela accélère la convergence>>>faster}@@
""": """
- cost of the route of `near_r2` to the service address (`show ip ospf route`): @@{cost:[0-9]+}@@
- number of next hops of this route: @@{hops:[0-9]+}@@
- a router sends the packets destined to the service address to the instance:
  @@{nearest:>the cheapest in the OSPF sense>>>cost|the nearest geographically>>>geo|the first one configured>>>first|chosen at random for each packet>>>random}@@
- the router-id of the instances is set because:
  @@{rid:>otherwise FRR may take the service address, the same on every instance>>>duplicate|the router-id must be the announced address>>>announced|OSPF does not start without a router-id>>>required|it speeds up convergence>>>faster}@@
""",
    """
**Indice 1.** Le coût et les prochains sauts se lisent sur `near_r2`, dans `show ip ospf route`, à la
ligne de l'adresse du service. Les deux choix sont expliqués dans les sections @@ref:ospf@@ et
@@ref:router-id@@.
""": """
**Hint 1.** The cost and the next hops are read on `near_r2`, in `show ip ospf route`, on the line of
the service address. The two choices are explained in sections @@ref:ospf@@ and @@ref:router-id@@.
""",
    """
**Indice 2.**

- Lisez la route quand les deux instances du site sont `Full` : avant, elle n'a pas sa forme définitive.
- Le coût est entre crochets dans `show ip ospf route`. Le `metric` de `ip route show` n'est pas ce
  coût : FRR y met la même valeur pour toutes les routes d'OSPF.
- Un coût OSPF est une somme : celui de chaque interface de **sortie** sur le chemin, plus celui du lien
  *stub* qui porte l'adresse (section @@ref:ospf@@). Refaites-la pour vérifier votre lecture.
""": """
**Hint 2.**

- Read the route when both instances of the site are `Full`: before that, it does not have its final
  form.
- The cost is between square brackets in `show ip ospf route`. The `metric` of `ip route show` is not
  this cost: FRR puts the same value there for every OSPF route.
- An OSPF cost is a sum: that of each **outgoing** interface on the path, plus that of the *stub* link
  which carries the address (section @@ref:ospf@@). Do it again to check what you read.
""",
    """
**Indice 3.** Sur `near_r2` :

```
vtysh -c "show ip ospf route"
vtysh -c "show ip ospf interface"
```

Dans le premier affichage, prenez la ligne `N    {s}/32` : le nombre entre crochets est le coût, et
chaque ligne `via` qui la suit est un prochain saut. Le second donne le coût (`Cost`) de chaque
interface, pour refaire la somme.

Pour les choix, regardez vers quelle instance `near_r1` et `near_r3` envoient leurs paquets
(`ip route get {s}`). Pour le router-id, retirez-le un instant sur `near_dns1` (`no ospf router-id` sous
`router ospf`, `end`, `clear ip ospf process`), lisez la première ligne de `show ip ospf`, puis
remettez-le, avec un nouveau `clear ip ospf process`.
""": """
**Hint 3.** On `near_r2`:

```
vtysh -c "show ip ospf route"
vtysh -c "show ip ospf interface"
```

In the first output, take the line `N    {s}/32`: the number between square brackets is the cost, and
each `via` line that follows it is a next hop. The second one gives the cost (`Cost`) of each interface,
to do the sum again.

For the choices, look at the instance to which `near_r1` and `near_r3` send their packets
(`ip route get {s}`). For the router-id, remove it for a moment on `near_dns1` (`no ospf router-id`
under `router ospf`, `end`, `clear ip ospf process`), read the first line of `show ip ospf`, then put it
back, with another `clear ip ospf process`.
""",
    """
**Solution.** Coût **{cost}** ; **2** prochains sauts ; **la moins coûteuse au sens d'OSPF** ;
**sinon FRR peut prendre l'adresse du service** (la plus grande adresse de bouclage), la même sur
toutes les instances : router-id dupliqué.

Évaluation : `near_q_cost`, `near_q_hops` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `near_q_nearest`, `near_q_rid` (1 chacun).
""": """
**Solution.** Cost **{cost}**; **2** next hops; **the cheapest in the OSPF sense**;
**otherwise FRR may take the service address** (the highest loopback address), the same on every
instance: duplicate router-id.

Evaluation: `near_q_cost`, `near_q_hops` (1 each) and, for the instructor only (choice from a
list), `near_q_nearest`, `near_q_rid` (1 each).
""",
    "adjacences des instances avec leur routeur": "adjacencies of the instances with their router",
    "router-id des instances = leur adresse unicast": "router-id of the instances = their unicast address",
    "near_r1 servi par near_dns1": "near_r1 served by near_dns1",
    "near_r3 servi par near_dns2": "near_r3 served by near_dns2",
    "deux prochains sauts de near_r2 vers le service": "two next hops from near_r2 to the service",
    "near_r2 obtient une réponse": "near_r2 gets an answer",
    "coût de la route de near_r2": "cost of the route of near_r2",
    "nombre de prochains sauts": "number of next hops",
    "choix de l'instance": "choice of the instance",
    "rôle du router-id": "role of the router-id",
    "Partie 2 — OSPF : principale et secours (site prim)": "Part 2 — OSPF: primary and backup (site prim)",
    "Instance principale et instance de secours": "Primary instance and backup instance",
    """
Les routeurs `prim_r1` et `prim_r2` sont reliés ; l'instance `prim_dns1` est derrière `prim_r1`,
l'instance `prim_dns2` derrière `prim_r2`. Les instances font déjà tourner OSPF avec leur routeur
(router-id = leur adresse unicast) et portent l'adresse du service `{s}/32` sur `lo`, **sans
l'annoncer**.

On veut que **`prim_dns1` reçoive tout le trafic**, `prim_r2` compris, et que `prim_dns2` ne
serve que de secours. Faites annoncer l'adresse du service par chaque instance comme une **route
externe de type 2** (section @@ref:external@@) : métrique **{m1}** sur `prim_dns1`, **{m2}** sur
`prim_dns2`, et rien d'autre que `{s}/32`.

Vérifiez les LSA de type 5 (`show ip ospf database external`), la route de `prim_r2`
(`show ip ospf route`) et quelle instance répond à `prim_r2`.
""": """
The routers `prim_r1` and `prim_r2` are connected; the instance `prim_dns1` is behind `prim_r1`,
the instance `prim_dns2` behind `prim_r2`. The instances already run OSPF with their router
(router-id = their unicast address) and carry the service address `{s}/32` on `lo`, **without
announcing it**.

We want **`prim_dns1` to receive all the traffic**, `prim_r2` included, and `prim_dns2` to
serve only as a backup. Have each instance announce the service address as a **type 2 external
route** (section @@ref:external@@): metric **{m1}** on `prim_dns1`, **{m2}** on `prim_dns2`,
and nothing other than `{s}/32`.

Check the type 5 LSAs (`show ip ospf database external`), the route of `prim_r2`
(`show ip ospf route`) and which instance answers `prim_r2`.
""",
    """
**Indice 1.** La prefix-list, la route-map et la ligne `redistribute` sont dans la section
@@ref:external@@, avec un exemple pour une instance, et la façon de lire les LSA de type 5 et les routes
`N E2`.
""": """
**Hint 1.** The prefix-list, the route-map and the `redistribute` line are in section
@@ref:external@@, with an example for one instance, and the way to read the type 5 LSAs and the `N E2`
routes.
""",
    """
**Indice 2.**

- N'ajoutez pas `{s}/32` par une ligne `network`, comme dans la partie 1 : l'adresse deviendrait une
  route interne, préférée à toute route externe, et `prim_r2` irait à l'instance la plus proche.
- Le nom de la route-map doit être le même dans `redistribute connected route-map …` : si elle n'existe
  pas, l'instance n'annonce rien.
- `show ip ospf database external` sur `prim_r2` doit montrer deux LSA, une par instance. Une métrique
  20 que vous n'avez pas demandée est la valeur par défaut : la route-map n'est pas appliquée, ou n'a
  pas de `set metric`.
""": """
**Hint 2.**

- Do not add `{s}/32` with a `network` line, as in part 1: the address would become an internal route,
  preferred to any external one, and `prim_r2` would go to the nearest instance.
- The name of the route-map must be the same in `redistribute connected route-map …`: if it does not
  exist, the instance announces nothing.
- `show ip ospf database external` on `prim_r2` must show two LSAs, one per instance. A metric of 20
  that you did not ask for is the default value: the route-map is not applied, or has no `set metric`.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `prim_dns1` :

```
{dns1}
```

et sur `prim_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `prim_dns1`:

```
{dns1}
```

and on `prim_dns2`:

```
{dns2}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

`prim_r2` voit deux LSA de type 5 pour `{s}/32` ; en E2 seule la métrique externe compte : il
prend celle de `prim_dns1` ({m1} < {m2}), à {fwd} de coût (via `prim_r1`), bien que `prim_dns2` soit
plus proche. En E1, avec la même métrique sur les deux instances, il prendrait `prim_dns2`.

Évaluation : `prim_ext1`, `prim_ext2` (3 chacun : LSA de type 5 de l'instance, E2, bonne
métrique), `prim_only` (2 : aucune autre route externe), `prim_r2` (4 : route E2 de `prim_r2` par
`prim_r1` et réponse de `prim_dns1`), `prim_r1` (1 : `prim_r1` servi par `prim_dns1`).
""": """
**Solution.**

{solution}

`prim_r2` sees two type 5 LSAs for `{s}/32`; with E2 only the external metric counts: it takes
the one of `prim_dns1` ({m1} < {m2}), at a cost of {fwd} (via `prim_r1`), although `prim_dns2`
is nearer. With E1, and the same metric on both instances, it would take `prim_dns2`.

Evaluation: `prim_ext1`, `prim_ext2` (3 each: type 5 LSA of the instance, E2, right metric),
`prim_only` (2: no other external route), `prim_r2` (4: E2 route of `prim_r2` through
`prim_r1` and answer from `prim_dns1`), `prim_r1` (1: `prim_r1` served by `prim_dns1`).
""",
    "Observations sur le site prim": "Observations on the prim site",
    """
- coût de `prim_r2` jusqu'à l'ASBR `prim_dns1` (`show ip ospf route`, ligne `R`) : @@{fwd:[0-9]+}@@
- avec `metric-type 1` et la **même** métrique sur les deux instances, `prim_r2` serait servi par :
  @@{e1:>prim_dns2>>>dns2|prim_dns1>>>dns1|les deux (ECMP)>>>both|aucune>>>none}@@
- entre deux routes E2, OSPF compare :
  @@{e2:>la métrique externe seule (le coût jusqu'à l'ASBR départage les égalités)>>>external|la métrique externe plus le coût jusqu'à l'ASBR>>>sum|le coût jusqu'à l'ASBR seul>>>internal|le nombre de routeurs traversés>>>hops}@@
""": """
- cost from `prim_r2` to the ASBR `prim_dns1` (`show ip ospf route`, line `R`): @@{fwd:[0-9]+}@@
- with `metric-type 1` and the **same** metric on both instances, `prim_r2` would be served by:
  @@{e1:>prim_dns2>>>dns2|prim_dns1>>>dns1|both (ECMP)>>>both|neither>>>none}@@
- between two E2 routes, OSPF compares:
  @@{e2:>the external metric alone (the cost to the ASBR breaks ties)>>>external|the external metric plus the cost to the ASBR>>>sum|the cost to the ASBR alone>>>internal|the number of routers crossed>>>hops}@@
""",
    """
**Indice 1.** Le coût jusqu'à l'ASBR se lit sur `prim_r2`, dans le deuxième tableau de
`show ip ospf route` (*OSPF router routing table*), à la ligne `R` de `prim_dns1`. Les deux choix se
déduisent du tableau des types E1 et E2 de la section @@ref:external@@.
""": """
**Hint 1.** The cost to the ASBR is read on `prim_r2`, in the second table of `show ip ospf route`
(*OSPF router routing table*), on the `R` line of `prim_dns1`. The two choices follow from the table of
the types E1 and E2 in section @@ref:external@@.
""",
    """
**Indice 2.**

- Il y a une ligne `R` par ASBR, désigné par son router-id : l'adresse unicast de l'instance. Ne prenez
  pas la ligne de l'autre instance.
- Pour le premier choix, calculez le coût que `prim_r2` donnerait à chaque instance avec une même
  métrique : le tableau de la section @@ref:external@@ dit ce qu'une route E1 additionne.
- Pour le second, comparez les deux nombres entre crochets de la route `N E2` choisie avec ceux
  qu'aurait la route de l'autre instance.
""": """
**Hint 2.**

- There is one `R` line per ASBR, named by its router-id: the unicast address of the instance. Do not
  take the line of the other instance.
- For the first choice, compute the cost that `prim_r2` would give to each instance with one same
  metric: the table of section @@ref:external@@ says what an E1 route adds up.
- For the second one, compare the two numbers between square brackets of the `N E2` route chosen with
  those that the route of the other instance would have.
""",
    """
**Indice 3.** Sur `prim_r2`, une fois la partie 2 configurée :

```
vtysh -c "show ip ospf route"
```

- Les lignes `R    {id1}` (`prim_dns1`) et `R    {id2}` (`prim_dns2`) donnent, entre crochets, le coût
  jusqu'à chaque ASBR.
- En E1, ajoutez la même métrique à ces deux coûts : la plus petite somme gagne.
- En E2, la ligne `N E2 {s}/32` se lit « coût jusqu'à l'ASBR / métrique ». L'autre instance aurait le
  coût de sa ligne `R` et la métrique {m2}, au lieu de {m1} : voyez lequel des deux nombres a décidé.
""": """
**Hint 3.** On `prim_r2`, once part 2 is configured:

```
vtysh -c "show ip ospf route"
```

- The lines `R    {id1}` (`prim_dns1`) and `R    {id2}` (`prim_dns2`) give, between square brackets, the
  cost to each ASBR.
- In E1, add the same metric to these two costs: the smaller sum wins.
- In E2, the line `N E2 {s}/32` reads "cost to the ASBR / metric". The other instance would have the
  cost of its `R` line and the metric {m2}, instead of {m1}: see which of the two numbers decided.
""",
    """
**Solution.** **{fwd}** ; **`prim_dns2`** (E1 : {dc} + métrique contre {fwd} + métrique) ; **la métrique
externe seule**.

Évaluation : `prim_q_fwd` (1) et, pour l'enseignant seulement, `prim_q_e1`, `prim_q_e2` (1 chacun).
""": """
**Solution.** **{fwd}**; **`prim_dns2`** (E1: {dc} + metric against {fwd} + metric); **the
external metric alone**.

Evaluation: `prim_q_fwd` (1) and, for the instructor only, `prim_q_e1`, `prim_q_e2` (1 each).
""",
    "route externe E2 de prim_dns1": "E2 external route of prim_dns1",
    "route externe E2 de prim_dns2": "E2 external route of prim_dns2",
    "seule l'adresse du service est redistribuée": "only the service address is redistributed",
    "prim_r2 servi par prim_dns1": "prim_r2 served by prim_dns1",
    "prim_r1 servi par prim_dns1": "prim_r1 served by prim_dns1",
    "coût jusqu'à l'ASBR": "cost to the ASBR",
    "effet d'E1": "effect of E1",
    "comparaison des E2": "comparison of E2 routes",
    "Partie 3 — OSPF : health check (site hc)": "Part 3 — OSPF: health check (site hc)",
    """
Les routeurs `hc_r1` et `hc_r2` sont reliés ; l'instance `hc_dns1` est derrière `hc_r1`,
l'instance `hc_dns2` derrière `hc_r2`. Tout est configuré : chaque instance annonce `{s}/32` (sur
`lo`) dans OSPF, `hc_r1` est servi par `hc_dns1` et `hc_r2` par `hc_dns2`.

1. **Le trou noir.** Arrêtez unbound sur `hc_dns1` (`systemctl stop unbound`) : que répond le
   service à `hc_r1` ? Que devient sa route vers `{s}` ? Redémarrez unbound.
2. **Le health check.** Sur `hc_dns1` **et** `hc_dns2`, écrivez le script `{script}` qui,
   **toutes les secondes**, interroge unbound sur l'instance elle-même et retire `{s}/32` de `lo`
   quand il ne répond plus, puis la remet quand il répond de nouveau (section @@ref:health@@). Il
   ne doit pas redémarrer unbound. Faites-le tourner en permanence (service systemd
   `anycast-health`).
3. Recommencez l'expérience du 1 et suivez la bascule depuis `hc_r1` (`ip route get {s}`, `dig`).

**Ce que fait l'évaluation.** Elle **fige** unbound sur `hc_dns1` (`kill -STOP` : le processus
existe mais ne répond plus), attend {down} s, vérifie que `hc_r1` est servi par `hc_dns2`, débloque
unbound puis l'**arrête** sur `hc_dns2`, attend {up} s, vérifie que `hc_r1` est de nouveau servi par
`hc_dns1` et que `hc_r2` l'est aussi, redémarre unbound sur `hc_dns2`, attend {up} s et vérifie que
`hc_r2` est de nouveau servi par `hc_dns2`.
""": """
The routers `hc_r1` and `hc_r2` are connected; the instance `hc_dns1` is behind `hc_r1`, the
instance `hc_dns2` behind `hc_r2`. Everything is configured: each instance announces `{s}/32`
(on `lo`) in OSPF, `hc_r1` is served by `hc_dns1` and `hc_r2` by `hc_dns2`.

1. **The black hole.** Stop unbound on `hc_dns1` (`systemctl stop unbound`): what does the
   service answer to `hc_r1`? What becomes of its route to `{s}`? Restart unbound.
2. **The health check.** On `hc_dns1` **and** `hc_dns2`, write the script `{script}` which,
   **every second**, queries unbound on the instance itself and removes `{s}/32` from `lo`
   when it no longer answers, then puts it back when it answers again (section @@ref:health@@).
   It must not restart unbound. Make it run permanently (systemd service
   `anycast-health`).
3. Repeat the experiment of step 1 and follow the failover from `hc_r1` (`ip route get {s}`,
   `dig`).

**What the evaluation does.** It **freezes** unbound on `hc_dns1` (`kill -STOP`: the process
exists but no longer answers), waits {down} s, checks that `hc_r1` is served by `hc_dns2`, thaws
unbound then **stops** it on `hc_dns2`, waits {up} s, checks that `hc_r1` is served by `hc_dns1`
again and that `hc_r2` is too, restarts unbound on `hc_dns2`, waits {up} s and checks that
`hc_r2` is served by `hc_dns2` again.
""",
    """
**Indice 1.** Le squelette du script, l'unité systemd et la liste des précautions sont dans la section
@@ref:health@@ ; il reste à écrire les deux branches du `if`.
""": """
**Hint 1.** The skeleton of the script, the systemd unit and the list of precautions are in section
@@ref:health@@; what is left to write is the two branches of the `if`.
""",
    """
**Indice 2.**

- Essayez les deux branches à la main avant d'écrire le script. Ajouter une adresse déjà présente échoue
  (`Error: ipv4: Address already assigned.`) : cherchez-la d'abord dans `ip -o addr show dev lo`.
- L'oubli courant est `chmod 755` : `systemctl enable --now anycast-health` affiche alors
  `WARNING:systemctl:simple start not active`, et `systemctl status anycast-health` montre `failed`.
- Pour tester, sur `hc_dns1` : `systemctl stop unbound`, et une ou deux secondes après
  `ip -br addr show dev lo` ne montre plus l'adresse du service ; elle revient après
  `systemctl start unbound`. Refaites l'essai avec `pkill -STOP -x unbound`, puis
  `pkill -CONT -x unbound`.
- Le script va sur les **deux** instances : l'évaluation les met en panne l'une après l'autre.
""": """
**Hint 2.**

- Try both branches by hand before writing the script. Adding an address that is already there fails
  (`Error: ipv4: Address already assigned.`): look for it first in `ip -o addr show dev lo`.
- What is usually forgotten is `chmod 755`: `systemctl enable --now anycast-health` then prints
  `WARNING:systemctl:simple start not active`, and `systemctl status anycast-health` shows `failed`.
- To test, on `hc_dns1`: `systemctl stop unbound`, and one or two seconds later
  `ip -br addr show dev lo` no longer shows the service address; it comes back after
  `systemctl start unbound`. Try again with `pkill -STOP -x unbound`, then `pkill -CONT -x unbound`.
- The script goes on **both** instances: the evaluation makes them fail one after the other.
""",
    """
**Indice 3.** Sur `hc_dns1` **et** sur `hc_dns2`, dans `{script}` :

```
#!/bin/sh
{body}
```

dans `{unit}` :

```
{service}
```

puis dans le shell :

```
{start}
```
""": """
**Hint 3.** On `hc_dns1` **and** on `hc_dns2`, in `{script}`:

```
#!/bin/sh
{body}
```

in `{unit}`:

```
{service}
```

then in the shell:

```
{start}
```
""",
    """
**Solution.** Sur les deux instances :

{solution}

Unbound arrêté : `dig` depuis `hc_r1` affiche
`communications error to {s}#53: connection refused` (le noyau de `hc_dns1` refuse le port 53),
puis `no servers could be reached` ; `hc_r1` garde sa route vers `hc_dns1`, qui annonce toujours
l'adresse : c'est un trou noir pour toute sa zone d'attraction. Un unbound figé (`kill -STOP`)
donnerait `timed out`. Avec le health check, l'adresse disparaît de `lo`, ospfd retire le lien de
sa LSA de routeur, et `hc_r1` passe par `hc_r2` vers `hc_dns2` en moins de 2 s (1,7 s mesurées avec
unbound arrêté ; figé, unbound n'est vu qu'à la fin du délai de `dig` : l'adresse disparaît au bout
de 1,8 s environ).

Évaluation : `hc_withdraw1` (3 : `hc_r1` passe par `hc_r2` quand unbound est figé sur `hc_dns1`),
`hc_failover1` (2 : `hc_r1` servi alors par `hc_dns2`), `hc_return1` (2 : retour vers `hc_dns1`
une fois débloqué), `hc_withdraw2` (3 : `hc_r2` passe par `hc_r1` quand unbound est arrêté sur
`hc_dns2`), `hc_failover2` (2), `hc_return2` (2) ; les retours ne comptent qu'après la bascule
correspondante.
""": """
**Solution.** On both instances:

{solution}

Unbound stopped: `dig` from `hc_r1` prints
`communications error to {s}#53: connection refused` (the kernel of `hc_dns1` refuses port 53),
then `no servers could be reached`; `hc_r1` keeps its route to `hc_dns1`, which still announces
the address: a black hole for its whole catchment area. A frozen unbound (`kill -STOP`) would
give `timed out`. With the health check, the address disappears from `lo`, ospfd removes the
link from its router LSA, and `hc_r1` goes through `hc_r2` to `hc_dns2` in less than 2 s (1.7 s
measured with unbound stopped; frozen, unbound is only noticed at the end of the timeout of `dig`: the
address disappears after about 1.8 s).

Evaluation: `hc_withdraw1` (3: `hc_r1` goes through `hc_r2` when unbound is frozen on
`hc_dns1`), `hc_failover1` (2: `hc_r1` then served by `hc_dns2`), `hc_return1` (2: back to
`hc_dns1` once thawed), `hc_withdraw2` (3: `hc_r2` goes through `hc_r1` when unbound is stopped
on `hc_dns2`), `hc_failover2` (2), `hc_return2` (2); the returns only count after the
corresponding failover.
""",
    "Le health check": "The health check",
    """
- le script ne doit pas interroger l'adresse du service parce que :
  @@{anycast:>une fois l'adresse retirée, la requête atteint une autre instance qui répond : le script remet l'adresse et l'annonce oscille>>>flapping|unbound n'écoute pas sur cette adresse>>>listen|la requête serait refusée par access-control>>>refused|ce serait plus lent>>>slow}@@
- un unbound figé (processus présent qui ne répond plus) est détecté par :
  @@{frozen:>une vraie requête DNS avec un délai d'attente>>>query|systemctl is-active unbound>>>active|pidof unbound>>>pidof|ss -lun>>>ss}@@
- délai minimal (en secondes) entre deux émissions d'une même LSA par OSPF : @@{lsa:[0-9]+}@@
""": """
- the script must not query the service address because:
  @@{anycast:>once the address is withdrawn, the query reaches another instance which answers: the script puts the address back and the announcement flaps>>>flapping|unbound does not listen on that address>>>listen|the query would be refused by access-control>>>refused|it would be slower>>>slow}@@
- a frozen unbound (process present but no longer answering) is detected by:
  @@{frozen:>a real DNS query with a timeout>>>query|systemctl is-active unbound>>>active|pidof unbound>>>pidof|ss -lun>>>ss}@@
- minimum delay (in seconds) between two originations of the same LSA by OSPF: @@{lsa:[0-9]+}@@
""",
    """
**Indice 1.** Les trois réponses sont dans la section @@ref:health@@ : les deux premières dans la liste
qui suit le script, la dernière dans le paragraphe sur le délai de bascule. `show ip ospf` sur un
routeur donne aussi ce délai.
""": """
**Hint 1.** The three answers are in section @@ref:health@@: the first two in the list that follows
the script, the last one in the paragraph about the failover delay. `show ip ospf` on a router gives
this delay too.
""",
    """
**Indice 2.**

- Pour la première question, jouez le script à la main sur `hc_dns1`, avec l'adresse du service à la
  place de `127.0.0.1` : adresse retirée de `lo`, qui reçoit la requête, et que fait le script au tour
  suivant ?
- Pour la deuxième, figez unbound et essayez les quatre moyens proposés : un moyen dont le résultat ne
  change pas ne détecte rien.
- Pour la dernière, `show ip ospf` compte en millisecondes (`msecs`) : convertissez.
""": """
**Hint 2.**

- For the first question, play the script by hand on `hc_dns1`, with the service address instead of
  `127.0.0.1`: with the address removed from `lo`, who receives the query, and what does the script do
  at the next turn?
- For the second one, freeze unbound and try the four means proposed: a means whose result does not
  change detects nothing.
- For the last one, `show ip ospf` counts in milliseconds (`msecs`): convert.
""",
    """
**Indice 3.** Sur `hc_dns1`, arrêtez d'abord votre script s'il tourne
(`systemctl stop anycast-health`). L'adresse du service retirée, quelques secondes après, qui répond ?
La dernière ligne remet l'adresse :

```
ip addr del {s}/32 dev lo
sleep 8
dig +time=1 +tries=1 @{s} id.server CH TXT +short
ip addr add {s}/32 dev lo
```

Unbound figé, puis débloqué par la dernière ligne :

```
pkill -STOP -x unbound
systemctl is-active unbound
pidof unbound
ss -lun
dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT
pkill -CONT -x unbound
```

Le délai d'OSPF est à la ligne `LSA minimum interval` de `vtysh -c "show ip ospf"`. Relancez ensuite le
script (`systemctl start anycast-health`).
""": """
**Hint 3.** On `hc_dns1`, first stop your script if it is running (`systemctl stop anycast-health`).
A few seconds after the service address is removed, who answers? The last line puts the address back:

```
ip addr del {s}/32 dev lo
sleep 8
dig +time=1 +tries=1 @{s} id.server CH TXT +short
ip addr add {s}/32 dev lo
```

Unbound frozen, then thawed by the last line:

```
pkill -STOP -x unbound
systemctl is-active unbound
pidof unbound
ss -lun
dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT
pkill -CONT -x unbound
```

The delay of OSPF is on the line `LSA minimum interval` of `vtysh -c "show ip ospf"`. Then start the
script again (`systemctl start anycast-health`).
""",
    """
**Solution.** L'annonce oscillerait ; **une vraie requête DNS** ; **5** s (*MinLSInterval*).

Évaluation : `hc_q_lsa` (1) et, pour l'enseignant seulement, `hc_q_anycast`, `hc_q_frozen` (1 chacun).
""": """
**Solution.** The announcement would flap; **a real DNS query**; **5** s (*MinLSInterval*).

Evaluation: `hc_q_lsa` (1) and, for the instructor only, `hc_q_anycast`, `hc_q_frozen` (1 each).
""",
    "annonce retirée par hc_dns1 (unbound figé)": "announcement withdrawn by hc_dns1 (unbound frozen)",
    "hc_r1 servi par hc_dns2": "hc_r1 served by hc_dns2",
    "retour vers hc_dns1": "back to hc_dns1",
    "annonce retirée par hc_dns2 (unbound arrêté)": "announcement withdrawn by hc_dns2 (unbound stopped)",
    "hc_r2 servi par hc_dns1": "hc_r2 served by hc_dns1",
    "retour vers hc_dns2": "back to hc_dns2",
    "MinLSInterval": "MinLSInterval",
    "pourquoi ne pas interroger l'adresse du service": "why not query the service address",
    "détection d'un processus figé": "detection of a frozen process",
    "Partie 4 — OSPF : dépannage (site ofix)": "Part 4 — OSPF: troubleshooting (site ofix)",
    "Dépannage d'un service anycast dans OSPF": "Troubleshooting an anycast service in OSPF",
    """
Le site `ofix` reprend le plan du site `near` : les routeurs `ofix_r1`, `ofix_r2` et `ofix_r3` en
ligne, l'instance `ofix_dns1` derrière `ofix_r1`, l'instance `ofix_dns2` derrière `ofix_r3`, qui
annoncent toutes deux `{s}/32` dans OSPF. Le résultat attendu : `ofix_r1` servi par `ofix_dns1`,
`ofix_r3` par `ofix_dns2`, et `ofix_r2` avec une route à deux prochains sauts vers les deux
instances.

Ce site a été livré avec **quatre pannes**. Trouvez-les et corrigez-les sans changer le plan
(section @@ref:diagnostic@@) : interrogez le service depuis chaque routeur, lisez les routes
(`show ip ospf route`, `show ip ospf database router`), les adresses de `lo`, les router-id, la
configuration d'unbound, les paquets (`tcpdump`) et le journal `/var/log/frr/frr.log`.
""": """
The `ofix` site repeats the design of the `near` site: the routers `ofix_r1`, `ofix_r2` and
`ofix_r3` in a line, the instance `ofix_dns1` behind `ofix_r1`, the instance `ofix_dns2` behind
`ofix_r3`, both announcing `{s}/32` in OSPF. The expected result: `ofix_r1` served by
`ofix_dns1`, `ofix_r3` by `ofix_dns2`, and `ofix_r2` with a route with two next hops to the two
instances.

This site was delivered with **four faults**. Find them and fix them without changing the design
(section @@ref:diagnostic@@): query the service from each router, read the routes
(`show ip ospf route`, `show ip ospf database router`), the addresses of `lo`, the router-ids,
the configuration of unbound, the packets (`tcpdump`) and the log `/var/log/frr/frr.log`.
""",
    """
**Indice 1.** Partez du tableau des symptômes à la fin de la section @@ref:diagnostic@@ : une ligne par
symptôme, avec ses causes possibles. Les sections @@ref:service@@ et @@ref:router-id@@ décrivent deux
des pièges d'une instance.
""": """
**Hint 1.** Start from the table of the symptoms at the end of section @@ref:diagnostic@@: one line
per symptom, with its possible causes. Sections @@ref:service@@ and @@ref:router-id@@ describe two of
the traps of an instance.
""",
    """
**Indice 2.**

- Commencez par les deux commandes qui décrivent une machine, sur les cinq machines du site :
  `ip -br addr show dev lo` et la première ligne de `show ip ospf`. Comparez avec le plan d'adressage :
  ce qu'un routeur ne doit pas avoir, ce que chaque instance doit avoir en propre, ce qu'elles ont en
  commun.
- `dig` distingue deux échecs : `connection refused`, le paquet est arrivé sur une machine où rien
  n'écoute (suivez-le avec `ip route get {s}` de routeur en routeur) ; `timed out`, aucune réponse
  acceptable : lancez `tcpdump -ni eth0 port 53` sur l'instance et lisez les **deux** adresses de chaque
  ligne.
- Une panne en cache une autre : après chaque correction, attendez une dizaine de secondes et refaites
  `dig` depuis les trois routeurs.
- Un router-id corrigé ne sert qu'après `clear ip ospf process` sur l'instance.
""": """
**Hint 2.**

- Start with the two commands that describe a machine, on the five machines of the site:
  `ip -br addr show dev lo` and the first line of `show ip ospf`. Compare with the addressing plan: what
  a router must not have, what each instance must have of its own, what they have in common.
- `dig` tells two failures apart: `connection refused`, the packet reached a machine where nothing
  listens (follow it with `ip route get {s}` from router to router); `timed out`, no acceptable answer:
  run `tcpdump -ni eth0 port 53` on the instance and read **both** addresses of each line.
- One fault hides another: after each fix, wait about ten seconds and run `dig` again from the three
  routers.
- A corrected router-id is used only after `clear ip ospf process` on the instance.
""",
    """
**Indice 3.** Mettez chaque machine dans l'état attendu, qu'elle soit en panne ou non.

Sur un **routeur**, `lo` ne porte que `127.0.0.1` et son adresse de bouclage. S'il porte aussi celle du
service, dans `vtysh` : `no network {s}/32 area 0` sous `router ospf` ; puis dans le shell :
`ip addr del {s}/32 dev lo`.

Sur une **instance**, `lo` porte `{s}/32` et aucune autre adresse que `127.0.0.1` : `ip addr del` pour
l'intruse, `ip addr add {s}/32 dev lo` pour celle qui manque.

Dans `/etc/unbound/unbound.conf` de chaque instance, le début de la section `server:` ; puis
`systemctl restart unbound` :

```
server:
    interface: 0.0.0.0
    interface-automatic: yes
```

OSPF de `ofix_dns1`, dans `vtysh`, après `configure terminal` :

```
{dns1}
```

et de `ofix_dns2` :

```
{dns2}
```

Toute autre ligne `network` se retire avec `no`. Terminez sur chaque instance par `end`, `write` et
`clear ip ospf process`.
""": """
**Hint 3.** Put each machine in the expected state, whether it is faulty or not.

On a **router**, `lo` carries only `127.0.0.1` and its loopback address. If it also carries that of the
service, in `vtysh`: `no network {s}/32 area 0` under `router ospf`; then in the shell:
`ip addr del {s}/32 dev lo`.

On an **instance**, `lo` carries `{s}/32` and no other address than `127.0.0.1`: `ip addr del` for the
intruder, `ip addr add {s}/32 dev lo` for the missing one.

In `/etc/unbound/unbound.conf` of each instance, the beginning of the `server:` section; then
`systemctl restart unbound`:

```
server:
    interface: 0.0.0.0
    interface-automatic: yes
```

OSPF of `ofix_dns1`, in `vtysh`, after `configure terminal`:

```
{dns1}
```

and of `ofix_dns2`:

```
{dns2}
```

Any other `network` line is removed with `no`. Finish on each instance with `end`, `write` and
`clear ip ospf process`.
""",
    """
**Solution.**

{solution}

Les pannes : router-id `{s}` (l'adresse du service) sur les deux instances, qui écrasent sans fin
leurs LSA de routeur ; unbound de `ofix_dns2` sans `interface-automatic` (ses réponses partent de
son adresse unicast : `dig` depuis `ofix_r3` finit en `timed out`, `tcpdump` montre la réponse) ;
une copie de `{s}/32` sur `lo` de `ofix_r2`, annoncée (une
instance sans service : `ofix_r2` et ses voisins la choisissent) ; `{typo}` au lieu de `{s}` sur
`ofix_dns1`.

Évaluation : `ofix_rid` (4 : 2 par instance, router-id = adresse unicast), `ofix_address` (3 :
`ofix_dns1` parmi les prochains sauts de `ofix_r1`), `ofix_r1` (2 : `ofix_r1` servi par `ofix_dns1`
seule), `ofix_source` (4 : `ofix_r3` servi par `ofix_dns2`), `ofix_rogue` (3 : `ofix_r2` n'est plus une
instance, route à deux prochains sauts).
""": """
**Solution.**

{solution}

The faults: router-id `{s}` (the service address) on both instances, which endlessly overwrite
each other's router LSAs; unbound of `ofix_dns2` without `interface-automatic` (its answers leave
from its unicast address: `dig` from `ofix_r3` ends in `timed out`, `tcpdump` shows the answer);
a copy of `{s}/32` on `lo` of `ofix_r2`, announced (an
instance without the service: `ofix_r2` and its neighbours choose it); `{typo}` instead of `{s}`
on `ofix_dns1`.

Evaluation: `ofix_rid` (4: 2 per instance, router-id = unicast address), `ofix_address` (3:
`ofix_dns1` among the next hops of `ofix_r1`), `ofix_r1` (2: `ofix_r1` served by `ofix_dns1`
alone), `ofix_source` (4: `ofix_r3` served by `ofix_dns2`), `ofix_rogue` (3: `ofix_r2` is no
longer an instance, route with two next hops).
""",
    "Les causes des pannes": "The causes of the faults",
    """
- cause des routes vers le service qui changent sans cesse : @@{{flap:>{causes}}}@@
- cause de l'absence de `ofix_dns1` parmi les instances : @@{{missing:>{causes}}}@@
- une fois `ofix_r3` routé vers `ofix_dns2`, cause de ses requêtes sans réponse alors que `tcpdump`
  montre les réponses : @@{{r3:>{causes}}}@@
- cause des requêtes sans réponse depuis `ofix_r2` : @@{{r2:>{causes}}}@@
""": """
- cause of the routes to the service that keep changing: @@{{flap:>{causes}}}@@
- cause of the absence of `ofix_dns1` among the instances: @@{{missing:>{causes}}}@@
- once `ofix_r3` is routed to `ofix_dns2`, cause of its queries left without an answer although
  `tcpdump` shows the answers: @@{{r3:>{causes}}}@@
- cause of the queries left without an answer from `ofix_r2`: @@{{r2:>{causes}}}@@
""",
    """
**Solution.** Router-id dupliqué ; adresse du service mal saisie ; réponses envoyées depuis
l'adresse unicast ; instance parasite sans service.

Évaluation, pour l'enseignant seulement : `ofix_q_flap`, `ofix_q_missing`, `ofix_q_r3`, `ofix_q_r2` (1
chacun).
""": """
**Solution.** Duplicate router-id; mistyped service address; answers sent from the unicast
address; rogue instance without the service.

Evaluation, for the instructor only: `ofix_q_flap`, `ofix_q_missing`, `ofix_q_r3`, `ofix_q_r2` (1
each).
""",
    "router-id des instances": "router-id of the instances",
    "ofix_dns1 annonce l'adresse du service": "ofix_dns1 announces the service address",
    "ofix_r1 servi par ofix_dns1": "ofix_r1 served by ofix_dns1",
    "ofix_r3 servi par ofix_dns2": "ofix_r3 served by ofix_dns2",
    "ofix_r2 n'est plus une instance": "ofix_r2 is no longer an instance",
    "cause des routes instables": "cause of the unstable routes",
    "cause de l'absence de ofix_dns1": "cause of the absence of ofix_dns1",
    "cause de l'échec depuis ofix_r3": "cause of the failure from ofix_r3",
    "cause de l'échec depuis ofix_r2": "cause of the failure from ofix_r2",
    "Partie 5 — BGP : un préfixe, deux sites (site bgp)": "Part 5 — BGP: one prefix, two sites (site bgp)",
    """
Deux opérateurs sont reliés : A (AS 65010, routeur `bgp_ispa`, client `bgp_ca`) et B (AS 65020,
routeur `bgp_ispb`, client `bgp_cb`). L'opérateur du service (AS **{asn}**) a une instance chez
chacun : `bgp_dns1` reliée à `bgp_ispa` ({peer_a}), `bgp_dns2` reliée à `bgp_ispb` ({peer_b}).
Chaque instance porte `{s}/32` sur `lo` et a une route par défaut vers son opérateur. Les
opérateurs sont configurés pour une session BGP avec l'instance qu'ils relient, et n'acceptent de
l'AS {asn} que des préfixes de longueur **24 au plus**.

Sur `bgp_dns1` et `bgp_dns2` (section @@ref:bgp@@) : annoncez le préfixe anycast **`{prefix}`**
(et lui seul) à l'opérateur en BGP, avec la route `blackhole` dont `network` a besoin, une
route-map de sortie, et une route-map d'entrée qui refuse tout. Vérifiez ensuite quelle instance
répond à `bgp_ca` et à `bgp_cb` (`dig @{s} id.server CH TXT +short`).
""": """
Two operators are connected: A (AS 65010, router `bgp_ispa`, client `bgp_ca`) and B (AS 65020,
router `bgp_ispb`, client `bgp_cb`). The operator of the service (AS **{asn}**) has an instance
at each: `bgp_dns1` connected to `bgp_ispa` ({peer_a}), `bgp_dns2` connected to `bgp_ispb`
({peer_b}). Each instance carries `{s}/32` on `lo` and has a default route to its operator. The
operators are configured for a BGP session with the instance they connect, and only accept from
AS {asn} prefixes of length **24 at most**.

On `bgp_dns1` and `bgp_dns2` (section @@ref:bgp@@): announce the anycast prefix **`{prefix}`**
(and only it) to the operator in BGP, with the `blackhole` route that `network` needs, an
outbound route-map, and an inbound route-map that refuses everything. Then check which instance
answers `bgp_ca` and `bgp_cb` (`dig @{s} id.server CH TXT +short`).
""",
    """
**Indice 1.** Ce qu'il faut à une annonce (une route, une politique, un préfixe assez court) est dans
la liste de la section @@ref:bgp@@ ; la configuration complète d'une instance est l'exemple BGP de la
section @@ref:frr@@.
""": """
**Hint 1.** What an announcement needs (a route, a policy, a prefix short enough) is in the list of
section @@ref:bgp@@; the complete configuration of an instance is the BGP example of section
@@ref:frr@@.
""",
    """
**Indice 2.**

- `show bgp summary` : `(Policy)` dans une des deux dernières colonnes de nombres (`State/PfxRcd`,
  `PfxSnt`) veut dire qu'aucune route-map n'est attachée dans ce sens. Attachez-les sous
  `address-family ipv4 unicast`.
- `show bgp ipv4 unicast` : la ligne de `{prefix}` doit commencer par `*>`. Sans ces signes, la route
  `blackhole` manque ou n'est pas exactement ce préfixe.
- Les deux instances n'ont ni le même voisin ni le même AS voisin : `bgp_dns2` parle à B, AS {b}.
- `show bgp ipv4 unicast neighbors X advertised-routes` doit montrer un seul préfixe. Une route-map
  modifiée n'agit qu'au bout de quelques secondes.
""": """
**Hint 2.**

- `show bgp summary`: `(Policy)` in one of the last two columns of numbers (`State/PfxRcd`, `PfxSnt`)
  means that no route-map is attached in that direction. Attach them under
  `address-family ipv4 unicast`.
- `show bgp ipv4 unicast`: the line of `{prefix}` must start with `*>`. Without these signs, the
  `blackhole` route is missing or is not exactly this prefix.
- The two instances have neither the same neighbour nor the same neighbour AS: `bgp_dns2` talks to B, AS
  {b}.
- `show bgp ipv4 unicast neighbors X advertised-routes` must show a single prefix. A modified route-map
  acts only after a few seconds.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bgp_dns1` :

```
{dns1}
```

et sur `bgp_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `bgp_dns1`:

```
{dns1}
```

and on `bgp_dns2`:

```
{dns2}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

Chaque opérateur reçoit deux chemins pour `{prefix}` : `{asn}` (son instance, le plus court) et
`650x0 {asn}` (par l'autre opérateur). `bgp_ca` est servi par `bgp_dns1`, `bgp_cb` par `bgp_dns2`.

Évaluation : `bgp_sessions` (2 : session de chaque instance établie), `bgp_ispa`, `bgp_ispb` (3
chacun : meilleur chemin de l'opérateur = son instance), `bgp_second` (2 : chaque opérateur a aussi
le chemin par l'autre), `bgp_only` (2 : les instances n'annoncent que `{prefix}`), `bgp_ca`, `bgp_cb`
(3 chacun : réponse de l'instance voisine).
""": """
**Solution.**

{solution}

Each operator receives two paths for `{prefix}`: `{asn}` (its instance, the shortest) and
`650x0 {asn}` (through the other operator). `bgp_ca` is served by `bgp_dns1`, `bgp_cb` by
`bgp_dns2`.

Evaluation: `bgp_sessions` (2: session of each instance established), `bgp_ispa`, `bgp_ispb` (3
each: best path of the operator = its instance), `bgp_second` (2: each operator also has the path
through the other one), `bgp_only` (2: the instances announce only `{prefix}`), `bgp_ca`,
`bgp_cb` (3 each: answer from the neighbouring instance).
""",
    "Observations sur le site bgp": "Observations on the bgp site",
    """
- chemin d'AS du **second** chemin de l'opérateur A vers le préfixe anycast (celui qui passe par
  B ; les AS séparés par des espaces) : @@{aspath:[0-9 ]+}@@
- on annonce un /24 plutôt que le /32 du service parce que :
  @@{length:>les opérateurs filtrent les préfixes plus longs qu'un /24>>>filter|BGP ne sait pas annoncer un /32>>>cannot|cela économise des adresses>>>save|BGP agrège tout seul les /32>>>aggregate}@@
- même sans filtre en entrée, `bgp_dns1` n'apprendrait jamais la route annoncée par `bgp_dns2`
  parce que :
  @@{loop:>son propre AS figure dans le chemin d'AS : détection de boucle>>>loop|l'opérateur A la filtre>>>isp|ebgp-requires-policy l'en empêche>>>policy|les deux instances ont le même router-id>>>rid}@@
""": """
- AS path of the **second** path of operator A to the anycast prefix (the one through B; the
  ASes separated by spaces): @@{aspath:[0-9 ]+}@@
- a /24 is announced rather than the /32 of the service because:
  @@{length:>operators filter prefixes longer than a /24>>>filter|BGP cannot announce a /32>>>cannot|it saves addresses>>>save|BGP aggregates the /32s on its own>>>aggregate}@@
- even without an inbound filter, `bgp_dns1` would never learn the route announced by `bgp_dns2`
  because:
  @@{loop:>its own AS is in the AS path: loop detection>>>loop|operator A filters it>>>isp|ebgp-requires-policy prevents it>>>policy|both instances have the same router-id>>>rid}@@
""",
    """
**Indice 1.** Le chemin d'AS se déduit : la fin de la section @@ref:te@@ dit ce qu'un routeur ajoute au
chemin quand il annonce une route à un voisin eBGP. Les deux choix sont expliqués dans la liste de la
section @@ref:bgp@@.
""": """
**Hint 1.** The AS path has to be worked out: the end of section @@ref:te@@ says what a router adds
to the path when it announces a route to an eBGP neighbour. The two choices are explained in the list of
section @@ref:bgp@@.
""",
    """
**Indice 2.**

- `bgp_ispa` n'a pas de terminal : suivez l'annonce de `bgp_dns2` sur le schéma, d'un AS à l'autre
  jusqu'à A, et écrivez le chemin au fur et à mesure.
- Un chemin d'AS se lit de gauche à droite, du voisin qui a donné la route jusqu'à l'AS d'origine.
- Pour la dernière question, faites le même exercice jusqu'à `bgp_dns1` et regardez ce que la route
  porte à son arrivée ; la section @@ref:bgp@@ dit ce qu'un routeur en fait.
""": """
**Hint 2.**

- `bgp_ispa` has no terminal: follow the announcement of `bgp_dns2` on the diagram, from one AS to the
  next until A, and write the path as you go.
- An AS path is read from left to right, from the neighbour that gave the route to the AS of origin.
- For the last question, do the same exercise up to `bgp_dns1` and look at what the route carries when
  it arrives; section @@ref:bgp@@ says what a router does with it.
""",
    """
**Indice 3.** Sur `bgp_dns2`, le point de départ :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

`Local`, à la place du chemin, veut dire que la route n'a encore traversé aucun AS. Appliquez ensuite la
règle à chaque passage : `bgp_dns2` (AS {asn}) annonce à B, puis B (son numéro est dans l'énoncé de la
partie) annonce à A ; chacun écrit son AS **devant** ce qu'il a reçu. A garde le chemin tel qu'il l'a
reçu.

Pour le /24, relisez ce que l'énoncé de la partie 5 dit de ce que les opérateurs acceptent.
""": """
**Hint 3.** On `bgp_dns2`, the starting point:

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

`Local`, in the place of the path, means that the route has not crossed any AS yet. Then apply the rule
at each step: `bgp_dns2` (AS {asn}) announces to B, then B (its number is in the text of the part)
announces to A; each one writes its AS **in front of** what it received. A keeps the path as it received
it.

For the /24, read again what the text of part 5 says about what the operators accept.
""",
    """
**Solution.** **`65020 {asn}`** ; les opérateurs filtrent les préfixes plus longs qu'un /24 ;
détection de boucle (l'AS {asn} est dans le chemin).

Évaluation : `bgp_q_aspath` (1) et, pour l'enseignant seulement, `bgp_q_length`, `bgp_q_loop` (1
chacun).
""": """
**Solution.** **`65020 {asn}`**; operators filter prefixes longer than a /24; loop detection
(AS {asn} is in the path).

Evaluation: `bgp_q_aspath` (1) and, for the instructor only, `bgp_q_length`, `bgp_q_loop` (1
each).
""",
    "sessions BGP des instances établies": "BGP sessions of the instances established",
    "l'opérateur A passe par bgp_dns1": "operator A goes through bgp_dns1",
    "l'opérateur B passe par bgp_dns2": "operator B goes through bgp_dns2",
    "chaque opérateur connaît aussi l'autre instance": "each operator also knows the other instance",
    "seul le préfixe anycast est annoncé": "only the anycast prefix is announced",
    "bgp_ca servi par bgp_dns1": "bgp_ca served by bgp_dns1",
    "bgp_cb servi par bgp_dns2": "bgp_cb served by bgp_dns2",
    "chemin d'AS du second chemin": "AS path of the second path",
    "pourquoi un /24": "why a /24",
    "détection de boucle": "loop detection",
    "Partie 6 — BGP : ingénierie du trafic (site te)": "Part 6 — BGP: traffic engineering (site te)",
    "Site de secours et nœud local": "Backup site and local node",
    """
Trois opérateurs sont reliés deux à deux : A (AS 65010, `te_ispa`), B (AS 65020, `te_ispb`, client
`te_cb`) et C (AS 65030, `te_ispc`, client `te_cc`). L'opérateur du service (AS {asn}) a une
instance chez chacun : `te_dns1` chez A, `te_dns2` chez B, `te_dns3` chez C. Les trois annoncent
déjà `{prefix}` de la même façon (route-map de sortie `TO-ISP`) : `te_cb` est servi par
`te_dns2`, et la route de `te_dns3` se propage chez A et B.

On veut que (section @@ref:te@@) :

1. `te_dns2` soit un site de **secours** : ajoutez **trois fois** l'AS {asn} au chemin d'AS de ses
   annonces. `te_cb` doit alors être servi par `te_dns1`, et B garder le chemin par `te_dns2`.
2. `te_dns3` soit un **nœud local** de C : ses annonces portent la communauté `no-export`. C et ses
   clients l'utilisent, mais A et B ne doivent plus apprendre de chemin par C.

Les routeurs des opérateurs n'ont pas de terminal : observez depuis les clients (`dig`,
`traceroute -n {s}`) et sur les instances (`show bgp ipv4 unicast neighbors X advertised-routes`).
""": """
Three operators are connected in pairs: A (AS 65010, `te_ispa`), B (AS 65020, `te_ispb`, client
`te_cb`) and C (AS 65030, `te_ispc`, client `te_cc`). The operator of the service (AS {asn}) has
an instance at each: `te_dns1` at A, `te_dns2` at B, `te_dns3` at C. All three already announce
`{prefix}` in the same way (outbound route-map `TO-ISP`): `te_cb` is served by `te_dns2`, and
the route of `te_dns3` propagates to A and B.

We want (section @@ref:te@@):

1. `te_dns2` to be a **backup** site: add AS {asn} **three times** to the AS path of its
   announcements. `te_cb` must then be served by `te_dns1`, and B keep the path through `te_dns2`.
2. `te_dns3` to be a **local node** of C: its announcements carry the `no-export` community. C
   and its clients use it, but A and B must no longer learn a path through C.

The routers of the operators have no terminal: observe from the clients (`dig`,
`traceroute -n {s}`) and on the instances (`show bgp ipv4 unicast neighbors X advertised-routes`).
""",
    """
**Indice 1.** Les deux lignes à ajouter (`set as-path prepend`, `set community`) sont dans la section
@@ref:te@@, avec la commande qui montre ce qu'une instance annonce vraiment.
""": """
**Hint 1.** The two lines to add (`set as-path prepend`, `set community`) are in section @@ref:te@@,
with the command that shows what an instance really announces.
""",
    """
**Indice 2.**

- Rouvrez l'entrée existante, `route-map TO-ISP permit 10`, et ajoutez-y une ligne `set` : son `match`
  reste. Rien d'autre ne change, ni la session ni `network`.
- Le changement met environ 5 s à partir (section @@ref:te@@) : répétez `dig` depuis `te_cb` avant de
  conclure.
- `advertised-routes` seul ne montre pas la différence. Avec `detail`, la ligne des AS apparaît sur
  `te_dns2`, et la ligne `Community:` sur `te_dns3`.
- `traceroute -n` depuis `te_cb` doit compter un routeur de plus qu'avant : le trafic passe maintenant
  par A.
""": """
**Hint 2.**

- Open the existing entry again, `route-map TO-ISP permit 10`, and add a `set` line to it: its `match`
  stays. Nothing else changes, neither the session nor `network`.
- The change takes about 5 s to leave (section @@ref:te@@): repeat `dig` from `te_cb` before you
  conclude.
- `advertised-routes` alone does not show the difference. With `detail`, the line of the ASes appears on
  `te_dns2`, and the `Community:` line on `te_dns3`.
- `traceroute -n` from `te_cb` must count one more router than before: the traffic now goes through A.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `te_dns2` :

```
{dns2}
```

et sur `te_dns3` :

```
{dns3}
```

Terminez par `end` et `write`, puis attendez quelques secondes.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `te_dns2`:

```
{dns2}
```

and on `te_dns3`:

```
{dns3}
```

Finish with `end` and `write`, then wait a few seconds.
""",
    """
**Solution.**

{solution}

B reçoit `{asn} {asn} {asn} {asn}` de `te_dns2` (quatre AS : les trois de la route-map, plus
celui que `te_dns2` met en tête en annonçant la route à un voisin eBGP ;
`show bgp ipv4 unicast neighbors {peer} advertised-routes detail` sur `te_dns2` montre les trois
premiers) contre `65010 {asn}` par A : il passe par A.
C n'annonce plus la route de `te_dns3` (marquée `no-export`) à A ni à B, mais l'utilise lui-même :
`te_cc` est servi par `te_dns3`. Sans le `no-export`, B aurait deux chemins de deux AS (par A et
par C) départagés par le router-id.

Évaluation : `te_prepend` (3 : B garde le chemin de `te_dns2`, avec au moins trois répétitions de
l'AS), `te_cb` (4 : meilleur chemin de B par A et `te_cb` servi par `te_dns1`), `te_noexport` (3 : la
route de `te_dns3` porte `no-export` chez C), `te_contained` (3 : ni A ni B n'a de chemin par C),
`te_cc` (3 : `te_cc` servi par `te_dns3`, avec `no-export`).
""": """
**Solution.**

{solution}

B receives `{asn} {asn} {asn} {asn}` from `te_dns2` (four ASes: the three of the route-map, plus
the one `te_dns2` puts first when it announces the route to an eBGP neighbour;
`show bgp ipv4 unicast neighbors {peer} advertised-routes detail` on `te_dns2` shows the first
three) against `65010 {asn}` through A: it goes through A.
C no longer announces the route of `te_dns3` (marked `no-export`) to A or to B, but uses it
itself: `te_cc` is served by `te_dns3`. Without the `no-export`, B would have two paths of two
ASes (through A and through C), decided by the router-id.

Evaluation: `te_prepend` (3: B keeps the path of `te_dns2`, with at least three repetitions of
the AS), `te_cb` (4: best path of B through A and `te_cb` served by `te_dns1`), `te_noexport` (3:
the route of `te_dns3` carries `no-export` at C), `te_contained` (3: neither A nor B has a path
through C), `te_cc` (3: `te_cc` served by `te_dns3`, with `no-export`).
""",
    "Observations sur le site te": "Observations on the te site",
    """
- chemin d'AS de la route que `te_ispb` reçoit de `te_dns2` (les AS séparés par des espaces ;
  `te_ispb` n'a pas de terminal : déduisez-le des annonces de `te_dns2`, section @@ref:te@@) :
  @@{aspath:[0-9 ]+}@@
- un opérateur qui reçoit une route marquée `no-export` :
  @@{noexport:>l'utilise et la diffuse dans son AS, mais ne l'annonce à aucun pair eBGP>>>local|la rejette>>>reject|ne l'annonce qu'à ses clients>>>customers|l'annonce avec une préférence basse>>>lowpref}@@
- un seul ajout de l'AS ne suffit pas toujours à faire de `te_dns2` un secours parce que :
  @@{tie:>à longueur de chemin égale, d'autres critères départagent et peuvent garder te_dns2>>>tie|un prepend unique est ignoré>>>ignored|il faut répéter un autre AS que le sien>>>other|il faut un prepend par opérateur>>>each}@@
""": """
- AS path of the route that `te_ispb` receives from `te_dns2` (the ASes separated by spaces;
  `te_ispb` has no terminal: work it out from the announcements of `te_dns2`, section @@ref:te@@):
  @@{aspath:[0-9 ]+}@@
- an operator that receives a route marked `no-export`:
  @@{noexport:>uses it and spreads it within its AS, but announces it to no eBGP peer>>>local|rejects it>>>reject|announces it only to its customers>>>customers|announces it with a low preference>>>lowpref}@@
- a single addition of the AS is not always enough to make `te_dns2` a backup because:
  @@{tie:>with equal path lengths, other criteria decide and may keep te_dns2>>>tie|a single prepend is ignored>>>ignored|an AS other than one's own must be repeated>>>other|one prepend per operator is needed>>>each}@@
""",
    """
**Indice 1.** Le chemin d'AS se lit sur `te_dns2`, dans `advertised-routes detail`, puis se complète
avec la règle donnée à la fin de la section @@ref:te@@. Les deux choix sont dans la même section : les
communautés bien connues, et l'allongement du chemin.
""": """
**Hint 1.** The AS path is read on `te_dns2`, in `advertised-routes detail`, then completed with the
rule given at the end of section @@ref:te@@. The two choices are in the same section: the well-known
communities, and the lengthening of the path.
""",
    """
**Indice 2.**

- Sans `detail`, la colonne `Path` de `te_dns2` est vide : ce n'est pas une erreur de votre route-map.
- `te_dns2` affiche ce que sa route-map a produit, pas ce que `te_ispb` reçoit : il reste une étape, à
  l'envoi.
- Pour la dernière question, écrivez les deux chemins que B aurait avec **un seul** ajout, celui de
  `te_dns2` et celui qui passe par A, et comptez leurs AS.
""": """
**Hint 2.**

- Without `detail`, the `Path` column of `te_dns2` is empty: it is not a mistake in your route-map.
- `te_dns2` shows what its route-map produced, not what `te_ispb` receives: one step is left, when
  sending.
- For the last question, write the two paths that B would have with a **single** addition, that of
  `te_dns2` and the one through A, and count their ASes.
""",
    """
**Indice 3.** Sur `te_dns2`, une fois la partie 6 configurée :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

La ligne d'AS est sous `Advertised to non peer-group peers:` et l'adresse du voisin. Recopiez-la, puis
ajoutez **devant** l'AS que `te_dns2` met lui-même en annonçant la route à un voisin eBGP ; séparez les
AS par des espaces.

Pour la dernière question, refaites ce compte avec un seul ajout dans la route-map, comparez avec le
nombre d'AS du chemin par A, et cherchez dans la section @@ref:bgp@@ ce que BGP compare, et dans quel
ordre.
""": """
**Hint 3.** On `te_dns2`, once part 6 is configured:

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

The line of ASes is under `Advertised to non peer-group peers:` and the address of the neighbour. Copy
it, then add **in front of it** the AS that `te_dns2` itself puts when it announces the route to an eBGP
neighbour; separate the ASes with spaces.

For the last question, do this count again with a single addition in the route-map, compare with the
number of ASes of the path through A, and look in section @@ref:bgp@@ for what BGP compares, and in
which order.
""",
    """
**Solution.** **`{aspath}`** (les trois ajouts et l'AS que `te_dns2` ajoute à l'envoi) ; elle est utilisée et diffusée dans l'AS mais annoncée à aucun pair
eBGP ; à longueur égale, d'autres critères départagent.

Évaluation : `te_q_aspath` (1) et, pour l'enseignant seulement, `te_q_noexport`, `te_q_tie` (1
chacun).
""": """
**Solution.** **`{aspath}`** (the three additions and the AS `te_dns2` adds when sending); it is used and spread within the AS but announced to no eBGP
peer; with equal lengths, other criteria decide.

Evaluation: `te_q_aspath` (1) and, for the instructor only, `te_q_noexport`, `te_q_tie` (1
each).
""",
    "te_dns2 annonce un chemin allongé": "te_dns2 announces a lengthened path",
    "te_cb servi par te_dns1": "te_cb served by te_dns1",
    "te_dns3 marque ses annonces no-export": "te_dns3 marks its announcements no-export",
    "ni A ni B n'apprend de chemin par C": "neither A nor B learns a path through C",
    "te_cc servi par te_dns3": "te_cc served by te_dns3",
    "chemin d'AS allongé": "lengthened AS path",
    "rôle de no-export": "role of no-export",
    "limite du prepending": "limit of prepending",
    "Partie 7 — BGP : dépannage (site bfix)": "Part 7 — BGP: troubleshooting (site bfix)",
    "Dépannage d'un service anycast en BGP": "Troubleshooting an anycast service in BGP",
    """
Le site `bfix` reprend le plan du site `bgp` : les opérateurs A (`bfix_ispa`, client `bfix_ca`) et
B (`bfix_ispb`, client `bfix_cb`), l'instance `bfix_dns1` chez A, l'instance `bfix_dns2` chez B,
qui devraient annoncer toutes deux `{prefix}` (AS {asn}) pour servir l'adresse `{s}`. Le résultat
attendu : `bfix_ca` servi par `bfix_dns1`, `bfix_cb` par `bfix_dns2`. Les opérateurs n'acceptent
de l'AS {asn} que des préfixes de longueur 24 au plus.

Ce site a été livré avec **quatre pannes**, deux sur chaque instance. Trouvez-les et corrigez-les
(section @@ref:diagnostic@@) : `show bgp summary`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast
neighbors X advertised-routes`, `show running-config`, les adresses de `lo`, et `dig` depuis les
clients.
""": """
The `bfix` site repeats the design of the `bgp` site: the operators A (`bfix_ispa`, client
`bfix_ca`) and B (`bfix_ispb`, client `bfix_cb`), the instance `bfix_dns1` at A, the instance
`bfix_dns2` at B, which should both announce `{prefix}` (AS {asn}) to serve the address `{s}`.
The expected result: `bfix_ca` served by `bfix_dns1`, `bfix_cb` by `bfix_dns2`. The operators
only accept from AS {asn} prefixes of length 24 at most.

This site was delivered with **four faults**, two on each instance. Find them and fix them
(section @@ref:diagnostic@@): `show bgp summary`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast
neighbors X advertised-routes`, `show running-config`, the addresses of `lo`, and `dig` from the
clients.
""",
    """
**Indice 1.** La liste de la section @@ref:bgp@@ donne tout ce qu'il faut pour qu'un préfixe parte et
soit accepté : vérifiez-la point par point sur chaque instance. La dernière ligne du tableau de la
section @@ref:diagnostic@@ en est le résumé.
""": """
**Hint 1.** The list of section @@ref:bgp@@ gives all that is needed for a prefix to leave and to be
accepted: check it point by point on each instance. The last line of the table of section
@@ref:diagnostic@@ sums it up.
""",
    """
**Indice 2.**

- Travaillez dans l'ordre du trajet : la route est-elle valide (`*>` dans `show bgp ipv4 unicast`) ?
  part-elle (colonne `PfxSnt` de `show bgp summary`) ? est-ce bien `{prefix}` (`advertised-routes`) ? et
  enfin, l'instance répond-elle ?
- `dig` depuis un client dit où l'on en est : `network unreachable`, son opérateur n'a pas de route vers
  le service ; `timed out`, il en a une, mais l'instance ne répond pas.
- Chaque instance a **deux** pannes, et la seconde ne se voit qu'une fois la première corrigée. Pour
  `bfix_dns1`, comparez avec la configuration de `bfix_dns2`, et inversement.
""": """
**Hint 2.**

- Work in the order of the journey: is the route valid (`*>` in `show bgp ipv4 unicast`)? does it leave
  (column `PfxSnt` of `show bgp summary`)? is it really `{prefix}` (`advertised-routes`)? and at last,
  does the instance answer?
- `dig` from a client says how far you are: `network unreachable`, its operator has no route to the
  service; `timed out`, it has one, but the instance does not answer.
- Each instance has **two** faults, and the second one shows only once the first one is fixed. For
  `bfix_dns1`, compare with the configuration of `bfix_dns2`, and the other way round.
""",
    """
**Indice 3.** Mettez chaque instance dans l'état attendu ; ce qui y est déjà ne change pas.

Dans le shell, si `ip -br addr show dev lo` ne montre pas l'adresse du service :
`ip addr add {s}/32 dev lo`.

Dans `vtysh`, après `configure terminal`, sur `bfix_dns1` :

```
{dns1}
```

et sur `bfix_dns2` :

```
{dns2}
```

Si `show running-config` montre encore une ligne `network {s}/32`, retirez-la : `no network {s}/32`,
sous `router bgp {asn}` puis `address-family ipv4 unicast`. Terminez par `end` et `write`.
""": """
**Hint 3.** Put each instance in the expected state; what is already there does not change.

In the shell, if `ip -br addr show dev lo` does not show the service address:
`ip addr add {s}/32 dev lo`.

In `vtysh`, after `configure terminal`, on `bfix_dns1`:

```
{dns1}
```

and on `bfix_dns2`:

```
{dns2}
```

If `show running-config` still shows a line `network {s}/32`, remove it: `no network {s}/32`, under
`router bgp {asn}` then `address-family ipv4 unicast`. Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

Les pannes : `bfix_dns1` n'a pas de route-map de sortie (`(Policy)` : rien n'est envoyé) et annonce
`{s}/32` (filtré par l'opérateur) au lieu de `{prefix}` ; `bfix_dns2` déclare `network {prefix}` sans
route correspondante (préfixe non valide : rien n'est annoncé) et n'a pas `{s}` sur `lo` (les
requêtes partent dans la route `blackhole`).

Évaluation : `bfix_ispa`, `bfix_ispb` (4 chacun : meilleur chemin de l'opérateur = son instance),
`bfix_ca`, `bfix_cb` (3 chacun : réponse de l'instance voisine).
""": """
**Solution.**

{solution}

The faults: `bfix_dns1` has no outbound route-map (`(Policy)`: nothing is sent) and announces
`{s}/32` (filtered by the operator) instead of `{prefix}`; `bfix_dns2` declares `network {prefix}`
without a matching route (prefix not valid: nothing is announced) and does not have `{s}` on `lo`
(the queries go into the `blackhole` route).

Evaluation: `bfix_ispa`, `bfix_ispb` (4 each: best path of the operator = its instance),
`bfix_ca`, `bfix_cb` (3 each: answer from the neighbouring instance).
""",
    """
- cause de l'absence de toute annonce de `bfix_dns1` : @@{{d1send:>{causes}}}@@
- une fois les annonces rétablies, cause du rejet de l'annonce de `bfix_dns1` par l'opérateur A :
  @@{{d1isp:>{causes}}}@@
- cause de l'absence d'annonce de `bfix_dns2`, dont la session est pourtant établie :
  @@{{d2send:>{causes}}}@@
- une fois l'annonce rétablie, cause des requêtes de `bfix_cb` restées sans réponse :
  @@{{d2answer:>{causes}}}@@
""": """
- cause of the absence of any announcement from `bfix_dns1`: @@{{d1send:>{causes}}}@@
- once the announcements are restored, cause of operator A rejecting the announcement of `bfix_dns1`:
  @@{{d1isp:>{causes}}}@@
- cause of the absence of announcements from `bfix_dns2`, whose session is established nonetheless:
  @@{{d2send:>{causes}}}@@
- once the announcement is restored, cause of the queries of `bfix_cb` left without an answer:
  @@{{d2answer:>{causes}}}@@
""",
    """
**Solution.** Pas de politique de sortie ; préfixe trop long ; `network` sans route
correspondante ; adresse du service absente de l'instance.

Évaluation, pour l'enseignant seulement : `bfix_q_d1send`, `bfix_q_d1isp`, `bfix_q_d2send`,
`bfix_q_d2answer` (1 chacun).
""": """
**Solution.** No outbound policy; prefix too long; `network` without a matching
route; service address missing from the instance.

Evaluation, for the instructor only: `bfix_q_d1send`, `bfix_q_d1isp`, `bfix_q_d2send`,
`bfix_q_d2answer` (1 each).
""",
    "l'opérateur A passe par bfix_dns1": "operator A goes through bfix_dns1",
    "l'opérateur B passe par bfix_dns2": "operator B goes through bfix_dns2",
    "bfix_ca servi par bfix_dns1": "bfix_ca served by bfix_dns1",
    "bfix_cb servi par bfix_dns2": "bfix_cb served by bfix_dns2",
    "cause du silence de bfix_dns1": "cause of the silence of bfix_dns1",
    "cause du rejet par l'opérateur A": "cause of the rejection by operator A",
    "cause du silence de bfix_dns2": "cause of the silence of bfix_dns2",
    "cause des requêtes sans réponse": "cause of the unanswered queries",
    "Bonus — BFD (site bfd)": "Bonus — BFD (site bfd)",
    "Panne silencieuse d'une instance : BFD (bonus)": "Silent failure of an instance: BFD (bonus)",
    """
Le routeur `bfd_r1` relie deux instances qui annoncent `{s}/32` dans OSPF : `bfd_dns1` (coût 10) et
`bfd_dns2` (coût {cost} sur l'interface de `bfd_r1`, une instance de secours). Entre `bfd_r1` et
`bfd_dns1`, les temporisateurs OSPF sont de {hello} s (hello) et {dead} s (dead).

**Ce que fait l'évaluation.** Pendant que `bfd_r1` envoie un `ping` vers `{s}` toutes les 50 ms
pendant 6 s, `bfd_dns1` devient muet pendant {cut} s (plus rien ne sort de son interface : une panne
silencieuse, que `bfd_r1` ne peut pas voir sur son interface). Sans BFD, `bfd_r1` attend la fin du
*dead interval* et perd tous les paquets de la coupure.

Configurez BFD entre `bfd_r1` et `bfd_dns1` (démon `bfdd` déjà activé), avec des intervalles de
**100 ms** et un multiplicateur de **3**, et associez-le à OSPF des deux côtés (section
@@ref:bfd@@). Reproduisez la coupure vous-même pour mesurer la différence :
`tc qdisc add dev eth0 root netem loss 100%` sur `bfd_dns1`, puis `tc qdisc del dev eth0 root`.
""": """
The router `bfd_r1` connects two instances that announce `{s}/32` in OSPF: `bfd_dns1` (cost 10)
and `bfd_dns2` (cost {cost} on the interface of `bfd_r1`, a backup instance). Between `bfd_r1`
and `bfd_dns1`, the OSPF timers are {hello} s (hello) and {dead} s (dead).

**What the evaluation does.** While `bfd_r1` sends a `ping` to `{s}` every 50 ms for 6 s,
`bfd_dns1` goes silent for {cut} s (nothing leaves its interface any more: a silent failure,
which `bfd_r1` cannot see on its own interface). Without BFD, `bfd_r1` waits for the end of the
*dead interval* and loses every packet of the outage.

Configure BFD between `bfd_r1` and `bfd_dns1` (daemon `bfdd` already enabled), with intervals of
**100 ms** and a multiplier of **3**, and tie it to OSPF on both sides (section
@@ref:bfd@@). Reproduce the outage yourself to measure the difference:
`tc qdisc add dev eth0 root netem loss 100%` on `bfd_dns1`, then `tc qdisc del dev eth0 root`.
""",
    """
**Indice 1.** Le profil BFD, son association à OSPF et la commande de contrôle sont dans la section
@@ref:bfd@@. L'interface de `bfd_r1` vers `bfd_dns1` est dans le plan d'adressage de la question
« Organisation du TP ».
""": """
**Hint 1.** The BFD profile, the way to tie it to OSPF and the command to check it are in section
@@ref:bfd@@. The interface of `bfd_r1` towards `bfd_dns1` is in the addressing plan of the question
"Organisation of the lab".
""",
    """
**Indice 2.**

- `Status: down` dans `show bfd peers` : l'autre côté n'est pas encore configuré. La session ne monte
  que si les **deux** machines ont `ip ospf bfd` sur leur interface.
- `ip ospf bfd` sans la ligne du profil garde les intervalles par défaut (300 ms). Le bloc
  `Remote timers` montre ceux de l'autre machine : les deux blocs doivent annoncer 100 ms.
- Pour mesurer, lancez `ping -i 0.05 -c 120 -q {s}` sur `bfd_r1`, et pendant ce temps la coupure de 4 s
  sur `bfd_dns1` ; comparez les pertes avec et sans BFD.
""": """
**Hint 2.**

- `Status: down` in `show bfd peers`: the other side is not configured yet. The session comes up only if
  **both** machines have `ip ospf bfd` on their interface.
- `ip ospf bfd` without the line of the profile keeps the default intervals (300 ms). The
  `Remote timers` block shows those of the other machine: both blocks must announce 100 ms.
- To measure, run `ping -i 0.05 -c 120 -q {s}` on `bfd_r1`, and meanwhile the 4 s outage on `bfd_dns1`;
  compare the losses with and without BFD.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` :

```
{r1}
```

et sur `bfd_dns1` :

```
{dns1}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `bfd_r1`:

```
{r1}
```

and on `bfd_dns1`:

```
{dns1}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

Avec BFD, `bfd_r1` déclare `bfd_dns1` mort en 300 ms, OSPF abandonne l'adjacence et la route passe
par `bfd_dns2` : quelques paquets perdus au lieu de 70 à {lost}.

Évaluation (bonus) : `bfd_session` (2 : session BFD de `bfd_r1` avec `bfd_dns1` active, détection en
{det} ms au plus), `bfd_failover` (4 : au plus {maxlost} pings perdus sur {pings} pendant la coupure).
""": """
**Solution.**

{solution}

With BFD, `bfd_r1` declares `bfd_dns1` dead within 300 ms, OSPF drops the adjacency and the route
goes through `bfd_dns2`: a few packets lost instead of 70 to {lost}.

Evaluation (bonus): `bfd_session` (2: BFD session of `bfd_r1` with `bfd_dns1` up, detection in
{det} ms at most), `bfd_failover` (4: at most {maxlost} pings lost out of {pings} during the outage).
""",
    "session BFD rapide entre bfd_r1 et bfd_dns1": "fast BFD session between bfd_r1 and bfd_dns1",
    "bascule rapide pendant la coupure": "fast failover during the outage",
    "Bonus — ECMP par flux (site ecmp)": "Bonus — per-flow ECMP (site ecmp)",
    "Répartir les flux d'un client (bonus)": "Spreading the flows of a client (bonus)",
    """
Le routeur `ecmp_r1` relie deux instances à égale distance, `ecmp_dns1` et `ecmp_dns2`, qui
annoncent `{s}/32` dans OSPF, et le client `ecmp_c1`. La route de `ecmp_r1` vers `{s}` a deux
prochains sauts, mais toutes les requêtes de `ecmp_c1` sont servies par la même instance :
vérifiez-le en lançant plusieurs fois `dig @{s} id.server CH TXT +short` depuis `ecmp_c1`.

Faites en sorte que `ecmp_r1` répartisse **chaque flux** (adresses, protocole et ports) entre les
deux instances (section @@ref:ecmp@@) : les requêtes successives de `ecmp_c1`, qui partent chacune
d'un port source différent, doivent être servies tantôt par l'une, tantôt par l'autre.
""": """
The router `ecmp_r1` connects two instances at equal distance, `ecmp_dns1` and `ecmp_dns2`, which
announce `{s}/32` in OSPF, and the client `ecmp_c1`. The route of `ecmp_r1` to `{s}` has two
next hops, but all the queries of `ecmp_c1` are served by the same instance: check it by running
`dig @{s} id.server CH TXT +short` several times from `ecmp_c1`.

Make `ecmp_r1` spread **each flow** (addresses, protocol and ports) between the two instances
(section @@ref:ecmp@@): the successive queries of `ecmp_c1`, which each leave from a different
source port, must be served sometimes by one, sometimes by the other.
""",
    """
**Indice 1.** Le réglage du noyau, ses deux valeurs et la commande qui l'applique sont dans la section
@@ref:ecmp@@.
""": """
**Hint 1.** The setting of the kernel, its two values and the command that applies it are in section
@@ref:ecmp@@.
""",
    """
**Indice 2.**

- C'est la machine qui a deux prochains sauts qui choisit : le réglage se fait sur `ecmp_r1`, pas sur le
  client. OSPF ne change pas.
- Sur `ecmp_r1`, `ip route get {s} ipproto udp sport N dport 53` avec six ou sept valeurs de `N` :
  avant, toujours le même `via` ; après, tantôt l'un, tantôt l'autre.
- `dig` prend un nouveau port source à chaque requête : quelques-unes de suite depuis `ecmp_c1`
  suffisent. Deux ou trois réponses de la même instance ne prouvent rien, le hasard peut les réunir.
""": """
**Hint 2.**

- It is the machine with two next hops that chooses: the setting is made on `ecmp_r1`, not on the
  client. OSPF does not change.
- On `ecmp_r1`, `ip route get {s} ipproto udp sport N dport 53` with six or seven values of `N`: before,
  always the same `via`; after, sometimes one, sometimes the other.
- `dig` takes a new source port at each query: a few in a row from `ecmp_c1` are enough. Two or three
  answers from the same instance prove nothing, chance can bring them together.
""",
    """
**Indice 3.** Sur `ecmp_r1` :

```
{cmd}
```

et, pour garder le réglage au redémarrage, dans `{file}` :

```
{line}
```
""": """
**Hint 3.** On `ecmp_r1`:

```
{cmd}
```

and, to keep the setting after a restart, in `{file}`:

```
{line}
```
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `ecmp_policy` (2 : `net.ipv4.fib_multipath_hash_policy` = 1 sur `ecmp_r1`),
`ecmp_spread` (4 : {n} requêtes de `ecmp_c1` servies par les deux instances).
""": """
**Solution.**

{solution}

Evaluation (bonus): `ecmp_policy` (2: `net.ipv4.fib_multipath_hash_policy` = 1 on `ecmp_r1`),
`ecmp_spread` (4: {n} queries of `ecmp_c1` served by both instances).
""",
    "empreinte ECMP calculée sur les ports": "ECMP hash computed on the ports",
    "les requêtes de ecmp_c1 servies par les deux instances": "the queries of ecmp_c1 served by both instances",
    """
**Indice 1.** Le tableau des symptômes de la section @@ref:diagnostic@@ relie chaque symptôme à ses
causes ; les sections @@ref:router-id@@ et @@ref:service@@ donnent le détail. Chaque cause correspond à
l'une de vos corrections de la partie 4.
""": """
**Hint 1.** The table of the symptoms in section @@ref:diagnostic@@ links each symptom to its causes;
sections @@ref:router-id@@ and @@ref:service@@ give the details. Each cause matches one of your fixes of
part 4.
""",
    """
**Indice 2.**

- Pour chaque correction, notez la machine touchée et ce qui a changé aussitôt après : la route d'un
  routeur, ou la réponse à `dig`. Le symptôme qui a disparu désigne la cause.
- Il y a quatre symptômes et quatre corrections : une même cause ne sert pas deux fois.
- Les deux causes qui restent toucheraient l'adjacence elle-même : regardez l'état des voisins
  (`show ip ospf neighbor`) sur `ofix_r1` et `ofix_r3`.
""": """
**Hint 2.**

- For each fix, write down the machine concerned and what changed right after it: the route of a router,
  or the answer to `dig`. The symptom that went away names the cause.
- There are four symptoms and four fixes: one same cause is not used twice.
- The two causes left over would affect the adjacency itself: look at the state of the neighbours
  (`show ip ospf neighbor`) on `ofix_r1` and `ofix_r3`.
""",
    """
**Indice 3.** Une observation par symptôme, à faire avant d'en corriger la cause.

Les routes qui changent, sur `ofix_r1` : à qui appartient la LSA, et de quelle machine viennent les
adresses d'interface (`Router Interface address`) d'une lecture à l'autre ?

```
vtysh -c "show ip ospf database router {s}"
sleep 4
vtysh -c "show ip ospf database router {s}"
```

L'absence de `ofix_dns1`, sur `ofix_dns1` : comparez à l'adresse du service de l'énoncé.

```
ip -br addr show dev lo
```

Les réponses que `ofix_r3` n'accepte pas, une fois ses requêtes routées vers `ofix_dns2` : sur
`ofix_dns2`, pendant un `dig` lancé depuis `ofix_r3`, comparez l'adresse interrogée et celle qui répond.

```
tcpdump -ni eth0 port 53
```

L'échec depuis `ofix_r2`, sur `ofix_r2` : quelle machine reçoit la requête ?

```
ip route get {s}
```
""": """
**Hint 3.** One observation per symptom, to make before its cause is fixed.

The routes that change, on `ofix_r1`: whose LSA is it, and which machine do the interface addresses
(`Router Interface address`) come from, from one reading to the next?

```
vtysh -c "show ip ospf database router {s}"
sleep 4
vtysh -c "show ip ospf database router {s}"
```

The absence of `ofix_dns1`, on `ofix_dns1`: compare with the service address of the question.

```
ip -br addr show dev lo
```

The answers that `ofix_r3` does not accept, once its queries are routed to `ofix_dns2`: on `ofix_dns2`,
during a `dig` run from `ofix_r3`, compare the address queried and the one that answers.

```
tcpdump -ni eth0 port 53
```

The failure from `ofix_r2`, on `ofix_r2`: which machine receives the query?

```
ip route get {s}
```
""",
    """
**Indice 1.** Les symptômes et leurs causes sont dans la liste de la section @@ref:bgp@@ et dans le
tableau de la section @@ref:diagnostic@@. Chaque cause correspond à l'une de vos corrections de la
partie 7.
""": """
**Hint 1.** The symptoms and their causes are in the list of section @@ref:bgp@@ and in the table of
section @@ref:diagnostic@@. Each cause matches one of your fixes of part 7.
""",
    """
**Indice 2.**

- Écartez d'abord ce que `show bgp summary` contredit : un temps dans la colonne `Up/Down` et une valeur
  dans `State/PfxRcd` décrivent une session qui fonctionne.
- Les deux instances n'annoncent rien, mais pas pour la même raison : comparez chez les deux la colonne
  `PfxSnt` et le début de la ligne du préfixe dans `show bgp ipv4 unicast`.
- Les deux autres symptômes viennent après : l'un se joue chez l'opérateur (que laisse-t-il entrer ?),
  l'autre sur l'instance (que devient le paquet qui arrive ?).
""": """
**Hint 2.**

- First rule out what `show bgp summary` contradicts: a time in the `Up/Down` column and a value in
  `State/PfxRcd` describe a session that works.
- Neither instance announces anything, but not for the same reason: compare on both the `PfxSnt` column
  and the beginning of the line of the prefix in `show bgp ipv4 unicast`.
- The other two symptoms come later: one is decided at the operator (what does it let in?), the other on
  the instance (what becomes of the packet that arrives?).
""",
    """
**Indice 3.** Sur `bfix_dns1` puis sur `bfix_dns2`, avant la correction :

```
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show running-config"
```

- Le silence de `bfix_dns1` : la colonne `PfxSnt`, puis les lignes `neighbor` de la configuration, à
  comparer à celles de `bfix_dns2`.
- Le rejet par l'opérateur A : la longueur du préfixe déclaré par `network` sur `bfix_dns1`, et la
  dernière phrase du premier paragraphe de l'énoncé de la partie 7.
- Le silence de `bfix_dns2` : le début de la ligne du préfixe, et la liste de `show ip route`.
- Les requêtes sans réponse de `bfix_cb` : sur `bfix_dns2`, une fois l'annonce rétablie,
  `ip -br addr show dev lo` et `ip route get {s}` (`Invalid argument` : le paquet est jeté).
""": """
**Hint 3.** On `bfix_dns1` then on `bfix_dns2`, before the fix:

```
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show running-config"
```

- The silence of `bfix_dns1`: the `PfxSnt` column, then the `neighbor` lines of the configuration, to
  compare with those of `bfix_dns2`.
- The rejection by operator A: the length of the prefix declared by `network` on `bfix_dns1`, and the
  last sentence of the first paragraph of the text of part 7.
- The silence of `bfix_dns2`: the beginning of the line of the prefix, and the list of `show ip route`.
- The unanswered queries of `bfix_cb`: on `bfix_dns2`, once the announcement is restored,
  `ip -br addr show dev lo` and `ip route get {s}` (`Invalid argument`: the packet is thrown away).
""",
}, 'de': {
    "Anycast : un service annoncé depuis plusieurs sites (OSPF et BGP)": "Anycast: ein Dienst, der von mehreren Standorten aus angekündigt wird (OSPF und BGP)",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "L'anycast": "Anycast",
    """
Une adresse IP désigne d'ordinaire **une** interface : c'est l'**unicast**. Le **broadcast**
désigne toutes les machines d'un réseau, le **multicast** tous les membres d'un groupe. L'**anycast**
désigne **n'importe laquelle** d'un ensemble de machines : la même adresse est configurée sur
plusieurs serveurs, à des endroits différents du réseau, et chaque paquet est livré à **un seul**
d'entre eux, celui que le **routage** juge le plus proche.

| mode | destinataires d'un paquet |
|------|---------------------------|
| unicast | une interface |
| broadcast | toutes les machines du réseau local |
| multicast | les membres d'un groupe |
| anycast | **une** des machines qui portent l'adresse, la plus proche |

En IPv4, rien ne distingue une adresse anycast d'une adresse unicast : c'est une adresse unicast
ordinaire, simplement **annoncée depuis plusieurs endroits** par un protocole de routage (OSPF
dans un domaine, BGP sur Internet). Aucun protocole nouveau, aucune modification des clients : le
client envoie ses paquets à une adresse, et les routeurs, qui connaissent plusieurs chemins vers
elle, choisissent comme d'habitude le meilleur. Chaque copie du serveur est une **instance**.
L'architecture est décrite par la RFC 4786 (*Operation of Anycast Services*) et la RFC 7094. IPv6
définit en plus des adresses anycast propres (RFC 4291, par exemple l'adresse *subnet-router*
d'un préfixe), mais en pratique on y fait de l'anycast comme en IPv4.

« Le plus proche » s'entend **au sens du routage** : le plus petit coût OSPF dans un domaine, la
meilleure route BGP (souvent le chemin d'AS le plus court) sur Internet. Ce n'est pas forcément
l'instance la plus proche en kilomètres ni la moins chargée.
""": """
Eine IP-Adresse bezeichnet normalerweise **ein** Interface: Das ist **Unicast**. **Broadcast**
bezeichnet alle Maschinen eines Netzes, **Multicast** alle Mitglieder einer Gruppe. **Anycast**
bezeichnet **irgendeine** aus einer Menge von Maschinen: Dieselbe Adresse ist auf mehreren Servern
an verschiedenen Stellen des Netzes konfiguriert, und jedes Paket wird an **genau einen** von ihnen
zugestellt, an denjenigen, den das **Routing** für den nächstgelegenen hält.

| Modus | Empfänger eines Pakets |
|------|---------------------------|
| Unicast | ein Interface |
| Broadcast | alle Maschinen des lokalen Netzes |
| Multicast | die Mitglieder einer Gruppe |
| Anycast | **eine** der Maschinen, die die Adresse tragen, die nächstgelegene |

In IPv4 unterscheidet nichts eine Anycast-Adresse von einer Unicast-Adresse: Es ist eine
gewöhnliche Unicast-Adresse, die lediglich von einem Routingprotokoll **von mehreren Stellen aus
angekündigt** wird (OSPF innerhalb einer Domäne, BGP im Internet). Kein neues Protokoll, keine
Änderung an den Clients: Der Client schickt seine Pakete an eine Adresse, und die Router, die
mehrere Wege zu ihr kennen, wählen wie üblich den besten. Jede Kopie des Servers ist eine
**Instanz**. Die Architektur ist in RFC 4786 (*Operation of Anycast Services*) und RFC 7094
beschrieben. IPv6 definiert zusätzlich eigene Anycast-Adressen (RFC 4291, zum Beispiel die
*Subnet-Router*-Adresse eines Präfixes), aber in der Praxis wird Anycast dort wie in IPv4
betrieben.

„Der nächstgelegene“ ist **im Sinne des Routings** gemeint: die niedrigsten OSPF-Kosten innerhalb
einer Domäne, die beste BGP-Route (oft der kürzeste AS-Pfad) im Internet. Das ist nicht unbedingt
die in Kilometern nächstgelegene Instanz und auch nicht die am wenigsten ausgelastete.
""",
    "Usages (pour aller plus loin)": "Einsatzgebiete (zur Vertiefung)",
    """
- **DNS** : les 13 noms des serveurs racine (`a` à `m.root-servers.net`) sont servis par plus de
  1900 instances dans le monde ; les résolveurs publics `1.1.1.1`, `8.8.8.8` ou `9.9.9.9` sont des
  adresses anycast ; de nombreux serveurs faisant autorité aussi. Le DNS s'y prête bien : un échange
  est une question et une réponse en UDP.
- **CDN** et grands services web : l'utilisateur est servi par le centre le plus proche.
- **Résistance aux attaques par déni de service** : le trafic d'une attaque se répartit entre les
  instances au lieu de converger sur une seule ; une instance saturée n'affecte que sa région.
- **AS112** (RFC 7534) : des serveurs anycast répondent aux requêtes inverses des adresses privées
  (`10.in-addr.arpa`…) qui fuient sur Internet.
- **Autres** : serveurs NTP, relais 6to4 `192.88.99.1` (abandonné, RFC 7526), point de rendez-vous
  multicast (*anycast RP*, RFC 4610), puits (*sinkhole*) qui attirent un trafic indésirable.

La **passerelle anycast** (*anycast gateway*) d'un réseau EVPN est autre chose : la même adresse
de passerelle (et la même adresse MAC) sur tous les commutateurs d'accès d'un même réseau local,
pour que chaque hôte trouve sa passerelle sur le commutateur où il est branché.
""": """
- **DNS**: Die 13 Namen der Root-Server (`a` bis `m.root-servers.net`) werden von mehr als
  1900 Instanzen weltweit bedient; die öffentlichen Resolver `1.1.1.1`, `8.8.8.8` oder `9.9.9.9`
  sind Anycast-Adressen, ebenso viele autoritative Server. DNS eignet sich gut dafür: Ein Austausch
  besteht aus einer Frage und einer Antwort über UDP.
- **CDN** und große Webdienste: Der Nutzer wird vom nächstgelegenen Rechenzentrum bedient.
- **Widerstandsfähigkeit gegen Denial-of-Service-Angriffe**: Der Verkehr eines Angriffs verteilt
  sich auf die Instanzen, statt auf einer einzigen zusammenzulaufen; eine überlastete Instanz
  betrifft nur ihre Region.
- **AS112** (RFC 7534): Anycast-Server beantworten die Reverse-Anfragen zu privaten Adressen
  (`10.in-addr.arpa`…), die ins Internet durchsickern.
- **Weitere**: NTP-Server, 6to4-Relays `192.88.99.1` (aufgegeben, RFC 7526), Multicast-Rendezvous-Point
  (*anycast RP*, RFC 4610), Senken (*sinkhole*), die unerwünschten Verkehr anziehen.

Das **Anycast-Gateway** (*anycast gateway*) eines EVPN-Netzes ist etwas anderes: dieselbe
Gateway-Adresse (und dieselbe MAC-Adresse) auf allen Access-Switches desselben lokalen Netzes,
damit jeder Host sein Gateway auf dem Switch findet, an dem er angeschlossen ist.
""",
    "Le service et ses instances": "Der Dienst und seine Instanzen",
    """
Comme deux paquets successifs d'un même client peuvent atteindre deux instances différentes si le
routage change entre-temps, l'anycast convient aux services :

- **sans état** ou à échanges courts : une requête DNS (UDP), une requête NTP ; TCP fonctionne tant
  que les routes sont stables (une connexion qui change d'instance reçoit un `RST`) ;
- dont **toutes les instances donnent la même réponse** : mêmes zones, même contenu.

Chaque instance a donc deux adresses : l'**adresse du service** (anycast), la même partout, et une
**adresse unicast** propre, pour l'administrer, la superviser et lui servir d'identifiant
(router-id). L'adresse du service est posée sur une interface qui ne tombe jamais : `lo` ou une
interface `dummy`, en /32.

Une instance doit **répondre depuis l'adresse que le client a interrogée**. Un serveur UDP qui
écoute sur toutes les adresses (`0.0.0.0`) et laisse le noyau choisir l'adresse source répond
depuis son adresse unicast : le client, qui attend une réponse de l'adresse du service, l'ignore.
`dig` finit par afficher `timed out`, alors que `tcpdump` montre bien la réponse, partie de
l'adresse unicast de l'instance. Les serveurs DNS savent l'éviter : unbound avec
`interface-automatic: yes` (option `IP_PKTINFO` du socket), BIND en ouvrant un socket par adresse.

Pour savoir **quelle instance a répondu**, les serveurs DNS donnent leur nom dans la classe
`CHAOS` (`id.server` ou `hostname.bind`, type TXT, RFC 4892) ou dans l'option EDNS **NSID**
(RFC 5001) :

```
dig @192.0.2.53 id.server CH TXT +short
dig @192.0.2.53 example.org +nsid
```

Dans ce TP, unbound tourne sur chaque instance (`/etc/unbound/unbound.conf`) et donne comme
identité le nom de la machine.
""": """
Da zwei aufeinanderfolgende Pakete desselben Clients zwei verschiedene Instanzen erreichen können,
wenn sich das Routing zwischendurch ändert, eignet sich Anycast für Dienste,

- die **zustandslos** sind oder kurze Austausche haben: eine DNS-Anfrage (UDP), eine NTP-Anfrage;
  TCP funktioniert, solange die Routen stabil sind (eine Verbindung, die die Instanz wechselt,
  erhält ein `RST`);
- bei denen **alle Instanzen dieselbe Antwort geben**: dieselben Zonen, derselbe Inhalt.

Jede Instanz hat daher zwei Adressen: die **Dienstadresse** (Anycast), überall dieselbe, und eine
eigene **Unicast-Adresse**, um sie zu administrieren, zu überwachen und als ihre Kennung zu dienen
(Router-ID). Die Dienstadresse wird auf ein Interface gelegt, das nie ausfällt: `lo` oder ein
`dummy`-Interface, als /32.

Eine Instanz muss **von der Adresse aus antworten, die der Client angefragt hat**. Ein UDP-Server,
der auf allen Adressen (`0.0.0.0`) lauscht und den Kernel die Quelladresse wählen lässt, antwortet
von seiner Unicast-Adresse aus: Der Client, der eine Antwort von der Dienstadresse erwartet,
ignoriert sie. `dig` zeigt schließlich `timed out` an, obwohl `tcpdump` die Antwort durchaus zeigt,
gesendet von der Unicast-Adresse der Instanz. DNS-Server wissen das zu vermeiden: unbound mit
`interface-automatic: yes` (Socket-Option `IP_PKTINFO`), BIND, indem es einen Socket pro Adresse
öffnet.

Um zu erfahren, **welche Instanz geantwortet hat**, geben DNS-Server ihren Namen in der Klasse
`CHAOS` (`id.server` oder `hostname.bind`, Typ TXT, RFC 4892) oder in der EDNS-Option **NSID**
(RFC 5001) an:

```
dig @192.0.2.53 id.server CH TXT +short
dig @192.0.2.53 example.org +nsid
```

In diesem Labor läuft unbound auf jeder Instanz (`/etc/unbound/unbound.conf`) und gibt als
Identität den Namen der Maschine an.
""",
    "Anycast dans OSPF": "Anycast in OSPF",
    """
Dans un domaine OSPF, chaque instance annonce l'adresse du service, en /32 :

- le plus simple : l'instance fait elle-même tourner OSPF (FRR, BIRD…) avec son routeur, et
  annonce l'adresse posée sur `lo` comme un réseau OSPF ordinaire (`network <préfixe> area <aire>`, par exemple `network 192.0.2.53/32 area 0`).
  Elle apparaît dans la LSA de routeur de l'instance (`show ip ospf database router`), comme un
  lien *stub* ; une adresse de `lo` est annoncée avec le coût **0** ;
- ou bien comme une **route externe** (LSA de type 5), par `redistribute connected` filtré par une
  route-map (section @@ref:external@@) ;
- ou encore par le routeur, avec une route statique vers l'adresse unicast de l'instance,
  redistribuée : simple, mais le routeur n'apprend rien si le serveur tombe.

Chaque routeur calcule ses plus courts chemins comme d'habitude et trouve l'adresse du service
derrière **plusieurs** routeurs : il garde le moins coûteux. Le domaine se partage ainsi en zones
d'attraction, une par instance. Un routeur à **égale distance** de deux instances installe une
route **ECMP** à deux prochains sauts (section @@ref:ecmp@@).

### @@sec:router-id@@ Le piège du router-id

Le router-id identifie un routeur OSPF : il doit être **unique** dans le domaine. Sans
`ospf router-id`, FRR choisit la plus grande adresse des interfaces de bouclage, sinon la plus
grande adresse des autres interfaces. Sur une instance anycast, c'est souvent… l'adresse du
service, **la même sur toutes les instances**. Deux routeurs de même router-id ne forment pas
forcément d'adjacence entre eux, mais leurs LSA portent le même identifiant : chacun reçoit la
LSA de l'autre, la prend pour une version de la sienne, et la réémet avec un numéro de séquence
plus grand ; les deux s'écrasent sans fin, et les routes vers l'une puis l'autre instance
apparaissent et disparaissent. FRR ne le signale pas dans son journal : c'est `show ip ospf database
router ID` qui le montre, avec une LSA dont l'âge repart sans cesse à zéro et dont le contenu change
d'une lecture à l'autre. **Fixez toujours le router-id** d'une instance
à son adresse unicast (`ospf router-id <adresse>` sous `router ospf`). Un changement de router-id ne prend effet qu'après
`clear ip ospf process` (FRR le rappelle).
""": """
In einer OSPF-Domäne kündigt jede Instanz die Dienstadresse als /32 an:

- am einfachsten: Die Instanz betreibt selbst OSPF (FRR, BIRD…) mit ihrem Router und kündigt die
  auf `lo` gelegte Adresse wie ein gewöhnliches OSPF-Netz an (`network <Präfix> area <Area>`, zum Beispiel `network 192.0.2.53/32 area 0`).
  Sie erscheint im Router-LSA der Instanz (`show ip ospf database router`) als *Stub*-Link; eine
  Adresse von `lo` wird mit den Kosten **0** angekündigt;
- oder als **externe Route** (Typ-5-LSA), durch `redistribute connected`, gefiltert durch eine
  Route-Map (Abschnitt @@ref:external@@);
- oder auch durch den Router, mit einer statischen Route zur Unicast-Adresse der Instanz, die
  redistribuiert wird: einfach, aber der Router erfährt nichts, wenn der Server ausfällt.

Jeder Router berechnet wie üblich seine kürzesten Wege und findet die Dienstadresse hinter
**mehreren** Routern: Er behält den günstigsten. Die Domäne teilt sich so in Einzugsbereiche auf,
einen pro Instanz. Ein Router in **gleicher Entfernung** zu zwei Instanzen installiert eine
**ECMP**-Route mit zwei Next Hops (Abschnitt @@ref:ecmp@@).

### @@sec:router-id@@ Die Router-ID-Falle

Die Router-ID identifiziert einen OSPF-Router: Sie muss in der Domäne **eindeutig** sein. Ohne
`ospf router-id` wählt FRR die höchste Adresse der Loopback-Interfaces, sonst die höchste Adresse
der übrigen Interfaces. Auf einer Anycast-Instanz ist das oft… die Dienstadresse, **auf allen
Instanzen dieselbe**. Zwei Router mit derselben Router-ID bilden nicht unbedingt eine Nachbarschaft
miteinander, aber ihre LSAs tragen dieselbe Kennung: Jeder empfängt das LSA des anderen, hält es
für eine Version seines eigenen und erzeugt es mit einer höheren Sequenznummer neu; die beiden
überschreiben sich endlos, und die Routen zur einen, dann zur anderen Instanz erscheinen und
verschwinden. FRR meldet das nicht in seinem Log: `show ip ospf database
router ID` zeigt es, mit einem LSA, dessen Alter ständig auf null zurückspringt und dessen Inhalt
sich von einer Abfrage zur nächsten ändert. **Setzen Sie die Router-ID** einer Instanz **immer**
auf ihre Unicast-Adresse (`ospf router-id <Adresse>` unter `router ospf`). Eine Änderung der Router-ID wird erst nach
`clear ip ospf process` wirksam (FRR weist darauf hin).
""",
    "Instance principale et secours : routes externes": "Primäre und Backup-Instanz: externe Routen",
    """
Annoncer l'adresse comme un lien de l'instance envoie chaque client vers l'instance **la plus
proche**. On peut au contraire vouloir une instance **principale** qui reçoit tout le trafic, et
une instance de **secours** qui ne sert que si la principale disparaît. Les routes externes d'OSPF
le permettent. Une route externe (LSA de type 5, émise par un **ASBR**) porte une métrique et un
type :

| type | coût comparé entre deux ASBR | effet en anycast |
|------|------------------------------|------------------|
| **E2** (`metric-type 2`, défaut de FRR) | la métrique externe **seule** ; à égalité, le coût jusqu'à l'ASBR départage | la plus petite métrique gagne partout : principale / secours |
| **E1** (`metric-type 1`) | métrique externe **+** coût interne jusqu'à l'ASBR | l'instance la plus proche, corrigée par la métrique |

La forme générale (dans `vtysh`, après `configure terminal`) :

```
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit <n>
 match ip address prefix-list <nom>
 set metric <métrique>
 set metric-type type-1|type-2
 exit
router ospf
 redistribute connected route-map <nom>
 exit
```

Par exemple, sur une instance :

```
ip prefix-list ANYCAST seq 10 permit 192.0.2.53/32
route-map ANYCAST permit 10
 match ip address prefix-list ANYCAST
 set metric 20
 set metric-type type-2
 exit
router ospf
 redistribute connected route-map ANYCAST
 exit
```

La route-map est indispensable : elle fixe la métrique et le type, et sans elle `redistribute
connected` annoncerait **tous** les réseaux connectés de l'instance qu'OSPF ne couvre pas déjà, pas
seulement l'adresse du service. `show ip ospf database external` montre les LSA de type 5 (qui les
émet, avec quelle métrique et quel type), `show ip ospf route` les routes choisies : `N E2 …
[20/30]` se lit « coût jusqu'à l'ASBR 20, métrique externe 30 ».
""": """
Die Adresse als Link der Instanz anzukündigen schickt jeden Client zur **nächstgelegenen**
Instanz. Man kann stattdessen eine **primäre** Instanz wollen, die den gesamten Verkehr erhält, und
eine **Backup**-Instanz, die nur dann dient, wenn die primäre verschwindet. Die externen Routen von
OSPF machen das möglich. Eine externe Route (Typ-5-LSA, erzeugt von einem **ASBR**) trägt eine
Metrik und einen Typ:

| Typ | zwischen zwei ASBR verglichene Kosten | Wirkung bei Anycast |
|------|------------------------------|------------------|
| **E2** (`metric-type 2`, Voreinstellung von FRR) | **nur** die externe Metrik; bei Gleichstand entscheiden die Kosten bis zum ASBR | die kleinste Metrik gewinnt überall: primär / Backup |
| **E1** (`metric-type 1`) | externe Metrik **+** interne Kosten bis zum ASBR | die nächstgelegene Instanz, korrigiert durch die Metrik |

Die allgemeine Form (in `vtysh`, nach `configure terminal`):

```
ip prefix-list <Name> seq <n> permit <Präfix>
route-map <Name> permit <n>
 match ip address prefix-list <Name>
 set metric <Metrik>
 set metric-type type-1|type-2
 exit
router ospf
 redistribute connected route-map <Name>
 exit
```

Zum Beispiel auf einer Instanz:

```
ip prefix-list ANYCAST seq 10 permit 192.0.2.53/32
route-map ANYCAST permit 10
 match ip address prefix-list ANYCAST
 set metric 20
 set metric-type type-2
 exit
router ospf
 redistribute connected route-map ANYCAST
 exit
```

Die Route-Map ist unverzichtbar: Sie legt die Metrik und den Typ fest, und ohne sie würde
`redistribute connected` **alle** direkt verbundenen Netze der Instanz ankündigen, die OSPF nicht
schon abdeckt, nicht nur die Adresse des Dienstes. `show ip ospf database external` zeigt die Typ-5-LSAs
(wer sie erzeugt, mit welcher Metrik und welchem Typ), `show ip ospf route` die gewählten Routen:
`N E2 …
[20/30]` liest sich als „Kosten bis zum ASBR 20, externe Metrik 30“.
""",
    "Suivre l'état du service": "Den Zustand des Dienstes verfolgen",
    """
Le routage ne sait rien du service : si unbound s'arrête ou se bloque sur une instance, celle-ci
continue d'annoncer l'adresse et **tous les clients de sa zone d'attraction sont privés de
service** (un *trou noir*), alors que les autres instances fonctionnent. L'annonce doit donc
suivre l'état du service : un **health check** interroge le service régulièrement, **retire
l'adresse** (ou l'annonce) quand il ne répond plus et la remet quand il répond de nouveau.

```
#!/bin/sh
# /usr/local/sbin/anycast-health : n'annoncer le service que s'il répond
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        …   # le service répond : l'adresse doit être sur lo (ip addr add, si elle n'y est pas)
    else
        …   # il ne répond pas : retirer l'adresse (ip addr del)
    fi
    sleep 1
done
```

- **Interrogez le service comme un client** (une vraie requête, avec un délai) : un processus
  présent mais figé passe les tests `pidof` ou `systemctl is-active` et ne répond plus.
- **N'interrogez pas l'adresse du service** : une fois l'adresse retirée, la requête part vers une
  autre instance, qui répond ; le script remet l'adresse, la requête suivante échoue de nouveau…
  l'annonce oscille. Interrogez `127.0.0.1` ou l'adresse unicast.
- Le script ne doit pas « réparer » le service (le redémarrer) : c'est un autre rôle.
- Rendez-le exécutable (`chmod 755 /usr/local/sbin/anycast-health`) : un service dont le
  programme n'est pas exécutable ne démarre pas (dans les conteneurs du TP, `systemctl start`
  affiche `WARNING:systemctl:simple start not active` et `systemctl status` montre `failed`).
- Lancez-le pour qu'il tourne en permanence, par exemple comme service systemd :

```
# /etc/systemd/system/anycast-health.service
[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart=/usr/local/sbin/anycast-health
Restart=always

[Install]
WantedBy=multi-user.target
```

puis `systemctl daemon-reload` et `systemctl enable --now anycast-health` (dans les conteneurs du
TP, `systemctl` est un remplaçant qui lance le processus : `systemctl status anycast-health` le
montre ; `daemon-reload` n'y est pas nécessaire et affiche une longue liste de lignes
`ERROR:systemctl:` sur les autres services du conteneur, sans conséquence).

Retirer l'adresse de `lo` suffit : ospfd retire le lien de sa LSA de routeur, les autres routeurs
recalculent leurs routes et choisissent l'instance suivante. Le **délai de bascule** est la somme
de l'intervalle du test, de son délai d'attente, du délai avant la nouvelle LSA (OSPF ne réémet
pas la même LSA plus d'une fois toutes les **5 s**, *MinLSInterval*) et du calcul SPF. En
production, on ajoute de l'hystérésis (plusieurs échecs avant de retirer, plusieurs succès avant de
remettre) pour éviter les oscillations.
""": """
Das Routing weiß nichts vom Dienst: Wenn unbound auf einer Instanz anhält oder hängt, kündigt
diese die Adresse weiter an, und **alle Clients ihres Einzugsbereichs sind ohne Dienst** (ein
*schwarzes Loch*), während die anderen Instanzen funktionieren. Die Ankündigung muss daher dem
Zustand des Dienstes folgen: Ein **Health Check** fragt den Dienst regelmäßig ab, **entfernt die
Adresse** (oder die Ankündigung), wenn er nicht mehr antwortet, und setzt sie wieder, wenn er
wieder antwortet.

```
#!/bin/sh
# /usr/local/sbin/anycast-health: den Dienst nur ankündigen, wenn er antwortet
while true; do
    if dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT >/dev/null 2>&1; then
        …   # der Dienst antwortet: Die Adresse muss auf lo liegen (ip addr add, falls sie fehlt)
    else
        …   # er antwortet nicht: die Adresse entfernen (ip addr del)
    fi
    sleep 1
done
```

- **Fragen Sie den Dienst wie ein Client ab** (eine echte Anfrage, mit einem Timeout): Ein Prozess,
  der vorhanden, aber eingefroren ist, besteht die Tests `pidof` oder `systemctl is-active` und
  antwortet nicht mehr.
- **Fragen Sie nicht die Dienstadresse ab**: Sobald die Adresse entfernt ist, geht die Anfrage an
  eine andere Instanz, die antwortet; das Skript setzt die Adresse wieder, die nächste Anfrage
  scheitert erneut… die Ankündigung flattert. Fragen Sie `127.0.0.1` oder die Unicast-Adresse ab.
- Das Skript darf den Dienst nicht „reparieren“ (neu starten): Das ist eine andere Aufgabe.
- Machen Sie es ausführbar (`chmod 755 /usr/local/sbin/anycast-health`): Ein Dienst, dessen
  Programm nicht ausführbar ist, startet nicht (in den Containern des Labors gibt `systemctl start`
  `WARNING:systemctl:simple start not active` aus, und `systemctl status` zeigt `failed`).
- Starten Sie es so, dass es dauerhaft läuft, zum Beispiel als systemd-Dienst:

```
# /etc/systemd/system/anycast-health.service
[Unit]
Description=Anycast health check
After=unbound.service

[Service]
ExecStart=/usr/local/sbin/anycast-health
Restart=always

[Install]
WantedBy=multi-user.target
```

danach `systemctl daemon-reload` und `systemctl enable --now anycast-health` (in den Containern des
Labors ist `systemctl` ein Ersatz, der den Prozess startet: `systemctl status anycast-health` zeigt
ihn an; `daemon-reload` ist dort nicht nötig und gibt eine lange Liste von `ERROR:systemctl:`-Zeilen
zu den anderen Diensten des Containers aus, die harmlos sind).

Es genügt, die Adresse von `lo` zu entfernen: ospfd entfernt den Link aus seinem Router-LSA, die
anderen Router berechnen ihre Routen neu und wählen die nächste Instanz. Die **Umschaltzeit** ist
die Summe aus dem Testintervall, seinem Timeout, der Wartezeit vor dem neuen LSA (OSPF erzeugt
dasselbe LSA nicht öfter als einmal alle **5 s** neu, *MinLSInterval*) und der SPF-Berechnung. In
der Produktion fügt man eine Hysterese hinzu (mehrere Fehlschläge vor dem Entfernen, mehrere
Erfolge vor dem Wiedersetzen), um ein Flattern zu vermeiden.
""",
    "Panne d'un serveur : BFD": "Ausfall eines Servers: BFD",
    """
Le health check (section @@ref:health@@) couvre la panne du **service**. Si l'instance entière disparaît sans prévenir
(panne, câble, carte réseau figée), son routeur ne s'en aperçoit qu'à l'expiration du *dead
interval* OSPF (40 s par défaut) : pendant ce temps, il continue de lui envoyer le trafic.
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) détecte la perte d'un voisin en
quelques centaines de millisecondes : les deux extrémités s'échangent de petits paquets UDP (port
3784) à un rythme rapide, et déclarent la session morte après `detect-multiplier` paquets
manqués. Le temps de détection vaut l'intervalle de réception négocié multiplié par le
multiplicateur du voisin : 100 ms × 3 = 300 ms. OSPF s'abonne à BFD et abandonne aussitôt
l'adjacence.

Avec FRR (démon `bfdd`), sur **les deux** extrémités, la forme générale :

```
bfd
 profile <nom>
  receive-interval <ms>
  transmit-interval <ms>
  detect-multiplier <n>
  exit
 exit
interface <interface>
 ip ospf bfd
 ip ospf bfd profile <nom>
 exit
```

puis, par exemple, 100 ms × 3 sur `eth0` :

```
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
  exit
 exit
interface eth0
 ip ospf bfd
 ip ospf bfd profile fast
 exit
```

`show bfd peers` liste les sessions, leur état et les intervalles négociés.
""": """
Der Health Check (Abschnitt @@ref:health@@) deckt den Ausfall des **Dienstes** ab. Verschwindet die gesamte Instanz ohne
Vorwarnung (Absturz, Kabel, eingefrorene Netzwerkkarte), bemerkt ihr Router das erst beim Ablauf
des OSPF-*Dead Interval* (standardmäßig 40 s): Währenddessen schickt er ihr weiter den Verkehr.
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) erkennt den Verlust eines Nachbarn
innerhalb weniger hundert Millisekunden: Die beiden Enden tauschen in schnellem Takt kleine
UDP-Pakete (Port 3784) aus und erklären die Sitzung nach `detect-multiplier` verpassten Paketen für
tot. Die Erkennungszeit ist das ausgehandelte Empfangsintervall multipliziert mit dem Multiplikator
des Nachbarn: 100 ms × 3 = 300 ms. OSPF abonniert BFD und gibt die Nachbarschaft sofort auf.

Mit FRR (Daemon `bfdd`), auf **beiden** Enden, die allgemeine Form:

```
bfd
 profile <Name>
  receive-interval <ms>
  transmit-interval <ms>
  detect-multiplier <n>
  exit
 exit
interface <Schnittstelle>
 ip ospf bfd
 ip ospf bfd profile <Name>
 exit
```

dann zum Beispiel 100 ms × 3 auf `eth0`:

```
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
  exit
 exit
interface eth0
 ip ospf bfd
 ip ospf bfd profile fast
 exit
```

`show bfd peers` listet die Sitzungen, ihren Zustand und die ausgehandelten Intervalle auf.
""",
    "ECMP et flux": "ECMP und Flows",
    """
Un routeur qui a deux routes de même coût vers l'adresse du service (**ECMP**) répartit le trafic
**par flux** et non par paquet : il calcule une empreinte (*hash*) des en-têtes et l'associe à un
prochain saut. Tous les paquets d'un même flux suivent ainsi le même chemin, ce qui est
indispensable en anycast (une connexion TCP coupée en deux instances ne fonctionne pas). Sous
Linux, `net.ipv4.fib_multipath_hash_policy` choisit les champs du calcul :

| valeur | champs | effet pour un client |
|--------|--------|----------------------|
| `0` (défaut) | adresses source et destination (L3) | toutes ses requêtes vont à la **même** instance |
| `1` | adresses **et ports**, protocole (L4) | chaque flux (port source différent) peut aller à une instance différente |

`sysctl -w net.ipv4.fib_multipath_hash_policy=<valeur>` (ici `1`) s'applique aussitôt (dans un fichier de
`/etc/sysctl.d/` pour le garder au redémarrage). `ip route get <adresse> ipproto udp sport N dport
53` montre le prochain saut choisi pour un flux donné. Quand une instance disparaît ou revient, les
flux sont redistribués : des connexions TCP en cours peuvent changer d'instance et être coupées.
""": """
Ein Router, der zwei Routen gleicher Kosten zur Dienstadresse hat (**ECMP**), verteilt den Verkehr
**pro Flow** und nicht pro Paket: Er berechnet einen *Hash* der Header und ordnet ihn einem Next
Hop zu. Alle Pakete eines Flows folgen so demselben Weg, was bei Anycast unverzichtbar ist (eine
TCP-Verbindung, die auf zwei Instanzen aufgeteilt ist, funktioniert nicht). Unter Linux wählt
`net.ipv4.fib_multipath_hash_policy` die Felder der Berechnung:

| Wert | Felder | Wirkung für einen Client |
|--------|--------|----------------------|
| `0` (Standard) | Quell- und Zieladressen (L3) | alle seine Anfragen gehen an **dieselbe** Instanz |
| `1` | Adressen **und Ports**, Protokoll (L4) | jeder Flow (anderer Quellport) kann an eine andere Instanz gehen |

`sysctl -w net.ipv4.fib_multipath_hash_policy=<Wert>` (hier `1`) wirkt sofort (in einer Datei unter
`/etc/sysctl.d/`, um es über einen Neustart hinweg zu behalten). `ip route get <Adresse> ipproto udp sport N dport
53` zeigt den für einen bestimmten Flow gewählten Next Hop. Wenn eine Instanz verschwindet oder
zurückkommt, werden die Flows neu verteilt: Laufende TCP-Verbindungen können die Instanz wechseln
und abgebrochen werden.
""",
    "Anycast entre domaines : BGP": "Anycast zwischen Domänen: BGP",
    """
Sur Internet, chaque site de l'opérateur du service annonce **le même préfixe** en BGP à ses
fournisseurs et à ses pairs. Les autres AS reçoivent plusieurs chemins vers ce préfixe et en
choisissent un avec le processus de décision de BGP (préférence locale, puis **chemin d'AS le plus
court**, origine, MED, eBGP plutôt qu'iBGP, coût IGP jusqu'au prochain saut…).

- **Un /24 au moins** : les opérateurs filtrent les préfixes IPv4 plus longs qu'un /24 (/48 en
  IPv6). On annonce donc un /24 dont l'adresse du service fait partie, et pas le /32 du service.
- **Une route pour `network`** : FRR n'annonce un préfixe déclaré par `network` que si une route
  identique existe dans sa table (`bgp network import-check`) ; sinon le préfixe apparaît sans `*`
  (non valide) dans `show bgp ipv4 unicast`. On crée une route sans issue :
  `ip route <préfixe> blackhole` (par exemple `ip route 198.51.100.0/24 blackhole`). L'adresse du service, posée sur `lo`, est plus précise et
  reste livrée localement ; les autres adresses du /24 partent à la poubelle.
- **Une politique explicite** : FRR applique la RFC 8212 (`bgp ebgp-requires-policy`) : sans
  route-map (ou prefix-list) en sortie vers un pair eBGP, il ne lui envoie rien ; sans politique
  en entrée, il n'accepte rien. `show bgp summary` affiche alors `(Policy)`. N'annoncez que le
  préfixe du service : une instance n'a pas à transporter le trafic des autres (elle n'est pas un
  AS de transit).
- **Le même AS d'origine** sur tous les sites (le cas le plus courant) : un site ne reçoit jamais
  la route d'un autre site, car tout routeur BGP rejette une route dont le chemin d'AS contient
  son propre AS (détection de boucle). Les sites ne peuvent donc pas se secourir par BGP ; ils
  utilisent leurs adresses unicast pour communiquer. Avec des AS d'origine différents, le préfixe
  a plusieurs origines (*MOAS*) : il faut alors une ROA RPKI pour chacune.
- Une instance qui n'a qu'un fournisseur n'a besoin d'aucune route : une route par défaut vers
  lui suffit ; elle refuse tout en entrée (`route-map DENY-ALL deny 10`).

« Le plus proche » devient « le chemin d'AS le plus court » : un client peut être servi par une
instance lointaine si elle est à moins d'AS que l'instance voisine.
""": """
Im Internet kündigt jeder Standort des Betreibers des Dienstes **dasselbe Präfix** per BGP seinen
Providern und seinen Peers an. Die anderen AS erhalten mehrere Wege zu diesem Präfix und wählen
einen davon mit dem BGP-Entscheidungsprozess aus (Local Preference, dann **kürzester AS-Pfad**,
Origin, MED, eBGP vor iBGP, IGP-Kosten bis zum Next Hop…).

- **Mindestens ein /24**: Die Provider filtern IPv4-Präfixe, die länger als ein /24 sind (/48 in
  IPv6). Man kündigt daher ein /24 an, zu dem die Dienstadresse gehört, und nicht das /32 des
  Dienstes.
- **Eine Route für `network`**: FRR kündigt ein mit `network` deklariertes Präfix nur an, wenn eine
  identische Route in seiner Tabelle existiert (`bgp network import-check`); sonst erscheint das
  Präfix ohne `*` (nicht gültig) in `show bgp ipv4 unicast`. Man legt eine Route ins Leere an:
  `ip route <Präfix> blackhole` (zum Beispiel `ip route 198.51.100.0/24 blackhole`). Die Dienstadresse auf `lo` ist spezifischer und wird
  weiterhin lokal zugestellt; die übrigen Adressen des /24 landen im Papierkorb.
- **Eine explizite Policy**: FRR wendet RFC 8212 an (`bgp ebgp-requires-policy`): Ohne ausgehende
  Route-Map (oder Prefix-List) zu einem eBGP-Peer schickt es ihm nichts; ohne eingehende Policy
  akzeptiert es nichts. `show bgp summary` zeigt dann `(Policy)` an. Kündigen Sie nur das Präfix
  des Dienstes an: Eine Instanz hat den Verkehr anderer nicht zu transportieren (sie ist kein
  Transit-AS).
- **Dasselbe Ursprungs-AS** an allen Standorten (der häufigste Fall): Ein Standort erhält nie die
  Route eines anderen Standorts, denn jeder BGP-Router verwirft eine Route, deren AS-Pfad sein
  eigenes AS enthält (Schleifenerkennung). Die Standorte können sich daher nicht per BGP
  gegenseitig absichern; sie verwenden ihre Unicast-Adressen, um miteinander zu kommunizieren. Mit
  verschiedenen Ursprungs-AS hat das Präfix mehrere Ursprünge (*MOAS*): Dann braucht man für jeden
  davon eine RPKI-ROA.
- Eine Instanz, die nur einen Provider hat, braucht keine Route: Eine Default-Route zu ihm genügt;
  sie lehnt eingehend alles ab (`route-map DENY-ALL deny 10`).

„Der nächstgelegene“ wird zu „der kürzeste AS-Pfad“: Ein Client kann von einer weit entfernten
Instanz bedient werden, wenn sie weniger AS entfernt ist als die benachbarte Instanz.
""",
    "Ingénierie du trafic": "Traffic Engineering",
    """
L'opérateur influence le choix des autres AS par ce qu'il annonce, avec une route-map de sortie :

- **Allonger le chemin d'AS** (*AS-path prepending*) : `set as-path prepend <AS> [<AS>…]`
  (par exemple `set as-path prepend 64500 64500 64500`) répète son propre AS. Les AS qui ont un chemin plus court préfèrent l'autre site : on en fait
  un site de **secours**, qui ne reçoit le trafic que si les autres disparaissent. À longueur
  égale, d'autres critères départagent (origine, MED, router-id…) : un seul ajout ne suffit pas
  toujours. Un fournisseur qui donne une préférence locale plus forte aux routes de ses clients
  ignore le prepending ; beaucoup proposent des **communautés** pour la faire baisser.
- **Les communautés bien connues** (RFC 1997) : `no-export` (`65535:65281`) demande au voisin
  d'utiliser la route et de la diffuser dans son AS, mais de **ne l'annoncer à aucun pair eBGP** ;
  `no-advertise` interdit même de la diffuser. Les serveurs racine s'en servent pour leurs
  **nœuds locaux** : une instance installée chez un opérateur ou à un point d'échange, annoncée
  avec `no-export`, ne sert que cet opérateur et ses utilisateurs, tandis que les **nœuds
  globaux** sont annoncés à tout Internet. Forme générale : `set community <communauté>` dans
  la route-map de sortie (`no-export`, `no-advertise` ou `AS:n`), par exemple :

```
route-map TO-ISP permit 10
 match ip address prefix-list ANYCAST
 set community no-export
 exit
```

FRR envoie les communautés à ses voisins sans réglage particulier. Une modification de route-map
est appliquée aux annonces au bout de quelques secondes (`bgp route-map delay-timer`, 5 s) ;
`clear bgp * soft out` force une nouvelle annonce. `show bgp ipv4 unicast PRÉFIXE` détaille chaque
chemin, avec ses communautés.

Un routeur met **toujours son propre AS en tête** du chemin quand il annonce une route à un
voisin eBGP : annoncée avec `set as-path prepend 64500 64500 64500`, une route d'origine locale
arrive chez le voisin avec le chemin `64500 64500 64500 64500`.
`show bgp ipv4 unicast neighbors X advertised-routes` montre ce qui est annoncé à X après la
route-map de sortie, mais sans cet AS ajouté à l'envoi ; et son tableau n'affiche pas le chemin
allongé d'une route d'origine locale :
`show bgp ipv4 unicast neighbors X advertised-routes detail` (ou `json`) l'affiche.
""": """
Der Betreiber beeinflusst die Wahl der anderen AS durch das, was er ankündigt, mit einer
ausgehenden Route-Map:

- **Den AS-Pfad verlängern** (*AS-path prepending*): `set as-path prepend <AS> [<AS>…]`
  (zum Beispiel `set as-path prepend 64500 64500 64500`) wiederholt sein eigenes AS. Die AS, die einen kürzeren Pfad haben, bevorzugen den anderen
  Standort: Man macht daraus einen **Backup**-Standort, der den Verkehr nur erhält, wenn die anderen
  verschwinden. Bei gleicher Länge entscheiden andere Kriterien (Origin, MED, Router-ID…): Ein
  einziges Voranstellen genügt nicht immer. Ein Provider, der den Routen seiner Kunden eine höhere
  Local Preference gibt, ignoriert das Prepending; viele bieten **Communities** an, um sie zu senken.
- **Die Well-known Communities** (RFC 1997): `no-export` (`65535:65281`) bittet den Nachbarn, die
  Route zu verwenden und in seinem AS zu verbreiten, sie aber **keinem eBGP-Peer anzukündigen**;
  `no-advertise` verbietet sogar, sie zu verbreiten. Die Root-Server nutzen das für ihre **lokalen
  Knoten**: Eine Instanz, die bei einem Provider oder an einem Internet Exchange Point installiert
  und mit `no-export` angekündigt ist, bedient nur diesen Provider und seine Nutzer, während die
  **globalen Knoten** dem ganzen Internet angekündigt werden. Allgemeine Form: `set community
  <Community>` in der ausgehenden Route-Map (`no-export`, `no-advertise` oder `AS:n`), zum Beispiel:

```
route-map TO-ISP permit 10
 match ip address prefix-list ANYCAST
 set community no-export
 exit
```

FRR schickt die Communities ohne besondere Einstellung an seine Nachbarn. Eine Änderung einer
Route-Map wird nach einigen Sekunden auf die Ankündigungen angewendet (`bgp route-map delay-timer`,
5 s); `clear bgp * soft out` erzwingt eine neue Ankündigung. `show bgp ipv4 unicast PRÄFIX` zeigt
jeden Pfad im Detail, mit seinen Communities.

Ein Router stellt **immer sein eigenes AS voran**, wenn er eine Route einem eBGP-Nachbarn
ankündigt: Mit `set as-path prepend 64500 64500 64500` angekündigt, kommt eine lokal erzeugte
Route beim Nachbarn mit dem Pfad `64500 64500 64500 64500` an.
`show bgp ipv4 unicast neighbors X advertised-routes` zeigt, was X nach der ausgehenden Route-Map
angekündigt wird, aber ohne dieses beim Senden hinzugefügte AS; und seine Tabelle zeigt den
verlängerten Pfad einer lokal erzeugten Route nicht an:
`show bgp ipv4 unicast neighbors X advertised-routes detail` (oder `json`) zeigt ihn.
""",
    "FRR : rappels": "FRR: zur Erinnerung",
    """
Les routeurs et les instances font tourner **FRRouting** ; on le configure avec `vtysh`
(`configure terminal`, les commandes, `end`, puis `write` pour enregistrer dans
`/etc/frr/frr.conf`). Une commande se supprime en la préfixant par `no`, et peut être passée depuis
le shell : `vtysh -c "show ip route"`. Les démons actifs sont dans `/etc/frr/daemons`.

OSPF, la forme générale (dans `vtysh`, après `configure terminal`) :

```
router ospf
 ospf router-id <adresse>
 network <préfixe> area <aire>
 exit
```

Par exemple, sur une instance (l'adresse du service sur `lo`, l'adresse unicast `203.0.113.2`
sur `eth0`) :

```
ip addr add 192.0.2.53/32 dev lo                 # shell
vtysh
configure terminal
 router ospf
  ospf router-id 203.0.113.2
  network 203.0.113.0/24 area 0
  network 192.0.2.53/32 area 0
  exit
 end
write
```

FRR refuse de mélanger les instructions `network` et `ip ospf area` (mode interface) dans un même
processus : choisissez l'une des deux formes.

BGP, la forme générale :

```
ip route <préfixe> blackhole
ip prefix-list <nom> seq <n> permit <préfixe>
route-map <nom> permit|deny <n>
 match ip address prefix-list <nom>
 exit
router bgp <AS>
 bgp router-id <adresse>
 neighbor <adresse> remote-as <AS du voisin>
 address-family ipv4 unicast
  network <préfixe>
  neighbor <adresse> route-map <nom> in|out
  exit-address-family
 exit
```

Par exemple, sur une instance (AS 64500, fournisseur `203.0.113.5` dans l'AS 65010) :

```
configure terminal
 ip route 198.51.100.0/24 blackhole
 ip prefix-list ANYCAST seq 10 permit 198.51.100.0/24
 route-map TO-ISP permit 10
  match ip address prefix-list ANYCAST
  exit
 route-map DENY-ALL deny 10
  exit
 router bgp 64500
  bgp router-id 203.0.113.6
  neighbor 203.0.113.5 remote-as 65010
  address-family ipv4 unicast
   network 198.51.100.0/24
   neighbor 203.0.113.5 route-map DENY-ALL in
   neighbor 203.0.113.5 route-map TO-ISP out
   exit-address-family
  exit
 end
write
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip ospf neighbor` | les adjacences |
| `show ip ospf` | le router-id, ASBR ou non |
| `show ip ospf database router` / `external` | les LSA de routeur (liens *stub*) / de type 5 |
| `show ip ospf route` | les routes d'OSPF, leur coût et leur type |
| `show bgp summary` | les sessions BGP, les préfixes reçus et envoyés, `(Policy)` |
| `show bgp ipv4 unicast [PRÉFIXE]` | la table BGP, le détail des chemins d'un préfixe |
| `show bgp ipv4 unicast neighbors X advertised-routes [detail]` | ce qui est annoncé au voisin X (`detail` : avec le chemin d'AS, section @@ref:te@@) |
| `show bfd peers` | les sessions BFD |
| `show ip route` | la table de zebra |

Documentation : [FRR — OSPF](https://docs.frrouting.org/en/latest/ospfd.html),
[BGP](https://docs.frrouting.org/en/latest/bgp.html), [BFD](https://docs.frrouting.org/en/latest/bfd.html).
""": """
Die Router und die Instanzen betreiben **FRRouting**; man konfiguriert es mit `vtysh`
(`configure terminal`, die Befehle, `end`, dann `write`, um in `/etc/frr/frr.conf` zu speichern).
Ein Befehl wird gelöscht, indem man ihm `no` voranstellt, und kann aus der Shell übergeben werden:
`vtysh -c "show ip route"`. Die aktiven Daemons stehen in `/etc/frr/daemons`.

OSPF, die allgemeine Form (in `vtysh`, nach `configure terminal`):

```
router ospf
 ospf router-id <Adresse>
 network <Präfix> area <Area>
 exit
```

Zum Beispiel auf einer Instanz (die Dienstadresse auf `lo`, die Unicast-Adresse `203.0.113.2`
auf `eth0`):

```
ip addr add 192.0.2.53/32 dev lo                 # shell
vtysh
configure terminal
 router ospf
  ospf router-id 203.0.113.2
  network 203.0.113.0/24 area 0
  network 192.0.2.53/32 area 0
  exit
 end
write
```

FRR weigert sich, `network`-Anweisungen und `ip ospf area` (Interface-Modus) im selben Prozess zu
mischen: Wählen Sie eine der beiden Formen.

BGP, die allgemeine Form:

```
ip route <Präfix> blackhole
ip prefix-list <Name> seq <n> permit <Präfix>
route-map <Name> permit|deny <n>
 match ip address prefix-list <Name>
 exit
router bgp <AS>
 bgp router-id <Adresse>
 neighbor <Adresse> remote-as <AS des Nachbarn>
 address-family ipv4 unicast
  network <Präfix>
  neighbor <Adresse> route-map <Name> in|out
  exit-address-family
 exit
```

Zum Beispiel auf einer Instanz (AS 64500, Provider `203.0.113.5` im AS 65010):

```
configure terminal
 ip route 198.51.100.0/24 blackhole
 ip prefix-list ANYCAST seq 10 permit 198.51.100.0/24
 route-map TO-ISP permit 10
  match ip address prefix-list ANYCAST
  exit
 route-map DENY-ALL deny 10
  exit
 router bgp 64500
  bgp router-id 203.0.113.6
  neighbor 203.0.113.5 remote-as 65010
  address-family ipv4 unicast
   network 198.51.100.0/24
   neighbor 203.0.113.5 route-map DENY-ALL in
   neighbor 203.0.113.5 route-map TO-ISP out
   exit-address-family
  exit
 end
write
```

| Befehl | was er zeigt |
|----------|-------------------|
| `show ip ospf neighbor` | die Nachbarschaften |
| `show ip ospf` | die Router-ID, ASBR oder nicht |
| `show ip ospf database router` / `external` | die Router-LSAs (*Stub*-Links) / die Typ-5-LSAs |
| `show ip ospf route` | die OSPF-Routen, ihre Kosten und ihren Typ |
| `show bgp summary` | die BGP-Sitzungen, die empfangenen und gesendeten Präfixe, `(Policy)` |
| `show bgp ipv4 unicast [PRÄFIX]` | die BGP-Tabelle, die Details der Pfade eines Präfixes |
| `show bgp ipv4 unicast neighbors X advertised-routes [detail]` | was dem Nachbarn X angekündigt wird (`detail`: mit dem AS-Pfad, Abschnitt @@ref:te@@) |
| `show bfd peers` | die BFD-Sitzungen |
| `show ip route` | die Tabelle von zebra |

Dokumentation: [FRR — OSPF](https://docs.frrouting.org/en/latest/ospfd.html),
[BGP](https://docs.frrouting.org/en/latest/bgp.html), [BFD](https://docs.frrouting.org/en/latest/bfd.html).
""",
    "Diagnostic": "Diagnose",
    """
- `dig @ADRESSE id.server CH TXT +short` : quelle instance répond ;
- `ip route get ADRESSE`, `traceroute -n ADRESSE` : le prochain saut choisi, le chemin suivi ;
- `ip -br addr show dev lo` : les adresses de bouclage d'une instance ;
- `tcpdump -ni eth0 port 53` : les requêtes qui arrivent et l'adresse source des réponses ;
- `/var/log/frr/frr.log` : le journal de FRR ; au démarrage, il peut contenir des lignes `ERROR`
  de zebra sans conséquence (`NB_OP_CHANGE: oper_walk_done: ERROR: …`, `can't send message on
  closed connection`) : cherchez les lignes d'OSPF et de BGP ;
- `unbound-checkconf` : vérifie la configuration d'unbound ; les conteneurs n'ont pas de syslog :
  pour voir le journal d'unbound, arrêtez-le (`systemctl stop unbound`) et relancez-le au premier
  plan avec `unbound -dd -v` (`-dd` : journal sur la sortie d'erreur).

| symptôme | causes à vérifier |
|----------|-------------------|
| une route vers le service mais pas de réponse | service arrêté ou bloqué sur l'instance choisie (health check), instance parasite qui annonce l'adresse sans service, adresse du service absente de l'instance |
| `dig` sans réponse (`timed out`) alors que `tcpdump` voit passer la réponse | l'instance répond depuis son adresse unicast (serveur UDP sans `IP_PKTINFO`) |
| routes vers le service qui apparaissent et disparaissent | router-id dupliqué, health check qui interroge l'adresse du service |
| une instance n'attire aucun client | adresse mal saisie, réseau non annoncé, adjacence absente, métrique externe |
| préfixe BGP absent chez le fournisseur | `(Policy)` dans `show bgp summary`, préfixe non valide (`network` sans route), préfixe trop long filtré, session non établie |
""": """
- `dig @ADRESSE id.server CH TXT +short`: welche Instanz antwortet;
- `ip route get ADRESSE`, `traceroute -n ADRESSE`: der gewählte Next Hop, der genommene Weg;
- `ip -br addr show dev lo`: die Loopback-Adressen einer Instanz;
- `tcpdump -ni eth0 port 53`: die ankommenden Anfragen und die Quelladresse der Antworten;
- `/var/log/frr/frr.log`: das Log von FRR; beim Start kann es harmlose `ERROR`-Zeilen von zebra
  enthalten (`NB_OP_CHANGE: oper_walk_done: ERROR: …`, `can't send message on closed connection`):
  Suchen Sie die Zeilen von OSPF und BGP;
- `unbound-checkconf`: prüft die Konfiguration von unbound; die Container haben kein syslog: Um das
  Log von unbound zu sehen, halten Sie es an (`systemctl stop unbound`) und starten Sie es im
  Vordergrund neu mit `unbound -dd -v` (`-dd`: Log auf die Standardfehlerausgabe).

| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| eine Route zum Dienst, aber keine Antwort | Dienst auf der gewählten Instanz angehalten oder hängend (Health Check), unerwünschte Instanz, die die Adresse ohne Dienst ankündigt, Dienstadresse fehlt auf der Instanz |
| `dig` ohne Antwort (`timed out`), obwohl `tcpdump` die Antwort vorbeikommen sieht | die Instanz antwortet von ihrer Unicast-Adresse aus (UDP-Server ohne `IP_PKTINFO`) |
| Routen zum Dienst, die erscheinen und verschwinden | doppelte Router-ID, Health Check, der die Dienstadresse abfragt |
| eine Instanz zieht keinen Client an | falsch eingegebene Adresse, Netz nicht angekündigt, fehlende Nachbarschaft, externe Metrik |
| BGP-Präfix fehlt beim Provider | `(Policy)` in `show bgp summary`, Präfix nicht gültig (`network` ohne Route), zu langes Präfix gefiltert, Sitzung nicht aufgebaut |
""",
    "Partie 1 : solution (instance la plus proche)": "Teil 1: Lösung (nächstgelegene Instanz)",
    "Partie 2 : solution (principale et secours)": "Teil 2: Lösung (primär und Backup)",
    "Partie 3 : solution (health check)": "Teil 3: Lösung (Health Check)",
    "Partie 4 : solution (dépannage OSPF)": "Teil 4: Lösung (OSPF-Fehlersuche)",
    "Partie 5 : solution (BGP)": "Teil 5: Lösung (BGP)",
    "Partie 6 : solution (ingénierie du trafic)": "Teil 6: Lösung (Traffic Engineering)",
    "Partie 7 : solution (dépannage BGP)": "Teil 7: Lösung (BGP-Fehlersuche)",
    "Bonus : solution (BFD)": "Bonus: Lösung (BFD)",
    "Bonus : solution (ECMP par flux)": "Bonus: Lösung (ECMP pro Flow)",
    "Solution de référence : toutes les parties, bonus compris, formulaires remplis": "Referenzlösung: alle Teile, Boni inbegriffen, Formulare ausgefüllt",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente l'anycast, ses usages, son fonctionnement avec OSPF
puis avec BGP, le suivi de l'état du service, BFD, ECMP, et rappelle la configuration de FRR.

**Le réseau.** Il est fait de **neuf sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma. Chaque site héberge son propre exemplaire du service : un service DNS (unbound)
installé sur plusieurs **instances** `*_dnsN`.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- **Adresse du service** : `{s_o}` dans les sites OSPF (`near`, `prim`, `hc`, `ofix`, `bfd`,
  `ecmp`) ; préfixe anycast `{prefix}` et adresse `{s_b}` dans les sites BGP (`bgp`, `te`,
  `bfix`). Le nom `anycast` la désigne dans les fichiers `/etc/hosts`.
- Sur chaque instance, unbound répond à `dig @ADRESSE id.server CH TXT +short` par le nom de la
  machine (section @@ref:service@@).
- Les routeurs et les instances font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`
  (section @@ref:frr@@). Les routeurs des sites OSPF sont configurés (aire 0, router-id = adresse
  de bouclage) ; les routeurs des opérateurs (`*_isp*`) n'ont pas de terminal.
- Toutes les adresses unicast sont en place ; chaque instance a une route par défaut vers son
  routeur.
- Les fichiers `/etc/hosts` contiennent les noms : `near_r2-eth1` désigne l'adresse de
  l'interface `eth1` de `near_r2`, `near_r2-lo` son adresse de bouclage.
- AS de l'opérateur du service : **{asn}** ; opérateurs A, B, C : AS 65010, 65020, 65030.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'OSPF, de BGP et de BFD, les tables de
routage, et interroge le service depuis les routeurs et les clients pour savoir quelle instance
répond. Elle **perturbe deux sites** pendant une vingtaine de secondes : elle fige puis arrête
unbound sur `hc_dns1` et `hc_dns2` (partie 3) et coupe `bfd_dns1` pendant {cut} s (bonus BFD) ; elle
remet tout en place ensuite.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt Anycast vor, seine Einsatzgebiete, seine
Funktionsweise mit OSPF und dann mit BGP, das Verfolgen des Dienstzustands, BFD, ECMP, und fasst
die Konfiguration von FRR zusammen.

**Das Netz.** Es besteht aus **neun unabhängigen Standorten**, einem pro Teil, jeder mit seiner
Farbe im Schema. Jeder Standort beherbergt sein eigenes Exemplar des Dienstes: einen DNS-Dienst
(unbound), der auf mehreren **Instanzen** `*_dnsN` installiert ist.

| Teil | Standort | Maschinen |
|--------|------|----------|
{site_rows}

- **Dienstadresse**: `{s_o}` in den OSPF-Standorten (`near`, `prim`, `hc`, `ofix`, `bfd`,
  `ecmp`); Anycast-Präfix `{prefix}` und Adresse `{s_b}` in den BGP-Standorten (`bgp`, `te`,
  `bfix`). Der Name `anycast` bezeichnet sie in den Dateien `/etc/hosts`.
- Auf jeder Instanz beantwortet unbound `dig @ADRESSE id.server CH TXT +short` mit dem Namen der
  Maschine (Abschnitt @@ref:service@@).
- Die Router und die Instanzen betreiben **FRRouting** (FRR): Konfigurieren Sie sie mit `vtysh`
  (Abschnitt @@ref:frr@@). Die Router der OSPF-Standorte sind konfiguriert (Area 0, Router-ID =
  Loopback-Adresse); die Router der Provider (`*_isp*`) haben kein Terminal.
- Alle Unicast-Adressen sind gesetzt; jede Instanz hat eine Default-Route zu ihrem
  Router.
- Die Dateien `/etc/hosts` enthalten die Namen: `near_r2-eth1` bezeichnet die Adresse des
  Interfaces `eth1` von `near_r2`, `near_r2-lo` seine Loopback-Adresse.
- AS des Betreibers des Dienstes: **{asn}**; Provider A, B, C: AS 65010, 65020, 65030.

**Adressplan.** Die Links zwischen zwei Maschinen sind /30-Netze, die übrigen Netze /24-Netze.

| Netz | Präfix | Interfaces |
|--------|---------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener
  Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die Konfiguration von FRR (`write` in `vtysh`).

**Bewertung.** Jede Bewertung liest Ihre Antworten, den Zustand von OSPF, BGP und BFD, die
Routingtabellen, und fragt den Dienst von den Routern und den Clients aus ab, um festzustellen,
welche Instanz antwortet. Sie **stört zwei Standorte** für etwa zwanzig Sekunden: Sie friert
unbound ein und hält es dann an, auf `hc_dns1` und `hc_dns2` (Teil 3), und trennt `bfd_dns1` für
{cut} s ab (Bonus BFD); danach stellt sie alles wieder her.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_near`, `solve_prim`, `solve_hc`, `solve_ofix`, `solve_bgp`,
`solve_te`, `solve_bfix`, `solve_bfd` et `solve_ecmp` (onglet *Appliquer une configuration*)
appliquent la solution d'une seule partie et remplissent ses formulaires. L'état `final` les
applique toutes et attend la convergence d'OSPF (toutes les adjacences `Full`, jusqu'à
{wait} s sur un projet qui vient de démarrer) : une évaluation lancée dès son retour donne tous les
points, bonus compris.

Les pannes du site `ofix` : `ospf router-id {s_o}` sur `ofix_dns1` et `ofix_dns2` ; unbound de
`ofix_dns2` sans `interface-automatic` ; `{s_o}/32` sur `lo` de `ofix_r2`, annoncée ; `{typo}` au
lieu de `{s_o}` sur `ofix_dns1`. Celles du site `bfix` : `bfix_dns1` sans route-map de sortie et
annonçant `{s_b}/32` ; `bfix_dns2` sans route `blackhole` pour `{prefix}` et sans `{s_b}` sur `lo`.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieses Projekts. Die
Zustände `solve_near`, `solve_prim`, `solve_hc`, `solve_ofix`, `solve_bgp`, `solve_te`,
`solve_bfix`, `solve_bfd` und `solve_ecmp` (Reiter *Konfiguration anwenden*) wenden die Lösung
eines einzelnen Teils an und füllen dessen Formulare aus. Der Zustand `final` wendet sie alle an
und wartet auf die Konvergenz von OSPF (alle Nachbarschaften `Full`, bis zu {wait} s bei einem
gerade gestarteten Projekt): Eine Bewertung, die gleich nach seiner Rückkehr gestartet wird, gibt
alle Punkte, Bonus inbegriffen.

Die Fehler des Standorts `ofix`: `ospf router-id {s_o}` auf `ofix_dns1` und `ofix_dns2`; unbound
von `ofix_dns2` ohne `interface-automatic`; `{s_o}/32` auf `lo` von `ofix_r2`, angekündigt;
`{typo}` statt `{s_o}` auf `ofix_dns1`. Die des Standorts `bfix`: `bfix_dns1` ohne ausgehende
Route-Map, kündigt `{s_b}/32` an; `bfix_dns2` ohne `blackhole`-Route für `{prefix}` und ohne
`{s_b}` auf `lo`.
""",
    "Partie 1 — OSPF : l'instance la plus proche (site near)": "Teil 1 — OSPF: die nächstgelegene Instanz (Standort near)",
    "Anycast dans OSPF : l'instance la plus proche": "Anycast in OSPF: die nächstgelegene Instanz",
    """
Les routeurs `near_r1`, `near_r2` et `near_r3` forment une ligne et font tourner OSPF (aire 0).
L'instance `near_dns1` est derrière `near_r1`, l'instance `near_dns2` derrière `near_r3`. Les deux
instances ont unbound, et FRR avec le démon `ospfd`, mais rien de configuré.

1. Sur `near_dns1` et `near_dns2` : posez l'adresse du service `{s}/32` sur `lo`, puis configurez
   OSPF (sections @@ref:ospf@@ et @@ref:frr@@) : **router-id = l'adresse unicast de l'instance**
   (section @@ref:router-id@@), son réseau et l'adresse du service dans l'aire 0.
2. Vérifiez les adjacences, puis, depuis chaque routeur, quelle instance répond
   (`dig @{s} id.server CH TXT +short`) et par quel chemin (`ip route get {s}`, `show ip ospf
   route`).
3. Regardez la route de `near_r2` vers `{s}` : combien de prochains sauts ? Lancez plusieurs fois
   `dig` depuis `near_r2` : est-ce toujours la même instance qui répond ?
""": """
Die Router `near_r1`, `near_r2` und `near_r3` bilden eine Linie und betreiben OSPF (Area 0). Die
Instanz `near_dns1` liegt hinter `near_r1`, die Instanz `near_dns2` hinter `near_r3`. Beide
Instanzen haben unbound und FRR mit dem Daemon `ospfd`, aber nichts ist konfiguriert.

1. Auf `near_dns1` und `near_dns2`: Legen Sie die Dienstadresse `{s}/32` auf `lo` und
   konfigurieren Sie dann OSPF (Abschnitte @@ref:ospf@@ und @@ref:frr@@): **Router-ID = die
   Unicast-Adresse der Instanz** (Abschnitt @@ref:router-id@@), ihr Netz und die Dienstadresse in
   Area 0.
2. Prüfen Sie die Nachbarschaften und dann von jedem Router aus, welche Instanz antwortet
   (`dig @{s} id.server CH TXT +short`) und über welchen Weg (`ip route get {s}`, `show ip ospf
   route`).
3. Sehen Sie sich die Route von `near_r2` zu `{s}` an: Wie viele Next Hops hat sie? Führen Sie
   `dig` mehrmals auf `near_r2` aus: Antwortet immer dieselbe Instanz?
""",
    """
**Indice 1.** L'annonce de l'adresse par une instance est le premier cas de la section @@ref:ospf@@ ;
l'exemple OSPF de la section @@ref:frr@@ montre la suite complète des commandes, du shell à `write`. Les
réseaux et les adresses unicast sont dans le plan d'adressage de la question « Organisation du TP ».
""": """
**Hinweis 1.** Die Ankündigung der Adresse durch eine Instanz ist der erste Fall in Abschnitt
@@ref:ospf@@; das OSPF-Beispiel in Abschnitt @@ref:frr@@ zeigt die vollständige Befehlsfolge, von der
Shell bis zu `write`. Die Netze und die Unicast-Adressen stehen im Adressplan der Frage „Aufbau des
Labors“.
""",
    """
**Indice 2.**

- Écrivez `ospf router-id` **avant** les lignes `network`. Changé plus tard, il reste sans effet : FRR
  répond `For this router-id change to take effect, use "clear ip ospf process" command`.
- Il faut les deux : l'adresse sur `lo` (dans le shell) et sa ligne `network {s}/32 area 0`. Une ligne
  `network` ne crée pas d'adresse, elle annonce celles qui existent.
- `show ip ospf neighbor` sur le routeur : l'instance reste une dizaine de secondes à `Init/DROther`,
  puis passe à `Full` ; la route vers le service suit quelques secondes après.
- La route de `near_r2` n'est complète qu'une fois les **deux** instances configurées.
""": """
**Hinweis 2.**

- Schreiben Sie `ospf router-id` **vor** die `network`-Zeilen. Später geändert, bleibt sie wirkungslos:
  FRR antwortet `For this router-id change to take effect, use "clear ip ospf process" command`.
- Es braucht beides: die Adresse auf `lo` (in der Shell) und ihre Zeile `network {s}/32 area 0`. Eine
  `network`-Zeile legt keine Adresse an, sie kündigt die vorhandenen an.
- `show ip ospf neighbor` auf dem Router: Die Instanz bleibt etwa zehn Sekunden auf `Init/DROther` und
  geht dann auf `Full`; die Route zum Dienst folgt einige Sekunden später.
- Die Route von `near_r2` ist erst vollständig, wenn **beide** Instanzen konfiguriert sind.
""",
    """
**Indice 3.** Sur `near_dns1` **et** sur `near_dns2`, dans le shell :

```
ip addr add {s}/32 dev lo
```

Puis dans `vtysh`, après `configure terminal`, sur `near_dns1` :

```
{dns1}
```

et sur `near_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** Auf `near_dns1` **und** auf `near_dns2`, in der Shell:

```
ip addr add {s}/32 dev lo
```

Dann in `vtysh`, nach `configure terminal`, auf `near_dns1`:

```
{dns1}
```

und auf `near_dns2`:

```
{dns2}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

`near_r1` est servi par `near_dns1`, `near_r3` par `near_dns2` ; `near_r2` est à égale distance
(coût {cost} : {dc} jusqu'au routeur voisin, {dc} jusqu'à l'instance, 0 pour une adresse de `lo`) et
sa route a deux prochains sauts. Ses propres requêtes partent toujours vers la même instance
(empreinte calculée sur les adresses : section @@ref:ecmp@@).

Évaluation : `near_adj` (2 : `near_dns1` et `near_dns2` voisins `Full` de leur routeur),
`near_rid` (2 : router-id = adresse unicast), `near_r1`, `near_r3` (3 chacun : route OSPF vers
l'instance voisine et réponse de cette instance), `near_ecmp` (4 : deux prochains sauts sur
`near_r2`), `near_r2` (2 : `near_r2` obtient une réponse).
""": """
**Lösung.**

{solution}

`near_r1` wird von `near_dns1` bedient, `near_r3` von `near_dns2`; `near_r2` liegt in gleicher
Entfernung (Kosten {cost}: {dc} bis zum benachbarten Router, {dc} bis zur Instanz, 0 für eine
Adresse von `lo`), und seine Route hat zwei Next Hops. Seine eigenen Anfragen gehen immer an
dieselbe Instanz (Hash über die Adressen berechnet: Abschnitt @@ref:ecmp@@).

Bewertung: `near_adj` (2: `near_dns1` und `near_dns2` `Full`-Nachbarn ihres Routers),
`near_rid` (2: Router-ID = Unicast-Adresse), `near_r1`, `near_r3` (je 3: OSPF-Route zur
benachbarten Instanz und Antwort dieser Instanz), `near_ecmp` (4: zwei Next Hops auf
`near_r2`), `near_r2` (2: `near_r2` erhält eine Antwort).
""",
    "Observations sur le site near": "Beobachtungen zum Standort near",
    """
- coût de la route de `near_r2` vers l'adresse du service (`show ip ospf route`) : @@{cost:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{hops:[0-9]+}@@
- un routeur envoie les paquets destinés à l'adresse du service vers l'instance :
  @@{nearest:>la moins coûteuse au sens d'OSPF>>>cost|la plus proche géographiquement>>>geo|la première configurée>>>first|choisie au hasard pour chaque paquet>>>random}@@
- on fixe le router-id des instances parce que :
  @@{rid:>sinon FRR peut prendre l'adresse du service, la même sur toutes les instances>>>duplicate|le router-id doit être l'adresse annoncée>>>announced|OSPF ne démarre pas sans router-id>>>required|cela accélère la convergence>>>faster}@@
""": """
- Kosten der Route von `near_r2` zur Dienstadresse (`show ip ospf route`): @@{cost:[0-9]+}@@
- Anzahl der Next Hops dieser Route: @@{hops:[0-9]+}@@
- ein Router schickt die für die Dienstadresse bestimmten Pakete an die Instanz:
  @@{nearest:>die im Sinne von OSPF günstigste>>>cost|die geografisch nächstgelegene>>>geo|die zuerst konfigurierte>>>first|die für jedes Paket zufällig gewählte>>>random}@@
- man setzt die Router-ID der Instanzen fest, weil:
  @@{rid:>FRR sonst die Dienstadresse nehmen kann, die auf allen Instanzen dieselbe ist>>>duplicate|die Router-ID die angekündigte Adresse sein muss>>>announced|OSPF ohne Router-ID nicht startet>>>required|das die Konvergenz beschleunigt>>>faster}@@
""",
    """
**Indice 1.** Le coût et les prochains sauts se lisent sur `near_r2`, dans `show ip ospf route`, à la
ligne de l'adresse du service. Les deux choix sont expliqués dans les sections @@ref:ospf@@ et
@@ref:router-id@@.
""": """
**Hinweis 1.** Die Kosten und die Next Hops lesen Sie auf `near_r2` in `show ip ospf route` ab, in der
Zeile der Dienstadresse. Die beiden Auswahlfelder sind in den Abschnitten @@ref:ospf@@ und
@@ref:router-id@@ erklärt.
""",
    """
**Indice 2.**

- Lisez la route quand les deux instances du site sont `Full` : avant, elle n'a pas sa forme définitive.
- Le coût est entre crochets dans `show ip ospf route`. Le `metric` de `ip route show` n'est pas ce
  coût : FRR y met la même valeur pour toutes les routes d'OSPF.
- Un coût OSPF est une somme : celui de chaque interface de **sortie** sur le chemin, plus celui du lien
  *stub* qui porte l'adresse (section @@ref:ospf@@). Refaites-la pour vérifier votre lecture.
""": """
**Hinweis 2.**

- Lesen Sie die Route ab, wenn beide Instanzen des Standorts `Full` sind: Vorher hat sie noch nicht ihre
  endgültige Form.
- Die Kosten stehen in `show ip ospf route` in eckigen Klammern. Die `metric` von `ip route show` sind
  nicht diese Kosten: FRR trägt dort für alle OSPF-Routen denselben Wert ein.
- OSPF-Kosten sind eine Summe: die Kosten jedes **ausgehenden** Interface auf dem Weg plus die des
  *Stub*-Links, der die Adresse trägt (Abschnitt @@ref:ospf@@). Rechnen Sie nach, um Ihre Ablesung zu
  prüfen.
""",
    """
**Indice 3.** Sur `near_r2` :

```
vtysh -c "show ip ospf route"
vtysh -c "show ip ospf interface"
```

Dans le premier affichage, prenez la ligne `N    {s}/32` : le nombre entre crochets est le coût, et
chaque ligne `via` qui la suit est un prochain saut. Le second donne le coût (`Cost`) de chaque
interface, pour refaire la somme.

Pour les choix, regardez vers quelle instance `near_r1` et `near_r3` envoient leurs paquets
(`ip route get {s}`). Pour le router-id, retirez-le un instant sur `near_dns1` (`no ospf router-id` sous
`router ospf`, `end`, `clear ip ospf process`), lisez la première ligne de `show ip ospf`, puis
remettez-le, avec un nouveau `clear ip ospf process`.
""": """
**Hinweis 3.** Auf `near_r2`:

```
vtysh -c "show ip ospf route"
vtysh -c "show ip ospf interface"
```

Nehmen Sie in der ersten Ausgabe die Zeile `N    {s}/32`: Die Zahl in eckigen Klammern sind die Kosten,
und jede folgende `via`-Zeile ist ein Next Hop. Die zweite gibt die Kosten (`Cost`) jedes Interface an,
damit Sie die Summe nachrechnen können.

Für die Auswahlfelder sehen Sie nach, zu welcher Instanz `near_r1` und `near_r3` ihre Pakete schicken
(`ip route get {s}`). Für die Router-ID entfernen Sie sie kurz auf `near_dns1` (`no ospf router-id`
unter `router ospf`, `end`, `clear ip ospf process`), lesen die erste Zeile von `show ip ospf` und
setzen sie dann wieder, mit einem weiteren `clear ip ospf process`.
""",
    """
**Solution.** Coût **{cost}** ; **2** prochains sauts ; **la moins coûteuse au sens d'OSPF** ;
**sinon FRR peut prendre l'adresse du service** (la plus grande adresse de bouclage), la même sur
toutes les instances : router-id dupliqué.

Évaluation : `near_q_cost`, `near_q_hops` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `near_q_nearest`, `near_q_rid` (1 chacun).
""": """
**Lösung.** Kosten **{cost}**; **2** Next Hops; **die im Sinne von OSPF günstigste**;
**FRR kann sonst die Dienstadresse nehmen** (die höchste Loopback-Adresse), die auf allen
Instanzen dieselbe ist: doppelte Router-ID.

Bewertung: `near_q_cost`, `near_q_hops` (je 1) und, nur für die Lehrkraft (Auswahl aus einer
Liste), `near_q_nearest`, `near_q_rid` (je 1).
""",
    "adjacences des instances avec leur routeur": "Nachbarschaften der Instanzen mit ihrem Router",
    "router-id des instances = leur adresse unicast": "Router-ID der Instanzen = ihre Unicast-Adresse",
    "near_r1 servi par near_dns1": "near_r1 von near_dns1 bedient",
    "near_r3 servi par near_dns2": "near_r3 von near_dns2 bedient",
    "deux prochains sauts de near_r2 vers le service": "zwei Next Hops von near_r2 zum Dienst",
    "near_r2 obtient une réponse": "near_r2 erhält eine Antwort",
    "coût de la route de near_r2": "Kosten der Route von near_r2",
    "nombre de prochains sauts": "Anzahl der Next Hops",
    "choix de l'instance": "Wahl der Instanz",
    "rôle du router-id": "Rolle der Router-ID",
    "Partie 2 — OSPF : principale et secours (site prim)": "Teil 2 — OSPF: primär und Backup (Standort prim)",
    "Instance principale et instance de secours": "Primäre Instanz und Backup-Instanz",
    """
Les routeurs `prim_r1` et `prim_r2` sont reliés ; l'instance `prim_dns1` est derrière `prim_r1`,
l'instance `prim_dns2` derrière `prim_r2`. Les instances font déjà tourner OSPF avec leur routeur
(router-id = leur adresse unicast) et portent l'adresse du service `{s}/32` sur `lo`, **sans
l'annoncer**.

On veut que **`prim_dns1` reçoive tout le trafic**, `prim_r2` compris, et que `prim_dns2` ne
serve que de secours. Faites annoncer l'adresse du service par chaque instance comme une **route
externe de type 2** (section @@ref:external@@) : métrique **{m1}** sur `prim_dns1`, **{m2}** sur
`prim_dns2`, et rien d'autre que `{s}/32`.

Vérifiez les LSA de type 5 (`show ip ospf database external`), la route de `prim_r2`
(`show ip ospf route`) et quelle instance répond à `prim_r2`.
""": """
Die Router `prim_r1` und `prim_r2` sind verbunden; die Instanz `prim_dns1` liegt hinter `prim_r1`,
die Instanz `prim_dns2` hinter `prim_r2`. Die Instanzen betreiben bereits OSPF mit ihrem Router
(Router-ID = ihre Unicast-Adresse) und tragen die Dienstadresse `{s}/32` auf `lo`, **ohne sie
anzukündigen**.

Ziel ist, dass **`prim_dns1` den gesamten Verkehr erhält**, `prim_r2` inbegriffen, und dass
`prim_dns2` nur als Backup dient. Lassen Sie jede Instanz die Dienstadresse als **externe Route vom
Typ 2** ankündigen (Abschnitt @@ref:external@@): Metrik **{m1}** auf `prim_dns1`, **{m2}** auf
`prim_dns2`, und nichts anderes als `{s}/32`.

Prüfen Sie die Typ-5-LSAs (`show ip ospf database external`), die Route von `prim_r2`
(`show ip ospf route`) und welche Instanz `prim_r2` antwortet.
""",
    """
**Indice 1.** La prefix-list, la route-map et la ligne `redistribute` sont dans la section
@@ref:external@@, avec un exemple pour une instance, et la façon de lire les LSA de type 5 et les routes
`N E2`.
""": """
**Hinweis 1.** Die Prefix-List, die Route-Map und die Zeile `redistribute` stehen in Abschnitt
@@ref:external@@, mit einem Beispiel für eine Instanz und der Erklärung, wie man die Typ-5-LSAs und die
`N E2`-Routen liest.
""",
    """
**Indice 2.**

- N'ajoutez pas `{s}/32` par une ligne `network`, comme dans la partie 1 : l'adresse deviendrait une
  route interne, préférée à toute route externe, et `prim_r2` irait à l'instance la plus proche.
- Le nom de la route-map doit être le même dans `redistribute connected route-map …` : si elle n'existe
  pas, l'instance n'annonce rien.
- `show ip ospf database external` sur `prim_r2` doit montrer deux LSA, une par instance. Une métrique
  20 que vous n'avez pas demandée est la valeur par défaut : la route-map n'est pas appliquée, ou n'a
  pas de `set metric`.
""": """
**Hinweis 2.**

- Fügen Sie `{s}/32` nicht mit einer `network`-Zeile hinzu wie in Teil 1: Die Adresse würde zu einer
  internen Route, die jeder externen vorgezogen wird, und `prim_r2` ginge zur nächstgelegenen Instanz.
- Der Name der Route-Map muss in `redistribute connected route-map …` derselbe sein: Gibt es sie nicht,
  kündigt die Instanz nichts an.
- `show ip ospf database external` auf `prim_r2` muss zwei LSAs zeigen, eines pro Instanz. Eine Metrik
  20, die Sie nicht verlangt haben, ist der Standardwert: Die Route-Map wird nicht angewendet oder hat
  kein `set metric`.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `prim_dns1` :

```
{dns1}
```

et sur `prim_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `prim_dns1`:

```
{dns1}
```

und auf `prim_dns2`:

```
{dns2}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

`prim_r2` voit deux LSA de type 5 pour `{s}/32` ; en E2 seule la métrique externe compte : il
prend celle de `prim_dns1` ({m1} < {m2}), à {fwd} de coût (via `prim_r1`), bien que `prim_dns2` soit
plus proche. En E1, avec la même métrique sur les deux instances, il prendrait `prim_dns2`.

Évaluation : `prim_ext1`, `prim_ext2` (3 chacun : LSA de type 5 de l'instance, E2, bonne
métrique), `prim_only` (2 : aucune autre route externe), `prim_r2` (4 : route E2 de `prim_r2` par
`prim_r1` et réponse de `prim_dns1`), `prim_r1` (1 : `prim_r1` servi par `prim_dns1`).
""": """
**Lösung.**

{solution}

`prim_r2` sieht zwei Typ-5-LSAs für `{s}/32`; bei E2 zählt nur die externe Metrik: Er nimmt die
von `prim_dns1` ({m1} < {m2}), mit Kosten {fwd} (über `prim_r1`), obwohl `prim_dns2` näher liegt.
Bei E1 und mit derselben Metrik auf beiden Instanzen würde er `prim_dns2` nehmen.

Bewertung: `prim_ext1`, `prim_ext2` (je 3: Typ-5-LSA der Instanz, E2, richtige Metrik),
`prim_only` (2: keine andere externe Route), `prim_r2` (4: E2-Route von `prim_r2` über
`prim_r1` und Antwort von `prim_dns1`), `prim_r1` (1: `prim_r1` von `prim_dns1` bedient).
""",
    "Observations sur le site prim": "Beobachtungen zum Standort prim",
    """
- coût de `prim_r2` jusqu'à l'ASBR `prim_dns1` (`show ip ospf route`, ligne `R`) : @@{fwd:[0-9]+}@@
- avec `metric-type 1` et la **même** métrique sur les deux instances, `prim_r2` serait servi par :
  @@{e1:>prim_dns2>>>dns2|prim_dns1>>>dns1|les deux (ECMP)>>>both|aucune>>>none}@@
- entre deux routes E2, OSPF compare :
  @@{e2:>la métrique externe seule (le coût jusqu'à l'ASBR départage les égalités)>>>external|la métrique externe plus le coût jusqu'à l'ASBR>>>sum|le coût jusqu'à l'ASBR seul>>>internal|le nombre de routeurs traversés>>>hops}@@
""": """
- Kosten von `prim_r2` bis zum ASBR `prim_dns1` (`show ip ospf route`, Zeile `R`): @@{fwd:[0-9]+}@@
- mit `metric-type 1` und **derselben** Metrik auf beiden Instanzen würde `prim_r2` bedient von:
  @@{e1:>prim_dns2>>>dns2|prim_dns1>>>dns1|beiden (ECMP)>>>both|keiner>>>none}@@
- zwischen zwei E2-Routen vergleicht OSPF:
  @@{e2:>nur die externe Metrik (die Kosten bis zum ASBR entscheiden bei Gleichstand)>>>external|die externe Metrik plus die Kosten bis zum ASBR>>>sum|nur die Kosten bis zum ASBR>>>internal|die Anzahl der durchlaufenen Router>>>hops}@@
""",
    """
**Indice 1.** Le coût jusqu'à l'ASBR se lit sur `prim_r2`, dans le deuxième tableau de
`show ip ospf route` (*OSPF router routing table*), à la ligne `R` de `prim_dns1`. Les deux choix se
déduisent du tableau des types E1 et E2 de la section @@ref:external@@.
""": """
**Hinweis 1.** Die Kosten bis zum ASBR lesen Sie auf `prim_r2` in der zweiten Tabelle von
`show ip ospf route` ab (*OSPF router routing table*), in der `R`-Zeile von `prim_dns1`. Die beiden
Auswahlfelder ergeben sich aus der Tabelle der Typen E1 und E2 in Abschnitt @@ref:external@@.
""",
    """
**Indice 2.**

- Il y a une ligne `R` par ASBR, désigné par son router-id : l'adresse unicast de l'instance. Ne prenez
  pas la ligne de l'autre instance.
- Pour le premier choix, calculez le coût que `prim_r2` donnerait à chaque instance avec une même
  métrique : le tableau de la section @@ref:external@@ dit ce qu'une route E1 additionne.
- Pour le second, comparez les deux nombres entre crochets de la route `N E2` choisie avec ceux
  qu'aurait la route de l'autre instance.
""": """
**Hinweis 2.**

- Es gibt eine `R`-Zeile pro ASBR, bezeichnet durch seine Router-ID: die Unicast-Adresse der Instanz.
  Nehmen Sie nicht die Zeile der anderen Instanz.
- Berechnen Sie für das erste Auswahlfeld die Kosten, die `prim_r2` jeder Instanz bei derselben Metrik
  geben würde: Die Tabelle in Abschnitt @@ref:external@@ sagt, was eine E1-Route addiert.
- Vergleichen Sie für das zweite die beiden Zahlen in eckigen Klammern der gewählten `N E2`-Route mit
  denen, die die Route der anderen Instanz hätte.
""",
    """
**Indice 3.** Sur `prim_r2`, une fois la partie 2 configurée :

```
vtysh -c "show ip ospf route"
```

- Les lignes `R    {id1}` (`prim_dns1`) et `R    {id2}` (`prim_dns2`) donnent, entre crochets, le coût
  jusqu'à chaque ASBR.
- En E1, ajoutez la même métrique à ces deux coûts : la plus petite somme gagne.
- En E2, la ligne `N E2 {s}/32` se lit « coût jusqu'à l'ASBR / métrique ». L'autre instance aurait le
  coût de sa ligne `R` et la métrique {m2}, au lieu de {m1} : voyez lequel des deux nombres a décidé.
""": """
**Hinweis 3.** Auf `prim_r2`, sobald Teil 2 konfiguriert ist:

```
vtysh -c "show ip ospf route"
```

- Die Zeilen `R    {id1}` (`prim_dns1`) und `R    {id2}` (`prim_dns2`) geben in eckigen Klammern die
  Kosten bis zu jedem ASBR an.
- Addieren Sie bei E1 dieselbe Metrik zu diesen beiden Kosten: Die kleinere Summe gewinnt.
- Bei E2 liest sich die Zeile `N E2 {s}/32` als „Kosten bis zum ASBR / Metrik“. Die andere Instanz hätte
  die Kosten ihrer `R`-Zeile und die Metrik {m2} statt {m1}: Sehen Sie nach, welche der beiden Zahlen
  entschieden hat.
""",
    """
**Solution.** **{fwd}** ; **`prim_dns2`** (E1 : {dc} + métrique contre {fwd} + métrique) ; **la métrique
externe seule**.

Évaluation : `prim_q_fwd` (1) et, pour l'enseignant seulement, `prim_q_e1`, `prim_q_e2` (1 chacun).
""": """
**Lösung.** **{fwd}**; **`prim_dns2`** (E1: {dc} + Metrik gegenüber {fwd} + Metrik); **nur die
externe Metrik**.

Bewertung: `prim_q_fwd` (1) und, nur für die Lehrkraft, `prim_q_e1`, `prim_q_e2` (je 1).
""",
    "route externe E2 de prim_dns1": "externe E2-Route von prim_dns1",
    "route externe E2 de prim_dns2": "externe E2-Route von prim_dns2",
    "seule l'adresse du service est redistribuée": "nur die Dienstadresse wird redistribuiert",
    "prim_r2 servi par prim_dns1": "prim_r2 von prim_dns1 bedient",
    "prim_r1 servi par prim_dns1": "prim_r1 von prim_dns1 bedient",
    "coût jusqu'à l'ASBR": "Kosten bis zum ASBR",
    "effet d'E1": "Wirkung von E1",
    "comparaison des E2": "Vergleich der E2-Routen",
    "Partie 3 — OSPF : health check (site hc)": "Teil 3 — OSPF: Health Check (Standort hc)",
    """
Les routeurs `hc_r1` et `hc_r2` sont reliés ; l'instance `hc_dns1` est derrière `hc_r1`,
l'instance `hc_dns2` derrière `hc_r2`. Tout est configuré : chaque instance annonce `{s}/32` (sur
`lo`) dans OSPF, `hc_r1` est servi par `hc_dns1` et `hc_r2` par `hc_dns2`.

1. **Le trou noir.** Arrêtez unbound sur `hc_dns1` (`systemctl stop unbound`) : que répond le
   service à `hc_r1` ? Que devient sa route vers `{s}` ? Redémarrez unbound.
2. **Le health check.** Sur `hc_dns1` **et** `hc_dns2`, écrivez le script `{script}` qui,
   **toutes les secondes**, interroge unbound sur l'instance elle-même et retire `{s}/32` de `lo`
   quand il ne répond plus, puis la remet quand il répond de nouveau (section @@ref:health@@). Il
   ne doit pas redémarrer unbound. Faites-le tourner en permanence (service systemd
   `anycast-health`).
3. Recommencez l'expérience du 1 et suivez la bascule depuis `hc_r1` (`ip route get {s}`, `dig`).

**Ce que fait l'évaluation.** Elle **fige** unbound sur `hc_dns1` (`kill -STOP` : le processus
existe mais ne répond plus), attend {down} s, vérifie que `hc_r1` est servi par `hc_dns2`, débloque
unbound puis l'**arrête** sur `hc_dns2`, attend {up} s, vérifie que `hc_r1` est de nouveau servi par
`hc_dns1` et que `hc_r2` l'est aussi, redémarre unbound sur `hc_dns2`, attend {up} s et vérifie que
`hc_r2` est de nouveau servi par `hc_dns2`.
""": """
Die Router `hc_r1` und `hc_r2` sind verbunden; die Instanz `hc_dns1` liegt hinter `hc_r1`, die
Instanz `hc_dns2` hinter `hc_r2`. Alles ist konfiguriert: Jede Instanz kündigt `{s}/32` (auf
`lo`) in OSPF an, `hc_r1` wird von `hc_dns1` bedient und `hc_r2` von `hc_dns2`.

1. **Das schwarze Loch.** Halten Sie unbound auf `hc_dns1` an (`systemctl stop unbound`): Was
   antwortet der Dienst `hc_r1`? Was wird aus seiner Route zu `{s}`? Starten Sie unbound neu.
2. **Der Health Check.** Schreiben Sie auf `hc_dns1` **und** `hc_dns2` das Skript `{script}`, das
   **jede Sekunde** unbound auf der Instanz selbst abfragt und `{s}/32` von `lo` entfernt, wenn
   unbound nicht mehr antwortet, und die Adresse wieder setzt, wenn es wieder antwortet (Abschnitt
   @@ref:health@@). Es darf unbound nicht neu starten. Lassen Sie es dauerhaft laufen
   (systemd-Dienst `anycast-health`).
3. Wiederholen Sie das Experiment aus Schritt 1 und verfolgen Sie die Umschaltung von `hc_r1` aus
   (`ip route get {s}`, `dig`).

**Was die Bewertung macht.** Sie **friert** unbound auf `hc_dns1` **ein** (`kill -STOP`: Der
Prozess existiert, antwortet aber nicht mehr), wartet {down} s, prüft, dass `hc_r1` von `hc_dns2`
bedient wird, taut unbound wieder auf und **hält** es dann auf `hc_dns2` **an**, wartet {up} s,
prüft, dass `hc_r1` wieder von `hc_dns1` bedient wird und `hc_r2` ebenfalls, startet unbound auf
`hc_dns2` neu, wartet {up} s und prüft, dass `hc_r2` wieder von `hc_dns2` bedient wird.
""",
    """
**Indice 1.** Le squelette du script, l'unité systemd et la liste des précautions sont dans la section
@@ref:health@@ ; il reste à écrire les deux branches du `if`.
""": """
**Hinweis 1.** Das Gerüst des Skripts, die systemd-Unit und die Liste der Vorsichtsmaßnahmen stehen in
Abschnitt @@ref:health@@; zu schreiben bleiben die beiden Zweige des `if`.
""",
    """
**Indice 2.**

- Essayez les deux branches à la main avant d'écrire le script. Ajouter une adresse déjà présente échoue
  (`Error: ipv4: Address already assigned.`) : cherchez-la d'abord dans `ip -o addr show dev lo`.
- L'oubli courant est `chmod 755` : `systemctl enable --now anycast-health` affiche alors
  `WARNING:systemctl:simple start not active`, et `systemctl status anycast-health` montre `failed`.
- Pour tester, sur `hc_dns1` : `systemctl stop unbound`, et une ou deux secondes après
  `ip -br addr show dev lo` ne montre plus l'adresse du service ; elle revient après
  `systemctl start unbound`. Refaites l'essai avec `pkill -STOP -x unbound`, puis
  `pkill -CONT -x unbound`.
- Le script va sur les **deux** instances : l'évaluation les met en panne l'une après l'autre.
""": """
**Hinweis 2.**

- Probieren Sie beide Zweige von Hand aus, bevor Sie das Skript schreiben. Eine bereits vorhandene
  Adresse hinzuzufügen scheitert (`Error: ipv4: Address already assigned.`): Suchen Sie sie zuerst in
  `ip -o addr show dev lo`.
- Oft vergessen wird `chmod 755`: `systemctl enable --now anycast-health` gibt dann
  `WARNING:systemctl:simple start not active` aus, und `systemctl status anycast-health` zeigt `failed`.
- Zum Testen auf `hc_dns1`: `systemctl stop unbound`, und ein oder zwei Sekunden später zeigt
  `ip -br addr show dev lo` die Dienstadresse nicht mehr; nach `systemctl start unbound` kommt sie
  zurück. Wiederholen Sie den Versuch mit `pkill -STOP -x unbound`, dann `pkill -CONT -x unbound`.
- Das Skript gehört auf **beide** Instanzen: Die Bewertung lässt sie nacheinander ausfallen.
""",
    """
**Indice 3.** Sur `hc_dns1` **et** sur `hc_dns2`, dans `{script}` :

```
#!/bin/sh
{body}
```

dans `{unit}` :

```
{service}
```

puis dans le shell :

```
{start}
```
""": """
**Hinweis 3.** Auf `hc_dns1` **und** auf `hc_dns2`, in `{script}`:

```
#!/bin/sh
{body}
```

in `{unit}`:

```
{service}
```

dann in der Shell:

```
{start}
```
""",
    """
**Solution.** Sur les deux instances :

{solution}

Unbound arrêté : `dig` depuis `hc_r1` affiche
`communications error to {s}#53: connection refused` (le noyau de `hc_dns1` refuse le port 53),
puis `no servers could be reached` ; `hc_r1` garde sa route vers `hc_dns1`, qui annonce toujours
l'adresse : c'est un trou noir pour toute sa zone d'attraction. Un unbound figé (`kill -STOP`)
donnerait `timed out`. Avec le health check, l'adresse disparaît de `lo`, ospfd retire le lien de
sa LSA de routeur, et `hc_r1` passe par `hc_r2` vers `hc_dns2` en moins de 2 s (1,7 s mesurées avec
unbound arrêté ; figé, unbound n'est vu qu'à la fin du délai de `dig` : l'adresse disparaît au bout
de 1,8 s environ).

Évaluation : `hc_withdraw1` (3 : `hc_r1` passe par `hc_r2` quand unbound est figé sur `hc_dns1`),
`hc_failover1` (2 : `hc_r1` servi alors par `hc_dns2`), `hc_return1` (2 : retour vers `hc_dns1`
une fois débloqué), `hc_withdraw2` (3 : `hc_r2` passe par `hc_r1` quand unbound est arrêté sur
`hc_dns2`), `hc_failover2` (2), `hc_return2` (2) ; les retours ne comptent qu'après la bascule
correspondante.
""": """
**Lösung.** Auf beiden Instanzen:

{solution}

Unbound angehalten: `dig` auf `hc_r1` gibt
`communications error to {s}#53: connection refused` aus (der Kernel von `hc_dns1` weist Port 53
ab), dann `no servers could be reached`; `hc_r1` behält seine Route zu `hc_dns1`, das die Adresse
weiterhin ankündigt: ein schwarzes Loch für seinen ganzen Einzugsbereich. Ein eingefrorenes unbound
(`kill -STOP`) ergäbe `timed out`. Mit dem Health Check verschwindet die Adresse von `lo`, ospfd
entfernt den Link aus seinem Router-LSA, und `hc_r1` geht in weniger als 2 s über `hc_r2` zu `hc_dns2`
(1,7 s gemessen bei angehaltenem unbound; ein eingefrorenes unbound wird erst am Ende des Timeouts
von `dig` bemerkt: Die Adresse verschwindet nach etwa 1,8 s).

Bewertung: `hc_withdraw1` (3: `hc_r1` geht über `hc_r2`, wenn unbound auf `hc_dns1` eingefroren
ist), `hc_failover1` (2: `hc_r1` dann von `hc_dns2` bedient), `hc_return1` (2: Rückkehr zu
`hc_dns1`, sobald es aufgetaut ist), `hc_withdraw2` (3: `hc_r2` geht über `hc_r1`, wenn unbound auf
`hc_dns2` angehalten ist), `hc_failover2` (2), `hc_return2` (2); die Rückkehr zählt jeweils erst
nach der entsprechenden Umschaltung.
""",
    "Le health check": "Der Health Check",
    """
- le script ne doit pas interroger l'adresse du service parce que :
  @@{anycast:>une fois l'adresse retirée, la requête atteint une autre instance qui répond : le script remet l'adresse et l'annonce oscille>>>flapping|unbound n'écoute pas sur cette adresse>>>listen|la requête serait refusée par access-control>>>refused|ce serait plus lent>>>slow}@@
- un unbound figé (processus présent qui ne répond plus) est détecté par :
  @@{frozen:>une vraie requête DNS avec un délai d'attente>>>query|systemctl is-active unbound>>>active|pidof unbound>>>pidof|ss -lun>>>ss}@@
- délai minimal (en secondes) entre deux émissions d'une même LSA par OSPF : @@{lsa:[0-9]+}@@
""": """
- das Skript darf die Dienstadresse nicht abfragen, weil:
  @@{anycast:>die Anfrage nach dem Entfernen der Adresse eine andere Instanz erreicht, die antwortet: Das Skript setzt die Adresse wieder und die Ankündigung flattert>>>flapping|unbound auf dieser Adresse nicht lauscht>>>listen|die Anfrage von access-control abgewiesen würde>>>refused|das langsamer wäre>>>slow}@@
- ein eingefrorenes unbound (Prozess vorhanden, der aber nicht mehr antwortet) wird erkannt durch:
  @@{frozen:>eine echte DNS-Anfrage mit einem Timeout>>>query|systemctl is-active unbound>>>active|pidof unbound>>>pidof|ss -lun>>>ss}@@
- minimaler Abstand (in Sekunden) zwischen zwei Aussendungen desselben LSA durch OSPF: @@{lsa:[0-9]+}@@
""",
    """
**Indice 1.** Les trois réponses sont dans la section @@ref:health@@ : les deux premières dans la liste
qui suit le script, la dernière dans le paragraphe sur le délai de bascule. `show ip ospf` sur un
routeur donne aussi ce délai.
""": """
**Hinweis 1.** Die drei Antworten stehen in Abschnitt @@ref:health@@: die beiden ersten in der Liste
nach dem Skript, die letzte im Absatz über die Umschaltzeit. `show ip ospf` auf einem Router gibt diesen
Abstand ebenfalls an.
""",
    """
**Indice 2.**

- Pour la première question, jouez le script à la main sur `hc_dns1`, avec l'adresse du service à la
  place de `127.0.0.1` : adresse retirée de `lo`, qui reçoit la requête, et que fait le script au tour
  suivant ?
- Pour la deuxième, figez unbound et essayez les quatre moyens proposés : un moyen dont le résultat ne
  change pas ne détecte rien.
- Pour la dernière, `show ip ospf` compte en millisecondes (`msecs`) : convertissez.
""": """
**Hinweis 2.**

- Spielen Sie für die erste Frage das Skript auf `hc_dns1` von Hand durch, mit der Dienstadresse statt
  `127.0.0.1`: Wer erhält die Anfrage, wenn die Adresse von `lo` entfernt ist, und was tut das Skript in
  der nächsten Runde?
- Frieren Sie für die zweite unbound ein und probieren Sie die vier vorgeschlagenen Mittel aus: Ein
  Mittel, dessen Ergebnis sich nicht ändert, erkennt nichts.
- Bei der letzten zählt `show ip ospf` in Millisekunden (`msecs`): Rechnen Sie um.
""",
    """
**Indice 3.** Sur `hc_dns1`, arrêtez d'abord votre script s'il tourne
(`systemctl stop anycast-health`). L'adresse du service retirée, quelques secondes après, qui répond ?
La dernière ligne remet l'adresse :

```
ip addr del {s}/32 dev lo
sleep 8
dig +time=1 +tries=1 @{s} id.server CH TXT +short
ip addr add {s}/32 dev lo
```

Unbound figé, puis débloqué par la dernière ligne :

```
pkill -STOP -x unbound
systemctl is-active unbound
pidof unbound
ss -lun
dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT
pkill -CONT -x unbound
```

Le délai d'OSPF est à la ligne `LSA minimum interval` de `vtysh -c "show ip ospf"`. Relancez ensuite le
script (`systemctl start anycast-health`).
""": """
**Hinweis 3.** Halten Sie auf `hc_dns1` zuerst Ihr Skript an, falls es läuft
(`systemctl stop anycast-health`). Wer antwortet einige Sekunden nach dem Entfernen der Dienstadresse?
Die letzte Zeile setzt die Adresse wieder:

```
ip addr del {s}/32 dev lo
sleep 8
dig +time=1 +tries=1 @{s} id.server CH TXT +short
ip addr add {s}/32 dev lo
```

Unbound eingefroren, dann von der letzten Zeile wieder aufgetaut:

```
pkill -STOP -x unbound
systemctl is-active unbound
pidof unbound
ss -lun
dig +time=1 +tries=1 @127.0.0.1 id.server CH TXT
pkill -CONT -x unbound
```

Der Abstand von OSPF steht in der Zeile `LSA minimum interval` von `vtysh -c "show ip ospf"`. Starten
Sie danach das Skript wieder (`systemctl start anycast-health`).
""",
    """
**Solution.** L'annonce oscillerait ; **une vraie requête DNS** ; **5** s (*MinLSInterval*).

Évaluation : `hc_q_lsa` (1) et, pour l'enseignant seulement, `hc_q_anycast`, `hc_q_frozen` (1 chacun).
""": """
**Lösung.** Die Ankündigung würde flattern; **eine echte DNS-Anfrage**; **5** s (*MinLSInterval*).

Bewertung: `hc_q_lsa` (1) und, nur für die Lehrkraft, `hc_q_anycast`, `hc_q_frozen` (je 1).
""",
    "annonce retirée par hc_dns1 (unbound figé)": "Ankündigung von hc_dns1 zurückgezogen (unbound eingefroren)",
    "hc_r1 servi par hc_dns2": "hc_r1 von hc_dns2 bedient",
    "retour vers hc_dns1": "Rückkehr zu hc_dns1",
    "annonce retirée par hc_dns2 (unbound arrêté)": "Ankündigung von hc_dns2 zurückgezogen (unbound angehalten)",
    "hc_r2 servi par hc_dns1": "hc_r2 von hc_dns1 bedient",
    "retour vers hc_dns2": "Rückkehr zu hc_dns2",
    "MinLSInterval": "MinLSInterval",
    "pourquoi ne pas interroger l'adresse du service": "warum nicht die Dienstadresse abfragen",
    "détection d'un processus figé": "Erkennung eines eingefrorenen Prozesses",
    "Partie 4 — OSPF : dépannage (site ofix)": "Teil 4 — OSPF: Fehlersuche (Standort ofix)",
    "Dépannage d'un service anycast dans OSPF": "Fehlersuche bei einem Anycast-Dienst in OSPF",
    """
Le site `ofix` reprend le plan du site `near` : les routeurs `ofix_r1`, `ofix_r2` et `ofix_r3` en
ligne, l'instance `ofix_dns1` derrière `ofix_r1`, l'instance `ofix_dns2` derrière `ofix_r3`, qui
annoncent toutes deux `{s}/32` dans OSPF. Le résultat attendu : `ofix_r1` servi par `ofix_dns1`,
`ofix_r3` par `ofix_dns2`, et `ofix_r2` avec une route à deux prochains sauts vers les deux
instances.

Ce site a été livré avec **quatre pannes**. Trouvez-les et corrigez-les sans changer le plan
(section @@ref:diagnostic@@) : interrogez le service depuis chaque routeur, lisez les routes
(`show ip ospf route`, `show ip ospf database router`), les adresses de `lo`, les router-id, la
configuration d'unbound, les paquets (`tcpdump`) et le journal `/var/log/frr/frr.log`.
""": """
Der Standort `ofix` übernimmt den Aufbau des Standorts `near`: die Router `ofix_r1`, `ofix_r2` und
`ofix_r3` in einer Linie, die Instanz `ofix_dns1` hinter `ofix_r1`, die Instanz `ofix_dns2` hinter
`ofix_r3`, die beide `{s}/32` in OSPF ankündigen. Das erwartete Ergebnis: `ofix_r1` von `ofix_dns1`
bedient, `ofix_r3` von `ofix_dns2`, und `ofix_r2` mit einer Route mit zwei Next Hops zu den beiden
Instanzen.

Dieser Standort wurde mit **vier Fehlern** ausgeliefert. Finden und beheben Sie sie, ohne den
Aufbau zu ändern (Abschnitt @@ref:diagnostic@@): Fragen Sie den Dienst von jedem Router aus ab,
lesen Sie die Routen (`show ip ospf route`, `show ip ospf database router`), die Adressen von `lo`,
die Router-IDs, die Konfiguration von unbound, die Pakete (`tcpdump`) und das Log
`/var/log/frr/frr.log`.
""",
    """
**Indice 1.** Partez du tableau des symptômes à la fin de la section @@ref:diagnostic@@ : une ligne par
symptôme, avec ses causes possibles. Les sections @@ref:service@@ et @@ref:router-id@@ décrivent deux
des pièges d'une instance.
""": """
**Hinweis 1.** Gehen Sie von der Symptomtabelle am Ende von Abschnitt @@ref:diagnostic@@ aus: eine Zeile
pro Symptom, mit den möglichen Ursachen. Die Abschnitte @@ref:service@@ und @@ref:router-id@@
beschreiben zwei der Fallen einer Instanz.
""",
    """
**Indice 2.**

- Commencez par les deux commandes qui décrivent une machine, sur les cinq machines du site :
  `ip -br addr show dev lo` et la première ligne de `show ip ospf`. Comparez avec le plan d'adressage :
  ce qu'un routeur ne doit pas avoir, ce que chaque instance doit avoir en propre, ce qu'elles ont en
  commun.
- `dig` distingue deux échecs : `connection refused`, le paquet est arrivé sur une machine où rien
  n'écoute (suivez-le avec `ip route get {s}` de routeur en routeur) ; `timed out`, aucune réponse
  acceptable : lancez `tcpdump -ni eth0 port 53` sur l'instance et lisez les **deux** adresses de chaque
  ligne.
- Une panne en cache une autre : après chaque correction, attendez une dizaine de secondes et refaites
  `dig` depuis les trois routeurs.
- Un router-id corrigé ne sert qu'après `clear ip ospf process` sur l'instance.
""": """
**Hinweis 2.**

- Beginnen Sie mit den beiden Befehlen, die eine Maschine beschreiben, auf den fünf Maschinen des
  Standorts: `ip -br addr show dev lo` und die erste Zeile von `show ip ospf`. Vergleichen Sie mit dem
  Adressplan: was ein Router nicht haben darf, was jede Instanz für sich haben muss, was sie gemeinsam
  haben.
- `dig` unterscheidet zwei Fehlschläge: `connection refused`, das Paket kam auf einer Maschine an, auf
  der nichts lauscht (verfolgen Sie es mit `ip route get {s}` von Router zu Router); `timed out`, keine
  annehmbare Antwort: Starten Sie `tcpdump -ni eth0 port 53` auf der Instanz und lesen Sie **beide**
  Adressen jeder Zeile.
- Ein Fehler verdeckt einen anderen: Warten Sie nach jeder Korrektur etwa zehn Sekunden und führen Sie
  `dig` von den drei Routern aus erneut aus.
- Eine korrigierte Router-ID wird erst nach `clear ip ospf process` auf der Instanz benutzt.
""",
    """
**Indice 3.** Mettez chaque machine dans l'état attendu, qu'elle soit en panne ou non.

Sur un **routeur**, `lo` ne porte que `127.0.0.1` et son adresse de bouclage. S'il porte aussi celle du
service, dans `vtysh` : `no network {s}/32 area 0` sous `router ospf` ; puis dans le shell :
`ip addr del {s}/32 dev lo`.

Sur une **instance**, `lo` porte `{s}/32` et aucune autre adresse que `127.0.0.1` : `ip addr del` pour
l'intruse, `ip addr add {s}/32 dev lo` pour celle qui manque.

Dans `/etc/unbound/unbound.conf` de chaque instance, le début de la section `server:` ; puis
`systemctl restart unbound` :

```
server:
    interface: 0.0.0.0
    interface-automatic: yes
```

OSPF de `ofix_dns1`, dans `vtysh`, après `configure terminal` :

```
{dns1}
```

et de `ofix_dns2` :

```
{dns2}
```

Toute autre ligne `network` se retire avec `no`. Terminez sur chaque instance par `end`, `write` et
`clear ip ospf process`.
""": """
**Hinweis 3.** Bringen Sie jede Maschine in den erwarteten Zustand, ob sie nun fehlerhaft ist oder
nicht.

Auf einem **Router** trägt `lo` nur `127.0.0.1` und seine Loopback-Adresse. Trägt es auch die des
Dienstes, in `vtysh`: `no network {s}/32 area 0` unter `router ospf`; dann in der Shell:
`ip addr del {s}/32 dev lo`.

Auf einer **Instanz** trägt `lo` `{s}/32` und keine andere Adresse als `127.0.0.1`: `ip addr del` für
die überzählige, `ip addr add {s}/32 dev lo` für die fehlende.

In `/etc/unbound/unbound.conf` jeder Instanz der Anfang des Abschnitts `server:`; danach
`systemctl restart unbound`:

```
server:
    interface: 0.0.0.0
    interface-automatic: yes
```

OSPF von `ofix_dns1`, in `vtysh`, nach `configure terminal`:

```
{dns1}
```

und von `ofix_dns2`:

```
{dns2}
```

Jede andere `network`-Zeile entfernen Sie mit `no`. Schließen Sie auf jeder Instanz mit `end`, `write`
und `clear ip ospf process` ab.
""",
    """
**Solution.**

{solution}

Les pannes : router-id `{s}` (l'adresse du service) sur les deux instances, qui écrasent sans fin
leurs LSA de routeur ; unbound de `ofix_dns2` sans `interface-automatic` (ses réponses partent de
son adresse unicast : `dig` depuis `ofix_r3` finit en `timed out`, `tcpdump` montre la réponse) ;
une copie de `{s}/32` sur `lo` de `ofix_r2`, annoncée (une
instance sans service : `ofix_r2` et ses voisins la choisissent) ; `{typo}` au lieu de `{s}` sur
`ofix_dns1`.

Évaluation : `ofix_rid` (4 : 2 par instance, router-id = adresse unicast), `ofix_address` (3 :
`ofix_dns1` parmi les prochains sauts de `ofix_r1`), `ofix_r1` (2 : `ofix_r1` servi par `ofix_dns1`
seule), `ofix_source` (4 : `ofix_r3` servi par `ofix_dns2`), `ofix_rogue` (3 : `ofix_r2` n'est plus une
instance, route à deux prochains sauts).
""": """
**Lösung.**

{solution}

Die Fehler: Router-ID `{s}` (die Dienstadresse) auf beiden Instanzen, die gegenseitig endlos ihre
Router-LSAs überschreiben; unbound von `ofix_dns2` ohne `interface-automatic` (seine Antworten gehen
von seiner Unicast-Adresse aus: `dig` von `ofix_r3` endet mit `timed out`, `tcpdump` zeigt die
Antwort); eine Kopie von `{s}/32` auf `lo` von `ofix_r2`, angekündigt (eine
Instanz ohne Dienst: `ofix_r2` und seine Nachbarn wählen sie); `{typo}` statt `{s}` auf
`ofix_dns1`.

Bewertung: `ofix_rid` (4: 2 pro Instanz, Router-ID = Unicast-Adresse), `ofix_address` (3:
`ofix_dns1` unter den Next Hops von `ofix_r1`), `ofix_r1` (2: `ofix_r1` allein von `ofix_dns1`
bedient), `ofix_source` (4: `ofix_r3` von `ofix_dns2` bedient), `ofix_rogue` (3: `ofix_r2` ist keine
Instanz mehr, Route mit zwei Next Hops).
""",
    "Les causes des pannes": "Die Ursachen der Fehler",
    """
- cause des routes vers le service qui changent sans cesse : @@{{flap:>{causes}}}@@
- cause de l'absence de `ofix_dns1` parmi les instances : @@{{missing:>{causes}}}@@
- une fois `ofix_r3` routé vers `ofix_dns2`, cause de ses requêtes sans réponse alors que `tcpdump`
  montre les réponses : @@{{r3:>{causes}}}@@
- cause des requêtes sans réponse depuis `ofix_r2` : @@{{r2:>{causes}}}@@
""": """
- Ursache der Routen zum Dienst, die sich ständig ändern: @@{{flap:>{causes}}}@@
- Ursache dafür, dass `ofix_dns1` unter den Instanzen fehlt: @@{{missing:>{causes}}}@@
- sobald `ofix_r3` zu `ofix_dns2` geroutet wird, Ursache seiner Anfragen ohne Antwort, obwohl
  `tcpdump` die Antworten zeigt: @@{{r3:>{causes}}}@@
- Ursache der Anfragen ohne Antwort von `ofix_r2` aus: @@{{r2:>{causes}}}@@
""",
    """
**Solution.** Router-id dupliqué ; adresse du service mal saisie ; réponses envoyées depuis
l'adresse unicast ; instance parasite sans service.

Évaluation, pour l'enseignant seulement : `ofix_q_flap`, `ofix_q_missing`, `ofix_q_r3`, `ofix_q_r2` (1
chacun).
""": """
**Lösung.** Doppelte Router-ID; falsch eingegebene Dienstadresse; Antworten von der Unicast-Adresse
aus gesendet; unerwünschte Instanz ohne Dienst.

Bewertung, nur für die Lehrkraft: `ofix_q_flap`, `ofix_q_missing`, `ofix_q_r3`, `ofix_q_r2` (je
1).
""",
    "router-id des instances": "Router-ID der Instanzen",
    "ofix_dns1 annonce l'adresse du service": "ofix_dns1 kündigt die Dienstadresse an",
    "ofix_r1 servi par ofix_dns1": "ofix_r1 von ofix_dns1 bedient",
    "ofix_r3 servi par ofix_dns2": "ofix_r3 von ofix_dns2 bedient",
    "ofix_r2 n'est plus une instance": "ofix_r2 ist keine Instanz mehr",
    "cause des routes instables": "Ursache der instabilen Routen",
    "cause de l'absence de ofix_dns1": "Ursache des Fehlens von ofix_dns1",
    "cause de l'échec depuis ofix_r3": "Ursache des Scheiterns von ofix_r3 aus",
    "cause de l'échec depuis ofix_r2": "Ursache des Scheiterns von ofix_r2 aus",
    "Partie 5 — BGP : un préfixe, deux sites (site bgp)": "Teil 5 — BGP: ein Präfix, zwei Standorte (Standort bgp)",
    """
Deux opérateurs sont reliés : A (AS 65010, routeur `bgp_ispa`, client `bgp_ca`) et B (AS 65020,
routeur `bgp_ispb`, client `bgp_cb`). L'opérateur du service (AS **{asn}**) a une instance chez
chacun : `bgp_dns1` reliée à `bgp_ispa` ({peer_a}), `bgp_dns2` reliée à `bgp_ispb` ({peer_b}).
Chaque instance porte `{s}/32` sur `lo` et a une route par défaut vers son opérateur. Les
opérateurs sont configurés pour une session BGP avec l'instance qu'ils relient, et n'acceptent de
l'AS {asn} que des préfixes de longueur **24 au plus**.

Sur `bgp_dns1` et `bgp_dns2` (section @@ref:bgp@@) : annoncez le préfixe anycast **`{prefix}`**
(et lui seul) à l'opérateur en BGP, avec la route `blackhole` dont `network` a besoin, une
route-map de sortie, et une route-map d'entrée qui refuse tout. Vérifiez ensuite quelle instance
répond à `bgp_ca` et à `bgp_cb` (`dig @{s} id.server CH TXT +short`).
""": """
Zwei Provider sind miteinander verbunden: A (AS 65010, Router `bgp_ispa`, Client `bgp_ca`) und B
(AS 65020, Router `bgp_ispb`, Client `bgp_cb`). Der Betreiber des Dienstes (AS **{asn}**) hat bei
jedem eine Instanz: `bgp_dns1`, verbunden mit `bgp_ispa` ({peer_a}), `bgp_dns2`, verbunden mit
`bgp_ispb` ({peer_b}). Jede Instanz trägt `{s}/32` auf `lo` und hat eine Default-Route zu ihrem
Provider. Die Provider sind für eine BGP-Sitzung mit der Instanz konfiguriert, die sie anbinden,
und akzeptieren vom AS {asn} nur Präfixe mit einer Länge von **höchstens 24**.

Auf `bgp_dns1` und `bgp_dns2` (Abschnitt @@ref:bgp@@): Kündigen Sie das Anycast-Präfix
**`{prefix}`** (und nur dieses) per BGP dem Provider an, mit der `blackhole`-Route, die `network`
braucht, einer ausgehenden Route-Map und einer eingehenden Route-Map, die alles ablehnt. Prüfen Sie
anschließend, welche Instanz `bgp_ca` und `bgp_cb` antwortet (`dig @{s} id.server CH TXT +short`).
""",
    """
**Indice 1.** Ce qu'il faut à une annonce (une route, une politique, un préfixe assez court) est dans
la liste de la section @@ref:bgp@@ ; la configuration complète d'une instance est l'exemple BGP de la
section @@ref:frr@@.
""": """
**Hinweis 1.** Was eine Ankündigung braucht (eine Route, eine Policy, ein ausreichend kurzes Präfix),
steht in der Liste von Abschnitt @@ref:bgp@@; die vollständige Konfiguration einer Instanz ist das
BGP-Beispiel in Abschnitt @@ref:frr@@.
""",
    """
**Indice 2.**

- `show bgp summary` : `(Policy)` dans une des deux dernières colonnes de nombres (`State/PfxRcd`,
  `PfxSnt`) veut dire qu'aucune route-map n'est attachée dans ce sens. Attachez-les sous
  `address-family ipv4 unicast`.
- `show bgp ipv4 unicast` : la ligne de `{prefix}` doit commencer par `*>`. Sans ces signes, la route
  `blackhole` manque ou n'est pas exactement ce préfixe.
- Les deux instances n'ont ni le même voisin ni le même AS voisin : `bgp_dns2` parle à B, AS {b}.
- `show bgp ipv4 unicast neighbors X advertised-routes` doit montrer un seul préfixe. Une route-map
  modifiée n'agit qu'au bout de quelques secondes.
""": """
**Hinweis 2.**

- `show bgp summary`: `(Policy)` in einer der beiden letzten Zahlenspalten (`State/PfxRcd`, `PfxSnt`)
  bedeutet, dass in dieser Richtung keine Route-Map angebunden ist. Binden Sie sie unter
  `address-family ipv4 unicast` an.
- `show bgp ipv4 unicast`: Die Zeile von `{prefix}` muss mit `*>` beginnen. Ohne diese Zeichen fehlt die
  `blackhole`-Route, oder sie ist nicht genau dieses Präfix.
- Die beiden Instanzen haben weder denselben Nachbarn noch dasselbe Nachbar-AS: `bgp_dns2` spricht mit
  B, AS {b}.
- `show bgp ipv4 unicast neighbors X advertised-routes` darf nur ein einziges Präfix zeigen. Eine
  geänderte Route-Map wirkt erst nach einigen Sekunden.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bgp_dns1` :

```
{dns1}
```

et sur `bgp_dns2` :

```
{dns2}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `bgp_dns1`:

```
{dns1}
```

und auf `bgp_dns2`:

```
{dns2}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

Chaque opérateur reçoit deux chemins pour `{prefix}` : `{asn}` (son instance, le plus court) et
`650x0 {asn}` (par l'autre opérateur). `bgp_ca` est servi par `bgp_dns1`, `bgp_cb` par `bgp_dns2`.

Évaluation : `bgp_sessions` (2 : session de chaque instance établie), `bgp_ispa`, `bgp_ispb` (3
chacun : meilleur chemin de l'opérateur = son instance), `bgp_second` (2 : chaque opérateur a aussi
le chemin par l'autre), `bgp_only` (2 : les instances n'annoncent que `{prefix}`), `bgp_ca`, `bgp_cb`
(3 chacun : réponse de l'instance voisine).
""": """
**Lösung.**

{solution}

Jeder Provider erhält zwei Pfade für `{prefix}`: `{asn}` (seine Instanz, der kürzeste) und
`650x0 {asn}` (über den anderen Provider). `bgp_ca` wird von `bgp_dns1` bedient, `bgp_cb` von
`bgp_dns2`.

Bewertung: `bgp_sessions` (2: Sitzung jeder Instanz aufgebaut), `bgp_ispa`, `bgp_ispb` (je 3:
bester Pfad des Providers = seine Instanz), `bgp_second` (2: jeder Provider hat auch den Pfad über
den anderen), `bgp_only` (2: die Instanzen kündigen nur `{prefix}` an), `bgp_ca`, `bgp_cb`
(je 3: Antwort der benachbarten Instanz).
""",
    "Observations sur le site bgp": "Beobachtungen zum Standort bgp",
    """
- chemin d'AS du **second** chemin de l'opérateur A vers le préfixe anycast (celui qui passe par
  B ; les AS séparés par des espaces) : @@{aspath:[0-9 ]+}@@
- on annonce un /24 plutôt que le /32 du service parce que :
  @@{length:>les opérateurs filtrent les préfixes plus longs qu'un /24>>>filter|BGP ne sait pas annoncer un /32>>>cannot|cela économise des adresses>>>save|BGP agrège tout seul les /32>>>aggregate}@@
- même sans filtre en entrée, `bgp_dns1` n'apprendrait jamais la route annoncée par `bgp_dns2`
  parce que :
  @@{loop:>son propre AS figure dans le chemin d'AS : détection de boucle>>>loop|l'opérateur A la filtre>>>isp|ebgp-requires-policy l'en empêche>>>policy|les deux instances ont le même router-id>>>rid}@@
""": """
- AS-Pfad des **zweiten** Pfads von Provider A zum Anycast-Präfix (der Pfad über B; die AS durch
  Leerzeichen getrennt): @@{aspath:[0-9 ]+}@@
- man kündigt ein /24 statt des /32 des Dienstes an, weil:
  @@{length:>die Provider Präfixe filtern, die länger als ein /24 sind>>>filter|BGP kein /32 ankündigen kann>>>cannot|das Adressen spart>>>save|BGP die /32 von selbst aggregiert>>>aggregate}@@
- selbst ohne eingehenden Filter würde `bgp_dns1` die von `bgp_dns2` angekündigte Route nie lernen,
  weil:
  @@{loop:>sein eigenes AS im AS-Pfad steht: Schleifenerkennung>>>loop|Provider A sie filtert>>>isp|ebgp-requires-policy es verhindert>>>policy|beide Instanzen dieselbe Router-ID haben>>>rid}@@
""",
    """
**Indice 1.** Le chemin d'AS se déduit : la fin de la section @@ref:te@@ dit ce qu'un routeur ajoute au
chemin quand il annonce une route à un voisin eBGP. Les deux choix sont expliqués dans la liste de la
section @@ref:bgp@@.
""": """
**Hinweis 1.** Der AS-Pfad ist abzuleiten: Das Ende von Abschnitt @@ref:te@@ sagt, was ein Router dem
Pfad hinzufügt, wenn er eine Route einem eBGP-Nachbarn ankündigt. Die beiden Auswahlfelder sind in der
Liste von Abschnitt @@ref:bgp@@ erklärt.
""",
    """
**Indice 2.**

- `bgp_ispa` n'a pas de terminal : suivez l'annonce de `bgp_dns2` sur le schéma, d'un AS à l'autre
  jusqu'à A, et écrivez le chemin au fur et à mesure.
- Un chemin d'AS se lit de gauche à droite, du voisin qui a donné la route jusqu'à l'AS d'origine.
- Pour la dernière question, faites le même exercice jusqu'à `bgp_dns1` et regardez ce que la route
  porte à son arrivée ; la section @@ref:bgp@@ dit ce qu'un routeur en fait.
""": """
**Hinweis 2.**

- `bgp_ispa` hat kein Terminal: Verfolgen Sie die Ankündigung von `bgp_dns2` im Schema von einem AS zum
  nächsten bis zu A, und schreiben Sie den Pfad dabei mit.
- Ein AS-Pfad wird von links nach rechts gelesen, vom Nachbarn, der die Route geliefert hat, bis zum
  Ursprungs-AS.
- Machen Sie für die letzte Frage dieselbe Übung bis `bgp_dns1` und sehen Sie nach, was die Route bei
  ihrer Ankunft trägt; Abschnitt @@ref:bgp@@ sagt, was ein Router damit macht.
""",
    """
**Indice 3.** Sur `bgp_dns2`, le point de départ :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

`Local`, à la place du chemin, veut dire que la route n'a encore traversé aucun AS. Appliquez ensuite la
règle à chaque passage : `bgp_dns2` (AS {asn}) annonce à B, puis B (son numéro est dans l'énoncé de la
partie) annonce à A ; chacun écrit son AS **devant** ce qu'il a reçu. A garde le chemin tel qu'il l'a
reçu.

Pour le /24, relisez ce que l'énoncé de la partie 5 dit de ce que les opérateurs acceptent.
""": """
**Hinweis 3.** Auf `bgp_dns2`, der Ausgangspunkt:

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

`Local` anstelle des Pfads bedeutet, dass die Route noch kein AS durchquert hat. Wenden Sie dann bei
jedem Schritt die Regel an: `bgp_dns2` (AS {asn}) kündigt B an, dann kündigt B (seine Nummer steht in
der Aufgabe des Teils) A an; jeder schreibt sein AS **vor** das, was er erhalten hat. A behält den Pfad
so, wie er ihn erhalten hat.

Lesen Sie für das /24 noch einmal, was die Aufgabe von Teil 5 darüber sagt, was die Provider
akzeptieren.
""",
    """
**Solution.** **`65020 {asn}`** ; les opérateurs filtrent les préfixes plus longs qu'un /24 ;
détection de boucle (l'AS {asn} est dans le chemin).

Évaluation : `bgp_q_aspath` (1) et, pour l'enseignant seulement, `bgp_q_length`, `bgp_q_loop` (1
chacun).
""": """
**Lösung.** **`65020 {asn}`**; die Provider filtern Präfixe, die länger als ein /24 sind;
Schleifenerkennung (das AS {asn} steht im Pfad).

Bewertung: `bgp_q_aspath` (1) und, nur für die Lehrkraft, `bgp_q_length`, `bgp_q_loop` (je
1).
""",
    "sessions BGP des instances établies": "BGP-Sitzungen der Instanzen aufgebaut",
    "l'opérateur A passe par bgp_dns1": "Provider A geht über bgp_dns1",
    "l'opérateur B passe par bgp_dns2": "Provider B geht über bgp_dns2",
    "chaque opérateur connaît aussi l'autre instance": "jeder Provider kennt auch die andere Instanz",
    "seul le préfixe anycast est annoncé": "nur das Anycast-Präfix wird angekündigt",
    "bgp_ca servi par bgp_dns1": "bgp_ca von bgp_dns1 bedient",
    "bgp_cb servi par bgp_dns2": "bgp_cb von bgp_dns2 bedient",
    "chemin d'AS du second chemin": "AS-Pfad des zweiten Pfads",
    "pourquoi un /24": "warum ein /24",
    "détection de boucle": "Schleifenerkennung",
    "Partie 6 — BGP : ingénierie du trafic (site te)": "Teil 6 — BGP: Traffic Engineering (Standort te)",
    "Site de secours et nœud local": "Backup-Standort und lokaler Knoten",
    """
Trois opérateurs sont reliés deux à deux : A (AS 65010, `te_ispa`), B (AS 65020, `te_ispb`, client
`te_cb`) et C (AS 65030, `te_ispc`, client `te_cc`). L'opérateur du service (AS {asn}) a une
instance chez chacun : `te_dns1` chez A, `te_dns2` chez B, `te_dns3` chez C. Les trois annoncent
déjà `{prefix}` de la même façon (route-map de sortie `TO-ISP`) : `te_cb` est servi par
`te_dns2`, et la route de `te_dns3` se propage chez A et B.

On veut que (section @@ref:te@@) :

1. `te_dns2` soit un site de **secours** : ajoutez **trois fois** l'AS {asn} au chemin d'AS de ses
   annonces. `te_cb` doit alors être servi par `te_dns1`, et B garder le chemin par `te_dns2`.
2. `te_dns3` soit un **nœud local** de C : ses annonces portent la communauté `no-export`. C et ses
   clients l'utilisent, mais A et B ne doivent plus apprendre de chemin par C.

Les routeurs des opérateurs n'ont pas de terminal : observez depuis les clients (`dig`,
`traceroute -n {s}`) et sur les instances (`show bgp ipv4 unicast neighbors X advertised-routes`).
""": """
Drei Provider sind paarweise miteinander verbunden: A (AS 65010, `te_ispa`), B (AS 65020,
`te_ispb`, Client `te_cb`) und C (AS 65030, `te_ispc`, Client `te_cc`). Der Betreiber des Dienstes
(AS {asn}) hat bei jedem eine Instanz: `te_dns1` bei A, `te_dns2` bei B, `te_dns3` bei C. Alle drei
kündigen `{prefix}` bereits auf dieselbe Weise an (ausgehende Route-Map `TO-ISP`): `te_cb` wird von
`te_dns2` bedient, und die Route von `te_dns3` verbreitet sich bis zu A und B.

Ziel ist (Abschnitt @@ref:te@@):

1. `te_dns2` soll ein **Backup**-Standort sein: Fügen Sie das AS {asn} **dreimal** dem AS-Pfad
   seiner Ankündigungen hinzu. `te_cb` muss dann von `te_dns1` bedient werden, und B muss den Pfad
   über `te_dns2` behalten.
2. `te_dns3` soll ein **lokaler Knoten** von C sein: Seine Ankündigungen tragen die Community
   `no-export`. C und seine Kunden nutzen sie, aber A und B dürfen keinen Pfad über C mehr lernen.

Die Router der Provider haben kein Terminal: Beobachten Sie von den Clients aus (`dig`,
`traceroute -n {s}`) und auf den Instanzen (`show bgp ipv4 unicast neighbors X advertised-routes`).
""",
    """
**Indice 1.** Les deux lignes à ajouter (`set as-path prepend`, `set community`) sont dans la section
@@ref:te@@, avec la commande qui montre ce qu'une instance annonce vraiment.
""": """
**Hinweis 1.** Die beiden hinzuzufügenden Zeilen (`set as-path prepend`, `set community`) stehen in
Abschnitt @@ref:te@@, zusammen mit dem Befehl, der zeigt, was eine Instanz wirklich ankündigt.
""",
    """
**Indice 2.**

- Rouvrez l'entrée existante, `route-map TO-ISP permit 10`, et ajoutez-y une ligne `set` : son `match`
  reste. Rien d'autre ne change, ni la session ni `network`.
- Le changement met environ 5 s à partir (section @@ref:te@@) : répétez `dig` depuis `te_cb` avant de
  conclure.
- `advertised-routes` seul ne montre pas la différence. Avec `detail`, la ligne des AS apparaît sur
  `te_dns2`, et la ligne `Community:` sur `te_dns3`.
- `traceroute -n` depuis `te_cb` doit compter un routeur de plus qu'avant : le trafic passe maintenant
  par A.
""": """
**Hinweis 2.**

- Öffnen Sie den vorhandenen Eintrag `route-map TO-ISP permit 10` erneut und fügen Sie ihm eine
  `set`-Zeile hinzu: Sein `match` bleibt. Sonst ändert sich nichts, weder die Sitzung noch `network`.
- Die Änderung geht erst nach etwa 5 s hinaus (Abschnitt @@ref:te@@): Wiederholen Sie `dig` von `te_cb`
  aus, bevor Sie daraus etwas ableiten.
- `advertised-routes` allein zeigt den Unterschied nicht. Mit `detail` erscheint die Zeile der AS auf
  `te_dns2` und die Zeile `Community:` auf `te_dns3`.
- `traceroute -n` von `te_cb` aus muss einen Router mehr zählen als vorher: Der Verkehr geht jetzt über
  A.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `te_dns2` :

```
{dns2}
```

et sur `te_dns3` :

```
{dns3}
```

Terminez par `end` et `write`, puis attendez quelques secondes.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `te_dns2`:

```
{dns2}
```

und auf `te_dns3`:

```
{dns3}
```

Schließen Sie mit `end` und `write` ab und warten Sie dann einige Sekunden.
""",
    """
**Solution.**

{solution}

B reçoit `{asn} {asn} {asn} {asn}` de `te_dns2` (quatre AS : les trois de la route-map, plus
celui que `te_dns2` met en tête en annonçant la route à un voisin eBGP ;
`show bgp ipv4 unicast neighbors {peer} advertised-routes detail` sur `te_dns2` montre les trois
premiers) contre `65010 {asn}` par A : il passe par A.
C n'annonce plus la route de `te_dns3` (marquée `no-export`) à A ni à B, mais l'utilise lui-même :
`te_cc` est servi par `te_dns3`. Sans le `no-export`, B aurait deux chemins de deux AS (par A et
par C) départagés par le router-id.

Évaluation : `te_prepend` (3 : B garde le chemin de `te_dns2`, avec au moins trois répétitions de
l'AS), `te_cb` (4 : meilleur chemin de B par A et `te_cb` servi par `te_dns1`), `te_noexport` (3 : la
route de `te_dns3` porte `no-export` chez C), `te_contained` (3 : ni A ni B n'a de chemin par C),
`te_cc` (3 : `te_cc` servi par `te_dns3`, avec `no-export`).
""": """
**Lösung.**

{solution}

B erhält `{asn} {asn} {asn} {asn}` von `te_dns2` (vier AS: die drei der Route-Map, dazu das AS,
das `te_dns2` voranstellt, wenn es die Route einem eBGP-Nachbarn ankündigt;
`show bgp ipv4 unicast neighbors {peer} advertised-routes detail` auf `te_dns2` zeigt die ersten
drei) gegenüber `65010 {asn}` über A: Er geht über A.
C kündigt die Route von `te_dns3` (mit `no-export` markiert) weder A noch B an, nutzt sie aber
selbst: `te_cc` wird von `te_dns3` bedient. Ohne das `no-export` hätte B zwei Pfade mit zwei AS
(über A und über C), zwischen denen die Router-ID entscheiden würde.

Bewertung: `te_prepend` (3: B behält den Pfad von `te_dns2`, mit mindestens drei Wiederholungen
des AS), `te_cb` (4: bester Pfad von B über A und `te_cb` von `te_dns1` bedient), `te_noexport`
(3: die Route von `te_dns3` trägt bei C `no-export`), `te_contained` (3: weder A noch B hat einen
Pfad über C), `te_cc` (3: `te_cc` von `te_dns3` bedient, mit `no-export`).
""",
    "Observations sur le site te": "Beobachtungen zum Standort te",
    """
- chemin d'AS de la route que `te_ispb` reçoit de `te_dns2` (les AS séparés par des espaces ;
  `te_ispb` n'a pas de terminal : déduisez-le des annonces de `te_dns2`, section @@ref:te@@) :
  @@{aspath:[0-9 ]+}@@
- un opérateur qui reçoit une route marquée `no-export` :
  @@{noexport:>l'utilise et la diffuse dans son AS, mais ne l'annonce à aucun pair eBGP>>>local|la rejette>>>reject|ne l'annonce qu'à ses clients>>>customers|l'annonce avec une préférence basse>>>lowpref}@@
- un seul ajout de l'AS ne suffit pas toujours à faire de `te_dns2` un secours parce que :
  @@{tie:>à longueur de chemin égale, d'autres critères départagent et peuvent garder te_dns2>>>tie|un prepend unique est ignoré>>>ignored|il faut répéter un autre AS que le sien>>>other|il faut un prepend par opérateur>>>each}@@
""": """
- AS-Pfad der Route, die `te_ispb` von `te_dns2` erhält (die AS durch Leerzeichen getrennt;
  `te_ispb` hat kein Terminal: Leiten Sie ihn aus den Ankündigungen von `te_dns2` ab, Abschnitt
  @@ref:te@@): @@{aspath:[0-9 ]+}@@
- ein Provider, der eine mit `no-export` markierte Route erhält:
  @@{noexport:>nutzt sie und verbreitet sie in seinem AS, kündigt sie aber keinem eBGP-Peer an>>>local|verwirft sie>>>reject|kündigt sie nur seinen Kunden an>>>customers|kündigt sie mit niedriger Präferenz an>>>lowpref}@@
- ein einziges Voranstellen des AS genügt nicht immer, um `te_dns2` zum Backup zu machen, weil:
  @@{tie:>bei gleicher Pfadlänge andere Kriterien entscheiden und te_dns2 behalten können>>>tie|ein einzelnes Prepend ignoriert wird>>>ignored|ein anderes AS als das eigene wiederholt werden muss>>>other|ein Prepend pro Provider nötig ist>>>each}@@
""",
    """
**Indice 1.** Le chemin d'AS se lit sur `te_dns2`, dans `advertised-routes detail`, puis se complète
avec la règle donnée à la fin de la section @@ref:te@@. Les deux choix sont dans la même section : les
communautés bien connues, et l'allongement du chemin.
""": """
**Hinweis 1.** Den AS-Pfad lesen Sie auf `te_dns2` in `advertised-routes detail` ab und vervollständigen
ihn dann mit der Regel am Ende von Abschnitt @@ref:te@@. Die beiden Auswahlfelder stehen im selben
Abschnitt: die Well-known Communities und die Verlängerung des Pfads.
""",
    """
**Indice 2.**

- Sans `detail`, la colonne `Path` de `te_dns2` est vide : ce n'est pas une erreur de votre route-map.
- `te_dns2` affiche ce que sa route-map a produit, pas ce que `te_ispb` reçoit : il reste une étape, à
  l'envoi.
- Pour la dernière question, écrivez les deux chemins que B aurait avec **un seul** ajout, celui de
  `te_dns2` et celui qui passe par A, et comptez leurs AS.
""": """
**Hinweis 2.**

- Ohne `detail` ist die Spalte `Path` auf `te_dns2` leer: Das ist kein Fehler Ihrer Route-Map.
- `te_dns2` zeigt, was seine Route-Map erzeugt hat, nicht was `te_ispb` erhält: Es fehlt noch ein
  Schritt, beim Senden.
- Schreiben Sie für die letzte Frage die beiden Pfade auf, die B mit **einem einzigen** Voranstellen
  hätte, den von `te_dns2` und den über A, und zählen Sie ihre AS.
""",
    """
**Indice 3.** Sur `te_dns2`, une fois la partie 6 configurée :

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

La ligne d'AS est sous `Advertised to non peer-group peers:` et l'adresse du voisin. Recopiez-la, puis
ajoutez **devant** l'AS que `te_dns2` met lui-même en annonçant la route à un voisin eBGP ; séparez les
AS par des espaces.

Pour la dernière question, refaites ce compte avec un seul ajout dans la route-map, comparez avec le
nombre d'AS du chemin par A, et cherchez dans la section @@ref:bgp@@ ce que BGP compare, et dans quel
ordre.
""": """
**Hinweis 3.** Auf `te_dns2`, sobald Teil 6 konfiguriert ist:

```
vtysh -c "show bgp ipv4 unicast neighbors {peer} advertised-routes detail"
```

Die Zeile der AS steht unter `Advertised to non peer-group peers:` und der Adresse des Nachbarn.
Übernehmen Sie sie und setzen Sie das AS **davor**, das `te_dns2` selbst hinzufügt, wenn es die Route
einem eBGP-Nachbarn ankündigt; trennen Sie die AS durch Leerzeichen.

Wiederholen Sie für die letzte Frage diese Zählung mit einem einzigen Voranstellen in der Route-Map,
vergleichen Sie mit der Zahl der AS des Pfads über A, und suchen Sie in Abschnitt @@ref:bgp@@, was BGP
vergleicht und in welcher Reihenfolge.
""",
    """
**Solution.** **`{aspath}`** (les trois ajouts et l'AS que `te_dns2` ajoute à l'envoi) ; elle est utilisée et diffusée dans l'AS mais annoncée à aucun pair
eBGP ; à longueur égale, d'autres critères départagent.

Évaluation : `te_q_aspath` (1) et, pour l'enseignant seulement, `te_q_noexport`, `te_q_tie` (1
chacun).
""": """
**Lösung.** **`{aspath}`** (die drei Voranstellungen und das AS, das `te_dns2` beim Senden hinzufügt); sie wird im AS genutzt und verbreitet, aber keinem eBGP-Peer
angekündigt; bei gleicher Länge entscheiden andere Kriterien.

Bewertung: `te_q_aspath` (1) und, nur für die Lehrkraft, `te_q_noexport`, `te_q_tie` (je
1).
""",
    "te_dns2 annonce un chemin allongé": "te_dns2 kündigt einen verlängerten Pfad an",
    "te_cb servi par te_dns1": "te_cb von te_dns1 bedient",
    "te_dns3 marque ses annonces no-export": "te_dns3 markiert seine Ankündigungen mit no-export",
    "ni A ni B n'apprend de chemin par C": "weder A noch B lernt einen Pfad über C",
    "te_cc servi par te_dns3": "te_cc von te_dns3 bedient",
    "chemin d'AS allongé": "verlängerter AS-Pfad",
    "rôle de no-export": "Rolle von no-export",
    "limite du prepending": "Grenze des Prepending",
    "Partie 7 — BGP : dépannage (site bfix)": "Teil 7 — BGP: Fehlersuche (Standort bfix)",
    "Dépannage d'un service anycast en BGP": "Fehlersuche bei einem Anycast-Dienst in BGP",
    """
Le site `bfix` reprend le plan du site `bgp` : les opérateurs A (`bfix_ispa`, client `bfix_ca`) et
B (`bfix_ispb`, client `bfix_cb`), l'instance `bfix_dns1` chez A, l'instance `bfix_dns2` chez B,
qui devraient annoncer toutes deux `{prefix}` (AS {asn}) pour servir l'adresse `{s}`. Le résultat
attendu : `bfix_ca` servi par `bfix_dns1`, `bfix_cb` par `bfix_dns2`. Les opérateurs n'acceptent
de l'AS {asn} que des préfixes de longueur 24 au plus.

Ce site a été livré avec **quatre pannes**, deux sur chaque instance. Trouvez-les et corrigez-les
(section @@ref:diagnostic@@) : `show bgp summary`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast
neighbors X advertised-routes`, `show running-config`, les adresses de `lo`, et `dig` depuis les
clients.
""": """
Der Standort `bfix` übernimmt den Aufbau des Standorts `bgp`: die Provider A (`bfix_ispa`, Client
`bfix_ca`) und B (`bfix_ispb`, Client `bfix_cb`), die Instanz `bfix_dns1` bei A, die Instanz
`bfix_dns2` bei B, die beide `{prefix}` (AS {asn}) ankündigen sollten, um die Adresse `{s}` zu
bedienen. Das erwartete Ergebnis: `bfix_ca` von `bfix_dns1` bedient, `bfix_cb` von `bfix_dns2`. Die
Provider akzeptieren vom AS {asn} nur Präfixe mit einer Länge von höchstens 24.

Dieser Standort wurde mit **vier Fehlern** ausgeliefert, zwei auf jeder Instanz. Finden und beheben
Sie sie (Abschnitt @@ref:diagnostic@@): `show bgp summary`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast
neighbors X advertised-routes`, `show running-config`, die Adressen von `lo` und `dig` von den
Clients aus.
""",
    """
**Indice 1.** La liste de la section @@ref:bgp@@ donne tout ce qu'il faut pour qu'un préfixe parte et
soit accepté : vérifiez-la point par point sur chaque instance. La dernière ligne du tableau de la
section @@ref:diagnostic@@ en est le résumé.
""": """
**Hinweis 1.** Die Liste in Abschnitt @@ref:bgp@@ nennt alles, was nötig ist, damit ein Präfix
hinausgeht und akzeptiert wird: Prüfen Sie sie Punkt für Punkt auf jeder Instanz. Die letzte Zeile der
Tabelle in Abschnitt @@ref:diagnostic@@ fasst sie zusammen.
""",
    """
**Indice 2.**

- Travaillez dans l'ordre du trajet : la route est-elle valide (`*>` dans `show bgp ipv4 unicast`) ?
  part-elle (colonne `PfxSnt` de `show bgp summary`) ? est-ce bien `{prefix}` (`advertised-routes`) ? et
  enfin, l'instance répond-elle ?
- `dig` depuis un client dit où l'on en est : `network unreachable`, son opérateur n'a pas de route vers
  le service ; `timed out`, il en a une, mais l'instance ne répond pas.
- Chaque instance a **deux** pannes, et la seconde ne se voit qu'une fois la première corrigée. Pour
  `bfix_dns1`, comparez avec la configuration de `bfix_dns2`, et inversement.
""": """
**Hinweis 2.**

- Arbeiten Sie in der Reihenfolge des Wegs: Ist die Route gültig (`*>` in `show bgp ipv4 unicast`)? Geht
  sie hinaus (Spalte `PfxSnt` von `show bgp summary`)? Ist es wirklich `{prefix}` (`advertised-routes`)?
  Und antwortet schließlich die Instanz?
- `dig` von einem Client aus sagt, wie weit Sie sind: `network unreachable`, sein Provider hat keine
  Route zum Dienst; `timed out`, er hat eine, aber die Instanz antwortet nicht.
- Jede Instanz hat **zwei** Fehler, und der zweite zeigt sich erst, wenn der erste behoben ist.
  Vergleichen Sie für `bfix_dns1` mit der Konfiguration von `bfix_dns2` und umgekehrt.
""",
    """
**Indice 3.** Mettez chaque instance dans l'état attendu ; ce qui y est déjà ne change pas.

Dans le shell, si `ip -br addr show dev lo` ne montre pas l'adresse du service :
`ip addr add {s}/32 dev lo`.

Dans `vtysh`, après `configure terminal`, sur `bfix_dns1` :

```
{dns1}
```

et sur `bfix_dns2` :

```
{dns2}
```

Si `show running-config` montre encore une ligne `network {s}/32`, retirez-la : `no network {s}/32`,
sous `router bgp {asn}` puis `address-family ipv4 unicast`. Terminez par `end` et `write`.
""": """
**Hinweis 3.** Bringen Sie jede Instanz in den erwarteten Zustand; was schon stimmt, ändert sich nicht.

In der Shell, falls `ip -br addr show dev lo` die Dienstadresse nicht zeigt:
`ip addr add {s}/32 dev lo`.

In `vtysh`, nach `configure terminal`, auf `bfix_dns1`:

```
{dns1}
```

und auf `bfix_dns2`:

```
{dns2}
```

Zeigt `show running-config` noch eine Zeile `network {s}/32`, entfernen Sie sie: `no network {s}/32`,
unter `router bgp {asn}`, dann `address-family ipv4 unicast`. Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

Les pannes : `bfix_dns1` n'a pas de route-map de sortie (`(Policy)` : rien n'est envoyé) et annonce
`{s}/32` (filtré par l'opérateur) au lieu de `{prefix}` ; `bfix_dns2` déclare `network {prefix}` sans
route correspondante (préfixe non valide : rien n'est annoncé) et n'a pas `{s}` sur `lo` (les
requêtes partent dans la route `blackhole`).

Évaluation : `bfix_ispa`, `bfix_ispb` (4 chacun : meilleur chemin de l'opérateur = son instance),
`bfix_ca`, `bfix_cb` (3 chacun : réponse de l'instance voisine).
""": """
**Lösung.**

{solution}

Die Fehler: `bfix_dns1` hat keine ausgehende Route-Map (`(Policy)`: nichts wird gesendet) und
kündigt `{s}/32` an (vom Provider gefiltert) statt `{prefix}`; `bfix_dns2` deklariert
`network {prefix}` ohne passende Route (Präfix nicht gültig: nichts wird angekündigt) und hat `{s}`
nicht auf `lo` (die Anfragen landen in der `blackhole`-Route).

Bewertung: `bfix_ispa`, `bfix_ispb` (je 4: bester Pfad des Providers = seine Instanz),
`bfix_ca`, `bfix_cb` (je 3: Antwort der benachbarten Instanz).
""",
    """
- cause de l'absence de toute annonce de `bfix_dns1` : @@{{d1send:>{causes}}}@@
- une fois les annonces rétablies, cause du rejet de l'annonce de `bfix_dns1` par l'opérateur A :
  @@{{d1isp:>{causes}}}@@
- cause de l'absence d'annonce de `bfix_dns2`, dont la session est pourtant établie :
  @@{{d2send:>{causes}}}@@
- une fois l'annonce rétablie, cause des requêtes de `bfix_cb` restées sans réponse :
  @@{{d2answer:>{causes}}}@@
""": """
- Ursache dafür, dass `bfix_dns1` überhaupt nichts ankündigt: @@{{d1send:>{causes}}}@@
- sobald die Ankündigungen wiederhergestellt sind, Ursache dafür, dass Provider A die Ankündigung
  von `bfix_dns1` verwirft:
  @@{{d1isp:>{causes}}}@@
- Ursache dafür, dass `bfix_dns2` nichts ankündigt, obwohl seine Sitzung aufgebaut ist:
  @@{{d2send:>{causes}}}@@
- sobald die Ankündigung wiederhergestellt ist, Ursache der Anfragen von `bfix_cb`, die ohne
  Antwort bleiben:
  @@{{d2answer:>{causes}}}@@
""",
    """
**Solution.** Pas de politique de sortie ; préfixe trop long ; `network` sans route
correspondante ; adresse du service absente de l'instance.

Évaluation, pour l'enseignant seulement : `bfix_q_d1send`, `bfix_q_d1isp`, `bfix_q_d2send`,
`bfix_q_d2answer` (1 chacun).
""": """
**Lösung.** Keine ausgehende Policy; Präfix zu lang; `network` ohne passende
Route; Dienstadresse fehlt auf der Instanz.

Bewertung, nur für die Lehrkraft: `bfix_q_d1send`, `bfix_q_d1isp`, `bfix_q_d2send`,
`bfix_q_d2answer` (je 1).
""",
    "l'opérateur A passe par bfix_dns1": "Provider A geht über bfix_dns1",
    "l'opérateur B passe par bfix_dns2": "Provider B geht über bfix_dns2",
    "bfix_ca servi par bfix_dns1": "bfix_ca von bfix_dns1 bedient",
    "bfix_cb servi par bfix_dns2": "bfix_cb von bfix_dns2 bedient",
    "cause du silence de bfix_dns1": "Ursache des Schweigens von bfix_dns1",
    "cause du rejet par l'opérateur A": "Ursache der Ablehnung durch Provider A",
    "cause du silence de bfix_dns2": "Ursache des Schweigens von bfix_dns2",
    "cause des requêtes sans réponse": "Ursache der unbeantworteten Anfragen",
    "Bonus — BFD (site bfd)": "Bonus — BFD (Standort bfd)",
    "Panne silencieuse d'une instance : BFD (bonus)": "Stiller Ausfall einer Instanz: BFD (Bonus)",
    """
Le routeur `bfd_r1` relie deux instances qui annoncent `{s}/32` dans OSPF : `bfd_dns1` (coût 10) et
`bfd_dns2` (coût {cost} sur l'interface de `bfd_r1`, une instance de secours). Entre `bfd_r1` et
`bfd_dns1`, les temporisateurs OSPF sont de {hello} s (hello) et {dead} s (dead).

**Ce que fait l'évaluation.** Pendant que `bfd_r1` envoie un `ping` vers `{s}` toutes les 50 ms
pendant 6 s, `bfd_dns1` devient muet pendant {cut} s (plus rien ne sort de son interface : une panne
silencieuse, que `bfd_r1` ne peut pas voir sur son interface). Sans BFD, `bfd_r1` attend la fin du
*dead interval* et perd tous les paquets de la coupure.

Configurez BFD entre `bfd_r1` et `bfd_dns1` (démon `bfdd` déjà activé), avec des intervalles de
**100 ms** et un multiplicateur de **3**, et associez-le à OSPF des deux côtés (section
@@ref:bfd@@). Reproduisez la coupure vous-même pour mesurer la différence :
`tc qdisc add dev eth0 root netem loss 100%` sur `bfd_dns1`, puis `tc qdisc del dev eth0 root`.
""": """
Der Router `bfd_r1` verbindet zwei Instanzen, die `{s}/32` in OSPF ankündigen: `bfd_dns1` (Kosten
10) und `bfd_dns2` (Kosten {cost} auf dem Interface von `bfd_r1`, eine Backup-Instanz). Zwischen
`bfd_r1` und `bfd_dns1` betragen die OSPF-Timer {hello} s (Hello) und {dead} s (Dead).

**Was die Bewertung macht.** Während `bfd_r1` 6 s lang alle 50 ms einen `ping` an `{s}` schickt,
verstummt `bfd_dns1` für {cut} s (nichts verlässt mehr sein Interface: ein stiller Ausfall, den
`bfd_r1` an seinem eigenen Interface nicht sehen kann). Ohne BFD wartet `bfd_r1` das Ende des
*Dead Interval* ab und verliert alle Pakete während der Unterbrechung.

Konfigurieren Sie BFD zwischen `bfd_r1` und `bfd_dns1` (Daemon `bfdd` bereits aktiviert), mit
Intervallen von **100 ms** und einem Multiplikator von **3**, und verknüpfen Sie es auf beiden
Seiten mit OSPF (Abschnitt @@ref:bfd@@). Stellen Sie die Unterbrechung selbst nach, um den
Unterschied zu messen:
`tc qdisc add dev eth0 root netem loss 100%` auf `bfd_dns1`, dann `tc qdisc del dev eth0 root`.
""",
    """
**Indice 1.** Le profil BFD, son association à OSPF et la commande de contrôle sont dans la section
@@ref:bfd@@. L'interface de `bfd_r1` vers `bfd_dns1` est dans le plan d'adressage de la question
« Organisation du TP ».
""": """
**Hinweis 1.** Das BFD-Profil, seine Verknüpfung mit OSPF und der Prüfbefehl stehen in Abschnitt
@@ref:bfd@@. Das Interface von `bfd_r1` zu `bfd_dns1` steht im Adressplan der Frage „Aufbau des Labors“.
""",
    """
**Indice 2.**

- `Status: down` dans `show bfd peers` : l'autre côté n'est pas encore configuré. La session ne monte
  que si les **deux** machines ont `ip ospf bfd` sur leur interface.
- `ip ospf bfd` sans la ligne du profil garde les intervalles par défaut (300 ms). Le bloc
  `Remote timers` montre ceux de l'autre machine : les deux blocs doivent annoncer 100 ms.
- Pour mesurer, lancez `ping -i 0.05 -c 120 -q {s}` sur `bfd_r1`, et pendant ce temps la coupure de 4 s
  sur `bfd_dns1` ; comparez les pertes avec et sans BFD.
""": """
**Hinweis 2.**

- `Status: down` in `show bfd peers`: Die andere Seite ist noch nicht konfiguriert. Die Sitzung kommt
  nur zustande, wenn **beide** Maschinen `ip ospf bfd` auf ihrem Interface haben.
- `ip ospf bfd` ohne die Zeile des Profils behält die Standardintervalle (300 ms). Der Block
  `Remote timers` zeigt die der anderen Maschine: Beide Blöcke müssen 100 ms angeben.
- Zum Messen starten Sie `ping -i 0.05 -c 120 -q {s}` auf `bfd_r1` und währenddessen die Unterbrechung
  von 4 s auf `bfd_dns1`; vergleichen Sie die Verluste mit und ohne BFD.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` :

```
{r1}
```

et sur `bfd_dns1` :

```
{dns1}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `bfd_r1`:

```
{r1}
```

und auf `bfd_dns1`:

```
{dns1}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

Avec BFD, `bfd_r1` déclare `bfd_dns1` mort en 300 ms, OSPF abandonne l'adjacence et la route passe
par `bfd_dns2` : quelques paquets perdus au lieu de 70 à {lost}.

Évaluation (bonus) : `bfd_session` (2 : session BFD de `bfd_r1` avec `bfd_dns1` active, détection en
{det} ms au plus), `bfd_failover` (4 : au plus {maxlost} pings perdus sur {pings} pendant la coupure).
""": """
**Lösung.**

{solution}

Mit BFD erklärt `bfd_r1` `bfd_dns1` innerhalb von 300 ms für tot, OSPF gibt die Nachbarschaft auf,
und die Route geht über `bfd_dns2`: einige wenige verlorene Pakete statt 70 bis {lost}.

Bewertung (Bonus): `bfd_session` (2: BFD-Sitzung von `bfd_r1` mit `bfd_dns1` aktiv, Erkennung in
höchstens {det} ms), `bfd_failover` (4: höchstens {maxlost} von {pings} Pings während der
Unterbrechung verloren).
""",
    "session BFD rapide entre bfd_r1 et bfd_dns1": "schnelle BFD-Sitzung zwischen bfd_r1 und bfd_dns1",
    "bascule rapide pendant la coupure": "schnelle Umschaltung während der Unterbrechung",
    "Bonus — ECMP par flux (site ecmp)": "Bonus — ECMP pro Flow (Standort ecmp)",
    "Répartir les flux d'un client (bonus)": "Die Flows eines Clients verteilen (Bonus)",
    """
Le routeur `ecmp_r1` relie deux instances à égale distance, `ecmp_dns1` et `ecmp_dns2`, qui
annoncent `{s}/32` dans OSPF, et le client `ecmp_c1`. La route de `ecmp_r1` vers `{s}` a deux
prochains sauts, mais toutes les requêtes de `ecmp_c1` sont servies par la même instance :
vérifiez-le en lançant plusieurs fois `dig @{s} id.server CH TXT +short` depuis `ecmp_c1`.

Faites en sorte que `ecmp_r1` répartisse **chaque flux** (adresses, protocole et ports) entre les
deux instances (section @@ref:ecmp@@) : les requêtes successives de `ecmp_c1`, qui partent chacune
d'un port source différent, doivent être servies tantôt par l'une, tantôt par l'autre.
""": """
Der Router `ecmp_r1` verbindet zwei Instanzen in gleicher Entfernung, `ecmp_dns1` und `ecmp_dns2`,
die `{s}/32` in OSPF ankündigen, und den Client `ecmp_c1`. Die Route von `ecmp_r1` zu `{s}` hat
zwei Next Hops, aber alle Anfragen von `ecmp_c1` werden von derselben Instanz bedient: Prüfen Sie
das, indem Sie `dig @{s} id.server CH TXT +short` mehrmals auf `ecmp_c1` ausführen.

Sorgen Sie dafür, dass `ecmp_r1` **jeden Flow** (Adressen, Protokoll und Ports) auf die beiden
Instanzen verteilt (Abschnitt @@ref:ecmp@@): Die aufeinanderfolgenden Anfragen von `ecmp_c1`, die
jeweils von einem anderen Quellport ausgehen, müssen mal von der einen, mal von der anderen bedient
werden.
""",
    """
**Indice 1.** Le réglage du noyau, ses deux valeurs et la commande qui l'applique sont dans la section
@@ref:ecmp@@.
""": """
**Hinweis 1.** Die Kernel-Einstellung, ihre beiden Werte und der Befehl, der sie anwendet, stehen in
Abschnitt @@ref:ecmp@@.
""",
    """
**Indice 2.**

- C'est la machine qui a deux prochains sauts qui choisit : le réglage se fait sur `ecmp_r1`, pas sur le
  client. OSPF ne change pas.
- Sur `ecmp_r1`, `ip route get {s} ipproto udp sport N dport 53` avec six ou sept valeurs de `N` :
  avant, toujours le même `via` ; après, tantôt l'un, tantôt l'autre.
- `dig` prend un nouveau port source à chaque requête : quelques-unes de suite depuis `ecmp_c1`
  suffisent. Deux ou trois réponses de la même instance ne prouvent rien, le hasard peut les réunir.
""": """
**Hinweis 2.**

- Es wählt die Maschine mit den zwei Next Hops: Die Einstellung gehört auf `ecmp_r1`, nicht auf den
  Client. OSPF ändert sich nicht.
- Auf `ecmp_r1`, `ip route get {s} ipproto udp sport N dport 53` mit sechs oder sieben Werten von `N`:
  vorher immer dasselbe `via`; nachher mal das eine, mal das andere.
- `dig` nimmt bei jeder Anfrage einen neuen Quellport: Einige hintereinander von `ecmp_c1` aus genügen.
  Zwei oder drei Antworten derselben Instanz beweisen nichts, der Zufall kann sie zusammenführen.
""",
    """
**Indice 3.** Sur `ecmp_r1` :

```
{cmd}
```

et, pour garder le réglage au redémarrage, dans `{file}` :

```
{line}
```
""": """
**Hinweis 3.** Auf `ecmp_r1`:

```
{cmd}
```

und, um die Einstellung über einen Neustart hinweg zu behalten, in `{file}`:

```
{line}
```
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `ecmp_policy` (2 : `net.ipv4.fib_multipath_hash_policy` = 1 sur `ecmp_r1`),
`ecmp_spread` (4 : {n} requêtes de `ecmp_c1` servies par les deux instances).
""": """
**Lösung.**

{solution}

Bewertung (Bonus): `ecmp_policy` (2: `net.ipv4.fib_multipath_hash_policy` = 1 auf `ecmp_r1`),
`ecmp_spread` (4: {n} Anfragen von `ecmp_c1` von beiden Instanzen bedient).
""",
    "empreinte ECMP calculée sur les ports": "ECMP-Hash über die Ports berechnet",
    "les requêtes de ecmp_c1 servies par les deux instances": "die Anfragen von ecmp_c1 von beiden Instanzen bedient",
    """
**Indice 1.** Le tableau des symptômes de la section @@ref:diagnostic@@ relie chaque symptôme à ses
causes ; les sections @@ref:router-id@@ et @@ref:service@@ donnent le détail. Chaque cause correspond à
l'une de vos corrections de la partie 4.
""": """
**Hinweis 1.** Die Symptomtabelle in Abschnitt @@ref:diagnostic@@ verbindet jedes Symptom mit seinen
Ursachen; die Abschnitte @@ref:router-id@@ und @@ref:service@@ geben die Einzelheiten. Jede Ursache
entspricht einer Ihrer Korrekturen aus Teil 4.
""",
    """
**Indice 2.**

- Pour chaque correction, notez la machine touchée et ce qui a changé aussitôt après : la route d'un
  routeur, ou la réponse à `dig`. Le symptôme qui a disparu désigne la cause.
- Il y a quatre symptômes et quatre corrections : une même cause ne sert pas deux fois.
- Les deux causes qui restent toucheraient l'adjacence elle-même : regardez l'état des voisins
  (`show ip ospf neighbor`) sur `ofix_r1` et `ofix_r3`.
""": """
**Hinweis 2.**

- Notieren Sie zu jeder Korrektur die betroffene Maschine und was sich gleich danach geändert hat: die
  Route eines Routers oder die Antwort auf `dig`. Das verschwundene Symptom weist auf die Ursache.
- Es gibt vier Symptome und vier Korrekturen: Dieselbe Ursache kommt nicht zweimal vor.
- Die beiden übrigen Ursachen beträfen die Nachbarschaft selbst: Sehen Sie sich den Zustand der Nachbarn
  (`show ip ospf neighbor`) auf `ofix_r1` und `ofix_r3` an.
""",
    """
**Indice 3.** Une observation par symptôme, à faire avant d'en corriger la cause.

Les routes qui changent, sur `ofix_r1` : à qui appartient la LSA, et de quelle machine viennent les
adresses d'interface (`Router Interface address`) d'une lecture à l'autre ?

```
vtysh -c "show ip ospf database router {s}"
sleep 4
vtysh -c "show ip ospf database router {s}"
```

L'absence de `ofix_dns1`, sur `ofix_dns1` : comparez à l'adresse du service de l'énoncé.

```
ip -br addr show dev lo
```

Les réponses que `ofix_r3` n'accepte pas, une fois ses requêtes routées vers `ofix_dns2` : sur
`ofix_dns2`, pendant un `dig` lancé depuis `ofix_r3`, comparez l'adresse interrogée et celle qui répond.

```
tcpdump -ni eth0 port 53
```

L'échec depuis `ofix_r2`, sur `ofix_r2` : quelle machine reçoit la requête ?

```
ip route get {s}
```
""": """
**Hinweis 3.** Eine Beobachtung pro Symptom, zu machen, bevor Sie seine Ursache beheben.

Die sich ändernden Routen, auf `ofix_r1`: Wem gehört das LSA, und von welcher Maschine stammen die
Interface-Adressen (`Router Interface address`) von einer Ablesung zur nächsten?

```
vtysh -c "show ip ospf database router {s}"
sleep 4
vtysh -c "show ip ospf database router {s}"
```

Das Fehlen von `ofix_dns1`, auf `ofix_dns1`: Vergleichen Sie mit der Dienstadresse der Aufgabe.

```
ip -br addr show dev lo
```

Die Antworten, die `ofix_r3` nicht annimmt, sobald seine Anfragen zu `ofix_dns2` geroutet werden:
Vergleichen Sie auf `ofix_dns2`, während eines `dig` von `ofix_r3` aus, die angefragte Adresse mit der
antwortenden.

```
tcpdump -ni eth0 port 53
```

Der Fehlschlag von `ofix_r2` aus, auf `ofix_r2`: Welche Maschine erhält die Anfrage?

```
ip route get {s}
```
""",
    """
**Indice 1.** Les symptômes et leurs causes sont dans la liste de la section @@ref:bgp@@ et dans le
tableau de la section @@ref:diagnostic@@. Chaque cause correspond à l'une de vos corrections de la
partie 7.
""": """
**Hinweis 1.** Die Symptome und ihre Ursachen stehen in der Liste von Abschnitt @@ref:bgp@@ und in der
Tabelle von Abschnitt @@ref:diagnostic@@. Jede Ursache entspricht einer Ihrer Korrekturen aus Teil 7.
""",
    """
**Indice 2.**

- Écartez d'abord ce que `show bgp summary` contredit : un temps dans la colonne `Up/Down` et une valeur
  dans `State/PfxRcd` décrivent une session qui fonctionne.
- Les deux instances n'annoncent rien, mais pas pour la même raison : comparez chez les deux la colonne
  `PfxSnt` et le début de la ligne du préfixe dans `show bgp ipv4 unicast`.
- Les deux autres symptômes viennent après : l'un se joue chez l'opérateur (que laisse-t-il entrer ?),
  l'autre sur l'instance (que devient le paquet qui arrive ?).
""": """
**Hinweis 2.**

- Schließen Sie zuerst aus, was `show bgp summary` widerlegt: Eine Zeit in der Spalte `Up/Down` und ein
  Wert in `State/PfxRcd` beschreiben eine funktionierende Sitzung.
- Beide Instanzen kündigen nichts an, aber nicht aus demselben Grund: Vergleichen Sie bei beiden die
  Spalte `PfxSnt` und den Anfang der Präfixzeile in `show bgp ipv4 unicast`.
- Die beiden anderen Symptome kommen später: Das eine entscheidet sich beim Provider (was lässt er
  herein?), das andere auf der Instanz (was wird aus dem ankommenden Paket?).
""",
    """
**Indice 3.** Sur `bfix_dns1` puis sur `bfix_dns2`, avant la correction :

```
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show running-config"
```

- Le silence de `bfix_dns1` : la colonne `PfxSnt`, puis les lignes `neighbor` de la configuration, à
  comparer à celles de `bfix_dns2`.
- Le rejet par l'opérateur A : la longueur du préfixe déclaré par `network` sur `bfix_dns1`, et la
  dernière phrase du premier paragraphe de l'énoncé de la partie 7.
- Le silence de `bfix_dns2` : le début de la ligne du préfixe, et la liste de `show ip route`.
- Les requêtes sans réponse de `bfix_cb` : sur `bfix_dns2`, une fois l'annonce rétablie,
  `ip -br addr show dev lo` et `ip route get {s}` (`Invalid argument` : le paquet est jeté).
""": """
**Hinweis 3.** Auf `bfix_dns1`, dann auf `bfix_dns2`, vor der Korrektur:

```
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show running-config"
```

- Das Schweigen von `bfix_dns1`: die Spalte `PfxSnt`, dann die `neighbor`-Zeilen der Konfiguration,
  verglichen mit denen von `bfix_dns2`.
- Die Ablehnung durch Provider A: die Länge des mit `network` auf `bfix_dns1` angegebenen Präfixes und
  der letzte Satz des ersten Absatzes der Aufgabe von Teil 7.
- Das Schweigen von `bfix_dns2`: der Anfang der Präfixzeile und die Liste von `show ip route`.
- Die unbeantworteten Anfragen von `bfix_cb`: auf `bfix_dns2`, sobald die Ankündigung wiederhergestellt
  ist, `ip -br addr show dev lo` und `ip route get {s}` (`Invalid argument`: Das Paket wird verworfen).
""",
}}
