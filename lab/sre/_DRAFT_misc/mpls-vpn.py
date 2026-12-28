"""MPLS VPN lab with Linux and FRR (bgpd, ldpd, ospfd): BGP/MPLS L3VPN and segment routing traffic
engineering.

IPv4 only, the provider is AS 65000.  Six independent sites, one per part (completing a part gives
all its points whatever the others):

- ``l3``: two PEs and a P router, OSPF and LDP given; two customers (VRFs) with the same prefixes on
  both PEs: the students create the VRFs, the iBGP VPNv4 session between the loopbacks and the
  VPN export / import of each VRF (RD, RT, VPN label);
- ``ce``: the same core with the VRF and the VPNv4 session given, and two CE routers of one
  customer AS: the students build the eBGP sessions PE-CE inside the VRF (``as-override``);
- ``ex``: three VRFs given with their own route targets; the students change the imports so that
  both customers reach a shared services VRF while staying isolated from each other (extranet);
- ``te``: five routers with OSPF and segment routing given; the students steer the traffic of two
  hosts through a waypoint with a label stack pushed by the ingress router;
- ``fix``: an L3VPN shipped with four faults (route target mismatch, no VPN label, VPNv4 neighbour
  not activated, customer interface outside the VRF);
- ``sv`` (bonus): an L3VPN given over a core without LDP; the students carry it with segment routing.

The MPLS modules of the host are loaded by the kernel itself when ``initial`` asks a container for an
``encap mpls`` route (lib/mpls.py).  Grading reads the json output of vtysh (lib/frr.py), the kernel
tables, the VRF devices (lib/policy_routing.py), the per-interface MPLS counters and real pings.  The
states ``solve_<part>`` apply the reference solution of one part, ``final`` all of them.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Dict, List

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import NetConfigEntry, set_net_config_entry, remount_proc_sys
from bridging import get_ip_links
from policy_routing import vrf_devices, vrf_of_port
from frr import (
    get_bgp_routes, get_bgp_summary, get_bgp_vpn_routes, get_bgp_vpn_summary, get_frr_routes, get_frr_running_config,
    get_kernel_routes, get_ospf_sr_database, kernel_route_labels,
)
from mpls import get_mpls_counters, mpls_counter_delta, trigger_mpls_modules_cmd

default_language = 'fr'
tr = make_tr(default_language)

title = tr("MPLS : VPN BGP/MPLS et ingénierie de trafic segment routing",
           en="MPLS: BGP/MPLS VPNs and segment routing traffic engineering")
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

# Router interfaces in ethN order: the network of each.  A PE has its customer interfaces first.
ROUTER_IFACES = {
    'l3_pe1': ['l3_a1_lan', 'l3_b1_lan', 'l3_l1'],
    'l3_p': ['l3_l1', 'l3_l2'],
    'l3_pe2': ['l3_a2_lan', 'l3_b2_lan', 'l3_l2'],
    'ce_pe1': ['ce_link1', 'ce_l1'],
    'ce_p': ['ce_l1', 'ce_l2'],
    'ce_pe2': ['ce_link2', 'ce_l2'],
    'ce_c1': ['ce_link1'],
    'ce_c2': ['ce_link2'],
    'ex_pe1': ['ex_a_lan', 'ex_b_lan', 'ex_l1'],
    'ex_pe2': ['ex_s_lan', 'ex_l1'],
    'te_pe1': ['te_lan1', 'te_l12', 'te_l14'],
    'te_r2': ['te_l12', 'te_l25'],
    'te_r3': ['te_l34', 'te_l35'],
    'te_r4': ['te_l14', 'te_l34'],
    'te_pe5': ['te_lan5', 'te_l25', 'te_l35'],
    'fix_pe1': ['fix_a1_lan', 'fix_l1'],
    'fix_p': ['fix_l1', 'fix_l2'],
    'fix_pe2': ['fix_a2_lan', 'fix_l2'],
    'sv_pe1': ['sv_a1_lan', 'sv_l1'],
    'sv_p': ['sv_l1', 'sv_l2'],
    'sv_pe2': ['sv_a2_lan', 'sv_l2'],
}
# Hosts (one interface, eth0): their network and the router of their default route
HOSTS = {
    'l3_a1': ('l3_a1_lan', 'l3_pe1'), 'l3_b1': ('l3_b1_lan', 'l3_pe1'),
    'l3_a2': ('l3_a2_lan', 'l3_pe2'), 'l3_b2': ('l3_b2_lan', 'l3_pe2'),
    'ex_a': ('ex_a_lan', 'ex_pe1'), 'ex_b': ('ex_b_lan', 'ex_pe1'), 'ex_s': ('ex_s_lan', 'ex_pe2'),
    'te_h1': ('te_lan1', 'te_pe1'), 'te_h5': ('te_lan5', 'te_pe5'),
    'fix_a1': ('fix_a1_lan', 'fix_pe1'), 'fix_a2': ('fix_a2_lan', 'fix_pe2'),
    'sv_a1': ('sv_a1_lan', 'sv_pe1'), 'sv_a2': ('sv_a2_lan', 'sv_pe2'),
}
# provider links (/30): the first router gets .1, the second .2
LINKS = {
    'l3_l1': ('l3_pe1', 'l3_p'), 'l3_l2': ('l3_p', 'l3_pe2'),
    'ce_l1': ('ce_pe1', 'ce_p'), 'ce_l2': ('ce_p', 'ce_pe2'),
    'ex_l1': ('ex_pe1', 'ex_pe2'),
    'te_l12': ('te_pe1', 'te_r2'), 'te_l25': ('te_r2', 'te_pe5'), 'te_l14': ('te_pe1', 'te_r4'),
    'te_l34': ('te_r4', 'te_r3'), 'te_l35': ('te_r3', 'te_pe5'),
    'fix_l1': ('fix_pe1', 'fix_p'), 'fix_l2': ('fix_p', 'fix_pe2'),
    'sv_l1': ('sv_pe1', 'sv_p'), 'sv_l2': ('sv_p', 'sv_pe2'),
}
# PE - CE links (/30, inside the customer's VRF): the PE gets .1
CE_LINKS = {'ce_link1': ('ce_pe1', 'ce_c1'), 'ce_link2': ('ce_pe2', 'ce_c2')}
# customer and host networks (/24): the router gets .1
LANS = ['l3_a1_lan', 'l3_b1_lan', 'l3_a2_lan', 'l3_b2_lan', 'ex_a_lan', 'ex_b_lan', 'ex_s_lan', 'te_lan1',
        'te_lan5', 'fix_a1_lan', 'fix_a2_lan', 'sv_a1_lan', 'sv_a2_lan']
# OSPF costs of the te site (the shortest path between the PEs goes through te_r2)
TE_COSTS = {'te_l12': 10, 'te_l25': 10, 'te_l14': 10, 'te_l34': 10, 'te_l35': 30}
# loopback number of the provider routers
LOOPBACKS = {
    'l3_pe1': 1, 'l3_p': 2, 'l3_pe2': 3, 'ce_pe1': 1, 'ce_p': 2, 'ce_pe2': 3, 'ex_pe1': 1, 'ex_pe2': 2,
    'te_pe1': 1, 'te_r2': 2, 'te_r3': 3, 'te_r4': 4, 'te_pe5': 5, 'fix_pe1': 1, 'fix_p': 2, 'fix_pe2': 3,
    'sv_pe1': 1, 'sv_p': 2, 'sv_pe2': 3,
}
# the customer routers, configured by the lab, without terminal
OPERATORS = ('ce_c1', 'ce_c2')
PROVIDER_ROUTERS = [r for r in ROUTER_IFACES if r not in OPERATORS]
LDP_ROUTERS = [r for r in PROVIDER_ROUTERS if r.startswith(('l3_', 'ce_', 'ex_', 'fix_'))]
PE_ROUTERS = ['l3_pe1', 'l3_pe2', 'ce_pe1', 'ce_pe2', 'ex_pe1', 'ex_pe2', 'fix_pe1', 'fix_pe2', 'sv_pe1',
              'sv_pe2']
BGP_ROUTERS = PE_ROUTERS + list(OPERATORS)

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_r] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
MACHINES = list(ROUTER_IFACES) + list(HOSTS)

SITE_COLORS = {'l3': 'lightblue', 'ce': 'palegreen', 'ex': 'khaki', 'te': 'plum', 'fix': 'lightsalmon',
               'sv': 'lightcyan'}

# ---------------------------------------------------------------------------
# addressing: one /16 of 10.0.0.0/8 per instance for the provider (site s uses the third octets 16s
# to 16s + 15: 16s = the /30 links, 16s + 15 = loopbacks); the customer networks come from
# 172.16.0.0/12 (site s: 172.(16 + s).x.0/24) except the two customers of the l3 site, which share
# one random pair of /24 of 192.168.0.0/16
# ---------------------------------------------------------------------------

SITE_NUMBER = {'l3': 1, 'ce': 2, 'ex': 3, 'te': 4, 'fix': 5, 'sv': 6}
LOOPBACK_OCTET = 15
PROVIDER_AS = 65000
CUSTOMER_AS = 65101
PLATFORM_LABELS = 100000
SRGB_BASE = 16000                 # FRR's default SRGB (te and sv sites)
SRGB_SIZE = 8000
# VRFs: name, kernel table
VRFS = {'l3_pe1': [('CUST_A', 10, 'eth0'), ('CUST_B', 20, 'eth1')],
        'l3_pe2': [('CUST_A', 10, 'eth0'), ('CUST_B', 20, 'eth1')],
        'ce_pe1': [('CUST_C', 30, 'eth0')], 'ce_pe2': [('CUST_C', 30, 'eth0')],
        'ex_pe1': [('CUST_A', 10, 'eth0'), ('CUST_B', 20, 'eth1')], 'ex_pe2': [('SERVICES', 40, 'eth0')],
        'fix_pe1': [('CUST_A', 10, 'eth0')], 'fix_pe2': [('CUST_A', 10, 'eth0')],
        'sv_pe1': [('CUST_A', 10, 'eth0')], 'sv_pe2': [('CUST_A', 10, 'eth0')]}
# the VRFs given at start (the l3 site has none)
GIVEN_VRF_SITES = ('ce', 'ex', 'fix', 'sv')
CONVERGE_WAIT = 25
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP{note}
# (zebra, mgmtd, staticd et watchfrr démarrent toujours)
bgpd={bgpd}
ospfd={ospfd}
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
pim6d=no
ldpd={ldpd}
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=no
fabricd=no
vrrpd=no
pathd=no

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


def iface(router: str, net: str) -> str:
    return f"eth{ROUTER_IFACES[router].index(net)}"


def core_ifaces(router: str) -> List[str]:
    return [f"eth{i}" for i, net in enumerate(ROUTER_IFACES[router]) if net in LINKS]


def frr_daemons(router: str) -> str:
    on = {'bgpd': router in BGP_ROUTERS, 'ospfd': router in PROVIDER_ROUTERS, 'ldpd': router in LDP_ROUTERS}
    note = " : " + ", ".join(name for name, value in on.items() if value) + " activés"
    return FRR_DAEMONS.format(note=note, **{k: 'yes' if v else 'no' for k, v in on.items()})


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    rt_a: int = 0             # route target / RD numbers (65000:N) of the customer VRFs
    rt_b: int = 0
    rt_c: int = 0
    rt_s: int = 0             # the services VRF of the ex site
    te_index1: int = 0        # prefix-SID indexes of the te routers (te_pe1, te_r2, te_r3, te_r4, te_pe5)
    te_index2: int = 0
    te_index3: int = 0
    te_index4: int = 0
    te_index5: int = 0
    sv_index1: int = 0        # prefix-SID indexes of the sv routers (sv_pe1, sv_p, sv_pe2)
    sv_index2: int = 0
    sv_index3: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        data.rt_a, data.rt_b, data.rt_c, data.rt_s = random.sample(range(10, 100), 4)
        (data.te_index1, data.te_index2, data.te_index3, data.te_index4,
         data.te_index5) = random.sample(range(1, 100), 5)
        data.sv_index1, data.sv_index2, data.sv_index3 = random.sample(range(1, 100), 3)

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        pair = random_ipv4networks(23, from_network=IPv4Network('192.168.0.0/16'))[0]
        site1, site2 = list(pair.subnets(new_prefix=24))
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            for k, net in enumerate(n for n in LINKS if site_of(n) == site):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET))
            customer = IPv4Network(f"172.{16 + number}.0.0/16")
            lans = [n for n in LANS if site_of(n) == site]
            for j, net in enumerate(lans):
                setattr(data.nets, net, _subnet(customer, 1 + j))
        # the two customers of the l3 site use the same two prefixes
        data.nets.l3_a1_lan = data.nets.l3_b1_lan = site1
        data.nets.l3_a2_lan = data.nets.l3_b2_lan = site2
        # the ce site: the PE - CE links and the networks of the two customer sites
        data.nets.ce_link1 = IPv4Network('172.18.0.0/30')
        data.nets.ce_link2 = IPv4Network('172.18.0.4/30')
        data.nets.ce_site1, data.nets.ce_site2 = random.sample(list(IPv4Network('172.18.0.0/16').subnets(new_prefix=24))[16:], 2)
        for net, (first, second) in list(LINKS.items()) + list(CE_LINKS.items()):
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for router, nets in ROUTER_IFACES.items():
            for net in nets:
                if net in LANS:
                    network = getattr(data.nets, net)
                    setattr(data.ips, f"{router}_{net}", IPv4Interface((int(network.network_address) + 1, 24)))
        # host addresses: the hosts of the two l3 customers never share an address
        a_host, b_host = random.sample(range(10, 250), 2)
        for host, (net, _gw) in HOSTS.items():
            network = getattr(data.nets, net)
            number = a_host if host in ('l3_a1', 'l3_a2') else b_host if host in ('l3_b1', 'l3_b2') \
                else random.randint(10, 250)
            setattr(data.ips, host, IPv4Interface((int(network.network_address) + number, 24)))
        for ce, net in (('ce_c1', 'ce_site1'), ('ce_c2', 'ce_site2')):
            network = getattr(data.nets, net)
            setattr(data.ips, f"{ce}_site", IPv4Interface((int(network.network_address) + 1, 24)))
        for router, number in LOOPBACKS.items():
            block = getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + number, 32)))
        return data

    def te_index(self, router: str) -> int:
        return getattr(self, f"te_index{LOOPBACKS[router] if router != 'te_pe5' else 5}")

    def sv_index(self, router: str) -> int:
        return getattr(self, f"sv_index{LOOPBACKS[router]}")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in ROUTER_IFACES:
        spec['image'] = sre_docker_image("netdev13")
        spec['shape'] = 'box'
    if machine in OPERATORS:
        spec['allow_connection'] = False
    return spec


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # every network joins two machines: a cable, each end sees the other one go down
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data

        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTER_IFACES.items():
            self.net_config[r] = [([getattr(d.ips, f"{r}_{net}")], []) for net in nets]
        for ce, link in (('ce_c1', 'ce_link1'), ('ce_c2', 'ce_link2')):
            self.net_config[ce] = [([getattr(d.ips, f"{ce}_{link}")], [])]
        for h, (net, gw) in HOSTS.items():
            self.net_config[h] = [([getattr(d.ips, h)], [(IPv4Network("0.0.0.0/0"), self.addr(gw, net))])]

        lines = []
        for r, nets in ROUTER_IFACES.items():
            for i, net in enumerate(nets):
                names = f"{r}-eth{i}" if i else f"{r}\t{r}-eth{i}"
                lines.append(f"{self.addr(r, net)}\t{names}")
        for r in LOOPBACKS:
            lines.append(f"{self.lo(r)}\t{r}-lo")
        for h in HOSTS:
            lines.append(f"{getattr(d.ips, h).ip}\t{h}")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses ---------------------------------------------------------------

    def addr(self, router: str, net: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_{net}").ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def rt(self, number: int) -> str:
        return f"{PROVIDER_AS}:{number}"

    def vrf_rt(self, router: str, vrf: str) -> str:
        d = self.data
        if vrf == 'CUST_C':
            return self.rt(d.rt_c)
        if vrf == 'SERVICES':
            return self.rt(d.rt_s)
        return self.rt(d.rt_a if vrf == 'CUST_A' else d.rt_b)

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Le modèle des VPN BGP/MPLS"), tag="l3vpn")
            + tr("""
Un opérateur vend à ses clients un réseau privé entre leurs sites : chaque client croit avoir ses
propres liaisons, alors que tous partagent le même cœur. Le modèle **BGP/MPLS IP VPN** (RFC 4364,
« L3VPN ») le réalise ainsi :

- le routeur du client, **CE** (*Customer Edge*), est relié à un routeur de bordure de l'opérateur,
  **PE** (*Provider Edge*) ; les routeurs du cœur, **P**, ne relient que des routeurs de l'opérateur ;
- chaque PE range les routes de chaque client dans une **VRF** (*Virtual Routing and Forwarding*) :
  une table de routage séparée, à laquelle sont attachées les interfaces vers ce client. Deux
  clients peuvent donc utiliser les mêmes adresses ;
- les PE s'échangent les routes des VRF par **MP-BGP**, dans la famille **VPNv4** ;
- les paquets traversent le cœur avec **deux labels** : celui du sommet les mène au PE de sortie
  (LDP ou segment routing), celui du dessous désigne la VRF de destination.

Les routeurs P ne connaissent ni les clients ni BGP : ils commutent des labels vers les interfaces
de bouclage des PE (un cœur **sans BGP**). Seuls les PE concernés par un client connaissent ses
routes.
""")
            + info_subtitle(tr("Les VRF sous Linux"), tag="vrf-linux")
            + tr("""
Linux réalise une VRF avec une interface de type `vrf` liée à une table de routage ; les interfaces
qu'on lui attache (`master`) y mettent leurs routes connectées :

```
ip link add CUST_A type vrf table 10
ip link set CUST_A up
ip link set eth0 master CUST_A

ip -br link show type vrf
ip route show vrf CUST_A
ping -I CUST_A 192.168.1.10
ip vrf exec CUST_A ping 192.168.1.10
```

Une adresse déjà configurée sur `eth0` est gardée : sa route passe dans la table de la VRF. Une
interface laissée hors de la VRF reste dans la table principale, que la VRF ignore. FRR découvre
les VRF du noyau tout seul (`show vrf`) ; il ne les crée pas.
""")
            + info_subtitle(tr("Route distinguisher et route target"), tag="rd-rt")
            + tr("""
Deux attributs, souvent confondus, servent à des choses différentes :

- le **RD** (*Route Distinguisher*, 8 octets, écrit `AS:nombre` ou `adresse:nombre`) est collé
  devant chaque préfixe exporté : `65000:1:192.168.1.0/24`. Deux clients peuvent ainsi annoncer
  le même préfixe sans que BGP les confonde. Il **ne dit rien** de la VRF qui importera la route ;
- la **RT** (*Route Target*) est une communauté étendue : la VRF qui exporte une route lui en
  attache (ses RT d'**export**), et chaque VRF importe les routes qui portent une de ses RT
  d'**import**. Les RT décrivent donc la topologie du VPN.

Dans le cas simple (un VPN complet entre les sites d'un client), import et export valent la même
RT. Les autres topologies (section @@ref:vpn-topologies@@) jouent sur des listes différentes.
""")
            + info_subtitle(tr("MP-BGP et la famille VPNv4"), tag="vpnv4")
            + tr("""
BGP multiprotocole (RFC 4760) transporte d'autres familles qu'IPv4 : une famille est désignée par
un couple AFI / SAFI, et VPNv4 est **AFI 1 / SAFI 128**. Une route VPNv4 contient le RD, le
préfixe, le **label VPN** choisi par le PE qui l'annonce et ses RT.

- Les PE forment des sessions **iBGP entre leurs interfaces de bouclage** (`update-source lo`),
  activées dans la famille VPNv4 ; dans un grand réseau, des *route reflectors* évitent le maillage
  complet.
- Le **prochain saut** d'une route VPNv4 est l'interface de bouclage du PE qui l'annonce : pour
  l'utiliser, un PE doit avoir un **LSP** vers cette adresse (LDP ou segment routing).
- Un PE n'importe dans une VRF que les routes dont les RT correspondent ; il peut écarter les
  autres dès la réception.
""")
            + info_subtitle(tr("La pile de labels"), tag="label-stack")
            + tr("""
Un paquet d'un site A1 vers un site A2 du même client :

1. le PE d'entrée cherche la destination dans la VRF de A1 : la route VPN donne le PE de sortie
   (prochain saut BGP) et le **label VPN** annoncé par ce PE ;
2. il impose deux labels : en dessous le label VPN, au sommet le **label de transport** vers
   l'interface de bouclage du PE de sortie (le label LDP de son prochain saut, ou le node-SID) ;
3. les routeurs P commutent le label de transport ; l'avant-dernier le retire (PHP) ;
4. le PE de sortie reçoit le label VPN, le retire et cherche la destination dans la VRF qu'il
   désigne.

Un PE peut allouer un label VPN par préfixe, ou **un seul par VRF** (le PE de sortie fait alors une
recherche IP dans la VRF) : c'est ce que fait `label vpn export auto` dans FRR. Sous Linux, ce label
apparaît dans `ip -f mpls route` sous la forme `80 dev CUST_A`, et la route de la VRF du PE
d'entrée sous la forme `encap mpls 16/80`.

Sans LSP vers le PE de sortie, la route VPN peut quand même être installée avec le seul label
VPN : le premier routeur P reçoit alors un label qu'il ne connaît pas et jette le paquet.
""")
            + info_subtitle(tr("L3VPN avec FRR"), tag="l3vpn-frr")
            + tr("""
Sur chaque PE, après avoir créé les VRF dans le noyau :

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.3 remote-as 65000
 neighbor 10.0.15.3 update-source lo
 address-family ipv4 vpn
  neighbor 10.0.15.3 activate
 exit-address-family
exit
router bgp 65000 vrf CUST_A
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
exit
end
write
```

- `router bgp 65000` : l'instance principale, qui porte la session VPNv4 ;
- `router bgp 65000 vrf X` : l'instance de la VRF ; `redistribute connected` (ou des sessions
  avec les CE) remplit sa table BGP ;
- `label vpn export auto` (sans lui, les routes partent quand même, avec le label 3, « aucun label » :
  leur trafic revient au PE sans rien qui désigne la VRF), `rd vpn export`, `rt vpn both`
  (ou `rt vpn import ...` et `rt vpn export ...`, chacun avec une liste), `export vpn` (de la VRF
  vers VPNv4), `import vpn` (de VPNv4 vers la VRF).

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp ipv4 vpn summary` | les sessions VPNv4 |
| `show bgp ipv4 vpn` | la table VPNv4, rangée par RD |
| `show bgp vrf X ipv4 unicast` | la table BGP de la VRF |
| `show ip route vrf X` | la table de la VRF vue par zebra, avec les labels |
| `ip route show vrf X`, `ip -f mpls route` | ce que le noyau a vraiment |
""")
            + info_subtitle(tr("Le routage entre PE et CE"), tag="pe-ce")
            + tr("""
Le PE apprend les réseaux d'un site par des routes statiques, les réseaux connectés ou un
protocole de routage avec le CE ; **eBGP** est le plus courant : le client a son propre numéro
d'AS. Sur le PE, la session est déclarée **dans l'instance de la VRF**
(`router bgp 65000 vrf X`, `neighbor <CE> remote-as <AS du client>`).

Souvent, tous les sites d'un client ont le **même AS**. Une route du site 1 arrive au site 2 avec
l'AS path `65000 65101` : le CE du site 2 y voit son propre AS et **refuse** la route (détection
de boucle de BGP). Deux remèdes :

- `neighbor <CE> as-override` sur le PE : il remplace l'AS du client par le sien dans l'AS path
  annoncé (`65000 65000`) ;
- `neighbor <PE> allowas-in` sur le CE : il accepte son propre AS.

Quand un site est relié à deux PE, l'as-override peut créer des boucles : la communauté **SoO**
(*Site of Origin*) marque les routes d'un site pour ne jamais les lui renvoyer. Comme pour toute
session eBGP, FRR n'échange rien sans politique d'entrée et de sortie (RFC 8212 : des route-maps).
""")
            + info_subtitle(tr("Topologies de VPN"), tag="vpn-topologies")
            + tr("""
Les RT d'import et d'export d'une VRF n'ont pas à être égales ; elles dessinent la topologie :

- **VPN complet** : chaque VRF exporte et importe la RT du client ;
- **extranet** (services partagés) : une VRF de services exporte sa propre RT, que les VRF des
  clients importent en plus de la leur ; elle importe les RT des clients. Chaque client joint les
  services, mais pas les autres clients : une route importée dans une VRF n'est **pas ré-exportée**,
  la VRF de services ne fait donc pas de pont entre eux ;
- **hub-and-spoke** : les sites (*spokes*) exportent une RT que seul le site central (*hub*)
  importe, et importent celle du hub : tout le trafic entre sites passe par le hub (un pare-feu,
  par exemple).
""")
            + info_subtitle(tr("Ingénierie de trafic avec le segment routing"), tag="sr-te")
            + tr("""
Avec le segment routing, le routeur d'entrée choisit un chemin en imposant une **liste de
segments** : par exemple le node-SID d'un routeur de passage (*waypoint*), puis le node-SID de la
destination. Le paquet suit le plus court chemin jusqu'au premier, qui le retire, puis le plus court
chemin jusqu'au second. Le cœur ne garde aucun état.

- Chaque label se calcule avec le SRGB (base + index) du routeur qui le lira. Avec le même SRGB
  partout, c'est simplement base + index.
- Le premier label est lu par le **voisin** auquel on envoie le paquet : on n'impose pas le node-SID
  d'un voisin direct, que celui-ci retirerait aussitôt (PHP) ; il suffit de l'envoyer vers lui.
- L'avant-dernier routeur de chaque segment retire son label (PHP) : le dernier routeur reçoit le
  paquet IP.

Avec FRR, une route statique peut imposer une pile de labels (`staticd`) ; avec le noyau, `ip route
... encap mpls 16003/16005` :

```
configure terminal
ip route 10.1.5.0/24 10.0.0.6 label 16003/16005
end
write
```

À plus grande échelle, des **politiques SR-TE** (démon `pathd` de FRR) calculent ces listes et y
dirigent le trafic, par exemple selon une couleur portée par les routes BGP.
""")
            + info_subtitle(tr("Un VPN sur un cœur segment routing"), tag="vpn-over-sr")
            + tr("""
Le label de transport d'un L3VPN peut venir du segment routing au lieu de LDP : c'est le
**node-SID** du PE de sortie. Il suffit d'activer le segment routing dans l'IGP du cœur, avec un
prefix-SID sur l'interface de bouclage de chaque PE ; aucune ligne de la configuration BGP ne
change : le PE d'entrée prend le label de la route vers le prochain saut BGP, quelle que soit son
origine. Le cœur n'a plus besoin de LDP.
""")
            + info_subtitle(tr("Dépannage d'un L3VPN"), tag="l3vpn-debug")
            + tr("""
Le chemin d'une route d'un site à l'autre, étape par étape :

1. la VRF du PE de départ contient-elle le réseau du site (interface attachée à la VRF, réseau
   connecté ou appris du CE) ? (`ip -br link show master X`, `show ip route vrf X`)
2. la route est-elle exportée en VPNv4, avec un label, le bon RD et la bonne RT ? (`show bgp ipv4
   vpn`, `label vpn export`, `export vpn`)
3. la session VPNv4 est-elle établie **et activée** dans la famille ? (`show bgp ipv4 vpn summary`)
4. le PE d'arrivée l'importe-t-il dans la VRF (RT d'import, `import vpn`) ? (`show bgp vrf X ipv4
   unicast`)
5. a-t-il un LSP vers le prochain saut BGP (label de transport) ? (`show ip route vrf X`,
   `ip route show vrf X` : deux labels)
6. dans l'autre sens, les mêmes questions.

| symptôme | cause probable |
|----------|----------------|
| aucune route dans `show bgp ipv4 vpn summary` | voisin non activé dans la famille VPNv4 |
| le PE reçoit la route VPNv4 mais la VRF ne l'a pas | RT d'import différente de la RT d'export |
| la route du site n'apparaît pas dans la table VPNv4 | pas d'`export vpn`, ou réseau absent de la VRF |
| la route du site y porte `label=3` | pas de `label vpn export` sur le PE qui l'annonce |
| un seul label dans `ip route show vrf X` | si c'est le label VPN, pas de LSP vers le PE de sortie ; si c'est le label de transport, route annoncée avec `label=3` |
""")
        )

    # -- FRR configuration ---------------------------------------------------------

    def _ospf_lines(self, router: str) -> List[str]:
        lines = ["router ospf", f" ospf router-id {self.lo(router)}", "exit", "!"]
        for i, net in enumerate(ROUTER_IFACES[router]):
            if net not in LINKS:
                continue
            statements = [" ip ospf area 0", " ip ospf network point-to-point"]
            if net in TE_COSTS:
                statements.append(f" ip ospf cost {TE_COSTS[net]}")
            lines += [f"interface eth{i}"] + statements + ["exit", "!"]
        if router.startswith('te_'):
            # the host networks of the te site are announced (passive)
            for i, net in enumerate(ROUTER_IFACES[router]):
                if net in LANS:
                    lines += [f"interface eth{i}", " ip ospf area 0", " ip ospf passive", "exit", "!"]
        lines += ["interface lo", " ip ospf area 0", "exit", "!"]
        return lines

    def _ldp_lines(self, router: str, interfaces=None) -> List[str]:
        lo = self.lo(router)
        lines = ["mpls ldp", f" router-id {lo}", " !", " address-family ipv4", f"  discovery transport-address {lo}"]
        lines += [f"  interface {name}" for name in (core_ifaces(router) if interfaces is None else interfaces)]
        return lines + [" exit-address-family", " !", "exit", "!"]

    def _sr_lines(self, router: str, index: int) -> List[str]:
        return ["router ospf", " capability opaque", " segment-routing on",
                f" segment-routing global-block {SRGB_BASE} {SRGB_BASE + SRGB_SIZE - 1}",
                f" segment-routing prefix {self.lo(router)}/32 index {index}", "exit", "!"]

    def peer_pe(self, pe: str) -> str:
        site = site_of(pe)
        return f"{site}_pe2" if pe.endswith('pe1') else f"{site}_pe1"

    def vpnv4_lines(self, pe: str, activate: bool = True) -> List[str]:
        """The iBGP session of a PE with the other PE of its site, between loopbacks, VPNv4 only."""
        peer = self.lo(self.peer_pe(pe))
        lines = [f"router bgp {PROVIDER_AS}", f" bgp router-id {self.lo(pe)}", " no bgp default ipv4-unicast",
                 f" neighbor {peer} remote-as {PROVIDER_AS}", f" neighbor {peer} update-source lo", " !",
                 " address-family ipv4 vpn"]
        if activate:
            lines.append(f"  neighbor {peer} activate")
        return lines + [" exit-address-family", "exit", "!"]

    def vrf_bgp_lines(self, pe: str, vrf: str, import_rts: List[str] = None, label: bool = True,
                      redistribute: bool = True, extra: List[str] = ()) -> List[str]:
        """``router bgp 65000 vrf X``: VPN export / import of the VRF (RD = RT = the number of the
        customer)."""
        rt = self.vrf_rt(pe, vrf)
        lines = [f"router bgp {PROVIDER_AS} vrf {vrf}", f" bgp router-id {self.lo(pe)}", *extra, " !",
                 " address-family ipv4 unicast"]
        if redistribute:
            lines.append("  redistribute connected")
        if label:
            lines.append("  label vpn export auto")
        lines.append(f"  rd vpn export {rt}")
        if import_rts is None:
            lines.append(f"  rt vpn both {rt}")
        else:
            lines += [f"  rt vpn import {' '.join(import_rts)}", f"  rt vpn export {rt}"]
        lines += ["  export vpn", "  import vpn", " exit-address-family", "exit", "!"]
        return lines

    def _frr_conf(self, router: str) -> str:
        d = self.data
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", "log file /var/log/frr/frr.log", "!"]
        site = site_of(router)
        if router in OPERATORS:
            link = 'ce_link1' if router == 'ce_c1' else 'ce_link2'
            site_net = self.net('ce_site1' if router == 'ce_c1' else 'ce_site2')
            pe = self.addr(CE_LINKS[link][0], link)
            lines += ["route-map ALL permit 10", "exit", "!",
                      f"router bgp {CUSTOMER_AS}", f" bgp router-id {getattr(d.ips, f'{router}_{link}').ip}",
                      f" neighbor {pe} remote-as {PROVIDER_AS}", " !", " address-family ipv4 unicast",
                      f"  network {site_net}", f"  neighbor {pe} route-map ALL in",
                      f"  neighbor {pe} route-map ALL out", " exit-address-family", "exit", "!"]
            return "\n".join(lines) + "\n"
        lines += self._ospf_lines(router)
        if router in LDP_ROUTERS:
            lines += self._ldp_lines(router)
        if site == 'te':
            lines += self._sr_lines(router, d.te_index(router))
        if router not in PE_ROUTERS or site == 'l3':
            return "\n".join(lines) + "\n"
        # the PEs of the sites with given VRFs
        if site == 'fix':
            # fault 3: the VPNv4 neighbour of fix_pe2 is not activated
            lines += self.vpnv4_lines(router, activate=(router != 'fix_pe2'))
            if router == 'fix_pe1':
                # fault 2: no VPN label, the routes of the VRF are exported with label 3 (implicit null)
                lines += self.vrf_bgp_lines(router, 'CUST_A', label=False)
            else:
                # fault 1: the import route target of fix_pe2 is the wrong one
                lines += self.vrf_bgp_lines(router, 'CUST_A', import_rts=[self.rt(d.rt_b)])
        else:
            lines += self.vpnv4_lines(router)
            for vrf, _table, _ifname in VRFS[router]:
                lines += self.vrf_bgp_lines(router, vrf, redistribute=(site != 'ce'))
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    @staticmethod
    def vrf_cmds(router: str, vrfs=None) -> List[str]:
        """The shell commands that create the VRF devices of *router* and enslave their interfaces."""
        cmds = []
        for vrf, table, ifname in (VRFS[router] if vrfs is None else vrfs):
            cmds += [f"ip link add {vrf} type vrf table {table}", f"ip link set {vrf} up",
                     f"ip link set {ifname} master {vrf}"]
        return cmds

    # -- reference solutions -------------------------------------------------------

    @staticmethod
    def _flat(lines: List[str]) -> List[str]:
        """vtysh commands from configuration lines (indentation, ``!`` and blank lines dropped)."""
        return [x.strip() for x in lines if x.strip() and x.strip() != '!']

    def solution_l3(self) -> Dict[str, Dict[str, List[str]]]:
        """{router: {'sh': [...], 'vtysh': [...]}} of part 1."""
        result = {}
        for pe in ('l3_pe1', 'l3_pe2'):
            vtysh = self._flat(self.vpnv4_lines(pe))
            for vrf, _table, _ifname in VRFS[pe]:
                vtysh += self._flat(self.vrf_bgp_lines(pe, vrf))
            result[pe] = {'sh': self.vrf_cmds(pe), 'vtysh': vtysh}
        return result

    def solution_ce(self) -> Dict[str, List[str]]:
        result = {}
        for pe, link, ce in (('ce_pe1', 'ce_link1', 'ce_c1'), ('ce_pe2', 'ce_link2', 'ce_c2')):
            ce_addr = self.addr(ce, link)
            result[pe] = ["route-map ALL permit 10", "exit", f"router bgp {PROVIDER_AS} vrf CUST_C",
                          f"neighbor {ce_addr} remote-as {CUSTOMER_AS}", "address-family ipv4 unicast",
                          f"neighbor {ce_addr} activate", f"neighbor {ce_addr} as-override",
                          f"neighbor {ce_addr} route-map ALL in", f"neighbor {ce_addr} route-map ALL out",
                          "exit-address-family", "exit"]
        return result

    def solution_ex(self) -> Dict[str, List[str]]:
        d = self.data
        a, b, s = self.rt(d.rt_a), self.rt(d.rt_b), self.rt(d.rt_s)
        return {
            'ex_pe1': [f"router bgp {PROVIDER_AS} vrf CUST_A", "address-family ipv4 unicast", f"rt vpn import {a} {s}",
                       "exit-address-family", "exit",
                       f"router bgp {PROVIDER_AS} vrf CUST_B", "address-family ipv4 unicast", f"rt vpn import {b} {s}",
                       "exit-address-family", "exit"],
            'ex_pe2': [f"router bgp {PROVIDER_AS} vrf SERVICES", "address-family ipv4 unicast",
                       f"rt vpn import {s} {a} {b}", "exit-address-family", "exit"],
        }

    def te_stack_out(self) -> List[int]:
        """The labels te_pe1 pushes towards te_lan5: the node-SID of the waypoint te_r3, then the
        node-SID of te_pe5."""
        d = self.data
        return [SRGB_BASE + d.te_index('te_r3'), SRGB_BASE + d.te_index('te_pe5')]

    def te_stack_back(self) -> List[int]:
        """The label te_pe5 pushes towards te_lan1 through te_r3 (its neighbour: the node-SID of
        te_r3 itself would be popped at once)."""
        return [SRGB_BASE + self.data.te_index('te_pe1')]

    def solution_te(self) -> Dict[str, List[str]]:
        out = "/".join(str(x) for x in self.te_stack_out())
        back = "/".join(str(x) for x in self.te_stack_back())
        return {'te_pe1': [f"ip route {self.net('te_lan5')} {self.addr('te_r4', 'te_l14')} label {out}"],
                'te_pe5': [f"ip route {self.net('te_lan1')} {self.addr('te_r3', 'te_l35')} label {back}"]}

    def solution_fix(self) -> Dict[str, Dict[str, List[str]]]:
        d = self.data
        a = self.rt(d.rt_a)
        peer1 = self.lo('fix_pe1')
        return {
            'fix_pe1': {'sh': [], 'vtysh': [f"router bgp {PROVIDER_AS} vrf CUST_A", "address-family ipv4 unicast",
                                            "label vpn export auto", "exit-address-family", "exit"]},
            'fix_pe2': {'sh': ["ip link set eth0 master CUST_A"],
                        'vtysh': [f"router bgp {PROVIDER_AS}", "address-family ipv4 vpn", f"neighbor {peer1} activate",
                                  "exit-address-family", "exit",
                                  f"router bgp {PROVIDER_AS} vrf CUST_A", "address-family ipv4 unicast",
                                  f"no rt vpn import {self.rt(d.rt_b)}", f"rt vpn import {a}",
                                  "exit-address-family", "exit"]},
        }

    def solution_sv(self) -> Dict[str, List[str]]:
        d = self.data
        return {r: ["router ospf", "capability opaque", "segment-routing on",
                    f"segment-routing global-block {SRGB_BASE} {SRGB_BASE + SRGB_SIZE - 1}",
                    f"segment-routing prefix {self.lo(r)}/32 index {d.sv_index(r)}", "exit"]
                for r in ('sv_pe1', 'sv_p', 'sv_pe2')}

    # -- applying the solutions ----------------------------------------------------

    def _apply_mixed(self, solution: Dict[str, Dict[str, List[str]]], step: int = 1):
        for r, parts in solution.items():
            for c in parts['sh']:
                self.cmd(r, c, step=step)
            self._vtysh(r, *parts['vtysh'], step=step)

    def _apply(self, solution: Dict[str, List[str]], step: int = 1):
        for r, cmds in solution.items():
            self._vtysh(r, *cmds, step=step)

    def _apply_fix(self, step: int = 1):
        self._apply_mixed(self.solution_fix(), step=step)
        # the interface entered the VRF after the VRF instance of bgpd: redistribute it again
        self.cmd('fix_pe2', 'vtysh -c "clear bgp vrf CUST_A ipv4 unicast * soft"', step=step, allow_error=True)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for ce in OPERATORS:
            self.cmd(ce, "ip link add lan0 type dummy")
            self.cmd(ce, f"ip addr add {getattr(d.ips, f'{ce}_site')} dev lan0")
            self.cmd(ce, "ip link set lan0 up")
        for r in PROVIDER_ROUTERS:
            remount_proc_sys(self, r)
            self.cmd(r, trigger_mpls_modules_cmd())
        for r in LOOPBACKS:
            self.cmd(r, f"ip addr add {getattr(d.ips, f'{r}_lo')} dev lo")
        for r in PE_ROUTERS:
            if site_of(r) in GIVEN_VRF_SITES:
                vrfs = VRFS[r]
                if r == 'fix_pe2':
                    # fault 4: the VRF exists, the customer interface is not in it
                    self.cmd(r, "ip link add CUST_A type vrf table 10")
                    self.cmd(r, "ip link set CUST_A up")
                    vrfs = []
                for c in self.vrf_cmds(r, vrfs):
                    self.cmd(r, c)
        for r in ROUTER_IFACES:
            if r in PROVIDER_ROUTERS:
                self.cmd(r, f"sysctl -w net.mpls.platform_labels={PLATFORM_LABELS}", step=2)
                for name in core_ifaces(r):
                    self.cmd(r, f"sysctl -w net.mpls.conf.{name}.input=1", step=2)
            self.file(r, "/etc/frr/daemons", frr_daemons(r), permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (L3VPN)", en="Part 1: solution (L3VPN)"))
    def solve_l3(self):
        self._apply_mixed(self.solution_l3())
        self.cmd('l3_pe1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (eBGP entre PE et CE)",
                                                 en="Part 2: solution (eBGP between PE and CE)"))
    def solve_ce(self):
        self._apply(self.solution_ce())
        self.cmd('ce_pe1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (extranet)", en="Part 3: solution (extranet)"))
    def solve_ex(self):
        self._apply(self.solution_ex())
        self.cmd('ex_pe1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (ingénierie de trafic)",
                                                 en="Part 4: solution (traffic engineering)"))
    def solve_te(self):
        self._apply(self.solution_te())
        self.cmd('te_pe1', "sleep 3", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (dépannage)",
                                                 en="Part 5: solution (troubleshooting)"))
    def solve_fix(self):
        self._apply_fix()
        self.cmd('fix_pe1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 6 : solution (VPN sur segment routing, bonus)",
                                                 en="Part 6: solution (VPN over segment routing, bonus)"))
    def solve_sv(self):
        self._apply(self.solution_sv())
        self.cmd('sv_pe1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        self._apply_mixed(self.solution_l3())
        self._apply(self.solution_ce())
        self._apply(self.solution_ex())
        self._apply(self.solution_te())
        self._apply_fix()
        self._apply(self.solution_sv())
        self.cmd('l3_pe1', f"sleep {CONVERGE_WAIT}", step=2)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _int(s):
    try:
        return int(_norm(s).replace(' ', ''))
    except ValueError:
        return None


def _labels(s) -> List[int]:
    """A typed label stack: ``16007/16025``, ``16007 16025``, ``[16007, 16025]``."""
    return [int(x) for x in re.findall(r'\d+', str(s or ''))]


def _rts(s) -> List[str]:
    """The route targets of a typed answer, in a canonical order."""
    return sorted(set(re.findall(r'\d+:\d+', str(s or ''))))


def _colon(lang: str) -> str:
    """The colon after the name of a router in a solution (French typography in French)."""
    return " :" if lang == 'fr' else ":"


def _vtysh_text(solution: Dict[str, List[str]], lang: str = 'fr') -> str:
    blocks = []
    for router, cmds in solution.items():
        body = "\n".join(["configure terminal"] + [f" {c}" for c in cmds] + ["end", "write"])
        blocks.append(f"`{router}`{_colon(lang)}\n\n```\n{body}\n```")
    return "\n\n".join(blocks)


def _mixed_text(solution: Dict[str, Dict[str, List[str]]], lang: str = 'fr') -> str:
    blocks = []
    for router, parts in solution.items():
        text = f"`{router}`{_colon(lang)}\n\n"
        if parts['sh']:
            text += "```\n" + "\n".join(parts['sh']) + "\n```\n\n"
        text += "```\n" + "\n".join(["configure terminal"] + [f" {c}" for c in parts['vtysh']] + ["end", "write"]) + "\n```"
        blocks.append(text)
    return "\n\n".join(blocks)


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the rows
    of the sites table, the solutions)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _per_language(make) -> Dict[str, str]:
    """One value per language of the lab: ``make(lang)`` for French and English."""
    return {lang: make(lang) for lang in (default_language, 'en')}


def _in_language(text, lang: str) -> str:
    """A tr() text (or a plain string) in *lang*."""
    return TranslatedText.from_value(text).resolve(lang)


def _route_via(routes: Dict[str, Dict], prefix, labels: List[int], gateway) -> bool:
    entry = routes.get(str(prefix)) or {}
    return any(stack == labels and str(gw) == str(gateway)
               for (gw, _dev), stack in zip(entry.get('nexthops', []), entry.get('labels', [])))


def _stack_of(routes: Dict[str, Dict], prefix) -> List[int]:
    stacks = kernel_route_labels(routes, prefix)
    return stacks[0] if stacks else []


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest, source=None, count: int = 3) -> bool:
        option = f" -I {source}" if source else ""
        _out, code = self.test(src, f"ping -c {count} -i 0.2 -w 3{option} {dest}", allow_error=True)
        return code == 0

    def _burst(self, src: str, dest) -> bool:
        _out, code = self.test(src, f"ping -c 5 -i 0.2 -w 4 {dest}", step=2, allow_error=True)
        return code == 0

    def _counters_delta(self, router: str, ifname: str) -> int:
        return mpls_counter_delta(get_mpls_counters(self, router, step=1), get_mpls_counters(self, router, step=3),
                                  ifname)

    @staticmethod
    def _established(summary: Dict, peer) -> bool:
        return bool(((summary.get('peers') or {}).get(str(peer)) or {}).get('established'))

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        lo, addr, net, rt = ns.lo, ns.addr, ns.net, ns.rt
        ip = lambda host: getattr(d.ips, host).ip   # noqa: E731

        # ---------------- diagnostics kept in the archive -------------------------
        for r in ROUTER_IFACES:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        l3 = ('l3_pe1', 'l3_pe2')
        l3_vrfs = {r: vrf_devices(get_ip_links(self, r)) for r in l3}
        l3_vpn_sum = get_bgp_vpn_summary(self, 'l3_pe1')
        l3_vpn = {r: get_bgp_vpn_routes(self, r) for r in l3}
        l3_k = {(r, v): get_kernel_routes(self, r, allow_error=True, vrf=v) for r in l3 for v in ('CUST_A', 'CUST_B')}
        l3_ping_a = self._ping('l3_a1', ip('l3_a2'))
        l3_ping_b = self._ping('l3_b1', ip('l3_b2'))
        l3_cross = self._ping('l3_a1', ip('l3_b2'), count=2)

        ce_sum = {r: get_bgp_summary(self, r, allow_error=True, vrf='CUST_C') for r in ('ce_pe1', 'ce_pe2')}
        ce_routes = {r: get_bgp_routes(self, r, allow_error=True) for r in ('ce_c1', 'ce_c2')}
        ce_ping = self._ping('ce_c1', d.ips.ce_c2_site.ip, source=d.ips.ce_c1_site.ip)

        ex_rib = {('ex_pe1', 'CUST_A'): get_frr_routes(self, 'ex_pe1', vrf='CUST_A'),
                  ('ex_pe1', 'CUST_B'): get_frr_routes(self, 'ex_pe1', vrf='CUST_B'),
                  ('ex_pe2', 'SERVICES'): get_frr_routes(self, 'ex_pe2', vrf='SERVICES')}
        ex_a_s = self._ping('ex_a', ip('ex_s'))
        ex_b_s = self._ping('ex_b', ip('ex_s'))
        ex_a_b = self._ping('ex_a', ip('ex_b'), count=2)

        te_k = {r: get_kernel_routes(self, r, allow_error=True) for r in ('te_pe1', 'te_pe5')}
        te_ping = self._burst('te_h1', ip('te_h5'))
        te_delta = {name: self._counters_delta('te_r3', name) for name in ('eth0', 'eth1')}

        fix_cfg = {r: get_frr_running_config(self, r, allow_error=True) for r in ('fix_pe1', 'fix_pe2')}
        fix_vrfs = vrf_devices(get_ip_links(self, 'fix_pe2'))
        fix_vpn_sum = get_bgp_vpn_summary(self, 'fix_pe2')
        fix_ping = self._burst('fix_a1', ip('fix_a2'))
        fix_delta = self._counters_delta('fix_p', 'eth0')

        sv = ('sv_pe1', 'sv_p', 'sv_pe2')
        sv_db = {r: get_ospf_sr_database(self, r) for r in sv}
        sv_k = get_kernel_routes(self, 'sv_pe1', allow_error=True, vrf='CUST_A')
        sv_ping = self._ping('sv_a1', ip('sv_a2'))

        # ---------------- texts shared by the questions ---------------------------
        sites = [('l3', no_tr("1 — L3VPN"), tr("`l3_pe1`, `l3_p`, `l3_pe2`, les hôtes `l3_a1`, `l3_a2` (client A), "
                                               "`l3_b1`, `l3_b2` (client B)")),
                 ('ce', tr("2 — eBGP entre PE et CE"),
                  tr("`ce_pe1`, `ce_p`, `ce_pe2`, les CE `ce_c1` et `ce_c2` (sans terminal)")),
                 ('ex', no_tr("3 — extranet"), tr("`ex_pe1`, `ex_pe2`, les hôtes `ex_a`, `ex_b`, `ex_s`")),
                 ('te', tr("4 — ingénierie de trafic"),
                  tr("`te_pe1`, `te_r2`, `te_r3`, `te_r4`, `te_pe5`, les hôtes `te_h1`, `te_h5`")),
                 ('fix', tr("5 — dépannage"), tr("`fix_pe1`, `fix_p`, `fix_pe2`, les hôtes `fix_a1`, `fix_a2`")),
                 ('sv', tr("6 — VPN sur segment routing (bonus)"),
                  tr("`sv_pe1`, `sv_p`, `sv_pe2`, les hôtes `sv_a1`, `sv_a2`"))]
        # one table per language (the part names and the machine lists are translated)
        site_rows = _per_language(lambda lang: "\n".join(
            f"| {_in_language(part, lang)} | `{site}_*` | {_in_language(machines, lang)} |"
            for site, part, machines in sites))
        members: Dict[str, List[str]] = {n: [] for n in list(LINKS) + list(CE_LINKS) + LANS}
        for r, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                members[n].append(f"`{r}` eth{i} (`{addr(r, n)}`)")
        for h, (n, _gw) in HOSTS.items():
            members[n].append(f"`{h}` (`{ip(h)}`)")
        address_rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in list(LINKS) + list(CE_LINKS) + LANS]
        address_rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                         + ", ".join(f"`{r}` `{lo(r)}/32`" for r in LOOPBACKS if site_of(r) == site) + " |"
                         for site in SITE_NUMBER]
        address_rows += [f"| `ce_site1` | `{net('ce_site1')}` | `ce_c1` lan0 (`{d.ips.ce_c1_site.ip}`) |",
                         f"| `ce_site2` | `{net('ce_site2')}` | `ce_c2` lan0 (`{d.ips.ce_c2_site.ip}`) |"]
        addressing = "\n".join(address_rows)
        te_idx = ", ".join(f"`{r}` **{d.te_index(r)}**" for r in ('te_pe1', 'te_r2', 'te_r3', 'te_r4', 'te_pe5'))
        sv_idx = ", ".join(f"`{r}` **{d.sv_index(r)}**" for r in sv)
        te_costs = ", ".join(f"`{n}` {c}" for n, c in TE_COSTS.items())

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="9255c04097daaa37",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente les VPN BGP/MPLS et l'ingénierie de trafic avec le
segment routing, et leur mise en œuvre avec Linux et FRR. Le TP suppose connus MPLS, LDP et le
segment routing (TP « MPLS : commutation de labels, LDP et segment routing »).

**Le réseau.** Il est fait de **six sites indépendants**, un par partie. L'opérateur est l'AS
**{pas}** ; chaque site a sa couleur sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Dans chaque site,
  **OSPF fonctionne** entre les routeurs de l'opérateur (interfaces de bouclage annoncées), ainsi
  que **LDP** sur les sites `l3`, `ce`, `ex` et `fix` ; `bgpd` est activé sur les PE et les CE.
- MPLS est activé dans les noyaux des routeurs de l'opérateur (table des labels et entrée MPLS des
  interfaces du cœur).
- Les VRF des sites `ce`, `ex`, `fix` et `sv` existent déjà, avec leur session VPNv4 ; celles du
  site `l3` sont à créer. Les CE `ce_c1` et `ce_c2` (AS **{cas}**) sont configurés et n'ont pas de
  terminal.
- Les fichiers `/etc/hosts` contiennent les noms : `l3_p-eth1` désigne l'adresse de l'interface
  `eth1` de `l3_p`, `l3_pe2-lo` l'adresse de bouclage de `l3_pe2`.

**Plan d'adressage.** Les liens de l'opérateur sont des /30, les réseaux des clients des /24 ; les
clients A et B du site `l3` utilisent **les mêmes préfixes**.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- VRF et RD / RT (RD = RT) : `CUST_A` **{rt_a}** (table 10), `CUST_B` **{rt_b}** (table 20),
  `CUST_C` **{rt_c}** (table 30), `SERVICES` **{rt_s}** (table 40).
- Partie 4 : coûts OSPF {te_costs} ; SRGB 16000 à 23999 ; index des prefix-SID : {te_idx}.
- Partie 6 : index des prefix-SID : {sv_idx}.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` ne sont pas
  enregistrées : ne redémarrez pas les machines.
- Une session BGP s'établit en quelques secondes ; une route VPN met quelques secondes de plus à
  arriver dans la VRF distante.

**Évaluation.** Chaque évaluation lit vos réponses, les VRF, l'état de BGP (VPNv4, VRF), les tables
des VRF et du noyau, puis envoie des `ping` en comptant les paquets étiquetés reçus par certains
routeurs. Elle dure une quinzaine de secondes.
"""), site_rows=site_rows, addressing=addressing, pas=PROVIDER_AS, cas=CUSTOMER_AS, rt_a=rt(d.rt_a),
            rt_b=rt(d.rt_b), rt_c=rt(d.rt_c), rt_s=rt(d.rt_s), te_costs=te_costs, te_idx=te_idx, sv_idx=sv_idx)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_l3`, `solve_ce`, `solve_ex`, `solve_te`, `solve_fix` et `solve_sv`
(onglet *Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (sessions BGP, routes VPN) puis
remplit tous les formulaires : une évaluation lancée dès son retour donne tous les points, bonus
compris.

Les pannes du site `fix` : RT d'import de `CUST_A` sur `fix_pe2` égale à {wrong} au lieu de
{rt_a}, pas de `label vpn export` dans `CUST_A` sur `fix_pe1` (ses routes sont exportées avec le
label 3 : leur trafic revient à `fix_pe1` sans label, hors de la VRF, et il est jeté),
voisin `fix_pe1` non activé dans la famille VPNv4 sur `fix_pe2`, `eth0` de `fix_pe2` hors de la VRF
`CUST_A`. Sur le site `sv`, sans LDP, la route VPN est installée avec le seul label VPN : `sv_p`
jette les paquets.
""").format(wait=CONVERGE_WAIT, wrong=rt(d.rt_b), rt_a=rt(d.rt_a))),
        )

        # =====================================================================
        # Part 1 — L3VPN (l3)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("l3vpn"), tr("Partie 1 — un L3VPN pour deux clients (site l3)"))
        site1, site2 = net('l3_a1_lan'), net('l3_a2_lan')
        self.question_dummy(
            section=self.section(0),
            title=tr("Un L3VPN pour deux clients"),
            hash="e5cfcfaf6d05635d",
            description=tr("""
`l3_pe1` et `l3_pe2` sont reliés par `l3_p` ; OSPF et LDP y fonctionnent. Chaque PE a deux
interfaces vers des clients : `eth0` vers le client **A** (`l3_a1`, `l3_a2`), `eth1` vers le client
**B** (`l3_b1`, `l3_b2`). Les deux clients utilisent les mêmes préfixes : `{site1}` pour leur site
1, `{site2}` pour leur site 2 ; les adresses sont déjà en place (sections @@ref:l3vpn@@ à
@@ref:l3vpn-frr@@).

1. Sur chaque PE, créez les VRF `CUST_A` (table 10, `eth0`) et `CUST_B` (table 20, `eth1`).
   Regardez `ip route show vrf CUST_A` : où sont passées les routes connectées ?
2. Établissez la session iBGP entre `l3_pe1` et `l3_pe2`, entre leurs interfaces de bouclage, dans
   la seule famille VPNv4.
3. Dans chaque VRF, exportez les réseaux connectés en VPNv4 et importez ceux de l'autre PE, avec
   le RD et la RT donnés (section @@ref:rd-rt@@).
4. Vérifiez que `l3_a1` joint `l3_a2` et que `l3_b1` joint `l3_b2`, mais que `l3_a1` ne joint pas
   l'adresse de `l3_b2`. Regardez la table VPNv4 (`show bgp ipv4 vpn`), la table de chaque VRF, et
   les labels sur `l3_p` (`tcpdump -nei eth0 mpls`).
""").format(site1=site1, site2=site2)
            + hint(tr("""
**Indice 1.** Les trois commandes qui créent une VRF sont dans la section @@ref:vrf-linux@@, le modèle complet de la
configuration de FRR (la session, puis l'instance d'une VRF) dans la section @@ref:l3vpn-frr@@, avec les
commandes de vérification. Les tables, les RD et les RT sont dans la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Créez les VRF dans le noyau **avant** leur instance BGP. Dans l'autre ordre, `show bgp ipv4 vpn` montre
  un RD fait d'une adresse (`192.168…:1`) au lieu du vôtre : `no rd vpn export …`, puis retapez les lignes
  `rd` et `rt`.
- `show bgp ipv4 vpn summary` : un nombre dans `State/PfxRcd`, la session est établie ; `Active`, les PE
  ne se parlent pas (`update-source lo`, ou voisin non activé dans la famille chez l'autre).
- Suivez une route : dans `show bgp ipv4 vpn` du PE qui l'annonce, dans celui de l'autre PE, puis dans
  `ip route show vrf CUST_A` de ce dernier, avec `encap mpls`. L'étape où elle disparaît dit quoi relire.
- Depuis un PE, `ping` ne joint un client que dans sa VRF : `ping -I CUST_A l3_a1`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `l3_pe1` et sur `l3_pe2`, dans un terminal :

```
{sh}
```

Puis, sur `l3_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `l3_pe2`, le même bloc, où les deux adresses de bouclage sont échangées : `{lo2}` partout où il y a
`{lo1}`, et l'inverse.
""").format(sh="\n".join(ns.solution_l3()['l3_pe1']['sh']),
                  conf="\n".join(ns.solution_l3()['l3_pe1']['vtysh']), lo1=lo('l3_pe1'), lo2=lo('l3_pe2')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

La table VPNv4 contient deux fois chaque préfixe, sous deux RD. La route du site distant, dans la
VRF, impose deux labels : le label LDP du prochain saut vers l'interface de bouclage de l'autre PE
et le label VPN de la VRF (`encap mpls X/Y`) ; sur `l3_p`, les paquets portent les deux labels.

Évaluation : `l3_vrfs` (4 : un point par VRF et par PE, interface attachée), `l3_vpnv4` (3 : la
session VPNv4), `l3_export` (4 : un point par VRF et par PE dont la route arrive à l'autre PE sous
son RD), `l3_vrf_routes` (4 : un point par VRF et par PE dont le noyau a la route du site distant
avec deux labels), `l3_ping` (4 : 2 par client), `l3_isolation` (2 : `l3_a1` ne joint pas `l3_b2`) ;
`l3_q_stack` (1) ; pour l'enseignant seulement : `l3_q_rd`, `l3_q_rt` (1 chacun).
"""), solution=_per_language(lambda lang: _mixed_text(ns.solution_l3(), lang)))),
        )
        cheat_l3 = {'stack': '2', 'rd': 'rd', 'rt': 'rt'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site l3"),
            hash="946de76e777cc661",
            description=tr("""
- nombre de labels portés par les paquets de `l3_a1` vers `l3_a2` sur le lien `l3_l1` :
  @@{stack:[0-9]+}@@
- ce qui distingue, dans la table VPNv4, les préfixes identiques des deux clients :
  @@{rd:>le route distinguisher>>>rd|la route target>>>rt|le label VPN>>>label|le prochain saut>>>nexthop}@@
- ce qui décide dans quelle VRF une route VPNv4 est importée :
  @@{rt:>la route target>>>rt|le route distinguisher>>>rd|le label VPN>>>label|le nom de la VRF>>>name}@@
""")
            + hint(tr("""
**Indice 1.** Le nombre de labels se lit dans `tcpdump -nei eth0 mpls` sur `l3_p`, pendant un `ping` entre les deux
hôtes ; la section @@ref:label-stack@@ l'explique. Les deux autres réponses sont dans la section
@@ref:rd-rt@@, qui dit à quoi sert chacun des deux attributs.
"""))
            + hint(tr("""
**Indice 2.**

- Dans `tcpdump`, chaque label a sa parenthèse, `(label …, ttl 63)`. Lisez les demandes (`echo request`) :
  sur ce lien, `l3_p` a déjà retiré un label aux réponses.
- Dans `show bgp ipv4 vpn`, le même préfixe apparaît dans deux blocs : regardez la ligne qui ouvre chacun.
- Pour l'importation, demandez-vous quelle commande de l'instance d'une VRF parle des routes qu'elle
  **reçoit**.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `l3_a1`, `ping l3_a2` ; en même temps, sur `l3_p`, comptez les mots `label` d'une ligne `echo
request` :

```
tcpdump -nei eth0 mpls
```

Sur l'un des PE, la table où les deux clients ont le même préfixe, puis les lignes `rd vpn export` et
`rt vpn` de chaque VRF :

```
vtysh -c "show bgp ipv4 vpn"
vtysh -c "show running-config bgpd"
```
"""), level=3)
            + instructor(tr("""
**Solution.** **2** (transport puis VPN) ; le **RD** ; la **RT**.

Évaluation : `l3_q_stack` (1) ; pour l'enseignant seulement : `l3_q_rd`, `l3_q_rt` (1 chacun).
""")),
            cheat_answers={"final": cheat_l3, "solve_l3": cheat_l3},
        )
        vrf_ok = [vrf_of_port(l3_vrfs[r], ifname) == vrf and l3_vrfs[r][vrf]['up'] and l3_vrfs[r][vrf]['table'] == table
                  for r in l3 for vrf, table, ifname in VRFS[r] if vrf in l3_vrfs[r]]
        self.add_grade_element(
            title=no_tr("l3_vrfs"), max_grade=4, grade_part=part1, grade=sum(vrf_ok),
            description=tr("VRF des deux clients sur les deux PE"),
        )
        self.add_grade_element(
            title=no_tr("l3_vpnv4"), max_grade=3, grade_part=part1,
            grade=3 * int(self._established(l3_vpn_sum, lo('l3_pe2'))), description=tr("session VPNv4 entre les PE"),
        )
        exported = []
        for src, dst, prefix in (('l3_pe1', 'l3_pe2', site1), ('l3_pe2', 'l3_pe1', site2)):
            for number in (d.rt_a, d.rt_b):
                paths = (l3_vpn[dst].get(rt(number)) or {}).get(str(prefix), [])
                exported.append(any(p['path_from'] == 'internal' and p['nexthop'] == str(lo(src)) for p in paths))
        self.add_grade_element(
            title=no_tr("l3_export"), max_grade=4, grade_part=part1, grade=sum(exported),
            description=tr("routes des VRF échangées en VPNv4 sous leur RD"),
        )
        vrf_routes = [len(_stack_of(l3_k[(r, v)], site2 if r == 'l3_pe1' else site1)) == 2
                      for r in l3 for v in ('CUST_A', 'CUST_B')]
        self.add_grade_element(
            title=no_tr("l3_vrf_routes"), max_grade=4, grade_part=part1, grade=sum(vrf_routes),
            description=tr("routes du site distant avec deux labels"),
        )
        self.add_grade_element(
            title=no_tr("l3_ping"), max_grade=4, grade_part=part1, grade=2 * int(l3_ping_a) + 2 * int(l3_ping_b),
            description=tr("chaque client joint son autre site"),
        )
        self.add_grade_element(
            title=no_tr("l3_isolation"), max_grade=2, grade_part=part1, grade=2 * int(l3_ping_a and not l3_cross),
            description=tr("le client A ne joint pas le client B"),
        )
        self.add_grade_element(
            title=no_tr("l3_q_stack"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('stack')) == 2),
            description=tr("profondeur de la pile"),
        )
        self.add_grade_element(
            title=no_tr("l3_q_rd"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('rd')) == 'rd'), description=tr("rôle du RD"),
        )
        self.add_grade_element(
            title=no_tr("l3_q_rt"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('rt')) == 'rt'), description=tr("rôle de la RT"),
        )

        # =====================================================================
        # Part 2 — PE-CE eBGP (ce)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("pe_ce"), tr("Partie 2 — eBGP entre PE et CE (site ce)"))
        ce_site1, ce_site2 = net('ce_site1'), net('ce_site2')
        self.question_dummy(
            section=self.section(0),
            title=tr("eBGP entre PE et CE"),
            hash="1de53a126e0ec8bc",
            description=tr("""
Le client C a deux sites : `ce_c1` (réseau `{s1}`) derrière `ce_pe1`, `ce_c2` (réseau `{s2}`)
derrière `ce_pe2`. Les deux CE sont dans l'AS **{cas}** ; chacun annonce son réseau en eBGP à son PE
(déjà configuré de son côté, avec des route-maps qui laissent tout passer). La VRF `CUST_C` et la
session VPNv4 entre les PE sont en place (section @@ref:pe-ce@@).

1. Sur chaque PE, établissez la session eBGP avec son CE dans l'instance BGP de la VRF `CUST_C`,
   avec une politique d'entrée et de sortie qui laisse tout passer.
2. Regardez la table BGP de la VRF, puis la table VPNv4 de l'autre PE. Le réseau du site 1 arrive-t-il
   chez `ce_c2` ? Pourquoi (`show bgp neighbors` sur le PE, *AS path*) ?
3. Corrigez sur les PE, sans toucher aux CE, pour que les deux sites se joignent.
""").format(s1=ce_site1, s2=ce_site2, cas=CUSTOMER_AS)
            + hint(tr("""
**Indice 1.** La section @@ref:pe-ce@@ dit où déclarer le voisin, pourquoi FRR n'échange rien sans politique et quels
sont les deux remèdes quand les sites ont le même AS ; un seul des deux se règle sur le PE. Les adresses
des CE sont sur les lignes `ce_link1` et `ce_link2` du plan d'adressage.
"""))
            + hint(tr("""
**Indice 2.**

- La session se regarde dans la VRF : `show bgp vrf CUST_C ipv4 unicast summary`. `(Policy)` à la place
  d'un nombre : la session est établie, mais il manque une route-map, en entrée ou en sortie.
- Une route-map nommée mais jamais créée ne laisse pas tout passer : créez-la d'abord, avec `permit 10`.
- La table de la VRF du PE a les deux réseaux, et `ce_c2` n'en a toujours qu'un ? Le PE annonce la route,
  c'est le CE qui la refuse : lisez son *AS path* dans la table du PE, en pensant à l'AS de `ce_c2`.
- Le remède est à poser sur **les deux** PE : chaque PE corrige ce qu'il annonce à son propre CE.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ce_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `ce_pe2`, le même bloc avec l'adresse de `ce_c2`, `{c2}`, à la place de `{c1}`.
""").format(conf="\n".join(ns.solution_ce()['ce_pe1']), c1=addr('ce_c1', 'ce_link1'),
                  c2=addr('ce_c2', 'ce_link2')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans `as-override`, la route du site 1 arrive à `ce_c2` avec l'AS path `{pas} {cas}` : `ce_c2` y
voit son propre AS et la rejette. Avec, l'AS path devient `{pas} {pas}`.

Évaluation : `ce_sessions` (6 : 3 par session eBGP établie dans la VRF), `ce_routes` (4 : 2 par CE
qui a la route de l'autre site avec l'AS path `{pas} {pas}`), `ce_ping` (4) ; `ce_q_aspath` (2) ;
pour l'enseignant seulement : `ce_q_loop`, `ce_q_core` (1 chacun).
"""), solution=_per_language(lambda lang: _vtysh_text(ns.solution_ce(), lang)), pas=PROVIDER_AS,
                cas=CUSTOMER_AS)),
        )
        cheat_ce = {'aspath': f"{PROVIDER_AS} {PROVIDER_AS}", 'loop': 'own_as', 'core': 'none'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site ce"),
            hash="de024b377630cd4e",
            description=tr("""
- AS path de la route du réseau du site 1 dans la table BGP de `ce_c2` : @@{aspath:[0-9 ]+}@@
- sans correction, `ce_c2` refuse cette route parce que :
  @@{loop:>son propre AS est dans l'AS path>>>own_as|le prochain saut est injoignable>>>nexthop|elle n'a pas de RT>>>no_rt|la session n'a pas de politique>>>policy}@@
- ce que `ce_p` sait des réseaux du client C :
  @@{core:>rien : il ne commute que des labels vers les PE>>>none|il les apprend par OSPF>>>ospf|il les apprend par BGP>>>bgp|il les apprend par LDP>>>ldp}@@
""")
            + hint(tr("""
**Indice 1.** L'AS path et la raison du refus sont dans la section @@ref:pe-ce@@ ; ce que sait le cœur, à la fin de la
section @@ref:l3vpn@@, et sur `ce_p` lui-même (`ip route`, `ip -f mpls route`).
"""))
            + hint(tr("""
**Indice 2.**

- `ce_c2` n'a pas de terminal : son AS path se **calcule**. Dans la table de la VRF de `ce_pe2`, la route
  n'a encore que l'AS du client ; `advertised-routes` la montre aussi avant les changements de l'envoi.
- À l'envoi, il se passe deux choses : le remède de la question précédente, puis ce que tout routeur fait
  de son propre AS quand il annonce une route en eBGP.
- Sur `ce_p`, cherchez les deux réseaux du client C dans la table de routage.
"""), level=2)
            + hint(tr("""
**Indice 3.**

1. Sur `ce_pe2`, relevez l'AS path de `{s1}` : `vtysh -c "show bgp vrf CUST_C ipv4 unicast"`.
2. Remplacez-y chaque numéro d'AS du client ({cas}) par celui de l'opérateur ({pas}).
3. Ajoutez devant l'AS de `ce_pe2` : c'est ce que reçoit `ce_c2`, les numéros séparés par un espace.

Refaites le calcul sans l'étape 2, puis cherchez dans le résultat ce qui arrête `ce_c2`. Sur `ce_p`,
`{s1}` et `{s2}` sont-ils dans l'une de ces tables ?

```
ip route
ip -f mpls route
```
""").format(s1=ce_site1, s2=ce_site2, cas=CUSTOMER_AS, pas=PROVIDER_AS), level=3)
            + instructor(tr("""
**Solution.** **`{aspath}`** ; son propre AS est dans l'AS path ; rien : le cœur est sans BGP.

Évaluation : `ce_q_aspath` (2) ; pour l'enseignant seulement : `ce_q_loop`, `ce_q_core` (1 chacun).
""").format(aspath=cheat_ce['aspath'])),
            cheat_answers={"final": cheat_ce, "solve_ce": cheat_ce},
        )
        self.add_grade_element(
            title=no_tr("ce_sessions"), max_grade=6, grade_part=part2,
            grade=3 * int(self._established(ce_sum['ce_pe1'], addr('ce_c1', 'ce_link1')))
            + 3 * int(self._established(ce_sum['ce_pe2'], addr('ce_c2', 'ce_link2'))),
            description=tr("sessions eBGP PE - CE dans la VRF"),
        )
        overridden = [any(p['best'] and p['as_list'] == [PROVIDER_AS, PROVIDER_AS] for p in ce_routes[ce].get(str(prefix), []))
                      for ce, prefix in (('ce_c2', ce_site1), ('ce_c1', ce_site2))]
        self.add_grade_element(
            title=no_tr("ce_routes"), max_grade=4, grade_part=part2, grade=2 * sum(overridden),
            description=tr("chaque CE a la route de l'autre site"),
        )
        self.add_grade_element(
            title=no_tr("ce_ping"), max_grade=4, grade_part=part2, grade=4 * int(ce_ping),
            description=tr("les deux sites du client C se joignent"),
        )
        self.add_grade_element(
            title=no_tr("ce_q_aspath"), max_grade=2, grade_part=part2,
            grade=2 * int(_labels(q2.get('aspath')) == [PROVIDER_AS, PROVIDER_AS]), description=tr("AS path vu par ce_c2"),
        )
        self.add_grade_element(
            title=no_tr("ce_q_loop"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('loop')) == 'own_as'), description=tr("détection de boucle"),
        )
        self.add_grade_element(
            title=no_tr("ce_q_core"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('core')) == 'none'), description=tr("cœur sans BGP"),
        )

        # =====================================================================
        # Part 3 — extranet (ex)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("extranet"), tr("Partie 3 — un extranet (site ex)"))
        lan_a, lan_b, lan_s = net('ex_a_lan'), net('ex_b_lan'), net('ex_s_lan')
        self.question_dummy(
            section=self.section(0),
            title=tr("Des services partagés entre deux clients"),
            hash="94dec6be74915226",
            description=tr("""
Sur `ex_pe1`, la VRF `CUST_A` (l'hôte `ex_a`) et la VRF `CUST_B` (l'hôte `ex_b`) ; sur `ex_pe2`, la
VRF `SERVICES` (le serveur `ex_s`). Chaque VRF exporte et importe pour l'instant sa seule RT :
`CUST_A` **{a}**, `CUST_B` **{b}**, `SERVICES` **{s}** ; personne ne joint personne (section
@@ref:vpn-topologies@@).

1. Modifiez les RT **d'import** pour que `ex_a` et `ex_b` joignent tous deux `ex_s`, sans se
   joindre entre eux. Ne changez ni les RD ni les RT d'export.
2. Regardez la table de chaque VRF. Pourquoi `CUST_A` ne reçoit-elle pas les routes de `CUST_B` par
   l'intermédiaire de `SERVICES` ?
""").format(a=rt(d.rt_a), b=rt(d.rt_b), s=rt(d.rt_s))
            + hint(tr("""
**Indice 1.** Le point « extranet » de la section @@ref:vpn-topologies@@ décrit exactement ce cas ; la forme de `rt vpn
import` avec une liste est dans la section @@ref:l3vpn-frr@@.
"""))
            + hint(tr("""
**Indice 2.**

- Un `ping` a besoin de deux routes : celle de la demande et celle de la réponse. `Destination Net
  Unreachable` : la VRF de l'hôte n'a pas la route ; aucune réponse du tout : c'est le retour qui manque.
- `rt vpn import` remplace la liste précédente : donnez toutes les RT sur **une seule** ligne. Deux
  commandes de suite ne gardent que la seconde.
- `ex_a` joint `ex_b` ? L'une des deux VRF des clients importe la RT de l'autre.
"""), level=2)
            + hint(tr("""
**Indice 3.** Pour chacune des trois VRF, sur son PE, dans `vtysh`, entre `configure terminal` et `end` (puis `write`),
avec le nom de la VRF à la place de `VRF` :

```
router bgp {asn} vrf VRF
address-family ipv4 unicast
rt vpn import RTS
exit-address-family
exit
```

`RTS` : la RT de la VRF elle-même, puis la RT d'export de chaque VRF dont elle doit avoir les routes,
séparées par des espaces. `CUST_A` et `CUST_B` (sur `ex_pe1`) doivent avoir la route de `ex_s` ;
`SERVICES` (sur `ex_pe2`) doit avoir celles de `ex_a` et de `ex_b`, pour leur répondre.
""").format(asn=PROVIDER_AS), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Une route importée dans une VRF n'est pas ré-exportée : `SERVICES` connaît les deux clients, mais
ne fait pas de pont entre eux.

Évaluation : `ex_routes` (6 : `CUST_A` a `SERVICES`, puis n'a pas `CUST_B` ; de même pour `CUST_B` ;
`SERVICES` a les deux clients), `ex_ping` (6 : `ex_a` et `ex_b` joignent `ex_s`, puis `ex_a` ne joint
pas `ex_b`) ; `ex_q_services`, `ex_q_cust_a` (2 chacun) ; pour l'enseignant seulement :
`ex_q_reexport`, `ex_q_hub` (1 chacun).
"""), solution=_per_language(lambda lang: _vtysh_text(ns.solution_ex(), lang)))),
        )
        cheat_ex = {'services': f"{rt(d.rt_s)} {rt(d.rt_a)} {rt(d.rt_b)}", 'cust_a': f"{rt(d.rt_a)} {rt(d.rt_s)}",
                    'reexport': 'no', 'hub': 'hub'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Les route targets de l'extranet"),
            hash="0716843292a000b5",
            description=tr("""
- RT importées par la VRF `SERVICES` (séparées par des espaces) : @@{services:[0-9: ]+}@@
- RT importées par la VRF `CUST_A` : @@{cust_a:[0-9: ]+}@@
- une route importée dans une VRF est-elle exportée à nouveau vers les autres PE ?
  @@{reexport:>non>>>no|oui, avec la RT de la VRF qui l'importe>>>yes|oui, avec sa RT d'origine>>>origin}@@
- la topologie où tous les sites ne joignent qu'un site central :
  @@{hub:>hub-and-spoke>>>hub|extranet>>>extranet|VPN complet>>>full|VPN de niveau 2>>>l2}@@
""")
            + hint(tr("""
**Indice 1.** Les deux listes sont dans votre configuration : les lignes `rt vpn` de chaque VRF, dans `show
running-config` sur `ex_pe2` et sur `ex_pe1`. Les deux autres réponses sont dans la section
@@ref:vpn-topologies@@ : le point sur l'extranet, puis le suivant.
"""))
            + hint(tr("""
**Indice 2.**

- Une ligne `rt vpn both X` compte aussi : `X` est importée **et** exportée. N'oubliez pas, dans la liste,
  la RT de la VRF elle-même.
- L'ordre des RT n'a pas d'importance, seul leur ensemble compte.
- Pour la réexportation, regardez `show bgp ipv4 vpn` sur `ex_pe1` : sous le RD de `SERVICES`, y a-t-il
  d'autres réseaux que celui de `ex_s` ?
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ex_pe2` pour `SERVICES`, sur `ex_pe1` pour `CUST_A` : recopiez toutes les RT de la ligne `rt vpn
import` du bloc `router bgp … vrf …` de la VRF :

```
vtysh -c "show running-config bgpd"
```

Sur `ex_pe1`, tout ce qu'annonce l'autre PE, rangé par RD :

```
vtysh -c "show bgp ipv4 vpn"
```
"""), level=3)
            + instructor(tr("""
**Solution.** **`{services}`** ; **`{cust_a}`** (dans n'importe quel ordre) ; non ; hub-and-spoke.

Évaluation : `ex_q_services`, `ex_q_cust_a` (2 chacun) ; pour l'enseignant seulement :
`ex_q_reexport`, `ex_q_hub` (1 chacun).
""").format(**cheat_ex)),
            cheat_answers={"final": cheat_ex, "solve_ex": cheat_ex},
        )
        a_rib, b_rib, s_rib = (ex_rib[('ex_pe1', 'CUST_A')], ex_rib[('ex_pe1', 'CUST_B')],
                               ex_rib[('ex_pe2', 'SERVICES')])
        routes_ok = [str(lan_s) in a_rib, str(lan_s) in a_rib and str(lan_b) not in a_rib,
                     str(lan_s) in b_rib, str(lan_s) in b_rib and str(lan_a) not in b_rib,
                     str(lan_a) in s_rib, str(lan_b) in s_rib]
        self.add_grade_element(
            title=no_tr("ex_routes"), max_grade=6, grade_part=part3, grade=sum(routes_ok),
            description=tr("tables des trois VRF"),
        )
        self.add_grade_element(
            title=no_tr("ex_ping"), max_grade=6, grade_part=part3,
            grade=2 * int(ex_a_s) + 2 * int(ex_b_s) + 2 * int(ex_a_s and not ex_a_b),
            description=tr("les clients joignent les services, pas l'autre client"),
        )
        self.add_grade_element(
            title=no_tr("ex_q_services"), max_grade=2, grade_part=part3,
            grade=2 * int(_rts(q3.get('services')) == _rts(cheat_ex['services'])), description=tr("RT de SERVICES"),
        )
        self.add_grade_element(
            title=no_tr("ex_q_cust_a"), max_grade=2, grade_part=part3,
            grade=2 * int(_rts(q3.get('cust_a')) == _rts(cheat_ex['cust_a'])), description=tr("RT de CUST_A"),
        )
        self.add_grade_element(
            title=no_tr("ex_q_reexport"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('reexport')) == 'no'), description=tr("pas de ré-export"),
        )
        self.add_grade_element(
            title=no_tr("ex_q_hub"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('hub')) == 'hub'), description=tr("hub-and-spoke"),
        )

        # =====================================================================
        # Part 4 — SR traffic engineering (te)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("sr_te"), tr("Partie 4 — ingénierie de trafic avec le segment routing (site te)"))
        out, back = ns.te_stack_out(), ns.te_stack_back()
        self.question_dummy(
            section=self.section(0),
            title=tr("Faire passer le trafic par un routeur choisi"),
            hash="a7b3b627e5d3b228",
            description=tr("""
Le site `te` forme deux chemins entre `te_pe1` (l'hôte `te_h1`) et `te_pe5` (l'hôte `te_h5`) : par
`te_r2`, le plus court, et par `te_r4` puis `te_r3`. OSPF et le segment routing y fonctionnent (coûts
et index dans l'organisation du TP) ; les réseaux des hôtes sont annoncés dans OSPF, sans SID
(section @@ref:sr-te@@).

1. Vérifiez le chemin actuel entre les hôtes (`traceroute`, les tables).
2. Sur `te_pe1`, faites passer le trafic vers le réseau de `te_h5` par **`te_r3`** avec une pile
   de labels : le node-SID de `te_r3`, puis celui de `te_pe5`. Vers quel voisin l'envoyer ? Que se
   passerait-il avec le seul node-SID de `te_pe5` envoyé vers `te_r4` ?
3. Sur `te_pe5`, faites passer le retour vers le réseau de `te_h1` par `te_r3` lui aussi, avec la
   pile la plus courte possible.
4. Vérifiez avec `tcpdump -nei ethX mpls` sur `te_r3` et `te_r2`.
""")
            + hint(tr("""
**Indice 1.** La route statique avec une pile de labels est à la fin de la section @@ref:sr-te@@, et la règle sur le
node-SID d'un voisin direct dans sa liste. Les index, les coûts et les adresses des voisins sont dans la
question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Le voisin à qui envoyer est celui par lequel passe **déjà** le plus court chemin vers `te_r3` :
  `show ip route` sur `te_pe1` le donne.
- Dans FRR, le sommet de la pile s'écrit en premier, les labels sont séparés par `/`.
- La route statique remplace celle d'OSPF sans rien retirer : `show ip route <réseau>` montre les deux,
  `static` (distance 1) étant choisie.
- Une fois les deux sens posés, un `ping` entre les hôtes ne doit plus rien montrer sur `te_r2`, et
  `te_r3` doit recevoir des paquets étiquetés par ses **deux** interfaces.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal` (finissez par `end` puis `write`), sur `te_pe1` :

```
ip route {lan5} {r4} label S1/S2
```

et sur `te_pe5` :

```
ip route {lan1} {r3} label S3
```

Remplacez `S1`, `S2` et `S3` par {base} + l'index, donné dans la question « Organisation du TP », de
`te_r3` pour `S1`, de `te_pe5` pour `S2`, de `te_pe1` pour `S3`.
""").format(lan1=net('te_lan1'), lan5=net('te_lan5'), r4=addr('te_r4', 'te_l14'), r3=addr('te_r3',
                  'te_l35'), base=SRGB_BASE), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Envoyé vers `te_r4` avec le seul node-SID de `te_pe5`, le paquet repartirait par `te_pe1` (le plus
court chemin de `te_r4` vers `te_pe5` passe par `te_pe1` et `te_r2`). Au retour, `te_r3` est voisin
de `te_pe5` : il suffit de lui envoyer le paquet avec le node-SID de `te_pe1` ({back}).

Évaluation : `te_out` (4 : la route de `te_pe1`), `te_back` (4 : la route de `te_pe5`), `te_ping`
(2 : ping entre les hôtes, la route d'aller en place), `te_waypoint` (6 : 3 par sens, des paquets
étiquetés reçus par `te_r3` pendant le ping) ; `te_q_out` (2), `te_q_back`, `te_q_l34` (1 chacun).
"""), solution=_per_language(lambda lang: _vtysh_text(ns.solution_te(), lang)), back=back[0])),
        )
        cheat_te = {'out': "/".join(str(x) for x in out), 'back': str(back[0]), 'l34': str(out[1])}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Les labels du chemin choisi"),
            hash="83e725d8718f0c80",
            description=tr("""
- pile de labels imposée par `te_pe1` vers le réseau de `te_h5` (sommet d'abord, séparés par
  `/`) : @@{out:[0-9/ ]+}@@
- label imposé par `te_pe5` vers le réseau de `te_h1` : @@{back:[0-9]+}@@
- label des paquets de `te_h1` vers `te_h5` sur le lien `te_l34` : @@{l34:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Un label est la base du SRGB plus un index (section @@ref:sr-te@@) ; les index sont dans la question
« Organisation du TP ». Pour vérifier : `encap mpls` dans `ip route` sur `te_pe1` et sur `te_pe5`, et
`tcpdump -nei eth0 mpls` sur `te_r3`, qui est sur le lien `te_l34`.
"""))
            + hint(tr("""
**Indice 2.**

- La pile s'écrit comme dans la route : le premier segment d'abord.
- Sur `te_l34`, le paquet est déjà passé par `te_r4`, l'avant-dernier routeur du premier segment :
  demandez-vous ce qu'il a fait du label du sommet.
- Sur ce lien, `tcpdump` montre les deux sens : lisez les paquets qui vont de `te_h1` vers `te_h5`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Chaque label vaut {base} + l'index du routeur où finit son segment : pour la pile de `te_pe1`, le
routeur de passage, puis le PE de sortie ; pour `te_pe5`, le PE de l'autre bout. Comparez avec les routes
(`ip route` sur les deux PE), puis, pendant un `ping te_h5` lancé depuis `te_h1`, sur `te_r3` :

```
tcpdump -nei eth0 mpls
```

Lisez une ligne `{h1} > {h5}` : le nombre qui suit `label` est celui du lien `te_l34`.
""").format(base=SRGB_BASE, h1=ip('te_h1'), h5=ip('te_h5')), level=3)
            + instructor(tr("""
**Solution.** **`{out}`** ; **{back}** ; **{l34}** (`te_r4` a retiré le node-SID de `te_r3`, son
voisin : PHP).

Évaluation : `te_q_out` (2), `te_q_back`, `te_q_l34` (1 chacun).
""").format(**cheat_te)),
            cheat_answers={"final": cheat_te, "solve_te": cheat_te},
        )
        out_ok = _route_via(te_k['te_pe1'], net('te_lan5'), out, addr('te_r4', 'te_l14'))
        self.add_grade_element(
            title=no_tr("te_out"), max_grade=4, grade_part=part4, grade=4 * int(out_ok),
            description=tr("te_pe1 : pile de labels par te_r3"),
        )
        self.add_grade_element(
            title=no_tr("te_back"), max_grade=4, grade_part=part4,
            grade=4 * int(_route_via(te_k['te_pe5'], net('te_lan1'), back, addr('te_r3', 'te_l35'))),
            description=tr("te_pe5 : retour par te_r3"),
        )
        self.add_grade_element(
            title=no_tr("te_ping"), max_grade=2, grade_part=part4, grade=2 * int(te_ping and out_ok),
            description=tr("les hôtes se joignent par le chemin choisi"),
        )
        self.add_grade_element(
            title=no_tr("te_waypoint"), max_grade=6, grade_part=part4,
            grade=sum(3 * int(te_ping and te_delta[name] >= 5) for name in ('eth0', 'eth1')),
            description=tr("te_r3 reçoit le trafic dans les deux sens"),
        )
        self.add_grade_element(
            title=no_tr("te_q_out"), max_grade=2, grade_part=part4, grade=2 * int(_labels(q4.get('out')) == out),
            description=tr("pile de te_pe1"),
        )
        self.add_grade_element(
            title=no_tr("te_q_back"), max_grade=1, grade_part=part4, grade=int(_labels(q4.get('back')) == back),
            description=tr("label de te_pe5"),
        )
        self.add_grade_element(
            title=no_tr("te_q_l34"), max_grade=1, grade_part=part4, grade=int(_labels(q4.get('l34')) == [out[1]]),
            description=tr("label sur te_l34"),
        )

        # =====================================================================
        # Part 5 — troubleshooting (fix)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("fix"), tr("Partie 5 — dépannage d'un L3VPN (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un L3VPN en panne"),
            hash="8c9fad869c693b45",
            description=tr("""
Le site `fix` est un L3VPN pour un client A : `fix_a1` derrière `fix_pe1`, `fix_a2` derrière
`fix_pe2`, `fix_p` au cœur ; OSPF, LDP, la VRF `CUST_A` (RD et RT {a}) et la session VPNv4 sont
configurés. Pourtant `fix_a1` ne joint pas `fix_a2` : **quatre pannes** ont été glissées dans la
configuration des PE (section @@ref:l3vpn-debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : suivez le chemin d'une route d'un site à
l'autre, dans les deux sens.
""").format(a=rt(d.rt_a))
            + hint(tr("""
**Indice 1.** La section @@ref:l3vpn-debug@@ suit une route étape par étape et donne la commande de chaque étape ; un PE
sain ressemble au modèle de la section @@ref:l3vpn-frr@@.
"""))
            + hint(tr("""
**Indice 2.** Comparez toujours les deux PE, ligne à ligne, pour chacune de ces commandes :

- `show bgp ipv4 vpn summary` : si l'un dit `Active` et l'autre `No BGP neighbors found`, c'est le second
  qui n'a pas activé son voisin dans cette famille ;
- `ip -br link show master CUST_A` : l'interface du client doit y être sur les deux ;
- `show bgp ipv4 vpn` : sous chaque route, `EC{…}` est sa RT et `label=` son label VPN. Un label de VRF
  n'est jamais plus petit que 16 ;
- `show running-config bgpd` : la RT importée par l'un doit être celle qu'exporte l'autre.

Une panne en cache une autre : recommencez après chaque correction, jusqu'à la route `encap mpls` vers le
site distant dans `ip route show vrf CUST_A`, sur les **deux** PE.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{pe1}
```

Sur `fix_pe2`, dans un terminal :

```
{sh}
```

puis dans `vtysh`, de la même façon :

```
{pe2}
```
""").format(pe1="\n".join(ns.solution_fix()['fix_pe1']['vtysh']),
                  sh="\n".join(ns.solution_fix()['fix_pe2']['sh']),
                  pe2="\n".join(ns.solution_fix()['fix_pe2']['vtysh'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation : `fix_rt` (3 : RT d'import de `fix_pe2`), `fix_label` (3 : label VPN sur `fix_pe1`),
`fix_activate` (3 : session VPNv4 activée et établie sur `fix_pe2`), `fix_interface` (3 : `eth0` de
`fix_pe2` dans la VRF), `fix_ping` (4), `fix_labelled` (2 : `fix_p` reçoit des paquets étiquetés
pendant le ping) ; pour l'enseignant seulement : `fix_q_label`, `fix_q_interface` (1 chacun).
"""), solution=_per_language(lambda lang: _mixed_text(ns.solution_fix(), lang)))),
        )
        cheat_fix = {'label': 'implicit', 'interface': 'main_table'}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Ce que montraient les pannes"),
            hash="6fffbf8eddac0353",
            description=tr("""
- sans `label vpn export`, FRR :
  @@{label:>n'exporte pas les routes de la VRF>>>not_exported|les exporte avec le label 3>>>implicit|les exporte avec le label de transport>>>transport|les exporte sans RT>>>no_rt}@@
- le réseau d'une interface laissée hors de la VRF est :
  @@{interface:>dans la table principale du PE, que la VRF ignore>>>main_table|dans la VRF, sans label>>>no_label|annoncé en VPNv4 sous le RD 0:0>>>rd_zero|perdu>>>lost}@@
""")
            + hint(tr("""
**Indice 1.** Le rôle de `label vpn export` est dans la liste qui suit le modèle de la section @@ref:l3vpn-frr@@ ; ce
que devient le réseau d'une interface hors de la VRF, à la fin de la section @@ref:vrf-linux@@.
"""))
            + hint(tr("""
**Indice 2.**

- Première ligne : dans `show bgp ipv4 vpn`, lisez `label=` sous la route du site de `fix_pe1`, avant et
  après la correction, puis cherchez cette valeur dans le tableau des symptômes (section @@ref:l3vpn-debug@@).
- Seconde ligne : comparez `ip route` et `ip route show vrf CUST_A` sur un PE. Une route connectée est
  toujours dans la table de son interface.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_pe2`, sortez l'interface de la VRF un instant, cherchez `{lan}` dans les deux tables, puis
remettez-la :

```
ip link set eth0 nomaster
ip route
ip route show vrf CUST_A
ip link set eth0 master CUST_A
```

Pour le label, sur `fix_pe1` déjà corrigé, retirez la commande un instant, lisez `label=` sous `{lan1}`,
puis remettez-la :

```
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "no label vpn export auto"
vtysh -c "show bgp ipv4 vpn"
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "label vpn export auto"
```
""").format(lan=net('fix_a2_lan'), lan1=net('fix_a1_lan'), pas=PROVIDER_AS), level=3)
            + instructor(tr("""
**Solution.** Il les exporte avec le label 3 (*implicit null*) : `fix_pe2` n'impose que le label de
transport, le paquet arrive à `fix_pe1` sans label et il est cherché dans la table principale, qui ne
connaît pas le site ; dans la table principale du PE, que la VRF ignore.

Évaluation, pour l'enseignant seulement : `fix_q_label`, `fix_q_interface` (1 chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_fix": cheat_fix},
        )
        vrf1 = ((fix_cfg['fix_pe1'].get('router_bgp_vrfs') or {}).get('CUST_A') or {}).get('vpn') or {}
        vrf2 = ((fix_cfg['fix_pe2'].get('router_bgp_vrfs') or {}).get('CUST_A') or {}).get('vpn') or {}
        self.add_grade_element(
            title=no_tr("fix_rt"), max_grade=3, grade_part=part5, grade=3 * int(rt(d.rt_a) in vrf2.get('rt_import', [])),
            description=tr("RT d'import de fix_pe2"),
        )
        self.add_grade_element(
            title=no_tr("fix_label"), max_grade=3, grade_part=part5, grade=3 * int(bool(vrf1.get('label'))),
            description=tr("label VPN exporté par fix_pe1"),
        )
        self.add_grade_element(
            title=no_tr("fix_activate"), max_grade=3, grade_part=part5,
            grade=3 * int(self._established(fix_vpn_sum, lo('fix_pe1'))), description=tr("session VPNv4 de fix_pe2"),
        )
        self.add_grade_element(
            title=no_tr("fix_interface"), max_grade=3, grade_part=part5,
            grade=3 * int(vrf_of_port(fix_vrfs, 'eth0') == 'CUST_A'), description=tr("eth0 de fix_pe2 dans la VRF"),
        )
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=4, grade_part=part5, grade=4 * int(fix_ping),
            description=tr("fix_a1 joint fix_a2"),
        )
        self.add_grade_element(
            title=no_tr("fix_labelled"), max_grade=2, grade_part=part5, grade=2 * int(fix_ping and fix_delta >= 5),
            description=tr("trafic étiqueté dans le cœur"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_label"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
            grade=int(_norm(q5.get('label')) == 'implicit'), description=tr("routes sans label VPN"),
        )
        self.add_grade_element(
            title=no_tr("fix_q_interface"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
            grade=int(_norm(q5.get('interface')) == 'main_table'), description=tr("interface hors de la VRF"),
        )

        # =====================================================================
        # Part 6 — VPN over segment routing (sv, bonus)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("vpn_sr"), tr("Partie 6 — un VPN sur segment routing (site sv, bonus)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un VPN sur un cœur segment routing (bonus)"),
            hash="3cb8526f7735d75f",
            description=tr("""
Le site `sv` est un L3VPN déjà configuré (`sv_a1` derrière `sv_pe1`, `sv_a2` derrière `sv_pe2`,
`sv_p` au cœur, VRF `CUST_A`, session VPNv4), mais son cœur n'a **pas de LDP** : `sv_a1` ne joint
pas `sv_a2` (section @@ref:vpn-over-sr@@).

1. Regardez la route de `sv_a2` dans la VRF de `sv_pe1` (`ip route show vrf CUST_A`) : combien de
   labels ? Que fait `sv_p` du paquet ?
2. Activez le segment routing dans OSPF sur les trois routeurs (SRGB 16000 à 23999, index donnés
   dans l'organisation du TP), sans toucher à BGP. Regardez à nouveau la route.
""")
            + hint(tr("""
**Indice 1.** La section @@ref:vpn-over-sr@@ dit ce qui manque au cœur, la section @@ref:label-stack@@ ce que devient un
paquet sans label de transport. Un modèle de la configuration : `show running-config ospfd` sur un routeur
du site `te`, où le segment routing fonctionne déjà.
"""))
            + hint(tr("""
**Indice 2.**

- `ip stats show dev eth0 group afstats subgroup mpls` sur `sv_p`, pendant un `ping` de `sv_a1` : la
  colonne `noroute` compte les paquets dont il ne connaît pas le label.
- L'ordre compte : `% OSPF SR is not turned on` veut dire que `segment-routing prefix` est venu avant
  `segment-routing on`. `capability opaque` est nécessaire sur les **trois** routeurs.
- Laissez une vingtaine de secondes à OSPF, puis regardez à nouveau la route de la VRF : un label s'est
  ajouté devant celui du VPN.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sv_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Le même bloc sur les deux autres routeurs, où une seule ligne change :

| routeur | sa ligne `segment-routing prefix` |
|---------|-----------------------------------|
| `sv_p` | `{p}` |
| `sv_pe2` | `{pe2}` |
""").format(conf="\n".join(ns.solution_sv()['sv_pe1']), p=ns.solution_sv()['sv_p'][4],
                  pe2=ns.solution_sv()['sv_pe2'][4]), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Avant : la route impose le seul label VPN, que `sv_p` ne connaît pas (il jette le paquet). Après :
deux labels, le node-SID de `sv_pe2` ({sid}) au sommet.

Évaluation (bonus) : `sv_sr` (2 : segment routing sur les trois routeurs, avec les index donnés),
`sv_stack` (2 : deux labels, le node-SID de `sv_pe2` au sommet), `sv_ping` (2).
"""), solution=_per_language(lambda lang: _vtysh_text(ns.solution_sv(), lang)),
                sid=SRGB_BASE + d.sv_index('sv_pe2'))),
        )
        sr_ok = all(((sv_db[r].get(str(lo(r))) or {}).get('prefixes', {}).get(f"{lo(r)}/32") or {}).get('index')
                    == d.sv_index(r) for r in sv)
        stack = _stack_of(sv_k, net('sv_a2_lan'))
        self.add_grade_element(
            title=no_tr("sv_sr"), max_grade=2, grade_part=part6, bonus=True, grade=2 * int(sr_ok),
            description=tr("segment routing dans le cœur"),
        )
        self.add_grade_element(
            title=no_tr("sv_stack"), max_grade=2, grade_part=part6, bonus=True,
            grade=2 * int(len(stack) == 2 and stack[0] == SRGB_BASE + d.sv_index('sv_pe2')),
            description=tr("label de transport du segment routing"),
        )
        self.add_grade_element(
            title=no_tr("sv_ping"), max_grade=2, grade_part=part6, bonus=True, grade=2 * int(sv_ping),
            description=tr("sv_a1 joint sv_a2"),
        )


_TRANSLATIONS = {'en': {
    "MPLS : VPN BGP/MPLS et ingénierie de trafic segment routing": "MPLS: BGP/MPLS VPNs and segment routing traffic engineering",
    """
**Sommaire**
""": """
**Contents**
""",
    "Le modèle des VPN BGP/MPLS": "The BGP/MPLS VPN model",
    """
Un opérateur vend à ses clients un réseau privé entre leurs sites : chaque client croit avoir ses
propres liaisons, alors que tous partagent le même cœur. Le modèle **BGP/MPLS IP VPN** (RFC 4364,
« L3VPN ») le réalise ainsi :

- le routeur du client, **CE** (*Customer Edge*), est relié à un routeur de bordure de l'opérateur,
  **PE** (*Provider Edge*) ; les routeurs du cœur, **P**, ne relient que des routeurs de l'opérateur ;
- chaque PE range les routes de chaque client dans une **VRF** (*Virtual Routing and Forwarding*) :
  une table de routage séparée, à laquelle sont attachées les interfaces vers ce client. Deux
  clients peuvent donc utiliser les mêmes adresses ;
- les PE s'échangent les routes des VRF par **MP-BGP**, dans la famille **VPNv4** ;
- les paquets traversent le cœur avec **deux labels** : celui du sommet les mène au PE de sortie
  (LDP ou segment routing), celui du dessous désigne la VRF de destination.

Les routeurs P ne connaissent ni les clients ni BGP : ils commutent des labels vers les interfaces
de bouclage des PE (un cœur **sans BGP**). Seuls les PE concernés par un client connaissent ses
routes.
""": """
A provider sells its customers a private network between their sites: each customer believes it has
its own links, while all of them share the same core. The **BGP/MPLS IP VPN** model (RFC 4364,
"L3VPN") achieves this as follows:

- the customer's router, the **CE** (*Customer Edge*), is connected to an edge router of the provider,
  the **PE** (*Provider Edge*); the core routers, **P**, only connect routers of the provider;
- each PE stores the routes of each customer in a **VRF** (*Virtual Routing and Forwarding*): a
  separate routing table, to which the interfaces towards that customer are attached. Two
  customers can therefore use the same addresses;
- the PEs exchange the routes of the VRFs over **MP-BGP**, in the **VPNv4** family;
- packets cross the core with **two labels**: the top one takes them to the egress PE (LDP or
  segment routing), the one underneath designates the destination VRF.

The P routers know neither the customers nor BGP: they switch labels towards the loopback interfaces
of the PEs (a **BGP-free** core). Only the PEs concerned by a customer know its routes.
""",
    "Les VRF sous Linux": "VRFs on Linux",
    """
Linux réalise une VRF avec une interface de type `vrf` liée à une table de routage ; les interfaces
qu'on lui attache (`master`) y mettent leurs routes connectées :

```
ip link add CUST_A type vrf table 10
ip link set CUST_A up
ip link set eth0 master CUST_A

ip -br link show type vrf
ip route show vrf CUST_A
ping -I CUST_A 192.168.1.10
ip vrf exec CUST_A ping 192.168.1.10
```

Une adresse déjà configurée sur `eth0` est gardée : sa route passe dans la table de la VRF. Une
interface laissée hors de la VRF reste dans la table principale, que la VRF ignore. FRR découvre
les VRF du noyau tout seul (`show vrf`) ; il ne les crée pas.
""": """
Linux implements a VRF with an interface of type `vrf` bound to a routing table; the interfaces
attached to it (`master`) put their connected routes there:

```
ip link add CUST_A type vrf table 10
ip link set CUST_A up
ip link set eth0 master CUST_A

ip -br link show type vrf
ip route show vrf CUST_A
ping -I CUST_A 192.168.1.10
ip vrf exec CUST_A ping 192.168.1.10
```

An address already configured on `eth0` is kept: its route moves into the table of the VRF. An
interface left outside the VRF stays in the main table, which the VRF ignores. FRR discovers the
kernel's VRFs by itself (`show vrf`); it does not create them.
""",
    "Route distinguisher et route target": "Route distinguisher and route target",
    """
Deux attributs, souvent confondus, servent à des choses différentes :

- le **RD** (*Route Distinguisher*, 8 octets, écrit `AS:nombre` ou `adresse:nombre`) est collé
  devant chaque préfixe exporté : `65000:1:192.168.1.0/24`. Deux clients peuvent ainsi annoncer
  le même préfixe sans que BGP les confonde. Il **ne dit rien** de la VRF qui importera la route ;
- la **RT** (*Route Target*) est une communauté étendue : la VRF qui exporte une route lui en
  attache (ses RT d'**export**), et chaque VRF importe les routes qui portent une de ses RT
  d'**import**. Les RT décrivent donc la topologie du VPN.

Dans le cas simple (un VPN complet entre les sites d'un client), import et export valent la même
RT. Les autres topologies (section @@ref:vpn-topologies@@) jouent sur des listes différentes.
""": """
Two attributes, often confused, serve different purposes:

- the **RD** (*Route Distinguisher*, 8 bytes, written `AS:number` or `address:number`) is prepended
  to each exported prefix: `65000:1:192.168.1.0/24`. Two customers can thus announce the same
  prefix without BGP mixing them up. It **says nothing** about the VRF that will import the route;
- the **RT** (*Route Target*) is an extended community: the VRF that exports a route attaches some
  to it (its **export** RTs), and each VRF imports the routes that carry one of its **import** RTs.
  The RTs therefore describe the topology of the VPN.

In the simple case (a full-mesh VPN between the sites of one customer), import and export are the
same RT. The other topologies (section @@ref:vpn-topologies@@) use different lists.
""",
    "MP-BGP et la famille VPNv4": "MP-BGP and the VPNv4 family",
    """
BGP multiprotocole (RFC 4760) transporte d'autres familles qu'IPv4 : une famille est désignée par
un couple AFI / SAFI, et VPNv4 est **AFI 1 / SAFI 128**. Une route VPNv4 contient le RD, le
préfixe, le **label VPN** choisi par le PE qui l'annonce et ses RT.

- Les PE forment des sessions **iBGP entre leurs interfaces de bouclage** (`update-source lo`),
  activées dans la famille VPNv4 ; dans un grand réseau, des *route reflectors* évitent le maillage
  complet.
- Le **prochain saut** d'une route VPNv4 est l'interface de bouclage du PE qui l'annonce : pour
  l'utiliser, un PE doit avoir un **LSP** vers cette adresse (LDP ou segment routing).
- Un PE n'importe dans une VRF que les routes dont les RT correspondent ; il peut écarter les
  autres dès la réception.
""": """
Multiprotocol BGP (RFC 4760) carries families other than IPv4: a family is identified by an
AFI / SAFI pair, and VPNv4 is **AFI 1 / SAFI 128**. A VPNv4 route contains the RD, the prefix, the
**VPN label** chosen by the PE that announces it, and its RTs.

- The PEs form **iBGP sessions between their loopback interfaces** (`update-source lo`), activated
  in the VPNv4 family; in a large network, *route reflectors* avoid the full mesh.
- The **next hop** of a VPNv4 route is the loopback interface of the PE that announces it: to use
  it, a PE must have an **LSP** to that address (LDP or segment routing).
- A PE only imports into a VRF the routes whose RTs match; it can discard the others as soon as
  they are received.
""",
    "La pile de labels": "The label stack",
    """
Un paquet d'un site A1 vers un site A2 du même client :

1. le PE d'entrée cherche la destination dans la VRF de A1 : la route VPN donne le PE de sortie
   (prochain saut BGP) et le **label VPN** annoncé par ce PE ;
2. il impose deux labels : en dessous le label VPN, au sommet le **label de transport** vers
   l'interface de bouclage du PE de sortie (le label LDP de son prochain saut, ou le node-SID) ;
3. les routeurs P commutent le label de transport ; l'avant-dernier le retire (PHP) ;
4. le PE de sortie reçoit le label VPN, le retire et cherche la destination dans la VRF qu'il
   désigne.

Un PE peut allouer un label VPN par préfixe, ou **un seul par VRF** (le PE de sortie fait alors une
recherche IP dans la VRF) : c'est ce que fait `label vpn export auto` dans FRR. Sous Linux, ce label
apparaît dans `ip -f mpls route` sous la forme `80 dev CUST_A`, et la route de la VRF du PE
d'entrée sous la forme `encap mpls 16/80`.

Sans LSP vers le PE de sortie, la route VPN peut quand même être installée avec le seul label
VPN : le premier routeur P reçoit alors un label qu'il ne connaît pas et jette le paquet.
""": """
A packet from a site A1 to a site A2 of the same customer:

1. the ingress PE looks up the destination in the VRF of A1: the VPN route gives the egress PE
   (BGP next hop) and the **VPN label** announced by that PE;
2. it pushes two labels: the VPN label at the bottom, and on top the **transport label** towards
   the loopback interface of the egress PE (the LDP label of its next hop, or the node-SID);
3. the P routers switch the transport label; the penultimate one pops it (PHP);
4. the egress PE receives the VPN label, pops it and looks up the destination in the VRF the label
   designates.

A PE can allocate one VPN label per prefix, or **a single one per VRF** (the egress PE then does an
IP lookup in the VRF): this is what `label vpn export auto` does in FRR. On Linux, this label
appears in `ip -f mpls route` as `80 dev CUST_A`, and the route in the VRF of the ingress PE as
`encap mpls 16/80`.

Without an LSP to the egress PE, the VPN route may still be installed with the VPN label alone: the
first P router then receives a label it does not know and drops the packet.
""",
    "L3VPN avec FRR": "L3VPN with FRR",
    """
Sur chaque PE, après avoir créé les VRF dans le noyau :

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.3 remote-as 65000
 neighbor 10.0.15.3 update-source lo
 address-family ipv4 vpn
  neighbor 10.0.15.3 activate
 exit-address-family
exit
router bgp 65000 vrf CUST_A
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
exit
end
write
```

- `router bgp 65000` : l'instance principale, qui porte la session VPNv4 ;
- `router bgp 65000 vrf X` : l'instance de la VRF ; `redistribute connected` (ou des sessions
  avec les CE) remplit sa table BGP ;
- `label vpn export auto` (sans lui, les routes partent quand même, avec le label 3, « aucun label » :
  leur trafic revient au PE sans rien qui désigne la VRF), `rd vpn export`, `rt vpn both`
  (ou `rt vpn import ...` et `rt vpn export ...`, chacun avec une liste), `export vpn` (de la VRF
  vers VPNv4), `import vpn` (de VPNv4 vers la VRF).

| commande | ce qu'elle montre |
|----------|-------------------|
| `show bgp ipv4 vpn summary` | les sessions VPNv4 |
| `show bgp ipv4 vpn` | la table VPNv4, rangée par RD |
| `show bgp vrf X ipv4 unicast` | la table BGP de la VRF |
| `show ip route vrf X` | la table de la VRF vue par zebra, avec les labels |
| `ip route show vrf X`, `ip -f mpls route` | ce que le noyau a vraiment |
""": """
On each PE, after creating the VRFs in the kernel:

```
configure terminal
router bgp 65000
 bgp router-id 10.0.15.1
 no bgp default ipv4-unicast
 neighbor 10.0.15.3 remote-as 65000
 neighbor 10.0.15.3 update-source lo
 address-family ipv4 vpn
  neighbor 10.0.15.3 activate
 exit-address-family
exit
router bgp 65000 vrf CUST_A
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:1
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
exit
end
write
```

- `router bgp 65000`: the main instance, which carries the VPNv4 session;
- `router bgp 65000 vrf X`: the instance of the VRF; `redistribute connected` (or sessions with the
  CEs) fills its BGP table;
- `label vpn export auto` (without it, the routes still leave, with label 3, "no label": their traffic
  comes back to the PE with nothing that names the VRF), `rd vpn export`, `rt vpn both`
  (or `rt vpn import ...` and `rt vpn export ...`, each with a list), `export vpn` (from the VRF to
  VPNv4), `import vpn` (from VPNv4 to the VRF).

| command | what it shows |
|---------|---------------|
| `show bgp ipv4 vpn summary` | the VPNv4 sessions |
| `show bgp ipv4 vpn` | the VPNv4 table, sorted by RD |
| `show bgp vrf X ipv4 unicast` | the BGP table of the VRF |
| `show ip route vrf X` | the table of the VRF as zebra sees it, with the labels |
| `ip route show vrf X`, `ip -f mpls route` | what the kernel really has |
""",
    "Le routage entre PE et CE": "Routing between PE and CE",
    """
Le PE apprend les réseaux d'un site par des routes statiques, les réseaux connectés ou un
protocole de routage avec le CE ; **eBGP** est le plus courant : le client a son propre numéro
d'AS. Sur le PE, la session est déclarée **dans l'instance de la VRF**
(`router bgp 65000 vrf X`, `neighbor <CE> remote-as <AS du client>`).

Souvent, tous les sites d'un client ont le **même AS**. Une route du site 1 arrive au site 2 avec
l'AS path `65000 65101` : le CE du site 2 y voit son propre AS et **refuse** la route (détection
de boucle de BGP). Deux remèdes :

- `neighbor <CE> as-override` sur le PE : il remplace l'AS du client par le sien dans l'AS path
  annoncé (`65000 65000`) ;
- `neighbor <PE> allowas-in` sur le CE : il accepte son propre AS.

Quand un site est relié à deux PE, l'as-override peut créer des boucles : la communauté **SoO**
(*Site of Origin*) marque les routes d'un site pour ne jamais les lui renvoyer. Comme pour toute
session eBGP, FRR n'échange rien sans politique d'entrée et de sortie (RFC 8212 : des route-maps).
""": """
The PE learns the networks of a site through static routes, connected networks or a routing
protocol with the CE; **eBGP** is the most common: the customer has its own AS number. On the PE,
the session is declared **in the instance of the VRF** (`router bgp 65000 vrf X`,
`neighbor <CE> remote-as <customer AS>`).

Often, all the sites of a customer have the **same AS**. A route from site 1 reaches site 2 with the
AS path `65000 65101`: the CE of site 2 sees its own AS in it and **rejects** the route (BGP loop
detection). Two remedies:

- `neighbor <CE> as-override` on the PE: it replaces the customer's AS with its own in the announced
  AS path (`65000 65000`);
- `neighbor <PE> allowas-in` on the CE: it accepts its own AS.

When a site is connected to two PEs, as-override can create loops: the **SoO** community (*Site of
Origin*) marks the routes of a site so that they are never sent back to it. As with any eBGP
session, FRR exchanges nothing without an inbound and an outbound policy (RFC 8212: route-maps).
""",
    "Topologies de VPN": "VPN topologies",
    """
Les RT d'import et d'export d'une VRF n'ont pas à être égales ; elles dessinent la topologie :

- **VPN complet** : chaque VRF exporte et importe la RT du client ;
- **extranet** (services partagés) : une VRF de services exporte sa propre RT, que les VRF des
  clients importent en plus de la leur ; elle importe les RT des clients. Chaque client joint les
  services, mais pas les autres clients : une route importée dans une VRF n'est **pas ré-exportée**,
  la VRF de services ne fait donc pas de pont entre eux ;
- **hub-and-spoke** : les sites (*spokes*) exportent une RT que seul le site central (*hub*)
  importe, et importent celle du hub : tout le trafic entre sites passe par le hub (un pare-feu,
  par exemple).
""": """
The import and export RTs of a VRF need not be equal; they shape the topology:

- **full-mesh VPN**: each VRF exports and imports the customer's RT;
- **extranet** (shared services): a services VRF exports its own RT, which the customers' VRFs
  import in addition to their own; it imports the customers' RTs. Each customer reaches the
  services, but not the other customers: a route imported into a VRF is **not re-exported**, so the
  services VRF does not bridge them;
- **hub-and-spoke**: the sites (*spokes*) export an RT that only the central site (*hub*) imports,
  and import the hub's: all the traffic between sites goes through the hub (a firewall, for
  example).
""",
    "Ingénierie de trafic avec le segment routing": "Traffic engineering with segment routing",
    """
Avec le segment routing, le routeur d'entrée choisit un chemin en imposant une **liste de
segments** : par exemple le node-SID d'un routeur de passage (*waypoint*), puis le node-SID de la
destination. Le paquet suit le plus court chemin jusqu'au premier, qui le retire, puis le plus court
chemin jusqu'au second. Le cœur ne garde aucun état.

- Chaque label se calcule avec le SRGB (base + index) du routeur qui le lira. Avec le même SRGB
  partout, c'est simplement base + index.
- Le premier label est lu par le **voisin** auquel on envoie le paquet : on n'impose pas le node-SID
  d'un voisin direct, que celui-ci retirerait aussitôt (PHP) ; il suffit de l'envoyer vers lui.
- L'avant-dernier routeur de chaque segment retire son label (PHP) : le dernier routeur reçoit le
  paquet IP.

Avec FRR, une route statique peut imposer une pile de labels (`staticd`) ; avec le noyau, `ip route
... encap mpls 16003/16005` :

```
configure terminal
ip route 10.1.5.0/24 10.0.0.6 label 16003/16005
end
write
```

À plus grande échelle, des **politiques SR-TE** (démon `pathd` de FRR) calculent ces listes et y
dirigent le trafic, par exemple selon une couleur portée par les routes BGP.
""": """
With segment routing, the ingress router chooses a path by pushing a **segment list**: for example
the node-SID of a router to pass through (*waypoint*), then the node-SID of the destination. The
packet follows the shortest path to the first one, which pops it, then the shortest path to the
second. The core keeps no state.

- Each label is computed with the SRGB (base + index) of the router that will read it. With the
  same SRGB everywhere, it is simply base + index.
- The first label is read by the **neighbour** the packet is sent to: you do not push the node-SID
  of a direct neighbour, which would pop it at once (PHP); sending the packet to it is enough.
- The penultimate router of each segment pops its label (PHP): the last router receives the IP
  packet.

With FRR, a static route can push a label stack (`staticd`); with the kernel, `ip route
... encap mpls 16003/16005`:

```
configure terminal
ip route 10.1.5.0/24 10.0.0.6 label 16003/16005
end
write
```

On a larger scale, **SR-TE policies** (FRR's `pathd` daemon) compute these lists and steer the
traffic into them, for example according to a colour carried by the BGP routes.
""",
    "Un VPN sur un cœur segment routing": "A VPN over a segment routing core",
    """
Le label de transport d'un L3VPN peut venir du segment routing au lieu de LDP : c'est le
**node-SID** du PE de sortie. Il suffit d'activer le segment routing dans l'IGP du cœur, avec un
prefix-SID sur l'interface de bouclage de chaque PE ; aucune ligne de la configuration BGP ne
change : le PE d'entrée prend le label de la route vers le prochain saut BGP, quelle que soit son
origine. Le cœur n'a plus besoin de LDP.
""": """
The transport label of an L3VPN can come from segment routing instead of LDP: it is the
**node-SID** of the egress PE. Enabling segment routing in the IGP of the core is enough, with a
prefix-SID on the loopback interface of each PE; not a single line of the BGP configuration
changes: the ingress PE takes the label of the route to the BGP next hop, whatever its origin. The
core no longer needs LDP.
""",
    "Dépannage d'un L3VPN": "Troubleshooting an L3VPN",
    """
Le chemin d'une route d'un site à l'autre, étape par étape :

1. la VRF du PE de départ contient-elle le réseau du site (interface attachée à la VRF, réseau
   connecté ou appris du CE) ? (`ip -br link show master X`, `show ip route vrf X`)
2. la route est-elle exportée en VPNv4, avec un label, le bon RD et la bonne RT ? (`show bgp ipv4
   vpn`, `label vpn export`, `export vpn`)
3. la session VPNv4 est-elle établie **et activée** dans la famille ? (`show bgp ipv4 vpn summary`)
4. le PE d'arrivée l'importe-t-il dans la VRF (RT d'import, `import vpn`) ? (`show bgp vrf X ipv4
   unicast`)
5. a-t-il un LSP vers le prochain saut BGP (label de transport) ? (`show ip route vrf X`,
   `ip route show vrf X` : deux labels)
6. dans l'autre sens, les mêmes questions.

| symptôme | cause probable |
|----------|----------------|
| aucune route dans `show bgp ipv4 vpn summary` | voisin non activé dans la famille VPNv4 |
| le PE reçoit la route VPNv4 mais la VRF ne l'a pas | RT d'import différente de la RT d'export |
| la route du site n'apparaît pas dans la table VPNv4 | pas d'`export vpn`, ou réseau absent de la VRF |
| la route du site y porte `label=3` | pas de `label vpn export` sur le PE qui l'annonce |
| un seul label dans `ip route show vrf X` | si c'est le label VPN, pas de LSP vers le PE de sortie ; si c'est le label de transport, route annoncée avec `label=3` |
""": """
The path of a route from one site to the other, step by step:

1. does the VRF of the source PE contain the network of the site (interface attached to the VRF,
   network connected or learnt from the CE)? (`ip -br link show master X`, `show ip route vrf X`)
2. is the route exported into VPNv4, with a label, the right RD and the right RT? (`show bgp ipv4
   vpn`, `label vpn export`, `export vpn`)
3. is the VPNv4 session established **and activated** in the family? (`show bgp ipv4 vpn summary`)
4. does the destination PE import it into the VRF (import RT, `import vpn`)? (`show bgp vrf X ipv4
   unicast`)
5. does it have an LSP to the BGP next hop (transport label)? (`show ip route vrf X`,
   `ip route show vrf X`: two labels)
6. in the other direction, the same questions.

| symptom | likely cause |
|---------|--------------|
| no route in `show bgp ipv4 vpn summary` | neighbour not activated in the VPNv4 family |
| the PE receives the VPNv4 route but the VRF does not have it | import RT different from the export RT |
| the route of the site does not appear in the VPNv4 table | no `export vpn`, or network missing from the VRF |
| the route of the site has `label=3` there | no `label vpn export` on the PE that announces it |
| a single label in `ip route show vrf X` | if it is the VPN label, no LSP to the egress PE; if it is the transport label, a route announced with `label=3` |
""",
    "Partie 1 : solution (L3VPN)": "Part 1: solution (L3VPN)",
    "Partie 2 : solution (eBGP entre PE et CE)": "Part 2: solution (eBGP between PE and CE)",
    "Partie 3 : solution (extranet)": "Part 3: solution (extranet)",
    "Partie 4 : solution (ingénierie de trafic)": "Part 4: solution (traffic engineering)",
    "Partie 5 : solution (dépannage)": "Part 5: solution (troubleshooting)",
    "Partie 6 : solution (VPN sur segment routing, bonus)": "Part 6: solution (VPN over segment routing, bonus)",
    "`l3_pe1`, `l3_p`, `l3_pe2`, les hôtes `l3_a1`, `l3_a2` (client A), `l3_b1`, `l3_b2` (client B)": "`l3_pe1`, `l3_p`, `l3_pe2`, the hosts `l3_a1`, `l3_a2` (customer A), `l3_b1`, `l3_b2` (customer B)",
    "2 — eBGP entre PE et CE": "2 — eBGP between PE and CE",
    "`ce_pe1`, `ce_p`, `ce_pe2`, les CE `ce_c1` et `ce_c2` (sans terminal)": "`ce_pe1`, `ce_p`, `ce_pe2`, the CEs `ce_c1` and `ce_c2` (no terminal)",
    "`ex_pe1`, `ex_pe2`, les hôtes `ex_a`, `ex_b`, `ex_s`": "`ex_pe1`, `ex_pe2`, the hosts `ex_a`, `ex_b`, `ex_s`",
    "4 — ingénierie de trafic": "4 — traffic engineering",
    "`te_pe1`, `te_r2`, `te_r3`, `te_r4`, `te_pe5`, les hôtes `te_h1`, `te_h5`": "`te_pe1`, `te_r2`, `te_r3`, `te_r4`, `te_pe5`, the hosts `te_h1`, `te_h5`",
    "5 — dépannage": "5 — troubleshooting",
    "`fix_pe1`, `fix_p`, `fix_pe2`, les hôtes `fix_a1`, `fix_a2`": "`fix_pe1`, `fix_p`, `fix_pe2`, the hosts `fix_a1`, `fix_a2`",
    "6 — VPN sur segment routing (bonus)": "6 — VPN over segment routing (bonus)",
    "`sv_pe1`, `sv_p`, `sv_pe2`, les hôtes `sv_a1`, `sv_a2`": "`sv_pe1`, `sv_p`, `sv_pe2`, the hosts `sv_a1`, `sv_a2`",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente les VPN BGP/MPLS et l'ingénierie de trafic avec le
segment routing, et leur mise en œuvre avec Linux et FRR. Le TP suppose connus MPLS, LDP et le
segment routing (TP « MPLS : commutation de labels, LDP et segment routing »).

**Le réseau.** Il est fait de **six sites indépendants**, un par partie. L'opérateur est l'AS
**{pas}** ; chaque site a sa couleur sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh`. Dans chaque site,
  **OSPF fonctionne** entre les routeurs de l'opérateur (interfaces de bouclage annoncées), ainsi
  que **LDP** sur les sites `l3`, `ce`, `ex` et `fix` ; `bgpd` est activé sur les PE et les CE.
- MPLS est activé dans les noyaux des routeurs de l'opérateur (table des labels et entrée MPLS des
  interfaces du cœur).
- Les VRF des sites `ce`, `ex`, `fix` et `sv` existent déjà, avec leur session VPNv4 ; celles du
  site `l3` sont à créer. Les CE `ce_c1` et `ce_c2` (AS **{cas}**) sont configurés et n'ont pas de
  terminal.
- Les fichiers `/etc/hosts` contiennent les noms : `l3_p-eth1` désigne l'adresse de l'interface
  `eth1` de `l3_p`, `l3_pe2-lo` l'adresse de bouclage de `l3_pe2`.

**Plan d'adressage.** Les liens de l'opérateur sont des /30, les réseaux des clients des /24 ; les
clients A et B du site `l3` utilisent **les mêmes préfixes**.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- VRF et RD / RT (RD = RT) : `CUST_A` **{rt_a}** (table 10), `CUST_B` **{rt_b}** (table 20),
  `CUST_C` **{rt_c}** (table 30), `SERVICES` **{rt_s}** (table 40).
- Partie 4 : coûts OSPF {te_costs} ; SRGB 16000 à 23999 ; index des prefix-SID : {te_idx}.
- Partie 6 : index des prefix-SID : {sv_idx}.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`). Les commandes `ip` ne sont pas
  enregistrées : ne redémarrez pas les machines.
- Une session BGP s'établit en quelques secondes ; une route VPN met quelques secondes de plus à
  arriver dans la VRF distante.

**Évaluation.** Chaque évaluation lit vos réponses, les VRF, l'état de BGP (VPNv4, VRF), les tables
des VRF et du noyau, puis envoie des `ping` en comptant les paquets étiquetés reçus par certains
routeurs. Elle dure une quinzaine de secondes.
""": """
Read the **Informations** tab: it presents BGP/MPLS VPNs and traffic engineering with segment
routing, and how they are implemented with Linux and FRR. The lab assumes that you know MPLS, LDP
and segment routing (lab "MPLS: label switching, LDP and segment routing").

**The network.** It is made of **six independent sites**, one per part. The provider is AS
**{pas}**; each site has its own colour in the *Schema* tab:

| part | site | machines |
|------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR): configure them with `vtysh`. In each site, **OSPF is
  running** between the provider's routers (loopback interfaces announced), as well as **LDP** on
  the sites `l3`, `ce`, `ex` and `fix`; `bgpd` is enabled on the PEs and the CEs.
- MPLS is enabled in the kernels of the provider's routers (label table and MPLS input on the core
  interfaces).
- The VRFs of the sites `ce`, `ex`, `fix` and `sv` already exist, with their VPNv4 session; those of
  the site `l3` are yours to create. The CEs `ce_c1` and `ce_c2` (AS **{cas}**) are configured and
  have no terminal.
- The `/etc/hosts` files contain the names: `l3_p-eth1` designates the address of the interface
  `eth1` of `l3_p`, `l3_pe2-lo` the loopback address of `l3_pe2`.

**Addressing plan.** The provider's links are /30s, the customers' networks /24s; customers A and B
of the site `l3` use **the same prefixes**.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

**Values specific to your instance.**

- VRFs and RD / RT (RD = RT): `CUST_A` **{rt_a}** (table 10), `CUST_B` **{rt_b}** (table 20),
  `CUST_C` **{rt_c}** (table 30), `SERVICES` **{rt_s}** (table 40).
- Part 4: OSPF costs {te_costs}; SRGB 16000 to 23999; prefix-SID indexes: {te_idx}.
- Part 6: prefix-SID indexes: {sv_idx}.

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`). The `ip` commands are not saved: do not restart
  the machines.
- A BGP session comes up in a few seconds; a VPN route takes a few more seconds to reach the remote
  VRF.

**Evaluation.** Each evaluation reads your answers, the VRFs, the state of BGP (VPNv4, VRFs), the
tables of the VRFs and of the kernel, then sends `ping`s while counting the labelled packets received
by some routers. It takes about fifteen seconds.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_l3`, `solve_ce`, `solve_ex`, `solve_te`, `solve_fix` et `solve_sv`
(onglet *Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes, attend {wait} s (sessions BGP, routes VPN) puis
remplit tous les formulaires : une évaluation lancée dès son retour donne tous les points, bonus
compris.

Les pannes du site `fix` : RT d'import de `CUST_A` sur `fix_pe2` égale à {wrong} au lieu de
{rt_a}, pas de `label vpn export` dans `CUST_A` sur `fix_pe1` (ses routes sont exportées avec le
label 3 : leur trafic revient à `fix_pe1` sans label, hors de la VRF, et il est jeté),
voisin `fix_pe1` non activé dans la famille VPNv4 sur `fix_pe2`, `eth0` de `fix_pe2` hors de la VRF
`CUST_A`. Sur le site `sv`, sans LDP, la route VPN est installée avec le seul label VPN : `sv_p`
jette les paquets.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_l3`, `solve_ce`, `solve_ex`, `solve_te`, `solve_fix` and `solve_sv` (*Apply
Configuration* tab) apply the solution of a single part and fill in its forms. The state `final`
applies all of them, waits {wait} s (BGP sessions, VPN routes) then fills in all the forms: an
evaluation run as soon as it returns gives all the points, bonus included.

The faults of the site `fix`: import RT of `CUST_A` on `fix_pe2` equal to {wrong} instead of
{rt_a}, no `label vpn export` in `CUST_A` on `fix_pe1` (its routes are exported with label 3: their
traffic comes back to `fix_pe1` without a label, outside the VRF, and is dropped), neighbour
`fix_pe1` not activated in the VPNv4 family on `fix_pe2`, `eth0` of `fix_pe2` outside the VRF
`CUST_A`. On the site `sv`, without LDP, the VPN route is installed with the VPN label alone: `sv_p`
drops the packets.
""",
    "Partie 1 — un L3VPN pour deux clients (site l3)": "Part 1 — an L3VPN for two customers (site l3)",
    "Un L3VPN pour deux clients": "An L3VPN for two customers",
    """
`l3_pe1` et `l3_pe2` sont reliés par `l3_p` ; OSPF et LDP y fonctionnent. Chaque PE a deux
interfaces vers des clients : `eth0` vers le client **A** (`l3_a1`, `l3_a2`), `eth1` vers le client
**B** (`l3_b1`, `l3_b2`). Les deux clients utilisent les mêmes préfixes : `{site1}` pour leur site
1, `{site2}` pour leur site 2 ; les adresses sont déjà en place (sections @@ref:l3vpn@@ à
@@ref:l3vpn-frr@@).

1. Sur chaque PE, créez les VRF `CUST_A` (table 10, `eth0`) et `CUST_B` (table 20, `eth1`).
   Regardez `ip route show vrf CUST_A` : où sont passées les routes connectées ?
2. Établissez la session iBGP entre `l3_pe1` et `l3_pe2`, entre leurs interfaces de bouclage, dans
   la seule famille VPNv4.
3. Dans chaque VRF, exportez les réseaux connectés en VPNv4 et importez ceux de l'autre PE, avec
   le RD et la RT donnés (section @@ref:rd-rt@@).
4. Vérifiez que `l3_a1` joint `l3_a2` et que `l3_b1` joint `l3_b2`, mais que `l3_a1` ne joint pas
   l'adresse de `l3_b2`. Regardez la table VPNv4 (`show bgp ipv4 vpn`), la table de chaque VRF, et
   les labels sur `l3_p` (`tcpdump -nei eth0 mpls`).
""": """
`l3_pe1` and `l3_pe2` are connected through `l3_p`; OSPF and LDP run there. Each PE has two
interfaces towards customers: `eth0` towards customer **A** (`l3_a1`, `l3_a2`), `eth1` towards
customer **B** (`l3_b1`, `l3_b2`). Both customers use the same prefixes: `{site1}` for their site
1, `{site2}` for their site 2; the addresses are already in place (sections @@ref:l3vpn@@ to
@@ref:l3vpn-frr@@).

1. On each PE, create the VRFs `CUST_A` (table 10, `eth0`) and `CUST_B` (table 20, `eth1`).
   Look at `ip route show vrf CUST_A`: where have the connected routes gone?
2. Establish the iBGP session between `l3_pe1` and `l3_pe2`, between their loopback interfaces, in
   the VPNv4 family only.
3. In each VRF, export the connected networks into VPNv4 and import those of the other PE, with the
   given RD and RT (section @@ref:rd-rt@@).
4. Check that `l3_a1` reaches `l3_a2` and that `l3_b1` reaches `l3_b2`, but that `l3_a1` does not
   reach the address of `l3_b2`. Look at the VPNv4 table (`show bgp ipv4 vpn`), the table of each
   VRF, and the labels on `l3_p` (`tcpdump -nei eth0 mpls`).
""",
    """
**Indice 1.** Les trois commandes qui créent une VRF sont dans la section @@ref:vrf-linux@@, le modèle complet de la
configuration de FRR (la session, puis l'instance d'une VRF) dans la section @@ref:l3vpn-frr@@, avec les
commandes de vérification. Les tables, les RD et les RT sont dans la question « Organisation du TP ».
""": """
**Hint 1.** The three commands that create a VRF are in section @@ref:vrf-linux@@, the complete model of the FRR
configuration (the session, then the instance of a VRF) in section @@ref:l3vpn-frr@@, with the commands to
check it. The tables, the RDs and the RTs are in *Organisation of the lab*.
""",
    """
**Indice 2.**

- Créez les VRF dans le noyau **avant** leur instance BGP. Dans l'autre ordre, `show bgp ipv4 vpn` montre
  un RD fait d'une adresse (`192.168…:1`) au lieu du vôtre : `no rd vpn export …`, puis retapez les lignes
  `rd` et `rt`.
- `show bgp ipv4 vpn summary` : un nombre dans `State/PfxRcd`, la session est établie ; `Active`, les PE
  ne se parlent pas (`update-source lo`, ou voisin non activé dans la famille chez l'autre).
- Suivez une route : dans `show bgp ipv4 vpn` du PE qui l'annonce, dans celui de l'autre PE, puis dans
  `ip route show vrf CUST_A` de ce dernier, avec `encap mpls`. L'étape où elle disparaît dit quoi relire.
- Depuis un PE, `ping` ne joint un client que dans sa VRF : `ping -I CUST_A l3_a1`.
""": """
**Hint 2.**

- Create the VRFs in the kernel **before** their BGP instance. In the other order, `show bgp ipv4 vpn`
  shows an RD made of an address (`192.168…:1`) instead of yours: `no rd vpn export …`, then type the lines
  `rd` and `rt` again.
- `show bgp ipv4 vpn summary`: a number in `State/PfxRcd`, the session is established; `Active`, the PEs
  do not talk to each other (`update-source lo`, or neighbour not activated in the family on the other).
- Follow a route: in `show bgp ipv4 vpn` of the PE that announces it, in that of the other PE, then in
  `ip route show vrf CUST_A` of the latter, with `encap mpls`. The step where it disappears says what to
  read again.
- From a PE, `ping` reaches a customer only in its VRF: `ping -I CUST_A l3_a1`.
""",
    """
**Indice 3.** Sur `l3_pe1` et sur `l3_pe2`, dans un terminal :

```
{sh}
```

Puis, sur `l3_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `l3_pe2`, le même bloc, où les deux adresses de bouclage sont échangées : `{lo2}` partout où il y a
`{lo1}`, et l'inverse.
""": """
**Hint 3.** On `l3_pe1` and on `l3_pe2`, in a terminal:

```
{sh}
```

Then, on `l3_pe1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

On `l3_pe2`, the same block, where the two loopback addresses are exchanged: `{lo2}` wherever there is
`{lo1}`, and the reverse.
""",
    """
**Solution.**

{solution}

La table VPNv4 contient deux fois chaque préfixe, sous deux RD. La route du site distant, dans la
VRF, impose deux labels : le label LDP du prochain saut vers l'interface de bouclage de l'autre PE
et le label VPN de la VRF (`encap mpls X/Y`) ; sur `l3_p`, les paquets portent les deux labels.

Évaluation : `l3_vrfs` (4 : un point par VRF et par PE, interface attachée), `l3_vpnv4` (3 : la
session VPNv4), `l3_export` (4 : un point par VRF et par PE dont la route arrive à l'autre PE sous
son RD), `l3_vrf_routes` (4 : un point par VRF et par PE dont le noyau a la route du site distant
avec deux labels), `l3_ping` (4 : 2 par client), `l3_isolation` (2 : `l3_a1` ne joint pas `l3_b2`) ;
`l3_q_stack` (1) ; pour l'enseignant seulement : `l3_q_rd`, `l3_q_rt` (1 chacun).
""": """
**Solution.**

{solution}

The VPNv4 table contains each prefix twice, under two RDs. The route of the remote site, in the
VRF, pushes two labels: the LDP label of the next hop towards the loopback interface of the other PE
and the VPN label of the VRF (`encap mpls X/Y`); on `l3_p`, the packets carry both labels.

Evaluation: `l3_vrfs` (4: one point per VRF and per PE, interface attached), `l3_vpnv4` (3: the
VPNv4 session), `l3_export` (4: one point per VRF and per PE whose route reaches the other PE under
its RD), `l3_vrf_routes` (4: one point per VRF and per PE whose kernel has the route of the remote
site with two labels), `l3_ping` (4: 2 per customer), `l3_isolation` (2: `l3_a1` does not reach
`l3_b2`); `l3_q_stack` (1); for the instructor only: `l3_q_rd`, `l3_q_rt` (1 each).
""",
    "Observations sur le site l3": "Observations on the site l3",
    """
- nombre de labels portés par les paquets de `l3_a1` vers `l3_a2` sur le lien `l3_l1` :
  @@{stack:[0-9]+}@@
- ce qui distingue, dans la table VPNv4, les préfixes identiques des deux clients :
  @@{rd:>le route distinguisher>>>rd|la route target>>>rt|le label VPN>>>label|le prochain saut>>>nexthop}@@
- ce qui décide dans quelle VRF une route VPNv4 est importée :
  @@{rt:>la route target>>>rt|le route distinguisher>>>rd|le label VPN>>>label|le nom de la VRF>>>name}@@
""": """
- number of labels carried by the packets from `l3_a1` to `l3_a2` on the link `l3_l1`:
  @@{stack:[0-9]+}@@
- what distinguishes, in the VPNv4 table, the identical prefixes of the two customers:
  @@{rd:>the route distinguisher>>>rd|the route target>>>rt|the VPN label>>>label|the next hop>>>nexthop}@@
- what decides into which VRF a VPNv4 route is imported:
  @@{rt:>the route target>>>rt|the route distinguisher>>>rd|the VPN label>>>label|the name of the VRF>>>name}@@
""",
    """
**Indice 1.** Le nombre de labels se lit dans `tcpdump -nei eth0 mpls` sur `l3_p`, pendant un `ping` entre les deux
hôtes ; la section @@ref:label-stack@@ l'explique. Les deux autres réponses sont dans la section
@@ref:rd-rt@@, qui dit à quoi sert chacun des deux attributs.
""": """
**Hint 1.** The number of labels is read in `tcpdump -nei eth0 mpls` on `l3_p`, during a `ping` between the two hosts;
section @@ref:label-stack@@ explains it. The two other answers are in section @@ref:rd-rt@@, which says
what each of the two attributes is for.
""",
    """
**Indice 2.**

- Dans `tcpdump`, chaque label a sa parenthèse, `(label …, ttl 63)`. Lisez les demandes (`echo request`) :
  sur ce lien, `l3_p` a déjà retiré un label aux réponses.
- Dans `show bgp ipv4 vpn`, le même préfixe apparaît dans deux blocs : regardez la ligne qui ouvre chacun.
- Pour l'importation, demandez-vous quelle commande de l'instance d'une VRF parle des routes qu'elle
  **reçoit**.
""": """
**Hint 2.**

- In `tcpdump`, each label has its own parenthesis, `(label …, ttl 63)`. Read the requests (`echo
  request`): on this link, `l3_p` has already removed one label from the replies.
- In `show bgp ipv4 vpn`, the same prefix appears in two blocks: look at the line that opens each one.
- For the import, ask yourself which command of the instance of a VRF speaks of the routes that it
  **receives**.
""",
    """
**Indice 3.** Sur `l3_a1`, `ping l3_a2` ; en même temps, sur `l3_p`, comptez les mots `label` d'une ligne `echo
request` :

```
tcpdump -nei eth0 mpls
```

Sur l'un des PE, la table où les deux clients ont le même préfixe, puis les lignes `rd vpn export` et
`rt vpn` de chaque VRF :

```
vtysh -c "show bgp ipv4 vpn"
vtysh -c "show running-config bgpd"
```
""": """
**Hint 3.** On `l3_a1`, `ping l3_a2`; at the same time, on `l3_p`, count the words `label` of an `echo request` line:

```
tcpdump -nei eth0 mpls
```

On one of the PEs, the table where the two customers have the same prefix, then the lines `rd vpn export`
and `rt vpn` of each VRF:

```
vtysh -c "show bgp ipv4 vpn"
vtysh -c "show running-config bgpd"
```
""",
    """
**Solution.** **2** (transport puis VPN) ; le **RD** ; la **RT**.

Évaluation : `l3_q_stack` (1) ; pour l'enseignant seulement : `l3_q_rd`, `l3_q_rt` (1 chacun).
""": """
**Solution.** **2** (transport then VPN); the **RD**; the **RT**.

Evaluation: `l3_q_stack` (1); for the instructor only: `l3_q_rd`, `l3_q_rt` (1 each).
""",
    "VRF des deux clients sur les deux PE": "VRFs of both customers on both PEs",
    "session VPNv4 entre les PE": "VPNv4 session between the PEs",
    "routes des VRF échangées en VPNv4 sous leur RD": "routes of the VRFs exchanged in VPNv4 under their RD",
    "routes du site distant avec deux labels": "routes of the remote site with two labels",
    "chaque client joint son autre site": "each customer reaches its other site",
    "le client A ne joint pas le client B": "customer A does not reach customer B",
    "profondeur de la pile": "depth of the stack",
    "rôle du RD": "role of the RD",
    "rôle de la RT": "role of the RT",
    "Partie 2 — eBGP entre PE et CE (site ce)": "Part 2 — eBGP between PE and CE (site ce)",
    "eBGP entre PE et CE": "eBGP between PE and CE",
    """
Le client C a deux sites : `ce_c1` (réseau `{s1}`) derrière `ce_pe1`, `ce_c2` (réseau `{s2}`)
derrière `ce_pe2`. Les deux CE sont dans l'AS **{cas}** ; chacun annonce son réseau en eBGP à son PE
(déjà configuré de son côté, avec des route-maps qui laissent tout passer). La VRF `CUST_C` et la
session VPNv4 entre les PE sont en place (section @@ref:pe-ce@@).

1. Sur chaque PE, établissez la session eBGP avec son CE dans l'instance BGP de la VRF `CUST_C`,
   avec une politique d'entrée et de sortie qui laisse tout passer.
2. Regardez la table BGP de la VRF, puis la table VPNv4 de l'autre PE. Le réseau du site 1 arrive-t-il
   chez `ce_c2` ? Pourquoi (`show bgp neighbors` sur le PE, *AS path*) ?
3. Corrigez sur les PE, sans toucher aux CE, pour que les deux sites se joignent.
""": """
Customer C has two sites: `ce_c1` (network `{s1}`) behind `ce_pe1`, `ce_c2` (network `{s2}`) behind
`ce_pe2`. Both CEs are in AS **{cas}**; each one announces its network over eBGP to its PE (already
configured on its side, with route-maps that let everything through). The VRF `CUST_C` and the
VPNv4 session between the PEs are in place (section @@ref:pe-ce@@).

1. On each PE, establish the eBGP session with its CE in the BGP instance of the VRF `CUST_C`,
   with an inbound and an outbound policy that let everything through.
2. Look at the BGP table of the VRF, then at the VPNv4 table of the other PE. Does the network of
   site 1 reach `ce_c2`? Why (`show bgp neighbors` on the PE, *AS path*)?
3. Fix it on the PEs, without touching the CEs, so that the two sites reach each other.
""",
    """
**Indice 1.** La section @@ref:pe-ce@@ dit où déclarer le voisin, pourquoi FRR n'échange rien sans politique et quels
sont les deux remèdes quand les sites ont le même AS ; un seul des deux se règle sur le PE. Les adresses
des CE sont sur les lignes `ce_link1` et `ce_link2` du plan d'adressage.
""": """
**Hint 1.** Section @@ref:pe-ce@@ says where to declare the neighbour, why FRR exchanges nothing without a policy and
what the two remedies are when the sites have the same AS; only one of the two is set on the PE. The
addresses of the CEs are on the lines `ce_link1` and `ce_link2` of the addressing plan.
""",
    """
**Indice 2.**

- La session se regarde dans la VRF : `show bgp vrf CUST_C ipv4 unicast summary`. `(Policy)` à la place
  d'un nombre : la session est établie, mais il manque une route-map, en entrée ou en sortie.
- Une route-map nommée mais jamais créée ne laisse pas tout passer : créez-la d'abord, avec `permit 10`.
- La table de la VRF du PE a les deux réseaux, et `ce_c2` n'en a toujours qu'un ? Le PE annonce la route,
  c'est le CE qui la refuse : lisez son *AS path* dans la table du PE, en pensant à l'AS de `ce_c2`.
- Le remède est à poser sur **les deux** PE : chaque PE corrige ce qu'il annonce à son propre CE.
""": """
**Hint 2.**

- The session is looked at in the VRF: `show bgp vrf CUST_C ipv4 unicast summary`. `(Policy)` in place of a
  number: the session is established, but a route-map is missing, inbound or outbound.
- A route-map that is named but never created does not let everything through: create it first, with
  `permit 10`.
- The table of the VRF on the PE has both networks, and `ce_c2` still has only one? The PE announces the
  route, it is the CE that refuses it: read its *AS path* in the table of the PE, with the AS of `ce_c2` in
  mind.
- The remedy is to be set on **both** PEs: each PE corrects what it announces to its own CE.
""",
    """
**Indice 3.** Sur `ce_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `ce_pe2`, le même bloc avec l'adresse de `ce_c2`, `{c2}`, à la place de `{c1}`.
""": """
**Hint 3.** On `ce_pe1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

On `ce_pe2`, the same block with the address of `ce_c2`, `{c2}`, in place of `{c1}`.
""",
    """
**Solution.**

{solution}

Sans `as-override`, la route du site 1 arrive à `ce_c2` avec l'AS path `{pas} {cas}` : `ce_c2` y
voit son propre AS et la rejette. Avec, l'AS path devient `{pas} {pas}`.

Évaluation : `ce_sessions` (6 : 3 par session eBGP établie dans la VRF), `ce_routes` (4 : 2 par CE
qui a la route de l'autre site avec l'AS path `{pas} {pas}`), `ce_ping` (4) ; `ce_q_aspath` (2) ;
pour l'enseignant seulement : `ce_q_loop`, `ce_q_core` (1 chacun).
""": """
**Solution.**

{solution}

Without `as-override`, the route of site 1 reaches `ce_c2` with the AS path `{pas} {cas}`: `ce_c2`
sees its own AS in it and rejects it. With it, the AS path becomes `{pas} {pas}`.

Evaluation: `ce_sessions` (6: 3 per eBGP session established in the VRF), `ce_routes` (4: 2 per CE
that has the route of the other site with the AS path `{pas} {pas}`), `ce_ping` (4); `ce_q_aspath`
(2); for the instructor only: `ce_q_loop`, `ce_q_core` (1 each).
""",
    "Observations sur le site ce": "Observations on the site ce",
    """
- AS path de la route du réseau du site 1 dans la table BGP de `ce_c2` : @@{aspath:[0-9 ]+}@@
- sans correction, `ce_c2` refuse cette route parce que :
  @@{loop:>son propre AS est dans l'AS path>>>own_as|le prochain saut est injoignable>>>nexthop|elle n'a pas de RT>>>no_rt|la session n'a pas de politique>>>policy}@@
- ce que `ce_p` sait des réseaux du client C :
  @@{core:>rien : il ne commute que des labels vers les PE>>>none|il les apprend par OSPF>>>ospf|il les apprend par BGP>>>bgp|il les apprend par LDP>>>ldp}@@
""": """
- AS path of the route to the network of site 1 in the BGP table of `ce_c2`: @@{aspath:[0-9 ]+}@@
- without the fix, `ce_c2` rejects this route because:
  @@{loop:>its own AS is in the AS path>>>own_as|the next hop is unreachable>>>nexthop|it has no RT>>>no_rt|the session has no policy>>>policy}@@
- what `ce_p` knows about the networks of customer C:
  @@{core:>nothing: it only switches labels towards the PEs>>>none|it learns them through OSPF>>>ospf|it learns them through BGP>>>bgp|it learns them through LDP>>>ldp}@@
""",
    """
**Indice 1.** L'AS path et la raison du refus sont dans la section @@ref:pe-ce@@ ; ce que sait le cœur, à la fin de la
section @@ref:l3vpn@@, et sur `ce_p` lui-même (`ip route`, `ip -f mpls route`).
""": """
**Hint 1.** The AS path and the reason of the refusal are in section @@ref:pe-ce@@; what the core knows, at the end of
section @@ref:l3vpn@@, and on `ce_p` itself (`ip route`, `ip -f mpls route`).
""",
    """
**Indice 2.**

- `ce_c2` n'a pas de terminal : son AS path se **calcule**. Dans la table de la VRF de `ce_pe2`, la route
  n'a encore que l'AS du client ; `advertised-routes` la montre aussi avant les changements de l'envoi.
- À l'envoi, il se passe deux choses : le remède de la question précédente, puis ce que tout routeur fait
  de son propre AS quand il annonce une route en eBGP.
- Sur `ce_p`, cherchez les deux réseaux du client C dans la table de routage.
""": """
**Hint 2.**

- `ce_c2` has no terminal: its AS path is **computed**. In the table of the VRF of `ce_pe2`, the route still
  has only the AS of the customer; `advertised-routes` also shows it before the changes made on sending.
- On sending, two things happen: the remedy of the previous question, then what every router does with its
  own AS when it announces a route over eBGP.
- On `ce_p`, look for the two networks of customer C in the routing table.
""",
    """
**Indice 3.**

1. Sur `ce_pe2`, relevez l'AS path de `{s1}` : `vtysh -c "show bgp vrf CUST_C ipv4 unicast"`.
2. Remplacez-y chaque numéro d'AS du client ({cas}) par celui de l'opérateur ({pas}).
3. Ajoutez devant l'AS de `ce_pe2` : c'est ce que reçoit `ce_c2`, les numéros séparés par un espace.

Refaites le calcul sans l'étape 2, puis cherchez dans le résultat ce qui arrête `ce_c2`. Sur `ce_p`,
`{s1}` et `{s2}` sont-ils dans l'une de ces tables ?

```
ip route
ip -f mpls route
```
""": """
**Hint 3.**

1. On `ce_pe2`, note the AS path of `{s1}`: `vtysh -c "show bgp vrf CUST_C ipv4 unicast"`.
2. Replace in it each AS number of the customer ({cas}) with that of the provider ({pas}).
3. Add the AS of `ce_pe2` in front: this is what `ce_c2` receives, the numbers separated by a space.

Do the computation again without step 2, then look in the result for what stops `ce_c2`. On `ce_p`, are
`{s1}` and `{s2}` in one of these tables?

```
ip route
ip -f mpls route
```
""",
    """
**Solution.** **`{aspath}`** ; son propre AS est dans l'AS path ; rien : le cœur est sans BGP.

Évaluation : `ce_q_aspath` (2) ; pour l'enseignant seulement : `ce_q_loop`, `ce_q_core` (1 chacun).
""": """
**Solution.** **`{aspath}`**; its own AS is in the AS path; nothing: the core is BGP-free.

Evaluation: `ce_q_aspath` (2); for the instructor only: `ce_q_loop`, `ce_q_core` (1 each).
""",
    "sessions eBGP PE - CE dans la VRF": "PE - CE eBGP sessions in the VRF",
    "chaque CE a la route de l'autre site": "each CE has the route of the other site",
    "les deux sites du client C se joignent": "the two sites of customer C reach each other",
    "AS path vu par ce_c2": "AS path seen by ce_c2",
    "détection de boucle": "loop detection",
    "cœur sans BGP": "BGP-free core",
    "Partie 3 — un extranet (site ex)": "Part 3 — an extranet (site ex)",
    "Des services partagés entre deux clients": "Services shared between two customers",
    """
Sur `ex_pe1`, la VRF `CUST_A` (l'hôte `ex_a`) et la VRF `CUST_B` (l'hôte `ex_b`) ; sur `ex_pe2`, la
VRF `SERVICES` (le serveur `ex_s`). Chaque VRF exporte et importe pour l'instant sa seule RT :
`CUST_A` **{a}**, `CUST_B` **{b}**, `SERVICES` **{s}** ; personne ne joint personne (section
@@ref:vpn-topologies@@).

1. Modifiez les RT **d'import** pour que `ex_a` et `ex_b` joignent tous deux `ex_s`, sans se
   joindre entre eux. Ne changez ni les RD ni les RT d'export.
2. Regardez la table de chaque VRF. Pourquoi `CUST_A` ne reçoit-elle pas les routes de `CUST_B` par
   l'intermédiaire de `SERVICES` ?
""": """
On `ex_pe1`, the VRF `CUST_A` (the host `ex_a`) and the VRF `CUST_B` (the host `ex_b`); on
`ex_pe2`, the VRF `SERVICES` (the server `ex_s`). For now, each VRF exports and imports only its own
RT: `CUST_A` **{a}**, `CUST_B` **{b}**, `SERVICES` **{s}**; nobody reaches anybody (section
@@ref:vpn-topologies@@).

1. Change the **import** RTs so that `ex_a` and `ex_b` both reach `ex_s`, without reaching each
   other. Change neither the RDs nor the export RTs.
2. Look at the table of each VRF. Why does `CUST_A` not receive the routes of `CUST_B` by way of
   `SERVICES`?
""",
    """
**Indice 1.** Le point « extranet » de la section @@ref:vpn-topologies@@ décrit exactement ce cas ; la forme de `rt vpn
import` avec une liste est dans la section @@ref:l3vpn-frr@@.
""": """
**Hint 1.** The item "extranet" of section @@ref:vpn-topologies@@ describes exactly this case; the form of `rt vpn
import` with a list is in section @@ref:l3vpn-frr@@.
""",
    """
**Indice 2.**

- Un `ping` a besoin de deux routes : celle de la demande et celle de la réponse. `Destination Net
  Unreachable` : la VRF de l'hôte n'a pas la route ; aucune réponse du tout : c'est le retour qui manque.
- `rt vpn import` remplace la liste précédente : donnez toutes les RT sur **une seule** ligne. Deux
  commandes de suite ne gardent que la seconde.
- `ex_a` joint `ex_b` ? L'une des deux VRF des clients importe la RT de l'autre.
""": """
**Hint 2.**

- A `ping` needs two routes: that of the request and that of the reply. `Destination Net Unreachable`: the
  VRF of the host does not have the route; no answer at all: it is the return that is missing.
- `rt vpn import` replaces the previous list: give all the RTs on **a single** line. Two commands in a row
  keep only the second.
- `ex_a` reaches `ex_b`? One of the two VRFs of the customers imports the RT of the other.
""",
    """
**Indice 3.** Pour chacune des trois VRF, sur son PE, dans `vtysh`, entre `configure terminal` et `end` (puis `write`),
avec le nom de la VRF à la place de `VRF` :

```
router bgp {asn} vrf VRF
address-family ipv4 unicast
rt vpn import RTS
exit-address-family
exit
```

`RTS` : la RT de la VRF elle-même, puis la RT d'export de chaque VRF dont elle doit avoir les routes,
séparées par des espaces. `CUST_A` et `CUST_B` (sur `ex_pe1`) doivent avoir la route de `ex_s` ;
`SERVICES` (sur `ex_pe2`) doit avoir celles de `ex_a` et de `ex_b`, pour leur répondre.
""": """
**Hint 3.** For each of the three VRFs, on its PE, in `vtysh`, between `configure terminal` and `end` (then `write`),
with the name of the VRF in place of `VRF`:

```
router bgp {asn} vrf VRF
address-family ipv4 unicast
rt vpn import RTS
exit-address-family
exit
```

`RTS`: the RT of the VRF itself, then the export RT of each VRF whose routes it must have, separated by
spaces. `CUST_A` and `CUST_B` (on `ex_pe1`) must have the route of `ex_s`; `SERVICES` (on `ex_pe2`) must
have those of `ex_a` and of `ex_b`, to answer them.
""",
    """
**Solution.**

{solution}

Une route importée dans une VRF n'est pas ré-exportée : `SERVICES` connaît les deux clients, mais
ne fait pas de pont entre eux.

Évaluation : `ex_routes` (6 : `CUST_A` a `SERVICES`, puis n'a pas `CUST_B` ; de même pour `CUST_B` ;
`SERVICES` a les deux clients), `ex_ping` (6 : `ex_a` et `ex_b` joignent `ex_s`, puis `ex_a` ne joint
pas `ex_b`) ; `ex_q_services`, `ex_q_cust_a` (2 chacun) ; pour l'enseignant seulement :
`ex_q_reexport`, `ex_q_hub` (1 chacun).
""": """
**Solution.**

{solution}

A route imported into a VRF is not re-exported: `SERVICES` knows both customers, but does not
bridge them.

Evaluation: `ex_routes` (6: `CUST_A` has `SERVICES`, then does not have `CUST_B`; likewise for
`CUST_B`; `SERVICES` has both customers), `ex_ping` (6: `ex_a` and `ex_b` reach `ex_s`, then `ex_a`
does not reach `ex_b`); `ex_q_services`, `ex_q_cust_a` (2 each); for the instructor only:
`ex_q_reexport`, `ex_q_hub` (1 each).
""",
    "Les route targets de l'extranet": "The route targets of the extranet",
    """
- RT importées par la VRF `SERVICES` (séparées par des espaces) : @@{services:[0-9: ]+}@@
- RT importées par la VRF `CUST_A` : @@{cust_a:[0-9: ]+}@@
- une route importée dans une VRF est-elle exportée à nouveau vers les autres PE ?
  @@{reexport:>non>>>no|oui, avec la RT de la VRF qui l'importe>>>yes|oui, avec sa RT d'origine>>>origin}@@
- la topologie où tous les sites ne joignent qu'un site central :
  @@{hub:>hub-and-spoke>>>hub|extranet>>>extranet|VPN complet>>>full|VPN de niveau 2>>>l2}@@
""": """
- RTs imported by the VRF `SERVICES` (separated by spaces): @@{services:[0-9: ]+}@@
- RTs imported by the VRF `CUST_A`: @@{cust_a:[0-9: ]+}@@
- is a route imported into a VRF exported again to the other PEs?
  @@{reexport:>no>>>no|yes, with the RT of the VRF that imports it>>>yes|yes, with its original RT>>>origin}@@
- the topology where all the sites reach only a central site:
  @@{hub:>hub-and-spoke>>>hub|extranet>>>extranet|full-mesh VPN>>>full|layer 2 VPN>>>l2}@@
""",
    """
**Indice 1.** Les deux listes sont dans votre configuration : les lignes `rt vpn` de chaque VRF, dans `show
running-config` sur `ex_pe2` et sur `ex_pe1`. Les deux autres réponses sont dans la section
@@ref:vpn-topologies@@ : le point sur l'extranet, puis le suivant.
""": """
**Hint 1.** The two lists are in your configuration: the `rt vpn` lines of each VRF, in `show running-config` on
`ex_pe2` and on `ex_pe1`. The two other answers are in section @@ref:vpn-topologies@@: the item about the
extranet, then the next one.
""",
    """
**Indice 2.**

- Une ligne `rt vpn both X` compte aussi : `X` est importée **et** exportée. N'oubliez pas, dans la liste,
  la RT de la VRF elle-même.
- L'ordre des RT n'a pas d'importance, seul leur ensemble compte.
- Pour la réexportation, regardez `show bgp ipv4 vpn` sur `ex_pe1` : sous le RD de `SERVICES`, y a-t-il
  d'autres réseaux que celui de `ex_s` ?
""": """
**Hint 2.**

- A line `rt vpn both X` counts too: `X` is imported **and** exported. Do not forget, in the list, the RT of
  the VRF itself.
- The order of the RTs does not matter, only the set counts.
- For the export of an imported route, look at `show bgp ipv4 vpn` on `ex_pe1`: under the RD of `SERVICES`,
  are there other networks than that of `ex_s`?
""",
    """
**Indice 3.** Sur `ex_pe2` pour `SERVICES`, sur `ex_pe1` pour `CUST_A` : recopiez toutes les RT de la ligne `rt vpn
import` du bloc `router bgp … vrf …` de la VRF :

```
vtysh -c "show running-config bgpd"
```

Sur `ex_pe1`, tout ce qu'annonce l'autre PE, rangé par RD :

```
vtysh -c "show bgp ipv4 vpn"
```
""": """
**Hint 3.** On `ex_pe2` for `SERVICES`, on `ex_pe1` for `CUST_A`: copy all the RTs of the `rt vpn import` line of the
`router bgp … vrf …` block of the VRF:

```
vtysh -c "show running-config bgpd"
```

On `ex_pe1`, all that the other PE announces, sorted by RD:

```
vtysh -c "show bgp ipv4 vpn"
```
""",
    """
**Solution.** **`{services}`** ; **`{cust_a}`** (dans n'importe quel ordre) ; non ; hub-and-spoke.

Évaluation : `ex_q_services`, `ex_q_cust_a` (2 chacun) ; pour l'enseignant seulement :
`ex_q_reexport`, `ex_q_hub` (1 chacun).
""": """
**Solution.** **`{services}`**; **`{cust_a}`** (in any order); no; hub-and-spoke.

Evaluation: `ex_q_services`, `ex_q_cust_a` (2 each); for the instructor only: `ex_q_reexport`,
`ex_q_hub` (1 each).
""",
    "tables des trois VRF": "tables of the three VRFs",
    "les clients joignent les services, pas l'autre client": "the customers reach the services, not the other customer",
    "RT de SERVICES": "RTs of SERVICES",
    "RT de CUST_A": "RTs of CUST_A",
    "pas de ré-export": "no re-export",
    "hub-and-spoke": "hub-and-spoke",
    "Partie 4 — ingénierie de trafic avec le segment routing (site te)": "Part 4 — traffic engineering with segment routing (site te)",
    "Faire passer le trafic par un routeur choisi": "Steering the traffic through a chosen router",
    """
Le site `te` forme deux chemins entre `te_pe1` (l'hôte `te_h1`) et `te_pe5` (l'hôte `te_h5`) : par
`te_r2`, le plus court, et par `te_r4` puis `te_r3`. OSPF et le segment routing y fonctionnent (coûts
et index dans l'organisation du TP) ; les réseaux des hôtes sont annoncés dans OSPF, sans SID
(section @@ref:sr-te@@).

1. Vérifiez le chemin actuel entre les hôtes (`traceroute`, les tables).
2. Sur `te_pe1`, faites passer le trafic vers le réseau de `te_h5` par **`te_r3`** avec une pile
   de labels : le node-SID de `te_r3`, puis celui de `te_pe5`. Vers quel voisin l'envoyer ? Que se
   passerait-il avec le seul node-SID de `te_pe5` envoyé vers `te_r4` ?
3. Sur `te_pe5`, faites passer le retour vers le réseau de `te_h1` par `te_r3` lui aussi, avec la
   pile la plus courte possible.
4. Vérifiez avec `tcpdump -nei ethX mpls` sur `te_r3` et `te_r2`.
""": """
The site `te` forms two paths between `te_pe1` (the host `te_h1`) and `te_pe5` (the host `te_h5`):
through `te_r2`, the shortest, and through `te_r4` then `te_r3`. OSPF and segment routing run there
(costs and indexes in *Organisation of the lab*); the networks of the hosts are announced in OSPF,
without a SID (section @@ref:sr-te@@).

1. Check the current path between the hosts (`traceroute`, the tables).
2. On `te_pe1`, steer the traffic towards the network of `te_h5` through **`te_r3`** with a label
   stack: the node-SID of `te_r3`, then that of `te_pe5`. To which neighbour should it be sent? What
   would happen with the node-SID of `te_pe5` alone, sent towards `te_r4`?
3. On `te_pe5`, steer the return traffic towards the network of `te_h1` through `te_r3` as well,
   with the shortest possible stack.
4. Check with `tcpdump -nei ethX mpls` on `te_r3` and `te_r2`.
""",
    """
**Indice 1.** La route statique avec une pile de labels est à la fin de la section @@ref:sr-te@@, et la règle sur le
node-SID d'un voisin direct dans sa liste. Les index, les coûts et les adresses des voisins sont dans la
question « Organisation du TP ».
""": """
**Hint 1.** The static route with a label stack is at the end of section @@ref:sr-te@@, and the rule about the node-SID
of a direct neighbour in its list. The indexes, the costs and the addresses of the neighbours are in
*Organisation of the lab*.
""",
    """
**Indice 2.**

- Le voisin à qui envoyer est celui par lequel passe **déjà** le plus court chemin vers `te_r3` :
  `show ip route` sur `te_pe1` le donne.
- Dans FRR, le sommet de la pile s'écrit en premier, les labels sont séparés par `/`.
- La route statique remplace celle d'OSPF sans rien retirer : `show ip route <réseau>` montre les deux,
  `static` (distance 1) étant choisie.
- Une fois les deux sens posés, un `ping` entre les hôtes ne doit plus rien montrer sur `te_r2`, et
  `te_r3` doit recevoir des paquets étiquetés par ses **deux** interfaces.
""": """
**Hint 2.**

- The neighbour to send to is the one through which the shortest path to `te_r3` **already** goes:
  `show ip route` on `te_pe1` gives it.
- In FRR, the top of the stack is written first, the labels are separated by `/`.
- The static route replaces that of OSPF without removing anything: `show ip route <network>` shows both,
  `static` (distance 1) being chosen.
- Once both directions are in place, a `ping` between the hosts must no longer show anything on `te_r2`, and
  `te_r3` must receive labelled packets through its **two** interfaces.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal` (finissez par `end` puis `write`), sur `te_pe1` :

```
ip route {lan5} {r4} label S1/S2
```

et sur `te_pe5` :

```
ip route {lan1} {r3} label S3
```

Remplacez `S1`, `S2` et `S3` par {base} + l'index, donné dans la question « Organisation du TP », de
`te_r3` pour `S1`, de `te_pe5` pour `S2`, de `te_pe1` pour `S3`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal` (finish with `end` then `write`), on `te_pe1`:

```
ip route {lan5} {r4} label S1/S2
```

and on `te_pe5`:

```
ip route {lan1} {r3} label S3
```

Replace `S1`, `S2` and `S3` with {base} + the index, given in *Organisation of the lab*, of `te_r3` for
`S1`, of `te_pe5` for `S2`, of `te_pe1` for `S3`.
""",
    """
**Solution.**

{solution}

Envoyé vers `te_r4` avec le seul node-SID de `te_pe5`, le paquet repartirait par `te_pe1` (le plus
court chemin de `te_r4` vers `te_pe5` passe par `te_pe1` et `te_r2`). Au retour, `te_r3` est voisin
de `te_pe5` : il suffit de lui envoyer le paquet avec le node-SID de `te_pe1` ({back}).

Évaluation : `te_out` (4 : la route de `te_pe1`), `te_back` (4 : la route de `te_pe5`), `te_ping`
(2 : ping entre les hôtes, la route d'aller en place), `te_waypoint` (6 : 3 par sens, des paquets
étiquetés reçus par `te_r3` pendant le ping) ; `te_q_out` (2), `te_q_back`, `te_q_l34` (1 chacun).
""": """
**Solution.**

{solution}

Sent towards `te_r4` with the node-SID of `te_pe5` alone, the packet would go back through `te_pe1`
(the shortest path from `te_r4` to `te_pe5` goes through `te_pe1` and `te_r2`). On the way back,
`te_r3` is a neighbour of `te_pe5`: sending it the packet with the node-SID of `te_pe1` ({back}) is
enough.

Evaluation: `te_out` (4: the route of `te_pe1`), `te_back` (4: the route of `te_pe5`), `te_ping`
(2: ping between the hosts, with the outbound route in place), `te_waypoint` (6: 3 per direction,
labelled packets received by `te_r3` during the ping); `te_q_out` (2), `te_q_back`, `te_q_l34`
(1 each).
""",
    "Les labels du chemin choisi": "The labels of the chosen path",
    """
- pile de labels imposée par `te_pe1` vers le réseau de `te_h5` (sommet d'abord, séparés par
  `/`) : @@{out:[0-9/ ]+}@@
- label imposé par `te_pe5` vers le réseau de `te_h1` : @@{back:[0-9]+}@@
- label des paquets de `te_h1` vers `te_h5` sur le lien `te_l34` : @@{l34:[0-9]+}@@
""": """
- label stack pushed by `te_pe1` towards the network of `te_h5` (top first, separated by
  `/`): @@{out:[0-9/ ]+}@@
- label pushed by `te_pe5` towards the network of `te_h1`: @@{back:[0-9]+}@@
- label of the packets from `te_h1` to `te_h5` on the link `te_l34`: @@{l34:[0-9]+}@@
""",
    """
**Indice 1.** Un label est la base du SRGB plus un index (section @@ref:sr-te@@) ; les index sont dans la question
« Organisation du TP ». Pour vérifier : `encap mpls` dans `ip route` sur `te_pe1` et sur `te_pe5`, et
`tcpdump -nei eth0 mpls` sur `te_r3`, qui est sur le lien `te_l34`.
""": """
**Hint 1.** A label is the base of the SRGB plus an index (section @@ref:sr-te@@); the indexes are in *Organisation of
the lab*. To check: `encap mpls` in `ip route` on `te_pe1` and on `te_pe5`, and `tcpdump -nei eth0 mpls` on
`te_r3`, which is on the link `te_l34`.
""",
    """
**Indice 2.**

- La pile s'écrit comme dans la route : le premier segment d'abord.
- Sur `te_l34`, le paquet est déjà passé par `te_r4`, l'avant-dernier routeur du premier segment :
  demandez-vous ce qu'il a fait du label du sommet.
- Sur ce lien, `tcpdump` montre les deux sens : lisez les paquets qui vont de `te_h1` vers `te_h5`.
""": """
**Hint 2.**

- The stack is written as in the route: the first segment first.
- On `te_l34`, the packet has already gone through `te_r4`, the penultimate router of the first segment: ask
  yourself what it did with the label at the top.
- On this link, `tcpdump` shows both directions: read the packets that go from `te_h1` to `te_h5`.
""",
    """
**Indice 3.** Chaque label vaut {base} + l'index du routeur où finit son segment : pour la pile de `te_pe1`, le
routeur de passage, puis le PE de sortie ; pour `te_pe5`, le PE de l'autre bout. Comparez avec les routes
(`ip route` sur les deux PE), puis, pendant un `ping te_h5` lancé depuis `te_h1`, sur `te_r3` :

```
tcpdump -nei eth0 mpls
```

Lisez une ligne `{h1} > {h5}` : le nombre qui suit `label` est celui du lien `te_l34`.
""": """
**Hint 3.** Each label is {base} + the index of the router where its segment ends: for the stack of `te_pe1`, the
waypoint, then the egress PE; for `te_pe5`, the PE of the other end. Compare with the routes (`ip route` on
the two PEs), then, during a `ping te_h5` run from `te_h1`, on `te_r3`:

```
tcpdump -nei eth0 mpls
```

Read a line `{h1} > {h5}`: the number that follows `label` is that of the link `te_l34`.
""",
    """
**Solution.** **`{out}`** ; **{back}** ; **{l34}** (`te_r4` a retiré le node-SID de `te_r3`, son
voisin : PHP).

Évaluation : `te_q_out` (2), `te_q_back`, `te_q_l34` (1 chacun).
""": """
**Solution.** **`{out}`**; **{back}**; **{l34}** (`te_r4` has popped the node-SID of `te_r3`, its
neighbour: PHP).

Evaluation: `te_q_out` (2), `te_q_back`, `te_q_l34` (1 each).
""",
    "te_pe1 : pile de labels par te_r3": "te_pe1: label stack through te_r3",
    "te_pe5 : retour par te_r3": "te_pe5: return through te_r3",
    "les hôtes se joignent par le chemin choisi": "the hosts reach each other through the chosen path",
    "te_r3 reçoit le trafic dans les deux sens": "te_r3 receives the traffic in both directions",
    "pile de te_pe1": "stack of te_pe1",
    "label de te_pe5": "label of te_pe5",
    "label sur te_l34": "label on te_l34",
    "Partie 5 — dépannage d'un L3VPN (site fix)": "Part 5 — troubleshooting an L3VPN (site fix)",
    "Un L3VPN en panne": "A broken L3VPN",
    """
Le site `fix` est un L3VPN pour un client A : `fix_a1` derrière `fix_pe1`, `fix_a2` derrière
`fix_pe2`, `fix_p` au cœur ; OSPF, LDP, la VRF `CUST_A` (RD et RT {a}) et la session VPNv4 sont
configurés. Pourtant `fix_a1` ne joint pas `fix_a2` : **quatre pannes** ont été glissées dans la
configuration des PE (section @@ref:l3vpn-debug@@).

Trouvez et corrigez chaque panne sans tout reconfigurer : suivez le chemin d'une route d'un site à
l'autre, dans les deux sens.
""": """
The site `fix` is an L3VPN for a customer A: `fix_a1` behind `fix_pe1`, `fix_a2` behind
`fix_pe2`, `fix_p` in the core; OSPF, LDP, the VRF `CUST_A` (RD and RT {a}) and the VPNv4 session
are configured. Yet `fix_a1` does not reach `fix_a2`: **four faults** have been slipped into the
configuration of the PEs (section @@ref:l3vpn-debug@@).

Find and fix each fault without reconfiguring everything: follow the path of a route from one site
to the other, in both directions.
""",
    """
**Indice 1.** La section @@ref:l3vpn-debug@@ suit une route étape par étape et donne la commande de chaque étape ; un PE
sain ressemble au modèle de la section @@ref:l3vpn-frr@@.
""": """
**Hint 1.** Section @@ref:l3vpn-debug@@ follows a route step by step and gives the command of each step; a healthy PE
looks like the model of section @@ref:l3vpn-frr@@.
""",
    """
**Indice 2.** Comparez toujours les deux PE, ligne à ligne, pour chacune de ces commandes :

- `show bgp ipv4 vpn summary` : si l'un dit `Active` et l'autre `No BGP neighbors found`, c'est le second
  qui n'a pas activé son voisin dans cette famille ;
- `ip -br link show master CUST_A` : l'interface du client doit y être sur les deux ;
- `show bgp ipv4 vpn` : sous chaque route, `EC{…}` est sa RT et `label=` son label VPN. Un label de VRF
  n'est jamais plus petit que 16 ;
- `show running-config bgpd` : la RT importée par l'un doit être celle qu'exporte l'autre.

Une panne en cache une autre : recommencez après chaque correction, jusqu'à la route `encap mpls` vers le
site distant dans `ip route show vrf CUST_A`, sur les **deux** PE.
""": """
**Hint 2.** Always compare the two PEs, line by line, for each of these commands:

- `show bgp ipv4 vpn summary`: if one says `Active` and the other `No BGP neighbors found`, it is the second
  that has not activated its neighbour in this family;
- `ip -br link show master CUST_A`: the interface of the customer must be there on both;
- `show bgp ipv4 vpn`: under each route, `EC{…}` is its RT and `label=` its VPN label. The label of a VRF is
  never smaller than 16;
- `show running-config bgpd`: the RT imported by one must be the one that the other exports.

One fault hides another: start again after each fix, up to the `encap mpls` route towards the remote site
in `ip route show vrf CUST_A`, on **both** PEs.
""",
    """
**Indice 3.** Sur `fix_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{pe1}
```

Sur `fix_pe2`, dans un terminal :

```
{sh}
```

puis dans `vtysh`, de la même façon :

```
{pe2}
```
""": """
**Hint 3.** On `fix_pe1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{pe1}
```

On `fix_pe2`, in a terminal:

```
{sh}
```

then in `vtysh`, in the same way:

```
{pe2}
```
""",
    """
**Solution.**

{solution}

Évaluation : `fix_rt` (3 : RT d'import de `fix_pe2`), `fix_label` (3 : label VPN sur `fix_pe1`),
`fix_activate` (3 : session VPNv4 activée et établie sur `fix_pe2`), `fix_interface` (3 : `eth0` de
`fix_pe2` dans la VRF), `fix_ping` (4), `fix_labelled` (2 : `fix_p` reçoit des paquets étiquetés
pendant le ping) ; pour l'enseignant seulement : `fix_q_label`, `fix_q_interface` (1 chacun).
""": """
**Solution.**

{solution}

Evaluation: `fix_rt` (3: import RT of `fix_pe2`), `fix_label` (3: VPN label on `fix_pe1`),
`fix_activate` (3: VPNv4 session activated and established on `fix_pe2`), `fix_interface` (3: `eth0`
of `fix_pe2` in the VRF), `fix_ping` (4), `fix_labelled` (2: `fix_p` receives labelled packets
during the ping); for the instructor only: `fix_q_label`, `fix_q_interface` (1 each).
""",
    "Ce que montraient les pannes": "What the faults showed",
    """
- sans `label vpn export`, FRR :
  @@{label:>n'exporte pas les routes de la VRF>>>not_exported|les exporte avec le label 3>>>implicit|les exporte avec le label de transport>>>transport|les exporte sans RT>>>no_rt}@@
- le réseau d'une interface laissée hors de la VRF est :
  @@{interface:>dans la table principale du PE, que la VRF ignore>>>main_table|dans la VRF, sans label>>>no_label|annoncé en VPNv4 sous le RD 0:0>>>rd_zero|perdu>>>lost}@@
""": """
- without `label vpn export`, FRR:
  @@{label:>does not export the routes of the VRF>>>not_exported|exports them with label 3>>>implicit|exports them with the transport label>>>transport|exports them without an RT>>>no_rt}@@
- the network of an interface left outside the VRF is:
  @@{interface:>in the main table of the PE, which the VRF ignores>>>main_table|in the VRF, without a label>>>no_label|announced in VPNv4 under the RD 0:0>>>rd_zero|lost>>>lost}@@
""",
    """
**Indice 1.** Le rôle de `label vpn export` est dans la liste qui suit le modèle de la section @@ref:l3vpn-frr@@ ; ce
que devient le réseau d'une interface hors de la VRF, à la fin de la section @@ref:vrf-linux@@.
""": """
**Hint 1.** The role of `label vpn export` is in the list that follows the model of section @@ref:l3vpn-frr@@; what
becomes of the network of an interface outside the VRF, at the end of section @@ref:vrf-linux@@.
""",
    """
**Indice 2.**

- Première ligne : dans `show bgp ipv4 vpn`, lisez `label=` sous la route du site de `fix_pe1`, avant et
  après la correction, puis cherchez cette valeur dans le tableau des symptômes (section @@ref:l3vpn-debug@@).
- Seconde ligne : comparez `ip route` et `ip route show vrf CUST_A` sur un PE. Une route connectée est
  toujours dans la table de son interface.
""": """
**Hint 2.**

- First line: in `show bgp ipv4 vpn`, read `label=` under the route of the site of `fix_pe1`, before and
  after the fix, then look for this value in the table of symptoms (section @@ref:l3vpn-debug@@).
- Second line: compare `ip route` and `ip route show vrf CUST_A` on a PE. A connected route is always in the
  table of its interface.
""",
    """
**Indice 3.** Sur `fix_pe2`, sortez l'interface de la VRF un instant, cherchez `{lan}` dans les deux tables, puis
remettez-la :

```
ip link set eth0 nomaster
ip route
ip route show vrf CUST_A
ip link set eth0 master CUST_A
```

Pour le label, sur `fix_pe1` déjà corrigé, retirez la commande un instant, lisez `label=` sous `{lan1}`,
puis remettez-la :

```
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "no label vpn export auto"
vtysh -c "show bgp ipv4 vpn"
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "label vpn export auto"
```
""": """
**Hint 3.** On `fix_pe2`, take the interface out of the VRF for a moment, look for `{lan}` in the two tables, then put
it back:

```
ip link set eth0 nomaster
ip route
ip route show vrf CUST_A
ip link set eth0 master CUST_A
```

For the label, on `fix_pe1` once fixed, remove the command for a moment, read `label=` under `{lan1}`, then
put it back:

```
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "no label vpn export auto"
vtysh -c "show bgp ipv4 vpn"
vtysh -c "configure terminal" -c "router bgp {pas} vrf CUST_A" -c "address-family ipv4 unicast" -c "label vpn export auto"
```
""",
    """
**Solution.** Il les exporte avec le label 3 (*implicit null*) : `fix_pe2` n'impose que le label de
transport, le paquet arrive à `fix_pe1` sans label et il est cherché dans la table principale, qui ne
connaît pas le site ; dans la table principale du PE, que la VRF ignore.

Évaluation, pour l'enseignant seulement : `fix_q_label`, `fix_q_interface` (1 chacun).
""": """
**Solution.** It exports them with label 3 (*implicit null*): `fix_pe2` pushes only the transport
label, the packet reaches `fix_pe1` without a label and is looked up in the main table, which does not
know the site; in the main table of the PE, which the VRF ignores.

Evaluation, for the instructor only: `fix_q_label`, `fix_q_interface` (1 each).
""",
    "RT d'import de fix_pe2": "import RT of fix_pe2",
    "label VPN exporté par fix_pe1": "VPN label exported by fix_pe1",
    "session VPNv4 de fix_pe2": "VPNv4 session of fix_pe2",
    "eth0 de fix_pe2 dans la VRF": "eth0 of fix_pe2 in the VRF",
    "fix_a1 joint fix_a2": "fix_a1 reaches fix_a2",
    "trafic étiqueté dans le cœur": "labelled traffic in the core",
    "routes sans label VPN": "routes without a VPN label",
    "interface hors de la VRF": "interface outside the VRF",
    "Partie 6 — un VPN sur segment routing (site sv, bonus)": "Part 6 — a VPN over segment routing (site sv, bonus)",
    "Un VPN sur un cœur segment routing (bonus)": "A VPN over a segment routing core (bonus)",
    """
Le site `sv` est un L3VPN déjà configuré (`sv_a1` derrière `sv_pe1`, `sv_a2` derrière `sv_pe2`,
`sv_p` au cœur, VRF `CUST_A`, session VPNv4), mais son cœur n'a **pas de LDP** : `sv_a1` ne joint
pas `sv_a2` (section @@ref:vpn-over-sr@@).

1. Regardez la route de `sv_a2` dans la VRF de `sv_pe1` (`ip route show vrf CUST_A`) : combien de
   labels ? Que fait `sv_p` du paquet ?
2. Activez le segment routing dans OSPF sur les trois routeurs (SRGB 16000 à 23999, index donnés
   dans l'organisation du TP), sans toucher à BGP. Regardez à nouveau la route.
""": """
The site `sv` is an L3VPN that is already configured (`sv_a1` behind `sv_pe1`, `sv_a2` behind
`sv_pe2`, `sv_p` in the core, VRF `CUST_A`, VPNv4 session), but its core has **no LDP**: `sv_a1`
does not reach `sv_a2` (section @@ref:vpn-over-sr@@).

1. Look at the route to `sv_a2` in the VRF of `sv_pe1` (`ip route show vrf CUST_A`): how many
   labels? What does `sv_p` do with the packet?
2. Enable segment routing in OSPF on the three routers (SRGB 16000 to 23999, indexes given in
   *Organisation of the lab*), without touching BGP. Look at the route again.
""",
    """
**Indice 1.** La section @@ref:vpn-over-sr@@ dit ce qui manque au cœur, la section @@ref:label-stack@@ ce que devient un
paquet sans label de transport. Un modèle de la configuration : `show running-config ospfd` sur un routeur
du site `te`, où le segment routing fonctionne déjà.
""": """
**Hint 1.** Section @@ref:vpn-over-sr@@ says what the core lacks, section @@ref:label-stack@@ what becomes of a packet
without a transport label. A model of the configuration: `show running-config ospfd` on a router of the
site `te`, where segment routing already works.
""",
    """
**Indice 2.**

- `ip stats show dev eth0 group afstats subgroup mpls` sur `sv_p`, pendant un `ping` de `sv_a1` : la
  colonne `noroute` compte les paquets dont il ne connaît pas le label.
- L'ordre compte : `% OSPF SR is not turned on` veut dire que `segment-routing prefix` est venu avant
  `segment-routing on`. `capability opaque` est nécessaire sur les **trois** routeurs.
- Laissez une vingtaine de secondes à OSPF, puis regardez à nouveau la route de la VRF : un label s'est
  ajouté devant celui du VPN.
""": """
**Hint 2.**

- `ip stats show dev eth0 group afstats subgroup mpls` on `sv_p`, during a `ping` from `sv_a1`: the `noroute`
  column counts the packets whose label it does not know.
- The order matters: `% OSPF SR is not turned on` means that `segment-routing prefix` came before
  `segment-routing on`. `capability opaque` is needed on the **three** routers.
- Leave OSPF about twenty seconds, then look at the route of the VRF again: a label has been added in front
  of that of the VPN.
""",
    """
**Indice 3.** Sur `sv_pe1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Le même bloc sur les deux autres routeurs, où une seule ligne change :

| routeur | sa ligne `segment-routing prefix` |
|---------|-----------------------------------|
| `sv_p` | `{p}` |
| `sv_pe2` | `{pe2}` |
""": """
**Hint 3.** On `sv_pe1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

The same block on the two other routers, where a single line changes:

| router | its `segment-routing prefix` line |
|--------|-----------------------------------|
| `sv_p` | `{p}` |
| `sv_pe2` | `{pe2}` |
""",
    """
**Solution.**

{solution}

Avant : la route impose le seul label VPN, que `sv_p` ne connaît pas (il jette le paquet). Après :
deux labels, le node-SID de `sv_pe2` ({sid}) au sommet.

Évaluation (bonus) : `sv_sr` (2 : segment routing sur les trois routeurs, avec les index donnés),
`sv_stack` (2 : deux labels, le node-SID de `sv_pe2` au sommet), `sv_ping` (2).
""": """
**Solution.**

{solution}

Before: the route pushes the VPN label alone, which `sv_p` does not know (it drops the packet).
After: two labels, with the node-SID of `sv_pe2` ({sid}) on top.

Evaluation (bonus): `sv_sr` (2: segment routing on the three routers, with the given indexes),
`sv_stack` (2: two labels, the node-SID of `sv_pe2` on top), `sv_ping` (2).
""",
    "segment routing dans le cœur": "segment routing in the core",
    "label de transport du segment routing": "segment routing transport label",
    "sv_a1 joint sv_a2": "sv_a1 reaches sv_a2",
}}
