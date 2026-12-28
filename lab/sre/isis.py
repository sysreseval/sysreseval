"""IS-IS lab with FRR (isisd): the protocol, levels and areas, broadcast networks, authentication.

IPv4 only.  Five independent sites, one per part, and a bonus site (completing a part gives all its
points whatever the others); 100 points and 6 of bonus:

- ``bas`` (part 1, 22 points): a square of four routers; ``bas_r1`` and ``bas_r2`` run IS-IS
  (level 2, one area), the students configure ``bas_r3`` and ``bas_r4`` (NET built from the
  loopback, point-to-point links, passive interfaces) and observe the protocol.  Graded: the
  adjacencies of ``bas_r3`` and ``bas_r4`` (2 + 2), their NETs (2), level 2 only (1), the
  point-to-point links (2), the passive interfaces (1), their loopbacks in the routes of ``bas_r1``
  (1), ``bas_h1`` and ``bas_h4`` reaching each other (3), the two equal-cost paths of ``bas_r2``
  (2), the observations form (6);
- ``lvl`` (part 2, 24): a line of five routers across three areas; the students configure
  ``lvl_r1`` (level 1) and ``lvl_r2`` (level 1-2, circuit types, the area summary announced in
  level 2) and observe the ATT bit and the default route.  Graded: type and NET of ``lvl_r1`` and
  ``lvl_r2`` (2 + 2), the level 1 and level 2 adjacencies seen from both sides (2 + 2), the circuit
  types (2), the summary in the routes of ``lvl_r3`` (2), the default route of ``lvl_r1`` (3) and no
  route of another area there (1), ``lvl_h1`` and ``lvl_h5`` reaching each other (3), the form (5);
- ``lan`` (part 3, 20): three routers on a broadcast network and a fourth one behind; the students
  make ``lan_r3`` the DIS, change a metric (wide metrics) and put ``lan_r1`` in overload.  Graded:
  ``lan_r3`` DIS (3) with its priority (2), the metric at both ends (2), the paths of ``lan_r1`` and
  ``lan_r2`` to ``lan_lan4`` (2 + 2), the OL bit of ``lan_r1`` in the database of ``lan_r2`` (3)
  with its loopback still reachable (1), the form (5);
- ``auth`` (part 4, 12): ``auth_r2`` (no terminal) signs its hellos and its level 2 LSPs; the
  students configure the passwords on ``auth_r1``.  Graded: the adjacency seen by ``auth_r2`` (4),
  the route of ``auth_r2`` to ``auth_lan1`` (3: the LSPs of ``auth_r1`` accepted), both passwords
  in md5 on ``auth_r1`` (2), the ping (1), the form (2);
- ``fix`` (part 5, 22): a line of four routers shipped with four faults (areas of a level 1
  adjacency, network types, MTU, overload bit left set).  Graded: each adjacency seen from both
  sides (3 × 4), the LSP of ``fix_r3`` without the OL bit (3), the ping (3), the causes form (4);
- ``ext`` (bonus, 6): ``ext_r1`` redistributes its static routes and a default route.  Graded: the
  IS-IS routes of ``ext_r2`` to 203.0.113.0/24 and 0.0.0.0/0 (2 + 2), ``ext_h2`` reaching
  ``internet`` (2).

Grading reads the text of ``show isis neighbor detail`` (the json form loses adjacencies of
broadcast circuits) and the json of the interfaces and of the database (lib/frr.py), the running
configuration, the kernel routes and real pings.  A form answer picked from a list counts in the
instructor's evaluation only (``CHOICE_SCOPE``); typed answers count in both.  The states
``solve_part1`` … ``solve_part5`` and ``solve_bonus`` apply the reference solution of one part (grade
parts ``part1`` … ``part5``, ``bonus``) and fill its form, ``final`` all of them; each waits
``CONVERGE_WAIT`` s for the LSPs.

Save / restore: the work is the running configuration of FRR and, on the fix site, an MTU.  ``save()``
writes the running configuration of every router to /etc/frr/frr.conf (``write``) and records the MTUs
of its interfaces; ``restore()`` sets the addresses of the start again, then the recorded MTUs, and
starts FRR, which reads the saved configuration.  IS-IS converges again within ``CONVERGE_WAIT`` s.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Dict, List

import utils
from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward
from ping import eval_ping
from state_helpers import restore_network_state, save_network_state
from frr import (
    get_frr_running_config, get_isis_database, get_isis_interfaces, get_isis_neighbors, get_kernel_routes,
    is_isis_protocol, isis_adjacency_levels, isis_adjacency_up, isis_lsps_of, isis_system_id_from_ipv4,
    normalize_system_id, parse_frr_config, parse_isis_net,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("IS-IS : routage dynamique", en="IS-IS: dynamic routing", de="IS-IS: dynamisches Routing")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False
# no save_key: the Data holds addresses, areas and the two passwords students are given anyway
allow_save_restore = True

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------

ISIS_NAME = "CORE"

# Router interfaces in ethN order: the network of each.
ROUTER_IFACES = {
    'bas_r1': ['bas_lan1', 'bas_l12', 'bas_l14'],
    'bas_r2': ['bas_l12', 'bas_l23'],
    'bas_r3': ['bas_l23', 'bas_l34'],
    'bas_r4': ['bas_lan4', 'bas_l34', 'bas_l14'],
    'lvl_r1': ['lvl_lan1', 'lvl_l12'],
    'lvl_r2': ['lvl_l12', 'lvl_l23'],
    'lvl_r3': ['lvl_l23', 'lvl_l34'],
    'lvl_r4': ['lvl_l34', 'lvl_l45'],
    'lvl_r5': ['lvl_lan5', 'lvl_l45'],
    'lan_r1': ['lan_seg', 'lan_l14'],
    'lan_r2': ['lan_lan2', 'lan_seg'],
    'lan_r3': ['lan_seg', 'lan_l34'],
    'lan_r4': ['lan_lan4', 'lan_l14', 'lan_l34'],
    'auth_r1': ['auth_lan1', 'auth_l12'],
    'auth_r2': ['auth_lan2', 'auth_l12'],
    'fix_r1': ['fix_lan1', 'fix_l12'],
    'fix_r2': ['fix_l12', 'fix_l23'],
    'fix_r3': ['fix_l23', 'fix_l34'],
    'fix_r4': ['fix_lan4', 'fix_l34'],
    'ext_r1': ['ext_wan', 'ext_l12'],
    'ext_r2': ['ext_lan2', 'ext_l12'],
}
# Hosts (one interface, eth0): their network and the router of their default route
HOSTS = {
    'bas_h1': ('bas_lan1', 'bas_r1'),
    'bas_h4': ('bas_lan4', 'bas_r4'),
    'lvl_h1': ('lvl_lan1', 'lvl_r1'),
    'lvl_h5': ('lvl_lan5', 'lvl_r5'),
    'lan_h2': ('lan_lan2', 'lan_r2'),
    'lan_h4': ('lan_lan4', 'lan_r4'),
    'auth_h1': ('auth_lan1', 'auth_r1'),
    'auth_h2': ('auth_lan2', 'auth_r2'),
    'fix_h1': ('fix_lan1', 'fix_r1'),
    'fix_h4': ('fix_lan4', 'fix_r4'),
    'ext_h2': ('ext_lan2', 'ext_r2'),
}
# the operator's router of the external networks (bonus site): one interface on ext_wan
ISP = 'ext_isp'
# point-to-point links (/30): the first machine gets .1, the second .2
LINKS = {
    'bas_l12': ('bas_r1', 'bas_r2'), 'bas_l23': ('bas_r2', 'bas_r3'), 'bas_l34': ('bas_r3', 'bas_r4'),
    'bas_l14': ('bas_r1', 'bas_r4'),
    'lvl_l12': ('lvl_r1', 'lvl_r2'), 'lvl_l23': ('lvl_r2', 'lvl_r3'), 'lvl_l34': ('lvl_r3', 'lvl_r4'),
    'lvl_l45': ('lvl_r4', 'lvl_r5'),
    'lan_l14': ('lan_r1', 'lan_r4'), 'lan_l34': ('lan_r3', 'lan_r4'),
    'auth_l12': ('auth_r1', 'auth_r2'),
    'fix_l12': ('fix_r1', 'fix_r2'), 'fix_l23': ('fix_r2', 'fix_r3'), 'fix_l34': ('fix_r3', 'fix_r4'),
    'ext_l12': ('ext_r1', 'ext_r2'), 'ext_wan': ('ext_r1', ISP),
}
# broadcast networks (/24): host networks, and lan_seg where three routers meet
LANS = ['bas_lan1', 'bas_lan4', 'lvl_lan1', 'lvl_lan5', 'lan_seg', 'lan_lan2', 'lan_lan4', 'auth_lan1',
        'auth_lan2', 'fix_lan1', 'fix_lan4', 'ext_lan2']
ROUTER_LAN = 'lan_seg'
# routers configured by the lab, without terminal
OPERATORS = ('auth_r2', ISP)

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_r] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
_TOPOLOGY['ext_wan'][ISP] = 0
MACHINES = list(ROUTER_IFACES) + list(HOSTS) + [ISP]

SITE_COLORS = {'bas': 'lightblue', 'lvl': 'palegreen', 'lan': 'khaki', 'auth': 'plum', 'fix': 'lightsalmon',
               'ext': 'lightgrey'}

# ---------------------------------------------------------------------------
# addressing: one /16 of 10.0.0.0/8 per instance; site s uses the third octets 16s to 16s + 15:
# 16s = the /30 links (link k: offset 4k), 16s + 1 + j = broadcast network j, 16s + 15 = loopbacks
# ---------------------------------------------------------------------------

SITE_NUMBER = {'bas': 1, 'lvl': 2, 'lan': 3, 'auth': 4, 'fix': 5, 'ext': 6}
LOOPBACK_OCTET = 15
# the lvl site puts each level 1 area in its own /22 (third octets 16s + 4 to 16s + 7 for area A,
# 16s + 8 to 16s + 11 for area C: a link, the host network, the loopbacks), so that its L1/L2
# router can announce it in level 2 as one summary
LVL_AREA_BLOCKS = {'a': 4, 'c': 8}
LVL_AREA_MEMBERS = {'a': ('lvl_l12', 'lvl_lan1', ('lvl_r1', 'lvl_r2')),
                    'c': ('lvl_l45', 'lvl_lan5', ('lvl_r4', 'lvl_r5'))}

EXT_PUBLIC = IPv4Network("203.0.113.0/24")     # the "Internet" of the bonus site (TEST-NET-3)
EXT_SERVER = IPv4Address("203.0.113.1")
LAN_R1_PRIORITY = 80             # given priority of lan_r1 on lan_seg: it is the DIS at start
FIX_MTU = 1400                   # the MTU of fix_r4's link to fix_r3 (a fault)
# the reference states wait for the LSPs: FRR regenerates an LSP at most every 30 s
CONVERGE_WAIT = 35
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP : isisd activé
# (zebra, mgmtd, staticd et watchfrr démarrent toujours)
bgpd=no
ospfd=no
ospf6d=no
ripd=no
ripngd=no
isisd=yes
pimd=no
pim6d=no
ldpd=no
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
    """Name of the interface of *router* on *net* (``eth1``)."""
    return f"eth{ROUTER_IFACES[router].index(net)}"


def router_number(router: str) -> int:
    return int(router.rsplit('_r', 1)[1])


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    bas_area: str = ""         # part 1: area of the bas site
    lvl_area_a: str = ""       # part 2: area of lvl_r1 and lvl_r2
    lvl_area_b: str = ""       # part 2: area of lvl_r3 (level 2 only)
    lvl_area_c: str = ""       # part 2: area of lvl_r4 and lvl_r5
    lan_area: str = ""         # part 3
    lan_priority: int = 0      # part 3: priority to give lan_r3 on lan_seg
    lan_metric: int = 0        # part 3: metric of lan_l14 (> 63: wide metrics)
    auth_area: str = ""        # part 4
    auth_hello_key: str = ""   # part 4: hello password (md5) of auth_l12
    auth_domain_key: str = ""  # part 4: domain password (md5)
    fix_area: str = ""         # part 5: the area of the fix site
    fix_wrong_area: str = ""   # part 5: the area configured on fix_r1 (a fault)
    ext_area: str = ""         # bonus

    @classmethod
    def generate(cls):
        data = cls()
        # never 49.0001, the area of the course's examples
        areas = [f"49.{n:04d}" for n in random.sample(range(2, 10000), 9)]
        (data.bas_area, data.lvl_area_a, data.lvl_area_b, data.lvl_area_c, data.lan_area, data.auth_area,
         data.fix_area, data.fix_wrong_area, data.ext_area) = areas
        data.lan_priority = random.randint(90, 126)
        data.lan_metric = random.randint(100, 900)
        data.auth_hello_key = utils.random_password(10)
        data.auth_domain_key = utils.random_password(10)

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
        loopbacks = {}
        for area, offset in LVL_AREA_BLOCKS.items():
            third = 16 * SITE_NUMBER['lvl'] + offset
            link, lan, routers = LVL_AREA_MEMBERS[area]
            setattr(data.nets, f"lvl_area_{area}_block", _subnet(data.nets.instance, third, 22))
            setattr(data.nets, link, _subnet(data.nets.instance, third, 30))
            setattr(data.nets, lan, _subnet(data.nets.instance, third + 1))
            for router in routers:
                loopbacks[router] = _subnet(data.nets.instance, third + 2)
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for net in LANS:
            network = getattr(data.nets, net)
            routers = [r for r, nets in ROUTER_IFACES.items() if net in nets]
            for k, router in enumerate(routers):
                setattr(data.ips, f"{router}_{net}", IPv4Interface((int(network.network_address) + 1 + k, 24)))
        for host, (net, _gw) in HOSTS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, host, IPv4Interface((int(network.network_address) + random.randint(10, 250), 24)))
        for router in ROUTER_IFACES:
            block = loopbacks.get(router) or getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo",
                    IPv4Interface((int(block.network_address) + router_number(router), 32)))
        return data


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
    # a network that joins two machines is a cable (each end sees the other one go down):
    # all of them but lan_seg (three routers)
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY if net != 'lan_seg'}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTER_IFACES.items():
            self.net_config[r] = [([getattr(d.ips, f"{r}_{net}")], []) for net in nets]
        for h, (net, gw) in HOSTS.items():
            self.net_config[h] = [([getattr(d.ips, h)], [(default, self.addr(gw, net))])]
        # the operator only knows the instance's networks behind ext_r1
        self.net_config[ISP] = [([getattr(d.ips, f"{ISP}_ext_wan")],
                                 [(d.nets.instance, self.addr('ext_r1', 'ext_wan'))])]

        # /etc/hosts: every router interface gets rX-ethN, the first one also rX; loopbacks rX-lo
        lines = []
        for r, nets in ROUTER_IFACES.items():
            for i, net in enumerate(nets):
                names = f"{r}-eth{i}" if i else f"{r}\t{r}-eth{i}"
                lines.append(f"{self.addr(r, net)}\t{names}")
            lines.append(f"{self.lo(r)}\t{r}-lo")
        for h in HOSTS:
            lines.append(f"{getattr(d.ips, h).ip}\t{h}")
        lines.append(f"{EXT_SERVER}\tinternet")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses and names -------------------------------------------------------

    def addr(self, machine: str, net: str) -> IPv4Address:
        """Address (without prefix) of *machine* on *net*."""
        return getattr(self.data.ips, f"{machine}_{net}").ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def sysid(self, router: str) -> str:
        """The system-id of *router*, made from its loopback address."""
        return isis_system_id_from_ipv4(self.lo(router))

    def net_title(self, router: str, area: str) -> str:
        """The NET of *router* in *area*."""
        return f"{area}.{self.sysid(router)}.00"

    def area_of(self, router: str) -> str:
        """The area of *router* in the reference solution."""
        d = self.data
        site = site_of(router)
        if site == 'lvl':
            return {1: d.lvl_area_a, 2: d.lvl_area_a, 3: d.lvl_area_b}.get(router_number(router), d.lvl_area_c)
        return getattr(d, f"{site}_area")

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Principe d'IS-IS"), tag="principle")
            + tr("""
**IS-IS** (*Intermediate System to Intermediate System*, norme ISO/IEC 10589, étendue à IP par la
RFC 1195) est, comme OSPF, un protocole de routage **intérieur** (IGP) à **état de liens** : chaque
routeur décrit ses voisins et ses préfixes dans des **LSP** (*Link State PDU*), les LSP sont
**inondées** à tous les routeurs, chacun possède la même base de données (LSDB) et calcule ses
routes avec l'algorithme de **Dijkstra** (SPF). Le vocabulaire vient de l'OSI : un routeur est un
**IS** (*Intermediate System*), un hôte un **ES** (*End System*), un paquet une **PDU**.

Deux particularités le distinguent d'OSPF :

- IS-IS **n'est pas transporté par IP** : ses PDU sont posées directement dans des trames Ethernet
  (encapsulation LLC 802.2, SAP `0xFE`, premier octet de la PDU `0x83`), envoyées à des adresses
  MAC multicast. Un routeur IS-IS n'a pas besoin d'adresse IP pour trouver ses voisins, et une
  machine d'un autre réseau ne peut pas lui envoyer de PDU ;
- ses PDU sont des listes de **TLV** (*Type, Length, Value*) : ajouter une fonction (IPv6,
  métriques larges, segment routing…) consiste à définir un TLV, que les routeurs plus anciens
  ignorent. IS-IS n'a pas eu besoin d'une nouvelle version pour IPv6.

Il est très utilisé par les opérateurs (cœurs de réseau, avec MPLS) et dans les centres de données.

| | OSPF (v2) | IS-IS |
|---|---|---|
| transport | IP, protocole 89 | trames de niveau 2 (LLC) |
| identifiant | router-id (32 bits) | system-id (48 bits), dans le NET |
| hiérarchie | aires autour de l'aire 0, ABR à cheval sur deux aires | niveaux 1 et 2, frontière des aires sur les liens |
| réseau à diffusion | DR et BDR, élection non préemptive | DIS, élection préemptive, sans secours |
| métrique par défaut | référence ÷ bande passante | 10 sur toutes les interfaces |
| extensions | nouveaux types de LSA, OSPFv3 pour IPv6 | nouveaux TLV, même protocole pour IPv6 |
| temporisateurs | identiques aux deux extrémités | chacun annonce le délai qu'il impose |
""")
            + info_subtitle(tr("Adresses : le NET"), tag="net")
            + tr("""
Un routeur IS-IS est identifié par son **NET** (*Network Entity Title*), une adresse OSI (NSAP)
écrite en hexadécimal par groupes séparés de points :

```
49.0001.1920.0000.2012.00
\\_____/ \\____________/ \\/
  aire     system-id   NSEL
```

- **l'aire** (*area address*, 1 à 13 octets) : ici `49.0001`. Son premier octet est l'**AFI** ;
  `49` désigne des adresses **privées** (l'équivalent de la RFC 1918), utilisées par presque tous
  les réseaux IS-IS ;
- **le system-id** (6 octets) : l'identifiant **unique** du routeur dans le domaine, l'équivalent
  du router-id d'OSPF ;
- **le NSEL** (1 octet) : toujours `00` pour un routeur.

Une convention répandue fabrique le system-id à partir de l'adresse de l'interface de bouclage :
chaque octet est écrit sur trois chiffres décimaux, puis les douze chiffres sont regroupés par
quatre : `192.0.2.12` → `192.000.002.012` → `1920.0000.2012`.

Un routeur peut avoir jusqu'à trois NET, avec le même system-id et des aires différentes (pour
renuméroter ou fusionner des aires sans coupure). Les commandes de FRR affichent les routeurs par
leur nom (TLV *dynamic hostname*) quand ils l'annoncent, sinon par leur system-id.
""")
            + info_subtitle(tr("PDU, TLV et inondation"), tag="pdus")
            + tr("""
| PDU | rôle |
|-----|------|
| **IIH** (*IS-IS Hello*) | découverte des voisins et maintien des adjacences : sur un réseau à diffusion un type par niveau (L1, L2), sur un lien point à point un seul |
| **LSP** (*Link State PDU*) | description d'un routeur : ses voisins avec la métrique, ses préfixes, ses aires, son nom… Identifiée par son **LSP-ID** : `system-id.pseudo-nœud-fragment`, par exemple `1920.0000.2012.00-00` |
| **CSNP** (*Complete Sequence Numbers PDU*) | la liste de toutes les LSP connues (identifiant, numéro de séquence), pour comparer les bases |
| **PSNP** (*Partial SNP*) | demande d'une LSP manquante, ou accusé de réception d'une LSP sur un lien point à point |

Une LSP porte un numéro de séquence (la plus récente l'emporte) et une durée de vie restante
(1200 s au plus) ; son auteur la rafraîchit avant qu'elle n'expire, et la régénère quand quelque
chose change (FRR attend jusqu'à 30 s entre deux générations d'une même LSP : un nouveau préfixe
peut mettre ce temps à apparaître chez les voisins). `show isis database` affiche la base :
la colonne `ATT/P/OL` donne trois bits de la LSP (sections @@ref:att@@ et @@ref:overload@@).

| TLV | contenu |
|-----|---------|
| 1 | adresses d'aire |
| 10 | authentification |
| 22 | voisins IS avec leur métrique (*extended IS reachability*) |
| 129 | protocoles supportés (NLPID : `0xCC` pour IPv4, `0x8E` pour IPv6) |
| 132 | adresses IPv4 de l'interface |
| 135 | préfixes IPv4 avec leur métrique (*extended IP reachability*) |
| 137 | nom du routeur (*dynamic hostname*) |
| 240 | état de l'adjacence sur un lien point à point (*three-way handshake*) |
""")
            + info_subtitle(tr("Adjacences"), tag="adjacency")
            + tr("""
Chaque interface où IS-IS est actif envoie des **IIH** à une adresse MAC multicast :
`01:80:c2:00:00:14` (IIH de niveau 1 sur un réseau à diffusion), `01:80:c2:00:00:15` (niveau 2),
`09:00:2b:00:00:05` (lien point à point). Deux routeurs forment une **adjacence** quand leurs IIH
sont compatibles : niveaux compatibles, une aire commune pour le niveau 1, même type de réseau,
même authentification, et des IIH qui passent. Sur un lien point à point, l'état passe de `Down` à
`Initializing` (j'entends le voisin) puis `Up` (il m'entend aussi).

### @@sec:timers@@ Temporisateurs

FRR envoie un IIH toutes les **3 s** (`isis hello-interval`) et déclare un voisin mort au bout de
`hello-interval × hello-multiplier` = 3 × 10 = **30 s** sans IIH. Ce délai (*holding time*) est
annoncé dans chaque IIH : c'est le voisin qui l'impose, et les deux extrémités n'ont pas besoin des
mêmes réglages (au contraire d'OSPF). `show isis neighbor` affiche le temps restant.

### @@sec:padding@@ Remplissage des IIH

IS-IS remplit ses IIH jusqu'à la MTU de l'interface (*hello padding* : avec une MTU de 1500, des
trames de 1500 octets). Une interface dont la MTU est plus petite jette ces trames : le routeur qui
a la petite MTU ne voit pas son voisin. Un écart de MTU est ainsi détecté dès la formation de
l'adjacence, avant qu'il ne coupe le trafic. Il apparaît **d'un seul côté** : le routeur qui a la
grande MTU reçoit les IIH (plus petites) de son voisin et l'affiche `Initializing` (ou le garde
`Up` si l'adjacence existait quand la MTU a changé), l'autre ne voit rien. Vérifiez toujours une
adjacence des deux côtés.
""")
            + info_subtitle(tr("FRR et vtysh"), tag="frr")
            + tr("""
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` installe dans le noyau
les routes choisies, `isisd` est le démon d'IS-IS (activé dans `/etc/frr/daemons` sur les routeurs
du TP). On le configure avec **`vtysh`**. La forme générale d'une configuration IS-IS :

```
router isis <nom>                        # le processus IS-IS
 net <aire>.<system-id>.00               # le NET du routeur
 is-type level-1 | level-1-2 | level-2-only
 exit
interface <interface>
 ip router isis <nom>                    # IS-IS sur cette interface
 isis network point-to-point             # facultatif : lien point à point
 isis passive                            # facultatif : interface passive
 exit
```

Le NET est présenté à la section @@ref:net@@, les niveaux (`is-type`) à la section @@ref:levels@@,
le type de réseau à la section @@ref:dis@@. Par exemple, dans `vtysh` :

```
vtysh
configure terminal
 router isis CORE                        # le processus IS-IS, nommé CORE
  net 49.0001.1920.0000.2012.00
  is-type level-2-only
  exit
 interface eth1
  ip router isis CORE                    # IS-IS sur cette interface (le nom du processus)
  isis network point-to-point
  exit
 interface lo
  ip router isis CORE
  isis passive                           # annoncée, mais aucun IIH envoyé
  exit
 end
write                                    # sauvegarde dans /etc/frr/frr.conf
```

Une interface **passive** est annoncée dans IS-IS mais n'émet aucun IIH : c'est le réglage de
l'interface de bouclage et des réseaux d'hôtes. Une commande se supprime en la préfixant par `no`.
Une commande peut aussi être passée depuis le shell : `vtysh -c "show isis neighbor"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis summary` | system-id, NET, compteurs de PDU |
| `show isis interface [detail]` | les interfaces : type, niveaux, métrique, priorité, DIS, temporisateurs |
| `show isis neighbor [detail]` | les adjacences : niveau, état, temps restant, aires, DIS |
| `show isis database [detail]` | la base : les LSP et leurs bits ATT/P/OL, leur contenu avec `detail` |
| `show isis route` | les routes calculées, avec leur coût |
| `show isis topology` | l'arbre des plus courts chemins |
| `show ip route` | les routes de zebra (`I` pour IS-IS, distance 115) |
| `clear isis neighbor` | relance les adjacences |

Documentation : [FRR — IS-IS](https://docs.frrouting.org/en/latest/isisd.html).
""")
            + info_subtitle(tr("Niveaux et aires"), tag="levels")
            + tr("""
Un domaine IS-IS a une hiérarchie à **deux niveaux** :

- le **niveau 1** (L1) : le routage à l'intérieur d'une **aire** ; un routeur L1 ne connaît que
  les routeurs et les préfixes de son aire ;
- le **niveau 2** (L2) : le routage entre les aires, la **dorsale** (*backbone*). L'ensemble des
  routeurs L2 doit être **connexe**.

Chaque routeur a un type (`is-type`) : `level-1`, `level-2-only` ou `level-1-2` (la valeur par
défaut de FRR). Un routeur L1/L2 tient **deux bases**, une par niveau, et fait deux calculs SPF ; il
remplit le rôle de l'ABR d'OSPF. Différence essentielle avec OSPF : **un routeur appartient tout
entier à une aire, la frontière entre les aires passe sur les liens**.

| adjacence | condition |
|-----------|-----------|
| niveau 1 | les deux routeurs font du L1 et ont **au moins une aire en commun** |
| niveau 2 | les deux routeurs font du L2, **quelles que soient leurs aires** |

Un routeur L1 et un routeur L1/L2 d'aires différentes ne forment donc **aucune** adjacence. Sur un
routeur L1/L2, `isis circuit-type level-1 | level-2-only | level-1-2` (mode interface) limite les
niveaux d'une interface : inutile d'envoyer des IIH de niveau 1 à un routeur qui ne fait que du
niveau 2, ou l'inverse.

### @@sec:att@@ Le bit ATT et la route par défaut

Un routeur L1 ne connaît pas les autres aires. Un routeur L1/L2 relié au niveau 2 positionne le
bit **ATT** (*attached*) dans sa LSP de niveau 1 (la norme le demande quand il joint une autre aire ;
FRR le fait dès qu'il a une adjacence de niveau 2). Les routeurs L1 de l'aire installent alors une
**route par défaut** vers le routeur L1/L2 le plus proche, avec pour métrique la distance jusqu'à
lui. C'est l'équivalent d'une aire *totally stubby* d'OSPF, et c'est le fonctionnement normal d'une
aire IS-IS.

Un routeur L1 qui a plusieurs sorties prend la plus proche, pas forcément celle qui mène au
meilleur chemin vers la destination. Pour l'éviter, un routeur L1/L2 peut injecter des préfixes L2
choisis dans le niveau 1 (*route leaking*, RFC 5302, avec un bit *up/down* qui empêche les
boucles) ; FRR ne le propose pas.

### @@sec:l1-to-l2@@ Les préfixes d'une aire au niveau 2

Dans l'autre sens, la norme veut qu'un routeur L1/L2 annonce au niveau 2 les préfixes qu'il a
appris au niveau 1 : le niveau 2 connaît ainsi toutes les aires. **FRR ne le fait pas** : un
routeur L1/L2 n'annonce au niveau 2 que ses propres réseaux, et les réseaux des routeurs de niveau
1 sont injoignables depuis les autres aires. Il faut lui faire annoncer les préfixes de son aire, de
préférence sous la forme d'un **résumé** : une route statique sans issue (`blackhole`) vers un
préfixe qui couvre toute l'aire, redistribuée au niveau 2 (section @@ref:external@@) :

```
ip route <préfixe de l'aire> blackhole
router isis <nom>
 redistribute ipv4 static level-2
```

Par exemple, pour une aire dont tous les réseaux sont dans `172.16.36.0/22` :
`ip route 172.16.36.0/22 blackhole`.

Les routeurs de niveau 2 lui envoient alors tout le trafic destiné à l'aire, et il l'achemine avec
ses routes de niveau 1, plus précises (la route `blackhole` ne sert qu'aux adresses de l'aire qui
n'existent pas). Le plan d'adressage doit s'y prêter : les réseaux d'une aire contigus, dans un
préfixe qui ne contient rien d'autre. Une route statique vers un seul réseau, par le routeur de
niveau 1 qui y mène, convient aussi.
""")
            + info_subtitle(tr("Réseaux à diffusion : le DIS"), tag="dis")
            + tr("""
Sur un réseau à diffusion où se trouvent plusieurs routeurs, IS-IS élit un **DIS** (*Designated
Intermediate System*), un par niveau :

- l'élection se fait sur la **priorité** de l'interface (`isis priority N [level-1 | level-2]`,
  de 0 à 127, **64** par défaut), puis sur l'adresse MAC (SNPA) la plus grande ;
- elle est **préemptive** : un routeur qui arrive avec une meilleure priorité devient DIS aussitôt
  (au contraire du DR d'OSPF), et il n'y a pas de DIS de secours ;
- **tous** les routeurs du réseau forment une adjacence avec tous les autres (pas d'équivalent des
  `DROther` restés en `2-Way` dans OSPF) ;
- le DIS crée un **pseudo-nœud** qui représente le réseau : une LSP dont l'octet de pseudo-nœud du
  LSP-ID n'est pas nul (`r2.4d-00` : le DIS est `r2`), qui liste les routeurs du réseau avec une
  métrique **0**. Chaque routeur du réseau ne déclare qu'un voisin pour ce réseau : le pseudo-nœud ;
- le DIS envoie un **CSNP** toutes les **10 s** : les autres comparent avec leur base et demandent
  par PSNP les LSP qui leur manquent.

Sur un lien qui ne relie que **deux** routeurs, l'élection et le pseudo-nœud ne servent à rien :
`isis network point-to-point` (aux **deux** extrémités) en fait un lien point à point — adjacence
plus rapide, base plus simple. Les deux extrémités doivent avoir le même type de réseau : un IIH
point à point reçu sur une interface à diffusion (ou l'inverse) est ignoré.
""")
            + info_subtitle(tr("Métriques"), tag="metrics")
            + tr("""
Le **coût** d'un chemin est la somme des métriques des interfaces de sortie traversées, plus la
métrique avec laquelle le préfixe de destination est annoncé (10 pour un réseau connecté). FRR
donne la métrique **10** à toute interface, quelle que soit sa vitesse : `isis metric N
[level-1 | level-2]` (mode interface) la change, sur une extrémité seulement — chaque sens d'un lien
a sa métrique.

| style | TLV | métrique d'une interface | métrique d'un chemin |
|-------|-----|--------------------------|----------------------|
| `narrow` (ISO 10589 d'origine) | 2 et 128 | 6 bits : **1 à 63** | 1023 au plus |
| `wide` (RFC 5305) | 22 et 135 | 24 bits : jusqu'à 16 777 215 | 32 bits |

FRR utilise le style **wide** par défaut (`metric-style wide` en mode `router isis` ; `transition`
émet les deux) : il refuse de passer en `narrow` tant qu'une interface a une métrique supérieure à
63. Tous les routeurs d'un domaine doivent comprendre le même style. À coût égal, une route a
plusieurs prochains sauts (ECMP). `show isis route` affiche le coût de chaque route ; dans le noyau
(`ip route`), les routes d'IS-IS portent `proto isis` et une métrique 20 sans rapport avec le coût.
""")
            + info_subtitle(tr("Le bit de surcharge"), tag="overload")
            + tr("""
Un routeur qui positionne le bit **OL** (*overload*) dans sa LSP (`set-overload-bit`, mode
`router isis`) n'est plus utilisé **comme transit** : les autres routeurs calculent leurs chemins
sans passer par lui. Ses propres préfixes (interface de bouclage, réseaux connectés) restent
joignables. On s'en sert pour retirer un routeur du trafic avant une maintenance, ou à son démarrage
le temps que BGP ait convergé (`set-overload-bit on-startup N`). Oublié après la maintenance, il
coupe tous les chemins qui passaient par ce routeur, alors que toutes les adjacences sont `Up`.
""")
            + info_subtitle(tr("Authentification"), tag="auth")
            + tr("""
IS-IS peut signer ses PDU avec un mot de passe, en clair (`clear`, lisible dans les trames) ou avec
**HMAC-MD5** (`md5`, RFC 5304), dans le TLV 10. Trois réglages indépendants :

| réglage (FRR) | mode | protège |
|---------------|------|---------|
| `isis password md5 <mot de passe>` | interface | les **IIH** de l'interface : sans le bon mot de passe, pas d'adjacence |
| `area-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 1** (toute l'aire) |
| `domain-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 2** (tout le domaine) |

- Les CSNP et PSNP peuvent aussi être signés, mais FRR ne le fait pas par défaut : avec
  `area-password` ou `domain-password` seuls, ils partent sans TLV 10 ; l'option
  `authenticate snp send-only`, ajoutée à la fin de la commande, les signe aussi.
- Un routeur qui a un mot de passe rejette les IIH ou les LSP qui n'ont pas le bon. Un routeur
  **sans** mot de passe accepte les PDU signées : il voit son voisin (`Initializing`), qui, lui, ne le voit pas.
- Un routeur qui a un `domain-password` rejette les LSP de niveau 2 non signées : l'adjacence peut
  être `Up` des deux côtés alors que les bases ne se synchronisent pas, et des routes manquent.
""")
            + info_subtitle(tr("Routes externes"), tag="external")
            + tr("""
Un routeur IS-IS peut annoncer des routes venues d'ailleurs (routes statiques, réseaux connectés
hors IS-IS, autre protocole) :

```
router isis CORE
 redistribute ipv4 static level-2            # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute ipv4 connected level-2         # les réseaux connectés qui ne sont pas dans IS-IS
 default-information originate ipv4 level-2  # une route par défaut, s'il en a une
```

Les préfixes redistribués sont annoncés dans le TLV 135 comme les autres (avec la métrique 0 par
défaut, `metric N` pour la changer). `redistribute` n'annonce jamais la route par défaut : c'est le
rôle de `default-information originate` (`always` pour l'annoncer même sans route par défaut).
`redistribute ipv4 static` ne concerne que les routes statiques déclarées dans FRR, pas celles
ajoutées par `ip route add` (des routes du noyau).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `tcpdump -nei ethX isis` : les PDU IS-IS d'une interface (type, system-id, niveau, longueur) ;
- `ip route`, `traceroute -n IP` : les routes installées et le chemin réellement suivi ;
- `/var/log/frr/frr.log` : le journal des démons.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin | IS-IS pas activé sur l'interface (`ip router isis`), interface passive, niveaux incompatibles, aires différentes pour le niveau 1, types de réseau différents (le journal du routeur dont l'interface est à diffusion dit `p2p hello on non p2p circuit`), mot de passe |
| voisin vu d'un seul côté (`Initializing`) | MTU différentes (remplissage des IIH), mot de passe configuré d'un seul côté |
| voisins `Up` mais routes manquantes | préfixe non annoncé (interface hors IS-IS), `domain-password` / `area-password` différents, LSP pas encore régénérée |
| trafic qui contourne un routeur | métriques, bit de surcharge (`OL` dans `show isis database`) |
| un routeur L1 ne joint pas les autres aires | pas de routeur L1/L2 relié au niveau 2 dans l'aire (pas de bit ATT), préfixes de l'aire non annoncés au niveau 2 |
""")
        )

    # -- configurations --------------------------------------------------------------

    def isis_lines(self, router: str, area: str, is_type: str = None, circuit_types: Dict[str, str] = None,
                   broadcast: tuple = (), interfaces: tuple = None, router_extra: tuple = (),
                   iface_extra: Dict[str, List[str]] = None) -> List[str]:
        """vtysh lines of a complete IS-IS configuration of *router* (usable in frr.conf and in a
        vtysh session): ``router isis`` with the NET and the level, then the interfaces — links
        point-to-point (except the networks of *broadcast*), host networks and loopback passive.
        *interfaces* restricts the configured networks (``None``: all of them)."""
        circuit_types = circuit_types or {}
        iface_extra = iface_extra or {}
        lines = [f"router isis {ISIS_NAME}", f"net {self.net_title(router, area)}"]
        if is_type:
            lines.append(f"is-type {is_type}")
        lines += list(router_extra) + ["exit"]
        for i, net in enumerate(ROUTER_IFACES[router]):
            if net == 'ext_wan' or (interfaces is not None and net not in interfaces):
                continue
            name = f"eth{i}"
            lines += [f"interface {name}", f"ip router isis {ISIS_NAME}"]
            if net in LINKS and net not in broadcast:
                lines.append("isis network point-to-point")
            elif net in LANS and net != ROUTER_LAN:
                lines.append("isis passive")
            if net in circuit_types:
                lines.append(f"isis circuit-type {circuit_types[net]}")
            lines += iface_extra.get(name, []) + ["exit"]
        lines += ["interface lo", f"ip router isis {ISIS_NAME}", "isis passive", "exit"]
        return lines

    def _given_lines(self, router: str) -> List[str]:
        """The IS-IS configuration a router has at start (``[]`` for the routers the students
        configure)."""
        d = self.data
        if router in ('bas_r1', 'bas_r2'):
            return self.isis_lines(router, d.bas_area, "level-2-only")
        if router == 'lvl_r3':
            return self.isis_lines(router, d.lvl_area_b, "level-2-only")
        if router == 'lvl_r4':
            return self.isis_lines(router, d.lvl_area_c, "level-1-2",
                                   circuit_types={'lvl_l34': 'level-2-only', 'lvl_l45': 'level-1'},
                                   router_extra=("redistribute ipv4 static level-2",))
        if router == 'lvl_r5':
            return self.isis_lines(router, d.lvl_area_c, "level-1")
        if site_of(router) == 'lan':
            extra = {iface('lan_r1', ROUTER_LAN): [f"isis priority {LAN_R1_PRIORITY}"]} if router == 'lan_r1' else {}
            return self.isis_lines(router, d.lan_area, "level-2-only", iface_extra=extra)
        if router == 'auth_r1':
            return self.isis_lines(router, d.auth_area, "level-2-only")
        if router == 'auth_r2':
            return self.isis_lines(router, d.auth_area, "level-2-only",
                                   router_extra=(f"domain-password md5 {d.auth_domain_key}",),
                                   iface_extra={iface(router, 'auth_l12'): [f"isis password md5 {d.auth_hello_key}"]})
        if router == 'fix_r1':
            return self.isis_lines(router, d.fix_wrong_area, "level-1")
        if router == 'fix_r2':
            return self.isis_lines(router, d.fix_area, "level-1-2", router_extra=("redistribute ipv4 static level-2",))
        if router == 'fix_r3':
            return self.isis_lines(router, d.fix_area, "level-2-only", broadcast=('fix_l23',),
                                   router_extra=("set-overload-bit",))
        if router == 'fix_r4':
            return self.isis_lines(router, d.fix_area, "level-2-only")
        if site_of(router) == 'ext':
            return self.isis_lines(router, d.ext_area, "level-2-only")
        return []

    def static_lines(self, router: str) -> List[str]:
        """The FRR static routes *router* has at start: the external routes of ext_r1, the summary of
        area C announced in level 2 by lvl_r4, the network of fix_h1 announced in level 2 by fix_r2
        (FRR announces in level 2 only the own networks of a level 1-2 router)."""
        if router == 'ext_r1':
            isp = self.addr(ISP, 'ext_wan')
            return [f"ip route {EXT_PUBLIC} {isp}", f"ip route 0.0.0.0/0 {isp}"]
        if router == 'lvl_r4':
            return [f"ip route {self.net('lvl_area_c_block')} blackhole"]
        if router == 'fix_r2':
            return [f"ip route {self.net('fix_lan1')} {self.addr('fix_r1', 'fix_l12')}"]
        return []

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf of *router*."""
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {router}", "log file /var/log/frr/frr.log", "!"]
        statics = self.static_lines(router)
        if statics:
            lines += statics + ["!"]
        given = self._given_lines(router)
        # frr.conf syntax: one space of indentation inside a block
        for line in given:
            if line == "exit":
                lines += ["exit", "!"]
            elif line.startswith(("router ", "interface ")):
                lines.append(line)
            else:
                lines.append(f" {line}")
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    # -- reference solutions, one per part (texts shown by the instructor solutions) ------

    def solution_basics(self) -> Dict[str, List[str]]:
        d = self.data
        return {r: self.isis_lines(r, d.bas_area, "level-2-only") for r in ('bas_r3', 'bas_r4')}

    def solution_levels(self) -> Dict[str, List[str]]:
        d = self.data
        return {
            'lvl_r1': self.isis_lines('lvl_r1', d.lvl_area_a, "level-1"),
            'lvl_r2': [f"ip route {self.net('lvl_area_a_block')} blackhole"]
            + self.isis_lines('lvl_r2', d.lvl_area_a, circuit_types={'lvl_l12': 'level-1', 'lvl_l23': 'level-2-only'},
                              router_extra=("redistribute ipv4 static level-2",)),
        }

    def solution_lan(self) -> Dict[str, List[str]]:
        d = self.data
        return {
            'lan_r3': [f"interface {iface('lan_r3', ROUTER_LAN)}", f"isis priority {d.lan_priority}", "exit"],
            'lan_r1': [f"interface {iface('lan_r1', 'lan_l14')}", f"isis metric {d.lan_metric}", "exit",
                       f"router isis {ISIS_NAME}", "set-overload-bit", "exit"],
            'lan_r4': [f"interface {iface('lan_r4', 'lan_l14')}", f"isis metric {d.lan_metric}", "exit"],
        }

    def solution_auth(self) -> Dict[str, List[str]]:
        d = self.data
        return {'auth_r1': [f"interface {iface('auth_r1', 'auth_l12')}", f"isis password md5 {d.auth_hello_key}",
                            "exit", f"router isis {ISIS_NAME}", f"domain-password md5 {d.auth_domain_key}", "exit"]}

    def solution_fix(self) -> Dict[str, List[tuple]]:
        """Shell and vtysh commands of part 5: {router: [(kind, command)]}."""
        d = self.data
        return {
            'fix_r1': [('vtysh', [f"router isis {ISIS_NAME}", f"no net {self.net_title('fix_r1', d.fix_wrong_area)}",
                                  f"net {self.net_title('fix_r1', d.fix_area)}", "exit"])],
            'fix_r3': [('vtysh', [f"interface {iface('fix_r3', 'fix_l23')}", "isis network point-to-point", "exit",
                                  f"router isis {ISIS_NAME}", "no set-overload-bit", "exit"])],
            'fix_r4': [('sh', f"ip link set {iface('fix_r4', 'fix_l34')} mtu 1500")],
        }

    def solution_external(self) -> Dict[str, List[str]]:
        return {'ext_r1': [f"router isis {ISIS_NAME}", "redistribute ipv4 static level-2",
                           "default-information originate ipv4 level-2", "exit"]}

    # -- applying the solutions ----------------------------------------------------

    def _apply_vtysh(self, solution: Dict[str, List[str]], step: int = 1):
        for r, cmds in solution.items():
            self._vtysh(r, *cmds, step=step)

    def _apply_fix(self, step: int = 1):
        for r, items in self.solution_fix().items():
            for kind, cmd in items:
                if kind == 'sh':
                    self.cmd(r, cmd, step=step)
                else:
                    self._vtysh(r, *cmd, step=step)

    # -- states ------------------------------------------------------------------

    def _start_network(self):
        """What the machines need at start, set again by restore(): a save keeps files only (no
        address, route, MTU or process), and Kathara's diff leaves /etc/hosts out.  No file of FRR
        is written here."""
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTER_IFACES))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for r in ROUTER_IFACES:
            self.cmd(r, f"ip addr add {getattr(self.data.ips, f'{r}_lo')} dev lo")
        self.cmd(ISP, f"ip addr add {EXT_SERVER}/32 dev lo")

    @sre_state(user_allowed=False)
    def initial(self):
        self._start_network()
        self.cmd('fix_r4', f"ip link set {iface('fix_r4', 'fix_l34')} mtu {FIX_MTU}")
        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", FRR_DAEMONS, permissions=0o640, owner="frr:frr", step=2)
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(r, "systemctl start frr", step=2)

    @sre_state(user_allowed=False)
    def save(self):
        """The work of the students is the running configuration of FRR (the grade reads `show
        running-config` and the state of IS-IS) and, on the fix site, the MTU of an interface: every
        router writes its running configuration to /etc/frr/frr.conf (`write`: a configuration typed
        without it is kept too) and records the MTUs of its interfaces.  Its routes are not recorded:
        IS-IS computes them again."""
        for r in ROUTER_IFACES:
            self.cmd(r, 'vtysh -c "write memory"', allow_error=True)
            save_network_state(self, r, routes=False, mtus=True)

    @sre_state(user_allowed=False)
    def restore(self):
        """The addresses of the start, then (step 2) on every router the MTUs save() recorded (the
        1400 of fix_r4, or the 1500 a student set back) and FRR, which reads the saved frr.conf;
        the records are removed.  The adjacencies come back within seconds, the routes within
        CONVERGE_WAIT s."""
        self._start_network()
        for r in ROUTER_IFACES:
            restore_network_state(self, r, step=2, mtus=True)
            # after the MTUs: isisd pads its hellos to the MTU it finds
            self.cmd(r, "systemctl start frr", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (premier domaine)",
                                                  en="Part 1: solution (first domain)",
                                                  de="Teil 1: Lösung (erste Domäne)"))
    def solve_part1(self):
        self._apply_vtysh(self.solution_basics())
        self.cmd('bas_r3', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (niveaux et aires)",
                                                  en="Part 2: solution (levels and areas)",
                                                  de="Teil 2: Lösung (Levels und Areas)"))
    def solve_part2(self):
        self._apply_vtysh(self.solution_levels())
        self.cmd('lvl_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (DIS, métriques, surcharge)",
                                                  en="Part 3: solution (DIS, metrics, overload)",
                                                  de="Teil 3: Lösung (DIS, Metriken, Overload)"))
    def solve_part3(self):
        self._apply_vtysh(self.solution_lan())
        self.cmd('lan_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (authentification)",
                                                  en="Part 4: solution (authentication)",
                                                  de="Teil 4: Lösung (Authentifizierung)"))
    def solve_part4(self):
        self._apply_vtysh(self.solution_auth())
        self.cmd('auth_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (dépannage)",
                                                  en="Part 5: solution (troubleshooting)",
                                                  de="Teil 5: Lösung (Fehlersuche)"))
    def solve_part5(self):
        self._apply_fix()
        self.cmd('fix_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Bonus : solution (routes externes)",
                                                  en="Bonus: solution (external routes)",
                                                  de="Bonus: Lösung (externe Routen)"))
    def solve_bonus(self):
        self._apply_vtysh(self.solution_external())
        self.cmd('ext_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Toutes les parties et le bonus : solution, formulaires remplis",
                                                  en="Every part and the bonus: solution, forms filled",
                                                  de="Alle Teile und der Bonus: Lösung, Formulare ausgefüllt"))
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns (it waits for the LSPs).  Form questions are filled through cheat_answers."""
        self._apply_vtysh(self.solution_basics())
        self._apply_vtysh(self.solution_levels())
        self._apply_vtysh(self.solution_lan())
        self._apply_vtysh(self.solution_auth())
        self._apply_fix()
        self._apply_vtysh(self.solution_external())
        self.cmd('bas_r3', f"sleep {CONVERGE_WAIT}", step=2)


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


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language for _by_language(); the lines inside a ``router`` / ``interface`` block are indented."""
    blocks = []
    for router, cmds in solution.items():
        body, depth = ["configure terminal"], 1
        for c in cmds:
            if c == "exit":
                depth = max(1, depth - 1)
                body.append(" " * depth + c)
                continue
            body.append(" " * depth + c)
            if c.startswith(("router ", "interface ")):
                depth += 1
        blocks.append((router, "\n".join(body + ["end", "write"])))
    return {lang: "\n\n".join(f"`{router}`{where}\n\n```\n{text}\n```" for router, text in blocks)
            for lang, where in (('fr', ", dans `vtysh` :"), ('en', ", in `vtysh`:"), ('de', ", in `vtysh`:"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (a table
    of French labels, French typography)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _running_config(grade: Grade0, router: str) -> Dict:
    """The parsed running configuration of *router*; the empty shape before the results (or when
    vtysh fails)."""
    return get_frr_running_config(grade, router, allow_error=True) or parse_frr_config("")


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest) -> bool:
        return eval_ping(self, src=src, dest=dest, count=3, deadline=5, allow_error=True)

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        lo, addr, net, sysid = ns.lo, ns.addr, ns.net, ns.sysid

        def names(router: str) -> List[str]:
            """How a neighbour may be shown: its hostname or its system-id."""
            return [router, sysid(router)]

        def isis_route(routes: Dict[str, Dict], prefix) -> Dict:
            entry = routes.get(str(prefix))
            return entry if entry and is_isis_protocol(entry['protocol']) else {}

        def gateways(routes: Dict[str, Dict], prefix) -> List[str]:
            return [str(gw) for gw, _dev in isis_route(routes, prefix).get('nexthops', []) if gw]

        def has_net(cfg: Dict, router: str, area: str) -> bool:
            wanted = ns.net_title(router, area)
            return any((parse_isis_net(x) or {}).get('area') == area.lower()
                       and str(x).lower() == wanted.lower() for x in cfg['router_isis']['nets'])

        def isis_if(cfg: Dict, router: str, net_name: str) -> Dict:
            return ((cfg.get('interfaces') or {}).get(iface(router, net_name)) or {}).get('isis') or {}

        # ---------------- diagnostics kept in the archive -------------------------
        for r in ROUTER_IFACES:
            if r != 'auth_r2':
                self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        bas_nb = {r: get_isis_neighbors(self, r) for r in ('bas_r3', 'bas_r4')}
        bas_cfg = {r: _running_config(self, r) for r in ('bas_r3', 'bas_r4')}
        bas_if = {r: get_isis_interfaces(self, r) for r in ('bas_r3', 'bas_r4')}
        bas_k = {r: get_kernel_routes(self, r, allow_error=True) for r in ('bas_r1', 'bas_r2')}
        bas_ping = [self._ping('bas_h1', d.ips.bas_h4.ip), self._ping('bas_h4', d.ips.bas_h1.ip)]

        lvl_nb = {r: get_isis_neighbors(self, r) for r in ('lvl_r1', 'lvl_r2', 'lvl_r3')}
        lvl_cfg = {r: _running_config(self, r) for r in ('lvl_r1', 'lvl_r2')}
        lvl_k = get_kernel_routes(self, 'lvl_r1', allow_error=True)
        lvl_k3 = get_kernel_routes(self, 'lvl_r3', allow_error=True)
        lvl_ping = [self._ping('lvl_h1', d.ips.lvl_h5.ip), self._ping('lvl_h5', d.ips.lvl_h1.ip)]

        lan_if = {r: get_isis_interfaces(self, r) for r in ('lan_r1', 'lan_r3', 'lan_r4')}
        lan_k = {r: get_kernel_routes(self, r, allow_error=True) for r in ('lan_r1', 'lan_r2')}
        lan_db = get_isis_database(self, 'lan_r2')
        lan_ping_lo = self._ping('lan_h4', lo('lan_r1'))

        auth_nb = get_isis_neighbors(self, 'auth_r2')
        auth_k = get_kernel_routes(self, 'auth_r2', allow_error=True)
        auth_cfg = _running_config(self, 'auth_r1')
        auth_ping = [self._ping('auth_h1', d.ips.auth_h2.ip), self._ping('auth_h2', d.ips.auth_h1.ip)]

        fix_nb = {r: get_isis_neighbors(self, r) for r in ('fix_r1', 'fix_r2', 'fix_r3', 'fix_r4')}
        fix_db = get_isis_database(self, 'fix_r3')
        fix_ping = [self._ping('fix_h1', d.ips.fix_h4.ip), self._ping('fix_h4', d.ips.fix_h1.ip)]

        ext_k = get_kernel_routes(self, 'ext_r2', allow_error=True)
        ext_ping = self._ping('ext_h2', EXT_SERVER)

        def fix_both(a: str, b: str, link: str, level: int) -> bool:
            return (isis_adjacency_up(fix_nb[a], names(b), iface(a, link), level)
                    and isis_adjacency_up(fix_nb[b], names(a), iface(b, link), level))

        # ---------------- texts shared by the questions ---------------------------
        sites = [('bas', "1 — premier domaine", "`bas_r1` à `bas_r4`, les hôtes `bas_h1` et `bas_h4`"),
                 ('lvl', "2 — niveaux et aires", "`lvl_r1` à `lvl_r5`, les hôtes `lvl_h1` et `lvl_h5`"),
                 ('lan', "3 — DIS, métriques, surcharge", "`lan_r1` à `lan_r4`, les hôtes `lan_h2` et `lan_h4`"),
                 ('auth', "4 — authentification", "`auth_r1`, `auth_r2` (sans terminal), les hôtes `auth_h1` et "
                                                  "`auth_h2`"),
                 ('fix', "5 — dépannage", "`fix_r1` à `fix_r4`, les hôtes `fix_h1` et `fix_h4`"),
                 ('ext', "bonus — routes externes", "`ext_r1`, `ext_r2`, l'hôte `ext_h2`, `ext_isp` (sans terminal)")]
        sites_en = {'bas': ("1 — first domain", "`bas_r1` to `bas_r4`, the hosts `bas_h1` and `bas_h4`"),
                    'lvl': ("2 — levels and areas", "`lvl_r1` to `lvl_r5`, the hosts `lvl_h1` and `lvl_h5`"),
                    'lan': ("3 — DIS, metrics, overload", "`lan_r1` to `lan_r4`, the hosts `lan_h2` and `lan_h4`"),
                    'auth': ("4 — authentication", "`auth_r1`, `auth_r2` (no terminal), the hosts `auth_h1` and "
                                                   "`auth_h2`"),
                    'fix': ("5 — troubleshooting", "`fix_r1` to `fix_r4`, the hosts `fix_h1` and `fix_h4`"),
                    'ext': ("bonus — external routes", "`ext_r1`, `ext_r2`, the host `ext_h2`, `ext_isp` "
                                                       "(no terminal)")}
        sites_de = {'bas': ("1 — erste Domäne", "`bas_r1` bis `bas_r4`, die Hosts `bas_h1` und `bas_h4`"),
                    'lvl': ("2 — Levels und Areas", "`lvl_r1` bis `lvl_r5`, die Hosts `lvl_h1` und `lvl_h5`"),
                    'lan': ("3 — DIS, Metriken, Overload", "`lan_r1` bis `lan_r4`, die Hosts `lan_h2` und `lan_h4`"),
                    'auth': ("4 — Authentifizierung", "`auth_r1`, `auth_r2` (ohne Terminal), die Hosts `auth_h1` "
                                                      "und `auth_h2`"),
                    'fix': ("5 — Fehlersuche", "`fix_r1` bis `fix_r4`, die Hosts `fix_h1` und `fix_h4`"),
                    'ext': ("Bonus — externe Routen", "`ext_r1`, `ext_r2`, der Host `ext_h2`, `ext_isp` "
                                                      "(ohne Terminal)")}
        site_rows = {'fr': "\n".join(f"| {part} | `{site}_*` | {machines} |" for site, part, machines in sites),
                     'en': "\n".join(f"| {sites_en[site][0]} | `{site}_*` | {sites_en[site][1]} |"
                                      for site, _part, _machines in sites),
                     'de': "\n".join(f"| {sites_de[site][0]} | `{site}_*` | {sites_de[site][1]} |"
                                      for site, _part, _machines in sites)}
        members: Dict[str, List[str]] = {n: [] for n in list(LINKS) + LANS}
        for r, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                members[n].append(f"`{r}` eth{i} (`{addr(r, n)}`)")
        for h, (n, _gw) in HOSTS.items():
            members[n].append(f"`{h}` (`{getattr(d.ips, h).ip}`)")
        members['ext_wan'].append(f"`{ISP}` (`{addr(ISP, 'ext_wan')}`)")
        address_rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in list(LINKS) + LANS]
        # the loopbacks by the /24 that holds them: those of the lvl site's areas A and C lie in the area's /22
        # (lvl_lo_a, lvl_lo_c), the others in the /24 of their site (bas_lo, lvl_lo…)
        loopback_rows: Dict[str, List[str]] = {}
        for r in ROUTER_IFACES:
            area = next((a for a, (_link, _lan, routers) in LVL_AREA_MEMBERS.items() if r in routers), None)
            loopback_rows.setdefault(f"lvl_lo_{area}" if area else f"{site_of(r)}_lo", []).append(r)
        address_rows += [f"| `{label}` | `{IPv4Network((lo(rs[0]), 24), strict=False)}` | "
                         + ", ".join(f"`{r}` `{lo(r)}`" for r in rs) + " |" for label, rs in loopback_rows.items()]
        addressing = "\n".join(address_rows)

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="81dee02ea4a5d7e4",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente IS-IS (NET, PDU, adjacences, niveaux et aires, DIS,
métriques, surcharge, authentification), sa configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **six sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR), avec le démon `isisd` activé : configurez-les avec
  `vtysh`. Le processus IS-IS s'appelle **`{name}`** partout (`router isis {name}`, `ip router isis
  {name}`).
- Toutes les adresses sont en place, y compris les adresses des interfaces de bouclage (`lo`, une
  /32 par routeur), ainsi que la route par défaut des hôtes. Les seules routes statiques des
  routeurs sont celles que décrivent les parties : le résumé de l'aire de `lvl_r4`, la route de
  `fix_r2` vers le réseau de `fix_h1` et les deux routes de `ext_r1`. IS-IS fournit toutes les
  autres.
- Les fichiers `/etc/hosts` contiennent les noms : `bas_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `bas_r2`, `bas_r2-lo` son adresse de bouclage, `bas_h4` l'hôte.
- **Convention de ce TP** : le system-id de chaque routeur est fabriqué à partir de son adresse de
  bouclage (section @@ref:net@@), et le NSEL vaut `00`.

**Plan d'adressage.** Les liens entre routeurs sont des /30, les réseaux des hôtes (et `lan_seg`)
des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une adjacence se forme en quelques secondes ; un nouveau préfixe peut mettre jusqu'à 30 s à être
  annoncé (section @@ref:pdus@@).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'IS-IS sur les routeurs (adjacences,
interfaces, base de données, configuration), les tables de routage, et lance des `ping` entre les
hôtes.
"""), site_rows=site_rows, addressing=addressing, name=ISIS_NAME)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_part1` à `solve_part5` et `solve_bonus` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP) puis remplit tous les
formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : `fix_r1` configuré dans l'aire `{wrong}` au lieu de `{area}` (niveau 1
seulement : aucune adjacence avec `fix_r2`) ; `fix_r3` sans `isis network point-to-point` vers
`fix_r2` ; MTU de {mtu} sur l'interface de `fix_r4` vers `fix_r3` ; `set-overload-bit` laissé sur
`fix_r3`.

*Enregistrer le projet* fait écrire à chaque routeur sa configuration courante dans
`/etc/frr/frr.conf` (`write`) et relève les MTU de ses interfaces ; la restauration remet les
adresses, puis ces MTU, et démarre FRR. Comptez {wait} s après une restauration avant d'évaluer
(régénération des LSP).
""").format(wait=CONVERGE_WAIT, wrong=d.fix_wrong_area, area=d.fix_area, mtu=FIX_MTU)),
        )

        # =====================================================================
        # Part 1 — basics (bas)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — premier domaine IS-IS (site bas)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Premier domaine IS-IS"),
            hash="f49fe236a8be8819",
            description=tr("""
Les routeurs `bas_r1`, `bas_r2`, `bas_r3` et `bas_r4` forment un carré (liens `bas_l12`,
`bas_l23`, `bas_l34` et `bas_l14`) ; l'hôte `bas_h1` est derrière `bas_r1`, l'hôte `bas_h4` derrière
`bas_r4`. Tout le site est dans l'aire **`{area}`**, au **niveau 2 seulement**.

1. **Découverte.** `bas_r1` et `bas_r2` sont déjà configurés. Sur `bas_r1`, regardez la
   configuration (`show running-config`), puis `show isis summary`, `show isis interface detail`,
   `show isis neighbor detail`, `show isis database` et `show isis route` (sections @@ref:net@@ à
   @@ref:adjacency@@). Observez les trames avec `tcpdump -nei eth1` : adresses, encapsulation,
   longueur.
2. **Configuration.** Configurez IS-IS sur `bas_r3` et `bas_r4` sur le modèle de `bas_r1` : NET
   dans l'aire `{area}` avec le system-id tiré de l'adresse de bouclage, niveau 2 seulement, liens
   entre routeurs en **point à point**, interface de bouclage et réseau de `bas_h4` **passifs**
   (section @@ref:frr@@).
3. Vérifiez les adjacences (des deux côtés), la base de données, les routes de `bas_r2` vers le
   réseau `bas_lan4` (combien de prochains sauts ?), et que `bas_h1` joint `bas_h4`.
""").format(area=d.bas_area)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`bas_r2` atteint `bas_lan4` ({lan4}) par deux chemins de même coût, 30 (10 jusqu'à `bas_r1` ou
`bas_r3`, 10 jusqu'à `bas_r4`, 10 pour le préfixe) : sa route a deux prochains sauts.

Évaluation : `bas_adj_r3`, `bas_adj_r4` (2 chacun : les deux adjacences de niveau 2 du routeur),
`bas_net` (2 : le NET de chaque routeur), `bas_level2` (1), `bas_p2p` (2), `bas_passive` (1 :
`lo` des deux routeurs et `eth0` de `bas_r4`), `bas_loopbacks` (1 : `bas_r1` a une route IS-IS vers les
deux adresses de bouclage), `bas_ping` (3), `bas_ecmp` (2 : deux prochains sauts sur `bas_r2`).
"""), solution=_vtysh_text(ns.solution_basics()), lan4=net('bas_lan4'))),
        )
        cheat_bas = {'sysid': sysid('bas_r3'), 'hold': '30', 'metric': '20', 'afi': '49',
                     'transport': 'llc', 'mac': '09:00:2b:00:00:05'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site bas"),
            hash="bbc31cc859479567",
            description=tr("""
- system-id de `bas_r3` (format `xxxx.xxxx.xxxx`) : @@{sysid:[0-9a-fA-F.]+}@@
- premier octet du NET qui indique une adresse privée : @@{afi:[0-9]+}@@
- délai (en secondes) au bout duquel `bas_r1` déclare `bas_r2` mort s'il ne reçoit plus rien :
  @@{hold:[0-9]+}@@
- coût de la route de `bas_r1` vers le réseau `bas_lan4` (`show isis route`) : @@{metric:[0-9]+}@@
- une PDU IS-IS est transportée dans :
  @@{transport:>une trame Ethernet (LLC), sans IP>>>llc|un paquet IP, protocole 89>>>ip89|un datagramme UDP, port 520>>>udp520|un segment TCP, port 179>>>tcp179}@@
- adresse MAC de destination des IIH sur un lien point à point :
  @@{mac:>09:00:2b:00:00:05>>>09:00:2b:00:00:05|01:80:c2:00:00:14>>>01:80:c2:00:00:14|01:80:c2:00:00:15>>>01:80:c2:00:00:15|ff:ff:ff:ff:ff:ff>>>ff:ff:ff:ff:ff:ff}@@
""")
            + instructor(tr("""
**Solution.** System-id de `bas_r3` : **`{sysid}`** (adresse de bouclage `{lo}`) ; **49** ;
**30** s (IIH toutes les 3 s, multiplicateur 10 : `Expires in` dans `show isis neighbor detail`,
`Holdtime` dans `show isis neighbor`) ; coût **20** (10 jusqu'à `bas_r4` + 10 pour le préfixe) ;
**une trame Ethernet (LLC)** (`tcpdump` : `LLC, dsap OSI (0xfe)`, `OSI NLPID IS-IS (0x83)`) ;
**`09:00:2b:00:00:05`**.

Évaluation : `bas_q_sysid`, `bas_q_afi`, `bas_q_hold`, `bas_q_metric` (1 chacun) et, pour l'enseignant
seulement (choix dans une liste), `bas_q_transport`, `bas_q_mac` (1 chacun).
""").format(sysid=sysid('bas_r3'), lo=lo('bas_r3'))),
            cheat_answers={"final": cheat_bas, "solve_part1": cheat_bas},
        )
        adj_r3 = [isis_adjacency_up(bas_nb['bas_r3'], names('bas_r2'), iface('bas_r3', 'bas_l23'), 2),
                  isis_adjacency_up(bas_nb['bas_r3'], names('bas_r4'), iface('bas_r3', 'bas_l34'), 2)]
        adj_r4 = [isis_adjacency_up(bas_nb['bas_r4'], names('bas_r3'), iface('bas_r4', 'bas_l34'), 2),
                  isis_adjacency_up(bas_nb['bas_r4'], names('bas_r1'), iface('bas_r4', 'bas_l14'), 2)]
        self.add_grade_element(
            title=no_tr("bas_adj_r3"), max_grade=2, grade_part=part1, grade=sum(adj_r3),
            description=tr("adjacences de bas_r3 avec bas_r2 et bas_r4"),
        )
        self.add_grade_element(
            title=no_tr("bas_adj_r4"), max_grade=2, grade_part=part1, grade=sum(adj_r4),
            description=tr("adjacences de bas_r4 avec bas_r3 et bas_r1"),
        )
        self.add_grade_element(
            title=no_tr("bas_net"), max_grade=2, grade_part=part1,
            grade=sum(int(has_net(bas_cfg[r], r, d.bas_area)) for r in ('bas_r3', 'bas_r4')),
            description=tr("NET de bas_r3 et de bas_r4"),
        )
        self.add_grade_element(
            title=no_tr("bas_level2"), max_grade=1, grade_part=part1,
            grade=int(all(bas_cfg[r]['router_isis']['present']
                          and bas_cfg[r]['router_isis']['is_type'] == 'level-2-only' for r in ('bas_r3', 'bas_r4'))),
            description=tr("bas_r3 et bas_r4 au niveau 2 seulement"),
        )
        p2p = [all((bas_if[r].get(iface(r, n)) or {}).get('type') == 'p2p'
                   for n in ROUTER_IFACES[r] if n in LINKS) for r in ('bas_r3', 'bas_r4')]
        self.add_grade_element(
            title=no_tr("bas_p2p"), max_grade=2, grade_part=part1, grade=sum(p2p),
            description=tr("liens point à point sur bas_r3 et bas_r4"),
        )
        passive = [(bas_if['bas_r3'].get('lo') or {}).get('passive'), (bas_if['bas_r4'].get('lo') or {}).get('passive'),
                   (bas_if['bas_r4'].get(iface('bas_r4', 'bas_lan4')) or {}).get('passive')]
        self.add_grade_element(
            title=no_tr("bas_passive"), max_grade=1, grade_part=part1, grade=int(all(passive)),
            description=tr("interfaces passives de bas_r3 et bas_r4"),
        )
        self.add_grade_element(
            title=no_tr("bas_loopbacks"), max_grade=1, grade_part=part1,
            grade=int(all(isis_route(bas_k['bas_r1'], f"{lo(r)}/32") for r in ('bas_r3', 'bas_r4'))),
            description=tr("adresses de bouclage de bas_r3 et bas_r4 annoncées"),
        )
        self.add_grade_element(
            title=no_tr("bas_ping"), max_grade=3, grade_part=part1, grade=3 * int(all(bas_ping)),
            description=tr("bas_h1 et bas_h4 se joignent"),
        )
        self.add_grade_element(
            title=no_tr("bas_ecmp"), max_grade=2, grade_part=part1,
            grade=2 * int(sorted(gateways(bas_k['bas_r2'], net('bas_lan4')))
                          == sorted([str(addr('bas_r1', 'bas_l12')), str(addr('bas_r3', 'bas_l23'))])),
            description=tr("deux chemins de même coût de bas_r2 vers bas_lan4"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_sysid"), max_grade=1, grade_part=part1,
            grade=int(normalize_system_id(q1.get('sysid')) == sysid('bas_r3')), description=tr("system-id de bas_r3"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_afi"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('afi')) == 49),
            description=tr("AFI des adresses privées"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_hold"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('hold')) == 30),
            description=tr("délai de détection d'un voisin"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_metric"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('metric')) == 20),
            description=tr("coût d'une route"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_transport"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('transport')) == cheat_bas['transport']), description=tr("transport d'IS-IS"),
        )
        self.add_grade_element(
            title=no_tr("bas_q_mac"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('mac')) == cheat_bas['mac']), description=tr("adresse MAC des IIH point à point"),
        )

        # =====================================================================
        # Part 2 — levels and areas (lvl)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — niveaux et aires (site lvl)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Niveaux et aires"),
            hash="98ca012cf3277d19",
            description=tr("""
Les routeurs `lvl_r1` à `lvl_r5` forment une ligne ; l'hôte `lvl_h1` est derrière `lvl_r1`,
l'hôte `lvl_h5` derrière `lvl_r5`. Le site compte trois aires (section @@ref:levels@@) :

| routeur | aire | type | état au départ |
|---------|------|------|----------------|
| `lvl_r1` | `{a}` | niveau 1 | rien de configuré |
| `lvl_r2` | `{a}` | niveaux 1 et 2 | rien de configuré |
| `lvl_r3` | `{b}` | niveau 2 seulement | configuré |
| `lvl_r4` | `{c}` | niveaux 1 et 2 | configuré |
| `lvl_r5` | `{c}` | niveau 1 | configuré |

Les réseaux de l'aire `{a}` sont tous dans `{block_a}`, ceux de l'aire `{c}` dans `{block_c}`.

1. Sur `lvl_r5`, regardez la base de données (`show isis database`), les routes (`show isis route`,
   `ip route`) et les bits `ATT/P/OL` : comment `lvl_r5` joint-il les autres aires ? Sur `lvl_r4`,
   regardez la configuration (`show running-config`) : comment l'aire `{c}` est-elle annoncée au
   niveau 2 (section @@ref:l1-to-l2@@) ?
2. Configurez `lvl_r1` (niveau 1, aire `{a}`) et `lvl_r2` (niveaux 1 et 2, aire `{a}`) : NET tirés
   des adresses de bouclage, liens point à point, interfaces de bouclage et réseau de `lvl_h1`
   passifs. Sur `lvl_r2`, limitez l'interface vers `lvl_r1` au **niveau 1** et l'interface vers
   `lvl_r3` au **niveau 2** (`isis circuit-type`).
3. Comme `lvl_r4` pour l'aire `{c}`, faites annoncer par `lvl_r2` au niveau 2 le résumé de l'aire
   `{a}`.
4. Vérifiez le niveau des adjacences de `lvl_r2`, les deux bases de `lvl_r2`, la table de routage
   de `lvl_r1` (que sait-il de l'aire `{c}` ?), celle de `lvl_r3`, et que `lvl_h1` joint `lvl_h5`.
""").format(a=d.lvl_area_a, b=d.lvl_area_b, c=d.lvl_area_c, block_a=net('lvl_area_a_block'),
            block_c=net('lvl_area_c_block'))
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`lvl_r1` (niveau 1) ne connaît que les préfixes annoncés par les routeurs de son aire (y compris
`lvl_l23`, un réseau de `lvl_r2`) et, pour tout le reste, une route par défaut vers `lvl_r2`,
installée à cause du bit ATT de la LSP de niveau 1 de `lvl_r2`. `lvl_r2` et `lvl_r3` forment une adjacence de
niveau 2 bien que leurs aires diffèrent. FRR n'annonce pas au niveau 2 les préfixes appris au niveau
1 : sans le résumé redistribué par `lvl_r2`, `lvl_r3` et `lvl_r4` ne connaissent pas `lvl_lan1`, et
les réponses de `lvl_h5` se perdent.

Évaluation : `lvl_r1_config` (2 : type et NET), `lvl_r2_config` (2 : type et NET), `lvl_adj_l1` (2 :
`lvl_r1` – `lvl_r2` au niveau 1 seulement, vu des deux côtés), `lvl_adj_l2` (2 : `lvl_r2` – `lvl_r3` au
niveau 2 seulement, vu des deux côtés), `lvl_circuit_type` (2), `lvl_summary` (2 : route IS-IS de
`lvl_r3` vers `{block_a}` par `lvl_r2`), `lvl_default` (3 : route par défaut d'IS-IS sur `lvl_r1` vers
`lvl_r2`), `lvl_l1_only` (1 : pas de route précise vers `lvl_lan5` sur `lvl_r1`, compté avec la route
par défaut), `lvl_ping` (3).
"""), solution=_vtysh_text(ns.solution_levels()), block_a=net('lvl_area_a_block'))),
        )
        cheat_lvl = {'bit': 'att', 'l2_lsps': '3', 'default_metric': '10', 'databases': '2', 'l1_areas': 'no'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site lvl"),
            hash="410ae07bd421a01d",
            description=tr("""
- bit de la LSP de niveau 1 de `lvl_r2` qui fait installer à `lvl_r1` une route par défaut :
  @@{bit:>ATT>>>att|P>>>p|OL>>>ol}@@
- nombre de bases de données (une par niveau) que tient `lvl_r2` : @@{databases:[0-9]+}@@
- nombre de LSP dans la base de niveau 2 de `lvl_r2` (aucun pseudo-nœud sur ce site) :
  @@{l2_lsps:[0-9]+}@@
- coût de la route par défaut de `lvl_r1` (`show isis route`) : @@{default_metric:[0-9]+}@@
- deux routeurs de niveau 1 d'aires différentes forment une adjacence :
  @@{l1_areas:>oui>>>yes|non>>>no|seulement sur un lien point à point>>>p2p}@@
""")
            + instructor(tr("""
**Solution.** **ATT** ; **2** bases ; **3** LSP de niveau 2 (`lvl_r2`, `lvl_r3`, `lvl_r4` : les
routeurs de niveau 2) ; coût **10** (la distance jusqu'à `lvl_r2`) ; **non**.

Évaluation : `lvl_q_databases`, `lvl_q_l2_lsps`, `lvl_q_default_metric` (1 chacun) et, pour
l'enseignant seulement, `lvl_q_bit`, `lvl_q_l1_areas` (1 chacun).
""")),
            cheat_answers={"final": cheat_lvl, "solve_part2": cheat_lvl},
        )
        r1c, r2c = lvl_cfg['lvl_r1'], lvl_cfg['lvl_r2']
        self.add_grade_element(
            title=no_tr("lvl_r1_config"), max_grade=2, grade_part=part2,
            grade=int(r1c['router_isis']['present'] and r1c['router_isis']['is_type'] == 'level-1')
            + int(has_net(r1c, 'lvl_r1', d.lvl_area_a)),
            description=tr("type et NET de lvl_r1"),
        )
        self.add_grade_element(
            title=no_tr("lvl_r2_config"), max_grade=2, grade_part=part2,
            grade=int(r2c['router_isis']['present'] and r2c['router_isis']['is_type'] in (None, 'level-1-2'))
            + int(has_net(r2c, 'lvl_r2', d.lvl_area_a)),
            description=tr("type et NET de lvl_r2"),
        )
        l1 = [isis_adjacency_levels(lvl_nb['lvl_r2'], names('lvl_r1'), iface('lvl_r2', 'lvl_l12')) == 1,
              isis_adjacency_levels(lvl_nb['lvl_r1'], names('lvl_r2'), iface('lvl_r1', 'lvl_l12')) == 1]
        self.add_grade_element(
            title=no_tr("lvl_adj_l1"), max_grade=2, grade_part=part2, grade=2 * int(all(l1)),
            description=tr("adjacence de niveau 1 entre lvl_r1 et lvl_r2"),
        )
        l2 = [isis_adjacency_levels(lvl_nb['lvl_r2'], names('lvl_r3'), iface('lvl_r2', 'lvl_l23')) == 2,
              isis_adjacency_levels(lvl_nb['lvl_r3'], names('lvl_r2'), iface('lvl_r3', 'lvl_l23')) == 2]
        self.add_grade_element(
            title=no_tr("lvl_adj_l2"), max_grade=2, grade_part=part2, grade=2 * int(all(l2)),
            description=tr("adjacence de niveau 2 entre lvl_r2 et lvl_r3"),
        )
        self.add_grade_element(
            title=no_tr("lvl_circuit_type"), max_grade=2, grade_part=part2,
            grade=int(isis_if(r2c, 'lvl_r2', 'lvl_l12').get('circuit_type') == 'level-1')
            + int(isis_if(r2c, 'lvl_r2', 'lvl_l23').get('circuit_type') == 'level-2-only'),
            description=tr("niveaux des interfaces de lvl_r2"),
        )
        self.add_grade_element(
            title=no_tr("lvl_summary"), max_grade=2, grade_part=part2,
            grade=2 * int(gateways(lvl_k3, net('lvl_area_a_block')) == [str(addr('lvl_r2', 'lvl_l23'))]),
            description=tr("l'aire de lvl_r1 et lvl_r2 annoncée au niveau 2"),
        )
        default_ok = gateways(lvl_k, "0.0.0.0/0") == [str(addr('lvl_r2', 'lvl_l12'))]
        self.add_grade_element(
            title=no_tr("lvl_default"), max_grade=3, grade_part=part2, grade=3 * int(default_ok),
            description=tr("route par défaut de lvl_r1 vers lvl_r2"),
        )
        self.add_grade_element(
            title=no_tr("lvl_l1_only"), max_grade=1, grade_part=part2,
            grade=int(default_ok and str(net('lvl_lan5')) not in lvl_k),
            description=tr("lvl_r1 ne connaît pas les préfixes des autres aires"),
        )
        self.add_grade_element(
            title=no_tr("lvl_ping"), max_grade=3, grade_part=part2, grade=3 * int(all(lvl_ping)),
            description=tr("lvl_h1 et lvl_h5 se joignent"),
        )
        self.add_grade_element(
            title=no_tr("lvl_q_databases"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('databases')) == 2),
            description=tr("bases d'un routeur L1/L2"),
        )
        self.add_grade_element(
            title=no_tr("lvl_q_l2_lsps"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('l2_lsps')) == 3),
            description=tr("LSP de niveau 2"),
        )
        self.add_grade_element(
            title=no_tr("lvl_q_default_metric"), max_grade=1, grade_part=part2,
            grade=int(_int(q2.get('default_metric')) == 10), description=tr("coût de la route par défaut"),
        )
        self.add_grade_element(
            title=no_tr("lvl_q_bit"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('bit')) == 'att'), description=tr("bit ATT"),
        )
        self.add_grade_element(
            title=no_tr("lvl_q_l1_areas"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('l1_areas')) == 'no'), description=tr("niveau 1 et aires"),
        )

        # =====================================================================
        # Part 3 — DIS, metrics, overload (lan)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — DIS, métriques et surcharge (site lan)"))
        seg = ROUTER_LAN
        self.question_dummy(
            section=self.section(0),
            title=tr("DIS, métriques et surcharge"),
            hash="3d4b40c89e0c7609",
            description=tr("""
`lan_r1`, `lan_r2` et `lan_r3` partagent le réseau à diffusion `lan_seg` ; `lan_r4` est relié à
`lan_r1` (lien `lan_l14`) et à `lan_r3` (lien `lan_l34`). L'hôte `lan_h2` est derrière `lan_r2`,
l'hôte `lan_h4` derrière `lan_r4`. IS-IS fonctionne déjà partout (aire `{area}`, niveau 2).

1. **Le DIS** (section @@ref:dis@@). Sur `lan_r2`, trouvez le DIS de `lan_seg` (`show isis
   interface detail`, `show isis neighbor detail`) et le pseudo-nœud dans la base. Faites de
   `lan_r3` le DIS de `lan_seg` en donnant à son interface la priorité **{prio}**. Que devient le
   pseudo-nœud ?
2. **Les métriques** (section @@ref:metrics@@). Combien `lan_r2` a-t-il de chemins vers
   `lan_lan4` ? Donnez au lien `lan_l14` la métrique **{metric}**, à ses **deux** extrémités, puis
   regardez à nouveau les routes de `lan_r1` et de `lan_r2` vers `lan_lan4`.
3. **La surcharge** (section @@ref:overload@@). `lan_r1` doit partir en maintenance : mettez-le en
   surcharge. Vérifiez dans la base de `lan_r2` le bit `OL`, et que `lan_h4` joint encore
   l'adresse de bouclage de `lan_r1`.
""").format(area=d.lan_area, prio=d.lan_priority, metric=d.lan_metric)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Au départ `lan_r1` est le DIS (priorité {r1prio}) ; avec la priorité {prio}, `lan_r3` le devient
aussitôt (élection préemptive) : le pseudo-nœud `lan_r1.xx-00` est purgé, `lan_r3.yy-00` le
remplace. Avant le changement de métrique, `lan_r2` a deux chemins de coût 30 vers `lan_lan4` (par
`lan_r1` et par `lan_r3`) ; ensuite, `lan_r1` lui-même passe par `lan_seg` et `lan_r3` (coût 30,
contre {via_l14} par `lan_l14`). La surcharge de `lan_r1` ne change rien à ses propres préfixes.

Évaluation : `lan_dis` (3), `lan_priority` (2), `lan_metric` (2 : une extrémité chacun),
`lan_r1_path` (2 : `lan_r1` vers `lan_lan4` par `lan_r3`), `lan_r2_path` (2 : un seul chemin, par
`lan_r3`), `lan_overload` (3 : bit OL de la LSP de `lan_r1` dans la base de `lan_r2`),
`lan_overload_own` (1 : `lan_h4` joint `lan_r1-lo`, compté avec le bit OL).
"""), solution=_vtysh_text(ns.solution_lan()), r1prio=LAN_R1_PRIORITY, prio=d.lan_priority,
            via_l14=d.lan_metric + 10)),
        )
        cheat_lan = {'csnp': '10', 'preemptive': 'yes', 'metric': '30', 'narrow': '63', 'pseudonode': '0'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site lan"),
            hash="42dffa4af9a8e853",
            description=tr("""
- intervalle (en secondes) entre deux CSNP du DIS : @@{csnp:[0-9]+}@@
- un routeur qui arrive avec une meilleure priorité devient DIS sans attendre :
  @@{preemptive:>oui>>>yes|non, il faut relancer IS-IS sur le DIS>>>no|seulement au niveau 1>>>level1}@@
- métrique, dans la LSP du pseudo-nœud, des liens vers les routeurs du réseau : @@{pseudonode:[0-9]+}@@
- coût de la route de `lan_r1` vers `lan_lan4` après le changement de métrique : @@{metric:[0-9]+}@@
- plus grande métrique d'interface possible avec `metric-style narrow` : @@{narrow:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.** **10** s ; **oui** ; **0** ; **30** (`lan_seg` 10 + `lan_l34` 10 + préfixe 10) ;
**63** (6 bits).

Évaluation : `lan_q_csnp`, `lan_q_pseudonode`, `lan_q_metric`, `lan_q_narrow` (1 chacun) et, pour
l'enseignant seulement, `lan_q_preemptive` (1).
""")),
            cheat_answers={"final": cheat_lan, "solve_part3": cheat_lan},
        )
        r3seg = (lan_if['lan_r3'].get(iface('lan_r3', seg)) or {}).get('levels', {}).get(2) or {}
        self.add_grade_element(
            title=no_tr("lan_dis"), max_grade=3, grade_part=part3, grade=3 * int(r3seg.get('is_dis') is True),
            description=tr("lan_r3 est le DIS de lan_seg"),
        )
        self.add_grade_element(
            title=no_tr("lan_priority"), max_grade=2, grade_part=part3,
            grade=2 * int(r3seg.get('priority') == d.lan_priority), description=tr("priorité de lan_r3"),
        )
        metrics = [((lan_if[r].get(iface(r, 'lan_l14')) or {}).get('levels', {}).get(2) or {}).get('metric')
                   for r in ('lan_r1', 'lan_r4')]
        self.add_grade_element(
            title=no_tr("lan_metric"), max_grade=2, grade_part=part3,
            grade=sum(int(m == d.lan_metric) for m in metrics), description=tr("métrique de lan_l14"),
        )
        r3_on_seg = str(addr('lan_r3', seg))
        self.add_grade_element(
            title=no_tr("lan_r1_path"), max_grade=2, grade_part=part3,
            grade=2 * int(gateways(lan_k['lan_r1'], net('lan_lan4')) == [r3_on_seg]),
            description=tr("lan_r1 joint lan_lan4 par lan_r3"),
        )
        self.add_grade_element(
            title=no_tr("lan_r2_path"), max_grade=2, grade_part=part3,
            grade=2 * int(gateways(lan_k['lan_r2'], net('lan_lan4')) == [r3_on_seg]),
            description=tr("un seul chemin de lan_r2 vers lan_lan4"),
        )
        overload = any(lsp['ol'] for lsp in isis_lsps_of(lan_db, 2, names('lan_r1'), pseudonode=False))
        self.add_grade_element(
            title=no_tr("lan_overload"), max_grade=3, grade_part=part3, grade=3 * int(overload),
            description=tr("lan_r1 en surcharge"),
        )
        self.add_grade_element(
            title=no_tr("lan_overload_own"), max_grade=1, grade_part=part3, grade=int(overload and lan_ping_lo),
            description=tr("lan_r1 reste joignable en surcharge"),
        )
        self.add_grade_element(
            title=no_tr("lan_q_csnp"), max_grade=1, grade_part=part3, grade=int(_int(q3.get('csnp')) == 10),
            description=tr("intervalle des CSNP"),
        )
        self.add_grade_element(
            title=no_tr("lan_q_pseudonode"), max_grade=1, grade_part=part3,
            grade=int(_int(q3.get('pseudonode')) == 0), description=tr("métrique du pseudo-nœud"),
        )
        self.add_grade_element(
            title=no_tr("lan_q_metric"), max_grade=1, grade_part=part3, grade=int(_int(q3.get('metric')) == 30),
            description=tr("coût après le changement de métrique"),
        )
        self.add_grade_element(
            title=no_tr("lan_q_narrow"), max_grade=1, grade_part=part3, grade=int(_int(q3.get('narrow')) == 63),
            description=tr("métrique narrow maximale"),
        )
        self.add_grade_element(
            title=no_tr("lan_q_preemptive"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('preemptive')) == 'yes'), description=tr("élection préemptive"),
        )

        # =====================================================================
        # Part 4 — authentication (auth)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — authentification (site auth)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Authentification"),
            hash="f9ee39ec206be651",
            description=tr("""
`auth_r1` et `auth_r2` sont reliés par le lien `auth_l12` ; l'hôte `auth_h1` est derrière
`auth_r1`, l'hôte `auth_h2` derrière `auth_r2`. IS-IS est configuré sur les deux routeurs (aire
`{area}`, niveau 2), mais `auth_r2`, géré par une autre équipe (pas de terminal), exige une
authentification (section @@ref:auth@@) :

- les IIH du lien `auth_l12` sont signés avec HMAC-MD5 et le mot de passe **`{hello}`** ;
- les LSP de niveau 2 sont signées avec HMAC-MD5 et le mot de passe **`{domain}`**.

1. Regardez les voisins de `auth_r1` : que voit-il de `auth_r2` ? Pourquoi `auth_h1` ne joint-il pas
   `auth_h2` ?
2. Configurez l'authentification des IIH sur l'interface de `auth_r1`, puis vérifiez à nouveau le
   voisinage et la base de données de `auth_r1`. Que manque-t-il encore ?
3. Configurez le mot de passe des PDU de niveau 2 et vérifiez que `auth_h1` joint `auth_h2`.
""").format(area=d.auth_area, hello=d.auth_hello_key, domain=d.auth_domain_key)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Au départ, `auth_r1` (sans mot de passe) accepte les IIH signés de `auth_r2` et l'affiche
`Initializing`, mais `auth_r2` rejette les IIH non signés de `auth_r1` : il ne le voit pas. Avec le seul
mot de passe des IIH, l'adjacence est `Up` des deux côtés et `auth_r1` apprend les préfixes de
`auth_r2`, mais `auth_r2` rejette les LSP non signées de `auth_r1` : il n'a pas de route vers
`auth_lan1`.

Évaluation : `auth_adj` (4 : l'adjacence vue par `auth_r2`), `auth_lsdb` (3 : `auth_r2` a une route
IS-IS vers `auth_lan1`), `auth_md5` (2 : les deux mots de passe en `md5` sur `auth_r1`), `auth_ping`
(1).
"""), solution=_vtysh_text(ns.solution_auth()))),
        )
        cheat_auth = {'tlv': '10', 'domain': 'l2_lsp_snp'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site auth"),
            hash="4e49ab3a80e6d444",
            description=tr("""
- numéro du TLV qui porte l'authentification : @@{tlv:[0-9]+}@@
- `domain-password` protège :
  @@{domain:>les LSP de niveau 2>>>l2_lsp_snp|les IIH de toutes les interfaces>>>iih|les LSP de niveau 1>>>l1_lsp|tout le trafic IP entre les routeurs>>>ip}@@
""")
            + instructor(tr("""
**Solution.** TLV **10** ; **les LSP de niveau 2** (FRR ne signe les CSNP et PSNP que si on le lui
demande : `authenticate snp send-only`).

Évaluation : `auth_q_tlv` (1) et, pour l'enseignant seulement, `auth_q_domain` (1).
""")),
            cheat_answers={"final": cheat_auth, "solve_part4": cheat_auth},
        )
        self.add_grade_element(
            title=no_tr("auth_adj"), max_grade=4, grade_part=part4,
            grade=4 * int(isis_adjacency_up(auth_nb, names('auth_r1'), iface('auth_r2', 'auth_l12'), 2)),
            description=tr("adjacence vue par auth_r2"),
        )
        self.add_grade_element(
            title=no_tr("auth_lsdb"), max_grade=3, grade_part=part4,
            grade=3 * int(bool(isis_route(auth_k, net('auth_lan1')))),
            description=tr("auth_r2 accepte les LSP de auth_r1"),
        )
        hello_pw = isis_if(auth_cfg, 'auth_r1', 'auth_l12').get('password') or {}
        domain_pw = auth_cfg['router_isis'].get('domain_password') or {}
        self.add_grade_element(
            title=no_tr("auth_md5"), max_grade=2, grade_part=part4,
            grade=int(hello_pw.get('type') == 'md5') + int(domain_pw.get('type') == 'md5'),
            description=tr("mots de passe md5 sur auth_r1"),
        )
        self.add_grade_element(
            title=no_tr("auth_ping"), max_grade=1, grade_part=part4, grade=int(all(auth_ping)),
            description=tr("auth_h1 et auth_h2 se joignent"),
        )
        self.add_grade_element(
            title=no_tr("auth_q_tlv"), max_grade=1, grade_part=part4, grade=int(_int(q4.get('tlv')) == 10),
            description=tr("TLV d'authentification"),
        )
        self.add_grade_element(
            title=no_tr("auth_q_domain"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
            grade=int(_norm(q4.get('domain')) == cheat_auth['domain']), description=tr("rôle de domain-password"),
        )

        # =====================================================================
        # Part 5 — troubleshooting (fix)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — dépannage (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Dépannage"),
            hash="6e542bbb5a18b734",
            description=tr("""
Les routeurs `fix_r1` à `fix_r4` forment une ligne ; l'hôte `fix_h1` est derrière `fix_r1`, l'hôte
`fix_h4` derrière `fix_r4`. Le plan prévu : toute la ligne dans l'aire **`{area}`**, `fix_r1` au
niveau 1, `fix_r2` aux niveaux 1 et 2, `fix_r3` et `fix_r4` au niveau 2, des liens point à point.
`fix_r2` annonce au niveau 2 le réseau de `fix_h1` (une route statique redistribuée, section
@@ref:l1-to-l2@@).

Ce site a été livré avec **quatre pannes** : `fix_h1` ne joint pas `fix_h4`. Trouvez-les et
corrigez-les, sans changer le plan (section @@ref:diagnostic@@). Pour chaque lien, vérifiez
l'adjacence **des deux côtés** (`show isis neighbor`) ; lisez la configuration (`show
running-config`), les interfaces (`show isis interface detail`, `ip link`), la base de données, et le
journal `/var/log/frr/frr.log`.
""").format(area=d.fix_area)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`fix_r4` : `{mtu_cmd}` (la MTU revient à 1500). Les pannes : aire `{wrong}` sur `fix_r1`
(niveau 1 : aucune adjacence avec `fix_r2`, d'une autre aire) ; type de réseau à diffusion sur
`fix_r3` vers `fix_r2` (`p2p hello on non p2p circuit` dans le journal de `fix_r3`, rien dans celui de
`fix_r2`) ; MTU de {mtu} sur `fix_r4`
(les IIH de 1500 octets de `fix_r3` sont jetés : `fix_r3` voit `fix_r4` `Initializing`, `fix_r4` ne
voit rien) ;
`set-overload-bit` sur `fix_r3`, routeur de transit (adjacences `Up`, mais aucun chemin ne passe par
lui).

Évaluation : `fix_adj_12`, `fix_adj_23`, `fix_adj_34` (4 chacun : l'adjacence vue des deux côtés),
`fix_overload` (3 : la LSP de `fix_r3` sans bit OL), `fix_ping` (3).
"""), solution=_vtysh_text({r: c for r, items in ns.solution_fix().items() for kind, c in items
                            if kind == 'vtysh'}),
            mtu_cmd=ns.solution_fix()['fix_r4'][0][1], wrong=d.fix_wrong_area, mtu=FIX_MTU)),
        )
        cheat_fix = {'f12': 'area', 'f23': 'network', 'f34': 'mtu', 'transit': 'overload'}
        causes = {'fr': "aires différentes>>>area|types de réseau différents>>>network|MTU différentes>>>mtu|"
                        "mots de passe différents>>>password|bit de surcharge>>>overload",
                  'en': "different areas>>>area|different network types>>>network|different MTUs>>>mtu|"
                        "different passwords>>>password|overload bit>>>overload",
                  'de': "verschiedene Areas>>>area|verschiedene Netztypen>>>network|verschiedene MTUs>>>mtu|"
                        "verschiedene Passwörter>>>password|Overload-Bit>>>overload"}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Les causes des pannes"),
            hash="edfa9678500abc96",
            description=_by_language(tr("""
- cause de l'absence d'adjacence entre `fix_r1` et `fix_r2` : @@{{f12:>{causes}}}@@
- cause de l'absence d'adjacence entre `fix_r2` et `fix_r3` : @@{{f23:>{causes}}}@@
- cause de l'adjacence vue d'un seul côté entre `fix_r3` et `fix_r4` : @@{{f34:>{causes}}}@@
- cause de l'absence de chemin à travers `fix_r3` une fois les adjacences rétablies :
  @@{{transit:>{causes}}}@@
"""), causes=causes)
            + instructor(tr("""
**Solution.** Aires différentes ; types de réseau différents ; MTU différentes ; bit de surcharge.

Évaluation, pour l'enseignant seulement : `fix_q_12`, `fix_q_23`, `fix_q_34`, `fix_q_transit` (1
chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_part5": cheat_fix},
        )
        self.add_grade_element(
            title=no_tr("fix_adj_12"), max_grade=4, grade_part=part5,
            grade=4 * int(fix_both('fix_r1', 'fix_r2', 'fix_l12', 1)), description=tr("adjacence fix_r1 – fix_r2"),
        )
        self.add_grade_element(
            title=no_tr("fix_adj_23"), max_grade=4, grade_part=part5,
            grade=4 * int(fix_both('fix_r2', 'fix_r3', 'fix_l23', 2)), description=tr("adjacence fix_r2 – fix_r3"),
        )
        self.add_grade_element(
            title=no_tr("fix_adj_34"), max_grade=4, grade_part=part5,
            grade=4 * int(fix_both('fix_r3', 'fix_r4', 'fix_l34', 2)), description=tr("adjacence fix_r3 – fix_r4"),
        )
        own = isis_lsps_of(fix_db, 2, names('fix_r3'), pseudonode=False)
        self.add_grade_element(
            title=no_tr("fix_overload"), max_grade=3, grade_part=part5,
            grade=3 * int(bool(own) and not any(lsp['ol'] for lsp in own)),
            description=tr("fix_r3 n'est plus en surcharge"),
        )
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=3, grade_part=part5, grade=3 * int(all(fix_ping)),
            description=tr("fix_h1 et fix_h4 se joignent"),
        )
        for key, title_key, text in (('f12', 'fix_q_12', tr("cause de la panne fix_r1 – fix_r2")),
                                     ('f23', 'fix_q_23', tr("cause de la panne fix_r2 – fix_r3")),
                                     ('f34', 'fix_q_34', tr("cause de la panne fix_r3 – fix_r4")),
                                     ('transit', 'fix_q_transit', tr("cause de l'absence de transit"))):
            self.add_grade_element(
                title=no_tr(title_key), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                grade=int(_norm(q5.get(key)) == cheat_fix[key]), description=text,
            )

        # =====================================================================
        # Bonus — external routes (ext)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("bonus"), tr("Bonus — routes externes (site ext)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Routes externes (bonus)"),
            hash="51d9cd86ac6e10c7",
            description=tr("""
`ext_r1` et `ext_r2` forment un petit domaine IS-IS (aire `{area}`, niveau 2) ; l'hôte `ext_h2` est
derrière `ext_r2`. `ext_r1` est aussi relié, par le réseau `ext_wan` (hors IS-IS), au routeur
`ext_isp` d'un fournisseur d'accès, derrière lequel se trouve le serveur `internet` ({server}).
`ext_r1` a deux routes statiques dans FRR : vers `{public}` et une route par défaut, toutes deux
par `ext_isp`.

Faites annoncer par `ext_r1`, au niveau 2, sa route statique vers `{public}` et une route par
défaut (section @@ref:external@@), puis vérifiez les routes de `ext_r2` et que `ext_h2` joint
`internet`.
""").format(area=d.ext_area, server=EXT_SERVER, public=EXT_PUBLIC)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`redistribute ipv4 static` n'annonce que `{public}` : la route par défaut demande
`default-information originate`.

Évaluation (bonus) : `ext_static` (2 : route IS-IS de `ext_r2` vers `{public}`), `ext_default`
(2 : route par défaut IS-IS sur `ext_r2`), `ext_ping` (2 : `ext_h2` joint `internet`).
"""), solution=_vtysh_text(ns.solution_external()), public=EXT_PUBLIC)),
        )
        self.add_grade_element(
            title=no_tr("ext_static"), max_grade=2, grade_part=part6, bonus=True,
            grade=2 * int(gateways(ext_k, EXT_PUBLIC) == [str(addr('ext_r1', 'ext_l12'))]),
            description=tr("route vers le réseau externe annoncée"),
        )
        self.add_grade_element(
            title=no_tr("ext_default"), max_grade=2, grade_part=part6, bonus=True,
            grade=2 * int(gateways(ext_k, "0.0.0.0/0") == [str(addr('ext_r1', 'ext_l12'))]),
            description=tr("route par défaut annoncée"),
        )
        self.add_grade_element(
            title=no_tr("ext_ping"), max_grade=2, grade_part=part6, bonus=True, grade=2 * int(ext_ping),
            description=tr("ext_h2 joint internet"),
        )


_TRANSLATIONS = {'en': {
    "IS-IS : routage dynamique": "IS-IS: dynamic routing",
    """
**Sommaire**
""": """
**Contents**
""",
    "Principe d'IS-IS": "Principles of IS-IS",
    """
**IS-IS** (*Intermediate System to Intermediate System*, norme ISO/IEC 10589, étendue à IP par la
RFC 1195) est, comme OSPF, un protocole de routage **intérieur** (IGP) à **état de liens** : chaque
routeur décrit ses voisins et ses préfixes dans des **LSP** (*Link State PDU*), les LSP sont
**inondées** à tous les routeurs, chacun possède la même base de données (LSDB) et calcule ses
routes avec l'algorithme de **Dijkstra** (SPF). Le vocabulaire vient de l'OSI : un routeur est un
**IS** (*Intermediate System*), un hôte un **ES** (*End System*), un paquet une **PDU**.

Deux particularités le distinguent d'OSPF :

- IS-IS **n'est pas transporté par IP** : ses PDU sont posées directement dans des trames Ethernet
  (encapsulation LLC 802.2, SAP `0xFE`, premier octet de la PDU `0x83`), envoyées à des adresses
  MAC multicast. Un routeur IS-IS n'a pas besoin d'adresse IP pour trouver ses voisins, et une
  machine d'un autre réseau ne peut pas lui envoyer de PDU ;
- ses PDU sont des listes de **TLV** (*Type, Length, Value*) : ajouter une fonction (IPv6,
  métriques larges, segment routing…) consiste à définir un TLV, que les routeurs plus anciens
  ignorent. IS-IS n'a pas eu besoin d'une nouvelle version pour IPv6.

Il est très utilisé par les opérateurs (cœurs de réseau, avec MPLS) et dans les centres de données.

| | OSPF (v2) | IS-IS |
|---|---|---|
| transport | IP, protocole 89 | trames de niveau 2 (LLC) |
| identifiant | router-id (32 bits) | system-id (48 bits), dans le NET |
| hiérarchie | aires autour de l'aire 0, ABR à cheval sur deux aires | niveaux 1 et 2, frontière des aires sur les liens |
| réseau à diffusion | DR et BDR, élection non préemptive | DIS, élection préemptive, sans secours |
| métrique par défaut | référence ÷ bande passante | 10 sur toutes les interfaces |
| extensions | nouveaux types de LSA, OSPFv3 pour IPv6 | nouveaux TLV, même protocole pour IPv6 |
| temporisateurs | identiques aux deux extrémités | chacun annonce le délai qu'il impose |
""": """
**IS-IS** (*Intermediate System to Intermediate System*, standard ISO/IEC 10589, extended to IP by
RFC 1195) is, like OSPF, an **interior** routing protocol (IGP) of the **link-state** family: each
router describes its neighbours and its prefixes in **LSPs** (*Link State PDU*), the LSPs are
**flooded** to every router, each one holds the same database (LSDB) and computes its routes with
the **Dijkstra** algorithm (SPF). The vocabulary comes from OSI: a router is an **IS**
(*Intermediate System*), a host an **ES** (*End System*), a packet a **PDU**.

Two features set it apart from OSPF:

- IS-IS **is not carried over IP**: its PDUs are placed directly in Ethernet frames (802.2 LLC
  encapsulation, SAP `0xFE`, first byte of the PDU `0x83`), sent to multicast MAC addresses. An
  IS-IS router needs no IP address to find its neighbours, and a machine on another network cannot
  send it a PDU;
- its PDUs are lists of **TLVs** (*Type, Length, Value*): adding a feature (IPv6, wide metrics,
  segment routing…) means defining a TLV, which older routers ignore. IS-IS did not need a new
  version for IPv6.

It is widely used by operators (network cores, with MPLS) and in data centres.

| | OSPF (v2) | IS-IS |
|---|---|---|
| transport | IP, protocol 89 | layer 2 frames (LLC) |
| identifier | router-id (32 bits) | system-id (48 bits), in the NET |
| hierarchy | areas around area 0, ABRs straddling two areas | levels 1 and 2, area boundaries on the links |
| broadcast network | DR and BDR, non-preemptive election | DIS, preemptive election, no backup |
| default metric | reference ÷ bandwidth | 10 on every interface |
| extensions | new LSA types, OSPFv3 for IPv6 | new TLVs, the same protocol for IPv6 |
| timers | identical at both ends | each router announces the delay it imposes |
""",
    "Adresses : le NET": "Addresses: the NET",
    """
Un routeur IS-IS est identifié par son **NET** (*Network Entity Title*), une adresse OSI (NSAP)
écrite en hexadécimal par groupes séparés de points :

```
49.0001.1920.0000.2012.00
\\_____/ \\____________/ \\/
  aire     system-id   NSEL
```

- **l'aire** (*area address*, 1 à 13 octets) : ici `49.0001`. Son premier octet est l'**AFI** ;
  `49` désigne des adresses **privées** (l'équivalent de la RFC 1918), utilisées par presque tous
  les réseaux IS-IS ;
- **le system-id** (6 octets) : l'identifiant **unique** du routeur dans le domaine, l'équivalent
  du router-id d'OSPF ;
- **le NSEL** (1 octet) : toujours `00` pour un routeur.

Une convention répandue fabrique le system-id à partir de l'adresse de l'interface de bouclage :
chaque octet est écrit sur trois chiffres décimaux, puis les douze chiffres sont regroupés par
quatre : `192.0.2.12` → `192.000.002.012` → `1920.0000.2012`.

Un routeur peut avoir jusqu'à trois NET, avec le même system-id et des aires différentes (pour
renuméroter ou fusionner des aires sans coupure). Les commandes de FRR affichent les routeurs par
leur nom (TLV *dynamic hostname*) quand ils l'annoncent, sinon par leur system-id.
""": """
An IS-IS router is identified by its **NET** (*Network Entity Title*), an OSI address (NSAP)
written in hexadecimal, in groups separated by dots:

```
49.0001.1920.0000.2012.00
\\_____/ \\____________/ \\/
  area     system-id   NSEL
```

- **the area** (*area address*, 1 to 13 bytes): here `49.0001`. Its first byte is the **AFI**;
  `49` denotes **private** addresses (the equivalent of RFC 1918), used by almost every IS-IS
  network;
- **the system-id** (6 bytes): the **unique** identifier of the router in the domain, the
  equivalent of the OSPF router-id;
- **the NSEL** (1 byte): always `00` for a router.

A widespread convention builds the system-id from the address of the loopback interface: each
byte is written as three decimal digits, then the twelve digits are grouped by four:
`192.0.2.12` → `192.000.002.012` → `1920.0000.2012`.

A router may have up to three NETs, with the same system-id and different areas (to renumber or
merge areas without an outage). The FRR commands show the routers by their name (TLV *dynamic
hostname*) when they announce it, otherwise by their system-id.
""",
    "PDU, TLV et inondation": "PDUs, TLVs and flooding",
    """
| PDU | rôle |
|-----|------|
| **IIH** (*IS-IS Hello*) | découverte des voisins et maintien des adjacences : sur un réseau à diffusion un type par niveau (L1, L2), sur un lien point à point un seul |
| **LSP** (*Link State PDU*) | description d'un routeur : ses voisins avec la métrique, ses préfixes, ses aires, son nom… Identifiée par son **LSP-ID** : `system-id.pseudo-nœud-fragment`, par exemple `1920.0000.2012.00-00` |
| **CSNP** (*Complete Sequence Numbers PDU*) | la liste de toutes les LSP connues (identifiant, numéro de séquence), pour comparer les bases |
| **PSNP** (*Partial SNP*) | demande d'une LSP manquante, ou accusé de réception d'une LSP sur un lien point à point |

Une LSP porte un numéro de séquence (la plus récente l'emporte) et une durée de vie restante
(1200 s au plus) ; son auteur la rafraîchit avant qu'elle n'expire, et la régénère quand quelque
chose change (FRR attend jusqu'à 30 s entre deux générations d'une même LSP : un nouveau préfixe
peut mettre ce temps à apparaître chez les voisins). `show isis database` affiche la base :
la colonne `ATT/P/OL` donne trois bits de la LSP (sections @@ref:att@@ et @@ref:overload@@).

| TLV | contenu |
|-----|---------|
| 1 | adresses d'aire |
| 10 | authentification |
| 22 | voisins IS avec leur métrique (*extended IS reachability*) |
| 129 | protocoles supportés (NLPID : `0xCC` pour IPv4, `0x8E` pour IPv6) |
| 132 | adresses IPv4 de l'interface |
| 135 | préfixes IPv4 avec leur métrique (*extended IP reachability*) |
| 137 | nom du routeur (*dynamic hostname*) |
| 240 | état de l'adjacence sur un lien point à point (*three-way handshake*) |
""": """
| PDU | role |
|-----|------|
| **IIH** (*IS-IS Hello*) | discovering neighbours and maintaining adjacencies: on a broadcast network one type per level (L1, L2), on a point-to-point link a single one |
| **LSP** (*Link State PDU*) | description of a router: its neighbours with the metric, its prefixes, its areas, its name… Identified by its **LSP-ID**: `system-id.pseudonode-fragment`, for example `1920.0000.2012.00-00` |
| **CSNP** (*Complete Sequence Numbers PDU*) | the list of every known LSP (identifier, sequence number), to compare the databases |
| **PSNP** (*Partial SNP*) | request for a missing LSP, or acknowledgement of an LSP on a point-to-point link |

An LSP carries a sequence number (the most recent one wins) and a remaining lifetime (1200 s at
most); its author refreshes it before it expires, and regenerates it when something changes (FRR
waits up to 30 s between two generations of the same LSP: a new prefix may take that long to
appear at the neighbours). `show isis database` shows the database: the `ATT/P/OL` column gives
three bits of the LSP (sections @@ref:att@@ and @@ref:overload@@).

| TLV | content |
|-----|---------|
| 1 | area addresses |
| 10 | authentication |
| 22 | IS neighbours with their metric (*extended IS reachability*) |
| 129 | supported protocols (NLPID: `0xCC` for IPv4, `0x8E` for IPv6) |
| 132 | IPv4 addresses of the interface |
| 135 | IPv4 prefixes with their metric (*extended IP reachability*) |
| 137 | name of the router (*dynamic hostname*) |
| 240 | state of the adjacency on a point-to-point link (*three-way handshake*) |
""",
    "Adjacences": "Adjacencies",
    """
Chaque interface où IS-IS est actif envoie des **IIH** à une adresse MAC multicast :
`01:80:c2:00:00:14` (IIH de niveau 1 sur un réseau à diffusion), `01:80:c2:00:00:15` (niveau 2),
`09:00:2b:00:00:05` (lien point à point). Deux routeurs forment une **adjacence** quand leurs IIH
sont compatibles : niveaux compatibles, une aire commune pour le niveau 1, même type de réseau,
même authentification, et des IIH qui passent. Sur un lien point à point, l'état passe de `Down` à
`Initializing` (j'entends le voisin) puis `Up` (il m'entend aussi).

### @@sec:timers@@ Temporisateurs

FRR envoie un IIH toutes les **3 s** (`isis hello-interval`) et déclare un voisin mort au bout de
`hello-interval × hello-multiplier` = 3 × 10 = **30 s** sans IIH. Ce délai (*holding time*) est
annoncé dans chaque IIH : c'est le voisin qui l'impose, et les deux extrémités n'ont pas besoin des
mêmes réglages (au contraire d'OSPF). `show isis neighbor` affiche le temps restant.

### @@sec:padding@@ Remplissage des IIH

IS-IS remplit ses IIH jusqu'à la MTU de l'interface (*hello padding* : avec une MTU de 1500, des
trames de 1500 octets). Une interface dont la MTU est plus petite jette ces trames : le routeur qui
a la petite MTU ne voit pas son voisin. Un écart de MTU est ainsi détecté dès la formation de
l'adjacence, avant qu'il ne coupe le trafic. Il apparaît **d'un seul côté** : le routeur qui a la
grande MTU reçoit les IIH (plus petites) de son voisin et l'affiche `Initializing` (ou le garde
`Up` si l'adjacence existait quand la MTU a changé), l'autre ne voit rien. Vérifiez toujours une
adjacence des deux côtés.
""": """
Each interface where IS-IS is active sends **IIHs** to a multicast MAC address:
`01:80:c2:00:00:14` (level 1 IIHs on a broadcast network), `01:80:c2:00:00:15` (level 2),
`09:00:2b:00:00:05` (point-to-point link). Two routers form an **adjacency** when their IIHs are
compatible: compatible levels, a common area for level 1, the same network type, the same
authentication, and IIHs that get through. On a point-to-point link, the state goes from `Down` to
`Initializing` (I hear the neighbour) then `Up` (it hears me too).

### @@sec:timers@@ Timers

FRR sends an IIH every **3 s** (`isis hello-interval`) and declares a neighbour dead after
`hello-interval × hello-multiplier` = 3 × 10 = **30 s** without an IIH. This delay (*holding time*)
is announced in every IIH: it is set by the neighbour, and the two ends do not need the same
settings (unlike OSPF). `show isis neighbor` shows the remaining time.

### @@sec:padding@@ Padding of the IIHs

IS-IS pads its IIHs up to the MTU of the interface (*hello padding*: with an MTU of 1500, frames of
1500 bytes). An interface with a smaller MTU drops these frames: the router with the small MTU
does not see its neighbour. An MTU mismatch is thus detected as soon as the adjacency forms, before
it cuts any traffic. It shows **on one side only**: the router with the large MTU receives the
(smaller) IIHs of its neighbour and shows it `Initializing` (or keeps it `Up` if the adjacency
existed when the MTU changed), the other one sees nothing. Always check an adjacency on both
sides.
""",
    "Niveaux et aires": "Levels and areas",
    """
Un domaine IS-IS a une hiérarchie à **deux niveaux** :

- le **niveau 1** (L1) : le routage à l'intérieur d'une **aire** ; un routeur L1 ne connaît que
  les routeurs et les préfixes de son aire ;
- le **niveau 2** (L2) : le routage entre les aires, la **dorsale** (*backbone*). L'ensemble des
  routeurs L2 doit être **connexe**.

Chaque routeur a un type (`is-type`) : `level-1`, `level-2-only` ou `level-1-2` (la valeur par
défaut de FRR). Un routeur L1/L2 tient **deux bases**, une par niveau, et fait deux calculs SPF ; il
remplit le rôle de l'ABR d'OSPF. Différence essentielle avec OSPF : **un routeur appartient tout
entier à une aire, la frontière entre les aires passe sur les liens**.

| adjacence | condition |
|-----------|-----------|
| niveau 1 | les deux routeurs font du L1 et ont **au moins une aire en commun** |
| niveau 2 | les deux routeurs font du L2, **quelles que soient leurs aires** |

Un routeur L1 et un routeur L1/L2 d'aires différentes ne forment donc **aucune** adjacence. Sur un
routeur L1/L2, `isis circuit-type level-1 | level-2-only | level-1-2` (mode interface) limite les
niveaux d'une interface : inutile d'envoyer des IIH de niveau 1 à un routeur qui ne fait que du
niveau 2, ou l'inverse.

### @@sec:att@@ Le bit ATT et la route par défaut

Un routeur L1 ne connaît pas les autres aires. Un routeur L1/L2 relié au niveau 2 positionne le
bit **ATT** (*attached*) dans sa LSP de niveau 1 (la norme le demande quand il joint une autre aire ;
FRR le fait dès qu'il a une adjacence de niveau 2). Les routeurs L1 de l'aire installent alors une
**route par défaut** vers le routeur L1/L2 le plus proche, avec pour métrique la distance jusqu'à
lui. C'est l'équivalent d'une aire *totally stubby* d'OSPF, et c'est le fonctionnement normal d'une
aire IS-IS.

Un routeur L1 qui a plusieurs sorties prend la plus proche, pas forcément celle qui mène au
meilleur chemin vers la destination. Pour l'éviter, un routeur L1/L2 peut injecter des préfixes L2
choisis dans le niveau 1 (*route leaking*, RFC 5302, avec un bit *up/down* qui empêche les
boucles) ; FRR ne le propose pas.

### @@sec:l1-to-l2@@ Les préfixes d'une aire au niveau 2

Dans l'autre sens, la norme veut qu'un routeur L1/L2 annonce au niveau 2 les préfixes qu'il a
appris au niveau 1 : le niveau 2 connaît ainsi toutes les aires. **FRR ne le fait pas** : un
routeur L1/L2 n'annonce au niveau 2 que ses propres réseaux, et les réseaux des routeurs de niveau
1 sont injoignables depuis les autres aires. Il faut lui faire annoncer les préfixes de son aire, de
préférence sous la forme d'un **résumé** : une route statique sans issue (`blackhole`) vers un
préfixe qui couvre toute l'aire, redistribuée au niveau 2 (section @@ref:external@@) :

```
ip route <préfixe de l'aire> blackhole
router isis <nom>
 redistribute ipv4 static level-2
```

Par exemple, pour une aire dont tous les réseaux sont dans `172.16.36.0/22` :
`ip route 172.16.36.0/22 blackhole`.

Les routeurs de niveau 2 lui envoient alors tout le trafic destiné à l'aire, et il l'achemine avec
ses routes de niveau 1, plus précises (la route `blackhole` ne sert qu'aux adresses de l'aire qui
n'existent pas). Le plan d'adressage doit s'y prêter : les réseaux d'une aire contigus, dans un
préfixe qui ne contient rien d'autre. Une route statique vers un seul réseau, par le routeur de
niveau 1 qui y mène, convient aussi.
""": """
An IS-IS domain has a **two-level** hierarchy:

- **level 1** (L1): routing inside an **area**; an L1 router knows only the routers and the
  prefixes of its own area;
- **level 2** (L2): routing between the areas, the **backbone**. The set of L2 routers must be
  **contiguous**.

Each router has a type (`is-type`): `level-1`, `level-2-only` or `level-1-2` (FRR's default
value). An L1/L2 router keeps **two databases**, one per level, and runs two SPF computations; it
plays the role of the OSPF ABR. An essential difference with OSPF: **a router belongs entirely to
one area, the boundary between the areas runs over the links**.

| adjacency | condition |
|-----------|-----------|
| level 1 | both routers run L1 and have **at least one area in common** |
| level 2 | both routers run L2, **whatever their areas** |

An L1 router and an L1/L2 router of different areas therefore form **no** adjacency at all. On an
L1/L2 router, `isis circuit-type level-1 | level-2-only | level-1-2` (interface mode) restricts the
levels of an interface: there is no point in sending level 1 IIHs to a router that runs level 2
only, or the reverse.

### @@sec:att@@ The ATT bit and the default route

An L1 router does not know the other areas. An L1/L2 router connected to level 2 sets the **ATT**
(*attached*) bit in its level 1 LSP (the standard asks for it when the router reaches another
area; FRR does it as soon as it has a level 2 adjacency). The L1 routers of the area then install a
**default route** towards the nearest L1/L2 router, with the distance to it as the metric. It is
the equivalent of an OSPF *totally stubby* area, and it is the normal operation of an IS-IS area.

An L1 router with several exits takes the nearest one, not necessarily the one leading to the best
path towards the destination. To avoid this, an L1/L2 router can inject chosen L2 prefixes into
level 1 (*route leaking*, RFC 5302, with an *up/down* bit that prevents loops); FRR does not offer
it.

### @@sec:l1-to-l2@@ The prefixes of an area in level 2

In the other direction, the standard wants an L1/L2 router to announce in level 2 the prefixes it
learnt in level 1: level 2 thus knows every area. **FRR does not do it**: an L1/L2 router
announces in level 2 only its own networks, and the networks of the level 1 routers are
unreachable from the other areas. It has to be told to announce the prefixes of its area,
preferably as a **summary**: a dead-end static route (`blackhole`) to a prefix covering the whole
area, redistributed in level 2 (section @@ref:external@@):

```
ip route <area prefix> blackhole
router isis <name>
 redistribute ipv4 static level-2
```

For example, for an area whose networks all lie in `172.16.36.0/22`:
`ip route 172.16.36.0/22 blackhole`.

The level 2 routers then send it all the traffic for the area, and it forwards that traffic with
its level 1 routes, which are more specific (the `blackhole` route only serves the addresses of the
area that do not exist). The addressing plan must lend itself to this: the networks of an area
contiguous, within a prefix that contains nothing else. A static route to a single network, via
the level 1 router leading to it, also works.
""",
    "Réseaux à diffusion : le DIS": "Broadcast networks: the DIS",
    """
Sur un réseau à diffusion où se trouvent plusieurs routeurs, IS-IS élit un **DIS** (*Designated
Intermediate System*), un par niveau :

- l'élection se fait sur la **priorité** de l'interface (`isis priority N [level-1 | level-2]`,
  de 0 à 127, **64** par défaut), puis sur l'adresse MAC (SNPA) la plus grande ;
- elle est **préemptive** : un routeur qui arrive avec une meilleure priorité devient DIS aussitôt
  (au contraire du DR d'OSPF), et il n'y a pas de DIS de secours ;
- **tous** les routeurs du réseau forment une adjacence avec tous les autres (pas d'équivalent des
  `DROther` restés en `2-Way` dans OSPF) ;
- le DIS crée un **pseudo-nœud** qui représente le réseau : une LSP dont l'octet de pseudo-nœud du
  LSP-ID n'est pas nul (`r2.4d-00` : le DIS est `r2`), qui liste les routeurs du réseau avec une
  métrique **0**. Chaque routeur du réseau ne déclare qu'un voisin pour ce réseau : le pseudo-nœud ;
- le DIS envoie un **CSNP** toutes les **10 s** : les autres comparent avec leur base et demandent
  par PSNP les LSP qui leur manquent.

Sur un lien qui ne relie que **deux** routeurs, l'élection et le pseudo-nœud ne servent à rien :
`isis network point-to-point` (aux **deux** extrémités) en fait un lien point à point — adjacence
plus rapide, base plus simple. Les deux extrémités doivent avoir le même type de réseau : un IIH
point à point reçu sur une interface à diffusion (ou l'inverse) est ignoré.
""": """
On a broadcast network with several routers, IS-IS elects a **DIS** (*Designated Intermediate
System*), one per level:

- the election is based on the **priority** of the interface (`isis priority N [level-1 | level-2]`,
  from 0 to 127, **64** by default), then on the highest MAC address (SNPA);
- it is **preemptive**: a router arriving with a better priority becomes DIS at once (unlike the
  OSPF DR), and there is no backup DIS;
- **every** router of the network forms an adjacency with every other one (no equivalent of the
  `DROther` routers left in `2-Way` in OSPF);
- the DIS creates a **pseudonode** that represents the network: an LSP whose pseudonode byte in the
  LSP-ID is not zero (`r2.4d-00`: the DIS is `r2`), which lists the routers of the network with a
  metric of **0**. Each router of the network declares a single neighbour for this network: the
  pseudonode;
- the DIS sends a **CSNP** every **10 s**: the others compare it with their database and request
  the LSPs they are missing with PSNPs.

On a link that joins only **two** routers, the election and the pseudonode serve no purpose:
`isis network point-to-point` (at **both** ends) makes it a point-to-point link — faster
adjacency, simpler database. Both ends must have the same network type: a point-to-point IIH
received on a broadcast interface (or the reverse) is ignored.
""",
    "Métriques": "Metrics",
    """
Le **coût** d'un chemin est la somme des métriques des interfaces de sortie traversées, plus la
métrique avec laquelle le préfixe de destination est annoncé (10 pour un réseau connecté). FRR
donne la métrique **10** à toute interface, quelle que soit sa vitesse : `isis metric N
[level-1 | level-2]` (mode interface) la change, sur une extrémité seulement — chaque sens d'un lien
a sa métrique.

| style | TLV | métrique d'une interface | métrique d'un chemin |
|-------|-----|--------------------------|----------------------|
| `narrow` (ISO 10589 d'origine) | 2 et 128 | 6 bits : **1 à 63** | 1023 au plus |
| `wide` (RFC 5305) | 22 et 135 | 24 bits : jusqu'à 16 777 215 | 32 bits |

FRR utilise le style **wide** par défaut (`metric-style wide` en mode `router isis` ; `transition`
émet les deux) : il refuse de passer en `narrow` tant qu'une interface a une métrique supérieure à
63. Tous les routeurs d'un domaine doivent comprendre le même style. À coût égal, une route a
plusieurs prochains sauts (ECMP). `show isis route` affiche le coût de chaque route ; dans le noyau
(`ip route`), les routes d'IS-IS portent `proto isis` et une métrique 20 sans rapport avec le coût.
""": """
The **cost** of a path is the sum of the metrics of the outgoing interfaces crossed, plus the
metric with which the destination prefix is announced (10 for a connected network). FRR gives the
metric **10** to every interface, whatever its speed: `isis metric N
[level-1 | level-2]` (interface mode) changes it, at one end only — each direction of a link has
its own metric.

| style | TLV | metric of an interface | metric of a path |
|-------|-----|--------------------------|----------------------|
| `narrow` (original ISO 10589) | 2 and 128 | 6 bits: **1 to 63** | 1023 at most |
| `wide` (RFC 5305) | 22 and 135 | 24 bits: up to 16,777,215 | 32 bits |

FRR uses the **wide** style by default (`metric-style wide` in `router isis` mode; `transition`
sends both): it refuses to switch to `narrow` while an interface has a metric above 63. Every
router of a domain must understand the same style. With equal costs, a route has several next hops
(ECMP). `show isis route` shows the cost of each route; in the kernel (`ip route`), the IS-IS
routes carry `proto isis` and a metric of 20 that has nothing to do with the cost.
""",
    "Le bit de surcharge": "The overload bit",
    """
Un routeur qui positionne le bit **OL** (*overload*) dans sa LSP (`set-overload-bit`, mode
`router isis`) n'est plus utilisé **comme transit** : les autres routeurs calculent leurs chemins
sans passer par lui. Ses propres préfixes (interface de bouclage, réseaux connectés) restent
joignables. On s'en sert pour retirer un routeur du trafic avant une maintenance, ou à son démarrage
le temps que BGP ait convergé (`set-overload-bit on-startup N`). Oublié après la maintenance, il
coupe tous les chemins qui passaient par ce routeur, alors que toutes les adjacences sont `Up`.
""": """
A router that sets the **OL** (*overload*) bit in its LSP (`set-overload-bit`, `router isis`
mode) is no longer used **as a transit**: the other routers compute their paths without going
through it. Its own prefixes (loopback interface, connected networks) remain reachable. It is used
to take a router out of the traffic before maintenance, or at start-up until BGP has converged
(`set-overload-bit on-startup N`). Forgotten after the maintenance, it cuts every path that went
through that router, while all the adjacencies are `Up`.
""",
    "Authentification": "Authentication",
    """
IS-IS peut signer ses PDU avec un mot de passe, en clair (`clear`, lisible dans les trames) ou avec
**HMAC-MD5** (`md5`, RFC 5304), dans le TLV 10. Trois réglages indépendants :

| réglage (FRR) | mode | protège |
|---------------|------|---------|
| `isis password md5 <mot de passe>` | interface | les **IIH** de l'interface : sans le bon mot de passe, pas d'adjacence |
| `area-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 1** (toute l'aire) |
| `domain-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 2** (tout le domaine) |

- Les CSNP et PSNP peuvent aussi être signés, mais FRR ne le fait pas par défaut : avec
  `area-password` ou `domain-password` seuls, ils partent sans TLV 10 ; l'option
  `authenticate snp send-only`, ajoutée à la fin de la commande, les signe aussi.
- Un routeur qui a un mot de passe rejette les IIH ou les LSP qui n'ont pas le bon. Un routeur
  **sans** mot de passe accepte les PDU signées : il voit son voisin (`Initializing`), qui, lui, ne le voit pas.
- Un routeur qui a un `domain-password` rejette les LSP de niveau 2 non signées : l'adjacence peut
  être `Up` des deux côtés alors que les bases ne se synchronisent pas, et des routes manquent.
""": """
IS-IS can sign its PDUs with a password, in clear text (`clear`, readable in the frames) or with
**HMAC-MD5** (`md5`, RFC 5304), in TLV 10. Three independent settings:

| setting (FRR) | mode | protects |
|---------------|------|---------|
| `isis password md5 <password>` | interface | the **IIHs** of the interface: without the right password, no adjacency |
| `area-password md5 <password>` | `router isis` | the **level 1 LSPs** (the whole area) |
| `domain-password md5 <password>` | `router isis` | the **level 2 LSPs** (the whole domain) |

- CSNPs and PSNPs can be signed too, but FRR does not do it by default: with `area-password` or
  `domain-password` alone, they leave without TLV 10; the option `authenticate snp send-only`,
  added at the end of the command, signs them as well.
- A router that has a password rejects the IIHs or LSPs that do not carry the right one. A router
  **without** a password accepts signed PDUs: it sees its neighbour (`Initializing`), which does
  not see it.
- A router that has a `domain-password` rejects unsigned level 2 LSPs: the adjacency can be `Up` on
  both sides while the databases do not synchronise, and routes are missing.
""",
    "Routes externes": "External routes",
    """
Un routeur IS-IS peut annoncer des routes venues d'ailleurs (routes statiques, réseaux connectés
hors IS-IS, autre protocole) :

```
router isis CORE
 redistribute ipv4 static level-2            # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute ipv4 connected level-2         # les réseaux connectés qui ne sont pas dans IS-IS
 default-information originate ipv4 level-2  # une route par défaut, s'il en a une
```

Les préfixes redistribués sont annoncés dans le TLV 135 comme les autres (avec la métrique 0 par
défaut, `metric N` pour la changer). `redistribute` n'annonce jamais la route par défaut : c'est le
rôle de `default-information originate` (`always` pour l'annoncer même sans route par défaut).
`redistribute ipv4 static` ne concerne que les routes statiques déclarées dans FRR, pas celles
ajoutées par `ip route add` (des routes du noyau).
""": """
An IS-IS router can announce routes that come from elsewhere (static routes, connected networks
outside IS-IS, another protocol):

```
router isis CORE
 redistribute ipv4 static level-2            # FRR's static routes ("ip route …" in vtysh)
 redistribute ipv4 connected level-2         # the connected networks that are not in IS-IS
 default-information originate ipv4 level-2  # a default route, if it has one
```

The redistributed prefixes are announced in TLV 135 like the others (with metric 0 by default,
`metric N` to change it). `redistribute` never announces the default route: that is the job of
`default-information originate` (`always` to announce it even without a default route).
`redistribute ipv4 static` only concerns the static routes declared in FRR, not those added by
`ip route add` (kernel routes).
""",
    "FRR et vtysh": "FRR and vtysh",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` installe dans le noyau
les routes choisies, `isisd` est le démon d'IS-IS (activé dans `/etc/frr/daemons` sur les routeurs
du TP). On le configure avec **`vtysh`**. La forme générale d'une configuration IS-IS :

```
router isis <nom>                        # le processus IS-IS
 net <aire>.<system-id>.00               # le NET du routeur
 is-type level-1 | level-1-2 | level-2-only
 exit
interface <interface>
 ip router isis <nom>                    # IS-IS sur cette interface
 isis network point-to-point             # facultatif : lien point à point
 isis passive                            # facultatif : interface passive
 exit
```

Le NET est présenté à la section @@ref:net@@, les niveaux (`is-type`) à la section @@ref:levels@@,
le type de réseau à la section @@ref:dis@@. Par exemple, dans `vtysh` :

```
vtysh
configure terminal
 router isis CORE                        # le processus IS-IS, nommé CORE
  net 49.0001.1920.0000.2012.00
  is-type level-2-only
  exit
 interface eth1
  ip router isis CORE                    # IS-IS sur cette interface (le nom du processus)
  isis network point-to-point
  exit
 interface lo
  ip router isis CORE
  isis passive                           # annoncée, mais aucun IIH envoyé
  exit
 end
write                                    # sauvegarde dans /etc/frr/frr.conf
```

Une interface **passive** est annoncée dans IS-IS mais n'émet aucun IIH : c'est le réglage de
l'interface de bouclage et des réseaux d'hôtes. Une commande se supprime en la préfixant par `no`.
Une commande peut aussi être passée depuis le shell : `vtysh -c "show isis neighbor"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis summary` | system-id, NET, compteurs de PDU |
| `show isis interface [detail]` | les interfaces : type, niveaux, métrique, priorité, DIS, temporisateurs |
| `show isis neighbor [detail]` | les adjacences : niveau, état, temps restant, aires, DIS |
| `show isis database [detail]` | la base : les LSP et leurs bits ATT/P/OL, leur contenu avec `detail` |
| `show isis route` | les routes calculées, avec leur coût |
| `show isis topology` | l'arbre des plus courts chemins |
| `show ip route` | les routes de zebra (`I` pour IS-IS, distance 115) |
| `clear isis neighbor` | relance les adjacences |

Documentation : [FRR — IS-IS](https://docs.frrouting.org/en/latest/isisd.html).
""": """
**FRRouting** (FRR) is a suite of routing daemons for Linux: `zebra` installs the chosen routes in
the kernel, `isisd` is the IS-IS daemon (enabled in `/etc/frr/daemons` on the routers of the
lab). It is configured with **`vtysh`**. The general form of an IS-IS configuration:

```
router isis <name>                       # the IS-IS process
 net <area>.<system-id>.00               # the NET of the router
 is-type level-1 | level-1-2 | level-2-only
 exit
interface <interface>
 ip router isis <name>                   # IS-IS on this interface
 isis network point-to-point             # optional: point-to-point link
 isis passive                            # optional: passive interface
 exit
```

The NET is presented in section @@ref:net@@, the levels (`is-type`) in section @@ref:levels@@, the
network type in section @@ref:dis@@. For example, in `vtysh`:

```
vtysh
configure terminal
 router isis CORE                        # the IS-IS process, named CORE
  net 49.0001.1920.0000.2012.00
  is-type level-2-only
  exit
 interface eth1
  ip router isis CORE                    # IS-IS on this interface (the name of the process)
  isis network point-to-point
  exit
 interface lo
  ip router isis CORE
  isis passive                           # announced, but no IIH sent
  exit
 end
write                                    # saves to /etc/frr/frr.conf
```

A **passive** interface is announced in IS-IS but sends no IIH: it is the setting of the loopback
interface and of the host networks. A command is removed by prefixing it with `no`. A command can
also be run from the shell: `vtysh -c "show isis neighbor"`.

| command | what it shows |
|----------|-------------------|
| `show isis summary` | system-id, NET, PDU counters |
| `show isis interface [detail]` | the interfaces: type, levels, metric, priority, DIS, timers |
| `show isis neighbor [detail]` | the adjacencies: level, state, remaining time, areas, DIS |
| `show isis database [detail]` | the database: the LSPs and their ATT/P/OL bits, their content with `detail` |
| `show isis route` | the computed routes, with their cost |
| `show isis topology` | the shortest-path tree |
| `show ip route` | zebra's routes (`I` for IS-IS, distance 115) |
| `clear isis neighbor` | restarts the adjacencies |

Documentation: [FRR — IS-IS](https://docs.frrouting.org/en/latest/isisd.html).
""",
    "Diagnostic": "Diagnostics",
    """
- `tcpdump -nei ethX isis` : les PDU IS-IS d'une interface (type, system-id, niveau, longueur) ;
- `ip route`, `traceroute -n IP` : les routes installées et le chemin réellement suivi ;
- `/var/log/frr/frr.log` : le journal des démons.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin | IS-IS pas activé sur l'interface (`ip router isis`), interface passive, niveaux incompatibles, aires différentes pour le niveau 1, types de réseau différents (le journal du routeur dont l'interface est à diffusion dit `p2p hello on non p2p circuit`), mot de passe |
| voisin vu d'un seul côté (`Initializing`) | MTU différentes (remplissage des IIH), mot de passe configuré d'un seul côté |
| voisins `Up` mais routes manquantes | préfixe non annoncé (interface hors IS-IS), `domain-password` / `area-password` différents, LSP pas encore régénérée |
| trafic qui contourne un routeur | métriques, bit de surcharge (`OL` dans `show isis database`) |
| un routeur L1 ne joint pas les autres aires | pas de routeur L1/L2 relié au niveau 2 dans l'aire (pas de bit ATT), préfixes de l'aire non annoncés au niveau 2 |
""": """
- `tcpdump -nei ethX isis`: the IS-IS PDUs of an interface (type, system-id, level, length);
- `ip route`, `traceroute -n IP`: the installed routes and the path actually followed;
- `/var/log/frr/frr.log`: the log of the daemons.

| symptom | causes to check |
|----------|-------------------|
| no neighbour | IS-IS not enabled on the interface (`ip router isis`), passive interface, incompatible levels, different areas for level 1, different network types (the log of the router whose interface is broadcast says `p2p hello on non p2p circuit`), password |
| neighbour seen on one side only (`Initializing`) | different MTUs (IIH padding), password configured on one side only |
| neighbours `Up` but routes missing | prefix not announced (interface outside IS-IS), different `domain-password` / `area-password`, LSP not regenerated yet |
| traffic that avoids a router | metrics, overload bit (`OL` in `show isis database`) |
| an L1 router does not reach the other areas | no L1/L2 router connected to level 2 in the area (no ATT bit), prefixes of the area not announced in level 2 |
""",
    "Partie 1 : solution (premier domaine)": "Part 1: solution (first domain)",
    "Partie 2 : solution (niveaux et aires)": "Part 2: solution (levels and areas)",
    "Partie 3 : solution (DIS, métriques, surcharge)": "Part 3: solution (DIS, metrics, overload)",
    "Partie 4 : solution (authentification)": "Part 4: solution (authentication)",
    "Partie 5 : solution (dépannage)": "Part 5: solution (troubleshooting)",
    "Bonus : solution (routes externes)": "Bonus: solution (external routes)",
    "Toutes les parties et le bonus : solution, formulaires remplis":
        "Every part and the bonus: solution, forms filled",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente IS-IS (NET, PDU, adjacences, niveaux et aires, DIS,
métriques, surcharge, authentification), sa configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **six sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR), avec le démon `isisd` activé : configurez-les avec
  `vtysh`. Le processus IS-IS s'appelle **`{name}`** partout (`router isis {name}`, `ip router isis
  {name}`).
- Toutes les adresses sont en place, y compris les adresses des interfaces de bouclage (`lo`, une
  /32 par routeur), ainsi que la route par défaut des hôtes. Les seules routes statiques des
  routeurs sont celles que décrivent les parties : le résumé de l'aire de `lvl_r4`, la route de
  `fix_r2` vers le réseau de `fix_h1` et les deux routes de `ext_r1`. IS-IS fournit toutes les
  autres.
- Les fichiers `/etc/hosts` contiennent les noms : `bas_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `bas_r2`, `bas_r2-lo` son adresse de bouclage, `bas_h4` l'hôte.
- **Convention de ce TP** : le system-id de chaque routeur est fabriqué à partir de son adresse de
  bouclage (section @@ref:net@@), et le NSEL vaut `00`.

**Plan d'adressage.** Les liens entre routeurs sont des /30, les réseaux des hôtes (et `lan_seg`)
des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une adjacence se forme en quelques secondes ; un nouveau préfixe peut mettre jusqu'à 30 s à être
  annoncé (section @@ref:pdus@@).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'IS-IS sur les routeurs (adjacences,
interfaces, base de données, configuration), les tables de routage, et lance des `ping` entre les
hôtes.
""": """
Read the **Informations** tab: it presents IS-IS (NET, PDUs, adjacencies, levels and areas, DIS,
metrics, overload, authentication), its configuration with FRR and the diagnostic commands.

**The network.** It is made of **six independent sites**, one per part. Each site has its own
colour in the *Schema* tab:

| part | site | machines |
|--------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR), with the `isisd` daemon enabled: configure them with
  `vtysh`. The IS-IS process is called **`{name}`** everywhere (`router isis {name}`, `ip router isis
  {name}`).
- Every address is in place, including the addresses of the loopback interfaces (`lo`, one /32 per
  router), as well as the default route of the hosts. The only static routes of the routers are
  the ones the parts describe: the area summary of `lvl_r4`, the route of `fix_r2` to the network
  of `fix_h1` and the two routes of `ext_r1`. IS-IS provides all the others.
- The `/etc/hosts` files contain the names: `bas_r2-eth1` denotes the address of interface `eth1`
  of `bas_r2`, `bas_r2-lo` its loopback address, `bas_h4` the host.
- **Convention of this lab**: the system-id of each router is built from its loopback address
  (section @@ref:net@@), and the NSEL is `00`.

**Addressing plan.** The links between routers are /30s, the host networks (and `lan_seg`) /24s.

| network | prefix | interfaces |
|--------|---------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`).
- An adjacency forms within a few seconds; a new prefix may take up to 30 s to be announced
  (section @@ref:pdus@@).

**Evaluation.** Each evaluation reads your answers, the state of IS-IS on the routers (adjacencies,
interfaces, database, configuration), the routing tables, and runs `ping`s between the hosts.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_part1` à `solve_part5` et `solve_bonus` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP) puis remplit tous les
formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : `fix_r1` configuré dans l'aire `{wrong}` au lieu de `{area}` (niveau 1
seulement : aucune adjacence avec `fix_r2`) ; `fix_r3` sans `isis network point-to-point` vers
`fix_r2` ; MTU de {mtu} sur l'interface de `fix_r4` vers `fix_r3` ; `set-overload-bit` laissé sur
`fix_r3`.

*Enregistrer le projet* fait écrire à chaque routeur sa configuration courante dans
`/etc/frr/frr.conf` (`write`) et relève les MTU de ses interfaces ; la restauration remet les
adresses, puis ces MTU, et démarre FRR. Comptez {wait} s après une restauration avant d'évaluer
(régénération des LSP).
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_part1` to `solve_part5` and `solve_bonus` (*Apply Configuration* tab) apply the
solution of a single part and fill in its forms. The `final` state applies them all, waits {wait} s
(regeneration of the LSPs) then fills in every form: an evaluation started as soon as it returns
gives every point, bonus included.

The faults of the `fix` site: `fix_r1` configured in area `{wrong}` instead of `{area}` (level 1
only: no adjacency with `fix_r2`); `fix_r3` without `isis network point-to-point` towards
`fix_r2`; an MTU of {mtu} on the interface of `fix_r4` towards `fix_r3`; `set-overload-bit` left
on `fix_r3`.

*Save Project* makes every router write its running configuration to `/etc/frr/frr.conf`
(`write`) and records the MTUs of its interfaces; the restore sets the addresses again, then those
MTUs, and starts FRR. Allow {wait} s after a restore before evaluating (regeneration of the LSPs).
""",
    "Partie 1 — premier domaine IS-IS (site bas)": "Part 1 — first IS-IS domain (bas site)",
    "Premier domaine IS-IS": "First IS-IS domain",
    """
Les routeurs `bas_r1`, `bas_r2`, `bas_r3` et `bas_r4` forment un carré (liens `bas_l12`,
`bas_l23`, `bas_l34` et `bas_l14`) ; l'hôte `bas_h1` est derrière `bas_r1`, l'hôte `bas_h4` derrière
`bas_r4`. Tout le site est dans l'aire **`{area}`**, au **niveau 2 seulement**.

1. **Découverte.** `bas_r1` et `bas_r2` sont déjà configurés. Sur `bas_r1`, regardez la
   configuration (`show running-config`), puis `show isis summary`, `show isis interface detail`,
   `show isis neighbor detail`, `show isis database` et `show isis route` (sections @@ref:net@@ à
   @@ref:adjacency@@). Observez les trames avec `tcpdump -nei eth1` : adresses, encapsulation,
   longueur.
2. **Configuration.** Configurez IS-IS sur `bas_r3` et `bas_r4` sur le modèle de `bas_r1` : NET
   dans l'aire `{area}` avec le system-id tiré de l'adresse de bouclage, niveau 2 seulement, liens
   entre routeurs en **point à point**, interface de bouclage et réseau de `bas_h4` **passifs**
   (section @@ref:frr@@).
3. Vérifiez les adjacences (des deux côtés), la base de données, les routes de `bas_r2` vers le
   réseau `bas_lan4` (combien de prochains sauts ?), et que `bas_h1` joint `bas_h4`.
""": """
The routers `bas_r1`, `bas_r2`, `bas_r3` and `bas_r4` form a square (links `bas_l12`,
`bas_l23`, `bas_l34` and `bas_l14`); host `bas_h1` is behind `bas_r1`, host `bas_h4` behind
`bas_r4`. The whole site is in area **`{area}`**, at **level 2 only**.

1. **Discovery.** `bas_r1` and `bas_r2` are already configured. On `bas_r1`, look at the
   configuration (`show running-config`), then `show isis summary`, `show isis interface detail`,
   `show isis neighbor detail`, `show isis database` and `show isis route` (sections @@ref:net@@ to
   @@ref:adjacency@@). Watch the frames with `tcpdump -nei eth1`: addresses, encapsulation,
   length.
2. **Configuration.** Configure IS-IS on `bas_r3` and `bas_r4` on the model of `bas_r1`: NET in
   area `{area}` with the system-id derived from the loopback address, level 2 only, links between
   routers as **point-to-point**, loopback interface and network of `bas_h4` **passive** (section
   @@ref:frr@@).
3. Check the adjacencies (on both sides), the database, the routes of `bas_r2` to the network
   `bas_lan4` (how many next hops?), and that `bas_h1` reaches `bas_h4`.
""",
    """
**Solution.**

{solution}

`bas_r2` atteint `bas_lan4` ({lan4}) par deux chemins de même coût, 30 (10 jusqu'à `bas_r1` ou
`bas_r3`, 10 jusqu'à `bas_r4`, 10 pour le préfixe) : sa route a deux prochains sauts.

Évaluation : `bas_adj_r3`, `bas_adj_r4` (2 chacun : les deux adjacences de niveau 2 du routeur),
`bas_net` (2 : le NET de chaque routeur), `bas_level2` (1), `bas_p2p` (2), `bas_passive` (1 :
`lo` des deux routeurs et `eth0` de `bas_r4`), `bas_loopbacks` (1 : `bas_r1` a une route IS-IS vers les
deux adresses de bouclage), `bas_ping` (3), `bas_ecmp` (2 : deux prochains sauts sur `bas_r2`).
""": """
**Solution.**

{solution}

`bas_r2` reaches `bas_lan4` ({lan4}) through two paths of the same cost, 30 (10 to `bas_r1` or
`bas_r3`, 10 to `bas_r4`, 10 for the prefix): its route has two next hops.

Grading: `bas_adj_r3`, `bas_adj_r4` (2 each: the two level 2 adjacencies of the router),
`bas_net` (2: the NET of each router), `bas_level2` (1), `bas_p2p` (2), `bas_passive` (1:
`lo` of both routers and `eth0` of `bas_r4`), `bas_loopbacks` (1: `bas_r1` has an IS-IS route to
both loopback addresses), `bas_ping` (3), `bas_ecmp` (2: two next hops on `bas_r2`).
""",
    "Observations sur le site bas": "Observations on the bas site",
    """
- system-id de `bas_r3` (format `xxxx.xxxx.xxxx`) : @@{sysid:[0-9a-fA-F.]+}@@
- premier octet du NET qui indique une adresse privée : @@{afi:[0-9]+}@@
- délai (en secondes) au bout duquel `bas_r1` déclare `bas_r2` mort s'il ne reçoit plus rien :
  @@{hold:[0-9]+}@@
- coût de la route de `bas_r1` vers le réseau `bas_lan4` (`show isis route`) : @@{metric:[0-9]+}@@
- une PDU IS-IS est transportée dans :
  @@{transport:>une trame Ethernet (LLC), sans IP>>>llc|un paquet IP, protocole 89>>>ip89|un datagramme UDP, port 520>>>udp520|un segment TCP, port 179>>>tcp179}@@
- adresse MAC de destination des IIH sur un lien point à point :
  @@{mac:>09:00:2b:00:00:05>>>09:00:2b:00:00:05|01:80:c2:00:00:14>>>01:80:c2:00:00:14|01:80:c2:00:00:15>>>01:80:c2:00:00:15|ff:ff:ff:ff:ff:ff>>>ff:ff:ff:ff:ff:ff}@@
""": """
- system-id of `bas_r3` (format `xxxx.xxxx.xxxx`): @@{sysid:[0-9a-fA-F.]+}@@
- first byte of the NET that indicates a private address: @@{afi:[0-9]+}@@
- delay (in seconds) after which `bas_r1` declares `bas_r2` dead if it no longer receives anything:
  @@{hold:[0-9]+}@@
- cost of the route of `bas_r1` to the network `bas_lan4` (`show isis route`): @@{metric:[0-9]+}@@
- an IS-IS PDU is carried in:
  @@{transport:>an Ethernet frame (LLC), without IP>>>llc|an IP packet, protocol 89>>>ip89|a UDP datagram, port 520>>>udp520|a TCP segment, port 179>>>tcp179}@@
- destination MAC address of the IIHs on a point-to-point link:
  @@{mac:>09:00:2b:00:00:05>>>09:00:2b:00:00:05|01:80:c2:00:00:14>>>01:80:c2:00:00:14|01:80:c2:00:00:15>>>01:80:c2:00:00:15|ff:ff:ff:ff:ff:ff>>>ff:ff:ff:ff:ff:ff}@@
""",
    """
**Solution.** System-id de `bas_r3` : **`{sysid}`** (adresse de bouclage `{lo}`) ; **49** ;
**30** s (IIH toutes les 3 s, multiplicateur 10 : `Expires in` dans `show isis neighbor detail`,
`Holdtime` dans `show isis neighbor`) ; coût **20** (10 jusqu'à `bas_r4` + 10 pour le préfixe) ;
**une trame Ethernet (LLC)** (`tcpdump` : `LLC, dsap OSI (0xfe)`, `OSI NLPID IS-IS (0x83)`) ;
**`09:00:2b:00:00:05`**.

Évaluation : `bas_q_sysid`, `bas_q_afi`, `bas_q_hold`, `bas_q_metric` (1 chacun) et, pour l'enseignant
seulement (choix dans une liste), `bas_q_transport`, `bas_q_mac` (1 chacun).
""": """
**Solution.** System-id of `bas_r3`: **`{sysid}`** (loopback address `{lo}`); **49**;
**30** s (an IIH every 3 s, multiplier 10: `Expires in` in `show isis neighbor detail`,
`Holdtime` in `show isis neighbor`); cost **20** (10 to `bas_r4` + 10 for the prefix);
**an Ethernet frame (LLC)** (`tcpdump`: `LLC, dsap OSI (0xfe)`, `OSI NLPID IS-IS (0x83)`);
**`09:00:2b:00:00:05`**.

Grading: `bas_q_sysid`, `bas_q_afi`, `bas_q_hold`, `bas_q_metric` (1 each) and, for the
instructor only (choice from a list), `bas_q_transport`, `bas_q_mac` (1 each).
""",
    "adjacences de bas_r3 avec bas_r2 et bas_r4": "adjacencies of bas_r3 with bas_r2 and bas_r4",
    "adjacences de bas_r4 avec bas_r3 et bas_r1": "adjacencies of bas_r4 with bas_r3 and bas_r1",
    "NET de bas_r3 et de bas_r4": "NET of bas_r3 and of bas_r4",
    "bas_r3 et bas_r4 au niveau 2 seulement": "bas_r3 and bas_r4 at level 2 only",
    "liens point à point sur bas_r3 et bas_r4": "point-to-point links on bas_r3 and bas_r4",
    "interfaces passives de bas_r3 et bas_r4": "passive interfaces of bas_r3 and bas_r4",
    "adresses de bouclage de bas_r3 et bas_r4 annoncées": "loopback addresses of bas_r3 and bas_r4 announced",
    "bas_h1 et bas_h4 se joignent": "bas_h1 and bas_h4 reach each other",
    "deux chemins de même coût de bas_r2 vers bas_lan4": "two equal-cost paths from bas_r2 to bas_lan4",
    "system-id de bas_r3": "system-id of bas_r3",
    "AFI des adresses privées": "AFI of private addresses",
    "délai de détection d'un voisin": "time before a neighbour is declared dead",
    "coût d'une route": "cost of a route",
    "transport d'IS-IS": "transport of IS-IS",
    "adresse MAC des IIH point à point": "MAC address of point-to-point IIHs",
    "Partie 2 — niveaux et aires (site lvl)": "Part 2 — levels and areas (lvl site)",
    """
Les routeurs `lvl_r1` à `lvl_r5` forment une ligne ; l'hôte `lvl_h1` est derrière `lvl_r1`,
l'hôte `lvl_h5` derrière `lvl_r5`. Le site compte trois aires (section @@ref:levels@@) :

| routeur | aire | type | état au départ |
|---------|------|------|----------------|
| `lvl_r1` | `{a}` | niveau 1 | rien de configuré |
| `lvl_r2` | `{a}` | niveaux 1 et 2 | rien de configuré |
| `lvl_r3` | `{b}` | niveau 2 seulement | configuré |
| `lvl_r4` | `{c}` | niveaux 1 et 2 | configuré |
| `lvl_r5` | `{c}` | niveau 1 | configuré |

Les réseaux de l'aire `{a}` sont tous dans `{block_a}`, ceux de l'aire `{c}` dans `{block_c}`.

1. Sur `lvl_r5`, regardez la base de données (`show isis database`), les routes (`show isis route`,
   `ip route`) et les bits `ATT/P/OL` : comment `lvl_r5` joint-il les autres aires ? Sur `lvl_r4`,
   regardez la configuration (`show running-config`) : comment l'aire `{c}` est-elle annoncée au
   niveau 2 (section @@ref:l1-to-l2@@) ?
2. Configurez `lvl_r1` (niveau 1, aire `{a}`) et `lvl_r2` (niveaux 1 et 2, aire `{a}`) : NET tirés
   des adresses de bouclage, liens point à point, interfaces de bouclage et réseau de `lvl_h1`
   passifs. Sur `lvl_r2`, limitez l'interface vers `lvl_r1` au **niveau 1** et l'interface vers
   `lvl_r3` au **niveau 2** (`isis circuit-type`).
3. Comme `lvl_r4` pour l'aire `{c}`, faites annoncer par `lvl_r2` au niveau 2 le résumé de l'aire
   `{a}`.
4. Vérifiez le niveau des adjacences de `lvl_r2`, les deux bases de `lvl_r2`, la table de routage
   de `lvl_r1` (que sait-il de l'aire `{c}` ?), celle de `lvl_r3`, et que `lvl_h1` joint `lvl_h5`.
""": """
The routers `lvl_r1` to `lvl_r5` form a line; host `lvl_h1` is behind `lvl_r1`, host `lvl_h5`
behind `lvl_r5`. The site has three areas (section @@ref:levels@@):

| router | area | type | state at the start |
|---------|------|------|----------------|
| `lvl_r1` | `{a}` | level 1 | nothing configured |
| `lvl_r2` | `{a}` | levels 1 and 2 | nothing configured |
| `lvl_r3` | `{b}` | level 2 only | configured |
| `lvl_r4` | `{c}` | levels 1 and 2 | configured |
| `lvl_r5` | `{c}` | level 1 | configured |

The networks of area `{a}` are all in `{block_a}`, those of area `{c}` in `{block_c}`.

1. On `lvl_r5`, look at the database (`show isis database`), the routes (`show isis route`,
   `ip route`) and the `ATT/P/OL` bits: how does `lvl_r5` reach the other areas? On `lvl_r4`,
   look at the configuration (`show running-config`): how is area `{c}` announced in level 2
   (section @@ref:l1-to-l2@@)?
2. Configure `lvl_r1` (level 1, area `{a}`) and `lvl_r2` (levels 1 and 2, area `{a}`): NETs derived
   from the loopback addresses, point-to-point links, loopback interfaces and network of `lvl_h1`
   passive. On `lvl_r2`, restrict the interface towards `lvl_r1` to **level 1** and the interface
   towards `lvl_r3` to **level 2** (`isis circuit-type`).
3. Like `lvl_r4` for area `{c}`, make `lvl_r2` announce the summary of area `{a}` in level 2.
4. Check the level of the adjacencies of `lvl_r2`, the two databases of `lvl_r2`, the routing table
   of `lvl_r1` (what does it know about area `{c}`?), that of `lvl_r3`, and that `lvl_h1` reaches
   `lvl_h5`.
""",
    """
**Solution.**

{solution}

`lvl_r1` (niveau 1) ne connaît que les préfixes annoncés par les routeurs de son aire (y compris
`lvl_l23`, un réseau de `lvl_r2`) et, pour tout le reste, une route par défaut vers `lvl_r2`,
installée à cause du bit ATT de la LSP de niveau 1 de `lvl_r2`. `lvl_r2` et `lvl_r3` forment une adjacence de
niveau 2 bien que leurs aires diffèrent. FRR n'annonce pas au niveau 2 les préfixes appris au niveau
1 : sans le résumé redistribué par `lvl_r2`, `lvl_r3` et `lvl_r4` ne connaissent pas `lvl_lan1`, et
les réponses de `lvl_h5` se perdent.

Évaluation : `lvl_r1_config` (2 : type et NET), `lvl_r2_config` (2 : type et NET), `lvl_adj_l1` (2 :
`lvl_r1` – `lvl_r2` au niveau 1 seulement, vu des deux côtés), `lvl_adj_l2` (2 : `lvl_r2` – `lvl_r3` au
niveau 2 seulement, vu des deux côtés), `lvl_circuit_type` (2), `lvl_summary` (2 : route IS-IS de
`lvl_r3` vers `{block_a}` par `lvl_r2`), `lvl_default` (3 : route par défaut d'IS-IS sur `lvl_r1` vers
`lvl_r2`), `lvl_l1_only` (1 : pas de route précise vers `lvl_lan5` sur `lvl_r1`, compté avec la route
par défaut), `lvl_ping` (3).
""": """
**Solution.**

{solution}

`lvl_r1` (level 1) knows only the prefixes announced by the routers of its area (`lvl_l23`
included, a network of `lvl_r2`) and, for everything else, a default route towards `lvl_r2`,
installed because of the ATT bit in the level 1 LSP of `lvl_r2`. `lvl_r2` and `lvl_r3` form a level 2 adjacency
although their areas differ. FRR does not announce in level 2 the prefixes learnt in level 1:
without the summary redistributed by `lvl_r2`, `lvl_r3` and `lvl_r4` do not know `lvl_lan1`, and
the replies of `lvl_h5` get lost.

Grading: `lvl_r1_config` (2: type and NET), `lvl_r2_config` (2: type and NET), `lvl_adj_l1` (2:
`lvl_r1` – `lvl_r2` at level 1 only, seen from both sides), `lvl_adj_l2` (2: `lvl_r2` – `lvl_r3` at
level 2 only, seen from both sides), `lvl_circuit_type` (2), `lvl_summary` (2: IS-IS route of
`lvl_r3` to `{block_a}` via `lvl_r2`), `lvl_default` (3: IS-IS default route on `lvl_r1` towards
`lvl_r2`), `lvl_l1_only` (1: no specific route to `lvl_lan5` on `lvl_r1`, counted only with the
default route), `lvl_ping` (3).
""",
    "Observations sur le site lvl": "Observations on the lvl site",
    """
- bit de la LSP de niveau 1 de `lvl_r2` qui fait installer à `lvl_r1` une route par défaut :
  @@{bit:>ATT>>>att|P>>>p|OL>>>ol}@@
- nombre de bases de données (une par niveau) que tient `lvl_r2` : @@{databases:[0-9]+}@@
- nombre de LSP dans la base de niveau 2 de `lvl_r2` (aucun pseudo-nœud sur ce site) :
  @@{l2_lsps:[0-9]+}@@
- coût de la route par défaut de `lvl_r1` (`show isis route`) : @@{default_metric:[0-9]+}@@
- deux routeurs de niveau 1 d'aires différentes forment une adjacence :
  @@{l1_areas:>oui>>>yes|non>>>no|seulement sur un lien point à point>>>p2p}@@
""": """
- bit of the level 1 LSP of `lvl_r2` that makes `lvl_r1` install a default route:
  @@{bit:>ATT>>>att|P>>>p|OL>>>ol}@@
- number of databases (one per level) that `lvl_r2` keeps: @@{databases:[0-9]+}@@
- number of LSPs in the level 2 database of `lvl_r2` (no pseudonode on this site):
  @@{l2_lsps:[0-9]+}@@
- cost of the default route of `lvl_r1` (`show isis route`): @@{default_metric:[0-9]+}@@
- two level 1 routers of different areas form an adjacency:
  @@{l1_areas:>yes>>>yes|no>>>no|only on a point-to-point link>>>p2p}@@
""",
    """
**Solution.** **ATT** ; **2** bases ; **3** LSP de niveau 2 (`lvl_r2`, `lvl_r3`, `lvl_r4` : les
routeurs de niveau 2) ; coût **10** (la distance jusqu'à `lvl_r2`) ; **non**.

Évaluation : `lvl_q_databases`, `lvl_q_l2_lsps`, `lvl_q_default_metric` (1 chacun) et, pour
l'enseignant seulement, `lvl_q_bit`, `lvl_q_l1_areas` (1 chacun).
""": """
**Solution.** **ATT**; **2** databases; **3** level 2 LSPs (`lvl_r2`, `lvl_r3`, `lvl_r4`: the
level 2 routers); cost **10** (the distance to `lvl_r2`); **no**.

Grading: `lvl_q_databases`, `lvl_q_l2_lsps`, `lvl_q_default_metric` (1 each) and, for the
instructor only, `lvl_q_bit`, `lvl_q_l1_areas` (1 each).
""",
    "type et NET de lvl_r1": "type and NET of lvl_r1",
    "type et NET de lvl_r2": "type and NET of lvl_r2",
    "adjacence de niveau 1 entre lvl_r1 et lvl_r2": "level 1 adjacency between lvl_r1 and lvl_r2",
    "adjacence de niveau 2 entre lvl_r2 et lvl_r3": "level 2 adjacency between lvl_r2 and lvl_r3",
    "niveaux des interfaces de lvl_r2": "levels of the interfaces of lvl_r2",
    "l'aire de lvl_r1 et lvl_r2 annoncée au niveau 2": "the area of lvl_r1 and lvl_r2 announced in level 2",
    "route par défaut de lvl_r1 vers lvl_r2": "default route of lvl_r1 towards lvl_r2",
    "lvl_r1 ne connaît pas les préfixes des autres aires": "lvl_r1 does not know the prefixes of the other areas",
    "lvl_h1 et lvl_h5 se joignent": "lvl_h1 and lvl_h5 reach each other",
    "bases d'un routeur L1/L2": "databases of an L1/L2 router",
    "LSP de niveau 2": "level 2 LSPs",
    "coût de la route par défaut": "cost of the default route",
    "bit ATT": "ATT bit",
    "niveau 1 et aires": "level 1 and areas",
    "Partie 3 — DIS, métriques et surcharge (site lan)": "Part 3 — DIS, metrics and overload (lan site)",
    "DIS, métriques et surcharge": "DIS, metrics and overload",
    """
`lan_r1`, `lan_r2` et `lan_r3` partagent le réseau à diffusion `lan_seg` ; `lan_r4` est relié à
`lan_r1` (lien `lan_l14`) et à `lan_r3` (lien `lan_l34`). L'hôte `lan_h2` est derrière `lan_r2`,
l'hôte `lan_h4` derrière `lan_r4`. IS-IS fonctionne déjà partout (aire `{area}`, niveau 2).

1. **Le DIS** (section @@ref:dis@@). Sur `lan_r2`, trouvez le DIS de `lan_seg` (`show isis
   interface detail`, `show isis neighbor detail`) et le pseudo-nœud dans la base. Faites de
   `lan_r3` le DIS de `lan_seg` en donnant à son interface la priorité **{prio}**. Que devient le
   pseudo-nœud ?
2. **Les métriques** (section @@ref:metrics@@). Combien `lan_r2` a-t-il de chemins vers
   `lan_lan4` ? Donnez au lien `lan_l14` la métrique **{metric}**, à ses **deux** extrémités, puis
   regardez à nouveau les routes de `lan_r1` et de `lan_r2` vers `lan_lan4`.
3. **La surcharge** (section @@ref:overload@@). `lan_r1` doit partir en maintenance : mettez-le en
   surcharge. Vérifiez dans la base de `lan_r2` le bit `OL`, et que `lan_h4` joint encore
   l'adresse de bouclage de `lan_r1`.
""": """
`lan_r1`, `lan_r2` and `lan_r3` share the broadcast network `lan_seg`; `lan_r4` is connected to
`lan_r1` (link `lan_l14`) and to `lan_r3` (link `lan_l34`). Host `lan_h2` is behind `lan_r2`,
host `lan_h4` behind `lan_r4`. IS-IS already runs everywhere (area `{area}`, level 2).

1. **The DIS** (section @@ref:dis@@). On `lan_r2`, find the DIS of `lan_seg` (`show isis
   interface detail`, `show isis neighbor detail`) and the pseudonode in the database. Make
   `lan_r3` the DIS of `lan_seg` by giving its interface the priority **{prio}**. What happens to
   the pseudonode?
2. **The metrics** (section @@ref:metrics@@). How many paths does `lan_r2` have to `lan_lan4`?
   Give the link `lan_l14` the metric **{metric}**, at **both** ends, then look again at the
   routes of `lan_r1` and of `lan_r2` to `lan_lan4`.
3. **The overload** (section @@ref:overload@@). `lan_r1` must go into maintenance: put it in
   overload. Check the `OL` bit in the database of `lan_r2`, and that `lan_h4` still reaches the
   loopback address of `lan_r1`.
""",
    """
**Solution.**

{solution}

Au départ `lan_r1` est le DIS (priorité {r1prio}) ; avec la priorité {prio}, `lan_r3` le devient
aussitôt (élection préemptive) : le pseudo-nœud `lan_r1.xx-00` est purgé, `lan_r3.yy-00` le
remplace. Avant le changement de métrique, `lan_r2` a deux chemins de coût 30 vers `lan_lan4` (par
`lan_r1` et par `lan_r3`) ; ensuite, `lan_r1` lui-même passe par `lan_seg` et `lan_r3` (coût 30,
contre {via_l14} par `lan_l14`). La surcharge de `lan_r1` ne change rien à ses propres préfixes.

Évaluation : `lan_dis` (3), `lan_priority` (2), `lan_metric` (2 : une extrémité chacun),
`lan_r1_path` (2 : `lan_r1` vers `lan_lan4` par `lan_r3`), `lan_r2_path` (2 : un seul chemin, par
`lan_r3`), `lan_overload` (3 : bit OL de la LSP de `lan_r1` dans la base de `lan_r2`),
`lan_overload_own` (1 : `lan_h4` joint `lan_r1-lo`, compté avec le bit OL).
""": """
**Solution.**

{solution}

At the start `lan_r1` is the DIS (priority {r1prio}); with the priority {prio}, `lan_r3` becomes
DIS at once (preemptive election): the pseudonode `lan_r1.xx-00` is purged, `lan_r3.yy-00`
replaces it. Before the metric change, `lan_r2` has two paths of cost 30 to `lan_lan4` (via
`lan_r1` and via `lan_r3`); afterwards, `lan_r1` itself goes through `lan_seg` and `lan_r3` (cost
30, against {via_l14} through `lan_l14`). The overload of `lan_r1` changes nothing for its own
prefixes.

Grading: `lan_dis` (3), `lan_priority` (2), `lan_metric` (2: one end each), `lan_r1_path` (2:
`lan_r1` to `lan_lan4` via `lan_r3`), `lan_r2_path` (2: a single path, via `lan_r3`),
`lan_overload` (3: OL bit of the LSP of `lan_r1` in the database of `lan_r2`),
`lan_overload_own` (1: `lan_h4` reaches `lan_r1-lo`, counted only with the OL bit).
""",
    "Observations sur le site lan": "Observations on the lan site",
    """
- intervalle (en secondes) entre deux CSNP du DIS : @@{csnp:[0-9]+}@@
- un routeur qui arrive avec une meilleure priorité devient DIS sans attendre :
  @@{preemptive:>oui>>>yes|non, il faut relancer IS-IS sur le DIS>>>no|seulement au niveau 1>>>level1}@@
- métrique, dans la LSP du pseudo-nœud, des liens vers les routeurs du réseau : @@{pseudonode:[0-9]+}@@
- coût de la route de `lan_r1` vers `lan_lan4` après le changement de métrique : @@{metric:[0-9]+}@@
- plus grande métrique d'interface possible avec `metric-style narrow` : @@{narrow:[0-9]+}@@
""": """
- interval (in seconds) between two CSNPs of the DIS: @@{csnp:[0-9]+}@@
- a router arriving with a better priority becomes DIS without waiting:
  @@{preemptive:>yes>>>yes|no, IS-IS must be restarted on the DIS>>>no|only at level 1>>>level1}@@
- metric, in the LSP of the pseudonode, of the links to the routers of the network: @@{pseudonode:[0-9]+}@@
- cost of the route of `lan_r1` to `lan_lan4` after the metric change: @@{metric:[0-9]+}@@
- largest interface metric possible with `metric-style narrow`: @@{narrow:[0-9]+}@@
""",
    """
**Solution.** **10** s ; **oui** ; **0** ; **30** (`lan_seg` 10 + `lan_l34` 10 + préfixe 10) ;
**63** (6 bits).

Évaluation : `lan_q_csnp`, `lan_q_pseudonode`, `lan_q_metric`, `lan_q_narrow` (1 chacun) et, pour
l'enseignant seulement, `lan_q_preemptive` (1).
""": """
**Solution.** **10** s; **yes**; **0**; **30** (`lan_seg` 10 + `lan_l34` 10 + prefix 10);
**63** (6 bits).

Grading: `lan_q_csnp`, `lan_q_pseudonode`, `lan_q_metric`, `lan_q_narrow` (1 each) and, for the
instructor only, `lan_q_preemptive` (1).
""",
    "lan_r3 est le DIS de lan_seg": "lan_r3 is the DIS of lan_seg",
    "priorité de lan_r3": "priority of lan_r3",
    "métrique de lan_l14": "metric of lan_l14",
    "lan_r1 joint lan_lan4 par lan_r3": "lan_r1 reaches lan_lan4 via lan_r3",
    "un seul chemin de lan_r2 vers lan_lan4": "a single path from lan_r2 to lan_lan4",
    "lan_r1 en surcharge": "lan_r1 in overload",
    "lan_r1 reste joignable en surcharge": "lan_r1 stays reachable in overload",
    "intervalle des CSNP": "CSNP interval",
    "métrique du pseudo-nœud": "metric of the pseudonode",
    "coût après le changement de métrique": "cost after the metric change",
    "métrique narrow maximale": "maximum narrow metric",
    "élection préemptive": "preemptive election",
    "Partie 4 — authentification (site auth)": "Part 4 — authentication (auth site)",
    """
`auth_r1` et `auth_r2` sont reliés par le lien `auth_l12` ; l'hôte `auth_h1` est derrière
`auth_r1`, l'hôte `auth_h2` derrière `auth_r2`. IS-IS est configuré sur les deux routeurs (aire
`{area}`, niveau 2), mais `auth_r2`, géré par une autre équipe (pas de terminal), exige une
authentification (section @@ref:auth@@) :

- les IIH du lien `auth_l12` sont signés avec HMAC-MD5 et le mot de passe **`{hello}`** ;
- les LSP de niveau 2 sont signées avec HMAC-MD5 et le mot de passe **`{domain}`**.

1. Regardez les voisins de `auth_r1` : que voit-il de `auth_r2` ? Pourquoi `auth_h1` ne joint-il pas
   `auth_h2` ?
2. Configurez l'authentification des IIH sur l'interface de `auth_r1`, puis vérifiez à nouveau le
   voisinage et la base de données de `auth_r1`. Que manque-t-il encore ?
3. Configurez le mot de passe des PDU de niveau 2 et vérifiez que `auth_h1` joint `auth_h2`.
""": """
`auth_r1` and `auth_r2` are connected by the link `auth_l12`; host `auth_h1` is behind
`auth_r1`, host `auth_h2` behind `auth_r2`. IS-IS is configured on both routers (area
`{area}`, level 2), but `auth_r2`, managed by another team (no terminal), requires
authentication (section @@ref:auth@@):

- the IIHs of the link `auth_l12` are signed with HMAC-MD5 and the password **`{hello}`**;
- the level 2 LSPs are signed with HMAC-MD5 and the password **`{domain}`**.

1. Look at the neighbours of `auth_r1`: what does it see of `auth_r2`? Why does `auth_h1` not
   reach `auth_h2`?
2. Configure the authentication of the IIHs on the interface of `auth_r1`, then check the
   neighbours and the database of `auth_r1` again. What is still missing?
3. Configure the password of the level 2 PDUs and check that `auth_h1` reaches `auth_h2`.
""",
    """
**Solution.**

{solution}

Au départ, `auth_r1` (sans mot de passe) accepte les IIH signés de `auth_r2` et l'affiche
`Initializing`, mais `auth_r2` rejette les IIH non signés de `auth_r1` : il ne le voit pas. Avec le seul
mot de passe des IIH, l'adjacence est `Up` des deux côtés et `auth_r1` apprend les préfixes de
`auth_r2`, mais `auth_r2` rejette les LSP non signées de `auth_r1` : il n'a pas de route vers
`auth_lan1`.

Évaluation : `auth_adj` (4 : l'adjacence vue par `auth_r2`), `auth_lsdb` (3 : `auth_r2` a une route
IS-IS vers `auth_lan1`), `auth_md5` (2 : les deux mots de passe en `md5` sur `auth_r1`), `auth_ping`
(1).
""": """
**Solution.**

{solution}

At the start, `auth_r1` (without a password) accepts the signed IIHs of `auth_r2` and shows it
`Initializing`, but `auth_r2` rejects the unsigned IIHs of `auth_r1`: it does not see it. With the
IIH password alone, the adjacency is `Up` on both sides and `auth_r1` learns the prefixes of
`auth_r2`, but `auth_r2` rejects the unsigned LSPs of `auth_r1`: it has no route to
`auth_lan1`.

Grading: `auth_adj` (4: the adjacency seen by `auth_r2`), `auth_lsdb` (3: `auth_r2` has an IS-IS
route to `auth_lan1`), `auth_md5` (2: both passwords as `md5` on `auth_r1`), `auth_ping`
(1).
""",
    "Observations sur le site auth": "Observations on the auth site",
    """
- numéro du TLV qui porte l'authentification : @@{tlv:[0-9]+}@@
- `domain-password` protège :
  @@{domain:>les LSP de niveau 2>>>l2_lsp_snp|les IIH de toutes les interfaces>>>iih|les LSP de niveau 1>>>l1_lsp|tout le trafic IP entre les routeurs>>>ip}@@
""": """
- number of the TLV that carries the authentication: @@{tlv:[0-9]+}@@
- `domain-password` protects:
  @@{domain:>the level 2 LSPs>>>l2_lsp_snp|the IIHs of every interface>>>iih|the level 1 LSPs>>>l1_lsp|all the IP traffic between the routers>>>ip}@@
""",
    """
**Solution.** TLV **10** ; **les LSP de niveau 2** (FRR ne signe les CSNP et PSNP que si on le lui
demande : `authenticate snp send-only`).

Évaluation : `auth_q_tlv` (1) et, pour l'enseignant seulement, `auth_q_domain` (1).
""": """
**Solution.** TLV **10**; **the level 2 LSPs** (FRR signs the CSNPs and PSNPs only when asked to:
`authenticate snp send-only`).

Grading: `auth_q_tlv` (1) and, for the instructor only, `auth_q_domain` (1).
""",
    "adjacence vue par auth_r2": "adjacency seen by auth_r2",
    "auth_r2 accepte les LSP de auth_r1": "auth_r2 accepts the LSPs of auth_r1",
    "mots de passe md5 sur auth_r1": "md5 passwords on auth_r1",
    "auth_h1 et auth_h2 se joignent": "auth_h1 and auth_h2 reach each other",
    "TLV d'authentification": "authentication TLV",
    "rôle de domain-password": "role of domain-password",
    "Partie 5 — dépannage (site fix)": "Part 5 — troubleshooting (fix site)",
    "Dépannage": "Troubleshooting",
    """
Les routeurs `fix_r1` à `fix_r4` forment une ligne ; l'hôte `fix_h1` est derrière `fix_r1`, l'hôte
`fix_h4` derrière `fix_r4`. Le plan prévu : toute la ligne dans l'aire **`{area}`**, `fix_r1` au
niveau 1, `fix_r2` aux niveaux 1 et 2, `fix_r3` et `fix_r4` au niveau 2, des liens point à point.
`fix_r2` annonce au niveau 2 le réseau de `fix_h1` (une route statique redistribuée, section
@@ref:l1-to-l2@@).

Ce site a été livré avec **quatre pannes** : `fix_h1` ne joint pas `fix_h4`. Trouvez-les et
corrigez-les, sans changer le plan (section @@ref:diagnostic@@). Pour chaque lien, vérifiez
l'adjacence **des deux côtés** (`show isis neighbor`) ; lisez la configuration (`show
running-config`), les interfaces (`show isis interface detail`, `ip link`), la base de données, et le
journal `/var/log/frr/frr.log`.
""": """
The routers `fix_r1` to `fix_r4` form a line; host `fix_h1` is behind `fix_r1`, host
`fix_h4` behind `fix_r4`. The intended plan: the whole line in area **`{area}`**, `fix_r1` at
level 1, `fix_r2` at levels 1 and 2, `fix_r3` and `fix_r4` at level 2, point-to-point links.
`fix_r2` announces the network of `fix_h1` in level 2 (a redistributed static route, section
@@ref:l1-to-l2@@).

This site was delivered with **four faults**: `fix_h1` does not reach `fix_h4`. Find them and fix
them, without changing the plan (section @@ref:diagnostic@@). For each link, check the adjacency
**on both sides** (`show isis neighbor`); read the configuration (`show
running-config`), the interfaces (`show isis interface detail`, `ip link`), the database, and the
log `/var/log/frr/frr.log`.
""",
    """
**Solution.**

{solution}

`fix_r4` : `{mtu_cmd}` (la MTU revient à 1500). Les pannes : aire `{wrong}` sur `fix_r1`
(niveau 1 : aucune adjacence avec `fix_r2`, d'une autre aire) ; type de réseau à diffusion sur
`fix_r3` vers `fix_r2` (`p2p hello on non p2p circuit` dans le journal de `fix_r3`, rien dans celui de
`fix_r2`) ; MTU de {mtu} sur `fix_r4`
(les IIH de 1500 octets de `fix_r3` sont jetés : `fix_r3` voit `fix_r4` `Initializing`, `fix_r4` ne
voit rien) ;
`set-overload-bit` sur `fix_r3`, routeur de transit (adjacences `Up`, mais aucun chemin ne passe par
lui).

Évaluation : `fix_adj_12`, `fix_adj_23`, `fix_adj_34` (4 chacun : l'adjacence vue des deux côtés),
`fix_overload` (3 : la LSP de `fix_r3` sans bit OL), `fix_ping` (3).
""": """
**Solution.**

{solution}

`fix_r4`: `{mtu_cmd}` (the MTU goes back to 1500). The faults: area `{wrong}` on `fix_r1`
(level 1: no adjacency with `fix_r2`, which is in another area); broadcast network type on
`fix_r3` towards `fix_r2` (`p2p hello on non p2p circuit` in the log of `fix_r3`, nothing in that of
`fix_r2`); an MTU of {mtu} on `fix_r4`
(the 1500-byte IIHs of `fix_r3` are dropped: `fix_r3` sees `fix_r4` `Initializing`, `fix_r4` sees
nothing);
`set-overload-bit` on `fix_r3`, a transit router (adjacencies `Up`, but no path goes through
it).

Grading: `fix_adj_12`, `fix_adj_23`, `fix_adj_34` (4 each: the adjacency seen from both sides),
`fix_overload` (3: the LSP of `fix_r3` without the OL bit), `fix_ping` (3).
""",
    "Les causes des pannes": "The causes of the faults",
    """
- cause de l'absence d'adjacence entre `fix_r1` et `fix_r2` : @@{{f12:>{causes}}}@@
- cause de l'absence d'adjacence entre `fix_r2` et `fix_r3` : @@{{f23:>{causes}}}@@
- cause de l'adjacence vue d'un seul côté entre `fix_r3` et `fix_r4` : @@{{f34:>{causes}}}@@
- cause de l'absence de chemin à travers `fix_r3` une fois les adjacences rétablies :
  @@{{transit:>{causes}}}@@
""": """
- cause of the missing adjacency between `fix_r1` and `fix_r2`: @@{{f12:>{causes}}}@@
- cause of the missing adjacency between `fix_r2` and `fix_r3`: @@{{f23:>{causes}}}@@
- cause of the adjacency seen on one side only between `fix_r3` and `fix_r4`: @@{{f34:>{causes}}}@@
- cause of the missing path through `fix_r3` once the adjacencies are restored:
  @@{{transit:>{causes}}}@@
""",
    """
**Solution.** Aires différentes ; types de réseau différents ; MTU différentes ; bit de surcharge.

Évaluation, pour l'enseignant seulement : `fix_q_12`, `fix_q_23`, `fix_q_34`, `fix_q_transit` (1
chacun).
""": """
**Solution.** Different areas; different network types; different MTUs; overload bit.

Grading, for the instructor only: `fix_q_12`, `fix_q_23`, `fix_q_34`, `fix_q_transit` (1
each).
""",
    "adjacence fix_r1 – fix_r2": "adjacency fix_r1 – fix_r2",
    "adjacence fix_r2 – fix_r3": "adjacency fix_r2 – fix_r3",
    "adjacence fix_r3 – fix_r4": "adjacency fix_r3 – fix_r4",
    "fix_r3 n'est plus en surcharge": "fix_r3 no longer in overload",
    "fix_h1 et fix_h4 se joignent": "fix_h1 and fix_h4 reach each other",
    "cause de la panne fix_r1 – fix_r2": "cause of the fault fix_r1 – fix_r2",
    "cause de la panne fix_r2 – fix_r3": "cause of the fault fix_r2 – fix_r3",
    "cause de la panne fix_r3 – fix_r4": "cause of the fault fix_r3 – fix_r4",
    "cause de l'absence de transit": "cause of the missing transit",
    "Bonus — routes externes (site ext)": "Bonus — external routes (ext site)",
    "Routes externes (bonus)": "External routes (bonus)",
    """
`ext_r1` et `ext_r2` forment un petit domaine IS-IS (aire `{area}`, niveau 2) ; l'hôte `ext_h2` est
derrière `ext_r2`. `ext_r1` est aussi relié, par le réseau `ext_wan` (hors IS-IS), au routeur
`ext_isp` d'un fournisseur d'accès, derrière lequel se trouve le serveur `internet` ({server}).
`ext_r1` a deux routes statiques dans FRR : vers `{public}` et une route par défaut, toutes deux
par `ext_isp`.

Faites annoncer par `ext_r1`, au niveau 2, sa route statique vers `{public}` et une route par
défaut (section @@ref:external@@), puis vérifiez les routes de `ext_r2` et que `ext_h2` joint
`internet`.
""": """
`ext_r1` and `ext_r2` form a small IS-IS domain (area `{area}`, level 2); host `ext_h2` is
behind `ext_r2`. `ext_r1` is also connected, through the network `ext_wan` (outside IS-IS), to the
router `ext_isp` of an Internet service provider, behind which sits the server `internet`
({server}). `ext_r1` has two static routes in FRR: to `{public}` and a default route, both via
`ext_isp`.

Make `ext_r1` announce, in level 2, its static route to `{public}` and a default route (section
@@ref:external@@), then check the routes of `ext_r2` and that `ext_h2` reaches `internet`.
""",
    """
**Solution.**

{solution}

`redistribute ipv4 static` n'annonce que `{public}` : la route par défaut demande
`default-information originate`.

Évaluation (bonus) : `ext_static` (2 : route IS-IS de `ext_r2` vers `{public}`), `ext_default`
(2 : route par défaut IS-IS sur `ext_r2`), `ext_ping` (2 : `ext_h2` joint `internet`).
""": """
**Solution.**

{solution}

`redistribute ipv4 static` announces only `{public}`: the default route requires
`default-information originate`.

Grading (bonus): `ext_static` (2: IS-IS route of `ext_r2` to `{public}`), `ext_default`
(2: IS-IS default route on `ext_r2`), `ext_ping` (2: `ext_h2` reaches `internet`).
""",
    "route vers le réseau externe annoncée": "route to the external network announced",
    "route par défaut annoncée": "default route announced",
    "ext_h2 joint internet": "ext_h2 reaches internet",
}, 'de': {
    "IS-IS : routage dynamique": "IS-IS: dynamisches Routing",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Principe d'IS-IS": "Grundprinzip von IS-IS",
    """
**IS-IS** (*Intermediate System to Intermediate System*, norme ISO/IEC 10589, étendue à IP par la
RFC 1195) est, comme OSPF, un protocole de routage **intérieur** (IGP) à **état de liens** : chaque
routeur décrit ses voisins et ses préfixes dans des **LSP** (*Link State PDU*), les LSP sont
**inondées** à tous les routeurs, chacun possède la même base de données (LSDB) et calcule ses
routes avec l'algorithme de **Dijkstra** (SPF). Le vocabulaire vient de l'OSI : un routeur est un
**IS** (*Intermediate System*), un hôte un **ES** (*End System*), un paquet une **PDU**.

Deux particularités le distinguent d'OSPF :

- IS-IS **n'est pas transporté par IP** : ses PDU sont posées directement dans des trames Ethernet
  (encapsulation LLC 802.2, SAP `0xFE`, premier octet de la PDU `0x83`), envoyées à des adresses
  MAC multicast. Un routeur IS-IS n'a pas besoin d'adresse IP pour trouver ses voisins, et une
  machine d'un autre réseau ne peut pas lui envoyer de PDU ;
- ses PDU sont des listes de **TLV** (*Type, Length, Value*) : ajouter une fonction (IPv6,
  métriques larges, segment routing…) consiste à définir un TLV, que les routeurs plus anciens
  ignorent. IS-IS n'a pas eu besoin d'une nouvelle version pour IPv6.

Il est très utilisé par les opérateurs (cœurs de réseau, avec MPLS) et dans les centres de données.

| | OSPF (v2) | IS-IS |
|---|---|---|
| transport | IP, protocole 89 | trames de niveau 2 (LLC) |
| identifiant | router-id (32 bits) | system-id (48 bits), dans le NET |
| hiérarchie | aires autour de l'aire 0, ABR à cheval sur deux aires | niveaux 1 et 2, frontière des aires sur les liens |
| réseau à diffusion | DR et BDR, élection non préemptive | DIS, élection préemptive, sans secours |
| métrique par défaut | référence ÷ bande passante | 10 sur toutes les interfaces |
| extensions | nouveaux types de LSA, OSPFv3 pour IPv6 | nouveaux TLV, même protocole pour IPv6 |
| temporisateurs | identiques aux deux extrémités | chacun annonce le délai qu'il impose |
""": """
**IS-IS** (*Intermediate System to Intermediate System*, Norm ISO/IEC 10589, durch RFC 1195 auf IP
erweitert) ist wie OSPF ein **internes** Routingprotokoll (IGP) nach dem **Link-State**-Verfahren:
Jeder Router beschreibt seine Nachbarn und seine Präfixe in **LSPs** (*Link State PDU*), die LSPs
werden an alle Router **geflutet**, jeder besitzt dieselbe Datenbank (LSDB) und berechnet seine
Routen mit dem **Dijkstra**-Algorithmus (SPF). Das Vokabular stammt aus der OSI-Welt: Ein Router ist
ein **IS** (*Intermediate System*), ein Host ein **ES** (*End System*), ein Paket eine **PDU**.

Zwei Besonderheiten unterscheiden es von OSPF:

- IS-IS **wird nicht über IP transportiert**: Seine PDUs liegen direkt in Ethernet-Frames
  (LLC-802.2-Kapselung, SAP `0xFE`, erstes Byte der PDU `0x83`) und werden an Multicast-MAC-Adressen
  gesendet. Ein IS-IS-Router braucht keine IP-Adresse, um seine Nachbarn zu finden, und eine
  Maschine aus einem anderen Netz kann ihm keine PDU schicken;
- seine PDUs sind Listen von **TLVs** (*Type, Length, Value*): Eine Funktion hinzuzufügen (IPv6,
  Wide-Metriken, Segment Routing…) bedeutet, ein TLV zu definieren, das ältere Router ignorieren.
  IS-IS brauchte für IPv6 keine neue Version.

Es ist bei Providern (Kernnetze, mit MPLS) und in Rechenzentren sehr verbreitet.

| | OSPF (v2) | IS-IS |
|---|---|---|
| Transport | IP, Protokoll 89 | Layer-2-Frames (LLC) |
| Kennung | Router-ID (32 Bit) | System-ID (48 Bit), im NET |
| Hierarchie | Areas um Area 0 herum, ABRs in zwei Areas zugleich | Level 1 und 2, Area-Grenze auf den Links |
| Broadcast-Netz | DR und BDR, nicht präemptive Wahl | DIS, präemptive Wahl, ohne Backup |
| Default-Metrik | Referenz ÷ Bandbreite | 10 auf allen Interfaces |
| Erweiterungen | neue LSA-Typen, OSPFv3 für IPv6 | neue TLVs, dasselbe Protokoll für IPv6 |
| Timer | an beiden Enden identisch | jeder kündigt die Frist an, die er vorgibt |
""",
    "Adresses : le NET": "Adressen: das NET",
    """
Un routeur IS-IS est identifié par son **NET** (*Network Entity Title*), une adresse OSI (NSAP)
écrite en hexadécimal par groupes séparés de points :

```
49.0001.1920.0000.2012.00
\\_____/ \\____________/ \\/
  aire     system-id   NSEL
```

- **l'aire** (*area address*, 1 à 13 octets) : ici `49.0001`. Son premier octet est l'**AFI** ;
  `49` désigne des adresses **privées** (l'équivalent de la RFC 1918), utilisées par presque tous
  les réseaux IS-IS ;
- **le system-id** (6 octets) : l'identifiant **unique** du routeur dans le domaine, l'équivalent
  du router-id d'OSPF ;
- **le NSEL** (1 octet) : toujours `00` pour un routeur.

Une convention répandue fabrique le system-id à partir de l'adresse de l'interface de bouclage :
chaque octet est écrit sur trois chiffres décimaux, puis les douze chiffres sont regroupés par
quatre : `192.0.2.12` → `192.000.002.012` → `1920.0000.2012`.

Un routeur peut avoir jusqu'à trois NET, avec le même system-id et des aires différentes (pour
renuméroter ou fusionner des aires sans coupure). Les commandes de FRR affichent les routeurs par
leur nom (TLV *dynamic hostname*) quand ils l'annoncent, sinon par leur system-id.
""": """
Ein IS-IS-Router wird durch sein **NET** (*Network Entity Title*) identifiziert, eine OSI-Adresse
(NSAP), hexadezimal geschrieben, in durch Punkte getrennten Gruppen:

```
49.0001.1920.0000.2012.00
\\_____/ \\____________/ \\/
  Area     system-id   NSEL
```

- **die Area** (*area address*, 1 bis 13 Byte): hier `49.0001`. Ihr erstes Byte ist der **AFI**;
  `49` bezeichnet **private** Adressen (das Gegenstück zu RFC 1918), die fast alle IS-IS-Netze
  verwenden;
- **die System-ID** (6 Byte): die **eindeutige** Kennung des Routers in der Domäne, das Gegenstück
  zur Router-ID von OSPF;
- **der NSEL** (1 Byte): bei einem Router immer `00`.

Eine verbreitete Konvention bildet die System-ID aus der Adresse des Loopback-Interfaces: Jedes
Byte wird mit drei Dezimalziffern geschrieben, dann werden die zwölf Ziffern in Vierergruppen
zusammengefasst: `192.0.2.12` → `192.000.002.012` → `1920.0000.2012`.

Ein Router kann bis zu drei NETs haben, mit derselben System-ID und verschiedenen Areas (um Areas
ohne Unterbrechung umzunummerieren oder zusammenzulegen). Die Befehle von FRR zeigen die Router mit
ihrem Namen an (TLV *dynamic hostname*), wenn sie ihn ankündigen, sonst mit ihrer System-ID.
""",
    "PDU, TLV et inondation": "PDUs, TLVs und Flooding",
    """
| PDU | rôle |
|-----|------|
| **IIH** (*IS-IS Hello*) | découverte des voisins et maintien des adjacences : sur un réseau à diffusion un type par niveau (L1, L2), sur un lien point à point un seul |
| **LSP** (*Link State PDU*) | description d'un routeur : ses voisins avec la métrique, ses préfixes, ses aires, son nom… Identifiée par son **LSP-ID** : `system-id.pseudo-nœud-fragment`, par exemple `1920.0000.2012.00-00` |
| **CSNP** (*Complete Sequence Numbers PDU*) | la liste de toutes les LSP connues (identifiant, numéro de séquence), pour comparer les bases |
| **PSNP** (*Partial SNP*) | demande d'une LSP manquante, ou accusé de réception d'une LSP sur un lien point à point |

Une LSP porte un numéro de séquence (la plus récente l'emporte) et une durée de vie restante
(1200 s au plus) ; son auteur la rafraîchit avant qu'elle n'expire, et la régénère quand quelque
chose change (FRR attend jusqu'à 30 s entre deux générations d'une même LSP : un nouveau préfixe
peut mettre ce temps à apparaître chez les voisins). `show isis database` affiche la base :
la colonne `ATT/P/OL` donne trois bits de la LSP (sections @@ref:att@@ et @@ref:overload@@).

| TLV | contenu |
|-----|---------|
| 1 | adresses d'aire |
| 10 | authentification |
| 22 | voisins IS avec leur métrique (*extended IS reachability*) |
| 129 | protocoles supportés (NLPID : `0xCC` pour IPv4, `0x8E` pour IPv6) |
| 132 | adresses IPv4 de l'interface |
| 135 | préfixes IPv4 avec leur métrique (*extended IP reachability*) |
| 137 | nom du routeur (*dynamic hostname*) |
| 240 | état de l'adjacence sur un lien point à point (*three-way handshake*) |
""": """
| PDU | Rolle |
|-----|------|
| **IIH** (*IS-IS Hello*) | Erkennen der Nachbarn und Aufrechterhalten der Nachbarschaften: auf einem Broadcast-Netz ein Typ pro Level (L1, L2), auf einem Punkt-zu-Punkt-Link nur einer |
| **LSP** (*Link State PDU*) | Beschreibung eines Routers: seine Nachbarn mit der Metrik, seine Präfixe, seine Areas, sein Name… Identifiziert durch ihre **LSP-ID**: `system-id.pseudonode-fragment`, zum Beispiel `1920.0000.2012.00-00` |
| **CSNP** (*Complete Sequence Numbers PDU*) | die Liste aller bekannten LSPs (Kennung, Sequenznummer), um die Datenbanken zu vergleichen |
| **PSNP** (*Partial SNP*) | Anforderung einer fehlenden LSP oder Empfangsbestätigung einer LSP auf einem Punkt-zu-Punkt-Link |

Eine LSP trägt eine Sequenznummer (die neueste gewinnt) und eine verbleibende Lebensdauer
(höchstens 1200 s); ihr Urheber frischt sie auf, bevor sie abläuft, und erzeugt sie neu, wenn sich
etwas ändert (FRR wartet bis zu 30 s zwischen zwei Generierungen derselben LSP: Ein neues Präfix
kann so lange brauchen, bis es bei den Nachbarn erscheint). `show isis database` zeigt die
Datenbank an: Die Spalte `ATT/P/OL` gibt drei Bits der LSP an (Abschnitte @@ref:att@@ und
@@ref:overload@@).

| TLV | Inhalt |
|-----|---------|
| 1 | Area-Adressen |
| 10 | Authentifizierung |
| 22 | IS-Nachbarn mit ihrer Metrik (*extended IS reachability*) |
| 129 | unterstützte Protokolle (NLPID: `0xCC` für IPv4, `0x8E` für IPv6) |
| 132 | IPv4-Adressen des Interfaces |
| 135 | IPv4-Präfixe mit ihrer Metrik (*extended IP reachability*) |
| 137 | Name des Routers (*dynamic hostname*) |
| 240 | Zustand der Nachbarschaft auf einem Punkt-zu-Punkt-Link (*three-way handshake*) |
""",
    "Adjacences": "Nachbarschaften (Adjazenzen)",
    """
Chaque interface où IS-IS est actif envoie des **IIH** à une adresse MAC multicast :
`01:80:c2:00:00:14` (IIH de niveau 1 sur un réseau à diffusion), `01:80:c2:00:00:15` (niveau 2),
`09:00:2b:00:00:05` (lien point à point). Deux routeurs forment une **adjacence** quand leurs IIH
sont compatibles : niveaux compatibles, une aire commune pour le niveau 1, même type de réseau,
même authentification, et des IIH qui passent. Sur un lien point à point, l'état passe de `Down` à
`Initializing` (j'entends le voisin) puis `Up` (il m'entend aussi).

### @@sec:timers@@ Temporisateurs

FRR envoie un IIH toutes les **3 s** (`isis hello-interval`) et déclare un voisin mort au bout de
`hello-interval × hello-multiplier` = 3 × 10 = **30 s** sans IIH. Ce délai (*holding time*) est
annoncé dans chaque IIH : c'est le voisin qui l'impose, et les deux extrémités n'ont pas besoin des
mêmes réglages (au contraire d'OSPF). `show isis neighbor` affiche le temps restant.

### @@sec:padding@@ Remplissage des IIH

IS-IS remplit ses IIH jusqu'à la MTU de l'interface (*hello padding* : avec une MTU de 1500, des
trames de 1500 octets). Une interface dont la MTU est plus petite jette ces trames : le routeur qui
a la petite MTU ne voit pas son voisin. Un écart de MTU est ainsi détecté dès la formation de
l'adjacence, avant qu'il ne coupe le trafic. Il apparaît **d'un seul côté** : le routeur qui a la
grande MTU reçoit les IIH (plus petites) de son voisin et l'affiche `Initializing` (ou le garde
`Up` si l'adjacence existait quand la MTU a changé), l'autre ne voit rien. Vérifiez toujours une
adjacence des deux côtés.
""": """
Jedes Interface, auf dem IS-IS aktiv ist, sendet **IIHs** an eine Multicast-MAC-Adresse:
`01:80:c2:00:00:14` (Level-1-IIHs auf einem Broadcast-Netz), `01:80:c2:00:00:15` (Level 2),
`09:00:2b:00:00:05` (Punkt-zu-Punkt-Link). Zwei Router bilden eine **Nachbarschaft**, wenn ihre
IIHs zueinander passen: kompatible Levels, eine gemeinsame Area für Level 1, derselbe Netztyp,
dieselbe Authentifizierung, und IIHs, die durchkommen. Auf einem Punkt-zu-Punkt-Link geht der
Zustand von `Down` über `Initializing` (ich höre den Nachbarn) zu `Up` (er hört mich auch).

### @@sec:timers@@ Timer

FRR sendet alle **3 s** ein IIH (`isis hello-interval`) und erklärt einen Nachbarn nach
`hello-interval × hello-multiplier` = 3 × 10 = **30 s** ohne IIH für tot. Diese Frist (*holding
time*) wird in jedem IIH angekündigt: Der Nachbar gibt sie vor, und die beiden Enden brauchen nicht
dieselben Einstellungen (anders als bei OSPF). `show isis neighbor` zeigt die verbleibende Zeit an.

### @@sec:padding@@ Padding der IIHs

IS-IS füllt seine IIHs bis zur MTU des Interfaces auf (*hello padding*: bei einer MTU von 1500
Frames von 1500 Byte). Ein Interface mit kleinerer MTU verwirft diese Frames: Der Router mit der
kleinen MTU sieht seinen Nachbarn nicht. Eine abweichende MTU wird so schon beim Aufbau der
Nachbarschaft erkannt, bevor sie den Verkehr unterbricht. Sie zeigt sich **nur auf einer Seite**:
Der Router mit der großen MTU empfängt die (kleineren) IIHs seines Nachbarn und zeigt ihn als
`Initializing` an (oder behält ihn als `Up`, wenn die Nachbarschaft schon bestand, als sich die MTU
änderte), der andere sieht nichts. Prüfen Sie eine Nachbarschaft immer auf beiden Seiten.
""",
    "Niveaux et aires": "Levels und Areas",
    """
Un domaine IS-IS a une hiérarchie à **deux niveaux** :

- le **niveau 1** (L1) : le routage à l'intérieur d'une **aire** ; un routeur L1 ne connaît que
  les routeurs et les préfixes de son aire ;
- le **niveau 2** (L2) : le routage entre les aires, la **dorsale** (*backbone*). L'ensemble des
  routeurs L2 doit être **connexe**.

Chaque routeur a un type (`is-type`) : `level-1`, `level-2-only` ou `level-1-2` (la valeur par
défaut de FRR). Un routeur L1/L2 tient **deux bases**, une par niveau, et fait deux calculs SPF ; il
remplit le rôle de l'ABR d'OSPF. Différence essentielle avec OSPF : **un routeur appartient tout
entier à une aire, la frontière entre les aires passe sur les liens**.

| adjacence | condition |
|-----------|-----------|
| niveau 1 | les deux routeurs font du L1 et ont **au moins une aire en commun** |
| niveau 2 | les deux routeurs font du L2, **quelles que soient leurs aires** |

Un routeur L1 et un routeur L1/L2 d'aires différentes ne forment donc **aucune** adjacence. Sur un
routeur L1/L2, `isis circuit-type level-1 | level-2-only | level-1-2` (mode interface) limite les
niveaux d'une interface : inutile d'envoyer des IIH de niveau 1 à un routeur qui ne fait que du
niveau 2, ou l'inverse.

### @@sec:att@@ Le bit ATT et la route par défaut

Un routeur L1 ne connaît pas les autres aires. Un routeur L1/L2 relié au niveau 2 positionne le
bit **ATT** (*attached*) dans sa LSP de niveau 1 (la norme le demande quand il joint une autre aire ;
FRR le fait dès qu'il a une adjacence de niveau 2). Les routeurs L1 de l'aire installent alors une
**route par défaut** vers le routeur L1/L2 le plus proche, avec pour métrique la distance jusqu'à
lui. C'est l'équivalent d'une aire *totally stubby* d'OSPF, et c'est le fonctionnement normal d'une
aire IS-IS.

Un routeur L1 qui a plusieurs sorties prend la plus proche, pas forcément celle qui mène au
meilleur chemin vers la destination. Pour l'éviter, un routeur L1/L2 peut injecter des préfixes L2
choisis dans le niveau 1 (*route leaking*, RFC 5302, avec un bit *up/down* qui empêche les
boucles) ; FRR ne le propose pas.

### @@sec:l1-to-l2@@ Les préfixes d'une aire au niveau 2

Dans l'autre sens, la norme veut qu'un routeur L1/L2 annonce au niveau 2 les préfixes qu'il a
appris au niveau 1 : le niveau 2 connaît ainsi toutes les aires. **FRR ne le fait pas** : un
routeur L1/L2 n'annonce au niveau 2 que ses propres réseaux, et les réseaux des routeurs de niveau
1 sont injoignables depuis les autres aires. Il faut lui faire annoncer les préfixes de son aire, de
préférence sous la forme d'un **résumé** : une route statique sans issue (`blackhole`) vers un
préfixe qui couvre toute l'aire, redistribuée au niveau 2 (section @@ref:external@@) :

```
ip route <préfixe de l'aire> blackhole
router isis <nom>
 redistribute ipv4 static level-2
```

Par exemple, pour une aire dont tous les réseaux sont dans `172.16.36.0/22` :
`ip route 172.16.36.0/22 blackhole`.

Les routeurs de niveau 2 lui envoient alors tout le trafic destiné à l'aire, et il l'achemine avec
ses routes de niveau 1, plus précises (la route `blackhole` ne sert qu'aux adresses de l'aire qui
n'existent pas). Le plan d'adressage doit s'y prêter : les réseaux d'une aire contigus, dans un
préfixe qui ne contient rien d'autre. Une route statique vers un seul réseau, par le routeur de
niveau 1 qui y mène, convient aussi.
""": """
Eine IS-IS-Domäne hat eine Hierarchie mit **zwei Levels**:

- **Level 1** (L1): das Routing innerhalb einer **Area**; ein L1-Router kennt nur die Router und
  die Präfixe seiner Area;
- **Level 2** (L2): das Routing zwischen den Areas, der **Backbone**. Die Gesamtheit der L2-Router
  muss **zusammenhängend** sein.

Jeder Router hat einen Typ (`is-type`): `level-1`, `level-2-only` oder `level-1-2` (der
Standardwert von FRR). Ein L1/L2-Router hält **zwei Datenbanken**, eine pro Level, und führt
zwei SPF-Berechnungen durch; er übernimmt die Rolle des ABR von OSPF. Wesentlicher Unterschied zu OSPF: **Ein
Router gehört vollständig zu einer Area, die Grenze zwischen den Areas verläuft auf den Links**.

| Nachbarschaft | Bedingung |
|-----------|-----------|
| Level 1 | beide Router sprechen L1 und haben **mindestens eine gemeinsame Area** |
| Level 2 | beide Router sprechen L2, **unabhängig von ihren Areas** |

Ein L1-Router und ein L1/L2-Router aus verschiedenen Areas bilden also **überhaupt keine**
Nachbarschaft. Auf einem L1/L2-Router beschränkt `isis circuit-type level-1 | level-2-only |
level-1-2` (Interface-Modus) die Levels eines Interfaces: Es ist sinnlos, Level-1-IIHs an einen
Router zu senden, der nur Level 2 spricht, oder umgekehrt.

### @@sec:att@@ Das ATT-Bit und die Default-Route

Ein L1-Router kennt die anderen Areas nicht. Ein L1/L2-Router mit Anbindung an Level 2 setzt das
**ATT**-Bit (*attached*) in seiner Level-1-LSP (die Norm verlangt das, wenn er eine andere Area
erreicht; FRR tut es, sobald er eine Level-2-Nachbarschaft hat). Die L1-Router der Area
installieren dann eine **Default-Route** zum nächstgelegenen L1/L2-Router, mit der Entfernung zu
ihm als Metrik. Das ist das Gegenstück zu einer *totally stubby* Area von OSPF und der normale
Betrieb einer IS-IS-Area.

Ein L1-Router mit mehreren Ausgängen nimmt den nächstgelegenen, nicht unbedingt den, der zum
besten Pfad zum Ziel führt. Um das zu vermeiden, kann ein L1/L2-Router ausgewählte L2-Präfixe in
Level 1 einspeisen (*route leaking*, RFC 5302, mit einem *up/down*-Bit, das Schleifen verhindert);
FRR bietet das nicht an.

### @@sec:l1-to-l2@@ Die Präfixe einer Area in Level 2

In der anderen Richtung verlangt die Norm, dass ein L1/L2-Router die in Level 1 gelernten Präfixe
in Level 2 ankündigt: So kennt Level 2 alle Areas. **FRR tut das nicht**: Ein L1/L2-Router kündigt
in Level 2 nur seine eigenen Netze an, und die Netze der Level-1-Router sind aus den anderen Areas
nicht erreichbar. Man muss ihn die Präfixe seiner Area ankündigen lassen, vorzugsweise als
**Zusammenfassung**: eine statische Route ins Leere (`blackhole`) zu einem Präfix, das die ganze
Area abdeckt, in Level 2 redistribuiert (Abschnitt @@ref:external@@):

```
ip route <Präfix der Area> blackhole
router isis <Name>
 redistribute ipv4 static level-2
```

Zum Beispiel für eine Area, deren Netze alle in `172.16.36.0/22` liegen:
`ip route 172.16.36.0/22 blackhole`.

Die Level-2-Router schicken ihm dann den gesamten Verkehr für die Area, und er leitet ihn mit
seinen genaueren Level-1-Routen weiter (die `blackhole`-Route dient nur den Adressen der Area, die
nicht existieren). Der Adressplan muss sich dafür eignen: die Netze einer Area zusammenhängend, in
einem Präfix, das nichts anderes enthält. Eine statische Route zu einem einzelnen Netz über den
Level-1-Router, der dorthin führt, funktioniert ebenfalls.
""",
    "Réseaux à diffusion : le DIS": "Broadcast-Netze: der DIS",
    """
Sur un réseau à diffusion où se trouvent plusieurs routeurs, IS-IS élit un **DIS** (*Designated
Intermediate System*), un par niveau :

- l'élection se fait sur la **priorité** de l'interface (`isis priority N [level-1 | level-2]`,
  de 0 à 127, **64** par défaut), puis sur l'adresse MAC (SNPA) la plus grande ;
- elle est **préemptive** : un routeur qui arrive avec une meilleure priorité devient DIS aussitôt
  (au contraire du DR d'OSPF), et il n'y a pas de DIS de secours ;
- **tous** les routeurs du réseau forment une adjacence avec tous les autres (pas d'équivalent des
  `DROther` restés en `2-Way` dans OSPF) ;
- le DIS crée un **pseudo-nœud** qui représente le réseau : une LSP dont l'octet de pseudo-nœud du
  LSP-ID n'est pas nul (`r2.4d-00` : le DIS est `r2`), qui liste les routeurs du réseau avec une
  métrique **0**. Chaque routeur du réseau ne déclare qu'un voisin pour ce réseau : le pseudo-nœud ;
- le DIS envoie un **CSNP** toutes les **10 s** : les autres comparent avec leur base et demandent
  par PSNP les LSP qui leur manquent.

Sur un lien qui ne relie que **deux** routeurs, l'élection et le pseudo-nœud ne servent à rien :
`isis network point-to-point` (aux **deux** extrémités) en fait un lien point à point — adjacence
plus rapide, base plus simple. Les deux extrémités doivent avoir le même type de réseau : un IIH
point à point reçu sur une interface à diffusion (ou l'inverse) est ignoré.
""": """
Auf einem Broadcast-Netz mit mehreren Routern wählt IS-IS einen **DIS** (*Designated Intermediate
System*), einen pro Level:

- die Wahl erfolgt nach der **Priorität** des Interfaces (`isis priority N [level-1 | level-2]`,
  von 0 bis 127, standardmäßig **64**), dann nach der größten MAC-Adresse (SNPA);
- sie ist **präemptiv**: Ein Router, der mit einer besseren Priorität hinzukommt, wird sofort DIS
  (anders als der DR von OSPF), und es gibt keinen Backup-DIS;
- **alle** Router des Netzes bilden eine Nachbarschaft mit allen anderen (kein Gegenstück zu den
  in `2-Way` verbliebenen `DROther` von OSPF);
- der DIS erzeugt einen **Pseudonode**, der das Netz darstellt: eine LSP, deren Pseudonode-Byte in
  der LSP-ID nicht null ist (`r2.4d-00`: der DIS ist `r2`) und die die Router des Netzes mit der
  Metrik **0** auflistet. Jeder Router des Netzes meldet für dieses Netz nur einen Nachbarn: den
  Pseudonode;
- der DIS sendet alle **10 s** ein **CSNP**: Die anderen vergleichen es mit ihrer Datenbank und
  fordern die ihnen fehlenden LSPs per PSNP an.

Auf einem Link, der nur **zwei** Router verbindet, sind Wahl und Pseudonode nutzlos:
`isis network point-to-point` (an **beiden** Enden) macht daraus einen Punkt-zu-Punkt-Link —
schnellere Nachbarschaft, einfachere Datenbank. Beide Enden müssen denselben Netztyp haben: Ein
Punkt-zu-Punkt-IIH, das auf einem Broadcast-Interface empfangen wird (oder umgekehrt), wird
ignoriert.
""",
    "Métriques": "Metriken",
    """
Le **coût** d'un chemin est la somme des métriques des interfaces de sortie traversées, plus la
métrique avec laquelle le préfixe de destination est annoncé (10 pour un réseau connecté). FRR
donne la métrique **10** à toute interface, quelle que soit sa vitesse : `isis metric N
[level-1 | level-2]` (mode interface) la change, sur une extrémité seulement — chaque sens d'un lien
a sa métrique.

| style | TLV | métrique d'une interface | métrique d'un chemin |
|-------|-----|--------------------------|----------------------|
| `narrow` (ISO 10589 d'origine) | 2 et 128 | 6 bits : **1 à 63** | 1023 au plus |
| `wide` (RFC 5305) | 22 et 135 | 24 bits : jusqu'à 16 777 215 | 32 bits |

FRR utilise le style **wide** par défaut (`metric-style wide` en mode `router isis` ; `transition`
émet les deux) : il refuse de passer en `narrow` tant qu'une interface a une métrique supérieure à
63. Tous les routeurs d'un domaine doivent comprendre le même style. À coût égal, une route a
plusieurs prochains sauts (ECMP). `show isis route` affiche le coût de chaque route ; dans le noyau
(`ip route`), les routes d'IS-IS portent `proto isis` et une métrique 20 sans rapport avec le coût.
""": """
Die **Kosten** eines Pfades sind die Summe der Metriken der durchlaufenen ausgehenden Interfaces
plus die Metrik, mit der das Zielpräfix angekündigt wird (10 für ein direkt verbundenes Netz). FRR
gibt jedem Interface die Metrik **10**, unabhängig von seiner Geschwindigkeit: `isis metric N
[level-1 | level-2]` (Interface-Modus) ändert sie, nur an einem Ende — jede Richtung eines Links
hat ihre eigene Metrik.

| Stil | TLV | Metrik eines Interfaces | Metrik eines Pfades |
|-------|-----|--------------------------|----------------------|
| `narrow` (ursprüngliche ISO 10589) | 2 und 128 | 6 Bit: **1 bis 63** | höchstens 1023 |
| `wide` (RFC 5305) | 22 und 135 | 24 Bit: bis 16.777.215 | 32 Bit |

FRR verwendet standardmäßig den Stil **wide** (`metric-style wide` im Modus `router isis`;
`transition` sendet beide): Es weigert sich, auf `narrow` umzustellen, solange ein Interface eine
Metrik über 63 hat. Alle Router einer Domäne müssen denselben Stil verstehen. Bei gleichen Kosten
hat eine Route mehrere Next Hops (ECMP). `show isis route` zeigt die Kosten jeder Route an; im
Kernel (`ip route`) tragen die IS-IS-Routen `proto isis` und eine Metrik von 20, die nichts mit den
Kosten zu tun hat.
""",
    "Le bit de surcharge": "Das Overload-Bit",
    """
Un routeur qui positionne le bit **OL** (*overload*) dans sa LSP (`set-overload-bit`, mode
`router isis`) n'est plus utilisé **comme transit** : les autres routeurs calculent leurs chemins
sans passer par lui. Ses propres préfixes (interface de bouclage, réseaux connectés) restent
joignables. On s'en sert pour retirer un routeur du trafic avant une maintenance, ou à son démarrage
le temps que BGP ait convergé (`set-overload-bit on-startup N`). Oublié après la maintenance, il
coupe tous les chemins qui passaient par ce routeur, alors que toutes les adjacences sont `Up`.
""": """
Ein Router, der das **OL**-Bit (*overload*) in seiner LSP setzt (`set-overload-bit`, Modus
`router isis`), wird nicht mehr **als Transit** genutzt: Die anderen Router berechnen ihre Pfade,
ohne über ihn zu gehen. Seine eigenen Präfixe (Loopback-Interface, direkt verbundene Netze) bleiben
erreichbar. Man verwendet es, um einen Router vor einer Wartung aus dem Verkehr zu nehmen, oder
beim Start, bis BGP konvergiert ist (`set-overload-bit on-startup N`). Nach der Wartung vergessen,
unterbricht es alle Pfade, die über diesen Router liefen, obwohl alle Nachbarschaften `Up` sind.
""",
    "Authentification": "Authentifizierung",
    """
IS-IS peut signer ses PDU avec un mot de passe, en clair (`clear`, lisible dans les trames) ou avec
**HMAC-MD5** (`md5`, RFC 5304), dans le TLV 10. Trois réglages indépendants :

| réglage (FRR) | mode | protège |
|---------------|------|---------|
| `isis password md5 <mot de passe>` | interface | les **IIH** de l'interface : sans le bon mot de passe, pas d'adjacence |
| `area-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 1** (toute l'aire) |
| `domain-password md5 <mot de passe>` | `router isis` | les **LSP de niveau 2** (tout le domaine) |

- Les CSNP et PSNP peuvent aussi être signés, mais FRR ne le fait pas par défaut : avec
  `area-password` ou `domain-password` seuls, ils partent sans TLV 10 ; l'option
  `authenticate snp send-only`, ajoutée à la fin de la commande, les signe aussi.
- Un routeur qui a un mot de passe rejette les IIH ou les LSP qui n'ont pas le bon. Un routeur
  **sans** mot de passe accepte les PDU signées : il voit son voisin (`Initializing`), qui, lui, ne le voit pas.
- Un routeur qui a un `domain-password` rejette les LSP de niveau 2 non signées : l'adjacence peut
  être `Up` des deux côtés alors que les bases ne se synchronisent pas, et des routes manquent.
""": """
IS-IS kann seine PDUs mit einem Passwort signieren, im Klartext (`clear`, in den Frames lesbar)
oder mit **HMAC-MD5** (`md5`, RFC 5304), im TLV 10. Drei unabhängige Einstellungen:

| Einstellung (FRR) | Modus | schützt |
|---------------|------|---------|
| `isis password md5 <Passwort>` | Interface | die **IIHs** des Interfaces: ohne das richtige Passwort keine Nachbarschaft |
| `area-password md5 <Passwort>` | `router isis` | die **LSPs von Level 1** (die ganze Area) |
| `domain-password md5 <Passwort>` | `router isis` | die **LSPs von Level 2** (die ganze Domäne) |

- CSNPs und PSNPs können ebenfalls signiert werden, doch FRR tut das standardmäßig nicht: Mit
  `area-password` oder `domain-password` allein gehen sie ohne TLV 10 hinaus; die Option
  `authenticate snp send-only` am Ende des Befehls signiert sie zusätzlich.
- Ein Router mit Passwort verwirft die IIHs oder LSPs, die nicht das richtige tragen. Ein Router **ohne**
  Passwort akzeptiert signierte PDUs: Er sieht seinen Nachbarn (`Initializing`), der ihn aber nicht
  sieht.
- Ein Router mit `domain-password` verwirft unsignierte Level-2-LSPs: Die Nachbarschaft kann auf
  beiden Seiten `Up` sein, während sich die Datenbanken nicht synchronisieren, und es fehlen Routen.
""",
    "Routes externes": "Externe Routen",
    """
Un routeur IS-IS peut annoncer des routes venues d'ailleurs (routes statiques, réseaux connectés
hors IS-IS, autre protocole) :

```
router isis CORE
 redistribute ipv4 static level-2            # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute ipv4 connected level-2         # les réseaux connectés qui ne sont pas dans IS-IS
 default-information originate ipv4 level-2  # une route par défaut, s'il en a une
```

Les préfixes redistribués sont annoncés dans le TLV 135 comme les autres (avec la métrique 0 par
défaut, `metric N` pour la changer). `redistribute` n'annonce jamais la route par défaut : c'est le
rôle de `default-information originate` (`always` pour l'annoncer même sans route par défaut).
`redistribute ipv4 static` ne concerne que les routes statiques déclarées dans FRR, pas celles
ajoutées par `ip route add` (des routes du noyau).
""": """
Ein IS-IS-Router kann Routen ankündigen, die von anderswo stammen (statische Routen, direkt
verbundene Netze außerhalb von IS-IS, ein anderes Protokoll):

```
router isis CORE
 redistribute ipv4 static level-2            # die statischen Routen von FRR („ip route …“ in vtysh)
 redistribute ipv4 connected level-2         # die direkt verbundenen Netze, die nicht in IS-IS sind
 default-information originate ipv4 level-2  # eine Default-Route, falls er eine hat
```

Die redistribuierten Präfixe werden wie die anderen im TLV 135 angekündigt (standardmäßig mit der
Metrik 0, `metric N`, um sie zu ändern). `redistribute` kündigt nie die Default-Route an: Das ist
die Aufgabe von `default-information originate` (`always`, um sie auch ohne Default-Route
anzukündigen). `redistribute ipv4 static` betrifft nur die in FRR deklarierten statischen Routen,
nicht die mit `ip route add` hinzugefügten (Kernel-Routen).
""",
    "FRR et vtysh": "FRR und vtysh",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` installe dans le noyau
les routes choisies, `isisd` est le démon d'IS-IS (activé dans `/etc/frr/daemons` sur les routeurs
du TP). On le configure avec **`vtysh`**. La forme générale d'une configuration IS-IS :

```
router isis <nom>                        # le processus IS-IS
 net <aire>.<system-id>.00               # le NET du routeur
 is-type level-1 | level-1-2 | level-2-only
 exit
interface <interface>
 ip router isis <nom>                    # IS-IS sur cette interface
 isis network point-to-point             # facultatif : lien point à point
 isis passive                            # facultatif : interface passive
 exit
```

Le NET est présenté à la section @@ref:net@@, les niveaux (`is-type`) à la section @@ref:levels@@,
le type de réseau à la section @@ref:dis@@. Par exemple, dans `vtysh` :

```
vtysh
configure terminal
 router isis CORE                        # le processus IS-IS, nommé CORE
  net 49.0001.1920.0000.2012.00
  is-type level-2-only
  exit
 interface eth1
  ip router isis CORE                    # IS-IS sur cette interface (le nom du processus)
  isis network point-to-point
  exit
 interface lo
  ip router isis CORE
  isis passive                           # annoncée, mais aucun IIH envoyé
  exit
 end
write                                    # sauvegarde dans /etc/frr/frr.conf
```

Une interface **passive** est annoncée dans IS-IS mais n'émet aucun IIH : c'est le réglage de
l'interface de bouclage et des réseaux d'hôtes. Une commande se supprime en la préfixant par `no`.
Une commande peut aussi être passée depuis le shell : `vtysh -c "show isis neighbor"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis summary` | system-id, NET, compteurs de PDU |
| `show isis interface [detail]` | les interfaces : type, niveaux, métrique, priorité, DIS, temporisateurs |
| `show isis neighbor [detail]` | les adjacences : niveau, état, temps restant, aires, DIS |
| `show isis database [detail]` | la base : les LSP et leurs bits ATT/P/OL, leur contenu avec `detail` |
| `show isis route` | les routes calculées, avec leur coût |
| `show isis topology` | l'arbre des plus courts chemins |
| `show ip route` | les routes de zebra (`I` pour IS-IS, distance 115) |
| `clear isis neighbor` | relance les adjacences |

Documentation : [FRR — IS-IS](https://docs.frrouting.org/en/latest/isisd.html).
""": """
**FRRouting** (FRR) ist eine Sammlung von Routing-Daemons für Linux: `zebra` installiert die
gewählten Routen im Kernel, `isisd` ist der Daemon von IS-IS (auf den Routern des Labors in
`/etc/frr/daemons` aktiviert). Man konfiguriert ihn mit **`vtysh`**. Die allgemeine Form einer
IS-IS-Konfiguration:

```
router isis <Name>                       # der IS-IS-Prozess
 net <Area>.<System-ID>.00               # das NET des Routers
 is-type level-1 | level-1-2 | level-2-only
 exit
interface <Interface>
 ip router isis <Name>                   # IS-IS auf diesem Interface
 isis network point-to-point             # optional: Punkt-zu-Punkt-Link
 isis passive                            # optional: passives Interface
 exit
```

Das NET wird in Abschnitt @@ref:net@@ vorgestellt, die Levels (`is-type`) in Abschnitt
@@ref:levels@@, der Netztyp in Abschnitt @@ref:dis@@. Zum Beispiel in `vtysh`:

```
vtysh
configure terminal
 router isis CORE                        # der IS-IS-Prozess, namens CORE
  net 49.0001.1920.0000.2012.00
  is-type level-2-only
  exit
 interface eth1
  ip router isis CORE                    # IS-IS auf diesem Interface (der Name des Prozesses)
  isis network point-to-point
  exit
 interface lo
  ip router isis CORE
  isis passive                           # angekündigt, aber kein IIH gesendet
  exit
 end
write                                    # speichert in /etc/frr/frr.conf
```

Ein **passives** Interface wird in IS-IS angekündigt, sendet aber kein IIH: Das ist die Einstellung
für das Loopback-Interface und die Host-Netze. Ein Befehl wird entfernt, indem man ihm `no`
voranstellt. Ein Befehl kann auch aus der Shell abgesetzt werden: `vtysh -c "show isis neighbor"`.

| Befehl | was er zeigt |
|----------|-------------------|
| `show isis summary` | System-ID, NET, PDU-Zähler |
| `show isis interface [detail]` | die Interfaces: Typ, Levels, Metrik, Priorität, DIS, Timer |
| `show isis neighbor [detail]` | die Nachbarschaften: Level, Zustand, verbleibende Zeit, Areas, DIS |
| `show isis database [detail]` | die Datenbank: die LSPs und ihre Bits ATT/P/OL, mit `detail` ihr Inhalt |
| `show isis route` | die berechneten Routen mit ihren Kosten |
| `show isis topology` | der Baum der kürzesten Pfade |
| `show ip route` | die Routen von zebra (`I` für IS-IS, Distanz 115) |
| `clear isis neighbor` | baut die Nachbarschaften neu auf |

Dokumentation: [FRR — IS-IS](https://docs.frrouting.org/en/latest/isisd.html).
""",
    "Diagnostic": "Diagnose",
    """
- `tcpdump -nei ethX isis` : les PDU IS-IS d'une interface (type, system-id, niveau, longueur) ;
- `ip route`, `traceroute -n IP` : les routes installées et le chemin réellement suivi ;
- `/var/log/frr/frr.log` : le journal des démons.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin | IS-IS pas activé sur l'interface (`ip router isis`), interface passive, niveaux incompatibles, aires différentes pour le niveau 1, types de réseau différents (le journal du routeur dont l'interface est à diffusion dit `p2p hello on non p2p circuit`), mot de passe |
| voisin vu d'un seul côté (`Initializing`) | MTU différentes (remplissage des IIH), mot de passe configuré d'un seul côté |
| voisins `Up` mais routes manquantes | préfixe non annoncé (interface hors IS-IS), `domain-password` / `area-password` différents, LSP pas encore régénérée |
| trafic qui contourne un routeur | métriques, bit de surcharge (`OL` dans `show isis database`) |
| un routeur L1 ne joint pas les autres aires | pas de routeur L1/L2 relié au niveau 2 dans l'aire (pas de bit ATT), préfixes de l'aire non annoncés au niveau 2 |
""": """
- `tcpdump -nei ethX isis`: die IS-IS-PDUs eines Interfaces (Typ, System-ID, Level, Länge);
- `ip route`, `traceroute -n IP`: die installierten Routen und der tatsächlich genommene Pfad;
- `/var/log/frr/frr.log`: das Log der Daemons.

| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| kein Nachbar | IS-IS auf dem Interface nicht aktiviert (`ip router isis`), passives Interface, inkompatible Levels, verschiedene Areas für Level 1, verschiedene Netztypen (das Log des Routers, dessen Interface Broadcast ist, meldet `p2p hello on non p2p circuit`), Passwort |
| Nachbar nur auf einer Seite sichtbar (`Initializing`) | verschiedene MTUs (Padding der IIHs), Passwort nur auf einer Seite konfiguriert |
| Nachbarn `Up`, aber Routen fehlen | Präfix nicht angekündigt (Interface außerhalb von IS-IS), verschiedene `domain-password` / `area-password`, LSP noch nicht neu erzeugt |
| Verkehr, der einen Router umgeht | Metriken, Overload-Bit (`OL` in `show isis database`) |
| ein L1-Router erreicht die anderen Areas nicht | kein L1/L2-Router mit Anbindung an Level 2 in der Area (kein ATT-Bit), Präfixe der Area nicht in Level 2 angekündigt |
""",
    "Partie 1 : solution (premier domaine)": "Teil 1: Lösung (erste Domäne)",
    "Partie 2 : solution (niveaux et aires)": "Teil 2: Lösung (Levels und Areas)",
    "Partie 3 : solution (DIS, métriques, surcharge)": "Teil 3: Lösung (DIS, Metriken, Overload)",
    "Partie 4 : solution (authentification)": "Teil 4: Lösung (Authentifizierung)",
    "Partie 5 : solution (dépannage)": "Teil 5: Lösung (Fehlersuche)",
    "Bonus : solution (routes externes)": "Bonus: Lösung (externe Routen)",
    "Toutes les parties et le bonus : solution, formulaires remplis":
        "Alle Teile und der Bonus: Lösung, Formulare ausgefüllt",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente IS-IS (NET, PDU, adjacences, niveaux et aires, DIS,
métriques, surcharge, authentification), sa configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **six sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR), avec le démon `isisd` activé : configurez-les avec
  `vtysh`. Le processus IS-IS s'appelle **`{name}`** partout (`router isis {name}`, `ip router isis
  {name}`).
- Toutes les adresses sont en place, y compris les adresses des interfaces de bouclage (`lo`, une
  /32 par routeur), ainsi que la route par défaut des hôtes. Les seules routes statiques des
  routeurs sont celles que décrivent les parties : le résumé de l'aire de `lvl_r4`, la route de
  `fix_r2` vers le réseau de `fix_h1` et les deux routes de `ext_r1`. IS-IS fournit toutes les
  autres.
- Les fichiers `/etc/hosts` contiennent les noms : `bas_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `bas_r2`, `bas_r2-lo` son adresse de bouclage, `bas_h4` l'hôte.
- **Convention de ce TP** : le system-id de chaque routeur est fabriqué à partir de son adresse de
  bouclage (section @@ref:net@@), et le NSEL vaut `00`.

**Plan d'adressage.** Les liens entre routeurs sont des /30, les réseaux des hôtes (et `lan_seg`)
des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une adjacence se forme en quelques secondes ; un nouveau préfixe peut mettre jusqu'à 30 s à être
  annoncé (section @@ref:pdus@@).

**Évaluation.** Chaque évaluation lit vos réponses, l'état d'IS-IS sur les routeurs (adjacences,
interfaces, base de données, configuration), les tables de routage, et lance des `ping` entre les
hôtes.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt IS-IS vor (NET, PDUs, Nachbarschaften, Levels und
Areas, DIS, Metriken, Overload, Authentifizierung), seine Konfiguration mit FRR und die
Diagnosebefehle.

**Das Netz.** Es besteht aus **sechs unabhängigen Standorten**, einer pro Teil. Jeder Standort hat
seine eigene Farbe auf dem Schema:

| Teil | Standort | Maschinen |
|--------|------|----------|
{site_rows}

- Auf den Routern läuft **FRRouting** (FRR) mit aktiviertem Daemon `isisd`: Konfigurieren Sie sie
  mit `vtysh`. Der IS-IS-Prozess heißt überall **`{name}`** (`router isis {name}`, `ip router isis
  {name}`).
- Alle Adressen sind eingerichtet, einschließlich der Adressen der Loopback-Interfaces (`lo`, eine
  /32 pro Router), ebenso die Default-Route der Hosts. Die einzigen statischen Routen der Router
  sind die, die die Teile beschreiben: die Zusammenfassung der Area von `lvl_r4`, die Route von
  `fix_r2` zum Netz von `fix_h1` und die beiden Routen von `ext_r1`. Alle anderen liefert IS-IS.
- Die Dateien `/etc/hosts` enthalten die Namen: `bas_r2-eth1` bezeichnet die Adresse des Interfaces
  `eth1` von `bas_r2`, `bas_r2-lo` seine Loopback-Adresse, `bas_h4` den Host.
- **Konvention dieses Labors**: Die System-ID jedes Routers wird aus seiner Loopback-Adresse gebildet
  (Abschnitt @@ref:net@@), und der NSEL ist `00`.

**Adressplan.** Die Links zwischen Routern sind /30-Netze, die Host-Netze (und `lan_seg`)
/24-Netze.

| Netz | Präfix | Interfaces |
|--------|---------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener
  Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die Konfiguration von FRR (`write` in `vtysh`).
- Eine Nachbarschaft bildet sich in wenigen Sekunden; ein neues Präfix kann bis zu 30 s brauchen,
  bis es angekündigt wird (Abschnitt @@ref:pdus@@).

**Bewertung.** Jede Bewertung liest Ihre Antworten, den Zustand von IS-IS auf den Routern
(Nachbarschaften, Interfaces, Datenbank, Konfiguration) und die Routingtabellen und führt `ping`s
zwischen den Hosts aus.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_part1` à `solve_part5` et `solve_bonus` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP) puis remplit tous les
formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

Les pannes du site `fix` : `fix_r1` configuré dans l'aire `{wrong}` au lieu de `{area}` (niveau 1
seulement : aucune adjacence avec `fix_r2`) ; `fix_r3` sans `isis network point-to-point` vers
`fix_r2` ; MTU de {mtu} sur l'interface de `fix_r4` vers `fix_r3` ; `set-overload-bit` laissé sur
`fix_r3`.

*Enregistrer le projet* fait écrire à chaque routeur sa configuration courante dans
`/etc/frr/frr.conf` (`write`) et relève les MTU de ses interfaces ; la restauration remet les
adresses, puis ces MTU, et démarre FRR. Comptez {wait} s après une restauration avant d'évaluer
(régénération des LSP).
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Die Zustände
`solve_part1` bis `solve_part5` und `solve_bonus` (Reiter *Konfiguration anwenden*) wenden die
Lösung eines einzigen Teils an und füllen seine Formulare aus.
Der Zustand `final` wendet sie alle an, wartet {wait} s (Neuerzeugung der LSPs) und füllt dann alle
Formulare aus: Eine Bewertung, die direkt nach seinem Abschluss gestartet wird, bringt alle Punkte,
Bonus inbegriffen.

Die Fehler des Standorts `fix`: `fix_r1` in der Area `{wrong}` statt `{area}` konfiguriert (nur
Level 1: keine Nachbarschaft mit `fix_r2`); `fix_r3` ohne `isis network point-to-point` zu
`fix_r2`; MTU von {mtu} auf dem Interface von `fix_r4` zu `fix_r3`; `set-overload-bit` auf `fix_r3`
stehen gelassen.

*Projekt sichern* lässt jeden Router seine laufende Konfiguration in `/etc/frr/frr.conf` schreiben
(`write`) und hält die MTUs seiner Interfaces fest; die Wiederherstellung setzt die Adressen wieder,
dann diese MTUs, und startet FRR. Warten Sie nach einer Wiederherstellung {wait} s, bevor Sie
bewerten (Neuerzeugung der LSPs).
""",
    "Partie 1 — premier domaine IS-IS (site bas)": "Teil 1 — erste IS-IS-Domäne (Standort bas)",
    "Premier domaine IS-IS": "Erste IS-IS-Domäne",
    """
Les routeurs `bas_r1`, `bas_r2`, `bas_r3` et `bas_r4` forment un carré (liens `bas_l12`,
`bas_l23`, `bas_l34` et `bas_l14`) ; l'hôte `bas_h1` est derrière `bas_r1`, l'hôte `bas_h4` derrière
`bas_r4`. Tout le site est dans l'aire **`{area}`**, au **niveau 2 seulement**.

1. **Découverte.** `bas_r1` et `bas_r2` sont déjà configurés. Sur `bas_r1`, regardez la
   configuration (`show running-config`), puis `show isis summary`, `show isis interface detail`,
   `show isis neighbor detail`, `show isis database` et `show isis route` (sections @@ref:net@@ à
   @@ref:adjacency@@). Observez les trames avec `tcpdump -nei eth1` : adresses, encapsulation,
   longueur.
2. **Configuration.** Configurez IS-IS sur `bas_r3` et `bas_r4` sur le modèle de `bas_r1` : NET
   dans l'aire `{area}` avec le system-id tiré de l'adresse de bouclage, niveau 2 seulement, liens
   entre routeurs en **point à point**, interface de bouclage et réseau de `bas_h4` **passifs**
   (section @@ref:frr@@).
3. Vérifiez les adjacences (des deux côtés), la base de données, les routes de `bas_r2` vers le
   réseau `bas_lan4` (combien de prochains sauts ?), et que `bas_h1` joint `bas_h4`.
""": """
Die Router `bas_r1`, `bas_r2`, `bas_r3` und `bas_r4` bilden ein Quadrat (Links `bas_l12`,
`bas_l23`, `bas_l34` und `bas_l14`); der Host `bas_h1` liegt hinter `bas_r1`, der Host `bas_h4`
hinter `bas_r4`. Der ganze Standort ist in der Area **`{area}`**, **nur auf Level 2**.

1. **Erkundung.** `bas_r1` und `bas_r2` sind bereits konfiguriert. Sehen Sie sich auf `bas_r1` die
   Konfiguration an (`show running-config`), dann `show isis summary`, `show isis interface detail`,
   `show isis neighbor detail`, `show isis database` und `show isis route` (Abschnitte @@ref:net@@
   bis @@ref:adjacency@@). Beobachten Sie die Frames mit `tcpdump -nei eth1`: Adressen, Kapselung,
   Länge.
2. **Konfiguration.** Konfigurieren Sie IS-IS auf `bas_r3` und `bas_r4` nach dem Vorbild von
   `bas_r1`: NET in der Area `{area}` mit der aus der Loopback-Adresse abgeleiteten System-ID, nur
   Level 2, Links zwischen Routern als **Punkt-zu-Punkt**, Loopback-Interface und Netz von `bas_h4`
   **passiv** (Abschnitt @@ref:frr@@).
3. Prüfen Sie die Nachbarschaften (auf beiden Seiten), die Datenbank, die Routen von `bas_r2` zum
   Netz `bas_lan4` (wie viele Next Hops?) und dass `bas_h1` `bas_h4` erreicht.
""",
    """
**Solution.**

{solution}

`bas_r2` atteint `bas_lan4` ({lan4}) par deux chemins de même coût, 30 (10 jusqu'à `bas_r1` ou
`bas_r3`, 10 jusqu'à `bas_r4`, 10 pour le préfixe) : sa route a deux prochains sauts.

Évaluation : `bas_adj_r3`, `bas_adj_r4` (2 chacun : les deux adjacences de niveau 2 du routeur),
`bas_net` (2 : le NET de chaque routeur), `bas_level2` (1), `bas_p2p` (2), `bas_passive` (1 :
`lo` des deux routeurs et `eth0` de `bas_r4`), `bas_loopbacks` (1 : `bas_r1` a une route IS-IS vers les
deux adresses de bouclage), `bas_ping` (3), `bas_ecmp` (2 : deux prochains sauts sur `bas_r2`).
""": """
**Lösung.**

{solution}

`bas_r2` erreicht `bas_lan4` ({lan4}) über zwei Pfade mit denselben Kosten, 30 (10 bis `bas_r1`
oder `bas_r3`, 10 bis `bas_r4`, 10 für das Präfix): Seine Route hat zwei Next Hops.

Bewertung: `bas_adj_r3`, `bas_adj_r4` (je 2: die beiden Level-2-Nachbarschaften des Routers),
`bas_net` (2: das NET jedes Routers), `bas_level2` (1), `bas_p2p` (2), `bas_passive` (1: `lo` der
beiden Router und `eth0` von `bas_r4`), `bas_loopbacks` (1: `bas_r1` hat eine IS-IS-Route zu beiden
Loopback-Adressen), `bas_ping` (3), `bas_ecmp` (2: zwei Next Hops auf `bas_r2`).
""",
    "Observations sur le site bas": "Beobachtungen zum Standort bas",
    """
- system-id de `bas_r3` (format `xxxx.xxxx.xxxx`) : @@{sysid:[0-9a-fA-F.]+}@@
- premier octet du NET qui indique une adresse privée : @@{afi:[0-9]+}@@
- délai (en secondes) au bout duquel `bas_r1` déclare `bas_r2` mort s'il ne reçoit plus rien :
  @@{hold:[0-9]+}@@
- coût de la route de `bas_r1` vers le réseau `bas_lan4` (`show isis route`) : @@{metric:[0-9]+}@@
- une PDU IS-IS est transportée dans :
  @@{transport:>une trame Ethernet (LLC), sans IP>>>llc|un paquet IP, protocole 89>>>ip89|un datagramme UDP, port 520>>>udp520|un segment TCP, port 179>>>tcp179}@@
- adresse MAC de destination des IIH sur un lien point à point :
  @@{mac:>09:00:2b:00:00:05>>>09:00:2b:00:00:05|01:80:c2:00:00:14>>>01:80:c2:00:00:14|01:80:c2:00:00:15>>>01:80:c2:00:00:15|ff:ff:ff:ff:ff:ff>>>ff:ff:ff:ff:ff:ff}@@
""": """
- System-ID von `bas_r3` (Format `xxxx.xxxx.xxxx`): @@{sysid:[0-9a-fA-F.]+}@@
- erstes Byte des NET, das eine private Adresse anzeigt: @@{afi:[0-9]+}@@
- Frist (in Sekunden), nach der `bas_r1` `bas_r2` für tot erklärt, wenn es nichts mehr empfängt:
  @@{hold:[0-9]+}@@
- Kosten der Route von `bas_r1` zum Netz `bas_lan4` (`show isis route`): @@{metric:[0-9]+}@@
- eine IS-IS-PDU wird transportiert in:
  @@{transport:>einem Ethernet-Frame (LLC), ohne IP>>>llc|einem IP-Paket, Protokoll 89>>>ip89|einem UDP-Datagramm, Port 520>>>udp520|einem TCP-Segment, Port 179>>>tcp179}@@
- Ziel-MAC-Adresse der IIHs auf einem Punkt-zu-Punkt-Link:
  @@{mac:>09:00:2b:00:00:05>>>09:00:2b:00:00:05|01:80:c2:00:00:14>>>01:80:c2:00:00:14|01:80:c2:00:00:15>>>01:80:c2:00:00:15|ff:ff:ff:ff:ff:ff>>>ff:ff:ff:ff:ff:ff}@@
""",
    """
**Solution.** System-id de `bas_r3` : **`{sysid}`** (adresse de bouclage `{lo}`) ; **49** ;
**30** s (IIH toutes les 3 s, multiplicateur 10 : `Expires in` dans `show isis neighbor detail`,
`Holdtime` dans `show isis neighbor`) ; coût **20** (10 jusqu'à `bas_r4` + 10 pour le préfixe) ;
**une trame Ethernet (LLC)** (`tcpdump` : `LLC, dsap OSI (0xfe)`, `OSI NLPID IS-IS (0x83)`) ;
**`09:00:2b:00:00:05`**.

Évaluation : `bas_q_sysid`, `bas_q_afi`, `bas_q_hold`, `bas_q_metric` (1 chacun) et, pour l'enseignant
seulement (choix dans une liste), `bas_q_transport`, `bas_q_mac` (1 chacun).
""": """
**Lösung.** System-ID von `bas_r3`: **`{sysid}`** (Loopback-Adresse `{lo}`); **49**; **30** s (alle
3 s ein IIH, Multiplikator 10: `Expires in` in `show isis neighbor detail`, `Holdtime` in
`show isis neighbor`); Kosten **20** (10 bis `bas_r4` + 10 für das Präfix); **ein Ethernet-Frame
(LLC)** (`tcpdump`: `LLC, dsap OSI (0xfe)`, `OSI NLPID IS-IS (0x83)`); **`09:00:2b:00:00:05`**.

Bewertung: `bas_q_sysid`, `bas_q_afi`, `bas_q_hold`, `bas_q_metric` (je 1) und, nur für die
Lehrkraft (Auswahl aus einer Liste), `bas_q_transport`, `bas_q_mac` (je 1).
""",
    "adjacences de bas_r3 avec bas_r2 et bas_r4": "Nachbarschaften von bas_r3 mit bas_r2 und bas_r4",
    "adjacences de bas_r4 avec bas_r3 et bas_r1": "Nachbarschaften von bas_r4 mit bas_r3 und bas_r1",
    "NET de bas_r3 et de bas_r4": "NET von bas_r3 und von bas_r4",
    "bas_r3 et bas_r4 au niveau 2 seulement": "bas_r3 und bas_r4 nur auf Level 2",
    "liens point à point sur bas_r3 et bas_r4": "Punkt-zu-Punkt-Links auf bas_r3 und bas_r4",
    "interfaces passives de bas_r3 et bas_r4": "passive Interfaces von bas_r3 und bas_r4",
    "adresses de bouclage de bas_r3 et bas_r4 annoncées": "Loopback-Adressen von bas_r3 und bas_r4 angekündigt",
    "bas_h1 et bas_h4 se joignent": "bas_h1 und bas_h4 erreichen einander",
    "deux chemins de même coût de bas_r2 vers bas_lan4": "zwei Pfade mit denselben Kosten von bas_r2 zu bas_lan4",
    "system-id de bas_r3": "System-ID von bas_r3",
    "AFI des adresses privées": "AFI der privaten Adressen",
    "délai de détection d'un voisin": "Frist bis zur Erkennung eines ausgefallenen Nachbarn",
    "coût d'une route": "Kosten einer Route",
    "transport d'IS-IS": "Transport von IS-IS",
    "adresse MAC des IIH point à point": "MAC-Adresse der Punkt-zu-Punkt-IIHs",
    "Partie 2 — niveaux et aires (site lvl)": "Teil 2 — Levels und Areas (Standort lvl)",
    """
Les routeurs `lvl_r1` à `lvl_r5` forment une ligne ; l'hôte `lvl_h1` est derrière `lvl_r1`,
l'hôte `lvl_h5` derrière `lvl_r5`. Le site compte trois aires (section @@ref:levels@@) :

| routeur | aire | type | état au départ |
|---------|------|------|----------------|
| `lvl_r1` | `{a}` | niveau 1 | rien de configuré |
| `lvl_r2` | `{a}` | niveaux 1 et 2 | rien de configuré |
| `lvl_r3` | `{b}` | niveau 2 seulement | configuré |
| `lvl_r4` | `{c}` | niveaux 1 et 2 | configuré |
| `lvl_r5` | `{c}` | niveau 1 | configuré |

Les réseaux de l'aire `{a}` sont tous dans `{block_a}`, ceux de l'aire `{c}` dans `{block_c}`.

1. Sur `lvl_r5`, regardez la base de données (`show isis database`), les routes (`show isis route`,
   `ip route`) et les bits `ATT/P/OL` : comment `lvl_r5` joint-il les autres aires ? Sur `lvl_r4`,
   regardez la configuration (`show running-config`) : comment l'aire `{c}` est-elle annoncée au
   niveau 2 (section @@ref:l1-to-l2@@) ?
2. Configurez `lvl_r1` (niveau 1, aire `{a}`) et `lvl_r2` (niveaux 1 et 2, aire `{a}`) : NET tirés
   des adresses de bouclage, liens point à point, interfaces de bouclage et réseau de `lvl_h1`
   passifs. Sur `lvl_r2`, limitez l'interface vers `lvl_r1` au **niveau 1** et l'interface vers
   `lvl_r3` au **niveau 2** (`isis circuit-type`).
3. Comme `lvl_r4` pour l'aire `{c}`, faites annoncer par `lvl_r2` au niveau 2 le résumé de l'aire
   `{a}`.
4. Vérifiez le niveau des adjacences de `lvl_r2`, les deux bases de `lvl_r2`, la table de routage
   de `lvl_r1` (que sait-il de l'aire `{c}` ?), celle de `lvl_r3`, et que `lvl_h1` joint `lvl_h5`.
""": """
Die Router `lvl_r1` bis `lvl_r5` bilden eine Kette; der Host `lvl_h1` liegt hinter `lvl_r1`, der
Host `lvl_h5` hinter `lvl_r5`. Der Standort umfasst drei Areas (Abschnitt @@ref:levels@@):

| Router | Area | Typ | Zustand zu Beginn |
|---------|------|------|----------------|
| `lvl_r1` | `{a}` | Level 1 | nichts konfiguriert |
| `lvl_r2` | `{a}` | Level 1 und 2 | nichts konfiguriert |
| `lvl_r3` | `{b}` | nur Level 2 | konfiguriert |
| `lvl_r4` | `{c}` | Level 1 und 2 | konfiguriert |
| `lvl_r5` | `{c}` | Level 1 | konfiguriert |

Die Netze der Area `{a}` liegen alle in `{block_a}`, die der Area `{c}` in `{block_c}`.

1. Sehen Sie sich auf `lvl_r5` die Datenbank (`show isis database`), die Routen (`show isis route`,
   `ip route`) und die Bits `ATT/P/OL` an: Wie erreicht `lvl_r5` die anderen Areas? Sehen Sie sich
   auf `lvl_r4` die Konfiguration an (`show running-config`): Wie wird die Area `{c}` in Level 2
   angekündigt (Abschnitt @@ref:l1-to-l2@@)?
2. Konfigurieren Sie `lvl_r1` (Level 1, Area `{a}`) und `lvl_r2` (Level 1 und 2, Area `{a}`): NETs
   aus den Loopback-Adressen abgeleitet, Punkt-zu-Punkt-Links, Loopback-Interfaces und Netz von
   `lvl_h1` passiv. Beschränken Sie auf `lvl_r2` das Interface zu `lvl_r1` auf **Level 1** und das
   Interface zu `lvl_r3` auf **Level 2** (`isis circuit-type`).
3. Lassen Sie, wie `lvl_r4` für die Area `{c}`, `lvl_r2` die Zusammenfassung der Area `{a}` in
   Level 2 ankündigen.
4. Prüfen Sie das Level der Nachbarschaften von `lvl_r2`, die beiden Datenbanken von `lvl_r2`, die
   Routingtabelle von `lvl_r1` (was weiß er über die Area `{c}`?), die von `lvl_r3` und dass
   `lvl_h1` `lvl_h5` erreicht.
""",
    """
**Solution.**

{solution}

`lvl_r1` (niveau 1) ne connaît que les préfixes annoncés par les routeurs de son aire (y compris
`lvl_l23`, un réseau de `lvl_r2`) et, pour tout le reste, une route par défaut vers `lvl_r2`,
installée à cause du bit ATT de la LSP de niveau 1 de `lvl_r2`. `lvl_r2` et `lvl_r3` forment une adjacence de
niveau 2 bien que leurs aires diffèrent. FRR n'annonce pas au niveau 2 les préfixes appris au niveau
1 : sans le résumé redistribué par `lvl_r2`, `lvl_r3` et `lvl_r4` ne connaissent pas `lvl_lan1`, et
les réponses de `lvl_h5` se perdent.

Évaluation : `lvl_r1_config` (2 : type et NET), `lvl_r2_config` (2 : type et NET), `lvl_adj_l1` (2 :
`lvl_r1` – `lvl_r2` au niveau 1 seulement, vu des deux côtés), `lvl_adj_l2` (2 : `lvl_r2` – `lvl_r3` au
niveau 2 seulement, vu des deux côtés), `lvl_circuit_type` (2), `lvl_summary` (2 : route IS-IS de
`lvl_r3` vers `{block_a}` par `lvl_r2`), `lvl_default` (3 : route par défaut d'IS-IS sur `lvl_r1` vers
`lvl_r2`), `lvl_l1_only` (1 : pas de route précise vers `lvl_lan5` sur `lvl_r1`, compté avec la route
par défaut), `lvl_ping` (3).
""": """
**Lösung.**

{solution}

`lvl_r1` (Level 1) kennt nur die Präfixe, die die Router seiner Area ankündigen (auch `lvl_l23`,
ein Netz von `lvl_r2`), und für alles andere eine Default-Route zu `lvl_r2`, die wegen des
ATT-Bits in der Level-1-LSP von `lvl_r2` installiert wird. `lvl_r2` und `lvl_r3` bilden eine
Level-2-Nachbarschaft, obwohl ihre Areas verschieden sind. FRR kündigt die in Level 1 gelernten
Präfixe nicht in Level 2 an: Ohne die von `lvl_r2` redistribuierte Zusammenfassung kennen `lvl_r3`
und `lvl_r4` `lvl_lan1` nicht, und die Antworten von `lvl_h5` gehen verloren.

Bewertung: `lvl_r1_config` (2: Typ und NET), `lvl_r2_config` (2: Typ und NET), `lvl_adj_l1` (2:
`lvl_r1` – `lvl_r2` nur auf Level 1, von beiden Seiten gesehen), `lvl_adj_l2` (2: `lvl_r2` –
`lvl_r3` nur auf Level 2, von beiden Seiten gesehen), `lvl_circuit_type` (2), `lvl_summary` (2:
IS-IS-Route von `lvl_r3` zu `{block_a}` über `lvl_r2`), `lvl_default` (3: IS-IS-Default-Route auf
`lvl_r1` zu `lvl_r2`), `lvl_l1_only` (1: keine spezifische Route zu `lvl_lan5` auf `lvl_r1`,
zusammen mit der Default-Route gezählt), `lvl_ping` (3).
""",
    "Observations sur le site lvl": "Beobachtungen zum Standort lvl",
    """
- bit de la LSP de niveau 1 de `lvl_r2` qui fait installer à `lvl_r1` une route par défaut :
  @@{bit:>ATT>>>att|P>>>p|OL>>>ol}@@
- nombre de bases de données (une par niveau) que tient `lvl_r2` : @@{databases:[0-9]+}@@
- nombre de LSP dans la base de niveau 2 de `lvl_r2` (aucun pseudo-nœud sur ce site) :
  @@{l2_lsps:[0-9]+}@@
- coût de la route par défaut de `lvl_r1` (`show isis route`) : @@{default_metric:[0-9]+}@@
- deux routeurs de niveau 1 d'aires différentes forment une adjacence :
  @@{l1_areas:>oui>>>yes|non>>>no|seulement sur un lien point à point>>>p2p}@@
""": """
- Bit der Level-1-LSP von `lvl_r2`, das `lvl_r1` eine Default-Route installieren lässt:
  @@{bit:>ATT>>>att|P>>>p|OL>>>ol}@@
- Anzahl der Datenbanken (eine pro Level), die `lvl_r2` führt: @@{databases:[0-9]+}@@
- Anzahl der LSPs in der Level-2-Datenbank von `lvl_r2` (kein Pseudonode an diesem Standort):
  @@{l2_lsps:[0-9]+}@@
- Kosten der Default-Route von `lvl_r1` (`show isis route`): @@{default_metric:[0-9]+}@@
- zwei Level-1-Router aus verschiedenen Areas bilden eine Nachbarschaft:
  @@{l1_areas:>ja>>>yes|nein>>>no|nur auf einem Punkt-zu-Punkt-Link>>>p2p}@@
""",
    """
**Solution.** **ATT** ; **2** bases ; **3** LSP de niveau 2 (`lvl_r2`, `lvl_r3`, `lvl_r4` : les
routeurs de niveau 2) ; coût **10** (la distance jusqu'à `lvl_r2`) ; **non**.

Évaluation : `lvl_q_databases`, `lvl_q_l2_lsps`, `lvl_q_default_metric` (1 chacun) et, pour
l'enseignant seulement, `lvl_q_bit`, `lvl_q_l1_areas` (1 chacun).
""": """
**Lösung.** **ATT**; **2** Datenbanken; **3** Level-2-LSPs (`lvl_r2`, `lvl_r3`, `lvl_r4`: die
Level-2-Router); Kosten **10** (die Entfernung bis `lvl_r2`); **nein**.

Bewertung: `lvl_q_databases`, `lvl_q_l2_lsps`, `lvl_q_default_metric` (je 1) und, nur für die
Lehrkraft, `lvl_q_bit`, `lvl_q_l1_areas` (je 1).
""",
    "type et NET de lvl_r1": "Typ und NET von lvl_r1",
    "type et NET de lvl_r2": "Typ und NET von lvl_r2",
    "adjacence de niveau 1 entre lvl_r1 et lvl_r2": "Level-1-Nachbarschaft zwischen lvl_r1 und lvl_r2",
    "adjacence de niveau 2 entre lvl_r2 et lvl_r3": "Level-2-Nachbarschaft zwischen lvl_r2 und lvl_r3",
    "niveaux des interfaces de lvl_r2": "Levels der Interfaces von lvl_r2",
    "l'aire de lvl_r1 et lvl_r2 annoncée au niveau 2": "die Area von lvl_r1 und lvl_r2 in Level 2 angekündigt",
    "route par défaut de lvl_r1 vers lvl_r2": "Default-Route von lvl_r1 zu lvl_r2",
    "lvl_r1 ne connaît pas les préfixes des autres aires": "lvl_r1 kennt die Präfixe der anderen Areas nicht",
    "lvl_h1 et lvl_h5 se joignent": "lvl_h1 und lvl_h5 erreichen einander",
    "bases d'un routeur L1/L2": "Datenbanken eines L1/L2-Routers",
    "LSP de niveau 2": "Level-2-LSPs",
    "coût de la route par défaut": "Kosten der Default-Route",
    "bit ATT": "ATT-Bit",
    "niveau 1 et aires": "Level 1 und Areas",
    "Partie 3 — DIS, métriques et surcharge (site lan)": "Teil 3 — DIS, Metriken und Overload (Standort lan)",
    "DIS, métriques et surcharge": "DIS, Metriken und Overload",
    """
`lan_r1`, `lan_r2` et `lan_r3` partagent le réseau à diffusion `lan_seg` ; `lan_r4` est relié à
`lan_r1` (lien `lan_l14`) et à `lan_r3` (lien `lan_l34`). L'hôte `lan_h2` est derrière `lan_r2`,
l'hôte `lan_h4` derrière `lan_r4`. IS-IS fonctionne déjà partout (aire `{area}`, niveau 2).

1. **Le DIS** (section @@ref:dis@@). Sur `lan_r2`, trouvez le DIS de `lan_seg` (`show isis
   interface detail`, `show isis neighbor detail`) et le pseudo-nœud dans la base. Faites de
   `lan_r3` le DIS de `lan_seg` en donnant à son interface la priorité **{prio}**. Que devient le
   pseudo-nœud ?
2. **Les métriques** (section @@ref:metrics@@). Combien `lan_r2` a-t-il de chemins vers
   `lan_lan4` ? Donnez au lien `lan_l14` la métrique **{metric}**, à ses **deux** extrémités, puis
   regardez à nouveau les routes de `lan_r1` et de `lan_r2` vers `lan_lan4`.
3. **La surcharge** (section @@ref:overload@@). `lan_r1` doit partir en maintenance : mettez-le en
   surcharge. Vérifiez dans la base de `lan_r2` le bit `OL`, et que `lan_h4` joint encore
   l'adresse de bouclage de `lan_r1`.
""": """
`lan_r1`, `lan_r2` und `lan_r3` teilen sich das Broadcast-Netz `lan_seg`; `lan_r4` ist mit
`lan_r1` (Link `lan_l14`) und mit `lan_r3` (Link `lan_l34`) verbunden. Der Host `lan_h2` liegt
hinter `lan_r2`, der Host `lan_h4` hinter `lan_r4`. IS-IS läuft bereits überall (Area `{area}`,
Level 2).

1. **Der DIS** (Abschnitt @@ref:dis@@). Ermitteln Sie auf `lan_r2` den DIS von `lan_seg` (`show isis
   interface detail`, `show isis neighbor detail`) und den Pseudonode in der Datenbank. Machen Sie
   `lan_r3` zum DIS von `lan_seg`, indem Sie seinem Interface die Priorität **{prio}** geben. Was
   wird aus dem Pseudonode?
2. **Die Metriken** (Abschnitt @@ref:metrics@@). Wie viele Pfade hat `lan_r2` zu `lan_lan4`? Geben
   Sie dem Link `lan_l14` die Metrik **{metric}**, an **beiden** Enden, und sehen Sie sich dann die
   Routen von `lan_r1` und von `lan_r2` zu `lan_lan4` erneut an.
3. **Der Overload** (Abschnitt @@ref:overload@@). `lan_r1` muss in die Wartung: Versetzen Sie ihn in
   den Overload-Zustand. Prüfen Sie in der Datenbank von `lan_r2` das Bit `OL` und dass `lan_h4`
   die Loopback-Adresse von `lan_r1` noch erreicht.
""",
    """
**Solution.**

{solution}

Au départ `lan_r1` est le DIS (priorité {r1prio}) ; avec la priorité {prio}, `lan_r3` le devient
aussitôt (élection préemptive) : le pseudo-nœud `lan_r1.xx-00` est purgé, `lan_r3.yy-00` le
remplace. Avant le changement de métrique, `lan_r2` a deux chemins de coût 30 vers `lan_lan4` (par
`lan_r1` et par `lan_r3`) ; ensuite, `lan_r1` lui-même passe par `lan_seg` et `lan_r3` (coût 30,
contre {via_l14} par `lan_l14`). La surcharge de `lan_r1` ne change rien à ses propres préfixes.

Évaluation : `lan_dis` (3), `lan_priority` (2), `lan_metric` (2 : une extrémité chacun),
`lan_r1_path` (2 : `lan_r1` vers `lan_lan4` par `lan_r3`), `lan_r2_path` (2 : un seul chemin, par
`lan_r3`), `lan_overload` (3 : bit OL de la LSP de `lan_r1` dans la base de `lan_r2`),
`lan_overload_own` (1 : `lan_h4` joint `lan_r1-lo`, compté avec le bit OL).
""": """
**Lösung.**

{solution}

Zu Beginn ist `lan_r1` der DIS (Priorität {r1prio}); mit der Priorität {prio} wird `lan_r3` sofort
DIS (präemptive Wahl): Der Pseudonode `lan_r1.xx-00` wird per Purge gelöscht, `lan_r3.yy-00` ersetzt
ihn. Vor der Metrikänderung hat `lan_r2` zwei Pfade mit Kosten 30 zu `lan_lan4` (über `lan_r1` und
über `lan_r3`); danach geht `lan_r1` selbst über `lan_seg` und `lan_r3` (Kosten 30, gegenüber
{via_l14} über `lan_l14`). Der Overload von `lan_r1` ändert nichts an seinen eigenen Präfixen.

Bewertung: `lan_dis` (3), `lan_priority` (2), `lan_metric` (2: je ein Ende), `lan_r1_path` (2:
`lan_r1` zu `lan_lan4` über `lan_r3`), `lan_r2_path` (2: ein einziger Pfad, über `lan_r3`),
`lan_overload` (3: OL-Bit der LSP von `lan_r1` in der Datenbank von `lan_r2`), `lan_overload_own`
(1: `lan_h4` erreicht `lan_r1-lo`, zusammen mit dem OL-Bit gezählt).
""",
    "Observations sur le site lan": "Beobachtungen zum Standort lan",
    """
- intervalle (en secondes) entre deux CSNP du DIS : @@{csnp:[0-9]+}@@
- un routeur qui arrive avec une meilleure priorité devient DIS sans attendre :
  @@{preemptive:>oui>>>yes|non, il faut relancer IS-IS sur le DIS>>>no|seulement au niveau 1>>>level1}@@
- métrique, dans la LSP du pseudo-nœud, des liens vers les routeurs du réseau : @@{pseudonode:[0-9]+}@@
- coût de la route de `lan_r1` vers `lan_lan4` après le changement de métrique : @@{metric:[0-9]+}@@
- plus grande métrique d'interface possible avec `metric-style narrow` : @@{narrow:[0-9]+}@@
""": """
- Intervall (in Sekunden) zwischen zwei CSNPs des DIS: @@{csnp:[0-9]+}@@
- ein Router, der mit einer besseren Priorität hinzukommt, wird ohne Wartezeit DIS:
  @@{preemptive:>ja>>>yes|nein, IS-IS muss auf dem DIS neu gestartet werden>>>no|nur auf Level 1>>>level1}@@
- Metrik der Links zu den Routern des Netzes in der LSP des Pseudonodes: @@{pseudonode:[0-9]+}@@
- Kosten der Route von `lan_r1` zu `lan_lan4` nach der Metrikänderung: @@{metric:[0-9]+}@@
- größtmögliche Interface-Metrik mit `metric-style narrow`: @@{narrow:[0-9]+}@@
""",
    """
**Solution.** **10** s ; **oui** ; **0** ; **30** (`lan_seg` 10 + `lan_l34` 10 + préfixe 10) ;
**63** (6 bits).

Évaluation : `lan_q_csnp`, `lan_q_pseudonode`, `lan_q_metric`, `lan_q_narrow` (1 chacun) et, pour
l'enseignant seulement, `lan_q_preemptive` (1).
""": """
**Lösung.** **10** s; **ja**; **0**; **30** (`lan_seg` 10 + `lan_l34` 10 + Präfix 10); **63**
(6 Bit).

Bewertung: `lan_q_csnp`, `lan_q_pseudonode`, `lan_q_metric`, `lan_q_narrow` (je 1) und, nur für die
Lehrkraft, `lan_q_preemptive` (1).
""",
    "lan_r3 est le DIS de lan_seg": "lan_r3 ist der DIS von lan_seg",
    "priorité de lan_r3": "Priorität von lan_r3",
    "métrique de lan_l14": "Metrik von lan_l14",
    "lan_r1 joint lan_lan4 par lan_r3": "lan_r1 erreicht lan_lan4 über lan_r3",
    "un seul chemin de lan_r2 vers lan_lan4": "ein einziger Pfad von lan_r2 zu lan_lan4",
    "lan_r1 en surcharge": "lan_r1 im Overload-Zustand",
    "lan_r1 reste joignable en surcharge": "lan_r1 bleibt im Overload-Zustand erreichbar",
    "intervalle des CSNP": "Intervall der CSNPs",
    "métrique du pseudo-nœud": "Metrik des Pseudonodes",
    "coût après le changement de métrique": "Kosten nach der Metrikänderung",
    "métrique narrow maximale": "maximale Narrow-Metrik",
    "élection préemptive": "präemptive Wahl",
    "Partie 4 — authentification (site auth)": "Teil 4 — Authentifizierung (Standort auth)",
    """
`auth_r1` et `auth_r2` sont reliés par le lien `auth_l12` ; l'hôte `auth_h1` est derrière
`auth_r1`, l'hôte `auth_h2` derrière `auth_r2`. IS-IS est configuré sur les deux routeurs (aire
`{area}`, niveau 2), mais `auth_r2`, géré par une autre équipe (pas de terminal), exige une
authentification (section @@ref:auth@@) :

- les IIH du lien `auth_l12` sont signés avec HMAC-MD5 et le mot de passe **`{hello}`** ;
- les LSP de niveau 2 sont signées avec HMAC-MD5 et le mot de passe **`{domain}`**.

1. Regardez les voisins de `auth_r1` : que voit-il de `auth_r2` ? Pourquoi `auth_h1` ne joint-il pas
   `auth_h2` ?
2. Configurez l'authentification des IIH sur l'interface de `auth_r1`, puis vérifiez à nouveau le
   voisinage et la base de données de `auth_r1`. Que manque-t-il encore ?
3. Configurez le mot de passe des PDU de niveau 2 et vérifiez que `auth_h1` joint `auth_h2`.
""": """
`auth_r1` und `auth_r2` sind über den Link `auth_l12` verbunden; der Host `auth_h1` liegt hinter
`auth_r1`, der Host `auth_h2` hinter `auth_r2`. IS-IS ist auf beiden Routern konfiguriert (Area
`{area}`, Level 2), aber `auth_r2`, der von einem anderen Team verwaltet wird (kein Terminal),
verlangt eine Authentifizierung (Abschnitt @@ref:auth@@):

- die IIHs des Links `auth_l12` werden mit HMAC-MD5 und dem Passwort **`{hello}`** signiert;
- die LSPs von Level 2 werden mit HMAC-MD5 und dem Passwort **`{domain}`** signiert.

1. Sehen Sie sich die Nachbarn von `auth_r1` an: Was sieht er von `auth_r2`? Warum erreicht
   `auth_h1` `auth_h2` nicht?
2. Konfigurieren Sie die Authentifizierung der IIHs auf dem Interface von `auth_r1` und prüfen Sie
   dann erneut die Nachbarschaft und die Datenbank von `auth_r1`. Was fehlt noch?
3. Konfigurieren Sie das Passwort der Level-2-PDUs und prüfen Sie, dass `auth_h1` `auth_h2`
   erreicht.
""",
    """
**Solution.**

{solution}

Au départ, `auth_r1` (sans mot de passe) accepte les IIH signés de `auth_r2` et l'affiche
`Initializing`, mais `auth_r2` rejette les IIH non signés de `auth_r1` : il ne le voit pas. Avec le seul
mot de passe des IIH, l'adjacence est `Up` des deux côtés et `auth_r1` apprend les préfixes de
`auth_r2`, mais `auth_r2` rejette les LSP non signées de `auth_r1` : il n'a pas de route vers
`auth_lan1`.

Évaluation : `auth_adj` (4 : l'adjacence vue par `auth_r2`), `auth_lsdb` (3 : `auth_r2` a une route
IS-IS vers `auth_lan1`), `auth_md5` (2 : les deux mots de passe en `md5` sur `auth_r1`), `auth_ping`
(1).
""": """
**Lösung.**

{solution}

Zu Beginn akzeptiert `auth_r1` (ohne Passwort) die signierten IIHs von `auth_r2` und zeigt ihn als
`Initializing` an, aber `auth_r2` verwirft die unsignierten IIHs von `auth_r1`: Er sieht ihn nicht.
Mit dem Passwort der IIHs allein ist die Nachbarschaft auf beiden Seiten `Up` und `auth_r1` lernt
die Präfixe von `auth_r2`, aber `auth_r2` verwirft die unsignierten LSPs von `auth_r1`: Er hat
keine Route zu `auth_lan1`.

Bewertung: `auth_adj` (4: die Nachbarschaft aus Sicht von `auth_r2`), `auth_lsdb` (3: `auth_r2`
hat eine IS-IS-Route zu `auth_lan1`), `auth_md5` (2: beide Passwörter als `md5` auf `auth_r1`),
`auth_ping` (1).
""",
    "Observations sur le site auth": "Beobachtungen zum Standort auth",
    """
- numéro du TLV qui porte l'authentification : @@{tlv:[0-9]+}@@
- `domain-password` protège :
  @@{domain:>les LSP de niveau 2>>>l2_lsp_snp|les IIH de toutes les interfaces>>>iih|les LSP de niveau 1>>>l1_lsp|tout le trafic IP entre les routeurs>>>ip}@@
""": """
- Nummer des TLV, das die Authentifizierung trägt: @@{tlv:[0-9]+}@@
- `domain-password` schützt:
  @@{domain:>die LSPs von Level 2>>>l2_lsp_snp|die IIHs aller Interfaces>>>iih|die LSPs von Level 1>>>l1_lsp|den gesamten IP-Verkehr zwischen den Routern>>>ip}@@
""",
    """
**Solution.** TLV **10** ; **les LSP de niveau 2** (FRR ne signe les CSNP et PSNP que si on le lui
demande : `authenticate snp send-only`).

Évaluation : `auth_q_tlv` (1) et, pour l'enseignant seulement, `auth_q_domain` (1).
""": """
**Lösung.** TLV **10**; **die LSPs von Level 2** (CSNPs und PSNPs signiert FRR nur auf Verlangen:
`authenticate snp send-only`).

Bewertung: `auth_q_tlv` (1) und, nur für die Lehrkraft, `auth_q_domain` (1).
""",
    "adjacence vue par auth_r2": "Nachbarschaft aus Sicht von auth_r2",
    "auth_r2 accepte les LSP de auth_r1": "auth_r2 akzeptiert die LSPs von auth_r1",
    "mots de passe md5 sur auth_r1": "md5-Passwörter auf auth_r1",
    "auth_h1 et auth_h2 se joignent": "auth_h1 und auth_h2 erreichen einander",
    "TLV d'authentification": "Authentifizierungs-TLV",
    "rôle de domain-password": "Rolle von domain-password",
    "Partie 5 — dépannage (site fix)": "Teil 5 — Fehlersuche (Standort fix)",
    "Dépannage": "Fehlersuche",
    """
Les routeurs `fix_r1` à `fix_r4` forment une ligne ; l'hôte `fix_h1` est derrière `fix_r1`, l'hôte
`fix_h4` derrière `fix_r4`. Le plan prévu : toute la ligne dans l'aire **`{area}`**, `fix_r1` au
niveau 1, `fix_r2` aux niveaux 1 et 2, `fix_r3` et `fix_r4` au niveau 2, des liens point à point.
`fix_r2` annonce au niveau 2 le réseau de `fix_h1` (une route statique redistribuée, section
@@ref:l1-to-l2@@).

Ce site a été livré avec **quatre pannes** : `fix_h1` ne joint pas `fix_h4`. Trouvez-les et
corrigez-les, sans changer le plan (section @@ref:diagnostic@@). Pour chaque lien, vérifiez
l'adjacence **des deux côtés** (`show isis neighbor`) ; lisez la configuration (`show
running-config`), les interfaces (`show isis interface detail`, `ip link`), la base de données, et le
journal `/var/log/frr/frr.log`.
""": """
Die Router `fix_r1` bis `fix_r4` bilden eine Kette; der Host `fix_h1` liegt hinter `fix_r1`, der
Host `fix_h4` hinter `fix_r4`. Der vorgesehene Plan: die ganze Kette in der Area **`{area}`**,
`fix_r1` auf Level 1, `fix_r2` auf Level 1 und 2, `fix_r3` und `fix_r4` auf Level 2,
Punkt-zu-Punkt-Links. `fix_r2` kündigt das Netz von `fix_h1` in Level 2 an (eine redistribuierte
statische Route, Abschnitt @@ref:l1-to-l2@@).

Dieser Standort wurde mit **vier Fehlern** ausgeliefert: `fix_h1` erreicht `fix_h4` nicht. Finden
und beheben Sie sie, ohne den Plan zu ändern (Abschnitt @@ref:diagnostic@@). Prüfen Sie für jeden
Link die Nachbarschaft **auf beiden Seiten** (`show isis neighbor`); lesen Sie die Konfiguration
(`show running-config`), die Interfaces (`show isis interface detail`, `ip link`), die Datenbank
und das Log `/var/log/frr/frr.log`.
""",
    """
**Solution.**

{solution}

`fix_r4` : `{mtu_cmd}` (la MTU revient à 1500). Les pannes : aire `{wrong}` sur `fix_r1`
(niveau 1 : aucune adjacence avec `fix_r2`, d'une autre aire) ; type de réseau à diffusion sur
`fix_r3` vers `fix_r2` (`p2p hello on non p2p circuit` dans le journal de `fix_r3`, rien dans celui de
`fix_r2`) ; MTU de {mtu} sur `fix_r4`
(les IIH de 1500 octets de `fix_r3` sont jetés : `fix_r3` voit `fix_r4` `Initializing`, `fix_r4` ne
voit rien) ;
`set-overload-bit` sur `fix_r3`, routeur de transit (adjacences `Up`, mais aucun chemin ne passe par
lui).

Évaluation : `fix_adj_12`, `fix_adj_23`, `fix_adj_34` (4 chacun : l'adjacence vue des deux côtés),
`fix_overload` (3 : la LSP de `fix_r3` sans bit OL), `fix_ping` (3).
""": """
**Lösung.**

{solution}

`fix_r4`: `{mtu_cmd}` (die MTU kehrt auf 1500 zurück). Die Fehler: Area `{wrong}` auf `fix_r1`
(Level 1: keine Nachbarschaft mit `fix_r2`, der in einer anderen Area liegt); Broadcast-Netztyp auf
`fix_r3` zu `fix_r2` (`p2p hello on non p2p circuit` im Log von `fix_r3`, nichts in dem von
`fix_r2`); MTU von {mtu} auf `fix_r4` (die
1500-Byte-IIHs von `fix_r3` werden verworfen: `fix_r3` sieht `fix_r4` als `Initializing`, `fix_r4`
sieht nichts);
`set-overload-bit` auf `fix_r3`, einem Transitrouter (Nachbarschaften `Up`, aber kein Pfad geht über
ihn).

Bewertung: `fix_adj_12`, `fix_adj_23`, `fix_adj_34` (je 4: die Nachbarschaft von beiden Seiten
gesehen), `fix_overload` (3: die LSP von `fix_r3` ohne OL-Bit), `fix_ping` (3).
""",
    "Les causes des pannes": "Die Ursachen der Fehler",
    """
- cause de l'absence d'adjacence entre `fix_r1` et `fix_r2` : @@{{f12:>{causes}}}@@
- cause de l'absence d'adjacence entre `fix_r2` et `fix_r3` : @@{{f23:>{causes}}}@@
- cause de l'adjacence vue d'un seul côté entre `fix_r3` et `fix_r4` : @@{{f34:>{causes}}}@@
- cause de l'absence de chemin à travers `fix_r3` une fois les adjacences rétablies :
  @@{{transit:>{causes}}}@@
""": """
- Ursache der fehlenden Nachbarschaft zwischen `fix_r1` und `fix_r2`: @@{{f12:>{causes}}}@@
- Ursache der fehlenden Nachbarschaft zwischen `fix_r2` und `fix_r3`: @@{{f23:>{causes}}}@@
- Ursache der nur auf einer Seite sichtbaren Nachbarschaft zwischen `fix_r3` und `fix_r4`: @@{{f34:>{causes}}}@@
- Ursache des fehlenden Pfades über `fix_r3`, sobald die Nachbarschaften wiederhergestellt sind:
  @@{{transit:>{causes}}}@@
""",
    """
**Solution.** Aires différentes ; types de réseau différents ; MTU différentes ; bit de surcharge.

Évaluation, pour l'enseignant seulement : `fix_q_12`, `fix_q_23`, `fix_q_34`, `fix_q_transit` (1
chacun).
""": """
**Lösung.** Verschiedene Areas; verschiedene Netztypen; verschiedene MTUs; Overload-Bit.

Bewertung, nur für die Lehrkraft: `fix_q_12`, `fix_q_23`, `fix_q_34`, `fix_q_transit` (je 1).
""",
    "adjacence fix_r1 – fix_r2": "Nachbarschaft fix_r1 – fix_r2",
    "adjacence fix_r2 – fix_r3": "Nachbarschaft fix_r2 – fix_r3",
    "adjacence fix_r3 – fix_r4": "Nachbarschaft fix_r3 – fix_r4",
    "fix_r3 n'est plus en surcharge": "fix_r3 nicht mehr im Overload-Zustand",
    "fix_h1 et fix_h4 se joignent": "fix_h1 und fix_h4 erreichen einander",
    "cause de la panne fix_r1 – fix_r2": "Ursache des Fehlers fix_r1 – fix_r2",
    "cause de la panne fix_r2 – fix_r3": "Ursache des Fehlers fix_r2 – fix_r3",
    "cause de la panne fix_r3 – fix_r4": "Ursache des Fehlers fix_r3 – fix_r4",
    "cause de l'absence de transit": "Ursache des fehlenden Transits",
    "Bonus — routes externes (site ext)": "Bonus — externe Routen (Standort ext)",
    "Routes externes (bonus)": "Externe Routen (Bonus)",
    """
`ext_r1` et `ext_r2` forment un petit domaine IS-IS (aire `{area}`, niveau 2) ; l'hôte `ext_h2` est
derrière `ext_r2`. `ext_r1` est aussi relié, par le réseau `ext_wan` (hors IS-IS), au routeur
`ext_isp` d'un fournisseur d'accès, derrière lequel se trouve le serveur `internet` ({server}).
`ext_r1` a deux routes statiques dans FRR : vers `{public}` et une route par défaut, toutes deux
par `ext_isp`.

Faites annoncer par `ext_r1`, au niveau 2, sa route statique vers `{public}` et une route par
défaut (section @@ref:external@@), puis vérifiez les routes de `ext_r2` et que `ext_h2` joint
`internet`.
""": """
`ext_r1` und `ext_r2` bilden eine kleine IS-IS-Domäne (Area `{area}`, Level 2); der Host `ext_h2`
liegt hinter `ext_r2`. `ext_r1` ist außerdem über das Netz `ext_wan` (außerhalb von IS-IS) mit dem
Router `ext_isp` eines Internetanbieters verbunden, hinter dem sich der Server `internet`
({server}) befindet. `ext_r1` hat zwei statische Routen in FRR: zu `{public}` und eine
Default-Route, beide über `ext_isp`.

Lassen Sie `ext_r1` in Level 2 seine statische Route zu `{public}` und eine Default-Route
ankündigen (Abschnitt @@ref:external@@), und prüfen Sie dann die Routen von `ext_r2` und dass
`ext_h2` `internet` erreicht.
""",
    """
**Solution.**

{solution}

`redistribute ipv4 static` n'annonce que `{public}` : la route par défaut demande
`default-information originate`.

Évaluation (bonus) : `ext_static` (2 : route IS-IS de `ext_r2` vers `{public}`), `ext_default`
(2 : route par défaut IS-IS sur `ext_r2`), `ext_ping` (2 : `ext_h2` joint `internet`).
""": """
**Lösung.**

{solution}

`redistribute ipv4 static` kündigt nur `{public}` an: Die Default-Route erfordert
`default-information originate`.

Bewertung (Bonus): `ext_static` (2: IS-IS-Route von `ext_r2` zu `{public}`), `ext_default` (2:
IS-IS-Default-Route auf `ext_r2`), `ext_ping` (2: `ext_h2` erreicht `internet`).
""",
    "route vers le réseau externe annoncée": "Route zum externen Netz angekündigt",
    "route par défaut annoncée": "Default-Route angekündigt",
    "ext_h2 joint internet": "ext_h2 erreicht internet",
}}
