"""IS-IS lab with FRR (isisd, bfdd): IPv6 and multi-topology, segment routing, BFD.

Three independent sites, one per part, and a bonus site (completing a part gives all its points
whatever the others):

- ``mt``: a square of four dual-stack routers with IPv4 IS-IS given; the link ``mt_l14`` carries
  IPv4 only.  The students add IPv6 to IS-IS (single topology: the IPv6 traffic loops between
  ``mt_r1`` and ``mt_r2``), then the IPv6 multi-topology;
- ``sr``: a line of four routers with IS-IS given and MPLS enabled in the kernels; the students
  enable SR-MPLS in IS-IS (SRGB, one router with its own, prefix-SIDs, ``no-php-flag``);
- ``bfd``: a square whose preferred link ``bfd_r1`` – ``bfd_r2`` crosses a bridge of the operator
  (``bfd_sw``, no terminal); the students configure BFD on that link and fast IS-IS hellos on
  another one.  Each evaluation cuts the bridge for a few seconds and measures the outage;
- ``tl`` (bonus): a square with IS-IS and SR given; TI-LFA on ``tl_r1``.

The MPLS modules of the host are loaded by the kernel itself when ``initial`` asks a container for
an ``encap mpls`` route (module autoload, as in the MPLS labs).  Grading reads the running
configurations, the json of vtysh (lib/frr.py), the kernel tables (lib/mpls.py) and real traffic.
The states ``solve_<part>`` apply the reference solution of one part, ``final`` all of them.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address, IPv6Interface, IPv6Network
from typing import Dict, List

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv6networks
from net_config import NetConfigEntry, remount_proc_sys, set_ip_forward, set_ipv6_forward, set_net_config_entry
from ping import eval_ping
from frr import (
    bfd_profile_value, get_bfd_peers, get_frr_routes, get_frr_running_config, get_isis_interfaces,
    get_isis_neighbors, get_kernel_routes, is_isis_protocol, isis_adjacency_up, isis_srgb, isis_system_id_from_ipv4,
    parse_frr_config,
)
from mpls import (
    get_kernel_mpls_routes, get_mpls_counters, mpls_counter_delta, mpls_route_is_pop, mpls_route_is_swap,
    trigger_mpls_modules_cmd,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("IS-IS : IPv6 multi-topologie, segment routing et BFD",
           en="IS-IS: IPv6 multi-topology, segment routing and BFD",
           de="IS-IS: IPv6-Multi-Topologie, Segment Routing und BFD")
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

ISIS_NAME = "CORE"

# Router interfaces in ethN order: the network of each.  ``bfd_l12`` is one IP link made of two
# collision domains joined by the bridge bfd_sw (see COLLISION_DOMAINS).
ROUTER_IFACES = {
    'mt_r1': ['mt_lan1', 'mt_l12', 'mt_l14'],
    'mt_r2': ['mt_l12', 'mt_l23'],
    'mt_r3': ['mt_l23', 'mt_l34'],
    'mt_r4': ['mt_lan4', 'mt_l34', 'mt_l14'],
    'sr_r1': ['sr_l12'],
    'sr_r2': ['sr_l12', 'sr_l23'],
    'sr_r3': ['sr_l23', 'sr_l34'],
    'sr_r4': ['sr_l34'],
    'bfd_r1': ['bfd_lan1', 'bfd_l12', 'bfd_l13'],
    'bfd_r2': ['bfd_l12', 'bfd_l24'],
    'bfd_r3': ['bfd_l13', 'bfd_l34'],
    'bfd_r4': ['bfd_lan4', 'bfd_l24', 'bfd_l34'],
    'tl_r1': ['tl_l12', 'tl_l14'],
    'tl_r2': ['tl_l12', 'tl_l23'],
    'tl_r3': ['tl_l23', 'tl_l34'],
    'tl_r4': ['tl_l34', 'tl_l14'],
}
HOSTS = {
    'mt_h1': ('mt_lan1', 'mt_r1'),
    'mt_h4': ('mt_lan4', 'mt_r4'),
    'bfd_h1': ('bfd_lan1', 'bfd_r1'),
    'bfd_h4': ('bfd_lan4', 'bfd_r4'),
}
BRIDGE = 'bfd_sw'
# the collision domain of an interface when it is not named after its IP network
COLLISION_DOMAINS = {('bfd_r1', 'bfd_l12'): 'bfd_l1s', ('bfd_r2', 'bfd_l12'): 'bfd_ls2'}
LINKS = {
    'mt_l12': ('mt_r1', 'mt_r2'), 'mt_l23': ('mt_r2', 'mt_r3'), 'mt_l34': ('mt_r3', 'mt_r4'),
    'mt_l14': ('mt_r1', 'mt_r4'),
    'sr_l12': ('sr_r1', 'sr_r2'), 'sr_l23': ('sr_r2', 'sr_r3'), 'sr_l34': ('sr_r3', 'sr_r4'),
    'bfd_l12': ('bfd_r1', 'bfd_r2'), 'bfd_l13': ('bfd_r1', 'bfd_r3'), 'bfd_l24': ('bfd_r2', 'bfd_r4'),
    'bfd_l34': ('bfd_r3', 'bfd_r4'),
    'tl_l12': ('tl_r1', 'tl_r2'), 'tl_l23': ('tl_r2', 'tl_r3'), 'tl_l34': ('tl_r3', 'tl_r4'),
    'tl_l14': ('tl_r1', 'tl_r4'),
}
LANS = ['mt_lan1', 'mt_lan4', 'bfd_lan1', 'bfd_lan4']
# the networks of the mt site that carry IPv6 (mt_l14 is IPv4 only)
MT_IPV6_NETS = ['mt_lan1', 'mt_lan4', 'mt_l12', 'mt_l23', 'mt_l34']
MT_IPV4_ONLY = 'mt_l14'
# routers configured by the lab, without terminal
OPERATORS = ('tl_r2', 'tl_r3', 'tl_r4', BRIDGE)
MPLS_ROUTERS = [r for r in ROUTER_IFACES if r.startswith(('sr_', 'tl_'))]
BFD_ROUTERS = [r for r in ROUTER_IFACES if r.startswith('bfd_')]


def collision_domain(machine: str, net: str) -> str:
    return COLLISION_DOMAINS.get((machine, net), net)


_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(collision_domain(_r, _n), {})[_r] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
_TOPOLOGY['bfd_l1s'][BRIDGE] = 0
_TOPOLOGY['bfd_ls2'][BRIDGE] = 1
MACHINES = list(ROUTER_IFACES) + list(HOSTS) + [BRIDGE]

SITE_COLORS = {'mt': 'lightblue', 'sr': 'khaki', 'bfd': 'palegreen', 'tl': 'plum'}

# ---------------------------------------------------------------------------
# addressing: one /16 of 10.0.0.0/8 per instance (site s: third octets 16s to 16s + 15, as in the
# IS-IS lab) and, for the mt site, one /48 of fd00::/8 (one /64 per network, loopbacks in the 16th)
# ---------------------------------------------------------------------------

SITE_NUMBER = {'mt': 1, 'sr': 2, 'bfd': 3, 'tl': 4}
LOOPBACK_OCTET = 15

MT_L34_METRIC = 20               # makes the IPv4-only link mt_l14 the shortest way from mt_r2 to mt_r4
BFD_BACKUP_METRIC = 30           # the way through bfd_r3 is the backup of the bfd site
PLATFORM_LABELS = 100000         # given label space (net.mpls.platform_labels) of the sr and tl sites
SRGB_SIZE = 8000
SR_SRGB_BASES = (17000, 18000, 19000, 20000, 21000)
SR_R3_SRGB_BASES = (30000, 40000, 50000)
TL_SRGB_BASE = 16000             # FRR's default SRGB (the given SR of the tl site)
TL_METRICS = {'tl_l12': 10, 'tl_l23': 10, 'tl_l34': 15, 'tl_l14': 10}
BFD_INTERVALS = (100, 150, 200, 250)    # ms (FRR's default, 300, is not shown in the configuration)
BFD_MULTIPLIERS = (3, 4, 5)
BFD_PROFILE = "FAST"
# the failover measure of each evaluation: h1 pings h4 every PING_INTERVAL s while the bridge drops
# everything during CUT_SECONDS; the outage must stay under MAX_OUTAGE s
CUT_SECONDS = 6
PING_INTERVAL = 0.05
PING_COUNT = int((CUT_SECONDS + 2) / PING_INTERVAL)
MAX_OUTAGE = 3.0
CUT_TABLE = "table bridge cut { chain c { type filter hook forward priority 0; policy drop; }; }"
UNCUT_CMD = "nft delete table bridge cut 2>/dev/null; true"
# the reference states wait for the LSPs (FRR regenerates an LSP at most every 30 s) and BFD
CONVERGE_WAIT = 35
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE
# Creation-time sysctls of the dual-stack machines: EUI-64 link-local addresses whatever the host's
SYSCTLS = ('net.ipv6.conf.default.addr_gen_mode=0', 'net.ipv6.conf.default.use_tempaddr=0',
           'net.ipv6.conf.all.use_tempaddr=0')

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP : isisd{bfd} activé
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
bfdd={bfdd}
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


def link_ifaces(router: str) -> List[str]:
    """The interfaces of *router* on point-to-point links."""
    return [f"eth{i}" for i, net in enumerate(ROUTER_IFACES[router]) if net in LINKS]


def frr_daemons(router: str) -> str:
    bfd = router in BFD_ROUTERS
    return FRR_DAEMONS.format(bfd=" et bfdd" if bfd else "", bfdd='yes' if bfd else 'no')


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


def _subnet6(block: IPv6Network, index: int) -> IPv6Network:
    return IPv6Network((int(block.network_address) + (index << 64), 64))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    mt_area: str = ""
    sr_area: str = ""
    sr_srgb: int = 0           # part 2: SRGB base of sr_r1, sr_r2, sr_r4
    sr_srgb_r3: int = 0        # part 2: SRGB base of sr_r3
    sr_index1: int = 0         # part 2: prefix-SID indexes of the loopbacks
    sr_index2: int = 0
    sr_index3: int = 0
    sr_index4: int = 0
    bfd_area: str = ""
    bfd_interval: int = 0      # part 3: BFD receive / transmit interval (ms)
    bfd_multiplier: int = 0    # part 3: BFD detect multiplier
    tl_area: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        # never 49.0001, the area of the course's examples
        data.mt_area, data.sr_area, data.bfd_area, data.tl_area = [f"49.{n:04d}" for n in random.sample(range(2, 10000), 4)]
        data.sr_srgb = random.choice(SR_SRGB_BASES)
        data.sr_srgb_r3 = random.choice(SR_R3_SRGB_BASES)
        data.sr_index1, data.sr_index2, data.sr_index3, data.sr_index4 = random.sample(range(1, 100), 4)
        data.bfd_interval = random.choice(BFD_INTERVALS)
        data.bfd_multiplier = random.choice(BFD_MULTIPLIERS)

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
            router = next(r for r, nets in ROUTER_IFACES.items() if net in nets)
            setattr(data.ips, f"{router}_{net}", IPv4Interface((int(network.network_address) + 1, 24)))
        for host, (net, _gw) in HOSTS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, host, IPv4Interface((int(network.network_address) + random.randint(10, 250), 24)))
        for router in ROUTER_IFACES:
            block = getattr(data.nets, f"{site_of(router)}_lo")
            setattr(data.ips, f"{router}_lo",
                    IPv4Interface((int(block.network_address) + router_number(router), 32)))

        # IPv6 of the mt site
        data.nets6.instance = random_ipv6networks(48, from_private_network=True)[0]
        for k, net in enumerate(MT_IPV6_NETS):
            setattr(data.nets6, net, _subnet6(data.nets6.instance, k + 1))
        data.nets6.mt_lo = _subnet6(data.nets6.instance, 0xff)
        for net in MT_IPV6_NETS:
            network = getattr(data.nets6, net)
            members = [r for r, nets in ROUTER_IFACES.items() if net in nets]
            if net in LINKS:
                members = list(LINKS[net])
            for k, router in enumerate(members):
                setattr(data.ips6, f"{router}_{net}", IPv6Interface((int(network.network_address) + 1 + k, 64)))
        for host in ('mt_h1', 'mt_h4'):
            network = getattr(data.nets6, HOSTS[host][0])
            setattr(data.ips6, host, IPv6Interface((int(network.network_address) + random.randint(0x10, 0xfff), 64)))
        for router in ('mt_r1', 'mt_r2', 'mt_r3', 'mt_r4'):
            setattr(data.ips6, f"{router}_lo",
                    IPv6Interface((int(data.nets6.mt_lo.network_address) + router_number(router), 128)))
        return data

    def sr_index(self, router: str) -> int:
        return getattr(self, f"sr_index{router_number(router)}")

    def sr_base(self, router: str) -> int:
        return self.sr_srgb_r3 if router == 'sr_r3' else self.sr_srgb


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
    if site_of(machine) == 'mt':
        spec['ipv6'] = True
        spec['sysctls'] = SYSCTLS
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
            entries = []
            for net in nets:
                addresses = [getattr(d.ips, f"{r}_{net}")]
                if net in MT_IPV6_NETS:
                    addresses.append(getattr(d.ips6, f"{r}_{net}"))
                entries.append((addresses, []))
            self.net_config[r] = entries
        for h, (net, gw) in HOSTS.items():
            addresses, routes = [getattr(d.ips, h)], [(IPv4Network("0.0.0.0/0"), self.addr(gw, net))]
            if site_of(h) == 'mt':
                addresses.append(getattr(d.ips6, h))
                routes.append((IPv6Network("::/0"), self.addr6(gw, net)))
            self.net_config[h] = [(addresses, routes)]

        lines = []
        for r, nets in ROUTER_IFACES.items():
            for i, net in enumerate(nets):
                names = f"{r}-eth{i}" if i else f"{r}\t{r}-eth{i}"
                lines.append(f"{self.addr(r, net)}\t{names}")
                if net in MT_IPV6_NETS:
                    lines.append(f"{self.addr6(r, net)}\t{names}")
            lines.append(f"{self.lo(r)}\t{r}-lo")
            if site_of(r) == 'mt':
                lines.append(f"{self.lo6(r)}\t{r}-lo")
        for h in HOSTS:
            lines.append(f"{getattr(d.ips, h).ip}\t{h}")
            if site_of(h) == 'mt':
                lines.append(f"{getattr(d.ips6, h).ip}\t{h}")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses and names -------------------------------------------------------

    def addr(self, machine: str, net: str) -> IPv4Address:
        return getattr(self.data.ips, f"{machine}_{net}").ip

    def addr6(self, machine: str, net: str) -> IPv6Address:
        return getattr(self.data.ips6, f"{machine}_{net}").ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def lo6(self, router: str) -> IPv6Address:
        return getattr(self.data.ips6, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def net6(self, name: str) -> IPv6Network:
        return getattr(self.data.nets6, name)

    def sysid(self, router: str) -> str:
        return isis_system_id_from_ipv4(self.lo(router))

    def area_of(self, router: str) -> str:
        return getattr(self.data, f"{site_of(router)}_area")

    def net_title(self, router: str) -> str:
        return f"{self.area_of(router)}.{self.sysid(router)}.00"

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Rappels sur IS-IS"), tag="reminder")
            + tr("""
IS-IS est un protocole de routage à état de liens : chaque routeur (*IS*) décrit ses voisins et ses
préfixes dans des **LSP** inondées à tout le domaine, et calcule ses routes avec l'algorithme SPF.
Il est transporté directement dans les trames Ethernet (pas dans IP) et ses PDU sont des listes de
**TLV** : une fonction nouvelle est un TLV de plus. Un routeur est identifié par son **NET**, par
exemple `49.0001.0100.0003.1002.00` : l'aire `49.0001`, le **system-id** `0100.0003.1002`, le
sélecteur `00`. Dans ce TP, tous les routeurs sont au niveau 2 d'une seule aire par site et les liens
entre routeurs sont point à point (`isis network point-to-point`).

```
router isis CORE
 net 49.0001.0100.0003.1002.00
 is-type level-2-only
interface eth1
 ip router isis CORE
 isis network point-to-point
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis neighbor [detail]` | les adjacences (avec l'état BFD dans `detail`) |
| `show isis interface [detail]` | les interfaces : métrique, temporisateurs |
| `show isis database [detail]` | les LSP et leur contenu (TLV) |
| `show isis route` | les routes IPv4 et IPv6 calculées par IS-IS |
| `show isis topology` | les arbres des plus courts chemins, par famille |
| `show ip route`, `show ipv6 route` | les routes de zebra, avec leurs labels |
""")
            + info_subtitle(tr("IS-IS et IPv6"), tag="ipv6")
            + tr("""
IPv6 n'a pas demandé de nouvelle version d'IS-IS (contrairement à OSPF, remplacé par OSPFv3 pour
IPv6) : quelques TLV de plus suffisent (RFC 5308).

| TLV | contenu |
|-----|---------|
| 129 | protocoles supportés : NLPID `0xCC` (IPv4) et `0x8E` (IPv6) |
| 232 | adresses IPv6 de l'interface (dans les IIH : l'adresse **lien-local**) |
| 236 | préfixes IPv6 (*IPv6 reachability*) |

- Les prochains sauts des routes IPv6 sont les adresses **lien-local** des voisins (`fe80::…`),
  apprises dans les IIH.
- Dans FRR, `ipv6 router isis NOM` sur chaque interface (à côté de `ip router isis NOM`) ; les
  routeurs doivent relayer IPv6 (`net.ipv6.conf.all.forwarding=1`, déjà fait).
- `show isis route` affiche les deux familles ; `ip -6 route` les routes IPv6 installées
  (`proto isis`).
""")
            + info_subtitle(tr("Topologie unique et multi-topologie"), tag="topology")
            + tr("""
Par défaut IS-IS est en **topologie unique** (*single topology*) : un seul graphe sert au calcul
des routes IPv4 et IPv6. Cela suppose que **tous les liens** portent les deux protocoles. Si un lien
ne porte que IPv4, un routeur peut choisir pour IPv6 un chemin qui passe par ce lien : le routeur
suivant, qui ne peut pas l'emprunter, renvoie le paquet par ailleurs, parfois vers celui qui le lui
a envoyé — une **boucle** ou un **trou noir** pour IPv6, alors qu'un autre chemin, plus long,
aurait fonctionné.

La **multi-topologie** (MT, RFC 5120) donne à chaque famille son propre graphe et son propre calcul
SPF. Chaque topologie a un identifiant (MT ID) : 0 pour IPv4 unicast, **2 pour IPv6 unicast**. Les
TLV changent :

| TLV | contenu |
|-----|---------|
| 229 | topologies du routeur (dans les IIH et les LSP) |
| 222 | voisins IS d'une topologie (*MT IS reachability*) |
| 237 | préfixes IPv6 de la topologie IPv6 (*MT IPv6 reachability*) |

Un voisin ne compte dans la topologie IPv6 que si IPv6 fonctionne avec lui sur ce lien : un lien
sans IPv6 disparaît du graphe IPv6 et le calcul IPv6 passe par ailleurs, sans toucher aux routes
IPv4. Dans FRR :

```
router isis CORE
 topology ipv6-unicast
```

à faire sur **tous** les routeurs. `show isis topology` affiche alors deux arbres différents et
`show isis database detail` les TLV `MT`.
""")
            + info_subtitle(tr("Le segment routing avec IS-IS"), tag="sr")
            + tr("""
Le **segment routing** (RFC 8402) est un routage par la source : le routeur d'entrée écrit le
chemin dans le paquet sous forme de **segments**, et le cœur ne garde aucun état par chemin. En
**SR-MPLS**, un segment est un label MPLS, et il n'y a **pas de LDP** : les labels sont annoncés par
l'IGP, ici IS-IS (RFC 8667).

- Chaque routeur réserve un bloc de labels, le **SRGB** (*SR Global Block*), qu'il annonce dans le
  TLV **242** (*Router Capability*), sous-TLV *SR-Capabilities*. FRR prend 16000 à 23999 par défaut.
- Un **prefix-SID** désigne un préfixe, en général l'adresse de bouclage d'un routeur, par un
  **index** unique dans le domaine, annoncé dans le sous-TLV *Prefix-SID* (**3**) du TLV 135 qui
  porte le préfixe.
- Le label à utiliser vers un préfixe est **le SRGB du prochain saut + l'index** : avec le même
  SRGB partout, c'est le même label tout le long du chemin ; un routeur qui a son propre SRGB reçoit
  des labels différents, et son voisin en amont en tient compte.
- Le routeur d'entrée impose le label et l'envoie au prochain saut du plus court chemin ; chaque
  routeur échange le label contre celui du routeur suivant.
- **PHP** : l'avant-dernier routeur retire le label et le dernier n'a plus qu'une recherche IP. Avec
  le drapeau **no-PHP** (`no-php-flag`), il l'échange contre le label du dernier routeur, qui le
  retire lui-même ; avec `explicit-null`, contre le label 0.
- IS-IS annonce aussi des **adjacency-SID** (un label local par voisin, pris dans le SRLB, 15000 à
  15999 dans FRR) qui forcent le passage par un lien précis.

```
router isis CORE
 segment-routing on
 segment-routing global-block 17000 24999
 segment-routing prefix 10.0.31.1/32 index 1
```

`show isis segment-routing node` affiche le SRGB de chaque routeur, `show isis database detail`
les prefix-SID, `show mpls table` et `ip -f mpls route` les labels installés, `ip route` les labels
imposés (`encap mpls 17004`), `tcpdump -nei ethX mpls` les labels qui passent.

### @@sec:mpls-linux@@ MPLS sous Linux

Le noyau commute les labels quand `net.mpls.platform_labels` (taille de la table des labels, 0 par
défaut) est assez grand et que `net.mpls.conf.<interface>.input=1` sur les interfaces qui reçoivent
des paquets étiquetés : c'est déjà fait sur les sites `sr` et `tl`. Un label se lit dans `ip -f mpls
route` : `17004 as to 30004 via inet 10.0.32.6 dev eth1` est un échange, `17004 via inet …` un
retrait vers un voisin, `17004 dev lo` un retrait avant livraison locale.
""")
            + info_subtitle(tr("Détecter les pannes : temporisateurs et BFD"), tag="detection")
            + tr("""
Un routeur IS-IS découvre la panne d'un voisin de deux façons :

- **coupure franche** (l'interface passe *down*) : il le sait immédiatement, retire l'adjacence,
  inonde une nouvelle LSP ; tous recalculent leurs routes en moins d'une seconde ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : un commutateur ou
  un équipement de transmission entre les deux, un processus bloqué) : seule l'absence d'IIH la
  révèle, au bout du *holding time* — **30 s** par défaut dans FRR (un IIH toutes les 3 s,
  multiplicateur 10). Pendant tout ce temps le trafic part vers un voisin qui ne répond plus.

On peut réduire les temporisateurs d'IS-IS (`isis hello-interval 1` et `isis hello-multiplier 3`
en mode interface : 3 s). Ils s'appliquent à l'émission : c'est le voisin qui en profite. Descendre
sous la seconde avec des IIH n'est pas raisonnable : ce sont de grosses trames (remplies jusqu'à la
MTU), traitées par le démon.

Une fois la panne détectée, il faut encore inonder les LSP et recalculer les routes. FRR espace les
générations d'une même LSP de 30 s au plus (`lsp-gen-interval`, mode `router isis`) et les calculs
SPF d'une seconde (`spf-interval`) : un réseau qui doit converger vite règle `lsp-gen-interval 1`,
sans quoi les routeurs voisins de la panne peuvent se renvoyer le trafic le temps que leurs LSP
soient régénérées.

### @@sec:bfd@@ BFD

**BFD** (*Bidirectional Forwarding Detection*, RFC 5880 ; RFC 5881 pour un saut) est un protocole
léger qui ne fait qu'une chose : vérifier, plusieurs fois par seconde, qu'un voisin répond.

- Une **session** BFD relie deux adresses ; elle est demandée par un protocole client (ici IS-IS,
  pour chaque adjacence), qui est prévenu dès qu'elle tombe et retire alors l'adjacence sans
  attendre le *holding time*.
- Les paquets de contrôle voyagent en **UDP**, port **3784** (un saut), par le même chemin que le
  trafic.
- Chaque extrémité annonce l'intervalle minimal auquel elle veut **recevoir** (`receive-interval`)
  et auquel elle peut **émettre** (`transmit-interval`) ; l'intervalle réel dans un sens est le plus
  grand des deux. La session tombe quand rien n'est arrivé pendant **multiplicateur × intervalle**
  (*detection time*) : avec 3 × 300 ms, une panne est vue en 900 ms.
- Le mode *echo* (des paquets que le voisin renvoie sans les traiter) permet des intervalles encore
  plus courts ; il n'est pas utilisé ici.

Dans FRR, `bfdd` (activé dans `/etc/frr/daemons`) gère les sessions, et un **profil** regroupe les
réglages (FRR n'écrit pas dans la configuration les valeurs par défaut : multiplicateur 3,
intervalles de 300 ms) :

```
bfd
 profile FAST
  detect-multiplier 3
  receive-interval 300
  transmit-interval 300
 exit
exit
interface eth1
 isis bfd
 isis bfd profile FAST
```

`show bfd peers` affiche les sessions (`Status: up`) et les intervalles des deux extrémités ;
`show isis neighbor detail` indique `BFD is active, status Up` pour chaque adjacence protégée.
""")
            + info_subtitle(tr("Protection rapide : TI-LFA"), tag="tilfa")
            + tr("""
Après une panne, il faut la détecter, inonder les LSP et recalculer : quelques centaines de
millisecondes au mieux. La **protection rapide** calcule d'avance un chemin de secours pour chaque
destination et l'utilise dès que la panne est vue, avant la reconvergence.

**TI-LFA** (*Topology Independent Loop-Free Alternate*) utilise le segment routing pour qu'un
secours existe quelle que soit la topologie : le routeur protégé calcule le chemin que prendra le
réseau **après** la panne, et pousse la pile de labels qui y mène (un ou plusieurs SID, puis le
prefix-SID de la destination). La protection de **lien** contourne le lien en panne, la protection
de **nœud** (`node-protection`) contourne aussi le routeur voisin. Dans FRR, sur les interfaces à
protéger :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
```

`show ip route` (json : `backupNexthops`) affiche les prochains sauts de secours avec leurs
labels ; zebra les garde prêts sans les installer dans le noyau. `show isis fast-reroute summary`
compte les destinations protégées.
""")
        )

    # -- configurations --------------------------------------------------------------

    def isis_lines(self, router: str, metrics: Dict[str, int] = None, router_extra: tuple = ()) -> List[str]:
        """vtysh lines of the given IPv4 IS-IS of *router*: level 2 only, links point-to-point (with
        *metrics* on some), host networks and loopback passive."""
        metrics = metrics or {}
        lines = [f"router isis {ISIS_NAME}", f"net {self.net_title(router)}", "is-type level-2-only"]
        lines += list(router_extra) + ["exit"]
        for i, net in enumerate(ROUTER_IFACES[router]):
            lines += [f"interface eth{i}", f"ip router isis {ISIS_NAME}"]
            lines.append("isis network point-to-point" if net in LINKS else "isis passive")
            if net in metrics:
                lines.append(f"isis metric {metrics[net]}")
            lines.append("exit")
        lines += ["interface lo", f"ip router isis {ISIS_NAME}", "isis passive", "exit"]
        return lines

    def _given_lines(self, router: str) -> List[str]:
        site = site_of(router)
        if site == 'mt':
            return self.isis_lines(router, metrics={'mt_l34': MT_L34_METRIC})
        if site == 'sr':
            return self.isis_lines(router)
        if site == 'bfd':
            # LSPs regenerated at once: FRR waits up to 30 s between two generations of an LSP, which
            # would delay the reconvergence after a failure as much
            return self.isis_lines(router, metrics={'bfd_l13': BFD_BACKUP_METRIC, 'bfd_l34': BFD_BACKUP_METRIC},
                                   router_extra=("lsp-gen-interval 1",))
        # tl: IS-IS and segment routing (default SRGB, index N for tl_rN)
        return self.isis_lines(router, metrics=TL_METRICS,
                               router_extra=("segment-routing on",
                                             f"segment-routing prefix {self.lo(router)}/32 index {router_number(router)}"))

    def _frr_conf(self, router: str) -> str:
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {router}", "log file /var/log/frr/frr.log", "!"]
        for line in self._given_lines(router):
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

    def solution_ipv6(self) -> Dict[str, List[str]]:
        """Part 1, step 1: IPv6 in IS-IS on every interface that carries IPv6."""
        result = {}
        for r in ('mt_r1', 'mt_r2', 'mt_r3', 'mt_r4'):
            cmds = []
            for i, net in enumerate(ROUTER_IFACES[r]):
                if net in MT_IPV6_NETS:
                    cmds += [f"interface eth{i}", f"ipv6 router isis {ISIS_NAME}", "exit"]
            result[r] = cmds + ["interface lo", f"ipv6 router isis {ISIS_NAME}", "exit"]
        return result

    def solution_topology(self) -> Dict[str, List[str]]:
        """Part 1, step 2: the IPv6 multi-topology on every router."""
        return {r: [f"router isis {ISIS_NAME}", "topology ipv6-unicast", "exit"]
                for r in ('mt_r1', 'mt_r2', 'mt_r3', 'mt_r4')}

    def solution_sr(self) -> Dict[str, List[str]]:
        d = self.data
        result = {}
        for r in ('sr_r1', 'sr_r2', 'sr_r3', 'sr_r4'):
            base = d.sr_base(r)
            prefix = f"segment-routing prefix {self.lo(r)}/32 index {d.sr_index(r)}"
            if r == 'sr_r4':
                prefix += " no-php-flag"
            result[r] = [f"router isis {ISIS_NAME}", "segment-routing on",
                         f"segment-routing global-block {base} {base + SRGB_SIZE - 1}", prefix, "exit"]
        return result

    def solution_bfd(self) -> Dict[str, List[str]]:
        d = self.data
        result = {}
        for r in ('bfd_r1', 'bfd_r2'):
            result[r] = ["bfd", f"profile {BFD_PROFILE}", f"detect-multiplier {d.bfd_multiplier}",
                         f"receive-interval {d.bfd_interval}", f"transmit-interval {d.bfd_interval}", "exit", "exit",
                         f"interface {iface(r, 'bfd_l12')}", "isis bfd", f"isis bfd profile {BFD_PROFILE}", "exit"]
        for r in ('bfd_r3', 'bfd_r4'):
            result[r] = [f"interface {iface(r, 'bfd_l34')}", "isis hello-interval 1", "isis hello-multiplier 3", "exit"]
        return result

    def solution_tilfa(self) -> Dict[str, List[str]]:
        cmds = []
        for name in link_ifaces('tl_r1'):
            cmds += [f"interface {name}", "isis fast-reroute ti-lfa level-2 node-protection", "exit"]
        return {'tl_r1': cmds}

    # -- applying the solutions ----------------------------------------------------

    def _apply(self, solution: Dict[str, List[str]], step: int = 1):
        for r, cmds in solution.items():
            self._vtysh(r, *cmds, step=step)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTER_IFACES))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for h in ('mt_h1', 'mt_h4'):
            set_ipv6_forward(net_scheme=self, machine_name=h, ipv6_forward=False)
        for r in ('mt_r1', 'mt_r4'):
            # mt_l14 carries IPv4 only: no IPv6 at all on its interfaces (no link-local address)
            remount_proc_sys(self, r)
            self.cmd(r, f"sysctl -w net.ipv6.conf.{iface(r, MT_IPV4_ONLY)}.disable_ipv6=1")
        for r in ROUTER_IFACES:
            self.cmd(r, f"ip addr add {getattr(self.data.ips, f'{r}_lo')} dev lo")
            if site_of(r) == 'mt':
                self.cmd(r, f"ip -6 addr add {getattr(self.data.ips6, f'{r}_lo')} dev lo")
        for r in MPLS_ROUTERS:
            remount_proc_sys(self, r)
            # loads mpls_router / mpls_iptunnel on the host (module autoload) and waits for the
            # net.mpls sysctls of this container
            self.cmd(r, trigger_mpls_modules_cmd())
            self.cmd(r, f"sysctl -w net.mpls.platform_labels={PLATFORM_LABELS}", step=2)
            for name in link_ifaces(r):
                self.cmd(r, f"sysctl -w net.mpls.conf.{name}.input=1", step=2)
        self.cmd(BRIDGE, "ip link add br0 type bridge && ip link set eth0 master br0 && ip link set eth1 master br0"
                         " && ip link set br0 up")
        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", frr_daemons(r), permissions=0o640, owner="frr:frr", step=2)
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(r, "systemctl start frr", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (IPv6 et multi-topologie)",
                                                    en="Part 1: solution (IPv6 and multi-topology)",
                                                    de="Teil 1: Lösung (IPv6 und Multi-Topologie)"))
    def solve_mt(self):
        self._apply(self.solution_ipv6())
        self._apply(self.solution_topology(), step=2)
        self.cmd('mt_r1', f"sleep {CONVERGE_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (segment routing)",
                                                    en="Part 2: solution (segment routing)",
                                                    de="Teil 2: Lösung (Segment Routing)"))
    def solve_sr(self):
        self._apply(self.solution_sr())
        self.cmd('sr_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (BFD)", en="Part 3: solution (BFD)",
                                                    de="Teil 3: Lösung (BFD)"))
    def solve_bfd(self):
        self.cmd(BRIDGE, UNCUT_CMD)
        self._apply(self.solution_bfd())
        self.cmd('bfd_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Bonus : solution (TI-LFA)", en="Bonus: solution (TI-LFA)",
                                                    de="Bonus: Lösung (TI-LFA)"))
    def solve_tilfa(self):
        self._apply(self.solution_tilfa())
        self.cmd('tl_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns (it waits for the LSPs and BFD).  Form questions are filled through cheat_answers."""
        self.cmd(BRIDGE, UNCUT_CMD)
        self._apply(self.solution_ipv6())
        self._apply(self.solution_sr())
        self._apply(self.solution_bfd())
        self._apply(self.solution_tilfa())
        self._apply(self.solution_topology(), step=2)
        self.cmd('mt_r1', f"sleep {CONVERGE_WAIT}", step=3)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _int(s):
    """The integer of a typed answer (``0x8e`` is read in hexadecimal), None when unreadable."""
    text = _norm(s).replace(' ', '')
    try:
        return int(text, 16) if text.startswith('0x') else int(text)
    except ValueError:
        return None


def _nlpid(s):
    """A typed NLPID: ``0x8E``, ``8E`` (read in hexadecimal) or ``142``."""
    text = _norm(s).replace(' ', '')
    if text.startswith('0x'):
        return _int(text)
    try:
        return int(text, 16) if re.search(r'[a-f]', text) or len(text) == 2 else int(text)
    except ValueError:
        return None


def _running_config(grade: Grade0, router: str) -> Dict:
    """The parsed running configuration of *router*; the empty shape before the results."""
    return get_frr_running_config(grade, router, allow_error=True) or parse_frr_config("")


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language (the French one has a space before the colon)."""
    blocks = []
    for router, cmds in solution.items():
        body, depth = ["configure terminal"], 1
        for c in cmds:
            if c == "exit":
                depth = max(1, depth - 1)
                body.append(" " * depth + c)
                continue
            body.append(" " * depth + c)
            if c.startswith(("router ", "interface ", "profile ")) or c == "bfd":
                depth += 1
        blocks.append((router, "\n".join(body + ["end", "write"])))
    return {lang: "\n\n".join(f"`{router}`{colon}\n\n```\n{body}\n```" for router, body in blocks)
            for lang, colon in (('fr', " :"), ('en', ":"), ('de', ":"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value (the table of the sites, the result
    of _vtysh_text) gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _ping_outage(output: str, interval: float = PING_INTERVAL):
    """(replies, longest outage in s) of a ``ping -i`` output: the largest gap of icmp_seq."""
    seqs = sorted({int(n) for n in re.findall(r'icmp_seq=(\d+)', output or '')})
    if not seqs:
        return 0, None
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])]
    return len(seqs), max(gaps or [0]) * interval


def _route_via(routes: Dict[str, Dict], prefix, labels: List[int], gateway) -> bool:
    """True when the kernel route of *prefix* pushes *labels* towards *gateway*."""
    entry = routes.get(str(prefix)) or {}
    return any(stack == labels and str(gw) == str(gateway)
               for (gw, _dev), stack in zip(entry.get('nexthops', []), entry.get('labels', [])))


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest) -> bool:
        return eval_ping(self, src=src, dest=dest, count=3, deadline=5, allow_error=True)

    def _burst(self, src: str, dest, source=None) -> bool:
        """Five pings at step 2 (between the two readings of the MPLS counters); True when all
        five come back."""
        option = f" -I {source}" if source else ""
        _out, code = self.test(src, f"ping -c 5 -i 0.2 -w 4{option} {dest}", step=2, allow_error=True)
        return code == 0

    def _counters_delta(self, router: str, ifname: str) -> int:
        """MPLS packets received on *ifname* of *router* between steps 1 and 3."""
        return mpls_counter_delta(get_mpls_counters(self, router, step=1), get_mpls_counters(self, router, step=3),
                                  ifname)

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        lo, addr, net, sysid = ns.lo, ns.addr, ns.net, ns.sysid

        def names(router: str) -> List[str]:
            return [router, sysid(router)]

        def isis_route(routes: Dict[str, Dict], prefix) -> Dict:
            entry = routes.get(str(prefix))
            return entry if entry and is_isis_protocol(entry['protocol']) else {}

        def devices(routes: Dict[str, Dict], prefix) -> List[str]:
            return [dev for _gw, dev in isis_route(routes, prefix).get('nexthops', [])]

        def gateways(routes: Dict[str, Dict], prefix) -> List[str]:
            return [str(gw) for gw, _dev in isis_route(routes, prefix).get('nexthops', []) if gw]

        def isis_if(cfg: Dict, router: str, net_name: str) -> Dict:
            return ((cfg.get('interfaces') or {}).get(iface(router, net_name)) or {}).get('isis') or {}

        # ---------------- diagnostics kept in the archive -------------------------
        for r in ROUTER_IFACES:
            if r not in OPERATORS:
                self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        mt = ('mt_r1', 'mt_r2', 'mt_r3', 'mt_r4')
        mt_cfg = {r: _running_config(self, r) for r in mt}
        mt_k6 = {r: get_kernel_routes(self, r, allow_error=True, ipv6=True) for r in ('mt_r1', 'mt_r2', 'mt_r4')}
        mt_k4 = get_kernel_routes(self, 'mt_r1', allow_error=True)
        mt_ping = [self._ping('mt_h1', d.ips6.mt_h4.ip), self._ping('mt_h4', d.ips6.mt_h1.ip)]

        sr = ('sr_r1', 'sr_r2', 'sr_r3', 'sr_r4')
        sr_cfg = {r: _running_config(self, r) for r in sr}
        sr_ilm = {r: get_kernel_mpls_routes(self, r) for r in ('sr_r2', 'sr_r3', 'sr_r4')}
        sr_k = get_kernel_routes(self, 'sr_r1', allow_error=True)
        sr_ping = self._burst('sr_r1', lo('sr_r4'), source=lo('sr_r1'))
        sr_delta = {r: self._counters_delta(r, 'eth0') for r in ('sr_r2', 'sr_r3')}

        bfd_cfg = {r: _running_config(self, r) for r in ('bfd_r1', 'bfd_r2')}
        bfd_peers = {r: get_bfd_peers(self, r) for r in ('bfd_r1', 'bfd_r2')}
        bfd_nb = get_isis_neighbors(self, 'bfd_r1')
        bfd_if = {r: get_isis_interfaces(self, r) for r in ('bfd_r3', 'bfd_r4')}
        # the failover measure: reset any cut left by an interrupted evaluation, then, at step 2,
        # bfd_h1 pings bfd_h4 while the bridge drops everything for CUT_SECONDS
        self.test(BRIDGE, UNCUT_CMD, allow_error=True)
        cut_out, _code = self.test(BRIDGE, f"sleep 1; echo '{CUT_TABLE}' | nft -f - && sleep {CUT_SECONDS}; {UNCUT_CMD}",
                                   step=2, timeout=CUT_SECONDS + 20, allow_error=True)
        ping_out, _code = self.test('bfd_h1', f"ping -i {PING_INTERVAL} -c {PING_COUNT} -W 1 {d.ips.bfd_h4.ip}",
                                    step=2, timeout=CUT_SECONDS + 20, allow_error=True)

        tl_routes = get_frr_routes(self, 'tl_r1')
        tl_cfg = _running_config(self, 'tl_r1')

        # ---------------- texts shared by the questions ---------------------------
        sites = [('mt', tr("1 — IPv6 et multi-topologie"), tr("`mt_r1` à `mt_r4`, les hôtes `mt_h1` et `mt_h4`")),
                 ('sr', tr("2 — segment routing"), tr("`sr_r1` à `sr_r4`")),
                 ('bfd', tr("3 — BFD"), tr("`bfd_r1` à `bfd_r4`, les hôtes `bfd_h1` et `bfd_h4`, le pont `bfd_sw` "
                                           "(sans terminal)")),
                 ('tl', tr("bonus — TI-LFA"), tr("`tl_r1` (les trois autres routeurs n'ont pas de terminal)"))]
        # one table per language (its cells are tr() texts)
        site_rows = {lang: "\n".join(f"| {part.resolve(lang)} | `{site}_*` | {machines.resolve(lang)} |"
                                     for site, part, machines in sites)
                     for lang in ('fr', 'en', 'de')}
        members: Dict[str, List[str]] = {n: [] for n in list(LINKS) + LANS}
        for r, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                text = f"`{r}` eth{i} (`{addr(r, n)}`"
                if n in MT_IPV6_NETS:
                    text += f", `{ns.addr6(r, n)}`"
                members[n].append(text + ")")
        for h, (n, _gw) in HOSTS.items():
            text = f"`{h}` (`{getattr(d.ips, h).ip}`"
            if site_of(h) == 'mt':
                text += f", `{getattr(d.ips6, h).ip}`"
            members[n].append(text + ")")
        address_rows = []
        for n in list(LINKS) + LANS:
            prefix = f"`{net(n)}`" + (f", `{ns.net6(n)}`" if n in MT_IPV6_NETS else "")
            address_rows.append(f"| `{n}` | {prefix} | {', '.join(members[n])} |")
        for site in SITE_NUMBER:
            routers = [r for r in ROUTER_IFACES if site_of(r) == site]
            cells = ", ".join(f"`{r}` `{lo(r)}`" + (f" `{ns.lo6(r)}`" if site == 'mt' else "") for r in routers)
            prefix = f"`{net(site + '_lo')}`" + (f", `{ns.net6('mt_lo')}`" if site == 'mt' else "")
            address_rows.append(f"| `{site}_lo` | {prefix} | {cells} |")
        addressing = "\n".join(address_rows)
        i1, i2, i3, i4 = d.sr_index1, d.sr_index2, d.sr_index3, d.sr_index4
        detection = d.bfd_interval * d.bfd_multiplier

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="10e937b8810985ef",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il rappelle IS-IS, puis présente IPv6 et la multi-topologie, le
segment routing, BFD et TI-LFA, avec leur configuration dans FRR.

**Le réseau.** Il est fait de **quatre sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) avec `isisd` (et `bfdd` sur le site `bfd`) :
  configurez-les avec `vtysh`. **IS-IS (IPv4) fonctionne déjà partout** : niveau 2, une aire par
  site, liens point à point, interfaces de bouclage annoncées. Le processus s'appelle **`{name}`**.
- Toutes les adresses sont en place ; le site `mt` est en double pile IPv4 / IPv6, sauf le lien
  `mt_l14` (IPv4 seulement). Les modules MPLS du noyau sont chargés et MPLS est activé sur les
  interfaces des routeurs des sites `sr` et `tl`.
- Les fichiers `/etc/hosts` contiennent les noms : `sr_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `sr_r2`, `sr_r2-lo` son adresse de bouclage.

**Plan d'adressage.** Les liens entre routeurs sont des /30 (des /64 en IPv6), les réseaux des
hôtes des /24.

| réseau | préfixes | interfaces |
|--------|----------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 2 : SRGB de `sr_r1`, `sr_r2` et `sr_r4` : **{srgb} à {srgb_end}** ; SRGB de `sr_r3` :
  **{srgb3} à {srgb3_end}** ; index des prefix-SID des interfaces de bouclage : `sr_r1` **{i1}**,
  `sr_r2` **{i2}**, `sr_r3` **{i3}**, `sr_r4` **{i4}**.
- Partie 3 : profil BFD **`{profile}`** : intervalles de réception et d'émission **{interval} ms**,
  multiplicateur **{mult}**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Un nouveau préfixe ou un nouveau SID peut mettre jusqu'à 30 s à être annoncé (FRR espace les
  générations d'une même LSP).

**Évaluation.** Chaque évaluation lit vos réponses, la configuration et l'état d'IS-IS et de BFD,
les tables de routage et de labels, et envoie du trafic. **Sur le site `bfd`, elle coupe le pont
`bfd_sw` pendant {cut} s** (aucune trame ne passe, les interfaces restent actives) et mesure la durée
de la coupure vue par `bfd_h1`, qui envoie un `ping` à `bfd_h4` toutes les {step} s. Elle dure une
quinzaine de secondes.
"""), site_rows=site_rows, addressing=addressing, name=ISIS_NAME, srgb=d.sr_srgb,
            srgb_end=d.sr_srgb + SRGB_SIZE - 1, srgb3=d.sr_srgb_r3, srgb3_end=d.sr_srgb_r3 + SRGB_SIZE - 1, i1=i1,
            i2=i2, i3=i3, i4=i4, profile=BFD_PROFILE, interval=d.bfd_interval, mult=d.bfd_multiplier,
            cut=CUT_SECONDS, step=PING_INTERVAL)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_mt`, `solve_sr`, `solve_bfd` et `solve_tilfa` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP, sessions BFD) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.
""").format(wait=CONVERGE_WAIT)),
        )

        # =====================================================================
        # Part 1 — IPv6 and multi-topology (mt)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("mt"), tr("Partie 1 — IPv6 et multi-topologie (site mt)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("IPv6 et multi-topologie"),
            hash="77a09f71ec762177",
            description=tr("""
Les routeurs `mt_r1`, `mt_r2`, `mt_r3` et `mt_r4` forment un carré (liens `mt_l12`, `mt_l23`,
`mt_l34` et `mt_l14`) ; l'hôte `mt_h1` est derrière `mt_r1`, l'hôte `mt_h4` derrière `mt_r4`. IS-IS
route déjà IPv4 ; la métrique de `mt_l34` est {m34}. Le lien `mt_l14` passe par un vieil équipement
qui ne transporte que IPv4 : ses interfaces n'ont pas d'IPv6 du tout (sections @@ref:ipv6@@ et
@@ref:topology@@).

1. Vérifiez que `mt_h1` joint `mt_h4` en IPv4 (`traceroute -4 -n mt_h4`) mais pas en IPv6.
2. Activez IPv6 dans IS-IS sur les quatre routeurs, sur toutes les interfaces qui ont IPv6 (y
   compris les interfaces de bouclage et les réseaux des hôtes). Regardez les routes IPv6 (`show
   isis route`, `ip -6 route`) de chaque routeur vers `mt_lan4`, puis essayez `ping` et
   `traceroute -n` de `mt_h1` vers l'adresse IPv6 de `mt_h4`. Expliquez ce que vous voyez.
3. Passez les quatre routeurs en **multi-topologie** IPv6, puis regardez à nouveau les routes
   IPv6 et IPv4, `show isis topology`, et le trafic entre les hôtes.
""").format(m34=MT_L34_METRIC)
            + hint(tr("""
**Indice 1.** La ligne à ajouter sur chaque interface est à la fin de la section @@ref:ipv6@@ ; l'effet d'un lien sans
IPv6 et la ligne de la multi-topologie sont dans la section @@ref:topology@@. Les commandes `show` sont
dans le tableau de la section @@ref:reminder@@.
"""))
            + hint(tr("""
**Indice 2.**

- `mt_h4` a deux adresses, et `traceroute -n mt_h4` prend celle d'IPv6 : `-4` et `-6` choisissent la
  famille.
- N'oubliez ni `lo` ni l'interface du réseau de l'hôte : un préfixe n'est annoncé que si son interface a
  IPv6 dans IS-IS. Sur `mt_l14` (`eth2` de `mt_r1` et de `mt_r4`), il n'y a rien à faire.
- Faites les essais de l'étape 2 (et ses réponses dans la question suivante) **avant** l'étape 3 : la
  multi-topologie change ce que vous devez observer. Laissez une trentaine de secondes à IS-IS après
  chaque étape.
- La multi-topologie se met sur les **quatre** routeurs : un routeur seul à l'avoir n'a plus aucune
  route IPv6 d'IS-IS. À la fin, dans `ip -6 route` de `mt_r2`, la route vers `mt_lan4` a changé
  d'interface.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur chacun des quatre routeurs, dans `vtysh`, après `configure terminal` :

```
interface eth0
 ipv6 router isis {name}
exit
interface eth1
 ipv6 router isis {name}
exit
interface lo
 ipv6 router isis {name}
exit
```

puis `end` et `write`. Une trentaine de secondes après, sur `mt_h1` :

```
ping -6 -c 3 mt_h4
traceroute -6 -n -m 10 mt_h4
```

Ensuite, sur les quatre routeurs, de la même façon :

```
router isis {name}
 topology ipv6-unicast
exit
```

puis `end` et `write` ; attendez une trentaine de secondes et recommencez les essais de `mt_h1`.
""").format(name=ISIS_NAME), level=3)
            + instructor(_by_language(tr("""
**Solution.** D'abord IPv6 dans IS-IS :

{ipv6}

puis la multi-topologie, sur les quatre routeurs :

{topology}

En topologie unique, `mt_r2` calcule sur un graphe qui contient `mt_l14` : son meilleur chemin vers
`mt_lan4` passe par `mt_r1` puis `mt_l14` (coût 30, contre 40 par `mt_r3`). Mais `mt_r1` ne peut pas
envoyer d'IPv6 sur `mt_l14` (son voisin n'y a pas d'adresse IPv6) : il passe par `mt_r2`. Les paquets
IPv6 tournent entre `mt_r1` et `mt_r2` jusqu'à épuisement de leur *hop limit* (`traceroute` le
montre). En multi-topologie, `mt_l14` n'existe pas dans le graphe IPv6 : `mt_r2` passe par
`mt_r3`, et IPv4 garde le lien direct.

Évaluation : `mt_ipv6_ifaces` (8 : 2 par routeur, IPv6 dans IS-IS sur ses interfaces IPv6),
`mt_prefixes` (4 : routes IPv6 d'IS-IS de `mt_r1` vers `mt_lan4` et `mt_r4-lo`, de `mt_r4` vers
`mt_lan1`), `mt_topology` (4 : un point par routeur), `mt_r2_path` (4 : route IPv6 de `mt_r2` vers
`mt_lan4` par `mt_r3` seulement), `mt_r2_lo` (2 : de même vers `mt_r4-lo`), `mt_ipv4_kept` (2 : IPv4
de `mt_r1` vers `mt_lan4` toujours par `mt_l14`, compté avec la multi-topologie de `mt_r1`),
`mt_ping6` (4).
"""), ipv6=_vtysh_text(ns.solution_ipv6()), topology=_vtysh_text(ns.solution_topology()))),
        )
        cheat_mt = {'nlpid': '0x8e', 'mt_id': '2', 'tlv_st': '236', 'tlv_mt': '237', 'single': 'loop',
                    'nexthop': 'link_local'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site mt"),
            hash="e24a682ac46a6a68",
            description=tr("""
- NLPID qui annonce IPv6 dans le TLV 129 (en hexadécimal) : @@{nlpid:[0-9a-fA-Fx]+}@@
- identifiant de la topologie IPv6 unicast (MT ID) : @@{mt_id:[0-9]+}@@
- TLV des préfixes IPv6 en topologie unique : @@{tlv_st:[0-9]+}@@  et en multi-topologie :
  @@{tlv_mt:[0-9]+}@@
- en topologie unique, les paquets IPv6 de `mt_h1` vers `mt_h4` :
  @@{single:>tournent entre mt_r1 et mt_r2>>>loop|passent par mt_l14>>>l14|passent par mt_r3>>>r3|sont jetés par mt_h4>>>dropped}@@
- prochain saut des routes IPv6 d'IS-IS :
  @@{nexthop:>l'adresse lien-local du voisin>>>link_local|l'adresse globale du voisin>>>global|l'adresse IPv4 du voisin>>>ipv4}@@
""")
            + hint(tr("""
**Indice 1.** Le NLPID et le TLV des préfixes IPv6 en topologie unique sont dans le tableau de la section @@ref:ipv6@@ ;
le MT ID et le TLV des préfixes en multi-topologie, dans la section @@ref:topology@@. Le chemin des
paquets se lit dans le `traceroute` de l'étape 2 de la question précédente, et le prochain saut après
`via` dans `ip -6 route`.
"""))
            + hint(tr("""
**Indice 2.**

- Il y a deux tableaux de TLV : ne confondez pas, en multi-topologie, le TLV des **voisins** et celui des
  **préfixes**.
- Le `traceroute` doit être fait en topologie unique, donc avant `topology ipv6-unicast`. Cherchez
  chaque adresse qu'il affiche dans le plan d'adressage : à quel routeur est-elle ?
- Pour le prochain saut, comparez l'adresse qui suit `via` aux préfixes du plan d'adressage : est-elle
  dans l'un d'eux ?
"""), level=2)
            + hint(tr("""
**Indice 3.** Les numéros se voient aussi dans les paquets. Lancez cette capture sur `mt_r2` **avant** de configurer
`mt_r1`, puis gardez-la pendant les étapes 2 et 3 :

```
tcpdump -nvi eth0 isis
```

- la ligne `NLPID(s)` de chaque IIH (`p2p IIH`) donne le code de chaque protocole ;
- dans les LSP (`L2 LSP`), chaque TLV est affiché avec son numéro après `#` : lisez celui de la ligne
  *IPv6 reachability* après l'étape 2, celui de *Multi-Topology IP6 Reachability* après l'étape 3 (le
  MT ID est entre parenthèses à la ligne suivante, en hexadécimal).

Le prochain saut, sur `mt_r1` :

```
ip -6 route show proto isis
```
"""), level=3)
            + instructor(tr("""
**Solution.** **`0x8E`** ; MT ID **2** ; TLV **236** et **237** ; ils **tournent entre `mt_r1` et
`mt_r2`** ; **l'adresse lien-local du voisin**.

Évaluation : `mt_q_nlpid`, `mt_q_mt_id`, `mt_q_tlv_st`, `mt_q_tlv_mt` (1 chacun) et, pour l'enseignant
seulement, `mt_q_single`, `mt_q_nexthop` (1 chacun).
""")),
            cheat_answers={"final": cheat_mt, "solve_mt": cheat_mt},
        )
        v6_ok = []
        for r in mt:
            wanted = [n for n in ROUTER_IFACES[r] if n in MT_IPV6_NETS]
            interfaces = mt_cfg[r].get('interfaces') or {}
            v6_ok.append(all(isis_if(mt_cfg[r], r, n).get('ipv6') == ISIS_NAME for n in wanted)
                         and ((interfaces.get('lo') or {}).get('isis') or {}).get('ipv6') == ISIS_NAME)
        self.add_grade_element(
            title=no_tr("mt_ipv6_ifaces"), max_grade=8, grade_part=part1, grade=2 * sum(v6_ok),
            description=tr("IPv6 dans IS-IS sur les interfaces IPv6"),
        )
        prefixes = [isis_route(mt_k6['mt_r1'], ns.net6('mt_lan4')), isis_route(mt_k6['mt_r1'], f"{ns.lo6('mt_r4')}/128"),
                    isis_route(mt_k6['mt_r4'], ns.net6('mt_lan1'))]
        self.add_grade_element(
            title=no_tr("mt_prefixes"), max_grade=4, grade_part=part1,
            grade=2 * int(bool(prefixes[0]) and bool(prefixes[1])) + 2 * int(bool(prefixes[2])),
            description=tr("préfixes IPv6 appris par IS-IS"),
        )
        topology = [ns_cfg['router_isis']['present'] and 'ipv6-unicast' in ns_cfg['router_isis']['topologies']
                    for ns_cfg in (mt_cfg[r] for r in mt)]
        self.add_grade_element(
            title=no_tr("mt_topology"), max_grade=4, grade_part=part1, grade=sum(topology),
            description=tr("multi-topologie IPv6 sur les quatre routeurs"),
        )
        towards_r3 = [iface('mt_r2', 'mt_l23')]
        self.add_grade_element(
            title=no_tr("mt_r2_path"), max_grade=4, grade_part=part1,
            grade=4 * int(devices(mt_k6['mt_r2'], ns.net6('mt_lan4')) == towards_r3),
            description=tr("IPv6 de mt_r2 vers mt_lan4 par mt_r3"),
        )
        self.add_grade_element(
            title=no_tr("mt_r2_lo"), max_grade=2, grade_part=part1,
            grade=2 * int(devices(mt_k6['mt_r2'], f"{ns.lo6('mt_r4')}/128") == towards_r3),
            description=tr("IPv6 de mt_r2 vers mt_r4-lo par mt_r3"),
        )
        self.add_grade_element(
            title=no_tr("mt_ipv4_kept"), max_grade=2, grade_part=part1,
            grade=2 * int(topology[0] and gateways(mt_k4, net('mt_lan4')) == [str(addr('mt_r4', 'mt_l14'))]),
            description=tr("IPv4 garde le lien mt_l14"),
        )
        self.add_grade_element(
            title=no_tr("mt_ping6"), max_grade=4, grade_part=part1, grade=4 * int(all(mt_ping)),
            description=tr("mt_h1 et mt_h4 se joignent en IPv6"),
        )
        for key, points, label, ok in (
                ('nlpid', 1, tr("NLPID d'IPv6"), _nlpid(q1.get('nlpid')) == 0x8e),
                ('mt_id', 1, tr("MT ID d'IPv6"), _int(q1.get('mt_id')) == 2),
                ('tlv_st', 1, tr("TLV des préfixes IPv6"), _int(q1.get('tlv_st')) == 236),
                ('tlv_mt', 1, tr("TLV des préfixes IPv6 en multi-topologie"), _int(q1.get('tlv_mt')) == 237)):
            self.add_grade_element(title=no_tr(f"mt_q_{key}"), max_grade=points, grade_part=part1,
                                   grade=points * int(ok), description=label)
        self.add_grade_element(
            title=no_tr("mt_q_single"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('single')) == 'loop'), description=tr("effet de la topologie unique"),
        )
        self.add_grade_element(
            title=no_tr("mt_q_nexthop"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('nexthop')) == 'link_local'), description=tr("prochain saut IPv6"),
        )

        # =====================================================================
        # Part 2 — segment routing (sr)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("sr"), tr("Partie 2 — segment routing (site sr)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Le segment routing avec IS-IS"),
            hash="8c6b68e545c2c864",
            description=tr("""
Les routeurs `sr_r1`, `sr_r2`, `sr_r3` et `sr_r4` forment une ligne (liens `sr_l12`, `sr_l23`,
`sr_l34`). IS-IS fonctionne et MPLS est activé dans les noyaux ; il n'y a pas de LDP (sections
@@ref:sr@@ et @@ref:mpls-linux@@).

1. Activez le segment routing dans IS-IS sur les quatre routeurs, avec le SRGB et l'index de
   prefix-SID donnés dans l'organisation du TP (`sr_r3` n'a pas le même SRGB que les autres).
2. Observez `show isis segment-routing node`, `show isis database detail`, `show mpls table`,
   `ip -f mpls route` et `ip route` sur chaque routeur. Calculez les labels utilisés de `sr_r1`
   vers `sr_r4`, lien par lien, et comparez.
3. `sr_r4` veut recevoir avec leur label les paquets qui lui sont destinés : annoncez son
   prefix-SID **sans PHP**. Qu'est-ce qui change sur `sr_r3` ?
4. Depuis `sr_r1`, faites un `ping` de l'interface de bouclage de `sr_r4` **depuis sa propre
   interface de bouclage** (`ping -I {lo1} {lo4}`) et regardez les labels sur chaque lien
   (`tcpdump -nei eth0 mpls`).
""").format(lo1=lo('sr_r1'), lo4=lo('sr_r4'))
            + hint(tr("""
**Indice 1.** Le bloc `segment-routing` de `router isis`, le PHP et le calcul des labels sont dans la section
@@ref:sr@@ ; la lecture de `ip -f mpls route`, dans la section @@ref:mpls-linux@@. Le SRGB et l'index de
chaque routeur sont dans « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Chaque routeur annonce **sa propre** adresse de bouclage, en `/32`, avec son **index** et non un label :
  `SID index … falls outside local SRGB range` veut dire que le nombre tapé est trop grand pour un index.
- Sans la ligne `global-block`, FRR prend son SRGB par défaut sans rien dire : comparez la colonne `SRGB`
  de `show isis segment-routing node`, où les quatre routeurs doivent apparaître.
- C'est le routeur qui **annonce** le prefix-SID qui refuse le PHP : `no-php-flag` se met à la fin de la
  ligne `segment-routing prefix` de `sr_r4`, que l'on retape en entier. L'effet se voit sur `sr_r3`.
- Un SID met jusqu'à 30 s à être annoncé : attendez avant de lire les tables.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `sr_r1` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo1}/32 index {i1}
exit
```

sur `sr_r2` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo2}/32 index {i2}
exit
```

sur `sr_r3` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base3} {top3}
 segment-routing prefix {lo3}/32 index {i3}
exit
```

et sur `sr_r4` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo4}/32 index {i4} no-php-flag
exit
```

puis `end` et `write` sur chacun. Une trentaine de secondes après, lancez `tcpdump -nei eth0 mpls` sur
`sr_r2`, `sr_r3` et `sr_r4`, et sur `sr_r1` :

```
ping -c 5 -I {lo1} {lo4}
```
""").format(name=ISIS_NAME, base=d.sr_srgb, top=d.sr_srgb + SRGB_SIZE - 1, base3=d.sr_srgb_r3,
                  top3=d.sr_srgb_r3 + SRGB_SIZE - 1, i1=i1, i2=i2, i3=i3, i4=i4, lo1=lo('sr_r1'),
                  lo2=lo('sr_r2'), lo3=lo('sr_r3'), lo4=lo('sr_r4')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Le label se calcule avec le SRGB du routeur **suivant** : `sr_r1` impose {srgb} + {i4} = **{l_r1}**
pour joindre `sr_r4` ; `sr_r2` l'échange contre {srgb3} + {i4} = **{l_r2}** (le SRGB de `sr_r3`) ;
sans PHP, `sr_r3` l'échange contre {srgb} + {i4} = **{l_r1}** (le SRGB de `sr_r4`), que `sr_r4`
retire (`dev lo`). Avec le PHP, `sr_r3` retirait le label.

Évaluation : `sr_enabled` (4 : un point par routeur), `sr_srgb` (4 : un point par routeur),
`sr_index` (4 : un point par prefix-SID), `sr_r2_swap` (3 : l'échange de `sr_r2`), `sr_no_php` (3 :
l'échange de `sr_r3` (2), le retrait par `sr_r4` (1)), `sr_r1_push` (4 : la route de `sr_r1` vers
`sr_r4`), `sr_ping` (4 : ping entre les interfaces de bouclage, avec des paquets étiquetés reçus par
`sr_r2` et `sr_r3`).
"""), solution=_vtysh_text(ns.solution_sr()), srgb=d.sr_srgb, srgb3=d.sr_srgb_r3, i4=i4,
            l_r1=d.sr_srgb + i4, l_r2=d.sr_srgb_r3 + i4)),
        )
        cheat_sr = {'push4': str(d.sr_srgb + i4), 'label_l23': str(d.sr_srgb_r3 + i4), 'label_l34': str(d.sr_srgb + i4),
                    'push3': str(d.sr_srgb + i3), 'capability': '242', 'subtlv': '3', 'no_php': 'last_pops'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Les labels du segment routing"),
            hash="d28f3fb8220d4cdd",
            description=tr("""
Calculez-les avant de les observer :

- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r4` : @@{push4:[0-9]+}@@
- label de ces paquets sur le lien `sr_l23` (de `sr_r2` vers `sr_r3`) : @@{label_l23:[0-9]+}@@
- label de ces paquets sur le lien `sr_l34`, une fois le PHP refusé par `sr_r4` :
  @@{label_l34:[0-9]+}@@
- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r3` : @@{push3:[0-9]+}@@
- TLV dans lequel un routeur annonce son SRGB : @@{capability:[0-9]+}@@  et sous-TLV qui porte un
  prefix-SID : @@{subtlv:[0-9]+}@@
- sans PHP :
  @@{no_php:>le dernier routeur reçoit un label et le retire>>>last_pops|l'avant-dernier routeur retire le label>>>penultimate_pops|le premier routeur n'impose plus de label>>>no_push|le label 3 circule jusqu'au dernier routeur>>>implicit_null}@@
""")
            + hint(tr("""
**Indice 1.** Le calcul d'un label, les deux numéros de TLV et le PHP sont dans la section @@ref:sr@@ ; les SRGB et les
index, dans « Organisation du TP ». Une fois la question précédente faite, les labels se vérifient dans
`ip route` sur `sr_r1` et dans `ip -f mpls route` sur `sr_r2` et `sr_r3`.
"""))
            + hint(tr("""
**Indice 2.**

- Sur chaque lien, prenez le **début** du SRGB du routeur qui **reçoit** le paquet, et ajoutez l'index du
  routeur de **destination** (celui dont on vise l'interface de bouclage).
- `sr_r3` n'a pas le même SRGB que les autres : le label change donc en chemin, alors que l'index reste
  le même.
- Pour la dernière ligne, regardez dans `ip -f mpls route` de `sr_r3` et de `sr_r4` l'entrée des paquets
  vers `sr_r4`, avant puis après `no-php-flag`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sr_r1`, le label imposé est le nombre qui suit `encap mpls` (vers `sr_r4`, puis vers `sr_r3`) :

```
ip route show {lo4}
ip route show {lo3}
```

Sur `sr_r2`, puis sur `sr_r3` :

```
ip -f mpls route
```

Cherchez sur `sr_r2` la ligne qui commence par le label imposé par `sr_r1` : le nombre après `as to` est
le label sur `sr_l23`. Sur `sr_r3`, la ligne qui commence par ce dernier donne de la même façon le label
sur `sr_l34`.
""").format(lo3=lo('sr_r3'), lo4=lo('sr_r4')), level=3)
            + instructor(tr("""
**Solution.** **{push4}**, **{label_l23}**, **{label_l34}**, **{push3}** (voir la question
précédente) ; TLV **242** (*Router Capability*), sous-TLV **3** ; **le dernier routeur reçoit un label et
le retire**.

Évaluation : `sr_q_push4`, `sr_q_label_l23`, `sr_q_label_l34`, `sr_q_push3`, `sr_q_capability`,
`sr_q_subtlv` (1 chacun) et, pour l'enseignant seulement, `sr_q_no_php` (1).
""").format(**cheat_sr)),
            cheat_answers={"final": cheat_sr, "solve_sr": cheat_sr},
        )
        sr_isis = {r: sr_cfg[r]['router_isis'] for r in sr}
        self.add_grade_element(
            title=no_tr("sr_enabled"), max_grade=4, grade_part=part2,
            grade=sum(int(sr_isis[r]['segment_routing']['enabled']) for r in sr),
            description=tr("segment routing actif sur les quatre routeurs"),
        )
        self.add_grade_element(
            title=no_tr("sr_srgb"), max_grade=4, grade_part=part2,
            grade=sum(int(isis_srgb(sr_isis[r]) == (d.sr_base(r), d.sr_base(r) + SRGB_SIZE - 1)) for r in sr),
            description=tr("SRGB donnés"),
        )
        index_ok = [((sr_isis[r]['segment_routing']['prefixes'] or {}).get(f"{lo(r)}/32") or {}).get('index')
                    == d.sr_index(r) for r in sr]
        self.add_grade_element(
            title=no_tr("sr_index"), max_grade=4, grade_part=part2, grade=sum(index_ok),
            description=tr("prefix-SID des interfaces de bouclage"),
        )
        self.add_grade_element(
            title=no_tr("sr_r2_swap"), max_grade=3, grade_part=part2,
            grade=3 * int(mpls_route_is_swap(sr_ilm['sr_r2'], d.sr_srgb + i4, [d.sr_srgb_r3 + i4], addr('sr_r3', 'sr_l23'))),
            description=tr("sr_r2 : échange vers le SRGB de sr_r3"),
        )
        self.add_grade_element(
            title=no_tr("sr_no_php"), max_grade=3, grade_part=part2,
            grade=2 * int(mpls_route_is_swap(sr_ilm['sr_r3'], d.sr_srgb_r3 + i4, [d.sr_srgb + i4], addr('sr_r4', 'sr_l34')))
            + int(mpls_route_is_pop(sr_ilm['sr_r4'], d.sr_srgb + i4, dev='lo')),
            description=tr("pas de PHP pour sr_r4"),
        )
        self.add_grade_element(
            title=no_tr("sr_r1_push"), max_grade=4, grade_part=part2,
            grade=4 * int(_route_via(sr_k, f"{lo('sr_r4')}/32", [d.sr_srgb + i4], addr('sr_r2', 'sr_l12'))),
            description=tr("sr_r1 : label imposé vers sr_r4"),
        )
        self.add_grade_element(
            title=no_tr("sr_ping"), max_grade=4, grade_part=part2,
            grade=4 * int(sr_ping and all(v >= 5 for v in sr_delta.values())),
            description=tr("ping étiqueté entre les interfaces de bouclage"),
        )
        for key in ('push4', 'label_l23', 'label_l34', 'push3', 'capability', 'subtlv'):
            self.add_grade_element(
                title=no_tr(f"sr_q_{key}"), max_grade=1, grade_part=part2,
                grade=int(_int(q2.get(key)) == int(cheat_sr[key])), description=tr("valeur du segment routing"),
            )
        self.add_grade_element(
            title=no_tr("sr_q_no_php"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q2.get('no_php')) == cheat_sr['no_php']), description=tr("effet du drapeau no-PHP"),
        )

        # =====================================================================
        # Part 3 — BFD (bfd)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("bfd"), tr("Partie 3 — BFD (site bfd)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Détecter les pannes avec BFD"),
            hash="abd70fd56495b623",
            description=tr("""
Les routeurs `bfd_r1`, `bfd_r2`, `bfd_r3` et `bfd_r4` forment un carré ; l'hôte `bfd_h1` est derrière
`bfd_r1`, l'hôte `bfd_h4` derrière `bfd_r4`. Le lien `bfd_l12` entre `bfd_r1` et `bfd_r2` passe par
`bfd_sw`, un pont de l'opérateur (sans terminal) : quand il tombe en panne, les interfaces des
routeurs restent actives. Les métriques ({backup} sur `bfd_l13` et `bfd_l34`) font passer le trafic
par `bfd_l12` et `bfd_r2` ; le chemin par `bfd_r3` sert de secours. Les quatre routeurs régénèrent
leurs LSP sans attendre : `lsp-gen-interval 1` est déjà configuré (section @@ref:detection@@).

1. Lancez `ping -i 0.2 bfd_h4` depuis `bfd_h1`, puis une évaluation : elle coupe `bfd_sw` pendant
   {cut} s. Combien de temps le trafic est-il interrompu ? Regardez `show isis neighbor` sur `bfd_r1`
   pendant la coupure : l'adjacence avec `bfd_r2` tombe-t-elle ?
2. Sur `bfd_r1` et `bfd_r2`, créez le profil BFD **`{profile}`** (réception et émission toutes les
   **{interval} ms**, multiplicateur **{mult}**) et protégez avec lui l'adjacence IS-IS du lien
   `bfd_l12` (section @@ref:bfd@@). Vérifiez la session (`show bfd peers`) et `show isis neighbor
   detail`, puis recommencez la mesure.
3. Pour comparer, réglez les temporisateurs d'IS-IS du lien `bfd_l34`, à ses deux extrémités : un
   IIH par seconde, multiplicateur 3. Regardez le temps restant affiché par `show isis neighbor`
   sur `bfd_r3`.
""").format(backup=BFD_BACKUP_METRIC, cut=CUT_SECONDS, profile=BFD_PROFILE, interval=d.bfd_interval,
            mult=d.bfd_multiplier)
            + hint(tr("""
**Indice 1.** Le profil BFD, les deux lignes `isis bfd` de l'interface et les commandes de contrôle sont à la fin de la
section @@ref:bfd@@ ; les temporisateurs des IIH et la différence entre une coupure franche et une panne
silencieuse, dans la section @@ref:detection@@.
"""))
            + hint(tr("""
**Indice 2.**

- Faites la mesure de l'étape 1 **avant** de configurer BFD : la question suivante demande sa durée.
- Le lien `bfd_l12` n'a pas le même nom d'interface des deux côtés : `eth1` sur `bfd_r1`, `eth0` sur
  `bfd_r2`.
- Tant qu'un seul routeur demande BFD, `show bfd peers` indique `Status: down`, et l'adjacence IS-IS reste
  `Up`.
- `isis bfd profile` accepte un nom de profil qui n'existe pas (attention aux majuscules) : la session
  s'établit alors avec les valeurs par défaut. Lisez les intervalles et le multiplicateur dans
  `Local timers` **et** `Remote timers`.
- Les temporisateurs des IIH s'appliquent à l'émission : ce que `bfd_r3` affiche dépend du réglage de
  `bfd_r4`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` **et** sur `bfd_r2` :

```
bfd
 profile {profile}
  detect-multiplier {mult}
  receive-interval {interval}
  transmit-interval {interval}
 exit
exit
```

puis sur `bfd_r1` :

```
interface {if1}
 isis bfd
 isis bfd profile {profile}
exit
```

et sur `bfd_r2` :

```
interface {if2}
 isis bfd
 isis bfd profile {profile}
exit
```

Pour l'étape 3, sur `bfd_r3` :

```
interface {if3}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

et sur `bfd_r4` :

```
interface {if4}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

Terminez chaque fois par `end` et `write`.
""").format(profile=BFD_PROFILE, interval=d.bfd_interval, mult=d.bfd_multiplier, if1=iface('bfd_r1',
                  'bfd_l12'), if2=iface('bfd_r2', 'bfd_l12'), if3=iface('bfd_r3', 'bfd_l34'),
                  if4=iface('bfd_r4', 'bfd_l34')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *holding time* (30 s) : l'adjacence ne tombe
pas et le trafic est perdu pendant toute la coupure. Avec BFD, la session tombe au bout de
{mult} × {interval} = {detection} ms, IS-IS retire l'adjacence et le trafic passe par `bfd_r3` en moins
d'une seconde ; il revient par `bfd_r2` quand l'adjacence se reforme, après la coupure.

Évaluation : `bfd_profile` (2 : le profil de chaque routeur), `bfd_isis` (2 : `isis bfd` sur chaque
interface), `bfd_up` (4 : la session vue de chaque côté), `bfd_timers` (4 : intervalles et
multiplicateur négociés, de chaque côté), `bfd_isis_neighbor` (2 : BFD actif sur l'adjacence vue par
`bfd_r1`), `bfd_failover` (8 : coupure mesurée de moins de {max_outage:g} s, comptée avec la session
BFD), `bfd_hello` (4 : temporisateurs de `bfd_l34`, 2 par extrémité).
"""), solution=_vtysh_text(ns.solution_bfd()), cut=CUT_SECONDS, mult=d.bfd_multiplier,
            interval=d.bfd_interval, detection=detection, max_outage=MAX_OUTAGE)),
        )
        cheat_bfd = {'port': '3784', 'detection': str(detection), 'hold': '30', 'outage': str(CUT_SECONDS),
                     'fast_hold': '3', 'interface': 'up', 'path': 'r3'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site bfd"),
            hash="2c4b7b65818d3ac1",
            description=tr("""
- port UDP des paquets de contrôle BFD : @@{{port:[0-9]+}}@@
- temps de détection d'une panne par la session BFD de `bfd_r1`, en millisecondes :
  @@{{detection:[0-9]+}}@@
- *holding time* par défaut d'une adjacence IS-IS dans FRR, en secondes : @@{{hold:[0-9]+}}@@
- durée de l'interruption du trafic, en secondes, quand `bfd_sw` est coupé pendant {cut} s, sans
  BFD : @@{{outage:[0-9]+}}@@
- temps restant maximal de l'adjacence avec `bfd_r4` affiché par `bfd_r3`, une fois les
  temporisateurs de `bfd_l34` réglés : @@{{fast_hold:[0-9]+}}@@
- pendant la coupure du pont, l'interface `eth1` de `bfd_r1` est :
  @@{{interface:>active (up)>>>up|inactive (down)>>>down|sans adresse>>>no_address}}@@
- pendant la coupure, avec BFD, le trafic de `bfd_h1` vers `bfd_h4` passe par :
  @@{{path:>bfd_r3>>>r3|bfd_r2>>>r2|nulle part>>>nowhere}}@@
""").format(cut=CUT_SECONDS)
            + hint(tr("""
**Indice 1.** Le port de BFD et la formule du temps de détection sont dans la section @@ref:bfd@@ ; le *holding time*
par défaut et l'état de l'interface pendant une panne silencieuse, dans la section @@ref:detection@@. La
durée de l'interruption se mesure avec le `ping` de l'étape 1, le temps restant se lit dans la colonne
`Holdtime` de `show isis neighbor` sur `bfd_r3`, et le chemin de secours est décrit dans la question
précédente.
"""))
            + hint(tr("""
**Indice 2.**

- Le temps de détection se calcule avec les valeurs de **votre** profil, celles que `show bfd peers`
  affiche sur `bfd_r1`, et non avec celles de l'exemple du cours.
- Avec `ping -i 0.2`, chaque `icmp_seq` qui manque vaut 0,2 s. Comparez aussi la durée de la coupure au
  *holding time* : sans BFD, l'adjacence a-t-elle le temps de tomber ?
- `Holdtime` diminue entre deux IIH : relancez `show isis neighbor` plusieurs fois et gardez la plus
  grande valeur, une fois les **deux** extrémités de `bfd_l34` réglées.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `bfd_r1`, une fois la session établie, le port de destination des paquets (le nombre après la seconde
adresse) :

```
tcpdump -c 5 -ni {if1} udp
```

Toujours sur `bfd_r1`, multipliez `Detect-multiplier` par `Receive interval`, dans `Local timers` :

```
vtysh -c 'show bfd peers'
```

Pendant qu'une évaluation coupe le pont, sur `bfd_r1` puis sur `bfd_h1` :

```
ip link show {if1}
```

```
traceroute -n -q 1 -w 1 bfd_h4
```

L'interruption sans BFD : le nombre d'`icmp_seq` absents, multiplié par 0,2 s et arrondi à la seconde.
""").format(if1=iface('bfd_r1', 'bfd_l12')), level=3)
            + instructor(tr("""
**Solution.** **3784** ; **{detection}** ms ({mult} × {interval}) ; **30** s ; **{cut}** s (toute
la coupure : l'adjacence ne tombe pas) ; **3** s ; **active (up)** ; **`bfd_r3`**.

Évaluation : `bfd_q_port`, `bfd_q_detection`, `bfd_q_hold`, `bfd_q_outage`, `bfd_q_fast_hold` (1
chacun) et, pour l'enseignant seulement, `bfd_q_interface`, `bfd_q_path` (1 chacun).
""").format(detection=detection, mult=d.bfd_multiplier, interval=d.bfd_interval, cut=CUT_SECONDS)),
            cheat_answers={"final": cheat_bfd, "solve_bfd": cheat_bfd},
        )

        def profile_ok(router: str) -> bool:
            cfg = bfd_cfg[router]
            name = isis_if(cfg, router, 'bfd_l12').get('bfd_profile')
            profile = cfg['bfd']['profiles'].get(name) if name else None
            return (profile is not None and bfd_profile_value(profile, 'receive_interval') == d.bfd_interval
                    and bfd_profile_value(profile, 'transmit_interval') == d.bfd_interval
                    and bfd_profile_value(profile, 'detect_multiplier') == d.bfd_multiplier)

        def session(router: str, peer: str) -> Dict:
            s = bfd_peers[router].get(str(addr(peer, 'bfd_l12'))) or {}
            return s if s.get('up') and s.get('interface') == iface(router, 'bfd_l12') else {}

        def timers_ok(s: Dict) -> bool:
            return bool(s) and (s.get('receive_interval'), s.get('transmit_interval'), s.get('detect_multiplier')) \
                == (d.bfd_interval, d.bfd_interval, d.bfd_multiplier)

        sessions = {'bfd_r1': session('bfd_r1', 'bfd_r2'), 'bfd_r2': session('bfd_r2', 'bfd_r1')}
        self.add_grade_element(
            title=no_tr("bfd_profile"), max_grade=2, grade_part=part3,
            grade=sum(int(profile_ok(r)) for r in ('bfd_r1', 'bfd_r2')), description=tr("profil BFD"),
        )
        self.add_grade_element(
            title=no_tr("bfd_isis"), max_grade=2, grade_part=part3,
            grade=sum(int(bool(isis_if(bfd_cfg[r], r, 'bfd_l12').get('bfd'))) for r in ('bfd_r1', 'bfd_r2')),
            description=tr("BFD demandé par IS-IS sur bfd_l12"),
        )
        self.add_grade_element(
            title=no_tr("bfd_up"), max_grade=4, grade_part=part3, grade=2 * sum(bool(s) for s in sessions.values()),
            description=tr("session BFD établie"),
        )
        self.add_grade_element(
            title=no_tr("bfd_timers"), max_grade=4, grade_part=part3,
            grade=2 * sum(int(timers_ok(s)) for s in sessions.values()), description=tr("temporisateurs BFD"),
        )
        bfd_neighbor = [n for n in bfd_nb if n['name'] in names('bfd_r2') and n['interface'] == iface('bfd_r1', 'bfd_l12')]
        self.add_grade_element(
            title=no_tr("bfd_isis_neighbor"), max_grade=2, grade_part=part3,
            grade=2 * int(any(n.get('bfd') == 'Up' and n.get('up') for n in bfd_neighbor)),
            description=tr("IS-IS client de la session BFD"),
        )
        replies, outage = _ping_outage(ping_out)
        failover = bool(sessions['bfd_r1']) and replies >= PING_COUNT // 2 and outage is not None \
            and outage < MAX_OUTAGE
        self.add_grade_element(
            title=no_tr("bfd_failover"), max_grade=8, grade_part=part3, grade=8 * int(failover),
            description=tr("trafic rétabli en moins de 3 s après une panne silencieuse"),
        )
        hello = [((bfd_if[r].get(iface(r, 'bfd_l34')) or {}).get('levels', {}).get(2) or {}) for r in ('bfd_r3', 'bfd_r4')]
        self.add_grade_element(
            title=no_tr("bfd_hello"), max_grade=4, grade_part=part3,
            grade=2 * sum(int(h.get('hello_interval') == 1 and h.get('hello_multiplier') == 3) for h in hello),
            description=tr("temporisateurs d'IS-IS de bfd_l34"),
        )
        for key, value in (('port', 3784), ('detection', detection), ('hold', 30), ('outage', CUT_SECONDS),
                           ('fast_hold', 3)):
            self.add_grade_element(
                title=no_tr(f"bfd_q_{key}"), max_grade=1, grade_part=part3, grade=int(_int(q3.get(key)) == value),
                description=tr("valeur de BFD ou d'IS-IS"),
            )
        self.add_grade_element(
            title=no_tr("bfd_q_interface"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('interface')) == 'up'), description=tr("état de l'interface pendant la panne"),
        )
        self.add_grade_element(
            title=no_tr("bfd_q_path"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('path')) == 'r3'), description=tr("chemin de secours"),
        )

        # =====================================================================
        # Bonus — TI-LFA (tl)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("tilfa"), tr("Bonus — TI-LFA (site tl)"))
        r3 = f"{lo('tl_r3')}/32"
        metrics = ", ".join(f"`{n}` {c}" for n, c in TL_METRICS.items())
        self.question_dummy(
            section=self.section(0),
            title=tr("Protection TI-LFA (bonus)"),
            hash="fad4de6865e82fa9",
            description=tr("""
Les routeurs `tl_r1`, `tl_r2`, `tl_r3` et `tl_r4` forment un carré (métriques IS-IS : {metrics}).
IS-IS et le segment routing y fonctionnent (SRGB par défaut, 16000 à 23999 ; l'index du prefix-SID
de `tl_rN` est N). Seul `tl_r1` a un terminal ; il joint `tl_r3` par `tl_r2` (section @@ref:tilfa@@).

1. Regardez la route de `tl_r1` vers l'interface de bouclage de `tl_r3` (`show ip route {r3}`).
2. Activez sur les deux interfaces de `tl_r1` la protection TI-LFA **de nœud** au niveau 2 : le
   secours doit éviter `tl_r2` tout entier.
3. Regardez à nouveau la route : par où passe le secours, avec quels labels ? `show isis
   fast-reroute summary` compte les destinations protégées.
""").format(metrics=metrics, r3=r3)
            + hint(tr("""
**Indice 1.** La ligne à mettre sur chaque interface, la différence entre protection de lien et protection de nœud et
les deux commandes de contrôle sont dans la section @@ref:tilfa@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le secours est la ligne qui commence par `b` sous la route, dans `show ip route {r3}` ; `ip route` ne
  le montre pas.
- La route vers `tl_r3` est la même avec la protection de lien seule : elle ne dit pas si
  `node-protection` est bien là. Vérifiez les deux interfaces dans `show running-config`.
- Avec la protection de nœud, les interfaces de bouclage de `tl_r2` et de `tl_r4` n'ont pas de secours :
  c'est normal, on ne peut pas éviter le routeur que l'on veut joindre.
""").format(r3=r3), level=2)
            + hint(tr("""
**Indice 3.** Sur `tl_r1`, dans `vtysh`, après `configure terminal` :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
exit
interface eth1
 isis fast-reroute ti-lfa level-2 node-protection
exit
```

puis `end` et `write`, et quelques secondes après `show ip route {r3}`.
""").format(r3=r3), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Le secours vers `{r3}` part vers `tl_r4` (`{eth}`) ; sa pile de labels se termine par le prefix-SID
de `tl_r3` (16003). Le calcul est fait d'avance : zebra garde le secours prêt sans l'installer dans le
noyau.

Évaluation (bonus) : `tl_backup` (3 : une route de secours vers `tl_r3`), `tl_node` (1 : protection
de nœud sur les deux interfaces), `tl_repair` (2 : secours par `tl_r4`, pile terminée par le
prefix-SID de `tl_r3`).
"""), solution=_vtysh_text(ns.solution_tilfa()), r3=r3, eth=iface('tl_r1', 'tl_l14'))),
        )
        backups = (tl_routes.get(r3) or {}).get('backups', [])
        node = all(isis_if(tl_cfg, 'tl_r1', n).get('fast_reroute', {}).get('level-2') == 'node'
                   for n in ROUTER_IFACES['tl_r1'])
        self.add_grade_element(
            title=no_tr("tl_backup"), max_grade=3, grade_part=part4, bonus=True, grade=3 * int(bool(backups)),
            description=tr("route de secours vers tl_r3"),
        )
        self.add_grade_element(
            title=no_tr("tl_node"), max_grade=1, grade_part=part4, bonus=True, grade=int(bool(backups) and node),
            description=tr("protection de nœud"),
        )
        self.add_grade_element(
            title=no_tr("tl_repair"), max_grade=2, grade_part=part4, bonus=True,
            grade=2 * int(any(b['interface'] == iface('tl_r1', 'tl_l14') and b['labels']
                              and b['labels'][-1] == TL_SRGB_BASE + router_number('tl_r3') for b in backups)),
            description=tr("secours par tl_r4 vers le prefix-SID de tl_r3"),
        )


_TRANSLATIONS = {'en': {
    "IS-IS : IPv6 multi-topologie, segment routing et BFD": "IS-IS: IPv6 multi-topology, segment routing and BFD",
    """
**Sommaire**
""": """
**Contents**
""",
    "Rappels sur IS-IS": "IS-IS reminders",
    """
IS-IS est un protocole de routage à état de liens : chaque routeur (*IS*) décrit ses voisins et ses
préfixes dans des **LSP** inondées à tout le domaine, et calcule ses routes avec l'algorithme SPF.
Il est transporté directement dans les trames Ethernet (pas dans IP) et ses PDU sont des listes de
**TLV** : une fonction nouvelle est un TLV de plus. Un routeur est identifié par son **NET**, par
exemple `49.0001.0100.0003.1002.00` : l'aire `49.0001`, le **system-id** `0100.0003.1002`, le
sélecteur `00`. Dans ce TP, tous les routeurs sont au niveau 2 d'une seule aire par site et les liens
entre routeurs sont point à point (`isis network point-to-point`).

```
router isis CORE
 net 49.0001.0100.0003.1002.00
 is-type level-2-only
interface eth1
 ip router isis CORE
 isis network point-to-point
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis neighbor [detail]` | les adjacences (avec l'état BFD dans `detail`) |
| `show isis interface [detail]` | les interfaces : métrique, temporisateurs |
| `show isis database [detail]` | les LSP et leur contenu (TLV) |
| `show isis route` | les routes IPv4 et IPv6 calculées par IS-IS |
| `show isis topology` | les arbres des plus courts chemins, par famille |
| `show ip route`, `show ipv6 route` | les routes de zebra, avec leurs labels |
""": """
IS-IS is a link-state routing protocol: each router (*IS*) describes its neighbours and its
prefixes in **LSPs** flooded to the whole domain, and computes its routes with the SPF algorithm.
It is carried directly in Ethernet frames (not in IP) and its PDUs are lists of **TLVs**: a new
feature is one more TLV. A router is identified by its **NET**, for example
`49.0001.0100.0003.1002.00`: the area `49.0001`, the **system-id** `0100.0003.1002`, the
selector `00`. In this lab, all the routers are at level 2 of a single area per site and the links
between routers are point-to-point (`isis network point-to-point`).

```
router isis CORE
 net 49.0001.0100.0003.1002.00
 is-type level-2-only
interface eth1
 ip router isis CORE
 isis network point-to-point
```

| command | what it shows |
|----------|-------------------|
| `show isis neighbor [detail]` | the adjacencies (with the BFD state in `detail`) |
| `show isis interface [detail]` | the interfaces: metric, timers |
| `show isis database [detail]` | the LSPs and their contents (TLVs) |
| `show isis route` | the IPv4 and IPv6 routes computed by IS-IS |
| `show isis topology` | the shortest-path trees, per family |
| `show ip route`, `show ipv6 route` | the routes of zebra, with their labels |
""",
    "IS-IS et IPv6": "IS-IS and IPv6",
    """
IPv6 n'a pas demandé de nouvelle version d'IS-IS (contrairement à OSPF, remplacé par OSPFv3 pour
IPv6) : quelques TLV de plus suffisent (RFC 5308).

| TLV | contenu |
|-----|---------|
| 129 | protocoles supportés : NLPID `0xCC` (IPv4) et `0x8E` (IPv6) |
| 232 | adresses IPv6 de l'interface (dans les IIH : l'adresse **lien-local**) |
| 236 | préfixes IPv6 (*IPv6 reachability*) |

- Les prochains sauts des routes IPv6 sont les adresses **lien-local** des voisins (`fe80::…`),
  apprises dans les IIH.
- Dans FRR, `ipv6 router isis NOM` sur chaque interface (à côté de `ip router isis NOM`) ; les
  routeurs doivent relayer IPv6 (`net.ipv6.conf.all.forwarding=1`, déjà fait).
- `show isis route` affiche les deux familles ; `ip -6 route` les routes IPv6 installées
  (`proto isis`).
""": """
IPv6 did not require a new version of IS-IS (unlike OSPF, replaced by OSPFv3 for IPv6): a few
more TLVs are enough (RFC 5308).

| TLV | contents |
|-----|---------|
| 129 | supported protocols: NLPID `0xCC` (IPv4) and `0x8E` (IPv6) |
| 232 | IPv6 addresses of the interface (in the IIHs: the **link-local** address) |
| 236 | IPv6 prefixes (*IPv6 reachability*) |

- The next hops of the IPv6 routes are the **link-local** addresses of the neighbours (`fe80::…`),
  learnt from the IIHs.
- In FRR, `ipv6 router isis NAME` on each interface (next to `ip router isis NAME`); the routers
  must forward IPv6 (`net.ipv6.conf.all.forwarding=1`, already done).
- `show isis route` shows both families; `ip -6 route` the installed IPv6 routes
  (`proto isis`).
""",
    "Topologie unique et multi-topologie": "Single topology and multi-topology",
    """
Par défaut IS-IS est en **topologie unique** (*single topology*) : un seul graphe sert au calcul
des routes IPv4 et IPv6. Cela suppose que **tous les liens** portent les deux protocoles. Si un lien
ne porte que IPv4, un routeur peut choisir pour IPv6 un chemin qui passe par ce lien : le routeur
suivant, qui ne peut pas l'emprunter, renvoie le paquet par ailleurs, parfois vers celui qui le lui
a envoyé — une **boucle** ou un **trou noir** pour IPv6, alors qu'un autre chemin, plus long,
aurait fonctionné.

La **multi-topologie** (MT, RFC 5120) donne à chaque famille son propre graphe et son propre calcul
SPF. Chaque topologie a un identifiant (MT ID) : 0 pour IPv4 unicast, **2 pour IPv6 unicast**. Les
TLV changent :

| TLV | contenu |
|-----|---------|
| 229 | topologies du routeur (dans les IIH et les LSP) |
| 222 | voisins IS d'une topologie (*MT IS reachability*) |
| 237 | préfixes IPv6 de la topologie IPv6 (*MT IPv6 reachability*) |

Un voisin ne compte dans la topologie IPv6 que si IPv6 fonctionne avec lui sur ce lien : un lien
sans IPv6 disparaît du graphe IPv6 et le calcul IPv6 passe par ailleurs, sans toucher aux routes
IPv4. Dans FRR :

```
router isis CORE
 topology ipv6-unicast
```

à faire sur **tous** les routeurs. `show isis topology` affiche alors deux arbres différents et
`show isis database detail` les TLV `MT`.
""": """
By default IS-IS runs in **single topology**: one graph is used to compute both the IPv4 and the
IPv6 routes. This assumes that **every link** carries both protocols. If a link carries IPv4 only,
a router may choose for IPv6 a path through that link: the next router, which cannot use it, sends
the packet on another way, sometimes back to the router that sent it — a **loop** or a **black
hole** for IPv6, whereas another, longer path would have worked.

**Multi-topology** (MT, RFC 5120) gives each family its own graph and its own SPF computation.
Each topology has an identifier (MT ID): 0 for IPv4 unicast, **2 for IPv6 unicast**. The TLVs
change:

| TLV | contents |
|-----|---------|
| 229 | topologies of the router (in the IIHs and the LSPs) |
| 222 | IS neighbours of a topology (*MT IS reachability*) |
| 237 | IPv6 prefixes of the IPv6 topology (*MT IPv6 reachability*) |

A neighbour counts in the IPv6 topology only if IPv6 works with it on that link: a link without
IPv6 disappears from the IPv6 graph and the IPv6 computation goes another way, without affecting
the IPv4 routes. In FRR:

```
router isis CORE
 topology ipv6-unicast
```

to be done on **all** the routers. `show isis topology` then shows two different trees and
`show isis database detail` the `MT` TLVs.
""",
    "Le segment routing avec IS-IS": "Segment routing with IS-IS",
    """
Le **segment routing** (RFC 8402) est un routage par la source : le routeur d'entrée écrit le
chemin dans le paquet sous forme de **segments**, et le cœur ne garde aucun état par chemin. En
**SR-MPLS**, un segment est un label MPLS, et il n'y a **pas de LDP** : les labels sont annoncés par
l'IGP, ici IS-IS (RFC 8667).

- Chaque routeur réserve un bloc de labels, le **SRGB** (*SR Global Block*), qu'il annonce dans le
  TLV **242** (*Router Capability*), sous-TLV *SR-Capabilities*. FRR prend 16000 à 23999 par défaut.
- Un **prefix-SID** désigne un préfixe, en général l'adresse de bouclage d'un routeur, par un
  **index** unique dans le domaine, annoncé dans le sous-TLV *Prefix-SID* (**3**) du TLV 135 qui
  porte le préfixe.
- Le label à utiliser vers un préfixe est **le SRGB du prochain saut + l'index** : avec le même
  SRGB partout, c'est le même label tout le long du chemin ; un routeur qui a son propre SRGB reçoit
  des labels différents, et son voisin en amont en tient compte.
- Le routeur d'entrée impose le label et l'envoie au prochain saut du plus court chemin ; chaque
  routeur échange le label contre celui du routeur suivant.
- **PHP** : l'avant-dernier routeur retire le label et le dernier n'a plus qu'une recherche IP. Avec
  le drapeau **no-PHP** (`no-php-flag`), il l'échange contre le label du dernier routeur, qui le
  retire lui-même ; avec `explicit-null`, contre le label 0.
- IS-IS annonce aussi des **adjacency-SID** (un label local par voisin, pris dans le SRLB, 15000 à
  15999 dans FRR) qui forcent le passage par un lien précis.

```
router isis CORE
 segment-routing on
 segment-routing global-block 17000 24999
 segment-routing prefix 10.0.31.1/32 index 1
```

`show isis segment-routing node` affiche le SRGB de chaque routeur, `show isis database detail`
les prefix-SID, `show mpls table` et `ip -f mpls route` les labels installés, `ip route` les labels
imposés (`encap mpls 17004`), `tcpdump -nei ethX mpls` les labels qui passent.

### @@sec:mpls-linux@@ MPLS sous Linux

Le noyau commute les labels quand `net.mpls.platform_labels` (taille de la table des labels, 0 par
défaut) est assez grand et que `net.mpls.conf.<interface>.input=1` sur les interfaces qui reçoivent
des paquets étiquetés : c'est déjà fait sur les sites `sr` et `tl`. Un label se lit dans `ip -f mpls
route` : `17004 as to 30004 via inet 10.0.32.6 dev eth1` est un échange, `17004 via inet …` un
retrait vers un voisin, `17004 dev lo` un retrait avant livraison locale.
""": """
**Segment routing** (RFC 8402) is source routing: the ingress router writes the path into the
packet as **segments**, and the core keeps no per-path state. In **SR-MPLS**, a segment is an MPLS
label, and there is **no LDP**: the labels are advertised by the IGP, here IS-IS (RFC 8667).

- Each router reserves a block of labels, the **SRGB** (*SR Global Block*), which it advertises in
  TLV **242** (*Router Capability*), sub-TLV *SR-Capabilities*. FRR uses 16000 to 23999 by default.
- A **prefix-SID** designates a prefix, usually the loopback address of a router, by an **index**
  unique in the domain, advertised in the *Prefix-SID* sub-TLV (**3**) of the TLV 135 that carries
  the prefix.
- The label to use towards a prefix is **the SRGB of the next hop + the index**: with the same
  SRGB everywhere, it is the same label all along the path; a router that has its own SRGB receives
  different labels, and its upstream neighbour takes that into account.
- The ingress router pushes the label and sends the packet to the next hop of the shortest path;
  each router swaps the label for the one of the next router.
- **PHP**: the penultimate router pops the label and the last one only has an IP lookup left. With
  the **no-PHP** flag (`no-php-flag`), it swaps it for the label of the last router, which pops it
  itself; with `explicit-null`, for label 0.
- IS-IS also advertises **adjacency-SIDs** (a local label per neighbour, taken from the SRLB, 15000
  to 15999 in FRR) that force the traffic through a given link.

```
router isis CORE
 segment-routing on
 segment-routing global-block 17000 24999
 segment-routing prefix 10.0.31.1/32 index 1
```

`show isis segment-routing node` shows the SRGB of each router, `show isis database detail` the
prefix-SIDs, `show mpls table` and `ip -f mpls route` the installed labels, `ip route` the pushed
labels (`encap mpls 17004`), `tcpdump -nei ethX mpls` the labels going by.

### @@sec:mpls-linux@@ MPLS on Linux

The kernel switches labels when `net.mpls.platform_labels` (size of the label table, 0 by default)
is large enough and `net.mpls.conf.<interface>.input=1` is set on the interfaces that receive
labelled packets: this is already done on the `sr` and `tl` sites. A label reads in
`ip -f mpls route`: `17004 as to 30004 via inet 10.0.32.6 dev eth1` is a swap, `17004 via inet …` a
pop towards a neighbour, `17004 dev lo` a pop before local delivery.
""",
    "Détecter les pannes : temporisateurs et BFD": "Detecting failures: timers and BFD",
    """
Un routeur IS-IS découvre la panne d'un voisin de deux façons :

- **coupure franche** (l'interface passe *down*) : il le sait immédiatement, retire l'adjacence,
  inonde une nouvelle LSP ; tous recalculent leurs routes en moins d'une seconde ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : un commutateur ou
  un équipement de transmission entre les deux, un processus bloqué) : seule l'absence d'IIH la
  révèle, au bout du *holding time* — **30 s** par défaut dans FRR (un IIH toutes les 3 s,
  multiplicateur 10). Pendant tout ce temps le trafic part vers un voisin qui ne répond plus.

On peut réduire les temporisateurs d'IS-IS (`isis hello-interval 1` et `isis hello-multiplier 3`
en mode interface : 3 s). Ils s'appliquent à l'émission : c'est le voisin qui en profite. Descendre
sous la seconde avec des IIH n'est pas raisonnable : ce sont de grosses trames (remplies jusqu'à la
MTU), traitées par le démon.

Une fois la panne détectée, il faut encore inonder les LSP et recalculer les routes. FRR espace les
générations d'une même LSP de 30 s au plus (`lsp-gen-interval`, mode `router isis`) et les calculs
SPF d'une seconde (`spf-interval`) : un réseau qui doit converger vite règle `lsp-gen-interval 1`,
sans quoi les routeurs voisins de la panne peuvent se renvoyer le trafic le temps que leurs LSP
soient régénérées.

### @@sec:bfd@@ BFD

**BFD** (*Bidirectional Forwarding Detection*, RFC 5880 ; RFC 5881 pour un saut) est un protocole
léger qui ne fait qu'une chose : vérifier, plusieurs fois par seconde, qu'un voisin répond.

- Une **session** BFD relie deux adresses ; elle est demandée par un protocole client (ici IS-IS,
  pour chaque adjacence), qui est prévenu dès qu'elle tombe et retire alors l'adjacence sans
  attendre le *holding time*.
- Les paquets de contrôle voyagent en **UDP**, port **3784** (un saut), par le même chemin que le
  trafic.
- Chaque extrémité annonce l'intervalle minimal auquel elle veut **recevoir** (`receive-interval`)
  et auquel elle peut **émettre** (`transmit-interval`) ; l'intervalle réel dans un sens est le plus
  grand des deux. La session tombe quand rien n'est arrivé pendant **multiplicateur × intervalle**
  (*detection time*) : avec 3 × 300 ms, une panne est vue en 900 ms.
- Le mode *echo* (des paquets que le voisin renvoie sans les traiter) permet des intervalles encore
  plus courts ; il n'est pas utilisé ici.

Dans FRR, `bfdd` (activé dans `/etc/frr/daemons`) gère les sessions, et un **profil** regroupe les
réglages (FRR n'écrit pas dans la configuration les valeurs par défaut : multiplicateur 3,
intervalles de 300 ms) :

```
bfd
 profile FAST
  detect-multiplier 3
  receive-interval 300
  transmit-interval 300
 exit
exit
interface eth1
 isis bfd
 isis bfd profile FAST
```

`show bfd peers` affiche les sessions (`Status: up`) et les intervalles des deux extrémités ;
`show isis neighbor detail` indique `BFD is active, status Up` pour chaque adjacence protégée.
""": """
An IS-IS router learns of the failure of a neighbour in two ways:

- **clean break** (the interface goes *down*): it knows at once, removes the adjacency, floods a
  new LSP; all the routers recompute their routes in less than a second;
- **silent failure** (the interface stays *up* but the neighbour no longer answers: a switch or a
  transmission device between the two, a hung process): only the absence of IIHs reveals it, after
  the *holding time* — **30 s** by default in FRR (one IIH every 3 s, multiplier 10). During all
  that time the traffic goes to a neighbour that no longer answers.

The IS-IS timers can be reduced (`isis hello-interval 1` and `isis hello-multiplier 3` in
interface mode: 3 s). They apply to sending: it is the neighbour that benefits. Going below one
second with IIHs is not reasonable: they are large frames (padded up to the MTU), processed by the
daemon.

Once the failure is detected, the LSPs must still be flooded and the routes recomputed. FRR spaces
the generations of one LSP by up to 30 s (`lsp-gen-interval`, `router isis` mode) and the SPF
computations by one second (`spf-interval`): a network that must converge quickly sets
`lsp-gen-interval 1`, otherwise the routers next to the failure may bounce the traffic between
them until their LSPs are regenerated.

### @@sec:bfd@@ BFD

**BFD** (*Bidirectional Forwarding Detection*, RFC 5880; RFC 5881 for a single hop) is a
lightweight protocol that does only one thing: check, several times per second, that a neighbour
answers.

- A BFD **session** links two addresses; it is requested by a client protocol (here IS-IS, for
  each adjacency), which is notified as soon as the session goes down and then removes the
  adjacency without waiting for the *holding time*.
- The control packets travel over **UDP**, port **3784** (single hop), along the same path as the
  traffic.
- Each end announces the minimum interval at which it wants to **receive** (`receive-interval`)
  and at which it can **transmit** (`transmit-interval`); the actual interval in one direction is
  the larger of the two. The session goes down when nothing has arrived for **multiplier ×
  interval** (*detection time*): with 3 × 300 ms, a failure is seen in 900 ms.
- The *echo* mode (packets that the neighbour sends back without processing them) allows even
  shorter intervals; it is not used here.

In FRR, `bfdd` (enabled in `/etc/frr/daemons`) manages the sessions, and a **profile** groups the
settings (FRR does not write the default values into the configuration: multiplier 3, intervals
of 300 ms):

```
bfd
 profile FAST
  detect-multiplier 3
  receive-interval 300
  transmit-interval 300
 exit
exit
interface eth1
 isis bfd
 isis bfd profile FAST
```

`show bfd peers` shows the sessions (`Status: up`) and the intervals of both ends;
`show isis neighbor detail` shows `BFD is active, status Up` for each protected adjacency.
""",
    "Protection rapide : TI-LFA": "Fast reroute: TI-LFA",
    """
Après une panne, il faut la détecter, inonder les LSP et recalculer : quelques centaines de
millisecondes au mieux. La **protection rapide** calcule d'avance un chemin de secours pour chaque
destination et l'utilise dès que la panne est vue, avant la reconvergence.

**TI-LFA** (*Topology Independent Loop-Free Alternate*) utilise le segment routing pour qu'un
secours existe quelle que soit la topologie : le routeur protégé calcule le chemin que prendra le
réseau **après** la panne, et pousse la pile de labels qui y mène (un ou plusieurs SID, puis le
prefix-SID de la destination). La protection de **lien** contourne le lien en panne, la protection
de **nœud** (`node-protection`) contourne aussi le routeur voisin. Dans FRR, sur les interfaces à
protéger :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
```

`show ip route` (json : `backupNexthops`) affiche les prochains sauts de secours avec leurs
labels ; zebra les garde prêts sans les installer dans le noyau. `show isis fast-reroute summary`
compte les destinations protégées.
""": """
After a failure, it must be detected, the LSPs flooded and the routes recomputed: a few hundred
milliseconds at best. **Fast reroute** computes in advance a backup path for each destination and
uses it as soon as the failure is seen, before the reconvergence.

**TI-LFA** (*Topology Independent Loop-Free Alternate*) uses segment routing so that a backup
exists whatever the topology: the protected router computes the path the network will take
**after** the failure, and pushes the label stack that leads there (one or more SIDs, then the
prefix-SID of the destination). **Link** protection bypasses the failed link, **node** protection
(`node-protection`) also bypasses the neighbouring router. In FRR, on the interfaces to
protect:

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
```

`show ip route` (json: `backupNexthops`) shows the backup next hops with their labels; zebra
keeps them ready without installing them in the kernel. `show isis fast-reroute summary` counts
the protected destinations.
""",
    "Partie 1 : solution (IPv6 et multi-topologie)": "Part 1: solution (IPv6 and multi-topology)",
    "Partie 2 : solution (segment routing)": "Part 2: solution (segment routing)",
    "Partie 3 : solution (BFD)": "Part 3: solution (BFD)",
    "Bonus : solution (TI-LFA)": "Bonus: solution (TI-LFA)",
    "1 — IPv6 et multi-topologie": "1 — IPv6 and multi-topology",
    "`mt_r1` à `mt_r4`, les hôtes `mt_h1` et `mt_h4`": "`mt_r1` to `mt_r4`, the hosts `mt_h1` and `mt_h4`",
    "2 — segment routing": "2 — segment routing",
    "`sr_r1` à `sr_r4`": "`sr_r1` to `sr_r4`",
    "3 — BFD": "3 — BFD",
    "`bfd_r1` à `bfd_r4`, les hôtes `bfd_h1` et `bfd_h4`, le pont `bfd_sw` (sans terminal)": "`bfd_r1` to `bfd_r4`, the hosts `bfd_h1` and `bfd_h4`, the bridge `bfd_sw` (no terminal)",
    "bonus — TI-LFA": "bonus — TI-LFA",
    "`tl_r1` (les trois autres routeurs n'ont pas de terminal)": "`tl_r1` (the other three routers have no terminal)",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il rappelle IS-IS, puis présente IPv6 et la multi-topologie, le
segment routing, BFD et TI-LFA, avec leur configuration dans FRR.

**Le réseau.** Il est fait de **quatre sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) avec `isisd` (et `bfdd` sur le site `bfd`) :
  configurez-les avec `vtysh`. **IS-IS (IPv4) fonctionne déjà partout** : niveau 2, une aire par
  site, liens point à point, interfaces de bouclage annoncées. Le processus s'appelle **`{name}`**.
- Toutes les adresses sont en place ; le site `mt` est en double pile IPv4 / IPv6, sauf le lien
  `mt_l14` (IPv4 seulement). Les modules MPLS du noyau sont chargés et MPLS est activé sur les
  interfaces des routeurs des sites `sr` et `tl`.
- Les fichiers `/etc/hosts` contiennent les noms : `sr_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `sr_r2`, `sr_r2-lo` son adresse de bouclage.

**Plan d'adressage.** Les liens entre routeurs sont des /30 (des /64 en IPv6), les réseaux des
hôtes des /24.

| réseau | préfixes | interfaces |
|--------|----------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 2 : SRGB de `sr_r1`, `sr_r2` et `sr_r4` : **{srgb} à {srgb_end}** ; SRGB de `sr_r3` :
  **{srgb3} à {srgb3_end}** ; index des prefix-SID des interfaces de bouclage : `sr_r1` **{i1}**,
  `sr_r2` **{i2}**, `sr_r3` **{i3}**, `sr_r4` **{i4}**.
- Partie 3 : profil BFD **`{profile}`** : intervalles de réception et d'émission **{interval} ms**,
  multiplicateur **{mult}**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Un nouveau préfixe ou un nouveau SID peut mettre jusqu'à 30 s à être annoncé (FRR espace les
  générations d'une même LSP).

**Évaluation.** Chaque évaluation lit vos réponses, la configuration et l'état d'IS-IS et de BFD,
les tables de routage et de labels, et envoie du trafic. **Sur le site `bfd`, elle coupe le pont
`bfd_sw` pendant {cut} s** (aucune trame ne passe, les interfaces restent actives) et mesure la durée
de la coupure vue par `bfd_h1`, qui envoie un `ping` à `bfd_h4` toutes les {step} s. Elle dure une
quinzaine de secondes.
""": """
Read the **Informations** tab: it reviews IS-IS, then presents IPv6 and multi-topology, segment
routing, BFD and TI-LFA, with their configuration in FRR.

**The network.** It is made of **four independent sites**, one per part. Each site has its own
colour on the diagram:

| part | site | machines |
|--------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR) with `isisd` (and `bfdd` on the `bfd` site): configure
  them with `vtysh`. **IS-IS (IPv4) already works everywhere**: level 2, one area per site,
  point-to-point links, loopback interfaces advertised. The process is called **`{name}`**.
- All the addresses are in place; the `mt` site is dual-stack IPv4 / IPv6, except the link
  `mt_l14` (IPv4 only). The MPLS modules of the kernel are loaded and MPLS is enabled on the
  interfaces of the routers of the `sr` and `tl` sites.
- The `/etc/hosts` files contain the names: `sr_r2-eth1` designates the address of the interface
  `eth1` of `sr_r2`, `sr_r2-lo` its loopback address.

**Addressing plan.** The links between routers are /30s (/64s in IPv6), the host networks
/24s.

| network | prefixes | interfaces |
|--------|----------|------------|
{addressing}

**Values specific to your instance.**

- Part 2: SRGB of `sr_r1`, `sr_r2` and `sr_r4`: **{srgb} to {srgb_end}**; SRGB of `sr_r3`:
  **{srgb3} to {srgb3_end}**; prefix-SID indexes of the loopback interfaces: `sr_r1` **{i1}**,
  `sr_r2` **{i2}**, `sr_r3` **{i3}**, `sr_r4` **{i4}**.
- Part 3: BFD profile **`{profile}`**: receive and transmit intervals **{interval} ms**,
  multiplier **{mult}**.

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`).
- A new prefix or a new SID may take up to 30 s to be advertised (FRR spaces the generations of
  one LSP).

**Evaluation.** Each evaluation reads your answers, the configuration and the state of IS-IS and
BFD, the routing and label tables, and sends traffic. **On the `bfd` site, it cuts the bridge
`bfd_sw` for {cut} s** (no frame goes through, the interfaces stay up) and measures the length of
the outage seen by `bfd_h1`, which sends a `ping` to `bfd_h4` every {step} s. It lasts about
fifteen seconds.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_mt`, `solve_sr`, `solve_bfd` et `solve_tilfa` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP, sessions BFD) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance.
The states `solve_mt`, `solve_sr`, `solve_bfd` and `solve_tilfa` (*Apply Configuration* tab) apply
the solution of a single part and fill in its forms. The state `final` applies them all, waits
{wait} s (regeneration of the LSPs, BFD sessions) then fills in all the forms: an evaluation run
as soon as it returns gives all the points, bonus included.
""",
    "Partie 1 — IPv6 et multi-topologie (site mt)": "Part 1 — IPv6 and multi-topology (site mt)",
    "IPv6 et multi-topologie": "IPv6 and multi-topology",
    """
Les routeurs `mt_r1`, `mt_r2`, `mt_r3` et `mt_r4` forment un carré (liens `mt_l12`, `mt_l23`,
`mt_l34` et `mt_l14`) ; l'hôte `mt_h1` est derrière `mt_r1`, l'hôte `mt_h4` derrière `mt_r4`. IS-IS
route déjà IPv4 ; la métrique de `mt_l34` est {m34}. Le lien `mt_l14` passe par un vieil équipement
qui ne transporte que IPv4 : ses interfaces n'ont pas d'IPv6 du tout (sections @@ref:ipv6@@ et
@@ref:topology@@).

1. Vérifiez que `mt_h1` joint `mt_h4` en IPv4 (`traceroute -4 -n mt_h4`) mais pas en IPv6.
2. Activez IPv6 dans IS-IS sur les quatre routeurs, sur toutes les interfaces qui ont IPv6 (y
   compris les interfaces de bouclage et les réseaux des hôtes). Regardez les routes IPv6 (`show
   isis route`, `ip -6 route`) de chaque routeur vers `mt_lan4`, puis essayez `ping` et
   `traceroute -n` de `mt_h1` vers l'adresse IPv6 de `mt_h4`. Expliquez ce que vous voyez.
3. Passez les quatre routeurs en **multi-topologie** IPv6, puis regardez à nouveau les routes
   IPv6 et IPv4, `show isis topology`, et le trafic entre les hôtes.
""": """
The routers `mt_r1`, `mt_r2`, `mt_r3` and `mt_r4` form a square (links `mt_l12`, `mt_l23`,
`mt_l34` and `mt_l14`); the host `mt_h1` is behind `mt_r1`, the host `mt_h4` behind `mt_r4`. IS-IS
already routes IPv4; the metric of `mt_l34` is {m34}. The link `mt_l14` goes through an old device
that carries IPv4 only: its interfaces have no IPv6 at all (sections @@ref:ipv6@@ and
@@ref:topology@@).

1. Check that `mt_h1` reaches `mt_h4` over IPv4 (`traceroute -4 -n mt_h4`) but not over IPv6.
2. Enable IPv6 in IS-IS on the four routers, on every interface that has IPv6 (loopback
   interfaces and host networks included). Look at the IPv6 routes (`show isis route`,
   `ip -6 route`) of each router towards `mt_lan4`, then try `ping` and `traceroute -n` from
   `mt_h1` to the IPv6 address of `mt_h4`. Explain what you see.
3. Switch the four routers to IPv6 **multi-topology**, then look again at the IPv6 and IPv4
   routes, `show isis topology`, and the traffic between the hosts.
""",
    """
**Indice 1.** La ligne à ajouter sur chaque interface est à la fin de la section @@ref:ipv6@@ ; l'effet d'un lien sans
IPv6 et la ligne de la multi-topologie sont dans la section @@ref:topology@@. Les commandes `show` sont
dans le tableau de la section @@ref:reminder@@.
""": """
**Hint 1.** The line to add on each interface is at the end of section @@ref:ipv6@@; the effect of a link without
IPv6 and the line of the multi-topology are in section @@ref:topology@@. The `show` commands are in the
table of section @@ref:reminder@@.
""",
    """
**Indice 2.**

- `mt_h4` a deux adresses, et `traceroute -n mt_h4` prend celle d'IPv6 : `-4` et `-6` choisissent la
  famille.
- N'oubliez ni `lo` ni l'interface du réseau de l'hôte : un préfixe n'est annoncé que si son interface a
  IPv6 dans IS-IS. Sur `mt_l14` (`eth2` de `mt_r1` et de `mt_r4`), il n'y a rien à faire.
- Faites les essais de l'étape 2 (et ses réponses dans la question suivante) **avant** l'étape 3 : la
  multi-topologie change ce que vous devez observer. Laissez une trentaine de secondes à IS-IS après
  chaque étape.
- La multi-topologie se met sur les **quatre** routeurs : un routeur seul à l'avoir n'a plus aucune
  route IPv6 d'IS-IS. À la fin, dans `ip -6 route` de `mt_r2`, la route vers `mt_lan4` a changé
  d'interface.
""": """
**Hint 2.**

- `mt_h4` has two addresses, and `traceroute -n mt_h4` takes the IPv6 one: `-4` and `-6` choose the
  family.
- Do not forget `lo` nor the interface of the network of the host: a prefix is announced only if its
  interface has IPv6 in IS-IS. On `mt_l14` (`eth2` of `mt_r1` and of `mt_r4`) there is nothing to do.
- Do the tests of step 2 (and its answers in the next question) **before** step 3: the multi-topology
  changes what you have to observe. Leave IS-IS about thirty seconds after each step.
- The multi-topology goes on the **four** routers: a router that is the only one to have it has no IPv6
  route of IS-IS left. At the end, in `ip -6 route` of `mt_r2`, the route to `mt_lan4` has changed
  interface.
""",
    """
**Indice 3.** Sur chacun des quatre routeurs, dans `vtysh`, après `configure terminal` :

```
interface eth0
 ipv6 router isis {name}
exit
interface eth1
 ipv6 router isis {name}
exit
interface lo
 ipv6 router isis {name}
exit
```

puis `end` et `write`. Une trentaine de secondes après, sur `mt_h1` :

```
ping -6 -c 3 mt_h4
traceroute -6 -n -m 10 mt_h4
```

Ensuite, sur les quatre routeurs, de la même façon :

```
router isis {name}
 topology ipv6-unicast
exit
```

puis `end` et `write` ; attendez une trentaine de secondes et recommencez les essais de `mt_h1`.
""": """
**Hint 3.** On each of the four routers, in `vtysh`, after `configure terminal`:

```
interface eth0
 ipv6 router isis {name}
exit
interface eth1
 ipv6 router isis {name}
exit
interface lo
 ipv6 router isis {name}
exit
```

then `end` and `write`. About thirty seconds later, on `mt_h1`:

```
ping -6 -c 3 mt_h4
traceroute -6 -n -m 10 mt_h4
```

Next, on the four routers, in the same way:

```
router isis {name}
 topology ipv6-unicast
exit
```

then `end` and `write`; wait about thirty seconds and do the tests of `mt_h1` again.
""",
    """
**Solution.** D'abord IPv6 dans IS-IS :

{ipv6}

puis la multi-topologie, sur les quatre routeurs :

{topology}

En topologie unique, `mt_r2` calcule sur un graphe qui contient `mt_l14` : son meilleur chemin vers
`mt_lan4` passe par `mt_r1` puis `mt_l14` (coût 30, contre 40 par `mt_r3`). Mais `mt_r1` ne peut pas
envoyer d'IPv6 sur `mt_l14` (son voisin n'y a pas d'adresse IPv6) : il passe par `mt_r2`. Les paquets
IPv6 tournent entre `mt_r1` et `mt_r2` jusqu'à épuisement de leur *hop limit* (`traceroute` le
montre). En multi-topologie, `mt_l14` n'existe pas dans le graphe IPv6 : `mt_r2` passe par
`mt_r3`, et IPv4 garde le lien direct.

Évaluation : `mt_ipv6_ifaces` (8 : 2 par routeur, IPv6 dans IS-IS sur ses interfaces IPv6),
`mt_prefixes` (4 : routes IPv6 d'IS-IS de `mt_r1` vers `mt_lan4` et `mt_r4-lo`, de `mt_r4` vers
`mt_lan1`), `mt_topology` (4 : un point par routeur), `mt_r2_path` (4 : route IPv6 de `mt_r2` vers
`mt_lan4` par `mt_r3` seulement), `mt_r2_lo` (2 : de même vers `mt_r4-lo`), `mt_ipv4_kept` (2 : IPv4
de `mt_r1` vers `mt_lan4` toujours par `mt_l14`, compté avec la multi-topologie de `mt_r1`),
`mt_ping6` (4).
""": """
**Solution.** First IPv6 in IS-IS:

{ipv6}

then the multi-topology, on the four routers:

{topology}

In single topology, `mt_r2` computes on a graph that contains `mt_l14`: its best path to `mt_lan4`
goes through `mt_r1` then `mt_l14` (cost 30, against 40 through `mt_r3`). But `mt_r1` cannot send
IPv6 over `mt_l14` (its neighbour has no IPv6 address there): it goes through `mt_r2`. The IPv6
packets loop between `mt_r1` and `mt_r2` until their *hop limit* runs out (`traceroute` shows it).
In multi-topology, `mt_l14` does not exist in the IPv6 graph: `mt_r2` goes through `mt_r3`, and
IPv4 keeps the direct link.

Evaluation: `mt_ipv6_ifaces` (8: 2 per router, IPv6 in IS-IS on its IPv6 interfaces),
`mt_prefixes` (4: IPv6 IS-IS routes of `mt_r1` to `mt_lan4` and `mt_r4-lo`, of `mt_r4` to
`mt_lan1`), `mt_topology` (4: one point per router), `mt_r2_path` (4: IPv6 route of `mt_r2` to
`mt_lan4` through `mt_r3` only), `mt_r2_lo` (2: likewise to `mt_r4-lo`), `mt_ipv4_kept` (2: IPv4
from `mt_r1` to `mt_lan4` still through `mt_l14`, counted with the multi-topology of `mt_r1`),
`mt_ping6` (4).
""",
    "Observations sur le site mt": "Observations on the mt site",
    """
- NLPID qui annonce IPv6 dans le TLV 129 (en hexadécimal) : @@{nlpid:[0-9a-fA-Fx]+}@@
- identifiant de la topologie IPv6 unicast (MT ID) : @@{mt_id:[0-9]+}@@
- TLV des préfixes IPv6 en topologie unique : @@{tlv_st:[0-9]+}@@  et en multi-topologie :
  @@{tlv_mt:[0-9]+}@@
- en topologie unique, les paquets IPv6 de `mt_h1` vers `mt_h4` :
  @@{single:>tournent entre mt_r1 et mt_r2>>>loop|passent par mt_l14>>>l14|passent par mt_r3>>>r3|sont jetés par mt_h4>>>dropped}@@
- prochain saut des routes IPv6 d'IS-IS :
  @@{nexthop:>l'adresse lien-local du voisin>>>link_local|l'adresse globale du voisin>>>global|l'adresse IPv4 du voisin>>>ipv4}@@
""": """
- NLPID that announces IPv6 in TLV 129 (in hexadecimal): @@{nlpid:[0-9a-fA-Fx]+}@@
- identifier of the IPv6 unicast topology (MT ID): @@{mt_id:[0-9]+}@@
- TLV of the IPv6 prefixes in single topology: @@{tlv_st:[0-9]+}@@  and in multi-topology:
  @@{tlv_mt:[0-9]+}@@
- in single topology, the IPv6 packets from `mt_h1` to `mt_h4`:
  @@{single:>loop between mt_r1 and mt_r2>>>loop|go through mt_l14>>>l14|go through mt_r3>>>r3|are dropped by mt_h4>>>dropped}@@
- next hop of the IPv6 routes of IS-IS:
  @@{nexthop:>the link-local address of the neighbour>>>link_local|the global address of the neighbour>>>global|the IPv4 address of the neighbour>>>ipv4}@@
""",
    """
**Indice 1.** Le NLPID et le TLV des préfixes IPv6 en topologie unique sont dans le tableau de la section @@ref:ipv6@@ ;
le MT ID et le TLV des préfixes en multi-topologie, dans la section @@ref:topology@@. Le chemin des
paquets se lit dans le `traceroute` de l'étape 2 de la question précédente, et le prochain saut après
`via` dans `ip -6 route`.
""": """
**Hint 1.** The NLPID and the TLV of the IPv6 prefixes in single topology are in the table of section
@@ref:ipv6@@; the MT ID and the TLV of the prefixes in multi-topology, in section @@ref:topology@@. The
way of the packets is read in the `traceroute` of step 2 of the previous question, and the next hop
after `via` in `ip -6 route`.
""",
    """
**Indice 2.**

- Il y a deux tableaux de TLV : ne confondez pas, en multi-topologie, le TLV des **voisins** et celui des
  **préfixes**.
- Le `traceroute` doit être fait en topologie unique, donc avant `topology ipv6-unicast`. Cherchez
  chaque adresse qu'il affiche dans le plan d'adressage : à quel routeur est-elle ?
- Pour le prochain saut, comparez l'adresse qui suit `via` aux préfixes du plan d'adressage : est-elle
  dans l'un d'eux ?
""": """
**Hint 2.**

- There are two tables of TLVs: in multi-topology, do not mistake the TLV of the **neighbours** for that
  of the **prefixes**.
- The `traceroute` must be done in single topology, so before `topology ipv6-unicast`. Look up each
  address it displays in the addressing plan: which router does it belong to?
- For the next hop, compare the address after `via` with the prefixes of the addressing plan: is it in
  one of them?
""",
    """
**Indice 3.** Les numéros se voient aussi dans les paquets. Lancez cette capture sur `mt_r2` **avant** de configurer
`mt_r1`, puis gardez-la pendant les étapes 2 et 3 :

```
tcpdump -nvi eth0 isis
```

- la ligne `NLPID(s)` de chaque IIH (`p2p IIH`) donne le code de chaque protocole ;
- dans les LSP (`L2 LSP`), chaque TLV est affiché avec son numéro après `#` : lisez celui de la ligne
  *IPv6 reachability* après l'étape 2, celui de *Multi-Topology IP6 Reachability* après l'étape 3 (le
  MT ID est entre parenthèses à la ligne suivante, en hexadécimal).

Le prochain saut, sur `mt_r1` :

```
ip -6 route show proto isis
```
""": """
**Hint 3.** The numbers can be seen in the packets too. Start this capture on `mt_r2` **before** you configure
`mt_r1`, then keep it running during steps 2 and 3:

```
tcpdump -nvi eth0 isis
```

- the line `NLPID(s)` of each IIH (`p2p IIH`) gives the code of each protocol;
- in the LSPs (`L2 LSP`), each TLV is displayed with its number after `#`: read the one of the line
  *IPv6 reachability* after step 2, and that of *Multi-Topology IP6 Reachability* after step 3 (the
  MT ID is in parentheses on the next line, in hexadecimal).

The next hop, on `mt_r1`:

```
ip -6 route show proto isis
```
""",
    """
**Solution.** **`0x8E`** ; MT ID **2** ; TLV **236** et **237** ; ils **tournent entre `mt_r1` et
`mt_r2`** ; **l'adresse lien-local du voisin**.

Évaluation : `mt_q_nlpid`, `mt_q_mt_id`, `mt_q_tlv_st`, `mt_q_tlv_mt` (1 chacun) et, pour l'enseignant
seulement, `mt_q_single`, `mt_q_nexthop` (1 chacun).
""": """
**Solution.** **`0x8E`**; MT ID **2**; TLV **236** and **237**; they **loop between `mt_r1` and
`mt_r2`**; **the link-local address of the neighbour**.

Evaluation: `mt_q_nlpid`, `mt_q_mt_id`, `mt_q_tlv_st`, `mt_q_tlv_mt` (1 each) and, for the
instructor only, `mt_q_single`, `mt_q_nexthop` (1 each).
""",
    "IPv6 dans IS-IS sur les interfaces IPv6": "IPv6 in IS-IS on the IPv6 interfaces",
    "préfixes IPv6 appris par IS-IS": "IPv6 prefixes learnt by IS-IS",
    "multi-topologie IPv6 sur les quatre routeurs": "IPv6 multi-topology on the four routers",
    "IPv6 de mt_r2 vers mt_lan4 par mt_r3": "IPv6 from mt_r2 to mt_lan4 through mt_r3",
    "IPv6 de mt_r2 vers mt_r4-lo par mt_r3": "IPv6 from mt_r2 to mt_r4-lo through mt_r3",
    "IPv4 garde le lien mt_l14": "IPv4 keeps the link mt_l14",
    "mt_h1 et mt_h4 se joignent en IPv6": "mt_h1 and mt_h4 reach each other over IPv6",
    "NLPID d'IPv6": "NLPID of IPv6",
    "MT ID d'IPv6": "MT ID of IPv6",
    "TLV des préfixes IPv6": "TLV of the IPv6 prefixes",
    "TLV des préfixes IPv6 en multi-topologie": "TLV of the IPv6 prefixes in multi-topology",
    "effet de la topologie unique": "effect of the single topology",
    "prochain saut IPv6": "IPv6 next hop",
    "Partie 2 — segment routing (site sr)": "Part 2 — segment routing (site sr)",
    """
Les routeurs `sr_r1`, `sr_r2`, `sr_r3` et `sr_r4` forment une ligne (liens `sr_l12`, `sr_l23`,
`sr_l34`). IS-IS fonctionne et MPLS est activé dans les noyaux ; il n'y a pas de LDP (sections
@@ref:sr@@ et @@ref:mpls-linux@@).

1. Activez le segment routing dans IS-IS sur les quatre routeurs, avec le SRGB et l'index de
   prefix-SID donnés dans l'organisation du TP (`sr_r3` n'a pas le même SRGB que les autres).
2. Observez `show isis segment-routing node`, `show isis database detail`, `show mpls table`,
   `ip -f mpls route` et `ip route` sur chaque routeur. Calculez les labels utilisés de `sr_r1`
   vers `sr_r4`, lien par lien, et comparez.
3. `sr_r4` veut recevoir avec leur label les paquets qui lui sont destinés : annoncez son
   prefix-SID **sans PHP**. Qu'est-ce qui change sur `sr_r3` ?
4. Depuis `sr_r1`, faites un `ping` de l'interface de bouclage de `sr_r4` **depuis sa propre
   interface de bouclage** (`ping -I {lo1} {lo4}`) et regardez les labels sur chaque lien
   (`tcpdump -nei eth0 mpls`).
""": """
The routers `sr_r1`, `sr_r2`, `sr_r3` and `sr_r4` form a line (links `sr_l12`, `sr_l23`,
`sr_l34`). IS-IS works and MPLS is enabled in the kernels; there is no LDP (sections
@@ref:sr@@ and @@ref:mpls-linux@@).

1. Enable segment routing in IS-IS on the four routers, with the SRGB and the prefix-SID index
   given in the organisation of the lab (`sr_r3` does not have the same SRGB as the others).
2. Observe `show isis segment-routing node`, `show isis database detail`, `show mpls table`,
   `ip -f mpls route` and `ip route` on each router. Compute the labels used from `sr_r1` to
   `sr_r4`, link by link, and compare.
3. `sr_r4` wants to receive the packets destined to it with their label: advertise its
   prefix-SID **without PHP**. What changes on `sr_r3`?
4. From `sr_r1`, `ping` the loopback interface of `sr_r4` **from its own loopback interface**
   (`ping -I {lo1} {lo4}`) and look at the labels on each link (`tcpdump -nei eth0 mpls`).
""",
    """
**Indice 1.** Le bloc `segment-routing` de `router isis`, le PHP et le calcul des labels sont dans la section
@@ref:sr@@ ; la lecture de `ip -f mpls route`, dans la section @@ref:mpls-linux@@. Le SRGB et l'index de
chaque routeur sont dans « Organisation du TP ».
""": """
**Hint 1.** The `segment-routing` block of `router isis`, PHP and the computation of the labels are in section
@@ref:sr@@; how to read `ip -f mpls route`, in section @@ref:mpls-linux@@. The SRGB and the index of each
router are in “Organisation of the lab”.
""",
    """
**Indice 2.**

- Chaque routeur annonce **sa propre** adresse de bouclage, en `/32`, avec son **index** et non un label :
  `SID index … falls outside local SRGB range` veut dire que le nombre tapé est trop grand pour un index.
- Sans la ligne `global-block`, FRR prend son SRGB par défaut sans rien dire : comparez la colonne `SRGB`
  de `show isis segment-routing node`, où les quatre routeurs doivent apparaître.
- C'est le routeur qui **annonce** le prefix-SID qui refuse le PHP : `no-php-flag` se met à la fin de la
  ligne `segment-routing prefix` de `sr_r4`, que l'on retape en entier. L'effet se voit sur `sr_r3`.
- Un SID met jusqu'à 30 s à être annoncé : attendez avant de lire les tables.
""": """
**Hint 2.**

- Each router announces **its own** loopback address, as a `/32`, with its **index** and not a label:
  `SID index … falls outside local SRGB range` means that the number typed is too large for an index.
- Without the `global-block` line, FRR takes its default SRGB and says nothing: compare the `SRGB` column
  of `show isis segment-routing node`, where the four routers must appear.
- It is the router that **announces** the prefix-SID that refuses PHP: `no-php-flag` goes at the end of
  the `segment-routing prefix` line of `sr_r4`, typed again as a whole. The effect is seen on `sr_r3`.
- A SID takes up to 30 s to be announced: wait before reading the tables.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `sr_r1` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo1}/32 index {i1}
exit
```

sur `sr_r2` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo2}/32 index {i2}
exit
```

sur `sr_r3` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base3} {top3}
 segment-routing prefix {lo3}/32 index {i3}
exit
```

et sur `sr_r4` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo4}/32 index {i4} no-php-flag
exit
```

puis `end` et `write` sur chacun. Une trentaine de secondes après, lancez `tcpdump -nei eth0 mpls` sur
`sr_r2`, `sr_r3` et `sr_r4`, et sur `sr_r1` :

```
ping -c 5 -I {lo1} {lo4}
```
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `sr_r1`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo1}/32 index {i1}
exit
```

on `sr_r2`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo2}/32 index {i2}
exit
```

on `sr_r3`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base3} {top3}
 segment-routing prefix {lo3}/32 index {i3}
exit
```

and on `sr_r4`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo4}/32 index {i4} no-php-flag
exit
```

then `end` and `write` on each of them. About thirty seconds later, run `tcpdump -nei eth0 mpls` on
`sr_r2`, `sr_r3` and `sr_r4`, and on `sr_r1`:

```
ping -c 5 -I {lo1} {lo4}
```
""",
    """
**Solution.**

{solution}

Le label se calcule avec le SRGB du routeur **suivant** : `sr_r1` impose {srgb} + {i4} = **{l_r1}**
pour joindre `sr_r4` ; `sr_r2` l'échange contre {srgb3} + {i4} = **{l_r2}** (le SRGB de `sr_r3`) ;
sans PHP, `sr_r3` l'échange contre {srgb} + {i4} = **{l_r1}** (le SRGB de `sr_r4`), que `sr_r4`
retire (`dev lo`). Avec le PHP, `sr_r3` retirait le label.

Évaluation : `sr_enabled` (4 : un point par routeur), `sr_srgb` (4 : un point par routeur),
`sr_index` (4 : un point par prefix-SID), `sr_r2_swap` (3 : l'échange de `sr_r2`), `sr_no_php` (3 :
l'échange de `sr_r3` (2), le retrait par `sr_r4` (1)), `sr_r1_push` (4 : la route de `sr_r1` vers
`sr_r4`), `sr_ping` (4 : ping entre les interfaces de bouclage, avec des paquets étiquetés reçus par
`sr_r2` et `sr_r3`).
""": """
**Solution.**

{solution}

The label is computed with the SRGB of the **next** router: `sr_r1` pushes {srgb} + {i4} =
**{l_r1}** to reach `sr_r4`; `sr_r2` swaps it for {srgb3} + {i4} = **{l_r2}** (the SRGB of
`sr_r3`); without PHP, `sr_r3` swaps it for {srgb} + {i4} = **{l_r1}** (the SRGB of `sr_r4`),
which `sr_r4` pops (`dev lo`). With PHP, `sr_r3` popped the label.

Evaluation: `sr_enabled` (4: one point per router), `sr_srgb` (4: one point per router),
`sr_index` (4: one point per prefix-SID), `sr_r2_swap` (3: the swap of `sr_r2`), `sr_no_php` (3:
the swap of `sr_r3` (2), the pop by `sr_r4` (1)), `sr_r1_push` (4: the route of `sr_r1` to
`sr_r4`), `sr_ping` (4: ping between the loopback interfaces, with labelled packets received by
`sr_r2` and `sr_r3`).
""",
    "Les labels du segment routing": "Segment routing labels",
    """
Calculez-les avant de les observer :

- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r4` : @@{push4:[0-9]+}@@
- label de ces paquets sur le lien `sr_l23` (de `sr_r2` vers `sr_r3`) : @@{label_l23:[0-9]+}@@
- label de ces paquets sur le lien `sr_l34`, une fois le PHP refusé par `sr_r4` :
  @@{label_l34:[0-9]+}@@
- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r3` : @@{push3:[0-9]+}@@
- TLV dans lequel un routeur annonce son SRGB : @@{capability:[0-9]+}@@  et sous-TLV qui porte un
  prefix-SID : @@{subtlv:[0-9]+}@@
- sans PHP :
  @@{no_php:>le dernier routeur reçoit un label et le retire>>>last_pops|l'avant-dernier routeur retire le label>>>penultimate_pops|le premier routeur n'impose plus de label>>>no_push|le label 3 circule jusqu'au dernier routeur>>>implicit_null}@@
""": """
Compute them before observing them:

- label pushed by `sr_r1` onto the packets to the loopback interface of `sr_r4`: @@{push4:[0-9]+}@@
- label of these packets on the link `sr_l23` (from `sr_r2` to `sr_r3`): @@{label_l23:[0-9]+}@@
- label of these packets on the link `sr_l34`, once PHP is refused by `sr_r4`:
  @@{label_l34:[0-9]+}@@
- label pushed by `sr_r1` onto the packets to the loopback interface of `sr_r3`: @@{push3:[0-9]+}@@
- TLV in which a router advertises its SRGB: @@{capability:[0-9]+}@@  and sub-TLV that carries a
  prefix-SID: @@{subtlv:[0-9]+}@@
- without PHP:
  @@{no_php:>the last router receives a label and pops it>>>last_pops|the penultimate router pops the label>>>penultimate_pops|the first router no longer pushes a label>>>no_push|label 3 travels up to the last router>>>implicit_null}@@
""",
    """
**Indice 1.** Le calcul d'un label, les deux numéros de TLV et le PHP sont dans la section @@ref:sr@@ ; les SRGB et les
index, dans « Organisation du TP ». Une fois la question précédente faite, les labels se vérifient dans
`ip route` sur `sr_r1` et dans `ip -f mpls route` sur `sr_r2` et `sr_r3`.
""": """
**Hint 1.** The computation of a label, the two TLV numbers and PHP are in section @@ref:sr@@; the SRGBs and the
indexes, in “Organisation of the lab”. Once the previous question is done, the labels can be checked in
`ip route` on `sr_r1` and in `ip -f mpls route` on `sr_r2` and `sr_r3`.
""",
    """
**Indice 2.**

- Sur chaque lien, prenez le **début** du SRGB du routeur qui **reçoit** le paquet, et ajoutez l'index du
  routeur de **destination** (celui dont on vise l'interface de bouclage).
- `sr_r3` n'a pas le même SRGB que les autres : le label change donc en chemin, alors que l'index reste
  le même.
- Pour la dernière ligne, regardez dans `ip -f mpls route` de `sr_r3` et de `sr_r4` l'entrée des paquets
  vers `sr_r4`, avant puis après `no-php-flag`.
""": """
**Hint 2.**

- On each link, take the **beginning** of the SRGB of the router that **receives** the packet, and add the
  index of the **destination** router (the one whose loopback interface is the target).
- `sr_r3` does not have the same SRGB as the others: so the label changes on the way, while the index
  stays the same.
- For the last line, look in `ip -f mpls route` of `sr_r3` and of `sr_r4` at the entry of the packets to
  `sr_r4`, before then after `no-php-flag`.
""",
    """
**Indice 3.** Sur `sr_r1`, le label imposé est le nombre qui suit `encap mpls` (vers `sr_r4`, puis vers `sr_r3`) :

```
ip route show {lo4}
ip route show {lo3}
```

Sur `sr_r2`, puis sur `sr_r3` :

```
ip -f mpls route
```

Cherchez sur `sr_r2` la ligne qui commence par le label imposé par `sr_r1` : le nombre après `as to` est
le label sur `sr_l23`. Sur `sr_r3`, la ligne qui commence par ce dernier donne de la même façon le label
sur `sr_l34`.
""": """
**Hint 3.** On `sr_r1`, the label pushed is the number after `encap mpls` (to `sr_r4`, then to `sr_r3`):

```
ip route show {lo4}
ip route show {lo3}
```

On `sr_r2`, then on `sr_r3`:

```
ip -f mpls route
```

On `sr_r2`, find the line that begins with the label pushed by `sr_r1`: the number after `as to` is the
label on `sr_l23`. On `sr_r3`, the line that begins with that one gives the label on `sr_l34` in the same
way.
""",
    """
**Solution.** **{push4}**, **{label_l23}**, **{label_l34}**, **{push3}** (voir la question
précédente) ; TLV **242** (*Router Capability*), sous-TLV **3** ; **le dernier routeur reçoit un label et
le retire**.

Évaluation : `sr_q_push4`, `sr_q_label_l23`, `sr_q_label_l34`, `sr_q_push3`, `sr_q_capability`,
`sr_q_subtlv` (1 chacun) et, pour l'enseignant seulement, `sr_q_no_php` (1).
""": """
**Solution.** **{push4}**, **{label_l23}**, **{label_l34}**, **{push3}** (see the previous
question); TLV **242** (*Router Capability*), sub-TLV **3**; **the last router receives a label
and pops it**.

Evaluation: `sr_q_push4`, `sr_q_label_l23`, `sr_q_label_l34`, `sr_q_push3`, `sr_q_capability`,
`sr_q_subtlv` (1 each) and, for the instructor only, `sr_q_no_php` (1).
""",
    "segment routing actif sur les quatre routeurs": "segment routing enabled on the four routers",
    "SRGB donnés": "given SRGBs",
    "prefix-SID des interfaces de bouclage": "prefix-SIDs of the loopback interfaces",
    "sr_r2 : échange vers le SRGB de sr_r3": "sr_r2: swap to the SRGB of sr_r3",
    "pas de PHP pour sr_r4": "no PHP for sr_r4",
    "sr_r1 : label imposé vers sr_r4": "sr_r1: label pushed towards sr_r4",
    "ping étiqueté entre les interfaces de bouclage": "labelled ping between the loopback interfaces",
    "valeur du segment routing": "segment routing value",
    "effet du drapeau no-PHP": "effect of the no-PHP flag",
    "Partie 3 — BFD (site bfd)": "Part 3 — BFD (site bfd)",
    "Détecter les pannes avec BFD": "Detecting failures with BFD",
    """
Les routeurs `bfd_r1`, `bfd_r2`, `bfd_r3` et `bfd_r4` forment un carré ; l'hôte `bfd_h1` est derrière
`bfd_r1`, l'hôte `bfd_h4` derrière `bfd_r4`. Le lien `bfd_l12` entre `bfd_r1` et `bfd_r2` passe par
`bfd_sw`, un pont de l'opérateur (sans terminal) : quand il tombe en panne, les interfaces des
routeurs restent actives. Les métriques ({backup} sur `bfd_l13` et `bfd_l34`) font passer le trafic
par `bfd_l12` et `bfd_r2` ; le chemin par `bfd_r3` sert de secours. Les quatre routeurs régénèrent
leurs LSP sans attendre : `lsp-gen-interval 1` est déjà configuré (section @@ref:detection@@).

1. Lancez `ping -i 0.2 bfd_h4` depuis `bfd_h1`, puis une évaluation : elle coupe `bfd_sw` pendant
   {cut} s. Combien de temps le trafic est-il interrompu ? Regardez `show isis neighbor` sur `bfd_r1`
   pendant la coupure : l'adjacence avec `bfd_r2` tombe-t-elle ?
2. Sur `bfd_r1` et `bfd_r2`, créez le profil BFD **`{profile}`** (réception et émission toutes les
   **{interval} ms**, multiplicateur **{mult}**) et protégez avec lui l'adjacence IS-IS du lien
   `bfd_l12` (section @@ref:bfd@@). Vérifiez la session (`show bfd peers`) et `show isis neighbor
   detail`, puis recommencez la mesure.
3. Pour comparer, réglez les temporisateurs d'IS-IS du lien `bfd_l34`, à ses deux extrémités : un
   IIH par seconde, multiplicateur 3. Regardez le temps restant affiché par `show isis neighbor`
   sur `bfd_r3`.
""": """
The routers `bfd_r1`, `bfd_r2`, `bfd_r3` and `bfd_r4` form a square; the host `bfd_h1` is behind
`bfd_r1`, the host `bfd_h4` behind `bfd_r4`. The link `bfd_l12` between `bfd_r1` and `bfd_r2` goes
through `bfd_sw`, a bridge of the operator (no terminal): when it fails, the interfaces of the
routers stay up. The metrics ({backup} on `bfd_l13` and `bfd_l34`) send the traffic through
`bfd_l12` and `bfd_r2`; the path through `bfd_r3` is the backup. The four routers regenerate
their LSPs without waiting: `lsp-gen-interval 1` is already configured (section @@ref:detection@@).

1. Run `ping -i 0.2 bfd_h4` from `bfd_h1`, then an evaluation: it cuts `bfd_sw` for {cut} s. How
   long is the traffic interrupted? Look at `show isis neighbor` on `bfd_r1` during the cut: does
   the adjacency with `bfd_r2` go down?
2. On `bfd_r1` and `bfd_r2`, create the BFD profile **`{profile}`** (receive and transmit every
   **{interval} ms**, multiplier **{mult}**) and protect the IS-IS adjacency of the link `bfd_l12`
   with it (section @@ref:bfd@@). Check the session (`show bfd peers`) and
   `show isis neighbor detail`, then repeat the measurement.
3. For comparison, set the IS-IS timers of the link `bfd_l34`, at both its ends: one IIH per
   second, multiplier 3. Look at the remaining time shown by `show isis neighbor` on `bfd_r3`.
""",
    """
**Indice 1.** Le profil BFD, les deux lignes `isis bfd` de l'interface et les commandes de contrôle sont à la fin de la
section @@ref:bfd@@ ; les temporisateurs des IIH et la différence entre une coupure franche et une panne
silencieuse, dans la section @@ref:detection@@.
""": """
**Hint 1.** The BFD profile, the two `isis bfd` lines of the interface and the commands to check them are at the end
of section @@ref:bfd@@; the timers of the IIHs and the difference between a clean cut and a silent
failure, in section @@ref:detection@@.
""",
    """
**Indice 2.**

- Faites la mesure de l'étape 1 **avant** de configurer BFD : la question suivante demande sa durée.
- Le lien `bfd_l12` n'a pas le même nom d'interface des deux côtés : `eth1` sur `bfd_r1`, `eth0` sur
  `bfd_r2`.
- Tant qu'un seul routeur demande BFD, `show bfd peers` indique `Status: down`, et l'adjacence IS-IS reste
  `Up`.
- `isis bfd profile` accepte un nom de profil qui n'existe pas (attention aux majuscules) : la session
  s'établit alors avec les valeurs par défaut. Lisez les intervalles et le multiplicateur dans
  `Local timers` **et** `Remote timers`.
- Les temporisateurs des IIH s'appliquent à l'émission : ce que `bfd_r3` affiche dépend du réglage de
  `bfd_r4`.
""": """
**Hint 2.**

- Do the measurement of step 1 **before** configuring BFD: the next question asks for its length.
- The link `bfd_l12` does not have the same interface name on both sides: `eth1` on `bfd_r1`, `eth0` on
  `bfd_r2`.
- As long as only one router asks for BFD, `show bfd peers` says `Status: down`, and the IS-IS adjacency
  stays `Up`.
- `isis bfd profile` accepts the name of a profile that does not exist (mind the capital letters): the
  session then comes up with the default values. Read the intervals and the multiplier in `Local timers`
  **and** `Remote timers`.
- The timers of the IIHs apply to sending: what `bfd_r3` displays depends on the setting of `bfd_r4`.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` **et** sur `bfd_r2` :

```
bfd
 profile {profile}
  detect-multiplier {mult}
  receive-interval {interval}
  transmit-interval {interval}
 exit
exit
```

puis sur `bfd_r1` :

```
interface {if1}
 isis bfd
 isis bfd profile {profile}
exit
```

et sur `bfd_r2` :

```
interface {if2}
 isis bfd
 isis bfd profile {profile}
exit
```

Pour l'étape 3, sur `bfd_r3` :

```
interface {if3}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

et sur `bfd_r4` :

```
interface {if4}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

Terminez chaque fois par `end` et `write`.
""": """
**Hint 3.** In `vtysh`, after `configure terminal`, on `bfd_r1` **and** on `bfd_r2`:

```
bfd
 profile {profile}
  detect-multiplier {mult}
  receive-interval {interval}
  transmit-interval {interval}
 exit
exit
```

then on `bfd_r1`:

```
interface {if1}
 isis bfd
 isis bfd profile {profile}
exit
```

and on `bfd_r2`:

```
interface {if2}
 isis bfd
 isis bfd profile {profile}
exit
```

For step 3, on `bfd_r3`:

```
interface {if3}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

and on `bfd_r4`:

```
interface {if4}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

End each time with `end` and `write`.
""",
    """
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *holding time* (30 s) : l'adjacence ne tombe
pas et le trafic est perdu pendant toute la coupure. Avec BFD, la session tombe au bout de
{mult} × {interval} = {detection} ms, IS-IS retire l'adjacence et le trafic passe par `bfd_r3` en moins
d'une seconde ; il revient par `bfd_r2` quand l'adjacence se reforme, après la coupure.

Évaluation : `bfd_profile` (2 : le profil de chaque routeur), `bfd_isis` (2 : `isis bfd` sur chaque
interface), `bfd_up` (4 : la session vue de chaque côté), `bfd_timers` (4 : intervalles et
multiplicateur négociés, de chaque côté), `bfd_isis_neighbor` (2 : BFD actif sur l'adjacence vue par
`bfd_r1`), `bfd_failover` (8 : coupure mesurée de moins de {max_outage:g} s, comptée avec la session
BFD), `bfd_hello` (4 : temporisateurs de `bfd_l34`, 2 par extrémité).
""": """
**Solution.**

{solution}

Without BFD, the cut of {cut} s is shorter than the *holding time* (30 s): the adjacency does not
go down and the traffic is lost during the whole cut. With BFD, the session goes down after
{mult} × {interval} = {detection} ms, IS-IS removes the adjacency and the traffic goes through
`bfd_r3` in less than a second; it comes back through `bfd_r2` when the adjacency forms again,
after the cut.

Evaluation: `bfd_profile` (2: the profile of each router), `bfd_isis` (2: `isis bfd` on each
interface), `bfd_up` (4: the session seen from each side), `bfd_timers` (4: intervals and
multiplier negotiated, on each side), `bfd_isis_neighbor` (2: BFD active on the adjacency seen by
`bfd_r1`), `bfd_failover` (8: measured outage of less than {max_outage:g} s, counted with the BFD
session), `bfd_hello` (4: timers of `bfd_l34`, 2 per end).
""",
    "Observations sur le site bfd": "Observations on the bfd site",
    """
- port UDP des paquets de contrôle BFD : @@{{port:[0-9]+}}@@
- temps de détection d'une panne par la session BFD de `bfd_r1`, en millisecondes :
  @@{{detection:[0-9]+}}@@
- *holding time* par défaut d'une adjacence IS-IS dans FRR, en secondes : @@{{hold:[0-9]+}}@@
- durée de l'interruption du trafic, en secondes, quand `bfd_sw` est coupé pendant {cut} s, sans
  BFD : @@{{outage:[0-9]+}}@@
- temps restant maximal de l'adjacence avec `bfd_r4` affiché par `bfd_r3`, une fois les
  temporisateurs de `bfd_l34` réglés : @@{{fast_hold:[0-9]+}}@@
- pendant la coupure du pont, l'interface `eth1` de `bfd_r1` est :
  @@{{interface:>active (up)>>>up|inactive (down)>>>down|sans adresse>>>no_address}}@@
- pendant la coupure, avec BFD, le trafic de `bfd_h1` vers `bfd_h4` passe par :
  @@{{path:>bfd_r3>>>r3|bfd_r2>>>r2|nulle part>>>nowhere}}@@
""": """
- UDP port of the BFD control packets: @@{{port:[0-9]+}}@@
- detection time of a failure by the BFD session of `bfd_r1`, in milliseconds:
  @@{{detection:[0-9]+}}@@
- default *holding time* of an IS-IS adjacency in FRR, in seconds: @@{{hold:[0-9]+}}@@
- length of the traffic interruption, in seconds, when `bfd_sw` is cut for {cut} s, without
  BFD: @@{{outage:[0-9]+}}@@
- maximum remaining time of the adjacency with `bfd_r4` shown by `bfd_r3`, once the timers of
  `bfd_l34` are set: @@{{fast_hold:[0-9]+}}@@
- during the cut of the bridge, the interface `eth1` of `bfd_r1` is:
  @@{{interface:>up (active)>>>up|down (inactive)>>>down|without an address>>>no_address}}@@
- during the cut, with BFD, the traffic from `bfd_h1` to `bfd_h4` goes through:
  @@{{path:>bfd_r3>>>r3|bfd_r2>>>r2|nowhere>>>nowhere}}@@
""",
    """
**Indice 1.** Le port de BFD et la formule du temps de détection sont dans la section @@ref:bfd@@ ; le *holding time*
par défaut et l'état de l'interface pendant une panne silencieuse, dans la section @@ref:detection@@. La
durée de l'interruption se mesure avec le `ping` de l'étape 1, le temps restant se lit dans la colonne
`Holdtime` de `show isis neighbor` sur `bfd_r3`, et le chemin de secours est décrit dans la question
précédente.
""": """
**Hint 1.** The port of BFD and the formula of the detection time are in section @@ref:bfd@@; the default *holding
time* and the state of the interface during a silent failure, in section @@ref:detection@@. The length of
the interruption is measured with the `ping` of step 1, the remaining time is read in the `Holdtime`
column of `show isis neighbor` on `bfd_r3`, and the backup path is described in the previous question.
""",
    """
**Indice 2.**

- Le temps de détection se calcule avec les valeurs de **votre** profil, celles que `show bfd peers`
  affiche sur `bfd_r1`, et non avec celles de l'exemple du cours.
- Avec `ping -i 0.2`, chaque `icmp_seq` qui manque vaut 0,2 s. Comparez aussi la durée de la coupure au
  *holding time* : sans BFD, l'adjacence a-t-elle le temps de tomber ?
- `Holdtime` diminue entre deux IIH : relancez `show isis neighbor` plusieurs fois et gardez la plus
  grande valeur, une fois les **deux** extrémités de `bfd_l34` réglées.
""": """
**Hint 2.**

- The detection time is computed with the values of **your** profile, those that `show bfd peers` displays
  on `bfd_r1`, not with those of the example of the course.
- With `ping -i 0.2`, each missing `icmp_seq` stands for 0.2 s. Compare the length of the cut with the
  *holding time* too: without BFD, does the adjacency have the time to go down?
- `Holdtime` decreases between two IIHs: run `show isis neighbor` several times and keep the largest
  value, once **both** ends of `bfd_l34` are set.
""",
    """
**Indice 3.** Sur `bfd_r1`, une fois la session établie, le port de destination des paquets (le nombre après la seconde
adresse) :

```
tcpdump -c 5 -ni {if1} udp
```

Toujours sur `bfd_r1`, multipliez `Detect-multiplier` par `Receive interval`, dans `Local timers` :

```
vtysh -c 'show bfd peers'
```

Pendant qu'une évaluation coupe le pont, sur `bfd_r1` puis sur `bfd_h1` :

```
ip link show {if1}
```

```
traceroute -n -q 1 -w 1 bfd_h4
```

L'interruption sans BFD : le nombre d'`icmp_seq` absents, multiplié par 0,2 s et arrondi à la seconde.
""": """
**Hint 3.** On `bfd_r1`, once the session is up, the destination port of the packets (the number after the second
address):

```
tcpdump -c 5 -ni {if1} udp
```

Still on `bfd_r1`, multiply `Detect-multiplier` by `Receive interval`, under `Local timers`:

```
vtysh -c 'show bfd peers'
```

While an evaluation cuts the bridge, on `bfd_r1` then on `bfd_h1`:

```
ip link show {if1}
```

```
traceroute -n -q 1 -w 1 bfd_h4
```

The interruption without BFD: the number of missing `icmp_seq`, multiplied by 0.2 s and rounded to the
second.
""",
    """
**Solution.** **3784** ; **{detection}** ms ({mult} × {interval}) ; **30** s ; **{cut}** s (toute
la coupure : l'adjacence ne tombe pas) ; **3** s ; **active (up)** ; **`bfd_r3`**.

Évaluation : `bfd_q_port`, `bfd_q_detection`, `bfd_q_hold`, `bfd_q_outage`, `bfd_q_fast_hold` (1
chacun) et, pour l'enseignant seulement, `bfd_q_interface`, `bfd_q_path` (1 chacun).
""": """
**Solution.** **3784**; **{detection}** ms ({mult} × {interval}); **30** s; **{cut}** s (the
whole cut: the adjacency does not go down); **3** s; **up (active)**; **`bfd_r3`**.

Evaluation: `bfd_q_port`, `bfd_q_detection`, `bfd_q_hold`, `bfd_q_outage`, `bfd_q_fast_hold` (1
each) and, for the instructor only, `bfd_q_interface`, `bfd_q_path` (1 each).
""",
    "profil BFD": "BFD profile",
    "BFD demandé par IS-IS sur bfd_l12": "BFD requested by IS-IS on bfd_l12",
    "session BFD établie": "BFD session established",
    "temporisateurs BFD": "BFD timers",
    "IS-IS client de la session BFD": "IS-IS client of the BFD session",
    "trafic rétabli en moins de 3 s après une panne silencieuse": "traffic restored in less than 3 s after a silent failure",
    "temporisateurs d'IS-IS de bfd_l34": "IS-IS timers of bfd_l34",
    "valeur de BFD ou d'IS-IS": "BFD or IS-IS value",
    "état de l'interface pendant la panne": "state of the interface during the failure",
    "chemin de secours": "backup path",
    "Bonus — TI-LFA (site tl)": "Bonus — TI-LFA (site tl)",
    "Protection TI-LFA (bonus)": "TI-LFA protection (bonus)",
    """
Les routeurs `tl_r1`, `tl_r2`, `tl_r3` et `tl_r4` forment un carré (métriques IS-IS : {metrics}).
IS-IS et le segment routing y fonctionnent (SRGB par défaut, 16000 à 23999 ; l'index du prefix-SID
de `tl_rN` est N). Seul `tl_r1` a un terminal ; il joint `tl_r3` par `tl_r2` (section @@ref:tilfa@@).

1. Regardez la route de `tl_r1` vers l'interface de bouclage de `tl_r3` (`show ip route {r3}`).
2. Activez sur les deux interfaces de `tl_r1` la protection TI-LFA **de nœud** au niveau 2 : le
   secours doit éviter `tl_r2` tout entier.
3. Regardez à nouveau la route : par où passe le secours, avec quels labels ? `show isis
   fast-reroute summary` compte les destinations protégées.
""": """
The routers `tl_r1`, `tl_r2`, `tl_r3` and `tl_r4` form a square (IS-IS metrics: {metrics}).
IS-IS and segment routing run there (default SRGB, 16000 to 23999; the prefix-SID index of
`tl_rN` is N). Only `tl_r1` has a terminal; it reaches `tl_r3` through `tl_r2` (section
@@ref:tilfa@@).

1. Look at the route of `tl_r1` to the loopback interface of `tl_r3` (`show ip route {r3}`).
2. Enable TI-LFA **node** protection at level 2 on both interfaces of `tl_r1`: the backup must
   avoid `tl_r2` entirely.
3. Look at the route again: which way does the backup go, with which labels?
   `show isis fast-reroute summary` counts the protected destinations.
""",
    """
**Indice 1.** La ligne à mettre sur chaque interface, la différence entre protection de lien et protection de nœud et
les deux commandes de contrôle sont dans la section @@ref:tilfa@@.
""": """
**Hint 1.** The line to put on each interface, the difference between link protection and node protection and the two
commands to check them are in section @@ref:tilfa@@.
""",
    """
**Indice 2.**

- Le secours est la ligne qui commence par `b` sous la route, dans `show ip route {r3}` ; `ip route` ne
  le montre pas.
- La route vers `tl_r3` est la même avec la protection de lien seule : elle ne dit pas si
  `node-protection` est bien là. Vérifiez les deux interfaces dans `show running-config`.
- Avec la protection de nœud, les interfaces de bouclage de `tl_r2` et de `tl_r4` n'ont pas de secours :
  c'est normal, on ne peut pas éviter le routeur que l'on veut joindre.
""": """
**Hint 2.**

- The backup is the line that begins with `b` under the route, in `show ip route {r3}`; `ip route` does
  not show it.
- The route to `tl_r3` is the same with link protection alone: it does not tell whether
  `node-protection` is there. Check both interfaces in `show running-config`.
- With node protection, the loopback interfaces of `tl_r2` and `tl_r4` have no backup: this is normal, the
  router one wants to reach cannot be avoided.
""",
    """
**Indice 3.** Sur `tl_r1`, dans `vtysh`, après `configure terminal` :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
exit
interface eth1
 isis fast-reroute ti-lfa level-2 node-protection
exit
```

puis `end` et `write`, et quelques secondes après `show ip route {r3}`.
""": """
**Hint 3.** On `tl_r1`, in `vtysh`, after `configure terminal`:

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
exit
interface eth1
 isis fast-reroute ti-lfa level-2 node-protection
exit
```

then `end` and `write`, and a few seconds later `show ip route {r3}`.
""",
    """
**Solution.**

{solution}

Le secours vers `{r3}` part vers `tl_r4` (`{eth}`) ; sa pile de labels se termine par le prefix-SID
de `tl_r3` (16003). Le calcul est fait d'avance : zebra garde le secours prêt sans l'installer dans le
noyau.

Évaluation (bonus) : `tl_backup` (3 : une route de secours vers `tl_r3`), `tl_node` (1 : protection
de nœud sur les deux interfaces), `tl_repair` (2 : secours par `tl_r4`, pile terminée par le
prefix-SID de `tl_r3`).
""": """
**Solution.**

{solution}

The backup to `{r3}` leaves towards `tl_r4` (`{eth}`); its label stack ends with the prefix-SID of
`tl_r3` (16003). The computation is done in advance: zebra keeps the backup ready without
installing it in the kernel.

Evaluation (bonus): `tl_backup` (3: a backup route to `tl_r3`), `tl_node` (1: node protection on
both interfaces), `tl_repair` (2: backup through `tl_r4`, stack ending with the prefix-SID of
`tl_r3`).
""",
    "route de secours vers tl_r3": "backup route to tl_r3",
    "protection de nœud": "node protection",
    "secours par tl_r4 vers le prefix-SID de tl_r3": "backup through tl_r4 to the prefix-SID of tl_r3",
}, 'de': {
    "IS-IS : IPv6 multi-topologie, segment routing et BFD": "IS-IS: IPv6-Multi-Topologie, Segment Routing und BFD",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Rappels sur IS-IS": "Wiederholung: IS-IS",
    """
IS-IS est un protocole de routage à état de liens : chaque routeur (*IS*) décrit ses voisins et ses
préfixes dans des **LSP** inondées à tout le domaine, et calcule ses routes avec l'algorithme SPF.
Il est transporté directement dans les trames Ethernet (pas dans IP) et ses PDU sont des listes de
**TLV** : une fonction nouvelle est un TLV de plus. Un routeur est identifié par son **NET**, par
exemple `49.0001.0100.0003.1002.00` : l'aire `49.0001`, le **system-id** `0100.0003.1002`, le
sélecteur `00`. Dans ce TP, tous les routeurs sont au niveau 2 d'une seule aire par site et les liens
entre routeurs sont point à point (`isis network point-to-point`).

```
router isis CORE
 net 49.0001.0100.0003.1002.00
 is-type level-2-only
interface eth1
 ip router isis CORE
 isis network point-to-point
```

| commande | ce qu'elle montre |
|----------|-------------------|
| `show isis neighbor [detail]` | les adjacences (avec l'état BFD dans `detail`) |
| `show isis interface [detail]` | les interfaces : métrique, temporisateurs |
| `show isis database [detail]` | les LSP et leur contenu (TLV) |
| `show isis route` | les routes IPv4 et IPv6 calculées par IS-IS |
| `show isis topology` | les arbres des plus courts chemins, par famille |
| `show ip route`, `show ipv6 route` | les routes de zebra, avec leurs labels |
""": """
IS-IS ist ein Link-State-Routingprotokoll: Jeder Router (*IS*) beschreibt seine Nachbarn und seine
Präfixe in **LSPs**, die in die gesamte Domäne geflutet werden, und berechnet seine Routen mit dem
SPF-Algorithmus. Es wird direkt in Ethernet-Frames transportiert (nicht in IP), und seine PDUs sind
Listen von **TLVs**: Eine neue Funktion ist ein TLV mehr. Ein Router wird durch seinen **NET**
identifiziert, zum Beispiel `49.0001.0100.0003.1002.00`: die Area `49.0001`, die **System-ID**
`0100.0003.1002`, der Selektor `00`. In diesem Labor befinden sich alle Router auf Level 2 einer
einzigen Area pro Standort, und die Links zwischen den Routern sind Punkt-zu-Punkt-Links
(`isis network point-to-point`).

```
router isis CORE
 net 49.0001.0100.0003.1002.00
 is-type level-2-only
interface eth1
 ip router isis CORE
 isis network point-to-point
```

| Befehl | was er zeigt |
|----------|-------------------|
| `show isis neighbor [detail]` | die Nachbarschaften (mit dem BFD-Zustand in `detail`) |
| `show isis interface [detail]` | die Interfaces: Metrik, Timer |
| `show isis database [detail]` | die LSPs und ihr Inhalt (TLVs) |
| `show isis route` | die von IS-IS berechneten IPv4- und IPv6-Routen |
| `show isis topology` | die Bäume der kürzesten Pfade, pro Adressfamilie |
| `show ip route`, `show ipv6 route` | die Routen von zebra, mit ihren Labels |
""",
    "IS-IS et IPv6": "IS-IS und IPv6",
    """
IPv6 n'a pas demandé de nouvelle version d'IS-IS (contrairement à OSPF, remplacé par OSPFv3 pour
IPv6) : quelques TLV de plus suffisent (RFC 5308).

| TLV | contenu |
|-----|---------|
| 129 | protocoles supportés : NLPID `0xCC` (IPv4) et `0x8E` (IPv6) |
| 232 | adresses IPv6 de l'interface (dans les IIH : l'adresse **lien-local**) |
| 236 | préfixes IPv6 (*IPv6 reachability*) |

- Les prochains sauts des routes IPv6 sont les adresses **lien-local** des voisins (`fe80::…`),
  apprises dans les IIH.
- Dans FRR, `ipv6 router isis NOM` sur chaque interface (à côté de `ip router isis NOM`) ; les
  routeurs doivent relayer IPv6 (`net.ipv6.conf.all.forwarding=1`, déjà fait).
- `show isis route` affiche les deux familles ; `ip -6 route` les routes IPv6 installées
  (`proto isis`).
""": """
Für IPv6 war keine neue Version von IS-IS nötig (anders als bei OSPF, das für IPv6 durch OSPFv3
ersetzt wurde): Einige zusätzliche TLVs genügen (RFC 5308).

| TLV | Inhalt |
|-----|---------|
| 129 | unterstützte Protokolle: NLPID `0xCC` (IPv4) und `0x8E` (IPv6) |
| 232 | IPv6-Adressen des Interfaces (in den IIHs: die **Link-Local**-Adresse) |
| 236 | IPv6-Präfixe (*IPv6 reachability*) |

- Die Next Hops der IPv6-Routen sind die **Link-Local**-Adressen der Nachbarn (`fe80::…`), die aus
  den IIHs gelernt werden.
- In FRR kommt `ipv6 router isis NAME` auf jedes Interface (neben `ip router isis NAME`); die
  Router müssen IPv6 weiterleiten (`net.ipv6.conf.all.forwarding=1`, bereits erledigt).
- `show isis route` zeigt beide Adressfamilien, `ip -6 route` die installierten IPv6-Routen
  (`proto isis`).
""",
    "Topologie unique et multi-topologie": "Einzeltopologie und Multi-Topologie",
    """
Par défaut IS-IS est en **topologie unique** (*single topology*) : un seul graphe sert au calcul
des routes IPv4 et IPv6. Cela suppose que **tous les liens** portent les deux protocoles. Si un lien
ne porte que IPv4, un routeur peut choisir pour IPv6 un chemin qui passe par ce lien : le routeur
suivant, qui ne peut pas l'emprunter, renvoie le paquet par ailleurs, parfois vers celui qui le lui
a envoyé — une **boucle** ou un **trou noir** pour IPv6, alors qu'un autre chemin, plus long,
aurait fonctionné.

La **multi-topologie** (MT, RFC 5120) donne à chaque famille son propre graphe et son propre calcul
SPF. Chaque topologie a un identifiant (MT ID) : 0 pour IPv4 unicast, **2 pour IPv6 unicast**. Les
TLV changent :

| TLV | contenu |
|-----|---------|
| 229 | topologies du routeur (dans les IIH et les LSP) |
| 222 | voisins IS d'une topologie (*MT IS reachability*) |
| 237 | préfixes IPv6 de la topologie IPv6 (*MT IPv6 reachability*) |

Un voisin ne compte dans la topologie IPv6 que si IPv6 fonctionne avec lui sur ce lien : un lien
sans IPv6 disparaît du graphe IPv6 et le calcul IPv6 passe par ailleurs, sans toucher aux routes
IPv4. Dans FRR :

```
router isis CORE
 topology ipv6-unicast
```

à faire sur **tous** les routeurs. `show isis topology` affiche alors deux arbres différents et
`show isis database detail` les TLV `MT`.
""": """
Standardmäßig arbeitet IS-IS mit **Einzeltopologie** (*single topology*): Ein einziger Graph dient
zur Berechnung der IPv4- und der IPv6-Routen. Das setzt voraus, dass **alle Links** beide Protokolle
transportieren. Transportiert ein Link nur IPv4, kann ein Router für IPv6 einen Pfad über diesen
Link wählen: Der nächste Router, der ihn nicht benutzen kann, schickt das Paket woandershin,
manchmal zurück zu dem Router, der es ihm geschickt hat — eine **Schleife** oder ein **Blackhole**
für IPv6, obwohl ein anderer, längerer Pfad funktioniert hätte.

Die **Multi-Topologie** (MT, RFC 5120) gibt jeder Adressfamilie ihren eigenen Graphen und ihre
eigene SPF-Berechnung. Jede Topologie hat eine Kennung (MT ID): 0 für IPv4 Unicast, **2 für IPv6
Unicast**. Die TLVs ändern sich:

| TLV | Inhalt |
|-----|---------|
| 229 | Topologien des Routers (in den IIHs und den LSPs) |
| 222 | IS-Nachbarn einer Topologie (*MT IS reachability*) |
| 237 | IPv6-Präfixe der IPv6-Topologie (*MT IPv6 reachability*) |

Ein Nachbar zählt nur dann zur IPv6-Topologie, wenn IPv6 mit ihm auf diesem Link funktioniert: Ein
Link ohne IPv6 verschwindet aus dem IPv6-Graphen, und die IPv6-Berechnung nimmt einen anderen Weg,
ohne die IPv4-Routen zu berühren. In FRR:

```
router isis CORE
 topology ipv6-unicast
```

auf **allen** Routern einzurichten. `show isis topology` zeigt dann zwei verschiedene Bäume und
`show isis database detail` die `MT`-TLVs.
""",
    "Le segment routing avec IS-IS": "Segment Routing mit IS-IS",
    """
Le **segment routing** (RFC 8402) est un routage par la source : le routeur d'entrée écrit le
chemin dans le paquet sous forme de **segments**, et le cœur ne garde aucun état par chemin. En
**SR-MPLS**, un segment est un label MPLS, et il n'y a **pas de LDP** : les labels sont annoncés par
l'IGP, ici IS-IS (RFC 8667).

- Chaque routeur réserve un bloc de labels, le **SRGB** (*SR Global Block*), qu'il annonce dans le
  TLV **242** (*Router Capability*), sous-TLV *SR-Capabilities*. FRR prend 16000 à 23999 par défaut.
- Un **prefix-SID** désigne un préfixe, en général l'adresse de bouclage d'un routeur, par un
  **index** unique dans le domaine, annoncé dans le sous-TLV *Prefix-SID* (**3**) du TLV 135 qui
  porte le préfixe.
- Le label à utiliser vers un préfixe est **le SRGB du prochain saut + l'index** : avec le même
  SRGB partout, c'est le même label tout le long du chemin ; un routeur qui a son propre SRGB reçoit
  des labels différents, et son voisin en amont en tient compte.
- Le routeur d'entrée impose le label et l'envoie au prochain saut du plus court chemin ; chaque
  routeur échange le label contre celui du routeur suivant.
- **PHP** : l'avant-dernier routeur retire le label et le dernier n'a plus qu'une recherche IP. Avec
  le drapeau **no-PHP** (`no-php-flag`), il l'échange contre le label du dernier routeur, qui le
  retire lui-même ; avec `explicit-null`, contre le label 0.
- IS-IS annonce aussi des **adjacency-SID** (un label local par voisin, pris dans le SRLB, 15000 à
  15999 dans FRR) qui forcent le passage par un lien précis.

```
router isis CORE
 segment-routing on
 segment-routing global-block 17000 24999
 segment-routing prefix 10.0.31.1/32 index 1
```

`show isis segment-routing node` affiche le SRGB de chaque routeur, `show isis database detail`
les prefix-SID, `show mpls table` et `ip -f mpls route` les labels installés, `ip route` les labels
imposés (`encap mpls 17004`), `tcpdump -nei ethX mpls` les labels qui passent.

### @@sec:mpls-linux@@ MPLS sous Linux

Le noyau commute les labels quand `net.mpls.platform_labels` (taille de la table des labels, 0 par
défaut) est assez grand et que `net.mpls.conf.<interface>.input=1` sur les interfaces qui reçoivent
des paquets étiquetés : c'est déjà fait sur les sites `sr` et `tl`. Un label se lit dans `ip -f mpls
route` : `17004 as to 30004 via inet 10.0.32.6 dev eth1` est un échange, `17004 via inet …` un
retrait vers un voisin, `17004 dev lo` un retrait avant livraison locale.
""": """
**Segment Routing** (RFC 8402) ist Source Routing: Der Eingangsrouter schreibt den Pfad in Form von
**Segmenten** in das Paket, und der Kern des Netzes hält keinen Zustand pro Pfad. Bei **SR-MPLS** ist
ein Segment ein MPLS-Label, und es gibt **kein LDP**: Die Labels werden vom IGP angekündigt, hier
von IS-IS (RFC 8667).

- Jeder Router reserviert einen Label-Block, den **SRGB** (*SR Global Block*), den er im TLV **242**
  (*Router Capability*), Sub-TLV *SR-Capabilities*, ankündigt. FRR verwendet standardmäßig 16000 bis
  23999.
- Eine **Prefix-SID** bezeichnet ein Präfix, meist die Loopback-Adresse eines Routers, durch einen
  in der Domäne eindeutigen **Index**, der im Sub-TLV *Prefix-SID* (**3**) des TLV 135 angekündigt
  wird, das das Präfix trägt.
- Das Label in Richtung eines Präfixes ist **der SRGB des Next Hop + der Index**: Mit demselben SRGB
  überall ist es entlang des ganzen Pfades dasselbe Label; ein Router mit eigenem SRGB erhält andere
  Labels, und sein Upstream-Nachbar berücksichtigt das.
- Der Eingangsrouter setzt das Label auf und schickt das Paket an den Next Hop des kürzesten Pfades;
  jeder Router tauscht das Label gegen das des nächsten Routers aus.
- **PHP**: Der vorletzte Router entfernt das Label, und dem letzten bleibt nur noch ein IP-Lookup.
  Mit dem Flag **no-PHP** (`no-php-flag`) tauscht er es gegen das Label des letzten Routers aus, der
  es selbst entfernt; mit `explicit-null` gegen das Label 0.
- IS-IS kündigt auch **Adjacency-SIDs** an (ein lokales Label pro Nachbar, aus dem SRLB genommen,
  15000 bis 15999 in FRR), die den Weg über einen bestimmten Link erzwingen.

```
router isis CORE
 segment-routing on
 segment-routing global-block 17000 24999
 segment-routing prefix 10.0.31.1/32 index 1
```

`show isis segment-routing node` zeigt den SRGB jedes Routers, `show isis database detail` die
Prefix-SIDs, `show mpls table` und `ip -f mpls route` die installierten Labels, `ip route` die
aufgesetzten Labels (`encap mpls 17004`), `tcpdump -nei ethX mpls` die vorbeikommenden Labels.

### @@sec:mpls-linux@@ MPLS unter Linux

Der Kernel vermittelt Labels, wenn `net.mpls.platform_labels` (Größe der Label-Tabelle,
standardmäßig 0) groß genug ist und `net.mpls.conf.<interface>.input=1` auf den Interfaces gesetzt
ist, die gelabelte Pakete empfangen: Das ist an den Standorten `sr` und `tl` bereits erledigt. Ein
Label liest man in `ip -f mpls route`: `17004 as to 30004 via inet 10.0.32.6 dev eth1` ist ein
Austausch, `17004 via inet …` ein Entfernen in Richtung eines Nachbarn, `17004 dev lo` ein Entfernen
vor der lokalen Zustellung.
""",
    "Détecter les pannes : temporisateurs et BFD": "Ausfälle erkennen: Timer und BFD",
    """
Un routeur IS-IS découvre la panne d'un voisin de deux façons :

- **coupure franche** (l'interface passe *down*) : il le sait immédiatement, retire l'adjacence,
  inonde une nouvelle LSP ; tous recalculent leurs routes en moins d'une seconde ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : un commutateur ou
  un équipement de transmission entre les deux, un processus bloqué) : seule l'absence d'IIH la
  révèle, au bout du *holding time* — **30 s** par défaut dans FRR (un IIH toutes les 3 s,
  multiplicateur 10). Pendant tout ce temps le trafic part vers un voisin qui ne répond plus.

On peut réduire les temporisateurs d'IS-IS (`isis hello-interval 1` et `isis hello-multiplier 3`
en mode interface : 3 s). Ils s'appliquent à l'émission : c'est le voisin qui en profite. Descendre
sous la seconde avec des IIH n'est pas raisonnable : ce sont de grosses trames (remplies jusqu'à la
MTU), traitées par le démon.

Une fois la panne détectée, il faut encore inonder les LSP et recalculer les routes. FRR espace les
générations d'une même LSP de 30 s au plus (`lsp-gen-interval`, mode `router isis`) et les calculs
SPF d'une seconde (`spf-interval`) : un réseau qui doit converger vite règle `lsp-gen-interval 1`,
sans quoi les routeurs voisins de la panne peuvent se renvoyer le trafic le temps que leurs LSP
soient régénérées.

### @@sec:bfd@@ BFD

**BFD** (*Bidirectional Forwarding Detection*, RFC 5880 ; RFC 5881 pour un saut) est un protocole
léger qui ne fait qu'une chose : vérifier, plusieurs fois par seconde, qu'un voisin répond.

- Une **session** BFD relie deux adresses ; elle est demandée par un protocole client (ici IS-IS,
  pour chaque adjacence), qui est prévenu dès qu'elle tombe et retire alors l'adjacence sans
  attendre le *holding time*.
- Les paquets de contrôle voyagent en **UDP**, port **3784** (un saut), par le même chemin que le
  trafic.
- Chaque extrémité annonce l'intervalle minimal auquel elle veut **recevoir** (`receive-interval`)
  et auquel elle peut **émettre** (`transmit-interval`) ; l'intervalle réel dans un sens est le plus
  grand des deux. La session tombe quand rien n'est arrivé pendant **multiplicateur × intervalle**
  (*detection time*) : avec 3 × 300 ms, une panne est vue en 900 ms.
- Le mode *echo* (des paquets que le voisin renvoie sans les traiter) permet des intervalles encore
  plus courts ; il n'est pas utilisé ici.

Dans FRR, `bfdd` (activé dans `/etc/frr/daemons`) gère les sessions, et un **profil** regroupe les
réglages (FRR n'écrit pas dans la configuration les valeurs par défaut : multiplicateur 3,
intervalles de 300 ms) :

```
bfd
 profile FAST
  detect-multiplier 3
  receive-interval 300
  transmit-interval 300
 exit
exit
interface eth1
 isis bfd
 isis bfd profile FAST
```

`show bfd peers` affiche les sessions (`Status: up`) et les intervalles des deux extrémités ;
`show isis neighbor detail` indique `BFD is active, status Up` pour chaque adjacence protégée.
""": """
Ein IS-IS-Router bemerkt den Ausfall eines Nachbarn auf zwei Arten:

- **harte Unterbrechung** (das Interface geht auf *down*): Er weiß es sofort, entfernt die
  Nachbarschaft, flutet eine neue LSP; alle berechnen ihre Routen in weniger als einer Sekunde neu;
- **stiller Ausfall** (das Interface bleibt *up*, aber der Nachbar antwortet nicht mehr: ein Switch
  oder ein Übertragungsgerät zwischen den beiden, ein hängender Prozess): Nur das Ausbleiben der IIHs
  verrät ihn, nach Ablauf der *holding time* — **30 s** standardmäßig in FRR (ein IIH alle 3 s,
  Multiplikator 10). Während dieser ganzen Zeit geht der Verkehr zu einem Nachbarn, der nicht mehr
  antwortet.

Man kann die Timer von IS-IS verkürzen (`isis hello-interval 1` und `isis hello-multiplier 3` im
Interface-Modus: 3 s). Sie gelten für das Senden: Der Nachbar profitiert davon. Mit IIHs unter eine
Sekunde zu gehen, ist nicht vernünftig: Es sind große Frames (bis zur MTU aufgefüllt), die vom
Daemon verarbeitet werden.

Ist der Ausfall erkannt, müssen noch die LSPs geflutet und die Routen neu berechnet werden. FRR
lässt zwischen zwei Generierungen derselben LSP bis zu 30 s Abstand (`lsp-gen-interval`, Modus
`router isis`) und zwischen zwei SPF-Berechnungen eine Sekunde (`spf-interval`): Ein Netz, das
schnell konvergieren muss, stellt `lsp-gen-interval 1` ein, sonst können sich die dem Ausfall
benachbarten Router den Verkehr gegenseitig zuschieben, bis ihre LSPs neu generiert sind.

### @@sec:bfd@@ BFD

**BFD** (*Bidirectional Forwarding Detection*, RFC 5880; RFC 5881 für einen einzelnen Hop) ist ein
leichtgewichtiges Protokoll, das nur eines tut: mehrmals pro Sekunde prüfen, ob ein Nachbar
antwortet.

- Eine BFD-**Sitzung** verbindet zwei Adressen; sie wird von einem Client-Protokoll angefordert
  (hier IS-IS, für jede Nachbarschaft), das benachrichtigt wird, sobald sie abbricht, und dann die
  Nachbarschaft entfernt, ohne die *holding time* abzuwarten.
- Die Kontrollpakete werden über **UDP**, Port **3784** (ein Hop), auf demselben Pfad wie der
  Verkehr transportiert.
- Jede Seite kündigt das minimale Intervall an, in dem sie **empfangen** will (`receive-interval`)
  und in dem sie **senden** kann (`transmit-interval`); das tatsächliche Intervall in einer Richtung
  ist das größere der beiden. Die Sitzung bricht ab, wenn während **Multiplikator × Intervall**
  (*detection time*) nichts angekommen ist: Mit 3 × 300 ms wird ein Ausfall in 900 ms erkannt.
- Der *echo*-Modus (Pakete, die der Nachbar zurückschickt, ohne sie zu verarbeiten) erlaubt noch
  kürzere Intervalle; er wird hier nicht verwendet.

In FRR verwaltet `bfdd` (aktiviert in `/etc/frr/daemons`) die Sitzungen, und ein **Profil** fasst
die Einstellungen zusammen (FRR schreibt die Standardwerte nicht in die Konfiguration: Multiplikator
3, Intervalle von 300 ms):

```
bfd
 profile FAST
  detect-multiplier 3
  receive-interval 300
  transmit-interval 300
 exit
exit
interface eth1
 isis bfd
 isis bfd profile FAST
```

`show bfd peers` zeigt die Sitzungen (`Status: up`) und die Intervalle beider Seiten;
`show isis neighbor detail` meldet `BFD is active, status Up` für jede geschützte Nachbarschaft.
""",
    "Protection rapide : TI-LFA": "Fast Reroute: TI-LFA",
    """
Après une panne, il faut la détecter, inonder les LSP et recalculer : quelques centaines de
millisecondes au mieux. La **protection rapide** calcule d'avance un chemin de secours pour chaque
destination et l'utilise dès que la panne est vue, avant la reconvergence.

**TI-LFA** (*Topology Independent Loop-Free Alternate*) utilise le segment routing pour qu'un
secours existe quelle que soit la topologie : le routeur protégé calcule le chemin que prendra le
réseau **après** la panne, et pousse la pile de labels qui y mène (un ou plusieurs SID, puis le
prefix-SID de la destination). La protection de **lien** contourne le lien en panne, la protection
de **nœud** (`node-protection`) contourne aussi le routeur voisin. Dans FRR, sur les interfaces à
protéger :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
```

`show ip route` (json : `backupNexthops`) affiche les prochains sauts de secours avec leurs
labels ; zebra les garde prêts sans les installer dans le noyau. `show isis fast-reroute summary`
compte les destinations protégées.
""": """
Nach einem Ausfall muss er erkannt werden, müssen die LSPs geflutet und die Routen neu berechnet
werden: bestenfalls einige hundert Millisekunden. **Fast Reroute** (schneller Schutz) berechnet im
Voraus einen Backup-Pfad für jedes Ziel und verwendet ihn, sobald der Ausfall erkannt ist, noch vor
der Rekonvergenz.

**TI-LFA** (*Topology Independent Loop-Free Alternate*) nutzt Segment Routing, damit unabhängig von
der Topologie ein Backup existiert: Der geschützte Router berechnet den Pfad, den das Netz **nach**
dem Ausfall nehmen wird, und setzt den Label-Stack auf, der dorthin führt (eine oder mehrere SIDs,
dann die Prefix-SID des Ziels). Der Schutz des **Links** umgeht den ausgefallenen Link, der Schutz
des **Knotens** (`node-protection`) umgeht auch den Nachbarrouter. In FRR, auf den zu schützenden
Interfaces:

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
```

`show ip route` (json: `backupNexthops`) zeigt die Backup-Next-Hops mit ihren Labels; zebra hält sie
bereit, ohne sie im Kernel zu installieren. `show isis fast-reroute summary` zählt die geschützten
Ziele.
""",
    "Partie 1 : solution (IPv6 et multi-topologie)": "Teil 1: Lösung (IPv6 und Multi-Topologie)",
    "Partie 2 : solution (segment routing)": "Teil 2: Lösung (Segment Routing)",
    "Partie 3 : solution (BFD)": "Teil 3: Lösung (BFD)",
    "Bonus : solution (TI-LFA)": "Bonus: Lösung (TI-LFA)",
    "1 — IPv6 et multi-topologie": "1 — IPv6 und Multi-Topologie",
    "`mt_r1` à `mt_r4`, les hôtes `mt_h1` et `mt_h4`": "`mt_r1` bis `mt_r4`, die Hosts `mt_h1` und `mt_h4`",
    "2 — segment routing": "2 — Segment Routing",
    "`sr_r1` à `sr_r4`": "`sr_r1` bis `sr_r4`",
    "3 — BFD": "3 — BFD",
    "`bfd_r1` à `bfd_r4`, les hôtes `bfd_h1` et `bfd_h4`, le pont `bfd_sw` (sans terminal)": "`bfd_r1` bis `bfd_r4`, die Hosts `bfd_h1` und `bfd_h4`, die Bridge `bfd_sw` (ohne Terminal)",
    "bonus — TI-LFA": "Bonus — TI-LFA",
    "`tl_r1` (les trois autres routeurs n'ont pas de terminal)": "`tl_r1` (die drei anderen Router haben kein Terminal)",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il rappelle IS-IS, puis présente IPv6 et la multi-topologie, le
segment routing, BFD et TI-LFA, avec leur configuration dans FRR.

**Le réseau.** Il est fait de **quatre sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) avec `isisd` (et `bfdd` sur le site `bfd`) :
  configurez-les avec `vtysh`. **IS-IS (IPv4) fonctionne déjà partout** : niveau 2, une aire par
  site, liens point à point, interfaces de bouclage annoncées. Le processus s'appelle **`{name}`**.
- Toutes les adresses sont en place ; le site `mt` est en double pile IPv4 / IPv6, sauf le lien
  `mt_l14` (IPv4 seulement). Les modules MPLS du noyau sont chargés et MPLS est activé sur les
  interfaces des routeurs des sites `sr` et `tl`.
- Les fichiers `/etc/hosts` contiennent les noms : `sr_r2-eth1` désigne l'adresse de l'interface
  `eth1` de `sr_r2`, `sr_r2-lo` son adresse de bouclage.

**Plan d'adressage.** Les liens entre routeurs sont des /30 (des /64 en IPv6), les réseaux des
hôtes des /24.

| réseau | préfixes | interfaces |
|--------|----------|------------|
{addressing}

**Valeurs propres à votre instance.**

- Partie 2 : SRGB de `sr_r1`, `sr_r2` et `sr_r4` : **{srgb} à {srgb_end}** ; SRGB de `sr_r3` :
  **{srgb3} à {srgb3_end}** ; index des prefix-SID des interfaces de bouclage : `sr_r1` **{i1}**,
  `sr_r2` **{i2}**, `sr_r3` **{i3}**, `sr_r4` **{i4}**.
- Partie 3 : profil BFD **`{profile}`** : intervalles de réception et d'émission **{interval} ms**,
  multiplicateur **{mult}**.

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Un nouveau préfixe ou un nouveau SID peut mettre jusqu'à 30 s à être annoncé (FRR espace les
  générations d'une même LSP).

**Évaluation.** Chaque évaluation lit vos réponses, la configuration et l'état d'IS-IS et de BFD,
les tables de routage et de labels, et envoie du trafic. **Sur le site `bfd`, elle coupe le pont
`bfd_sw` pendant {cut} s** (aucune trame ne passe, les interfaces restent actives) et mesure la durée
de la coupure vue par `bfd_h1`, qui envoie un `ping` à `bfd_h4` toutes les {step} s. Elle dure une
quinzaine de secondes.
""": """
Lesen Sie den Reiter **Informationen**: Er wiederholt die Grundlagen von IS-IS und stellt dann IPv6
und die Multi-Topologie, Segment Routing, BFD und TI-LFA vor, mit ihrer Konfiguration in FRR.

**Das Netz.** Es besteht aus **vier unabhängigen Standorten**, einem pro Teil. Jeder Standort hat
seine eigene Farbe im Schema:

| Teil | Standort | Maschinen |
|--------|------|----------|
{site_rows}

- Auf den Routern läuft **FRRouting** (FRR) mit `isisd` (und `bfdd` am Standort `bfd`):
  Konfigurieren Sie sie mit `vtysh`. **IS-IS (IPv4) funktioniert bereits überall**: Level 2, eine
  Area pro Standort, Punkt-zu-Punkt-Links, Loopback-Interfaces angekündigt. Der Prozess heißt
  **`{name}`**.
- Alle Adressen sind eingerichtet; der Standort `mt` ist Dual-Stack IPv4 / IPv6, außer dem Link
  `mt_l14` (nur IPv4). Die MPLS-Module des Kernels sind geladen, und MPLS ist auf den Interfaces der
  Router der Standorte `sr` und `tl` aktiviert.
- Die Dateien `/etc/hosts` enthalten die Namen: `sr_r2-eth1` bezeichnet die Adresse des Interfaces
  `eth1` von `sr_r2`, `sr_r2-lo` seine Loopback-Adresse.

**Adressplan.** Die Links zwischen den Routern sind /30-Netze (/64-Netze in IPv6), die Netze der
Hosts /24-Netze.

| Netz | Präfixe | Interfaces |
|--------|----------|------------|
{addressing}

**Werte Ihrer Instanz.**

- Teil 2: SRGB von `sr_r1`, `sr_r2` und `sr_r4`: **{srgb} bis {srgb_end}**; SRGB von `sr_r3`:
  **{srgb3} bis {srgb3_end}**; Indizes der Prefix-SIDs der Loopback-Interfaces: `sr_r1` **{i1}**,
  `sr_r2` **{i2}**, `sr_r3` **{i3}**, `sr_r4` **{i4}**.
- Teil 3: BFD-Profil **`{profile}`**: Empfangs- und Sendeintervall **{interval} ms**, Multiplikator
  **{mult}**.

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener
  Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die Konfiguration von FRR (`write` in `vtysh`).
- Es kann bis zu 30 s dauern, bis ein neues Präfix oder eine neue SID angekündigt ist (FRR lässt
  zwischen den Generierungen derselben LSP Abstand).

**Bewertung.** Jede Bewertung liest Ihre Antworten, die Konfiguration und den Zustand von IS-IS und
BFD, die Routing- und Label-Tabellen und sendet Verkehr. **Am Standort `bfd` unterbricht sie die
Bridge `bfd_sw` für {cut} s** (kein Frame kommt durch, die Interfaces bleiben aktiv) und misst die
Dauer der Unterbrechung aus Sicht von `bfd_h1`, das alle {step} s einen `ping` an `bfd_h4` schickt.
Sie dauert etwa fünfzehn Sekunden.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_mt`, `solve_sr`, `solve_bfd` et `solve_tilfa` (onglet *Appliquer une
configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes, attend {wait} s (régénération des LSP, sessions BFD) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Die Zustände
`solve_mt`, `solve_sr`, `solve_bfd` und `solve_tilfa` (Reiter *Konfiguration anwenden*) wenden die
Lösung eines einzigen Teils an und füllen dessen Formulare aus. Der Zustand `final` wendet sie alle
an, wartet {wait} s (Neugenerierung der LSPs, BFD-Sitzungen) und füllt dann alle Formulare aus: Eine
Bewertung, die direkt nach seinem Ende gestartet wird, ergibt alle Punkte, einschließlich Bonus.
""",
    "Partie 1 — IPv6 et multi-topologie (site mt)": "Teil 1 — IPv6 und Multi-Topologie (Standort mt)",
    "IPv6 et multi-topologie": "IPv6 und Multi-Topologie",
    """
Les routeurs `mt_r1`, `mt_r2`, `mt_r3` et `mt_r4` forment un carré (liens `mt_l12`, `mt_l23`,
`mt_l34` et `mt_l14`) ; l'hôte `mt_h1` est derrière `mt_r1`, l'hôte `mt_h4` derrière `mt_r4`. IS-IS
route déjà IPv4 ; la métrique de `mt_l34` est {m34}. Le lien `mt_l14` passe par un vieil équipement
qui ne transporte que IPv4 : ses interfaces n'ont pas d'IPv6 du tout (sections @@ref:ipv6@@ et
@@ref:topology@@).

1. Vérifiez que `mt_h1` joint `mt_h4` en IPv4 (`traceroute -4 -n mt_h4`) mais pas en IPv6.
2. Activez IPv6 dans IS-IS sur les quatre routeurs, sur toutes les interfaces qui ont IPv6 (y
   compris les interfaces de bouclage et les réseaux des hôtes). Regardez les routes IPv6 (`show
   isis route`, `ip -6 route`) de chaque routeur vers `mt_lan4`, puis essayez `ping` et
   `traceroute -n` de `mt_h1` vers l'adresse IPv6 de `mt_h4`. Expliquez ce que vous voyez.
3. Passez les quatre routeurs en **multi-topologie** IPv6, puis regardez à nouveau les routes
   IPv6 et IPv4, `show isis topology`, et le trafic entre les hôtes.
""": """
Die Router `mt_r1`, `mt_r2`, `mt_r3` und `mt_r4` bilden ein Quadrat (Links `mt_l12`, `mt_l23`,
`mt_l34` und `mt_l14`); der Host `mt_h1` liegt hinter `mt_r1`, der Host `mt_h4` hinter `mt_r4`.
IS-IS routet bereits IPv4; die Metrik von `mt_l34` ist {m34}. Der Link `mt_l14` läuft über ein
altes Gerät, das nur IPv4 transportiert: Die Interfaces dieses Links haben überhaupt kein IPv6
(Abschnitte @@ref:ipv6@@ und @@ref:topology@@).

1. Prüfen Sie, dass `mt_h1` den Host `mt_h4` über IPv4 erreicht (`traceroute -4 -n mt_h4`), aber
   nicht über IPv6.
2. Aktivieren Sie IPv6 in IS-IS auf den vier Routern, auf allen Interfaces, die IPv6 haben
   (einschließlich der Loopback-Interfaces und der Netze der Hosts). Sehen Sie sich die IPv6-Routen
   (`show isis route`, `ip -6 route`) jedes Routers zu `mt_lan4` an und versuchen Sie dann `ping`
   und `traceroute -n` von `mt_h1` zur IPv6-Adresse von `mt_h4`. Erklären Sie, was Sie sehen.
3. Stellen Sie die vier Router auf IPv6-**Multi-Topologie** um und sehen Sie sich dann erneut die
   IPv6- und IPv4-Routen, `show isis topology` und den Verkehr zwischen den Hosts an.
""",
    """
**Indice 1.** La ligne à ajouter sur chaque interface est à la fin de la section @@ref:ipv6@@ ; l'effet d'un lien sans
IPv6 et la ligne de la multi-topologie sont dans la section @@ref:topology@@. Les commandes `show` sont
dans le tableau de la section @@ref:reminder@@.
""": """
**Hinweis 1.** Die Zeile, die auf jedem Interface hinzukommt, steht am Ende des Abschnitts @@ref:ipv6@@; die Wirkung
eines Links ohne IPv6 und die Zeile der Multi-Topologie stehen im Abschnitt @@ref:topology@@. Die
`show`-Befehle stehen in der Tabelle des Abschnitts @@ref:reminder@@.
""",
    """
**Indice 2.**

- `mt_h4` a deux adresses, et `traceroute -n mt_h4` prend celle d'IPv6 : `-4` et `-6` choisissent la
  famille.
- N'oubliez ni `lo` ni l'interface du réseau de l'hôte : un préfixe n'est annoncé que si son interface a
  IPv6 dans IS-IS. Sur `mt_l14` (`eth2` de `mt_r1` et de `mt_r4`), il n'y a rien à faire.
- Faites les essais de l'étape 2 (et ses réponses dans la question suivante) **avant** l'étape 3 : la
  multi-topologie change ce que vous devez observer. Laissez une trentaine de secondes à IS-IS après
  chaque étape.
- La multi-topologie se met sur les **quatre** routeurs : un routeur seul à l'avoir n'a plus aucune
  route IPv6 d'IS-IS. À la fin, dans `ip -6 route` de `mt_r2`, la route vers `mt_lan4` a changé
  d'interface.
""": """
**Hinweis 2.**

- `mt_h4` hat zwei Adressen, und `traceroute -n mt_h4` nimmt die IPv6-Adresse: `-4` und `-6` wählen die
  Adressfamilie.
- Vergessen Sie weder `lo` noch das Interface zum Netz des Hosts: Ein Präfix wird nur angekündigt, wenn
  sein Interface IPv6 in IS-IS hat. Auf `mt_l14` (`eth2` von `mt_r1` und von `mt_r4`) ist nichts zu tun.
- Machen Sie die Versuche von Schritt 2 (und seine Antworten in der nächsten Frage) **vor** Schritt 3:
  Die Multi-Topologie ändert, was Sie beobachten sollen. Lassen Sie IS-IS nach jedem Schritt etwa
  dreißig Sekunden Zeit.
- Die Multi-Topologie gehört auf alle **vier** Router: Hat nur ein Router sie, bleibt ihm keine einzige
  IPv6-Route von IS-IS. Am Ende hat in `ip -6 route` von `mt_r2` die Route zu `mt_lan4` das Interface
  gewechselt.
""",
    """
**Indice 3.** Sur chacun des quatre routeurs, dans `vtysh`, après `configure terminal` :

```
interface eth0
 ipv6 router isis {name}
exit
interface eth1
 ipv6 router isis {name}
exit
interface lo
 ipv6 router isis {name}
exit
```

puis `end` et `write`. Une trentaine de secondes après, sur `mt_h1` :

```
ping -6 -c 3 mt_h4
traceroute -6 -n -m 10 mt_h4
```

Ensuite, sur les quatre routeurs, de la même façon :

```
router isis {name}
 topology ipv6-unicast
exit
```

puis `end` et `write` ; attendez une trentaine de secondes et recommencez les essais de `mt_h1`.
""": """
**Hinweis 3.** Auf jedem der vier Router, in `vtysh`, nach `configure terminal`:

```
interface eth0
 ipv6 router isis {name}
exit
interface eth1
 ipv6 router isis {name}
exit
interface lo
 ipv6 router isis {name}
exit
```

dann `end` und `write`. Etwa dreißig Sekunden später, auf `mt_h1`:

```
ping -6 -c 3 mt_h4
traceroute -6 -n -m 10 mt_h4
```

Danach auf den vier Routern, auf dieselbe Weise:

```
router isis {name}
 topology ipv6-unicast
exit
```

dann `end` und `write`; warten Sie etwa dreißig Sekunden und wiederholen Sie die Versuche auf `mt_h1`.
""",
    """
**Solution.** D'abord IPv6 dans IS-IS :

{ipv6}

puis la multi-topologie, sur les quatre routeurs :

{topology}

En topologie unique, `mt_r2` calcule sur un graphe qui contient `mt_l14` : son meilleur chemin vers
`mt_lan4` passe par `mt_r1` puis `mt_l14` (coût 30, contre 40 par `mt_r3`). Mais `mt_r1` ne peut pas
envoyer d'IPv6 sur `mt_l14` (son voisin n'y a pas d'adresse IPv6) : il passe par `mt_r2`. Les paquets
IPv6 tournent entre `mt_r1` et `mt_r2` jusqu'à épuisement de leur *hop limit* (`traceroute` le
montre). En multi-topologie, `mt_l14` n'existe pas dans le graphe IPv6 : `mt_r2` passe par
`mt_r3`, et IPv4 garde le lien direct.

Évaluation : `mt_ipv6_ifaces` (8 : 2 par routeur, IPv6 dans IS-IS sur ses interfaces IPv6),
`mt_prefixes` (4 : routes IPv6 d'IS-IS de `mt_r1` vers `mt_lan4` et `mt_r4-lo`, de `mt_r4` vers
`mt_lan1`), `mt_topology` (4 : un point par routeur), `mt_r2_path` (4 : route IPv6 de `mt_r2` vers
`mt_lan4` par `mt_r3` seulement), `mt_r2_lo` (2 : de même vers `mt_r4-lo`), `mt_ipv4_kept` (2 : IPv4
de `mt_r1` vers `mt_lan4` toujours par `mt_l14`, compté avec la multi-topologie de `mt_r1`),
`mt_ping6` (4).
""": """
**Lösung.** Zuerst IPv6 in IS-IS:

{ipv6}

dann die Multi-Topologie, auf den vier Routern:

{topology}

Bei Einzeltopologie rechnet `mt_r2` auf einem Graphen, der `mt_l14` enthält: Sein bester Pfad zu
`mt_lan4` führt über `mt_r1` und dann `mt_l14` (Kosten 30, gegenüber 40 über `mt_r3`). Aber `mt_r1`
kann kein IPv6 über `mt_l14` senden (sein Nachbar hat dort keine IPv6-Adresse): Er schickt es über
`mt_r2`. Die IPv6-Pakete kreisen zwischen `mt_r1` und `mt_r2`, bis ihr *hop limit* erschöpft ist
(`traceroute` zeigt es). Bei Multi-Topologie existiert `mt_l14` im IPv6-Graphen nicht: `mt_r2` geht
über `mt_r3`, und IPv4 behält den direkten Link.

Bewertung: `mt_ipv6_ifaces` (8: 2 pro Router, IPv6 in IS-IS auf seinen IPv6-Interfaces),
`mt_prefixes` (4: IPv6-Routen von IS-IS von `mt_r1` zu `mt_lan4` und `mt_r4-lo`, von `mt_r4` zu
`mt_lan1`), `mt_topology` (4: ein Punkt pro Router), `mt_r2_path` (4: IPv6-Route von `mt_r2` zu
`mt_lan4` nur über `mt_r3`), `mt_r2_lo` (2: ebenso zu `mt_r4-lo`), `mt_ipv4_kept` (2: IPv4 von
`mt_r1` zu `mt_lan4` weiterhin über `mt_l14`, gezählt zusammen mit der Multi-Topologie von
`mt_r1`), `mt_ping6` (4).
""",
    "Observations sur le site mt": "Beobachtungen zum Standort mt",
    """
- NLPID qui annonce IPv6 dans le TLV 129 (en hexadécimal) : @@{nlpid:[0-9a-fA-Fx]+}@@
- identifiant de la topologie IPv6 unicast (MT ID) : @@{mt_id:[0-9]+}@@
- TLV des préfixes IPv6 en topologie unique : @@{tlv_st:[0-9]+}@@  et en multi-topologie :
  @@{tlv_mt:[0-9]+}@@
- en topologie unique, les paquets IPv6 de `mt_h1` vers `mt_h4` :
  @@{single:>tournent entre mt_r1 et mt_r2>>>loop|passent par mt_l14>>>l14|passent par mt_r3>>>r3|sont jetés par mt_h4>>>dropped}@@
- prochain saut des routes IPv6 d'IS-IS :
  @@{nexthop:>l'adresse lien-local du voisin>>>link_local|l'adresse globale du voisin>>>global|l'adresse IPv4 du voisin>>>ipv4}@@
""": """
- NLPID, der IPv6 im TLV 129 ankündigt (hexadezimal): @@{nlpid:[0-9a-fA-Fx]+}@@
- Kennung der IPv6-Unicast-Topologie (MT ID): @@{mt_id:[0-9]+}@@
- TLV der IPv6-Präfixe bei Einzeltopologie: @@{tlv_st:[0-9]+}@@  und bei Multi-Topologie:
  @@{tlv_mt:[0-9]+}@@
- bei Einzeltopologie die IPv6-Pakete von `mt_h1` zu `mt_h4`:
  @@{single:>kreisen zwischen mt_r1 und mt_r2>>>loop|laufen über mt_l14>>>l14|laufen über mt_r3>>>r3|werden von mt_h4 verworfen>>>dropped}@@
- Next Hop der IPv6-Routen von IS-IS:
  @@{nexthop:>die Link-Local-Adresse des Nachbarn>>>link_local|die globale Adresse des Nachbarn>>>global|die IPv4-Adresse des Nachbarn>>>ipv4}@@
""",
    """
**Indice 1.** Le NLPID et le TLV des préfixes IPv6 en topologie unique sont dans le tableau de la section @@ref:ipv6@@ ;
le MT ID et le TLV des préfixes en multi-topologie, dans la section @@ref:topology@@. Le chemin des
paquets se lit dans le `traceroute` de l'étape 2 de la question précédente, et le prochain saut après
`via` dans `ip -6 route`.
""": """
**Hinweis 1.** Der NLPID und das TLV der IPv6-Präfixe bei Einzeltopologie stehen in der Tabelle des Abschnitts
@@ref:ipv6@@; die MT ID und das TLV der Präfixe bei Multi-Topologie im Abschnitt @@ref:topology@@. Den
Weg der Pakete lesen Sie im `traceroute` von Schritt 2 der vorigen Frage ab, den Next Hop nach `via` in
`ip -6 route`.
""",
    """
**Indice 2.**

- Il y a deux tableaux de TLV : ne confondez pas, en multi-topologie, le TLV des **voisins** et celui des
  **préfixes**.
- Le `traceroute` doit être fait en topologie unique, donc avant `topology ipv6-unicast`. Cherchez
  chaque adresse qu'il affiche dans le plan d'adressage : à quel routeur est-elle ?
- Pour le prochain saut, comparez l'adresse qui suit `via` aux préfixes du plan d'adressage : est-elle
  dans l'un d'eux ?
""": """
**Hinweis 2.**

- Es gibt zwei TLV-Tabellen: Verwechseln Sie bei Multi-Topologie nicht das TLV der **Nachbarn** mit dem
  der **Präfixe**.
- Der `traceroute` muss bei Einzeltopologie laufen, also vor `topology ipv6-unicast`. Suchen Sie jede
  angezeigte Adresse im Adressplan: Zu welchem Router gehört sie?
- Vergleichen Sie für den Next Hop die Adresse nach `via` mit den Präfixen des Adressplans: Liegt
  sie in einem davon?
""",
    """
**Indice 3.** Les numéros se voient aussi dans les paquets. Lancez cette capture sur `mt_r2` **avant** de configurer
`mt_r1`, puis gardez-la pendant les étapes 2 et 3 :

```
tcpdump -nvi eth0 isis
```

- la ligne `NLPID(s)` de chaque IIH (`p2p IIH`) donne le code de chaque protocole ;
- dans les LSP (`L2 LSP`), chaque TLV est affiché avec son numéro après `#` : lisez celui de la ligne
  *IPv6 reachability* après l'étape 2, celui de *Multi-Topology IP6 Reachability* après l'étape 3 (le
  MT ID est entre parenthèses à la ligne suivante, en hexadécimal).

Le prochain saut, sur `mt_r1` :

```
ip -6 route show proto isis
```
""": """
**Hinweis 3.** Die Nummern sind auch in den Paketen zu sehen. Starten Sie diesen Mitschnitt auf `mt_r2`, **bevor** Sie
`mt_r1` konfigurieren, und lassen Sie ihn während der Schritte 2 und 3 laufen:

```
tcpdump -nvi eth0 isis
```

- die Zeile `NLPID(s)` jedes IIH (`p2p IIH`) nennt den Code jedes Protokolls;
- in den LSPs (`L2 LSP`) steht bei jedem TLV die Nummer nach `#`: Lesen Sie nach Schritt 2 die der Zeile
  *IPv6 reachability* und nach Schritt 3 die von *Multi-Topology IP6 Reachability* ab (die MT ID steht
  in der folgenden Zeile in Klammern, hexadezimal).

Der Next Hop, auf `mt_r1`:

```
ip -6 route show proto isis
```
""",
    """
**Solution.** **`0x8E`** ; MT ID **2** ; TLV **236** et **237** ; ils **tournent entre `mt_r1` et
`mt_r2`** ; **l'adresse lien-local du voisin**.

Évaluation : `mt_q_nlpid`, `mt_q_mt_id`, `mt_q_tlv_st`, `mt_q_tlv_mt` (1 chacun) et, pour l'enseignant
seulement, `mt_q_single`, `mt_q_nexthop` (1 chacun).
""": """
**Lösung.** **`0x8E`**; MT ID **2**; TLV **236** und **237**; sie **kreisen zwischen `mt_r1` und
`mt_r2`**; **die Link-Local-Adresse des Nachbarn**.

Bewertung: `mt_q_nlpid`, `mt_q_mt_id`, `mt_q_tlv_st`, `mt_q_tlv_mt` (je 1) und, nur für die
Lehrkraft, `mt_q_single`, `mt_q_nexthop` (je 1).
""",
    "IPv6 dans IS-IS sur les interfaces IPv6": "IPv6 in IS-IS auf den IPv6-Interfaces",
    "préfixes IPv6 appris par IS-IS": "von IS-IS gelernte IPv6-Präfixe",
    "multi-topologie IPv6 sur les quatre routeurs": "IPv6-Multi-Topologie auf den vier Routern",
    "IPv6 de mt_r2 vers mt_lan4 par mt_r3": "IPv6 von mt_r2 zu mt_lan4 über mt_r3",
    "IPv6 de mt_r2 vers mt_r4-lo par mt_r3": "IPv6 von mt_r2 zu mt_r4-lo über mt_r3",
    "IPv4 garde le lien mt_l14": "IPv4 behält den Link mt_l14",
    "mt_h1 et mt_h4 se joignent en IPv6": "mt_h1 und mt_h4 erreichen einander über IPv6",
    "NLPID d'IPv6": "NLPID von IPv6",
    "MT ID d'IPv6": "MT ID von IPv6",
    "TLV des préfixes IPv6": "TLV der IPv6-Präfixe",
    "TLV des préfixes IPv6 en multi-topologie": "TLV der IPv6-Präfixe bei Multi-Topologie",
    "effet de la topologie unique": "Wirkung der Einzeltopologie",
    "prochain saut IPv6": "IPv6-Next-Hop",
    "Partie 2 — segment routing (site sr)": "Teil 2 — Segment Routing (Standort sr)",
    """
Les routeurs `sr_r1`, `sr_r2`, `sr_r3` et `sr_r4` forment une ligne (liens `sr_l12`, `sr_l23`,
`sr_l34`). IS-IS fonctionne et MPLS est activé dans les noyaux ; il n'y a pas de LDP (sections
@@ref:sr@@ et @@ref:mpls-linux@@).

1. Activez le segment routing dans IS-IS sur les quatre routeurs, avec le SRGB et l'index de
   prefix-SID donnés dans l'organisation du TP (`sr_r3` n'a pas le même SRGB que les autres).
2. Observez `show isis segment-routing node`, `show isis database detail`, `show mpls table`,
   `ip -f mpls route` et `ip route` sur chaque routeur. Calculez les labels utilisés de `sr_r1`
   vers `sr_r4`, lien par lien, et comparez.
3. `sr_r4` veut recevoir avec leur label les paquets qui lui sont destinés : annoncez son
   prefix-SID **sans PHP**. Qu'est-ce qui change sur `sr_r3` ?
4. Depuis `sr_r1`, faites un `ping` de l'interface de bouclage de `sr_r4` **depuis sa propre
   interface de bouclage** (`ping -I {lo1} {lo4}`) et regardez les labels sur chaque lien
   (`tcpdump -nei eth0 mpls`).
""": """
Die Router `sr_r1`, `sr_r2`, `sr_r3` und `sr_r4` bilden eine Kette (Links `sr_l12`, `sr_l23`,
`sr_l34`). IS-IS funktioniert, und MPLS ist in den Kerneln aktiviert; es gibt kein LDP (Abschnitte
@@ref:sr@@ und @@ref:mpls-linux@@).

1. Aktivieren Sie Segment Routing in IS-IS auf den vier Routern, mit dem SRGB und dem
   Prefix-SID-Index, die unter „Aufbau des Labors“ angegeben sind (`sr_r3` hat nicht denselben SRGB
   wie die anderen).
2. Beobachten Sie `show isis segment-routing node`, `show isis database detail`, `show mpls table`,
   `ip -f mpls route` und `ip route` auf jedem Router. Berechnen Sie die Labels, die von `sr_r1` zu
   `sr_r4` verwendet werden, Link für Link, und vergleichen Sie.
3. `sr_r4` möchte die an ihn gerichteten Pakete mit ihrem Label empfangen: Kündigen Sie seine
   Prefix-SID **ohne PHP** an. Was ändert sich auf `sr_r3`?
4. Senden Sie auf `sr_r1` einen `ping` an das Loopback-Interface von `sr_r4`, **von seinem eigenen
   Loopback-Interface aus** (`ping -I {lo1} {lo4}`), und sehen Sie sich die Labels auf jedem Link an
   (`tcpdump -nei eth0 mpls`).
""",
    """
**Indice 1.** Le bloc `segment-routing` de `router isis`, le PHP et le calcul des labels sont dans la section
@@ref:sr@@ ; la lecture de `ip -f mpls route`, dans la section @@ref:mpls-linux@@. Le SRGB et l'index de
chaque routeur sont dans « Organisation du TP ».
""": """
**Hinweis 1.** Der `segment-routing`-Block von `router isis`, PHP und die Berechnung der Labels stehen im Abschnitt
@@ref:sr@@; wie man `ip -f mpls route` liest, im Abschnitt @@ref:mpls-linux@@. Der SRGB und der Index
jedes Routers stehen unter „Aufbau des Labors“.
""",
    """
**Indice 2.**

- Chaque routeur annonce **sa propre** adresse de bouclage, en `/32`, avec son **index** et non un label :
  `SID index … falls outside local SRGB range` veut dire que le nombre tapé est trop grand pour un index.
- Sans la ligne `global-block`, FRR prend son SRGB par défaut sans rien dire : comparez la colonne `SRGB`
  de `show isis segment-routing node`, où les quatre routeurs doivent apparaître.
- C'est le routeur qui **annonce** le prefix-SID qui refuse le PHP : `no-php-flag` se met à la fin de la
  ligne `segment-routing prefix` de `sr_r4`, que l'on retape en entier. L'effet se voit sur `sr_r3`.
- Un SID met jusqu'à 30 s à être annoncé : attendez avant de lire les tables.
""": """
**Hinweis 2.**

- Jeder Router kündigt **seine eigene** Loopback-Adresse an, als `/32`, mit seinem **Index** und nicht
  mit einem Label: `SID index … falls outside local SRGB range` bedeutet, dass die getippte Zahl für
  einen Index zu groß ist.
- Ohne die Zeile `global-block` nimmt FRR seinen Standard-SRGB, ohne etwas zu melden: Vergleichen Sie die
  Spalte `SRGB` von `show isis segment-routing node`, in der alle vier Router erscheinen müssen.
- PHP lehnt der Router ab, der die Prefix-SID **ankündigt**: `no-php-flag` steht am Ende der Zeile
  `segment-routing prefix` von `sr_r4`, die man vollständig neu eingibt. Die Wirkung sieht man auf
  `sr_r3`.
- Es dauert bis zu 30 s, bis eine SID angekündigt wird: Warten Sie, bevor Sie die Tabellen lesen.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `sr_r1` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo1}/32 index {i1}
exit
```

sur `sr_r2` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo2}/32 index {i2}
exit
```

sur `sr_r3` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base3} {top3}
 segment-routing prefix {lo3}/32 index {i3}
exit
```

et sur `sr_r4` :

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo4}/32 index {i4} no-php-flag
exit
```

puis `end` et `write` sur chacun. Une trentaine de secondes après, lancez `tcpdump -nei eth0 mpls` sur
`sr_r2`, `sr_r3` et `sr_r4`, et sur `sr_r1` :

```
ping -c 5 -I {lo1} {lo4}
```
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `sr_r1`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo1}/32 index {i1}
exit
```

auf `sr_r2`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo2}/32 index {i2}
exit
```

auf `sr_r3`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base3} {top3}
 segment-routing prefix {lo3}/32 index {i3}
exit
```

und auf `sr_r4`:

```
router isis {name}
 segment-routing on
 segment-routing global-block {base} {top}
 segment-routing prefix {lo4}/32 index {i4} no-php-flag
exit
```

dann jeweils `end` und `write`. Starten Sie etwa dreißig Sekunden später `tcpdump -nei eth0 mpls` auf
`sr_r2`, `sr_r3` und `sr_r4`, und auf `sr_r1`:

```
ping -c 5 -I {lo1} {lo4}
```
""",
    """
**Solution.**

{solution}

Le label se calcule avec le SRGB du routeur **suivant** : `sr_r1` impose {srgb} + {i4} = **{l_r1}**
pour joindre `sr_r4` ; `sr_r2` l'échange contre {srgb3} + {i4} = **{l_r2}** (le SRGB de `sr_r3`) ;
sans PHP, `sr_r3` l'échange contre {srgb} + {i4} = **{l_r1}** (le SRGB de `sr_r4`), que `sr_r4`
retire (`dev lo`). Avec le PHP, `sr_r3` retirait le label.

Évaluation : `sr_enabled` (4 : un point par routeur), `sr_srgb` (4 : un point par routeur),
`sr_index` (4 : un point par prefix-SID), `sr_r2_swap` (3 : l'échange de `sr_r2`), `sr_no_php` (3 :
l'échange de `sr_r3` (2), le retrait par `sr_r4` (1)), `sr_r1_push` (4 : la route de `sr_r1` vers
`sr_r4`), `sr_ping` (4 : ping entre les interfaces de bouclage, avec des paquets étiquetés reçus par
`sr_r2` et `sr_r3`).
""": """
**Lösung.**

{solution}

Das Label wird mit dem SRGB des **nächsten** Routers berechnet: `sr_r1` setzt {srgb} + {i4} =
**{l_r1}** auf, um `sr_r4` zu erreichen; `sr_r2` tauscht es gegen {srgb3} + {i4} = **{l_r2}** aus
(der SRGB von `sr_r3`); ohne PHP tauscht `sr_r3` es gegen {srgb} + {i4} = **{l_r1}** aus (der SRGB
von `sr_r4`), das `sr_r4` entfernt (`dev lo`). Mit PHP entfernte `sr_r3` das Label.

Bewertung: `sr_enabled` (4: ein Punkt pro Router), `sr_srgb` (4: ein Punkt pro Router),
`sr_index` (4: ein Punkt pro Prefix-SID), `sr_r2_swap` (3: der Austausch durch `sr_r2`), `sr_no_php`
(3: der Austausch durch `sr_r3` (2), das Entfernen durch `sr_r4` (1)), `sr_r1_push` (4: die Route
von `sr_r1` zu `sr_r4`), `sr_ping` (4: Ping zwischen den Loopback-Interfaces, mit gelabelten
Paketen, die `sr_r2` und `sr_r3` empfangen).
""",
    "Les labels du segment routing": "Die Labels des Segment Routing",
    """
Calculez-les avant de les observer :

- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r4` : @@{push4:[0-9]+}@@
- label de ces paquets sur le lien `sr_l23` (de `sr_r2` vers `sr_r3`) : @@{label_l23:[0-9]+}@@
- label de ces paquets sur le lien `sr_l34`, une fois le PHP refusé par `sr_r4` :
  @@{label_l34:[0-9]+}@@
- label imposé par `sr_r1` aux paquets vers l'interface de bouclage de `sr_r3` : @@{push3:[0-9]+}@@
- TLV dans lequel un routeur annonce son SRGB : @@{capability:[0-9]+}@@  et sous-TLV qui porte un
  prefix-SID : @@{subtlv:[0-9]+}@@
- sans PHP :
  @@{no_php:>le dernier routeur reçoit un label et le retire>>>last_pops|l'avant-dernier routeur retire le label>>>penultimate_pops|le premier routeur n'impose plus de label>>>no_push|le label 3 circule jusqu'au dernier routeur>>>implicit_null}@@
""": """
Berechnen Sie sie, bevor Sie sie beobachten:

- Label, das `sr_r1` den Paketen zum Loopback-Interface von `sr_r4` aufsetzt: @@{push4:[0-9]+}@@
- Label dieser Pakete auf dem Link `sr_l23` (von `sr_r2` zu `sr_r3`): @@{label_l23:[0-9]+}@@
- Label dieser Pakete auf dem Link `sr_l34`, sobald `sr_r4` PHP abgelehnt hat:
  @@{label_l34:[0-9]+}@@
- Label, das `sr_r1` den Paketen zum Loopback-Interface von `sr_r3` aufsetzt: @@{push3:[0-9]+}@@
- TLV, in dem ein Router seinen SRGB ankündigt: @@{capability:[0-9]+}@@  und Sub-TLV, das eine
  Prefix-SID trägt: @@{subtlv:[0-9]+}@@
- ohne PHP:
  @@{no_php:>der letzte Router empfängt ein Label und entfernt es>>>last_pops|der vorletzte Router entfernt das Label>>>penultimate_pops|der erste Router setzt kein Label mehr auf>>>no_push|das Label 3 wird bis zum letzten Router transportiert>>>implicit_null}@@
""",
    """
**Indice 1.** Le calcul d'un label, les deux numéros de TLV et le PHP sont dans la section @@ref:sr@@ ; les SRGB et les
index, dans « Organisation du TP ». Une fois la question précédente faite, les labels se vérifient dans
`ip route` sur `sr_r1` et dans `ip -f mpls route` sur `sr_r2` et `sr_r3`.
""": """
**Hinweis 1.** Die Berechnung eines Labels, die beiden TLV-Nummern und PHP stehen im Abschnitt @@ref:sr@@; die SRGBs und
die Indizes unter „Aufbau des Labors“. Ist die vorige Frage erledigt, lassen sich die Labels in
`ip route` auf `sr_r1` und in `ip -f mpls route` auf `sr_r2` und `sr_r3` überprüfen.
""",
    """
**Indice 2.**

- Sur chaque lien, prenez le **début** du SRGB du routeur qui **reçoit** le paquet, et ajoutez l'index du
  routeur de **destination** (celui dont on vise l'interface de bouclage).
- `sr_r3` n'a pas le même SRGB que les autres : le label change donc en chemin, alors que l'index reste
  le même.
- Pour la dernière ligne, regardez dans `ip -f mpls route` de `sr_r3` et de `sr_r4` l'entrée des paquets
  vers `sr_r4`, avant puis après `no-php-flag`.
""": """
**Hinweis 2.**

- Nehmen Sie auf jedem Link den **Anfang** des SRGB des Routers, der das Paket **empfängt**, und addieren
  Sie den Index des **Zielrouters** (dessen Loopback-Interface das Ziel ist).
- `sr_r3` hat nicht denselben SRGB wie die anderen: Das Label ändert sich also unterwegs, während der
  Index gleich bleibt.
- Sehen Sie sich für die letzte Zeile in `ip -f mpls route` von `sr_r3` und von `sr_r4` den Eintrag der
  Pakete zu `sr_r4` an, vor und nach `no-php-flag`.
""",
    """
**Indice 3.** Sur `sr_r1`, le label imposé est le nombre qui suit `encap mpls` (vers `sr_r4`, puis vers `sr_r3`) :

```
ip route show {lo4}
ip route show {lo3}
```

Sur `sr_r2`, puis sur `sr_r3` :

```
ip -f mpls route
```

Cherchez sur `sr_r2` la ligne qui commence par le label imposé par `sr_r1` : le nombre après `as to` est
le label sur `sr_l23`. Sur `sr_r3`, la ligne qui commence par ce dernier donne de la même façon le label
sur `sr_l34`.
""": """
**Hinweis 3.** Auf `sr_r1` ist das aufgesetzte Label die Zahl nach `encap mpls` (zu `sr_r4`, dann zu `sr_r3`):

```
ip route show {lo4}
ip route show {lo3}
```

Auf `sr_r2`, dann auf `sr_r3`:

```
ip -f mpls route
```

Suchen Sie auf `sr_r2` die Zeile, die mit dem von `sr_r1` aufgesetzten Label beginnt: Die Zahl nach
`as to` ist das Label auf `sr_l23`. Auf `sr_r3` liefert die Zeile, die mit diesem Label beginnt, auf
dieselbe Weise das Label auf `sr_l34`.
""",
    """
**Solution.** **{push4}**, **{label_l23}**, **{label_l34}**, **{push3}** (voir la question
précédente) ; TLV **242** (*Router Capability*), sous-TLV **3** ; **le dernier routeur reçoit un label et
le retire**.

Évaluation : `sr_q_push4`, `sr_q_label_l23`, `sr_q_label_l34`, `sr_q_push3`, `sr_q_capability`,
`sr_q_subtlv` (1 chacun) et, pour l'enseignant seulement, `sr_q_no_php` (1).
""": """
**Lösung.** **{push4}**, **{label_l23}**, **{label_l34}**, **{push3}** (siehe die vorige Frage);
TLV **242** (*Router Capability*), Sub-TLV **3**; **der letzte Router empfängt ein Label und
entfernt es**.

Bewertung: `sr_q_push4`, `sr_q_label_l23`, `sr_q_label_l34`, `sr_q_push3`, `sr_q_capability`,
`sr_q_subtlv` (je 1) und, nur für die Lehrkraft, `sr_q_no_php` (1).
""",
    "segment routing actif sur les quatre routeurs": "Segment Routing auf den vier Routern aktiv",
    "SRGB donnés": "vorgegebene SRGBs",
    "prefix-SID des interfaces de bouclage": "Prefix-SIDs der Loopback-Interfaces",
    "sr_r2 : échange vers le SRGB de sr_r3": "sr_r2: Austausch zum SRGB von sr_r3",
    "pas de PHP pour sr_r4": "kein PHP für sr_r4",
    "sr_r1 : label imposé vers sr_r4": "sr_r1: aufgesetztes Label zu sr_r4",
    "ping étiqueté entre les interfaces de bouclage": "gelabelter Ping zwischen den Loopback-Interfaces",
    "valeur du segment routing": "Wert des Segment Routing",
    "effet du drapeau no-PHP": "Wirkung des no-PHP-Flags",
    "Partie 3 — BFD (site bfd)": "Teil 3 — BFD (Standort bfd)",
    "Détecter les pannes avec BFD": "Ausfälle mit BFD erkennen",
    """
Les routeurs `bfd_r1`, `bfd_r2`, `bfd_r3` et `bfd_r4` forment un carré ; l'hôte `bfd_h1` est derrière
`bfd_r1`, l'hôte `bfd_h4` derrière `bfd_r4`. Le lien `bfd_l12` entre `bfd_r1` et `bfd_r2` passe par
`bfd_sw`, un pont de l'opérateur (sans terminal) : quand il tombe en panne, les interfaces des
routeurs restent actives. Les métriques ({backup} sur `bfd_l13` et `bfd_l34`) font passer le trafic
par `bfd_l12` et `bfd_r2` ; le chemin par `bfd_r3` sert de secours. Les quatre routeurs régénèrent
leurs LSP sans attendre : `lsp-gen-interval 1` est déjà configuré (section @@ref:detection@@).

1. Lancez `ping -i 0.2 bfd_h4` depuis `bfd_h1`, puis une évaluation : elle coupe `bfd_sw` pendant
   {cut} s. Combien de temps le trafic est-il interrompu ? Regardez `show isis neighbor` sur `bfd_r1`
   pendant la coupure : l'adjacence avec `bfd_r2` tombe-t-elle ?
2. Sur `bfd_r1` et `bfd_r2`, créez le profil BFD **`{profile}`** (réception et émission toutes les
   **{interval} ms**, multiplicateur **{mult}**) et protégez avec lui l'adjacence IS-IS du lien
   `bfd_l12` (section @@ref:bfd@@). Vérifiez la session (`show bfd peers`) et `show isis neighbor
   detail`, puis recommencez la mesure.
3. Pour comparer, réglez les temporisateurs d'IS-IS du lien `bfd_l34`, à ses deux extrémités : un
   IIH par seconde, multiplicateur 3. Regardez le temps restant affiché par `show isis neighbor`
   sur `bfd_r3`.
""": """
Die Router `bfd_r1`, `bfd_r2`, `bfd_r3` und `bfd_r4` bilden ein Quadrat; der Host `bfd_h1` liegt
hinter `bfd_r1`, der Host `bfd_h4` hinter `bfd_r4`. Der Link `bfd_l12` zwischen `bfd_r1` und
`bfd_r2` läuft über `bfd_sw`, eine Bridge des Providers (ohne Terminal): Wenn sie ausfällt, bleiben
die Interfaces der Router aktiv. Die Metriken ({backup} auf `bfd_l13` und `bfd_l34`) leiten den
Verkehr über `bfd_l12` und `bfd_r2`; der Pfad über `bfd_r3` dient als Backup. Die vier Router
generieren ihre LSPs ohne Wartezeit neu: `lsp-gen-interval 1` ist bereits konfiguriert (Abschnitt
@@ref:detection@@).

1. Starten Sie `ping -i 0.2 bfd_h4` auf `bfd_h1` und dann eine Bewertung: Sie unterbricht `bfd_sw`
   für {cut} s. Wie lange ist der Verkehr unterbrochen? Sehen Sie sich während der Unterbrechung
   `show isis neighbor` auf `bfd_r1` an: Bricht die Nachbarschaft zu `bfd_r2` ab?
2. Erstellen Sie auf `bfd_r1` und `bfd_r2` das BFD-Profil **`{profile}`** (Empfang und Senden alle
   **{interval} ms**, Multiplikator **{mult}**) und schützen Sie damit die IS-IS-Nachbarschaft des
   Links `bfd_l12` (Abschnitt @@ref:bfd@@). Prüfen Sie die Sitzung (`show bfd peers`) und
   `show isis neighbor detail` und wiederholen Sie dann die Messung.
3. Stellen Sie zum Vergleich die Timer von IS-IS auf dem Link `bfd_l34` an seinen beiden Enden ein:
   ein IIH pro Sekunde, Multiplikator 3. Sehen Sie sich die verbleibende Zeit an, die
   `show isis neighbor` auf `bfd_r3` anzeigt.
""",
    """
**Indice 1.** Le profil BFD, les deux lignes `isis bfd` de l'interface et les commandes de contrôle sont à la fin de la
section @@ref:bfd@@ ; les temporisateurs des IIH et la différence entre une coupure franche et une panne
silencieuse, dans la section @@ref:detection@@.
""": """
**Hinweis 1.** Das BFD-Profil, die beiden `isis bfd`-Zeilen des Interface und die Befehle zur Kontrolle stehen am Ende
des Abschnitts @@ref:bfd@@; die Timer der IIHs und der Unterschied zwischen einer harten Unterbrechung
und einem stillen Ausfall im Abschnitt @@ref:detection@@.
""",
    """
**Indice 2.**

- Faites la mesure de l'étape 1 **avant** de configurer BFD : la question suivante demande sa durée.
- Le lien `bfd_l12` n'a pas le même nom d'interface des deux côtés : `eth1` sur `bfd_r1`, `eth0` sur
  `bfd_r2`.
- Tant qu'un seul routeur demande BFD, `show bfd peers` indique `Status: down`, et l'adjacence IS-IS reste
  `Up`.
- `isis bfd profile` accepte un nom de profil qui n'existe pas (attention aux majuscules) : la session
  s'établit alors avec les valeurs par défaut. Lisez les intervalles et le multiplicateur dans
  `Local timers` **et** `Remote timers`.
- Les temporisateurs des IIH s'appliquent à l'émission : ce que `bfd_r3` affiche dépend du réglage de
  `bfd_r4`.
""": """
**Hinweis 2.**

- Machen Sie die Messung von Schritt 1, **bevor** Sie BFD konfigurieren: Die nächste Frage fragt nach
  ihrer Dauer.
- Der Link `bfd_l12` hat nicht auf beiden Seiten denselben Interface-Namen: `eth1` auf `bfd_r1`, `eth0`
  auf `bfd_r2`.
- Solange nur ein Router BFD anfordert, meldet `show bfd peers` den `Status: down`, und die
  IS-IS-Nachbarschaft bleibt `Up`.
- `isis bfd profile` nimmt auch den Namen eines Profils an, das nicht existiert (achten Sie auf die
  Großbuchstaben): Die Sitzung wird dann mit den Standardwerten aufgebaut. Lesen Sie die Intervalle und
  den Multiplikator in `Local timers` **und** `Remote timers` ab.
- Die Timer der IIHs gelten für das Senden: Was `bfd_r3` anzeigt, hängt von der Einstellung auf `bfd_r4`
  ab.
""",
    """
**Indice 3.** Dans `vtysh`, après `configure terminal`, sur `bfd_r1` **et** sur `bfd_r2` :

```
bfd
 profile {profile}
  detect-multiplier {mult}
  receive-interval {interval}
  transmit-interval {interval}
 exit
exit
```

puis sur `bfd_r1` :

```
interface {if1}
 isis bfd
 isis bfd profile {profile}
exit
```

et sur `bfd_r2` :

```
interface {if2}
 isis bfd
 isis bfd profile {profile}
exit
```

Pour l'étape 3, sur `bfd_r3` :

```
interface {if3}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

et sur `bfd_r4` :

```
interface {if4}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

Terminez chaque fois par `end` et `write`.
""": """
**Hinweis 3.** In `vtysh`, nach `configure terminal`, auf `bfd_r1` **und** auf `bfd_r2`:

```
bfd
 profile {profile}
  detect-multiplier {mult}
  receive-interval {interval}
  transmit-interval {interval}
 exit
exit
```

dann auf `bfd_r1`:

```
interface {if1}
 isis bfd
 isis bfd profile {profile}
exit
```

und auf `bfd_r2`:

```
interface {if2}
 isis bfd
 isis bfd profile {profile}
exit
```

Für Schritt 3, auf `bfd_r3`:

```
interface {if3}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

und auf `bfd_r4`:

```
interface {if4}
 isis hello-interval 1
 isis hello-multiplier 3
exit
```

Schließen Sie jedes Mal mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *holding time* (30 s) : l'adjacence ne tombe
pas et le trafic est perdu pendant toute la coupure. Avec BFD, la session tombe au bout de
{mult} × {interval} = {detection} ms, IS-IS retire l'adjacence et le trafic passe par `bfd_r3` en moins
d'une seconde ; il revient par `bfd_r2` quand l'adjacence se reforme, après la coupure.

Évaluation : `bfd_profile` (2 : le profil de chaque routeur), `bfd_isis` (2 : `isis bfd` sur chaque
interface), `bfd_up` (4 : la session vue de chaque côté), `bfd_timers` (4 : intervalles et
multiplicateur négociés, de chaque côté), `bfd_isis_neighbor` (2 : BFD actif sur l'adjacence vue par
`bfd_r1`), `bfd_failover` (8 : coupure mesurée de moins de {max_outage:g} s, comptée avec la session
BFD), `bfd_hello` (4 : temporisateurs de `bfd_l34`, 2 par extrémité).
""": """
**Lösung.**

{solution}

Ohne BFD ist die Unterbrechung von {cut} s kürzer als die *holding time* (30 s): Die Nachbarschaft
bricht nicht ab, und der Verkehr geht während der gesamten Unterbrechung verloren. Mit BFD bricht
die Sitzung nach {mult} × {interval} = {detection} ms ab, IS-IS entfernt die Nachbarschaft, und der
Verkehr läuft in weniger als einer Sekunde über `bfd_r3`; er kehrt über `bfd_r2` zurück, wenn sich
die Nachbarschaft nach der Unterbrechung wieder aufbaut.

Bewertung: `bfd_profile` (2: das Profil jedes Routers), `bfd_isis` (2: `isis bfd` auf jedem
Interface), `bfd_up` (4: die Sitzung von jeder Seite aus gesehen), `bfd_timers` (4: ausgehandelte
Intervalle und Multiplikator, auf jeder Seite), `bfd_isis_neighbor` (2: BFD aktiv auf der
Nachbarschaft aus Sicht von `bfd_r1`), `bfd_failover` (8: gemessene Unterbrechung von weniger als
{max_outage:g} s, gezählt zusammen mit der BFD-Sitzung), `bfd_hello` (4: Timer von `bfd_l34`, 2 pro
Ende).
""",
    "Observations sur le site bfd": "Beobachtungen zum Standort bfd",
    """
- port UDP des paquets de contrôle BFD : @@{{port:[0-9]+}}@@
- temps de détection d'une panne par la session BFD de `bfd_r1`, en millisecondes :
  @@{{detection:[0-9]+}}@@
- *holding time* par défaut d'une adjacence IS-IS dans FRR, en secondes : @@{{hold:[0-9]+}}@@
- durée de l'interruption du trafic, en secondes, quand `bfd_sw` est coupé pendant {cut} s, sans
  BFD : @@{{outage:[0-9]+}}@@
- temps restant maximal de l'adjacence avec `bfd_r4` affiché par `bfd_r3`, une fois les
  temporisateurs de `bfd_l34` réglés : @@{{fast_hold:[0-9]+}}@@
- pendant la coupure du pont, l'interface `eth1` de `bfd_r1` est :
  @@{{interface:>active (up)>>>up|inactive (down)>>>down|sans adresse>>>no_address}}@@
- pendant la coupure, avec BFD, le trafic de `bfd_h1` vers `bfd_h4` passe par :
  @@{{path:>bfd_r3>>>r3|bfd_r2>>>r2|nulle part>>>nowhere}}@@
""": """
- UDP-Port der BFD-Kontrollpakete: @@{{port:[0-9]+}}@@
- Zeit, in der die BFD-Sitzung von `bfd_r1` einen Ausfall erkennt, in Millisekunden:
  @@{{detection:[0-9]+}}@@
- standardmäßige *holding time* einer IS-IS-Nachbarschaft in FRR, in Sekunden: @@{{hold:[0-9]+}}@@
- Dauer der Verkehrsunterbrechung in Sekunden, wenn `bfd_sw` für {cut} s unterbrochen wird, ohne
  BFD: @@{{outage:[0-9]+}}@@
- maximale verbleibende Zeit der Nachbarschaft zu `bfd_r4`, die `bfd_r3` anzeigt, sobald die Timer
  von `bfd_l34` eingestellt sind: @@{{fast_hold:[0-9]+}}@@
- während der Unterbrechung der Bridge ist das Interface `eth1` von `bfd_r1`:
  @@{{interface:>aktiv (up)>>>up|inaktiv (down)>>>down|ohne Adresse>>>no_address}}@@
- während der Unterbrechung, mit BFD, läuft der Verkehr von `bfd_h1` zu `bfd_h4` über:
  @@{{path:>bfd_r3>>>r3|bfd_r2>>>r2|nirgendwo>>>nowhere}}@@
""",
    """
**Indice 1.** Le port de BFD et la formule du temps de détection sont dans la section @@ref:bfd@@ ; le *holding time*
par défaut et l'état de l'interface pendant une panne silencieuse, dans la section @@ref:detection@@. La
durée de l'interruption se mesure avec le `ping` de l'étape 1, le temps restant se lit dans la colonne
`Holdtime` de `show isis neighbor` sur `bfd_r3`, et le chemin de secours est décrit dans la question
précédente.
""": """
**Hinweis 1.** Der Port von BFD und die Formel der Erkennungszeit stehen im Abschnitt @@ref:bfd@@; die standardmäßige
*holding time* und der Zustand des Interface bei einem stillen Ausfall im Abschnitt @@ref:detection@@.
Die Dauer der Unterbrechung messen Sie mit dem `ping` von Schritt 1, die verbleibende Zeit steht in der
Spalte `Holdtime` von `show isis neighbor` auf `bfd_r3`, und der Backup-Pfad ist in der vorigen Frage
beschrieben.
""",
    """
**Indice 2.**

- Le temps de détection se calcule avec les valeurs de **votre** profil, celles que `show bfd peers`
  affiche sur `bfd_r1`, et non avec celles de l'exemple du cours.
- Avec `ping -i 0.2`, chaque `icmp_seq` qui manque vaut 0,2 s. Comparez aussi la durée de la coupure au
  *holding time* : sans BFD, l'adjacence a-t-elle le temps de tomber ?
- `Holdtime` diminue entre deux IIH : relancez `show isis neighbor` plusieurs fois et gardez la plus
  grande valeur, une fois les **deux** extrémités de `bfd_l34` réglées.
""": """
**Hinweis 2.**

- Die Erkennungszeit berechnen Sie mit den Werten **Ihres** Profils, also mit denen, die `show bfd peers`
  auf `bfd_r1` anzeigt, nicht mit denen des Beispiels im Kurs.
- Bei `ping -i 0.2` steht jede fehlende `icmp_seq` für 0,2 s. Vergleichen Sie auch die Dauer der
  Unterbrechung mit der *holding time*: Hat die Nachbarschaft ohne BFD genug Zeit, um abzubrechen?
- `Holdtime` nimmt zwischen zwei IIHs ab: Rufen Sie `show isis neighbor` mehrmals auf und behalten Sie
  den größten Wert, sobald **beide** Enden von `bfd_l34` eingestellt sind.
""",
    """
**Indice 3.** Sur `bfd_r1`, une fois la session établie, le port de destination des paquets (le nombre après la seconde
adresse) :

```
tcpdump -c 5 -ni {if1} udp
```

Toujours sur `bfd_r1`, multipliez `Detect-multiplier` par `Receive interval`, dans `Local timers` :

```
vtysh -c 'show bfd peers'
```

Pendant qu'une évaluation coupe le pont, sur `bfd_r1` puis sur `bfd_h1` :

```
ip link show {if1}
```

```
traceroute -n -q 1 -w 1 bfd_h4
```

L'interruption sans BFD : le nombre d'`icmp_seq` absents, multiplié par 0,2 s et arrondi à la seconde.
""": """
**Hinweis 3.** Auf `bfd_r1`, sobald die Sitzung steht, der Zielport der Pakete (die Zahl nach der zweiten Adresse):

```
tcpdump -c 5 -ni {if1} udp
```

Ebenfalls auf `bfd_r1`: Multiplizieren Sie `Detect-multiplier` mit `Receive interval`, unter
`Local timers`:

```
vtysh -c 'show bfd peers'
```

Während eine Bewertung die Bridge unterbricht, auf `bfd_r1` und dann auf `bfd_h1`:

```
ip link show {if1}
```

```
traceroute -n -q 1 -w 1 bfd_h4
```

Die Unterbrechung ohne BFD: die Anzahl der fehlenden `icmp_seq`, multipliziert mit 0,2 s und auf die
Sekunde gerundet.
""",
    """
**Solution.** **3784** ; **{detection}** ms ({mult} × {interval}) ; **30** s ; **{cut}** s (toute
la coupure : l'adjacence ne tombe pas) ; **3** s ; **active (up)** ; **`bfd_r3`**.

Évaluation : `bfd_q_port`, `bfd_q_detection`, `bfd_q_hold`, `bfd_q_outage`, `bfd_q_fast_hold` (1
chacun) et, pour l'enseignant seulement, `bfd_q_interface`, `bfd_q_path` (1 chacun).
""": """
**Lösung.** **3784**; **{detection}** ms ({mult} × {interval}); **30** s; **{cut}** s (die gesamte
Unterbrechung: Die Nachbarschaft bricht nicht ab); **3** s; **aktiv (up)**; **`bfd_r3`**.

Bewertung: `bfd_q_port`, `bfd_q_detection`, `bfd_q_hold`, `bfd_q_outage`, `bfd_q_fast_hold` (je 1)
und, nur für die Lehrkraft, `bfd_q_interface`, `bfd_q_path` (je 1).
""",
    "profil BFD": "BFD-Profil",
    "BFD demandé par IS-IS sur bfd_l12": "BFD von IS-IS auf bfd_l12 angefordert",
    "session BFD établie": "BFD-Sitzung aufgebaut",
    "temporisateurs BFD": "BFD-Timer",
    "IS-IS client de la session BFD": "IS-IS als Client der BFD-Sitzung",
    "trafic rétabli en moins de 3 s après une panne silencieuse": "Verkehr in weniger als 3 s nach einem stillen Ausfall wiederhergestellt",
    "temporisateurs d'IS-IS de bfd_l34": "IS-IS-Timer von bfd_l34",
    "valeur de BFD ou d'IS-IS": "Wert von BFD oder IS-IS",
    "état de l'interface pendant la panne": "Zustand des Interfaces während des Ausfalls",
    "chemin de secours": "Backup-Pfad",
    "Bonus — TI-LFA (site tl)": "Bonus — TI-LFA (Standort tl)",
    "Protection TI-LFA (bonus)": "TI-LFA-Schutz (Bonus)",
    """
Les routeurs `tl_r1`, `tl_r2`, `tl_r3` et `tl_r4` forment un carré (métriques IS-IS : {metrics}).
IS-IS et le segment routing y fonctionnent (SRGB par défaut, 16000 à 23999 ; l'index du prefix-SID
de `tl_rN` est N). Seul `tl_r1` a un terminal ; il joint `tl_r3` par `tl_r2` (section @@ref:tilfa@@).

1. Regardez la route de `tl_r1` vers l'interface de bouclage de `tl_r3` (`show ip route {r3}`).
2. Activez sur les deux interfaces de `tl_r1` la protection TI-LFA **de nœud** au niveau 2 : le
   secours doit éviter `tl_r2` tout entier.
3. Regardez à nouveau la route : par où passe le secours, avec quels labels ? `show isis
   fast-reroute summary` compte les destinations protégées.
""": """
Die Router `tl_r1`, `tl_r2`, `tl_r3` und `tl_r4` bilden ein Quadrat (IS-IS-Metriken: {metrics}).
IS-IS und Segment Routing laufen dort (Standard-SRGB, 16000 bis 23999; der Prefix-SID-Index von
`tl_rN` ist N). Nur `tl_r1` hat ein Terminal; er erreicht `tl_r3` über `tl_r2` (Abschnitt
@@ref:tilfa@@).

1. Sehen Sie sich die Route von `tl_r1` zum Loopback-Interface von `tl_r3` an
   (`show ip route {r3}`).
2. Aktivieren Sie auf beiden Interfaces von `tl_r1` den **Knotenschutz** von TI-LFA auf Level 2:
   Der Backup-Pfad muss `tl_r2` vollständig umgehen.
3. Sehen Sie sich die Route erneut an: Wo verläuft der Backup-Pfad, mit welchen Labels?
   `show isis fast-reroute summary` zählt die geschützten Ziele.
""",
    """
**Indice 1.** La ligne à mettre sur chaque interface, la différence entre protection de lien et protection de nœud et
les deux commandes de contrôle sont dans la section @@ref:tilfa@@.
""": """
**Hinweis 1.** Die Zeile für jedes Interface, der Unterschied zwischen Link- und Knotenschutz und die beiden Befehle zur
Kontrolle stehen im Abschnitt @@ref:tilfa@@.
""",
    """
**Indice 2.**

- Le secours est la ligne qui commence par `b` sous la route, dans `show ip route {r3}` ; `ip route` ne
  le montre pas.
- La route vers `tl_r3` est la même avec la protection de lien seule : elle ne dit pas si
  `node-protection` est bien là. Vérifiez les deux interfaces dans `show running-config`.
- Avec la protection de nœud, les interfaces de bouclage de `tl_r2` et de `tl_r4` n'ont pas de secours :
  c'est normal, on ne peut pas éviter le routeur que l'on veut joindre.
""": """
**Hinweis 2.**

- Der Backup-Pfad ist die Zeile, die unter der Route mit `b` beginnt, in `show ip route {r3}`; `ip route`
  zeigt ihn nicht.
- Die Route zu `tl_r3` sieht mit reinem Linkschutz genauso aus: Sie verrät nicht, ob `node-protection`
  gesetzt ist. Prüfen Sie beide Interfaces in `show running-config`.
- Mit Knotenschutz haben die Loopback-Interfaces von `tl_r2` und `tl_r4` keinen Backup-Pfad: Das ist
  normal, den Router, den man erreichen will, kann man nicht umgehen.
""",
    """
**Indice 3.** Sur `tl_r1`, dans `vtysh`, après `configure terminal` :

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
exit
interface eth1
 isis fast-reroute ti-lfa level-2 node-protection
exit
```

puis `end` et `write`, et quelques secondes après `show ip route {r3}`.
""": """
**Hinweis 3.** Auf `tl_r1`, in `vtysh`, nach `configure terminal`:

```
interface eth0
 isis fast-reroute ti-lfa level-2 node-protection
exit
interface eth1
 isis fast-reroute ti-lfa level-2 node-protection
exit
```

dann `end` und `write`, und einige Sekunden später `show ip route {r3}`.
""",
    """
**Solution.**

{solution}

Le secours vers `{r3}` part vers `tl_r4` (`{eth}`) ; sa pile de labels se termine par le prefix-SID
de `tl_r3` (16003). Le calcul est fait d'avance : zebra garde le secours prêt sans l'installer dans le
noyau.

Évaluation (bonus) : `tl_backup` (3 : une route de secours vers `tl_r3`), `tl_node` (1 : protection
de nœud sur les deux interfaces), `tl_repair` (2 : secours par `tl_r4`, pile terminée par le
prefix-SID de `tl_r3`).
""": """
**Lösung.**

{solution}

Der Backup-Pfad zu `{r3}` geht in Richtung `tl_r4` (`{eth}`); sein Label-Stack endet mit der
Prefix-SID von `tl_r3` (16003). Die Berechnung erfolgt im Voraus: zebra hält den Backup-Pfad
bereit, ohne ihn im Kernel zu installieren.

Bewertung (Bonus): `tl_backup` (3: eine Backup-Route zu `tl_r3`), `tl_node` (1: Knotenschutz auf
beiden Interfaces), `tl_repair` (2: Backup über `tl_r4`, Stack endet mit der Prefix-SID von
`tl_r3`).
""",
    "route de secours vers tl_r3": "Backup-Route zu tl_r3",
    "protection de nœud": "Knotenschutz",
    "secours par tl_r4 vers le prefix-SID de tl_r3": "Backup über tl_r4 zur Prefix-SID von tl_r3",
}}
