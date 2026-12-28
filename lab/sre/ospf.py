"""OSPF lab with FRR (FRRouting): link state, costs, DR/BDR, areas, summarisation, external routes,
stub areas, authentication and timers.

Eight independent sites, one per part (parts 1 and 2 share the site ``a0``): a part is done on the
routers of its site only, so completing it gives all its points whatever the others are.  A machine
is named ``<site>_<role>`` (``a0_r3``); the texts of a part name ``r3``, ``core``, ``m1`` and
``in_site()`` gives them the prefix of its site in every language.

- ``a0`` (parts 1 and 2, 5 + 9 points): ``a0_r1`` and ``a0_r2`` run OSPF in area 0; part 1 reads them
  (router-id of ``a0_r2``, default cost, timers, Hello address), part 2 configures ``a0_r3`` and
  ``a0_r4`` (passive interface, equal-cost paths, pings ``a0_m1`` <-> ``a0_m4``);
- ``co`` (part 3, 8 points): a triangle in area 0; the cost of ``co_l14``, the reference bandwidth on
  the three routers, ``bandwidth 1000`` on ``eth0`` of ``co_r4``;
- ``dr`` (part 4, 4 points): three routers on one LAN, ``dr_r3`` starts with priority 0; make
  ``dr_r3`` DR and ``dr_r1`` BDR (priorities 100 / 50 / 0, ``clear ip ospf process``);
- ``a2`` (part 5, 7 points): ``a2_r4`` becomes the ABR of area 2 (``a2_r6``, ``a2_r7``) and
  summarises it (``area 2 range``);
- ``ex`` (part 6, 5 points): ``ex_r1`` redistributes its static routes and a default route;
- ``st`` (part 7, 5 points + 1 bonus): the ASBR ``st_r1`` is given (its external routes are E1, so
  that part 6's answers cannot be read here); ``l35`` of ``st_r3`` and ``st_r5`` form area 1, which
  becomes stub, then totally stubby (bonus);
- ``au`` (part 8, 3 points): MD5 on the link ``au_l14``;
- ``ti`` (part 9, 4 points): Hello / Dead on ``ti_l24``, convergence after a clean cut and a silent
  failure (``ti_l14`` given a cost of 100, so that the traffic goes through ``ti_r2``).

50 points + 1 bonus.  Grading reads ``show ip ospf`` / ``interface`` / ``neighbor`` / ``route``, the
running configuration and the kernel routes of the routers (lib/frr.py), real pings and the answers;
the choices picked from a list count for the instructor only.  States: ``solve_part1`` ...
``solve_part9`` apply the reference solution of one part (with its cheat answers), ``final`` all of
them; allow about 90 s before an evaluation (adjacencies, the DR election).
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict

import utils
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward
from ping import eval_ping
from frr import (
    get_ospf_interfaces, get_ospf_neighbors, neighbor_is_full, get_ospf_info,
    get_ospf_routes, get_kernel_routes, kernel_route_gateways, get_frr_running_config,
    expected_auto_cost, is_ospf_protocol,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("OSPF : routage dynamique", en="OSPF: dynamic routing", de="OSPF: dynamisches Routing")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
export_kathara_project = True
eval_interval_without_exam_mode = 60
eval_before_exit = True
record_sessions = False

# Fixed "external" prefix announced by r1 in the sites ex and st (TEST-NET-3, never routed on the Internet).
EXT_PUBLIC = IPv4Network("203.0.113.0/24")
EXT_PUBLIC_HOST = IPv4Interface("203.0.113.1/24")

# The sites: their routers with their networks in ethN order, their hosts (mN on netN, behind the
# router of netN), and whether a hidden "internet" server sits on the network `ext` behind r1.
SITES = {
    'a0': {'routers': {'r1': ['net1', 'core', 'l14'], 'r2': ['core', 'l24'], 'r3': ['core'],
                       'r4': ['net4', 'l14', 'l24']},
           'hosts': ['m1', 'm4']},
    'co': {'routers': {'r1': ['net1', 'core', 'l14'], 'r2': ['core', 'l24'], 'r4': ['net4', 'l14', 'l24']},
           'hosts': ['m1', 'm4']},
    'dr': {'routers': {'r1': ['net1', 'core'], 'r2': ['core'], 'r3': ['core']},
           'hosts': []},
    'a2': {'routers': {'r1': ['net1', 'l14'], 'r4': ['l14', 'l46'], 'r6': ['net6', 'l46', 'l67'],
                       'r7': ['net7', 'l67']},
           'hosts': ['m1', 'm6', 'm7']},
    'ex': {'routers': {'r1': ['l17', 'ext'], 'r7': ['net7', 'l17']},
           'hosts': ['m7'], 'isp': True},
    'st': {'routers': {'r1': ['net1', 'core', 'ext'], 'r3': ['core', 'l35'], 'r5': ['net5', 'l35']},
           'hosts': ['m1', 'm5'], 'isp': True},
    'au': {'routers': {'r1': ['l14'], 'r4': ['l14']},
           'hosts': []},
    'ti': {'routers': {'r1': ['net1', 'core', 'l14'], 'r2': ['core', 'l24'], 'r4': ['net4', 'l14', 'l24']},
           'hosts': ['m1', 'm4']},
}
# The site of each part.
PART_SITES = {1: 'a0', 2: 'a0', 3: 'co', 4: 'dr', 5: 'a2', 6: 'ex', 7: 'st', 8: 'au', 9: 'ti'}
# Routers running OSPF at the start (the others have FRR started without any OSPF configuration).
PRECONFIGURED = {'a0_r1', 'a0_r2', 'co_r1', 'co_r2', 'co_r4', 'dr_r1', 'dr_r2', 'dr_r3', 'a2_r1', 'a2_r4',
                 'ex_r1', 'ex_r7', 'st_r1', 'st_r3', 'au_r1', 'au_r4', 'ti_r1', 'ti_r2', 'ti_r4'}
# Networks of a given router that the student puts in OSPF: l46 of a2_r4 (part 5), l35 of st_r3 (part 7).
STUDENT_NETWORKS = {('a2_r4', 'l46'), ('st_r3', 'l35')}
# Areas of the networks that are not in area 0 (`ext` is outside the OSPF domain).
NET_AREAS = {'a2_l46': 2, 'a2_l67': 2, 'a2_net6': 2, 'a2_net7': 2, 'st_l35': 1, 'st_net5': 1}
AREA_COLORS = {0: 'lightblue', 1: 'lightgreen', 2: 'lightyellow'}
AREA2_NETS = ('net6', 'net7', 'l46', 'l67')
DEFAULT_REF_BANDWIDTH = 100000  # FRR default (Mbit/s): a 10 Gbit/s veth gets cost 10
TI_L14_COST = 100               # part 9: cost of ti_l14 at both ends, so that m4 -> m1 goes through ti_r2


def router_id(machine: str):
    """Router-id of a router: X.X.X.X for rX, except a0_r2, which keeps the automatic one (part 1)."""
    if machine == 'a0_r2':
        return None
    n = machine.split('_r', 1)[1]
    return '.'.join([n] * 4)


ROUTERS = {f"{site}_{r}": [f"{site}_{net}" for net in nets]
           for site, spec in SITES.items() for r, nets in spec['routers'].items()}
# Hosts: host -> (network, router of that network)
HOSTS = {}
for _site, _spec in SITES.items():
    for _h in _spec['hosts']:
        _net = f"{_site}_net{_h[1:]}"
        HOSTS[f"{_site}_{_h}"] = (_net, next(r for r, nets in ROUTERS.items() if _net in nets))
ISPS = {f"{site}_isp": (f"{site}_ext", f"{site}_r1") for site, spec in SITES.items() if spec.get('isp')}
NETWORKS = list(dict.fromkeys(net for nets in ROUTERS.values() for net in nets))


def ip_attr(machine: str, net: str) -> str:
    """Name of the data.ips attribute of a router interface: a0_r1 on a0_core -> a0_r1_core."""
    return f"{machine}_{net.split('_', 1)[1]}"


def site_of(name: str) -> str:
    return name.split('_', 1)[0]


# Machine (r1, m4) and network (core, l14) names of a site as the texts of its part write them.
_SITE_NAMES = re.compile(r'\b(?:[rm][1-7]|net[1-7]|core|l(?:14|17|24|35|46|67)|ext)\b')


def in_site(site: str, text):
    """The text of a part, every machine and network it names given the prefix of its site
    (`r3` -> `a0_r3`, `core` -> `a0_core`, `r2-eth1` -> `co_r2-eth1`), in every language."""
    def prefix(s: str) -> str:
        return _SITE_NAMES.sub(lambda m: f"{site}_{m.group(0)}", s)
    if isinstance(text, dict):
        return type(text)({lang: prefix(value) for lang, value in text.items()})
    return prefix(text)


FRR_DAEMONS = """# /etc/frr/daemons -- written by the lab: only ospfd is enabled
# (zebra, mgmtd, staticd and watchfrr always start)
bgpd=no
ospfd=yes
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
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    cost_l14: int = 0        # part 3: cost imposed on both ends of co_l14 (> 2 * auto-cost of a veth)
    ref_bandwidth: int = 0   # part 3: auto-cost reference-bandwidth (Mbit/s)
    md5_key: str = ""        # part 8: MD5 key (<= 16 characters)
    hello_l24: int = 0       # part 9: hello interval on ti_l24; dead = 4 * hello

    @classmethod
    def generate(cls):
        data = cls()
        data.cost_l14 = random.randint(250, 800)
        data.ref_bandwidth = random.choice([200000, 500000, 1000000])
        data.md5_key = utils.random_password(12)
        data.hello_l24 = random.randint(2, 5)

        # Every network but the four of area 2, plus one /16 for area 2.
        drawn = [net for net in NETWORKS if not (site_of(net) == 'a2' and net.split('_', 1)[1] in AREA2_NETS)]
        masks = [24 if net.split('_', 1)[1].startswith(('net', 'core')) else 30 for net in drawn]
        nets = random_ipv4networks(
            masks=masks + [16],
            from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16"), EXT_PUBLIC],
        )
        for net, prefix in zip(drawn, nets):
            setattr(data.nets, net, prefix)
        # Area 2 lives inside one /22 so that it can be summarised with `area 2 range`.
        data.nets.a2_block = nets[-1]
        data.nets.a2_range = random.choice(list(data.nets.a2_block.subnets(new_prefix=22)))
        sub24 = list(data.nets.a2_range.subnets(new_prefix=24))
        data.nets.a2_net6, data.nets.a2_net7 = sub24[0], sub24[1]
        sub30 = list(sub24[2].subnets(new_prefix=30))
        data.nets.a2_l46, data.nets.a2_l67 = sub30[0], sub30[1]

        for net in NETWORKS:
            on_net = [r for r, r_nets in ROUTERS.items() if net in r_nets]
            on_net += [h for h, (h_net, _r) in {**HOSTS, **ISPS}.items() if h_net == net]
            for machine, address in zip(on_net, random_ipv4s(getattr(data.nets, net), len(on_net))):
                setattr(data.ips, machine if machine in HOSTS or machine in ISPS else ip_attr(machine, net), address)
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _router_color(machine: str) -> str:
    areas = {NET_AREAS.get(net, 0) for net in ROUTERS[machine]}
    return AREA_COLORS[max(areas)] if len(areas) == 1 else AREA_COLORS[0]


class NetScheme(NetScheme0):
    _machine_specs = {
        **{r: {'image': sre_docker_image("netdev13"), 'color': _router_color(r)} for r in ROUTERS},
        **{h: {} for h in HOSTS},
        **{isp: {'hidden': True} for isp in ISPS},
    }
    # a network that joins two machines is a cable (each end sees the other one go down): all of them but
    # the cores of three routers (a0_core, dr_core) and the networks of one machine (dr_net1, ex_ext, st_ext)
    _network_specs = {
        **{net: {**({} if net in ('a0_core', 'dr_core', 'dr_net1') else {'mode': 'cable'}),
                 'color': AREA_COLORS[NET_AREAS.get(net, 0)]} for net in NETWORKS if not net.endswith('_ext')},
        **{net: {'color': 'lightgrey'} for net in NETWORKS if net.endswith('_ext')},
    }
    # Interface numbers follow ROUTERS (ethN = position in the list); hosts and servers have eth0.
    _topology = {
        net: {
            **{r: nets.index(net) for r, nets in ROUTERS.items() if net in nets},
            **{h: 0 for h, (h_net, _r) in {**HOSTS, **ISPS}.items() if h_net == net},
        }
        for net in NETWORKS
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        # Routers: addresses only, no static route (OSPF does the job; the external routes of the
        # r1 of ex and st are FRR static routes written in frr.conf, see _frr_conf()).
        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTERS.items():
            self.net_config[r] = [([getattr(d.ips, ip_attr(r, net))], []) for net in nets]
        for h, (net, r) in HOSTS.items():
            self.net_config[h] = [([getattr(d.ips, h)], [(default, getattr(d.ips, ip_attr(r, net)).ip)])]
        for isp, (net, r) in ISPS.items():
            gateway = getattr(d.ips, ip_attr(r, net)).ip
            self.net_config[isp] = [([getattr(d.ips, isp), EXT_PUBLIC_HOST], [(default, gateway)])]

        # /etc/hosts of a site: every router interface gets rX-ethN, the first one also rX.
        self.hosts_content = {}
        for site in SITES:
            lines = []
            for r, nets in ROUTERS.items():
                if site_of(r) != site:
                    continue
                for i, net in enumerate(nets):
                    names = f"{r}-eth{i}" if i else f"{r}\t{r}-eth{i}"
                    lines.append(f"{getattr(d.ips, ip_attr(r, net)).ip}\t{names}")
            for h in HOSTS:
                if site_of(h) == site:
                    lines.append(f"{getattr(d.ips, h).ip}\t{h}")
            if SITES[site].get('isp'):
                lines.append(f"{EXT_PUBLIC_HOST.ip}\tinternet")
            self.hosts_content[site] = "\n".join(lines) + "\n"

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Principe d'OSPF"), tag="principle")
            + tr("""
**OSPF** (*Open Shortest Path First* ; RFC 2328 pour la version 2, celle d'IPv4) est un protocole
de routage **dynamique** : les routeurs s'échangent la description du réseau, calculent eux-mêmes
leurs tables de routage et les recalculent quand un lien apparaît ou disparaît. C'est un protocole
**intérieur** (IGP), utilisé au sein d'un même domaine administratif, et un protocole à **état de
liens** (*link state*) :

- chaque routeur découvre ses **voisins** grâce à des paquets **Hello** envoyés périodiquement
  en multicast (`224.0.0.5`) ; OSPF est transporté directement dans IP (protocole numéro 89),
  sans TCP ni UDP ;
- chaque routeur décrit ses liens dans des **LSA** (*Link State Advertisements*) qui sont
  **inondés** (*flooding*) à tous les routeurs de l'aire ;
- tous les routeurs d'une aire possèdent donc la même **base de données** (LSDB) et calculent
  chacun, avec l'algorithme de **Dijkstra** (SPF), l'arbre des plus courts chemins vers toutes
  les destinations ;
- les meilleures routes sont installées dans la table de routage du noyau (`ip route`, où
  elles apparaissent avec `proto ospf` ; leur distance administrative est 110).

### @@sec:cost@@ Le coût des chemins

Le **coût** d'un chemin est la somme des coûts des interfaces *de sortie* traversées : il se
règle donc séparément dans chaque sens. Par défaut FRR calcule le coût d'une interface par
`coût = bande_passante_de_référence / bande_passante_de_l'interface` (arrondi, minimum 1). La
référence vaut 100 000 Mbit/s et une interface virtuelle d'un conteneur annonce 10 000 Mbit/s : le
coût par défaut y est donc **10**. On peut :

- fixer le coût d'une interface : `ip ospf cost N` (mode `interface ethX`) ; il l'emporte sur
  le coût calculé ;
- changer la référence : `auto-cost reference-bandwidth N` (mode `router ospf`, N en Mbit/s),
  à faire sur **tous** les routeurs du domaine pour que les coûts restent comparables ;
- déclarer la bande passante d'une interface : `bandwidth N` (mode `interface`, N en Mbit/s).

Lorsque plusieurs chemins ont le même coût, OSPF installe **tous** les prochains sauts
(*ECMP*, *Equal-Cost Multi-Path*) : la route apparaît avec plusieurs `nexthop` dans `ip route`.
""")
            + info_subtitle(tr("FRR et vtysh"), tag="frr")
            + tr("""
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec
le noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ospfd` (`systemctl status frr` ; les démons lancés sont choisis dans
`/etc/frr/daemons`). On les configure avec le shell **`vtysh`**, dont la syntaxe est proche de
celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router ospf                       #   processus OSPF (prompt : routeur(config-router)#)
  ospf router-id 192.0.2.1
  network 198.51.100.0/24 area 0   #   active OSPF sur les interfaces de ce réseau, dans l'aire 0
  exit
 interface eth0                    #   paramètres d'une interface (prompt : routeur(config-if)#)
  ip ospf passive                  #   n'envoie pas de Hello sur eth0 (mais annonce son réseau)
  exit
 interface eth1
  ip ospf cost 50
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

On supprime une ligne de configuration en la préfixant par `no` (`no network … area 0`).
Une commande peut aussi être passée directement depuis le shell Linux :
`vtysh -c "show ip ospf neighbor"`. Une interface **passive** est annoncée dans OSPF mais
n'émet aucun Hello : c'est le réglage d'un réseau d'hôtes, où aucun routeur n'est attendu.
L'ancienne forme `passive-interface ethX` (mode `router ospf`) est encore acceptée, mais FRR la
dit obsolète (*This command is deprecated, because it is not VRF-aware.*) et
`show running-config` l'écrit de toute façon `ip ospf passive` sous l'interface.

Commandes d'observation utiles :

```
show ip ospf                       # router-id, aires, rôle ABR/ASBR
show ip ospf interface [ethX]      # aire, coût, état DR/BDR/DROther, temporisateurs, voisins
show ip ospf neighbor              # voisins et état de la relation
show ip ospf database              # base de données des LSA
show ip ospf route                 # table de routage calculée par OSPF (N, N IA, N E1, N E2)
show ip route                      # table de routage complète (vue de zebra)
clear ip ospf process              # redémarre le processus OSPF (mode privilégié)
```

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) et
[vtysh](https://docs.frrouting.org/en/latest/vtysh.html).
""")
            + info_subtitle(tr("Voisinage et adjacences"), tag="neighbors")
            + tr("""
Deux routeurs deviennent voisins si leurs Hello sont compatibles : même **aire**, même
**intervalle Hello**, même **intervalle Dead**, même type d'aire (stub ou non), même
authentification, même préfixe sur le lien. La relation passe par les états `Down`,
`Init` (j'entends le voisin), `2-Way` (il m'entend aussi), `ExStart`, `Exchange`, `Loading`
(échange des bases) et enfin **`Full`** (bases synchronisées).

### @@sec:dr@@ DR et BDR

Sur un réseau à diffusion (Ethernet) les routeurs élisent un **DR** (*Designated Router*)
et un **BDR** (*Backup DR*) ; les autres routeurs (`DROther`) ne forment une adjacence
complète qu'avec le DR et le BDR (ils restent en `2-Way` entre eux), ce qui limite le nombre
d'adjacences et le trafic d'inondation. Le DR décrit le réseau dans un LSA de type 2 ; les
`DROther` lui écrivent à l'adresse `224.0.0.6`. L'élection se fait sur la **priorité**
(`ip ospf priority N` en mode interface, 1 par défaut, 0 = jamais DR ni BDR) puis, à priorité
égale, sur le **router-id** le plus grand. Elle **n'est pas préemptive** : un routeur qui arrive
avec une meilleure priorité ne détrône pas le DR en place ; il faut relancer le processus
(`clear ip ospf process`) sur les routeurs qui tiennent les rôles pour provoquer une nouvelle
élection. Seule exception : un DR dont la priorité passe à 0 démissionne aussitôt, le BDR prend
sa place et un nouveau BDR est élu. Un routeur qui démarre attend la durée de l'intervalle Dead
(*Wait timer*) avant de se déclarer DR ou BDR.

### @@sec:router-id@@ Le router-id

Le **router-id** identifie le routeur dans la base de données ; il s'écrit comme une adresse
IPv4 mais n'en est pas une. S'il n'est pas configuré (`ospf router-id A.B.C.D`, mode
`router ospf`), FRR prend la plus grande adresse IP des interfaces du routeur au démarrage. Si
des adjacences sont déjà établies, un changement de router-id n'est appliqué qu'après
`clear ip ospf process` : mieux vaut le fixer avant les commandes `network`.
""")
            + info_subtitle(tr("Aires et types de routes"), tag="areas")
            + tr("""
Pour limiter la taille des bases de données et le nombre de calculs SPF, un domaine OSPF
est découpé en **aires**. L'aire **0** (`0.0.0.0`) est le **backbone** ; toute autre aire
doit lui être directement rattachée par au moins un **ABR** (*Area Border Router*), qui
possède des interfaces dans les deux aires et **résume** les réseaux d'une aire vers l'autre.
Une interface appartient à une seule aire (`network PREFIXE area N` en mode `router ospf`, ou
`ip ospf area N` en mode interface) ; les deux extrémités d'un lien sont dans la même aire. Un
routeur emploie l'une ou l'autre forme, pas les deux : tant qu'il reste des commandes `network`,
FRR refuse `ip ospf area` (*Please remove all network commands first.*).

| LSA | nom | émis par | portée |
|-----|-----|----------|--------|
| type 1 | *Router* | chaque routeur : ses liens et leurs coûts | son aire |
| type 2 | *Network* | le DR d'un réseau à diffusion : les routeurs du réseau | son aire |
| type 3 | *Summary* | un ABR : un préfixe d'une autre aire | une aire |
| type 4 | *ASBR Summary* | un ABR : où se trouve un ASBR d'une autre aire | une aire |
| type 5 | *AS External* | un ASBR : un préfixe extérieur au domaine | tout le domaine, hors aires stub |

Les routes calculées se classent en quatre types, par ordre de préférence :

| type | `show ip ospf route` (FRR) | notation usuelle | signification |
|------|----------------------------|------------------|---------------|
| intra-aire | `N` | `O` | réseau de l'une des aires du routeur |
| inter-aire | `N IA` | `O IA` | réseau d'une autre aire, résumé par un ABR |
| externe de type 1 | `N E1` | `O E1` | métrique = coût externe + coût interne jusqu'à l'ASBR |
| externe de type 2 | `N E2` | `O E2` | métrique = coût externe seul, quel que soit l'éloignement de l'ASBR |

`show ip route` (la table de zebra) marque toutes ces routes d'un simple `O`, suivi de
`[110/métrique]`.

### @@sec:range@@ Agrégation

Un ABR peut **agréger** les préfixes d'une aire : `area N range PREFIXE` (mode `router ospf`)
remplace, dans ce qu'il annonce aux autres aires, tous les réseaux de l'aire N contenus dans
PREFIXE par ce seul préfixe. Les tables des autres aires sont plus courtes et une instabilité
à l'intérieur de l'aire N ne s'y propage plus. Le plan d'adressage doit s'y prêter : des
réseaux contigus, contenus dans un préfixe qui ne couvre rien d'autre.

### @@sec:external@@ Routes externes

Un **ASBR** (*AS Boundary Router*) injecte dans OSPF des routes venues d'ailleurs (routes
statiques, réseaux connectés hors OSPF, autre protocole) sous forme de LSA de type 5 :

```
router ospf
 redistribute static                 # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute connected              # les réseaux connectés qui ne sont pas dans OSPF
 default-information originate       # annonce la route par défaut que possède le routeur
```

Les routes redistribuées sont de type **E2** avec une métrique de 20 par défaut
(`redistribute static metric N metric-type 1` pour les changer). `redistribute static` ne
concerne que les routes statiques déclarées dans FRR : une route ajoutée par `ip route add`
est une route du noyau (`redistribute kernel`).

### @@sec:stub@@ Aires stub

Une aire **stub** (`area N stub` sur **tous** ses routeurs : c'est un champ des Hello, deux
voisins en désaccord ne forment pas d'adjacence) ne reçoit pas les routes externes : l'ABR y
injecte à la place une route par défaut inter-aire. Une aire ***totally stubby***
(`area N stub no-summary`, sur l'ABR seulement) ne reçoit même plus les routes inter-aires :
ses routeurs ne connaissent que leur aire et la route par défaut. Une aire stub ne peut pas
contenir d'ASBR ni être le backbone.

Avec FRR, une aire qui change de type garde les LSA reçus avant le changement jusqu'à leur
expiration (une heure). Après `area N stub`, les LSA de type 5 restent dans la base des routeurs
de l'aire, mais ne donnent plus de route. Après `no-summary` ajouté à une aire déjà stub, les
résumés de type 3 que l'ABR avait envoyés restent dans l'aire et donnent toujours leurs routes.
`clear ip ospf process`, sur l'ABR pour les résumés et sur le routeur interne pour les LSA de
type 5, repart d'une base propre.
""")
            + info_subtitle(tr("Authentification"), tag="auth")
            + tr("""
Sans authentification, n'importe quelle machine branchée sur un lien peut se faire passer pour
un routeur et injecter des LSA. OSPFv2 prévoit trois modes : aucun (par défaut), mot de passe
en clair, et **MD5** : chaque paquet porte un condensat calculé avec une clé partagée (les
paquets sont signés, pas chiffrés). En mode interface :

```
ip ospf authentication message-digest          # mode MD5 sur cette interface
ip ospf message-digest-key 1 md5 SECRET        # clé numéro 1 (16 caractères au plus)
```

Le numéro de clé et la clé doivent être les mêmes aux deux extrémités ; `area N authentication
message-digest` (mode `router ospf`) active le mode MD5 sur toutes les interfaces d'une aire,
les clés restant à définir par interface. Un paquet mal authentifié est ignoré sans rien écrire
dans le journal : l'adjacence tombe à l'expiration de l'intervalle Dead. Pour en voir la cause,
`debug ospf packet hello` (mode privilégié de `vtysh`) écrit dans le journal une ligne par Hello
rejeté (`auth-type mismatch, local Null, rcvd Cryptographic`) ; `no debug ospf packet hello`
l'arrête. MD5 est aujourd'hui considéré comme faible ; la RFC 5709 le remplace par HMAC-SHA.
""")
            + info_subtitle(tr("Temporisateurs et convergence"), tag="timers")
            + tr("""
Un routeur envoie un Hello sur chaque interface toutes les **10 s** (*intervalle Hello*) et
déclare un voisin mort s'il n'en a rien reçu pendant **40 s** (*intervalle Dead*, quatre Hello
par défaut). Ils se règlent par interface (`ip ospf hello-interval N`, `ip ospf dead-interval N`)
et doivent être **identiques aux deux extrémités** : sinon chaque routeur ignore les Hello de
l'autre, en l'écrivant dans `frr.log` à chaque Hello rejeté (par exemple
`RouterDeadInterval mismatch on eth1:… (expected 40, but received 24)`). L'adjacence ne tombe
pourtant qu'à l'expiration de l'intervalle Dead en vigueur au dernier Hello accepté : en partant
des valeurs par défaut, au bout de 40 s, même du côté qui vient de passer à un intervalle plus
court.

Le temps de **convergence** après une panne dépend de la façon dont elle est détectée :

- **coupure franche** (l'interface passe à l'état *down*) : le routeur le sait immédiatement,
  inonde un nouveau LSA et tous recalculent leurs routes — une à deux secondes ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : switch
  intermédiaire, filtre, processus bloqué) : seule l'absence de Hello la révèle, au bout de
  l'intervalle Dead.

Réduire les temporisateurs accélère la détection au prix de plus de trafic et de fausses
alertes sur un lien chargé ; les réseaux qui visent une détection en moins d'une seconde
utilisent BFD (*Bidirectional Forwarding Detection*).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `ip route` sur un routeur ou un hôte : les routes apprises par OSPF portent `proto ospf` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX ip proto 89` : observation des paquets OSPF (un Hello par intervalle) ;
- `/var/log/frr/frr.log` : journal des démons FRR ; les erreurs de `zebra` *IPv6 is disabled on
  nexthop device* et *Failed to install Nexthop* y sont sans conséquence (IPv6 est désactivé dans
  les machines du TP) ; `debug ospf packet hello` y ajoute la cause des Hello rejetés.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin sur un lien | OSPF pas activé sur l'interface (`network`), interface passive, aires différentes, temporisateurs ou authentification différents, aire stub d'un seul côté |
| `frr.log` : `RouterDeadInterval mismatch` à chaque Hello | intervalles Dead différents aux deux extrémités ; le voisin reste `Full` jusqu'à l'expiration de l'ancien intervalle Dead, puis disparaît |
| voisin bloqué en `Init` | il ne reçoit pas nos Hello (filtre dans un seul sens) |
| voisin en `2-Way` | normal entre deux `DROther` d'un réseau à diffusion |
| voisin bloqué en `ExStart` / `Exchange` | MTU différentes aux deux extrémités |
| voisins `Full` mais route absente | réseau non annoncé (`network`), agrégation, aire stub, route non redistribuée |
| le DR n'est pas celui attendu | élection non préemptive : `clear ip ospf process` sur le DR et le BDR en place |
""")
        )

    # -- FRR configuration files -------------------------------------------------

    def _net(self, site: str, net: str) -> IPv4Network:
        return getattr(self.data.nets, f"{site}_{net}")

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf: OSPF already running on the PRECONFIGURED routers, empty elsewhere."""
        site = site_of(router)
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "log file /var/log/frr/frr.log", "!"]
        if router not in PRECONFIGURED:
            return "\n".join(lines) + "\n"
        nets = [n.split('_', 1)[1] for n in ROUTERS[router]]
        interfaces = {}        # ethN -> interface lines
        extra = []             # router ospf lines after the networks
        if site in ('ex', 'st') and router.endswith('_r1'):
            isp = getattr(self.data.ips, f"{site}_isp").ip
            lines += [f"ip route {EXT_PUBLIC} {isp}", f"ip route 0.0.0.0/0 {isp}", "!"]
            if site == 'st':
                # E1, not the E2 of part 6's answer: its form (O E2, metric 20) cannot be read on this site
                extra += ["redistribute static metric-type 1", "default-information originate metric-type 1"]
        if router == 'dr_r3':
            interfaces['eth0'] = ["ip ospf priority 0"]
        if site == 'ti' and router in ('ti_r1', 'ti_r4'):
            interfaces[f"eth{nets.index('l14')}"] = [f"ip ospf cost {TI_L14_COST}"]
        for i, net in enumerate(nets):
            if net.startswith('net'):          # a LAN of hosts: no router expected there
                interfaces.setdefault(f"eth{i}", []).append("ip ospf passive")
        for iface in sorted(interfaces):
            lines += [f"interface {iface}"] + [f" {line}" for line in interfaces[iface]] + ["exit", "!"]
        lines.append("router ospf")
        if router_id(router):
            lines.append(f" ospf router-id {router_id(router)}")
        for net in nets:
            if net == 'ext' or (router, net) in STUDENT_NETWORKS:
                continue           # outside OSPF / added by the student
            lines.append(f" network {self._net(site, net)} area {NET_AREAS.get(f'{site}_{net}', 0)}")
        lines += [f" {line}" for line in extra] + ["exit", "!"]
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step)

    # -- reference solution, part by part ----------------------------------------

    def _solve_part2(self):
        """a0: r3 in area 0 on core, r4 in area 0 on its three interfaces (net4 passive)."""
        d = self.data
        self._vtysh('a0_r3',
                    "router ospf",
                    f"ospf router-id {router_id('a0_r3')}",
                    f"network {d.nets.a0_core} area 0",
                    "exit")
        self._vtysh('a0_r4',
                    "router ospf",
                    f"ospf router-id {router_id('a0_r4')}",
                    f"network {d.nets.a0_net4} area 0",
                    f"network {d.nets.a0_l14} area 0",
                    f"network {d.nets.a0_l24} area 0",
                    "exit",
                    "interface eth0", "ip ospf passive", "exit")

    def _solve_part3(self):
        """co: cost on both ends of l14, the reference bandwidth on the three routers, bandwidth 1000
        on eth0 of r4."""
        d = self.data
        ref = f"auto-cost reference-bandwidth {d.ref_bandwidth}"
        self._vtysh('co_r1', "interface eth2", f"ip ospf cost {d.cost_l14}", "exit",
                    "router ospf", ref, "exit")
        self._vtysh('co_r2', "router ospf", ref, "exit")
        self._vtysh('co_r4', "interface eth1", f"ip ospf cost {d.cost_l14}", "exit",
                    "interface eth0", "bandwidth 1000", "exit",
                    "router ospf", ref, "exit")

    def _solve_part4(self):
        """dr: priorities 100 / 50 / 0, then the OSPF process of r1 and r2 restarted (step 2) so that
        r3 becomes DR and r1 BDR whatever order the priorities were taken in."""
        self._vtysh('dr_r3', "interface eth0", "ip ospf priority 100", "exit")
        self._vtysh('dr_r1', "interface eth1", "ip ospf priority 50", "exit")
        self._vtysh('dr_r2', "interface eth0", "ip ospf priority 0", "exit")
        for r in ('dr_r1', 'dr_r2'):
            self.cmd(r, 'vtysh -c "clear ip ospf process"', step=2)

    def _solve_part5(self):
        """a2: r6 and r7 in area 2, eth1 of r4 in area 2 and the summary of area 2."""
        d = self.data
        self._vtysh('a2_r6',
                    "router ospf",
                    f"ospf router-id {router_id('a2_r6')}",
                    f"network {d.nets.a2_net6} area 2",
                    f"network {d.nets.a2_l46} area 2",
                    f"network {d.nets.a2_l67} area 2",
                    "exit",
                    "interface eth0", "ip ospf passive", "exit")
        self._vtysh('a2_r7',
                    "router ospf",
                    f"ospf router-id {router_id('a2_r7')}",
                    f"network {d.nets.a2_net7} area 2",
                    f"network {d.nets.a2_l67} area 2",
                    "exit",
                    "interface eth0", "ip ospf passive", "exit")
        self._vtysh('a2_r4',
                    "router ospf",
                    f"network {d.nets.a2_l46} area 2",
                    f"area 2 range {d.nets.a2_range}",
                    "exit")

    def _solve_part6(self):
        """ex: r1 becomes ASBR."""
        self._vtysh('ex_r1', "router ospf", "redistribute static", "default-information originate", "exit")

    def _solve_part7(self):
        """st: r5 in area 1, l35 of r3 in area 1, area 1 stub (totally stubby on the ABR: the bonus).
        Configured stub from the start, so no LSA is left over from a normal area."""
        d = self.data
        self._vtysh('st_r5',
                    "router ospf",
                    f"ospf router-id {router_id('st_r5')}",
                    f"network {d.nets.st_net5} area 1",
                    f"network {d.nets.st_l35} area 1",
                    "area 1 stub",
                    "exit",
                    "interface eth0", "ip ospf passive", "exit")
        self._vtysh('st_r3',
                    "router ospf",
                    f"network {d.nets.st_l35} area 1",
                    "area 1 stub no-summary",
                    "exit")

    def _solve_part8(self):
        """au: MD5 on both ends of l14."""
        for r in ('au_r1', 'au_r4'):
            self._vtysh(r, "interface eth0", "ip ospf authentication message-digest",
                        f"ip ospf message-digest-key 1 md5 {self.data.md5_key}", "exit")

    def _solve_part9(self):
        """ti: Hello / Dead on both ends of l24 (eth1 of r2, eth2 of r4)."""
        hello, dead = self.data.hello_l24, 4 * self.data.hello_l24
        for r, iface in (('ti_r2', 'eth1'), ('ti_r4', 'eth2')):
            self._vtysh(r, f"interface {iface}", f"ip ospf hello-interval {hello}",
                        f"ip ospf dead-interval {dead}", "exit")

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTERS))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content[site_of(m)])

        for r in ROUTERS:
            self.file(r, "/etc/frr/daemons", FRR_DAEMONS, permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr")

    @sre_state(user_allowed=False, description=tr("Partie 1 : rien à configurer, les réponses du formulaire",
                                                  en="Part 1: nothing to configure, the answers of the form",
                                                  de="Teil 1: nichts zu konfigurieren, die Antworten des Formulars"))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Partie 2 : r3 et r4 du site a0 dans l'aire 0",
                                                  en="Part 2: r3 and r4 of the site a0 in area 0",
                                                  de="Teil 2: r3 und r4 des Standorts a0 in Area 0"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : coûts du site co",
                                                  en="Part 3: costs of the site co",
                                                  de="Teil 3: Kosten des Standorts co"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : r3 DR et r1 BDR du site dr",
                                                  en="Part 4: r3 DR and r1 BDR of the site dr",
                                                  de="Teil 4: r3 als DR und r1 als BDR des Standorts dr"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : aire 2 et agrégation du site a2",
                                                  en="Part 5: area 2 and summarisation of the site a2",
                                                  de="Teil 5: Area 2 und Zusammenfassung des Standorts a2"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Partie 6 : r1 du site ex devient ASBR",
                                                  en="Part 6: r1 of the site ex becomes ASBR",
                                                  de="Teil 6: r1 des Standorts ex wird ASBR"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Partie 7 : aire 1 totally stubby du site st (bonus compris)",
                                                  en="Part 7: area 1 of the site st totally stubby (bonus included)",
                                                  de="Teil 7: Area 1 des Standorts st Totally Stubby (Bonus inbegriffen)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Partie 8 : MD5 sur le lien l14 du site au",
                                                  en="Part 8: MD5 on the link l14 of the site au",
                                                  de="Teil 8: MD5 auf dem Link l14 des Standorts au"))
    def solve_part8(self):
        self._solve_part8()

    @sre_state(user_allowed=False, description=tr("Partie 9 : temporisateurs de l24 du site ti",
                                                  en="Part 9: timers of l24 of the site ti",
                                                  de="Teil 9: Timer von l24 des Standorts ti"))
    def solve_part9(self):
        self._solve_part9()

    @sre_state(user_allowed=False, description=tr("Solution de toutes les parties, bonus compris",
                                                  en="Solution of every part, bonus included",
                                                  de="Lösung aller Teile, Bonus inbegriffen"))
    def final(self):
        """Reference solution of every part: each grade element reaches its maximum once the
        adjacencies are up (allow ~90 s after applying the state before running an evaluation)."""
        for solve in (self._solve_part2, self._solve_part3, self._solve_part4, self._solve_part5,
                      self._solve_part6, self._solve_part7, self._solve_part8, self._solve_part9):
            solve()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _int(s, default: int = -1) -> int:
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return default


def _same_network(answer: str, expected: IPv4Network) -> bool:
    try:
        return IPv4Network(_norm(answer), strict=False) == expected
    except ValueError:
        return False


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        routers = list(ROUTERS)

        def ip(machine: str, net: str):
            """Address of the interface of `machine` on its site's network `net` (core, l14...)."""
            return getattr(d.ips, ip_attr(machine, f"{site_of(machine)}_{net}")).ip

        # ---------------- diagnostics kept in the archive -------------------------
        for r in routers:
            for c in ('vtysh -c "show ip ospf database"', 'vtysh -c "show ip route"'):
                self.test(r, c, allow_error=True)

        # ---------------- live state of every router ------------------------------
        info = {r: get_ospf_info(self, r, allow_error=True) for r in routers}
        ifaces = {r: get_ospf_interfaces(self, r, allow_error=True) for r in routers}
        neigh = {r: get_ospf_neighbors(self, r, allow_error=True) for r in routers}
        conf = {r: get_frr_running_config(self, r, allow_error=True) for r in routers}
        kroutes = {r: get_kernel_routes(self, r, allow_error=True) for r in routers}
        oroutes = {r: get_ospf_routes(self, r, allow_error=True) for r in routers}
        rid = {r: info[r].get('router_id') for r in routers}

        def iface(r: str, n: int) -> dict:
            return ifaces[r].get(f'eth{n}') or {}

        def full_with(r: str, other: str, interface: str = None) -> bool:
            """True when r sees `other` (by its live router-id) in state Full."""
            if not rid.get(other):
                return False
            return neighbor_is_full(neigh[r], neighbor_id=rid[other], interface=interface)

        def ping(src: str, dest) -> bool:
            return eval_ping(self, src=src, dest=dest, count=3, deadline=5, allow_error=True)

        def ospf_conf(r: str) -> dict:
            return conf[r].get('router_ospf') or {}

        def if_conf(r: str, n: int) -> dict:
            return (conf[r].get('interfaces') or {}).get(f'eth{n}') or {}

        def has_ospf_route(r: str, prefix) -> bool:
            entry = kroutes[r].get(str(prefix))
            return entry is not None and is_ospf_protocol(entry['protocol'])

        def part(n: int, text):
            return self.add_grade_part(no_tr(PART_KEYS[n]), in_site(PART_SITES[n], text))

        def element(n: int, title: str, max_grade, grade, description, **kwargs):
            self.add_grade_element(title=no_tr(title), max_grade=max_grade, grade_part=parts[n], grade=grade,
                                   description=in_site(PART_SITES[n], description), **kwargs)

        parts = {}

        # ---------------- texts shared by the questions ---------------------------
        # sites: what is given, what the student configures; addressing plan: one row per network
        sites = "\n".join(
            "| `{site}` | {parts} | {given} | {todo} | {hosts} |".format(
                site=site,
                parts=", ".join(str(p) for p, s in PART_SITES.items() if s == site),
                given=", ".join(f"`{r}`" for r in ROUTERS if site_of(r) == site and r in PRECONFIGURED) or "—",
                todo=", ".join(f"`{r}`" for r in ROUTERS if site_of(r) == site and r not in PRECONFIGURED) or "—",
                hosts=", ".join(f"`{h}`" for h in HOSTS if site_of(h) == site) or "—")
            for site in SITES)
        members = {net: [] for net in NETWORKS}
        for r, nets in ROUTERS.items():
            for n, net in enumerate(nets):
                members[net].append(f"`{r}` eth{n} (`{getattr(d.ips, ip_attr(r, net)).ip}`)")
        for h, (net, _r) in HOSTS.items():
            members[net].append(f"`{h}` (`{getattr(d.ips, h).ip}`)")
        addressing = "\n".join(
            f"| `{site_of(net)}` | `{net}` | `{getattr(d.nets, net)}` | "
            f"{'—' if net.endswith('_ext') else NET_AREAS.get(net, 0)} | {', '.join(members[net])} |"
            for net in NETWORKS)
        rid_a0_r2 = max(ip('a0_r2', 'core'), ip('a0_r2', 'l24'))

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="f5dc919e16f348fa",
            description=tr("""
Lisez l'onglet **Informations** : il présente OSPF (état de liens, coûts, voisinage, DR et BDR,
aires, routes externes, authentification, temporisateurs), la configuration de FRR avec `vtysh`
et les commandes de diagnostic.

**Le réseau.** Ce TP met en œuvre OSPF avec la suite logicielle **FRRouting** (FRR), installée
et démarrée sur tous les routeurs. Il est formé de **huit sites indépendants**, un par partie
(les parties 1 et 2 partagent le site `a0`) : chaque site a ses propres routeurs et ses propres
hôtes, et ses machines portent son nom en préfixe (`a0_r3` est le routeur `r3` du site `a0`).
Les couleurs du schéma repèrent les aires : l'aire 0 en bleu, l'aire 1 en vert, l'aire 2 en
jaune. Les hôtes `mX` sont de simples machines dont la route par défaut pointe vers leur routeur.

| site | partie | routeurs déjà configurés | routeurs à configurer | hôtes |
|------|--------|--------------------------|-----------------------|-------|
{sites}

- Les routeurs « déjà configurés » font tourner OSPF au départ ; sur les autres, FRR est
  démarré mais **aucune configuration OSPF** n'est faite : c'est vous qui les configurez.
- Les fichiers `/etc/hosts` d'un site contiennent les noms de toutes ses interfaces :
  `a0_r4-eth2` désigne l'adresse de l'interface `eth2` de `a0_r4`, `a0_r4` (tout court) celle de
  `eth0` ; `traceroute` (sans `-n`) affiche ces noms.
- Dans les sites `ex` et `st`, l'adresse `{ext_host}` (nom `internet`) est un serveur situé
  « à l'extérieur », derrière `r1` (réseau `ext`, qui ne fait pas partie du domaine OSPF).

**Plan d'adressage.**

| site | réseau | préfixe | aire | interfaces |
|------|--------|---------|------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : chacune se fait sur les machines de son site et rapporte
  tous ses points quel que soit l'état des autres. Faites-les dans l'ordre qui vous convient ;
  celui du TP suit le cours.
- Pour chaque routeur que vous configurez, utilisez le router-id **`X.X.X.X`** pour `rX` (par
  exemple `3.3.3.3` pour `a0_r3`), à définir **avant** les commandes `network`.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est
  conservée dans `/etc/frr/frr.conf`.

**Plan du TP.**

1. **Découverte** d'OSPF sur `a0_r1` et `a0_r2`, déjà configurés (site `a0`) ;
2. **Aire 0** : configuration de `a0_r3` et `a0_r4`, chemins de coût égal (site `a0`) ;
3. **Coûts** : coût d'une interface, bande passante de référence, choix des chemins (site `co`) ;
4. **DR et BDR** : élection sur un réseau à diffusion (site `dr`) ;
5. **Aire 2** et **agrégation** de ses préfixes (site `a2`) ;
6. **Routes externes** : `ex_r1` devient ASBR (site `ex`) ;
7. **Aire stub** : l'aire 1 (site `st`) ;
8. **Authentification** MD5 d'un lien (site `au`) ;
9. **Temporisateurs** et temps de convergence (site `ti`).

**Évaluation.** Chaque évaluation lit vos réponses et l'état des routeurs (voisinages, tables
de routage, configuration) et lance des `ping` entre les hôtes. Les valeurs numériques demandées
(coûts, clé, temporisateurs) sont propres à votre instance du TP. Une adjacence met jusqu'à une
minute à s'établir, l'élection d'un DR une minute et demie : attendez que les voisins soient
`Full` avant de lancer une évaluation.
""").format(ext_host=EXT_PUBLIC_HOST.ip, sites=sites, addressing=addressing)
            + instructor(tr("""
**Pour l'enseignant.** Valeurs de cette instance : coût imposé sur `co_l14` **{cost}** ; bande
passante de référence **{ref} Mbit/s** (coût d'une interface à 10 Gbit/s : {auto_cost}) ; clé MD5
`{key}` ; Hello / Dead sur `ti_l24` : **{hello} s / {dead} s** ; préfixe agrégé de l'aire 2 :
`{range}` ; router-id automatique de `a0_r2` : `{rid_r2}`. Chaque question se termine par sa
solution pour ces valeurs.

Les états `solve_part1` à `solve_part9` (onglet *Appliquer une configuration*) appliquent chacun
la solution d'une partie sur son site et remplissent les formulaires de cette partie ; `final`
les applique toutes. Attendez environ 90 s après un état avant de lancer une évaluation : le
temps que les adjacences soient `Full` et que le DR du site `dr` soit élu.
""").format(cost=d.cost_l14, ref=d.ref_bandwidth, auto_cost=expected_auto_cost(d.ref_bandwidth, 10000),
            key=d.md5_key, hello=d.hello_l24, dead=4 * d.hello_l24, range=d.nets.a2_range,
            rid_r2=rid_a0_r2)),
        )

        # =====================================================================
        # Part 1 — Discovery (site a0)
        # =====================================================================
        parts[1] = part(1, tr("Partie 1 — Découverte d'OSPF sur r1 et r2"))
        q1 = self.question_form(
            section=self.section(0),
            title=in_site('a0', tr("Découverte d'OSPF sur r1 et r2")),
            hash="a6aeee4720f0c58d",
            description=in_site('a0', tr("""
Sur `r1` et `r2`, ouvrez `vtysh` et explorez la configuration en place (`show running-config`)
ainsi que les commandes `show ip ospf`, `show ip ospf interface`, `show ip ospf neighbor` et
`show ip ospf database`. Vérifiez depuis `m1` que vous ne joignez pas encore `m4`.

- router-id de `r2` (aucun n'est configuré : d'où vient cette valeur ?) : @@{rid_r2:[0-9.]+}@@
- coût OSPF de l'interface `eth1` de `r1` : @@{cost:[0-9]+}@@
- intervalle **Hello** en secondes : @@{hello:[0-9]+}@@  et intervalle **Dead** : @@{dead:[0-9]+}@@
- état de la relation entre `r1` et `r2` : @@{state:>Down|Init|2-Way|ExStart|Exchange|Loading|Full}@@
- adresse multicast de destination des paquets Hello (à observer avec `tcpdump`) :
  @@{mcast:>224.0.0.5|224.0.0.6|224.0.0.9|255.255.255.255}@@
  et numéro de protocole IP utilisé par OSPF : @@{proto:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.** Rien à configurer : `vtysh -c "show ip ospf neighbor"` et
`vtysh -c "show ip ospf interface eth1"` sur `r1`, `tcpdump -ni eth1 ip proto 89` pour les Hello.

- router-id de `r2` : **`{rid_r2}`**, la plus grande adresse IP de ses interfaces au démarrage
  de FRR (aucun `ospf router-id` dans sa configuration ; `r1` a `1.1.1.1`, configuré) ;
- coût de `eth1` de `r1` : **10** (référence 100 000 Mbit/s ÷ 10 000 Mbit/s annoncés par
  l'interface) ;
- Hello **10** s, Dead **40** s ;
- état **Full** : sur `core`, `r2` est DR (plus grand router-id) et `r1` BDR ;
- Hello envoyés à **224.0.0.5** (tous les routeurs OSPF ; `224.0.0.6` est l'adresse du DR et du
  BDR), protocole IP **89**.

`m1` ne joint pas `m4` : `r4` n'annonce encore rien, `r1` ne connaît que `net1`, `core`, `l14`
et `l24`.

Évaluation : `discovery_router_id_r2` (1 point : la réponse est comparée au router-id lu sur
`r2`), `discovery_default_cost` (1), `discovery_timers` (1), `discovery_protocol_number` (0,5 :
protocole 89), et, pour l'évaluation de l'enseignant seulement (choix dans une liste),
`discovery_neighbor_state` (1) et `discovery_multicast_address` (0,5 : adresse 224.0.0.5).
""").format(rid_r2=rid_a0_r2))),
            cheat_answers={"final": (q1_answers := {
                "rid_r2": str(rid_a0_r2),
                "cost": "10", "hello": "10", "dead": "40", "state": "Full",
                "mcast": "224.0.0.5", "proto": "89",
            }), "solve_part1": q1_answers},
        )
        element(1, "discovery_router_id_r2", 1, int(bool(rid['a0_r2']) and _norm(q1.get("rid_r2")) == rid['a0_r2']),
                tr("router-id de r2"))
        element(1, "discovery_default_cost", 1, int(_int(q1.get("cost")) == 10),
                tr("coût par défaut d'une interface"))
        element(1, "discovery_timers", 1, int(_int(q1.get("hello")) == 10 and _int(q1.get("dead")) == 40),
                tr("intervalles Hello et Dead par défaut"))
        element(1, "discovery_neighbor_state", 1, int(_norm(q1.get("state")) == "full"),
                tr("état de la relation r1–r2"), scope=CHOICE_SCOPE)
        element(1, "discovery_protocol_number", 0.5, 0.5 * int(_int(q1.get("proto")) == 89),
                tr("numéro de protocole d'OSPF"))
        element(1, "discovery_multicast_address", 0.5, 0.5 * int(_norm(q1.get("mcast")) == "224.0.0.5"),
                tr("adresse multicast d'OSPF"), scope=CHOICE_SCOPE)

        # =====================================================================
        # Part 2 — Area 0: r3 and r4 (site a0)
        # =====================================================================
        parts[2] = part(2, tr("Partie 2 — Aire 0 : configuration de r3 et r4"))
        self.question_dummy(
            section=self.section(0),
            title=in_site('a0', tr("Aire 0 : configuration de r3 et r4")),
            hash="2a2d6cc852a156d9",
            description=in_site('a0', tr("""
Configurez OSPF dans l'aire 0 sur les routeurs `r3` et `r4` :

- `r3` : router-id `3.3.3.3`, interface `eth0` (réseau `core` `{core}`) ;
- `r4` : router-id `4.4.4.4`, interfaces `eth0` (réseau `net4` `{net4}`), `eth1` (lien vers
  `r1`, `{l14}`) et `eth2` (lien vers `r2`, `{l24}`). L'interface `eth0` mène à un réseau
  d'hôtes sans routeur : déclarez-la **passive** (le réseau est annoncé mais aucun Hello n'y
  est envoyé).

Vérifiez que `r3` et `r4` ont bien des voisins en état `Full`, que `m1` et `m4` se joignent
(`ping`, `traceroute`) et observez la table de routage de `r3` (`ip route`, `show ip ospf route`).
""").format(core=d.nets.a0_core, net4=d.nets.a0_net4, l14=d.nets.a0_l14, l24=d.nets.a0_l24)
            + instructor(tr("""
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! r3
router ospf
 ospf router-id {rid_r3}
 network {core} area 0
!
! r4
router ospf
 ospf router-id {rid_r4}
 network {net4} area 0
 network {l14} area 0
 network {l24} area 0
interface eth0
 ip ospf passive
```

- `show ip ospf neighbor` sur `r3` : `r1` et `r2` en `Full` (le DR et le BDR de `core` ; `r3`,
  arrivé après l'élection, est `DROther`) ; sur `r4` : `r1` par `eth1` et `r2` par `eth2`.
- `show ip ospf interface eth0` sur `r4` affiche *No Hellos (Passive interface)*. L'ancienne
  forme `passive-interface eth0` (mode `router ospf`) donne le même résultat, avec l'avertissement
  *This command is deprecated, because it is not VRF-aware.*
- Le router-id est donné avant les `network` : défini après, il ne serait pris en compte
  qu'après `clear ip ospf process`.

Évaluation : `area0_r3_neighbors` (2 points : `r3` voit `r1` et `r2` en `Full`),
`area0_r4_neighbors` (2 : `r4` voit `r1` par `eth1` et `r2` par `eth2`), `area0_router_ids` (1),
`area0_r4_eth0_passive` (1 : `eth0` de `r4` est dans OSPF et passive), `area0_pings_m1_m4` (2 :
`ping` dans les deux sens).
""").format(core=d.nets.a0_core, net4=d.nets.a0_net4, l14=d.nets.a0_l14, l24=d.nets.a0_l24,
            rid_r3=router_id('a0_r3'), rid_r4=router_id('a0_r4')))),
        )
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Chemins de coût égal"),
            hash="4135f90aa442f3dc",
            description=in_site('a0', tr("""
Sur `r3`, combien la route vers le réseau `net4` (`{net4}`) possède-t-elle de prochains sauts
(*nexthop*) ? Expliquez-le à partir des coûts des chemins possibles : @@{{nexthops:[0-9]+}}@@
""").format(net4=d.nets.a0_net4)
            + instructor(tr("""
**Solution.** **2** prochains sauts : `ip route show {net4}` sur `r3` affiche deux `nexthop`,
`{r1_core}` (`r1`) et `{r2_core}` (`r2`). Les deux chemins ont le même coût, 30 : sortie de `r3`
par `core` (10), puis `r1` → `l14` (10) ou `r2` → `l24` (10), puis `r4` → `net4` (10). À coût
égal, OSPF installe tous les prochains sauts (ECMP).

Évaluation : `area0_ecmp_r3` (1 point).
""").format(net4=d.nets.a0_net4, r1_core=ip('a0_r1', 'core'), r2_core=ip('a0_r2', 'core')))),
            cheat_answers={"final": (q2_answers := {"nexthops": "2"}), "solve_part2": q2_answers},
        )
        r3_full = full_with('a0_r3', 'a0_r1') and full_with('a0_r3', 'a0_r2')
        r4_full = full_with('a0_r4', 'a0_r1', interface='eth1') and full_with('a0_r4', 'a0_r2', interface='eth2')
        element(2, "area0_r3_neighbors", 2, 2 * int(r3_full), tr("r3 est en état Full avec r1 et r2"))
        element(2, "area0_r4_neighbors", 2, 2 * int(r4_full), tr("r4 est en état Full avec r1 (eth1) et r2 (eth2)"))
        element(2, "area0_router_ids", 1,
                int(rid['a0_r3'] == router_id('a0_r3') and rid['a0_r4'] == router_id('a0_r4')),
                tr("router-id 3.3.3.3 et 4.4.4.4"))
        element(2, "area0_r4_eth0_passive", 1,
                int(bool(iface('a0_r4', 0).get('passive')) and iface('a0_r4', 0).get('area') is not None),
                tr("eth0 de r4 est annoncée dans OSPF et passive"))
        # Register every ping on the first pass: no short-circuit `and` around ping()/test() calls.
        pings_m1_m4 = all([ping('a0_m1', 'a0_m4'), ping('a0_m4', 'a0_m1')])
        element(2, "area0_pings_m1_m4", 2, 2 * int(pings_m1_m4), tr("m1 et m4 se joignent"))
        element(2, "area0_ecmp_r3", 1, int(_int(q2.get("nexthops")) == 2),
                tr("nombre de prochains sauts de r3 vers net4"))

        # =====================================================================
        # Part 3 — Costs (site co)
        # =====================================================================
        parts[3] = part(3, tr("Partie 3 — Coûts et choix des chemins"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Coûts et choix des chemins"),
            hash="1a0bdac8d7c60df2",
            description=in_site('co', tr("""
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0. Depuis `m4`, faites un
`traceroute` vers `m1` : le trafic passe par le lien direct `r4`–`r1`.

1. Fixez à **{cost}** le coût du lien `l14` **aux deux extrémités** (`ip ospf cost` sur `eth2`
   de `r1` et sur `eth1` de `r4`) de façon que le trafic entre `m1` et `m4` passe par `r2`
   **dans les deux sens**. Vérifiez avec `traceroute` et `ip route` sur `r1` et `r4`.
2. Sur les trois routeurs (`r1`, `r2` et `r4`), fixez la bande passante de référence à
   **{ref} Mbit/s** (`auto-cost reference-bandwidth`). Observez le nouveau coût des interfaces
   (`show ip ospf interface`) et vérifiez que le trafic `m1`–`m4` passe toujours par `r2`.
3. Sur `r4`, déclarez que l'interface `eth0` (réseau `net4`) est un lien à **1000 Mbit/s**
   (commande `bandwidth`, mode interface) et observez le coût calculé. Le chemin suivi entre
   `m1` et `m4` change-t-il ?
""").format(cost=d.cost_l14, ref=d.ref_bandwidth)
            + instructor(tr("""
**Solution.** Au départ `r4` joint `net1` par le lien direct `l14` : coût 20 (10 + 10), contre 30
par `r2`.

```
! étape 1 — r1
interface eth2
 ip ospf cost {cost}
! étape 1 — r4
interface eth1
 ip ospf cost {cost}
!
! étape 2 — r1, r2 et r4
router ospf
 auto-cost reference-bandwidth {ref}
!
! étape 3 — r4
interface eth0
 bandwidth 1000
```

1. Le coût est celui de l'interface de **sortie** : celui de `eth1` de `r4` détourne le sens
   `m4` → `m1`, celui de `eth2` de `r1` le sens retour. Le chemin direct coûte alors {cost} + 10,
   contre 30 par `r2` : `ip route` montre `net1` par `{r2_l24}` sur `r4` et `net4` par
   `{r2_core}` sur `r1`.
2. Une interface à 10 Gbit/s passe du coût 10 au coût **{auto_cost}** ({ref} ÷ 10 000) ; `l14`
   garde {cost} (un coût fixé l'emporte). Le trafic passe toujours par `r2` : 3 × {auto_cost}
   contre {cost} + {auto_cost}. La référence doit être la même sur tous les routeurs, mais FRR ne
   dit rien après `auto-cost reference-bandwidth` : il ne le rappelle (*Please ensure reference
   bandwidth is consistent across all routers*) qu'au retour à la valeur par défaut,
   `no auto-cost reference-bandwidth`.
3. `eth0` de `r4` prend le coût **{bw_cost}** ({ref} ÷ 1000) : `show ip ospf interface eth0`. Les
   deux chemins entre `m1` et `m4` se terminent par ce réseau : leurs coûts augmentent d'autant et
   le trafic passe toujours par `r2`.

Évaluation : `costs_l14_value` (1 point : coût {cost} lu aux deux extrémités),
`costs_path_r4_to_net1` et `costs_path_r1_to_net4` (1 chacun : la route du noyau n'a que `r2`
pour prochain saut), `costs_auto_cost_config` (2 : la référence dans la configuration des trois
routeurs ; 1 point si deux l'ont), `costs_auto_cost_effect` (1 : le coût de `eth0` de `r2` suit
la nouvelle référence), `costs_bandwidth_r4` (1 : `bandwidth 1000` dans la configuration de `r4`
et coût correspondant).
""").format(cost=d.cost_l14, ref=d.ref_bandwidth, r2_l24=ip('co_r2', 'l24'), r2_core=ip('co_r2', 'core'),
            auto_cost=expected_auto_cost(d.ref_bandwidth, 10000), bw_cost=expected_auto_cost(d.ref_bandwidth, 1000)))),
        )
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Vérification du chemin"),
            hash="87c5cb75805974a0",
            description=in_site('co', tr("""
Après l'étape 1, le trafic de `m4` vers `m1` passe-t-il par le lien direct `l14` ou par le
routeur `r2` ? @@{via:>l14|r2}@@
""")
            + instructor(tr("""
**Solution.** Par **`r2`** : `traceroute m1` depuis `m4` affiche `r4`, `r2-eth1`, `r1-eth1` puis
`m1` (chaque routeur répond avec l'adresse de l'interface par laquelle sa réponse repart vers `m4`).

Évaluation : `costs_via_r2` (1 point, évaluation de l'enseignant seulement).
"""))),
            cheat_answers={"final": (q3_answers := {"via": "co_r2"}), "solve_part3": q3_answers},
        )
        cost_ok = (iface('co_r1', 2).get('cost') == d.cost_l14 and iface('co_r4', 1).get('cost') == d.cost_l14)
        element(3, "costs_l14_value", 1, int(cost_ok),
                tr("coût {cost} sur les deux extrémités de l14").format(cost=d.cost_l14))
        via_r2_from_r4 = kernel_route_gateways(kroutes['co_r4'], d.nets.co_net1) == [str(ip('co_r2', 'l24'))]
        via_r2_from_r1 = kernel_route_gateways(kroutes['co_r1'], d.nets.co_net4) == [str(ip('co_r2', 'core'))]
        element(3, "costs_path_r4_to_net1", 1, int(via_r2_from_r4), tr("r4 route net1 uniquement via r2"))
        element(3, "costs_path_r1_to_net4", 1, int(via_r2_from_r1), tr("r1 route net4 uniquement via r2"))
        element(3, "costs_via_r2", 1, int(_norm(q3.get("via")) == "co_r2"),
                tr("chemin suivi après modification des coûts"), scope=CHOICE_SCOPE)
        co_routers = ('co_r1', 'co_r2', 'co_r4')
        nb_autocost = sum(ospf_conf(r).get('auto_cost_reference_bandwidth') == d.ref_bandwidth for r in co_routers)
        element(3, "costs_auto_cost_config", 2, 2 if nb_autocost == len(co_routers) else int(nb_autocost >= 2),
                tr("auto-cost reference-bandwidth {ref} sur r1, r2 et r4").format(ref=d.ref_bandwidth))
        r2_eth0 = iface('co_r2', 0)
        autocost_effect = (r2_eth0.get('bandwidth') is not None and r2_eth0.get('cost') is not None
                           and r2_eth0['cost'] == expected_auto_cost(d.ref_bandwidth, r2_eth0['bandwidth'])
                           and r2_eth0['cost'] != 10)
        element(3, "costs_auto_cost_effect", 1, int(autocost_effect),
                tr("le coût des interfaces suit la nouvelle référence (eth0 de r2)"))
        r4_eth0 = iface('co_r4', 0)
        ref_r4 = ospf_conf('co_r4').get('auto_cost_reference_bandwidth') or DEFAULT_REF_BANDWIDTH
        bandwidth_ok = (r4_eth0.get('bandwidth') == 1000 and if_conf('co_r4', 0).get('bandwidth') == 1000
                        and r4_eth0.get('cost') == expected_auto_cost(ref_r4, 1000))
        element(3, "costs_bandwidth_r4", 1, int(bandwidth_ok),
                tr("bandwidth 1000 sur eth0 de r4 et coût correspondant"))

        # =====================================================================
        # Part 4 — DR / BDR (site dr)
        # =====================================================================
        parts[4] = part(4, tr("Partie 4 — Élection du DR et du BDR"))
        self.question_dummy(
            section=self.section(0),
            title=in_site('dr', tr("Élection du DR et du BDR sur le réseau core")),
            hash="1d8762d766ff488d",
            description=in_site('dr', tr("""
Sur ce site, `r1`, `r2` et `r3` partagent le réseau `core` ({core}). Notez quel routeur est
**DR** et lequel est **BDR** (`show ip ospf interface` ou `show ip ospf neighbor`) et expliquez
ce résultat (regardez aussi la colonne `Pri`).

Faites en sorte que **`r3` soit le DR** et **`r1` le BDR**, et que `r2` ne puisse **jamais**
être élu (priorités 100, 50 et 0). L'élection n'étant pas préemptive, il faudra relancer
le processus OSPF (`clear ip ospf process`) sur les routeurs qui détiennent les rôles DR et BDR
une fois les priorités réglées (vérifiez lesquels : elles en ont peut-être déjà changé), puis
patienter jusqu'à une minute et demie.
""").format(core=d.nets.dr_core)
            + instructor(tr("""
**Solution.** Au départ `r2` est DR et `r1` BDR : à priorité égale (1), le plus grand router-id
l'emporte (`2.2.2.2` contre `1.1.1.1`), et `r3`, de priorité 0 (colonne `Pri` de
`show ip ospf neighbor`), ne peut être ni DR ni BDR.

```
! r3
interface eth0
 ip ospf priority 100
! r1
interface eth1
 ip ospf priority 50
! r2
interface eth0
 ip ospf priority 0
```

Passer `r2` à la priorité 0 le fait démissionner aussitôt : `r1`, le BDR, devient DR et `r3`
(priorité 100) devient BDR. Relever les priorités ne fait rien d'autre : l'élection n'est pas
préemptive. Il reste à relancer le processus de `r1`, devenu DR (mode privilégié de `vtysh`) :
`clear ip ospf process`. Ses adjacences tombent, `r3`, le BDR, prend le rôle de DR, et `r1`
revient avec la priorité 50 et devient BDR ; `r2` (priorité 0) ne peut plus être élu.
Vérification sur `r2` : `show ip ospf neighbor` affiche `r3` en `Full/DR` et `r1` en
`Full/Backup`, et `show ip ospf interface eth0` l'état `DROther`. (L'état `solve_part4` relance
`r1` et `r2` : le résultat est le même quel que soit l'ordre dans lequel les priorités ont été
prises en compte.)

Évaluation : `dr_r3` (2 points : le DR de `core`, vu de `r2`, est le router-id de `r3`), `bdr_r1`
(1 : le BDR est `r1`, compté seulement si `r3` est DR — `r1` est déjà BDR au départ),
`dr_priorities` (1 : priorités 100 / 50 / 0 et `r2` en `DROther`).
"""))),
        )
        core_view = iface('dr_r2', 0)  # r2 stays up during the re-election of r1/r3
        dr_ok = bool(rid['dr_r3']) and core_view.get('dr_id') == rid['dr_r3']
        # r1 is already BDR in the initial state (r2 DR by router-id): only meaningful once r3 is DR
        bdr_ok = dr_ok and bool(rid['dr_r1']) and core_view.get('bdr_id') == rid['dr_r1']
        prio_ok = (iface('dr_r3', 0).get('priority') == 100 and iface('dr_r1', 1).get('priority') == 50
                   and iface('dr_r2', 0).get('priority') == 0 and iface('dr_r2', 0).get('ospf_state') == 'DROther')
        element(4, "dr_r3", 2, 2 * int(dr_ok), tr("r3 est le DR du réseau core"))
        element(4, "bdr_r1", 1, int(bdr_ok), tr("r1 est le BDR du réseau core"))
        element(4, "dr_priorities", 1, int(prio_ok), tr("priorités 100 / 50 / 0 et r2 en DROther"))

        # =====================================================================
        # Part 5 — Area 2 and summarisation (site a2)
        # =====================================================================
        parts[5] = part(5, tr("Partie 5 — Aire 2 et agrégation de routes"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une seconde aire : l'aire 2"),
            hash="739775415387bdcd",
            description=in_site('a2', tr("""
Sur ce site, `r1` et `r4` forment l'aire 0 (`r1` porte le réseau d'hôtes `net1`). Les routeurs
`r6` et `r7` et l'interface `eth1` de `r4` forment l'**aire 2** :

- `r6` : router-id `6.6.6.6`, interfaces `eth0` (`{net6}`, passive), `eth1` (`{l46}`) et
  `eth2` (`{l67}`), toutes dans l'aire 2 ;
- `r7` : router-id `7.7.7.7`, interfaces `eth0` (`{net7}`, passive) et `eth1` (`{l67}`)
  dans l'aire 2 ;
- `r4` : ajoutez `eth1` (`{l46}`) dans l'aire 2 avec une commande `network … area 2` (`r4`
  emploie déjà des commandes `network` : FRR refuserait `ip ospf area 2`). `r4` devient un
  **ABR** (`show ip ospf`).

Vérifiez que `m6` et `m7` joignent `m1`, puis comparez `show ip ospf route` sur `r1` et sur `r7`
(routes `IA`).

**Agrégation** : les quatre réseaux de l'aire 2 sont contigus. Déterminez le plus petit
préfixe qui les contient tous et configurez sur l'ABR (`area 2 range PREFIXE`) l'agrégation
de l'aire 2 vers le backbone. Vérifiez sur `r1` que les quatre routes ont été remplacées par
une seule.
""").format(net6=d.nets.a2_net6, net7=d.nets.a2_net7, l46=d.nets.a2_l46, l67=d.nets.a2_l67)
            + instructor(tr("""
**Solution.**

```
! r6
router ospf
 ospf router-id {rid_r6}
 network {net6} area 2
 network {l46} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r7
router ospf
 ospf router-id {rid_r7}
 network {net7} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r4
router ospf
 network {l46} area 2
 area 2 range {range}
```

- `show ip ospf` sur `r4` : *This router is an ABR* ; `show ip ospf route` montre sur `r1` les
  réseaux de l'aire 2 en `N IA` et sur `r7` ceux de l'aire 0 en `N IA`.
- Agrégation : `{net6}`, `{net7}`, `{l46}` et `{l67}` tiennent tous dans **`{range}`**, le plus
  petit préfixe qui les contient (voir la question suivante). Après `area 2 range`, `r1` n'a plus
  qu'une route `{range}` au lieu de quatre (`ip route`, `show ip ospf route`).

Évaluation : `area2_abr_r4` (1 point : `eth1` de `r4` dans l'aire 2 et `r4` ABR),
`area2_neighbors` (1 : `r6` voit `r4` par `eth1` et `r7` par `eth2` en `Full`), `area2_router_ids`
(1), `area2_pings` (1 : `m1` → `m6`, `m1` → `m7`, `m7` → `m1`), `area2_range_r1` (1 : `r1` a une
route OSPF vers `{range}`), `area2_range_no_detail` (1 : et plus aucune des quatre routes
détaillées).
""").format(net6=d.nets.a2_net6, net7=d.nets.a2_net7, l46=d.nets.a2_l46, l67=d.nets.a2_l67,
            range=d.nets.a2_range, rid_r6=router_id('a2_r6'), rid_r7=router_id('a2_r7')))),
        )
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Préfixe agrégé de l'aire 2"),
            hash="e7f52f073f5f1d37",
            description=tr("Préfixe utilisé dans `area 2 range` : @@{range:[0-9./]+}@@")
            + in_site('a2', instructor(tr("""

**Solution.** **`{range}`**. Les deux réseaux d'hôtes `{net6}` et `{net7}` sont deux /24
consécutifs et les deux liens `{l46}` et `{l67}` sont des /30 du /24 suivant : il faut un /22
pour les couvrir tous (un /23 ne contient que les deux premiers /24).

Évaluation : `area2_summary_prefix` (1 point : la réponse désigne le réseau `{range}`).
""").format(range=d.nets.a2_range, net6=d.nets.a2_net6, net7=d.nets.a2_net7, l46=d.nets.a2_l46,
            l67=d.nets.a2_l67))),
            cheat_answers={"final": (q5_answers := {"range": str(d.nets.a2_range)}), "solve_part5": q5_answers},
        )
        abr_r4 = bool(info['a2_r4'].get('abr')) and iface('a2_r4', 1).get('area') == '0.0.0.2'
        element(5, "area2_abr_r4", 1, int(abr_r4), tr("eth1 de r4 est dans l'aire 2 et r4 est ABR"))
        area2_full = full_with('a2_r6', 'a2_r4', interface='eth1') and full_with('a2_r6', 'a2_r7', interface='eth2')
        element(5, "area2_neighbors", 1, int(area2_full), tr("r6 est en état Full avec r4 et r7"))
        element(5, "area2_router_ids", 1,
                int(rid['a2_r6'] == router_id('a2_r6') and rid['a2_r7'] == router_id('a2_r7')),
                tr("router-id 6.6.6.6 et 7.7.7.7"))
        pings_area2 = all([ping('a2_m1', 'a2_m6'), ping('a2_m1', 'a2_m7'), ping('a2_m7', 'a2_m1')])
        element(5, "area2_pings", 1, int(pings_area2), tr("m6 et m7 joignent m1"))
        element(5, "area2_summary_prefix", 1, int(_same_network(q5.get("range"), d.nets.a2_range)),
                tr("préfixe agrégé de l'aire 2"))
        range_r1 = has_ospf_route('a2_r1', d.nets.a2_range)
        element(5, "area2_range_r1", 1, int(range_r1),
                tr("r1 possède la route agrégée {range}").format(range=d.nets.a2_range))
        no_detail_on_r1 = range_r1 and not any(
            str(n) in kroutes['a2_r1'] for n in (d.nets.a2_net6, d.nets.a2_net7, d.nets.a2_l46, d.nets.a2_l67))
        element(5, "area2_range_no_detail", 1, int(no_detail_on_r1),
                tr("r1 ne voit plus les préfixes détaillés de l'aire 2 (suppose la route agrégée)"))

        # =====================================================================
        # Part 6 — External routes (site ex)
        # =====================================================================
        parts[6] = part(6, tr("Partie 6 — Routes externes (ASBR)"))
        self.question_dummy(
            section=self.section(0),
            title=in_site('ex', tr("Routes externes : r1 devient ASBR")),
            hash="b917c1541768dcce",
            description=in_site('ex', tr("""
`r1` possède deux routes **statiques** configurées dans FRR (`show running-config`,
`show ip route`) : une vers le réseau `{ext}` (le serveur `internet`, `{ext_host}`) et une
route par défaut, toutes deux via un routeur extérieur au domaine OSPF. Aucun autre routeur
ne connaît ces destinations (essayez `ping internet` depuis `m7`).

Sur `r1` (mode `router ospf`) :

1. redistribuez les routes statiques dans OSPF (`redistribute static`) ;
2. annoncez la route par défaut (`default-information originate`).

Observez sur `r7` la table `show ip ospf route` et `show ip route`, puis vérifiez que
`m7` joint `internet`.
""").format(ext=EXT_PUBLIC, ext_host=EXT_PUBLIC_HOST.ip)
            + instructor(tr("""
**Solution.**

```
! r1
router ospf
 redistribute static
 default-information originate
```

- `show ip ospf` sur `r1` : *This router is an ASBR*. Les deux routes statiques de `r1`
  (`ip route {ext} {isp}` et `ip route 0.0.0.0/0 {isp}` dans sa configuration) deviennent des
  LSA de type 5, inondés dans tout le domaine.
- Sur `r7`, `show ip ospf route` les range dans la table *external* : `N E2 {ext}` et
  `N E2 0.0.0.0/0` ; `show ip route` les marque `O` et `ip route` `proto ospf`.
- `ping internet` depuis `m7` passe : `r1` route `{ext}` vers l'extérieur, qui a une route
  retour par `r1`.

Évaluation : `external_asbr_r1` (1 point), `external_routes_r7` (2 : `r7` a `{ext}` et la route
par défaut en E2, installées dans le noyau par OSPF), `external_ping_internet` (1 : `m7` joint
`{ext_host}`).
""").format(ext=EXT_PUBLIC, ext_host=EXT_PUBLIC_HOST.ip, isp=d.ips.ex_isp.ip))),
        )
        q6 = self.question_form(
            section=self.section(1),
            title=tr("Type des routes externes"),
            hash="1ed2cf33f77784ba",
            description=in_site('ex', tr("""
Sur `r7`, de quel type est la route vers `{ext}` (`show ip ospf route` ; le tableau des types de
routes est dans l'onglet **Informations**, section @@ref:areas@@) ?
@@{{type:>O|O IA|O E1|O E2}}@@  et quelle est sa métrique ? @@{{metric:[0-9]+}}@@
""").format(ext=EXT_PUBLIC)
            + instructor(tr("""
**Solution.** **O E2**, métrique **20** : `show ip ospf route` sur `r7` affiche
`N E2 {ext} [coût/20]` (le coût jusqu'à l'ASBR, puis la métrique externe) et `show ip route`
`O>* {ext} [110/20]`. Une route redistribuée est de type 2 avec la métrique 20 par défaut : seule
la métrique externe compte, elle est donc la même sur tous les routeurs du domaine, quel que soit
leur éloignement de `r1`.

Évaluation : `external_route_metric` (0,5 point : métrique 20) et, pour l'évaluation de
l'enseignant seulement (choix dans une liste), `external_route_type` (0,5 : type O E2).
""").format(ext=EXT_PUBLIC))),
            cheat_answers={"final": (q6_answers := {"type": "O E2", "metric": "20"}), "solve_part6": q6_answers},
        )
        element(6, "external_asbr_r1", 1, int(bool(info['ex_r1'].get('asbr'))), tr("r1 est ASBR"))
        ext_r7 = oroutes['ex_r7'].get(str(EXT_PUBLIC)) or {}
        def_r7 = oroutes['ex_r7'].get('0.0.0.0/0') or {}
        ext_routes_r7 = (ext_r7.get('type') == 'E2' and has_ospf_route('ex_r7', EXT_PUBLIC)
                         and def_r7.get('type') == 'E2' and has_ospf_route('ex_r7', '0.0.0.0/0'))
        element(6, "external_routes_r7", 2, 2 * int(ext_routes_r7),
                tr("r7 reçoit {ext} et la route par défaut en routes E2").format(ext=EXT_PUBLIC))
        m7_pings_internet = ping('ex_m7', EXT_PUBLIC_HOST.ip)
        element(6, "external_ping_internet", 1, int(m7_pings_internet),
                tr("m7 joint internet ({ext_host})").format(ext_host=EXT_PUBLIC_HOST.ip))
        element(6, "external_route_metric", 0.5, 0.5 * int(_int(q6.get("metric")) == 20),
                tr("métrique de la route externe"))
        element(6, "external_route_type", 0.5, 0.5 * int(_norm(q6.get("type")) == "o e2"),
                tr("type de la route externe"), scope=CHOICE_SCOPE)

        # =====================================================================
        # Part 7 — Stub area (site st)
        # =====================================================================
        parts[7] = part(7, tr("Partie 7 — Aire stub (aire 1)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une aire stub : l'aire 1"),
            hash="3b28e96f0b34499f",
            description=in_site('st', tr("""
Sur ce site, `r1` et `r3` forment l'aire 0 et `r1` est un **ASBR** : il annonce une route vers
`{ext}` (le serveur `internet`) et une route par défaut. Le routeur `r5` (router-id `5.5.5.5`,
`eth0` = `{net5}` passive, `eth1` = `{l35}`) et l'interface `eth1` de `r3` forment l'**aire 1**.
Configurez-les, vérifiez que `m5` joint `m1` et `internet`, puis observez `show ip ospf route`
sur `r5` (routes `N IA` et `N E1`).

1. Transformez l'aire 1 en aire **stub** (`area 1 stub` sur `r3` **et** sur `r5` : que se
   passe-t-il si un seul des deux est configuré ?). Observez sur `r5` la disparition des
   routes externes et l'apparition d'une route par défaut inter-aire. Les LSA de type 5 reçus
   avant la conversion restent dans `show ip ospf database` de `r5` jusqu'à leur expiration :
   `clear ip ospf process` sur `r5` les fait disparaître (section @@ref:stub@@). `m5` doit
   toujours joindre `internet`.
2. *(bonus)* Transformez l'aire 1 en aire ***totally stubby*** (`area 1 stub no-summary` sur
   l'ABR uniquement), puis lancez `clear ip ospf process` sur `r3` : les résumés qu'il avait
   déjà envoyés resteraient sinon dans l'aire. Observez la table de routage de `r5`.
""").format(net5=d.nets.st_net5, l35=d.nets.st_l35, ext=EXT_PUBLIC)
            + instructor(tr("""
**Solution.**

```
! r5
router ospf
 ospf router-id {rid_r5}
 network {net5} area 1
 network {l35} area 1
 area 1 stub
interface eth0
 ip ospf passive
!
! r3
router ospf
 network {l35} area 1
 area 1 stub no-summary
```

(`area 1 stub` sur `r3` pour l'étape 1, `area 1 stub no-summary` pour le bonus.)

- Avant `stub`, `r5` voit les réseaux de l'aire 0 en `N IA` et les deux routes externes de `r1`
  en `N E1` (`r1` les redistribue avec `metric-type 1`).
- `area 1 stub` d'un seul côté : le drapeau *stub* des Hello diffère, chaque routeur ignore les
  Hello de l'autre et l'adjacence tombe (au plus tard à l'expiration de l'intervalle Dead,
  40 s) ; elle revient quand les deux sont configurés.
- Aire stub : les `N E1` disparaissent de `r5`, remplacées par une route par défaut inter-aire
  (`N IA 0.0.0.0/0`, par `{r3_l35}`). Les deux LSA de type 5 restent dans `show ip ospf database`
  de `r5` (section *AS External Link States*, leur âge continue de croître) sans plus donner de
  route, jusqu'à `clear ip ospf process` sur `r5`. `m5` joint toujours `internet`, par la route
  par défaut.
- *Totally stubby* : après `clear ip ospf process` sur `r3`, il ne reste sur `r5` que ses deux
  réseaux et la route par défaut. Sans ce `clear`, les résumés de type 3 que `r3` avait envoyés
  restent dans l'aire et `r5` garde leurs routes.

Évaluation : `stub_r5_neighbor` (1 point : `r5`, router-id `{rid_r5}`, voit `r3` en `Full` et
`r3` est ABR), `stub_ping_m5` (1 : `m5` joint `m1`), `stub_configuration` (1 : aire 1 stub sur
`r3` et `r5`), `stub_default_route` (1 : route par défaut inter-aire de `r5` par `r3`),
`stub_no_external_route` (1 : `{ext}` connu de `r3`, `r5` en `Full` avec `r3` mais sans aucune
route externe, ni dans `show ip ospf route` ni dans le noyau ; les LSA de type 5 restés dans sa
base ne comptent pas), `stub_no_summary` (bonus, 1 : `no-summary` sur `r3`, plus de route vers
`net1` sur `r5`, `m5` joint `internet`).
""").format(net5=d.nets.st_net5, l35=d.nets.st_l35, rid_r5=router_id('st_r5'),
            r3_l35=ip('st_r3', 'l35'), ext=EXT_PUBLIC))),
        )
        r5_full = full_with('st_r5', 'st_r3', interface='eth1')
        stub_r5_ok = r5_full and rid['st_r5'] == router_id('st_r5') and bool(info['st_r3'].get('abr'))
        element(7, "stub_r5_neighbor", 1, int(stub_r5_ok), tr("r5 (5.5.5.5) est en état Full avec r3, qui est ABR"))
        m5_pings_m1 = ping('st_m5', 'st_m1')
        element(7, "stub_ping_m5", 1, int(m5_pings_m1), tr("m5 joint m1"))
        area1_r3 = (info['st_r3'].get('areas') or {}).get('0.0.0.1') or {}
        area1_r5 = (info['st_r5'].get('areas') or {}).get('0.0.0.1') or {}
        stub_conf = area1_r3.get('type') == 'stub' and area1_r5.get('type') == 'stub'
        element(7, "stub_configuration", 1, int(stub_conf), tr("l'aire 1 est stub sur r3 et sur r5"))
        def_r5 = oroutes['st_r5'].get('0.0.0.0/0') or {}
        default_ia = (def_r5.get('type') == 'IA'
                      and str(ip('st_r3', 'l35')) in [gw for gw, _i in def_r5.get('nexthops', [])])
        element(7, "stub_default_route", 1, int(default_ia), tr("r5 reçoit une route par défaut inter-aire de r3"))
        # FRR keeps the type 5 LSAs received before the area became stub in the database of r5
        # (unused, until they age out or the process restarts): read the routes, not the database.
        ext_seen_by_r3 = str(EXT_PUBLIC) in oroutes['st_r3']
        external_on_r5 = any(entry.get('type') in ('E1', 'E2') for entry in oroutes['st_r5'].values())
        no_ext_r5 = (r5_full and ext_seen_by_r3 and not external_on_r5
                     and str(EXT_PUBLIC) not in kroutes['st_r5'])
        element(7, "stub_no_external_route", 1, int(no_ext_r5),
                tr("r5 n'a aucune route externe (ni dans OSPF ni dans le noyau)"))
        m5_pings_internet = ping('st_m5', EXT_PUBLIC_HOST.ip)
        totally_stubby = (stub_conf and bool(area1_r3.get('no_summary')) and default_ia
                          and str(d.nets.st_net1) not in oroutes['st_r5'] and m5_pings_internet)
        element(7, "stub_no_summary", 1, int(totally_stubby),
                tr("bonus : aire 1 totally stubby (plus de routes inter-aires sur r5, internet joignable)"),
                bonus=True)

        # =====================================================================
        # Part 8 — Authentication (site au)
        # =====================================================================
        parts[8] = part(8, tr("Partie 8 — Authentification MD5"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Authentification des échanges OSPF"),
            hash="f39c181ca09b8416",
            description=in_site('au', tr("""
Sans authentification, n'importe quelle machine branchée sur un lien peut injecter des LSA.
Sur ce site, `r1` et `r4` sont voisins par le lien `l14` (`eth0` de chacun). Protégez-le par une
authentification **MD5** (mode interface) :

```
ip ospf authentication message-digest
ip ospf message-digest-key 1 md5 {key}
```

Configurez d'abord une seule extrémité et observez `show ip ospf neighbor` pendant une minute ;
pour en voir la cause dans le journal `/var/log/frr/frr.log`, activez `debug ospf packet hello`
(mode privilégié de `vtysh`). Configurez ensuite l'autre extrémité et vérifiez que l'adjacence
est de nouveau `Full`.
""").format(key=d.md5_key)
            + instructor(tr("""
**Solution.**

```
! r1 et r4
interface eth0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 {key}
```

- Une seule extrémité configurée : chaque routeur rejette les paquets de l'autre (type
  d'authentification différent) ; le voisin disparaît de `show ip ospf neighbor` à l'expiration
  de l'intervalle Dead (40 s). Rien n'est écrit dans le journal, sauf avec
  `debug ospf packet hello` : une ligne par Hello rejeté, `auth-type mismatch, local Null, rcvd
  Cryptographic` sur le routeur non configuré, `local Cryptographic, rcvd Null` sur l'autre.
- Les deux extrémités configurées : l'adjacence remonte jusqu'à `Full` ;
  `show ip ospf interface eth0` sur `r4` affiche *Cryptographic authentication enabled* et
  *Algorithm:MD5*.

Évaluation : `auth_configuration` (2 points, 1 par extrémité : mode `message-digest` sur
l'interface, ou sur toute l'aire 0, et clé numéro 1 égale à `{key}`), `auth_adjacency` (1 :
l'adjacence `r1`–`r4` est `Full` et l'une des extrémités au moins est configurée).
""").format(key=d.md5_key))),
        )

        def md5_ok(r: str, n: int) -> bool:
            ic = if_conf(r, n)
            area0 = (ospf_conf(r).get('areas') or {}).get('0.0.0.0') or {}
            auth = ic.get('authentication') == 'message-digest' or area0.get('authentication') == 'message-digest'
            return auth and (ic.get('message_digest_keys') or {}).get(1) == d.md5_key

        auth_r1, auth_r4 = md5_ok('au_r1', 0), md5_ok('au_r4', 0)
        element(8, "auth_configuration", 2, int(auth_r1) + int(auth_r4),
                tr("authentification MD5 (clé 1) sur eth0 de r1 et eth0 de r4"))
        auth_adj = (auth_r1 or auth_r4) and full_with('au_r4', 'au_r1', interface='eth0')
        element(8, "auth_adjacency", 1, int(auth_adj),
                tr("l'adjacence r1–r4 sur l14 est Full avec l'authentification"))

        # =====================================================================
        # Part 9 — Timers and convergence (site ti)
        # =====================================================================
        parts[9] = part(9, tr("Partie 9 — Temporisateurs et convergence"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Temporisateurs et temps de convergence"),
            hash="311d80c9d7e76578",
            description=in_site('ti', tr("""
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0 ; le coût du lien direct `l14`
vaut {l14_cost} aux deux extrémités, si bien que le trafic entre `m1` et `m4` passe par `r2`.

Sur le lien `l24` (`eth1` de `r2`, `eth2` de `r4`), réglez l'intervalle **Hello** à
**{hello} s** et l'intervalle **Dead** à **{dead} s** (`ip ospf hello-interval`,
`ip ospf dead-interval`, mode interface). Configurez d'abord une seule extrémité et observez
`show ip ospf neighbor` sur `r2` et sur `r4` pendant une minute : que devient l'adjacence ?
Terminez la configuration et vérifiez qu'elle est de nouveau `Full`.

Mesurez ensuite le temps de convergence en lançant `ping m1` depuis `m4` et en provoquant deux
pannes différentes du lien `l24` sur `r4` :

- coupure franche : `ip link set eth2 down` (puis `ip link set eth2 up` pour rétablir) ;
- panne silencieuse : l'interface reste active mais plus rien ne sort de `r4` par `eth2` :
  `tc qdisc add dev eth2 root netem loss 100%` (puis `tc qdisc del dev eth2 root` pour
  rétablir). Observez `show ip ospf neighbor` sur `r2` et sur `r4` pendant la panne.
""").format(hello=d.hello_l24, dead=4 * d.hello_l24, l14_cost=TI_L14_COST)
            + instructor(tr("""
**Solution.**

```
! r2
interface eth1
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
! r4
interface eth2
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
```

- Une seule extrémité configurée : les intervalles annoncés dans les Hello diffèrent et chaque
  routeur ignore ceux de l'autre, en l'écrivant dans `/var/log/frr/frr.log` à chaque Hello
  rejeté ; si `r2` a été configuré le premier, `r4` écrit
  `Packet 2.2.2.2 [Hello:RECV]: RouterDeadInterval mismatch on eth2:{r4_l24} (expected 40, but received {dead}).`
  L'adjacence reste pourtant `Full` jusqu'à 40 s : chaque routeur attend, depuis le dernier
  Hello accepté, l'intervalle Dead qui était alors en vigueur (40 s), y compris celui qui a déjà
  le nouveau ({dead} s). Elle tombe alors des deux côtés et le trafic `m1`–`m4` repasse par
  `l14` malgré son coût ; configurer l'autre extrémité avant ces 40 s évite la coupure. Les deux
  extrémités configurées : adjacence `Full`, `show ip ospf interface eth2` sur `r4` affiche
  `Hello {hello}s, Dead {dead}s`.
- Coupure franche (`ip link set eth2 down` sur `r4`) : `r4` le sait aussitôt, inonde un nouveau
  LSA par `l14` et tous les routeurs recalculent : le `ping` ne perd rien, ou un écho tout au
  plus, et passe désormais par `l14`.
- Panne silencieuse (`netem loss 100%` sur `eth2` de `r4`) : l'interface reste active et `r4`
  continue d'envoyer par `eth2` le trafic de `m4`, qui est perdu ; au bout de quelques secondes,
  `ping` affiche aussi des lignes `From r4 … Destination Host Unreachable` : les requêtes ARP de
  `r4` vers `r2` sortent elles aussi par `eth2` et restent sans réponse. Rien ne signale la
  panne : `r2`,
  qui ne reçoit plus les Hello de `r4`, ne le déclare mort qu'à l'expiration de l'intervalle Dead
  (`show ip ospf neighbor` sur `r2` : le *Dead Time* de `r4` descend jusqu'à zéro). Ses propres
  Hello, qui arrivent toujours à `r4`, ne citent alors plus `r4`, qui abandonne l'adjacence à son
  tour et recalcule ses routes : le `ping` reprend par `l14` au bout d'environ {dead} s. Une fois
  le `netem` retiré, l'adjacence se reforme en quelques secondes.

Évaluation : `timers_values` (1 point : Hello {hello} s et Dead {dead} s lus aux deux
extrémités de `l24`), `timers_adjacency` (1 : l'adjacence `r2`–`r4` est `Full` et l'une des
extrémités au moins a les nouveaux temporisateurs).
""").format(hello=d.hello_l24, dead=4 * d.hello_l24, r4_l24=ip('ti_r4', 'l24')))),
        )
        q9 = self.question_form(
            section=self.section(1),
            title=tr("Temps de convergence observés"),
            hash="dcc4543b2b921412",
            description=in_site('ti', tr("""
Temps avant que `m4` ne joigne de nouveau `m1` après la coupure franche :
@@{link_down:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@

et après la panne silencieuse :
@@{silent:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@
""")
            + instructor(tr("""
**Solution.** Coupure franche : **moins de 5 s** (la panne est connue immédiatement). Panne
silencieuse : **environ l'intervalle Dead** ({dead} s ici) : rien ne signale la panne, il faut que
`r2` reste {dead} s sans Hello de `r4` pour que l'adjacence tombe et que les routes changent.

Évaluation : `convergence_link_down` et `convergence_silent_failure` (1 point chacune,
évaluation de l'enseignant seulement).
""").format(dead=4 * d.hello_l24))),
            cheat_answers={"final": (q9_answers := {"link_down": "moins de 5 s",
                                                    "silent": "environ l'intervalle Dead"}),
                           "solve_part9": q9_answers},
        )
        h, dd = d.hello_l24, 4 * d.hello_l24
        timers_r2 = iface('ti_r2', 1).get('hello_interval') == h and iface('ti_r2', 1).get('dead_interval') == dd
        timers_r4 = iface('ti_r4', 2).get('hello_interval') == h and iface('ti_r4', 2).get('dead_interval') == dd
        element(9, "timers_values", 1, int(timers_r2 and timers_r4),
                tr("Hello {hello} s / Dead {dead} s sur les deux extrémités de l24").format(hello=h, dead=dd))
        timers_adj = (timers_r2 or timers_r4) and full_with('ti_r4', 'ti_r2', interface='eth2')
        element(9, "timers_adjacency", 1, int(timers_adj),
                tr("l'adjacence r2–r4 sur l24 est Full avec les nouveaux temporisateurs"))
        element(9, "convergence_link_down", 1, int(_norm(q9.get("link_down")) == "moins de 5 s"),
                tr("convergence après une coupure franche"), scope=CHOICE_SCOPE)
        element(9, "convergence_silent_failure", 1, int(_norm(q9.get("silent")) == "environ l'intervalle dead"),
                tr("convergence après une panne silencieuse"), scope=CHOICE_SCOPE)


# Grade part keys (archive keys, never translated).
PART_KEYS = {n: f"part{n}" for n in range(1, 10)}


_TRANSLATIONS = {'en': {
    "OSPF : routage dynamique": "OSPF: dynamic routing",
    "Partie 1 : rien à configurer, les réponses du formulaire": "Part 1: nothing to configure, the answers of the form",
    "Partie 2 : r3 et r4 du site a0 dans l'aire 0": "Part 2: r3 and r4 of the site a0 in area 0",
    "Partie 3 : coûts du site co": "Part 3: costs of the site co",
    "Partie 4 : r3 DR et r1 BDR du site dr": "Part 4: r3 DR and r1 BDR of the site dr",
    "Partie 5 : aire 2 et agrégation du site a2": "Part 5: area 2 and summarisation of the site a2",
    "Partie 6 : r1 du site ex devient ASBR": "Part 6: r1 of the site ex becomes ASBR",
    "Partie 7 : aire 1 totally stubby du site st (bonus compris)": "Part 7: area 1 of the site st totally stubby (bonus included)",
    "Partie 8 : MD5 sur le lien l14 du site au": "Part 8: MD5 on the link l14 of the site au",
    "Partie 9 : temporisateurs de l24 du site ti": "Part 9: timers of l24 of the site ti",
    "Solution de toutes les parties, bonus compris": "Solution of every part, bonus included",
    """
**Sommaire**
""": """
**Contents**
""",
    "Principe d'OSPF": "OSPF principles",
    """
**OSPF** (*Open Shortest Path First* ; RFC 2328 pour la version 2, celle d'IPv4) est un protocole
de routage **dynamique** : les routeurs s'échangent la description du réseau, calculent eux-mêmes
leurs tables de routage et les recalculent quand un lien apparaît ou disparaît. C'est un protocole
**intérieur** (IGP), utilisé au sein d'un même domaine administratif, et un protocole à **état de
liens** (*link state*) :

- chaque routeur découvre ses **voisins** grâce à des paquets **Hello** envoyés périodiquement
  en multicast (`224.0.0.5`) ; OSPF est transporté directement dans IP (protocole numéro 89),
  sans TCP ni UDP ;
- chaque routeur décrit ses liens dans des **LSA** (*Link State Advertisements*) qui sont
  **inondés** (*flooding*) à tous les routeurs de l'aire ;
- tous les routeurs d'une aire possèdent donc la même **base de données** (LSDB) et calculent
  chacun, avec l'algorithme de **Dijkstra** (SPF), l'arbre des plus courts chemins vers toutes
  les destinations ;
- les meilleures routes sont installées dans la table de routage du noyau (`ip route`, où
  elles apparaissent avec `proto ospf` ; leur distance administrative est 110).

### @@sec:cost@@ Le coût des chemins

Le **coût** d'un chemin est la somme des coûts des interfaces *de sortie* traversées : il se
règle donc séparément dans chaque sens. Par défaut FRR calcule le coût d'une interface par
`coût = bande_passante_de_référence / bande_passante_de_l'interface` (arrondi, minimum 1). La
référence vaut 100 000 Mbit/s et une interface virtuelle d'un conteneur annonce 10 000 Mbit/s : le
coût par défaut y est donc **10**. On peut :

- fixer le coût d'une interface : `ip ospf cost N` (mode `interface ethX`) ; il l'emporte sur
  le coût calculé ;
- changer la référence : `auto-cost reference-bandwidth N` (mode `router ospf`, N en Mbit/s),
  à faire sur **tous** les routeurs du domaine pour que les coûts restent comparables ;
- déclarer la bande passante d'une interface : `bandwidth N` (mode `interface`, N en Mbit/s).

Lorsque plusieurs chemins ont le même coût, OSPF installe **tous** les prochains sauts
(*ECMP*, *Equal-Cost Multi-Path*) : la route apparaît avec plusieurs `nexthop` dans `ip route`.
""": """
**OSPF** (*Open Shortest Path First*; RFC 2328 for version 2, the IPv4 one) is a **dynamic**
routing protocol: the routers exchange the description of the network, compute their routing
tables themselves and recompute them when a link appears or disappears. It is an **interior**
protocol (IGP), used within a single administrative domain, and a **link state** protocol:

- each router discovers its **neighbours** thanks to **Hello** packets sent periodically by
  multicast (`224.0.0.5`); OSPF is carried directly in IP (protocol number 89), without TCP or
  UDP;
- each router describes its links in **LSAs** (*Link State Advertisements*), which are
  **flooded** to all the routers of the area;
- all the routers of an area therefore hold the same **database** (LSDB), and each of them
  computes, with **Dijkstra**'s algorithm (SPF), the tree of the shortest paths to all the
  destinations;
- the best routes are installed in the kernel routing table (`ip route`, where they appear with
  `proto ospf`; their administrative distance is 110).

### @@sec:cost@@ The cost of a path

The **cost** of a path is the sum of the costs of the *outgoing* interfaces crossed: it is
therefore set separately in each direction. By default FRR computes the cost of an interface as
`cost = reference_bandwidth / interface_bandwidth` (rounded, minimum 1). The reference is
100,000 Mbit/s and a virtual interface of a container announces 10,000 Mbit/s: the default cost
there is therefore **10**. You can:

- set the cost of an interface: `ip ospf cost N` (`interface ethX` mode); it overrides the
  computed cost;
- change the reference: `auto-cost reference-bandwidth N` (`router ospf` mode, N in Mbit/s),
  to be done on **all** the routers of the domain so that the costs remain comparable;
- declare the bandwidth of an interface: `bandwidth N` (`interface` mode, N in Mbit/s).

When several paths have the same cost, OSPF installs **all** the next hops
(*ECMP*, *Equal-Cost Multi-Path*): the route appears with several `nexthop` in `ip route`.
""",
    "Voisinage et adjacences": "Neighbours and adjacencies",
    """
Deux routeurs deviennent voisins si leurs Hello sont compatibles : même **aire**, même
**intervalle Hello**, même **intervalle Dead**, même type d'aire (stub ou non), même
authentification, même préfixe sur le lien. La relation passe par les états `Down`,
`Init` (j'entends le voisin), `2-Way` (il m'entend aussi), `ExStart`, `Exchange`, `Loading`
(échange des bases) et enfin **`Full`** (bases synchronisées).

### @@sec:dr@@ DR et BDR

Sur un réseau à diffusion (Ethernet) les routeurs élisent un **DR** (*Designated Router*)
et un **BDR** (*Backup DR*) ; les autres routeurs (`DROther`) ne forment une adjacence
complète qu'avec le DR et le BDR (ils restent en `2-Way` entre eux), ce qui limite le nombre
d'adjacences et le trafic d'inondation. Le DR décrit le réseau dans un LSA de type 2 ; les
`DROther` lui écrivent à l'adresse `224.0.0.6`. L'élection se fait sur la **priorité**
(`ip ospf priority N` en mode interface, 1 par défaut, 0 = jamais DR ni BDR) puis, à priorité
égale, sur le **router-id** le plus grand. Elle **n'est pas préemptive** : un routeur qui arrive
avec une meilleure priorité ne détrône pas le DR en place ; il faut relancer le processus
(`clear ip ospf process`) sur les routeurs qui tiennent les rôles pour provoquer une nouvelle
élection. Seule exception : un DR dont la priorité passe à 0 démissionne aussitôt, le BDR prend
sa place et un nouveau BDR est élu. Un routeur qui démarre attend la durée de l'intervalle Dead
(*Wait timer*) avant de se déclarer DR ou BDR.

### @@sec:router-id@@ Le router-id

Le **router-id** identifie le routeur dans la base de données ; il s'écrit comme une adresse
IPv4 mais n'en est pas une. S'il n'est pas configuré (`ospf router-id A.B.C.D`, mode
`router ospf`), FRR prend la plus grande adresse IP des interfaces du routeur au démarrage. Si
des adjacences sont déjà établies, un changement de router-id n'est appliqué qu'après
`clear ip ospf process` : mieux vaut le fixer avant les commandes `network`.
""": """
Two routers become neighbours if their Hellos are compatible: same **area**, same **Hello
interval**, same **Dead interval**, same area type (stub or not), same
authentication, same prefix on the link. The relationship goes through the states `Down`,
`Init` (I hear the neighbour), `2-Way` (it hears me too), `ExStart`, `Exchange`, `Loading`
(exchange of the databases) and finally **`Full`** (databases synchronised).

### @@sec:dr@@ DR and BDR

On a broadcast network (Ethernet) the routers elect a **DR** (*Designated Router*) and a **BDR**
(*Backup DR*); the other routers (`DROther`) form a full adjacency only with the DR and the BDR
(they stay in `2-Way` with each other), which limits the number of adjacencies and the flooding
traffic. The DR describes the network in a type 2 LSA; the `DROther` routers write to it at the
address `224.0.0.6`. The election is based on the **priority** (`ip ospf priority N` in
interface mode, 1 by default, 0 = never DR nor BDR) then, at equal priority, on the highest
**router-id**. It is **not preemptive**: a router that arrives with a better priority does not
dethrone the DR in place; the process must be restarted (`clear ip ospf process`) on the routers
that hold the roles to trigger a new election. The only exception: a DR whose priority drops to 0
resigns at once; the BDR takes its place and a new BDR is elected. A router that starts waits for the length of the
Dead interval (*Wait timer*) before declaring itself DR or BDR.

### @@sec:router-id@@ The router-id

The **router-id** identifies the router in the database; it is written like an IPv4 address but
is not one. If it is not configured (`ospf router-id A.B.C.D`, `router ospf` mode), FRR takes
the highest IP address of the router's interfaces at start-up. If adjacencies are already
established, a change of router-id is only applied after `clear ip ospf process`: it is better
to set it before the `network` commands.
""",
    "Authentification": "Authentication",
    """
Sans authentification, n'importe quelle machine branchée sur un lien peut se faire passer pour
un routeur et injecter des LSA. OSPFv2 prévoit trois modes : aucun (par défaut), mot de passe
en clair, et **MD5** : chaque paquet porte un condensat calculé avec une clé partagée (les
paquets sont signés, pas chiffrés). En mode interface :

```
ip ospf authentication message-digest          # mode MD5 sur cette interface
ip ospf message-digest-key 1 md5 SECRET        # clé numéro 1 (16 caractères au plus)
```

Le numéro de clé et la clé doivent être les mêmes aux deux extrémités ; `area N authentication
message-digest` (mode `router ospf`) active le mode MD5 sur toutes les interfaces d'une aire,
les clés restant à définir par interface. Un paquet mal authentifié est ignoré sans rien écrire
dans le journal : l'adjacence tombe à l'expiration de l'intervalle Dead. Pour en voir la cause,
`debug ospf packet hello` (mode privilégié de `vtysh`) écrit dans le journal une ligne par Hello
rejeté (`auth-type mismatch, local Null, rcvd Cryptographic`) ; `no debug ospf packet hello`
l'arrête. MD5 est aujourd'hui considéré comme faible ; la RFC 5709 le remplace par HMAC-SHA.
""": """
Without authentication, any machine plugged into a link can pose as a router and inject LSAs.
OSPFv2 provides three modes: none (the default), clear-text password, and **MD5**: each packet
carries a digest computed with a shared key (the packets are signed, not encrypted). In
interface mode:

```
ip ospf authentication message-digest          # MD5 mode on this interface
ip ospf message-digest-key 1 md5 SECRET        # key number 1 (16 characters at most)
```

The key number and the key must be the same at both ends; `area N authentication
message-digest` (`router ospf` mode) enables MD5 mode on all the interfaces of an area, the keys
still having to be defined per interface. A badly authenticated packet is ignored without anything
being written to the log: the adjacency drops when the Dead interval expires. To see the cause,
`debug ospf packet hello` (privileged mode of `vtysh`) writes one line per rejected Hello to the
log (`auth-type mismatch, local Null, rcvd Cryptographic`); `no debug ospf packet hello` stops it.
MD5 is now considered weak; RFC 5709 replaces it with HMAC-SHA.
""",
    "Temporisateurs et convergence": "Timers and convergence",
    """
Un routeur envoie un Hello sur chaque interface toutes les **10 s** (*intervalle Hello*) et
déclare un voisin mort s'il n'en a rien reçu pendant **40 s** (*intervalle Dead*, quatre Hello
par défaut). Ils se règlent par interface (`ip ospf hello-interval N`, `ip ospf dead-interval N`)
et doivent être **identiques aux deux extrémités** : sinon chaque routeur ignore les Hello de
l'autre, en l'écrivant dans `frr.log` à chaque Hello rejeté (par exemple
`RouterDeadInterval mismatch on eth1:… (expected 40, but received 24)`). L'adjacence ne tombe
pourtant qu'à l'expiration de l'intervalle Dead en vigueur au dernier Hello accepté : en partant
des valeurs par défaut, au bout de 40 s, même du côté qui vient de passer à un intervalle plus
court.

Le temps de **convergence** après une panne dépend de la façon dont elle est détectée :

- **coupure franche** (l'interface passe à l'état *down*) : le routeur le sait immédiatement,
  inonde un nouveau LSA et tous recalculent leurs routes — une à deux secondes ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : switch
  intermédiaire, filtre, processus bloqué) : seule l'absence de Hello la révèle, au bout de
  l'intervalle Dead.

Réduire les temporisateurs accélère la détection au prix de plus de trafic et de fausses
alertes sur un lien chargé ; les réseaux qui visent une détection en moins d'une seconde
utilisent BFD (*Bidirectional Forwarding Detection*).
""": """
A router sends a Hello on each interface every **10 s** (*Hello interval*) and declares a
neighbour dead if it has received nothing from it for **40 s** (*Dead interval*, four Hellos by
default). They are set per interface (`ip ospf hello-interval N`, `ip ospf dead-interval N`)
and must be **identical at both ends**: otherwise each router ignores the other's Hellos,
writing it to `frr.log` for every rejected Hello (for instance
`RouterDeadInterval mismatch on eth1:… (expected 40, but received 24)`). The adjacency still
only drops when the Dead interval in force at the last accepted Hello expires: starting from the
default values, after 40 s, even on the side that has just moved to a shorter interval.

The **convergence** time after a failure depends on how it is detected:

- **clean cut** (the interface goes *down*): the router knows it immediately, floods a new LSA
  and all the routers recompute their routes — one to two seconds;
- **silent failure** (the interface stays *up* but the neighbour no longer answers: switch in
  between, filter, blocked process): only the absence of Hellos reveals it, after the Dead
  interval.

Lowering the timers speeds up detection at the cost of more traffic and of false alarms on a
loaded link; networks that aim at a detection in less than a second use BFD (*Bidirectional
Forwarding Detection*).
""",
    "Aires et types de routes": "Areas and route types",
    """
Pour limiter la taille des bases de données et le nombre de calculs SPF, un domaine OSPF
est découpé en **aires**. L'aire **0** (`0.0.0.0`) est le **backbone** ; toute autre aire
doit lui être directement rattachée par au moins un **ABR** (*Area Border Router*), qui
possède des interfaces dans les deux aires et **résume** les réseaux d'une aire vers l'autre.
Une interface appartient à une seule aire (`network PREFIXE area N` en mode `router ospf`, ou
`ip ospf area N` en mode interface) ; les deux extrémités d'un lien sont dans la même aire. Un
routeur emploie l'une ou l'autre forme, pas les deux : tant qu'il reste des commandes `network`,
FRR refuse `ip ospf area` (*Please remove all network commands first.*).

| LSA | nom | émis par | portée |
|-----|-----|----------|--------|
| type 1 | *Router* | chaque routeur : ses liens et leurs coûts | son aire |
| type 2 | *Network* | le DR d'un réseau à diffusion : les routeurs du réseau | son aire |
| type 3 | *Summary* | un ABR : un préfixe d'une autre aire | une aire |
| type 4 | *ASBR Summary* | un ABR : où se trouve un ASBR d'une autre aire | une aire |
| type 5 | *AS External* | un ASBR : un préfixe extérieur au domaine | tout le domaine, hors aires stub |

Les routes calculées se classent en quatre types, par ordre de préférence :

| type | `show ip ospf route` (FRR) | notation usuelle | signification |
|------|----------------------------|------------------|---------------|
| intra-aire | `N` | `O` | réseau de l'une des aires du routeur |
| inter-aire | `N IA` | `O IA` | réseau d'une autre aire, résumé par un ABR |
| externe de type 1 | `N E1` | `O E1` | métrique = coût externe + coût interne jusqu'à l'ASBR |
| externe de type 2 | `N E2` | `O E2` | métrique = coût externe seul, quel que soit l'éloignement de l'ASBR |

`show ip route` (la table de zebra) marque toutes ces routes d'un simple `O`, suivi de
`[110/métrique]`.

### @@sec:range@@ Agrégation

Un ABR peut **agréger** les préfixes d'une aire : `area N range PREFIXE` (mode `router ospf`)
remplace, dans ce qu'il annonce aux autres aires, tous les réseaux de l'aire N contenus dans
PREFIXE par ce seul préfixe. Les tables des autres aires sont plus courtes et une instabilité
à l'intérieur de l'aire N ne s'y propage plus. Le plan d'adressage doit s'y prêter : des
réseaux contigus, contenus dans un préfixe qui ne couvre rien d'autre.

### @@sec:external@@ Routes externes

Un **ASBR** (*AS Boundary Router*) injecte dans OSPF des routes venues d'ailleurs (routes
statiques, réseaux connectés hors OSPF, autre protocole) sous forme de LSA de type 5 :

```
router ospf
 redistribute static                 # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute connected              # les réseaux connectés qui ne sont pas dans OSPF
 default-information originate       # annonce la route par défaut que possède le routeur
```

Les routes redistribuées sont de type **E2** avec une métrique de 20 par défaut
(`redistribute static metric N metric-type 1` pour les changer). `redistribute static` ne
concerne que les routes statiques déclarées dans FRR : une route ajoutée par `ip route add`
est une route du noyau (`redistribute kernel`).

### @@sec:stub@@ Aires stub

Une aire **stub** (`area N stub` sur **tous** ses routeurs : c'est un champ des Hello, deux
voisins en désaccord ne forment pas d'adjacence) ne reçoit pas les routes externes : l'ABR y
injecte à la place une route par défaut inter-aire. Une aire ***totally stubby***
(`area N stub no-summary`, sur l'ABR seulement) ne reçoit même plus les routes inter-aires :
ses routeurs ne connaissent que leur aire et la route par défaut. Une aire stub ne peut pas
contenir d'ASBR ni être le backbone.

Avec FRR, une aire qui change de type garde les LSA reçus avant le changement jusqu'à leur
expiration (une heure). Après `area N stub`, les LSA de type 5 restent dans la base des routeurs
de l'aire, mais ne donnent plus de route. Après `no-summary` ajouté à une aire déjà stub, les
résumés de type 3 que l'ABR avait envoyés restent dans l'aire et donnent toujours leurs routes.
`clear ip ospf process`, sur l'ABR pour les résumés et sur le routeur interne pour les LSA de
type 5, repart d'une base propre.
""": """
To limit the size of the databases and the number of SPF computations, an OSPF domain is divided
into **areas**. Area **0** (`0.0.0.0`) is the **backbone**; every other area must be directly
attached to it by at least one **ABR** (*Area Border Router*), which has interfaces in both areas
and **summarises** the networks of one area towards the other. An interface belongs to a single
area (`network PREFIX area N` in `router ospf` mode, or `ip ospf area N` in interface mode); both
ends of a link are in the same area. A router uses one form or the other, not both: as long as
`network` commands remain, FRR refuses `ip ospf area` (*Please remove all network commands
first.*).

| LSA | name | originated by | scope |
|-----|-----|----------|--------|
| type 1 | *Router* | every router: its links and their costs | its area |
| type 2 | *Network* | the DR of a broadcast network: the routers of the network | its area |
| type 3 | *Summary* | an ABR: a prefix of another area | one area |
| type 4 | *ASBR Summary* | an ABR: where an ASBR of another area is | one area |
| type 5 | *AS External* | an ASBR: a prefix outside the domain | the whole domain, except stub areas |

The computed routes fall into four types, in order of preference:

| type | `show ip ospf route` (FRR) | usual notation | meaning |
|------|----------------------------|------------------|---------------|
| intra-area | `N` | `O` | network of one of the router's areas |
| inter-area | `N IA` | `O IA` | network of another area, summarised by an ABR |
| external type 1 | `N E1` | `O E1` | metric = external cost + internal cost to the ASBR |
| external type 2 | `N E2` | `O E2` | metric = external cost only, however far away the ASBR is |

`show ip route` (zebra's table) marks all these routes with a plain `O`, followed by
`[110/metric]`.

### @@sec:range@@ Summarisation

An ABR can **summarise** the prefixes of an area: `area N range PREFIX` (`router ospf` mode)
replaces, in what it announces to the other areas, all the networks of area N contained in
PREFIX with this single prefix. The tables of the other areas are shorter and an instability
inside area N no longer spreads to them. The addressing plan must lend itself to it: contiguous
networks, contained in a prefix that covers nothing else.

### @@sec:external@@ External routes

An **ASBR** (*AS Boundary Router*) injects into OSPF routes that come from elsewhere (static
routes, connected networks outside OSPF, another protocol) as type 5 LSAs:

```
router ospf
 redistribute static                 # FRR's static routes ("ip route …" in vtysh)
 redistribute connected              # the connected networks that are not in OSPF
 default-information originate       # announces the default route the router has
```

Redistributed routes are of type **E2** with a metric of 20 by default
(`redistribute static metric N metric-type 1` to change them). `redistribute static` only
concerns the static routes declared in FRR: a route added with `ip route add` is a kernel route
(`redistribute kernel`).

### @@sec:stub@@ Stub areas

A **stub** area (`area N stub` on **all** its routers: it is a field of the Hellos, two
neighbours that disagree do not form an adjacency) does not receive the external routes: the ABR
injects an inter-area default route into it instead. A ***totally stubby*** area
(`area N stub no-summary`, on the ABR only) does not even receive the inter-area routes any
more: its routers only know their own area and the default route. A stub area can neither
contain an ASBR nor be the backbone.

With FRR, an area that changes type keeps the LSAs received before the change until they expire
(one hour). After `area N stub`, the type 5 LSAs stay in the database of the routers of the area
but no longer give any route. After `no-summary` added to an area that is already stub, the type 3
summaries the ABR had sent stay in the area and still give their routes. `clear ip ospf process`,
on the ABR for the summaries and on the internal router for the type 5 LSAs, starts again from a
clean database.
""",
    "FRR et vtysh": "FRR and vtysh",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec
le noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ospfd` (`systemctl status frr` ; les démons lancés sont choisis dans
`/etc/frr/daemons`). On les configure avec le shell **`vtysh`**, dont la syntaxe est proche de
celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router ospf                       #   processus OSPF (prompt : routeur(config-router)#)
  ospf router-id 192.0.2.1
  network 198.51.100.0/24 area 0   #   active OSPF sur les interfaces de ce réseau, dans l'aire 0
  exit
 interface eth0                    #   paramètres d'une interface (prompt : routeur(config-if)#)
  ip ospf passive                  #   n'envoie pas de Hello sur eth0 (mais annonce son réseau)
  exit
 interface eth1
  ip ospf cost 50
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

On supprime une ligne de configuration en la préfixant par `no` (`no network … area 0`).
Une commande peut aussi être passée directement depuis le shell Linux :
`vtysh -c "show ip ospf neighbor"`. Une interface **passive** est annoncée dans OSPF mais
n'émet aucun Hello : c'est le réglage d'un réseau d'hôtes, où aucun routeur n'est attendu.
L'ancienne forme `passive-interface ethX` (mode `router ospf`) est encore acceptée, mais FRR la
dit obsolète (*This command is deprecated, because it is not VRF-aware.*) et
`show running-config` l'écrit de toute façon `ip ospf passive` sous l'interface.

Commandes d'observation utiles :

```
show ip ospf                       # router-id, aires, rôle ABR/ASBR
show ip ospf interface [ethX]      # aire, coût, état DR/BDR/DROther, temporisateurs, voisins
show ip ospf neighbor              # voisins et état de la relation
show ip ospf database              # base de données des LSA
show ip ospf route                 # table de routage calculée par OSPF (N, N IA, N E1, N E2)
show ip route                      # table de routage complète (vue de zebra)
clear ip ospf process              # redémarre le processus OSPF (mode privilégié)
```

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) et
[vtysh](https://docs.frrouting.org/en/latest/vtysh.html).
""": """
**FRRouting** (FRR) is a suite of routing daemons for Linux: `zebra` (the interface with the
kernel: it installs the chosen routes there), `staticd` (the static routes) and one daemon per
protocol, here `ospfd` (`systemctl status frr`; the daemons started are chosen in
`/etc/frr/daemons`). They are configured with the **`vtysh`** shell, whose syntax is close to
that of Cisco equipment:

```
vtysh                              # opens the shell (prompt: router#)
show running-config                # current configuration
configure terminal                 # enters configuration mode (prompt: router(config)#)
 router ospf                       #   OSPF process (prompt: router(config-router)#)
  ospf router-id 192.0.2.1
  network 198.51.100.0/24 area 0   #   enables OSPF on the interfaces of this network, in area 0
  exit
 interface eth0                    #   settings of an interface (prompt: router(config-if)#)
  ip ospf passive                  #   sends no Hello on eth0 (but announces its network)
  exit
 interface eth1
  ip ospf cost 50
  exit
 end                               # back to privileged mode
write                              # saves to /etc/frr/frr.conf
```

A configuration line is removed by prefixing it with `no` (`no network … area 0`). A command can
also be passed directly from the Linux shell: `vtysh -c "show ip ospf neighbor"`. A **passive**
interface is announced in OSPF but sends no Hello: it is the setting for a host network, where no
router is expected. The older form `passive-interface ethX` (`router ospf` mode) is still
accepted, but FRR calls it obsolete (*This command is deprecated, because it is not VRF-aware.*)
and `show running-config` writes it `ip ospf passive` under the interface anyway.

Useful observation commands:

```
show ip ospf                       # router-id, areas, ABR/ASBR role
show ip ospf interface [ethX]      # area, cost, DR/BDR/DROther state, timers, neighbours
show ip ospf neighbor              # neighbours and state of the relationship
show ip ospf database              # LSA database
show ip ospf route                 # routing table computed by OSPF (N, N IA, N E1, N E2)
show ip route                      # complete routing table (zebra's view)
clear ip ospf process              # restarts the OSPF process (privileged mode)
```

Documentation: [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) and
[vtysh](https://docs.frrouting.org/en/latest/vtysh.html).
""",
    "Diagnostic": "Troubleshooting",
    """
- `ip route` sur un routeur ou un hôte : les routes apprises par OSPF portent `proto ospf` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX ip proto 89` : observation des paquets OSPF (un Hello par intervalle) ;
- `/var/log/frr/frr.log` : journal des démons FRR ; les erreurs de `zebra` *IPv6 is disabled on
  nexthop device* et *Failed to install Nexthop* y sont sans conséquence (IPv6 est désactivé dans
  les machines du TP) ; `debug ospf packet hello` y ajoute la cause des Hello rejetés.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin sur un lien | OSPF pas activé sur l'interface (`network`), interface passive, aires différentes, temporisateurs ou authentification différents, aire stub d'un seul côté |
| `frr.log` : `RouterDeadInterval mismatch` à chaque Hello | intervalles Dead différents aux deux extrémités ; le voisin reste `Full` jusqu'à l'expiration de l'ancien intervalle Dead, puis disparaît |
| voisin bloqué en `Init` | il ne reçoit pas nos Hello (filtre dans un seul sens) |
| voisin en `2-Way` | normal entre deux `DROther` d'un réseau à diffusion |
| voisin bloqué en `ExStart` / `Exchange` | MTU différentes aux deux extrémités |
| voisins `Full` mais route absente | réseau non annoncé (`network`), agrégation, aire stub, route non redistribuée |
| le DR n'est pas celui attendu | élection non préemptive : `clear ip ospf process` sur le DR et le BDR en place |
""": """
- `ip route` on a router or a host: the routes learnt through OSPF carry `proto ospf`;
- `traceroute -n IP` from a host: the path actually followed;
- `tcpdump -ni ethX ip proto 89`: observing the OSPF packets (one Hello per interval);
- `/var/log/frr/frr.log`: log of the FRR daemons; the `zebra` errors *IPv6 is disabled on
  nexthop device* and *Failed to install Nexthop* there are harmless (IPv6 is disabled in the
  machines of the lab); `debug ospf packet hello` adds the cause of the rejected Hellos to it.

| symptom | causes to check |
|----------|-------------------|
| no neighbour on a link | OSPF not enabled on the interface (`network`), passive interface, different areas, different timers or authentication, stub area on one side only |
| `frr.log`: `RouterDeadInterval mismatch` for every Hello | different Dead intervals at the two ends; the neighbour stays `Full` until the old Dead interval expires, then disappears |
| neighbour stuck in `Init` | it does not receive our Hellos (filter in one direction only) |
| neighbour in `2-Way` | normal between two `DROther` routers of a broadcast network |
| neighbour stuck in `ExStart` / `Exchange` | different MTUs at the two ends |
| neighbours `Full` but route missing | network not announced (`network`), summarisation, stub area, route not redistributed |
| the DR is not the expected one | non-preemptive election: `clear ip ospf process` on the DR and the BDR in place |
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente OSPF (état de liens, coûts, voisinage, DR et BDR,
aires, routes externes, authentification, temporisateurs), la configuration de FRR avec `vtysh`
et les commandes de diagnostic.

**Le réseau.** Ce TP met en œuvre OSPF avec la suite logicielle **FRRouting** (FRR), installée
et démarrée sur tous les routeurs. Il est formé de **huit sites indépendants**, un par partie
(les parties 1 et 2 partagent le site `a0`) : chaque site a ses propres routeurs et ses propres
hôtes, et ses machines portent son nom en préfixe (`a0_r3` est le routeur `r3` du site `a0`).
Les couleurs du schéma repèrent les aires : l'aire 0 en bleu, l'aire 1 en vert, l'aire 2 en
jaune. Les hôtes `mX` sont de simples machines dont la route par défaut pointe vers leur routeur.

| site | partie | routeurs déjà configurés | routeurs à configurer | hôtes |
|------|--------|--------------------------|-----------------------|-------|
{sites}

- Les routeurs « déjà configurés » font tourner OSPF au départ ; sur les autres, FRR est
  démarré mais **aucune configuration OSPF** n'est faite : c'est vous qui les configurez.
- Les fichiers `/etc/hosts` d'un site contiennent les noms de toutes ses interfaces :
  `a0_r4-eth2` désigne l'adresse de l'interface `eth2` de `a0_r4`, `a0_r4` (tout court) celle de
  `eth0` ; `traceroute` (sans `-n`) affiche ces noms.
- Dans les sites `ex` et `st`, l'adresse `{ext_host}` (nom `internet`) est un serveur situé
  « à l'extérieur », derrière `r1` (réseau `ext`, qui ne fait pas partie du domaine OSPF).

**Plan d'adressage.**

| site | réseau | préfixe | aire | interfaces |
|------|--------|---------|------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : chacune se fait sur les machines de son site et rapporte
  tous ses points quel que soit l'état des autres. Faites-les dans l'ordre qui vous convient ;
  celui du TP suit le cours.
- Pour chaque routeur que vous configurez, utilisez le router-id **`X.X.X.X`** pour `rX` (par
  exemple `3.3.3.3` pour `a0_r3`), à définir **avant** les commandes `network`.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est
  conservée dans `/etc/frr/frr.conf`.

**Plan du TP.**

1. **Découverte** d'OSPF sur `a0_r1` et `a0_r2`, déjà configurés (site `a0`) ;
2. **Aire 0** : configuration de `a0_r3` et `a0_r4`, chemins de coût égal (site `a0`) ;
3. **Coûts** : coût d'une interface, bande passante de référence, choix des chemins (site `co`) ;
4. **DR et BDR** : élection sur un réseau à diffusion (site `dr`) ;
5. **Aire 2** et **agrégation** de ses préfixes (site `a2`) ;
6. **Routes externes** : `ex_r1` devient ASBR (site `ex`) ;
7. **Aire stub** : l'aire 1 (site `st`) ;
8. **Authentification** MD5 d'un lien (site `au`) ;
9. **Temporisateurs** et temps de convergence (site `ti`).

**Évaluation.** Chaque évaluation lit vos réponses et l'état des routeurs (voisinages, tables
de routage, configuration) et lance des `ping` entre les hôtes. Les valeurs numériques demandées
(coûts, clé, temporisateurs) sont propres à votre instance du TP. Une adjacence met jusqu'à une
minute à s'établir, l'élection d'un DR une minute et demie : attendez que les voisins soient
`Full` avant de lancer une évaluation.
""": """
Read the **Informations** tab: it presents OSPF (link state, costs, neighbours, DR and BDR,
areas, external routes, authentication, timers), the configuration of FRR with `vtysh` and the
troubleshooting commands.

**The network.** This lab puts OSPF into practice with the **FRRouting** (FRR) software suite,
installed and started on every router. It is made of **eight independent sites**, one per part
(parts 1 and 2 share the site `a0`): each site has its own routers and its own hosts, and its
machines carry its name as a prefix (`a0_r3` is the router `r3` of the site `a0`). The colours
of the diagram show the areas: area 0 in blue, area 1 in green, area 2 in yellow. The hosts `mX`
are plain machines whose default route points to their router.

| site | part | routers already configured | routers to configure | hosts |
|------|--------|--------------------------|-----------------------|-------|
{sites}

- The routers "already configured" run OSPF at the start; on the others, FRR is started but
  **no OSPF configuration** is made: you are the one who configures them.
- The `/etc/hosts` files of a site contain the names of all its interfaces: `a0_r4-eth2` is
  the address of the `eth2` interface of `a0_r4`, `a0_r4` (on its own) that of `eth0`;
  `traceroute` (without `-n`) displays these names.
- In the sites `ex` and `st`, the address `{ext_host}` (name `internet`) is a server located
  "outside", behind `r1` (network `ext`, which is not part of the OSPF domain).

**Addressing plan.**

| site | network | prefix | area | interfaces |
|------|--------|---------|------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: each one is done on the machines of its site and gives all its
  points whatever the state of the others. Do them in the order you like; that of the lab follows
  the course.
- For each router you configure, use the router-id **`X.X.X.X`** for `rX` (for example
  `3.3.3.3` for `a0_r3`), to be set **before** the `network` commands.
- Save the configuration of the routers regularly (`write` in vtysh): it is kept in
  `/etc/frr/frr.conf`.

**Outline of the lab.**

1. **Discovery** of OSPF on `a0_r1` and `a0_r2`, already configured (site `a0`);
2. **Area 0**: configuration of `a0_r3` and `a0_r4`, equal-cost paths (site `a0`);
3. **Costs**: cost of an interface, reference bandwidth, choice of the paths (site `co`);
4. **DR and BDR**: election on a broadcast network (site `dr`);
5. **Area 2** and **summarisation** of its prefixes (site `a2`);
6. **External routes**: `ex_r1` becomes an ASBR (site `ex`);
7. **Stub area**: area 1 (site `st`);
8. MD5 **authentication** of a link (site `au`);
9. **Timers** and convergence time (site `ti`).

**Evaluation.** Each evaluation reads your answers and the state of the routers (neighbours,
routing tables, configuration) and runs `ping`s between the hosts. The numeric values asked for
(costs, key, timers) are specific to your instance of the lab. An adjacency takes up to a minute
to come up, the election of a DR a minute and a half: wait until the neighbours are `Full`
before running an evaluation.
""",
    """
**Pour l'enseignant.** Valeurs de cette instance : coût imposé sur `co_l14` **{cost}** ; bande
passante de référence **{ref} Mbit/s** (coût d'une interface à 10 Gbit/s : {auto_cost}) ; clé MD5
`{key}` ; Hello / Dead sur `ti_l24` : **{hello} s / {dead} s** ; préfixe agrégé de l'aire 2 :
`{range}` ; router-id automatique de `a0_r2` : `{rid_r2}`. Chaque question se termine par sa
solution pour ces valeurs.

Les états `solve_part1` à `solve_part9` (onglet *Appliquer une configuration*) appliquent chacun
la solution d'une partie sur son site et remplissent les formulaires de cette partie ; `final`
les applique toutes. Attendez environ 90 s après un état avant de lancer une évaluation : le
temps que les adjacences soient `Full` et que le DR du site `dr` soit élu.
""": """
**For the instructor.** Values of this instance: cost imposed on `co_l14` **{cost}**; reference
bandwidth **{ref} Mbit/s** (cost of a 10 Gbit/s interface: {auto_cost}); MD5 key `{key}`;
Hello / Dead on `ti_l24`: **{hello} s / {dead} s**; summary prefix of area 2: `{range}`;
automatic router-id of `a0_r2`: `{rid_r2}`. Each question ends with its solution for these values.

The states `solve_part1` to `solve_part9` (*Apply Configuration* tab) each apply the solution of
one part on its site and fill in the forms of that part; `final` applies them all. Wait about
90 s after a state before running an evaluation: the time it takes for the adjacencies to be
`Full` and for the DR of the site `dr` to be elected.
""",
    "Partie 1 — Découverte d'OSPF sur r1 et r2": "Part 1 — Discovering OSPF on r1 and r2",
    "Découverte d'OSPF sur r1 et r2": "Discovering OSPF on r1 and r2",
    """
Sur `r1` et `r2`, ouvrez `vtysh` et explorez la configuration en place (`show running-config`)
ainsi que les commandes `show ip ospf`, `show ip ospf interface`, `show ip ospf neighbor` et
`show ip ospf database`. Vérifiez depuis `m1` que vous ne joignez pas encore `m4`.

- router-id de `r2` (aucun n'est configuré : d'où vient cette valeur ?) : @@{rid_r2:[0-9.]+}@@
- coût OSPF de l'interface `eth1` de `r1` : @@{cost:[0-9]+}@@
- intervalle **Hello** en secondes : @@{hello:[0-9]+}@@  et intervalle **Dead** : @@{dead:[0-9]+}@@
- état de la relation entre `r1` et `r2` : @@{state:>Down|Init|2-Way|ExStart|Exchange|Loading|Full}@@
- adresse multicast de destination des paquets Hello (à observer avec `tcpdump`) :
  @@{mcast:>224.0.0.5|224.0.0.6|224.0.0.9|255.255.255.255}@@
  et numéro de protocole IP utilisé par OSPF : @@{proto:[0-9]+}@@
""": """
On `r1` and `r2`, open `vtysh` and explore the configuration in place (`show running-config`)
as well as the commands `show ip ospf`, `show ip ospf interface`, `show ip ospf neighbor` and
`show ip ospf database`. Check from `m1` that you cannot reach `m4` yet.

- router-id of `r2` (none is configured: where does this value come from?): @@{rid_r2:[0-9.]+}@@
- OSPF cost of the `eth1` interface of `r1`: @@{cost:[0-9]+}@@
- **Hello** interval in seconds: @@{hello:[0-9]+}@@  and **Dead** interval: @@{dead:[0-9]+}@@
- state of the relationship between `r1` and `r2`: @@{state:>Down|Init|2-Way|ExStart|Exchange|Loading|Full}@@
- multicast destination address of the Hello packets (to be observed with `tcpdump`):
  @@{mcast:>224.0.0.5|224.0.0.6|224.0.0.9|255.255.255.255}@@
  and IP protocol number used by OSPF: @@{proto:[0-9]+}@@
""",
    """
**Solution.** Rien à configurer : `vtysh -c "show ip ospf neighbor"` et
`vtysh -c "show ip ospf interface eth1"` sur `r1`, `tcpdump -ni eth1 ip proto 89` pour les Hello.

- router-id de `r2` : **`{rid_r2}`**, la plus grande adresse IP de ses interfaces au démarrage
  de FRR (aucun `ospf router-id` dans sa configuration ; `r1` a `1.1.1.1`, configuré) ;
- coût de `eth1` de `r1` : **10** (référence 100 000 Mbit/s ÷ 10 000 Mbit/s annoncés par
  l'interface) ;
- Hello **10** s, Dead **40** s ;
- état **Full** : sur `core`, `r2` est DR (plus grand router-id) et `r1` BDR ;
- Hello envoyés à **224.0.0.5** (tous les routeurs OSPF ; `224.0.0.6` est l'adresse du DR et du
  BDR), protocole IP **89**.

`m1` ne joint pas `m4` : `r4` n'annonce encore rien, `r1` ne connaît que `net1`, `core`, `l14`
et `l24`.

Évaluation : `discovery_router_id_r2` (1 point : la réponse est comparée au router-id lu sur
`r2`), `discovery_default_cost` (1), `discovery_timers` (1), `discovery_protocol_number` (0,5 :
protocole 89), et, pour l'évaluation de l'enseignant seulement (choix dans une liste),
`discovery_neighbor_state` (1) et `discovery_multicast_address` (0,5 : adresse 224.0.0.5).
""": """
**Solution.** Nothing to configure: `vtysh -c "show ip ospf neighbor"` and
`vtysh -c "show ip ospf interface eth1"` on `r1`, `tcpdump -ni eth1 ip proto 89` for the Hellos.

- router-id of `r2`: **`{rid_r2}`**, the highest IP address of its interfaces when FRR started
  (no `ospf router-id` in its configuration; `r1` has `1.1.1.1`, configured);
- cost of `eth1` of `r1`: **10** (reference 100,000 Mbit/s ÷ 10,000 Mbit/s announced by the
  interface);
- Hello **10** s, Dead **40** s;
- state **Full**: on `core`, `r2` is DR (highest router-id) and `r1` BDR;
- Hellos sent to **224.0.0.5** (all OSPF routers; `224.0.0.6` is the address of the DR and the
  BDR), IP protocol **89**.

`m1` does not reach `m4`: `r4` does not announce anything yet, `r1` only knows
`net1`, `core`, `l14` and `l24`.

Evaluation: `discovery_router_id_r2` (1 point: the answer is compared with the router-id read on
`r2`), `discovery_default_cost` (1), `discovery_timers` (1), `discovery_protocol_number`
(0.5: protocol 89), and, for the instructor's evaluation only (choice from a list),
`discovery_neighbor_state` (1) and `discovery_multicast_address` (0.5: address 224.0.0.5).
""",
    "router-id de r2": "router-id of r2",
    "coût par défaut d'une interface": "default cost of an interface",
    "intervalles Hello et Dead par défaut": "default Hello and Dead intervals",
    "état de la relation r1–r2": "state of the r1–r2 relationship",
    "numéro de protocole d'OSPF": "OSPF protocol number",
    "adresse multicast d'OSPF": "OSPF multicast address",
    "Partie 2 — Aire 0 : configuration de r3 et r4": "Part 2 — Area 0: configuring r3 and r4",
    "Aire 0 : configuration de r3 et r4": "Area 0: configuring r3 and r4",
    """
Configurez OSPF dans l'aire 0 sur les routeurs `r3` et `r4` :

- `r3` : router-id `3.3.3.3`, interface `eth0` (réseau `core` `{core}`) ;
- `r4` : router-id `4.4.4.4`, interfaces `eth0` (réseau `net4` `{net4}`), `eth1` (lien vers
  `r1`, `{l14}`) et `eth2` (lien vers `r2`, `{l24}`). L'interface `eth0` mène à un réseau
  d'hôtes sans routeur : déclarez-la **passive** (le réseau est annoncé mais aucun Hello n'y
  est envoyé).

Vérifiez que `r3` et `r4` ont bien des voisins en état `Full`, que `m1` et `m4` se joignent
(`ping`, `traceroute`) et observez la table de routage de `r3` (`ip route`, `show ip ospf route`).
""": """
Configure OSPF in area 0 on the routers `r3` and `r4`:

- `r3`: router-id `3.3.3.3`, interface `eth0` (network `core` `{core}`);
- `r4`: router-id `4.4.4.4`, interfaces `eth0` (network `net4` `{net4}`), `eth1` (link to
  `r1`, `{l14}`) and `eth2` (link to `r2`, `{l24}`). The `eth0` interface leads to a host network
  without a router: declare it **passive** (the network is announced but no Hello is sent on
  it).

Check that `r3` and `r4` do have neighbours in the `Full` state, that `m1` and `m4` reach each
other (`ping`, `traceroute`) and look at the routing table of `r3` (`ip route`,
`show ip ospf route`).
""",
    """
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! r3
router ospf
 ospf router-id {rid_r3}
 network {core} area 0
!
! r4
router ospf
 ospf router-id {rid_r4}
 network {net4} area 0
 network {l14} area 0
 network {l24} area 0
interface eth0
 ip ospf passive
```

- `show ip ospf neighbor` sur `r3` : `r1` et `r2` en `Full` (le DR et le BDR de `core` ; `r3`,
  arrivé après l'élection, est `DROther`) ; sur `r4` : `r1` par `eth1` et `r2` par `eth2`.
- `show ip ospf interface eth0` sur `r4` affiche *No Hellos (Passive interface)*. L'ancienne
  forme `passive-interface eth0` (mode `router ospf`) donne le même résultat, avec l'avertissement
  *This command is deprecated, because it is not VRF-aware.*
- Le router-id est donné avant les `network` : défini après, il ne serait pris en compte
  qu'après `clear ip ospf process`.

Évaluation : `area0_r3_neighbors` (2 points : `r3` voit `r1` et `r2` en `Full`),
`area0_r4_neighbors` (2 : `r4` voit `r1` par `eth1` et `r2` par `eth2`), `area0_router_ids` (1),
`area0_r4_eth0_passive` (1 : `eth0` de `r4` est dans OSPF et passive), `area0_pings_m1_m4` (2 :
`ping` dans les deux sens).
""": """
**Solution.** In `vtysh`, after `configure terminal` (then `end` and `write`):

```
! r3
router ospf
 ospf router-id {rid_r3}
 network {core} area 0
!
! r4
router ospf
 ospf router-id {rid_r4}
 network {net4} area 0
 network {l14} area 0
 network {l24} area 0
interface eth0
 ip ospf passive
```

- `show ip ospf neighbor` on `r3`: `r1` and `r2` in `Full` (the DR and the BDR of `core`; `r3`,
  which arrived after the election, is `DROther`); on `r4`: `r1` through `eth1` and `r2` through
  `eth2`.
- `show ip ospf interface eth0` on `r4` displays *No Hellos (Passive interface)*. The older form
  `passive-interface eth0` (`router ospf` mode) gives the same result, with the warning
  *This command is deprecated, because it is not VRF-aware.*
- The router-id is given before the `network` commands: set afterwards, it would only be taken
  into account after `clear ip ospf process`.

Evaluation: `area0_r3_neighbors` (2 points: `r3` sees `r1` and `r2` in `Full`), `area0_r4_neighbors`
(2: `r4` sees `r1` through `eth1` and `r2` through `eth2`), `area0_router_ids` (1),
`area0_r4_eth0_passive` (1: `eth0` of `r4` is in OSPF and passive), `area0_pings_m1_m4` (2: `ping`
in both directions).
""",
    "Chemins de coût égal": "Equal-cost paths",
    """
Sur `r3`, combien la route vers le réseau `net4` (`{net4}`) possède-t-elle de prochains sauts
(*nexthop*) ? Expliquez-le à partir des coûts des chemins possibles : @@{{nexthops:[0-9]+}}@@
""": """
On `r3`, how many next hops (*nexthop*) does the route to the network `net4` (`{net4}`) have?
Explain it from the costs of the possible paths: @@{{nexthops:[0-9]+}}@@
""",
    """
**Solution.** **2** prochains sauts : `ip route show {net4}` sur `r3` affiche deux `nexthop`,
`{r1_core}` (`r1`) et `{r2_core}` (`r2`). Les deux chemins ont le même coût, 30 : sortie de `r3`
par `core` (10), puis `r1` → `l14` (10) ou `r2` → `l24` (10), puis `r4` → `net4` (10). À coût
égal, OSPF installe tous les prochains sauts (ECMP).

Évaluation : `area0_ecmp_r3` (1 point).
""": """
**Solution.** **2** next hops: `ip route show {net4}` on `r3` displays two `nexthop`,
`{r1_core}` (`r1`) and `{r2_core}` (`r2`). Both paths have the same cost, 30: out of `r3` through
`core` (10), then `r1` → `l14` (10) or `r2` → `l24` (10), then `r4` → `net4` (10). At equal cost,
OSPF installs all the next hops (ECMP).

Evaluation: `area0_ecmp_r3` (1 point).
""",
    "r3 est en état Full avec r1 et r2": "r3 is in the Full state with r1 and r2",
    "r4 est en état Full avec r1 (eth1) et r2 (eth2)": "r4 is in the Full state with r1 (eth1) and r2 (eth2)",
    "router-id 3.3.3.3 et 4.4.4.4": "router-id 3.3.3.3 and 4.4.4.4",
    "eth0 de r4 est annoncée dans OSPF et passive": "eth0 of r4 is announced in OSPF and passive",
    "m1 et m4 se joignent": "m1 and m4 reach each other",
    "nombre de prochains sauts de r3 vers net4": "number of next hops from r3 to net4",
    "Partie 3 — Coûts et choix des chemins": "Part 3 — Costs and choice of the paths",
    "Coûts et choix des chemins": "Costs and choice of the paths",
    """
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0. Depuis `m4`, faites un
`traceroute` vers `m1` : le trafic passe par le lien direct `r4`–`r1`.

1. Fixez à **{cost}** le coût du lien `l14` **aux deux extrémités** (`ip ospf cost` sur `eth2`
   de `r1` et sur `eth1` de `r4`) de façon que le trafic entre `m1` et `m4` passe par `r2`
   **dans les deux sens**. Vérifiez avec `traceroute` et `ip route` sur `r1` et `r4`.
2. Sur les trois routeurs (`r1`, `r2` et `r4`), fixez la bande passante de référence à
   **{ref} Mbit/s** (`auto-cost reference-bandwidth`). Observez le nouveau coût des interfaces
   (`show ip ospf interface`) et vérifiez que le trafic `m1`–`m4` passe toujours par `r2`.
3. Sur `r4`, déclarez que l'interface `eth0` (réseau `net4`) est un lien à **1000 Mbit/s**
   (commande `bandwidth`, mode interface) et observez le coût calculé. Le chemin suivi entre
   `m1` et `m4` change-t-il ?
""": """
On this site, `r1`, `r2` and `r4` form a triangle in area 0. From `m4`, run a `traceroute` to `m1`: the traffic goes through the direct link `r4`–`r1`.

1. Set the cost of the link `l14` to **{cost}** **at both ends** (`ip ospf cost` on `eth2` of
   `r1` and on `eth1` of `r4`) so that the traffic between `m1` and `m4` goes through `r2`
   **in both directions**. Check with `traceroute` and `ip route` on `r1` and `r4`.
2. On the three routers (`r1`, `r2` and `r4`), set the reference bandwidth to **{ref} Mbit/s**
   (`auto-cost reference-bandwidth`). Look at the new cost of the interfaces
   (`show ip ospf interface`) and check that the `m1`–`m4` traffic still goes through `r2`.
3. On `r4`, declare that the `eth0` interface (network `net4`) is a **1000 Mbit/s** link
   (`bandwidth` command, interface mode) and look at the computed cost. Does the path followed
   between `m1` and `m4` change?
""",
    """
**Solution.** Au départ `r4` joint `net1` par le lien direct `l14` : coût 20 (10 + 10), contre 30
par `r2`.

```
! étape 1 — r1
interface eth2
 ip ospf cost {cost}
! étape 1 — r4
interface eth1
 ip ospf cost {cost}
!
! étape 2 — r1, r2 et r4
router ospf
 auto-cost reference-bandwidth {ref}
!
! étape 3 — r4
interface eth0
 bandwidth 1000
```

1. Le coût est celui de l'interface de **sortie** : celui de `eth1` de `r4` détourne le sens
   `m4` → `m1`, celui de `eth2` de `r1` le sens retour. Le chemin direct coûte alors {cost} + 10,
   contre 30 par `r2` : `ip route` montre `net1` par `{r2_l24}` sur `r4` et `net4` par
   `{r2_core}` sur `r1`.
2. Une interface à 10 Gbit/s passe du coût 10 au coût **{auto_cost}** ({ref} ÷ 10 000) ; `l14`
   garde {cost} (un coût fixé l'emporte). Le trafic passe toujours par `r2` : 3 × {auto_cost}
   contre {cost} + {auto_cost}. La référence doit être la même sur tous les routeurs, mais FRR ne
   dit rien après `auto-cost reference-bandwidth` : il ne le rappelle (*Please ensure reference
   bandwidth is consistent across all routers*) qu'au retour à la valeur par défaut,
   `no auto-cost reference-bandwidth`.
3. `eth0` de `r4` prend le coût **{bw_cost}** ({ref} ÷ 1000) : `show ip ospf interface eth0`. Les
   deux chemins entre `m1` et `m4` se terminent par ce réseau : leurs coûts augmentent d'autant et
   le trafic passe toujours par `r2`.

Évaluation : `costs_l14_value` (1 point : coût {cost} lu aux deux extrémités),
`costs_path_r4_to_net1` et `costs_path_r1_to_net4` (1 chacun : la route du noyau n'a que `r2`
pour prochain saut), `costs_auto_cost_config` (2 : la référence dans la configuration des trois
routeurs ; 1 point si deux l'ont), `costs_auto_cost_effect` (1 : le coût de `eth0` de `r2` suit
la nouvelle référence), `costs_bandwidth_r4` (1 : `bandwidth 1000` dans la configuration de `r4`
et coût correspondant).
""": """
**Solution.** At the start `r4` reaches `net1` through the direct link `l14`: cost 20 (10 + 10),
against 30 through `r2`.

```
! step 1 — r1
interface eth2
 ip ospf cost {cost}
! step 1 — r4
interface eth1
 ip ospf cost {cost}
!
! step 2 — r1, r2 and r4
router ospf
 auto-cost reference-bandwidth {ref}
!
! step 3 — r4
interface eth0
 bandwidth 1000
```

1. The cost is that of the **outgoing** interface: the cost of `eth1` of `r4` diverts the
   `m4` → `m1` direction, that of `eth2` of `r1` the return direction. The direct path then costs
   {cost} + 10, against 30 through `r2`: `ip route` shows `net1` via `{r2_l24}` on `r4` and `net4`
   via `{r2_core}` on `r1`.
2. A 10 Gbit/s interface goes from cost 10 to cost **{auto_cost}** ({ref} ÷ 10,000); `l14` keeps
   {cost} (a fixed cost takes precedence). The traffic still goes through `r2`: 3 × {auto_cost}
   against {cost} + {auto_cost}. The reference must be the same on every router, but FRR says
   nothing after `auto-cost reference-bandwidth`: it only reminds you of it (*Please ensure reference
   bandwidth is consistent across all routers*) when going back to the default value,
   `no auto-cost reference-bandwidth`.
3. `eth0` of `r4` gets the cost **{bw_cost}** ({ref} ÷ 1000): `show ip ospf interface eth0`. Both
   paths between `m1` and `m4` end with this network: their costs grow by the same amount and the
   traffic still goes through `r2`.

Evaluation: `costs_l14_value` (1 point: cost {cost} read at both ends),
`costs_path_r4_to_net1` and `costs_path_r1_to_net4` (1 each: the kernel route has only
`r2` as next hop), `costs_auto_cost_config` (2: the reference in the configuration of the three
routers; 1 point if two have it), `costs_auto_cost_effect` (1: the cost of `eth0` of `r2`
follows the new reference), `costs_bandwidth_r4` (1: `bandwidth 1000` in the configuration of
`r4` and the matching cost).
""",
    "Vérification du chemin": "Checking the path",
    """
Après l'étape 1, le trafic de `m4` vers `m1` passe-t-il par le lien direct `l14` ou par le
routeur `r2` ? @@{via:>l14|r2}@@
""": """
After step 1, does the traffic from `m4` to `m1` go through the direct link `l14` or through the
router `r2`? @@{via:>l14|r2}@@
""",
    """
**Solution.** Par **`r2`** : `traceroute m1` depuis `m4` affiche `r4`, `r2-eth1`, `r1-eth1` puis
`m1` (chaque routeur répond avec l'adresse de l'interface par laquelle sa réponse repart vers `m4`).

Évaluation : `costs_via_r2` (1 point, évaluation de l'enseignant seulement).
""": """
**Solution.** Through **`r2`**: `traceroute m1` from `m4` displays `r4`, `r2-eth1`, `r1-eth1` then
`m1` (each router answers with the address of the interface through which its reply goes back to
`m4`).

Evaluation: `costs_via_r2` (1 point, instructor's evaluation only).
""",
    "coût {cost} sur les deux extrémités de l14": "cost {cost} at both ends of l14",
    "r4 route net1 uniquement via r2": "r4 routes net1 via r2 only",
    "r1 route net4 uniquement via r2": "r1 routes net4 via r2 only",
    "chemin suivi après modification des coûts": "path followed after changing the costs",
    "auto-cost reference-bandwidth {ref} sur r1, r2 et r4": "auto-cost reference-bandwidth {ref} on r1, r2 and r4",
    "le coût des interfaces suit la nouvelle référence (eth0 de r2)": "the cost of the interfaces follows the new reference (eth0 of r2)",
    "bandwidth 1000 sur eth0 de r4 et coût correspondant": "bandwidth 1000 on eth0 of r4 and matching cost",
    "Partie 4 — Élection du DR et du BDR": "Part 4 — Election of the DR and the BDR",
    "Élection du DR et du BDR sur le réseau core": "Election of the DR and the BDR on the core network",
    """
Sur ce site, `r1`, `r2` et `r3` partagent le réseau `core` ({core}). Notez quel routeur est
**DR** et lequel est **BDR** (`show ip ospf interface` ou `show ip ospf neighbor`) et expliquez
ce résultat (regardez aussi la colonne `Pri`).

Faites en sorte que **`r3` soit le DR** et **`r1` le BDR**, et que `r2` ne puisse **jamais**
être élu (priorités 100, 50 et 0). L'élection n'étant pas préemptive, il faudra relancer
le processus OSPF (`clear ip ospf process`) sur les routeurs qui détiennent les rôles DR et BDR
une fois les priorités réglées (vérifiez lesquels : elles en ont peut-être déjà changé), puis
patienter jusqu'à une minute et demie.
""": """
On this site, `r1`, `r2` and `r3` share the `core` network ({core}). Note which router is the
**DR** and which is the **BDR** (`show ip ospf interface` or `show ip ospf neighbor`) and explain
this result (look at the `Pri` column too).

Make **`r3` the DR** and **`r1` the BDR**, and make sure that `r2` can **never** be elected
(priorities 100, 50 and 0). Since the election is not preemptive, you will have to restart the
OSPF process (`clear ip ospf process`) on the routers that hold the DR and BDR roles once the
priorities are set (check which ones: they may already have changed), then wait for up to a
minute and a half.
""",
    """
**Solution.** Au départ `r2` est DR et `r1` BDR : à priorité égale (1), le plus grand router-id
l'emporte (`2.2.2.2` contre `1.1.1.1`), et `r3`, de priorité 0 (colonne `Pri` de
`show ip ospf neighbor`), ne peut être ni DR ni BDR.

```
! r3
interface eth0
 ip ospf priority 100
! r1
interface eth1
 ip ospf priority 50
! r2
interface eth0
 ip ospf priority 0
```

Passer `r2` à la priorité 0 le fait démissionner aussitôt : `r1`, le BDR, devient DR et `r3`
(priorité 100) devient BDR. Relever les priorités ne fait rien d'autre : l'élection n'est pas
préemptive. Il reste à relancer le processus de `r1`, devenu DR (mode privilégié de `vtysh`) :
`clear ip ospf process`. Ses adjacences tombent, `r3`, le BDR, prend le rôle de DR, et `r1`
revient avec la priorité 50 et devient BDR ; `r2` (priorité 0) ne peut plus être élu.
Vérification sur `r2` : `show ip ospf neighbor` affiche `r3` en `Full/DR` et `r1` en
`Full/Backup`, et `show ip ospf interface eth0` l'état `DROther`. (L'état `solve_part4` relance
`r1` et `r2` : le résultat est le même quel que soit l'ordre dans lequel les priorités ont été
prises en compte.)

Évaluation : `dr_r3` (2 points : le DR de `core`, vu de `r2`, est le router-id de `r3`), `bdr_r1`
(1 : le BDR est `r1`, compté seulement si `r3` est DR — `r1` est déjà BDR au départ),
`dr_priorities` (1 : priorités 100 / 50 / 0 et `r2` en `DROther`).
""": """
**Solution.** At the start `r2` is DR and `r1` BDR: at equal priority (1), the highest router-id
wins (`2.2.2.2` against `1.1.1.1`), and `r3`, with priority 0 (`Pri` column of
`show ip ospf neighbor`), can be neither DR nor BDR.

```
! r3
interface eth0
 ip ospf priority 100
! r1
interface eth1
 ip ospf priority 50
! r2
interface eth0
 ip ospf priority 0
```

Setting `r2` to priority 0 makes it resign at once: `r1`, the BDR, becomes DR and `r3`
(priority 100) becomes BDR. Raising the priorities does nothing else: the election is not
preemptive. What is left is to restart the process of `r1`, now the DR (privileged mode of
`vtysh`): `clear ip ospf process`. Its adjacencies drop, `r3`, the BDR, takes the DR role, and
`r1` comes back with priority 50 and becomes BDR; `r2` (priority 0) can no longer be elected.
Check on `r2`: `show ip ospf neighbor` displays `r3` in `Full/DR` and `r1` in `Full/Backup`, and
`show ip ospf interface eth0` the state `DROther`. (The state `solve_part4` restarts `r1` and
`r2`: the result is the same whatever order the priorities were taken in.)

Evaluation: `dr_r3` (2 points: the DR of `core`, seen from `r2`, is the router-id of `r3`),
`bdr_r1` (1: the BDR is `r1`, counted only if `r3` is DR — `r1` is already BDR at the start),
`dr_priorities` (1: priorities 100 / 50 / 0 and `r2` in `DROther`).
""",
    "r3 est le DR du réseau core": "r3 is the DR of the core network",
    "r1 est le BDR du réseau core": "r1 is the BDR of the core network",
    "priorités 100 / 50 / 0 et r2 en DROther": "priorities 100 / 50 / 0 and r2 in DROther",
    "Partie 5 — Aire 2 et agrégation de routes": "Part 5 — Area 2 and route summarisation",
    "Une seconde aire : l'aire 2": "A second area: area 2",
    """
Sur ce site, `r1` et `r4` forment l'aire 0 (`r1` porte le réseau d'hôtes `net1`). Les routeurs
`r6` et `r7` et l'interface `eth1` de `r4` forment l'**aire 2** :

- `r6` : router-id `6.6.6.6`, interfaces `eth0` (`{net6}`, passive), `eth1` (`{l46}`) et
  `eth2` (`{l67}`), toutes dans l'aire 2 ;
- `r7` : router-id `7.7.7.7`, interfaces `eth0` (`{net7}`, passive) et `eth1` (`{l67}`)
  dans l'aire 2 ;
- `r4` : ajoutez `eth1` (`{l46}`) dans l'aire 2 avec une commande `network … area 2` (`r4`
  emploie déjà des commandes `network` : FRR refuserait `ip ospf area 2`). `r4` devient un
  **ABR** (`show ip ospf`).

Vérifiez que `m6` et `m7` joignent `m1`, puis comparez `show ip ospf route` sur `r1` et sur `r7`
(routes `IA`).

**Agrégation** : les quatre réseaux de l'aire 2 sont contigus. Déterminez le plus petit
préfixe qui les contient tous et configurez sur l'ABR (`area 2 range PREFIXE`) l'agrégation
de l'aire 2 vers le backbone. Vérifiez sur `r1` que les quatre routes ont été remplacées par
une seule.
""": """
On this site, `r1` and `r4` form area 0 (`r1` holds the host network `net1`). The routers `r6`
and `r7` and the `eth1` interface of `r4` form **area 2**:

- `r6`: router-id `6.6.6.6`, interfaces `eth0` (`{net6}`, passive), `eth1` (`{l46}`) and
  `eth2` (`{l67}`), all in area 2;
- `r7`: router-id `7.7.7.7`, interfaces `eth0` (`{net7}`, passive) and `eth1` (`{l67}`) in
  area 2;
- `r4`: add `eth1` (`{l46}`) to area 2 with a `network … area 2` command (`r4` already uses
  `network` commands: FRR would refuse `ip ospf area 2`). `r4` becomes an **ABR**
  (`show ip ospf`).

Check that `m6` and `m7` reach `m1`, then compare `show ip ospf route` on `r1` and on `r7`
(`IA` routes).

**Summarisation**: the four networks of area 2 are contiguous. Work out the smallest prefix that
contains them all and configure on the ABR (`area 2 range PREFIX`) the summarisation of area 2
towards the backbone. Check on `r1` that the four routes have been replaced by a single one.
""",
    """
**Solution.**

```
! r6
router ospf
 ospf router-id {rid_r6}
 network {net6} area 2
 network {l46} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r7
router ospf
 ospf router-id {rid_r7}
 network {net7} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r4
router ospf
 network {l46} area 2
 area 2 range {range}
```

- `show ip ospf` sur `r4` : *This router is an ABR* ; `show ip ospf route` montre sur `r1` les
  réseaux de l'aire 2 en `N IA` et sur `r7` ceux de l'aire 0 en `N IA`.
- Agrégation : `{net6}`, `{net7}`, `{l46}` et `{l67}` tiennent tous dans **`{range}`**, le plus
  petit préfixe qui les contient (voir la question suivante). Après `area 2 range`, `r1` n'a plus
  qu'une route `{range}` au lieu de quatre (`ip route`, `show ip ospf route`).

Évaluation : `area2_abr_r4` (1 point : `eth1` de `r4` dans l'aire 2 et `r4` ABR),
`area2_neighbors` (1 : `r6` voit `r4` par `eth1` et `r7` par `eth2` en `Full`), `area2_router_ids`
(1), `area2_pings` (1 : `m1` → `m6`, `m1` → `m7`, `m7` → `m1`), `area2_range_r1` (1 : `r1` a une
route OSPF vers `{range}`), `area2_range_no_detail` (1 : et plus aucune des quatre routes
détaillées).
""": """
**Solution.**

```
! r6
router ospf
 ospf router-id {rid_r6}
 network {net6} area 2
 network {l46} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r7
router ospf
 ospf router-id {rid_r7}
 network {net7} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r4
router ospf
 network {l46} area 2
 area 2 range {range}
```

- `show ip ospf` on `r4`: *This router is an ABR*; `show ip ospf route` shows on `r1` the
  networks of area 2 as `N IA` and on `r7` those of area 0 as `N IA`.
- Summarisation: `{net6}`, `{net7}`, `{l46}` and `{l67}` all fit in **`{range}`**, the smallest
  prefix that contains them (see the next question). After `area 2 range`, `r1` has only one
  route `{range}` instead of four (`ip route`, `show ip ospf route`).

Evaluation: `area2_abr_r4` (1 point: `eth1` of `r4` in area 2 and `r4` ABR), `area2_neighbors`
(1: `r6` sees `r4` through `eth1` and `r7` through `eth2` in `Full`), `area2_router_ids` (1),
`area2_pings` (1: `m1` → `m6`, `m1` → `m7`, `m7` → `m1`), `area2_range_r1` (1: `r1` has an OSPF
route to `{range}`), `area2_range_no_detail` (1: and none of the four detailed routes any
more).
""",
    "Préfixe agrégé de l'aire 2": "Summary prefix of area 2",
    "Préfixe utilisé dans `area 2 range` : @@{range:[0-9./]+}@@": "Prefix used in `area 2 range`: @@{range:[0-9./]+}@@",
    """

**Solution.** **`{range}`**. Les deux réseaux d'hôtes `{net6}` et `{net7}` sont deux /24
consécutifs et les deux liens `{l46}` et `{l67}` sont des /30 du /24 suivant : il faut un /22
pour les couvrir tous (un /23 ne contient que les deux premiers /24).

Évaluation : `area2_summary_prefix` (1 point : la réponse désigne le réseau `{range}`).
""": """

**Solution.** **`{range}`**. The two host networks `{net6}` and `{net7}` are two consecutive
/24s and the two links `{l46}` and `{l67}` are /30s of the next /24: a /22 is needed to cover
them all (a /23 only contains the first two /24s).

Evaluation: `area2_summary_prefix` (1 point: the answer designates the network `{range}`).
""",
    "eth1 de r4 est dans l'aire 2 et r4 est ABR": "eth1 of r4 is in area 2 and r4 is an ABR",
    "r6 est en état Full avec r4 et r7": "r6 is in the Full state with r4 and r7",
    "router-id 6.6.6.6 et 7.7.7.7": "router-id 6.6.6.6 and 7.7.7.7",
    "m6 et m7 joignent m1": "m6 and m7 reach m1",
    "préfixe agrégé de l'aire 2": "summary prefix of area 2",
    "r1 possède la route agrégée {range}": "r1 has the summary route {range}",
    "r1 ne voit plus les préfixes détaillés de l'aire 2 (suppose la route agrégée)": "r1 no longer sees the detailed prefixes of area 2 (requires the summary route)",
    "Partie 6 — Routes externes (ASBR)": "Part 6 — External routes (ASBR)",
    "Routes externes : r1 devient ASBR": "External routes: r1 becomes an ASBR",
    """
`r1` possède deux routes **statiques** configurées dans FRR (`show running-config`,
`show ip route`) : une vers le réseau `{ext}` (le serveur `internet`, `{ext_host}`) et une
route par défaut, toutes deux via un routeur extérieur au domaine OSPF. Aucun autre routeur
ne connaît ces destinations (essayez `ping internet` depuis `m7`).

Sur `r1` (mode `router ospf`) :

1. redistribuez les routes statiques dans OSPF (`redistribute static`) ;
2. annoncez la route par défaut (`default-information originate`).

Observez sur `r7` la table `show ip ospf route` et `show ip route`, puis vérifiez que
`m7` joint `internet`.
""": """
`r1` has two **static** routes configured in FRR (`show running-config`, `show ip route`): one
to the network `{ext}` (the `internet` server, `{ext_host}`) and a default route, both via a
router outside the OSPF domain. No other router knows these destinations (try `ping internet`
from `m7`).

On `r1` (`router ospf` mode):

1. redistribute the static routes into OSPF (`redistribute static`);
2. announce the default route (`default-information originate`).

Look at the `show ip ospf route` table and at `show ip route` on `r7`, then check that `m7`
reaches `internet`.
""",
    """
**Solution.**

```
! r1
router ospf
 redistribute static
 default-information originate
```

- `show ip ospf` sur `r1` : *This router is an ASBR*. Les deux routes statiques de `r1`
  (`ip route {ext} {isp}` et `ip route 0.0.0.0/0 {isp}` dans sa configuration) deviennent des
  LSA de type 5, inondés dans tout le domaine.
- Sur `r7`, `show ip ospf route` les range dans la table *external* : `N E2 {ext}` et
  `N E2 0.0.0.0/0` ; `show ip route` les marque `O` et `ip route` `proto ospf`.
- `ping internet` depuis `m7` passe : `r1` route `{ext}` vers l'extérieur, qui a une route
  retour par `r1`.

Évaluation : `external_asbr_r1` (1 point), `external_routes_r7` (2 : `r7` a `{ext}` et la route
par défaut en E2, installées dans le noyau par OSPF), `external_ping_internet` (1 : `m7` joint
`{ext_host}`).
""": """
**Solution.**

```
! r1
router ospf
 redistribute static
 default-information originate
```

- `show ip ospf` on `r1`: *This router is an ASBR*. The two static routes of `r1`
  (`ip route {ext} {isp}` and `ip route 0.0.0.0/0 {isp}` in its configuration) become type 5
  LSAs, flooded throughout the domain.
- On `r7`, `show ip ospf route` lists them in the *external* table: `N E2 {ext}` and
  `N E2 0.0.0.0/0`; `show ip route` marks them `O` and `ip route` `proto ospf`.
- `ping internet` from `m7` works: `r1` routes `{ext}` to the outside, which has a return route
  through `r1`.

Evaluation: `external_asbr_r1` (1 point), `external_routes_r7` (2: `r7` has `{ext}` and the default
route as E2, installed in the kernel by OSPF), `external_ping_internet` (1: `m7` reaches
`{ext_host}`).
""",
    "Type des routes externes": "Type of the external routes",
    """
Sur `r7`, de quel type est la route vers `{ext}` (`show ip ospf route` ; le tableau des types de
routes est dans l'onglet **Informations**, section @@ref:areas@@) ?
@@{{type:>O|O IA|O E1|O E2}}@@  et quelle est sa métrique ? @@{{metric:[0-9]+}}@@
""": """
On `r7`, what type is the route to `{ext}` (`show ip ospf route`; the table of the route types
is in the **Informations** tab, section @@ref:areas@@)?
@@{{type:>O|O IA|O E1|O E2}}@@  and what is its metric? @@{{metric:[0-9]+}}@@
""",
    """
**Solution.** **O E2**, métrique **20** : `show ip ospf route` sur `r7` affiche
`N E2 {ext} [coût/20]` (le coût jusqu'à l'ASBR, puis la métrique externe) et `show ip route`
`O>* {ext} [110/20]`. Une route redistribuée est de type 2 avec la métrique 20 par défaut : seule
la métrique externe compte, elle est donc la même sur tous les routeurs du domaine, quel que soit
leur éloignement de `r1`.

Évaluation : `external_route_metric` (0,5 point : métrique 20) et, pour l'évaluation de
l'enseignant seulement (choix dans une liste), `external_route_type` (0,5 : type O E2).
""": """
**Solution.** **O E2**, metric **20**: `show ip ospf route` on `r7` displays
`N E2 {ext} [cost/20]` (the cost to the ASBR, then the external metric) and `show ip route`
`O>* {ext} [110/20]`. A redistributed route is of type 2 with metric 20 by default: only the
external metric counts, so it is the same on all the routers of the domain, however far they are
from `r1`.

Evaluation: `external_route_metric` (0.5 point: metric 20) and, for the instructor's
evaluation only (choice from a list), `external_route_type` (0.5: type O E2).
""",
    "r1 est ASBR": "r1 is an ASBR",
    "r7 reçoit {ext} et la route par défaut en routes E2": "r7 receives {ext} and the default route as E2 routes",
    "m7 joint internet ({ext_host})": "m7 reaches internet ({ext_host})",
    "métrique de la route externe": "metric of the external route",
    "type de la route externe": "type of the external route",
    "Partie 7 — Aire stub (aire 1)": "Part 7 — Stub area (area 1)",
    "Une aire stub : l'aire 1": "A stub area: area 1",
    """
Sur ce site, `r1` et `r3` forment l'aire 0 et `r1` est un **ASBR** : il annonce une route vers
`{ext}` (le serveur `internet`) et une route par défaut. Le routeur `r5` (router-id `5.5.5.5`,
`eth0` = `{net5}` passive, `eth1` = `{l35}`) et l'interface `eth1` de `r3` forment l'**aire 1**.
Configurez-les, vérifiez que `m5` joint `m1` et `internet`, puis observez `show ip ospf route`
sur `r5` (routes `N IA` et `N E1`).

1. Transformez l'aire 1 en aire **stub** (`area 1 stub` sur `r3` **et** sur `r5` : que se
   passe-t-il si un seul des deux est configuré ?). Observez sur `r5` la disparition des
   routes externes et l'apparition d'une route par défaut inter-aire. Les LSA de type 5 reçus
   avant la conversion restent dans `show ip ospf database` de `r5` jusqu'à leur expiration :
   `clear ip ospf process` sur `r5` les fait disparaître (section @@ref:stub@@). `m5` doit
   toujours joindre `internet`.
2. *(bonus)* Transformez l'aire 1 en aire ***totally stubby*** (`area 1 stub no-summary` sur
   l'ABR uniquement), puis lancez `clear ip ospf process` sur `r3` : les résumés qu'il avait
   déjà envoyés resteraient sinon dans l'aire. Observez la table de routage de `r5`.
""": """
On this site, `r1` and `r3` form area 0 and `r1` is an **ASBR**: it announces a route to
`{ext}` (the server `internet`) and a default route. The router `r5` (router-id `5.5.5.5`,
`eth0` = `{net5}` passive, `eth1` = `{l35}`) and the `eth1` interface of `r3` form **area 1**.
Configure them, check that `m5` reaches `m1` and `internet`, then look at `show ip ospf route`
on `r5` (`N IA` and `N E1` routes).

1. Turn area 1 into a **stub** area (`area 1 stub` on `r3` **and** on `r5`: what happens if only
   one of the two is configured?). Observe on `r5` the disappearance of the external routes and
   the appearance of an inter-area default route. The type 5 LSAs received before the conversion
   stay in `show ip ospf database` of `r5` until they expire: `clear ip ospf process` on `r5`
   makes them disappear (section @@ref:stub@@). `m5` must still reach `internet`.
2. *(bonus)* Turn area 1 into a ***totally stubby*** area (`area 1 stub no-summary` on the ABR
   only), then run `clear ip ospf process` on `r3`: otherwise the summaries it had already sent
   would stay in the area. Look at the routing table of `r5`.
""",
    """
**Solution.**

```
! r5
router ospf
 ospf router-id {rid_r5}
 network {net5} area 1
 network {l35} area 1
 area 1 stub
interface eth0
 ip ospf passive
!
! r3
router ospf
 network {l35} area 1
 area 1 stub no-summary
```

(`area 1 stub` sur `r3` pour l'étape 1, `area 1 stub no-summary` pour le bonus.)

- Avant `stub`, `r5` voit les réseaux de l'aire 0 en `N IA` et les deux routes externes de `r1`
  en `N E1` (`r1` les redistribue avec `metric-type 1`).
- `area 1 stub` d'un seul côté : le drapeau *stub* des Hello diffère, chaque routeur ignore les
  Hello de l'autre et l'adjacence tombe (au plus tard à l'expiration de l'intervalle Dead,
  40 s) ; elle revient quand les deux sont configurés.
- Aire stub : les `N E1` disparaissent de `r5`, remplacées par une route par défaut inter-aire
  (`N IA 0.0.0.0/0`, par `{r3_l35}`). Les deux LSA de type 5 restent dans `show ip ospf database`
  de `r5` (section *AS External Link States*, leur âge continue de croître) sans plus donner de
  route, jusqu'à `clear ip ospf process` sur `r5`. `m5` joint toujours `internet`, par la route
  par défaut.
- *Totally stubby* : après `clear ip ospf process` sur `r3`, il ne reste sur `r5` que ses deux
  réseaux et la route par défaut. Sans ce `clear`, les résumés de type 3 que `r3` avait envoyés
  restent dans l'aire et `r5` garde leurs routes.

Évaluation : `stub_r5_neighbor` (1 point : `r5`, router-id `{rid_r5}`, voit `r3` en `Full` et
`r3` est ABR), `stub_ping_m5` (1 : `m5` joint `m1`), `stub_configuration` (1 : aire 1 stub sur
`r3` et `r5`), `stub_default_route` (1 : route par défaut inter-aire de `r5` par `r3`),
`stub_no_external_route` (1 : `{ext}` connu de `r3`, `r5` en `Full` avec `r3` mais sans aucune
route externe, ni dans `show ip ospf route` ni dans le noyau ; les LSA de type 5 restés dans sa
base ne comptent pas), `stub_no_summary` (bonus, 1 : `no-summary` sur `r3`, plus de route vers
`net1` sur `r5`, `m5` joint `internet`).
""": """
**Solution.**

```
! r5
router ospf
 ospf router-id {rid_r5}
 network {net5} area 1
 network {l35} area 1
 area 1 stub
interface eth0
 ip ospf passive
!
! r3
router ospf
 network {l35} area 1
 area 1 stub no-summary
```

(`area 1 stub` on `r3` for step 1, `area 1 stub no-summary` for the bonus.)

- Before `stub`, `r5` sees the networks of area 0 as `N IA` and the two external routes of `r1`
  as `N E1` (`r1` redistributes them with `metric-type 1`).
- `area 1 stub` on one side only: the *stub* flag of the Hellos differs, each router ignores the
  other's Hellos and the adjacency drops (at the latest when the Dead interval expires, 40 s); it
  comes back when both are configured.
- Stub area: the `N E1` routes disappear from `r5`, replaced by an inter-area default route
  (`N IA 0.0.0.0/0`, via `{r3_l35}`). The two type 5 LSAs stay in `show ip ospf database` of
  `r5` (section *AS External Link States*, their age keeps growing) without giving any route any
  more, until `clear ip ospf process` on `r5`. `m5` still reaches `internet`, through the default
  route.
- *Totally stubby*: after `clear ip ospf process` on `r3`, only its two networks and the default
  route are left on `r5`. Without this `clear`, the type 3 summaries `r3` had sent stay in the
  area and `r5` keeps their routes.

Evaluation: `stub_r5_neighbor` (1 point: `r5`, router-id `{rid_r5}`, sees `r3` in `Full` and
`r3` is an ABR), `stub_ping_m5` (1: `m5` reaches `m1`), `stub_configuration` (1: area 1 stub on
`r3` and `r5`), `stub_default_route` (1: inter-area default route of `r5` via `r3`),
`stub_no_external_route` (1: `{ext}` known to `r3`, `r5` in `Full` with `r3` but without any
external route, neither in `show ip ospf route` nor in the kernel; the type 5 LSAs left in its
database do not count), `stub_no_summary` (bonus, 1: `no-summary` on `r3`, no route to `net1` any
more on `r5`, `m5` reaches `internet`).
""",
    "r5 (5.5.5.5) est en état Full avec r3, qui est ABR": "r5 (5.5.5.5) is in the Full state with r3, which is an ABR",
    "m5 joint m1": "m5 reaches m1",
    "l'aire 1 est stub sur r3 et sur r5": "area 1 is stub on r3 and on r5",
    "r5 reçoit une route par défaut inter-aire de r3": "r5 receives an inter-area default route from r3",
    "r5 n'a aucune route externe (ni dans OSPF ni dans le noyau)": "r5 has no external route (neither in OSPF nor in the kernel)",
    "bonus : aire 1 totally stubby (plus de routes inter-aires sur r5, internet joignable)": "bonus: area 1 totally stubby (no inter-area routes left on r5, internet reachable)",
    "Partie 8 — Authentification MD5": "Part 8 — MD5 authentication",
    "Authentification des échanges OSPF": "Authentication of the OSPF exchanges",
    """
Sans authentification, n'importe quelle machine branchée sur un lien peut injecter des LSA.
Sur ce site, `r1` et `r4` sont voisins par le lien `l14` (`eth0` de chacun). Protégez-le par une
authentification **MD5** (mode interface) :

```
ip ospf authentication message-digest
ip ospf message-digest-key 1 md5 {key}
```

Configurez d'abord une seule extrémité et observez `show ip ospf neighbor` pendant une minute ;
pour en voir la cause dans le journal `/var/log/frr/frr.log`, activez `debug ospf packet hello`
(mode privilégié de `vtysh`). Configurez ensuite l'autre extrémité et vérifiez que l'adjacence
est de nouveau `Full`.
""": """
Without authentication, any machine plugged into a link can inject LSAs. On this site, `r1` and
`r4` are neighbours through the link `l14` (`eth0` of each). Protect it with **MD5**
authentication (interface mode):

```
ip ospf authentication message-digest
ip ospf message-digest-key 1 md5 {key}
```

Configure only one end first and watch `show ip ospf neighbor` for a minute; to see the cause in
the log `/var/log/frr/frr.log`, enable `debug ospf packet hello` (privileged mode of `vtysh`).
Then configure the other end and check that the adjacency is `Full` again.
""",
    """
**Solution.**

```
! r1 et r4
interface eth0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 {key}
```

- Une seule extrémité configurée : chaque routeur rejette les paquets de l'autre (type
  d'authentification différent) ; le voisin disparaît de `show ip ospf neighbor` à l'expiration
  de l'intervalle Dead (40 s). Rien n'est écrit dans le journal, sauf avec
  `debug ospf packet hello` : une ligne par Hello rejeté, `auth-type mismatch, local Null, rcvd
  Cryptographic` sur le routeur non configuré, `local Cryptographic, rcvd Null` sur l'autre.
- Les deux extrémités configurées : l'adjacence remonte jusqu'à `Full` ;
  `show ip ospf interface eth0` sur `r4` affiche *Cryptographic authentication enabled* et
  *Algorithm:MD5*.

Évaluation : `auth_configuration` (2 points, 1 par extrémité : mode `message-digest` sur
l'interface, ou sur toute l'aire 0, et clé numéro 1 égale à `{key}`), `auth_adjacency` (1 :
l'adjacence `r1`–`r4` est `Full` et l'une des extrémités au moins est configurée).
""": """
**Solution.**

```
! r1 and r4
interface eth0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 {key}
```

- Only one end configured: each router rejects the packets of the other (different
  authentication type); the neighbour disappears from `show ip ospf neighbor` when the Dead
  interval expires (40 s). Nothing is written to the log, except with `debug ospf packet hello`:
  one line per rejected Hello, `auth-type mismatch, local Null, rcvd Cryptographic` on the router
  that is not configured, `local Cryptographic, rcvd Null` on the other.
- Both ends configured: the adjacency comes back up to `Full`; `show ip ospf interface eth0` on
  `r4` displays *Cryptographic authentication enabled* and *Algorithm:MD5*.

Evaluation: `auth_configuration` (2 points, 1 per end: `message-digest` mode on the interface,
or on the whole of area 0, and key number 1 equal to `{key}`), `auth_adjacency` (1: the
`r1`–`r4` adjacency is `Full` and at least one of the ends is configured).
""",
    "authentification MD5 (clé 1) sur eth0 de r1 et eth0 de r4": "MD5 authentication (key 1) on eth0 of r1 and eth0 of r4",
    "l'adjacence r1–r4 sur l14 est Full avec l'authentification": "the r1–r4 adjacency on l14 is Full with authentication",
    "Partie 9 — Temporisateurs et convergence": "Part 9 — Timers and convergence",
    "Temporisateurs et temps de convergence": "Timers and convergence time",
    """
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0 ; le coût du lien direct `l14`
vaut {l14_cost} aux deux extrémités, si bien que le trafic entre `m1` et `m4` passe par `r2`.

Sur le lien `l24` (`eth1` de `r2`, `eth2` de `r4`), réglez l'intervalle **Hello** à
**{hello} s** et l'intervalle **Dead** à **{dead} s** (`ip ospf hello-interval`,
`ip ospf dead-interval`, mode interface). Configurez d'abord une seule extrémité et observez
`show ip ospf neighbor` sur `r2` et sur `r4` pendant une minute : que devient l'adjacence ?
Terminez la configuration et vérifiez qu'elle est de nouveau `Full`.

Mesurez ensuite le temps de convergence en lançant `ping m1` depuis `m4` et en provoquant deux
pannes différentes du lien `l24` sur `r4` :

- coupure franche : `ip link set eth2 down` (puis `ip link set eth2 up` pour rétablir) ;
- panne silencieuse : l'interface reste active mais plus rien ne sort de `r4` par `eth2` :
  `tc qdisc add dev eth2 root netem loss 100%` (puis `tc qdisc del dev eth2 root` pour
  rétablir). Observez `show ip ospf neighbor` sur `r2` et sur `r4` pendant la panne.
""": """
On this site, `r1`, `r2` and `r4` form a triangle in area 0; the cost of the direct link `l14`
is {l14_cost} at both ends, so the traffic between `m1` and `m4` goes through `r2`.

On the link `l24` (`eth1` of `r2`, `eth2` of `r4`), set the **Hello** interval to **{hello} s**
and the **Dead** interval to **{dead} s** (`ip ospf hello-interval`, `ip ospf dead-interval`,
interface mode). Configure only one end first and watch `show ip ospf neighbor` on `r2` and on
`r4` for one minute: what happens to the adjacency? Finish the configuration and check that it
is `Full` again.

Then measure the convergence time by running `ping m1` from `m4` and causing two different failures of the link `l24` on `r4`:

- clean cut: `ip link set eth2 down` (then `ip link set eth2 up` to restore it);
- silent failure: the interface stays up but nothing leaves `r4` through `eth2` any more:
  `tc qdisc add dev eth2 root netem loss 100%` (then `tc qdisc del dev eth2 root` to restore
  it). Watch `show ip ospf neighbor` on `r2` and on `r4` during the failure.
""",
    """
**Solution.**

```
! r2
interface eth1
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
! r4
interface eth2
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
```

- Une seule extrémité configurée : les intervalles annoncés dans les Hello diffèrent et chaque
  routeur ignore ceux de l'autre, en l'écrivant dans `/var/log/frr/frr.log` à chaque Hello
  rejeté ; si `r2` a été configuré le premier, `r4` écrit
  `Packet 2.2.2.2 [Hello:RECV]: RouterDeadInterval mismatch on eth2:{r4_l24} (expected 40, but received {dead}).`
  L'adjacence reste pourtant `Full` jusqu'à 40 s : chaque routeur attend, depuis le dernier
  Hello accepté, l'intervalle Dead qui était alors en vigueur (40 s), y compris celui qui a déjà
  le nouveau ({dead} s). Elle tombe alors des deux côtés et le trafic `m1`–`m4` repasse par
  `l14` malgré son coût ; configurer l'autre extrémité avant ces 40 s évite la coupure. Les deux
  extrémités configurées : adjacence `Full`, `show ip ospf interface eth2` sur `r4` affiche
  `Hello {hello}s, Dead {dead}s`.
- Coupure franche (`ip link set eth2 down` sur `r4`) : `r4` le sait aussitôt, inonde un nouveau
  LSA par `l14` et tous les routeurs recalculent : le `ping` ne perd rien, ou un écho tout au
  plus, et passe désormais par `l14`.
- Panne silencieuse (`netem loss 100%` sur `eth2` de `r4`) : l'interface reste active et `r4`
  continue d'envoyer par `eth2` le trafic de `m4`, qui est perdu ; au bout de quelques secondes,
  `ping` affiche aussi des lignes `From r4 … Destination Host Unreachable` : les requêtes ARP de
  `r4` vers `r2` sortent elles aussi par `eth2` et restent sans réponse. Rien ne signale la
  panne : `r2`,
  qui ne reçoit plus les Hello de `r4`, ne le déclare mort qu'à l'expiration de l'intervalle Dead
  (`show ip ospf neighbor` sur `r2` : le *Dead Time* de `r4` descend jusqu'à zéro). Ses propres
  Hello, qui arrivent toujours à `r4`, ne citent alors plus `r4`, qui abandonne l'adjacence à son
  tour et recalcule ses routes : le `ping` reprend par `l14` au bout d'environ {dead} s. Une fois
  le `netem` retiré, l'adjacence se reforme en quelques secondes.

Évaluation : `timers_values` (1 point : Hello {hello} s et Dead {dead} s lus aux deux
extrémités de `l24`), `timers_adjacency` (1 : l'adjacence `r2`–`r4` est `Full` et l'une des
extrémités au moins a les nouveaux temporisateurs).
""": """
**Solution.**

```
! r2
interface eth1
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
! r4
interface eth2
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
```

- Only one end configured: the intervals announced in the Hellos differ and each router ignores
  those of the other, writing it to `/var/log/frr/frr.log` for every rejected Hello; if `r2` was
  configured first, `r4` writes
  `Packet 2.2.2.2 [Hello:RECV]: RouterDeadInterval mismatch on eth2:{r4_l24} (expected 40, but received {dead}).`
  The adjacency still stays `Full` for up to 40 s: each router waits, from the last Hello it
  accepted, for the Dead interval in force at that time (40 s), even the one that already has the
  new one ({dead} s). It then drops on both sides and the `m1`–`m4` traffic goes back through
  `l14` despite its cost; configuring the other end within these 40 s avoids the cut. Both ends
  configured: adjacency `Full`, `show ip ospf interface eth2` on `r4` displays
  `Hello {hello}s, Dead {dead}s`.
- Clean cut (`ip link set eth2 down` on `r4`): `r4` knows it at once, floods a new LSA through
  `l14` and all the routers recompute: the `ping` loses nothing, or one echo at most, and now
  goes through `l14`.
- Silent failure (`netem loss 100%` on `eth2` of `r4`): the interface stays up and `r4` keeps
  sending the traffic of `m4` through `eth2`, where it is lost; after a few seconds, `ping` also
  shows lines `From r4 … Destination Host Unreachable`: the ARP requests of `r4` to `r2` leave
  through `eth2` too and get no answer. Nothing reports the failure: `r2`,
  which no longer receives the Hellos of `r4`, only declares it dead when the Dead interval
  expires (`show ip ospf neighbor` on `r2`: the *Dead Time* of `r4` counts down to zero). Its own
  Hellos, which still reach `r4`, then no longer list `r4`, which in turn drops the adjacency and
  recomputes its routes: the `ping` resumes through `l14` after about {dead} s. Once the `netem`
  is removed, the adjacency comes back in a few seconds.

Evaluation: `timers_values` (1 point: Hello {hello} s and Dead {dead} s read at both ends of
`l24`), `timers_adjacency` (1: the `r2`–`r4` adjacency is `Full` and at least one of the ends has
the new timers).
""",
    "Temps de convergence observés": "Observed convergence times",
    """
Temps avant que `m4` ne joigne de nouveau `m1` après la coupure franche :
@@{link_down:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@

et après la panne silencieuse :
@@{silent:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@
""": """
Time before `m4` reaches `m1` again after the clean cut:
@@{link_down:>less than 5 s>>>moins de 5 s|about the Dead interval>>>environ l'intervalle Dead|more than a minute>>>plus d'une minute|never>>>jamais}@@

and after the silent failure:
@@{silent:>less than 5 s>>>moins de 5 s|about the Dead interval>>>environ l'intervalle Dead|more than a minute>>>plus d'une minute|never>>>jamais}@@
""",
    """
**Solution.** Coupure franche : **moins de 5 s** (la panne est connue immédiatement). Panne
silencieuse : **environ l'intervalle Dead** ({dead} s ici) : rien ne signale la panne, il faut que
`r2` reste {dead} s sans Hello de `r4` pour que l'adjacence tombe et que les routes changent.

Évaluation : `convergence_link_down` et `convergence_silent_failure` (1 point chacune,
évaluation de l'enseignant seulement).
""": """
**Solution.** Clean cut: **less than 5 s** (the failure is known immediately). Silent failure:
**about the Dead interval** ({dead} s here): nothing reports the failure, `r2` has to go {dead} s
without a Hello from `r4` for the adjacency to drop and the routes to change.

Evaluation: `convergence_link_down` and `convergence_silent_failure` (1 point each,
instructor's evaluation only).
""",
    "Hello {hello} s / Dead {dead} s sur les deux extrémités de l24": "Hello {hello} s / Dead {dead} s at both ends of l24",
    "l'adjacence r2–r4 sur l24 est Full avec les nouveaux temporisateurs": "the r2–r4 adjacency on l24 is Full with the new timers",
    "convergence après une coupure franche": "convergence after a clean cut",
    "convergence après une panne silencieuse": "convergence after a silent failure",
}, 'de': {
    "OSPF : routage dynamique": "OSPF: dynamisches Routing",
    "Partie 1 : rien à configurer, les réponses du formulaire": "Teil 1: nichts zu konfigurieren, die Antworten des Formulars",
    "Partie 2 : r3 et r4 du site a0 dans l'aire 0": "Teil 2: r3 und r4 des Standorts a0 in Area 0",
    "Partie 3 : coûts du site co": "Teil 3: Kosten des Standorts co",
    "Partie 4 : r3 DR et r1 BDR du site dr": "Teil 4: r3 als DR und r1 als BDR des Standorts dr",
    "Partie 5 : aire 2 et agrégation du site a2": "Teil 5: Area 2 und Zusammenfassung des Standorts a2",
    "Partie 6 : r1 du site ex devient ASBR": "Teil 6: r1 des Standorts ex wird ASBR",
    "Partie 7 : aire 1 totally stubby du site st (bonus compris)": "Teil 7: Area 1 des Standorts st Totally Stubby (Bonus inbegriffen)",
    "Partie 8 : MD5 sur le lien l14 du site au": "Teil 8: MD5 auf dem Link l14 des Standorts au",
    "Partie 9 : temporisateurs de l24 du site ti": "Teil 9: Timer von l24 des Standorts ti",
    "Solution de toutes les parties, bonus compris": "Lösung aller Teile, Bonus inbegriffen",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Principe d'OSPF": "Grundprinzip von OSPF",
    """
**OSPF** (*Open Shortest Path First* ; RFC 2328 pour la version 2, celle d'IPv4) est un protocole
de routage **dynamique** : les routeurs s'échangent la description du réseau, calculent eux-mêmes
leurs tables de routage et les recalculent quand un lien apparaît ou disparaît. C'est un protocole
**intérieur** (IGP), utilisé au sein d'un même domaine administratif, et un protocole à **état de
liens** (*link state*) :

- chaque routeur découvre ses **voisins** grâce à des paquets **Hello** envoyés périodiquement
  en multicast (`224.0.0.5`) ; OSPF est transporté directement dans IP (protocole numéro 89),
  sans TCP ni UDP ;
- chaque routeur décrit ses liens dans des **LSA** (*Link State Advertisements*) qui sont
  **inondés** (*flooding*) à tous les routeurs de l'aire ;
- tous les routeurs d'une aire possèdent donc la même **base de données** (LSDB) et calculent
  chacun, avec l'algorithme de **Dijkstra** (SPF), l'arbre des plus courts chemins vers toutes
  les destinations ;
- les meilleures routes sont installées dans la table de routage du noyau (`ip route`, où
  elles apparaissent avec `proto ospf` ; leur distance administrative est 110).

### @@sec:cost@@ Le coût des chemins

Le **coût** d'un chemin est la somme des coûts des interfaces *de sortie* traversées : il se
règle donc séparément dans chaque sens. Par défaut FRR calcule le coût d'une interface par
`coût = bande_passante_de_référence / bande_passante_de_l'interface` (arrondi, minimum 1). La
référence vaut 100 000 Mbit/s et une interface virtuelle d'un conteneur annonce 10 000 Mbit/s : le
coût par défaut y est donc **10**. On peut :

- fixer le coût d'une interface : `ip ospf cost N` (mode `interface ethX`) ; il l'emporte sur
  le coût calculé ;
- changer la référence : `auto-cost reference-bandwidth N` (mode `router ospf`, N en Mbit/s),
  à faire sur **tous** les routeurs du domaine pour que les coûts restent comparables ;
- déclarer la bande passante d'une interface : `bandwidth N` (mode `interface`, N en Mbit/s).

Lorsque plusieurs chemins ont le même coût, OSPF installe **tous** les prochains sauts
(*ECMP*, *Equal-Cost Multi-Path*) : la route apparaît avec plusieurs `nexthop` dans `ip route`.
""": """
**OSPF** (*Open Shortest Path First*; RFC 2328 für Version 2, die von IPv4) ist ein **dynamisches**
Routingprotokoll: Die Router tauschen die Beschreibung des Netzes aus, berechnen ihre
Routingtabellen selbst und berechnen sie neu, wenn ein Link hinzukommt oder wegfällt. Es ist ein
**internes** Protokoll (IGP), das innerhalb einer einzigen administrativen Domäne eingesetzt wird,
und ein Protokoll vom Typ **Link State** (*Verbindungszustand*):

- jeder Router entdeckt seine **Nachbarn** mithilfe von **Hello**-Paketen, die periodisch
  per Multicast (`224.0.0.5`) gesendet werden; OSPF wird direkt in IP transportiert
  (Protokollnummer 89), ohne TCP oder UDP;
- jeder Router beschreibt seine Links in **LSAs** (*Link State Advertisements*), die an alle
  Router der Area **geflutet** werden (*flooding*);
- alle Router einer Area besitzen daher dieselbe **Datenbank** (LSDB) und berechnen jeweils
  mit dem **Dijkstra**-Algorithmus (SPF) den Baum der kürzesten Pfade zu allen Zielen;
- die besten Routen werden in die Routingtabelle des Kernels eingetragen (`ip route`, wo
  sie mit `proto ospf` erscheinen; ihre administrative Distanz beträgt 110).

### @@sec:cost@@ Die Kosten eines Pfades

Die **Kosten** eines Pfades sind die Summe der Kosten der durchlaufenen *ausgehenden* Interfaces:
Sie werden daher für jede Richtung getrennt festgelegt. Standardmäßig berechnet FRR die Kosten
eines Interfaces nach `Kosten = Referenzbandbreite / Interface-Bandbreite` (gerundet,
mindestens 1). Die Referenz beträgt 100.000 Mbit/s, und ein virtuelles Interface eines Containers
meldet 10.000 Mbit/s: Die Standardkosten betragen dort also **10**. Man kann:

- die Kosten eines Interfaces festlegen: `ip ospf cost N` (Modus `interface ethX`); sie haben
  Vorrang vor den berechneten Kosten;
- die Referenz ändern: `auto-cost reference-bandwidth N` (Modus `router ospf`, N in Mbit/s),
  und zwar auf **allen** Routern der Domäne, damit die Kosten vergleichbar bleiben;
- die Bandbreite eines Interfaces angeben: `bandwidth N` (Modus `interface`, N in Mbit/s).

Haben mehrere Pfade dieselben Kosten, installiert OSPF **alle** Next Hops
(*ECMP*, *Equal-Cost Multi-Path*): Die Route erscheint in `ip route` mit mehreren `nexthop`.
""",
    "Voisinage et adjacences": "Nachbarn und Adjazenzen",
    """
Deux routeurs deviennent voisins si leurs Hello sont compatibles : même **aire**, même
**intervalle Hello**, même **intervalle Dead**, même type d'aire (stub ou non), même
authentification, même préfixe sur le lien. La relation passe par les états `Down`,
`Init` (j'entends le voisin), `2-Way` (il m'entend aussi), `ExStart`, `Exchange`, `Loading`
(échange des bases) et enfin **`Full`** (bases synchronisées).

### @@sec:dr@@ DR et BDR

Sur un réseau à diffusion (Ethernet) les routeurs élisent un **DR** (*Designated Router*)
et un **BDR** (*Backup DR*) ; les autres routeurs (`DROther`) ne forment une adjacence
complète qu'avec le DR et le BDR (ils restent en `2-Way` entre eux), ce qui limite le nombre
d'adjacences et le trafic d'inondation. Le DR décrit le réseau dans un LSA de type 2 ; les
`DROther` lui écrivent à l'adresse `224.0.0.6`. L'élection se fait sur la **priorité**
(`ip ospf priority N` en mode interface, 1 par défaut, 0 = jamais DR ni BDR) puis, à priorité
égale, sur le **router-id** le plus grand. Elle **n'est pas préemptive** : un routeur qui arrive
avec une meilleure priorité ne détrône pas le DR en place ; il faut relancer le processus
(`clear ip ospf process`) sur les routeurs qui tiennent les rôles pour provoquer une nouvelle
élection. Seule exception : un DR dont la priorité passe à 0 démissionne aussitôt, le BDR prend
sa place et un nouveau BDR est élu. Un routeur qui démarre attend la durée de l'intervalle Dead
(*Wait timer*) avant de se déclarer DR ou BDR.

### @@sec:router-id@@ Le router-id

Le **router-id** identifie le routeur dans la base de données ; il s'écrit comme une adresse
IPv4 mais n'en est pas une. S'il n'est pas configuré (`ospf router-id A.B.C.D`, mode
`router ospf`), FRR prend la plus grande adresse IP des interfaces du routeur au démarrage. Si
des adjacences sont déjà établies, un changement de router-id n'est appliqué qu'après
`clear ip ospf process` : mieux vaut le fixer avant les commandes `network`.
""": """
Zwei Router werden Nachbarn, wenn ihre Hellos kompatibel sind: gleiche **Area**, gleiches
**Hello-Intervall**, gleiches **Dead-Intervall**, gleicher Area-Typ (Stub oder
nicht), gleiche Authentifizierung, gleiches Präfix auf dem Link. Die Beziehung durchläuft die
Zustände `Down`, `Init` (ich höre den Nachbarn), `2-Way` (er hört mich auch), `ExStart`,
`Exchange`, `Loading` (Austausch der Datenbanken) und schließlich **`Full`** (Datenbanken
synchronisiert).

### @@sec:dr@@ DR und BDR

In einem Broadcast-Netz (Ethernet) wählen die Router einen **DR** (*Designated Router*)
und einen **BDR** (*Backup DR*); die übrigen Router (`DROther`) bilden nur mit dem DR und dem
BDR eine vollständige Nachbarschaft (untereinander bleiben sie in `2-Way`), was die Zahl der
Nachbarschaften und den Flooding-Verkehr begrenzt. Der DR beschreibt das Netz in einem LSA vom
Typ 2; die `DROther` wenden sich über die Adresse `224.0.0.6` an ihn. Die Wahl erfolgt nach der
**Priorität** (`ip ospf priority N` im Interface-Modus, standardmäßig 1, 0 = nie DR oder BDR)
und dann, bei gleicher Priorität, nach der höchsten **Router-ID**. Sie ist **nicht präemptiv**:
Ein Router, der mit einer besseren Priorität hinzukommt, verdrängt den amtierenden DR nicht;
um eine neue Wahl auszulösen, muss man den Prozess (`clear ip ospf process`) auf den Routern
neu starten, die die Rollen innehaben. Einzige Ausnahme: Ein DR, dessen Priorität auf 0 sinkt, tritt
sofort zurück; der BDR nimmt seinen Platz ein, und ein neuer BDR wird gewählt. Ein startender Router wartet die Dauer des
Dead-Intervalls ab (*Wait timer*), bevor er sich zum DR oder BDR erklärt.

### @@sec:router-id@@ Die Router-ID

Die **Router-ID** identifiziert den Router in der Datenbank; sie wird wie eine IPv4-Adresse
geschrieben, ist aber keine. Ist sie nicht konfiguriert (`ospf router-id A.B.C.D`, Modus
`router ospf`), nimmt FRR beim Start die höchste IP-Adresse der Interfaces des Routers. Sind
bereits Nachbarschaften aufgebaut, wird eine Änderung der Router-ID erst nach
`clear ip ospf process` wirksam: Man legt sie besser vor den `network`-Befehlen fest.
""",
    "Authentification": "Authentifizierung",
    """
Sans authentification, n'importe quelle machine branchée sur un lien peut se faire passer pour
un routeur et injecter des LSA. OSPFv2 prévoit trois modes : aucun (par défaut), mot de passe
en clair, et **MD5** : chaque paquet porte un condensat calculé avec une clé partagée (les
paquets sont signés, pas chiffrés). En mode interface :

```
ip ospf authentication message-digest          # mode MD5 sur cette interface
ip ospf message-digest-key 1 md5 SECRET        # clé numéro 1 (16 caractères au plus)
```

Le numéro de clé et la clé doivent être les mêmes aux deux extrémités ; `area N authentication
message-digest` (mode `router ospf`) active le mode MD5 sur toutes les interfaces d'une aire,
les clés restant à définir par interface. Un paquet mal authentifié est ignoré sans rien écrire
dans le journal : l'adjacence tombe à l'expiration de l'intervalle Dead. Pour en voir la cause,
`debug ospf packet hello` (mode privilégié de `vtysh`) écrit dans le journal une ligne par Hello
rejeté (`auth-type mismatch, local Null, rcvd Cryptographic`) ; `no debug ospf packet hello`
l'arrête. MD5 est aujourd'hui considéré comme faible ; la RFC 5709 le remplace par HMAC-SHA.
""": """
Ohne Authentifizierung kann sich jede an einen Link angeschlossene Maschine als Router ausgeben
und LSAs einschleusen. OSPFv2 sieht drei Modi vor: keine (Standard), Klartextpasswort und
**MD5**: Jedes Paket trägt einen mit einem gemeinsamen Schlüssel berechneten Hashwert (die
Pakete werden signiert, nicht verschlüsselt). Im Interface-Modus:

```
ip ospf authentication message-digest          # MD5-Modus auf diesem Interface
ip ospf message-digest-key 1 md5 SECRET        # Schlüssel Nummer 1 (höchstens 16 Zeichen)
```

Schlüsselnummer und Schlüssel müssen an beiden Enden gleich sein;
`area N authentication message-digest` (Modus `router ospf`) aktiviert den MD5-Modus auf allen
Interfaces einer Area, wobei die Schlüssel weiterhin pro Interface festzulegen sind. Ein falsch
authentifiziertes Paket wird ignoriert, ohne dass etwas ins Log geschrieben wird: Die
Nachbarschaft bricht nach Ablauf des Dead-Intervalls zusammen. Um die Ursache zu sehen, schreibt
`debug ospf packet hello` (privilegierter Modus von `vtysh`) für jedes verworfene Hello eine Zeile
ins Log (`auth-type mismatch, local Null, rcvd Cryptographic`); `no debug ospf packet hello`
beendet das. MD5 gilt heute als schwach; RFC 5709 ersetzt es durch HMAC-SHA.
""",
    "Temporisateurs et convergence": "Timer und Konvergenz",
    """
Un routeur envoie un Hello sur chaque interface toutes les **10 s** (*intervalle Hello*) et
déclare un voisin mort s'il n'en a rien reçu pendant **40 s** (*intervalle Dead*, quatre Hello
par défaut). Ils se règlent par interface (`ip ospf hello-interval N`, `ip ospf dead-interval N`)
et doivent être **identiques aux deux extrémités** : sinon chaque routeur ignore les Hello de
l'autre, en l'écrivant dans `frr.log` à chaque Hello rejeté (par exemple
`RouterDeadInterval mismatch on eth1:… (expected 40, but received 24)`). L'adjacence ne tombe
pourtant qu'à l'expiration de l'intervalle Dead en vigueur au dernier Hello accepté : en partant
des valeurs par défaut, au bout de 40 s, même du côté qui vient de passer à un intervalle plus
court.

Le temps de **convergence** après une panne dépend de la façon dont elle est détectée :

- **coupure franche** (l'interface passe à l'état *down*) : le routeur le sait immédiatement,
  inonde un nouveau LSA et tous recalculent leurs routes — une à deux secondes ;
- **panne silencieuse** (l'interface reste *up* mais le voisin ne répond plus : switch
  intermédiaire, filtre, processus bloqué) : seule l'absence de Hello la révèle, au bout de
  l'intervalle Dead.

Réduire les temporisateurs accélère la détection au prix de plus de trafic et de fausses
alertes sur un lien chargé ; les réseaux qui visent une détection en moins d'une seconde
utilisent BFD (*Bidirectional Forwarding Detection*).
""": """
Ein Router sendet auf jedem Interface alle **10 s** ein Hello (*Hello-Intervall*) und erklärt
einen Nachbarn für tot, wenn er **40 s** lang nichts von ihm empfangen hat (*Dead-Intervall*,
standardmäßig vier Hellos). Beide werden pro Interface eingestellt (`ip ospf hello-interval N`,
`ip ospf dead-interval N`) und müssen **an beiden Enden identisch** sein: Andernfalls ignoriert
jeder Router die Hellos des anderen und schreibt das bei jedem abgewiesenen Hello in `frr.log`
(zum Beispiel `RouterDeadInterval mismatch on eth1:… (expected 40, but received 24)`). Die
Nachbarschaft bricht trotzdem erst nach Ablauf des Dead-Intervalls zusammen, das beim letzten
akzeptierten Hello galt: ausgehend von den Standardwerten nach 40 s, auch auf der Seite, die
gerade auf ein kürzeres Intervall umgestellt hat.

Die Zeit bis zur **Konvergenz** nach einem Ausfall hängt davon ab, wie dieser erkannt wird:

- **harte Unterbrechung** (das Interface geht in den Zustand *down*): Der Router weiß es sofort,
  flutet ein neues LSA, und alle berechnen ihre Routen neu — ein bis zwei Sekunden;
- **stiller Ausfall** (das Interface bleibt *up*, aber der Nachbar antwortet nicht mehr: Switch
  dazwischen, Filter, blockierter Prozess): Nur das Ausbleiben der Hellos verrät ihn, nach
  Ablauf des Dead-Intervalls.

Kürzere Timer beschleunigen die Erkennung um den Preis von mehr Verkehr und von Fehlalarmen auf
einem ausgelasteten Link; Netze, die eine Erkennung in weniger als einer Sekunde anstreben,
setzen BFD ein (*Bidirectional Forwarding Detection*).
""",
    "Aires et types de routes": "Areas und Routentypen",
    """
Pour limiter la taille des bases de données et le nombre de calculs SPF, un domaine OSPF
est découpé en **aires**. L'aire **0** (`0.0.0.0`) est le **backbone** ; toute autre aire
doit lui être directement rattachée par au moins un **ABR** (*Area Border Router*), qui
possède des interfaces dans les deux aires et **résume** les réseaux d'une aire vers l'autre.
Une interface appartient à une seule aire (`network PREFIXE area N` en mode `router ospf`, ou
`ip ospf area N` en mode interface) ; les deux extrémités d'un lien sont dans la même aire. Un
routeur emploie l'une ou l'autre forme, pas les deux : tant qu'il reste des commandes `network`,
FRR refuse `ip ospf area` (*Please remove all network commands first.*).

| LSA | nom | émis par | portée |
|-----|-----|----------|--------|
| type 1 | *Router* | chaque routeur : ses liens et leurs coûts | son aire |
| type 2 | *Network* | le DR d'un réseau à diffusion : les routeurs du réseau | son aire |
| type 3 | *Summary* | un ABR : un préfixe d'une autre aire | une aire |
| type 4 | *ASBR Summary* | un ABR : où se trouve un ASBR d'une autre aire | une aire |
| type 5 | *AS External* | un ASBR : un préfixe extérieur au domaine | tout le domaine, hors aires stub |

Les routes calculées se classent en quatre types, par ordre de préférence :

| type | `show ip ospf route` (FRR) | notation usuelle | signification |
|------|----------------------------|------------------|---------------|
| intra-aire | `N` | `O` | réseau de l'une des aires du routeur |
| inter-aire | `N IA` | `O IA` | réseau d'une autre aire, résumé par un ABR |
| externe de type 1 | `N E1` | `O E1` | métrique = coût externe + coût interne jusqu'à l'ASBR |
| externe de type 2 | `N E2` | `O E2` | métrique = coût externe seul, quel que soit l'éloignement de l'ASBR |

`show ip route` (la table de zebra) marque toutes ces routes d'un simple `O`, suivi de
`[110/métrique]`.

### @@sec:range@@ Agrégation

Un ABR peut **agréger** les préfixes d'une aire : `area N range PREFIXE` (mode `router ospf`)
remplace, dans ce qu'il annonce aux autres aires, tous les réseaux de l'aire N contenus dans
PREFIXE par ce seul préfixe. Les tables des autres aires sont plus courtes et une instabilité
à l'intérieur de l'aire N ne s'y propage plus. Le plan d'adressage doit s'y prêter : des
réseaux contigus, contenus dans un préfixe qui ne couvre rien d'autre.

### @@sec:external@@ Routes externes

Un **ASBR** (*AS Boundary Router*) injecte dans OSPF des routes venues d'ailleurs (routes
statiques, réseaux connectés hors OSPF, autre protocole) sous forme de LSA de type 5 :

```
router ospf
 redistribute static                 # les routes statiques de FRR (« ip route … » dans vtysh)
 redistribute connected              # les réseaux connectés qui ne sont pas dans OSPF
 default-information originate       # annonce la route par défaut que possède le routeur
```

Les routes redistribuées sont de type **E2** avec une métrique de 20 par défaut
(`redistribute static metric N metric-type 1` pour les changer). `redistribute static` ne
concerne que les routes statiques déclarées dans FRR : une route ajoutée par `ip route add`
est une route du noyau (`redistribute kernel`).

### @@sec:stub@@ Aires stub

Une aire **stub** (`area N stub` sur **tous** ses routeurs : c'est un champ des Hello, deux
voisins en désaccord ne forment pas d'adjacence) ne reçoit pas les routes externes : l'ABR y
injecte à la place une route par défaut inter-aire. Une aire ***totally stubby***
(`area N stub no-summary`, sur l'ABR seulement) ne reçoit même plus les routes inter-aires :
ses routeurs ne connaissent que leur aire et la route par défaut. Une aire stub ne peut pas
contenir d'ASBR ni être le backbone.

Avec FRR, une aire qui change de type garde les LSA reçus avant le changement jusqu'à leur
expiration (une heure). Après `area N stub`, les LSA de type 5 restent dans la base des routeurs
de l'aire, mais ne donnent plus de route. Après `no-summary` ajouté à une aire déjà stub, les
résumés de type 3 que l'ABR avait envoyés restent dans l'aire et donnent toujours leurs routes.
`clear ip ospf process`, sur l'ABR pour les résumés et sur le routeur interne pour les LSA de
type 5, repart d'une base propre.
""": """
Um die Größe der Datenbanken und die Zahl der SPF-Berechnungen zu begrenzen, wird eine
OSPF-Domäne in **Areas** unterteilt. Die Area **0** (`0.0.0.0`) ist der **Backbone**; jede
andere Area muss über mindestens einen **ABR** (*Area Border Router*) direkt an ihn angebunden
sein, der Interfaces in beiden Areas besitzt und die Netze der einen Area für die andere
**zusammenfasst**. Ein Interface gehört zu genau einer Area (`network PRÄFIX area N` im Modus
`router ospf` oder `ip ospf area N` im Interface-Modus); die beiden Enden eines Links liegen in
derselben Area. Ein Router verwendet die eine oder die andere Form, nicht beide: Solange noch
`network`-Befehle vorhanden sind, lehnt FRR `ip ospf area` ab (*Please remove all network commands
first.*).

| LSA | Name | erzeugt von | Geltungsbereich |
|-----|-----|----------|--------|
| Typ 1 | *Router* | jedem Router: seine Links und deren Kosten | seine Area |
| Typ 2 | *Network* | dem DR eines Broadcast-Netzes: die Router des Netzes | seine Area |
| Typ 3 | *Summary* | einem ABR: ein Präfix einer anderen Area | eine Area |
| Typ 4 | *ASBR Summary* | einem ABR: wo sich ein ASBR einer anderen Area befindet | eine Area |
| Typ 5 | *AS External* | einem ASBR: ein Präfix außerhalb der Domäne | die ganze Domäne, außer Stub-Areas |

Die berechneten Routen werden in vier Typen eingeteilt, in der Reihenfolge ihrer Bevorzugung:

| Typ | `show ip ospf route` (FRR) | übliche Notation | Bedeutung |
|------|----------------------------|------------------|---------------|
| Intra-Area | `N` | `O` | Netz einer der Areas des Routers |
| Inter-Area | `N IA` | `O IA` | Netz einer anderen Area, von einem ABR zusammengefasst |
| extern, Typ 1 | `N E1` | `O E1` | Metrik = externe Kosten + interne Kosten bis zum ASBR |
| extern, Typ 2 | `N E2` | `O E2` | Metrik = nur die externen Kosten, unabhängig von der Entfernung zum ASBR |

`show ip route` (die Tabelle von zebra) kennzeichnet alle diese Routen mit einem einfachen `O`,
gefolgt von `[110/Metrik]`.

### @@sec:range@@ Aggregation

Ein ABR kann die Präfixe einer Area **aggregieren**: `area N range PRÄFIX` (Modus `router ospf`)
ersetzt in dem, was er den anderen Areas ankündigt, alle in PRÄFIX enthaltenen Netze der Area N
durch dieses eine Präfix. Die Tabellen der anderen Areas werden kürzer, und eine Instabilität
innerhalb der Area N breitet sich nicht mehr dorthin aus. Der Adressplan muss sich dafür eignen:
zusammenhängende Netze, enthalten in einem Präfix, das nichts anderes abdeckt.

### @@sec:external@@ Externe Routen

Ein **ASBR** (*AS Boundary Router*) speist Routen anderer Herkunft (statische Routen, direkt
verbundene Netze außerhalb von OSPF, ein anderes Protokoll) in Form von LSAs vom Typ 5 in OSPF
ein:

```
router ospf
 redistribute static                 # die statischen Routen von FRR („ip route …“ in vtysh)
 redistribute connected              # die direkt verbundenen Netze, die nicht in OSPF sind
 default-information originate       # kündigt die Default-Route an, die der Router besitzt
```

Redistribuierte Routen sind vom Typ **E2**, standardmäßig mit der Metrik 20
(`redistribute static metric N metric-type 1`, um beides zu ändern). `redistribute static`
betrifft nur die in FRR deklarierten statischen Routen: Eine mit `ip route add` hinzugefügte
Route ist eine Kernel-Route (`redistribute kernel`).

### @@sec:stub@@ Stub-Areas

Eine **Stub**-Area (`area N stub` auf **allen** ihren Routern: Das ist ein Feld der Hellos, zwei
Nachbarn mit abweichender Einstellung bilden keine Nachbarschaft) empfängt keine externen
Routen: Der ABR speist dort stattdessen eine Inter-Area-Default-Route ein. Eine
***Totally-Stubby***-Area (`area N stub no-summary`, nur auf dem ABR) empfängt nicht einmal mehr
die Inter-Area-Routen: Ihre Router kennen nur ihre eigene Area und die Default-Route. Eine
Stub-Area kann weder einen ASBR enthalten noch der Backbone sein.

Mit FRR behält eine Area, die ihren Typ ändert, die vor der Änderung empfangenen LSAs bis zu ihrem
Ablauf (eine Stunde). Nach `area N stub` bleiben die LSAs vom Typ 5 in der Datenbank der Router der
Area, liefern aber keine Route mehr. Nach einem `no-summary`, das einer bereits als Stub
konfigurierten Area hinzugefügt wird, bleiben die Summaries vom Typ 3, die der ABR gesendet hatte,
in der Area und liefern weiterhin ihre Routen. `clear ip ospf process`, auf dem ABR für die
Summaries und auf dem internen Router für die LSAs vom Typ 5, beginnt wieder mit einer sauberen
Datenbank.
""",
    "FRR et vtysh": "FRR und vtysh",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec
le noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ospfd` (`systemctl status frr` ; les démons lancés sont choisis dans
`/etc/frr/daemons`). On les configure avec le shell **`vtysh`**, dont la syntaxe est proche de
celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router ospf                       #   processus OSPF (prompt : routeur(config-router)#)
  ospf router-id 192.0.2.1
  network 198.51.100.0/24 area 0   #   active OSPF sur les interfaces de ce réseau, dans l'aire 0
  exit
 interface eth0                    #   paramètres d'une interface (prompt : routeur(config-if)#)
  ip ospf passive                  #   n'envoie pas de Hello sur eth0 (mais annonce son réseau)
  exit
 interface eth1
  ip ospf cost 50
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

On supprime une ligne de configuration en la préfixant par `no` (`no network … area 0`).
Une commande peut aussi être passée directement depuis le shell Linux :
`vtysh -c "show ip ospf neighbor"`. Une interface **passive** est annoncée dans OSPF mais
n'émet aucun Hello : c'est le réglage d'un réseau d'hôtes, où aucun routeur n'est attendu.
L'ancienne forme `passive-interface ethX` (mode `router ospf`) est encore acceptée, mais FRR la
dit obsolète (*This command is deprecated, because it is not VRF-aware.*) et
`show running-config` l'écrit de toute façon `ip ospf passive` sous l'interface.

Commandes d'observation utiles :

```
show ip ospf                       # router-id, aires, rôle ABR/ASBR
show ip ospf interface [ethX]      # aire, coût, état DR/BDR/DROther, temporisateurs, voisins
show ip ospf neighbor              # voisins et état de la relation
show ip ospf database              # base de données des LSA
show ip ospf route                 # table de routage calculée par OSPF (N, N IA, N E1, N E2)
show ip route                      # table de routage complète (vue de zebra)
clear ip ospf process              # redémarre le processus OSPF (mode privilégié)
```

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) et
[vtysh](https://docs.frrouting.org/en/latest/vtysh.html).
""": """
**FRRouting** (FRR) ist eine Suite von Routing-Daemons für Linux: `zebra` (die Schnittstelle zum
Kernel: Er trägt dort die gewählten Routen ein), `staticd` (die statischen Routen) und ein
Daemon pro Protokoll, hier `ospfd` (`systemctl status frr`; welche Daemons gestartet werden, wird
in `/etc/frr/daemons` festgelegt). Man konfiguriert sie mit der Shell **`vtysh`**, deren Syntax
der von Cisco-Geräten ähnelt:

```
vtysh                              # öffnet die Shell (Prompt: router#)
show running-config                # aktuelle Konfiguration
configure terminal                 # wechselt in den Konfigurationsmodus (Prompt: router(config)#)
 router ospf                       #   OSPF-Prozess (Prompt: router(config-router)#)
  ospf router-id 192.0.2.1
  network 198.51.100.0/24 area 0   #   aktiviert OSPF auf den Interfaces dieses Netzes, in Area 0
  exit
 interface eth0                    #   Einstellungen eines Interfaces (Prompt: router(config-if)#)
  ip ospf passive                  #   sendet kein Hello auf eth0 (kündigt aber sein Netz an)
  exit
 interface eth1
  ip ospf cost 50
  exit
 end                               # zurück in den privilegierten Modus
write                              # speichert in /etc/frr/frr.conf
```

Man entfernt eine Konfigurationszeile, indem man ihr `no` voranstellt (`no network … area 0`).
Ein Befehl kann auch direkt aus der Linux-Shell übergeben werden:
`vtysh -c "show ip ospf neighbor"`. Ein **passives** Interface wird in OSPF angekündigt, sendet
aber kein Hello: Das ist die Einstellung für ein Host-Netz, in dem kein Router erwartet wird.
Die ältere Form `passive-interface ethX` (Modus `router ospf`) wird noch angenommen, FRR nennt
sie aber veraltet (*This command is deprecated, because it is not VRF-aware.*), und
`show running-config` schreibt sie ohnehin als `ip ospf passive` unter das Interface.

Nützliche Befehle zur Beobachtung:

```
show ip ospf                       # Router-ID, Areas, Rolle ABR/ASBR
show ip ospf interface [ethX]      # Area, Kosten, Zustand DR/BDR/DROther, Timer, Nachbarn
show ip ospf neighbor              # Nachbarn und Zustand der Beziehung
show ip ospf database              # LSA-Datenbank
show ip ospf route                 # von OSPF berechnete Routingtabelle (N, N IA, N E1, N E2)
show ip route                      # vollständige Routingtabelle (Sicht von zebra)
clear ip ospf process              # startet den OSPF-Prozess neu (privilegierter Modus)
```

Dokumentation: [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) und
[vtysh](https://docs.frrouting.org/en/latest/vtysh.html).
""",
    "Diagnostic": "Diagnose",
    """
- `ip route` sur un routeur ou un hôte : les routes apprises par OSPF portent `proto ospf` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX ip proto 89` : observation des paquets OSPF (un Hello par intervalle) ;
- `/var/log/frr/frr.log` : journal des démons FRR ; les erreurs de `zebra` *IPv6 is disabled on
  nexthop device* et *Failed to install Nexthop* y sont sans conséquence (IPv6 est désactivé dans
  les machines du TP) ; `debug ospf packet hello` y ajoute la cause des Hello rejetés.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucun voisin sur un lien | OSPF pas activé sur l'interface (`network`), interface passive, aires différentes, temporisateurs ou authentification différents, aire stub d'un seul côté |
| `frr.log` : `RouterDeadInterval mismatch` à chaque Hello | intervalles Dead différents aux deux extrémités ; le voisin reste `Full` jusqu'à l'expiration de l'ancien intervalle Dead, puis disparaît |
| voisin bloqué en `Init` | il ne reçoit pas nos Hello (filtre dans un seul sens) |
| voisin en `2-Way` | normal entre deux `DROther` d'un réseau à diffusion |
| voisin bloqué en `ExStart` / `Exchange` | MTU différentes aux deux extrémités |
| voisins `Full` mais route absente | réseau non annoncé (`network`), agrégation, aire stub, route non redistribuée |
| le DR n'est pas celui attendu | élection non préemptive : `clear ip ospf process` sur le DR et le BDR en place |
""": """
- `ip route` auf einem Router oder einem Host: Die über OSPF gelernten Routen tragen `proto ospf`;
- `traceroute -n IP` von einem Host aus: der tatsächlich genommene Pfad;
- `tcpdump -ni ethX ip proto 89`: Beobachtung der OSPF-Pakete (ein Hello pro Intervall);
- `/var/log/frr/frr.log`: Log der FRR-Daemons; die Fehler von `zebra` *IPv6 is disabled on
  nexthop device* und *Failed to install Nexthop* sind dort folgenlos (IPv6 ist in den Maschinen
  des Labors deaktiviert); `debug ospf packet hello` fügt die Ursache der verworfenen Hellos hinzu.

| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| kein Nachbar auf einem Link | OSPF auf dem Interface nicht aktiviert (`network`), passives Interface, unterschiedliche Areas, unterschiedliche Timer oder Authentifizierung, Stub-Area nur auf einer Seite |
| `frr.log`: `RouterDeadInterval mismatch` bei jedem Hello | unterschiedliche Dead-Intervalle an den beiden Enden; der Nachbar bleibt `Full`, bis das alte Dead-Intervall abläuft, und verschwindet dann |
| Nachbar hängt in `Init` | er empfängt unsere Hellos nicht (Filter in nur einer Richtung) |
| Nachbar in `2-Way` | normal zwischen zwei `DROther` eines Broadcast-Netzes |
| Nachbar hängt in `ExStart` / `Exchange` | unterschiedliche MTU an den beiden Enden |
| Nachbarn `Full`, aber Route fehlt | Netz nicht angekündigt (`network`), Aggregation, Stub-Area, Route nicht redistribuiert |
| der DR ist nicht der erwartete | nicht präemptive Wahl: `clear ip ospf process` auf dem amtierenden DR und BDR |
""",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente OSPF (état de liens, coûts, voisinage, DR et BDR,
aires, routes externes, authentification, temporisateurs), la configuration de FRR avec `vtysh`
et les commandes de diagnostic.

**Le réseau.** Ce TP met en œuvre OSPF avec la suite logicielle **FRRouting** (FRR), installée
et démarrée sur tous les routeurs. Il est formé de **huit sites indépendants**, un par partie
(les parties 1 et 2 partagent le site `a0`) : chaque site a ses propres routeurs et ses propres
hôtes, et ses machines portent son nom en préfixe (`a0_r3` est le routeur `r3` du site `a0`).
Les couleurs du schéma repèrent les aires : l'aire 0 en bleu, l'aire 1 en vert, l'aire 2 en
jaune. Les hôtes `mX` sont de simples machines dont la route par défaut pointe vers leur routeur.

| site | partie | routeurs déjà configurés | routeurs à configurer | hôtes |
|------|--------|--------------------------|-----------------------|-------|
{sites}

- Les routeurs « déjà configurés » font tourner OSPF au départ ; sur les autres, FRR est
  démarré mais **aucune configuration OSPF** n'est faite : c'est vous qui les configurez.
- Les fichiers `/etc/hosts` d'un site contiennent les noms de toutes ses interfaces :
  `a0_r4-eth2` désigne l'adresse de l'interface `eth2` de `a0_r4`, `a0_r4` (tout court) celle de
  `eth0` ; `traceroute` (sans `-n`) affiche ces noms.
- Dans les sites `ex` et `st`, l'adresse `{ext_host}` (nom `internet`) est un serveur situé
  « à l'extérieur », derrière `r1` (réseau `ext`, qui ne fait pas partie du domaine OSPF).

**Plan d'adressage.**

| site | réseau | préfixe | aire | interfaces |
|------|--------|---------|------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : chacune se fait sur les machines de son site et rapporte
  tous ses points quel que soit l'état des autres. Faites-les dans l'ordre qui vous convient ;
  celui du TP suit le cours.
- Pour chaque routeur que vous configurez, utilisez le router-id **`X.X.X.X`** pour `rX` (par
  exemple `3.3.3.3` pour `a0_r3`), à définir **avant** les commandes `network`.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est
  conservée dans `/etc/frr/frr.conf`.

**Plan du TP.**

1. **Découverte** d'OSPF sur `a0_r1` et `a0_r2`, déjà configurés (site `a0`) ;
2. **Aire 0** : configuration de `a0_r3` et `a0_r4`, chemins de coût égal (site `a0`) ;
3. **Coûts** : coût d'une interface, bande passante de référence, choix des chemins (site `co`) ;
4. **DR et BDR** : élection sur un réseau à diffusion (site `dr`) ;
5. **Aire 2** et **agrégation** de ses préfixes (site `a2`) ;
6. **Routes externes** : `ex_r1` devient ASBR (site `ex`) ;
7. **Aire stub** : l'aire 1 (site `st`) ;
8. **Authentification** MD5 d'un lien (site `au`) ;
9. **Temporisateurs** et temps de convergence (site `ti`).

**Évaluation.** Chaque évaluation lit vos réponses et l'état des routeurs (voisinages, tables
de routage, configuration) et lance des `ping` entre les hôtes. Les valeurs numériques demandées
(coûts, clé, temporisateurs) sont propres à votre instance du TP. Une adjacence met jusqu'à une
minute à s'établir, l'élection d'un DR une minute et demie : attendez que les voisins soient
`Full` avant de lancer une évaluation.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt OSPF vor (Link State, Kosten, Nachbarschaft,
DR und BDR, Areas, externe Routen, Authentifizierung, Timer), die Konfiguration von FRR mit
`vtysh` und die Diagnosebefehle.

**Das Netz.** In diesem Labor wird OSPF mit der Software-Suite **FRRouting** (FRR) eingesetzt,
die auf allen Routern installiert und gestartet ist. Es besteht aus **acht unabhängigen
Standorten**, einem pro Teil (die Teile 1 und 2 teilen sich den Standort `a0`): Jeder Standort hat
seine eigenen Router und seine eigenen Hosts, und seine Maschinen tragen seinen Namen als Präfix
(`a0_r3` ist der Router `r3` des Standorts `a0`). Die Farben des Schemas kennzeichnen die Areas:
Area 0 in Blau, Area 1 in Grün, Area 2 in Gelb. Die Hosts `mX` sind einfache Maschinen, deren
Default-Route auf ihren Router zeigt.

| Standort | Teil | bereits konfigurierte Router | zu konfigurierende Router | Hosts |
|------|--------|--------------------------|-----------------------|-------|
{sites}

- Die „bereits konfigurierten“ Router betreiben OSPF von Beginn an; auf den anderen ist FRR
  gestartet, aber **keine OSPF-Konfiguration** vorhanden: Sie konfigurieren sie selbst.
- Die Dateien `/etc/hosts` eines Standorts enthalten die Namen aller seiner Interfaces:
  `a0_r4-eth2` bezeichnet die Adresse des Interfaces `eth2` von `a0_r4`, `a0_r4` (allein) die von
  `eth0`; `traceroute` (ohne `-n`) zeigt diese Namen an.
- An den Standorten `ex` und `st` ist die Adresse `{ext_host}` (Name `internet`) ein Server
  „außerhalb“, hinter `r1` (Netz `ext`, das nicht zur OSPF-Domäne gehört).

**Adressplan.**

| Standort | Netz | Präfix | Area | Interfaces |
|------|--------|---------|------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: Jeder wird auf den Maschinen seines Standorts bearbeitet und
  bringt alle seine Punkte, unabhängig vom Zustand der anderen. Bearbeiten Sie sie in der
  Reihenfolge, die Ihnen passt; die des Labors folgt dem Kurs.
- Verwenden Sie für jeden Router, den Sie konfigurieren, die Router-ID **`X.X.X.X`** für `rX`
  (zum Beispiel `3.3.3.3` für `a0_r3`), und legen Sie sie **vor** den `network`-Befehlen fest.
- Speichern Sie regelmäßig die Konfiguration der Router (`write` in vtysh): Sie wird in
  `/etc/frr/frr.conf` aufbewahrt.

**Ablauf des Labors.**

1. **Kennenlernen** von OSPF auf `a0_r1` und `a0_r2`, die bereits konfiguriert sind (Standort `a0`);
2. **Area 0**: Konfiguration von `a0_r3` und `a0_r4`, Pfade mit gleichen Kosten (Standort `a0`);
3. **Kosten**: Kosten eines Interfaces, Referenzbandbreite, Wahl der Pfade (Standort `co`);
4. **DR und BDR**: Wahl in einem Broadcast-Netz (Standort `dr`);
5. **Area 2** und **Aggregation** ihrer Präfixe (Standort `a2`);
6. **Externe Routen**: `ex_r1` wird ASBR (Standort `ex`);
7. **Stub-Area**: Area 1 (Standort `st`);
8. MD5-**Authentifizierung** eines Links (Standort `au`);
9. **Timer** und Konvergenzzeit (Standort `ti`).

**Bewertung.** Jede Bewertung liest Ihre Antworten und den Zustand der Router (Nachbarschaften,
Routingtabellen, Konfiguration) und führt `ping`s zwischen den Hosts aus. Die abgefragten
Zahlenwerte (Kosten, Schlüssel, Timer) sind spezifisch für Ihre Instanz des Labors. Der Aufbau
einer Nachbarschaft dauert bis zu einer Minute, die Wahl eines DR anderthalb Minuten: Warten
Sie, bis die Nachbarn `Full` sind, bevor Sie eine Bewertung starten.
""",
    """
**Pour l'enseignant.** Valeurs de cette instance : coût imposé sur `co_l14` **{cost}** ; bande
passante de référence **{ref} Mbit/s** (coût d'une interface à 10 Gbit/s : {auto_cost}) ; clé MD5
`{key}` ; Hello / Dead sur `ti_l24` : **{hello} s / {dead} s** ; préfixe agrégé de l'aire 2 :
`{range}` ; router-id automatique de `a0_r2` : `{rid_r2}`. Chaque question se termine par sa
solution pour ces valeurs.

Les états `solve_part1` à `solve_part9` (onglet *Appliquer une configuration*) appliquent chacun
la solution d'une partie sur son site et remplissent les formulaires de cette partie ; `final`
les applique toutes. Attendez environ 90 s après un état avant de lancer une évaluation : le
temps que les adjacences soient `Full` et que le DR du site `dr` soit élu.
""": """
**Für die Lehrkraft.** Werte dieser Instanz: auf `co_l14` festgelegte Kosten **{cost}**;
Referenzbandbreite **{ref} Mbit/s** (Kosten eines 10-Gbit/s-Interfaces: {auto_cost});
MD5-Schlüssel `{key}`; Hello / Dead auf `ti_l24`: **{hello} s / {dead} s**; aggregiertes Präfix
der Area 2: `{range}`; automatische Router-ID von `a0_r2`: `{rid_r2}`. Jede Frage endet mit ihrer
Lösung für diese Werte.

Die Zustände `solve_part1` bis `solve_part9` (Reiter *Konfiguration anwenden*) wenden jeweils die
Lösung eines Teils auf seinem Standort an und füllen die Formulare dieses Teils aus; `final`
wendet sie alle an. Warten Sie nach einem Zustand etwa 90 s, bevor Sie eine Bewertung starten:
so lange dauert es, bis die Nachbarschaften `Full` sind und der DR des Standorts `dr` gewählt ist.
""",
    "Partie 1 — Découverte d'OSPF sur r1 et r2": "Teil 1 — OSPF auf r1 und r2 kennenlernen",
    "Découverte d'OSPF sur r1 et r2": "OSPF auf r1 und r2 kennenlernen",
    """
Sur `r1` et `r2`, ouvrez `vtysh` et explorez la configuration en place (`show running-config`)
ainsi que les commandes `show ip ospf`, `show ip ospf interface`, `show ip ospf neighbor` et
`show ip ospf database`. Vérifiez depuis `m1` que vous ne joignez pas encore `m4`.

- router-id de `r2` (aucun n'est configuré : d'où vient cette valeur ?) : @@{rid_r2:[0-9.]+}@@
- coût OSPF de l'interface `eth1` de `r1` : @@{cost:[0-9]+}@@
- intervalle **Hello** en secondes : @@{hello:[0-9]+}@@  et intervalle **Dead** : @@{dead:[0-9]+}@@
- état de la relation entre `r1` et `r2` : @@{state:>Down|Init|2-Way|ExStart|Exchange|Loading|Full}@@
- adresse multicast de destination des paquets Hello (à observer avec `tcpdump`) :
  @@{mcast:>224.0.0.5|224.0.0.6|224.0.0.9|255.255.255.255}@@
  et numéro de protocole IP utilisé par OSPF : @@{proto:[0-9]+}@@
""": """
Öffnen Sie auf `r1` und `r2` die Shell `vtysh` und erkunden Sie die vorhandene Konfiguration
(`show running-config`) sowie die Befehle `show ip ospf`, `show ip ospf interface`,
`show ip ospf neighbor` und `show ip ospf database`. Prüfen Sie von `m1` aus, dass Sie `m4` noch
nicht erreichen.

- Router-ID von `r2` (keine ist konfiguriert: Woher kommt dieser Wert?): @@{rid_r2:[0-9.]+}@@
- OSPF-Kosten des Interfaces `eth1` von `r1`: @@{cost:[0-9]+}@@
- **Hello**-Intervall in Sekunden: @@{hello:[0-9]+}@@  und **Dead**-Intervall: @@{dead:[0-9]+}@@
- Zustand der Beziehung zwischen `r1` und `r2`: @@{state:>Down|Init|2-Way|ExStart|Exchange|Loading|Full}@@
- Multicast-Zieladresse der Hello-Pakete (mit `tcpdump` zu beobachten):
  @@{mcast:>224.0.0.5|224.0.0.6|224.0.0.9|255.255.255.255}@@
  und von OSPF verwendete IP-Protokollnummer: @@{proto:[0-9]+}@@
""",
    """
**Solution.** Rien à configurer : `vtysh -c "show ip ospf neighbor"` et
`vtysh -c "show ip ospf interface eth1"` sur `r1`, `tcpdump -ni eth1 ip proto 89` pour les Hello.

- router-id de `r2` : **`{rid_r2}`**, la plus grande adresse IP de ses interfaces au démarrage
  de FRR (aucun `ospf router-id` dans sa configuration ; `r1` a `1.1.1.1`, configuré) ;
- coût de `eth1` de `r1` : **10** (référence 100 000 Mbit/s ÷ 10 000 Mbit/s annoncés par
  l'interface) ;
- Hello **10** s, Dead **40** s ;
- état **Full** : sur `core`, `r2` est DR (plus grand router-id) et `r1` BDR ;
- Hello envoyés à **224.0.0.5** (tous les routeurs OSPF ; `224.0.0.6` est l'adresse du DR et du
  BDR), protocole IP **89**.

`m1` ne joint pas `m4` : `r4` n'annonce encore rien, `r1` ne connaît que `net1`, `core`, `l14`
et `l24`.

Évaluation : `discovery_router_id_r2` (1 point : la réponse est comparée au router-id lu sur
`r2`), `discovery_default_cost` (1), `discovery_timers` (1), `discovery_protocol_number` (0,5 :
protocole 89), et, pour l'évaluation de l'enseignant seulement (choix dans une liste),
`discovery_neighbor_state` (1) et `discovery_multicast_address` (0,5 : adresse 224.0.0.5).
""": """
**Lösung.** Nichts zu konfigurieren: `vtysh -c "show ip ospf neighbor"` und
`vtysh -c "show ip ospf interface eth1"` auf `r1`, `tcpdump -ni eth1 ip proto 89` für die Hellos.

- Router-ID von `r2`: **`{rid_r2}`**, die höchste IP-Adresse seiner Interfaces beim Start
  von FRR (kein `ospf router-id` in seiner Konfiguration; `r1` hat `1.1.1.1`, konfiguriert);
- Kosten von `eth1` auf `r1`: **10** (Referenz 100.000 Mbit/s ÷ 10.000 Mbit/s, die das
  Interface meldet);
- Hello **10** s, Dead **40** s;
- Zustand **Full**: Auf `core` ist `r2` DR (höchste Router-ID) und `r1` BDR;
- Hellos werden an **224.0.0.5** gesendet (alle OSPF-Router; `224.0.0.6` ist die Adresse des DR
  und des BDR), IP-Protokoll **89**.

`m1` erreicht `m4` nicht: `r4` kündigt noch nichts an, `r1` kennt nur
`net1`, `core`, `l14` und `l24`.

Bewertung: `discovery_router_id_r2` (1 Punkt: Die Antwort wird mit der auf `r2` gelesenen
Router-ID verglichen), `discovery_default_cost` (1), `discovery_timers` (1),
`discovery_protocol_number` (0,5: Protokoll 89) und, nur für die Bewertung durch die
Lehrkraft (Auswahl aus einer Liste), `discovery_neighbor_state` (1) und `discovery_multicast_address`
(0,5: Adresse 224.0.0.5).
""",
    "router-id de r2": "Router-ID von r2",
    "coût par défaut d'une interface": "Standardkosten eines Interfaces",
    "intervalles Hello et Dead par défaut": "Standardwerte von Hello- und Dead-Intervall",
    "état de la relation r1–r2": "Zustand der Beziehung r1–r2",
    "numéro de protocole d'OSPF": "Protokollnummer von OSPF",
    "adresse multicast d'OSPF": "Multicast-Adresse von OSPF",
    "Partie 2 — Aire 0 : configuration de r3 et r4": "Teil 2 — Area 0: Konfiguration von r3 und r4",
    "Aire 0 : configuration de r3 et r4": "Area 0: Konfiguration von r3 und r4",
    """
Configurez OSPF dans l'aire 0 sur les routeurs `r3` et `r4` :

- `r3` : router-id `3.3.3.3`, interface `eth0` (réseau `core` `{core}`) ;
- `r4` : router-id `4.4.4.4`, interfaces `eth0` (réseau `net4` `{net4}`), `eth1` (lien vers
  `r1`, `{l14}`) et `eth2` (lien vers `r2`, `{l24}`). L'interface `eth0` mène à un réseau
  d'hôtes sans routeur : déclarez-la **passive** (le réseau est annoncé mais aucun Hello n'y
  est envoyé).

Vérifiez que `r3` et `r4` ont bien des voisins en état `Full`, que `m1` et `m4` se joignent
(`ping`, `traceroute`) et observez la table de routage de `r3` (`ip route`, `show ip ospf route`).
""": """
Konfigurieren Sie OSPF in Area 0 auf den Routern `r3` und `r4`:

- `r3`: Router-ID `3.3.3.3`, Interface `eth0` (Netz `core` `{core}`);
- `r4`: Router-ID `4.4.4.4`, Interfaces `eth0` (Netz `net4` `{net4}`), `eth1` (Link zu
  `r1`, `{l14}`) und `eth2` (Link zu `r2`, `{l24}`). Das Interface `eth0` führt zu einem
  Host-Netz ohne Router: Deklarieren Sie es als **passiv** (das Netz wird angekündigt, aber es
  werden dort keine Hellos gesendet).

Prüfen Sie, dass `r3` und `r4` tatsächlich Nachbarn im Zustand `Full` haben, dass sich `m1` und
`m4` gegenseitig erreichen (`ping`, `traceroute`), und sehen Sie sich die Routingtabelle von `r3`
an (`ip route`, `show ip ospf route`).
""",
    """
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! r3
router ospf
 ospf router-id {rid_r3}
 network {core} area 0
!
! r4
router ospf
 ospf router-id {rid_r4}
 network {net4} area 0
 network {l14} area 0
 network {l24} area 0
interface eth0
 ip ospf passive
```

- `show ip ospf neighbor` sur `r3` : `r1` et `r2` en `Full` (le DR et le BDR de `core` ; `r3`,
  arrivé après l'élection, est `DROther`) ; sur `r4` : `r1` par `eth1` et `r2` par `eth2`.
- `show ip ospf interface eth0` sur `r4` affiche *No Hellos (Passive interface)*. L'ancienne
  forme `passive-interface eth0` (mode `router ospf`) donne le même résultat, avec l'avertissement
  *This command is deprecated, because it is not VRF-aware.*
- Le router-id est donné avant les `network` : défini après, il ne serait pris en compte
  qu'après `clear ip ospf process`.

Évaluation : `area0_r3_neighbors` (2 points : `r3` voit `r1` et `r2` en `Full`),
`area0_r4_neighbors` (2 : `r4` voit `r1` par `eth1` et `r2` par `eth2`), `area0_router_ids` (1),
`area0_r4_eth0_passive` (1 : `eth0` de `r4` est dans OSPF et passive), `area0_pings_m1_m4` (2 :
`ping` dans les deux sens).
""": """
**Lösung.** In `vtysh`, nach `configure terminal` (danach `end` und `write`):

```
! r3
router ospf
 ospf router-id {rid_r3}
 network {core} area 0
!
! r4
router ospf
 ospf router-id {rid_r4}
 network {net4} area 0
 network {l14} area 0
 network {l24} area 0
interface eth0
 ip ospf passive
```

- `show ip ospf neighbor` auf `r3`: `r1` und `r2` in `Full` (der DR und der BDR von `core`;
  `r3`, nach der Wahl hinzugekommen, ist `DROther`); auf `r4`: `r1` über `eth1` und `r2` über
  `eth2`.
- `show ip ospf interface eth0` auf `r4` zeigt *No Hellos (Passive interface)* an. Die ältere
  Form `passive-interface eth0` (Modus `router ospf`) ergibt dasselbe, mit der Warnung
  *This command is deprecated, because it is not VRF-aware.*
- Die Router-ID wird vor den `network`-Befehlen angegeben: Danach festgelegt, würde sie erst
  nach `clear ip ospf process` berücksichtigt.

Bewertung: `area0_r3_neighbors` (2 Punkte: `r3` sieht `r1` und `r2` in `Full`), `area0_r4_neighbors`
(2: `r4` sieht `r1` über `eth1` und `r2` über `eth2`), `area0_router_ids` (1),
`area0_r4_eth0_passive` (1: `eth0` von `r4` ist in OSPF und passiv), `area0_pings_m1_m4`
(2: `ping` in beide Richtungen).
""",
    "Chemins de coût égal": "Pfade mit gleichen Kosten",
    """
Sur `r3`, combien la route vers le réseau `net4` (`{net4}`) possède-t-elle de prochains sauts
(*nexthop*) ? Expliquez-le à partir des coûts des chemins possibles : @@{{nexthops:[0-9]+}}@@
""": """
Wie viele Next Hops (*nexthop*) hat auf `r3` die Route zum Netz `net4` (`{net4}`)?
Erklären Sie dies anhand der Kosten der möglichen Pfade: @@{{nexthops:[0-9]+}}@@
""",
    """
**Solution.** **2** prochains sauts : `ip route show {net4}` sur `r3` affiche deux `nexthop`,
`{r1_core}` (`r1`) et `{r2_core}` (`r2`). Les deux chemins ont le même coût, 30 : sortie de `r3`
par `core` (10), puis `r1` → `l14` (10) ou `r2` → `l24` (10), puis `r4` → `net4` (10). À coût
égal, OSPF installe tous les prochains sauts (ECMP).

Évaluation : `area0_ecmp_r3` (1 point).
""": """
**Lösung.** **2** Next Hops: `ip route show {net4}` auf `r3` zeigt zwei `nexthop` an,
`{r1_core}` (`r1`) und `{r2_core}` (`r2`). Beide Pfade haben dieselben Kosten, 30: Ausgang von
`r3` über `core` (10), dann `r1` → `l14` (10) oder `r2` → `l24` (10), dann `r4` → `net4` (10).
Bei gleichen Kosten installiert OSPF alle Next Hops (ECMP).

Bewertung: `area0_ecmp_r3` (1 Punkt).
""",
    "r3 est en état Full avec r1 et r2": "r3 ist im Zustand Full mit r1 und r2",
    "r4 est en état Full avec r1 (eth1) et r2 (eth2)": "r4 ist im Zustand Full mit r1 (eth1) und r2 (eth2)",
    "router-id 3.3.3.3 et 4.4.4.4": "Router-ID 3.3.3.3 und 4.4.4.4",
    "eth0 de r4 est annoncée dans OSPF et passive": "eth0 von r4 wird in OSPF angekündigt und ist passiv",
    "m1 et m4 se joignent": "m1 und m4 erreichen sich gegenseitig",
    "nombre de prochains sauts de r3 vers net4": "Zahl der Next Hops von r3 zu net4",
    "Partie 3 — Coûts et choix des chemins": "Teil 3 — Kosten und Wahl der Pfade",
    "Coûts et choix des chemins": "Kosten und Wahl der Pfade",
    """
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0. Depuis `m4`, faites un
`traceroute` vers `m1` : le trafic passe par le lien direct `r4`–`r1`.

1. Fixez à **{cost}** le coût du lien `l14` **aux deux extrémités** (`ip ospf cost` sur `eth2`
   de `r1` et sur `eth1` de `r4`) de façon que le trafic entre `m1` et `m4` passe par `r2`
   **dans les deux sens**. Vérifiez avec `traceroute` et `ip route` sur `r1` et `r4`.
2. Sur les trois routeurs (`r1`, `r2` et `r4`), fixez la bande passante de référence à
   **{ref} Mbit/s** (`auto-cost reference-bandwidth`). Observez le nouveau coût des interfaces
   (`show ip ospf interface`) et vérifiez que le trafic `m1`–`m4` passe toujours par `r2`.
3. Sur `r4`, déclarez que l'interface `eth0` (réseau `net4`) est un lien à **1000 Mbit/s**
   (commande `bandwidth`, mode interface) et observez le coût calculé. Le chemin suivi entre
   `m1` et `m4` change-t-il ?
""": """
An diesem Standort bilden `r1`, `r2` und `r4` ein Dreieck in Area 0. Führen Sie von `m4` aus ein
`traceroute` zu `m1` aus: Der Verkehr läuft über den direkten Link
`r4`–`r1`.

1. Setzen Sie die Kosten des Links `l14` **an beiden Enden** auf **{cost}** (`ip ospf cost` auf
   `eth2` von `r1` und auf `eth1` von `r4`), sodass der Verkehr zwischen `m1` und `m4`
   **in beiden Richtungen** über `r2` läuft. Prüfen Sie dies mit `traceroute` und `ip route`
   auf `r1` und `r4`.
2. Setzen Sie auf den drei Routern (`r1`, `r2` und `r4`) die Referenzbandbreite auf
   **{ref} Mbit/s** (`auto-cost reference-bandwidth`). Beobachten Sie die neuen Kosten der
   Interfaces (`show ip ospf interface`) und prüfen Sie, dass der Verkehr `m1`–`m4` weiterhin
   über `r2` läuft.
3. Deklarieren Sie auf `r4`, dass das Interface `eth0` (Netz `net4`) ein Link mit **1000 Mbit/s**
   ist (Befehl `bandwidth`, Interface-Modus), und beobachten Sie die berechneten Kosten. Ändert
   sich der Pfad zwischen `m1` und `m4`?
""",
    """
**Solution.** Au départ `r4` joint `net1` par le lien direct `l14` : coût 20 (10 + 10), contre 30
par `r2`.

```
! étape 1 — r1
interface eth2
 ip ospf cost {cost}
! étape 1 — r4
interface eth1
 ip ospf cost {cost}
!
! étape 2 — r1, r2 et r4
router ospf
 auto-cost reference-bandwidth {ref}
!
! étape 3 — r4
interface eth0
 bandwidth 1000
```

1. Le coût est celui de l'interface de **sortie** : celui de `eth1` de `r4` détourne le sens
   `m4` → `m1`, celui de `eth2` de `r1` le sens retour. Le chemin direct coûte alors {cost} + 10,
   contre 30 par `r2` : `ip route` montre `net1` par `{r2_l24}` sur `r4` et `net4` par
   `{r2_core}` sur `r1`.
2. Une interface à 10 Gbit/s passe du coût 10 au coût **{auto_cost}** ({ref} ÷ 10 000) ; `l14`
   garde {cost} (un coût fixé l'emporte). Le trafic passe toujours par `r2` : 3 × {auto_cost}
   contre {cost} + {auto_cost}. La référence doit être la même sur tous les routeurs, mais FRR ne
   dit rien après `auto-cost reference-bandwidth` : il ne le rappelle (*Please ensure reference
   bandwidth is consistent across all routers*) qu'au retour à la valeur par défaut,
   `no auto-cost reference-bandwidth`.
3. `eth0` de `r4` prend le coût **{bw_cost}** ({ref} ÷ 1000) : `show ip ospf interface eth0`. Les
   deux chemins entre `m1` et `m4` se terminent par ce réseau : leurs coûts augmentent d'autant et
   le trafic passe toujours par `r2`.

Évaluation : `costs_l14_value` (1 point : coût {cost} lu aux deux extrémités),
`costs_path_r4_to_net1` et `costs_path_r1_to_net4` (1 chacun : la route du noyau n'a que `r2`
pour prochain saut), `costs_auto_cost_config` (2 : la référence dans la configuration des trois
routeurs ; 1 point si deux l'ont), `costs_auto_cost_effect` (1 : le coût de `eth0` de `r2` suit
la nouvelle référence), `costs_bandwidth_r4` (1 : `bandwidth 1000` dans la configuration de `r4`
et coût correspondant).
""": """
**Lösung.** Zu Beginn erreicht `r4` das Netz `net1` über den direkten Link `l14`: Kosten 20 (10 + 10),
gegenüber 30 über `r2`.

```
! Schritt 1 — r1
interface eth2
 ip ospf cost {cost}
! Schritt 1 — r4
interface eth1
 ip ospf cost {cost}
!
! Schritt 2 — r1, r2 und r4
router ospf
 auto-cost reference-bandwidth {ref}
!
! Schritt 3 — r4
interface eth0
 bandwidth 1000
```

1. Es zählen die Kosten des **ausgehenden** Interfaces: Die Kosten auf `eth1` von `r4` lenken
   die Richtung `m4` → `m1` um, die auf `eth2` von `r1` die Rückrichtung. Der direkte Pfad
   kostet dann {cost} + 10, gegenüber 30 über `r2`: `ip route` zeigt `net1` über `{r2_l24}` auf
   `r4` und `net4` über `{r2_core}` auf `r1`.
2. Ein 10-Gbit/s-Interface geht von Kosten 10 auf Kosten **{auto_cost}** ({ref} ÷ 10.000);
   `l14` behält {cost} (festgelegte Kosten haben Vorrang). Der Verkehr läuft weiterhin über
   `r2`: 3 × {auto_cost} gegenüber {cost} + {auto_cost}. Die Referenz muss auf allen Routern gleich
   sein, doch FRR sagt nach `auto-cost reference-bandwidth` nichts: Daran erinnert es (*Please ensure
   reference bandwidth is consistent across all routers*) nur bei der Rückkehr zum Standardwert,
   `no auto-cost reference-bandwidth`.
3. `eth0` von `r4` erhält die Kosten **{bw_cost}** ({ref} ÷ 1000): `show ip ospf interface eth0`.
   Beide Pfade zwischen `m1` und `m4` enden mit diesem Netz: Ihre Kosten steigen um denselben
   Betrag, und der Verkehr läuft weiterhin über `r2`.

Bewertung: `costs_l14_value` (1 Punkt: Kosten {cost} an beiden Enden gelesen),
`costs_path_r4_to_net1` und `costs_path_r1_to_net4` (je 1: Die Kernel-Route hat nur
`r2` als Next Hop), `costs_auto_cost_config` (2: die Referenz in der Konfiguration der drei
Router; 1 Punkt, wenn zwei sie haben), `costs_auto_cost_effect` (1: Die Kosten des
Interfaces `eth0` von `r2` folgen der neuen Referenz), `costs_bandwidth_r4` (1: `bandwidth 1000`
in der Konfiguration von `r4` und entsprechende Kosten).
""",
    "Vérification du chemin": "Prüfung des Pfades",
    """
Après l'étape 1, le trafic de `m4` vers `m1` passe-t-il par le lien direct `l14` ou par le
routeur `r2` ? @@{via:>l14|r2}@@
""": """
Läuft der Verkehr von `m4` zu `m1` nach Schritt 1 über den direkten Link `l14` oder über den
Router `r2`? @@{via:>l14|r2}@@
""",
    """
**Solution.** Par **`r2`** : `traceroute m1` depuis `m4` affiche `r4`, `r2-eth1`, `r1-eth1` puis
`m1` (chaque routeur répond avec l'adresse de l'interface par laquelle sa réponse repart vers `m4`).

Évaluation : `costs_via_r2` (1 point, évaluation de l'enseignant seulement).
""": """
**Lösung.** Über **`r2`**: `traceroute m1` von `m4` aus zeigt `r4`, `r2-eth1`, `r1-eth1` und dann
`m1` an (jeder Router antwortet mit der Adresse des Interfaces, über das seine Antwort zu `m4`
zurückgeht).

Bewertung: `costs_via_r2` (1 Punkt, nur Bewertung durch die Lehrkraft).
""",
    "coût {cost} sur les deux extrémités de l14": "Kosten {cost} an beiden Enden von l14",
    "r4 route net1 uniquement via r2": "r4 routet net1 nur über r2",
    "r1 route net4 uniquement via r2": "r1 routet net4 nur über r2",
    "chemin suivi après modification des coûts": "genommener Pfad nach Änderung der Kosten",
    "auto-cost reference-bandwidth {ref} sur r1, r2 et r4": "auto-cost reference-bandwidth {ref} auf r1, r2 und r4",
    "le coût des interfaces suit la nouvelle référence (eth0 de r2)": "die Kosten der Interfaces folgen der neuen Referenz (eth0 von r2)",
    "bandwidth 1000 sur eth0 de r4 et coût correspondant": "bandwidth 1000 auf eth0 von r4 und entsprechende Kosten",
    "Partie 4 — Élection du DR et du BDR": "Teil 4 — Wahl des DR und des BDR",
    "Élection du DR et du BDR sur le réseau core": "Wahl des DR und des BDR im Netz core",
    """
Sur ce site, `r1`, `r2` et `r3` partagent le réseau `core` ({core}). Notez quel routeur est
**DR** et lequel est **BDR** (`show ip ospf interface` ou `show ip ospf neighbor`) et expliquez
ce résultat (regardez aussi la colonne `Pri`).

Faites en sorte que **`r3` soit le DR** et **`r1` le BDR**, et que `r2` ne puisse **jamais**
être élu (priorités 100, 50 et 0). L'élection n'étant pas préemptive, il faudra relancer
le processus OSPF (`clear ip ospf process`) sur les routeurs qui détiennent les rôles DR et BDR
une fois les priorités réglées (vérifiez lesquels : elles en ont peut-être déjà changé), puis
patienter jusqu'à une minute et demie.
""": """
An diesem Standort teilen sich `r1`, `r2` und `r3` das Netz `core` ({core}). Notieren Sie, welcher
Router **DR** und welcher **BDR** ist (`show ip ospf interface` oder `show ip ospf neighbor`), und
erklären Sie dieses Ergebnis (sehen Sie sich auch die Spalte `Pri` an).

Sorgen Sie dafür, dass **`r3` DR** und **`r1` BDR** wird und dass `r2` **niemals** gewählt
werden kann (Prioritäten 100, 50 und 0). Da die Wahl nicht präemptiv ist, müssen Sie den
OSPF-Prozess (`clear ip ospf process`) auf den Routern neu starten, die die Rollen DR und BDR
innehaben, sobald die Prioritäten eingestellt sind (prüfen Sie, welche es sind: Sie haben sich
vielleicht schon geändert), und dann bis zu anderthalb Minuten warten.
""",
    """
**Solution.** Au départ `r2` est DR et `r1` BDR : à priorité égale (1), le plus grand router-id
l'emporte (`2.2.2.2` contre `1.1.1.1`), et `r3`, de priorité 0 (colonne `Pri` de
`show ip ospf neighbor`), ne peut être ni DR ni BDR.

```
! r3
interface eth0
 ip ospf priority 100
! r1
interface eth1
 ip ospf priority 50
! r2
interface eth0
 ip ospf priority 0
```

Passer `r2` à la priorité 0 le fait démissionner aussitôt : `r1`, le BDR, devient DR et `r3`
(priorité 100) devient BDR. Relever les priorités ne fait rien d'autre : l'élection n'est pas
préemptive. Il reste à relancer le processus de `r1`, devenu DR (mode privilégié de `vtysh`) :
`clear ip ospf process`. Ses adjacences tombent, `r3`, le BDR, prend le rôle de DR, et `r1`
revient avec la priorité 50 et devient BDR ; `r2` (priorité 0) ne peut plus être élu.
Vérification sur `r2` : `show ip ospf neighbor` affiche `r3` en `Full/DR` et `r1` en
`Full/Backup`, et `show ip ospf interface eth0` l'état `DROther`. (L'état `solve_part4` relance
`r1` et `r2` : le résultat est le même quel que soit l'ordre dans lequel les priorités ont été
prises en compte.)

Évaluation : `dr_r3` (2 points : le DR de `core`, vu de `r2`, est le router-id de `r3`), `bdr_r1`
(1 : le BDR est `r1`, compté seulement si `r3` est DR — `r1` est déjà BDR au départ),
`dr_priorities` (1 : priorités 100 / 50 / 0 et `r2` en `DROther`).
""": """
**Lösung.** Zu Beginn ist `r2` DR und `r1` BDR: Bei gleicher Priorität (1) gewinnt die höchste
Router-ID (`2.2.2.2` gegenüber `1.1.1.1`), und `r3` mit der Priorität 0 (Spalte `Pri` von
`show ip ospf neighbor`) kann weder DR noch BDR werden.

```
! r3
interface eth0
 ip ospf priority 100
! r1
interface eth1
 ip ospf priority 50
! r2
interface eth0
 ip ospf priority 0
```

Setzt man `r2` auf die Priorität 0, tritt er sofort zurück: `r1`, der BDR, wird DR, und `r3`
(Priorität 100) wird BDR. Das Anheben der Prioritäten bewirkt sonst nichts: Die Wahl ist nicht
präemptiv. Bleibt der Neustart des Prozesses von `r1`, der jetzt DR ist (privilegierter Modus
von `vtysh`): `clear ip ospf process`. Seine Nachbarschaften brechen zusammen, `r3`, der BDR,
übernimmt die Rolle des DR, und `r1` kommt mit der Priorität 50 zurück und wird BDR; `r2`
(Priorität 0) kann nicht mehr gewählt werden. Prüfung auf `r2`: `show ip ospf neighbor` zeigt
`r3` in `Full/DR` und `r1` in `Full/Backup` an, und `show ip ospf interface eth0` den Zustand
`DROther`. (Der Zustand `solve_part4` startet `r1` und `r2` neu: Das Ergebnis ist dasselbe,
gleich in welcher Reihenfolge die Prioritäten berücksichtigt wurden.)

Bewertung: `dr_r3` (2 Punkte: Der DR von `core`, von `r2` aus gesehen, ist die Router-ID von
`r3`), `bdr_r1` (1: Der BDR ist `r1`, nur gezählt, wenn `r3` DR ist — `r1` ist zu Beginn bereits
BDR), `dr_priorities` (1: Prioritäten 100 / 50 / 0 und `r2` in `DROther`).
""",
    "r3 est le DR du réseau core": "r3 ist der DR des Netzes core",
    "r1 est le BDR du réseau core": "r1 ist der BDR des Netzes core",
    "priorités 100 / 50 / 0 et r2 en DROther": "Prioritäten 100 / 50 / 0 und r2 in DROther",
    "Partie 5 — Aire 2 et agrégation de routes": "Teil 5 — Area 2 und Aggregation von Routen",
    "Une seconde aire : l'aire 2": "Eine zweite Area: Area 2",
    """
Sur ce site, `r1` et `r4` forment l'aire 0 (`r1` porte le réseau d'hôtes `net1`). Les routeurs
`r6` et `r7` et l'interface `eth1` de `r4` forment l'**aire 2** :

- `r6` : router-id `6.6.6.6`, interfaces `eth0` (`{net6}`, passive), `eth1` (`{l46}`) et
  `eth2` (`{l67}`), toutes dans l'aire 2 ;
- `r7` : router-id `7.7.7.7`, interfaces `eth0` (`{net7}`, passive) et `eth1` (`{l67}`)
  dans l'aire 2 ;
- `r4` : ajoutez `eth1` (`{l46}`) dans l'aire 2 avec une commande `network … area 2` (`r4`
  emploie déjà des commandes `network` : FRR refuserait `ip ospf area 2`). `r4` devient un
  **ABR** (`show ip ospf`).

Vérifiez que `m6` et `m7` joignent `m1`, puis comparez `show ip ospf route` sur `r1` et sur `r7`
(routes `IA`).

**Agrégation** : les quatre réseaux de l'aire 2 sont contigus. Déterminez le plus petit
préfixe qui les contient tous et configurez sur l'ABR (`area 2 range PREFIXE`) l'agrégation
de l'aire 2 vers le backbone. Vérifiez sur `r1` que les quatre routes ont été remplacées par
une seule.
""": """
An diesem Standort bilden `r1` und `r4` die Area 0 (`r1` trägt das Host-Netz `net1`). Die Router
`r6` und `r7` sowie das Interface `eth1` von `r4` bilden die **Area 2**:

- `r6`: Router-ID `6.6.6.6`, Interfaces `eth0` (`{net6}`, passiv), `eth1` (`{l46}`) und
  `eth2` (`{l67}`), alle in Area 2;
- `r7`: Router-ID `7.7.7.7`, Interfaces `eth0` (`{net7}`, passiv) und `eth1` (`{l67}`)
  in Area 2;
- `r4`: Fügen Sie `eth1` (`{l46}`) mit einem Befehl `network … area 2` der Area 2 hinzu (`r4`
  verwendet bereits `network`-Befehle: FRR würde `ip ospf area 2` ablehnen). `r4` wird zum
  **ABR** (`show ip ospf`).

Prüfen Sie, dass `m6` und `m7` den Host `m1` erreichen, und vergleichen Sie dann
`show ip ospf route` auf `r1` und auf `r7` (Routen `IA`).

**Aggregation**: Die vier Netze der Area 2 sind zusammenhängend. Bestimmen Sie das kleinste
Präfix, das sie alle enthält, und konfigurieren Sie auf dem ABR (`area 2 range PRÄFIX`) die
Aggregation der Area 2 zum Backbone hin. Prüfen Sie auf `r1`, dass die vier Routen durch eine
einzige ersetzt wurden.
""",
    """
**Solution.**

```
! r6
router ospf
 ospf router-id {rid_r6}
 network {net6} area 2
 network {l46} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r7
router ospf
 ospf router-id {rid_r7}
 network {net7} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r4
router ospf
 network {l46} area 2
 area 2 range {range}
```

- `show ip ospf` sur `r4` : *This router is an ABR* ; `show ip ospf route` montre sur `r1` les
  réseaux de l'aire 2 en `N IA` et sur `r7` ceux de l'aire 0 en `N IA`.
- Agrégation : `{net6}`, `{net7}`, `{l46}` et `{l67}` tiennent tous dans **`{range}`**, le plus
  petit préfixe qui les contient (voir la question suivante). Après `area 2 range`, `r1` n'a plus
  qu'une route `{range}` au lieu de quatre (`ip route`, `show ip ospf route`).

Évaluation : `area2_abr_r4` (1 point : `eth1` de `r4` dans l'aire 2 et `r4` ABR),
`area2_neighbors` (1 : `r6` voit `r4` par `eth1` et `r7` par `eth2` en `Full`), `area2_router_ids`
(1), `area2_pings` (1 : `m1` → `m6`, `m1` → `m7`, `m7` → `m1`), `area2_range_r1` (1 : `r1` a une
route OSPF vers `{range}`), `area2_range_no_detail` (1 : et plus aucune des quatre routes
détaillées).
""": """
**Lösung.**

```
! r6
router ospf
 ospf router-id {rid_r6}
 network {net6} area 2
 network {l46} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r7
router ospf
 ospf router-id {rid_r7}
 network {net7} area 2
 network {l67} area 2
interface eth0
 ip ospf passive
!
! r4
router ospf
 network {l46} area 2
 area 2 range {range}
```

- `show ip ospf` auf `r4`: *This router is an ABR*; `show ip ospf route` zeigt auf `r1` die
  Netze der Area 2 als `N IA` und auf `r7` die der Area 0 als `N IA`.
- Aggregation: `{net6}`, `{net7}`, `{l46}` und `{l67}` passen alle in **`{range}`**, das
  kleinste Präfix, das sie enthält (siehe die nächste Frage). Nach `area 2 range` hat `r1` statt
  vier nur noch eine Route `{range}` (`ip route`, `show ip ospf route`).

Bewertung: `area2_abr_r4` (1 Punkt: `eth1` von `r4` in Area 2 und `r4` ABR), `area2_neighbors`
(1: `r6` sieht `r4` über `eth1` und `r7` über `eth2` in `Full`), `area2_router_ids` (1),
`area2_pings` (1: `m1` → `m6`, `m1` → `m7`, `m7` → `m1`), `area2_range_r1` (1: `r1` hat eine
OSPF-Route zu `{range}`), `area2_range_no_detail` (1: und keine der vier detaillierten
Routen mehr).
""",
    "Préfixe agrégé de l'aire 2": "Aggregiertes Präfix der Area 2",
    "Préfixe utilisé dans `area 2 range` : @@{range:[0-9./]+}@@": "In `area 2 range` verwendetes Präfix: @@{range:[0-9./]+}@@",
    """

**Solution.** **`{range}`**. Les deux réseaux d'hôtes `{net6}` et `{net7}` sont deux /24
consécutifs et les deux liens `{l46}` et `{l67}` sont des /30 du /24 suivant : il faut un /22
pour les couvrir tous (un /23 ne contient que les deux premiers /24).

Évaluation : `area2_summary_prefix` (1 point : la réponse désigne le réseau `{range}`).
""": """

**Lösung.** **`{range}`**. Die beiden Host-Netze `{net6}` und `{net7}` sind zwei
aufeinanderfolgende /24, und die beiden Links `{l46}` und `{l67}` sind /30 aus dem folgenden
/24: Man braucht ein /22, um sie alle abzudecken (ein /23 enthält nur die ersten beiden /24).

Bewertung: `area2_summary_prefix` (1 Punkt: Die Antwort bezeichnet das Netz `{range}`).
""",
    "eth1 de r4 est dans l'aire 2 et r4 est ABR": "eth1 von r4 ist in Area 2 und r4 ist ABR",
    "r6 est en état Full avec r4 et r7": "r6 ist im Zustand Full mit r4 und r7",
    "router-id 6.6.6.6 et 7.7.7.7": "Router-ID 6.6.6.6 und 7.7.7.7",
    "m6 et m7 joignent m1": "m6 und m7 erreichen m1",
    "préfixe agrégé de l'aire 2": "aggregiertes Präfix der Area 2",
    "r1 possède la route agrégée {range}": "r1 besitzt die aggregierte Route {range}",
    "r1 ne voit plus les préfixes détaillés de l'aire 2 (suppose la route agrégée)": "r1 sieht die detaillierten Präfixe der Area 2 nicht mehr (setzt die aggregierte Route voraus)",
    "Partie 6 — Routes externes (ASBR)": "Teil 6 — Externe Routen (ASBR)",
    "Routes externes : r1 devient ASBR": "Externe Routen: r1 wird ASBR",
    """
`r1` possède deux routes **statiques** configurées dans FRR (`show running-config`,
`show ip route`) : une vers le réseau `{ext}` (le serveur `internet`, `{ext_host}`) et une
route par défaut, toutes deux via un routeur extérieur au domaine OSPF. Aucun autre routeur
ne connaît ces destinations (essayez `ping internet` depuis `m7`).

Sur `r1` (mode `router ospf`) :

1. redistribuez les routes statiques dans OSPF (`redistribute static`) ;
2. annoncez la route par défaut (`default-information originate`).

Observez sur `r7` la table `show ip ospf route` et `show ip route`, puis vérifiez que
`m7` joint `internet`.
""": """
`r1` besitzt zwei in FRR konfigurierte **statische** Routen (`show running-config`,
`show ip route`): eine zum Netz `{ext}` (der Server `internet`, `{ext_host}`) und eine
Default-Route, beide über einen Router außerhalb der OSPF-Domäne. Kein anderer Router
kennt diese Ziele (versuchen Sie `ping internet` von `m7` aus).

Auf `r1` (Modus `router ospf`):

1. Redistribuieren Sie die statischen Routen in OSPF (`redistribute static`);
2. Kündigen Sie die Default-Route an (`default-information originate`).

Beobachten Sie auf `r7` die Tabelle `show ip ospf route` und `show ip route`, und prüfen Sie
dann, dass `m7` den Server `internet` erreicht.
""",
    """
**Solution.**

```
! r1
router ospf
 redistribute static
 default-information originate
```

- `show ip ospf` sur `r1` : *This router is an ASBR*. Les deux routes statiques de `r1`
  (`ip route {ext} {isp}` et `ip route 0.0.0.0/0 {isp}` dans sa configuration) deviennent des
  LSA de type 5, inondés dans tout le domaine.
- Sur `r7`, `show ip ospf route` les range dans la table *external* : `N E2 {ext}` et
  `N E2 0.0.0.0/0` ; `show ip route` les marque `O` et `ip route` `proto ospf`.
- `ping internet` depuis `m7` passe : `r1` route `{ext}` vers l'extérieur, qui a une route
  retour par `r1`.

Évaluation : `external_asbr_r1` (1 point), `external_routes_r7` (2 : `r7` a `{ext}` et la route
par défaut en E2, installées dans le noyau par OSPF), `external_ping_internet` (1 : `m7` joint
`{ext_host}`).
""": """
**Lösung.**

```
! r1
router ospf
 redistribute static
 default-information originate
```

- `show ip ospf` auf `r1`: *This router is an ASBR*. Die beiden statischen Routen von `r1`
  (`ip route {ext} {isp}` und `ip route 0.0.0.0/0 {isp}` in seiner Konfiguration) werden zu
  LSAs vom Typ 5, die in die gesamte Domäne geflutet werden.
- Auf `r7` ordnet `show ip ospf route` sie in die Tabelle *external* ein: `N E2 {ext}` und
  `N E2 0.0.0.0/0`; `show ip route` kennzeichnet sie mit `O` und `ip route` mit `proto ospf`.
- `ping internet` von `m7` aus funktioniert: `r1` routet `{ext}` nach außen, und von dort gibt
  es eine Rückroute über `r1`.

Bewertung: `external_asbr_r1` (1 Punkt), `external_routes_r7` (2: `r7` hat `{ext}` und die
Default-Route als E2, von OSPF im Kernel installiert), `external_ping_internet` (1: `m7` erreicht
`{ext_host}`).
""",
    "Type des routes externes": "Typ der externen Routen",
    """
Sur `r7`, de quel type est la route vers `{ext}` (`show ip ospf route` ; le tableau des types de
routes est dans l'onglet **Informations**, section @@ref:areas@@) ?
@@{{type:>O|O IA|O E1|O E2}}@@  et quelle est sa métrique ? @@{{metric:[0-9]+}}@@
""": """
Welchen Typ hat auf `r7` die Route zu `{ext}` (`show ip ospf route`; die Tabelle der Routentypen
steht im Reiter **Informationen**, Abschnitt @@ref:areas@@)?
@@{{type:>O|O IA|O E1|O E2}}@@  und welche Metrik hat sie? @@{{metric:[0-9]+}}@@
""",
    """
**Solution.** **O E2**, métrique **20** : `show ip ospf route` sur `r7` affiche
`N E2 {ext} [coût/20]` (le coût jusqu'à l'ASBR, puis la métrique externe) et `show ip route`
`O>* {ext} [110/20]`. Une route redistribuée est de type 2 avec la métrique 20 par défaut : seule
la métrique externe compte, elle est donc la même sur tous les routeurs du domaine, quel que soit
leur éloignement de `r1`.

Évaluation : `external_route_metric` (0,5 point : métrique 20) et, pour l'évaluation de
l'enseignant seulement (choix dans une liste), `external_route_type` (0,5 : type O E2).
""": """
**Lösung.** **O E2**, Metrik **20**: `show ip ospf route` auf `r7` zeigt
`N E2 {ext} [Kosten/20]` an (die Kosten bis zum ASBR, dann die externe Metrik) und
`show ip route` `O>* {ext} [110/20]`. Eine redistribuierte Route ist standardmäßig vom Typ 2 mit
der Metrik 20: Nur die externe Metrik zählt, sie ist daher auf allen Routern der Domäne gleich,
unabhängig von deren Entfernung zu `r1`.

Bewertung: `external_route_metric` (0,5 Punkte: Metrik 20) und, nur für die Bewertung durch
die Lehrkraft (Auswahl aus einer Liste), `external_route_type` (0,5: Typ O E2).
""",
    "r1 est ASBR": "r1 ist ASBR",
    "r7 reçoit {ext} et la route par défaut en routes E2": "r7 erhält {ext} und die Default-Route als E2-Routen",
    "m7 joint internet ({ext_host})": "m7 erreicht internet ({ext_host})",
    "métrique de la route externe": "Metrik der externen Route",
    "type de la route externe": "Typ der externen Route",
    "Partie 7 — Aire stub (aire 1)": "Teil 7 — Stub-Area (Area 1)",
    "Une aire stub : l'aire 1": "Eine Stub-Area: Area 1",
    """
Sur ce site, `r1` et `r3` forment l'aire 0 et `r1` est un **ASBR** : il annonce une route vers
`{ext}` (le serveur `internet`) et une route par défaut. Le routeur `r5` (router-id `5.5.5.5`,
`eth0` = `{net5}` passive, `eth1` = `{l35}`) et l'interface `eth1` de `r3` forment l'**aire 1**.
Configurez-les, vérifiez que `m5` joint `m1` et `internet`, puis observez `show ip ospf route`
sur `r5` (routes `N IA` et `N E1`).

1. Transformez l'aire 1 en aire **stub** (`area 1 stub` sur `r3` **et** sur `r5` : que se
   passe-t-il si un seul des deux est configuré ?). Observez sur `r5` la disparition des
   routes externes et l'apparition d'une route par défaut inter-aire. Les LSA de type 5 reçus
   avant la conversion restent dans `show ip ospf database` de `r5` jusqu'à leur expiration :
   `clear ip ospf process` sur `r5` les fait disparaître (section @@ref:stub@@). `m5` doit
   toujours joindre `internet`.
2. *(bonus)* Transformez l'aire 1 en aire ***totally stubby*** (`area 1 stub no-summary` sur
   l'ABR uniquement), puis lancez `clear ip ospf process` sur `r3` : les résumés qu'il avait
   déjà envoyés resteraient sinon dans l'aire. Observez la table de routage de `r5`.
""": """
An diesem Standort bilden `r1` und `r3` die Area 0, und `r1` ist ein **ASBR**: Er kündigt eine
Route zu `{ext}` (dem Server `internet`) und eine Default-Route an. Der Router `r5` (Router-ID
`5.5.5.5`, `eth0` = `{net5}` passiv, `eth1` = `{l35}`) und das Interface `eth1` von `r3` bilden
die **Area 1**. Konfigurieren Sie sie, prüfen Sie, dass `m5` sowohl `m1` als auch `internet`
erreicht, und beobachten Sie dann `show ip ospf route` auf `r5` (Routen `N IA` und `N E1`).

1. Machen Sie Area 1 zu einer **Stub**-Area (`area 1 stub` auf `r3` **und** auf `r5`: Was
   passiert, wenn nur einer der beiden konfiguriert ist?). Beobachten Sie auf `r5` das
   Verschwinden der externen Routen und das Erscheinen einer Inter-Area-Default-Route. Die vor
   der Umstellung empfangenen LSAs vom Typ 5 bleiben bis zu ihrem Ablauf in
   `show ip ospf database` von `r5`: `clear ip ospf process` auf `r5` lässt sie verschwinden
   (Abschnitt @@ref:stub@@). `m5` muss `internet` weiterhin erreichen.
2. *(Bonus)* Machen Sie Area 1 zu einer ***Totally-Stubby***-Area (`area 1 stub no-summary` nur
   auf dem ABR) und starten Sie dann `clear ip ospf process` auf `r3`: Sonst blieben die
   Summaries, die er bereits gesendet hatte, in der Area. Beobachten Sie die Routingtabelle von
   `r5`.
""",
    """
**Solution.**

```
! r5
router ospf
 ospf router-id {rid_r5}
 network {net5} area 1
 network {l35} area 1
 area 1 stub
interface eth0
 ip ospf passive
!
! r3
router ospf
 network {l35} area 1
 area 1 stub no-summary
```

(`area 1 stub` sur `r3` pour l'étape 1, `area 1 stub no-summary` pour le bonus.)

- Avant `stub`, `r5` voit les réseaux de l'aire 0 en `N IA` et les deux routes externes de `r1`
  en `N E1` (`r1` les redistribue avec `metric-type 1`).
- `area 1 stub` d'un seul côté : le drapeau *stub* des Hello diffère, chaque routeur ignore les
  Hello de l'autre et l'adjacence tombe (au plus tard à l'expiration de l'intervalle Dead,
  40 s) ; elle revient quand les deux sont configurés.
- Aire stub : les `N E1` disparaissent de `r5`, remplacées par une route par défaut inter-aire
  (`N IA 0.0.0.0/0`, par `{r3_l35}`). Les deux LSA de type 5 restent dans `show ip ospf database`
  de `r5` (section *AS External Link States*, leur âge continue de croître) sans plus donner de
  route, jusqu'à `clear ip ospf process` sur `r5`. `m5` joint toujours `internet`, par la route
  par défaut.
- *Totally stubby* : après `clear ip ospf process` sur `r3`, il ne reste sur `r5` que ses deux
  réseaux et la route par défaut. Sans ce `clear`, les résumés de type 3 que `r3` avait envoyés
  restent dans l'aire et `r5` garde leurs routes.

Évaluation : `stub_r5_neighbor` (1 point : `r5`, router-id `{rid_r5}`, voit `r3` en `Full` et
`r3` est ABR), `stub_ping_m5` (1 : `m5` joint `m1`), `stub_configuration` (1 : aire 1 stub sur
`r3` et `r5`), `stub_default_route` (1 : route par défaut inter-aire de `r5` par `r3`),
`stub_no_external_route` (1 : `{ext}` connu de `r3`, `r5` en `Full` avec `r3` mais sans aucune
route externe, ni dans `show ip ospf route` ni dans le noyau ; les LSA de type 5 restés dans sa
base ne comptent pas), `stub_no_summary` (bonus, 1 : `no-summary` sur `r3`, plus de route vers
`net1` sur `r5`, `m5` joint `internet`).
""": """
**Lösung.**

```
! r5
router ospf
 ospf router-id {rid_r5}
 network {net5} area 1
 network {l35} area 1
 area 1 stub
interface eth0
 ip ospf passive
!
! r3
router ospf
 network {l35} area 1
 area 1 stub no-summary
```

(`area 1 stub` auf `r3` für Schritt 1, `area 1 stub no-summary` für den Bonus.)

- Vor `stub` sieht `r5` die Netze der Area 0 als `N IA` und die beiden externen Routen von `r1`
  als `N E1` (`r1` verteilt sie mit `metric-type 1`).
- `area 1 stub` nur auf einer Seite: Das *Stub*-Flag der Hellos unterscheidet sich, jeder Router
  ignoriert die Hellos des anderen, und die Nachbarschaft bricht zusammen (spätestens nach Ablauf
  des Dead-Intervalls, 40 s); sie kommt zurück, wenn beide konfiguriert sind.
- Stub-Area: Die `N E1` verschwinden von `r5` und werden durch eine Inter-Area-Default-Route
  ersetzt (`N IA 0.0.0.0/0`, über `{r3_l35}`). Die beiden LSAs vom Typ 5 bleiben in
  `show ip ospf database` von `r5` (Abschnitt *AS External Link States*, ihr Alter wächst weiter),
  ohne noch eine Route zu liefern, bis `clear ip ospf process` auf `r5`. `m5` erreicht `internet`
  weiterhin, über die Default-Route.
- *Totally Stubby*: Nach `clear ip ospf process` auf `r3` bleiben auf `r5` nur seine beiden Netze
  und die Default-Route. Ohne dieses `clear` bleiben die Summaries vom Typ 3, die `r3` gesendet
  hatte, in der Area, und `r5` behält ihre Routen.

Bewertung: `stub_r5_neighbor` (1 Punkt: `r5`, Router-ID `{rid_r5}`, sieht `r3` in `Full`, und
`r3` ist ABR), `stub_ping_m5` (1: `m5` erreicht `m1`), `stub_configuration` (1: Area 1 Stub auf
`r3` und `r5`), `stub_default_route` (1: Inter-Area-Default-Route von `r5` über `r3`),
`stub_no_external_route` (1: `{ext}` ist `r3` bekannt, `r5` ist mit `r3` in `Full`, hat aber keine
externe Route, weder in `show ip ospf route` noch im Kernel; die in seiner Datenbank verbliebenen
LSAs vom Typ 5 zählen nicht), `stub_no_summary` (Bonus, 1: `no-summary` auf `r3`, keine Route mehr
zu `net1` auf `r5`, `m5` erreicht `internet`).
""",
    "r5 (5.5.5.5) est en état Full avec r3, qui est ABR": "r5 (5.5.5.5) ist im Zustand Full mit r3, der ABR ist",
    "m5 joint m1": "m5 erreicht m1",
    "l'aire 1 est stub sur r3 et sur r5": "Area 1 ist Stub auf r3 und auf r5",
    "r5 reçoit une route par défaut inter-aire de r3": "r5 erhält eine Inter-Area-Default-Route von r3",
    "r5 n'a aucune route externe (ni dans OSPF ni dans le noyau)": "r5 hat keine externe Route (weder in OSPF noch im Kernel)",
    "bonus : aire 1 totally stubby (plus de routes inter-aires sur r5, internet joignable)": "Bonus: Area 1 Totally Stubby (keine Inter-Area-Routen mehr auf r5, internet erreichbar)",
    "Partie 8 — Authentification MD5": "Teil 8 — MD5-Authentifizierung",
    "Authentification des échanges OSPF": "Authentifizierung des OSPF-Austauschs",
    """
Sans authentification, n'importe quelle machine branchée sur un lien peut injecter des LSA.
Sur ce site, `r1` et `r4` sont voisins par le lien `l14` (`eth0` de chacun). Protégez-le par une
authentification **MD5** (mode interface) :

```
ip ospf authentication message-digest
ip ospf message-digest-key 1 md5 {key}
```

Configurez d'abord une seule extrémité et observez `show ip ospf neighbor` pendant une minute ;
pour en voir la cause dans le journal `/var/log/frr/frr.log`, activez `debug ospf packet hello`
(mode privilégié de `vtysh`). Configurez ensuite l'autre extrémité et vérifiez que l'adjacence
est de nouveau `Full`.
""": """
Ohne Authentifizierung kann jede an einen Link angeschlossene Maschine LSAs einschleusen. An
diesem Standort sind `r1` und `r4` über den Link `l14` benachbart (jeweils `eth0`). Schützen Sie
ihn durch eine **MD5**-Authentifizierung (Interface-Modus):

```
ip ospf authentication message-digest
ip ospf message-digest-key 1 md5 {key}
```

Konfigurieren Sie zuerst nur ein Ende und beobachten Sie eine Minute lang `show ip ospf neighbor`;
um die Ursache im Log `/var/log/frr/frr.log` zu sehen, aktivieren Sie `debug ospf packet hello`
(privilegierter Modus von `vtysh`). Konfigurieren Sie dann das andere Ende und prüfen Sie, dass
die Nachbarschaft wieder `Full` ist.
""",
    """
**Solution.**

```
! r1 et r4
interface eth0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 {key}
```

- Une seule extrémité configurée : chaque routeur rejette les paquets de l'autre (type
  d'authentification différent) ; le voisin disparaît de `show ip ospf neighbor` à l'expiration
  de l'intervalle Dead (40 s). Rien n'est écrit dans le journal, sauf avec
  `debug ospf packet hello` : une ligne par Hello rejeté, `auth-type mismatch, local Null, rcvd
  Cryptographic` sur le routeur non configuré, `local Cryptographic, rcvd Null` sur l'autre.
- Les deux extrémités configurées : l'adjacence remonte jusqu'à `Full` ;
  `show ip ospf interface eth0` sur `r4` affiche *Cryptographic authentication enabled* et
  *Algorithm:MD5*.

Évaluation : `auth_configuration` (2 points, 1 par extrémité : mode `message-digest` sur
l'interface, ou sur toute l'aire 0, et clé numéro 1 égale à `{key}`), `auth_adjacency` (1 :
l'adjacence `r1`–`r4` est `Full` et l'une des extrémités au moins est configurée).
""": """
**Lösung.**

```
! r1 und r4
interface eth0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 {key}
```

- Nur ein Ende konfiguriert: Jeder Router verwirft die Pakete des anderen (unterschiedlicher
  Authentifizierungstyp); der Nachbar verschwindet nach Ablauf des Dead-Intervalls (40 s) aus
  `show ip ospf neighbor`. Ins Log wird nichts geschrieben, außer mit `debug ospf packet hello`:
  eine Zeile pro verworfenem Hello, `auth-type mismatch, local Null, rcvd Cryptographic` auf dem
  nicht konfigurierten Router, `local Cryptographic, rcvd Null` auf dem anderen.
- Beide Enden konfiguriert: Die Nachbarschaft kommt wieder bis `Full` hoch;
  `show ip ospf interface eth0` auf `r4` zeigt *Cryptographic authentication enabled* und
  *Algorithm:MD5* an.

Bewertung: `auth_configuration` (2 Punkte, 1 pro Ende: Modus `message-digest` auf dem Interface
oder auf der ganzen Area 0, und Schlüssel Nummer 1 gleich `{key}`), `auth_adjacency` (1: Die
Nachbarschaft `r1`–`r4` ist `Full`, und mindestens eines der Enden ist konfiguriert).
""",
    "authentification MD5 (clé 1) sur eth0 de r1 et eth0 de r4": "MD5-Authentifizierung (Schlüssel 1) auf eth0 von r1 und eth0 von r4",
    "l'adjacence r1–r4 sur l14 est Full avec l'authentification": "die Nachbarschaft r1–r4 auf l14 ist Full mit Authentifizierung",
    "Partie 9 — Temporisateurs et convergence": "Teil 9 — Timer und Konvergenz",
    "Temporisateurs et temps de convergence": "Timer und Konvergenzzeit",
    """
Sur ce site, `r1`, `r2` et `r4` forment un triangle dans l'aire 0 ; le coût du lien direct `l14`
vaut {l14_cost} aux deux extrémités, si bien que le trafic entre `m1` et `m4` passe par `r2`.

Sur le lien `l24` (`eth1` de `r2`, `eth2` de `r4`), réglez l'intervalle **Hello** à
**{hello} s** et l'intervalle **Dead** à **{dead} s** (`ip ospf hello-interval`,
`ip ospf dead-interval`, mode interface). Configurez d'abord une seule extrémité et observez
`show ip ospf neighbor` sur `r2` et sur `r4` pendant une minute : que devient l'adjacence ?
Terminez la configuration et vérifiez qu'elle est de nouveau `Full`.

Mesurez ensuite le temps de convergence en lançant `ping m1` depuis `m4` et en provoquant deux
pannes différentes du lien `l24` sur `r4` :

- coupure franche : `ip link set eth2 down` (puis `ip link set eth2 up` pour rétablir) ;
- panne silencieuse : l'interface reste active mais plus rien ne sort de `r4` par `eth2` :
  `tc qdisc add dev eth2 root netem loss 100%` (puis `tc qdisc del dev eth2 root` pour
  rétablir). Observez `show ip ospf neighbor` sur `r2` et sur `r4` pendant la panne.
""": """
An diesem Standort bilden `r1`, `r2` und `r4` ein Dreieck in Area 0; die Kosten des direkten
Links `l14` betragen an beiden Enden {l14_cost}, sodass der Verkehr zwischen `m1` und `m4` über
`r2` läuft.

Stellen Sie auf dem Link `l24` (`eth1` von `r2`, `eth2` von `r4`) das **Hello**-Intervall auf
**{hello} s** und das **Dead**-Intervall auf **{dead} s** ein (`ip ospf hello-interval`,
`ip ospf dead-interval`, Interface-Modus). Konfigurieren Sie zuerst nur ein Ende und beobachten
Sie eine Minute lang `show ip ospf neighbor` auf `r2` und auf `r4`: Was wird aus der
Nachbarschaft? Schließen Sie die Konfiguration ab und prüfen Sie, dass sie wieder `Full` ist.

Messen Sie anschließend die Konvergenzzeit, indem Sie `ping m1` von `m4` aus starten und zwei verschiedene Ausfälle des Links `l24` auf `r4` herbeiführen:

- harte Unterbrechung: `ip link set eth2 down` (danach `ip link set eth2 up` zum Wiederherstellen);
- stiller Ausfall: Das Interface bleibt aktiv, aber über `eth2` verlässt nichts mehr `r4`:
  `tc qdisc add dev eth2 root netem loss 100%` (danach `tc qdisc del dev eth2 root` zum
  Wiederherstellen). Beobachten Sie während des Ausfalls `show ip ospf neighbor` auf `r2` und
  auf `r4`.
""",
    """
**Solution.**

```
! r2
interface eth1
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
! r4
interface eth2
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
```

- Une seule extrémité configurée : les intervalles annoncés dans les Hello diffèrent et chaque
  routeur ignore ceux de l'autre, en l'écrivant dans `/var/log/frr/frr.log` à chaque Hello
  rejeté ; si `r2` a été configuré le premier, `r4` écrit
  `Packet 2.2.2.2 [Hello:RECV]: RouterDeadInterval mismatch on eth2:{r4_l24} (expected 40, but received {dead}).`
  L'adjacence reste pourtant `Full` jusqu'à 40 s : chaque routeur attend, depuis le dernier
  Hello accepté, l'intervalle Dead qui était alors en vigueur (40 s), y compris celui qui a déjà
  le nouveau ({dead} s). Elle tombe alors des deux côtés et le trafic `m1`–`m4` repasse par
  `l14` malgré son coût ; configurer l'autre extrémité avant ces 40 s évite la coupure. Les deux
  extrémités configurées : adjacence `Full`, `show ip ospf interface eth2` sur `r4` affiche
  `Hello {hello}s, Dead {dead}s`.
- Coupure franche (`ip link set eth2 down` sur `r4`) : `r4` le sait aussitôt, inonde un nouveau
  LSA par `l14` et tous les routeurs recalculent : le `ping` ne perd rien, ou un écho tout au
  plus, et passe désormais par `l14`.
- Panne silencieuse (`netem loss 100%` sur `eth2` de `r4`) : l'interface reste active et `r4`
  continue d'envoyer par `eth2` le trafic de `m4`, qui est perdu ; au bout de quelques secondes,
  `ping` affiche aussi des lignes `From r4 … Destination Host Unreachable` : les requêtes ARP de
  `r4` vers `r2` sortent elles aussi par `eth2` et restent sans réponse. Rien ne signale la
  panne : `r2`,
  qui ne reçoit plus les Hello de `r4`, ne le déclare mort qu'à l'expiration de l'intervalle Dead
  (`show ip ospf neighbor` sur `r2` : le *Dead Time* de `r4` descend jusqu'à zéro). Ses propres
  Hello, qui arrivent toujours à `r4`, ne citent alors plus `r4`, qui abandonne l'adjacence à son
  tour et recalcule ses routes : le `ping` reprend par `l14` au bout d'environ {dead} s. Une fois
  le `netem` retiré, l'adjacence se reforme en quelques secondes.

Évaluation : `timers_values` (1 point : Hello {hello} s et Dead {dead} s lus aux deux
extrémités de `l24`), `timers_adjacency` (1 : l'adjacence `r2`–`r4` est `Full` et l'une des
extrémités au moins a les nouveaux temporisateurs).
""": """
**Lösung.**

```
! r2
interface eth1
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
! r4
interface eth2
 ip ospf hello-interval {hello}
 ip ospf dead-interval {dead}
```

- Nur ein Ende konfiguriert: Die in den Hellos angekündigten Intervalle unterscheiden sich, und
  jeder Router ignoriert die des anderen und schreibt das bei jedem abgewiesenen Hello in
  `/var/log/frr/frr.log`; wurde `r2` zuerst konfiguriert, schreibt `r4`
  `Packet 2.2.2.2 [Hello:RECV]: RouterDeadInterval mismatch on eth2:{r4_l24} (expected 40, but received {dead}).`
  Die Nachbarschaft bleibt trotzdem bis zu 40 s lang `Full`: Jeder Router wartet ab dem letzten
  akzeptierten Hello das damals gültige Dead-Intervall ab (40 s), auch derjenige, der schon das
  neue ({dead} s) hat. Dann bricht sie auf beiden Seiten zusammen, und der Verkehr `m1`–`m4`
  läuft trotz seiner Kosten wieder über `l14`; wer das andere Ende innerhalb dieser 40 s
  konfiguriert, vermeidet die Unterbrechung. Beide Enden konfiguriert: Nachbarschaft `Full`,
  `show ip ospf interface eth2` auf `r4` zeigt `Hello {hello}s, Dead {dead}s` an.
- Harte Unterbrechung (`ip link set eth2 down` auf `r4`): `r4` weiß es sofort, flutet ein neues
  LSA über `l14`, und alle Router berechnen neu: Der `ping` verliert nichts oder höchstens ein
  Echo und läuft von nun an über `l14`.
- Stiller Ausfall (`netem loss 100%` auf `eth2` von `r4`): Das Interface bleibt aktiv, und `r4`
  sendet den Verkehr von `m4` weiterhin über `eth2`, wo er verloren geht; nach einigen Sekunden
  zeigt `ping` außerdem Zeilen `From r4 … Destination Host Unreachable`: Die ARP-Anfragen von
  `r4` an `r2` gehen ebenfalls über `eth2` hinaus und bleiben unbeantwortet. Nichts meldet den
  Ausfall: `r2`, der die Hellos von `r4` nicht mehr empfängt, erklärt ihn erst nach Ablauf des
  Dead-Intervalls für tot (`show ip ospf neighbor` auf `r2`: Die *Dead Time* von `r4` zählt bis
  null herunter). Seine eigenen Hellos, die `r4` weiterhin erreichen, führen `r4` dann nicht mehr
  auf, woraufhin `r4` seinerseits die Nachbarschaft aufgibt und seine Routen neu berechnet: Der
  `ping` läuft nach etwa {dead} s über `l14` weiter. Sobald `netem` entfernt ist, baut sich die
  Nachbarschaft in wenigen Sekunden wieder auf.

Bewertung: `timers_values` (1 Punkt: Hello {hello} s und Dead {dead} s an beiden Enden von
`l24` gelesen), `timers_adjacency` (1: Die Nachbarschaft `r2`–`r4` ist `Full`, und mindestens
eines der Enden hat die neuen Timer).
""",
    "Temps de convergence observés": "Beobachtete Konvergenzzeiten",
    """
Temps avant que `m4` ne joigne de nouveau `m1` après la coupure franche :
@@{link_down:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@

et après la panne silencieuse :
@@{silent:>moins de 5 s|environ l'intervalle Dead|plus d'une minute|jamais}@@
""": """
Zeit, bis `m4` nach der harten Unterbrechung `m1` wieder erreicht:
@@{link_down:>weniger als 5 s>>>moins de 5 s|etwa das Dead-Intervall>>>environ l'intervalle Dead|mehr als eine Minute>>>plus d'une minute|nie>>>jamais}@@

und nach dem stillen Ausfall:
@@{silent:>weniger als 5 s>>>moins de 5 s|etwa das Dead-Intervall>>>environ l'intervalle Dead|mehr als eine Minute>>>plus d'une minute|nie>>>jamais}@@
""",
    """
**Solution.** Coupure franche : **moins de 5 s** (la panne est connue immédiatement). Panne
silencieuse : **environ l'intervalle Dead** ({dead} s ici) : rien ne signale la panne, il faut que
`r2` reste {dead} s sans Hello de `r4` pour que l'adjacence tombe et que les routes changent.

Évaluation : `convergence_link_down` et `convergence_silent_failure` (1 point chacune,
évaluation de l'enseignant seulement).
""": """
**Lösung.** Harte Unterbrechung: **weniger als 5 s** (der Ausfall ist sofort bekannt). Stiller
Ausfall: **etwa das Dead-Intervall** (hier {dead} s): Nichts meldet den Ausfall, `r2` muss
{dead} s lang ohne Hello von `r4` bleiben, damit die Nachbarschaft zusammenbricht und sich die
Routen ändern.

Bewertung: `convergence_link_down` und `convergence_silent_failure` (je 1 Punkt, nur Bewertung
durch die Lehrkraft).
""",
    "Hello {hello} s / Dead {dead} s sur les deux extrémités de l24": "Hello {hello} s / Dead {dead} s an beiden Enden von l24",
    "l'adjacence r2–r4 sur l24 est Full avec les nouveaux temporisateurs": "die Nachbarschaft r2–r4 auf l24 ist Full mit den neuen Timern",
    "convergence après une coupure franche": "Konvergenz nach einer harten Unterbrechung",
    "convergence après une panne silencieuse": "Konvergenz nach einem stillen Ausfall",
}}
