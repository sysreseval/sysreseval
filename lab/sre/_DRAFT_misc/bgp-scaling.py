"""BGP at scale with FRR: well-known communities, multipath, confederations, dampening; bonus graceful shutdown.

IPv4 only.  Four independent sites, one per part, and a bonus site (completing a part gives all its
points whatever the others):

- ``ne``: ``ne_r1`` announces two /24 of its block tagged ``no-export`` to its provider ``ne_isp``
  (traffic engineering: ``ne_far``, beyond the provider, sees only the /22) and tags one prefix of
  its customer the same way; the customer's ``no-export`` / ``no-advertise`` prefixes are observed;
- ``mp``: ``mp_r1`` has two parallel sessions with ``mp_isp1`` (ECMP by default in FRR) and one with
  ``mp_isp2``; the students add ``as-path multipath-relax`` and the L4 hash of the kernel; each
  evaluation sends 60 UDP flows from ``mp_h1`` and counts them per outgoing interface;
- ``cf``: a confederation of two member ASes; ``cf_r3`` / ``cf_r4`` are given (``cf_r4`` sets a
  local-preference and tags a prefix ``no-export`` and one ``local-AS``), the students build the BGP
  of ``cf_r1`` / ``cf_r2``; OSPF is given inside;
- ``dmp``: ``dmp_cust`` flaps a prefix every few seconds; ``dmp_r1`` dampens it;
- ``gs`` (bonus): ``gs_r1`` drains its primary link with GRACEFUL_SHUTDOWN without closing it.

Grading reads the json of vtysh (lib/frr.py), the running configuration, the kernel routes,
interface counters and pings.  The states ``solve_<part>`` apply the reference solution of one part,
``final`` all of them.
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
from net_config import set_net_config_entry, set_ip_forward
from frr import (
    bgp_best_path, bgp_paths, get_bgp_dampened_paths, get_bgp_prefix, get_bgp_routes, get_bgp_summary,
    get_frr_running_config, get_kernel_routes, parse_frr_config,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("BGP : communautés, multichemin, confédérations et amortissement",
           en="BGP: communities, multipath, confederations and dampening",
           de="BGP: Communities, Multipath, Konföderationen und Dampening")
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

# interfaces of every machine in ethN order: the network of each
MACHINE_IFACES = {
    'ne_r1': ['ne_l1', 'ne_l2'],
    'ne_isp': ['ne_l1', 'ne_l3'],
    'ne_far': ['ne_l3'],
    'ne_cust': ['ne_l2'],
    'mp_r1': ['mp_l1a', 'mp_l1b', 'mp_l2', 'mp_lan'],
    'mp_isp1': ['mp_l1a', 'mp_l1b'],
    'mp_isp2': ['mp_l2'],
    'mp_h1': ['mp_lan'],
    'cf_r1': ['cf_le1', 'cf_l12'],
    'cf_r2': ['cf_l12', 'cf_l23'],
    'cf_r3': ['cf_l23', 'cf_l34'],
    'cf_r4': ['cf_l34', 'cf_le2'],
    'cf_ext1': ['cf_le1'],
    'cf_ext2': ['cf_le2'],
    'dmp_r1': ['dmp_l1', 'dmp_l2'],
    'dmp_isp': ['dmp_l1'],
    'dmp_cust': ['dmp_l2'],
    'gs_r1': ['gs_l1', 'gs_l2'],
    'gs_isp1': ['gs_l1', 'gs_l12'],
    'gs_isp2': ['gs_l2', 'gs_l12'],
}
MACHINES = list(MACHINE_IFACES)
HOSTS = ('mp_h1',)
FRR_ROUTERS = [m for m in MACHINES if m not in HOSTS]
STUDENT_ROUTERS = ('ne_r1', 'mp_r1', 'cf_r1', 'cf_r2', 'dmp_r1', 'gs_r1')
# the members of the confederation the lab configures: terminals to look, not graded
CONFED_GIVEN = ('cf_r3', 'cf_r4')
CONFED_ROUTERS = ('cf_r1', 'cf_r2') + CONFED_GIVEN
TERMINALS = STUDENT_ROUTERS + CONFED_GIVEN + HOSTS

# point-to-point links (/30): the first machine gets .1, the second .2
LINKS = {
    'ne_l1': ('ne_r1', 'ne_isp'), 'ne_l2': ('ne_r1', 'ne_cust'), 'ne_l3': ('ne_isp', 'ne_far'),
    'mp_l1a': ('mp_r1', 'mp_isp1'), 'mp_l1b': ('mp_r1', 'mp_isp1'), 'mp_l2': ('mp_r1', 'mp_isp2'),
    'cf_le1': ('cf_r1', 'cf_ext1'), 'cf_l12': ('cf_r1', 'cf_r2'), 'cf_l23': ('cf_r2', 'cf_r3'),
    'cf_l34': ('cf_r3', 'cf_r4'), 'cf_le2': ('cf_r4', 'cf_ext2'),
    'dmp_l1': ('dmp_r1', 'dmp_isp'), 'dmp_l2': ('dmp_r1', 'dmp_cust'),
    'gs_l1': ('gs_r1', 'gs_isp1'), 'gs_l2': ('gs_r1', 'gs_isp2'), 'gs_l12': ('gs_isp1', 'gs_isp2'),
}
CONFED_LINKS = ('cf_l12', 'cf_l23', 'cf_l34')     # inside the confederation: OSPF

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in MACHINE_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_m] = _i

SITE_COLORS = {'ne': 'lightblue', 'mp': 'palegreen', 'cf': 'khaki', 'dmp': 'lightsalmon', 'gs': 'lightgrey'}
SITE_NUMBER = {'ne': 1, 'mp': 2, 'cf': 3, 'dmp': 4, 'gs': 5}
LOOPBACK_OCTET = 15

# AS numbers of the routers the lab configures (the students' AS, Data.our_as, is random; the
# member ASes of the confederation are Data.cf_sub1 / cf_sub2)
EXT_AS = {'ne_isp': 65110, 'ne_far': 65111, 'ne_cust': 65112,
          'mp_isp1': 65120, 'mp_isp2': 65121,
          'cf_ext1': 65131, 'cf_ext2': 65132,
          'dmp_isp': 65140, 'dmp_cust': 65141,
          'gs_isp1': 65150, 'gs_isp2': 65151}

# public prefixes (a random /16 of 172.16.0.0/12 per instance): (third octet, prefix length)
PUB = {
    'ne_own': (16, 22), 'ne_te1': (16, 24), 'ne_te2': (17, 24),      # the students' block, two of its /24
    'ne_c1': (20, 24), 'ne_c2': (21, 24), 'ne_c3': (22, 24),         # ne_cust: plain, no-export, no-advertise
    'ne_far': (24, 24), 'ne_isp': (25, 24),
    'mp_q': (32, 24), 'mp_p': (33, 24),                              # mp_isp1 only; both providers
    'mp_own': (36, 22), 'mp_lan': (36, 24),
    'cf_e1': (52, 24), 'cf_e2': (53, 24),                            # behind cf_ext1 / cf_ext2
    'cf_s2': (56, 24), 'cf_n': (57, 24), 'cf_l': (58, 24),           # cf_r4: plain, no-export, local-AS
    'dmp_own': (64, 22), 'dmp_s': (68, 24), 'dmp_f': (69, 24),       # dmp_cust: stable, flapping
    'gs_own': (80, 22), 'gs_inet': (84, 24),
}
NO_EXPORT_VALUE = "65535:65281"
LOCAL_PREF_EXT2 = 150            # given on cf_r4 for the routes of cf_ext2
FLAP_HALF_PERIOD = 8             # s: dmp_cust withdraws its flapping prefix for this long, then announces it
FLAP_SCRIPT = "/usr/local/sbin/flap.sh"
FLOWS_SCRIPT = "/usr/local/bin/flows.py"
FLOW_COUNT = 60
FLOW_FIRST_PORT = 40000
FLOW_MIN_PER_LINK = 5            # flows each next hop must carry with an L4 hash (about 20 expected)
# dampening parameters asked in part 4: (half-life min, reuse, suppress, max-suppress min), never
# FRR's defaults (a bare `bgp dampening` in the configuration)
DAMPENING_CHOICES = ((10, 800, 2500, 40), (5, 600, 1800, 30), (12, 900, 2800, 45), (8, 700, 2200, 35))
DAMPENING_WAIT = 90              # s: the reference states wait for the flapping prefix to be suppressed
CONNECT_RETRY = 10               # s: `timers connect` of the routers of the lab (FRR's default: 120)
CONVERGE_WAIT = 15
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP : bgpd{ospf} activé
bgpd=yes
ospfd={ospfd}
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
staticd_options="-A 127.0.0.1"
"""
FRR_VTYSH_CONF = "service integrated-vtysh-config\n"

FLOWS_PY = """#!/usr/bin/env python3
# flows.py DEST N FIRST_PORT: one UDP datagram from each of N source ports (N flows of one host)
import socket, sys
dest, n, first = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', first + i))
    s.sendto(b'flow', (dest, 9))
    s.close()
"""


def site_of(machine: str) -> str:
    return machine.split('_', 1)[0]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{MACHINE_IFACES[machine].index(net)}"


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    our_as: int = 0            # the students' AS (the identifier of the confederation too)
    cf_sub1: int = 0           # part 3: member AS of cf_r1 and cf_r2
    cf_sub2: int = 0           # part 3: member AS of cf_r3 and cf_r4
    damp_half_life: int = 0    # part 4: bgp dampening (minutes)
    damp_reuse: int = 0
    damp_suppress: int = 0
    damp_max: int = 0          # minutes

    @classmethod
    def generate(cls):
        data = cls()
        data.our_as = random.randint(64600, 64999)
        data.cf_sub1, data.cf_sub2 = random.sample(range(65201, 65300), 2)
        data.damp_half_life, data.damp_reuse, data.damp_suppress, data.damp_max = random.choice(DAMPENING_CHOICES)

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        data.nets.pub = random_ipv4networks(16, from_network=IPv4Network('172.16.0.0/12'))[0]
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            links = [n for n in LINKS if site_of(n) == site]
            for k, net in enumerate(links):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET))
        for name, (third, plen) in PUB.items():
            setattr(data.nets, name, _subnet(data.nets.pub, third, plen))
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        lan = int(data.nets.mp_lan.network_address)
        data.ips.mp_r1_mp_lan = IPv4Interface((lan + 1, 24))
        data.ips.mp_h1 = IPv4Interface((lan + random.randint(10, 250), 24))
        for site in SITE_NUMBER:
            block = getattr(data.nets, f"{site}_lo")
            routers = [m for m in FRR_ROUTERS if site_of(m) == site]
            for k, router in enumerate(routers):
                setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + k + 1, 32)))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in FRR_ROUTERS:
        spec['image'] = sre_docker_image("netdev13")
        spec['shape'] = 'box'
    if machine not in TERMINALS:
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
        default = IPv4Network("0.0.0.0/0")

        self.net_config = {}
        for m, nets in MACHINE_IFACES.items():
            if m == 'mp_h1':
                self.net_config[m] = [([d.ips.mp_h1], [(default, self.addr('mp_r1', 'mp_lan'))])]
            else:
                self.net_config[m] = [([getattr(d.ips, f"{m}_{n}")], []) for n in nets]

        # /etc/hosts: every interface gets rX-ethN, the first one also rX; loopbacks rX-lo
        lines = []
        for m, nets in MACHINE_IFACES.items():
            if m in HOSTS:
                lines.append(f"{d.ips.mp_h1.ip}\tmp_h1")
                continue
            for i, n in enumerate(nets):
                names = f"{m}-eth{i}" if i else f"{m}\t{m}-eth{i}"
                lines.append(f"{self.addr(m, n)}\t{names}")
            lines.append(f"{self.lo(m)}\t{m}-lo")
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

    def host(self, name: str, n: int = 1) -> IPv4Address:
        """Address number *n* of the network *name*."""
        return self.net(name).network_address + n

    def as_of(self, router: str) -> int:
        d = self.data
        if router in ('cf_r1', 'cf_r2'):
            return d.cf_sub1
        if router in CONFED_GIVEN:
            return d.cf_sub2
        return d.our_as if router in STUDENT_ROUTERS else EXT_AS[router]

    def damping(self) -> tuple:
        d = self.data
        return d.damp_half_life, d.damp_reuse, d.damp_suppress, d.damp_max

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Les communautés"), tag="communities")
            + tr("""
Une **communauté** (RFC 1997) est une étiquette de 32 bits attachée à une route, notée `AS:valeur`
(deux nombres de 16 bits ; l'AS est celui qui en définit le sens). Une route peut en porter
plusieurs. Les communautés ne changent rien par elles-mêmes : ce sont les **politiques** des
routeurs (`match community`) qui leur donnent un sens. Usages courants :

- **marquer l'origine** d'une route (client, pair, fournisseur, site) pour la filtrer plus loin ;
- **demander quelque chose à son fournisseur**, qui publie la liste des communautés qu'il
  comprend : allonger l'AS_PATH vers tel pair, baisser la `local-preference`, ne pas annoncer dans
  telle région…

### @@sec:well-known@@ Les communautés bien connues

Quelques valeurs de l'AS 65535 ont un sens fixé par une RFC, appliqué **par tous les routeurs sans
configuration** :

| nom (FRR) | valeur | effet |
|-----------|--------|-------|
| `no-export` | 65535:65281 (0xFFFFFF01) | ne pas annoncer la route hors de l'AS (ni hors de la confédération, section @@ref:confed@@) |
| `no-advertise` | 65535:65282 | ne l'annoncer à **aucun** pair, même interne |
| `local-AS` (NO_EXPORT_SUBCONFED) | 65535:65283 | ne pas l'annoncer hors de l'AS membre d'une confédération |
| `blackhole` | 65535:666 | demande de blackholing de la destination (RFC 7999) |
| `graceful-shutdown` | 65535:0 | lien bientôt en maintenance (RFC 8326, section @@ref:gshut@@) |

**Où s'applique la vérification.** Un routeur décide d'annoncer une route à un pair d'après les
communautés qu'elle porte **dans sa table**, **avant** la route-map de sortie. Une communauté
ajoutée par la route-map de sortie est donc **transmise au pair** et c'est **lui** qui l'appliquera.
C'est l'usage classique de `no-export` en ingénierie de trafic : un AS annonce son bloc à tous et,
à un seul fournisseur, des préfixes plus spécifiques marqués `no-export` ; le fournisseur les utilise
(la plus longue correspondance attire chez lui le trafic de ses clients vers ces préfixes) mais ne les
propage pas : le reste de l'Internet ne voit que le bloc.

### @@sec:communities-frr@@ Avec FRR

```
ip prefix-list TE seq 5 permit 198.51.100.0/24
route-map TO-ISP permit 10
 match ip address prefix-list TE
 set community no-export additive        ! additive : ajoutée aux communautés déjà présentes
exit
route-map TO-ISP permit 20
exit
bgp community-list standard NOEXP seq 5 permit no-export
route-map X permit 10
 match community NOEXP
```

- Sans `additive`, `set community` **remplace** toutes les communautés de la route.
- FRR envoie les communautés à ses pairs par défaut (`neighbor X send-community`, visible avec
  `show running-config all`).
- `show bgp ipv4 unicast P` affiche la ligne `Community:` d'un chemin ; `show bgp ipv4 unicast
  community no-export` liste les routes qui portent une communauté. La vue d'ensemble `show bgp ipv4
  unicast` ne les montre pas.
- Il existe aussi les communautés **étendues** (RFC 4360, 64 bits : cibles de route des VPN, bande
  passante) et les **grandes** communautés (RFC 8092, `AS:valeur1:valeur2` sur 3 × 32 bits, pour les
  numéros d'AS de 32 bits).
""")
            + info_subtitle(tr("Plusieurs chemins : l'ECMP"), tag="multipath")
            + tr("""
BGP choisit **un** meilleur chemin par préfixe (le processus de décision). Avec le **multichemin**,
il installe aussi dans la table de routage les autres chemins **équivalents** : le noyau répartit
alors le trafic entre plusieurs prochains sauts (**ECMP**, *Equal-Cost Multi-Path*).

Deux chemins sont équivalents quand ils sont à égalité jusqu'à la métrique IGP vers le prochain saut :
même `weight`, même `LOCAL_PREF`, même **longueur** d'AS_PATH, même `ORIGIN`, même `MED`, même type
(eBGP ou iBGP) — et, par défaut, **le même AS voisin** (le premier AS de l'AS_PATH).

- FRR active le multichemin **par défaut** (jusqu'à 64 chemins, `maximum-paths` n'apparaît dans la
  configuration que s'il est changé) : deux sessions parallèles avec le même fournisseur donnent deux
  prochains sauts sans rien configurer.
- `bgp bestpath as-path multipath-relax` (mode `router bgp`) lève la condition du même AS voisin : seule
  la longueur de l'AS_PATH compte. C'est ce qui permet de répartir entre **deux fournisseurs** (un
  service présent chez les deux, un réseau de diffusion de contenu…).
- `maximum-paths N` (address-family) limite le nombre de chemins eBGP installés, `maximum-paths ibgp N`
  celui des chemins iBGP.
- `show bgp ipv4 unicast` marque les chemins installés avec le meilleur par `=` (`multipath` dans le
  détail d'un préfixe) ; `ip route` montre une route à plusieurs `nexthop`.

### @@sec:hash@@ La répartition dans le noyau

Le noyau ne répartit pas paquet par paquet (les segments d'une connexion arriveraient dans le
désordre) mais **flux par flux** : il calcule un hachage d'en-têtes du paquet et en déduit le prochain
saut. `net.ipv4.fib_multipath_hash_policy` choisit les champs :

| valeur | champs | effet |
|--------|--------|-------|
| 0 (défaut) | adresses source et destination | tout le trafic entre deux machines suit le même chemin |
| 1 | adresses, protocole et **ports** | les connexions d'une même machine se répartissent |

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1                       # immédiat
echo net.ipv4.fib_multipath_hash_policy=1 > /etc/sysctl.d/90-ecmp.conf  # au démarrage
```
""")
            + info_subtitle(tr("Les confédérations"), tag="confed")
            + tr("""
Les routeurs iBGP d'un AS doivent être maillés (n(n−1)/2 sessions) : une route apprise d'un pair iBGP
n'est pas réannoncée à un autre. Deux solutions existent : le **réflecteur de routes** et la
**confédération** (RFC 5065), qui découpe l'AS en plusieurs **AS membres** (des numéros privés).

- Chaque AS membre est maillé en interne ; entre AS membres, les sessions sont des sessions
  **eBGP de confédération**.
- Vu de l'extérieur, la confédération est **un seul AS**, son **identifiant** : les voisins externes
  déclarent `remote-as IDENTIFIANT`.
- À l'intérieur, l'AS_PATH garde la trace des AS membres traversés dans un segment à part,
  `AS_CONFED_SEQUENCE`, affiché **entre parenthèses** (`(65102) 64500`) ; il ne compte pas dans la
  longueur de l'AS_PATH et sert à détecter les boucles entre membres. Il est **retiré** à la sortie :
  l'extérieur ne voit que l'identifiant.
- Sur une session eBGP de confédération, les attributs se comportent **comme en iBGP** : le
  `NEXT_HOP`, la `LOCAL_PREF` et le `MED` sont **conservés**. L'IGP doit donc couvrir toute la
  confédération (ou `next-hop-self` aux bords).
- `no-export` garde une route dans la confédération entière ; `local-AS` (NO_EXPORT_SUBCONFED) la
  garde dans son AS membre.

```
router bgp 65101                                ! le numéro de l'AS membre
 bgp confederation identifier 64512             ! l'AS vu de l'extérieur
 bgp confederation peers 65102                  ! les autres AS membres (voisins de confédération)
 neighbor 10.0.0.2 remote-as 65101              ! iBGP dans l'AS membre
 neighbor 10.0.0.2 update-source lo
 neighbor 10.1.0.2 remote-as 65102              ! eBGP de confédération
 neighbor 192.0.2.1 remote-as 64500             ! eBGP externe
```

`show bgp neighbors` indique le type de chaque session (`confed-external` dans le détail d'un chemin) ;
`show bgp ipv4 unicast P` montre l'AS_PATH avec ses parenthèses.
""")
            + info_subtitle(tr("Amortir les oscillations"), tag="dampening")
            + tr("""
Une route qui oscille (*flap* : annoncée, retirée, annoncée…) fait recalculer et réannoncer chaque
routeur de l'Internet à chaque changement. L'**amortissement** (*route flap dampening*, RFC 2439)
pénalise ces routes :

- chaque **retrait** ajoute **1000** à la pénalité de la route (une modification de ses attributs,
  500) ; la pénalité **décroît exponentiellement** : elle est divisée par deux à chaque **demi-vie**
  (*half-life*) ;
- quand elle dépasse le seuil de **suppression**, la route est **supprimée** : gardée dans la table
  (`d` : *damped*) mais ni choisie ni annoncée, même si elle est à nouveau présente ;
- elle est réutilisée quand la pénalité redescend sous le seuil de **réutilisation**, et au plus tard
  au bout de la **durée maximale de suppression**.

| paramètre (FRR) | défaut |
|-----------------|--------|
| demi-vie | 15 min |
| seuil de réutilisation | 750 |
| seuil de suppression | 2000 |
| durée maximale de suppression | 60 min |

```
router bgp 64512
 address-family ipv4 unicast
  bgp dampening 10 800 2500 40         ! demi-vie, réutilisation, suppression, durée maximale
```

- FRR n'amortit que les routes reçues en **eBGP** ; une configuration aux valeurs par défaut s'affiche
  `bgp dampening` sans paramètres.
- `show bgp ipv4 unicast dampening parameters`, `… dampening dampened-paths` (les routes supprimées et
  l'heure de leur réutilisation), `… dampening flap-statistics` (le nombre d'oscillations) ; le détail
  d'un préfixe donne sa pénalité.
- L'amortissement est **déconseillé aujourd'hui** sous sa forme d'origine : un seul événement
  (une panne de lien) produit plusieurs mises à jour successives pendant que BGP explore les chemins
  de rechange, et une route stable mais malchanceuse se retrouve supprimée longtemps. La RFC 7196
  recommande, si on l'utilise, un seuil de suppression bien plus haut (6000).
""")
            + info_subtitle(tr("Une maintenance sans coupure : graceful shutdown"), tag="gshut")
            + tr("""
Couper une session BGP pour une maintenance (`neighbor X shutdown`) retire brutalement ses routes :
le temps que les autres routeurs choisissent un autre chemin, du trafic est perdu. La communauté
**GRACEFUL_SHUTDOWN** (65535:0, RFC 8326) permet de **vider** le lien d'abord, sans le couper : les
routes qui passent par lui reçoivent une `LOCAL_PREF` de **0**, les chemins de secours deviennent les
meilleurs, et la session peut ensuite être coupée sans perte.

- Le routeur qui part en maintenance marque les routes qu'il **annonce** sur ce lien avec la
  communauté ; le voisin, qui l'applique (FRR le fait de lui-même), leur donne une `LOCAL_PREF` de 0 :
  le trafic **entrant** se déplace.
- Il baisse lui-même la préférence des routes qu'il **reçoit** sur ce lien : le trafic **sortant** se
  déplace.

Avec FRR, `bgp graceful-shutdown` (mode `router bgp`) le fait pour **toutes** les sessions eBGP du
routeur (dans les deux sens). `neighbor X graceful-shutdown` ne vise qu'une session, mais n'agit que
sur les routes **reçues** de X (communauté et `LOCAL_PREF` 0) : pour le trafic entrant, on ajoute la
communauté aux routes annoncées à X par une route-map de sortie (`set community graceful-shutdown
additive`).
""")
            + info_subtitle(tr("FRR et vtysh"), tag="frr")
            + tr("""
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer). Rappels
utiles :

- une session **eBGP** ne s'ouvre aux routes qu'avec une politique en entrée et en sortie (RFC 8212 :
  mention `(Policy)` dans `show bgp summary`) ou `no bgp ebgp-requires-policy` ;
- `network P` n'annonce `P` que si une route identique existe dans la table de routage ;
- entre loopbacks : `neighbor X update-source lo` ; `neighbor X next-hop-self` en iBGP.

```
show bgp ipv4 unicast summary              # sessions, état, préfixes reçus
show bgp ipv4 unicast                      # table BGP : meilleur chemin (>), multichemin (=), supprimé (d)
show bgp ipv4 unicast P                    # détail : AS_PATH, communautés, local-pref, multipath
show bgp neighbors A.B.C.D                 # détail d'une session
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast community no-export
show bgp ipv4 unicast dampening dampened-paths | flap-statistics | parameters
clear bgp A.B.C.D [soft in|soft out]
show ip ospf neighbor                      # l'IGP de la confédération
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *Communities*,
*Multipath*, *Confederation*, *Route Flap Dampening*, *Graceful Shutdown*).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `ip route` : les routes BGP portent `proto bgp`, une route ECMP a plusieurs `nexthop` ;
- `ip -s link show ethX` : les compteurs de paquets d'une interface (la répartition des flux) ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP ; `/var/log/frr/frr.log` : le journal.

| symptôme | causes à vérifier |
|----------|-------------------|
| un préfixe marqué `no-export` est quand même propagé | communauté perdue (`set community` sans `additive` ailleurs), route-map pas appliquée (`clear bgp X soft out`) |
| un seul prochain saut malgré deux fournisseurs | AS voisins différents sans `multipath-relax`, AS_PATH de longueurs différentes |
| tout le trafic d'une machine sur le même lien | hachage sur les seules adresses (`fib_multipath_hash_policy`) |
| session de confédération en `Active` / `Idle` | AS membre ou identifiant différent, `confederation peers` oublié, pas de route vers la loopback du pair |
| AS membres visibles hors de la confédération | le routeur de bord n'est pas configuré en confédération |
| route marquée `d` | amortissement : attendre la réutilisation ou `clear bgp ipv4 unicast dampening` |
""")
        )

    # -- configurations --------------------------------------------------------------

    def _bgp_block(self, router: str, neighbors: List[dict], networks=(), router_lines=(), af_lines=()) -> List[str]:
        """frr.conf lines of ``router bgp``: each neighbour is ``{'ip', 'as', 'desc', 'router': [...],
        'in': map, 'out': map, 'af': [...]}`` (the lists hold the words after ``neighbor IP``);
        *networks* are prefixes or ``(prefix, route-map)``."""
        lines = [f"router bgp {self.as_of(router)}", f" bgp router-id {self.lo(router)}"]
        lines += [f" {x}" for x in router_lines]
        for n in neighbors:
            lines.append(f" neighbor {n['ip']} remote-as {n['as']}")
            if n.get('desc'):
                lines.append(f" neighbor {n['ip']} description {n['desc']}")
            lines += [f" neighbor {n['ip']} {x}" for x in n.get('router', [])]
        lines.append(" address-family ipv4 unicast")
        for p in networks:
            lines.append(f"  network {p[0]} route-map {p[1]}" if isinstance(p, tuple) else f"  network {p}")
        lines += [f"  {x}" for x in af_lines]
        for n in neighbors:
            if n.get('in'):
                lines.append(f"  neighbor {n['ip']} route-map {n['in']} in")
            if n.get('out'):
                lines.append(f"  neighbor {n['ip']} route-map {n['out']} out")
            lines += [f"  neighbor {n['ip']} {x}" for x in n.get('af', [])]
        lines += [" exit-address-family", "exit", "!"]
        return lines

    def _peer(self, me: str, peer: str, link: str, desc: str = None, **kw) -> dict:
        """A neighbour entry of *me* for *peer* across *link* (its address on the link)."""
        n = {'ip': self.addr(peer, link), 'as': self.as_of(peer), 'desc': desc, 'in': 'ALL', 'out': 'ALL'}
        n.update(kw)
        return n

    def _ospf_lines(self, r: str) -> List[str]:
        """OSPF of the confederation (given): the internal links in point-to-point, the loopback."""
        lines = []
        for i, n in enumerate(MACHINE_IFACES[r]):
            if n in CONFED_LINKS:
                lines += [f"interface eth{i}", " ip ospf area 0", " ip ospf network point-to-point", "exit", "!"]
        lines += ["interface lo", " ip ospf area 0", " ip ospf passive", "exit", "!",
                  "router ospf", f" ospf router-id {self.lo(r)}", "exit", "!"]
        return lines

    def _given_lines(self, r: str) -> List[str]:
        """frr.conf lines of *r* at start (blackhole routes, filters, OSPF, BGP)."""
        d, net = self.data, self.net
        all_map = ["route-map ALL permit 10", "exit", "!"]
        retry = [f"timers connect {CONNECT_RETRY}"]
        lines: List[str] = []
        if r == 'ne_r1':
            lines += [f"ip route {net(p)} blackhole" for p in ('ne_own', 'ne_te1', 'ne_te2')] + ["!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'ne_isp', 'ne_l1', 'ISP'),
                                         self._peer(r, 'ne_cust', 'ne_l2', 'CUSTOMER')], networks=(net('ne_own'),))
        elif r == 'ne_isp':
            lines += [f"ip route {net('ne_isp')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'ne_r1', 'ne_l1', 'CUSTOMER', router=retry),
                                         self._peer(r, 'ne_far', 'ne_l3', 'PEER', router=retry)],
                                     networks=(net('ne_isp'),))
        elif r == 'ne_far':
            lines += [f"ip route {net('ne_far')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'ne_isp', 'ne_l3', 'PEER', router=retry)],
                                     networks=(net('ne_far'),))
        elif r == 'ne_cust':
            lines += [f"ip route {net(p)} blackhole" for p in ('ne_c1', 'ne_c2', 'ne_c3')] + ["!"]
            lines += ["route-map NO-EXPORT permit 10", " set community no-export", "exit", "!",
                      "route-map NO-ADVERTISE permit 10", " set community no-advertise", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'ne_r1', 'ne_l2', 'PROVIDER', router=retry)],
                                     networks=(net('ne_c1'), (net('ne_c2'), 'NO-EXPORT'),
                                               (net('ne_c3'), 'NO-ADVERTISE')))
        elif r == 'mp_r1':
            lines += [f"ip route {net('mp_own')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'mp_isp1', 'mp_l1a', 'ISP1-A'),
                                         self._peer(r, 'mp_isp1', 'mp_l1b', 'ISP1-B'),
                                         self._peer(r, 'mp_isp2', 'mp_l2', 'ISP2')], networks=(net('mp_own'),))
        elif r == 'mp_isp1':
            lines += [f"ip route {net(p)} blackhole" for p in ('mp_q', 'mp_p')] + ["!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'mp_r1', 'mp_l1a', 'CUSTOMER-A', router=retry),
                                         self._peer(r, 'mp_r1', 'mp_l1b', 'CUSTOMER-B', router=retry)],
                                     networks=(net('mp_q'), net('mp_p')))
        elif r == 'mp_isp2':
            lines += [f"ip route {net('mp_p')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'mp_r1', 'mp_l2', 'CUSTOMER', router=retry)],
                                     networks=(net('mp_p'),))
        elif r in ('cf_r1', 'cf_r2'):
            lines += self._ospf_lines(r)
        elif r == 'cf_r3':
            lines += self._ospf_lines(r) + all_map
            lines += self._bgp_block(r, [
                {'ip': self.addr('cf_r2', 'cf_l23'), 'as': d.cf_sub1, 'desc': 'CONFED-R2', 'router': retry,
                 'in': 'ALL', 'out': 'ALL'},
                {'ip': self.lo('cf_r4'), 'as': d.cf_sub2, 'desc': 'R4', 'router': ['update-source lo']}],
                router_lines=(f"bgp confederation identifier {d.our_as}", f"bgp confederation peers {d.cf_sub1}"))
        elif r == 'cf_r4':
            lines += [f"ip route {net(p)} blackhole" for p in ('cf_s2', 'cf_n', 'cf_l')] + ["!"]
            lines += self._ospf_lines(r)
            lines += ["route-map NO-EXPORT permit 10", " set community no-export", "exit", "!",
                      "route-map LOCAL-AS permit 10", " set community local-AS", "exit", "!",
                      "route-map FROM-EXT2 permit 10", f" set local-preference {LOCAL_PREF_EXT2}", "exit", "!"]
            lines += all_map
            lines += self._bgp_block(r, [
                {'ip': self.lo('cf_r3'), 'as': d.cf_sub2, 'desc': 'R3', 'router': ['update-source lo'],
                 'af': ['next-hop-self']},
                self._peer(r, 'cf_ext2', 'cf_le2', 'EXT2', **{'in': 'FROM-EXT2'})],
                networks=(net('cf_s2'), (net('cf_n'), 'NO-EXPORT'), (net('cf_l'), 'LOCAL-AS')),
                router_lines=(f"bgp confederation identifier {d.our_as}", f"bgp confederation peers {d.cf_sub1}"))
        elif r == 'cf_ext1':
            lines += [f"ip route {net('cf_e1')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [{'ip': self.addr('cf_r1', 'cf_le1'), 'as': d.our_as, 'desc': 'PROVIDER',
                                          'router': retry, 'in': 'ALL', 'out': 'ALL'}], networks=(net('cf_e1'),))
        elif r == 'cf_ext2':
            lines += [f"ip route {net('cf_e2')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [{'ip': self.addr('cf_r4', 'cf_le2'), 'as': d.our_as, 'desc': 'PROVIDER',
                                          'router': retry, 'in': 'ALL', 'out': 'ALL'}], networks=(net('cf_e2'),))
        elif r == 'dmp_r1':
            lines += [f"ip route {net('dmp_own')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'dmp_isp', 'dmp_l1', 'ISP'),
                                         self._peer(r, 'dmp_cust', 'dmp_l2', 'CUSTOMER')], networks=(net('dmp_own'),))
        elif r == 'dmp_isp':
            lines += all_map
            lines += self._bgp_block(r, [self._peer(r, 'dmp_r1', 'dmp_l1', 'CUSTOMER', router=retry)])
        elif r == 'dmp_cust':
            lines += [f"ip route {net(p)} blackhole" for p in ('dmp_s', 'dmp_f')] + ["!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'dmp_r1', 'dmp_l2', 'PROVIDER', router=retry)],
                                     networks=(net('dmp_s'), net('dmp_f')))
        elif r == 'gs_r1':
            lines += [f"ip route {net('gs_own')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'gs_isp1', 'gs_l1', 'ISP1'),
                                         self._peer(r, 'gs_isp2', 'gs_l2', 'ISP2')], networks=(net('gs_own'),))
        elif r == 'gs_isp1':
            lines += [f"ip route {net('gs_inet')} blackhole", "!",
                      "bgp community-list standard GSHUT seq 5 permit graceful-shutdown", "!",
                      "route-map FROM-CUSTOMER permit 10", " match community GSHUT", " set local-preference 0",
                      "exit", "!", "route-map FROM-CUSTOMER permit 20", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'gs_r1', 'gs_l1', 'CUSTOMER', router=retry,
                                                    **{'in': 'FROM-CUSTOMER'}),
                                         self._peer(r, 'gs_isp2', 'gs_l12', 'PEER', router=retry)],
                                     networks=(net('gs_inet'),))
        elif r == 'gs_isp2':
            lines += all_map
            lines += self._bgp_block(r, [self._peer(r, 'gs_r1', 'gs_l2', 'CUSTOMER', router=retry),
                                         self._peer(r, 'gs_isp1', 'gs_l12', 'PEER', router=retry)])
        return lines

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf of *router*."""
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {router}", "log file /var/log/frr/frr.log", "!"]
        return "\n".join(lines + self._given_lines(router)) + "\n"

    def _daemons(self, router: str) -> str:
        ospf = router in CONFED_ROUTERS
        return FRR_DAEMONS.format(ospf=" et ospfd" if ospf else "", ospfd="yes" if ospf else "no")

    def flap_script(self) -> str:
        """The loop of dmp_cust: withdraw its flapping prefix, wait, announce it, wait."""
        d = self.data
        cmd = (f"vtysh -c 'configure terminal' -c 'router bgp {EXT_AS['dmp_cust']}' "
               f"-c 'address-family ipv4 unicast' -c '{{}}network {self.net('dmp_f')}'")
        return ("#!/bin/sh\n# the unstable prefix of the customer (lab, part 4)\nwhile :; do\n"
                f"  {cmd.format('no ')}\n  sleep {FLAP_HALF_PERIOD}\n  {cmd.format('')}\n  sleep {FLAP_HALF_PERIOD}\n"
                "done\n")

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    # -- reference solutions, one per part (texts shown by the instructor solutions) ------

    def solution_ne(self) -> Dict[str, List[str]]:
        d, net = self.data, self.net
        isp = self.addr('ne_isp', 'ne_l1')
        return {'ne_r1': [
            f"ip prefix-list TE seq 5 permit {net('ne_te1')}", f"ip prefix-list TE seq 10 permit {net('ne_te2')}",
            f"ip prefix-list C1 seq 5 permit {net('ne_c1')}",
            "route-map TO-ISP permit 10", "match ip address prefix-list TE", "set community no-export additive", "exit",
            "route-map TO-ISP permit 20", "match ip address prefix-list C1", "set community no-export additive", "exit",
            "route-map TO-ISP permit 30", "exit",
            f"router bgp {d.our_as}", "address-family ipv4 unicast", f"network {net('ne_te1')}",
            f"network {net('ne_te2')}", f"neighbor {isp} route-map TO-ISP out", "exit-address-family", "exit"]}

    def solution_mp(self) -> Dict[str, List[str]]:
        return {'mp_r1': [f"router bgp {self.data.our_as}", "bgp bestpath as-path multipath-relax", "exit"]}

    MP_SYSCTL = "net.ipv4.fib_multipath_hash_policy"

    def solution_cf(self) -> Dict[str, List[str]]:
        d = self.data
        common = [f"bgp confederation identifier {d.our_as}", f"bgp confederation peers {d.cf_sub2}"]
        r1_lo, r2_lo = self.lo('cf_r1'), self.lo('cf_r2')
        ext1, r3 = self.addr('cf_ext1', 'cf_le1'), self.addr('cf_r3', 'cf_l23')
        return {
            'cf_r1': ["route-map ALL permit 10", "exit",
                      f"router bgp {d.cf_sub1}", f"bgp router-id {r1_lo}"] + common + [
                      f"neighbor {r2_lo} remote-as {d.cf_sub1}", f"neighbor {r2_lo} update-source lo",
                      f"neighbor {ext1} remote-as {EXT_AS['cf_ext1']}",
                      "address-family ipv4 unicast", f"neighbor {r2_lo} next-hop-self",
                      f"neighbor {ext1} route-map ALL in", f"neighbor {ext1} route-map ALL out",
                      "exit-address-family", "exit"],
            'cf_r2': ["route-map ALL permit 10", "exit",
                      f"router bgp {d.cf_sub1}", f"bgp router-id {r2_lo}"] + common + [
                      f"neighbor {r1_lo} remote-as {d.cf_sub1}", f"neighbor {r1_lo} update-source lo",
                      f"neighbor {r3} remote-as {d.cf_sub2}",
                      "address-family ipv4 unicast", f"neighbor {r3} route-map ALL in",
                      f"neighbor {r3} route-map ALL out", "exit-address-family", "exit"],
        }

    def solution_dmp(self) -> Dict[str, List[str]]:
        h, r, s, m = self.damping()
        return {'dmp_r1': [f"router bgp {self.data.our_as}", "address-family ipv4 unicast",
                           f"bgp dampening {h} {r} {s} {m}", "exit-address-family", "exit"]}

    def solution_gs(self) -> Dict[str, List[str]]:
        d = self.data
        isp1 = self.addr('gs_isp1', 'gs_l1')
        return {'gs_r1': ["route-map TO-ISP1 permit 10", "set community graceful-shutdown additive", "exit",
                          f"router bgp {d.our_as}", f"neighbor {isp1} graceful-shutdown",
                          "address-family ipv4 unicast", f"neighbor {isp1} route-map TO-ISP1 out",
                          "exit-address-family", "exit"]}

    # -- applying the solutions ----------------------------------------------------

    def _apply(self, solution: Dict[str, List[str]], step: int = 1):
        for r, cmds in solution.items():
            self._vtysh(r, *cmds, step=step)

    def _apply_mp(self):
        self._apply(self.solution_mp())
        self.cmd('mp_r1', f"sysctl -w {self.MP_SYSCTL}=1 && echo {self.MP_SYSCTL}=1 > /etc/sysctl.d/90-ecmp.conf")

    def _apply_cf(self):
        self._apply(self.solution_cf())
        # the loopback sessions may have tried before OSPF knew the loopbacks: try again now
        for r in ('cf_r1', 'cf_r2'):
            self.cmd(r, "sleep 3; vtysh -c 'clear bgp *'", step=2)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in MACHINES:
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in FRR_ROUTERS))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for r in FRR_ROUTERS:
            self.cmd(r, f"ip addr add {getattr(d.ips, f'{r}_lo')} dev lo")
        # public addresses: the destinations of pings and flows
        for r, name in (('ne_r1', 'ne_te1'), ('ne_far', 'ne_far'), ('mp_isp1', 'mp_q'), ('mp_isp1', 'mp_p'),
                        ('mp_isp2', 'mp_p'), ('cf_ext1', 'cf_e1'), ('cf_ext2', 'cf_e2'), ('gs_r1', 'gs_own'),
                        ('gs_isp1', 'gs_inet')):
            self.cmd(r, f"ip addr add {self.host(name)}/32 dev lo")
        self.file('mp_h1', FLOWS_SCRIPT, FLOWS_PY, permissions=0o755)
        self.file('dmp_cust', FLAP_SCRIPT, self.flap_script(), permissions=0o755)
        for r in FRR_ROUTERS:
            self.file(r, "/etc/frr/daemons", self._daemons(r), permissions=0o640, owner="frr:frr", step=2)
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(r, "systemctl start frr", step=2)
        # the customer's unstable prefix flaps for ever (part 4)
        self.cmd('dmp_cust', f"sleep 5; setsid -f {FLAP_SCRIPT} > /dev/null 2>&1", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (communautés)",
                                                  en="Part 1: solution (communities)",
                                                  de="Teil 1: Lösung (Communities)"))
    def solve_ne(self):
        self._apply(self.solution_ne())
        self.cmd('ne_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (multichemin)",
                                                  en="Part 2: solution (multipath)",
                                                  de="Teil 2: Lösung (Multipath)"))
    def solve_mp(self):
        self._apply_mp()
        self.cmd('mp_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (confédération)",
                                                  en="Part 3: solution (confederation)",
                                                  de="Teil 3: Lösung (Konföderation)"))
    def solve_cf(self):
        self._apply_cf()
        self.cmd('cf_r1', f"sleep {CONVERGE_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (amortissement)",
                                                  en="Part 4: solution (dampening)",
                                                  de="Teil 4: Lösung (Dampening)"))
    def solve_dmp(self):
        self._apply(self.solution_dmp())
        self.cmd('dmp_r1', f"sleep {DAMPENING_WAIT}", step=2, timeout=DAMPENING_WAIT + 30)

    @sre_state(user_allowed=False, description=tr("Bonus : solution (graceful shutdown)",
                                                  en="Bonus: solution (graceful shutdown)",
                                                  de="Bonus: Lösung (Graceful Shutdown)"))
    def solve_gs(self):
        self._apply(self.solution_gs())
        self.cmd('gs_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns (it waits for the flapping prefix to be suppressed).  Form questions are filled
        through cheat_answers."""
        self._apply(self.solution_dmp())
        self._apply(self.solution_ne())
        self._apply_mp()
        self._apply_cf()
        self._apply(self.solution_gs())
        self.cmd('dmp_r1', f"sleep {DAMPENING_WAIT}", step=3, timeout=DAMPENING_WAIT + 30)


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


_OPENERS = ("router ", "interface ", "route-map ", "address-family ")


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language (the French one has a space before the colon); the lines inside a block (``router``,
    ``route-map``, ``address-family``...) are indented."""
    blocks = []
    for router, cmds in solution.items():
        body, depth = ["configure terminal"], 1
        for c in cmds:
            if c in ("exit", "exit-address-family"):
                depth = max(1, depth - 1)
                body.append(" " * depth + c)
                continue
            body.append(" " * depth + c)
            if c.startswith(_OPENERS):
                depth += 1
        blocks.append((router, "\n".join(body + ["end", "write"])))
    return {lang: "\n\n".join(f"`{router}`{colon}\n\n```\n{body}\n```" for router, body in blocks)
            for lang, colon in (('fr', " :"), ('en', ":"), ('de', ":"))}


def _running_config(grade: Grade0, router: str) -> Dict:
    """The parsed running configuration of *router*; the empty shape before the results (or when
    vtysh fails)."""
    return get_frr_running_config(grade, router, allow_error=True) or parse_frr_config("")


def _counters(output: str) -> List[int]:
    """The transmitted packets of ``cat /sys/class/net/eth{0,1,2}/statistics/tx_packets``."""
    return [int(x) for x in re.findall(r'^\s*(\d+)\s*$', output or '', re.M)]


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the
    table of the sites, the result of _vtysh_text)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _ping(self, src: str, dest, source=None, step: int = 1) -> bool:
        """Three pings from *src* (``-I source``); True when one answers."""
        option = f" -I {source}" if source else ""
        output, _code = self.test(src, f"ping -c 3 -w 5{option} {dest}", step=step, allow_error=True)
        return 'bytes from' in (output or '')

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        addr, net, lo, host = ns.addr, ns.net, ns.lo, ns.host

        def best_via(routes: Dict, prefix, nexthop) -> bool:
            return str(bgp_best_path(routes, prefix).get('nexthop')) == str(nexthop)

        def gateways(routes: Dict, prefix) -> List[str]:
            return [str(gw) for gw, _dev in (routes.get(str(prefix)) or {}).get('nexthops', []) if gw]

        def neighbor(cfg: Dict, peer) -> Dict:
            return (cfg.get('router_bgp') or {}).get('neighbors', {}).get(str(peer)) or {}

        def peer_up(summary: Dict, peer) -> bool:
            return bool(((summary.get('peers') or {}).get(str(peer)) or {}).get('established'))

        def has_community(prefix_data: Dict, community: str, peer=None) -> bool:
            return any(community in p['communities'] and (peer is None or p['peer'] == str(peer))
                       for p in prefix_data['paths'])

        # ---------------- diagnostics kept in the archive -------------------------
        for r in STUDENT_ROUTERS:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        ne_isp_te = [get_bgp_prefix(self, 'ne_isp', net(p), allow_error=True) for p in ('ne_te1', 'ne_te2')]
        ne_isp_c1 = get_bgp_prefix(self, 'ne_isp', net('ne_c1'), allow_error=True)
        ne_isp_routes = get_bgp_routes(self, 'ne_isp', allow_error=True)
        ne_far_routes = get_bgp_routes(self, 'ne_far', allow_error=True)
        ne_ping = self._ping('ne_far', host('ne_te1'), source=host('ne_far'))

        mp_cfg = _running_config(self, 'mp_r1')
        mp_routes = get_bgp_routes(self, 'mp_r1', allow_error=True)
        mp_k = get_kernel_routes(self, 'mp_r1', allow_error=True)
        mp_hash_out, _code = self.test('mp_r1', f"sysctl -n {ns.MP_SYSCTL}", allow_error=True)
        counters = "cat " + " ".join(f"/sys/class/net/{iface('mp_r1', n)}/statistics/tx_packets"
                                     for n in ('mp_l1a', 'mp_l1b', 'mp_l2'))
        mp_before, _code = self.test('mp_r1', counters, allow_error=True)
        self.test('mp_h1', f"python3 {FLOWS_SCRIPT} {host('mp_p')} {FLOW_COUNT} {FLOW_FIRST_PORT}", step=2,
                  allow_error=True)
        mp_after, _code = self.test('mp_r1', counters, step=3, allow_error=True)

        cf_cfg = {r: _running_config(self, r) for r in ('cf_r1', 'cf_r2')}
        cf_sum = {r: get_bgp_summary(self, r, allow_error=True) for r in ('cf_r1', 'cf_r2')}
        cf_routes = {r: get_bgp_routes(self, r, allow_error=True) for r in ('cf_r1', 'cf_r2', 'cf_ext1', 'cf_ext2')}
        cf_r1_e2 = get_bgp_prefix(self, 'cf_r1', net('cf_e2'), allow_error=True)
        cf_ping = self._ping('cf_ext1', host('cf_e2'), source=host('cf_e1'))

        dmp_cfg = _running_config(self, 'dmp_r1')
        dmp_damped = get_bgp_dampened_paths(self, 'dmp_r1')
        dmp_f = get_bgp_prefix(self, 'dmp_r1', net('dmp_f'), allow_error=True)
        dmp_isp_routes = get_bgp_routes(self, 'dmp_isp', allow_error=True)

        gs_isp1 = addr('gs_isp1', 'gs_l1')
        gs_cfg = _running_config(self, 'gs_r1')
        gs_sum = get_bgp_summary(self, 'gs_r1', allow_error=True)
        gs_routes = get_bgp_routes(self, 'gs_r1', allow_error=True)
        gs_isp1_own = get_bgp_prefix(self, 'gs_isp1', net('gs_own'), allow_error=True)

        # ---------------- texts shared by the questions ---------------------------
        sites = [('ne', tr("1 — communautés bien connues"),
                  tr("`ne_r1` ; `ne_isp`, `ne_far`, `ne_cust` sans terminal")),
                 ('mp', tr("2 — multichemin"), tr("`mp_r1`, l'hôte `mp_h1` ; `mp_isp1`, `mp_isp2` sans terminal")),
                 ('cf', tr("3 — confédération"), tr("`cf_r1`, `cf_r2` (à configurer), `cf_r3`, `cf_r4` (déjà "
                                                    "configurés) ; `cf_ext1`, `cf_ext2` sans terminal")),
                 ('dmp', tr("4 — amortissement"), tr("`dmp_r1` ; `dmp_isp`, `dmp_cust` sans terminal")),
                 ('gs', tr("bonus — graceful shutdown"), tr("`gs_r1` ; `gs_isp1`, `gs_isp2` sans terminal"))]
        # one table per language (its cells are tr() texts)
        site_rows = {lang: "\n".join(f"| {part.resolve(lang)} | `{site}_*` | {machines.resolve(lang)} |"
                                     for site, part, machines in sites)
                     for lang in ('fr', 'en', 'de')}
        members: Dict[str, List[str]] = {}
        for m, nets in MACHINE_IFACES.items():
            for i, n in enumerate(nets):
                if m in HOSTS:
                    members.setdefault(n, []).append(f"`{m}` (`{d.ips.mp_h1.ip}`)")
                else:
                    members.setdefault(n, []).append(f"`{m}` eth{i} (`{addr(m, n)}`)")
        address_rows = [f"| `{n}` | `{net(n)}` | {', '.join(v)} |" for n, v in members.items()]
        address_rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                         + ", ".join(f"`{r}` `{lo(r)}`" for r in FRR_ROUTERS if site_of(r) == site) + " |"
                         for site in SITE_NUMBER]
        addressing = "\n".join(address_rows)
        as_rows = "\n".join(f"| `{r}` | {asn} |" for r, asn in EXT_AS.items())

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="4693cc9ece3b2af0",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente les communautés (dont les communautés bien connues),
le multichemin, les confédérations, l'amortissement des oscillations et le *graceful shutdown*, leur
configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site, et les
  quatre routeurs `cf_r*` (l'AS {our_as} y est une confédération). Les autres routeurs appartiennent à
  d'autres opérateurs : vous n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` (et `ospfd` dans la confédération) :
  configurez-les avec `vtysh`. Les sessions BGP de vos routeurs existent déjà, avec leurs politiques
  (route-map `ALL`), sauf sur `cf_r1` et `cf_r2`.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `ne_isp-eth1` désigne l'adresse de l'interface `eth1` de
  `ne_isp`, `cf_r2-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP sont pris
dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in|out`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
configuration), les tables de routage, et lance des `ping` et une série de flux depuis `mp_h1`.
"""), site_rows=site_rows, our_as=d.our_as, as_rows=as_rows, pub=net('pub'), addressing=addressing)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ne`, `solve_mp`, `solve_cf`, `solve_dmp` et `solve_gs` (onglet *Appliquer
une configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes et attend {wait} s (la suppression du préfixe instable) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

`dmp_cust` retire et réannonce son préfixe instable toutes les {half} s (`{script}`, lancé par l'état
initial ; il ne survit pas au redémarrage de la machine).
""").format(wait=DAMPENING_WAIT, half=FLAP_HALF_PERIOD, script=FLAP_SCRIPT)),
        )

        # =====================================================================
        # Part 1 — well-known communities (ne)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("ne"), tr("Partie 1 — communautés bien connues (site ne)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Communautés bien connues"),
            hash="fce2cb8703bf8011",
            description=tr("""
`ne_r1` a un fournisseur, `ne_isp` (AS {asi}), qui a lui-même pour pair `ne_far` (AS {asf}, « le
reste de l'Internet »), et un client, `ne_cust` (AS {asc}). Il annonce votre bloc `{own}`.

`ne_cust` annonce trois préfixes : `{c1}` sans communauté, `{c2}` marqué **`no-export`** et `{c3}`
marqué **`no-advertise`** (sections @@ref:communities@@ et @@ref:well-known@@).

1. **Observation.** Sur `ne_r1`, quels préfixes de `ne_cust` reçoit-on, avec quelles communautés
   (`show bgp ipv4 unicast P`) ? Lesquels annonce-t-il à `ne_isp` (`show bgp ipv4 unicast neighbors
   {isp} advertised-routes`) ? Pourquoi ?
2. **Ingénierie de trafic.** Annoncez à `ne_isp` (et seulement à lui) les deux /24 `{te1}` et `{te2}`
   de votre bloc, marqués **`no-export`** : `ne_isp` doit les recevoir, `ne_far` ne voir que `{own}`.
   Les routes statiques vers `blackhole` de ces deux /24 existent déjà.
3. **Demande du client.** `ne_cust` veut que `{c1}` ne soit pas propagé au-delà de votre fournisseur :
   marquez-le **`no-export`** vers `ne_isp`.
4. Vérifiez chez `ne_isp` (`advertised-routes`) et chez `ne_far` (`ping {far_addr}` depuis `ne_r1`
   passe toujours).
""").format(asi=EXT_AS['ne_isp'], asf=EXT_AS['ne_far'], asc=EXT_AS['ne_cust'], own=net('ne_own'), c1=net('ne_c1'),
            c2=net('ne_c2'), c3=net('ne_c3'), isp=addr('ne_isp', 'ne_l1'), te1=net('ne_te1'), te2=net('ne_te2'),
            far_addr=host('ne_far'))
            + hint(tr("""
**Indice 1.** La liste de préfixes, la route-map de sortie et `set community` ont leur modèle dans la
section @@ref:communities-frr@@ ; pourquoi une communauté ajoutée en sortie n'empêche pas l'annonce à ce
pair est dans la section @@ref:well-known@@ (« Où s'applique la vérification »).
"""))
            + hint(tr("""
**Indice 2.**

- Une route statique n'est pas annoncée d'elle-même : chaque /24 a besoin de sa ligne `network`.
- Une route-map se termine par un refus implicite. Si `{own}` a disparu de `advertised-routes`, il
  manque une dernière séquence `permit` sans `match`.
- `advertised-routes` seul ne montre pas les communautés : ajoutez `detail` à la fin de la commande et
  cherchez la ligne `Community:`.
- Une fois dans la table BGP, les deux /24 partent aussi vers `ne_cust`, dont la route-map de sortie
  `ALL` laisse tout passer : une autre route-map de sortie les arrête.
""").format(own=net('ne_own')), level=2)
            + hint(tr("""
**Indice 3.** Sur `ne_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

De même, pour ne pas annoncer les deux /24 à `ne_cust` :

```
route-map TO-CUST deny 10
match ip address prefix-list TE
exit
route-map TO-CUST permit 20
exit
router bgp {our_as}
address-family ipv4 unicast
neighbor {cust} route-map TO-CUST out
exit-address-family
exit
```

Puis relisez ce qui part vers `ne_isp`, communautés comprises :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes detail"
```
""").format(conf="\n".join(ns.solution_ne()['ne_r1']), our_as=d.our_as, cust=addr('ne_cust',
                  'ne_l2'), isp=addr('ne_isp', 'ne_l1')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

La route-map de sortie ajoute la communauté **après** la vérification des communautés bien connues
par `ne_r1` : les routes partent chez `ne_isp`, qui les garde pour lui. `{c2}` (`no-export` posé par
le client) n'est pas annoncé à `ne_isp` (session eBGP) ; `{c3}` (`no-advertise`) n'arrive même pas
chez `ne_r1` : `ne_cust` ne l'annonce à personne.

Évaluation : `ne_te_isp` (3 : les deux /24 chez `ne_isp` avec `no-export`), `ne_te_far` (3 : `ne_far`
a `{own}` mais aucun des /24), `ne_c1_isp` (2 : `{c1}` chez `ne_isp` avec `no-export`), `ne_c1_far`
(2 : absent de `ne_far`), `ne_reach` (2 : `ne_far` joint `{te_addr}`).
"""), solution=_vtysh_text(ns.solution_ne()), c2=net('ne_c2'), c3=net('ne_c3'), own=net('ne_own'),
            c1=net('ne_c1'), te_addr=host('ne_te1'))),
        )
        cheat_ne = {'c2': 'no-export', 'count': '1', 'value': NO_EXPORT_VALUE, 'c3': 'never'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site ne"),
            hash="4bb9ae680b14cf9e",
            description=tr("""
- communauté de `{c2}` vue par `ne_r1` : @@{{c2:[a-zA-Z0-9:-]+}}@@
- au départ, nombre de préfixes de `ne_cust` que `ne_r1` annonce à `ne_isp` : @@{{count:[0-9]+}}@@
- valeur de `no-export` (forme `AS:valeur`) : @@{{value:[0-9:]+}}@@
- `{c3}` :
  @@{{c3:>n'arrive jamais chez ne_r1>>>never|arrive chez ne_r1 qui ne le réannonce pas>>>stops|arrive chez ne_isp qui ne le réannonce pas>>>isp|est propagé partout>>>everywhere}}@@
""").format(c2=net('ne_c2'), c3=net('ne_c3'))
            + hint(tr("""
**Indice 1.** La communauté de `{c2}` est celle que son propriétaire lui a donnée : la question
précédente la nomme. Les préfixes annoncés à `ne_isp` se comptent sur `ne_r1` avec
`show bgp ipv4 unicast neighbors {isp} advertised-routes`. La valeur et l'effet de chaque nom sont dans
le tableau de la section @@ref:well-known@@.
""").format(c2=net('ne_c2'), isp=addr('ne_isp', 'ne_l1')))
            + hint(tr("""
**Indice 2.**

- Dans `advertised-routes`, les préfixes de `ne_cust` sont ceux dont la colonne `Path` contient l'AS
  {asc} : ne comptez ni votre bloc, ni les préfixes de `ne_isp` et de `ne_far`.
- `% Network not in table` veut dire que le préfixe n'est pas dans la table du routeur : il ne l'a pas
  reçu, ou il l'a refusé à l'entrée. La route-map d'entrée `ALL` de `ne_r1` ne refuse rien.
- Un routeur applique l'effet d'une communauté aux routes de **sa** table : commencez le raisonnement
  par le routeur qui l'a posée.
""").format(asc=EXT_AS['ne_cust']), level=2)
            + hint(tr("""
**Indice 3.** Sur `ne_r1` :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
vtysh -c "show bgp ipv4 unicast {c3}"
```

Dans la première sortie, comptez les lignes dont la colonne `Path` contient {asc}. La seconde dit si
`{c3}` est arrivé dans la table de `ne_r1`. Pour la valeur, prenez la deuxième colonne du tableau de la
section @@ref:well-known@@, sans ce qui est entre parenthèses.
""").format(c3=net('ne_c3'), isp=addr('ne_isp', 'ne_l1'), asc=EXT_AS['ne_cust']), level=3)
            + instructor(tr("""
**Solution.** **no-export** ; **1** (`{c1}` seulement) ; **{value}** (0xFFFFFF01) ; `{c3}`
**n'arrive jamais chez `ne_r1`** (`no-advertise` : `ne_cust` ne l'annonce à aucun pair).

Évaluation : `ne_q_c2`, `ne_q_count`, `ne_q_value` (1 chacun) et, pour l'enseignant seulement,
`ne_q_c3` (1).
""").format(c1=net('ne_c1'), value=NO_EXPORT_VALUE, c3=net('ne_c3'))),
            cheat_answers={"final": cheat_ne, "solve_ne": cheat_ne},
        )
        r1_ne = addr('ne_r1', 'ne_l1')
        te_isp_ok = all(has_community(p, 'noExport', r1_ne) for p in ne_isp_te)
        c1_isp_ok = has_community(ne_isp_c1, 'noExport', r1_ne)
        self.add_grade_element(
            title=no_tr("ne_te_isp"), max_grade=3, grade_part=part1, grade=3 * int(te_isp_ok),
            description=tr("les /24 annoncés au fournisseur avec no-export"),
        )
        self.add_grade_element(
            title=no_tr("ne_te_far"), max_grade=3, grade_part=part1,
            grade=3 * int(te_isp_ok and str(net('ne_own')) in ne_far_routes
                          and not any(str(net(p)) in ne_far_routes for p in ('ne_te1', 'ne_te2'))),
            description=tr("au-delà du fournisseur, seul le bloc est visible"),
        )
        self.add_grade_element(
            title=no_tr("ne_c1_isp"), max_grade=2, grade_part=part1, grade=2 * int(c1_isp_ok),
            description=tr("préfixe du client marqué no-export vers le fournisseur"),
        )
        self.add_grade_element(
            title=no_tr("ne_c1_far"), max_grade=2, grade_part=part1,
            grade=2 * int(c1_isp_ok and bool(ne_far_routes) and str(net('ne_c1')) not in ne_far_routes),
            description=tr("préfixe du client non propagé au-delà"),
        )
        self.add_grade_element(
            title=no_tr("ne_reach"), max_grade=2, grade_part=part1, grade=2 * int(te_isp_ok and ne_ping),
            description=tr("le reste de l'Internet joint toujours le bloc"),
        )
        self.add_grade_element(
            title=no_tr("ne_q_c2"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get('c2')).replace('_', '-') in ('no-export', NO_EXPORT_VALUE)),
            description=tr("communauté posée par le client"),
        )
        self.add_grade_element(
            title=no_tr("ne_q_count"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('count')) == 1),
            description=tr("préfixes du client annoncés au fournisseur"),
        )
        self.add_grade_element(
            title=no_tr("ne_q_value"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get('value')).replace(' ', '') == NO_EXPORT_VALUE), description=tr("valeur de no-export"),
        )
        self.add_grade_element(
            title=no_tr("ne_q_c3"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get('c3')) == cheat_ne['c3']), description=tr("effet de no-advertise"),
        )

        # =====================================================================
        # Part 2 — multipath (mp)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("mp"), tr("Partie 2 — multichemin (site mp)"))
        isp1a, isp1b, isp2 = addr('mp_isp1', 'mp_l1a'), addr('mp_isp1', 'mp_l1b'), addr('mp_isp2', 'mp_l2')
        self.question_dummy(
            section=self.section(0),
            title=tr("Répartir le trafic sur plusieurs chemins"),
            hash="9f7f267da651cc1b",
            description=tr("""
`mp_r1` a deux liens et deux sessions avec `mp_isp1` (AS {as1}), une session avec `mp_isp2`
(AS {as2}). `mp_isp1` annonce `{q}` ; un service présent chez les deux fournisseurs, `{p}`, est
annoncé par chacun avec un AS_PATH d'un seul AS. L'hôte `mp_h1` (`{h1}`) est derrière `mp_r1`.

1. **Observation.** Sur `mp_r1` : combien de prochains sauts pour `{q}` et pour `{p}` (`ip route`,
   `show bgp ipv4 unicast`, marque `=`) ? Pourquoi `mp_isp2` n'est-il pas utilisé pour `{p}` (section
   @@ref:multipath@@) ?
2. **Multichemin entre fournisseurs.** Faites installer par `mp_r1` les trois chemins de `{p}`.
3. **Répartition.** Depuis `mp_h1`, `python3 {flows} {p_addr} 60 40000` envoie un datagramme UDP depuis
   chacun de 60 ports source. Regardez les compteurs des interfaces de `mp_r1` (`ip -s link`) :
   comment se répartissent ces flux ? Faites en sorte qu'ils se répartissent sur les trois liens, de
   façon durable (section @@ref:hash@@).
""").format(as1=EXT_AS['mp_isp1'], as2=EXT_AS['mp_isp2'], q=net('mp_q'), p=net('mp_p'), h1=d.ips.mp_h1.ip,
            flows=FLOWS_SCRIPT, p_addr=host('mp_p'))
            + hint(tr("""
**Indice 1.** Les conditions d'équivalence de deux chemins, et la commande qui en lève une, sont dans
la section @@ref:multipath@@. Les champs du hachage, la commande à effet immédiat et le fichier qui la
rend durable sont dans la section @@ref:hash@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp ipv4 unicast {p}` détaille les trois chemins : comparez-les critère par critère, dans
  l'ordre de la section @@ref:multipath@@. Selon l'ordre d'ouverture des sessions, le meilleur chemin
  est celui de `mp_isp1` ou celui de `mp_isp2` : dans les deux cas, les trois ne sont pas installés
  ensemble.
- Vérifiez les deux réglages l'un après l'autre : `ip route show {p}` doit d'abord montrer trois
  `nexthop` ; tant qu'il en manque un, le hachage n'y peut rien.
- Les compteurs sont cumulés : lisez la ligne `TX` de `eth0`, `eth1` et `eth2` avant et après l'envoi,
  et comparez les différences.
- C'est `mp_r1` qui choisit le prochain saut : le réglage du noyau va sur lui, pas sur `mp_h1`.
  `sysctl {sysctl}` montre la valeur en service ; un fichier de `/etc/sysctl.d/` ne la change pas tout
  de suite.
""").format(p=net('mp_p'), sysctl=ns.MP_SYSCTL), level=2)
            + hint(tr("""
**Indice 3.** Sur `mp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `mp_r1`, la valeur en service et le fichier lu au démarrage :

```
sysctl -w {sysctl}=1
echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf
```

et la route, qui doit avoir trois lignes `nexthop` :

```
ip route show {p}
```
""").format(conf="\n".join(ns.solution_mp()['mp_r1']), sysctl=ns.MP_SYSCTL, p=net('mp_p')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

et, sur `mp_r1` : `sysctl -w {sysctl}=1` et `echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf`.

FRR installe déjà les deux chemins de `mp_isp1` (même AS voisin, multichemin actif par défaut) :
`{q}` a deux prochains sauts. Pour `{p}`, le chemin de `mp_isp2` a un autre AS voisin : il n'entre
dans le multichemin qu'avec `multipath-relax`. Avec le hachage par défaut (adresses seulement), les 60
flux de `mp_h1` vers la même adresse partent tous par le même lien ; avec `{sysctl}=1` (ports
compris), environ 20 par lien.

Évaluation : `mp_relax_conf` (1), `mp_three_paths` (3 : trois prochains sauts dans le noyau pour
`{p}`), `mp_bgp_flags` (1 : les trois chemins installés), `mp_hash` (2), `mp_spread` (3 : chacun des
trois liens porte au moins {min_flows} des {count} flux de l'évaluation).
"""), solution=_vtysh_text(ns.solution_mp()), sysctl=ns.MP_SYSCTL, q=net('mp_q'), p=net('mp_p'),
            min_flows=FLOW_MIN_PER_LINK, count=FLOW_COUNT)),
        )
        cheat_mp = {'q_paths': '2', 'relax': 'neighbor_as', 'hash': 'addresses', 'default': 'on'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site mp"),
            hash="c1955cf8e4e57b97",
            description=tr("""
- au départ, nombre de prochains sauts de `mp_r1` vers `{q}` : @@{{q_paths:[0-9]+}}@@
- au départ, le chemin de `mp_isp2` vers `{p}` n'est pas installé avec les deux autres car :
  @@{{relax:>son AS voisin n'est pas celui du meilleur chemin>>>neighbor_as|son AS_PATH est plus long>>>longer|sa local-preference est plus basse>>>locpref|maximum-paths vaut 1 par défaut>>>maxpaths}}@@
- par défaut, le noyau choisit le prochain saut d'un paquet d'après :
  @@{{hash:>les adresses source et destination>>>addresses|les adresses et les ports>>>ports|un tirage paquet par paquet>>>packet|le premier prochain saut toujours>>>first}}@@
- avec FRR, le multichemin eBGP :
  @@{{default:>est actif sans configuration>>>on|demande maximum-paths>>>off|n'existe qu'entre deux AS voisins différents>>>relax}}@@
""").format(q=net('mp_q'), p=net('mp_p'))
            + hint(tr("""
**Indice 1.** Les prochains sauts se comptent sur `mp_r1` dans `ip route show {q}`. Les critères de
l'équivalence, et ce que FRR fait quand rien n'est configuré, sont dans la section @@ref:multipath@@ ;
le choix du noyau, dans le tableau de la section @@ref:hash@@.
""").format(q=net('mp_q')))
            + hint(tr("""
**Indice 2.**

- Pour le chemin de `mp_isp2`, éliminez les propositions une à une avec `show bgp ipv4 unicast {p}` :
  combien de numéros d'AS dans chaque chemin ? une valeur `localpref` est-elle affichée ? combien de
  chemins sont déjà installés vers l'autre préfixe ?
- Pour le multichemin de FRR, cherchez `maximum-paths` dans `show running-config`, puis rapprochez ce
  que vous trouvez du nombre de prochains sauts que vous avez compté.
- Les questions portent sur l'état de départ : `bgp bestpath as-path multipath-relax` et la valeur 1 du
  hachage n'y étaient pas encore.
""").format(p=net('mp_p')), level=2)
            + hint(tr("""
**Indice 3.** Sur `mp_r1` :

```
ip route show {q}
vtysh -c "show bgp ipv4 unicast {p}"
vtysh -c "show running-config" | grep maximum-paths
```

Comptez les lignes `nexthop` de la première sortie. Dans la deuxième, comparez terme à terme un chemin
de `mp_isp1` et celui de `mp_isp2` : ce qui diffère est la réponse. Si la troisième n'affiche rien,
personne n'a réglé le nombre de chemins. Pour le noyau, lisez la ligne du tableau marquée comme valeur
par défaut.
""").format(q=net('mp_q'), p=net('mp_p')), level=3)
            + instructor(tr("""
**Solution.** **2** ; **son AS voisin n'est pas celui du meilleur chemin** ; **les adresses source et
destination** (`fib_multipath_hash_policy` 0) ; **actif sans configuration**.

Évaluation : `mp_q_paths` (1) et, pour l'enseignant seulement, `mp_q_relax`, `mp_q_hash`,
`mp_q_default` (1 chacun).
""")),
            cheat_answers={"final": cheat_mp, "solve_mp": cheat_mp},
        )
        three = sorted(gateways(mp_k, net('mp_p'))) == sorted(str(x) for x in (isp1a, isp1b, isp2))
        before, after = _counters(mp_before), _counters(mp_after)
        spread = [b - a for a, b in zip(before, after)] if len(before) == len(after) == 3 else []
        self.add_grade_element(
            title=no_tr("mp_relax_conf"), max_grade=1, grade_part=part2,
            grade=int('as-path multipath-relax' in mp_cfg['router_bgp']['bestpath']),
            description=tr("condition du même AS voisin levée"),
        )
        self.add_grade_element(
            title=no_tr("mp_three_paths"), max_grade=3, grade_part=part2, grade=3 * int(three),
            description=tr("trois prochains sauts vers le service"),
        )
        p_paths = mp_routes.get(str(net('mp_p')), [])
        self.add_grade_element(
            title=no_tr("mp_bgp_flags"), max_grade=1, grade_part=part2,
            grade=int(len(p_paths) == 3 and all(p['multipath'] or p['best'] for p in p_paths)),
            description=tr("trois chemins BGP installés"),
        )
        self.add_grade_element(
            title=no_tr("mp_hash"), max_grade=2, grade_part=part2, grade=2 * int(_int(mp_hash_out) == 1),
            description=tr("hachage sur les ports"),
        )
        self.add_grade_element(
            title=no_tr("mp_spread"), max_grade=3, grade_part=part2,
            grade=3 * int(three and bool(spread) and min(spread) >= FLOW_MIN_PER_LINK),
            description=tr("flux répartis sur les trois liens"),
        )
        self.add_grade_element(
            title=no_tr("mp_q_paths"), max_grade=1, grade_part=part2, grade=int(_int(q2.get('q_paths')) == 2),
            description=tr("prochains sauts par défaut"),
        )
        for key, label in (('relax', tr("condition du même AS voisin")), ('hash', tr("hachage par défaut")),
                           ('default', tr("multichemin par défaut"))):
            self.add_grade_element(
                title=no_tr(f"mp_q_{key}"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                grade=int(_norm(q2.get(key)) == cheat_mp[key]), description=label,
            )

        # =====================================================================
        # Part 3 — confederation (cf)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("cf"), tr("Partie 3 — confédération (site cf)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une confédération"),
            hash="8d0f27382ad8f2fb",
            description=tr("""
Dans ce site, l'AS **{our_as}** est une **confédération** de deux AS membres (section
@@ref:confed@@) : **{s1}** (`cf_r1`, `cf_r2`) et **{s2}** (`cf_r3`, `cf_r4`). Les quatre routeurs
sont en ligne ; OSPF tourne déjà entre eux (liens internes et adresses de bouclage). `cf_ext1`
(AS {e1}, `{pe1}`) est relié à `cf_r1`, `cf_ext2` (AS {e2}, `{pe2}`) à `cf_r4` ; tous deux voient
l'AS {our_as}.

`cf_r3` et `cf_r4` sont configurés (regardez leur configuration) : session iBGP entre leurs adresses
de bouclage, session eBGP de confédération de `cf_r3` vers `cf_r2` (`{r2l23}`), session avec
`cf_ext2`. `cf_r4` donne une `local-preference` de {lp} aux routes de `cf_ext2` et annonce `{s2net}`,
`{n}` marqué **`no-export`** et `{l}` marqué **`local-AS`**.

1. **Configuration.** Configurez BGP sur `cf_r1` et `cf_r2` (AS membre {s1}) : identifiant et pairs
   de la confédération, session iBGP entre leurs adresses de bouclage (`next-hop-self` de `cf_r1` vers
   `cf_r2`), session eBGP de confédération de `cf_r2` vers `cf_r3` (`{r3l23}`), session de `cf_r1` avec
   `cf_ext1` (`{ext1}`).
2. **Observation.** Comparez l'AS_PATH de `{pe2}` sur `cf_r1`, `cf_r2` et (d'après ce que reçoit
   `cf_ext1` : `show bgp ipv4 unicast neighbors {ext1} advertised-routes` sur `cf_r1`) chez `cf_ext1`.
   Que devient la `local-preference` posée par `cf_r4` ? Où vont `{n}` et `{l}` ?
3. Vérifiez que `cf_ext1` et `cf_ext2` échangent leurs préfixes (`ping -I {e1addr} {e2addr}` depuis…
   l'évaluation le fait).
""").format(our_as=d.our_as, s1=d.cf_sub1, s2=d.cf_sub2, e1=EXT_AS['cf_ext1'], pe1=net('cf_e1'),
            e2=EXT_AS['cf_ext2'], pe2=net('cf_e2'), r2l23=addr('cf_r2', 'cf_l23'), lp=LOCAL_PREF_EXT2,
            s2net=net('cf_s2'), n=net('cf_n'), l=net('cf_l'), r3l23=addr('cf_r3', 'cf_l23'),
            ext1=addr('cf_ext1', 'cf_le1'), e1addr=host('cf_e1'), e2addr=host('cf_e2'))
            + hint(tr("""
**Indice 1.** Le bloc de configuration de la section @@ref:confed@@ est le modèle, une ligne par
élément demandé ; `update-source` et `next-hop-self` sont rappelés dans la section @@ref:frr@@. Les
adresses de bouclage sont dans le plan d'adressage de la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- `BGP instance is already running; AS is …` : `router bgp` a déjà été tapé avec un autre numéro.
  Retirez-le (`no router bgp …`) : le bon est celui de l'AS **membre**, l'autre ne va que dans
  l'identifiant.
- La session de `cf_r2` avec `cf_r3` reste en `Idle` : `bgp confederation peers` manque sur `cf_r2`. Son
  numéro est celui de l'autre AS membre, pas du vôtre.
- `(Policy)` à la place d'un nombre pour `cf_ext1` dans `show bgp ipv4 unicast summary` : cette session
  attend une route-map en entrée **et** en sortie, et `ALL` n'existe pas encore sur `cf_r1`.
- `{pe1}` sans `*` dans la table de `cf_r2` : son prochain saut est hors d'OSPF, il manque
  `next-hop-self` sur `cf_r1`.
""").format(pe1=net('cf_e1')), level=2)
            + hint(tr("""
**Indice 3.** Sur `cf_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

De même sur `cf_r2` :

```
{r2}
```

Une demi-minute plus tard, `show bgp ipv4 unicast summary` doit montrer, sur chacun des deux, un nombre
de préfixes pour chaque voisin.
""").format(r1="\n".join(ns.solution_cf()['cf_r1']), r2="\n".join(ns.solution_cf()['cf_r2'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Vu de `cf_r1`, `{pe2}` a l'AS_PATH `({s2}) {e2}` et la `local-preference` {lp} (conservée entre AS
membres) ; `cf_ext1` reçoit `{our_as} {e2}` : les AS membres disparaissent à la sortie. `{n}`
(`no-export`) va jusqu'à `cf_r1` mais pas chez `cf_ext1` ; `{l}` (`local-AS`) reste dans l'AS membre
{s2} (`cf_r3`, `cf_r4`).

Évaluation : `cf_conf` (2 : un par routeur), `cf_sessions` (3 : iBGP `cf_r1`–`cf_r2`, `cf_r2`–`cf_r3`,
`cf_r1`–`cf_ext1`), `cf_ext1_path` (3), `cf_ext2_path` (2), `cf_inside` (2 : `({s2})` vu de `cf_r1`),
`cf_localpref` (2), `cf_no_export` (3), `cf_local_as` (2), `cf_ping` (2).
"""), solution=_vtysh_text(ns.solution_cf()), pe2=net('cf_e2'), s2=d.cf_sub2, e2=EXT_AS['cf_ext2'],
            lp=LOCAL_PREF_EXT2, our_as=d.our_as, n=net('cf_n'), l=net('cf_l'))),
        )
        cheat_cf = {'path': f"{d.our_as} {EXT_AS['cf_ext2']}", 'attr': 'localpref', 'nexthop': 'unchanged'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site cf"),
            hash="b4459e47b484f6a7",
            description=tr("""
- AS_PATH de `{pe2}` reçu par `cf_ext1` : @@{{path:[0-9 ]+}}@@
- l'attribut conservé d'un AS membre à l'autre et jamais transmis à un AS externe :
  @@{{attr:>LOCAL_PREF>>>localpref|ORIGIN>>>origin|AS_PATH>>>aspath|COMMUNITY>>>community}}@@
- le NEXT_HOP d'une route passée par une session eBGP de confédération :
  @@{{nexthop:>est conservé, comme en iBGP>>>unchanged|devient l'adresse du routeur qui l'annonce, comme en eBGP>>>self|est retiré>>>removed}}@@
""").format(pe2=net('cf_e2'))
            + hint(tr("""
**Indice 1.** Ce que devient l'AS_PATH à la sortie d'une confédération, et les attributs qu'une
session eBGP de confédération conserve, sont dans la section @@ref:confed@@.
`show bgp ipv4 unicast {pe2}` montre ces attributs sur `cf_r1` et `cf_r2` ; `tcpdump` sur l'interface de
`cf_r1` vers `cf_ext1` montre ceux qui partent vraiment.
""").format(pe2=net('cf_e2')))
            + hint(tr("""
**Indice 2.**

- Ne recopiez pas la colonne `Path` d'`advertised-routes` : elle donne le chemin de la table de `cf_r1`,
  parenthèses comprises, avant ce que le routeur y change en l'envoyant à un AS externe.
- Pour le NEXT_HOP, prenez l'adresse affichée pour `{pe2}` sur `cf_r2` et cherchez à qui elle
  appartient : au voisin qui lui a envoyé la route, ou à un routeur plus loin ?
- Pour l'attribut, comparez les deux sorties : ce qui est encore affiché avec la même valeur sur
  `cf_r1`, et qui n'est pas dans le message envoyé à `cf_ext1`.
""").format(pe2=net('cf_e2')), level=2)
            + hint(tr("""
**Indice 3.** Sur `cf_r1`, demandez un nouvel envoi des routes pendant une capture de dix secondes :

```
timeout 10 tcpdump -nvi eth0 tcp port 179 &
sleep 2; vtysh -c "clear bgp {ext1} soft out"; wait
```

Dans le message `Update` qui se termine par `{pe2}`, recopiez les numéros de la ligne `AS Path`. Puis,
sur `cf_r2` :

```
vtysh -c "show bgp ipv4 unicast {pe2}"
grep cf_r /etc/hosts
```

L'adresse qui suit la ligne de l'AS_PATH est le NEXT_HOP : cherchez son nom dans la seconde liste.
""").format(ext1=addr('cf_ext1', 'cf_le1'), pe2=net('cf_e2')), level=3)
            + instructor(tr("""
**Solution.** **{path}** ; **LOCAL_PREF** ; **conservé, comme en iBGP**.

Évaluation : `cf_q_path` (1) et, pour l'enseignant seulement, `cf_q_attr`, `cf_q_nexthop` (1 chacun).
""").format(path=cheat_cf['path'])),
            cheat_answers={"final": cheat_cf, "solve_cf": cheat_cf},
        )

        def confed_ok(r: str) -> int:
            rb = cf_cfg[r]['router_bgp']
            return int(rb.get('as') == d.cf_sub1 and rb.get('confederation_identifier') == d.our_as
                       and d.cf_sub2 in rb.get('confederation_peers', []))

        r1, r2 = cf_sum['cf_r1'], cf_sum['cf_r2']
        ext1_e2 = bgp_best_path(cf_routes['cf_ext1'], net('cf_e2'))
        ext2_e1 = bgp_best_path(cf_routes['cf_ext2'], net('cf_e1'))
        inside = next((p for p in cf_r1_e2['paths'] if p['best']), {})
        self.add_grade_element(
            title=no_tr("cf_conf"), max_grade=2, grade_part=part3, grade=confed_ok('cf_r1') + confed_ok('cf_r2'),
            description=tr("cf_r1 et cf_r2 dans la confédération"),
        )
        self.add_grade_element(
            title=no_tr("cf_sessions"), max_grade=3, grade_part=part3,
            grade=int(peer_up(r1, lo('cf_r2'))) + int(peer_up(r2, addr('cf_r3', 'cf_l23')))
            + int(peer_up(r1, addr('cf_ext1', 'cf_le1'))),
            description=tr("sessions de cf_r1 et cf_r2 établies"),
        )
        self.add_grade_element(
            title=no_tr("cf_ext1_path"), max_grade=3, grade_part=part3,
            grade=3 * int(ext1_e2.get('as_list') == [d.our_as, EXT_AS['cf_ext2']]),
            description=tr("cf_ext1 voit l'identifiant de la confédération"),
        )
        self.add_grade_element(
            title=no_tr("cf_ext2_path"), max_grade=2, grade_part=part3,
            grade=2 * int(ext2_e1.get('as_list') == [d.our_as, EXT_AS['cf_ext1']]),
            description=tr("cf_ext2 voit l'identifiant de la confédération"),
        )
        self.add_grade_element(
            title=no_tr("cf_inside"), max_grade=2, grade_part=part3,
            grade=2 * int(inside.get('confed_as_list') == [d.cf_sub2]),
            description=tr("l'AS membre traversé est visible dans la confédération"),
        )
        self.add_grade_element(
            title=no_tr("cf_localpref"), max_grade=2, grade_part=part3,
            grade=2 * int(inside.get('locprf') == LOCAL_PREF_EXT2), description=tr("local-preference conservée"),
        )
        self.add_grade_element(
            title=no_tr("cf_no_export"), max_grade=3, grade_part=part3,
            grade=3 * int(bool(ext1_e2) and str(net('cf_n')) in cf_routes['cf_r1']
                          and str(net('cf_n')) not in cf_routes['cf_ext1']),
            description=tr("no-export : dans la confédération, pas au-delà"),
        )
        self.add_grade_element(
            title=no_tr("cf_local_as"), max_grade=2, grade_part=part3,
            grade=2 * int(str(net('cf_s2')) in cf_routes['cf_r2'] and str(net('cf_l')) not in cf_routes['cf_r2']),
            description=tr("local-AS : dans l'AS membre seulement"),
        )
        self.add_grade_element(
            title=no_tr("cf_ping"), max_grade=2, grade_part=part3, grade=2 * int(cf_ping),
            description=tr("cf_ext1 et cf_ext2 se joignent"),
        )
        self.add_grade_element(
            title=no_tr("cf_q_path"), max_grade=1, grade_part=part3,
            grade=int(" ".join(_norm(q3.get('path')).split()) == cheat_cf['path']),
            description=tr("AS_PATH vu de l'extérieur"),
        )
        for key, label in (('attr', tr("attribut conservé entre AS membres")),
                           ('nexthop', tr("NEXT_HOP en eBGP de confédération"))):
            self.add_grade_element(
                title=no_tr(f"cf_q_{key}"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                grade=int(_norm(q3.get(key)) == cheat_cf[key]), description=label,
            )

        # =====================================================================
        # Part 4 — dampening (dmp)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("dmp"), tr("Partie 4 — amortissement des oscillations (site dmp)"))
        h, r, s, m = ns.damping()
        self.question_dummy(
            section=self.section(0),
            title=tr("Amortir une route instable"),
            hash="64c6651bc7c8db58",
            description=tr("""
`dmp_r1` a un fournisseur, `dmp_isp` (AS {asi}), et un client, `dmp_cust` (AS {asc}), qui annonce
`{s}` et `{f}`. La liaison de ce client vers `{f}` est instable : le préfixe apparaît et disparaît
toutes les {half} s, et chaque changement repart vers `dmp_isp` et tout l'Internet.

1. **Observation.** Sur `dmp_r1`, regardez `{f}` apparaître et disparaître (`show bgp ipv4 unicast`,
   `/var/log/frr/frr.log`), et ce que voit `dmp_isp` (`advertised-routes`).
2. **Amortissement.** Activez l'amortissement sur `dmp_r1` avec : demi-vie **{h}** min, seuil de
   réutilisation **{r}**, seuil de suppression **{s_}**, durée maximale de suppression **{m}** min
   (section @@ref:dampening@@).
3. Suivez la pénalité de `{f}` (`show bgp ipv4 unicast {f}`, `show bgp ipv4 unicast dampening
   flap-statistics`) jusqu'à sa suppression (environ une minute), puis vérifiez que `dmp_isp` ne le
   reçoit plus alors que `{s}` reste annoncé.
""").format(asi=EXT_AS['dmp_isp'], asc=EXT_AS['dmp_cust'], s=net('dmp_s'), f=net('dmp_f'),
            half=FLAP_HALF_PERIOD, h=h, r=r, s_=s, m=m)
            + hint(tr("""
**Indice 1.** La commande, l'ordre de ses quatre valeurs et les commandes `show` qui suivent la
pénalité sont dans la section @@ref:dampening@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show bgp ipv4 unicast dampening parameters` affiche les valeurs en service : comparez-les une à une
  avec l'énoncé.
- La pénalité part de zéro au moment où vous activez l'amortissement et ne monte qu'à chaque retrait :
  il faut plusieurs oscillations pour franchir le seuil. La ligne `Dampinfo:` de
  `show bgp ipv4 unicast {f}` la donne.
- `dampened-paths` est vide chaque fois que le préfixe est retiré, même quand sa pénalité est au-dessus
  du seuil : relancez la commande quelques secondes plus tard.
""").format(f=net('dmp_f')), level=2)
            + hint(tr("""
**Indice 3.** Sur `dmp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Attendez une minute et demie sans y toucher, puis :

```
vtysh -c "show bgp ipv4 unicast {f}"
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La pénalité de la ligne `Dampinfo:` doit dépasser le seuil de suppression, et la seconde liste contenir
`{s}` mais plus `{f}`.
""").format(conf="\n".join(ns.solution_dmp()['dmp_r1']), f=net('dmp_f'), s=net('dmp_s'),
                  isp=addr('dmp_isp', 'dmp_l1')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Chaque retrait ajoute 1000 à la pénalité de `{f}` ; au-delà de {s_} (trois ou quatre oscillations, en
une minute environ), la route est supprimée (`d` dans `show bgp ipv4 unicast`, `suppressed due to
dampening`) et n'est plus annoncée à `dmp_isp`. Tant que le préfixe oscille, la pénalité reste haute :
la route ne sera réutilisée qu'après {m} min au plus.

Évaluation : `dmp_conf` (3 : les quatre paramètres), `dmp_suppressed` (4 : `{f}` supprimé sur
`dmp_r1`), `dmp_not_propagated` (3 : `{f}` absent de `dmp_isp`, `{s}` présent).
"""), solution=_vtysh_text(ns.solution_dmp()), f=net('dmp_f'), s_=s, m=m, s=net('dmp_s'))),
        )
        cheat_dmp = {'penalty': '1000', 'halved': str(h), 'code': 'd', 'why': 'convergence'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site dmp"),
            hash="1f6d0b1ddd22328e",
            description=tr("""
- pénalité ajoutée par un retrait de la route : @@{penalty:[0-9]+}@@
- avec vos paramètres, durée (en minutes) au bout de laquelle une pénalité est divisée par deux :
  @@{halved:[0-9]+}@@
- code d'état d'une route supprimée dans `show bgp ipv4 unicast` :
  @@{code:>d>>>d|h>>>h|s>>>s|r>>>r}@@
- l'amortissement est déconseillé aujourd'hui car :
  @@{why:>un seul événement produit plusieurs mises à jour et une route stable peut être supprimée>>>convergence|il demande trop de mémoire>>>memory|il ne marche qu'en iBGP>>>ibgp|il est incompatible avec RPKI>>>rpki}@@
""")
            + hint(tr("""
**Indice 1.** La pénalité d'un retrait, la définition de chaque paramètre et la critique de
l'amortissement (le dernier point) sont dans la section @@ref:dampening@@. La lettre d'état est
expliquée par la légende que `show bgp ipv4 unicast` affiche avant la table.
"""))
            + hint(tr("""
**Indice 2.**

- La pénalité affichée diminue sans cesse entre deux retraits : ce qu'un seul retrait ajoute se lit dans
  le cours, pas sur le routeur.
- La durée demandée est l'un des quatre nombres de votre commande `bgp dampening` : relisez la
  définition de chacun, deux seulement sont en minutes.
- Une route retirée et une route supprimée n'ont pas la même lettre. Lisez-la devant `{f}` à un moment
  où `show bgp ipv4 unicast dampening dampened-paths` le contient.
""").format(f=net('dmp_f')), level=2)
            + hint(tr("""
**Indice 3.** Sur `dmp_r1`, une fois l'amortissement en place :

```
vtysh -c "show bgp ipv4 unicast dampening dampened-paths"
vtysh -c "show bgp ipv4 unicast"
```

Recommencez jusqu'à ce que la première commande liste `{f}`. Dans la seconde, relevez la lettre au début
de la ligne de `{f}` et cherchez-la dans la légende `Status codes`. Pour les autres réponses, relisez le
premier point et le dernier de la section @@ref:dampening@@.
""").format(f=net('dmp_f')), level=3)
            + instructor(tr("""
**Solution.** **1000** ; **{h}** ; **d** (*damped* ; `h` = historique d'une route retirée) ; **un seul
événement produit plusieurs mises à jour** (exploration des chemins de rechange) **et une route stable
peut être supprimée** (RFC 7196).

Évaluation : `dmp_q_penalty`, `dmp_q_halved` (1 chacun) et, pour l'enseignant seulement, `dmp_q_code`,
`dmp_q_why` (1 chacun).
""").format(h=h)),
            cheat_answers={"final": cheat_dmp, "solve_dmp": cheat_dmp},
        )
        damping = dmp_cfg['router_bgp'].get('dampening')     # (half-life, reuse, suppress, max) or None
        conf_ok = damping == (h, r, s, m)
        # FRR flags a path as damped only while it is announced: during the half-period the flap script
        # keeps the prefix withdrawn, the path is a history entry (nothing in dampened-paths). Above the
        # suppress limit configured on dmp_r1, it is suppressed again at its next announcement.
        suppressed = (any(e['damped'] for e in dmp_damped.get(str(net('dmp_f')), []))
                      or any(p['damped'] for p in dmp_f['paths'])
                      or (damping is not None
                          and any(p['history'] and (p['dampening_penalty'] or 0) >= damping[2]
                                  for p in dmp_f['paths'])))
        self.add_grade_element(
            title=no_tr("dmp_conf"), max_grade=3, grade_part=part4, grade=3 * int(conf_ok),
            description=tr("paramètres de l'amortissement"),
        )
        self.add_grade_element(
            title=no_tr("dmp_suppressed"), max_grade=4, grade_part=part4, grade=4 * int(suppressed),
            description=tr("route instable supprimée"),
        )
        self.add_grade_element(
            title=no_tr("dmp_not_propagated"), max_grade=3, grade_part=part4,
            grade=3 * int(suppressed and str(net('dmp_s')) in dmp_isp_routes
                          and str(net('dmp_f')) not in dmp_isp_routes),
            description=tr("route supprimée non propagée"),
        )
        self.add_grade_element(
            title=no_tr("dmp_q_penalty"), max_grade=1, grade_part=part4, grade=int(_int(q4.get('penalty')) == 1000),
            description=tr("pénalité d'un retrait"),
        )
        self.add_grade_element(
            title=no_tr("dmp_q_halved"), max_grade=1, grade_part=part4, grade=int(_int(q4.get('halved')) == h),
            description=tr("demi-vie"),
        )
        for key, label in (('code', tr("code d'une route supprimée")), ('why', tr("limites de l'amortissement"))):
            self.add_grade_element(
                title=no_tr(f"dmp_q_{key}"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                grade=int(_norm(q4.get(key)) == cheat_dmp[key]), description=label,
            )

        # =====================================================================
        # Bonus — graceful shutdown (gs)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("gs"), tr("Bonus — graceful shutdown (site gs)"))
        gs_isp2 = addr('gs_isp2', 'gs_l2')
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : vider un lien avant une maintenance"),
            hash="ee08d2f7875a4dc7",
            description=tr("""
`gs_r1` a deux fournisseurs, `gs_isp1` (AS {as1}) et `gs_isp2` (AS {as2}), qui sont pairs entre eux.
`gs_isp1` annonce `{inet}` ; `gs_r1` annonce `{own}`. Dans les deux sens, le trafic passe par le lien
direct `gs_r1`–`gs_isp1` (le chemin par `gs_isp2` est plus long d'un AS).

Le lien vers `gs_isp1` doit passer en maintenance. **Sans fermer la session**, faites en sorte que le
trafic **sortant** de `gs_r1` vers `{inet}` **et** le trafic **entrant** de `gs_isp1` vers `{own}`
passent par `gs_isp2` (section @@ref:gshut@@). `gs_isp1` applique la communauté GRACEFUL_SHUTDOWN.
""").format(as1=EXT_AS['gs_isp1'], as2=EXT_AS['gs_isp2'], inet=net('gs_inet'), own=net('gs_own'))
            + hint(tr("""
**Indice 1.** Chaque sens a son réglage : la fin de la section @@ref:gshut@@ donne la commande qui
agit sur les routes reçues d'un voisin, et ce qu'il faut ajouter pour les routes qu'on lui annonce.
"""))
            + hint(tr("""
**Indice 2.**

- `bgp graceful-shutdown`, pour tout le routeur, ne déplace rien : il baisse aussi la préférence des
  routes de `gs_isp2`, et le chemin le plus court l'emporte encore.
- Ne modifiez pas la route-map `ALL` : elle sert aussi vers `gs_isp2`. Il en faut une nouvelle, en
  sortie vers `gs_isp1` seulement.
- Pour voir chaque sens, lancez `ping -I {own} {inet}` sur `gs_r1` et, dans un second terminal,
  `tcpdump -ni eth0 icmp` (le lien vers `gs_isp1`) : les `echo request` sont le trafic sortant, les
  `echo reply` le trafic entrant. À la fin, il ne doit plus rien y passer : tout est sur `eth1`.
""").format(own=host('gs_own'), inet=host('gs_inet')), level=2)
            + hint(tr("""
**Indice 3.** Sur `gs_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Quelques secondes plus tard, `show bgp ipv4 unicast {inet}` doit donner le chemin de `gs_isp2` comme
meilleur (`best`), et `show bgp ipv4 unicast summary` la session avec `gs_isp1` toujours établie.
""").format(conf="\n".join(ns.solution_gs()['gs_r1']), inet=net('gs_inet')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`neighbor … graceful-shutdown` donne une `local-preference` de 0 aux routes reçues de `gs_isp1` :
`{inet}` passe par `gs_isp2` ({isp2}). La route-map ajoute la communauté aux routes annoncées à
`gs_isp1`, qui leur donne une `local-preference` de 0 et préfère le chemin par `gs_isp2`. La session
reste établie : elle peut ensuite être coupée sans perte. (`bgp graceful-shutdown` marquerait aussi
les routes envoyées à `gs_isp2` et ne viderait pas le lien.)

Évaluation (bonus) : `gs_conf` (1), `gs_out` (2 : `{inet}` par `gs_isp2`), `gs_in` (2 : `gs_isp1`
préfère `{own}` par `gs_isp2`, sa route directe porte la communauté), `gs_session` (1 : session avec
`gs_isp1` toujours établie).
"""), solution=_vtysh_text(ns.solution_gs()), inet=net('gs_inet'), isp2=gs_isp2, own=net('gs_own'))),
        )
        out_ok = best_via(gs_routes, net('gs_inet'), gs_isp2)
        best_isp1 = next((p for p in gs_isp1_own['paths'] if p['best']), {})
        in_ok = (best_isp1.get('as_list') == [EXT_AS['gs_isp2'], d.our_as]
                 and has_community(gs_isp1_own, 'gracefulShutdown', addr('gs_r1', 'gs_l1')))
        self.add_grade_element(
            title=no_tr("gs_conf"), max_grade=1, grade_part=part5, bonus=True,
            grade=int(bool(neighbor(gs_cfg, gs_isp1).get('graceful_shutdown'))),
            description=tr("graceful-shutdown vers gs_isp1"),
        )
        self.add_grade_element(
            title=no_tr("gs_out"), max_grade=2, grade_part=part5, bonus=True, grade=2 * int(out_ok),
            description=tr("trafic sortant par gs_isp2"),
        )
        self.add_grade_element(
            title=no_tr("gs_in"), max_grade=2, grade_part=part5, bonus=True, grade=2 * int(in_ok),
            description=tr("trafic entrant par gs_isp2"),
        )
        self.add_grade_element(
            title=no_tr("gs_session"), max_grade=1, grade_part=part5, bonus=True,
            grade=int((out_ok or in_ok) and peer_up(gs_sum, gs_isp1)),
            description=tr("session avec gs_isp1 maintenue"),
        )


# English translations of every tr() text (the course, the questions, the grade elements, the instructor texts)
_TRANSLATIONS = {'en': {
    "BGP : communautés, multichemin, confédérations et amortissement": "BGP: communities, multipath, confederations and dampening",
    """
**Sommaire**
""": """
**Contents**
""",
    "Les communautés": "Communities",
    """
Une **communauté** (RFC 1997) est une étiquette de 32 bits attachée à une route, notée `AS:valeur`
(deux nombres de 16 bits ; l'AS est celui qui en définit le sens). Une route peut en porter
plusieurs. Les communautés ne changent rien par elles-mêmes : ce sont les **politiques** des
routeurs (`match community`) qui leur donnent un sens. Usages courants :

- **marquer l'origine** d'une route (client, pair, fournisseur, site) pour la filtrer plus loin ;
- **demander quelque chose à son fournisseur**, qui publie la liste des communautés qu'il
  comprend : allonger l'AS_PATH vers tel pair, baisser la `local-preference`, ne pas annoncer dans
  telle région…

### @@sec:well-known@@ Les communautés bien connues

Quelques valeurs de l'AS 65535 ont un sens fixé par une RFC, appliqué **par tous les routeurs sans
configuration** :

| nom (FRR) | valeur | effet |
|-----------|--------|-------|
| `no-export` | 65535:65281 (0xFFFFFF01) | ne pas annoncer la route hors de l'AS (ni hors de la confédération, section @@ref:confed@@) |
| `no-advertise` | 65535:65282 | ne l'annoncer à **aucun** pair, même interne |
| `local-AS` (NO_EXPORT_SUBCONFED) | 65535:65283 | ne pas l'annoncer hors de l'AS membre d'une confédération |
| `blackhole` | 65535:666 | demande de blackholing de la destination (RFC 7999) |
| `graceful-shutdown` | 65535:0 | lien bientôt en maintenance (RFC 8326, section @@ref:gshut@@) |

**Où s'applique la vérification.** Un routeur décide d'annoncer une route à un pair d'après les
communautés qu'elle porte **dans sa table**, **avant** la route-map de sortie. Une communauté
ajoutée par la route-map de sortie est donc **transmise au pair** et c'est **lui** qui l'appliquera.
C'est l'usage classique de `no-export` en ingénierie de trafic : un AS annonce son bloc à tous et,
à un seul fournisseur, des préfixes plus spécifiques marqués `no-export` ; le fournisseur les utilise
(la plus longue correspondance attire chez lui le trafic de ses clients vers ces préfixes) mais ne les
propage pas : le reste de l'Internet ne voit que le bloc.

### @@sec:communities-frr@@ Avec FRR

```
ip prefix-list TE seq 5 permit 198.51.100.0/24
route-map TO-ISP permit 10
 match ip address prefix-list TE
 set community no-export additive        ! additive : ajoutée aux communautés déjà présentes
exit
route-map TO-ISP permit 20
exit
bgp community-list standard NOEXP seq 5 permit no-export
route-map X permit 10
 match community NOEXP
```

- Sans `additive`, `set community` **remplace** toutes les communautés de la route.
- FRR envoie les communautés à ses pairs par défaut (`neighbor X send-community`, visible avec
  `show running-config all`).
- `show bgp ipv4 unicast P` affiche la ligne `Community:` d'un chemin ; `show bgp ipv4 unicast
  community no-export` liste les routes qui portent une communauté. La vue d'ensemble `show bgp ipv4
  unicast` ne les montre pas.
- Il existe aussi les communautés **étendues** (RFC 4360, 64 bits : cibles de route des VPN, bande
  passante) et les **grandes** communautés (RFC 8092, `AS:valeur1:valeur2` sur 3 × 32 bits, pour les
  numéros d'AS de 32 bits).
""": """
A **community** (RFC 1997) is a 32-bit tag attached to a route, written `AS:value`
(two 16-bit numbers; the AS is the one that defines its meaning). A route may carry
several. Communities change nothing by themselves: the **policies** of the
routers (`match community`) give them a meaning. Common uses:

- **marking the origin** of a route (customer, peer, provider, site) to filter it further on;
- **asking something of one's provider**, which publishes the list of the communities it
  understands: prepend the AS_PATH towards a given peer, lower the `local-preference`, do not
  announce in a given region…

### @@sec:well-known@@ Well-known communities

A few values of AS 65535 have a meaning fixed by an RFC, applied **by every router without any
configuration**:

| name (FRR) | value | effect |
|-----------|--------|-------|
| `no-export` | 65535:65281 (0xFFFFFF01) | do not announce the route outside the AS (nor outside the confederation, section @@ref:confed@@) |
| `no-advertise` | 65535:65282 | announce it to **no** peer, not even an internal one |
| `local-AS` (NO_EXPORT_SUBCONFED) | 65535:65283 | do not announce it outside the member AS of a confederation |
| `blackhole` | 65535:666 | request to blackhole the destination (RFC 7999) |
| `graceful-shutdown` | 65535:0 | link soon under maintenance (RFC 8326, section @@ref:gshut@@) |

**Where the check applies.** A router decides whether to announce a route to a peer from the
communities the route carries **in its table**, **before** the outbound route-map. A community
added by the outbound route-map is therefore **passed on to the peer**, and **the peer** is the one
that applies it. This is the classic use of `no-export` in traffic engineering: an AS announces its
block to everyone and, to a single provider, more specific prefixes tagged `no-export`; the provider
uses them (the longest match draws to it the traffic its customers send to these prefixes) but does
not propagate them: the rest of the Internet only sees the block.

### @@sec:communities-frr@@ With FRR

```
ip prefix-list TE seq 5 permit 198.51.100.0/24
route-map TO-ISP permit 10
 match ip address prefix-list TE
 set community no-export additive        ! additive: added to the communities already present
exit
route-map TO-ISP permit 20
exit
bgp community-list standard NOEXP seq 5 permit no-export
route-map X permit 10
 match community NOEXP
```

- Without `additive`, `set community` **replaces** all the communities of the route.
- FRR sends the communities to its peers by default (`neighbor X send-community`, visible with
  `show running-config all`).
- `show bgp ipv4 unicast P` shows the `Community:` line of a path; `show bgp ipv4 unicast
  community no-export` lists the routes that carry a community. The overview `show bgp ipv4
  unicast` does not show them.
- There are also **extended** communities (RFC 4360, 64 bits: route targets of VPNs, link
  bandwidth) and **large** communities (RFC 8092, `AS:value1:value2` on 3 × 32 bits, for
  32-bit AS numbers).
""",
    "Plusieurs chemins : l'ECMP": "Several paths: ECMP",
    """
BGP choisit **un** meilleur chemin par préfixe (le processus de décision). Avec le **multichemin**,
il installe aussi dans la table de routage les autres chemins **équivalents** : le noyau répartit
alors le trafic entre plusieurs prochains sauts (**ECMP**, *Equal-Cost Multi-Path*).

Deux chemins sont équivalents quand ils sont à égalité jusqu'à la métrique IGP vers le prochain saut :
même `weight`, même `LOCAL_PREF`, même **longueur** d'AS_PATH, même `ORIGIN`, même `MED`, même type
(eBGP ou iBGP) — et, par défaut, **le même AS voisin** (le premier AS de l'AS_PATH).

- FRR active le multichemin **par défaut** (jusqu'à 64 chemins, `maximum-paths` n'apparaît dans la
  configuration que s'il est changé) : deux sessions parallèles avec le même fournisseur donnent deux
  prochains sauts sans rien configurer.
- `bgp bestpath as-path multipath-relax` (mode `router bgp`) lève la condition du même AS voisin : seule
  la longueur de l'AS_PATH compte. C'est ce qui permet de répartir entre **deux fournisseurs** (un
  service présent chez les deux, un réseau de diffusion de contenu…).
- `maximum-paths N` (address-family) limite le nombre de chemins eBGP installés, `maximum-paths ibgp N`
  celui des chemins iBGP.
- `show bgp ipv4 unicast` marque les chemins installés avec le meilleur par `=` (`multipath` dans le
  détail d'un préfixe) ; `ip route` montre une route à plusieurs `nexthop`.

### @@sec:hash@@ La répartition dans le noyau

Le noyau ne répartit pas paquet par paquet (les segments d'une connexion arriveraient dans le
désordre) mais **flux par flux** : il calcule un hachage d'en-têtes du paquet et en déduit le prochain
saut. `net.ipv4.fib_multipath_hash_policy` choisit les champs :

| valeur | champs | effet |
|--------|--------|-------|
| 0 (défaut) | adresses source et destination | tout le trafic entre deux machines suit le même chemin |
| 1 | adresses, protocole et **ports** | les connexions d'une même machine se répartissent |

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1                       # immédiat
echo net.ipv4.fib_multipath_hash_policy=1 > /etc/sysctl.d/90-ecmp.conf  # au démarrage
```
""": """
BGP chooses **one** best path per prefix (the decision process). With **multipath**, it also
installs the other **equivalent** paths in the routing table: the kernel then spreads the traffic
over several next hops (**ECMP**, *Equal-Cost Multi-Path*).

Two paths are equivalent when they tie up to the IGP metric towards the next hop: same `weight`,
same `LOCAL_PREF`, same AS_PATH **length**, same `ORIGIN`, same `MED`, same type (eBGP or iBGP) —
and, by default, **the same neighbour AS** (the first AS of the AS_PATH).

- FRR enables multipath **by default** (up to 64 paths; `maximum-paths` only appears in the
  configuration when it is changed): two parallel sessions with the same provider give two next
  hops without configuring anything.
- `bgp bestpath as-path multipath-relax` (`router bgp` mode) lifts the same-neighbour-AS
  condition: only the AS_PATH length counts. This is what allows load sharing between **two
  providers** (a service present at both, a content delivery network…).
- `maximum-paths N` (address-family) limits the number of eBGP paths installed, `maximum-paths
  ibgp N` that of iBGP paths.
- `show bgp ipv4 unicast` marks with `=` the paths installed alongside the best one (`multipath` in
  the detail of a prefix); `ip route` shows a route with several `nexthop`.

### @@sec:hash@@ Load sharing in the kernel

The kernel does not share the traffic packet by packet (the segments of a connection would arrive
out of order) but **flow by flow**: it computes a hash of packet headers and derives the next hop
from it. `net.ipv4.fib_multipath_hash_policy` chooses the fields:

| value | fields | effect |
|--------|--------|-------|
| 0 (default) | source and destination addresses | all the traffic between two machines follows the same path |
| 1 | addresses, protocol and **ports** | the connections of one machine are spread |

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1                       # immediate
echo net.ipv4.fib_multipath_hash_policy=1 > /etc/sysctl.d/90-ecmp.conf  # at boot
```
""",
    "Les confédérations": "Confederations",
    """
Les routeurs iBGP d'un AS doivent être maillés (n(n−1)/2 sessions) : une route apprise d'un pair iBGP
n'est pas réannoncée à un autre. Deux solutions existent : le **réflecteur de routes** et la
**confédération** (RFC 5065), qui découpe l'AS en plusieurs **AS membres** (des numéros privés).

- Chaque AS membre est maillé en interne ; entre AS membres, les sessions sont des sessions
  **eBGP de confédération**.
- Vu de l'extérieur, la confédération est **un seul AS**, son **identifiant** : les voisins externes
  déclarent `remote-as IDENTIFIANT`.
- À l'intérieur, l'AS_PATH garde la trace des AS membres traversés dans un segment à part,
  `AS_CONFED_SEQUENCE`, affiché **entre parenthèses** (`(65102) 64500`) ; il ne compte pas dans la
  longueur de l'AS_PATH et sert à détecter les boucles entre membres. Il est **retiré** à la sortie :
  l'extérieur ne voit que l'identifiant.
- Sur une session eBGP de confédération, les attributs se comportent **comme en iBGP** : le
  `NEXT_HOP`, la `LOCAL_PREF` et le `MED` sont **conservés**. L'IGP doit donc couvrir toute la
  confédération (ou `next-hop-self` aux bords).
- `no-export` garde une route dans la confédération entière ; `local-AS` (NO_EXPORT_SUBCONFED) la
  garde dans son AS membre.

```
router bgp 65101                                ! le numéro de l'AS membre
 bgp confederation identifier 64512             ! l'AS vu de l'extérieur
 bgp confederation peers 65102                  ! les autres AS membres (voisins de confédération)
 neighbor 10.0.0.2 remote-as 65101              ! iBGP dans l'AS membre
 neighbor 10.0.0.2 update-source lo
 neighbor 10.1.0.2 remote-as 65102              ! eBGP de confédération
 neighbor 192.0.2.1 remote-as 64500             ! eBGP externe
```

`show bgp neighbors` indique le type de chaque session (`confed-external` dans le détail d'un chemin) ;
`show bgp ipv4 unicast P` montre l'AS_PATH avec ses parenthèses.
""": """
The iBGP routers of an AS must be fully meshed (n(n−1)/2 sessions): a route learnt from an iBGP
peer is not re-announced to another one. Two solutions exist: the **route reflector** and the
**confederation** (RFC 5065), which splits the AS into several **member ASes** (private numbers).

- Each member AS is meshed internally; between member ASes, the sessions are **confederation
  eBGP** sessions.
- Seen from outside, the confederation is **a single AS**, its **identifier**: the external
  neighbours declare `remote-as IDENTIFIER`.
- Inside, the AS_PATH keeps track of the member ASes crossed in a separate segment,
  `AS_CONFED_SEQUENCE`, shown **in parentheses** (`(65102) 64500`); it does not count in the
  AS_PATH length and is used to detect loops between members. It is **removed** on the way out:
  the outside only sees the identifier.
- On a confederation eBGP session, the attributes behave **as in iBGP**: the `NEXT_HOP`, the
  `LOCAL_PREF` and the `MED` are **kept**. The IGP must therefore cover the whole confederation
  (or `next-hop-self` at the edges).
- `no-export` keeps a route within the whole confederation; `local-AS` (NO_EXPORT_SUBCONFED) keeps
  it within its member AS.

```
router bgp 65101                                ! the number of the member AS
 bgp confederation identifier 64512             ! the AS seen from outside
 bgp confederation peers 65102                  ! the other member ASes (confederation neighbours)
 neighbor 10.0.0.2 remote-as 65101              ! iBGP within the member AS
 neighbor 10.0.0.2 update-source lo
 neighbor 10.1.0.2 remote-as 65102              ! confederation eBGP
 neighbor 192.0.2.1 remote-as 64500             ! external eBGP
```

`show bgp neighbors` gives the type of each session (`confed-external` in the detail of a path);
`show bgp ipv4 unicast P` shows the AS_PATH with its parentheses.
""",
    "Amortir les oscillations": "Dampening route flaps",
    """
Une route qui oscille (*flap* : annoncée, retirée, annoncée…) fait recalculer et réannoncer chaque
routeur de l'Internet à chaque changement. L'**amortissement** (*route flap dampening*, RFC 2439)
pénalise ces routes :

- chaque **retrait** ajoute **1000** à la pénalité de la route (une modification de ses attributs,
  500) ; la pénalité **décroît exponentiellement** : elle est divisée par deux à chaque **demi-vie**
  (*half-life*) ;
- quand elle dépasse le seuil de **suppression**, la route est **supprimée** : gardée dans la table
  (`d` : *damped*) mais ni choisie ni annoncée, même si elle est à nouveau présente ;
- elle est réutilisée quand la pénalité redescend sous le seuil de **réutilisation**, et au plus tard
  au bout de la **durée maximale de suppression**.

| paramètre (FRR) | défaut |
|-----------------|--------|
| demi-vie | 15 min |
| seuil de réutilisation | 750 |
| seuil de suppression | 2000 |
| durée maximale de suppression | 60 min |

```
router bgp 64512
 address-family ipv4 unicast
  bgp dampening 10 800 2500 40         ! demi-vie, réutilisation, suppression, durée maximale
```

- FRR n'amortit que les routes reçues en **eBGP** ; une configuration aux valeurs par défaut s'affiche
  `bgp dampening` sans paramètres.
- `show bgp ipv4 unicast dampening parameters`, `… dampening dampened-paths` (les routes supprimées et
  l'heure de leur réutilisation), `… dampening flap-statistics` (le nombre d'oscillations) ; le détail
  d'un préfixe donne sa pénalité.
- L'amortissement est **déconseillé aujourd'hui** sous sa forme d'origine : un seul événement
  (une panne de lien) produit plusieurs mises à jour successives pendant que BGP explore les chemins
  de rechange, et une route stable mais malchanceuse se retrouve supprimée longtemps. La RFC 7196
  recommande, si on l'utilise, un seuil de suppression bien plus haut (6000).
""": """
A route that flaps (*flap*: announced, withdrawn, announced…) makes every router of the Internet
recompute and re-announce at each change. **Dampening** (*route flap dampening*, RFC 2439)
penalises these routes:

- each **withdrawal** adds **1000** to the penalty of the route (a change of its attributes,
  500); the penalty **decays exponentially**: it is halved after each **half-life**;
- when it exceeds the **suppress** threshold, the route is **suppressed**: kept in the table
  (`d`: *damped*) but neither chosen nor announced, even when it is present again;
- it is reused when the penalty falls back below the **reuse** threshold, and at the latest after
  the **maximum suppress time**.

| parameter (FRR) | default |
|-----------------|--------|
| half-life | 15 min |
| reuse threshold | 750 |
| suppress threshold | 2000 |
| maximum suppress time | 60 min |

```
router bgp 64512
 address-family ipv4 unicast
  bgp dampening 10 800 2500 40         ! half-life, reuse, suppress, maximum time
```

- FRR only dampens the routes received over **eBGP**; a configuration with the default values is
  shown as `bgp dampening` without parameters.
- `show bgp ipv4 unicast dampening parameters`, `… dampening dampened-paths` (the suppressed routes
  and the time of their reuse), `… dampening flap-statistics` (the number of flaps); the detail of a
  prefix gives its penalty.
- Dampening is **discouraged today** in its original form: a single event (a link failure)
  produces several successive updates while BGP explores the alternative paths, and a stable but
  unlucky route ends up suppressed for a long time. RFC 7196 recommends, if it is used, a much
  higher suppress threshold (6000).
""",
    "Une maintenance sans coupure : graceful shutdown": "Maintenance without an outage: graceful shutdown",
    """
Couper une session BGP pour une maintenance (`neighbor X shutdown`) retire brutalement ses routes :
le temps que les autres routeurs choisissent un autre chemin, du trafic est perdu. La communauté
**GRACEFUL_SHUTDOWN** (65535:0, RFC 8326) permet de **vider** le lien d'abord, sans le couper : les
routes qui passent par lui reçoivent une `LOCAL_PREF` de **0**, les chemins de secours deviennent les
meilleurs, et la session peut ensuite être coupée sans perte.

- Le routeur qui part en maintenance marque les routes qu'il **annonce** sur ce lien avec la
  communauté ; le voisin, qui l'applique (FRR le fait de lui-même), leur donne une `LOCAL_PREF` de 0 :
  le trafic **entrant** se déplace.
- Il baisse lui-même la préférence des routes qu'il **reçoit** sur ce lien : le trafic **sortant** se
  déplace.

Avec FRR, `bgp graceful-shutdown` (mode `router bgp`) le fait pour **toutes** les sessions eBGP du
routeur (dans les deux sens). `neighbor X graceful-shutdown` ne vise qu'une session, mais n'agit que
sur les routes **reçues** de X (communauté et `LOCAL_PREF` 0) : pour le trafic entrant, on ajoute la
communauté aux routes annoncées à X par une route-map de sortie (`set community graceful-shutdown
additive`).
""": """
Shutting down a BGP session for maintenance (`neighbor X shutdown`) withdraws its routes abruptly:
until the other routers have chosen another path, traffic is lost. The **GRACEFUL_SHUTDOWN**
community (65535:0, RFC 8326) makes it possible to **drain** the link first, without cutting it:
the routes through it get a `LOCAL_PREF` of **0**, the backup paths become the best ones, and the
session can then be shut down without loss.

- The router going into maintenance tags the routes it **announces** on that link with the
  community; the neighbour, which applies it (FRR does so by itself), gives them a `LOCAL_PREF` of
  0: the **incoming** traffic moves.
- It lowers the preference of the routes it **receives** on that link itself: the **outgoing**
  traffic moves.

With FRR, `bgp graceful-shutdown` (`router bgp` mode) does this for **all** the eBGP sessions of the
router (in both directions). `neighbor X graceful-shutdown` targets a single session, but only acts
on the routes **received** from X (community and `LOCAL_PREF` 0): for the incoming traffic, the
community is added to the routes announced to X by an outbound route-map (`set community
graceful-shutdown additive`).
""",
    "FRR et vtysh": "FRR and vtysh",
    """
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer). Rappels
utiles :

- une session **eBGP** ne s'ouvre aux routes qu'avec une politique en entrée et en sortie (RFC 8212 :
  mention `(Policy)` dans `show bgp summary`) ou `no bgp ebgp-requires-policy` ;
- `network P` n'annonce `P` que si une route identique existe dans la table de routage ;
- entre loopbacks : `neighbor X update-source lo` ; `neighbor X next-hop-self` en iBGP.

```
show bgp ipv4 unicast summary              # sessions, état, préfixes reçus
show bgp ipv4 unicast                      # table BGP : meilleur chemin (>), multichemin (=), supprimé (d)
show bgp ipv4 unicast P                    # détail : AS_PATH, communautés, local-pref, multipath
show bgp neighbors A.B.C.D                 # détail d'une session
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast community no-export
show bgp ipv4 unicast dampening dampened-paths | flap-statistics | parameters
clear bgp A.B.C.D [soft in|soft out]
show ip ospf neighbor                      # l'IGP de la confédération
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *Communities*,
*Multipath*, *Confederation*, *Route Flap Dampening*, *Graceful Shutdown*).
""": """
The routers run **FRRouting**; they are configured with `vtysh` (`configure terminal`, `write` to
save into `/etc/frr/frr.conf`, `no` in front of a line to remove it). Useful reminders:

- an **eBGP** session only exchanges routes with an inbound and an outbound policy (RFC 8212:
  `(Policy)` in `show bgp summary`) or with `no bgp ebgp-requires-policy`;
- `network P` only announces `P` if an identical route exists in the routing table;
- between loopbacks: `neighbor X update-source lo`; `neighbor X next-hop-self` in iBGP.

```
show bgp ipv4 unicast summary              # sessions, state, prefixes received
show bgp ipv4 unicast                      # BGP table: best path (>), multipath (=), suppressed (d)
show bgp ipv4 unicast P                    # detail: AS_PATH, communities, local-pref, multipath
show bgp neighbors A.B.C.D                 # detail of a session
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast community no-export
show bgp ipv4 unicast dampening dampened-paths | flap-statistics | parameters
clear bgp A.B.C.D [soft in|soft out]
show ip ospf neighbor                      # the IGP of the confederation
```

Documentation: [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *Communities*,
*Multipath*, *Confederation*, *Route Flap Dampening*, *Graceful Shutdown*).
""",
    "Diagnostic": "Troubleshooting",
    """
- `ip route` : les routes BGP portent `proto bgp`, une route ECMP a plusieurs `nexthop` ;
- `ip -s link show ethX` : les compteurs de paquets d'une interface (la répartition des flux) ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP ; `/var/log/frr/frr.log` : le journal.

| symptôme | causes à vérifier |
|----------|-------------------|
| un préfixe marqué `no-export` est quand même propagé | communauté perdue (`set community` sans `additive` ailleurs), route-map pas appliquée (`clear bgp X soft out`) |
| un seul prochain saut malgré deux fournisseurs | AS voisins différents sans `multipath-relax`, AS_PATH de longueurs différentes |
| tout le trafic d'une machine sur le même lien | hachage sur les seules adresses (`fib_multipath_hash_policy`) |
| session de confédération en `Active` / `Idle` | AS membre ou identifiant différent, `confederation peers` oublié, pas de route vers la loopback du pair |
| AS membres visibles hors de la confédération | le routeur de bord n'est pas configuré en confédération |
| route marquée `d` | amortissement : attendre la réutilisation ou `clear bgp ipv4 unicast dampening` |
""": """
- `ip route`: the BGP routes carry `proto bgp`, an ECMP route has several `nexthop`;
- `ip -s link show ethX`: the packet counters of an interface (how the flows are spread);
- `tcpdump -nvi ethX tcp port 179`: the BGP messages; `/var/log/frr/frr.log`: the log.

| symptom | causes to check |
|----------|-------------------|
| a prefix tagged `no-export` is propagated all the same | community lost (`set community` without `additive` elsewhere), route-map not applied (`clear bgp X soft out`) |
| a single next hop despite two providers | different neighbour ASes without `multipath-relax`, AS_PATHs of different lengths |
| all the traffic of a machine on the same link | hash on the addresses only (`fib_multipath_hash_policy`) |
| confederation session in `Active` / `Idle` | different member AS or identifier, `confederation peers` forgotten, no route to the loopback of the peer |
| member ASes visible outside the confederation | the border router is not configured as part of the confederation |
| route marked `d` | dampening: wait for the reuse or `clear bgp ipv4 unicast dampening` |
""",
    "Partie 1 : solution (communautés)": "Part 1: solution (communities)",
    "Partie 2 : solution (multichemin)": "Part 2: solution (multipath)",
    "Partie 3 : solution (confédération)": "Part 3: solution (confederation)",
    "Partie 4 : solution (amortissement)": "Part 4: solution (dampening)",
    "Bonus : solution (graceful shutdown)": "Bonus: solution (graceful shutdown)",
    "1 — communautés bien connues": "1 — well-known communities",
    "`ne_r1` ; `ne_isp`, `ne_far`, `ne_cust` sans terminal": "`ne_r1`; `ne_isp`, `ne_far`, `ne_cust` without a terminal",
    "2 — multichemin": "2 — multipath",
    "`mp_r1`, l'hôte `mp_h1` ; `mp_isp1`, `mp_isp2` sans terminal": "`mp_r1`, the host `mp_h1`; `mp_isp1`, `mp_isp2` without a terminal",
    "3 — confédération": "3 — confederation",
    "`cf_r1`, `cf_r2` (à configurer), `cf_r3`, `cf_r4` (déjà configurés) ; `cf_ext1`, `cf_ext2` sans terminal": "`cf_r1`, `cf_r2` (to be configured), `cf_r3`, `cf_r4` (already configured); `cf_ext1`, `cf_ext2` without a terminal",
    "4 — amortissement": "4 — dampening",
    "`dmp_r1` ; `dmp_isp`, `dmp_cust` sans terminal": "`dmp_r1`; `dmp_isp`, `dmp_cust` without a terminal",
    "bonus — graceful shutdown": "bonus — graceful shutdown",
    "`gs_r1` ; `gs_isp1`, `gs_isp2` sans terminal": "`gs_r1`; `gs_isp1`, `gs_isp2` without a terminal",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente les communautés (dont les communautés bien connues),
le multichemin, les confédérations, l'amortissement des oscillations et le *graceful shutdown*, leur
configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site, et les
  quatre routeurs `cf_r*` (l'AS {our_as} y est une confédération). Les autres routeurs appartiennent à
  d'autres opérateurs : vous n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` (et `ospfd` dans la confédération) :
  configurez-les avec `vtysh`. Les sessions BGP de vos routeurs existent déjà, avec leurs politiques
  (route-map `ALL`), sauf sur `cf_r1` et `cf_r2`.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `ne_isp-eth1` désigne l'adresse de l'interface `eth1` de
  `ne_isp`, `cf_r2-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP sont pris
dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in|out`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
configuration), les tables de routage, et lance des `ping` et une série de flux depuis `mp_h1`.
""": """
Read the **Informations** tab: it presents communities (the well-known communities included),
multipath, confederations, route flap dampening and *graceful shutdown*, their configuration with
FRR and the troubleshooting commands.

**The network.** It is made of **five independent sites**, one per part. Each site has its own
colour on the diagram of the *Schema* tab:

| part | site | machines |
|--------|------|----------|
{site_rows}

- You are the operator of **AS {our_as}**: its routers are the `*_r1` of each site, and the four
  routers `cf_r*` (AS {our_as} is a confederation there). The other routers belong to other
  operators: you have no terminal on them.
- The routers run **FRRouting** (FRR) with `bgpd` (and `ospfd` in the confederation): configure
  them with `vtysh`. The BGP sessions of your routers already exist, with their policies (route-map
  `ALL`), except on `cf_r1` and `cf_r2`.
- All the addresses are in place, the loopback interfaces (`lo`) included. The `/etc/hosts` files
  contain the names: `ne_isp-eth1` is the address of the interface `eth1` of `ne_isp`, `cf_r2-lo`
  the loopback address of `cf_r2`.

**The ASes of the other operators.**

| router | AS |
|---------|----|
{as_rows}

**Addressing plan.** The links between routers are /30s. The prefixes announced in BGP are taken
from `{pub}`.

| network | prefix | interfaces |
|--------|---------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part earns all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`).
- A modified route-map takes effect after a few seconds; `clear bgp A.B.C.D soft in|out` applies it
  again at once.

**Evaluation.** Each evaluation reads your answers, the state of BGP on the routers (sessions,
tables, configuration), the routing tables, and runs `ping` commands and a series of flows from
`mp_h1`.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ne`, `solve_mp`, `solve_cf`, `solve_dmp` et `solve_gs` (onglet *Appliquer
une configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes et attend {wait} s (la suppression du préfixe instable) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

`dmp_cust` retire et réannonce son préfixe instable toutes les {half} s (`{script}`, lancé par l'état
initial ; il ne survit pas au redémarrage de la machine).
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_ne`, `solve_mp`, `solve_cf`, `solve_dmp` and `solve_gs` (*Apply Configuration* tab)
apply the solution of a single part and fill in its forms. The state `final` applies them all,
waits {wait} s (the suppression of the unstable prefix), then fills in all the forms: an evaluation
run as soon as it returns gives all the points, bonus included.

`dmp_cust` withdraws and re-announces its unstable prefix every {half} s (`{script}`, started by the
initial state; it does not survive a restart of the machine).
""",
    "Partie 1 — communautés bien connues (site ne)": "Part 1 — well-known communities (site ne)",
    "Communautés bien connues": "Well-known communities",
    """
`ne_r1` a un fournisseur, `ne_isp` (AS {asi}), qui a lui-même pour pair `ne_far` (AS {asf}, « le
reste de l'Internet »), et un client, `ne_cust` (AS {asc}). Il annonce votre bloc `{own}`.

`ne_cust` annonce trois préfixes : `{c1}` sans communauté, `{c2}` marqué **`no-export`** et `{c3}`
marqué **`no-advertise`** (sections @@ref:communities@@ et @@ref:well-known@@).

1. **Observation.** Sur `ne_r1`, quels préfixes de `ne_cust` reçoit-on, avec quelles communautés
   (`show bgp ipv4 unicast P`) ? Lesquels annonce-t-il à `ne_isp` (`show bgp ipv4 unicast neighbors
   {isp} advertised-routes`) ? Pourquoi ?
2. **Ingénierie de trafic.** Annoncez à `ne_isp` (et seulement à lui) les deux /24 `{te1}` et `{te2}`
   de votre bloc, marqués **`no-export`** : `ne_isp` doit les recevoir, `ne_far` ne voir que `{own}`.
   Les routes statiques vers `blackhole` de ces deux /24 existent déjà.
3. **Demande du client.** `ne_cust` veut que `{c1}` ne soit pas propagé au-delà de votre fournisseur :
   marquez-le **`no-export`** vers `ne_isp`.
4. Vérifiez chez `ne_isp` (`advertised-routes`) et chez `ne_far` (`ping {far_addr}` depuis `ne_r1`
   passe toujours).
""": """
`ne_r1` has a provider, `ne_isp` (AS {asi}), which itself has `ne_far` as a peer (AS {asf}, "the
rest of the Internet"), and a customer, `ne_cust` (AS {asc}). It announces your block `{own}`.

`ne_cust` announces three prefixes: `{c1}` without a community, `{c2}` tagged **`no-export`** and
`{c3}` tagged **`no-advertise`** (sections @@ref:communities@@ and @@ref:well-known@@).

1. **Observation.** On `ne_r1`, which prefixes of `ne_cust` are received, with which communities
   (`show bgp ipv4 unicast P`)? Which ones does it announce to `ne_isp` (`show bgp ipv4 unicast
   neighbors {isp} advertised-routes`)? Why?
2. **Traffic engineering.** Announce to `ne_isp` (and only to it) the two /24s `{te1}` and `{te2}`
   of your block, tagged **`no-export`**: `ne_isp` must receive them, `ne_far` must see only
   `{own}`. The static routes to `blackhole` of these two /24s already exist.
3. **Customer request.** `ne_cust` wants `{c1}` not to be propagated beyond your provider: tag it
   **`no-export`** towards `ne_isp`.
4. Check at `ne_isp` (`advertised-routes`) and at `ne_far` (`ping {far_addr}` from `ne_r1` still
   works).
""",
    """
**Indice 1.** La liste de préfixes, la route-map de sortie et `set community` ont leur modèle dans la
section @@ref:communities-frr@@ ; pourquoi une communauté ajoutée en sortie n'empêche pas l'annonce à ce
pair est dans la section @@ref:well-known@@ (« Où s'applique la vérification »).
""": """
**Hint 1.** The prefix-list, the outbound route-map and `set community` have their model in section
@@ref:communities-frr@@; why a community added on the way out does not prevent the announcement to this
peer is in section @@ref:well-known@@ (the paragraph on where the check applies).
""",
    """
**Indice 2.**

- Une route statique n'est pas annoncée d'elle-même : chaque /24 a besoin de sa ligne `network`.
- Une route-map se termine par un refus implicite. Si `{own}` a disparu de `advertised-routes`, il
  manque une dernière séquence `permit` sans `match`.
- `advertised-routes` seul ne montre pas les communautés : ajoutez `detail` à la fin de la commande et
  cherchez la ligne `Community:`.
- Une fois dans la table BGP, les deux /24 partent aussi vers `ne_cust`, dont la route-map de sortie
  `ALL` laisse tout passer : une autre route-map de sortie les arrête.
""": """
**Hint 2.**

- A static route is not announced by itself: each /24 needs its own `network` line.
- A route-map ends with an implicit deny. If `{own}` has disappeared from `advertised-routes`, a last
  `permit` sequence without `match` is missing.
- `advertised-routes` alone does not show the communities: add `detail` at the end of the command and
  look for the `Community:` line.
- Once in the BGP table, the two /24s also leave towards `ne_cust`, whose outbound route-map `ALL` lets
  everything through: another outbound route-map stops them.
""",
    """
**Indice 3.** Sur `ne_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

De même, pour ne pas annoncer les deux /24 à `ne_cust` :

```
route-map TO-CUST deny 10
match ip address prefix-list TE
exit
route-map TO-CUST permit 20
exit
router bgp {our_as}
address-family ipv4 unicast
neighbor {cust} route-map TO-CUST out
exit-address-family
exit
```

Puis relisez ce qui part vers `ne_isp`, communautés comprises :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes detail"
```
""": """
**Hint 3.** On `ne_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

In the same way, so as not to announce the two /24s to `ne_cust`:

```
route-map TO-CUST deny 10
match ip address prefix-list TE
exit
route-map TO-CUST permit 20
exit
router bgp {our_as}
address-family ipv4 unicast
neighbor {cust} route-map TO-CUST out
exit-address-family
exit
```

Then read again what leaves towards `ne_isp`, communities included:

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes detail"
```
""",
    """
**Solution.**

{solution}

La route-map de sortie ajoute la communauté **après** la vérification des communautés bien connues
par `ne_r1` : les routes partent chez `ne_isp`, qui les garde pour lui. `{c2}` (`no-export` posé par
le client) n'est pas annoncé à `ne_isp` (session eBGP) ; `{c3}` (`no-advertise`) n'arrive même pas
chez `ne_r1` : `ne_cust` ne l'annonce à personne.

Évaluation : `ne_te_isp` (3 : les deux /24 chez `ne_isp` avec `no-export`), `ne_te_far` (3 : `ne_far`
a `{own}` mais aucun des /24), `ne_c1_isp` (2 : `{c1}` chez `ne_isp` avec `no-export`), `ne_c1_far`
(2 : absent de `ne_far`), `ne_reach` (2 : `ne_far` joint `{te_addr}`).
""": """
**Solution.**

{solution}

The outbound route-map adds the community **after** `ne_r1` has checked the well-known
communities: the routes go to `ne_isp`, which keeps them to itself. `{c2}` (`no-export` set by the
customer) is not announced to `ne_isp` (eBGP session); `{c3}` (`no-advertise`) does not even reach
`ne_r1`: `ne_cust` announces it to nobody.

Evaluation: `ne_te_isp` (3: the two /24s at `ne_isp` with `no-export`), `ne_te_far` (3: `ne_far`
has `{own}` but none of the /24s), `ne_c1_isp` (2: `{c1}` at `ne_isp` with `no-export`),
`ne_c1_far` (2: absent from `ne_far`), `ne_reach` (2: `ne_far` reaches `{te_addr}`).
""",
    "Observations sur le site ne": "Observations on site ne",
    """
- communauté de `{c2}` vue par `ne_r1` : @@{{c2:[a-zA-Z0-9:-]+}}@@
- au départ, nombre de préfixes de `ne_cust` que `ne_r1` annonce à `ne_isp` : @@{{count:[0-9]+}}@@
- valeur de `no-export` (forme `AS:valeur`) : @@{{value:[0-9:]+}}@@
- `{c3}` :
  @@{{c3:>n'arrive jamais chez ne_r1>>>never|arrive chez ne_r1 qui ne le réannonce pas>>>stops|arrive chez ne_isp qui ne le réannonce pas>>>isp|est propagé partout>>>everywhere}}@@
""": """
- community of `{c2}` seen by `ne_r1`: @@{{c2:[a-zA-Z0-9:-]+}}@@
- at the start, number of prefixes of `ne_cust` that `ne_r1` announces to `ne_isp`: @@{{count:[0-9]+}}@@
- value of `no-export` (form `AS:value`): @@{{value:[0-9:]+}}@@
- `{c3}`:
  @@{{c3:>never reaches ne_r1>>>never|reaches ne_r1, which does not re-announce it>>>stops|reaches ne_isp, which does not re-announce it>>>isp|is propagated everywhere>>>everywhere}}@@
""",
    """
**Indice 1.** La communauté de `{c2}` est celle que son propriétaire lui a donnée : la question
précédente la nomme. Les préfixes annoncés à `ne_isp` se comptent sur `ne_r1` avec
`show bgp ipv4 unicast neighbors {isp} advertised-routes`. La valeur et l'effet de chaque nom sont dans
le tableau de la section @@ref:well-known@@.
""": """
**Hint 1.** The community of `{c2}` is the one its owner gave it: the previous question names it. The
prefixes announced to `ne_isp` are counted on `ne_r1` with `show bgp ipv4 unicast neighbors {isp}
advertised-routes`. The value and the effect of each name are in the table of section
@@ref:well-known@@.
""",
    """
**Indice 2.**

- Dans `advertised-routes`, les préfixes de `ne_cust` sont ceux dont la colonne `Path` contient l'AS
  {asc} : ne comptez ni votre bloc, ni les préfixes de `ne_isp` et de `ne_far`.
- `% Network not in table` veut dire que le préfixe n'est pas dans la table du routeur : il ne l'a pas
  reçu, ou il l'a refusé à l'entrée. La route-map d'entrée `ALL` de `ne_r1` ne refuse rien.
- Un routeur applique l'effet d'une communauté aux routes de **sa** table : commencez le raisonnement
  par le routeur qui l'a posée.
""": """
**Hint 2.**

- In `advertised-routes`, the prefixes of `ne_cust` are those whose `Path` column holds AS {asc}: count
  neither your block, nor the prefixes of `ne_isp` and of `ne_far`.
- `% Network not in table` means that the prefix is not in the table of the router: it has not received
  it, or it has refused it on the way in. The inbound route-map `ALL` of `ne_r1` refuses nothing.
- A router applies the effect of a community to the routes of **its own** table: start the reasoning
  with the router that set it.
""",
    """
**Indice 3.** Sur `ne_r1` :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
vtysh -c "show bgp ipv4 unicast {c3}"
```

Dans la première sortie, comptez les lignes dont la colonne `Path` contient {asc}. La seconde dit si
`{c3}` est arrivé dans la table de `ne_r1`. Pour la valeur, prenez la deuxième colonne du tableau de la
section @@ref:well-known@@, sans ce qui est entre parenthèses.
""": """
**Hint 3.** On `ne_r1`:

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
vtysh -c "show bgp ipv4 unicast {c3}"
```

In the first output, count the lines whose `Path` column holds {asc}. The second one says whether `{c3}`
has reached the table of `ne_r1`. For the value, take the second column of the table of section
@@ref:well-known@@, without what is in parentheses.
""",
    """
**Solution.** **no-export** ; **1** (`{c1}` seulement) ; **{value}** (0xFFFFFF01) ; `{c3}`
**n'arrive jamais chez `ne_r1`** (`no-advertise` : `ne_cust` ne l'annonce à aucun pair).

Évaluation : `ne_q_c2`, `ne_q_count`, `ne_q_value` (1 chacun) et, pour l'enseignant seulement,
`ne_q_c3` (1).
""": """
**Solution.** **no-export**; **1** (`{c1}` only); **{value}** (0xFFFFFF01); `{c3}` **never reaches
`ne_r1`** (`no-advertise`: `ne_cust` announces it to no peer).

Evaluation: `ne_q_c2`, `ne_q_count`, `ne_q_value` (1 each) and, for the instructor only, `ne_q_c3`
(1).
""",
    "les /24 annoncés au fournisseur avec no-export": "the /24s announced to the provider with no-export",
    "au-delà du fournisseur, seul le bloc est visible": "beyond the provider, only the block is visible",
    "préfixe du client marqué no-export vers le fournisseur": "customer prefix tagged no-export towards the provider",
    "préfixe du client non propagé au-delà": "customer prefix not propagated beyond",
    "le reste de l'Internet joint toujours le bloc": "the rest of the Internet still reaches the block",
    "communauté posée par le client": "community set by the customer",
    "préfixes du client annoncés au fournisseur": "customer prefixes announced to the provider",
    "valeur de no-export": "value of no-export",
    "effet de no-advertise": "effect of no-advertise",
    "Partie 2 — multichemin (site mp)": "Part 2 — multipath (site mp)",
    "Répartir le trafic sur plusieurs chemins": "Spreading the traffic over several paths",
    """
`mp_r1` a deux liens et deux sessions avec `mp_isp1` (AS {as1}), une session avec `mp_isp2`
(AS {as2}). `mp_isp1` annonce `{q}` ; un service présent chez les deux fournisseurs, `{p}`, est
annoncé par chacun avec un AS_PATH d'un seul AS. L'hôte `mp_h1` (`{h1}`) est derrière `mp_r1`.

1. **Observation.** Sur `mp_r1` : combien de prochains sauts pour `{q}` et pour `{p}` (`ip route`,
   `show bgp ipv4 unicast`, marque `=`) ? Pourquoi `mp_isp2` n'est-il pas utilisé pour `{p}` (section
   @@ref:multipath@@) ?
2. **Multichemin entre fournisseurs.** Faites installer par `mp_r1` les trois chemins de `{p}`.
3. **Répartition.** Depuis `mp_h1`, `python3 {flows} {p_addr} 60 40000` envoie un datagramme UDP depuis
   chacun de 60 ports source. Regardez les compteurs des interfaces de `mp_r1` (`ip -s link`) :
   comment se répartissent ces flux ? Faites en sorte qu'ils se répartissent sur les trois liens, de
   façon durable (section @@ref:hash@@).
""": """
`mp_r1` has two links and two sessions with `mp_isp1` (AS {as1}), and one session with `mp_isp2`
(AS {as2}). `mp_isp1` announces `{q}`; a service present at both providers, `{p}`, is announced by
each of them with an AS_PATH of a single AS. The host `mp_h1` (`{h1}`) is behind `mp_r1`.

1. **Observation.** On `mp_r1`: how many next hops for `{q}` and for `{p}` (`ip route`, `show bgp
   ipv4 unicast`, mark `=`)? Why is `mp_isp2` not used for `{p}` (section @@ref:multipath@@)?
2. **Multipath between providers.** Make `mp_r1` install the three paths of `{p}`.
3. **Load sharing.** From `mp_h1`, `python3 {flows} {p_addr} 60 40000` sends one UDP datagram from
   each of 60 source ports. Look at the interface counters of `mp_r1` (`ip -s link`): how are these
   flows spread? Make them spread over the three links, persistently (section @@ref:hash@@).
""",
    """
**Indice 1.** Les conditions d'équivalence de deux chemins, et la commande qui en lève une, sont dans
la section @@ref:multipath@@. Les champs du hachage, la commande à effet immédiat et le fichier qui la
rend durable sont dans la section @@ref:hash@@.
""": """
**Hint 1.** The conditions for two paths to be equivalent, and the command that lifts one of them, are
in section @@ref:multipath@@. The fields of the hash, the command with an immediate effect and the file
that makes it persistent are in section @@ref:hash@@.
""",
    """
**Indice 2.**

- `show bgp ipv4 unicast {p}` détaille les trois chemins : comparez-les critère par critère, dans
  l'ordre de la section @@ref:multipath@@. Selon l'ordre d'ouverture des sessions, le meilleur chemin
  est celui de `mp_isp1` ou celui de `mp_isp2` : dans les deux cas, les trois ne sont pas installés
  ensemble.
- Vérifiez les deux réglages l'un après l'autre : `ip route show {p}` doit d'abord montrer trois
  `nexthop` ; tant qu'il en manque un, le hachage n'y peut rien.
- Les compteurs sont cumulés : lisez la ligne `TX` de `eth0`, `eth1` et `eth2` avant et après l'envoi,
  et comparez les différences.
- C'est `mp_r1` qui choisit le prochain saut : le réglage du noyau va sur lui, pas sur `mp_h1`.
  `sysctl {sysctl}` montre la valeur en service ; un fichier de `/etc/sysctl.d/` ne la change pas tout
  de suite.
""": """
**Hint 2.**

- `show bgp ipv4 unicast {p}` details the three paths: compare them criterion by criterion, in the order
  of section @@ref:multipath@@. Depending on the order in which the sessions opened, the best path is
  that of `mp_isp1` or that of `mp_isp2`: in both cases, the three are not installed together.
- Check the two settings one after the other: `ip route show {p}` must first show three `nexthop`; as
  long as one is missing, the hash can do nothing about it.
- The counters are cumulative: read the `TX` line of `eth0`, `eth1` and `eth2` before and after sending,
  and compare the differences.
- It is `mp_r1` that chooses the next hop: the setting of the kernel goes on it, not on `mp_h1`.
  `sysctl {sysctl}` shows the value in use; a file of `/etc/sysctl.d/` does not change it at once.
""",
    """
**Indice 3.** Sur `mp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `mp_r1`, la valeur en service et le fichier lu au démarrage :

```
sysctl -w {sysctl}=1
echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf
```

et la route, qui doit avoir trois lignes `nexthop` :

```
ip route show {p}
```
""": """
**Hint 3.** On `mp_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

Then, in a terminal of `mp_r1`, the value in use and the file read at startup:

```
sysctl -w {sysctl}=1
echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf
```

and the route, which must have three `nexthop` lines:

```
ip route show {p}
```
""",
    """
**Solution.**

{solution}

et, sur `mp_r1` : `sysctl -w {sysctl}=1` et `echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf`.

FRR installe déjà les deux chemins de `mp_isp1` (même AS voisin, multichemin actif par défaut) :
`{q}` a deux prochains sauts. Pour `{p}`, le chemin de `mp_isp2` a un autre AS voisin : il n'entre
dans le multichemin qu'avec `multipath-relax`. Avec le hachage par défaut (adresses seulement), les 60
flux de `mp_h1` vers la même adresse partent tous par le même lien ; avec `{sysctl}=1` (ports
compris), environ 20 par lien.

Évaluation : `mp_relax_conf` (1), `mp_three_paths` (3 : trois prochains sauts dans le noyau pour
`{p}`), `mp_bgp_flags` (1 : les trois chemins installés), `mp_hash` (2), `mp_spread` (3 : chacun des
trois liens porte au moins {min_flows} des {count} flux de l'évaluation).
""": """
**Solution.**

{solution}

and, on `mp_r1`: `sysctl -w {sysctl}=1` and `echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf`.

FRR already installs the two paths of `mp_isp1` (same neighbour AS, multipath active by default):
`{q}` has two next hops. For `{p}`, the path of `mp_isp2` has another neighbour AS: it only joins
the multipath set with `multipath-relax`. With the default hash (addresses only), the 60 flows of
`mp_h1` to the same address all leave by the same link; with `{sysctl}=1` (ports included), about
20 per link.

Evaluation: `mp_relax_conf` (1), `mp_three_paths` (3: three next hops in the kernel for `{p}`),
`mp_bgp_flags` (1: the three paths installed), `mp_hash` (2), `mp_spread` (3: each of the three
links carries at least {min_flows} of the {count} flows of the evaluation).
""",
    "Observations sur le site mp": "Observations on site mp",
    """
- au départ, nombre de prochains sauts de `mp_r1` vers `{q}` : @@{{q_paths:[0-9]+}}@@
- au départ, le chemin de `mp_isp2` vers `{p}` n'est pas installé avec les deux autres car :
  @@{{relax:>son AS voisin n'est pas celui du meilleur chemin>>>neighbor_as|son AS_PATH est plus long>>>longer|sa local-preference est plus basse>>>locpref|maximum-paths vaut 1 par défaut>>>maxpaths}}@@
- par défaut, le noyau choisit le prochain saut d'un paquet d'après :
  @@{{hash:>les adresses source et destination>>>addresses|les adresses et les ports>>>ports|un tirage paquet par paquet>>>packet|le premier prochain saut toujours>>>first}}@@
- avec FRR, le multichemin eBGP :
  @@{{default:>est actif sans configuration>>>on|demande maximum-paths>>>off|n'existe qu'entre deux AS voisins différents>>>relax}}@@
""": """
- at the start, number of next hops of `mp_r1` towards `{q}`: @@{{q_paths:[0-9]+}}@@
- at the start, the path of `mp_isp2` towards `{p}` is not installed with the other two because:
  @@{{relax:>its neighbour AS is not that of the best path>>>neighbor_as|its AS_PATH is longer>>>longer|its local-preference is lower>>>locpref|maximum-paths is 1 by default>>>maxpaths}}@@
- by default, the kernel chooses the next hop of a packet from:
  @@{{hash:>the source and destination addresses>>>addresses|the addresses and the ports>>>ports|a random draw packet by packet>>>packet|always the first next hop>>>first}}@@
- with FRR, eBGP multipath:
  @@{{default:>is active without any configuration>>>on|needs maximum-paths>>>off|only exists between two different neighbour ASes>>>relax}}@@
""",
    """
**Indice 1.** Les prochains sauts se comptent sur `mp_r1` dans `ip route show {q}`. Les critères de
l'équivalence, et ce que FRR fait quand rien n'est configuré, sont dans la section @@ref:multipath@@ ;
le choix du noyau, dans le tableau de la section @@ref:hash@@.
""": """
**Hint 1.** The next hops are counted on `mp_r1` in `ip route show {q}`. The criteria of equivalence,
and what FRR does when nothing is configured, are in section @@ref:multipath@@; the choice of the kernel
is in the table of section @@ref:hash@@.
""",
    """
**Indice 2.**

- Pour le chemin de `mp_isp2`, éliminez les propositions une à une avec `show bgp ipv4 unicast {p}` :
  combien de numéros d'AS dans chaque chemin ? une valeur `localpref` est-elle affichée ? combien de
  chemins sont déjà installés vers l'autre préfixe ?
- Pour le multichemin de FRR, cherchez `maximum-paths` dans `show running-config`, puis rapprochez ce
  que vous trouvez du nombre de prochains sauts que vous avez compté.
- Les questions portent sur l'état de départ : `bgp bestpath as-path multipath-relax` et la valeur 1 du
  hachage n'y étaient pas encore.
""": """
**Hint 2.**

- For the path of `mp_isp2`, eliminate the proposals one by one with `show bgp ipv4 unicast {p}`: how
  many AS numbers in each path? is a `localpref` value displayed? how many paths are already installed
  towards the other prefix?
- For the multipath of FRR, look for `maximum-paths` in `show running-config`, then set what you find
  against the number of next hops you counted.
- The questions are about the initial state: `bgp bestpath as-path multipath-relax` and the value 1 of
  the hash were not there yet.
""",
    """
**Indice 3.** Sur `mp_r1` :

```
ip route show {q}
vtysh -c "show bgp ipv4 unicast {p}"
vtysh -c "show running-config" | grep maximum-paths
```

Comptez les lignes `nexthop` de la première sortie. Dans la deuxième, comparez terme à terme un chemin
de `mp_isp1` et celui de `mp_isp2` : ce qui diffère est la réponse. Si la troisième n'affiche rien,
personne n'a réglé le nombre de chemins. Pour le noyau, lisez la ligne du tableau marquée comme valeur
par défaut.
""": """
**Hint 3.** On `mp_r1`:

```
ip route show {q}
vtysh -c "show bgp ipv4 unicast {p}"
vtysh -c "show running-config" | grep maximum-paths
```

Count the `nexthop` lines of the first output. In the second one, compare a path of `mp_isp1` with that
of `mp_isp2` term by term: what differs is the answer. If the third one displays nothing, nobody has set
the number of paths. For the kernel, read the line of the table marked as the default value.
""",
    """
**Solution.** **2** ; **son AS voisin n'est pas celui du meilleur chemin** ; **les adresses source et
destination** (`fib_multipath_hash_policy` 0) ; **actif sans configuration**.

Évaluation : `mp_q_paths` (1) et, pour l'enseignant seulement, `mp_q_relax`, `mp_q_hash`,
`mp_q_default` (1 chacun).
""": """
**Solution.** **2**; **its neighbour AS is not that of the best path**; **the source and
destination addresses** (`fib_multipath_hash_policy` 0); **active without any configuration**.

Evaluation: `mp_q_paths` (1) and, for the instructor only, `mp_q_relax`, `mp_q_hash`,
`mp_q_default` (1 each).
""",
    "condition du même AS voisin levée": "same-neighbour-AS condition lifted",
    "trois prochains sauts vers le service": "three next hops towards the service",
    "trois chemins BGP installés": "three BGP paths installed",
    "hachage sur les ports": "hash on the ports",
    "flux répartis sur les trois liens": "flows spread over the three links",
    "prochains sauts par défaut": "next hops by default",
    "condition du même AS voisin": "same-neighbour-AS condition",
    "hachage par défaut": "default hash",
    "multichemin par défaut": "multipath by default",
    "Partie 3 — confédération (site cf)": "Part 3 — confederation (site cf)",
    "Une confédération": "A confederation",
    """
Dans ce site, l'AS **{our_as}** est une **confédération** de deux AS membres (section
@@ref:confed@@) : **{s1}** (`cf_r1`, `cf_r2`) et **{s2}** (`cf_r3`, `cf_r4`). Les quatre routeurs
sont en ligne ; OSPF tourne déjà entre eux (liens internes et adresses de bouclage). `cf_ext1`
(AS {e1}, `{pe1}`) est relié à `cf_r1`, `cf_ext2` (AS {e2}, `{pe2}`) à `cf_r4` ; tous deux voient
l'AS {our_as}.

`cf_r3` et `cf_r4` sont configurés (regardez leur configuration) : session iBGP entre leurs adresses
de bouclage, session eBGP de confédération de `cf_r3` vers `cf_r2` (`{r2l23}`), session avec
`cf_ext2`. `cf_r4` donne une `local-preference` de {lp} aux routes de `cf_ext2` et annonce `{s2net}`,
`{n}` marqué **`no-export`** et `{l}` marqué **`local-AS`**.

1. **Configuration.** Configurez BGP sur `cf_r1` et `cf_r2` (AS membre {s1}) : identifiant et pairs
   de la confédération, session iBGP entre leurs adresses de bouclage (`next-hop-self` de `cf_r1` vers
   `cf_r2`), session eBGP de confédération de `cf_r2` vers `cf_r3` (`{r3l23}`), session de `cf_r1` avec
   `cf_ext1` (`{ext1}`).
2. **Observation.** Comparez l'AS_PATH de `{pe2}` sur `cf_r1`, `cf_r2` et (d'après ce que reçoit
   `cf_ext1` : `show bgp ipv4 unicast neighbors {ext1} advertised-routes` sur `cf_r1`) chez `cf_ext1`.
   Que devient la `local-preference` posée par `cf_r4` ? Où vont `{n}` et `{l}` ?
3. Vérifiez que `cf_ext1` et `cf_ext2` échangent leurs préfixes (`ping -I {e1addr} {e2addr}` depuis…
   l'évaluation le fait).
""": """
In this site, AS **{our_as}** is a **confederation** of two member ASes (section
@@ref:confed@@): **{s1}** (`cf_r1`, `cf_r2`) and **{s2}** (`cf_r3`, `cf_r4`). The four routers form
a chain; OSPF already runs between them (internal links and loopback addresses). `cf_ext1` (AS
{e1}, `{pe1}`) is connected to `cf_r1`, `cf_ext2` (AS {e2}, `{pe2}`) to `cf_r4`; both of them see
AS {our_as}.

`cf_r3` and `cf_r4` are configured (look at their configuration): an iBGP session between their
loopback addresses, a confederation eBGP session from `cf_r3` to `cf_r2` (`{r2l23}`), a session
with `cf_ext2`. `cf_r4` gives a `local-preference` of {lp} to the routes of `cf_ext2` and announces
`{s2net}`, `{n}` tagged **`no-export`** and `{l}` tagged **`local-AS`**.

1. **Configuration.** Configure BGP on `cf_r1` and `cf_r2` (member AS {s1}): identifier and peers
   of the confederation, an iBGP session between their loopback addresses (`next-hop-self` from
   `cf_r1` to `cf_r2`), a confederation eBGP session from `cf_r2` to `cf_r3` (`{r3l23}`), a session
   of `cf_r1` with `cf_ext1` (`{ext1}`).
2. **Observation.** Compare the AS_PATH of `{pe2}` on `cf_r1`, on `cf_r2` and (from what `cf_ext1`
   receives: `show bgp ipv4 unicast neighbors {ext1} advertised-routes` on `cf_r1`) at `cf_ext1`.
   What becomes of the `local-preference` set by `cf_r4`? Where do `{n}` and `{l}` go?
3. Check that `cf_ext1` and `cf_ext2` exchange their prefixes (`ping -I {e1addr} {e2addr}` from…
   the evaluation does it).
""",
    """
**Indice 1.** Le bloc de configuration de la section @@ref:confed@@ est le modèle, une ligne par
élément demandé ; `update-source` et `next-hop-self` sont rappelés dans la section @@ref:frr@@. Les
adresses de bouclage sont dans le plan d'adressage de la question « Organisation du TP ».
""": """
**Hint 1.** The configuration block of section @@ref:confed@@ is the model, one line per item asked
for; `update-source` and `next-hop-self` are recalled in section @@ref:frr@@. The loopback addresses are
in the addressing plan of *Organisation of the lab*.
""",
    """
**Indice 2.**

- `BGP instance is already running; AS is …` : `router bgp` a déjà été tapé avec un autre numéro.
  Retirez-le (`no router bgp …`) : le bon est celui de l'AS **membre**, l'autre ne va que dans
  l'identifiant.
- La session de `cf_r2` avec `cf_r3` reste en `Idle` : `bgp confederation peers` manque sur `cf_r2`. Son
  numéro est celui de l'autre AS membre, pas du vôtre.
- `(Policy)` à la place d'un nombre pour `cf_ext1` dans `show bgp ipv4 unicast summary` : cette session
  attend une route-map en entrée **et** en sortie, et `ALL` n'existe pas encore sur `cf_r1`.
- `{pe1}` sans `*` dans la table de `cf_r2` : son prochain saut est hors d'OSPF, il manque
  `next-hop-self` sur `cf_r1`.
""": """
**Hint 2.**

- `BGP instance is already running; AS is …`: `router bgp` has already been typed with another number.
  Remove it (`no router bgp …`): the right one is that of the **member** AS, the other one goes only in
  the identifier.
- The session of `cf_r2` with `cf_r3` stays in `Idle`: `bgp confederation peers` is missing on `cf_r2`.
  Its number is that of the other member AS, not of yours.
- `(Policy)` in place of a number for `cf_ext1` in `show bgp ipv4 unicast summary`: this session waits
  for an inbound **and** an outbound route-map, and `ALL` does not exist yet on `cf_r1`.
- `{pe1}` without `*` in the table of `cf_r2`: its next hop is outside OSPF, `next-hop-self` is missing
  on `cf_r1`.
""",
    """
**Indice 3.** Sur `cf_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

De même sur `cf_r2` :

```
{r2}
```

Une demi-minute plus tard, `show bgp ipv4 unicast summary` doit montrer, sur chacun des deux, un nombre
de préfixes pour chaque voisin.
""": """
**Hint 3.** On `cf_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{r1}
```

In the same way on `cf_r2`:

```
{r2}
```

Half a minute later, `show bgp ipv4 unicast summary` must show, on each of the two, a number of prefixes
for each neighbour.
""",
    """
**Solution.**

{solution}

Vu de `cf_r1`, `{pe2}` a l'AS_PATH `({s2}) {e2}` et la `local-preference` {lp} (conservée entre AS
membres) ; `cf_ext1` reçoit `{our_as} {e2}` : les AS membres disparaissent à la sortie. `{n}`
(`no-export`) va jusqu'à `cf_r1` mais pas chez `cf_ext1` ; `{l}` (`local-AS`) reste dans l'AS membre
{s2} (`cf_r3`, `cf_r4`).

Évaluation : `cf_conf` (2 : un par routeur), `cf_sessions` (3 : iBGP `cf_r1`–`cf_r2`, `cf_r2`–`cf_r3`,
`cf_r1`–`cf_ext1`), `cf_ext1_path` (3), `cf_ext2_path` (2), `cf_inside` (2 : `({s2})` vu de `cf_r1`),
`cf_localpref` (2), `cf_no_export` (3), `cf_local_as` (2), `cf_ping` (2).
""": """
**Solution.**

{solution}

Seen from `cf_r1`, `{pe2}` has the AS_PATH `({s2}) {e2}` and the `local-preference` {lp} (kept
between member ASes); `cf_ext1` receives `{our_as} {e2}`: the member ASes disappear on the way out.
`{n}` (`no-export`) goes as far as `cf_r1` but not to `cf_ext1`; `{l}` (`local-AS`) stays within
member AS {s2} (`cf_r3`, `cf_r4`).

Evaluation: `cf_conf` (2: one per router), `cf_sessions` (3: iBGP `cf_r1`–`cf_r2`,
`cf_r2`–`cf_r3`, `cf_r1`–`cf_ext1`), `cf_ext1_path` (3), `cf_ext2_path` (2), `cf_inside` (2:
`({s2})` seen from `cf_r1`), `cf_localpref` (2), `cf_no_export` (3), `cf_local_as` (2), `cf_ping`
(2).
""",
    "Observations sur le site cf": "Observations on site cf",
    """
- AS_PATH de `{pe2}` reçu par `cf_ext1` : @@{{path:[0-9 ]+}}@@
- l'attribut conservé d'un AS membre à l'autre et jamais transmis à un AS externe :
  @@{{attr:>LOCAL_PREF>>>localpref|ORIGIN>>>origin|AS_PATH>>>aspath|COMMUNITY>>>community}}@@
- le NEXT_HOP d'une route passée par une session eBGP de confédération :
  @@{{nexthop:>est conservé, comme en iBGP>>>unchanged|devient l'adresse du routeur qui l'annonce, comme en eBGP>>>self|est retiré>>>removed}}@@
""": """
- AS_PATH of `{pe2}` received by `cf_ext1`: @@{{path:[0-9 ]+}}@@
- the attribute kept from one member AS to another and never passed on to an external AS:
  @@{{attr:>LOCAL_PREF>>>localpref|ORIGIN>>>origin|AS_PATH>>>aspath|COMMUNITY>>>community}}@@
- the NEXT_HOP of a route passed over a confederation eBGP session:
  @@{{nexthop:>is kept, as in iBGP>>>unchanged|becomes the address of the router announcing it, as in eBGP>>>self|is removed>>>removed}}@@
""",
    """
**Indice 1.** Ce que devient l'AS_PATH à la sortie d'une confédération, et les attributs qu'une
session eBGP de confédération conserve, sont dans la section @@ref:confed@@.
`show bgp ipv4 unicast {pe2}` montre ces attributs sur `cf_r1` et `cf_r2` ; `tcpdump` sur l'interface de
`cf_r1` vers `cf_ext1` montre ceux qui partent vraiment.
""": """
**Hint 1.** What becomes of the AS_PATH at the exit of a confederation, and the attributes that a
confederation eBGP session keeps, are in section @@ref:confed@@. `show bgp ipv4 unicast {pe2}` shows
these attributes on `cf_r1` and `cf_r2`; `tcpdump` on the interface of `cf_r1` towards `cf_ext1` shows
those that really leave.
""",
    """
**Indice 2.**

- Ne recopiez pas la colonne `Path` d'`advertised-routes` : elle donne le chemin de la table de `cf_r1`,
  parenthèses comprises, avant ce que le routeur y change en l'envoyant à un AS externe.
- Pour le NEXT_HOP, prenez l'adresse affichée pour `{pe2}` sur `cf_r2` et cherchez à qui elle
  appartient : au voisin qui lui a envoyé la route, ou à un routeur plus loin ?
- Pour l'attribut, comparez les deux sorties : ce qui est encore affiché avec la même valeur sur
  `cf_r1`, et qui n'est pas dans le message envoyé à `cf_ext1`.
""": """
**Hint 2.**

- Do not copy the `Path` column of `advertised-routes`: it gives the path of the table of `cf_r1`,
  parentheses included, before what the router changes in it when sending it to an external AS.
- For the NEXT_HOP, take the address displayed for `{pe2}` on `cf_r2` and find out whose it is: that of
  the neighbour that sent it the route, or of a router further away?
- For the attribute, compare the two outputs: what is still displayed with the same value on `cf_r1`,
  and is not in the message sent to `cf_ext1`.
""",
    """
**Indice 3.** Sur `cf_r1`, demandez un nouvel envoi des routes pendant une capture de dix secondes :

```
timeout 10 tcpdump -nvi eth0 tcp port 179 &
sleep 2; vtysh -c "clear bgp {ext1} soft out"; wait
```

Dans le message `Update` qui se termine par `{pe2}`, recopiez les numéros de la ligne `AS Path`. Puis,
sur `cf_r2` :

```
vtysh -c "show bgp ipv4 unicast {pe2}"
grep cf_r /etc/hosts
```

L'adresse qui suit la ligne de l'AS_PATH est le NEXT_HOP : cherchez son nom dans la seconde liste.
""": """
**Hint 3.** On `cf_r1`, ask for the routes to be sent again during a capture of ten seconds:

```
timeout 10 tcpdump -nvi eth0 tcp port 179 &
sleep 2; vtysh -c "clear bgp {ext1} soft out"; wait
```

In the `Update` message that ends with `{pe2}`, copy the numbers of the `AS Path` line. Then, on
`cf_r2`:

```
vtysh -c "show bgp ipv4 unicast {pe2}"
grep cf_r /etc/hosts
```

The address that follows the line of the AS_PATH is the NEXT_HOP: look for its name in the second list.
""",
    """
**Solution.** **{path}** ; **LOCAL_PREF** ; **conservé, comme en iBGP**.

Évaluation : `cf_q_path` (1) et, pour l'enseignant seulement, `cf_q_attr`, `cf_q_nexthop` (1 chacun).
""": """
**Solution.** **{path}**; **LOCAL_PREF**; **kept, as in iBGP**.

Evaluation: `cf_q_path` (1) and, for the instructor only, `cf_q_attr`, `cf_q_nexthop` (1 each).
""",
    "cf_r1 et cf_r2 dans la confédération": "cf_r1 and cf_r2 in the confederation",
    "sessions de cf_r1 et cf_r2 établies": "sessions of cf_r1 and cf_r2 established",
    "cf_ext1 voit l'identifiant de la confédération": "cf_ext1 sees the identifier of the confederation",
    "cf_ext2 voit l'identifiant de la confédération": "cf_ext2 sees the identifier of the confederation",
    "l'AS membre traversé est visible dans la confédération": "the member AS crossed is visible inside the confederation",
    "local-preference conservée": "local-preference kept",
    "no-export : dans la confédération, pas au-delà": "no-export: within the confederation, not beyond",
    "local-AS : dans l'AS membre seulement": "local-AS: within the member AS only",
    "cf_ext1 et cf_ext2 se joignent": "cf_ext1 and cf_ext2 reach each other",
    "AS_PATH vu de l'extérieur": "AS_PATH seen from outside",
    "attribut conservé entre AS membres": "attribute kept between member ASes",
    "NEXT_HOP en eBGP de confédération": "NEXT_HOP over confederation eBGP",
    "Partie 4 — amortissement des oscillations (site dmp)": "Part 4 — route flap dampening (site dmp)",
    "Amortir une route instable": "Dampening an unstable route",
    """
`dmp_r1` a un fournisseur, `dmp_isp` (AS {asi}), et un client, `dmp_cust` (AS {asc}), qui annonce
`{s}` et `{f}`. La liaison de ce client vers `{f}` est instable : le préfixe apparaît et disparaît
toutes les {half} s, et chaque changement repart vers `dmp_isp` et tout l'Internet.

1. **Observation.** Sur `dmp_r1`, regardez `{f}` apparaître et disparaître (`show bgp ipv4 unicast`,
   `/var/log/frr/frr.log`), et ce que voit `dmp_isp` (`advertised-routes`).
2. **Amortissement.** Activez l'amortissement sur `dmp_r1` avec : demi-vie **{h}** min, seuil de
   réutilisation **{r}**, seuil de suppression **{s_}**, durée maximale de suppression **{m}** min
   (section @@ref:dampening@@).
3. Suivez la pénalité de `{f}` (`show bgp ipv4 unicast {f}`, `show bgp ipv4 unicast dampening
   flap-statistics`) jusqu'à sa suppression (environ une minute), puis vérifiez que `dmp_isp` ne le
   reçoit plus alors que `{s}` reste annoncé.
""": """
`dmp_r1` has a provider, `dmp_isp` (AS {asi}), and a customer, `dmp_cust` (AS {asc}), which
announces `{s}` and `{f}`. The link of this customer towards `{f}` is unstable: the prefix appears
and disappears every {half} s, and each change travels on to `dmp_isp` and the whole Internet.

1. **Observation.** On `dmp_r1`, watch `{f}` appear and disappear (`show bgp ipv4 unicast`,
   `/var/log/frr/frr.log`), and what `dmp_isp` sees (`advertised-routes`).
2. **Dampening.** Enable dampening on `dmp_r1` with: half-life **{h}** min, reuse threshold
   **{r}**, suppress threshold **{s_}**, maximum suppress time **{m}** min (section
   @@ref:dampening@@).
3. Follow the penalty of `{f}` (`show bgp ipv4 unicast {f}`, `show bgp ipv4 unicast dampening
   flap-statistics`) until it is suppressed (about one minute), then check that `dmp_isp` no longer
   receives it while `{s}` is still announced.
""",
    """
**Indice 1.** La commande, l'ordre de ses quatre valeurs et les commandes `show` qui suivent la
pénalité sont dans la section @@ref:dampening@@.
""": """
**Hint 1.** The command, the order of its four values and the `show` commands that follow the penalty
are in section @@ref:dampening@@.
""",
    """
**Indice 2.**

- `show bgp ipv4 unicast dampening parameters` affiche les valeurs en service : comparez-les une à une
  avec l'énoncé.
- La pénalité part de zéro au moment où vous activez l'amortissement et ne monte qu'à chaque retrait :
  il faut plusieurs oscillations pour franchir le seuil. La ligne `Dampinfo:` de
  `show bgp ipv4 unicast {f}` la donne.
- `dampened-paths` est vide chaque fois que le préfixe est retiré, même quand sa pénalité est au-dessus
  du seuil : relancez la commande quelques secondes plus tard.
""": """
**Hint 2.**

- `show bgp ipv4 unicast dampening parameters` displays the values in use: compare them one by one with
  the task.
- The penalty starts from zero when you enable dampening and goes up only at each withdrawal: several
  oscillations are needed to cross the threshold. The `Dampinfo:` line of `show bgp ipv4 unicast {f}`
  gives it.
- `dampened-paths` is empty each time the prefix is withdrawn, even when its penalty is above the
  threshold: run the command again a few seconds later.
""",
    """
**Indice 3.** Sur `dmp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Attendez une minute et demie sans y toucher, puis :

```
vtysh -c "show bgp ipv4 unicast {f}"
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La pénalité de la ligne `Dampinfo:` doit dépasser le seuil de suppression, et la seconde liste contenir
`{s}` mais plus `{f}`.
""": """
**Hint 3.** On `dmp_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

Wait for a minute and a half without touching it, then:

```
vtysh -c "show bgp ipv4 unicast {f}"
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

The penalty of the `Dampinfo:` line must exceed the suppress threshold, and the second list must hold
`{s}` but no longer `{f}`.
""",
    """
**Solution.**

{solution}

Chaque retrait ajoute 1000 à la pénalité de `{f}` ; au-delà de {s_} (trois ou quatre oscillations, en
une minute environ), la route est supprimée (`d` dans `show bgp ipv4 unicast`, `suppressed due to
dampening`) et n'est plus annoncée à `dmp_isp`. Tant que le préfixe oscille, la pénalité reste haute :
la route ne sera réutilisée qu'après {m} min au plus.

Évaluation : `dmp_conf` (3 : les quatre paramètres), `dmp_suppressed` (4 : `{f}` supprimé sur
`dmp_r1`), `dmp_not_propagated` (3 : `{f}` absent de `dmp_isp`, `{s}` présent).
""": """
**Solution.**

{solution}

Each withdrawal adds 1000 to the penalty of `{f}`; beyond {s_} (three or four flaps, in about one
minute), the route is suppressed (`d` in `show bgp ipv4 unicast`, `suppressed due to
dampening`) and no longer announced to `dmp_isp`. As long as the prefix keeps flapping, the penalty
stays high: the route will only be reused after {m} min at most.

Evaluation: `dmp_conf` (3: the four parameters), `dmp_suppressed` (4: `{f}` suppressed on
`dmp_r1`), `dmp_not_propagated` (3: `{f}` absent from `dmp_isp`, `{s}` present).
""",
    "Observations sur le site dmp": "Observations on site dmp",
    """
- pénalité ajoutée par un retrait de la route : @@{penalty:[0-9]+}@@
- avec vos paramètres, durée (en minutes) au bout de laquelle une pénalité est divisée par deux :
  @@{halved:[0-9]+}@@
- code d'état d'une route supprimée dans `show bgp ipv4 unicast` :
  @@{code:>d>>>d|h>>>h|s>>>s|r>>>r}@@
- l'amortissement est déconseillé aujourd'hui car :
  @@{why:>un seul événement produit plusieurs mises à jour et une route stable peut être supprimée>>>convergence|il demande trop de mémoire>>>memory|il ne marche qu'en iBGP>>>ibgp|il est incompatible avec RPKI>>>rpki}@@
""": """
- penalty added by one withdrawal of the route: @@{penalty:[0-9]+}@@
- with your parameters, time (in minutes) after which a penalty is halved:
  @@{halved:[0-9]+}@@
- state code of a suppressed route in `show bgp ipv4 unicast`:
  @@{code:>d>>>d|h>>>h|s>>>s|r>>>r}@@
- dampening is discouraged today because:
  @@{why:>a single event produces several updates and a stable route may be suppressed>>>convergence|it needs too much memory>>>memory|it only works in iBGP>>>ibgp|it is incompatible with RPKI>>>rpki}@@
""",
    """
**Indice 1.** La pénalité d'un retrait, la définition de chaque paramètre et la critique de
l'amortissement (le dernier point) sont dans la section @@ref:dampening@@. La lettre d'état est
expliquée par la légende que `show bgp ipv4 unicast` affiche avant la table.
""": """
**Hint 1.** The penalty of a withdrawal, the definition of each parameter and the criticism of
dampening (the last item) are in section @@ref:dampening@@. The status letter is explained by the legend
that `show bgp ipv4 unicast` displays before the table.
""",
    """
**Indice 2.**

- La pénalité affichée diminue sans cesse entre deux retraits : ce qu'un seul retrait ajoute se lit dans
  le cours, pas sur le routeur.
- La durée demandée est l'un des quatre nombres de votre commande `bgp dampening` : relisez la
  définition de chacun, deux seulement sont en minutes.
- Une route retirée et une route supprimée n'ont pas la même lettre. Lisez-la devant `{f}` à un moment
  où `show bgp ipv4 unicast dampening dampened-paths` le contient.
""": """
**Hint 2.**

- The penalty displayed decreases all the time between two withdrawals: what a single withdrawal adds is
  read in the course, not on the router.
- The duration asked for is one of the four numbers of your `bgp dampening` command: read again the
  definition of each of them, only two are in minutes.
- A withdrawn route and a suppressed route do not have the same letter. Read it in front of `{f}` at a
  time when `show bgp ipv4 unicast dampening dampened-paths` holds it.
""",
    """
**Indice 3.** Sur `dmp_r1`, une fois l'amortissement en place :

```
vtysh -c "show bgp ipv4 unicast dampening dampened-paths"
vtysh -c "show bgp ipv4 unicast"
```

Recommencez jusqu'à ce que la première commande liste `{f}`. Dans la seconde, relevez la lettre au début
de la ligne de `{f}` et cherchez-la dans la légende `Status codes`. Pour les autres réponses, relisez le
premier point et le dernier de la section @@ref:dampening@@.
""": """
**Hint 3.** On `dmp_r1`, once dampening is in place:

```
vtysh -c "show bgp ipv4 unicast dampening dampened-paths"
vtysh -c "show bgp ipv4 unicast"
```

Start again until the first command lists `{f}`. In the second one, note the letter at the beginning of
the line of `{f}` and look for it in the `Status codes` legend. For the other answers, read again the
first item and the last one of section @@ref:dampening@@.
""",
    """
**Solution.** **1000** ; **{h}** ; **d** (*damped* ; `h` = historique d'une route retirée) ; **un seul
événement produit plusieurs mises à jour** (exploration des chemins de rechange) **et une route stable
peut être supprimée** (RFC 7196).

Évaluation : `dmp_q_penalty`, `dmp_q_halved` (1 chacun) et, pour l'enseignant seulement, `dmp_q_code`,
`dmp_q_why` (1 chacun).
""": """
**Solution.** **1000**; **{h}**; **d** (*damped*; `h` = history of a withdrawn route); **a single
event produces several updates** (exploration of the alternative paths) **and a stable route may be
suppressed** (RFC 7196).

Evaluation: `dmp_q_penalty`, `dmp_q_halved` (1 each) and, for the instructor only, `dmp_q_code`,
`dmp_q_why` (1 each).
""",
    "paramètres de l'amortissement": "dampening parameters",
    "route instable supprimée": "unstable route suppressed",
    "route supprimée non propagée": "suppressed route not propagated",
    "pénalité d'un retrait": "penalty of a withdrawal",
    "demi-vie": "half-life",
    "code d'une route supprimée": "code of a suppressed route",
    "limites de l'amortissement": "limits of dampening",
    "Bonus — graceful shutdown (site gs)": "Bonus — graceful shutdown (site gs)",
    "Bonus : vider un lien avant une maintenance": "Bonus: draining a link before maintenance",
    """
`gs_r1` a deux fournisseurs, `gs_isp1` (AS {as1}) et `gs_isp2` (AS {as2}), qui sont pairs entre eux.
`gs_isp1` annonce `{inet}` ; `gs_r1` annonce `{own}`. Dans les deux sens, le trafic passe par le lien
direct `gs_r1`–`gs_isp1` (le chemin par `gs_isp2` est plus long d'un AS).

Le lien vers `gs_isp1` doit passer en maintenance. **Sans fermer la session**, faites en sorte que le
trafic **sortant** de `gs_r1` vers `{inet}` **et** le trafic **entrant** de `gs_isp1` vers `{own}`
passent par `gs_isp2` (section @@ref:gshut@@). `gs_isp1` applique la communauté GRACEFUL_SHUTDOWN.
""": """
`gs_r1` has two providers, `gs_isp1` (AS {as1}) and `gs_isp2` (AS {as2}), which are peers of each
other. `gs_isp1` announces `{inet}`; `gs_r1` announces `{own}`. In both directions, the traffic goes
over the direct link `gs_r1`–`gs_isp1` (the path through `gs_isp2` is one AS longer).

The link to `gs_isp1` must go into maintenance. **Without closing the session**, make the
**outgoing** traffic of `gs_r1` towards `{inet}` **and** the **incoming** traffic of `gs_isp1`
towards `{own}` go through `gs_isp2` (section @@ref:gshut@@). `gs_isp1` applies the
GRACEFUL_SHUTDOWN community.
""",
    """
**Indice 1.** Chaque sens a son réglage : la fin de la section @@ref:gshut@@ donne la commande qui
agit sur les routes reçues d'un voisin, et ce qu'il faut ajouter pour les routes qu'on lui annonce.
""": """
**Hint 1.** Each direction has its own setting: the end of section @@ref:gshut@@ gives the command
that acts on the routes received from a neighbour, and what must be added for the routes announced to
it.
""",
    """
**Indice 2.**

- `bgp graceful-shutdown`, pour tout le routeur, ne déplace rien : il baisse aussi la préférence des
  routes de `gs_isp2`, et le chemin le plus court l'emporte encore.
- Ne modifiez pas la route-map `ALL` : elle sert aussi vers `gs_isp2`. Il en faut une nouvelle, en
  sortie vers `gs_isp1` seulement.
- Pour voir chaque sens, lancez `ping -I {own} {inet}` sur `gs_r1` et, dans un second terminal,
  `tcpdump -ni eth0 icmp` (le lien vers `gs_isp1`) : les `echo request` sont le trafic sortant, les
  `echo reply` le trafic entrant. À la fin, il ne doit plus rien y passer : tout est sur `eth1`.
""": """
**Hint 2.**

- `bgp graceful-shutdown`, for the whole router, moves nothing: it also lowers the preference of the
  routes of `gs_isp2`, and the shorter path still wins.
- Do not change the route-map `ALL`: it is also used towards `gs_isp2`. A new one is needed, outbound
  towards `gs_isp1` only.
- To see each direction, run `ping -I {own} {inet}` on `gs_r1` and, in a second terminal,
  `tcpdump -ni eth0 icmp` (the link to `gs_isp1`): the `echo request` are the outgoing traffic, the
  `echo reply` the incoming traffic. In the end, nothing must go through there any more: everything is
  on `eth1`.
""",
    """
**Indice 3.** Sur `gs_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Quelques secondes plus tard, `show bgp ipv4 unicast {inet}` doit donner le chemin de `gs_isp2` comme
meilleur (`best`), et `show bgp ipv4 unicast summary` la session avec `gs_isp1` toujours établie.
""": """
**Hint 3.** On `gs_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

A few seconds later, `show bgp ipv4 unicast {inet}` must give the path of `gs_isp2` as the best one
(`best`), and `show bgp ipv4 unicast summary` the session with `gs_isp1` still established.
""",
    """
**Solution.**

{solution}

`neighbor … graceful-shutdown` donne une `local-preference` de 0 aux routes reçues de `gs_isp1` :
`{inet}` passe par `gs_isp2` ({isp2}). La route-map ajoute la communauté aux routes annoncées à
`gs_isp1`, qui leur donne une `local-preference` de 0 et préfère le chemin par `gs_isp2`. La session
reste établie : elle peut ensuite être coupée sans perte. (`bgp graceful-shutdown` marquerait aussi
les routes envoyées à `gs_isp2` et ne viderait pas le lien.)

Évaluation (bonus) : `gs_conf` (1), `gs_out` (2 : `{inet}` par `gs_isp2`), `gs_in` (2 : `gs_isp1`
préfère `{own}` par `gs_isp2`, sa route directe porte la communauté), `gs_session` (1 : session avec
`gs_isp1` toujours établie).
""": """
**Solution.**

{solution}

`neighbor … graceful-shutdown` gives a `local-preference` of 0 to the routes received from
`gs_isp1`: `{inet}` goes through `gs_isp2` ({isp2}). The route-map adds the community to the routes
announced to `gs_isp1`, which gives them a `local-preference` of 0 and prefers the path through
`gs_isp2`. The session stays established: it can then be shut down without loss. (`bgp
graceful-shutdown` would also tag the routes sent to `gs_isp2` and would not drain the link.)

Evaluation (bonus): `gs_conf` (1), `gs_out` (2: `{inet}` through `gs_isp2`), `gs_in` (2: `gs_isp1`
prefers `{own}` through `gs_isp2`, its direct route carries the community), `gs_session` (1: session
with `gs_isp1` still established).
""",
    "graceful-shutdown vers gs_isp1": "graceful-shutdown towards gs_isp1",
    "trafic sortant par gs_isp2": "outgoing traffic through gs_isp2",
    "trafic entrant par gs_isp2": "incoming traffic through gs_isp2",
    "session avec gs_isp1 maintenue": "session with gs_isp1 kept up",
}, 'de': {
    "BGP : communautés, multichemin, confédérations et amortissement": "BGP: Communities, Multipath, Konföderationen und Dampening",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Les communautés": "Die Communities",
    """
Une **communauté** (RFC 1997) est une étiquette de 32 bits attachée à une route, notée `AS:valeur`
(deux nombres de 16 bits ; l'AS est celui qui en définit le sens). Une route peut en porter
plusieurs. Les communautés ne changent rien par elles-mêmes : ce sont les **politiques** des
routeurs (`match community`) qui leur donnent un sens. Usages courants :

- **marquer l'origine** d'une route (client, pair, fournisseur, site) pour la filtrer plus loin ;
- **demander quelque chose à son fournisseur**, qui publie la liste des communautés qu'il
  comprend : allonger l'AS_PATH vers tel pair, baisser la `local-preference`, ne pas annoncer dans
  telle région…

### @@sec:well-known@@ Les communautés bien connues

Quelques valeurs de l'AS 65535 ont un sens fixé par une RFC, appliqué **par tous les routeurs sans
configuration** :

| nom (FRR) | valeur | effet |
|-----------|--------|-------|
| `no-export` | 65535:65281 (0xFFFFFF01) | ne pas annoncer la route hors de l'AS (ni hors de la confédération, section @@ref:confed@@) |
| `no-advertise` | 65535:65282 | ne l'annoncer à **aucun** pair, même interne |
| `local-AS` (NO_EXPORT_SUBCONFED) | 65535:65283 | ne pas l'annoncer hors de l'AS membre d'une confédération |
| `blackhole` | 65535:666 | demande de blackholing de la destination (RFC 7999) |
| `graceful-shutdown` | 65535:0 | lien bientôt en maintenance (RFC 8326, section @@ref:gshut@@) |

**Où s'applique la vérification.** Un routeur décide d'annoncer une route à un pair d'après les
communautés qu'elle porte **dans sa table**, **avant** la route-map de sortie. Une communauté
ajoutée par la route-map de sortie est donc **transmise au pair** et c'est **lui** qui l'appliquera.
C'est l'usage classique de `no-export` en ingénierie de trafic : un AS annonce son bloc à tous et,
à un seul fournisseur, des préfixes plus spécifiques marqués `no-export` ; le fournisseur les utilise
(la plus longue correspondance attire chez lui le trafic de ses clients vers ces préfixes) mais ne les
propage pas : le reste de l'Internet ne voit que le bloc.

### @@sec:communities-frr@@ Avec FRR

```
ip prefix-list TE seq 5 permit 198.51.100.0/24
route-map TO-ISP permit 10
 match ip address prefix-list TE
 set community no-export additive        ! additive : ajoutée aux communautés déjà présentes
exit
route-map TO-ISP permit 20
exit
bgp community-list standard NOEXP seq 5 permit no-export
route-map X permit 10
 match community NOEXP
```

- Sans `additive`, `set community` **remplace** toutes les communautés de la route.
- FRR envoie les communautés à ses pairs par défaut (`neighbor X send-community`, visible avec
  `show running-config all`).
- `show bgp ipv4 unicast P` affiche la ligne `Community:` d'un chemin ; `show bgp ipv4 unicast
  community no-export` liste les routes qui portent une communauté. La vue d'ensemble `show bgp ipv4
  unicast` ne les montre pas.
- Il existe aussi les communautés **étendues** (RFC 4360, 64 bits : cibles de route des VPN, bande
  passante) et les **grandes** communautés (RFC 8092, `AS:valeur1:valeur2` sur 3 × 32 bits, pour les
  numéros d'AS de 32 bits).
""": """
Eine **Community** (RFC 1997) ist eine 32-Bit-Markierung, die an eine Route angehängt wird, geschrieben `AS:Wert`
(zwei 16-Bit-Zahlen; das AS ist dasjenige, das ihre Bedeutung festlegt). Eine Route kann mehrere davon
tragen. Communities bewirken von sich aus nichts: Erst die **Policies** der
Router (`match community`) geben ihnen eine Bedeutung. Übliche Verwendungen:

- **die Herkunft** einer Route **markieren** (Kunde, Peer, Provider, Standort), um sie an anderer Stelle zu filtern;
- **den eigenen Provider um etwas bitten**, der die Liste der Communities veröffentlicht, die er
  versteht: den AS_PATH in Richtung eines bestimmten Peers verlängern, die `local-preference` senken, in
  einer bestimmten Region nicht ankündigen…

### @@sec:well-known@@ Die Well-known Communities

Einige Werte des AS 65535 haben eine durch einen RFC festgelegte Bedeutung, die **von allen Routern ohne
Konfiguration** angewendet wird:

| Name (FRR) | Wert | Wirkung |
|-----------|--------|-------|
| `no-export` | 65535:65281 (0xFFFFFF01) | die Route nicht außerhalb des AS ankündigen (auch nicht außerhalb der Konföderation, Abschnitt @@ref:confed@@) |
| `no-advertise` | 65535:65282 | sie **keinem** Peer ankündigen, auch keinem internen |
| `local-AS` (NO_EXPORT_SUBCONFED) | 65535:65283 | sie nicht außerhalb des Mitglieds-AS einer Konföderation ankündigen |
| `blackhole` | 65535:666 | Bitte um Blackholing des Ziels (RFC 7999) |
| `graceful-shutdown` | 65535:0 | Link demnächst in Wartung (RFC 8326, Abschnitt @@ref:gshut@@) |

**Wo die Prüfung greift.** Ein Router entscheidet, ob er eine Route einem Peer ankündigt, anhand der
Communities, die sie **in seiner Tabelle** trägt, **vor** der ausgehenden Route-Map. Eine Community, die
von der ausgehenden Route-Map hinzugefügt wird, wird also **an den Peer weitergegeben**, und **er** ist es, der sie anwendet.
Das ist die klassische Verwendung von `no-export` im Traffic Engineering: Ein AS kündigt seinen Block allen an und
einem einzigen Provider zusätzlich spezifischere, mit `no-export` markierte Präfixe; der Provider verwendet sie
(der längste Präfix-Match lenkt den Verkehr seiner Kunden zu diesen Präfixen zu ihm), gibt sie aber nicht
weiter: Der Rest des Internets sieht nur den Block.

### @@sec:communities-frr@@ Mit FRR

```
ip prefix-list TE seq 5 permit 198.51.100.0/24
route-map TO-ISP permit 10
 match ip address prefix-list TE
 set community no-export additive        ! additive: zu den bereits vorhandenen Communities hinzugefügt
exit
route-map TO-ISP permit 20
exit
bgp community-list standard NOEXP seq 5 permit no-export
route-map X permit 10
 match community NOEXP
```

- Ohne `additive` **ersetzt** `set community` alle Communities der Route.
- FRR sendet die Communities standardmäßig an seine Peers (`neighbor X send-community`, sichtbar mit
  `show running-config all`).
- `show bgp ipv4 unicast P` zeigt die Zeile `Community:` eines Pfades; `show bgp ipv4 unicast
  community no-export` listet die Routen auf, die eine Community tragen. Die Übersicht `show bgp ipv4
  unicast` zeigt sie nicht.
- Es gibt außerdem die **erweiterten** Communities (RFC 4360, 64 Bit: Route Targets von VPNs, Link-Bandbreite)
  und die **Large** Communities (RFC 8092, `AS:Wert1:Wert2` mit 3 × 32 Bit, für
  32-Bit-AS-Nummern).
""",
    "Plusieurs chemins : l'ECMP": "Mehrere Pfade: ECMP",
    """
BGP choisit **un** meilleur chemin par préfixe (le processus de décision). Avec le **multichemin**,
il installe aussi dans la table de routage les autres chemins **équivalents** : le noyau répartit
alors le trafic entre plusieurs prochains sauts (**ECMP**, *Equal-Cost Multi-Path*).

Deux chemins sont équivalents quand ils sont à égalité jusqu'à la métrique IGP vers le prochain saut :
même `weight`, même `LOCAL_PREF`, même **longueur** d'AS_PATH, même `ORIGIN`, même `MED`, même type
(eBGP ou iBGP) — et, par défaut, **le même AS voisin** (le premier AS de l'AS_PATH).

- FRR active le multichemin **par défaut** (jusqu'à 64 chemins, `maximum-paths` n'apparaît dans la
  configuration que s'il est changé) : deux sessions parallèles avec le même fournisseur donnent deux
  prochains sauts sans rien configurer.
- `bgp bestpath as-path multipath-relax` (mode `router bgp`) lève la condition du même AS voisin : seule
  la longueur de l'AS_PATH compte. C'est ce qui permet de répartir entre **deux fournisseurs** (un
  service présent chez les deux, un réseau de diffusion de contenu…).
- `maximum-paths N` (address-family) limite le nombre de chemins eBGP installés, `maximum-paths ibgp N`
  celui des chemins iBGP.
- `show bgp ipv4 unicast` marque les chemins installés avec le meilleur par `=` (`multipath` dans le
  détail d'un préfixe) ; `ip route` montre une route à plusieurs `nexthop`.

### @@sec:hash@@ La répartition dans le noyau

Le noyau ne répartit pas paquet par paquet (les segments d'une connexion arriveraient dans le
désordre) mais **flux par flux** : il calcule un hachage d'en-têtes du paquet et en déduit le prochain
saut. `net.ipv4.fib_multipath_hash_policy` choisit les champs :

| valeur | champs | effet |
|--------|--------|-------|
| 0 (défaut) | adresses source et destination | tout le trafic entre deux machines suit le même chemin |
| 1 | adresses, protocole et **ports** | les connexions d'une même machine se répartissent |

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1                       # immédiat
echo net.ipv4.fib_multipath_hash_policy=1 > /etc/sysctl.d/90-ecmp.conf  # au démarrage
```
""": """
BGP wählt **einen** besten Pfad pro Präfix (der Entscheidungsprozess). Mit **Multipath**
installiert es auch die anderen **gleichwertigen** Pfade in der Routingtabelle: Der Kernel verteilt
dann den Verkehr auf mehrere Next Hops (**ECMP**, *Equal-Cost Multi-Path*).

Zwei Pfade sind gleichwertig, wenn sie bis einschließlich der IGP-Metrik zum Next Hop gleichauf liegen:
gleiches `weight`, gleiche `LOCAL_PREF`, gleiche AS_PATH-**Länge**, gleicher `ORIGIN`, gleicher `MED`, gleicher Typ
(eBGP oder iBGP) — und, standardmäßig, **dasselbe Nachbar-AS** (das erste AS des AS_PATH).

- FRR aktiviert Multipath **standardmäßig** (bis zu 64 Pfade, `maximum-paths` erscheint in der
  Konfiguration nur, wenn es geändert wird): Zwei parallele Sitzungen mit demselben Provider ergeben zwei
  Next Hops, ohne dass etwas konfiguriert werden muss.
- `bgp bestpath as-path multipath-relax` (Modus `router bgp`) hebt die Bedingung desselben Nachbar-AS auf: Nur
  die Länge des AS_PATH zählt. Das ermöglicht die Lastverteilung zwischen **zwei Providern** (ein
  Dienst, der bei beiden vorhanden ist, ein Content Delivery Network…).
- `maximum-paths N` (address-family) begrenzt die Anzahl der installierten eBGP-Pfade, `maximum-paths ibgp N`
  die der iBGP-Pfade.
- `show bgp ipv4 unicast` markiert die neben dem besten zusätzlich installierten Pfade mit `=` (`multipath` im
  Detail eines Präfixes); `ip route` zeigt eine Route mit mehreren `nexthop`.

### @@sec:hash@@ Die Verteilung im Kernel

Der Kernel verteilt nicht Paket für Paket (die Segmente einer Verbindung kämen in falscher
Reihenfolge an), sondern **Flow für Flow**: Er berechnet einen Hash über Header-Felder des Pakets und leitet daraus den Next
Hop ab. `net.ipv4.fib_multipath_hash_policy` wählt die Felder:

| Wert | Felder | Wirkung |
|--------|--------|-------|
| 0 (Standard) | Quell- und Zieladresse | der gesamte Verkehr zwischen zwei Maschinen folgt demselben Pfad |
| 1 | Adressen, Protokoll und **Ports** | die Verbindungen einer Maschine werden verteilt |

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1                       # sofort
echo net.ipv4.fib_multipath_hash_policy=1 > /etc/sysctl.d/90-ecmp.conf  # beim Booten
```
""",
    "Les confédérations": "Die Konföderationen",
    """
Les routeurs iBGP d'un AS doivent être maillés (n(n−1)/2 sessions) : une route apprise d'un pair iBGP
n'est pas réannoncée à un autre. Deux solutions existent : le **réflecteur de routes** et la
**confédération** (RFC 5065), qui découpe l'AS en plusieurs **AS membres** (des numéros privés).

- Chaque AS membre est maillé en interne ; entre AS membres, les sessions sont des sessions
  **eBGP de confédération**.
- Vu de l'extérieur, la confédération est **un seul AS**, son **identifiant** : les voisins externes
  déclarent `remote-as IDENTIFIANT`.
- À l'intérieur, l'AS_PATH garde la trace des AS membres traversés dans un segment à part,
  `AS_CONFED_SEQUENCE`, affiché **entre parenthèses** (`(65102) 64500`) ; il ne compte pas dans la
  longueur de l'AS_PATH et sert à détecter les boucles entre membres. Il est **retiré** à la sortie :
  l'extérieur ne voit que l'identifiant.
- Sur une session eBGP de confédération, les attributs se comportent **comme en iBGP** : le
  `NEXT_HOP`, la `LOCAL_PREF` et le `MED` sont **conservés**. L'IGP doit donc couvrir toute la
  confédération (ou `next-hop-self` aux bords).
- `no-export` garde une route dans la confédération entière ; `local-AS` (NO_EXPORT_SUBCONFED) la
  garde dans son AS membre.

```
router bgp 65101                                ! le numéro de l'AS membre
 bgp confederation identifier 64512             ! l'AS vu de l'extérieur
 bgp confederation peers 65102                  ! les autres AS membres (voisins de confédération)
 neighbor 10.0.0.2 remote-as 65101              ! iBGP dans l'AS membre
 neighbor 10.0.0.2 update-source lo
 neighbor 10.1.0.2 remote-as 65102              ! eBGP de confédération
 neighbor 192.0.2.1 remote-as 64500             ! eBGP externe
```

`show bgp neighbors` indique le type de chaque session (`confed-external` dans le détail d'un chemin) ;
`show bgp ipv4 unicast P` montre l'AS_PATH avec ses parenthèses.
""": """
Die iBGP-Router eines AS müssen vollständig vermascht sein (n(n−1)/2 Sitzungen): Eine von einem iBGP-Peer gelernte Route
wird nicht an einen anderen weitergegeben. Es gibt zwei Lösungen: den **Route Reflector** und die
**Konföderation** (RFC 5065), die das AS in mehrere **Mitglieds-AS** (private Nummern) aufteilt.

- Jedes Mitglieds-AS ist intern vermascht; zwischen den Mitglieds-AS sind die Sitzungen
  **Konföderations-eBGP**-Sitzungen.
- Von außen gesehen ist die Konföderation **ein einziges AS**, ihre **Kennung** (Identifier): Die externen Nachbarn
  deklarieren `remote-as KENNUNG`.
- Im Inneren verfolgt der AS_PATH die durchlaufenen Mitglieds-AS in einem eigenen Segment,
  `AS_CONFED_SEQUENCE`, das **in Klammern** angezeigt wird (`(65102) 64500`); es zählt nicht zur
  Länge des AS_PATH und dient dazu, Schleifen zwischen Mitgliedern zu erkennen. Es wird beim Verlassen **entfernt**:
  Von außen ist nur die Kennung sichtbar.
- Auf einer Konföderations-eBGP-Sitzung verhalten sich die Attribute **wie bei iBGP**: Der
  `NEXT_HOP`, die `LOCAL_PREF` und der `MED` werden **beibehalten**. Das IGP muss daher die gesamte
  Konföderation abdecken (oder `next-hop-self` an den Rändern).
- `no-export` hält eine Route innerhalb der gesamten Konföderation; `local-AS` (NO_EXPORT_SUBCONFED) hält sie
  innerhalb ihres Mitglieds-AS.

```
router bgp 65101                                ! die Nummer des Mitglieds-AS
 bgp confederation identifier 64512             ! das AS, von außen gesehen
 bgp confederation peers 65102                  ! die anderen Mitglieds-AS (Konföderationsnachbarn)
 neighbor 10.0.0.2 remote-as 65101              ! iBGP im Mitglieds-AS
 neighbor 10.0.0.2 update-source lo
 neighbor 10.1.0.2 remote-as 65102              ! Konföderations-eBGP
 neighbor 192.0.2.1 remote-as 64500             ! externes eBGP
```

`show bgp neighbors` gibt den Typ jeder Sitzung an (`confed-external` im Detail eines Pfades);
`show bgp ipv4 unicast P` zeigt den AS_PATH mit seinen Klammern.
""",
    "Amortir les oscillations": "Route-Flapping dämpfen",
    """
Une route qui oscille (*flap* : annoncée, retirée, annoncée…) fait recalculer et réannoncer chaque
routeur de l'Internet à chaque changement. L'**amortissement** (*route flap dampening*, RFC 2439)
pénalise ces routes :

- chaque **retrait** ajoute **1000** à la pénalité de la route (une modification de ses attributs,
  500) ; la pénalité **décroît exponentiellement** : elle est divisée par deux à chaque **demi-vie**
  (*half-life*) ;
- quand elle dépasse le seuil de **suppression**, la route est **supprimée** : gardée dans la table
  (`d` : *damped*) mais ni choisie ni annoncée, même si elle est à nouveau présente ;
- elle est réutilisée quand la pénalité redescend sous le seuil de **réutilisation**, et au plus tard
  au bout de la **durée maximale de suppression**.

| paramètre (FRR) | défaut |
|-----------------|--------|
| demi-vie | 15 min |
| seuil de réutilisation | 750 |
| seuil de suppression | 2000 |
| durée maximale de suppression | 60 min |

```
router bgp 64512
 address-family ipv4 unicast
  bgp dampening 10 800 2500 40         ! demi-vie, réutilisation, suppression, durée maximale
```

- FRR n'amortit que les routes reçues en **eBGP** ; une configuration aux valeurs par défaut s'affiche
  `bgp dampening` sans paramètres.
- `show bgp ipv4 unicast dampening parameters`, `… dampening dampened-paths` (les routes supprimées et
  l'heure de leur réutilisation), `… dampening flap-statistics` (le nombre d'oscillations) ; le détail
  d'un préfixe donne sa pénalité.
- L'amortissement est **déconseillé aujourd'hui** sous sa forme d'origine : un seul événement
  (une panne de lien) produit plusieurs mises à jour successives pendant que BGP explore les chemins
  de rechange, et une route stable mais malchanceuse se retrouve supprimée longtemps. La RFC 7196
  recommande, si on l'utilise, un seuil de suppression bien plus haut (6000).
""": """
Eine Route, die flappt (*flap*: angekündigt, zurückgezogen, angekündigt…), lässt jeden Router des Internets
bei jeder Änderung neu rechnen und neu ankündigen. **Dampening** (*route flap dampening*, RFC 2439)
bestraft diese Routen:

- jedes **Zurückziehen** addiert **1000** zum Strafwert (Penalty) der Route (eine Änderung ihrer Attribute:
  500); der Strafwert **nimmt exponentiell ab**: Er halbiert sich nach jeder **Halbwertszeit**
  (*half-life*);
- wenn er die **Unterdrückungsschwelle** überschreitet, wird die Route **unterdrückt**: in der Tabelle behalten
  (`d`: *damped*), aber weder ausgewählt noch angekündigt, selbst wenn sie wieder vorhanden ist;
- sie wird wiederverwendet, wenn der Strafwert unter die **Wiederverwendungsschwelle** zurückfällt, spätestens
  aber nach Ablauf der **maximalen Unterdrückungsdauer**.

| Parameter (FRR) | Standard |
|-----------------|--------|
| Halbwertszeit | 15 min |
| Wiederverwendungsschwelle | 750 |
| Unterdrückungsschwelle | 2000 |
| maximale Unterdrückungsdauer | 60 min |

```
router bgp 64512
 address-family ipv4 unicast
  bgp dampening 10 800 2500 40         ! Halbwertszeit, Wiederverwendung, Unterdrückung, maximale Dauer
```

- FRR dämpft nur die über **eBGP** empfangenen Routen; eine Konfiguration mit den Standardwerten wird
  als `bgp dampening` ohne Parameter angezeigt.
- `show bgp ipv4 unicast dampening parameters`, `… dampening dampened-paths` (die unterdrückten Routen und
  der Zeitpunkt ihrer Wiederverwendung), `… dampening flap-statistics` (die Anzahl der Flaps); das Detail
  eines Präfixes zeigt seinen Strafwert.
- Dampening wird in seiner ursprünglichen Form **heute nicht mehr empfohlen**: Ein einziges Ereignis
  (ein Link-Ausfall) erzeugt mehrere aufeinanderfolgende Updates, während BGP die Ersatzpfade
  durchsucht, und eine stabile, aber unglückliche Route wird lange unterdrückt. RFC 7196
  empfiehlt, wenn man es verwendet, eine deutlich höhere Unterdrückungsschwelle (6000).
""",
    "Une maintenance sans coupure : graceful shutdown": "Wartung ohne Unterbrechung: Graceful Shutdown",
    """
Couper une session BGP pour une maintenance (`neighbor X shutdown`) retire brutalement ses routes :
le temps que les autres routeurs choisissent un autre chemin, du trafic est perdu. La communauté
**GRACEFUL_SHUTDOWN** (65535:0, RFC 8326) permet de **vider** le lien d'abord, sans le couper : les
routes qui passent par lui reçoivent une `LOCAL_PREF` de **0**, les chemins de secours deviennent les
meilleurs, et la session peut ensuite être coupée sans perte.

- Le routeur qui part en maintenance marque les routes qu'il **annonce** sur ce lien avec la
  communauté ; le voisin, qui l'applique (FRR le fait de lui-même), leur donne une `LOCAL_PREF` de 0 :
  le trafic **entrant** se déplace.
- Il baisse lui-même la préférence des routes qu'il **reçoit** sur ce lien : le trafic **sortant** se
  déplace.

Avec FRR, `bgp graceful-shutdown` (mode `router bgp`) le fait pour **toutes** les sessions eBGP du
routeur (dans les deux sens). `neighbor X graceful-shutdown` ne vise qu'une session, mais n'agit que
sur les routes **reçues** de X (communauté et `LOCAL_PREF` 0) : pour le trafic entrant, on ajoute la
communauté aux routes annoncées à X par une route-map de sortie (`set community graceful-shutdown
additive`).
""": """
Eine BGP-Sitzung für eine Wartung abzuschalten (`neighbor X shutdown`) zieht ihre Routen schlagartig zurück:
Bis die anderen Router einen anderen Pfad gewählt haben, geht Verkehr verloren. Die Community
**GRACEFUL_SHUTDOWN** (65535:0, RFC 8326) ermöglicht es, den Link zuerst zu **leeren**, ohne ihn abzuschalten: Die
Routen, die über ihn laufen, erhalten eine `LOCAL_PREF` von **0**, die Backup-Pfade werden zu den
besten, und die Sitzung kann anschließend ohne Verlust abgeschaltet werden.

- Der Router, der in Wartung geht, markiert die Routen, die er auf diesem Link **ankündigt**, mit der
  Community; der Nachbar, der sie anwendet (FRR tut das von sich aus), gibt ihnen eine `LOCAL_PREF` von 0:
  Der **eingehende** Verkehr verlagert sich.
- Er senkt selbst die Präferenz der Routen, die er auf diesem Link **empfängt**: Der **ausgehende** Verkehr
  verlagert sich.

Mit FRR erledigt `bgp graceful-shutdown` (Modus `router bgp`) das für **alle** eBGP-Sitzungen des
Routers (in beide Richtungen). `neighbor X graceful-shutdown` betrifft nur eine Sitzung, wirkt aber nur
auf die von X **empfangenen** Routen (Community und `LOCAL_PREF` 0): Für den eingehenden Verkehr fügt man die
Community den an X angekündigten Routen mit einer ausgehenden Route-Map hinzu (`set community graceful-shutdown
additive`).
""",
    "FRR et vtysh": "FRR und vtysh",
    """
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer). Rappels
utiles :

- une session **eBGP** ne s'ouvre aux routes qu'avec une politique en entrée et en sortie (RFC 8212 :
  mention `(Policy)` dans `show bgp summary`) ou `no bgp ebgp-requires-policy` ;
- `network P` n'annonce `P` que si une route identique existe dans la table de routage ;
- entre loopbacks : `neighbor X update-source lo` ; `neighbor X next-hop-self` en iBGP.

```
show bgp ipv4 unicast summary              # sessions, état, préfixes reçus
show bgp ipv4 unicast                      # table BGP : meilleur chemin (>), multichemin (=), supprimé (d)
show bgp ipv4 unicast P                    # détail : AS_PATH, communautés, local-pref, multipath
show bgp neighbors A.B.C.D                 # détail d'une session
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast community no-export
show bgp ipv4 unicast dampening dampened-paths | flap-statistics | parameters
clear bgp A.B.C.D [soft in|soft out]
show ip ospf neighbor                      # l'IGP de la confédération
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *Communities*,
*Multipath*, *Confederation*, *Route Flap Dampening*, *Graceful Shutdown*).
""": """
Auf den Routern läuft **FRRouting**; man konfiguriert sie mit `vtysh` (`configure terminal`,
`write` zum Speichern in `/etc/frr/frr.conf`, `no` vor einer Zeile, um sie zu löschen). Nützliche
Erinnerungen:

- eine **eBGP**-Sitzung tauscht nur mit einer eingehenden und einer ausgehenden Policy Routen aus (RFC 8212:
  Vermerk `(Policy)` in `show bgp summary`) oder mit `no bgp ebgp-requires-policy`;
- `network P` kündigt `P` nur an, wenn eine identische Route in der Routingtabelle existiert;
- zwischen Loopbacks: `neighbor X update-source lo`; `neighbor X next-hop-self` bei iBGP.

```
show bgp ipv4 unicast summary              # Sitzungen, Zustand, empfangene Präfixe
show bgp ipv4 unicast                      # BGP-Tabelle: bester Pfad (>), Multipath (=), unterdrückt (d)
show bgp ipv4 unicast P                    # Detail: AS_PATH, Communities, local-pref, multipath
show bgp neighbors A.B.C.D                 # Detail einer Sitzung
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast community no-export
show bgp ipv4 unicast dampening dampened-paths | flap-statistics | parameters
clear bgp A.B.C.D [soft in|soft out]
show ip ospf neighbor                      # das IGP der Konföderation
```

Dokumentation: [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (Abschnitte *Communities*,
*Multipath*, *Confederation*, *Route Flap Dampening*, *Graceful Shutdown*).
""",
    "Diagnostic": "Fehlersuche",
    """
- `ip route` : les routes BGP portent `proto bgp`, une route ECMP a plusieurs `nexthop` ;
- `ip -s link show ethX` : les compteurs de paquets d'une interface (la répartition des flux) ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP ; `/var/log/frr/frr.log` : le journal.

| symptôme | causes à vérifier |
|----------|-------------------|
| un préfixe marqué `no-export` est quand même propagé | communauté perdue (`set community` sans `additive` ailleurs), route-map pas appliquée (`clear bgp X soft out`) |
| un seul prochain saut malgré deux fournisseurs | AS voisins différents sans `multipath-relax`, AS_PATH de longueurs différentes |
| tout le trafic d'une machine sur le même lien | hachage sur les seules adresses (`fib_multipath_hash_policy`) |
| session de confédération en `Active` / `Idle` | AS membre ou identifiant différent, `confederation peers` oublié, pas de route vers la loopback du pair |
| AS membres visibles hors de la confédération | le routeur de bord n'est pas configuré en confédération |
| route marquée `d` | amortissement : attendre la réutilisation ou `clear bgp ipv4 unicast dampening` |
""": """
- `ip route`: Die BGP-Routen tragen `proto bgp`, eine ECMP-Route hat mehrere `nexthop`;
- `ip -s link show ethX`: die Paketzähler eines Interfaces (wie die Flows verteilt werden);
- `tcpdump -nvi ethX tcp port 179`: die BGP-Nachrichten; `/var/log/frr/frr.log`: das Log.

| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| ein mit `no-export` markiertes Präfix wird trotzdem weitergegeben | Community verloren (`set community` ohne `additive` an anderer Stelle), Route-Map nicht angewendet (`clear bgp X soft out`) |
| nur ein Next Hop trotz zweier Provider | unterschiedliche Nachbar-AS ohne `multipath-relax`, AS_PATHs unterschiedlicher Länge |
| der gesamte Verkehr einer Maschine auf demselben Link | Hash nur über die Adressen (`fib_multipath_hash_policy`) |
| Konföderationssitzung in `Active` / `Idle` | anderes Mitglieds-AS oder andere Kennung, `confederation peers` vergessen, keine Route zur Loopback des Peers |
| Mitglieds-AS außerhalb der Konföderation sichtbar | der Rand-Router ist nicht als Teil der Konföderation konfiguriert |
| Route mit `d` markiert | Dampening: auf die Wiederverwendung warten oder `clear bgp ipv4 unicast dampening` |
""",
    "Partie 1 : solution (communautés)": "Teil 1: Lösung (Communities)",
    "Partie 2 : solution (multichemin)": "Teil 2: Lösung (Multipath)",
    "Partie 3 : solution (confédération)": "Teil 3: Lösung (Konföderation)",
    "Partie 4 : solution (amortissement)": "Teil 4: Lösung (Dampening)",
    "Bonus : solution (graceful shutdown)": "Bonus: Lösung (Graceful Shutdown)",
    "1 — communautés bien connues": "1 — Well-known Communities",
    "`ne_r1` ; `ne_isp`, `ne_far`, `ne_cust` sans terminal": "`ne_r1`; `ne_isp`, `ne_far`, `ne_cust` ohne Terminal",
    "2 — multichemin": "2 — Multipath",
    "`mp_r1`, l'hôte `mp_h1` ; `mp_isp1`, `mp_isp2` sans terminal": "`mp_r1`, der Host `mp_h1`; `mp_isp1`, `mp_isp2` ohne Terminal",
    "3 — confédération": "3 — Konföderation",
    "`cf_r1`, `cf_r2` (à configurer), `cf_r3`, `cf_r4` (déjà configurés) ; `cf_ext1`, `cf_ext2` sans terminal": "`cf_r1`, `cf_r2` (zu konfigurieren), `cf_r3`, `cf_r4` (bereits konfiguriert); `cf_ext1`, `cf_ext2` ohne Terminal",
    "4 — amortissement": "4 — Dampening",
    "`dmp_r1` ; `dmp_isp`, `dmp_cust` sans terminal": "`dmp_r1`; `dmp_isp`, `dmp_cust` ohne Terminal",
    "bonus — graceful shutdown": "Bonus — Graceful Shutdown",
    "`gs_r1` ; `gs_isp1`, `gs_isp2` sans terminal": "`gs_r1`; `gs_isp1`, `gs_isp2` ohne Terminal",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente les communautés (dont les communautés bien connues),
le multichemin, les confédérations, l'amortissement des oscillations et le *graceful shutdown*, leur
configuration avec FRR et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site, et les
  quatre routeurs `cf_r*` (l'AS {our_as} y est une confédération). Les autres routeurs appartiennent à
  d'autres opérateurs : vous n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` (et `ospfd` dans la confédération) :
  configurez-les avec `vtysh`. Les sessions BGP de vos routeurs existent déjà, avec leurs politiques
  (route-map `ALL`), sauf sur `cf_r1` et `cf_r2`.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `ne_isp-eth1` désigne l'adresse de l'interface `eth1` de
  `ne_isp`, `cf_r2-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP sont pris
dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in|out`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
configuration), les tables de routage, et lance des `ping` et une série de flux depuis `mp_h1`.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt die Communities (einschließlich der Well-known Communities),
Multipath, die Konföderationen, das Dämpfen von Route-Flapping und *Graceful Shutdown* vor, ihre
Konfiguration mit FRR und die Befehle zur Fehlersuche.

**Das Netz.** Es besteht aus **fünf unabhängigen Standorten**, einem pro Teil. Jeder Standort hat seine eigene Farbe
auf dem Schema:

| Teil | Standort | Maschinen |
|--------|------|----------|
{site_rows}

- Sie sind der Betreiber des **AS {our_as}**: Seine Router sind die `*_r1` jedes Standorts sowie die
  vier Router `cf_r*` (das AS {our_as} ist dort eine Konföderation). Die übrigen Router gehören
  anderen Betreibern: Auf ihnen haben Sie kein Terminal.
- Auf den Routern läuft **FRRouting** (FRR) mit `bgpd` (und `ospfd` in der Konföderation):
  Konfigurieren Sie sie mit `vtysh`. Die BGP-Sitzungen Ihrer Router bestehen bereits, mit ihren Policies
  (Route-Map `ALL`), außer auf `cf_r1` und `cf_r2`.
- Alle Adressen sind eingerichtet, einschließlich der Loopback-Interfaces (`lo`). Die Dateien
  `/etc/hosts` enthalten die Namen: `ne_isp-eth1` bezeichnet die Adresse des Interfaces `eth1` von
  `ne_isp`, `cf_r2-lo` die Loopback-Adresse von `cf_r2`.

**Die AS der anderen Betreiber.**

| Router | AS |
|---------|----|
{as_rows}

**Adressplan.** Die Links zwischen Routern sind /30-Netze. Die in BGP angekündigten Präfixe stammen
aus `{pub}`.

| Netz | Präfix | Interfaces |
|--------|---------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener Teil
  bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die Konfiguration von FRR (`write` in `vtysh`).
- Eine geänderte Route-Map wird nach einigen Sekunden wirksam; `clear bgp A.B.C.D soft in|out`
  wendet sie sofort erneut an.

**Bewertung.** Jede Bewertung liest Ihre Antworten, den BGP-Zustand auf den Routern (Sitzungen, Tabellen,
Konfiguration), die Routingtabellen, und startet `ping`-Befehle sowie eine Reihe von Flows von `mp_h1` aus.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_ne`, `solve_mp`, `solve_cf`, `solve_dmp` et `solve_gs` (onglet *Appliquer
une configuration*) appliquent la solution d'une seule partie et remplissent ses formulaires. L'état
`final` les applique toutes et attend {wait} s (la suppression du préfixe instable) puis remplit tous
les formulaires : une évaluation lancée dès son retour donne tous les points, bonus compris.

`dmp_cust` retire et réannonce son préfixe instable toutes les {half} s (`{script}`, lancé par l'état
initial ; il ne survit pas au redémarrage de la machine).
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser
Instanz. Die Zustände `solve_ne`, `solve_mp`, `solve_cf`, `solve_dmp` und `solve_gs` (Reiter *Konfiguration
anwenden*) wenden die Lösung eines einzelnen Teils an und füllen seine Formulare aus. Der Zustand
`final` wendet sie alle an und wartet {wait} s (die Unterdrückung des instabilen Präfixes), dann füllt er alle
Formulare aus: Eine direkt nach seiner Rückkehr gestartete Bewertung ergibt alle Punkte, Bonus inbegriffen.

`dmp_cust` zieht sein instabiles Präfix alle {half} s zurück und kündigt es erneut an (`{script}`, gestartet vom
Anfangszustand; es übersteht keinen Neustart der Maschine).
""",
    "Partie 1 — communautés bien connues (site ne)": "Teil 1 — Well-known Communities (Standort ne)",
    "Communautés bien connues": "Well-known Communities",
    """
`ne_r1` a un fournisseur, `ne_isp` (AS {asi}), qui a lui-même pour pair `ne_far` (AS {asf}, « le
reste de l'Internet »), et un client, `ne_cust` (AS {asc}). Il annonce votre bloc `{own}`.

`ne_cust` annonce trois préfixes : `{c1}` sans communauté, `{c2}` marqué **`no-export`** et `{c3}`
marqué **`no-advertise`** (sections @@ref:communities@@ et @@ref:well-known@@).

1. **Observation.** Sur `ne_r1`, quels préfixes de `ne_cust` reçoit-on, avec quelles communautés
   (`show bgp ipv4 unicast P`) ? Lesquels annonce-t-il à `ne_isp` (`show bgp ipv4 unicast neighbors
   {isp} advertised-routes`) ? Pourquoi ?
2. **Ingénierie de trafic.** Annoncez à `ne_isp` (et seulement à lui) les deux /24 `{te1}` et `{te2}`
   de votre bloc, marqués **`no-export`** : `ne_isp` doit les recevoir, `ne_far` ne voir que `{own}`.
   Les routes statiques vers `blackhole` de ces deux /24 existent déjà.
3. **Demande du client.** `ne_cust` veut que `{c1}` ne soit pas propagé au-delà de votre fournisseur :
   marquez-le **`no-export`** vers `ne_isp`.
4. Vérifiez chez `ne_isp` (`advertised-routes`) et chez `ne_far` (`ping {far_addr}` depuis `ne_r1`
   passe toujours).
""": """
`ne_r1` hat einen Provider, `ne_isp` (AS {asi}), der selbst `ne_far` als Peer hat (AS {asf}, „der
Rest des Internets“), und einen Kunden, `ne_cust` (AS {asc}). Er kündigt Ihren Block `{own}` an.

`ne_cust` kündigt drei Präfixe an: `{c1}` ohne Community, `{c2}` markiert mit **`no-export`** und `{c3}`
markiert mit **`no-advertise`** (Abschnitte @@ref:communities@@ und @@ref:well-known@@).

1. **Beobachtung.** Welche Präfixe von `ne_cust` empfängt man auf `ne_r1`, mit welchen Communities
   (`show bgp ipv4 unicast P`)? Welche davon kündigt er `ne_isp` an (`show bgp ipv4 unicast neighbors
   {isp} advertised-routes`)? Warum?
2. **Traffic Engineering.** Kündigen Sie `ne_isp` (und nur ihm) die beiden /24 `{te1}` und `{te2}`
   Ihres Blocks an, markiert mit **`no-export`**: `ne_isp` muss sie empfangen, `ne_far` darf nur `{own}` sehen.
   Die statischen Routen nach `blackhole` dieser beiden /24 existieren bereits.
3. **Wunsch des Kunden.** `ne_cust` möchte, dass `{c1}` nicht über Ihren Provider hinaus weitergegeben wird:
   Markieren Sie es in Richtung `ne_isp` mit **`no-export`**.
4. Prüfen Sie bei `ne_isp` (`advertised-routes`) und bei `ne_far` (`ping {far_addr}` von `ne_r1` aus
   funktioniert weiterhin).
""",
    """
**Indice 1.** La liste de préfixes, la route-map de sortie et `set community` ont leur modèle dans la
section @@ref:communities-frr@@ ; pourquoi une communauté ajoutée en sortie n'empêche pas l'annonce à ce
pair est dans la section @@ref:well-known@@ (« Où s'applique la vérification »).
""": """
**Hinweis 1.** Für die Prefix-List, die ausgehende Route-Map und `set community` steht ein Muster in
Abschnitt @@ref:communities-frr@@; warum eine ausgehend hinzugefügte Community die Ankündigung an diesen
Peer nicht verhindert, steht in Abschnitt @@ref:well-known@@ (der Absatz darüber, wo die Prüfung
stattfindet).
""",
    """
**Indice 2.**

- Une route statique n'est pas annoncée d'elle-même : chaque /24 a besoin de sa ligne `network`.
- Une route-map se termine par un refus implicite. Si `{own}` a disparu de `advertised-routes`, il
  manque une dernière séquence `permit` sans `match`.
- `advertised-routes` seul ne montre pas les communautés : ajoutez `detail` à la fin de la commande et
  cherchez la ligne `Community:`.
- Une fois dans la table BGP, les deux /24 partent aussi vers `ne_cust`, dont la route-map de sortie
  `ALL` laisse tout passer : une autre route-map de sortie les arrête.
""": """
**Hinweis 2.**

- Eine statische Route wird nicht von selbst angekündigt: Jedes /24 braucht seine eigene
  `network`-Zeile.
- Eine Route-Map endet mit einer impliziten Ablehnung. Ist `{own}` aus `advertised-routes` verschwunden,
  fehlt eine letzte `permit`-Sequenz ohne `match`.
- `advertised-routes` allein zeigt die Communities nicht: Hängen Sie `detail` an das Ende des Befehls an
  und suchen Sie die Zeile `Community:`.
- Sobald die beiden /24 in der BGP-Tabelle stehen, gehen sie auch an `ne_cust`, dessen ausgehende
  Route-Map `ALL` alles durchlässt: Eine andere ausgehende Route-Map hält sie auf.
""",
    """
**Indice 3.** Sur `ne_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

De même, pour ne pas annoncer les deux /24 à `ne_cust` :

```
route-map TO-CUST deny 10
match ip address prefix-list TE
exit
route-map TO-CUST permit 20
exit
router bgp {our_as}
address-family ipv4 unicast
neighbor {cust} route-map TO-CUST out
exit-address-family
exit
```

Puis relisez ce qui part vers `ne_isp`, communautés comprises :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes detail"
```
""": """
**Hinweis 3.** Auf `ne_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Ebenso, um die beiden /24 nicht an `ne_cust` anzukündigen:

```
route-map TO-CUST deny 10
match ip address prefix-list TE
exit
route-map TO-CUST permit 20
exit
router bgp {our_as}
address-family ipv4 unicast
neighbor {cust} route-map TO-CUST out
exit-address-family
exit
```

Lesen Sie dann erneut, was an `ne_isp` geht, einschließlich der Communities:

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes detail"
```
""",
    """
**Solution.**

{solution}

La route-map de sortie ajoute la communauté **après** la vérification des communautés bien connues
par `ne_r1` : les routes partent chez `ne_isp`, qui les garde pour lui. `{c2}` (`no-export` posé par
le client) n'est pas annoncé à `ne_isp` (session eBGP) ; `{c3}` (`no-advertise`) n'arrive même pas
chez `ne_r1` : `ne_cust` ne l'annonce à personne.

Évaluation : `ne_te_isp` (3 : les deux /24 chez `ne_isp` avec `no-export`), `ne_te_far` (3 : `ne_far`
a `{own}` mais aucun des /24), `ne_c1_isp` (2 : `{c1}` chez `ne_isp` avec `no-export`), `ne_c1_far`
(2 : absent de `ne_far`), `ne_reach` (2 : `ne_far` joint `{te_addr}`).
""": """
**Lösung.**

{solution}

Die ausgehende Route-Map fügt die Community **nach** der Prüfung der Well-known Communities
durch `ne_r1` hinzu: Die Routen gehen zu `ne_isp`, der sie für sich behält. `{c2}` (`no-export`, vom
Kunden gesetzt) wird `ne_isp` nicht angekündigt (eBGP-Sitzung); `{c3}` (`no-advertise`) kommt nicht einmal
bei `ne_r1` an: `ne_cust` kündigt es niemandem an.

Bewertung: `ne_te_isp` (3: die beiden /24 bei `ne_isp` mit `no-export`), `ne_te_far` (3: `ne_far`
hat `{own}`, aber keines der /24), `ne_c1_isp` (2: `{c1}` bei `ne_isp` mit `no-export`), `ne_c1_far`
(2: fehlt bei `ne_far`), `ne_reach` (2: `ne_far` erreicht `{te_addr}`).
""",
    "Observations sur le site ne": "Beobachtungen zu Standort ne",
    """
- communauté de `{c2}` vue par `ne_r1` : @@{{c2:[a-zA-Z0-9:-]+}}@@
- au départ, nombre de préfixes de `ne_cust` que `ne_r1` annonce à `ne_isp` : @@{{count:[0-9]+}}@@
- valeur de `no-export` (forme `AS:valeur`) : @@{{value:[0-9:]+}}@@
- `{c3}` :
  @@{{c3:>n'arrive jamais chez ne_r1>>>never|arrive chez ne_r1 qui ne le réannonce pas>>>stops|arrive chez ne_isp qui ne le réannonce pas>>>isp|est propagé partout>>>everywhere}}@@
""": """
- Community von `{c2}`, wie sie `ne_r1` sieht: @@{{c2:[a-zA-Z0-9:-]+}}@@
- zu Beginn: Anzahl der Präfixe von `ne_cust`, die `ne_r1` an `ne_isp` ankündigt: @@{{count:[0-9]+}}@@
- Wert von `no-export` (Form `AS:Wert`): @@{{value:[0-9:]+}}@@
- `{c3}`:
  @@{{c3:>erreicht ne_r1 nie>>>never|erreicht ne_r1, der es nicht weiter ankündigt>>>stops|erreicht ne_isp, der es nicht weiter ankündigt>>>isp|wird überall weitergegeben>>>everywhere}}@@
""",
    """
**Indice 1.** La communauté de `{c2}` est celle que son propriétaire lui a donnée : la question
précédente la nomme. Les préfixes annoncés à `ne_isp` se comptent sur `ne_r1` avec
`show bgp ipv4 unicast neighbors {isp} advertised-routes`. La valeur et l'effet de chaque nom sont dans
le tableau de la section @@ref:well-known@@.
""": """
**Hinweis 1.** Die Community von `{c2}` ist die, die sein Besitzer ihm gegeben hat: Die vorige Frage
nennt sie. Die an `ne_isp` angekündigten Präfixe zählt man auf `ne_r1` mit
`show bgp ipv4 unicast neighbors {isp} advertised-routes`. Wert und Wirkung jedes Namens stehen in der
Tabelle von Abschnitt @@ref:well-known@@.
""",
    """
**Indice 2.**

- Dans `advertised-routes`, les préfixes de `ne_cust` sont ceux dont la colonne `Path` contient l'AS
  {asc} : ne comptez ni votre bloc, ni les préfixes de `ne_isp` et de `ne_far`.
- `% Network not in table` veut dire que le préfixe n'est pas dans la table du routeur : il ne l'a pas
  reçu, ou il l'a refusé à l'entrée. La route-map d'entrée `ALL` de `ne_r1` ne refuse rien.
- Un routeur applique l'effet d'une communauté aux routes de **sa** table : commencez le raisonnement
  par le routeur qui l'a posée.
""": """
**Hinweis 2.**

- In `advertised-routes` sind die Präfixe von `ne_cust` diejenigen, deren Spalte `Path` das AS {asc}
  enthält: Zählen Sie weder Ihren Block noch die Präfixe von `ne_isp` und `ne_far` mit.
- `% Network not in table` bedeutet, dass das Präfix nicht in der Tabelle des Routers steht: Er hat es
  nicht empfangen oder es eingehend abgelehnt. Die eingehende Route-Map `ALL` von `ne_r1` lehnt nichts
  ab.
- Ein Router wendet die Wirkung einer Community auf die Routen **seiner eigenen** Tabelle an: Beginnen
  Sie die Überlegung bei dem Router, der sie gesetzt hat.
""",
    """
**Indice 3.** Sur `ne_r1` :

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
vtysh -c "show bgp ipv4 unicast {c3}"
```

Dans la première sortie, comptez les lignes dont la colonne `Path` contient {asc}. La seconde dit si
`{c3}` est arrivé dans la table de `ne_r1`. Pour la valeur, prenez la deuxième colonne du tableau de la
section @@ref:well-known@@, sans ce qui est entre parenthèses.
""": """
**Hinweis 3.** Auf `ne_r1`:

```
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
vtysh -c "show bgp ipv4 unicast {c3}"
```

Zählen Sie in der ersten Ausgabe die Zeilen, deren Spalte `Path` {asc} enthält. Die zweite sagt, ob
`{c3}` in der Tabelle von `ne_r1` angekommen ist. Für den Wert nehmen Sie die zweite Spalte der Tabelle
von Abschnitt @@ref:well-known@@, ohne das, was in Klammern steht.
""",
    """
**Solution.** **no-export** ; **1** (`{c1}` seulement) ; **{value}** (0xFFFFFF01) ; `{c3}`
**n'arrive jamais chez `ne_r1`** (`no-advertise` : `ne_cust` ne l'annonce à aucun pair).

Évaluation : `ne_q_c2`, `ne_q_count`, `ne_q_value` (1 chacun) et, pour l'enseignant seulement,
`ne_q_c3` (1).
""": """
**Lösung.** **no-export**; **1** (nur `{c1}`); **{value}** (0xFFFFFF01); `{c3}`
**erreicht `ne_r1` nie** (`no-advertise`: `ne_cust` kündigt es keinem Peer an).

Bewertung: `ne_q_c2`, `ne_q_count`, `ne_q_value` (je 1) und, nur für die Lehrkraft,
`ne_q_c3` (1).
""",
    "les /24 annoncés au fournisseur avec no-export": "die /24, die dem Provider mit no-export angekündigt werden",
    "au-delà du fournisseur, seul le bloc est visible": "jenseits des Providers ist nur der Block sichtbar",
    "préfixe du client marqué no-export vers le fournisseur": "Präfix des Kunden in Richtung Provider mit no-export markiert",
    "préfixe du client non propagé au-delà": "Präfix des Kunden nicht darüber hinaus weitergegeben",
    "le reste de l'Internet joint toujours le bloc": "der Rest des Internets erreicht den Block weiterhin",
    "communauté posée par le client": "vom Kunden gesetzte Community",
    "préfixes du client annoncés au fournisseur": "dem Provider angekündigte Präfixe des Kunden",
    "valeur de no-export": "Wert von no-export",
    "effet de no-advertise": "Wirkung von no-advertise",
    "Partie 2 — multichemin (site mp)": "Teil 2 — Multipath (Standort mp)",
    "Répartir le trafic sur plusieurs chemins": "Den Verkehr auf mehrere Pfade verteilen",
    """
`mp_r1` a deux liens et deux sessions avec `mp_isp1` (AS {as1}), une session avec `mp_isp2`
(AS {as2}). `mp_isp1` annonce `{q}` ; un service présent chez les deux fournisseurs, `{p}`, est
annoncé par chacun avec un AS_PATH d'un seul AS. L'hôte `mp_h1` (`{h1}`) est derrière `mp_r1`.

1. **Observation.** Sur `mp_r1` : combien de prochains sauts pour `{q}` et pour `{p}` (`ip route`,
   `show bgp ipv4 unicast`, marque `=`) ? Pourquoi `mp_isp2` n'est-il pas utilisé pour `{p}` (section
   @@ref:multipath@@) ?
2. **Multichemin entre fournisseurs.** Faites installer par `mp_r1` les trois chemins de `{p}`.
3. **Répartition.** Depuis `mp_h1`, `python3 {flows} {p_addr} 60 40000` envoie un datagramme UDP depuis
   chacun de 60 ports source. Regardez les compteurs des interfaces de `mp_r1` (`ip -s link`) :
   comment se répartissent ces flux ? Faites en sorte qu'ils se répartissent sur les trois liens, de
   façon durable (section @@ref:hash@@).
""": """
`mp_r1` hat zwei Links und zwei Sitzungen mit `mp_isp1` (AS {as1}) sowie eine Sitzung mit `mp_isp2`
(AS {as2}). `mp_isp1` kündigt `{q}` an; ein Dienst, der bei beiden Providern vorhanden ist, `{p}`, wird
von jedem mit einem AS_PATH aus einem einzigen AS angekündigt. Der Host `mp_h1` (`{h1}`) befindet sich hinter `mp_r1`.

1. **Beobachtung.** Auf `mp_r1`: Wie viele Next Hops gibt es für `{q}` und für `{p}` (`ip route`,
   `show bgp ipv4 unicast`, Markierung `=`)? Warum wird `mp_isp2` für `{p}` nicht verwendet (Abschnitt
   @@ref:multipath@@)?
2. **Multipath zwischen Providern.** Sorgen Sie dafür, dass `mp_r1` die drei Pfade von `{p}` installiert.
3. **Verteilung.** Von `mp_h1` aus sendet `python3 {flows} {p_addr} 60 40000` ein UDP-Datagramm von
   jedem von 60 Quellports. Sehen Sie sich die Zähler der Interfaces von `mp_r1` an (`ip -s link`):
   Wie verteilen sich diese Flows? Sorgen Sie dafür, dass sie sich dauerhaft auf die drei Links verteilen
   (Abschnitt @@ref:hash@@).
""",
    """
**Indice 1.** Les conditions d'équivalence de deux chemins, et la commande qui en lève une, sont dans
la section @@ref:multipath@@. Les champs du hachage, la commande à effet immédiat et le fichier qui la
rend durable sont dans la section @@ref:hash@@.
""": """
**Hinweis 1.** Die Bedingungen, unter denen zwei Pfade gleichwertig sind, und der Befehl, der eine
davon aufhebt, stehen in Abschnitt @@ref:multipath@@. Die Felder des Hashs, der sofort wirkende Befehl
und die Datei, die ihn dauerhaft macht, stehen in Abschnitt @@ref:hash@@.
""",
    """
**Indice 2.**

- `show bgp ipv4 unicast {p}` détaille les trois chemins : comparez-les critère par critère, dans
  l'ordre de la section @@ref:multipath@@. Selon l'ordre d'ouverture des sessions, le meilleur chemin
  est celui de `mp_isp1` ou celui de `mp_isp2` : dans les deux cas, les trois ne sont pas installés
  ensemble.
- Vérifiez les deux réglages l'un après l'autre : `ip route show {p}` doit d'abord montrer trois
  `nexthop` ; tant qu'il en manque un, le hachage n'y peut rien.
- Les compteurs sont cumulés : lisez la ligne `TX` de `eth0`, `eth1` et `eth2` avant et après l'envoi,
  et comparez les différences.
- C'est `mp_r1` qui choisit le prochain saut : le réglage du noyau va sur lui, pas sur `mp_h1`.
  `sysctl {sysctl}` montre la valeur en service ; un fichier de `/etc/sysctl.d/` ne la change pas tout
  de suite.
""": """
**Hinweis 2.**

- `show bgp ipv4 unicast {p}` zeigt die drei Pfade im Detail: Vergleichen Sie sie Kriterium für
  Kriterium, in der Reihenfolge von Abschnitt @@ref:multipath@@. Je nachdem, in welcher Reihenfolge die
  Sitzungen aufgebaut wurden, ist der beste Pfad der von `mp_isp1` oder der von `mp_isp2`: In beiden
  Fällen sind die drei nicht gemeinsam installiert.
- Prüfen Sie die beiden Einstellungen nacheinander: `ip route show {p}` muss zuerst drei `nexthop`
  zeigen; solange einer fehlt, kann der Hash nichts daran ändern.
- Die Zähler sind kumulativ: Lesen Sie die Zeile `TX` von `eth0`, `eth1` und `eth2` vor und nach dem
  Senden und vergleichen Sie die Differenzen.
- Den Next Hop wählt `mp_r1`: Die Einstellung des Kernels gehört auf ihn, nicht auf `mp_h1`.
  `sysctl {sysctl}` zeigt den wirksamen Wert; eine Datei in `/etc/sysctl.d/` ändert ihn nicht sofort.
""",
    """
**Indice 3.** Sur `mp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `mp_r1`, la valeur en service et le fichier lu au démarrage :

```
sysctl -w {sysctl}=1
echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf
```

et la route, qui doit avoir trois lignes `nexthop` :

```
ip route show {p}
```
""": """
**Hinweis 3.** Auf `mp_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Dann in einem Terminal von `mp_r1` der wirksame Wert und die beim Start gelesene Datei:

```
sysctl -w {sysctl}=1
echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf
```

und die Route, die drei Zeilen `nexthop` haben muss:

```
ip route show {p}
```
""",
    """
**Solution.**

{solution}

et, sur `mp_r1` : `sysctl -w {sysctl}=1` et `echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf`.

FRR installe déjà les deux chemins de `mp_isp1` (même AS voisin, multichemin actif par défaut) :
`{q}` a deux prochains sauts. Pour `{p}`, le chemin de `mp_isp2` a un autre AS voisin : il n'entre
dans le multichemin qu'avec `multipath-relax`. Avec le hachage par défaut (adresses seulement), les 60
flux de `mp_h1` vers la même adresse partent tous par le même lien ; avec `{sysctl}=1` (ports
compris), environ 20 par lien.

Évaluation : `mp_relax_conf` (1), `mp_three_paths` (3 : trois prochains sauts dans le noyau pour
`{p}`), `mp_bgp_flags` (1 : les trois chemins installés), `mp_hash` (2), `mp_spread` (3 : chacun des
trois liens porte au moins {min_flows} des {count} flux de l'évaluation).
""": """
**Lösung.**

{solution}

und, auf `mp_r1`: `sysctl -w {sysctl}=1` und `echo {sysctl}=1 > /etc/sysctl.d/90-ecmp.conf`.

FRR installiert die beiden Pfade von `mp_isp1` bereits (dasselbe Nachbar-AS, Multipath standardmäßig aktiv):
`{q}` hat zwei Next Hops. Für `{p}` hat der Pfad von `mp_isp2` ein anderes Nachbar-AS: Er wird nur
mit `multipath-relax` in Multipath aufgenommen. Mit dem Standard-Hash (nur Adressen) verlassen die 60
Flows von `mp_h1` zur selben Adresse alle über denselben Link; mit `{sysctl}=1` (Ports
inbegriffen) etwa 20 pro Link.

Bewertung: `mp_relax_conf` (1), `mp_three_paths` (3: drei Next Hops im Kernel für
`{p}`), `mp_bgp_flags` (1: die drei Pfade installiert), `mp_hash` (2), `mp_spread` (3: jeder der
drei Links trägt mindestens {min_flows} der {count} Flows der Bewertung).
""",
    "Observations sur le site mp": "Beobachtungen zu Standort mp",
    """
- au départ, nombre de prochains sauts de `mp_r1` vers `{q}` : @@{{q_paths:[0-9]+}}@@
- au départ, le chemin de `mp_isp2` vers `{p}` n'est pas installé avec les deux autres car :
  @@{{relax:>son AS voisin n'est pas celui du meilleur chemin>>>neighbor_as|son AS_PATH est plus long>>>longer|sa local-preference est plus basse>>>locpref|maximum-paths vaut 1 par défaut>>>maxpaths}}@@
- par défaut, le noyau choisit le prochain saut d'un paquet d'après :
  @@{{hash:>les adresses source et destination>>>addresses|les adresses et les ports>>>ports|un tirage paquet par paquet>>>packet|le premier prochain saut toujours>>>first}}@@
- avec FRR, le multichemin eBGP :
  @@{{default:>est actif sans configuration>>>on|demande maximum-paths>>>off|n'existe qu'entre deux AS voisins différents>>>relax}}@@
""": """
- zu Beginn: Anzahl der Next Hops von `mp_r1` in Richtung `{q}`: @@{{q_paths:[0-9]+}}@@
- zu Beginn wird der Pfad von `mp_isp2` in Richtung `{p}` nicht zusammen mit den beiden anderen installiert, weil:
  @@{{relax:>sein Nachbar-AS nicht das des besten Pfades ist>>>neighbor_as|sein AS_PATH länger ist>>>longer|seine local-preference niedriger ist>>>locpref|maximum-paths standardmäßig 1 ist>>>maxpaths}}@@
- standardmäßig wählt der Kernel den Next Hop eines Pakets anhand:
  @@{{hash:>der Quell- und Zieladresse>>>addresses|der Adressen und der Ports>>>ports|einer Zufallsauswahl Paket für Paket>>>packet|immer des ersten Next Hops>>>first}}@@
- mit FRR ist eBGP-Multipath:
  @@{{default:>ohne Konfiguration aktiv>>>on|nur mit maximum-paths aktiv>>>off|nur zwischen zwei verschiedenen Nachbar-AS vorhanden>>>relax}}@@
""",
    """
**Indice 1.** Les prochains sauts se comptent sur `mp_r1` dans `ip route show {q}`. Les critères de
l'équivalence, et ce que FRR fait quand rien n'est configuré, sont dans la section @@ref:multipath@@ ;
le choix du noyau, dans le tableau de la section @@ref:hash@@.
""": """
**Hinweis 1.** Die Next Hops zählt man auf `mp_r1` in `ip route show {q}`. Die Kriterien der
Gleichwertigkeit und das, was FRR ohne Konfiguration macht, stehen in Abschnitt @@ref:multipath@@; die
Auswahl durch den Kernel steht in der Tabelle von Abschnitt @@ref:hash@@.
""",
    """
**Indice 2.**

- Pour le chemin de `mp_isp2`, éliminez les propositions une à une avec `show bgp ipv4 unicast {p}` :
  combien de numéros d'AS dans chaque chemin ? une valeur `localpref` est-elle affichée ? combien de
  chemins sont déjà installés vers l'autre préfixe ?
- Pour le multichemin de FRR, cherchez `maximum-paths` dans `show running-config`, puis rapprochez ce
  que vous trouvez du nombre de prochains sauts que vous avez compté.
- Les questions portent sur l'état de départ : `bgp bestpath as-path multipath-relax` et la valeur 1 du
  hachage n'y étaient pas encore.
""": """
**Hinweis 2.**

- Schließen Sie für den Pfad von `mp_isp2` die Vorschläge mit `show bgp ipv4 unicast {p}` einen nach dem
  anderen aus: Wie viele AS-Nummern hat jeder Pfad? Wird ein Wert `localpref` angezeigt? Wie viele Pfade
  sind zum anderen Präfix bereits installiert?
- Suchen Sie für das Multipath von FRR `maximum-paths` in `show running-config`, und vergleichen Sie das
  Ergebnis mit der Anzahl der Next Hops, die Sie gezählt haben.
- Die Fragen beziehen sich auf den Anfangszustand: `bgp bestpath as-path multipath-relax` und der Wert 1
  des Hashs waren da noch nicht gesetzt.
""",
    """
**Indice 3.** Sur `mp_r1` :

```
ip route show {q}
vtysh -c "show bgp ipv4 unicast {p}"
vtysh -c "show running-config" | grep maximum-paths
```

Comptez les lignes `nexthop` de la première sortie. Dans la deuxième, comparez terme à terme un chemin
de `mp_isp1` et celui de `mp_isp2` : ce qui diffère est la réponse. Si la troisième n'affiche rien,
personne n'a réglé le nombre de chemins. Pour le noyau, lisez la ligne du tableau marquée comme valeur
par défaut.
""": """
**Hinweis 3.** Auf `mp_r1`:

```
ip route show {q}
vtysh -c "show bgp ipv4 unicast {p}"
vtysh -c "show running-config" | grep maximum-paths
```

Zählen Sie die Zeilen `nexthop` der ersten Ausgabe. Vergleichen Sie in der zweiten einen Pfad von
`mp_isp1` Punkt für Punkt mit dem von `mp_isp2`: Der Unterschied ist die Antwort. Zeigt die dritte
nichts an, hat niemand die Anzahl der Pfade eingestellt. Für den Kernel lesen Sie die Zeile der Tabelle,
die als Standardwert gekennzeichnet ist.
""",
    """
**Solution.** **2** ; **son AS voisin n'est pas celui du meilleur chemin** ; **les adresses source et
destination** (`fib_multipath_hash_policy` 0) ; **actif sans configuration**.

Évaluation : `mp_q_paths` (1) et, pour l'enseignant seulement, `mp_q_relax`, `mp_q_hash`,
`mp_q_default` (1 chacun).
""": """
**Lösung.** **2**; **sein Nachbar-AS nicht das des besten Pfades ist**; **der Quell- und
Zieladresse** (`fib_multipath_hash_policy` 0); **ohne Konfiguration aktiv**.

Bewertung: `mp_q_paths` (1) und, nur für die Lehrkraft, `mp_q_relax`, `mp_q_hash`,
`mp_q_default` (je 1).
""",
    "condition du même AS voisin levée": "Bedingung desselben Nachbar-AS aufgehoben",
    "trois prochains sauts vers le service": "drei Next Hops in Richtung des Dienstes",
    "trois chemins BGP installés": "drei BGP-Pfade installiert",
    "hachage sur les ports": "Hash über die Ports",
    "flux répartis sur les trois liens": "Flows auf die drei Links verteilt",
    "prochains sauts par défaut": "Next Hops standardmäßig",
    "condition du même AS voisin": "Bedingung desselben Nachbar-AS",
    "hachage par défaut": "Standard-Hash",
    "multichemin par défaut": "Multipath standardmäßig",
    "Partie 3 — confédération (site cf)": "Teil 3 — Konföderation (Standort cf)",
    "Une confédération": "Eine Konföderation",
    """
Dans ce site, l'AS **{our_as}** est une **confédération** de deux AS membres (section
@@ref:confed@@) : **{s1}** (`cf_r1`, `cf_r2`) et **{s2}** (`cf_r3`, `cf_r4`). Les quatre routeurs
sont en ligne ; OSPF tourne déjà entre eux (liens internes et adresses de bouclage). `cf_ext1`
(AS {e1}, `{pe1}`) est relié à `cf_r1`, `cf_ext2` (AS {e2}, `{pe2}`) à `cf_r4` ; tous deux voient
l'AS {our_as}.

`cf_r3` et `cf_r4` sont configurés (regardez leur configuration) : session iBGP entre leurs adresses
de bouclage, session eBGP de confédération de `cf_r3` vers `cf_r2` (`{r2l23}`), session avec
`cf_ext2`. `cf_r4` donne une `local-preference` de {lp} aux routes de `cf_ext2` et annonce `{s2net}`,
`{n}` marqué **`no-export`** et `{l}` marqué **`local-AS`**.

1. **Configuration.** Configurez BGP sur `cf_r1` et `cf_r2` (AS membre {s1}) : identifiant et pairs
   de la confédération, session iBGP entre leurs adresses de bouclage (`next-hop-self` de `cf_r1` vers
   `cf_r2`), session eBGP de confédération de `cf_r2` vers `cf_r3` (`{r3l23}`), session de `cf_r1` avec
   `cf_ext1` (`{ext1}`).
2. **Observation.** Comparez l'AS_PATH de `{pe2}` sur `cf_r1`, `cf_r2` et (d'après ce que reçoit
   `cf_ext1` : `show bgp ipv4 unicast neighbors {ext1} advertised-routes` sur `cf_r1`) chez `cf_ext1`.
   Que devient la `local-preference` posée par `cf_r4` ? Où vont `{n}` et `{l}` ?
3. Vérifiez que `cf_ext1` et `cf_ext2` échangent leurs préfixes (`ping -I {e1addr} {e2addr}` depuis…
   l'évaluation le fait).
""": """
An diesem Standort ist das AS **{our_as}** eine **Konföderation** aus zwei Mitglieds-AS (Abschnitt
@@ref:confed@@): **{s1}** (`cf_r1`, `cf_r2`) und **{s2}** (`cf_r3`, `cf_r4`). Die vier Router
bilden eine Kette; OSPF läuft bereits zwischen ihnen (interne Links und Loopback-Adressen). `cf_ext1`
(AS {e1}, `{pe1}`) ist mit `cf_r1` verbunden, `cf_ext2` (AS {e2}, `{pe2}`) mit `cf_r4`; beide sehen
das AS {our_as}.

`cf_r3` und `cf_r4` sind konfiguriert (sehen Sie sich ihre Konfiguration an): iBGP-Sitzung zwischen ihren
Loopback-Adressen, Konföderations-eBGP-Sitzung von `cf_r3` zu `cf_r2` (`{r2l23}`), Sitzung mit
`cf_ext2`. `cf_r4` gibt den Routen von `cf_ext2` eine `local-preference` von {lp} und kündigt `{s2net}`,
`{n}` markiert mit **`no-export`** und `{l}` markiert mit **`local-AS`** an.

1. **Konfiguration.** Konfigurieren Sie BGP auf `cf_r1` und `cf_r2` (Mitglieds-AS {s1}): Kennung und Peers
   der Konföderation, iBGP-Sitzung zwischen ihren Loopback-Adressen (`next-hop-self` von `cf_r1` zu
   `cf_r2`), Konföderations-eBGP-Sitzung von `cf_r2` zu `cf_r3` (`{r3l23}`), Sitzung von `cf_r1` mit
   `cf_ext1` (`{ext1}`).
2. **Beobachtung.** Vergleichen Sie den AS_PATH von `{pe2}` auf `cf_r1`, auf `cf_r2` und (anhand dessen, was
   `cf_ext1` empfängt: `show bgp ipv4 unicast neighbors {ext1} advertised-routes` auf `cf_r1`) bei `cf_ext1`.
   Was wird aus der von `cf_r4` gesetzten `local-preference`? Wohin gelangen `{n}` und `{l}`?
3. Prüfen Sie, dass `cf_ext1` und `cf_ext2` ihre Präfixe austauschen (`ping -I {e1addr} {e2addr}` von…
   aus: Das erledigt die Bewertung).
""",
    """
**Indice 1.** Le bloc de configuration de la section @@ref:confed@@ est le modèle, une ligne par
élément demandé ; `update-source` et `next-hop-self` sont rappelés dans la section @@ref:frr@@. Les
adresses de bouclage sont dans le plan d'adressage de la question « Organisation du TP ».
""": """
**Hinweis 1.** Der Konfigurationsblock in Abschnitt @@ref:confed@@ ist das Muster, mit einer Zeile pro
verlangtem Element; an `update-source` und `next-hop-self` erinnert Abschnitt @@ref:frr@@. Die
Loopback-Adressen stehen im Adressplan der Frage „Aufbau des Labors“.
""",
    """
**Indice 2.**

- `BGP instance is already running; AS is …` : `router bgp` a déjà été tapé avec un autre numéro.
  Retirez-le (`no router bgp …`) : le bon est celui de l'AS **membre**, l'autre ne va que dans
  l'identifiant.
- La session de `cf_r2` avec `cf_r3` reste en `Idle` : `bgp confederation peers` manque sur `cf_r2`. Son
  numéro est celui de l'autre AS membre, pas du vôtre.
- `(Policy)` à la place d'un nombre pour `cf_ext1` dans `show bgp ipv4 unicast summary` : cette session
  attend une route-map en entrée **et** en sortie, et `ALL` n'existe pas encore sur `cf_r1`.
- `{pe1}` sans `*` dans la table de `cf_r2` : son prochain saut est hors d'OSPF, il manque
  `next-hop-self` sur `cf_r1`.
""": """
**Hinweis 2.**

- `BGP instance is already running; AS is …`: `router bgp` wurde bereits mit einer anderen Nummer
  eingegeben. Entfernen Sie sie (`no router bgp …`): Richtig ist die des **Mitglieds-AS**, die andere
  gehört nur in die Kennung.
- Die Sitzung von `cf_r2` mit `cf_r3` bleibt in `Idle`: Auf `cf_r2` fehlt `bgp confederation peers`.
  Dessen Nummer ist die des anderen Mitglieds-AS, nicht die Ihres eigenen.
- `(Policy)` statt einer Zahl für `cf_ext1` in `show bgp ipv4 unicast summary`: Diese Sitzung wartet auf
  eine eingehende **und** eine ausgehende Route-Map, und `ALL` gibt es auf `cf_r1` noch nicht.
- `{pe1}` ohne `*` in der Tabelle von `cf_r2`: Sein Next Hop liegt außerhalb von OSPF, auf `cf_r1` fehlt
  `next-hop-self`.
""",
    """
**Indice 3.** Sur `cf_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

De même sur `cf_r2` :

```
{r2}
```

Une demi-minute plus tard, `show bgp ipv4 unicast summary` doit montrer, sur chacun des deux, un nombre
de préfixes pour chaque voisin.
""": """
**Hinweis 3.** Auf `cf_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{r1}
```

Ebenso auf `cf_r2`:

```
{r2}
```

Eine halbe Minute später muss `show bgp ipv4 unicast summary` auf jedem der beiden für jeden Nachbarn
eine Anzahl von Präfixen zeigen.
""",
    """
**Solution.**

{solution}

Vu de `cf_r1`, `{pe2}` a l'AS_PATH `({s2}) {e2}` et la `local-preference` {lp} (conservée entre AS
membres) ; `cf_ext1` reçoit `{our_as} {e2}` : les AS membres disparaissent à la sortie. `{n}`
(`no-export`) va jusqu'à `cf_r1` mais pas chez `cf_ext1` ; `{l}` (`local-AS`) reste dans l'AS membre
{s2} (`cf_r3`, `cf_r4`).

Évaluation : `cf_conf` (2 : un par routeur), `cf_sessions` (3 : iBGP `cf_r1`–`cf_r2`, `cf_r2`–`cf_r3`,
`cf_r1`–`cf_ext1`), `cf_ext1_path` (3), `cf_ext2_path` (2), `cf_inside` (2 : `({s2})` vu de `cf_r1`),
`cf_localpref` (2), `cf_no_export` (3), `cf_local_as` (2), `cf_ping` (2).
""": """
**Lösung.**

{solution}

Von `cf_r1` aus gesehen hat `{pe2}` den AS_PATH `({s2}) {e2}` und die `local-preference` {lp} (zwischen
Mitglieds-AS beibehalten); `cf_ext1` empfängt `{our_as} {e2}`: Die Mitglieds-AS verschwinden beim Verlassen. `{n}`
(`no-export`) gelangt bis `cf_r1`, aber nicht zu `cf_ext1`; `{l}` (`local-AS`) bleibt im Mitglieds-AS
{s2} (`cf_r3`, `cf_r4`).

Bewertung: `cf_conf` (2: einer pro Router), `cf_sessions` (3: iBGP `cf_r1`–`cf_r2`, `cf_r2`–`cf_r3`,
`cf_r1`–`cf_ext1`), `cf_ext1_path` (3), `cf_ext2_path` (2), `cf_inside` (2: `({s2})` von `cf_r1` aus gesehen),
`cf_localpref` (2), `cf_no_export` (3), `cf_local_as` (2), `cf_ping` (2).
""",
    "Observations sur le site cf": "Beobachtungen zu Standort cf",
    """
- AS_PATH de `{pe2}` reçu par `cf_ext1` : @@{{path:[0-9 ]+}}@@
- l'attribut conservé d'un AS membre à l'autre et jamais transmis à un AS externe :
  @@{{attr:>LOCAL_PREF>>>localpref|ORIGIN>>>origin|AS_PATH>>>aspath|COMMUNITY>>>community}}@@
- le NEXT_HOP d'une route passée par une session eBGP de confédération :
  @@{{nexthop:>est conservé, comme en iBGP>>>unchanged|devient l'adresse du routeur qui l'annonce, comme en eBGP>>>self|est retiré>>>removed}}@@
""": """
- AS_PATH von `{pe2}`, wie ihn `cf_ext1` empfängt: @@{{path:[0-9 ]+}}@@
- das Attribut, das von einem Mitglieds-AS zum anderen beibehalten und nie an ein externes AS weitergegeben wird:
  @@{{attr:>LOCAL_PREF>>>localpref|ORIGIN>>>origin|AS_PATH>>>aspath|COMMUNITY>>>community}}@@
- der NEXT_HOP einer Route, die über eine Konföderations-eBGP-Sitzung weitergegeben wurde:
  @@{{nexthop:>wird beibehalten, wie bei iBGP>>>unchanged|wird zur Adresse des Routers, der sie ankündigt, wie bei eBGP>>>self|wird entfernt>>>removed}}@@
""",
    """
**Indice 1.** Ce que devient l'AS_PATH à la sortie d'une confédération, et les attributs qu'une
session eBGP de confédération conserve, sont dans la section @@ref:confed@@.
`show bgp ipv4 unicast {pe2}` montre ces attributs sur `cf_r1` et `cf_r2` ; `tcpdump` sur l'interface de
`cf_r1` vers `cf_ext1` montre ceux qui partent vraiment.
""": """
**Hinweis 1.** Was am Ausgang einer Konföderation aus dem AS_PATH wird und welche Attribute eine
Konföderations-eBGP-Sitzung beibehält, steht in Abschnitt @@ref:confed@@. `show bgp ipv4 unicast {pe2}`
zeigt diese Attribute auf `cf_r1` und `cf_r2`; `tcpdump` auf dem Interface von `cf_r1` zu `cf_ext1`
zeigt die, die wirklich hinausgehen.
""",
    """
**Indice 2.**

- Ne recopiez pas la colonne `Path` d'`advertised-routes` : elle donne le chemin de la table de `cf_r1`,
  parenthèses comprises, avant ce que le routeur y change en l'envoyant à un AS externe.
- Pour le NEXT_HOP, prenez l'adresse affichée pour `{pe2}` sur `cf_r2` et cherchez à qui elle
  appartient : au voisin qui lui a envoyé la route, ou à un routeur plus loin ?
- Pour l'attribut, comparez les deux sorties : ce qui est encore affiché avec la même valeur sur
  `cf_r1`, et qui n'est pas dans le message envoyé à `cf_ext1`.
""": """
**Hinweis 2.**

- Übernehmen Sie nicht die Spalte `Path` von `advertised-routes`: Sie gibt den Pfad aus der Tabelle von
  `cf_r1` an, einschließlich der Klammern, bevor der Router ihn beim Senden an ein externes AS ändert.
- Nehmen Sie für den NEXT_HOP die Adresse, die auf `cf_r2` für `{pe2}` angezeigt wird, und finden Sie
  heraus, wem sie gehört: dem Nachbarn, der ihm die Route geschickt hat, oder einem weiter entfernten
  Router?
- Vergleichen Sie für das Attribut die beiden Ausgaben: Gesucht ist, was auf `cf_r1` noch mit demselben
  Wert angezeigt wird und in der Nachricht an `cf_ext1` nicht vorkommt.
""",
    """
**Indice 3.** Sur `cf_r1`, demandez un nouvel envoi des routes pendant une capture de dix secondes :

```
timeout 10 tcpdump -nvi eth0 tcp port 179 &
sleep 2; vtysh -c "clear bgp {ext1} soft out"; wait
```

Dans le message `Update` qui se termine par `{pe2}`, recopiez les numéros de la ligne `AS Path`. Puis,
sur `cf_r2` :

```
vtysh -c "show bgp ipv4 unicast {pe2}"
grep cf_r /etc/hosts
```

L'adresse qui suit la ligne de l'AS_PATH est le NEXT_HOP : cherchez son nom dans la seconde liste.
""": """
**Hinweis 3.** Lassen Sie auf `cf_r1` die Routen während eines Mitschnitts von zehn Sekunden erneut
senden:

```
timeout 10 tcpdump -nvi eth0 tcp port 179 &
sleep 2; vtysh -c "clear bgp {ext1} soft out"; wait
```

Übernehmen Sie aus der `Update`-Nachricht, die mit `{pe2}` endet, die Nummern der Zeile `AS Path`. Dann
auf `cf_r2`:

```
vtysh -c "show bgp ipv4 unicast {pe2}"
grep cf_r /etc/hosts
```

Die Adresse, die auf die Zeile des AS_PATH folgt, ist der NEXT_HOP: Suchen Sie ihren Namen in der
zweiten Liste.
""",
    """
**Solution.** **{path}** ; **LOCAL_PREF** ; **conservé, comme en iBGP**.

Évaluation : `cf_q_path` (1) et, pour l'enseignant seulement, `cf_q_attr`, `cf_q_nexthop` (1 chacun).
""": """
**Lösung.** **{path}**; **LOCAL_PREF**; **wird beibehalten, wie bei iBGP**.

Bewertung: `cf_q_path` (1) und, nur für die Lehrkraft, `cf_q_attr`, `cf_q_nexthop` (je 1).
""",
    "cf_r1 et cf_r2 dans la confédération": "cf_r1 und cf_r2 in der Konföderation",
    "sessions de cf_r1 et cf_r2 établies": "Sitzungen von cf_r1 und cf_r2 aufgebaut",
    "cf_ext1 voit l'identifiant de la confédération": "cf_ext1 sieht die Kennung der Konföderation",
    "cf_ext2 voit l'identifiant de la confédération": "cf_ext2 sieht die Kennung der Konföderation",
    "l'AS membre traversé est visible dans la confédération": "das durchlaufene Mitglieds-AS ist innerhalb der Konföderation sichtbar",
    "local-preference conservée": "local-preference beibehalten",
    "no-export : dans la confédération, pas au-delà": "no-export: innerhalb der Konföderation, nicht darüber hinaus",
    "local-AS : dans l'AS membre seulement": "local-AS: nur innerhalb des Mitglieds-AS",
    "cf_ext1 et cf_ext2 se joignent": "cf_ext1 und cf_ext2 erreichen einander",
    "AS_PATH vu de l'extérieur": "AS_PATH von außen gesehen",
    "attribut conservé entre AS membres": "zwischen Mitglieds-AS beibehaltenes Attribut",
    "NEXT_HOP en eBGP de confédération": "NEXT_HOP bei Konföderations-eBGP",
    "Partie 4 — amortissement des oscillations (site dmp)": "Teil 4 — Dämpfen von Route-Flapping (Standort dmp)",
    "Amortir une route instable": "Eine instabile Route dämpfen",
    """
`dmp_r1` a un fournisseur, `dmp_isp` (AS {asi}), et un client, `dmp_cust` (AS {asc}), qui annonce
`{s}` et `{f}`. La liaison de ce client vers `{f}` est instable : le préfixe apparaît et disparaît
toutes les {half} s, et chaque changement repart vers `dmp_isp` et tout l'Internet.

1. **Observation.** Sur `dmp_r1`, regardez `{f}` apparaître et disparaître (`show bgp ipv4 unicast`,
   `/var/log/frr/frr.log`), et ce que voit `dmp_isp` (`advertised-routes`).
2. **Amortissement.** Activez l'amortissement sur `dmp_r1` avec : demi-vie **{h}** min, seuil de
   réutilisation **{r}**, seuil de suppression **{s_}**, durée maximale de suppression **{m}** min
   (section @@ref:dampening@@).
3. Suivez la pénalité de `{f}` (`show bgp ipv4 unicast {f}`, `show bgp ipv4 unicast dampening
   flap-statistics`) jusqu'à sa suppression (environ une minute), puis vérifiez que `dmp_isp` ne le
   reçoit plus alors que `{s}` reste annoncé.
""": """
`dmp_r1` hat einen Provider, `dmp_isp` (AS {asi}), und einen Kunden, `dmp_cust` (AS {asc}), der
`{s}` und `{f}` ankündigt. Die Verbindung dieses Kunden zu `{f}` ist instabil: Das Präfix erscheint und verschwindet
alle {half} s, und jede Änderung wird an `dmp_isp` und das ganze Internet weitergegeben.

1. **Beobachtung.** Beobachten Sie auf `dmp_r1`, wie `{f}` erscheint und verschwindet (`show bgp ipv4 unicast`,
   `/var/log/frr/frr.log`), und was `dmp_isp` sieht (`advertised-routes`).
2. **Dampening.** Aktivieren Sie Dampening auf `dmp_r1` mit: Halbwertszeit **{h}** min,
   Wiederverwendungsschwelle **{r}**, Unterdrückungsschwelle **{s_}**, maximale Unterdrückungsdauer **{m}** min
   (Abschnitt @@ref:dampening@@).
3. Verfolgen Sie den Strafwert von `{f}` (`show bgp ipv4 unicast {f}`, `show bgp ipv4 unicast dampening
   flap-statistics`) bis zu seiner Unterdrückung (etwa eine Minute), und prüfen Sie dann, dass `dmp_isp` es
   nicht mehr empfängt, während `{s}` weiterhin angekündigt wird.
""",
    """
**Indice 1.** La commande, l'ordre de ses quatre valeurs et les commandes `show` qui suivent la
pénalité sont dans la section @@ref:dampening@@.
""": """
**Hinweis 1.** Der Befehl, die Reihenfolge seiner vier Werte und die `show`-Befehle, mit denen man den
Strafwert verfolgt, stehen in Abschnitt @@ref:dampening@@.
""",
    """
**Indice 2.**

- `show bgp ipv4 unicast dampening parameters` affiche les valeurs en service : comparez-les une à une
  avec l'énoncé.
- La pénalité part de zéro au moment où vous activez l'amortissement et ne monte qu'à chaque retrait :
  il faut plusieurs oscillations pour franchir le seuil. La ligne `Dampinfo:` de
  `show bgp ipv4 unicast {f}` la donne.
- `dampened-paths` est vide chaque fois que le préfixe est retiré, même quand sa pénalité est au-dessus
  du seuil : relancez la commande quelques secondes plus tard.
""": """
**Hinweis 2.**

- `show bgp ipv4 unicast dampening parameters` zeigt die wirksamen Werte an: Vergleichen Sie sie einzeln
  mit der Aufgabe.
- Der Strafwert beginnt bei null, wenn Sie das Dampening aktivieren, und steigt nur bei jedem
  Zurückziehen: Es braucht mehrere Schwankungen, um die Schwelle zu überschreiten. Die Zeile `Dampinfo:`
  von `show bgp ipv4 unicast {f}` gibt ihn an.
- `dampened-paths` ist jedes Mal leer, wenn das Präfix zurückgezogen ist, auch wenn sein Strafwert über
  der Schwelle liegt: Wiederholen Sie den Befehl einige Sekunden später.
""",
    """
**Indice 3.** Sur `dmp_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Attendez une minute et demie sans y toucher, puis :

```
vtysh -c "show bgp ipv4 unicast {f}"
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La pénalité de la ligne `Dampinfo:` doit dépasser le seuil de suppression, et la seconde liste contenir
`{s}` mais plus `{f}`.
""": """
**Hinweis 3.** Auf `dmp_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Warten Sie anderthalb Minuten, ohne etwas zu ändern, dann:

```
vtysh -c "show bgp ipv4 unicast {f}"
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

Der Strafwert der Zeile `Dampinfo:` muss die Unterdrückungsschwelle überschreiten, und die zweite Liste
muss `{s}` enthalten, aber nicht mehr `{f}`.
""",
    """
**Solution.**

{solution}

Chaque retrait ajoute 1000 à la pénalité de `{f}` ; au-delà de {s_} (trois ou quatre oscillations, en
une minute environ), la route est supprimée (`d` dans `show bgp ipv4 unicast`, `suppressed due to
dampening`) et n'est plus annoncée à `dmp_isp`. Tant que le préfixe oscille, la pénalité reste haute :
la route ne sera réutilisée qu'après {m} min au plus.

Évaluation : `dmp_conf` (3 : les quatre paramètres), `dmp_suppressed` (4 : `{f}` supprimé sur
`dmp_r1`), `dmp_not_propagated` (3 : `{f}` absent de `dmp_isp`, `{s}` présent).
""": """
**Lösung.**

{solution}

Jedes Zurückziehen addiert 1000 zum Strafwert von `{f}`; oberhalb von {s_} (drei oder vier Flaps, in
etwa einer Minute) wird die Route unterdrückt (`d` in `show bgp ipv4 unicast`, `suppressed due to
dampening`) und nicht mehr an `dmp_isp` angekündigt. Solange das Präfix flappt, bleibt der Strafwert hoch:
Die Route wird erst nach höchstens {m} min wiederverwendet.

Bewertung: `dmp_conf` (3: die vier Parameter), `dmp_suppressed` (4: `{f}` auf
`dmp_r1` unterdrückt), `dmp_not_propagated` (3: `{f}` fehlt bei `dmp_isp`, `{s}` vorhanden).
""",
    "Observations sur le site dmp": "Beobachtungen zu Standort dmp",
    """
- pénalité ajoutée par un retrait de la route : @@{penalty:[0-9]+}@@
- avec vos paramètres, durée (en minutes) au bout de laquelle une pénalité est divisée par deux :
  @@{halved:[0-9]+}@@
- code d'état d'une route supprimée dans `show bgp ipv4 unicast` :
  @@{code:>d>>>d|h>>>h|s>>>s|r>>>r}@@
- l'amortissement est déconseillé aujourd'hui car :
  @@{why:>un seul événement produit plusieurs mises à jour et une route stable peut être supprimée>>>convergence|il demande trop de mémoire>>>memory|il ne marche qu'en iBGP>>>ibgp|il est incompatible avec RPKI>>>rpki}@@
""": """
- durch ein Zurückziehen der Route addierter Strafwert: @@{penalty:[0-9]+}@@
- mit Ihren Parametern: Dauer (in Minuten), nach der sich ein Strafwert halbiert:
  @@{halved:[0-9]+}@@
- Statuscode einer unterdrückten Route in `show bgp ipv4 unicast`:
  @@{code:>d>>>d|h>>>h|s>>>s|r>>>r}@@
- Dampening wird heute nicht mehr empfohlen, weil:
  @@{why:>ein einziges Ereignis mehrere Updates erzeugt und eine stabile Route unterdrückt werden kann>>>convergence|es zu viel Speicher benötigt>>>memory|es nur bei iBGP funktioniert>>>ibgp|es mit RPKI unvereinbar ist>>>rpki}@@
""",
    """
**Indice 1.** La pénalité d'un retrait, la définition de chaque paramètre et la critique de
l'amortissement (le dernier point) sont dans la section @@ref:dampening@@. La lettre d'état est
expliquée par la légende que `show bgp ipv4 unicast` affiche avant la table.
""": """
**Hinweis 1.** Der Strafwert eines Zurückziehens, die Definition jedes Parameters und die Kritik am
Dampening (der letzte Punkt) stehen in Abschnitt @@ref:dampening@@. Den Statusbuchstaben erklärt die
Legende, die `show bgp ipv4 unicast` vor der Tabelle anzeigt.
""",
    """
**Indice 2.**

- La pénalité affichée diminue sans cesse entre deux retraits : ce qu'un seul retrait ajoute se lit dans
  le cours, pas sur le routeur.
- La durée demandée est l'un des quatre nombres de votre commande `bgp dampening` : relisez la
  définition de chacun, deux seulement sont en minutes.
- Une route retirée et une route supprimée n'ont pas la même lettre. Lisez-la devant `{f}` à un moment
  où `show bgp ipv4 unicast dampening dampened-paths` le contient.
""": """
**Hinweis 2.**

- Der angezeigte Strafwert sinkt zwischen zwei Rückzügen ständig: Was ein einzelnes Zurückziehen
  addiert, liest man im Kurs, nicht auf dem Router.
- Die gesuchte Dauer ist eine der vier Zahlen Ihres Befehls `bgp dampening`: Lesen Sie die Definition
  jeder Zahl noch einmal, nur zwei sind in Minuten angegeben.
- Eine zurückgezogene und eine unterdrückte Route haben nicht denselben Buchstaben. Lesen Sie ihn vor
  `{f}` zu einem Zeitpunkt, zu dem `show bgp ipv4 unicast dampening dampened-paths` das Präfix enthält.
""",
    """
**Indice 3.** Sur `dmp_r1`, une fois l'amortissement en place :

```
vtysh -c "show bgp ipv4 unicast dampening dampened-paths"
vtysh -c "show bgp ipv4 unicast"
```

Recommencez jusqu'à ce que la première commande liste `{f}`. Dans la seconde, relevez la lettre au début
de la ligne de `{f}` et cherchez-la dans la légende `Status codes`. Pour les autres réponses, relisez le
premier point et le dernier de la section @@ref:dampening@@.
""": """
**Hinweis 3.** Auf `dmp_r1`, sobald das Dampening eingerichtet ist:

```
vtysh -c "show bgp ipv4 unicast dampening dampened-paths"
vtysh -c "show bgp ipv4 unicast"
```

Wiederholen Sie dies, bis der erste Befehl `{f}` auflistet. Notieren Sie im zweiten den Buchstaben am
Anfang der Zeile von `{f}` und suchen Sie ihn in der Legende `Status codes`. Lesen Sie für die übrigen
Antworten den ersten und den letzten Punkt von Abschnitt @@ref:dampening@@ noch einmal.
""",
    """
**Solution.** **1000** ; **{h}** ; **d** (*damped* ; `h` = historique d'une route retirée) ; **un seul
événement produit plusieurs mises à jour** (exploration des chemins de rechange) **et une route stable
peut être supprimée** (RFC 7196).

Évaluation : `dmp_q_penalty`, `dmp_q_halved` (1 chacun) et, pour l'enseignant seulement, `dmp_q_code`,
`dmp_q_why` (1 chacun).
""": """
**Lösung.** **1000**; **{h}**; **d** (*damped*; `h` = History einer zurückgezogenen Route); **ein einziges
Ereignis erzeugt mehrere Updates** (Durchsuchen der Ersatzpfade) **und eine stabile Route
kann unterdrückt werden** (RFC 7196).

Bewertung: `dmp_q_penalty`, `dmp_q_halved` (je 1) und, nur für die Lehrkraft, `dmp_q_code`,
`dmp_q_why` (je 1).
""",
    "paramètres de l'amortissement": "Parameter des Dampenings",
    "route instable supprimée": "instabile Route unterdrückt",
    "route supprimée non propagée": "unterdrückte Route nicht weitergegeben",
    "pénalité d'un retrait": "Strafwert eines Zurückziehens",
    "demi-vie": "Halbwertszeit",
    "code d'une route supprimée": "Code einer unterdrückten Route",
    "limites de l'amortissement": "Grenzen des Dampenings",
    "Bonus — graceful shutdown (site gs)": "Bonus — Graceful Shutdown (Standort gs)",
    "Bonus : vider un lien avant une maintenance": "Bonus: einen Link vor einer Wartung leeren",
    """
`gs_r1` a deux fournisseurs, `gs_isp1` (AS {as1}) et `gs_isp2` (AS {as2}), qui sont pairs entre eux.
`gs_isp1` annonce `{inet}` ; `gs_r1` annonce `{own}`. Dans les deux sens, le trafic passe par le lien
direct `gs_r1`–`gs_isp1` (le chemin par `gs_isp2` est plus long d'un AS).

Le lien vers `gs_isp1` doit passer en maintenance. **Sans fermer la session**, faites en sorte que le
trafic **sortant** de `gs_r1` vers `{inet}` **et** le trafic **entrant** de `gs_isp1` vers `{own}`
passent par `gs_isp2` (section @@ref:gshut@@). `gs_isp1` applique la communauté GRACEFUL_SHUTDOWN.
""": """
`gs_r1` hat zwei Provider, `gs_isp1` (AS {as1}) und `gs_isp2` (AS {as2}), die untereinander Peers sind.
`gs_isp1` kündigt `{inet}` an; `gs_r1` kündigt `{own}` an. In beiden Richtungen läuft der Verkehr über den direkten
Link `gs_r1`–`gs_isp1` (der Pfad über `gs_isp2` ist um ein AS länger).

Der Link zu `gs_isp1` soll in Wartung gehen. Sorgen Sie **ohne Schließen der Sitzung** dafür, dass der
**ausgehende** Verkehr von `gs_r1` in Richtung `{inet}` **und** der **eingehende** Verkehr von `gs_isp1` in Richtung `{own}`
über `gs_isp2` laufen (Abschnitt @@ref:gshut@@). `gs_isp1` wendet die Community GRACEFUL_SHUTDOWN an.
""",
    """
**Indice 1.** Chaque sens a son réglage : la fin de la section @@ref:gshut@@ donne la commande qui
agit sur les routes reçues d'un voisin, et ce qu'il faut ajouter pour les routes qu'on lui annonce.
""": """
**Hinweis 1.** Jede Richtung hat ihre eigene Einstellung: Das Ende von Abschnitt @@ref:gshut@@ nennt
den Befehl, der auf die von einem Nachbarn empfangenen Routen wirkt, und das, was für die ihm
angekündigten Routen hinzukommen muss.
""",
    """
**Indice 2.**

- `bgp graceful-shutdown`, pour tout le routeur, ne déplace rien : il baisse aussi la préférence des
  routes de `gs_isp2`, et le chemin le plus court l'emporte encore.
- Ne modifiez pas la route-map `ALL` : elle sert aussi vers `gs_isp2`. Il en faut une nouvelle, en
  sortie vers `gs_isp1` seulement.
- Pour voir chaque sens, lancez `ping -I {own} {inet}` sur `gs_r1` et, dans un second terminal,
  `tcpdump -ni eth0 icmp` (le lien vers `gs_isp1`) : les `echo request` sont le trafic sortant, les
  `echo reply` le trafic entrant. À la fin, il ne doit plus rien y passer : tout est sur `eth1`.
""": """
**Hinweis 2.**

- `bgp graceful-shutdown`, für den ganzen Router, verlagert nichts: Es senkt auch die Präferenz der
  Routen von `gs_isp2`, und der kürzere Pfad gewinnt weiterhin.
- Ändern Sie nicht die Route-Map `ALL`: Sie gilt auch in Richtung `gs_isp2`. Es braucht eine neue,
  ausgehend nur zu `gs_isp1`.
- Um jede Richtung zu sehen, starten Sie `ping -I {own} {inet}` auf `gs_r1` und in einem zweiten
  Terminal `tcpdump -ni eth0 icmp` (der Link zu `gs_isp1`): Die `echo request` sind der ausgehende
  Verkehr, die `echo reply` der eingehende. Am Ende darf dort nichts mehr durchgehen: Alles läuft über
  `eth1`.
""",
    """
**Indice 3.** Sur `gs_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Quelques secondes plus tard, `show bgp ipv4 unicast {inet}` doit donner le chemin de `gs_isp2` comme
meilleur (`best`), et `show bgp ipv4 unicast summary` la session avec `gs_isp1` toujours établie.
""": """
**Hinweis 3.** Auf `gs_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Einige Sekunden später muss `show bgp ipv4 unicast {inet}` den Pfad von `gs_isp2` als besten (`best`)
zeigen und `show bgp ipv4 unicast summary` die Sitzung mit `gs_isp1` weiterhin als aufgebaut.
""",
    """
**Solution.**

{solution}

`neighbor … graceful-shutdown` donne une `local-preference` de 0 aux routes reçues de `gs_isp1` :
`{inet}` passe par `gs_isp2` ({isp2}). La route-map ajoute la communauté aux routes annoncées à
`gs_isp1`, qui leur donne une `local-preference` de 0 et préfère le chemin par `gs_isp2`. La session
reste établie : elle peut ensuite être coupée sans perte. (`bgp graceful-shutdown` marquerait aussi
les routes envoyées à `gs_isp2` et ne viderait pas le lien.)

Évaluation (bonus) : `gs_conf` (1), `gs_out` (2 : `{inet}` par `gs_isp2`), `gs_in` (2 : `gs_isp1`
préfère `{own}` par `gs_isp2`, sa route directe porte la communauté), `gs_session` (1 : session avec
`gs_isp1` toujours établie).
""": """
**Lösung.**

{solution}

`neighbor … graceful-shutdown` gibt den von `gs_isp1` empfangenen Routen eine `local-preference` von 0:
`{inet}` läuft über `gs_isp2` ({isp2}). Die Route-Map fügt die Community den an `gs_isp1`
angekündigten Routen hinzu; `gs_isp1` gibt ihnen eine `local-preference` von 0 und bevorzugt den Pfad über `gs_isp2`. Die Sitzung
bleibt aufgebaut: Sie kann anschließend ohne Verlust abgeschaltet werden. (`bgp graceful-shutdown` würde auch
die an `gs_isp2` gesendeten Routen markieren und den Link nicht leeren.)

Bewertung (Bonus): `gs_conf` (1), `gs_out` (2: `{inet}` über `gs_isp2`), `gs_in` (2: `gs_isp1`
bevorzugt `{own}` über `gs_isp2`, seine direkte Route trägt die Community), `gs_session` (1: Sitzung mit
`gs_isp1` weiterhin aufgebaut).
""",
    "graceful-shutdown vers gs_isp1": "graceful-shutdown in Richtung gs_isp1",
    "trafic sortant par gs_isp2": "ausgehender Verkehr über gs_isp2",
    "trafic entrant par gs_isp2": "eingehender Verkehr über gs_isp2",
    "session avec gs_isp1 maintenue": "Sitzung mit gs_isp1 bleibt bestehen",
}}
