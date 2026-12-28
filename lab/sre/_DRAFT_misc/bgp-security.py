"""BGP security with FRR: route origin validation (RPKI), maximum-prefix, GTSM, RTBH; bonus BFD.

IPv4 only.  Four independent sites, one per part, and a bonus site (completing a part gives all its
points whatever the others).  The students' routers (``*_r1``, all in their AS) already have their
BGP sessions; each part adds an operational protection:

- ``rov``: ``rov_r1`` connects to the RPKI cache ``rov_rpki`` (stayrtr serving a local JSON file of
  ROAs) and drops the invalid routes of its two providers (an origin hijack and a sub-prefix hijack
  with a forged origin) while preferring the valid ones; the students also fix the ROA of their own
  prefix so that the validating peer ``rov_peer`` accepts their more-specific /24;
- ``pfx``: ``pfx_r1`` limits the prefixes of its two customers; ``pfx_c2`` leaks a table of 40
  routes and its session must close (``Idle (PfxCt)``) instead of passing the leak to ``pfx_isp``;
- ``gtsm``: ``gtsm_isp`` (direct) and ``gtsm_par`` (two hops, loopbacks) demand GTSM;
- ``bh``: ``bh_cust`` asks for the blackholing of an attacked address (BLACKHOLE community) and of
  an address that is not its own; ``bh_r1`` drops the traffic to the first one through its discard
  interface and refuses the second;
- ``bfd`` (bonus): BFD on the eBGP session of ``bfd_r1`` to its primary provider; each evaluation
  cuts the bridge ``bfd_sw`` for a few seconds and measures the outage.

Grading reads the json of vtysh (lib/frr.py: summary, neighbours, tables, RPKI, BFD), the running
configuration, the kernel routes and real pings.  The states ``solve_<part>`` apply the reference
solution of one part, ``final`` all of them.
"""
import json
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
    bfd_profile_value, bgp_best_path, bgp_paths, get_bfd_peers, get_bgp_routes, get_bgp_summary,
    get_frr_running_config, get_kernel_routes, get_rpki_cache_connection, get_rpki_prefix_table,
    get_bgp_prefix, parse_frr_config,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("BGP : sécuriser les sessions et les annonces (RPKI, maximum-prefix, GTSM, RTBH)",
           en="BGP: securing sessions and announcements (RPKI, maximum-prefix, GTSM, RTBH)",
           de="BGP: Sitzungen und Ankündigungen absichern (RPKI, maximum-prefix, GTSM, RTBH)")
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

# interfaces of every machine in ethN order: the network (collision domain) of each
MACHINE_IFACES = {
    'rov_r1': ['rov_l1', 'rov_l2', 'rov_l3', 'rov_mgmt'],
    'rov_isp1': ['rov_l1'],
    'rov_isp2': ['rov_l2'],
    'rov_peer': ['rov_l3', 'rov_mgmt'],
    'rov_rpki': ['rov_mgmt'],
    'pfx_r1': ['pfx_l1', 'pfx_l2', 'pfx_l3'],
    'pfx_isp': ['pfx_l1'],
    'pfx_c1': ['pfx_l2'],
    'pfx_c2': ['pfx_l3'],
    'gtsm_r1': ['gtsm_l1', 'gtsm_l2'],
    'gtsm_isp': ['gtsm_l1'],
    'gtsm_mid': ['gtsm_l2', 'gtsm_l3'],
    'gtsm_par': ['gtsm_l3'],
    'bh_r1': ['bh_l1', 'bh_l2'],
    'bh_isp': ['bh_l1'],
    'bh_cust': ['bh_l2', 'bh_lan'],
    'bh_srv': ['bh_lan'],
    'bfd_r1': ['bfd_l1s', 'bfd_l2'],
    'bfd_isp1': ['bfd_ls1'],
    'bfd_isp2': ['bfd_l2'],
    'bfd_sw': ['bfd_l1s', 'bfd_ls1'],
}
MACHINES = list(MACHINE_IFACES)
# machines without FRR: the validator (stayrtr), a plain router, a host, a bridge
NO_FRR = ('rov_rpki', 'gtsm_mid', 'bh_srv', 'bfd_sw')
FRR_ROUTERS = [m for m in MACHINES if m not in NO_FRR]
STUDENT_ROUTERS = ('rov_r1', 'pfx_r1', 'gtsm_r1', 'bh_r1', 'bfd_r1')
# the students have a terminal on their routers and on the validator only
TERMINALS = STUDENT_ROUTERS + ('rov_rpki', 'bfd_isp1')
BRIDGE = 'bfd_sw'

# point-to-point links (/30): the first machine gets .1, the second .2
LINKS = {
    'rov_l1': ('rov_r1', 'rov_isp1'), 'rov_l2': ('rov_r1', 'rov_isp2'), 'rov_l3': ('rov_r1', 'rov_peer'),
    'pfx_l1': ('pfx_r1', 'pfx_isp'), 'pfx_l2': ('pfx_r1', 'pfx_c1'), 'pfx_l3': ('pfx_r1', 'pfx_c2'),
    'gtsm_l1': ('gtsm_r1', 'gtsm_isp'), 'gtsm_l2': ('gtsm_r1', 'gtsm_mid'), 'gtsm_l3': ('gtsm_mid', 'gtsm_par'),
    'bh_l1': ('bh_r1', 'bh_isp'), 'bh_l2': ('bh_r1', 'bh_cust'),
    'bfd_l1': ('bfd_r1', 'bfd_isp1'), 'bfd_l2': ('bfd_r1', 'bfd_isp2'),
}
# the IP link bfd_l1 is made of two collision domains joined by the bridge bfd_sw
COLLISION_DOMAINS = {'bfd_l1s': 'bfd_l1', 'bfd_ls1': 'bfd_l1'}

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in MACHINE_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_m] = _i

SITE_COLORS = {'rov': 'lightblue', 'pfx': 'palegreen', 'gtsm': 'khaki', 'bh': 'lightsalmon', 'bfd': 'lightgrey'}
SITE_NUMBER = {'rov': 1, 'pfx': 2, 'gtsm': 3, 'bh': 4, 'bfd': 5}
LOOPBACK_OCTET = 15

# AS numbers of the routers the lab configures (the students' AS, Data.our_as, is random)
EXT_AS = {'rov_isp1': 65010, 'rov_isp2': 65020, 'rov_peer': 65030,
          'pfx_isp': 65040, 'pfx_c1': 65041, 'pfx_c2': 65042,
          'gtsm_isp': 65050, 'gtsm_par': 65051,
          'bh_isp': 65060, 'bh_cust': 65061,
          'bfd_isp1': 65070, 'bfd_isp2': 65071}

# public prefixes (a random /16 of 172.16.0.0/12 per instance): (third octet, prefix length)
PUB = {
    'rov_own': (16, 22), 'rov_te': (17, 24),           # the students' block and its /24 (traffic engineering)
    'rov_v1': (20, 24), 'rov_n1': (21, 24),            # rov_isp1: a valid prefix, a prefix without ROA
    'rov_h': (22, 24),                                 # owned by AS 65020, also announced by rov_isp1 (hijack)
    'rov_m': (24, 22), 'rov_m24': (25, 24),            # owned by AS 65020 (ROA /22); rov_isp1 announces the /24
    'rov_v2': (28, 24), 'rov_p': (29, 24),             # rov_isp2's other prefix, rov_peer's prefix
    'pfx_own': (32, 22), 'pfx_c1a': (36, 24), 'pfx_c1b': (37, 24), 'pfx_c1c': (38, 24), 'pfx_c1d': (39, 24),
    'pfx_c2a': (40, 24), 'pfx_c2b': (41, 24), 'pfx_isp': (44, 24),
    'gtsm_own': (48, 22), 'gtsm_isp': (52, 24), 'gtsm_par': (53, 24),
    'bh_own': (64, 22), 'bh_cust': (68, 24), 'bh_isp': (72, 24),
    'bfd_own': (80, 22), 'bfd_svc': (84, 24),
}
PFX_C1 = ('pfx_c1a', 'pfx_c1b', 'pfx_c1c', 'pfx_c1d')
PFX_C2 = ('pfx_c2a', 'pfx_c2b')
LEAK_COUNT = 40          # pfx_c2 leaks these /24 (third octets 128 to 167 of the public /16)
LEAK_FIRST = 128

RTR_PORT = 3323
ROA_FILE = "/etc/stayrtr/roas.json"
STAYRTR_LOG = "/var/log/stayrtr.log"
STAYRTR_REFRESH = 10     # s: how often stayrtr reads the file again
VALID_LOCAL_PREF = 200
DISCARD_IFACE = "discard0"
DISCARD_NET = IPv4Interface("192.0.2.1/30")     # address of bh_r1's discard interface (TEST-NET-1)
DISCARD_NEXT_HOP = IPv4Address("192.0.2.2")     # "behind" discard0: a packet routed there disappears
BLACKHOLE_COMMUNITY = "65535:666"

PFX_LIMITS = (10, 12, 15, 20)
PFX_THRESHOLDS = (80, 85, 90)    # never 75: FRR's default (not shown in the configuration)
BFD_PROFILE = "FAST"
BFD_INTERVALS = (100, 150, 200)
BFD_MULTIPLIERS = (3, 4)
# the failover measure of each evaluation: bfd_r1 pings the service every PING_INTERVAL s while the
# bridge drops everything during CUT_SECONDS; the outage must stay under MAX_OUTAGE s
CUT_SECONDS = 6
PING_INTERVAL = 0.05
PING_COUNT = int((CUT_SECONDS + 2) / PING_INTERVAL)
MAX_OUTAGE = 3.0
CUT_TABLE = "table bridge cut { chain c { type filter hook forward priority 0; policy drop; }; }"
UNCUT_CMD = "nft delete table bridge cut 2>/dev/null; true"
CONNECT_RETRY = 10       # s: `timers connect` of the routers of the lab (FRR's default: 120)
CONVERGE_WAIT = 15
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP : bgpd{rpki}{bfd} activé
bgpd=yes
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
bgpd_options="   -A 127.0.0.1{module}"
staticd_options="-A 127.0.0.1"
bfdd_options="   -A 127.0.0.1"
"""
FRR_VTYSH_CONF = "service integrated-vtysh-config\n"
RPKI_ROUTERS = ('rov_r1', 'rov_peer')


def site_of(machine: str) -> str:
    return machine.split('_', 1)[0]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{MACHINE_IFACES[machine].index(net)}"


def _subnet(block: IPv4Network, third: int, prefixlen: int = 24) -> IPv4Network:
    return IPv4Network((int(block.network_address) + (third << 8), prefixlen))


def leaked_prefixes(pub: IPv4Network) -> List[IPv4Network]:
    """The /24 that pfx_c2 leaks."""
    return [_subnet(pub, LEAK_FIRST + i) for i in range(LEAK_COUNT)]


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    our_as: int = 0            # the students' AS (all their routers)
    pfx_limit: int = 0         # part 2: maximum-prefix of each customer
    pfx_threshold: int = 0     # part 2: warning threshold (%)
    bfd_interval: int = 0      # bonus: BFD transmit / receive interval (ms)
    bfd_multiplier: int = 0    # bonus: BFD detect multiplier

    @classmethod
    def generate(cls):
        data = cls()
        data.our_as = random.randint(64600, 64999)
        data.pfx_limit = random.choice(PFX_LIMITS)
        data.pfx_threshold = random.choice(PFX_THRESHOLDS)
        data.bfd_interval = random.choice(BFD_INTERVALS)
        data.bfd_multiplier = random.choice(BFD_MULTIPLIERS)

        data.nets.instance = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'))[0]
        data.nets.pub = random_ipv4networks(16, from_network=IPv4Network('172.16.0.0/12'))[0]
        for site, number in SITE_NUMBER.items():
            base = 16 * number
            links = [n for n in LINKS if site_of(n) == site]
            for k, net in enumerate(links):
                block = _subnet(data.nets.instance, base)
                setattr(data.nets, net, IPv4Network((int(block.network_address) + 4 * k, 30)))
            setattr(data.nets, f"{site}_lo", _subnet(data.nets.instance, base + LOOPBACK_OCTET))
        data.nets.rov_mgmt = _subnet(data.nets.instance, 16 * SITE_NUMBER['rov'] + 1)
        for name, (third, plen) in PUB.items():
            setattr(data.nets, name, _subnet(data.nets.pub, third, plen))
        for net, (first, second) in LINKS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        mgmt = int(data.nets.rov_mgmt.network_address)
        data.ips.rov_r1_rov_mgmt = IPv4Interface((mgmt + 1, 24))
        data.ips.rov_peer_rov_mgmt = IPv4Interface((mgmt + 2, 24))
        data.ips.rov_rpki_rov_mgmt = IPv4Interface((mgmt + 10, 24))
        lan = int(data.nets.bh_cust.network_address)
        data.ips.bh_cust_bh_lan = IPv4Interface((lan + 1, 24))
        data.ips.bh_srv_victim = IPv4Interface((lan + random.randint(20, 99), 24))
        data.ips.bh_srv_control = IPv4Interface((lan + random.randint(150, 250), 24))
        for site in SITE_NUMBER:
            block = getattr(data.nets, f"{site}_lo")
            routers = [m for m in FRR_ROUTERS + ['gtsm_mid'] if site_of(m) == site]
            for k, router in enumerate(routers):
                setattr(data.ips, f"{router}_lo", IPv4Interface((int(block.network_address) + k + 1, 32)))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in FRR_ROUTERS or machine in ('rov_rpki', 'gtsm_mid'):
        spec['image'] = sre_docker_image("netdev13")
        spec['shape'] = 'box'
    if machine not in TERMINALS:
        spec['allow_connection'] = False
    return spec


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # a network that joins two machines is a cable (each end sees the other one go down):
    # all of them but rov_mgmt (three machines)
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY if net != 'rov_mgmt'}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        self.net_config = {}
        for m, nets in MACHINE_IFACES.items():
            if m == 'bh_srv':
                self.net_config[m] = [([d.ips.bh_srv_victim, d.ips.bh_srv_control],
                                       [(default, self.addr('bh_cust', 'bh_lan'))])]
            elif m == BRIDGE:
                self.net_config[m] = [([], []) for _n in nets]
            else:
                self.net_config[m] = [([self.iface_addr(m, n)], []) for n in nets]
        # gtsm_mid (no FRR) routes between the loopbacks of gtsm_r1 and gtsm_par
        self.net_config['gtsm_mid'][0][1].append((IPv4Network(f"{self.lo('gtsm_r1')}/32"),
                                                  self.addr('gtsm_r1', 'gtsm_l2')))
        self.net_config['gtsm_mid'][1][1].append((IPv4Network(f"{self.lo('gtsm_par')}/32"),
                                                  self.addr('gtsm_par', 'gtsm_l3')))

        # /etc/hosts: every interface gets rX-ethN, the first one also rX; loopbacks rX-lo
        lines = []
        for m, nets in MACHINE_IFACES.items():
            if m in (BRIDGE, 'bh_srv'):
                continue
            for i, n in enumerate(nets):
                names = f"{m}-eth{i}" if i else f"{m}\t{m}-eth{i}"
                lines.append(f"{self.addr(m, n)}\t{names}")
            if m in FRR_ROUTERS or m == 'gtsm_mid':
                lines.append(f"{self.lo(m)}\t{m}-lo")
        lines.append(f"{d.ips.bh_srv_victim.ip}\tbh_srv victim")
        lines.append(f"{d.ips.bh_srv_control.ip}\tbh_srv-control")
        self.hosts_content = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses and names -------------------------------------------------------

    def iface_addr(self, machine: str, net: str) -> IPv4Interface:
        """Address with prefix of *machine* on the network (or collision domain) *net*."""
        return getattr(self.data.ips, f"{machine}_{COLLISION_DOMAINS.get(net, net)}")

    def addr(self, machine: str, net: str) -> IPv4Address:
        """Address (without prefix) of *machine* on *net*."""
        return self.iface_addr(machine, net).ip

    def lo(self, router: str) -> IPv4Address:
        return getattr(self.data.ips, f"{router}_lo").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def host(self, name: str, n: int = 1) -> IPv4Address:
        """Address number *n* of the network *name* (``host('bfd_svc')`` = the service address)."""
        return self.net(name).network_address + n

    def as_of(self, router: str) -> int:
        return self.data.our_as if router in STUDENT_ROUTERS else EXT_AS[router]

    def rpki_addr(self) -> IPv4Address:
        return self.addr('rov_rpki', 'rov_mgmt')

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Menaces sur le routage inter-domaine"), tag="threats")
            + tr("""
BGP (RFC 4271) a été conçu à une époque où les opérateurs se faisaient confiance : un routeur
**croit** ce que lui annoncent ses pairs. Rien dans le protocole ne vérifie qu'un AS a le droit
d'annoncer un préfixe, ni que le chemin annoncé existe. Les incidents les plus courants :

| incident | ce qui se passe | exemples |
|----------|-----------------|----------|
| **fuite de routes** (*route leak*, RFC 7908) | un AS réannonce des routes qu'il n'aurait pas dû propager (les routes d'un fournisseur à un autre fournisseur, une table complète vers ses fournisseurs) et attire un trafic qu'il ne peut pas acheminer | AS 7007 (1997), Verizon / Cloudflare (2019) |
| **détournement** (*hijack*) | un AS annonce un préfixe qui ne lui appartient pas, par erreur ou pour capter le trafic | Pakistan Telecom / YouTube (2008) |
| **détournement de sous-préfixe** | l'annonce d'un préfixe **plus spécifique** que celui du propriétaire : la plus longue correspondance l'emporte partout | Amazon Route 53 / MyEtherWallet (2018) |
| **attaque de la session** | segments TCP forgés (RST, SYN) visant le port 179 d'un routeur pour couper ou saturer ses sessions | — |
| **déni de service** | un afflux de trafic vers une adresse qui sature les liens de son réseau et de ses fournisseurs | — |

Les protections de ce TP se complètent ; elles font partie des actions recommandées par
[MANRS](https://www.manrs.org) (*Mutually Agreed Norms for Routing Security*) :

- **filtrer** ce que l'on accepte : listes de préfixes construites à partir des bases de routage
  (IRR), **validation de l'origine par RPKI** (section @@ref:rpki@@), limite du nombre de préfixes
  (section @@ref:maxprefix@@) ;
- **protéger les sessions** : GTSM (section @@ref:gtsm@@), authentification TCP, détection rapide des
  pannes (BFD, section @@ref:bfd@@) ;
- **coopérer** contre les attaques : le *blackholing* à distance (section @@ref:rtbh@@).
""")
            + info_subtitle(tr("RPKI et validation de l'origine"), tag="rpki")
            + tr("""
La **RPKI** (*Resource Public Key Infrastructure*, RFC 6480) est une infrastructure de certificats
qui suit l'attribution des ressources Internet : les cinq **RIR** (RIPE NCC, ARIN, APNIC, LACNIC,
AFRINIC) sont les autorités racines (*trust anchors*) et certifient les blocs d'adresses et les
numéros d'AS qu'ils attribuent. Le titulaire d'un bloc signe des **ROA** (*Route Origin
Authorization*, RFC 6482) :

| champ d'une ROA | rôle |
|-----------------|------|
| préfixe | le bloc concerné, par exemple `198.51.100.0/22` |
| `maxLength` | la longueur maximale des préfixes annonçables (`22` : seul le /22 ; `24` : le /22 et tous ses /23 et /24) |
| AS d'origine | le seul AS autorisé à **originer** ces préfixes |

### @@sec:validator@@ Du dépôt au routeur

Les routeurs ne vérifient pas eux-mêmes les signatures : un **validateur** (*relying party* :
rpki-client, Routinator, FORT…) télécharge les dépôts RPKI, vérifie toute la chaîne de certificats
et en tire la liste des **VRP** (*Validated ROA Payloads* : préfixe, longueur maximale, AS). Un
**cache** la sert aux routeurs par le protocole **RPKI-RTR** (RFC 8210) sur TCP : port **323**
officiellement, souvent **3323** ou **8282** pour ne pas lancer le serveur en root. Le cache prévient
les routeurs (*Serial Notify*) dès que la liste change.

Dans ce TP, `rov_rpki` fait tourner **stayrtr** (un serveur RTR) qui sert directement le fichier
`{roa_file}` : ce fichier tient lieu de la RPKI mondiale (les machines n'ont pas accès à l'Internet).
Une ROA y est un objet `"prefix"` / `"maxLength"` / `"asn"` de la liste `"roas"` ; stayrtr relit le
fichier toutes les {refresh} s et garde l'ancienne liste si le fichier n'est plus du JSON valide
(`{log}` le signale).

### @@sec:rov@@ La validation de l'origine (ROV)

Pour chaque route reçue, le routeur compare le préfixe et l'**AS d'origine** (le dernier AS de
l'AS_PATH) aux VRP (RFC 6811) :

| état | condition |
|------|-----------|
| **valid** | une VRP couvre le préfixe, avec cet AS d'origine et une longueur maximale ≥ la longueur du préfixe |
| **invalid** | une VRP au moins couvre le préfixe, mais aucune ne correspond (mauvais AS, ou préfixe trop long) |
| **notfound** | aucune VRP ne couvre le préfixe (son titulaire n'a pas signé de ROA) |

La politique recommandée (RFC 8893, MANRS) est de **rejeter les routes invalides** et de garder les
autres : une grande partie de l'espace d'adressage n'a pas encore de ROA, rejeter les routes
*notfound* couperait l'Internet. Certains opérateurs préfèrent en plus les routes valides.

- Une ROA trop large (`maxLength` supérieur à ce qui est réellement annoncé) laisse la place à un
  détournement de sous-préfixe avec l'origine légitime ; une ROA trop étroite rend **invalides** les
  préfixes plus spécifiques que l'on annonce (ingénierie de trafic). La RFC 9319 recommande de ne
  signer que les longueurs réellement annoncées.
- La ROV ne vérifie **que l'origine** : un AS qui forge un chemin se terminant par l'AS légitime
  (`… 64500 65020`) passe la validation. ASPA (vérification des relations entre AS) et BGPsec
  (chemins signés) traitent ce point.

### @@sec:rpki-frr@@ RPKI avec FRR

`bgpd` doit être lancé avec le module RPKI (`-M rpki` dans `/etc/frr/daemons`, déjà fait sur les
routeurs concernés). Le module récupère les VRP du cache ; une **route-map** décide de leur usage :

```
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1   ! le cache (plusieurs : la plus petite préférence d'abord)
exit
route-map ROV deny 10
 match rpki invalid
exit
route-map ROV permit 20
 match rpki valid
 set local-preference 200
exit
route-map ROV permit 30
exit
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 soft-reconfiguration inbound
  neighbor 198.51.100.1 route-map ROV in
```

- `show rpki cache-connection`, `show rpki cache-server` : l'état de la connexion au cache ;
  `show rpki prefix-table` : les VRP reçues ; `show rpki prefix P [AS]` : les VRP qui **autorisent**
  `P` (une VRP qui le couvre avec un `maxLength` trop court ou un autre AS n'est pas affichée).
- `show bgp ipv4 unicast` marque chaque route `V` (valid), `I` (invalid) ou `N` (notfound) ;
  `show bgp ipv4 unicast P` affiche `rpki validation-state` ; `show bgp ipv4 unicast rpki invalid`
  liste les routes invalides.
- Sans connexion au cache, toutes les routes sont `notfound`. Après un échec de connexion, FRR ne
  réessaie qu'au bout de 10 min (`retry_interval`) : `rpki reset` relance la connexion.
- Quand une VRP change, FRR revalide les routes ; pour réappliquer la route-map d'entrée aux routes
  déjà reçues il lui faut leur copie (`soft-reconfiguration inbound`). Une route **déjà rejetée**
  par `match rpki invalid` ne revient pas d'elle-même quand sa ROA est corrigée : le routeur qui
  l'a rejetée doit la redemander à son pair (`clear bgp A.B.C.D soft in`).
""").format(roa_file=ROA_FILE, refresh=STAYRTR_REFRESH, log=STAYRTR_LOG)
            + info_subtitle(tr("Limiter le nombre de préfixes"), tag="maxprefix")
            + tr("""
Le premier filtre d'une session avec un client est une **liste de préfixes** précise (ses blocs,
tirés des bases de routage IRR avec un outil comme `bgpq4`). En complément, **`maximum-prefix`**
fixe le nombre maximal de préfixes acceptés d'un pair : c'est le filet de sécurité contre une fuite
massive (un client qui réannonce une table complète, un pair qui se trompe de filtre). Les valeurs
publiées dans PeeringDB par les opérateurs servent souvent de référence.

```
router bgp 64512
 address-family ipv4 unicast
  neighbor 203.0.113.2 maximum-prefix 100              ! au-delà de 100 : la session est fermée
  neighbor 203.0.113.2 maximum-prefix 100 80           ! alerte dans le journal à 80 % de la limite
  neighbor 203.0.113.2 maximum-prefix 100 warning-only ! alerte seulement, rien n'est coupé
  neighbor 203.0.113.2 maximum-prefix 100 restart 30   ! rétablissement automatique après 30 min
```

- La limite compte les préfixes **acceptés** (après la route-map d'entrée). Le seuil d'alerte vaut
  75 % par défaut.
- Quand la limite est dépassée, le routeur envoie un `NOTIFICATION` (*Cease / Maximum Number of
  Prefixes Reached*) et ferme la session, qui reste fermée : `show bgp summary` affiche
  **`Idle (PfxCt)`**, le journal (`/var/log/frr/frr.log`) un message `%MAXPFXEXCEED` avec le nombre de
  préfixes reçus. Elle ne se rétablit qu'avec `clear bgp A.B.C.D` (une fois le pair corrigé), ou
  automatiquement avec `restart`.
- `neighbor X maximum-prefix-out N` limite dans l'autre sens ce que l'on annonce à un pair.
""")
            + info_subtitle(tr("GTSM : protéger les sessions"), tag="gtsm")
            + tr("""
Une session BGP est une connexion TCP : un attaquant qui connaît les adresses des deux routeurs peut
forger des segments (RST pour la couper, SYN en masse pour saturer le processeur du routeur) depuis
n'importe où dans l'Internet. Le **GTSM** (*Generalized TTL Security Mechanism*, RFC 5082) s'appuie
sur un fait simple : chaque routeur traversé décrémente le TTL, et personne ne peut envoyer un paquet
avec un TTL supérieur à 255.

- Les deux pairs émettent leurs paquets BGP avec un **TTL de 255** (au lieu de 1 en eBGP par
  défaut) ;
- chacun **rejette** les paquets reçus dont le TTL est inférieur à **256 − N**, N étant le nombre de
  sauts configuré : un pair directement connecté (`hops 1`) doit arriver avec un TTL de 255, un pair
  à deux sauts (`hops 2`) avec 254 au moins. Un paquet forgé à plusieurs sauts de là arrive avec un
  TTL trop petit et le noyau le jette avant même TCP (option de socket `IP_MINTTL`).

```
router bgp 64512
 neighbor 198.51.100.1 ttl-security hops 1          ! pair directement connecté
 neighbor 192.0.2.7 ttl-security hops 2             ! pair à deux sauts (entre loopbacks)
```

- `ttl-security` et `ebgp-multihop` sont **incompatibles** (FRR refuse : *ebgp-multihop and
  ttl-security cannot be configured together*) : `ttl-security hops N` remplace `ebgp-multihop`.
- Les **deux côtés** doivent l'activer : le côté qui l'exige rejette les paquets émis avec un TTL de
  1 (ou celui d'`ebgp-multihop`) par l'autre ; la session ne s'établit pas (`Active` ou `Idle`).
- Un routeur qui a échoué réessaie d'ouvrir la session toutes les 120 s par défaut (`neighbor X timers
  connect N`) ; `clear bgp A.B.C.D` relance une tentative aussitôt.
- GTSM se combine avec l'authentification de la session : TCP MD5 (`neighbor X password`, RFC 2385)
  ou, plus récent, TCP-AO (RFC 5925).
""")
            + info_subtitle(tr("RTBH : le blackholing déclenché à distance"), tag="rtbh")
            + tr("""
Face à une attaque par déni de service, un client voit ses liens saturés par un trafic qu'il ne
peut pas filtrer lui-même : il est déjà arrivé. Le **RTBH** (*Remotely Triggered Black Hole*,
RFC 5635) lui permet de demander à son fournisseur de **jeter, à l'entrée de son réseau, tout le
trafic à destination de l'adresse attaquée** : le reste de ses services est sauvé, au prix de
l'adresse attaquée elle-même.

- Le client annonce la route de l'adresse attaquée (un /32) avec la communauté bien connue
  **BLACKHOLE**, **65535:666** (RFC 7999 ; `blackhole` dans FRR).
- Le fournisseur accepte ces /32 **seulement dans l'espace d'adresses du client** (sinon un client
  pourrait faire disparaître l'adresse de n'importe qui) et seulement avec la communauté ; il change
  leur prochain saut pour une adresse « poubelle » et ne les annonce pas plus loin (`no-export`).
- Le noyau Linux jette ce qui est routé vers une interface factice (`dummy`) : une adresse du réseau
  d'une telle interface sert de prochain saut poubelle (l'équivalent de `Null0` des équipements
  dédiés). Avec FRR, le prochain saut doit être dans ce réseau connecté : une route BGP dont le
  prochain saut est résolu par une route `blackhole` statique reste **inactive** (zebra ne
  l'installe pas, le trafic suit alors la route du préfixe plus large).

```
bgp community-list standard BLACKHOLE seq 5 permit blackhole
ip prefix-list CUST-HOSTS seq 5 permit 203.0.113.0/24 ge 32
route-map FROM-CUST permit 5
 match ip address prefix-list CUST-HOSTS
 match community BLACKHOLE
 set ip next-hop 192.0.2.2
 set community no-export additive
exit
```

- Deux clauses `match` dans une même séquence doivent être **toutes deux** vraies.
- FRR ajoute de lui-même `no-export` à une route reçue avec la communauté BLACKHOLE (`show bgp
  ipv4 unicast P` : *inform peer to blackhole prefix*), mais l'installe comme une route ordinaire : le
  rejet du trafic est l'affaire de la politique du routeur.
- Une modification d'une route-map déjà appliquée prend effet au bout de quelques secondes ;
  `clear bgp A.B.C.D soft in` la réapplique aussitôt.
- Variantes : RTBH sur la **source** (avec le contrôle uRPF), et **FlowSpec** (RFC 8955), qui
  diffuse des règles de filtrage plus fines (protocole, ports) au lieu d'une route.
""")
            + info_subtitle(tr("BFD : détecter vite une panne"), tag="bfd")
            + tr("""
BGP ne s'aperçoit d'une **panne silencieuse** (le lien reste actif mais ne transmet plus rien : un
commutateur intermédiaire en panne, un équipement de transmission) qu'à l'expiration du *hold time*,
**180 s** par défaut : pendant tout ce temps, le trafic part dans le vide. **BFD** (*Bidirectional
Forwarding Detection*, RFC 5880 et 5881) échange des paquets UDP très fréquents (port 3784) entre les
deux routeurs et prévient BGP dès que `detect-multiplier` paquets consécutifs manquent : temps de
détection = intervalle × multiplicateur (300 ms × 3 = 900 ms par défaut).

```
bfd
 profile FAST
  transmit-interval 100
  receive-interval 100
  detect-multiplier 3
 exit
exit
router bgp 64512
 neighbor 198.51.100.1 bfd profile FAST
```

`bfdd` doit être lancé (`bfdd=yes` dans `/etc/frr/daemons`). `show bfd peers` affiche les sessions
BFD, leur état et les intervalles négociés ; `show bgp neighbors A.B.C.D` la session BFD du pair. Quand
BFD tombe, BGP ferme la session et retire ses routes : le trafic bascule aussitôt sur un autre chemin.
BFD doit être activé **des deux côtés**. Avec un seul côté, la session BFD reste `down` : une session
BGP déjà établie le reste, mais sans cette surveillance ; une session BGP à ouvrir reste en `Idle`
jusqu'à ce que la session BFD soit établie.
""")
            + info_subtitle(tr("FRR et vtysh"), tag="frr")
            + tr("""
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer).

```
show bgp ipv4 unicast summary              # sessions, état (Established, Active, Idle (PfxCt)…), préfixes reçus
show bgp ipv4 unicast                      # table BGP, états RPKI (V/I/N), meilleur chemin (>)
show bgp ipv4 unicast P                    # détail d'un préfixe : chemins, communautés, état RPKI
show bgp neighbors A.B.C.D                 # détail d'une session : TTL, limites, BFD, dernière fermeture
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast neighbors A.B.C.D received-routes   # avec soft-reconfiguration inbound
show rpki cache-connection / prefix-table / prefix P
show bfd peers
clear bgp A.B.C.D [soft in|soft out]       # couper / réappliquer les politiques
show ip route                              # table de routage (B = BGP)
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *RPKI*,
*Maximum-prefix*, *Communities*, *BFD*).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `ip route` sur un routeur : les routes BGP portent `proto bgp` ; `ip route get A` donne la route
  choisie pour une adresse ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP et leur **TTL** ; `tcpdump -ni ethX udp port
  3784` : BFD ;
- `/var/log/frr/frr.log` : ouvertures et fermetures des sessions, alertes de `maximum-prefix`.

| symptôme | causes à vérifier |
|----------|-------------------|
| `show rpki cache-connection` : pas de connexion | adresse ou port du cache, cache arrêté, échec ancien (`rpki reset`) |
| route invalide encore présente | route-map pas appliquée à ce pair, `match rpki` absent, revalidation sans `soft-reconfiguration inbound` (`clear bgp X soft in`) |
| route corrigée encore rejetée chez un pair | il doit la redemander (`clear bgp X soft in` de son côté) |
| session `Idle (PfxCt)` | limite `maximum-prefix` dépassée : corriger le pair puis `clear bgp X` |
| session `Active` ou `Idle` avec un pair qui exige GTSM | `ttl-security` absent ou mauvais nombre de sauts, `ebgp-multihop` resté configuré |
| route BGP présente mais trafic non jeté | prochain saut non résolu par un réseau connecté, route-map pas réappliquée |
""")
        )

    # -- configurations --------------------------------------------------------------

    def _bgp_block(self, router: str, neighbors: List[dict], networks=(), router_lines=(), af_lines=()) -> List[str]:
        """frr.conf lines of ``router bgp``: each neighbour is ``{'ip', 'as', 'desc', 'router': [...],
        'in': map, 'out': map, 'af': [...]}`` (the lists hold the words after ``neighbor IP``)."""
        lines = [f"router bgp {self.as_of(router)}", f" bgp router-id {self.lo(router)}"]
        lines += [f" {x}" for x in router_lines]
        for n in neighbors:
            lines.append(f" neighbor {n['ip']} remote-as {n['as']}")
            if n.get('desc'):
                lines.append(f" neighbor {n['ip']} description {n['desc']}")
            lines += [f" neighbor {n['ip']} {x}" for x in n.get('router', [])]
        lines.append(" address-family ipv4 unicast")
        lines += [f"  network {p}" for p in networks]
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

    def _given_lines(self, r: str) -> List[str]:
        """frr.conf lines of *r* at start (blackhole routes, filters, BGP, RPKI, BFD)."""
        d, net, addr = self.data, self.net, self.addr
        all_map = ["route-map ALL permit 10", "exit", "!"]
        retry = [f"timers connect {CONNECT_RETRY}"]
        lines: List[str] = []
        if r == 'rov_r1':
            lines += [f"ip route {net('rov_own')} blackhole", f"ip route {net('rov_te')} blackhole", "!",
                      f"ip prefix-list OWN seq 5 permit {net('rov_own')}",
                      f"ip prefix-list OWN seq 10 permit {net('rov_te')}", "!",
                      "route-map OWN permit 10", " match ip address prefix-list OWN", "exit", "!",
                      "route-map FROM-PROVIDER permit 10", "exit", "!"] + all_map
            lines += self._bgp_block(r, [
                self._peer(r, 'rov_isp1', 'rov_l1', 'ISP1', **{'in': 'FROM-PROVIDER', 'out': 'OWN'}),
                self._peer(r, 'rov_isp2', 'rov_l2', 'ISP2', **{'in': 'FROM-PROVIDER', 'out': 'OWN'}),
                self._peer(r, 'rov_peer', 'rov_l3', 'PEER', out='OWN')],
                networks=(net('rov_own'), net('rov_te')))
        elif r == 'rov_isp1':
            prefixes = [net(p) for p in ('rov_v1', 'rov_n1', 'rov_h', 'rov_m24')]
            lines += [f"ip route {p} blackhole" for p in prefixes] + ["!"]
            lines += [f"ip prefix-list FORGED seq 5 permit {net('rov_m24')}", "!",
                      "route-map OUT permit 10", " match ip address prefix-list FORGED",
                      f" set as-path prepend {EXT_AS['rov_isp2']}", "exit", "!",
                      "route-map OUT permit 20", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'rov_r1', 'rov_l1', 'CUSTOMER', out='OUT')], networks=prefixes)
        elif r == 'rov_isp2':
            prefixes = [net(p) for p in ('rov_h', 'rov_m', 'rov_v2')]
            own = EXT_AS['rov_isp2']
            lines += [f"ip route {p} blackhole" for p in prefixes] + ["!"]
            lines += ["route-map OUT permit 10", f" set as-path prepend {own} {own}", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'rov_r1', 'rov_l2', 'CUSTOMER', out='OUT')], networks=prefixes)
        elif r == 'rov_peer':
            lines += [f"ip route {net('rov_p')} blackhole", "!",
                      "route-map ROV deny 10", " match rpki invalid", "exit", "!",
                      "route-map ROV permit 20", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'rov_r1', 'rov_l3', 'PEER', **{
                'in': 'ROV', 'af': ['soft-reconfiguration inbound']})], networks=(net('rov_p'),))
            lines += ["rpki", f" rpki cache tcp {self.rpki_addr()} {RTR_PORT} preference 1", "exit", "!"]
        elif r == 'pfx_r1':
            lines += [f"ip route {net('pfx_own')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'pfx_isp', 'pfx_l1', 'ISP'),
                                         self._peer(r, 'pfx_c1', 'pfx_l2', 'CUSTOMER1'),
                                         self._peer(r, 'pfx_c2', 'pfx_l3', 'CUSTOMER2')],
                                     networks=(net('pfx_own'),))
        elif r == 'pfx_isp':
            lines += [f"ip route {net('pfx_isp')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'pfx_r1', 'pfx_l1', 'CUSTOMER', router=retry)],
                                     networks=(net('pfx_isp'),))
        elif r == 'pfx_c1':
            prefixes = [net(p) for p in PFX_C1]
            lines += [f"ip route {p} blackhole" for p in prefixes] + ["!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'pfx_r1', 'pfx_l2', 'PROVIDER', router=retry)],
                                     networks=prefixes)
        elif r == 'pfx_c2':
            # its two prefixes, and a table it should never have passed on (redistributed statics)
            prefixes = [net(p) for p in PFX_C2] + leaked_prefixes(net('pub'))
            lines += [f"ip route {p} blackhole" for p in prefixes] + ["!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'pfx_r1', 'pfx_l3', 'PROVIDER', router=retry)],
                                     af_lines=("redistribute static",))
        elif r == 'gtsm_r1':
            lines += [f"ip route {net('gtsm_own')} blackhole",
                      f"ip route {self.lo('gtsm_par')}/32 {addr('gtsm_mid', 'gtsm_l2')}", "!"] + all_map
            lines += self._bgp_block(r, [
                self._peer(r, 'gtsm_isp', 'gtsm_l1', 'ISP'),
                {'ip': self.lo('gtsm_par'), 'as': EXT_AS['gtsm_par'], 'desc': 'PARTNER', 'in': 'ALL', 'out': 'ALL',
                 'router': ['update-source lo', 'ebgp-multihop 2']}], networks=(net('gtsm_own'),))
        elif r == 'gtsm_isp':
            lines += [f"ip route {net('gtsm_isp')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'gtsm_r1', 'gtsm_l1', 'CUSTOMER',
                                                    router=retry + ['ttl-security hops 1'])],
                                     networks=(net('gtsm_isp'),))
        elif r == 'gtsm_par':
            lines += [f"ip route {net('gtsm_par')} blackhole",
                      f"ip route {self.lo('gtsm_r1')}/32 {addr('gtsm_mid', 'gtsm_l3')}", "!"] + all_map
            lines += self._bgp_block(r, [{'ip': self.lo('gtsm_r1'), 'as': d.our_as, 'desc': 'PARTNER', 'in': 'ALL',
                                          'out': 'ALL', 'router': retry + ['update-source lo', 'ttl-security hops 2']}],
                                     networks=(net('gtsm_par'),))
        elif r == 'bh_r1':
            lines += [f"ip route {net('bh_own')} blackhole", "!",
                      f"ip prefix-list CUSTOMER seq 5 permit {net('bh_cust')}", "!",
                      "route-map FROM-CUSTOMER permit 10", " match ip address prefix-list CUSTOMER", "exit", "!"]
            lines += all_map
            lines += self._bgp_block(r, [self._peer(r, 'bh_isp', 'bh_l1', 'ISP'),
                                         self._peer(r, 'bh_cust', 'bh_l2', 'CUSTOMER', **{
                                             'in': 'FROM-CUSTOMER', 'af': ['default-originate']})],
                                     networks=(net('bh_own'),))
        elif r == 'bh_isp':
            lines += [f"ip route {net('bh_isp')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'bh_r1', 'bh_l1', 'CUSTOMER', router=retry)],
                                     networks=(net('bh_isp'),))
        elif r == 'bh_cust':
            victim, bogus = self.data.ips.bh_srv_victim.ip, self.host('bh_isp')
            lines += [f"ip route {victim}/32 {iface('bh_cust', 'bh_lan')}",
                      f"ip route {bogus}/32 {addr('bh_r1', 'bh_l2')}", "!",
                      f"ip prefix-list RTBH seq 5 permit {victim}/32",
                      f"ip prefix-list RTBH seq 10 permit {bogus}/32", "!",
                      "route-map TO-PROVIDER permit 10", " match ip address prefix-list RTBH",
                      " set community blackhole", "exit", "!",
                      "route-map TO-PROVIDER permit 20", "exit", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'bh_r1', 'bh_l2', 'PROVIDER', router=retry, out='TO-PROVIDER')],
                                     networks=(net('bh_cust'), f"{victim}/32", f"{bogus}/32"))
        elif r == 'bfd_r1':
            lines += [f"ip route {net('bfd_own')} blackhole", "!",
                      "route-map FROM-ISP1 permit 10", f" set local-preference {VALID_LOCAL_PREF}", "exit", "!"]
            lines += all_map
            lines += self._bgp_block(r, [self._peer(r, 'bfd_isp1', 'bfd_l1', 'ISP1', router=retry, **{
                                             'in': 'FROM-ISP1'}),
                                         self._peer(r, 'bfd_isp2', 'bfd_l2', 'ISP2')], networks=(net('bfd_own'),))
        elif r == 'bfd_isp1':
            lines += [f"ip route {net('bfd_svc')} blackhole", "!"] + all_map
            lines += ["bfd", f" profile {BFD_PROFILE}", f"  transmit-interval {d.bfd_interval}",
                      f"  receive-interval {d.bfd_interval}", f"  detect-multiplier {d.bfd_multiplier}", " exit",
                      "exit", "!"]
            lines += self._bgp_block(r, [self._peer(r, 'bfd_r1', 'bfd_l1', 'CUSTOMER', router=retry)],
                                     networks=(net('bfd_svc'),))
        elif r == 'bfd_isp2':
            lines += [f"ip route {net('bfd_svc')} blackhole", "!"] + all_map
            lines += self._bgp_block(r, [self._peer(r, 'bfd_r1', 'bfd_l2', 'CUSTOMER', router=retry)],
                                     networks=(net('bfd_svc'),))
        return lines

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf of *router*."""
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {router}", "log file /var/log/frr/frr.log", "!"]
        return "\n".join(lines + self._given_lines(router)) + "\n"

    def _daemons(self, router: str) -> str:
        rpki, bfd = router in RPKI_ROUTERS, site_of(router) == 'bfd'
        return FRR_DAEMONS.format(rpki=" (module RPKI)" if rpki else "", bfd=" et bfdd" if bfd else "",
                                  bfdd="yes" if bfd else "no", module=" -M rpki" if rpki else "")

    def roas(self, fixed: bool = False) -> List[dict]:
        """The ROAs of the validator's file: the students' /22 is signed with maxLength 22 (the
        mistake of part 1) or, *fixed*, 24 (its /24 of traffic engineering becomes valid)."""
        d, net = self.data, self.net
        return [
            {"prefix": str(net('rov_v1')), "maxLength": 24, "asn": EXT_AS['rov_isp1']},
            {"prefix": str(net('rov_h')), "maxLength": 24, "asn": EXT_AS['rov_isp2']},
            {"prefix": str(net('rov_m')), "maxLength": 22, "asn": EXT_AS['rov_isp2']},
            {"prefix": str(net('rov_v2')), "maxLength": 24, "asn": EXT_AS['rov_isp2']},
            {"prefix": str(net('rov_own')), "maxLength": 24 if fixed else 22, "asn": d.our_as},
        ]

    def roa_file(self, fixed: bool = False) -> str:
        roas = ",\n".join("    " + json.dumps(r) for r in self.roas(fixed))
        return "{\n  \"roas\": [\n" + roas + "\n  ]\n}\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1, allow_error: bool = False):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step, allow_error=allow_error)

    # -- reference solutions, one per part (texts shown by the instructor solutions) ------

    def solution_rov(self) -> Dict[str, List[str]]:
        d, addr = self.data, self.addr
        isp1, isp2 = addr('rov_isp1', 'rov_l1'), addr('rov_isp2', 'rov_l2')
        return {'rov_r1': [
            "rpki", f"rpki cache tcp {self.rpki_addr()} {RTR_PORT} preference 1", "exit",
            "route-map RPKI-IN deny 10", "match rpki invalid", "exit",
            "route-map RPKI-IN permit 20", "match rpki valid", f"set local-preference {VALID_LOCAL_PREF}", "exit",
            "route-map RPKI-IN permit 30", "exit",
            f"router bgp {d.our_as}", "address-family ipv4 unicast",
            f"neighbor {isp1} soft-reconfiguration inbound", f"neighbor {isp2} soft-reconfiguration inbound",
            f"neighbor {isp1} route-map RPKI-IN in", f"neighbor {isp2} route-map RPKI-IN in",
            "exit-address-family", "exit"]}

    def solution_pfx(self) -> Dict[str, List[str]]:
        d, addr = self.data, self.addr
        limit = f"maximum-prefix {d.pfx_limit} {d.pfx_threshold}"
        return {'pfx_r1': [f"router bgp {d.our_as}", "address-family ipv4 unicast",
                           f"neighbor {addr('pfx_c1', 'pfx_l2')} {limit}",
                           f"neighbor {addr('pfx_c2', 'pfx_l3')} {limit}", "exit-address-family", "exit"]}

    def solution_gtsm(self) -> Dict[str, List[str]]:
        d = self.data
        isp, par = self.addr('gtsm_isp', 'gtsm_l1'), self.lo('gtsm_par')
        return {'gtsm_r1': [f"router bgp {d.our_as}", f"neighbor {isp} ttl-security hops 1",
                            f"no neighbor {par} ebgp-multihop", f"neighbor {par} ttl-security hops 2", "exit"]}

    def solution_bh(self) -> Dict[str, List[str]]:
        return {'bh_r1': [
            "bgp community-list standard BLACKHOLE seq 5 permit blackhole",
            f"ip prefix-list CUSTOMER-HOSTS seq 5 permit {self.net('bh_cust')} ge 32",
            "route-map FROM-CUSTOMER permit 5", "match ip address prefix-list CUSTOMER-HOSTS",
            "match community BLACKHOLE", f"set ip next-hop {DISCARD_NEXT_HOP}", "set community no-export additive",
            "exit"]}

    def solution_bfd(self) -> Dict[str, List[str]]:
        d = self.data
        return {'bfd_r1': ["bfd", f"profile {BFD_PROFILE}", f"transmit-interval {d.bfd_interval}",
                           f"receive-interval {d.bfd_interval}", f"detect-multiplier {d.bfd_multiplier}", "exit",
                           "exit", f"router bgp {d.our_as}",
                           f"neighbor {self.addr('bfd_isp1', 'bfd_l1')} bfd profile {BFD_PROFILE}", "exit"],
                'bfd_isp1': [f"router bgp {EXT_AS['bfd_isp1']}",
                             f"neighbor {self.addr('bfd_r1', 'bfd_l1')} bfd profile {BFD_PROFILE}", "exit"]}

    # -- applying the solutions ----------------------------------------------------

    def _apply(self, solution: Dict[str, List[str]], step: int = 1):
        for r, cmds in solution.items():
            self._vtysh(r, *cmds, step=step)

    def _apply_rov(self):
        self._apply(self.solution_rov())
        self.file('rov_rpki', ROA_FILE, self.roa_file(fixed=True))
        # once the cache has served the corrected file: rov_peer asks for the routes it had rejected
        self.cmd('rov_r1', f"sleep {STAYRTR_REFRESH + 5}; vtysh -c 'clear bgp * soft in'", step=2,
                 timeout=STAYRTR_REFRESH + 30)
        self.cmd('rov_peer', f"sleep {STAYRTR_REFRESH + 5}; vtysh -c 'clear bgp * soft in'", step=2,
                 timeout=STAYRTR_REFRESH + 30)

    def _apply_gtsm(self):
        self._apply(self.solution_gtsm())
        # the providers wait in OpenSent on their own attempt (the OPEN of gtsm_r1, sent with a TTL of
        # 1, was dropped) and only accept a new connection after up to three minutes: start again on both sides
        self.cmd('gtsm_r1', f"vtysh -c 'clear bgp {self.addr('gtsm_isp', 'gtsm_l1')}' "
                            f"-c 'clear bgp {self.lo('gtsm_par')}'", step=2)
        for r in ('gtsm_isp', 'gtsm_par'):
            self.cmd(r, "vtysh -c 'clear bgp *'", step=2)

    def _apply_bh(self):
        self._apply(self.solution_bh())
        self.cmd('bh_r1', f"vtysh -c 'clear bgp {self.addr('bh_cust', 'bh_l2')} soft in'", step=2)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in MACHINES:
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in FRR_ROUTERS or m == 'gtsm_mid'))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_content)
        for r in FRR_ROUTERS + ['gtsm_mid']:
            self.cmd(r, f"ip addr add {getattr(d.ips, f'{r}_lo')} dev lo")
        # the public addresses: the source of bfd_r1's pings, the service (both providers), the
        # address of bh_isp's network that bh_cust asks to blackhole
        self.cmd('bfd_r1', f"ip addr add {self.host('bfd_own')}/32 dev lo")
        for r in ('bfd_isp1', 'bfd_isp2'):
            self.cmd(r, f"ip addr add {self.host('bfd_svc')}/32 dev lo")
        self.cmd('bh_isp', f"ip addr add {self.host('bh_isp')}/32 dev lo")
        self.cmd('bh_r1', f"ip link add {DISCARD_IFACE} type dummy && ip addr add {DISCARD_NET} dev {DISCARD_IFACE}"
                          f" && ip link set {DISCARD_IFACE} up")
        self.cmd(BRIDGE, "ip link add br0 type bridge && ip link set eth0 master br0 && ip link set eth1 master br0"
                         " && ip link set br0 up")
        self.cmd(BRIDGE, UNCUT_CMD)
        # the validator first (step 1): a router whose first connection fails waits 10 minutes
        self.cmd('rov_rpki', "mkdir -p /etc/stayrtr")
        self.file('rov_rpki', ROA_FILE, self.roa_file())
        self.cmd('rov_rpki', f"cd /tmp && setsid -f stayrtr -bind :{RTR_PORT} -cache {ROA_FILE} -checktime=false "
                             f"-refresh {STAYRTR_REFRESH} -metrics.addr 127.0.0.1:9847 > {STAYRTR_LOG} 2>&1; "
                             f"for i in $(seq 40); do ss -ltn | grep -q ':{RTR_PORT} ' && break; sleep 0.25; done")
        for r in FRR_ROUTERS:
            self.file(r, "/etc/frr/daemons", self._daemons(r), permissions=0o640, owner="frr:frr", step=2)
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(r, "systemctl start frr", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (RPKI)", en="Part 1: solution (RPKI)",
                                                  de="Teil 1: Lösung (RPKI)"))
    def solve_rov(self):
        self._apply_rov()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (maximum-prefix)",
                                                  en="Part 2: solution (maximum-prefix)",
                                                  de="Teil 2: Lösung (maximum-prefix)"))
    def solve_pfx(self):
        self._apply(self.solution_pfx())
        self.cmd('pfx_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (GTSM)", en="Part 3: solution (GTSM)",
                                                  de="Teil 3: Lösung (GTSM)"))
    def solve_gtsm(self):
        self._apply_gtsm()
        self.cmd('gtsm_r1', f"sleep {CONVERGE_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (RTBH)", en="Part 4: solution (RTBH)",
                                                  de="Teil 4: Lösung (RTBH)"))
    def solve_bh(self):
        self._apply_bh()
        self.cmd('bh_r1', f"sleep {CONVERGE_WAIT}", step=3)

    @sre_state(user_allowed=False, description=tr("Bonus : solution (BFD)", en="Bonus: solution (BFD)",
                                                  de="Bonus: Lösung (BFD)"))
    def solve_bfd(self):
        self._apply(self.solution_bfd())
        self.cmd('bfd_r1', f"sleep {CONVERGE_WAIT}", step=2)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part: every grade element is at its maximum when the state
        returns.  Form questions are filled through cheat_answers."""
        self._apply_rov()
        self._apply(self.solution_pfx())
        self._apply_gtsm()
        self._apply_bh()
        self._apply(self.solution_bfd())
        self.cmd('pfx_r1', f"sleep {CONVERGE_WAIT}", step=3)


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


_OPENERS = ("router ", "interface ", "route-map ", "address-family ", "profile ")


def _vtysh_text(solution: Dict[str, List[str]]) -> Dict[str, str]:
    """The reference configuration of a part, as vtysh sessions (one block per router), one text per
    language (the French one has a space before the colon); the lines inside a block (``router``,
    ``route-map``, ``address-family``, ``rpki``, ``bfd``...) are indented."""
    blocks = []
    for router, cmds in solution.items():
        body, depth = ["configure terminal"], 1
        for c in cmds:
            if c in ("exit", "exit-address-family"):
                depth = max(1, depth - 1)
                body.append(" " * depth + c)
                continue
            body.append(" " * depth + c)
            if c.startswith(_OPENERS) or c in ("rpki", "bfd"):
                depth += 1
        blocks.append((router, "\n".join(body + ["end", "write"])))
    return {lang: "\n\n".join(f"`{router}`{colon}\n\n```\n{body}\n```" for router, body in blocks)
            for lang, colon in (('fr', " :"), ('en', ":"), ('de', ":"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value (a tr() text, the result of
    _vtysh_text) gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _join(separator: str, items):
    """``separator.join(items)`` for plain strings and tr() texts (``str.join`` refuses translated texts)."""
    text = ""
    for k, item in enumerate(items):
        text = (text + separator if k else text) + item
    return text


def _running_config(grade: Grade0, router: str) -> Dict:
    """The parsed running configuration of *router*; the empty shape before the results (or when
    vtysh fails)."""
    return get_frr_running_config(grade, router, allow_error=True) or parse_frr_config("")


def _ping_outage(output: str, interval: float = PING_INTERVAL):
    """(replies, longest outage in s) of a ``ping -i`` output: the largest gap of icmp_seq."""
    seqs = sorted({int(n) for n in re.findall(r'icmp_seq=(\d+)', output or '')})
    if not seqs:
        return 0, None
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])]
    return len(seqs), max(gaps or [0]) * interval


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

        def peer_up(summary: Dict, peer) -> Dict:
            p = (summary.get('peers') or {}).get(str(peer)) or {}
            return p if p.get('established') else {}

        # ---------------- diagnostics kept in the archive -------------------------
        for r in STUDENT_ROUTERS:
            self.test(r, 'vtysh -c "show running-config"', allow_error=True)
        self.test('rov_rpki', f"cat {ROA_FILE}; tail -5 {STAYRTR_LOG}", allow_error=True)

        # ---------------- what the elements read ----------------------------------
        isp1, isp2 = addr('rov_isp1', 'rov_l1'), addr('rov_isp2', 'rov_l2')
        rov_cfg = _running_config(self, 'rov_r1')
        rov_conn = get_rpki_cache_connection(self, 'rov_r1')
        rov_vrps = get_rpki_prefix_table(self, 'rov_r1')
        rov_routes = get_bgp_routes(self, 'rov_r1', allow_error=True)
        rov_k = get_kernel_routes(self, 'rov_r1', allow_error=True)
        # rov_peer asks rov_r1 again for its routes (a route rejected as invalid never comes back
        # by itself once its ROA is fixed), then reads them at step 2
        self.test('rov_peer', "vtysh -c 'clear bgp * soft in'; sleep 2", allow_error=True)
        rov_peer_te = get_bgp_prefix(self, 'rov_peer', net('rov_te'), step=2, allow_error=True)
        rov_peer_own = get_bgp_prefix(self, 'rov_peer', net('rov_own'), step=2, allow_error=True)

        c1, c2 = addr('pfx_c1', 'pfx_l2'), addr('pfx_c2', 'pfx_l3')
        pfx_cfg = _running_config(self, 'pfx_r1')
        pfx_sum = get_bgp_summary(self, 'pfx_r1', allow_error=True)
        pfx_isp_routes = get_bgp_routes(self, 'pfx_isp', allow_error=True)

        gisp, gpar = addr('gtsm_isp', 'gtsm_l1'), lo('gtsm_par')
        gtsm_cfg = _running_config(self, 'gtsm_r1')
        gtsm_sum = get_bgp_summary(self, 'gtsm_r1', allow_error=True)
        gtsm_routes = get_bgp_routes(self, 'gtsm_r1', allow_error=True)

        victim, control, bogus = d.ips.bh_srv_victim.ip, d.ips.bh_srv_control.ip, host('bh_isp')
        bh_routes = get_bgp_routes(self, 'bh_r1', allow_error=True)
        # the whole table has no communities: the detail of the /32
        bh_victim = get_bgp_prefix(self, 'bh_r1', f"{victim}/32", allow_error=True)
        bh_k = get_kernel_routes(self, 'bh_r1', allow_error=True)
        bh_isp_routes = get_bgp_routes(self, 'bh_isp', allow_error=True)
        bh_ping_victim = self._ping('bh_isp', victim, source=bogus)
        bh_ping_control = self._ping('bh_isp', control, source=bogus)
        bh_ping_bogus = self._ping('bh_r1', bogus)

        bfd_isp1 = addr('bfd_isp1', 'bfd_l1')
        bfd_cfg = _running_config(self, 'bfd_r1')
        bfd_peers = get_bfd_peers(self, 'bfd_r1')
        # the failover measure: reset any cut left by an interrupted evaluation, then, at step 2,
        # bfd_r1 pings the service while the bridge drops everything for CUT_SECONDS
        self.test(BRIDGE, UNCUT_CMD, allow_error=True)
        self.test(BRIDGE, f"sleep 1; echo '{CUT_TABLE}' | nft -f - && sleep {CUT_SECONDS}; {UNCUT_CMD}",
                  step=2, timeout=CUT_SECONDS + 20, allow_error=True)
        bfd_ping_out, _code = self.test(
            'bfd_r1', f"ping -I {host('bfd_own')} -i {PING_INTERVAL} -c {PING_COUNT} -W 1 {host('bfd_svc')}",
            step=2, timeout=CUT_SECONDS + 20, allow_error=True)

        # ---------------- texts shared by the questions ---------------------------
        sites = [('rov', tr("1 — validation de l'origine (RPKI)"),
                  tr("`rov_r1`, `rov_rpki` (le validateur) ; `rov_isp1`, `rov_isp2`, `rov_peer` sans terminal")),
                 ('pfx', tr("2 — limiter les préfixes reçus"),
                  tr("`pfx_r1` ; `pfx_isp`, `pfx_c1`, `pfx_c2` sans terminal")),
                 ('gtsm', "3 — GTSM", tr("`gtsm_r1` ; `gtsm_isp`, `gtsm_mid`, `gtsm_par` sans terminal")),
                 ('bh', "4 — RTBH", tr("`bh_r1` ; `bh_isp`, `bh_cust`, `bh_srv` sans terminal")),
                 ('bfd', "bonus — BFD", tr("`bfd_r1`, `bfd_isp1` ; `bfd_isp2`, le pont `bfd_sw` sans terminal"))]
        site_rows = _join("\n", ("| " + part + f" | `{site}_*` | " + machines + " |" for site, part, machines in sites))
        members: Dict[str, list] = {}
        for m, nets in MACHINE_IFACES.items():
            for i, n in enumerate(nets):
                if m == BRIDGE or m == 'bh_srv':
                    continue
                key = COLLISION_DOMAINS.get(n, n)
                members.setdefault(key, []).append(f"`{m}` eth{i} (`{addr(m, n)}`)")
        members['bh_lan'].append(tr("`bh_srv` (`{victim}` et `{control}`)").format(victim=victim, control=control))
        address_rows = [f"| `{n}` | `{net(n) if n != 'bh_lan' else net('bh_cust')}` | " + _join(", ", v) + " |"
                        for n, v in members.items()]
        address_rows += [f"| `{site}_lo` | `{net(site + '_lo')}` | "
                         + ", ".join(f"`{r}` `{lo(r)}`" for r in FRR_ROUTERS + ['gtsm_mid'] if site_of(r) == site)
                         + " |" for site in SITE_NUMBER]
        addressing = _join("\n", address_rows)
        as_rows = "\n".join(f"| `{r}` | {asn} |" for r, asn in EXT_AS.items())

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="4ca6c605f65d06c4",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente les menaces sur BGP et les protections de ce TP
(RPKI et validation de l'origine, `maximum-prefix`, GTSM, RTBH, BFD), leur configuration avec FRR
et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site. Les
  autres routeurs appartiennent à d'autres opérateurs (vos fournisseurs, vos clients, un pair) : vous
  n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` : configurez-les avec `vtysh`. Toutes les
  sessions BGP de vos routeurs existent déjà, avec leurs politiques (route-maps `ALL`, `OWN`…) ; chaque
  partie leur ajoute une protection.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `rov_isp1-eth0` désigne l'adresse de l'interface `eth0` de
  `rov_isp1`, `gtsm_par-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP (les
vôtres comme ceux des autres AS) sont pris dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
RPKI, BFD, configuration), les tables de routage, et lance des `ping`. Elle coupe aussi pendant
{cut} s le lien de `bfd_r1` vers `bfd_isp1` (bonus).
"""), site_rows=site_rows, our_as=d.our_as, as_rows=as_rows, pub=net('pub'), addressing=addressing,
               cut=CUT_SECONDS)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_rov`, `solve_pfx`, `solve_gtsm`, `solve_bh` et `solve_bfd` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes et attend la convergence (environ 40 s) puis
remplit tous les formulaires : une évaluation lancée dès son retour donne tous les points, bonus
compris.

Le validateur `rov_rpki` fait tourner `stayrtr` sur le fichier `{roa_file}` (relu toutes les
{refresh} s, journal `{log}`). S'il a été arrêté :
`cd /tmp && setsid -f stayrtr -bind :{port} -cache {roa_file} -checktime=false -refresh {refresh}
-metrics.addr 127.0.0.1:9847 > {log} 2>&1`, puis `rpki reset` sur `rov_r1` et `rov_peer`.
""").format(roa_file=ROA_FILE, refresh=STAYRTR_REFRESH, log=STAYRTR_LOG, port=RTR_PORT)),
        )

        # =====================================================================
        # Part 1 — route origin validation (rov)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("rov"), tr("Partie 1 — validation de l'origine par RPKI (site rov)"))
        roa_rows = "\n".join(f"| `{r['prefix']}` | {r['maxLength']} | {r['asn']} |" for r in ns.roas())
        self.question_dummy(
            section=self.section(0),
            title=tr("Validation de l'origine par RPKI"),
            hash="e3f06ecf1dc1122e",
            description=tr("""
`rov_r1` a deux fournisseurs, `rov_isp1` (AS {as1}) et `rov_isp2` (AS {as2}), et un pair,
`rov_peer` (AS {asp}). Il annonce votre bloc `{own}` et, pour l'ingénierie de trafic, le /24 `{te}`.
Le validateur `rov_rpki` (`{rpki}`, réseau d'administration `rov_mgmt`) sert en RTR, sur le port
**{port}**, les ROA du fichier `{roa_file}` (section @@ref:validator@@) :

| préfixe | maxLength | AS d'origine |
|---------|-----------|--------------|
{roa_rows}

`rov_peer` est déjà connecté au validateur et **rejette les routes invalides**.

1. **Observation.** Sur `rov_r1`, regardez les routes reçues (`show bgp ipv4 unicast`) : par où passe
   le trafic vers `{h}` ? vers `{m24}` (`ip route get`) ? Qui annonce ces préfixes, avec quel AS
   d'origine ? Que dit `show rpki cache-connection` ?
2. **Connexion au cache.** Connectez `rov_r1` au validateur (section @@ref:rpki-frr@@) et vérifiez
   qu'il a reçu les VRP (`show rpki prefix-table`). Quel est l'état de validation de chaque route ?
3. **Politique.** Sur les sessions de **vos deux fournisseurs**, appliquez en entrée la politique
   suivante : rejeter les routes **invalid**, donner aux routes **valid** une `local-preference` de
   **{lp}**, garder les routes **notfound** telles quelles. Activez aussi `soft-reconfiguration
   inbound` sur ces deux sessions. Vérifiez la table de `rov_r1` et `ip route get` pour `{h}` et
   `{m24}`.
4. **Votre ROA.** Votre `{te}` est rejeté par `rov_peer` : avec `show rpki prefix {te} {our_as}` et
   `show rpki prefix-table` sur `rov_r1`, trouvez pourquoi. Corrigez la ROA de votre bloc dans
   `{roa_file}` sur `rov_rpki` (le fichier est relu toutes les {refresh} s) pour que votre /22
   **et** votre /24 soient valides.
""").format(as1=EXT_AS['rov_isp1'], as2=EXT_AS['rov_isp2'], asp=EXT_AS['rov_peer'], own=net('rov_own'),
            te=net('rov_te'), rpki=ns.rpki_addr(), port=RTR_PORT, roa_file=ROA_FILE, roa_rows=roa_rows,
            h=net('rov_h'), m24=net('rov_m24'), lp=VALID_LOCAL_PREF, our_as=d.our_as, refresh=STAYRTR_REFRESH)
            + hint(tr("""
**Indice 1.** Le bloc de configuration de la section @@ref:rpki-frr@@ sert de modèle pour le cache et
la route-map ; la section @@ref:rov@@ dit quand une route est valide, invalide ou sans ROA. Le format de
`{roa}` et ce que fait stayrtr quand le fichier change sont dans la section @@ref:validator@@.
""").format(roa=ROA_FILE))
            + hint(tr("""
**Indice 2.**

- `No connection to RPKI cache server.` : vérifiez l'adresse et le port de la ligne `rpki cache`, puis
  tapez `rpki reset`. Une fois la connexion établie, `show bgp ipv4 unicast` met une lettre `V`, `I` ou
  `N` devant chaque route.
- Votre route-map prend la place de `FROM-PROVIDER` chez les deux fournisseurs. Elle a une séquence par
  cas et se termine par un refus implicite : si `{n1}` a disparu de la table, il manque la dernière
  séquence, `permit` sans `match`.
- `show rpki prefix {te} {our_as}` n'affiche rien : aucune ROA n'autorise cette route. Cherchez dans
  `show rpki prefix-table` celle qui contient ce préfixe et regardez ses longueurs, minimale et
  maximale.
- Après la correction du fichier, `{log}` de `rov_rpki` dit `New update` ou, si le JSON est faux,
  `Error updating`.
""").format(n1=net('rov_n1'), te=net('rov_te'), our_as=d.our_as, log=STAYRTR_LOG), level=2)
            + hint(tr("""
**Indice 3.** Sur `rov_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `rov_rpki`, seule la longueur maximale de la ligne de `{own}` change, avec un éditeur ou ainsi :

```
sed -i 's|"{own}", "maxLength": 22|"{own}", "maxLength": 24|' {roa}
grep '"{own}"' {roa}
```

{refresh} s plus tard, `tail -2 {log}` sur `rov_rpki` montre la mise à jour ; vérifiez alors sur
`rov_r1` :

```
vtysh -c "show rpki prefix {te} {our_as}"
vtysh -c "show bgp ipv4 unicast"
```

La première commande affiche maintenant une ROA, et la seconde un `V` devant `{own}` et devant `{te}`.
""").format(conf="\n".join(ns.solution_rov()['rov_r1']), our_as=d.our_as, own=net('rov_own'),
                  te=net('rov_te'), roa=ROA_FILE, log=STAYRTR_LOG, refresh=STAYRTR_REFRESH), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sur `rov_rpki`, la ROA de `{own}` passe à `"maxLength": 24` :

```
{fixed}
```

Au départ, `rov_isp1` annonce `{h}` avec l'origine {as1} (chemin plus court que celui de `rov_isp2`,
qui ajoute deux fois son AS) : le trafic part chez lui, c'est un **détournement d'origine**
(`invalid` : la ROA autorise l'AS {as2}). Il annonce aussi `{m24}` avec l'origine **{as2}** forgée
(`{as1} {as2}`) : la plus longue correspondance l'emporte sur le `{m}` légitime de `rov_isp2`. L'origine
est la bonne, mais la ROA de `{m}` limite la longueur à 22 : `invalid` aussi. Après la politique, `{h}`
passe par `rov_isp2` (`{isp2}`), `{m24}` disparaît et le trafic suit `{m}`. La revalidation par
`rov_peer` demande un `clear bgp * soft in` de son côté : l'évaluation le fait.

Évaluation : `rov_cache_conf` (1), `rov_cache_up` (2), `rov_vrps` (1), `rov_hijack` (3 : plus de
chemin de `rov_isp1` pour `{h}`, meilleur chemin par `rov_isp2`), `rov_subprefix` (3 : `{m24}` rejeté,
`{m}` par `rov_isp2`), `rov_kernel` (2), `rov_notfound` (2 : `{n1}` toujours accepté), `rov_valid_pref`
(2 : local-preference {lp} des routes valides), `rov_roa` (4 : `{te}` et `{own}` valides et acceptés
par `rov_peer`).
"""), solution=_vtysh_text(ns.solution_rov()), own=net('rov_own'), fixed=json.dumps(ns.roas(True)[-1]),
            h=net('rov_h'), m24=net('rov_m24'), m=net('rov_m'), as1=EXT_AS['rov_isp1'], as2=EXT_AS['rov_isp2'],
            isp2=isp2, n1=net('rov_n1'), lp=VALID_LOCAL_PREF, te=net('rov_te'))),
        )
        cheat_rov = {'port': str(RTR_PORT), 'origin': str(EXT_AS['rov_isp2']), 'state': 'invalid',
                     'why': 'maxlength', 'refresh': 'softin'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site rov"),
            hash="7eb9a4c7d5a8bdb2",
            description=tr("""
- port TCP du protocole RPKI-RTR de `rov_rpki` : @@{{port:[0-9]+}}@@
- seul AS autorisé à originer `{h}` : @@{{origin:[0-9]+}}@@
- état de validation du chemin de `{h}` reçu de `rov_isp1` :
  @@{{state:>valid>>>valid|invalid>>>invalid|notfound>>>notfound}}@@
- `{m24}` annoncé par `rov_isp1` est invalide car :
  @@{{why:>son AS d'origine n'est pas celui de la ROA>>>origin|il est plus long que le maxLength de la ROA>>>maxlength|aucune ROA ne le couvre>>>noroa|sa signature est expirée>>>expired}}@@
- après la correction d'une ROA, un routeur qui avait rejeté la route la récupère :
  @@{{refresh:>tout seul, dès la notification du cache>>>auto|avec clear bgp X soft in de son côté>>>softin|seulement après un redémarrage de bgpd>>>restart|jamais : il faut une nouvelle ROA>>>never}}@@
""").format(h=net('rov_h'), m24=net('rov_m24'))
            + hint(tr("""
**Indice 1.** Le port et l'AS autorisé pour `{h}` sont dans l'énoncé de la question 1 (la phrase sur
le validateur et le tableau des ROA). Les états et leurs conditions sont dans le tableau de la section
@@ref:rov@@ ; ce qui arrive à une route déjà rejetée est dans le dernier point de la section
@@ref:rpki-frr@@.
""").format(h=net('rov_h')))
            + hint(tr("""
**Indice 2.**

- L'AS d'origine est le dernier de l'AS_PATH. `{h}` a deux chemins : celui de `rov_isp1` est la ligne
  dont le prochain saut est `{isp1}`.
- Pour `{m24}`, cherchez dans les ROA celle dont le préfixe le contient, puis comparez séparément l'AS
  d'origine et la longueur : un seul des deux ne convient pas.
- Votre route-map retire les routes rejetées de la table. Avec `soft-reconfiguration inbound`, elles
  restent visibles dans `received-routes`, avec leur AS_PATH.
""").format(h=net('rov_h'), m24=net('rov_m24'), isp1=isp1), level=2)
            + hint(tr("""
**Indice 3.** Sur `rov_r1`, une fois le cache connecté et `soft-reconfiguration inbound` en place :

```
vtysh -c "show rpki prefix-table"
vtysh -c "show bgp ipv4 unicast neighbors {isp1} received-routes"
```

Pour `{h}`, puis pour `{m24}`, prenez dans la première sortie la ligne qui contient le préfixe (adresse,
longueurs minimale et maximale, AS) et dans la seconde le dernier AS de la colonne `Path`, et appliquez
le tableau de la section @@ref:rov@@. Pour la dernière réponse, qui a encore la route après un rejet :
le routeur qui l'a refusée, ou son pair ?
""").format(h=net('rov_h'), m24=net('rov_m24'), isp1=isp1), level=3)
            + instructor(tr("""
**Solution.** **{port}** ; **{as2}** ; **invalid** ; **plus long que le maxLength** (origine {as2}
forgée, mais la ROA de `{m}` dit 22) ; **avec `clear bgp X soft in`** (une route rejetée n'est plus
connue du routeur : il doit la redemander).

Évaluation : `rov_q_port`, `rov_q_origin` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `rov_q_state`, `rov_q_why`, `rov_q_refresh` (1 chacun).
""").format(port=RTR_PORT, as2=EXT_AS['rov_isp2'], m=net('rov_m'))),
            cheat_answers={"final": cheat_rov, "solve_rov": cheat_rov},
        )
        h_paths = rov_routes.get(str(net('rov_h')), [])
        hijack_ok = (bool(h_paths) and not bgp_paths(rov_routes, net('rov_h'), peer=isp1)
                     and best_via(rov_routes, net('rov_h'), isp2))
        self.add_grade_element(
            title=no_tr("rov_cache_conf"), max_grade=1, grade_part=part1,
            grade=int(any(s['host'] == str(ns.rpki_addr()) and s['port'] == RTR_PORT
                          for s in rov_cfg['rpki']['cache_servers'])),
            description=tr("rov_r1 configuré avec le cache RPKI"),
        )
        self.add_grade_element(
            title=no_tr("rov_cache_up"), max_grade=2, grade_part=part1, grade=2 * int(rov_conn['connected']),
            description=tr("rov_r1 connecté au cache RPKI"),
        )
        self.add_grade_element(
            title=no_tr("rov_vrps"), max_grade=1, grade_part=part1,
            grade=int(any(v['prefix'] == str(net('rov_h')) and v['asn'] == EXT_AS['rov_isp2'] for v in rov_vrps)),
            description=tr("VRP reçues par rov_r1"),
        )
        self.add_grade_element(
            title=no_tr("rov_hijack"), max_grade=3, grade_part=part1, grade=3 * int(hijack_ok),
            description=tr("détournement d'origine rejeté"),
        )
        self.add_grade_element(
            title=no_tr("rov_subprefix"), max_grade=3, grade_part=part1,
            grade=3 * int(str(net('rov_m24')) not in rov_routes and str(net('rov_m24')) not in rov_k
                          and best_via(rov_routes, net('rov_m'), isp2)),
            description=tr("détournement de sous-préfixe rejeté"),
        )
        self.add_grade_element(
            title=no_tr("rov_kernel"), max_grade=2, grade_part=part1,
            grade=2 * int(gateways(rov_k, net('rov_h')) == [str(isp2)]),
            description=tr("le trafic vers le préfixe détourné suit le chemin légitime"),
        )
        self.add_grade_element(
            title=no_tr("rov_notfound"), max_grade=2, grade_part=part1,
            grade=2 * int(hijack_ok and best_via(rov_routes, net('rov_n1'), isp1)),
            description=tr("les routes notfound restent acceptées"),
        )
        self.add_grade_element(
            title=no_tr("rov_valid_pref"), max_grade=2, grade_part=part1,
            grade=2 * int(hijack_ok and all(bgp_best_path(rov_routes, net(p)).get('locprf') == VALID_LOCAL_PREF
                                            for p in ('rov_v1', 'rov_v2'))
                          and bgp_best_path(rov_routes, net('rov_n1')).get('locprf') in (None, 100)),
            description=tr("routes valides préférées"),
        )
        te_paths, own_paths = rov_peer_te['paths'], rov_peer_own['paths']
        self.add_grade_element(
            title=no_tr("rov_roa"), max_grade=4, grade_part=part1,
            grade=4 * int(any(p['rpki'] == 'valid' for p in te_paths) and any(p['rpki'] == 'valid' for p in own_paths)),
            description=tr("ROA corrigée : votre /24 accepté par rov_peer"),
        )
        self.add_grade_element(
            title=no_tr("rov_q_port"), max_grade=1, grade_part=part1, grade=int(_int(q1.get('port')) == RTR_PORT),
            description=tr("port RPKI-RTR"),
        )
        self.add_grade_element(
            title=no_tr("rov_q_origin"), max_grade=1, grade_part=part1,
            grade=int(_int(q1.get('origin')) == EXT_AS['rov_isp2']), description=tr("AS d'origine autorisé"),
        )
        for key, label in (('state', tr("état de validation d'un détournement")),
                           ('why', tr("cause de l'invalidité d'un sous-préfixe")),
                           ('refresh', tr("retour d'une route rejetée"))):
            self.add_grade_element(
                title=no_tr(f"rov_q_{key}"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                grade=int(_norm(q1.get(key)) == cheat_rov[key]), description=label,
            )

        # =====================================================================
        # Part 2 — maximum-prefix (pfx)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("pfx"), tr("Partie 2 — limiter les préfixes reçus (site pfx)"))
        leak = leaked_prefixes(net('pub'))
        c1_prefixes = [net(p) for p in PFX_C1]
        self.question_dummy(
            section=self.section(0),
            title=tr("Limiter les préfixes reçus"),
            hash="39c9366318bb8bfb",
            description=tr("""
`pfx_r1` a un fournisseur, `pfx_isp` (AS {asi}), et deux clients : `pfx_c1` (AS {as1}), qui annonce
ses quatre /24 (`{c1a}` à `{c1d}`), et `pfx_c2` (AS {as2}), qui devrait n'annoncer que `{c2a}` et
`{c2b}`. Les sessions des clients acceptent tout ce qu'ils annoncent (route-map `ALL`), et `pfx_r1`
réannonce tout à son fournisseur.

1. **Observation.** Combien de préfixes `pfx_r1` reçoit-il de chaque client (`show bgp ipv4 unicast
   summary`) ? Que réannonce-t-il à `pfx_isp` (`show bgp ipv4 unicast neighbors {isp}
   advertised-routes`) ? D'où viennent les routes de `pfx_c2` (`show bgp ipv4 unicast` : AS_PATH,
   origine `?`) ?
2. **Protection.** Le contrat de chaque client fixe une limite de **{limit}** préfixes : configurez-la
   sur les deux sessions avec une **alerte à {threshold} %** de la limite (section @@ref:maxprefix@@).
   Ni `warning-only` ni `restart` : une session qui dépasse la limite reste fermée.
3. Vérifiez l'état des deux sessions, le message du journal (`/var/log/frr/frr.log`) et ce que reçoit
   maintenant `pfx_isp`.
""").format(asi=EXT_AS['pfx_isp'], as1=EXT_AS['pfx_c1'], as2=EXT_AS['pfx_c2'], c1a=c1_prefixes[0],
            c1d=c1_prefixes[-1], c2a=net('pfx_c2a'), c2b=net('pfx_c2b'), isp=addr('pfx_isp', 'pfx_l1'),
            limit=d.pfx_limit, threshold=d.pfx_threshold)
            + hint(tr("""
**Indice 1.** Les quatre formes de `maximum-prefix`, avec l'effet de chacune, sont dans le bloc de la
section @@ref:maxprefix@@ ; ce que montrent les commandes `show` et le journal une fois la limite
dépassée est décrit juste en dessous.
"""))
            + hint(tr("""
**Indice 2.**

- La ligne porte sur un voisin : il en faut une par client. Elle se termine par deux nombres, la limite
  puis le seuil en pourcentage, écrit sans le signe `%`.
- La session de `pfx_c2` se ferme dès que la ligne est tapée : c'est le résultat demandé. Celle de
  `pfx_c1` doit rester ouverte, avec ses quatre préfixes.
- Dans le journal, cherchez le message `MAXPFXEXCEED`.
- Pour voir l'effet chez le fournisseur, relancez la commande `advertised-routes` de l'étape 1 vers
  `{isp}` : les préfixes de la fuite ont disparu, ceux de `pfx_c1` restent.
""").format(isp=addr('pfx_isp', 'pfx_l1')), level=2)
            + hint(tr("""
**Indice 3.** Sur `pfx_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `pfx_r1` :

```
vtysh -c "show bgp ipv4 unicast summary"
grep MAXPFX /var/log/frr/frr.log
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```
""").format(conf="\n".join(ns.solution_pfx()['pfx_r1']), isp=addr('pfx_isp', 'pfx_l1')), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`pfx_c2` redistribue {count} routes statiques en plus de ses deux préfixes ({total} au total, origine
`incomplete`) : une fuite. Avec la limite, sa session se ferme aussitôt (`Idle (PfxCt)`, journal
`%MAXPFXEXCEED: No. of IPv4 Unicast prefix received from {c2}(pfx_c2) {total} exceed, limit {limit}`) et
les routes disparaissent de `pfx_isp`. `pfx_c1` reste établi (4 préfixes, sous le seuil d'alerte ou
au-dessus selon {threshold} % de {limit}).

Évaluation : `pfx_conf_c1`, `pfx_conf_c2` (2 chacun : limite {limit}, seuil {threshold}, sans
`warning-only` ni `restart`), `pfx_c2_down` (3), `pfx_c1_up` (2 : établi, 4 préfixes), `pfx_leak` (3 : plus
aucune route de la fuite chez `pfx_isp`, les 4 de `pfx_c1` toujours là).
"""), solution=_vtysh_text(ns.solution_pfx()), count=LEAK_COUNT, total=LEAK_COUNT + 2, c2=c2,
            limit=d.pfx_limit, threshold=d.pfx_threshold)),
        )
        cheat_pfx = {'state': 'Idle (PfxCt)', 'count': str(LEAK_COUNT + 2), 'restore': 'clear', 'warning': 'leak'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site pfx"),
            hash="211d0ecfa7afd201",
            description=tr("""
- état affiché pour `pfx_c2` dans `show bgp ipv4 unicast summary` une fois la limite en place :
  @@{state:.+}@@
- nombre de préfixes que `pfx_c2` a envoyés (journal) : @@{count:[0-9]+}@@
- une fois la fuite corrigée chez `pfx_c2`, la session se rétablit :
  @@{restore:>toute seule au bout de 120 s>>>auto|avec clear bgp sur pfx_r1>>>clear|en retirant maximum-prefix seulement>>>remove|jamais>>>never}@@
- avec `warning-only` à la place, la fuite :
  @@{warning:>serait acceptée et réannoncée à pfx_isp>>>leak|serait refusée, la session restant ouverte>>>filtered|fermerait la session après 30 min>>>delayed}@@
""")
            + hint(tr("""
**Indice 1.** L'état est dans la colonne `State/PfxRcd` de la commande citée, le nombre de préfixes
dans le message de `/var/log/frr/frr.log`. Le retour d'une session fermée et l'effet de `warning-only`
sont dans la section @@ref:maxprefix@@ (le bloc et le deuxième point).
"""))
            + hint(tr("""
**Indice 2.**

- La colonne `State/PfxRcd` contient un nombre de préfixes quand la session est établie, un texte
  sinon : recopiez ce texte en entier.
- Le message `MAXPFXEXCEED` contient deux nombres après `{c2}(pfx_c2)` : ce que le pair a envoyé, puis
  votre limite.
- Pour le retour de la session, relisez votre ligne : a-t-elle le mot-clé qui rétablit tout seul ?
- Pour `warning-only`, demandez-vous ce qui arrête encore les routes de `pfx_c2` entre `pfx_r1` et
  `pfx_isp`.
""").format(c2=c2), level=2)
            + hint(tr("""
**Indice 3.** Sur `pfx_r1`, une fois la limite en place :

```
vtysh -c "show bgp ipv4 unicast summary" | grep -E "State|{c2}"
grep MAXPFXEXCEED /var/log/frr/frr.log | tail -1
```

Dans la première sortie, prenez ce qui est écrit sous `State/PfxRcd` pour `{c2}` ; dans la seconde, le
nombre placé juste avant `exceed`. Pour les deux dernières réponses, comparez les commentaires des
lignes du bloc de la section @@ref:maxprefix@@ : `warning-only` change-t-il autre chose que le journal ?
""").format(c2=c2), level=3)
            + instructor(tr("""
**Solution.** **`Idle (PfxCt)`** ; **{total}** ; **avec `clear bgp {c2}`** (la session reste fermée
sans `restart`) ; avec `warning-only`, la fuite **serait acceptée et réannoncée** (une alerte au
journal seulement).

Évaluation : `pfx_q_state`, `pfx_q_count` (1 chacun) et, pour l'enseignant seulement, `pfx_q_restore`,
`pfx_q_warning` (1 chacun).
""").format(total=LEAK_COUNT + 2, c2=c2)),
            cheat_answers={"final": cheat_pfx, "solve_pfx": cheat_pfx},
        )

        def limit_ok(peer) -> bool:
            mp = neighbor(pfx_cfg, peer).get('maximum_prefix') or {}
            return (mp.get('limit') == d.pfx_limit and mp.get('threshold') == d.pfx_threshold
                    and not mp.get('warning_only') and mp.get('restart') is None)

        c2_peer = (pfx_sum.get('peers') or {}).get(str(c2)) or {}
        c1_peer = peer_up(pfx_sum, c1)
        self.add_grade_element(
            title=no_tr("pfx_conf_c1"), max_grade=2, grade_part=part2, grade=2 * int(limit_ok(c1)),
            description=tr("limite de préfixes de pfx_c1"),
        )
        self.add_grade_element(
            title=no_tr("pfx_conf_c2"), max_grade=2, grade_part=part2, grade=2 * int(limit_ok(c2)),
            description=tr("limite de préfixes de pfx_c2"),
        )
        self.add_grade_element(
            title=no_tr("pfx_c2_down"), max_grade=3, grade_part=part2,
            grade=3 * int(bool(c2_peer.get('prefix_limit_exceeded'))),
            description=tr("session de pfx_c2 fermée par la limite"),
        )
        self.add_grade_element(
            title=no_tr("pfx_c1_up"), max_grade=2, grade_part=part2,
            grade=2 * int(limit_ok(c1) and c1_peer.get('pfx_rcd') == len(PFX_C1)),
            description=tr("session de pfx_c1 établie sous la limite"),
        )
        self.add_grade_element(
            title=no_tr("pfx_leak"), max_grade=3, grade_part=part2,
            grade=3 * int(not any(str(p) in pfx_isp_routes for p in leak)
                          and all(str(p) in pfx_isp_routes for p in c1_prefixes)),
            description=tr("la fuite n'atteint plus pfx_isp"),
        )
        self.add_grade_element(
            title=no_tr("pfx_q_state"), max_grade=1, grade_part=part2,
            grade=int('pfxct' in _norm(q2.get('state')).replace(' ', '')), description=tr("état d'une session fermée"),
        )
        self.add_grade_element(
            title=no_tr("pfx_q_count"), max_grade=1, grade_part=part2,
            grade=int(_int(q2.get('count')) == LEAK_COUNT + 2), description=tr("taille de la fuite"),
        )
        for key, label in (('restore', tr("rétablissement de la session")), ('warning', tr("effet de warning-only"))):
            self.add_grade_element(
                title=no_tr(f"pfx_q_{key}"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                grade=int(_norm(q2.get(key)) == cheat_pfx[key]), description=label,
            )

        # =====================================================================
        # Part 3 — GTSM (gtsm)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("gtsm"), tr("Partie 3 — GTSM (site gtsm)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Protéger les sessions avec GTSM"),
            hash="5d90ac011c238c1b",
            description=tr("""
`gtsm_r1` a deux sessions eBGP, qui ne s'établissent pas (`Active` ou `Idle`) :

- avec son fournisseur `gtsm_isp` (AS {asi}, `{isp}`), directement connecté ;
- avec un partenaire, `gtsm_par` (AS {asp}), entre les adresses de bouclage (`{r1lo}` et `{parlo}`) à
  travers le routeur `gtsm_mid` : `gtsm_r1` a pour cela `ebgp-multihop 2` et `update-source lo`.

Les deux opérateurs **exigent GTSM** (section @@ref:gtsm@@), chacun avec le nombre de sauts qui le
sépare de `gtsm_r1`. Ils retentent d'ouvrir la session toutes les {retry} s.

1. **Observation.** Avec `tcpdump -nvi eth0 tcp port 179` puis sur `eth1`, regardez les paquets
   échangés : quels TTL ? Que montrent `show bgp ipv4 unicast summary` et `show bgp neighbors` ?
2. **Configuration.** Activez GTSM sur les deux sessions de `gtsm_r1`, avec le bon nombre de sauts.
3. Vérifiez que les deux sessions s'établissent et que les préfixes `{pisp}` et `{ppar}` sont reçus ;
   observez à nouveau les TTL. Une session peut mettre jusqu'à trois minutes à s'établir : le routeur
   d'en face attend la fin de sa tentative précédente (`OpenSent`), restée sans réponse.
""").format(asi=EXT_AS['gtsm_isp'], isp=gisp, asp=EXT_AS['gtsm_par'], r1lo=lo('gtsm_r1'), parlo=gpar,
            retry=CONNECT_RETRY, pisp=net('gtsm_isp'), ppar=net('gtsm_par'))
            + hint(tr("""
**Indice 1.** La commande, avec un exemple pour un pair directement connecté et un pour un pair joint
par sa loopback, est dans la section @@ref:gtsm@@, comme la règle qui relie le nombre de sauts au TTL
accepté. Lisez aussi le premier point sous l'exemple : il concerne `gtsm_par`.
"""))
            + hint(tr("""
**Indice 2.**

- `% ebgp-multihop and ttl-security cannot be configured together` : la ligne `ttl-security` a été
  refusée. Supprimez d'abord la ligne `ebgp-multihop` de `{par}`, avec `no`.
- Le nombre de sauts n'est pas le même pour les deux pairs : comptez les liens à traverser jusqu'à
  chacun, sur le schéma.
- Un `0` dans la colonne `State/PfxRcd` pour `{par}` ne suffit pas : sans GTSM chez vous, la session
  peut sembler ouverte de votre côté alors qu'aucun préfixe n'arrive.
- Après une configuration juste, les sessions peuvent rester `Idle` environ trois minutes : attendez
  avant de changer autre chose.
""").format(par=gpar), level=2)
            + hint(tr("""
**Indice 3.** Sur `gtsm_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`), dans
cet ordre :

```
{conf}
```

Environ trois minutes plus tard, dans un terminal de `gtsm_r1` :

```
vtysh -c "show running-config" | grep ttl-security
vtysh -c "show bgp ipv4 unicast summary"
```

Les deux voisins ont alors `1` dans la colonne `State/PfxRcd` : chacun annonce un préfixe.
""").format(conf="\n".join(ns.solution_gtsm()['gtsm_r1'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans GTSM, `gtsm_r1` émet ses paquets eBGP avec un TTL de 1 (2 vers `gtsm_par` avec `ebgp-multihop 2`,
qui arrivent avec 1) : `gtsm_isp` exige 255, `gtsm_par` 254 au moins, et les jettent. `ebgp-multihop`
et `ttl-security` sont incompatibles : il faut retirer le premier. Avec `hops 2`, `gtsm_r1` accepte
les paquets qui arrivent avec un TTL ≥ 254 : ceux de `gtsm_par` (255 − 1 saut).

Évaluation : `gtsm_isp_conf` (2), `gtsm_isp_up` (3 : établie grâce à GTSM, `{pisp}` reçu),
`gtsm_par_conf` (2 : `hops 2`, plus d'`ebgp-multihop`), `gtsm_par_up` (3 : établie grâce à GTSM,
`{ppar}` reçu).
"""), solution=_vtysh_text(ns.solution_gtsm()), pisp=net('gtsm_isp'), ppar=net('gtsm_par'))),
        )
        cheat_gtsm = {'minttl': '254', 'sent': '255', 'default': '1', 'oneside': 'active'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site gtsm"),
            hash="f68c2ecc1f8f3533",
            description=tr("""
- TTL minimal des paquets de `gtsm_par` qu'accepte `gtsm_r1` une fois GTSM en place : @@{minttl:[0-9]+}@@
- TTL des paquets BGP émis par un routeur avec GTSM : @@{sent:[0-9]+}@@
- TTL des paquets d'une session eBGP sans GTSM ni `ebgp-multihop` : @@{default:[0-9]+}@@
- si un seul des deux pairs active GTSM, la session :
  @@{oneside:>ne s'établit pas (les paquets de l'autre sont jetés)>>>active|s'établit sans protection>>>open|s'établit puis se ferme toutes les 180 s>>>flap}@@
""")
            + hint(tr("""
**Indice 1.** La règle du TTL minimal, le TTL émis avec GTSM et celui d'une session eBGP ordinaire
sont dans les deux premiers points de la section @@ref:gtsm@@ ; le cas d'un seul côté configuré est dans
le point sur les deux côtés. `tcpdump` sur `gtsm_r1` montre les TTL réels.
"""))
            + hint(tr("""
**Indice 2.**

- Le TTL minimal dépend du nombre de sauts que vous avez configuré pour `{par}`, pas pour l'autre pair.
- Un TTL capturé à l'arrivée a déjà été diminué par `gtsm_mid` : le TTL émis se lit sur les messages BGP
  qui partent de `gtsm_r1`.
- La question sur un seul côté est la situation de départ du site : seuls `gtsm_isp` et `gtsm_par`
  exigeaient GTSM.
""").format(par=gpar), level=2)
            + hint(tr("""
**Indice 3.** Sur `gtsm_r1`, une fois les sessions établies (un message passe toutes les minutes) :

```
timeout 70 tcpdump -nvi eth1 tcp port 179
```

Lisez les paquets suivis de `Keepalive Message`, pas ceux marqués `[R]`, restes d'une tentative
précédente. Le `ttl` est sur la première ligne de chaque paquet, les adresses sur la suivante : `{r1}`
est la source des paquets que vous émettez, `{par}` celle des paquets reçus. Pour le TTL minimal,
appliquez la formule de la section @@ref:gtsm@@ avec le nombre de votre ligne `ttl-security` et comparez
avec les paquets reçus. Pour le TTL sans GTSM, prenez la valeur entre parenthèses dans la même section.
""").format(r1=lo('gtsm_r1'), par=gpar), level=3)
            + instructor(tr("""
**Solution.** **254** (256 − 2) ; **255** ; **1** ; elle **ne s'établit pas**.

Évaluation : `gtsm_q_minttl`, `gtsm_q_sent`, `gtsm_q_default` (1 chacun) et, pour l'enseignant
seulement, `gtsm_q_oneside` (1).
""")),
            cheat_answers={"final": cheat_gtsm, "solve_gtsm": cheat_gtsm},
        )
        isp_conf = neighbor(gtsm_cfg, gisp).get('ttl_security') == 1
        par_n = neighbor(gtsm_cfg, gpar)
        par_conf = par_n.get('ttl_security') == 2 and par_n.get('ebgp_multihop') is None
        self.add_grade_element(
            title=no_tr("gtsm_isp_conf"), max_grade=2, grade_part=part3, grade=2 * int(isp_conf),
            description=tr("GTSM vers gtsm_isp"),
        )
        self.add_grade_element(
            title=no_tr("gtsm_isp_up"), max_grade=3, grade_part=part3,
            grade=3 * int(isp_conf and bool(peer_up(gtsm_sum, gisp)) and str(net('gtsm_isp')) in gtsm_routes),
            description=tr("session avec gtsm_isp établie"),
        )
        self.add_grade_element(
            title=no_tr("gtsm_par_conf"), max_grade=2, grade_part=part3, grade=2 * int(par_conf),
            description=tr("GTSM vers gtsm_par (deux sauts)"),
        )
        self.add_grade_element(
            title=no_tr("gtsm_par_up"), max_grade=3, grade_part=part3,
            grade=3 * int(par_conf and bool(peer_up(gtsm_sum, gpar)) and str(net('gtsm_par')) in gtsm_routes),
            description=tr("session avec gtsm_par établie"),
        )
        for key, value in (('minttl', 254), ('sent', 255), ('default', 1)):
            self.add_grade_element(
                title=no_tr(f"gtsm_q_{key}"), max_grade=1, grade_part=part3, grade=int(_int(q3.get(key)) == value),
                description=tr("TTL de GTSM"),
            )
        self.add_grade_element(
            title=no_tr("gtsm_q_oneside"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get('oneside')) == cheat_gtsm['oneside']), description=tr("GTSM d'un seul côté"),
        )

        # =====================================================================
        # Part 4 — RTBH (bh)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("bh"), tr("Partie 4 — RTBH (site bh)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Blackholing déclenché par un client"),
            hash="7f3fbb07727414b8",
            description=tr("""
`bh_r1` est le fournisseur de `bh_cust` (AS {asc}), dont le réseau `{cust}` héberge le serveur
`bh_srv` (`{victim}` et `{control}`), et le client de `bh_isp` (AS {asi}). La session avec `bh_cust`
n'accepte que son /24 (prefix-list `CUSTOMER`, route-map `FROM-CUSTOMER`).

`{victim}` subit une attaque : `bh_cust` demande son **blackholing** en annonçant `{victim}/32` avec
la communauté **BLACKHOLE** (section @@ref:rtbh@@). Il annonce aussi, par erreur, `{bogus}/32` avec
la même communauté : une adresse du réseau de `bh_isp`, qui n'est pas à lui.

`bh_r1` a une interface factice **`{discard}`** (`{dnet}`) : tout ce qui est routé vers
`{nexthop}` y disparaît.

1. **Observation.** Sur `bh_r1`, que reçoit-on de `bh_cust` (`show bgp ipv4 unicast neighbors {cust_ip}
   received-routes` n'est pas disponible : regardez ce que `bh_cust` annonce avec les compteurs de
   `show bgp ipv4 unicast summary` et `show bgp neighbors {cust_ip}`) ? `ping {victim}` et
   `ping {control}` depuis `bh_r1` passent-ils ?
2. **Configuration.** Sans toucher au reste de la politique, faites accepter par `bh_r1` les /32 que
   `bh_cust` marque avec BLACKHOLE, **uniquement dans `{cust}`**, avec `{nexthop}` comme prochain saut
   et `no-export`.
3. Vérifiez la table BGP et `ip route` sur `bh_r1`, que `ping {victim}` échoue et `ping {control}`
   passe toujours, que `{bogus}/32` a été refusé et que rien n'est annoncé à `bh_isp`.
""").format(asc=EXT_AS['bh_cust'], cust=net('bh_cust'), victim=victim, control=control, asi=EXT_AS['bh_isp'],
            bogus=bogus, discard=DISCARD_IFACE, dnet=DISCARD_NET, nexthop=DISCARD_NEXT_HOP,
            cust_ip=addr('bh_cust', 'bh_l2'))
            + hint(tr("""
**Indice 1.** Le bloc de la section @@ref:rtbh@@ est le modèle : une community-list, une prefix-list
et une séquence de route-map, à ajouter à la route-map `FROM-CUSTOMER` que `bh_r1` a déjà. Les points
sous le bloc disent comment se combinent deux `match`.
"""))
            + hint(tr("""
**Indice 2.**

- Dans `show bgp neighbors {peer}`, `1 accepted prefixes` veut dire que seul le /24 du client est
  accepté pour l'instant.
- `% Network not in table` pour `{victim}/32` : la route est encore refusée. Une prefix-list
  `permit {cust}` seule n'accepte que ce /24 exact : il faut `ge 32` pour les adresses qu'il contient.
- Les deux `match` vont dans la même séquence : séparés, l'un d'eux laisserait passer `{bogus}/32`.
- La route est dans la table mais le `ping` passe encore : regardez le prochain saut avec
  `show bgp ipv4 unicast {victim}/32`, puis `ip route get {victim}`, qui doit dire `dev discard0`.
""").format(cust=net('bh_cust'), victim=victim, bogus=bogus, peer=addr('bh_cust', 'bh_l2')), level=2)
            + hint(tr("""
**Indice 3.** Sur `bh_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

La route-map `FROM-CUSTOMER` est déjà appliquée au client, sa séquence 10 ne change pas. Ensuite, dans
un terminal de `bh_r1` :

```
vtysh -c "clear bgp {peer} soft in"; sleep 2
vtysh -c "show bgp ipv4 unicast"
ip route get {victim}
ping -c 2 -W 1 {victim}; ping -c 2 -W 1 {control}
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La table contient `{victim}/32`, que la dernière commande n'affiche pas ; seul le second `ping` a des
réponses.
""").format(conf="\n".join(ns.solution_bh()['bh_r1']), peer=addr('bh_cust', 'bh_l2'),
                  isp=addr('bh_isp', 'bh_l1'), victim=victim, control=control), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

La séquence 5 passe avant la séquence 10 (le /24 du client) ; ses deux `match` doivent être vrais.
`{victim}/32` est installé `via {nexthop} dev {discard}` : le trafic de l'attaque, qui arrive de
`bh_isp`, est jeté par `bh_r1` ; `{control}` reste joignable (le /24). `{bogus}/32` n'est pas dans
`{cust}` : refusé. FRR ajoute `no-export` de lui-même aux routes BLACKHOLE (le `set community`
l'écrit explicitement).

Évaluation : `bh_accept` (3 : `{victim}/32` accepté avec la communauté), `bh_discard` (3 : route
noyau vers `{discard}`), `bh_drop` (3 : depuis `bh_isp`, `{victim}` ne répond plus, `{control}`
répond), `bh_scope` (3 : `{bogus}/32` refusé, `bh_r1` joint toujours `{bogus}`), `bh_not_exported`
(2 : `bh_isp` ne reçoit pas `{victim}/32`).
"""), solution=_vtysh_text(ns.solution_bh()), victim=victim, nexthop=DISCARD_NEXT_HOP,
            discard=DISCARD_IFACE, control=control, bogus=bogus, cust=net('bh_cust'))),
        )
        cheat_bh = {'community': BLACKHOLE_COMMUNITY, 'rfc': '7999', 'added': 'noexport', 'scope': 'anyone'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site bh"),
            hash="009be88bb38fc6f2",
            description=tr("""
- valeur de la communauté BLACKHOLE (forme `AS:valeur`) : @@{community:[0-9:]+}@@
- numéro de la RFC qui la définit : @@{rfc:[0-9]+}@@
- communauté que FRR ajoute de lui-même à une route reçue avec BLACKHOLE :
  @@{added:>no-export>>>noexport|no-advertise>>>noadvertise|local-AS>>>localas|graceful-shutdown>>>gshut}@@
- `bh_r1` doit limiter ces /32 à l'espace du client, sinon :
  @@{scope:>n'importe quel client pourrait faire jeter le trafic de n'importe qui>>>anyone|la table de routage déborderait>>>size|les sessions se fermeraient (maximum-prefix)>>>maxpfx}@@
""")
            + hint(tr("""
**Indice 1.** La valeur de la communauté et sa RFC sont dans le premier point de la section
@@ref:rtbh@@ ; ce que FRR ajoute, et pourquoi le fournisseur vérifie l'espace d'adresses, sont dans les
autres points. Sur `bh_r1`, `show bgp ipv4 unicast {victim}/32` a une ligne `Community:`.
""").format(victim=victim))
            + hint(tr("""
**Indice 2.**

- FRR affiche les communautés connues par leur nom, pas par leur valeur : la forme `AS:valeur` se lit
  dans le cours.
- La section cite plusieurs RFC, dont celle de la technique du RTBH : prenez celle de la communauté.
- `bh_cust` n'envoie que BLACKHOLE : l'autre nom de la ligne `Community:` a été ajouté par `bh_r1`.
- Pour la dernière réponse, pensez à `{bogus}/32`, que `bh_cust` annonce par erreur : à qui est cette
  adresse, et que deviendrait son trafic ?
""").format(bogus=bogus), level=2)
            + hint(tr("""
**Indice 3.** Sur `bh_r1`, une fois la route acceptée :

```
vtysh -c "show bgp ipv4 unicast {victim}/32"
```

La ligne `Paths:` se termine par `inform peer to blackhole prefix` : FRR a reconnu la communauté.
Cherchez cette phrase dans la section @@ref:rtbh@@ : le même point nomme ce que FRR ajoute alors de
lui-même, avec ou sans votre ligne `set community`. La valeur et la RFC sont côte à côte, entre
parenthèses et en gras, là où la section présente l'annonce du client.
""").format(victim=victim), level=3)
            + instructor(tr("""
**Solution.** **{community}** ; RFC **7999** ; **no-export** ; **n'importe quel client pourrait faire
jeter le trafic de n'importe qui** (ici `{bogus}`).

Évaluation : `bh_q_community`, `bh_q_rfc` (1 chacun) et, pour l'enseignant seulement, `bh_q_added`,
`bh_q_scope` (1 chacun).
""").format(community=BLACKHOLE_COMMUNITY, bogus=bogus)),
            cheat_answers={"final": cheat_bh, "solve_bh": cheat_bh},
        )
        accept_ok = any('blackhole' in [c.lower() for c in p['communities']] for p in bh_victim['paths'])
        victim_k = bh_k.get(f"{victim}/32") or {}
        discard_ok = (any(dev == DISCARD_IFACE for _gw, dev in victim_k.get('nexthops', []))
                      or victim_k.get('type') in ('blackhole', 'unreachable', 'prohibit'))
        self.add_grade_element(
            title=no_tr("bh_accept"), max_grade=3, grade_part=part4, grade=3 * int(accept_ok),
            description=tr("/32 du client accepté avec BLACKHOLE"),
        )
        self.add_grade_element(
            title=no_tr("bh_discard"), max_grade=3, grade_part=part4, grade=3 * int(discard_ok),
            description=tr("route vers l'interface de rejet"),
        )
        self.add_grade_element(
            title=no_tr("bh_drop"), max_grade=3, grade_part=part4,
            grade=3 * int(not bh_ping_victim and bh_ping_control),
            description=tr("trafic vers l'adresse attaquée jeté, le reste passe"),
        )
        self.add_grade_element(
            title=no_tr("bh_scope"), max_grade=3, grade_part=part4,
            grade=3 * int(accept_ok and f"{bogus}/32" not in bh_routes and bh_ping_bogus),
            description=tr("blackholing limité à l'espace du client"),
        )
        self.add_grade_element(
            title=no_tr("bh_not_exported"), max_grade=2, grade_part=part4,
            grade=2 * int(accept_ok and bool(bh_isp_routes) and f"{victim}/32" not in bh_isp_routes),
            description=tr("/32 non annoncé au fournisseur"),
        )
        for key, value in (('community', BLACKHOLE_COMMUNITY), ('rfc', '7999')):
            self.add_grade_element(
                title=no_tr(f"bh_q_{key}"), max_grade=1, grade_part=part4,
                grade=int(_norm(q4.get(key)).replace(' ', '') == value), description=tr("communauté BLACKHOLE"),
            )
        for key, label in (('added', tr("communauté ajoutée par FRR")), ('scope', tr("limite à l'espace du client"))):
            self.add_grade_element(
                title=no_tr(f"bh_q_{key}"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                grade=int(_norm(q4.get(key)) == cheat_bh[key]), description=label,
            )

        # =====================================================================
        # Bonus — BFD (bfd)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("bfd"), tr("Bonus — BFD (site bfd)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : détecter une panne avec BFD"),
            hash="b6ecbb9cfdccb3fb",
            description=tr("""
`bfd_r1` joint le service `{svc}` (annoncé par ses deux fournisseurs) par `bfd_isp1` (AS {as1},
préféré : `local-preference {lp}`) ou, en secours, par `bfd_isp2` (AS {as2}). Le lien vers
`bfd_isp1` traverse le pont `bfd_sw` : quand il tombe en panne, les interfaces restent actives mais
plus rien ne passe. Chaque évaluation **coupe `bfd_sw` pendant {cut} s** et mesure, depuis `bfd_r1`,
l'interruption du trafic vers `{svc}` (un ping toutes les {step} s, depuis `{src}`).

1. Lancez `ping -I {src} -i 0.2 {svc}` sur `bfd_r1`, puis une évaluation : combien de temps le trafic
   est-il interrompu ? Que devient la session BGP avec `bfd_isp1` ? Pourquoi (section @@ref:bfd@@) ?
2. L'opérateur de `bfd_isp1` vous ouvre son routeur : il y a défini un profil BFD **`{profile}`**
   (intervalles de **{interval}** ms, multiplicateur **{mult}**). Créez le même profil sur `bfd_r1` et
   activez BFD avec ce profil sur la session BGP entre `bfd_r1` et `bfd_isp1`, **des deux côtés**.
   Vérifiez `show bfd peers` et `show bgp neighbors`.
3. Relancez une évaluation : l'interruption doit durer moins de {max_outage} s.
""").format(svc=host('bfd_svc'), as1=EXT_AS['bfd_isp1'], lp=VALID_LOCAL_PREF, as2=EXT_AS['bfd_isp2'],
            cut=CUT_SECONDS, step=PING_INTERVAL, src=host('bfd_own'), profile=BFD_PROFILE, interval=d.bfd_interval,
            mult=d.bfd_multiplier, max_outage=int(MAX_OUTAGE))
            + hint(tr("""
**Indice 1.** Le profil et la ligne `neighbor` qui l'utilise sont dans le bloc de la section
@@ref:bfd@@, avec le calcul du temps de détection et ce que fait BGP sans BFD. Le profil de `bfd_isp1`
se lit dans son `show running-config`.
"""))
            + hint(tr("""
**Indice 2.**

- `show bfd peers` vide sur `bfd_r1` : aucun voisin BGP n'utilise encore BFD. Définir le profil ne
  suffit pas, il faut la ligne `neighbor … bfd profile`.
- `Status: down` avec `Remote ID: 0` : l'autre côté ne répond pas. Il faut la même ligne sur `bfd_isp1`,
  dans son propre `router bgp {as1}` (et non {our_as}), avec l'adresse de `bfd_r1` pour voisin.
- Les deux intervalles du profil sont en millisecondes.
- Lisez les intervalles en service dans `show bfd peers` (`Local timers`, `Remote timers`) :
  `show bgp neighbors` affiche les valeurs par défaut même avec un profil.
""").format(as1=EXT_AS['bfd_isp1'], our_as=d.our_as), level=2)
            + hint(tr("""
**Indice 3.** Sur `bfd_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

Sur `bfd_isp1`, qui a déjà le profil, de la même façon :

```
{isp1}
```

Quelques secondes plus tard, sur `bfd_r1` :

```
vtysh -c "show bfd peers" | grep -E "peer|Status|ultiplier|interval"
vtysh -c "show bgp ipv4 unicast summary"
```

La session BFD doit être `Status: up` et la session BGP toujours établie. Lancez alors une évaluation.
""").format(r1="\n".join(ns.solution_bfd()['bfd_r1']), isp1="\n".join(ns.solution_bfd()['bfd_isp1'])), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *hold time* (180 s) : la session reste
établie et le trafic part dans le vide pendant toute la coupure. Tant qu'un seul côté a BFD, la
session BFD est `down` et rien ne change pour la session BGP, déjà établie ; si on la relance
(`clear bgp`), elle reste en `Idle` jusqu'à ce que l'autre côté ait BFD. Avec BFD des deux côtés, la
session tombe au bout de {detection} ms ({mult} × {interval}), les routes de `bfd_isp1` sont
retirées et le trafic passe par `bfd_isp2`. Après la coupure, la session revient en quelques
secondes (`timers connect {retry}`).

Évaluation (bonus) : `bfd_conf` (1 : profil et session), `bfd_up` (2 : session BFD établie avec
`bfd_isp1`), `bfd_failover` (3 : interruption de moins de {max_outage} s pendant la coupure).
"""), solution=_vtysh_text(ns.solution_bfd()), cut=CUT_SECONDS, detection=d.bfd_interval * d.bfd_multiplier,
            mult=d.bfd_multiplier, interval=d.bfd_interval, retry=CONNECT_RETRY, max_outage=int(MAX_OUTAGE))),
        )
        bfd_n = neighbor(bfd_cfg, bfd_isp1)
        profile = bfd_cfg['bfd']['profiles'].get(bfd_n.get('bfd_profile') or '')
        conf_ok = (bool(bfd_n.get('bfd')) and profile is not None
                   and bfd_profile_value(profile, 'transmit_interval') == d.bfd_interval
                   and bfd_profile_value(profile, 'receive_interval') == d.bfd_interval
                   and bfd_profile_value(profile, 'detect_multiplier') == d.bfd_multiplier)
        bfd_up = bool((bfd_peers.get(str(bfd_isp1)) or {}).get('up'))
        replies, outage = _ping_outage(bfd_ping_out)
        self.add_grade_element(
            title=no_tr("bfd_conf"), max_grade=1, grade_part=part5, bonus=True, grade=int(conf_ok),
            description=tr("profil BFD et session BGP"),
        )
        self.add_grade_element(
            title=no_tr("bfd_up"), max_grade=2, grade_part=part5, bonus=True, grade=2 * int(bfd_up),
            description=tr("session BFD établie avec bfd_isp1"),
        )
        self.add_grade_element(
            title=no_tr("bfd_failover"), max_grade=3, grade_part=part5, bonus=True,
            grade=3 * int(bfd_up and replies > 0 and outage is not None and outage < MAX_OUTAGE),
            description=tr("bascule rapide pendant la coupure"),
        )


_TRANSLATIONS = {'en': {
    "BGP : sécuriser les sessions et les annonces (RPKI, maximum-prefix, GTSM, RTBH)": "BGP: securing sessions and announcements (RPKI, maximum-prefix, GTSM, RTBH)",
    """
**Sommaire**
""": """
**Contents**
""",
    "Menaces sur le routage inter-domaine": "Threats to inter-domain routing",
    """
BGP (RFC 4271) a été conçu à une époque où les opérateurs se faisaient confiance : un routeur
**croit** ce que lui annoncent ses pairs. Rien dans le protocole ne vérifie qu'un AS a le droit
d'annoncer un préfixe, ni que le chemin annoncé existe. Les incidents les plus courants :

| incident | ce qui se passe | exemples |
|----------|-----------------|----------|
| **fuite de routes** (*route leak*, RFC 7908) | un AS réannonce des routes qu'il n'aurait pas dû propager (les routes d'un fournisseur à un autre fournisseur, une table complète vers ses fournisseurs) et attire un trafic qu'il ne peut pas acheminer | AS 7007 (1997), Verizon / Cloudflare (2019) |
| **détournement** (*hijack*) | un AS annonce un préfixe qui ne lui appartient pas, par erreur ou pour capter le trafic | Pakistan Telecom / YouTube (2008) |
| **détournement de sous-préfixe** | l'annonce d'un préfixe **plus spécifique** que celui du propriétaire : la plus longue correspondance l'emporte partout | Amazon Route 53 / MyEtherWallet (2018) |
| **attaque de la session** | segments TCP forgés (RST, SYN) visant le port 179 d'un routeur pour couper ou saturer ses sessions | — |
| **déni de service** | un afflux de trafic vers une adresse qui sature les liens de son réseau et de ses fournisseurs | — |

Les protections de ce TP se complètent ; elles font partie des actions recommandées par
[MANRS](https://www.manrs.org) (*Mutually Agreed Norms for Routing Security*) :

- **filtrer** ce que l'on accepte : listes de préfixes construites à partir des bases de routage
  (IRR), **validation de l'origine par RPKI** (section @@ref:rpki@@), limite du nombre de préfixes
  (section @@ref:maxprefix@@) ;
- **protéger les sessions** : GTSM (section @@ref:gtsm@@), authentification TCP, détection rapide des
  pannes (BFD, section @@ref:bfd@@) ;
- **coopérer** contre les attaques : le *blackholing* à distance (section @@ref:rtbh@@).
""": """
BGP (RFC 4271) was designed at a time when operators trusted each other: a router
**believes** what its peers announce to it. Nothing in the protocol checks that an AS is entitled
to announce a prefix, nor that the announced path exists. The most common incidents:

| incident | what happens | examples |
|----------|--------------|----------|
| **route leak** (RFC 7908) | an AS re-announces routes it should not have propagated (the routes of one provider to another provider, a full table to its providers) and attracts traffic it cannot carry | AS 7007 (1997), Verizon / Cloudflare (2019) |
| **hijack** | an AS announces a prefix that does not belong to it, by mistake or to capture the traffic | Pakistan Telecom / YouTube (2008) |
| **sub-prefix hijack** | the announcement of a **more specific** prefix than the owner's: the longest match wins everywhere | Amazon Route 53 / MyEtherWallet (2018) |
| **attack on the session** | forged TCP segments (RST, SYN) aimed at port 179 of a router to cut or overload its sessions | — |
| **denial of service** | a flood of traffic towards an address that saturates the links of its network and of its providers | — |

The protections of this lab complement each other; they are part of the actions recommended by
[MANRS](https://www.manrs.org) (*Mutually Agreed Norms for Routing Security*):

- **filter** what you accept: prefix lists built from the routing registries
  (IRR), **route origin validation with RPKI** (section @@ref:rpki@@), a limit on the number of
  prefixes (section @@ref:maxprefix@@);
- **protect the sessions**: GTSM (section @@ref:gtsm@@), TCP authentication, fast failure
  detection (BFD, section @@ref:bfd@@);
- **cooperate** against attacks: remote *blackholing* (section @@ref:rtbh@@).
""",
    "RPKI et validation de l'origine": "RPKI and route origin validation",
    """
La **RPKI** (*Resource Public Key Infrastructure*, RFC 6480) est une infrastructure de certificats
qui suit l'attribution des ressources Internet : les cinq **RIR** (RIPE NCC, ARIN, APNIC, LACNIC,
AFRINIC) sont les autorités racines (*trust anchors*) et certifient les blocs d'adresses et les
numéros d'AS qu'ils attribuent. Le titulaire d'un bloc signe des **ROA** (*Route Origin
Authorization*, RFC 6482) :

| champ d'une ROA | rôle |
|-----------------|------|
| préfixe | le bloc concerné, par exemple `198.51.100.0/22` |
| `maxLength` | la longueur maximale des préfixes annonçables (`22` : seul le /22 ; `24` : le /22 et tous ses /23 et /24) |
| AS d'origine | le seul AS autorisé à **originer** ces préfixes |

### @@sec:validator@@ Du dépôt au routeur

Les routeurs ne vérifient pas eux-mêmes les signatures : un **validateur** (*relying party* :
rpki-client, Routinator, FORT…) télécharge les dépôts RPKI, vérifie toute la chaîne de certificats
et en tire la liste des **VRP** (*Validated ROA Payloads* : préfixe, longueur maximale, AS). Un
**cache** la sert aux routeurs par le protocole **RPKI-RTR** (RFC 8210) sur TCP : port **323**
officiellement, souvent **3323** ou **8282** pour ne pas lancer le serveur en root. Le cache prévient
les routeurs (*Serial Notify*) dès que la liste change.

Dans ce TP, `rov_rpki` fait tourner **stayrtr** (un serveur RTR) qui sert directement le fichier
`{roa_file}` : ce fichier tient lieu de la RPKI mondiale (les machines n'ont pas accès à l'Internet).
Une ROA y est un objet `"prefix"` / `"maxLength"` / `"asn"` de la liste `"roas"` ; stayrtr relit le
fichier toutes les {refresh} s et garde l'ancienne liste si le fichier n'est plus du JSON valide
(`{log}` le signale).

### @@sec:rov@@ La validation de l'origine (ROV)

Pour chaque route reçue, le routeur compare le préfixe et l'**AS d'origine** (le dernier AS de
l'AS_PATH) aux VRP (RFC 6811) :

| état | condition |
|------|-----------|
| **valid** | une VRP couvre le préfixe, avec cet AS d'origine et une longueur maximale ≥ la longueur du préfixe |
| **invalid** | une VRP au moins couvre le préfixe, mais aucune ne correspond (mauvais AS, ou préfixe trop long) |
| **notfound** | aucune VRP ne couvre le préfixe (son titulaire n'a pas signé de ROA) |

La politique recommandée (RFC 8893, MANRS) est de **rejeter les routes invalides** et de garder les
autres : une grande partie de l'espace d'adressage n'a pas encore de ROA, rejeter les routes
*notfound* couperait l'Internet. Certains opérateurs préfèrent en plus les routes valides.

- Une ROA trop large (`maxLength` supérieur à ce qui est réellement annoncé) laisse la place à un
  détournement de sous-préfixe avec l'origine légitime ; une ROA trop étroite rend **invalides** les
  préfixes plus spécifiques que l'on annonce (ingénierie de trafic). La RFC 9319 recommande de ne
  signer que les longueurs réellement annoncées.
- La ROV ne vérifie **que l'origine** : un AS qui forge un chemin se terminant par l'AS légitime
  (`… 64500 65020`) passe la validation. ASPA (vérification des relations entre AS) et BGPsec
  (chemins signés) traitent ce point.

### @@sec:rpki-frr@@ RPKI avec FRR

`bgpd` doit être lancé avec le module RPKI (`-M rpki` dans `/etc/frr/daemons`, déjà fait sur les
routeurs concernés). Le module récupère les VRP du cache ; une **route-map** décide de leur usage :

```
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1   ! le cache (plusieurs : la plus petite préférence d'abord)
exit
route-map ROV deny 10
 match rpki invalid
exit
route-map ROV permit 20
 match rpki valid
 set local-preference 200
exit
route-map ROV permit 30
exit
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 soft-reconfiguration inbound
  neighbor 198.51.100.1 route-map ROV in
```

- `show rpki cache-connection`, `show rpki cache-server` : l'état de la connexion au cache ;
  `show rpki prefix-table` : les VRP reçues ; `show rpki prefix P [AS]` : les VRP qui **autorisent**
  `P` (une VRP qui le couvre avec un `maxLength` trop court ou un autre AS n'est pas affichée).
- `show bgp ipv4 unicast` marque chaque route `V` (valid), `I` (invalid) ou `N` (notfound) ;
  `show bgp ipv4 unicast P` affiche `rpki validation-state` ; `show bgp ipv4 unicast rpki invalid`
  liste les routes invalides.
- Sans connexion au cache, toutes les routes sont `notfound`. Après un échec de connexion, FRR ne
  réessaie qu'au bout de 10 min (`retry_interval`) : `rpki reset` relance la connexion.
- Quand une VRP change, FRR revalide les routes ; pour réappliquer la route-map d'entrée aux routes
  déjà reçues il lui faut leur copie (`soft-reconfiguration inbound`). Une route **déjà rejetée**
  par `match rpki invalid` ne revient pas d'elle-même quand sa ROA est corrigée : le routeur qui
  l'a rejetée doit la redemander à son pair (`clear bgp A.B.C.D soft in`).
""": """
The **RPKI** (*Resource Public Key Infrastructure*, RFC 6480) is a certificate infrastructure
that follows the allocation of Internet resources: the five **RIRs** (RIPE NCC, ARIN, APNIC, LACNIC,
AFRINIC) are the root authorities (*trust anchors*) and certify the address blocks and the
AS numbers they allocate. The holder of a block signs **ROAs** (*Route Origin
Authorization*, RFC 6482):

| field of a ROA | role |
|----------------|------|
| prefix | the block concerned, for example `198.51.100.0/22` |
| `maxLength` | the maximum length of the prefixes that may be announced (`22`: the /22 only; `24`: the /22 and all its /23 and /24) |
| origin AS | the only AS allowed to **originate** these prefixes |

### @@sec:validator@@ From the repository to the router

The routers do not check the signatures themselves: a **validator** (*relying party*:
rpki-client, Routinator, FORT…) downloads the RPKI repositories, checks the whole certificate chain
and derives from them the list of **VRPs** (*Validated ROA Payloads*: prefix, maximum length, AS). A
**cache** serves it to the routers with the **RPKI-RTR** protocol (RFC 8210) over TCP: port **323**
officially, often **3323** or **8282** so as not to run the server as root. The cache notifies the
routers (*Serial Notify*) as soon as the list changes.

In this lab, `rov_rpki` runs **stayrtr** (an RTR server), which serves the file `{roa_file}`
directly: this file stands in for the worldwide RPKI (the machines have no access to the Internet).
A ROA is a `"prefix"` / `"maxLength"` / `"asn"` object of the `"roas"` list there; stayrtr reads the
file again every {refresh} s and keeps the previous list if the file is no longer valid JSON
(`{log}` reports it).

### @@sec:rov@@ Route origin validation (ROV)

For each route received, the router compares the prefix and the **origin AS** (the last AS of the
AS_PATH) with the VRPs (RFC 6811):

| state | condition |
|-------|-----------|
| **valid** | a VRP covers the prefix, with this origin AS and a maximum length ≥ the length of the prefix |
| **invalid** | at least one VRP covers the prefix, but none matches (wrong AS, or prefix too long) |
| **notfound** | no VRP covers the prefix (its holder has not signed a ROA) |

The recommended policy (RFC 8893, MANRS) is to **reject the invalid routes** and to keep the
others: a large part of the address space has no ROA yet, so rejecting the *notfound* routes would
cut off the Internet. Some operators also prefer the valid routes.

- A ROA that is too broad (`maxLength` greater than what is really announced) leaves room for a
  sub-prefix hijack with the legitimate origin; a ROA that is too narrow makes the more specific
  prefixes one announces (traffic engineering) **invalid**. RFC 9319 recommends signing only the
  lengths that are really announced.
- ROV checks **the origin only**: an AS that forges a path ending with the legitimate AS
  (`… 64500 65020`) passes the validation. ASPA (verification of the relationships between ASes)
  and BGPsec (signed paths) address this point.

### @@sec:rpki-frr@@ RPKI with FRR

`bgpd` must be started with the RPKI module (`-M rpki` in `/etc/frr/daemons`, already done on the
routers concerned). The module fetches the VRPs from the cache; a **route-map** decides how they
are used:

```
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1   ! the cache (several: the lowest preference first)
exit
route-map ROV deny 10
 match rpki invalid
exit
route-map ROV permit 20
 match rpki valid
 set local-preference 200
exit
route-map ROV permit 30
exit
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 soft-reconfiguration inbound
  neighbor 198.51.100.1 route-map ROV in
```

- `show rpki cache-connection`, `show rpki cache-server`: the state of the connection to the cache;
  `show rpki prefix-table`: the VRPs received; `show rpki prefix P [AS]`: the VRPs that **authorise**
  `P` (a VRP that covers it with too short a `maxLength` or with another AS is not displayed).
- `show bgp ipv4 unicast` marks each route `V` (valid), `I` (invalid) or `N` (notfound);
  `show bgp ipv4 unicast P` shows `rpki validation-state`; `show bgp ipv4 unicast rpki invalid`
  lists the invalid routes.
- Without a connection to the cache, every route is `notfound`. After a failed connection, FRR
  retries only after 10 min (`retry_interval`): `rpki reset` restarts the connection.
- When a VRP changes, FRR revalidates the routes; to apply the inbound route-map again to the routes
  already received, it needs a copy of them (`soft-reconfiguration inbound`). A route **already
  rejected** by `match rpki invalid` does not come back by itself when its ROA is fixed: the router
  that rejected it must ask its peer for it again (`clear bgp A.B.C.D soft in`).
""",
    "Limiter le nombre de préfixes": "Limiting the number of prefixes",
    """
Le premier filtre d'une session avec un client est une **liste de préfixes** précise (ses blocs,
tirés des bases de routage IRR avec un outil comme `bgpq4`). En complément, **`maximum-prefix`**
fixe le nombre maximal de préfixes acceptés d'un pair : c'est le filet de sécurité contre une fuite
massive (un client qui réannonce une table complète, un pair qui se trompe de filtre). Les valeurs
publiées dans PeeringDB par les opérateurs servent souvent de référence.

```
router bgp 64512
 address-family ipv4 unicast
  neighbor 203.0.113.2 maximum-prefix 100              ! au-delà de 100 : la session est fermée
  neighbor 203.0.113.2 maximum-prefix 100 80           ! alerte dans le journal à 80 % de la limite
  neighbor 203.0.113.2 maximum-prefix 100 warning-only ! alerte seulement, rien n'est coupé
  neighbor 203.0.113.2 maximum-prefix 100 restart 30   ! rétablissement automatique après 30 min
```

- La limite compte les préfixes **acceptés** (après la route-map d'entrée). Le seuil d'alerte vaut
  75 % par défaut.
- Quand la limite est dépassée, le routeur envoie un `NOTIFICATION` (*Cease / Maximum Number of
  Prefixes Reached*) et ferme la session, qui reste fermée : `show bgp summary` affiche
  **`Idle (PfxCt)`**, le journal (`/var/log/frr/frr.log`) un message `%MAXPFXEXCEED` avec le nombre de
  préfixes reçus. Elle ne se rétablit qu'avec `clear bgp A.B.C.D` (une fois le pair corrigé), ou
  automatiquement avec `restart`.
- `neighbor X maximum-prefix-out N` limite dans l'autre sens ce que l'on annonce à un pair.
""": """
The first filter of a session with a customer is a precise **prefix list** (its blocks, taken from
the IRR routing registries with a tool such as `bgpq4`). In addition, **`maximum-prefix`** sets the
maximum number of prefixes accepted from a peer: it is the safety net against a massive leak (a
customer re-announcing a full table, a peer applying the wrong filter). The values that operators
publish in PeeringDB often serve as a reference.

```
router bgp 64512
 address-family ipv4 unicast
  neighbor 203.0.113.2 maximum-prefix 100              ! beyond 100: the session is closed
  neighbor 203.0.113.2 maximum-prefix 100 80           ! warning in the log at 80% of the limit
  neighbor 203.0.113.2 maximum-prefix 100 warning-only ! warning only, nothing is cut
  neighbor 203.0.113.2 maximum-prefix 100 restart 30   ! automatic recovery after 30 min
```

- The limit counts the **accepted** prefixes (after the inbound route-map). The warning threshold
  is 75% by default.
- When the limit is exceeded, the router sends a `NOTIFICATION` (*Cease / Maximum Number of
  Prefixes Reached*) and closes the session, which stays closed: `show bgp summary` shows
  **`Idle (PfxCt)`**, the log (`/var/log/frr/frr.log`) a `%MAXPFXEXCEED` message with the number of
  prefixes received. It comes back only with `clear bgp A.B.C.D` (once the peer is fixed), or
  automatically with `restart`.
- `neighbor X maximum-prefix-out N` limits, in the other direction, what is announced to a peer.
""",
    "GTSM : protéger les sessions": "GTSM: protecting the sessions",
    """
Une session BGP est une connexion TCP : un attaquant qui connaît les adresses des deux routeurs peut
forger des segments (RST pour la couper, SYN en masse pour saturer le processeur du routeur) depuis
n'importe où dans l'Internet. Le **GTSM** (*Generalized TTL Security Mechanism*, RFC 5082) s'appuie
sur un fait simple : chaque routeur traversé décrémente le TTL, et personne ne peut envoyer un paquet
avec un TTL supérieur à 255.

- Les deux pairs émettent leurs paquets BGP avec un **TTL de 255** (au lieu de 1 en eBGP par
  défaut) ;
- chacun **rejette** les paquets reçus dont le TTL est inférieur à **256 − N**, N étant le nombre de
  sauts configuré : un pair directement connecté (`hops 1`) doit arriver avec un TTL de 255, un pair
  à deux sauts (`hops 2`) avec 254 au moins. Un paquet forgé à plusieurs sauts de là arrive avec un
  TTL trop petit et le noyau le jette avant même TCP (option de socket `IP_MINTTL`).

```
router bgp 64512
 neighbor 198.51.100.1 ttl-security hops 1          ! pair directement connecté
 neighbor 192.0.2.7 ttl-security hops 2             ! pair à deux sauts (entre loopbacks)
```

- `ttl-security` et `ebgp-multihop` sont **incompatibles** (FRR refuse : *ebgp-multihop and
  ttl-security cannot be configured together*) : `ttl-security hops N` remplace `ebgp-multihop`.
- Les **deux côtés** doivent l'activer : le côté qui l'exige rejette les paquets émis avec un TTL de
  1 (ou celui d'`ebgp-multihop`) par l'autre ; la session ne s'établit pas (`Active` ou `Idle`).
- Un routeur qui a échoué réessaie d'ouvrir la session toutes les 120 s par défaut (`neighbor X timers
  connect N`) ; `clear bgp A.B.C.D` relance une tentative aussitôt.
- GTSM se combine avec l'authentification de la session : TCP MD5 (`neighbor X password`, RFC 2385)
  ou, plus récent, TCP-AO (RFC 5925).
""": """
A BGP session is a TCP connection: an attacker who knows the addresses of the two routers can forge
segments (RST to cut it, SYN floods to overload the router's processor) from anywhere on the
Internet. **GTSM** (*Generalized TTL Security Mechanism*, RFC 5082) relies on a simple fact: every
router crossed decrements the TTL, and nobody can send a packet with a TTL greater than 255.

- Both peers send their BGP packets with a **TTL of 255** (instead of 1 by default in eBGP);
- each one **rejects** the packets received with a TTL lower than **256 − N**, N being the
  configured number of hops: a directly connected peer (`hops 1`) must arrive with a TTL of 255, a
  peer two hops away (`hops 2`) with at least 254. A packet forged several hops away arrives with a
  TTL that is too small, and the kernel drops it before it even reaches TCP (socket option
  `IP_MINTTL`).

```
router bgp 64512
 neighbor 198.51.100.1 ttl-security hops 1          ! directly connected peer
 neighbor 192.0.2.7 ttl-security hops 2             ! peer two hops away (between loopbacks)
```

- `ttl-security` and `ebgp-multihop` are **incompatible** (FRR refuses: *ebgp-multihop and
  ttl-security cannot be configured together*): `ttl-security hops N` replaces `ebgp-multihop`.
- **Both sides** must enable it: the side that demands it rejects the packets sent by the other one
  with a TTL of 1 (or that of `ebgp-multihop`); the session does not come up (`Active` or `Idle`).
- A router that failed retries opening the session every 120 s by default (`neighbor X timers
  connect N`); `clear bgp A.B.C.D` starts a new attempt at once.
- GTSM combines with the authentication of the session: TCP MD5 (`neighbor X password`, RFC 2385)
  or, more recent, TCP-AO (RFC 5925).
""",
    "RTBH : le blackholing déclenché à distance": "RTBH: remotely triggered blackholing",
    """
Face à une attaque par déni de service, un client voit ses liens saturés par un trafic qu'il ne
peut pas filtrer lui-même : il est déjà arrivé. Le **RTBH** (*Remotely Triggered Black Hole*,
RFC 5635) lui permet de demander à son fournisseur de **jeter, à l'entrée de son réseau, tout le
trafic à destination de l'adresse attaquée** : le reste de ses services est sauvé, au prix de
l'adresse attaquée elle-même.

- Le client annonce la route de l'adresse attaquée (un /32) avec la communauté bien connue
  **BLACKHOLE**, **65535:666** (RFC 7999 ; `blackhole` dans FRR).
- Le fournisseur accepte ces /32 **seulement dans l'espace d'adresses du client** (sinon un client
  pourrait faire disparaître l'adresse de n'importe qui) et seulement avec la communauté ; il change
  leur prochain saut pour une adresse « poubelle » et ne les annonce pas plus loin (`no-export`).
- Le noyau Linux jette ce qui est routé vers une interface factice (`dummy`) : une adresse du réseau
  d'une telle interface sert de prochain saut poubelle (l'équivalent de `Null0` des équipements
  dédiés). Avec FRR, le prochain saut doit être dans ce réseau connecté : une route BGP dont le
  prochain saut est résolu par une route `blackhole` statique reste **inactive** (zebra ne
  l'installe pas, le trafic suit alors la route du préfixe plus large).

```
bgp community-list standard BLACKHOLE seq 5 permit blackhole
ip prefix-list CUST-HOSTS seq 5 permit 203.0.113.0/24 ge 32
route-map FROM-CUST permit 5
 match ip address prefix-list CUST-HOSTS
 match community BLACKHOLE
 set ip next-hop 192.0.2.2
 set community no-export additive
exit
```

- Deux clauses `match` dans une même séquence doivent être **toutes deux** vraies.
- FRR ajoute de lui-même `no-export` à une route reçue avec la communauté BLACKHOLE (`show bgp
  ipv4 unicast P` : *inform peer to blackhole prefix*), mais l'installe comme une route ordinaire : le
  rejet du trafic est l'affaire de la politique du routeur.
- Une modification d'une route-map déjà appliquée prend effet au bout de quelques secondes ;
  `clear bgp A.B.C.D soft in` la réapplique aussitôt.
- Variantes : RTBH sur la **source** (avec le contrôle uRPF), et **FlowSpec** (RFC 8955), qui
  diffuse des règles de filtrage plus fines (protocole, ports) au lieu d'une route.
""": """
Faced with a denial-of-service attack, a customer sees its links saturated by traffic it cannot
filter itself: the traffic has already arrived. **RTBH** (*Remotely Triggered Black Hole*,
RFC 5635) lets it ask its provider to **drop, at the edge of the provider's network, all the traffic
destined to the attacked address**: the rest of its services is saved, at the cost of the attacked
address itself.

- The customer announces the route of the attacked address (a /32) with the well-known community
  **BLACKHOLE**, **65535:666** (RFC 7999; `blackhole` in FRR).
- The provider accepts these /32s **only within the customer's address space** (otherwise a
  customer could make anybody's address disappear) and only with the community; it changes their
  next hop to a "discard" address and does not announce them any further (`no-export`).
- The Linux kernel drops what is routed to a fake (`dummy`) interface: an address of the network of
  such an interface serves as the discard next hop (the equivalent of `Null0` on dedicated
  equipment). With FRR, the next hop must be in this connected network: a BGP route whose next hop
  is resolved through a static `blackhole` route stays **inactive** (zebra does not install it, and
  the traffic then follows the route of the wider prefix).

```
bgp community-list standard BLACKHOLE seq 5 permit blackhole
ip prefix-list CUST-HOSTS seq 5 permit 203.0.113.0/24 ge 32
route-map FROM-CUST permit 5
 match ip address prefix-list CUST-HOSTS
 match community BLACKHOLE
 set ip next-hop 192.0.2.2
 set community no-export additive
exit
```

- Two `match` clauses in the same sequence must **both** be true.
- FRR adds `no-export` on its own to a route received with the BLACKHOLE community (`show bgp
  ipv4 unicast P`: *inform peer to blackhole prefix*), but installs it like an ordinary route:
  dropping the traffic is up to the router's policy.
- A change to a route-map already applied takes effect after a few seconds;
  `clear bgp A.B.C.D soft in` applies it again at once.
- Variants: RTBH on the **source** (with uRPF checking), and **FlowSpec** (RFC 8955), which
  distributes finer filtering rules (protocol, ports) instead of a route.
""",
    "BFD : détecter vite une panne": "BFD: detecting a failure quickly",
    """
BGP ne s'aperçoit d'une **panne silencieuse** (le lien reste actif mais ne transmet plus rien : un
commutateur intermédiaire en panne, un équipement de transmission) qu'à l'expiration du *hold time*,
**180 s** par défaut : pendant tout ce temps, le trafic part dans le vide. **BFD** (*Bidirectional
Forwarding Detection*, RFC 5880 et 5881) échange des paquets UDP très fréquents (port 3784) entre les
deux routeurs et prévient BGP dès que `detect-multiplier` paquets consécutifs manquent : temps de
détection = intervalle × multiplicateur (300 ms × 3 = 900 ms par défaut).

```
bfd
 profile FAST
  transmit-interval 100
  receive-interval 100
  detect-multiplier 3
 exit
exit
router bgp 64512
 neighbor 198.51.100.1 bfd profile FAST
```

`bfdd` doit être lancé (`bfdd=yes` dans `/etc/frr/daemons`). `show bfd peers` affiche les sessions
BFD, leur état et les intervalles négociés ; `show bgp neighbors A.B.C.D` la session BFD du pair. Quand
BFD tombe, BGP ferme la session et retire ses routes : le trafic bascule aussitôt sur un autre chemin.
BFD doit être activé **des deux côtés**. Avec un seul côté, la session BFD reste `down` : une session
BGP déjà établie le reste, mais sans cette surveillance ; une session BGP à ouvrir reste en `Idle`
jusqu'à ce que la session BFD soit établie.
""": """
BGP notices a **silent failure** (the link stays up but no longer carries anything: a failed
intermediate switch, a piece of transmission equipment) only when the *hold time* expires,
**180 s** by default: all that time, the traffic goes into the void. **BFD** (*Bidirectional
Forwarding Detection*, RFC 5880 and 5881) exchanges very frequent UDP packets (port 3784) between the
two routers and notifies BGP as soon as `detect-multiplier` consecutive packets are missing:
detection time = interval × multiplier (300 ms × 3 = 900 ms by default).

```
bfd
 profile FAST
  transmit-interval 100
  receive-interval 100
  detect-multiplier 3
 exit
exit
router bgp 64512
 neighbor 198.51.100.1 bfd profile FAST
```

`bfdd` must be running (`bfdd=yes` in `/etc/frr/daemons`). `show bfd peers` shows the BFD sessions,
their state and the negotiated intervals; `show bgp neighbors A.B.C.D` the BFD session of the peer.
When BFD goes down, BGP closes the session and withdraws its routes: the traffic switches over to
another path at once. BFD must be enabled **on both sides**. With one side only, the BFD session
stays `down`: a BGP session already established stays up, but without this monitoring; a BGP session
still to be opened stays in `Idle` until the BFD session is established.
""",
    "FRR et vtysh": "FRR and vtysh",
    """
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer).

```
show bgp ipv4 unicast summary              # sessions, état (Established, Active, Idle (PfxCt)…), préfixes reçus
show bgp ipv4 unicast                      # table BGP, états RPKI (V/I/N), meilleur chemin (>)
show bgp ipv4 unicast P                    # détail d'un préfixe : chemins, communautés, état RPKI
show bgp neighbors A.B.C.D                 # détail d'une session : TTL, limites, BFD, dernière fermeture
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast neighbors A.B.C.D received-routes   # avec soft-reconfiguration inbound
show rpki cache-connection / prefix-table / prefix P
show bfd peers
clear bgp A.B.C.D [soft in|soft out]       # couper / réappliquer les politiques
show ip route                              # table de routage (B = BGP)
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *RPKI*,
*Maximum-prefix*, *Communities*, *BFD*).
""": """
The routers run **FRRouting**; they are configured with `vtysh` (`configure terminal`, `write` to
save into `/etc/frr/frr.conf`, `no` in front of a line to remove it).

```
show bgp ipv4 unicast summary              # sessions, state (Established, Active, Idle (PfxCt)…), prefixes received
show bgp ipv4 unicast                      # BGP table, RPKI states (V/I/N), best path (>)
show bgp ipv4 unicast P                    # detail of a prefix: paths, communities, RPKI state
show bgp neighbors A.B.C.D                 # detail of a session: TTL, limits, BFD, last closing
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast neighbors A.B.C.D received-routes   # with soft-reconfiguration inbound
show rpki cache-connection / prefix-table / prefix P
show bfd peers
clear bgp A.B.C.D [soft in|soft out]       # cut / apply the policies again
show ip route                              # routing table (B = BGP)
```

Documentation: [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *RPKI*,
*Maximum-prefix*, *Communities*, *BFD*).
""",
    "Diagnostic": "Troubleshooting",
    """
- `ip route` sur un routeur : les routes BGP portent `proto bgp` ; `ip route get A` donne la route
  choisie pour une adresse ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP et leur **TTL** ; `tcpdump -ni ethX udp port
  3784` : BFD ;
- `/var/log/frr/frr.log` : ouvertures et fermetures des sessions, alertes de `maximum-prefix`.

| symptôme | causes à vérifier |
|----------|-------------------|
| `show rpki cache-connection` : pas de connexion | adresse ou port du cache, cache arrêté, échec ancien (`rpki reset`) |
| route invalide encore présente | route-map pas appliquée à ce pair, `match rpki` absent, revalidation sans `soft-reconfiguration inbound` (`clear bgp X soft in`) |
| route corrigée encore rejetée chez un pair | il doit la redemander (`clear bgp X soft in` de son côté) |
| session `Idle (PfxCt)` | limite `maximum-prefix` dépassée : corriger le pair puis `clear bgp X` |
| session `Active` ou `Idle` avec un pair qui exige GTSM | `ttl-security` absent ou mauvais nombre de sauts, `ebgp-multihop` resté configuré |
| route BGP présente mais trafic non jeté | prochain saut non résolu par un réseau connecté, route-map pas réappliquée |
""": """
- `ip route` on a router: the BGP routes carry `proto bgp`; `ip route get A` gives the route chosen
  for an address;
- `tcpdump -nvi ethX tcp port 179`: the BGP messages and their **TTL**; `tcpdump -ni ethX udp port
  3784`: BFD;
- `/var/log/frr/frr.log`: sessions opening and closing, `maximum-prefix` warnings.

| symptom | causes to check |
|---------|-----------------|
| `show rpki cache-connection`: no connection | address or port of the cache, cache stopped, old failure (`rpki reset`) |
| invalid route still present | route-map not applied to this peer, `match rpki` missing, revalidation without `soft-reconfiguration inbound` (`clear bgp X soft in`) |
| fixed route still rejected at a peer | the peer must ask for it again (`clear bgp X soft in` on its side) |
| session `Idle (PfxCt)` | `maximum-prefix` limit exceeded: fix the peer, then `clear bgp X` |
| session `Active` or `Idle` with a peer that demands GTSM | `ttl-security` missing or wrong number of hops, `ebgp-multihop` still configured |
| BGP route present but traffic not dropped | next hop not resolved through a connected network, route-map not applied again |
""",
    "Partie 1 : solution (RPKI)": "Part 1: solution (RPKI)",
    "Partie 2 : solution (maximum-prefix)": "Part 2: solution (maximum-prefix)",
    "Partie 3 : solution (GTSM)": "Part 3: solution (GTSM)",
    "Partie 4 : solution (RTBH)": "Part 4: solution (RTBH)",
    "Bonus : solution (BFD)": "Bonus: solution (BFD)",
    "1 — validation de l'origine (RPKI)": "1 — route origin validation (RPKI)",
    "`rov_r1`, `rov_rpki` (le validateur) ; `rov_isp1`, `rov_isp2`, `rov_peer` sans terminal": "`rov_r1`, `rov_rpki` (the validator); `rov_isp1`, `rov_isp2`, `rov_peer` without a terminal",
    "2 — limiter les préfixes reçus": "2 — limiting the prefixes received",
    "`pfx_r1` ; `pfx_isp`, `pfx_c1`, `pfx_c2` sans terminal": "`pfx_r1`; `pfx_isp`, `pfx_c1`, `pfx_c2` without a terminal",
    "`gtsm_r1` ; `gtsm_isp`, `gtsm_mid`, `gtsm_par` sans terminal": "`gtsm_r1`; `gtsm_isp`, `gtsm_mid`, `gtsm_par` without a terminal",
    "`bh_r1` ; `bh_isp`, `bh_cust`, `bh_srv` sans terminal": "`bh_r1`; `bh_isp`, `bh_cust`, `bh_srv` without a terminal",
    "`bfd_r1`, `bfd_isp1` ; `bfd_isp2`, le pont `bfd_sw` sans terminal": "`bfd_r1`, `bfd_isp1`; `bfd_isp2`, the bridge `bfd_sw` without a terminal",
    "`bh_srv` (`{victim}` et `{control}`)": "`bh_srv` (`{victim}` and `{control}`)",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente les menaces sur BGP et les protections de ce TP
(RPKI et validation de l'origine, `maximum-prefix`, GTSM, RTBH, BFD), leur configuration avec FRR
et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site. Les
  autres routeurs appartiennent à d'autres opérateurs (vos fournisseurs, vos clients, un pair) : vous
  n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` : configurez-les avec `vtysh`. Toutes les
  sessions BGP de vos routeurs existent déjà, avec leurs politiques (route-maps `ALL`, `OWN`…) ; chaque
  partie leur ajoute une protection.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `rov_isp1-eth0` désigne l'adresse de l'interface `eth0` de
  `rov_isp1`, `gtsm_par-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP (les
vôtres comme ceux des autres AS) sont pris dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
RPKI, BFD, configuration), les tables de routage, et lance des `ping`. Elle coupe aussi pendant
{cut} s le lien de `bfd_r1` vers `bfd_isp1` (bonus).
""": """
Read the **Informations** tab: it presents the threats to BGP and the protections of this lab
(RPKI and route origin validation, `maximum-prefix`, GTSM, RTBH, BFD), their configuration with FRR
and the troubleshooting commands.

**The network.** It is made of **five independent sites**, one per part. Each site has its own
colour on the diagram:

| part | site | machines |
|------|------|----------|
{site_rows}

- You are the operator of **AS {our_as}**: its routers are the `*_r1` of each site. The other
  routers belong to other operators (your providers, your customers, a peer): you have no terminal
  on them.
- The routers run **FRRouting** (FRR) with `bgpd`: configure them with `vtysh`. All the BGP
  sessions of your routers already exist, with their policies (route-maps `ALL`, `OWN`…); each part
  adds a protection to them.
- All the addresses are in place, loopback interfaces (`lo`) included. The `/etc/hosts` files
  contain the names: `rov_isp1-eth0` stands for the address of the `eth0` interface of `rov_isp1`,
  `gtsm_par-lo` for the loopback address of `gtsm_par`.

**The ASes of the other operators.**

| router | AS |
|--------|----|
{as_rows}

**Addressing plan.** The links between routers are /30s. The prefixes announced in BGP (yours as
well as those of the other ASes) are taken from `{pub}`.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Save the FRR configuration (`write` in `vtysh`).
- A modified route-map takes effect after a few seconds; `clear bgp A.B.C.D soft in` applies it
  again at once.

**Evaluation.** Each evaluation reads your answers, the state of BGP on the routers (sessions,
tables, RPKI, BFD, configuration) and the routing tables, and runs `ping`s. It also cuts the link
from `bfd_r1` to `bfd_isp1` for {cut} s (bonus).
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_rov`, `solve_pfx`, `solve_gtsm`, `solve_bh` et `solve_bfd` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes et attend la convergence (environ 40 s) puis
remplit tous les formulaires : une évaluation lancée dès son retour donne tous les points, bonus
compris.

Le validateur `rov_rpki` fait tourner `stayrtr` sur le fichier `{roa_file}` (relu toutes les
{refresh} s, journal `{log}`). S'il a été arrêté :
`cd /tmp && setsid -f stayrtr -bind :{port} -cache {roa_file} -checktime=false -refresh {refresh}
-metrics.addr 127.0.0.1:9847 > {log} 2>&1`, puis `rpki reset` sur `rov_r1` et `rov_peer`.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_rov`, `solve_pfx`, `solve_gtsm`, `solve_bh` and `solve_bfd` (*Apply Configuration*
tab) apply the solution of a single part and fill in its forms. The `final` state applies them all,
waits for convergence (about 40 s), then fills in all the forms: an evaluation started as soon as
it returns gives all the points, bonus included.

The validator `rov_rpki` runs `stayrtr` on the file `{roa_file}` (read again every {refresh} s,
log `{log}`). If it has been stopped:
`cd /tmp && setsid -f stayrtr -bind :{port} -cache {roa_file} -checktime=false -refresh {refresh}
-metrics.addr 127.0.0.1:9847 > {log} 2>&1`, then `rpki reset` on `rov_r1` and `rov_peer`.
""",
    "Partie 1 — validation de l'origine par RPKI (site rov)": "Part 1 — route origin validation with RPKI (site rov)",
    "Validation de l'origine par RPKI": "Route origin validation with RPKI",
    """
`rov_r1` a deux fournisseurs, `rov_isp1` (AS {as1}) et `rov_isp2` (AS {as2}), et un pair,
`rov_peer` (AS {asp}). Il annonce votre bloc `{own}` et, pour l'ingénierie de trafic, le /24 `{te}`.
Le validateur `rov_rpki` (`{rpki}`, réseau d'administration `rov_mgmt`) sert en RTR, sur le port
**{port}**, les ROA du fichier `{roa_file}` (section @@ref:validator@@) :

| préfixe | maxLength | AS d'origine |
|---------|-----------|--------------|
{roa_rows}

`rov_peer` est déjà connecté au validateur et **rejette les routes invalides**.

1. **Observation.** Sur `rov_r1`, regardez les routes reçues (`show bgp ipv4 unicast`) : par où passe
   le trafic vers `{h}` ? vers `{m24}` (`ip route get`) ? Qui annonce ces préfixes, avec quel AS
   d'origine ? Que dit `show rpki cache-connection` ?
2. **Connexion au cache.** Connectez `rov_r1` au validateur (section @@ref:rpki-frr@@) et vérifiez
   qu'il a reçu les VRP (`show rpki prefix-table`). Quel est l'état de validation de chaque route ?
3. **Politique.** Sur les sessions de **vos deux fournisseurs**, appliquez en entrée la politique
   suivante : rejeter les routes **invalid**, donner aux routes **valid** une `local-preference` de
   **{lp}**, garder les routes **notfound** telles quelles. Activez aussi `soft-reconfiguration
   inbound` sur ces deux sessions. Vérifiez la table de `rov_r1` et `ip route get` pour `{h}` et
   `{m24}`.
4. **Votre ROA.** Votre `{te}` est rejeté par `rov_peer` : avec `show rpki prefix {te} {our_as}` et
   `show rpki prefix-table` sur `rov_r1`, trouvez pourquoi. Corrigez la ROA de votre bloc dans
   `{roa_file}` sur `rov_rpki` (le fichier est relu toutes les {refresh} s) pour que votre /22
   **et** votre /24 soient valides.
""": """
`rov_r1` has two providers, `rov_isp1` (AS {as1}) and `rov_isp2` (AS {as2}), and a peer,
`rov_peer` (AS {asp}). It announces your block `{own}` and, for traffic engineering, the /24 `{te}`.
The validator `rov_rpki` (`{rpki}`, management network `rov_mgmt`) serves over RTR, on port
**{port}**, the ROAs of the file `{roa_file}` (section @@ref:validator@@):

| prefix | maxLength | origin AS |
|--------|-----------|-----------|
{roa_rows}

`rov_peer` is already connected to the validator and **rejects the invalid routes**.

1. **Observation.** On `rov_r1`, look at the routes received (`show bgp ipv4 unicast`): which way
   does the traffic to `{h}` go? And to `{m24}` (`ip route get`)? Who announces these prefixes, with
   which origin AS? What does `show rpki cache-connection` say?
2. **Connection to the cache.** Connect `rov_r1` to the validator (section @@ref:rpki-frr@@) and
   check that it has received the VRPs (`show rpki prefix-table`). What is the validation state of
   each route?
3. **Policy.** On the sessions of **your two providers**, apply the following inbound policy:
   reject the **invalid** routes, give the **valid** routes a `local-preference` of **{lp}**, keep
   the **notfound** routes as they are. Also enable `soft-reconfiguration inbound` on these two
   sessions. Check the table of `rov_r1` and `ip route get` for `{h}` and `{m24}`.
4. **Your ROA.** Your `{te}` is rejected by `rov_peer`: with `show rpki prefix {te} {our_as}` and
   `show rpki prefix-table` on `rov_r1`, find out why. Fix the ROA of your block in `{roa_file}` on
   `rov_rpki` (the file is read again every {refresh} s) so that your /22 **and** your /24 are
   valid.
""",
    """
**Indice 1.** Le bloc de configuration de la section @@ref:rpki-frr@@ sert de modèle pour le cache et
la route-map ; la section @@ref:rov@@ dit quand une route est valide, invalide ou sans ROA. Le format de
`{roa}` et ce que fait stayrtr quand le fichier change sont dans la section @@ref:validator@@.
""": """
**Hint 1.** The configuration block of section @@ref:rpki-frr@@ is the model for the cache and the
route-map; section @@ref:rov@@ says when a route is valid, invalid or without a ROA. The format of
`{roa}` and what stayrtr does when the file changes are in section @@ref:validator@@.
""",
    """
**Indice 2.**

- `No connection to RPKI cache server.` : vérifiez l'adresse et le port de la ligne `rpki cache`, puis
  tapez `rpki reset`. Une fois la connexion établie, `show bgp ipv4 unicast` met une lettre `V`, `I` ou
  `N` devant chaque route.
- Votre route-map prend la place de `FROM-PROVIDER` chez les deux fournisseurs. Elle a une séquence par
  cas et se termine par un refus implicite : si `{n1}` a disparu de la table, il manque la dernière
  séquence, `permit` sans `match`.
- `show rpki prefix {te} {our_as}` n'affiche rien : aucune ROA n'autorise cette route. Cherchez dans
  `show rpki prefix-table` celle qui contient ce préfixe et regardez ses longueurs, minimale et
  maximale.
- Après la correction du fichier, `{log}` de `rov_rpki` dit `New update` ou, si le JSON est faux,
  `Error updating`.
""": """
**Hint 2.**

- `No connection to RPKI cache server.`: check the address and the port of the `rpki cache` line, then
  type `rpki reset`. Once the connection is up, `show bgp ipv4 unicast` puts a letter `V`, `I` or `N` in
  front of each route.
- Your route-map takes the place of `FROM-PROVIDER` on both providers. It has one sequence per case and
  ends with an implicit deny: if `{n1}` has disappeared from the table, the last sequence, `permit`
  without `match`, is missing.
- `show rpki prefix {te} {our_as}` shows nothing: no ROA authorises this route. In
  `show rpki prefix-table`, find the one that contains this prefix and look at its lengths, minimum and
  maximum.
- After the correction of the file, `{log}` of `rov_rpki` says `New update` or, if the JSON is wrong,
  `Error updating`.
""",
    """
**Indice 3.** Sur `rov_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `rov_rpki`, seule la longueur maximale de la ligne de `{own}` change, avec un éditeur ou ainsi :

```
sed -i 's|"{own}", "maxLength": 22|"{own}", "maxLength": 24|' {roa}
grep '"{own}"' {roa}
```

{refresh} s plus tard, `tail -2 {log}` sur `rov_rpki` montre la mise à jour ; vérifiez alors sur
`rov_r1` :

```
vtysh -c "show rpki prefix {te} {our_as}"
vtysh -c "show bgp ipv4 unicast"
```

La première commande affiche maintenant une ROA, et la seconde un `V` devant `{own}` et devant `{te}`.
""": """
**Hint 3.** On `rov_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

On `rov_rpki`, only the maximum length on the line of `{own}` changes, with an editor or this way:

```
sed -i 's|"{own}", "maxLength": 22|"{own}", "maxLength": 24|' {roa}
grep '"{own}"' {roa}
```

{refresh} s later, `tail -2 {log}` on `rov_rpki` shows the update; then check on `rov_r1`:

```
vtysh -c "show rpki prefix {te} {our_as}"
vtysh -c "show bgp ipv4 unicast"
```

The first command now shows a ROA, and the second one a `V` in front of `{own}` and of `{te}`.
""",
    """
**Solution.**

{solution}

Sur `rov_rpki`, la ROA de `{own}` passe à `"maxLength": 24` :

```
{fixed}
```

Au départ, `rov_isp1` annonce `{h}` avec l'origine {as1} (chemin plus court que celui de `rov_isp2`,
qui ajoute deux fois son AS) : le trafic part chez lui, c'est un **détournement d'origine**
(`invalid` : la ROA autorise l'AS {as2}). Il annonce aussi `{m24}` avec l'origine **{as2}** forgée
(`{as1} {as2}`) : la plus longue correspondance l'emporte sur le `{m}` légitime de `rov_isp2`. L'origine
est la bonne, mais la ROA de `{m}` limite la longueur à 22 : `invalid` aussi. Après la politique, `{h}`
passe par `rov_isp2` (`{isp2}`), `{m24}` disparaît et le trafic suit `{m}`. La revalidation par
`rov_peer` demande un `clear bgp * soft in` de son côté : l'évaluation le fait.

Évaluation : `rov_cache_conf` (1), `rov_cache_up` (2), `rov_vrps` (1), `rov_hijack` (3 : plus de
chemin de `rov_isp1` pour `{h}`, meilleur chemin par `rov_isp2`), `rov_subprefix` (3 : `{m24}` rejeté,
`{m}` par `rov_isp2`), `rov_kernel` (2), `rov_notfound` (2 : `{n1}` toujours accepté), `rov_valid_pref`
(2 : local-preference {lp} des routes valides), `rov_roa` (4 : `{te}` et `{own}` valides et acceptés
par `rov_peer`).
""": """
**Solution.**

{solution}

On `rov_rpki`, the ROA of `{own}` becomes `"maxLength": 24`:

```
{fixed}
```

At the start, `rov_isp1` announces `{h}` with the origin {as1} (a shorter path than that of
`rov_isp2`, which adds its AS twice): the traffic goes to it, this is an **origin hijack**
(`invalid`: the ROA authorises AS {as2}). It also announces `{m24}` with the forged origin **{as2}**
(`{as1} {as2}`): the longest match wins over the legitimate `{m}` of `rov_isp2`. The origin is the
right one, but the ROA of `{m}` limits the length to 22: `invalid` too. After the policy, `{h}` goes
through `rov_isp2` (`{isp2}`), `{m24}` disappears and the traffic follows `{m}`. The revalidation by
`rov_peer` requires a `clear bgp * soft in` on its side: the evaluation does it.

Evaluation: `rov_cache_conf` (1), `rov_cache_up` (2), `rov_vrps` (1), `rov_hijack` (3: no path
from `rov_isp1` left for `{h}`, best path through `rov_isp2`), `rov_subprefix` (3: `{m24}`
rejected, `{m}` through `rov_isp2`), `rov_kernel` (2), `rov_notfound` (2: `{n1}` still accepted),
`rov_valid_pref` (2: local-preference {lp} on the valid routes), `rov_roa` (4: `{te}` and `{own}`
valid and accepted by `rov_peer`).
""",
    "Observations sur le site rov": "Observations on site rov",
    """
- port TCP du protocole RPKI-RTR de `rov_rpki` : @@{{port:[0-9]+}}@@
- seul AS autorisé à originer `{h}` : @@{{origin:[0-9]+}}@@
- état de validation du chemin de `{h}` reçu de `rov_isp1` :
  @@{{state:>valid>>>valid|invalid>>>invalid|notfound>>>notfound}}@@
- `{m24}` annoncé par `rov_isp1` est invalide car :
  @@{{why:>son AS d'origine n'est pas celui de la ROA>>>origin|il est plus long que le maxLength de la ROA>>>maxlength|aucune ROA ne le couvre>>>noroa|sa signature est expirée>>>expired}}@@
- après la correction d'une ROA, un routeur qui avait rejeté la route la récupère :
  @@{{refresh:>tout seul, dès la notification du cache>>>auto|avec clear bgp X soft in de son côté>>>softin|seulement après un redémarrage de bgpd>>>restart|jamais : il faut une nouvelle ROA>>>never}}@@
""": """
- TCP port of the RPKI-RTR protocol on `rov_rpki`: @@{{port:[0-9]+}}@@
- only AS allowed to originate `{h}`: @@{{origin:[0-9]+}}@@
- validation state of the path to `{h}` received from `rov_isp1`:
  @@{{state:>valid>>>valid|invalid>>>invalid|notfound>>>notfound}}@@
- `{m24}` announced by `rov_isp1` is invalid because:
  @@{{why:>its origin AS is not the one of the ROA>>>origin|it is longer than the maxLength of the ROA>>>maxlength|no ROA covers it>>>noroa|its signature has expired>>>expired}}@@
- after a ROA has been fixed, a router that had rejected the route gets it back:
  @@{{refresh:>by itself, as soon as the cache notifies it>>>auto|with clear bgp X soft in on its side>>>softin|only after a restart of bgpd>>>restart|never: a new ROA is needed>>>never}}@@
""",
    """
**Indice 1.** Le port et l'AS autorisé pour `{h}` sont dans l'énoncé de la question 1 (la phrase sur
le validateur et le tableau des ROA). Les états et leurs conditions sont dans le tableau de la section
@@ref:rov@@ ; ce qui arrive à une route déjà rejetée est dans le dernier point de la section
@@ref:rpki-frr@@.
""": """
**Hint 1.** The port and the AS allowed for `{h}` are in the text of question 1 (the sentence on the
validator and the table of the ROAs). The states and their conditions are in the table of section
@@ref:rov@@; what happens to a route already rejected is in the last item of section @@ref:rpki-frr@@.
""",
    """
**Indice 2.**

- L'AS d'origine est le dernier de l'AS_PATH. `{h}` a deux chemins : celui de `rov_isp1` est la ligne
  dont le prochain saut est `{isp1}`.
- Pour `{m24}`, cherchez dans les ROA celle dont le préfixe le contient, puis comparez séparément l'AS
  d'origine et la longueur : un seul des deux ne convient pas.
- Votre route-map retire les routes rejetées de la table. Avec `soft-reconfiguration inbound`, elles
  restent visibles dans `received-routes`, avec leur AS_PATH.
""": """
**Hint 2.**

- The origin AS is the last one of the AS_PATH. `{h}` has two paths: the one of `rov_isp1` is the line
  whose next hop is `{isp1}`.
- For `{m24}`, find the ROA whose prefix contains it, then compare the origin AS and the length
  separately: only one of the two does not fit.
- Your route-map removes the rejected routes from the table. With `soft-reconfiguration inbound`, they
  stay visible in `received-routes`, with their AS_PATH.
""",
    """
**Indice 3.** Sur `rov_r1`, une fois le cache connecté et `soft-reconfiguration inbound` en place :

```
vtysh -c "show rpki prefix-table"
vtysh -c "show bgp ipv4 unicast neighbors {isp1} received-routes"
```

Pour `{h}`, puis pour `{m24}`, prenez dans la première sortie la ligne qui contient le préfixe (adresse,
longueurs minimale et maximale, AS) et dans la seconde le dernier AS de la colonne `Path`, et appliquez
le tableau de la section @@ref:rov@@. Pour la dernière réponse, qui a encore la route après un rejet :
le routeur qui l'a refusée, ou son pair ?
""": """
**Hint 3.** On `rov_r1`, once the cache is connected and `soft-reconfiguration inbound` is in place:

```
vtysh -c "show rpki prefix-table"
vtysh -c "show bgp ipv4 unicast neighbors {isp1} received-routes"
```

For `{h}`, then for `{m24}`, take in the first output the line that contains the prefix (address,
minimum and maximum lengths, AS) and in the second one the last AS of the `Path` column, and apply the
table of section @@ref:rov@@. For the last answer, who still has the route after a rejection: the router
that refused it, or its peer?
""",
    """
**Solution.** **{port}** ; **{as2}** ; **invalid** ; **plus long que le maxLength** (origine {as2}
forgée, mais la ROA de `{m}` dit 22) ; **avec `clear bgp X soft in`** (une route rejetée n'est plus
connue du routeur : il doit la redemander).

Évaluation : `rov_q_port`, `rov_q_origin` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `rov_q_state`, `rov_q_why`, `rov_q_refresh` (1 chacun).
""": """
**Solution.** **{port}**; **{as2}**; **invalid**; **longer than the maxLength** (origin {as2}
forged, but the ROA of `{m}` says 22); **with `clear bgp X soft in`** (a rejected route is no
longer known to the router: it must ask for it again).

Evaluation: `rov_q_port`, `rov_q_origin` (1 each) and, for the instructor only (choice from a
list), `rov_q_state`, `rov_q_why`, `rov_q_refresh` (1 each).
""",
    "rov_r1 configuré avec le cache RPKI": "rov_r1 configured with the RPKI cache",
    "rov_r1 connecté au cache RPKI": "rov_r1 connected to the RPKI cache",
    "VRP reçues par rov_r1": "VRPs received by rov_r1",
    "détournement d'origine rejeté": "origin hijack rejected",
    "détournement de sous-préfixe rejeté": "sub-prefix hijack rejected",
    "le trafic vers le préfixe détourné suit le chemin légitime": "traffic to the hijacked prefix follows the legitimate path",
    "les routes notfound restent acceptées": "notfound routes still accepted",
    "routes valides préférées": "valid routes preferred",
    "ROA corrigée : votre /24 accepté par rov_peer": "ROA fixed: your /24 accepted by rov_peer",
    "port RPKI-RTR": "RPKI-RTR port",
    "AS d'origine autorisé": "authorised origin AS",
    "état de validation d'un détournement": "validation state of a hijack",
    "cause de l'invalidité d'un sous-préfixe": "why a sub-prefix is invalid",
    "retour d'une route rejetée": "return of a rejected route",
    "Partie 2 — limiter les préfixes reçus (site pfx)": "Part 2 — limiting the prefixes received (site pfx)",
    "Limiter les préfixes reçus": "Limiting the prefixes received",
    """
`pfx_r1` a un fournisseur, `pfx_isp` (AS {asi}), et deux clients : `pfx_c1` (AS {as1}), qui annonce
ses quatre /24 (`{c1a}` à `{c1d}`), et `pfx_c2` (AS {as2}), qui devrait n'annoncer que `{c2a}` et
`{c2b}`. Les sessions des clients acceptent tout ce qu'ils annoncent (route-map `ALL`), et `pfx_r1`
réannonce tout à son fournisseur.

1. **Observation.** Combien de préfixes `pfx_r1` reçoit-il de chaque client (`show bgp ipv4 unicast
   summary`) ? Que réannonce-t-il à `pfx_isp` (`show bgp ipv4 unicast neighbors {isp}
   advertised-routes`) ? D'où viennent les routes de `pfx_c2` (`show bgp ipv4 unicast` : AS_PATH,
   origine `?`) ?
2. **Protection.** Le contrat de chaque client fixe une limite de **{limit}** préfixes : configurez-la
   sur les deux sessions avec une **alerte à {threshold} %** de la limite (section @@ref:maxprefix@@).
   Ni `warning-only` ni `restart` : une session qui dépasse la limite reste fermée.
3. Vérifiez l'état des deux sessions, le message du journal (`/var/log/frr/frr.log`) et ce que reçoit
   maintenant `pfx_isp`.
""": """
`pfx_r1` has one provider, `pfx_isp` (AS {asi}), and two customers: `pfx_c1` (AS {as1}), which
announces its four /24s (`{c1a}` to `{c1d}`), and `pfx_c2` (AS {as2}), which should announce only
`{c2a}` and `{c2b}`. The customers' sessions accept everything they announce (route-map `ALL`), and
`pfx_r1` re-announces everything to its provider.

1. **Observation.** How many prefixes does `pfx_r1` receive from each customer (`show bgp ipv4
   unicast summary`)? What does it re-announce to `pfx_isp` (`show bgp ipv4 unicast neighbors {isp}
   advertised-routes`)? Where do the routes of `pfx_c2` come from (`show bgp ipv4 unicast`:
   AS_PATH, origin `?`)?
2. **Protection.** The contract of each customer sets a limit of **{limit}** prefixes: configure it
   on both sessions with a **warning at {threshold}%** of the limit (section @@ref:maxprefix@@).
   Neither `warning-only` nor `restart`: a session that exceeds the limit stays closed.
3. Check the state of both sessions, the message in the log (`/var/log/frr/frr.log`) and what
   `pfx_isp` receives now.
""",
    """
**Indice 1.** Les quatre formes de `maximum-prefix`, avec l'effet de chacune, sont dans le bloc de la
section @@ref:maxprefix@@ ; ce que montrent les commandes `show` et le journal une fois la limite
dépassée est décrit juste en dessous.
""": """
**Hint 1.** The four forms of `maximum-prefix`, with the effect of each, are in the block of section
@@ref:maxprefix@@; what the `show` commands and the log display once the limit is exceeded is described
just below it.
""",
    """
**Indice 2.**

- La ligne porte sur un voisin : il en faut une par client. Elle se termine par deux nombres, la limite
  puis le seuil en pourcentage, écrit sans le signe `%`.
- La session de `pfx_c2` se ferme dès que la ligne est tapée : c'est le résultat demandé. Celle de
  `pfx_c1` doit rester ouverte, avec ses quatre préfixes.
- Dans le journal, cherchez le message `MAXPFXEXCEED`.
- Pour voir l'effet chez le fournisseur, relancez la commande `advertised-routes` de l'étape 1 vers
  `{isp}` : les préfixes de la fuite ont disparu, ceux de `pfx_c1` restent.
""": """
**Hint 2.**

- The line is about one neighbour: one is needed per customer. It ends with two numbers, the limit then
  the threshold as a percentage, written without the `%` sign.
- The session of `pfx_c2` closes as soon as the line is typed: this is the result asked for. The one of
  `pfx_c1` must stay open, with its four prefixes.
- In the log, look for the message `MAXPFXEXCEED`.
- To see the effect at the provider's, run the `advertised-routes` command of step 1 towards `{isp}`
  again: the prefixes of the leak are gone, those of `pfx_c1` remain.
""",
    """
**Indice 3.** Sur `pfx_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `pfx_r1` :

```
vtysh -c "show bgp ipv4 unicast summary"
grep MAXPFX /var/log/frr/frr.log
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```
""": """
**Hint 3.** On `pfx_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

Then, in a terminal of `pfx_r1`:

```
vtysh -c "show bgp ipv4 unicast summary"
grep MAXPFX /var/log/frr/frr.log
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```
""",
    """
**Solution.**

{solution}

`pfx_c2` redistribue {count} routes statiques en plus de ses deux préfixes ({total} au total, origine
`incomplete`) : une fuite. Avec la limite, sa session se ferme aussitôt (`Idle (PfxCt)`, journal
`%MAXPFXEXCEED: No. of IPv4 Unicast prefix received from {c2}(pfx_c2) {total} exceed, limit {limit}`) et
les routes disparaissent de `pfx_isp`. `pfx_c1` reste établi (4 préfixes, sous le seuil d'alerte ou
au-dessus selon {threshold} % de {limit}).

Évaluation : `pfx_conf_c1`, `pfx_conf_c2` (2 chacun : limite {limit}, seuil {threshold}, sans
`warning-only` ni `restart`), `pfx_c2_down` (3), `pfx_c1_up` (2 : établi, 4 préfixes), `pfx_leak` (3 : plus
aucune route de la fuite chez `pfx_isp`, les 4 de `pfx_c1` toujours là).
""": """
**Solution.**

{solution}

`pfx_c2` redistributes {count} static routes in addition to its two prefixes ({total} in all, origin
`incomplete`): a leak. With the limit, its session closes at once (`Idle (PfxCt)`, log
`%MAXPFXEXCEED: No. of IPv4 Unicast prefix received from {c2}(pfx_c2) {total} exceed, limit {limit}`) and
the routes disappear from `pfx_isp`. `pfx_c1` stays established (4 prefixes, below the warning
threshold or above it depending on {threshold}% of {limit}).

Evaluation: `pfx_conf_c1`, `pfx_conf_c2` (2 each: limit {limit}, threshold {threshold}, neither
`warning-only` nor `restart`), `pfx_c2_down` (3), `pfx_c1_up` (2: established, 4 prefixes),
`pfx_leak` (3: no route of the leak left at `pfx_isp`, the 4 of `pfx_c1` still there).
""",
    "Observations sur le site pfx": "Observations on site pfx",
    """
- état affiché pour `pfx_c2` dans `show bgp ipv4 unicast summary` une fois la limite en place :
  @@{state:.+}@@
- nombre de préfixes que `pfx_c2` a envoyés (journal) : @@{count:[0-9]+}@@
- une fois la fuite corrigée chez `pfx_c2`, la session se rétablit :
  @@{restore:>toute seule au bout de 120 s>>>auto|avec clear bgp sur pfx_r1>>>clear|en retirant maximum-prefix seulement>>>remove|jamais>>>never}@@
- avec `warning-only` à la place, la fuite :
  @@{warning:>serait acceptée et réannoncée à pfx_isp>>>leak|serait refusée, la session restant ouverte>>>filtered|fermerait la session après 30 min>>>delayed}@@
""": """
- state shown for `pfx_c2` in `show bgp ipv4 unicast summary` once the limit is in place:
  @@{state:.+}@@
- number of prefixes that `pfx_c2` sent (log): @@{count:[0-9]+}@@
- once the leak has been fixed at `pfx_c2`, the session comes back:
  @@{restore:>by itself after 120 s>>>auto|with clear bgp on pfx_r1>>>clear|just by removing maximum-prefix>>>remove|never>>>never}@@
- with `warning-only` instead, the leak:
  @@{warning:>would be accepted and re-announced to pfx_isp>>>leak|would be refused, the session staying open>>>filtered|would close the session after 30 min>>>delayed}@@
""",
    """
**Indice 1.** L'état est dans la colonne `State/PfxRcd` de la commande citée, le nombre de préfixes
dans le message de `/var/log/frr/frr.log`. Le retour d'une session fermée et l'effet de `warning-only`
sont dans la section @@ref:maxprefix@@ (le bloc et le deuxième point).
""": """
**Hint 1.** The state is in the `State/PfxRcd` column of the command quoted, the number of prefixes in
the message of `/var/log/frr/frr.log`. The return of a closed session and the effect of `warning-only`
are in section @@ref:maxprefix@@ (the block and the second item).
""",
    """
**Indice 2.**

- La colonne `State/PfxRcd` contient un nombre de préfixes quand la session est établie, un texte
  sinon : recopiez ce texte en entier.
- Le message `MAXPFXEXCEED` contient deux nombres après `{c2}(pfx_c2)` : ce que le pair a envoyé, puis
  votre limite.
- Pour le retour de la session, relisez votre ligne : a-t-elle le mot-clé qui rétablit tout seul ?
- Pour `warning-only`, demandez-vous ce qui arrête encore les routes de `pfx_c2` entre `pfx_r1` et
  `pfx_isp`.
""": """
**Hint 2.**

- The `State/PfxRcd` column holds a number of prefixes when the session is established, a text
  otherwise: copy this text in full.
- The `MAXPFXEXCEED` message holds two numbers after `{c2}(pfx_c2)`: what the peer sent, then your
  limit.
- For the return of the session, read your line again: does it have the keyword that restores it on its
  own?
- For `warning-only`, ask yourself what still stops the routes of `pfx_c2` between `pfx_r1` and
  `pfx_isp`.
""",
    """
**Indice 3.** Sur `pfx_r1`, une fois la limite en place :

```
vtysh -c "show bgp ipv4 unicast summary" | grep -E "State|{c2}"
grep MAXPFXEXCEED /var/log/frr/frr.log | tail -1
```

Dans la première sortie, prenez ce qui est écrit sous `State/PfxRcd` pour `{c2}` ; dans la seconde, le
nombre placé juste avant `exceed`. Pour les deux dernières réponses, comparez les commentaires des
lignes du bloc de la section @@ref:maxprefix@@ : `warning-only` change-t-il autre chose que le journal ?
""": """
**Hint 3.** On `pfx_r1`, once the limit is in place:

```
vtysh -c "show bgp ipv4 unicast summary" | grep -E "State|{c2}"
grep MAXPFXEXCEED /var/log/frr/frr.log | tail -1
```

In the first output, take what is written under `State/PfxRcd` for `{c2}`; in the second one, the number
just before `exceed`. For the last two answers, compare the comments of the lines in the block of
section @@ref:maxprefix@@: does `warning-only` change anything other than the log?
""",
    """
**Solution.** **`Idle (PfxCt)`** ; **{total}** ; **avec `clear bgp {c2}`** (la session reste fermée
sans `restart`) ; avec `warning-only`, la fuite **serait acceptée et réannoncée** (une alerte au
journal seulement).

Évaluation : `pfx_q_state`, `pfx_q_count` (1 chacun) et, pour l'enseignant seulement, `pfx_q_restore`,
`pfx_q_warning` (1 chacun).
""": """
**Solution.** **`Idle (PfxCt)`**; **{total}**; **with `clear bgp {c2}`** (the session stays closed
without `restart`); with `warning-only`, the leak **would be accepted and re-announced** (only a
warning in the log).

Evaluation: `pfx_q_state`, `pfx_q_count` (1 each) and, for the instructor only, `pfx_q_restore`,
`pfx_q_warning` (1 each).
""",
    "limite de préfixes de pfx_c1": "prefix limit of pfx_c1",
    "limite de préfixes de pfx_c2": "prefix limit of pfx_c2",
    "session de pfx_c2 fermée par la limite": "session of pfx_c2 closed by the limit",
    "session de pfx_c1 établie sous la limite": "session of pfx_c1 established below the limit",
    "la fuite n'atteint plus pfx_isp": "the leak no longer reaches pfx_isp",
    "état d'une session fermée": "state of a closed session",
    "taille de la fuite": "size of the leak",
    "rétablissement de la session": "recovery of the session",
    "effet de warning-only": "effect of warning-only",
    "Partie 3 — GTSM (site gtsm)": "Part 3 — GTSM (site gtsm)",
    "Protéger les sessions avec GTSM": "Protecting the sessions with GTSM",
    """
`gtsm_r1` a deux sessions eBGP, qui ne s'établissent pas (`Active` ou `Idle`) :

- avec son fournisseur `gtsm_isp` (AS {asi}, `{isp}`), directement connecté ;
- avec un partenaire, `gtsm_par` (AS {asp}), entre les adresses de bouclage (`{r1lo}` et `{parlo}`) à
  travers le routeur `gtsm_mid` : `gtsm_r1` a pour cela `ebgp-multihop 2` et `update-source lo`.

Les deux opérateurs **exigent GTSM** (section @@ref:gtsm@@), chacun avec le nombre de sauts qui le
sépare de `gtsm_r1`. Ils retentent d'ouvrir la session toutes les {retry} s.

1. **Observation.** Avec `tcpdump -nvi eth0 tcp port 179` puis sur `eth1`, regardez les paquets
   échangés : quels TTL ? Que montrent `show bgp ipv4 unicast summary` et `show bgp neighbors` ?
2. **Configuration.** Activez GTSM sur les deux sessions de `gtsm_r1`, avec le bon nombre de sauts.
3. Vérifiez que les deux sessions s'établissent et que les préfixes `{pisp}` et `{ppar}` sont reçus ;
   observez à nouveau les TTL. Une session peut mettre jusqu'à trois minutes à s'établir : le routeur
   d'en face attend la fin de sa tentative précédente (`OpenSent`), restée sans réponse.
""": """
`gtsm_r1` has two eBGP sessions, which do not come up (`Active` or `Idle`):

- with its provider `gtsm_isp` (AS {asi}, `{isp}`), directly connected;
- with a partner, `gtsm_par` (AS {asp}), between the loopback addresses (`{r1lo}` and `{parlo}`)
  through the router `gtsm_mid`: for this, `gtsm_r1` has `ebgp-multihop 2` and `update-source lo`.

Both operators **demand GTSM** (section @@ref:gtsm@@), each with the number of hops that separates
it from `gtsm_r1`. They retry opening the session every {retry} s.

1. **Observation.** With `tcpdump -nvi eth0 tcp port 179`, then on `eth1`, look at the packets
   exchanged: which TTLs? What do `show bgp ipv4 unicast summary` and `show bgp neighbors` show?
2. **Configuration.** Enable GTSM on both sessions of `gtsm_r1`, with the right number of hops.
3. Check that both sessions come up and that the prefixes `{pisp}` and `{ppar}` are received; look
   at the TTLs again. A session may take up to three minutes to come up: the router on the other side
   waits for the end of its previous attempt (`OpenSent`), which got no answer.
""",
    """
**Indice 1.** La commande, avec un exemple pour un pair directement connecté et un pour un pair joint
par sa loopback, est dans la section @@ref:gtsm@@, comme la règle qui relie le nombre de sauts au TTL
accepté. Lisez aussi le premier point sous l'exemple : il concerne `gtsm_par`.
""": """
**Hint 1.** The command, with one example for a directly connected peer and one for a peer reached
through its loopback, is in section @@ref:gtsm@@, as is the rule that links the number of hops to the
TTL accepted. Read the first item below the example too: it concerns `gtsm_par`.
""",
    """
**Indice 2.**

- `% ebgp-multihop and ttl-security cannot be configured together` : la ligne `ttl-security` a été
  refusée. Supprimez d'abord la ligne `ebgp-multihop` de `{par}`, avec `no`.
- Le nombre de sauts n'est pas le même pour les deux pairs : comptez les liens à traverser jusqu'à
  chacun, sur le schéma.
- Un `0` dans la colonne `State/PfxRcd` pour `{par}` ne suffit pas : sans GTSM chez vous, la session
  peut sembler ouverte de votre côté alors qu'aucun préfixe n'arrive.
- Après une configuration juste, les sessions peuvent rester `Idle` environ trois minutes : attendez
  avant de changer autre chose.
""": """
**Hint 2.**

- `% ebgp-multihop and ttl-security cannot be configured together`: the `ttl-security` line has been
  refused. First remove the `ebgp-multihop` line of `{par}`, with `no`.
- The number of hops is not the same for the two peers: count the links to cross to reach each of them,
  on the diagram.
- A `0` in the `State/PfxRcd` column for `{par}` is not enough: without GTSM on your router, the session
  may look open on your side while no prefix arrives.
- After a correct configuration, the sessions may stay `Idle` for about three minutes: wait before
  changing anything else.
""",
    """
**Indice 3.** Sur `gtsm_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`), dans
cet ordre :

```
{conf}
```

Environ trois minutes plus tard, dans un terminal de `gtsm_r1` :

```
vtysh -c "show running-config" | grep ttl-security
vtysh -c "show bgp ipv4 unicast summary"
```

Les deux voisins ont alors `1` dans la colonne `State/PfxRcd` : chacun annonce un préfixe.
""": """
**Hint 3.** On `gtsm_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`), in this
order:

```
{conf}
```

About three minutes later, in a terminal of `gtsm_r1`:

```
vtysh -c "show running-config" | grep ttl-security
vtysh -c "show bgp ipv4 unicast summary"
```

Both neighbours then have `1` in the `State/PfxRcd` column: each announces one prefix.
""",
    """
**Solution.**

{solution}

Sans GTSM, `gtsm_r1` émet ses paquets eBGP avec un TTL de 1 (2 vers `gtsm_par` avec `ebgp-multihop 2`,
qui arrivent avec 1) : `gtsm_isp` exige 255, `gtsm_par` 254 au moins, et les jettent. `ebgp-multihop`
et `ttl-security` sont incompatibles : il faut retirer le premier. Avec `hops 2`, `gtsm_r1` accepte
les paquets qui arrivent avec un TTL ≥ 254 : ceux de `gtsm_par` (255 − 1 saut).

Évaluation : `gtsm_isp_conf` (2), `gtsm_isp_up` (3 : établie grâce à GTSM, `{pisp}` reçu),
`gtsm_par_conf` (2 : `hops 2`, plus d'`ebgp-multihop`), `gtsm_par_up` (3 : établie grâce à GTSM,
`{ppar}` reçu).
""": """
**Solution.**

{solution}

Without GTSM, `gtsm_r1` sends its eBGP packets with a TTL of 1 (2 towards `gtsm_par` with
`ebgp-multihop 2`, which arrive with 1): `gtsm_isp` demands 255, `gtsm_par` at least 254, and they
drop them. `ebgp-multihop` and `ttl-security` are incompatible: the former must be removed. With
`hops 2`, `gtsm_r1` accepts the packets that arrive with a TTL ≥ 254: those of `gtsm_par`
(255 − 1 hop).

Evaluation: `gtsm_isp_conf` (2), `gtsm_isp_up` (3: established thanks to GTSM, `{pisp}` received),
`gtsm_par_conf` (2: `hops 2`, no `ebgp-multihop` left), `gtsm_par_up` (3: established thanks to
GTSM, `{ppar}` received).
""",
    "Observations sur le site gtsm": "Observations on site gtsm",
    """
- TTL minimal des paquets de `gtsm_par` qu'accepte `gtsm_r1` une fois GTSM en place : @@{minttl:[0-9]+}@@
- TTL des paquets BGP émis par un routeur avec GTSM : @@{sent:[0-9]+}@@
- TTL des paquets d'une session eBGP sans GTSM ni `ebgp-multihop` : @@{default:[0-9]+}@@
- si un seul des deux pairs active GTSM, la session :
  @@{oneside:>ne s'établit pas (les paquets de l'autre sont jetés)>>>active|s'établit sans protection>>>open|s'établit puis se ferme toutes les 180 s>>>flap}@@
""": """
- minimum TTL of the packets from `gtsm_par` that `gtsm_r1` accepts once GTSM is in place: @@{minttl:[0-9]+}@@
- TTL of the BGP packets sent by a router with GTSM: @@{sent:[0-9]+}@@
- TTL of the packets of an eBGP session without GTSM or `ebgp-multihop`: @@{default:[0-9]+}@@
- if only one of the two peers enables GTSM, the session:
  @@{oneside:>does not come up (the packets of the other one are dropped)>>>active|comes up without protection>>>open|comes up, then closes every 180 s>>>flap}@@
""",
    """
**Indice 1.** La règle du TTL minimal, le TTL émis avec GTSM et celui d'une session eBGP ordinaire
sont dans les deux premiers points de la section @@ref:gtsm@@ ; le cas d'un seul côté configuré est dans
le point sur les deux côtés. `tcpdump` sur `gtsm_r1` montre les TTL réels.
""": """
**Hint 1.** The rule of the minimum TTL, the TTL sent with GTSM and the one of an ordinary eBGP
session are in the first two items of section @@ref:gtsm@@; the case of a single side configured is in
the item about both sides. `tcpdump` on `gtsm_r1` shows the real TTLs.
""",
    """
**Indice 2.**

- Le TTL minimal dépend du nombre de sauts que vous avez configuré pour `{par}`, pas pour l'autre pair.
- Un TTL capturé à l'arrivée a déjà été diminué par `gtsm_mid` : le TTL émis se lit sur les messages BGP
  qui partent de `gtsm_r1`.
- La question sur un seul côté est la situation de départ du site : seuls `gtsm_isp` et `gtsm_par`
  exigeaient GTSM.
""": """
**Hint 2.**

- The minimum TTL depends on the number of hops that you configured for `{par}`, not for the other peer.
- A TTL captured on arrival has already been decreased by `gtsm_mid`: the TTL sent is read on the BGP
  messages that leave `gtsm_r1`.
- The question about a single side is the starting situation of the site: only `gtsm_isp` and `gtsm_par`
  demanded GTSM.
""",
    """
**Indice 3.** Sur `gtsm_r1`, une fois les sessions établies (un message passe toutes les minutes) :

```
timeout 70 tcpdump -nvi eth1 tcp port 179
```

Lisez les paquets suivis de `Keepalive Message`, pas ceux marqués `[R]`, restes d'une tentative
précédente. Le `ttl` est sur la première ligne de chaque paquet, les adresses sur la suivante : `{r1}`
est la source des paquets que vous émettez, `{par}` celle des paquets reçus. Pour le TTL minimal,
appliquez la formule de la section @@ref:gtsm@@ avec le nombre de votre ligne `ttl-security` et comparez
avec les paquets reçus. Pour le TTL sans GTSM, prenez la valeur entre parenthèses dans la même section.
""": """
**Hint 3.** On `gtsm_r1`, once the sessions are established (one message goes by every minute):

```
timeout 70 tcpdump -nvi eth1 tcp port 179
```

Read the packets followed by `Keepalive Message`, not those marked `[R]`, left over from an earlier
attempt. The `ttl` is on the first line of each packet, the addresses on the next one: `{r1}` is the
source of the packets you send, `{par}` that of the packets received. For the minimum TTL, apply the
formula of section @@ref:gtsm@@ with the number of your `ttl-security` line and compare with the packets
received. For the TTL without GTSM, take the value in parentheses in the same section.
""",
    """
**Solution.** **254** (256 − 2) ; **255** ; **1** ; elle **ne s'établit pas**.

Évaluation : `gtsm_q_minttl`, `gtsm_q_sent`, `gtsm_q_default` (1 chacun) et, pour l'enseignant
seulement, `gtsm_q_oneside` (1).
""": """
**Solution.** **254** (256 − 2); **255**; **1**; it **does not come up**.

Evaluation: `gtsm_q_minttl`, `gtsm_q_sent`, `gtsm_q_default` (1 each) and, for the instructor
only, `gtsm_q_oneside` (1).
""",
    "GTSM vers gtsm_isp": "GTSM towards gtsm_isp",
    "session avec gtsm_isp établie": "session with gtsm_isp established",
    "GTSM vers gtsm_par (deux sauts)": "GTSM towards gtsm_par (two hops)",
    "session avec gtsm_par établie": "session with gtsm_par established",
    "TTL de GTSM": "GTSM TTL",
    "GTSM d'un seul côté": "GTSM on one side only",
    "Partie 4 — RTBH (site bh)": "Part 4 — RTBH (site bh)",
    "Blackholing déclenché par un client": "Blackholing triggered by a customer",
    """
`bh_r1` est le fournisseur de `bh_cust` (AS {asc}), dont le réseau `{cust}` héberge le serveur
`bh_srv` (`{victim}` et `{control}`), et le client de `bh_isp` (AS {asi}). La session avec `bh_cust`
n'accepte que son /24 (prefix-list `CUSTOMER`, route-map `FROM-CUSTOMER`).

`{victim}` subit une attaque : `bh_cust` demande son **blackholing** en annonçant `{victim}/32` avec
la communauté **BLACKHOLE** (section @@ref:rtbh@@). Il annonce aussi, par erreur, `{bogus}/32` avec
la même communauté : une adresse du réseau de `bh_isp`, qui n'est pas à lui.

`bh_r1` a une interface factice **`{discard}`** (`{dnet}`) : tout ce qui est routé vers
`{nexthop}` y disparaît.

1. **Observation.** Sur `bh_r1`, que reçoit-on de `bh_cust` (`show bgp ipv4 unicast neighbors {cust_ip}
   received-routes` n'est pas disponible : regardez ce que `bh_cust` annonce avec les compteurs de
   `show bgp ipv4 unicast summary` et `show bgp neighbors {cust_ip}`) ? `ping {victim}` et
   `ping {control}` depuis `bh_r1` passent-ils ?
2. **Configuration.** Sans toucher au reste de la politique, faites accepter par `bh_r1` les /32 que
   `bh_cust` marque avec BLACKHOLE, **uniquement dans `{cust}`**, avec `{nexthop}` comme prochain saut
   et `no-export`.
3. Vérifiez la table BGP et `ip route` sur `bh_r1`, que `ping {victim}` échoue et `ping {control}`
   passe toujours, que `{bogus}/32` a été refusé et que rien n'est annoncé à `bh_isp`.
""": """
`bh_r1` is the provider of `bh_cust` (AS {asc}), whose network `{cust}` hosts the server `bh_srv`
(`{victim}` and `{control}`), and the customer of `bh_isp` (AS {asi}). The session with `bh_cust`
accepts only its /24 (prefix-list `CUSTOMER`, route-map `FROM-CUSTOMER`).

`{victim}` is under attack: `bh_cust` asks for its **blackholing** by announcing `{victim}/32` with
the **BLACKHOLE** community (section @@ref:rtbh@@). By mistake, it also announces `{bogus}/32` with
the same community: an address of the network of `bh_isp`, which is not its own.

`bh_r1` has a fake interface **`{discard}`** (`{dnet}`): everything routed to `{nexthop}`
disappears there.

1. **Observation.** On `bh_r1`, what is received from `bh_cust` (`show bgp ipv4 unicast neighbors
   {cust_ip} received-routes` is not available: look at what `bh_cust` announces with the counters
   of `show bgp ipv4 unicast summary` and `show bgp neighbors {cust_ip}`)? Do
   `ping {victim}` and `ping {control}` from `bh_r1` get through?
2. **Configuration.** Without touching the rest of the policy, make `bh_r1` accept the /32s that
   `bh_cust` tags with BLACKHOLE, **only within `{cust}`**, with `{nexthop}` as the next hop and
   `no-export`.
3. Check the BGP table and `ip route` on `bh_r1`, that `ping {victim}` fails and `ping {control}`
   still gets through, that `{bogus}/32` has been refused and that nothing is announced to
   `bh_isp`.
""",
    """
**Indice 1.** Le bloc de la section @@ref:rtbh@@ est le modèle : une community-list, une prefix-list
et une séquence de route-map, à ajouter à la route-map `FROM-CUSTOMER` que `bh_r1` a déjà. Les points
sous le bloc disent comment se combinent deux `match`.
""": """
**Hint 1.** The block of section @@ref:rtbh@@ is the model: a community-list, a prefix-list and a
route-map sequence, to be added to the route-map `FROM-CUSTOMER` that `bh_r1` already has. The items
below the block say how two `match` clauses combine.
""",
    """
**Indice 2.**

- Dans `show bgp neighbors {peer}`, `1 accepted prefixes` veut dire que seul le /24 du client est
  accepté pour l'instant.
- `% Network not in table` pour `{victim}/32` : la route est encore refusée. Une prefix-list
  `permit {cust}` seule n'accepte que ce /24 exact : il faut `ge 32` pour les adresses qu'il contient.
- Les deux `match` vont dans la même séquence : séparés, l'un d'eux laisserait passer `{bogus}/32`.
- La route est dans la table mais le `ping` passe encore : regardez le prochain saut avec
  `show bgp ipv4 unicast {victim}/32`, puis `ip route get {victim}`, qui doit dire `dev discard0`.
""": """
**Hint 2.**

- In `show bgp neighbors {peer}`, `1 accepted prefixes` means that only the customer's /24 is accepted
  for now.
- `% Network not in table` for `{victim}/32`: the route is still refused. A prefix-list `permit {cust}`
  alone accepts only this exact /24: `ge 32` is needed for the addresses it contains.
- Both `match` clauses go in the same sequence: apart, one of them would let `{bogus}/32` through.
- The route is in the table but the `ping` still gets through: look at the next hop with
  `show bgp ipv4 unicast {victim}/32`, then at `ip route get {victim}`, which must say `dev discard0`.
""",
    """
**Indice 3.** Sur `bh_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

La route-map `FROM-CUSTOMER` est déjà appliquée au client, sa séquence 10 ne change pas. Ensuite, dans
un terminal de `bh_r1` :

```
vtysh -c "clear bgp {peer} soft in"; sleep 2
vtysh -c "show bgp ipv4 unicast"
ip route get {victim}
ping -c 2 -W 1 {victim}; ping -c 2 -W 1 {control}
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La table contient `{victim}/32`, que la dernière commande n'affiche pas ; seul le second `ping` a des
réponses.
""": """
**Hint 3.** On `bh_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{conf}
```

The route-map `FROM-CUSTOMER` is already applied to the customer, its sequence 10 does not change. Then,
in a terminal of `bh_r1`:

```
vtysh -c "clear bgp {peer} soft in"; sleep 2
vtysh -c "show bgp ipv4 unicast"
ip route get {victim}
ping -c 2 -W 1 {victim}; ping -c 2 -W 1 {control}
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

The table holds `{victim}/32`, which the last command does not show; only the second `ping` gets
replies.
""",
    """
**Solution.**

{solution}

La séquence 5 passe avant la séquence 10 (le /24 du client) ; ses deux `match` doivent être vrais.
`{victim}/32` est installé `via {nexthop} dev {discard}` : le trafic de l'attaque, qui arrive de
`bh_isp`, est jeté par `bh_r1` ; `{control}` reste joignable (le /24). `{bogus}/32` n'est pas dans
`{cust}` : refusé. FRR ajoute `no-export` de lui-même aux routes BLACKHOLE (le `set community`
l'écrit explicitement).

Évaluation : `bh_accept` (3 : `{victim}/32` accepté avec la communauté), `bh_discard` (3 : route
noyau vers `{discard}`), `bh_drop` (3 : depuis `bh_isp`, `{victim}` ne répond plus, `{control}`
répond), `bh_scope` (3 : `{bogus}/32` refusé, `bh_r1` joint toujours `{bogus}`), `bh_not_exported`
(2 : `bh_isp` ne reçoit pas `{victim}/32`).
""": """
**Solution.**

{solution}

Sequence 5 comes before sequence 10 (the customer's /24); both its `match` clauses must be true.
`{victim}/32` is installed `via {nexthop} dev {discard}`: the attack traffic, which arrives from
`bh_isp`, is dropped by `bh_r1`; `{control}` stays reachable (the /24). `{bogus}/32` is not in
`{cust}`: refused. FRR adds `no-export` on its own to BLACKHOLE routes (the `set community` writes
it explicitly).

Evaluation: `bh_accept` (3: `{victim}/32` accepted with the community), `bh_discard` (3: kernel
route towards `{discard}`), `bh_drop` (3: from `bh_isp`, `{victim}` no longer answers, `{control}`
answers), `bh_scope` (3: `{bogus}/32` refused, `bh_r1` still reaches `{bogus}`), `bh_not_exported`
(2: `bh_isp` does not receive `{victim}/32`).
""",
    "Observations sur le site bh": "Observations on site bh",
    """
- valeur de la communauté BLACKHOLE (forme `AS:valeur`) : @@{community:[0-9:]+}@@
- numéro de la RFC qui la définit : @@{rfc:[0-9]+}@@
- communauté que FRR ajoute de lui-même à une route reçue avec BLACKHOLE :
  @@{added:>no-export>>>noexport|no-advertise>>>noadvertise|local-AS>>>localas|graceful-shutdown>>>gshut}@@
- `bh_r1` doit limiter ces /32 à l'espace du client, sinon :
  @@{scope:>n'importe quel client pourrait faire jeter le trafic de n'importe qui>>>anyone|la table de routage déborderait>>>size|les sessions se fermeraient (maximum-prefix)>>>maxpfx}@@
""": """
- value of the BLACKHOLE community (`AS:value` form): @@{community:[0-9:]+}@@
- number of the RFC that defines it: @@{rfc:[0-9]+}@@
- community that FRR adds on its own to a route received with BLACKHOLE:
  @@{added:>no-export>>>noexport|no-advertise>>>noadvertise|local-AS>>>localas|graceful-shutdown>>>gshut}@@
- `bh_r1` must limit these /32s to the customer's space, otherwise:
  @@{scope:>any customer could get anybody's traffic dropped>>>anyone|the routing table would overflow>>>size|the sessions would close (maximum-prefix)>>>maxpfx}@@
""",
    """
**Indice 1.** La valeur de la communauté et sa RFC sont dans le premier point de la section
@@ref:rtbh@@ ; ce que FRR ajoute, et pourquoi le fournisseur vérifie l'espace d'adresses, sont dans les
autres points. Sur `bh_r1`, `show bgp ipv4 unicast {victim}/32` a une ligne `Community:`.
""": """
**Hint 1.** The value of the community and its RFC are in the first item of section @@ref:rtbh@@; what
FRR adds, and why the provider checks the address space, are in the other items. On `bh_r1`,
`show bgp ipv4 unicast {victim}/32` has a `Community:` line.
""",
    """
**Indice 2.**

- FRR affiche les communautés connues par leur nom, pas par leur valeur : la forme `AS:valeur` se lit
  dans le cours.
- La section cite plusieurs RFC, dont celle de la technique du RTBH : prenez celle de la communauté.
- `bh_cust` n'envoie que BLACKHOLE : l'autre nom de la ligne `Community:` a été ajouté par `bh_r1`.
- Pour la dernière réponse, pensez à `{bogus}/32`, que `bh_cust` annonce par erreur : à qui est cette
  adresse, et que deviendrait son trafic ?
""": """
**Hint 2.**

- FRR shows the well-known communities by their name, not by their value: the `AS:value` form is read in
  the course.
- The section quotes several RFCs, among them the one of the RTBH technique: take the one of the
  community.
- `bh_cust` sends BLACKHOLE only: the other name on the `Community:` line was added by `bh_r1`.
- For the last answer, think of `{bogus}/32`, which `bh_cust` announces by mistake: whose address is it,
  and what would become of its traffic?
""",
    """
**Indice 3.** Sur `bh_r1`, une fois la route acceptée :

```
vtysh -c "show bgp ipv4 unicast {victim}/32"
```

La ligne `Paths:` se termine par `inform peer to blackhole prefix` : FRR a reconnu la communauté.
Cherchez cette phrase dans la section @@ref:rtbh@@ : le même point nomme ce que FRR ajoute alors de
lui-même, avec ou sans votre ligne `set community`. La valeur et la RFC sont côte à côte, entre
parenthèses et en gras, là où la section présente l'annonce du client.
""": """
**Hint 3.** On `bh_r1`, once the route is accepted:

```
vtysh -c "show bgp ipv4 unicast {victim}/32"
```

The `Paths:` line ends with `inform peer to blackhole prefix`: FRR has recognised the community. Look
for this phrase in section @@ref:rtbh@@: the same item names what FRR then adds on its own, with or
without your `set community` line. The value and the RFC are side by side, in bold and in parentheses,
where the section presents the customer's announcement.
""",
    """
**Solution.** **{community}** ; RFC **7999** ; **no-export** ; **n'importe quel client pourrait faire
jeter le trafic de n'importe qui** (ici `{bogus}`).

Évaluation : `bh_q_community`, `bh_q_rfc` (1 chacun) et, pour l'enseignant seulement, `bh_q_added`,
`bh_q_scope` (1 chacun).
""": """
**Solution.** **{community}**; RFC **7999**; **no-export**; **any customer could get anybody's
traffic dropped** (here `{bogus}`).

Evaluation: `bh_q_community`, `bh_q_rfc` (1 each) and, for the instructor only, `bh_q_added`,
`bh_q_scope` (1 each).
""",
    "/32 du client accepté avec BLACKHOLE": "customer's /32 accepted with BLACKHOLE",
    "route vers l'interface de rejet": "route towards the discard interface",
    "trafic vers l'adresse attaquée jeté, le reste passe": "traffic to the attacked address dropped, the rest gets through",
    "blackholing limité à l'espace du client": "blackholing limited to the customer's space",
    "/32 non annoncé au fournisseur": "/32 not announced to the provider",
    "communauté BLACKHOLE": "BLACKHOLE community",
    "communauté ajoutée par FRR": "community added by FRR",
    "limite à l'espace du client": "limit to the customer's space",
    "Bonus — BFD (site bfd)": "Bonus — BFD (site bfd)",
    "Bonus : détecter une panne avec BFD": "Bonus: detecting a failure with BFD",
    """
`bfd_r1` joint le service `{svc}` (annoncé par ses deux fournisseurs) par `bfd_isp1` (AS {as1},
préféré : `local-preference {lp}`) ou, en secours, par `bfd_isp2` (AS {as2}). Le lien vers
`bfd_isp1` traverse le pont `bfd_sw` : quand il tombe en panne, les interfaces restent actives mais
plus rien ne passe. Chaque évaluation **coupe `bfd_sw` pendant {cut} s** et mesure, depuis `bfd_r1`,
l'interruption du trafic vers `{svc}` (un ping toutes les {step} s, depuis `{src}`).

1. Lancez `ping -I {src} -i 0.2 {svc}` sur `bfd_r1`, puis une évaluation : combien de temps le trafic
   est-il interrompu ? Que devient la session BGP avec `bfd_isp1` ? Pourquoi (section @@ref:bfd@@) ?
2. L'opérateur de `bfd_isp1` vous ouvre son routeur : il y a défini un profil BFD **`{profile}`**
   (intervalles de **{interval}** ms, multiplicateur **{mult}**). Créez le même profil sur `bfd_r1` et
   activez BFD avec ce profil sur la session BGP entre `bfd_r1` et `bfd_isp1`, **des deux côtés**.
   Vérifiez `show bfd peers` et `show bgp neighbors`.
3. Relancez une évaluation : l'interruption doit durer moins de {max_outage} s.
""": """
`bfd_r1` reaches the service `{svc}` (announced by both its providers) through `bfd_isp1` (AS {as1},
preferred: `local-preference {lp}`) or, as a backup, through `bfd_isp2` (AS {as2}). The link to
`bfd_isp1` crosses the bridge `bfd_sw`: when it fails, the interfaces stay up but nothing gets
through any more. Each evaluation **cuts `bfd_sw` for {cut} s** and measures, from `bfd_r1`, the
interruption of the traffic to `{svc}` (one ping every {step} s, from `{src}`).

1. Run `ping -I {src} -i 0.2 {svc}` on `bfd_r1`, then an evaluation: how long is the traffic
   interrupted? What happens to the BGP session with `bfd_isp1`? Why (section @@ref:bfd@@)?
2. The operator of `bfd_isp1` gives you access to its router: it has defined a BFD profile
   **`{profile}`** there (intervals of **{interval}** ms, multiplier **{mult}**). Create the same
   profile on `bfd_r1` and enable BFD with this profile on the BGP session between `bfd_r1` and
   `bfd_isp1`, **on both sides**. Check `show bfd peers` and `show bgp neighbors`.
3. Run an evaluation again: the interruption must last less than {max_outage} s.
""",
    """
**Indice 1.** Le profil et la ligne `neighbor` qui l'utilise sont dans le bloc de la section
@@ref:bfd@@, avec le calcul du temps de détection et ce que fait BGP sans BFD. Le profil de `bfd_isp1`
se lit dans son `show running-config`.
""": """
**Hint 1.** The profile and the `neighbor` line that uses it are in the block of section @@ref:bfd@@,
with the computation of the detection time and what BGP does without BFD. The profile of `bfd_isp1` can
be read in its `show running-config`.
""",
    """
**Indice 2.**

- `show bfd peers` vide sur `bfd_r1` : aucun voisin BGP n'utilise encore BFD. Définir le profil ne
  suffit pas, il faut la ligne `neighbor … bfd profile`.
- `Status: down` avec `Remote ID: 0` : l'autre côté ne répond pas. Il faut la même ligne sur `bfd_isp1`,
  dans son propre `router bgp {as1}` (et non {our_as}), avec l'adresse de `bfd_r1` pour voisin.
- Les deux intervalles du profil sont en millisecondes.
- Lisez les intervalles en service dans `show bfd peers` (`Local timers`, `Remote timers`) :
  `show bgp neighbors` affiche les valeurs par défaut même avec un profil.
""": """
**Hint 2.**

- `show bfd peers` empty on `bfd_r1`: no BGP neighbour uses BFD yet. Defining the profile is not enough,
  the `neighbor … bfd profile` line is needed.
- `Status: down` with `Remote ID: 0`: the other side does not answer. The same line is needed on
  `bfd_isp1`, in its own `router bgp {as1}` (not {our_as}), with the address of `bfd_r1` as the
  neighbour.
- Both intervals of the profile are in milliseconds.
- Read the intervals in use in `show bfd peers` (`Local timers`, `Remote timers`): `show bgp neighbors`
  shows the default values even with a profile.
""",
    """
**Indice 3.** Sur `bfd_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

Sur `bfd_isp1`, qui a déjà le profil, de la même façon :

```
{isp1}
```

Quelques secondes plus tard, sur `bfd_r1` :

```
vtysh -c "show bfd peers" | grep -E "peer|Status|ultiplier|interval"
vtysh -c "show bgp ipv4 unicast summary"
```

La session BFD doit être `Status: up` et la session BGP toujours établie. Lancez alors une évaluation.
""": """
**Hint 3.** On `bfd_r1`, in `vtysh`, between `configure terminal` and `end` (then `write`):

```
{r1}
```

On `bfd_isp1`, which already has the profile, in the same way:

```
{isp1}
```

A few seconds later, on `bfd_r1`:

```
vtysh -c "show bfd peers" | grep -E "peer|Status|ultiplier|interval"
vtysh -c "show bgp ipv4 unicast summary"
```

The BFD session must be `Status: up` and the BGP session still established. Then run an evaluation.
""",
    """
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *hold time* (180 s) : la session reste
établie et le trafic part dans le vide pendant toute la coupure. Tant qu'un seul côté a BFD, la
session BFD est `down` et rien ne change pour la session BGP, déjà établie ; si on la relance
(`clear bgp`), elle reste en `Idle` jusqu'à ce que l'autre côté ait BFD. Avec BFD des deux côtés, la
session tombe au bout de {detection} ms ({mult} × {interval}), les routes de `bfd_isp1` sont
retirées et le trafic passe par `bfd_isp2`. Après la coupure, la session revient en quelques
secondes (`timers connect {retry}`).

Évaluation (bonus) : `bfd_conf` (1 : profil et session), `bfd_up` (2 : session BFD établie avec
`bfd_isp1`), `bfd_failover` (3 : interruption de moins de {max_outage} s pendant la coupure).
""": """
**Solution.**

{solution}

Without BFD, the {cut} s cut is shorter than the *hold time* (180 s): the session stays established
and the traffic goes into the void during the whole cut. As long as only one side has BFD, the BFD
session is `down` and nothing changes for the BGP session, already established; restarted
(`clear bgp`), it stays in `Idle` until the other side has BFD. With BFD on both sides, the session
goes down after {detection} ms ({mult} × {interval}), the routes of `bfd_isp1` are withdrawn and the
traffic goes through `bfd_isp2`. After the cut, the session comes back within a few seconds
(`timers connect {retry}`).

Evaluation (bonus): `bfd_conf` (1: profile and session), `bfd_up` (2: BFD session established with
`bfd_isp1`), `bfd_failover` (3: interruption of less than {max_outage} s during the cut).
""",
    "profil BFD et session BGP": "BFD profile and BGP session",
    "session BFD établie avec bfd_isp1": "BFD session established with bfd_isp1",
    "bascule rapide pendant la coupure": "fast failover during the cut",
}, 'de': {
    "BGP : sécuriser les sessions et les annonces (RPKI, maximum-prefix, GTSM, RTBH)": "BGP: Sitzungen und Ankündigungen absichern (RPKI, maximum-prefix, GTSM, RTBH)",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Menaces sur le routage inter-domaine": "Bedrohungen des Interdomain-Routings",
    """
BGP (RFC 4271) a été conçu à une époque où les opérateurs se faisaient confiance : un routeur
**croit** ce que lui annoncent ses pairs. Rien dans le protocole ne vérifie qu'un AS a le droit
d'annoncer un préfixe, ni que le chemin annoncé existe. Les incidents les plus courants :

| incident | ce qui se passe | exemples |
|----------|-----------------|----------|
| **fuite de routes** (*route leak*, RFC 7908) | un AS réannonce des routes qu'il n'aurait pas dû propager (les routes d'un fournisseur à un autre fournisseur, une table complète vers ses fournisseurs) et attire un trafic qu'il ne peut pas acheminer | AS 7007 (1997), Verizon / Cloudflare (2019) |
| **détournement** (*hijack*) | un AS annonce un préfixe qui ne lui appartient pas, par erreur ou pour capter le trafic | Pakistan Telecom / YouTube (2008) |
| **détournement de sous-préfixe** | l'annonce d'un préfixe **plus spécifique** que celui du propriétaire : la plus longue correspondance l'emporte partout | Amazon Route 53 / MyEtherWallet (2018) |
| **attaque de la session** | segments TCP forgés (RST, SYN) visant le port 179 d'un routeur pour couper ou saturer ses sessions | — |
| **déni de service** | un afflux de trafic vers une adresse qui sature les liens de son réseau et de ses fournisseurs | — |

Les protections de ce TP se complètent ; elles font partie des actions recommandées par
[MANRS](https://www.manrs.org) (*Mutually Agreed Norms for Routing Security*) :

- **filtrer** ce que l'on accepte : listes de préfixes construites à partir des bases de routage
  (IRR), **validation de l'origine par RPKI** (section @@ref:rpki@@), limite du nombre de préfixes
  (section @@ref:maxprefix@@) ;
- **protéger les sessions** : GTSM (section @@ref:gtsm@@), authentification TCP, détection rapide des
  pannes (BFD, section @@ref:bfd@@) ;
- **coopérer** contre les attaques : le *blackholing* à distance (section @@ref:rtbh@@).
""": """
BGP (RFC 4271) wurde zu einer Zeit entworfen, als sich die Betreiber gegenseitig vertrauten: Ein Router
**glaubt**, was ihm seine Peers ankündigen. Nichts im Protokoll prüft, ob ein AS berechtigt ist, ein
Präfix anzukündigen, oder ob der angekündigte Pfad existiert. Die häufigsten Vorfälle:

| Vorfall | was passiert | Beispiele |
|---------|--------------|-----------|
| **Route Leak** (RFC 7908) | ein AS kündigt Routen erneut an, die es nicht hätte weitergeben dürfen (die Routen eines Providers an einen anderen Provider, eine vollständige Tabelle an seine Provider), und zieht Verkehr an, den es nicht transportieren kann | AS 7007 (1997), Verizon / Cloudflare (2019) |
| **Hijack** | ein AS kündigt ein Präfix an, das ihm nicht gehört, aus Versehen oder um den Verkehr abzufangen | Pakistan Telecom / YouTube (2008) |
| **Subpräfix-Hijack** | die Ankündigung eines **spezifischeren** Präfixes als das des Inhabers: Der längste Treffer gewinnt überall | Amazon Route 53 / MyEtherWallet (2018) |
| **Angriff auf die Sitzung** | gefälschte TCP-Segmente (RST, SYN), die auf Port 179 eines Routers zielen, um seine Sitzungen zu trennen oder zu überlasten | — |
| **Denial of Service** | eine Flut von Verkehr zu einer Adresse, die die Links ihres Netzes und ihrer Provider sättigt | — |

Die Schutzmaßnahmen dieses Labors ergänzen sich; sie gehören zu den Maßnahmen, die
[MANRS](https://www.manrs.org) (*Mutually Agreed Norms for Routing Security*) empfiehlt:

- **filtern**, was man annimmt: Präfixlisten, die aus den Routing-Registries (IRR) erstellt werden,
  **Ursprungsvalidierung mit RPKI** (Abschnitt @@ref:rpki@@), eine Begrenzung der Anzahl der Präfixe
  (Abschnitt @@ref:maxprefix@@);
- **die Sitzungen schützen**: GTSM (Abschnitt @@ref:gtsm@@), TCP-Authentifizierung, schnelle Erkennung
  von Ausfällen (BFD, Abschnitt @@ref:bfd@@);
- **zusammenarbeiten** gegen Angriffe: das *Blackholing* aus der Ferne (Abschnitt @@ref:rtbh@@).
""",
    "RPKI et validation de l'origine": "RPKI und Ursprungsvalidierung",
    """
La **RPKI** (*Resource Public Key Infrastructure*, RFC 6480) est une infrastructure de certificats
qui suit l'attribution des ressources Internet : les cinq **RIR** (RIPE NCC, ARIN, APNIC, LACNIC,
AFRINIC) sont les autorités racines (*trust anchors*) et certifient les blocs d'adresses et les
numéros d'AS qu'ils attribuent. Le titulaire d'un bloc signe des **ROA** (*Route Origin
Authorization*, RFC 6482) :

| champ d'une ROA | rôle |
|-----------------|------|
| préfixe | le bloc concerné, par exemple `198.51.100.0/22` |
| `maxLength` | la longueur maximale des préfixes annonçables (`22` : seul le /22 ; `24` : le /22 et tous ses /23 et /24) |
| AS d'origine | le seul AS autorisé à **originer** ces préfixes |

### @@sec:validator@@ Du dépôt au routeur

Les routeurs ne vérifient pas eux-mêmes les signatures : un **validateur** (*relying party* :
rpki-client, Routinator, FORT…) télécharge les dépôts RPKI, vérifie toute la chaîne de certificats
et en tire la liste des **VRP** (*Validated ROA Payloads* : préfixe, longueur maximale, AS). Un
**cache** la sert aux routeurs par le protocole **RPKI-RTR** (RFC 8210) sur TCP : port **323**
officiellement, souvent **3323** ou **8282** pour ne pas lancer le serveur en root. Le cache prévient
les routeurs (*Serial Notify*) dès que la liste change.

Dans ce TP, `rov_rpki` fait tourner **stayrtr** (un serveur RTR) qui sert directement le fichier
`{roa_file}` : ce fichier tient lieu de la RPKI mondiale (les machines n'ont pas accès à l'Internet).
Une ROA y est un objet `"prefix"` / `"maxLength"` / `"asn"` de la liste `"roas"` ; stayrtr relit le
fichier toutes les {refresh} s et garde l'ancienne liste si le fichier n'est plus du JSON valide
(`{log}` le signale).

### @@sec:rov@@ La validation de l'origine (ROV)

Pour chaque route reçue, le routeur compare le préfixe et l'**AS d'origine** (le dernier AS de
l'AS_PATH) aux VRP (RFC 6811) :

| état | condition |
|------|-----------|
| **valid** | une VRP couvre le préfixe, avec cet AS d'origine et une longueur maximale ≥ la longueur du préfixe |
| **invalid** | une VRP au moins couvre le préfixe, mais aucune ne correspond (mauvais AS, ou préfixe trop long) |
| **notfound** | aucune VRP ne couvre le préfixe (son titulaire n'a pas signé de ROA) |

La politique recommandée (RFC 8893, MANRS) est de **rejeter les routes invalides** et de garder les
autres : une grande partie de l'espace d'adressage n'a pas encore de ROA, rejeter les routes
*notfound* couperait l'Internet. Certains opérateurs préfèrent en plus les routes valides.

- Une ROA trop large (`maxLength` supérieur à ce qui est réellement annoncé) laisse la place à un
  détournement de sous-préfixe avec l'origine légitime ; une ROA trop étroite rend **invalides** les
  préfixes plus spécifiques que l'on annonce (ingénierie de trafic). La RFC 9319 recommande de ne
  signer que les longueurs réellement annoncées.
- La ROV ne vérifie **que l'origine** : un AS qui forge un chemin se terminant par l'AS légitime
  (`… 64500 65020`) passe la validation. ASPA (vérification des relations entre AS) et BGPsec
  (chemins signés) traitent ce point.

### @@sec:rpki-frr@@ RPKI avec FRR

`bgpd` doit être lancé avec le module RPKI (`-M rpki` dans `/etc/frr/daemons`, déjà fait sur les
routeurs concernés). Le module récupère les VRP du cache ; une **route-map** décide de leur usage :

```
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1   ! le cache (plusieurs : la plus petite préférence d'abord)
exit
route-map ROV deny 10
 match rpki invalid
exit
route-map ROV permit 20
 match rpki valid
 set local-preference 200
exit
route-map ROV permit 30
exit
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 soft-reconfiguration inbound
  neighbor 198.51.100.1 route-map ROV in
```

- `show rpki cache-connection`, `show rpki cache-server` : l'état de la connexion au cache ;
  `show rpki prefix-table` : les VRP reçues ; `show rpki prefix P [AS]` : les VRP qui **autorisent**
  `P` (une VRP qui le couvre avec un `maxLength` trop court ou un autre AS n'est pas affichée).
- `show bgp ipv4 unicast` marque chaque route `V` (valid), `I` (invalid) ou `N` (notfound) ;
  `show bgp ipv4 unicast P` affiche `rpki validation-state` ; `show bgp ipv4 unicast rpki invalid`
  liste les routes invalides.
- Sans connexion au cache, toutes les routes sont `notfound`. Après un échec de connexion, FRR ne
  réessaie qu'au bout de 10 min (`retry_interval`) : `rpki reset` relance la connexion.
- Quand une VRP change, FRR revalide les routes ; pour réappliquer la route-map d'entrée aux routes
  déjà reçues il lui faut leur copie (`soft-reconfiguration inbound`). Une route **déjà rejetée**
  par `match rpki invalid` ne revient pas d'elle-même quand sa ROA est corrigée : le routeur qui
  l'a rejetée doit la redemander à son pair (`clear bgp A.B.C.D soft in`).
""": """
Die **RPKI** (*Resource Public Key Infrastructure*, RFC 6480) ist eine Zertifikatsinfrastruktur, die
der Vergabe der Internet-Ressourcen folgt: Die fünf **RIRs** (RIPE NCC, ARIN, APNIC, LACNIC,
AFRINIC) sind die Wurzelinstanzen (*Trust Anchors*) und zertifizieren die Adressblöcke und die
AS-Nummern, die sie vergeben. Der Inhaber eines Blocks signiert **ROAs** (*Route Origin
Authorization*, RFC 6482):

| Feld einer ROA | Rolle |
|----------------|-------|
| Präfix | der betroffene Block, zum Beispiel `198.51.100.0/22` |
| `maxLength` | die maximale Länge der Präfixe, die angekündigt werden dürfen (`22`: nur das /22; `24`: das /22 und alle seine /23 und /24) |
| Ursprungs-AS | das einzige AS, das diese Präfixe **originieren** darf |

### @@sec:validator@@ Vom Repository zum Router

Die Router prüfen die Signaturen nicht selbst: Ein **Validator** (*Relying Party*:
rpki-client, Routinator, FORT…) lädt die RPKI-Repositories herunter, prüft die gesamte
Zertifikatskette und gewinnt daraus die Liste der **VRPs** (*Validated ROA Payloads*: Präfix,
maximale Länge, AS). Ein **Cache** liefert sie den Routern mit dem Protokoll **RPKI-RTR** (RFC 8210)
über TCP aus: offiziell Port **323**, oft **3323** oder **8282**, damit der Server nicht als root
laufen muss. Der Cache benachrichtigt die Router (*Serial Notify*), sobald sich die Liste ändert.

In diesem Labor lässt `rov_rpki` **stayrtr** (einen RTR-Server) laufen, der direkt die Datei
`{roa_file}` ausliefert: Diese Datei vertritt die weltweite RPKI (die Maschinen haben keinen Zugang
zum Internet). Eine ROA ist darin ein Objekt `"prefix"` / `"maxLength"` / `"asn"` der Liste `"roas"`;
stayrtr liest die Datei alle {refresh} s neu ein und behält die alte Liste, wenn die Datei kein
gültiges JSON mehr ist (`{log}` meldet es).

### @@sec:rov@@ Die Ursprungsvalidierung (ROV)

Für jede empfangene Route vergleicht der Router das Präfix und das **Ursprungs-AS** (das letzte AS
des AS_PATH) mit den VRPs (RFC 6811):

| Zustand | Bedingung |
|---------|-----------|
| **valid** | ein VRP deckt das Präfix ab, mit diesem Ursprungs-AS und einer maximalen Länge ≥ der Länge des Präfixes |
| **invalid** | mindestens ein VRP deckt das Präfix ab, aber keines passt (falsches AS oder zu langes Präfix) |
| **notfound** | kein VRP deckt das Präfix ab (sein Inhaber hat keine ROA signiert) |

Die empfohlene Policy (RFC 8893, MANRS) besteht darin, **ungültige Routen abzulehnen** und die
anderen zu behalten: Ein großer Teil des Adressraums hat noch keine ROA, das Ablehnen der
*notfound*-Routen würde das Internet abschneiden. Manche Betreiber bevorzugen zusätzlich die gültigen
Routen.

- Eine zu weite ROA (`maxLength` größer als das, was tatsächlich angekündigt wird) lässt Raum für
  einen Subpräfix-Hijack mit dem legitimen Ursprung; eine zu enge ROA macht die spezifischeren
  Präfixe, die man ankündigt (Traffic Engineering), **ungültig**. RFC 9319 empfiehlt, nur die
  tatsächlich angekündigten Längen zu signieren.
- ROV prüft **nur den Ursprung**: Ein AS, das einen Pfad fälscht, der mit dem legitimen AS endet
  (`… 64500 65020`), besteht die Validierung. ASPA (Prüfung der Beziehungen zwischen AS) und BGPsec
  (signierte Pfade) behandeln diesen Punkt.

### @@sec:rpki-frr@@ RPKI mit FRR

`bgpd` muss mit dem RPKI-Modul gestartet werden (`-M rpki` in `/etc/frr/daemons`, auf den
betroffenen Routern bereits erledigt). Das Modul holt die VRPs vom Cache; eine **Route-Map**
entscheidet, wie sie verwendet werden:

```
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1   ! der Cache (mehrere: die kleinste Präferenz zuerst)
exit
route-map ROV deny 10
 match rpki invalid
exit
route-map ROV permit 20
 match rpki valid
 set local-preference 200
exit
route-map ROV permit 30
exit
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 soft-reconfiguration inbound
  neighbor 198.51.100.1 route-map ROV in
```

- `show rpki cache-connection`, `show rpki cache-server`: der Zustand der Verbindung zum Cache;
  `show rpki prefix-table`: die empfangenen VRPs; `show rpki prefix P [AS]`: die VRPs, die `P`
  **erlauben** (eine VRP, die es mit zu kurzer `maxLength` oder einem anderen AS abdeckt, wird nicht
  angezeigt).
- `show bgp ipv4 unicast` markiert jede Route mit `V` (valid), `I` (invalid) oder `N` (notfound);
  `show bgp ipv4 unicast P` zeigt `rpki validation-state` an; `show bgp ipv4 unicast rpki invalid`
  listet die ungültigen Routen auf.
- Ohne Verbindung zum Cache sind alle Routen `notfound`. Nach einem fehlgeschlagenen
  Verbindungsversuch versucht es FRR erst nach 10 min erneut (`retry_interval`): `rpki reset` baut
  die Verbindung neu auf.
- Wenn sich ein VRP ändert, validiert FRR die Routen neu; um die eingehende Route-Map erneut auf die
  bereits empfangenen Routen anzuwenden, braucht es deren Kopie (`soft-reconfiguration inbound`).
  Eine durch `match rpki invalid` **bereits abgelehnte** Route kommt nicht von selbst zurück, wenn
  ihre ROA korrigiert wird: Der Router, der sie abgelehnt hat, muss sie bei seinem Peer erneut
  anfordern (`clear bgp A.B.C.D soft in`).
""",
    "Limiter le nombre de préfixes": "Die Anzahl der Präfixe begrenzen",
    """
Le premier filtre d'une session avec un client est une **liste de préfixes** précise (ses blocs,
tirés des bases de routage IRR avec un outil comme `bgpq4`). En complément, **`maximum-prefix`**
fixe le nombre maximal de préfixes acceptés d'un pair : c'est le filet de sécurité contre une fuite
massive (un client qui réannonce une table complète, un pair qui se trompe de filtre). Les valeurs
publiées dans PeeringDB par les opérateurs servent souvent de référence.

```
router bgp 64512
 address-family ipv4 unicast
  neighbor 203.0.113.2 maximum-prefix 100              ! au-delà de 100 : la session est fermée
  neighbor 203.0.113.2 maximum-prefix 100 80           ! alerte dans le journal à 80 % de la limite
  neighbor 203.0.113.2 maximum-prefix 100 warning-only ! alerte seulement, rien n'est coupé
  neighbor 203.0.113.2 maximum-prefix 100 restart 30   ! rétablissement automatique après 30 min
```

- La limite compte les préfixes **acceptés** (après la route-map d'entrée). Le seuil d'alerte vaut
  75 % par défaut.
- Quand la limite est dépassée, le routeur envoie un `NOTIFICATION` (*Cease / Maximum Number of
  Prefixes Reached*) et ferme la session, qui reste fermée : `show bgp summary` affiche
  **`Idle (PfxCt)`**, le journal (`/var/log/frr/frr.log`) un message `%MAXPFXEXCEED` avec le nombre de
  préfixes reçus. Elle ne se rétablit qu'avec `clear bgp A.B.C.D` (une fois le pair corrigé), ou
  automatiquement avec `restart`.
- `neighbor X maximum-prefix-out N` limite dans l'autre sens ce que l'on annonce à un pair.
""": """
Der erste Filter einer Sitzung mit einem Kunden ist eine genaue **Präfixliste** (seine Blöcke, mit
einem Werkzeug wie `bgpq4` aus den IRR-Routing-Registries gewonnen). Ergänzend legt
**`maximum-prefix`** die maximale Anzahl der von einem Peer angenommenen Präfixe fest: Das ist das
Sicherheitsnetz gegen ein massives Leak (ein Kunde, der eine vollständige Tabelle weitergibt, ein
Peer, der sich im Filter vertut). Die Werte, die die Betreiber in PeeringDB veröffentlichen, dienen
oft als Referenz.

```
router bgp 64512
 address-family ipv4 unicast
  neighbor 203.0.113.2 maximum-prefix 100              ! über 100: die Sitzung wird geschlossen
  neighbor 203.0.113.2 maximum-prefix 100 80           ! Warnung im Log bei 80 % des Limits
  neighbor 203.0.113.2 maximum-prefix 100 warning-only ! nur Warnung, nichts wird getrennt
  neighbor 203.0.113.2 maximum-prefix 100 restart 30   ! automatische Wiederherstellung nach 30 min
```

- Das Limit zählt die **angenommenen** Präfixe (nach der eingehenden Route-Map). Die Warnschwelle
  liegt standardmäßig bei 75 %.
- Wird das Limit überschritten, sendet der Router eine `NOTIFICATION` (*Cease / Maximum Number of
  Prefixes Reached*) und schließt die Sitzung, die geschlossen bleibt: `show bgp summary` zeigt
  **`Idle (PfxCt)`**, das Log (`/var/log/frr/frr.log`) eine Meldung `%MAXPFXEXCEED` mit der Anzahl
  der empfangenen Präfixe. Sie wird nur mit `clear bgp A.B.C.D` wiederhergestellt (sobald der Peer
  korrigiert ist) oder automatisch mit `restart`.
- `neighbor X maximum-prefix-out N` begrenzt in der Gegenrichtung, was man einem Peer ankündigt.
""",
    "GTSM : protéger les sessions": "GTSM: die Sitzungen schützen",
    """
Une session BGP est une connexion TCP : un attaquant qui connaît les adresses des deux routeurs peut
forger des segments (RST pour la couper, SYN en masse pour saturer le processeur du routeur) depuis
n'importe où dans l'Internet. Le **GTSM** (*Generalized TTL Security Mechanism*, RFC 5082) s'appuie
sur un fait simple : chaque routeur traversé décrémente le TTL, et personne ne peut envoyer un paquet
avec un TTL supérieur à 255.

- Les deux pairs émettent leurs paquets BGP avec un **TTL de 255** (au lieu de 1 en eBGP par
  défaut) ;
- chacun **rejette** les paquets reçus dont le TTL est inférieur à **256 − N**, N étant le nombre de
  sauts configuré : un pair directement connecté (`hops 1`) doit arriver avec un TTL de 255, un pair
  à deux sauts (`hops 2`) avec 254 au moins. Un paquet forgé à plusieurs sauts de là arrive avec un
  TTL trop petit et le noyau le jette avant même TCP (option de socket `IP_MINTTL`).

```
router bgp 64512
 neighbor 198.51.100.1 ttl-security hops 1          ! pair directement connecté
 neighbor 192.0.2.7 ttl-security hops 2             ! pair à deux sauts (entre loopbacks)
```

- `ttl-security` et `ebgp-multihop` sont **incompatibles** (FRR refuse : *ebgp-multihop and
  ttl-security cannot be configured together*) : `ttl-security hops N` remplace `ebgp-multihop`.
- Les **deux côtés** doivent l'activer : le côté qui l'exige rejette les paquets émis avec un TTL de
  1 (ou celui d'`ebgp-multihop`) par l'autre ; la session ne s'établit pas (`Active` ou `Idle`).
- Un routeur qui a échoué réessaie d'ouvrir la session toutes les 120 s par défaut (`neighbor X timers
  connect N`) ; `clear bgp A.B.C.D` relance une tentative aussitôt.
- GTSM se combine avec l'authentification de la session : TCP MD5 (`neighbor X password`, RFC 2385)
  ou, plus récent, TCP-AO (RFC 5925).
""": """
Eine BGP-Sitzung ist eine TCP-Verbindung: Ein Angreifer, der die Adressen der beiden Router kennt,
kann von überall im Internet aus Segmente fälschen (RST, um sie zu trennen, SYN in Massen, um den
Prozessor des Routers zu überlasten). Der **GTSM** (*Generalized TTL Security Mechanism*, RFC 5082)
stützt sich auf eine einfache Tatsache: Jeder durchlaufene Router verringert die TTL, und niemand
kann ein Paket mit einer TTL größer als 255 senden.

- Beide Peers senden ihre BGP-Pakete mit einer **TTL von 255** (statt standardmäßig 1 bei
  eBGP);
- jeder **verwirft** die empfangenen Pakete, deren TTL kleiner als **256 − N** ist, wobei N die
  konfigurierte Anzahl der Hops ist: Ein direkt verbundener Peer (`hops 1`) muss mit einer TTL von
  255 ankommen, ein Peer in zwei Hops Entfernung (`hops 2`) mit mindestens 254. Ein mehrere Hops
  entfernt gefälschtes Paket kommt mit einer zu kleinen TTL an, und der Kernel verwirft es, noch
  bevor es TCP erreicht (Socket-Option `IP_MINTTL`).

```
router bgp 64512
 neighbor 198.51.100.1 ttl-security hops 1          ! direkt verbundener Peer
 neighbor 192.0.2.7 ttl-security hops 2             ! Peer zwei Hops entfernt (zwischen Loopbacks)
```

- `ttl-security` und `ebgp-multihop` sind **unvereinbar** (FRR lehnt ab: *ebgp-multihop and
  ttl-security cannot be configured together*): `ttl-security hops N` ersetzt `ebgp-multihop`.
- **Beide Seiten** müssen es aktivieren: Die Seite, die es verlangt, verwirft die Pakete, die die
  andere mit einer TTL von 1 (oder der von `ebgp-multihop`) sendet; die Sitzung kommt nicht zustande
  (`Active` oder `Idle`).
- Ein Router, dessen Versuch gescheitert ist, versucht standardmäßig alle 120 s erneut, die Sitzung
  zu öffnen (`neighbor X timers connect N`); `clear bgp A.B.C.D` startet sofort einen neuen Versuch.
- GTSM lässt sich mit der Authentifizierung der Sitzung kombinieren: TCP MD5 (`neighbor X password`,
  RFC 2385) oder, neuer, TCP-AO (RFC 5925).
""",
    "RTBH : le blackholing déclenché à distance": "RTBH: das aus der Ferne ausgelöste Blackholing",
    """
Face à une attaque par déni de service, un client voit ses liens saturés par un trafic qu'il ne
peut pas filtrer lui-même : il est déjà arrivé. Le **RTBH** (*Remotely Triggered Black Hole*,
RFC 5635) lui permet de demander à son fournisseur de **jeter, à l'entrée de son réseau, tout le
trafic à destination de l'adresse attaquée** : le reste de ses services est sauvé, au prix de
l'adresse attaquée elle-même.

- Le client annonce la route de l'adresse attaquée (un /32) avec la communauté bien connue
  **BLACKHOLE**, **65535:666** (RFC 7999 ; `blackhole` dans FRR).
- Le fournisseur accepte ces /32 **seulement dans l'espace d'adresses du client** (sinon un client
  pourrait faire disparaître l'adresse de n'importe qui) et seulement avec la communauté ; il change
  leur prochain saut pour une adresse « poubelle » et ne les annonce pas plus loin (`no-export`).
- Le noyau Linux jette ce qui est routé vers une interface factice (`dummy`) : une adresse du réseau
  d'une telle interface sert de prochain saut poubelle (l'équivalent de `Null0` des équipements
  dédiés). Avec FRR, le prochain saut doit être dans ce réseau connecté : une route BGP dont le
  prochain saut est résolu par une route `blackhole` statique reste **inactive** (zebra ne
  l'installe pas, le trafic suit alors la route du préfixe plus large).

```
bgp community-list standard BLACKHOLE seq 5 permit blackhole
ip prefix-list CUST-HOSTS seq 5 permit 203.0.113.0/24 ge 32
route-map FROM-CUST permit 5
 match ip address prefix-list CUST-HOSTS
 match community BLACKHOLE
 set ip next-hop 192.0.2.2
 set community no-export additive
exit
```

- Deux clauses `match` dans une même séquence doivent être **toutes deux** vraies.
- FRR ajoute de lui-même `no-export` à une route reçue avec la communauté BLACKHOLE (`show bgp
  ipv4 unicast P` : *inform peer to blackhole prefix*), mais l'installe comme une route ordinaire : le
  rejet du trafic est l'affaire de la politique du routeur.
- Une modification d'une route-map déjà appliquée prend effet au bout de quelques secondes ;
  `clear bgp A.B.C.D soft in` la réapplique aussitôt.
- Variantes : RTBH sur la **source** (avec le contrôle uRPF), et **FlowSpec** (RFC 8955), qui
  diffuse des règles de filtrage plus fines (protocole, ports) au lieu d'une route.
""": """
Bei einem Denial-of-Service-Angriff sieht ein Kunde seine Links durch Verkehr gesättigt, den er
nicht selbst filtern kann: Der Verkehr ist bereits angekommen. **RTBH** (*Remotely Triggered Black
Hole*, RFC 5635) erlaubt ihm, seinen Provider zu bitten, **am Eingang des Provider-Netzes den
gesamten Verkehr zur angegriffenen Adresse zu verwerfen**: Der Rest seiner Dienste ist gerettet, um
den Preis der angegriffenen Adresse selbst.

- Der Kunde kündigt die Route der angegriffenen Adresse (ein /32) mit der Well-known-Community
  **BLACKHOLE**, **65535:666**, an (RFC 7999; `blackhole` in FRR).
- Der Provider nimmt diese /32 **nur im Adressraum des Kunden** an (sonst könnte ein Kunde die
  Adresse von irgendjemandem verschwinden lassen) und nur mit der Community; er ändert ihren Next
  Hop auf eine „Discard“-Adresse und kündigt sie nicht weiter an (`no-export`).
- Der Linux-Kernel verwirft, was an ein Dummy-Interface (`dummy`) geroutet wird: Eine Adresse aus
  dem Netz eines solchen Interfaces dient als Discard-Next-Hop (das Gegenstück zu `Null0` bei
  dedizierten Geräten). Bei FRR muss der Next Hop in diesem direkt verbundenen Netz liegen: Eine
  BGP-Route, deren Next Hop über eine statische `blackhole`-Route aufgelöst wird, bleibt **inaktiv**
  (zebra installiert sie nicht, der Verkehr folgt dann der Route des weniger spezifischen Präfixes).

```
bgp community-list standard BLACKHOLE seq 5 permit blackhole
ip prefix-list CUST-HOSTS seq 5 permit 203.0.113.0/24 ge 32
route-map FROM-CUST permit 5
 match ip address prefix-list CUST-HOSTS
 match community BLACKHOLE
 set ip next-hop 192.0.2.2
 set community no-export additive
exit
```

- Zwei `match`-Klauseln in derselben Sequenz müssen **beide** zutreffen.
- FRR fügt einer mit der Community BLACKHOLE empfangenen Route von selbst `no-export` hinzu (`show
  bgp ipv4 unicast P`: *inform peer to blackhole prefix*), installiert sie aber wie eine gewöhnliche
  Route: Das Verwerfen des Verkehrs ist Sache der Policy des Routers.
- Eine Änderung an einer bereits angewendeten Route-Map wird nach einigen Sekunden wirksam;
  `clear bgp A.B.C.D soft in` wendet sie sofort erneut an.
- Varianten: RTBH auf die **Quelle** (mit uRPF-Prüfung) und **FlowSpec** (RFC 8955), das statt
  einer Route feinere Filterregeln (Protokoll, Ports) verteilt.
""",
    "BFD : détecter vite une panne": "BFD: einen Ausfall schnell erkennen",
    """
BGP ne s'aperçoit d'une **panne silencieuse** (le lien reste actif mais ne transmet plus rien : un
commutateur intermédiaire en panne, un équipement de transmission) qu'à l'expiration du *hold time*,
**180 s** par défaut : pendant tout ce temps, le trafic part dans le vide. **BFD** (*Bidirectional
Forwarding Detection*, RFC 5880 et 5881) échange des paquets UDP très fréquents (port 3784) entre les
deux routeurs et prévient BGP dès que `detect-multiplier` paquets consécutifs manquent : temps de
détection = intervalle × multiplicateur (300 ms × 3 = 900 ms par défaut).

```
bfd
 profile FAST
  transmit-interval 100
  receive-interval 100
  detect-multiplier 3
 exit
exit
router bgp 64512
 neighbor 198.51.100.1 bfd profile FAST
```

`bfdd` doit être lancé (`bfdd=yes` dans `/etc/frr/daemons`). `show bfd peers` affiche les sessions
BFD, leur état et les intervalles négociés ; `show bgp neighbors A.B.C.D` la session BFD du pair. Quand
BFD tombe, BGP ferme la session et retire ses routes : le trafic bascule aussitôt sur un autre chemin.
BFD doit être activé **des deux côtés**. Avec un seul côté, la session BFD reste `down` : une session
BGP déjà établie le reste, mais sans cette surveillance ; une session BGP à ouvrir reste en `Idle`
jusqu'à ce que la session BFD soit établie.
""": """
BGP bemerkt einen **stillen Ausfall** (der Link bleibt aktiv, überträgt aber nichts mehr: ein
ausgefallener Switch dazwischen, ein Übertragungsgerät) erst, wenn die *Hold Time* abläuft,
standardmäßig **180 s**: Während dieser ganzen Zeit geht der Verkehr ins Leere. **BFD**
(*Bidirectional Forwarding Detection*, RFC 5880 und 5881) tauscht in sehr kurzen Abständen UDP-Pakete (Port 3784)
zwischen den beiden Routern aus und benachrichtigt BGP, sobald `detect-multiplier` aufeinanderfolgende
Pakete fehlen: Erkennungszeit = Intervall × Multiplikator (standardmäßig 300 ms × 3 = 900 ms).

```
bfd
 profile FAST
  transmit-interval 100
  receive-interval 100
  detect-multiplier 3
 exit
exit
router bgp 64512
 neighbor 198.51.100.1 bfd profile FAST
```

`bfdd` muss laufen (`bfdd=yes` in `/etc/frr/daemons`). `show bfd peers` zeigt die BFD-Sitzungen,
ihren Zustand und die ausgehandelten Intervalle; `show bgp neighbors A.B.C.D` die BFD-Sitzung des
Peers. Wenn BFD ausfällt, schließt BGP die Sitzung und zieht ihre Routen zurück: Der Verkehr wechselt
sofort auf einen anderen Pfad. BFD muss **auf beiden Seiten** aktiviert sein. Mit nur einer Seite
bleibt die BFD-Sitzung `down`: Eine bereits aufgebaute BGP-Sitzung bleibt bestehen, aber ohne diese
Überwachung; eine noch zu öffnende BGP-Sitzung bleibt in `Idle`, bis die BFD-Sitzung aufgebaut ist.
""",
    "FRR et vtysh": "FRR und vtysh",
    """
Les routeurs font tourner **FRRouting** ; on les configure avec `vtysh` (`configure terminal`,
`write` pour enregistrer dans `/etc/frr/frr.conf`, `no` devant une ligne pour la supprimer).

```
show bgp ipv4 unicast summary              # sessions, état (Established, Active, Idle (PfxCt)…), préfixes reçus
show bgp ipv4 unicast                      # table BGP, états RPKI (V/I/N), meilleur chemin (>)
show bgp ipv4 unicast P                    # détail d'un préfixe : chemins, communautés, état RPKI
show bgp neighbors A.B.C.D                 # détail d'une session : TTL, limites, BFD, dernière fermeture
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast neighbors A.B.C.D received-routes   # avec soft-reconfiguration inbound
show rpki cache-connection / prefix-table / prefix P
show bfd peers
clear bgp A.B.C.D [soft in|soft out]       # couper / réappliquer les politiques
show ip route                              # table de routage (B = BGP)
```

Documentation : [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (sections *RPKI*,
*Maximum-prefix*, *Communities*, *BFD*).
""": """
Auf den Routern läuft **FRRouting**; man konfiguriert sie mit `vtysh` (`configure terminal`,
`write` zum Speichern in `/etc/frr/frr.conf`, `no` vor einer Zeile, um sie zu entfernen).

```
show bgp ipv4 unicast summary              # Sitzungen, Zustand (Established, Active, Idle (PfxCt)…), empfangene Präfixe
show bgp ipv4 unicast                      # BGP-Tabelle, RPKI-Zustände (V/I/N), bester Pfad (>)
show bgp ipv4 unicast P                    # Details eines Präfixes: Pfade, Communities, RPKI-Zustand
show bgp neighbors A.B.C.D                 # Details einer Sitzung: TTL, Limits, BFD, letzte Schließung
show bgp ipv4 unicast neighbors A.B.C.D advertised-routes
show bgp ipv4 unicast neighbors A.B.C.D received-routes   # mit soft-reconfiguration inbound
show rpki cache-connection / prefix-table / prefix P
show bfd peers
clear bgp A.B.C.D [soft in|soft out]       # trennen / die Policies erneut anwenden
show ip route                              # Routingtabelle (B = BGP)
```

Dokumentation: [FRR — BGP](https://docs.frrouting.org/en/latest/bgp.html) (Abschnitte *RPKI*,
*Maximum-prefix*, *Communities*, *BFD*).
""",
    "Diagnostic": "Diagnose",
    """
- `ip route` sur un routeur : les routes BGP portent `proto bgp` ; `ip route get A` donne la route
  choisie pour une adresse ;
- `tcpdump -nvi ethX tcp port 179` : les messages BGP et leur **TTL** ; `tcpdump -ni ethX udp port
  3784` : BFD ;
- `/var/log/frr/frr.log` : ouvertures et fermetures des sessions, alertes de `maximum-prefix`.

| symptôme | causes à vérifier |
|----------|-------------------|
| `show rpki cache-connection` : pas de connexion | adresse ou port du cache, cache arrêté, échec ancien (`rpki reset`) |
| route invalide encore présente | route-map pas appliquée à ce pair, `match rpki` absent, revalidation sans `soft-reconfiguration inbound` (`clear bgp X soft in`) |
| route corrigée encore rejetée chez un pair | il doit la redemander (`clear bgp X soft in` de son côté) |
| session `Idle (PfxCt)` | limite `maximum-prefix` dépassée : corriger le pair puis `clear bgp X` |
| session `Active` ou `Idle` avec un pair qui exige GTSM | `ttl-security` absent ou mauvais nombre de sauts, `ebgp-multihop` resté configuré |
| route BGP présente mais trafic non jeté | prochain saut non résolu par un réseau connecté, route-map pas réappliquée |
""": """
- `ip route` auf einem Router: Die BGP-Routen tragen `proto bgp`; `ip route get A` liefert die für
  eine Adresse gewählte Route;
- `tcpdump -nvi ethX tcp port 179`: die BGP-Nachrichten und ihre **TTL**; `tcpdump -ni ethX udp port
  3784`: BFD;
- `/var/log/frr/frr.log`: Öffnen und Schließen der Sitzungen, Warnungen von `maximum-prefix`.

| Symptom | zu prüfende Ursachen |
|---------|----------------------|
| `show rpki cache-connection`: keine Verbindung | Adresse oder Port des Caches, Cache gestoppt, alter Fehlschlag (`rpki reset`) |
| ungültige Route noch vorhanden | Route-Map nicht auf diesen Peer angewendet, `match rpki` fehlt, Neuvalidierung ohne `soft-reconfiguration inbound` (`clear bgp X soft in`) |
| korrigierte Route bei einem Peer noch abgelehnt | er muss sie erneut anfordern (`clear bgp X soft in` auf seiner Seite) |
| Sitzung `Idle (PfxCt)` | Limit `maximum-prefix` überschritten: den Peer korrigieren, dann `clear bgp X` |
| Sitzung `Active` oder `Idle` mit einem Peer, der GTSM verlangt | `ttl-security` fehlt oder falsche Anzahl von Hops, `ebgp-multihop` noch konfiguriert |
| BGP-Route vorhanden, aber Verkehr nicht verworfen | Next Hop nicht über ein direkt verbundenes Netz aufgelöst, Route-Map nicht erneut angewendet |
""",
    "Partie 1 : solution (RPKI)": "Teil 1: Lösung (RPKI)",
    "Partie 2 : solution (maximum-prefix)": "Teil 2: Lösung (maximum-prefix)",
    "Partie 3 : solution (GTSM)": "Teil 3: Lösung (GTSM)",
    "Partie 4 : solution (RTBH)": "Teil 4: Lösung (RTBH)",
    "Bonus : solution (BFD)": "Bonus: Lösung (BFD)",
    "1 — validation de l'origine (RPKI)": "1 — Ursprungsvalidierung (RPKI)",
    "`rov_r1`, `rov_rpki` (le validateur) ; `rov_isp1`, `rov_isp2`, `rov_peer` sans terminal": "`rov_r1`, `rov_rpki` (der Validator); `rov_isp1`, `rov_isp2`, `rov_peer` ohne Terminal",
    "2 — limiter les préfixes reçus": "2 — empfangene Präfixe begrenzen",
    "`pfx_r1` ; `pfx_isp`, `pfx_c1`, `pfx_c2` sans terminal": "`pfx_r1`; `pfx_isp`, `pfx_c1`, `pfx_c2` ohne Terminal",
    "`gtsm_r1` ; `gtsm_isp`, `gtsm_mid`, `gtsm_par` sans terminal": "`gtsm_r1`; `gtsm_isp`, `gtsm_mid`, `gtsm_par` ohne Terminal",
    "`bh_r1` ; `bh_isp`, `bh_cust`, `bh_srv` sans terminal": "`bh_r1`; `bh_isp`, `bh_cust`, `bh_srv` ohne Terminal",
    "`bfd_r1`, `bfd_isp1` ; `bfd_isp2`, le pont `bfd_sw` sans terminal": "`bfd_r1`, `bfd_isp1`; `bfd_isp2`, die Bridge `bfd_sw` ohne Terminal",
    "`bh_srv` (`{victim}` et `{control}`)": "`bh_srv` (`{victim}` und `{control}`)",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente les menaces sur BGP et les protections de ce TP
(RPKI et validation de l'origine, `maximum-prefix`, GTSM, RTBH, BFD), leur configuration avec FRR
et les commandes de diagnostic.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie. Chaque site a sa couleur
sur le schéma :

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Vous êtes l'opérateur de l'**AS {our_as}** : ses routeurs sont les `*_r1` de chaque site. Les
  autres routeurs appartiennent à d'autres opérateurs (vos fournisseurs, vos clients, un pair) : vous
  n'avez pas de terminal sur eux.
- Les routeurs font tourner **FRRouting** (FRR) avec `bgpd` : configurez-les avec `vtysh`. Toutes les
  sessions BGP de vos routeurs existent déjà, avec leurs politiques (route-maps `ALL`, `OWN`…) ; chaque
  partie leur ajoute une protection.
- Toutes les adresses sont en place, y compris les interfaces de bouclage (`lo`). Les fichiers
  `/etc/hosts` contiennent les noms : `rov_isp1-eth0` désigne l'adresse de l'interface `eth0` de
  `rov_isp1`, `gtsm_par-lo` son adresse de bouclage.

**Les AS des autres opérateurs.**

| routeur | AS |
|---------|----|
{as_rows}

**Plan d'adressage.** Les liens entre routeurs sont des /30. Les préfixes annoncés en BGP (les
vôtres comme ceux des autres AS) sont pris dans `{pub}`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).
- Une route-map modifiée prend effet au bout de quelques secondes ; `clear bgp A.B.C.D soft in`
  la réapplique aussitôt.

**Évaluation.** Chaque évaluation lit vos réponses, l'état de BGP sur les routeurs (sessions, tables,
RPKI, BFD, configuration), les tables de routage, et lance des `ping`. Elle coupe aussi pendant
{cut} s le lien de `bfd_r1` vers `bfd_isp1` (bonus).
""": """
Lesen Sie den Reiter **Informationen**: Er stellt die Bedrohungen für BGP und die Schutzmaßnahmen
dieses Labors vor (RPKI und Ursprungsvalidierung, `maximum-prefix`, GTSM, RTBH, BFD), ihre
Konfiguration mit FRR und die Diagnosebefehle.

**Das Netz.** Es besteht aus **fünf unabhängigen Standorten**, einem pro Teil. Jeder Standort hat
seine eigene Farbe im Schema:

| Teil | Standort | Maschinen |
|------|----------|-----------|
{site_rows}

- Sie sind der Betreiber von **AS {our_as}**: Seine Router sind die `*_r1` jedes Standorts. Die
  anderen Router gehören anderen Betreibern (Ihren Providern, Ihren Kunden, einem Peer): Sie haben
  kein Terminal auf ihnen.
- Auf den Routern läuft **FRRouting** (FRR) mit `bgpd`: Konfigurieren Sie sie mit `vtysh`. Alle
  BGP-Sitzungen Ihrer Router bestehen bereits, mit ihren Policies (Route-Maps `ALL`, `OWN`…); jeder
  Teil fügt ihnen einen Schutz hinzu.
- Alle Adressen sind eingerichtet, einschließlich der Loopback-Interfaces (`lo`). Die Dateien
  `/etc/hosts` enthalten die Namen: `rov_isp1-eth0` bezeichnet die Adresse des Interfaces `eth0` von
  `rov_isp1`, `gtsm_par-lo` die Loopback-Adresse von `gtsm_par`.

**Die AS der anderen Betreiber.**

| Router | AS |
|--------|----|
{as_rows}

**Adressplan.** Die Links zwischen den Routern sind /30-Netze. Die in BGP angekündigten Präfixe
(Ihre ebenso wie die der anderen AS) stammen aus `{pub}`.

| Netz | Präfix | Interfaces |
|------|--------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: Bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener
  Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Speichern Sie die FRR-Konfiguration (`write` in `vtysh`).
- Eine geänderte Route-Map wird nach einigen Sekunden wirksam; `clear bgp A.B.C.D soft in` wendet
  sie sofort erneut an.

**Bewertung.** Jede Bewertung liest Ihre Antworten, den Zustand von BGP auf den Routern (Sitzungen,
Tabellen, RPKI, BFD, Konfiguration) und die Routingtabellen und führt `ping`s aus. Sie trennt
außerdem für {cut} s den Link von `bfd_r1` zu `bfd_isp1` (Bonus).
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_rov`, `solve_pfx`, `solve_gtsm`, `solve_bh` et `solve_bfd` (onglet
*Appliquer une configuration*) appliquent la solution d'une seule partie et remplissent ses
formulaires. L'état `final` les applique toutes et attend la convergence (environ 40 s) puis
remplit tous les formulaires : une évaluation lancée dès son retour donne tous les points, bonus
compris.

Le validateur `rov_rpki` fait tourner `stayrtr` sur le fichier `{roa_file}` (relu toutes les
{refresh} s, journal `{log}`). S'il a été arrêté :
`cd /tmp && setsid -f stayrtr -bind :{port} -cache {roa_file} -checktime=false -refresh {refresh}
-metrics.addr 127.0.0.1:9847 > {log} 2>&1`, puis `rpki reset` sur `rov_r1` et `rov_peer`.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Die Zustände
`solve_rov`, `solve_pfx`, `solve_gtsm`, `solve_bh` und `solve_bfd` (Reiter *Konfiguration
anwenden*) wenden die Lösung eines einzigen Teils an und füllen dessen Formulare aus. Der Zustand
`final` wendet sie alle an, wartet die Konvergenz ab (etwa 40 s) und füllt dann alle Formulare aus:
Eine Bewertung, die gleich nach seiner Rückkehr gestartet wird, ergibt alle Punkte, Bonus
eingeschlossen.

Der Validator `rov_rpki` lässt `stayrtr` auf der Datei `{roa_file}` laufen (alle {refresh} s neu
eingelesen, Log `{log}`). Falls er gestoppt wurde:
`cd /tmp && setsid -f stayrtr -bind :{port} -cache {roa_file} -checktime=false -refresh {refresh}
-metrics.addr 127.0.0.1:9847 > {log} 2>&1`, dann `rpki reset` auf `rov_r1` und `rov_peer`.
""",
    "Partie 1 — validation de l'origine par RPKI (site rov)": "Teil 1 — Ursprungsvalidierung mit RPKI (Standort rov)",
    "Validation de l'origine par RPKI": "Ursprungsvalidierung mit RPKI",
    """
`rov_r1` a deux fournisseurs, `rov_isp1` (AS {as1}) et `rov_isp2` (AS {as2}), et un pair,
`rov_peer` (AS {asp}). Il annonce votre bloc `{own}` et, pour l'ingénierie de trafic, le /24 `{te}`.
Le validateur `rov_rpki` (`{rpki}`, réseau d'administration `rov_mgmt`) sert en RTR, sur le port
**{port}**, les ROA du fichier `{roa_file}` (section @@ref:validator@@) :

| préfixe | maxLength | AS d'origine |
|---------|-----------|--------------|
{roa_rows}

`rov_peer` est déjà connecté au validateur et **rejette les routes invalides**.

1. **Observation.** Sur `rov_r1`, regardez les routes reçues (`show bgp ipv4 unicast`) : par où passe
   le trafic vers `{h}` ? vers `{m24}` (`ip route get`) ? Qui annonce ces préfixes, avec quel AS
   d'origine ? Que dit `show rpki cache-connection` ?
2. **Connexion au cache.** Connectez `rov_r1` au validateur (section @@ref:rpki-frr@@) et vérifiez
   qu'il a reçu les VRP (`show rpki prefix-table`). Quel est l'état de validation de chaque route ?
3. **Politique.** Sur les sessions de **vos deux fournisseurs**, appliquez en entrée la politique
   suivante : rejeter les routes **invalid**, donner aux routes **valid** une `local-preference` de
   **{lp}**, garder les routes **notfound** telles quelles. Activez aussi `soft-reconfiguration
   inbound` sur ces deux sessions. Vérifiez la table de `rov_r1` et `ip route get` pour `{h}` et
   `{m24}`.
4. **Votre ROA.** Votre `{te}` est rejeté par `rov_peer` : avec `show rpki prefix {te} {our_as}` et
   `show rpki prefix-table` sur `rov_r1`, trouvez pourquoi. Corrigez la ROA de votre bloc dans
   `{roa_file}` sur `rov_rpki` (le fichier est relu toutes les {refresh} s) pour que votre /22
   **et** votre /24 soient valides.
""": """
`rov_r1` hat zwei Provider, `rov_isp1` (AS {as1}) und `rov_isp2` (AS {as2}), und einen Peer,
`rov_peer` (AS {asp}). Er kündigt Ihren Block `{own}` an und, für das Traffic Engineering, das /24
`{te}`. Der Validator `rov_rpki` (`{rpki}`, Management-Netz `rov_mgmt`) liefert über RTR auf Port
**{port}** die ROAs der Datei `{roa_file}` aus (Abschnitt @@ref:validator@@):

| Präfix | maxLength | Ursprungs-AS |
|--------|-----------|--------------|
{roa_rows}

`rov_peer` ist bereits mit dem Validator verbunden und **lehnt ungültige Routen ab**.

1. **Beobachtung.** Sehen Sie sich auf `rov_r1` die empfangenen Routen an (`show bgp ipv4 unicast`):
   Welchen Weg nimmt der Verkehr zu `{h}`? Und zu `{m24}` (`ip route get`)? Wer kündigt diese
   Präfixe an, mit welchem Ursprungs-AS? Was sagt `show rpki cache-connection`?
2. **Verbindung zum Cache.** Verbinden Sie `rov_r1` mit dem Validator (Abschnitt @@ref:rpki-frr@@)
   und prüfen Sie, ob er die VRPs empfangen hat (`show rpki prefix-table`). Welchen
   Validierungszustand hat jede Route?
3. **Policy.** Wenden Sie auf den Sitzungen **Ihrer beiden Provider** eingehend die folgende Policy
   an: **invalid**-Routen ablehnen, den **valid**-Routen eine `local-preference` von **{lp}** geben,
   die **notfound**-Routen unverändert lassen. Aktivieren Sie auf diesen beiden Sitzungen außerdem
   `soft-reconfiguration inbound`. Prüfen Sie die Tabelle von `rov_r1` und `ip route get` für `{h}`
   und `{m24}`.
4. **Ihre ROA.** Ihr `{te}` wird von `rov_peer` abgelehnt: Finden Sie mit
   `show rpki prefix {te} {our_as}` und `show rpki prefix-table` auf `rov_r1` heraus, warum.
   Korrigieren Sie die ROA Ihres Blocks in `{roa_file}` auf `rov_rpki` (die Datei wird alle
   {refresh} s neu eingelesen), damit Ihr /22 **und** Ihr /24 gültig sind.
""",
    """
**Indice 1.** Le bloc de configuration de la section @@ref:rpki-frr@@ sert de modèle pour le cache et
la route-map ; la section @@ref:rov@@ dit quand une route est valide, invalide ou sans ROA. Le format de
`{roa}` et ce que fait stayrtr quand le fichier change sont dans la section @@ref:validator@@.
""": """
**Hinweis 1.** Der Konfigurationsblock in Abschnitt @@ref:rpki-frr@@ ist das Muster für den Cache und
die Route-Map; Abschnitt @@ref:rov@@ sagt, wann eine Route gültig, ungültig oder ohne ROA ist. Das
Format von `{roa}` und was stayrtr bei einer Änderung der Datei macht, stehen in Abschnitt
@@ref:validator@@.
""",
    """
**Indice 2.**

- `No connection to RPKI cache server.` : vérifiez l'adresse et le port de la ligne `rpki cache`, puis
  tapez `rpki reset`. Une fois la connexion établie, `show bgp ipv4 unicast` met une lettre `V`, `I` ou
  `N` devant chaque route.
- Votre route-map prend la place de `FROM-PROVIDER` chez les deux fournisseurs. Elle a une séquence par
  cas et se termine par un refus implicite : si `{n1}` a disparu de la table, il manque la dernière
  séquence, `permit` sans `match`.
- `show rpki prefix {te} {our_as}` n'affiche rien : aucune ROA n'autorise cette route. Cherchez dans
  `show rpki prefix-table` celle qui contient ce préfixe et regardez ses longueurs, minimale et
  maximale.
- Après la correction du fichier, `{log}` de `rov_rpki` dit `New update` ou, si le JSON est faux,
  `Error updating`.
""": """
**Hinweis 2.**

- `No connection to RPKI cache server.`: Prüfen Sie Adresse und Port der Zeile `rpki cache` und geben
  Sie dann `rpki reset` ein. Sobald die Verbindung steht, setzt `show bgp ipv4 unicast` einen Buchstaben
  `V`, `I` oder `N` vor jede Route.
- Ihre Route-Map ersetzt `FROM-PROVIDER` bei beiden Providern. Sie hat eine Sequenz pro Fall und endet
  mit einer impliziten Ablehnung: Ist `{n1}` aus der Tabelle verschwunden, fehlt die letzte Sequenz,
  `permit` ohne `match`.
- `show rpki prefix {te} {our_as}` zeigt nichts an: Keine ROA erlaubt diese Route. Suchen Sie in
  `show rpki prefix-table` diejenige, die dieses Präfix enthält, und sehen Sie sich ihre Längen an, die
  minimale und die maximale.
- Nach der Korrektur der Datei meldet `{log}` auf `rov_rpki` `New update` oder, wenn das JSON falsch
  ist, `Error updating`.
""",
    """
**Indice 3.** Sur `rov_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Sur `rov_rpki`, seule la longueur maximale de la ligne de `{own}` change, avec un éditeur ou ainsi :

```
sed -i 's|"{own}", "maxLength": 22|"{own}", "maxLength": 24|' {roa}
grep '"{own}"' {roa}
```

{refresh} s plus tard, `tail -2 {log}` sur `rov_rpki` montre la mise à jour ; vérifiez alors sur
`rov_r1` :

```
vtysh -c "show rpki prefix {te} {our_as}"
vtysh -c "show bgp ipv4 unicast"
```

La première commande affiche maintenant une ROA, et la seconde un `V` devant `{own}` et devant `{te}`.
""": """
**Hinweis 3.** Auf `rov_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Auf `rov_rpki` ändert sich nur die maximale Länge in der Zeile von `{own}`, mit einem Editor oder so:

```
sed -i 's|"{own}", "maxLength": 22|"{own}", "maxLength": 24|' {roa}
grep '"{own}"' {roa}
```

{refresh} s später zeigt `tail -2 {log}` auf `rov_rpki` die Aktualisierung; prüfen Sie dann auf
`rov_r1`:

```
vtysh -c "show rpki prefix {te} {our_as}"
vtysh -c "show bgp ipv4 unicast"
```

Der erste Befehl zeigt nun eine ROA an und der zweite ein `V` vor `{own}` und vor `{te}`.
""",
    """
**Solution.**

{solution}

Sur `rov_rpki`, la ROA de `{own}` passe à `"maxLength": 24` :

```
{fixed}
```

Au départ, `rov_isp1` annonce `{h}` avec l'origine {as1} (chemin plus court que celui de `rov_isp2`,
qui ajoute deux fois son AS) : le trafic part chez lui, c'est un **détournement d'origine**
(`invalid` : la ROA autorise l'AS {as2}). Il annonce aussi `{m24}` avec l'origine **{as2}** forgée
(`{as1} {as2}`) : la plus longue correspondance l'emporte sur le `{m}` légitime de `rov_isp2`. L'origine
est la bonne, mais la ROA de `{m}` limite la longueur à 22 : `invalid` aussi. Après la politique, `{h}`
passe par `rov_isp2` (`{isp2}`), `{m24}` disparaît et le trafic suit `{m}`. La revalidation par
`rov_peer` demande un `clear bgp * soft in` de son côté : l'évaluation le fait.

Évaluation : `rov_cache_conf` (1), `rov_cache_up` (2), `rov_vrps` (1), `rov_hijack` (3 : plus de
chemin de `rov_isp1` pour `{h}`, meilleur chemin par `rov_isp2`), `rov_subprefix` (3 : `{m24}` rejeté,
`{m}` par `rov_isp2`), `rov_kernel` (2), `rov_notfound` (2 : `{n1}` toujours accepté), `rov_valid_pref`
(2 : local-preference {lp} des routes valides), `rov_roa` (4 : `{te}` et `{own}` valides et acceptés
par `rov_peer`).
""": """
**Lösung.**

{solution}

Auf `rov_rpki` erhält die ROA von `{own}` den Wert `"maxLength": 24`:

```
{fixed}
```

Zu Beginn kündigt `rov_isp1` `{h}` mit dem Ursprung {as1} an (ein kürzerer Pfad als der von
`rov_isp2`, das sein AS zweimal hinzufügt): Der Verkehr geht zu ihm, das ist ein **Origin-Hijack**
(`invalid`: Die ROA erlaubt das AS {as2}). Er kündigt außerdem `{m24}` mit dem gefälschten Ursprung
**{as2}** an (`{as1} {as2}`): Der längste Treffer gewinnt gegen das legitime `{m}` von `rov_isp2`.
Der Ursprung ist der richtige, aber die ROA von `{m}` begrenzt die Länge auf 22: ebenfalls
`invalid`. Nach der Policy läuft `{h}` über `rov_isp2` (`{isp2}`), `{m24}` verschwindet und der
Verkehr folgt `{m}`. Die Neuvalidierung durch `rov_peer` erfordert ein `clear bgp * soft in` auf
seiner Seite: Die Bewertung erledigt das.

Bewertung: `rov_cache_conf` (1), `rov_cache_up` (2), `rov_vrps` (1), `rov_hijack` (3: kein Pfad von
`rov_isp1` mehr für `{h}`, bester Pfad über `rov_isp2`), `rov_subprefix` (3: `{m24}` abgelehnt,
`{m}` über `rov_isp2`), `rov_kernel` (2), `rov_notfound` (2: `{n1}` weiterhin angenommen),
`rov_valid_pref` (2: Local Preference {lp} für die gültigen Routen), `rov_roa` (4: `{te}` und
`{own}` gültig und von `rov_peer` angenommen).
""",
    "Observations sur le site rov": "Beobachtungen zum Standort rov",
    """
- port TCP du protocole RPKI-RTR de `rov_rpki` : @@{{port:[0-9]+}}@@
- seul AS autorisé à originer `{h}` : @@{{origin:[0-9]+}}@@
- état de validation du chemin de `{h}` reçu de `rov_isp1` :
  @@{{state:>valid>>>valid|invalid>>>invalid|notfound>>>notfound}}@@
- `{m24}` annoncé par `rov_isp1` est invalide car :
  @@{{why:>son AS d'origine n'est pas celui de la ROA>>>origin|il est plus long que le maxLength de la ROA>>>maxlength|aucune ROA ne le couvre>>>noroa|sa signature est expirée>>>expired}}@@
- après la correction d'une ROA, un routeur qui avait rejeté la route la récupère :
  @@{{refresh:>tout seul, dès la notification du cache>>>auto|avec clear bgp X soft in de son côté>>>softin|seulement après un redémarrage de bgpd>>>restart|jamais : il faut une nouvelle ROA>>>never}}@@
""": """
- TCP-Port des Protokolls RPKI-RTR auf `rov_rpki`: @@{{port:[0-9]+}}@@
- einziges AS, das `{h}` originieren darf: @@{{origin:[0-9]+}}@@
- Validierungszustand des von `rov_isp1` empfangenen Pfads zu `{h}`:
  @@{{state:>valid>>>valid|invalid>>>invalid|notfound>>>notfound}}@@
- `{m24}`, angekündigt von `rov_isp1`, ist ungültig, weil:
  @@{{why:>sein Ursprungs-AS nicht das der ROA ist>>>origin|es länger als die maxLength der ROA ist>>>maxlength|keine ROA es abdeckt>>>noroa|seine Signatur abgelaufen ist>>>expired}}@@
- nach der Korrektur einer ROA erhält ein Router, der die Route abgelehnt hatte, sie zurück:
  @@{{refresh:>von selbst, sobald der Cache ihn benachrichtigt>>>auto|mit clear bgp X soft in auf seiner Seite>>>softin|erst nach einem Neustart von bgpd>>>restart|nie: Es braucht eine neue ROA>>>never}}@@
""",
    """
**Indice 1.** Le port et l'AS autorisé pour `{h}` sont dans l'énoncé de la question 1 (la phrase sur
le validateur et le tableau des ROA). Les états et leurs conditions sont dans le tableau de la section
@@ref:rov@@ ; ce qui arrive à une route déjà rejetée est dans le dernier point de la section
@@ref:rpki-frr@@.
""": """
**Hinweis 1.** Der Port und das für `{h}` erlaubte AS stehen im Text von Frage 1 (im Satz über den
Validator und in der Tabelle der ROAs). Die Zustände und ihre Bedingungen stehen in der Tabelle von
Abschnitt @@ref:rov@@; was mit einer bereits abgelehnten Route geschieht, steht im letzten Punkt von
Abschnitt @@ref:rpki-frr@@.
""",
    """
**Indice 2.**

- L'AS d'origine est le dernier de l'AS_PATH. `{h}` a deux chemins : celui de `rov_isp1` est la ligne
  dont le prochain saut est `{isp1}`.
- Pour `{m24}`, cherchez dans les ROA celle dont le préfixe le contient, puis comparez séparément l'AS
  d'origine et la longueur : un seul des deux ne convient pas.
- Votre route-map retire les routes rejetées de la table. Avec `soft-reconfiguration inbound`, elles
  restent visibles dans `received-routes`, avec leur AS_PATH.
""": """
**Hinweis 2.**

- Das Ursprungs-AS ist das letzte des AS_PATH. `{h}` hat zwei Pfade: Der von `rov_isp1` ist die Zeile
  mit dem Next Hop `{isp1}`.
- Suchen Sie für `{m24}` die ROA, deren Präfix es enthält, und vergleichen Sie dann Ursprungs-AS und
  Länge getrennt: Nur eines von beiden passt nicht.
- Ihre Route-Map entfernt die abgelehnten Routen aus der Tabelle. Mit `soft-reconfiguration inbound`
  bleiben sie in `received-routes` sichtbar, mit ihrem AS_PATH.
""",
    """
**Indice 3.** Sur `rov_r1`, une fois le cache connecté et `soft-reconfiguration inbound` en place :

```
vtysh -c "show rpki prefix-table"
vtysh -c "show bgp ipv4 unicast neighbors {isp1} received-routes"
```

Pour `{h}`, puis pour `{m24}`, prenez dans la première sortie la ligne qui contient le préfixe (adresse,
longueurs minimale et maximale, AS) et dans la seconde le dernier AS de la colonne `Path`, et appliquez
le tableau de la section @@ref:rov@@. Pour la dernière réponse, qui a encore la route après un rejet :
le routeur qui l'a refusée, ou son pair ?
""": """
**Hinweis 3.** Auf `rov_r1`, sobald der Cache verbunden und `soft-reconfiguration inbound`
eingerichtet ist:

```
vtysh -c "show rpki prefix-table"
vtysh -c "show bgp ipv4 unicast neighbors {isp1} received-routes"
```

Nehmen Sie für `{h}` und dann für `{m24}` aus der ersten Ausgabe die Zeile, die das Präfix enthält
(Adresse, minimale und maximale Länge, AS), und aus der zweiten das letzte AS der Spalte `Path`, und
wenden Sie die Tabelle von Abschnitt @@ref:rov@@ an. Zur letzten Antwort: Wer hat die Route nach einer
Ablehnung noch, der Router, der sie abgelehnt hat, oder sein Peer?
""",
    """
**Solution.** **{port}** ; **{as2}** ; **invalid** ; **plus long que le maxLength** (origine {as2}
forgée, mais la ROA de `{m}` dit 22) ; **avec `clear bgp X soft in`** (une route rejetée n'est plus
connue du routeur : il doit la redemander).

Évaluation : `rov_q_port`, `rov_q_origin` (1 chacun) et, pour l'enseignant seulement (choix dans une
liste), `rov_q_state`, `rov_q_why`, `rov_q_refresh` (1 chacun).
""": """
**Lösung.** **{port}**; **{as2}**; **invalid**; **länger als die maxLength** (Ursprung {as2}
gefälscht, aber die ROA von `{m}` sagt 22); **mit `clear bgp X soft in`** (eine abgelehnte Route
ist dem Router nicht mehr bekannt: Er muss sie erneut anfordern).

Bewertung: `rov_q_port`, `rov_q_origin` (je 1 Punkt) und, nur für die Lehrkraft (Auswahl aus einer
Liste), `rov_q_state`, `rov_q_why`, `rov_q_refresh` (je 1 Punkt).
""",
    "rov_r1 configuré avec le cache RPKI": "rov_r1 mit dem RPKI-Cache konfiguriert",
    "rov_r1 connecté au cache RPKI": "rov_r1 mit dem RPKI-Cache verbunden",
    "VRP reçues par rov_r1": "von rov_r1 empfangene VRPs",
    "détournement d'origine rejeté": "Origin-Hijack abgelehnt",
    "détournement de sous-préfixe rejeté": "Subpräfix-Hijack abgelehnt",
    "le trafic vers le préfixe détourné suit le chemin légitime": "der Verkehr zum gekaperten Präfix folgt dem legitimen Pfad",
    "les routes notfound restent acceptées": "notfound-Routen werden weiterhin angenommen",
    "routes valides préférées": "gültige Routen bevorzugt",
    "ROA corrigée : votre /24 accepté par rov_peer": "ROA korrigiert: Ihr /24 wird von rov_peer angenommen",
    "port RPKI-RTR": "RPKI-RTR-Port",
    "AS d'origine autorisé": "erlaubtes Ursprungs-AS",
    "état de validation d'un détournement": "Validierungszustand eines Hijacks",
    "cause de l'invalidité d'un sous-préfixe": "Ursache der Ungültigkeit eines Subpräfixes",
    "retour d'une route rejetée": "Rückkehr einer abgelehnten Route",
    "Partie 2 — limiter les préfixes reçus (site pfx)": "Teil 2 — empfangene Präfixe begrenzen (Standort pfx)",
    "Limiter les préfixes reçus": "Empfangene Präfixe begrenzen",
    """
`pfx_r1` a un fournisseur, `pfx_isp` (AS {asi}), et deux clients : `pfx_c1` (AS {as1}), qui annonce
ses quatre /24 (`{c1a}` à `{c1d}`), et `pfx_c2` (AS {as2}), qui devrait n'annoncer que `{c2a}` et
`{c2b}`. Les sessions des clients acceptent tout ce qu'ils annoncent (route-map `ALL`), et `pfx_r1`
réannonce tout à son fournisseur.

1. **Observation.** Combien de préfixes `pfx_r1` reçoit-il de chaque client (`show bgp ipv4 unicast
   summary`) ? Que réannonce-t-il à `pfx_isp` (`show bgp ipv4 unicast neighbors {isp}
   advertised-routes`) ? D'où viennent les routes de `pfx_c2` (`show bgp ipv4 unicast` : AS_PATH,
   origine `?`) ?
2. **Protection.** Le contrat de chaque client fixe une limite de **{limit}** préfixes : configurez-la
   sur les deux sessions avec une **alerte à {threshold} %** de la limite (section @@ref:maxprefix@@).
   Ni `warning-only` ni `restart` : une session qui dépasse la limite reste fermée.
3. Vérifiez l'état des deux sessions, le message du journal (`/var/log/frr/frr.log`) et ce que reçoit
   maintenant `pfx_isp`.
""": """
`pfx_r1` hat einen Provider, `pfx_isp` (AS {asi}), und zwei Kunden: `pfx_c1` (AS {as1}), der seine
vier /24 ankündigt (`{c1a}` bis `{c1d}`), und `pfx_c2` (AS {as2}), der nur `{c2a}` und `{c2b}`
ankündigen sollte. Die Sitzungen der Kunden nehmen alles an, was sie ankündigen (Route-Map `ALL`),
und `pfx_r1` gibt alles an seinen Provider weiter.

1. **Beobachtung.** Wie viele Präfixe empfängt `pfx_r1` von jedem Kunden (`show bgp ipv4 unicast
   summary`)? Was gibt er an `pfx_isp` weiter (`show bgp ipv4 unicast neighbors {isp}
   advertised-routes`)? Woher kommen die Routen von `pfx_c2` (`show bgp ipv4 unicast`: AS_PATH,
   Ursprung `?`)?
2. **Schutz.** Der Vertrag jedes Kunden legt ein Limit von **{limit}** Präfixen fest: Konfigurieren
   Sie es auf beiden Sitzungen mit einer **Warnung bei {threshold} %** des Limits (Abschnitt
   @@ref:maxprefix@@). Weder `warning-only` noch `restart`: Eine Sitzung, die das Limit
   überschreitet, bleibt geschlossen.
3. Prüfen Sie den Zustand beider Sitzungen, die Meldung im Log (`/var/log/frr/frr.log`) und was
   `pfx_isp` jetzt empfängt.
""",
    """
**Indice 1.** Les quatre formes de `maximum-prefix`, avec l'effet de chacune, sont dans le bloc de la
section @@ref:maxprefix@@ ; ce que montrent les commandes `show` et le journal une fois la limite
dépassée est décrit juste en dessous.
""": """
**Hinweis 1.** Die vier Formen von `maximum-prefix` mit ihrer jeweiligen Wirkung stehen im Block von
Abschnitt @@ref:maxprefix@@; was die `show`-Befehle und das Log nach einer Überschreitung anzeigen, ist
direkt darunter beschrieben.
""",
    """
**Indice 2.**

- La ligne porte sur un voisin : il en faut une par client. Elle se termine par deux nombres, la limite
  puis le seuil en pourcentage, écrit sans le signe `%`.
- La session de `pfx_c2` se ferme dès que la ligne est tapée : c'est le résultat demandé. Celle de
  `pfx_c1` doit rester ouverte, avec ses quatre préfixes.
- Dans le journal, cherchez le message `MAXPFXEXCEED`.
- Pour voir l'effet chez le fournisseur, relancez la commande `advertised-routes` de l'étape 1 vers
  `{isp}` : les préfixes de la fuite ont disparu, ceux de `pfx_c1` restent.
""": """
**Hinweis 2.**

- Die Zeile gilt für einen Nachbarn: Es braucht eine pro Kunde. Sie endet mit zwei Zahlen, dem Limit und
  dann der Schwelle in Prozent, ohne das Zeichen `%` geschrieben.
- Die Sitzung von `pfx_c2` wird geschlossen, sobald die Zeile eingegeben ist: Das ist das verlangte
  Ergebnis. Die von `pfx_c1` muss offen bleiben, mit ihren vier Präfixen.
- Suchen Sie im Log die Meldung `MAXPFXEXCEED`.
- Um die Wirkung beim Provider zu sehen, führen Sie den Befehl `advertised-routes` aus Schritt 1 zu
  `{isp}` noch einmal aus: Die Präfixe des Lecks sind verschwunden, die von `pfx_c1` bleiben.
""",
    """
**Indice 3.** Sur `pfx_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

Puis, dans un terminal de `pfx_r1` :

```
vtysh -c "show bgp ipv4 unicast summary"
grep MAXPFX /var/log/frr/frr.log
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```
""": """
**Hinweis 3.** Auf `pfx_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Danach in einem Terminal von `pfx_r1`:

```
vtysh -c "show bgp ipv4 unicast summary"
grep MAXPFX /var/log/frr/frr.log
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```
""",
    """
**Solution.**

{solution}

`pfx_c2` redistribue {count} routes statiques en plus de ses deux préfixes ({total} au total, origine
`incomplete`) : une fuite. Avec la limite, sa session se ferme aussitôt (`Idle (PfxCt)`, journal
`%MAXPFXEXCEED: No. of IPv4 Unicast prefix received from {c2}(pfx_c2) {total} exceed, limit {limit}`) et
les routes disparaissent de `pfx_isp`. `pfx_c1` reste établi (4 préfixes, sous le seuil d'alerte ou
au-dessus selon {threshold} % de {limit}).

Évaluation : `pfx_conf_c1`, `pfx_conf_c2` (2 chacun : limite {limit}, seuil {threshold}, sans
`warning-only` ni `restart`), `pfx_c2_down` (3), `pfx_c1_up` (2 : établi, 4 préfixes), `pfx_leak` (3 : plus
aucune route de la fuite chez `pfx_isp`, les 4 de `pfx_c1` toujours là).
""": """
**Lösung.**

{solution}

`pfx_c2` redistribuiert zusätzlich zu seinen beiden Präfixen {count} statische Routen ({total}
insgesamt, Ursprung `incomplete`): ein Leak. Mit dem Limit schließt sich seine Sitzung sofort
(`Idle (PfxCt)`, Log
`%MAXPFXEXCEED: No. of IPv4 Unicast prefix received from {c2}(pfx_c2) {total} exceed, limit {limit}`),
und die Routen verschwinden von `pfx_isp`. `pfx_c1` bleibt aufgebaut (4 Präfixe, je nach
{threshold} % von {limit} unter oder über der Warnschwelle).

Bewertung: `pfx_conf_c1`, `pfx_conf_c2` (je 2: Limit {limit}, Schwelle {threshold}, weder
`warning-only` noch `restart`), `pfx_c2_down` (3), `pfx_c1_up` (2: aufgebaut, 4 Präfixe), `pfx_leak`
(3: keine Route des Leaks mehr bei `pfx_isp`, die 4 von `pfx_c1` weiterhin vorhanden).
""",
    "Observations sur le site pfx": "Beobachtungen zum Standort pfx",
    """
- état affiché pour `pfx_c2` dans `show bgp ipv4 unicast summary` une fois la limite en place :
  @@{state:.+}@@
- nombre de préfixes que `pfx_c2` a envoyés (journal) : @@{count:[0-9]+}@@
- une fois la fuite corrigée chez `pfx_c2`, la session se rétablit :
  @@{restore:>toute seule au bout de 120 s>>>auto|avec clear bgp sur pfx_r1>>>clear|en retirant maximum-prefix seulement>>>remove|jamais>>>never}@@
- avec `warning-only` à la place, la fuite :
  @@{warning:>serait acceptée et réannoncée à pfx_isp>>>leak|serait refusée, la session restant ouverte>>>filtered|fermerait la session après 30 min>>>delayed}@@
""": """
- für `pfx_c2` in `show bgp ipv4 unicast summary` angezeigter Zustand, sobald das Limit eingerichtet
  ist:
  @@{state:.+}@@
- Anzahl der Präfixe, die `pfx_c2` gesendet hat (Log): @@{count:[0-9]+}@@
- sobald das Leak bei `pfx_c2` behoben ist, wird die Sitzung wiederhergestellt:
  @@{restore:>von selbst nach 120 s>>>auto|mit clear bgp auf pfx_r1>>>clear|allein durch Entfernen von maximum-prefix>>>remove|nie>>>never}@@
- mit `warning-only` stattdessen würde das Leak:
  @@{warning:>angenommen und an pfx_isp weitergegeben werden>>>leak|abgelehnt werden, wobei die Sitzung offen bleibt>>>filtered|die Sitzung nach 30 min schließen>>>delayed}@@
""",
    """
**Indice 1.** L'état est dans la colonne `State/PfxRcd` de la commande citée, le nombre de préfixes
dans le message de `/var/log/frr/frr.log`. Le retour d'une session fermée et l'effet de `warning-only`
sont dans la section @@ref:maxprefix@@ (le bloc et le deuxième point).
""": """
**Hinweis 1.** Der Zustand steht in der Spalte `State/PfxRcd` des genannten Befehls, die Anzahl der
Präfixe in der Meldung von `/var/log/frr/frr.log`. Die Rückkehr einer geschlossenen Sitzung und die
Wirkung von `warning-only` stehen in Abschnitt @@ref:maxprefix@@ (im Block und im zweiten Punkt).
""",
    """
**Indice 2.**

- La colonne `State/PfxRcd` contient un nombre de préfixes quand la session est établie, un texte
  sinon : recopiez ce texte en entier.
- Le message `MAXPFXEXCEED` contient deux nombres après `{c2}(pfx_c2)` : ce que le pair a envoyé, puis
  votre limite.
- Pour le retour de la session, relisez votre ligne : a-t-elle le mot-clé qui rétablit tout seul ?
- Pour `warning-only`, demandez-vous ce qui arrête encore les routes de `pfx_c2` entre `pfx_r1` et
  `pfx_isp`.
""": """
**Hinweis 2.**

- Die Spalte `State/PfxRcd` enthält eine Anzahl von Präfixen, wenn die Sitzung aufgebaut ist, sonst
  einen Text: Übernehmen Sie diesen Text vollständig.
- Die Meldung `MAXPFXEXCEED` enthält nach `{c2}(pfx_c2)` zwei Zahlen: was der Peer gesendet hat, dann
  Ihr Limit.
- Lesen Sie zur Rückkehr der Sitzung Ihre Zeile noch einmal: Enthält sie das Schlüsselwort, das sie von
  allein wiederherstellt?
- Fragen Sie sich bei `warning-only`, was die Routen von `pfx_c2` zwischen `pfx_r1` und `pfx_isp` noch
  aufhält.
""",
    """
**Indice 3.** Sur `pfx_r1`, une fois la limite en place :

```
vtysh -c "show bgp ipv4 unicast summary" | grep -E "State|{c2}"
grep MAXPFXEXCEED /var/log/frr/frr.log | tail -1
```

Dans la première sortie, prenez ce qui est écrit sous `State/PfxRcd` pour `{c2}` ; dans la seconde, le
nombre placé juste avant `exceed`. Pour les deux dernières réponses, comparez les commentaires des
lignes du bloc de la section @@ref:maxprefix@@ : `warning-only` change-t-il autre chose que le journal ?
""": """
**Hinweis 3.** Auf `pfx_r1`, sobald das Limit eingerichtet ist:

```
vtysh -c "show bgp ipv4 unicast summary" | grep -E "State|{c2}"
grep MAXPFXEXCEED /var/log/frr/frr.log | tail -1
```

Nehmen Sie aus der ersten Ausgabe, was unter `State/PfxRcd` für `{c2}` steht, und aus der zweiten die
Zahl direkt vor `exceed`. Vergleichen Sie für die letzten beiden Antworten die Kommentare der Zeilen im
Block von Abschnitt @@ref:maxprefix@@: Ändert `warning-only` etwas anderes als das Log?
""",
    """
**Solution.** **`Idle (PfxCt)`** ; **{total}** ; **avec `clear bgp {c2}`** (la session reste fermée
sans `restart`) ; avec `warning-only`, la fuite **serait acceptée et réannoncée** (une alerte au
journal seulement).

Évaluation : `pfx_q_state`, `pfx_q_count` (1 chacun) et, pour l'enseignant seulement, `pfx_q_restore`,
`pfx_q_warning` (1 chacun).
""": """
**Lösung.** **`Idle (PfxCt)`**; **{total}**; **mit `clear bgp {c2}`** (die Sitzung bleibt ohne
`restart` geschlossen); mit `warning-only` würde das Leak **angenommen und weitergegeben werden**
(nur eine Warnung im Log).

Bewertung: `pfx_q_state`, `pfx_q_count` (je 1 Punkt) und, nur für die Lehrkraft, `pfx_q_restore`,
`pfx_q_warning` (je 1 Punkt).
""",
    "limite de préfixes de pfx_c1": "Präfix-Limit von pfx_c1",
    "limite de préfixes de pfx_c2": "Präfix-Limit von pfx_c2",
    "session de pfx_c2 fermée par la limite": "Sitzung von pfx_c2 durch das Limit geschlossen",
    "session de pfx_c1 établie sous la limite": "Sitzung von pfx_c1 unterhalb des Limits aufgebaut",
    "la fuite n'atteint plus pfx_isp": "das Leak erreicht pfx_isp nicht mehr",
    "état d'une session fermée": "Zustand einer geschlossenen Sitzung",
    "taille de la fuite": "Größe des Leaks",
    "rétablissement de la session": "Wiederherstellung der Sitzung",
    "effet de warning-only": "Wirkung von warning-only",
    "Partie 3 — GTSM (site gtsm)": "Teil 3 — GTSM (Standort gtsm)",
    "Protéger les sessions avec GTSM": "Die Sitzungen mit GTSM schützen",
    """
`gtsm_r1` a deux sessions eBGP, qui ne s'établissent pas (`Active` ou `Idle`) :

- avec son fournisseur `gtsm_isp` (AS {asi}, `{isp}`), directement connecté ;
- avec un partenaire, `gtsm_par` (AS {asp}), entre les adresses de bouclage (`{r1lo}` et `{parlo}`) à
  travers le routeur `gtsm_mid` : `gtsm_r1` a pour cela `ebgp-multihop 2` et `update-source lo`.

Les deux opérateurs **exigent GTSM** (section @@ref:gtsm@@), chacun avec le nombre de sauts qui le
sépare de `gtsm_r1`. Ils retentent d'ouvrir la session toutes les {retry} s.

1. **Observation.** Avec `tcpdump -nvi eth0 tcp port 179` puis sur `eth1`, regardez les paquets
   échangés : quels TTL ? Que montrent `show bgp ipv4 unicast summary` et `show bgp neighbors` ?
2. **Configuration.** Activez GTSM sur les deux sessions de `gtsm_r1`, avec le bon nombre de sauts.
3. Vérifiez que les deux sessions s'établissent et que les préfixes `{pisp}` et `{ppar}` sont reçus ;
   observez à nouveau les TTL. Une session peut mettre jusqu'à trois minutes à s'établir : le routeur
   d'en face attend la fin de sa tentative précédente (`OpenSent`), restée sans réponse.
""": """
`gtsm_r1` hat zwei eBGP-Sitzungen, die nicht zustande kommen (`Active` oder `Idle`):

- mit seinem Provider `gtsm_isp` (AS {asi}, `{isp}`), direkt verbunden;
- mit einem Partner, `gtsm_par` (AS {asp}), zwischen den Loopback-Adressen (`{r1lo}` und `{parlo}`)
  über den Router `gtsm_mid`: Dafür hat `gtsm_r1` `ebgp-multihop 2` und `update-source lo`.

Beide Betreiber **verlangen GTSM** (Abschnitt @@ref:gtsm@@), jeder mit der Anzahl von Hops, die ihn
von `gtsm_r1` trennt. Sie versuchen alle {retry} s erneut, die Sitzung zu öffnen.

1. **Beobachtung.** Sehen Sie sich mit `tcpdump -nvi eth0 tcp port 179` und dann auf `eth1` die
   ausgetauschten Pakete an: Welche TTL-Werte? Was zeigen `show bgp ipv4 unicast summary` und
   `show bgp neighbors`?
2. **Konfiguration.** Aktivieren Sie GTSM auf beiden Sitzungen von `gtsm_r1`, mit der richtigen
   Anzahl von Hops.
3. Prüfen Sie, ob beide Sitzungen zustande kommen und die Präfixe `{pisp}` und `{ppar}` empfangen
   werden; beobachten Sie erneut die TTL-Werte. Eine Sitzung kann bis zu drei Minuten brauchen, bis
   sie aufgebaut ist: Der Router gegenüber wartet das Ende seines vorherigen, unbeantwortet
   gebliebenen Versuchs ab (`OpenSent`).
""",
    """
**Indice 1.** La commande, avec un exemple pour un pair directement connecté et un pour un pair joint
par sa loopback, est dans la section @@ref:gtsm@@, comme la règle qui relie le nombre de sauts au TTL
accepté. Lisez aussi le premier point sous l'exemple : il concerne `gtsm_par`.
""": """
**Hinweis 1.** Der Befehl, mit einem Beispiel für einen direkt verbundenen und einem für einen über
sein Loopback erreichten Peer, steht in Abschnitt @@ref:gtsm@@, ebenso die Regel, die die Anzahl der
Hops mit dem akzeptierten TTL verbindet. Lesen Sie auch den ersten Punkt unter dem Beispiel: Er betrifft
`gtsm_par`.
""",
    """
**Indice 2.**

- `% ebgp-multihop and ttl-security cannot be configured together` : la ligne `ttl-security` a été
  refusée. Supprimez d'abord la ligne `ebgp-multihop` de `{par}`, avec `no`.
- Le nombre de sauts n'est pas le même pour les deux pairs : comptez les liens à traverser jusqu'à
  chacun, sur le schéma.
- Un `0` dans la colonne `State/PfxRcd` pour `{par}` ne suffit pas : sans GTSM chez vous, la session
  peut sembler ouverte de votre côté alors qu'aucun préfixe n'arrive.
- Après une configuration juste, les sessions peuvent rester `Idle` environ trois minutes : attendez
  avant de changer autre chose.
""": """
**Hinweis 2.**

- `% ebgp-multihop and ttl-security cannot be configured together`: Die Zeile `ttl-security` wurde
  abgelehnt. Entfernen Sie zuerst die Zeile `ebgp-multihop` von `{par}` mit `no`.
- Die Anzahl der Hops ist für die beiden Peers nicht gleich: Zählen Sie auf dem Schema die Links bis zu
  jedem von ihnen.
- Eine `0` in der Spalte `State/PfxRcd` für `{par}` genügt nicht: Ohne GTSM auf Ihrem Router kann die
  Sitzung auf Ihrer Seite offen aussehen, obwohl kein Präfix ankommt.
- Nach einer richtigen Konfiguration können die Sitzungen etwa drei Minuten `Idle` bleiben: Warten Sie,
  bevor Sie etwas anderes ändern.
""",
    """
**Indice 3.** Sur `gtsm_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`), dans
cet ordre :

```
{conf}
```

Environ trois minutes plus tard, dans un terminal de `gtsm_r1` :

```
vtysh -c "show running-config" | grep ttl-security
vtysh -c "show bgp ipv4 unicast summary"
```

Les deux voisins ont alors `1` dans la colonne `State/PfxRcd` : chacun annonce un préfixe.
""": """
**Hinweis 3.** Auf `gtsm_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`), in
dieser Reihenfolge:

```
{conf}
```

Etwa drei Minuten später in einem Terminal von `gtsm_r1`:

```
vtysh -c "show running-config" | grep ttl-security
vtysh -c "show bgp ipv4 unicast summary"
```

Beide Nachbarn haben dann `1` in der Spalte `State/PfxRcd`: Jeder kündigt ein Präfix an.
""",
    """
**Solution.**

{solution}

Sans GTSM, `gtsm_r1` émet ses paquets eBGP avec un TTL de 1 (2 vers `gtsm_par` avec `ebgp-multihop 2`,
qui arrivent avec 1) : `gtsm_isp` exige 255, `gtsm_par` 254 au moins, et les jettent. `ebgp-multihop`
et `ttl-security` sont incompatibles : il faut retirer le premier. Avec `hops 2`, `gtsm_r1` accepte
les paquets qui arrivent avec un TTL ≥ 254 : ceux de `gtsm_par` (255 − 1 saut).

Évaluation : `gtsm_isp_conf` (2), `gtsm_isp_up` (3 : établie grâce à GTSM, `{pisp}` reçu),
`gtsm_par_conf` (2 : `hops 2`, plus d'`ebgp-multihop`), `gtsm_par_up` (3 : établie grâce à GTSM,
`{ppar}` reçu).
""": """
**Lösung.**

{solution}

Ohne GTSM sendet `gtsm_r1` seine eBGP-Pakete mit einer TTL von 1 (2 in Richtung `gtsm_par` mit
`ebgp-multihop 2`, die mit 1 ankommen): `gtsm_isp` verlangt 255, `gtsm_par` mindestens 254, und sie
verwerfen sie. `ebgp-multihop` und `ttl-security` sind unvereinbar: Ersteres muss entfernt werden.
Mit `hops 2` nimmt `gtsm_r1` die Pakete an, die mit einer TTL ≥ 254 ankommen: die von `gtsm_par`
(255 − 1 Hop).

Bewertung: `gtsm_isp_conf` (2), `gtsm_isp_up` (3: dank GTSM aufgebaut, `{pisp}` empfangen),
`gtsm_par_conf` (2: `hops 2`, kein `ebgp-multihop` mehr), `gtsm_par_up` (3: dank GTSM aufgebaut,
`{ppar}` empfangen).
""",
    "Observations sur le site gtsm": "Beobachtungen zum Standort gtsm",
    """
- TTL minimal des paquets de `gtsm_par` qu'accepte `gtsm_r1` une fois GTSM en place : @@{minttl:[0-9]+}@@
- TTL des paquets BGP émis par un routeur avec GTSM : @@{sent:[0-9]+}@@
- TTL des paquets d'une session eBGP sans GTSM ni `ebgp-multihop` : @@{default:[0-9]+}@@
- si un seul des deux pairs active GTSM, la session :
  @@{oneside:>ne s'établit pas (les paquets de l'autre sont jetés)>>>active|s'établit sans protection>>>open|s'établit puis se ferme toutes les 180 s>>>flap}@@
""": """
- minimale TTL der Pakete von `gtsm_par`, die `gtsm_r1` annimmt, sobald GTSM eingerichtet ist: @@{minttl:[0-9]+}@@
- TTL der BGP-Pakete, die ein Router mit GTSM sendet: @@{sent:[0-9]+}@@
- TTL der Pakete einer eBGP-Sitzung ohne GTSM und ohne `ebgp-multihop`: @@{default:[0-9]+}@@
- wenn nur einer der beiden Peers GTSM aktiviert, gilt für die Sitzung:
  @@{oneside:>sie kommt nicht zustande (die Pakete des anderen werden verworfen)>>>active|sie kommt ohne Schutz zustande>>>open|sie kommt zustande und schließt sich dann alle 180 s>>>flap}@@
""",
    """
**Indice 1.** La règle du TTL minimal, le TTL émis avec GTSM et celui d'une session eBGP ordinaire
sont dans les deux premiers points de la section @@ref:gtsm@@ ; le cas d'un seul côté configuré est dans
le point sur les deux côtés. `tcpdump` sur `gtsm_r1` montre les TTL réels.
""": """
**Hinweis 1.** Die Regel für den minimalen TTL, der mit GTSM gesendete TTL und der einer gewöhnlichen
eBGP-Sitzung stehen in den ersten beiden Punkten von Abschnitt @@ref:gtsm@@; der Fall einer einzigen
konfigurierten Seite steht im Punkt über beide Seiten. `tcpdump` auf `gtsm_r1` zeigt die tatsächlichen
TTLs.
""",
    """
**Indice 2.**

- Le TTL minimal dépend du nombre de sauts que vous avez configuré pour `{par}`, pas pour l'autre pair.
- Un TTL capturé à l'arrivée a déjà été diminué par `gtsm_mid` : le TTL émis se lit sur les messages BGP
  qui partent de `gtsm_r1`.
- La question sur un seul côté est la situation de départ du site : seuls `gtsm_isp` et `gtsm_par`
  exigeaient GTSM.
""": """
**Hinweis 2.**

- Der minimale TTL hängt von der Anzahl der Hops ab, die Sie für `{par}` konfiguriert haben, nicht für
  den anderen Peer.
- Ein bei der Ankunft mitgeschnittener TTL wurde von `gtsm_mid` bereits verringert: Den gesendeten TTL
  liest man an den BGP-Nachrichten ab, die `gtsm_r1` verlassen.
- Die Frage nach einer einzigen Seite beschreibt die Ausgangslage des Standorts: Nur `gtsm_isp` und
  `gtsm_par` verlangten GTSM.
""",
    """
**Indice 3.** Sur `gtsm_r1`, une fois les sessions établies (un message passe toutes les minutes) :

```
timeout 70 tcpdump -nvi eth1 tcp port 179
```

Lisez les paquets suivis de `Keepalive Message`, pas ceux marqués `[R]`, restes d'une tentative
précédente. Le `ttl` est sur la première ligne de chaque paquet, les adresses sur la suivante : `{r1}`
est la source des paquets que vous émettez, `{par}` celle des paquets reçus. Pour le TTL minimal,
appliquez la formule de la section @@ref:gtsm@@ avec le nombre de votre ligne `ttl-security` et comparez
avec les paquets reçus. Pour le TTL sans GTSM, prenez la valeur entre parenthèses dans la même section.
""": """
**Hinweis 3.** Auf `gtsm_r1`, sobald die Sitzungen aufgebaut sind (jede Minute kommt eine Nachricht
vorbei):

```
timeout 70 tcpdump -nvi eth1 tcp port 179
```

Lesen Sie die Pakete, auf die `Keepalive Message` folgt, nicht die mit `[R]` markierten, Reste eines
früheren Versuchs. Der `ttl` steht in der ersten Zeile jedes Pakets, die Adressen in der nächsten:
`{r1}` ist die Quelle der Pakete, die Sie senden, `{par}` die der empfangenen Pakete. Wenden Sie für den
minimalen TTL die Formel aus Abschnitt @@ref:gtsm@@ mit der Zahl Ihrer Zeile `ttl-security` an und
vergleichen Sie mit den empfangenen Paketen. Nehmen Sie für den TTL ohne GTSM den Wert in Klammern im
selben Abschnitt.
""",
    """
**Solution.** **254** (256 − 2) ; **255** ; **1** ; elle **ne s'établit pas**.

Évaluation : `gtsm_q_minttl`, `gtsm_q_sent`, `gtsm_q_default` (1 chacun) et, pour l'enseignant
seulement, `gtsm_q_oneside` (1).
""": """
**Lösung.** **254** (256 − 2); **255**; **1**; sie **kommt nicht zustande**.

Bewertung: `gtsm_q_minttl`, `gtsm_q_sent`, `gtsm_q_default` (je 1 Punkt) und, nur für die
Lehrkraft, `gtsm_q_oneside` (1).
""",
    "GTSM vers gtsm_isp": "GTSM zu gtsm_isp",
    "session avec gtsm_isp établie": "Sitzung mit gtsm_isp aufgebaut",
    "GTSM vers gtsm_par (deux sauts)": "GTSM zu gtsm_par (zwei Hops)",
    "session avec gtsm_par établie": "Sitzung mit gtsm_par aufgebaut",
    "TTL de GTSM": "TTL bei GTSM",
    "GTSM d'un seul côté": "GTSM nur auf einer Seite",
    "Partie 4 — RTBH (site bh)": "Teil 4 — RTBH (Standort bh)",
    "Blackholing déclenché par un client": "Von einem Kunden ausgelöstes Blackholing",
    """
`bh_r1` est le fournisseur de `bh_cust` (AS {asc}), dont le réseau `{cust}` héberge le serveur
`bh_srv` (`{victim}` et `{control}`), et le client de `bh_isp` (AS {asi}). La session avec `bh_cust`
n'accepte que son /24 (prefix-list `CUSTOMER`, route-map `FROM-CUSTOMER`).

`{victim}` subit une attaque : `bh_cust` demande son **blackholing** en annonçant `{victim}/32` avec
la communauté **BLACKHOLE** (section @@ref:rtbh@@). Il annonce aussi, par erreur, `{bogus}/32` avec
la même communauté : une adresse du réseau de `bh_isp`, qui n'est pas à lui.

`bh_r1` a une interface factice **`{discard}`** (`{dnet}`) : tout ce qui est routé vers
`{nexthop}` y disparaît.

1. **Observation.** Sur `bh_r1`, que reçoit-on de `bh_cust` (`show bgp ipv4 unicast neighbors {cust_ip}
   received-routes` n'est pas disponible : regardez ce que `bh_cust` annonce avec les compteurs de
   `show bgp ipv4 unicast summary` et `show bgp neighbors {cust_ip}`) ? `ping {victim}` et
   `ping {control}` depuis `bh_r1` passent-ils ?
2. **Configuration.** Sans toucher au reste de la politique, faites accepter par `bh_r1` les /32 que
   `bh_cust` marque avec BLACKHOLE, **uniquement dans `{cust}`**, avec `{nexthop}` comme prochain saut
   et `no-export`.
3. Vérifiez la table BGP et `ip route` sur `bh_r1`, que `ping {victim}` échoue et `ping {control}`
   passe toujours, que `{bogus}/32` a été refusé et que rien n'est annoncé à `bh_isp`.
""": """
`bh_r1` ist der Provider von `bh_cust` (AS {asc}), dessen Netz `{cust}` den Server `bh_srv`
(`{victim}` und `{control}`) beherbergt, und der Kunde von `bh_isp` (AS {asi}). Die Sitzung mit
`bh_cust` nimmt nur dessen /24 an (Prefix-List `CUSTOMER`, Route-Map `FROM-CUSTOMER`).

`{victim}` wird angegriffen: `bh_cust` fordert sein **Blackholing** an, indem er `{victim}/32` mit
der Community **BLACKHOLE** ankündigt (Abschnitt @@ref:rtbh@@). Er kündigt außerdem versehentlich
`{bogus}/32` mit derselben Community an: eine Adresse aus dem Netz von `bh_isp`, die ihm nicht
gehört.

`bh_r1` hat ein Dummy-Interface **`{discard}`** (`{dnet}`): Alles, was an `{nexthop}` geroutet wird,
verschwindet dort.

1. **Beobachtung.** Was empfängt `bh_r1` von `bh_cust` (`show bgp ipv4 unicast neighbors {cust_ip}
   received-routes` ist nicht verfügbar: Sehen Sie sich an, was `bh_cust` ankündigt, mit den Zählern
   von `show bgp ipv4 unicast summary` und `show bgp neighbors {cust_ip}`)? Kommen
   `ping {victim}` und `ping {control}` von `bh_r1` aus durch?
2. **Konfiguration.** Sorgen Sie, ohne den Rest der Policy anzutasten, dafür, dass `bh_r1` die /32
   annimmt, die `bh_cust` mit BLACKHOLE markiert, **nur innerhalb von `{cust}`**, mit `{nexthop}` als
   Next Hop und `no-export`.
3. Prüfen Sie die BGP-Tabelle und `ip route` auf `bh_r1`, ob `ping {victim}` fehlschlägt und
   `ping {control}` weiterhin durchkommt, ob `{bogus}/32` abgelehnt wurde und ob nichts an `bh_isp`
   angekündigt wird.
""",
    """
**Indice 1.** Le bloc de la section @@ref:rtbh@@ est le modèle : une community-list, une prefix-list
et une séquence de route-map, à ajouter à la route-map `FROM-CUSTOMER` que `bh_r1` a déjà. Les points
sous le bloc disent comment se combinent deux `match`.
""": """
**Hinweis 1.** Der Block in Abschnitt @@ref:rtbh@@ ist das Muster: eine Community-List, eine
Prefix-List und eine Route-Map-Sequenz, die zur bereits vorhandenen Route-Map `FROM-CUSTOMER` von
`bh_r1` hinzukommt. Die Punkte unter dem Block sagen, wie zwei `match`-Klauseln zusammenwirken.
""",
    """
**Indice 2.**

- Dans `show bgp neighbors {peer}`, `1 accepted prefixes` veut dire que seul le /24 du client est
  accepté pour l'instant.
- `% Network not in table` pour `{victim}/32` : la route est encore refusée. Une prefix-list
  `permit {cust}` seule n'accepte que ce /24 exact : il faut `ge 32` pour les adresses qu'il contient.
- Les deux `match` vont dans la même séquence : séparés, l'un d'eux laisserait passer `{bogus}/32`.
- La route est dans la table mais le `ping` passe encore : regardez le prochain saut avec
  `show bgp ipv4 unicast {victim}/32`, puis `ip route get {victim}`, qui doit dire `dev discard0`.
""": """
**Hinweis 2.**

- In `show bgp neighbors {peer}` bedeutet `1 accepted prefixes`, dass bisher nur das /24 des Kunden
  akzeptiert wird.
- `% Network not in table` für `{victim}/32`: Die Route wird noch abgelehnt. Eine Prefix-List mit nur
  `permit {cust}` akzeptiert ausschließlich genau dieses /24: Für die darin enthaltenen Adressen braucht
  es `ge 32`.
- Beide `match`-Klauseln gehören in dieselbe Sequenz: Getrennt würde eine von ihnen `{bogus}/32`
  durchlassen.
- Die Route steht in der Tabelle, aber der `ping` kommt noch durch: Sehen Sie sich den Next Hop mit
  `show bgp ipv4 unicast {victim}/32` an, dann `ip route get {victim}`, das `dev discard0` melden muss.
""",
    """
**Indice 3.** Sur `bh_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{conf}
```

La route-map `FROM-CUSTOMER` est déjà appliquée au client, sa séquence 10 ne change pas. Ensuite, dans
un terminal de `bh_r1` :

```
vtysh -c "clear bgp {peer} soft in"; sleep 2
vtysh -c "show bgp ipv4 unicast"
ip route get {victim}
ping -c 2 -W 1 {victim}; ping -c 2 -W 1 {control}
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

La table contient `{victim}/32`, que la dernière commande n'affiche pas ; seul le second `ping` a des
réponses.
""": """
**Hinweis 3.** Auf `bh_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{conf}
```

Die Route-Map `FROM-CUSTOMER` ist bereits auf den Kunden angewendet, ihre Sequenz 10 ändert sich nicht.
Danach in einem Terminal von `bh_r1`:

```
vtysh -c "clear bgp {peer} soft in"; sleep 2
vtysh -c "show bgp ipv4 unicast"
ip route get {victim}
ping -c 2 -W 1 {victim}; ping -c 2 -W 1 {control}
vtysh -c "show bgp ipv4 unicast neighbors {isp} advertised-routes"
```

Die Tabelle enthält `{victim}/32`, das der letzte Befehl nicht anzeigt; nur der zweite `ping` erhält
Antworten.
""",
    """
**Solution.**

{solution}

La séquence 5 passe avant la séquence 10 (le /24 du client) ; ses deux `match` doivent être vrais.
`{victim}/32` est installé `via {nexthop} dev {discard}` : le trafic de l'attaque, qui arrive de
`bh_isp`, est jeté par `bh_r1` ; `{control}` reste joignable (le /24). `{bogus}/32` n'est pas dans
`{cust}` : refusé. FRR ajoute `no-export` de lui-même aux routes BLACKHOLE (le `set community`
l'écrit explicitement).

Évaluation : `bh_accept` (3 : `{victim}/32` accepté avec la communauté), `bh_discard` (3 : route
noyau vers `{discard}`), `bh_drop` (3 : depuis `bh_isp`, `{victim}` ne répond plus, `{control}`
répond), `bh_scope` (3 : `{bogus}/32` refusé, `bh_r1` joint toujours `{bogus}`), `bh_not_exported`
(2 : `bh_isp` ne reçoit pas `{victim}/32`).
""": """
**Lösung.**

{solution}

Sequenz 5 kommt vor Sequenz 10 (dem /24 des Kunden); ihre beiden `match` müssen zutreffen.
`{victim}/32` wird als `via {nexthop} dev {discard}` installiert: Der Angriffsverkehr, der von
`bh_isp` kommt, wird von `bh_r1` verworfen; `{control}` bleibt erreichbar (das /24). `{bogus}/32`
liegt nicht in `{cust}`: abgelehnt. FRR fügt den BLACKHOLE-Routen von selbst `no-export` hinzu (das
`set community` schreibt es explizit).

Bewertung: `bh_accept` (3: `{victim}/32` mit der Community angenommen), `bh_discard` (3:
Kernel-Route zu `{discard}`), `bh_drop` (3: von `bh_isp` aus antwortet `{victim}` nicht mehr,
`{control}` antwortet), `bh_scope` (3: `{bogus}/32` abgelehnt, `bh_r1` erreicht `{bogus}` weiterhin),
`bh_not_exported` (2: `bh_isp` empfängt `{victim}/32` nicht).
""",
    "Observations sur le site bh": "Beobachtungen zum Standort bh",
    """
- valeur de la communauté BLACKHOLE (forme `AS:valeur`) : @@{community:[0-9:]+}@@
- numéro de la RFC qui la définit : @@{rfc:[0-9]+}@@
- communauté que FRR ajoute de lui-même à une route reçue avec BLACKHOLE :
  @@{added:>no-export>>>noexport|no-advertise>>>noadvertise|local-AS>>>localas|graceful-shutdown>>>gshut}@@
- `bh_r1` doit limiter ces /32 à l'espace du client, sinon :
  @@{scope:>n'importe quel client pourrait faire jeter le trafic de n'importe qui>>>anyone|la table de routage déborderait>>>size|les sessions se fermeraient (maximum-prefix)>>>maxpfx}@@
""": """
- Wert der Community BLACKHOLE (Form `AS:Wert`): @@{community:[0-9:]+}@@
- Nummer des RFC, der sie definiert: @@{rfc:[0-9]+}@@
- Community, die FRR einer mit BLACKHOLE empfangenen Route von selbst hinzufügt:
  @@{added:>no-export>>>noexport|no-advertise>>>noadvertise|local-AS>>>localas|graceful-shutdown>>>gshut}@@
- `bh_r1` muss diese /32 auf den Adressraum des Kunden begrenzen, sonst:
  @@{scope:>könnte jeder Kunde den Verkehr eines beliebigen anderen verwerfen lassen>>>anyone|würde die Routingtabelle überlaufen>>>size|würden sich die Sitzungen schließen (maximum-prefix)>>>maxpfx}@@
""",
    """
**Indice 1.** La valeur de la communauté et sa RFC sont dans le premier point de la section
@@ref:rtbh@@ ; ce que FRR ajoute, et pourquoi le fournisseur vérifie l'espace d'adresses, sont dans les
autres points. Sur `bh_r1`, `show bgp ipv4 unicast {victim}/32` a une ligne `Community:`.
""": """
**Hinweis 1.** Der Wert der Community und ihre RFC stehen im ersten Punkt von Abschnitt @@ref:rtbh@@;
was FRR hinzufügt und warum der Provider den Adressraum prüft, steht in den anderen Punkten. Auf `bh_r1`
hat `show bgp ipv4 unicast {victim}/32` eine Zeile `Community:`.
""",
    """
**Indice 2.**

- FRR affiche les communautés connues par leur nom, pas par leur valeur : la forme `AS:valeur` se lit
  dans le cours.
- La section cite plusieurs RFC, dont celle de la technique du RTBH : prenez celle de la communauté.
- `bh_cust` n'envoie que BLACKHOLE : l'autre nom de la ligne `Community:` a été ajouté par `bh_r1`.
- Pour la dernière réponse, pensez à `{bogus}/32`, que `bh_cust` annonce par erreur : à qui est cette
  adresse, et que deviendrait son trafic ?
""": """
**Hinweis 2.**

- FRR zeigt die bekannten Communitys mit ihrem Namen an, nicht mit ihrem Wert: Die Form `AS:Wert` liest
  man im Kurs.
- Der Abschnitt nennt mehrere RFCs, darunter die der RTBH-Technik: Nehmen Sie die der Community.
- `bh_cust` sendet nur BLACKHOLE: Den anderen Namen in der Zeile `Community:` hat `bh_r1` hinzugefügt.
- Denken Sie bei der letzten Antwort an `{bogus}/32`, das `bh_cust` irrtümlich ankündigt: Wem gehört
  diese Adresse, und was würde aus ihrem Verkehr?
""",
    """
**Indice 3.** Sur `bh_r1`, une fois la route acceptée :

```
vtysh -c "show bgp ipv4 unicast {victim}/32"
```

La ligne `Paths:` se termine par `inform peer to blackhole prefix` : FRR a reconnu la communauté.
Cherchez cette phrase dans la section @@ref:rtbh@@ : le même point nomme ce que FRR ajoute alors de
lui-même, avec ou sans votre ligne `set community`. La valeur et la RFC sont côte à côte, entre
parenthèses et en gras, là où la section présente l'annonce du client.
""": """
**Hinweis 3.** Auf `bh_r1`, sobald die Route akzeptiert ist:

```
vtysh -c "show bgp ipv4 unicast {victim}/32"
```

Die Zeile `Paths:` endet mit `inform peer to blackhole prefix`: FRR hat die Community erkannt. Suchen
Sie diesen Satz in Abschnitt @@ref:rtbh@@: Derselbe Punkt nennt, was FRR dann von sich aus hinzufügt,
mit oder ohne Ihre Zeile `set community`. Der Wert und die RFC stehen nebeneinander, fett und in
Klammern, dort, wo der Abschnitt die Ankündigung des Kunden vorstellt.
""",
    """
**Solution.** **{community}** ; RFC **7999** ; **no-export** ; **n'importe quel client pourrait faire
jeter le trafic de n'importe qui** (ici `{bogus}`).

Évaluation : `bh_q_community`, `bh_q_rfc` (1 chacun) et, pour l'enseignant seulement, `bh_q_added`,
`bh_q_scope` (1 chacun).
""": """
**Lösung.** **{community}**; RFC **7999**; **no-export**; **jeder Kunde könnte den Verkehr eines
beliebigen anderen verwerfen lassen** (hier `{bogus}`).

Bewertung: `bh_q_community`, `bh_q_rfc` (je 1 Punkt) und, nur für die Lehrkraft, `bh_q_added`,
`bh_q_scope` (je 1 Punkt).
""",
    "/32 du client accepté avec BLACKHOLE": "/32 des Kunden mit BLACKHOLE angenommen",
    "route vers l'interface de rejet": "Route zum Discard-Interface",
    "trafic vers l'adresse attaquée jeté, le reste passe": "Verkehr zur angegriffenen Adresse verworfen, der Rest kommt durch",
    "blackholing limité à l'espace du client": "Blackholing auf den Adressraum des Kunden begrenzt",
    "/32 non annoncé au fournisseur": "/32 nicht an den Provider angekündigt",
    "communauté BLACKHOLE": "Community BLACKHOLE",
    "communauté ajoutée par FRR": "von FRR hinzugefügte Community",
    "limite à l'espace du client": "Begrenzung auf den Adressraum des Kunden",
    "Bonus — BFD (site bfd)": "Bonus — BFD (Standort bfd)",
    "Bonus : détecter une panne avec BFD": "Bonus: einen Ausfall mit BFD erkennen",
    """
`bfd_r1` joint le service `{svc}` (annoncé par ses deux fournisseurs) par `bfd_isp1` (AS {as1},
préféré : `local-preference {lp}`) ou, en secours, par `bfd_isp2` (AS {as2}). Le lien vers
`bfd_isp1` traverse le pont `bfd_sw` : quand il tombe en panne, les interfaces restent actives mais
plus rien ne passe. Chaque évaluation **coupe `bfd_sw` pendant {cut} s** et mesure, depuis `bfd_r1`,
l'interruption du trafic vers `{svc}` (un ping toutes les {step} s, depuis `{src}`).

1. Lancez `ping -I {src} -i 0.2 {svc}` sur `bfd_r1`, puis une évaluation : combien de temps le trafic
   est-il interrompu ? Que devient la session BGP avec `bfd_isp1` ? Pourquoi (section @@ref:bfd@@) ?
2. L'opérateur de `bfd_isp1` vous ouvre son routeur : il y a défini un profil BFD **`{profile}`**
   (intervalles de **{interval}** ms, multiplicateur **{mult}**). Créez le même profil sur `bfd_r1` et
   activez BFD avec ce profil sur la session BGP entre `bfd_r1` et `bfd_isp1`, **des deux côtés**.
   Vérifiez `show bfd peers` et `show bgp neighbors`.
3. Relancez une évaluation : l'interruption doit durer moins de {max_outage} s.
""": """
`bfd_r1` erreicht den Dienst `{svc}` (von seinen beiden Providern angekündigt) über `bfd_isp1`
(AS {as1}, bevorzugt: `local-preference {lp}`) oder, als Backup, über `bfd_isp2` (AS {as2}). Der
Link zu `bfd_isp1` führt über die Bridge `bfd_sw`: Wenn sie ausfällt, bleiben die Interfaces aktiv,
aber nichts kommt mehr durch. Jede Bewertung **trennt `bfd_sw` für {cut} s** und misst von `bfd_r1`
aus die Unterbrechung des Verkehrs zu `{svc}` (ein Ping alle {step} s, von `{src}` aus).

1. Starten Sie `ping -I {src} -i 0.2 {svc}` auf `bfd_r1`, dann eine Bewertung: Wie lange ist der
   Verkehr unterbrochen? Was wird aus der BGP-Sitzung mit `bfd_isp1`? Warum (Abschnitt
   @@ref:bfd@@)?
2. Der Betreiber von `bfd_isp1` gibt Ihnen Zugang zu seinem Router: Er hat dort ein BFD-Profil
   **`{profile}`** definiert (Intervalle von **{interval}** ms, Multiplikator **{mult}**). Legen Sie
   dasselbe Profil auf `bfd_r1` an und aktivieren Sie BFD mit diesem Profil auf der BGP-Sitzung
   zwischen `bfd_r1` und `bfd_isp1`, **auf beiden Seiten**. Prüfen Sie `show bfd peers` und
   `show bgp neighbors`.
3. Starten Sie erneut eine Bewertung: Die Unterbrechung muss kürzer als {max_outage} s sein.
""",
    """
**Indice 1.** Le profil et la ligne `neighbor` qui l'utilise sont dans le bloc de la section
@@ref:bfd@@, avec le calcul du temps de détection et ce que fait BGP sans BFD. Le profil de `bfd_isp1`
se lit dans son `show running-config`.
""": """
**Hinweis 1.** Das Profil und die `neighbor`-Zeile, die es verwendet, stehen im Block von Abschnitt
@@ref:bfd@@, zusammen mit der Berechnung der Erkennungszeit und dem Verhalten von BGP ohne BFD. Das
Profil von `bfd_isp1` liest man in dessen `show running-config`.
""",
    """
**Indice 2.**

- `show bfd peers` vide sur `bfd_r1` : aucun voisin BGP n'utilise encore BFD. Définir le profil ne
  suffit pas, il faut la ligne `neighbor … bfd profile`.
- `Status: down` avec `Remote ID: 0` : l'autre côté ne répond pas. Il faut la même ligne sur `bfd_isp1`,
  dans son propre `router bgp {as1}` (et non {our_as}), avec l'adresse de `bfd_r1` pour voisin.
- Les deux intervalles du profil sont en millisecondes.
- Lisez les intervalles en service dans `show bfd peers` (`Local timers`, `Remote timers`) :
  `show bgp neighbors` affiche les valeurs par défaut même avec un profil.
""": """
**Hinweis 2.**

- `show bfd peers` ist auf `bfd_r1` leer: Noch verwendet kein BGP-Nachbar BFD. Das Profil zu definieren
  genügt nicht, es braucht die Zeile `neighbor … bfd profile`.
- `Status: down` mit `Remote ID: 0`: Die andere Seite antwortet nicht. Dieselbe Zeile ist auf `bfd_isp1`
  nötig, in dessen eigenem `router bgp {as1}` (nicht {our_as}), mit der Adresse von `bfd_r1` als
  Nachbar.
- Beide Intervalle des Profils sind in Millisekunden angegeben.
- Lesen Sie die verwendeten Intervalle in `show bfd peers` (`Local timers`, `Remote timers`):
  `show bgp neighbors` zeigt auch mit einem Profil die Standardwerte an.
""",
    """
**Indice 3.** Sur `bfd_r1`, dans `vtysh`, entre `configure terminal` et `end` (puis `write`) :

```
{r1}
```

Sur `bfd_isp1`, qui a déjà le profil, de la même façon :

```
{isp1}
```

Quelques secondes plus tard, sur `bfd_r1` :

```
vtysh -c "show bfd peers" | grep -E "peer|Status|ultiplier|interval"
vtysh -c "show bgp ipv4 unicast summary"
```

La session BFD doit être `Status: up` et la session BGP toujours établie. Lancez alors une évaluation.
""": """
**Hinweis 3.** Auf `bfd_r1`, in `vtysh`, zwischen `configure terminal` und `end` (danach `write`):

```
{r1}
```

Auf `bfd_isp1`, das das Profil bereits hat, genauso:

```
{isp1}
```

Einige Sekunden später auf `bfd_r1`:

```
vtysh -c "show bfd peers" | grep -E "peer|Status|ultiplier|interval"
vtysh -c "show bgp ipv4 unicast summary"
```

Die BFD-Sitzung muss `Status: up` sein und die BGP-Sitzung weiterhin aufgebaut. Starten Sie dann eine
Bewertung.
""",
    """
**Solution.**

{solution}

Sans BFD, la coupure de {cut} s est plus courte que le *hold time* (180 s) : la session reste
établie et le trafic part dans le vide pendant toute la coupure. Tant qu'un seul côté a BFD, la
session BFD est `down` et rien ne change pour la session BGP, déjà établie ; si on la relance
(`clear bgp`), elle reste en `Idle` jusqu'à ce que l'autre côté ait BFD. Avec BFD des deux côtés, la
session tombe au bout de {detection} ms ({mult} × {interval}), les routes de `bfd_isp1` sont
retirées et le trafic passe par `bfd_isp2`. Après la coupure, la session revient en quelques
secondes (`timers connect {retry}`).

Évaluation (bonus) : `bfd_conf` (1 : profil et session), `bfd_up` (2 : session BFD établie avec
`bfd_isp1`), `bfd_failover` (3 : interruption de moins de {max_outage} s pendant la coupure).
""": """
**Lösung.**

{solution}

Ohne BFD ist die Trennung von {cut} s kürzer als die *Hold Time* (180 s): Die Sitzung bleibt
aufgebaut, und der Verkehr geht während der gesamten Trennung ins Leere. Solange nur eine Seite BFD
hat, ist die BFD-Sitzung `down`, und für die bereits aufgebaute BGP-Sitzung ändert sich nichts; neu
gestartet (`clear bgp`), bleibt sie in `Idle`, bis auch die andere Seite BFD hat. Mit BFD auf beiden Seiten
bricht die Sitzung nach {detection} ms ({mult} × {interval}) ab, die Routen von `bfd_isp1` werden
zurückgezogen und der Verkehr läuft über `bfd_isp2`. Nach der Trennung kommt die Sitzung innerhalb
weniger Sekunden wieder zustande (`timers connect {retry}`).

Bewertung (Bonus): `bfd_conf` (1: Profil und Sitzung), `bfd_up` (2: BFD-Sitzung mit `bfd_isp1`
aufgebaut), `bfd_failover` (3: Unterbrechung von weniger als {max_outage} s während der Trennung).
""",
    "profil BFD et session BGP": "BFD-Profil und BGP-Sitzung",
    "session BFD établie avec bfd_isp1": "BFD-Sitzung mit bfd_isp1 aufgebaut",
    "bascule rapide pendant la coupure": "schnelle Umschaltung während der Trennung",
}}
