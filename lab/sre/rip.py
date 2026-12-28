"""RIP lab with FRR (FRRouting): nine small sites, one per part.

Every part is done in a site of its own, a separate RIP domain, so that a student who completes a part gets
all its points whatever the state of the other sites (rule 6; the user's choice of 2026-12-05, review of the
lab, which had one site where every part built on the parts before).  The sites, in the order of the parts:

- ``dis`` (part 1, discovery): ``dis_r1`` and ``dis_r2`` speak RIP on their link, ``dis_r1`` does not
  announce its LAN;
- ``ext`` (part 2): RIP extended to ``ext_r3`` at the end of the chain ``ext_r1`` - ``ext_r2`` - ``ext_r3``;
- ``cvg`` (part 3): a triangle; a failure, the timers, poisoned reverse;
- ``pas`` (part 4): passive interfaces on the three LANs of two routers;
- ``dfl`` (part 5): the default route of the exit router ``dfl_r2``, behind which ``dfl_isp`` holds
  "internet";
- ``red`` (part 6): a static route of FRR towards the VM network of ``red_hv``, redistributed by ``red_r3``;
- ``met`` (part 7): a ring with a slow diagonal ``met_l13``: an outgoing offset-list, ECMP;
- ``sec`` (part 8): MD5 authentication of ``sec_l12``, a rogue speaker on ``sec_lan2``;
- ``ng`` (part 9, bonus): RIPng between two routers of an IPv6-only site.

The routers a part does not ask to configure are given: ``initial`` writes their configuration.  Two hidden
machines: ``probe`` listens, without any address and without ever sending a frame, to the RIP updates of
the networks where what a router announces is graded (lib/rip_probe.py, lib/rip.py); ``intruder`` is the
rogue speaker of ``sec_lan2``.  States: ``initial``; ``solve_part1`` ... ``solve_part9``, the solution of
one site each; ``final``, all of them (100 points + 6 bonus).

Texts are French (``tr()``) with their English and German in ``_TRANSLATIONS``, identifiers English.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network, IPv6Interface
from typing import Dict

import utils
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_ipv6networks
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward, set_ipv6_forward
from ping import eval_ping
from frr import (
    RIP_ROUTE_PROTOCOLS, get_kernel_routes, kernel_route_gateways, get_rip_routes, get_rip_status,
    is_ripng_protocol, rip_route_metric, rip_route_sources,
)
from ipv6 import get_ip6_routes, ipv6_subnet
from rip import (
    RIP_DEFAULT_UPDATE, RIP_INFINITY, announced_metric, get_rip_probe, heard, install_rip_probe, md5_authenticated,
    probe_ready, refuses_updates, rip_announce_cmd, rip_listen_cmd, rip_window,
)
from tcp import netem_cmd

default_language = 'fr'
tr = make_tr(default_language)

title = tr("RIP : routage dynamique", en="RIP: dynamic routing", de="RIP: dynamisches Routing")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# the export replays `initial` for the hidden machines too: it would give away the probe and
# the rogue speaker
export_kathara_project = False
eval_interval_without_exam_mode = 60
eval_before_exit = True
record_sessions = False

# "Internet": an address of TEST-NET-3 held by the ISP of the dfl site.
INTERNET = IPv4Network("203.0.113.0/24")
INTERNET_HOST = IPv4Interface("203.0.113.1/24")

# The sites in the order of the parts: code -> part.  Site k has the IPv4 block 10.<base + k>.0.0/16.
SITES = {'dis': 1, 'ext': 2, 'cvg': 3, 'pas': 4, 'dfl': 5, 'red': 6, 'met': 7, 'sec': 8, 'ng': 9}
SITE_COLORS = {'dis': 'lightblue', 'ext': 'khaki', 'cvg': 'palegreen', 'pas': 'lightpink', 'dfl': 'plum',
               'red': 'lightsalmon', 'met': 'lightcyan', 'sec': 'wheat', 'ng': 'thistle'}

# Router interfaces in ethN order: the network of each.  A network is named <site>_<code>; the code of a
# LAN is lanN, of a link between rX and rY lXY; it is also the third octet of the IPv4 prefix (lan3: 3,
# l23: 23) and, read as hexadecimal, the subnet number of an IPv6 prefix.  Must match _TOPOLOGY.
ROUTER_IFACES = {
    'dis_r1': ['dis_lan1', 'dis_l12'],
    'dis_r2': ['dis_lan2', 'dis_l12'],
    'ext_r1': ['ext_lan1', 'ext_l12'],
    'ext_r2': ['ext_l12', 'ext_l23'],
    'ext_r3': ['ext_lan3', 'ext_l23'],
    'cvg_r1': ['cvg_lan1', 'cvg_l12', 'cvg_l13'],
    'cvg_r2': ['cvg_lan2', 'cvg_l12', 'cvg_l23'],
    'cvg_r3': ['cvg_l13', 'cvg_l23'],
    'pas_r1': ['pas_lan1', 'pas_l12', 'pas_lan3'],
    'pas_r2': ['pas_lan2', 'pas_l12'],
    'dfl_r1': ['dfl_lan1', 'dfl_l12'],
    'dfl_r2': ['dfl_l12', 'dfl_wan'],
    'red_r2': ['red_lan2', 'red_l23'],
    'red_r3': ['red_lan3', 'red_l23'],
    'met_r1': ['met_lan1', 'met_l12', 'met_l13', 'met_l14'],
    'met_r2': ['met_l12', 'met_l23'],
    'met_r3': ['met_lan3', 'met_l13', 'met_l23', 'met_l34'],
    'met_r4': ['met_l14', 'met_l34'],
    'sec_r1': ['sec_lan1', 'sec_l12'],
    'sec_r2': ['sec_lan2', 'sec_l12'],
    'ng_r1': ['ng_lan1', 'ng_l12'],
    'ng_r2': ['ng_lan2', 'ng_l12'],
}
# Hosts (one interface, eth0): their network and the router of their default route.
HOSTS = {
    'dis_h1': ('dis_lan1', 'dis_r1'),
    'ext_h3': ('ext_lan3', 'ext_r3'),
    'cvg_h2': ('cvg_lan2', 'cvg_r2'),
    'pas_h1': ('pas_lan1', 'pas_r1'),
    'dfl_h1': ('dfl_lan1', 'dfl_r1'),
    'red_h2': ('red_lan2', 'red_r2'),
    'red_hv': ('red_lan3', 'red_r3'),
    'met_h1': ('met_lan1', 'met_r1'),
    'ng_h1': ('ng_lan1', 'ng_r1'),
}
ISP = 'dfl_isp'                     # the operator of the dfl site: no terminal
WAN = 'dfl_wan'                     # its link with dfl_r2: no RIP there, an address outside the site's block
HYPERVISOR = 'red_hv'               # its VM network lives on its loopback
IPV6_SITE = 'ng'                    # the only site with IPv6, and without IPv4
# What a part reads on given networks
POISON_LINK = 'cvg_l12'             # part 3: poisoned reverse at both ends
PASSIVE_LANS = {'pas_lan1': 'pas_r1', 'pas_lan2': 'pas_r2', 'pas_lan3': 'pas_r1'}    # part 4: LAN -> router
BACKUP_LINK = 'met_l13'             # part 7: the slow link, with its netem delay
AUTH_LINK = 'sec_l12'               # part 8: MD5 at both ends
ROGUE_LAN = 'sec_lan2'              # part 8: where the intruder speaks, behind an interface passive at start
# The probe has one interface per network it listens to, in this order (ethN = position).
PROBE_NETS = [POISON_LINK, *PASSIVE_LANS, BACKUP_LINK, AUTH_LINK]
PROBE_IFACES = {net: f"eth{n}" for n, net in enumerate(PROBE_NETS)}
# the links that stay hubs: those the probe listens to, and the two the students cut on met_r1 in part 7,
# where the backup route must wait for the RIP timeout
HUB_LINKS = (*PROBE_NETS, 'met_l12', 'met_l14')
HOST_IPV6_ID = 0x100
TIMER_PRESETS = [(5, 15, 10), (6, 18, 12), (8, 24, 16)]              # update, timeout, garbage
KEY_CHAIN = 'RIPKEYS'
OFFSET_ACL = 'BACKUP'
BACKUP_DELAY_MS = 20                                                 # netem delay of each end of the backup link
GHOST_INTERVAL = 2                                                   # seconds between two rogue announcements
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE


def site_of(name: str) -> str:
    """Site of a machine or a network (``cvg`` for ``cvg_r2`` or ``cvg_l12``)."""
    return name.split('_', 1)[0]


def code_of(net: str) -> str:
    """Code of a network in its site (``l12`` for ``cvg_l12``)."""
    return net.split('_', 1)[1]


def octet_of(net: str) -> int:
    """Third octet of the IPv4 prefix of a site network (3 for lan3, 23 for l23)."""
    return int(re.fullmatch(r'(?:lan|l)(\d+)', code_of(net)).group(1))


def iface(router: str, net: str) -> str:
    """Name of the interface of *router* on *net* (``eth2``)."""
    return f"eth{ROUTER_IFACES[router].index(net)}"


def addr_attr(router: str, net: str) -> str:
    """data.ips / data.ips6 attribute of the address of *router* on *net* (``cvg_r1_l12``)."""
    return f"{router}_{code_of(net)}"


# The networks of the lab, each with its routers (the links: two routers).
NETWORKS: Dict[str, list] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _net in _nets:
        NETWORKS.setdefault(_net, []).append(_r)
LINKS = {net: tuple(routers) for net, routers in NETWORKS.items() if len(routers) == 2}

# The RIP configuration written by `initial`: router -> networks RIP runs on (a router absent runs no RIP).
# The given routers, and the sites whose part starts from a running RIP, have RIP on all their networks
# (never on the link with the ISP).
INITIAL_RIP = {
    'dis_r1': ['dis_l12'], 'dis_r2': ['dis_lan2', 'dis_l12'],
    'ext_r1': ['ext_lan1', 'ext_l12'], 'ext_r2': ['ext_l12'],
    'dfl_r1': ['dfl_lan1', 'dfl_l12'], 'dfl_r2': ['dfl_l12'],
    **{r: list(nets) for r, nets in ROUTER_IFACES.items() if site_of(r) in ('cvg', 'pas', 'red', 'met', 'sec')},
}
INITIAL_PASSIVE = {'sec_r2': ['sec_lan2']}
# The routers a part asks to configure (the others are given).
TO_CONFIGURE = ('dis_r1', 'ext_r2', 'ext_r3', 'cvg_r1', 'cvg_r2', 'cvg_r3', 'pas_r1', 'pas_r2', 'dfl_r2', 'red_r3',
                'met_r1', 'met_r3', 'sec_r1', 'sec_r2', 'ng_r1', 'ng_r2')
# The parts whose solution clears the routes learned before: part 7 (the paths through the slow link), part 8
# (the rogue route, learned under a 180 s timeout).
CLEARED = {7: LINKS[BACKUP_LINK], 8: LINKS[AUTH_LINK]}

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _r, _nets in ROUTER_IFACES.items():
    for _i, _net in enumerate(_nets):
        _TOPOLOGY.setdefault(_net, {})[_r] = _i
for _h, (_net, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_net, {})[_h] = 0
_TOPOLOGY[WAN][ISP] = 0
_TOPOLOGY[ROGUE_LAN]['intruder'] = 0
for _net, _eth in PROBE_IFACES.items():
    _TOPOLOGY[_net]['probe'] = int(_eth[3:])

FRR_DAEMONS = """# /etc/frr/daemons -- généré par le TP : ripd et ripngd sont activés
# (zebra, staticd et watchfrr démarrent toujours)
bgpd=no
ospfd=no
ospf6d=no
ripd=yes
ripngd=yes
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


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    update_timer: int = 0     # part 3: `timers basic <update> <timeout> <garbage>`
    timeout_timer: int = 0
    garbage_timer: int = 0
    static_metric: int = 0    # part 6: metric of the redistributed static route
    backup_offset: int = 0    # part 7: metric added to what is announced on the backup link
    key_id: int = 0           # part 8: key of the key chain (never 1, the id of `authentication string`)
    key_secret: str = ""      # part 8: its secret (<= 16 characters)

    @classmethod
    def generate(cls):
        data = cls()
        data.update_timer, data.timeout_timer, data.garbage_timer = random.choice(TIMER_PRESETS)
        data.static_metric = random.randint(2, 4)
        data.backup_offset = random.randint(3, 5)
        data.key_id = random.randint(2, 255)
        data.key_secret = utils.random_password(12)

        # Site k: 10.<base + k>.0.0/16 (never 10.0 or 10.1: the examples of the course), the third octet
        # of a network tells which one it is.
        base = random.randrange(16, 240, 16)
        for site, part in SITES.items():
            if site != IPV6_SITE:
                setattr(data.nets, site, IPv4Network(f"10.{base + part}.0.0/16"))
        for net in NETWORKS:
            if site_of(net) == IPV6_SITE or net == WAN:
                continue
            block = list(getattr(data.nets, site_of(net)).subnets(new_prefix=24))[octet_of(net)]
            setattr(data.nets, net, block if code_of(net).startswith('lan') else next(block.subnets(new_prefix=30)))
        data.nets.vmnet = list(data.nets.red.subnets(new_prefix=24))[random.randint(40, 99)]
        wan, data.nets.ghost = random_ipv4networks(
            masks=[30, 24], from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/8"), IPv4Network("172.17.0.0/16")])
        setattr(data.nets, WAN, wan)

        for net, routers in NETWORKS.items():
            if site_of(net) == IPV6_SITE:
                continue
            members = [addr_attr(r, net) for r in routers] + [h for h, (n, _gw) in HOSTS.items() if n == net]
            members += {WAN: [ISP], ROGUE_LAN: ['intruder']}.get(net, [])
            for attr, ip in zip(members, random_ipv4s(getattr(data.nets, net), len(members))):
                setattr(data.ips, attr, ip)
        data.ips.vm = random_ipv4s(data.nets.vmnet, 1)[0]

        # The ng site: one ULA /48, subnet 0x12 for l12...; rN is ::N on each of its networks, the host ::100.
        data.nets6.ng = random_ipv6networks(48, from_private_network=True)[0]
        for net, routers in NETWORKS.items():
            if site_of(net) != IPV6_SITE:
                continue
            setattr(data.nets6, net, ipv6_subnet(data.nets6.ng, int(str(octet_of(net)), 16), 64))
            for r in routers:
                setattr(data.ips6, addr_attr(r, net), _ipv6(getattr(data.nets6, net), int(r[-1])))
        for host, (net, _gw) in HOSTS.items():
            if site_of(host) == IPV6_SITE:
                setattr(data.ips6, host, _ipv6(getattr(data.nets6, net), HOST_IPV6_ID))
        return data


def _ipv6(network, identifier: int) -> IPv6Interface:
    return IPv6Interface((int(network.network_address) + identifier, network.prefixlen))


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        **{r: {'image': sre_docker_image("netdev13"), 'color': SITE_COLORS[site_of(r)],
               'ipv6': site_of(r) == IPV6_SITE} for r in ROUTER_IFACES},
        **{h: {'color': 'lightyellow' if h != HYPERVISOR else 'lightgreen', 'ipv6': site_of(h) == IPV6_SITE}
           for h in HOSTS},
        ISP: {'allow_connection': False, 'color': 'lightgrey', 'ipv6': False},     # the operator: no terminal
        'probe': {'hidden': True, 'allow_connection': False, 'ipv6': False},
        'intruder': {'hidden': True, 'allow_connection': False, 'ipv6': False},
    }
    # a network that joins two machines is a cable (each end sees the other one go down): all of them but
    # the networks of one machine.  HUB_LINKS are hubs drawn as cables
    _network_specs = {
        **{net: {'mode': 'cable-hub' if net in HUB_LINKS else 'cable'} for net in _TOPOLOGY if net not in (
            'dis_lan2', 'ext_lan1', 'cvg_lan1', 'pas_lan2', 'pas_lan3', 'met_lan3', 'sec_lan1', 'sec_lan2',
            'ng_lan2')},
        BACKUP_LINK: {'mode': 'cable-hub', 'color': 'orange'},
        WAN: {'mode': 'cable', 'color': 'lightgrey'},
    }
    # Interface numbers must follow ROUTER_IFACES and PROBE_IFACES (ethN = position in the list).
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")
        default6 = d.nets6.ng.supernet(new_prefix=0)

        # Routers: addresses only (RIP does the routing; dfl_r2's default route is an FRR static route
        # written in frr.conf, see _frr_conf()).  The ng site is IPv6 only, the others IPv4 only.
        self.net_config: Dict[str, NetConfigEntry] = {}
        for r, nets in ROUTER_IFACES.items():
            ips = d.ips6 if site_of(r) == IPV6_SITE else d.ips
            self.net_config[r] = [([getattr(ips, addr_attr(r, net))], []) for net in nets]
        for h, (net, gw) in HOSTS.items():
            if site_of(h) == IPV6_SITE:
                self.net_config[h] = [([getattr(d.ips6, h)], [(default6, getattr(d.ips6, addr_attr(gw, net)).ip)])]
            else:
                self.net_config[h] = [([getattr(d.ips, h)], [(default, getattr(d.ips, addr_attr(gw, net)).ip)])]
        self.net_config[ISP] = [([getattr(d.ips, ISP), INTERNET_HOST], [(d.nets.dfl, d.ips.dfl_r2_wan.ip)])]
        self.net_config['intruder'] = [([d.ips.intruder], [])]
        # the probe only listens: its interfaces are up, without any address
        self.net_config['probe'] = [([], []) for _net in PROBE_NETS]

        # /etc/hosts of a site: every router interface gets <router>-ethN, the first one also <router>.
        # Never an address of a hidden machine.
        self.hosts_content = {}
        for site in SITES:
            ips = d.ips6 if site == IPV6_SITE else d.ips
            lines = []
            for r, nets in ROUTER_IFACES.items():
                if site_of(r) != site:
                    continue
                for i, net in enumerate(nets):
                    names = f"{r}-eth{i}" if i else f"{r}\t{r}-eth{i}"
                    lines.append(f"{getattr(ips, addr_attr(r, net)).ip}\t{names}")
            lines += [f"{getattr(ips, h).ip}\t{h}" for h in HOSTS if site_of(h) == site]
            if site == 'red':
                lines.append(f"{d.ips.vm.ip}\tvm")
            if site == 'dfl':
                lines += [f"{getattr(d.ips, ISP).ip}\t{ISP}", f"{INTERNET_HOST.ip}\tinternet"]
            self.hosts_content[site] = "\n".join(lines) + "\n"

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Le routage à vecteur de distance"), tag="principle")
            + tr("""
**RIP** (*Routing Information Protocol* ; RFC 1058 pour la version 1, RFC 2453 pour la version 2)
est le plus ancien des protocoles de routage **dynamique** encore en usage. C'est un protocole
**intérieur** (IGP), fait pour un petit domaine administré par une seule équipe, et un protocole à
**vecteur de distance** :

- un routeur ne connaît pas la carte du réseau : il sait seulement, pour chaque destination, **à
  quelle distance** elle se trouve et **par quel voisin** l'atteindre ;
- périodiquement, chaque routeur envoie à ses voisins directs la liste de ses destinations avec
  leur distance : son *vecteur de distances* ;
- à la réception, le routeur **ajoute 1** à chaque distance annoncée (le saut pour atteindre le
  voisin) et garde, pour chaque destination, l'annonce la plus courte ; le voisin qui l'a faite
  devient le **prochain saut** ;
- de proche en proche, tous les routeurs apprennent toutes les destinations : c'est l'algorithme
  de **Bellman-Ford** réparti.

Un protocole à **état de liens** comme OSPF procède autrement : chaque routeur reçoit la
description de tous les liens et calcule lui-même les plus courts chemins. RIP est plus simple
(presque rien à configurer, peu de calcul) mais il converge lentement et ne passe pas à l'échelle.

### @@sec:metric@@ La métrique : le nombre de sauts

La distance de RIP est un **nombre de sauts** (*hop count*) : un réseau directement connecté est
annoncé avec la métrique **1**, et chaque routeur traversé ajoute 1. La métrique ne tient compte
ni du débit ni du délai des liens : un chemin de deux sauts par un lien lent est préféré à un
chemin de trois sauts par des liens rapides.

La valeur **16** signifie « **infini** » : la destination est inaccessible. Un chemin compte donc
au plus 15 sauts, ce qui limite la taille d'un domaine RIP. Cette limite, très basse, est voulue :
elle borne la durée des boucles (section @@ref:loops@@).

Entre deux routes de même métrique vers une destination, RIP garde la première apprise ; il peut
aussi les installer toutes les deux (section @@ref:tuning@@).
""")
            + info_subtitle(tr("Les messages RIP"), tag="messages")
            + tr("""
RIP est transporté par **UDP**, port **520** (source et destination). Il n'a que deux messages :

- la **requête** (*request*, commande 1) : « envoie-moi ta table » ; un routeur en émet une au
  démarrage de RIP sur une interface, pour ne pas attendre la prochaine annonce de ses voisins, et
  de nouveau quand les drapeaux de l'interface changent. Lancer `tcpdump` sur une interface d'un
  routeur la passe en mode promiscuité : la capture commence donc par une requête du routeur, puis la
  réponse de son voisin, adressée au routeur lui-même et non à 224.0.0.9 (`tcpdump -p` n'active pas
  ce mode) ;
- la **réponse** (*response*, commande 2) : une liste de routes. C'est la réponse à une requête,
  mais aussi l'**annonce périodique** que chaque routeur envoie spontanément, et la **mise à jour
  déclenchée** (*triggered update*) envoyée dès qu'une route change, sans attendre la période
  (elle ne contient alors que les routes modifiées).

Un message contient au plus 25 routes ; une table plus longue est envoyée en plusieurs messages.
Chaque route occupe 20 octets :

| champ | taille | rôle |
|-------|--------|------|
| famille d'adresses | 2 octets | 2 pour IPv4 |
| étiquette (route tag) | 2 octets | marque libre, RIPv2 seulement |
| adresse | 4 octets | le réseau annoncé |
| masque | 4 octets | RIPv2 seulement |
| prochain saut | 4 octets | RIPv2 seulement ; 0.0.0.0 : l'émetteur lui-même |
| métrique | 4 octets | 1 à 16 |

### @@sec:versions@@ RIPv1 et RIPv2

| | RIPv1 | RIPv2 |
|---|-------|-------|
| destination des annonces | diffusion sur le réseau du lien (192.0.2.255 pour 192.0.2.0/24) | multidiffusion 224.0.0.9 |
| masque dans les annonces | non : routage par classes A, B, C | oui : sous-réseaux de taille quelconque |
| authentification | non | oui (mot de passe en clair ou MD5) |

RIPv1 ne transporte pas de masque : il ne sait pas annoncer `10.0.2.0/24` et `10.0.12.0/30` dans
le même domaine. On utilise donc toujours **RIPv2** ; ses annonces, envoyées à l'adresse de
groupe **224.0.0.9** avec un TTL de 1, ne dérangent que les routeurs RIP du lien et ne sont jamais
routées.

Pour observer les messages : `tcpdump -ni eth1 -v udp port 520`. Avec `-v`, `tcpdump` affiche le
type du message et, pour chaque route, le préfixe, la métrique et le prochain saut.
""")
            + info_subtitle(tr("Les temporisateurs"), tag="timers")
            + tr("""
Trois durées règlent la vie d'une route apprise par RIP :

| temporisateur | valeur par défaut | rôle |
|---------------|-------------------|------|
| update | 30 s | période des annonces ; chaque routeur la fait varier un peu pour que les routeurs ne se synchronisent pas |
| timeout | 180 s | durée de validité d'une route : il est réarmé à chaque annonce qui la confirme |
| garbage | 120 s | durée pendant laquelle une route devenue invalide est encore annoncée, avec la métrique 16, avant d'être oubliée |

Une route qui n'est plus confirmée pendant le *timeout* (six annonces manquées) devient
**invalide** : elle quitte la table de routage et sa métrique passe à 16. Le routeur continue à
l'annoncer ainsi pendant le *garbage*, pour que ses voisins apprennent sa disparition, puis il
l'efface.

Deux pannes se comportent donc très différemment :

- une interface qui **tombe** sur le routeur lui-même (câble débranché, `ip link set … down`) est
  vue tout de suite : ses routes sont invalidées et une mise à jour déclenchée part aussitôt ;
- une panne **silencieuse** — le voisin s'arrête, ou le lien est coupé plus loin alors que
  l'interface reste active — n'est détectée que par l'absence d'annonces, au bout du *timeout* :
  trois minutes avec les valeurs par défaut, comptées depuis la dernière annonce reçue. Un autre
  chemin n'est adopté qu'à l'annonce suivante du voisin qui le propose : la coupure dure donc jusqu'à
  une période de plus.

Des temporisateurs plus courts accélèrent la détection au prix d'annonces plus fréquentes. Ils
doivent être **identiques sur tous les routeurs** du domaine : un routeur dont le *timeout* est
plus court que la période de ses voisins perd ses routes entre deux annonces.

Avec FRR, les trois durées se règlent ensemble, en secondes, sous `router rip` :
`timers basic <update> <timeout> <garbage>` (par exemple `timers basic 10 60 40`).
`show ip rip status` affiche les valeurs en vigueur (*Sending updates every …*, *Timeout after …*,
*garbage collect after …*).
""")
            + info_subtitle(tr("Boucles et comptage à l'infini"), tag="loops")
            + tr("""
Un routeur à vecteur de distance croit ce que ses voisins lui disent, sans savoir par où passent
leurs routes. Après une panne, cela peut créer une **boucle**. Soit trois routeurs en ligne,
A — B — C, et un réseau N derrière C : C annonce N avec la métrique 1, B l'apprend avec 2, A avec 3.

1. Le lien B — C tombe : B invalide sa route vers N.
2. Mais A annonce toujours « N, métrique 3 » — une route qui passait par B. Si cette annonce
   arrive à B avant que B ait prévenu A, B croit avoir trouvé un autre chemin : il installe « N
   par A, métrique 4 ».
3. B annonce N avec 4 : A, dont le prochain saut est B, passe à 5 ; puis B passe à 6, etc.

Pendant ce temps, les paquets destinés à N rebondissent entre A et B jusqu'à l'expiration de leur
TTL. Les métriques montent d'une unité par échange : c'est le **comptage à l'infini**, qui ne
s'arrête que lorsque la métrique atteint 16. D'où l'intérêt d'un « infini » aussi petit.

RIP combine plusieurs remèdes :

- l'**horizon partagé** (*split horizon*) : un routeur n'annonce jamais une route sur l'interface
  par laquelle il l'a apprise. A n'annonce pas N à B : la boucle à deux routeurs ne peut pas se
  former. C'est le comportement par défaut ;
- l'**empoisonnement inverse** (*poisoned reverse*) : au lieu de se taire, le routeur annonce ces
  routes sur l'interface d'où elles viennent avec la métrique **16**. Le voisin est sûr de ne pas
  les utiliser, sans attendre un *timeout* ; les annonces sont plus longues ;
- l'**empoisonnement de route** (*route poisoning*) : une route perdue est annoncée avec la
  métrique 16 au lieu de simplement disparaître des annonces ;
- les **mises à jour déclenchées**, qui propagent une mauvaise nouvelle sans attendre la période.

Aucun de ces mécanismes n'empêche une boucle entre **trois routeurs ou plus** (A apprend la route
de B, qui la tient de C, qui la tient de A) : le comptage à l'infini y reste possible, et c'est
la limite à 16 qui y met fin.
""")
            + info_subtitle(tr("RIP avec FRR"), tag="frr")
            + tr("""
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec le
noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ripd` (RIP) et `ripngd` (RIPng). Les démons lancés sont choisis dans
`/etc/frr/daemons` (`systemctl status frr`). On les configure avec le shell **`vtysh`**, dont la
syntaxe est proche de celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router rip                        #   processus RIP (prompt : routeur(config-router)#)
  version 2                        #   n'émet et n'accepte que RIPv2
  network 192.0.2.0/24             #   active RIP sur les interfaces dont l'adresse est dans ce préfixe
  network eth1                     #   ... ou sur une interface désignée par son nom
  exit
 interface eth1                    #   réglages RIP d'une interface (prompt : routeur(config-if)#)
  ip rip split-horizon poisoned-reverse
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

La commande **`network`** fait deux choses à la fois : RIP **parle** sur les interfaces
concernées (il y envoie ses annonces et y écoute celles des voisins) et il **annonce le réseau**
de ces interfaces. On supprime une ligne de configuration en la préfixant par `no`
(`no network eth1`). Une commande peut aussi être passée depuis le shell Linux :
`vtysh -c "show ip rip"`.

Les commandes de ce TP, sous leur forme générale (`<…>` : une valeur à choisir, `[…]` : facultatif,
`a|b` : l'un ou l'autre ; `<interface>` est un nom comme `eth1`) :

```
router rip
 version <1|2>
 network <préfixe>|<interface>
 passive-interface <interface>
 default-information originate
 redistribute static|connected|kernel [metric <métrique>]
 offset-list <liste d'accès> in|out <décalage> [<interface>]
 allow-ecmp
 distribute-list prefix <liste de préfixes> in|out [<interface>]
 timers basic <update> <timeout> <garbage>
interface <interface>
 ip rip split-horizon [poisoned-reverse]
 ip rip receive version 1|2|none
 ip rip authentication mode md5|text
 ip rip authentication key-chain <trousseau>
key chain <trousseau>
 key <numéro>
  key-string <secret>
access-list <nom> permit|deny <préfixe>|any
ip prefix-list <nom> permit|deny <préfixe> [le <longueur>]
ip route <préfixe> <prochain saut>
router ripng
 network <préfixe IPv6>|<interface>
```

Les sections qui suivent en donnent des exemples.

Commandes d'observation :

```
show ip rip                        # la table de RIP : routes, prochain saut, métrique, source, durée restante
show ip rip status                 # temporisateurs, interfaces, réseaux, voisins entendus
show ip route                      # table de routage complète (vue de zebra)
show ip route rip                  # ... limitée aux routes RIP
clear ip rip                       # oublie les routes apprises (mode privilégié)
```

Dans `show ip rip`, chaque ligne commence par un code : `R(n)` une route apprise d'un voisin
(colonne *From* ; la colonne *Time* décompte le *timeout*), `C(i)` le réseau d'une interface où
RIP est activé, `C(r)`, `S(r)` ou `K(r)` une route **redistribuée** (connectée, statique, du
noyau), `R(d)` la route par défaut que le routeur engendre lui-même.

Dans `show ip route`, une route RIP s'écrit `R>* 10.0.2.0/24 [120/2] via …` : **120** est la
**distance administrative** de RIP (la confiance accordée au protocole : 0 pour un réseau
connecté, 1 pour une route statique, 110 pour OSPF ; à destination égale, la plus petite gagne)
et **2** la métrique. Dans la table du noyau (`ip route`), ces routes portent `proto rip` ; la
valeur `metric 20` qu'on y lit est une priorité fixée par FRR, **pas** le nombre de sauts.

### @@sec:passive@@ Interfaces passives

Sur un réseau où il n'y a que des hôtes, les annonces RIP sont inutiles : personne ne les lit,
et elles renseignent quiconque écoute sur la topologie du site. Une interface **passive**
n'émet plus aucune annonce, mais son réseau reste annoncé sur les autres interfaces :

```
router rip
 passive-interface eth0
```

Attention : une interface passive **écoute encore** (section @@ref:security@@).

### @@sec:redistribution@@ Route par défaut et redistribution

RIP n'annonce spontanément que les réseaux des interfaces désignées par `network`. Pour le reste :

```
router rip
 default-information originate     # annonce la route par défaut 0.0.0.0/0 (routeur de sortie)
 redistribute static metric 3      # annonce les routes statiques de FRR, avec la métrique 3
 redistribute connected            # annonce tous les réseaux connectés, même sans `network`
```

**Redistribuer**, c'est injecter dans RIP des routes venues d'une autre source : routes statiques
(`ip route 198.51.100.0/24 192.0.2.7` en mode configuration : c'est une route de FRR, différente
d'une route ajoutée avec la commande Linux `ip route add`), réseaux connectés, autre protocole.
La métrique d'origine n'ayant pas de sens pour RIP, on la fixe avec `metric` ; à défaut, c'est 1.

### @@sec:tuning@@ Agir sur les métriques

Le nombre de sauts ignore la qualité des liens. Pour écarter un lien lent sans le retirer de RIP
— il doit rester un chemin de **secours** —, on alourdit ce qui y est annoncé avec une
**`offset-list`** :

```
access-list SLOW permit any        # les routes concernées : toutes
router rip
 offset-list SLOW out 4 eth2       # ajoute 4 à la métrique des routes annoncées par eth2
```

Avec `in`, le décalage s'applique aux routes reçues par l'interface. Le lien n'est plus choisi
que si les autres chemins disparaissent.

Quand deux chemins ont la **même métrique**, `allow-ecmp` (sous `router rip`) les installe tous
les deux : le trafic est réparti entre les prochains sauts (*Equal Cost Multi-Path*).
""")
            + info_subtitle(tr("Sécurité"), tag="security")
            + tr("""
Par défaut, un routeur RIP **croit n'importe quelle annonce** venant d'une machine d'un réseau
où RIP est activé : aucun voisin n'est déclaré, rien n'est vérifié. Un poste mal configuré — ou
malveillant — qui émet des annonces RIP peut donc injecter des routes dans tout le domaine :
détourner un préfixe vers lui, ou attirer tout le trafic sortant en annonçant une route par
défaut.

Une interface **passive ne protège pas** : elle n'émet plus, mais elle reçoit et accepte
toujours. Sur un réseau d'hôtes, où aucun routeur n'est attendu, on choisit donc l'une de ces
parades :

- ne pas activer RIP sur l'interface (pas de `network` pour elle) et annoncer son réseau avec
  `redistribute connected` ;
- garder `network` mais refuser ce qui arrive : `ip rip receive version none` sous l'interface ;
- filtrer les routes reçues : `distribute-list prefix NOM in eth0` sous `router rip`.

Entre routeurs, où il faut bien s'écouter, on **authentifie** les annonces (RIPv2 seulement).
Le mode `text` place un mot de passe en clair dans chaque message : il protège d'une erreur, pas
d'un attaquant qui écoute le lien. Le mode **MD5** n'envoie pas le secret mais une empreinte du
message calculée avec lui ; le message porte aussi le **numéro de la clé** utilisée, ce qui
permet d'en changer sans coupure. Les clés sont rangées dans un **trousseau** (*key chain*) :

```
key chain SITE                     # mode configuration
 key 5                             #   numéro de la clé : il doit être le même aux deux bouts
  key-string monSecret
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain SITE
```

Les deux extrémités d'un lien doivent avoir le même mode, le même numéro de clé et le même
secret ; sinon chacun rejette les annonces de l'autre, et les routes expirent au bout du
*timeout*. `show ip rip status` compte les paquets refusés de chaque source (*BadPackets*).
""")
            + info_subtitle(tr("RIPng : RIP pour IPv6"), tag="ripng")
            + tr("""
**RIPng** (RFC 2080) est l'adaptation de RIP à IPv6. Le principe, la métrique, les
temporisateurs et les remèdes aux boucles sont les mêmes ; ce qui change :

| | RIPv2 | RIPng |
|---|-------|-------|
| transport | UDP 520 | UDP 521 |
| destination des annonces | 224.0.0.9 | ff02::9 |
| adresse source et prochain saut | adresse IPv4 de l'interface | adresse lien-local (fe80::…) |
| authentification | dans le protocole | aucune : on s'en remet à IPsec |

Les deux protocoles sont indépendants : un routeur à double pile fait tourner les deux, et les
tables IPv4 et IPv6 se construisent séparément. Avec FRR (démon `ripngd`) :

```
router ripng
 network eth1                      # active RIPng sur l'interface (ou : network 2001:db8:1::/64)
```

Observation : `show ipv6 ripng`, `show ipv6 ripng status`, `show ipv6 route`, et dans le noyau
`ip -6 route` (`proto ripng`). Les prochains sauts sont des adresses lien-local, toujours
accompagnées de l'interface de sortie.
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
- `ip route` sur un routeur ou un hôte : les routes apprises par RIP portent `proto rip` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX -v udp port 520` : les annonces émises et reçues sur une interface ;
- `show ip rip status` : la liste *Routing Information Sources* donne les voisins entendus et
  l'ancienneté de leur dernière annonce ;
- `/var/log/frr/frr.log` : journal des démons FRR.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucune route RIP | ripd non démarré, pas de router rip, aucune commande network |
| un voisin n'apparaît pas dans les sources | RIP non activé sur l'interface d'un des deux côtés, interface passive chez le voisin, versions différentes, authentification différente |
| le réseau d'une interface n'est pas annoncé | commande network manquante pour ce réseau (ou pas de redistribute connected) |
| une route disparaît puis revient | temporisateurs différents entre voisins, authentification d'un seul côté |
| une route inconnue dans les tables | une machine qui n'est pas un routeur du site émet des annonces : regarder la colonne From |
| la route ne passe pas par le chemin attendu | métriques (offset-list), route apprise en premier à métrique égale |
| une modification tarde à se voir chez les voisins | elle n'est transmise qu'à l'annonce suivante (une période) ; clear ip rip n'accélère rien : il efface les routes apprises, qui ne reviennent qu'avec les annonces suivantes |
""")
        )

    # -- FRR configuration files -------------------------------------------------

    def _frr_conf(self, router: str) -> str:
        """Initial /etc/frr/frr.conf of *router*: RIP version 2 on the networks of INITIAL_RIP (one `network`
        statement per prefix), the passive interfaces of INITIAL_PASSIVE, the static default route of dfl_r2;
        nothing on ext_r3 and the routers of the ng site."""
        d = self.data
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "log file /var/log/frr/frr.log", "!"]
        if router == 'dfl_r2':
            lines += [f"ip route 0.0.0.0/0 {getattr(d.ips, ISP).ip}", "!"]
        if router in INITIAL_RIP:
            lines += ["router rip", " version 2"]
            lines += [f" network {getattr(d.nets, net)}" for net in INITIAL_RIP[router]]
            lines += [f" passive-interface {iface(router, net)}" for net in INITIAL_PASSIVE.get(router, [])]
            lines += ["exit", "!"]
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, cmds, step: int = 1):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step)

    # -- reference solutions -----------------------------------------------------

    def _solution(self, part: int) -> Dict[int, Dict[str, list]]:
        """vtysh configuration lines of the reference solution of *part*: ``{step: {router: [lines]}}``.  The
        router that starts RIP (ext_r3) or RIPng (ng_r1) last does it at step 2, once its neighbour listens:
        the request it sends at once then gets an answer."""
        d = self.data
        if part == 1:
            return {1: {'dis_r1': ["router rip", f"network {d.nets.dis_lan1}", "exit"]}}
        if part == 2:
            return {1: {'ext_r2': ["router rip", f"network {d.nets.ext_l23}", "exit"]},
                    2: {'ext_r3': ["router rip", "version 2", f"network {d.nets.ext_lan3}",
                                   f"network {d.nets.ext_l23}", "exit"]}}
        if part == 3:
            routers = {r: ["router rip", f"timers basic {d.update_timer} {d.timeout_timer} {d.garbage_timer}",
                           "exit"] for r in ROUTER_IFACES if site_of(r) == 'cvg'}
            for r in LINKS[POISON_LINK]:
                routers[r] += [f"interface {iface(r, POISON_LINK)}", "ip rip split-horizon poisoned-reverse", "exit"]
            return {1: routers}
        if part == 4:
            routers = {}
            for lan, r in PASSIVE_LANS.items():
                routers.setdefault(r, ["router rip"]).append(f"passive-interface {iface(r, lan)}")
            return {1: {r: lines + ["exit"] for r, lines in routers.items()}}
        if part == 5:
            return {1: {'dfl_r2': ["router rip", "default-information originate", "exit"]}}
        if part == 6:
            return {1: {'red_r3': [f"ip route {d.nets.vmnet} {getattr(d.ips, HYPERVISOR).ip}", "router rip",
                                   f"redistribute static metric {d.static_metric}", "exit"]}}
        if part == 7:
            return {1: {r: [f"access-list {OFFSET_ACL} permit any", "router rip",
                            f"offset-list {OFFSET_ACL} out {d.backup_offset} {iface(r, BACKUP_LINK)}",
                            "allow-ecmp", "exit"] for r in LINKS[BACKUP_LINK]}}
        if part == 8:
            routers = {r: [f"key chain {KEY_CHAIN}", f"key {d.key_id}", f"key-string {d.key_secret}", "exit", "exit",
                           f"interface {iface(r, AUTH_LINK)}", "ip rip authentication mode md5",
                           f"ip rip authentication key-chain {KEY_CHAIN}", "exit"] for r in LINKS[AUTH_LINK]}
            # the rogue speaker of the LAN is not listened to any more
            rogue_router = NETWORKS[ROGUE_LAN][0]
            routers[rogue_router] += [f"interface {iface(rogue_router, ROGUE_LAN)}", "ip rip receive version none",
                                      "exit"]
            return {1: routers}
        if part == 9:
            return {step: {r: ["router ripng", *[f"network {iface(r, net)}" for net in ROUTER_IFACES[r]], "exit"]}
                    for step, r in ((1, 'ng_r2'), (2, 'ng_r1'))}
        raise ValueError(part)

    def _wait(self, part: int) -> int:
        """Seconds the solution of *part* waits before an evaluation sees all of it.  A route that appears
        goes with a triggered update; what the probe reads (passive interfaces, offsets, MD5, poisoned
        reverse) and the routes relearnt after `clear ip rip` take one window of the site's update timer."""
        if part == 3:
            return rip_window(self.data.update_timer) + 8
        if part in (4, 7, 8):
            return rip_window(RIP_DEFAULT_UPDATE) + 8
        return 15

    def _apply(self, parts):
        """Register the reference solution of *parts*: their configuration (steps 1 and 2); `clear ip rip` on
        the routers of CLEARED (steps 3 and 4: every router of a site at the same step, and twice, since a
        router cleared before its neighbour learns an old route again from it; seen live in the ring of the
        lab of before); one wait (step 5)."""
        parts = list(parts)
        for part in parts:
            for step, routers in self._solution(part).items():
                for r, lines in routers.items():
                    self._vtysh(r, lines, step=step)
        for step in (3, 4):
            for part in parts:
                for r in CLEARED.get(part, ()):
                    self.cmd(r, 'vtysh -c "clear ip rip"', step=step)
        wait = max(self._wait(part) for part in parts)
        sleeper = next(iter(self._solution(parts[-1])[1]))
        self.cmd(sleeper, f"sleep {wait}", step=5, timeout=wait + 30)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTER_IFACES))
        for h in HOSTS:
            if site_of(h) == IPV6_SITE:
                set_ipv6_forward(net_scheme=self, machine_name=h, ipv6_forward=False)
        for m in list(ROUTER_IFACES) + list(HOSTS):
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n127.0.1.1\t{m}\n"
                      + self.hosts_content[site_of(m)])

        # the VM network lives on the loopback of the hypervisor: every address of it answers
        self.cmd(HYPERVISOR, f"ip addr add {d.ips.vm} dev lo")
        # the backup link of the met site is slow
        for r in LINKS[BACKUP_LINK]:
            self.cmd(r, netem_cmd(iface(r, BACKUP_LINK), BACKUP_DELAY_MS))

        # hidden machines: the listener is up before the first RIP update (FRR starts at step 2)
        install_rip_probe(self, 'probe')
        self.cmd('probe', rip_listen_cmd(PROBE_IFACES.values(), keys={d.key_id: d.key_secret}))
        install_rip_probe(self, 'intruder')
        self.cmd('intruder', rip_announce_cmd(d.ips.intruder, [(d.nets.ghost, 1)], interval=GHOST_INTERVAL))

        for r in ROUTER_IFACES:
            self.file(r, "/etc/frr/daemons", FRR_DAEMONS, permissions=0o640, owner="frr:frr")
            self.file(r, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
            self.file(r, "/etc/frr/frr.conf", self._frr_conf(r), permissions=0o640, owner="frr:frr")
            self.cmd(r, "systemctl start frr", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (site dis, découverte de RIP)",
                                                  en="Part 1: solution (site dis, discovering RIP)",
                                                  de="Teil 1: Lösung (Standort dis, RIP erkunden)"))
    def solve_part1(self):
        self._apply([1])

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (site ext, RIP sur tout le site)",
                                                  en="Part 2: solution (site ext, RIP on the whole site)",
                                                  de="Teil 2: Lösung (Standort ext, RIP am ganzen Standort)"))
    def solve_part2(self):
        self._apply([2])

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (site cvg, temporisateurs et empoisonnement "
                                                  "inverse)",
                                                  en="Part 3: solution (site cvg, timers and poisoned reverse)",
                                                  de="Teil 3: Lösung (Standort cvg, Timer und Poisoned Reverse)"))
    def solve_part3(self):
        self._apply([3])

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (site pas, interfaces passives)",
                                                  en="Part 4: solution (site pas, passive interfaces)",
                                                  de="Teil 4: Lösung (Standort pas, passive Interfaces)"))
    def solve_part4(self):
        self._apply([4])

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (site dfl, route par défaut)",
                                                  en="Part 5: solution (site dfl, default route)",
                                                  de="Teil 5: Lösung (Standort dfl, Default-Route)"))
    def solve_part5(self):
        self._apply([5])

    @sre_state(user_allowed=False, description=tr("Partie 6 : solution (site red, redistribution)",
                                                  en="Part 6: solution (site red, redistribution)",
                                                  de="Teil 6: Lösung (Standort red, Redistribution)"))
    def solve_part6(self):
        self._apply([6])

    @sre_state(user_allowed=False, description=tr("Partie 7 : solution (site met, offset-list et ECMP)",
                                                  en="Part 7: solution (site met, offset-list and ECMP)",
                                                  de="Teil 7: Lösung (Standort met, Offset-List und ECMP)"))
    def solve_part7(self):
        self._apply([7])

    @sre_state(user_allowed=False, description=tr("Partie 8 : solution (site sec, authentification et intrus)",
                                                  en="Part 8: solution (site sec, authentication and rogue speaker)",
                                                  de="Teil 8: Lösung (Standort sec, Authentifizierung und "
                                                     "Eindringling)"))
    def solve_part8(self):
        self._apply([8])

    @sre_state(user_allowed=False, description=tr("Partie 9 : solution (site ng, RIPng, bonus)",
                                                  en="Part 9: solution (site ng, RIPng, bonus)",
                                                  de="Teil 9: Lösung (Standort ng, RIPng, Bonus)"))
    def solve_part9(self):
        self._apply([9])

    @sre_state(user_allowed=False, description=tr("Solution complète : les neuf parties, bonus compris",
                                                  en="Complete solution: the nine parts, bonus included",
                                                  de="Vollständige Lösung: alle neun Teile, Bonus eingeschlossen"))
    def final(self):
        """Reference solution of every part (see _apply()): every grade element is at its maximum when the
        state returns.  Form questions are filled through cheat_answers."""
        self._apply(range(1, 10))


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


def _same_ip(answer: str, expected) -> bool:
    try:
        return IPv4Interface(_norm(answer)).ip == expected
    except ValueError:
        return False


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
        rip_routers = [r for r in ROUTER_IFACES if site_of(r) != IPV6_SITE]
        ng_routers = [r for r in ROUTER_IFACES if site_of(r) == IPV6_SITE]

        def addr(router: str, net: str):
            return getattr(d.ips, addr_attr(router, net)).ip

        def prefix(net: str) -> IPv4Network:
            return getattr(d.nets, net)

        def routers_of(site: str) -> list:
            return [r for r in ROUTER_IFACES if site_of(r) == site]

        # ---------------- diagnostics kept in the archive -------------------------
        running = {}
        for r in ROUTER_IFACES:
            running[r], _ = self.test(r, 'vtysh -c "show running-config"', allow_error=True)
            self.test(r, 'vtysh -c "show ipv6 route"' if r in ng_routers else 'vtysh -c "show ip route"',
                      allow_error=True)

        # ---------------- live state of every router, and what the probe heard -----
        status = {r: get_rip_status(self, r, allow_error=True) for r in rip_routers}
        table = {r: get_rip_routes(self, r, allow_error=True) for r in rip_routers}
        kroutes = {r: get_kernel_routes(self, r, allow_error=True) for r in rip_routers}
        k6routes = {r: get_ip6_routes(self, r) for r in ng_routers}
        probe = get_rip_probe(self, 'probe')
        # how old an update of a router may be: its own update timer, plus the jitter
        window = {r: rip_window(status[r].get('update')) for r in rip_routers}

        def rip_gateways(r: str, net_prefix) -> set:
            return set(kernel_route_gateways(kroutes[r], net_prefix, protocols=RIP_ROUTE_PROTOCOLS))

        def has_rip_route(r: str, net_prefix) -> bool:
            return bool(rip_gateways(r, net_prefix))

        def heard_from(r: str, net: str) -> bool:
            """r sent an update on net during its last window."""
            return heard(probe, PROBE_IFACES[net], addr(r, net), window[r])

        def announces(r: str, net: str, net_prefix):
            """Metric r announces for net_prefix on net (None: not announced)."""
            return announced_metric(probe, PROBE_IFACES[net], addr(r, net), net_prefix, window[r])

        def offers(r: str, net: str, net_prefix) -> bool:
            metric = announces(r, net, net_prefix)
            return metric is not None and metric < RIP_INFINITY

        def ping(src: str, dest) -> bool:
            return eval_ping(self, src=src, dest=dest, count=2, deadline=3, allow_error=True)

        def version_2(r: str) -> bool:
            return status[r].get('send_version') == '2' and status[r].get('receive_version') == '2'

        # ---------------- texts shared by the questions ---------------------------
        # the sites: the routers to configure, the other machines (never a hidden one)
        sites = "\n".join(
            f"| `{site}` | {part} | " + ", ".join(f"`{r}`" for r in routers_of(site) if r in TO_CONFIGURE)
            + " | " + ", ".join(f"`{m}`" for m in [*ROUTER_IFACES, *HOSTS, ISP]
                                if site_of(m) == site and m not in TO_CONFIGURE) + " |"
            for site, part in SITES.items())
        # addressing plan: one row per network, with the interfaces (and hosts) on it
        rows = []
        for net, net_routers in NETWORKS.items():
            ipv6 = site_of(net) == IPV6_SITE
            ips, nets = (d.ips6, d.nets6) if ipv6 else (d.ips, d.nets)
            members = [f"`{r}` {iface(r, net)} (`{getattr(ips, addr_attr(r, net)).ip}`)" for r in net_routers]
            members += [f"`{h}` (`{getattr(ips, h).ip}`)" for h, (n, _gw) in HOSTS.items() if n == net]
            if net == WAN:
                members.append(f"`{ISP}` (`{getattr(d.ips, ISP).ip}`)")
            rows.append(f"| `{net}` | `{getattr(nets, net)}` | {', '.join(members)} |")
        addressing = "\n".join(rows)

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="c83057820b205e2e",
            description=tr("""
Lisez l'onglet **Informations** : il présente RIP (vecteur de distance, messages, temporisateurs,
boucles), sa configuration avec FRR et `vtysh`, la sécurité, RIPng et les commandes de diagnostic.

**Les sites.** Le TP compte **neuf petits sites**, un par partie. Chaque site est un domaine RIP séparé :
ce que vous faites dans un site ne change rien aux autres, et une partie n'est évaluée que sur son site.
Les routeurs sont des machines Linux où la suite **FRRouting** (FRR) est installée et démarrée, démons
`ripd` et `ripngd` compris. Dans chaque site, configurez **seulement les routeurs de la colonne « à
configurer »** : les autres machines sont déjà configurées et servent de référence (observez-les, ne les
modifiez pas).

| site | partie | à configurer | autres machines |
|------|--------|--------------|-----------------|
{sites}

- Les adresses sont déjà configurées, de même que la route par défaut des hôtes vers leur routeur. Les
  fichiers `/etc/hosts` contiennent les noms des machines du site : `cvg_r2-eth2` désigne l'adresse de
  l'interface `eth2` de `cvg_r2`, `cvg_r2` (tout court) celle de `eth0`.
- Site `dfl` : `dfl_isp` est le routeur du fournisseur d'accès. Vous ne l'administrez pas, et il connaît
  déjà la route de retour vers le site (`{dfl}`). L'adresse `{internet}` (nom `internet`) est située
  « sur Internet », derrière lui.
- Site `red` : `red_hv` est un serveur de virtualisation. Ses machines virtuelles sont dans un réseau
  interne, `vmnet` (`{vmnet}`), que seul `red_hv` sait joindre ; la machine virtuelle `vm` a l'adresse
  `{vm}`.
- Site `met` : le lien `met_l13` (en orange sur le schéma) est un lien **lent**.
- Site `ng` : il n'a que des adresses IPv6.

**Plan d'adressage.** Le deuxième octet d'un préfixe IPv4 rappelle le site, le troisième le nom du
réseau dans son site (`lan3` : 3, `l23` : 23). Dans le site `ng`, le quatrième groupe d'un préfixe IPv6
rappelle le nom du réseau, `ng_rN` porte l'identifiant `::N` sur chacun de ses réseaux et l'hôte `::100`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- temporisateurs (partie 3) : *update* **{update} s**, *timeout* **{timeout} s**, *garbage*
  **{garbage} s** ;
- métrique de la route statique redistribuée (partie 6) : **{static_metric}** ;
- pénalité du lien lent (partie 7) : **{offset}** ;
- authentification (partie 8) : clé numéro **{key_id}**, secret `{secret}`.

**Consignes.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Une partie terminée rapporte
  tous ses points, quel que soit l'état des autres sites.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est conservée dans
  `/etc/frr/frr.conf`.
- Votre réseau n'est pas un laboratoire stérile. Si un réseau qui ne figure pas dans le plan d'adressage
  apparaît dans vos tables, notez-le : la partie 8 y revient.

**Évaluation.** Chaque évaluation lit vos réponses et les tables des routeurs, lance des `ping` et
**écoute les annonces RIP** émises sur certains réseaux. Une modification n'est donc prise en compte
qu'une fois **annoncée** : après un changement, attendez une période de mise à jour avant de lancer une
évaluation (une quarantaine de secondes avec les temporisateurs par défaut, une dizaine dans le site
`cvg` une fois ses temporisateurs réglés). De même, une route qui n'est plus annoncée ne quitte les
tables qu'à l'expiration de son *timeout* ; `clear ip rip` sur le routeur qui la garde l'efface tout de
suite.
""").format(sites=sites, dfl=d.nets.dfl, internet=INTERNET_HOST.ip, vmnet=d.nets.vmnet, vm=d.ips.vm.ip,
            addressing=addressing, update=d.update_timer, timeout=d.timeout_timer, garbage=d.garbage_timer,
            static_metric=d.static_metric, offset=d.backup_offset, key_id=d.key_id, secret=d.key_secret)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Deux machines sont cachées aux étudiants (elles apparaissent dans le *schéma complet*
d'un projet de débogage) :

- `probe` a une interface, sans adresse, sur chacun des réseaux où l'évaluation lit ce qu'un routeur
  annonce : `cvg_l12` (empoisonnement inverse), `pas_lan1`, `pas_lan2`, `pas_lan3` (interfaces passives),
  `met_l13` (`offset-list`) et `sec_l12` (authentification MD5, vérifiée avec la clé de l'instance). Elle
  n'émet jamais rien. Une annonce compte pendant une période de mise à jour du routeur, plus un quart et
  3 s ;
- `intruder` (`{intruder}`, sur `sec_lan2`) annonce toutes les {interval} s le réseau fantôme `{ghost}`
  avec la métrique 1 : `sec_r2` le croit dès le départ, bien que son interface `eth0` soit passive.

États (onglet *Appliquer une configuration*) : `solve_part1` à `solve_part9` appliquent la solution d'une
partie, dans son site seulement ; `final` les applique toutes. Ils attendent que les annonces nécessaires
aient été entendues (jusqu'à une cinquantaine de secondes) puis remplissent les formulaires de leurs
parties : une évaluation lancée dès leur retour donne tous les points des parties concernées.
""").format(intruder=d.ips.intruder.ip, interval=GHOST_INTERVAL, ghost=d.nets.ghost)),
        )

        # =====================================================================
        # Part 1 — discovery (site dis)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Découverte de RIP (site dis)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Découverte de RIP (site dis)"),
            hash="620a9c0483de4aaa",
            description=tr("""
Dans le site `dis`, `dis_r1` et `dis_r2` sont déjà configurés. Sur chacun, ouvrez `vtysh` et lisez la
configuration (`show running-config`), la table de RIP (`show ip rip`), son état (`show ip rip status`)
et la table de routage (`show ip route`). Observez les annonces échangées sur le lien `dis_l12` :
`tcpdump -ni eth1 -v udp port 520` sur `dis_r1` (sections @@ref:messages@@ et @@ref:frr@@).

Depuis `dis_h1`, essayez de joindre `dis_r2` (son adresse sur `dis_lan2`) : le `ping` échoue. Trouvez
pourquoi en comparant ce que `dis_r1` et `dis_r2` annoncent, puis corrigez la configuration de `dis_r1`
pour que son réseau `dis_lan1` (`{lan1}`) soit annoncé. Vérifiez que `dis_r2` apprend la route et que
`dis_h1` joint `dis_r2`.
""").format(lan1=d.nets.dis_lan1)
            + instructor(tr("""
**Solution.** `dis_r1` n'a qu'une commande `network {l12}` : RIP est actif sur son interface `eth1`
mais `dis_lan1` n'est pas annoncé. `dis_r2` n'a donc aucune route vers `dis_lan1` et ne sait pas répondre
à `dis_h1`, alors que `dis_r1` connaît `dis_lan2`, que `dis_r2` annonce. Dans `vtysh` sur `dis_r1` :

```
configure terminal
 router rip
  network {lan1}
 end
write
```

`dis_r1` envoie aussitôt une mise à jour déclenchée : `show ip rip` sur `dis_r2` affiche
`R(n) {lan1}` par `{r1_l12}`, métrique 2.

Évaluation : `discovery_lan1_announced` (2 points : `dis_r2` a une route RIP vers `dis_lan1` par
`dis_r1`), `discovery_pings` (2 : `dis_h1` joint `dis_r2`).
""").format(l12=d.nets.dis_l12, lan1=d.nets.dis_lan1, r1_l12=addr('dis_r1', 'dis_l12'))),
        )
        cheat1 = {"group": "224.0.0.9", "port": "520", "command": "Response", "metric": "2",
                  "update": "30", "timeout": "180", "garbage": "120", "distance": "120"}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations"),
            hash="f1374dcda21527a8",
            description=tr("""
À partir de vos observations sur `dis_r1` et `dis_r2` :

- adresse de destination des annonces RIP :
  @@{group:>224.0.0.5|224.0.0.9|224.0.0.10|255.255.255.255}@@ et port UDP : @@{port:[0-9]+}@@
- type des messages émis périodiquement (affiché par `tcpdump -v`) :
  @@{command:>Request|Response|Update|Hello}@@
- métrique de la route vers `dis_lan2` dans la table de `dis_r1` : @@{metric:[0-9]+}@@
- temporisateurs affichés par `show ip rip status` (les valeurs par défaut), en secondes — *update* :
  @@{update:[0-9]+}@@, *timeout* : @@{timeout:[0-9]+}@@, *garbage* : @@{garbage:[0-9]+}@@
- distance administrative des routes RIP (le premier nombre entre crochets dans
  `show ip route`) : @@{distance:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.**

- les annonces de RIPv2 sont envoyées à **224.0.0.9**, port UDP **520** (`224.0.0.5` est
  l'adresse d'OSPF, `224.0.0.10` celle d'EIGRP, la diffusion celle de RIPv1) ;
- ce sont des **Response** : RIP n'a pas de message propre aux annonces ;
- `dis_lan2` est à la métrique **2** sur `dis_r1` : `dis_r2` l'annonce avec 1, `dis_r1` ajoute 1 ;
- *update* **30** s, *timeout* **180** s, *garbage* **120** s ;
- distance administrative **120** (`R>* … [120/2]`).

Évaluation : `discovery_destination_typed` (0,5 point : le port), `discovery_metric` (1),
`discovery_timers` (1), `discovery_distance` (1) ; pour l'enseignant seulement (réponses choisies
dans une liste) : `discovery_destination` (0,5 : l'adresse de groupe), `discovery_message` (1).
""")),
            cheat_answers={"final": cheat1, "solve_part1": cheat1},
        )
        self.add_grade_element(
            title=no_tr("discovery_lan1_announced"), max_grade=2, grade_part=part1,
            grade=2 * int(str(addr('dis_r1', 'dis_l12')) in rip_gateways('dis_r2', d.nets.dis_lan1)),
            description=tr("dis_r2 apprend dis_lan1 par RIP"),
        )
        self.add_grade_element(
            title=no_tr("discovery_pings"), max_grade=2, grade_part=part1,
            grade=2 * int(ping('dis_h1', addr('dis_r2', 'dis_lan2'))),
            description=tr("dis_h1 joint dis_r2"),
        )
        self.add_grade_element(
            title=no_tr("discovery_destination_typed"), max_grade=0.5, grade_part=part1,
            grade=0.5 * int(_int(q1.get("port")) == 520),
            description=tr("port de RIPv2"),
        )
        self.add_grade_element(
            title=no_tr("discovery_destination"), max_grade=0.5, grade_part=part1,
            grade=0.5 * int(_norm(q1.get("group")) == "224.0.0.9"),
            scope=CHOICE_SCOPE,
            description=tr("adresse de groupe de RIPv2"),
        )
        self.add_grade_element(
            title=no_tr("discovery_message"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get("command")) == "response"), scope=CHOICE_SCOPE,
            description=tr("type des annonces périodiques"),
        )
        self.add_grade_element(
            title=no_tr("discovery_metric"), max_grade=1, grade_part=part1,
            grade=int(_int(q1.get("metric")) == 2),
            description=tr("métrique de dis_lan2 sur dis_r1"),
        )
        self.add_grade_element(
            title=no_tr("discovery_timers"), max_grade=1, grade_part=part1,
            grade=int((_int(q1.get("update")), _int(q1.get("timeout")), _int(q1.get("garbage"))) == (30, 180, 120)),
            description=tr("temporisateurs par défaut"),
        )
        self.add_grade_element(
            title=no_tr("discovery_distance"), max_grade=1, grade_part=part1,
            grade=int(_int(q1.get("distance")) == 120),
            description=tr("distance administrative de RIP"),
        )

        # =====================================================================
        # Part 2 — RIP on the whole site (site ext)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — RIP sur tout le site (site ext)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("RIP sur tout le site (site ext)"),
            hash="899d297dca3b9e40",
            description=tr("""
Le site `ext` est une chaîne de trois routeurs, `ext_r1` – `ext_r2` – `ext_r3`. `ext_r1` et `ext_r2`
échangent déjà des routes RIP sur leur lien `ext_l12` ; `ext_r3`, qui dessert le réseau `ext_lan3` de
l'hôte `ext_h3`, n'a aucune configuration RIP. Étendez RIP à tout le site (section @@ref:frr@@) :

- sur `ext_r3`, créez le processus RIP, en **version 2**, et activez-le sur ses deux interfaces :
  `ext_lan3` (`{lan3}`) et `ext_l23` (`{l23}`) ;
- sur `ext_r2`, activez RIP sur son lien vers `ext_r3`, `ext_l23`.

Vérifiez que chaque routeur connaît les quatre réseaux du site (`show ip rip`), que ses voisins
figurent dans `show ip rip status`, et que `ext_h3` joint `ext_r1` (`ping`, `traceroute`).
""").format(lan3=d.nets.ext_lan3, l23=d.nets.ext_l23)
            + instructor(tr("""
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! ext_r3
router rip
 version 2
 network {lan3}
 network {l23}
!
! ext_r2
router rip
 network {l23}
```

- Une seule commande `network {site}` conviendrait aussi sur `ext_r3` comme sur `ext_r2` : toutes leurs
  interfaces sont dans ce préfixe.
- Sans `version 2`, FRR émet en version 2 mais accepte les deux versions (`receive any version` dans
  `show ip rip status`) : l'évaluation demande la version 2.
- Tant que `ext_r2` n'écoute pas sur `ext_l23`, `ext_r3` n'apprend rien et personne n'apprend
  `ext_lan3` : les deux bouts du lien doivent avoir RIP.

Évaluation : `site_r3` (5 points : RIP version 2 sur `ext_r3`, qui apprend `ext_lan1` par RIP, et
`ext_r1` qui apprend `ext_lan3`), `site_tables` (3 : 1 par routeur qui connaît les quatre réseaux du
site), `site_pings` (4 : `ext_h3` joint `ext_r1`).
""").format(lan3=d.nets.ext_lan3, l23=d.nets.ext_l23, site=d.nets.ext)),
        )
        cheat2 = {"metric_r1_lan3": "3", "metric_r3_lan1": "3"}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Métriques"),
            hash="01f7efb5906b225a",
            description=tr("""
Une fois les tables complètes :

- métrique de la route de `ext_r1` vers `ext_lan3` : @@{metric_r1_lan3:[0-9]+}@@
- métrique de la route de `ext_r3` vers `ext_lan1` : @@{metric_r3_lan1:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.** **3** dans les deux cas : le routeur du LAN l'annonce avec 1, `ext_r2` le reçoit avec 2,
le routeur de l'autre bout avec 3.

Évaluation : `site_metrics` (2 points : 1 par réponse).
""")),
            cheat_answers={"final": cheat2, "solve_part2": cheat2},
        )
        ext_networks = [net for net in NETWORKS if site_of(net) == 'ext']
        self.add_grade_element(
            title=no_tr("site_r3"), max_grade=5, grade_part=part2,
            grade=5 * int(version_2('ext_r3') and has_rip_route('ext_r3', d.nets.ext_lan1)
                          and has_rip_route('ext_r1', d.nets.ext_lan3)),
            description=tr("RIP version 2 sur ext_r3, qui apprend ext_lan1 ; ext_r1 apprend ext_lan3"),
        )
        self.add_grade_element(
            title=no_tr("site_tables"), max_grade=3, grade_part=part2,
            grade=sum(int(all(str(prefix(net)) in kroutes[r] for net in ext_networks)) for r in routers_of('ext')),
            description=tr("chaque routeur du site ext connaît ses quatre réseaux"),
        )
        self.add_grade_element(
            title=no_tr("site_pings"), max_grade=4, grade_part=part2,
            grade=4 * int(ping('ext_h3', addr('ext_r1', 'ext_lan1'))),
            description=tr("ext_h3 joint ext_r1"),
        )
        self.add_grade_element(
            title=no_tr("site_metrics"), max_grade=2, grade_part=part2,
            grade=int(_int(q2.get("metric_r1_lan3")) == 3) + int(_int(q2.get("metric_r3_lan1")) == 3),
            description=tr("métriques de ext_r1 vers ext_lan3 et de ext_r3 vers ext_lan1"),
        )

        # =====================================================================
        # Part 3 — convergence, loops, timers (site cvg)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Convergence, boucles et temporisateurs (site cvg)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Convergence, boucles et temporisateurs (site cvg)"),
            hash="a6a252949b8c86ee",
            description=tr("""
Le site `cvg` est un triangle de trois routeurs, `cvg_r1`, `cvg_r2` et `cvg_r3`, où RIP tourne déjà
partout. `cvg_r1` dessert le réseau `cvg_lan1`, `cvg_r2` le réseau `cvg_lan2` de l'hôte `cvg_h2`.

**Une panne.** Sur `cvg_r2`, suivez la table de RIP : `watch -n 1 'vtysh -c "show ip rip"'`. Sur
`cvg_r1`, lancez une capture sur le lien vers `cvg_r3` (`tcpdump -ni eth2 -v udp port 520`) puis, dans
un autre terminal, coupez l'interface du lien `cvg_l12` : `ip link set eth1 down`.

- Pour `cvg_r1`, la panne est immédiate : que contient l'annonce qu'il envoie aussitôt ?
- Pour `cvg_r2`, dont l'interface reste active, la panne est **silencieuse** : suivez la colonne *Time*
  de sa route vers `cvg_lan1`, et mesurez pendant combien de temps `cvg_h2` ne joint plus `cvg_r1`.

Rétablissez le lien (`ip link set eth1 up`).

**Temporisateurs.** Sur les **trois** routeurs, réglez les temporisateurs de RIP à **{update} s**
(*update*), **{timeout} s** (*timeout*) et **{garbage} s** (*garbage*) (section @@ref:timers@@), puis
refaites l'expérience.

**Empoisonnement inverse.** Avec la capture `tcpdump -ni eth1 -v udp port 520` sur `cvg_r1`, vérifiez
que `cvg_r1` n'annonce pas à `cvg_r2` les routes qu'il tient de lui (horizon partagé). Puis activez
l'**empoisonnement inverse** aux deux extrémités du lien `cvg_l12` — interface `eth1` de `cvg_r1` et de
`cvg_r2` — et observez de nouveau les annonces (section @@ref:loops@@).
""").format(update=d.update_timer, timeout=d.timeout_timer, garbage=d.garbage_timer)
            + instructor(tr("""
**Solution.** Sur chacun des trois routeurs :

```
router rip
 timers basic {update} {timeout} {garbage}
```

et sur `cvg_r1` et `cvg_r2` :

```
interface eth1
 ip rip split-horizon poisoned-reverse
```

- À la coupure, `cvg_r1` invalide les routes apprises par `eth1` et envoie une **mise à jour
  déclenchée** qui les annonce avec la métrique **16** (empoisonnement de route) ; il ne retrouve
  `cvg_lan2` par `cvg_r3` qu'à l'annonce périodique suivante de celui-ci.
- `cvg_r2` ne voit rien : sa route vers `cvg_lan1` par `cvg_r1` reste en place jusqu'à l'expiration du
  *timeout*, compté depuis la dernière annonce de `cvg_r1` : **180 s** au plus avec les valeurs par
  défaut (la colonne *Time* au moment de la coupure dit ce qu'il en reste). Il n'accepte ensuite la
  route, plus longue, de `cvg_r3` qu'à l'annonce suivante de celui-ci : `cvg_h2` reste coupé de
  `cvg_r1` jusqu'à une période de plus (mesuré : route gardée 165 s, coupure d'environ 200 s). Avec
  les nouveaux temporisateurs, la route est gardée au plus **{timeout} s**, et la coupure dure jusqu'à
  une période ({update} s, à un quart près) de plus.
- Avec l'horizon partagé simple, `cvg_r1` ne dit rien de `cvg_lan2` sur `cvg_l12` ; avec
  l'empoisonnement inverse, il l'y annonce avec la métrique 16, ainsi que le réseau de `cvg_l12`
  lui-même.

Évaluation : `convergence_timers` (4 points : 1 par routeur dont `show ip rip status` affiche
{update} / {timeout} / {garbage}, plus 1 quand les trois les affichent), `convergence_poisoned_reverse`
(4 : 2 par extrémité de `cvg_l12` dont les annonces entendues sur le lien portent des routes à 16).
""").format(update=d.update_timer, timeout=d.timeout_timer, garbage=d.garbage_timer)),
        )
        cheat3 = {"poison_metric": "16", "trigger": "mise à jour déclenchée", "silent_delay": "180 s",
                  "new_delay": str(d.timeout_timer), "split_horizon": "non"}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations"),
            hash="0214e11681c78267",
            description=tr("""
- Juste après la coupure, métrique avec laquelle `cvg_r1` annonce `cvg_lan2` à `cvg_r3` :
  @@{poison_metric:[0-9]+}@@
- Message par lequel `cvg_r1` l'annonce sans attendre :
  @@{trigger:>annonce périodique|mise à jour déclenchée|requête}@@
- Avec les temporisateurs par défaut, durée **maximale** pendant laquelle `cvg_r2` peut garder sa
  route vers `cvg_lan1` par `cvg_r1` après la coupure : @@{silent_delay:>30 s|120 s|180 s|300 s}@@
- Cette durée maximale, en secondes, avec vos nouveaux temporisateurs : @@{new_delay:[0-9]+}@@
- Avec l'horizon partagé simple (avant l'empoisonnement inverse), `cvg_r1` annonce-t-il `cvg_lan2` sur
  `cvg_l12` ? @@{split_horizon:>oui|non}@@
""")
            + instructor(tr("""
**Solution.** Métrique **16** ; **mise à jour déclenchée** ; **180 s** (le *timeout*) ;
**{timeout}** s ; **non**.

Évaluation : `convergence_route_poisoning` (1 point), `convergence_new_delay` (1) ; pour
l'enseignant seulement (réponses choisies dans une liste) : `convergence_triggered_update` (1),
`convergence_silent_failure` (1), `convergence_split_horizon` (1).
""").format(timeout=d.timeout_timer)),
            cheat_answers={"final": cheat3, "solve_part3": cheat3},
        )
        expected_timers = (d.update_timer, d.timeout_timer, d.garbage_timer)
        timers_set = [int((status[r].get('update'), status[r].get('timeout'), status[r].get('garbage'))
                          == expected_timers) for r in routers_of('cvg')]
        self.add_grade_element(
            title=no_tr("convergence_timers"), max_grade=4, grade_part=part3,
            grade=sum(timers_set) + int(all(timers_set)),
            description=tr("temporisateurs demandés sur les trois routeurs du site cvg"),
        )

        def poisons(r: str, peer: str) -> bool:
            """The updates of r on the poison link carry what split horizon would leave out,
            with metric 16: the prefix of the link itself, or a route learned from the peer."""
            own = announces(r, POISON_LINK, prefix(POISON_LINK)) == RIP_INFINITY
            peer_lan = prefix(next(net for net in ROUTER_IFACES[peer] if code_of(net).startswith('lan')))
            learned = (str(addr(peer, POISON_LINK)) in rip_route_sources(table[r], peer_lan)
                       and announces(r, POISON_LINK, peer_lan) == RIP_INFINITY)
            return own or learned

        poison_ends = LINKS[POISON_LINK]
        self.add_grade_element(
            title=no_tr("convergence_poisoned_reverse"), max_grade=4, grade_part=part3,
            grade=2 * int(poisons(poison_ends[0], poison_ends[1])) + 2 * int(poisons(poison_ends[1], poison_ends[0])),
            description=tr("empoisonnement inverse aux deux extrémités de cvg_l12"),
        )
        self.add_grade_element(
            title=no_tr("convergence_route_poisoning"), max_grade=1, grade_part=part3,
            grade=int(_int(q3.get("poison_metric")) == RIP_INFINITY),
            description=tr("métrique d'une route perdue"),
        )
        self.add_grade_element(
            title=no_tr("convergence_triggered_update"), max_grade=1, grade_part=part3,
            grade=int(_norm(q3.get("trigger")) == "mise à jour déclenchée"), scope=CHOICE_SCOPE,
            description=tr("message envoyé à la coupure"),
        )
        self.add_grade_element(
            title=no_tr("convergence_silent_failure"), max_grade=1, grade_part=part3,
            grade=int(_norm(q3.get("silent_delay")) == "180 s"), scope=CHOICE_SCOPE,
            description=tr("détection d'une panne silencieuse avec les temporisateurs par défaut"),
        )
        self.add_grade_element(
            title=no_tr("convergence_new_delay"), max_grade=1, grade_part=part3,
            grade=int(_int(q3.get("new_delay")) == d.timeout_timer),
            description=tr("détection d'une panne silencieuse avec les nouveaux temporisateurs"),
        )
        self.add_grade_element(
            title=no_tr("convergence_split_horizon"), max_grade=1, grade_part=part3,
            grade=int(_norm(q3.get("split_horizon")) == "non"), scope=CHOICE_SCOPE,
            description=tr("horizon partagé"),
        )

        # =====================================================================
        # Part 4 — passive interfaces (site pas)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Interfaces passives (site pas)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Interfaces passives (site pas)"),
            hash="af7c3ff1374e91c0",
            description=tr("""
Le site `pas` a deux routeurs, où RIP tourne déjà sur tous les réseaux : `pas_r1` dessert `pas_lan1`
(où se trouve l'hôte `pas_h1`) et `pas_lan3`, `pas_r2` dessert `pas_lan2`. Sur `pas_h1`, lancez
`tcpdump -ni eth0 udp port 520` : `pas_r1` envoie ses annonces RIP sur le réseau des postes, où aucun
routeur ne les attend.

Faites en sorte que `pas_r1` et `pas_r2` n'émettent **plus aucune annonce** sur leurs réseaux d'hôtes
(`pas_lan1`, `pas_lan2` et `pas_lan3`), tout en continuant à **annoncer ces réseaux** à l'autre routeur
(section @@ref:passive@@). Vérifiez avec `tcpdump` sur `pas_h1`, avec `show ip rip status`, et en
contrôlant que chaque routeur apprend toujours les réseaux d'hôtes de l'autre.
""")
            + instructor(tr("""
**Solution.** Sur `pas_r1` :

```
router rip
 passive-interface eth0
 passive-interface eth2
```

et sur `pas_r2` :

```
router rip
 passive-interface eth0
```

`show ip rip status` liste alors ces interfaces sous *Passive Interface(s)* ; leurs réseaux restent
`C(i)` dans `show ip rip` et l'autre routeur les garde. Retirer la commande `network` d'un LAN ne
conviendrait pas : le réseau ne serait plus annoncé (sauf à ajouter `redistribute connected`, autre
solution acceptée).

Évaluation : `passive_lan1`, `passive_lan2`, `passive_lan3` (3 points chacun) : l'interface est passive
dans `show ip rip status` (ou RIP n'y est pas activé), aucune annonce du routeur n'a été entendue sur le
LAN pendant une fenêtre complète, le LAN figure toujours dans la table RIP du routeur, et l'autre
routeur l'apprend par RIP. Après la commande, il faut donc attendre une période avant l'évaluation.
""")),
        )
        cheat4 = {"passive_listens": "oui"}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Passive, mais pas sourde"),
            hash="69d353ace6611058",
            description=tr("""
Une interface passive accepte-t-elle encore les annonces RIP qu'elle reçoit ?
@@{passive_listens:>oui|non}@@
""")
            + instructor(tr("""
**Solution.** **Oui** : `passive-interface` ne supprime que l'émission. C'est ce qui rend
possible l'intrusion de la partie 8.

Évaluation, pour l'enseignant seulement : `passive_listens` (1 point).
""")),
            cheat_answers={"final": cheat4, "solve_part4": cheat4},
        )
        for lan, r in PASSIVE_LANS.items():
            other = next(o for o in routers_of('pas') if o != r)
            # a silence only counts when the probe listened for a whole window...
            silent = probe_ready(probe, window[r]) and not heard_from(r, lan)
            # ... and when the router says it will stay silent: an interface RIP has just been
            # enabled on sends its first update up to a period later (seen live)
            muted = (iface(r, lan) in status[r].get('passive_interfaces', [])
                     or iface(r, lan) not in status[r].get('interfaces', {}))
            in_rip = any(path['code'] == 'C' for path in table[r].get(str(prefix(lan)), []))
            learned = has_rip_route(other, prefix(lan))
            self.add_grade_element(
                title=no_tr(f"passive_{code_of(lan)}"), max_grade=3, grade_part=part4,
                grade=3 * int(silent and muted and in_rip and learned),
                description=tr("aucune annonce RIP sur {lan}, qui reste annoncé à l'autre routeur").format(lan=lan),
            )
        self.add_grade_element(
            title=no_tr("passive_listens"), max_grade=1, grade_part=part4,
            grade=int(_norm(q4.get("passive_listens")) == "oui"), scope=CHOICE_SCOPE,
            description=tr("une interface passive écoute encore"),
        )

        # =====================================================================
        # Part 5 — default route (site dfl)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Route par défaut (site dfl)"))
        default_route = IPv4Network("0.0.0.0/0")
        self.question_dummy(
            section=self.section(0),
            title=tr("Route par défaut (site dfl)"),
            hash="512feb5693a8e1b5",
            description=tr("""
Dans le site `dfl`, `dfl_r2` est le routeur de sortie : il est relié par le lien `dfl_wan` à `dfl_isp`,
le routeur du fournisseur d'accès, et il a une route par défaut statique vers lui. RIP tourne entre
`dfl_r1` et `dfl_r2`, mais pas sur `dfl_wan` : on n'échange pas de routes RIP avec le fournisseur
d'accès. Depuis `dfl_h1`, `ping internet` (`{internet}`) échoue : seul `dfl_r2` sait sortir du site.

Faites annoncer par `dfl_r2` une **route par défaut** dans RIP (section @@ref:redistribution@@), sans
activer RIP sur le lien `dfl_wan`. Vérifiez que `dfl_r1` l'apprend et que `dfl_h1` joint `internet`
(`traceroute -n internet` montre le chemin).
""").format(internet=INTERNET_HOST.ip)
            + instructor(tr("""
**Solution.** Sur `dfl_r2` :

```
router rip
 default-information originate
```

`show ip rip` sur `dfl_r2` affiche `R(d) 0.0.0.0/0` (route engendrée par le routeur, métrique 1) ;
`dfl_r1` l'apprend avec la métrique 2. La route par défaut statique de `dfl_r2` sert à `dfl_r2`
lui-même : c'est `default-information originate` qui la fait connaître aux autres (`redistribute
static` ne l'annonce pas).

Évaluation : `default_routes` (3 points : `dfl_r1` a une route par défaut RIP), `default_pings` (6 :
`dfl_h1` joint `{internet}`).
""").format(internet=INTERNET_HOST.ip)),
        )
        cheat5 = {"default_metric": "2", "default_code": "R(d)"}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("La route par défaut dans les tables"),
            hash="dcc205f5ea0421ca",
            description=tr("""
- métrique de la route par défaut sur `dfl_r1` : @@{default_metric:[0-9]+}@@
- code de la route `0.0.0.0/0` dans `show ip rip` sur `dfl_r2` : @@{default_code:>R(n)|R(d)|S(r)|C(i)}@@
""")
            + instructor(tr("""
**Solution.** **2** sur `dfl_r1` (1 sur `dfl_r2`, plus 1) ; **R(d)** sur `dfl_r2`.

Évaluation : `default_answers_typed` (1 point : la métrique) ; pour l'enseignant seulement
(réponse choisie dans une liste) : `default_answers` (1 : le code).
""")),
            cheat_answers={"final": cheat5, "solve_part5": cheat5},
        )
        self.add_grade_element(
            title=no_tr("default_routes"), max_grade=3, grade_part=part5,
            grade=3 * int(has_rip_route('dfl_r1', default_route)),
            description=tr("dfl_r1 apprend la route par défaut par RIP"),
        )
        self.add_grade_element(
            title=no_tr("default_pings"), max_grade=6, grade_part=part5,
            grade=6 * int(ping('dfl_h1', INTERNET_HOST.ip)),
            description=tr("dfl_h1 joint internet"),
        )
        self.add_grade_element(
            title=no_tr("default_answers_typed"), max_grade=1, grade_part=part5,
            grade=int(_int(q5.get("default_metric")) == 2),
            description=tr("métrique de la route par défaut"),
        )
        self.add_grade_element(
            title=no_tr("default_answers"), max_grade=1, grade_part=part5,
            grade=int(_norm(q5.get("default_code")) == "r(d)"),
            scope=CHOICE_SCOPE,
            description=tr("code de la route par défaut"),
        )

        # =====================================================================
        # Part 6 — redistribution of a static route (site red)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Redistribution d'une route statique (site red)"))
        hv = getattr(d.ips, HYPERVISOR).ip
        self.question_dummy(
            section=self.section(0),
            title=tr("Redistribution d'une route statique (site red)"),
            hash="a86f35f54bcda17b",
            description=tr("""
Dans le site `red`, RIP tourne entre `red_r2` et `red_r3`. Les machines virtuelles de `red_hv` sont dans
le réseau `vmnet` (`{vmnet}`), accessible uniquement par `red_hv` (`{hv}`), qui ne parle pas RIP :
aucun routeur ne connaît ce réseau.

- Sur `red_r3`, ajoutez **dans FRR** une route statique vers `vmnet` passant par `red_hv` (commande
  `ip route` du mode configuration de `vtysh`, et non la commande Linux `ip route add`).
- Faites annoncer cette route par RIP avec la métrique **{metric}** (section @@ref:redistribution@@).

Vérifiez que `red_r2` apprend la route et que `red_h2` joint la machine virtuelle `vm` (`{vm}`).
""").format(vmnet=d.nets.vmnet, hv=hv, metric=d.static_metric, vm=d.ips.vm.ip)
            + instructor(tr("""
**Solution.** Sur `red_r3` :

```
ip route {vmnet} {hv}
router rip
 redistribute static metric {metric}
```

`show ip rip` sur `red_r3` affiche `S(r) {vmnet}` — avec la métrique 1 dans sa propre table : la
métrique {metric} est celle des **annonces** — et `red_r2` l'apprend avec {metric_plus_1}. Une route
ajoutée avec `ip route add` sous Linux serait une route du noyau (`proto boot`) : `redistribute static`
ne l'annoncerait pas (il faudrait `redistribute kernel`), et l'évaluation ne la compte pas.

Évaluation : `static_route_r3` (2 points : `red_r3` a une route statique de FRR, `proto static` dans
`ip route`, vers `vmnet` par `red_hv`), `static_redistributed` (3 : `red_r2` l'apprend par RIP),
`static_metric` (1 : métrique {metric_plus_1} dans la table RIP de `red_r2`), `static_pings` (2 :
`red_h2` joint `vm`).
""").format(vmnet=d.nets.vmnet, hv=hv, metric=d.static_metric, metric_plus_1=d.static_metric + 1)),
        )
        cheat6 = {"static_code": "S(r)", "default_redistribution_metric": "1"}
        q6 = self.question_form(
            section=self.section(1),
            title=tr("Une route redistribuée"),
            hash="dd9ec5ff18a34228",
            description=tr("""
- code de la route vers `vmnet` dans `show ip rip` sur `red_r3` : @@{static_code:>R(n)|R(s)|S(r)|C(r)}@@
- métrique avec laquelle `red_r3` l'annoncerait si `metric` n'était pas précisé :
  @@{default_redistribution_metric:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.** **S(r)** : une route statique (S) redistribuée (r) ; métrique **1** (*Default
redistribution metric is 1* dans `show ip rip status`, modifiable avec `default-metric`).

Évaluation : `static_answers_typed` (1 point : la métrique par défaut) ; pour l'enseignant
seulement (réponse choisie dans une liste) : `static_answers` (1 : le code).
""")),
            cheat_answers={"final": cheat6, "solve_part6": cheat6},
        )
        vmnet_r3 = kroutes['red_r3'].get(str(d.nets.vmnet)) or {}
        self.add_grade_element(
            title=no_tr("static_route_r3"), max_grade=2, grade_part=part6,
            grade=2 * int(str(hv) in [gw for gw, _dev in vmnet_r3.get('nexthops', [])]
                          and vmnet_r3.get('protocol') == 'static'),
            description=tr("route statique de FRR de red_r3 vers vmnet par red_hv"),
        )
        self.add_grade_element(
            title=no_tr("static_redistributed"), max_grade=3, grade_part=part6,
            grade=3 * int(has_rip_route('red_r2', d.nets.vmnet)),
            description=tr("red_r2 apprend vmnet par RIP"),
        )
        self.add_grade_element(
            title=no_tr("static_metric"), max_grade=1, grade_part=part6,
            grade=int(rip_route_metric(table['red_r2'], d.nets.vmnet, learned=True) == d.static_metric + 1),
            description=tr("métrique demandée pour la route redistribuée"),
        )
        self.add_grade_element(
            title=no_tr("static_pings"), max_grade=2, grade_part=part6,
            grade=2 * int(ping('red_h2', d.ips.vm.ip)),
            description=tr("red_h2 joint vm"),
        )
        self.add_grade_element(
            title=no_tr("static_answers_typed"), max_grade=1, grade_part=part6,
            grade=int(_int(q6.get("default_redistribution_metric")) == 1),
            description=tr("métrique par défaut d'une route redistribuée"),
        )
        self.add_grade_element(
            title=no_tr("static_answers"), max_grade=1, grade_part=part6,
            grade=int(_norm(q6.get("static_code")) == "s(r)"),
            scope=CHOICE_SCOPE,
            description=tr("code d'une route redistribuée"),
        )

        # =====================================================================
        # Part 7 — metrics: the backup link, ECMP (site met)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Métriques et choix des chemins (site met)"))
        offset = d.backup_offset
        self.question_dummy(
            section=self.section(0),
            title=tr("Métriques et choix des chemins (site met)"),
            hash="9faa189b2943d570",
            description=tr("""
Le site `met` est un anneau `met_r1` – `met_r2` – `met_r3` – `met_r4`, où RIP tourne déjà partout. Le
lien `met_l13` relie directement `met_r1` et `met_r3`, mais c'est un lien **lent**, prévu comme
secours. `met_r1` dessert le réseau `met_lan1` de l'hôte `met_h1`, `met_r3` le réseau `met_lan3`.

Depuis `met_r1`, comparez `ping met_r3-eth1` (par le lien `met_l13`) et `ping met_r2` : `met_l13` est
un lien lent. Pourtant `traceroute -n met_r3` depuis `met_h1` montre que le trafic entre `met_lan1` et
`met_lan3` l'emprunte : pourquoi ?

- Sur `met_r1` et sur `met_r3`, ajoutez **{offset}** à la métrique de toutes les routes **annoncées
  sur `met_l13`** (une `offset-list` en sortie, section @@ref:tuning@@). Ne retirez pas `met_l13` de
  RIP : il doit rester disponible comme chemin de secours.
- Les deux chemins de l'anneau, par `met_r2` et par `met_r4`, ont alors la même métrique : sur `met_r1`
  et sur `met_r3`, autorisez RIP à installer les deux.

Vérifiez avec `show ip rip` et `ip route` sur `met_r1` (deux prochains sauts vers `met_lan3`) et avec
`traceroute` de `met_h1` vers `met_r3`. Pour éprouver le secours, coupez sur `met_r1` les interfaces de
`met_l12` et de `met_l14` (`ip link set eth1 down`, `ip link set eth3 down`) : après le *timeout*, le
trafic doit passer par `met_l13`. **Rétablissez-les ensuite** (`ip link set eth1 up`,
`ip link set eth3 up`) : l'évaluation lit l'anneau en état de marche.
""").format(offset=offset)
            + instructor(tr("""
**Solution.** RIP compte les sauts : par `met_l13`, `met_lan3` est à 2 sauts de `met_r1`, contre 3 par
l'anneau. Sur `met_r1` (interface `{r1_if}`) et sur `met_r3` (interface `{r3_if}`) :

```
! met_r1
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r1_if}
 allow-ecmp
!
! met_r3
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r3_if}
 allow-ecmp
```

`met_r3` annonce désormais `met_lan3` sur `met_l13` avec la métrique {announced} : pour `met_r1`, le
chemin direct vaut {backup}, l'anneau 3. `ip route show {lan3}` sur `met_r1` affiche deux `nexthop`,
`{r2_l12}` (`met_r2`) et `{r4_l14}` (`met_r4`). Un décalage en entrée (`in`) aurait le même effet sur
les tables, mais c'est l'annonce qui est demandée et évaluée. Une route déjà apprise par `met_l13` cède
la place à l'anneau en une ou deux périodes, sans rien faire d'autre (mesuré : un prochain saut de
l'anneau 40 s après la commande, les deux 75 s après ; `clear ip rip` n'est pas nécessaire).

Évaluation : `backup_offset_r1` et `backup_offset_r3` (2 points chacun : sur `met_l13`, le routeur
annonce son LAN avec la métrique {announced}), `backup_path_r1` et `backup_path_r3` (2 chacun : la route
vers le LAN d'en face ne passe plus par `met_l13`, qui l'annonce toujours avec une métrique inférieure à
16), `ecmp_r1` et `ecmp_r3` (2 chacun : les deux prochains sauts de l'anneau).
""").format(offset=offset, acl=OFFSET_ACL, r1_if=iface('met_r1', BACKUP_LINK), r3_if=iface('met_r3', BACKUP_LINK),
            announced=1 + offset, backup=2 + offset, lan3=d.nets.met_lan3, r2_l12=addr('met_r2', 'met_l12'),
            r4_l14=addr('met_r4', 'met_l14'))),
        )
        cheat7 = {"metric_ring": "3", "nexthops": "2", "metric_backup": str(2 + offset)}
        q7 = self.question_form(
            section=self.section(1),
            title=tr("Chemins et métriques"),
            hash="5fce4673e7d70824",
            description=tr("""
Après ces réglages, sur `met_r1` :

- métrique de la route vers `met_lan3` : @@{metric_ring:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{nexthops:[0-9]+}@@
- métrique qu'aurait la route vers `met_lan3` si elle passait par `met_l13` : @@{metric_backup:[0-9]+}@@
""")
            + instructor(tr("""
**Solution.** Métrique **3** par l'anneau, avec **2** prochains sauts ; par `met_l13`, la route
vaudrait **{backup}** (1 pour `met_lan3` sur `met_r3`, plus {offset} en sortie de `met_r3`, plus 1 à la
réception par `met_r1`).

Évaluation : `backup_answers` (3 points : 1 par réponse).
""").format(backup=2 + offset, offset=offset)),
            cheat_answers={"final": cheat7, "solve_part7": cheat7},
        )
        # each end of the backup link: its LAN, the far LAN, the two next hops of the ring
        backup_ends = {
            'met_r1': ('met_lan1', 'met_lan3', {str(addr('met_r2', 'met_l12')), str(addr('met_r4', 'met_l14'))}),
            'met_r3': ('met_lan3', 'met_lan1', {str(addr('met_r2', 'met_l23')), str(addr('met_r4', 'met_l34'))}),
        }
        for r, (own_lan, _far_lan, _ring) in backup_ends.items():
            self.add_grade_element(
                title=no_tr(f"backup_offset_{r[-2:]}"), max_grade=2, grade_part=part7,
                grade=2 * int(announces(r, BACKUP_LINK, prefix(own_lan)) == 1 + offset),
                description=tr("pénalité des routes annoncées par {r} sur met_l13").format(r=r),
            )
        for r, (_own_lan, far_lan, ring) in backup_ends.items():
            other = next(o for o in backup_ends if o != r)
            # the backup link must still offer the far LAN: leaving it out of RIP is not the answer
            kept = offers(other, BACKUP_LINK, prefix(far_lan))
            gateways = rip_gateways(r, prefix(far_lan))
            self.add_grade_element(
                title=no_tr(f"backup_path_{r[-2:]}"), max_grade=2, grade_part=part7,
                grade=2 * int(kept and bool(gateways) and gateways <= ring),
                description=tr("{r} joint {lan} par l'anneau, met_l13 restant en secours").format(r=r, lan=far_lan),
            )
            self.add_grade_element(
                title=no_tr(f"ecmp_{r[-2:]}"), max_grade=2, grade_part=part7,
                grade=2 * int(kept and gateways == ring),
                description=tr("{r} répartit le trafic vers {lan} entre met_r2 et met_r4").format(r=r, lan=far_lan),
            )
        self.add_grade_element(
            title=no_tr("backup_answers"), max_grade=3, grade_part=part7,
            grade=(int(_int(q7.get("metric_ring")) == 3) + int(_int(q7.get("nexthops")) == 2)
                   + int(_int(q7.get("metric_backup")) == 2 + offset)),
            description=tr("métriques par l'anneau et par le lien de secours"),
        )

        # =====================================================================
        # Part 8 — security: authentication, the rogue speaker (site sec)
        # =====================================================================
        part8 = self.add_grade_part(no_tr("part8"), tr("Partie 8 — Sécurité (site sec)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Sécurité (site sec)"),
            hash="14c81b86f24a5270",
            description=tr("""
Le site `sec` a deux routeurs, `sec_r1` et `sec_r2`, reliés par le lien `sec_l12`. RIP y tourne déjà
partout, et l'interface `eth0` de `sec_r2`, sur son réseau d'hôtes `sec_lan2`, est passive.

**Authentifier le lien entre les routeurs.** Sur `sec_l12`, authentifiez les annonces RIP en **MD5**
avec un trousseau de clés (de nom quelconque) contenant la clé numéro **{key_id}**, de secret `{secret}`
(section @@ref:security@@). Tant qu'une seule extrémité est configurée, chacun des deux routeurs rejette
les annonces de l'autre. Contrôlez avec `tcpdump -v`, qui affiche l'en-tête d'authentification, et avec
la colonne *BadPackets* de `show ip rip status`.

**Un intrus.** Un réseau qui ne figure pas dans le plan d'adressage est présent dans les tables de
`sec_r1` et de `sec_r2`. Trouvez quelle machine l'annonce, et sur quel réseau (colonne *From* de
`show ip rip`, puis `tcpdump`). Faites ensuite en sorte que les routeurs **ignorent ses annonces**, tout
en continuant à annoncer le réseau où elle se trouve. L'interface passive suffisait-elle ?
""").format(key_id=d.key_id, secret=d.key_secret)
            + instructor(tr("""
**Solution.** Sur `sec_r1` et sur `sec_r2`, le trousseau puis l'interface `eth1` du lien :

```
key chain {chain}
 key {key_id}
  key-string {secret}
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain {chain}
```

Avec `ip rip authentication string {secret}` à la place du trousseau, les annonces portent le
numéro de clé 1 et non {key_id} : un voisin configuré avec le trousseau les rejette, et
l'évaluation ne les compte pas.

L'intrus est `{intruder}`, une machine de `sec_lan2` (cachée sur le schéma) qui annonce `{ghost}` :
`show ip rip` sur `sec_r2` donne `R(n) {ghost}` *From* `{intruder}`, et `tcpdump -ni eth0 udp port 520`
sur `sec_r2` montre ses annonces. L'interface `eth0` de `sec_r2` est passive, mais elle écoute toujours.
Sur `sec_r2` :

```
interface eth0
 ip rip receive version none
```

puis `clear ip rip` sur les deux routeurs (ou attendre le *timeout*). Autres solutions acceptées : ne
plus activer RIP sur `eth0` (`no network {lan2}`) et annoncer le LAN avec `redistribute connected` ; un
filtre en entrée (`distribute-list prefix … in eth0`) ; l'authentification sur `eth0`.

Évaluation : `auth_l12` (8 points : 4 par extrémité dont les annonces entendues sur le lien portent une
empreinte MD5 valide pour la clé {key_id}), `rogue_ignored` (7 : `sec_r2` refuse ce qu'il reçoit sur `eth0`
(RIP retiré de l'interface, `receive version none`, authentification ou filtre en entrée), `{ghost}`
n'est plus dans la table de routage des deux routeurs et `sec_r1` apprend toujours `sec_lan2` par RIP ;
l'absence seule ne suffit pas : juste après le démarrage, `sec_r2` n'a pas encore entendu l'intrus).
""").format(chain=KEY_CHAIN, key_id=d.key_id, secret=d.key_secret, intruder=d.ips.intruder.ip,
            ghost=d.nets.ghost, lan2=d.nets.sec_lan2)),
        )
        cheat8 = {"rogue_address": str(d.ips.intruder.ip), "rogue_prefix": str(d.nets.ghost), "passive_protects": "non"}
        q8 = self.question_form(
            section=self.section(1),
            title=tr("L'intrus"),
            hash="1689d4cbcd245441",
            description=tr("""
- adresse IP de la machine qui annonce le réseau inconnu : @@{rogue_address:[0-9.]+}@@
- préfixe qu'elle annonce (adresse/longueur) : @@{rogue_prefix:[0-9./]+}@@
- une interface passive protège-t-elle de ces annonces ? @@{passive_protects:>oui|non}@@
""")
            + instructor(tr("""
**Solution.** `{intruder}` ; `{ghost}` ; **non**.

Évaluation : `rogue_answers_typed` (2 points : 1 pour l'adresse, 1 pour le préfixe) ; pour
l'enseignant seulement (réponse choisie dans une liste) : `rogue_answers` (1 : les interfaces
passives).
""").format(intruder=d.ips.intruder.ip, ghost=d.nets.ghost)),
            cheat_answers={"final": cheat8, "solve_part8": cheat8},
        )
        self.add_grade_element(
            title=no_tr(f"auth_{code_of(AUTH_LINK)}"), max_grade=8, grade_part=part8,
            grade=4 * sum(int(md5_authenticated(probe, PROBE_IFACES[AUTH_LINK], addr(r, AUTH_LINK), window[r],
                                                key_id=d.key_id)) for r in LINKS[AUTH_LINK]),
            description=tr("annonces authentifiées en MD5 sur {link}").format(link=AUTH_LINK),
        )
        # an absence only counts on routers that answered, and while the LAN of the intruder is still announced
        ghost_free = all(kroutes[r] and str(d.nets.ghost) not in kroutes[r] for r in routers_of('sec'))
        lan_announced = has_rip_route('sec_r1', prefix(ROGUE_LAN))
        # the absence alone is no proof: evaluated right after the start (2 s, seen live on 2026-12-06),
        # sec_r2 had not heard the intruder yet; it must refuse what arrives on the LAN of the intruder
        rogue_router = NETWORKS[ROGUE_LAN][0]
        refused = refuses_updates(status[rogue_router], running[rogue_router], iface(rogue_router, ROGUE_LAN))
        self.add_grade_element(
            title=no_tr("rogue_ignored"), max_grade=7, grade_part=part8,
            grade=7 * int(refused and ghost_free and lan_announced),
            description=tr("sec_r2 refuse les annonces reçues sur sec_lan2, et le réseau annoncé par l'intrus n'est plus dans les tables"),
        )
        self.add_grade_element(
            title=no_tr("rogue_answers_typed"), max_grade=2, grade_part=part8,
            grade=(int(_same_ip(q8.get("rogue_address"), d.ips.intruder.ip))
                   + int(_same_network(q8.get("rogue_prefix"), d.nets.ghost))),
            description=tr("adresse de l'intrus, préfixe annoncé"),
        )
        self.add_grade_element(
            title=no_tr("rogue_answers"), max_grade=1, grade_part=part8,
            grade=int(_norm(q8.get("passive_protects")) == "non"),
            scope=CHOICE_SCOPE,
            description=tr("limite des interfaces passives"),
        )

        # =====================================================================
        # Part 9 — RIPng (bonus, site ng)
        # =====================================================================
        part9 = self.add_grade_part(no_tr("part9"), tr("Partie 9 — RIPng (bonus, site ng)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("RIPng (bonus, site ng)"),
            hash="20c337f6bf82f58a",
            description=tr("""
Le site `ng` n'a que des adresses IPv6 (voir le plan d'adressage) : `ng_r1` dessert le réseau `ng_lan1`
de l'hôte `ng_h1`, `ng_r2` le réseau `ng_lan2`. Aucune route n'y est échangée : depuis `ng_h1`,
`ping ng_r2` (`{r2}`) échoue.

Activez **RIPng** sur les deux routeurs, sur toutes leurs interfaces (section @@ref:ripng@@). Vérifiez
avec `show ipv6 ripng`, `ip -6 route` et `ping ng_r2` depuis `ng_h1`.
""").format(r2=getattr(d.ips6, addr_attr('ng_r2', 'ng_lan2')).ip)
            + instructor(tr("""
**Solution.** Sur `ng_r1` et sur `ng_r2` :

```
router ripng
 network eth0
 network eth1
```

`ip -6 route` montre le préfixe du LAN d'en face avec `proto ripng` et un prochain saut lien-local
(`via fe80::… dev eth1`).

Évaluation (points de bonus) : `ripng_routes` (4 : 2 par routeur qui apprend par RIPng le LAN de
l'autre), `ripng_pings` (2 : `ng_h1` joint `ng_r2` en IPv6).
""")),
        )

        def has_ripng_route(r: str, net: str) -> bool:
            return any(route.get('dst') == str(getattr(d.nets6, net)) and is_ripng_protocol(route.get('protocol'))
                       for route in k6routes[r])

        self.add_grade_element(
            title=no_tr("ripng_routes"), max_grade=4, grade_part=part9, bonus=True,
            grade=2 * sum(int(all(has_ripng_route(r, net) for net in NETWORKS
                                  if site_of(net) == IPV6_SITE and code_of(net).startswith('lan')
                                  and net not in ROUTER_IFACES[r]))
                          for r in ng_routers),
            description=tr("chaque routeur du site ng apprend par RIPng le LAN de l'autre"),
        )
        self.add_grade_element(
            title=no_tr("ripng_pings"), max_grade=2, grade_part=part9, bonus=True,
            grade=2 * int(ping('ng_h1', getattr(d.ips6, addr_attr('ng_r2', 'ng_lan2')).ip)),
            description=tr("ng_h1 joint ng_r2 en IPv6"),
        )


# English translations of every tr() text (the course, the questions, the grade elements, the instructor texts)
_TRANSLATIONS = {'en': {
    "RIP : routage dynamique": "RIP: dynamic routing",
    """
**Sommaire**
""": """
**Contents**
""",
    "Le routage à vecteur de distance": "Distance-vector routing",
    """
**RIP** (*Routing Information Protocol* ; RFC 1058 pour la version 1, RFC 2453 pour la version 2)
est le plus ancien des protocoles de routage **dynamique** encore en usage. C'est un protocole
**intérieur** (IGP), fait pour un petit domaine administré par une seule équipe, et un protocole à
**vecteur de distance** :

- un routeur ne connaît pas la carte du réseau : il sait seulement, pour chaque destination, **à
  quelle distance** elle se trouve et **par quel voisin** l'atteindre ;
- périodiquement, chaque routeur envoie à ses voisins directs la liste de ses destinations avec
  leur distance : son *vecteur de distances* ;
- à la réception, le routeur **ajoute 1** à chaque distance annoncée (le saut pour atteindre le
  voisin) et garde, pour chaque destination, l'annonce la plus courte ; le voisin qui l'a faite
  devient le **prochain saut** ;
- de proche en proche, tous les routeurs apprennent toutes les destinations : c'est l'algorithme
  de **Bellman-Ford** réparti.

Un protocole à **état de liens** comme OSPF procède autrement : chaque routeur reçoit la
description de tous les liens et calcule lui-même les plus courts chemins. RIP est plus simple
(presque rien à configurer, peu de calcul) mais il converge lentement et ne passe pas à l'échelle.

### @@sec:metric@@ La métrique : le nombre de sauts

La distance de RIP est un **nombre de sauts** (*hop count*) : un réseau directement connecté est
annoncé avec la métrique **1**, et chaque routeur traversé ajoute 1. La métrique ne tient compte
ni du débit ni du délai des liens : un chemin de deux sauts par un lien lent est préféré à un
chemin de trois sauts par des liens rapides.

La valeur **16** signifie « **infini** » : la destination est inaccessible. Un chemin compte donc
au plus 15 sauts, ce qui limite la taille d'un domaine RIP. Cette limite, très basse, est voulue :
elle borne la durée des boucles (section @@ref:loops@@).

Entre deux routes de même métrique vers une destination, RIP garde la première apprise ; il peut
aussi les installer toutes les deux (section @@ref:tuning@@).
""": """
**RIP** (*Routing Information Protocol*; RFC 1058 for version 1, RFC 2453 for version 2) is the
oldest **dynamic** routing protocol still in use. It is an **interior** protocol (IGP), designed
for a small domain run by a single team, and a **distance-vector** protocol:

- a router does not know the map of the network: for each destination, it only knows **how far**
  away it is and **through which neighbour** to reach it;
- periodically, each router sends its direct neighbours the list of its destinations with their
  distance: its *distance vector*;
- on receipt, the router **adds 1** to each announced distance (the hop to reach the neighbour)
  and keeps, for each destination, the shortest announcement; the neighbour that made it becomes
  the **next hop**;
- step by step, every router learns every destination: this is the distributed **Bellman-Ford**
  algorithm.

A **link-state** protocol such as OSPF works differently: each router receives the description of
every link and computes the shortest paths itself. RIP is simpler (almost nothing to configure,
little computation) but it converges slowly and does not scale.

### @@sec:metric@@ The metric: the hop count

RIP's distance is a **hop count**: a directly connected network is announced with metric **1**,
and each router crossed adds 1. The metric takes neither the bandwidth nor the delay of the links
into account: a two-hop path over a slow link is preferred to a three-hop path over fast links.

The value **16** means "**infinity**": the destination is unreachable. A path therefore has at
most 15 hops, which limits the size of a RIP domain. This very low limit is deliberate: it bounds
the duration of loops (section @@ref:loops@@).

Between two routes of equal metric to a destination, RIP keeps the first one learned; it can also
install both (section @@ref:tuning@@).
""",
    "Les messages RIP": "RIP messages",
    """
RIP est transporté par **UDP**, port **520** (source et destination). Il n'a que deux messages :

- la **requête** (*request*, commande 1) : « envoie-moi ta table » ; un routeur en émet une au
  démarrage de RIP sur une interface, pour ne pas attendre la prochaine annonce de ses voisins, et
  de nouveau quand les drapeaux de l'interface changent. Lancer `tcpdump` sur une interface d'un
  routeur la passe en mode promiscuité : la capture commence donc par une requête du routeur, puis la
  réponse de son voisin, adressée au routeur lui-même et non à 224.0.0.9 (`tcpdump -p` n'active pas
  ce mode) ;
- la **réponse** (*response*, commande 2) : une liste de routes. C'est la réponse à une requête,
  mais aussi l'**annonce périodique** que chaque routeur envoie spontanément, et la **mise à jour
  déclenchée** (*triggered update*) envoyée dès qu'une route change, sans attendre la période
  (elle ne contient alors que les routes modifiées).

Un message contient au plus 25 routes ; une table plus longue est envoyée en plusieurs messages.
Chaque route occupe 20 octets :

| champ | taille | rôle |
|-------|--------|------|
| famille d'adresses | 2 octets | 2 pour IPv4 |
| étiquette (route tag) | 2 octets | marque libre, RIPv2 seulement |
| adresse | 4 octets | le réseau annoncé |
| masque | 4 octets | RIPv2 seulement |
| prochain saut | 4 octets | RIPv2 seulement ; 0.0.0.0 : l'émetteur lui-même |
| métrique | 4 octets | 1 à 16 |

### @@sec:versions@@ RIPv1 et RIPv2

| | RIPv1 | RIPv2 |
|---|-------|-------|
| destination des annonces | diffusion sur le réseau du lien (192.0.2.255 pour 192.0.2.0/24) | multidiffusion 224.0.0.9 |
| masque dans les annonces | non : routage par classes A, B, C | oui : sous-réseaux de taille quelconque |
| authentification | non | oui (mot de passe en clair ou MD5) |

RIPv1 ne transporte pas de masque : il ne sait pas annoncer `10.0.2.0/24` et `10.0.12.0/30` dans
le même domaine. On utilise donc toujours **RIPv2** ; ses annonces, envoyées à l'adresse de
groupe **224.0.0.9** avec un TTL de 1, ne dérangent que les routeurs RIP du lien et ne sont jamais
routées.

Pour observer les messages : `tcpdump -ni eth1 -v udp port 520`. Avec `-v`, `tcpdump` affiche le
type du message et, pour chaque route, le préfixe, la métrique et le prochain saut.
""": """
RIP is carried over **UDP**, port **520** (source and destination). It has only two messages:

- the **request** (command 1): "send me your table"; a router sends one when RIP starts on an
  interface, so as not to wait for the next update of its neighbours, and again when the flags of the
  interface change. Starting `tcpdump` on an interface of a router puts it in promiscuous mode: the
  capture therefore begins with a request from the router, then the answer of its neighbour, sent to
  the router itself and not to 224.0.0.9 (`tcpdump -p` does not turn that mode on);
- the **response** (command 2): a list of routes. It is the answer to a request, but also the
  **periodic update** that each router sends spontaneously, and the **triggered update** sent as
  soon as a route changes, without waiting for the period (it then contains only the changed
  routes).

A message contains at most 25 routes; a longer table is sent in several messages. Each route
takes 20 bytes:

| field | size | role |
|-------|--------|------|
| address family | 2 bytes | 2 for IPv4 |
| route tag | 2 bytes | free marker, RIPv2 only |
| address | 4 bytes | the announced network |
| mask | 4 bytes | RIPv2 only |
| next hop | 4 bytes | RIPv2 only; 0.0.0.0: the sender itself |
| metric | 4 bytes | 1 to 16 |

### @@sec:versions@@ RIPv1 and RIPv2

| | RIPv1 | RIPv2 |
|---|-------|-------|
| destination of the updates | broadcast on the network of the link (192.0.2.255 for 192.0.2.0/24) | multicast 224.0.0.9 |
| mask in the updates | no: classful routing (classes A, B, C) | yes: subnets of any size |
| authentication | no | yes (clear-text password or MD5) |

RIPv1 carries no mask: it cannot announce `10.0.2.0/24` and `10.0.12.0/30` in the same domain.
**RIPv2** is therefore always used; its updates, sent to the group address **224.0.0.9** with a
TTL of 1, only disturb the RIP routers of the link and are never routed.

To watch the messages: `tcpdump -ni eth1 -v udp port 520`. With `-v`, `tcpdump` shows the type of
the message and, for each route, the prefix, the metric and the next hop.
""",
    "Les temporisateurs": "Timers",
    """
Trois durées règlent la vie d'une route apprise par RIP :

| temporisateur | valeur par défaut | rôle |
|---------------|-------------------|------|
| update | 30 s | période des annonces ; chaque routeur la fait varier un peu pour que les routeurs ne se synchronisent pas |
| timeout | 180 s | durée de validité d'une route : il est réarmé à chaque annonce qui la confirme |
| garbage | 120 s | durée pendant laquelle une route devenue invalide est encore annoncée, avec la métrique 16, avant d'être oubliée |

Une route qui n'est plus confirmée pendant le *timeout* (six annonces manquées) devient
**invalide** : elle quitte la table de routage et sa métrique passe à 16. Le routeur continue à
l'annoncer ainsi pendant le *garbage*, pour que ses voisins apprennent sa disparition, puis il
l'efface.

Deux pannes se comportent donc très différemment :

- une interface qui **tombe** sur le routeur lui-même (câble débranché, `ip link set … down`) est
  vue tout de suite : ses routes sont invalidées et une mise à jour déclenchée part aussitôt ;
- une panne **silencieuse** — le voisin s'arrête, ou le lien est coupé plus loin alors que
  l'interface reste active — n'est détectée que par l'absence d'annonces, au bout du *timeout* :
  trois minutes avec les valeurs par défaut, comptées depuis la dernière annonce reçue. Un autre
  chemin n'est adopté qu'à l'annonce suivante du voisin qui le propose : la coupure dure donc jusqu'à
  une période de plus.

Des temporisateurs plus courts accélèrent la détection au prix d'annonces plus fréquentes. Ils
doivent être **identiques sur tous les routeurs** du domaine : un routeur dont le *timeout* est
plus court que la période de ses voisins perd ses routes entre deux annonces.

Avec FRR, les trois durées se règlent ensemble, en secondes, sous `router rip` :
`timers basic <update> <timeout> <garbage>` (par exemple `timers basic 10 60 40`).
`show ip rip status` affiche les valeurs en vigueur (*Sending updates every …*, *Timeout after …*,
*garbage collect after …*).
""": """
Three durations govern the life of a route learned through RIP:

| timer | default value | role |
|---------------|-------------------|------|
| update | 30 s | period of the updates; each router varies it a little so that the routers do not synchronise |
| timeout | 180 s | how long a route stays valid: it is restarted by every update that confirms the route |
| garbage | 120 s | how long a route that has become invalid is still announced, with metric 16, before being forgotten |

A route that is no longer confirmed during the *timeout* (six missed updates) becomes
**invalid**: it leaves the routing table and its metric goes to 16. The router keeps announcing it
that way during the *garbage* time, so that its neighbours learn that it is gone, then deletes
it.

Two failures therefore behave very differently:

- an interface that **goes down** on the router itself (cable unplugged, `ip link set … down`) is
  seen at once: its routes are invalidated and a triggered update leaves immediately;
- a **silent** failure — the neighbour stops, or the link is cut further away while the
  interface stays up — is only detected through the absence of updates, at the end of the
  *timeout*: three minutes with the default values, counted from the last update received. Another
  path is only adopted at the next update of the neighbour that offers it: the outage therefore lasts
  up to one period more.

Shorter timers speed up detection at the cost of more frequent updates. They must be **identical
on every router** of the domain: a router whose *timeout* is shorter than the period of its
neighbours loses its routes between two updates.

With FRR, the three durations are set together, in seconds, under `router rip`:
`timers basic <update> <timeout> <garbage>` (for example `timers basic 10 60 40`).
`show ip rip status` shows the values in force (*Sending updates every …*, *Timeout after …*,
*garbage collect after …*).
""",
    "Boucles et comptage à l'infini": "Loops and counting to infinity",
    """
Un routeur à vecteur de distance croit ce que ses voisins lui disent, sans savoir par où passent
leurs routes. Après une panne, cela peut créer une **boucle**. Soit trois routeurs en ligne,
A — B — C, et un réseau N derrière C : C annonce N avec la métrique 1, B l'apprend avec 2, A avec 3.

1. Le lien B — C tombe : B invalide sa route vers N.
2. Mais A annonce toujours « N, métrique 3 » — une route qui passait par B. Si cette annonce
   arrive à B avant que B ait prévenu A, B croit avoir trouvé un autre chemin : il installe « N
   par A, métrique 4 ».
3. B annonce N avec 4 : A, dont le prochain saut est B, passe à 5 ; puis B passe à 6, etc.

Pendant ce temps, les paquets destinés à N rebondissent entre A et B jusqu'à l'expiration de leur
TTL. Les métriques montent d'une unité par échange : c'est le **comptage à l'infini**, qui ne
s'arrête que lorsque la métrique atteint 16. D'où l'intérêt d'un « infini » aussi petit.

RIP combine plusieurs remèdes :

- l'**horizon partagé** (*split horizon*) : un routeur n'annonce jamais une route sur l'interface
  par laquelle il l'a apprise. A n'annonce pas N à B : la boucle à deux routeurs ne peut pas se
  former. C'est le comportement par défaut ;
- l'**empoisonnement inverse** (*poisoned reverse*) : au lieu de se taire, le routeur annonce ces
  routes sur l'interface d'où elles viennent avec la métrique **16**. Le voisin est sûr de ne pas
  les utiliser, sans attendre un *timeout* ; les annonces sont plus longues ;
- l'**empoisonnement de route** (*route poisoning*) : une route perdue est annoncée avec la
  métrique 16 au lieu de simplement disparaître des annonces ;
- les **mises à jour déclenchées**, qui propagent une mauvaise nouvelle sans attendre la période.

Aucun de ces mécanismes n'empêche une boucle entre **trois routeurs ou plus** (A apprend la route
de B, qui la tient de C, qui la tient de A) : le comptage à l'infini y reste possible, et c'est
la limite à 16 qui y met fin.
""": """
A distance-vector router believes what its neighbours tell it, without knowing which way their
routes go. After a failure, this can create a **loop**. Take three routers in a line,
A — B — C, and a network N behind C: C announces N with metric 1, B learns it with 2, A with 3.

1. The B — C link goes down: B invalidates its route to N.
2. But A still announces "N, metric 3" — a route that went through B. If this update reaches B
   before B has warned A, B believes it has found another path: it installs "N via A,
   metric 4".
3. B announces N with 4: A, whose next hop is B, goes to 5; then B goes to 6, and so on.

Meanwhile, the packets for N bounce between A and B until their TTL expires. The metrics rise by
one at each exchange: this is **counting to infinity**, which only stops when the metric reaches
16. Hence the point of such a small "infinity".

RIP combines several remedies:

- **split horizon**: a router never announces a route on the interface through which it learned
  it. A does not announce N to B: the two-router loop cannot form. This is the default
  behaviour;
- **poisoned reverse**: instead of keeping quiet, the router announces these routes on the
  interface they came from with metric **16**. The neighbour is sure not to use them, without
  waiting for a *timeout*; the updates are longer;
- **route poisoning**: a lost route is announced with metric 16 instead of simply disappearing
  from the updates;
- **triggered updates**, which spread bad news without waiting for the period.

None of these mechanisms prevents a loop between **three or more routers** (A learns the route
from B, which has it from C, which has it from A): counting to infinity remains possible there,
and it is the limit of 16 that ends it.
""",
    "RIP avec FRR": "RIP with FRR",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec le
noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ripd` (RIP) et `ripngd` (RIPng). Les démons lancés sont choisis dans
`/etc/frr/daemons` (`systemctl status frr`). On les configure avec le shell **`vtysh`**, dont la
syntaxe est proche de celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router rip                        #   processus RIP (prompt : routeur(config-router)#)
  version 2                        #   n'émet et n'accepte que RIPv2
  network 192.0.2.0/24             #   active RIP sur les interfaces dont l'adresse est dans ce préfixe
  network eth1                     #   ... ou sur une interface désignée par son nom
  exit
 interface eth1                    #   réglages RIP d'une interface (prompt : routeur(config-if)#)
  ip rip split-horizon poisoned-reverse
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

La commande **`network`** fait deux choses à la fois : RIP **parle** sur les interfaces
concernées (il y envoie ses annonces et y écoute celles des voisins) et il **annonce le réseau**
de ces interfaces. On supprime une ligne de configuration en la préfixant par `no`
(`no network eth1`). Une commande peut aussi être passée depuis le shell Linux :
`vtysh -c "show ip rip"`.

Les commandes de ce TP, sous leur forme générale (`<…>` : une valeur à choisir, `[…]` : facultatif,
`a|b` : l'un ou l'autre ; `<interface>` est un nom comme `eth1`) :

```
router rip
 version <1|2>
 network <préfixe>|<interface>
 passive-interface <interface>
 default-information originate
 redistribute static|connected|kernel [metric <métrique>]
 offset-list <liste d'accès> in|out <décalage> [<interface>]
 allow-ecmp
 distribute-list prefix <liste de préfixes> in|out [<interface>]
 timers basic <update> <timeout> <garbage>
interface <interface>
 ip rip split-horizon [poisoned-reverse]
 ip rip receive version 1|2|none
 ip rip authentication mode md5|text
 ip rip authentication key-chain <trousseau>
key chain <trousseau>
 key <numéro>
  key-string <secret>
access-list <nom> permit|deny <préfixe>|any
ip prefix-list <nom> permit|deny <préfixe> [le <longueur>]
ip route <préfixe> <prochain saut>
router ripng
 network <préfixe IPv6>|<interface>
```

Les sections qui suivent en donnent des exemples.

Commandes d'observation :

```
show ip rip                        # la table de RIP : routes, prochain saut, métrique, source, durée restante
show ip rip status                 # temporisateurs, interfaces, réseaux, voisins entendus
show ip route                      # table de routage complète (vue de zebra)
show ip route rip                  # ... limitée aux routes RIP
clear ip rip                       # oublie les routes apprises (mode privilégié)
```

Dans `show ip rip`, chaque ligne commence par un code : `R(n)` une route apprise d'un voisin
(colonne *From* ; la colonne *Time* décompte le *timeout*), `C(i)` le réseau d'une interface où
RIP est activé, `C(r)`, `S(r)` ou `K(r)` une route **redistribuée** (connectée, statique, du
noyau), `R(d)` la route par défaut que le routeur engendre lui-même.

Dans `show ip route`, une route RIP s'écrit `R>* 10.0.2.0/24 [120/2] via …` : **120** est la
**distance administrative** de RIP (la confiance accordée au protocole : 0 pour un réseau
connecté, 1 pour une route statique, 110 pour OSPF ; à destination égale, la plus petite gagne)
et **2** la métrique. Dans la table du noyau (`ip route`), ces routes portent `proto rip` ; la
valeur `metric 20` qu'on y lit est une priorité fixée par FRR, **pas** le nombre de sauts.

### @@sec:passive@@ Interfaces passives

Sur un réseau où il n'y a que des hôtes, les annonces RIP sont inutiles : personne ne les lit,
et elles renseignent quiconque écoute sur la topologie du site. Une interface **passive**
n'émet plus aucune annonce, mais son réseau reste annoncé sur les autres interfaces :

```
router rip
 passive-interface eth0
```

Attention : une interface passive **écoute encore** (section @@ref:security@@).

### @@sec:redistribution@@ Route par défaut et redistribution

RIP n'annonce spontanément que les réseaux des interfaces désignées par `network`. Pour le reste :

```
router rip
 default-information originate     # annonce la route par défaut 0.0.0.0/0 (routeur de sortie)
 redistribute static metric 3      # annonce les routes statiques de FRR, avec la métrique 3
 redistribute connected            # annonce tous les réseaux connectés, même sans `network`
```

**Redistribuer**, c'est injecter dans RIP des routes venues d'une autre source : routes statiques
(`ip route 198.51.100.0/24 192.0.2.7` en mode configuration : c'est une route de FRR, différente
d'une route ajoutée avec la commande Linux `ip route add`), réseaux connectés, autre protocole.
La métrique d'origine n'ayant pas de sens pour RIP, on la fixe avec `metric` ; à défaut, c'est 1.

### @@sec:tuning@@ Agir sur les métriques

Le nombre de sauts ignore la qualité des liens. Pour écarter un lien lent sans le retirer de RIP
— il doit rester un chemin de **secours** —, on alourdit ce qui y est annoncé avec une
**`offset-list`** :

```
access-list SLOW permit any        # les routes concernées : toutes
router rip
 offset-list SLOW out 4 eth2       # ajoute 4 à la métrique des routes annoncées par eth2
```

Avec `in`, le décalage s'applique aux routes reçues par l'interface. Le lien n'est plus choisi
que si les autres chemins disparaissent.

Quand deux chemins ont la **même métrique**, `allow-ecmp` (sous `router rip`) les installe tous
les deux : le trafic est réparti entre les prochains sauts (*Equal Cost Multi-Path*).
""": """
**FRRouting** (FRR) is a suite of routing daemons for Linux: `zebra` (the interface with the
kernel: it installs the chosen routes there), `staticd` (static routes) and one daemon per
protocol, here `ripd` (RIP) and `ripngd` (RIPng). The daemons started are chosen in
`/etc/frr/daemons` (`systemctl status frr`). They are configured with the **`vtysh`** shell, whose
syntax is close to that of Cisco equipment:

```
vtysh                              # opens the shell (prompt: router#)
show running-config                # current configuration
configure terminal                 # enters configuration mode (prompt: router(config)#)
 router rip                        #   RIP process (prompt: router(config-router)#)
  version 2                        #   sends and accepts RIPv2 only
  network 192.0.2.0/24             #   enables RIP on the interfaces whose address is in this prefix
  network eth1                     #   ... or on an interface given by its name
  exit
 interface eth1                    #   RIP settings of an interface (prompt: router(config-if)#)
  ip rip split-horizon poisoned-reverse
  exit
 end                               # back to privileged mode
write                              # saves to /etc/frr/frr.conf
```

The **`network`** command does two things at once: RIP **speaks** on the matching interfaces (it
sends its updates there and listens to those of the neighbours) and it **announces the network**
of these interfaces. A configuration line is removed by prefixing it with `no`
(`no network eth1`). A command can also be given from the Linux shell:
`vtysh -c "show ip rip"`.

The commands of this lab, in their general form (`<…>`: a value to choose, `[…]`: optional, `a|b`:
one or the other; `<interface>` is a name such as `eth1`):

```
router rip
 version <1|2>
 network <prefix>|<interface>
 passive-interface <interface>
 default-information originate
 redistribute static|connected|kernel [metric <metric>]
 offset-list <access list> in|out <offset> [<interface>]
 allow-ecmp
 distribute-list prefix <prefix list> in|out [<interface>]
 timers basic <update> <timeout> <garbage>
interface <interface>
 ip rip split-horizon [poisoned-reverse]
 ip rip receive version 1|2|none
 ip rip authentication mode md5|text
 ip rip authentication key-chain <key chain>
key chain <key chain>
 key <number>
  key-string <secret>
access-list <name> permit|deny <prefix>|any
ip prefix-list <name> permit|deny <prefix> [le <length>]
ip route <prefix> <next hop>
router ripng
 network <IPv6 prefix>|<interface>
```

The sections that follow give examples of them.

Observation commands:

```
show ip rip                        # the RIP table: routes, next hop, metric, source, time left
show ip rip status                 # timers, interfaces, networks, neighbours heard
show ip route                      # full routing table (as zebra sees it)
show ip route rip                  # ... limited to the RIP routes
clear ip rip                       # forgets the learned routes (privileged mode)
```

In `show ip rip`, each line starts with a code: `R(n)` a route learned from a neighbour
(column *From*; the column *Time* counts down the *timeout*), `C(i)` the network of an interface
where RIP is enabled, `C(r)`, `S(r)` or `K(r)` a **redistributed** route (connected, static,
kernel), `R(d)` the default route that the router generates itself.

In `show ip route`, a RIP route reads `R>* 10.0.2.0/24 [120/2] via …`: **120** is RIP's
**administrative distance** (the trust given to the protocol: 0 for a connected network, 1 for a
static route, 110 for OSPF; for the same destination, the smallest wins) and **2** the metric. In
the kernel table (`ip route`), these routes carry `proto rip`; the value `metric 20` seen there is
a priority set by FRR, **not** the hop count.

### @@sec:passive@@ Passive interfaces

On a network with hosts only, RIP updates are useless: nobody reads them, and they tell anyone
listening about the topology of the site. A **passive** interface no longer sends any update, but
its network is still announced on the other interfaces:

```
router rip
 passive-interface eth0
```

Beware: a passive interface **still listens** (section @@ref:security@@).

### @@sec:redistribution@@ Default route and redistribution

RIP spontaneously announces only the networks of the interfaces selected by `network`. For the
rest:

```
router rip
 default-information originate     # announces the default route 0.0.0.0/0 (exit router)
 redistribute static metric 3      # announces FRR's static routes, with metric 3
 redistribute connected            # announces every connected network, even without `network`
```

**Redistributing** means injecting into RIP routes that come from another source: static routes
(`ip route 198.51.100.0/24 192.0.2.7` in configuration mode: this is an FRR route, different from
a route added with the Linux command `ip route add`), connected networks, another protocol.
Since the original metric means nothing to RIP, it is set with `metric`; otherwise it is 1.

### @@sec:tuning@@ Acting on the metrics

The hop count ignores the quality of the links. To set a slow link aside without removing it from
RIP — it must remain a **backup** path —, what is announced on it is made heavier with an
**`offset-list`**:

```
access-list SLOW permit any        # the routes concerned: all of them
router rip
 offset-list SLOW out 4 eth2       # adds 4 to the metric of the routes announced through eth2
```

With `in`, the offset applies to the routes received through the interface. The link is then
chosen only if the other paths disappear.

When two paths have the **same metric**, `allow-ecmp` (under `router rip`) installs both: the
traffic is shared between the next hops (*Equal Cost Multi-Path*).
""",
    "Sécurité": "Security",
    """
Par défaut, un routeur RIP **croit n'importe quelle annonce** venant d'une machine d'un réseau
où RIP est activé : aucun voisin n'est déclaré, rien n'est vérifié. Un poste mal configuré — ou
malveillant — qui émet des annonces RIP peut donc injecter des routes dans tout le domaine :
détourner un préfixe vers lui, ou attirer tout le trafic sortant en annonçant une route par
défaut.

Une interface **passive ne protège pas** : elle n'émet plus, mais elle reçoit et accepte
toujours. Sur un réseau d'hôtes, où aucun routeur n'est attendu, on choisit donc l'une de ces
parades :

- ne pas activer RIP sur l'interface (pas de `network` pour elle) et annoncer son réseau avec
  `redistribute connected` ;
- garder `network` mais refuser ce qui arrive : `ip rip receive version none` sous l'interface ;
- filtrer les routes reçues : `distribute-list prefix NOM in eth0` sous `router rip`.

Entre routeurs, où il faut bien s'écouter, on **authentifie** les annonces (RIPv2 seulement).
Le mode `text` place un mot de passe en clair dans chaque message : il protège d'une erreur, pas
d'un attaquant qui écoute le lien. Le mode **MD5** n'envoie pas le secret mais une empreinte du
message calculée avec lui ; le message porte aussi le **numéro de la clé** utilisée, ce qui
permet d'en changer sans coupure. Les clés sont rangées dans un **trousseau** (*key chain*) :

```
key chain SITE                     # mode configuration
 key 5                             #   numéro de la clé : il doit être le même aux deux bouts
  key-string monSecret
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain SITE
```

Les deux extrémités d'un lien doivent avoir le même mode, le même numéro de clé et le même
secret ; sinon chacun rejette les annonces de l'autre, et les routes expirent au bout du
*timeout*. `show ip rip status` compte les paquets refusés de chaque source (*BadPackets*).
""": """
By default, a RIP router **believes any update** coming from a machine of a network where RIP is
enabled: no neighbour is declared, nothing is checked. A misconfigured — or malicious — host that
sends RIP updates can therefore inject routes into the whole domain: divert a prefix to itself,
or attract all the outgoing traffic by announcing a default route.

A **passive interface does not protect**: it no longer sends, but it still receives and accepts.
On a network of hosts, where no router is expected, one of these countermeasures is therefore
chosen:

- do not enable RIP on the interface (no `network` for it) and announce its network with
  `redistribute connected`;
- keep `network` but refuse what arrives: `ip rip receive version none` under the interface;
- filter the received routes: `distribute-list prefix NAME in eth0` under `router rip`.

Between routers, which do have to listen to each other, the updates are **authenticated** (RIPv2
only). The `text` mode puts a clear-text password in each message: it protects against a mistake,
not against an attacker listening on the link. The **MD5** mode does not send the secret but a
digest of the message computed with it; the message also carries the **number of the key** used,
which makes it possible to change keys without interruption. The keys are kept in a **key
chain**:

```
key chain SITE                     # configuration mode
 key 5                             #   number of the key: it must be the same at both ends
  key-string mySecret
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain SITE
```

Both ends of a link must have the same mode, the same key number and the same secret; otherwise
each rejects the updates of the other, and the routes expire at the end of the *timeout*.
`show ip rip status` counts the refused packets of each source (*BadPackets*).
""",
    "RIPng : RIP pour IPv6": "RIPng: RIP for IPv6",
    """
**RIPng** (RFC 2080) est l'adaptation de RIP à IPv6. Le principe, la métrique, les
temporisateurs et les remèdes aux boucles sont les mêmes ; ce qui change :

| | RIPv2 | RIPng |
|---|-------|-------|
| transport | UDP 520 | UDP 521 |
| destination des annonces | 224.0.0.9 | ff02::9 |
| adresse source et prochain saut | adresse IPv4 de l'interface | adresse lien-local (fe80::…) |
| authentification | dans le protocole | aucune : on s'en remet à IPsec |

Les deux protocoles sont indépendants : un routeur à double pile fait tourner les deux, et les
tables IPv4 et IPv6 se construisent séparément. Avec FRR (démon `ripngd`) :

```
router ripng
 network eth1                      # active RIPng sur l'interface (ou : network 2001:db8:1::/64)
```

Observation : `show ipv6 ripng`, `show ipv6 ripng status`, `show ipv6 route`, et dans le noyau
`ip -6 route` (`proto ripng`). Les prochains sauts sont des adresses lien-local, toujours
accompagnées de l'interface de sortie.
""": """
**RIPng** (RFC 2080) is the adaptation of RIP to IPv6. The principle, the metric, the timers and
the remedies for loops are the same; what changes:

| | RIPv2 | RIPng |
|---|-------|-------|
| transport | UDP 520 | UDP 521 |
| destination of the updates | 224.0.0.9 | ff02::9 |
| source address and next hop | IPv4 address of the interface | link-local address (fe80::…) |
| authentication | in the protocol | none: IPsec is relied upon |

The two protocols are independent: a dual-stack router runs both, and the IPv4 and IPv6 tables
are built separately. With FRR (daemon `ripngd`):

```
router ripng
 network eth1                      # enables RIPng on the interface (or: network 2001:db8:1::/64)
```

Observation: `show ipv6 ripng`, `show ipv6 ripng status`, `show ipv6 route`, and in the kernel
`ip -6 route` (`proto ripng`). The next hops are link-local addresses, always given together with
the outgoing interface.
""",
    "Diagnostic": "Diagnostics",
    """
- `ip route` sur un routeur ou un hôte : les routes apprises par RIP portent `proto rip` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX -v udp port 520` : les annonces émises et reçues sur une interface ;
- `show ip rip status` : la liste *Routing Information Sources* donne les voisins entendus et
  l'ancienneté de leur dernière annonce ;
- `/var/log/frr/frr.log` : journal des démons FRR.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucune route RIP | ripd non démarré, pas de router rip, aucune commande network |
| un voisin n'apparaît pas dans les sources | RIP non activé sur l'interface d'un des deux côtés, interface passive chez le voisin, versions différentes, authentification différente |
| le réseau d'une interface n'est pas annoncé | commande network manquante pour ce réseau (ou pas de redistribute connected) |
| une route disparaît puis revient | temporisateurs différents entre voisins, authentification d'un seul côté |
| une route inconnue dans les tables | une machine qui n'est pas un routeur du site émet des annonces : regarder la colonne From |
| la route ne passe pas par le chemin attendu | métriques (offset-list), route apprise en premier à métrique égale |
| une modification tarde à se voir chez les voisins | elle n'est transmise qu'à l'annonce suivante (une période) ; clear ip rip n'accélère rien : il efface les routes apprises, qui ne reviennent qu'avec les annonces suivantes |
""": """
- `ip route` on a router or a host: the routes learned through RIP carry `proto rip`;
- `traceroute -n IP` from a host: the path actually followed;
- `tcpdump -ni ethX -v udp port 520`: the updates sent and received on an interface;
- `show ip rip status`: the list *Routing Information Sources* gives the neighbours heard and
  the age of their last update;
- `/var/log/frr/frr.log`: log of the FRR daemons.

| symptom | causes to check |
|----------|-------------------|
| no RIP route | ripd not started, no router rip, no network command |
| a neighbour does not appear among the sources | RIP not enabled on the interface on one of the two sides, passive interface on the neighbour, different versions, different authentication |
| the network of an interface is not announced | network command missing for this network (or no redistribute connected) |
| a route disappears then comes back | different timers between neighbours, authentication on one side only |
| an unknown route in the tables | a machine that is not a router of the site sends updates: look at the From column |
| the route does not take the expected path | metrics (offset-list), route learned first at equal metric |
| a change takes a long time to show at the neighbours | it is only sent with the next update (one period); clear ip rip does not speed anything up: it deletes the learned routes, which only come back with the next updates |
""",
    "Organisation du TP": "Organisation of the lab",
    "Observations": "Observations",
    "port de RIPv2": "port of RIPv2",
    "adresse de groupe de RIPv2": "group address of RIPv2",
    "type des annonces périodiques": "type of the periodic updates",
    "temporisateurs par défaut": "default timers",
    "distance administrative de RIP": "administrative distance of RIP",
    "Métriques": "Metrics",
    """
**Solution.** Métrique **16** ; **mise à jour déclenchée** ; **180 s** (le *timeout*) ;
**{timeout}** s ; **non**.

Évaluation : `convergence_route_poisoning` (1 point), `convergence_new_delay` (1) ; pour
l'enseignant seulement (réponses choisies dans une liste) : `convergence_triggered_update` (1),
`convergence_silent_failure` (1), `convergence_split_horizon` (1).
""": """
**Solution.** Metric **16**; **triggered update**; **180 s** (the *timeout*);
**{timeout}** s; **no**.

Evaluation: `convergence_route_poisoning` (1 point), `convergence_new_delay` (1); for the
instructor only (answers chosen from a list): `convergence_triggered_update` (1),
`convergence_silent_failure` (1), `convergence_split_horizon` (1).
""",
    "métrique d'une route perdue": "metric of a lost route",
    "message envoyé à la coupure": "message sent when the link is cut",
    "détection d'une panne silencieuse avec les temporisateurs par défaut": "detection of a silent failure with the default timers",
    "détection d'une panne silencieuse avec les nouveaux temporisateurs": "detection of a silent failure with the new timers",
    "horizon partagé": "split horizon",
    "Passive, mais pas sourde": "Passive, but not deaf",
    """
Une interface passive accepte-t-elle encore les annonces RIP qu'elle reçoit ?
@@{passive_listens:>oui|non}@@
""": """
Does a passive interface still accept the RIP updates it receives?
@@{passive_listens:>yes>>>oui|no>>>non}@@
""",
    """
**Solution.** **Oui** : `passive-interface` ne supprime que l'émission. C'est ce qui rend
possible l'intrusion de la partie 8.

Évaluation, pour l'enseignant seulement : `passive_listens` (1 point).
""": """
**Solution.** **Yes**: `passive-interface` only suppresses sending. This is what makes the
intrusion of part 8 possible.

Evaluation, for the instructor only: `passive_listens` (1 point).
""",
    "une interface passive écoute encore": "a passive interface still listens",
    "La route par défaut dans les tables": "The default route in the tables",
    "métrique de la route par défaut": "metric of the default route",
    "code de la route par défaut": "code of the default route",
    "Une route redistribuée": "A redistributed route",
    """
**Solution.** **S(r)** : une route statique (S) redistribuée (r) ; métrique **1** (*Default
redistribution metric is 1* dans `show ip rip status`, modifiable avec `default-metric`).

Évaluation : `static_answers_typed` (1 point : la métrique par défaut) ; pour l'enseignant
seulement (réponse choisie dans une liste) : `static_answers` (1 : le code).
""": """
**Solution.** **S(r)**: a static route (S) redistributed (r); metric **1** (*Default
redistribution metric is 1* in `show ip rip status`, which can be changed with `default-metric`).

Evaluation: `static_answers_typed` (1 point: the default metric); for the instructor only
(answer chosen from a list): `static_answers` (1: the code).
""",
    "métrique demandée pour la route redistribuée": "requested metric for the redistributed route",
    "métrique par défaut d'une route redistribuée": "default metric of a redistributed route",
    "code d'une route redistribuée": "code of a redistributed route",
    "Chemins et métriques": "Paths and metrics",
    "métriques par l'anneau et par le lien de secours": "metrics through the ring and through the backup link",
    "L'intrus": "The rogue speaker",
    """
- adresse IP de la machine qui annonce le réseau inconnu : @@{rogue_address:[0-9.]+}@@
- préfixe qu'elle annonce (adresse/longueur) : @@{rogue_prefix:[0-9./]+}@@
- une interface passive protège-t-elle de ces annonces ? @@{passive_protects:>oui|non}@@
""": """
- IP address of the machine that announces the unknown network: @@{rogue_address:[0-9.]+}@@
- prefix it announces (address/length): @@{rogue_prefix:[0-9./]+}@@
- does a passive interface protect against these updates? @@{passive_protects:>yes>>>oui|no>>>non}@@
""",
    """
**Solution.** `{intruder}` ; `{ghost}` ; **non**.

Évaluation : `rogue_answers_typed` (2 points : 1 pour l'adresse, 1 pour le préfixe) ; pour
l'enseignant seulement (réponse choisie dans une liste) : `rogue_answers` (1 : les interfaces
passives).
""": """
**Solution.** `{intruder}`; `{ghost}`; **no**.

Evaluation: `rogue_answers_typed` (2 points: 1 for the address, 1 for the prefix); for the
instructor only (answer chosen from a list): `rogue_answers` (1: the passive interfaces).
""",
    "annonces authentifiées en MD5 sur {link}": "updates authenticated with MD5 on {link}",
    "sec_r2 refuse les annonces reçues sur sec_lan2, et le réseau annoncé par l'intrus n'est plus dans les tables": "sec_r2 refuses the updates received on sec_lan2, and the network announced by the rogue speaker is no longer in the tables",
    "adresse de l'intrus, préfixe annoncé": "address of the rogue speaker, announced prefix",
    "limite des interfaces passives": "limit of the passive interfaces",
    "Partie 1 : solution (site dis, découverte de RIP)": "Part 1: solution (site dis, discovering RIP)",
    "Partie 2 : solution (site ext, RIP sur tout le site)": "Part 2: solution (site ext, RIP on the whole site)",
    "Partie 3 : solution (site cvg, temporisateurs et empoisonnement "
                                                  "inverse)": "Part 3: solution (site cvg, timers and poisoned reverse)",
    "Partie 4 : solution (site pas, interfaces passives)": "Part 4: solution (site pas, passive interfaces)",
    "Partie 5 : solution (site dfl, route par défaut)": "Part 5: solution (site dfl, default route)",
    "Partie 6 : solution (site red, redistribution)": "Part 6: solution (site red, redistribution)",
    "Partie 7 : solution (site met, offset-list et ECMP)": "Part 7: solution (site met, offset-list and ECMP)",
    "Partie 8 : solution (site sec, authentification et intrus)": "Part 8: solution (site sec, authentication and rogue speaker)",
    "Partie 9 : solution (site ng, RIPng, bonus)": "Part 9: solution (site ng, RIPng, bonus)",
    "Solution complète : les neuf parties, bonus compris": "Complete solution: the nine parts, bonus included",
    """
Lisez l'onglet **Informations** : il présente RIP (vecteur de distance, messages, temporisateurs,
boucles), sa configuration avec FRR et `vtysh`, la sécurité, RIPng et les commandes de diagnostic.

**Les sites.** Le TP compte **neuf petits sites**, un par partie. Chaque site est un domaine RIP séparé :
ce que vous faites dans un site ne change rien aux autres, et une partie n'est évaluée que sur son site.
Les routeurs sont des machines Linux où la suite **FRRouting** (FRR) est installée et démarrée, démons
`ripd` et `ripngd` compris. Dans chaque site, configurez **seulement les routeurs de la colonne « à
configurer »** : les autres machines sont déjà configurées et servent de référence (observez-les, ne les
modifiez pas).

| site | partie | à configurer | autres machines |
|------|--------|--------------|-----------------|
{sites}

- Les adresses sont déjà configurées, de même que la route par défaut des hôtes vers leur routeur. Les
  fichiers `/etc/hosts` contiennent les noms des machines du site : `cvg_r2-eth2` désigne l'adresse de
  l'interface `eth2` de `cvg_r2`, `cvg_r2` (tout court) celle de `eth0`.
- Site `dfl` : `dfl_isp` est le routeur du fournisseur d'accès. Vous ne l'administrez pas, et il connaît
  déjà la route de retour vers le site (`{dfl}`). L'adresse `{internet}` (nom `internet`) est située
  « sur Internet », derrière lui.
- Site `red` : `red_hv` est un serveur de virtualisation. Ses machines virtuelles sont dans un réseau
  interne, `vmnet` (`{vmnet}`), que seul `red_hv` sait joindre ; la machine virtuelle `vm` a l'adresse
  `{vm}`.
- Site `met` : le lien `met_l13` (en orange sur le schéma) est un lien **lent**.
- Site `ng` : il n'a que des adresses IPv6.

**Plan d'adressage.** Le deuxième octet d'un préfixe IPv4 rappelle le site, le troisième le nom du
réseau dans son site (`lan3` : 3, `l23` : 23). Dans le site `ng`, le quatrième groupe d'un préfixe IPv6
rappelle le nom du réseau, `ng_rN` porte l'identifiant `::N` sur chacun de ses réseaux et l'hôte `::100`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- temporisateurs (partie 3) : *update* **{update} s**, *timeout* **{timeout} s**, *garbage*
  **{garbage} s** ;
- métrique de la route statique redistribuée (partie 6) : **{static_metric}** ;
- pénalité du lien lent (partie 7) : **{offset}** ;
- authentification (partie 8) : clé numéro **{key_id}**, secret `{secret}`.

**Consignes.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Une partie terminée rapporte
  tous ses points, quel que soit l'état des autres sites.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est conservée dans
  `/etc/frr/frr.conf`.
- Votre réseau n'est pas un laboratoire stérile. Si un réseau qui ne figure pas dans le plan d'adressage
  apparaît dans vos tables, notez-le : la partie 8 y revient.

**Évaluation.** Chaque évaluation lit vos réponses et les tables des routeurs, lance des `ping` et
**écoute les annonces RIP** émises sur certains réseaux. Une modification n'est donc prise en compte
qu'une fois **annoncée** : après un changement, attendez une période de mise à jour avant de lancer une
évaluation (une quarantaine de secondes avec les temporisateurs par défaut, une dizaine dans le site
`cvg` une fois ses temporisateurs réglés). De même, une route qui n'est plus annoncée ne quitte les
tables qu'à l'expiration de son *timeout* ; `clear ip rip` sur le routeur qui la garde l'efface tout de
suite.
""": """
Read the **Informations** tab: it presents RIP (distance vector, messages, timers, loops), its
configuration with FRR and `vtysh`, security, RIPng and the diagnostic commands.

**The sites.** The lab has **nine small sites**, one per part. Each site is a separate RIP domain:
what you do in one site changes nothing in the others, and a part is graded on its site only. The
routers are Linux machines on which the **FRRouting** (FRR) suite is installed and started, daemons
`ripd` and `ripngd` included. In each site, configure **only the routers of the "to configure"
column**: the other machines are already configured and serve as a reference (observe them, do not
change them).

| site | part | to configure | other machines |
|------|--------|--------------|-----------------|
{sites}

- The addresses are already configured, as is the default route of the hosts to their router. The
  `/etc/hosts` files contain the names of the machines of the site: `cvg_r2-eth2` is the address of
  interface `eth2` of `cvg_r2`, `cvg_r2` (on its own) that of `eth0`.
- Site `dfl`: `dfl_isp` is the router of the Internet service provider. You do not administer it,
  and it already knows the return route to the site (`{dfl}`). The address `{internet}` (name
  `internet`) is located "on the Internet", behind it.
- Site `red`: `red_hv` is a virtualisation server. Its virtual machines are in an internal network,
  `vmnet` (`{vmnet}`), that only `red_hv` can reach; the virtual machine `vm` has the address
  `{vm}`.
- Site `met`: the link `met_l13` (in orange in the schema) is a **slow** link.
- Site `ng`: it only has IPv6 addresses.

**Addressing plan.** The second octet of an IPv4 prefix recalls the site, the third the name of the
network in its site (`lan3`: 3, `l23`: 23). In the `ng` site, the fourth group of an IPv6 prefix
recalls the name of the network, `ng_rN` has the identifier `::N` on each of its networks and the
host `::100`.

| network | prefix | interfaces |
|--------|---------|------------|
{addressing}

**Values specific to your instance.**

- timers (part 3): *update* **{update} s**, *timeout* **{timeout} s**, *garbage*
  **{garbage} s**;
- metric of the redistributed static route (part 6): **{static_metric}**;
- penalty of the slow link (part 7): **{offset}**;
- authentication (part 8): key number **{key_id}**, secret `{secret}`.

**Instructions.**

- The parts are independent: do them in the order you like. A completed part gives all its points,
  whatever the state of the other sites.
- Save the configuration of the routers regularly (`write` in vtysh): it is kept in
  `/etc/frr/frr.conf`.
- Your network is not a sterile laboratory. If a network that is not in the addressing plan shows
  up in your tables, note it: part 8 comes back to it.

**Evaluation.** Each evaluation reads your answers and the tables of the routers, runs `ping` and
**listens to the RIP updates** sent on some networks. A change is therefore only taken into account
once it has been **announced**: after a change, wait one update period before starting an
evaluation (about forty seconds with the default timers, about ten in the `cvg` site once its
timers are set). Likewise, a route that is no longer announced only leaves the tables when its
*timeout* expires; `clear ip rip` on the router that keeps it deletes it at once.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Deux machines sont cachées aux étudiants (elles apparaissent dans le *schéma complet*
d'un projet de débogage) :

- `probe` a une interface, sans adresse, sur chacun des réseaux où l'évaluation lit ce qu'un routeur
  annonce : `cvg_l12` (empoisonnement inverse), `pas_lan1`, `pas_lan2`, `pas_lan3` (interfaces passives),
  `met_l13` (`offset-list`) et `sec_l12` (authentification MD5, vérifiée avec la clé de l'instance). Elle
  n'émet jamais rien. Une annonce compte pendant une période de mise à jour du routeur, plus un quart et
  3 s ;
- `intruder` (`{intruder}`, sur `sec_lan2`) annonce toutes les {interval} s le réseau fantôme `{ghost}`
  avec la métrique 1 : `sec_r2` le croit dès le départ, bien que son interface `eth0` soit passive.

États (onglet *Appliquer une configuration*) : `solve_part1` à `solve_part9` appliquent la solution d'une
partie, dans son site seulement ; `final` les applique toutes. Ils attendent que les annonces nécessaires
aient été entendues (jusqu'à une cinquantaine de secondes) puis remplissent les formulaires de leurs
parties : une évaluation lancée dès leur retour donne tous les points des parties concernées.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. Two
machines are hidden from the students (they appear in the *full schema* of a debug project):

- `probe` has one interface, without an address, on each of the networks where the evaluation
  reads what a router announces: `cvg_l12` (poisoned reverse), `pas_lan1`, `pas_lan2`, `pas_lan3`
  (passive interfaces), `met_l13` (`offset-list`) and `sec_l12` (MD5 authentication, checked with
  the key of the instance). It never sends anything. An update counts for one update period of the
  router, plus a quarter and 3 s;
- `intruder` (`{intruder}`, on `sec_lan2`) announces the ghost network `{ghost}` with metric 1 every
  {interval} s: `sec_r2` believes it from the start, although its interface `eth0` is passive.

States (*Apply Configuration* tab): `solve_part1` to `solve_part9` apply the solution of one part, in
its site only; `final` applies them all. They wait until the necessary updates have been heard (up
to about fifty seconds), then fill in the forms of their parts: an evaluation started as soon as
they return gives all the points of the parts concerned.
""",
    "Partie 1 — Découverte de RIP (site dis)": "Part 1 — Discovering RIP (site dis)",
    "Découverte de RIP (site dis)": "Discovering RIP (site dis)",
    """
Dans le site `dis`, `dis_r1` et `dis_r2` sont déjà configurés. Sur chacun, ouvrez `vtysh` et lisez la
configuration (`show running-config`), la table de RIP (`show ip rip`), son état (`show ip rip status`)
et la table de routage (`show ip route`). Observez les annonces échangées sur le lien `dis_l12` :
`tcpdump -ni eth1 -v udp port 520` sur `dis_r1` (sections @@ref:messages@@ et @@ref:frr@@).

Depuis `dis_h1`, essayez de joindre `dis_r2` (son adresse sur `dis_lan2`) : le `ping` échoue. Trouvez
pourquoi en comparant ce que `dis_r1` et `dis_r2` annoncent, puis corrigez la configuration de `dis_r1`
pour que son réseau `dis_lan1` (`{lan1}`) soit annoncé. Vérifiez que `dis_r2` apprend la route et que
`dis_h1` joint `dis_r2`.
""": """
In the `dis` site, `dis_r1` and `dis_r2` are already configured. On each, open `vtysh` and read the
configuration (`show running-config`), the RIP table (`show ip rip`), its state (`show ip rip status`)
and the routing table (`show ip route`). Observe the updates exchanged on the link `dis_l12`:
`tcpdump -ni eth1 -v udp port 520` on `dis_r1` (sections @@ref:messages@@ and @@ref:frr@@).

From `dis_h1`, try to reach `dis_r2` (its address on `dis_lan2`): the `ping` fails. Find out why by
comparing what `dis_r1` and `dis_r2` announce, then fix the configuration of `dis_r1` so that its
network `dis_lan1` (`{lan1}`) is announced. Check that `dis_r2` learns the route and that `dis_h1`
reaches `dis_r2`.
""",
    """
**Solution.** `dis_r1` n'a qu'une commande `network {l12}` : RIP est actif sur son interface `eth1`
mais `dis_lan1` n'est pas annoncé. `dis_r2` n'a donc aucune route vers `dis_lan1` et ne sait pas répondre
à `dis_h1`, alors que `dis_r1` connaît `dis_lan2`, que `dis_r2` annonce. Dans `vtysh` sur `dis_r1` :

```
configure terminal
 router rip
  network {lan1}
 end
write
```

`dis_r1` envoie aussitôt une mise à jour déclenchée : `show ip rip` sur `dis_r2` affiche
`R(n) {lan1}` par `{r1_l12}`, métrique 2.

Évaluation : `discovery_lan1_announced` (2 points : `dis_r2` a une route RIP vers `dis_lan1` par
`dis_r1`), `discovery_pings` (2 : `dis_h1` joint `dis_r2`).
""": """
**Solution.** `dis_r1` only has a `network {l12}` statement: RIP runs on its interface `eth1` but
`dis_lan1` is not announced. So `dis_r2` has no route to `dis_lan1` and cannot answer `dis_h1`,
whereas `dis_r1` knows `dis_lan2`, which `dis_r2` announces. In `vtysh` on `dis_r1`:

```
configure terminal
 router rip
  network {lan1}
 end
write
```

`dis_r1` sends a triggered update at once: `show ip rip` on `dis_r2` shows
`R(n) {lan1}` via `{r1_l12}`, metric 2.

Evaluation: `discovery_lan1_announced` (2 points: `dis_r2` has a RIP route to `dis_lan1` via
`dis_r1`), `discovery_pings` (2: `dis_h1` reaches `dis_r2`).
""",
    """
À partir de vos observations sur `dis_r1` et `dis_r2` :

- adresse de destination des annonces RIP :
  @@{group:>224.0.0.5|224.0.0.9|224.0.0.10|255.255.255.255}@@ et port UDP : @@{port:[0-9]+}@@
- type des messages émis périodiquement (affiché par `tcpdump -v`) :
  @@{command:>Request|Response|Update|Hello}@@
- métrique de la route vers `dis_lan2` dans la table de `dis_r1` : @@{metric:[0-9]+}@@
- temporisateurs affichés par `show ip rip status` (les valeurs par défaut), en secondes — *update* :
  @@{update:[0-9]+}@@, *timeout* : @@{timeout:[0-9]+}@@, *garbage* : @@{garbage:[0-9]+}@@
- distance administrative des routes RIP (le premier nombre entre crochets dans
  `show ip route`) : @@{distance:[0-9]+}@@
""": """
From your observations on `dis_r1` and `dis_r2`:

- destination address of the RIP updates:
  @@{group:>224.0.0.5|224.0.0.9|224.0.0.10|255.255.255.255}@@ and UDP port: @@{port:[0-9]+}@@
- type of the messages sent periodically (shown by `tcpdump -v`):
  @@{command:>Request|Response|Update|Hello}@@
- metric of the route to `dis_lan2` in the table of `dis_r1`: @@{metric:[0-9]+}@@
- timers shown by `show ip rip status` (the default values), in seconds — *update*:
  @@{update:[0-9]+}@@, *timeout*: @@{timeout:[0-9]+}@@, *garbage*: @@{garbage:[0-9]+}@@
- administrative distance of the RIP routes (the first number in square brackets in
  `show ip route`): @@{distance:[0-9]+}@@
""",
    """
**Solution.**

- les annonces de RIPv2 sont envoyées à **224.0.0.9**, port UDP **520** (`224.0.0.5` est
  l'adresse d'OSPF, `224.0.0.10` celle d'EIGRP, la diffusion celle de RIPv1) ;
- ce sont des **Response** : RIP n'a pas de message propre aux annonces ;
- `dis_lan2` est à la métrique **2** sur `dis_r1` : `dis_r2` l'annonce avec 1, `dis_r1` ajoute 1 ;
- *update* **30** s, *timeout* **180** s, *garbage* **120** s ;
- distance administrative **120** (`R>* … [120/2]`).

Évaluation : `discovery_destination_typed` (0,5 point : le port), `discovery_metric` (1),
`discovery_timers` (1), `discovery_distance` (1) ; pour l'enseignant seulement (réponses choisies
dans une liste) : `discovery_destination` (0,5 : l'adresse de groupe), `discovery_message` (1).
""": """
**Solution.**

- RIPv2 updates are sent to **224.0.0.9**, UDP port **520** (`224.0.0.5` is the address of
  OSPF, `224.0.0.10` that of EIGRP, broadcast that of RIPv1);
- they are **Response** messages: RIP has no message of its own for updates;
- `dis_lan2` is at metric **2** on `dis_r1`: `dis_r2` announces it with 1, `dis_r1` adds 1;
- *update* **30** s, *timeout* **180** s, *garbage* **120** s;
- administrative distance **120** (`R>* … [120/2]`).

Evaluation: `discovery_destination_typed` (0.5 point: the port), `discovery_metric` (1),
`discovery_timers` (1), `discovery_distance` (1); for the instructor only (answers picked from a
list): `discovery_destination` (0.5: the group address), `discovery_message` (1).
""",
    "dis_r2 apprend dis_lan1 par RIP": "dis_r2 learns dis_lan1 through RIP",
    "dis_h1 joint dis_r2": "dis_h1 reaches dis_r2",
    "métrique de dis_lan2 sur dis_r1": "metric of dis_lan2 on dis_r1",
    "Partie 2 — RIP sur tout le site (site ext)": "Part 2 — RIP on the whole site (site ext)",
    "RIP sur tout le site (site ext)": "RIP on the whole site (site ext)",
    """
Le site `ext` est une chaîne de trois routeurs, `ext_r1` – `ext_r2` – `ext_r3`. `ext_r1` et `ext_r2`
échangent déjà des routes RIP sur leur lien `ext_l12` ; `ext_r3`, qui dessert le réseau `ext_lan3` de
l'hôte `ext_h3`, n'a aucune configuration RIP. Étendez RIP à tout le site (section @@ref:frr@@) :

- sur `ext_r3`, créez le processus RIP, en **version 2**, et activez-le sur ses deux interfaces :
  `ext_lan3` (`{lan3}`) et `ext_l23` (`{l23}`) ;
- sur `ext_r2`, activez RIP sur son lien vers `ext_r3`, `ext_l23`.

Vérifiez que chaque routeur connaît les quatre réseaux du site (`show ip rip`), que ses voisins
figurent dans `show ip rip status`, et que `ext_h3` joint `ext_r1` (`ping`, `traceroute`).
""": """
The `ext` site is a chain of three routers, `ext_r1` – `ext_r2` – `ext_r3`. `ext_r1` and `ext_r2`
already exchange RIP routes on their link `ext_l12`; `ext_r3`, which serves the network `ext_lan3` of
the host `ext_h3`, has no RIP configuration. Extend RIP to the whole site (section @@ref:frr@@):

- on `ext_r3`, create the RIP process, in **version 2**, and enable it on its two interfaces:
  `ext_lan3` (`{lan3}`) and `ext_l23` (`{l23}`);
- on `ext_r2`, enable RIP on its link to `ext_r3`, `ext_l23`.

Check that each router knows the four networks of the site (`show ip rip`), that its neighbours
appear in `show ip rip status`, and that `ext_h3` reaches `ext_r1` (`ping`, `traceroute`).
""",
    """
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! ext_r3
router rip
 version 2
 network {lan3}
 network {l23}
!
! ext_r2
router rip
 network {l23}
```

- Une seule commande `network {site}` conviendrait aussi sur `ext_r3` comme sur `ext_r2` : toutes leurs
  interfaces sont dans ce préfixe.
- Sans `version 2`, FRR émet en version 2 mais accepte les deux versions (`receive any version` dans
  `show ip rip status`) : l'évaluation demande la version 2.
- Tant que `ext_r2` n'écoute pas sur `ext_l23`, `ext_r3` n'apprend rien et personne n'apprend
  `ext_lan3` : les deux bouts du lien doivent avoir RIP.

Évaluation : `site_r3` (5 points : RIP version 2 sur `ext_r3`, qui apprend `ext_lan1` par RIP, et
`ext_r1` qui apprend `ext_lan3`), `site_tables` (3 : 1 par routeur qui connaît les quatre réseaux du
site), `site_pings` (4 : `ext_h3` joint `ext_r1`).
""": """
**Solution.** In `vtysh`, after `configure terminal` (then `end` and `write`):

```
! ext_r3
router rip
 version 2
 network {lan3}
 network {l23}
!
! ext_r2
router rip
 network {l23}
```

- A single `network {site}` statement would also do on `ext_r3` as on `ext_r2`: all their
  interfaces are in this prefix.
- Without `version 2`, FRR sends version 2 but accepts both versions (`receive any version` in
  `show ip rip status`): the evaluation asks for version 2.
- As long as `ext_r2` does not listen on `ext_l23`, `ext_r3` learns nothing and nobody learns
  `ext_lan3`: both ends of the link need RIP.

Evaluation: `site_r3` (5 points: RIP version 2 on `ext_r3`, which learns `ext_lan1` through RIP, and
`ext_r1`, which learns `ext_lan3`), `site_tables` (3: 1 per router that knows the four networks of
the site), `site_pings` (4: `ext_h3` reaches `ext_r1`).
""",
    """
Une fois les tables complètes :

- métrique de la route de `ext_r1` vers `ext_lan3` : @@{metric_r1_lan3:[0-9]+}@@
- métrique de la route de `ext_r3` vers `ext_lan1` : @@{metric_r3_lan1:[0-9]+}@@
""": """
Once the tables are complete:

- metric of the route of `ext_r1` to `ext_lan3`: @@{metric_r1_lan3:[0-9]+}@@
- metric of the route of `ext_r3` to `ext_lan1`: @@{metric_r3_lan1:[0-9]+}@@
""",
    """
**Solution.** **3** dans les deux cas : le routeur du LAN l'annonce avec 1, `ext_r2` le reçoit avec 2,
le routeur de l'autre bout avec 3.

Évaluation : `site_metrics` (2 points : 1 par réponse).
""": """
**Solution.** **3** in both cases: the router of the LAN announces it with 1, `ext_r2` receives it
with 2, the router at the other end with 3.

Evaluation: `site_metrics` (2 points: 1 per answer).
""",
    "RIP version 2 sur ext_r3, qui apprend ext_lan1 ; ext_r1 apprend ext_lan3": "RIP version 2 on ext_r3, which learns ext_lan1; ext_r1 learns ext_lan3",
    "chaque routeur du site ext connaît ses quatre réseaux": "each router of the ext site knows its four networks",
    "ext_h3 joint ext_r1": "ext_h3 reaches ext_r1",
    "métriques de ext_r1 vers ext_lan3 et de ext_r3 vers ext_lan1": "metrics of ext_r1 to ext_lan3 and of ext_r3 to ext_lan1",
    "Partie 3 — Convergence, boucles et temporisateurs (site cvg)": "Part 3 — Convergence, loops and timers (site cvg)",
    "Convergence, boucles et temporisateurs (site cvg)": "Convergence, loops and timers (site cvg)",
    """
Le site `cvg` est un triangle de trois routeurs, `cvg_r1`, `cvg_r2` et `cvg_r3`, où RIP tourne déjà
partout. `cvg_r1` dessert le réseau `cvg_lan1`, `cvg_r2` le réseau `cvg_lan2` de l'hôte `cvg_h2`.

**Une panne.** Sur `cvg_r2`, suivez la table de RIP : `watch -n 1 'vtysh -c "show ip rip"'`. Sur
`cvg_r1`, lancez une capture sur le lien vers `cvg_r3` (`tcpdump -ni eth2 -v udp port 520`) puis, dans
un autre terminal, coupez l'interface du lien `cvg_l12` : `ip link set eth1 down`.

- Pour `cvg_r1`, la panne est immédiate : que contient l'annonce qu'il envoie aussitôt ?
- Pour `cvg_r2`, dont l'interface reste active, la panne est **silencieuse** : suivez la colonne *Time*
  de sa route vers `cvg_lan1`, et mesurez pendant combien de temps `cvg_h2` ne joint plus `cvg_r1`.

Rétablissez le lien (`ip link set eth1 up`).

**Temporisateurs.** Sur les **trois** routeurs, réglez les temporisateurs de RIP à **{update} s**
(*update*), **{timeout} s** (*timeout*) et **{garbage} s** (*garbage*) (section @@ref:timers@@), puis
refaites l'expérience.

**Empoisonnement inverse.** Avec la capture `tcpdump -ni eth1 -v udp port 520` sur `cvg_r1`, vérifiez
que `cvg_r1` n'annonce pas à `cvg_r2` les routes qu'il tient de lui (horizon partagé). Puis activez
l'**empoisonnement inverse** aux deux extrémités du lien `cvg_l12` — interface `eth1` de `cvg_r1` et de
`cvg_r2` — et observez de nouveau les annonces (section @@ref:loops@@).
""": """
The `cvg` site is a triangle of three routers, `cvg_r1`, `cvg_r2` and `cvg_r3`, where RIP already
runs everywhere. `cvg_r1` serves the network `cvg_lan1`, `cvg_r2` the network `cvg_lan2` of the host
`cvg_h2`.

**A failure.** On `cvg_r2`, follow the RIP table: `watch -n 1 'vtysh -c "show ip rip"'`. On
`cvg_r1`, start a capture on the link to `cvg_r3` (`tcpdump -ni eth2 -v udp port 520`) then, in
another terminal, shut down the interface of the link `cvg_l12`: `ip link set eth1 down`.

- For `cvg_r1`, the failure is immediate: what does the update it sends at once contain?
- For `cvg_r2`, whose interface stays up, the failure is **silent**: follow the *Time* column of its
  route to `cvg_lan1`, and measure for how long `cvg_h2` cannot reach `cvg_r1`.

Restore the link (`ip link set eth1 up`).

**Timers.** On the **three** routers, set the RIP timers to **{update} s** (*update*),
**{timeout} s** (*timeout*) and **{garbage} s** (*garbage*) (section @@ref:timers@@), then repeat
the experiment.

**Poisoned reverse.** With the capture `tcpdump -ni eth1 -v udp port 520` on `cvg_r1`, check that
`cvg_r1` does not announce to `cvg_r2` the routes it holds from it (split horizon). Then enable
**poisoned reverse** at both ends of the link `cvg_l12` — interface `eth1` of `cvg_r1` and of
`cvg_r2` — and observe the updates again (section @@ref:loops@@).
""",
    """
**Solution.** Sur chacun des trois routeurs :

```
router rip
 timers basic {update} {timeout} {garbage}
```

et sur `cvg_r1` et `cvg_r2` :

```
interface eth1
 ip rip split-horizon poisoned-reverse
```

- À la coupure, `cvg_r1` invalide les routes apprises par `eth1` et envoie une **mise à jour
  déclenchée** qui les annonce avec la métrique **16** (empoisonnement de route) ; il ne retrouve
  `cvg_lan2` par `cvg_r3` qu'à l'annonce périodique suivante de celui-ci.
- `cvg_r2` ne voit rien : sa route vers `cvg_lan1` par `cvg_r1` reste en place jusqu'à l'expiration du
  *timeout*, compté depuis la dernière annonce de `cvg_r1` : **180 s** au plus avec les valeurs par
  défaut (la colonne *Time* au moment de la coupure dit ce qu'il en reste). Il n'accepte ensuite la
  route, plus longue, de `cvg_r3` qu'à l'annonce suivante de celui-ci : `cvg_h2` reste coupé de
  `cvg_r1` jusqu'à une période de plus (mesuré : route gardée 165 s, coupure d'environ 200 s). Avec
  les nouveaux temporisateurs, la route est gardée au plus **{timeout} s**, et la coupure dure jusqu'à
  une période ({update} s, à un quart près) de plus.
- Avec l'horizon partagé simple, `cvg_r1` ne dit rien de `cvg_lan2` sur `cvg_l12` ; avec
  l'empoisonnement inverse, il l'y annonce avec la métrique 16, ainsi que le réseau de `cvg_l12`
  lui-même.

Évaluation : `convergence_timers` (4 points : 1 par routeur dont `show ip rip status` affiche
{update} / {timeout} / {garbage}, plus 1 quand les trois les affichent), `convergence_poisoned_reverse`
(4 : 2 par extrémité de `cvg_l12` dont les annonces entendues sur le lien portent des routes à 16).
""": """
**Solution.** On each of the three routers:

```
router rip
 timers basic {update} {timeout} {garbage}
```

and on `cvg_r1` and `cvg_r2`:

```
interface eth1
 ip rip split-horizon poisoned-reverse
```

- At the cut, `cvg_r1` invalidates the routes learned through `eth1` and sends a **triggered
  update** that announces them with metric **16** (route poisoning); it only finds `cvg_lan2`
  again through `cvg_r3` at the next periodic update of the latter.
- `cvg_r2` sees nothing: its route to `cvg_lan1` through `cvg_r1` stays in place until the
  *timeout* expires, counted from the last update of `cvg_r1`: at most **180 s** with the default
  values (the *Time* column at the moment of the cut tells how much is left). It then accepts the
  longer route of `cvg_r3` only at the next update of the latter: `cvg_h2` stays cut off from
  `cvg_r1` for up to one period more (measured: route kept 165 s, outage of about 200 s). With the
  new timers, the route is kept at most **{timeout} s**, and the outage lasts up to one period
  ({update} s, give or take a quarter) more.
- With simple split horizon, `cvg_r1` says nothing about `cvg_lan2` on `cvg_l12`; with poisoned
  reverse, it announces it there with metric 16, together with the network of `cvg_l12` itself.

Evaluation: `convergence_timers` (4 points: 1 per router whose `show ip rip status` shows
{update} / {timeout} / {garbage}, plus 1 when all three show them), `convergence_poisoned_reverse`
(4: 2 per end of `cvg_l12` whose updates heard on the link carry routes at 16).
""",
    """
- Juste après la coupure, métrique avec laquelle `cvg_r1` annonce `cvg_lan2` à `cvg_r3` :
  @@{poison_metric:[0-9]+}@@
- Message par lequel `cvg_r1` l'annonce sans attendre :
  @@{trigger:>annonce périodique|mise à jour déclenchée|requête}@@
- Avec les temporisateurs par défaut, durée **maximale** pendant laquelle `cvg_r2` peut garder sa
  route vers `cvg_lan1` par `cvg_r1` après la coupure : @@{silent_delay:>30 s|120 s|180 s|300 s}@@
- Cette durée maximale, en secondes, avec vos nouveaux temporisateurs : @@{new_delay:[0-9]+}@@
- Avec l'horizon partagé simple (avant l'empoisonnement inverse), `cvg_r1` annonce-t-il `cvg_lan2` sur
  `cvg_l12` ? @@{split_horizon:>oui|non}@@
""": """
- Right after the cut, metric with which `cvg_r1` announces `cvg_lan2` to `cvg_r3`:
  @@{poison_metric:[0-9]+}@@
- Message with which `cvg_r1` announces it without waiting:
  @@{trigger:>periodic update>>>annonce périodique|triggered update>>>mise à jour déclenchée|request>>>requête}@@
- With the default timers, the **longest** time `cvg_r2` can keep its route to `cvg_lan1` via
  `cvg_r1` after the cut: @@{silent_delay:>30 s|120 s|180 s|300 s}@@
- That longest time, in seconds, with your new timers: @@{new_delay:[0-9]+}@@
- With simple split horizon (before poisoned reverse), does `cvg_r1` announce `cvg_lan2` on
  `cvg_l12`? @@{split_horizon:>yes>>>oui|no>>>non}@@
""",
    "temporisateurs demandés sur les trois routeurs du site cvg": "timers asked for on the three routers of the cvg site",
    "empoisonnement inverse aux deux extrémités de cvg_l12": "poisoned reverse at both ends of cvg_l12",
    "Partie 4 — Interfaces passives (site pas)": "Part 4 — Passive interfaces (site pas)",
    "Interfaces passives (site pas)": "Passive interfaces (site pas)",
    """
Le site `pas` a deux routeurs, où RIP tourne déjà sur tous les réseaux : `pas_r1` dessert `pas_lan1`
(où se trouve l'hôte `pas_h1`) et `pas_lan3`, `pas_r2` dessert `pas_lan2`. Sur `pas_h1`, lancez
`tcpdump -ni eth0 udp port 520` : `pas_r1` envoie ses annonces RIP sur le réseau des postes, où aucun
routeur ne les attend.

Faites en sorte que `pas_r1` et `pas_r2` n'émettent **plus aucune annonce** sur leurs réseaux d'hôtes
(`pas_lan1`, `pas_lan2` et `pas_lan3`), tout en continuant à **annoncer ces réseaux** à l'autre routeur
(section @@ref:passive@@). Vérifiez avec `tcpdump` sur `pas_h1`, avec `show ip rip status`, et en
contrôlant que chaque routeur apprend toujours les réseaux d'hôtes de l'autre.
""": """
The `pas` site has two routers, where RIP already runs on every network: `pas_r1` serves `pas_lan1`
(where the host `pas_h1` is) and `pas_lan3`, `pas_r2` serves `pas_lan2`. On `pas_h1`, start
`tcpdump -ni eth0 udp port 520`: `pas_r1` sends its RIP updates on the network of the hosts, where
no router expects them.

Make `pas_r1` and `pas_r2` send **no update at all** on their host networks (`pas_lan1`, `pas_lan2`
and `pas_lan3`), while still **announcing these networks** to the other router
(section @@ref:passive@@). Check with `tcpdump` on `pas_h1`, with `show ip rip status`, and by
checking that each router still learns the host networks of the other.
""",
    """
**Solution.** Sur `pas_r1` :

```
router rip
 passive-interface eth0
 passive-interface eth2
```

et sur `pas_r2` :

```
router rip
 passive-interface eth0
```

`show ip rip status` liste alors ces interfaces sous *Passive Interface(s)* ; leurs réseaux restent
`C(i)` dans `show ip rip` et l'autre routeur les garde. Retirer la commande `network` d'un LAN ne
conviendrait pas : le réseau ne serait plus annoncé (sauf à ajouter `redistribute connected`, autre
solution acceptée).

Évaluation : `passive_lan1`, `passive_lan2`, `passive_lan3` (3 points chacun) : l'interface est passive
dans `show ip rip status` (ou RIP n'y est pas activé), aucune annonce du routeur n'a été entendue sur le
LAN pendant une fenêtre complète, le LAN figure toujours dans la table RIP du routeur, et l'autre
routeur l'apprend par RIP. Après la commande, il faut donc attendre une période avant l'évaluation.
""": """
**Solution.** On `pas_r1`:

```
router rip
 passive-interface eth0
 passive-interface eth2
```

and on `pas_r2`:

```
router rip
 passive-interface eth0
```

`show ip rip status` then lists these interfaces under *Passive Interface(s)*; their networks stay
`C(i)` in `show ip rip` and the other router keeps them. Removing the `network` statement of a LAN
would not do: the network would no longer be announced (unless `redistribute connected` is added,
another accepted solution).

Evaluation: `passive_lan1`, `passive_lan2`, `passive_lan3` (3 points each): the interface is passive
in `show ip rip status` (or RIP is not enabled on it), no update of the router was heard on the LAN
for a whole window, the LAN is still in the RIP table of the router, and the other router learns it
through RIP. After the command, one period must therefore pass before the evaluation.
""",
    "aucune annonce RIP sur {lan}, qui reste annoncé à l'autre routeur": "no RIP update on {lan}, which stays announced to the other router",
    "Partie 5 — Route par défaut (site dfl)": "Part 5 — Default route (site dfl)",
    "Route par défaut (site dfl)": "Default route (site dfl)",
    """
Dans le site `dfl`, `dfl_r2` est le routeur de sortie : il est relié par le lien `dfl_wan` à `dfl_isp`,
le routeur du fournisseur d'accès, et il a une route par défaut statique vers lui. RIP tourne entre
`dfl_r1` et `dfl_r2`, mais pas sur `dfl_wan` : on n'échange pas de routes RIP avec le fournisseur
d'accès. Depuis `dfl_h1`, `ping internet` (`{internet}`) échoue : seul `dfl_r2` sait sortir du site.

Faites annoncer par `dfl_r2` une **route par défaut** dans RIP (section @@ref:redistribution@@), sans
activer RIP sur le lien `dfl_wan`. Vérifiez que `dfl_r1` l'apprend et que `dfl_h1` joint `internet`
(`traceroute -n internet` montre le chemin).
""": """
In the `dfl` site, `dfl_r2` is the exit router: it is connected by the link `dfl_wan` to `dfl_isp`,
the router of the Internet service provider, and it has a static default route to it. RIP runs
between `dfl_r1` and `dfl_r2`, but not on `dfl_wan`: no RIP routes are exchanged with the Internet
service provider. From `dfl_h1`, `ping internet` (`{internet}`) fails: only `dfl_r2` knows how to
leave the site.

Make `dfl_r2` announce a **default route** in RIP (section @@ref:redistribution@@), without enabling
RIP on the link `dfl_wan`. Check that `dfl_r1` learns it and that `dfl_h1` reaches `internet`
(`traceroute -n internet` shows the path).
""",
    """
**Solution.** Sur `dfl_r2` :

```
router rip
 default-information originate
```

`show ip rip` sur `dfl_r2` affiche `R(d) 0.0.0.0/0` (route engendrée par le routeur, métrique 1) ;
`dfl_r1` l'apprend avec la métrique 2. La route par défaut statique de `dfl_r2` sert à `dfl_r2`
lui-même : c'est `default-information originate` qui la fait connaître aux autres (`redistribute
static` ne l'annonce pas).

Évaluation : `default_routes` (3 points : `dfl_r1` a une route par défaut RIP), `default_pings` (6 :
`dfl_h1` joint `{internet}`).
""": """
**Solution.** On `dfl_r2`:

```
router rip
 default-information originate
```

`show ip rip` on `dfl_r2` shows `R(d) 0.0.0.0/0` (a route generated by the router, metric 1);
`dfl_r1` learns it with metric 2. The static default route of `dfl_r2` serves `dfl_r2` itself:
`default-information originate` is what makes it known to the others (`redistribute
static` does not announce it).

Evaluation: `default_routes` (3 points: `dfl_r1` has a RIP default route), `default_pings` (6:
`dfl_h1` reaches `{internet}`).
""",
    """
- métrique de la route par défaut sur `dfl_r1` : @@{default_metric:[0-9]+}@@
- code de la route `0.0.0.0/0` dans `show ip rip` sur `dfl_r2` : @@{default_code:>R(n)|R(d)|S(r)|C(i)}@@
""": """
- metric of the default route on `dfl_r1`: @@{default_metric:[0-9]+}@@
- code of the route `0.0.0.0/0` in `show ip rip` on `dfl_r2`: @@{default_code:>R(n)|R(d)|S(r)|C(i)}@@
""",
    """
**Solution.** **2** sur `dfl_r1` (1 sur `dfl_r2`, plus 1) ; **R(d)** sur `dfl_r2`.

Évaluation : `default_answers_typed` (1 point : la métrique) ; pour l'enseignant seulement
(réponse choisie dans une liste) : `default_answers` (1 : le code).
""": """
**Solution.** **2** on `dfl_r1` (1 on `dfl_r2`, plus 1); **R(d)** on `dfl_r2`.

Evaluation: `default_answers_typed` (1 point: the metric); for the instructor only (answer picked
from a list): `default_answers` (1: the code).
""",
    "dfl_r1 apprend la route par défaut par RIP": "dfl_r1 learns the default route through RIP",
    "dfl_h1 joint internet": "dfl_h1 reaches internet",
    "Partie 6 — Redistribution d'une route statique (site red)": "Part 6 — Redistribution of a static route (site red)",
    "Redistribution d'une route statique (site red)": "Redistribution of a static route (site red)",
    """
Dans le site `red`, RIP tourne entre `red_r2` et `red_r3`. Les machines virtuelles de `red_hv` sont dans
le réseau `vmnet` (`{vmnet}`), accessible uniquement par `red_hv` (`{hv}`), qui ne parle pas RIP :
aucun routeur ne connaît ce réseau.

- Sur `red_r3`, ajoutez **dans FRR** une route statique vers `vmnet` passant par `red_hv` (commande
  `ip route` du mode configuration de `vtysh`, et non la commande Linux `ip route add`).
- Faites annoncer cette route par RIP avec la métrique **{metric}** (section @@ref:redistribution@@).

Vérifiez que `red_r2` apprend la route et que `red_h2` joint la machine virtuelle `vm` (`{vm}`).
""": """
In the `red` site, RIP runs between `red_r2` and `red_r3`. The virtual machines of `red_hv` are in
the network `vmnet` (`{vmnet}`), reachable only through `red_hv` (`{hv}`), which does not speak RIP:
no router knows this network.

- On `red_r3`, add **in FRR** a static route to `vmnet` through `red_hv` (the `ip route` command of
  the configuration mode of `vtysh`, not the Linux command `ip route add`).
- Make RIP announce this route with metric **{metric}** (section @@ref:redistribution@@).

Check that `red_r2` learns the route and that `red_h2` reaches the virtual machine `vm` (`{vm}`).
""",
    """
**Solution.** Sur `red_r3` :

```
ip route {vmnet} {hv}
router rip
 redistribute static metric {metric}
```

`show ip rip` sur `red_r3` affiche `S(r) {vmnet}` — avec la métrique 1 dans sa propre table : la
métrique {metric} est celle des **annonces** — et `red_r2` l'apprend avec {metric_plus_1}. Une route
ajoutée avec `ip route add` sous Linux serait une route du noyau (`proto boot`) : `redistribute static`
ne l'annoncerait pas (il faudrait `redistribute kernel`), et l'évaluation ne la compte pas.

Évaluation : `static_route_r3` (2 points : `red_r3` a une route statique de FRR, `proto static` dans
`ip route`, vers `vmnet` par `red_hv`), `static_redistributed` (3 : `red_r2` l'apprend par RIP),
`static_metric` (1 : métrique {metric_plus_1} dans la table RIP de `red_r2`), `static_pings` (2 :
`red_h2` joint `vm`).
""": """
**Solution.** On `red_r3`:

```
ip route {vmnet} {hv}
router rip
 redistribute static metric {metric}
```

`show ip rip` on `red_r3` shows `S(r) {vmnet}` — with metric 1 in its own table: metric {metric}
is that of the **updates** — and `red_r2` learns it with {metric_plus_1}. A route added with
`ip route add` under Linux would be a kernel route (`proto boot`): `redistribute static` would not
announce it (`redistribute kernel` would be needed), and the evaluation does not count it.

Evaluation: `static_route_r3` (2 points: `red_r3` has a static route of FRR, `proto static` in
`ip route`, to `vmnet` through `red_hv`), `static_redistributed` (3: `red_r2` learns it through
RIP), `static_metric` (1: metric {metric_plus_1} in the RIP table of `red_r2`), `static_pings` (2:
`red_h2` reaches `vm`).
""",
    """
- code de la route vers `vmnet` dans `show ip rip` sur `red_r3` : @@{static_code:>R(n)|R(s)|S(r)|C(r)}@@
- métrique avec laquelle `red_r3` l'annoncerait si `metric` n'était pas précisé :
  @@{default_redistribution_metric:[0-9]+}@@
""": """
- code of the route to `vmnet` in `show ip rip` on `red_r3`: @@{static_code:>R(n)|R(s)|S(r)|C(r)}@@
- metric with which `red_r3` would announce it if `metric` were not given:
  @@{default_redistribution_metric:[0-9]+}@@
""",
    "route statique de FRR de red_r3 vers vmnet par red_hv": "static route of FRR of red_r3 to vmnet through red_hv",
    "red_r2 apprend vmnet par RIP": "red_r2 learns vmnet through RIP",
    "red_h2 joint vm": "red_h2 reaches vm",
    "Partie 7 — Métriques et choix des chemins (site met)": "Part 7 — Metrics and choice of paths (site met)",
    "Métriques et choix des chemins (site met)": "Metrics and choice of paths (site met)",
    """
Le site `met` est un anneau `met_r1` – `met_r2` – `met_r3` – `met_r4`, où RIP tourne déjà partout. Le
lien `met_l13` relie directement `met_r1` et `met_r3`, mais c'est un lien **lent**, prévu comme
secours. `met_r1` dessert le réseau `met_lan1` de l'hôte `met_h1`, `met_r3` le réseau `met_lan3`.

Depuis `met_r1`, comparez `ping met_r3-eth1` (par le lien `met_l13`) et `ping met_r2` : `met_l13` est
un lien lent. Pourtant `traceroute -n met_r3` depuis `met_h1` montre que le trafic entre `met_lan1` et
`met_lan3` l'emprunte : pourquoi ?

- Sur `met_r1` et sur `met_r3`, ajoutez **{offset}** à la métrique de toutes les routes **annoncées
  sur `met_l13`** (une `offset-list` en sortie, section @@ref:tuning@@). Ne retirez pas `met_l13` de
  RIP : il doit rester disponible comme chemin de secours.
- Les deux chemins de l'anneau, par `met_r2` et par `met_r4`, ont alors la même métrique : sur `met_r1`
  et sur `met_r3`, autorisez RIP à installer les deux.

Vérifiez avec `show ip rip` et `ip route` sur `met_r1` (deux prochains sauts vers `met_lan3`) et avec
`traceroute` de `met_h1` vers `met_r3`. Pour éprouver le secours, coupez sur `met_r1` les interfaces de
`met_l12` et de `met_l14` (`ip link set eth1 down`, `ip link set eth3 down`) : après le *timeout*, le
trafic doit passer par `met_l13`. **Rétablissez-les ensuite** (`ip link set eth1 up`,
`ip link set eth3 up`) : l'évaluation lit l'anneau en état de marche.
""": """
The `met` site is a ring `met_r1` – `met_r2` – `met_r3` – `met_r4`, where RIP already runs
everywhere. The link `met_l13` connects `met_r1` and `met_r3` directly, but it is a **slow** link,
meant as a backup. `met_r1` serves the network `met_lan1` of the host `met_h1`, `met_r3` the network
`met_lan3`.

From `met_r1`, compare `ping met_r3-eth1` (through the link `met_l13`) and `ping met_r2`: `met_l13`
is a slow link. Yet `traceroute -n met_r3` from `met_h1` shows that the traffic between `met_lan1`
and `met_lan3` takes it: why?

- On `met_r1` and on `met_r3`, add **{offset}** to the metric of all the routes **announced on
  `met_l13`** (an outgoing `offset-list`, section @@ref:tuning@@). Do not remove `met_l13` from RIP:
  it must remain available as a backup path.
- The two paths of the ring, through `met_r2` and through `met_r4`, then have the same metric: on
  `met_r1` and on `met_r3`, allow RIP to install both.

Check with `show ip rip` and `ip route` on `met_r1` (two next hops to `met_lan3`) and with
`traceroute` from `met_h1` to `met_r3`. To test the backup, shut down on `met_r1` the interfaces of
`met_l12` and `met_l14` (`ip link set eth1 down`, `ip link set eth3 down`): after the *timeout*, the
traffic must go through `met_l13`. **Then bring them back up** (`ip link set eth1 up`,
`ip link set eth3 up`): the evaluation reads the ring in working order.
""",
    """
**Solution.** RIP compte les sauts : par `met_l13`, `met_lan3` est à 2 sauts de `met_r1`, contre 3 par
l'anneau. Sur `met_r1` (interface `{r1_if}`) et sur `met_r3` (interface `{r3_if}`) :

```
! met_r1
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r1_if}
 allow-ecmp
!
! met_r3
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r3_if}
 allow-ecmp
```

`met_r3` annonce désormais `met_lan3` sur `met_l13` avec la métrique {announced} : pour `met_r1`, le
chemin direct vaut {backup}, l'anneau 3. `ip route show {lan3}` sur `met_r1` affiche deux `nexthop`,
`{r2_l12}` (`met_r2`) et `{r4_l14}` (`met_r4`). Un décalage en entrée (`in`) aurait le même effet sur
les tables, mais c'est l'annonce qui est demandée et évaluée. Une route déjà apprise par `met_l13` cède
la place à l'anneau en une ou deux périodes, sans rien faire d'autre (mesuré : un prochain saut de
l'anneau 40 s après la commande, les deux 75 s après ; `clear ip rip` n'est pas nécessaire).

Évaluation : `backup_offset_r1` et `backup_offset_r3` (2 points chacun : sur `met_l13`, le routeur
annonce son LAN avec la métrique {announced}), `backup_path_r1` et `backup_path_r3` (2 chacun : la route
vers le LAN d'en face ne passe plus par `met_l13`, qui l'annonce toujours avec une métrique inférieure à
16), `ecmp_r1` et `ecmp_r3` (2 chacun : les deux prochains sauts de l'anneau).
""": """
**Solution.** RIP counts hops: through `met_l13`, `met_lan3` is 2 hops from `met_r1`, against 3
through the ring. On `met_r1` (interface `{r1_if}`) and on `met_r3` (interface `{r3_if}`):

```
! met_r1
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r1_if}
 allow-ecmp
!
! met_r3
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r3_if}
 allow-ecmp
```

`met_r3` now announces `met_lan3` on `met_l13` with metric {announced}: for `met_r1`, the direct path
is worth {backup}, the ring 3. `ip route show {lan3}` on `met_r1` shows two `nexthop`, `{r2_l12}`
(`met_r2`) and `{r4_l14}` (`met_r4`). An offset on input (`in`) would have the same effect on the
tables, but the update is what is asked for and graded. A route already learned through `met_l13`
gives way to the ring within one or two update periods, with nothing else to do (measured: one next
hop of the ring 40 s after the command, both 75 s after; `clear ip rip` is not needed).

Evaluation: `backup_offset_r1` and `backup_offset_r3` (2 points each: on `met_l13`, the router
announces its LAN with metric {announced}), `backup_path_r1` and `backup_path_r3` (2 each: the route
to the opposite LAN no longer goes through `met_l13`, which still announces it with a metric below
16), `ecmp_r1` and `ecmp_r3` (2 each: the two next hops of the ring).
""",
    """
Après ces réglages, sur `met_r1` :

- métrique de la route vers `met_lan3` : @@{metric_ring:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{nexthops:[0-9]+}@@
- métrique qu'aurait la route vers `met_lan3` si elle passait par `met_l13` : @@{metric_backup:[0-9]+}@@
""": """
After these settings, on `met_r1`:

- metric of the route to `met_lan3`: @@{metric_ring:[0-9]+}@@
- number of next hops of this route: @@{nexthops:[0-9]+}@@
- metric the route to `met_lan3` would have if it went through `met_l13`: @@{metric_backup:[0-9]+}@@
""",
    """
**Solution.** Métrique **3** par l'anneau, avec **2** prochains sauts ; par `met_l13`, la route
vaudrait **{backup}** (1 pour `met_lan3` sur `met_r3`, plus {offset} en sortie de `met_r3`, plus 1 à la
réception par `met_r1`).

Évaluation : `backup_answers` (3 points : 1 par réponse).
""": """
**Solution.** Metric **3** through the ring, with **2** next hops; through `met_l13`, the route
would be worth **{backup}** (1 for `met_lan3` on `met_r3`, plus {offset} on output of `met_r3`,
plus 1 on reception by `met_r1`).

Evaluation: `backup_answers` (3 points: 1 per answer).
""",
    "pénalité des routes annoncées par {r} sur met_l13": "penalty of the routes announced by {r} on met_l13",
    "{r} joint {lan} par l'anneau, met_l13 restant en secours": "{r} reaches {lan} through the ring, met_l13 remaining as backup",
    "{r} répartit le trafic vers {lan} entre met_r2 et met_r4": "{r} shares the traffic to {lan} between met_r2 and met_r4",
    "Partie 8 — Sécurité (site sec)": "Part 8 — Security (site sec)",
    "Sécurité (site sec)": "Security (site sec)",
    """
Le site `sec` a deux routeurs, `sec_r1` et `sec_r2`, reliés par le lien `sec_l12`. RIP y tourne déjà
partout, et l'interface `eth0` de `sec_r2`, sur son réseau d'hôtes `sec_lan2`, est passive.

**Authentifier le lien entre les routeurs.** Sur `sec_l12`, authentifiez les annonces RIP en **MD5**
avec un trousseau de clés (de nom quelconque) contenant la clé numéro **{key_id}**, de secret `{secret}`
(section @@ref:security@@). Tant qu'une seule extrémité est configurée, chacun des deux routeurs rejette
les annonces de l'autre. Contrôlez avec `tcpdump -v`, qui affiche l'en-tête d'authentification, et avec
la colonne *BadPackets* de `show ip rip status`.

**Un intrus.** Un réseau qui ne figure pas dans le plan d'adressage est présent dans les tables de
`sec_r1` et de `sec_r2`. Trouvez quelle machine l'annonce, et sur quel réseau (colonne *From* de
`show ip rip`, puis `tcpdump`). Faites ensuite en sorte que les routeurs **ignorent ses annonces**, tout
en continuant à annoncer le réseau où elle se trouve. L'interface passive suffisait-elle ?
""": """
The `sec` site has two routers, `sec_r1` and `sec_r2`, connected by the link `sec_l12`. RIP already
runs everywhere there, and interface `eth0` of `sec_r2`, on its host network `sec_lan2`, is passive.

**Authenticating the link between the routers.** On `sec_l12`, authenticate the RIP updates with
**MD5** using a key chain (any name) holding key number **{key_id}**, with secret `{secret}`
(section @@ref:security@@). As long as only one end is configured, each of the two routers rejects
the updates of the other. Check with `tcpdump -v`, which shows the authentication header, and with
the *BadPackets* column of `show ip rip status`.

**A rogue speaker.** A network that is not in the addressing plan is present in the tables of `sec_r1`
and of `sec_r2`. Find which machine announces it, and on which network (*From* column of
`show ip rip`, then `tcpdump`). Then make the routers **ignore its updates**, while still announcing
the network where it is. Was the passive interface enough?
""",
    """
**Solution.** Sur `sec_r1` et sur `sec_r2`, le trousseau puis l'interface `eth1` du lien :

```
key chain {chain}
 key {key_id}
  key-string {secret}
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain {chain}
```

Avec `ip rip authentication string {secret}` à la place du trousseau, les annonces portent le
numéro de clé 1 et non {key_id} : un voisin configuré avec le trousseau les rejette, et
l'évaluation ne les compte pas.

L'intrus est `{intruder}`, une machine de `sec_lan2` (cachée sur le schéma) qui annonce `{ghost}` :
`show ip rip` sur `sec_r2` donne `R(n) {ghost}` *From* `{intruder}`, et `tcpdump -ni eth0 udp port 520`
sur `sec_r2` montre ses annonces. L'interface `eth0` de `sec_r2` est passive, mais elle écoute toujours.
Sur `sec_r2` :

```
interface eth0
 ip rip receive version none
```

puis `clear ip rip` sur les deux routeurs (ou attendre le *timeout*). Autres solutions acceptées : ne
plus activer RIP sur `eth0` (`no network {lan2}`) et annoncer le LAN avec `redistribute connected` ; un
filtre en entrée (`distribute-list prefix … in eth0`) ; l'authentification sur `eth0`.

Évaluation : `auth_l12` (8 points : 4 par extrémité dont les annonces entendues sur le lien portent une
empreinte MD5 valide pour la clé {key_id}), `rogue_ignored` (7 : `sec_r2` refuse ce qu'il reçoit sur `eth0`
(RIP retiré de l'interface, `receive version none`, authentification ou filtre en entrée), `{ghost}`
n'est plus dans la table de routage des deux routeurs et `sec_r1` apprend toujours `sec_lan2` par RIP ;
l'absence seule ne suffit pas : juste après le démarrage, `sec_r2` n'a pas encore entendu l'intrus).
""": """
**Solution.** On `sec_r1` and on `sec_r2`, the key chain then interface `eth1` of the link:

```
key chain {chain}
 key {key_id}
  key-string {secret}
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain {chain}
```

With `ip rip authentication string {secret}` instead of the key chain, the updates carry key number
1 and not {key_id}: a neighbour configured with the key chain rejects them, and the evaluation does
not count them.

The intruder is `{intruder}`, a machine of `sec_lan2` (hidden in the schema) that announces
`{ghost}`: `show ip rip` on `sec_r2` gives `R(n) {ghost}` *From* `{intruder}`, and
`tcpdump -ni eth0 udp port 520` on `sec_r2` shows its updates. Interface `eth0` of `sec_r2` is
passive, but it still listens. On `sec_r2`:

```
interface eth0
 ip rip receive version none
```

then `clear ip rip` on both routers (or wait for the *timeout*). Other accepted solutions: no longer
enabling RIP on `eth0` (`no network {lan2}`) and announcing the LAN with `redistribute connected`; an
input filter (`distribute-list prefix … in eth0`); authentication on `eth0`.

Evaluation: `auth_l12` (8 points: 4 per end whose updates heard on the link carry an MD5 digest
valid for key {key_id}), `rogue_ignored` (7: `sec_r2` refuses what it receives on `eth0`
(RIP removed from the interface, `receive version none`, authentication or an inbound filter), `{ghost}`
is no longer in the routing table of the two routers and `sec_r1` still learns `sec_lan2` through RIP;
the absence alone is not enough: right after the start, `sec_r2` has not heard the intruder yet).
""",
    "Partie 9 — RIPng (bonus, site ng)": "Part 9 — RIPng (bonus, site ng)",
    "RIPng (bonus, site ng)": "RIPng (bonus, site ng)",
    """
Le site `ng` n'a que des adresses IPv6 (voir le plan d'adressage) : `ng_r1` dessert le réseau `ng_lan1`
de l'hôte `ng_h1`, `ng_r2` le réseau `ng_lan2`. Aucune route n'y est échangée : depuis `ng_h1`,
`ping ng_r2` (`{r2}`) échoue.

Activez **RIPng** sur les deux routeurs, sur toutes leurs interfaces (section @@ref:ripng@@). Vérifiez
avec `show ipv6 ripng`, `ip -6 route` et `ping ng_r2` depuis `ng_h1`.
""": """
The `ng` site only has IPv6 addresses (see the addressing plan): `ng_r1` serves the network
`ng_lan1` of the host `ng_h1`, `ng_r2` the network `ng_lan2`. No route is exchanged there: from
`ng_h1`, `ping ng_r2` (`{r2}`) fails.

Enable **RIPng** on the two routers, on all their interfaces (section @@ref:ripng@@). Check with
`show ipv6 ripng`, `ip -6 route` and `ping ng_r2` from `ng_h1`.
""",
    """
**Solution.** Sur `ng_r1` et sur `ng_r2` :

```
router ripng
 network eth0
 network eth1
```

`ip -6 route` montre le préfixe du LAN d'en face avec `proto ripng` et un prochain saut lien-local
(`via fe80::… dev eth1`).

Évaluation (points de bonus) : `ripng_routes` (4 : 2 par routeur qui apprend par RIPng le LAN de
l'autre), `ripng_pings` (2 : `ng_h1` joint `ng_r2` en IPv6).
""": """
**Solution.** On `ng_r1` and on `ng_r2`:

```
router ripng
 network eth0
 network eth1
```

`ip -6 route` shows the prefix of the opposite LAN with `proto ripng` and a link-local next hop
(`via fe80::… dev eth1`).

Evaluation (bonus points): `ripng_routes` (4: 2 per router that learns the LAN of the other through
RIPng), `ripng_pings` (2: `ng_h1` reaches `ng_r2` in IPv6).
""",
    "chaque routeur du site ng apprend par RIPng le LAN de l'autre": "each router of the ng site learns the LAN of the other through RIPng",
    "ng_h1 joint ng_r2 en IPv6": "ng_h1 reaches ng_r2 in IPv6",
}, 'de': {
    "RIP : routage dynamique": "RIP: dynamisches Routing",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Le routage à vecteur de distance": "Distanzvektor-Routing",
    """
**RIP** (*Routing Information Protocol* ; RFC 1058 pour la version 1, RFC 2453 pour la version 2)
est le plus ancien des protocoles de routage **dynamique** encore en usage. C'est un protocole
**intérieur** (IGP), fait pour un petit domaine administré par une seule équipe, et un protocole à
**vecteur de distance** :

- un routeur ne connaît pas la carte du réseau : il sait seulement, pour chaque destination, **à
  quelle distance** elle se trouve et **par quel voisin** l'atteindre ;
- périodiquement, chaque routeur envoie à ses voisins directs la liste de ses destinations avec
  leur distance : son *vecteur de distances* ;
- à la réception, le routeur **ajoute 1** à chaque distance annoncée (le saut pour atteindre le
  voisin) et garde, pour chaque destination, l'annonce la plus courte ; le voisin qui l'a faite
  devient le **prochain saut** ;
- de proche en proche, tous les routeurs apprennent toutes les destinations : c'est l'algorithme
  de **Bellman-Ford** réparti.

Un protocole à **état de liens** comme OSPF procède autrement : chaque routeur reçoit la
description de tous les liens et calcule lui-même les plus courts chemins. RIP est plus simple
(presque rien à configurer, peu de calcul) mais il converge lentement et ne passe pas à l'échelle.

### @@sec:metric@@ La métrique : le nombre de sauts

La distance de RIP est un **nombre de sauts** (*hop count*) : un réseau directement connecté est
annoncé avec la métrique **1**, et chaque routeur traversé ajoute 1. La métrique ne tient compte
ni du débit ni du délai des liens : un chemin de deux sauts par un lien lent est préféré à un
chemin de trois sauts par des liens rapides.

La valeur **16** signifie « **infini** » : la destination est inaccessible. Un chemin compte donc
au plus 15 sauts, ce qui limite la taille d'un domaine RIP. Cette limite, très basse, est voulue :
elle borne la durée des boucles (section @@ref:loops@@).

Entre deux routes de même métrique vers une destination, RIP garde la première apprise ; il peut
aussi les installer toutes les deux (section @@ref:tuning@@).
""": """
**RIP** (*Routing Information Protocol*; RFC 1058 für Version 1, RFC 2453 für Version 2)
ist das älteste noch eingesetzte Protokoll für **dynamisches** Routing. Es ist ein
**internes** Protokoll (IGP), gedacht für eine kleine Domäne, die von einem einzigen Team verwaltet wird, und ein
**Distanzvektorprotokoll**:

- ein Router kennt die Karte des Netzes nicht: Er weiß für jedes Ziel nur, **wie weit**
  es entfernt ist und **über welchen Nachbarn** es zu erreichen ist;
- periodisch sendet jeder Router seinen direkten Nachbarn die Liste seiner Ziele mit
  ihrer Distanz: seinen *Distanzvektor*;
- beim Empfang **addiert** der Router **1** zu jeder angekündigten Distanz (der Hop zum
  Nachbarn) und behält für jedes Ziel die kürzeste Ankündigung; der Nachbar, der sie gesendet hat,
  wird zum **Next Hop**;
- Schritt für Schritt lernen alle Router alle Ziele: Das ist der verteilte
  **Bellman-Ford**-Algorithmus.

Ein **Link-State**-Protokoll wie OSPF geht anders vor: Jeder Router erhält die
Beschreibung aller Links und berechnet die kürzesten Pfade selbst. RIP ist einfacher
(fast nichts zu konfigurieren, wenig Rechenaufwand), konvergiert aber langsam und skaliert nicht.

### @@sec:metric@@ Die Metrik: die Hop-Anzahl

Die Distanz von RIP ist eine **Hop-Anzahl** (*hop count*): Ein direkt angeschlossenes Netz wird
mit der Metrik **1** angekündigt, und jeder durchlaufene Router addiert 1. Die Metrik berücksichtigt
weder die Bandbreite noch die Verzögerung der Links: Ein Pfad mit zwei Hops über einen langsamen Link wird
einem Pfad mit drei Hops über schnelle Links vorgezogen.

Der Wert **16** bedeutet „**unendlich**“: Das Ziel ist unerreichbar. Ein Pfad hat also
höchstens 15 Hops, was die Größe einer RIP-Domäne begrenzt. Diese sehr niedrige Grenze ist gewollt:
Sie begrenzt die Dauer von Schleifen (Abschnitt @@ref:loops@@).

Von zwei Routen mit gleicher Metrik zu einem Ziel behält RIP die zuerst gelernte; es kann
auch beide installieren (Abschnitt @@ref:tuning@@).
""",
    "Les messages RIP": "Die RIP-Nachrichten",
    """
RIP est transporté par **UDP**, port **520** (source et destination). Il n'a que deux messages :

- la **requête** (*request*, commande 1) : « envoie-moi ta table » ; un routeur en émet une au
  démarrage de RIP sur une interface, pour ne pas attendre la prochaine annonce de ses voisins, et
  de nouveau quand les drapeaux de l'interface changent. Lancer `tcpdump` sur une interface d'un
  routeur la passe en mode promiscuité : la capture commence donc par une requête du routeur, puis la
  réponse de son voisin, adressée au routeur lui-même et non à 224.0.0.9 (`tcpdump -p` n'active pas
  ce mode) ;
- la **réponse** (*response*, commande 2) : une liste de routes. C'est la réponse à une requête,
  mais aussi l'**annonce périodique** que chaque routeur envoie spontanément, et la **mise à jour
  déclenchée** (*triggered update*) envoyée dès qu'une route change, sans attendre la période
  (elle ne contient alors que les routes modifiées).

Un message contient au plus 25 routes ; une table plus longue est envoyée en plusieurs messages.
Chaque route occupe 20 octets :

| champ | taille | rôle |
|-------|--------|------|
| famille d'adresses | 2 octets | 2 pour IPv4 |
| étiquette (route tag) | 2 octets | marque libre, RIPv2 seulement |
| adresse | 4 octets | le réseau annoncé |
| masque | 4 octets | RIPv2 seulement |
| prochain saut | 4 octets | RIPv2 seulement ; 0.0.0.0 : l'émetteur lui-même |
| métrique | 4 octets | 1 à 16 |

### @@sec:versions@@ RIPv1 et RIPv2

| | RIPv1 | RIPv2 |
|---|-------|-------|
| destination des annonces | diffusion sur le réseau du lien (192.0.2.255 pour 192.0.2.0/24) | multidiffusion 224.0.0.9 |
| masque dans les annonces | non : routage par classes A, B, C | oui : sous-réseaux de taille quelconque |
| authentification | non | oui (mot de passe en clair ou MD5) |

RIPv1 ne transporte pas de masque : il ne sait pas annoncer `10.0.2.0/24` et `10.0.12.0/30` dans
le même domaine. On utilise donc toujours **RIPv2** ; ses annonces, envoyées à l'adresse de
groupe **224.0.0.9** avec un TTL de 1, ne dérangent que les routeurs RIP du lien et ne sont jamais
routées.

Pour observer les messages : `tcpdump -ni eth1 -v udp port 520`. Avec `-v`, `tcpdump` affiche le
type du message et, pour chaque route, le préfixe, la métrique et le prochain saut.
""": """
RIP wird über **UDP** transportiert, Port **520** (Quelle und Ziel). Es kennt nur zwei Nachrichten:

- die **Anfrage** (*request*, Befehl 1): „schick mir deine Tabelle“; ein Router sendet eine beim
  Start von RIP auf einem Interface, um nicht auf die nächste Ankündigung seiner Nachbarn zu warten,
  und erneut, wenn sich die Flags des Interfaces ändern. `tcpdump` auf einem Interface eines Routers
  versetzt es in den Promiscuous-Modus: Die Aufzeichnung beginnt daher mit einer Anfrage des Routers,
  dann der Antwort seines Nachbarn, die an den Router selbst und nicht an 224.0.0.9 geht (`tcpdump -p`
  schaltet diesen Modus nicht ein);
- die **Antwort** (*response*, Befehl 2): eine Liste von Routen. Sie ist die Antwort auf eine Anfrage,
  aber auch die **periodische Ankündigung**, die jeder Router von sich aus sendet, und das **ausgelöste
  Update** (*triggered update*), das gesendet wird, sobald sich eine Route ändert, ohne das Intervall abzuwarten
  (es enthält dann nur die geänderten Routen).

Eine Nachricht enthält höchstens 25 Routen; eine längere Tabelle wird in mehreren Nachrichten gesendet.
Jede Route belegt 20 Bytes:

| Feld | Größe | Aufgabe |
|-------|--------|------|
| Adressfamilie | 2 Bytes | 2 für IPv4 |
| Markierung (route tag) | 2 Bytes | frei verwendbare Kennzeichnung, nur RIPv2 |
| Adresse | 4 Bytes | das angekündigte Netz |
| Maske | 4 Bytes | nur RIPv2 |
| Next Hop | 4 Bytes | nur RIPv2; 0.0.0.0: der Absender selbst |
| Metrik | 4 Bytes | 1 bis 16 |

### @@sec:versions@@ RIPv1 und RIPv2

| | RIPv1 | RIPv2 |
|---|-------|-------|
| Ziel der Ankündigungen | Broadcast im Netz des Links (192.0.2.255 für 192.0.2.0/24) | Multicast 224.0.0.9 |
| Maske in den Ankündigungen | nein: klassenbasiertes Routing (Klassen A, B, C) | ja: Subnetze beliebiger Größe |
| Authentifizierung | nein | ja (Klartextpasswort oder MD5) |

RIPv1 überträgt keine Maske: Es kann `10.0.2.0/24` und `10.0.12.0/30` nicht in
derselben Domäne ankündigen. Man verwendet daher immer **RIPv2**; seine Ankündigungen, die an die
Gruppenadresse **224.0.0.9** mit einer TTL von 1 gesendet werden, stören nur die RIP-Router des Links und werden nie
geroutet.

Um die Nachrichten zu beobachten: `tcpdump -ni eth1 -v udp port 520`. Mit `-v` zeigt `tcpdump` den
Typ der Nachricht und für jede Route das Präfix, die Metrik und den Next Hop an.
""",
    "Les temporisateurs": "Die Timer",
    """
Trois durées règlent la vie d'une route apprise par RIP :

| temporisateur | valeur par défaut | rôle |
|---------------|-------------------|------|
| update | 30 s | période des annonces ; chaque routeur la fait varier un peu pour que les routeurs ne se synchronisent pas |
| timeout | 180 s | durée de validité d'une route : il est réarmé à chaque annonce qui la confirme |
| garbage | 120 s | durée pendant laquelle une route devenue invalide est encore annoncée, avec la métrique 16, avant d'être oubliée |

Une route qui n'est plus confirmée pendant le *timeout* (six annonces manquées) devient
**invalide** : elle quitte la table de routage et sa métrique passe à 16. Le routeur continue à
l'annoncer ainsi pendant le *garbage*, pour que ses voisins apprennent sa disparition, puis il
l'efface.

Deux pannes se comportent donc très différemment :

- une interface qui **tombe** sur le routeur lui-même (câble débranché, `ip link set … down`) est
  vue tout de suite : ses routes sont invalidées et une mise à jour déclenchée part aussitôt ;
- une panne **silencieuse** — le voisin s'arrête, ou le lien est coupé plus loin alors que
  l'interface reste active — n'est détectée que par l'absence d'annonces, au bout du *timeout* :
  trois minutes avec les valeurs par défaut, comptées depuis la dernière annonce reçue. Un autre
  chemin n'est adopté qu'à l'annonce suivante du voisin qui le propose : la coupure dure donc jusqu'à
  une période de plus.

Des temporisateurs plus courts accélèrent la détection au prix d'annonces plus fréquentes. Ils
doivent être **identiques sur tous les routeurs** du domaine : un routeur dont le *timeout* est
plus court que la période de ses voisins perd ses routes entre deux annonces.

Avec FRR, les trois durées se règlent ensemble, en secondes, sous `router rip` :
`timers basic <update> <timeout> <garbage>` (par exemple `timers basic 10 60 40`).
`show ip rip status` affiche les valeurs en vigueur (*Sending updates every …*, *Timeout after …*,
*garbage collect after …*).
""": """
Drei Zeitspannen bestimmen das Leben einer über RIP gelernten Route:

| Timer | Standardwert | Aufgabe |
|---------------|-------------------|------|
| update | 30 s | Intervall der Ankündigungen; jeder Router variiert es ein wenig, damit sich die Router nicht synchronisieren |
| timeout | 180 s | Gültigkeitsdauer einer Route: Er wird bei jeder Ankündigung, die sie bestätigt, neu gestartet |
| garbage | 120 s | Zeitspanne, während der eine ungültig gewordene Route noch mit der Metrik 16 angekündigt wird, bevor sie vergessen wird |

Eine Route, die während des *timeout* nicht mehr bestätigt wird (sechs verpasste Ankündigungen), wird
**ungültig**: Sie verlässt die Routingtabelle, und ihre Metrik geht auf 16. Der Router kündigt sie
während der *garbage*-Zeit weiter so an, damit seine Nachbarn von ihrem Verschwinden erfahren, und
löscht sie dann.

Zwei Fehler verhalten sich daher sehr unterschiedlich:

- ein Interface, das auf dem Router selbst **ausfällt** (Kabel gezogen, `ip link set … down`), wird
  sofort bemerkt: Seine Routen werden für ungültig erklärt, und ein ausgelöstes Update geht sofort hinaus;
- ein **stiller** Fehler — der Nachbar stoppt, oder der Link ist weiter entfernt unterbrochen, während
  das Interface aktiv bleibt — wird nur am Ausbleiben der Ankündigungen erkannt, nach Ablauf des *timeout*:
  drei Minuten mit den Standardwerten, gezählt ab der letzten empfangenen Ankündigung. Ein anderer
  Pfad wird erst mit der nächsten Ankündigung des Nachbarn übernommen, der ihn anbietet: Die
  Unterbrechung dauert daher bis zu ein Intervall länger.

Kürzere Timer beschleunigen die Erkennung auf Kosten häufigerer Ankündigungen. Sie
müssen **auf allen Routern** der Domäne **identisch** sein: Ein Router, dessen *timeout*
kürzer ist als das Intervall seiner Nachbarn, verliert seine Routen zwischen zwei Ankündigungen.

Mit FRR werden die drei Zeiten gemeinsam, in Sekunden, unter `router rip` eingestellt:
`timers basic <update> <timeout> <garbage>` (zum Beispiel `timers basic 10 60 40`).
`show ip rip status` zeigt die geltenden Werte (*Sending updates every …*, *Timeout after …*,
*garbage collect after …*).
""",
    "Boucles et comptage à l'infini": "Schleifen und Zählen bis unendlich",
    """
Un routeur à vecteur de distance croit ce que ses voisins lui disent, sans savoir par où passent
leurs routes. Après une panne, cela peut créer une **boucle**. Soit trois routeurs en ligne,
A — B — C, et un réseau N derrière C : C annonce N avec la métrique 1, B l'apprend avec 2, A avec 3.

1. Le lien B — C tombe : B invalide sa route vers N.
2. Mais A annonce toujours « N, métrique 3 » — une route qui passait par B. Si cette annonce
   arrive à B avant que B ait prévenu A, B croit avoir trouvé un autre chemin : il installe « N
   par A, métrique 4 ».
3. B annonce N avec 4 : A, dont le prochain saut est B, passe à 5 ; puis B passe à 6, etc.

Pendant ce temps, les paquets destinés à N rebondissent entre A et B jusqu'à l'expiration de leur
TTL. Les métriques montent d'une unité par échange : c'est le **comptage à l'infini**, qui ne
s'arrête que lorsque la métrique atteint 16. D'où l'intérêt d'un « infini » aussi petit.

RIP combine plusieurs remèdes :

- l'**horizon partagé** (*split horizon*) : un routeur n'annonce jamais une route sur l'interface
  par laquelle il l'a apprise. A n'annonce pas N à B : la boucle à deux routeurs ne peut pas se
  former. C'est le comportement par défaut ;
- l'**empoisonnement inverse** (*poisoned reverse*) : au lieu de se taire, le routeur annonce ces
  routes sur l'interface d'où elles viennent avec la métrique **16**. Le voisin est sûr de ne pas
  les utiliser, sans attendre un *timeout* ; les annonces sont plus longues ;
- l'**empoisonnement de route** (*route poisoning*) : une route perdue est annoncée avec la
  métrique 16 au lieu de simplement disparaître des annonces ;
- les **mises à jour déclenchées**, qui propagent une mauvaise nouvelle sans attendre la période.

Aucun de ces mécanismes n'empêche une boucle entre **trois routeurs ou plus** (A apprend la route
de B, qui la tient de C, qui la tient de A) : le comptage à l'infini y reste possible, et c'est
la limite à 16 qui y met fin.
""": """
Ein Distanzvektor-Router glaubt, was ihm seine Nachbarn sagen, ohne zu wissen, wo
ihre Routen entlangführen. Nach einem Ausfall kann das eine **Schleife** erzeugen. Nehmen wir drei Router in einer Reihe,
A — B — C, und ein Netz N hinter C: C kündigt N mit der Metrik 1 an, B lernt es mit 2, A mit 3.

1. Der Link B — C fällt aus: B erklärt seine Route zu N für ungültig.
2. Aber A kündigt immer noch „N, Metrik 3“ an — eine Route, die über B führte. Kommt diese Ankündigung
   bei B an, bevor B A benachrichtigt hat, glaubt B, einen anderen Pfad gefunden zu haben: Er installiert „N
   über A, Metrik 4“.
3. B kündigt N mit 4 an: A, dessen Next Hop B ist, geht auf 5; dann geht B auf 6 usw.

Währenddessen pendeln die Pakete für N zwischen A und B hin und her, bis ihre
TTL abläuft. Die Metriken steigen bei jedem Austausch um eins: Das ist das **Zählen bis unendlich** (*counting to infinity*), das
erst endet, wenn die Metrik 16 erreicht. Daher der Nutzen eines so kleinen „Unendlich“.

RIP kombiniert mehrere Abhilfen:

- **Split Horizon** (*geteilter Horizont*): Ein Router kündigt eine Route nie auf dem Interface an,
  über das er sie gelernt hat. A kündigt N nicht an B an: Die Schleife aus zwei Routern kann sich nicht
  bilden. Das ist das Standardverhalten;
- **Poisoned Reverse** (*vergifteter Rückweg*): Statt zu schweigen, kündigt der Router diese
  Routen auf dem Interface, von dem sie kommen, mit der Metrik **16** an. Der Nachbar verwendet sie mit Sicherheit
  nicht, ohne einen *timeout* abzuwarten; die Ankündigungen werden länger;
- **Route Poisoning** (*Routenvergiftung*): Eine verlorene Route wird mit der
  Metrik 16 angekündigt, statt einfach aus den Ankündigungen zu verschwinden;
- die **ausgelösten Updates**, die eine schlechte Nachricht verbreiten, ohne das Intervall abzuwarten.

Keiner dieser Mechanismen verhindert eine Schleife zwischen **drei oder mehr Routern** (A lernt die Route
von B, der sie von C hat, der sie von A hat): Dort bleibt das Zählen bis unendlich möglich, und es ist
die Grenze von 16, die es beendet.
""",
    "RIP avec FRR": "RIP mit FRR",
    """
**FRRouting** (FRR) est une suite de démons de routage pour Linux : `zebra` (l'interface avec le
noyau : il y installe les routes choisies), `staticd` (les routes statiques) et un démon par
protocole, ici `ripd` (RIP) et `ripngd` (RIPng). Les démons lancés sont choisis dans
`/etc/frr/daemons` (`systemctl status frr`). On les configure avec le shell **`vtysh`**, dont la
syntaxe est proche de celle des équipements Cisco :

```
vtysh                              # ouvre le shell (prompt : routeur#)
show running-config                # configuration courante
configure terminal                 # passe en mode configuration (prompt : routeur(config)#)
 router rip                        #   processus RIP (prompt : routeur(config-router)#)
  version 2                        #   n'émet et n'accepte que RIPv2
  network 192.0.2.0/24             #   active RIP sur les interfaces dont l'adresse est dans ce préfixe
  network eth1                     #   ... ou sur une interface désignée par son nom
  exit
 interface eth1                    #   réglages RIP d'une interface (prompt : routeur(config-if)#)
  ip rip split-horizon poisoned-reverse
  exit
 end                               # retour au mode privilégié
write                              # sauvegarde dans /etc/frr/frr.conf
```

La commande **`network`** fait deux choses à la fois : RIP **parle** sur les interfaces
concernées (il y envoie ses annonces et y écoute celles des voisins) et il **annonce le réseau**
de ces interfaces. On supprime une ligne de configuration en la préfixant par `no`
(`no network eth1`). Une commande peut aussi être passée depuis le shell Linux :
`vtysh -c "show ip rip"`.

Les commandes de ce TP, sous leur forme générale (`<…>` : une valeur à choisir, `[…]` : facultatif,
`a|b` : l'un ou l'autre ; `<interface>` est un nom comme `eth1`) :

```
router rip
 version <1|2>
 network <préfixe>|<interface>
 passive-interface <interface>
 default-information originate
 redistribute static|connected|kernel [metric <métrique>]
 offset-list <liste d'accès> in|out <décalage> [<interface>]
 allow-ecmp
 distribute-list prefix <liste de préfixes> in|out [<interface>]
 timers basic <update> <timeout> <garbage>
interface <interface>
 ip rip split-horizon [poisoned-reverse]
 ip rip receive version 1|2|none
 ip rip authentication mode md5|text
 ip rip authentication key-chain <trousseau>
key chain <trousseau>
 key <numéro>
  key-string <secret>
access-list <nom> permit|deny <préfixe>|any
ip prefix-list <nom> permit|deny <préfixe> [le <longueur>]
ip route <préfixe> <prochain saut>
router ripng
 network <préfixe IPv6>|<interface>
```

Les sections qui suivent en donnent des exemples.

Commandes d'observation :

```
show ip rip                        # la table de RIP : routes, prochain saut, métrique, source, durée restante
show ip rip status                 # temporisateurs, interfaces, réseaux, voisins entendus
show ip route                      # table de routage complète (vue de zebra)
show ip route rip                  # ... limitée aux routes RIP
clear ip rip                       # oublie les routes apprises (mode privilégié)
```

Dans `show ip rip`, chaque ligne commence par un code : `R(n)` une route apprise d'un voisin
(colonne *From* ; la colonne *Time* décompte le *timeout*), `C(i)` le réseau d'une interface où
RIP est activé, `C(r)`, `S(r)` ou `K(r)` une route **redistribuée** (connectée, statique, du
noyau), `R(d)` la route par défaut que le routeur engendre lui-même.

Dans `show ip route`, une route RIP s'écrit `R>* 10.0.2.0/24 [120/2] via …` : **120** est la
**distance administrative** de RIP (la confiance accordée au protocole : 0 pour un réseau
connecté, 1 pour une route statique, 110 pour OSPF ; à destination égale, la plus petite gagne)
et **2** la métrique. Dans la table du noyau (`ip route`), ces routes portent `proto rip` ; la
valeur `metric 20` qu'on y lit est une priorité fixée par FRR, **pas** le nombre de sauts.

### @@sec:passive@@ Interfaces passives

Sur un réseau où il n'y a que des hôtes, les annonces RIP sont inutiles : personne ne les lit,
et elles renseignent quiconque écoute sur la topologie du site. Une interface **passive**
n'émet plus aucune annonce, mais son réseau reste annoncé sur les autres interfaces :

```
router rip
 passive-interface eth0
```

Attention : une interface passive **écoute encore** (section @@ref:security@@).

### @@sec:redistribution@@ Route par défaut et redistribution

RIP n'annonce spontanément que les réseaux des interfaces désignées par `network`. Pour le reste :

```
router rip
 default-information originate     # annonce la route par défaut 0.0.0.0/0 (routeur de sortie)
 redistribute static metric 3      # annonce les routes statiques de FRR, avec la métrique 3
 redistribute connected            # annonce tous les réseaux connectés, même sans `network`
```

**Redistribuer**, c'est injecter dans RIP des routes venues d'une autre source : routes statiques
(`ip route 198.51.100.0/24 192.0.2.7` en mode configuration : c'est une route de FRR, différente
d'une route ajoutée avec la commande Linux `ip route add`), réseaux connectés, autre protocole.
La métrique d'origine n'ayant pas de sens pour RIP, on la fixe avec `metric` ; à défaut, c'est 1.

### @@sec:tuning@@ Agir sur les métriques

Le nombre de sauts ignore la qualité des liens. Pour écarter un lien lent sans le retirer de RIP
— il doit rester un chemin de **secours** —, on alourdit ce qui y est annoncé avec une
**`offset-list`** :

```
access-list SLOW permit any        # les routes concernées : toutes
router rip
 offset-list SLOW out 4 eth2       # ajoute 4 à la métrique des routes annoncées par eth2
```

Avec `in`, le décalage s'applique aux routes reçues par l'interface. Le lien n'est plus choisi
que si les autres chemins disparaissent.

Quand deux chemins ont la **même métrique**, `allow-ecmp` (sous `router rip`) les installe tous
les deux : le trafic est réparti entre les prochains sauts (*Equal Cost Multi-Path*).
""": """
**FRRouting** (FRR) ist eine Sammlung von Routing-Daemons für Linux: `zebra` (die Schnittstelle zum
Kernel: Er installiert dort die gewählten Routen), `staticd` (die statischen Routen) und ein Daemon pro
Protokoll, hier `ripd` (RIP) und `ripngd` (RIPng). Die gestarteten Daemons werden in
`/etc/frr/daemons` ausgewählt (`systemctl status frr`). Man konfiguriert sie mit der Shell **`vtysh`**, deren
Syntax der von Cisco-Geräten ähnelt:

```
vtysh                              # öffnet die Shell (Prompt: router#)
show running-config                # aktuelle Konfiguration
configure terminal                 # wechselt in den Konfigurationsmodus (Prompt: router(config)#)
 router rip                        #   RIP-Prozess (Prompt: router(config-router)#)
  version 2                        #   sendet und akzeptiert nur RIPv2
  network 192.0.2.0/24             #   aktiviert RIP auf den Interfaces, deren Adresse in diesem Präfix liegt
  network eth1                     #   ... oder auf einem namentlich angegebenen Interface
  exit
 interface eth1                    #   RIP-Einstellungen eines Interface (Prompt: router(config-if)#)
  ip rip split-horizon poisoned-reverse
  exit
 end                               # zurück in den privilegierten Modus
write                              # speichert in /etc/frr/frr.conf
```

Der Befehl **`network`** bewirkt zweierlei auf einmal: RIP **spricht** auf den betroffenen Interfaces
(es sendet dort seine Ankündigungen und hört dort die der Nachbarn) und es **kündigt das Netz**
dieser Interfaces **an**. Eine Konfigurationszeile entfernt man, indem man ihr `no` voranstellt
(`no network eth1`). Ein Befehl kann auch aus der Linux-Shell abgesetzt werden:
`vtysh -c "show ip rip"`.

Die Befehle dieses Praktikums in ihrer allgemeinen Form (`<…>`: ein zu wählender Wert, `[…]`:
optional, `a|b`: das eine oder das andere; `<interface>` ist ein Name wie `eth1`):

```
router rip
 version <1|2>
 network <präfix>|<interface>
 passive-interface <interface>
 default-information originate
 redistribute static|connected|kernel [metric <metrik>]
 offset-list <access-liste> in|out <aufschlag> [<interface>]
 allow-ecmp
 distribute-list prefix <präfixliste> in|out [<interface>]
 timers basic <update> <timeout> <garbage>
interface <interface>
 ip rip split-horizon [poisoned-reverse]
 ip rip receive version 1|2|none
 ip rip authentication mode md5|text
 ip rip authentication key-chain <schlüsselbund>
key chain <schlüsselbund>
 key <nummer>
  key-string <geheimnis>
access-list <name> permit|deny <präfix>|any
ip prefix-list <name> permit|deny <präfix> [le <länge>]
ip route <präfix> <next-hop>
router ripng
 network <ipv6-präfix>|<interface>
```

Die folgenden Abschnitte geben Beispiele dafür.

Befehle zur Beobachtung:

```
show ip rip                        # die RIP-Tabelle: Routen, Next Hop, Metrik, Quelle, Restzeit
show ip rip status                 # Timer, Interfaces, Netze, gehörte Nachbarn
show ip route                      # vollständige Routingtabelle (Sicht von zebra)
show ip route rip                  # ... beschränkt auf die RIP-Routen
clear ip rip                       # vergisst die gelernten Routen (privilegierter Modus)
```

In `show ip rip` beginnt jede Zeile mit einem Code: `R(n)` eine von einem Nachbarn gelernte Route
(Spalte *From*; die Spalte *Time* zählt den *timeout* herunter), `C(i)` das Netz eines Interface, auf dem
RIP aktiviert ist, `C(r)`, `S(r)` oder `K(r)` eine **redistribuierte** Route (angeschlossen, statisch, aus dem
Kernel), `R(d)` die Default-Route, die der Router selbst erzeugt.

In `show ip route` sieht eine RIP-Route so aus: `R>* 10.0.2.0/24 [120/2] via …`: **120** ist die
**administrative Distanz** von RIP (das dem Protokoll entgegengebrachte Vertrauen: 0 für ein angeschlossenes
Netz, 1 für eine statische Route, 110 für OSPF; bei gleichem Ziel gewinnt die kleinste)
und **2** die Metrik. In der Tabelle des Kernels (`ip route`) tragen diese Routen `proto rip`; der
dort angezeigte Wert `metric 20` ist eine von FRR festgelegte Priorität, **nicht** die Hop-Anzahl.

### @@sec:passive@@ Passive Interfaces

In einem Netz, in dem es nur Hosts gibt, sind RIP-Ankündigungen nutzlos: Niemand liest sie,
und sie verraten jedem, der mithört, die Topologie des Standorts. Ein **passives** Interface
sendet keine Ankündigung mehr, sein Netz wird aber weiterhin auf den anderen Interfaces angekündigt:

```
router rip
 passive-interface eth0
```

Achtung: Ein passives Interface **hört weiterhin zu** (Abschnitt @@ref:security@@).

### @@sec:redistribution@@ Default-Route und Redistribution

RIP kündigt von sich aus nur die Netze der mit `network` ausgewählten Interfaces an. Für den Rest:

```
router rip
 default-information originate     # kündigt die Default-Route 0.0.0.0/0 an (Ausgangsrouter)
 redistribute static metric 3      # kündigt die statischen Routen von FRR mit der Metrik 3 an
 redistribute connected            # kündigt alle angeschlossenen Netze an, auch ohne `network`
```

**Redistribuieren** heißt, Routen aus einer anderen Quelle in RIP einzuspeisen: statische Routen
(`ip route 198.51.100.0/24 192.0.2.7` im Konfigurationsmodus: Das ist eine Route von FRR, nicht zu verwechseln mit
einer Route, die mit dem Linux-Befehl `ip route add` hinzugefügt wurde), angeschlossene Netze, ein anderes Protokoll.
Da die ursprüngliche Metrik für RIP keine Bedeutung hat, legt man sie mit `metric` fest; ohne Angabe ist sie 1.

### @@sec:tuning@@ Die Metriken beeinflussen

Die Hop-Anzahl ignoriert die Qualität der Links. Um einen langsamen Link zurückzustellen, ohne ihn aus RIP zu entfernen
— er soll ein **Backup**-Pfad bleiben —, macht man das, was über ihn angekündigt wird, mit einer
**`offset-list`** schwerer:

```
access-list SLOW permit any        # die betroffenen Routen: alle
router rip
 offset-list SLOW out 4 eth2       # addiert 4 zur Metrik der über eth2 angekündigten Routen
```

Mit `in` gilt der Aufschlag für die über das Interface empfangenen Routen. Der Link wird dann nur noch gewählt,
wenn die anderen Pfade verschwinden.

Wenn zwei Pfade die **gleiche Metrik** haben, installiert `allow-ecmp` (unter `router rip`) beide:
Der Verkehr wird auf die Next Hops verteilt (*Equal Cost Multi-Path*).
""",
    "Sécurité": "Sicherheit",
    """
Par défaut, un routeur RIP **croit n'importe quelle annonce** venant d'une machine d'un réseau
où RIP est activé : aucun voisin n'est déclaré, rien n'est vérifié. Un poste mal configuré — ou
malveillant — qui émet des annonces RIP peut donc injecter des routes dans tout le domaine :
détourner un préfixe vers lui, ou attirer tout le trafic sortant en annonçant une route par
défaut.

Une interface **passive ne protège pas** : elle n'émet plus, mais elle reçoit et accepte
toujours. Sur un réseau d'hôtes, où aucun routeur n'est attendu, on choisit donc l'une de ces
parades :

- ne pas activer RIP sur l'interface (pas de `network` pour elle) et annoncer son réseau avec
  `redistribute connected` ;
- garder `network` mais refuser ce qui arrive : `ip rip receive version none` sous l'interface ;
- filtrer les routes reçues : `distribute-list prefix NOM in eth0` sous `router rip`.

Entre routeurs, où il faut bien s'écouter, on **authentifie** les annonces (RIPv2 seulement).
Le mode `text` place un mot de passe en clair dans chaque message : il protège d'une erreur, pas
d'un attaquant qui écoute le lien. Le mode **MD5** n'envoie pas le secret mais une empreinte du
message calculée avec lui ; le message porte aussi le **numéro de la clé** utilisée, ce qui
permet d'en changer sans coupure. Les clés sont rangées dans un **trousseau** (*key chain*) :

```
key chain SITE                     # mode configuration
 key 5                             #   numéro de la clé : il doit être le même aux deux bouts
  key-string monSecret
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain SITE
```

Les deux extrémités d'un lien doivent avoir le même mode, le même numéro de clé et le même
secret ; sinon chacun rejette les annonces de l'autre, et les routes expirent au bout du
*timeout*. `show ip rip status` compte les paquets refusés de chaque source (*BadPackets*).
""": """
Standardmäßig **glaubt** ein RIP-Router **jeder beliebigen Ankündigung**, die von einer Maschine eines Netzes kommt,
in dem RIP aktiviert ist: Kein Nachbar wird deklariert, nichts wird geprüft. Ein falsch konfigurierter — oder
böswilliger — Rechner, der RIP-Ankündigungen sendet, kann daher Routen in die ganze Domäne einspeisen:
ein Präfix zu sich umleiten oder den gesamten ausgehenden Verkehr anziehen, indem er eine Default-Route
ankündigt.

Ein **passives** Interface **schützt nicht**: Es sendet nicht mehr, empfängt und akzeptiert aber
weiterhin. In einem Netz von Hosts, in dem kein Router erwartet wird, wählt man daher eine dieser
Gegenmaßnahmen:

- RIP auf dem Interface nicht aktivieren (kein `network` dafür) und sein Netz mit
  `redistribute connected` ankündigen;
- `network` beibehalten, aber das Ankommende ablehnen: `ip rip receive version none` unter dem Interface;
- die empfangenen Routen filtern: `distribute-list prefix NAME in eth0` unter `router rip`.

Zwischen Routern, die einander ja zuhören müssen, **authentifiziert** man die Ankündigungen (nur RIPv2).
Der Modus `text` setzt ein Klartextpasswort in jede Nachricht: Er schützt vor einem Versehen, nicht
vor einem Angreifer, der den Link abhört. Der Modus **MD5** sendet nicht das Geheimnis, sondern einen mit ihm
berechneten Hash der Nachricht; die Nachricht trägt außerdem die **Nummer des** verwendeten **Schlüssels**, was
einen Schlüsselwechsel ohne Unterbrechung ermöglicht. Die Schlüssel liegen in einem **Schlüsselbund** (*key chain*):

```
key chain SITE                     # Konfigurationsmodus
 key 5                             #   Nummer des Schlüssels: Sie muss an beiden Enden gleich sein
  key-string meinGeheimnis
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain SITE
```

Die beiden Enden eines Links müssen denselben Modus, dieselbe Schlüsselnummer und dasselbe
Geheimnis haben; sonst lehnt jedes die Ankündigungen des anderen ab, und die Routen laufen nach dem
*timeout* ab. `show ip rip status` zählt die abgewiesenen Pakete jeder Quelle (*BadPackets*).
""",
    "RIPng : RIP pour IPv6": "RIPng: RIP für IPv6",
    """
**RIPng** (RFC 2080) est l'adaptation de RIP à IPv6. Le principe, la métrique, les
temporisateurs et les remèdes aux boucles sont les mêmes ; ce qui change :

| | RIPv2 | RIPng |
|---|-------|-------|
| transport | UDP 520 | UDP 521 |
| destination des annonces | 224.0.0.9 | ff02::9 |
| adresse source et prochain saut | adresse IPv4 de l'interface | adresse lien-local (fe80::…) |
| authentification | dans le protocole | aucune : on s'en remet à IPsec |

Les deux protocoles sont indépendants : un routeur à double pile fait tourner les deux, et les
tables IPv4 et IPv6 se construisent séparément. Avec FRR (démon `ripngd`) :

```
router ripng
 network eth1                      # active RIPng sur l'interface (ou : network 2001:db8:1::/64)
```

Observation : `show ipv6 ripng`, `show ipv6 ripng status`, `show ipv6 route`, et dans le noyau
`ip -6 route` (`proto ripng`). Les prochains sauts sont des adresses lien-local, toujours
accompagnées de l'interface de sortie.
""": """
**RIPng** (RFC 2080) ist die Anpassung von RIP an IPv6. Das Prinzip, die Metrik, die
Timer und die Abhilfen gegen Schleifen sind dieselben; was sich ändert:

| | RIPv2 | RIPng |
|---|-------|-------|
| Transport | UDP 520 | UDP 521 |
| Ziel der Ankündigungen | 224.0.0.9 | ff02::9 |
| Quelladresse und Next Hop | IPv4-Adresse des Interface | Link-Local-Adresse (fe80::…) |
| Authentifizierung | im Protokoll | keine: Man verlässt sich auf IPsec |

Die beiden Protokolle sind unabhängig: Ein Dual-Stack-Router betreibt beide, und die
IPv4- und IPv6-Tabellen werden getrennt aufgebaut. Mit FRR (Daemon `ripngd`):

```
router ripng
 network eth1                      # aktiviert RIPng auf dem Interface (oder: network 2001:db8:1::/64)
```

Beobachtung: `show ipv6 ripng`, `show ipv6 ripng status`, `show ipv6 route` und im Kernel
`ip -6 route` (`proto ripng`). Die Next Hops sind Link-Local-Adressen, immer
zusammen mit dem ausgehenden Interface angegeben.
""",
    "Diagnostic": "Diagnose",
    """
- `ip route` sur un routeur ou un hôte : les routes apprises par RIP portent `proto rip` ;
- `traceroute -n IP` depuis un hôte : chemin réellement suivi ;
- `tcpdump -ni ethX -v udp port 520` : les annonces émises et reçues sur une interface ;
- `show ip rip status` : la liste *Routing Information Sources* donne les voisins entendus et
  l'ancienneté de leur dernière annonce ;
- `/var/log/frr/frr.log` : journal des démons FRR.

| symptôme | causes à vérifier |
|----------|-------------------|
| aucune route RIP | ripd non démarré, pas de router rip, aucune commande network |
| un voisin n'apparaît pas dans les sources | RIP non activé sur l'interface d'un des deux côtés, interface passive chez le voisin, versions différentes, authentification différente |
| le réseau d'une interface n'est pas annoncé | commande network manquante pour ce réseau (ou pas de redistribute connected) |
| une route disparaît puis revient | temporisateurs différents entre voisins, authentification d'un seul côté |
| une route inconnue dans les tables | une machine qui n'est pas un routeur du site émet des annonces : regarder la colonne From |
| la route ne passe pas par le chemin attendu | métriques (offset-list), route apprise en premier à métrique égale |
| une modification tarde à se voir chez les voisins | elle n'est transmise qu'à l'annonce suivante (une période) ; clear ip rip n'accélère rien : il efface les routes apprises, qui ne reviennent qu'avec les annonces suivantes |
""": """
- `ip route` auf einem Router oder einem Host: Die über RIP gelernten Routen tragen `proto rip`;
- `traceroute -n IP` von einem Host aus: der tatsächlich genommene Pfad;
- `tcpdump -ni ethX -v udp port 520`: die auf einem Interface gesendeten und empfangenen Ankündigungen;
- `show ip rip status`: Die Liste *Routing Information Sources* nennt die gehörten Nachbarn und
  das Alter ihrer letzten Ankündigung;
- `/var/log/frr/frr.log`: Protokoll der FRR-Daemons.

| Symptom | zu prüfende Ursachen |
|----------|-------------------|
| keine RIP-Route | ripd nicht gestartet, kein router rip, kein network-Befehl |
| ein Nachbar erscheint nicht unter den Quellen | RIP auf dem Interface einer der beiden Seiten nicht aktiviert, passives Interface beim Nachbarn, unterschiedliche Versionen, unterschiedliche Authentifizierung |
| das Netz eines Interface wird nicht angekündigt | network-Befehl für dieses Netz fehlt (oder kein redistribute connected) |
| eine Route verschwindet und kommt wieder | unterschiedliche Timer zwischen Nachbarn, Authentifizierung nur auf einer Seite |
| eine unbekannte Route in den Tabellen | eine Maschine, die kein Router des Standorts ist, sendet Ankündigungen: die Spalte From ansehen |
| die Route nimmt nicht den erwarteten Pfad | Metriken (offset-list), bei gleicher Metrik die zuerst gelernte Route |
| eine Änderung ist bei den Nachbarn erst spät zu sehen | sie wird erst mit der nächsten Ankündigung übertragen (ein Intervall); clear ip rip beschleunigt nichts: Es löscht die gelernten Routen, die erst mit den nächsten Ankündigungen zurückkommen |
""",
    "Organisation du TP": "Aufbau des Labors",
    "Observations": "Beobachtungen",
    "port de RIPv2": "Port von RIPv2",
    "adresse de groupe de RIPv2": "Gruppenadresse von RIPv2",
    "type des annonces périodiques": "Typ der periodischen Ankündigungen",
    "temporisateurs par défaut": "Standard-Timer",
    "distance administrative de RIP": "administrative Distanz von RIP",
    "Métriques": "Metriken",
    """
**Solution.** Métrique **16** ; **mise à jour déclenchée** ; **180 s** (le *timeout*) ;
**{timeout}** s ; **non**.

Évaluation : `convergence_route_poisoning` (1 point), `convergence_new_delay` (1) ; pour
l'enseignant seulement (réponses choisies dans une liste) : `convergence_triggered_update` (1),
`convergence_silent_failure` (1), `convergence_split_horizon` (1).
""": """
**Lösung.** Metrik **16**; **ausgelöstes Update**; **180 s** (der *timeout*);
**{timeout}** s; **nein**.

Bewertung: `convergence_route_poisoning` (1 Punkt), `convergence_new_delay` (1); nur für
die Lehrkraft (Antworten aus einer Liste gewählt): `convergence_triggered_update` (1),
`convergence_silent_failure` (1), `convergence_split_horizon` (1).
""",
    "métrique d'une route perdue": "Metrik einer verlorenen Route",
    "message envoyé à la coupure": "bei der Unterbrechung gesendete Nachricht",
    "détection d'une panne silencieuse avec les temporisateurs par défaut": "Erkennung eines stillen Ausfalls mit den Standard-Timern",
    "détection d'une panne silencieuse avec les nouveaux temporisateurs": "Erkennung eines stillen Ausfalls mit den neuen Timern",
    "horizon partagé": "Split Horizon",
    "Passive, mais pas sourde": "Passiv, aber nicht taub",
    """
Une interface passive accepte-t-elle encore les annonces RIP qu'elle reçoit ?
@@{passive_listens:>oui|non}@@
""": """
Akzeptiert ein passives Interface noch die RIP-Ankündigungen, die es empfängt?
@@{passive_listens:>ja>>>oui|nein>>>non}@@
""",
    """
**Solution.** **Oui** : `passive-interface` ne supprime que l'émission. C'est ce qui rend
possible l'intrusion de la partie 8.

Évaluation, pour l'enseignant seulement : `passive_listens` (1 point).
""": """
**Lösung.** **Ja**: `passive-interface` unterdrückt nur das Senden. Das ermöglicht
das Eindringen in Teil 8.

Bewertung, nur für die Lehrkraft: `passive_listens` (1 Punkt).
""",
    "une interface passive écoute encore": "ein passives Interface hört weiterhin zu",
    "La route par défaut dans les tables": "Die Default-Route in den Tabellen",
    "métrique de la route par défaut": "Metrik der Default-Route",
    "code de la route par défaut": "Code der Default-Route",
    "Une route redistribuée": "Eine redistribuierte Route",
    """
**Solution.** **S(r)** : une route statique (S) redistribuée (r) ; métrique **1** (*Default
redistribution metric is 1* dans `show ip rip status`, modifiable avec `default-metric`).

Évaluation : `static_answers_typed` (1 point : la métrique par défaut) ; pour l'enseignant
seulement (réponse choisie dans une liste) : `static_answers` (1 : le code).
""": """
**Lösung.** **S(r)**: eine statische Route (S), redistribuiert (r); Metrik **1** (*Default
redistribution metric is 1* in `show ip rip status`, änderbar mit `default-metric`).

Bewertung: `static_answers_typed` (1 Punkt: die Standardmetrik); nur für die Lehrkraft
(Antwort aus einer Liste gewählt): `static_answers` (1: der Code).
""",
    "métrique demandée pour la route redistribuée": "geforderte Metrik für die redistribuierte Route",
    "métrique par défaut d'une route redistribuée": "Standardmetrik einer redistribuierten Route",
    "code d'une route redistribuée": "Code einer redistribuierten Route",
    "Chemins et métriques": "Pfade und Metriken",
    "métriques par l'anneau et par le lien de secours": "Metriken über den Ring und über den Backup-Link",
    "L'intrus": "Der Eindringling",
    """
- adresse IP de la machine qui annonce le réseau inconnu : @@{rogue_address:[0-9.]+}@@
- préfixe qu'elle annonce (adresse/longueur) : @@{rogue_prefix:[0-9./]+}@@
- une interface passive protège-t-elle de ces annonces ? @@{passive_protects:>oui|non}@@
""": """
- IP-Adresse der Maschine, die das unbekannte Netz ankündigt: @@{rogue_address:[0-9.]+}@@
- Präfix, das sie ankündigt (Adresse/Länge): @@{rogue_prefix:[0-9./]+}@@
- schützt ein passives Interface vor diesen Ankündigungen? @@{passive_protects:>ja>>>oui|nein>>>non}@@
""",
    """
**Solution.** `{intruder}` ; `{ghost}` ; **non**.

Évaluation : `rogue_answers_typed` (2 points : 1 pour l'adresse, 1 pour le préfixe) ; pour
l'enseignant seulement (réponse choisie dans une liste) : `rogue_answers` (1 : les interfaces
passives).
""": """
**Lösung.** `{intruder}`; `{ghost}`; **nein**.

Bewertung: `rogue_answers_typed` (2 Punkte: 1 für die Adresse, 1 für das Präfix); nur für
die Lehrkraft (Antwort aus einer Liste gewählt): `rogue_answers` (1: die passiven
Interfaces).
""",
    "annonces authentifiées en MD5 sur {link}": "mit MD5 authentifizierte Ankündigungen auf {link}",
    "sec_r2 refuse les annonces reçues sur sec_lan2, et le réseau annoncé par l'intrus n'est plus dans les tables": "sec_r2 weist die auf sec_lan2 empfangenen Ankündigungen zurück, und das vom Eindringling angekündigte Netz ist nicht mehr in den Tabellen",
    "adresse de l'intrus, préfixe annoncé": "Adresse des Eindringlings, angekündigtes Präfix",
    "limite des interfaces passives": "Grenze der passiven Interfaces",
    "Partie 1 : solution (site dis, découverte de RIP)": "Teil 1: Lösung (Standort dis, RIP erkunden)",
    "Partie 2 : solution (site ext, RIP sur tout le site)": "Teil 2: Lösung (Standort ext, RIP am ganzen Standort)",
    "Partie 3 : solution (site cvg, temporisateurs et empoisonnement "
                                                  "inverse)": "Teil 3: Lösung (Standort cvg, Timer und Poisoned Reverse)",
    "Partie 4 : solution (site pas, interfaces passives)": "Teil 4: Lösung (Standort pas, passive Interfaces)",
    "Partie 5 : solution (site dfl, route par défaut)": "Teil 5: Lösung (Standort dfl, Default-Route)",
    "Partie 6 : solution (site red, redistribution)": "Teil 6: Lösung (Standort red, Redistribution)",
    "Partie 7 : solution (site met, offset-list et ECMP)": "Teil 7: Lösung (Standort met, Offset-List und ECMP)",
    "Partie 8 : solution (site sec, authentification et intrus)": "Teil 8: Lösung (Standort sec, Authentifizierung und Eindringling)",
    "Partie 9 : solution (site ng, RIPng, bonus)": "Teil 9: Lösung (Standort ng, RIPng, Bonus)",
    "Solution complète : les neuf parties, bonus compris": "Vollständige Lösung: alle neun Teile, Bonus eingeschlossen",
    """
Lisez l'onglet **Informations** : il présente RIP (vecteur de distance, messages, temporisateurs,
boucles), sa configuration avec FRR et `vtysh`, la sécurité, RIPng et les commandes de diagnostic.

**Les sites.** Le TP compte **neuf petits sites**, un par partie. Chaque site est un domaine RIP séparé :
ce que vous faites dans un site ne change rien aux autres, et une partie n'est évaluée que sur son site.
Les routeurs sont des machines Linux où la suite **FRRouting** (FRR) est installée et démarrée, démons
`ripd` et `ripngd` compris. Dans chaque site, configurez **seulement les routeurs de la colonne « à
configurer »** : les autres machines sont déjà configurées et servent de référence (observez-les, ne les
modifiez pas).

| site | partie | à configurer | autres machines |
|------|--------|--------------|-----------------|
{sites}

- Les adresses sont déjà configurées, de même que la route par défaut des hôtes vers leur routeur. Les
  fichiers `/etc/hosts` contiennent les noms des machines du site : `cvg_r2-eth2` désigne l'adresse de
  l'interface `eth2` de `cvg_r2`, `cvg_r2` (tout court) celle de `eth0`.
- Site `dfl` : `dfl_isp` est le routeur du fournisseur d'accès. Vous ne l'administrez pas, et il connaît
  déjà la route de retour vers le site (`{dfl}`). L'adresse `{internet}` (nom `internet`) est située
  « sur Internet », derrière lui.
- Site `red` : `red_hv` est un serveur de virtualisation. Ses machines virtuelles sont dans un réseau
  interne, `vmnet` (`{vmnet}`), que seul `red_hv` sait joindre ; la machine virtuelle `vm` a l'adresse
  `{vm}`.
- Site `met` : le lien `met_l13` (en orange sur le schéma) est un lien **lent**.
- Site `ng` : il n'a que des adresses IPv6.

**Plan d'adressage.** Le deuxième octet d'un préfixe IPv4 rappelle le site, le troisième le nom du
réseau dans son site (`lan3` : 3, `l23` : 23). Dans le site `ng`, le quatrième groupe d'un préfixe IPv6
rappelle le nom du réseau, `ng_rN` porte l'identifiant `::N` sur chacun de ses réseaux et l'hôte `::100`.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Valeurs propres à votre instance.**

- temporisateurs (partie 3) : *update* **{update} s**, *timeout* **{timeout} s**, *garbage*
  **{garbage} s** ;
- métrique de la route statique redistribuée (partie 6) : **{static_metric}** ;
- pénalité du lien lent (partie 7) : **{offset}** ;
- authentification (partie 8) : clé numéro **{key_id}**, secret `{secret}`.

**Consignes.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Une partie terminée rapporte
  tous ses points, quel que soit l'état des autres sites.
- Sauvegardez régulièrement la configuration des routeurs (`write` dans vtysh) : elle est conservée dans
  `/etc/frr/frr.conf`.
- Votre réseau n'est pas un laboratoire stérile. Si un réseau qui ne figure pas dans le plan d'adressage
  apparaît dans vos tables, notez-le : la partie 8 y revient.

**Évaluation.** Chaque évaluation lit vos réponses et les tables des routeurs, lance des `ping` et
**écoute les annonces RIP** émises sur certains réseaux. Une modification n'est donc prise en compte
qu'une fois **annoncée** : après un changement, attendez une période de mise à jour avant de lancer une
évaluation (une quarantaine de secondes avec les temporisateurs par défaut, une dizaine dans le site
`cvg` une fois ses temporisateurs réglés). De même, une route qui n'est plus annoncée ne quitte les
tables qu'à l'expiration de son *timeout* ; `clear ip rip` sur le routeur qui la garde l'efface tout de
suite.
""": """
Lesen Sie den Reiter **Informationen**: Er stellt RIP vor (Distanzvektor, Nachrichten, Timer,
Schleifen), seine Konfiguration mit FRR und `vtysh`, die Sicherheit, RIPng und die Diagnosebefehle.

**Die Standorte.** Das Praktikum umfasst **neun kleine Standorte**, einen pro Teil. Jeder Standort ist
eine eigene RIP-Domäne: Was Sie an einem Standort tun, ändert nichts an den anderen, und ein Teil wird
nur an seinem Standort bewertet. Die Router sind Linux-Maschinen, auf denen die Suite **FRRouting**
(FRR) installiert und gestartet ist, einschließlich der Daemons `ripd` und `ripngd`. Konfigurieren Sie
an jedem Standort **nur die Router der Spalte „zu konfigurieren“**: Die anderen Maschinen sind bereits
konfiguriert und dienen als Referenz (beobachten Sie sie, ändern Sie sie nicht).

| Standort | Teil | zu konfigurieren | andere Maschinen |
|------|--------|--------------|-----------------|
{sites}

- Die Adressen sind bereits konfiguriert, ebenso die Default-Route der Hosts zu ihrem Router. Die
  Dateien `/etc/hosts` enthalten die Namen der Maschinen des Standorts: `cvg_r2-eth2` bezeichnet die
  Adresse des Interface `eth2` von `cvg_r2`, `cvg_r2` (allein) die von `eth0`.
- Standort `dfl`: `dfl_isp` ist der Router des Internetanbieters. Sie verwalten ihn nicht, und er
  kennt bereits die Rückroute zum Standort (`{dfl}`). Die Adresse `{internet}` (Name `internet`)
  liegt „im Internet“, hinter ihm.
- Standort `red`: `red_hv` ist ein Virtualisierungsserver. Seine virtuellen Maschinen liegen in einem
  internen Netz, `vmnet` (`{vmnet}`), das nur `red_hv` erreichen kann; die virtuelle Maschine `vm`
  hat die Adresse `{vm}`.
- Standort `met`: Der Link `met_l13` (orange im Schema) ist ein **langsamer** Link.
- Standort `ng`: Er hat nur IPv6-Adressen.

**Adressplan.** Das zweite Oktett eines IPv4-Präfixes erinnert an den Standort, das dritte an den
Namen des Netzes in seinem Standort (`lan3`: 3, `l23`: 23). Am Standort `ng` erinnert die vierte
Gruppe eines IPv6-Präfixes an den Namen des Netzes, `ng_rN` trägt in jedem seiner Netze den
Interface-Identifier `::N` und der Host `::100`.

| Netz | Präfix | Interfaces |
|--------|---------|------------|
{addressing}

**Werte Ihrer Instanz.**

- Timer (Teil 3): *update* **{update} s**, *timeout* **{timeout} s**, *garbage*
  **{garbage} s**;
- Metrik der redistribuierten statischen Route (Teil 6): **{static_metric}**;
- Aufschlag für den langsamen Link (Teil 7): **{offset}**;
- Authentifizierung (Teil 8): Schlüsselnummer **{key_id}**, Geheimnis `{secret}`.

**Hinweise.**

- Die Teile sind unabhängig: Bearbeiten Sie sie in der Reihenfolge, die Ihnen passt. Ein
  abgeschlossener Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen Standorte.
- Speichern Sie die Konfiguration der Router regelmäßig (`write` in vtysh): Sie wird in
  `/etc/frr/frr.conf` aufbewahrt.
- Ihr Netz ist kein steriles Labor. Wenn ein Netz, das nicht im Adressplan steht, in Ihren Tabellen
  auftaucht, notieren Sie es: Teil 8 kommt darauf zurück.

**Bewertung.** Jede Bewertung liest Ihre Antworten und die Tabellen der Router, führt `ping` aus und
**hört die RIP-Ankündigungen ab**, die in einigen Netzen gesendet werden. Eine Änderung wird daher erst
berücksichtigt, wenn sie **angekündigt** wurde: Warten Sie nach einer Änderung ein Update-Intervall
ab, bevor Sie eine Bewertung starten (etwa vierzig Sekunden mit den Standard-Timern, etwa zehn am
Standort `cvg`, sobald seine Timer eingestellt sind). Ebenso verlässt eine Route, die nicht mehr
angekündigt wird, die Tabellen erst mit Ablauf ihres *timeout*; `clear ip rip` auf dem Router, der sie
behält, löscht sie sofort.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Deux machines sont cachées aux étudiants (elles apparaissent dans le *schéma complet*
d'un projet de débogage) :

- `probe` a une interface, sans adresse, sur chacun des réseaux où l'évaluation lit ce qu'un routeur
  annonce : `cvg_l12` (empoisonnement inverse), `pas_lan1`, `pas_lan2`, `pas_lan3` (interfaces passives),
  `met_l13` (`offset-list`) et `sec_l12` (authentification MD5, vérifiée avec la clé de l'instance). Elle
  n'émet jamais rien. Une annonce compte pendant une période de mise à jour du routeur, plus un quart et
  3 s ;
- `intruder` (`{intruder}`, sur `sec_lan2`) annonce toutes les {interval} s le réseau fantôme `{ghost}`
  avec la métrique 1 : `sec_r2` le croit dès le départ, bien que son interface `eth0` soit passive.

États (onglet *Appliquer une configuration*) : `solve_part1` à `solve_part9` appliquent la solution d'une
partie, dans son site seulement ; `final` les applique toutes. Ils attendent que les annonces nécessaires
aient été entendues (jusqu'à une cinquantaine de secondes) puis remplissent les formulaires de leurs
parties : une évaluation lancée dès leur retour donne tous les points des parties concernées.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Zwei Maschinen
sind vor den Studierenden verborgen (sie erscheinen im *vollständigen Schema* eines Debug-Projekts):

- `probe` hat ein Interface, ohne Adresse, in jedem der Netze, in denen die Bewertung liest, was ein
  Router ankündigt: `cvg_l12` (Poisoned Reverse), `pas_lan1`, `pas_lan2`, `pas_lan3` (passive
  Interfaces), `met_l13` (`offset-list`) und `sec_l12` (MD5-Authentifizierung, geprüft mit dem
  Schlüssel der Instanz). Sie sendet nie etwas. Eine Ankündigung zählt während eines
  Update-Intervalls des Routers, plus ein Viertel und 3 s;
- `intruder` (`{intruder}`, in `sec_lan2`) kündigt alle {interval} s das Phantomnetz `{ghost}` mit der
  Metrik 1 an: `sec_r2` glaubt es von Anfang an, obwohl sein Interface `eth0` passiv ist.

Zustände (Reiter *Konfiguration anwenden*): `solve_part1` bis `solve_part9` wenden die Lösung eines
Teils an, nur an seinem Standort; `final` wendet sie alle an. Sie warten, bis die nötigen
Ankündigungen gehört wurden (bis zu etwa fünfzig Sekunden), und füllen dann die Formulare ihrer Teile
aus: Eine Bewertung, die gleich danach gestartet wird, ergibt alle Punkte der betroffenen Teile.
""",
    "Partie 1 — Découverte de RIP (site dis)": "Teil 1 — RIP erkunden (Standort dis)",
    "Découverte de RIP (site dis)": "RIP erkunden (Standort dis)",
    """
Dans le site `dis`, `dis_r1` et `dis_r2` sont déjà configurés. Sur chacun, ouvrez `vtysh` et lisez la
configuration (`show running-config`), la table de RIP (`show ip rip`), son état (`show ip rip status`)
et la table de routage (`show ip route`). Observez les annonces échangées sur le lien `dis_l12` :
`tcpdump -ni eth1 -v udp port 520` sur `dis_r1` (sections @@ref:messages@@ et @@ref:frr@@).

Depuis `dis_h1`, essayez de joindre `dis_r2` (son adresse sur `dis_lan2`) : le `ping` échoue. Trouvez
pourquoi en comparant ce que `dis_r1` et `dis_r2` annoncent, puis corrigez la configuration de `dis_r1`
pour que son réseau `dis_lan1` (`{lan1}`) soit annoncé. Vérifiez que `dis_r2` apprend la route et que
`dis_h1` joint `dis_r2`.
""": """
Am Standort `dis` sind `dis_r1` und `dis_r2` bereits konfiguriert. Öffnen Sie auf beiden `vtysh` und
lesen Sie die Konfiguration (`show running-config`), die RIP-Tabelle (`show ip rip`), ihren Zustand
(`show ip rip status`) und die Routing-Tabelle (`show ip route`). Beobachten Sie die auf dem Link
`dis_l12` ausgetauschten Ankündigungen: `tcpdump -ni eth1 -v udp port 520` auf `dis_r1` (Abschnitte
@@ref:messages@@ und @@ref:frr@@).

Versuchen Sie von `dis_h1` aus, `dis_r2` zu erreichen (seine Adresse in `dis_lan2`): Der `ping`
schlägt fehl. Finden Sie heraus, warum, indem Sie vergleichen, was `dis_r1` und `dis_r2` ankündigen,
und korrigieren Sie dann die Konfiguration von `dis_r1`, sodass sein Netz `dis_lan1` (`{lan1}`)
angekündigt wird. Prüfen Sie, dass `dis_r2` die Route lernt und dass `dis_h1` `dis_r2` erreicht.
""",
    """
**Solution.** `dis_r1` n'a qu'une commande `network {l12}` : RIP est actif sur son interface `eth1`
mais `dis_lan1` n'est pas annoncé. `dis_r2` n'a donc aucune route vers `dis_lan1` et ne sait pas répondre
à `dis_h1`, alors que `dis_r1` connaît `dis_lan2`, que `dis_r2` annonce. Dans `vtysh` sur `dis_r1` :

```
configure terminal
 router rip
  network {lan1}
 end
write
```

`dis_r1` envoie aussitôt une mise à jour déclenchée : `show ip rip` sur `dis_r2` affiche
`R(n) {lan1}` par `{r1_l12}`, métrique 2.

Évaluation : `discovery_lan1_announced` (2 points : `dis_r2` a une route RIP vers `dis_lan1` par
`dis_r1`), `discovery_pings` (2 : `dis_h1` joint `dis_r2`).
""": """
**Lösung.** `dis_r1` hat nur eine Anweisung `network {l12}`: RIP läuft auf seinem Interface `eth1`,
aber `dis_lan1` wird nicht angekündigt. `dis_r2` hat daher keine Route zu `dis_lan1` und kann `dis_h1`
nicht antworten, während `dis_r1` `dis_lan2` kennt, das `dis_r2` ankündigt. In `vtysh` auf `dis_r1`:

```
configure terminal
 router rip
  network {lan1}
 end
write
```

`dis_r1` sendet sofort ein ausgelöstes Update: `show ip rip` auf `dis_r2` zeigt
`R(n) {lan1}` über `{r1_l12}`, Metrik 2.

Bewertung: `discovery_lan1_announced` (2 Punkte: `dis_r2` hat eine RIP-Route zu `dis_lan1` über
`dis_r1`), `discovery_pings` (2: `dis_h1` erreicht `dis_r2`).
""",
    """
À partir de vos observations sur `dis_r1` et `dis_r2` :

- adresse de destination des annonces RIP :
  @@{group:>224.0.0.5|224.0.0.9|224.0.0.10|255.255.255.255}@@ et port UDP : @@{port:[0-9]+}@@
- type des messages émis périodiquement (affiché par `tcpdump -v`) :
  @@{command:>Request|Response|Update|Hello}@@
- métrique de la route vers `dis_lan2` dans la table de `dis_r1` : @@{metric:[0-9]+}@@
- temporisateurs affichés par `show ip rip status` (les valeurs par défaut), en secondes — *update* :
  @@{update:[0-9]+}@@, *timeout* : @@{timeout:[0-9]+}@@, *garbage* : @@{garbage:[0-9]+}@@
- distance administrative des routes RIP (le premier nombre entre crochets dans
  `show ip route`) : @@{distance:[0-9]+}@@
""": """
Ausgehend von Ihren Beobachtungen auf `dis_r1` und `dis_r2`:

- Zieladresse der RIP-Ankündigungen:
  @@{group:>224.0.0.5|224.0.0.9|224.0.0.10|255.255.255.255}@@ und UDP-Port: @@{port:[0-9]+}@@
- Typ der periodisch gesendeten Nachrichten (von `tcpdump -v` angezeigt):
  @@{command:>Request|Response|Update|Hello}@@
- Metrik der Route zu `dis_lan2` in der Tabelle von `dis_r1`: @@{metric:[0-9]+}@@
- von `show ip rip status` angezeigte Timer (die Standardwerte), in Sekunden — *update*:
  @@{update:[0-9]+}@@, *timeout*: @@{timeout:[0-9]+}@@, *garbage*: @@{garbage:[0-9]+}@@
- administrative Distanz der RIP-Routen (die erste Zahl in eckigen Klammern in
  `show ip route`): @@{distance:[0-9]+}@@
""",
    """
**Solution.**

- les annonces de RIPv2 sont envoyées à **224.0.0.9**, port UDP **520** (`224.0.0.5` est
  l'adresse d'OSPF, `224.0.0.10` celle d'EIGRP, la diffusion celle de RIPv1) ;
- ce sont des **Response** : RIP n'a pas de message propre aux annonces ;
- `dis_lan2` est à la métrique **2** sur `dis_r1` : `dis_r2` l'annonce avec 1, `dis_r1` ajoute 1 ;
- *update* **30** s, *timeout* **180** s, *garbage* **120** s ;
- distance administrative **120** (`R>* … [120/2]`).

Évaluation : `discovery_destination_typed` (0,5 point : le port), `discovery_metric` (1),
`discovery_timers` (1), `discovery_distance` (1) ; pour l'enseignant seulement (réponses choisies
dans une liste) : `discovery_destination` (0,5 : l'adresse de groupe), `discovery_message` (1).
""": """
**Lösung.**

- die Ankündigungen von RIPv2 werden an **224.0.0.9** gesendet, UDP-Port **520** (`224.0.0.5` ist
  die Adresse von OSPF, `224.0.0.10` die von EIGRP, Broadcast die von RIPv1);
- es sind **Response**-Nachrichten: RIP hat keine eigene Nachricht für die Ankündigungen;
- `dis_lan2` hat auf `dis_r1` die Metrik **2**: `dis_r2` kündigt es mit 1 an, `dis_r1` addiert 1;
- *update* **30** s, *timeout* **180** s, *garbage* **120** s;
- administrative Distanz **120** (`R>* … [120/2]`).

Bewertung: `discovery_destination_typed` (0,5 Punkte: der Port), `discovery_metric` (1),
`discovery_timers` (1), `discovery_distance` (1); nur für die Lehrkraft (Antworten aus einer
Liste gewählt): `discovery_destination` (0,5: die Gruppenadresse), `discovery_message` (1).
""",
    "dis_r2 apprend dis_lan1 par RIP": "dis_r2 lernt dis_lan1 über RIP",
    "dis_h1 joint dis_r2": "dis_h1 erreicht dis_r2",
    "métrique de dis_lan2 sur dis_r1": "Metrik von dis_lan2 auf dis_r1",
    "Partie 2 — RIP sur tout le site (site ext)": "Teil 2 — RIP am ganzen Standort (Standort ext)",
    "RIP sur tout le site (site ext)": "RIP am ganzen Standort (Standort ext)",
    """
Le site `ext` est une chaîne de trois routeurs, `ext_r1` – `ext_r2` – `ext_r3`. `ext_r1` et `ext_r2`
échangent déjà des routes RIP sur leur lien `ext_l12` ; `ext_r3`, qui dessert le réseau `ext_lan3` de
l'hôte `ext_h3`, n'a aucune configuration RIP. Étendez RIP à tout le site (section @@ref:frr@@) :

- sur `ext_r3`, créez le processus RIP, en **version 2**, et activez-le sur ses deux interfaces :
  `ext_lan3` (`{lan3}`) et `ext_l23` (`{l23}`) ;
- sur `ext_r2`, activez RIP sur son lien vers `ext_r3`, `ext_l23`.

Vérifiez que chaque routeur connaît les quatre réseaux du site (`show ip rip`), que ses voisins
figurent dans `show ip rip status`, et que `ext_h3` joint `ext_r1` (`ping`, `traceroute`).
""": """
Der Standort `ext` ist eine Kette aus drei Routern, `ext_r1` – `ext_r2` – `ext_r3`. `ext_r1` und
`ext_r2` tauschen bereits RIP-Routen über ihren Link `ext_l12` aus; `ext_r3`, der das Netz `ext_lan3`
des Hosts `ext_h3` versorgt, hat keinerlei RIP-Konfiguration. Erweitern Sie RIP auf den ganzen
Standort (Abschnitt @@ref:frr@@):

- erstellen Sie auf `ext_r3` den RIP-Prozess, in **Version 2**, und aktivieren Sie ihn auf seinen
  beiden Interfaces: `ext_lan3` (`{lan3}`) und `ext_l23` (`{l23}`);
- aktivieren Sie auf `ext_r2` RIP auf seinem Link zu `ext_r3`, `ext_l23`.

Prüfen Sie, dass jeder Router die vier Netze des Standorts kennt (`show ip rip`), dass seine Nachbarn
in `show ip rip status` erscheinen und dass `ext_h3` `ext_r1` erreicht (`ping`, `traceroute`).
""",
    """
**Solution.** Dans `vtysh`, après `configure terminal` (puis `end` et `write`) :

```
! ext_r3
router rip
 version 2
 network {lan3}
 network {l23}
!
! ext_r2
router rip
 network {l23}
```

- Une seule commande `network {site}` conviendrait aussi sur `ext_r3` comme sur `ext_r2` : toutes leurs
  interfaces sont dans ce préfixe.
- Sans `version 2`, FRR émet en version 2 mais accepte les deux versions (`receive any version` dans
  `show ip rip status`) : l'évaluation demande la version 2.
- Tant que `ext_r2` n'écoute pas sur `ext_l23`, `ext_r3` n'apprend rien et personne n'apprend
  `ext_lan3` : les deux bouts du lien doivent avoir RIP.

Évaluation : `site_r3` (5 points : RIP version 2 sur `ext_r3`, qui apprend `ext_lan1` par RIP, et
`ext_r1` qui apprend `ext_lan3`), `site_tables` (3 : 1 par routeur qui connaît les quatre réseaux du
site), `site_pings` (4 : `ext_h3` joint `ext_r1`).
""": """
**Lösung.** In `vtysh`, nach `configure terminal` (dann `end` und `write`):

```
! ext_r3
router rip
 version 2
 network {lan3}
 network {l23}
!
! ext_r2
router rip
 network {l23}
```

- Eine einzige Anweisung `network {site}` würde auf `ext_r3` wie auf `ext_r2` ebenfalls genügen: Alle
  ihre Interfaces liegen in diesem Präfix.
- Ohne `version 2` sendet FRR Version 2, akzeptiert aber beide Versionen (`receive any version` in
  `show ip rip status`): Die Bewertung verlangt Version 2.
- Solange `ext_r2` nicht auf `ext_l23` hört, lernt `ext_r3` nichts und niemand lernt `ext_lan3`:
  Beide Enden des Links brauchen RIP.

Bewertung: `site_r3` (5 Punkte: RIP Version 2 auf `ext_r3`, der `ext_lan1` über RIP lernt, und
`ext_r1`, der `ext_lan3` lernt), `site_tables` (3: 1 pro Router, der die vier Netze des Standorts
kennt), `site_pings` (4: `ext_h3` erreicht `ext_r1`).
""",
    """
Une fois les tables complètes :

- métrique de la route de `ext_r1` vers `ext_lan3` : @@{metric_r1_lan3:[0-9]+}@@
- métrique de la route de `ext_r3` vers `ext_lan1` : @@{metric_r3_lan1:[0-9]+}@@
""": """
Sobald die Tabellen vollständig sind:

- Metrik der Route von `ext_r1` zu `ext_lan3`: @@{metric_r1_lan3:[0-9]+}@@
- Metrik der Route von `ext_r3` zu `ext_lan1`: @@{metric_r3_lan1:[0-9]+}@@
""",
    """
**Solution.** **3** dans les deux cas : le routeur du LAN l'annonce avec 1, `ext_r2` le reçoit avec 2,
le routeur de l'autre bout avec 3.

Évaluation : `site_metrics` (2 points : 1 par réponse).
""": """
**Lösung.** In beiden Fällen **3**: Der Router des LAN kündigt es mit 1 an, `ext_r2` empfängt es mit
2, der Router am anderen Ende mit 3.

Bewertung: `site_metrics` (2 Punkte: 1 pro Antwort).
""",
    "RIP version 2 sur ext_r3, qui apprend ext_lan1 ; ext_r1 apprend ext_lan3": "RIP Version 2 auf ext_r3, der ext_lan1 lernt; ext_r1 lernt ext_lan3",
    "chaque routeur du site ext connaît ses quatre réseaux": "jeder Router des Standorts ext kennt seine vier Netze",
    "ext_h3 joint ext_r1": "ext_h3 erreicht ext_r1",
    "métriques de ext_r1 vers ext_lan3 et de ext_r3 vers ext_lan1": "Metriken von ext_r1 zu ext_lan3 und von ext_r3 zu ext_lan1",
    "Partie 3 — Convergence, boucles et temporisateurs (site cvg)": "Teil 3 — Konvergenz, Schleifen und Timer (Standort cvg)",
    "Convergence, boucles et temporisateurs (site cvg)": "Konvergenz, Schleifen und Timer (Standort cvg)",
    """
Le site `cvg` est un triangle de trois routeurs, `cvg_r1`, `cvg_r2` et `cvg_r3`, où RIP tourne déjà
partout. `cvg_r1` dessert le réseau `cvg_lan1`, `cvg_r2` le réseau `cvg_lan2` de l'hôte `cvg_h2`.

**Une panne.** Sur `cvg_r2`, suivez la table de RIP : `watch -n 1 'vtysh -c "show ip rip"'`. Sur
`cvg_r1`, lancez une capture sur le lien vers `cvg_r3` (`tcpdump -ni eth2 -v udp port 520`) puis, dans
un autre terminal, coupez l'interface du lien `cvg_l12` : `ip link set eth1 down`.

- Pour `cvg_r1`, la panne est immédiate : que contient l'annonce qu'il envoie aussitôt ?
- Pour `cvg_r2`, dont l'interface reste active, la panne est **silencieuse** : suivez la colonne *Time*
  de sa route vers `cvg_lan1`, et mesurez pendant combien de temps `cvg_h2` ne joint plus `cvg_r1`.

Rétablissez le lien (`ip link set eth1 up`).

**Temporisateurs.** Sur les **trois** routeurs, réglez les temporisateurs de RIP à **{update} s**
(*update*), **{timeout} s** (*timeout*) et **{garbage} s** (*garbage*) (section @@ref:timers@@), puis
refaites l'expérience.

**Empoisonnement inverse.** Avec la capture `tcpdump -ni eth1 -v udp port 520` sur `cvg_r1`, vérifiez
que `cvg_r1` n'annonce pas à `cvg_r2` les routes qu'il tient de lui (horizon partagé). Puis activez
l'**empoisonnement inverse** aux deux extrémités du lien `cvg_l12` — interface `eth1` de `cvg_r1` et de
`cvg_r2` — et observez de nouveau les annonces (section @@ref:loops@@).
""": """
Der Standort `cvg` ist ein Dreieck aus drei Routern, `cvg_r1`, `cvg_r2` und `cvg_r3`, auf denen RIP
bereits überall läuft. `cvg_r1` versorgt das Netz `cvg_lan1`, `cvg_r2` das Netz `cvg_lan2` des Hosts
`cvg_h2`.

**Ein Ausfall.** Verfolgen Sie auf `cvg_r2` die RIP-Tabelle: `watch -n 1 'vtysh -c "show ip rip"'`.
Starten Sie auf `cvg_r1` einen Mitschnitt auf dem Link zu `cvg_r3` (`tcpdump -ni eth2 -v udp port 520`)
und schalten Sie dann in einem anderen Terminal das Interface des Links `cvg_l12` ab:
`ip link set eth1 down`.

- Für `cvg_r1` ist der Ausfall sofort sichtbar: Was enthält die Ankündigung, die er sofort sendet?
- Für `cvg_r2`, dessen Interface aktiv bleibt, ist der Ausfall **still**: Verfolgen Sie die Spalte
  *Time* seiner Route zu `cvg_lan1` und messen Sie, wie lange `cvg_h2` `cvg_r1` nicht mehr erreicht.

Stellen Sie den Link wieder her (`ip link set eth1 up`).

**Timer.** Stellen Sie auf den **drei** Routern die RIP-Timer auf **{update} s** (*update*),
**{timeout} s** (*timeout*) und **{garbage} s** (*garbage*) ein (Abschnitt @@ref:timers@@), und
wiederholen Sie dann das Experiment.

**Poisoned Reverse.** Prüfen Sie mit dem Mitschnitt `tcpdump -ni eth1 -v udp port 520` auf `cvg_r1`,
dass `cvg_r1` die Routen, die er von `cvg_r2` hat, diesem nicht ankündigt (Split Horizon). Aktivieren
Sie dann **Poisoned Reverse** an beiden Enden des Links `cvg_l12` — Interface `eth1` von `cvg_r1` und
von `cvg_r2` — und beobachten Sie die Ankündigungen erneut (Abschnitt @@ref:loops@@).
""",
    """
**Solution.** Sur chacun des trois routeurs :

```
router rip
 timers basic {update} {timeout} {garbage}
```

et sur `cvg_r1` et `cvg_r2` :

```
interface eth1
 ip rip split-horizon poisoned-reverse
```

- À la coupure, `cvg_r1` invalide les routes apprises par `eth1` et envoie une **mise à jour
  déclenchée** qui les annonce avec la métrique **16** (empoisonnement de route) ; il ne retrouve
  `cvg_lan2` par `cvg_r3` qu'à l'annonce périodique suivante de celui-ci.
- `cvg_r2` ne voit rien : sa route vers `cvg_lan1` par `cvg_r1` reste en place jusqu'à l'expiration du
  *timeout*, compté depuis la dernière annonce de `cvg_r1` : **180 s** au plus avec les valeurs par
  défaut (la colonne *Time* au moment de la coupure dit ce qu'il en reste). Il n'accepte ensuite la
  route, plus longue, de `cvg_r3` qu'à l'annonce suivante de celui-ci : `cvg_h2` reste coupé de
  `cvg_r1` jusqu'à une période de plus (mesuré : route gardée 165 s, coupure d'environ 200 s). Avec
  les nouveaux temporisateurs, la route est gardée au plus **{timeout} s**, et la coupure dure jusqu'à
  une période ({update} s, à un quart près) de plus.
- Avec l'horizon partagé simple, `cvg_r1` ne dit rien de `cvg_lan2` sur `cvg_l12` ; avec
  l'empoisonnement inverse, il l'y annonce avec la métrique 16, ainsi que le réseau de `cvg_l12`
  lui-même.

Évaluation : `convergence_timers` (4 points : 1 par routeur dont `show ip rip status` affiche
{update} / {timeout} / {garbage}, plus 1 quand les trois les affichent), `convergence_poisoned_reverse`
(4 : 2 par extrémité de `cvg_l12` dont les annonces entendues sur le lien portent des routes à 16).
""": """
**Lösung.** Auf jedem der drei Router:

```
router rip
 timers basic {update} {timeout} {garbage}
```

und auf `cvg_r1` und `cvg_r2`:

```
interface eth1
 ip rip split-horizon poisoned-reverse
```

- Bei der Unterbrechung erklärt `cvg_r1` die über `eth1` gelernten Routen für ungültig und sendet ein
  **ausgelöstes Update**, das sie mit der Metrik **16** ankündigt (Route Poisoning); `cvg_lan2` findet
  er über `cvg_r3` erst bei dessen nächster periodischer Ankündigung wieder.
- `cvg_r2` bemerkt nichts: Seine Route zu `cvg_lan1` über `cvg_r1` bleibt bis zum Ablauf des
  *timeout* bestehen, gezählt ab der letzten Ankündigung von `cvg_r1`: mit den Standardwerten
  höchstens **180 s** (die Spalte *Time* im Moment der Unterbrechung zeigt, wie viel davon bleibt).
  Die längere Route von `cvg_r3` akzeptiert er erst mit dessen nächster Ankündigung: `cvg_h2` bleibt
  bis zu ein Intervall länger von `cvg_r1` abgeschnitten (gemessen: Route 165 s behalten,
  Unterbrechung von etwa 200 s). Mit den neuen Timern wird die Route höchstens **{timeout} s**
  behalten, und die Unterbrechung dauert bis zu ein Intervall ({update} s, auf ein Viertel genau) länger.
- Mit einfachem Split Horizon sagt `cvg_r1` auf `cvg_l12` nichts über `cvg_lan2`; mit Poisoned
  Reverse kündigt er es dort mit der Metrik 16 an, ebenso das Netz von `cvg_l12` selbst.

Bewertung: `convergence_timers` (4 Punkte: 1 pro Router, dessen `show ip rip status`
{update} / {timeout} / {garbage} anzeigt, plus 1, wenn alle drei sie anzeigen),
`convergence_poisoned_reverse` (4: 2 pro Ende von `cvg_l12`, dessen auf dem Link gehörte
Ankündigungen Routen mit 16 enthalten).
""",
    """
- Juste après la coupure, métrique avec laquelle `cvg_r1` annonce `cvg_lan2` à `cvg_r3` :
  @@{poison_metric:[0-9]+}@@
- Message par lequel `cvg_r1` l'annonce sans attendre :
  @@{trigger:>annonce périodique|mise à jour déclenchée|requête}@@
- Avec les temporisateurs par défaut, durée **maximale** pendant laquelle `cvg_r2` peut garder sa
  route vers `cvg_lan1` par `cvg_r1` après la coupure : @@{silent_delay:>30 s|120 s|180 s|300 s}@@
- Cette durée maximale, en secondes, avec vos nouveaux temporisateurs : @@{new_delay:[0-9]+}@@
- Avec l'horizon partagé simple (avant l'empoisonnement inverse), `cvg_r1` annonce-t-il `cvg_lan2` sur
  `cvg_l12` ? @@{split_horizon:>oui|non}@@
""": """
- Direkt nach der Unterbrechung: Metrik, mit der `cvg_r1` `cvg_lan2` an `cvg_r3` ankündigt:
  @@{poison_metric:[0-9]+}@@
- Nachricht, mit der `cvg_r1` es ohne Wartezeit ankündigt:
  @@{trigger:>periodische Ankündigung>>>annonce périodique|ausgelöstes Update>>>mise à jour déclenchée|Anfrage>>>requête}@@
- Mit den Standard-Timern: **längste** Zeit, während der `cvg_r2` seine Route zu `cvg_lan1` über
  `cvg_r1` nach der Unterbrechung behalten kann: @@{silent_delay:>30 s|120 s|180 s|300 s}@@
- Diese längste Zeit in Sekunden mit Ihren neuen Timern: @@{new_delay:[0-9]+}@@
- Kündigt `cvg_r1` mit einfachem Split Horizon (vor Poisoned Reverse) `cvg_lan2` auf
  `cvg_l12` an? @@{split_horizon:>ja>>>oui|nein>>>non}@@
""",
    "temporisateurs demandés sur les trois routeurs du site cvg": "geforderte Timer auf den drei Routern des Standorts cvg",
    "empoisonnement inverse aux deux extrémités de cvg_l12": "Poisoned Reverse an beiden Enden von cvg_l12",
    "Partie 4 — Interfaces passives (site pas)": "Teil 4 — Passive Interfaces (Standort pas)",
    "Interfaces passives (site pas)": "Passive Interfaces (Standort pas)",
    """
Le site `pas` a deux routeurs, où RIP tourne déjà sur tous les réseaux : `pas_r1` dessert `pas_lan1`
(où se trouve l'hôte `pas_h1`) et `pas_lan3`, `pas_r2` dessert `pas_lan2`. Sur `pas_h1`, lancez
`tcpdump -ni eth0 udp port 520` : `pas_r1` envoie ses annonces RIP sur le réseau des postes, où aucun
routeur ne les attend.

Faites en sorte que `pas_r1` et `pas_r2` n'émettent **plus aucune annonce** sur leurs réseaux d'hôtes
(`pas_lan1`, `pas_lan2` et `pas_lan3`), tout en continuant à **annoncer ces réseaux** à l'autre routeur
(section @@ref:passive@@). Vérifiez avec `tcpdump` sur `pas_h1`, avec `show ip rip status`, et en
contrôlant que chaque routeur apprend toujours les réseaux d'hôtes de l'autre.
""": """
Der Standort `pas` hat zwei Router, auf denen RIP bereits in allen Netzen läuft: `pas_r1` versorgt
`pas_lan1` (wo sich der Host `pas_h1` befindet) und `pas_lan3`, `pas_r2` versorgt `pas_lan2`.
Starten Sie auf `pas_h1` `tcpdump -ni eth0 udp port 520`: `pas_r1` sendet seine RIP-Ankündigungen in
das Netz der Arbeitsplatzrechner, wo kein Router sie erwartet.

Sorgen Sie dafür, dass `pas_r1` und `pas_r2` in ihren Host-Netzen (`pas_lan1`, `pas_lan2` und
`pas_lan3`) **keine Ankündigung mehr** senden, diese Netze aber weiterhin dem anderen Router
**ankündigen** (Abschnitt @@ref:passive@@). Prüfen Sie mit `tcpdump` auf `pas_h1`, mit
`show ip rip status` und indem Sie kontrollieren, dass jeder Router die Host-Netze des anderen
weiterhin lernt.
""",
    """
**Solution.** Sur `pas_r1` :

```
router rip
 passive-interface eth0
 passive-interface eth2
```

et sur `pas_r2` :

```
router rip
 passive-interface eth0
```

`show ip rip status` liste alors ces interfaces sous *Passive Interface(s)* ; leurs réseaux restent
`C(i)` dans `show ip rip` et l'autre routeur les garde. Retirer la commande `network` d'un LAN ne
conviendrait pas : le réseau ne serait plus annoncé (sauf à ajouter `redistribute connected`, autre
solution acceptée).

Évaluation : `passive_lan1`, `passive_lan2`, `passive_lan3` (3 points chacun) : l'interface est passive
dans `show ip rip status` (ou RIP n'y est pas activé), aucune annonce du routeur n'a été entendue sur le
LAN pendant une fenêtre complète, le LAN figure toujours dans la table RIP du routeur, et l'autre
routeur l'apprend par RIP. Après la commande, il faut donc attendre une période avant l'évaluation.
""": """
**Lösung.** Auf `pas_r1`:

```
router rip
 passive-interface eth0
 passive-interface eth2
```

und auf `pas_r2`:

```
router rip
 passive-interface eth0
```

`show ip rip status` führt diese Interfaces dann unter *Passive Interface(s)* auf; ihre Netze bleiben
`C(i)` in `show ip rip`, und der andere Router behält sie. Die Anweisung `network` eines LAN zu
entfernen, wäre nicht richtig: Das Netz würde nicht mehr angekündigt (außer man ergänzt
`redistribute connected`, eine weitere akzeptierte Lösung).

Bewertung: `passive_lan1`, `passive_lan2`, `passive_lan3` (je 3 Punkte): Das Interface ist in
`show ip rip status` passiv (oder RIP ist darauf nicht aktiviert), keine Ankündigung des Routers wurde
während eines ganzen Fensters im LAN gehört, das LAN steht weiterhin in der RIP-Tabelle des Routers,
und der andere Router lernt es über RIP. Nach dem Befehl muss also ein Intervall vor der Bewertung
vergehen.
""",
    "aucune annonce RIP sur {lan}, qui reste annoncé à l'autre routeur": "keine RIP-Ankündigung in {lan}, das dem anderen Router weiterhin angekündigt wird",
    "Partie 5 — Route par défaut (site dfl)": "Teil 5 — Default-Route (Standort dfl)",
    "Route par défaut (site dfl)": "Default-Route (Standort dfl)",
    """
Dans le site `dfl`, `dfl_r2` est le routeur de sortie : il est relié par le lien `dfl_wan` à `dfl_isp`,
le routeur du fournisseur d'accès, et il a une route par défaut statique vers lui. RIP tourne entre
`dfl_r1` et `dfl_r2`, mais pas sur `dfl_wan` : on n'échange pas de routes RIP avec le fournisseur
d'accès. Depuis `dfl_h1`, `ping internet` (`{internet}`) échoue : seul `dfl_r2` sait sortir du site.

Faites annoncer par `dfl_r2` une **route par défaut** dans RIP (section @@ref:redistribution@@), sans
activer RIP sur le lien `dfl_wan`. Vérifiez que `dfl_r1` l'apprend et que `dfl_h1` joint `internet`
(`traceroute -n internet` montre le chemin).
""": """
Am Standort `dfl` ist `dfl_r2` der Ausgangsrouter: Er ist über den Link `dfl_wan` mit `dfl_isp`, dem
Router des Internetanbieters, verbunden und hat eine statische Default-Route zu ihm. RIP läuft
zwischen `dfl_r1` und `dfl_r2`, aber nicht auf `dfl_wan`: Mit dem Internetanbieter tauscht man keine
RIP-Routen aus. Von `dfl_h1` aus schlägt `ping internet` (`{internet}`) fehl: Nur `dfl_r2` weiß, wie
man den Standort verlässt.

Lassen Sie `dfl_r2` eine **Default-Route** in RIP ankündigen (Abschnitt @@ref:redistribution@@), ohne
RIP auf dem Link `dfl_wan` zu aktivieren. Prüfen Sie, dass `dfl_r1` sie lernt und dass `dfl_h1`
`internet` erreicht (`traceroute -n internet` zeigt den Weg).
""",
    """
**Solution.** Sur `dfl_r2` :

```
router rip
 default-information originate
```

`show ip rip` sur `dfl_r2` affiche `R(d) 0.0.0.0/0` (route engendrée par le routeur, métrique 1) ;
`dfl_r1` l'apprend avec la métrique 2. La route par défaut statique de `dfl_r2` sert à `dfl_r2`
lui-même : c'est `default-information originate` qui la fait connaître aux autres (`redistribute
static` ne l'annonce pas).

Évaluation : `default_routes` (3 points : `dfl_r1` a une route par défaut RIP), `default_pings` (6 :
`dfl_h1` joint `{internet}`).
""": """
**Lösung.** Auf `dfl_r2`:

```
router rip
 default-information originate
```

`show ip rip` auf `dfl_r2` zeigt `R(d) 0.0.0.0/0` (vom Router selbst erzeugte Route, Metrik 1);
`dfl_r1` lernt sie mit der Metrik 2. Die statische Default-Route von `dfl_r2` dient `dfl_r2` selbst:
Erst `default-information originate` macht sie den anderen bekannt (`redistribute
static` kündigt sie nicht an).

Bewertung: `default_routes` (3 Punkte: `dfl_r1` hat eine RIP-Default-Route), `default_pings` (6:
`dfl_h1` erreicht `{internet}`).
""",
    """
- métrique de la route par défaut sur `dfl_r1` : @@{default_metric:[0-9]+}@@
- code de la route `0.0.0.0/0` dans `show ip rip` sur `dfl_r2` : @@{default_code:>R(n)|R(d)|S(r)|C(i)}@@
""": """
- Metrik der Default-Route auf `dfl_r1`: @@{default_metric:[0-9]+}@@
- Code der Route `0.0.0.0/0` in `show ip rip` auf `dfl_r2`: @@{default_code:>R(n)|R(d)|S(r)|C(i)}@@
""",
    """
**Solution.** **2** sur `dfl_r1` (1 sur `dfl_r2`, plus 1) ; **R(d)** sur `dfl_r2`.

Évaluation : `default_answers_typed` (1 point : la métrique) ; pour l'enseignant seulement
(réponse choisie dans une liste) : `default_answers` (1 : le code).
""": """
**Lösung.** **2** auf `dfl_r1` (1 auf `dfl_r2`, plus 1); **R(d)** auf `dfl_r2`.

Bewertung: `default_answers_typed` (1 Punkt: die Metrik); nur für die Lehrkraft (Antwort aus einer
Liste gewählt): `default_answers` (1: der Code).
""",
    "dfl_r1 apprend la route par défaut par RIP": "dfl_r1 lernt die Default-Route über RIP",
    "dfl_h1 joint internet": "dfl_h1 erreicht internet",
    "Partie 6 — Redistribution d'une route statique (site red)": "Teil 6 — Redistribution einer statischen Route (Standort red)",
    "Redistribution d'une route statique (site red)": "Redistribution einer statischen Route (Standort red)",
    """
Dans le site `red`, RIP tourne entre `red_r2` et `red_r3`. Les machines virtuelles de `red_hv` sont dans
le réseau `vmnet` (`{vmnet}`), accessible uniquement par `red_hv` (`{hv}`), qui ne parle pas RIP :
aucun routeur ne connaît ce réseau.

- Sur `red_r3`, ajoutez **dans FRR** une route statique vers `vmnet` passant par `red_hv` (commande
  `ip route` du mode configuration de `vtysh`, et non la commande Linux `ip route add`).
- Faites annoncer cette route par RIP avec la métrique **{metric}** (section @@ref:redistribution@@).

Vérifiez que `red_r2` apprend la route et que `red_h2` joint la machine virtuelle `vm` (`{vm}`).
""": """
Am Standort `red` läuft RIP zwischen `red_r2` und `red_r3`. Die virtuellen Maschinen von `red_hv`
liegen im Netz `vmnet` (`{vmnet}`), das nur über `red_hv` (`{hv}`) erreichbar ist, der kein RIP
spricht: Kein Router kennt dieses Netz.

- Fügen Sie auf `red_r3` **in FRR** eine statische Route zu `vmnet` über `red_hv` hinzu (Befehl
  `ip route` im Konfigurationsmodus von `vtysh`, nicht der Linux-Befehl `ip route add`).
- Lassen Sie diese Route von RIP mit der Metrik **{metric}** ankündigen (Abschnitt
  @@ref:redistribution@@).

Prüfen Sie, dass `red_r2` die Route lernt und dass `red_h2` die virtuelle Maschine `vm` (`{vm}`)
erreicht.
""",
    """
**Solution.** Sur `red_r3` :

```
ip route {vmnet} {hv}
router rip
 redistribute static metric {metric}
```

`show ip rip` sur `red_r3` affiche `S(r) {vmnet}` — avec la métrique 1 dans sa propre table : la
métrique {metric} est celle des **annonces** — et `red_r2` l'apprend avec {metric_plus_1}. Une route
ajoutée avec `ip route add` sous Linux serait une route du noyau (`proto boot`) : `redistribute static`
ne l'annoncerait pas (il faudrait `redistribute kernel`), et l'évaluation ne la compte pas.

Évaluation : `static_route_r3` (2 points : `red_r3` a une route statique de FRR, `proto static` dans
`ip route`, vers `vmnet` par `red_hv`), `static_redistributed` (3 : `red_r2` l'apprend par RIP),
`static_metric` (1 : métrique {metric_plus_1} dans la table RIP de `red_r2`), `static_pings` (2 :
`red_h2` joint `vm`).
""": """
**Lösung.** Auf `red_r3`:

```
ip route {vmnet} {hv}
router rip
 redistribute static metric {metric}
```

`show ip rip` auf `red_r3` zeigt `S(r) {vmnet}` — in seiner eigenen Tabelle mit der Metrik 1: Die
Metrik {metric} ist die der **Ankündigungen** —, und `red_r2` lernt sie mit {metric_plus_1}. Eine
unter Linux mit `ip route add` hinzugefügte Route wäre eine Kernel-Route (`proto boot`):
`redistribute static` würde sie nicht ankündigen (dafür bräuchte es `redistribute kernel`), und die
Bewertung zählt sie nicht.

Bewertung: `static_route_r3` (2 Punkte: `red_r3` hat eine statische Route von FRR, `proto static` in
`ip route`, zu `vmnet` über `red_hv`), `static_redistributed` (3: `red_r2` lernt sie über RIP),
`static_metric` (1: Metrik {metric_plus_1} in der RIP-Tabelle von `red_r2`), `static_pings` (2:
`red_h2` erreicht `vm`).
""",
    """
- code de la route vers `vmnet` dans `show ip rip` sur `red_r3` : @@{static_code:>R(n)|R(s)|S(r)|C(r)}@@
- métrique avec laquelle `red_r3` l'annoncerait si `metric` n'était pas précisé :
  @@{default_redistribution_metric:[0-9]+}@@
""": """
- Code der Route zu `vmnet` in `show ip rip` auf `red_r3`: @@{static_code:>R(n)|R(s)|S(r)|C(r)}@@
- Metrik, mit der `red_r3` sie ankündigen würde, wenn `metric` nicht angegeben wäre:
  @@{default_redistribution_metric:[0-9]+}@@
""",
    "route statique de FRR de red_r3 vers vmnet par red_hv": "statische Route von FRR von red_r3 zu vmnet über red_hv",
    "red_r2 apprend vmnet par RIP": "red_r2 lernt vmnet über RIP",
    "red_h2 joint vm": "red_h2 erreicht vm",
    "Partie 7 — Métriques et choix des chemins (site met)": "Teil 7 — Metriken und Wahl der Wege (Standort met)",
    "Métriques et choix des chemins (site met)": "Metriken und Wahl der Wege (Standort met)",
    """
Le site `met` est un anneau `met_r1` – `met_r2` – `met_r3` – `met_r4`, où RIP tourne déjà partout. Le
lien `met_l13` relie directement `met_r1` et `met_r3`, mais c'est un lien **lent**, prévu comme
secours. `met_r1` dessert le réseau `met_lan1` de l'hôte `met_h1`, `met_r3` le réseau `met_lan3`.

Depuis `met_r1`, comparez `ping met_r3-eth1` (par le lien `met_l13`) et `ping met_r2` : `met_l13` est
un lien lent. Pourtant `traceroute -n met_r3` depuis `met_h1` montre que le trafic entre `met_lan1` et
`met_lan3` l'emprunte : pourquoi ?

- Sur `met_r1` et sur `met_r3`, ajoutez **{offset}** à la métrique de toutes les routes **annoncées
  sur `met_l13`** (une `offset-list` en sortie, section @@ref:tuning@@). Ne retirez pas `met_l13` de
  RIP : il doit rester disponible comme chemin de secours.
- Les deux chemins de l'anneau, par `met_r2` et par `met_r4`, ont alors la même métrique : sur `met_r1`
  et sur `met_r3`, autorisez RIP à installer les deux.

Vérifiez avec `show ip rip` et `ip route` sur `met_r1` (deux prochains sauts vers `met_lan3`) et avec
`traceroute` de `met_h1` vers `met_r3`. Pour éprouver le secours, coupez sur `met_r1` les interfaces de
`met_l12` et de `met_l14` (`ip link set eth1 down`, `ip link set eth3 down`) : après le *timeout*, le
trafic doit passer par `met_l13`. **Rétablissez-les ensuite** (`ip link set eth1 up`,
`ip link set eth3 up`) : l'évaluation lit l'anneau en état de marche.
""": """
Der Standort `met` ist ein Ring `met_r1` – `met_r2` – `met_r3` – `met_r4`, auf dem RIP bereits
überall läuft. Der Link `met_l13` verbindet `met_r1` und `met_r3` direkt, aber es ist ein
**langsamer** Link, als Backup vorgesehen. `met_r1` versorgt das Netz `met_lan1` des Hosts `met_h1`,
`met_r3` das Netz `met_lan3`.

Vergleichen Sie von `met_r1` aus `ping met_r3-eth1` (über den Link `met_l13`) und `ping met_r2`:
`met_l13` ist ein langsamer Link. Dennoch zeigt `traceroute -n met_r3` von `met_h1` aus, dass der
Verkehr zwischen `met_lan1` und `met_lan3` ihn nimmt: Warum?

- Addieren Sie auf `met_r1` und auf `met_r3` **{offset}** zur Metrik aller Routen, die **auf
  `met_l13` angekündigt** werden (eine ausgehende `offset-list`, Abschnitt @@ref:tuning@@). Nehmen Sie
  `met_l13` nicht aus RIP heraus: Er muss als Backup-Weg verfügbar bleiben.
- Die beiden Wege des Rings, über `met_r2` und über `met_r4`, haben dann dieselbe Metrik: Erlauben
  Sie RIP auf `met_r1` und auf `met_r3`, beide zu installieren.

Prüfen Sie mit `show ip rip` und `ip route` auf `met_r1` (zwei Next Hops zu `met_lan3`) und mit
`traceroute` von `met_h1` zu `met_r3`. Um das Backup zu testen, schalten Sie auf `met_r1` die
Interfaces von `met_l12` und von `met_l14` ab (`ip link set eth1 down`, `ip link set eth3 down`):
Nach dem *timeout* muss der Verkehr über `met_l13` laufen. **Schalten Sie sie danach wieder ein**
(`ip link set eth1 up`, `ip link set eth3 up`): Die Bewertung liest den Ring im funktionierenden
Zustand.
""",
    """
**Solution.** RIP compte les sauts : par `met_l13`, `met_lan3` est à 2 sauts de `met_r1`, contre 3 par
l'anneau. Sur `met_r1` (interface `{r1_if}`) et sur `met_r3` (interface `{r3_if}`) :

```
! met_r1
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r1_if}
 allow-ecmp
!
! met_r3
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r3_if}
 allow-ecmp
```

`met_r3` annonce désormais `met_lan3` sur `met_l13` avec la métrique {announced} : pour `met_r1`, le
chemin direct vaut {backup}, l'anneau 3. `ip route show {lan3}` sur `met_r1` affiche deux `nexthop`,
`{r2_l12}` (`met_r2`) et `{r4_l14}` (`met_r4`). Un décalage en entrée (`in`) aurait le même effet sur
les tables, mais c'est l'annonce qui est demandée et évaluée. Une route déjà apprise par `met_l13` cède
la place à l'anneau en une ou deux périodes, sans rien faire d'autre (mesuré : un prochain saut de
l'anneau 40 s après la commande, les deux 75 s après ; `clear ip rip` n'est pas nécessaire).

Évaluation : `backup_offset_r1` et `backup_offset_r3` (2 points chacun : sur `met_l13`, le routeur
annonce son LAN avec la métrique {announced}), `backup_path_r1` et `backup_path_r3` (2 chacun : la route
vers le LAN d'en face ne passe plus par `met_l13`, qui l'annonce toujours avec une métrique inférieure à
16), `ecmp_r1` et `ecmp_r3` (2 chacun : les deux prochains sauts de l'anneau).
""": """
**Lösung.** RIP zählt Hops: Über `met_l13` ist `met_lan3` 2 Hops von `met_r1` entfernt, über den Ring
3. Auf `met_r1` (Interface `{r1_if}`) und auf `met_r3` (Interface `{r3_if}`):

```
! met_r1
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r1_if}
 allow-ecmp
!
! met_r3
access-list {acl} permit any
router rip
 offset-list {acl} out {offset} {r3_if}
 allow-ecmp
```

`met_r3` kündigt `met_lan3` auf `met_l13` jetzt mit der Metrik {announced} an: Für `met_r1` ist der
direkte Weg {backup} wert, der Ring 3. `ip route show {lan3}` auf `met_r1` zeigt zwei `nexthop`,
`{r2_l12}` (`met_r2`) und `{r4_l14}` (`met_r4`). Ein Aufschlag beim Empfang (`in`) hätte dieselbe
Wirkung auf die Tabellen, aber verlangt und bewertet wird die Ankündigung. Eine bereits über `met_l13`
gelernte Route weicht dem Ring innerhalb von ein oder zwei Intervallen, ohne weiteres Zutun (gemessen:
ein Next Hop des Rings 40 s nach dem Befehl, beide 75 s danach; `clear ip rip` ist nicht nötig).

Bewertung: `backup_offset_r1` und `backup_offset_r3` (je 2 Punkte: Auf `met_l13` kündigt der Router
sein LAN mit der Metrik {announced} an), `backup_path_r1` und `backup_path_r3` (je 2: Die Route zum
gegenüberliegenden LAN führt nicht mehr über `met_l13`, der es weiterhin mit einer Metrik unter 16
ankündigt), `ecmp_r1` und `ecmp_r3` (je 2: die beiden Next Hops des Rings).
""",
    """
Après ces réglages, sur `met_r1` :

- métrique de la route vers `met_lan3` : @@{metric_ring:[0-9]+}@@
- nombre de prochains sauts de cette route : @@{nexthops:[0-9]+}@@
- métrique qu'aurait la route vers `met_lan3` si elle passait par `met_l13` : @@{metric_backup:[0-9]+}@@
""": """
Nach diesen Einstellungen, auf `met_r1`:

- Metrik der Route zu `met_lan3`: @@{metric_ring:[0-9]+}@@
- Anzahl der Next Hops dieser Route: @@{nexthops:[0-9]+}@@
- Metrik, die die Route zu `met_lan3` hätte, wenn sie über `met_l13` führte: @@{metric_backup:[0-9]+}@@
""",
    """
**Solution.** Métrique **3** par l'anneau, avec **2** prochains sauts ; par `met_l13`, la route
vaudrait **{backup}** (1 pour `met_lan3` sur `met_r3`, plus {offset} en sortie de `met_r3`, plus 1 à la
réception par `met_r1`).

Évaluation : `backup_answers` (3 points : 1 par réponse).
""": """
**Lösung.** Metrik **3** über den Ring, mit **2** Next Hops; über `met_l13` wäre die Route
**{backup}** wert (1 für `met_lan3` auf `met_r3`, plus {offset} beim Senden durch `met_r3`, plus 1
beim Empfang durch `met_r1`).

Bewertung: `backup_answers` (3 Punkte: 1 pro Antwort).
""",
    "pénalité des routes annoncées par {r} sur met_l13": "Aufschlag auf die von {r} auf met_l13 angekündigten Routen",
    "{r} joint {lan} par l'anneau, met_l13 restant en secours": "{r} erreicht {lan} über den Ring, met_l13 bleibt als Backup",
    "{r} répartit le trafic vers {lan} entre met_r2 et met_r4": "{r} verteilt den Verkehr zu {lan} auf met_r2 und met_r4",
    "Partie 8 — Sécurité (site sec)": "Teil 8 — Sicherheit (Standort sec)",
    "Sécurité (site sec)": "Sicherheit (Standort sec)",
    """
Le site `sec` a deux routeurs, `sec_r1` et `sec_r2`, reliés par le lien `sec_l12`. RIP y tourne déjà
partout, et l'interface `eth0` de `sec_r2`, sur son réseau d'hôtes `sec_lan2`, est passive.

**Authentifier le lien entre les routeurs.** Sur `sec_l12`, authentifiez les annonces RIP en **MD5**
avec un trousseau de clés (de nom quelconque) contenant la clé numéro **{key_id}**, de secret `{secret}`
(section @@ref:security@@). Tant qu'une seule extrémité est configurée, chacun des deux routeurs rejette
les annonces de l'autre. Contrôlez avec `tcpdump -v`, qui affiche l'en-tête d'authentification, et avec
la colonne *BadPackets* de `show ip rip status`.

**Un intrus.** Un réseau qui ne figure pas dans le plan d'adressage est présent dans les tables de
`sec_r1` et de `sec_r2`. Trouvez quelle machine l'annonce, et sur quel réseau (colonne *From* de
`show ip rip`, puis `tcpdump`). Faites ensuite en sorte que les routeurs **ignorent ses annonces**, tout
en continuant à annoncer le réseau où elle se trouve. L'interface passive suffisait-elle ?
""": """
Der Standort `sec` hat zwei Router, `sec_r1` und `sec_r2`, die über den Link `sec_l12` verbunden sind.
RIP läuft dort bereits überall, und das Interface `eth0` von `sec_r2` in seinem Host-Netz `sec_lan2`
ist passiv.

**Den Link zwischen den Routern authentifizieren.** Authentifizieren Sie auf `sec_l12` die
RIP-Ankündigungen mit **MD5**, mit einem Schlüsselbund (beliebiger Name), der den Schlüssel Nummer
**{key_id}** mit dem Geheimnis `{secret}` enthält (Abschnitt @@ref:security@@). Solange nur ein Ende
konfiguriert ist, weist jeder der beiden Router die Ankündigungen des anderen zurück. Prüfen Sie mit
`tcpdump -v`, das den Authentifizierungs-Header anzeigt, und mit der Spalte *BadPackets* von
`show ip rip status`.

**Ein Eindringling.** Ein Netz, das nicht im Adressplan steht, ist in den Tabellen von `sec_r1` und
von `sec_r2` vorhanden. Finden Sie heraus, welche Maschine es ankündigt und in welchem Netz (Spalte
*From* von `show ip rip`, dann `tcpdump`). Sorgen Sie dann dafür, dass die Router **ihre
Ankündigungen ignorieren**, das Netz, in dem sie sich befindet, aber weiterhin ankündigen. Genügte das
passive Interface?
""",
    """
**Solution.** Sur `sec_r1` et sur `sec_r2`, le trousseau puis l'interface `eth1` du lien :

```
key chain {chain}
 key {key_id}
  key-string {secret}
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain {chain}
```

Avec `ip rip authentication string {secret}` à la place du trousseau, les annonces portent le
numéro de clé 1 et non {key_id} : un voisin configuré avec le trousseau les rejette, et
l'évaluation ne les compte pas.

L'intrus est `{intruder}`, une machine de `sec_lan2` (cachée sur le schéma) qui annonce `{ghost}` :
`show ip rip` sur `sec_r2` donne `R(n) {ghost}` *From* `{intruder}`, et `tcpdump -ni eth0 udp port 520`
sur `sec_r2` montre ses annonces. L'interface `eth0` de `sec_r2` est passive, mais elle écoute toujours.
Sur `sec_r2` :

```
interface eth0
 ip rip receive version none
```

puis `clear ip rip` sur les deux routeurs (ou attendre le *timeout*). Autres solutions acceptées : ne
plus activer RIP sur `eth0` (`no network {lan2}`) et annoncer le LAN avec `redistribute connected` ; un
filtre en entrée (`distribute-list prefix … in eth0`) ; l'authentification sur `eth0`.

Évaluation : `auth_l12` (8 points : 4 par extrémité dont les annonces entendues sur le lien portent une
empreinte MD5 valide pour la clé {key_id}), `rogue_ignored` (7 : `sec_r2` refuse ce qu'il reçoit sur `eth0`
(RIP retiré de l'interface, `receive version none`, authentification ou filtre en entrée), `{ghost}`
n'est plus dans la table de routage des deux routeurs et `sec_r1` apprend toujours `sec_lan2` par RIP ;
l'absence seule ne suffit pas : juste après le démarrage, `sec_r2` n'a pas encore entendu l'intrus).
""": """
**Lösung.** Auf `sec_r1` und auf `sec_r2` den Schlüsselbund, dann das Interface `eth1` des Links:

```
key chain {chain}
 key {key_id}
  key-string {secret}
  exit
 exit
interface eth1
 ip rip authentication mode md5
 ip rip authentication key-chain {chain}
```

Mit `ip rip authentication string {secret}` statt des Schlüsselbunds tragen die Ankündigungen die
Schlüsselnummer 1 und nicht {key_id}: Ein mit dem Schlüsselbund konfigurierter Nachbar weist sie
zurück, und die Bewertung zählt sie nicht.

Der Eindringling ist `{intruder}`, eine Maschine in `sec_lan2` (im Schema verborgen), die `{ghost}`
ankündigt: `show ip rip` auf `sec_r2` liefert `R(n) {ghost}` *From* `{intruder}`, und
`tcpdump -ni eth0 udp port 520` auf `sec_r2` zeigt seine Ankündigungen. Das Interface `eth0` von
`sec_r2` ist passiv, hört aber weiterhin zu. Auf `sec_r2`:

```
interface eth0
 ip rip receive version none
```

dann `clear ip rip` auf beiden Routern (oder den *timeout* abwarten). Weitere akzeptierte Lösungen:
RIP auf `eth0` nicht mehr aktivieren (`no network {lan2}`) und das LAN mit `redistribute connected`
ankündigen; ein Eingangsfilter (`distribute-list prefix … in eth0`); Authentifizierung auf `eth0`.

Bewertung: `auth_l12` (8 Punkte: 4 pro Ende, dessen auf dem Link gehörte Ankündigungen einen für den
Schlüssel {key_id} gültigen MD5-Digest tragen), `rogue_ignored` (7: `sec_r2` weist zurück, was es auf
`eth0` empfängt (RIP von dem Interface entfernt, `receive version none`, Authentifizierung oder ein
Eingangsfilter), `{ghost}` steht in der Routing-Tabelle keines der beiden Router mehr, und `sec_r1` lernt
`sec_lan2` weiterhin über RIP; das Fehlen allein genügt nicht: direkt nach dem Start hat `sec_r2` den
Eindringling noch nicht gehört).
""",
    "Partie 9 — RIPng (bonus, site ng)": "Teil 9 — RIPng (Bonus, Standort ng)",
    "RIPng (bonus, site ng)": "RIPng (Bonus, Standort ng)",
    """
Le site `ng` n'a que des adresses IPv6 (voir le plan d'adressage) : `ng_r1` dessert le réseau `ng_lan1`
de l'hôte `ng_h1`, `ng_r2` le réseau `ng_lan2`. Aucune route n'y est échangée : depuis `ng_h1`,
`ping ng_r2` (`{r2}`) échoue.

Activez **RIPng** sur les deux routeurs, sur toutes leurs interfaces (section @@ref:ripng@@). Vérifiez
avec `show ipv6 ripng`, `ip -6 route` et `ping ng_r2` depuis `ng_h1`.
""": """
Der Standort `ng` hat nur IPv6-Adressen (siehe Adressplan): `ng_r1` versorgt das Netz `ng_lan1` des
Hosts `ng_h1`, `ng_r2` das Netz `ng_lan2`. Dort werden keine Routen ausgetauscht: Von `ng_h1` aus
schlägt `ping ng_r2` (`{r2}`) fehl.

Aktivieren Sie **RIPng** auf den beiden Routern, auf allen ihren Interfaces (Abschnitt
@@ref:ripng@@). Prüfen Sie mit `show ipv6 ripng`, `ip -6 route` und `ping ng_r2` von `ng_h1` aus.
""",
    """
**Solution.** Sur `ng_r1` et sur `ng_r2` :

```
router ripng
 network eth0
 network eth1
```

`ip -6 route` montre le préfixe du LAN d'en face avec `proto ripng` et un prochain saut lien-local
(`via fe80::… dev eth1`).

Évaluation (points de bonus) : `ripng_routes` (4 : 2 par routeur qui apprend par RIPng le LAN de
l'autre), `ripng_pings` (2 : `ng_h1` joint `ng_r2` en IPv6).
""": """
**Lösung.** Auf `ng_r1` und auf `ng_r2`:

```
router ripng
 network eth0
 network eth1
```

`ip -6 route` zeigt das Präfix des gegenüberliegenden LAN mit `proto ripng` und einem
Link-Local-Next-Hop (`via fe80::… dev eth1`).

Bewertung (Bonuspunkte): `ripng_routes` (4: 2 pro Router, der das LAN des anderen über RIPng lernt),
`ripng_pings` (2: `ng_h1` erreicht `ng_r2` über IPv6).
""",
    "chaque routeur du site ng apprend par RIPng le LAN de l'autre": "jeder Router des Standorts ng lernt das LAN des anderen über RIPng",
    "ng_h1 joint ng_r2 en IPv6": "ng_h1 erreicht ng_r2 über IPv6",
}}
