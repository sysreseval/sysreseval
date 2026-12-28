"""Link aggregation lab: Linux bonding (active-backup, LACP), aggregates in Linux switches, LLDP.

Five independent sites, one per part, and a bonus on the first one (completing a part gives all
its points whatever the others).  Every link of the schema is a point-to-point Kathara network (a
"cable"):

- ``lldp`` (part 1): the server ``lldp_srv`` is cabled to two core switches ``lldp_core1`` /
  ``lldp_core2`` and to the box of an operator ``lldp_isp``, three hidden machines without terminal
  that run lldpd with names, port IDs and management addresses drawn for the instance; the
  students run lldpd on the server, discover the three boxes, announce a system description and
  stop announcing towards the operator (``rx-only``).  Graded on the far side (the neighbour tables
  of the core switches and of the operator's box) and by forms;
- ``ab`` (part 2): ``ab_srv`` is cabled to two switches ``ab_sw1`` / ``ab_sw2`` (Linux bridges,
  joined by one link), ``ab_gw`` is behind ``ab_sw2``; the students build an active-backup bond
  with ARP monitoring (a VDE link never loses its carrier at the far end, so ``miimon`` cannot see a
  failure beyond the local port).  Each evaluation cuts the port of ``ab_sw1`` towards the server
  for 6 s (``ab-cut pulse``: an nft netdev table, carrier untouched) while ``ab_srv`` pings ``ab_gw``
  every 100 ms; the user states ``ab_cut`` / ``ab_uncut`` let the students make the experiment;
- ``lacp`` (part 3): ``lacp_srv`` has two links to ``lacp_sw``, whose aggregate ``po1`` (802.3ad,
  fast, layer3+4, port of its bridge) is given; ``lacp_pc`` (iperf3 server) is behind it; the
  students build the LACP bond of the server;
- ``isl`` (part 4): two switches ``isl_sw1`` / ``isl_sw2`` joined by two parallel links, both ports
  of their STP bridges (one blocked), ``isl_pc1`` / ``isl_pc2`` (iperf3 server) behind them; the
  students replace the two ports by an LACP aggregate on both switches;
- ``fix`` (part 5): ``fix_srv`` -> ``fix_sw`` -> ``fix_pc``, shipped with three faults: the server in
  balance-xor while the switch speaks LACP, ``eth1`` of the switch outside its aggregate,
  ``min_links 3`` on the aggregate of the switch;
- bonus (site ``lldp``): ``lldp_core1`` announces by LLDP the management VLAN of its port; the
  students create the VLAN interface and reach the management address of the switch.

The member links of the ``lacp`` and ``isl`` sites are capped at 20 Mbit/s by a ``tc`` tbf at both
ends (one flow then gets ~19 Mbit/s, four flows over two links ~38).  Every interface has a fixed
MAC address (``data.macs``): the system MAC of ``lacp_sw`` (a form answer) and the root bridge of
the ``isl`` site (hence the port STP blocks, another one) are known in advance.  Grading reads the
bonds with ``ip -j -d link`` at both ends (lib/bonding.py), the LLDP neighbours with ``lldpcli -f
json0`` (lib/lldp.py), real pings, and the transmit counters of the members around 64 UDP flows
sent by ``hping3`` (each member must carry at least 10 of them).  The states ``solve_<part>`` apply
the reference solution of one part, ``final`` all of them (it waits for STP, about 30 s).  Facts
verified live on s17 (2026-11-21): see lib/bonding.py and lib/lldp.py.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List, Optional

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_mac_address
from net_config import set_ip_forward
from bridging import bridge_info, bridge_ports, get_ip_links, link_master, normalize_mac, port_states, vlan_links
from bonding import (
    bond_info, bond_slaves, get_tx_packets, hping_flows_cmd, lacp_aggregated, lacp_partner_is, packets_delta,
)
from lldp import LLDP_MAC, get_lldp_neighbors, lldp_neighbor

default_language = 'fr'
tr = make_tr(default_language)

title = tr("LACP et LLDP : agrégation de liens (bonding) et découverte des voisins", en="LACP and LLDP: link aggregation (bonding) and neighbour discovery")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
# An evaluation pings, sends 64 UDP flows per aggregate and cuts the port of ab_sw1 for 6 s.
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("netdev13")        # base13 + lldpd (FRR itself is not used)
#: netdev13 weighs 6 by default (FRR daemons running): here no FRR runs
MACHINE = {'image': IMAGE, 'weight': 1}
HIDDEN = {**MACHINE, 'hidden': True, 'allow_connection': False}

BOND = "bond0"            # the aggregates the students create (imposed name)
SW_BOND = "po1"           # the aggregates of the given switches ("port-channel 1")
BRIDGE = "br0"
MAC_PREFIX = "02:53:52"
LINK_RATE = "20mbit"      # each member link of the lacp and isl sites, both ends
CAP_CMD = "tc qdisc replace dev {dev} root tbf rate " + LINK_RATE + " burst 64kb latency 50ms"
ARP_INTERVAL = 200        # ms, asked in part 2 (measured: 6 s cut -> 0.6 s lost)
CUT_SECONDS = 6
PING_COUNT, PING_INTERVAL = 80, 0.1
MAX_LOST = 20             # pings lost during the cut: 2 s (miimon alone loses ~60, arp 1000 ms ~30)
CUT_TABLE = "sre_cut"
AB_CUT = "/usr/local/sbin/ab-cut"
FLOWS, FLOW_PORT, MIN_PER_LINK, MIN_DELIVERED = 64, 20000, 10, 60
HASH_POLICIES = ('layer3+4', 'encap3+4')
PING = "ping -c 2 -w 4"
LLDP_CONF = "/etc/lldpd.d/sre.conf"
LLDP_TTL, LLDP_TX_INTERVAL = 120, 30
LACP_MAC = "01:80:c2:00:00:02"
LACP_KEY, LACP_PRIORITY = 15, 65535
DATACENTRES = ('par', 'lyo', 'lil', 'nan', 'tls', 'bdx', 'mrs', 'stg', 'ren', 'gre')

# Every link is a point-to-point network: {network: {machine: ethN}}.
_TOPOLOGY = {
    # part 1 / bonus: LLDP
    'lldp_l1': {'lldp_srv': 0, 'lldp_core1': 0},
    'lldp_l2': {'lldp_srv': 1, 'lldp_core2': 0},
    'lldp_l3': {'lldp_srv': 2, 'lldp_isp': 0},
    # part 2: active-backup towards two switches
    'ab_l1': {'ab_srv': 0, 'ab_sw1': 0},
    'ab_l2': {'ab_srv': 1, 'ab_sw2': 0},
    'ab_l12': {'ab_sw1': 1, 'ab_sw2': 1},
    'ab_l3': {'ab_sw2': 2, 'ab_gw': 0},
    # part 3: LACP between a server and a switch
    'lacp_l1': {'lacp_srv': 0, 'lacp_sw': 0},
    'lacp_l2': {'lacp_srv': 1, 'lacp_sw': 1},
    'lacp_l3': {'lacp_sw': 2, 'lacp_pc': 0},
    # part 4: aggregate between two switches
    'isl_a1': {'isl_pc1': 0, 'isl_sw1': 0},
    'isl_t1': {'isl_sw1': 1, 'isl_sw2': 1},
    'isl_t2': {'isl_sw1': 2, 'isl_sw2': 2},
    'isl_a2': {'isl_pc2': 0, 'isl_sw2': 0},
    # part 5: troubleshooting
    'fix_l1': {'fix_srv': 0, 'fix_sw': 0},
    'fix_l2': {'fix_srv': 1, 'fix_sw': 1},
    'fix_l3': {'fix_sw': 2, 'fix_pc': 0},
}
#: (machine, network) -> macs.<key>: a fixed MAC address on every interface
MAC_KEYS = {(m, net): f"{m}_eth{i}" for net, members in _TOPOLOGY.items() for m, i in members.items()}
#: the IPv4 network of each site
SITE_NETS = ('lldp_mgmt', 'ab', 'lacp', 'isl', 'fix')
#: ips.<key> -> (network, host part)
HOSTS = {
    'lldp_core1': ('lldp_mgmt', 2), 'lldp_core2': ('lldp_mgmt', 3), 'lldp_srv': ('lldp_mgmt', 10),
    'ab_gw': ('ab', 1), 'ab_srv': ('ab', 10),
    'lacp_srv': ('lacp', 10), 'lacp_pc': ('lacp', 20),
    'isl_pc1': ('isl', 1), 'isl_pc2': ('isl', 2),
    'fix_srv': ('fix', 10), 'fix_pc': ('fix', 20),
}
#: the names written in /etc/hosts (the management addresses of the core switches are not given)
HOST_NAMES = ('ab_gw', 'ab_srv', 'lacp_srv', 'lacp_pc', 'isl_pc1', 'isl_pc2', 'fix_srv', 'fix_pc')
ISL_SWITCHES = ('isl_sw1', 'isl_sw2')
LLDP_SWITCHES = ('ab_sw1', 'ab_sw2', 'lacp_sw', 'isl_sw1', 'isl_sw2', 'fix_sw')
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice.  Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

# The silent cut of part 2, installed on ab_sw1 by `initial`: a dead cable whose carrier stays up at
# both ends.  Every frame entering or leaving the port eth0 of ab_sw1 (towards ab_srv eth0) is
# dropped at the device (netdev ingress and egress hooks), its own STP BPDUs and LLDPDUs included:
# a cut of the forwarded frames only (bridge family) let the BPDUs sent every 2 s reach ab_srv,
# whose bond then took eth0 back (any frame received makes a backup member valid without
# arp_validate) and flapped (seen live: 23 pings of 80 lost instead of 6).
# `pulse N` is what an evaluation runs: a cut of N s, or nothing when a cut is already in place
# (left by the user state ab_cut: the student's experiment is not undone).
AB_CUT_SCRIPT = """#!/bin/sh
# ab-cut on|off|status|pulse SECONDS: silent cut of the port eth0 of ab_sw1 (towards ab_srv eth0).
# Every frame in or out of eth0 is dropped at the device (nft netdev table, ingress and egress
# hooks); the carrier stays up at both ends.
TABLE=""" + CUT_TABLE + """
case "$1" in
on)
    nft list table netdev $TABLE >/dev/null 2>&1 && exit 0
    nft -f - <<EOF
table netdev $TABLE {
    chain in {
        type filter hook ingress device "eth0" priority 0; policy drop;
    }
    chain out {
        type filter hook egress device "eth0" priority 0; policy drop;
    }
}
EOF
    ;;
off)
    nft delete table netdev $TABLE 2>/dev/null
    exit 0
    ;;
status)
    if nft list table netdev $TABLE >/dev/null 2>&1; then echo cut; else echo ok; fi
    ;;
pulse)
    if nft list table netdev $TABLE >/dev/null 2>&1; then
        sleep $(($2 + 2)); echo kept
    else
        sleep 1; "$0" on; sleep "$2"; "$0" off; echo pulsed
    fi
    ;;
*)
    echo "usage: $0 on|off|status|pulse SECONDS" >&2; exit 2
    ;;
esac
"""


def iface(machine: str, network: str) -> str:
    return f"eth{_TOPOLOGY[network][machine]}"


def mac_text(data, key: str) -> str:
    return normalize_mac(getattr(data.macs, key))


def isl_roles(data):
    """``(root, other)`` of the STP of the isl site: equal priorities, so the bridge with the
    lowest bridge MAC (the lowest MAC of its three ports) is the root."""
    def bridge_mac(m):
        return min((getattr(data.macs, f"{m}_eth{i}") for i in range(3)), key=int)
    sw1, sw2 = bridge_mac('isl_sw1'), bridge_mac('isl_sw2')
    return ('isl_sw1', 'isl_sw2') if int(sw1) < int(sw2) else ('isl_sw2', 'isl_sw1')


def isl_blocked_port(data) -> str:
    """The port STP blocks before the aggregate: on the non-root switch, the one facing the port
    of the root with the higher port id.  The ports are enslaved eth0, eth1, eth2 in that order on
    both switches, so the non-root's eth1 is its root port and its eth2 blocks."""
    return f"{isl_roles(data)[1]}_eth2"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    dc: str = ""
    core1_name: str = ""
    core2_name: str = ""
    isp_name: str = ""
    core1_port: str = ""
    core2_port: str = ""
    rack: str = ""
    mgmt_vlan: int = 0

    @classmethod
    def generate(cls):
        dc = random.choice(DATACENTRES)
        n1, n2 = random.sample(range(1, 20), 2)
        k1, k2 = random.sample(range(1, 49), 2)
        data = cls(dc=dc, core1_name=f"{dc}-core-{n1:02d}", core2_name=f"{dc}-core-{n2:02d}",
                   isp_name=f"cpe-{random.randint(1000, 9999)}", core1_port=f"Gi1/0/{k1}", core2_port=f"Gi2/0/{k2}",
                   rack=f"{random.choice('ABCDEFGH')}{random.randint(1, 12)}", mgmt_vlan=random.randint(100, 999))
        nets = random_ipv4networks(masks=[24] * len(SITE_NETS), from_private_network=True,
                                   exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        for name, net in zip(SITE_NETS, nets):
            setattr(data.nets, name, net)
        for key, (net, host) in HOSTS.items():
            network = getattr(data.nets, net)
            setattr(data.ips, key, IPv4Interface(f"{network.network_address + host}/{network.prefixlen}"))
        keys = sorted(set(MAC_KEYS.values()))
        for key, mac in zip(keys, random_mac_address(prefix=MAC_PREFIX, n=len(keys))):
            setattr(data.macs, key, mac)
        return data

    @property
    def srv_descr(self) -> str:
        """The system description the students announce from lldp_srv (part 1)."""
        return f"web server rack {self.rack}"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        'lldp_srv': {**MACHINE, 'color': 'lightblue'},
        'lldp_core1': HIDDEN, 'lldp_core2': HIDDEN, 'lldp_isp': HIDDEN,
        'ab_srv': {**MACHINE, 'color': 'lightblue'},
        'ab_sw1': {**MACHINE, 'color': 'lightyellow'}, 'ab_sw2': {**MACHINE, 'color': 'lightyellow'},
        'ab_gw': {**MACHINE, 'color': 'lightgrey'},
        'lacp_srv': {**MACHINE, 'color': 'lightblue'},
        'lacp_sw': {**MACHINE, 'color': 'lightyellow'},
        'lacp_pc': {**MACHINE, 'color': 'lightgrey'},
        'isl_sw1': {**MACHINE, 'color': 'lightyellow'}, 'isl_sw2': {**MACHINE, 'color': 'lightyellow'},
        'isl_pc1': {**MACHINE, 'color': 'lightgrey'}, 'isl_pc2': {**MACHINE, 'color': 'lightgrey'},
        'fix_srv': {**MACHINE, 'color': 'lightblue'},
        'fix_sw': {**MACHINE, 'color': 'lightyellow'},
        'fix_pc': {**MACHINE, 'color': 'lightgrey'},
    }
    # the links are hubs drawn as cables, not cables: the course, a question and the silent cut of part 2
    # rely on a link that never loses its carrier at the other end
    _network_specs = {
        **{n: {'color': 'lavender'} for n in _TOPOLOGY if n.startswith('lldp_')},
        **{n: {'mode': 'cable-hub', 'color': 'lightcyan'} for n in _TOPOLOGY if n.startswith('ab_')},
        **{n: {'mode': 'cable-hub', 'color': 'lemonchiffon'} for n in _TOPOLOGY if n.startswith('lacp_')},
        **{n: {'mode': 'cable-hub', 'color': 'mistyrose'} for n in _TOPOLOGY if n.startswith('isl_')},
        **{n: {'mode': 'cable-hub', 'color': 'honeydew'} for n in _TOPOLOGY if n.startswith('fix_')},
    }

    @property
    def _topology(self):
        macs = self.data.macs
        return {net: {m: (i, getattr(macs, MAC_KEYS[(m, net)])) for m, i in members.items()}
                for net, members in _TOPOLOGY.items()}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi agréger des liens"), tag="why")
            + tr("""

Un lien Ethernet est à la fois un **point unique de défaillance** et un **plafond de débit**.
Multiplier les câbles ne suffit pas : entre deux switchs, deux liens parallèles forment une boucle
que STP défait en bloquant l'un d'eux (la redondance est là, le débit non) ; entre un serveur et un
switch, deux interfaces avec deux adresses IP ne font pas un lien plus gros.

L'**agrégation de liens** (*link aggregation*, *LAG*, *port-channel*, *EtherChannel* ; *bonding*
sous Linux) regroupe N liens physiques, les **membres**, en **un lien logique** : une seule adresse
MAC, une seule adresse IP, un seul port pour STP et pour la table MAC des switchs. On y gagne :

- la **tolérance de panne** : la perte d'un membre ne coupe rien, le trafic passe par les autres ;
- le **débit cumulé**, réparti **par flux** (section @@ref:hashing@@) : un seul flux ne dépasse
  jamais le débit d'un membre.

Les membres relient les **deux mêmes équipements** (ou une paire de switchs qui se présentent comme
un seul, section @@ref:bridge@@), avec la même vitesse et le même duplex.
""")
            + info_subtitle(tr("Les modes du bonding Linux"), tag="modes")
            + tr("""

Le pilote `bonding` du noyau propose sept modes (`mode` de `ip link add ... type bond`) :

| mode | nom | principe | côté switch |
|------|-----|----------|-------------|
| 0 | `balance-rr` | les trames partent tour à tour sur chaque membre | agrégat statique ; les segments d'une connexion TCP arrivent dans le désordre |
| 1 | `active-backup` | un seul membre actif, les autres en secours | rien : marche vers **deux switchs différents** |
| 2 | `balance-xor` | le membre de chaque trame est choisi par hachage (`xmit_hash_policy`) | agrégat **statique** (« mode on ») |
| 3 | `broadcast` | chaque trame part sur tous les membres | rare |
| 4 | `802.3ad` | agrégat **négocié par LACP**, répartition par hachage | LACP |
| 5 | `balance-tlb` | émission répartie selon la charge, réception sur un seul membre | rien |
| 6 | `balance-alb` | `balance-tlb` + réception répartie en jouant sur les réponses ARP | rien |

En `active-backup`, `primary eth0` désigne le membre préféré (il reprend la main dès qu'il est de
nouveau valide, `primary_reselect always`). Le bond prend l'adresse MAC de **son premier membre** et
la donne à tous (`fail_over_mac none`) : après une bascule l'adresse ne change pas, et le bond émet
un **ARP gratuit** (`num_grat_arp`) par le nouveau membre pour que les switchs apprennent le nouveau
chemin.
""")
            + info_subtitle(tr("Détecter une panne : miimon ou surveillance ARP"), tag="monitoring")
            + tr("""

Un bond ne peut retirer un membre que s'il le sait en panne. Deux méthodes (exclusives : régler
l'une désactive l'autre) :

- **`miimon N`** : toutes les N ms, le bond regarde la **porteuse** (*carrier*) de chaque membre.
  Il voit un câble débranché ou une interface locale arrêtée, mais **rien au-delà** : un switch
  intermédiaire, un convertisseur de média, une optique qui perd des trames, un port distant mal
  configuré laissent la porteuse allumée. **Dans cette maquette**, les liens sont virtuels et ne
  perdent jamais leur porteuse à l'autre bout : `ip link set eth1 down` d'un côté laisse l'autre
  côté `UP`.
- **`arp_interval N arp_ip_target A.B.C.D`** (jusqu'à 16 cibles) : toutes les N ms, le bond envoie
  une requête ARP vers les cibles ; un membre qui n'a rien reçu pendant `arp_missed_max` (2)
  intervalles est déclaré en panne. C'est **tout le chemin** jusqu'à la cible qui est testé. Pour
  `active-backup` (et `balance-rr` / `balance-xor`), pas pour `802.3ad`. Par défaut
  (`arp_validate none`), **n'importe quelle trame** reçue suffit à juger un membre valide : un
  switch qui continue d'émettre ses propres trames (BPDU, LLDP) sur un lien dont la suite est
  coupée le fait paraître sain ; `arp_validate all` ne retient que le trafic ARP lié aux sondes.
- En `802.3ad`, **LACP** surveille lui-même chaque membre (section @@ref:lacp@@).

Mesuré dans cette maquette, une coupure silencieuse de 6 s du lien actif d'un bond `active-backup`
(un `ping` toutes les 100 ms) : avec `miimon` seul, **tout est perdu** pendant les 6 s ; avec la
surveillance ARP, environ 3 s de perte à 1000 ms, 0,6 s à 200 ms, 0,3 s à 100 ms.
""")
            + info_subtitle(tr("Répartir le trafic : le hachage par flux"), tag="hashing")
            + tr("""

En `balance-xor` et en `802.3ad`, le membre qui émet une trame est choisi par un **hachage** de ses
en-têtes, modulo le nombre de membres. Toutes les trames d'un même flux prennent donc le même
membre (pas de désordre), et **un flux ne dépasse jamais le débit d'un membre** ; N flux se
répartissent statistiquement. La politique `xmit_hash_policy` dit ce qui est haché :

| politique | champs | conséquence |
|-----------|--------|-------------|
| `layer2` (défaut) | adresses MAC et EtherType | tout le trafic entre deux machines (ou vers un routeur) prend le même membre |
| `layer2+3` | MAC + adresses IP | une paire d'adresses IP = un membre |
| `layer3+4` | adresses IP + ports TCP/UDP | les connexions entre deux mêmes machines se répartissent |
| `encap2+3`, `encap3+4` | en-têtes internes d'un tunnel | pour le trafic encapsulé |

Chaque extrémité choisit pour **ses propres émissions** : la politique du serveur décide du sens
serveur → switch, celle du switch du sens switch → serveur.

Mesuré dans cette maquette (deux membres bridés à 20 Mbit/s) : un flux `iperf3` obtient environ
19 Mbit/s, quatre flux (`iperf3 -P 4`) environ 38 Mbit/s. Il arrive que tous les flux tombent sur le
même membre (une chance sur huit avec quatre flux) : recommencez, ou prenez plus de flux.
""")
            + info_subtitle(tr("LACP (IEEE 802.3ad, aujourd'hui 802.1AX)"), tag="lacp")
            + tr("""

Un agrégat **statique** (`balance-xor`, « mode on » des switchs) ne vérifie rien : chaque
extrémité suppose l'autre configurée pareil. Une erreur de câblage (un membre branché sur un autre
switch) ou de configuration (un côté non agrégé) fait disparaître une partie du trafic, sans
message.

**LACP** (*Link Aggregation Control Protocol*) fait échanger des **LACPDU** sur chaque membre :

- trames du groupe *slow protocols*, adresse de destination **`01:80:c2:00:00:02`** (jamais
  relayée par un pont), EtherType **`0x8809`**, sous-type 1 ;
- chaque LACPDU porte les informations de l'**acteur** (l'émetteur) et ce qu'il sait du
  **partenaire** : priorité système + adresse MAC système (l'**identifiant système**), **clé**
  (des membres de même clé peuvent être agrégés ; Linux la déduit de la vitesse et du duplex : 15
  pour les interfaces virtuelles à 10 Gbit/s de cette maquette), priorité et numéro de port, état.

Les bits d'**état** d'un port (`port state` 63 = `0x3f` = les six premiers) :

| bit | nom | signification quand il vaut 1 |
|-----|-----|-------------------------------|
| 0x01 | *Activity* | port **actif** (il émet de lui-même) ; 0 = passif, il ne fait que répondre |
| 0x02 | *Timeout* | délai **court** demandé (*fast*) |
| 0x04 | *Aggregation* | port agrégeable |
| 0x08 | *Synchronization* | port dans le bon agrégat, en accord avec le partenaire |
| 0x10 | *Collecting* | il accepte les trames reçues |
| 0x20 | *Distributing* | il émet des trames de données |
| 0x40 | *Defaulted* | aucune information reçue du partenaire : valeurs par défaut |
| 0x80 | *Expired* | les informations du partenaire ont expiré |

- **Rythme** : *slow*, une LACPDU toutes les 30 s et expiration après 90 s ; *fast*, toutes les
  secondes et expiration après **3 s**. Sous Linux, `lacp_rate fast` demande au partenaire
  d'émettre vite (bit *Timeout* des LACPDU que l'on envoie).
- **Agrégateur** : les membres dont le partenaire a le même identifiant système et la même clé
  rejoignent le même agrégateur ; un membre qui voit un autre partenaire, ou aucun, est placé seul
  dans un autre agrégateur, **inactif** (ses trames reçues sont jetées). Linux garde l'agrégateur
  actif tant qu'il lui reste un port (`ad_select stable`).
- **`min_links N`** : le bond (donc le port du pont au-dessus) n'a de porteuse qu'avec au moins N
  membres actifs, pour basculer le trafic ailleurs quand trop de capacité est perdue ; trop élevé,
  il coupe tout.

Ce que LACP apporte par rapport à un agrégat statique : un membre branché ailleurs (autre
identifiant système) ou une extrémité non agrégée (pas de partenaire) est **écarté**, et une panne
d'un seul côté est détectée par l'absence de LACPDU pendant 3 intervalles.
""")
            + info_subtitle(tr("Configurer et observer sous Linux"), tag="linux")
            + tr("""

```
ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
ip link set eth0 down ; ip link set eth0 master bond0     # un membre doit être DOWN
ip link set eth1 down ; ip link set eth1 master bond0
ip link set bond0 up
ip address add 192.0.2.10/24 dev bond0
```

- L'adresse IP se met sur le bond, **jamais sur les membres**. Un membre doit être arrêté pour être
  ajouté (`Device can not be enslaved while up`) ; le bond le remet en marche.
- Le **mode** ne change que sans membre : `ip link del bond0` (les membres sont libérés), puis
  recréer. Beaucoup d'options changent à chaud : `ip link set bond0 type bond min_links 1`,
  `arp_interval 200`, `primary eth0`... Retirer un membre : `ip link set eth1 nomaster`.
- **Observer** : `cat /proc/net/bonding/bond0` (mode, membre actif, état du lien de chaque membre),
  `ip -d link show bond0` (toutes les options et, en LACP, l'agrégateur actif : numéro
  `ad_aggregator`, nombre de ports `ad_num_ports`, adresse MAC du partenaire `ad_partner_mac`),
  `ip -d link show eth0` (état du membre et, en LACP, son agrégateur `ad_aggregator_id` et les bits
  d'état des LACPDU de l'acteur et du partenaire), `ip -s link show eth0` (compteurs d'un membre), et
  les LACPDU elles-mêmes : `tcpdump -n -e -vv -i eth0 ether proto 0x8809`. Selon les droits du
  conteneur, `/proc/net/bonding/bond0` peut taire l'agrégateur actif et les LACPDU.
- En configuration permanente (paquet `ifenslave`), `/etc/network/interfaces` décrit le bond :

```
auto bond0
iface bond0 inet static
    address 192.0.2.10/24
    bond-slaves eth0 eth1
    bond-mode 802.3ad
    bond-miimon 100
    bond-lacp-rate fast
    bond-xmit-hash-policy layer3+4
```

Dans ce TP tout est volatil (commandes `ip`).
""")
            + info_subtitle(tr("Un agrégat dans un switch"), tag="bridge")
            + tr("""

Dans un switch Linux (un pont), l'agrégat est un port comme un autre : `ip link set po1 master
br0` ; ses membres ne sont **pas** des ports du pont. Les LACPDU sont consommées par le bond et
n'atteignent jamais le pont.

**STP ne voit qu'un port** : deux switchs reliés par deux liens parallèles agrégés n'ont plus de
boucle, rien n'est bloqué et les deux liens transportent du trafic ; sans agrégat, STP en bloque un
(il ne garde que le port racine, celui qui reçoit le meilleur BPDU : à coût égal, celui relié au
port de plus petit identifiant de la racine). Un port STP qui vient d'être ajouté met 30 s
(2 × *forward delay*) à transmettre.

**MLAG** (*multi-chassis LAG* : *vPC*, *stack*...) : deux switchs se présentent avec le même
identifiant système LACP, si bien qu'un serveur peut agréger un lien vers chacun et survivre à la
perte d'un switch. Sans MLAG, la redondance vers deux switchs se fait en `active-backup`.
""")
            + info_subtitle(tr("LLDP (IEEE 802.1AB)"), tag="lldp")
            + tr("""

Avec **LLDP** (*Link Layer Discovery Protocol*), chaque équipement annonce périodiquement, sur
chaque port, qui il est ; le voisin garde l'information pendant une durée de vie (**TTL**). Pas de
négociation, pas de réponse : c'est un annuaire des voisins directs (l'équivalent normalisé de CDP,
le protocole de Cisco).

- Trame : destination **`01:80:c2:00:00:0e`** (*nearest bridge* : jamais relayée par un pont, on
  ne voit que son voisin direct), EtherType **`0x88cc`**, une suite de TLV (type, longueur, valeur).
- TLV **obligatoires** : *Chassis ID* (souvent une adresse MAC), *Port ID* (adresse MAC, nom
  d'interface, ou nom local comme `Ethernet1/12`), *TTL* (= intervalle d'émission × multiplicateur :
  **30 s × 4 = 120 s** par défaut), *End*.
- TLV **optionnels** : *Port Description*, *System Name*, *System Description*, *System
  Capabilities* (Bridge, Router, Station... : disponibles et activées), *Management Address*.
- TLV d'**organisation** : IEEE 802.1 (VLAN natif du port, **noms des VLAN** transportés), IEEE
  802.3 (vitesse et duplex, **appartenance à un agrégat** et son identifiant, taille maximale des
  trames), LLDP-MED (téléphones : VLAN voix, alimentation PoE, inventaire).
- Un équipement qui arrête LLDP sur un port envoie une LLDPDU de **TTL 0** (*shutdown*) : le voisin
  l'oublie aussitôt ; sinon le voisin garde l'information jusqu'à la fin du TTL.

Usages : vérifier un câblage (sur quel port de quel switch arrive ce câble ?), découverte
automatique de la topologie par la supervision (LLDP-MIB en SNMP), configuration des téléphones IP.

**Sécurité** : LLDP donne à quiconque est branché le modèle, la version, les noms, les adresses,
les VLAN. On le coupe, ou on le met en **réception seule**, sur les ports tournés vers un réseau
qui n'est pas de confiance (un opérateur, une salle publique), et on ne se fie pas aveuglément à ce
que l'on reçoit (il se falsifie facilement).
""")
            + info_subtitle(tr("lldpd et lldpcli"), tag="lldpd")
            + tr("""

Sous Linux, le démon **`lldpd`** (lancé à la main ici : `lldpd`) et son client **`lldpcli`** :

- **Consulter** : `lldpcli show neighbors` (`details`, `summary`, `ports eth0`), `lldpcli show
  chassis` (ce que l'on annonce), `lldpcli show interfaces`, `lldpcli show statistics`, `lldpcli
  show configuration` ; `-f json0` ou `-f keyvalue` pour un script.
- **Configurer** :
  `lldpcli configure system description "..."`, `configure system hostname X`,
  `configure system ip management pattern 192.0.2.*`,
  `configure ports eth2 lldp status rx-only` (ou `tx-only`, `rx-and-tx`, `disabled`),
  `configure ports eth0 lldp portidsubtype local Ethernet1/1 description "..."`,
  `configure lldp tx-interval 30`, `configure lldp tx-hold 4`.
- **Au démarrage**, lldpd exécute les commandes des fichiers `/etc/lldpd.d/*.conf` (une commande
  `lldpcli` par ligne, sans le mot `lldpcli`) : c'est la façon de démarrer avec la bonne
  configuration.

Constaté dans cette maquette : sur les membres d'un bond, lldpd émet avec une adresse MAC source
spéciale (celle du bond est sur plusieurs ports) et ajoute le TLV d'agrégation ; il annonce les
sous-interfaces VLAN d'un port ; un port passé en `rx-only` cesse d'émettre **sans** LLDPDU de
*shutdown* (le voisin garde l'ancienne information jusqu'à 120 s), alors qu'arrêter lldpd
(`pkill lldpd`) en envoie une sur chaque port qui émettait.
""")
            + info_subtitle(tr("Aide-mémoire"), tag="cheatsheet")
            + tr("""

| besoin | commande |
|--------|----------|
| créer un bond LACP | `ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4` |
| créer un bond actif / secours surveillé par ARP | `ip link add bond0 type bond mode active-backup primary eth0 arp_interval 200 arp_ip_target A.B.C.D` |
| ajouter un membre | `ip link set eth0 down ; ip link set eth0 master bond0` |
| retirer un membre | `ip link set eth0 nomaster` |
| changer une option | `ip link set bond0 type bond min_links 1` |
| supprimer le bond | `ip link del bond0` |
| membre actif, état des liens | `cat /proc/net/bonding/bond0` |
| options du bond, agrégateur LACP | `ip -d link show bond0` |
| état LACP d'un membre | `ip -d link show eth0` |
| compteurs d'un membre | `ip -s link show eth0` |
| voir les LACPDU | `tcpdump -n -e -vv -i eth0 ether proto 0x8809` |
| voir les LLDPDU | `tcpdump -n -e -v -i eth0 ether proto 0x88cc` |
| agrégat dans un pont | `ip link set po1 master br0` ; `bridge link` |
| plusieurs flux | `iperf3 -c <serveur> -P 4` |
| démarrer lldpd | `lldpd` ; avec une configuration : fichier `/etc/lldpd.d/*.conf` puis `lldpd` |
| voisins LLDP | `lldpcli show neighbors [details]` |
| sous-interface VLAN | `ip link add link eth0 name eth0.42 type vlan id 42` |
""")
        )

    # -- the reference commands (used by the states and the instructor texts) ------------------

    def lldp_conf(self) -> str:
        """Part 1: the configuration lldpd reads when it starts on lldp_srv."""
        return (f'configure system description "{self.data.srv_descr}"\n'
                f"configure ports {iface('lldp_srv', 'lldp_l3')} lldp status rx-only\n")

    def cmds_lldp(self) -> List[str]:
        return ["pkill -x lldpd; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x lldpd >/dev/null || break; sleep 0.3; done",
                "lldpd"]

    def cmds_bonus(self) -> List[str]:
        d = self.data
        sub = f"eth0.{d.mgmt_vlan}"
        return [f"ip link add link eth0 name {sub} type vlan id {d.mgmt_vlan}",
                f"ip address add {d.ips.lldp_srv} dev {sub}", f"ip link set {sub} up"]

    @staticmethod
    def _bond_cmds(options: str, members=('eth0', 'eth1'), address=None, bond: str = BOND) -> List[str]:
        cmds = [f"ip link add {bond} type bond {options}"]
        for member in members:
            cmds += [f"ip link set {member} down", f"ip link set {member} master {bond}"]
        cmds.append(f"ip link set {bond} up")
        if address is not None:
            cmds.append(f"ip address add {address} dev {bond}")
        return cmds

    def cmds_ab(self) -> List[str]:
        d = self.data
        return self._bond_cmds(f"mode active-backup primary eth0 arp_interval {ARP_INTERVAL} "
                               f"arp_ip_target {d.ips.ab_gw.ip}", address=d.ips.ab_srv)

    def cmds_lacp(self) -> List[str]:
        return self._bond_cmds("mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4",
                               address=self.data.ips.lacp_srv)

    def cmds_isl(self) -> List[str]:
        return ([f"ip link set eth1 nomaster", f"ip link set eth2 nomaster"]
                + self._bond_cmds("mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4",
                                  members=('eth1', 'eth2'))
                + [f"ip link set {BOND} master {BRIDGE}"])

    def cmds_fix_srv(self) -> List[str]:
        return [f"ip link del {BOND}"] + self._bond_cmds(
            "mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4", address=self.data.ips.fix_srv)

    def cmds_fix_sw(self) -> List[str]:
        return [f"ip link set {SW_BOND} type bond min_links 1", "ip link set eth1 down",
                f"ip link set eth1 master {SW_BOND}"]

    # -- states --------------------------------------------------------------------------------

    def hosts_content(self, machine: str) -> str:
        lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}", ""]
        lines += [f"{getattr(self.data.ips, name).ip}\t{name}" for name in HOST_NAMES]
        return "\n".join(lines) + "\n"

    def _core_conf(self, name: str, port: str, port_descr: str, mgmt) -> str:
        d = self.data
        return (f"configure system hostname {name}\n"
                f'configure system description "Core switch, datacentre {d.dc.upper()}"\n'
                f"configure system ip management pattern {mgmt.ip}\n"
                f'configure ports eth0 lldp portidsubtype local {port} description "{port_descr}"\n')

    def _switch(self, machine: str, ports: List[str], stp: bool = False):
        """A Linux switch: br0 with *ports* (in this order: it fixes the STP port ids)."""
        self.cmd(machine, f"ip link add {BRIDGE} type bridge stp_state {int(stp)}")
        for port in ports:
            self.cmd(machine, f"ip link set {port} master {BRIDGE}")
        self.cmd(machine, f"ip link set {BRIDGE} up")

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1; set_ip_forward() also remounts
            # /proc/sys read-write for the students' own sysctl.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", self.hosts_content(m))
            self.file(m, "/etc/resolv.conf", "")     # no DNS: fail fast
            self.cmd(m, "for i in /sys/class/net/eth*; do ip link set $(basename $i) up; done; true")
        # part 1: the hidden boxes run lldpd with the identity of the instance
        vlan = d.mgmt_vlan
        for m, name, port, mgmt in (('lldp_core1', d.core1_name, d.core1_port, d.ips.lldp_core1),
                                    ('lldp_core2', d.core2_name, d.core2_port, d.ips.lldp_core2)):
            self.cmd(m, f"ip link add link eth0 name eth0.{vlan} type vlan id {vlan} && "
                        f"ip address add {mgmt} dev eth0.{vlan} && ip link set eth0.{vlan} up")
            self.file(m, LLDP_CONF, self._core_conf(name, port, f"server {d.rack}", mgmt))
            self.cmd(m, "lldpd")
        self.file('lldp_isp', LLDP_CONF, f"configure system hostname {d.isp_name}\n"
                                         'configure system description "Operator access router"\n')
        self.cmd('lldp_isp', "lldpd")
        # part 2: two switches, the gateway behind ab_sw2, the silent cut on ab_sw1
        self._switch('ab_sw1', ['eth0', 'eth1'], stp=True)
        self._switch('ab_sw2', ['eth0', 'eth1', 'eth2'], stp=True)
        self.cmd('ab_gw', f"ip address add {d.ips.ab_gw} dev eth0")
        self.file('ab_sw1', AB_CUT, AB_CUT_SCRIPT, permissions=0o755)
        # part 3: the LACP aggregate of lacp_sw (eth0 first: po1 takes its MAC address)
        for c in self._bond_cmds("mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4", bond=SW_BOND):
            self.cmd('lacp_sw', c)
        self._switch('lacp_sw', [SW_BOND, 'eth2'])
        for m in ('lacp_srv', 'lacp_sw'):
            for dev in ('eth0', 'eth1'):
                self.cmd(m, CAP_CMD.format(dev=dev))
        self.cmd('lacp_pc', f"ip address add {d.ips.lacp_pc} dev eth0; iperf3 -s -D")
        # part 4: two STP switches joined by two parallel links (one of them blocked)
        for m in ISL_SWITCHES:
            self._switch(m, ['eth0', 'eth1', 'eth2'], stp=True)
            for dev in ('eth1', 'eth2'):
                self.cmd(m, CAP_CMD.format(dev=dev))
        self.cmd('isl_pc1', f"ip address add {d.ips.isl_pc1} dev eth0")
        self.cmd('isl_pc2', f"ip address add {d.ips.isl_pc2} dev eth0; iperf3 -s -D")
        # part 5: the three faults
        for c in self._bond_cmds("mode balance-xor miimon 100 xmit_hash_policy layer3+4", address=d.ips.fix_srv):
            self.cmd('fix_srv', c)
        for c in self._bond_cmds("mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4 min_links 3",
                                 members=('eth0',), bond=SW_BOND):
            self.cmd('fix_sw', c)
        self.cmd('fix_sw', "ip link set eth1 down")
        self._switch('fix_sw', [SW_BOND, 'eth2'])
        self.cmd('fix_pc', f"ip address add {d.ips.fix_pc} dev eth0; iperf3 -s -D")
        # LLDP on every switch the students can use (a tool for every part)
        for m in LLDP_SWITCHES:
            self.cmd(m, "lldpd")

    @sre_state(user_allowed=True, description=tr("Partie 2 : couper silencieusement le port de ab_sw1 vers ab_srv",
                                                 en="Part 2: silently cut the port of ab_sw1 towards ab_srv"))
    def ab_cut(self):
        self.cmd('ab_sw1', f"{AB_CUT} on")

    @sre_state(user_allowed=True, description=tr("Partie 2 : rétablir le port de ab_sw1 vers ab_srv",
                                                 en="Part 2: restore the port of ab_sw1 towards ab_srv"))
    def ab_uncut(self):
        self.cmd('ab_sw1', f"{AB_CUT} off")

    # The solve helpers can be applied again: they remove what an earlier application or the
    # students left first.
    def _solve_lldp(self):
        self.file('lldp_srv', LLDP_CONF, self.lldp_conf())
        for c in self.cmds_lldp():
            self.cmd('lldp_srv', c)

    def _solve_bonus(self):
        self.cmd('lldp_srv', f"ip link del eth0.{self.data.mgmt_vlan} 2>/dev/null; true")
        for c in self.cmds_bonus():
            self.cmd('lldp_srv', c)

    def _solve_ab(self):
        self.cmd('ab_srv', f"ip link del {BOND} 2>/dev/null; ip address flush dev eth0; ip address flush dev eth1; "
                           "true")
        for c in self.cmds_ab():
            self.cmd('ab_srv', c)

    def _solve_lacp(self):
        self.cmd('lacp_srv', f"ip link del {BOND} 2>/dev/null; ip address flush dev eth0; ip address flush dev eth1; "
                             "true")
        for c in self.cmds_lacp():
            self.cmd('lacp_srv', c)
        self.cmd('lacp_srv', "sleep 4", step=2)          # LACP negotiation

    def _solve_isl(self):
        for m in ISL_SWITCHES:
            self.cmd(m, f"ip link del {BOND} 2>/dev/null; true")
            for c in self.cmds_isl():
                self.cmd(m, c)
            # the new STP port needs 2 x forward delay (30 s)
            self.cmd(m, f"for i in $(seq 45); do bridge link show dev {BOND} | grep -q 'state forwarding' && break; "
                        "sleep 1; done; true", step=2, timeout=60)

    def _solve_fix(self):
        for c in self.cmds_fix_srv():
            self.cmd('fix_srv', c)
        # applied again, eth1 is already a member of po1: `ip link set eth1 down` would stop the
        # member and the enslaving that follows would do nothing (seen live); release it first
        self.cmd('fix_sw', "ip link set eth1 nomaster 2>/dev/null; true")
        for c in self.cmds_fix_sw():
            self.cmd('fix_sw', c)
        self.cmd('fix_srv', "sleep 4", step=2)           # LACP negotiation

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (LLDP)", en="Part 1: solution (LLDP)"))
    def solve_lldp(self):
        self._solve_lldp()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (actif / secours)",
                                                  en="Part 2: solution (active-backup)"))
    def solve_ab(self):
        self._solve_ab()

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (LACP serveur - switch)",
                                                  en="Part 3: solution (LACP server - switch)"))
    def solve_lacp(self):
        self._solve_lacp()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (agrégat entre switchs, ~30 s)",
                                                  en="Part 4: solution (aggregate between switches, ~30 s)"))
    def solve_isl(self):
        self._solve_isl()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (dépannage)",
                                                  en="Part 5: solution (troubleshooting)"))
    def solve_fix(self):
        self._solve_fix()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (VLAN annoncé par LLDP)",
                                                  en="Bonus: solution (VLAN announced by LLDP)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part, bonus included: every grade element is at its
        maximum when the state returns (it waits for the STP of the isl site, about 30 s).  The
        forms are filled through cheat_answers."""
        self._solve_lldp()
        self._solve_bonus()
        self._solve_ab()
        self._solve_lacp()
        self._solve_isl()
        self._solve_fix()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return re.sub(r'\s+', ' ', str(s or '')).strip().lower()


def _number(s) -> Optional[float]:
    m = re.search(r'-?\d+(?:[.,]\d+)?', str(s or ''))
    return float(m.group(0).replace(',', '.')) if m else None


def _is_int(answer, expected: int) -> bool:
    value = _number(answer)
    return value is not None and value == expected


def _same_mac(answer, expected) -> bool:
    return normalize_mac(answer) != '' and normalize_mac(answer) == normalize_mac(expected)


def _hex_is(answer, expected: int) -> bool:
    text = _norm(answer).replace('0x', '')
    try:
        return int(text, 16) == expected
    except ValueError:
        return False


def _lines(commands: List[str]) -> str:
    return "\n".join(commands) + "\n"


def _code(commands: List[str]) -> str:
    """A shell block for a solution text."""
    return "\n```\n" + _lines(commands) + "```\n"


def _received(ping_output: str) -> int:
    m = re.search(r'(\d+) (?:packets )?received', ping_output or '')
    return int(m.group(1)) if m else 0


def _iperf_ok(single, multi) -> bool:
    """Plausible iperf3 figures over members capped at 20 Mbit/s: one flow about 19 Mbit/s, several
    flows clearly more (two members)."""
    one, many = _number(single), _number(multi)
    return one is not None and many is not None and 10 <= one <= 22 and many >= 1.4 * one and many <= 45


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def _ping(self, src: str, dest, step: int = 1) -> bool:
        out, _code = self.test(src, f"{PING} {dest}", step=step, allow_error=True)
        return 'bytes from' in (out or '')

    def _spread(self, src: str, dest, counter_machine: str, ifaces) -> Dict[str, Optional[int]]:
        """64 UDP flows from *src* to *dest* at step 2, the transmit counters of *ifaces* on
        *counter_machine* at steps 1 and 3: ``{iface: packets sent meanwhile}``."""
        before = get_tx_packets(self, counter_machine, ifaces, step=1)
        self.test(src, "sleep 1; " + hping_flows_cmd(dest, count=FLOWS, base_port=FLOW_PORT), step=2, timeout=30,
                  allow_error=True)
        after = get_tx_packets(self, counter_machine, ifaces, step=3)
        return packets_delta(before, after)

    def grade(self):
        super().grade()
        d = self.get_data()

        # ---------------- diagnostics kept in the archive ---------------------------------
        for m, bond in (('ab_srv', BOND), ('lacp_srv', BOND), ('lacp_sw', SW_BOND), ('isl_sw1', BOND),
                        ('isl_sw2', BOND), ('fix_srv', BOND), ('fix_sw', SW_BOND)):
            self.test(m, f"cat /proc/net/bonding/{bond}", allow_error=True)
        for m in ISL_SWITCHES:
            self.test(m, "bridge link", allow_error=True)

        # ---------------- every test is registered on every pass ------------------------------
        links = {m: get_ip_links(self, m) for m in ('lldp_srv', 'ab_srv', 'lacp_srv', 'lacp_sw', 'isl_sw1', 'isl_sw2',
                                                     'fix_srv', 'fix_sw')}
        nb = {m: get_lldp_neighbors(self, m) for m in ('lldp_core1', 'lldp_core2', 'lldp_isp')}
        bonus_ping = self._ping('lldp_srv', d.ips.lldp_core1.ip)

        ab_ping = self._ping('ab_srv', d.ips.ab_gw.ip)
        cut_out, _c = self.test('ab_sw1', f"{AB_CUT} pulse {CUT_SECONDS}", step=2, timeout=CUT_SECONDS + 20,
                                allow_error=True)
        failover_out, _c = self.test('ab_srv', f"ping -i {PING_INTERVAL} -c {PING_COUNT} -W 1 {d.ips.ab_gw.ip}",
                                     step=2, timeout=CUT_SECONDS + 20, allow_error=True)

        lacp_ping = self._ping('lacp_srv', d.ips.lacp_pc.ip)
        lacp_delta = self._spread('lacp_srv', d.ips.lacp_pc.ip, 'lacp_srv', ('eth0', 'eth1'))

        isl_ping12 = self._ping('isl_pc1', d.ips.isl_pc2.ip)
        isl_ping21 = self._ping('isl_pc2', d.ips.isl_pc1.ip)
        isl_delta1 = self._spread('isl_pc1', d.ips.isl_pc2.ip, 'isl_sw1', ('eth1', 'eth2'))
        isl_delta2 = self._spread('isl_pc2', d.ips.isl_pc1.ip, 'isl_sw2', ('eth1', 'eth2'))

        fix_ping = self._ping('fix_srv', d.ips.fix_pc.ip)
        delivered_out, _c = self.test(
            'fix_pc', f"timeout 8 tcpdump -n -l -i eth0 -c {FLOWS} 'udp and dst portrange {FLOW_PORT}-"
                      f"{FLOW_PORT + FLOWS - 1}' 2>/dev/null | wc -l", step=2, timeout=20, allow_error=True)
        fix_delta = self._spread('fix_srv', d.ips.fix_pc.ip, 'fix_srv', ('eth0', 'eth1'))

        # ---------------- what the tests say ----------------------------------------------------
        def bond(m, name=BOND):
            return bond_info(links[m], name)

        def spread_ok(delta) -> bool:
            return all((value or 0) >= MIN_PER_LINK for value in delta.values())

        # part 1
        seen = {m: lldp_neighbor(nb[m], interface='eth0', name='lldp_srv') for m in nb}
        cores_see = bool(seen['lldp_core1']) and bool(seen['lldp_core2'])
        descr_ok = all(n is not None and _norm(n.get('descr')) == _norm(d.srv_descr)
                       for n in (seen['lldp_core1'], seen['lldp_core2']))
        rx_only_ok = cores_see and seen['lldp_isp'] is None
        # bonus
        srv_vlans = vlan_links(links['lldp_srv'])
        bonus_vlan = any(v.get('link') == 'eth0' and v.get('id') == d.mgmt_vlan and v.get('up')
                         for v in srv_vlans.values())
        # part 2
        ab = bond('ab_srv')
        ab_is_bond = bool(ab) and ab['mode'] == 'active-backup' and bond_slaves(ab) == ['eth0', 'eth1']
        ab_primary = ab_is_bond and ab.get('primary') == 'eth0'
        ab_arp = ab_is_bond and ab['arp_interval'] > 0 and str(d.ips.ab_gw.ip) in ab['arp_ip_target']
        ab_lost = PING_COUNT - _received(failover_out)
        ab_failover = ab_primary and ab_lost <= MAX_LOST and _received(failover_out) > 0
        # part 3
        srv3, sw3 = bond('lacp_srv'), bond('lacp_sw', SW_BOND)
        lacp_is_bond = bool(srv3) and srv3['mode'] == '802.3ad' and bond_slaves(srv3) == ['eth0', 'eth1']
        lacp_srv_agg = (lacp_is_bond and lacp_aggregated(srv3) == ['eth0', 'eth1']
                        and lacp_partner_is(srv3, [sw3['address'] if sw3 else '']))
        lacp_sw_agg = (lacp_is_bond and bool(sw3) and lacp_aggregated(sw3) == ['eth0', 'eth1']
                       and lacp_partner_is(sw3, [srv3['address']]))
        # part 4
        isl = {m: bond(m) for m in ISL_SWITCHES}
        isl_is_bond = {m: bool(isl[m]) and isl[m]['mode'] == '802.3ad' and bond_slaves(isl[m]) == ['eth1', 'eth2']
                       for m in ISL_SWITCHES}
        other = {'isl_sw1': 'isl_sw2', 'isl_sw2': 'isl_sw1'}
        isl_agg = {m: isl_is_bond[m] and lacp_aggregated(isl[m]) == ['eth1', 'eth2']
                   and lacp_partner_is(isl[m], [isl[other[m]]['address'] if isl[other[m]] else ''])
                   for m in ISL_SWITCHES}
        isl_ports = {m: bridge_ports(links[m]).get(BRIDGE, []) for m in ISL_SWITCHES}
        isl_in_bridge = {m: isl_is_bond[m] and BOND in isl_ports[m] and 'eth1' not in isl_ports[m]
                         and 'eth2' not in isl_ports[m] for m in ISL_SWITCHES}
        isl_forwarding = {m: isl_in_bridge[m]
                          and port_states(bridge_info(links[m], BRIDGE)).get(BOND) == 'forwarding'
                          for m in ISL_SWITCHES}
        isl_hash = {m: isl_is_bond[m] and isl[m].get('xmit_hash_policy') in HASH_POLICIES for m in ISL_SWITCHES}
        both_in_bridge = all(isl_in_bridge.values())
        # part 5
        srv5, sw5 = bond('fix_srv'), bond('fix_sw', SW_BOND)
        fix_srv_lacp = bool(srv5) and srv5['mode'] == '802.3ad' and bond_slaves(srv5) == ['eth0', 'eth1']
        fix_member = link_master(links['fix_sw'], 'eth1') == SW_BOND
        fix_min_links = bool(sw5) and sw5['min_links'] <= 2
        fix_agg = (fix_srv_lacp and bool(sw5) and lacp_aggregated(srv5) == ['eth0', 'eth1']
                   and lacp_aggregated(sw5) == ['eth0', 'eth1'] and lacp_partner_is(srv5, [sw5['address']])
                   and lacp_partner_is(sw5, [srv5['address']]) and sw5['carrier'])
        try:
            delivered = int((delivered_out or '0').strip().splitlines()[-1])
        except (ValueError, IndexError):
            delivered = 0
        fix_delivery = delivered >= MIN_DELIVERED and spread_ok(fix_delta)

        # ---------------- texts -------------------------------------------------------------
        root, non_root = isl_roles(d)
        sites = tr("""
| partie | site | machines | réseau |
|--------|------|----------|--------|
| 1 — LLDP (et bonus) | `lldp_*` | `lldp_srv`, câblé à trois équipements **invisibles** et sans terminal | — (bonus : VLAN d'administration) |
| 2 — actif / secours | `ab_*` | `ab_srv`, les switchs `ab_sw1` et `ab_sw2`, la passerelle `ab_gw` | `{ab}` : `ab_gw` `{ab_gw}`, `ab_srv` `{ab_srv}` |
| 3 — LACP serveur ↔ switch | `lacp_*` | `lacp_srv`, le switch `lacp_sw`, `lacp_pc` | `{lacp}` : `lacp_srv` `{lacp_srv}`, `lacp_pc` `{lacp_pc}` |
| 4 — agrégat entre switchs | `isl_*` | les switchs `isl_sw1` et `isl_sw2`, `isl_pc1` et `isl_pc2` | `{isl}` : `isl_pc1` `{isl_pc1}`, `isl_pc2` `{isl_pc2}` |
| 5 — dépannage | `fix_*` | `fix_srv`, le switch `fix_sw`, `fix_pc` | `{fix}` : `fix_srv` `{fix_srv}`, `fix_pc` `{fix_pc}` |
""").format(ab=d.nets.ab, ab_gw=d.ips.ab_gw.ip, ab_srv=d.ips.ab_srv.ip, lacp=d.nets.lacp, lacp_srv=d.ips.lacp_srv.ip,
            lacp_pc=d.ips.lacp_pc.ip, isl=d.nets.isl, isl_pc1=d.ips.isl_pc1.ip, isl_pc2=d.ips.isl_pc2.ip,
            fix=d.nets.fix, fix_srv=d.ips.fix_srv.ip, fix_pc=d.ips.fix_pc.ip)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="f762d9230429125b",
            description=tr("""
Lisez l'onglet **Informations** : il présente l'agrégation de liens (modes du bonding Linux,
surveillance des membres, répartition par flux, LACP, agrégat dans un switch) et LLDP.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie, chacun de sa couleur sur
le schéma. Chaque réseau du schéma est **un câble** entre deux machines.
""")
            + sites
            + tr("""
- Les switchs (`ab_sw1`, `ab_sw2`, `lacp_sw`, `isl_sw1`, `isl_sw2`, `fix_sw`) sont des machines
  Linux dont un pont `br0` relie les ports. Ceux des sites `ab`, `lacp` et `fix` sont **déjà
  configurés** : vous pouvez les observer (agrégat `po1`, `ip -d link show po1`, `bridge link`)
  mais vous n'avez à les modifier qu'en partie 5. `lldpd` tourne sur tous les switchs.
- Les adresses ci-dessus sont dans `/etc/hosts` de toutes les machines, sauf celles des serveurs
  et de l'agrégat, que vous poserez. Il n'y a pas de DNS.
- Les liens membres des sites `lacp` et `isl` sont **bridés à 20 Mbit/s** (`tc qdisc show`, aux
  deux bouts) pour que la répartition du débit se mesure : n'y touchez pas. `lacp_pc` et `isl_pc2`
  font tourner un serveur `iperf3`.
- **Particularité de la maquette** : un lien n'y perd jamais sa porteuse à l'autre bout.
  `ip link set eth1 down` sur une machine laisse l'interface d'en face `UP`.

**Consignes.**

- Le nom des agrégats que vous créez est imposé : **`{bond}`** (sur les serveurs et sur les
  switchs du site `isl`).
- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Toute la configuration est volatile (`ip`, `lldpcli`) : elle ne survit pas au redémarrage d'une
  machine.
- Un port de pont avec STP met **30 s** à transmettre ; LACP s'accorde en quelques secondes ; un
  voisin LLDP apparaît dans les 30 s.

**Évaluation.** Chaque évaluation lit vos réponses, l'état des agrégats aux deux bouts (`ip -d
link`), les voisins LLDP vus **par les équipements d'en face**, lance des `ping`, envoie 64 flux UDP
(`hping3`) à travers chaque agrégat pour compter les paquets de chaque membre, et **coupe pendant
{cut} s le port de `ab_sw1` vers `ab_srv`** (partie 2 : la coupure ne touche que ce câble).
""").format(bond=BOND, cut=CUT_SECONDS)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_lldp`, `solve_ab`, `solve_lacp`, `solve_isl`, `solve_fix` et `solve_bonus`
appliquent la solution d'une seule partie et remplissent ses formulaires ; `final` les applique
toutes (il attend les 30 s de STP du site `isl`) : une évaluation lancée dès son retour donne tous les
points, bonus compris.

Valeurs de cette instance : `lldp_core1` = `{core1}` (port `{port1}`, administration `{mgmt1}`),
`lldp_core2` = `{core2}` (port `{port2}`, administration `{mgmt2}`), VLAN d'administration
**{vlan}**, boîtier opérateur `{isp}` ; description à annoncer : `{descr}`. Racine STP du site `isl` :
`{root}` (plus petite adresse MAC), port bloqué avant l'agrégat : `{blocked}`. Adresse système de
`lacp_sw` (MAC de `po1` = celle de son `eth0`) : `{lacp_sw_mac}`.

Pannes du site `fix` : `fix_srv` en `balance-xor` (statique) face au LACP de `fix_sw` ; `eth1` de
`fix_sw` hors de `po1` (et arrêtée) ; `min_links 3` sur `po1` (deux membres au plus : pas de porteuse,
coupure totale).
""").format(core1=d.core1_name, port1=d.core1_port, mgmt1=d.ips.lldp_core1.ip, core2=d.core2_name,
            port2=d.core2_port, mgmt2=d.ips.lldp_core2.ip, vlan=d.mgmt_vlan, isp=d.isp_name, descr=d.srv_descr,
            root=root, blocked=isl_blocked_port(d).replace('_eth', ' eth'),
            lacp_sw_mac=mac_text(d, 'lacp_sw_eth0'))),
        )

        # =====================================================================
        # Part 1 — LLDP (site lldp)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("lldp"), tr("Partie 1 — LLDP (site lldp)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Qui est au bout de mes câbles ?"),
            hash="9e89413735b85296",
            description=tr("""
Le serveur `lldp_srv` a trois interfaces câblées : `eth0`, `eth1` et `eth2`. Les équipements
d'en face sont **invisibles** sur le schéma et vous n'y avez pas accès : deux switchs de cœur de
réseau (sur `eth0` et `eth1`) et le boîtier d'un opérateur (sur `eth2`). Tous les trois font tourner
LLDP (sections @@ref:lldp@@ et @@ref:lldpd@@).

1. Démarrez `lldpd` sur `lldp_srv` de sorte que :
   - il annonce la description système **`{descr}`** ;
   - il **n'annonce rien** sur `eth2`, tournée vers l'opérateur (réception seule) : vous voulez voir
     ce boîtier, pas vous montrer à lui.

   Le plus simple est d'écrire la configuration dans `/etc/lldpd.d/sre.conf` **avant** de lancer
   `lldpd`. Si vous avez déjà démarré `lldpd` sans cette configuration, l'opérateur vous a vu :
   arrêtez-le (`pkill lldpd` envoie une LLDPDU de *shutdown* qui vous efface chez lui), puis
   relancez-le ; un simple `lldpcli configure ports eth2 lldp status rx-only` le laisserait vous
   garder jusqu'à 120 s.
2. Avec `lldpcli show neighbors`, identifiez les équipements d'en face (attendez jusqu'à 30 s).

L'évaluation interroge les équipements d'en face : les deux switchs doivent vous voir avec cette
description, le boîtier de l'opérateur ne doit pas vous voir.
""").format(descr=d.srv_descr)
            + hint(tr("""
**Indice 1.** Les commandes de configuration de `lldpd`, et la façon de les écrire dans `/etc/lldpd.d/`,
sont dans la section @@ref:lldpd@@ ; pourquoi se taire du côté de l'opérateur, à la fin de la section
@@ref:lldp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Dans le fichier, une commande par ligne, sans le mot `lldpcli`, et la description entre guillemets.
  Une ligne mal écrite n'arrête pas `lldpd` : il démarre sans elle, et annonce la description du
  système.
- Vérifiez ce que vous annoncez avec `lldpcli show interfaces` : `SysDescr` doit être le texte demandé,
  et `Administrative status` doit être `RX only` pour `eth2`, `RX and TX` pour les deux autres.
- `unable to connect to socket /run/lldpd.socket` : `lldpd` ne tourne pas.
- Rien dans `lldpcli show neighbors` ? Attendez : chaque voisin n'apparaît qu'à sa prochaine annonce.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lldp_srv`, dans `/etc/lldpd.d/sre.conf` :

```
{conf}```

puis (la première ligne ne sert que si `lldpd` tourne déjà) :

```
pkill -x lldpd
sleep 1
lldpd
```
""").format(conf=self.net_scheme.lldp_conf()), level=3)
            + instructor(tr("""
**Solution.** Fichier `/etc/lldpd.d/sre.conf` sur `lldp_srv` :

```
{conf}```

puis (re)démarrage :
{cmds}
`lldpcli show neighbors` montre `{core1}` sur `eth0`, `{core2}` sur `eth1` et `{isp}` sur `eth2`.
""").format(conf=self.net_scheme.lldp_conf(), cmds=_code(self.net_scheme.cmds_lldp()), core1=d.core1_name, core2=d.core2_name,
            isp=d.isp_name)),
        )
        q_disc_cheat = {"core1_name": d.core1_name, "core1_port": d.core1_port, "core1_mgmt": str(d.ips.lldp_core1.ip),
                        "core2_name": d.core2_name, "core2_port": d.core2_port, "core2_mgmt": str(d.ips.lldp_core2.ip)}
        q_disc = self.question_form(
            section=self.section(1),
            title=tr("Le câblage, vu par LLDP"),
            hash="90567480ac7e417f",
            description=tr("""
Relevez dans `lldpcli show neighbors` ce que les switchs annoncent :

- `eth0` de `lldp_srv` arrive sur le switch @@{core1_name:[A-Za-z0-9._-]+}@@, port @@{core1_port:[A-Za-z0-9/._-]+}@@ ; son adresse d'administration est @@{core1_mgmt:[0-9.]+}@@
- `eth1` de `lldp_srv` arrive sur le switch @@{core2_name:[A-Za-z0-9._-]+}@@, port @@{core2_port:[A-Za-z0-9/._-]+}@@ ; son adresse d'administration est @@{core2_mgmt:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** Le sens de chaque information (nom du système, identifiant du port, adresse
d'administration) est dans la liste des TLV de la section @@ref:lldp@@ ; les commandes pour les lire, au
début de la section @@ref:lldpd@@.
"""))
            + hint(tr("""
**Indice 2.**

- Chaque voisin commence par une ligne `Interface:` : c'est **votre** interface, celle qui a reçu
  l'annonce.
- `PortDescr` n'est pas le port, mais un commentaire laissé par l'administrateur du switch. `ChassisID`
  est une adresse MAC, pas une adresse d'administration.
- Le mot qui précède l'identifiant du port (`local`, `mac`, `ifname`) dit seulement de quel type il
  est : ne le recopiez pas.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lldp_srv`, un câble après l'autre :

```
lldpcli show neighbors ports eth0
lldpcli show neighbors ports eth1
```

Le nom est sur la ligne `SysName`, le port sur la ligne `PortID` (ce qui suit `local`), l'adresse
d'administration sur la ligne `MgmtIP`.
"""), level=3)
            + instructor(tr("""
**Solution.** `{core1}`, port `{port1}`, `{mgmt1}` ; `{core2}`, port `{port2}`, `{mgmt2}` (lignes
`SysName`, `PortID` et `MgmtIP`).
""").format(core1=d.core1_name, port1=d.core1_port, mgmt1=d.ips.lldp_core1.ip, core2=d.core2_name,
            port2=d.core2_port, mgmt2=d.ips.lldp_core2.ip)),
            cheat_answers={"final": q_disc_cheat, "solve_lldp": q_disc_cheat},
        )
        q_proto_cheat = {"dst": LLDP_MAC, "ethertype": "0x88cc", "ttl": str(LLDP_TTL), "interval": str(LLDP_TX_INTERVAL)}
        q_proto = self.question_form(
            section=self.section(1),
            title=tr("Le protocole"),
            hash="df23fa15335b97ef",
            description=tr("""
Capturez une LLDPDU sur `lldp_srv` (`tcpdump -n -e -v -i eth0 ether proto 0x88cc`, jusqu'à 30 s
d'attente) :

- adresse MAC de destination : @@{dst:[0-9A-Fa-f:.-]+}@@
- EtherType : @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- durée de vie (TTL) annoncée, en secondes : @@{ttl:[0-9]+}@@
- intervalle entre deux LLDPDU d'un même switch, en secondes : @@{interval:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** La trame et les valeurs par défaut du protocole sont décrites dans la section
@@ref:lldp@@ ; la capture les montre toutes les quatre.
"""))
            + hint(tr("""
**Indice 2.**

- Deux machines émettent sur ce câble, le switch et vous (si `lldpd` tourne) : la source est l'adresse
  avant le `>`. La vôtre est celle de `ip link show eth0`.
- L'option `-e` de `tcpdump` montre l'en-tête Ethernet, `-v` le détail des TLV : sans elles, il manque
  des réponses.
- Le TTL n'est pas l'intervalle : pour l'intervalle, comparez l'heure de deux trames **de la même
  source**.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lldp_srv` (comptez une à deux minutes) :

```
tcpdump -n -e -v -c 4 -i eth0 ether proto 0x88cc
```

L'adresse de destination suit le `>`, l'EtherType est entre parenthèses juste après, le TTL est sur la
ligne `Time to Live TLV`. L'intervalle est la différence entre les heures de deux trames du switch.
"""), level=3)
            + instructor(tr("""
**Solution.** `{mac}` (*nearest bridge*) ; `0x88cc` ; {ttl} s ; {interval} s (TTL = intervalle × 4).
""").format(mac=LLDP_MAC, ttl=LLDP_TTL, interval=LLDP_TX_INTERVAL)),
            cheat_answers={"final": q_proto_cheat, "solve_lldp": q_proto_cheat},
        )
        self.add_grade_element(
            title=no_tr("lldp_seen"), max_grade=4, grade_part=part1, grade=2 * int(bool(seen['lldp_core1']))
            + 2 * int(bool(seen['lldp_core2'])),
            description=tr("lldpd tourne sur lldp_srv : les deux switchs de cœur le voient"))
        self.add_grade_element(
            title=no_tr("lldp_descr"), max_grade=2, grade_part=part1, grade=2 * int(descr_ok),
            description=tr("la description système demandée est annoncée"))
        self.add_grade_element(
            title=no_tr("lldp_rx_only"), max_grade=4, grade_part=part1, grade=4 * int(rx_only_ok),
            description=tr("le boîtier de l'opérateur ne voit pas lldp_srv (les switchs, si)"))
        disc_ok = [_norm(q_disc.get("core1_name")) == _norm(d.core1_name),
                   _norm(q_disc.get("core1_port")) == _norm(d.core1_port),
                   _norm(q_disc.get("core1_mgmt")) == str(d.ips.lldp_core1.ip),
                   _norm(q_disc.get("core2_name")) == _norm(d.core2_name),
                   _norm(q_disc.get("core2_port")) == _norm(d.core2_port),
                   _norm(q_disc.get("core2_mgmt")) == str(d.ips.lldp_core2.ip)]
        self.add_grade_element(
            title=no_tr("q_lldp_discovery"), max_grade=6, grade_part=part1, grade=sum(disc_ok),
            description=tr("noms, ports et adresses d'administration des deux switchs"))
        proto_ok = [_same_mac(q_proto.get("dst"), LLDP_MAC), _hex_is(q_proto.get("ethertype"), 0x88cc),
                    _is_int(q_proto.get("ttl"), LLDP_TTL), _is_int(q_proto.get("interval"), LLDP_TX_INTERVAL)]
        self.add_grade_element(
            title=no_tr("q_lldp_protocol"), max_grade=2, grade_part=part1, grade=sum(proto_ok) // 2,
            description=tr("destination, EtherType, TTL et intervalle des LLDPDU"))

        # =====================================================================
        # Part 2 — active-backup (site ab)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("ab"), tr("Partie 2 — actif / secours vers deux switchs (site ab)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un serveur relié à deux switchs"),
            hash="ea278096edd63e9b",
            description=tr("""
`ab_srv` est relié par `eth0` au switch `ab_sw1` et par `eth1` au switch `ab_sw2` ; les deux switchs
sont reliés entre eux et la passerelle `ab_gw` (`{gw}`) est derrière `ab_sw2`. Deux switchs
différents sans MLAG : un agrégat LACP est impossible, c'est un travail pour le mode
`active-backup` (sections @@ref:modes@@ et @@ref:monitoring@@).

1. Créez sur `ab_srv` le bond **`{bond}`** en mode `active-backup` avec `eth0` et `eth1`, `eth0`
   préférée (`primary`), surveillé par **`miimon 100`** pour commencer, et donnez-lui l'adresse
   `{srv}`. Vérifiez que `ab_srv` joint `ab_gw` et regardez `/proc/net/bonding/{bond}`.
2. Lancez `ping {gw_name}` sur `ab_srv`, puis appliquez l'état **`ab_cut`** (onglet *Appliquer une
   configuration*) : il coupe le câble `ab_l1` du côté de `ab_sw1` (les trames sont jetées, la
   porteuse reste). Que fait le bond ? Rétablissez avec l'état **`ab_uncut`**.
3. Remplacez `miimon` par la **surveillance ARP** : `arp_interval {arp}` vers la cible `{gw}`
   (`ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}`), et refaites
   l'expérience : la bascule doit prendre moins d'une seconde, puis le bond revient sur `eth0`.

Chaque évaluation coupe elle-même ce câble pendant {cut} s pendant que `ab_srv` envoie un `ping`
vers `ab_gw` toutes les 100 ms : moins de 2 s de pertes sont tolérées. Une coupure laissée en
place par `ab_cut` n'est pas levée par l'évaluation.
""").format(gw=d.ips.ab_gw.ip, gw_name='ab_gw', bond=BOND, srv=d.ips.ab_srv, arp=ARP_INTERVAL, cut=CUT_SECONDS)
            + hint(tr("""
**Indice 1.** La création d'un bond et l'ajout de ses membres sont dans la section @@ref:linux@@ ; le
membre préféré, dans la section @@ref:modes@@ ; les deux surveillances, dans la section
@@ref:monitoring@@. L'aide-mémoire (section @@ref:cheatsheet@@) donne la ligne de création complète.
"""))
            + hint(tr("""
**Indice 2.**

- `Device can not be enslaved while up` : arrêtez l'interface juste avant de l'ajouter ; le bond la
  remet en marche.
- L'adresse se met sur `{bond}`, avec son préfixe, et `{bond}` doit être mis en marche.
- Pendant une coupure, lisez dans `/proc/net/bonding/{bond}` la ligne `Currently Active Slave`, puis le
  `MII Status` de chaque membre.
- Vérifiez la surveillance en vigueur avec `ip -d link show {bond}` : `miimon 0`, puis l'intervalle et
  la cible ARP. Vos essais finis, appliquez `ab_uncut` : l'évaluation ne lève pas votre coupure.
""").format(bond=BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `ab_srv`, directement avec la surveillance ARP (si `{bond}` existe déjà avec `miimon`,
la commande du point 3 suffit) :

```
{cmds}
```
""").format(cmds="\n".join(self.net_scheme.cmds_ab()), bond=BOND), level=3)
            + instructor(tr("""
**Solution** (directement avec la surveillance ARP) sur `ab_srv` :
{cmds}
Avec `miimon` seul, la coupure ne change rien à la porteuse de `eth0` : le bond reste sur `eth0`
et tout est perdu pendant la coupure (mesuré : 60 `ping` sur 60). Avec `arp_interval {arp}`, les
requêtes ARP vers `ab_gw` restent sans réponse, `eth0` est déclarée en panne après 2 intervalles et
`eth1` prend le relais (mesuré : 0,6 s de perte) ; à la fin de la coupure, `eth0` redevient active
(`primary`).
""").format(cmds=_code(self.net_scheme.cmds_ab()), arp=ARP_INTERVAL)),
        )
        q_ab_cheat = {"miimon_cut": "stays", "why": "carrier", "mac": "same"}
        q_ab = self.question_form(
            section=self.section(1),
            title=tr("Ce que miimon ne voit pas"),
            hash="dc8d096d7a083756",
            description=tr("""
- avec `miimon` seul, pendant la coupure de `ab_cut` : @@{miimon_cut:>le bond reste sur eth0 : tout le trafic est perdu pendant la coupure>>>stays|le bond bascule sur eth1 en moins d'une seconde>>>switches|le bond bascule sans cesse entre eth0 et eth1>>>flaps}@@
- pourquoi ? @@{why:>eth0 garde sa porteuse : miimon ne teste que le lien local, pas le chemin>>>carrier|miimon n'est pas actif par défaut>>>default|la coupure est trop courte pour miimon>>>short}@@
- après une bascule sur `eth1`, l'adresse MAC de `bond0` : @@{mac:>ne change pas : tous les membres portent l'adresse du bond, un ARP gratuit annonce le nouveau chemin aux switchs>>>same|devient celle de eth1 : ab_gw doit refaire une requête ARP>>>eth1|est tirée au hasard>>>random}@@
""")
            + hint(tr("""
**Indice 1.** Ce que `miimon` regarde, et ce qu'il ne regarde pas, est au début de la section
@@ref:monitoring@@ ; l'adresse MAC d'un bond, à la fin de la section @@ref:modes@@.
"""))
            + hint(tr("""
**Indice 2.**

- Refaites la coupure en regardant trois choses en même temps : les réponses au `ping`, le membre actif
  (`/proc/net/bonding/{bond}`), et l'état de `eth0` dans `ip -br link` (cherchez `LOWER_UP`).
- `ab_cut` jette les trames dans le switch : demandez-vous ce que `ab_srv` peut en voir **sans rien
  envoyer**.
- Pour l'adresse MAC, il faut une vraie bascule, donc la surveillance ARP : comparez
  `ip -br link show {bond}` avant et pendant la coupure.
""").format(bond=BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `ab_srv`, revenez un moment à `miimon` seul :

```
ip link set {bond} type bond arp_interval 0 miimon 100
```

Lancez `ping ab_gw` dans un terminal, appliquez `ab_cut`, et lisez dans un autre :

```
grep -E 'Active Slave|MII Status' /proc/net/bonding/{bond}
ip -br link
```

Appliquez `ab_uncut`, remettez la surveillance ARP, puis recommencez avec les deux mêmes lectures :

```
ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}
```
""").format(bond=BOND, arp=ARP_INTERVAL, gw=d.ips.ab_gw.ip), level=3)
            + instructor(tr("""
**Solution.** Le bond reste sur `eth0` ; `eth0` garde sa porteuse (seul le lien local est testé) ;
l'adresse MAC ne change pas (ARP gratuit par `eth1`).
""")),
            cheat_answers={"final": q_ab_cheat, "solve_ab": q_ab_cheat},
        )
        self.add_grade_element(
            title=no_tr("ab_bond"), max_grade=3, grade_part=part2, grade=3 * int(ab_is_bond),
            description=tr("bond0 en active-backup avec eth0 et eth1"))
        self.add_grade_element(
            title=no_tr("ab_primary"), max_grade=2, grade_part=part2, grade=2 * int(ab_primary),
            description=tr("eth0 est le membre préféré (primary)"))
        self.add_grade_element(
            title=no_tr("ab_arp"), max_grade=3, grade_part=part2, grade=3 * int(ab_arp),
            description=tr("surveillance ARP vers ab_gw"))
        self.add_grade_element(
            title=no_tr("ab_ping"), max_grade=2, grade_part=part2, grade=2 * int(ab_is_bond and ab_ping),
            description=tr("ab_srv joint ab_gw par bond0"))
        self.add_grade_element(
            title=no_tr("ab_failover"), max_grade=5, grade_part=part2, grade=5 * int(ab_failover),
            description=tr("coupure de 6 s du câble ab_l1 : moins de 2 s de pertes"))
        q_ab_ok = [_norm(q_ab.get("miimon_cut")) == "stays", _norm(q_ab.get("why")) == "carrier",
                   _norm(q_ab.get("mac")) == "same"]
        self.add_grade_element(
            title=no_tr("q_ab"), max_grade=3, grade_part=part2, scope=CHOICE_SCOPE, grade=sum(q_ab_ok),
            description=tr("miimon face à une coupure silencieuse ; adresse MAC après bascule"))

        # =====================================================================
        # Part 3 — LACP between a server and a switch (site lacp)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("lacp"), tr("Partie 3 — LACP entre un serveur et un switch (site lacp)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un agrégat LACP vers un switch"),
            hash="9e97a6bdd5c29509",
            description=tr("""
`lacp_srv` est relié au switch `lacp_sw` par deux câbles (`eth0` et `eth1` des deux côtés). Côté
switch, l'agrégat **`{sw_bond}`** est déjà configuré : mode `802.3ad`, `lacp_rate fast`,
`xmit_hash_policy layer3+4`, port du pont `br0` avec `eth2` (vers `lacp_pc`, `{pc}`). Sections
@@ref:hashing@@, @@ref:lacp@@ et @@ref:linux@@.

1. Créez sur `lacp_srv` le bond **`{bond}`** en mode `802.3ad` avec `eth0` et `eth1`, en demandant
   des LACPDU rapides (`lacp_rate fast`) et une répartition par flux selon les adresses IP **et les
   ports** ; donnez-lui l'adresse `{srv}`. Vérifiez avec `ip -d link show {bond}` que les deux
   membres sont dans le **même agrégateur** (`ad_num_ports`) et que le partenaire (`ad_partner_mac`)
   est bien `lacp_sw`, et que `lacp_srv` joint `lacp_pc`.
2. Mesurez le débit vers `lacp_pc` avec un flux (`iperf3 -c lacp_pc`) puis quatre (`iperf3 -c
   lacp_pc -P 4`) : chaque membre est bridé à 20 Mbit/s.
3. Sur `lacp_srv`, arrêtez `eth1` (`ip link set eth1 down`) et observez `ip -d link show {sw_bond}` et
   `ip -d link show eth1` sur `lacp_sw` pendant quelques secondes ; puis remettez `eth1` en marche.

L'évaluation vérifie l'agrégat aux deux bouts et envoie 64 flux UDP de `lacp_srv` vers `lacp_pc` :
chacun des deux membres doit en transporter au moins {min_link}.
""").format(sw_bond=SW_BOND, pc=d.ips.lacp_pc.ip, bond=BOND, srv=d.ips.lacp_srv, min_link=MIN_PER_LINK)
            + hint(tr("""
**Indice 1.** La création d'un bond LACP, de bout en bout, est l'exemple de la section @@ref:linux@@ ;
le choix de la politique de répartition est dans le tableau de la section @@ref:hashing@@, le rythme des
LACPDU et l'agrégateur dans la section @@ref:lacp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Donnez toutes les options à la création. `unable to set option because the bond is up` (pour
  `lacp_rate`) : arrêtez le bond avant de changer l'option ; `because the bond device has slaves` (pour
  le mode) : supprimez-le et recréez-le.
- `ip -d link show {bond}` résume l'agrégat : `ad_num_ports` doit valoir 2, et `ad_partner_mac` être
  l'adresse de `{sw_bond}` (`ip link show {sw_bond}` sur `lacp_sw`). Il faut quelques secondes.
- Sans politique choisie, `ip -d link show {bond}` montre `xmit_hash_policy layer2` : quatre flux ne
  vont alors pas plus vite qu'un seul. Cette option se change à chaud.
- Après l'essai du point 3, n'oubliez pas de remettre `eth1` en marche.
""").format(bond=BOND, sw_bond=SW_BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `lacp_srv` :

```
{cmds}
```

Quelques secondes plus tard, `ping lacp_pc` doit répondre.
""").format(cmds="\n".join(self.net_scheme.cmds_lacp())), level=3)
            + instructor(tr("""
**Solution** sur `lacp_srv` :
{cmds}
Avec la politique par défaut (`layer2`), tout le trafic vers `lacp_pc` prendrait le même membre :
un seul flux comme quatre plafonnent à ~19 Mbit/s. Avec `layer3+4`, quatre flux font ~38 Mbit/s.
`eth1` arrêtée d'un seul côté : `lacp_sw` garde sa porteuse mais ne reçoit plus de LACPDU ; après
3 s (3 × 1 s, `lacp_rate fast`), son `eth1` n'est plus synchronisée et elle quitte l'agrégateur
quelques secondes plus tard (`ad_num_ports 1`). Un agrégat statique, lui, continuerait d'envoyer
la moitié des flux dans le câble mort.
""").format(cmds=_code(self.net_scheme.cmds_lacp()))),
        )
        lacp_sw_mac = mac_text(d, 'lacp_sw_eth0')
        q_lacpdu_cheat = {"dst": LACP_MAC, "ethertype": "0x8809", "system": lacp_sw_mac,
                          "priority": str(LACP_PRIORITY), "key": str(LACP_KEY), "interval": "1"}
        q_lacpdu = self.question_form(
            section=self.section(1),
            title=tr("Les LACPDU"),
            hash="823d57baa4e65288",
            description=tr("""
Capturez une LACPDU **reçue** sur `lacp_srv` (`tcpdump -n -e -vv -i eth0 ether proto 0x8809` : la
source est le switch) :

- adresse MAC de destination : @@{dst:[0-9A-Fa-f:.-]+}@@ ; EtherType : @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- identifiant système de l'acteur (`lacp_sw`) : adresse MAC @@{system:[0-9A-Fa-f:.-]+}@@, priorité @@{priority:[0-9]+}@@
- clé de l'acteur : @@{key:[0-9]+}@@
- intervalle entre deux LACPDU, en secondes : @@{interval:[0-9]+([.,][0-9]+)?}@@
""")
            + hint(tr("""
**Indice 1.** Le contenu d'une LACPDU (acteur, partenaire, identifiant système, clé) et le rythme des
envois sont dans la section @@ref:lacp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Votre machine en émet aussi : gardez une trame dont l'acteur (`System`, sous *Actor Information*) n'a
  pas l'adresse de `{bond}`.
- L'**acteur** est toujours l'émetteur de la trame. Dans une trame du switch, le bloc *Partner
  Information*, c'est vous.
- La clé (`Key`) n'est ni le numéro du port (`Port`) ni sa priorité (`Port Priority`) ; la priorité
  demandée est celle du système (`System Priority`).
- L'intervalle se mesure entre deux trames de la même source.
""").format(bond=BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `lacp_srv` :

```
ip -br link show {bond}
tcpdump -n -e -vv -c 4 -i eth0 ether proto 0x8809
```

Dans une trame du switch (celle dont l'acteur n'est pas votre machine) : la destination suit le `>`,
l'EtherType est entre parenthèses après `Slow Protocols`, et la première ligne sous
`Actor Information TLV` donne `System`, `System Priority` et `Key`. L'intervalle est la différence entre
les heures de deux trames du switch, arrondie à la seconde.
""").format(bond=BOND), level=3)
            + instructor(tr("""
**Solution.** `{dst}` (*slow protocols*) ; `0x8809` ; `{system}` (la MAC de `po1`, celle de `eth0`
de `lacp_sw`, son premier membre), priorité {priority} ; clé {key} (10 Gbit/s, duplex intégral) ;
1 s (`lacp_rate fast` des deux côtés).
""").format(dst=LACP_MAC, system=lacp_sw_mac, priority=LACP_PRIORITY, key=LACP_KEY)),
            cheat_answers={"final": q_lacpdu_cheat, "solve_lacp": q_lacpdu_cheat},
        )
        q_lacp_perf_cheat = {"single": "19", "multi": "38", "seconds": "3"}
        q_lacp_perf = self.question_form(
            section=self.section(1),
            title=tr("Débit et panne d'un membre"),
            hash="407dd809ee404828",
            description=tr("""
- débit d'un flux `iperf3`, en Mbit/s : @@{single:[0-9]+([.,][0-9]+)?}@@ ; de quatre flux (`-P 4`, ligne `SUM` du récepteur) : @@{multi:[0-9]+([.,][0-9]+)?}@@
- `eth1` arrêtée sur `lacp_srv` seulement : au bout de combien de secondes environ `lacp_sw` la déclare-t-il non synchronisée (sa porteuse ne tombe pas de son côté) ? @@{seconds:[0-9]+([.,][0-9]+)?}@@
""")
            + hint(tr("""
**Indice 1.** Les mesures d'un et de quatre flux sont commentées à la fin de la section
@@ref:hashing@@ ; l'expiration des informations du partenaire, selon le rythme des LACPDU, est dans la
section @@ref:lacp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Prenez la ligne `receiver` ; avec `-P 4`, la ligne `[SUM]`, pas celle d'un flux.
- Quatre flux pas plus rapides qu'un seul : ils sont tombés sur le même membre, ou la politique de
  répartition ne regarde pas les ports. Recommencez deux ou trois fois avant de conclure.
- `the server is busy running a test` : l'essai précédent n'est pas terminé sur `lacp_pc`, attendez
  quelques secondes.
- Pour la panne, regardez `eth1` **sur `lacp_sw`**, avant d'arrêter celle de `lacp_srv` : son interface
  reste `UP`, c'est l'état LACP qui change.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lacp_srv` :

```
iperf3 -c lacp_pc | grep receiver
iperf3 -c lacp_pc -P 4 | grep SUM | tail -n 1
```

Pour la panne, lancez sur `lacp_sw` (Ctrl-C pour arrêter) :

```
while sleep 1; do date +%T; ip -d link show eth1 | grep -o 'ad_partner_oper_port_state_str <[^>]*>'; done
```

puis, sur `lacp_srv` :

```
date +%T; ip link set eth1 down
```

Comptez les secondes entre cette heure et la première ligne sans `in_sync`. Terminez par
`ip link set eth1 up` sur `lacp_srv`.
"""), level=3)
            + instructor(tr("""
**Solution.** ~19 Mbit/s et ~38 Mbit/s (deux membres de 20 Mbit/s ; recommencer si les quatre flux
tombent sur le même membre) ; 3 s (expiration des informations du partenaire en *fast*), avant de la
sortir de l'agrégateur.
""")),
            cheat_answers={"final": q_lacp_perf_cheat, "solve_lacp": q_lacp_perf_cheat},
        )
        self.add_grade_element(
            title=no_tr("lacp_bond"), max_grade=3, grade_part=part3, grade=3 * int(lacp_is_bond),
            description=tr("bond0 en 802.3ad avec eth0 et eth1"))
        self.add_grade_element(
            title=no_tr("lacp_fast"), max_grade=2, grade_part=part3,
            grade=2 * int(lacp_is_bond and srv3.get('lacp_rate') == 'fast'),
            description=tr("LACPDU rapides (lacp_rate fast)"))
        self.add_grade_element(
            title=no_tr("lacp_hash"), max_grade=2, grade_part=part3,
            grade=2 * int(lacp_is_bond and srv3.get('xmit_hash_policy') in HASH_POLICIES),
            description=tr("répartition selon les adresses et les ports (layer3+4)"))
        self.add_grade_element(
            title=no_tr("lacp_srv_aggregated"), max_grade=3, grade_part=part3, grade=3 * int(lacp_srv_agg),
            description=tr("lacp_srv : les deux membres agrégés, partenaire lacp_sw"))
        self.add_grade_element(
            title=no_tr("lacp_sw_aggregated"), max_grade=2, grade_part=part3, grade=2 * int(lacp_sw_agg),
            description=tr("lacp_sw : les deux membres agrégés, partenaire lacp_srv"))
        self.add_grade_element(
            title=no_tr("lacp_ping"), max_grade=2, grade_part=part3, grade=2 * int(lacp_is_bond and lacp_ping),
            description=tr("lacp_srv joint lacp_pc par bond0"))
        self.add_grade_element(
            title=no_tr("lacp_spread"), max_grade=3, grade_part=part3,
            grade=3 * int(lacp_srv_agg and spread_ok(lacp_delta)),
            description=tr("64 flux UDP : les deux membres en transportent"))
        lacpdu_ok = [_same_mac(q_lacpdu.get("dst"), LACP_MAC), _hex_is(q_lacpdu.get("ethertype"), 0x8809),
                     _same_mac(q_lacpdu.get("system"), lacp_sw_mac), _is_int(q_lacpdu.get("priority"), LACP_PRIORITY),
                     _is_int(q_lacpdu.get("key"), LACP_KEY), _is_int(q_lacpdu.get("interval"), 1)]
        self.add_grade_element(
            title=no_tr("q_lacpdu"), max_grade=3, grade_part=part3, grade=sum(lacpdu_ok) // 2,
            description=tr("contenu d'une LACPDU"))
        self.add_grade_element(
            title=no_tr("q_lacp_iperf"), max_grade=1, grade_part=part3,
            grade=int(_iperf_ok(q_lacp_perf.get("single"), q_lacp_perf.get("multi"))),
            description=tr("débit d'un flux et de quatre flux"))
        seconds = _number(q_lacp_perf.get("seconds"))
        self.add_grade_element(
            title=no_tr("q_lacp_one_side"), max_grade=1, grade_part=part3,
            grade=int(seconds is not None and 2 <= seconds <= 6),
            description=tr("détection d'une panne d'un seul côté par LACP"))

        # =====================================================================
        # Part 4 — an aggregate between two switches (site isl)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("isl"), tr("Partie 4 — agrégat entre deux switchs (site isl)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux liens entre deux switchs"),
            hash="d413f162c748b16a",
            description=tr("""
Les switchs `isl_sw1` et `isl_sw2` sont reliés par deux câbles (`eth1` et `eth2` des deux côtés) ;
`isl_pc1` est sur `eth0` de `isl_sw1`, `isl_pc2` (serveur `iperf3`) sur `eth0` de `isl_sw2`. Le pont
`br0` de chaque switch, avec STP, a pour ports `eth0`, `eth1` et `eth2` (section @@ref:bridge@@).

1. Regardez `bridge link` sur les deux switchs : un des deux câbles est bloqué par STP. Mesurez le
   débit de `isl_pc1` vers `isl_pc2` avec quatre flux (`iperf3 -c isl_pc2 -P 4`).
2. Sur **les deux switchs**, remplacez les deux ports `eth1` et `eth2` du pont par un agrégat LACP
   **`{bond}`** (rapide, réparti selon les adresses et les ports), port de `br0`. Attendez les 30 s
   de STP, vérifiez l'agrégat et `bridge link`, puis mesurez de nouveau.

L'évaluation vérifie les deux agrégats, le pont, et envoie 64 flux UDP dans chaque sens : chacun
des deux câbles doit en transporter au moins {min_link} dans chaque sens.
""").format(bond=BOND, min_link=MIN_PER_LINK)
            + hint(tr("""
**Indice 1.** La place d'un agrégat dans un pont, et ce que STP en voit, sont dans la section
@@ref:bridge@@ ; les options du bond, dans l'exemple de la section @@ref:linux@@.
"""))
            + hint(tr("""
**Indice 2.**

- Avant de rien changer, notez le port bloqué (`bridge link` sur les deux switchs) et le débit : la
  question suivante les demande.
- `eth1` et `eth2` quittent le pont et deviennent membres de `{bond}` ; c'est `{bond}`, et lui seul, qui
  devient port de `br0`. Pas d'adresse IP ici.
- `Device can not be enslaved while up` : chaque interface doit être arrêtée avant d'être ajoutée.
- `bridge link show dev {bond}` passe par `listening`, puis `learning`, puis `forwarding` au bout de
  trente secondes : d'ici là, `isl_pc1` et `isl_pc2` ne se joignent pas.
- Faites la même chose des deux côtés, puis vérifiez `ad_num_ports 2` avec `ip -d link show {bond}` sur
  chaque switch.
""").format(bond=BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `isl_sw1` **et** sur `isl_sw2` :

```
{cmds}
```

Attendez que `bridge link show dev {bond}` affiche `forwarding` sur les deux switchs (30 s) avant
d'évaluer.
""").format(cmds="\n".join(self.net_scheme.cmds_isl()), bond=BOND), level=3)
            + instructor(tr("""
**Solution** sur `isl_sw1` **et** sur `isl_sw2` :
{cmds}
Avant : `{root}` est la racine (plus petite adresse MAC à priorité égale) ; `{other}` reçoit les
BPDU de la racine sur `eth1` et `eth2` à coût égal et garde le port relié au port de plus petit
identifiant de la racine (`eth1`, ajouté avant `eth2`) : **`{other}` `eth2`** est bloqué ; un seul
lien sert, quatre flux font ~19 Mbit/s. Après : STP ne voit qu'un port `{bond}` de chaque côté, rien
n'est bloqué, quatre flux font ~38 Mbit/s.
""").format(cmds=_code(self.net_scheme.cmds_isl()), root=root, other=non_root, bond=BOND)),
        )
        blocked_choices = ">isl_sw1 eth1>>>isl_sw1_eth1|isl_sw1 eth2>>>isl_sw1_eth2|isl_sw2 eth1>>>isl_sw2_eth1|" \
                          "isl_sw2 eth2>>>isl_sw2_eth2"
        q_isl_cheat = {"blocked": isl_blocked_port(d), "stp_view": "one_port", "before": "19", "after": "38"}
        q_isl = self.question_form(
            section=self.section(1),
            title=tr("STP et agrégat"),
            hash="34e14a335abc3ce7",
            description=tr("- avant l'agrégat, le port bloqué par STP est : @@{blocked:" + blocked_choices + "}@@\n",
                           en="- before the aggregate, the port blocked by STP is: @@{blocked:" + blocked_choices
                           + "}@@\n")
            + tr("""- avec l'agrégat : @@{stp_view:>STP ne voit qu'un port (bond0) entre les deux switchs : rien n'est bloqué, les deux câbles servent>>>one_port|STP voit deux ports et en bloque toujours un>>>two_ports|il faut désactiver STP pour que l'agrégat fonctionne>>>stp_off}@@
- débit de quatre flux de `isl_pc1` vers `isl_pc2`, en Mbit/s, avant l'agrégat : @@{before:[0-9]+([.,][0-9]+)?}@@ ; après : @@{after:[0-9]+([.,][0-9]+)?}@@
""")
            + hint(tr("""
**Indice 1.** Quel lien STP bloque, et ce qu'il voit d'un agrégat, sont dans la section @@ref:bridge@@ ;
la répartition de quatre flux, à la fin de la section @@ref:hashing@@.
"""))
            + hint(tr("""
**Indice 2.**

- Un seul des quatre ports est bloqué : si `bridge link` ne montre que des ports `forwarding` sur un
  switch, regardez l'autre.
- Pour la deuxième réponse, comptez les ports de `br0` qui mènent à l'autre switch dans `bridge link`,
  avant puis après.
- Pour les débits, prenez la ligne `[SUM]` … `receiver`. Si l'agrégat est en place et que les quatre
  flux ne gagnent rien, recommencez : ils ont pu tomber sur le même câble. Vérifiez aussi
  `xmit_hash_policy` (`ip -d link show {bond}`) sur `isl_sw1`, qui répartit ce sens-là.
""").format(bond=BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `isl_sw1` et `isl_sw2`, le port dont l'état n'est pas `forwarding` :

```
bridge link
```

Sur `isl_pc1`, avant puis après :

```
iperf3 -c isl_pc2 -P 4 | grep SUM | tail -n 1
```

Si l'agrégat est déjà fait, défaites-le un moment sur **les deux** switchs, attendez 30 s, mesurez, puis
refaites-le :

```
ip link del {bond}
for i in eth1 eth2; do ip link set $i up; ip link set $i master br0; done
```
""").format(bond=BOND), level=3)
            + instructor(tr("""
**Solution.** `{blocked}` ; STP ne voit qu'un port ; ~19 puis ~38 Mbit/s.
""").format(blocked=isl_blocked_port(d).replace('_eth', ' eth'))),
            cheat_answers={"final": q_isl_cheat, "solve_isl": q_isl_cheat},
        )
        for m, n in (('isl_sw1', 1), ('isl_sw2', 2)):
            self.add_grade_element(
                title=no_tr(f"isl_bond_sw{n}"), max_grade=2, grade_part=part4, grade=2 * int(isl_is_bond[m]),
                description=tr("{m} : bond0 en 802.3ad avec eth1 et eth2").format(m=m))
        for m, n in (('isl_sw1', 1), ('isl_sw2', 2)):
            self.add_grade_element(
                title=no_tr(f"isl_aggregated_sw{n}"), max_grade=2, grade_part=part4, grade=2 * int(isl_agg[m]),
                description=tr("{m} : les deux câbles agrégés avec l'autre switch").format(m=m))
        self.add_grade_element(
            title=no_tr("isl_bridge"), max_grade=4, grade_part=part4,
            grade=sum(int(isl_in_bridge[m]) + int(isl_forwarding[m]) for m in ISL_SWITCHES),
            description=tr("bond0 port de br0 à la place de eth1 et eth2, en transmission, sur les deux switchs"))
        self.add_grade_element(
            title=no_tr("isl_hash"), max_grade=2, grade_part=part4, grade=sum(int(v) for v in isl_hash.values()),
            description=tr("répartition selon les adresses et les ports sur les deux switchs"))
        self.add_grade_element(
            title=no_tr("isl_ping"), max_grade=2, grade_part=part4,
            grade=int(both_in_bridge and isl_ping12) + int(both_in_bridge and isl_ping21),
            description=tr("isl_pc1 et isl_pc2 se joignent à travers l'agrégat"))
        self.add_grade_element(
            title=no_tr("isl_spread"), max_grade=2, grade_part=part4,
            grade=int(isl_agg['isl_sw1'] and spread_ok(isl_delta1)) + int(isl_agg['isl_sw2'] and spread_ok(isl_delta2)),
            description=tr("64 flux UDP dans chaque sens : les deux câbles en transportent"))
        q_isl_ok = int(_norm(q_isl.get("blocked")) == isl_blocked_port(d)) + int(_norm(q_isl.get("stp_view")) == "one_port")
        self.add_grade_element(
            title=no_tr("q_isl_stp"), max_grade=2, grade_part=part4, scope=CHOICE_SCOPE, grade=q_isl_ok,
            description=tr("port bloqué par STP avant l'agrégat, vue de STP après"))
        self.add_grade_element(
            title=no_tr("q_isl_iperf"), max_grade=2, grade_part=part4,
            grade=2 * int(_iperf_ok(q_isl.get("before"), q_isl.get("after"))),
            description=tr("débit de quatre flux avant et après l'agrégat"))

        # =====================================================================
        # Part 5 — troubleshooting (site fix)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("fix"), tr("Partie 5 — dépannage (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un agrégat qui ne marche pas"),
            hash="3f29cd1c012fc5bd",
            description=tr("""
`fix_srv` est relié au switch `fix_sw` par deux câbles (`eth0` et `eth1` des deux côtés) ; `fix_pc`
(`{pc}`) est derrière `fix_sw`. L'agrégat devait être un agrégat LACP de deux membres aux deux bouts
(**`{bond}`** sur `fix_srv`, avec l'adresse `{srv}`, **`{sw_bond}`** sur `fix_sw`, port de `br0`)...
mais `fix_srv` ne joint pas `fix_pc`. **Trois erreurs** de configuration se cachent sur les deux
machines : trouvez-les et corrigez-les (les autres réglages sont bons : `miimon 100`, `lacp_rate
fast`, `layer3+4`). Outils : `ip -d link`, `/proc/net/bonding/*`, `bridge link`, `lldpcli` (qui
tourne sur `fix_sw`), `ping`, `tcpdump`.

L'évaluation vérifie la configuration, l'agrégat aux deux bouts, et envoie 64 flux UDP de `fix_srv`
vers `fix_pc` : ils doivent tous arriver, répartis sur les deux câbles.
""").format(pc=d.ips.fix_pc.ip, bond=BOND, srv=d.ips.fix_srv, sw_bond=SW_BOND)
            + hint(tr("""
**Indice 1.** Les commandes qui montrent les options d'un bond et l'état de ses membres sont dans la
section @@ref:linux@@ ; ce qui fait entrer un membre dans un agrégateur, et ce qui donne sa porteuse au
bond, dans la section @@ref:lacp@@ ; les modes, dans la section @@ref:modes@@.
"""))
            + hint(tr("""
**Indice 2.**

- Mettez côte à côte `ip -d link show {bond}` sur `fix_srv` et `ip -d link show {sw_bond}` sur `fix_sw`,
  et comparez-les option par option à un agrégat LACP de deux membres. L'énoncé dit quels réglages sont
  bons : inutile de les soupçonner.
- Comptez les membres aux deux bouts : `ip -br link` marque `SLAVE` ceux qui sont dans un bond.
- Une erreur en cache une autre, et un `ping` qui répond ne prouve pas que les deux câbles servent.
  Jugez chaque correction sur `ip -d link show {sw_bond}` : la porteuse, `ad_num_ports`,
  `ad_partner_mac`.
- `unable to set option because the bond device has slaves` : cette option ne se change pas à chaud, il
  faut supprimer le bond et le recréer, avec ses membres **et son adresse**.
""").format(bond=BOND, sw_bond=SW_BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_srv` :

```
{srv_cmds}
```

Sur `fix_sw` :

```
{sw_cmds}
```

Quelques secondes plus tard, `ping fix_pc` doit répondre depuis `fix_srv`.
""").format(srv_cmds="\n".join(self.net_scheme.cmds_fix_srv()),
                  sw_cmds="\n".join(self.net_scheme.cmds_fix_sw())), level=3)
            + instructor(tr("""
**Solution.** Sur `fix_srv` (le mode ne change qu'en recréant le bond) :
{srv_cmds}
Sur `fix_sw` :
{sw_cmds}
Les symptômes, dans l'ordre où on les rencontre : `po1` sans porteuse (`NO-CARRIER`, port `disabled`
dans `bridge link`) car `min_links 3` avec au plus deux membres : coupure totale ; puis un
partenaire `00:00:00:00:00:00` dans `ip -d link show po1` (le serveur en `balance-xor` n'envoie pas
de LACPDU) : chaque membre de `po1` est seul dans son agrégateur, les trames reçues hors de
l'agrégateur actif sont jetées, une partie des flux (voire tout, ARP compris) disparaît ; enfin un
agrégateur d'un seul port car `eth1` de `fix_sw` n'est pas membre de `po1`.
""").format(srv_cmds=_code(self.net_scheme.cmds_fix_srv()), sw_cmds=_code(self.net_scheme.cmds_fix_sw()))),
        )
        causes = tr(">min_links trop élevé sur po1 de fix_sw>>>min_links|fix_srv en balance-xor (agrégat statique) au "
                  "lieu de 802.3ad>>>static|eth1 de fix_sw n'est pas membre de po1>>>member|lacp_rate différent aux "
                  "deux bouts>>>rate")
        q_fix_cheat = {"outage": "min_links", "no_partner": "static", "one_port": "member"}
        q_fix = self.question_form(
            section=self.section(1),
            title=tr("Diagnostic"),
            hash="3ba2317ee23f34a3",
            description=tr("Associez chaque symptôme à sa cause :\n\n")
            + tr("- `po1` de `fix_sw` n'a pas de porteuse (`NO-CARRIER`) : @@{outage:") + causes + no_tr("}@@\n")
            + tr("- `ip -d link show po1` montre un partenaire `00:00:00:00:00:00` : @@{no_partner:") + causes
            + no_tr("}@@\n")
            + tr("- les deux bouts parlent LACP, mais l'agrégateur de `fix_sw` n'a qu'un port : @@{one_port:")
            + causes + no_tr("}@@\n")
            + hint(tr("""
**Indice 1.** La fin de la section @@ref:lacp@@ dit ce que devient un membre qui ne reçoit pas de
LACPDU, et ce qui décide de la porteuse d'un bond ; la section @@ref:modes@@ dit quels modes parlent
LACP.
"""))
            + hint(tr("""
**Indice 2.**

- Corrigez **une** erreur à la fois, attendez quelques secondes, et relisez `ip -d link show {sw_bond}`
  sur `fix_sw` : ce qui vient de changer avait pour cause ce que vous venez de corriger.
- Pour chaque symptôme, demandez-vous ce que `fix_sw` décide seul, et ce qu'il apprend de l'autre bout.
- Quatre causes pour trois symptômes : relisez les réglages que l'énoncé de la question précédente donne
  pour bons.
""").format(sw_bond=SW_BOND), level=2)
            + hint(tr("""
**Indice 3.** Sur `fix_sw`, avant la première correction puis après chacune, les trois symptômes en deux
commandes :

```
ip -br link show {sw_bond}
ip -d link show {sw_bond} | grep -oE 'min_links [0-9]+|ad_num_ports [0-9]+|ad_partner_mac [0-9a-f:]+'
```

`NO-CARRIER` est sur la ligne de la première, le partenaire et le nombre de ports de l'agrégateur sont
dans la seconde.
""").format(sw_bond=SW_BOND), level=3)
            + instructor(tr("""
**Solution.** `min_links` ; `fix_srv` en `balance-xor` ; `eth1` hors de `po1`.
""")),
            cheat_answers={"final": q_fix_cheat, "solve_fix": q_fix_cheat},
        )
        self.add_grade_element(
            title=no_tr("fix_srv_mode"), max_grade=3, grade_part=part5, grade=3 * int(fix_srv_lacp),
            description=tr("fix_srv : bond0 en 802.3ad avec eth0 et eth1"))
        self.add_grade_element(
            title=no_tr("fix_sw_member"), max_grade=3, grade_part=part5, grade=3 * int(fix_member),
            description=tr("fix_sw : eth1 membre de po1"))
        self.add_grade_element(
            title=no_tr("fix_min_links"), max_grade=3, grade_part=part5, grade=3 * int(fix_min_links),
            description=tr("fix_sw : min_links de po1 compatible avec deux membres"))
        self.add_grade_element(
            title=no_tr("fix_aggregated"), max_grade=3, grade_part=part5, grade=3 * int(fix_agg),
            description=tr("agrégat de deux membres aux deux bouts, po1 avec porteuse"))
        self.add_grade_element(
            title=no_tr("fix_ping"), max_grade=2, grade_part=part5, grade=2 * int(fix_ping),
            description=tr("fix_srv joint fix_pc"))
        self.add_grade_element(
            title=no_tr("fix_delivery"), max_grade=3, grade_part=part5, grade=3 * int(fix_delivery),
            description=tr("64 flux UDP : tous arrivent à fix_pc, répartis sur les deux câbles"))
        q_fix_ok = [_norm(q_fix.get("outage")) == "min_links", _norm(q_fix.get("no_partner")) == "static",
                    _norm(q_fix.get("one_port")) == "member"]
        self.add_grade_element(
            title=no_tr("q_fix"), max_grade=3, grade_part=part5, scope=CHOICE_SCOPE, grade=sum(q_fix_ok),
            description=tr("diagnostic : symptômes et causes"))

        # =====================================================================
        # Bonus — the management VLAN announced by LLDP (site lldp)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("bonus"), tr("Bonus — le VLAN annoncé par LLDP (site lldp)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Le VLAN d'administration"),
            hash="ea5c344192d41cd3",
            description=tr("""
L'administration du switch de cœur relié à `eth0` de `lldp_srv` se fait dans un VLAN étiqueté,
transporté par ce câble, que le switch **annonce par LLDP** (`lldpcli show neighbors details`,
ligne `VLAN`). Le réseau d'administration est `{net}` ; votre adresse y est `{srv}`.

Créez sur `lldp_srv` la sous-interface VLAN correspondante (`eth0.<numéro>`) avec cette adresse, et
vérifiez que vous joignez l'adresse d'administration du switch (relevée en partie 1).

L'évaluation vérifie la sous-interface et lance un `ping` vers le switch.
""").format(net=d.nets.lldp_mgmt, srv=d.ips.lldp_srv)
            + hint(tr("""
**Indice 1.** L'annonce des VLAN fait partie des TLV d'organisation de la section @@ref:lldp@@ ; la
création d'une sous-interface VLAN est la dernière ligne de l'aide-mémoire (section @@ref:cheatsheet@@).
"""))
            + hint(tr("""
**Indice 2.**

- La ligne `VLAN` n'apparaît qu'avec le mot `details` : `lldpcli show neighbors` seul ne la montre pas.
- Prenez le voisin de `eth0` : chaque câble a le sien. `unable to connect to socket` : `lldpd` ne tourne
  pas, voyez la partie 1. Le VLAN se lit aussi dans une capture (`vlan id` d'une LLDPDU du switch).
- L'adresse se met sur la sous-interface, pas sur `eth0` ; `ping: connect: Network is unreachable` veut
  dire que la sous-interface n'est pas en marche, ou n'a pas d'adresse.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lldp_srv`, lisez le numéro qui suit `VLAN:` :

```
lldpcli show neighbors details ports eth0
```

puis, ce numéro à la place de `N` :

```
V=N
ip link add link eth0 name eth0.$V type vlan id $V
ip address add {srv} dev eth0.$V
ip link set eth0.$V up
```
""").format(srv=d.ips.lldp_srv), level=3)
            + instructor(tr("""
**Solution.** Le switch annonce `VLAN: {vlan}` ; sur `lldp_srv` :
{cmds}
puis `ping {mgmt}`.
""").format(vlan=d.mgmt_vlan, cmds=_code(self.net_scheme.cmds_bonus()), mgmt=d.ips.lldp_core1.ip)),
        )
        self.add_grade_element(
            title=no_tr("bonus_vlan"), max_grade=2, grade_part=part6, bonus=True, grade=2 * int(bonus_vlan),
            description=tr("sous-interface du VLAN d'administration sur eth0"))
        self.add_grade_element(
            title=no_tr("bonus_ping"), max_grade=4, grade_part=part6, bonus=True, grade=4 * int(bonus_vlan and bonus_ping),
            description=tr("lldp_srv joint l'adresse d'administration du switch"))


_TRANSLATIONS = {'en': {
    "LACP et LLDP : agrégation de liens (bonding) et découverte des voisins": "LACP and LLDP: link aggregation (bonding) and neighbour discovery",
    """**Sommaire**
""": """**Contents**
""",
    "Pourquoi agréger des liens": "Why aggregate links",
    """

Un lien Ethernet est à la fois un **point unique de défaillance** et un **plafond de débit**.
Multiplier les câbles ne suffit pas : entre deux switchs, deux liens parallèles forment une boucle
que STP défait en bloquant l'un d'eux (la redondance est là, le débit non) ; entre un serveur et un
switch, deux interfaces avec deux adresses IP ne font pas un lien plus gros.

L'**agrégation de liens** (*link aggregation*, *LAG*, *port-channel*, *EtherChannel* ; *bonding*
sous Linux) regroupe N liens physiques, les **membres**, en **un lien logique** : une seule adresse
MAC, une seule adresse IP, un seul port pour STP et pour la table MAC des switchs. On y gagne :

- la **tolérance de panne** : la perte d'un membre ne coupe rien, le trafic passe par les autres ;
- le **débit cumulé**, réparti **par flux** (section @@ref:hashing@@) : un seul flux ne dépasse
  jamais le débit d'un membre.

Les membres relient les **deux mêmes équipements** (ou une paire de switchs qui se présentent comme
un seul, section @@ref:bridge@@), avec la même vitesse et le même duplex.
""": """

An Ethernet link is both a **single point of failure** and a **throughput ceiling**.
Adding cables is not enough: between two switches, two parallel links form a loop that STP
breaks by blocking one of them (the redundancy is there, the throughput is not); between a server
and a switch, two interfaces with two IP addresses do not make a bigger link.

**Link aggregation** (*LAG*, *port-channel*, *EtherChannel*; *bonding* on Linux) groups N
physical links, the **members**, into **one logical link**: a single MAC address, a single IP
address, a single port for STP and for the MAC table of the switches. What you gain:

- **fault tolerance**: the loss of a member cuts nothing, the traffic goes through the others;
- **aggregate throughput**, spread **per flow** (section @@ref:hashing@@): a single flow never
  exceeds the throughput of one member.

The members connect the **same two devices** (or a pair of switches that present themselves as a
single one, section @@ref:bridge@@), with the same speed and the same duplex.
""",
    "Les modes du bonding Linux": "The Linux bonding modes",
    """

Le pilote `bonding` du noyau propose sept modes (`mode` de `ip link add ... type bond`) :

| mode | nom | principe | côté switch |
|------|-----|----------|-------------|
| 0 | `balance-rr` | les trames partent tour à tour sur chaque membre | agrégat statique ; les segments d'une connexion TCP arrivent dans le désordre |
| 1 | `active-backup` | un seul membre actif, les autres en secours | rien : marche vers **deux switchs différents** |
| 2 | `balance-xor` | le membre de chaque trame est choisi par hachage (`xmit_hash_policy`) | agrégat **statique** (« mode on ») |
| 3 | `broadcast` | chaque trame part sur tous les membres | rare |
| 4 | `802.3ad` | agrégat **négocié par LACP**, répartition par hachage | LACP |
| 5 | `balance-tlb` | émission répartie selon la charge, réception sur un seul membre | rien |
| 6 | `balance-alb` | `balance-tlb` + réception répartie en jouant sur les réponses ARP | rien |

En `active-backup`, `primary eth0` désigne le membre préféré (il reprend la main dès qu'il est de
nouveau valide, `primary_reselect always`). Le bond prend l'adresse MAC de **son premier membre** et
la donne à tous (`fail_over_mac none`) : après une bascule l'adresse ne change pas, et le bond émet
un **ARP gratuit** (`num_grat_arp`) par le nouveau membre pour que les switchs apprennent le nouveau
chemin.
""": """

The kernel's `bonding` driver offers seven modes (`mode` of `ip link add ... type bond`):

| mode | name | principle | switch side |
|------|-----|----------|-------------|
| 0 | `balance-rr` | frames leave on each member in turn | static aggregate; the segments of a TCP connection arrive out of order |
| 1 | `active-backup` | a single active member, the others on standby | nothing: works towards **two different switches** |
| 2 | `balance-xor` | the member of each frame is chosen by a hash (`xmit_hash_policy`) | **static** aggregate ("mode on") |
| 3 | `broadcast` | each frame leaves on every member | rare |
| 4 | `802.3ad` | aggregate **negotiated by LACP**, spread by hash | LACP |
| 5 | `balance-tlb` | transmission spread according to the load, reception on a single member | nothing |
| 6 | `balance-alb` | `balance-tlb` + reception spread by playing on the ARP replies | nothing |

In `active-backup`, `primary eth0` names the preferred member (it takes over again as soon as it
is valid again, `primary_reselect always`). The bond takes the MAC address of **its first member**
and gives it to all of them (`fail_over_mac none`): after a failover the address does not change,
and the bond sends a **gratuitous ARP** (`num_grat_arp`) through the new member so that the
switches learn the new path.
""",
    "Détecter une panne : miimon ou surveillance ARP": "Detecting a failure: miimon or ARP monitoring",
    """

Un bond ne peut retirer un membre que s'il le sait en panne. Deux méthodes (exclusives : régler
l'une désactive l'autre) :

- **`miimon N`** : toutes les N ms, le bond regarde la **porteuse** (*carrier*) de chaque membre.
  Il voit un câble débranché ou une interface locale arrêtée, mais **rien au-delà** : un switch
  intermédiaire, un convertisseur de média, une optique qui perd des trames, un port distant mal
  configuré laissent la porteuse allumée. **Dans cette maquette**, les liens sont virtuels et ne
  perdent jamais leur porteuse à l'autre bout : `ip link set eth1 down` d'un côté laisse l'autre
  côté `UP`.
- **`arp_interval N arp_ip_target A.B.C.D`** (jusqu'à 16 cibles) : toutes les N ms, le bond envoie
  une requête ARP vers les cibles ; un membre qui n'a rien reçu pendant `arp_missed_max` (2)
  intervalles est déclaré en panne. C'est **tout le chemin** jusqu'à la cible qui est testé. Pour
  `active-backup` (et `balance-rr` / `balance-xor`), pas pour `802.3ad`. Par défaut
  (`arp_validate none`), **n'importe quelle trame** reçue suffit à juger un membre valide : un
  switch qui continue d'émettre ses propres trames (BPDU, LLDP) sur un lien dont la suite est
  coupée le fait paraître sain ; `arp_validate all` ne retient que le trafic ARP lié aux sondes.
- En `802.3ad`, **LACP** surveille lui-même chaque membre (section @@ref:lacp@@).

Mesuré dans cette maquette, une coupure silencieuse de 6 s du lien actif d'un bond `active-backup`
(un `ping` toutes les 100 ms) : avec `miimon` seul, **tout est perdu** pendant les 6 s ; avec la
surveillance ARP, environ 3 s de perte à 1000 ms, 0,6 s à 200 ms, 0,3 s à 100 ms.
""": """

A bond can only remove a member if it knows that member has failed. Two methods (mutually
exclusive: setting one disables the other):

- **`miimon N`**: every N ms, the bond looks at the **carrier** of each member.
  It sees an unplugged cable or a local interface set down, but **nothing beyond**: an
  intermediate switch, a media converter, an optic that loses frames, a badly configured remote
  port leave the carrier on. **In this lab**, the links are virtual and never lose their carrier
  at the other end: `ip link set eth1 down` on one side leaves the other side `UP`.
- **`arp_interval N arp_ip_target A.B.C.D`** (up to 16 targets): every N ms, the bond sends
  an ARP request to the targets; a member that has received nothing for `arp_missed_max` (2)
  intervals is declared failed. It is **the whole path** to the target that is tested. For
  `active-backup` (and `balance-rr` / `balance-xor`), not for `802.3ad`. By default
  (`arp_validate none`), **any frame** received is enough to deem a member valid: a switch that
  keeps sending its own frames (BPDU, LLDP) on a link that is cut further on makes it look
  healthy; `arp_validate all` only takes into account the ARP traffic related to the probes.
- In `802.3ad`, **LACP** monitors each member itself (section @@ref:lacp@@).

Measured in this lab, a silent 6 s cut of the active link of an `active-backup` bond
(a `ping` every 100 ms): with `miimon` alone, **everything is lost** during the 6 s; with ARP
monitoring, about 3 s of loss at 1000 ms, 0.6 s at 200 ms, 0.3 s at 100 ms.
""",
    "Répartir le trafic : le hachage par flux": "Spreading the traffic: per-flow hashing",
    """

En `balance-xor` et en `802.3ad`, le membre qui émet une trame est choisi par un **hachage** de ses
en-têtes, modulo le nombre de membres. Toutes les trames d'un même flux prennent donc le même
membre (pas de désordre), et **un flux ne dépasse jamais le débit d'un membre** ; N flux se
répartissent statistiquement. La politique `xmit_hash_policy` dit ce qui est haché :

| politique | champs | conséquence |
|-----------|--------|-------------|
| `layer2` (défaut) | adresses MAC et EtherType | tout le trafic entre deux machines (ou vers un routeur) prend le même membre |
| `layer2+3` | MAC + adresses IP | une paire d'adresses IP = un membre |
| `layer3+4` | adresses IP + ports TCP/UDP | les connexions entre deux mêmes machines se répartissent |
| `encap2+3`, `encap3+4` | en-têtes internes d'un tunnel | pour le trafic encapsulé |

Chaque extrémité choisit pour **ses propres émissions** : la politique du serveur décide du sens
serveur → switch, celle du switch du sens switch → serveur.

Mesuré dans cette maquette (deux membres bridés à 20 Mbit/s) : un flux `iperf3` obtient environ
19 Mbit/s, quatre flux (`iperf3 -P 4`) environ 38 Mbit/s. Il arrive que tous les flux tombent sur le
même membre (une chance sur huit avec quatre flux) : recommencez, ou prenez plus de flux.
""": """

In `balance-xor` and in `802.3ad`, the member that sends a frame is chosen by a **hash** of its
headers, modulo the number of members. All the frames of one flow therefore take the same
member (no reordering), and **a flow never exceeds the throughput of one member**; N flows are
spread statistically. The `xmit_hash_policy` policy says what is hashed:

| policy | fields | consequence |
|-----------|--------|-------------|
| `layer2` (default) | MAC addresses and EtherType | all the traffic between two machines (or towards a router) takes the same member |
| `layer2+3` | MAC + IP addresses | one pair of IP addresses = one member |
| `layer3+4` | IP addresses + TCP/UDP ports | the connections between the same two machines are spread |
| `encap2+3`, `encap3+4` | inner headers of a tunnel | for encapsulated traffic |

Each end chooses for **its own transmissions**: the server's policy decides the direction
server → switch, the switch's policy the direction switch → server.

Measured in this lab (two members capped at 20 Mbit/s): one `iperf3` flow gets about
19 Mbit/s, four flows (`iperf3 -P 4`) about 38 Mbit/s. All the flows may happen to land on the
same member (one chance in eight with four flows): start again, or use more flows.
""",
    "LACP (IEEE 802.3ad, aujourd'hui 802.1AX)": "LACP (IEEE 802.3ad, now 802.1AX)",
    """

Un agrégat **statique** (`balance-xor`, « mode on » des switchs) ne vérifie rien : chaque
extrémité suppose l'autre configurée pareil. Une erreur de câblage (un membre branché sur un autre
switch) ou de configuration (un côté non agrégé) fait disparaître une partie du trafic, sans
message.

**LACP** (*Link Aggregation Control Protocol*) fait échanger des **LACPDU** sur chaque membre :

- trames du groupe *slow protocols*, adresse de destination **`01:80:c2:00:00:02`** (jamais
  relayée par un pont), EtherType **`0x8809`**, sous-type 1 ;
- chaque LACPDU porte les informations de l'**acteur** (l'émetteur) et ce qu'il sait du
  **partenaire** : priorité système + adresse MAC système (l'**identifiant système**), **clé**
  (des membres de même clé peuvent être agrégés ; Linux la déduit de la vitesse et du duplex : 15
  pour les interfaces virtuelles à 10 Gbit/s de cette maquette), priorité et numéro de port, état.

Les bits d'**état** d'un port (`port state` 63 = `0x3f` = les six premiers) :

| bit | nom | signification quand il vaut 1 |
|-----|-----|-------------------------------|
| 0x01 | *Activity* | port **actif** (il émet de lui-même) ; 0 = passif, il ne fait que répondre |
| 0x02 | *Timeout* | délai **court** demandé (*fast*) |
| 0x04 | *Aggregation* | port agrégeable |
| 0x08 | *Synchronization* | port dans le bon agrégat, en accord avec le partenaire |
| 0x10 | *Collecting* | il accepte les trames reçues |
| 0x20 | *Distributing* | il émet des trames de données |
| 0x40 | *Defaulted* | aucune information reçue du partenaire : valeurs par défaut |
| 0x80 | *Expired* | les informations du partenaire ont expiré |

- **Rythme** : *slow*, une LACPDU toutes les 30 s et expiration après 90 s ; *fast*, toutes les
  secondes et expiration après **3 s**. Sous Linux, `lacp_rate fast` demande au partenaire
  d'émettre vite (bit *Timeout* des LACPDU que l'on envoie).
- **Agrégateur** : les membres dont le partenaire a le même identifiant système et la même clé
  rejoignent le même agrégateur ; un membre qui voit un autre partenaire, ou aucun, est placé seul
  dans un autre agrégateur, **inactif** (ses trames reçues sont jetées). Linux garde l'agrégateur
  actif tant qu'il lui reste un port (`ad_select stable`).
- **`min_links N`** : le bond (donc le port du pont au-dessus) n'a de porteuse qu'avec au moins N
  membres actifs, pour basculer le trafic ailleurs quand trop de capacité est perdue ; trop élevé,
  il coupe tout.

Ce que LACP apporte par rapport à un agrégat statique : un membre branché ailleurs (autre
identifiant système) ou une extrémité non agrégée (pas de partenaire) est **écarté**, et une panne
d'un seul côté est détectée par l'absence de LACPDU pendant 3 intervalles.
""": """

A **static** aggregate (`balance-xor`, "mode on" on switches) checks nothing: each end assumes
the other is configured the same way. A cabling error (a member plugged into another switch) or a
configuration error (one side not aggregated) makes part of the traffic vanish, without any
message.

**LACP** (*Link Aggregation Control Protocol*) makes the two ends exchange **LACPDUs** on each
member:

- frames of the *slow protocols* group, destination address **`01:80:c2:00:00:02`** (never
  forwarded by a bridge), EtherType **`0x8809`**, subtype 1;
- each LACPDU carries the information of the **actor** (the sender) and what it knows of the
  **partner**: system priority + system MAC address (the **system identifier**), **key**
  (members with the same key can be aggregated; Linux derives it from the speed and the duplex: 15
  for the 10 Gbit/s virtual interfaces of this lab), port priority and number, state.

The **state** bits of a port (`port state` 63 = `0x3f` = the first six):

| bit | name | meaning when set to 1 |
|-----|-----|-------------------------------|
| 0x01 | *Activity* | **active** port (it transmits on its own); 0 = passive, it only answers |
| 0x02 | *Timeout* | **short** timeout requested (*fast*) |
| 0x04 | *Aggregation* | the port can be aggregated |
| 0x08 | *Synchronization* | port in the right aggregate, in agreement with the partner |
| 0x10 | *Collecting* | it accepts the frames received |
| 0x20 | *Distributing* | it sends data frames |
| 0x40 | *Defaulted* | no information received from the partner: default values |
| 0x80 | *Expired* | the partner's information has expired |

- **Rate**: *slow*, one LACPDU every 30 s and expiry after 90 s; *fast*, one every second and
  expiry after **3 s**. On Linux, `lacp_rate fast` asks the partner to transmit quickly (the
  *Timeout* bit of the LACPDUs we send).
- **Aggregator**: the members whose partner has the same system identifier and the same key
  join the same aggregator; a member that sees another partner, or none, is placed alone in
  another aggregator, **inactive** (its received frames are dropped). Linux keeps the active
  aggregator as long as it has a port left (`ad_select stable`).
- **`min_links N`**: the bond (hence the bridge port above it) only has a carrier with at least N
  active members, so that the traffic moves elsewhere when too much capacity is lost; set too
  high, it cuts everything.

What LACP brings compared with a static aggregate: a member plugged in elsewhere (another
system identifier) or an end that is not aggregated (no partner) is **left out**, and a failure
on one side only is detected by the absence of LACPDUs for 3 intervals.
""",
    "Configurer et observer sous Linux": "Configuring and observing on Linux",
    """

```
ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
ip link set eth0 down ; ip link set eth0 master bond0     # un membre doit être DOWN
ip link set eth1 down ; ip link set eth1 master bond0
ip link set bond0 up
ip address add 192.0.2.10/24 dev bond0
```

- L'adresse IP se met sur le bond, **jamais sur les membres**. Un membre doit être arrêté pour être
  ajouté (`Device can not be enslaved while up`) ; le bond le remet en marche.
- Le **mode** ne change que sans membre : `ip link del bond0` (les membres sont libérés), puis
  recréer. Beaucoup d'options changent à chaud : `ip link set bond0 type bond min_links 1`,
  `arp_interval 200`, `primary eth0`... Retirer un membre : `ip link set eth1 nomaster`.
- **Observer** : `cat /proc/net/bonding/bond0` (mode, membre actif, état du lien de chaque membre),
  `ip -d link show bond0` (toutes les options et, en LACP, l'agrégateur actif : numéro
  `ad_aggregator`, nombre de ports `ad_num_ports`, adresse MAC du partenaire `ad_partner_mac`),
  `ip -d link show eth0` (état du membre et, en LACP, son agrégateur `ad_aggregator_id` et les bits
  d'état des LACPDU de l'acteur et du partenaire), `ip -s link show eth0` (compteurs d'un membre), et
  les LACPDU elles-mêmes : `tcpdump -n -e -vv -i eth0 ether proto 0x8809`. Selon les droits du
  conteneur, `/proc/net/bonding/bond0` peut taire l'agrégateur actif et les LACPDU.
- En configuration permanente (paquet `ifenslave`), `/etc/network/interfaces` décrit le bond :

```
auto bond0
iface bond0 inet static
    address 192.0.2.10/24
    bond-slaves eth0 eth1
    bond-mode 802.3ad
    bond-miimon 100
    bond-lacp-rate fast
    bond-xmit-hash-policy layer3+4
```

Dans ce TP tout est volatil (commandes `ip`).
""": """

```
ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
ip link set eth0 down ; ip link set eth0 master bond0     # a member must be DOWN
ip link set eth1 down ; ip link set eth1 master bond0
ip link set bond0 up
ip address add 192.0.2.10/24 dev bond0
```

- The IP address goes on the bond, **never on the members**. A member must be set down to be
  added (`Device can not be enslaved while up`); the bond brings it back up.
- The **mode** only changes without members: `ip link del bond0` (the members are released), then
  create it again. Many options change on the fly: `ip link set bond0 type bond min_links 1`,
  `arp_interval 200`, `primary eth0`... Removing a member: `ip link set eth1 nomaster`.
- **Observing**: `cat /proc/net/bonding/bond0` (mode, active member, link state of each member),
  `ip -d link show bond0` (every option and, with LACP, the active aggregator: number
  `ad_aggregator`, number of ports `ad_num_ports`, MAC address of the partner `ad_partner_mac`),
  `ip -d link show eth0` (state of the member and, with LACP, its aggregator `ad_aggregator_id` and
  the state bits of the LACPDUs of the actor and of the partner), `ip -s link show eth0` (counters of
  a member), and the LACPDUs themselves: `tcpdump -n -e -vv -i eth0 ether proto 0x8809`. Depending on
  the rights of the container, `/proc/net/bonding/bond0` may leave out the active aggregator and the
  LACPDUs.
- In a permanent configuration (package `ifenslave`), `/etc/network/interfaces` describes the
  bond:

```
auto bond0
iface bond0 inet static
    address 192.0.2.10/24
    bond-slaves eth0 eth1
    bond-mode 802.3ad
    bond-miimon 100
    bond-lacp-rate fast
    bond-xmit-hash-policy layer3+4
```

In this lab everything is volatile (`ip` commands).
""",
    "Un agrégat dans un switch": "An aggregate in a switch",
    """

Dans un switch Linux (un pont), l'agrégat est un port comme un autre : `ip link set po1 master
br0` ; ses membres ne sont **pas** des ports du pont. Les LACPDU sont consommées par le bond et
n'atteignent jamais le pont.

**STP ne voit qu'un port** : deux switchs reliés par deux liens parallèles agrégés n'ont plus de
boucle, rien n'est bloqué et les deux liens transportent du trafic ; sans agrégat, STP en bloque un
(il ne garde que le port racine, celui qui reçoit le meilleur BPDU : à coût égal, celui relié au
port de plus petit identifiant de la racine). Un port STP qui vient d'être ajouté met 30 s
(2 × *forward delay*) à transmettre.

**MLAG** (*multi-chassis LAG* : *vPC*, *stack*...) : deux switchs se présentent avec le même
identifiant système LACP, si bien qu'un serveur peut agréger un lien vers chacun et survivre à la
perte d'un switch. Sans MLAG, la redondance vers deux switchs se fait en `active-backup`.
""": """

In a Linux switch (a bridge), the aggregate is a port like any other: `ip link set po1 master
br0`; its members are **not** ports of the bridge. The LACPDUs are consumed by the bond and
never reach the bridge.

**STP sees only one port**: two switches joined by two aggregated parallel links no longer have a
loop, nothing is blocked and both links carry traffic; without an aggregate, STP blocks one of
them (it keeps only the root port, the one that receives the best BPDU: at equal cost, the one
connected to the root's port with the lowest identifier). A newly added STP port takes 30 s
(2 × *forward delay*) to start forwarding.

**MLAG** (*multi-chassis LAG*: *vPC*, *stack*...): two switches present themselves with the same
LACP system identifier, so that a server can aggregate one link to each of them and survive the
loss of a switch. Without MLAG, redundancy towards two switches is done with `active-backup`.
""",
    "LLDP (IEEE 802.1AB)": "LLDP (IEEE 802.1AB)",
    """

Avec **LLDP** (*Link Layer Discovery Protocol*), chaque équipement annonce périodiquement, sur
chaque port, qui il est ; le voisin garde l'information pendant une durée de vie (**TTL**). Pas de
négociation, pas de réponse : c'est un annuaire des voisins directs (l'équivalent normalisé de CDP,
le protocole de Cisco).

- Trame : destination **`01:80:c2:00:00:0e`** (*nearest bridge* : jamais relayée par un pont, on
  ne voit que son voisin direct), EtherType **`0x88cc`**, une suite de TLV (type, longueur, valeur).
- TLV **obligatoires** : *Chassis ID* (souvent une adresse MAC), *Port ID* (adresse MAC, nom
  d'interface, ou nom local comme `Ethernet1/12`), *TTL* (= intervalle d'émission × multiplicateur :
  **30 s × 4 = 120 s** par défaut), *End*.
- TLV **optionnels** : *Port Description*, *System Name*, *System Description*, *System
  Capabilities* (Bridge, Router, Station... : disponibles et activées), *Management Address*.
- TLV d'**organisation** : IEEE 802.1 (VLAN natif du port, **noms des VLAN** transportés), IEEE
  802.3 (vitesse et duplex, **appartenance à un agrégat** et son identifiant, taille maximale des
  trames), LLDP-MED (téléphones : VLAN voix, alimentation PoE, inventaire).
- Un équipement qui arrête LLDP sur un port envoie une LLDPDU de **TTL 0** (*shutdown*) : le voisin
  l'oublie aussitôt ; sinon le voisin garde l'information jusqu'à la fin du TTL.

Usages : vérifier un câblage (sur quel port de quel switch arrive ce câble ?), découverte
automatique de la topologie par la supervision (LLDP-MIB en SNMP), configuration des téléphones IP.

**Sécurité** : LLDP donne à quiconque est branché le modèle, la version, les noms, les adresses,
les VLAN. On le coupe, ou on le met en **réception seule**, sur les ports tournés vers un réseau
qui n'est pas de confiance (un opérateur, une salle publique), et on ne se fie pas aveuglément à ce
que l'on reçoit (il se falsifie facilement).
""": """

With **LLDP** (*Link Layer Discovery Protocol*), each device periodically announces, on each
port, who it is; the neighbour keeps the information for a lifetime (**TTL**). No negotiation, no
reply: it is a directory of the direct neighbours (the standard equivalent of CDP, Cisco's
protocol).

- Frame: destination **`01:80:c2:00:00:0e`** (*nearest bridge*: never forwarded by a bridge, you
  only see your direct neighbour), EtherType **`0x88cc`**, a sequence of TLVs (type, length,
  value).
- **Mandatory** TLVs: *Chassis ID* (often a MAC address), *Port ID* (MAC address, interface
  name, or a local name such as `Ethernet1/12`), *TTL* (= transmit interval × multiplier:
  **30 s × 4 = 120 s** by default), *End*.
- **Optional** TLVs: *Port Description*, *System Name*, *System Description*, *System
  Capabilities* (Bridge, Router, Station...: available and enabled), *Management Address*.
- **Organisationally specific** TLVs: IEEE 802.1 (native VLAN of the port, **names of the VLANs**
  carried), IEEE 802.3 (speed and duplex, **membership of an aggregate** and its identifier,
  maximum frame size), LLDP-MED (phones: voice VLAN, PoE power, inventory).
- A device that stops LLDP on a port sends an LLDPDU with **TTL 0** (*shutdown*): the neighbour
  forgets it at once; otherwise the neighbour keeps the information until the TTL runs out.

Uses: checking a cabling (on which port of which switch does this cable arrive?), automatic
discovery of the topology by the monitoring system (LLDP-MIB over SNMP), configuration of IP
phones.

**Security**: LLDP tells anyone plugged in the model, the version, the names, the addresses, the
VLANs. It is switched off, or set to **receive only**, on the ports facing a network that is not
trusted (an operator, a public room), and what is received is not trusted blindly (it is easily
forged).
""",
    "lldpd et lldpcli": "lldpd and lldpcli",
    """

Sous Linux, le démon **`lldpd`** (lancé à la main ici : `lldpd`) et son client **`lldpcli`** :

- **Consulter** : `lldpcli show neighbors` (`details`, `summary`, `ports eth0`), `lldpcli show
  chassis` (ce que l'on annonce), `lldpcli show interfaces`, `lldpcli show statistics`, `lldpcli
  show configuration` ; `-f json0` ou `-f keyvalue` pour un script.
- **Configurer** :
  `lldpcli configure system description "..."`, `configure system hostname X`,
  `configure system ip management pattern 192.0.2.*`,
  `configure ports eth2 lldp status rx-only` (ou `tx-only`, `rx-and-tx`, `disabled`),
  `configure ports eth0 lldp portidsubtype local Ethernet1/1 description "..."`,
  `configure lldp tx-interval 30`, `configure lldp tx-hold 4`.
- **Au démarrage**, lldpd exécute les commandes des fichiers `/etc/lldpd.d/*.conf` (une commande
  `lldpcli` par ligne, sans le mot `lldpcli`) : c'est la façon de démarrer avec la bonne
  configuration.

Constaté dans cette maquette : sur les membres d'un bond, lldpd émet avec une adresse MAC source
spéciale (celle du bond est sur plusieurs ports) et ajoute le TLV d'agrégation ; il annonce les
sous-interfaces VLAN d'un port ; un port passé en `rx-only` cesse d'émettre **sans** LLDPDU de
*shutdown* (le voisin garde l'ancienne information jusqu'à 120 s), alors qu'arrêter lldpd
(`pkill lldpd`) en envoie une sur chaque port qui émettait.
""": """

On Linux, the **`lldpd`** daemon (started by hand here: `lldpd`) and its client **`lldpcli`**:

- **Querying**: `lldpcli show neighbors` (`details`, `summary`, `ports eth0`), `lldpcli show
  chassis` (what we announce), `lldpcli show interfaces`, `lldpcli show statistics`, `lldpcli
  show configuration`; `-f json0` or `-f keyvalue` for a script.
- **Configuring**:
  `lldpcli configure system description "..."`, `configure system hostname X`,
  `configure system ip management pattern 192.0.2.*`,
  `configure ports eth2 lldp status rx-only` (or `tx-only`, `rx-and-tx`, `disabled`),
  `configure ports eth0 lldp portidsubtype local Ethernet1/1 description "..."`,
  `configure lldp tx-interval 30`, `configure lldp tx-hold 4`.
- **At start-up**, lldpd runs the commands of the files `/etc/lldpd.d/*.conf` (one `lldpcli`
  command per line, without the word `lldpcli`): this is the way to start with the right
  configuration.

Observed in this lab: on the members of a bond, lldpd sends with a special source MAC address
(the bond's address is on several ports) and adds the aggregation TLV; it announces the VLAN
sub-interfaces of a port; a port switched to `rx-only` stops sending **without** a *shutdown*
LLDPDU (the neighbour keeps the old information for up to 120 s), whereas stopping lldpd
(`pkill lldpd`) sends one on every port that was transmitting.
""",
    "Aide-mémoire": "Cheat sheet",
    """

| besoin | commande |
|--------|----------|
| créer un bond LACP | `ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4` |
| créer un bond actif / secours surveillé par ARP | `ip link add bond0 type bond mode active-backup primary eth0 arp_interval 200 arp_ip_target A.B.C.D` |
| ajouter un membre | `ip link set eth0 down ; ip link set eth0 master bond0` |
| retirer un membre | `ip link set eth0 nomaster` |
| changer une option | `ip link set bond0 type bond min_links 1` |
| supprimer le bond | `ip link del bond0` |
| membre actif, état des liens | `cat /proc/net/bonding/bond0` |
| options du bond, agrégateur LACP | `ip -d link show bond0` |
| état LACP d'un membre | `ip -d link show eth0` |
| compteurs d'un membre | `ip -s link show eth0` |
| voir les LACPDU | `tcpdump -n -e -vv -i eth0 ether proto 0x8809` |
| voir les LLDPDU | `tcpdump -n -e -v -i eth0 ether proto 0x88cc` |
| agrégat dans un pont | `ip link set po1 master br0` ; `bridge link` |
| plusieurs flux | `iperf3 -c <serveur> -P 4` |
| démarrer lldpd | `lldpd` ; avec une configuration : fichier `/etc/lldpd.d/*.conf` puis `lldpd` |
| voisins LLDP | `lldpcli show neighbors [details]` |
| sous-interface VLAN | `ip link add link eth0 name eth0.42 type vlan id 42` |
""": """

| need | command |
|--------|----------|
| create an LACP bond | `ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4` |
| create an active-backup bond monitored by ARP | `ip link add bond0 type bond mode active-backup primary eth0 arp_interval 200 arp_ip_target A.B.C.D` |
| add a member | `ip link set eth0 down ; ip link set eth0 master bond0` |
| remove a member | `ip link set eth0 nomaster` |
| change an option | `ip link set bond0 type bond min_links 1` |
| delete the bond | `ip link del bond0` |
| active member, link states | `cat /proc/net/bonding/bond0` |
| options of the bond, LACP aggregator | `ip -d link show bond0` |
| LACP state of a member | `ip -d link show eth0` |
| counters of a member | `ip -s link show eth0` |
| see the LACPDUs | `tcpdump -n -e -vv -i eth0 ether proto 0x8809` |
| see the LLDPDUs | `tcpdump -n -e -v -i eth0 ether proto 0x88cc` |
| aggregate in a bridge | `ip link set po1 master br0`; `bridge link` |
| several flows | `iperf3 -c <server> -P 4` |
| start lldpd | `lldpd`; with a configuration: file `/etc/lldpd.d/*.conf` then `lldpd` |
| LLDP neighbours | `lldpcli show neighbors [details]` |
| VLAN sub-interface | `ip link add link eth0 name eth0.42 type vlan id 42` |
""",
    "Partie 2 : couper silencieusement le port de ab_sw1 vers ab_srv": "Part 2: silently cut the port of ab_sw1 towards ab_srv",
    "Partie 2 : rétablir le port de ab_sw1 vers ab_srv": "Part 2: restore the port of ab_sw1 towards ab_srv",
    "Partie 1 : solution (LLDP)": "Part 1: solution (LLDP)",
    "Partie 2 : solution (actif / secours)": "Part 2: solution (active-backup)",
    "Partie 3 : solution (LACP serveur - switch)": "Part 3: solution (LACP server - switch)",
    "Partie 4 : solution (agrégat entre switchs, ~30 s)": "Part 4: solution (aggregate between switches, ~30 s)",
    "Partie 5 : solution (dépannage)": "Part 5: solution (troubleshooting)",
    "Bonus : solution (VLAN annoncé par LLDP)": "Bonus: solution (VLAN announced by LLDP)",
    """
| partie | site | machines | réseau |
|--------|------|----------|--------|
| 1 — LLDP (et bonus) | `lldp_*` | `lldp_srv`, câblé à trois équipements **invisibles** et sans terminal | — (bonus : VLAN d'administration) |
| 2 — actif / secours | `ab_*` | `ab_srv`, les switchs `ab_sw1` et `ab_sw2`, la passerelle `ab_gw` | `{ab}` : `ab_gw` `{ab_gw}`, `ab_srv` `{ab_srv}` |
| 3 — LACP serveur ↔ switch | `lacp_*` | `lacp_srv`, le switch `lacp_sw`, `lacp_pc` | `{lacp}` : `lacp_srv` `{lacp_srv}`, `lacp_pc` `{lacp_pc}` |
| 4 — agrégat entre switchs | `isl_*` | les switchs `isl_sw1` et `isl_sw2`, `isl_pc1` et `isl_pc2` | `{isl}` : `isl_pc1` `{isl_pc1}`, `isl_pc2` `{isl_pc2}` |
| 5 — dépannage | `fix_*` | `fix_srv`, le switch `fix_sw`, `fix_pc` | `{fix}` : `fix_srv` `{fix_srv}`, `fix_pc` `{fix_pc}` |
""": """
| part | site | machines | network |
|--------|------|----------|--------|
| 1 — LLDP (and bonus) | `lldp_*` | `lldp_srv`, cabled to three **invisible** devices without a terminal | — (bonus: management VLAN) |
| 2 — active-backup | `ab_*` | `ab_srv`, the switches `ab_sw1` and `ab_sw2`, the gateway `ab_gw` | `{ab}`: `ab_gw` `{ab_gw}`, `ab_srv` `{ab_srv}` |
| 3 — LACP server ↔ switch | `lacp_*` | `lacp_srv`, the switch `lacp_sw`, `lacp_pc` | `{lacp}`: `lacp_srv` `{lacp_srv}`, `lacp_pc` `{lacp_pc}` |
| 4 — aggregate between switches | `isl_*` | the switches `isl_sw1` and `isl_sw2`, `isl_pc1` and `isl_pc2` | `{isl}`: `isl_pc1` `{isl_pc1}`, `isl_pc2` `{isl_pc2}` |
| 5 — troubleshooting | `fix_*` | `fix_srv`, the switch `fix_sw`, `fix_pc` | `{fix}`: `fix_srv` `{fix_srv}`, `fix_pc` `{fix_pc}` |
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente l'agrégation de liens (modes du bonding Linux,
surveillance des membres, répartition par flux, LACP, agrégat dans un switch) et LLDP.

**Le réseau.** Il est fait de **cinq sites indépendants**, un par partie, chacun de sa couleur sur
le schéma. Chaque réseau du schéma est **un câble** entre deux machines.
""": """
Read the **Informations** tab: it presents link aggregation (Linux bonding modes, monitoring of
the members, per-flow spreading, LACP, aggregate in a switch) and LLDP.

**The network.** It is made of **five independent sites**, one per part, each in its own colour on
the schema. Each network of the schema is **a cable** between two machines.
""",
    """
- Les switchs (`ab_sw1`, `ab_sw2`, `lacp_sw`, `isl_sw1`, `isl_sw2`, `fix_sw`) sont des machines
  Linux dont un pont `br0` relie les ports. Ceux des sites `ab`, `lacp` et `fix` sont **déjà
  configurés** : vous pouvez les observer (agrégat `po1`, `ip -d link show po1`, `bridge link`)
  mais vous n'avez à les modifier qu'en partie 5. `lldpd` tourne sur tous les switchs.
- Les adresses ci-dessus sont dans `/etc/hosts` de toutes les machines, sauf celles des serveurs
  et de l'agrégat, que vous poserez. Il n'y a pas de DNS.
- Les liens membres des sites `lacp` et `isl` sont **bridés à 20 Mbit/s** (`tc qdisc show`, aux
  deux bouts) pour que la répartition du débit se mesure : n'y touchez pas. `lacp_pc` et `isl_pc2`
  font tourner un serveur `iperf3`.
- **Particularité de la maquette** : un lien n'y perd jamais sa porteuse à l'autre bout.
  `ip link set eth1 down` sur une machine laisse l'interface d'en face `UP`.

**Consignes.**

- Le nom des agrégats que vous créez est imposé : **`{bond}`** (sur les serveurs et sur les
  switchs du site `isl`).
- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Toute la configuration est volatile (`ip`, `lldpcli`) : elle ne survit pas au redémarrage d'une
  machine.
- Un port de pont avec STP met **30 s** à transmettre ; LACP s'accorde en quelques secondes ; un
  voisin LLDP apparaît dans les 30 s.

**Évaluation.** Chaque évaluation lit vos réponses, l'état des agrégats aux deux bouts (`ip -d
link`), les voisins LLDP vus **par les équipements d'en face**, lance des `ping`, envoie 64 flux UDP
(`hping3`) à travers chaque agrégat pour compter les paquets de chaque membre, et **coupe pendant
{cut} s le port de `ab_sw1` vers `ab_srv`** (partie 2 : la coupure ne touche que ce câble).
""": """
- The switches (`ab_sw1`, `ab_sw2`, `lacp_sw`, `isl_sw1`, `isl_sw2`, `fix_sw`) are Linux
  machines whose ports are joined by a bridge `br0`. Those of the sites `ab`, `lacp` and `fix` are
  **already configured**: you can observe them (aggregate `po1`, `ip -d link show po1`,
  `bridge link`) but you only have to modify them in part 5. `lldpd` runs on every switch.
- The addresses above are in `/etc/hosts` of every machine, except those of the servers and of
  the aggregate, which you will set. There is no DNS.
- The member links of the sites `lacp` and `isl` are **capped at 20 Mbit/s** (`tc qdisc show`, at
  both ends) so that the spreading of the throughput can be measured: do not touch them. `lacp_pc`
  and `isl_pc2` run an `iperf3` server.
- **Peculiarity of this lab**: a link never loses its carrier at the other end.
  `ip link set eth1 down` on a machine leaves the interface opposite `UP`.

**Instructions.**

- The name of the aggregates you create is imposed: **`{bond}`** (on the servers and on the
  switches of the site `isl`).
- The parts are **independent**: do them in the order you like. A completed part gives all its
  points, whatever the state of the others.
- The whole configuration is volatile (`ip`, `lldpcli`): it does not survive a restart of a
  machine.
- A bridge port with STP takes **30 s** to start forwarding; LACP agrees within a few seconds; an
  LLDP neighbour appears within 30 s.

**Evaluation.** Each evaluation reads your answers, the state of the aggregates at both ends (`ip -d
link`), the LLDP neighbours seen **by the devices opposite**, runs `ping`s, sends 64 UDP flows
(`hping3`) through each aggregate to count the packets of each member, and **cuts the port of
`ab_sw1` towards `ab_srv` for {cut} s** (part 2: the cut only affects that cable).
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_lldp`, `solve_ab`, `solve_lacp`, `solve_isl`, `solve_fix` et `solve_bonus`
appliquent la solution d'une seule partie et remplissent ses formulaires ; `final` les applique
toutes (il attend les 30 s de STP du site `isl`) : une évaluation lancée dès son retour donne tous les
points, bonus compris.

Valeurs de cette instance : `lldp_core1` = `{core1}` (port `{port1}`, administration `{mgmt1}`),
`lldp_core2` = `{core2}` (port `{port2}`, administration `{mgmt2}`), VLAN d'administration
**{vlan}**, boîtier opérateur `{isp}` ; description à annoncer : `{descr}`. Racine STP du site `isl` :
`{root}` (plus petite adresse MAC), port bloqué avant l'agrégat : `{blocked}`. Adresse système de
`lacp_sw` (MAC de `po1` = celle de son `eth0`) : `{lacp_sw_mac}`.

Pannes du site `fix` : `fix_srv` en `balance-xor` (statique) face au LACP de `fix_sw` ; `eth1` de
`fix_sw` hors de `po1` (et arrêtée) ; `min_links 3` sur `po1` (deux membres au plus : pas de porteuse,
coupure totale).
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_lldp`, `solve_ab`, `solve_lacp`, `solve_isl`, `solve_fix` and `solve_bonus` apply the
solution of a single part and fill in its forms; `final` applies them all (it waits for the 30 s
of STP of the site `isl`): an evaluation run as soon as it returns gives all the points, bonus
included.

Values of this instance: `lldp_core1` = `{core1}` (port `{port1}`, management `{mgmt1}`),
`lldp_core2` = `{core2}` (port `{port2}`, management `{mgmt2}`), management VLAN
**{vlan}**, operator box `{isp}`; description to announce: `{descr}`. STP root of the site `isl`:
`{root}` (lowest MAC address), port blocked before the aggregate: `{blocked}`. System address of
`lacp_sw` (MAC of `po1` = that of its `eth0`): `{lacp_sw_mac}`.

Faults of the site `fix`: `fix_srv` in `balance-xor` (static) facing the LACP of `fix_sw`; `eth1` of
`fix_sw` outside `po1` (and down); `min_links 3` on `po1` (two members at most: no carrier, total
outage).
""",
    "Partie 1 — LLDP (site lldp)": "Part 1 — LLDP (site lldp)",
    "Qui est au bout de mes câbles ?": "Who is at the end of my cables?",
    """
Le serveur `lldp_srv` a trois interfaces câblées : `eth0`, `eth1` et `eth2`. Les équipements
d'en face sont **invisibles** sur le schéma et vous n'y avez pas accès : deux switchs de cœur de
réseau (sur `eth0` et `eth1`) et le boîtier d'un opérateur (sur `eth2`). Tous les trois font tourner
LLDP (sections @@ref:lldp@@ et @@ref:lldpd@@).

1. Démarrez `lldpd` sur `lldp_srv` de sorte que :
   - il annonce la description système **`{descr}`** ;
   - il **n'annonce rien** sur `eth2`, tournée vers l'opérateur (réception seule) : vous voulez voir
     ce boîtier, pas vous montrer à lui.

   Le plus simple est d'écrire la configuration dans `/etc/lldpd.d/sre.conf` **avant** de lancer
   `lldpd`. Si vous avez déjà démarré `lldpd` sans cette configuration, l'opérateur vous a vu :
   arrêtez-le (`pkill lldpd` envoie une LLDPDU de *shutdown* qui vous efface chez lui), puis
   relancez-le ; un simple `lldpcli configure ports eth2 lldp status rx-only` le laisserait vous
   garder jusqu'à 120 s.
2. Avec `lldpcli show neighbors`, identifiez les équipements d'en face (attendez jusqu'à 30 s).

L'évaluation interroge les équipements d'en face : les deux switchs doivent vous voir avec cette
description, le boîtier de l'opérateur ne doit pas vous voir.
""": """
The server `lldp_srv` has three cabled interfaces: `eth0`, `eth1` and `eth2`. The devices
opposite are **invisible** on the schema and you have no access to them: two core network
switches (on `eth0` and `eth1`) and an operator's box (on `eth2`). All three run LLDP (sections
@@ref:lldp@@ and @@ref:lldpd@@).

1. Start `lldpd` on `lldp_srv` so that:
   - it announces the system description **`{descr}`**;
   - it **announces nothing** on `eth2`, which faces the operator (receive only): you want to see
     that box, not to show yourself to it.

   The simplest way is to write the configuration in `/etc/lldpd.d/sre.conf` **before** starting
   `lldpd`. If you have already started `lldpd` without this configuration, the operator has seen
   you: stop it (`pkill lldpd` sends a *shutdown* LLDPDU that erases you on its side), then start
   it again; a mere `lldpcli configure ports eth2 lldp status rx-only` would let it keep you for up
   to 120 s.
2. With `lldpcli show neighbors`, identify the devices opposite (wait up to 30 s).

The evaluation queries the devices opposite: both switches must see you with this description,
the operator's box must not see you.
""",
    """
**Indice 1.** Les commandes de configuration de `lldpd`, et la façon de les écrire dans `/etc/lldpd.d/`,
sont dans la section @@ref:lldpd@@ ; pourquoi se taire du côté de l'opérateur, à la fin de la section
@@ref:lldp@@.
""": """
**Hint 1.** The configuration commands of `lldpd`, and how to write them in `/etc/lldpd.d/`, are in
section @@ref:lldpd@@; why to stay silent on the operator's side, at the end of section @@ref:lldp@@.
""",
    """
**Indice 2.**

- Dans le fichier, une commande par ligne, sans le mot `lldpcli`, et la description entre guillemets.
  Une ligne mal écrite n'arrête pas `lldpd` : il démarre sans elle, et annonce la description du
  système.
- Vérifiez ce que vous annoncez avec `lldpcli show interfaces` : `SysDescr` doit être le texte demandé,
  et `Administrative status` doit être `RX only` pour `eth2`, `RX and TX` pour les deux autres.
- `unable to connect to socket /run/lldpd.socket` : `lldpd` ne tourne pas.
- Rien dans `lldpcli show neighbors` ? Attendez : chaque voisin n'apparaît qu'à sa prochaine annonce.
""": """
**Hint 2.**

- In the file, one command per line, without the word `lldpcli`, and the description between quotes. A
  badly written line does not stop `lldpd`: it starts without it, and announces the description of the
  system.
- Check what you announce with `lldpcli show interfaces`: `SysDescr` must be the text asked for, and
  `Administrative status` must be `RX only` for `eth2`, `RX and TX` for the two others.
- `unable to connect to socket /run/lldpd.socket`: `lldpd` is not running.
- Nothing in `lldpcli show neighbors`? Wait: each neighbour appears only at its next announcement.
""",
    """
**Indice 3.** Sur `lldp_srv`, dans `/etc/lldpd.d/sre.conf` :

```
{conf}```

puis (la première ligne ne sert que si `lldpd` tourne déjà) :

```
pkill -x lldpd
sleep 1
lldpd
```
""": """
**Hint 3.** On `lldp_srv`, in `/etc/lldpd.d/sre.conf`:

```
{conf}```

then (the first line is useful only if `lldpd` is already running):

```
pkill -x lldpd
sleep 1
lldpd
```
""",
    """
**Solution.** Fichier `/etc/lldpd.d/sre.conf` sur `lldp_srv` :

```
{conf}```

puis (re)démarrage :
{cmds}
`lldpcli show neighbors` montre `{core1}` sur `eth0`, `{core2}` sur `eth1` et `{isp}` sur `eth2`.
""": """
**Solution.** File `/etc/lldpd.d/sre.conf` on `lldp_srv`:

```
{conf}```

then (re)start:
{cmds}
`lldpcli show neighbors` shows `{core1}` on `eth0`, `{core2}` on `eth1` and `{isp}` on `eth2`.
""",
    "Le câblage, vu par LLDP": "The cabling, as seen by LLDP",
    """
Relevez dans `lldpcli show neighbors` ce que les switchs annoncent :

- `eth0` de `lldp_srv` arrive sur le switch @@{core1_name:[A-Za-z0-9._-]+}@@, port @@{core1_port:[A-Za-z0-9/._-]+}@@ ; son adresse d'administration est @@{core1_mgmt:[0-9.]+}@@
- `eth1` de `lldp_srv` arrive sur le switch @@{core2_name:[A-Za-z0-9._-]+}@@, port @@{core2_port:[A-Za-z0-9/._-]+}@@ ; son adresse d'administration est @@{core2_mgmt:[0-9.]+}@@
""": """
Note in `lldpcli show neighbors` what the switches announce:

- `eth0` of `lldp_srv` arrives on the switch @@{core1_name:[A-Za-z0-9._-]+}@@, port @@{core1_port:[A-Za-z0-9/._-]+}@@; its management address is @@{core1_mgmt:[0-9.]+}@@
- `eth1` of `lldp_srv` arrives on the switch @@{core2_name:[A-Za-z0-9._-]+}@@, port @@{core2_port:[A-Za-z0-9/._-]+}@@; its management address is @@{core2_mgmt:[0-9.]+}@@
""",
    """
**Indice 1.** Le sens de chaque information (nom du système, identifiant du port, adresse
d'administration) est dans la liste des TLV de la section @@ref:lldp@@ ; les commandes pour les lire, au
début de la section @@ref:lldpd@@.
""": """
**Hint 1.** The meaning of each piece of information (system name, port identifier, management
address) is in the list of TLVs of section @@ref:lldp@@; the commands to read them, at the beginning of
section @@ref:lldpd@@.
""",
    """
**Indice 2.**

- Chaque voisin commence par une ligne `Interface:` : c'est **votre** interface, celle qui a reçu
  l'annonce.
- `PortDescr` n'est pas le port, mais un commentaire laissé par l'administrateur du switch. `ChassisID`
  est une adresse MAC, pas une adresse d'administration.
- Le mot qui précède l'identifiant du port (`local`, `mac`, `ifname`) dit seulement de quel type il
  est : ne le recopiez pas.
""": """
**Hint 2.**

- Each neighbour starts with an `Interface:` line: it is **your** interface, the one that received the
  announcement.
- `PortDescr` is not the port, but a comment left by the administrator of the switch. `ChassisID` is a
  MAC address, not a management address.
- The word before the identifier of the port (`local`, `mac`, `ifname`) only says of which type it is:
  do not copy it.
""",
    """
**Indice 3.** Sur `lldp_srv`, un câble après l'autre :

```
lldpcli show neighbors ports eth0
lldpcli show neighbors ports eth1
```

Le nom est sur la ligne `SysName`, le port sur la ligne `PortID` (ce qui suit `local`), l'adresse
d'administration sur la ligne `MgmtIP`.
""": """
**Hint 3.** On `lldp_srv`, one cable after the other:

```
lldpcli show neighbors ports eth0
lldpcli show neighbors ports eth1
```

The name is on the `SysName` line, the port on the `PortID` line (what follows `local`), the management
address on the `MgmtIP` line.
""",
    """
**Solution.** `{core1}`, port `{port1}`, `{mgmt1}` ; `{core2}`, port `{port2}`, `{mgmt2}` (lignes
`SysName`, `PortID` et `MgmtIP`).
""": """
**Solution.** `{core1}`, port `{port1}`, `{mgmt1}`; `{core2}`, port `{port2}`, `{mgmt2}` (lines
`SysName`, `PortID` and `MgmtIP`).
""",
    "Le protocole": "The protocol",
    """
Capturez une LLDPDU sur `lldp_srv` (`tcpdump -n -e -v -i eth0 ether proto 0x88cc`, jusqu'à 30 s
d'attente) :

- adresse MAC de destination : @@{dst:[0-9A-Fa-f:.-]+}@@
- EtherType : @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- durée de vie (TTL) annoncée, en secondes : @@{ttl:[0-9]+}@@
- intervalle entre deux LLDPDU d'un même switch, en secondes : @@{interval:[0-9]+}@@
""": """
Capture an LLDPDU on `lldp_srv` (`tcpdump -n -e -v -i eth0 ether proto 0x88cc`, up to 30 s of
waiting):

- destination MAC address: @@{dst:[0-9A-Fa-f:.-]+}@@
- EtherType: @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- announced lifetime (TTL), in seconds: @@{ttl:[0-9]+}@@
- interval between two LLDPDUs of the same switch, in seconds: @@{interval:[0-9]+}@@
""",
    """
**Indice 1.** La trame et les valeurs par défaut du protocole sont décrites dans la section
@@ref:lldp@@ ; la capture les montre toutes les quatre.
""": """
**Hint 1.** The frame and the default values of the protocol are described in section @@ref:lldp@@;
the capture shows all four of them.
""",
    """
**Indice 2.**

- Deux machines émettent sur ce câble, le switch et vous (si `lldpd` tourne) : la source est l'adresse
  avant le `>`. La vôtre est celle de `ip link show eth0`.
- L'option `-e` de `tcpdump` montre l'en-tête Ethernet, `-v` le détail des TLV : sans elles, il manque
  des réponses.
- Le TTL n'est pas l'intervalle : pour l'intervalle, comparez l'heure de deux trames **de la même
  source**.
""": """
**Hint 2.**

- Two machines send on this cable, the switch and you (if `lldpd` is running): the source is the address
  before the `>`. Yours is the one of `ip link show eth0`.
- The `-e` option of `tcpdump` shows the Ethernet header, `-v` the detail of the TLVs: without them,
  some answers are missing.
- The TTL is not the interval: for the interval, compare the time of two frames **from the same
  source**.
""",
    """
**Indice 3.** Sur `lldp_srv` (comptez une à deux minutes) :

```
tcpdump -n -e -v -c 4 -i eth0 ether proto 0x88cc
```

L'adresse de destination suit le `>`, l'EtherType est entre parenthèses juste après, le TTL est sur la
ligne `Time to Live TLV`. L'intervalle est la différence entre les heures de deux trames du switch.
""": """
**Hint 3.** On `lldp_srv` (allow one to two minutes):

```
tcpdump -n -e -v -c 4 -i eth0 ether proto 0x88cc
```

The destination address follows the `>`, the EtherType is in parentheses just after it, the TTL is on
the `Time to Live TLV` line. The interval is the difference between the times of two frames of the
switch.
""",
    """
**Solution.** `{mac}` (*nearest bridge*) ; `0x88cc` ; {ttl} s ; {interval} s (TTL = intervalle × 4).
""": """
**Solution.** `{mac}` (*nearest bridge*); `0x88cc`; {ttl} s; {interval} s (TTL = interval × 4).
""",
    "lldpd tourne sur lldp_srv : les deux switchs de cœur le voient": "lldpd runs on lldp_srv: both core switches see it",
    "la description système demandée est annoncée": "the requested system description is announced",
    "le boîtier de l'opérateur ne voit pas lldp_srv (les switchs, si)": "the operator's box does not see lldp_srv (the switches do)",
    "noms, ports et adresses d'administration des deux switchs": "names, ports and management addresses of both switches",
    "destination, EtherType, TTL et intervalle des LLDPDU": "destination, EtherType, TTL and interval of the LLDPDUs",
    "Partie 2 — actif / secours vers deux switchs (site ab)": "Part 2 — active-backup towards two switches (site ab)",
    "Un serveur relié à deux switchs": "A server connected to two switches",
    """
`ab_srv` est relié par `eth0` au switch `ab_sw1` et par `eth1` au switch `ab_sw2` ; les deux switchs
sont reliés entre eux et la passerelle `ab_gw` (`{gw}`) est derrière `ab_sw2`. Deux switchs
différents sans MLAG : un agrégat LACP est impossible, c'est un travail pour le mode
`active-backup` (sections @@ref:modes@@ et @@ref:monitoring@@).

1. Créez sur `ab_srv` le bond **`{bond}`** en mode `active-backup` avec `eth0` et `eth1`, `eth0`
   préférée (`primary`), surveillé par **`miimon 100`** pour commencer, et donnez-lui l'adresse
   `{srv}`. Vérifiez que `ab_srv` joint `ab_gw` et regardez `/proc/net/bonding/{bond}`.
2. Lancez `ping {gw_name}` sur `ab_srv`, puis appliquez l'état **`ab_cut`** (onglet *Appliquer une
   configuration*) : il coupe le câble `ab_l1` du côté de `ab_sw1` (les trames sont jetées, la
   porteuse reste). Que fait le bond ? Rétablissez avec l'état **`ab_uncut`**.
3. Remplacez `miimon` par la **surveillance ARP** : `arp_interval {arp}` vers la cible `{gw}`
   (`ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}`), et refaites
   l'expérience : la bascule doit prendre moins d'une seconde, puis le bond revient sur `eth0`.

Chaque évaluation coupe elle-même ce câble pendant {cut} s pendant que `ab_srv` envoie un `ping`
vers `ab_gw` toutes les 100 ms : moins de 2 s de pertes sont tolérées. Une coupure laissée en
place par `ab_cut` n'est pas levée par l'évaluation.
""": """
`ab_srv` is connected by `eth0` to the switch `ab_sw1` and by `eth1` to the switch `ab_sw2`; the
two switches are connected to each other and the gateway `ab_gw` (`{gw}`) is behind `ab_sw2`. Two
different switches without MLAG: an LACP aggregate is impossible, this is a job for the
`active-backup` mode (sections @@ref:modes@@ and @@ref:monitoring@@).

1. Create on `ab_srv` the bond **`{bond}`** in `active-backup` mode with `eth0` and `eth1`, `eth0`
   preferred (`primary`), monitored by **`miimon 100`** to begin with, and give it the address
   `{srv}`. Check that `ab_srv` reaches `ab_gw` and look at `/proc/net/bonding/{bond}`.
2. Run `ping {gw_name}` on `ab_srv`, then apply the state **`ab_cut`** (*Apply Configuration*
   tab): it cuts the cable `ab_l1` on the side of `ab_sw1` (the frames are dropped, the carrier
   stays). What does the bond do? Restore with the state **`ab_uncut`**.
3. Replace `miimon` with **ARP monitoring**: `arp_interval {arp}` towards the target `{gw}`
   (`ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}`), and repeat the
   experiment: the failover must take less than a second, then the bond goes back to `eth0`.

Each evaluation cuts this cable itself for {cut} s while `ab_srv` sends a `ping` to `ab_gw` every
100 ms: less than 2 s of loss is tolerated. A cut left in place by `ab_cut` is not lifted by the
evaluation.
""",
    """
**Indice 1.** La création d'un bond et l'ajout de ses membres sont dans la section @@ref:linux@@ ; le
membre préféré, dans la section @@ref:modes@@ ; les deux surveillances, dans la section
@@ref:monitoring@@. L'aide-mémoire (section @@ref:cheatsheet@@) donne la ligne de création complète.
""": """
**Hint 1.** The creation of a bond and the addition of its members are in section @@ref:linux@@; the
preferred member, in section @@ref:modes@@; the two monitoring methods, in section @@ref:monitoring@@.
The cheat sheet (section @@ref:cheatsheet@@) gives the complete creation line.
""",
    """
**Indice 2.**

- `Device can not be enslaved while up` : arrêtez l'interface juste avant de l'ajouter ; le bond la
  remet en marche.
- L'adresse se met sur `{bond}`, avec son préfixe, et `{bond}` doit être mis en marche.
- Pendant une coupure, lisez dans `/proc/net/bonding/{bond}` la ligne `Currently Active Slave`, puis le
  `MII Status` de chaque membre.
- Vérifiez la surveillance en vigueur avec `ip -d link show {bond}` : `miimon 0`, puis l'intervalle et
  la cible ARP. Vos essais finis, appliquez `ab_uncut` : l'évaluation ne lève pas votre coupure.
""": """
**Hint 2.**

- `Device can not be enslaved while up`: stop the interface just before you add it; the bond starts it
  again.
- The address goes on `{bond}`, with its prefix, and `{bond}` must be brought up.
- During a cut, read in `/proc/net/bonding/{bond}` the line `Currently Active Slave`, then the
  `MII Status` of each member.
- Check the monitoring in force with `ip -d link show {bond}`: `miimon 0`, then the interval and the ARP
  target. Once your experiments are over, apply `ab_uncut`: the evaluation does not lift your cut.
""",
    """
**Indice 3.** Sur `ab_srv`, directement avec la surveillance ARP (si `{bond}` existe déjà avec `miimon`,
la commande du point 3 suffit) :

```
{cmds}
```
""": """
**Hint 3.** On `ab_srv`, directly with the ARP monitoring (if `{bond}` already exists with `miimon`,
the command of item 3 is enough):

```
{cmds}
```
""",
    """
**Solution** (directement avec la surveillance ARP) sur `ab_srv` :
{cmds}
Avec `miimon` seul, la coupure ne change rien à la porteuse de `eth0` : le bond reste sur `eth0`
et tout est perdu pendant la coupure (mesuré : 60 `ping` sur 60). Avec `arp_interval {arp}`, les
requêtes ARP vers `ab_gw` restent sans réponse, `eth0` est déclarée en panne après 2 intervalles et
`eth1` prend le relais (mesuré : 0,6 s de perte) ; à la fin de la coupure, `eth0` redevient active
(`primary`).
""": """
**Solution** (directly with ARP monitoring) on `ab_srv`:
{cmds}
With `miimon` alone, the cut changes nothing in the carrier of `eth0`: the bond stays on `eth0`
and everything is lost during the cut (measured: 60 `ping`s out of 60). With `arp_interval {arp}`,
the ARP requests to `ab_gw` go unanswered, `eth0` is declared failed after 2 intervals and `eth1`
takes over (measured: 0.6 s of loss); at the end of the cut, `eth0` becomes active again
(`primary`).
""",
    "Ce que miimon ne voit pas": "What miimon does not see",
    """
- avec `miimon` seul, pendant la coupure de `ab_cut` : @@{miimon_cut:>le bond reste sur eth0 : tout le trafic est perdu pendant la coupure>>>stays|le bond bascule sur eth1 en moins d'une seconde>>>switches|le bond bascule sans cesse entre eth0 et eth1>>>flaps}@@
- pourquoi ? @@{why:>eth0 garde sa porteuse : miimon ne teste que le lien local, pas le chemin>>>carrier|miimon n'est pas actif par défaut>>>default|la coupure est trop courte pour miimon>>>short}@@
- après une bascule sur `eth1`, l'adresse MAC de `bond0` : @@{mac:>ne change pas : tous les membres portent l'adresse du bond, un ARP gratuit annonce le nouveau chemin aux switchs>>>same|devient celle de eth1 : ab_gw doit refaire une requête ARP>>>eth1|est tirée au hasard>>>random}@@
""": """
- with `miimon` alone, during the cut of `ab_cut`: @@{miimon_cut:>the bond stays on eth0: all the traffic is lost during the cut>>>stays|the bond fails over to eth1 in less than a second>>>switches|the bond keeps flapping between eth0 and eth1>>>flaps}@@
- why? @@{why:>eth0 keeps its carrier: miimon only tests the local link, not the path>>>carrier|miimon is not active by default>>>default|the cut is too short for miimon>>>short}@@
- after a failover to `eth1`, the MAC address of `bond0`: @@{mac:>does not change: every member carries the address of the bond, a gratuitous ARP announces the new path to the switches>>>same|becomes that of eth1: ab_gw must send a new ARP request>>>eth1|is drawn at random>>>random}@@
""",
    """
**Indice 1.** Ce que `miimon` regarde, et ce qu'il ne regarde pas, est au début de la section
@@ref:monitoring@@ ; l'adresse MAC d'un bond, à la fin de la section @@ref:modes@@.
""": """
**Hint 1.** What `miimon` looks at, and what it does not, is at the beginning of section
@@ref:monitoring@@; the MAC address of a bond, at the end of section @@ref:modes@@.
""",
    """
**Indice 2.**

- Refaites la coupure en regardant trois choses en même temps : les réponses au `ping`, le membre actif
  (`/proc/net/bonding/{bond}`), et l'état de `eth0` dans `ip -br link` (cherchez `LOWER_UP`).
- `ab_cut` jette les trames dans le switch : demandez-vous ce que `ab_srv` peut en voir **sans rien
  envoyer**.
- Pour l'adresse MAC, il faut une vraie bascule, donc la surveillance ARP : comparez
  `ip -br link show {bond}` avant et pendant la coupure.
""": """
**Hint 2.**

- Do the cut again while you look at three things at once: the replies to the `ping`, the active member
  (`/proc/net/bonding/{bond}`), and the state of `eth0` in `ip -br link` (look for `LOWER_UP`).
- `ab_cut` drops the frames in the switch: ask yourself what `ab_srv` can see of it **without sending
  anything**.
- For the MAC address, a real failover is needed, hence the ARP monitoring: compare
  `ip -br link show {bond}` before and during the cut.
""",
    """
**Indice 3.** Sur `ab_srv`, revenez un moment à `miimon` seul :

```
ip link set {bond} type bond arp_interval 0 miimon 100
```

Lancez `ping ab_gw` dans un terminal, appliquez `ab_cut`, et lisez dans un autre :

```
grep -E 'Active Slave|MII Status' /proc/net/bonding/{bond}
ip -br link
```

Appliquez `ab_uncut`, remettez la surveillance ARP, puis recommencez avec les deux mêmes lectures :

```
ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}
```
""": """
**Hint 3.** On `ab_srv`, go back to `miimon` alone for a moment:

```
ip link set {bond} type bond arp_interval 0 miimon 100
```

Start `ping ab_gw` in one terminal, apply `ab_cut`, and read in another one:

```
grep -E 'Active Slave|MII Status' /proc/net/bonding/{bond}
ip -br link
```

Apply `ab_uncut`, put the ARP monitoring back, then start again with the same two readings:

```
ip link set {bond} type bond miimon 0 arp_interval {arp} arp_ip_target {gw}
```
""",
    """
**Solution.** Le bond reste sur `eth0` ; `eth0` garde sa porteuse (seul le lien local est testé) ;
l'adresse MAC ne change pas (ARP gratuit par `eth1`).
""": """
**Solution.** The bond stays on `eth0`; `eth0` keeps its carrier (only the local link is tested);
the MAC address does not change (gratuitous ARP through `eth1`).
""",
    "bond0 en active-backup avec eth0 et eth1": "bond0 in active-backup with eth0 and eth1",
    "eth0 est le membre préféré (primary)": "eth0 is the preferred member (primary)",
    "surveillance ARP vers ab_gw": "ARP monitoring towards ab_gw",
    "ab_srv joint ab_gw par bond0": "ab_srv reaches ab_gw through bond0",
    "coupure de 6 s du câble ab_l1 : moins de 2 s de pertes": "6 s cut of the cable ab_l1: less than 2 s of loss",
    "miimon face à une coupure silencieuse ; adresse MAC après bascule": "miimon facing a silent cut; MAC address after a failover",
    "Partie 3 — LACP entre un serveur et un switch (site lacp)": "Part 3 — LACP between a server and a switch (site lacp)",
    "Un agrégat LACP vers un switch": "An LACP aggregate towards a switch",
    """
`lacp_srv` est relié au switch `lacp_sw` par deux câbles (`eth0` et `eth1` des deux côtés). Côté
switch, l'agrégat **`{sw_bond}`** est déjà configuré : mode `802.3ad`, `lacp_rate fast`,
`xmit_hash_policy layer3+4`, port du pont `br0` avec `eth2` (vers `lacp_pc`, `{pc}`). Sections
@@ref:hashing@@, @@ref:lacp@@ et @@ref:linux@@.

1. Créez sur `lacp_srv` le bond **`{bond}`** en mode `802.3ad` avec `eth0` et `eth1`, en demandant
   des LACPDU rapides (`lacp_rate fast`) et une répartition par flux selon les adresses IP **et les
   ports** ; donnez-lui l'adresse `{srv}`. Vérifiez avec `ip -d link show {bond}` que les deux
   membres sont dans le **même agrégateur** (`ad_num_ports`) et que le partenaire (`ad_partner_mac`)
   est bien `lacp_sw`, et que `lacp_srv` joint `lacp_pc`.
2. Mesurez le débit vers `lacp_pc` avec un flux (`iperf3 -c lacp_pc`) puis quatre (`iperf3 -c
   lacp_pc -P 4`) : chaque membre est bridé à 20 Mbit/s.
3. Sur `lacp_srv`, arrêtez `eth1` (`ip link set eth1 down`) et observez `ip -d link show {sw_bond}` et
   `ip -d link show eth1` sur `lacp_sw` pendant quelques secondes ; puis remettez `eth1` en marche.

L'évaluation vérifie l'agrégat aux deux bouts et envoie 64 flux UDP de `lacp_srv` vers `lacp_pc` :
chacun des deux membres doit en transporter au moins {min_link}.
""": """
`lacp_srv` is connected to the switch `lacp_sw` by two cables (`eth0` and `eth1` on both sides).
On the switch side, the aggregate **`{sw_bond}`** is already configured: mode `802.3ad`,
`lacp_rate fast`, `xmit_hash_policy layer3+4`, port of the bridge `br0` with `eth2` (towards
`lacp_pc`, `{pc}`). Sections @@ref:hashing@@, @@ref:lacp@@ and @@ref:linux@@.

1. Create on `lacp_srv` the bond **`{bond}`** in `802.3ad` mode with `eth0` and `eth1`, asking for
   fast LACPDUs (`lacp_rate fast`) and a per-flow spreading according to the IP addresses **and the
   ports**; give it the address `{srv}`. Check with `ip -d link show {bond}` that both members are
   in the **same aggregator** (`ad_num_ports`) and that the partner (`ad_partner_mac`) is indeed
   `lacp_sw`, and that `lacp_srv` reaches `lacp_pc`.
2. Measure the throughput towards `lacp_pc` with one flow (`iperf3 -c lacp_pc`) then four (`iperf3 -c
   lacp_pc -P 4`): each member is capped at 20 Mbit/s.
3. On `lacp_srv`, set `eth1` down (`ip link set eth1 down`) and watch `ip -d link show {sw_bond}` and
   `ip -d link show eth1` on `lacp_sw` for a few seconds; then bring `eth1` back up.

The evaluation checks the aggregate at both ends and sends 64 UDP flows from `lacp_srv` to
`lacp_pc`: each of the two members must carry at least {min_link} of them.
""",
    """
**Indice 1.** La création d'un bond LACP, de bout en bout, est l'exemple de la section @@ref:linux@@ ;
le choix de la politique de répartition est dans le tableau de la section @@ref:hashing@@, le rythme des
LACPDU et l'agrégateur dans la section @@ref:lacp@@.
""": """
**Hint 1.** The creation of an LACP bond, from end to end, is the example of section @@ref:linux@@;
the choice of the distribution policy is in the table of section @@ref:hashing@@, the pace of the
LACPDUs and the aggregator in section @@ref:lacp@@.
""",
    """
**Indice 2.**

- Donnez toutes les options à la création. `unable to set option because the bond is up` (pour
  `lacp_rate`) : arrêtez le bond avant de changer l'option ; `because the bond device has slaves` (pour
  le mode) : supprimez-le et recréez-le.
- `ip -d link show {bond}` résume l'agrégat : `ad_num_ports` doit valoir 2, et `ad_partner_mac` être
  l'adresse de `{sw_bond}` (`ip link show {sw_bond}` sur `lacp_sw`). Il faut quelques secondes.
- Sans politique choisie, `ip -d link show {bond}` montre `xmit_hash_policy layer2` : quatre flux ne
  vont alors pas plus vite qu'un seul. Cette option se change à chaud.
- Après l'essai du point 3, n'oubliez pas de remettre `eth1` en marche.
""": """
**Hint 2.**

- Give all the options at the creation. `unable to set option because the bond is up` (for `lacp_rate`):
  stop the bond before you change the option; `because the bond device has slaves` (for the mode):
  delete it and create it again.
- `ip -d link show {bond}` sums up the aggregate: `ad_num_ports` must be 2, and `ad_partner_mac` must be
  the address of `{sw_bond}` (`ip link show {sw_bond}` on `lacp_sw`). It takes a few seconds.
- Without a policy of your choice, `ip -d link show {bond}` shows `xmit_hash_policy layer2`: four flows
  are then not faster than a single one. This option can be changed on a live bond.
- After the experiment of item 3, do not forget to bring `eth1` up again.
""",
    """
**Indice 3.** Sur `lacp_srv` :

```
{cmds}
```

Quelques secondes plus tard, `ping lacp_pc` doit répondre.
""": """
**Hint 3.** On `lacp_srv`:

```
{cmds}
```

A few seconds later, `ping lacp_pc` must get answers.
""",
    """
**Solution** sur `lacp_srv` :
{cmds}
Avec la politique par défaut (`layer2`), tout le trafic vers `lacp_pc` prendrait le même membre :
un seul flux comme quatre plafonnent à ~19 Mbit/s. Avec `layer3+4`, quatre flux font ~38 Mbit/s.
`eth1` arrêtée d'un seul côté : `lacp_sw` garde sa porteuse mais ne reçoit plus de LACPDU ; après
3 s (3 × 1 s, `lacp_rate fast`), son `eth1` n'est plus synchronisée et elle quitte l'agrégateur
quelques secondes plus tard (`ad_num_ports 1`). Un agrégat statique, lui, continuerait d'envoyer
la moitié des flux dans le câble mort.
""": """
**Solution** on `lacp_srv`:
{cmds}
With the default policy (`layer2`), all the traffic towards `lacp_pc` would take the same member:
one flow and four flows alike top out at ~19 Mbit/s. With `layer3+4`, four flows reach ~38 Mbit/s.
`eth1` set down on one side only: `lacp_sw` keeps its carrier but no longer receives LACPDUs; after
3 s (3 × 1 s, `lacp_rate fast`), its `eth1` is no longer synchronised and it leaves the aggregator
a few seconds later (`ad_num_ports 1`). A static aggregate, on the other hand, would keep
sending half of the flows into the dead cable.
""",
    "Les LACPDU": "The LACPDUs",
    """
Capturez une LACPDU **reçue** sur `lacp_srv` (`tcpdump -n -e -vv -i eth0 ether proto 0x8809` : la
source est le switch) :

- adresse MAC de destination : @@{dst:[0-9A-Fa-f:.-]+}@@ ; EtherType : @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- identifiant système de l'acteur (`lacp_sw`) : adresse MAC @@{system:[0-9A-Fa-f:.-]+}@@, priorité @@{priority:[0-9]+}@@
- clé de l'acteur : @@{key:[0-9]+}@@
- intervalle entre deux LACPDU, en secondes : @@{interval:[0-9]+([.,][0-9]+)?}@@
""": """
Capture an LACPDU **received** on `lacp_srv` (`tcpdump -n -e -vv -i eth0 ether proto 0x8809`: the
source is the switch):

- destination MAC address: @@{dst:[0-9A-Fa-f:.-]+}@@; EtherType: @@{ethertype:(0x)?[0-9A-Fa-f]+}@@
- system identifier of the actor (`lacp_sw`): MAC address @@{system:[0-9A-Fa-f:.-]+}@@, priority @@{priority:[0-9]+}@@
- key of the actor: @@{key:[0-9]+}@@
- interval between two LACPDUs, in seconds: @@{interval:[0-9]+([.,][0-9]+)?}@@
""",
    """
**Indice 1.** Le contenu d'une LACPDU (acteur, partenaire, identifiant système, clé) et le rythme des
envois sont dans la section @@ref:lacp@@.
""": """
**Hint 1.** The content of an LACPDU (actor, partner, system identifier, key) and the pace of the
sending are in section @@ref:lacp@@.
""",
    """
**Indice 2.**

- Votre machine en émet aussi : gardez une trame dont l'acteur (`System`, sous *Actor Information*) n'a
  pas l'adresse de `{bond}`.
- L'**acteur** est toujours l'émetteur de la trame. Dans une trame du switch, le bloc *Partner
  Information*, c'est vous.
- La clé (`Key`) n'est ni le numéro du port (`Port`) ni sa priorité (`Port Priority`) ; la priorité
  demandée est celle du système (`System Priority`).
- L'intervalle se mesure entre deux trames de la même source.
""": """
**Hint 2.**

- Your machine sends some too: keep a frame whose actor (`System`, under *Actor Information*) does not
  have the address of `{bond}`.
- The **actor** is always the sender of the frame. In a frame of the switch, the *Partner Information*
  block is you.
- The key (`Key`) is neither the number of the port (`Port`) nor its priority (`Port Priority`); the
  priority asked for is that of the system (`System Priority`).
- The interval is measured between two frames from the same source.
""",
    """
**Indice 3.** Sur `lacp_srv` :

```
ip -br link show {bond}
tcpdump -n -e -vv -c 4 -i eth0 ether proto 0x8809
```

Dans une trame du switch (celle dont l'acteur n'est pas votre machine) : la destination suit le `>`,
l'EtherType est entre parenthèses après `Slow Protocols`, et la première ligne sous
`Actor Information TLV` donne `System`, `System Priority` et `Key`. L'intervalle est la différence entre
les heures de deux trames du switch, arrondie à la seconde.
""": """
**Hint 3.** On `lacp_srv`:

```
ip -br link show {bond}
tcpdump -n -e -vv -c 4 -i eth0 ether proto 0x8809
```

In a frame of the switch (the one whose actor is not your machine): the destination follows the `>`, the
EtherType is in parentheses after `Slow Protocols`, and the first line under `Actor Information TLV`
gives `System`, `System Priority` and `Key`. The interval is the difference between the times of two
frames of the switch, rounded to the second.
""",
    """
**Solution.** `{dst}` (*slow protocols*) ; `0x8809` ; `{system}` (la MAC de `po1`, celle de `eth0`
de `lacp_sw`, son premier membre), priorité {priority} ; clé {key} (10 Gbit/s, duplex intégral) ;
1 s (`lacp_rate fast` des deux côtés).
""": """
**Solution.** `{dst}` (*slow protocols*); `0x8809`; `{system}` (the MAC of `po1`, that of `eth0`
of `lacp_sw`, its first member), priority {priority}; key {key} (10 Gbit/s, full duplex);
1 s (`lacp_rate fast` on both sides).
""",
    "Débit et panne d'un membre": "Throughput and failure of a member",
    """
- débit d'un flux `iperf3`, en Mbit/s : @@{single:[0-9]+([.,][0-9]+)?}@@ ; de quatre flux (`-P 4`, ligne `SUM` du récepteur) : @@{multi:[0-9]+([.,][0-9]+)?}@@
- `eth1` arrêtée sur `lacp_srv` seulement : au bout de combien de secondes environ `lacp_sw` la déclare-t-il non synchronisée (sa porteuse ne tombe pas de son côté) ? @@{seconds:[0-9]+([.,][0-9]+)?}@@
""": """
- throughput of one `iperf3` flow, in Mbit/s: @@{single:[0-9]+([.,][0-9]+)?}@@; of four flows (`-P 4`, `SUM` line of the receiver): @@{multi:[0-9]+([.,][0-9]+)?}@@
- `eth1` set down on `lacp_srv` only: after about how many seconds does `lacp_sw` declare it out of sync (its carrier does not fail on its side)? @@{seconds:[0-9]+([.,][0-9]+)?}@@
""",
    """
**Indice 1.** Les mesures d'un et de quatre flux sont commentées à la fin de la section
@@ref:hashing@@ ; l'expiration des informations du partenaire, selon le rythme des LACPDU, est dans la
section @@ref:lacp@@.
""": """
**Hint 1.** The measurements with one and four flows are commented at the end of section
@@ref:hashing@@; the expiry of the information of the partner, depending on the pace of the LACPDUs, is
in section @@ref:lacp@@.
""",
    """
**Indice 2.**

- Prenez la ligne `receiver` ; avec `-P 4`, la ligne `[SUM]`, pas celle d'un flux.
- Quatre flux pas plus rapides qu'un seul : ils sont tombés sur le même membre, ou la politique de
  répartition ne regarde pas les ports. Recommencez deux ou trois fois avant de conclure.
- `the server is busy running a test` : l'essai précédent n'est pas terminé sur `lacp_pc`, attendez
  quelques secondes.
- Pour la panne, regardez `eth1` **sur `lacp_sw`**, avant d'arrêter celle de `lacp_srv` : son interface
  reste `UP`, c'est l'état LACP qui change.
""": """
**Hint 2.**

- Take the `receiver` line; with `-P 4`, the `[SUM]` line, not that of one flow.
- Four flows not faster than a single one: they all fell on the same member, or the distribution policy
  does not look at the ports. Try again two or three times before you conclude.
- `the server is busy running a test`: the previous test is not over on `lacp_pc`, wait a few seconds.
- For the failure, look at `eth1` **on `lacp_sw`**, before you stop the one of `lacp_srv`: its interface
  stays `UP`, it is the LACP state that changes.
""",
    """
**Indice 3.** Sur `lacp_srv` :

```
iperf3 -c lacp_pc | grep receiver
iperf3 -c lacp_pc -P 4 | grep SUM | tail -n 1
```

Pour la panne, lancez sur `lacp_sw` (Ctrl-C pour arrêter) :

```
while sleep 1; do date +%T; ip -d link show eth1 | grep -o 'ad_partner_oper_port_state_str <[^>]*>'; done
```

puis, sur `lacp_srv` :

```
date +%T; ip link set eth1 down
```

Comptez les secondes entre cette heure et la première ligne sans `in_sync`. Terminez par
`ip link set eth1 up` sur `lacp_srv`.
""": """
**Hint 3.** On `lacp_srv`:

```
iperf3 -c lacp_pc | grep receiver
iperf3 -c lacp_pc -P 4 | grep SUM | tail -n 1
```

For the failure, start on `lacp_sw` (Ctrl-C to stop):

```
while sleep 1; do date +%T; ip -d link show eth1 | grep -o 'ad_partner_oper_port_state_str <[^>]*>'; done
```

then, on `lacp_srv`:

```
date +%T; ip link set eth1 down
```

Count the seconds between this time and the first line without `in_sync`. End with `ip link set eth1 up`
on `lacp_srv`.
""",
    """
**Solution.** ~19 Mbit/s et ~38 Mbit/s (deux membres de 20 Mbit/s ; recommencer si les quatre flux
tombent sur le même membre) ; 3 s (expiration des informations du partenaire en *fast*), avant de la
sortir de l'agrégateur.
""": """
**Solution.** ~19 Mbit/s and ~38 Mbit/s (two members of 20 Mbit/s; start again if the four flows
land on the same member); 3 s (expiry of the partner's information in *fast*), before it is taken
out of the aggregator.
""",
    "bond0 en 802.3ad avec eth0 et eth1": "bond0 in 802.3ad with eth0 and eth1",
    "LACPDU rapides (lacp_rate fast)": "fast LACPDUs (lacp_rate fast)",
    "répartition selon les adresses et les ports (layer3+4)": "spreading according to the addresses and the ports (layer3+4)",
    "lacp_srv : les deux membres agrégés, partenaire lacp_sw": "lacp_srv: both members aggregated, partner lacp_sw",
    "lacp_sw : les deux membres agrégés, partenaire lacp_srv": "lacp_sw: both members aggregated, partner lacp_srv",
    "lacp_srv joint lacp_pc par bond0": "lacp_srv reaches lacp_pc through bond0",
    "64 flux UDP : les deux membres en transportent": "64 UDP flows: both members carry some of them",
    "contenu d'une LACPDU": "contents of an LACPDU",
    "débit d'un flux et de quatre flux": "throughput of one flow and of four flows",
    "détection d'une panne d'un seul côté par LACP": "detection by LACP of a failure on one side only",
    "Partie 4 — agrégat entre deux switchs (site isl)": "Part 4 — aggregate between two switches (site isl)",
    "Deux liens entre deux switchs": "Two links between two switches",
    """
Les switchs `isl_sw1` et `isl_sw2` sont reliés par deux câbles (`eth1` et `eth2` des deux côtés) ;
`isl_pc1` est sur `eth0` de `isl_sw1`, `isl_pc2` (serveur `iperf3`) sur `eth0` de `isl_sw2`. Le pont
`br0` de chaque switch, avec STP, a pour ports `eth0`, `eth1` et `eth2` (section @@ref:bridge@@).

1. Regardez `bridge link` sur les deux switchs : un des deux câbles est bloqué par STP. Mesurez le
   débit de `isl_pc1` vers `isl_pc2` avec quatre flux (`iperf3 -c isl_pc2 -P 4`).
2. Sur **les deux switchs**, remplacez les deux ports `eth1` et `eth2` du pont par un agrégat LACP
   **`{bond}`** (rapide, réparti selon les adresses et les ports), port de `br0`. Attendez les 30 s
   de STP, vérifiez l'agrégat et `bridge link`, puis mesurez de nouveau.

L'évaluation vérifie les deux agrégats, le pont, et envoie 64 flux UDP dans chaque sens : chacun
des deux câbles doit en transporter au moins {min_link} dans chaque sens.
""": """
The switches `isl_sw1` and `isl_sw2` are connected by two cables (`eth1` and `eth2` on both sides);
`isl_pc1` is on `eth0` of `isl_sw1`, `isl_pc2` (`iperf3` server) on `eth0` of `isl_sw2`. The bridge
`br0` of each switch, with STP, has the ports `eth0`, `eth1` and `eth2` (section @@ref:bridge@@).

1. Look at `bridge link` on both switches: one of the two cables is blocked by STP. Measure the
   throughput from `isl_pc1` to `isl_pc2` with four flows (`iperf3 -c isl_pc2 -P 4`).
2. On **both switches**, replace the two bridge ports `eth1` and `eth2` by an LACP aggregate
   **`{bond}`** (fast, spread according to the addresses and the ports), port of `br0`. Wait for
   the 30 s of STP, check the aggregate and `bridge link`, then measure again.

The evaluation checks both aggregates, the bridge, and sends 64 UDP flows in each direction: each
of the two cables must carry at least {min_link} of them in each direction.
""",
    """
**Indice 1.** La place d'un agrégat dans un pont, et ce que STP en voit, sont dans la section
@@ref:bridge@@ ; les options du bond, dans l'exemple de la section @@ref:linux@@.
""": """
**Hint 1.** The place of an aggregate in a bridge, and what STP sees of it, are in section
@@ref:bridge@@; the options of the bond, in the example of section @@ref:linux@@.
""",
    """
**Indice 2.**

- Avant de rien changer, notez le port bloqué (`bridge link` sur les deux switchs) et le débit : la
  question suivante les demande.
- `eth1` et `eth2` quittent le pont et deviennent membres de `{bond}` ; c'est `{bond}`, et lui seul, qui
  devient port de `br0`. Pas d'adresse IP ici.
- `Device can not be enslaved while up` : chaque interface doit être arrêtée avant d'être ajoutée.
- `bridge link show dev {bond}` passe par `listening`, puis `learning`, puis `forwarding` au bout de
  trente secondes : d'ici là, `isl_pc1` et `isl_pc2` ne se joignent pas.
- Faites la même chose des deux côtés, puis vérifiez `ad_num_ports 2` avec `ip -d link show {bond}` sur
  chaque switch.
""": """
**Hint 2.**

- Before you change anything, note the blocked port (`bridge link` on the two switches) and the
  throughput: the next question asks for them.
- `eth1` and `eth2` leave the bridge and become members of `{bond}`; it is `{bond}`, and only it, that
  becomes a port of `br0`. No IP address here.
- `Device can not be enslaved while up`: each interface must be stopped before it is added.
- `bridge link show dev {bond}` goes through `listening`, then `learning`, then `forwarding` after 30 s:
  until then, `isl_pc1` and `isl_pc2` do not reach each other.
- Do the same on both sides, then check `ad_num_ports 2` with `ip -d link show {bond}` on each switch.
""",
    """
**Indice 3.** Sur `isl_sw1` **et** sur `isl_sw2` :

```
{cmds}
```

Attendez que `bridge link show dev {bond}` affiche `forwarding` sur les deux switchs (30 s) avant
d'évaluer.
""": """
**Hint 3.** On `isl_sw1` **and** on `isl_sw2`:

```
{cmds}
```

Wait until `bridge link show dev {bond}` displays `forwarding` on the two switches (30 s) before you
evaluate.
""",
    """
**Solution** sur `isl_sw1` **et** sur `isl_sw2` :
{cmds}
Avant : `{root}` est la racine (plus petite adresse MAC à priorité égale) ; `{other}` reçoit les
BPDU de la racine sur `eth1` et `eth2` à coût égal et garde le port relié au port de plus petit
identifiant de la racine (`eth1`, ajouté avant `eth2`) : **`{other}` `eth2`** est bloqué ; un seul
lien sert, quatre flux font ~19 Mbit/s. Après : STP ne voit qu'un port `{bond}` de chaque côté, rien
n'est bloqué, quatre flux font ~38 Mbit/s.
""": """
**Solution** on `isl_sw1` **and** on `isl_sw2`:
{cmds}
Before: `{root}` is the root (lowest MAC address at equal priority); `{other}` receives the root's
BPDUs on `eth1` and `eth2` at equal cost and keeps the port connected to the root's port with the
lowest identifier (`eth1`, added before `eth2`): **`{other}` `eth2`** is blocked; a single link is
used, four flows reach ~19 Mbit/s. After: STP sees only one port `{bond}` on each side, nothing is
blocked, four flows reach ~38 Mbit/s.
""",
    "STP et agrégat": "STP and aggregate",
    """- avec l'agrégat : @@{stp_view:>STP ne voit qu'un port (bond0) entre les deux switchs : rien n'est bloqué, les deux câbles servent>>>one_port|STP voit deux ports et en bloque toujours un>>>two_ports|il faut désactiver STP pour que l'agrégat fonctionne>>>stp_off}@@
- débit de quatre flux de `isl_pc1` vers `isl_pc2`, en Mbit/s, avant l'agrégat : @@{before:[0-9]+([.,][0-9]+)?}@@ ; après : @@{after:[0-9]+([.,][0-9]+)?}@@
""": """- with the aggregate: @@{stp_view:>STP sees only one port (bond0) between the two switches: nothing is blocked, both cables are used>>>one_port|STP sees two ports and still blocks one of them>>>two_ports|STP must be disabled for the aggregate to work>>>stp_off}@@
- throughput of four flows from `isl_pc1` to `isl_pc2`, in Mbit/s, before the aggregate: @@{before:[0-9]+([.,][0-9]+)?}@@; after: @@{after:[0-9]+([.,][0-9]+)?}@@
""",
    """
**Indice 1.** Quel lien STP bloque, et ce qu'il voit d'un agrégat, sont dans la section @@ref:bridge@@ ;
la répartition de quatre flux, à la fin de la section @@ref:hashing@@.
""": """
**Hint 1.** Which link STP blocks, and what it sees of an aggregate, are in section @@ref:bridge@@;
the distribution of four flows, at the end of section @@ref:hashing@@.
""",
    """
**Indice 2.**

- Un seul des quatre ports est bloqué : si `bridge link` ne montre que des ports `forwarding` sur un
  switch, regardez l'autre.
- Pour la deuxième réponse, comptez les ports de `br0` qui mènent à l'autre switch dans `bridge link`,
  avant puis après.
- Pour les débits, prenez la ligne `[SUM]` … `receiver`. Si l'agrégat est en place et que les quatre
  flux ne gagnent rien, recommencez : ils ont pu tomber sur le même câble. Vérifiez aussi
  `xmit_hash_policy` (`ip -d link show {bond}`) sur `isl_sw1`, qui répartit ce sens-là.
""": """
**Hint 2.**

- Only one of the four ports is blocked: if `bridge link` shows only `forwarding` ports on one switch,
  look at the other one.
- For the second answer, count the ports of `br0` that lead to the other switch in `bridge link`, before
  then after.
- For the throughputs, take the line `[SUM]` … `receiver`. If the aggregate is in place and the four
  flows gain nothing, try again: they may have fallen on the same cable. Also check `xmit_hash_policy`
  (`ip -d link show {bond}`) on `isl_sw1`, which distributes this direction.
""",
    """
**Indice 3.** Sur `isl_sw1` et `isl_sw2`, le port dont l'état n'est pas `forwarding` :

```
bridge link
```

Sur `isl_pc1`, avant puis après :

```
iperf3 -c isl_pc2 -P 4 | grep SUM | tail -n 1
```

Si l'agrégat est déjà fait, défaites-le un moment sur **les deux** switchs, attendez 30 s, mesurez, puis
refaites-le :

```
ip link del {bond}
for i in eth1 eth2; do ip link set $i up; ip link set $i master br0; done
```
""": """
**Hint 3.** On `isl_sw1` and `isl_sw2`, the port whose state is not `forwarding`:

```
bridge link
```

On `isl_pc1`, before then after:

```
iperf3 -c isl_pc2 -P 4 | grep SUM | tail -n 1
```

If the aggregate is already made, undo it for a moment on **both** switches, wait 30 s, measure, then
make it again:

```
ip link del {bond}
for i in eth1 eth2; do ip link set $i up; ip link set $i master br0; done
```
""",
    """
**Solution.** `{blocked}` ; STP ne voit qu'un port ; ~19 puis ~38 Mbit/s.
""": """
**Solution.** `{blocked}`; STP sees only one port; ~19 then ~38 Mbit/s.
""",
    "{m} : bond0 en 802.3ad avec eth1 et eth2": "{m}: bond0 in 802.3ad with eth1 and eth2",
    "{m} : les deux câbles agrégés avec l'autre switch": "{m}: both cables aggregated with the other switch",
    "bond0 port de br0 à la place de eth1 et eth2, en transmission, sur les deux switchs": "bond0 port of br0 instead of eth1 and eth2, forwarding, on both switches",
    "répartition selon les adresses et les ports sur les deux switchs": "spreading according to the addresses and the ports on both switches",
    "isl_pc1 et isl_pc2 se joignent à travers l'agrégat": "isl_pc1 and isl_pc2 reach each other through the aggregate",
    "64 flux UDP dans chaque sens : les deux câbles en transportent": "64 UDP flows in each direction: both cables carry some of them",
    "port bloqué par STP avant l'agrégat, vue de STP après": "port blocked by STP before the aggregate, STP's view after it",
    "débit de quatre flux avant et après l'agrégat": "throughput of four flows before and after the aggregate",
    "Partie 5 — dépannage (site fix)": "Part 5 — troubleshooting (site fix)",
    "Un agrégat qui ne marche pas": "An aggregate that does not work",
    """
`fix_srv` est relié au switch `fix_sw` par deux câbles (`eth0` et `eth1` des deux côtés) ; `fix_pc`
(`{pc}`) est derrière `fix_sw`. L'agrégat devait être un agrégat LACP de deux membres aux deux bouts
(**`{bond}`** sur `fix_srv`, avec l'adresse `{srv}`, **`{sw_bond}`** sur `fix_sw`, port de `br0`)...
mais `fix_srv` ne joint pas `fix_pc`. **Trois erreurs** de configuration se cachent sur les deux
machines : trouvez-les et corrigez-les (les autres réglages sont bons : `miimon 100`, `lacp_rate
fast`, `layer3+4`). Outils : `ip -d link`, `/proc/net/bonding/*`, `bridge link`, `lldpcli` (qui
tourne sur `fix_sw`), `ping`, `tcpdump`.

L'évaluation vérifie la configuration, l'agrégat aux deux bouts, et envoie 64 flux UDP de `fix_srv`
vers `fix_pc` : ils doivent tous arriver, répartis sur les deux câbles.
""": """
`fix_srv` is connected to the switch `fix_sw` by two cables (`eth0` and `eth1` on both sides);
`fix_pc` (`{pc}`) is behind `fix_sw`. The aggregate was meant to be an LACP aggregate of two
members at both ends (**`{bond}`** on `fix_srv`, with the address `{srv}`, **`{sw_bond}`** on
`fix_sw`, port of `br0`)... but `fix_srv` does not reach `fix_pc`. **Three configuration errors**
are hidden on the two machines: find them and fix them (the other settings are right: `miimon
100`, `lacp_rate fast`, `layer3+4`). Tools: `ip -d link`, `/proc/net/bonding/*`, `bridge link`,
`lldpcli` (which runs on `fix_sw`), `ping`, `tcpdump`.

The evaluation checks the configuration, the aggregate at both ends, and sends 64 UDP flows from
`fix_srv` to `fix_pc`: they must all arrive, spread over both cables.
""",
    """
**Indice 1.** Les commandes qui montrent les options d'un bond et l'état de ses membres sont dans la
section @@ref:linux@@ ; ce qui fait entrer un membre dans un agrégateur, et ce qui donne sa porteuse au
bond, dans la section @@ref:lacp@@ ; les modes, dans la section @@ref:modes@@.
""": """
**Hint 1.** The commands that show the options of a bond and the state of its members are in section
@@ref:linux@@; what brings a member into an aggregator, and what gives the bond its carrier, in section
@@ref:lacp@@; the modes, in section @@ref:modes@@.
""",
    """
**Indice 2.**

- Mettez côte à côte `ip -d link show {bond}` sur `fix_srv` et `ip -d link show {sw_bond}` sur `fix_sw`,
  et comparez-les option par option à un agrégat LACP de deux membres. L'énoncé dit quels réglages sont
  bons : inutile de les soupçonner.
- Comptez les membres aux deux bouts : `ip -br link` marque `SLAVE` ceux qui sont dans un bond.
- Une erreur en cache une autre, et un `ping` qui répond ne prouve pas que les deux câbles servent.
  Jugez chaque correction sur `ip -d link show {sw_bond}` : la porteuse, `ad_num_ports`,
  `ad_partner_mac`.
- `unable to set option because the bond device has slaves` : cette option ne se change pas à chaud, il
  faut supprimer le bond et le recréer, avec ses membres **et son adresse**.
""": """
**Hint 2.**

- Put side by side `ip -d link show {bond}` on `fix_srv` and `ip -d link show {sw_bond}` on `fix_sw`,
  and compare them option by option with an LACP aggregate of two members. The task says which settings
  are right: no need to suspect them.
- Count the members at both ends: `ip -br link` marks as `SLAVE` those that are in a bond.
- One error hides another, and a `ping` that gets answers does not prove that the two cables are used.
  Judge each correction by `ip -d link show {sw_bond}`: the carrier, `ad_num_ports`, `ad_partner_mac`.
- `unable to set option because the bond device has slaves`: this option cannot be changed on a live
  bond, you must delete the bond and create it again, with its members **and its address**.
""",
    """
**Indice 3.** Sur `fix_srv` :

```
{srv_cmds}
```

Sur `fix_sw` :

```
{sw_cmds}
```

Quelques secondes plus tard, `ping fix_pc` doit répondre depuis `fix_srv`.
""": """
**Hint 3.** On `fix_srv`:

```
{srv_cmds}
```

On `fix_sw`:

```
{sw_cmds}
```

A few seconds later, `ping fix_pc` must get answers from `fix_srv`.
""",
    """
**Solution.** Sur `fix_srv` (le mode ne change qu'en recréant le bond) :
{srv_cmds}
Sur `fix_sw` :
{sw_cmds}
Les symptômes, dans l'ordre où on les rencontre : `po1` sans porteuse (`NO-CARRIER`, port `disabled`
dans `bridge link`) car `min_links 3` avec au plus deux membres : coupure totale ; puis un
partenaire `00:00:00:00:00:00` dans `ip -d link show po1` (le serveur en `balance-xor` n'envoie pas
de LACPDU) : chaque membre de `po1` est seul dans son agrégateur, les trames reçues hors de
l'agrégateur actif sont jetées, une partie des flux (voire tout, ARP compris) disparaît ; enfin un
agrégateur d'un seul port car `eth1` de `fix_sw` n'est pas membre de `po1`.
""": """
**Solution.** On `fix_srv` (the mode only changes by recreating the bond):
{srv_cmds}
On `fix_sw`:
{sw_cmds}
The symptoms, in the order in which they show up: `po1` without a carrier (`NO-CARRIER`, port
`disabled` in `bridge link`) because of `min_links 3` with at most two members: total outage; then
a partner `00:00:00:00:00:00` in `ip -d link show po1` (the server in `balance-xor` sends no
LACPDU): each member of `po1` is alone in its aggregator, the frames received outside the active
aggregator are dropped, part of the flows (or even everything, ARP included) vanishes; finally an
aggregator of a single port because `eth1` of `fix_sw` is not a member of `po1`.
""",
    ">min_links trop élevé sur po1 de fix_sw>>>min_links|fix_srv en balance-xor (agrégat statique) au lieu de 802.3ad>>>static|eth1 de fix_sw n'est pas membre de po1>>>member|lacp_rate différent aux deux bouts>>>rate": ">min_links too high on po1 of fix_sw>>>min_links|fix_srv in balance-xor (static aggregate) instead of 802.3ad>>>static|eth1 of fix_sw is not a member of po1>>>member|lacp_rate differs at the two ends>>>rate",
    "Diagnostic": "Diagnosis",
    """Associez chaque symptôme à sa cause :

""": """Match each symptom with its cause:

""",
    "- `po1` de `fix_sw` n'a pas de porteuse (`NO-CARRIER`) : @@{outage:": "- `po1` of `fix_sw` has no carrier (`NO-CARRIER`): @@{outage:",
    "- `ip -d link show po1` montre un partenaire `00:00:00:00:00:00` : @@{no_partner:": "- `ip -d link show po1` shows a partner `00:00:00:00:00:00`: @@{no_partner:",
    "- les deux bouts parlent LACP, mais l'agrégateur de `fix_sw` n'a qu'un port : @@{one_port:": "- both ends speak LACP, but the aggregator of `fix_sw` has only one port: @@{one_port:",
    """
**Indice 1.** La fin de la section @@ref:lacp@@ dit ce que devient un membre qui ne reçoit pas de
LACPDU, et ce qui décide de la porteuse d'un bond ; la section @@ref:modes@@ dit quels modes parlent
LACP.
""": """
**Hint 1.** The end of section @@ref:lacp@@ says what becomes of a member that receives no LACPDU, and
what decides of the carrier of a bond; section @@ref:modes@@ says which modes speak LACP.
""",
    """
**Indice 2.**

- Corrigez **une** erreur à la fois, attendez quelques secondes, et relisez `ip -d link show {sw_bond}`
  sur `fix_sw` : ce qui vient de changer avait pour cause ce que vous venez de corriger.
- Pour chaque symptôme, demandez-vous ce que `fix_sw` décide seul, et ce qu'il apprend de l'autre bout.
- Quatre causes pour trois symptômes : relisez les réglages que l'énoncé de la question précédente donne
  pour bons.
""": """
**Hint 2.**

- Correct **one** error at a time, wait a few seconds, and read `ip -d link show {sw_bond}` again on
  `fix_sw`: what has just changed was caused by what you have just corrected.
- For each symptom, ask yourself what `fix_sw` decides alone, and what it learns from the other end.
- Four causes for three symptoms: read again the settings that the task of the previous question gives
  as right.
""",
    """
**Indice 3.** Sur `fix_sw`, avant la première correction puis après chacune, les trois symptômes en deux
commandes :

```
ip -br link show {sw_bond}
ip -d link show {sw_bond} | grep -oE 'min_links [0-9]+|ad_num_ports [0-9]+|ad_partner_mac [0-9a-f:]+'
```

`NO-CARRIER` est sur la ligne de la première, le partenaire et le nombre de ports de l'agrégateur sont
dans la seconde.
""": """
**Hint 3.** On `fix_sw`, before the first correction then after each one, the three symptoms in two
commands:

```
ip -br link show {sw_bond}
ip -d link show {sw_bond} | grep -oE 'min_links [0-9]+|ad_num_ports [0-9]+|ad_partner_mac [0-9a-f:]+'
```

`NO-CARRIER` is on the line of the first one, the partner and the number of ports of the aggregator are
in the second one.
""",
    """
**Solution.** `min_links` ; `fix_srv` en `balance-xor` ; `eth1` hors de `po1`.
""": """
**Solution.** `min_links`; `fix_srv` in `balance-xor`; `eth1` outside `po1`.
""",
    "fix_srv : bond0 en 802.3ad avec eth0 et eth1": "fix_srv: bond0 in 802.3ad with eth0 and eth1",
    "fix_sw : eth1 membre de po1": "fix_sw: eth1 member of po1",
    "fix_sw : min_links de po1 compatible avec deux membres": "fix_sw: min_links of po1 compatible with two members",
    "agrégat de deux membres aux deux bouts, po1 avec porteuse": "aggregate of two members at both ends, po1 with a carrier",
    "fix_srv joint fix_pc": "fix_srv reaches fix_pc",
    "64 flux UDP : tous arrivent à fix_pc, répartis sur les deux câbles": "64 UDP flows: all of them reach fix_pc, spread over both cables",
    "diagnostic : symptômes et causes": "diagnosis: symptoms and causes",
    "Bonus — le VLAN annoncé par LLDP (site lldp)": "Bonus — the VLAN announced by LLDP (site lldp)",
    "Le VLAN d'administration": "The management VLAN",
    """
L'administration du switch de cœur relié à `eth0` de `lldp_srv` se fait dans un VLAN étiqueté,
transporté par ce câble, que le switch **annonce par LLDP** (`lldpcli show neighbors details`,
ligne `VLAN`). Le réseau d'administration est `{net}` ; votre adresse y est `{srv}`.

Créez sur `lldp_srv` la sous-interface VLAN correspondante (`eth0.<numéro>`) avec cette adresse, et
vérifiez que vous joignez l'adresse d'administration du switch (relevée en partie 1).

L'évaluation vérifie la sous-interface et lance un `ping` vers le switch.
""": """
The core switch connected to `eth0` of `lldp_srv` is managed in a tagged VLAN, carried by this
cable, which the switch **announces by LLDP** (`lldpcli show neighbors details`, line `VLAN`). The
management network is `{net}`; your address in it is `{srv}`.

Create on `lldp_srv` the matching VLAN sub-interface (`eth0.<number>`) with this address, and
check that you reach the management address of the switch (noted in part 1).

The evaluation checks the sub-interface and runs a `ping` to the switch.
""",
    """
**Indice 1.** L'annonce des VLAN fait partie des TLV d'organisation de la section @@ref:lldp@@ ; la
création d'une sous-interface VLAN est la dernière ligne de l'aide-mémoire (section @@ref:cheatsheet@@).
""": """
**Hint 1.** The announcement of the VLANs is one of the organisation TLVs of section @@ref:lldp@@; the
creation of a VLAN sub-interface is the last line of the cheat sheet (section @@ref:cheatsheet@@).
""",
    """
**Indice 2.**

- La ligne `VLAN` n'apparaît qu'avec le mot `details` : `lldpcli show neighbors` seul ne la montre pas.
- Prenez le voisin de `eth0` : chaque câble a le sien. `unable to connect to socket` : `lldpd` ne tourne
  pas, voyez la partie 1. Le VLAN se lit aussi dans une capture (`vlan id` d'une LLDPDU du switch).
- L'adresse se met sur la sous-interface, pas sur `eth0` ; `ping: connect: Network is unreachable` veut
  dire que la sous-interface n'est pas en marche, ou n'a pas d'adresse.
""": """
**Hint 2.**

- The `VLAN` line appears only with the word `details`: `lldpcli show neighbors` alone does not show it.
- Take the neighbour of `eth0`: each cable has its own. `unable to connect to socket`: `lldpd` is not
  running, see part 1. The VLAN can also be read in a capture (`vlan id` of an LLDPDU of the switch).
- The address goes on the sub-interface, not on `eth0`; `ping: connect: Network is unreachable` means
  that the sub-interface is not up, or has no address.
""",
    """
**Indice 3.** Sur `lldp_srv`, lisez le numéro qui suit `VLAN:` :

```
lldpcli show neighbors details ports eth0
```

puis, ce numéro à la place de `N` :

```
V=N
ip link add link eth0 name eth0.$V type vlan id $V
ip address add {srv} dev eth0.$V
ip link set eth0.$V up
```
""": """
**Hint 3.** On `lldp_srv`, read the number that follows `VLAN:`:

```
lldpcli show neighbors details ports eth0
```

then, with this number in place of `N`:

```
V=N
ip link add link eth0 name eth0.$V type vlan id $V
ip address add {srv} dev eth0.$V
ip link set eth0.$V up
```
""",
    """
**Solution.** Le switch annonce `VLAN: {vlan}` ; sur `lldp_srv` :
{cmds}
puis `ping {mgmt}`.
""": """
**Solution.** The switch announces `VLAN: {vlan}`; on `lldp_srv`:
{cmds}
then `ping {mgmt}`.
""",
    "sous-interface du VLAN d'administration sur eth0": "sub-interface of the management VLAN on eth0",
    "lldp_srv joint l'adresse d'administration du switch": "lldp_srv reaches the management address of the switch",
}}
