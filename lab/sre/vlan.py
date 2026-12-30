"""VLAN lab (TP7 VLAN of the R306 course, converted from the Marionnet handout): 802.1Q
sub-interfaces, Linux bridges extending a VLAN to untagged ports, a router on a stick between
the two VLANs, source NAT, a new machine plugged on a free port of the managed switch, a single
VLAN-aware bridge configured with ``bridge vlan`` on a third bridge machine, a brouter
(the nftables bridge family diverting some frames to the IP stack) and its effect on the TTL.

Topology (the figure of the handout)::

                     ext2                                                  m1
                      |                                                     | eth1
     [internet] -- switch ext -- eth0 router2 eth1 ---+            eth0     |   eth2
                      |                               |        +--------- b1 ------- m2
                     ext1        eth0 router eth1 -- switch trunk
                                                               | eth0
                                          m3 -- switch odd -- b2 -- switch even -- m4
                                                  |        eth1  eth2      |
                                                 m5                        m6

                                          m7 -- eth1 b3 eth2 -- m8        (b3 eth0 and m9 eth0
                                                   | eth0                  are on switch trunk)

`trunk` is a managed switch: the ports of `b1`, `b2`, `b3`, `router` and `router2` are trunks
carrying VLAN 111 (odd machines) and VLAN 222 (even machines) tagged, the untagged frames stay in
the default VLAN of the switch (the `trunk` network); `m9` is plugged on a free port in the default
VLAN.  The odd machines m1, m3, m5 share the `odd` network, the even ones m2, m4, m6 the `even`
network; the bridges `brodd` / `breven` of b1 and b2 (`brimpair` / `brpair` of the handout)
extend the two VLANs to them, one sub-interface and one bridge per VLAN.  `b3` does the same for m7
and m8 the other way: one bridge `br0` with ``vlan_filtering 1``, the VLANs of its ports set with
``bridge vlan`` (questions 8 and 9).  Each method is asked, and graded, on its own machines: a
bridge of b1 / b2 with ``vlan_filtering`` or a VLAN sub-interface on eth0 of b3 loses the points.
Every machine runs an HTTP echo server on ports 80 and 8080
(`lib/server_echo.py`: the page shows the client address the server sees and the TTL of its SYN),
which the students and the grader use to tell which router a request went through.

Every project starts with the networks of the handout, without a form (``Flavor()``, the preset
``fixed``); the preset ``random`` draws private networks instead, and the form that offers the choice is
kept (``flavor_form_at_startup``).  The host parts are those of the handout in both cases, and the TTL of
question 11 is drawn in both.  The ``final`` state applies the reference solution.  Every question
ends with its solution in an instructor-only block.  Texts are French (``tr()``) with their English in
``_TRANSLATIONS``, identifiers English.

The brouter uses nftables: a *bridge* family rule in the prerouting hook rewriting the
destination MAC to the bridge's own one and the packet type to ``host``, so that the bridge
delivers the frame to its IP stack where it is routed (what ``ebtables -j redirect`` did).
Verified live on 2026-10-09 on the Debian 12 image (ebtables 1.8.9, the nft flavour, without the
``broute`` table; nftables 1.0.6, without ``meta broute``) and on 2026-11-19 on the Debian 13 one
(Linux 6.12; ebtables 1.8.11 has a ``broute`` table but refuses the ``redirect`` target, and the
``meta broute set 1`` of nftables 1.1.3 hands the frame to the stack on the port, not on the
bridge: with it in place of the rule above the reference solution loses points).
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List

from SRE.lib_sre import Data0, Flavor0, Grade0, NetScheme0, hint, instructor, make_tr, no_tr, sre_state, info_subtitle, info_toc
from firewall import get_ruleset
from ips import random_ipv4networks
from net_config import get_ip_forward, get_routes, set_ip_forward
from state_helpers import create_hosts_file
from switch import get_switch_ports
from server_echo_helpers import get_http_echo, install_echo_server
from bridging import (
    addresses_of, bridge_ports, broute_rules_for, get_bridge_vlans, get_ip_addresses_json, get_ip_links,
    get_mangle_rules, get_sysctl_int, interface_of_address, is_access_port, is_tagged_port, link_address, link_up,
    parse_broute_rules, ttl_rules, vlan_filtering, vlan_links,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("VLAN : 802.1Q, routeur « on a stick », ponts et brouter",
           en="VLANs: 802.1Q, router on a stick, bridges and brouter")
lab_version = "1.1"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
export_kathara_project = True
# An evaluation runs about twenty pings and HTTP requests from the students' machines.
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# No form: every project has the networks of the handout (the default Flavor).  True asks the form of Flavor again.
flavor_form_at_startup = False

VLAN_ODD = 111
VLAN_EVEN = 222
HTTP_PORTS = (80, 8080)
DOMAIN = "lab"
DEFAULT_TTL = 64
TTL_M5 = 90          # question 11c: the default TTL set on m5, in the data of a project made before it was drawn
TTL_M5_RANGE = range(70, 100)    # the drawn values: away from 64 and from the values of the course
ROUTERS_M3 = ['b2', 'router2']   # question 11a: what routes the packets of m3 once b2 is a brouter
PING_FRAME = 98      # question 2: a frame of `ping` (14 of Ethernet, 20 of IP, 8 of ICMP, 56 of data)
TAG_SIZE = 4         # the 802.1Q tag
B3_BRIDGE = "br0"    # questions 8 and 9: the VLAN-aware bridge of b3
BROUTER_TABLE = "brouter"
BROUTER_CHAIN = "prerouting"

#: the networks of the handout (flavor "fixed", the default); the host parts below are used in both flavors
FIXED_NETWORKS = {'odd': IPv4Network("192.168.11.0/24"), 'even': IPv4Network("192.168.22.0/24"),
                  'trunk': IPv4Network("10.10.10.0/24"), 'ext': IPv4Network("172.17.1.0/24")}
HOST_PARTS = {'m1': 1, 'm2': 2, 'm3': 3, 'm4': 4, 'm5': 5, 'm6': 6, 'm7': 7, 'm8': 8, 'm9': 9,
              'b1': 101, 'b2': 102, 'b3': 103,
              'router': 254, 'router2': 200, 'ext1': 51, 'ext2': 52}
#: (machine, network) pairs that get an address: ips.<m> for a machine with one address,
#: ips.<m>_<net> otherwise (b1_odd / b2_odd are the addresses of the bridges brodd, question 2/4;
#: b3_trunk / b3_odd those of br0 and br0.111, question 9)
ADDRESSED = [('m1', 'odd'), ('m2', 'even'), ('m3', 'odd'), ('m4', 'even'), ('m5', 'odd'), ('m6', 'even'),
             ('m7', 'odd'), ('m8', 'even'), ('m9', 'odd'), ('ext1', 'ext'), ('ext2', 'ext'),
             ('b1', 'trunk'), ('b1', 'odd'), ('b2', 'trunk'), ('b2', 'odd'), ('b3', 'trunk'), ('b3', 'odd'),
             ('router', 'ext'), ('router', 'trunk'), ('router', 'odd'), ('router', 'even'),
             ('router2', 'ext'), ('router2', 'trunk'), ('router2', 'odd'), ('router2', 'even')]
SINGLE_HOMED = ('m1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7', 'm8', 'm9', 'ext1', 'ext2')
# configured by initial with their gateway (m9 is left to the students)
ODD_MACHINES = ('m1', 'm3', 'm5', 'm7')
EVEN_MACHINES = ('m2', 'm4', 'm6', 'm8')

_TOPOLOGY = {
    'ext': {'router': 0, 'router2': 0, 'ext1': 0, 'ext2': 0},
    'trunk': {'router': 1, 'router2': 1, 'b1': 0, 'b2': 0, 'b3': 0, 'm9': 0},
    # b1 is cabled directly to m1 and m2
    'link1': {'b1': 1, 'm1': 0},
    'link2': {'b1': 2, 'm2': 0},
    # b2 reaches m3 / m5 and m4 / m6 through two switches
    'odd': {'b2': 1, 'm3': 0, 'm5': 0},
    'even': {'b2': 2, 'm4': 0, 'm6': 0},
    # b3 is cabled directly to m7 and m8
    'link3': {'b3': 1, 'm7': 0},
    'link4': {'b3': 2, 'm8': 0},
}


# ---------------------------------------------------------------------------
# Flavor: the addressing, the one of the handout unless "random" is asked
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Flavor(Flavor0):
    ip_choice: str = "fixed"

    form_size = (760, 320)
    flavor_form = (
        no_tr("# ") + title + no_tr("\n\n")
        + tr("**Adresses IP des réseaux :**\n", en="**IP addresses of the networks:**\n")
        + tr("@@{ip_choice:>Aléatoires, propres à cette instance>>>random|"
             "Celles du sujet : 192.168.11.0/24, 192.168.22.0/24, 10.10.10.0/24, 172.17.1.0/24>>>fixed}@@\n\n",
             en="@@{ip_choice:>Random, specific to this instance>>>random|"
                "Those of the handout: 192.168.11.0/24, 192.168.22.0/24, 10.10.10.0/24, 172.17.1.0/24>>>fixed}@@\n\n")
        + tr("Les numéros de machine sont les mêmes dans les deux cas (`m3` = `.3`, `b1` = `.101`, `router` = `.254`...).\n\n",
             en="The machine numbers are the same in both cases (`m3` = `.3`, `b1` = `.101`, `router` = `.254`...).\n\n")
        # the label of the submit button alone in tr(): the translation checks read a `:Label`
        # spec as a text field whose regex must not change
        + no_tr("@@{name::") + tr("Démarrer le projet", en="Start the project") + no_tr("}@@")
    )


Flavor.random = Flavor(ip_choice="random")
Flavor.fixed = Flavor(ip_choice="fixed")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


def _ips_key(machine: str, net: str) -> str:
    return machine if machine in SINGLE_HOMED else f"{machine}_{net}"


@dataclass(slots=True)
class Data(Data0):
    ttl_m5: int = TTL_M5

    @classmethod
    def generate(cls, flavor: Flavor = None):
        if flavor is None:
            flavor = Flavor()
        data = cls(ttl_m5=random.choice(TTL_M5_RANGE))
        if flavor.ip_choice == "fixed":
            nets = dict(FIXED_NETWORKS)
        else:
            ext, trunk, odd, even = random_ipv4networks(
                masks=[24, 24, 24, 24], from_private_network=True,
                exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
            nets = {'odd': odd, 'even': even, 'trunk': trunk, 'ext': ext}
        for name, net in nets.items():
            setattr(data.nets, name, net)
        for machine, net in ADDRESSED:
            setattr(data.ips, _ips_key(machine, net),
                    IPv4Interface(f"{nets[net].network_address + HOST_PARTS[machine]}/{nets[net].prefixlen}"))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        'router': {'color': 'lightgreen'},
        'router2': {'color': 'lightgreen'},
        'b1': {'color': 'lightyellow'},
        'b2': {'color': 'lightyellow'},
        # the VLAN-aware bridge of questions 8 and 9: nothing configured
        'b3': {'color': 'khaki'},
        'm1': {}, 'm2': {}, 'm3': {}, 'm4': {}, 'm5': {}, 'm6': {}, 'm7': {}, 'm8': {},
        # the "new machine" of question 7: unconfigured, on a free port of the trunk switch
        'm9': {'color': 'lightcyan'},
        'ext1': {'color': 'lightgrey'},
        'ext2': {'color': 'lightgrey'},
    }
    _network_specs = {
        'ext': {'mode': 'switch', 'color': 'lightgrey'},
        # the managed switch: trunk ports for the three bridges and the two routers (VLAN 111 and
        # 222 tagged, the untagged frames in the default VLAN); m9 has no entry: default VLAN
        'trunk': {'mode': 'managed', 'color': 'lightyellow',
                  'vlans': {m: [VLAN_ODD, VLAN_EVEN] for m in ('b1', 'b2', 'b3', 'router', 'router2')}},
        'odd': {'mode': 'switch', 'color': 'mistyrose'},
        'even': {'mode': 'switch', 'color': 'lightcyan'},
        'link1': {'mode': 'cable'},
        'link2': {'mode': 'cable'},
        'link3': {'mode': 'cable'},
        'link4': {'mode': 'cable'},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Rappels : hub, switch, domaine de diffusion"), tag="recap")
            + tr("""

Un **hub** répète chaque trame sur tous ses ports : toutes les machines voient tout le trafic.
Un **switch** (commutateur) apprend, pour chaque port, les adresses MAC des machines qui y sont
branchées (sa *table MAC*, ou table de commutation) et ne transmet une trame que sur le port de
son destinataire ; les trames de diffusion (*broadcast*, `ff:ff:ff:ff:ff:ff`, par exemple les
requêtes ARP) et celles dont le destinataire est inconnu sont envoyées sur tous les ports. Toutes
les machines reliées par des hubs et des switchs forment un seul **domaine de diffusion** : un
réseau IP (un préfixe, `10.0.30.0/24`) occupe normalement un domaine de diffusion. Pour
séparer deux réseaux IP, il faut soit deux switchs physiques, soit... des VLAN.
""")
            + info_subtitle(tr("Les VLAN et l'étiquetage 802.1Q"), tag="vlans")
            + tr("""

Un **VLAN** (*Virtual LAN*) découpe un switch physique en plusieurs switchs logiques : chaque
port appartient à un VLAN et une trame n'est jamais transmise d'un VLAN à un autre. Deux
machines dans des VLAN différents ne se voient pas, même branchées côte à côte ; pour qu'elles
communiquent il faut un **routeur** (niveau 3), exactement comme entre deux réseaux physiques.
Les VLAN servent à séparer des populations (étudiants / administration / téléphonie), à limiter
les domaines de diffusion, et à déplacer une machine de réseau sans toucher au câblage.

Pour que deux switchs partagent les mêmes VLAN sur un seul câble, chaque trame qui transite sur
ce câble porte une **étiquette** (*tag*) disant à quel VLAN elle appartient : c'est la norme
**IEEE 802.1Q**. L'étiquette fait **4 octets** et s'insère dans l'en-tête Ethernet, entre
l'adresse MAC source et le champ *type* :

| champ | taille | contenu |
|-------|--------|---------|
| TPID (*Tag Protocol Identifier*) | 16 bits | `0x8100` : « cette trame porte une étiquette » (le vrai type suit) |
| PCP (*Priority Code Point*) | 3 bits | priorité 802.1p (0 à 7) |
| DEI (*Drop Eligible Indicator*) | 1 bit | trame jetable en cas de congestion |
| VID (*VLAN Identifier*) | 12 bits | numéro du VLAN, 1 à 4094 (0 = pas de VLAN, étiquette de priorité seule ; 4095 réservé) |

Une trame Ethernet étiquetée peut donc faire 1522 octets au lieu de 1518. Un port de switch est :

- un **port d'accès** (*access*, *untagged*) : la machine branchée ignore les VLAN, elle émet et
  reçoit des trames normales ; le switch affecte ses trames au VLAN du port et retire
  l'étiquette avant de lui livrer une trame ;
- un **port trunk** (*tagged*) : les trames y circulent **avec** leur étiquette, pour un ou
  plusieurs VLAN ; c'est le cas entre deux switchs, ou vers un routeur ou un serveur qui
  gère lui-même les VLAN. Les trames sans étiquette arrivant sur un trunk sont placées dans
  le **VLAN natif** du port (sur le switch de ce TP : le VLAN 0, VLAN par défaut).

Un switch **administrable** (*managed*) est un switch que l'on configure (ports, VLAN, table
MAC...) par une console ; un switch non administrable n'a qu'un seul VLAN.
""")
            + info_subtitle(tr("Les VLAN sous Linux : sous-interfaces"), tag="subinterfaces")
            + tr("""

Linux sait étiqueter et désétiqueter lui-même (module `8021q`) : une **sous-interface** VLAN
est une interface virtuelle au-dessus d'une interface physique, qui émet des trames étiquetées
d'un VLAN donné et ne reçoit que celles de ce VLAN, désétiquetées. Elle se configure comme une
interface ordinaire (adresse IP, routes, pont...). La commande qui la crée, en général :

```
ip link add link <interface physique> name <nom> type vlan id <numéro du VLAN>
```

et un exemple, pour le VLAN 30 :

```
ip link add link eth0 name eth0.30 type vlan id 30   # crée eth0.30 (VLAN 30 sur eth0)
ip link set eth0.30 up
ip address add 10.0.30.2/24 dev eth0.30
ip -d link show eth0.30                              # vlan protocol 802.1Q id 30
ip link del eth0.30                                  # supprime la sous-interface
```

Le nom `eth0.30` n'est qu'une convention (c'est l'option `id` qui compte). L'interface
physique `eth0` reste utilisable pour le trafic **non étiqueté** (VLAN natif du port en face).

On observe l'étiquette avec `tcpdump -e` (`-e` affiche l'en-tête Ethernet) : sur `eth0`,
`tcpdump -e -n -i eth0` montre les trames avec `ethertype 802.1Q (0x8100), length ...: vlan 30, p 0,
ethertype IPv4` ; sur `eth0.30`, les mêmes trames apparaissent sans étiquette. Le premier `length`
de la ligne est la longueur de la **trame**, en-tête Ethernet compris ; celui de la fin de la ligne
est la longueur du message transporté. Dans Wireshark, filtre `vlan` et champ *802.1Q Virtual LAN*.

**Configuration persistante.** Dans `/etc/network/interfaces`, une interface dont le nom a cette
forme (`iface eth0.30 inet static`) suffit : `ifup` crée la sous-interface du VLAN 30 sur `eth0`, sans
paquet supplémentaire.
""")
            + info_subtitle(tr("Les ponts (*bridges*) Linux"), tag="bridges")
            + tr("""

Un **pont** Linux est un switch logiciel : une interface virtuelle `brX` à laquelle on rattache
des **ports** (des interfaces physiques ou virtuelles). Les trames reçues sur un port sont
commutées vers les autres selon la table MAC du pont, apprise comme sur un switch (`bridge fdb
show`). Les ports n'ont **pas** d'adresse IP : c'est le pont lui-même qui en porte une, si la
machine doit être joignable (le pont joue alors le rôle du switch *et* d'une machine branchée
dessus). Deux commandes suffisent, en général :

```
ip link add <pont> type bridge           # crée un pont
ip link set <interface> master <pont>    # fait d'une interface un port de ce pont
```

Un exemple, le pont `br30` pour le VLAN 30 :

```
ip link add br30 type bridge             # crée le pont
ip link set eth1 master br30             # eth1 devient un port du pont
ip link set eth0.30 master br30          # la sous-interface VLAN aussi
ip link set br30 up                      # (et les ports doivent être up)
bridge link                              # ports de chaque pont, état
bridge fdb show br br30                  # table MAC du pont
ip link set eth1 nomaster                # retire un port
ip link del br30
```

(`brctl addbr`, `brctl addif`, `brctl show` du paquet `bridge-utils` font la même chose.)

Ponter une **sous-interface VLAN** avec une interface physique **prolonge le VLAN** : les trames
qui entrent sans étiquette par `eth1` ressortent étiquetées 30 par `eth0`, et inversement. La
machine Linux devient ainsi un port d'accès du VLAN 30 pour ce qui est branché sur `eth1` : un
switch d'accès à deux ports, réalisé en logiciel. Si la machine Linux doit elle-même avoir une
adresse dans ce VLAN, l'adresse va sur le **pont** (pas sur `eth0.30`, devenue un simple port).
La configuration persistante (`/etc/network/interfaces`, `bridge_ports eth1 eth0.30`) est
du ressort du paquet `bridge-utils`.
""")
            + info_subtitle(tr("Un seul pont pour plusieurs VLAN (*bridge vlan*)"), tag="vlan-aware-bridge")
            + tr("""

Avec la méthode précédente, chaque VLAN demande une sous-interface **et** un pont : dix VLAN, dix
ponts. Un pont Linux sait aussi gérer les VLAN lui-même, comme un switch administrable : un **seul**
pont, dont chaque port a sa liste de VLAN. Cette fonction (*VLAN filtering*) est désactivée par
défaut ; elle s'active sur le pont, puis la commande `bridge vlan` règle les ports :

```
ip link add br0 type bridge vlan_filtering 1    # un pont qui tient compte des VLAN
ip link set eth0 master br0                     # ses ports : les interfaces physiques
ip link set eth1 master br0
ip link set br0 up
bridge vlan add dev eth0 vid 30                 # eth0 transporte le VLAN 30 étiqueté (trunk)
bridge vlan add dev eth1 vid 30 pvid untagged   # eth1 : port d'accès du VLAN 30
bridge vlan del dev eth1 vid 1                  # et du VLAN 30 seulement
bridge vlan show                                # les VLAN de chaque port
bridge fdb show br br0                          # table MAC : chaque adresse avec son VLAN
```

Deux mots décrivent ce que fait un port des trames **sans étiquette** :

- `pvid` (*Port VLAN ID*) : une trame reçue sans étiquette entre dans ce VLAN (un seul par port) ;
- `untagged` : les trames de ce VLAN sortent du port sans étiquette.

Un port d'accès a les deux, un VLAN transporté par un trunk n'a ni l'un ni l'autre. Au départ, tous
les ports sont dans le VLAN 1 avec les deux (`1 PVID Egress Untagged`) : c'est le VLAN par défaut du
pont, où restent les trames sans étiquette d'un trunk. Un port d'accès doit le quitter, sinon les
diffusions du VLAN 1 sortent encore par ce port.

| | sous-interfaces et ponts | `bridge vlan` |
|--------|----------|----------|
| nombre de ponts | un par VLAN | un seul |
| ports du pont | `eth0.30` et `eth1` | `eth0` et `eth1` |
| qui met et retire l'étiquette | la sous-interface `eth0.30` | le pont, port par port |
| un VLAN de plus | une sous-interface et un pont | une ligne par port concerné |

Ce sont les réglages de la console d'un switch administrable (section @@ref:switch@@) : `bridge vlan
add dev eth1 vid 30 pvid untagged` fait ce que fait `port/setvlan <port> 30`, et `bridge vlan add dev
eth0 vid 30` ce que fait `vlan/addport 30 <port>`.

**Ne mélangez pas les deux méthodes** sur une même interface : une sous-interface `eth0.30` prend les
trames du VLAN 30 avant le pont dont `eth0` est un port, même si elle est inactive (`DOWN`).

**L'adresse de la machine.** La machine est elle-même reliée à son pont par l'interface `br0`, qui a sa
propre ligne dans `bridge vlan show` et commence aussi dans le VLAN 1. Une adresse posée sur `br0` est
donc dans le VLAN des trames sans étiquette (et `eth0`, devenue un port, n'en porte plus). Pour une
adresse dans le VLAN 30, il faut y faire entrer `br0` (mot-clé `self`), puis lire ces trames par une
sous-interface **du pont** :

```
ip address add 10.0.1.1/24 dev br0              # dans le VLAN 1 : trames sans étiquette
bridge vlan add dev br0 vid 30 self             # la machine entre aussi dans le VLAN 30
ip link add link br0 name br0.30 type vlan id 30
ip address add 10.0.30.1/24 dev br0.30
ip link set br0.30 up
```
""")
            + info_subtitle(tr("Routage entre VLAN : le routeur « on a stick »"), tag="router-on-a-stick")
            + tr("""

Deux VLAN sont deux réseaux IP : pour qu'ils communiquent, un routeur doit avoir une interface
(une adresse) dans chacun. Plutôt qu'un câble par VLAN, un seul port **trunk** suffit : le
routeur crée une sous-interface par VLAN (`eth0.30`, `eth0.40`), chacune avec l'adresse qui
sert de **passerelle par défaut** aux machines du VLAN. C'est le routeur *on a stick*
(« sur un bâton ») : tout le trafic inter-VLAN entre et ressort par le même câble. Un exemple,
un routeur entre les VLAN 30 et 40 dont `eth0` est branchée sur un port trunk :

```
ip link add link eth0 name eth0.30 type vlan id 30
ip address add 10.0.30.1/24 dev eth0.30  # la passerelle des machines du VLAN 30
ip link set eth0.30 up
ip link add link eth0 name eth0.40 type vlan id 40
ip address add 10.0.40.1/24 dev eth0.40  # celle des machines du VLAN 40
ip link set eth0.40 up
sysctl -w net.ipv4.ip_forward=1          # activer le routage (volatile ; persistant : un fichier de /etc/sysctl.d/)
```

Sans `ip_forward=1`, un hôte Linux reçoit les paquets destinés à d'autres mais ne les retransmet
pas. Les machines des deux VLAN doivent avoir ce routeur comme route par défaut (`ip route`).
""")
            + info_subtitle(tr("Traduction d'adresses source (NAT)"), tag="nat")
            + tr("""

Les réseaux internes utilisent des adresses privées (RFC 1918) que l'extérieur ne sait pas
router. Le routeur de sortie réécrit l'adresse **source** des paquets sortants avec la sienne
(*SNAT*, *masquerade*), note la correspondance dans sa table de suivi de connexions (*conntrack*)
et fait la réécriture inverse sur les réponses. Vu de l'extérieur, tout le trafic semble venir
du routeur. La règle nomme l'interface par laquelle les paquets **sortent** vers l'extérieur,
`eth2` dans cet exemple :

```
iptables -t nat -A POSTROUTING -o eth2 -j MASQUERADE         # iptables (nft en coulisse)
iptables -t nat -S                                            # vérifier
```

ou, en nftables natif :

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority 100; }'
nft add rule ip nat postrouting oifname "eth2" masquerade
nft list ruleset
```

Dans ce TP, chaque machine sert une page web (`curl http://ext1/`, `curl http://ext1:8080/`)
qui affiche l'adresse du client **telle que le serveur la voit** (`CLIENT_IP=`) : derrière un
NAT, c'est l'adresse du routeur qui apparaît, ce qui permet de savoir par quel routeur une
requête est sortie. La page donne aussi le `TTL=` du paquet reçu (section @@ref:ttl@@).
""")
            + info_subtitle(tr("Le switch administrable et sa console"), tag="switch")
            + tr("""

Le réseau `trunk` est un switch administrable (un `vde_switch`) : onglet **Réseaux**, bouton
*Connecter* (ou onglet **Terminaux**) ouvre sa console. Les commandes utiles :

```
port/print                   ports utilisés : VLAN non étiqueté (untagged_vlan), machine branchée
port/allprint                tous les ports
vlan/print                   VLAN et leurs ports (tagged=1 : port trunk pour ce VLAN)
port/setvlan <port> <vlan>   VLAN non étiqueté (d'accès) d'un port
vlan/create <vlan>           crée un VLAN
vlan/addport <vlan> <port>   ajoute un port étiqueté (trunk) à un VLAN
vlan/delport <vlan> <port>   le retire
hash/print                   table des adresses MAC
help                         liste des commandes
exit                         ferme la console
```

`port/print` décrit chaque port par la machine branchée (`kathara m9:eth0`) : le **numéro de
port** n'est pas prévisible, lisez-le dans cette sortie. Le VLAN `0000` est le VLAN par défaut
du switch (les ports non configurés et les trames non étiquetées des trunks).
""")
            + info_subtitle(tr("Le *brouter* : ponter ou router ?"), tag="brouter")
            + tr("""

Une machine qui a un pont **et** des adresses IP fait les deux : pour chaque trame reçue sur un
port du pont, elle regarde l'adresse MAC de destination. Si c'est celle du pont (ou d'un de ses
ports), la trame lui est destinée : elle remonte dans la pile IP, où elle est livrée localement
ou **routée** ; sinon elle est **pontée** (commutée) vers un autre port sans que la couche IP
ne la voie. Un *brouter* (*bridge* + *router*) est une machine qui prend cette décision **par
règle** et non seulement d'après l'adresse MAC : telles trames sont pontées, telles autres sont
routées. Les machines branchées derrière lui continuent de croire que leur routeur est celui
qu'elles ont configuré, alors que leurs paquets suivent un autre chemin.

Sous Linux, cette décision se prend avec la famille **bridge** de **nftables** : ses chaînes
s'accrochent sur le trajet des trames **dans le pont**, et son hook `prerouting` est traversé
avant que le pont ne commute la trame. Deux actions y suffisent pour détourner une trame vers
la pile IP :

- `ether daddr set <MAC du pont>` : réécrit l'adresse MAC de destination avec celle du pont
  (lisible par `ip link show <pont>` ou `cat /sys/class/net/<pont>/address`) : le pont livre
  alors la trame à la machine elle-même ;
- `meta pkttype set host` : marque la trame « pour cet hôte » (sinon la pile IP la jette comme
  adressée à quelqu'un d'autre, `PACKET_OTHERHOST`).

Une règle a donc la forme `nft add rule bridge <table> <chaîne> <critères> <actions>`. Un exemple, pour
router les paquets IPv4 que la machine `10.0.30.7` envoie par le port `eth2` du pont `br30` :

```
nft add table bridge brouter
nft 'add chain bridge brouter prerouting { type filter hook prerouting priority -300; policy accept; }'
nft add rule bridge brouter prerouting iifname "eth2" ip saddr 10.0.30.7 \\
    meta pkttype set host ether daddr set $(cat /sys/class/net/br30/address)
nft list ruleset                           # voir ; nft flush table bridge brouter pour vider
```

Les critères disponibles : `iifname` (port d'entrée), `ip saddr`, `ip daddr`, `ip protocol`,
`tcp dport`, `udp dport`, `ether saddr`... Écrits dans une même règle, ils doivent tous être vrais.
Une règle qui ne nomme qu'une adresse MAC (`ether saddr`) détourne aussi les requêtes ARP de la
machine, qui ne trouve plus sa passerelle : ajoutez `meta protocol ip` pour ne prendre que l'IPv4.

Un paquet ainsi détourné est ensuite traité comme n'importe quel paquet reçu : table de routage de
la machine (`ip route`), règles `iptables` / `nft` des familles `ip` / `inet` (il traverse la chaîne `PREROUTING` puis `FORWARD`), et le
routage **décrémente son TTL**. Les réponses, elles, reviennent par le chemin normal (le routeur
qui a fait le NAT connaît le VLAN de la machine) : le pont les commute sans les voir passer par
la couche IP.
""")
            + info_subtitle(tr("`ebtables` et `meta broute` (pour aller plus loin)"), level=2, tag="ebtables")
            + tr("""

Cette section ne sert pas au TP. Historiquement, détourner des trames est le rôle de la table `broute`
d'`ebtables` (chaîne `BROUTING`, cible `redirect --redirect-target DROP`, où « DROP » signifie
« router ») ; l'`ebtables` de Debian 13 est une réimplémentation sur nftables : elle a bien une table
`broute`, mais refuse la cible `redirect` (`RULE_APPEND failed`). nftables a de son côté l'action
`meta broute set 1` (depuis la version 1.0.7), qui fait remonter la trame par le port d'entrée lui-même
et non par le pont : ce n'est pas le même mécanisme. Celui de la section @@ref:brouter@@ est l'équivalent
de la cible `redirect`.
""")
            + info_subtitle(tr("Le TTL"), tag="ttl")
            + tr("""

Le champ **TTL** (*Time To Live*, 8 bits) d'un paquet IPv4 est décrémenté par **chaque routeur**
traversé ; à zéro, le paquet est détruit et un message ICMP *Time exceeded* est renvoyé à
l'émetteur (c'est ce qu'exploite `traceroute`). Il protège le réseau des boucles de routage. Un
**pont** ou un switch ne le touche pas (niveau 2). Linux émet avec un TTL initial de 64
(`sysctl net.ipv4.ip_default_ttl`, à changer par `sysctl -w` ; `sysctl -a` liste tous les
paramètres du noyau) ; Windows 128, les routeurs Cisco 255.

Sur `ext1`, on lit le TTL des paquets reçus avec `tcpdump -n -v -i eth0 tcp` (champ `ttl` de la
première ligne de chaque paquet), `tshark -i eth0 -V` (*Time to Live*) ou Wireshark ; la page
web des machines de ce TP l'affiche aussi (`TTL=`). La différence avec la valeur de départ est le
nombre de routeurs traversés.

Il est possible de réécrire le TTL dans la table `mangle` d'iptables (cible `TTL`, module
`xt_HL`, voir `man iptables-extensions`), avec l'une de ses trois options : `--ttl-set N` (fixer la
valeur), `--ttl-dec N` (retirer N) ou `--ttl-inc N` (ajouter N). Un exemple, sur les paquets de la
machine `10.0.30.7` :

```
iptables -t mangle -A PREROUTING -s 10.0.30.7 -j TTL --ttl-set 128
iptables -t mangle -S                    # vérifier
```

**Augmenter** le TTL est dangereux : un paquet pris dans une boucle de routage ne meurt plus
jamais. On ne le fait que pour masquer un saut (ici, le brouter) et jamais sur un routeur
d'Internet. (nftables sait seulement fixer une valeur : `ip ttl set 64`.)
""")
            + info_subtitle(tr("Aide-mémoire"), tag="cheatsheet")
            + tr("""

| besoin | commande |
|--------|----------|
| interfaces, adresses | `ip -br address`, `ip -d link show ethX.N` |
| sous-interface VLAN | `ip link add link ethX name ethX.N type vlan id N` |
| pont | `ip link add br0 type bridge`, `ip link set ethX master br0`, `bridge link`, `bridge fdb show` |
| pont gérant les VLAN | `ip link add br0 type bridge vlan_filtering 1`, `bridge vlan add dev ethX vid N pvid untagged`, `bridge vlan show` |
| routes | `ip route`, `ip route add default via A.B.C.D`, `ip route replace default via ...` |
| routage | `sysctl -w net.ipv4.ip_forward=1` |
| NAT | `iptables -t nat -A POSTROUTING -o ethX -j MASQUERADE` |
| capture | `tcpdump -e -n -i eth0`, `tcpdump -n -v -i eth0 tcp`, `tshark -i eth0 -V`, `wireshark` |
| tester un serveur web | `curl http://ext1/`, `curl http://ext1:8080/` (ou `links`) |
| brouter | `nft add table bridge brouter`, `nft add rule bridge brouter prerouting ...`, `nft list ruleset` |
| TTL | `iptables -t mangle -A PREROUTING -s A.B.C.D -j TTL --ttl-inc N`, `sysctl -w net.ipv4.ip_default_ttl=N` |
| console du switch | onglet *Réseaux* → *Connecter* : `port/print`, `port/setvlan <port> <vlan>`, `vlan/print` |
""")
        )

    # -- the commands of the reference solution (used by `final` and the instructor texts) ----

    def cmds_vlan(self, machine: str) -> List[str]:
        """Question 2: the two sub-interfaces of b1 / b2, the odd address on eth0.111."""
        d = self.data
        return [f"ip link add link eth0 name eth0.{VLAN_ODD} type vlan id {VLAN_ODD}",
                f"ip link add link eth0 name eth0.{VLAN_EVEN} type vlan id {VLAN_EVEN}",
                f"ip address add {getattr(d.ips, machine + '_odd')} dev eth0.{VLAN_ODD}",
                f"ip link set eth0.{VLAN_ODD} up", f"ip link set eth0.{VLAN_EVEN} up"]

    def cmds_breven(self) -> List[str]:
        """Question 3: the bridge of the even VLAN (on b1 and on b2)."""
        return ["ip link add breven type bridge", "ip link set eth2 master breven",
                f"ip link set eth0.{VLAN_EVEN} master breven", "ip link set breven up"]

    def cmds_brodd(self, machine: str) -> List[str]:
        """Question 4: the bridge of the odd VLAN, the address moved from eth0.111 to it."""
        address = getattr(self.data.ips, machine + '_odd')
        return ["ip link add brodd type bridge", "ip link set eth1 master brodd",
                f"ip link set eth0.{VLAN_ODD} master brodd", "ip link set brodd up",
                f"ip address del {address} dev eth0.{VLAN_ODD}", f"ip address add {address} dev brodd"]

    def cmds_router_vlans(self, machine: str) -> List[str]:
        """Questions 5 and 10b: the sub-interfaces of a router on its trunk port eth1."""
        d = self.data
        return [f"ip link add link eth1 name eth1.{VLAN_ODD} type vlan id {VLAN_ODD}",
                f"ip address add {getattr(d.ips, machine + '_odd')} dev eth1.{VLAN_ODD}",
                f"ip link set eth1.{VLAN_ODD} up",
                f"ip link add link eth1 name eth1.{VLAN_EVEN} type vlan id {VLAN_EVEN}",
                f"ip address add {getattr(d.ips, machine + '_even')} dev eth1.{VLAN_EVEN}",
                f"ip link set eth1.{VLAN_EVEN} up"]

    def cmds_forward_nat(self) -> List[str]:
        """Questions 5-6 and 10a: forwarding and masquerade of a router (eth0 = ext)."""
        return ["sysctl -w net.ipv4.ip_forward=1", "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"]

    def cmds_m9(self) -> List[str]:
        d = self.data
        return [f"ip address add {d.ips.m9} dev eth0", f"ip route add default via {d.ips.router_odd.ip}"]

    def cmds_b3_bridge(self) -> List[str]:
        """Question 8: one VLAN-aware bridge, eth0 a trunk port, eth1 and eth2 access ports."""
        return ([f"ip link add {B3_BRIDGE} type bridge vlan_filtering 1"]
                + [f"ip link set {port} master {B3_BRIDGE}" for port in ('eth0', 'eth1', 'eth2')]
                + [f"ip link set {B3_BRIDGE} up"]
                + [f"bridge vlan add dev eth0 vid {vid}" for vid in (VLAN_ODD, VLAN_EVEN)]
                + [f"bridge vlan {c}" for port, vid in (('eth1', VLAN_ODD), ('eth2', VLAN_EVEN))
                   for c in (f"add dev {port} vid {vid} pvid untagged", f"del dev {port} vid 1")])

    def cmds_b3_addresses(self) -> List[str]:
        """Question 9: an address in the untagged VLAN (br0), one in the odd VLAN (br0.111)."""
        d = self.data
        return [f"ip address add {d.ips.b3_trunk} dev {B3_BRIDGE}",
                f"bridge vlan add dev {B3_BRIDGE} vid {VLAN_ODD} self",
                f"ip link add link {B3_BRIDGE} name {B3_BRIDGE}.{VLAN_ODD} type vlan id {VLAN_ODD}",
                f"ip address add {d.ips.b3_odd} dev {B3_BRIDGE}.{VLAN_ODD}",
                f"ip link set {B3_BRIDGE}.{VLAN_ODD} up"]

    def cmds_b2_default_route(self) -> List[str]:
        return [f"ip route replace default via {self.data.ips.router2_trunk.ip}"]

    def cmds_brouter(self) -> List[str]:
        """Question 10c-d: forwarding on b2 and the two diverting rules of the bridge family."""
        d = self.data
        divert = "meta pkttype set host ether daddr set $(cat /sys/class/net/brodd/address)"
        return ["sysctl -w net.ipv4.ip_forward=1",
                f"nft add table bridge {BROUTER_TABLE}",
                f"nft 'add chain bridge {BROUTER_TABLE} {BROUTER_CHAIN} "
                "{ type filter hook prerouting priority -300; policy accept; }'",
                f"nft add rule bridge {BROUTER_TABLE} {BROUTER_CHAIN} iifname \"eth1\" ip saddr {d.ips.m3.ip} {divert}",
                f"nft add rule bridge {BROUTER_TABLE} {BROUTER_CHAIN} iifname \"eth1\" ip daddr {d.ips.ext2.ip} "
                f"tcp dport {HTTP_PORTS[1]} {divert}"]

    def cmds_ttl(self) -> List[str]:
        return [f"iptables -t mangle -A PREROUTING -s {self.data.ips.m3.ip} -j TTL --ttl-inc 1"]

    def cmds_default_ttl(self) -> List[str]:
        return [f"sysctl -w net.ipv4.ip_default_ttl={self.data.ttl_m5}"]

    # -- states -----------------------------------------------------------------------------

    def _configure_network(self):
        d = self.data
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1; set_ip_forward() also remounts
            # /proc/sys read-write, which the students need for their own `sysctl -w`.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
        for m in ODD_MACHINES + EVEN_MACHINES:
            gateway = d.ips.router_odd if m in ODD_MACHINES else d.ips.router_even
            self.cmd(m, f"ip address add {getattr(d.ips, m)} dev eth0")
            self.cmd(m, f"ip route add default via {gateway.ip}")
        for m in ('b1', 'b2'):
            self.cmd(m, f"ip address add {getattr(d.ips, m + '_trunk')} dev eth0")
            self.cmd(m, f"ip route add default via {d.ips.router_trunk.ip}")
            self.cmd(m, "ip link set eth1 up; ip link set eth2 up")
            # the bridge of question 4 is also the return path of the brouter: no reverse-path check
            self.cmd(m, "sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 >/dev/null")
        for m in ('router', 'router2'):
            self.cmd(m, f"ip address add {getattr(d.ips, m + '_ext')} dev eth0")
            self.cmd(m, f"ip address add {getattr(d.ips, m + '_trunk')} dev eth1")
        for m in ('ext1', 'ext2'):
            self.cmd(m, f"ip address add {getattr(d.ips, m)} dev eth0")
        self.cmd('m9', "ip link set eth0 up")
        self.cmd('b3', "ip link set eth0 up; ip link set eth1 up; ip link set eth2 up")

    @sre_state(user_allowed=False)
    def initial(self):
        self._configure_network()
        # /etc/hosts: m1..m9, ext1, ext2, b1_trunk, b2_trunk, b3_trunk, router_ext, router_trunk, router2_*
        create_hosts_file(net_scheme=self, domain_extension=DOMAIN, machine_list=self.get_machine_names())
        for m in self.get_machine_names():
            # no DNS in the lab: an empty resolver fails fast instead of timing out
            self.file(m, "/etc/resolv.conf", "")
            install_echo_server(net_scheme=self, machine=m, name=m, ports=HTTP_PORTS)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of the eleven questions, applicable more than once (what an earlier
        application or the students left is removed first)."""
        d = self.data
        for m in ('b1', 'b2'):
            self.cmd(m, f"ip link del brodd 2>/dev/null; ip link del breven 2>/dev/null; "
                        f"ip link del eth0.{VLAN_ODD} 2>/dev/null; ip link del eth0.{VLAN_EVEN} 2>/dev/null; true")
            for c in self.cmds_vlan(m) + self.cmds_breven() + self.cmds_brodd(m):
                self.cmd(m, c)
        for m in ('router', 'router2'):
            self.cmd(m, f"ip link del eth1.{VLAN_ODD} 2>/dev/null; ip link del eth1.{VLAN_EVEN} 2>/dev/null; "
                        "iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE 2>/dev/null; true")
            for c in self.cmds_router_vlans(m) + self.cmds_forward_nat():
                self.cmd(m, c)
        # question 7: m9 on the odd VLAN (the port number of m9 is resolved by the state machinery)
        self.cmd('m9', f"ip address flush dev eth0; ip route flush default 2>/dev/null; true")
        for c in self.cmds_m9():
            self.cmd('m9', c)
        self.switch_cmd('trunk', f"port/setvlan @m9 {VLAN_ODD}")
        # questions 8 and 9: the VLAN-aware bridge of b3 (deleting br0 frees its ports, with their VLANs)
        self.cmd('b3', f"ip link del {B3_BRIDGE} 2>/dev/null; ip link del eth0.{VLAN_ODD} 2>/dev/null; "
                       f"ip link del eth0.{VLAN_EVEN} 2>/dev/null; ip address flush dev eth0; true")
        for c in self.cmds_b3_bridge() + self.cmds_b3_addresses():
            self.cmd('b3', c)
        # question 10: b2 routes through router2 the frames the rules divert
        self.cmd('b2', f"nft delete table bridge {BROUTER_TABLE} 2>/dev/null; iptables -t mangle -F PREROUTING; true")
        for c in self.cmds_b2_default_route() + self.cmds_brouter() + self.cmds_ttl():
            self.cmd('b2', c)
        for c in self.cmds_default_ttl():
            self.cmd('m5', c)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower()


def _digits(s) -> str:
    return ''.join(ch for ch in (s or '') if ch.isdigit())


def _is_int(answer, expected: int) -> bool:
    return _digits(answer) == str(expected)


def _machines_named(answer, machines) -> List[str]:
    """The names of *machines* written in a typed answer, in their order (separators and other words left out)."""
    return [word for word in re.findall(r'[a-z0-9]+', _norm(answer)) if word in machines]


def _has_vlan(links, ifname: str, parent: str, vid: int) -> bool:
    info = vlan_links(links).get(ifname)
    return bool(info) and info['id'] == vid and info['link'] == parent and info['up']


def _bridge_has(links, bridge: str, *ports: str) -> bool:
    members = bridge_ports(links).get(bridge)
    return members is not None and all(p in members for p in ports)


def _plain_bridge_has(links, bridge: str, *ports: str) -> bool:
    """The method of b1 / b2: an ordinary bridge, which knows nothing of the VLANs."""
    return _bridge_has(links, bridge, *ports) and vlan_filtering(links, bridge) is False


def _vlan_aware_bridge_has(links, bridge: str, *ports: str) -> bool:
    """The method of b3: a bridge that handles the VLANs, without a VLAN sub-interface on its ports
    (which would take the frames of its VLAN before the bridge)."""
    return (_bridge_has(links, bridge, *ports) and vlan_filtering(links, bridge) is True and link_up(links, bridge)
            and not any(info['link'] in ports for info in vlan_links(links).values()))


def _client_is(echo: dict, address) -> bool:
    return bool(echo.get('client_ip')) and echo['client_ip'] == str(address.ip)


def _lines(commands: List[str]) -> str:
    return "\n".join(commands) + "\n"


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()

        # ---------------- diagnostics kept in the archive ---------------------------------
        for m in ('b1', 'b2'):
            for c in ("bridge link", "bridge fdb show", "ip -br address", "ip route"):
                self.test(m, c, allow_error=True)
        for c in ("bridge vlan show", f"bridge fdb show br {B3_BRIDGE}", "ip -br address"):
            self.test('b3', c, allow_error=True)
        for m in ('router', 'router2'):
            for c in ("ip -br address", "ip route", "iptables -t nat -S"):
                self.test(m, c, allow_error=True)

        # ---------------- the state of the machines (every test is registered on every pass) --
        links = {m: get_ip_links(self, m) for m in ('b1', 'b2', 'b3', 'router', 'router2', 'm9')}
        addrs = {m: get_ip_addresses_json(self, m) for m in ('b1', 'b2', 'b3', 'router', 'router2', 'm9')}
        b3_vlans = get_bridge_vlans(self, 'b3')
        mac_m3 = link_address(get_ip_links(self, 'm3'), 'eth0')     # a brouter rule may name m3 by its MAC address
        routes = {m: get_routes(self, m) for m in ('b2', 'm9')}
        forward = {m: get_ip_forward(self, m) for m in ('router', 'router2', 'b2')}
        ports = get_switch_ports(self, 'trunk', allow_error=True)
        broute = parse_broute_rules(get_ruleset(self, 'b2'))
        mangle = ttl_rules(get_mangle_rules(self, 'b2'))
        default_ttl_m5 = get_sysctl_int(self, 'm5', 'net.ipv4.ip_default_ttl')

        def ping(src, dest, options="-c 2 -w 4"):
            out, _ = self.test(src, f"ping {options} {dest.ip}", allow_error=True)
            return 'bytes from' in (out or '')

        p = {
            'b1_b2_trunk': ping('b1', d.ips.b2_trunk), 'b1_router_trunk': ping('b1', d.ips.router_trunk),
            'b1_b2_odd': ping('b1', d.ips.b2_odd),
            'm2_m4': ping('m2', d.ips.m4), 'm2_m6': ping('m2', d.ips.m6),
            'm1_m3': ping('m1', d.ips.m3), 'm1_m5': ping('m1', d.ips.m5),
            'm1_m2': ping('m1', d.ips.m2), 'm3_m6': ping('m3', d.ips.m6),
            'm9_m1': ping('m9', d.ips.m1), 'm9_m2': ping('m9', d.ips.m2),
            'm7_m1': ping('m7', d.ips.m1), 'm8_m2': ping('m8', d.ips.m2),
            'b3_router_trunk': ping('b3', d.ips.router_trunk), 'b3_b1_odd': ping('b3', d.ips.b1_odd),
            # b2 routes the packets of m3 (question 10) and sends it ICMP redirects, as router2 is on the network of
            # m3: with -w, ping stops at the first one, before the reply
            'm3_router2': ping('m3', d.ips.router2_odd, options="-c 3 -W 2"),
            'm4_router2': ping('m4', d.ips.router2_even),
        }
        http, alt = HTTP_PORTS
        e = {
            'm5_ext1': get_http_echo(self, 'm5', d.ips.ext1, http), 'm2_ext1': get_http_echo(self, 'm2', d.ips.ext1, http),
            'm1_ext2': get_http_echo(self, 'm1', d.ips.ext2, http), 'm9_ext1': get_http_echo(self, 'm9', d.ips.ext1, http),
            'b2_ext1': get_http_echo(self, 'b2', d.ips.ext1, http), 'm3_ext1': get_http_echo(self, 'm3', d.ips.ext1, http),
            'm5_ext2_alt': get_http_echo(self, 'm5', d.ips.ext2, alt), 'm5_ext2': get_http_echo(self, 'm5', d.ips.ext2, http),
            'm5_ext1_alt': get_http_echo(self, 'm5', d.ips.ext1, alt), 'm4_ext2_alt': get_http_echo(self, 'm4', d.ips.ext2, alt),
        }
        r1, r2 = d.ips.router_ext, d.ips.router2_ext
        # what the brouter diverts (question 10).  That everything else still leaves by router is true from
        # question 6 on: these controls count only once the flow of the question leaves by router2
        m3_diverted = _client_is(e['m3_ext1'], r2)
        port_diverted = _client_is(e['m5_ext2_alt'], r2)
        ttl_m3 = e['m3_ext1'].get('ttl')
        ttl_m5 = e['m5_ext1'].get('ttl')
        m9_port = ports.get('m9', {})

        # The texts of a question are not indented: the first one starts at the margin, so an
        # indented one would be drawn as a code block.
        addressing = tr("""
| réseau | préfixe | machines |
|--------|---------|----------|
| `trunk` (switch administrable, VLAN par défaut) | `{trunk}` | `b1` eth0 (`{b1_trunk}`), `b2` eth0 (`{b2_trunk}`), `router` eth1 (`{router_trunk}`), `router2` eth1 (`{router2_trunk}`), `m9` eth0 (non configurée) ; à venir : `b3` (`{b3_trunk}`) |
| VLAN {vlan_odd} (machines impaires) | `{odd}` | `m1` (`{m1}`), `m3` (`{m3}`), `m5` (`{m5}`), `m7` (`{m7}`) ; à venir : `b1` (`{b1_odd}`), `b2` (`{b2_odd}`), `b3` (`{b3_odd}`), `router` (`{router_odd}`, passerelle), `router2` (`{router2_odd}`), `m9` (`{m9}`) |
| VLAN {vlan_even} (machines paires) | `{even}` | `m2` (`{m2}`), `m4` (`{m4}`), `m6` (`{m6}`), `m8` (`{m8}`) ; à venir : `router` (`{router_even}`, passerelle), `router2` (`{router2_even}`) |
| `ext` (« l'extérieur ») | `{ext}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`), `router` eth0 (`{router_ext}`), `router2` eth0 (`{router2_ext}`) |
""").format(trunk=d.nets.trunk, b1_trunk=d.ips.b1_trunk.ip, b2_trunk=d.ips.b2_trunk.ip,
            router_trunk=d.ips.router_trunk.ip, router2_trunk=d.ips.router2_trunk.ip, vlan_odd=VLAN_ODD,
            odd=d.nets.odd, m1=d.ips.m1.ip, m3=d.ips.m3.ip, m5=d.ips.m5.ip, b1_odd=d.ips.b1_odd.ip,
            b2_odd=d.ips.b2_odd.ip, router_odd=d.ips.router_odd.ip, router2_odd=d.ips.router2_odd.ip,
            b3_trunk=d.ips.b3_trunk.ip, b3_odd=d.ips.b3_odd.ip, m7=d.ips.m7.ip, m8=d.ips.m8.ip,
            m9=d.ips.m9.ip, vlan_even=VLAN_EVEN, even=d.nets.even, m2=d.ips.m2.ip, m4=d.ips.m4.ip,
            m6=d.ips.m6.ip, router_even=d.ips.router_even.ip, router2_even=d.ips.router2_even.ip,
            ext=d.nets.ext, ext1=d.ips.ext1.ip, ext2=d.ips.ext2.ip, router_ext=d.ips.router_ext.ip,
            router2_ext=d.ips.router2_ext.ip)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="b00fc6cc917ca563",
            description=tr("""
Lisez l'onglet **Informations** : il présente les VLAN et l'étiquetage 802.1Q, les
sous-interfaces et les ponts Linux, le routeur « on a stick », le NAT, la console du switch,
le brouter et le TTL.

**La maquette** (onglet *Schéma*). Le switch administrable `trunk` relie les trois ponts `b1`, `b2`
et `b3` (eth0), les deux routeurs `router` et `router2` (eth1) et une machine `m9` non encore
configurée. Ses ports vers `b1`, `b2`, `b3`, `router` et `router2` sont des **trunks** : ils
transportent les VLAN {vlan_odd} et {vlan_even} étiquetés, et les trames non étiquetées
restent dans le VLAN par défaut du switch (le réseau `trunk` ci-dessous). `b1` est câblée
directement à `m1` (eth1) et `m2` (eth2) ; `b2` atteint `m3` et `m5` par le switch `odd`
(eth1), `m4` et `m6` par le switch `even` (eth2) ; `b3` est câblée directement à `m7` (eth1) et `m8`
(eth2). Les machines impaires `m1`, `m3`, `m5`, `m7` forment le réseau du VLAN {vlan_odd}, les paires
`m2`, `m4`, `m6`, `m8` celui du VLAN {vlan_even}.
Les deux routeurs ont leur eth0 sur le réseau `ext`, avec les serveurs `ext1` et `ext2`.
""").format(vlan_odd=VLAN_ODD, vlan_even=VLAN_EVEN)
            + addressing
            + tr("""
Déjà en place (ne pas modifier) : les adresses ci-dessus (sauf celles marquées *à venir*, que
vous configurerez), la route par défaut des machines `m1` à `m8` vers `router` (`.254`, qui
ne route pas encore), celle de `b1` et `b2` vers `router` sur `trunk`, les noms dans
`/etc/hosts` (`m1`... `m9`, `ext1`, `ext2`, `b1_trunk`, `b2_trunk`, `b3_trunk`, `router_ext`,
`router_trunk`, `router2_ext`, `router2_trunk`). Le routage est **désactivé** partout. Il n'y a
pas de DNS. Sur `b1` et `b2`, seule `eth0` est configurée ; sur `b3`, rien ne l'est.

Sur **chaque machine** tourne un serveur web sur les ports TCP **80 et 8080** : `curl
http://ext1/` ou `curl http://ext1:8080/` affiche `SERVER=` (qui répond), `CLIENT_IP=` (l'adresse
du client **vue par le serveur** : derrière un NAT, celle du routeur) et `TTL=` (le TTL du
paquet reçu). Les captures se font avec `tcpdump` (`-e` pour voir les étiquettes 802.1Q),
`tshark` ou `wireshark`. La console du switch `trunk` est dans l'onglet **Réseaux** (bouton
*Connecter*).

**Plan du TP.**

1. **Vérification** du réseau `trunk` (b1, b2, router) ;
2. **VLAN {vlan_odd} et {vlan_even}** sur `eth0` de b1 et b2, capture sur `eth0` et `eth0.{vlan_odd}` ;
3. **Pont `breven`** (eth2 + eth0.{vlan_even}) : m2 joint m4 et m6 ;
4. **Pont `brodd`** (eth1 + eth0.{vlan_odd}) : m1 joint m3 et m5 ;
5. **Routeur « on a stick »** : `router` relie les deux VLAN ;
6. **NAT source** sur `router` : tout le monde joint ext1 et ext2 ;
7. **Nouvelle machine `m9`** sur un port libre du switch `trunk` ;
8. **Un seul pont sur `b3`** pour les deux VLAN, avec `bridge vlan` : m7 joint m1, m8 joint m2 ;
9. **Adresses de `b3`** sur ce pont, sans étiquette et dans le VLAN {vlan_odd} ;
10. **Brouter** sur b2 : le trafic de m3 (puis certains flux) sort par `router2` ;
11. **TTL** : effet du brouter, correction, TTL par défaut.

Règles valables pour tout le TP :

- les questions sont à faire **dans l'ordre** et la configuration d'une question terminée reste
  en place (l'évaluation vérifie l'état final de tout) ;
- toute la configuration de ce TP est volatile (`ip`, `nft`, `sysctl -w`) : elle ne survit pas au
  redémarrage d'une machine ;
- les noms des ponts sont imposés : **`brodd`** (VLAN {vlan_odd}, machines impaires) et
  **`breven`** (VLAN {vlan_even}, machines paires) ; les sous-interfaces s'appellent
  `eth0.{vlan_odd}`, `eth0.{vlan_even}` (sur `b1`, `b2`) et `eth1.{vlan_odd}`, `eth1.{vlan_even}` (sur les routeurs) ;
- deux méthodes sont à pratiquer, **chacune sur ses machines** : sur `b1` et `b2`, une sous-interface et un pont
  par VLAN, **sans `bridge vlan` ni `vlan_filtering`** ; sur `b3` (questions 8 et 9), un seul pont réglé avec
  `bridge vlan`, sans sous-interface sur `eth0`. L'évaluation vérifie la méthode ;
- l'évaluation observe la maquette telle qu'elle tourne (`ip`, `bridge`, `nft`, `iptables`, la console
  du switch, puis des `ping` et des requêtes web **depuis vos machines** vers `ext1` et `ext2`).
""").format(vlan_odd=VLAN_ODD, vlan_even=VLAN_EVEN)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit
les formulaires : sous-interfaces et ponts de `b1` / `b2`, sous-interfaces et NAT des deux routeurs,
`m9` adressée et son port placé dans le VLAN {vlan_odd} (résolu par le numéro de port réel), pont `br0` de
`b3` avec les VLAN de ses ports et ses deux adresses, route par
défaut de `b2` vers `router2`, la table `bridge brouter` et ses deux règles, la règle `TTL` et le
`ip_default_ttl` de `m5`. Il est ré-applicable (ce qu'il trouve est d'abord supprimé).

L'évaluation lit `ip -d link` / `ip addr` (sous-interfaces, ponts, leurs ports et leur `vlan_filtering`,
adresses), `bridge vlan show` sur `b3`,
`ip route`, `ip_forward`, `nft list ruleset` et `iptables -t mangle -S` sur `b2`, la console du switch
(`port/allprint`, `vlan/allprint` : VLAN du port de `m9`), puis des `ping` entre les machines et des
`curl` vers les pages de `ext1` / `ext2` depuis `m1`... `m9` et `b2` : `CLIENT_IP` dit par quel
routeur la requête est sortie, `TTL` combien de routeurs elle a traversés. Une évaluation dure
une dizaine de secondes. Le brouter est en nftables (famille `bridge`), voir la section @@ref:brouter@@ des
Informations : l'`ebtables` de l'image (1.8.11, nft) refuse la cible `redirect` de la table `broute`.
""").format(vlan_odd=VLAN_ODD)),
        )

        # =====================================================================
        # Part 1 — VLAN 802.1Q on b1 and b2 (questions 1 and 2)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — VLAN 802.1Q sur b1 et b2 (questions 1 et 2)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Vérification du réseau trunk"),
            hash="3fa915242bf2e087",
            description=tr("""
Vérifiez que `b1` (`{b1_trunk}`), `b2` (`{b2_trunk}`) et `router` (`{router_trunk}`) sont
joignables entre elles (`ping`). Sur `b2`, capturez pendant ce temps avec `tcpdump -e -n -i eth0
icmp` : ces trames traversent le switch `trunk` **sans étiquette** (VLAN par défaut des ports
trunk). Ouvrez la console du switch (onglet *Réseaux*) et regardez `port/print` et `vlan/print` :
repérez les ports de `b1`, `b2`, `b3`, `router`, `router2` (étiquetés `tagged=1` dans les VLAN {vlan_odd}
et {vlan_even}) et celui de `m9`.
""").format(b1_trunk=d.ips.b1_trunk.ip, b2_trunk=d.ips.b2_trunk.ip, router_trunk=d.ips.router_trunk.ip,
            vlan_odd=VLAN_ODD, vlan_even=VLAN_EVEN)
            + hint(tr("""
**Indice 1.** Le VLAN dans lequel arrivent les trames sans étiquette d'un port trunk est dans la section
@@ref:vlans@@ ; les commandes de la console du switch et ce que montre `port/print` sont dans la section
@@ref:switch@@.
"""))
            + hint(tr("""
**Indice 2.**

- Rien n'est à configurer ici : si un `ping` échoue, vérifiez l'adresse tapée dans le tableau
  d'adressage.
- Lancez `tcpdump` sur `b2` **avant** les pings de `b1`. Une trame sans étiquette commence par
  `ethertype IPv4 (0x0800)` ; avec une étiquette, elle commencerait par `ethertype 802.1Q (0x8100)`.
- `vlan/print` ne donne que des numéros de port : c'est `port/print` qui dit quelle machine est branchée
  sur chacun. Un même port peut être sans étiquette dans un VLAN et étiqueté dans d'autres.
- Le point de cette question n'est compté qu'une fois les sous-interfaces de la question suivante
  créées.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `b2`, laissez tourner :

```
tcpdump -e -n -i eth0 icmp
```

et sur `b1` :

```
ping -c 3 {b2_trunk}
ping -c 3 {router_trunk}
```

Dans la console du switch, `port/print` : sous chaque ligne `Port …`, celle qui contient
`kathara b1:eth0`, `kathara m9:eth0`… nomme la machine branchée. Puis `vlan/print` : ces numéros de
port, VLAN par VLAN, avec `tagged=1` ou `tagged=0`.
""").format(b2_trunk=d.ips.b2_trunk.ip, router_trunk=d.ips.router_trunk.ip), level=3)
            + instructor(tr("""
**Solution.** Rien à configurer : les trois adresses sont en place à l'ouverture. `vlan/print` montre
le VLAN `0000` (tous les ports, `tagged=0`) et les VLAN `0111` / `0222` avec les cinq ports trunk
`tagged=1` ; `port/print` donne `untagged_vlan=0000` pour chacun, dont celui de `m9`
(`kathara m9:eth0`). L'évaluation fait `ping` depuis `b1` vers `b2` et `router` ; le point compte une fois
les sous-interfaces VLAN de la question suivante créées.
""")),
        )
        # Each grade element names its own question: where a titles.json makes the hints cost points
        # (hint_penalties), a hint costs nothing on the other question of the part.  In this lab they are free.
        question1 = self.last_question_hash

        q2_answers = {"len_eth0": str(PING_FRAME + TAG_SIZE), "len_sub": str(PING_FRAME), "vid": str(VLAN_ODD),
                      "tag_size": str(TAG_SIZE)}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("VLAN {odd} et {even} sur b1 et b2").format(odd=VLAN_ODD, even=VLAN_EVEN),
            hash="b44f064c438abb82",
            description=tr("""
Sur l'interface `eth0` de `b1` et de `b2`, créez les deux sous-interfaces VLAN `eth0.{odd}` et
`eth0.{even}` (section @@ref:subinterfaces@@ des Informations), attribuez les adresses :

- `{b1_odd}` à `eth0.{odd}` sur `b1`,
- `{b2_odd}` à `eth0.{odd}` sur `b2`.

Sur `b1` et `b2`, tout se fait avec ces sous-interfaces, puis un pont par VLAN dans les deux questions
suivantes : **pas de `bridge vlan` ici**, cette commande est réservée à `b3` (question 8).

Montez toutes les interfaces et vérifiez que `b1` et `b2` se joignent **à travers le VLAN
{odd}** (`ping {b2_odd_ip}` depuis `b1`). Pendant ces pings, capturez sur `b1` avec `tcpdump -e -n
-i eth0 icmp`, puis avec `tcpdump -e -n -i eth0.{odd} icmp` (ou Wireshark). Quelle différence y
a-t-il entre les deux captures ?
""").format(odd=VLAN_ODD, even=VLAN_EVEN, b1_odd=d.ips.b1_odd, b2_odd=d.ips.b2_odd, b2_odd_ip=d.ips.b2_odd.ip)
            + hint(tr("""
**Indice 1.** Les commandes, de la création de la sous-interface à son adresse, sont au début de la
section @@ref:subinterfaces@@ ; la lecture d'une capture avec `tcpdump -e`, à sa fin.
"""))
            + hint(tr("""
**Indice 2.**

- Une sous-interface est créée **inactive** : `ip link set eth0.{odd} up`, et de même pour
  `eth0.{even}`, qui reste sans adresse.
- C'est l'option `id` qui fixe le VLAN, pas le nom : `ip -d link show eth0.{odd}` doit afficher
  `vlan protocol 802.1Q id {odd}`.
- `b1` et `b2` se configurent toutes les deux. `Destination Host Unreachable` depuis `b1` veut dire que
  personne ne répond dans ce VLAN : regardez `ip -br address` sur `b2`.
- `ping` prend l'adresse sans le `/24` (sinon : `Name or service not known`). Laissez-le tourner dans un
  terminal pendant les deux captures, faites dans un second.
""").format(odd=VLAN_ODD, even=VLAN_EVEN), level=2)
            + hint(tr("""
**Indice 3.** Sur `b1` :

```
{b1}```

Sur `b2` :

```
{b2}```

Puis, sur `b1`, `ping {b2_odd}` dans un terminal et, dans un autre, `tcpdump -e -n -i eth0 icmp`, puis
`tcpdump -e -n -i eth0.{odd} icmp`.
""").format(b1=_lines(self.net_scheme.cmds_vlan('b1')), b2=_lines(self.net_scheme.cmds_vlan('b2')),
                  b2_odd=d.ips.b2_odd.ip, odd=VLAN_ODD), level=3)
            + tr("""
- longueur des trames du ping dans la capture sur `eth0`, en octets (`ping` sans option de taille ; le premier `length` de la ligne) : @@{len_eth0:[0-9]+}@@
- longueur des mêmes trames dans la capture sur la sous-interface du VLAN : @@{len_sub:[0-9]+}@@
- numéro de VLAN lu dans la capture sur `eth0` (`vlan N`) : @@{vid:[0-9]+}@@
- taille de l'étiquette 802.1Q, en octets : @@{tag_size:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Lisez les mêmes lignes dans les deux captures, entre les adresses MAC et les adresses IP :
une étiquette s'y affiche `ethertype 802.1Q (0x8100)`, suivi de `vlan` et du numéro. Chaque ligne a deux
`length` : la longueur de la trame est le premier, celui de la fin est la longueur du message ICMP
(section @@ref:subinterfaces@@). L'étiquette est tout ce qui distingue les deux trames.
"""))
            + instructor(tr("""
**Solution.** Sur `b1` (même chose sur `b2` avec `{b2_odd}`) :

```
{cmds}```

`tcpdump -e -n -i eth0 icmp` montre `ethertype 802.1Q (0x8100), length 102: vlan {odd}, p 0,
ethertype IPv4 (0x0800), ...` : sur l'interface physique, chaque trame porte l'étiquette de 4 octets
(102 octets au lieu de 98 pour un ping de 56 octets de données) ; sur `eth0.{odd}` les mêmes trames
sont vues sans étiquette (`ethertype IPv4 (0x0800), length 98`). Le switch `trunk` ne transmet ces
trames qu'aux ports membres du VLAN {odd}.

- Réponses : {len_eth0} ; {len_sub} ; VLAN {odd} ; {tag_size} octets.
- L'évaluation vérifie `eth0.{odd}` / `eth0.{even}` (`ip -d link` : `vlan id`), le `ping` de `b1` vers
  `{b2_odd_ip}` et le formulaire.
""").format(cmds=_lines(self.net_scheme.cmds_vlan('b1')), b2_odd=d.ips.b2_odd, b2_odd_ip=d.ips.b2_odd.ip,
            odd=VLAN_ODD, even=VLAN_EVEN, len_eth0=PING_FRAME + TAG_SIZE, len_sub=PING_FRAME, tag_size=TAG_SIZE)),
            cheat_answers={"final": q2_answers},
        )

        self.add_grade_element(
            title=no_tr("trunk_reachable"), max_grade=1, grade_part=part1,
            # the trunk is addressed by initial: it counts once the VLAN sub-interfaces of b1 and b2 are there
            grade=int(p['b1_b2_trunk'] and p['b1_router_trunk']
                      and all(_has_vlan(links[m], f"eth0.{vid}", 'eth0', vid)
                              for m in ('b1', 'b2') for vid in (VLAN_ODD, VLAN_EVEN))),
            description=tr("b1 joint toujours b2 et router sur le réseau trunk (trames non étiquetées) une fois les sous-interfaces VLAN créées"),
            hints=question1,
        )
        self.add_grade_element(
            title=no_tr("vlan_interfaces"), max_grade=4, grade_part=part1,
            grade=sum(int(_has_vlan(links[m], f"eth0.{vid}", 'eth0', vid))
                      for m in ('b1', 'b2') for vid in (VLAN_ODD, VLAN_EVEN)),
            description=tr("eth0.{odd} et eth0.{even} (type vlan, bons identifiants, up) sur b1 et sur b2").format(
                odd=VLAN_ODD, even=VLAN_EVEN),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("vlan_odd_ping"), max_grade=2, grade_part=part1,
            grade=2 * int(p['b1_b2_odd']),
            description=tr("b1 joint {b2_odd} (b2) à travers le VLAN {odd}").format(b2_odd=d.ips.b2_odd.ip, odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("q_capture_tag_typed"), max_grade=2, grade_part=part1,
            grade=int(_is_int(q2.get("vid"), VLAN_ODD)) + int(_is_int(q2.get("tag_size"), TAG_SIZE)),
            description=tr("captures sur eth0 et eth0.{odd} : numéro de VLAN, taille de l'étiquette").format(
                odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("q_capture_tag"), max_grade=3, grade_part=part1,
            grade=2 * int(_is_int(q2.get("len_eth0"), PING_FRAME + TAG_SIZE)) + int(_is_int(q2.get("len_sub"), PING_FRAME)),
            description=tr("captures sur eth0 et eth0.{odd} : longueurs des trames").format(odd=VLAN_ODD),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 2 — bridges (questions 3 and 4)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Ponts (questions 3 et 4)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Pont breven : m2 joint m4 et m6"),
            hash="bb651a8009f3eba4",
            description=tr("""
Créez sur chacune des machines `b1` et `b2` un pont nommé **`breven`** (section @@ref:bridges@@ des
Informations), ajoutez-lui les interfaces `eth2` et `eth0.{even}`, montez toutes les interfaces
(y compris les nouveaux ponts) et vérifiez que `m2` (`{m2}`) peut joindre `m4` (`{m4}`) et
`m6` (`{m6}`). Observez `bridge fdb show br breven` sur `b1` après ces pings.

`breven` est un pont **ordinaire** : ni `vlan_filtering`, ni `bridge vlan`. C'est la sous-interface
`eth0.{even}` qui met et retire l'étiquette.

*Remarque* : les interfaces `eth0.{even}` de `b1` et `b2` n'ont pour l'instant pas d'adresse IP,
et n'en auront pas besoin : `b1` et `b2` ne sont que des switchs pour le VLAN {even}.
""").format(even=VLAN_EVEN, m2=d.ips.m2.ip, m4=d.ips.m4.ip, m6=d.ips.m6.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:bridges@@ donne les commandes dans l'ordre, pour un autre VLAN : le
pont, ses deux ports, puis `up`. Elle explique aussi pourquoi ponter une sous-interface VLAN avec une
interface physique prolonge le VLAN.
"""))
            + hint(tr("""
**Indice 2.**

- Il faut un pont sur **chaque** machine, `b1` et `b2` : les trames de `m2` traversent les deux.
- Le pont est créé inactif : sans `ip link set breven up`, rien ne passe. `ip -br link` doit montrer
  `UP` pour `breven`, `eth2` et `eth0.{even}`.
- `bridge link` doit donner deux lignes `master breven` par machine. Si l'une manque, l'interface n'a
  pas été rattachée au pont.
- Pour trouver où les trames s'arrêtent, `tcpdump -e -n -i eth2 arp` sur `b2` pendant le ping de `m2`.
""").format(even=VLAN_EVEN), level=2)
            + hint(tr("""
**Indice 3.** Sur `b1`, puis les mêmes commandes sur `b2` :

```
{cmds}```
""").format(cmds=_lines(self.net_scheme.cmds_breven())), level=3)
            + instructor(tr("""
**Solution.** Sur `b1` et sur `b2` :

```
{cmds}```

Les trames de `m2` entrent sans étiquette par `eth2` de `b1`, le pont les commute vers `eth0.{even}`
qui les étiquette {even} sur `eth0` ; le switch `trunk` les livre aux ports trunk, `b2` les
désétiquette sur son `eth0.{even}` et son pont les commute vers `eth2`, donc vers le switch `even`
et `m4` / `m6`. `bridge fdb show` montre les adresses MAC de `m4` et `m6` apprises sur
`eth0.{even}`. L'évaluation vérifie les ports des deux ponts (`ip -d link` : `master breven`) et
les `ping` de `m2` vers `m4` et `m6`.
""").format(cmds=_lines(self.net_scheme.cmds_breven()), even=VLAN_EVEN)),
        )
        question3 = self.last_question_hash

        self.question_dummy(
            section=self.section(0),
            title=tr("Pont brodd : m1 joint m3 et m5"),
            hash="6b63da48ba0a387e",
            description=tr("""
Faites la même chose, toujours sans `bridge vlan`, avec des ponts **`brodd`** (interfaces `eth1` et
`eth0.{odd}`) pour que `m1` (`{m1}`) puisse joindre `m3` (`{m3}`) et `m5` (`{m5}`).

N'oubliez pas de **supprimer** sur `b1` et `b2` l'adresse IP de `eth0.{odd}` et de la remettre
ensuite sur `brodd` (`{b1_odd}` sur `b1`, `{b2_odd}` sur `b2`) : une interface devenue port d'un
pont ne doit plus porter d'adresse. Vérifiez que `b1` et `b2` se joignent toujours par le VLAN
{odd}, et que `m1` joint `b2` (`{b2_odd_ip}`).
""").format(odd=VLAN_ODD, m1=d.ips.m1.ip, m3=d.ips.m3.ip, m5=d.ips.m5.ip, b1_odd=d.ips.b1_odd, b2_odd=d.ips.b2_odd,
            b2_odd_ip=d.ips.b2_odd.ip)
            + hint(tr("""
**Indice 1.** Les commandes sont celles du pont précédent (section @@ref:bridges@@) ; la fin de cette
section dit où va l'adresse d'une machine qui sert aussi de pont.
"""))
            + hint(tr("""
**Indice 2.**

- Déplacer une adresse demande deux commandes : `ip address del … dev eth0.{odd}`, puis
  `ip address add … dev brodd`, avec le `/24` dans les deux.
- `ip -br address` doit montrer l'adresse sur `brodd` et rien sur `eth0.{odd}`. Si elle est sur les
  deux, la route du réseau peut encore désigner `eth0.{odd}`, qui n'est plus qu'un port.
- `brodd` doit être `up` avant le test, sur `b1` comme sur `b2`.
- Ne touchez ni à `eth0`, qui garde son adresse sur `trunk`, ni à `breven`.
""").format(odd=VLAN_ODD), level=2)
            + hint(tr("""
**Indice 3.** Sur `b1` :

```
{b1}```

Sur `b2` :

```
{b2}```
""").format(b1=_lines(self.net_scheme.cmds_brodd('b1')), b2=_lines(self.net_scheme.cmds_brodd('b2'))), level=3)
            + instructor(tr("""
**Solution.** Sur `b1` (sur `b2` avec `{b2_odd}`) :

```
{cmds}```

L'adresse sur le pont fait de `b1` à la fois un switch du VLAN {odd} et une machine de ce VLAN
(c'est le pont qui répond aux ARP). L'évaluation vérifie les ports des ponts `brodd`, que les
adresses `{b1_odd}` / `{b2_odd}` sont sur `brodd` (et non sur `eth0.{odd}`), le `ping` de `b1` vers `b2`
et ceux de `m1` vers `m3` et `m5`.
""").format(cmds=_lines(self.net_scheme.cmds_brodd('b1')), b1_odd=d.ips.b1_odd, b2_odd=d.ips.b2_odd, odd=VLAN_ODD)),
        )

        self.add_grade_element(
            title=no_tr("breven_ports"), max_grade=4, grade_part=part2,
            grade=sum(2 * int(_plain_bridge_has(links[m], 'breven', 'eth2', f"eth0.{VLAN_EVEN}")) for m in ('b1', 'b2')),
            description=tr("pont breven, sans vlan_filtering, avec les ports eth2 et eth0.{even} sur b1 et sur b2").format(even=VLAN_EVEN),
            hints=question3,
        )
        self.add_grade_element(
            title=no_tr("even_connectivity"), max_grade=2, grade_part=part2,
            grade=int(p['m2_m4']) + int(p['m2_m6']),
            description=tr("m2 joint m4 et m6 (VLAN {even} prolongé par les ponts)").format(even=VLAN_EVEN),
            hints=question3,
        )
        self.add_grade_element(
            title=no_tr("brodd_ports"), max_grade=4, grade_part=part2,
            grade=sum(2 * int(_plain_bridge_has(links[m], 'brodd', 'eth1', f"eth0.{VLAN_ODD}")) for m in ('b1', 'b2')),
            description=tr("pont brodd, sans vlan_filtering, avec les ports eth1 et eth0.{odd} sur b1 et sur b2").format(odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("brodd_addresses"), max_grade=4, grade_part=part2,
            grade=sum(2 * int(interface_of_address(addrs[m], getattr(d.ips, m + '_odd')) == 'brodd'
                              and not addresses_of(addrs[m], f"eth0.{VLAN_ODD}")) for m in ('b1', 'b2')),
            description=tr("{b1_odd} sur brodd de b1 et {b2_odd} sur brodd de b2, plus rien sur eth0.{odd}").format(
                b1_odd=d.ips.b1_odd.ip, b2_odd=d.ips.b2_odd.ip, odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("odd_connectivity"), max_grade=2, grade_part=part2,
            grade=int(p['m1_m3']) + int(p['m1_m5']),
            description=tr("m1 joint m3 et m5 (VLAN {odd} prolongé par les ponts)").format(odd=VLAN_ODD),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 3 — router on a stick and NAT (questions 5 and 6)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Routeur « on a stick » et NAT (questions 5 et 6)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("router relie les deux VLAN"),
            hash="1ca2c63580242dfc",
            description=tr("""
Ajoutez les VLAN {odd} et {even} sur `router` (sous-interfaces `eth1.{odd}` et `eth1.{even}` de
son port trunk `eth1`) et donnez-lui les adresses `{router_odd}` et `{router_even}`, afin que
`router` puisse joindre les machines `m1` à `m6`. Activez le routage sur `router` (de façon
volatile : `sysctl -w net.ipv4.ip_forward=1`) et vérifiez que **toutes** les machines `m1` à `m6`
sont joignables entre elles (par exemple `ping {m2}` depuis `m1`, `ping {m6}` depuis `m3`).
Observez avec `tcpdump -e -n -i eth1` sur `router` l'aller et le retour d'un ping inter-VLAN :
les deux trames passent par le même câble, avec des étiquettes différentes.
""").format(odd=VLAN_ODD, even=VLAN_EVEN, router_odd=d.ips.router_odd, router_even=d.ips.router_even,
            m2=d.ips.m2.ip, m6=d.ips.m6.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:router-on-a-stick@@ donne les commandes pour deux autres VLAN : une
sous-interface par VLAN sur l'interface branchée au trunk (ici `eth1`), puis `ip_forward`.
"""))
            + hint(tr("""
**Indice 2.**

- Les adresses vont sur `eth1.{odd}` et `eth1.{even}`, pas sur `eth1`, qui garde la sienne sur `trunk` ;
  les deux sous-interfaces sont à activer (`up`).
- Procédez en deux temps : `router` doit d'abord joindre lui-même `m1` et `m2` ; ensuite seulement,
  essayez de `m1` à `m2`.
- Si `router` joint `m1` et `m2` mais que `m1` ne joint pas `m2`, c'est le routage :
  `sysctl net.ipv4.ip_forward` doit donner 1.
- Les machines `m1` à `m6` n'ont pas à être modifiées : `ip route` y montre déjà `router` comme
  passerelle.
""").format(odd=VLAN_ODD, even=VLAN_EVEN), level=2)
            + hint(tr("""
**Indice 3.** Sur `router` :

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```
""").format(cmds=_lines(self.net_scheme.cmds_router_vlans('router'))), level=3)
            + instructor(tr("""
**Solution.** Sur `router` :

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```

Les machines `m1` à `m6` ont déjà `{router_odd}` / `{router_even}` comme route par défaut. L'évaluation
vérifie les sous-interfaces et leurs adresses, `ip_forward`, et des `ping` de `m1` vers `m2` et de `m3`
vers `m6`.
""").format(cmds=_lines(self.net_scheme.cmds_router_vlans('router')), router_odd=d.ips.router_odd.ip,
            router_even=d.ips.router_even.ip)),
        )
        question5 = self.last_question_hash

        self.question_dummy(
            section=self.section(0),
            title=tr("NAT source sur router"),
            hash="f8eb9acd04d10126",
            description=tr("""
Mettez en place sur `router` la traduction d'adresses source (NAT source, *masquerade*, section @@ref:nat@@
des Informations) afin que le trafic provenant des réseaux internes semble provenir de `router`
(`{router_ext}`). Vérifiez que les machines `m1` à `m6` peuvent joindre `ext1` (`{ext1}`) et
`ext2` (`{ext2}`) : `curl http://ext1/` depuis `m5` doit afficher `CLIENT_IP={router_ext}`.
Pourquoi ne pouvaient-elles pas les joindre avant le NAT, alors que `router` routait déjà ?
""").format(router_ext=d.ips.router_ext.ip, ext1=d.ips.ext1.ip, ext2=d.ips.ext2.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:nat@@ donne la règle avec `iptables` et avec `nft` (une seule des deux
suffit), et ce que `CLIENT_IP` permet de vérifier.
"""))
            + hint(tr("""
**Indice 2.**

- L'interface de la règle est celle par laquelle les paquets **sortent** vers `ext` : regardez
  `ip -br address` sur `router`.
- `iptables -t nat -S` doit montrer la règle dans `POSTROUTING`. Une règle fausse reste active à côté de
  la bonne : retirez-la avec les mêmes mots et `-D` au lieu de `-A`.
- Pour la dernière question, comparez avant et après la règle ce que voit `tcpdump -n -i eth0 icmp` sur
  `ext1` pendant un ping de `m5`, et lisez `ip route` sur `ext1`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `router` :

```
{cmd}
```

puis, sur `m5`, `curl http://ext1/`.
""").format(cmd=self.net_scheme.cmds_forward_nat()[1]), level=3)
            + instructor(tr("""
**Solution.** Sur `router` : `iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE` (ou
`nft add table ip nat ; nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}' ;
nft add rule ip nat postrouting oifname "eth0" masquerade`). Sans NAT, `ext1` recevait les paquets de
`{m5}` mais ne savait pas répondre : il n'a aucune route vers `{odd}` (et aucune route par défaut).
L'évaluation lit `CLIENT_IP` sur `ext1` / `ext2` depuis `m5`, `m2` et `m1` : `{router_ext}`.
""").format(m5=d.ips.m5.ip, odd=d.nets.odd, router_ext=d.ips.router_ext.ip)),
        )

        self.add_grade_element(
            title=no_tr("router_vlan_interfaces"), max_grade=4, grade_part=part3,
            grade=int(_has_vlan(links['router'], f"eth1.{VLAN_ODD}", 'eth1', VLAN_ODD))
                  + int(interface_of_address(addrs['router'], d.ips.router_odd) == f"eth1.{VLAN_ODD}")
                  + int(_has_vlan(links['router'], f"eth1.{VLAN_EVEN}", 'eth1', VLAN_EVEN))
                  + int(interface_of_address(addrs['router'], d.ips.router_even) == f"eth1.{VLAN_EVEN}"),
            description=tr("eth1.{odd} ({router_odd}) et eth1.{even} ({router_even}) sur router").format(
                odd=VLAN_ODD, router_odd=d.ips.router_odd.ip, even=VLAN_EVEN, router_even=d.ips.router_even.ip),
            hints=question5,
        )
        self.add_grade_element(
            title=no_tr("router_forwarding"), max_grade=2, grade_part=part3,
            grade=2 * int(forward['router']),
            description=tr("routage activé sur router (net.ipv4.ip_forward)"),
            hints=question5,
        )
        self.add_grade_element(
            title=no_tr("inter_vlan"), max_grade=4, grade_part=part3,
            grade=2 * int(p['m1_m2']) + 2 * int(p['m3_m6']),
            description=tr("m1 joint m2 et m3 joint m6 (routage entre les VLAN par router)"),
            hints=question5,
        )
        self.add_grade_element(
            title=no_tr("snat_router"), max_grade=6, grade_part=part3,
            grade=2 * int(_client_is(e['m5_ext1'], r1)) + 2 * int(_client_is(e['m2_ext1'], r1))
                  + 2 * int(_client_is(e['m1_ext2'], r1)),
            description=tr("ext1 et ext2 voient les requêtes de m5, m2 et m1 venir de router ({router_ext})").format(
                router_ext=d.ips.router_ext.ip),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 4 — a new machine on a free port (question 7)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Une nouvelle machine m9 (question 7)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("m9 sur un port libre du switch trunk"),
            hash="8913809b01ea8167",
            description=tr("""
La machine `m9` est branchée sur un port libre du switch `trunk`, dans le VLAN par défaut, et
n'est pas configurée. Donnez-lui l'adresse `{m9}` et la passerelle par défaut de ce réseau
(`{router_odd}`). Elle ne joint encore personne : ses trames, sans étiquette, restent dans le
VLAN par défaut du switch.

Ouvrez la console du switch `trunk` (onglet *Réseaux*), trouvez le numéro du port de `m9` avec
`port/print` (ligne `kathara m9:eth0`) et placez ce port dans le VLAN {odd} :

```
port/setvlan <port> {odd}
```

Vérifiez avec `vlan/print` que le port est bien dans le VLAN {odd} (`tagged=0` : port d'accès),
puis que `m9` joint `m1` (même VLAN), `m2` (par `router`) et `ext1` (par le NAT).
""").format(m9=d.ips.m9, router_odd=d.ips.router_odd.ip, odd=VLAN_ODD)
            + hint(tr("""
**Indice 1.** La console du switch et ses commandes sont dans la section @@ref:switch@@ ; la différence
entre un port d'accès et un port trunk, dans la section @@ref:vlans@@.
"""))
            + hint(tr("""
**Indice 2.**

- Dans `port/print`, le numéro est sur la ligne `Port …` qui précède `kathara m9:eth0`. Vérifiez-le
  avant `port/setvlan` : le port de `b1` placé par erreur dans le VLAN {odd} couperait `b1` du réseau
  `trunk` (`port/setvlan <port> 0` le remet).
- C'est bien `port/setvlan` qu'il faut, et non `vlan/addport`, qui ferait du port un trunk : `m9` ne
  sait pas lire les étiquettes, elle n'a que `eth0`.
- Tant que le port est dans le mauvais VLAN, `ping` répond `Destination Host Unreachable` depuis `m9`
  elle-même, même si son adresse est juste.
- Vérifiez de proche en proche : `m1` (même VLAN), puis `m2` (par `router`), puis `ext1`.
""").format(odd=VLAN_ODD), level=2)
            + hint(tr("""
**Indice 3.** Sur `m9` :

```
{cmds}```

Dans la console du switch `trunk`, `port/print`, puis, avec le numéro de la ligne `Port …` qui précède
`kathara m9:eth0` :

```
port/setvlan <port> {odd}
```
""").format(cmds=_lines(self.net_scheme.cmds_m9()), odd=VLAN_ODD), level=3)
            + instructor(tr("""
**Solution.** Sur `m9` :

```
{cmds}```

puis sur la console du switch `port/setvlan N {odd}` (N lu dans `port/print` ; l'état `final` écrit
`port/setvlan @m9 {odd}`, le numéro étant résolu par SRE). Le port devient un port d'accès du VLAN
{odd} : le switch étiquette {odd} les trames de `m9` vers les trunks et désétiquette celles qui lui
reviennent. L'évaluation lit le VLAN du port de `m9` sur le switch (`port/allprint`), l'adresse et
la route de `m9`, puis des `ping` vers `m1` et `m2` et `CLIENT_IP` sur `ext1`.
""").format(cmds=_lines(self.net_scheme.cmds_m9()), odd=VLAN_ODD)),
        )

        self.add_grade_element(
            title=no_tr("m9_port_vlan"), max_grade=5, grade_part=part4,
            grade=5 * int(m9_port.get('vlan') == VLAN_ODD and not m9_port.get('tagged_vlans')),
            description=tr("sur le switch trunk, le port de m9 est un port d'accès du VLAN {odd}").format(odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("m9_config"), max_grade=2, grade_part=part4,
            grade=int(interface_of_address(addrs['m9'], d.ips.m9) == 'eth0')
                  + int(routes['m9'].get(('0.0.0.0', 0), ('',))[0] == str(d.ips.router_odd.ip)),
            description=tr("m9 : adresse {m9} sur eth0, route par défaut via {router_odd}").format(
                m9=d.ips.m9.ip, router_odd=d.ips.router_odd.ip),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("m9_connectivity"), max_grade=5, grade_part=part4,
            grade=2 * int(p['m9_m1']) + 2 * int(p['m9_m2']) + int(_client_is(e['m9_ext1'], r1)),
            description=tr("m9 joint m1 (même VLAN), m2 (par router) et ext1 (par le NAT de router)"),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 5 — the VLAN-aware bridge of b3 (questions 8 and 9)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"),
                                    tr("Partie 5 — Un seul pont pour les deux VLAN : b3 et bridge vlan (questions 8 et 9)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("b3 : un seul pont pour les deux VLAN"),
            hash="a22291b0f00a6399",
            description=tr("""
`b3` est branchée comme `b1` : `eth0` sur un port trunk du switch `trunk` (VLAN {odd} et {even} étiquetés),
`eth1` vers `m7` (`{m7}`, VLAN {odd}), `eth2` vers `m8` (`{m8}`, VLAN {even}). `m7` et `m8` sont déjà
configurées ; sur `b3`, rien ne l'est.

Cette fois, **ni sous-interface sur `eth0`, ni pont par VLAN** : créez sur `b3` un seul pont, nommé
**`br0`**, qui gère lui-même les VLAN (section @@ref:vlan-aware-bridge@@ des Informations), avec `eth0`,
`eth1` et `eth2` comme ports. Réglez ensuite les VLAN de chaque port avec `bridge vlan` :

- `eth0` : port trunk, VLAN {odd} et {even} étiquetés (ses trames sans étiquette restent dans le VLAN 1) ;
- `eth1` : port d'accès du VLAN {odd}, et d'aucun autre ;
- `eth2` : port d'accès du VLAN {even}, et d'aucun autre.

Relisez votre configuration avec `bridge vlan show`, puis vérifiez que `m7` joint `m1` (`{m1}`), que
`m8` joint `m2` (`{m2}`) et que `m7` joint `m8` par `router`. Regardez enfin `bridge fdb show br br0` :
pourquoi l'adresse MAC de l'interface `eth1` de `router` y est-elle présente dans les deux VLAN ?
""").format(odd=VLAN_ODD, even=VLAN_EVEN, m7=d.ips.m7.ip, m8=d.ips.m8.ip, m1=d.ips.m1.ip, m2=d.ips.m2.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:vlan-aware-bridge@@ donne les commandes dans l'ordre, pour un autre VLAN :
le pont, ses ports, puis les VLAN de chaque port. Elle dit aussi à quoi servent `pvid` et `untagged`.
"""))
            + hint(tr("""
**Indice 2.**

- `ip -d link show br0` doit afficher `vlan_filtering 1`. S'il vaut 0, `bridge vlan show` montre bien vos
  réglages, mais le pont n'en tient pas compte : `ip link set br0 type bridge vlan_filtering 1`.
- Dans `bridge vlan show`, `eth0` a trois VLAN (1, {odd} et {even}, les deux derniers sans aucun mot à
  côté) ; `eth1` et `eth2` n'en ont qu'un, suivi de `PVID Egress Untagged`. Si le VLAN 1 y est encore,
  retirez-le avec `bridge vlan del`.
- `pvid` oublié sur `eth1` : les trames de `m7` n'entrent pas dans le VLAN {odd}. `untagged` oublié :
  `m7` reçoit des trames étiquetées, qu'elle ignore. Dans les deux cas, le ping échoue.
- Pas de `eth0.{odd}` sur `b3`, même inactive : elle prendrait les trames du VLAN {odd} avant le pont.
- Pour trouver où les trames s'arrêtent, `tcpdump -e -n -i eth0 arp` sur `b3` pendant le ping de `m7` :
  la requête doit sortir avec `vlan {odd}`.
""").format(odd=VLAN_ODD, even=VLAN_EVEN), level=2)
            + hint(tr("""
**Indice 3.** Sur `b3` :

```
{cmds}```

puis `ping {m1}` sur `m7` et `ping {m2}` sur `m8`.
""").format(cmds=_lines(self.net_scheme.cmds_b3_bridge()), m1=d.ips.m1.ip, m2=d.ips.m2.ip), level=3)
            + instructor(tr("""
**Solution.** Sur `b3` :

```
{cmds}```

Les trames de `m7` entrent sans étiquette par `eth1`, le pont les place dans le VLAN {odd} (`pvid`) et les
envoie étiquetées {odd} par `eth0` ; au retour, il retire l'étiquette à la sortie de `eth1` (`untagged`).
`b1` fait la même chose avec deux ponts et deux sous-interfaces, et les deux méthodes communiquent : sur
le câble, les trames sont les mêmes. `router` a une seule adresse MAC pour `eth1.{odd}` et `eth1.{even}`
(celle de `eth1`) : le pont l'apprend dans chacun des deux VLAN, car il tient sa table par VLAN.

L'évaluation lit `ip -d link` (pont `br0` actif, `vlan_filtering 1`, ses trois ports, aucune sous-interface
VLAN sur eux) et `bridge vlan show` (VLAN de `eth0`, `eth1`, `eth2`), puis fait un `ping` de `m7` vers `m1`
et de `m8` vers `m2` ; ces deux derniers points demandent le pont ci-dessus.
""").format(cmds=_lines(self.net_scheme.cmds_b3_bridge()), odd=VLAN_ODD, even=VLAN_EVEN)),
        )
        question8 = self.last_question_hash

        self.question_dummy(
            section=self.section(0),
            title=tr("Les adresses de b3 sur son pont"),
            hash="64127ad432a574f2",
            description=tr("""
`b3` commute les trames de `m7` et de `m8`, mais n'a elle-même aucune adresse. Donnez-lui, sur son pont :

- `{b3_trunk}` sur le réseau `trunk`, dont les trames circulent sans étiquette ;
- `{b3_odd}` dans le VLAN {odd}, sur une sous-interface `br0.{odd}` **du pont** (et non de `eth0`).

Vérifiez que `b3` joint `router` sur le réseau `trunk` (`{router_trunk}`), puis `b1` (`{b1_odd}`) et `m7`
(`{m7}`) dans le VLAN {odd}. Si la seconde adresse ne joint personne, relisez la ligne `br0` de
`bridge vlan show` : la machine n'est peut-être pas dans ce VLAN.
""").format(b3_trunk=d.ips.b3_trunk, b3_odd=d.ips.b3_odd, odd=VLAN_ODD, router_trunk=d.ips.router_trunk.ip,
            b1_odd=d.ips.b1_odd.ip, m7=d.ips.m7.ip)
            + hint(tr("""
**Indice 1.** La fin de la section @@ref:vlan-aware-bridge@@ traite les deux cas : une adresse dans le VLAN
des trames sans étiquette, et une adresse dans un autre VLAN.
"""))
            + hint(tr("""
**Indice 2.**

- Une adresse posée sur `eth0` ne servirait à rien : `eth0` est un port du pont, ses trames vont à `br0`.
- `bridge vlan add dev br0 …` demande le mot-clé `self`, sinon la réponse est `RTNETLINK answers:
  Operation not supported` : `br0` est le pont lui-même, et non l'un de ses ports.
- `bridge vlan show` doit donner deux VLAN à `br0` : `1 PVID Egress Untagged` et {odd}, sans `untagged`
  pour ce dernier (`br0.{odd}` attend des trames étiquetées).
- `br0.{odd}` est créée inactive : `ip link set br0.{odd} up`.
""").format(odd=VLAN_ODD), level=2)
            + hint(tr("""
**Indice 3.** Sur `b3` :

```
{cmds}```

puis `ping {router_trunk}` et `ping {b1_odd}`.
""").format(cmds=_lines(self.net_scheme.cmds_b3_addresses()), router_trunk=d.ips.router_trunk.ip,
                  b1_odd=d.ips.b1_odd.ip), level=3)
            + instructor(tr("""
**Solution.** Sur `b3` :

```
{cmds}```

`br0` est à la fois le pont et l'interface par laquelle `b3` y est reliée. Dans le VLAN 1, elle reçoit
les trames sans étiquette : l'adresse du réseau `trunk` se pose directement dessus. Dans le VLAN {odd}
(`self`), le pont lui livre des trames étiquetées {odd}, que `br0.{odd}` désétiquette. Sur `b1`, il n'y a
rien de tel à faire : le pont `brodd` ne porte qu'un VLAN, sans étiquette.

L'évaluation lit l'adresse de `br0` et celle de `br0.{odd}` (`ip addr`, `ip -d link`), la ligne `br0` de
`bridge vlan show`, puis fait un `ping` de `b3` vers `router` (`{router_trunk}`) et vers `b1` (`{b1_odd}`).
""").format(cmds=_lines(self.net_scheme.cmds_b3_addresses()), odd=VLAN_ODD,
            router_trunk=d.ips.router_trunk.ip, b1_odd=d.ips.b1_odd.ip)),
        )

        # The points on what the machines reach need the bridge the question asks for: sub-interfaces
        # and one bridge per VLAN, the method of b1, would give the same pings.
        b3_bridge = _vlan_aware_bridge_has(links['b3'], B3_BRIDGE, 'eth0', 'eth1', 'eth2')
        b3_odd_link = f"{B3_BRIDGE}.{VLAN_ODD}"
        self.add_grade_element(
            title=no_tr("b3_bridge"), max_grade=3, grade_part=part5,
            grade=3 * int(b3_bridge),
            description=tr("b3 : un seul pont br0, actif, avec vlan_filtering et les ports eth0, eth1, eth2, sans sous-interface VLAN sur ses ports"),
            hints=question8,
        )
        self.add_grade_element(
            title=no_tr("b3_trunk_port"), max_grade=4, grade_part=part5,
            grade=sum(2 * int(is_tagged_port(b3_vlans, 'eth0', vid)) for vid in (VLAN_ODD, VLAN_EVEN)),
            description=tr("bridge vlan : eth0 de b3 transporte les VLAN {odd} et {even} étiquetés").format(odd=VLAN_ODD, even=VLAN_EVEN),
            hints=question8,
        )
        self.add_grade_element(
            title=no_tr("b3_access_ports"), max_grade=4, grade_part=part5,
            grade=2 * int(is_access_port(b3_vlans, 'eth1', VLAN_ODD)) + 2 * int(is_access_port(b3_vlans, 'eth2', VLAN_EVEN)),
            description=tr("bridge vlan : eth1 de b3 est un port d'accès du VLAN {odd} seul, eth2 du VLAN {even} seul").format(odd=VLAN_ODD, even=VLAN_EVEN),
            hints=question8,
        )
        self.add_grade_element(
            title=no_tr("b3_connectivity"), max_grade=4, grade_part=part5,
            grade=2 * int(b3_bridge and p['m7_m1']) + 2 * int(b3_bridge and p['m8_m2']),
            description=tr("m7 joint m1 (VLAN {odd}) et m8 joint m2 (VLAN {even}) par le pont br0 de b3").format(odd=VLAN_ODD, even=VLAN_EVEN),
            hints=question8,
        )
        self.add_grade_element(
            title=no_tr("b3_addresses"), max_grade=3, grade_part=part5,
            grade=int(interface_of_address(addrs['b3'], d.ips.b3_trunk) == B3_BRIDGE)
                  + int(VLAN_ODD in b3_vlans.get(B3_BRIDGE, {}))
                  + int(interface_of_address(addrs['b3'], d.ips.b3_odd) == b3_odd_link
                        and _has_vlan(links['b3'], b3_odd_link, B3_BRIDGE, VLAN_ODD)),
            description=tr("b3 : {b3_trunk} sur br0, br0 membre du VLAN {odd} (self), {b3_odd} sur br0.{odd}").format(
                b3_trunk=d.ips.b3_trunk.ip, b3_odd=d.ips.b3_odd.ip, odd=VLAN_ODD),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("b3_reachable"), max_grade=2, grade_part=part5,
            grade=int(b3_bridge and p['b3_router_trunk']) + int(b3_bridge and p['b3_b1_odd']),
            description=tr("par son pont br0, b3 joint router sur le réseau trunk et b1 dans le VLAN {odd}").format(odd=VLAN_ODD),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 6 — the brouter (question 10)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Brouter sur b2 (question 10)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Brouter sur b2"),
            hash="4f563a1d8d0fe622",
            description=tr("""
On veut changer la configuration de `b2` afin que le trafic provenant de `m3` sorte vers
l'extérieur par `router2` et non par `router` comme celui de `m5` et des autres machines, **sans
toucher à la configuration de `m3`** (qui garde `router` comme passerelle).

**(a)** Activez le routage sur `router2` et mettez-y en place le NAT source, comme sur `router`.
Changez la **route par défaut de `b2`** pour que le trafic émis par `b2` soit routé par
`router2` (`{router2_trunk}`, sur le réseau `trunk`). Testez avec `curl http://ext1/` depuis `b2`
(`CLIENT_IP={router2_ext}`) et depuis `m3` (toujours `{router_ext}`).

**(b)** Configurez `router2` de la même façon que `router` : sous-interfaces `eth1.{odd}` et
`eth1.{even}` avec les adresses `{router2_odd}` et `{router2_even}`. Vérifiez que `router2` est
joignable depuis `m3` et depuis `m4`.

**(c)** Lisez la section @@ref:brouter@@ des Informations. Activez le routage sur `b2`, puis ajoutez sur `b2`
une règle nftables (famille `bridge`, hook `prerouting`) pour que les paquets IPv4 provenant de
`m3` (`{m3}`) soient **routés** par `b2` au lieu d'être pontés. Vérifiez par `curl http://ext1/`
que le trafic de `m3` sort maintenant par `router2` (`CLIENT_IP={router2_ext}`) alors que celui
de `m5` sort toujours par `router`. Comment les réponses de `ext1` reviennent-elles à `m3` ?

**(d)** Ajoutez sur `b2` une règle pour que les paquets IPv4 arrivant par l'interface `eth1`, à
destination de `ext2` (`{ext2}`) et utilisant TCP vers le port **8080**, soient eux aussi routés
via `router2`. Vérifiez votre configuration avec `curl` depuis `m5` et depuis `m4` vers les ports
80 et 8080 de `ext1` et de `ext2` : seules les requêtes de `m5` vers `ext2:8080` doivent sortir
par `router2`.
""").format(router2_trunk=d.ips.router2_trunk.ip, router2_ext=d.ips.router2_ext.ip, router_ext=d.ips.router_ext.ip,
            odd=VLAN_ODD, even=VLAN_EVEN, router2_odd=d.ips.router2_odd, router2_even=d.ips.router2_even,
            m3=d.ips.m3.ip, ext2=d.ips.ext2.ip)
            + hint(tr("""
**Indice 1.** Pour (a) et (b), reprenez vos commandes de `router` (sections @@ref:nat@@ et
@@ref:router-on-a-stick@@). Pour (c) et (d), la section @@ref:brouter@@ donne la table, la chaîne, une
règle complète pour une adresse source, et la liste des autres critères.
"""))
            + hint(tr("""
**Indice 2.**

- (a) `b2` a déjà une route par défaut : `ip route replace`, car `ip route add` répond
  `RTNETLINK answers: File exists`.
- (c) L'adresse MAC à écrire est celle du pont par lequel passent les trames de `m3`, sur `b2`. Il faut
  les **deux** actions, `meta pkttype set host` et `ether daddr set`, et une chaîne du hook
  `prerouting`.
- `curl` bloqué sur `m3` une fois la règle en place : `net.ipv4.ip_forward` est à 0 sur `b2`, ou
  `meta pkttype set host` manque. `CLIENT_IP` inchangé : la règle n'attrape rien, ou `ether daddr set`
  manque. Relisez `nft list ruleset`.
- (d) Trois critères à la fois : l'interface d'entrée, l'adresse de destination, le port TCP de
  destination. Une règle fausse s'efface avec `nft flush table bridge brouter`, qui vide aussi la bonne.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `router2`, pour (a) et (b) :

```
{router2}```

Sur `b2`, la route par défaut de (a), puis (c) et (d) :

```
{b2}```
""").format(router2=_lines(self.net_scheme.cmds_forward_nat() +
                  self.net_scheme.cmds_router_vlans('router2')),
                  b2=_lines(self.net_scheme.cmds_b2_default_route() + self.net_scheme.cmds_brouter())), level=3)
            + instructor(tr("""
**Solution.** (a) Sur `router2` : `sysctl -w net.ipv4.ip_forward=1` et
`iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE` ; sur `b2` : `{b2_route}`.

(b) Sur `router2` :

```
{router2}```

(c) et (d) Sur `b2` :

```
{brouter}```

La première règle réécrit l'adresse MAC de destination des trames de `m3` avec celle du pont
`brodd` et les marque `host` : le pont les livre à la pile IP de `b2`, qui les route par sa
route par défaut (`router2`), qui fait le NAT. Les réponses reviennent de `router2` par sa
sous-interface `eth1.{odd}` (il connaît `{odd_net}`) : trames étiquetées {odd} vers `b2`,
désétiquetées sur `eth0.{odd}` et pontées vers `eth1` et `m3` sans passer par la couche IP de
`b2`. Avec la seconde règle, seules les requêtes de `m5` vers `ext2:8080` sortent par
`router2` ; `m4` entre par `eth2` et n'est jamais concernée.

L'évaluation lit `ip_forward` de `router2` et `b2`, la route par défaut de `b2`, les règles de la
famille `bridge` dans `nft list ruleset` (une règle `meta pkttype set host` + `ether daddr set`
couvrant `{m3}` ou l'adresse MAC de `m3`, une autre `ip daddr {ext2} tcp dport 8080`), des `ping` de
`m3` / `m4` vers `router2`, et `CLIENT_IP` sur `ext1` / `ext2` depuis `b2`, `m3`, `m5` (ports 80 et 8080)
et `m4`. Les points pour ce qui doit continuer à sortir par `router` ne comptent qu'une fois détourné le
trafic de `m3` (c) ou celui de `m5` vers `ext2:8080` (d) : sans brouter, tout sort déjà par `router`.
""").format(b2_route=self.net_scheme.cmds_b2_default_route()[0], router2=_lines(self.net_scheme.cmds_router_vlans('router2')),
            brouter=_lines(self.net_scheme.cmds_brouter()), odd=VLAN_ODD, odd_net=d.nets.odd, m3=d.ips.m3.ip, ext2=d.ips.ext2.ip)),
        )

        self.add_grade_element(
            title=no_tr("router2_nat"), max_grade=4, grade_part=part6,
            grade=int(forward['router2']) + 3 * int(_client_is(e['b2_ext1'], r2)),
            description=tr("router2 route et masque : ext1 voit les requêtes de b2 venir de {router2_ext}").format(
                router2_ext=d.ips.router2_ext.ip),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("b2_default_route"), max_grade=2, grade_part=part6,
            grade=2 * int(routes['b2'].get(('0.0.0.0', 0), ('',))[0] == str(d.ips.router2_trunk.ip)),
            description=tr("route par défaut de b2 via router2 ({router2_trunk})").format(router2_trunk=d.ips.router2_trunk.ip),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("router2_vlan_interfaces"), max_grade=4, grade_part=part6,
            grade=int(_has_vlan(links['router2'], f"eth1.{VLAN_ODD}", 'eth1', VLAN_ODD) and p['m3_router2'])
                  + int(interface_of_address(addrs['router2'], d.ips.router2_odd) == f"eth1.{VLAN_ODD}")
                  + int(_has_vlan(links['router2'], f"eth1.{VLAN_EVEN}", 'eth1', VLAN_EVEN) and p['m4_router2'])
                  + int(interface_of_address(addrs['router2'], d.ips.router2_even) == f"eth1.{VLAN_EVEN}"),
            description=tr("eth1.{odd} ({router2_odd}) et eth1.{even} ({router2_even}) sur router2, joignables depuis m3 et m4").format(
                odd=VLAN_ODD, router2_odd=d.ips.router2_odd.ip, even=VLAN_EVEN, router2_even=d.ips.router2_even.ip),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("b2_forwarding"), max_grade=1, grade_part=part6,
            grade=int(forward['b2']),
            description=tr("routage activé sur b2"),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("brouter_m3"), max_grade=6, grade_part=part6,
            grade=4 * int(m3_diverted) + 2 * int(m3_diverted and _client_is(e['m5_ext1'], r1)),
            description=tr("ext1 voit les requêtes de m3 venir de router2 et celles de m5 de router"),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("brouter_rules"), max_grade=2, grade_part=part6,
            grade=int(bool(broute_rules_for(broute, src=d.ips.m3, src_mac=mac_m3)))
                  + int(bool(broute_rules_for(broute, dst=d.ips.ext2, dport=HTTP_PORTS[1]))),
            description=tr("règles nftables de la famille bridge sur b2 : paquets de m3, paquets vers ext2 port 8080"),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("brouter_port_8080"), max_grade=9, grade_part=part6,
            grade=int(port_diverted) * (4 + 2 * int(_client_is(e['m5_ext2'], r1))
                                        + 2 * int(_client_is(e['m5_ext1_alt'], r1)) + int(_client_is(e['m4_ext2_alt'], r1))),
            description=tr("depuis m5, seul ext2:8080 est joint par router2 (ext2:80 et ext1:8080 par router) ; m4 vers ext2:8080 par router"),
            hints=self.last_question_hash,
        )

        # =====================================================================
        # Part 7 — the TTL (question 11)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — TTL (question 11)"))

        q11_answers = {"ttl_m5": str(DEFAULT_TTL - 1), "ttl_m3": str(DEFAULT_TTL - 2), "routers_m3": ' '.join(ROUTERS_M3),
                      "ttl_m5_after": str(d.ttl_m5 - 1)}
        q11 = self.question_form(
            section=self.section(0),
            title=tr("Impact du brouter sur le TTL"),
            hash="06b8d2c000f09c49",
            description=tr("""
**(a)** Lancez sur `ext1` une capture des paquets TCP reçus (`tcpdump -n -v -i eth0 tcp`,
`tshark -i eth0 -V` ou Wireshark) et faites des requêtes `curl http://ext1/` depuis `m3` et
depuis `m5` (la page affiche aussi `TTL=`). Regardez le **TTL** des paquets semblant provenir de
`router` (requêtes de `m5`) et de `router2` (requêtes de `m3`). Que constatez-vous ?
""")
            + hint(tr("""
**Indice 1.** Le rôle du TTL, sa valeur de départ sous Linux et la façon de le lire dans une capture
sont au début de la section @@ref:ttl@@.
"""))
            + hint(tr("""
**Indice 2.**

- Avant de mesurer, vérifiez que `CLIENT_IP` est différent pour `m3` et pour `m5` : sinon le brouter de
  la question 10 ne détourne pas les paquets de `m3`.
- Dans la capture, ne lisez que les paquets **reçus** par `ext1` : ses propres réponses partent avec
  leur TTL à elles.
- Comptez, pour chacune des deux machines, les équipements traversés qui **routent** le paquet, et ceux
  qui le commutent seulement.
"""), level=2)
            + tr("""
- TTL des paquets de `m5` arrivant sur `ext1` : @@{ttl_m5:[0-9]+}@@
- TTL des paquets de `m3` arrivant sur `ext1` : @@{ttl_m3:[0-9]+}@@
- machines qui **routent** les paquets de `m3` jusqu'à `ext1`, dans l'ordre du trajet (leurs noms, séparés par des espaces) : @@{routers_m3:[A-Za-z0-9 ,]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux TTL sont la ligne `TTL=` de `curl http://ext1/`, lancé sur `m5` puis sur `m3` ; à
relever **avant** (b) et (c). Pour le trajet, la section @@ref:ttl@@ dit quels équipements touchent au
TTL, et la section @@ref:brouter@@ ce que devient un paquet détourné : le nombre de machines à nommer est
ce que le TTL a perdu en route.
"""))
            + tr("""
**(b)** Sur `b2`, ajoutez avec `iptables` une règle dans la table `mangle` pour que tous les
paquets qui transitent par `b2` et proviennent de `m3` (`{m3}`) aient leur TTL **augmenté de 1**
(cible `TTL`, voir `man iptables-extensions` et la section @@ref:ttl@@ des Informations). Vérifiez sur
`ext1` que les paquets provenant de `m3` et ceux provenant de `m5` ont de nouveau le même TTL.
*Remarque* : il est dangereux en général d'augmenter le TTL ainsi (paquets tournant
indéfiniment en cas de boucle) !

**(c)** Sur `m5`, changez par `sysctl -w net.ipv4.ip_default_ttl={ttl_m5}` le TTL des paquets
émis par défaut (`sysctl -a` affiche l'ensemble des paramètres du noyau et leurs valeurs). Quel
est à présent le TTL des paquets arrivant sur `ext1` provenant d'une requête web de `m5` ?
""").format(m3=d.ips.m3.ip, ttl_m5=d.ttl_m5)
            + hint(tr("""
**Indice 1.** La règle de la table `mangle` et le paramètre `net.ipv4.ip_default_ttl` sont dans la
section @@ref:ttl@@.
"""))
            + hint(tr("""
**Indice 2.**

- (b) La règle va sur `b2`, avec l'adresse de `m3` en source. Faites la vérification avant (c), qui
  change le TTL des paquets de `m5`.
- Taper deux fois la commande ajoute deux règles, et le TTL augmente deux fois : `iptables -t mangle -S`
  doit n'en montrer qu'une (`-D` avec les mêmes mots en retire une).
- (c) `sysctl -w` se tape sur `m5`, et non sur `ext1` ni sur un routeur : c'est l'émetteur qui choisit
  le TTL de départ.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `b2` :

```
{ttl_rule}
```

Sur `m5` :

```
{default_ttl}
```

puis `curl http://ext1/` sur `m3` et sur `m5` : la ligne `TTL=`.
""").format(ttl_rule=self.net_scheme.cmds_ttl()[0], default_ttl=self.net_scheme.cmds_default_ttl()[0]), level=3)
            + tr("""
- TTL des paquets de `m5` arrivant sur `ext1` après ce changement : @@{ttl_m5_after:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Relancez `curl http://ext1/` sur `m5` et lisez `TTL=`, ou calculez-le : la valeur de
départ que vous venez de fixer, et le nombre de routeurs entre `m5` et `ext1`.
"""))
            + instructor(tr("""
**Solution.** (a) Les paquets de `m5` arrivent avec un TTL de {ttl_m5} (émis à {default}, décrémenté par
`router`), ceux de `m3` avec {ttl_m3} : `b2` les **route** (un saut de plus), puis `router2`. Un pont ne
décrémente pas le TTL. (b) Sur `b2` : `{ttl_rule}` : les paquets de `m3` repartent avec {ttl_m5}
(la chaîne `PREROUTING` de la famille `ip` est traversée après le détournement, puis le routage retire 1).
(c) Sur `m5` : `{default_ttl}` : ses paquets arrivent sur `ext1` avec {ttl_m5_after}.

- Réponses : {ttl_m5} ; {ttl_m3} ; {routers_m3} ; {ttl_m5_after}.
- L'évaluation lit `TTL=` sur la page de `ext1` pour les requêtes de `m3` ({ttl_m5} avec la règle) et de `m5`
  ({ttl_m5_after}), `iptables -t mangle -S` sur `b2` (une cible `TTL --ttl-inc 1` pour `{m3}`) et
  `net.ipv4.ip_default_ttl` sur `m5` ({ttl_m5_value}).
""").format(ttl_m5=DEFAULT_TTL - 1, default=DEFAULT_TTL, ttl_m3=DEFAULT_TTL - 2, ttl_rule=self.net_scheme.cmds_ttl()[0],
            default_ttl=self.net_scheme.cmds_default_ttl()[0], ttl_m5_after=d.ttl_m5 - 1, m3=d.ips.m3.ip, ttl_m5_value=d.ttl_m5,
            routers_m3=' '.join(ROUTERS_M3))),
            cheat_answers={"final": q11_answers},
        )

        self.add_grade_element(
            title=no_tr("q_ttl_observed_typed"), max_grade=2, grade_part=part7,
            grade=int(_is_int(q11.get("ttl_m5"), DEFAULT_TTL - 1)) + int(_is_int(q11.get("ttl_m3"), DEFAULT_TTL - 2)),
            description=tr("TTL observés sur ext1 depuis m5 et depuis m3"),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("q_ttl_observed"), max_grade=3, grade_part=part7,
            grade=3 * int(_machines_named(q11.get("routers_m3"), HOST_PARTS) == ROUTERS_M3),
            description=tr("machines qui routent les paquets de m3 jusqu'à ext1"),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("ttl_increment"), max_grade=6, grade_part=part7,
            grade=4 * int(ttl_m3 == DEFAULT_TTL - 1 and _client_is(e['m3_ext1'], r2))
                  + 2 * int(any(rule['op'] == 'inc' and rule['value'] == 1 and (rule['src'] or '').startswith(str(d.ips.m3.ip))
                                for rule in mangle)),
            description=tr("les paquets de m3 arrivent sur ext1 avec un TTL de {ttl} grâce à une règle TTL --ttl-inc 1 sur b2").format(
                ttl=DEFAULT_TTL - 1),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("default_ttl_m5"), max_grade=4, grade_part=part7,
            grade=2 * int(default_ttl_m5 == d.ttl_m5) + 2 * int(ttl_m5 == d.ttl_m5 - 1 and _client_is(e['m5_ext1'], r1)),
            description=tr("net.ipv4.ip_default_ttl = {ttl_m5} sur m5 : ses paquets arrivent sur ext1 avec un TTL de {after}").format(
                ttl_m5=d.ttl_m5, after=d.ttl_m5 - 1),
            hints=self.last_question_hash,
        )
        self.add_grade_element(
            title=no_tr("q_ttl_after"), max_grade=1, grade_part=part7,
            grade=int(_is_int(q11.get("ttl_m5_after"), d.ttl_m5 - 1)),
            description=tr("TTL des paquets de m5 après le changement de ip_default_ttl"),
            hints=self.last_question_hash,
        )


_TRANSLATIONS = {'en': {
    "VLAN : 802.1Q, routeur « on a stick », ponts et brouter": "VLANs: 802.1Q, router on a stick, bridges and brouter",
    """**Adresses IP des réseaux :**
""": """**IP addresses of the networks:**
""",
    """@@{ip_choice:>Aléatoires, propres à cette instance>>>random|Celles du sujet : 192.168.11.0/24, 192.168.22.0/24, 10.10.10.0/24, 172.17.1.0/24>>>fixed}@@

""": """@@{ip_choice:>Random, specific to this instance>>>random|Those of the handout: 192.168.11.0/24, 192.168.22.0/24, 10.10.10.0/24, 172.17.1.0/24>>>fixed}@@

""",
    """Les numéros de machine sont les mêmes dans les deux cas (`m3` = `.3`, `b1` = `.101`, `router` = `.254`...).

""": """The machine numbers are the same in both cases (`m3` = `.3`, `b1` = `.101`, `router` = `.254`...).

""",
    "Démarrer le projet": "Start the project",
    """**Sommaire**
""": """**Contents**
""",
    "Rappels : hub, switch, domaine de diffusion": "Reminders: hub, switch, broadcast domain",
    """

Un **hub** répète chaque trame sur tous ses ports : toutes les machines voient tout le trafic.
Un **switch** (commutateur) apprend, pour chaque port, les adresses MAC des machines qui y sont
branchées (sa *table MAC*, ou table de commutation) et ne transmet une trame que sur le port de
son destinataire ; les trames de diffusion (*broadcast*, `ff:ff:ff:ff:ff:ff`, par exemple les
requêtes ARP) et celles dont le destinataire est inconnu sont envoyées sur tous les ports. Toutes
les machines reliées par des hubs et des switchs forment un seul **domaine de diffusion** : un
réseau IP (un préfixe, `10.0.30.0/24`) occupe normalement un domaine de diffusion. Pour
séparer deux réseaux IP, il faut soit deux switchs physiques, soit... des VLAN.
""": """

A **hub** repeats every frame on all its ports: every machine sees all the traffic.
A **switch** learns, for each port, the MAC addresses of the machines plugged into it (its
*MAC table*, or switching table) and forwards a frame only on the port of its destination;
broadcast frames (*broadcast*, `ff:ff:ff:ff:ff:ff`, for example ARP requests) and frames whose
destination is unknown are sent on every port. All the machines connected by hubs and switches
form a single **broadcast domain**: an IP network (a prefix, `10.0.30.0/24`) normally
occupies one broadcast domain. To separate two IP networks, you need either two physical
switches, or... VLANs.
""",
    "Les VLAN et l'étiquetage 802.1Q": "VLANs and 802.1Q tagging",
    """

Un **VLAN** (*Virtual LAN*) découpe un switch physique en plusieurs switchs logiques : chaque
port appartient à un VLAN et une trame n'est jamais transmise d'un VLAN à un autre. Deux
machines dans des VLAN différents ne se voient pas, même branchées côte à côte ; pour qu'elles
communiquent il faut un **routeur** (niveau 3), exactement comme entre deux réseaux physiques.
Les VLAN servent à séparer des populations (étudiants / administration / téléphonie), à limiter
les domaines de diffusion, et à déplacer une machine de réseau sans toucher au câblage.

Pour que deux switchs partagent les mêmes VLAN sur un seul câble, chaque trame qui transite sur
ce câble porte une **étiquette** (*tag*) disant à quel VLAN elle appartient : c'est la norme
**IEEE 802.1Q**. L'étiquette fait **4 octets** et s'insère dans l'en-tête Ethernet, entre
l'adresse MAC source et le champ *type* :

| champ | taille | contenu |
|-------|--------|---------|
| TPID (*Tag Protocol Identifier*) | 16 bits | `0x8100` : « cette trame porte une étiquette » (le vrai type suit) |
| PCP (*Priority Code Point*) | 3 bits | priorité 802.1p (0 à 7) |
| DEI (*Drop Eligible Indicator*) | 1 bit | trame jetable en cas de congestion |
| VID (*VLAN Identifier*) | 12 bits | numéro du VLAN, 1 à 4094 (0 = pas de VLAN, étiquette de priorité seule ; 4095 réservé) |

Une trame Ethernet étiquetée peut donc faire 1522 octets au lieu de 1518. Un port de switch est :

- un **port d'accès** (*access*, *untagged*) : la machine branchée ignore les VLAN, elle émet et
  reçoit des trames normales ; le switch affecte ses trames au VLAN du port et retire
  l'étiquette avant de lui livrer une trame ;
- un **port trunk** (*tagged*) : les trames y circulent **avec** leur étiquette, pour un ou
  plusieurs VLAN ; c'est le cas entre deux switchs, ou vers un routeur ou un serveur qui
  gère lui-même les VLAN. Les trames sans étiquette arrivant sur un trunk sont placées dans
  le **VLAN natif** du port (sur le switch de ce TP : le VLAN 0, VLAN par défaut).

Un switch **administrable** (*managed*) est un switch que l'on configure (ports, VLAN, table
MAC...) par une console ; un switch non administrable n'a qu'un seul VLAN.
""": """

A **VLAN** (*Virtual LAN*) splits a physical switch into several logical switches: each port
belongs to a VLAN and a frame is never forwarded from one VLAN to another. Two machines in
different VLANs cannot see each other, even when plugged in side by side; for them to
communicate a **router** is needed (layer 3), exactly as between two physical networks.
VLANs are used to separate populations (students / administration / telephony), to limit
broadcast domains, and to move a machine to another network without touching the cabling.

For two switches to share the same VLANs over a single cable, every frame crossing that cable
carries a **tag** saying which VLAN it belongs to: this is the **IEEE 802.1Q** standard. The
tag is **4 bytes** long and is inserted in the Ethernet header, between the source MAC address
and the *type* field:

| field | size | content |
|-------|--------|---------|
| TPID (*Tag Protocol Identifier*) | 16 bits | `0x8100`: "this frame carries a tag" (the real type follows) |
| PCP (*Priority Code Point*) | 3 bits | 802.1p priority (0 to 7) |
| DEI (*Drop Eligible Indicator*) | 1 bit | frame that may be dropped under congestion |
| VID (*VLAN Identifier*) | 12 bits | VLAN number, 1 to 4094 (0 = no VLAN, priority tag only; 4095 reserved) |

A tagged Ethernet frame can therefore be 1522 bytes long instead of 1518. A switch port is:

- an **access port** (*access*, *untagged*): the machine plugged into it knows nothing of
  VLANs, it sends and receives normal frames; the switch assigns its frames to the VLAN of the
  port and removes the tag before delivering a frame to it;
- a **trunk port** (*tagged*): frames travel on it **with** their tag, for one or more VLANs;
  this is the case between two switches, or towards a router or a server that handles the
  VLANs itself. Untagged frames arriving on a trunk are placed in the **native VLAN** of the
  port (on the switch of this lab: VLAN 0, the default VLAN).

A **managed** switch is a switch you configure (ports, VLANs, MAC table...) through a console;
an unmanaged switch has a single VLAN.
""",
    "Les VLAN sous Linux : sous-interfaces": "VLANs on Linux: sub-interfaces",
    """

Linux sait étiqueter et désétiqueter lui-même (module `8021q`) : une **sous-interface** VLAN
est une interface virtuelle au-dessus d'une interface physique, qui émet des trames étiquetées
d'un VLAN donné et ne reçoit que celles de ce VLAN, désétiquetées. Elle se configure comme une
interface ordinaire (adresse IP, routes, pont...). La commande qui la crée, en général :

```
ip link add link <interface physique> name <nom> type vlan id <numéro du VLAN>
```

et un exemple, pour le VLAN 30 :

```
ip link add link eth0 name eth0.30 type vlan id 30   # crée eth0.30 (VLAN 30 sur eth0)
ip link set eth0.30 up
ip address add 10.0.30.2/24 dev eth0.30
ip -d link show eth0.30                              # vlan protocol 802.1Q id 30
ip link del eth0.30                                  # supprime la sous-interface
```

Le nom `eth0.30` n'est qu'une convention (c'est l'option `id` qui compte). L'interface
physique `eth0` reste utilisable pour le trafic **non étiqueté** (VLAN natif du port en face).

On observe l'étiquette avec `tcpdump -e` (`-e` affiche l'en-tête Ethernet) : sur `eth0`,
`tcpdump -e -n -i eth0` montre les trames avec `ethertype 802.1Q (0x8100), length ...: vlan 30, p 0,
ethertype IPv4` ; sur `eth0.30`, les mêmes trames apparaissent sans étiquette. Le premier `length`
de la ligne est la longueur de la **trame**, en-tête Ethernet compris ; celui de la fin de la ligne
est la longueur du message transporté. Dans Wireshark, filtre `vlan` et champ *802.1Q Virtual LAN*.

**Configuration persistante.** Dans `/etc/network/interfaces`, une interface dont le nom a cette
forme (`iface eth0.30 inet static`) suffit : `ifup` crée la sous-interface du VLAN 30 sur `eth0`, sans
paquet supplémentaire.
""": """

Linux can tag and untag frames itself (module `8021q`): a VLAN **sub-interface** is a virtual
interface on top of a physical interface, which sends tagged frames of a given VLAN and
receives only the frames of that VLAN, untagged. It is configured like an ordinary interface
(IP address, routes, bridge...). The command that creates it, in general:

```
ip link add link <physical interface> name <name> type vlan id <VLAN number>
```

and an example, for VLAN 30:

```
ip link add link eth0 name eth0.30 type vlan id 30   # creates eth0.30 (VLAN 30 on eth0)
ip link set eth0.30 up
ip address add 10.0.30.2/24 dev eth0.30
ip -d link show eth0.30                              # vlan protocol 802.1Q id 30
ip link del eth0.30                                  # deletes the sub-interface
```

The name `eth0.30` is only a convention (the `id` option is what counts). The physical
interface `eth0` remains usable for **untagged** traffic (native VLAN of the port on the other
side).

You observe the tag with `tcpdump -e` (`-e` prints the Ethernet header): on `eth0`,
`tcpdump -e -n -i eth0` shows the frames with `ethertype 802.1Q (0x8100), length ...: vlan 30, p 0,
ethertype IPv4`; on `eth0.30`, the same frames appear without a tag. The first `length` of the
line is the length of the **frame**, Ethernet header included; the one at the end of the line is
the length of the message carried. In Wireshark, filter `vlan` and field *802.1Q Virtual LAN*.

**Persistent configuration.** In `/etc/network/interfaces`, an interface whose name has this form
(`iface eth0.30 inet static`) is enough: `ifup` creates the sub-interface of VLAN 30 on `eth0`,
without any additional package.
""",
    "Les ponts (*bridges*) Linux": "Linux bridges",
    """

Un **pont** Linux est un switch logiciel : une interface virtuelle `brX` à laquelle on rattache
des **ports** (des interfaces physiques ou virtuelles). Les trames reçues sur un port sont
commutées vers les autres selon la table MAC du pont, apprise comme sur un switch (`bridge fdb
show`). Les ports n'ont **pas** d'adresse IP : c'est le pont lui-même qui en porte une, si la
machine doit être joignable (le pont joue alors le rôle du switch *et* d'une machine branchée
dessus). Deux commandes suffisent, en général :

```
ip link add <pont> type bridge           # crée un pont
ip link set <interface> master <pont>    # fait d'une interface un port de ce pont
```

Un exemple, le pont `br30` pour le VLAN 30 :

```
ip link add br30 type bridge             # crée le pont
ip link set eth1 master br30             # eth1 devient un port du pont
ip link set eth0.30 master br30          # la sous-interface VLAN aussi
ip link set br30 up                      # (et les ports doivent être up)
bridge link                              # ports de chaque pont, état
bridge fdb show br br30                  # table MAC du pont
ip link set eth1 nomaster                # retire un port
ip link del br30
```

(`brctl addbr`, `brctl addif`, `brctl show` du paquet `bridge-utils` font la même chose.)

Ponter une **sous-interface VLAN** avec une interface physique **prolonge le VLAN** : les trames
qui entrent sans étiquette par `eth1` ressortent étiquetées 30 par `eth0`, et inversement. La
machine Linux devient ainsi un port d'accès du VLAN 30 pour ce qui est branché sur `eth1` : un
switch d'accès à deux ports, réalisé en logiciel. Si la machine Linux doit elle-même avoir une
adresse dans ce VLAN, l'adresse va sur le **pont** (pas sur `eth0.30`, devenue un simple port).
La configuration persistante (`/etc/network/interfaces`, `bridge_ports eth1 eth0.30`) est
du ressort du paquet `bridge-utils`.
""": """

A Linux **bridge** is a software switch: a virtual interface `brX` to which **ports** are
attached (physical or virtual interfaces). Frames received on a port are switched to the others
according to the MAC table of the bridge, learnt as on a switch (`bridge fdb show`). The ports
have **no** IP address: the bridge itself carries one, if the machine must be reachable (the
bridge then plays the role of the switch *and* of a machine plugged into it). Two commands are
enough, in general:

```
ip link add <bridge> type bridge         # creates a bridge
ip link set <interface> master <bridge>  # makes an interface a port of this bridge
```

An example, the bridge `br30` for VLAN 30:

```
ip link add br30 type bridge             # creates the bridge
ip link set eth1 master br30             # eth1 becomes a port of the bridge
ip link set eth0.30 master br30          # so does the VLAN sub-interface
ip link set br30 up                      # (and the ports must be up)
bridge link                              # ports of each bridge, state
bridge fdb show br br30                  # MAC table of the bridge
ip link set eth1 nomaster                # removes a port
ip link del br30
```

(`brctl addbr`, `brctl addif`, `brctl show` of the `bridge-utils` package do the same.)

Bridging a **VLAN sub-interface** with a physical interface **extends the VLAN**: frames
entering untagged through `eth1` leave tagged 30 through `eth0`, and vice versa. The Linux
machine thus becomes an access port of VLAN 30 for whatever is plugged into `eth1`: a two-port
access switch, made in software. If the Linux machine itself must have an address in that
VLAN, the address goes on the **bridge** (not on `eth0.30`, which has become a mere port).
The persistent configuration (`/etc/network/interfaces`, `bridge_ports eth1 eth0.30`) is
handled by the `bridge-utils` package.
""",
    "Un seul pont pour plusieurs VLAN (*bridge vlan*)": "One bridge for several VLANs (*bridge vlan*)",
    """

Avec la méthode précédente, chaque VLAN demande une sous-interface **et** un pont : dix VLAN, dix
ponts. Un pont Linux sait aussi gérer les VLAN lui-même, comme un switch administrable : un **seul**
pont, dont chaque port a sa liste de VLAN. Cette fonction (*VLAN filtering*) est désactivée par
défaut ; elle s'active sur le pont, puis la commande `bridge vlan` règle les ports :

```
ip link add br0 type bridge vlan_filtering 1    # un pont qui tient compte des VLAN
ip link set eth0 master br0                     # ses ports : les interfaces physiques
ip link set eth1 master br0
ip link set br0 up
bridge vlan add dev eth0 vid 30                 # eth0 transporte le VLAN 30 étiqueté (trunk)
bridge vlan add dev eth1 vid 30 pvid untagged   # eth1 : port d'accès du VLAN 30
bridge vlan del dev eth1 vid 1                  # et du VLAN 30 seulement
bridge vlan show                                # les VLAN de chaque port
bridge fdb show br br0                          # table MAC : chaque adresse avec son VLAN
```

Deux mots décrivent ce que fait un port des trames **sans étiquette** :

- `pvid` (*Port VLAN ID*) : une trame reçue sans étiquette entre dans ce VLAN (un seul par port) ;
- `untagged` : les trames de ce VLAN sortent du port sans étiquette.

Un port d'accès a les deux, un VLAN transporté par un trunk n'a ni l'un ni l'autre. Au départ, tous
les ports sont dans le VLAN 1 avec les deux (`1 PVID Egress Untagged`) : c'est le VLAN par défaut du
pont, où restent les trames sans étiquette d'un trunk. Un port d'accès doit le quitter, sinon les
diffusions du VLAN 1 sortent encore par ce port.

| | sous-interfaces et ponts | `bridge vlan` |
|--------|----------|----------|
| nombre de ponts | un par VLAN | un seul |
| ports du pont | `eth0.30` et `eth1` | `eth0` et `eth1` |
| qui met et retire l'étiquette | la sous-interface `eth0.30` | le pont, port par port |
| un VLAN de plus | une sous-interface et un pont | une ligne par port concerné |

Ce sont les réglages de la console d'un switch administrable (section @@ref:switch@@) : `bridge vlan
add dev eth1 vid 30 pvid untagged` fait ce que fait `port/setvlan <port> 30`, et `bridge vlan add dev
eth0 vid 30` ce que fait `vlan/addport 30 <port>`.

**Ne mélangez pas les deux méthodes** sur une même interface : une sous-interface `eth0.30` prend les
trames du VLAN 30 avant le pont dont `eth0` est un port, même si elle est inactive (`DOWN`).

**L'adresse de la machine.** La machine est elle-même reliée à son pont par l'interface `br0`, qui a sa
propre ligne dans `bridge vlan show` et commence aussi dans le VLAN 1. Une adresse posée sur `br0` est
donc dans le VLAN des trames sans étiquette (et `eth0`, devenue un port, n'en porte plus). Pour une
adresse dans le VLAN 30, il faut y faire entrer `br0` (mot-clé `self`), puis lire ces trames par une
sous-interface **du pont** :

```
ip address add 10.0.1.1/24 dev br0              # dans le VLAN 1 : trames sans étiquette
bridge vlan add dev br0 vid 30 self             # la machine entre aussi dans le VLAN 30
ip link add link br0 name br0.30 type vlan id 30
ip address add 10.0.30.1/24 dev br0.30
ip link set br0.30 up
```
""": """

With the previous method, each VLAN needs a sub-interface **and** a bridge: ten VLANs, ten bridges. A
Linux bridge can also handle the VLANs itself, like a managed switch: a **single** bridge, each port of
which has its list of VLANs. This feature (*VLAN filtering*) is off by default; it is turned on on
the bridge, then the `bridge vlan` command sets the ports:

```
ip link add br0 type bridge vlan_filtering 1    # a bridge that takes the VLANs into account
ip link set eth0 master br0                     # its ports: the physical interfaces
ip link set eth1 master br0
ip link set br0 up
bridge vlan add dev eth0 vid 30                 # eth0 carries VLAN 30 tagged (trunk)
bridge vlan add dev eth1 vid 30 pvid untagged   # eth1: access port of VLAN 30
bridge vlan del dev eth1 vid 1                  # and of VLAN 30 only
bridge vlan show                                # the VLANs of each port
bridge fdb show br br0                          # MAC table: each address with its VLAN
```

Two words say what a port does with **untagged** frames:

- `pvid` (*Port VLAN ID*): a frame received without a tag enters this VLAN (only one per port);
- `untagged`: the frames of this VLAN leave the port without a tag.

An access port has both, a VLAN carried by a trunk has neither. At first, all the ports are in VLAN 1
with both (`1 PVID Egress Untagged`): it is the default VLAN of the bridge, where the untagged frames
of a trunk stay. An access port must leave it, otherwise the broadcasts of VLAN 1 still go out through
that port.

| | sub-interfaces and bridges | `bridge vlan` |
|--------|----------|----------|
| number of bridges | one per VLAN | only one |
| ports of the bridge | `eth0.30` and `eth1` | `eth0` and `eth1` |
| what adds and removes the tag | the sub-interface `eth0.30` | the bridge, port by port |
| one more VLAN | a sub-interface and a bridge | one line per port concerned |

These are the settings of the console of a managed switch (section @@ref:switch@@): `bridge vlan
add dev eth1 vid 30 pvid untagged` does what `port/setvlan <port> 30` does, and `bridge vlan add dev
eth0 vid 30` what `vlan/addport 30 <port>` does.

**Do not mix the two methods** on one interface: a sub-interface `eth0.30` takes the frames of VLAN 30
before the bridge `eth0` is a port of, even when it is inactive (`DOWN`).

**The address of the machine.** The machine itself is connected to its bridge by the interface `br0`,
which has its own line in `bridge vlan show` and also starts in VLAN 1. An address set on `br0` is thus
in the VLAN of the untagged frames (and `eth0`, which has become a port, no longer carries one). For an
address in VLAN 30, `br0` must enter it (keyword `self`), then these frames are read through a
sub-interface **of the bridge**:

```
ip address add 10.0.1.1/24 dev br0              # in VLAN 1: untagged frames
bridge vlan add dev br0 vid 30 self             # the machine enters VLAN 30 too
ip link add link br0 name br0.30 type vlan id 30
ip address add 10.0.30.1/24 dev br0.30
ip link set br0.30 up
```
""",
    "Routage entre VLAN : le routeur « on a stick »": "Routing between VLANs: the router on a stick",
    """

Deux VLAN sont deux réseaux IP : pour qu'ils communiquent, un routeur doit avoir une interface
(une adresse) dans chacun. Plutôt qu'un câble par VLAN, un seul port **trunk** suffit : le
routeur crée une sous-interface par VLAN (`eth0.30`, `eth0.40`), chacune avec l'adresse qui
sert de **passerelle par défaut** aux machines du VLAN. C'est le routeur *on a stick*
(« sur un bâton ») : tout le trafic inter-VLAN entre et ressort par le même câble. Un exemple,
un routeur entre les VLAN 30 et 40 dont `eth0` est branchée sur un port trunk :

```
ip link add link eth0 name eth0.30 type vlan id 30
ip address add 10.0.30.1/24 dev eth0.30  # la passerelle des machines du VLAN 30
ip link set eth0.30 up
ip link add link eth0 name eth0.40 type vlan id 40
ip address add 10.0.40.1/24 dev eth0.40  # celle des machines du VLAN 40
ip link set eth0.40 up
sysctl -w net.ipv4.ip_forward=1          # activer le routage (volatile ; persistant : un fichier de /etc/sysctl.d/)
```

Sans `ip_forward=1`, un hôte Linux reçoit les paquets destinés à d'autres mais ne les retransmet
pas. Les machines des deux VLAN doivent avoir ce routeur comme route par défaut (`ip route`).
""": """

Two VLANs are two IP networks: for them to communicate, a router must have an interface (an
address) in each. Rather than one cable per VLAN, a single **trunk** port is enough: the router
creates one sub-interface per VLAN (`eth0.30`, `eth0.40`), each with the address that serves
as the **default gateway** of the machines of the VLAN. This is the router *on a stick*: all
the inter-VLAN traffic enters and leaves through the same cable. An example, a router between
VLANs 30 and 40 whose `eth0` is plugged into a trunk port:

```
ip link add link eth0 name eth0.30 type vlan id 30
ip address add 10.0.30.1/24 dev eth0.30  # the gateway of the machines of VLAN 30
ip link set eth0.30 up
ip link add link eth0 name eth0.40 type vlan id 40
ip address add 10.0.40.1/24 dev eth0.40  # that of the machines of VLAN 40
ip link set eth0.40 up
sysctl -w net.ipv4.ip_forward=1          # enable routing (volatile; persistent: a file of /etc/sysctl.d/)
```

Without `ip_forward=1`, a Linux host receives the packets meant for others but does not
forward them. The machines of both VLANs must have this router as their default route
(`ip route`).
""",
    "Traduction d'adresses source (NAT)": "Source address translation (NAT)",
    """

Les réseaux internes utilisent des adresses privées (RFC 1918) que l'extérieur ne sait pas
router. Le routeur de sortie réécrit l'adresse **source** des paquets sortants avec la sienne
(*SNAT*, *masquerade*), note la correspondance dans sa table de suivi de connexions (*conntrack*)
et fait la réécriture inverse sur les réponses. Vu de l'extérieur, tout le trafic semble venir
du routeur. La règle nomme l'interface par laquelle les paquets **sortent** vers l'extérieur,
`eth2` dans cet exemple :

```
iptables -t nat -A POSTROUTING -o eth2 -j MASQUERADE         # iptables (nft en coulisse)
iptables -t nat -S                                            # vérifier
```

ou, en nftables natif :

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority 100; }'
nft add rule ip nat postrouting oifname "eth2" masquerade
nft list ruleset
```

Dans ce TP, chaque machine sert une page web (`curl http://ext1/`, `curl http://ext1:8080/`)
qui affiche l'adresse du client **telle que le serveur la voit** (`CLIENT_IP=`) : derrière un
NAT, c'est l'adresse du routeur qui apparaît, ce qui permet de savoir par quel routeur une
requête est sortie. La page donne aussi le `TTL=` du paquet reçu (section @@ref:ttl@@).
""": """

Internal networks use private addresses (RFC 1918) that the outside world cannot route. The
exit router rewrites the **source** address of outgoing packets with its own (*SNAT*,
*masquerade*), records the mapping in its connection tracking table (*conntrack*) and does the
reverse rewriting on the replies. Seen from outside, all the traffic seems to come from the
router. The rule names the interface through which the packets **leave** towards the outside,
`eth2` in this example:

```
iptables -t nat -A POSTROUTING -o eth2 -j MASQUERADE         # iptables (nft behind the scenes)
iptables -t nat -S                                            # check
```

or, in native nftables:

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority 100; }'
nft add rule ip nat postrouting oifname "eth2" masquerade
nft list ruleset
```

In this lab, every machine serves a web page (`curl http://ext1/`, `curl http://ext1:8080/`)
that shows the client address **as the server sees it** (`CLIENT_IP=`): behind a NAT, the
address of the router appears, which tells you through which router a request went out. The
page also gives the `TTL=` of the received packet (section @@ref:ttl@@).
""",
    "Le switch administrable et sa console": "The managed switch and its console",
    """

Le réseau `trunk` est un switch administrable (un `vde_switch`) : onglet **Réseaux**, bouton
*Connecter* (ou onglet **Terminaux**) ouvre sa console. Les commandes utiles :

```
port/print                   ports utilisés : VLAN non étiqueté (untagged_vlan), machine branchée
port/allprint                tous les ports
vlan/print                   VLAN et leurs ports (tagged=1 : port trunk pour ce VLAN)
port/setvlan <port> <vlan>   VLAN non étiqueté (d'accès) d'un port
vlan/create <vlan>           crée un VLAN
vlan/addport <vlan> <port>   ajoute un port étiqueté (trunk) à un VLAN
vlan/delport <vlan> <port>   le retire
hash/print                   table des adresses MAC
help                         liste des commandes
exit                         ferme la console
```

`port/print` décrit chaque port par la machine branchée (`kathara m9:eth0`) : le **numéro de
port** n'est pas prévisible, lisez-le dans cette sortie. Le VLAN `0000` est le VLAN par défaut
du switch (les ports non configurés et les trames non étiquetées des trunks).
""": """

The `trunk` network is a managed switch (a `vde_switch`): in the **Networks** tab, the
*Connect* button (or the **Terminals** tab) opens its console. The useful commands:

```
port/print                   used ports: untagged VLAN (untagged_vlan), machine plugged in
port/allprint                all the ports
vlan/print                   VLANs and their ports (tagged=1: trunk port for that VLAN)
port/setvlan <port> <vlan>   untagged (access) VLAN of a port
vlan/create <vlan>           creates a VLAN
vlan/addport <vlan> <port>   adds a tagged (trunk) port to a VLAN
vlan/delport <vlan> <port>   removes it
hash/print                   table of the MAC addresses
help                         list of the commands
exit                         closes the console
```

`port/print` describes each port by the machine plugged into it (`kathara m9:eth0`): the **port
number** cannot be predicted, read it in that output. VLAN `0000` is the default VLAN of the
switch (the unconfigured ports and the untagged frames of the trunks).
""",
    "Le *brouter* : ponter ou router ?": "The *brouter*: bridge or route?",
    """

Une machine qui a un pont **et** des adresses IP fait les deux : pour chaque trame reçue sur un
port du pont, elle regarde l'adresse MAC de destination. Si c'est celle du pont (ou d'un de ses
ports), la trame lui est destinée : elle remonte dans la pile IP, où elle est livrée localement
ou **routée** ; sinon elle est **pontée** (commutée) vers un autre port sans que la couche IP
ne la voie. Un *brouter* (*bridge* + *router*) est une machine qui prend cette décision **par
règle** et non seulement d'après l'adresse MAC : telles trames sont pontées, telles autres sont
routées. Les machines branchées derrière lui continuent de croire que leur routeur est celui
qu'elles ont configuré, alors que leurs paquets suivent un autre chemin.

Sous Linux, cette décision se prend avec la famille **bridge** de **nftables** : ses chaînes
s'accrochent sur le trajet des trames **dans le pont**, et son hook `prerouting` est traversé
avant que le pont ne commute la trame. Deux actions y suffisent pour détourner une trame vers
la pile IP :

- `ether daddr set <MAC du pont>` : réécrit l'adresse MAC de destination avec celle du pont
  (lisible par `ip link show <pont>` ou `cat /sys/class/net/<pont>/address`) : le pont livre
  alors la trame à la machine elle-même ;
- `meta pkttype set host` : marque la trame « pour cet hôte » (sinon la pile IP la jette comme
  adressée à quelqu'un d'autre, `PACKET_OTHERHOST`).

Une règle a donc la forme `nft add rule bridge <table> <chaîne> <critères> <actions>`. Un exemple, pour
router les paquets IPv4 que la machine `10.0.30.7` envoie par le port `eth2` du pont `br30` :

```
nft add table bridge brouter
nft 'add chain bridge brouter prerouting { type filter hook prerouting priority -300; policy accept; }'
nft add rule bridge brouter prerouting iifname "eth2" ip saddr 10.0.30.7 \\
    meta pkttype set host ether daddr set $(cat /sys/class/net/br30/address)
nft list ruleset                           # voir ; nft flush table bridge brouter pour vider
```

Les critères disponibles : `iifname` (port d'entrée), `ip saddr`, `ip daddr`, `ip protocol`,
`tcp dport`, `udp dport`, `ether saddr`... Écrits dans une même règle, ils doivent tous être vrais.
Une règle qui ne nomme qu'une adresse MAC (`ether saddr`) détourne aussi les requêtes ARP de la
machine, qui ne trouve plus sa passerelle : ajoutez `meta protocol ip` pour ne prendre que l'IPv4.

Un paquet ainsi détourné est ensuite traité comme n'importe quel paquet reçu : table de routage de
la machine (`ip route`), règles `iptables` / `nft` des familles `ip` / `inet` (il traverse la chaîne `PREROUTING` puis `FORWARD`), et le
routage **décrémente son TTL**. Les réponses, elles, reviennent par le chemin normal (le routeur
qui a fait le NAT connaît le VLAN de la machine) : le pont les commute sans les voir passer par
la couche IP.
""": """

A machine that has a bridge **and** IP addresses does both: for each frame received on a port
of the bridge, it looks at the destination MAC address. If it is that of the bridge (or of one
of its ports), the frame is meant for it: it goes up into the IP stack, where it is delivered
locally or **routed**; otherwise it is **bridged** (switched) to another port without the IP
layer seeing it. A *brouter* (*bridge* + *router*) is a machine that takes this decision **by
rule** and not only from the MAC address: some frames are bridged, others are routed. The
machines plugged in behind it keep believing that their router is the one they configured,
while their packets follow another path.

On Linux, this decision is taken with the **bridge** family of **nftables**: its chains hook
onto the path of the frames **inside the bridge**, and its `prerouting` hook is traversed
before the bridge switches the frame. Two actions there are enough to divert a frame to the IP
stack:

- `ether daddr set <MAC of the bridge>`: rewrites the destination MAC address with that of the
  bridge (readable with `ip link show <bridge>` or `cat /sys/class/net/<bridge>/address`): the
  bridge then delivers the frame to the machine itself;
- `meta pkttype set host`: marks the frame "for this host" (otherwise the IP stack drops it as
  addressed to someone else, `PACKET_OTHERHOST`).

A rule thus has the form `nft add rule bridge <table> <chain> <criteria> <actions>`. An example, to route
the IPv4 packets that the machine `10.0.30.7` sends through the port `eth2` of the bridge `br30`:

```
nft add table bridge brouter
nft 'add chain bridge brouter prerouting { type filter hook prerouting priority -300; policy accept; }'
nft add rule bridge brouter prerouting iifname "eth2" ip saddr 10.0.30.7 \\
    meta pkttype set host ether daddr set $(cat /sys/class/net/br30/address)
nft list ruleset                           # view; nft flush table bridge brouter to empty it
```

The criteria available: `iifname` (input port), `ip saddr`, `ip daddr`, `ip protocol`,
`tcp dport`, `udp dport`, `ether saddr`... Written in one rule, they must all be true. A rule that
names only a MAC address (`ether saddr`) also diverts the ARP requests of the machine, which no
longer finds its gateway: add `meta protocol ip` to take only IPv4.

A packet diverted this way is then handled like any received packet: the routing table
of the machine (`ip route`), the `iptables` / `nft` rules of the `ip` / `inet` families (it goes through the `PREROUTING` chain, then `FORWARD`), and
routing **decrements its TTL**. The replies, for their part, come back by the normal path (the
router that did the NAT knows the VLAN of the machine): the bridge switches them without their
going through the IP layer.
""",
    "`ebtables` et `meta broute` (pour aller plus loin)": "`ebtables` and `meta broute` (going further)",
    """

Cette section ne sert pas au TP. Historiquement, détourner des trames est le rôle de la table `broute`
d'`ebtables` (chaîne `BROUTING`, cible `redirect --redirect-target DROP`, où « DROP » signifie
« router ») ; l'`ebtables` de Debian 13 est une réimplémentation sur nftables : elle a bien une table
`broute`, mais refuse la cible `redirect` (`RULE_APPEND failed`). nftables a de son côté l'action
`meta broute set 1` (depuis la version 1.0.7), qui fait remonter la trame par le port d'entrée lui-même
et non par le pont : ce n'est pas le même mécanisme. Celui de la section @@ref:brouter@@ est l'équivalent
de la cible `redirect`.
""": """

This section is not needed for the lab. Historically, diverting frames is the role of the `broute` table
of `ebtables` (chain `BROUTING`, target `redirect --redirect-target DROP`, where "DROP" means
"route"); the `ebtables` of Debian 13 is a reimplementation on top of nftables: it does have a
`broute` table, but refuses the `redirect` target (`RULE_APPEND failed`). nftables, for its part, has
the action `meta broute set 1` (since version 1.0.7), which sends the frame up through the input port
itself and not through the bridge: it is not the same mechanism. The one of section @@ref:brouter@@ is
the equivalent of the `redirect` target.
""",
    "Le TTL": "The TTL",
    """

Le champ **TTL** (*Time To Live*, 8 bits) d'un paquet IPv4 est décrémenté par **chaque routeur**
traversé ; à zéro, le paquet est détruit et un message ICMP *Time exceeded* est renvoyé à
l'émetteur (c'est ce qu'exploite `traceroute`). Il protège le réseau des boucles de routage. Un
**pont** ou un switch ne le touche pas (niveau 2). Linux émet avec un TTL initial de 64
(`sysctl net.ipv4.ip_default_ttl`, à changer par `sysctl -w` ; `sysctl -a` liste tous les
paramètres du noyau) ; Windows 128, les routeurs Cisco 255.

Sur `ext1`, on lit le TTL des paquets reçus avec `tcpdump -n -v -i eth0 tcp` (champ `ttl` de la
première ligne de chaque paquet), `tshark -i eth0 -V` (*Time to Live*) ou Wireshark ; la page
web des machines de ce TP l'affiche aussi (`TTL=`). La différence avec la valeur de départ est le
nombre de routeurs traversés.

Il est possible de réécrire le TTL dans la table `mangle` d'iptables (cible `TTL`, module
`xt_HL`, voir `man iptables-extensions`), avec l'une de ses trois options : `--ttl-set N` (fixer la
valeur), `--ttl-dec N` (retirer N) ou `--ttl-inc N` (ajouter N). Un exemple, sur les paquets de la
machine `10.0.30.7` :

```
iptables -t mangle -A PREROUTING -s 10.0.30.7 -j TTL --ttl-set 128
iptables -t mangle -S                    # vérifier
```

**Augmenter** le TTL est dangereux : un paquet pris dans une boucle de routage ne meurt plus
jamais. On ne le fait que pour masquer un saut (ici, le brouter) et jamais sur un routeur
d'Internet. (nftables sait seulement fixer une valeur : `ip ttl set 64`.)
""": """

The **TTL** field (*Time To Live*, 8 bits) of an IPv4 packet is decremented by **each router**
it crosses; at zero, the packet is destroyed and an ICMP *Time exceeded* message is sent back to
the sender (this is what `traceroute` exploits). It protects the network from routing loops. A
**bridge** or a switch does not touch it (layer 2). Linux sends with an initial TTL of 64
(`sysctl net.ipv4.ip_default_ttl`, changed with `sysctl -w`; `sysctl -a` lists all the kernel
parameters); Windows 128, Cisco routers 255.

On `ext1`, you read the TTL of the received packets with `tcpdump -n -v -i eth0 tcp` (the `ttl`
field of the first line of each packet), `tshark -i eth0 -V` (*Time to Live*) or Wireshark; the
web page of the machines of this lab shows it too (`TTL=`). The difference with the initial value is
the number of routers crossed.

The TTL can be rewritten in the `mangle` table of iptables (target `TTL`, module `xt_HL`, see
`man iptables-extensions`), with one of its three options: `--ttl-set N` (set the value),
`--ttl-dec N` (take N off) or `--ttl-inc N` (add N). An example, on the packets of the machine
`10.0.30.7`:

```
iptables -t mangle -A PREROUTING -s 10.0.30.7 -j TTL --ttl-set 128
iptables -t mangle -S                    # check
```

**Increasing** the TTL is dangerous: a packet caught in a routing loop never dies. It is done
only to hide a hop (here, the brouter) and never on an Internet router. (nftables can only set
a value: `ip ttl set 64`.)
""",
    "Aide-mémoire": "Cheat sheet",
    """

| besoin | commande |
|--------|----------|
| interfaces, adresses | `ip -br address`, `ip -d link show ethX.N` |
| sous-interface VLAN | `ip link add link ethX name ethX.N type vlan id N` |
| pont | `ip link add br0 type bridge`, `ip link set ethX master br0`, `bridge link`, `bridge fdb show` |
| pont gérant les VLAN | `ip link add br0 type bridge vlan_filtering 1`, `bridge vlan add dev ethX vid N pvid untagged`, `bridge vlan show` |
| routes | `ip route`, `ip route add default via A.B.C.D`, `ip route replace default via ...` |
| routage | `sysctl -w net.ipv4.ip_forward=1` |
| NAT | `iptables -t nat -A POSTROUTING -o ethX -j MASQUERADE` |
| capture | `tcpdump -e -n -i eth0`, `tcpdump -n -v -i eth0 tcp`, `tshark -i eth0 -V`, `wireshark` |
| tester un serveur web | `curl http://ext1/`, `curl http://ext1:8080/` (ou `links`) |
| brouter | `nft add table bridge brouter`, `nft add rule bridge brouter prerouting ...`, `nft list ruleset` |
| TTL | `iptables -t mangle -A PREROUTING -s A.B.C.D -j TTL --ttl-inc N`, `sysctl -w net.ipv4.ip_default_ttl=N` |
| console du switch | onglet *Réseaux* → *Connecter* : `port/print`, `port/setvlan <port> <vlan>`, `vlan/print` |
""": """

| need | command |
|--------|----------|
| interfaces, addresses | `ip -br address`, `ip -d link show ethX.N` |
| VLAN sub-interface | `ip link add link ethX name ethX.N type vlan id N` |
| bridge | `ip link add br0 type bridge`, `ip link set ethX master br0`, `bridge link`, `bridge fdb show` |
| VLAN-aware bridge | `ip link add br0 type bridge vlan_filtering 1`, `bridge vlan add dev ethX vid N pvid untagged`, `bridge vlan show` |
| routes | `ip route`, `ip route add default via A.B.C.D`, `ip route replace default via ...` |
| routing | `sysctl -w net.ipv4.ip_forward=1` |
| NAT | `iptables -t nat -A POSTROUTING -o ethX -j MASQUERADE` |
| capture | `tcpdump -e -n -i eth0`, `tcpdump -n -v -i eth0 tcp`, `tshark -i eth0 -V`, `wireshark` |
| testing a web server | `curl http://ext1/`, `curl http://ext1:8080/` (or `links`) |
| brouter | `nft add table bridge brouter`, `nft add rule bridge brouter prerouting ...`, `nft list ruleset` |
| TTL | `iptables -t mangle -A PREROUTING -s A.B.C.D -j TTL --ttl-inc N`, `sysctl -w net.ipv4.ip_default_ttl=N` |
| switch console | *Networks* tab → *Connect*: `port/print`, `port/setvlan <port> <vlan>`, `vlan/print` |
""",
    """
| réseau | préfixe | machines |
|--------|---------|----------|
| `trunk` (switch administrable, VLAN par défaut) | `{trunk}` | `b1` eth0 (`{b1_trunk}`), `b2` eth0 (`{b2_trunk}`), `router` eth1 (`{router_trunk}`), `router2` eth1 (`{router2_trunk}`), `m9` eth0 (non configurée) ; à venir : `b3` (`{b3_trunk}`) |
| VLAN {vlan_odd} (machines impaires) | `{odd}` | `m1` (`{m1}`), `m3` (`{m3}`), `m5` (`{m5}`), `m7` (`{m7}`) ; à venir : `b1` (`{b1_odd}`), `b2` (`{b2_odd}`), `b3` (`{b3_odd}`), `router` (`{router_odd}`, passerelle), `router2` (`{router2_odd}`), `m9` (`{m9}`) |
| VLAN {vlan_even} (machines paires) | `{even}` | `m2` (`{m2}`), `m4` (`{m4}`), `m6` (`{m6}`), `m8` (`{m8}`) ; à venir : `router` (`{router_even}`, passerelle), `router2` (`{router2_even}`) |
| `ext` (« l'extérieur ») | `{ext}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`), `router` eth0 (`{router_ext}`), `router2` eth0 (`{router2_ext}`) |
""": """
| network | prefix | machines |
|--------|---------|----------|
| `trunk` (managed switch, default VLAN) | `{trunk}` | `b1` eth0 (`{b1_trunk}`), `b2` eth0 (`{b2_trunk}`), `router` eth1 (`{router_trunk}`), `router2` eth1 (`{router2_trunk}`), `m9` eth0 (not configured); to come: `b3` (`{b3_trunk}`) |
| VLAN {vlan_odd} (odd machines) | `{odd}` | `m1` (`{m1}`), `m3` (`{m3}`), `m5` (`{m5}`), `m7` (`{m7}`); to come: `b1` (`{b1_odd}`), `b2` (`{b2_odd}`), `b3` (`{b3_odd}`), `router` (`{router_odd}`, gateway), `router2` (`{router2_odd}`), `m9` (`{m9}`) |
| VLAN {vlan_even} (even machines) | `{even}` | `m2` (`{m2}`), `m4` (`{m4}`), `m6` (`{m6}`), `m8` (`{m8}`); to come: `router` (`{router_even}`, gateway), `router2` (`{router2_even}`) |
| `ext` ("the outside") | `{ext}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`), `router` eth0 (`{router_ext}`), `router2` eth0 (`{router2_ext}`) |
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente les VLAN et l'étiquetage 802.1Q, les
sous-interfaces et les ponts Linux, le routeur « on a stick », le NAT, la console du switch,
le brouter et le TTL.

**La maquette** (onglet *Schéma*). Le switch administrable `trunk` relie les trois ponts `b1`, `b2`
et `b3` (eth0), les deux routeurs `router` et `router2` (eth1) et une machine `m9` non encore
configurée. Ses ports vers `b1`, `b2`, `b3`, `router` et `router2` sont des **trunks** : ils
transportent les VLAN {vlan_odd} et {vlan_even} étiquetés, et les trames non étiquetées
restent dans le VLAN par défaut du switch (le réseau `trunk` ci-dessous). `b1` est câblée
directement à `m1` (eth1) et `m2` (eth2) ; `b2` atteint `m3` et `m5` par le switch `odd`
(eth1), `m4` et `m6` par le switch `even` (eth2) ; `b3` est câblée directement à `m7` (eth1) et `m8`
(eth2). Les machines impaires `m1`, `m3`, `m5`, `m7` forment le réseau du VLAN {vlan_odd}, les paires
`m2`, `m4`, `m6`, `m8` celui du VLAN {vlan_even}.
Les deux routeurs ont leur eth0 sur le réseau `ext`, avec les serveurs `ext1` et `ext2`.
""": """
Read the **Informations** tab: it presents VLANs and 802.1Q tagging, Linux sub-interfaces and
bridges, the router on a stick, NAT, the switch console, the brouter and the TTL.

**The setup** (*Schema* tab). The managed switch `trunk` connects the three bridges `b1`, `b2` and
`b3` (eth0), the two routers `router` and `router2` (eth1) and a machine `m9`, not configured yet.
Its ports towards `b1`, `b2`, `b3`, `router` and `router2` are **trunks**: they carry VLANs
{vlan_odd} and {vlan_even} tagged, and the untagged frames stay in the default VLAN of the
switch (the `trunk` network below). `b1` is cabled directly to `m1` (eth1) and `m2` (eth2);
`b2` reaches `m3` and `m5` through the switch `odd` (eth1), `m4` and `m6` through the switch
`even` (eth2); `b3` is cabled directly to `m7` (eth1) and `m8` (eth2). The odd machines `m1`, `m3`,
`m5`, `m7` form the network of VLAN {vlan_odd}, the even ones `m2`, `m4`, `m6`, `m8` that of VLAN
{vlan_even}. Both routers have their eth0 on the `ext`
network, with the servers `ext1` and `ext2`.
""",
    """
Déjà en place (ne pas modifier) : les adresses ci-dessus (sauf celles marquées *à venir*, que
vous configurerez), la route par défaut des machines `m1` à `m8` vers `router` (`.254`, qui
ne route pas encore), celle de `b1` et `b2` vers `router` sur `trunk`, les noms dans
`/etc/hosts` (`m1`... `m9`, `ext1`, `ext2`, `b1_trunk`, `b2_trunk`, `b3_trunk`, `router_ext`,
`router_trunk`, `router2_ext`, `router2_trunk`). Le routage est **désactivé** partout. Il n'y a
pas de DNS. Sur `b1` et `b2`, seule `eth0` est configurée ; sur `b3`, rien ne l'est.

Sur **chaque machine** tourne un serveur web sur les ports TCP **80 et 8080** : `curl
http://ext1/` ou `curl http://ext1:8080/` affiche `SERVER=` (qui répond), `CLIENT_IP=` (l'adresse
du client **vue par le serveur** : derrière un NAT, celle du routeur) et `TTL=` (le TTL du
paquet reçu). Les captures se font avec `tcpdump` (`-e` pour voir les étiquettes 802.1Q),
`tshark` ou `wireshark`. La console du switch `trunk` est dans l'onglet **Réseaux** (bouton
*Connecter*).

**Plan du TP.**

1. **Vérification** du réseau `trunk` (b1, b2, router) ;
2. **VLAN {vlan_odd} et {vlan_even}** sur `eth0` de b1 et b2, capture sur `eth0` et `eth0.{vlan_odd}` ;
3. **Pont `breven`** (eth2 + eth0.{vlan_even}) : m2 joint m4 et m6 ;
4. **Pont `brodd`** (eth1 + eth0.{vlan_odd}) : m1 joint m3 et m5 ;
5. **Routeur « on a stick »** : `router` relie les deux VLAN ;
6. **NAT source** sur `router` : tout le monde joint ext1 et ext2 ;
7. **Nouvelle machine `m9`** sur un port libre du switch `trunk` ;
8. **Un seul pont sur `b3`** pour les deux VLAN, avec `bridge vlan` : m7 joint m1, m8 joint m2 ;
9. **Adresses de `b3`** sur ce pont, sans étiquette et dans le VLAN {vlan_odd} ;
10. **Brouter** sur b2 : le trafic de m3 (puis certains flux) sort par `router2` ;
11. **TTL** : effet du brouter, correction, TTL par défaut.

Règles valables pour tout le TP :

- les questions sont à faire **dans l'ordre** et la configuration d'une question terminée reste
  en place (l'évaluation vérifie l'état final de tout) ;
- toute la configuration de ce TP est volatile (`ip`, `nft`, `sysctl -w`) : elle ne survit pas au
  redémarrage d'une machine ;
- les noms des ponts sont imposés : **`brodd`** (VLAN {vlan_odd}, machines impaires) et
  **`breven`** (VLAN {vlan_even}, machines paires) ; les sous-interfaces s'appellent
  `eth0.{vlan_odd}`, `eth0.{vlan_even}` (sur `b1`, `b2`) et `eth1.{vlan_odd}`, `eth1.{vlan_even}` (sur les routeurs) ;
- deux méthodes sont à pratiquer, **chacune sur ses machines** : sur `b1` et `b2`, une sous-interface et un pont
  par VLAN, **sans `bridge vlan` ni `vlan_filtering`** ; sur `b3` (questions 8 et 9), un seul pont réglé avec
  `bridge vlan`, sans sous-interface sur `eth0`. L'évaluation vérifie la méthode ;
- l'évaluation observe la maquette telle qu'elle tourne (`ip`, `bridge`, `nft`, `iptables`, la console
  du switch, puis des `ping` et des requêtes web **depuis vos machines** vers `ext1` et `ext2`).
""": """
Already in place (do not modify): the addresses above (except those marked *to come*, which you
will configure), the default route of the machines `m1` to `m8` via `router` (`.254`, which
does not route yet), that of `b1` and `b2` via `router` on `trunk`, the names in `/etc/hosts`
(`m1`... `m9`, `ext1`, `ext2`, `b1_trunk`, `b2_trunk`, `b3_trunk`, `router_ext`, `router_trunk`,
`router2_ext`, `router2_trunk`). Routing is **disabled** everywhere. There is no DNS. On `b1`
and `b2`, only `eth0` is configured; on `b3`, nothing is.

A web server runs on **every machine** on TCP ports **80 and 8080**: `curl http://ext1/` or
`curl http://ext1:8080/` shows `SERVER=` (who answers), `CLIENT_IP=` (the client address **as
seen by the server**: behind a NAT, that of the router) and `TTL=` (the TTL of the received
packet). Captures are done with `tcpdump` (`-e` to see the 802.1Q tags), `tshark` or
`wireshark`. The console of the `trunk` switch is in the **Networks** tab (*Connect* button).

**Plan of the lab.**

1. **Check** of the `trunk` network (b1, b2, router);
2. **VLANs {vlan_odd} and {vlan_even}** on `eth0` of b1 and b2, capture on `eth0` and `eth0.{vlan_odd}`;
3. **Bridge `breven`** (eth2 + eth0.{vlan_even}): m2 reaches m4 and m6;
4. **Bridge `brodd`** (eth1 + eth0.{vlan_odd}): m1 reaches m3 and m5;
5. **Router on a stick**: `router` connects the two VLANs;
6. **Source NAT** on `router`: everyone reaches ext1 and ext2;
7. **New machine `m9`** on a free port of the `trunk` switch;
8. **A single bridge on `b3`** for both VLANs, with `bridge vlan`: m7 reaches m1, m8 reaches m2;
9. **Addresses of `b3`** on that bridge, untagged and in VLAN {vlan_odd};
10. **Brouter** on b2: the traffic of m3 (then some flows) goes out through `router2`;
11. **TTL**: effect of the brouter, correction, default TTL.

Rules for the whole lab:

- the questions are to be done **in order** and the configuration of a finished question stays
  in place (the evaluation checks the final state of everything);
- all the configuration of this lab is volatile (`ip`, `nft`, `sysctl -w`): it does not survive
  a restart of a machine;
- the names of the bridges are imposed: **`brodd`** (VLAN {vlan_odd}, odd machines) and
  **`breven`** (VLAN {vlan_even}, even machines); the sub-interfaces are called
  `eth0.{vlan_odd}`, `eth0.{vlan_even}` (on `b1`, `b2`) and `eth1.{vlan_odd}`, `eth1.{vlan_even}` (on the routers);
- two methods are to be practised, **each on its own machines**: on `b1` and `b2`, one sub-interface and one
  bridge per VLAN, **without `bridge vlan` or `vlan_filtering`**; on `b3` (questions 8 and 9), a single bridge
  set with `bridge vlan`, without a sub-interface on `eth0`. The evaluation checks the method;
- the evaluation observes the setup as it runs (`ip`, `bridge`, `nft`, `iptables`, the switch console,
  then `ping`s and web requests **from your machines** to `ext1` and `ext2`).
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit
les formulaires : sous-interfaces et ponts de `b1` / `b2`, sous-interfaces et NAT des deux routeurs,
`m9` adressée et son port placé dans le VLAN {vlan_odd} (résolu par le numéro de port réel), pont `br0` de
`b3` avec les VLAN de ses ports et ses deux adresses, route par
défaut de `b2` vers `router2`, la table `bridge brouter` et ses deux règles, la règle `TTL` et le
`ip_default_ttl` de `m5`. Il est ré-applicable (ce qu'il trouve est d'abord supprimé).

L'évaluation lit `ip -d link` / `ip addr` (sous-interfaces, ponts, leurs ports et leur `vlan_filtering`,
adresses), `bridge vlan show` sur `b3`,
`ip route`, `ip_forward`, `nft list ruleset` et `iptables -t mangle -S` sur `b2`, la console du switch
(`port/allprint`, `vlan/allprint` : VLAN du port de `m9`), puis des `ping` entre les machines et des
`curl` vers les pages de `ext1` / `ext2` depuis `m1`... `m9` et `b2` : `CLIENT_IP` dit par quel
routeur la requête est sortie, `TTL` combien de routeurs elle a traversés. Une évaluation dure
une dizaine de secondes. Le brouter est en nftables (famille `bridge`), voir la section @@ref:brouter@@ des
Informations : l'`ebtables` de l'image (1.8.11, nft) refuse la cible `redirect` de la table `broute`.
""": """
**For the instructor.** Each question ends with its solution, computed for the addresses of this
project. The `final` state (*Apply Configuration* tab) applies the whole solution and fills in
the forms: sub-interfaces and bridges of `b1` / `b2`, sub-interfaces and NAT of both routers,
`m9` addressed and its port placed in VLAN {vlan_odd} (resolved through the real port number),
bridge `br0` of `b3` with the VLANs of its ports and its two addresses,
default route of `b2` via `router2`, the `bridge brouter` table and its two rules, the `TTL` rule
and the `ip_default_ttl` of `m5`. It can be applied again (what it finds is removed first).

The evaluation reads `ip -d link` / `ip addr` (sub-interfaces, bridges, their ports and their
`vlan_filtering`, addresses), `bridge vlan show` on `b3`, `ip route`, `ip_forward`,
`nft list ruleset` and `iptables -t mangle -S` on `b2`, the switch console (`port/allprint`,
`vlan/allprint`: VLAN of the port of `m9`), then `ping`s between the machines and `curl` requests
to the pages of `ext1` / `ext2` from `m1`... `m9` and `b2`:
`CLIENT_IP` tells through which router the request went out, `TTL` how many routers it crossed.
An evaluation takes about ten seconds. The brouter is in nftables (`bridge` family), see section
@@ref:brouter@@ of the Informations: the `ebtables` of the image (1.8.11, nft) refuses the
`redirect` target of the `broute` table.
""",
    "Partie 1 — VLAN 802.1Q sur b1 et b2 (questions 1 et 2)": "Part 1 — 802.1Q VLANs on b1 and b2 (questions 1 and 2)",
    "Vérification du réseau trunk": "Checking the trunk network",
    """
Vérifiez que `b1` (`{b1_trunk}`), `b2` (`{b2_trunk}`) et `router` (`{router_trunk}`) sont
joignables entre elles (`ping`). Sur `b2`, capturez pendant ce temps avec `tcpdump -e -n -i eth0
icmp` : ces trames traversent le switch `trunk` **sans étiquette** (VLAN par défaut des ports
trunk). Ouvrez la console du switch (onglet *Réseaux*) et regardez `port/print` et `vlan/print` :
repérez les ports de `b1`, `b2`, `b3`, `router`, `router2` (étiquetés `tagged=1` dans les VLAN {vlan_odd}
et {vlan_even}) et celui de `m9`.
""": """
Check that `b1` (`{b1_trunk}`), `b2` (`{b2_trunk}`) and `router` (`{router_trunk}`) can reach
each other (`ping`). Meanwhile, capture on `b2` with `tcpdump -e -n -i eth0 icmp`: these frames
cross the `trunk` switch **untagged** (default VLAN of the trunk ports). Open the switch console
(*Networks* tab) and look at `port/print` and `vlan/print`: find the ports of `b1`, `b2`, `b3`,
`router`, `router2` (marked `tagged=1` in VLANs {vlan_odd} and {vlan_even}) and that of `m9`.
""",
    """
**Indice 1.** Le VLAN dans lequel arrivent les trames sans étiquette d'un port trunk est dans la section
@@ref:vlans@@ ; les commandes de la console du switch et ce que montre `port/print` sont dans la section
@@ref:switch@@.
""": """
**Hint 1.** The VLAN in which the untagged frames of a trunk port arrive is in section @@ref:vlans@@;
the commands of the console of the switch and what `port/print` shows are in section @@ref:switch@@.
""",
    """
**Indice 2.**

- Rien n'est à configurer ici : si un `ping` échoue, vérifiez l'adresse tapée dans le tableau
  d'adressage.
- Lancez `tcpdump` sur `b2` **avant** les pings de `b1`. Une trame sans étiquette commence par
  `ethertype IPv4 (0x0800)` ; avec une étiquette, elle commencerait par `ethertype 802.1Q (0x8100)`.
- `vlan/print` ne donne que des numéros de port : c'est `port/print` qui dit quelle machine est branchée
  sur chacun. Un même port peut être sans étiquette dans un VLAN et étiqueté dans d'autres.
- Le point de cette question n'est compté qu'une fois les sous-interfaces de la question suivante
  créées.
""": """
**Hint 2.**

- Nothing has to be configured here: if a `ping` fails, check the address you typed against the
  addressing table.
- Start `tcpdump` on `b2` **before** the pings of `b1`. An untagged frame starts with
  `ethertype IPv4 (0x0800)`; with a tag, it would start with `ethertype 802.1Q (0x8100)`.
- `vlan/print` only gives port numbers: `port/print` tells which machine is plugged into each of them.
  One port can be untagged in one VLAN and tagged in others.
- The point of this question only counts once the sub-interfaces of the next question exist.
""",
    """
**Indice 3.** Sur `b2`, laissez tourner :

```
tcpdump -e -n -i eth0 icmp
```

et sur `b1` :

```
ping -c 3 {b2_trunk}
ping -c 3 {router_trunk}
```

Dans la console du switch, `port/print` : sous chaque ligne `Port …`, celle qui contient
`kathara b1:eth0`, `kathara m9:eth0`… nomme la machine branchée. Puis `vlan/print` : ces numéros de
port, VLAN par VLAN, avec `tagged=1` ou `tagged=0`.
""": """
**Hint 3.** On `b2`, leave this running:

```
tcpdump -e -n -i eth0 icmp
```

and on `b1`:

```
ping -c 3 {b2_trunk}
ping -c 3 {router_trunk}
```

In the console of the switch, `port/print`: under each line `Port …`, the one that holds
`kathara b1:eth0`, `kathara m9:eth0`… names the machine plugged there. Then `vlan/print`: these port
numbers, VLAN by VLAN, with `tagged=1` or `tagged=0`.
""",
    """
**Solution.** Rien à configurer : les trois adresses sont en place à l'ouverture. `vlan/print` montre
le VLAN `0000` (tous les ports, `tagged=0`) et les VLAN `0111` / `0222` avec les cinq ports trunk
`tagged=1` ; `port/print` donne `untagged_vlan=0000` pour chacun, dont celui de `m9`
(`kathara m9:eth0`). L'évaluation fait `ping` depuis `b1` vers `b2` et `router` ; le point compte une fois
les sous-interfaces VLAN de la question suivante créées.
""": """
**Solution.** Nothing to configure: the three addresses are in place when the project opens.
`vlan/print` shows VLAN `0000` (all the ports, `tagged=0`) and VLANs `0111` / `0222` with the
five trunk ports `tagged=1`; `port/print` gives `untagged_vlan=0000` for each of them, including
that of `m9` (`kathara m9:eth0`). The evaluation runs `ping` from `b1` to `b2` and `router`; the point counts once the
VLAN sub-interfaces of the next question are created.
""",
    "VLAN {odd} et {even} sur b1 et b2": "VLANs {odd} and {even} on b1 and b2",
    """
Sur l'interface `eth0` de `b1` et de `b2`, créez les deux sous-interfaces VLAN `eth0.{odd}` et
`eth0.{even}` (section @@ref:subinterfaces@@ des Informations), attribuez les adresses :

- `{b1_odd}` à `eth0.{odd}` sur `b1`,
- `{b2_odd}` à `eth0.{odd}` sur `b2`.

Sur `b1` et `b2`, tout se fait avec ces sous-interfaces, puis un pont par VLAN dans les deux questions
suivantes : **pas de `bridge vlan` ici**, cette commande est réservée à `b3` (question 8).

Montez toutes les interfaces et vérifiez que `b1` et `b2` se joignent **à travers le VLAN
{odd}** (`ping {b2_odd_ip}` depuis `b1`). Pendant ces pings, capturez sur `b1` avec `tcpdump -e -n
-i eth0 icmp`, puis avec `tcpdump -e -n -i eth0.{odd} icmp` (ou Wireshark). Quelle différence y
a-t-il entre les deux captures ?
""": """
On the `eth0` interface of `b1` and of `b2`, create the two VLAN sub-interfaces `eth0.{odd}` and
`eth0.{even}` (section @@ref:subinterfaces@@ of the Informations), and assign the addresses:

- `{b1_odd}` to `eth0.{odd}` on `b1`,
- `{b2_odd}` to `eth0.{odd}` on `b2`.

On `b1` and `b2`, everything is done with these sub-interfaces, then one bridge per VLAN in the next two
questions: **no `bridge vlan` here**, that command is kept for `b3` (question 8).

Bring all the interfaces up and check that `b1` and `b2` reach each other **through VLAN
{odd}** (`ping {b2_odd_ip}` from `b1`). During these pings, capture on `b1` with
`tcpdump -e -n -i eth0 icmp`, then with `tcpdump -e -n -i eth0.{odd} icmp` (or Wireshark). What
is the difference between the two captures?
""",
    """
**Indice 1.** Les commandes, de la création de la sous-interface à son adresse, sont au début de la
section @@ref:subinterfaces@@ ; la lecture d'une capture avec `tcpdump -e`, à sa fin.
""": """
**Hint 1.** The commands, from the creation of the sub-interface to its address, are at the start of
section @@ref:subinterfaces@@; how to read a capture made with `tcpdump -e` is at its end.
""",
    """
**Indice 2.**

- Une sous-interface est créée **inactive** : `ip link set eth0.{odd} up`, et de même pour
  `eth0.{even}`, qui reste sans adresse.
- C'est l'option `id` qui fixe le VLAN, pas le nom : `ip -d link show eth0.{odd}` doit afficher
  `vlan protocol 802.1Q id {odd}`.
- `b1` et `b2` se configurent toutes les deux. `Destination Host Unreachable` depuis `b1` veut dire que
  personne ne répond dans ce VLAN : regardez `ip -br address` sur `b2`.
- `ping` prend l'adresse sans le `/24` (sinon : `Name or service not known`). Laissez-le tourner dans un
  terminal pendant les deux captures, faites dans un second.
""": """
**Hint 2.**

- A sub-interface is created **down**: `ip link set eth0.{odd} up`, and the same for `eth0.{even}`,
  which stays without an address.
- The `id` option sets the VLAN, not the name: `ip -d link show eth0.{odd}` must show
  `vlan protocol 802.1Q id {odd}`.
- `b1` and `b2` must both be configured. `Destination Host Unreachable` from `b1` means that nobody
  answers in this VLAN: look at `ip -br address` on `b2`.
- `ping` takes the address without the `/24` (otherwise: `Name or service not known`). Leave it running
  in one terminal during the two captures, made in a second one.
""",
    """
**Indice 3.** Sur `b1` :

```
{b1}```

Sur `b2` :

```
{b2}```

Puis, sur `b1`, `ping {b2_odd}` dans un terminal et, dans un autre, `tcpdump -e -n -i eth0 icmp`, puis
`tcpdump -e -n -i eth0.{odd} icmp`.
""": """
**Hint 3.** On `b1`:

```
{b1}```

On `b2`:

```
{b2}```

Then, on `b1`, `ping {b2_odd}` in one terminal and, in another one, `tcpdump -e -n -i eth0 icmp`, then
`tcpdump -e -n -i eth0.{odd} icmp`.
""",
    """
- longueur des trames du ping dans la capture sur `eth0`, en octets (`ping` sans option de taille ; le premier `length` de la ligne) : @@{len_eth0:[0-9]+}@@
- longueur des mêmes trames dans la capture sur la sous-interface du VLAN : @@{len_sub:[0-9]+}@@
- numéro de VLAN lu dans la capture sur `eth0` (`vlan N`) : @@{vid:[0-9]+}@@
- taille de l'étiquette 802.1Q, en octets : @@{tag_size:[0-9]+}@@
""": """
- length of the frames of the ping in the capture on `eth0`, in bytes (`ping` without a size option; the first `length` of the line): @@{len_eth0:[0-9]+}@@
- length of the same frames in the capture on the sub-interface of the VLAN: @@{len_sub:[0-9]+}@@
- VLAN number read in the capture on `eth0` (`vlan N`): @@{vid:[0-9]+}@@
- size of the 802.1Q tag, in bytes: @@{tag_size:[0-9]+}@@
""",
    """
**Indice 1.** Lisez les mêmes lignes dans les deux captures, entre les adresses MAC et les adresses IP :
une étiquette s'y affiche `ethertype 802.1Q (0x8100)`, suivi de `vlan` et du numéro. Chaque ligne a deux
`length` : la longueur de la trame est le premier, celui de la fin est la longueur du message ICMP
(section @@ref:subinterfaces@@). L'étiquette est tout ce qui distingue les deux trames.
""": """
**Hint 1.** Read the same lines in the two captures, between the MAC addresses and the IP addresses: a
tag shows there as `ethertype 802.1Q (0x8100)`, followed by `vlan` and the number. Each line has two
`length`: the length of the frame is the first one, the one at the end is the length of the ICMP message
(section @@ref:subinterfaces@@). The tag is all that differs between the two frames.
""",
    """
**Solution.** Sur `b1` (même chose sur `b2` avec `{b2_odd}`) :

```
{cmds}```

`tcpdump -e -n -i eth0 icmp` montre `ethertype 802.1Q (0x8100), length 102: vlan {odd}, p 0,
ethertype IPv4 (0x0800), ...` : sur l'interface physique, chaque trame porte l'étiquette de 4 octets
(102 octets au lieu de 98 pour un ping de 56 octets de données) ; sur `eth0.{odd}` les mêmes trames
sont vues sans étiquette (`ethertype IPv4 (0x0800), length 98`). Le switch `trunk` ne transmet ces
trames qu'aux ports membres du VLAN {odd}.

- Réponses : {len_eth0} ; {len_sub} ; VLAN {odd} ; {tag_size} octets.
- L'évaluation vérifie `eth0.{odd}` / `eth0.{even}` (`ip -d link` : `vlan id`), le `ping` de `b1` vers
  `{b2_odd_ip}` et le formulaire.
""": """
**Solution.** On `b1` (the same on `b2` with `{b2_odd}`):

```
{cmds}```

`tcpdump -e -n -i eth0 icmp` shows `ethertype 802.1Q (0x8100), length 102: vlan {odd}, p 0,
ethertype IPv4 (0x0800), ...`: on the physical interface, every frame carries the 4-byte tag
(102 bytes instead of 98 for a ping with 56 bytes of data); on `eth0.{odd}` the same frames are
seen without a tag (`ethertype IPv4 (0x0800), length 98`). The `trunk` switch forwards these
frames only to the ports that are members of VLAN {odd}.

- Answers: {len_eth0}; {len_sub}; VLAN {odd}; {tag_size} bytes.
- The evaluation checks `eth0.{odd}` / `eth0.{even}` (`ip -d link`: `vlan id`), the `ping` from
  `b1` to `{b2_odd_ip}` and the form.
""",
    "b1 joint toujours b2 et router sur le réseau trunk (trames non étiquetées) une fois les sous-interfaces VLAN créées": "b1 still reaches b2 and router on the trunk network (untagged frames) once the VLAN sub-interfaces are created",
    "eth0.{odd} et eth0.{even} (type vlan, bons identifiants, up) sur b1 et sur b2": "eth0.{odd} and eth0.{even} (type vlan, right identifiers, up) on b1 and on b2",
    "b1 joint {b2_odd} (b2) à travers le VLAN {odd}": "b1 reaches {b2_odd} (b2) through VLAN {odd}",
    "captures sur eth0 et eth0.{odd} : numéro de VLAN, taille de l'étiquette": "captures on eth0 and eth0.{odd}: VLAN number, size of the tag",
    "captures sur eth0 et eth0.{odd} : longueurs des trames": "captures on eth0 and eth0.{odd}: lengths of the frames",
    "Partie 2 — Ponts (questions 3 et 4)": "Part 2 — Bridges (questions 3 and 4)",
    "Pont breven : m2 joint m4 et m6": "Bridge breven: m2 reaches m4 and m6",
    """
Créez sur chacune des machines `b1` et `b2` un pont nommé **`breven`** (section @@ref:bridges@@ des
Informations), ajoutez-lui les interfaces `eth2` et `eth0.{even}`, montez toutes les interfaces
(y compris les nouveaux ponts) et vérifiez que `m2` (`{m2}`) peut joindre `m4` (`{m4}`) et
`m6` (`{m6}`). Observez `bridge fdb show br breven` sur `b1` après ces pings.

`breven` est un pont **ordinaire** : ni `vlan_filtering`, ni `bridge vlan`. C'est la sous-interface
`eth0.{even}` qui met et retire l'étiquette.

*Remarque* : les interfaces `eth0.{even}` de `b1` et `b2` n'ont pour l'instant pas d'adresse IP,
et n'en auront pas besoin : `b1` et `b2` ne sont que des switchs pour le VLAN {even}.
""": """
On each of the machines `b1` and `b2`, create a bridge named **`breven`** (section
@@ref:bridges@@ of the Informations), add the interfaces `eth2` and `eth0.{even}` to it, bring
all the interfaces up (including the new bridges) and check that `m2` (`{m2}`) can reach `m4`
(`{m4}`) and `m6` (`{m6}`). Look at `bridge fdb show br breven` on `b1` after these pings.

`breven` is an **ordinary** bridge: no `vlan_filtering`, no `bridge vlan`. The sub-interface
`eth0.{even}` adds and removes the tag.

*Note*: the interfaces `eth0.{even}` of `b1` and `b2` have no IP address for now, and will not
need one: `b1` and `b2` are only switches for VLAN {even}.
""",
    """
**Indice 1.** La section @@ref:bridges@@ donne les commandes dans l'ordre, pour un autre VLAN : le
pont, ses deux ports, puis `up`. Elle explique aussi pourquoi ponter une sous-interface VLAN avec une
interface physique prolonge le VLAN.
""": """
**Hint 1.** Section @@ref:bridges@@ gives the commands in order, for another VLAN: the bridge, its
two ports, then `up`. It also explains why bridging a VLAN sub-interface with a physical interface
extends the VLAN.
""",
    """
**Indice 2.**

- Il faut un pont sur **chaque** machine, `b1` et `b2` : les trames de `m2` traversent les deux.
- Le pont est créé inactif : sans `ip link set breven up`, rien ne passe. `ip -br link` doit montrer
  `UP` pour `breven`, `eth2` et `eth0.{even}`.
- `bridge link` doit donner deux lignes `master breven` par machine. Si l'une manque, l'interface n'a
  pas été rattachée au pont.
- Pour trouver où les trames s'arrêtent, `tcpdump -e -n -i eth2 arp` sur `b2` pendant le ping de `m2`.
""": """
**Hint 2.**

- A bridge is needed on **each** machine, `b1` and `b2`: the frames of `m2` cross both.
- The bridge is created down: without `ip link set breven up`, nothing goes through. `ip -br link` must
  show `UP` for `breven`, `eth2` and `eth0.{even}`.
- `bridge link` must give two lines `master breven` per machine. If one is missing, that interface was
  not attached to the bridge.
- To find where the frames stop, `tcpdump -e -n -i eth2 arp` on `b2` during the ping of `m2`.
""",
    """
**Indice 3.** Sur `b1`, puis les mêmes commandes sur `b2` :

```
{cmds}```
""": """
**Hint 3.** On `b1`, then the same commands on `b2`:

```
{cmds}```
""",
    """
**Solution.** Sur `b1` et sur `b2` :

```
{cmds}```

Les trames de `m2` entrent sans étiquette par `eth2` de `b1`, le pont les commute vers `eth0.{even}`
qui les étiquette {even} sur `eth0` ; le switch `trunk` les livre aux ports trunk, `b2` les
désétiquette sur son `eth0.{even}` et son pont les commute vers `eth2`, donc vers le switch `even`
et `m4` / `m6`. `bridge fdb show` montre les adresses MAC de `m4` et `m6` apprises sur
`eth0.{even}`. L'évaluation vérifie les ports des deux ponts (`ip -d link` : `master breven`) et
les `ping` de `m2` vers `m4` et `m6`.
""": """
**Solution.** On `b1` and on `b2`:

```
{cmds}```

The frames of `m2` enter untagged through `eth2` of `b1`, the bridge switches them to
`eth0.{even}`, which tags them {even} on `eth0`; the `trunk` switch delivers them to the trunk
ports, `b2` untags them on its `eth0.{even}` and its bridge switches them to `eth2`, hence to the
`even` switch and `m4` / `m6`. `bridge fdb show` shows the MAC addresses of `m4` and `m6` learnt
on `eth0.{even}`. The evaluation checks the ports of both bridges (`ip -d link`: `master breven`)
and the `ping`s from `m2` to `m4` and `m6`.
""",
    "Pont brodd : m1 joint m3 et m5": "Bridge brodd: m1 reaches m3 and m5",
    """
Faites la même chose, toujours sans `bridge vlan`, avec des ponts **`brodd`** (interfaces `eth1` et
`eth0.{odd}`) pour que `m1` (`{m1}`) puisse joindre `m3` (`{m3}`) et `m5` (`{m5}`).

N'oubliez pas de **supprimer** sur `b1` et `b2` l'adresse IP de `eth0.{odd}` et de la remettre
ensuite sur `brodd` (`{b1_odd}` sur `b1`, `{b2_odd}` sur `b2`) : une interface devenue port d'un
pont ne doit plus porter d'adresse. Vérifiez que `b1` et `b2` se joignent toujours par le VLAN
{odd}, et que `m1` joint `b2` (`{b2_odd_ip}`).
""": """
Do the same, still without `bridge vlan`, with bridges **`brodd`** (interfaces `eth1` and
`eth0.{odd}`) so that `m1` (`{m1}`) can reach `m3` (`{m3}`) and `m5` (`{m5}`).

Do not forget to **remove** the IP address of `eth0.{odd}` on `b1` and `b2` and to put it back
on `brodd` afterwards (`{b1_odd}` on `b1`, `{b2_odd}` on `b2`): an interface that has become a
port of a bridge must no longer carry an address. Check that `b1` and `b2` still reach each
other through VLAN {odd}, and that `m1` reaches `b2` (`{b2_odd_ip}`).
""",
    """
**Indice 1.** Les commandes sont celles du pont précédent (section @@ref:bridges@@) ; la fin de cette
section dit où va l'adresse d'une machine qui sert aussi de pont.
""": """
**Hint 1.** The commands are those of the previous bridge (section @@ref:bridges@@); the end of that
section says where the address of a machine that is also a bridge goes.
""",
    """
**Indice 2.**

- Déplacer une adresse demande deux commandes : `ip address del … dev eth0.{odd}`, puis
  `ip address add … dev brodd`, avec le `/24` dans les deux.
- `ip -br address` doit montrer l'adresse sur `brodd` et rien sur `eth0.{odd}`. Si elle est sur les
  deux, la route du réseau peut encore désigner `eth0.{odd}`, qui n'est plus qu'un port.
- `brodd` doit être `up` avant le test, sur `b1` comme sur `b2`.
- Ne touchez ni à `eth0`, qui garde son adresse sur `trunk`, ni à `breven`.
""": """
**Hint 2.**

- Moving an address takes two commands: `ip address del … dev eth0.{odd}`, then
  `ip address add … dev brodd`, with the `/24` in both.
- `ip -br address` must show the address on `brodd` and nothing on `eth0.{odd}`. If it is on both, the
  route of the network can still name `eth0.{odd}`, which is now a mere port.
- `brodd` must be `up` before the test, on `b1` as on `b2`.
- Leave `eth0` alone, which keeps its address on `trunk`, and `breven` too.
""",
    """
**Indice 3.** Sur `b1` :

```
{b1}```

Sur `b2` :

```
{b2}```
""": """
**Hint 3.** On `b1`:

```
{b1}```

On `b2`:

```
{b2}```
""",
    """
**Solution.** Sur `b1` (sur `b2` avec `{b2_odd}`) :

```
{cmds}```

L'adresse sur le pont fait de `b1` à la fois un switch du VLAN {odd} et une machine de ce VLAN
(c'est le pont qui répond aux ARP). L'évaluation vérifie les ports des ponts `brodd`, que les
adresses `{b1_odd}` / `{b2_odd}` sont sur `brodd` (et non sur `eth0.{odd}`), le `ping` de `b1` vers `b2`
et ceux de `m1` vers `m3` et `m5`.
""": """
**Solution.** On `b1` (on `b2` with `{b2_odd}`):

```
{cmds}```

The address on the bridge makes `b1` both a switch of VLAN {odd} and a machine of that VLAN (the
bridge answers the ARP requests). The evaluation checks the ports of the `brodd` bridges, that
the addresses `{b1_odd}` / `{b2_odd}` are on `brodd` (and not on `eth0.{odd}`), the `ping` from
`b1` to `b2` and those from `m1` to `m3` and `m5`.
""",
    "pont breven, sans vlan_filtering, avec les ports eth2 et eth0.{even} sur b1 et sur b2": "bridge breven, without vlan_filtering, with the ports eth2 and eth0.{even} on b1 and on b2",
    "m2 joint m4 et m6 (VLAN {even} prolongé par les ponts)": "m2 reaches m4 and m6 (VLAN {even} extended by the bridges)",
    "pont brodd, sans vlan_filtering, avec les ports eth1 et eth0.{odd} sur b1 et sur b2": "bridge brodd, without vlan_filtering, with the ports eth1 and eth0.{odd} on b1 and on b2",
    "{b1_odd} sur brodd de b1 et {b2_odd} sur brodd de b2, plus rien sur eth0.{odd}": "{b1_odd} on brodd of b1 and {b2_odd} on brodd of b2, nothing left on eth0.{odd}",
    "m1 joint m3 et m5 (VLAN {odd} prolongé par les ponts)": "m1 reaches m3 and m5 (VLAN {odd} extended by the bridges)",
    "Partie 3 — Routeur « on a stick » et NAT (questions 5 et 6)": "Part 3 — Router on a stick and NAT (questions 5 and 6)",
    "router relie les deux VLAN": "router connects the two VLANs",
    """
Ajoutez les VLAN {odd} et {even} sur `router` (sous-interfaces `eth1.{odd}` et `eth1.{even}` de
son port trunk `eth1`) et donnez-lui les adresses `{router_odd}` et `{router_even}`, afin que
`router` puisse joindre les machines `m1` à `m6`. Activez le routage sur `router` (de façon
volatile : `sysctl -w net.ipv4.ip_forward=1`) et vérifiez que **toutes** les machines `m1` à `m6`
sont joignables entre elles (par exemple `ping {m2}` depuis `m1`, `ping {m6}` depuis `m3`).
Observez avec `tcpdump -e -n -i eth1` sur `router` l'aller et le retour d'un ping inter-VLAN :
les deux trames passent par le même câble, avec des étiquettes différentes.
""": """
Add VLANs {odd} and {even} on `router` (sub-interfaces `eth1.{odd}` and `eth1.{even}` of its
trunk port `eth1`) and give it the addresses `{router_odd}` and `{router_even}`, so that `router`
can reach the machines `m1` to `m6`. Enable routing on `router` (in a volatile way:
`sysctl -w net.ipv4.ip_forward=1`) and check that **all** the machines `m1` to `m6` can reach
each other (for example `ping {m2}` from `m1`, `ping {m6}` from `m3`). With
`tcpdump -e -n -i eth1` on `router`, watch the request and the reply of an inter-VLAN ping: both
frames go through the same cable, with different tags.
""",
    """
**Indice 1.** La section @@ref:router-on-a-stick@@ donne les commandes pour deux autres VLAN : une
sous-interface par VLAN sur l'interface branchée au trunk (ici `eth1`), puis `ip_forward`.
""": """
**Hint 1.** Section @@ref:router-on-a-stick@@ gives the commands for two other VLANs: one sub-interface
per VLAN on the interface plugged into the trunk (here `eth1`), then `ip_forward`.
""",
    """
**Indice 2.**

- Les adresses vont sur `eth1.{odd}` et `eth1.{even}`, pas sur `eth1`, qui garde la sienne sur `trunk` ;
  les deux sous-interfaces sont à activer (`up`).
- Procédez en deux temps : `router` doit d'abord joindre lui-même `m1` et `m2` ; ensuite seulement,
  essayez de `m1` à `m2`.
- Si `router` joint `m1` et `m2` mais que `m1` ne joint pas `m2`, c'est le routage :
  `sysctl net.ipv4.ip_forward` doit donner 1.
- Les machines `m1` à `m6` n'ont pas à être modifiées : `ip route` y montre déjà `router` comme
  passerelle.
""": """
**Hint 2.**

- The addresses go on `eth1.{odd}` and `eth1.{even}`, not on `eth1`, which keeps its own on `trunk`;
  both sub-interfaces have to be brought up (`up`).
- Proceed in two steps: `router` itself must first reach `m1` and `m2`; only then try from `m1` to `m2`.
- If `router` reaches `m1` and `m2` but `m1` does not reach `m2`, it is the routing:
  `sysctl net.ipv4.ip_forward` must give 1.
- The machines `m1` to `m6` do not have to be changed: `ip route` already shows `router` as their
  gateway.
""",
    """
**Indice 3.** Sur `router` :

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```
""": """
**Hint 3.** On `router`:

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```
""",
    """
**Solution.** Sur `router` :

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```

Les machines `m1` à `m6` ont déjà `{router_odd}` / `{router_even}` comme route par défaut. L'évaluation
vérifie les sous-interfaces et leurs adresses, `ip_forward`, et des `ping` de `m1` vers `m2` et de `m3`
vers `m6`.
""": """
**Solution.** On `router`:

```
{cmds}sysctl -w net.ipv4.ip_forward=1
```

The machines `m1` to `m6` already have `{router_odd}` / `{router_even}` as their default route.
The evaluation checks the sub-interfaces and their addresses, `ip_forward`, and `ping`s from `m1`
to `m2` and from `m3` to `m6`.
""",
    "NAT source sur router": "Source NAT on router",
    """
Mettez en place sur `router` la traduction d'adresses source (NAT source, *masquerade*, section @@ref:nat@@
des Informations) afin que le trafic provenant des réseaux internes semble provenir de `router`
(`{router_ext}`). Vérifiez que les machines `m1` à `m6` peuvent joindre `ext1` (`{ext1}`) et
`ext2` (`{ext2}`) : `curl http://ext1/` depuis `m5` doit afficher `CLIENT_IP={router_ext}`.
Pourquoi ne pouvaient-elles pas les joindre avant le NAT, alors que `router` routait déjà ?
""": """
Set up source address translation on `router` (source NAT, *masquerade*, section @@ref:nat@@ of
the Informations) so that the traffic coming from the internal networks seems to come from
`router` (`{router_ext}`). Check that the machines `m1` to `m6` can reach `ext1` (`{ext1}`) and
`ext2` (`{ext2}`): `curl http://ext1/` from `m5` must show `CLIENT_IP={router_ext}`. Why could
they not reach them before the NAT, although `router` was already routing?
""",
    """
**Indice 1.** La section @@ref:nat@@ donne la règle avec `iptables` et avec `nft` (une seule des deux
suffit), et ce que `CLIENT_IP` permet de vérifier.
""": """
**Hint 1.** Section @@ref:nat@@ gives the rule with `iptables` and with `nft` (one of the two is
enough), and what `CLIENT_IP` lets you check.
""",
    """
**Indice 2.**

- L'interface de la règle est celle par laquelle les paquets **sortent** vers `ext` : regardez
  `ip -br address` sur `router`.
- `iptables -t nat -S` doit montrer la règle dans `POSTROUTING`. Une règle fausse reste active à côté de
  la bonne : retirez-la avec les mêmes mots et `-D` au lieu de `-A`.
- Pour la dernière question, comparez avant et après la règle ce que voit `tcpdump -n -i eth0 icmp` sur
  `ext1` pendant un ping de `m5`, et lisez `ip route` sur `ext1`.
""": """
**Hint 2.**

- The interface of the rule is the one through which the packets **leave** towards `ext`: look at
  `ip -br address` on `router`.
- `iptables -t nat -S` must show the rule in `POSTROUTING`. A wrong rule stays active beside the right
  one: remove it with the same words and `-D` in place of `-A`.
- For the last question, compare before and after the rule what `tcpdump -n -i eth0 icmp` sees on `ext1`
  during a ping from `m5`, and read `ip route` on `ext1`.
""",
    """
**Indice 3.** Sur `router` :

```
{cmd}
```

puis, sur `m5`, `curl http://ext1/`.
""": """
**Hint 3.** On `router`:

```
{cmd}
```

then, on `m5`, `curl http://ext1/`.
""",
    """
**Solution.** Sur `router` : `iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE` (ou
`nft add table ip nat ; nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}' ;
nft add rule ip nat postrouting oifname "eth0" masquerade`). Sans NAT, `ext1` recevait les paquets de
`{m5}` mais ne savait pas répondre : il n'a aucune route vers `{odd}` (et aucune route par défaut).
L'évaluation lit `CLIENT_IP` sur `ext1` / `ext2` depuis `m5`, `m2` et `m1` : `{router_ext}`.
""": """
**Solution.** On `router`: `iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE` (or
`nft add table ip nat ; nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}' ;
nft add rule ip nat postrouting oifname "eth0" masquerade`). Without NAT, `ext1` received the
packets of `{m5}` but could not answer: it has no route to `{odd}` (and no default route). The
evaluation reads `CLIENT_IP` on `ext1` / `ext2` from `m5`, `m2` and `m1`: `{router_ext}`.
""",
    "eth1.{odd} ({router_odd}) et eth1.{even} ({router_even}) sur router": "eth1.{odd} ({router_odd}) and eth1.{even} ({router_even}) on router",
    "routage activé sur router (net.ipv4.ip_forward)": "routing enabled on router (net.ipv4.ip_forward)",
    "m1 joint m2 et m3 joint m6 (routage entre les VLAN par router)": "m1 reaches m2 and m3 reaches m6 (routing between the VLANs by router)",
    "ext1 et ext2 voient les requêtes de m5, m2 et m1 venir de router ({router_ext})": "ext1 and ext2 see the requests of m5, m2 and m1 come from router ({router_ext})",
    "Partie 4 — Une nouvelle machine m9 (question 7)": "Part 4 — A new machine m9 (question 7)",
    "m9 sur un port libre du switch trunk": "m9 on a free port of the trunk switch",
    """
La machine `m9` est branchée sur un port libre du switch `trunk`, dans le VLAN par défaut, et
n'est pas configurée. Donnez-lui l'adresse `{m9}` et la passerelle par défaut de ce réseau
(`{router_odd}`). Elle ne joint encore personne : ses trames, sans étiquette, restent dans le
VLAN par défaut du switch.

Ouvrez la console du switch `trunk` (onglet *Réseaux*), trouvez le numéro du port de `m9` avec
`port/print` (ligne `kathara m9:eth0`) et placez ce port dans le VLAN {odd} :

```
port/setvlan <port> {odd}
```

Vérifiez avec `vlan/print` que le port est bien dans le VLAN {odd} (`tagged=0` : port d'accès),
puis que `m9` joint `m1` (même VLAN), `m2` (par `router`) et `ext1` (par le NAT).
""": """
The machine `m9` is plugged into a free port of the `trunk` switch, in the default VLAN, and is
not configured. Give it the address `{m9}` and the default gateway of that network
(`{router_odd}`). It cannot reach anyone yet: its frames, untagged, stay in the default VLAN of
the switch.

Open the console of the `trunk` switch (*Networks* tab), find the port number of `m9` with
`port/print` (line `kathara m9:eth0`) and put that port in VLAN {odd}:

```
port/setvlan <port> {odd}
```

Check with `vlan/print` that the port is indeed in VLAN {odd} (`tagged=0`: access port), then
that `m9` reaches `m1` (same VLAN), `m2` (through `router`) and `ext1` (through the NAT).
""",
    """
**Indice 1.** La console du switch et ses commandes sont dans la section @@ref:switch@@ ; la différence
entre un port d'accès et un port trunk, dans la section @@ref:vlans@@.
""": """
**Hint 1.** The console of the switch and its commands are in section @@ref:switch@@; the difference
between an access port and a trunk port is in section @@ref:vlans@@.
""",
    """
**Indice 2.**

- Dans `port/print`, le numéro est sur la ligne `Port …` qui précède `kathara m9:eth0`. Vérifiez-le
  avant `port/setvlan` : le port de `b1` placé par erreur dans le VLAN {odd} couperait `b1` du réseau
  `trunk` (`port/setvlan <port> 0` le remet).
- C'est bien `port/setvlan` qu'il faut, et non `vlan/addport`, qui ferait du port un trunk : `m9` ne
  sait pas lire les étiquettes, elle n'a que `eth0`.
- Tant que le port est dans le mauvais VLAN, `ping` répond `Destination Host Unreachable` depuis `m9`
  elle-même, même si son adresse est juste.
- Vérifiez de proche en proche : `m1` (même VLAN), puis `m2` (par `router`), puis `ext1`.
""": """
**Hint 2.**

- In `port/print`, the number is on the line `Port …` that comes before `kathara m9:eth0`. Check it
  before `port/setvlan`: the port of `b1` put in VLAN {odd} by mistake would cut `b1` off the `trunk`
  network (`port/setvlan <port> 0` puts it back).
- `port/setvlan` is the right command, not `vlan/addport`, which would make the port a trunk: `m9`
  cannot read tags, it only has `eth0`.
- As long as the port is in the wrong VLAN, `ping` answers `Destination Host Unreachable` from `m9`
  itself, even if its address is right.
- Check step by step: `m1` (same VLAN), then `m2` (through `router`), then `ext1`.
""",
    """
**Indice 3.** Sur `m9` :

```
{cmds}```

Dans la console du switch `trunk`, `port/print`, puis, avec le numéro de la ligne `Port …` qui précède
`kathara m9:eth0` :

```
port/setvlan <port> {odd}
```
""": """
**Hint 3.** On `m9`:

```
{cmds}```

In the console of the `trunk` switch, `port/print`, then, with the number of the line `Port …` that
comes before `kathara m9:eth0`:

```
port/setvlan <port> {odd}
```
""",
    """
**Solution.** Sur `m9` :

```
{cmds}```

puis sur la console du switch `port/setvlan N {odd}` (N lu dans `port/print` ; l'état `final` écrit
`port/setvlan @m9 {odd}`, le numéro étant résolu par SRE). Le port devient un port d'accès du VLAN
{odd} : le switch étiquette {odd} les trames de `m9` vers les trunks et désétiquette celles qui lui
reviennent. L'évaluation lit le VLAN du port de `m9` sur le switch (`port/allprint`), l'adresse et
la route de `m9`, puis des `ping` vers `m1` et `m2` et `CLIENT_IP` sur `ext1`.
""": """
**Solution.** On `m9`:

```
{cmds}```

then on the switch console `port/setvlan N {odd}` (N read in `port/print`; the `final` state
writes `port/setvlan @m9 {odd}`, the number being resolved by SRE). The port becomes an access
port of VLAN {odd}: the switch tags the frames of `m9` with {odd} towards the trunks and untags
those coming back to it. The evaluation reads the VLAN of the port of `m9` on the switch
(`port/allprint`), the address and the route of `m9`, then `ping`s to `m1` and `m2` and
`CLIENT_IP` on `ext1`.
""",
    "sur le switch trunk, le port de m9 est un port d'accès du VLAN {odd}": "on the trunk switch, the port of m9 is an access port of VLAN {odd}",
    "m9 : adresse {m9} sur eth0, route par défaut via {router_odd}": "m9: address {m9} on eth0, default route via {router_odd}",
    "m9 joint m1 (même VLAN), m2 (par router) et ext1 (par le NAT de router)": "m9 reaches m1 (same VLAN), m2 (through router) and ext1 (through the NAT of router)",
    "Partie 5 — Un seul pont pour les deux VLAN : b3 et bridge vlan (questions 8 et 9)": "Part 5 — A single bridge for both VLANs: b3 and bridge vlan (questions 8 and 9)",
    "b3 : un seul pont pour les deux VLAN": "b3: a single bridge for both VLANs",
    """
`b3` est branchée comme `b1` : `eth0` sur un port trunk du switch `trunk` (VLAN {odd} et {even} étiquetés),
`eth1` vers `m7` (`{m7}`, VLAN {odd}), `eth2` vers `m8` (`{m8}`, VLAN {even}). `m7` et `m8` sont déjà
configurées ; sur `b3`, rien ne l'est.

Cette fois, **ni sous-interface sur `eth0`, ni pont par VLAN** : créez sur `b3` un seul pont, nommé
**`br0`**, qui gère lui-même les VLAN (section @@ref:vlan-aware-bridge@@ des Informations), avec `eth0`,
`eth1` et `eth2` comme ports. Réglez ensuite les VLAN de chaque port avec `bridge vlan` :

- `eth0` : port trunk, VLAN {odd} et {even} étiquetés (ses trames sans étiquette restent dans le VLAN 1) ;
- `eth1` : port d'accès du VLAN {odd}, et d'aucun autre ;
- `eth2` : port d'accès du VLAN {even}, et d'aucun autre.

Relisez votre configuration avec `bridge vlan show`, puis vérifiez que `m7` joint `m1` (`{m1}`), que
`m8` joint `m2` (`{m2}`) et que `m7` joint `m8` par `router`. Regardez enfin `bridge fdb show br br0` :
pourquoi l'adresse MAC de l'interface `eth1` de `router` y est-elle présente dans les deux VLAN ?
""": """
`b3` is plugged in like `b1`: `eth0` on a trunk port of the `trunk` switch (VLANs {odd} and {even} tagged),
`eth1` to `m7` (`{m7}`, VLAN {odd}), `eth2` to `m8` (`{m8}`, VLAN {even}). `m7` and `m8` are already
configured; on `b3`, nothing is.

This time, **no sub-interface on `eth0` and no bridge per VLAN**: create on `b3` a single bridge, named
**`br0`**, which handles the VLANs itself (section @@ref:vlan-aware-bridge@@ of the Informations), with
`eth0`, `eth1` and `eth2` as ports. Then set the VLANs of each port with `bridge vlan`:

- `eth0`: trunk port, VLANs {odd} and {even} tagged (its untagged frames stay in VLAN 1);
- `eth1`: access port of VLAN {odd}, and of no other;
- `eth2`: access port of VLAN {even}, and of no other.

Read your configuration again with `bridge vlan show`, then check that `m7` reaches `m1` (`{m1}`), that
`m8` reaches `m2` (`{m2}`) and that `m7` reaches `m8` through `router`. Finally look at `bridge fdb show
br br0`: why is the MAC address of the interface `eth1` of `router` there in both VLANs?
""",
    """
**Indice 1.** La section @@ref:vlan-aware-bridge@@ donne les commandes dans l'ordre, pour un autre VLAN :
le pont, ses ports, puis les VLAN de chaque port. Elle dit aussi à quoi servent `pvid` et `untagged`.
""": """
**Hint 1.** Section @@ref:vlan-aware-bridge@@ gives the commands in order, for another VLAN: the bridge,
its ports, then the VLANs of each port. It also says what `pvid` and `untagged` are for.
""",
    """
**Indice 2.**

- `ip -d link show br0` doit afficher `vlan_filtering 1`. S'il vaut 0, `bridge vlan show` montre bien vos
  réglages, mais le pont n'en tient pas compte : `ip link set br0 type bridge vlan_filtering 1`.
- Dans `bridge vlan show`, `eth0` a trois VLAN (1, {odd} et {even}, les deux derniers sans aucun mot à
  côté) ; `eth1` et `eth2` n'en ont qu'un, suivi de `PVID Egress Untagged`. Si le VLAN 1 y est encore,
  retirez-le avec `bridge vlan del`.
- `pvid` oublié sur `eth1` : les trames de `m7` n'entrent pas dans le VLAN {odd}. `untagged` oublié :
  `m7` reçoit des trames étiquetées, qu'elle ignore. Dans les deux cas, le ping échoue.
- Pas de `eth0.{odd}` sur `b3`, même inactive : elle prendrait les trames du VLAN {odd} avant le pont.
- Pour trouver où les trames s'arrêtent, `tcpdump -e -n -i eth0 arp` sur `b3` pendant le ping de `m7` :
  la requête doit sortir avec `vlan {odd}`.
""": """
**Hint 2.**

- `ip -d link show br0` must show `vlan_filtering 1`. If it is 0, `bridge vlan show` does show your
  settings, but the bridge ignores them: `ip link set br0 type bridge vlan_filtering 1`.
- In `bridge vlan show`, `eth0` has three VLANs (1, {odd} and {even}, the last two with no word beside
  them); `eth1` and `eth2` have only one, followed by `PVID Egress Untagged`. If VLAN 1 is still there,
  remove it with `bridge vlan del`.
- `pvid` forgotten on `eth1`: the frames of `m7` do not enter VLAN {odd}. `untagged` forgotten: `m7`
  receives tagged frames, which it ignores. In both cases, the ping fails.
- No `eth0.{odd}` on `b3`, even inactive: it would take the frames of VLAN {odd} before the bridge.
- To find where the frames stop, `tcpdump -e -n -i eth0 arp` on `b3` during the ping of `m7`: the request
  must leave with `vlan {odd}`.
""",
    """
**Indice 3.** Sur `b3` :

```
{cmds}```

puis `ping {m1}` sur `m7` et `ping {m2}` sur `m8`.
""": """
**Hint 3.** On `b3`:

```
{cmds}```

then `ping {m1}` on `m7` and `ping {m2}` on `m8`.
""",
    """
**Solution.** Sur `b3` :

```
{cmds}```

Les trames de `m7` entrent sans étiquette par `eth1`, le pont les place dans le VLAN {odd} (`pvid`) et les
envoie étiquetées {odd} par `eth0` ; au retour, il retire l'étiquette à la sortie de `eth1` (`untagged`).
`b1` fait la même chose avec deux ponts et deux sous-interfaces, et les deux méthodes communiquent : sur
le câble, les trames sont les mêmes. `router` a une seule adresse MAC pour `eth1.{odd}` et `eth1.{even}`
(celle de `eth1`) : le pont l'apprend dans chacun des deux VLAN, car il tient sa table par VLAN.

L'évaluation lit `ip -d link` (pont `br0` actif, `vlan_filtering 1`, ses trois ports, aucune sous-interface
VLAN sur eux) et `bridge vlan show` (VLAN de `eth0`, `eth1`, `eth2`), puis fait un `ping` de `m7` vers `m1`
et de `m8` vers `m2` ; ces deux derniers points demandent le pont ci-dessus.
""": """
**Solution.** On `b3`:

```
{cmds}```

The frames of `m7` enter untagged through `eth1`, the bridge puts them in VLAN {odd} (`pvid`) and sends
them tagged {odd} through `eth0`; on the way back, it removes the tag when they leave `eth1` (`untagged`).
`b1` does the same with two bridges and two sub-interfaces, and the two methods talk to each other: on
the cable, the frames are the same. `router` has a single MAC address for `eth1.{odd}` and `eth1.{even}`
(that of `eth1`): the bridge learns it in each of the two VLANs, as it keeps its table per VLAN.

The evaluation reads `ip -d link` (bridge `br0` up, `vlan_filtering 1`, its three ports, no VLAN
sub-interface on them) and `bridge vlan show` (VLANs of `eth0`, `eth1`, `eth2`), then runs a `ping` from
`m7` to `m1` and from `m8` to `m2`; these last points need the bridge above.
""",
    "Les adresses de b3 sur son pont": "The addresses of b3 on its bridge",
    """
`b3` commute les trames de `m7` et de `m8`, mais n'a elle-même aucune adresse. Donnez-lui, sur son pont :

- `{b3_trunk}` sur le réseau `trunk`, dont les trames circulent sans étiquette ;
- `{b3_odd}` dans le VLAN {odd}, sur une sous-interface `br0.{odd}` **du pont** (et non de `eth0`).

Vérifiez que `b3` joint `router` sur le réseau `trunk` (`{router_trunk}`), puis `b1` (`{b1_odd}`) et `m7`
(`{m7}`) dans le VLAN {odd}. Si la seconde adresse ne joint personne, relisez la ligne `br0` de
`bridge vlan show` : la machine n'est peut-être pas dans ce VLAN.
""": """
`b3` switches the frames of `m7` and `m8`, but has no address itself. Give it, on its bridge:

- `{b3_trunk}` on the `trunk` network, whose frames travel untagged;
- `{b3_odd}` in VLAN {odd}, on a sub-interface `br0.{odd}` **of the bridge** (not of `eth0`).

Check that `b3` reaches `router` on the `trunk` network (`{router_trunk}`), then `b1` (`{b1_odd}`) and `m7`
(`{m7}`) in VLAN {odd}. If the second address reaches nobody, read the `br0` line of `bridge vlan show`
again: the machine may not be in that VLAN.
""",
    """
**Indice 1.** La fin de la section @@ref:vlan-aware-bridge@@ traite les deux cas : une adresse dans le VLAN
des trames sans étiquette, et une adresse dans un autre VLAN.
""": """
**Hint 1.** The end of section @@ref:vlan-aware-bridge@@ covers both cases: an address in the VLAN of the
untagged frames, and an address in another VLAN.
""",
    """
**Indice 2.**

- Une adresse posée sur `eth0` ne servirait à rien : `eth0` est un port du pont, ses trames vont à `br0`.
- `bridge vlan add dev br0 …` demande le mot-clé `self`, sinon la réponse est `RTNETLINK answers:
  Operation not supported` : `br0` est le pont lui-même, et non l'un de ses ports.
- `bridge vlan show` doit donner deux VLAN à `br0` : `1 PVID Egress Untagged` et {odd}, sans `untagged`
  pour ce dernier (`br0.{odd}` attend des trames étiquetées).
- `br0.{odd}` est créée inactive : `ip link set br0.{odd} up`.
""": """
**Hint 2.**

- An address set on `eth0` would be useless: `eth0` is a port of the bridge, its frames go to `br0`.
- `bridge vlan add dev br0 …` needs the keyword `self`, otherwise the answer is `RTNETLINK answers:
  Operation not supported`: `br0` is the bridge itself, not one of its ports.
- `bridge vlan show` must give two VLANs to `br0`: `1 PVID Egress Untagged` and {odd}, without `untagged`
  for the latter (`br0.{odd}` expects tagged frames).
- `br0.{odd}` is created inactive: `ip link set br0.{odd} up`.
""",
    """
**Indice 3.** Sur `b3` :

```
{cmds}```

puis `ping {router_trunk}` et `ping {b1_odd}`.
""": """
**Hint 3.** On `b3`:

```
{cmds}```

then `ping {router_trunk}` and `ping {b1_odd}`.
""",
    """
**Solution.** Sur `b3` :

```
{cmds}```

`br0` est à la fois le pont et l'interface par laquelle `b3` y est reliée. Dans le VLAN 1, elle reçoit
les trames sans étiquette : l'adresse du réseau `trunk` se pose directement dessus. Dans le VLAN {odd}
(`self`), le pont lui livre des trames étiquetées {odd}, que `br0.{odd}` désétiquette. Sur `b1`, il n'y a
rien de tel à faire : le pont `brodd` ne porte qu'un VLAN, sans étiquette.

L'évaluation lit l'adresse de `br0` et celle de `br0.{odd}` (`ip addr`, `ip -d link`), la ligne `br0` de
`bridge vlan show`, puis fait un `ping` de `b3` vers `router` (`{router_trunk}`) et vers `b1` (`{b1_odd}`).
""": """
**Solution.** On `b3`:

```
{cmds}```

`br0` is both the bridge and the interface that connects `b3` to it. In VLAN 1, it receives the untagged
frames: the address of the `trunk` network is set directly on it. In VLAN {odd} (`self`), the bridge
delivers it frames tagged {odd}, which `br0.{odd}` untags. On `b1`, there is nothing like this to do: the
bridge `brodd` carries only one VLAN, untagged.

The evaluation reads the address of `br0` and that of `br0.{odd}` (`ip addr`, `ip -d link`), the `br0` line
of `bridge vlan show`, then runs a `ping` from `b3` to `router` (`{router_trunk}`) and to `b1` (`{b1_odd}`).
""",
    "b3 : un seul pont br0, actif, avec vlan_filtering et les ports eth0, eth1, eth2, sans sous-interface VLAN sur ses ports": "b3: a single bridge br0, up, with vlan_filtering and the ports eth0, eth1, eth2, without a VLAN sub-interface on its ports",
    "bridge vlan : eth0 de b3 transporte les VLAN {odd} et {even} étiquetés": "bridge vlan: eth0 of b3 carries VLANs {odd} and {even} tagged",
    "bridge vlan : eth1 de b3 est un port d'accès du VLAN {odd} seul, eth2 du VLAN {even} seul": "bridge vlan: eth1 of b3 is an access port of VLAN {odd} only, eth2 of VLAN {even} only",
    "m7 joint m1 (VLAN {odd}) et m8 joint m2 (VLAN {even}) par le pont br0 de b3": "m7 reaches m1 (VLAN {odd}) and m8 reaches m2 (VLAN {even}) through the bridge br0 of b3",
    "b3 : {b3_trunk} sur br0, br0 membre du VLAN {odd} (self), {b3_odd} sur br0.{odd}": "b3: {b3_trunk} on br0, br0 a member of VLAN {odd} (self), {b3_odd} on br0.{odd}",
    "par son pont br0, b3 joint router sur le réseau trunk et b1 dans le VLAN {odd}": "through its bridge br0, b3 reaches router on the trunk network and b1 in VLAN {odd}",
    "Partie 6 — Brouter sur b2 (question 10)": "Part 6 — Brouter on b2 (question 10)",
    "Brouter sur b2": "Brouter on b2",
    """
On veut changer la configuration de `b2` afin que le trafic provenant de `m3` sorte vers
l'extérieur par `router2` et non par `router` comme celui de `m5` et des autres machines, **sans
toucher à la configuration de `m3`** (qui garde `router` comme passerelle).

**(a)** Activez le routage sur `router2` et mettez-y en place le NAT source, comme sur `router`.
Changez la **route par défaut de `b2`** pour que le trafic émis par `b2` soit routé par
`router2` (`{router2_trunk}`, sur le réseau `trunk`). Testez avec `curl http://ext1/` depuis `b2`
(`CLIENT_IP={router2_ext}`) et depuis `m3` (toujours `{router_ext}`).

**(b)** Configurez `router2` de la même façon que `router` : sous-interfaces `eth1.{odd}` et
`eth1.{even}` avec les adresses `{router2_odd}` et `{router2_even}`. Vérifiez que `router2` est
joignable depuis `m3` et depuis `m4`.

**(c)** Lisez la section @@ref:brouter@@ des Informations. Activez le routage sur `b2`, puis ajoutez sur `b2`
une règle nftables (famille `bridge`, hook `prerouting`) pour que les paquets IPv4 provenant de
`m3` (`{m3}`) soient **routés** par `b2` au lieu d'être pontés. Vérifiez par `curl http://ext1/`
que le trafic de `m3` sort maintenant par `router2` (`CLIENT_IP={router2_ext}`) alors que celui
de `m5` sort toujours par `router`. Comment les réponses de `ext1` reviennent-elles à `m3` ?

**(d)** Ajoutez sur `b2` une règle pour que les paquets IPv4 arrivant par l'interface `eth1`, à
destination de `ext2` (`{ext2}`) et utilisant TCP vers le port **8080**, soient eux aussi routés
via `router2`. Vérifiez votre configuration avec `curl` depuis `m5` et depuis `m4` vers les ports
80 et 8080 de `ext1` et de `ext2` : seules les requêtes de `m5` vers `ext2:8080` doivent sortir
par `router2`.
""": """
We want to change the configuration of `b2` so that the traffic coming from `m3` goes out to the
outside through `router2` and not through `router` like that of `m5` and the other machines,
**without touching the configuration of `m3`** (which keeps `router` as its gateway).

**(a)** Enable routing on `router2` and set up source NAT there, as on `router`. Change the
**default route of `b2`** so that the traffic sent by `b2` is routed through `router2`
(`{router2_trunk}`, on the `trunk` network). Test with `curl http://ext1/` from `b2`
(`CLIENT_IP={router2_ext}`) and from `m3` (still `{router_ext}`).

**(b)** Configure `router2` the same way as `router`: sub-interfaces `eth1.{odd}` and
`eth1.{even}` with the addresses `{router2_odd}` and `{router2_even}`. Check that `router2` can
be reached from `m3` and from `m4`.

**(c)** Read section @@ref:brouter@@ of the Informations. Enable routing on `b2`, then add on
`b2` an nftables rule (`bridge` family, `prerouting` hook) so that the IPv4 packets coming from
`m3` (`{m3}`) are **routed** by `b2` instead of being bridged. Check with `curl http://ext1/`
that the traffic of `m3` now goes out through `router2` (`CLIENT_IP={router2_ext}`) while that
of `m5` still goes out through `router`. How do the replies of `ext1` come back to `m3`?

**(d)** Add on `b2` a rule so that the IPv4 packets arriving through the interface `eth1`,
destined for `ext2` (`{ext2}`) and using TCP to port **8080**, are routed via `router2` too.
Check your configuration with `curl` from `m5` and from `m4` to ports 80 and 8080 of `ext1` and
of `ext2`: only the requests of `m5` to `ext2:8080` must go out through `router2`.
""",
    """
**Indice 1.** Pour (a) et (b), reprenez vos commandes de `router` (sections @@ref:nat@@ et
@@ref:router-on-a-stick@@). Pour (c) et (d), la section @@ref:brouter@@ donne la table, la chaîne, une
règle complète pour une adresse source, et la liste des autres critères.
""": """
**Hint 1.** For (a) and (b), take your commands of `router` again (sections @@ref:nat@@ and
@@ref:router-on-a-stick@@). For (c) and (d), section @@ref:brouter@@ gives the table, the chain, a
complete rule for a source address, and the list of the other criteria.
""",
    """
**Indice 2.**

- (a) `b2` a déjà une route par défaut : `ip route replace`, car `ip route add` répond
  `RTNETLINK answers: File exists`.
- (c) L'adresse MAC à écrire est celle du pont par lequel passent les trames de `m3`, sur `b2`. Il faut
  les **deux** actions, `meta pkttype set host` et `ether daddr set`, et une chaîne du hook
  `prerouting`.
- `curl` bloqué sur `m3` une fois la règle en place : `net.ipv4.ip_forward` est à 0 sur `b2`, ou
  `meta pkttype set host` manque. `CLIENT_IP` inchangé : la règle n'attrape rien, ou `ether daddr set`
  manque. Relisez `nft list ruleset`.
- (d) Trois critères à la fois : l'interface d'entrée, l'adresse de destination, le port TCP de
  destination. Une règle fausse s'efface avec `nft flush table bridge brouter`, qui vide aussi la bonne.
""": """
**Hint 2.**

- (a) `b2` already has a default route: `ip route replace`, since `ip route add` answers
  `RTNETLINK answers: File exists`.
- (c) The MAC address to write is that of the bridge the frames of `m3` go through, on `b2`. **Both**
  actions are needed, `meta pkttype set host` and `ether daddr set`, in a chain of the `prerouting`
  hook.
- `curl` hangs on `m3` once the rule is there: `net.ipv4.ip_forward` is 0 on `b2`, or
  `meta pkttype set host` is missing. `CLIENT_IP` unchanged: the rule catches nothing, or
  `ether daddr set` is missing. Read `nft list ruleset` again.
- (d) Three criteria at once: the incoming interface, the destination address, the destination TCP port.
  A wrong rule is removed by `nft flush table bridge brouter`, which empties the right one too.
""",
    """
**Indice 3.** Sur `router2`, pour (a) et (b) :

```
{router2}```

Sur `b2`, la route par défaut de (a), puis (c) et (d) :

```
{b2}```
""": """
**Hint 3.** On `router2`, for (a) and (b):

```
{router2}```

On `b2`, the default route of (a), then (c) and (d):

```
{b2}```
""",
    """
**Solution.** (a) Sur `router2` : `sysctl -w net.ipv4.ip_forward=1` et
`iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE` ; sur `b2` : `{b2_route}`.

(b) Sur `router2` :

```
{router2}```

(c) et (d) Sur `b2` :

```
{brouter}```

La première règle réécrit l'adresse MAC de destination des trames de `m3` avec celle du pont
`brodd` et les marque `host` : le pont les livre à la pile IP de `b2`, qui les route par sa
route par défaut (`router2`), qui fait le NAT. Les réponses reviennent de `router2` par sa
sous-interface `eth1.{odd}` (il connaît `{odd_net}`) : trames étiquetées {odd} vers `b2`,
désétiquetées sur `eth0.{odd}` et pontées vers `eth1` et `m3` sans passer par la couche IP de
`b2`. Avec la seconde règle, seules les requêtes de `m5` vers `ext2:8080` sortent par
`router2` ; `m4` entre par `eth2` et n'est jamais concernée.

L'évaluation lit `ip_forward` de `router2` et `b2`, la route par défaut de `b2`, les règles de la
famille `bridge` dans `nft list ruleset` (une règle `meta pkttype set host` + `ether daddr set`
couvrant `{m3}` ou l'adresse MAC de `m3`, une autre `ip daddr {ext2} tcp dport 8080`), des `ping` de
`m3` / `m4` vers `router2`, et `CLIENT_IP` sur `ext1` / `ext2` depuis `b2`, `m3`, `m5` (ports 80 et 8080)
et `m4`. Les points pour ce qui doit continuer à sortir par `router` ne comptent qu'une fois détourné le
trafic de `m3` (c) ou celui de `m5` vers `ext2:8080` (d) : sans brouter, tout sort déjà par `router`.
""": """
**Solution.** (a) On `router2`: `sysctl -w net.ipv4.ip_forward=1` and
`iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE`; on `b2`: `{b2_route}`.

(b) On `router2`:

```
{router2}```

(c) and (d) On `b2`:

```
{brouter}```

The first rule rewrites the destination MAC address of the frames of `m3` with that of the bridge
`brodd` and marks them `host`: the bridge delivers them to the IP stack of `b2`, which routes
them through its default route (`router2`), which does the NAT. The replies come back from
`router2` through its sub-interface `eth1.{odd}` (it knows `{odd_net}`): frames tagged {odd}
towards `b2`, untagged on `eth0.{odd}` and bridged towards `eth1` and `m3` without going through
the IP layer of `b2`. With the second rule, only the requests of `m5` to `ext2:8080` go out
through `router2`; `m4` enters through `eth2` and is never concerned.

The evaluation reads `ip_forward` of `router2` and `b2`, the default route of `b2`, the rules of
the `bridge` family in `nft list ruleset` (a `meta pkttype set host` + `ether daddr set` rule
covering `{m3}` or the MAC address of `m3`, another one `ip daddr {ext2} tcp dport 8080`), `ping`s from
`m3` / `m4` to `router2`, and `CLIENT_IP` on `ext1` / `ext2` from `b2`, `m3`, `m5` (ports 80 and 8080) and
`m4`. The points for what must keep going out through `router` count only once the traffic of `m3` (c)
or that of `m5` to `ext2:8080` (d) is diverted: without a brouter, everything already goes out through
`router`.
""",
    "router2 route et masque : ext1 voit les requêtes de b2 venir de {router2_ext}": "router2 routes and masquerades: ext1 sees the requests of b2 come from {router2_ext}",
    "route par défaut de b2 via router2 ({router2_trunk})": "default route of b2 via router2 ({router2_trunk})",
    "eth1.{odd} ({router2_odd}) et eth1.{even} ({router2_even}) sur router2, joignables depuis m3 et m4": "eth1.{odd} ({router2_odd}) and eth1.{even} ({router2_even}) on router2, reachable from m3 and m4",
    "routage activé sur b2": "routing enabled on b2",
    "ext1 voit les requêtes de m3 venir de router2 et celles de m5 de router": "ext1 sees the requests of m3 come from router2 and those of m5 from router",
    "règles nftables de la famille bridge sur b2 : paquets de m3, paquets vers ext2 port 8080": "nftables rules of the bridge family on b2: packets from m3, packets to ext2 port 8080",
    "depuis m5, seul ext2:8080 est joint par router2 (ext2:80 et ext1:8080 par router) ; m4 vers ext2:8080 par router": "from m5, only ext2:8080 is reached through router2 (ext2:80 and ext1:8080 through router); m4 to ext2:8080 through router",
    "Partie 7 — TTL (question 11)": "Part 7 — TTL (question 11)",
    "Impact du brouter sur le TTL": "Impact of the brouter on the TTL",
    """
**(a)** Lancez sur `ext1` une capture des paquets TCP reçus (`tcpdump -n -v -i eth0 tcp`,
`tshark -i eth0 -V` ou Wireshark) et faites des requêtes `curl http://ext1/` depuis `m3` et
depuis `m5` (la page affiche aussi `TTL=`). Regardez le **TTL** des paquets semblant provenir de
`router` (requêtes de `m5`) et de `router2` (requêtes de `m3`). Que constatez-vous ?
""": """
**(a)** Start a capture of the received TCP packets on `ext1` (`tcpdump -n -v -i eth0 tcp`,
`tshark -i eth0 -V` or Wireshark) and make `curl http://ext1/` requests from `m3` and from `m5`
(the page also shows `TTL=`). Look at the **TTL** of the packets seeming to come from `router`
(requests of `m5`) and from `router2` (requests of `m3`). What do you notice?
""",
    """
**Indice 1.** Le rôle du TTL, sa valeur de départ sous Linux et la façon de le lire dans une capture
sont au début de la section @@ref:ttl@@.
""": """
**Hint 1.** What the TTL is for, its initial value under Linux and how to read it in a capture are at
the start of section @@ref:ttl@@.
""",
    """
**Indice 2.**

- Avant de mesurer, vérifiez que `CLIENT_IP` est différent pour `m3` et pour `m5` : sinon le brouter de
  la question 10 ne détourne pas les paquets de `m3`.
- Dans la capture, ne lisez que les paquets **reçus** par `ext1` : ses propres réponses partent avec
  leur TTL à elles.
- Comptez, pour chacune des deux machines, les équipements traversés qui **routent** le paquet, et ceux
  qui le commutent seulement.
""": """
**Hint 2.**

- Before measuring, check that `CLIENT_IP` differs for `m3` and for `m5`: otherwise the brouter of
  question 10 does not divert the packets of `m3`.
- In the capture, read only the packets **received** by `ext1`: its own replies leave with a TTL of
  their own.
- For each of the two machines, count the devices on the way that **route** the packet, and those that
  only switch it.
""",
    """
- TTL des paquets de `m5` arrivant sur `ext1` : @@{ttl_m5:[0-9]+}@@
- TTL des paquets de `m3` arrivant sur `ext1` : @@{ttl_m3:[0-9]+}@@
- machines qui **routent** les paquets de `m3` jusqu'à `ext1`, dans l'ordre du trajet (leurs noms, séparés par des espaces) : @@{routers_m3:[A-Za-z0-9 ,]+}@@
""": """
- TTL of the packets of `m5` arriving on `ext1`: @@{ttl_m5:[0-9]+}@@
- TTL of the packets of `m3` arriving on `ext1`: @@{ttl_m3:[0-9]+}@@
- machines that **route** the packets of `m3` up to `ext1`, in the order of the path (their names, separated by spaces): @@{routers_m3:[A-Za-z0-9 ,]+}@@
""",
    """
**Indice 1.** Les deux TTL sont la ligne `TTL=` de `curl http://ext1/`, lancé sur `m5` puis sur `m3` ; à
relever **avant** (b) et (c). Pour le trajet, la section @@ref:ttl@@ dit quels équipements touchent au
TTL, et la section @@ref:brouter@@ ce que devient un paquet détourné : le nombre de machines à nommer est
ce que le TTL a perdu en route.
""": """
**Hint 1.** Both TTLs are the line `TTL=` of `curl http://ext1/`, run on `m5` then on `m3`; read them
**before** (b) and (c). For the path, section @@ref:ttl@@ says which devices touch the TTL, and section
@@ref:brouter@@ what becomes of a diverted packet: the number of machines to name is what the TTL has
lost on the way.
""",
    """
**(b)** Sur `b2`, ajoutez avec `iptables` une règle dans la table `mangle` pour que tous les
paquets qui transitent par `b2` et proviennent de `m3` (`{m3}`) aient leur TTL **augmenté de 1**
(cible `TTL`, voir `man iptables-extensions` et la section @@ref:ttl@@ des Informations). Vérifiez sur
`ext1` que les paquets provenant de `m3` et ceux provenant de `m5` ont de nouveau le même TTL.
*Remarque* : il est dangereux en général d'augmenter le TTL ainsi (paquets tournant
indéfiniment en cas de boucle) !

**(c)** Sur `m5`, changez par `sysctl -w net.ipv4.ip_default_ttl={ttl_m5}` le TTL des paquets
émis par défaut (`sysctl -a` affiche l'ensemble des paramètres du noyau et leurs valeurs). Quel
est à présent le TTL des paquets arrivant sur `ext1` provenant d'une requête web de `m5` ?
""": """
**(b)** On `b2`, add with `iptables` a rule in the `mangle` table so that all the packets that
transit through `b2` and come from `m3` (`{m3}`) have their TTL **increased by 1** (target `TTL`,
see `man iptables-extensions` and section @@ref:ttl@@ of the Informations). Check on `ext1` that
the packets coming from `m3` and those coming from `m5` have the same TTL again.
*Note*: increasing the TTL this way is dangerous in general (packets going round forever in
case of a loop)!

**(c)** On `m5`, change the TTL of the packets sent by default with
`sysctl -w net.ipv4.ip_default_ttl={ttl_m5}` (`sysctl -a` shows all the kernel parameters and
their values). What is now the TTL of the packets arriving on `ext1` from a web request of `m5`?
""",
    """
**Indice 1.** La règle de la table `mangle` et le paramètre `net.ipv4.ip_default_ttl` sont dans la
section @@ref:ttl@@.
""": """
**Hint 1.** The rule of the `mangle` table and the setting `net.ipv4.ip_default_ttl` are in section
@@ref:ttl@@.
""",
    """
**Indice 2.**

- (b) La règle va sur `b2`, avec l'adresse de `m3` en source. Faites la vérification avant (c), qui
  change le TTL des paquets de `m5`.
- Taper deux fois la commande ajoute deux règles, et le TTL augmente deux fois : `iptables -t mangle -S`
  doit n'en montrer qu'une (`-D` avec les mêmes mots en retire une).
- (c) `sysctl -w` se tape sur `m5`, et non sur `ext1` ni sur un routeur : c'est l'émetteur qui choisit
  le TTL de départ.
""": """
**Hint 2.**

- (b) The rule goes on `b2`, with the address of `m3` as the source. Check it before (c), which changes
  the TTL of the packets of `m5`.
- Typing the command twice adds two rules, and the TTL goes up twice: `iptables -t mangle -S` must show
  only one (`-D` with the same words removes one).
- (c) `sysctl -w` is typed on `m5`, neither on `ext1` nor on a router: the sender chooses the initial
  TTL.
""",
    """
**Indice 3.** Sur `b2` :

```
{ttl_rule}
```

Sur `m5` :

```
{default_ttl}
```

puis `curl http://ext1/` sur `m3` et sur `m5` : la ligne `TTL=`.
""": """
**Hint 3.** On `b2`:

```
{ttl_rule}
```

On `m5`:

```
{default_ttl}
```

then `curl http://ext1/` on `m3` and on `m5`: the line `TTL=`.
""",
    """
- TTL des paquets de `m5` arrivant sur `ext1` après ce changement : @@{ttl_m5_after:[0-9]+}@@
""": """
- TTL of the packets of `m5` arriving on `ext1` after this change: @@{ttl_m5_after:[0-9]+}@@
""",
    """
**Indice 1.** Relancez `curl http://ext1/` sur `m5` et lisez `TTL=`, ou calculez-le : la valeur de
départ que vous venez de fixer, et le nombre de routeurs entre `m5` et `ext1`.
""": """
**Hint 1.** Run `curl http://ext1/` on `m5` again and read `TTL=`, or compute it: the initial value
you have just set, and the number of routers between `m5` and `ext1`.
""",
    """
**Solution.** (a) Les paquets de `m5` arrivent avec un TTL de {ttl_m5} (émis à {default}, décrémenté par
`router`), ceux de `m3` avec {ttl_m3} : `b2` les **route** (un saut de plus), puis `router2`. Un pont ne
décrémente pas le TTL. (b) Sur `b2` : `{ttl_rule}` : les paquets de `m3` repartent avec {ttl_m5}
(la chaîne `PREROUTING` de la famille `ip` est traversée après le détournement, puis le routage retire 1).
(c) Sur `m5` : `{default_ttl}` : ses paquets arrivent sur `ext1` avec {ttl_m5_after}.

- Réponses : {ttl_m5} ; {ttl_m3} ; {routers_m3} ; {ttl_m5_after}.
- L'évaluation lit `TTL=` sur la page de `ext1` pour les requêtes de `m3` ({ttl_m5} avec la règle) et de `m5`
  ({ttl_m5_after}), `iptables -t mangle -S` sur `b2` (une cible `TTL --ttl-inc 1` pour `{m3}`) et
  `net.ipv4.ip_default_ttl` sur `m5` ({ttl_m5_value}).
""": """
**Solution.** (a) The packets of `m5` arrive with a TTL of {ttl_m5} (sent with {default},
decremented by `router`), those of `m3` with {ttl_m3}: `b2` **routes** them (one more hop), then
`router2`. A bridge does not decrement the TTL. (b) On `b2`: `{ttl_rule}`: the packets of `m3`
leave again with {ttl_m5} (the `PREROUTING` chain of the `ip` family is traversed after the
diversion, then routing takes 1 off). (c) On `m5`: `{default_ttl}`: its packets arrive on `ext1`
with {ttl_m5_after}.

- Answers: {ttl_m5}; {ttl_m3}; {routers_m3}; {ttl_m5_after}.
- The evaluation reads `TTL=` on the page of `ext1` for the requests of `m3` ({ttl_m5} with the
  rule) and of `m5` ({ttl_m5_after}), `iptables -t mangle -S` on `b2` (a `TTL --ttl-inc 1` target
  for `{m3}`) and `net.ipv4.ip_default_ttl` on `m5` ({ttl_m5_value}).
""",
    "TTL observés sur ext1 depuis m5 et depuis m3": "TTLs observed on ext1 from m5 and from m3",
    "machines qui routent les paquets de m3 jusqu'à ext1": "machines that route the packets of m3 up to ext1",
    "les paquets de m3 arrivent sur ext1 avec un TTL de {ttl} grâce à une règle TTL --ttl-inc 1 sur b2": "the packets of m3 arrive on ext1 with a TTL of {ttl} thanks to a TTL --ttl-inc 1 rule on b2",
    "net.ipv4.ip_default_ttl = {ttl_m5} sur m5 : ses paquets arrivent sur ext1 avec un TTL de {after}": "net.ipv4.ip_default_ttl = {ttl_m5} on m5: its packets arrive on ext1 with a TTL of {after}",
    "TTL des paquets de m5 après le changement de ip_default_ttl": "TTL of the packets of m5 after the change of ip_default_ttl",
}}
