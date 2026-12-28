"""SDN 1 lab: Open vSwitch, OpenFlow and controllers, the basics (sdn2.py: the advanced subjects).

Five independent sites, one device under configuration per part:

1. ``sw1``: a first Open vSwitch bridge, its ports and their access VLANs (``h11``, ``h12``, ``h13``);
2. ``sw2``: a bridge in ``secure`` mode without controller whose flow table the students write by
   hand with ``ovs-ofctl`` (an access list between ``client2``, ``web2``, ``db2`` and ``admin2``);
3. ``ctl3`` + ``sw3``: a reactive controller (OS-Ken's ``simple_switch_13``) reached over an
   out-of-band control network, the OpenFlow exchange captured with tshark (``h31``, ``h32``);
4. ``adm4`` → ``sw4`` (no terminal): the switch managed from the network, OVSDB on port 6640
   (``ovs-vsctl --db=tcp:...``) and a passive OpenFlow listener (``ovs-ofctl ... tcp:sw4:P``):
   a bridge, its ports, and the flows that join ``h41`` and ``h42`` and isolate ``h43``;
5. ``ops5`` → ``ctl5`` (``ofctl_rest``, no terminal) → ``sw5a`` / ``sw5b`` (no terminal): two
   tenants isolated across a trunk with flows pushed through the REST northbound API;
   bonus: a meter limiting ``guest5`` towards ``srv5`` on ``sw5a``.

Grading: ``ovs-vsctl`` / ``ovs-ofctl`` read on the switches, real traffic between the hosts (ping,
the HTTP echo server of ``lib/server_echo.py``, iperf3) and ``ovs-appctl ofproto/trace`` on
``sw2`` for the packets the access list must drop (a trace cannot be fooled by a filter on a
host).  The state ``final`` applies the reference solution (``solve_<part>`` one part); every
question ends with its solution, shown to the instructor only.  Parts 1 to 3 and 5 come from the
former ``sdn.py``.

Image: ``sysreseval/netdev13`` (``images/netdev13/Dockerfile``: base13 + FRR, Open vSwitch 3.5,
OS-Ken 3.0 and the applications ``simple_switch_13`` / ``ofctl_rest``...) for the switches and
controllers; base13 for the hosts.
"""

import random
import re
import uuid
from dataclasses import dataclass, field
from ipaddress import IPv4Network

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_mac_address
from net_config import set_net_config_entry
from ping import eval_ping
from sdn import (
    OPENFLOW_PORT,
    OVSDB_PORT,
    REST_PORT,
    get_flows,
    get_meters,
    get_ovs_state,
    get_trace,
    normalize_decimal_dpid,
    normalize_dpid,
    osken_start_cmd,
    ovs_bridge_cmd,
    ovs_start_cmd,
    rest_cmd,
    table_miss,
    trace_flow,
)
from server_echo_helpers import get_http_echo, install_echo_server
from tc import parse_iperf3

default_language = "fr"
tr = make_tr(default_language)

title = tr("SDN 1 : Open vSwitch, OpenFlow et contrôleurs", en="SDN 1: Open vSwitch, OpenFlow and controllers")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

#: netdev13 weighs 6 by default (FRR daemons running): no FRR runs here
SDN = {"image": sre_docker_image("netdev13"), "weight": 1}
BRIDGE = "br0"
MAC_PREFIX = "02:53:44"
P1_HOSTS = ("h11", "h12", "h13")
P2_HOSTS = ("client2", "web2", "db2", "admin2")
P3_HOSTS = ("h31", "h32")
P4_HOSTS = ("h41", "h42", "h43")
P5_HOSTS = ("red51", "blue51", "red52", "blue52")
BONUS_HOSTS = ("guest5", "srv5")
HOSTS = P1_HOSTS + P2_HOSTS + P3_HOSTS + P4_HOSTS + P5_HOSTS + BONUS_HOSTS
SWITCHES = ("sw1", "sw2", "sw3", "sw4", "sw5a", "sw5b")
# the machines with an address on a control or management network
CONTROL_MACHINES = ("ctl3", "sw3", "adm4", "sw4", "ctl5", "sw5a", "sw5b", "ops5")
# the interface of each switch towards each neighbour (fixed by the topology)
SW1_PORTS = {"h11": "eth0", "h12": "eth1", "h13": "eth2"}
SW2_PORTS = {"client2": "eth0", "web2": "eth1", "db2": "eth2", "admin2": "eth3"}
SW3_PORTS = {"h31": "eth1", "h32": "eth2"}
SW4_PORTS = {"h41": "eth1", "h42": "eth2", "h43": "eth3"}
SW5A_PORTS = {"trunk": "eth1", "red51": "eth2", "blue51": "eth3", "guest5": "eth4", "srv5": "eth5"}
SW5B_PORTS = {"trunk": "eth1", "red52": "eth2", "blue52": "eth3"}
DB_PORT = 5432
SSH_PORT = 22
WEB_PORT = 80
METER_ID = 1
IPERF_SECONDS = 3
# iperf3 sends three times the rate of the meter: without the meter srv5 gets all of it; with it, the rate
# plus at most one second of burst over the test (OVS gives a meter without burst_size a bucket of one
# second of traffic), i.e. at most 1.33 times the rate in 3 s
IPERF_FACTOR = 3
RATE_LOW, RATE_HIGH = 0.5, 1.5
CHOICE_SCOPE = params.EXO_EVAL_SCOPE  # a dropdown answer counts for the instructor only
ACL_FILE = "/root/acl.flows"
REMOTE_FLOWS_FILE = "/root/sw4.flows"  # on adm4 (the reference solution of part 4)
# the passive OpenFlow port of sw4: away from 6653 / 6633 (controllers), 6640 (OVSDB) and 6634 (examples)
LISTEN_PORTS = range(16001, 17000)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # part 1: the access VLANs
    vlan_a: int = 0
    vlan_b: int = 0
    dpid1: int = 0  # the datapath ID the reference solution gives to br0 of sw1
    # part 2: the OpenFlow port numbers of sw2 (interface -> ofport)
    ofports2: dict = field(default_factory=dict)
    # part 3: the datapath ID of sw3
    dpid3: int = 0
    # part 4: the OpenFlow numbers to give to the ports of sw4, its passive OpenFlow port, its system-id
    ofports4: dict = field(default_factory=dict)
    listen4: int = 0
    system_id4: str = ""
    # part 5: the datapath IDs and port numbers of sw5a / sw5b, the rate of the bonus meter (kbit/s)
    dpid5a: int = 0
    dpid5b: int = 0
    ofports5a: dict = field(default_factory=dict)
    ofports5b: dict = field(default_factory=dict)
    meter_rate: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        # VLAN IDs outside the course examples (10, 20) and the round hundreds
        data.vlan_a, data.vlan_b = random.sample([v for v in range(101, 900) if v % 100], 2)
        data.dpid1 = random.randint(0x10000000, 0xFFFFFFFFFFFF)
        # OpenFlow port numbers outside the course examples (1, 2, 3)
        numbers = random.sample(range(5, 49), len(SW2_PORTS))
        data.ofports2 = dict(zip(SW2_PORTS.values(), numbers))
        data.dpid3 = random.randint(0x10000000, 0xFFFFFFFFFFFF)
        data.ofports4 = dict(zip(SW4_PORTS.values(), random.sample(range(5, 49), len(SW4_PORTS))))
        data.listen4 = random.choice(LISTEN_PORTS)
        data.system_id4 = str(uuid.uuid4())
        data.dpid5a, data.dpid5b = random.sample(range(1000, 9999), 2)
        data.ofports5a = dict(zip(SW5A_PORTS.values(), random.sample(range(5, 49), len(SW5A_PORTS))))
        data.ofports5b = dict(zip(SW5B_PORTS.values(), random.sample(range(5, 49), len(SW5B_PORTS))))
        data.meter_rate = random.choice([r for r in range(2500, 9501, 500) if r != 5000])
        # addresses
        (data.nets.lan1, data.nets.lan2, data.nets.lan3, data.nets.lan4, data.nets.lan5, data.nets.lan5g,
         data.nets.ctrl3, data.nets.mgmt4, data.nets.ctrl5) = random_ipv4networks(
            masks=[24] * 9, from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])
        data.ips.h11, data.ips.h12, data.ips.h13 = random_ipv4s(data.nets.lan1, 3)
        data.ips.client2, data.ips.web2, data.ips.db2, data.ips.admin2 = random_ipv4s(data.nets.lan2, 4)
        data.ips.h31, data.ips.h32 = random_ipv4s(data.nets.lan3, 2)
        data.ips.h41, data.ips.h42, data.ips.h43 = random_ipv4s(data.nets.lan4, 3)
        data.ips.adm4, data.ips.sw4 = random_ipv4s(data.nets.mgmt4, 2)
        data.ips.red51, data.ips.blue51, data.ips.red52, data.ips.blue52 = random_ipv4s(data.nets.lan5, 4)
        data.ips.guest5, data.ips.srv5 = random_ipv4s(data.nets.lan5g, 2)
        data.ips.ctl3, data.ips.sw3 = random_ipv4s(data.nets.ctrl3, 2)
        data.ips.ctl5, data.ips.sw5a, data.ips.sw5b, data.ips.ops5 = random_ipv4s(data.nets.ctrl5, 4)
        for host, mac in zip(HOSTS, random_mac_address(prefix=MAC_PREFIX, n=len(HOSTS))):
            setattr(data.macs, host, mac)
        return data

    # -- derived values ------------------------------------------------------------------------

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def mac(self, name: str) -> str:
        return str(getattr(self.macs, name)).replace("-", ":").lower()

    def ofport2(self, host: str) -> int:
        return self.ofports2[SW2_PORTS[host]]

    def ofport4(self, host: str) -> int:
        return self.ofports4[SW4_PORTS[host]]

    def ofport5a(self, neighbour: str) -> int:
        return self.ofports5a[SW5A_PORTS[neighbour]]

    def ofport5b(self, neighbour: str) -> int:
        return self.ofports5b[SW5B_PORTS[neighbour]]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

_LINKS = {
    # network: {machine: interface}
    "sw1_h11": {"sw1": 0, "h11": 0},
    "sw1_h12": {"sw1": 1, "h12": 0},
    "sw1_h13": {"sw1": 2, "h13": 0},
    "sw2_client2": {"sw2": 0, "client2": 0},
    "sw2_web2": {"sw2": 1, "web2": 0},
    "sw2_db2": {"sw2": 2, "db2": 0},
    "sw2_admin2": {"sw2": 3, "admin2": 0},
    "ctrl3": {"ctl3": 0, "sw3": 0},
    "sw3_h31": {"sw3": 1, "h31": 0},
    "sw3_h32": {"sw3": 2, "h32": 0},
    "mgmt4": {"adm4": 0, "sw4": 0},
    "sw4_h41": {"sw4": 1, "h41": 0},
    "sw4_h42": {"sw4": 2, "h42": 0},
    "sw4_h43": {"sw4": 3, "h43": 0},
    "ctrl5": {"ctl5": 0, "sw5a": 0, "sw5b": 0, "ops5": 0},
    "trunk5": {"sw5a": 1, "sw5b": 1},
    "sw5a_red51": {"sw5a": 2, "red51": 0},
    "sw5a_blue51": {"sw5a": 3, "blue51": 0},
    "sw5a_guest5": {"sw5a": 4, "guest5": 0},
    "sw5a_srv5": {"sw5a": 5, "srv5": 0},
    "sw5b_red52": {"sw5b": 2, "red52": 0},
    "sw5b_blue52": {"sw5b": 3, "blue52": 0},
}


class NetScheme(NetScheme0):
    _machine_specs = {
        "sw1": {**SDN, "color": "lightblue"},
        "h11": {"color": "lightgreen"},
        "h12": {"color": "lightgreen"},
        "h13": {"color": "lightgreen"},
        "sw2": {**SDN, "color": "lightblue"},
        "client2": {"color": "lightgreen"},
        "web2": {"color": "lightgreen"},
        "db2": {"color": "lightgreen"},
        "admin2": {"color": "lightgreen"},
        "ctl3": {**SDN, "color": "orange"},
        "sw3": {**SDN, "color": "lightblue"},
        "h31": {"color": "lightgreen"},
        "h32": {"color": "lightgreen"},
        # adm4 runs no daemon: netdev13 for the clients ovs-vsctl, ovs-ofctl and ovsdb-client
        "adm4": {**SDN, "color": "khaki"},
        "sw4": {**SDN, "color": "lightblue", "allow_connection": False},
        "h41": {"color": "lightgreen"},
        "h42": {"color": "lightgreen"},
        "h43": {"color": "lightgreen"},
        "ctl5": {**SDN, "color": "orange", "allow_connection": False},
        "sw5a": {**SDN, "color": "lightblue", "allow_connection": False},
        "sw5b": {**SDN, "color": "lightblue", "allow_connection": False},
        "ops5": {"color": "khaki"},
        "red51": {"color": "lightcoral"},
        "red52": {"color": "lightcoral"},
        "blue51": {"color": "lightskyblue"},
        "blue52": {"color": "lightskyblue"},
        "guest5": {"color": "lightgrey"},
        "srv5": {"color": "lightgrey"},
    }
    # every link but ctrl5 (the controller and two switches) joins two machines: a cable
    _network_specs = {net: {**({} if net == "ctrl5" else {"mode": "cable"}),
                            "color": "orange" if net.startswith(("ctrl", "mgmt")) else "lightgrey"}
                      for net in _LINKS}

    @property
    def _topology(self):
        macs = self.data.macs
        topology = {}
        for net, machines in _LINKS.items():
            topology[net] = {m: ((i, getattr(macs, m)) if m in HOSTS else i) for m, i in machines.items()}
        return topology

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {host: [([getattr(d.ips, host)], [])] for host in HOSTS}
        for m in CONTROL_MACHINES:
            self.net_config[m] = [([getattr(d.ips, m)], [])]

        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi le SDN"), tag="why")
            + tr("""

Un équipement réseau classique fait trois choses :

- le **plan de données** (*data plane*) traite chaque paquet : il cherche dans ses tables (adresses MAC,
  routes, listes d'accès) et transmet, modifie ou jette, à la vitesse du matériel ;
- le **plan de contrôle** (*control plane*) remplit ces tables : apprentissage des adresses MAC, STP,
  OSPF, BGP... ; chaque équipement calcule seul, avec ses voisins, par des protocoles distribués ;
- le **plan de gestion** (*management plane*) : la configuration (CLI, SNMP, fichiers) et la supervision.

Sur un réseau de centaines d'équipements, cette organisation montre ses limites : chaque boîte se
configure à part, dans le langage de son constructeur ; une politique globale (isoler deux clients,
faire passer un flux par un pare-feu) se traduit en dizaines de configurations à garder cohérentes ;
ajouter une fonction attend que les constructeurs l'implémentent.

Le **SDN** (*Software Defined Networking*, réseau défini par logiciel) **sépare le plan de contrôle du
plan de données** :

- les équipements (les *switchs* SDN) ne gardent que le plan de données : des tables de flux que
  d'autres remplissent ;
- un **contrôleur**, logiciel centralisé (logiquement : il peut être réparti sur plusieurs serveurs),
  a la vue de tout le réseau et programme les tables de tous les équipements ;
- les politiques sont écrites par des **applications**, au-dessus du contrôleur, dans un langage de
  programmation ordinaire.

Le réseau devient programmable comme un système informatique : configuration automatisée, réaction
aux événements, fonctions nouvelles sans changer le matériel.
""")
            + info_subtitle(tr("L'architecture"), tag="architecture")
            + tr("""

```
     applications (politique, supervision, pare-feu, équilibrage...)
              │  API nord (northbound) : REST, gRPC, bibliothèques
     ┌────────┴────────┐
     │   contrôleur    │ ── API est-ouest : entre contrôleurs (redondance, fédération)
     └────────┬────────┘
              │  API sud (southbound) : OpenFlow, OVSDB, NETCONF, P4Runtime
     switch   switch   switch    (plan de données)
```

- L'**API sud** (*southbound*) relie le contrôleur aux équipements. **OpenFlow** programme les tables
  de flux ; **OVSDB** (RFC 7047) configure Open vSwitch lui-même (ponts, ports, VLAN) ; **NETCONF**
  et ses modèles YANG configurent les équipements classiques.
- L'**API nord** (*northbound*) est celle que le contrôleur offre aux applications : très souvent une
  API **REST** (HTTP + JSON), parfois une bibliothèque du langage du contrôleur.
- Le réseau qui relie le contrôleur aux switchs est le **réseau de contrôle**. Il est souvent **hors
  bande** (*out-of-band*) : un réseau de gestion séparé, qui ne dépend pas des flux qu'il programme.

Deux façons de remplir les tables :

| mode | principe | avantages / inconvénients |
|------|----------|---------------------------|
| **réactif** | un paquet qui ne correspond à aucune entrée est envoyé au contrôleur, qui décide et installe une entrée pour la suite du flux | s'adapte au trafic ; le premier paquet de chaque flux est lent, le contrôleur est très sollicité et sa perte bloque les nouveaux flux |
| **proactif** | le contrôleur installe à l'avance toutes les entrées nécessaires | aucune latence au premier paquet, le réseau survit à une panne du contrôleur ; les tables doivent tout prévoir |
""")
            + info_subtitle(tr("OpenFlow"), tag="openflow")
            + info_subtitle(tr("Tables et entrées de flux"), level=2, tag="flowtable")
            + tr("""

**OpenFlow** (Open Networking Foundation) est le premier protocole sud du SDN. Un switch OpenFlow a une
ou plusieurs **tables de flux** (*flow tables*), numérotées à partir de 0. Une **entrée** (*flow
entry*) contient :

| champ | rôle |
|-------|------|
| *match* | les champs à comparer : port d'entrée, adresses MAC, type Ethernet, VLAN, adresses IP, protocole, ports TCP/UDP... ; un champ absent est un joker |
| *priority* | 0 à 65535 ; si plusieurs entrées correspondent, **la plus prioritaire gagne** (à priorité égale, le comportement n'est pas défini) |
| *instructions* | les actions à appliquer (*apply-actions*), aller à une autre table (*goto-table*), passer par un compteur de débit (*meter*) |
| *counters* | paquets et octets qui ont correspondu, durée de vie |
| *timeouts* | *idle_timeout* (supprimée après N secondes sans paquet), *hard_timeout* (après N secondes quoi qu'il arrive) ; 0 = jamais |
| *cookie* | une valeur choisie par le contrôleur pour retrouver ses entrées |

Un paquet entre dans la table 0, prend l'entrée qui correspond avec la plus forte priorité, exécute
ses instructions ; un *goto-table* le fait continuer dans une table de numéro supérieur (un
**pipeline**). Un paquet qui ne correspond à rien est **jeté**, sauf s'il existe une entrée **table-miss** :
priorité 0, aucun champ, qui l'envoie en général au contrôleur.

Les actions les plus courantes :

| action | effet |
|--------|-------|
| `output:N` | émettre sur le port OpenFlow numéro N |
| aucune action (`drop`) | jeter |
| `push_vlan` / `set_field:vlan_vid` / `pop_vlan` | ajouter, modifier, retirer une étiquette 802.1Q |
| `set_field:...` | réécrire un champ (adresse MAC, IP, port TCP...) |
| `group:N` | passer par un groupe (TP SDN 2) |

Les ports **réservés** : `CONTROLLER` (au contrôleur, dans un PACKET_IN), `FLOOD` (tous les ports
sauf celui d'entrée), `ALL`, `IN_PORT` (renvoyer par le port d'entrée), `LOCAL` (la pile réseau
du switch lui-même) et `NORMAL` (le traitement d'un switch classique, avec apprentissage MAC : une
extension que propose Open vSwitch). Chaque port a un **numéro OpenFlow** (*ofport*) choisi par le
switch, différent du nom de l'interface.

Les champs se combinent avec des **prérequis** : on ne peut comparer une adresse IP que si le type
Ethernet est IPv4 (`eth_type=0x0800`), un port TCP que si le protocole IP est TCP (`ip_proto=6`).
""")
            + info_subtitle(tr("Les messages"), level=2, tag="messages")
            + tr("""

Le switch ouvre une connexion **TCP vers le contrôleur, port 6653** (6633 dans les anciennes
versions), éventuellement chiffrée en TLS. Les messages principaux :

| message | sens | rôle |
|---------|------|------|
| HELLO | les deux | ouverture ; chacun annonce les versions qu'il parle, la plus haute commune est retenue |
| FEATURES_REQUEST / FEATURES_REPLY | contrôleur → switch → | le switch donne son **identifiant de datapath** (*datapath ID*, **dpid**, 64 bits), son nombre de tables, ses capacités |
| ECHO_REQUEST / ECHO_REPLY | les deux | maintien de la connexion |
| **PACKET_IN** | switch → contrôleur | un paquet envoyé au contrôleur (table-miss ou action `output:CONTROLLER`), avec son port d'entrée |
| **FLOW_MOD** | contrôleur → switch | ajouter, modifier ou supprimer des entrées de flux |
| **PACKET_OUT** | contrôleur → switch | émettre un paquet donné par le contrôleur, avec des actions |
| FLOW_REMOVED | switch → contrôleur | une entrée a expiré (si demandé) |
| PORT_STATUS | switch → contrôleur | un port est apparu, a disparu, a changé d'état |
| MULTIPART_REQUEST / REPLY | les deux | statistiques : flux, ports, tables, compteurs de débit, description |
| BARRIER_REQUEST / REPLY | les deux | attendre que les messages précédents soient appliqués |
| ERROR | switch → contrôleur | un message refusé (champ inconnu, prérequis manquant, table pleine...) |

Le champ *version* de l'en-tête vaut `0x01` pour OpenFlow 1.0, `0x04` pour 1.3, `0x06` pour 1.5.
**OpenFlow 1.3** est la version la plus déployée : plusieurs tables, groupes, compteurs de débit,
IPv6, champs extensibles (OXM). Wireshark / tshark décodent OpenFlow (`openflow_v4` pour la 1.3).
""")
            + info_subtitle(tr("Compteurs de débit"), level=2, tag="meters")
            + tr("""

Un **compteur de débit** (*meter*) mesure le débit des paquets qui passent par lui et applique une
**bande** au-delà d'un seuil : `drop` (jeter : limitation de débit, *policing*) ou `dscp_remark`
(déclasser). Débit en kbit/s (`kbps`) ou en paquets par seconde (`pktps`). Une entrée de flux y fait
passer ses paquets par l'instruction `meter:N`, avant ses actions.

(Les **groupes**, listes d'actions partagées par plusieurs entrées pour la diffusion, la répartition de
charge ou le secours, et les **pipelines** de plusieurs tables sont le sujet du TP SDN 2.)
""")
            + info_subtitle(tr("Open vSwitch"), tag="ovs")
            + info_subtitle(tr("Architecture"), level=2, tag="ovsarch")
            + tr("""

**Open vSwitch** (OVS) est un switch logiciel libre, utilisé dans les hyperviseurs, OpenStack,
Kubernetes et la plupart des laboratoires SDN. Trois composants :

| composant | rôle |
|-----------|------|
| `ovsdb-server` | la base de configuration (`/etc/openvswitch/conf.db`) : ponts, ports, interfaces, VLAN, contrôleurs ; protocole OVSDB, port TCP **6640** quand il écoute sur le réseau |
| `ovs-vswitchd` | le démon qui fait le switch : il lit la base, parle **OpenFlow** avec les contrôleurs, tient les tables de flux et programme le datapath |
| le **datapath** | le module `openvswitch` du noyau Linux : le chemin rapide ; il garde un cache des décisions récentes et remonte à `ovs-vswitchd` le premier paquet de chaque nouvelle combinaison (*upcall*) |

Un **pont** (*bridge*) OVS est un switch indépendant avec sa propre table de flux et son propre dpid
(tiré par défaut de l'adresse MAC du pont, fixé par `other-config:datapath-id`). Il a toujours un port
interne du même nom que lui (`LOCAL`).
""")
            + info_subtitle(tr("Les outils"), level=2, tag="ovstools")
            + tr("""

| commande | usage |
|----------|-------|
| `ovs-vsctl show` | la configuration : ponts, ports, contrôleurs (connectés ou non) |
| `ovs-vsctl add-br br0` / `del-br br0` | créer / supprimer un pont |
| `ovs-vsctl add-port br0 eth1` / `del-port br0 eth1` | ajouter / retirer un port |
| `ovs-vsctl set port eth1 tag=10` | port d'**accès** dans le VLAN 10 (`trunks=10,20` : port de trunk limité à ces VLAN) |
| `ovs-vsctl set-controller br0 tcp:192.0.2.1:6653` / `del-controller br0` | contrôleur du pont |
| `ovs-vsctl set-fail-mode br0 secure` | mode de défaillance (voir plus bas) |
| `ovs-vsctl set bridge br0 protocols=OpenFlow13` | versions d'OpenFlow acceptées |
| `ovs-vsctl list interface eth1` | une ligne de la base (ici, `ofport` donne le numéro OpenFlow) |
| `ovs-ofctl -O OpenFlow13 show br0` | dpid et ports avec leurs numéros OpenFlow |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | les entrées de flux avec leurs compteurs |
| `ovs-ofctl -O OpenFlow13 add-flow br0 "<entrée>"` | ajouter une entrée (`add-flows br0 fichier` : une par ligne) |
| `ovs-ofctl -O OpenFlow13 del-flows br0 ["<match>"]` | supprimer (toutes, ou celles qui correspondent) |
| `ovs-ofctl -O OpenFlow13 replace-flows br0 fichier` | remplacer la table par le contenu d'un fichier |
| `ovs-ofctl -O OpenFlow13 dump-meters br0` | les compteurs de débit |
| `ovs-appctl ofproto/trace br0 "<paquet>"` | **simuler** un paquet : quelles entrées il traverse, ce qu'il devient |
| `ovs-appctl fdb/show br0` | la table MAC apprise par l'action `NORMAL` |
| `ovs-dpctl dump-flows` | le cache du datapath (le chemin rapide) |

`-O OpenFlow13` choisit la version que parle `ovs-ofctl` : elle doit être acceptée par le pont, sinon
la négociation échoue (`version negotiation failed`).
""")
            + info_subtitle(tr("La syntaxe des entrées"), level=2, tag="ovsflows")
            + tr("""

Une entrée s'écrit `champ=valeur,champ=valeur,...,actions=action,action`. Exemples :

```
priority=100,in_port=1,actions=output:2
priority=200,arp,actions=NORMAL
priority=300,tcp,nw_src=192.0.2.10,nw_dst=192.0.2.20,tp_dst=80,actions=output:3
priority=300,icmp,nw_src=192.0.2.10,icmp_type=8,actions=NORMAL
priority=150,in_port=4,dl_dst=02:00:00:00:00:01,actions=mod_vlan_vid:10,output:1
priority=0,actions=drop
```

| écriture | sens |
|----------|------|
| `in_port=N` | port d'entrée (numéro OpenFlow) |
| `dl_src`, `dl_dst`, `dl_type`, `dl_vlan` | adresses MAC, type Ethernet, VLAN |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | raccourcis : `arp` = `dl_type=0x0806`, `tcp` = `dl_type=0x0800,nw_proto=6`... |
| `nw_src`, `nw_dst` | adresses IPv4 (préfixe possible : `nw_src=192.0.2.0/24`) |
| `tp_src`, `tp_dst` | ports TCP / UDP (après `tcp` ou `udp`) |
| `icmp_type` | type ICMP (8 : demande d'écho, 0 : réponse) |
| `priority=N` | priorité (32768 si absente) |
| `idle_timeout=N`, `hard_timeout=N`, `cookie=N` | voir plus haut |
| `actions=output:N`, `NORMAL`, `CONTROLLER`, `FLOOD`, `drop` | actions ; plusieurs, séparées par des virgules, s'appliquent dans l'ordre |
| `actions=meter:1,output:2` | passer par le compteur de débit 1 puis émettre |

**Un filtrage sans état doit autoriser les réponses** : une entrée `tcp,nw_src=A,nw_dst=B,tp_dst=80`
laisse passer la requête, il en faut une autre pour la réponse (`tcp,nw_src=B,nw_dst=A,tp_src=80`).
Et sans ARP autorisé, aucune machine ne trouve l'adresse MAC de l'autre. (OVS sait aussi filtrer
**avec état** grâce au suivi de connexions du noyau : actions `ct(...)`, champ `ct_state`.)

Pour vérifier une politique sans générer de trafic :

```
ovs-appctl ofproto/trace br0 'in_port=1,tcp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.10,nw_dst=192.0.2.20,tcp_dst=80'
```

La dernière ligne, `Datapath actions:`, donne le verdict : `drop`, ou les ports de sortie. Dans
`ofproto/trace`, écrivez les ports avec `tcp_dst` / `udp_dst` : `tp_dst` n'y est accepté qu'après
`tcp`.
""")
            + info_subtitle(tr("Les modes de défaillance"), level=2, tag="failmode")
            + tr("""

Que fait un pont qui n'a pas (ou plus) de contrôleur ?

| `fail-mode` | sans contrôleur |
|-------------|-----------------|
| `standalone` (par défaut) | après quelques secondes sans contrôleur, OVS se comporte en **switch classique** : il ajoute une entrée `NORMAL` (apprentissage MAC) ; un pont neuf sans contrôleur a donc une seule entrée, `priority=0 actions=NORMAL` |
| `secure` | OVS **n'ajoute rien** : seules les entrées installées (par le contrôleur ou à la main) s'appliquent ; elles restent jusqu'à leur expiration, aucun nouveau flux n'est appris |

Le mode `secure` est celui d'un réseau dont le contrôleur décide de tout : une panne du contrôleur
ne doit pas ouvrir le réseau. C'est aussi le mode d'un pont dont on écrit soi-même la table de flux.
""")
            + info_subtitle(tr("La gestion à distance : OVSDB et OpenFlow passif"), level=2, tag="remote")
            + tr("""

`ovs-vsctl` et `ovs-ofctl` parlent d'ordinaire aux démons **locaux**, par des sockets Unix
(`/var/run/openvswitch/db.sock`, `/var/run/openvswitch/br0.mgmt`). Les deux protocoles passent aussi
par le réseau : c'est ainsi qu'un contrôleur ou un outil d'automatisation gère des switchs sur lesquels
personne n'ouvre de terminal (le **plan de gestion**, à côté du plan de contrôle d'OpenFlow).

**OVSDB** (*Open vSwitch Database Management Protocol*, RFC 7047) est le protocole de `ovsdb-server` :
des messages **JSON-RPC** (`list_dbs`, `get_schema`, `transact`, `monitor`...) sur TCP, port **6640**.
La base `Open_vSwitch` a une table par sorte d'objet, reliées par des références :

| table | une ligne par | colonnes utiles |
|-------|---------------|-----------------|
| `Open_vSwitch` | switch (une seule ligne) | `bridges`, `manager_options`, `external_ids` (dont `system-id`, l'identifiant du switch pour les outils de gestion), `ovs_version` |
| `Bridge` | pont | `name`, `ports`, `controller`, `fail_mode`, `protocols`, `datapath_id` |
| `Port` | port | `name`, `interfaces`, `tag`, `trunks` |
| `Interface` | interface | `name`, `type`, `ofport`, `ofport_request`, `link_state` |
| `Controller` | contrôleur d'un pont | `target`, `is_connected`, `role` |
| `Manager` | connexion OVSDB configurée | `target`, `is_connected` |

| sur le switch | effet |
|---------------|-------|
| `ovs-vsctl set-manager ptcp:6640:192.0.2.1` | `ovsdb-server` **écoute** sur 192.0.2.1, port 6640 (`p` : passif) |
| `ovs-vsctl set-manager tcp:192.0.2.9:6640` | `ovsdb-server` **se connecte** à un gestionnaire (actif) |
| `ovs-vsctl set-controller br0 ptcp:6634` | le pont **écoute** des connexions OpenFlow sur le port 6634 (un contrôleur passif) |

| sur le poste de gestion | effet |
|-------------------------|-------|
| `ovsdb-client list-dbs tcp:192.0.2.1:6640` | les bases du serveur |
| `ovsdb-client dump tcp:192.0.2.1:6640 Open_vSwitch Bridge` | le contenu d'une table |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 show` | n'importe quelle commande `ovs-vsctl`, sur la base distante |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 get Open_vSwitch . external_ids` | une colonne de la ligne unique (`.`) |
| `ovs-ofctl -O OpenFlow13 dump-flows tcp:192.0.2.1:6634` | n'importe quelle commande `ovs-ofctl`, sur le pont qui écoute ce port |

`ovs-vsctl` fait plusieurs changements en **une seule transaction**, séparés par `--` :

```
ovs-vsctl --db=tcp:192.0.2.1:6640 add-br br0 -- set bridge br0 fail-mode=secure \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request=7
```

`ofport_request` demande un numéro OpenFlow pour l'interface (sans lui, OVS choisit). Un contrôleur
passif ne compte pas comme contrôleur principal : un pont `secure` qui n'a que lui n'applique que les
entrées qu'on y installe.

Ces connexions en TCP simple ne sont **ni chiffrées ni authentifiées** : quiconque joint le port
reconfigure le switch. On les réserve à un réseau de gestion isolé, ou on passe à `pssl:` / `ssl:`
avec des certificats (TP SDN 2).
""")
            + info_subtitle(tr("Les contrôleurs"), tag="controllers")
            + info_subtitle(tr("Panorama"), level=2, tag="panorama")
            + tr("""

| contrôleur | langage | remarques |
|------------|---------|-----------|
| NOX / POX | C++ / Python | les premiers, pédagogiques |
| **Ryu** → **OS-Ken** | Python | bibliothèque complète d'OpenFlow 1.0 à 1.5 ; Ryu n'est plus maintenu, OpenStack le continue sous le nom OS-Ken (utilisé par Neutron, le réseau d'OpenStack) |
| ONOS | Java | pour les opérateurs : répartition, haute disponibilité, intentions (*intents*) |
| OpenDaylight | Java | projet de la Linux Foundation, nombreux protocoles sud (OpenFlow, NETCONF, BGP-LS...) |
| Faucet | Python (sur Ryu) | switch de production configuré par un fichier YAML |

Dans ce TP, le contrôleur est **OS-Ken**. `osken-manager` charge des applications (des modules
Python) et écoute les switchs sur le port 6653 :

```
osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13 &
```

- `os_ken.app.simple_switch_13` : un switch à apprentissage réactif (ci-dessous) ;
- `os_ken.app.ofctl_rest` : une API REST qui traduit des documents JSON en messages OpenFlow
  (port 8080).

(Ces deux applications, présentes dans Ryu, ont été réécrites pour l'image de ce TP : OS-Ken ne les
fournit plus. Leurs URL et leurs documents sont ceux de Ryu.)
""")
            + info_subtitle(tr("Le switch à apprentissage réactif"), level=2, tag="learning")
            + tr("""

L'application `simple_switch_13` fait, par logiciel, ce que fait un switch Ethernet :

1. à la connexion d'un switch (FEATURES_REPLY), elle installe l'entrée **table-miss** : priorité 0,
   aucun champ, action `output:CONTROLLER` ;
2. un paquet inconnu arrive au contrôleur dans un **PACKET_IN** ; l'application apprend
   « adresse MAC source → port d'entrée » pour ce switch ;
3. si l'adresse MAC de destination est connue, elle installe par un **FLOW_MOD** une entrée de
   priorité 1 (`in_port`, `eth_src`, `eth_dst` → `output:port`, expiration après 300 s d'inactivité) :
   les paquets suivants ne passent plus par le contrôleur ;
4. elle renvoie le paquet lui-même par un **PACKET_OUT**, vers le port appris ou en `FLOOD`.

Le contrôleur voit donc passer le premier paquet de chaque conversation, puis plus rien.
""")
            + info_subtitle(tr("L'API REST de ofctl_rest"), level=2, tag="rest")
            + tr("""

| requête | effet |
|---------|-------|
| `GET /stats/switches` | les dpid des switchs connectés (en **décimal**) |
| `GET /stats/desc/<dpid>` | la description du switch |
| `GET /stats/portdesc/<dpid>` | ses ports : numéro OpenFlow (`port_no`), nom, adresse MAC, état |
| `GET /stats/flow/<dpid>` | ses entrées de flux, avec leurs compteurs |
| `POST /stats/flowentry/add` | ajouter une entrée (document JSON ci-dessous) |
| `POST /stats/flowentry/delete` / `delete_strict` | supprimer les entrées qui correspondent / exactement celle-ci |
| `DELETE /stats/flowentry/clear/<dpid>` | vider toutes les tables du switch |
| `POST /stats/meterentry/add` / `modify` / `delete` | les compteurs de débit |
| `GET /stats/meterconfig/<dpid>` | les compteurs de débit du switch |
| `GET /stats/errors/<dpid>` | (propre à ce TP) les derniers messages ERROR du switch |

Le **dpid s'écrit en décimal** dans l'URL et dans le champ `dpid` (le dpid `00000000000000a1` d'OVS est
`161`). Une entrée de flux en JSON utilise les noms d'OpenFlow 1.3 :

```
curl -X POST -d '{"dpid": 161, "priority": 100,
                  "match": {"in_port": 1, "eth_type": 2048, "ipv4_dst": "192.0.2.20"},
                  "actions": [{"type": "OUTPUT", "port": 2}]}' \\
     http://controller:8080/stats/flowentry/add
```

| champ JSON | sens |
|------------|------|
| `in_port`, `eth_src`, `eth_dst`, `eth_type` | port d'entrée, adresses MAC, type Ethernet (2048 = IPv4, 2054 = ARP) |
| `vlan_vid` | VLAN (un entier décimal : le bit « étiquette présente » est ajouté) |
| `ipv4_src`, `ipv4_dst`, `ip_proto` | adresses IPv4, protocole (1 ICMP, 6 TCP, 17 UDP) |
| `tcp_src`, `tcp_dst`, `udp_src`, `udp_dst` | ports |

| action JSON | effet |
|-------------|-------|
| `{"type": "OUTPUT", "port": 2}` | émettre (`"port": "NORMAL"`, `"CONTROLLER"`, `"FLOOD"`... aussi) |
| `{"type": "PUSH_VLAN", "ethertype": 33024}` | ajouter une étiquette 802.1Q (0x8100) |
| `{"type": "SET_FIELD", "field": "vlan_vid", "value": 4106}` | VLAN 10 (4096 + 10 : le bit « présent » à écrire soi-même ici) |
| `{"type": "POP_VLAN"}` | retirer l'étiquette |
| `{"type": "METER", "meter_id": 1}` | passer par le compteur de débit 1 |
| liste vide | jeter |

Un compteur de débit : `{"dpid": 161, "meter_id": 1, "flags": "KBPS", "bands": [{"type": "DROP",
"rate": 1000}]}` sur `/stats/meterentry/add` (1000 kbit/s).

**La requête réussit même si le switch refuse l'entrée** (un prérequis manquant : `ipv4_dst` sans
`eth_type`, `tcp_dst` sans `ip_proto`...) : l'erreur arrive plus tard, du switch, dans un message
ERROR. Vérifiez avec `GET /stats/flow/<dpid>` et `GET /stats/errors/<dpid>`.
""")
            + info_subtitle(tr("Au-delà d'OpenFlow"), tag="beyond")
            + tr("""

- **NETCONF / YANG** (RFC 6241, RFC 7950) : configurer et lire l'état des équipements classiques avec
  des modèles de données standard ; **RESTCONF** en est la version HTTP ; **gNMI** (gRPC) sert aussi à la
  télémétrie en continu (*streaming telemetry*).
- **P4** : un langage pour décrire le plan de données lui-même (quels en-têtes analyser, quelles
  tables) ; **P4Runtime** remplit ses tables. OpenFlow fixe les champs, P4 les laisse définir.
- **Réseaux de data centres et de cloud** : les mêmes idées, avec des tunnels VXLAN entre les
  hyperviseurs ; OpenStack Neutron programme les Open vSwitch des hyperviseurs avec OS-Ken.
- **Réseaux d'intention** (*intent-based networking*) : l'administrateur décrit le résultat voulu, le
  contrôleur en déduit les configurations et vérifie qu'il est atteint.
- **SD-WAN** : les principes du SDN (contrôle centralisé, politiques par application) appliqués aux
  liaisons entre les sites d'une entreprise.
""")
            + info_subtitle(tr("Dans ce TP"), tag="lab")
            + tr("""

- Les switchs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd` (démarrés pour vous).
  Leur datapath est le module `openvswitch` du noyau de la machine hôte, partagé par tous les switchs
  (`ovs-dpctl show` montre celui du conteneur). Ne relancez pas Open vSwitch : si c'est nécessaire,
  `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- Les interfaces `ethN` d'un switch n'ont pas d'adresse IP : ce sont ses ports.
- Les postes d'administration (`adm4`, `ops5`) n'ont que des outils clients : `ovs-vsctl`, `ovs-ofctl`
  et `ovsdb-client` sur `adm4`, `curl` et `jq` sur `ops5` ; aucun démon d'Open vSwitch n'y tourne.
- Pour capturer OpenFlow : `tcpdump -n -i eth0 tcp port 6653`, ou décodé :
  `tshark -i eth0 -f "tcp port 6653" -O openflow_v4` (`-Y openflow_v4.type==10` pour ne garder que les
  PACKET_IN ; les types : 0 HELLO, 5 FEATURES_REQUEST, 6 FEATURES_REPLY, 10 PACKET_IN, 13 PACKET_OUT,
  14 FLOW_MOD).
- Un contrôleur lancé dans un terminal s'arrête avec ce terminal : lancez-le en arrière-plan
  (`setsid -f osken-manager ...`, ou `nohup ... &`).
- N'en laissez tourner qu'un par machine (`pgrep -a -x osken-manager`) : un second `osken-manager`
  démarre sans erreur et écoute aussi sur le port 6653. Un switch déjà connecté reste avec le premier ;
  un switch qui se connecte va à l'un ou à l'autre.
""")
        )

    # -- helpers ---------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        lines = ["127.0.0.1\tlocalhost"]
        for name in HOSTS + CONTROL_MACHINES:
            lines.append(f"{d.ip(name)}\t{name}")
        return "\n".join(lines) + "\n"

    def remote_db(self) -> str:
        """The OVSDB address of sw4, as ovs-vsctl --db / ovsdb-client take it."""
        return f"tcp:{self.data.ip('sw4')}:{OVSDB_PORT}"

    def remote_openflow(self) -> str:
        """The passive OpenFlow address of br0 of sw4, as ovs-ofctl takes it."""
        return f"tcp:{self.data.ip('sw4')}:{self.data.listen4}"

    def remote_bridge_cmd(self) -> str:
        """The reference configuration of sw4, typed on adm4: one ovs-vsctl transaction on the
        remote database (bridge, secure, passive OpenFlow listener, ports with their numbers)."""
        d = self.data
        ports = [(SW4_PORTS[h], d.ofport4(h)) for h in P4_HOSTS]
        cmd = ovs_bridge_cmd(BRIDGE, ports, fail_mode="secure", controller=f"ptcp:{d.listen4}")
        return cmd.replace("ovs-vsctl ", f"ovs-vsctl --db={self.remote_db()} ", 1)

    def remote_flows(self) -> str:
        """The reference flow table of sw4: h41 and h42 joined port to port, nothing for h43."""
        d = self.data
        p41, p42 = d.ofport4("h41"), d.ofport4("h42")
        return (f"priority=100,in_port={p41},actions=output:{p42}\n"
                f"priority=100,in_port={p42},actions=output:{p41}\n"
                f"priority=0,actions=drop\n")

    def acl_flows(self) -> str:
        """The reference flow table of sw2 (ovs-ofctl syntax)."""
        d = self.data
        c, w, b, a = (d.ip(h) for h in P2_HOSTS)
        return (
            f"priority=500,arp,actions=NORMAL\n"
            f"priority=400,tcp,nw_src={c},nw_dst={w},tp_dst={WEB_PORT},actions=NORMAL\n"
            f"priority=400,tcp,nw_src={w},nw_dst={c},tp_src={WEB_PORT},actions=NORMAL\n"
            f"priority=400,tcp,nw_src={w},nw_dst={b},tp_dst={DB_PORT},actions=NORMAL\n"
            f"priority=400,tcp,nw_src={b},nw_dst={w},tp_src={DB_PORT},actions=NORMAL\n"
            f"priority=400,tcp,nw_src={a},tp_dst={SSH_PORT},actions=NORMAL\n"
            f"priority=400,tcp,nw_dst={a},tp_src={SSH_PORT},actions=NORMAL\n"
            f"priority=400,icmp,nw_src={a},icmp_type=8,actions=NORMAL\n"
            f"priority=400,icmp,nw_dst={a},icmp_type=0,actions=NORMAL\n"
            f"priority=0,actions=drop\n")

    def tenant_flows(self) -> list:
        """The reference flows of part 5 (REST documents): each host's frames go to the trunk;
        what comes from the trunk is delivered by source MAC to the host of the same tenant."""
        d = self.data
        flows = []
        for dpid, local, remote, ofport in ((d.dpid5a, ("red51", "blue51"), ("red52", "blue52"), d.ofport5a),
                                           (d.dpid5b, ("red52", "blue52"), ("red51", "blue51"), d.ofport5b)):
            for here, there in zip(local, remote):
                flows.append({"dpid": dpid, "priority": 100, "match": {"in_port": ofport(here)},
                              "actions": [{"type": "OUTPUT", "port": ofport("trunk")}]})
                flows.append({"dpid": dpid, "priority": 100,
                              "match": {"in_port": ofport("trunk"), "eth_src": d.mac(there)},
                              "actions": [{"type": "OUTPUT", "port": ofport(here)}]})
        return flows

    def meter_doc(self) -> dict:
        d = self.data
        return {"dpid": d.dpid5a, "meter_id": METER_ID, "flags": "KBPS",
                "bands": [{"type": "DROP", "rate": d.meter_rate}]}

    def guest_flows(self) -> list:
        d = self.data
        return [
            {"dpid": d.dpid5a, "priority": 100, "match": {"in_port": d.ofport5a("guest5")},
             "actions": [{"type": "METER", "meter_id": METER_ID}, {"type": "OUTPUT", "port": d.ofport5a("srv5")}]},
            {"dpid": d.dpid5a, "priority": 100, "match": {"in_port": d.ofport5a("srv5")},
             "actions": [{"type": "OUTPUT", "port": d.ofport5a("guest5")}]},
        ]

    # -- states --------------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self._machine_specs:
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        # Open vSwitch on every switch; sw1 gets no bridge (part 1 creates it)
        for sw in SWITCHES:
            self.cmd(sw, ovs_start_cmd(), timeout=60)
        # sw2: a secure bridge without controller nor flow: nothing passes
        ports2 = sorted(d.ofports2.items(), key=lambda item: item[1])
        self.cmd("sw2", ovs_bridge_cmd(BRIDGE, ports2, fail_mode="secure"))
        # sw3: a standalone bridge (a classic switch until part 3), its datapath ID fixed
        self.cmd("sw3", ovs_bridge_cmd(BRIDGE, [(SW3_PORTS["h31"], None), (SW3_PORTS["h32"], None)],
                                       protocols=None, dpid=d.dpid3))
        # sw4: no bridge; OVSDB listens on the management network, the system-id is the lab's
        self.cmd("sw4", f"ovs-vsctl --timeout=5 set-manager ptcp:{OVSDB_PORT}:{d.ip('sw4')} -- "
                        f"set Open_vSwitch . 'external_ids:system-id=\"{d.system_id4}\"'")
        # ctl5: the REST API, then sw5a / sw5b connected to it, secure, without any flow
        self.cmd("ctl5", osken_start_cmd(["os_ken.app.ofctl_rest"]), timeout=30)
        controller = f"tcp:{d.ip('ctl5')}:{OPENFLOW_PORT}"
        for sw, dpid, ofports in (("sw5a", d.dpid5a, d.ofports5a), ("sw5b", d.dpid5b, d.ofports5b)):
            ports = sorted(ofports.items(), key=lambda item: item[1])
            self.cmd(sw, ovs_bridge_cmd(BRIDGE, ports, fail_mode="secure", dpid=dpid, controller=controller),
                     step=2)
        # the services of part 2 (HTTP echo servers) and of the bonus (iperf3)
        install_echo_server(self, "client2", ports=(SSH_PORT,))
        install_echo_server(self, "web2", ports=(WEB_PORT, SSH_PORT))
        install_echo_server(self, "db2", ports=(DB_PORT, SSH_PORT))
        install_echo_server(self, "admin2", ports=(SSH_PORT,))
        self.cmd("srv5", "iperf3 -s -D")

    # The solve helpers can be applied again.
    def _solve_part1(self):
        d = self.data
        ports = [(SW1_PORTS[h], None) for h in P1_HOSTS]
        tags = {SW1_PORTS["h11"]: d.vlan_a, SW1_PORTS["h12"]: d.vlan_a, SW1_PORTS["h13"]: d.vlan_b}
        self.cmd("sw1", ovs_bridge_cmd(BRIDGE, ports, protocols=None, dpid=d.dpid1, tags=tags))

    def _solve_part2(self):
        self.file("sw2", ACL_FILE, self.acl_flows())
        self.cmd("sw2", f"ovs-ofctl -O OpenFlow13 replace-flows {BRIDGE} {ACL_FILE}")

    def _solve_part3(self):
        d = self.data
        self.cmd("ctl3", osken_start_cmd(["os_ken.app.simple_switch_13"]), timeout=30)
        self.cmd("sw3", f"ovs-vsctl set bridge {BRIDGE} protocols=OpenFlow13 fail-mode=secure -- "
                        f"set-controller {BRIDGE} tcp:{d.ip('ctl3')}:{OPENFLOW_PORT}", step=2)
        self.cmd("sw3", "for i in $(seq 50); do ovs-vsctl --columns=is_connected list controller | grep -q true "
                        "&& break; sleep 0.2; done", step=2, timeout=30)

    def _solve_part4(self):
        # everything from adm4, over the network: the bridge through OVSDB, then the flows through
        # the passive OpenFlow listener (retried until vswitchd listens on it)
        self.cmd("adm4", self.remote_bridge_cmd(), timeout=30)
        self.file("adm4", REMOTE_FLOWS_FILE, self.remote_flows())
        self.cmd("adm4", f"for i in $(seq 50); do ovs-ofctl -O OpenFlow13 replace-flows {self.remote_openflow()} "
                         f"{REMOTE_FLOWS_FILE} 2>/dev/null && break; sleep 0.2; done; "
                         f"ovs-ofctl -O OpenFlow13 dump-flows {self.remote_openflow()} >/dev/null", timeout=30)

    def _solve_part5(self):
        d = self.data
        self.cmd("ops5", "; ".join(rest_cmd(d.ip("ctl5"), "flowentry/add", f) for f in self.tenant_flows()),
                 timeout=60)

    def _solve_bonus(self):
        d = self.data
        ctl = d.ip("ctl5")
        meter = self.meter_doc()
        # add, or modify when it is already there (a second application of the state)
        self.cmd("ops5", f"{rest_cmd(ctl, 'meterentry/add', meter)}; sleep 0.5; "
                        f"{rest_cmd(ctl, 'meterentry/modify', meter)}", timeout=30)
        self.cmd("ops5", "; ".join(rest_cmd(ctl, "flowentry/add", f) for f in self.guest_flows()), timeout=30)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (le pont de sw1 et ses VLAN)",
                                                  en="Part 1: solution (the bridge of sw1 and its VLANs)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (la table de flux de sw2)",
                                                  en="Part 2: solution (the flow table of sw2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False,
               description=tr("Partie 3 : solution (contrôleur réactif sur ctl3, sw3 relié)",
                              en="Part 3: solution (reactive controller on ctl3, sw3 connected to it)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False,
               description=tr("Partie 4 : solution (sw4 configuré depuis adm4 par OVSDB et OpenFlow)",
                              en="Part 4: solution (sw4 configured from adm4 through OVSDB and OpenFlow)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False,
               description=tr("Partie 5 : solution (les flux des deux locataires par l'API REST)",
                              en="Part 5: solution (the flows of the two tenants through the REST API)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (compteur de débit de guest5)",
                                                  en="Bonus: solution (meter of guest5)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : toutes les parties et le bonus, formulaires remplis.",
                              en="Reference solution: every part and the bonus, forms filled."))
    def final(self):
        """Reference solution of every part, bonus included; the forms are filled through
        cheat_answers."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return " ".join(str(s or "").split()).lower()


def _int_answer(s):
    text = str(s or "").strip()
    return int(text) if text.isdigit() else None


def _served(echo: dict, name: str) -> bool:
    return echo.get("server") == name


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        d = self.get_data()
        ip, mac = d.ip, d.mac

        # ---------------------------------------------------------------------
        # tests (every one registered unconditionally)
        # ---------------------------------------------------------------------
        # part 1
        st1 = get_ovs_state(self, "sw1")
        ping_h11_h12 = eval_ping(self, "h11", ip("h12"), count=2, deadline=3, allow_error=True)
        ping_h11_h13 = eval_ping(self, "h11", ip("h13"), count=1, deadline=2, allow_error=True)
        ping_h12_h13 = eval_ping(self, "h12", ip("h13"), count=1, deadline=2, allow_error=True)
        # part 2: real traffic for what must pass, traces on sw2 for what must not
        st2 = get_ovs_state(self, "sw2")
        web_from_client = get_http_echo(self, "client2", ip("web2"), WEB_PORT, timeout=4)
        db_from_web = get_http_echo(self, "web2", ip("db2"), DB_PORT, timeout=4)
        ssh_from_admin = {h: get_http_echo(self, "admin2", ip(h), SSH_PORT, timeout=4)
                          for h in ("client2", "web2", "db2")}
        ping_admin_web = eval_ping(self, "admin2", ip("web2"), count=2, deadline=3, allow_error=True)

        def trace2(src, dst, proto, dport=None):
            flow = trace_flow(in_port=d.ofport2(src), proto=proto, eth_src=mac(src), eth_dst=mac(dst),
                              ip_src=ip(src), ip_dst=ip(dst), dport=dport)
            return get_trace(self, "sw2", BRIDGE, flow)

        t_client_web_ssh = trace2("client2", "web2", "tcp", SSH_PORT)
        t_client_db = trace2("client2", "db2", "tcp", DB_PORT)
        t_db_web = trace2("db2", "web2", "tcp", WEB_PORT)
        t_client_web_ping = trace2("client2", "web2", "icmp")
        t_web_client_ssh = trace2("web2", "client2", "tcp", SSH_PORT)
        t_client_web_udp = trace2("client2", "web2", "udp", 9999)
        # part 3: traffic first, then the switch
        ping_h31_h32 = eval_ping(self, "h31", ip("h32"), count=3, deadline=4, allow_error=True)
        st3 = get_ovs_state(self, "sw3", step=2)
        flows3 = get_flows(self, "sw3", BRIDGE, step=2)
        # part 4: read on sw4 itself (the students reach it over the network only)
        st4 = get_ovs_state(self, "sw4")
        flows4 = get_flows(self, "sw4", BRIDGE)
        ping_h41_h42 = eval_ping(self, "h41", ip("h42"), count=2, deadline=3, allow_error=True)
        ping_h43_h41 = eval_ping(self, "h43", ip("h41"), count=1, deadline=2, allow_error=True)
        ping_h43_h42 = eval_ping(self, "h43", ip("h42"), count=1, deadline=2, allow_error=True)
        # part 5
        ping_red = eval_ping(self, "red51", ip("red52"), count=2, deadline=3, allow_error=True)
        ping_red_blue1 = eval_ping(self, "red51", ip("blue51"), count=1, deadline=2, allow_error=True)
        ping_red_blue2 = eval_ping(self, "red51", ip("blue52"), count=1, deadline=2, allow_error=True)
        ping_blue = eval_ping(self, "blue51", ip("blue52"), count=2, deadline=3, allow_error=True)
        ping_blue_red1 = eval_ping(self, "blue52", ip("red51"), count=1, deadline=2, allow_error=True)
        ping_blue_red2 = eval_ping(self, "blue52", ip("red52"), count=1, deadline=2, allow_error=True)
        flows5a = get_flows(self, "sw5a", BRIDGE)
        flows5b = get_flows(self, "sw5b", BRIDGE)
        # bonus
        meters5a = get_meters(self, "sw5a", BRIDGE)
        iperf_out, _ = self.test("guest5", f"timeout {IPERF_SECONDS + 8} iperf3 -c {ip('srv5')} -u "
                                           f"-b {IPERF_FACTOR * d.meter_rate}k -t {IPERF_SECONDS} -J --connect-timeout 3000",
                                 timeout=IPERF_SECONDS + 12, allow_error=True)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="f8018a5971814e03",
            description=tr("""
Lisez l'onglet **Informations** : il présente le SDN, OpenFlow, Open vSwitch et les contrôleurs. Le TP a
cinq parties indépendantes, chacune sur son propre site ; un bonus termine la cinquième. (Le TP SDN 2
traite des pipelines, des groupes, de l'écriture d'un contrôleur et de la sécurité du canal de contrôle.)

**Les sites et les machines** (tous les noms sont dans `/etc/hosts` ; les ports des switchs n'ont pas
d'adresse IP).

| partie | switch(s) | machines (adresse, adresse MAC) |
|--------|-----------|---------------------------------|
| 1 | `sw1` : Open vSwitch démarré, aucun pont | `h11` {h11} {m_h11} (sur `eth0` de `sw1`) ; `h12` {h12} {m_h12} (`eth1`) ; `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2` : pont `br0`, mode `secure`, sans contrôleur, table vide | `client2` {client2} {m_client2} (`eth0`) ; `web2` {web2} {m_web2} (`eth1`) ; `db2` {db2} {m_db2} (`eth2`) ; `admin2` {admin2} {m_admin2} (`eth3`) |
| 3 | `sw3` : pont `br0` en mode `standalone` ; réseau de contrôle `ctrl3` ({ctrl3}) : `sw3` {sw3}, contrôleur `ctl3` {ctl3} | `h31` {h31} (`eth1` de `sw3`) ; `h32` {h32} (`eth2`) |
| 4 | `sw4` : Open vSwitch démarré, aucun pont, pas de terminal ; réseau de gestion `mgmt4` ({mgmt4}) : `sw4` {sw4}, votre poste d'administration `adm4` {adm4} | `h41` {h41} (sur `eth1` de `sw4`) ; `h42` {h42} (`eth2`) ; `h43` {h43} (`eth3`) |
| 5 | `sw5a`, `sw5b` : ponts `br0` en mode `secure`, reliés au contrôleur `ctl5` ; pas de terminal | `red51` {red51} {m_red1} et `blue51` {blue51} {m_blue1} sur `sw5a` ; `red52` {red52} {m_red2} et `blue52` {blue52} {m_blue2} sur `sw5b` ; `sw5a` et `sw5b` reliés par `trunk5` |
| 5 | réseau de contrôle `ctrl5` ({ctrl5}) | `ctl5` {ctl5} (OS-Ken avec `ofctl_rest`, port {rest}, pas de terminal) ; `ops5` {ops5}, votre poste d'administration (`curl`, `jq`) |
| bonus | `sw5a` | `guest5` {guest5} et `srv5` {srv5} (serveur iperf3) |

Les machines d'une partie sont sur le même réseau IP : elles se joignent directement, à travers le
switch.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration et les tables des switchs, fait passer du trafic entre les machines
(ping, requêtes TCP, iperf3) et simule sur `sw2` les paquets que la partie 2 doit refuser
(`ovs-appctl ofproto/trace`).
""").format(h11=ip("h11"), h12=ip("h12"), h13=ip("h13"), m_h11=mac("h11"), m_h12=mac("h12"), m_h13=mac("h13"),
            client2=ip("client2"), web2=ip("web2"), db2=ip("db2"), admin2=ip("admin2"),
            m_client2=mac("client2"), m_web2=mac("web2"), m_db2=mac("db2"), m_admin2=mac("admin2"),
            ctrl3=d.nets.ctrl3, sw3=ip("sw3"), ctl3=ip("ctl3"), h31=ip("h31"), h32=ip("h32"),
            mgmt4=d.nets.mgmt4, sw4=ip("sw4"), adm4=ip("adm4"), h41=ip("h41"), h42=ip("h42"), h43=ip("h43"),
            red51=ip("red51"), blue51=ip("blue51"), red52=ip("red52"), blue52=ip("blue52"),
            m_red1=mac("red51"), m_blue1=mac("blue51"), m_red2=mac("red52"), m_blue2=mac("blue52"),
            ctrl5=d.nets.ctrl5, ctl5=ip("ctl5"), rest=REST_PORT, ops5=ip("ops5"), guest5=ip("guest5"),
            srv5=ip("srv5"))
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part5` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- `sw2` : numéros OpenFlow {ofports2} ; `sw5a` (dpid {dpid5a}) : {ofports5a} ; `sw5b` (dpid {dpid5b}) :
  {ofports5b}.
- `sw4` : numéros OpenFlow demandés {ofports4}, port OpenFlow passif {listen4}, `system-id`
  `{system_id4}`.
- L'évaluation, en deux étapes : `ovs-vsctl list` et `ovs-ofctl dump-flows` / `dump-meters` sur les
  switchs (`sw4` compris, lu sur place) ; ping entre les machines des parties 1, 3, 4, 5 ; requêtes HTTP
  vers les serveurs d'écho de la partie 2 (ports {web}, {db}, {ssh}) ; six `ofproto/trace` sur `sw2` ;
  iperf3 UDP de `guest5` vers `srv5` à {sent} kbit/s.
""").format(ofports2=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports2.items())),
            ofports4=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports4.items())), listen4=d.listen4,
            system_id4=d.system_id4,
            dpid5a=d.dpid5a, ofports5a=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports5a.items())),
            dpid5b=d.dpid5b, ofports5b=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports5b.items())),
            web=WEB_PORT, db=DB_PORT, ssh=SSH_PORT, sent=IPERF_FACTOR * d.meter_rate)
            ),
        )

        # =====================================================================
        # Partie 1 — un premier pont Open vSwitch
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Un premier pont Open vSwitch"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Créer un pont, ses ports et ses VLAN"),
            hash="45390548288e3bca",
            description=tr("""
Sections @@ref:ovsarch@@ et @@ref:ovstools@@. Sur `sw1`, Open vSwitch tourne mais n'a aucun pont.

1. Regardez les démons qui tournent (`ps ax | grep ovs`) et la configuration vide (`ovs-vsctl show`).
2. Créez le pont `br0` et ajoutez-lui les trois interfaces `eth0`, `eth1`, `eth2` de `sw1`.
3. Mettez `h11` et `h12` dans le VLAN **{vlan_a}**, `h13` dans le VLAN **{vlan_b}** (ports d'accès).
   `h11` et `h12` doivent se joindre ; `h13` ne doit joindre ni l'un ni l'autre, bien qu'il soit dans
   le même réseau IP.
4. Regardez la table de flux du pont (`ovs-ofctl -O OpenFlow13 dump-flows br0`) et son identifiant
   (`ovs-ofctl -O OpenFlow13 show br0`).
""").format(vlan_a=d.vlan_a, vlan_b=d.vlan_b)
            + hint(tr("""
**Indice 1.** Les commandes qui créent un pont, lui ajoutent un port et donnent son VLAN à un port
d'accès sont dans le tableau de la section @@ref:ovstools@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le VLAN est la colonne `tag` du port. Elle s'écrit dans la commande `add-port`, ou après coup avec
  `ovs-vsctl set port`.
- `cannot create a port named eth0 because a port named eth0 already exists` : ne l'ajoutez pas une
  seconde fois, changez sa colonne.
- Que `h13` ne joigne personne ne prouve pas que son port est réglé : c'est déjà le cas quand son `tag`
  manque et que les deux autres ont le leur. Vérifiez dans `ovs-vsctl show` que les **trois** ports ont
  une ligne `tag:`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1` :

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
ovs-vsctl show
```

Si un port est déjà dans le pont, `ovs-vsctl set port eth2 tag={vlan_b}` (de même pour les autres).
""").format(vlan_a=d.vlan_a, vlan_b=d.vlan_b), level=3)
            + instructor(
                tr("""
**Solution.**

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
```

La table contient une seule entrée, `priority=0 actions=NORMAL` (pont `standalone` sans contrôleur).
""").format(vlan_a=d.vlan_a, vlan_b=d.vlan_b)
            ),
        )
        bridge1 = st1.bridge_of(SW1_PORTS["h11"])
        sw1_ports = set(SW1_PORTS.values())
        has_ports = bridge1 is not None and all(st1.bridge_of(i) is bridge1 for i in sw1_ports)
        self.add_grade_element(title=no_tr("sw1_bridge"), max_grade=2, grade_part=part1, grade=2 * int(has_ports),
                               description=tr("un pont de sw1 a les trois ports eth0, eth1, eth2"))
        tags_ok = has_ports and all(
            (st1.port_of(SW1_PORTS[h]).tag if st1.port_of(SW1_PORTS[h]) else None) == vlan
            for h, vlan in (("h11", d.vlan_a), ("h12", d.vlan_a), ("h13", d.vlan_b)))
        self.add_grade_element(title=no_tr("sw1_tags"), max_grade=2, grade_part=part1, grade=2 * int(tags_ok),
                               description=tr("les ports d'accès sont dans les bons VLAN"))
        isolated = ping_h11_h12 and not ping_h11_h13 and not ping_h12_h13
        self.add_grade_element(title=no_tr("sw1_vlans"), max_grade=4, grade_part=part1, grade=4 * int(isolated),
                               description=tr("h11 et h12 se joignent, h13 ne joint aucun des deux"))

        live_dpid = bridge1.dpid if bridge1 is not None else None
        q1_answers = {"dpid": f"{d.dpid1:016x}", "config": "ovsdb", "switching": "vswitchd", "action": "normal"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Les composants d'Open vSwitch"),
            hash="5cb81b53100164ff",
            description=tr("""
Section @@ref:ovsarch@@ et @@ref:failmode@@.

- l'identifiant de datapath (dpid) de votre pont `br0` : @@{dpid:.+}@@
- le programme qui garde la configuration (ponts, ports, VLAN) : @@{config:>ovs-vswitchd>>>vswitchd|ovsdb-server>>>ovsdb|le module openvswitch du noyau>>>kernel|ovs-ofctl>>>ofctl}@@
- le programme qui parle OpenFlow et tient les tables de flux : @@{switching:>ovsdb-server>>>ovsdb|ovs-vswitchd>>>vswitchd|le module openvswitch du noyau>>>kernel|ovs-vsctl>>>vsctl}@@
- l'action de la seule entrée de la table d'un pont neuf sans contrôleur : @@{action:>drop>>>drop|CONTROLLER>>>controller|NORMAL>>>normal|FLOOD>>>flood}@@
""")
            + hint(tr("""
**Indice 1.** Le dpid est au début de `ovs-ofctl -O OpenFlow13 show br0`, sur `sw1`. Les deux programmes
sont dans le tableau des composants de la section @@ref:ovsarch@@. L'action se lit dans la table de
votre pont ; la section @@ref:failmode@@ l'explique.
"""))
            + hint(tr("""
**Indice 2.**

- Un pont supprimé puis recréé a un autre dpid : relevez-le quand votre pont est terminé.
- Pour les deux programmes, partez du rôle écrit dans le tableau des composants : l'un garde la base,
  l'autre s'en sert pour commuter.
- Pour l'action, votre pont doit être tel que vous l'avez créé : sans contrôleur et sans entrée ajoutée
  à la main.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1` :

```
ovs-vsctl get bridge br0 datapath_id
ovs-ofctl -O OpenFlow13 dump-flows br0
ps ax | grep ovs
```

La première commande donne le dpid (sans les guillemets). La deuxième montre l'unique entrée : son
action suit `actions=`. Dans la troisième, le programme qui garde la configuration est lancé avec le
fichier de la base, `conf.db` ; l'autre démon s'y connecte par `db.sock`.
"""), level=3)
            + instructor(
                tr("""
**Réponses.** Le dpid lu sur le pont (ici `{dpid}` si le pont est celui de la solution ; l'évaluation
compare avec celui de votre pont) ; `ovsdb-server` ; `ovs-vswitchd` ; `NORMAL`.
""").format(dpid=f"{d.dpid1:016x}")
            ),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        answer_dpid = normalize_dpid(q1.get("dpid"))
        self.add_grade_element(title=no_tr("answer_dpid1"), max_grade=1, grade_part=part1,
                               grade=int(live_dpid is not None and answer_dpid == live_dpid),
                               description=tr("le dpid de br0"))
        for name, expected, text in (("config", "ovsdb", tr("le démon de configuration")),
                                     ("switching", "vswitchd", tr("le démon OpenFlow")),
                                     ("action", "normal", tr("l'action NORMAL"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part1,
                                   scope=CHOICE_SCOPE, grade=int(q1.get(name) == expected), description=text)

        # =====================================================================
        # Partie 2 — une liste d'accès écrite en OpenFlow
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Une liste d'accès en OpenFlow"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Écrire la table de flux de sw2"),
            hash="26a63f90cf0af2d4",
            description=tr("""
Sections @@ref:flowtable@@, @@ref:ovsflows@@ et @@ref:failmode@@. Le pont `br0` de `sw2` est en mode
`secure`, sans contrôleur et sans aucune entrée : rien ne passe. Écrivez vous-même sa table avec
`ovs-ofctl -O OpenFlow13` pour appliquer cette politique :

| de | vers | autorisé |
|----|------|----------|
| toutes les machines | toutes les machines | ARP |
| `client2` | `web2` | TCP {web} (le site web) |
| `web2` | `db2` | TCP {db} (la base de données) |
| `admin2` | toutes les machines | TCP {ssh} (SSH) et ping (demande d'écho) |

Tout le reste est jeté, y compris les réponses aux requêtes qui ne sont pas autorisées. Les serveurs
écoutent déjà (un serveur d'écho HTTP : `curl http://web2:{web}/` répond qui il est et qui vous êtes).

1. Trouvez le numéro OpenFlow de chaque port (`ovs-ofctl -O OpenFlow13 show br0`) : ce ne sont pas
   1, 2, 3, 4.
2. Écrivez les entrées (un fichier et `ovs-ofctl -O OpenFlow13 add-flows br0 fichier` est plus
   commode), sans oublier les réponses.
3. Vérifiez avec du vrai trafic et avec `ovs-appctl ofproto/trace`, et regardez les compteurs des
   entrées (`dump-flows`).
""").format(web=WEB_PORT, db=DB_PORT, ssh=SSH_PORT)
            + hint(tr("""
**Indice 1.** La syntaxe d'une entrée, des exemples et ce qu'exige un filtrage sans état sont dans la
section @@ref:ovsflows@@ ; `add-flows`, `replace-flows` et `ofproto/trace`, dans le tableau de la
section @@ref:ovstools@@.
"""))
            + hint(tr("""
**Indice 2.**

- `version negotiation failed` : ce pont n'accepte qu'OpenFlow 1.3, ajoutez `-O OpenFlow13` à **chaque**
  `ovs-ofctl`.
- `normalization changed ofp_match` : il manque le protocole (`tcp`, `icmp`) devant l'adresse ou le
  port. OVS les oublie, et l'entrée laisse tout passer.
- `curl` répond `Could not connect to server` au bout de trois secondes quand l'ARP ne passe pas, et
  `Connection timed out` quand la requête part sans que la réponse revienne. Dans l'entrée de la
  réponse, les adresses sont échangées et le port du service est le port **source**.
- `add-flows` ajoute à la table : une entrée trop large reste en place. Corrigez le fichier, puis
  chargez-le avec `replace-flows`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw2`, dans `{file}` :

```
{flows}
```

puis chargez la table et vérifiez ce qui doit être refusé, ici le SSH de `web2` pour `client2` (la
dernière ligne doit finir par `drop`) :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-appctl ofproto/trace br0 'in_port=eth0,tcp,nw_src={client},nw_dst={web},tcp_dst=22'
```
""").format(flows=self.net_scheme.acl_flows().strip(), file=ACL_FILE, web=d.ip("web2"),
                  client=d.ip("client2")), level=3)
            + instructor(
                tr("""
**Solution.** `/root/acl.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/acl.flows` :

```
{flows}```

(`actions=NORMAL` laisse OVS trouver le port ; des `output:N` avec les numéros {ofports} conviennent
aussi.)
""").format(flows=self.net_scheme.acl_flows(),
            ofports=", ".join(f"{h} = {d.ofport2(h)}" for h in P2_HOSTS))
            ),
        )
        web_ok = _served(web_from_client, "web2")
        self.add_grade_element(title=no_tr("acl_web"), max_grade=4, grade_part=part2,
                               grade=4 * int(web_ok and t_client_web_ssh.dropped),
                               description=tr("client2 atteint le site web de web2, pas son SSH"))
        db_ok = _served(db_from_web, "db2")
        self.add_grade_element(title=no_tr("acl_db"), max_grade=4, grade_part=part2,
                               grade=4 * int(db_ok and t_client_db.dropped and t_db_web.dropped),
                               description=tr("web2 atteint la base de db2 ; client2 ne l'atteint pas"))
        admin_ok = all(_served(ssh_from_admin[h], h) for h in ssh_from_admin) and ping_admin_web
        self.add_grade_element(title=no_tr("acl_admin"), max_grade=4, grade_part=part2,
                               grade=4 * int(admin_ok and t_client_web_ping.dropped and t_web_client_ssh.dropped),
                               description=tr("admin2 atteint le SSH de tous et les pingue ; les autres non"))
        bridge2 = st2.bridge(BRIDGE)
        still_secure = bridge2 is not None and bridge2.fail_mode == "secure" and not bridge2.controllers
        self.add_grade_element(title=no_tr("acl_default"), max_grade=2, grade_part=part2,
                               grade=2 * int(web_ok and still_secure and t_client_web_udp.dropped),
                               description=tr("le reste est jeté, sw2 toujours en mode secure sans contrôleur"))

        q2_answers = {"ofport": str(d.ofport2("db2")), "priority": "32768", "tie": "undefined"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Numéros de port et priorités"),
            hash="66cd7fc1010a6d52",
            description=tr("""
Section @@ref:flowtable@@.

- le numéro OpenFlow du port de `sw2` relié à `db2` : @@{ofport:[0-9]+}@@
- la priorité d'une entrée écrite sans `priority=` : @@{priority:[0-9]+}@@
- deux entrées de même priorité correspondent à un paquet ; laquelle s'applique ? @@{tie:>la plus ancienne>>>oldest|la plus récente>>>newest|ce n'est pas défini : à éviter>>>undefined|les deux, l'une après l'autre>>>both}@@
""")
            + hint(tr("""
**Indice 1.** Le numéro se lit sur `sw2` avec `ovs-ofctl -O OpenFlow13 show br0`. La priorité par défaut
est dans le tableau de la section @@ref:ovsflows@@, à la ligne `priority=N` ; le cas de deux priorités
égales, dans le premier tableau de la section @@ref:flowtable@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show` classe les ports par interface, pas par machine : le tableau de la première question dit quelle
  interface de `sw2` mène à `db2`. Le numéro demandé est **devant** la parenthèse.
- `dump-flows` n'affiche aucune priorité pour une entrée écrite sans `priority=` : cela ne veut pas dire
  0.
- Pour deux priorités égales, cherchez ce que garantit OpenFlow, et non ce qu'un essai montrerait.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw2`, prenez le nombre qui précède `(eth2)`, l'interface de `db2` :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

Les deux autres réponses sont écrites dans le cours, entre parenthèses : à la ligne `priority=N` du
tableau de la section @@ref:ovsflows@@, et à la ligne *priority* du premier tableau de la section
@@ref:flowtable@@.
"""), level=3)
            + instructor(tr("**Réponses.** {ofport} ; 32768 ; ce n'est pas défini.").format(ofport=d.ofport2("db2"))),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        self.add_grade_element(title=no_tr("answer_ofport"), max_grade=1, grade_part=part2,
                               grade=int(_int_answer(q2.get("ofport")) == d.ofport2("db2")),
                               description=tr("le numéro OpenFlow du port de db2"))
        self.add_grade_element(title=no_tr("answer_priority"), max_grade=1, grade_part=part2,
                               grade=int(_int_answer(q2.get("priority")) == 32768),
                               description=tr("la priorité par défaut"))
        self.add_grade_element(title=no_tr("answer_tie"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(q2.get("tie") == "undefined"), description=tr("deux entrées de même priorité"))

        # =====================================================================
        # Partie 3 — un contrôleur réactif
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Un contrôleur réactif"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Confier sw3 au contrôleur ctl3"),
            hash="e48413390792cad9",
            description=tr("""
Sections @@ref:messages@@, @@ref:failmode@@ et @@ref:learning@@. Le pont `br0` de `sw3` se comporte pour
l'instant en switch classique (mode `standalone`, sans contrôleur). Vous allez le confier au contrôleur
OS-Ken de `ctl3`, joint par le réseau de contrôle hors bande `ctrl3`.

1. Sur `ctl3`, lancez en arrière-plan le contrôleur avec l'application `os_ken.app.simple_switch_13`,
   son journal dans `/var/log/osken-manager.log`.
2. Sur `ctl3`, lancez une capture d'OpenFlow sur `eth0` (section @@ref:lab@@).
3. Sur `sw3` : OpenFlow 1.3 seulement, mode `secure`, contrôleur `tcp:{ctl3}:{port}`. Vérifiez avec
   `ovs-vsctl show` (`is_connected: true`).
4. Pinguez `h32` depuis `h31` ; suivez la capture, le journal du contrôleur et la table de `sw3`
   (`dump-flows`) : qui installe quelle entrée, et quand ?
5. Arrêtez le contrôleur un instant : un nouveau flux passe-t-il encore ? (Relancez-le ensuite.)
""").format(ctl3=ip("ctl3"), port=OPENFLOW_PORT)
            + hint(tr("""
**Indice 1.** La commande qui lance le contrôleur est dans la section @@ref:panorama@@, celles de la
capture et de l'arrière-plan dans la section @@ref:lab@@. Les réglages du pont (`protocols`,
`fail-mode`, contrôleur) sont dans le tableau de la section @@ref:ovstools@@.
"""))
            + hint(tr("""
**Indice 2.**

- `ovs-vsctl show` sans ligne `is_connected: true` : personne n'écoute à l'autre bout. Sur `ctl3`,
  `ss -ltn` doit montrer le port 6653 ; sinon, lisez `/var/log/osken-manager.log`.
- `ModuleNotFoundError: No module named …` : le nom de l'application est mal écrit.
- Tant que le contrôleur n'est pas joint, `sw3` en mode `secure` a une table vide et le ping échoue. Une
  première entrée arrive dès la connexion, les autres au premier ping.
- Lancez la capture dans un second terminal **avant** de relier `sw3`, sinon vous manquez le début de la
  conversation. Après l'essai du point 5, relancez le contrôleur.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ctl3` :

```
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
ss -ltn
```

Quand le port {port} est ouvert, sur `sw3` :

```
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
ovs-vsctl show
```

puis `ping h32` depuis `h31`, et sur `sw3` `ovs-ofctl -O OpenFlow13 dump-flows br0`.
""").format(ctl3=d.ip("ctl3"), port=OPENFLOW_PORT), level=3)
            + instructor(
                tr("""
**Solution.**

```
# ctl3
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
tshark -i eth0 -f "tcp port {port}" -O openflow_v4
# sw3
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
```

Après le ping : l'entrée table-miss `priority=0 actions=CONTROLLER:65535` (installée à la connexion),
et deux entrées `priority=1,in_port=...,dl_src=...,dl_dst=... actions=output:...` installées par des
FLOW_MOD après les premiers PACKET_IN. Contrôleur arrêté : les entrées apprises restent (jusqu'à 300 s
d'inactivité), mais un nouveau flux (une autre paire de machines, ou après expiration) est jeté.
""").format(ctl3=ip("ctl3"), port=OPENFLOW_PORT)
            ),
        )
        bridge3 = st3.bridge(BRIDGE)
        targets = {f"tcp:{host}:{OPENFLOW_PORT}" for host in (ip("ctl3"), "ctl3")} | {f"tcp:{ip('ctl3')}", "tcp:ctl3"}
        controller3 = next((c for c in bridge3.controllers if c.target in targets), None) if bridge3 else None
        connected = controller3 is not None and controller3.is_connected
        self.add_grade_element(title=no_tr("sw3_connected"), max_grade=3, grade_part=part3, grade=3 * int(connected),
                               description=tr("sw3 est connecté au contrôleur de ctl3"))
        secure3 = connected and bridge3.fail_mode == "secure"
        self.add_grade_element(title=no_tr("sw3_secure"), max_grade=2, grade_part=part3, grade=2 * int(secure3),
                               description=tr("sw3 est en mode secure"))
        miss = table_miss(flows3)
        miss_ok = connected and miss is not None and "CONTROLLER" in miss.outputs()
        self.add_grade_element(title=no_tr("sw3_table_miss"), max_grade=2, grade_part=part3, grade=2 * int(miss_ok),
                               description=tr("l'entrée table-miss envoie au contrôleur"))
        learned = [f for f in flows3 if f.priority >= 1 and "in_port" in f.match and "dl_dst" in f.match
                   and f.outputs() and "CONTROLLER" not in f.outputs()]
        self.add_grade_element(title=no_tr("sw3_learned"), max_grade=2, grade_part=part3,
                               grade=2 * int(connected and len(learned) >= 2),
                               description=tr("le contrôleur a installé des entrées apprises"))
        self.add_grade_element(title=no_tr("sw3_ping"), max_grade=2, grade_part=part3,
                               grade=2 * int(secure3 and ping_h31_h32),
                               description=tr("h31 et h32 se joignent à travers le contrôleur"))

        q3_answers = {"miss": "packet_in", "install": "flow_mod", "send": "packet_out",
                      "dpid": f"{d.dpid3:016x}", "loss": "known"}
        messages = ("HELLO>>>hello|PACKET_IN>>>packet_in|FLOW_MOD>>>flow_mod|PACKET_OUT>>>packet_out|"
                    "FEATURES_REPLY>>>features_reply")
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Ce que montre la capture"),
            hash="bd57ded46757ae2f",
            description=tr("""
Sections @@ref:messages@@ et @@ref:failmode@@.

- le message par lequel `sw3` envoie au contrôleur un paquet qu'aucune entrée n'a pris : @@{{miss:>{messages}}}@@
- le message par lequel le contrôleur installe une entrée : @@{{install:>{messages}}}@@
- le message par lequel le contrôleur fait émettre un paquet : @@{{send:>{messages}}}@@
- le dpid que `sw3` annonce dans son FEATURES_REPLY (16 chiffres hexadécimaux) : @@{{dpid:.+}}@@
- contrôleur arrêté, `sw3` en mode `secure` : @@{{loss:>sw3 redevient un switch classique>>>standalone|les entrées déjà installées restent, aucun nouveau flux n'est appris>>>known|toutes les entrées sont effacées aussitôt>>>flush|sw3 diffuse tout sur tous ses ports>>>flood}}@@
""").format(messages=messages)
            + hint(tr("""
**Indice 1.** Les messages, avec leur sens et leur rôle, sont dans le tableau de la section
@@ref:messages@@ ; les numéros de leurs types dans une capture, dans la section @@ref:lab@@. Le dpid est
dans la capture et dans le journal du contrôleur. La dernière réponse est dans le tableau de la section
@@ref:failmode@@.
"""))
            + hint(tr("""
**Indice 2.**

- La colonne du sens fait le tri : le premier message va du switch au contrôleur, les deux suivants du
  contrôleur au switch.
- Entre ces deux-là, demandez-vous ce qui reste dans la table de `sw3` après le message, et ce qui part
  tout de suite vers une machine.
- Le FEATURES_REPLY ne passe qu'à la connexion : si la capture est partie trop tard, relancez
  `osken-manager` pendant qu'elle tourne. Le dpid s'écrit sans son `0x`.
- Pour la dernière, refaites le point 5 de la question précédente : contrôleur arrêté, regardez
  `dump-flows` et un ping déjà fait, puis videz la table (`del-flows`) et recommencez.
"""), level=2)
            + hint(tr("""
**Indice 3.** Reprenez la conversation depuis le début. Sur `ctl3`, dans un second terminal :

```
tshark -l -i eth0 -f "tcp port 6653" -O openflow_v4 | grep -e "Type: OFPT" -e datapath_id
```

Dans le premier, arrêtez le contrôleur (`pkill -f osken-manager`) ; sur `sw3`, videz la table
(`ovs-ofctl -O OpenFlow13 del-flows br0`) ; relancez le contrôleur comme dans la question précédente.

La ligne `datapath_id` apparaît quand `sw3` s'est reconnecté, et donne le dpid. Faites alors un seul
`ping -c 1 h32` depuis `h31`. Chaque nouvelle ligne `Type:` nomme un message : comparez l'ordre des
lignes aux étapes 2, 3 et 4 de la section @@ref:learning@@.
"""), level=3)
            + instructor(tr("**Réponses.** PACKET_IN ; FLOW_MOD ; PACKET_OUT ; `{dpid}` ; les entrées installées "
                            "restent, aucun nouveau flux.").format(dpid=f"{d.dpid3:016x}")),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        for name, expected, text in (("miss", "packet_in", tr("PACKET_IN")), ("install", "flow_mod", tr("FLOW_MOD")),
                                     ("send", "packet_out", tr("PACKET_OUT")),
                                     ("loss", "known", tr("le mode secure sans contrôleur"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                                   grade=int(q3.get(name) == expected), description=text)
        self.add_grade_element(title=no_tr("answer_dpid3"), max_grade=1, grade_part=part3,
                               grade=int(normalize_dpid(q3.get("dpid")) == d.dpid3),
                               description=tr("le dpid de sw3"))

        # =====================================================================
        # Partie 4 — gérer un switch à distance
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Gérer un switch à distance"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Configurer sw4 depuis adm4"),
            hash="3a88fa6b603f1792",
            description=tr("""
Section @@ref:remote@@. `sw4` n'a pas de terminal : son `ovsdb-server` écoute sur le réseau de gestion
`mgmt4` (adresse {sw4}, port {ovsdb}), et c'est depuis `adm4` que vous le configurez. Open vSwitch
tourne sur `sw4` mais n'a aucun pont.

1. Depuis `adm4`, explorez la base de `sw4` : `ovsdb-client list-dbs tcp:{sw4}:{ovsdb}`, puis
   `ovs-vsctl --db=tcp:{sw4}:{ovsdb} show` et le contenu de la table `Open_vSwitch`.
2. Créez sur `sw4`, en une seule transaction `ovs-vsctl` :
   - le pont `br0`, en OpenFlow 1.3 et en mode `secure` ;
   - ses ports `eth1` (vers `h41`), `eth2` (vers `h42`) et `eth3` (vers `h43`), avec les numéros
     OpenFlow **{p41}**, **{p42}** et **{p43}** ;
   - un contrôleur **passif** : le pont écoute les connexions OpenFlow sur le port **{listen}**.
3. Toujours depuis `adm4`, installez avec `ovs-ofctl -O OpenFlow13 ... tcp:{sw4}:{listen}` les entrées
   qui laissent `h41` et `h42` se joindre ; `h43` ne doit joindre personne, et personne ne doit le
   joindre.
4. Relisez la table et ses compteurs (`dump-flows`), à distance aussi.
""").format(sw4=ip("sw4"), ovsdb=OVSDB_PORT, p41=d.ofport4("h41"), p42=d.ofport4("h42"), p43=d.ofport4("h43"),
            listen=d.listen4)
            + hint(tr("""
**Indice 1.** Les commandes à distance (`--db=…`, `tcp:…`), un exemple de transaction, `ofport_request`
et le contrôleur passif (`ptcp:`) sont dans la section @@ref:remote@@ ; la syntaxe des entrées, dans la
section @@ref:ovsflows@@.
"""))
            + hint(tr("""
**Indice 2.**

- `unix:/var/run/openvswitch/db.sock: database connection failed` : il manque `--db=` ; sans lui, la
  commande cherche un Open vSwitch sur `adm4`, où il n'y en a pas.
- `Connection refused` avec `ovs-ofctl` : le pont n'écoute pas encore, il lui faut son contrôleur
  `ptcp:`. `version negotiation failed` : il manque `-O OpenFlow13`.
- Une seule entrée ne suffit pas à un ping : la réponse de `h42` en demande une autre, dans l'autre
  sens. Une entrée qui ne compare que `in_port` prend aussi l'ARP.
- Pour isoler `h43`, n'écrivez rien pour lui : en mode `secure`, ce qu'aucune entrée ne prend est jeté.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `adm4`, le pont en une transaction :

```
ovs-vsctl --db={db} add-br br0 \\
          -- set bridge br0 protocols=OpenFlow13 fail-mode=secure -- set-controller br0 ptcp:{listen} \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request={p41} \\
          -- add-port br0 eth2 -- set interface eth2 ofport_request={p42} \\
          -- add-port br0 eth3 -- set interface eth3 ofport_request={p43}
```

puis les deux entrées, et la relecture de la table :

```
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p41},actions=output:{p42}"
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p42},actions=output:{p41}"
ovs-ofctl -O OpenFlow13 dump-flows {of}
```
""").format(db=self.net_scheme.remote_db(), of=self.net_scheme.remote_openflow(), listen=d.listen4,
                  p41=d.ofport4("h41"), p42=d.ofport4("h42"), p43=d.ofport4("h43")), level=3)
            + instructor(
                tr("""
**Solution** (sur `adm4`).

```
{bridge}
cat > {file} <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 replace-flows {of} {file}
ovs-ofctl -O OpenFlow13 dump-flows {of}
```

Les deux entrées relient les ports de `h41` et `h42` ; le port de `h43` n'apparaît dans aucune, et un
pont `secure` jette ce qu'aucune entrée ne prend (l'entrée `priority=0,actions=drop` le dit seulement
plus clairement).
""").format(bridge=self.net_scheme.remote_bridge_cmd(), file=REMOTE_FLOWS_FILE,
            flows=self.net_scheme.remote_flows(), of=self.net_scheme.remote_openflow())
            ),
        )
        bridge4 = st4.bridge_of(SW4_PORTS["h41"])
        has_ports4 = bridge4 is not None and all(st4.bridge_of(i) is bridge4 for i in SW4_PORTS.values())
        numbered = has_ports4 and all(st4.ofport(SW4_PORTS[h]) == d.ofport4(h) for h in P4_HOSTS)
        self.add_grade_element(title=no_tr("rm_bridge"), max_grade=2, grade_part=part4, grade=2 * int(numbered),
                               description=tr("un pont de sw4 a les ports eth1, eth2, eth3 avec les numéros demandés"))
        passive = re.compile(rf"ptcp:{d.listen4}(:.*)?$")
        listening = bridge4 is not None and any(passive.match(c.target) for c in bridge4.controllers)
        secure4 = bridge4 is not None and bridge4.fail_mode == "secure"
        self.add_grade_element(title=no_tr("rm_listener"), max_grade=2, grade_part=part4,
                               grade=2 * int(listening and secure4),
                               description=tr("ce pont est en mode secure et écoute OpenFlow sur le port demandé"))
        installed = [f for f in flows4 if f.priority > 0 and f.outputs()]
        self.add_grade_element(title=no_tr("rm_flows"), max_grade=2, grade_part=part4,
                               grade=2 * int(listening and secure4 and bool(installed)),
                               description=tr("des entrées y ont été installées par OpenFlow"))
        pair4 = secure4 and ping_h41_h42
        self.add_grade_element(title=no_tr("rm_pair"), max_grade=3, grade_part=part4, grade=3 * int(pair4),
                               description=tr("h41 et h42 se joignent à travers sw4"))
        isolated4 = pair4 and not ping_h43_h41 and not ping_h43_h42
        self.add_grade_element(title=no_tr("rm_isolated"), max_grade=3, grade_part=part4, grade=3 * int(isolated4),
                               description=tr("h43 ne joint ni h41 ni h42"))

        q4_answers = {"port": str(OVSDB_PORT), "protocol": "jsonrpc", "system_id": d.system_id4}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Ce que dit la base de sw4"),
            hash="16d28dceef3ba065",
            description=tr("""
Section @@ref:remote@@.

- le port TCP sur lequel `ovsdb-server` attend les connexions OVSDB : @@{port:[0-9]+}@@
- le format des messages du protocole OVSDB : @@{protocol:>OpenFlow>>>openflow|XML (NETCONF)>>>netconf|JSON-RPC>>>jsonrpc|SNMP>>>snmp}@@
- le `system-id` de `sw4` (colonne `external_ids` de la table `Open_vSwitch`) : @@{system_id:.+}@@
""")
            + hint(tr("""
**Indice 1.** Le port et le format des messages sont dans le paragraphe sur OVSDB de la section
@@ref:remote@@ ; la commande qui lit une colonne de la table `Open_vSwitch`, dans le tableau des
commandes du poste de gestion.
"""))
            + hint(tr("""
**Indice 2.**

- `sw4` écoute sur deux ports : celui de la base, que `ovs-vsctl --db=` utilise, et celui du contrôleur
  passif, que vous avez donné vous-même au pont. La question porte sur le premier ; la ligne `Manager`
  de `ovs-vsctl show` le montre.
- Le format est celui du protocole de la base, pas celui des entrées de flux.
- `external_ids` est un dictionnaire de plusieurs clés : prenez la valeur de `system-id`, sans les
  guillemets.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `adm4`, avec l'adresse de `sw4` et le port donnés dans la question précédente :

```
ovs-vsctl --db=tcp:<adresse>:<port> show
ovs-vsctl --db=tcp:<adresse>:<port> get Open_vSwitch . external_ids:system-id
```

La première affiche la ligne `Manager "ptcp:…"` (le port est le nombre qui suit `ptcp:`), la seconde
l'identifiant à recopier. Le format des messages est nommé juste après la RFC du protocole, dans la
section @@ref:remote@@.
"""), level=3)
            + instructor(tr("**Réponses.** {port} ; JSON-RPC ; `{system_id}` (`ovs-vsctl --db={db} get Open_vSwitch . "
                            "external_ids:system-id`).").format(port=OVSDB_PORT, system_id=d.system_id4,
                                                                 db=self.net_scheme.remote_db())),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        self.add_grade_element(title=no_tr("answer_ovsdb_port"), max_grade=1, grade_part=part4,
                               grade=int(_int_answer(q4.get("port")) == OVSDB_PORT),
                               description=tr("le port d'OVSDB"))
        self.add_grade_element(title=no_tr("answer_protocol"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(q4.get("protocol") == "jsonrpc"), description=tr("JSON-RPC"))
        self.add_grade_element(title=no_tr("answer_system_id"), max_grade=1, grade_part=part4,
                               grade=int(_norm(q4.get("system_id")).strip("\"'") == d.system_id4),
                               description=tr("le system-id de sw4"))

        # =====================================================================
        # Partie 5 — l'API nord : deux locataires isolés
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — L'API nord : deux locataires"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Isoler deux locataires par l'API REST"),
            hash="7b121245b6715df4",
            description=tr("""
Section @@ref:rest@@. `sw5a` et `sw5b` sont en mode `secure`, connectés au contrôleur `ctl5` qui n'y a
installé aucune entrée : rien ne passe. Vous n'avez de terminal ni sur les switchs ni sur le
contrôleur : tout se fait depuis `ops5`, par l'API REST de `ofctl_rest` (`http://ctl5:{rest}/stats/...`).

Deux locataires partagent le même réseau IP ({lan5}) : **rouge** (`red51` sur `sw5a`, `red52` sur `sw5b`)
et **bleu** (`blue51` sur `sw5a`, `blue52` sur `sw5b`). `red51` et `red52` doivent se joindre, `blue51` et
`blue52` aussi ; un rouge et un bleu ne doivent jamais se joindre (pas même l'ARP), ni sur le même
switch ni à travers le lien `trunk5` (`eth1` des deux switchs).

1. Listez les switchs connectés (`curl -s http://ctl5:{rest}/stats/switches`), puis les ports de chacun
   (`/stats/portdesc/<dpid>`, avec `jq`) : quel numéro OpenFlow pour quelle interface ?
2. Choisissez une méthode : par adresses MAC sources (les adresses sont données dans la
   première question), ou en étiquetant le trafic de chaque locataire sur le trunk (un VLAN par
   locataire).
3. Poussez les entrées (`POST /stats/flowentry/add`), vérifiez-les (`/stats/flow/<dpid>`, `/stats/errors/<dpid>`)
   et testez.
""").format(rest=REST_PORT, lan5=d.nets.lan5)
            + hint(tr("""
**Indice 1.** Les URL, un exemple complet d'entrée en JSON et les noms des champs et des actions sont
dans la section @@ref:rest@@. Les adresses MAC et les interfaces de chaque machine sont dans la première
question.
"""))
            + hint(tr("""
**Indice 2.**

- Il faut quatre entrées par switch : chaque machine vers le trunk, et le trunk vers chaque machine. Ce
  qui arrive du trunk se distingue par l'adresse MAC source (ou par un VLAN que vous avez ajouté).
- N'écrivez aucune condition sur les adresses IP : elle laisserait l'ARP de côté, et le ping échouerait.
- `curl` n'affiche rien quand le contrôleur accepte le document, même si le switch refuse ensuite
  l'entrée : relisez `/stats/flow/<dpid>`, puis `/stats/errors/<dpid>`.
- `no connected switch with datapath id …` : ce dpid n'est pas un de ceux de `/stats/switches`.
  `the body is not a JSON document` : entourez le document d'apostrophes et comptez les accolades.
- Pour repartir d'une table vide : `curl -X DELETE http://ctl5:{rest}/stats/flowentry/clear/<dpid>`.
""").format(rest=REST_PORT), level=2)
            + hint(tr("""
**Indice 3.** Depuis `ops5`, dans un seul terminal : une fonction qui envoie un document, puis les quatre
entrées de `sw5a` (dpid {dpid}).

```
add() {{ curl -s -X POST -d "$1" http://ctl5:{rest}/stats/flowentry/add; }}
add '{{"dpid": {dpid}, "priority": 100, "match": {from_red},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {from_blue},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_red52}"}},
      "actions": [{to_red}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_blue52}"}},
      "actions": [{to_blue}]}}'
```

Celles de `sw5b` ont la même forme. Remplacez `<dpid>` par l'autre nombre de `/stats/switches`, et
`<blue52>` par le `port_no` de son interface `eth3` dans `/stats/portdesc/<dpid>` :

```
add '{{"dpid": <dpid>, "priority": 100, "match": {from_red_b},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": <blue52>}},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_red51}"}},
      "actions": [{to_red_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_blue51}"}},
      "actions": [{{"type": "OUTPUT", "port": <blue52>}}]}}'
```
""").format(rest=REST_PORT, dpid=d.dpid5a, trunk=d.ofport5a("trunk"), trunk_b=d.ofport5b("trunk"),
                  from_red='{"in_port":%d}'%d.ofport5a("red51"),
                  to_red='{"type":"OUTPUT","port":%d}'%d.ofport5a("red51"),
                  from_blue='{"in_port":%d}'%d.ofport5a("blue51"),
                  to_blue='{"type":"OUTPUT","port":%d}'%d.ofport5a("blue51"),
                  from_red_b='{"in_port":%d}'%d.ofport5b("red52"),
                  to_red_b='{"type":"OUTPUT","port":%d}'%d.ofport5b("red52"),
                  to_trunk='{"type":"OUTPUT","port":%d}'%d.ofport5a("trunk"),
                  to_trunk_b='{"type":"OUTPUT","port":%d}'%d.ofport5b("trunk"), m_red51=d.mac("red51"),
                  m_blue51=d.mac("blue51"), m_red52=d.mac("red52"), m_blue52=d.mac("blue52")), level=3)
            + instructor(
                tr("""
**Solution** (par adresses MAC : tout ce qu'émet un hôte part vers le trunk ; ce qui arrive du trunk
n'est remis qu'à l'hôte du même locataire, choisi par l'adresse MAC source). Depuis `ops5` :

```
{cmds}
```

Variante par VLAN : sur chaque switch, `in_port=<hôte rouge>` → `PUSH_VLAN` + `SET_FIELD vlan_vid
4096+10` + `OUTPUT trunk`, et `in_port=trunk, vlan_vid=10` → `POP_VLAN` + `OUTPUT <hôte rouge>` ; idem
en VLAN 20 pour le bleu.
""").format(cmds="\n".join(rest_cmd("ctl5", "flowentry/add", f) for f in self.net_scheme.tenant_flows()))
            ),
        )
        red_ok = ping_red and not ping_red_blue1 and not ping_red_blue2
        self.add_grade_element(title=no_tr("tenant_red"), max_grade=5, grade_part=part5, grade=5 * int(red_ok),
                               description=tr("red51 joint red52, pas les bleus"))
        blue_ok = ping_blue and not ping_blue_red1 and not ping_blue_red2
        self.add_grade_element(title=no_tr("tenant_blue"), max_grade=5, grade_part=part5, grade=5 * int(blue_ok),
                               description=tr("blue51 joint blue52 ; blue52 ne joint pas les rouges"))
        flows_both = (any(f.priority > 0 for f in flows5a) and any(f.priority > 0 for f in flows5b)
                      and (red_ok or blue_ok))
        self.add_grade_element(title=no_tr("tenant_flows"), max_grade=2, grade_part=part5, grade=2 * int(flows_both),
                               description=tr("des entrées sur les deux switchs, un locataire au moins isolé"))

        q5_answers = {"dpid": str(d.dpid5b), "ofport": str(d.ofport5b("blue52"))}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Ce que dit l'API"),
            hash="f43b932321c7c40b",
            description=tr("""
Section @@ref:rest@@.

- le dpid de `sw5b`, tel que l'API l'écrit (en décimal) : @@{dpid:[0-9]+}@@
- le numéro OpenFlow du port de `sw5b` relié à `blue52` : @@{ofport:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les requêtes `/stats/switches` et `/stats/portdesc/<dpid>` sont dans le tableau de la
section @@ref:rest@@, avec le champ qui porte le numéro OpenFlow. Le schéma du projet nomme l'interface
de `sw5b` qui mène à `blue52`.
"""))
            + hint(tr("""
**Indice 2.**

- `/stats/switches` donne deux nombres sans dire à quel switch est chacun. Leurs ports les distinguent :
  sans compter `br0`, `sw5a` en a cinq (`eth1` à `eth5`), `sw5b` trois.
- Le numéro d'une interface n'est pas son numéro OpenFlow : prenez le `port_no`, pas le chiffre de son
  nom.
- Le `port_no` est propre à un switch : `eth3` n'a pas le même sur `sw5a` et sur `sw5b`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Depuis `ops5`, les ports des deux switchs, un par ligne :

```
for dpid in $(curl -s http://ctl5:{rest}/stats/switches | jq '.[]'); do
    echo "dpid $dpid"
    curl -s http://ctl5:{rest}/stats/portdesc/$dpid | jq -r '.[][] | "\\(.name) \\(.port_no)"'
done
```

`sw5b` est celui qui n'a pas d'interface `eth4`. Le premier nombre demandé est son `dpid`, le second
celui qui suit son interface `eth3`.
""").format(rest=REST_PORT), level=3)
            + instructor(tr("**Réponses.** {dpid} (0x{hex:x}) ; {ofport}.").format(dpid=d.dpid5b, hex=d.dpid5b,
                                                                                ofport=d.ofport5b("blue52"))),
            cheat_answers={"final": q5_answers, "solve_part5": q5_answers},
        )
        self.add_grade_element(title=no_tr("answer_dpid5b"), max_grade=2, grade_part=part5,
                               grade=2 * int(normalize_decimal_dpid(q5.get("dpid")) == d.dpid5b),
                               description=tr("le dpid de sw5b en décimal"))
        self.add_grade_element(title=no_tr("answer_ofport5b"), max_grade=1, grade_part=part5,
                               grade=int(_int_answer(q5.get("ofport")) == d.ofport5b("blue52")),
                               description=tr("le numéro OpenFlow du port de blue52"))

        # =====================================================================
        # Bonus — un compteur de débit
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Limiter un invité"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un compteur de débit pour guest5"),
            hash="9d3741b16c55798b",
            description=tr("""
Sections @@ref:meters@@ et @@ref:rest@@. Sur `sw5a`, `guest5` (port `eth4`) et `srv5` (port `eth5`) ne
se joignent pas encore. Par l'API REST :

1. créez sur `sw5a` le compteur de débit numéro {meter} qui jette ce qui dépasse **{rate} kbit/s** ;
2. installez les entrées qui relient `guest5` et `srv5`, en faisant passer par ce compteur ce
   qu'envoie `guest5` ;
3. mesurez : `iperf3 -c srv5 -u -b {sent}k` depuis `guest5`.
""").format(meter=METER_ID, rate=d.meter_rate, sent=IPERF_FACTOR * d.meter_rate)
            + hint(tr("""
**Indice 1.** La section @@ref:meters@@ dit ce qu'est un compteur et comment une entrée y envoie son
trafic. Les documents JSON (`meterentry`, l'action `METER`) sont dans la section @@ref:rest@@.
"""))
            + hint(tr("""
**Indice 2.**

- Créez le compteur **avant** l'entrée qui l'utilise. Sinon le switch refuse l'entrée, et seul
  `/stats/errors/<dpid>` le dit : `OFPMMFC_INVALID_METER`.
- `METER` se place avant `OUTPUT` dans la liste des actions.
- Les réponses de `srv5` ont besoin de leur propre entrée, sans compteur.
- `iperf3` reçoit un peu plus que la limite sur un essai court : le compteur laisse d'abord passer une
  seconde de trafic d'avance.
"""), level=2)
            + hint(tr("""
**Indice 3.** Depuis `ops5` :

```
curl -s -X POST -d '{{"dpid": {dpid}, "meter_id": {meter}, "flags": "KBPS",
     "bands": [{band}]}}' http://ctl5:{rest}/stats/meterentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_guest},
     "actions": [{to_meter}, {to_srv}]}}' \\
     http://ctl5:{rest}/stats/flowentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_srv},
     "actions": [{to_guest}]}}' http://ctl5:{rest}/stats/flowentry/add
```

Vérifiez avec `/stats/meterconfig/{dpid}` et `/stats/flow/{dpid}`, puis mesurez.
""").format(rest=REST_PORT, dpid=d.dpid5a, meter=METER_ID,
                  band='{"type":"DROP","rate":%d}'%d.meter_rate,
                  to_meter='{"type":"METER","meter_id":%d}'%METER_ID,
                  from_guest='{"in_port":%d}'%d.ofport5a("guest5"),
                  to_guest='{"type":"OUTPUT","port":%d}'%d.ofport5a("guest5"),
                  from_srv='{"in_port":%d}'%d.ofport5a("srv5"),
                  to_srv='{"type":"OUTPUT","port":%d}'%d.ofport5a("srv5")), level=3)
            + instructor(
                tr("""
**Solution.** Depuis `ops5` :

```
{meter}
{flows}
```

iperf3 envoie {sent} kbit/s, le serveur en reçoit à peu près {rate} : un peu plus en moyenne sur un test court,
car le compteur, sans `burst_size`, laisse passer d'abord une seconde de trafic d'avance.
""").format(meter=rest_cmd("ctl5", "meterentry/add", self.net_scheme.meter_doc()),
            flows="\n".join(rest_cmd("ctl5", "flowentry/add", f) for f in self.net_scheme.guest_flows()),
            sent=IPERF_FACTOR * d.meter_rate, rate=d.meter_rate)
            ),
        )
        good_meters = [m for m in meters5a.values() if "kbps" in m.flags
                       and any(b.get("type") == "drop" and b.get("rate") == d.meter_rate for b in m.bands)]
        self.add_grade_element(title=no_tr("bonus_meter"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(bool(good_meters)),
                               description=tr("un compteur de débit qui jette au-delà du débit demandé"))
        good_ids = {m.meter_id for m in good_meters}
        guest_port = str(d.ofport5a("guest5"))
        metered = any(f.match.get("in_port") == guest_port and set(f.meter_ids()) & good_ids and f.outputs()
                      for f in flows5a)
        self.add_grade_element(title=no_tr("bonus_flow"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(metered),
                               description=tr("ce qu'envoie guest5 passe par ce compteur"))
        measured = parse_iperf3(iperf_out)
        kbps = (measured["bps"] or 0) / 1000
        self.add_grade_element(title=no_tr("bonus_rate"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(metered and RATE_LOW * d.meter_rate <= kbps <= RATE_HIGH * d.meter_rate),
                               description=tr("le débit reçu par srv5 est limité au débit demandé"))


_TRANSLATIONS = {
    'en': {
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part5` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- `sw2` : numéros OpenFlow {ofports2} ; `sw5a` (dpid {dpid5a}) : {ofports5a} ; `sw5b` (dpid {dpid5b}) :
  {ofports5b}.
- `sw4` : numéros OpenFlow demandés {ofports4}, port OpenFlow passif {listen4}, `system-id`
  `{system_id4}`.
- L'évaluation, en deux étapes : `ovs-vsctl list` et `ovs-ofctl dump-flows` / `dump-meters` sur les
  switchs (`sw4` compris, lu sur place) ; ping entre les machines des parties 1, 3, 4, 5 ; requêtes HTTP
  vers les serveurs d'écho de la partie 2 (ports {web}, {db}, {ssh}) ; six `ofproto/trace` sur `sw2` ;
  iperf3 UDP de `guest5` vers `srv5` à {sent} kbit/s.
""":
            """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The states `solve_part1` to `solve_part5` and `solve_bonus` apply the solution of one part,
`final` all of them; they fill the forms.

- `sw2`: OpenFlow port numbers {ofports2}; `sw5a` (dpid {dpid5a}): {ofports5a}; `sw5b` (dpid {dpid5b}):
  {ofports5b}.
- `sw4`: OpenFlow numbers asked {ofports4}, passive OpenFlow port {listen4}, `system-id`
  `{system_id4}`.
- The evaluation, in two steps: `ovs-vsctl list` and `ovs-ofctl dump-flows` / `dump-meters` on the
  switches (`sw4` included, read on the switch itself); ping between the machines of parts 1, 3, 4, 5;
  HTTP requests to the echo servers of part 2 (ports {web}, {db}, {ssh}); six `ofproto/trace` on `sw2`;
  iperf3 UDP from `guest5` to `srv5` at {sent} kbit/s.
""",
        """
**Solution.**

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
```

La table contient une seule entrée, `priority=0 actions=NORMAL` (pont `standalone` sans contrôleur).
""":
            """
**Solution.**

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
```

The table holds a single entry, `priority=0 actions=NORMAL` (a `standalone` bridge without controller).
""",
        """
**Réponses.** Le dpid lu sur le pont (ici `{dpid}` si le pont est celui de la solution ; l'évaluation
compare avec celui de votre pont) ; `ovsdb-server` ; `ovs-vswitchd` ; `NORMAL`.
""":
            """
**Answers.** The dpid read on the bridge (here `{dpid}` if the bridge is the one of the solution; the
evaluation compares with the dpid of your bridge); `ovsdb-server`; `ovs-vswitchd`; `NORMAL`.
""",
        """
**Solution.** `/root/acl.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/acl.flows` :

```
{flows}```

(`actions=NORMAL` laisse OVS trouver le port ; des `output:N` avec les numéros {ofports} conviennent
aussi.)
""":
            """
**Solution.** `/root/acl.flows`, then `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/acl.flows`:

```
{flows}```

(`actions=NORMAL` lets OVS find the port; `output:N` actions with the numbers {ofports} do as
well.)
""",
        """**Réponses.** {ofport} ; 32768 ; ce n'est pas défini.""":
            """**Answers.** {ofport}; 32768; it is not defined.""",
        """
**Solution.**

```
# ctl3
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
tshark -i eth0 -f "tcp port {port}" -O openflow_v4
# sw3
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
```

Après le ping : l'entrée table-miss `priority=0 actions=CONTROLLER:65535` (installée à la connexion),
et deux entrées `priority=1,in_port=...,dl_src=...,dl_dst=... actions=output:...` installées par des
FLOW_MOD après les premiers PACKET_IN. Contrôleur arrêté : les entrées apprises restent (jusqu'à 300 s
d'inactivité), mais un nouveau flux (une autre paire de machines, ou après expiration) est jeté.
""":
            """
**Solution.**

```
# ctl3
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
tshark -i eth0 -f "tcp port {port}" -O openflow_v4
# sw3
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
```

After the ping: the table-miss entry `priority=0 actions=CONTROLLER:65535` (installed at the connection),
and two entries `priority=1,in_port=...,dl_src=...,dl_dst=... actions=output:...` installed by FLOW_MOD
messages after the first PACKET_IN. Controller stopped: the learned entries stay (until 300 s without
traffic), but a new flow (another pair of machines, or after the expiry) is dropped.
""",
        """**Réponses.** PACKET_IN ; FLOW_MOD ; PACKET_OUT ; `{dpid}` ; les entrées installées restent, aucun nouveau flux.""":
            """**Answers.** PACKET_IN; FLOW_MOD; PACKET_OUT; `{dpid}`; the installed entries stay, no new flow.""",
        """
**Solution** (par adresses MAC : tout ce qu'émet un hôte part vers le trunk ; ce qui arrive du trunk
n'est remis qu'à l'hôte du même locataire, choisi par l'adresse MAC source). Depuis `ops5` :

```
{cmds}
```

Variante par VLAN : sur chaque switch, `in_port=<hôte rouge>` → `PUSH_VLAN` + `SET_FIELD vlan_vid
4096+10` + `OUTPUT trunk`, et `in_port=trunk, vlan_vid=10` → `POP_VLAN` + `OUTPUT <hôte rouge>` ; idem
en VLAN 20 pour le bleu.
""":
            """
**Solution** (by MAC addresses: everything a host sends goes to the trunk; what comes from the trunk
is delivered only to the host of the same tenant, chosen by the source MAC address). From `ops5`:

```
{cmds}
```

VLAN variant: on each switch, `in_port=<red host>` → `PUSH_VLAN` + `SET_FIELD vlan_vid 4096+10` +
`OUTPUT trunk`, and `in_port=trunk, vlan_vid=10` → `POP_VLAN` + `OUTPUT <red host>`; the same with
VLAN 20 for blue.
""",
        """**Réponses.** {dpid} (0x{hex:x}) ; {ofport}.""":
            """**Answers.** {dpid} (0x{hex:x}); {ofport}.""",
        """
**Solution.** Depuis `ops5` :

```
{meter}
{flows}
```

iperf3 envoie {sent} kbit/s, le serveur en reçoit à peu près {rate} : un peu plus en moyenne sur un test court,
car le compteur, sans `burst_size`, laisse passer d'abord une seconde de trafic d'avance.
""":
            """
**Solution.** From `ops5`:

```
{meter}
{flows}
```

iperf3 sends {sent} kbit/s, the server receives about {rate}: a little more on average over a short
test, because the meter, without `burst_size`, first lets one second of traffic through ahead.
""",
        "SDN 1 : Open vSwitch, OpenFlow et contrôleurs": "SDN 1: Open vSwitch, OpenFlow and controllers",
        """**Sommaire**
""": """**Contents**
""",
        "Pourquoi le SDN": "Why SDN",
        """

Un équipement réseau classique fait trois choses :

- le **plan de données** (*data plane*) traite chaque paquet : il cherche dans ses tables (adresses MAC,
  routes, listes d'accès) et transmet, modifie ou jette, à la vitesse du matériel ;
- le **plan de contrôle** (*control plane*) remplit ces tables : apprentissage des adresses MAC, STP,
  OSPF, BGP... ; chaque équipement calcule seul, avec ses voisins, par des protocoles distribués ;
- le **plan de gestion** (*management plane*) : la configuration (CLI, SNMP, fichiers) et la supervision.

Sur un réseau de centaines d'équipements, cette organisation montre ses limites : chaque boîte se
configure à part, dans le langage de son constructeur ; une politique globale (isoler deux clients,
faire passer un flux par un pare-feu) se traduit en dizaines de configurations à garder cohérentes ;
ajouter une fonction attend que les constructeurs l'implémentent.

Le **SDN** (*Software Defined Networking*, réseau défini par logiciel) **sépare le plan de contrôle du
plan de données** :

- les équipements (les *switchs* SDN) ne gardent que le plan de données : des tables de flux que
  d'autres remplissent ;
- un **contrôleur**, logiciel centralisé (logiquement : il peut être réparti sur plusieurs serveurs),
  a la vue de tout le réseau et programme les tables de tous les équipements ;
- les politiques sont écrites par des **applications**, au-dessus du contrôleur, dans un langage de
  programmation ordinaire.

Le réseau devient programmable comme un système informatique : configuration automatisée, réaction
aux événements, fonctions nouvelles sans changer le matériel.
""": """

A classic network device does three things:

- the **data plane** processes each packet: it looks it up in its tables (MAC addresses, routes,
  access lists) and forwards, modifies or drops it, at hardware speed;
- the **control plane** fills these tables: MAC address learning, STP, OSPF, BGP...; each device
  computes on its own, with its neighbours, through distributed protocols;
- the **management plane**: the configuration (CLI, SNMP, files) and the monitoring.

On a network of hundreds of devices, this organisation shows its limits: each box is configured
separately, in its vendor's language; a global policy (isolating two customers, sending a flow through
a firewall) translates into dozens of configurations to keep consistent; adding a feature means waiting
for the vendors to implement it.

**SDN** (*Software Defined Networking*) **separates the control plane from the data plane**:

- the devices (the SDN *switches*) keep only the data plane: flow tables that others fill;
- a **controller**, centralised software (logically: it can be spread over several servers), has the
  view of the whole network and programs the tables of every device;
- the policies are written by **applications**, above the controller, in an ordinary programming
  language.

The network becomes programmable like a computer system: automated configuration, reaction to events,
new features without changing the hardware.
""",
        "L'architecture": "The architecture",
        """

```
     applications (politique, supervision, pare-feu, équilibrage...)
              │  API nord (northbound) : REST, gRPC, bibliothèques
     ┌────────┴────────┐
     │   contrôleur    │ ── API est-ouest : entre contrôleurs (redondance, fédération)
     └────────┬────────┘
              │  API sud (southbound) : OpenFlow, OVSDB, NETCONF, P4Runtime
     switch   switch   switch    (plan de données)
```

- L'**API sud** (*southbound*) relie le contrôleur aux équipements. **OpenFlow** programme les tables
  de flux ; **OVSDB** (RFC 7047) configure Open vSwitch lui-même (ponts, ports, VLAN) ; **NETCONF**
  et ses modèles YANG configurent les équipements classiques.
- L'**API nord** (*northbound*) est celle que le contrôleur offre aux applications : très souvent une
  API **REST** (HTTP + JSON), parfois une bibliothèque du langage du contrôleur.
- Le réseau qui relie le contrôleur aux switchs est le **réseau de contrôle**. Il est souvent **hors
  bande** (*out-of-band*) : un réseau de gestion séparé, qui ne dépend pas des flux qu'il programme.

Deux façons de remplir les tables :

| mode | principe | avantages / inconvénients |
|------|----------|---------------------------|
| **réactif** | un paquet qui ne correspond à aucune entrée est envoyé au contrôleur, qui décide et installe une entrée pour la suite du flux | s'adapte au trafic ; le premier paquet de chaque flux est lent, le contrôleur est très sollicité et sa perte bloque les nouveaux flux |
| **proactif** | le contrôleur installe à l'avance toutes les entrées nécessaires | aucune latence au premier paquet, le réseau survit à une panne du contrôleur ; les tables doivent tout prévoir |
""": """

```
     applications (policy, monitoring, firewall, load balancing...)
              │  northbound API: REST, gRPC, libraries
     ┌────────┴────────┐
     │   controller    │ ── east-west API: between controllers (redundancy, federation)
     └────────┬────────┘
              │  southbound API: OpenFlow, OVSDB, NETCONF, P4Runtime
     switch   switch   switch    (data plane)
```

- The **southbound API** connects the controller to the devices. **OpenFlow** programs the flow
  tables; **OVSDB** (RFC 7047) configures Open vSwitch itself (bridges, ports, VLANs); **NETCONF**
  and its YANG models configure classic devices.
- The **northbound API** is the one the controller offers to the applications: very often a **REST**
  API (HTTP + JSON), sometimes a library in the controller's language.
- The network connecting the controller to the switches is the **control network**. It is often
  **out-of-band**: a separate management network, which does not depend on the flows it programs.

Two ways of filling the tables:

| mode | principle | advantages / drawbacks |
|------|-----------|------------------------|
| **reactive** | a packet that matches no entry is sent to the controller, which decides and installs an entry for the rest of the flow | adapts to the traffic; the first packet of each flow is slow, the controller is under heavy load and losing it blocks the new flows |
| **proactive** | the controller installs all the necessary entries in advance | no latency on the first packet, the network survives a controller failure; the tables must anticipate everything |
""",
        "OpenFlow": "OpenFlow",
        "Tables et entrées de flux": "Flow tables and flow entries",
        """

**OpenFlow** (Open Networking Foundation) est le premier protocole sud du SDN. Un switch OpenFlow a une
ou plusieurs **tables de flux** (*flow tables*), numérotées à partir de 0. Une **entrée** (*flow
entry*) contient :

| champ | rôle |
|-------|------|
| *match* | les champs à comparer : port d'entrée, adresses MAC, type Ethernet, VLAN, adresses IP, protocole, ports TCP/UDP... ; un champ absent est un joker |
| *priority* | 0 à 65535 ; si plusieurs entrées correspondent, **la plus prioritaire gagne** (à priorité égale, le comportement n'est pas défini) |
| *instructions* | les actions à appliquer (*apply-actions*), aller à une autre table (*goto-table*), passer par un compteur de débit (*meter*) |
| *counters* | paquets et octets qui ont correspondu, durée de vie |
| *timeouts* | *idle_timeout* (supprimée après N secondes sans paquet), *hard_timeout* (après N secondes quoi qu'il arrive) ; 0 = jamais |
| *cookie* | une valeur choisie par le contrôleur pour retrouver ses entrées |

Un paquet entre dans la table 0, prend l'entrée qui correspond avec la plus forte priorité, exécute
ses instructions ; un *goto-table* le fait continuer dans une table de numéro supérieur (un
**pipeline**). Un paquet qui ne correspond à rien est **jeté**, sauf s'il existe une entrée **table-miss** :
priorité 0, aucun champ, qui l'envoie en général au contrôleur.

Les actions les plus courantes :

| action | effet |
|--------|-------|
| `output:N` | émettre sur le port OpenFlow numéro N |
| aucune action (`drop`) | jeter |
| `push_vlan` / `set_field:vlan_vid` / `pop_vlan` | ajouter, modifier, retirer une étiquette 802.1Q |
| `set_field:...` | réécrire un champ (adresse MAC, IP, port TCP...) |
| `group:N` | passer par un groupe (TP SDN 2) |

Les ports **réservés** : `CONTROLLER` (au contrôleur, dans un PACKET_IN), `FLOOD` (tous les ports
sauf celui d'entrée), `ALL`, `IN_PORT` (renvoyer par le port d'entrée), `LOCAL` (la pile réseau
du switch lui-même) et `NORMAL` (le traitement d'un switch classique, avec apprentissage MAC : une
extension que propose Open vSwitch). Chaque port a un **numéro OpenFlow** (*ofport*) choisi par le
switch, différent du nom de l'interface.

Les champs se combinent avec des **prérequis** : on ne peut comparer une adresse IP que si le type
Ethernet est IPv4 (`eth_type=0x0800`), un port TCP que si le protocole IP est TCP (`ip_proto=6`).
""": """

**OpenFlow** (Open Networking Foundation) is the first southbound protocol of SDN. An OpenFlow switch has
one or more **flow tables**, numbered from 0. An **entry** (*flow entry*) contains:

| field | role |
|-------|------|
| *match* | the fields to compare: input port, MAC addresses, Ethernet type, VLAN, IP addresses, protocol, TCP/UDP ports...; a missing field is a wildcard |
| *priority* | 0 to 65535; if several entries match, **the highest priority wins** (at equal priority, the behaviour is undefined) |
| *instructions* | the actions to apply (*apply-actions*), go to another table (*goto-table*), go through a *meter* |
| *counters* | packets and bytes that matched, lifetime |
| *timeouts* | *idle_timeout* (removed after N seconds without a packet), *hard_timeout* (after N seconds whatever happens); 0 = never |
| *cookie* | a value chosen by the controller to find its entries again |

A packet enters table 0, takes the matching entry with the highest priority and executes its
instructions; a *goto-table* makes it continue in a higher-numbered table (a **pipeline**). A packet
that matches nothing is **dropped**, unless there is a **table-miss** entry: priority 0, no field,
which usually sends it to the controller.

The most common actions:

| action | effect |
|--------|--------|
| `output:N` | send out on OpenFlow port number N |
| no action (`drop`) | drop |
| `push_vlan` / `set_field:vlan_vid` / `pop_vlan` | add, modify, remove an 802.1Q tag |
| `set_field:...` | rewrite a field (MAC address, IP, TCP port...) |
| `group:N` | go through a group (the SDN 2 lab) |

The **reserved** ports: `CONTROLLER` (to the controller, in a PACKET_IN), `FLOOD` (all the ports
except the input one), `ALL`, `IN_PORT` (send back through the input port), `LOCAL` (the network stack
of the switch itself) and `NORMAL` (the processing of a classic switch, with MAC learning: an extension
offered by Open vSwitch). Each port has an **OpenFlow number** (*ofport*) chosen by the switch,
different from the name of the interface.

Fields combine with **prerequisites**: an IP address can be matched only if the Ethernet type is IPv4
(`eth_type=0x0800`), a TCP port only if the IP protocol is TCP (`ip_proto=6`).
""",
        "Les messages": "The messages",
        """

Le switch ouvre une connexion **TCP vers le contrôleur, port 6653** (6633 dans les anciennes
versions), éventuellement chiffrée en TLS. Les messages principaux :

| message | sens | rôle |
|---------|------|------|
| HELLO | les deux | ouverture ; chacun annonce les versions qu'il parle, la plus haute commune est retenue |
| FEATURES_REQUEST / FEATURES_REPLY | contrôleur → switch → | le switch donne son **identifiant de datapath** (*datapath ID*, **dpid**, 64 bits), son nombre de tables, ses capacités |
| ECHO_REQUEST / ECHO_REPLY | les deux | maintien de la connexion |
| **PACKET_IN** | switch → contrôleur | un paquet envoyé au contrôleur (table-miss ou action `output:CONTROLLER`), avec son port d'entrée |
| **FLOW_MOD** | contrôleur → switch | ajouter, modifier ou supprimer des entrées de flux |
| **PACKET_OUT** | contrôleur → switch | émettre un paquet donné par le contrôleur, avec des actions |
| FLOW_REMOVED | switch → contrôleur | une entrée a expiré (si demandé) |
| PORT_STATUS | switch → contrôleur | un port est apparu, a disparu, a changé d'état |
| MULTIPART_REQUEST / REPLY | les deux | statistiques : flux, ports, tables, compteurs de débit, description |
| BARRIER_REQUEST / REPLY | les deux | attendre que les messages précédents soient appliqués |
| ERROR | switch → contrôleur | un message refusé (champ inconnu, prérequis manquant, table pleine...) |

Le champ *version* de l'en-tête vaut `0x01` pour OpenFlow 1.0, `0x04` pour 1.3, `0x06` pour 1.5.
**OpenFlow 1.3** est la version la plus déployée : plusieurs tables, groupes, compteurs de débit,
IPv6, champs extensibles (OXM). Wireshark / tshark décodent OpenFlow (`openflow_v4` pour la 1.3).
""": """

The switch opens a **TCP connection to the controller, port 6653** (6633 in older versions), possibly
encrypted with TLS. The main messages:

| message | direction | role |
|---------|-----------|------|
| HELLO | both | opening; each side announces the versions it speaks, the highest common one is kept |
| FEATURES_REQUEST / FEATURES_REPLY | controller → switch → | the switch gives its **datapath ID** (**dpid**, 64 bits), its number of tables, its capabilities |
| ECHO_REQUEST / ECHO_REPLY | both | keeping the connection alive |
| **PACKET_IN** | switch → controller | a packet sent to the controller (table-miss or `output:CONTROLLER` action), with its input port |
| **FLOW_MOD** | controller → switch | add, modify or delete flow entries |
| **PACKET_OUT** | controller → switch | send out a packet given by the controller, with actions |
| FLOW_REMOVED | switch → controller | an entry has expired (if requested) |
| PORT_STATUS | switch → controller | a port has appeared, disappeared, changed state |
| MULTIPART_REQUEST / REPLY | both | statistics: flows, ports, tables, meters, description |
| BARRIER_REQUEST / REPLY | both | wait until the previous messages are applied |
| ERROR | switch → controller | a refused message (unknown field, missing prerequisite, full table...) |

The *version* field of the header is `0x01` for OpenFlow 1.0, `0x04` for 1.3, `0x06` for 1.5.
**OpenFlow 1.3** is the most widely deployed version: several tables, groups, meters, IPv6, extensible
fields (OXM). Wireshark / tshark decode OpenFlow (`openflow_v4` for 1.3).
""",
        "Compteurs de débit": "Meters",
        """

Un **compteur de débit** (*meter*) mesure le débit des paquets qui passent par lui et applique une
**bande** au-delà d'un seuil : `drop` (jeter : limitation de débit, *policing*) ou `dscp_remark`
(déclasser). Débit en kbit/s (`kbps`) ou en paquets par seconde (`pktps`). Une entrée de flux y fait
passer ses paquets par l'instruction `meter:N`, avant ses actions.

(Les **groupes**, listes d'actions partagées par plusieurs entrées pour la diffusion, la répartition de
charge ou le secours, et les **pipelines** de plusieurs tables sont le sujet du TP SDN 2.)
""": """

A **meter** measures the rate of the packets going through it and applies a **band** above a
threshold: `drop` (rate limiting, *policing*) or `dscp_remark` (lower the class). Rate in kbit/s
(`kbps`) or in packets per second (`pktps`). A flow entry sends its packets through it with the
`meter:N` instruction, before its actions.

(The **groups**, lists of actions shared by several entries for broadcasting, load balancing or
backup, and the **pipelines** of several tables are the subject of the SDN 2 lab.)
""",
        "Open vSwitch": "Open vSwitch",
        "Architecture": "Architecture",
        """

**Open vSwitch** (OVS) est un switch logiciel libre, utilisé dans les hyperviseurs, OpenStack,
Kubernetes et la plupart des laboratoires SDN. Trois composants :

| composant | rôle |
|-----------|------|
| `ovsdb-server` | la base de configuration (`/etc/openvswitch/conf.db`) : ponts, ports, interfaces, VLAN, contrôleurs ; protocole OVSDB, port TCP **6640** quand il écoute sur le réseau |
| `ovs-vswitchd` | le démon qui fait le switch : il lit la base, parle **OpenFlow** avec les contrôleurs, tient les tables de flux et programme le datapath |
| le **datapath** | le module `openvswitch` du noyau Linux : le chemin rapide ; il garde un cache des décisions récentes et remonte à `ovs-vswitchd` le premier paquet de chaque nouvelle combinaison (*upcall*) |

Un **pont** (*bridge*) OVS est un switch indépendant avec sa propre table de flux et son propre dpid
(tiré par défaut de l'adresse MAC du pont, fixé par `other-config:datapath-id`). Il a toujours un port
interne du même nom que lui (`LOCAL`).
""": """

**Open vSwitch** (OVS) is a free software switch, used in hypervisors, OpenStack, Kubernetes and most
SDN labs. Three components:

| component | role |
|-----------|------|
| `ovsdb-server` | the configuration database (`/etc/openvswitch/conf.db`): bridges, ports, interfaces, VLANs, controllers; OVSDB protocol, TCP port **6640** when it listens on the network |
| `ovs-vswitchd` | the daemon that does the switching: it reads the database, speaks **OpenFlow** with the controllers, holds the flow tables and programs the datapath |
| the **datapath** | the `openvswitch` module of the Linux kernel: the fast path; it keeps a cache of the recent decisions and passes the first packet of each new combination up to `ovs-vswitchd` (*upcall*) |

An OVS **bridge** is an independent switch with its own flow table and its own dpid (derived by default
from the MAC address of the bridge, set with `other-config:datapath-id`). It always has an internal port
with the same name as itself (`LOCAL`).
""",
        "Les outils": "The tools",
        """

| commande | usage |
|----------|-------|
| `ovs-vsctl show` | la configuration : ponts, ports, contrôleurs (connectés ou non) |
| `ovs-vsctl add-br br0` / `del-br br0` | créer / supprimer un pont |
| `ovs-vsctl add-port br0 eth1` / `del-port br0 eth1` | ajouter / retirer un port |
| `ovs-vsctl set port eth1 tag=10` | port d'**accès** dans le VLAN 10 (`trunks=10,20` : port de trunk limité à ces VLAN) |
| `ovs-vsctl set-controller br0 tcp:192.0.2.1:6653` / `del-controller br0` | contrôleur du pont |
| `ovs-vsctl set-fail-mode br0 secure` | mode de défaillance (voir plus bas) |
| `ovs-vsctl set bridge br0 protocols=OpenFlow13` | versions d'OpenFlow acceptées |
| `ovs-vsctl list interface eth1` | une ligne de la base (ici, `ofport` donne le numéro OpenFlow) |
| `ovs-ofctl -O OpenFlow13 show br0` | dpid et ports avec leurs numéros OpenFlow |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | les entrées de flux avec leurs compteurs |
| `ovs-ofctl -O OpenFlow13 add-flow br0 "<entrée>"` | ajouter une entrée (`add-flows br0 fichier` : une par ligne) |
| `ovs-ofctl -O OpenFlow13 del-flows br0 ["<match>"]` | supprimer (toutes, ou celles qui correspondent) |
| `ovs-ofctl -O OpenFlow13 replace-flows br0 fichier` | remplacer la table par le contenu d'un fichier |
| `ovs-ofctl -O OpenFlow13 dump-meters br0` | les compteurs de débit |
| `ovs-appctl ofproto/trace br0 "<paquet>"` | **simuler** un paquet : quelles entrées il traverse, ce qu'il devient |
| `ovs-appctl fdb/show br0` | la table MAC apprise par l'action `NORMAL` |
| `ovs-dpctl dump-flows` | le cache du datapath (le chemin rapide) |

`-O OpenFlow13` choisit la version que parle `ovs-ofctl` : elle doit être acceptée par le pont, sinon
la négociation échoue (`version negotiation failed`).
""": """

| command | usage |
|---------|-------|
| `ovs-vsctl show` | the configuration: bridges, ports, controllers (connected or not) |
| `ovs-vsctl add-br br0` / `del-br br0` | create / delete a bridge |
| `ovs-vsctl add-port br0 eth1` / `del-port br0 eth1` | add / remove a port |
| `ovs-vsctl set port eth1 tag=10` | **access** port in VLAN 10 (`trunks=10,20`: trunk port restricted to these VLANs) |
| `ovs-vsctl set-controller br0 tcp:192.0.2.1:6653` / `del-controller br0` | controller of the bridge |
| `ovs-vsctl set-fail-mode br0 secure` | fail mode (see below) |
| `ovs-vsctl set bridge br0 protocols=OpenFlow13` | accepted OpenFlow versions |
| `ovs-vsctl list interface eth1` | one row of the database (here, `ofport` gives the OpenFlow number) |
| `ovs-ofctl -O OpenFlow13 show br0` | dpid and ports with their OpenFlow numbers |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | the flow entries with their counters |
| `ovs-ofctl -O OpenFlow13 add-flow br0 "<entry>"` | add an entry (`add-flows br0 file`: one per line) |
| `ovs-ofctl -O OpenFlow13 del-flows br0 ["<match>"]` | delete (all of them, or the matching ones) |
| `ovs-ofctl -O OpenFlow13 replace-flows br0 file` | replace the table with the contents of a file |
| `ovs-ofctl -O OpenFlow13 dump-meters br0` | the meters |
| `ovs-appctl ofproto/trace br0 "<packet>"` | **simulate** a packet: which entries it goes through, what becomes of it |
| `ovs-appctl fdb/show br0` | the MAC table learned by the `NORMAL` action |
| `ovs-dpctl dump-flows` | the datapath cache (the fast path) |

`-O OpenFlow13` chooses the version `ovs-ofctl` speaks: the bridge must accept it, otherwise the
negotiation fails (`version negotiation failed`).
""",
        "La syntaxe des entrées": "Entry syntax",
        """

Une entrée s'écrit `champ=valeur,champ=valeur,...,actions=action,action`. Exemples :

```
priority=100,in_port=1,actions=output:2
priority=200,arp,actions=NORMAL
priority=300,tcp,nw_src=192.0.2.10,nw_dst=192.0.2.20,tp_dst=80,actions=output:3
priority=300,icmp,nw_src=192.0.2.10,icmp_type=8,actions=NORMAL
priority=150,in_port=4,dl_dst=02:00:00:00:00:01,actions=mod_vlan_vid:10,output:1
priority=0,actions=drop
```

| écriture | sens |
|----------|------|
| `in_port=N` | port d'entrée (numéro OpenFlow) |
| `dl_src`, `dl_dst`, `dl_type`, `dl_vlan` | adresses MAC, type Ethernet, VLAN |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | raccourcis : `arp` = `dl_type=0x0806`, `tcp` = `dl_type=0x0800,nw_proto=6`... |
| `nw_src`, `nw_dst` | adresses IPv4 (préfixe possible : `nw_src=192.0.2.0/24`) |
| `tp_src`, `tp_dst` | ports TCP / UDP (après `tcp` ou `udp`) |
| `icmp_type` | type ICMP (8 : demande d'écho, 0 : réponse) |
| `priority=N` | priorité (32768 si absente) |
| `idle_timeout=N`, `hard_timeout=N`, `cookie=N` | voir plus haut |
| `actions=output:N`, `NORMAL`, `CONTROLLER`, `FLOOD`, `drop` | actions ; plusieurs, séparées par des virgules, s'appliquent dans l'ordre |
| `actions=meter:1,output:2` | passer par le compteur de débit 1 puis émettre |

**Un filtrage sans état doit autoriser les réponses** : une entrée `tcp,nw_src=A,nw_dst=B,tp_dst=80`
laisse passer la requête, il en faut une autre pour la réponse (`tcp,nw_src=B,nw_dst=A,tp_src=80`).
Et sans ARP autorisé, aucune machine ne trouve l'adresse MAC de l'autre. (OVS sait aussi filtrer
**avec état** grâce au suivi de connexions du noyau : actions `ct(...)`, champ `ct_state`.)

Pour vérifier une politique sans générer de trafic :

```
ovs-appctl ofproto/trace br0 'in_port=1,tcp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.10,nw_dst=192.0.2.20,tcp_dst=80'
```

La dernière ligne, `Datapath actions:`, donne le verdict : `drop`, ou les ports de sortie. Dans
`ofproto/trace`, écrivez les ports avec `tcp_dst` / `udp_dst` : `tp_dst` n'y est accepté qu'après
`tcp`.
""": """

An entry is written `field=value,field=value,...,actions=action,action`. Examples:

```
priority=100,in_port=1,actions=output:2
priority=200,arp,actions=NORMAL
priority=300,tcp,nw_src=192.0.2.10,nw_dst=192.0.2.20,tp_dst=80,actions=output:3
priority=300,icmp,nw_src=192.0.2.10,icmp_type=8,actions=NORMAL
priority=150,in_port=4,dl_dst=02:00:00:00:00:01,actions=mod_vlan_vid:10,output:1
priority=0,actions=drop
```

| notation | meaning |
|----------|---------|
| `in_port=N` | input port (OpenFlow number) |
| `dl_src`, `dl_dst`, `dl_type`, `dl_vlan` | MAC addresses, Ethernet type, VLAN |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | shortcuts: `arp` = `dl_type=0x0806`, `tcp` = `dl_type=0x0800,nw_proto=6`... |
| `nw_src`, `nw_dst` | IPv4 addresses (a prefix is allowed: `nw_src=192.0.2.0/24`) |
| `tp_src`, `tp_dst` | TCP / UDP ports (after `tcp` or `udp`) |
| `icmp_type` | ICMP type (8: echo request, 0: reply) |
| `priority=N` | priority (32768 if absent) |
| `idle_timeout=N`, `hard_timeout=N`, `cookie=N` | see above |
| `actions=output:N`, `NORMAL`, `CONTROLLER`, `FLOOD`, `drop` | actions; several of them, separated by commas, apply in order |
| `actions=meter:1,output:2` | go through meter 1, then send out |

**Stateless filtering must allow the replies**: an entry `tcp,nw_src=A,nw_dst=B,tp_dst=80` lets the
request through, another one is needed for the reply (`tcp,nw_src=B,nw_dst=A,tp_src=80`). And without
ARP allowed, no machine finds the MAC address of the other. (OVS can also filter **statefully** thanks
to the connection tracking of the kernel: `ct(...)` actions, `ct_state` field.)

To check a policy without generating traffic:

```
ovs-appctl ofproto/trace br0 'in_port=1,tcp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.10,nw_dst=192.0.2.20,tcp_dst=80'
```

The last line, `Datapath actions:`, gives the verdict: `drop`, or the output ports. In
`ofproto/trace`, write the ports with `tcp_dst` / `udp_dst`: `tp_dst` is accepted there only after
`tcp`.
""",
        "Les modes de défaillance": "Fail modes",
        """

Que fait un pont qui n'a pas (ou plus) de contrôleur ?

| `fail-mode` | sans contrôleur |
|-------------|-----------------|
| `standalone` (par défaut) | après quelques secondes sans contrôleur, OVS se comporte en **switch classique** : il ajoute une entrée `NORMAL` (apprentissage MAC) ; un pont neuf sans contrôleur a donc une seule entrée, `priority=0 actions=NORMAL` |
| `secure` | OVS **n'ajoute rien** : seules les entrées installées (par le contrôleur ou à la main) s'appliquent ; elles restent jusqu'à leur expiration, aucun nouveau flux n'est appris |

Le mode `secure` est celui d'un réseau dont le contrôleur décide de tout : une panne du contrôleur
ne doit pas ouvrir le réseau. C'est aussi le mode d'un pont dont on écrit soi-même la table de flux.
""": """

What does a bridge do when it has no controller (or no longer has one)?

| `fail-mode` | without a controller |
|-------------|----------------------|
| `standalone` (default) | after a few seconds without a controller, OVS behaves as a **classic switch**: it adds a `NORMAL` entry (MAC learning); a new bridge without a controller therefore has a single entry, `priority=0 actions=NORMAL` |
| `secure` | OVS **adds nothing**: only the installed entries (by the controller or by hand) apply; they stay until they expire, no new flow is learned |

The `secure` mode is the one of a network whose controller decides everything: a controller failure
must not open the network. It is also the mode of a bridge whose flow table you write yourself.
""",
        "Les contrôleurs": "Controllers",
        "Panorama": "Overview",
        """

| contrôleur | langage | remarques |
|------------|---------|-----------|
| NOX / POX | C++ / Python | les premiers, pédagogiques |
| **Ryu** → **OS-Ken** | Python | bibliothèque complète d'OpenFlow 1.0 à 1.5 ; Ryu n'est plus maintenu, OpenStack le continue sous le nom OS-Ken (utilisé par Neutron, le réseau d'OpenStack) |
| ONOS | Java | pour les opérateurs : répartition, haute disponibilité, intentions (*intents*) |
| OpenDaylight | Java | projet de la Linux Foundation, nombreux protocoles sud (OpenFlow, NETCONF, BGP-LS...) |
| Faucet | Python (sur Ryu) | switch de production configuré par un fichier YAML |

Dans ce TP, le contrôleur est **OS-Ken**. `osken-manager` charge des applications (des modules
Python) et écoute les switchs sur le port 6653 :

```
osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13 &
```

- `os_ken.app.simple_switch_13` : un switch à apprentissage réactif (ci-dessous) ;
- `os_ken.app.ofctl_rest` : une API REST qui traduit des documents JSON en messages OpenFlow
  (port 8080).

(Ces deux applications, présentes dans Ryu, ont été réécrites pour l'image de ce TP : OS-Ken ne les
fournit plus. Leurs URL et leurs documents sont ceux de Ryu.)
""": """

| controller | language | remarks |
|------------|----------|---------|
| NOX / POX | C++ / Python | the first ones, educational |
| **Ryu** → **OS-Ken** | Python | complete library from OpenFlow 1.0 to 1.5; Ryu is no longer maintained, OpenStack continues it under the name OS-Ken (used by Neutron, the networking service of OpenStack) |
| ONOS | Java | for operators: distribution, high availability, *intents* |
| OpenDaylight | Java | a Linux Foundation project, many southbound protocols (OpenFlow, NETCONF, BGP-LS...) |
| Faucet | Python (on Ryu) | production switch configured by a YAML file |

In this lab, the controller is **OS-Ken**. `osken-manager` loads applications (Python modules) and
listens for the switches on port 6653:

```
osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13 &
```

- `os_ken.app.simple_switch_13`: a reactive learning switch (below);
- `os_ken.app.ofctl_rest`: a REST API that translates JSON documents into OpenFlow messages
  (port 8080).

(These two applications, present in Ryu, were rewritten for the image of this lab: OS-Ken no longer
provides them. Their URLs and their documents are those of Ryu.)
""",
        "Le switch à apprentissage réactif": "The reactive learning switch",
        """

L'application `simple_switch_13` fait, par logiciel, ce que fait un switch Ethernet :

1. à la connexion d'un switch (FEATURES_REPLY), elle installe l'entrée **table-miss** : priorité 0,
   aucun champ, action `output:CONTROLLER` ;
2. un paquet inconnu arrive au contrôleur dans un **PACKET_IN** ; l'application apprend
   « adresse MAC source → port d'entrée » pour ce switch ;
3. si l'adresse MAC de destination est connue, elle installe par un **FLOW_MOD** une entrée de
   priorité 1 (`in_port`, `eth_src`, `eth_dst` → `output:port`, expiration après 300 s d'inactivité) :
   les paquets suivants ne passent plus par le contrôleur ;
4. elle renvoie le paquet lui-même par un **PACKET_OUT**, vers le port appris ou en `FLOOD`.

Le contrôleur voit donc passer le premier paquet de chaque conversation, puis plus rien.
""": """

The `simple_switch_13` application does in software what an Ethernet switch does:

1. when a switch connects (FEATURES_REPLY), it installs the **table-miss** entry: priority 0,
   no field, action `output:CONTROLLER`;
2. an unknown packet reaches the controller in a **PACKET_IN**; the application learns
   "source MAC address → input port" for this switch;
3. if the destination MAC address is known, it installs with a **FLOW_MOD** an entry of
   priority 1 (`in_port`, `eth_src`, `eth_dst` → `output:port`, expiry after 300 s of inactivity):
   the following packets no longer go through the controller;
4. it sends the packet itself back out with a **PACKET_OUT**, to the learned port or as `FLOOD`.

The controller therefore sees the first packet of each conversation, then nothing more.
""",
        "L'API REST de ofctl_rest": "The REST API of ofctl_rest",
        """

| requête | effet |
|---------|-------|
| `GET /stats/switches` | les dpid des switchs connectés (en **décimal**) |
| `GET /stats/desc/<dpid>` | la description du switch |
| `GET /stats/portdesc/<dpid>` | ses ports : numéro OpenFlow (`port_no`), nom, adresse MAC, état |
| `GET /stats/flow/<dpid>` | ses entrées de flux, avec leurs compteurs |
| `POST /stats/flowentry/add` | ajouter une entrée (document JSON ci-dessous) |
| `POST /stats/flowentry/delete` / `delete_strict` | supprimer les entrées qui correspondent / exactement celle-ci |
| `DELETE /stats/flowentry/clear/<dpid>` | vider toutes les tables du switch |
| `POST /stats/meterentry/add` / `modify` / `delete` | les compteurs de débit |
| `GET /stats/meterconfig/<dpid>` | les compteurs de débit du switch |
| `GET /stats/errors/<dpid>` | (propre à ce TP) les derniers messages ERROR du switch |

Le **dpid s'écrit en décimal** dans l'URL et dans le champ `dpid` (le dpid `00000000000000a1` d'OVS est
`161`). Une entrée de flux en JSON utilise les noms d'OpenFlow 1.3 :

```
curl -X POST -d '{"dpid": 161, "priority": 100,
                  "match": {"in_port": 1, "eth_type": 2048, "ipv4_dst": "192.0.2.20"},
                  "actions": [{"type": "OUTPUT", "port": 2}]}' \\
     http://controller:8080/stats/flowentry/add
```

| champ JSON | sens |
|------------|------|
| `in_port`, `eth_src`, `eth_dst`, `eth_type` | port d'entrée, adresses MAC, type Ethernet (2048 = IPv4, 2054 = ARP) |
| `vlan_vid` | VLAN (un entier décimal : le bit « étiquette présente » est ajouté) |
| `ipv4_src`, `ipv4_dst`, `ip_proto` | adresses IPv4, protocole (1 ICMP, 6 TCP, 17 UDP) |
| `tcp_src`, `tcp_dst`, `udp_src`, `udp_dst` | ports |

| action JSON | effet |
|-------------|-------|
| `{"type": "OUTPUT", "port": 2}` | émettre (`"port": "NORMAL"`, `"CONTROLLER"`, `"FLOOD"`... aussi) |
| `{"type": "PUSH_VLAN", "ethertype": 33024}` | ajouter une étiquette 802.1Q (0x8100) |
| `{"type": "SET_FIELD", "field": "vlan_vid", "value": 4106}` | VLAN 10 (4096 + 10 : le bit « présent » à écrire soi-même ici) |
| `{"type": "POP_VLAN"}` | retirer l'étiquette |
| `{"type": "METER", "meter_id": 1}` | passer par le compteur de débit 1 |
| liste vide | jeter |

Un compteur de débit : `{"dpid": 161, "meter_id": 1, "flags": "KBPS", "bands": [{"type": "DROP",
"rate": 1000}]}` sur `/stats/meterentry/add` (1000 kbit/s).

**La requête réussit même si le switch refuse l'entrée** (un prérequis manquant : `ipv4_dst` sans
`eth_type`, `tcp_dst` sans `ip_proto`...) : l'erreur arrive plus tard, du switch, dans un message
ERROR. Vérifiez avec `GET /stats/flow/<dpid>` et `GET /stats/errors/<dpid>`.
""": """

| request | effect |
|---------|--------|
| `GET /stats/switches` | the dpids of the connected switches (in **decimal**) |
| `GET /stats/desc/<dpid>` | the description of the switch |
| `GET /stats/portdesc/<dpid>` | its ports: OpenFlow number (`port_no`), name, MAC address, state |
| `GET /stats/flow/<dpid>` | its flow entries, with their counters |
| `POST /stats/flowentry/add` | add an entry (JSON document below) |
| `POST /stats/flowentry/delete` / `delete_strict` | delete the matching entries / exactly this one |
| `DELETE /stats/flowentry/clear/<dpid>` | empty all the tables of the switch |
| `POST /stats/meterentry/add` / `modify` / `delete` | the meters |
| `GET /stats/meterconfig/<dpid>` | the meters of the switch |
| `GET /stats/errors/<dpid>` | (specific to this lab) the latest ERROR messages of the switch |

The **dpid is written in decimal** in the URL and in the `dpid` field (the dpid `00000000000000a1` of
OVS is `161`). A flow entry in JSON uses the OpenFlow 1.3 names:

```
curl -X POST -d '{"dpid": 161, "priority": 100,
                  "match": {"in_port": 1, "eth_type": 2048, "ipv4_dst": "192.0.2.20"},
                  "actions": [{"type": "OUTPUT", "port": 2}]}' \\
     http://controller:8080/stats/flowentry/add
```

| JSON field | meaning |
|------------|---------|
| `in_port`, `eth_src`, `eth_dst`, `eth_type` | input port, MAC addresses, Ethernet type (2048 = IPv4, 2054 = ARP) |
| `vlan_vid` | VLAN (a decimal integer: the "tag present" bit is added) |
| `ipv4_src`, `ipv4_dst`, `ip_proto` | IPv4 addresses, protocol (1 ICMP, 6 TCP, 17 UDP) |
| `tcp_src`, `tcp_dst`, `udp_src`, `udp_dst` | ports |

| JSON action | effect |
|-------------|--------|
| `{"type": "OUTPUT", "port": 2}` | send out (`"port": "NORMAL"`, `"CONTROLLER"`, `"FLOOD"`... as well) |
| `{"type": "PUSH_VLAN", "ethertype": 33024}` | add an 802.1Q tag (0x8100) |
| `{"type": "SET_FIELD", "field": "vlan_vid", "value": 4106}` | VLAN 10 (4096 + 10: here the "present" bit must be written by hand) |
| `{"type": "POP_VLAN"}` | remove the tag |
| `{"type": "METER", "meter_id": 1}` | go through meter 1 |
| empty list | drop |

A meter: `{"dpid": 161, "meter_id": 1, "flags": "KBPS", "bands": [{"type": "DROP",
"rate": 1000}]}` on `/stats/meterentry/add` (1000 kbit/s).

**The request succeeds even if the switch refuses the entry** (a missing prerequisite: `ipv4_dst`
without `eth_type`, `tcp_dst` without `ip_proto`...): the error comes later, from the switch, in an
ERROR message. Check with `GET /stats/flow/<dpid>` and `GET /stats/errors/<dpid>`.
""",
        "Au-delà d'OpenFlow": "Beyond OpenFlow",
        """

- **NETCONF / YANG** (RFC 6241, RFC 7950) : configurer et lire l'état des équipements classiques avec
  des modèles de données standard ; **RESTCONF** en est la version HTTP ; **gNMI** (gRPC) sert aussi à la
  télémétrie en continu (*streaming telemetry*).
- **P4** : un langage pour décrire le plan de données lui-même (quels en-têtes analyser, quelles
  tables) ; **P4Runtime** remplit ses tables. OpenFlow fixe les champs, P4 les laisse définir.
- **Réseaux de data centres et de cloud** : les mêmes idées, avec des tunnels VXLAN entre les
  hyperviseurs ; OpenStack Neutron programme les Open vSwitch des hyperviseurs avec OS-Ken.
- **Réseaux d'intention** (*intent-based networking*) : l'administrateur décrit le résultat voulu, le
  contrôleur en déduit les configurations et vérifie qu'il est atteint.
- **SD-WAN** : les principes du SDN (contrôle centralisé, politiques par application) appliqués aux
  liaisons entre les sites d'une entreprise.
""": """

- **NETCONF / YANG** (RFC 6241, RFC 7950): configuring and reading the state of classic devices with
  standard data models; **RESTCONF** is its HTTP version; **gNMI** (gRPC) is also used for continuous
  telemetry (*streaming telemetry*).
- **P4**: a language to describe the data plane itself (which headers to parse, which tables);
  **P4Runtime** fills its tables. OpenFlow fixes the fields, P4 lets you define them.
- **Data centre and cloud networks**: the same ideas, with VXLAN tunnels between the hypervisors;
  OpenStack Neutron programs the Open vSwitch instances of the hypervisors with OS-Ken.
- **Intent-based networking**: the administrator describes the desired result, the controller derives
  the configurations from it and checks that it is reached.
- **SD-WAN**: the principles of SDN (centralised control, per-application policies) applied to the
  links between the sites of a company.
""",
        "Dans ce TP": "In this lab",
        """

- Les switchs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd` (démarrés pour vous).
  Leur datapath est le module `openvswitch` du noyau de la machine hôte, partagé par tous les switchs
  (`ovs-dpctl show` montre celui du conteneur). Ne relancez pas Open vSwitch : si c'est nécessaire,
  `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- Les interfaces `ethN` d'un switch n'ont pas d'adresse IP : ce sont ses ports.
- Les postes d'administration (`adm4`, `ops5`) n'ont que des outils clients : `ovs-vsctl`, `ovs-ofctl`
  et `ovsdb-client` sur `adm4`, `curl` et `jq` sur `ops5` ; aucun démon d'Open vSwitch n'y tourne.
- Pour capturer OpenFlow : `tcpdump -n -i eth0 tcp port 6653`, ou décodé :
  `tshark -i eth0 -f "tcp port 6653" -O openflow_v4` (`-Y openflow_v4.type==10` pour ne garder que les
  PACKET_IN ; les types : 0 HELLO, 5 FEATURES_REQUEST, 6 FEATURES_REPLY, 10 PACKET_IN, 13 PACKET_OUT,
  14 FLOW_MOD).
- Un contrôleur lancé dans un terminal s'arrête avec ce terminal : lancez-le en arrière-plan
  (`setsid -f osken-manager ...`, ou `nohup ... &`).
- N'en laissez tourner qu'un par machine (`pgrep -a -x osken-manager`) : un second `osken-manager`
  démarre sans erreur et écoute aussi sur le port 6653. Un switch déjà connecté reste avec le premier ;
  un switch qui se connecte va à l'un ou à l'autre.
""": """

- The switches are containers running `ovsdb-server` and `ovs-vswitchd` (started for you). Their
  datapath is the `openvswitch` module of the kernel of the host machine, shared by all the switches
  (`ovs-dpctl show` shows the one of the container). Do not start Open vSwitch again by hand: if it is
  needed, `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- The `ethN` interfaces of a switch have no IP address: they are its ports.
- The administration hosts (`adm4`, `ops5`) only have client tools: `ovs-vsctl`, `ovs-ofctl` and
  `ovsdb-client` on `adm4`, `curl` and `jq` on `ops5`; no Open vSwitch daemon runs there.
- To capture OpenFlow: `tcpdump -n -i eth0 tcp port 6653`, or decoded:
  `tshark -i eth0 -f "tcp port 6653" -O openflow_v4` (`-Y openflow_v4.type==10` to keep only the
  PACKET_IN messages; the types: 0 HELLO, 5 FEATURES_REQUEST, 6 FEATURES_REPLY, 10 PACKET_IN,
  13 PACKET_OUT, 14 FLOW_MOD).
- A controller started in a terminal stops with that terminal: start it in the background
  (`setsid -f osken-manager ...`, or `nohup ... &`).
- Let only one run on a machine (`pgrep -a -x osken-manager`): a second `osken-manager` starts without
  an error and listens on port 6653 too. A switch that is already connected stays with the first one; a
  switch that connects goes to either of them.
""",
        "Partie 1 : solution (le pont de sw1 et ses VLAN)": "Part 1: solution (the bridge of sw1 and its VLANs)",
        "Partie 2 : solution (la table de flux de sw2)": "Part 2: solution (the flow table of sw2)",
        "Partie 3 : solution (contrôleur réactif sur ctl3, sw3 relié)": "Part 3: solution (reactive controller on ctl3, sw3 connected to it)",
        "Partie 5 : solution (les flux des deux locataires par l'API REST)": "Part 5: solution (the flows of the two tenants through the REST API)",
        "Bonus : solution (compteur de débit de guest5)": "Bonus: solution (meter of guest5)",
        "Solution de référence : toutes les parties et le bonus, formulaires remplis.": "Reference solution: every part and the bonus, forms filled.",
        "Organisation du TP": "Organisation of the lab",
        """
Lisez l'onglet **Informations** : il présente le SDN, OpenFlow, Open vSwitch et les contrôleurs. Le TP a
cinq parties indépendantes, chacune sur son propre site ; un bonus termine la cinquième. (Le TP SDN 2
traite des pipelines, des groupes, de l'écriture d'un contrôleur et de la sécurité du canal de contrôle.)

**Les sites et les machines** (tous les noms sont dans `/etc/hosts` ; les ports des switchs n'ont pas
d'adresse IP).

| partie | switch(s) | machines (adresse, adresse MAC) |
|--------|-----------|---------------------------------|
| 1 | `sw1` : Open vSwitch démarré, aucun pont | `h11` {h11} {m_h11} (sur `eth0` de `sw1`) ; `h12` {h12} {m_h12} (`eth1`) ; `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2` : pont `br0`, mode `secure`, sans contrôleur, table vide | `client2` {client2} {m_client2} (`eth0`) ; `web2` {web2} {m_web2} (`eth1`) ; `db2` {db2} {m_db2} (`eth2`) ; `admin2` {admin2} {m_admin2} (`eth3`) |
| 3 | `sw3` : pont `br0` en mode `standalone` ; réseau de contrôle `ctrl3` ({ctrl3}) : `sw3` {sw3}, contrôleur `ctl3` {ctl3} | `h31` {h31} (`eth1` de `sw3`) ; `h32` {h32} (`eth2`) |
| 4 | `sw4` : Open vSwitch démarré, aucun pont, pas de terminal ; réseau de gestion `mgmt4` ({mgmt4}) : `sw4` {sw4}, votre poste d'administration `adm4` {adm4} | `h41` {h41} (sur `eth1` de `sw4`) ; `h42` {h42} (`eth2`) ; `h43` {h43} (`eth3`) |
| 5 | `sw5a`, `sw5b` : ponts `br0` en mode `secure`, reliés au contrôleur `ctl5` ; pas de terminal | `red51` {red51} {m_red1} et `blue51` {blue51} {m_blue1} sur `sw5a` ; `red52` {red52} {m_red2} et `blue52` {blue52} {m_blue2} sur `sw5b` ; `sw5a` et `sw5b` reliés par `trunk5` |
| 5 | réseau de contrôle `ctrl5` ({ctrl5}) | `ctl5` {ctl5} (OS-Ken avec `ofctl_rest`, port {rest}, pas de terminal) ; `ops5` {ops5}, votre poste d'administration (`curl`, `jq`) |
| bonus | `sw5a` | `guest5` {guest5} et `srv5` {srv5} (serveur iperf3) |

Les machines d'une partie sont sur le même réseau IP : elles se joignent directement, à travers le
switch.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration et les tables des switchs, fait passer du trafic entre les machines
(ping, requêtes TCP, iperf3) et simule sur `sw2` les paquets que la partie 2 doit refuser
(`ovs-appctl ofproto/trace`).
""": """
Read the **Informations** tab: it presents SDN, OpenFlow, Open vSwitch and the controllers. The lab has
five independent parts, each on its own site; a bonus completes the fifth one. (The SDN 2 lab deals
with pipelines, groups, writing a controller and the security of the control channel.)

**The sites and the machines** (all the names are in `/etc/hosts`; the ports of the switches have no
IP address).

| part | switch(es) | machines (address, MAC address) |
|------|------------|---------------------------------|
| 1 | `sw1`: Open vSwitch started, no bridge | `h11` {h11} {m_h11} (on `eth0` of `sw1`); `h12` {h12} {m_h12} (`eth1`); `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2`: bridge `br0`, `secure` mode, no controller, empty table | `client2` {client2} {m_client2} (`eth0`); `web2` {web2} {m_web2} (`eth1`); `db2` {db2} {m_db2} (`eth2`); `admin2` {admin2} {m_admin2} (`eth3`) |
| 3 | `sw3`: bridge `br0` in `standalone` mode; control network `ctrl3` ({ctrl3}): `sw3` {sw3}, controller `ctl3` {ctl3} | `h31` {h31} (`eth1` of `sw3`); `h32` {h32} (`eth2`) |
| 4 | `sw4`: Open vSwitch started, no bridge, no terminal; management network `mgmt4` ({mgmt4}): `sw4` {sw4}, your administration host `adm4` {adm4} | `h41` {h41} (on `eth1` of `sw4`); `h42` {h42} (`eth2`); `h43` {h43} (`eth3`) |
| 5 | `sw5a`, `sw5b`: bridges `br0` in `secure` mode, connected to the controller `ctl5`; no terminal | `red51` {red51} {m_red1} and `blue51` {blue51} {m_blue1} on `sw5a`; `red52` {red52} {m_red2} and `blue52` {blue52} {m_blue2} on `sw5b`; `sw5a` and `sw5b` linked by `trunk5` |
| 5 | control network `ctrl5` ({ctrl5}) | `ctl5` {ctl5} (OS-Ken with `ofctl_rest`, port {rest}, no terminal); `ops5` {ops5}, your administration host (`curl`, `jq`) |
| bonus | `sw5a` | `guest5` {guest5} and `srv5` {srv5} (iperf3 server) |

The machines of a part are on the same IP network: they reach each other directly, through the
switch.

Your work and the behaviour of your machines are evaluated automatically (evaluation button): the
evaluation reads the configuration and the tables of the switches, sends traffic between the machines
(ping, TCP requests, iperf3) and simulates on `sw2` the packets that part 2 must refuse
(`ovs-appctl ofproto/trace`).
""",
        "Partie 1 — Un premier pont Open vSwitch": "Part 1 — A first Open vSwitch bridge",
        "Créer un pont, ses ports et ses VLAN": "Create a bridge, its ports and its VLANs",
        """
Sections @@ref:ovsarch@@ et @@ref:ovstools@@. Sur `sw1`, Open vSwitch tourne mais n'a aucun pont.

1. Regardez les démons qui tournent (`ps ax | grep ovs`) et la configuration vide (`ovs-vsctl show`).
2. Créez le pont `br0` et ajoutez-lui les trois interfaces `eth0`, `eth1`, `eth2` de `sw1`.
3. Mettez `h11` et `h12` dans le VLAN **{vlan_a}**, `h13` dans le VLAN **{vlan_b}** (ports d'accès).
   `h11` et `h12` doivent se joindre ; `h13` ne doit joindre ni l'un ni l'autre, bien qu'il soit dans
   le même réseau IP.
4. Regardez la table de flux du pont (`ovs-ofctl -O OpenFlow13 dump-flows br0`) et son identifiant
   (`ovs-ofctl -O OpenFlow13 show br0`).
""": """
Sections @@ref:ovsarch@@ and @@ref:ovstools@@. On `sw1`, Open vSwitch is running but has no bridge.

1. Look at the running daemons (`ps ax | grep ovs`) and at the empty configuration (`ovs-vsctl show`).
2. Create the bridge `br0` and add the three interfaces `eth0`, `eth1`, `eth2` of `sw1` to it.
3. Put `h11` and `h12` in VLAN **{vlan_a}**, `h13` in VLAN **{vlan_b}** (access ports).
   `h11` and `h12` must reach each other; `h13` must reach neither of them, although it is in the
   same IP network.
4. Look at the flow table of the bridge (`ovs-ofctl -O OpenFlow13 dump-flows br0`) and at its identifier
   (`ovs-ofctl -O OpenFlow13 show br0`).
""",
        """
**Indice 1.** Les commandes qui créent un pont, lui ajoutent un port et donnent son VLAN à un port
d'accès sont dans le tableau de la section @@ref:ovstools@@.
""": """
**Hint 1.** The commands that create a bridge, add a port to it and give an access port its VLAN are in
the table of section @@ref:ovstools@@.
""",
        """
**Indice 2.**

- Le VLAN est la colonne `tag` du port. Elle s'écrit dans la commande `add-port`, ou après coup avec
  `ovs-vsctl set port`.
- `cannot create a port named eth0 because a port named eth0 already exists` : ne l'ajoutez pas une
  seconde fois, changez sa colonne.
- Que `h13` ne joigne personne ne prouve pas que son port est réglé : c'est déjà le cas quand son `tag`
  manque et que les deux autres ont le leur. Vérifiez dans `ovs-vsctl show` que les **trois** ports ont
  une ligne `tag:`.
""": """
**Hint 2.**

- The VLAN is the `tag` column of the port. It is written in the `add-port` command, or afterwards with
  `ovs-vsctl set port`.
- `cannot create a port named eth0 because a port named eth0 already exists`: do not add it a second
  time, change its column.
- That `h13` reaches nobody does not prove that its port is set: this is already the case when its `tag`
  is missing and the two others have theirs. Check in `ovs-vsctl show` that all **three** ports have a
  `tag:` line.
""",
        """
**Indice 3.** Sur `sw1` :

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
ovs-vsctl show
```

Si un port est déjà dans le pont, `ovs-vsctl set port eth2 tag={vlan_b}` (de même pour les autres).
""": """
**Hint 3.** On `sw1`:

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 tag={vlan_a}
ovs-vsctl add-port br0 eth1 tag={vlan_a}
ovs-vsctl add-port br0 eth2 tag={vlan_b}
ovs-vsctl show
```

If a port is already in the bridge, `ovs-vsctl set port eth2 tag={vlan_b}` (the same for the others).
""",
        "un pont de sw1 a les trois ports eth0, eth1, eth2": "a bridge of sw1 has the three ports eth0, eth1, eth2",
        "les ports d'accès sont dans les bons VLAN": "the access ports are in the right VLANs",
        "h11 et h12 se joignent, h13 ne joint aucun des deux": "h11 and h12 reach each other, h13 reaches neither of them",
        "Les composants d'Open vSwitch": "The components of Open vSwitch",
        """
Section @@ref:ovsarch@@ et @@ref:failmode@@.

- l'identifiant de datapath (dpid) de votre pont `br0` : @@{dpid:.+}@@
- le programme qui garde la configuration (ponts, ports, VLAN) : @@{config:>ovs-vswitchd>>>vswitchd|ovsdb-server>>>ovsdb|le module openvswitch du noyau>>>kernel|ovs-ofctl>>>ofctl}@@
- le programme qui parle OpenFlow et tient les tables de flux : @@{switching:>ovsdb-server>>>ovsdb|ovs-vswitchd>>>vswitchd|le module openvswitch du noyau>>>kernel|ovs-vsctl>>>vsctl}@@
- l'action de la seule entrée de la table d'un pont neuf sans contrôleur : @@{action:>drop>>>drop|CONTROLLER>>>controller|NORMAL>>>normal|FLOOD>>>flood}@@
""": """
Sections @@ref:ovsarch@@ and @@ref:failmode@@.

- the datapath identifier (dpid) of your bridge `br0`: @@{dpid:.+}@@
- the program that keeps the configuration (bridges, ports, VLANs): @@{config:>ovs-vswitchd>>>vswitchd|ovsdb-server>>>ovsdb|the openvswitch kernel module>>>kernel|ovs-ofctl>>>ofctl}@@
- the program that speaks OpenFlow and holds the flow tables: @@{switching:>ovsdb-server>>>ovsdb|ovs-vswitchd>>>vswitchd|the openvswitch kernel module>>>kernel|ovs-vsctl>>>vsctl}@@
- the action of the only entry in the table of a new bridge without a controller: @@{action:>drop>>>drop|CONTROLLER>>>controller|NORMAL>>>normal|FLOOD>>>flood}@@
""",
        """
**Indice 1.** Le dpid est au début de `ovs-ofctl -O OpenFlow13 show br0`, sur `sw1`. Les deux programmes
sont dans le tableau des composants de la section @@ref:ovsarch@@. L'action se lit dans la table de
votre pont ; la section @@ref:failmode@@ l'explique.
""": """
**Hint 1.** The dpid is at the beginning of `ovs-ofctl -O OpenFlow13 show br0`, on `sw1`. The two
programs are in the table of the components of section @@ref:ovsarch@@. The action is read in the table
of your bridge; section @@ref:failmode@@ explains it.
""",
        """
**Indice 2.**

- Un pont supprimé puis recréé a un autre dpid : relevez-le quand votre pont est terminé.
- Pour les deux programmes, partez du rôle écrit dans le tableau des composants : l'un garde la base,
  l'autre s'en sert pour commuter.
- Pour l'action, votre pont doit être tel que vous l'avez créé : sans contrôleur et sans entrée ajoutée
  à la main.
""": """
**Hint 2.**

- A bridge deleted then created again has another dpid: note it once your bridge is finished.
- For the two programs, start from the role written in the table of the components: one keeps the
  database, the other uses it to switch.
- For the action, your bridge must be as you created it: without a controller and without an entry added
  by hand.
""",
        """
**Indice 3.** Sur `sw1` :

```
ovs-vsctl get bridge br0 datapath_id
ovs-ofctl -O OpenFlow13 dump-flows br0
ps ax | grep ovs
```

La première commande donne le dpid (sans les guillemets). La deuxième montre l'unique entrée : son
action suit `actions=`. Dans la troisième, le programme qui garde la configuration est lancé avec le
fichier de la base, `conf.db` ; l'autre démon s'y connecte par `db.sock`.
""": """
**Hint 3.** On `sw1`:

```
ovs-vsctl get bridge br0 datapath_id
ovs-ofctl -O OpenFlow13 dump-flows br0
ps ax | grep ovs
```

The first command gives the dpid (without the quotes). The second one shows the only entry: its action
follows `actions=`. In the third one, the program that keeps the configuration is started with the file
of the database, `conf.db`; the other daemon connects to it through `db.sock`.
""",
        "le dpid de br0": "the dpid of br0",
        "le démon de configuration": "the configuration daemon",
        "le démon OpenFlow": "the OpenFlow daemon",
        "l'action NORMAL": "the NORMAL action",
        "Partie 2 — Une liste d'accès en OpenFlow": "Part 2 — An access list in OpenFlow",
        "Écrire la table de flux de sw2": "Write the flow table of sw2",
        """
Sections @@ref:flowtable@@, @@ref:ovsflows@@ et @@ref:failmode@@. Le pont `br0` de `sw2` est en mode
`secure`, sans contrôleur et sans aucune entrée : rien ne passe. Écrivez vous-même sa table avec
`ovs-ofctl -O OpenFlow13` pour appliquer cette politique :

| de | vers | autorisé |
|----|------|----------|
| toutes les machines | toutes les machines | ARP |
| `client2` | `web2` | TCP {web} (le site web) |
| `web2` | `db2` | TCP {db} (la base de données) |
| `admin2` | toutes les machines | TCP {ssh} (SSH) et ping (demande d'écho) |

Tout le reste est jeté, y compris les réponses aux requêtes qui ne sont pas autorisées. Les serveurs
écoutent déjà (un serveur d'écho HTTP : `curl http://web2:{web}/` répond qui il est et qui vous êtes).

1. Trouvez le numéro OpenFlow de chaque port (`ovs-ofctl -O OpenFlow13 show br0`) : ce ne sont pas
   1, 2, 3, 4.
2. Écrivez les entrées (un fichier et `ovs-ofctl -O OpenFlow13 add-flows br0 fichier` est plus
   commode), sans oublier les réponses.
3. Vérifiez avec du vrai trafic et avec `ovs-appctl ofproto/trace`, et regardez les compteurs des
   entrées (`dump-flows`).
""": """
Sections @@ref:flowtable@@, @@ref:ovsflows@@ and @@ref:failmode@@. The bridge `br0` of `sw2` is in
`secure` mode, without a controller and without any entry: nothing gets through. Write its table
yourself with `ovs-ofctl -O OpenFlow13` to apply this policy:

| from | to | allowed |
|------|----|---------|
| all the machines | all the machines | ARP |
| `client2` | `web2` | TCP {web} (the web site) |
| `web2` | `db2` | TCP {db} (the database) |
| `admin2` | all the machines | TCP {ssh} (SSH) and ping (echo request) |

Everything else is dropped, including the replies to the requests that are not allowed. The servers are
already listening (an HTTP echo server: `curl http://web2:{web}/` answers who it is and who you are).

1. Find the OpenFlow number of each port (`ovs-ofctl -O OpenFlow13 show br0`): they are not
   1, 2, 3, 4.
2. Write the entries (a file and `ovs-ofctl -O OpenFlow13 add-flows br0 file` is more
   convenient), without forgetting the replies.
3. Check with real traffic and with `ovs-appctl ofproto/trace`, and look at the counters of the
   entries (`dump-flows`).
""",
        """
**Indice 1.** La syntaxe d'une entrée, des exemples et ce qu'exige un filtrage sans état sont dans la
section @@ref:ovsflows@@ ; `add-flows`, `replace-flows` et `ofproto/trace`, dans le tableau de la
section @@ref:ovstools@@.
""": """
**Hint 1.** The syntax of an entry, examples and what a stateless filter requires are in section
@@ref:ovsflows@@; `add-flows`, `replace-flows` and `ofproto/trace` are in the table of section
@@ref:ovstools@@.
""",
        """
**Indice 2.**

- `version negotiation failed` : ce pont n'accepte qu'OpenFlow 1.3, ajoutez `-O OpenFlow13` à **chaque**
  `ovs-ofctl`.
- `normalization changed ofp_match` : il manque le protocole (`tcp`, `icmp`) devant l'adresse ou le
  port. OVS les oublie, et l'entrée laisse tout passer.
- `curl` répond `Could not connect to server` au bout de trois secondes quand l'ARP ne passe pas, et
  `Connection timed out` quand la requête part sans que la réponse revienne. Dans l'entrée de la
  réponse, les adresses sont échangées et le port du service est le port **source**.
- `add-flows` ajoute à la table : une entrée trop large reste en place. Corrigez le fichier, puis
  chargez-le avec `replace-flows`.
""": """
**Hint 2.**

- `version negotiation failed`: this bridge only accepts OpenFlow 1.3, add `-O OpenFlow13` to **each**
  `ovs-ofctl`.
- `normalization changed ofp_match`: the protocol (`tcp`, `icmp`) is missing before the address or the
  port. OVS forgets them, and the entry lets everything through.
- `curl` answers `Could not connect to server` after three seconds when ARP does not get through, and
  `Connection timed out` when the request leaves but the reply does not come back. In the entry for the
  reply, the addresses are swapped and the port of the service is the **source** port.
- `add-flows` adds to the table: an entry that is too wide stays in place. Correct the file, then load
  it with `replace-flows`.
""",
        """
**Indice 3.** Sur `sw2`, dans `{file}` :

```
{flows}
```

puis chargez la table et vérifiez ce qui doit être refusé, ici le SSH de `web2` pour `client2` (la
dernière ligne doit finir par `drop`) :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-appctl ofproto/trace br0 'in_port=eth0,tcp,nw_src={client},nw_dst={web},tcp_dst=22'
```
""": """
**Hint 3.** On `sw2`, in `{file}`:

```
{flows}
```

then load the table and check what must be refused, here the SSH of `web2` for `client2` (the last line
must end with `drop`):

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-appctl ofproto/trace br0 'in_port=eth0,tcp,nw_src={client},nw_dst={web},tcp_dst=22'
```
""",
        "client2 atteint le site web de web2, pas son SSH": "client2 reaches the web site of web2, not its SSH",
        "web2 atteint la base de db2 ; client2 ne l'atteint pas": "web2 reaches the database of db2; client2 does not reach it",
        "admin2 atteint le SSH de tous et les pingue ; les autres non": "admin2 reaches the SSH of every machine and pings them; the others do not",
        "le reste est jeté, sw2 toujours en mode secure sans contrôleur": "the rest is dropped, sw2 still in secure mode without a controller",
        "Numéros de port et priorités": "Port numbers and priorities",
        """
Section @@ref:flowtable@@.

- le numéro OpenFlow du port de `sw2` relié à `db2` : @@{ofport:[0-9]+}@@
- la priorité d'une entrée écrite sans `priority=` : @@{priority:[0-9]+}@@
- deux entrées de même priorité correspondent à un paquet ; laquelle s'applique ? @@{tie:>la plus ancienne>>>oldest|la plus récente>>>newest|ce n'est pas défini : à éviter>>>undefined|les deux, l'une après l'autre>>>both}@@
""": """
Section @@ref:flowtable@@.

- the OpenFlow number of the port of `sw2` connected to `db2`: @@{ofport:[0-9]+}@@
- the priority of an entry written without `priority=`: @@{priority:[0-9]+}@@
- two entries of the same priority match a packet; which one applies? @@{tie:>the oldest one>>>oldest|the most recent one>>>newest|it is undefined: to be avoided>>>undefined|both, one after the other>>>both}@@
""",
        """
**Indice 1.** Le numéro se lit sur `sw2` avec `ovs-ofctl -O OpenFlow13 show br0`. La priorité par défaut
est dans le tableau de la section @@ref:ovsflows@@, à la ligne `priority=N` ; le cas de deux priorités
égales, dans le premier tableau de la section @@ref:flowtable@@.
""": """
**Hint 1.** The number is read on `sw2` with `ovs-ofctl -O OpenFlow13 show br0`. The default priority
is in the table of section @@ref:ovsflows@@, in the `priority=N` row; the case of two equal priorities,
in the first table of section @@ref:flowtable@@.
""",
        """
**Indice 2.**

- `show` classe les ports par interface, pas par machine : le tableau de la première question dit quelle
  interface de `sw2` mène à `db2`. Le numéro demandé est **devant** la parenthèse.
- `dump-flows` n'affiche aucune priorité pour une entrée écrite sans `priority=` : cela ne veut pas dire
  0.
- Pour deux priorités égales, cherchez ce que garantit OpenFlow, et non ce qu'un essai montrerait.
""": """
**Hint 2.**

- `show` lists the ports by interface, not by machine: the table of the first question says which
  interface of `sw2` leads to `db2`. The number asked for is **before** the parenthesis.
- `dump-flows` displays no priority for an entry written without `priority=`: this does not mean 0.
- For two equal priorities, look for what OpenFlow guarantees, and not for what a test would show.
""",
        """
**Indice 3.** Sur `sw2`, prenez le nombre qui précède `(eth2)`, l'interface de `db2` :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

Les deux autres réponses sont écrites dans le cours, entre parenthèses : à la ligne `priority=N` du
tableau de la section @@ref:ovsflows@@, et à la ligne *priority* du premier tableau de la section
@@ref:flowtable@@.
""": """
**Hint 3.** On `sw2`, take the number before `(eth2)`, the interface of `db2`:

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

The two other answers are written in the course, in parentheses: in the `priority=N` row of the table of
section @@ref:ovsflows@@, and in the *priority* row of the first table of section @@ref:flowtable@@.
""",
        "le numéro OpenFlow du port de db2": "the OpenFlow number of the port of db2",
        "la priorité par défaut": "the default priority",
        "deux entrées de même priorité": "two entries of the same priority",
        "Partie 3 — Un contrôleur réactif": "Part 3 — A reactive controller",
        "Confier sw3 au contrôleur ctl3": "Hand sw3 over to the controller ctl3",
        """
Sections @@ref:messages@@, @@ref:failmode@@ et @@ref:learning@@. Le pont `br0` de `sw3` se comporte pour
l'instant en switch classique (mode `standalone`, sans contrôleur). Vous allez le confier au contrôleur
OS-Ken de `ctl3`, joint par le réseau de contrôle hors bande `ctrl3`.

1. Sur `ctl3`, lancez en arrière-plan le contrôleur avec l'application `os_ken.app.simple_switch_13`,
   son journal dans `/var/log/osken-manager.log`.
2. Sur `ctl3`, lancez une capture d'OpenFlow sur `eth0` (section @@ref:lab@@).
3. Sur `sw3` : OpenFlow 1.3 seulement, mode `secure`, contrôleur `tcp:{ctl3}:{port}`. Vérifiez avec
   `ovs-vsctl show` (`is_connected: true`).
4. Pinguez `h32` depuis `h31` ; suivez la capture, le journal du contrôleur et la table de `sw3`
   (`dump-flows`) : qui installe quelle entrée, et quand ?
5. Arrêtez le contrôleur un instant : un nouveau flux passe-t-il encore ? (Relancez-le ensuite.)
""": """
Sections @@ref:messages@@, @@ref:failmode@@ and @@ref:learning@@. For now the bridge `br0` of `sw3`
behaves as a classic switch (`standalone` mode, no controller). You are going to hand it over to the
OS-Ken controller of `ctl3`, reached through the out-of-band control network `ctrl3`.

1. On `ctl3`, start the controller in the background with the application `os_ken.app.simple_switch_13`,
   its log in `/var/log/osken-manager.log`.
2. On `ctl3`, start a capture of OpenFlow on `eth0` (section @@ref:lab@@).
3. On `sw3`: OpenFlow 1.3 only, `secure` mode, controller `tcp:{ctl3}:{port}`. Check with
   `ovs-vsctl show` (`is_connected: true`).
4. Ping `h32` from `h31`; follow the capture, the log of the controller and the table of `sw3`
   (`dump-flows`): who installs which entry, and when?
5. Stop the controller for a moment: does a new flow still get through? (Start it again afterwards.)
""",
        """
**Indice 1.** La commande qui lance le contrôleur est dans la section @@ref:panorama@@, celles de la
capture et de l'arrière-plan dans la section @@ref:lab@@. Les réglages du pont (`protocols`,
`fail-mode`, contrôleur) sont dans le tableau de la section @@ref:ovstools@@.
""": """
**Hint 1.** The command that starts the controller is in section @@ref:panorama@@, those for the
capture and the background in section @@ref:lab@@. The settings of the bridge (`protocols`, `fail-mode`,
controller) are in the table of section @@ref:ovstools@@.
""",
        """
**Indice 2.**

- `ovs-vsctl show` sans ligne `is_connected: true` : personne n'écoute à l'autre bout. Sur `ctl3`,
  `ss -ltn` doit montrer le port 6653 ; sinon, lisez `/var/log/osken-manager.log`.
- `ModuleNotFoundError: No module named …` : le nom de l'application est mal écrit.
- Tant que le contrôleur n'est pas joint, `sw3` en mode `secure` a une table vide et le ping échoue. Une
  première entrée arrive dès la connexion, les autres au premier ping.
- Lancez la capture dans un second terminal **avant** de relier `sw3`, sinon vous manquez le début de la
  conversation. Après l'essai du point 5, relancez le contrôleur.
""": """
**Hint 2.**

- `ovs-vsctl show` without an `is_connected: true` line: nobody listens at the other end. On `ctl3`,
  `ss -ltn` must show port 6653; if not, read `/var/log/osken-manager.log`.
- `ModuleNotFoundError: No module named …`: the name of the application is misspelt.
- As long as the controller is not reached, `sw3` in `secure` mode has an empty table and the ping
  fails. A first entry arrives at the connection, the others at the first ping.
- Start the capture in a second terminal **before** connecting `sw3`, otherwise you miss the beginning
  of the conversation. After the test of item 5, start the controller again.
""",
        """
**Indice 3.** Sur `ctl3` :

```
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
ss -ltn
```

Quand le port {port} est ouvert, sur `sw3` :

```
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
ovs-vsctl show
```

puis `ping h32` depuis `h31`, et sur `sw3` `ovs-ofctl -O OpenFlow13 dump-flows br0`.
""": """
**Hint 3.** On `ctl3`:

```
setsid -f osken-manager --log-file /var/log/osken-manager.log os_ken.app.simple_switch_13
ss -ltn
```

When port {port} is open, on `sw3`:

```
ovs-vsctl set bridge br0 protocols=OpenFlow13 fail-mode=secure
ovs-vsctl set-controller br0 tcp:{ctl3}:{port}
ovs-vsctl show
```

then `ping h32` from `h31`, and on `sw3` `ovs-ofctl -O OpenFlow13 dump-flows br0`.
""",
        "sw3 est connecté au contrôleur de ctl3": "sw3 is connected to the controller of ctl3",
        "sw3 est en mode secure": "sw3 is in secure mode",
        "l'entrée table-miss envoie au contrôleur": "the table-miss entry sends to the controller",
        "le contrôleur a installé des entrées apprises": "the controller has installed learned entries",
        "h31 et h32 se joignent à travers le contrôleur": "h31 and h32 reach each other through the controller",
        "Ce que montre la capture": "What the capture shows",
        """
Sections @@ref:messages@@ et @@ref:failmode@@.

- le message par lequel `sw3` envoie au contrôleur un paquet qu'aucune entrée n'a pris : @@{{miss:>{messages}}}@@
- le message par lequel le contrôleur installe une entrée : @@{{install:>{messages}}}@@
- le message par lequel le contrôleur fait émettre un paquet : @@{{send:>{messages}}}@@
- le dpid que `sw3` annonce dans son FEATURES_REPLY (16 chiffres hexadécimaux) : @@{{dpid:.+}}@@
- contrôleur arrêté, `sw3` en mode `secure` : @@{{loss:>sw3 redevient un switch classique>>>standalone|les entrées déjà installées restent, aucun nouveau flux n'est appris>>>known|toutes les entrées sont effacées aussitôt>>>flush|sw3 diffuse tout sur tous ses ports>>>flood}}@@
""": """
Sections @@ref:messages@@ and @@ref:failmode@@.

- the message by which `sw3` sends the controller a packet that no entry matched: @@{{miss:>{messages}}}@@
- the message by which the controller installs an entry: @@{{install:>{messages}}}@@
- the message by which the controller has a packet sent out: @@{{send:>{messages}}}@@
- the dpid that `sw3` announces in its FEATURES_REPLY (16 hexadecimal digits): @@{{dpid:.+}}@@
- controller stopped, `sw3` in `secure` mode: @@{{loss:>sw3 becomes a classic switch again>>>standalone|the entries already installed stay, no new flow is learned>>>known|all the entries are erased at once>>>flush|sw3 floods everything on all its ports>>>flood}}@@
""",
        """
**Indice 1.** Les messages, avec leur sens et leur rôle, sont dans le tableau de la section
@@ref:messages@@ ; les numéros de leurs types dans une capture, dans la section @@ref:lab@@. Le dpid est
dans la capture et dans le journal du contrôleur. La dernière réponse est dans le tableau de la section
@@ref:failmode@@.
""": """
**Hint 1.** The messages, with their direction and their role, are in the table of section
@@ref:messages@@; the numbers of their types in a capture, in section @@ref:lab@@. The dpid is in the
capture and in the log of the controller. The last answer is in the table of section @@ref:failmode@@.
""",
        """
**Indice 2.**

- La colonne du sens fait le tri : le premier message va du switch au contrôleur, les deux suivants du
  contrôleur au switch.
- Entre ces deux-là, demandez-vous ce qui reste dans la table de `sw3` après le message, et ce qui part
  tout de suite vers une machine.
- Le FEATURES_REPLY ne passe qu'à la connexion : si la capture est partie trop tard, relancez
  `osken-manager` pendant qu'elle tourne. Le dpid s'écrit sans son `0x`.
- Pour la dernière, refaites le point 5 de la question précédente : contrôleur arrêté, regardez
  `dump-flows` et un ping déjà fait, puis videz la table (`del-flows`) et recommencez.
""": """
**Hint 2.**

- The direction column sorts them out: the first message goes from the switch to the controller, the
  next two from the controller to the switch.
- Between those two, ask yourself what stays in the table of `sw3` after the message, and what leaves at
  once towards a machine.
- The FEATURES_REPLY only goes through at the connection: if the capture started too late, start
  `osken-manager` again while it runs. The dpid is written without its `0x`.
- For the last one, do item 5 of the previous question again: with the controller stopped, look at
  `dump-flows` and at a ping already made, then empty the table (`del-flows`) and try again.
""",
        """
**Indice 3.** Reprenez la conversation depuis le début. Sur `ctl3`, dans un second terminal :

```
tshark -l -i eth0 -f "tcp port 6653" -O openflow_v4 | grep -e "Type: OFPT" -e datapath_id
```

Dans le premier, arrêtez le contrôleur (`pkill -f osken-manager`) ; sur `sw3`, videz la table
(`ovs-ofctl -O OpenFlow13 del-flows br0`) ; relancez le contrôleur comme dans la question précédente.

La ligne `datapath_id` apparaît quand `sw3` s'est reconnecté, et donne le dpid. Faites alors un seul
`ping -c 1 h32` depuis `h31`. Chaque nouvelle ligne `Type:` nomme un message : comparez l'ordre des
lignes aux étapes 2, 3 et 4 de la section @@ref:learning@@.
""": """
**Hint 3.** Take the conversation from the beginning again. On `ctl3`, in a second terminal:

```
tshark -l -i eth0 -f "tcp port 6653" -O openflow_v4 | grep -e "Type: OFPT" -e datapath_id
```

In the first one, stop the controller (`pkill -f osken-manager`); on `sw3`, empty the table
(`ovs-ofctl -O OpenFlow13 del-flows br0`); start the controller again as in the previous question.

The `datapath_id` line appears when `sw3` has connected again, and gives the dpid. Then make a single
`ping -c 1 h32` from `h31`. Each new `Type:` line names a message: compare the order of the lines with
steps 2, 3 and 4 of section @@ref:learning@@.
""",
        "PACKET_IN": "PACKET_IN",
        "FLOW_MOD": "FLOW_MOD",
        "PACKET_OUT": "PACKET_OUT",
        "le mode secure sans contrôleur": "secure mode without a controller",
        "le dpid de sw3": "the dpid of sw3",
        "Partie 5 — L'API nord : deux locataires": "Part 5 — The northbound API: two tenants",
        "Isoler deux locataires par l'API REST": "Isolate two tenants through the REST API",
        """
Section @@ref:rest@@. `sw5a` et `sw5b` sont en mode `secure`, connectés au contrôleur `ctl5` qui n'y a
installé aucune entrée : rien ne passe. Vous n'avez de terminal ni sur les switchs ni sur le
contrôleur : tout se fait depuis `ops5`, par l'API REST de `ofctl_rest` (`http://ctl5:{rest}/stats/...`).

Deux locataires partagent le même réseau IP ({lan5}) : **rouge** (`red51` sur `sw5a`, `red52` sur `sw5b`)
et **bleu** (`blue51` sur `sw5a`, `blue52` sur `sw5b`). `red51` et `red52` doivent se joindre, `blue51` et
`blue52` aussi ; un rouge et un bleu ne doivent jamais se joindre (pas même l'ARP), ni sur le même
switch ni à travers le lien `trunk5` (`eth1` des deux switchs).

1. Listez les switchs connectés (`curl -s http://ctl5:{rest}/stats/switches`), puis les ports de chacun
   (`/stats/portdesc/<dpid>`, avec `jq`) : quel numéro OpenFlow pour quelle interface ?
2. Choisissez une méthode : par adresses MAC sources (les adresses sont données dans la
   première question), ou en étiquetant le trafic de chaque locataire sur le trunk (un VLAN par
   locataire).
3. Poussez les entrées (`POST /stats/flowentry/add`), vérifiez-les (`/stats/flow/<dpid>`, `/stats/errors/<dpid>`)
   et testez.
""": """
Section @@ref:rest@@. `sw5a` and `sw5b` are in `secure` mode, connected to the controller `ctl5`, which
has installed no entry on them: nothing gets through. You have no terminal on the switches or on the
controller: everything is done from `ops5`, through the REST API of `ofctl_rest` (`http://ctl5:{rest}/stats/...`).

Two tenants share the same IP network ({lan5}): **red** (`red51` on `sw5a`, `red52` on `sw5b`) and
**blue** (`blue51` on `sw5a`, `blue52` on `sw5b`). `red51` and `red52` must reach each other, `blue51` and
`blue52` too; a red machine and a blue one must never reach each other (not even through ARP), neither
on the same switch nor across the `trunk5` link (`eth1` of both switches).

1. List the connected switches (`curl -s http://ctl5:{rest}/stats/switches`), then the ports of each one
   (`/stats/portdesc/<dpid>`, with `jq`): which OpenFlow number for which interface?
2. Choose a method: by source MAC addresses (the addresses are given in the first question), or by
   tagging the traffic of each tenant on the trunk (one VLAN per tenant).
3. Push the entries (`POST /stats/flowentry/add`), check them (`/stats/flow/<dpid>`, `/stats/errors/<dpid>`)
   and test.
""",
        """
**Indice 1.** Les URL, un exemple complet d'entrée en JSON et les noms des champs et des actions sont
dans la section @@ref:rest@@. Les adresses MAC et les interfaces de chaque machine sont dans la première
question.
""": """
**Hint 1.** The URLs, a complete example of an entry in JSON and the names of the fields and actions
are in section @@ref:rest@@. The MAC addresses and the interfaces of each machine are in the first
question.
""",
        """
**Indice 2.**

- Il faut quatre entrées par switch : chaque machine vers le trunk, et le trunk vers chaque machine. Ce
  qui arrive du trunk se distingue par l'adresse MAC source (ou par un VLAN que vous avez ajouté).
- N'écrivez aucune condition sur les adresses IP : elle laisserait l'ARP de côté, et le ping échouerait.
- `curl` n'affiche rien quand le contrôleur accepte le document, même si le switch refuse ensuite
  l'entrée : relisez `/stats/flow/<dpid>`, puis `/stats/errors/<dpid>`.
- `no connected switch with datapath id …` : ce dpid n'est pas un de ceux de `/stats/switches`.
  `the body is not a JSON document` : entourez le document d'apostrophes et comptez les accolades.
- Pour repartir d'une table vide : `curl -X DELETE http://ctl5:{rest}/stats/flowentry/clear/<dpid>`.
""": """
**Hint 2.**

- Four entries per switch are needed: each machine towards the trunk, and the trunk towards each
  machine. What comes from the trunk is told apart by the source MAC address (or by a VLAN that you
  added).
- Write no condition on the IP addresses: it would leave ARP out, and the ping would fail.
- `curl` displays nothing when the controller accepts the document, even if the switch then refuses the
  entry: read `/stats/flow/<dpid>` again, then `/stats/errors/<dpid>`.
- `no connected switch with datapath id …`: this dpid is not one of those of `/stats/switches`.
  `the body is not a JSON document`: put the document between single quotes and count the braces.
- To start again from an empty table: `curl -X DELETE http://ctl5:{rest}/stats/flowentry/clear/<dpid>`.
""",
        """
**Indice 3.** Depuis `ops5`, dans un seul terminal : une fonction qui envoie un document, puis les quatre
entrées de `sw5a` (dpid {dpid}).

```
add() {{ curl -s -X POST -d "$1" http://ctl5:{rest}/stats/flowentry/add; }}
add '{{"dpid": {dpid}, "priority": 100, "match": {from_red},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {from_blue},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_red52}"}},
      "actions": [{to_red}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_blue52}"}},
      "actions": [{to_blue}]}}'
```

Celles de `sw5b` ont la même forme. Remplacez `<dpid>` par l'autre nombre de `/stats/switches`, et
`<blue52>` par le `port_no` de son interface `eth3` dans `/stats/portdesc/<dpid>` :

```
add '{{"dpid": <dpid>, "priority": 100, "match": {from_red_b},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": <blue52>}},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_red51}"}},
      "actions": [{to_red_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_blue51}"}},
      "actions": [{{"type": "OUTPUT", "port": <blue52>}}]}}'
```
""": """
**Hint 3.** From `ops5`, in a single terminal: a function that sends a document, then the four entries
of `sw5a` (dpid {dpid}).

```
add() {{ curl -s -X POST -d "$1" http://ctl5:{rest}/stats/flowentry/add; }}
add '{{"dpid": {dpid}, "priority": 100, "match": {from_red},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {from_blue},
      "actions": [{to_trunk}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_red52}"}},
      "actions": [{to_red}]}}'
add '{{"dpid": {dpid}, "priority": 100, "match": {{"in_port": {trunk}, "eth_src": "{m_blue52}"}},
      "actions": [{to_blue}]}}'
```

Those of `sw5b` have the same form. Replace `<dpid>` with the other number of `/stats/switches`, and
`<blue52>` with the `port_no` of its interface `eth3` in `/stats/portdesc/<dpid>`:

```
add '{{"dpid": <dpid>, "priority": 100, "match": {from_red_b},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": <blue52>}},
      "actions": [{to_trunk_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_red51}"}},
      "actions": [{to_red_b}]}}'
add '{{"dpid": <dpid>, "priority": 100, "match": {{"in_port": {trunk_b}, "eth_src": "{m_blue51}"}},
      "actions": [{{"type": "OUTPUT", "port": <blue52>}}]}}'
```
""",
        "red51 joint red52, pas les bleus": "red51 reaches red52, not the blue machines",
        "blue51 joint blue52 ; blue52 ne joint pas les rouges": "blue51 reaches blue52; blue52 does not reach the red machines",
        "des entrées sur les deux switchs, un locataire au moins isolé": "entries on both switches, at least one tenant isolated",
        "Ce que dit l'API": "What the API says",
        """
Section @@ref:rest@@.

- le dpid de `sw5b`, tel que l'API l'écrit (en décimal) : @@{dpid:[0-9]+}@@
- le numéro OpenFlow du port de `sw5b` relié à `blue52` : @@{ofport:[0-9]+}@@
""": """
Section @@ref:rest@@.

- the dpid of `sw5b`, as the API writes it (in decimal): @@{dpid:[0-9]+}@@
- the OpenFlow number of the port of `sw5b` connected to `blue52`: @@{ofport:[0-9]+}@@
""",
        """
**Indice 1.** Les requêtes `/stats/switches` et `/stats/portdesc/<dpid>` sont dans le tableau de la
section @@ref:rest@@, avec le champ qui porte le numéro OpenFlow. Le schéma du projet nomme l'interface
de `sw5b` qui mène à `blue52`.
""": """
**Hint 1.** The requests `/stats/switches` and `/stats/portdesc/<dpid>` are in the table of section
@@ref:rest@@, with the field that holds the OpenFlow number. The diagram of the project names the
interface of `sw5b` that leads to `blue52`.
""",
        """
**Indice 2.**

- `/stats/switches` donne deux nombres sans dire à quel switch est chacun. Leurs ports les distinguent :
  sans compter `br0`, `sw5a` en a cinq (`eth1` à `eth5`), `sw5b` trois.
- Le numéro d'une interface n'est pas son numéro OpenFlow : prenez le `port_no`, pas le chiffre de son
  nom.
- Le `port_no` est propre à un switch : `eth3` n'a pas le même sur `sw5a` et sur `sw5b`.
""": """
**Hint 2.**

- `/stats/switches` gives two numbers without saying which switch each one belongs to. Their ports tell
  them apart: leaving `br0` aside, `sw5a` has five of them (`eth1` to `eth5`), `sw5b` three.
- The number of an interface is not its OpenFlow number: take the `port_no`, not the digit of its name.
- The `port_no` belongs to one switch: `eth3` does not have the same one on `sw5a` and on `sw5b`.
""",
        """
**Indice 3.** Depuis `ops5`, les ports des deux switchs, un par ligne :

```
for dpid in $(curl -s http://ctl5:{rest}/stats/switches | jq '.[]'); do
    echo "dpid $dpid"
    curl -s http://ctl5:{rest}/stats/portdesc/$dpid | jq -r '.[][] | "\\(.name) \\(.port_no)"'
done
```

`sw5b` est celui qui n'a pas d'interface `eth4`. Le premier nombre demandé est son `dpid`, le second
celui qui suit son interface `eth3`.
""": """
**Hint 3.** From `ops5`, the ports of both switches, one per line:

```
for dpid in $(curl -s http://ctl5:{rest}/stats/switches | jq '.[]'); do
    echo "dpid $dpid"
    curl -s http://ctl5:{rest}/stats/portdesc/$dpid | jq -r '.[][] | "\\(.name) \\(.port_no)"'
done
```

`sw5b` is the one without an `eth4` interface. The first number asked for is its `dpid`, the second one
the number after its `eth3` interface.
""",
        "le dpid de sw5b en décimal": "the dpid of sw5b in decimal",
        "le numéro OpenFlow du port de blue52": "the OpenFlow number of the port of blue52",
        "Bonus — Limiter un invité": "Bonus — Limiting a guest",
        "Un compteur de débit pour guest5": "A meter for guest5",
        """
Sections @@ref:meters@@ et @@ref:rest@@. Sur `sw5a`, `guest5` (port `eth4`) et `srv5` (port `eth5`) ne
se joignent pas encore. Par l'API REST :

1. créez sur `sw5a` le compteur de débit numéro {meter} qui jette ce qui dépasse **{rate} kbit/s** ;
2. installez les entrées qui relient `guest5` et `srv5`, en faisant passer par ce compteur ce
   qu'envoie `guest5` ;
3. mesurez : `iperf3 -c srv5 -u -b {sent}k` depuis `guest5`.
""": """
Sections @@ref:meters@@ and @@ref:rest@@. On `sw5a`, `guest5` (port `eth4`) and `srv5` (port `eth5`)
cannot reach each other yet. Through the REST API:

1. create on `sw5a` meter number {meter}, which drops what exceeds **{rate} kbit/s**;
2. install the entries that connect `guest5` and `srv5`, sending what `guest5` sends through this
   meter;
3. measure: `iperf3 -c srv5 -u -b {sent}k` from `guest5`.
""",
        """
**Indice 1.** La section @@ref:meters@@ dit ce qu'est un compteur et comment une entrée y envoie son
trafic. Les documents JSON (`meterentry`, l'action `METER`) sont dans la section @@ref:rest@@.
""": """
**Hint 1.** Section @@ref:meters@@ says what a meter is and how an entry sends its traffic to it. The
JSON documents (`meterentry`, the `METER` action) are in section @@ref:rest@@.
""",
        """
**Indice 2.**

- Créez le compteur **avant** l'entrée qui l'utilise. Sinon le switch refuse l'entrée, et seul
  `/stats/errors/<dpid>` le dit : `OFPMMFC_INVALID_METER`.
- `METER` se place avant `OUTPUT` dans la liste des actions.
- Les réponses de `srv5` ont besoin de leur propre entrée, sans compteur.
- `iperf3` reçoit un peu plus que la limite sur un essai court : le compteur laisse d'abord passer une
  seconde de trafic d'avance.
""": """
**Hint 2.**

- Create the meter **before** the entry that uses it. Otherwise the switch refuses the entry, and only
  `/stats/errors/<dpid>` says so: `OFPMMFC_INVALID_METER`.
- `METER` comes before `OUTPUT` in the list of the actions.
- The replies of `srv5` need their own entry, without a meter.
- `iperf3` receives a little more than the limit in a short test: the meter first lets one second of
  traffic through in advance.
""",
        """
**Indice 3.** Depuis `ops5` :

```
curl -s -X POST -d '{{"dpid": {dpid}, "meter_id": {meter}, "flags": "KBPS",
     "bands": [{band}]}}' http://ctl5:{rest}/stats/meterentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_guest},
     "actions": [{to_meter}, {to_srv}]}}' \\
     http://ctl5:{rest}/stats/flowentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_srv},
     "actions": [{to_guest}]}}' http://ctl5:{rest}/stats/flowentry/add
```

Vérifiez avec `/stats/meterconfig/{dpid}` et `/stats/flow/{dpid}`, puis mesurez.
""": """
**Hint 3.** From `ops5`:

```
curl -s -X POST -d '{{"dpid": {dpid}, "meter_id": {meter}, "flags": "KBPS",
     "bands": [{band}]}}' http://ctl5:{rest}/stats/meterentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_guest},
     "actions": [{to_meter}, {to_srv}]}}' \\
     http://ctl5:{rest}/stats/flowentry/add
curl -s -X POST -d '{{"dpid": {dpid}, "priority": 100, "match": {from_srv},
     "actions": [{to_guest}]}}' http://ctl5:{rest}/stats/flowentry/add
```

Check with `/stats/meterconfig/{dpid}` and `/stats/flow/{dpid}`, then measure.
""",
        "un compteur de débit qui jette au-delà du débit demandé": "a meter that drops above the requested rate",
        "ce qu'envoie guest5 passe par ce compteur": "what guest5 sends goes through this meter",
        "le débit reçu par srv5 est limité au débit demandé": "the rate received by srv5 is limited to the requested rate",
        'Partie 4 : solution (sw4 configuré depuis adm4 par OVSDB et OpenFlow)':
            'Part 4: solution (sw4 configured from adm4 through OVSDB and OpenFlow)',
        'La gestion à distance : OVSDB et OpenFlow passif':
            'Remote management: OVSDB and passive OpenFlow',
        """

`ovs-vsctl` et `ovs-ofctl` parlent d'ordinaire aux démons **locaux**, par des sockets Unix
(`/var/run/openvswitch/db.sock`, `/var/run/openvswitch/br0.mgmt`). Les deux protocoles passent aussi
par le réseau : c'est ainsi qu'un contrôleur ou un outil d'automatisation gère des switchs sur lesquels
personne n'ouvre de terminal (le **plan de gestion**, à côté du plan de contrôle d'OpenFlow).

**OVSDB** (*Open vSwitch Database Management Protocol*, RFC 7047) est le protocole de `ovsdb-server` :
des messages **JSON-RPC** (`list_dbs`, `get_schema`, `transact`, `monitor`...) sur TCP, port **6640**.
La base `Open_vSwitch` a une table par sorte d'objet, reliées par des références :

| table | une ligne par | colonnes utiles |
|-------|---------------|-----------------|
| `Open_vSwitch` | switch (une seule ligne) | `bridges`, `manager_options`, `external_ids` (dont `system-id`, l'identifiant du switch pour les outils de gestion), `ovs_version` |
| `Bridge` | pont | `name`, `ports`, `controller`, `fail_mode`, `protocols`, `datapath_id` |
| `Port` | port | `name`, `interfaces`, `tag`, `trunks` |
| `Interface` | interface | `name`, `type`, `ofport`, `ofport_request`, `link_state` |
| `Controller` | contrôleur d'un pont | `target`, `is_connected`, `role` |
| `Manager` | connexion OVSDB configurée | `target`, `is_connected` |

| sur le switch | effet |
|---------------|-------|
| `ovs-vsctl set-manager ptcp:6640:192.0.2.1` | `ovsdb-server` **écoute** sur 192.0.2.1, port 6640 (`p` : passif) |
| `ovs-vsctl set-manager tcp:192.0.2.9:6640` | `ovsdb-server` **se connecte** à un gestionnaire (actif) |
| `ovs-vsctl set-controller br0 ptcp:6634` | le pont **écoute** des connexions OpenFlow sur le port 6634 (un contrôleur passif) |

| sur le poste de gestion | effet |
|-------------------------|-------|
| `ovsdb-client list-dbs tcp:192.0.2.1:6640` | les bases du serveur |
| `ovsdb-client dump tcp:192.0.2.1:6640 Open_vSwitch Bridge` | le contenu d'une table |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 show` | n'importe quelle commande `ovs-vsctl`, sur la base distante |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 get Open_vSwitch . external_ids` | une colonne de la ligne unique (`.`) |
| `ovs-ofctl -O OpenFlow13 dump-flows tcp:192.0.2.1:6634` | n'importe quelle commande `ovs-ofctl`, sur le pont qui écoute ce port |

`ovs-vsctl` fait plusieurs changements en **une seule transaction**, séparés par `--` :

```
ovs-vsctl --db=tcp:192.0.2.1:6640 add-br br0 -- set bridge br0 fail-mode=secure \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request=7
```

`ofport_request` demande un numéro OpenFlow pour l'interface (sans lui, OVS choisit). Un contrôleur
passif ne compte pas comme contrôleur principal : un pont `secure` qui n'a que lui n'applique que les
entrées qu'on y installe.

Ces connexions en TCP simple ne sont **ni chiffrées ni authentifiées** : quiconque joint le port
reconfigure le switch. On les réserve à un réseau de gestion isolé, ou on passe à `pssl:` / `ssl:`
avec des certificats (TP SDN 2).
""":
            """

`ovs-vsctl` and `ovs-ofctl` usually talk to the **local** daemons, through Unix sockets
(`/var/run/openvswitch/db.sock`, `/var/run/openvswitch/br0.mgmt`). Both protocols also travel over
the network: this is how a controller or an automation tool manages switches on which nobody opens a
terminal (the **management plane**, beside the control plane of OpenFlow).

**OVSDB** (*Open vSwitch Database Management Protocol*, RFC 7047) is the protocol of `ovsdb-server`:
**JSON-RPC** messages (`list_dbs`, `get_schema`, `transact`, `monitor`...) over TCP, port **6640**.
The database `Open_vSwitch` has one table per kind of object, linked by references:

| table | one row per | useful columns |
|-------|-------------|----------------|
| `Open_vSwitch` | switch (a single row) | `bridges`, `manager_options`, `external_ids` (among them `system-id`, the identifier of the switch for the management tools), `ovs_version` |
| `Bridge` | bridge | `name`, `ports`, `controller`, `fail_mode`, `protocols`, `datapath_id` |
| `Port` | port | `name`, `interfaces`, `tag`, `trunks` |
| `Interface` | interface | `name`, `type`, `ofport`, `ofport_request`, `link_state` |
| `Controller` | controller of a bridge | `target`, `is_connected`, `role` |
| `Manager` | configured OVSDB connection | `target`, `is_connected` |

| on the switch | effect |
|---------------|--------|
| `ovs-vsctl set-manager ptcp:6640:192.0.2.1` | `ovsdb-server` **listens** on 192.0.2.1, port 6640 (`p`: passive) |
| `ovs-vsctl set-manager tcp:192.0.2.9:6640` | `ovsdb-server` **connects** to a manager (active) |
| `ovs-vsctl set-controller br0 ptcp:6634` | the bridge **listens** for OpenFlow connections on port 6634 (a passive controller) |

| on the management host | effect |
|------------------------|--------|
| `ovsdb-client list-dbs tcp:192.0.2.1:6640` | the databases of the server |
| `ovsdb-client dump tcp:192.0.2.1:6640 Open_vSwitch Bridge` | the content of a table |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 show` | any `ovs-vsctl` command, on the remote database |
| `ovs-vsctl --db=tcp:192.0.2.1:6640 get Open_vSwitch . external_ids` | a column of the single row (`.`) |
| `ovs-ofctl -O OpenFlow13 dump-flows tcp:192.0.2.1:6634` | any `ovs-ofctl` command, on the bridge listening on that port |

`ovs-vsctl` makes several changes in **a single transaction**, separated by `--`:

```
ovs-vsctl --db=tcp:192.0.2.1:6640 add-br br0 -- set bridge br0 fail-mode=secure \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request=7
```

`ofport_request` asks for an OpenFlow number for the interface (without it, OVS chooses). A passive
controller does not count as a primary controller: a `secure` bridge that only has one applies only
the entries installed in it.

These plain TCP connections are **neither encrypted nor authenticated**: whoever reaches the port
reconfigures the switch. They are kept for an isolated management network, or replaced by `pssl:` /
`ssl:` with certificates (SDN 2 lab).
""",
        'Configurer sw4 depuis adm4':
            'Configuring sw4 from adm4',
        """
Section @@ref:remote@@. `sw4` n'a pas de terminal : son `ovsdb-server` écoute sur le réseau de gestion
`mgmt4` (adresse {sw4}, port {ovsdb}), et c'est depuis `adm4` que vous le configurez. Open vSwitch
tourne sur `sw4` mais n'a aucun pont.

1. Depuis `adm4`, explorez la base de `sw4` : `ovsdb-client list-dbs tcp:{sw4}:{ovsdb}`, puis
   `ovs-vsctl --db=tcp:{sw4}:{ovsdb} show` et le contenu de la table `Open_vSwitch`.
2. Créez sur `sw4`, en une seule transaction `ovs-vsctl` :
   - le pont `br0`, en OpenFlow 1.3 et en mode `secure` ;
   - ses ports `eth1` (vers `h41`), `eth2` (vers `h42`) et `eth3` (vers `h43`), avec les numéros
     OpenFlow **{p41}**, **{p42}** et **{p43}** ;
   - un contrôleur **passif** : le pont écoute les connexions OpenFlow sur le port **{listen}**.
3. Toujours depuis `adm4`, installez avec `ovs-ofctl -O OpenFlow13 ... tcp:{sw4}:{listen}` les entrées
   qui laissent `h41` et `h42` se joindre ; `h43` ne doit joindre personne, et personne ne doit le
   joindre.
4. Relisez la table et ses compteurs (`dump-flows`), à distance aussi.
""":
            """
Section @@ref:remote@@. `sw4` has no terminal: its `ovsdb-server` listens on the management network
`mgmt4` (address {sw4}, port {ovsdb}), and you configure it from `adm4`. Open vSwitch runs on `sw4`
but has no bridge.

1. From `adm4`, explore the database of `sw4`: `ovsdb-client list-dbs tcp:{sw4}:{ovsdb}`, then
   `ovs-vsctl --db=tcp:{sw4}:{ovsdb} show` and the content of the table `Open_vSwitch`.
2. Create on `sw4`, in a single `ovs-vsctl` transaction:
   - the bridge `br0`, in OpenFlow 1.3 and in `secure` mode;
   - its ports `eth1` (towards `h41`), `eth2` (towards `h42`) and `eth3` (towards `h43`), with the
     OpenFlow numbers **{p41}**, **{p42}** and **{p43}**;
   - a **passive** controller: the bridge listens for OpenFlow connections on port **{listen}**.
3. Still from `adm4`, install with `ovs-ofctl -O OpenFlow13 ... tcp:{sw4}:{listen}` the entries that
   let `h41` and `h42` reach each other; `h43` must reach nobody, and nobody must reach it.
4. Read the table and its counters again (`dump-flows`), remotely too.
""",
        """
**Indice 1.** Les commandes à distance (`--db=…`, `tcp:…`), un exemple de transaction, `ofport_request`
et le contrôleur passif (`ptcp:`) sont dans la section @@ref:remote@@ ; la syntaxe des entrées, dans la
section @@ref:ovsflows@@.
""": """
**Hint 1.** The remote commands (`--db=…`, `tcp:…`), an example of a transaction, `ofport_request` and
the passive controller (`ptcp:`) are in section @@ref:remote@@; the syntax of the entries, in section
@@ref:ovsflows@@.
""",
        """
**Indice 2.**

- `unix:/var/run/openvswitch/db.sock: database connection failed` : il manque `--db=` ; sans lui, la
  commande cherche un Open vSwitch sur `adm4`, où il n'y en a pas.
- `Connection refused` avec `ovs-ofctl` : le pont n'écoute pas encore, il lui faut son contrôleur
  `ptcp:`. `version negotiation failed` : il manque `-O OpenFlow13`.
- Une seule entrée ne suffit pas à un ping : la réponse de `h42` en demande une autre, dans l'autre
  sens. Une entrée qui ne compare que `in_port` prend aussi l'ARP.
- Pour isoler `h43`, n'écrivez rien pour lui : en mode `secure`, ce qu'aucune entrée ne prend est jeté.
""": """
**Hint 2.**

- `unix:/var/run/openvswitch/db.sock: database connection failed`: `--db=` is missing; without it, the
  command looks for an Open vSwitch on `adm4`, where there is none.
- `Connection refused` with `ovs-ofctl`: the bridge does not listen yet, it needs its `ptcp:`
  controller. `version negotiation failed`: `-O OpenFlow13` is missing.
- A single entry is not enough for a ping: the reply of `h42` needs another one, in the other direction.
  An entry that only compares `in_port` also matches ARP.
- To isolate `h43`, write nothing for it: in `secure` mode, what no entry matches is dropped.
""",
        """
**Indice 3.** Sur `adm4`, le pont en une transaction :

```
ovs-vsctl --db={db} add-br br0 \\
          -- set bridge br0 protocols=OpenFlow13 fail-mode=secure -- set-controller br0 ptcp:{listen} \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request={p41} \\
          -- add-port br0 eth2 -- set interface eth2 ofport_request={p42} \\
          -- add-port br0 eth3 -- set interface eth3 ofport_request={p43}
```

puis les deux entrées, et la relecture de la table :

```
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p41},actions=output:{p42}"
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p42},actions=output:{p41}"
ovs-ofctl -O OpenFlow13 dump-flows {of}
```
""": """
**Hint 3.** On `adm4`, the bridge in one transaction:

```
ovs-vsctl --db={db} add-br br0 \\
          -- set bridge br0 protocols=OpenFlow13 fail-mode=secure -- set-controller br0 ptcp:{listen} \\
          -- add-port br0 eth1 -- set interface eth1 ofport_request={p41} \\
          -- add-port br0 eth2 -- set interface eth2 ofport_request={p42} \\
          -- add-port br0 eth3 -- set interface eth3 ofport_request={p43}
```

then the two entries, and the table read again:

```
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p41},actions=output:{p42}"
ovs-ofctl -O OpenFlow13 add-flow {of} "priority=100,in_port={p42},actions=output:{p41}"
ovs-ofctl -O OpenFlow13 dump-flows {of}
```
""",
        """
**Solution** (sur `adm4`).

```
{bridge}
cat > {file} <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 replace-flows {of} {file}
ovs-ofctl -O OpenFlow13 dump-flows {of}
```

Les deux entrées relient les ports de `h41` et `h42` ; le port de `h43` n'apparaît dans aucune, et un
pont `secure` jette ce qu'aucune entrée ne prend (l'entrée `priority=0,actions=drop` le dit seulement
plus clairement).
""":
            """
**Solution** (on `adm4`).

```
{bridge}
cat > {file} <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 replace-flows {of} {file}
ovs-ofctl -O OpenFlow13 dump-flows {of}
```

The two entries join the ports of `h41` and `h42`; the port of `h43` appears in none, and a `secure`
bridge drops what no entry takes (the entry `priority=0,actions=drop` only says it more clearly).
""",
        'un pont de sw4 a les ports eth1, eth2, eth3 avec les numéros demandés':
            'a bridge of sw4 has the ports eth1, eth2, eth3 with the requested numbers',
        'ce pont est en mode secure et écoute OpenFlow sur le port demandé':
            'this bridge is in secure mode and listens for OpenFlow on the requested port',
        'des entrées y ont été installées par OpenFlow':
            'entries were installed in it through OpenFlow',
        'h41 et h42 se joignent à travers sw4':
            'h41 and h42 reach each other through sw4',
        'h43 ne joint ni h41 ni h42':
            'h43 reaches neither h41 nor h42',
        'Ce que dit la base de sw4':
            'What the database of sw4 says',
        """
Section @@ref:remote@@.

- le port TCP sur lequel `ovsdb-server` attend les connexions OVSDB : @@{port:[0-9]+}@@
- le format des messages du protocole OVSDB : @@{protocol:>OpenFlow>>>openflow|XML (NETCONF)>>>netconf|JSON-RPC>>>jsonrpc|SNMP>>>snmp}@@
- le `system-id` de `sw4` (colonne `external_ids` de la table `Open_vSwitch`) : @@{system_id:.+}@@
""":
            """
Section @@ref:remote@@.

- the TCP port on which `ovsdb-server` waits for OVSDB connections: @@{port:[0-9]+}@@
- the format of the messages of the OVSDB protocol: @@{protocol:>OpenFlow>>>openflow|XML (NETCONF)>>>netconf|JSON-RPC>>>jsonrpc|SNMP>>>snmp}@@
- the `system-id` of `sw4` (column `external_ids` of the table `Open_vSwitch`): @@{system_id:.+}@@
""",
        """
**Indice 1.** Le port et le format des messages sont dans le paragraphe sur OVSDB de la section
@@ref:remote@@ ; la commande qui lit une colonne de la table `Open_vSwitch`, dans le tableau des
commandes du poste de gestion.
""": """
**Hint 1.** The port and the format of the messages are in the paragraph on OVSDB of section
@@ref:remote@@; the command that reads a column of the `Open_vSwitch` table, in the table of the
commands of the management machine.
""",
        """
**Indice 2.**

- `sw4` écoute sur deux ports : celui de la base, que `ovs-vsctl --db=` utilise, et celui du contrôleur
  passif, que vous avez donné vous-même au pont. La question porte sur le premier ; la ligne `Manager`
  de `ovs-vsctl show` le montre.
- Le format est celui du protocole de la base, pas celui des entrées de flux.
- `external_ids` est un dictionnaire de plusieurs clés : prenez la valeur de `system-id`, sans les
  guillemets.
""": """
**Hint 2.**

- `sw4` listens on two ports: that of the database, which `ovs-vsctl --db=` uses, and that of the
  passive controller, which you gave to the bridge yourself. The question is about the first one; the
  `Manager` line of `ovs-vsctl show` shows it.
- The format is that of the protocol of the database, not that of the flow entries.
- `external_ids` is a dictionary with several keys: take the value of `system-id`, without the quotes.
""",
        """
**Indice 3.** Sur `adm4`, avec l'adresse de `sw4` et le port donnés dans la question précédente :

```
ovs-vsctl --db=tcp:<adresse>:<port> show
ovs-vsctl --db=tcp:<adresse>:<port> get Open_vSwitch . external_ids:system-id
```

La première affiche la ligne `Manager "ptcp:…"` (le port est le nombre qui suit `ptcp:`), la seconde
l'identifiant à recopier. Le format des messages est nommé juste après la RFC du protocole, dans la
section @@ref:remote@@.
""": """
**Hint 3.** On `adm4`, with the address of `sw4` and the port given in the previous question:

```
ovs-vsctl --db=tcp:<address>:<port> show
ovs-vsctl --db=tcp:<address>:<port> get Open_vSwitch . external_ids:system-id
```

The first one displays the `Manager "ptcp:…"` line (the port is the number after `ptcp:`), the second
one the identifier to copy. The format of the messages is named just after the RFC of the protocol, in
section @@ref:remote@@.
""",
        '**Réponses.** {port} ; JSON-RPC ; `{system_id}` (`ovs-vsctl --db={db} get Open_vSwitch . external_ids:system-id`).':
            '**Answers.** {port}; JSON-RPC; `{system_id}` (`ovs-vsctl --db={db} get Open_vSwitch . external_ids:system-id`).',
        "le port d'OVSDB":
            'the OVSDB port',
        'JSON-RPC':
            'JSON-RPC',
        'le system-id de sw4':
            'the system-id of sw4',
        'Partie 4 — Gérer un switch à distance':
            'Part 4 — Managing a switch remotely',
    },
}
