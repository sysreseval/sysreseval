"""Open vSwitch lab: the virtual switch of the hypervisors, without controller.

Five independent sites, one subject per part:

1. ``sw1a`` / ``sw1b``: access VLANs, an 802.1Q trunk limited to two VLANs, and internal ports of
   ``sw1a`` that route between the VLANs;
2. ``hv2`` → ``tor2`` (configured by the lab, no terminal): a bond of two links with LACP;
3. ``hv3a`` / ``hv3b`` behind the router ``core3``: two tenants in one subnet, red over VXLAN, blue
   over Geneve, local VLANs mapped to a VNI, the MTU of the underlay;
4. ``fw4``: a stateful firewall written in OpenFlow with the connection tracking of the kernel
   (``ct()``, ``ct_state``) in a two-table pipeline;
5. ``sw5``: a port mirror towards an IDS and the ingress policing of a guest; bonus: HTB queues and
   ``set_queue``.

Grading: ``ovs-vsctl list`` (OVSDB), ``ovs-appctl`` (``bond/show``, ``lacp/show``,
``ofproto/trace``, ``dpctl/dump-conntrack``), ``ovs-ofctl dump-flows`` on the switches, real
traffic between the hosts (ping, the HTTP echo server of ``lib/server_echo.py``, iperf3) and a
capture on the IDS.  The state ``final`` applies the reference solution (``solve_<part>`` one
part); every question ends with its solution, shown to the instructor only.

Image: ``sysreseval/netdev13`` (Open vSwitch 3.5) for the switches and hypervisors; base13 for the
hosts and the router.
"""

import random
from dataclasses import dataclass, field
from ipaddress import IPv4Network

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_mac_address
from net_config import get_ip_addresses, set_net_config_entry
from ping import eval_ping
from sdn import (
    OVS_TABLES_FULL,
    capture_read_cmd,
    capture_start_cmd,
    count_icmp_echo,
    get_bond_show,
    get_conntrack,
    get_flows,
    get_lacp_show,
    get_ovs_state,
    get_trace,
    ovs_bond_cmd,
    ovs_bridge_cmd,
    ovs_internal_port_cmd,
    ovs_mirror_cmd,
    ovs_policing_cmd,
    ovs_qos_cmd,
    ovs_start_cmd,
    ovs_tunnel_cmd,
    trace_flow,
)
from server_echo_helpers import get_http_echo, install_echo_server
from tc import parse_iperf3
from vxlan import df_ping_cmd

default_language = "fr"
tr = make_tr(default_language)

title = tr("Open vSwitch : VLAN, agrégation, tunnels, pare-feu avec état et QoS",
           en="Open vSwitch: VLANs, bonding, tunnels, stateful firewall and QoS")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

#: netdev13 weighs 6 by default (FRR daemons running): no FRR runs here
OVS = {"image": sre_docker_image("netdev13"), "weight": 1}
BRIDGE = "br0"
BRIDGE3 = "br-int"
MAC_PREFIX = "02:4f:56"
# part 1
P1_HOSTS = ("user1a", "srv1a", "user1b", "srv1b")
TRUNK1 = "eth0"
GW_USERS, GW_SERVERS = "gw-users", "gw-servers"
# part 2
P2_HOSTS = ("vm2", "nas2")
BOND = "bond0"
BOND_MEMBERS = ("eth0", "eth1")
# part 3
P3_HOSTS = ("red3a", "blue3a", "red3b", "blue3b")
VXLAN_PORT, GENEVE_PORT = "vxlan-red", "geneve-blue"
UNDERLAY_MTU = 1600
CORE_MTU = 9000
# part 4
P4_HOSTS = ("client4", "web4")
SW4_PORTS = {"client4": "eth0", "web4": "eth1"}
WEB_PORT = 80
CLIENT_PORT = 8080
FW_FILE = "/root/fw.flows"
# part 5
P5_HOSTS = ("h5a", "h5b", "ids5", "guest5", "srv5")
SW5_PORTS = {"h5a": "eth0", "h5b": "eth1", "ids5": "eth2", "guest5": "eth3", "srv5": "eth4"}
MIRROR = "span"
IPERF_GUEST_PORT, IPERF_QUEUE_PORT = 5201, 5202
QOS_MAX_RATE = 30_000_000  # bit/s, the HTB root of srv5's port
QUEUE_ID = 1
IPERF_SECONDS = 3
# iperf3 sends three times the limit: without it the server receives everything; with it, about the limit
IPERF_FACTOR = 3
RATE_LOW, RATE_HIGH = 0.5, 1.5
DF_SIZE = 1472  # an IPv4 packet of 1500 bytes
SPAN_CAPTURE = "span"
MIN_MIRRORED = 4  # of the 8 ICMP packets of the ping h5b -> h5a
MIRROR_PINGS = 4
SYN_ACK = 0x012

HOSTS = P1_HOSTS + P2_HOSTS + P3_HOSTS + P4_HOSTS + P5_HOSTS
SWITCHES = ("sw1a", "sw1b", "hv2", "tor2", "hv3a", "hv3b", "fw4", "sw5")
CHOICE_SCOPE = params.EXO_EVAL_SCOPE  # a dropdown answer counts for the instructor only


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


def _not_round(low: int, high: int, step: int = 100):
    return [v for v in range(low, high) if v % step]


@dataclass(slots=True)
class Data(Data0):
    # part 1: the two VLANs
    vlan_users: int = 0
    vlan_servers: int = 0
    # part 2: the LACP system ID of tor2
    lacp_sysid: str = ""
    # part 3: the VNIs and the local VLANs of each hypervisor
    vni_red: int = 0
    vni_blue: int = 0
    tag_red_a: int = 0
    tag_blue_a: int = 0
    tag_red_b: int = 0
    tag_blue_b: int = 0
    # parts 4 and 5: the OpenFlow port numbers (interface -> ofport)
    ofports4: dict = field(default_factory=dict)
    ofports5: dict = field(default_factory=dict)
    # part 5 and bonus: the policing rate of guest5 and the rate of queue 1 (kbit/s)
    police_rate: int = 0
    queue_rate: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        # VLAN IDs outside the course examples (10, 20, 30) and the round hundreds
        (data.vlan_users, data.vlan_servers, data.tag_red_a, data.tag_blue_a, data.tag_red_b,
         data.tag_blue_b) = random.sample(_not_round(101, 900), 6)
        data.lacp_sysid = str(random_mac_address(prefix="02:1a", n=1)[0]).replace("-", ":").lower()
        # VNIs outside the course examples (5000, 5001) and the round hundreds
        data.vni_red, data.vni_blue = random.sample(_not_round(1001, 99999), 2)
        data.ofports4 = dict(zip(SW4_PORTS.values(), random.sample(range(5, 49), len(SW4_PORTS))))
        data.ofports5 = dict(zip(SW5_PORTS.values(), random.sample(range(5, 49), len(SW5_PORTS))))
        # rates far below what a VDE link carries (~50 Mbit/s), never the course examples (1000, 5000)
        data.police_rate = random.choice([r for r in range(2000, 9501, 500) if r != 5000])
        data.queue_rate = random.choice([r for r in range(2000, 8001, 500) if r not in (5000, data.police_rate)])
        # addresses
        (data.nets.users1, data.nets.servers1, data.nets.lan2, data.nets.under3a, data.nets.under3b,
         data.nets.tenant3, data.nets.lan4, data.nets.lan5) = random_ipv4networks(
            masks=[24] * 8, from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])
        data.ips.user1a, data.ips.user1b, data.ips.gw_users = random_ipv4s(data.nets.users1, 3)
        data.ips.srv1a, data.ips.srv1b, data.ips.gw_servers = random_ipv4s(data.nets.servers1, 3)
        data.ips.vm2, data.ips.nas2 = random_ipv4s(data.nets.lan2, 2)
        data.ips.hv3a, data.ips.core3_a = random_ipv4s(data.nets.under3a, 2)
        data.ips.hv3b, data.ips.core3_b = random_ipv4s(data.nets.under3b, 2)
        data.ips.red3a, data.ips.blue3a, data.ips.red3b, data.ips.blue3b = random_ipv4s(data.nets.tenant3, 4)
        data.ips.client4, data.ips.web4 = random_ipv4s(data.nets.lan4, 2)
        data.ips.h5a, data.ips.h5b, data.ips.ids5, data.ips.guest5, data.ips.srv5 = random_ipv4s(data.nets.lan5, 5)
        for host, mac in zip(HOSTS, random_mac_address(prefix=MAC_PREFIX, n=len(HOSTS))):
            setattr(data.macs, host, mac)
        return data

    # -- derived values ------------------------------------------------------------------------

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def mac(self, name: str) -> str:
        return str(getattr(self.macs, name)).replace("-", ":").lower()

    def ofport4(self, host: str) -> int:
        return self.ofports4[SW4_PORTS[host]]

    def ofport5(self, host: str) -> int:
        return self.ofports5[SW5_PORTS[host]]

    def tags3(self, hv: str) -> dict:
        """The local VLAN of each tenant on the hypervisor *hv*."""
        if hv == "hv3a":
            return {"red": self.tag_red_a, "blue": self.tag_blue_a}
        return {"red": self.tag_red_b, "blue": self.tag_blue_b}


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

_LINKS = {
    # network: {machine: interface}
    "trunk1": {"sw1a": 0, "sw1b": 0},
    "sw1a_user1a": {"sw1a": 1, "user1a": 0},
    "sw1a_srv1a": {"sw1a": 2, "srv1a": 0},
    "sw1b_user1b": {"sw1b": 1, "user1b": 0},
    "sw1b_srv1b": {"sw1b": 2, "srv1b": 0},
    "uplink2a": {"hv2": 0, "tor2": 0},
    "uplink2b": {"hv2": 1, "tor2": 1},
    "hv2_vm2": {"hv2": 2, "vm2": 0},
    "tor2_nas2": {"tor2": 2, "nas2": 0},
    "under3a": {"hv3a": 0, "core3": 0},
    "under3b": {"hv3b": 0, "core3": 1},
    "hv3a_red3a": {"hv3a": 1, "red3a": 0},
    "hv3a_blue3a": {"hv3a": 2, "blue3a": 0},
    "hv3b_red3b": {"hv3b": 1, "red3b": 0},
    "hv3b_blue3b": {"hv3b": 2, "blue3b": 0},
    "fw4_client4": {"fw4": 0, "client4": 0},
    "fw4_web4": {"fw4": 1, "web4": 0},
    "sw5_h5a": {"sw5": 0, "h5a": 0},
    "sw5_h5b": {"sw5": 1, "h5b": 0},
    "sw5_ids5": {"sw5": 2, "ids5": 0},
    "sw5_guest5": {"sw5": 3, "guest5": 0},
    "sw5_srv5": {"sw5": 4, "srv5": 0},
}

_TENANT_COLORS = {"red3a": "lightcoral", "red3b": "lightcoral", "blue3a": "lightskyblue", "blue3b": "lightskyblue"}


class NetScheme(NetScheme0):
    _machine_specs = {
        **{sw: {**OVS, "color": "lightblue"} for sw in SWITCHES},
        "tor2": {**OVS, "color": "lightblue", "allow_connection": False},
        "core3": {"color": "orange"},
        **{h: {"color": _TENANT_COLORS.get(h, "lightgreen")} for h in HOSTS},
        "ids5": {"color": "khaki"},
    }
    _network_specs = {net: {"mode": "cable", "color": "orange" if net.startswith("under") else "lightgrey"}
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
        default = IPv4Network("0.0.0.0/0")
        self.net_config = {}
        for host in P1_HOSTS:
            gw = d.ips.gw_users if host.startswith("user") else d.ips.gw_servers
            self.net_config[host] = [([getattr(d.ips, host)], [(default, gw)])]
        for host in P2_HOSTS + P3_HOSTS + P4_HOSTS + P5_HOSTS:
            self.net_config[host] = [([getattr(d.ips, host)], [])]
        self.net_config["hv3a"] = [([d.ips.hv3a], [(d.nets.under3b, d.ips.core3_a)])]
        self.net_config["hv3b"] = [([d.ips.hv3b], [(d.nets.under3a, d.ips.core3_b)])]
        self.net_config["core3"] = [([d.ips.core3_a], []), ([d.ips.core3_b], [])]

        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Un switch dans chaque hyperviseur"), tag="why")
            + tr("""

Les machines virtuelles d'un hyperviseur (KVM, Xen) et les conteneurs d'un hôte ont besoin d'un réseau :
leurs interfaces virtuelles (`tap`, `veth`) doivent être reliées entre elles et au réseau physique.
Le pont Linux (`bridge`) fait un switch simple ; **Open vSwitch** (OVS) est un switch logiciel complet :

- des **VLAN** 802.1Q, des **agrégats** de liens avec LACP, des **tunnels** (VXLAN, Geneve, GRE) qui
  relient les hyperviseurs à travers un réseau IP ;
- une table de flux **OpenFlow** programmable, du filtrage **avec état** (suivi de connexions du noyau),
  des **miroirs** de ports, de la **qualité de service** ;
- une base de configuration (**OVSDB**) que l'on modifie par des transactions, en local ou à distance.

On le trouve dans les hyperviseurs (libvirt, Proxmox, XenServer), dans OpenStack (Neutron), dans
Kubernetes (OVN-Kubernetes, Antrea) et dans les cartes réseau programmables (*SmartNIC*). Un contrôleur
peut le piloter (SDN), mais il fonctionne très bien seul, en switch classique enrichi : c'est le cas de
ce TP.
""")
            + info_subtitle(tr("L'architecture d'Open vSwitch"), tag="arch")
            + info_subtitle(tr("Les composants"), level=2, tag="components")
            + tr("""

| composant | rôle |
|-----------|------|
| `ovsdb-server` | la base de configuration (`/etc/openvswitch/conf.db`) ; protocole OVSDB (RFC 7047) |
| `ovs-vswitchd` | le démon qui fait le switch : il lit la base, tient les tables de flux, apprend les adresses MAC, négocie LACP, parle OpenFlow |
| le **datapath** | le module `openvswitch` du noyau : le chemin rapide. Il garde un cache des décisions (*megaflows*) et remonte à `ovs-vswitchd` le premier paquet de chaque nouvelle combinaison (*upcall*) |

Un **pont** (*bridge*) est un switch indépendant. Il a toujours un port interne qui porte son nom
(le port `LOCAL` d'OpenFlow). Tous les ponts d'une machine partagent un seul datapath du noyau,
`ovs-system`.
""")
            + info_subtitle(tr("La base OVSDB"), level=2, tag="ovsdb")
            + tr("""

La configuration est faite de **tables** liées entre elles :

```
Open_vSwitch ── Bridge ──┬── Port ── Interface
                         ├── Mirror
                         └── Controller
                Port ── QoS ── Queue
```

- un **port** est ce que voit la logique du switch (VLAN, agrégat, QoS) ; une **interface** est un
  périphérique réseau (type, options, numéro OpenFlow `ofport`). Un port ordinaire a une interface, un
  **agrégat** (*bond*) est un port à plusieurs interfaces ;
- `ovs-vsctl` modifie la base par **transactions** : plusieurs commandes séparées par `--` s'appliquent
  ensemble ou pas du tout ; `--id=@nom` nomme une ligne créée dans la transaction pour la référencer plus
  loin.

| commande | effet |
|----------|-------|
| `ovs-vsctl show` | vue d'ensemble |
| `ovs-vsctl list port eth1` | toutes les colonnes d'une ligne (ici, de la table Port) |
| `ovs-vsctl find interface type=vxlan` | les lignes qui vérifient une condition |
| `ovs-vsctl set port eth1 tag=10` | écrire une colonne ; `other_config:clé=valeur` pour une colonne de type dictionnaire |
| `ovs-vsctl clear port eth1 trunks` / `remove port eth1 trunks 20` | vider une colonne, retirer une valeur |
| `ovs-vsctl get interface eth1 ofport` | lire une colonne |
""")
            + info_subtitle(tr("Les types de ports"), level=2, tag="porttypes")
            + tr("""

| type d'interface | usage |
|------------------|-------|
| (vide) `system` | une interface existante de la machine (`eth1`, un `tap` de machine virtuelle) |
| `internal` | une interface créée par OVS dans la pile réseau de la machine : elle peut porter une adresse IP |
| `patch` | un lien entre deux ponts de la même machine (`options:peer=...`) |
| `vxlan`, `geneve`, `gre` | un tunnel vers une autre machine (`options:remote_ip=...`) |
""")
            + info_subtitle(tr("Les VLAN"), tag="vlan")
            + tr("""

Les colonnes `tag`, `trunks` et `vlan_mode` d'un port :

| configuration | comportement |
|---------------|--------------|
| `tag=10` | port d'**accès** du VLAN 10 : trames non étiquetées, rangées dans le VLAN 10 |
| ni `tag` ni `trunks` | **trunk de tous les VLAN** (trames étiquetées ; les trames non étiquetées sont dans le VLAN 0) |
| `trunks=10,20` | trunk limité à ces VLAN : les autres sont jetés à l'entrée et jamais émis |
| `tag=10 trunks=20,30 vlan_mode=native-untagged` | trunk des VLAN 20 et 30, le VLAN 10 circule **sans étiquette** (VLAN natif) |
| `vlan_mode=native-tagged` | idem, mais le VLAN natif est émis étiqueté |

`vlan_mode` vaut `access`, `trunk`, `native-tagged` ou `native-untagged`. Sans `vlan_mode`, un port qui
a un `tag` est un port d'accès, et son `trunks` est ignoré (avec un avertissement dans le journal
d'`ovs-vswitchd`).

```
ovs-vsctl add-port br0 eth1 tag=10                          # accès
ovs-vsctl add-port br0 eth0 trunks=10,20                    # trunk limité
ovs-vsctl set port eth0 trunks=10,20,30                     # modifier
```

**Router entre les VLAN.** Un port `internal` étiqueté donne à la machine une interface dans ce VLAN ;
avec une adresse IP sur chacune et le routage activé, la machine route entre les VLAN (un *router on a
stick* intégré au switch) :

```
ovs-vsctl add-port br0 vlan10 tag=10 -- set interface vlan10 type=internal
ip addr add 192.0.2.1/24 dev vlan10 ; ip link set vlan10 up
```

(Un **faux pont** fait la même chose : `ovs-vsctl add-br br0-10 br0 10` crée un « pont » `br0-10` qui
n'est qu'un port interne du VLAN 10 de `br0`.)

`ovs-appctl fdb/show br0` affiche la table MAC apprise, avec le VLAN de chaque adresse.
""")
            + info_subtitle(tr("Agrégation de liens"), tag="bond")
            + tr("""

Un **agrégat** (*bond*) réunit plusieurs liens vers le même équipement en un seul port logique : plus de
débit, et la survie à la perte d'un lien. Sans agrégat, deux liens parallèles entre deux switchs font
une **boucle**.

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-slb
```

| `bond_mode` | répartition | exige LACP |
|-------------|-------------|------------|
| `active-backup` | un seul membre actif, les autres en secours | non |
| `balance-slb` | par adresse MAC source et VLAN (le switch d'en face n'a rien à configurer) | non |
| `balance-tcp` | par flux (adresses et ports L3 / L4) | **oui** |

**LACP** (802.1AX, ex-802.3ad) : les deux extrémités échangent des LACPDU (adresse
`01:80:c2:00:00:02`) pour vérifier qu'elles parlent bien du même agrégat et pour détecter un membre
défaillant.

- `lacp=active` (envoie des LACPDU), `passive` (répond seulement), `off` ;
- `other_config:lacp-time=fast` : un LACPDU par seconde (une panne vue en 3 s) au lieu de 30 s (90 s) ;
- `other_config:lacp-system-id`, `lacp-system-priority` : l'identité annoncée (par défaut l'adresse MAC
  du pont) ;
- sans partenaire LACP, un agrégat `lacp=active` est **désactivé** (sauf `other_config:lacp-fallback-ab=true`) :
  aucun trafic plutôt qu'une boucle.

| commande | contenu |
|----------|---------|
| `ovs-appctl bond/show [bond0]` | mode, état LACP (`negotiated`), membres actifs, répartition des flux |
| `ovs-appctl lacp/show [bond0]` | identités et états LACP de l'acteur (soi) et du partenaire, pour chaque membre |

Chaque **membre** d'un agrégat reste une interface avec son propre numéro OpenFlow.
""")
            + info_subtitle(tr("Tunnels et réseaux overlay"), tag="tunnels")
            + info_subtitle(tr("VXLAN, Geneve, GRE"), level=2, tag="encaps")
            + tr("""

Un **réseau overlay** transporte des trames Ethernet entre des machines à travers un réseau IP (le réseau
**sous-jacent**, *underlay*) : deux machines virtuelles de deux hyperviseurs distants sont dans le même
réseau L2, sans VLAN à étendre dans le data centre.

| encapsulation | transport | identifiant | surcoût sur IPv4 |
|---------------|-----------|-------------|------------------|
| **VXLAN** (RFC 7348) | UDP, port **4789** | VNI, 24 bits | 50 octets (Ethernet 14 + IP 20 + UDP 8 + VXLAN 8) |
| **Geneve** (RFC 8926) | UDP, port **6081** | VNI, 24 bits, et des options extensibles | 50 octets + options |
| **GRE** (RFC 2784) | IP, protocole 47 | clé de 32 bits (option) | 42 octets avec clé (Ethernet 14 + IP 20 + GRE 8) |

Dans OVS, un tunnel est un port :

```
ovs-vsctl add-port br-int vx0 -- set interface vx0 type=vxlan \\
          options:remote_ip=198.51.100.2 options:key=5000
```

- `options:remote_ip` : l'autre extrémité (le **VTEP** distant) ; `options:local_ip` : l'adresse
  source (sinon, celle que donne la table de routage) ;
- `options:key` : le VNI (ou la clé GRE) ; `key=flow` : le VNI est choisi par les entrées de flux
  (`set_field:5000->tun_id`) ;
- les paquets encapsulés sont **routés par la machine** (sa table de routage, ses interfaces) : l'interface
  vers le réseau sous-jacent n'est pas dans le pont ;
- le datapath du noyau utilise une interface par type de tunnel, créée par OVS : `vxlan_sys_4789`,
  `genev_sys_6081`, `gre_sys` (visibles avec `ip link`).

Un port de tunnel est un port comme un autre : il peut avoir un `tag`.
""")
            + info_subtitle(tr("La MTU"), level=2, tag="mtu")
            + tr("""

Une trame de 1500 octets de charge utile devient, encapsulée en VXLAN, un paquet IP de 1550 octets. Si
l'interface du réseau sous-jacent a une MTU de 1500, ce paquet ne passe pas : OVS renvoie à la machine
virtuelle un ICMP *fragmentation needed* (MTU 1450), ou le paquet est perdu. Deux solutions :

- **augmenter la MTU du réseau sous-jacent** (≥ 1550, souvent 1600 ou 9000 : les trames géantes,
  *jumbo frames*), sur les interfaces des hyperviseurs **et** de tout le chemin ;
- **réduire la MTU des machines virtuelles** à 1450 (ce que fait OpenStack, par DHCP).

Pour tester : `ping -M do -s 1472 <destination>` (1472 + 8 + 20 = un paquet IP de 1500 octets, sans
fragmentation). Une machine qui a reçu un *fragmentation needed* garde la MTU réduite en cache dix minutes
(`ip route get <destination>` affiche `mtu 1450`) ; `ip route flush cache` l'efface (dans un conteneur,
après `mount -o rw,remount /proc/sys`).
""")
            + info_subtitle(tr("VNI et VLAN locaux : l'exemple d'OpenStack"), level=2, tag="neutron")
            + tr("""

Dans un hyperviseur, chaque réseau de locataire reçoit un **VLAN local**, choisi par cet hyperviseur ;
le réseau est identifié globalement par son **VNI**. Le même réseau peut donc avoir le VLAN 3 sur un
hyperviseur et le VLAN 7 sur un autre : c'est le tunnel qui fait la correspondance VLAN local ↔ VNI.

OpenStack Neutron organise ainsi chaque hyperviseur : un pont `br-int` (les machines virtuelles, dans
leur VLAN local) relié par des ports `patch` à un pont `br-tun` (les tunnels, `key=flow`), dont les
entrées de flux traduisent le VLAN local en VNI à l'émission et le VNI en VLAN local à la réception.
Avec un port de tunnel par réseau, `tag=<VLAN local>` et `options:key=<VNI>` font la même traduction
sans écrire de flux.
""")
            + info_subtitle(tr("Le pipeline OpenFlow d'OVS"), tag="pipeline")
            + tr("""

Chaque pont a des tables de flux numérotées à partir de 0. Un pont sans contrôleur, en mode `standalone`,
n'a qu'une entrée, `priority=0 actions=NORMAL` : le traitement d'un switch classique (apprentissage MAC,
VLAN, agrégats). Les entrées que l'on ajoute passent devant elle si leur priorité est plus forte.

```
ovs-ofctl -O OpenFlow13 add-flow br0 "table=0,priority=100,arp,actions=NORMAL"
ovs-ofctl -O OpenFlow13 add-flows br0 fichier          # une entrée par ligne
ovs-ofctl -O OpenFlow13 replace-flows br0 fichier      # remplacer toute la table
ovs-ofctl -O OpenFlow13 dump-flows br0                 # entrées et compteurs
ovs-ofctl -O OpenFlow13 del-flows br0                  # tout supprimer
```

| écriture | sens |
|----------|------|
| `table=N` | la table de l'entrée (0 si absent) |
| `priority=N` | la plus forte gagne (32768 si absent) |
| `in_port=N`, `dl_src`, `dl_dst` | port d'entrée (numéro OpenFlow), adresses MAC |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | protocoles (`tcp` = IPv4 + TCP...) |
| `nw_src`, `nw_dst`, `tp_src`, `tp_dst` | adresses IPv4, ports TCP / UDP |
| `actions=NORMAL`, `output:N`, `drop` | traitement classique, émettre sur un port, jeter |
| `actions=goto_table:1` / `resubmit(,1)` | continuer dans la table 1 |
| `actions=set_queue:1,NORMAL` | choisir la file d'attente 1 du port de sortie, puis traitement classique |

`ovs-appctl ofproto/trace br0 "in_port=1,tcp,nw_src=...,nw_dst=...,tcp_dst=80"` **simule** un paquet :
les entrées qu'il traverse, table par table, et à la dernière ligne (`Datapath actions:`) son sort :
`drop`, ou les ports de sortie. Dans une trace, les drapeaux TCP s'écrivent exactement
(`tcp_flags=0x012` pour SYN+ACK).
""")
            + info_subtitle(tr("Pare-feu avec état : le suivi de connexions"), tag="conntrack")
            + tr("""

Un filtrage **sans état** juge chaque paquet seul : pour laisser revenir les réponses d'un serveur web,
il faut autoriser tout ce qui vient de son port 80, même un paquet qu'aucun client n'a demandé. Le
**suivi de connexions** du noyau (*conntrack*, celui de netfilter) retient les connexions ouvertes ; OVS
s'en sert avec l'action `ct` et le champ `ct_state` :

- `ct(table=1)` passe le paquet au suivi de connexions, puis le **recircule** (le fait repasser) dans la
  table 1 avec son état ;
- `ct(commit)` **enregistre** la connexion : sans `commit`, le noyau l'oublie et ses paquets suivants
  restent `new` ;
- `ct(zone=N)` : des tables de connexions séparées (un locataire par zone).

| drapeau de `ct_state` | sens |
|-----------------------|------|
| `trk` | le paquet est passé par le suivi de connexions (`-trk` : pas encore) |
| `new` | premier paquet d'une connexion inconnue |
| `est` | paquet d'une connexion enregistrée, **dans un sens ou dans l'autre** |
| `rel` | paquet lié à une connexion enregistrée (un ICMP d'erreur, une connexion de données FTP) |
| `rpl` | paquet dans le sens de la réponse |
| `inv` | paquet invalide (incohérent avec l'état TCP...) |

On écrit `ct_state=+trk+est` (ces drapeaux présents), `ct_state=-trk` (absent). Le schéma habituel :

```
table=0,priority=100,ip,ct_state=-trk,actions=ct(table=1)
table=1,priority=100,ip,ct_state=+trk+est,actions=NORMAL
table=1,priority=100,ip,ct_state=+trk+new,<ce qui est autorisé>,actions=ct(commit),NORMAL
table=1,priority=0,actions=drop
```

L'ARP n'est pas de l'IP : il passe par sa propre entrée. `ovs-appctl dpctl/dump-conntrack` affiche les
connexions suivies ; dans une trace, `--ct-next trk,new` (ou `trk,est`) donne l'état que le suivi de
connexions attribuerait au paquet après `ct()`.
""")
            + info_subtitle(tr("Miroirs de ports"), tag="mirror")
            + tr("""

Un **miroir** (*SPAN*, *port mirroring*) envoie une copie de trafic vers un port d'analyse (une sonde, un
IDS). Une ligne de la table Mirror, référencée par la colonne `mirrors` du pont :

| colonne | sens |
|---------|------|
| `select_src_port` | copier ce qu'**émettent** ces ports vers le switch (ce que le switch reçoit d'eux) |
| `select_dst_port` | copier ce que le switch **émet** vers ces ports |
| `select_all` | tout le trafic du pont |
| `select_vlan` | seulement ces VLAN |
| `output_port` | le port qui reçoit les copies (il ne sert plus au trafic normal) |
| `output_vlan` | à la place d'un port, un VLAN qui transporte les copies vers une sonde distante (*RSPAN*) |

```
ovs-vsctl -- --id=@p get port eth1 -- --id=@o get port eth9 \\
          -- --id=@m create mirror name=m0 select_src_port=@p select_dst_port=@p output_port=@o \\
          -- set bridge br0 mirrors=@m
ovs-vsctl clear bridge br0 mirrors                      # supprimer
```
""")
            + info_subtitle(tr("Qualité de service"), tag="qos")
            + info_subtitle(tr("Limitation à l'entrée"), level=2, tag="policing")
            + tr("""

La **limitation** (*policing*) jette ce qui dépasse un débit, à l'**entrée** du switch : elle porte sur ce
qu'émet la machine reliée au port. Deux colonnes de l'**interface** :

- `ingress_policing_rate` : le débit, en **kbit/s** (0 : pas de limite) ;
- `ingress_policing_burst` : la rafale tolérée, en **kbit** (au moins 10 % du débit est conseillé).

```
ovs-vsctl set interface eth3 ingress_policing_rate=1000 ingress_policing_burst=100
```

OVS l'applique par un filtre `tc` (`tc filter show dev eth3 ingress`). Le TCP s'adapte mal à des pertes
aussi brutales : on mesure plutôt avec un flux UDP (`iperf3 -u -b ...`), dont on lit le débit reçu.
""")
            + info_subtitle(tr("Files d'attente"), level=2, tag="htb")
            + tr("""

À la **sortie** d'un port, une **QoS** répartit le débit entre des **files** (*queues*), en façonnant le
trafic (*shaping*) au lieu de le jeter brutalement. Une ligne de la table QoS, référencée par la colonne
`qos` du **port**, et ses lignes de la table Queue :

- `type=linux-htb` (Hierarchical Token Bucket) : OVS crée les classes `tc` du port (`tc class show dev
  eth4` : la file N est la classe `1:N+1`) ;
- `other_config:max-rate` de la QoS (le débit total) et de chaque file (`max-rate`, `min-rate`) : en
  **bit/s** ;
- la file 0 reçoit le trafic par défaut ; une entrée de flux choisit une autre file avec
  `set_queue:N` avant sa sortie.

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate=100000000 queues:0=@q0 queues:1=@q1 \\
          -- --id=@q0 create queue other_config:max-rate=100000000 \\
          -- --id=@q1 create queue other_config:max-rate=1000000
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,ip,nw_src=192.0.2.9,actions=set_queue:1,NORMAL"
```

Les lignes QoS et Queue ne disparaissent pas d'elles-mêmes quand plus rien ne les référence :
`ovs-vsctl clear port eth4 qos`, puis `ovs-vsctl --all destroy qos -- --all destroy queue`.
""")
            + info_subtitle(tr("Les outils de diagnostic"), tag="tools")
            + tr("""

| commande | usage |
|----------|-------|
| `ovs-vsctl show`, `list`, `find` | la configuration (OVSDB) |
| `ovs-ofctl -O OpenFlow13 show br0` | les ports et leurs numéros OpenFlow |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | les entrées de flux et leurs compteurs |
| `ovs-ofctl -O OpenFlow13 dump-ports br0` | les compteurs des ports |
| `ovs-appctl fdb/show br0` | la table MAC (port, VLAN, adresse, âge) |
| `ovs-appctl bond/show`, `lacp/show` | les agrégats |
| `ovs-appctl ofproto/trace br0 "<paquet>"` | simuler un paquet |
| `ovs-appctl dpctl/dump-conntrack` | les connexions suivies |
| `ovs-appctl dpctl/dump-flows` | le cache du datapath (*megaflows*) |
| `ovs-appctl dpif/show` | les ports du datapath, avec leurs numéros |
| `/var/log/openvswitch/ovs-vswitchd.log` | le journal (avertissements, erreurs de configuration) |
""")
            + info_subtitle(tr("Dans ce TP"), tag="lab")
            + tr("""

- Les switchs et les hyperviseurs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd`
  (démarrés pour vous). Leur datapath est le module `openvswitch` du noyau de la machine hôte. Ne relancez
  pas Open vSwitch ; si c'est nécessaire : `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- Les interfaces `ethN` des switchs n'ont pas d'adresse IP : ce sont leurs ports (sauf l'interface vers le
  réseau sous-jacent d'un hyperviseur).
- Les « machines virtuelles » sont des conteneurs reliés aux ports des hyperviseurs.
- Pour capturer : `tcpdump -n -i eth0` (`-e` affiche les adresses MAC et les étiquettes VLAN). Il écrit le
  VNI en décimal pour VXLAN, en hexadécimal (`0x...`) pour Geneve.
""")
        )

    # -- helpers ---------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        names = HOSTS + ("hv3a", "hv3b")
        lines = ["127.0.0.1\tlocalhost"] + [f"{d.ip(name)}\t{name}" for name in names]
        lines += [f"{d.ip('core3_a')}\tcore3", f"{d.ip('gw_users')}\t{GW_USERS}", f"{d.ip('gw_servers')}\t{GW_SERVERS}"]
        return "\n".join(lines) + "\n"

    def fw_flows(self) -> str:
        """The reference pipeline of fw4 (ovs-ofctl syntax)."""
        d = self.data
        c, w = d.ip("client4"), d.ip("web4")
        return (
            "table=0,priority=200,arp,actions=NORMAL\n"
            "table=0,priority=100,ip,ct_state=-trk,actions=ct(table=1)\n"
            "table=0,priority=0,actions=drop\n"
            "table=1,priority=200,ct_state=+trk+est,ip,actions=NORMAL\n"
            "table=1,priority=200,ct_state=+trk+rel,ip,actions=NORMAL\n"
            f"table=1,priority=100,ct_state=+trk+new,tcp,nw_src={c},nw_dst={w},tp_dst={WEB_PORT},"
            "actions=ct(commit),NORMAL\n"
            f"table=1,priority=100,ct_state=+trk+new,icmp,nw_src={c},nw_dst={w},actions=ct(commit),NORMAL\n"
            "table=1,priority=0,actions=drop\n")

    def queue_flow(self) -> str:
        return f"priority=100,ip,nw_src={self.data.ip('h5b')},actions=set_queue:{QUEUE_ID},NORMAL"

    def p1_cmds(self, sw: str) -> list:
        """The reference configuration of sw1a / sw1b (ovs-vsctl and ip commands)."""
        d = self.data
        trunks = ",".join(str(v) for v in sorted((d.vlan_users, d.vlan_servers)))
        cmds = [ovs_bridge_cmd(BRIDGE, [(TRUNK1, None), ("eth1", None), ("eth2", None)], protocols=None,
                               tags={"eth1": d.vlan_users, "eth2": d.vlan_servers}),
                f"ovs-vsctl --timeout=5 set port {TRUNK1} trunks={trunks}"]
        if sw == "sw1a":
            for port, vlan, gw in ((GW_USERS, d.vlan_users, d.ips.gw_users),
                                   (GW_SERVERS, d.vlan_servers, d.ips.gw_servers)):
                cmds.append(ovs_internal_port_cmd(BRIDGE, port, tag=vlan))
                cmds.append(f"ip addr replace {gw} dev {port}")
                cmds.append(f"ip link set {port} up")
        return cmds

    def p3_cmds(self, hv: str) -> list:
        d = self.data
        other = d.ip("hv3b" if hv == "hv3a" else "hv3a")
        tags = d.tags3(hv)
        return [ovs_bridge_cmd(BRIDGE3, [("eth1", None), ("eth2", None)], protocols=None,
                               tags={"eth1": tags["red"], "eth2": tags["blue"]}),
                ovs_tunnel_cmd(BRIDGE3, VXLAN_PORT, "vxlan", other, d.vni_red, tag=tags["red"]),
                ovs_tunnel_cmd(BRIDGE3, GENEVE_PORT, "geneve", other, d.vni_blue, tag=tags["blue"]),
                f"ip link set eth0 mtu {UNDERLAY_MTU}"]

    def p5_cmds(self) -> list:
        d = self.data
        return [ovs_mirror_cmd(BRIDGE, MIRROR, [SW5_PORTS["h5a"]], SW5_PORTS["ids5"]),
                ovs_policing_cmd(SW5_PORTS["guest5"], d.police_rate, d.police_rate // 10)]

    def bonus_cmds(self) -> list:
        d = self.data
        return [ovs_qos_cmd(SW5_PORTS["srv5"], QOS_MAX_RATE, {0: QOS_MAX_RATE, QUEUE_ID: d.queue_rate * 1000}),
                f"ovs-ofctl -O OpenFlow13 add-flow {BRIDGE} '{self.queue_flow()}'"]

    # -- states --------------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self._machine_specs:
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        for sw in SWITCHES:
            self.cmd(sw, ovs_start_cmd(), timeout=60)
        # part 2: tor2 is the switch of the data centre (bond + LACP, its own system ID), hv2 has
        # a bridge for its virtual machine only
        self.cmd("tor2", ovs_bridge_cmd(BRIDGE, [("eth2", None)], protocols=None))
        self.cmd("tor2", ovs_bond_cmd(BRIDGE, BOND, BOND_MEMBERS, other_config={"lacp-system-id": d.lacp_sysid}))
        self.cmd("hv2", ovs_bridge_cmd(BRIDGE, [("eth2", None)], protocols=None))
        # part 3: a core that carries jumbo frames
        self.cmd("core3", f"ip link set eth0 mtu {CORE_MTU}; ip link set eth1 mtu {CORE_MTU}")
        # parts 4 and 5: standalone bridges with their ports, the OpenFlow numbers drawn
        self.cmd("fw4", ovs_bridge_cmd(BRIDGE, sorted(d.ofports4.items(), key=lambda item: item[1]), protocols=None))
        self.cmd("sw5", ovs_bridge_cmd(BRIDGE, sorted(d.ofports5.items(), key=lambda item: item[1]), protocols=None))
        install_echo_server(self, "web4", ports=(WEB_PORT,))
        install_echo_server(self, "client4", ports=(CLIENT_PORT,))
        self.cmd("srv5", f"iperf3 -s -D -p {IPERF_GUEST_PORT}; iperf3 -s -D -p {IPERF_QUEUE_PORT}")

    # The solve helpers can be applied again.
    def _solve_part1(self):
        for sw in ("sw1a", "sw1b"):
            for c in self.p1_cmds(sw):
                self.cmd(sw, c)

    def _solve_part2(self):
        self.cmd("hv2", ovs_bond_cmd(BRIDGE, BOND, BOND_MEMBERS))
        self.cmd("hv2", f"for i in $(seq 50); do ovs-appctl bond/show {BOND} | grep -q 'lacp_status: negotiated' "
                        "&& break; sleep 0.2; done", timeout=30)

    def _solve_part3(self):
        for hv in ("hv3a", "hv3b"):
            for c in self.p3_cmds(hv):
                self.cmd(hv, c)

    def _solve_part4(self):
        self.file("fw4", FW_FILE, self.fw_flows())
        self.cmd("fw4", f"ovs-ofctl -O OpenFlow13 replace-flows {BRIDGE} {FW_FILE}")

    def _solve_part5(self):
        for c in self.p5_cmds():
            self.cmd("sw5", c)

    def _solve_bonus(self):
        for c in self.bonus_cmds():
            self.cmd("sw5", c)

    # the descriptions are evaluated at import time, before _TRANSLATIONS (end of the file): the English inline too
    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (trunk, VLAN et ports internes)",
                                                  en="Part 1: solution (trunk, VLANs and internal ports)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (agrégat LACP de hv2)",
                                                  en="Part 2: solution (LACP bond of hv2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (tunnels VXLAN et Geneve, MTU)",
                                                  en="Part 3: solution (VXLAN and Geneve tunnels, MTU)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (pare-feu avec état de fw4)",
                                                  en="Part 4: solution (stateful firewall of fw4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (miroir et limitation de guest5)",
                                                  en="Part 5: solution (mirror and policing of guest5)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (files d'attente HTB et set_queue)",
                                                  en="Bonus: solution (HTB queues and set_queue)"))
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


def _mac_answer(s) -> str:
    return str(s or "").strip().lower().replace("-", ":")


def _served(echo: dict, name: str) -> bool:
    return echo.get("server") == name


def _kbps(iperf_out: str) -> float:
    return (parse_iperf3(iperf_out)["bps"] or 0) / 1000


def _queue_ids(flow) -> list:
    return [int(a.split(":", 1)[1]) for a in flow.actions
            if a.startswith("set_queue:") and a.split(":", 1)[1].isdigit()]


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
        st1 = {sw: get_ovs_state(self, sw) for sw in ("sw1a", "sw1b")}
        addr1a = get_ip_addresses(self, "sw1a")
        ping_users = eval_ping(self, "user1a", ip("user1b"), count=2, deadline=3, allow_error=True)
        ping_servers = eval_ping(self, "srv1a", ip("srv1b"), count=2, deadline=3, allow_error=True)
        ping_routed1 = eval_ping(self, "user1a", ip("srv1b"), count=2, deadline=3, allow_error=True)
        ping_routed2 = eval_ping(self, "srv1a", ip("user1b"), count=2, deadline=3, allow_error=True)
        # part 2
        st2 = get_ovs_state(self, "hv2")
        bonds2 = get_bond_show(self, "hv2")
        lacp2 = get_lacp_show(self, "hv2")
        ping_bond = eval_ping(self, "vm2", ip("nas2"), count=2, deadline=3, allow_error=True)
        # part 3
        st3 = {hv: get_ovs_state(self, hv) for hv in ("hv3a", "hv3b")}
        ping_red = eval_ping(self, "red3a", ip("red3b"), count=2, deadline=3, allow_error=True)
        ping_blue = eval_ping(self, "blue3a", ip("blue3b"), count=2, deadline=3, allow_error=True)
        leaks = [eval_ping(self, src, ip(dst), count=1, deadline=2, allow_error=True)
                 for src, dst in (("red3a", "blue3a"), ("red3a", "blue3b"), ("blue3b", "red3b"))]
        # the DF bit is on the request only: red3a -> red3b crosses the underlay of hv3a, blue3b -> blue3a that of hv3b
        _, df_code_a = self.test("red3a", df_ping_cmd(ip("red3b"), DF_SIZE), timeout=10, allow_error=True)
        _, df_code_b = self.test("blue3b", df_ping_cmd(ip("blue3a"), DF_SIZE), timeout=10, allow_error=True)
        # part 4: real traffic, then traces with the state the connection tracking would give
        st4 = get_ovs_state(self, "fw4")
        web_from_client = get_http_echo(self, "client4", ip("web4"), WEB_PORT, timeout=4)
        ping_fw = eval_ping(self, "client4", ip("web4"), count=2, deadline=3, allow_error=True)
        client_from_web = get_http_echo(self, "web4", ip("client4"), CLIENT_PORT, timeout=3)
        ping_back = eval_ping(self, "web4", ip("client4"), count=1, deadline=2, allow_error=True)
        t_synack = get_trace(self, "fw4", BRIDGE, trace_flow(
            in_port=d.ofport4("web4"), proto="tcp", eth_src=mac("web4"), eth_dst=mac("client4"), ip_src=ip("web4"),
            ip_dst=ip("client4"), sport=WEB_PORT, dport=40000, tcp_flags=SYN_ACK), ct_next=["trk,new"])
        t_udp = get_trace(self, "fw4", BRIDGE, trace_flow(
            in_port=d.ofport4("client4"), proto="udp", eth_src=mac("client4"), eth_dst=mac("web4"),
            ip_src=ip("client4"), ip_dst=ip("web4"), dport=53), ct_next=["trk,new"])
        conns4 = get_conntrack(self, "fw4", step=2)
        # part 5: a capture on ids5 from step 1 to step 3, the ping h5b -> h5a in step 2; the two iperf3
        # in two steps (they cross the same port of sw5)
        st5 = get_ovs_state(self, "sw5", tables=OVS_TABLES_FULL)
        self.test("ids5", capture_start_cmd(SPAN_CAPTURE, bpf="icmp"), timeout=10, allow_error=True)
        iperf_guest, _ = self.test("guest5", f"timeout {IPERF_SECONDS + 8} iperf3 -c {ip('srv5')} -p {IPERF_GUEST_PORT} "
                                             f"-u -b {IPERF_FACTOR * d.police_rate}k -t {IPERF_SECONDS} -J "
                                             "--connect-timeout 3000",
                                   timeout=IPERF_SECONDS + 12, allow_error=True)
        self.test("h5b", f"ping -n -c {MIRROR_PINGS} -i 0.2 -W 1 {ip('h5a')}", step=2, timeout=10, allow_error=True)
        iperf_queue, _ = self.test("h5b", f"timeout {IPERF_SECONDS + 8} iperf3 -c {ip('srv5')} -p {IPERF_QUEUE_PORT} "
                                          f"-u -b {IPERF_FACTOR * d.queue_rate}k -t {IPERF_SECONDS} -J "
                                          "--connect-timeout 3000",
                                   step=2, timeout=IPERF_SECONDS + 12, allow_error=True)
        span_out, _ = self.test("ids5", capture_read_cmd(SPAN_CAPTURE, "icmp"), step=3, timeout=10, allow_error=True)
        flows5 = get_flows(self, "sw5", BRIDGE)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="7479efd1a258880f",
            description=tr("""
Lisez l'onglet **Informations** : il présente Open vSwitch, sa base de configuration, les VLAN, les
agrégats, les tunnels, le suivi de connexions, les miroirs et la qualité de service. Le TP a cinq parties
indépendantes, chacune sur son propre site, et un bonus à la fin de la cinquième.

| partie | switchs | machines |
|--------|---------|----------|
| 1 | `sw1a`, `sw1b` : Open vSwitch démarré, aucun pont ; reliés par leur `eth0` | sur `sw1a` : `user1a` {user1a} (`eth1`), `srv1a` {srv1a} (`eth2`) ; sur `sw1b` : `user1b` {user1b} (`eth1`), `srv1b` {srv1b} (`eth2`) |
| 2 | `hv2` : pont `br0` avec `vm2` ; `tor2` : switch du data centre, pas de terminal | `vm2` {vm2} (`eth2` de `hv2`) ; `nas2` {nas2} (derrière `tor2`) ; liens `eth0` et `eth1` entre `hv2` et `tor2` |
| 3 | `hv3a` {hv3a}, `hv3b` {hv3b} : Open vSwitch démarré, aucun pont | routeur `core3` entre les deux ; `red3a` {red3a}, `blue3a` {blue3a} sur `hv3a` ; `red3b` {red3b}, `blue3b` {blue3b} sur `hv3b` |
| 4 | `fw4` : pont `br0` en switch classique | `client4` {client4}, `web4` {web4} |
| 5 | `sw5` : pont `br0` en switch classique | `h5a` {h5a} (`eth0`), `h5b` {h5b} (`eth1`), `ids5` {ids5} (`eth2`), `guest5` {guest5} (`eth3`), `srv5` {srv5} (`eth4`) |

Tous les noms sont dans `/etc/hosts`. Les ports des switchs n'ont pas d'adresse IP.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration des switchs (`ovs-vsctl`, `ovs-appctl`, `ovs-ofctl`), fait passer du
trafic entre les machines (ping, requêtes TCP, iperf3), capture sur `ids5` et simule sur `fw4` des paquets
que la partie 4 doit refuser (`ovs-appctl ofproto/trace`).
""").format(user1a=ip("user1a"), srv1a=ip("srv1a"), user1b=ip("user1b"), srv1b=ip("srv1b"), vm2=ip("vm2"),
            nas2=ip("nas2"), hv3a=ip("hv3a"), hv3b=ip("hv3b"), red3a=ip("red3a"), blue3a=ip("blue3a"),
            red3b=ip("red3b"), blue3b=ip("blue3b"), client4=ip("client4"), web4=ip("web4"), h5a=ip("h5a"),
            h5b=ip("h5b"), ids5=ip("ids5"), guest5=ip("guest5"), srv5=ip("srv5"))
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part5` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- `tor2` : agrégat `bond0` (`eth0`, `eth1`), LACP actif rapide, `balance-tcp`, `lacp-system-id` {sysid}.
- `fw4` : numéros OpenFlow {ofports4} ; `sw5` : {ofports5}.
- L'évaluation, en trois étapes : `ovs-vsctl list`, `bond/show`, `lacp/show`, `dump-flows` sur les switchs ;
  ping entre les machines des parties 1 à 3 (et ping DF de {df} octets dans la partie 3) ; requêtes HTTP
  vers les serveurs d'écho de `web4` (port {web}) et `client4` (port {cport}) ; deux `ofproto/trace
  --ct-next trk,new` et `dpctl/dump-conntrack` sur `fw4` ; une capture ICMP sur `ids5` pendant un ping de
  `h5b` vers `h5a` ; iperf3 UDP de `guest5` vers `srv5` à {gsent} kbit/s et de `h5b` vers `srv5` à {qsent}
  kbit/s.
""").format(sysid=d.lacp_sysid,
            ofports4=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports4.items())),
            ofports5=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports5.items())),
            df=DF_SIZE, web=WEB_PORT, cport=CLIENT_PORT, gsent=IPERF_FACTOR * d.police_rate,
            qsent=IPERF_FACTOR * d.queue_rate)
            ),
        )

        # =====================================================================
        # Partie 1 — trunk 802.1Q et ports internes
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Trunk 802.1Q et ports internes"))
        vu, vs = d.vlan_users, d.vlan_servers
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux switchs, deux VLAN, un trunk et une passerelle"),
            hash="452555b86985d51f",
            description=tr("""
Sections @@ref:ovsdb@@ et @@ref:vlan@@. Sur `sw1a` et `sw1b`, Open vSwitch tourne mais n'a aucun pont.
Deux VLAN : **users** (VLAN **{vu}**, réseau {users1}) et **servers** (VLAN **{vs}**, réseau {servers1}).

1. Sur chaque switch, créez le pont `br0` avec ses trois interfaces : `eth1` (vers `user1a` / `user1b`)
   dans le VLAN users, `eth2` (vers `srv1a` / `srv1b`) dans le VLAN servers, et `eth0`, le lien entre
   les deux switchs.
2. Faites de `eth0` un trunk qui ne transporte **que** ces deux VLAN. `user1a` doit joindre `user1b`, et
   `srv1a` joindre `srv1b`.
3. Les machines ont pour passerelle {gwu} (VLAN users) et {gws} (VLAN servers). Créez sur `sw1a` les ports
   internes `gw-users` et `gw-servers`, chacun dans son VLAN, avec ces adresses (/24). `sw1a` route déjà
   (`ip_forward` vaut 1) : `user1a` doit joindre `srv1b`.
4. Regardez `ovs-vsctl show`, la ligne du trunk (`ovs-vsctl list port eth0`) et la table MAC
   (`ovs-appctl fdb/show br0`) : dans quel VLAN chaque adresse est-elle apprise ?
""").format(vu=vu, vs=vs, users1=d.nets.users1, servers1=d.nets.servers1, gwu=ip("gw_users"),
            gws=ip("gw_servers"))
            + hint(tr("""
**Indice 1.** Les commandes d'un port d'accès, d'un trunk limité et d'un port `internal` avec son adresse
sont dans la section @@ref:vlan@@ ; relire ou modifier une colonne d'un port déjà créé, dans la section
@@ref:ovsdb@@.
"""))
            + hint(tr("""
**Indice 2.**

- `cannot create a port named eth0 because a port named eth0 already exists` : le port est déjà là.
  Changez sa colonne avec `ovs-vsctl set port`, ou retirez-le avec `ovs-vsctl del-port br0 eth0`.
- `could not open network device gw-users (No such device)` : OVS a cherché une interface existante. Le
  type se donne dans la même commande que `add-port`, après `--`.
- Un port interne est éteint à sa création : après l'adresse, `ip link set … up`.
- Lisez `ovs-vsctl list port eth0` sur les **deux** switchs : `tag` doit être vide et `trunks` contenir
  exactement les deux VLAN.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1a` **et** sur `sw1b` :

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
```

Sur `sw1a` seulement :

```
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```
""").format(trunks=",".join(str(v) for v in sorted((vu, vs))), vu=vu, vs=vs, gwu=d.ips.gw_users,
                  gws=d.ips.gw_servers), level=3)
            + instructor(
                tr("""
**Solution.**

```
# sw1a et sw1b
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
# sw1a seulement
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```

Sur `sw1a`, `fdb/show` montre les adresses de `user1b` et `srv1b` apprises sur le port du trunk, chacune
dans son VLAN.
""").format(trunks=",".join(str(v) for v in sorted((vu, vs))), vu=vu, vs=vs, gwu=d.ips.gw_users,
            gws=d.ips.gw_servers)
            ),
        )
        ports1 = {"eth0", "eth1", "eth2"}
        bridged = {sw: (st.bridge_of("eth0") is not None
                        and all(st.bridge_of(i) is st.bridge_of("eth0") for i in ports1))
                   for sw, st in st1.items()}
        self.add_grade_element(title=no_tr("p1_bridges"), max_grade=2, grade_part=part1,
                               grade=2 * int(all(bridged.values())),
                               description=tr("sw1a et sw1b ont chacun un pont avec eth0, eth1 et eth2"))

        def tag_of(st, iface):
            port = st.port_of(iface)
            return port.tag if port is not None else None

        access_ok = all(bridged.values()) and all(tag_of(st, "eth1") == vu and tag_of(st, "eth2") == vs
                                                  for st in st1.values())
        self.add_grade_element(title=no_tr("p1_access"), max_grade=2, grade_part=part1, grade=2 * int(access_ok),
                               description=tr("les ports d'accès sont dans les bons VLAN"))

        def trunk_ok(st):
            port = st.port_of(TRUNK1)
            return (port is not None and port.tag is None and sorted(port.trunks) == sorted((vu, vs))
                    and port.vlan_mode in (None, "trunk"))

        self.add_grade_element(title=no_tr("p1_trunk"), max_grade=2, grade_part=part1,
                               grade=2 * int(all(bridged.values()) and all(trunk_ok(st) for st in st1.values())),
                               description=tr("eth0 est un trunk limité aux deux VLAN, des deux côtés"))
        self.add_grade_element(title=no_tr("p1_same_vlan"), max_grade=3, grade_part=part1,
                               grade=3 * int(ping_users and ping_servers),
                               description=tr("user1a joint user1b et srv1a joint srv1b à travers le trunk"))

        def gateway_port(vlan, gw):
            for name, iface in st1["sw1a"].interfaces.items():
                if (iface.type == "internal" and tag_of(st1["sw1a"], name) == vlan
                        and any(a == str(gw.ip) and p == gw.network.prefixlen for a, p in addr1a.get(name, []))):
                    return name
            return None

        gateways_ok = (gateway_port(vu, d.ips.gw_users) is not None
                       and gateway_port(vs, d.ips.gw_servers) is not None)
        self.add_grade_element(title=no_tr("p1_gateways"), max_grade=2, grade_part=part1, grade=2 * int(gateways_ok),
                               description=tr("sw1a a un port interne avec l'adresse de la passerelle dans chaque VLAN"))
        self.add_grade_element(title=no_tr("p1_routing"), max_grade=3, grade_part=part1,
                               grade=3 * int(ping_routed1 and ping_routed2),
                               description=tr("user1a joint srv1b et srv1a joint user1b (routage par sw1a)"))

        q1_answers = {"empty": "all", "both": "access", "type": "internal", "local": "65534"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Ports, VLAN et types d'interfaces"),
            hash="d468d5bd856507c2",
            description=tr("""
Sections @@ref:ovsdb@@, @@ref:porttypes@@ et @@ref:vlan@@.

- un port sans `tag` dont la colonne `trunks` est vide : @@{empty:>n'achemine aucun VLAN>>>none|n'achemine que le VLAN 1>>>vlan1|achemine tous les VLAN>>>all|est désactivé>>>disabled}@@
- un port avec `tag=10 trunks=20,30` et sans `vlan_mode` : @@{both:>trunk des VLAN 10, 20 et 30>>>trunk|trunk des VLAN 20 et 30, le VLAN 10 sans étiquette>>>native|port d'accès du VLAN 10, trunks ignoré>>>access|refusé : erreur de configuration>>>error}@@
- le type de l'interface qui donne au switch une adresse IP dans un VLAN : @@{type:>system>>>system|patch>>>patch|internal>>>internal|vxlan>>>vxlan}@@
- le numéro OpenFlow (colonne `ofport`) de l'interface qui porte le nom du pont (`br0`) : @@{local:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux premières réponses sont dans la section @@ref:vlan@@ : le tableau des colonnes et
le paragraphe sur `vlan_mode` qui le suit. Le type est dans le tableau de la section @@ref:porttypes@@.
Le numéro se lit sur `sw1a`, dans la colonne `ofport` de l'interface `br0` (section @@ref:ovsdb@@).
"""))
            + hint(tr("""
**Indice 2.**

- Pour le premier port, cherchez la ligne du tableau où aucune des deux colonnes n'est remplie.
- Pour le deuxième, ne vous arrêtez pas à la ligne du tableau qui a `tag` et `trunks` : elle a aussi un
  `vlan_mode`. Le cas où il manque est décrit juste après le tableau.
- `ofport` est une colonne de la table Interface, pas de la table Port : `ovs-vsctl get port br0 ofport`
  est refusé.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1a`, la première commande donne le numéro demandé ; dans la seconde, la ligne
`type:` de vos ports `gw-users` et `gw-servers`, qui portent les adresses, donne le type :

```
ovs-vsctl get interface br0 ofport
ovs-vsctl show
```

Les deux autres réponses se lisent dans la section @@ref:vlan@@ : la deuxième ligne du tableau, puis la
phrase qui commence par « Sans `vlan_mode` ».
"""), level=3)
            + instructor(tr("**Réponses.** Achemine tous les VLAN ; port d'accès du VLAN 10 (`trunks` ignoré, "
                            "avec un avertissement dans le journal) ; `internal` ; 65534 (le port `LOCAL`).")),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        for name, expected, text in (("empty", "all", tr("un trunk sans liste")),
                                     ("both", "access", tr("tag et trunks sans vlan_mode")),
                                     ("type", "internal", tr("le type internal"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part1,
                                   scope=CHOICE_SCOPE, grade=int(q1.get(name) == expected), description=text)
        self.add_grade_element(title=no_tr("answer_local"), max_grade=1, grade_part=part1,
                               grade=int(_int_answer(q1.get("local")) == 65534),
                               description=tr("le numéro OpenFlow du port LOCAL"))

        # =====================================================================
        # Partie 2 — agrégat et LACP
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Agrégation de liens et LACP"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Relier l'hyperviseur hv2 par deux liens"),
            hash="f6aef577a9199d8c",
            description=tr("""
Section @@ref:bond@@. `hv2` est un hyperviseur : sa machine virtuelle `vm2` est sur `eth2`, port du pont
`br0`. Il est relié au switch du data centre `tor2` par deux liens, `eth0` et `eth1`, qui ne sont encore
dans aucun pont. `tor2` (pas de terminal : il est géré par l'équipe réseau) attend un agrégat **LACP
actif**, en mode **`balance-tcp`**, avec des LACPDU **rapides** ; `nas2` est derrière lui.

1. Pourquoi ne faut-il pas ajouter `eth0` et `eth1` à `br0` comme deux ports ordinaires ?
2. Créez sur `hv2` l'agrégat `bond0` de `eth0` et `eth1`, configuré comme celui de `tor2`.
3. Vérifiez avec `ovs-appctl bond/show` et `ovs-appctl lacp/show` ; `vm2` doit joindre `nas2`.
4. Coupez un lien (`ip link set eth1 down` sur `hv2`) : que deviennent l'agrégat et un ping en cours ?
   Remettez-le (`ip link set eth1 up`).
""")
            + hint(tr("""
**Indice 1.** La commande `add-bond`, les modes, les options de LACP et les deux commandes de
vérification sont dans la section @@ref:bond@@.
"""))
            + hint(tr("""
**Indice 2.**

- `cannot create an interface named eth0 because a port named eth0 already exists` : vous avez déjà
  ajouté `eth0` au pont. Retirez-le (`ovs-vsctl del-port br0 eth0`, de même pour `eth1`) avant
  l'agrégat.
- `lacp_status: off` dans `bond/show` : le mode est donné, mais LACP n'est pas activé sur le port. Le
  ping vers `nas2` peut répondre quelques secondes, puis s'arrête.
- `lacp_time: slow` dans `lacp/show` : il manque l'option des LACPDU rapides. Elle va dans la colonne
  `other_config` du port `bond0`.
- Après l'essai de coupure, remettez `eth1` : les deux membres doivent être `enabled`, et
  `current attached` dans `lacp/show`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `hv2`, une seule commande crée l'agrégat ; les deux autres le vérifient :

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
ovs-appctl bond/show bond0
ovs-appctl lacp/show bond0
```

Juste après la création, les membres sont encore `disabled` : relancez les deux vérifications quelques
secondes plus tard. Si `bond0` existe déjà, complétez-le sur place :

```
ovs-vsctl set port bond0 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```
"""), level=3)
            + instructor(
                tr("""
**Solution.**

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```

Deux ports ordinaires feraient deux chemins parallèles entre `hv2` et `tor2` : une boucle, sans STP. Ici
`tor2`, qui attend LACP, laisse ses liens désactivés tant qu'il ne reçoit pas de LACPDU : rien ne passe
(essayés après l'agrégat, ils laissent encore passer le trafic pendant trois secondes environ, le temps
que `tor2` ne voie plus de LACPDU). Lien coupé : le membre passe `disabled`, le trafic continue sur
l'autre.
""")
            ),
        )
        bond_port = next((p for b in st2.bridges.values() for p in b.ports.values()
                          if sorted(p.interfaces) == sorted(BOND_MEMBERS)), None)
        bond_ok = bond_port is not None
        self.add_grade_element(title=no_tr("p2_bond"), max_grade=2, grade_part=part2, grade=2 * int(bond_ok),
                               description=tr("un port de hv2 réunit eth0 et eth1"))
        lacp = lacp2.get(bond_port.name) if bond_ok else None
        bond = bonds2.get(bond_port.name) if bond_ok else None
        negotiated = (lacp is not None and lacp.negotiated and bond is not None
                      and all(m in lacp.members and lacp.members[m].aggregated for m in BOND_MEMBERS)
                      and sorted(bond.enabled_members()) == sorted(BOND_MEMBERS))
        self.add_grade_element(title=no_tr("p2_lacp"), max_grade=3, grade_part=part2, grade=3 * int(negotiated),
                               description=tr("LACP est négocié avec tor2 sur les deux liens"))
        self.add_grade_element(title=no_tr("p2_mode"), max_grade=1, grade_part=part2,
                               grade=int(bond_ok and bond_port.bond_mode == "balance-tcp"),
                               description=tr("l'agrégat répartit par flux (balance-tcp)"))
        self.add_grade_element(title=no_tr("p2_fast"), max_grade=1, grade_part=part2,
                               grade=int(bond_ok and bond_port.other_config.get("lacp-time") == "fast"),
                               description=tr("LACP rapide"))
        self.add_grade_element(title=no_tr("p2_ping"), max_grade=2, grade_part=part2, grade=2 * int(ping_bond),
                               description=tr("vm2 joint nas2 à travers l'agrégat"))

        q2_answers = {"partner": d.lacp_sysid, "lacp_mode": "tcp", "ofports": "2"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Ce que disent bond/show et lacp/show"),
            hash="6b600bb5073af86e",
            description=tr("""
Section @@ref:bond@@.

- l'identifiant système LACP (`sys_id`) de `tor2`, le partenaire de votre agrégat : @@{partner:.+}@@
- le mode d'agrégat qui exige LACP : @@{lacp_mode:>active-backup>>>ab|balance-slb>>>slb|balance-tcp>>>tcp}@@
- le nombre de ports OpenFlow (`ovs-ofctl -O OpenFlow13 show br0`) qu'occupe `bond0` : @@{ofports:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** L'identifiant est dans `ovs-appctl lacp/show`, sur `hv2` ; le mode, dans le tableau des
`bond_mode` de la section @@ref:bond@@. Pour les ports OpenFlow, lisez la commande donnée dans la
question et la dernière phrase de la même section.
"""))
            + hint(tr("""
**Indice 2.**

- `lacp/show` montre plusieurs `sys_id` : celui du début et ceux des lignes `actor` sont les vôtres ;
  celui de `tor2` est sur les lignes `partner`.
- Le tableau des modes a une colonne « exige LACP ».
- `ovs-ofctl show br0` ne contient pas le nom `bond0`. `ovs-vsctl show` donne les interfaces de ce
  port : cherchez-les dans la première commande.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `hv2` :

```
ovs-appctl lacp/show bond0 | grep 'partner sys_id'
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

La première commande affiche l'identifiant demandé, le même pour chaque membre. Dans la seconde, chaque
ligne est un port OpenFlow, avec son interface entre parenthèses : comptez les interfaces de `bond0`.
"""), level=3)
            + instructor(tr("**Réponses.** `{sysid}` (`partner sys_id` de `lacp/show`) ; `balance-tcp` ; 2 (un par "
                            "membre).").format(sysid=d.lacp_sysid)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        self.add_grade_element(title=no_tr("answer_partner"), max_grade=2, grade_part=part2,
                               grade=2 * int(_mac_answer(q2.get("partner")) == d.lacp_sysid),
                               description=tr("l'identifiant système de tor2"))
        self.add_grade_element(title=no_tr("answer_lacp_mode"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(q2.get("lacp_mode") == "tcp"), description=tr("le mode qui exige LACP"))
        self.add_grade_element(title=no_tr("answer_ofports"), max_grade=1, grade_part=part2,
                               grade=int(_int_answer(q2.get("ofports")) == 2),
                               description=tr("les ports OpenFlow d'un agrégat"))

        # =====================================================================
        # Partie 3 — overlay VXLAN et Geneve
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Overlay VXLAN et Geneve entre hyperviseurs"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Relier les machines virtuelles de deux hyperviseurs"),
            hash="17304dd789aee3f7",
            description=tr("""
Sections @@ref:tunnels@@ et @@ref:neutron@@. Deux hyperviseurs, `hv3a` ({hv3a}) et `hv3b` ({hv3b}), sont
dans deux réseaux séparés par le routeur `core3` : c'est le réseau sous-jacent. Chacun héberge une machine
du locataire **rouge** (sur `eth1`) et une du locataire **bleu** (sur `eth2`), toutes dans le même réseau
IP {tenant3}.

| locataire | encapsulation | VNI (clé) | VLAN local sur `hv3a` | VLAN local sur `hv3b` |
|-----------|---------------|-----------|-----------------------|-----------------------|
| rouge | VXLAN | {vr} | {rta} | {rtb} |
| bleu | Geneve | {vb} | {bta} | {btb} |

1. Sur chaque hyperviseur, créez le pont `br-int` avec les ports des machines virtuelles, chacun dans
   le VLAN local de son locataire (`eth0`, l'interface vers `core3`, reste hors du pont).
2. Ajoutez les ports de tunnel `vxlan-red` (VXLAN, clé {vr}) et `geneve-blue` (Geneve, clé {vb}) vers
   l'autre hyperviseur, chacun dans le VLAN local de son locataire. Les rouges doivent se joindre, les
   bleus aussi ; un rouge ne doit jamais joindre un bleu.
3. Capturez sur `core3` (`tcpdump -n -i eth0 udp`) pendant un ping : que voyez-vous ?
4. Un paquet de 1500 octets d'une machine virtuelle passe-t-il (`ping -M do -s {df} ...`) ? Le routeur
   `core3` accepte les trames géantes : portez la MTU de `eth0` des deux hyperviseurs à **{mtu}** et
   vérifiez (section @@ref:mtu@@).
""").format(hv3a=ip("hv3a"), hv3b=ip("hv3b"), tenant3=d.nets.tenant3, vr=d.vni_red, vb=d.vni_blue,
            rta=d.tag_red_a, rtb=d.tag_red_b, bta=d.tag_blue_a, btb=d.tag_blue_b, df=DF_SIZE, mtu=UNDERLAY_MTU)
            + hint(tr("""
**Indice 1.** La commande d'un port de tunnel et ses options `remote_ip` et `key` sont dans la section
@@ref:encaps@@, le rôle du `tag` posé sur ce port dans la section @@ref:neutron@@, et le test de la MTU
dans la section @@ref:mtu@@.
"""))
            + hint(tr("""
**Indice 2.**

- D'un hyperviseur à l'autre, seule la clé est la même : `remote_ip` est l'adresse de **l'autre**, et le
  `tag` est le VLAN local, différent de chaque côté.
- Un ping sans réponse : capturez sur `core3`. Le `vni` affiché (en hexadécimal pour Geneve) doit être
  le même dans les deux sens ; si aucun paquet ne part, comparez le `tag` du port de tunnel et celui du
  port de la machine (`ovs-vsctl show`).
- `ping: sendmsg: Message too long` alors que la MTU est corrigée : la machine garde la valeur réduite
  en cache. Videz-le comme l'indique la section @@ref:mtu@@ ; sans le `mount`, la commande répond
  `Read-only file system`.
- Le ping de 1500 octets se perd sans aucun message : un seul hyperviseur a sa nouvelle MTU, et la
  réponse est perdue sur l'autre.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `hv3a` :

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
```

Sur `hv3b` :

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```
""").format(rta=d.tag_red_a, bta=d.tag_blue_a, rtb=d.tag_red_b, btb=d.tag_blue_b, hv3a=ip("hv3a"),
                  hv3b=ip("hv3b"), vr=d.vni_red, vb=d.vni_blue, mtu=UNDERLAY_MTU), level=3)
            + instructor(
                tr("""
**Solution.**

```
# hv3a
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
# hv3b
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```

La capture montre des paquets UDP entre les deux hyperviseurs, port 4789 (VXLAN, `vni {vr}`) et 6081
(Geneve, `vni {vb_hex}` : {vb} écrit en hexadécimal), qui contiennent les trames des machines
virtuelles. Avec une MTU de 1500, le ping DF de 1500 octets échoue : l'hyperviseur renvoie un
*fragmentation needed* (MTU 1450).
""").format(rta=d.tag_red_a, bta=d.tag_blue_a, rtb=d.tag_red_b, btb=d.tag_blue_b, hv3a=ip("hv3a"),
            hv3b=ip("hv3b"), vr=d.vni_red, vb=d.vni_blue, vb_hex=hex(d.vni_blue), mtu=UNDERLAY_MTU)
            ),
        )

        def tunnel_ok(hv, iface_type, key):
            remote = ip("hv3b" if hv == "hv3a" else "hv3a")
            return any(i.type == iface_type and i.options.get("remote_ip") == remote
                       and i.options.get("key") == str(key) for i in st3[hv].interfaces.values())

        for hv in ("hv3a", "hv3b"):
            ok = tunnel_ok(hv, "vxlan", d.vni_red) and tunnel_ok(hv, "geneve", d.vni_blue)
            self.add_grade_element(title=no_tr(f"p3_tunnels_{hv[-1]}"), max_grade=2, grade_part=part3,
                                   grade=2 * int(ok),
                                   description=tr("les tunnels VXLAN et Geneve de {hv} : extrémité et clé").format(hv=hv))
        self.add_grade_element(title=no_tr("p3_red"), max_grade=3, grade_part=part3, grade=3 * int(ping_red),
                               description=tr("red3a joint red3b à travers le tunnel"))
        self.add_grade_element(title=no_tr("p3_blue"), max_grade=3, grade_part=part3, grade=3 * int(ping_blue),
                               description=tr("blue3a joint blue3b à travers le tunnel"))
        self.add_grade_element(title=no_tr("p3_isolation"), max_grade=2, grade_part=part3,
                               grade=2 * int((ping_red or ping_blue) and not any(leaks)),
                               description=tr("aucun rouge ne joint un bleu, sur le même hyperviseur ou à travers les tunnels"))
        self.add_grade_element(title=no_tr("p3_mtu"), max_grade=2, grade_part=part3,
                               grade=2 * int(df_code_a == 0 and df_code_b == 0),
                               description=tr("des paquets de 1500 octets passent dans les deux sens (MTU du réseau sous-jacent)"))

        q3_answers = {"vxlan_port": "4789", "geneve_port": "6081", "overhead": "50", "device": "vxlan_sys_4789"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Ce que montre la capture"),
            hash="4a54e7e044de635e",
            description=tr("""
Sections @@ref:encaps@@ et @@ref:mtu@@.

- le port UDP de destination des paquets du locataire rouge, sur `core3` : @@{vxlan_port:[0-9]+}@@
- celui des paquets du locataire bleu : @@{geneve_port:[0-9]+}@@
- le surcoût de l'encapsulation VXLAN sur IPv4, en octets : @@{overhead:[0-9]+}@@
- le nom de l'interface du noyau qu'Open vSwitch a créée sur `hv3a` pour les ports VXLAN (`ip link`) : @@{device:.+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux ports se lisent dans une capture sur `core3` et dans le tableau de la section
@@ref:encaps@@, qui détaille aussi le surcoût. Le nom de l'interface se lit avec `ip link` sur `hv3a` ;
le dernier point de la même section dit à quoi elle sert.
"""))
            + hint(tr("""
**Indice 2.**

- Lancez `tcpdump` avant le ping. Une ligne se lit `source.port > destination.port` : prenez le nombre
  collé à l'adresse qui suit `>`. Celui de la source varie d'un flux à l'autre.
- Pinguez d'abord entre les machines rouges, puis entre les bleues : la capture nomme l'encapsulation de
  chaque paquet.
- Le surcoût est la somme des quatre en-têtes du tableau. C'est aussi l'écart entre 1500 et la MTU
  annoncée par le *fragmentation needed* de la question précédente.
- Dans `ip link`, écartez `ovs-system`, qui est le datapath, et les ports du pont.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `core3`, pendant un `ping red3b` lancé depuis `red3a`, puis un `ping blue3b` lancé
depuis `blue3a` :

```
tcpdump -n -i eth0 udp
```

Sur `hv3a`, le nom demandé est entre le numéro et les deux-points :

```
ip link show type vxlan
```

Pour le surcoût, additionnez les en-têtes Ethernet, IP, UDP et VXLAN du tableau de la section
@@ref:encaps@@.
"""), level=3)
            + instructor(tr("**Réponses.** 4789 ; 6081 ; 50 (14 + 20 + 8 + 8) ; `vxlan_sys_4789`.")),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        for name, expected, text in (("vxlan_port", 4789, tr("le port de VXLAN")),
                                     ("geneve_port", 6081, tr("le port de Geneve")),
                                     ("overhead", 50, tr("le surcoût de VXLAN"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part3,
                                   grade=int(_int_answer(q3.get(name)) == expected), description=text)
        self.add_grade_element(title=no_tr("answer_device"), max_grade=1, grade_part=part3,
                               grade=int(_norm(q3.get("device")) == "vxlan_sys_4789"),
                               description=tr("l'interface VXLAN du noyau"))

        # =====================================================================
        # Partie 4 — pare-feu avec état
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Pare-feu avec état et suivi de connexions"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un pare-feu avec état sur fw4"),
            hash="592fed1765c4e3ff",
            description=tr("""
Sections @@ref:pipeline@@ et @@ref:conntrack@@. Le pont `br0` de `fw4` relie `client4` ({client4}) et
`web4` ({web4}) ; il se comporte pour l'instant en switch classique (`NORMAL`). `web4` a un site web
(port {web}) et `client4` un service sur le port {cport}. Écrivez avec `ovs-ofctl -O OpenFlow13` une
politique **avec état** :

- l'ARP passe ;
- `client4` peut ouvrir des connexions TCP vers le port {web} de `web4`, et pinguer `web4` ;
- `web4` ne peut **rien** ouvrir vers `client4` (ni connexion TCP, ni ping) : seules passent ses
  réponses à ce qu'a ouvert `client4` ;
- tout le reste est jeté.

Utilisez le suivi de connexions et deux tables : la table 0 confie le trafic IP au suivi de connexions,
qui le fait repasser dans la table 1 ; la table 1 décide selon l'état.

1. Trouvez les numéros OpenFlow des ports (`ovs-ofctl -O OpenFlow13 show br0`).
2. Écrivez la table (un fichier et `replace-flows` sont commodes) ; testez avec du vrai trafic (`curl
   http://web4/` depuis `client4`, `curl http://client4:{cport}/` depuis `web4`) et regardez
   `ovs-appctl dpctl/dump-conntrack`.
3. Simulez avec `ofproto/trace ... --ct-next trk,new` un SYN+ACK qui viendrait du port {web} de `web4`
   sans connexion ouverte : passe-t-il ? Passerait-il avec une règle sans état qui autorise ce qui vient
   du port {web} ?
""").format(client4=ip("client4"), web4=ip("web4"), web=WEB_PORT, cport=CLIENT_PORT)
            + hint(tr("""
**Indice 1.** La syntaxe des entrées et `replace-flows` sont dans la section @@ref:pipeline@@. L'action
`ct`, les drapeaux de `ct_state` et un schéma de quatre lignes à compléter sont dans la section
@@ref:conntrack@@.
"""))
            + hint(tr("""
**Indice 2.**

- Une entrée avec `nw_src` ou `tp_dst` doit nommer le protocole (`ip`, `tcp`, `icmp`). Sinon `ovs-ofctl`
  affiche `normalization changed ofp_match`, oublie l'adresse, et l'entrée laisse tout passer.
- `replace-flows` remplace toute la table ; `add-flows` laisserait l'entrée `priority=0 actions=NORMAL`
  du départ.
- `curl http://web4/` se termine par `Connection timed out` et `dump-conntrack` est vide : la connexion
  n'est pas enregistrée. Relisez les trois formes de l'action `ct` dans la section @@ref:conntrack@@.
- Le sens des connexions se décide sur l'entrée des paquets sans connexion connue : elle n'accepte que
  ce qui part de `client4`. Les réponses de `web4` n'ont pas besoin d'une entrée à elles.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `fw4`, copiez dans `{file}` les quatre lignes du schéma de la section
@@ref:conntrack@@. La ligne qui contient `<ce qui est autorisé>` s'écrit deux fois, avec à cette place :

```
tcp,nw_src={c},nw_dst={w},tp_dst={web}
icmp,nw_src={c},nw_dst={w}
```

Ajoutez deux lignes, pour l'ARP et pour le reste :

```
table=0,priority=200,arp,actions=NORMAL
table=0,priority=0,actions=drop
```

puis chargez le fichier et relisez la table :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-ofctl -O OpenFlow13 dump-flows br0
```

La simulation du SYN+ACK de `web4` ; son sort est sur la dernière ligne `Datapath actions:` :

```
ovs-appctl ofproto/trace br0 \\
  "in_port={port},tcp,nw_src={w},nw_dst={c},tcp_src={web},tcp_dst=40000,tcp_flags=0x012" --ct-next trk,new
```
""").format(c=ip("client4"), w=ip("web4"), web=WEB_PORT, port=SW4_PORTS["web4"], file=FW_FILE), level=3)
            + instructor(
                tr("""
**Solution.** `/root/fw.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/fw.flows` :

```
{flows}```

La trace du SYN+ACK sans connexion se termine par `Datapath actions: drop` (état `new`, aucune entrée ne
l'autorise) ; une règle sans état `tcp,nw_src=web4,tp_src={web},actions=NORMAL` le laisserait passer.
""").format(flows=self.net_scheme.fw_flows(), web=WEB_PORT)
            ),
        )
        # the bridge of a fresh project switches everything (NORMAL): the allowed traffic counts only once
        # the table filters (a UDP flow is dropped)
        filtering = t_udp.dropped
        web_ok = _served(web_from_client, "web4") and filtering
        self.add_grade_element(title=no_tr("p4_web"), max_grade=3, grade_part=part4, grade=3 * int(web_ok),
                               description=tr("client4 atteint le site web de web4, le reste étant filtré"))
        self.add_grade_element(title=no_tr("p4_ping"), max_grade=1, grade_part=part4, grade=int(ping_fw and filtering),
                               description=tr("client4 pingue web4, le reste étant filtré"))
        self.add_grade_element(title=no_tr("p4_reverse"), max_grade=3, grade_part=part4,
                               grade=3 * int(web_ok and not _served(client_from_web, "client4") and not ping_back),
                               description=tr("web4 n'ouvre rien vers client4 (ni TCP, ni ping)"))
        self.add_grade_element(title=no_tr("p4_stateful"), max_grade=2, grade_part=part4,
                               grade=2 * int(web_ok and t_synack.dropped),
                               description=tr("un SYN+ACK de web4 sans connexion ouverte est jeté (trace)"))
        # the connection of this evaluation's request (its source port, as the echo server saw it): an older
        # one stays two minutes in TIME_WAIT
        client_port = web_from_client.get("client_port") or None
        committed = client_port is not None and any(
            c.proto == "tcp" and c.matches(src=ip("client4"), dst=ip("web4"), dport=WEB_PORT, sport=client_port)
            for c in conns4)
        self.add_grade_element(title=no_tr("p4_conntrack"), max_grade=2, grade_part=part4, grade=2 * int(committed),
                               description=tr("la connexion de client4 vers web4 est enregistrée (commit)"))
        ports_kept = st4.bridge_of(SW4_PORTS["client4"]) is not None and \
            st4.bridge_of(SW4_PORTS["client4"]) is st4.bridge_of(SW4_PORTS["web4"])
        self.add_grade_element(title=no_tr("p4_default"), max_grade=1, grade_part=part4,
                               grade=int(web_ok and ports_kept),
                               description=tr("le reste est jeté (trace d'un flux UDP de client4 vers web4)"))

        q4_answers = {"first": "new", "flag": "est", "commit": "commit"}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Les états du suivi de connexions"),
            hash="151deea59df57c28",
            description=tr("""
Section @@ref:conntrack@@.

- l'état (`ct_state`) du premier paquet d'une connexion, après `ct()` : @@{first:>-trk>>>untracked|+trk+est>>>est|+trk+new>>>new|+trk+inv>>>inv}@@
- le drapeau que portent ensuite les paquets de la connexion, dans les deux sens : @@{flag:>rpl>>>rpl|new>>>new|rel>>>rel|est>>>est}@@
- l'argument de l'action `ct` qui fait retenir la connexion par le noyau : @@{commit:.+}@@
""")
            + hint(tr("""
**Indice 1.** Le tableau des drapeaux de `ct_state` et, avant lui, la liste des formes de l'action `ct`
sont dans la section @@ref:conntrack@@. Vos propres entrées de la table 1 contiennent aussi les trois
réponses.
"""))
            + hint(tr("""
**Indice 2.**

- Pour le premier paquet, demandez-vous ce que le noyau sait de la connexion au moment où il la juge.
- Pour le deuxième, plusieurs drapeaux concernent une connexion enregistrée. Lisez dans le tableau
  lequel vaut dans les deux sens, et non pour les seules réponses.
- Pour le troisième, cherchez ce qui manque à `ct(table=1)` pour que le noyau retienne la connexion.
"""), level=2)
            + hint(tr("""
**Indice 3.** Observez les compteurs de vos entrées. Sur `fw4`, avant et après un `curl http://web4/`
lancé depuis `client4` :

```
ovs-ofctl -O OpenFlow13 dump-flows br0
```

Dans la table 1, l'entrée dont `n_packets` augmente d'un seul paquet par connexion a l'état du premier
paquet dans son `ct_state` ; l'argument de son action `ct(…)` est la troisième réponse. L'entrée qui
compte tous les autres paquets, demandes et réponses, porte le drapeau demandé.
"""), level=3)
            + instructor(tr("**Réponses.** `+trk+new` ; `est` (`rpl` ne marque que le sens de la réponse) ; `commit`.")),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        self.add_grade_element(title=no_tr("answer_first"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(q4.get("first") == "new"), description=tr("l'état du premier paquet"))
        self.add_grade_element(title=no_tr("answer_flag"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(q4.get("flag") == "est"), description=tr("le drapeau est"))
        self.add_grade_element(title=no_tr("answer_commit"), max_grade=1, grade_part=part4,
                               grade=int(_norm(q4.get("commit")) == "commit"), description=tr("l'argument commit"))

        # =====================================================================
        # Partie 5 — miroir et limitation de débit
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Miroir de port et limitation de débit"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Observer h5a, limiter guest5"),
            hash="eacd3ee9203f06d6",
            description=tr("""
Sections @@ref:mirror@@ et @@ref:policing@@. Le pont `br0` de `sw5` est un switch classique.

1. Le poste de sécurité `ids5` (port `eth2`) doit recevoir une copie de tout ce qu'émet et reçoit `h5a`
   (port `eth0`). Créez le miroir, puis vérifiez par une capture sur `ids5` pendant un ping de `h5b` vers
   `h5a`. (Sans miroir, `ids5` ne voit pas ce trafic : le switch connaît les adresses MAC.)
2. L'invité `guest5` (port `eth3`) ne doit pas émettre plus de **{rate} kbit/s** : limitez-le à l'entrée du
   switch, avec une rafale d'un dixième de ce débit. Mesurez avant et après : `iperf3 -c srv5 -p {gport} -u
   -b {sent}k` depuis `guest5` (le débit reçu est à la fin).
""").format(rate=d.police_rate, gport=IPERF_GUEST_PORT, sent=IPERF_FACTOR * d.police_rate)
            + hint(tr("""
**Indice 1.** Les colonnes d'un miroir et la transaction qui le crée sont dans la section
@@ref:mirror@@ ; les deux colonnes de la limitation, avec leur commande, dans la section
@@ref:policing@@.
"""))
            + hint(tr("""
**Indice 2.**

- La capture ne montre que les demandes, ou que les réponses : il manque l'une des deux colonnes
  `select_src_port` et `select_dst_port`. Relisez le miroir avec `ovs-vsctl list mirror`.
- `applying "create" command to table Mirror without --id option will have no effect` : une ligne que le
  pont ne référence pas est aussitôt effacée. `set bridge br0 mirrors=…` va dans la **même**
  transaction.
- `ids5` ne répond plus aux pings une fois le miroir en place : c'est normal, son port ne sert plus
  qu'aux copies.
- `Port does not contain a column whose name matches "ingress_policing_rate"` : la limitation est une
  propriété de l'**interface**.
- Dans `iperf3`, lisez la ligne `receiver` : la ligne `sender` donne toujours le débit envoyé.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw5`, le miroir en une transaction, puis la limitation de `guest5` :

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

Pour vérifier, sur `ids5`, pendant un `ping h5a` lancé depuis `h5b` :

```
tcpdump -n -i eth0 icmp
```
""").format(rate=d.police_rate, burst=d.police_rate // 10), level=3)
            + instructor(
                tr("""
**Solution.**

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

`tcpdump -n -i eth0 icmp` sur `ids5` montre les demandes et les réponses entre `h5b` et `h5a`. iperf3
envoie {sent} kbit/s ; `srv5` en reçoit environ {rate}.
""").format(rate=d.police_rate, burst=d.police_rate // 10, sent=IPERF_FACTOR * d.police_rate)
            ),
        )
        bridge5 = st5.bridge_of(SW5_PORTS["h5a"])
        h5a_port, ids_port = SW5_PORTS["h5a"], SW5_PORTS["ids5"]
        mirror_ok = bridge5 is not None and any(
            m.output_port == ids_port and (m.select_all or (h5a_port in m.select_src_ports
                                                            and h5a_port in m.select_dst_ports))
            for m in bridge5.mirrors)
        self.add_grade_element(title=no_tr("p5_mirror"), max_grade=2, grade_part=part5, grade=2 * int(mirror_ok),
                               description=tr("un miroir copie vers ids5 ce qu'émet et reçoit h5a"))
        mirrored = count_icmp_echo(span_out, ip("h5b"), ip("h5a"))
        self.add_grade_element(title=no_tr("p5_capture"), max_grade=3, grade_part=part5,
                               grade=3 * int(mirrored >= MIN_MIRRORED),
                               description=tr("ids5 voit le ping de h5b vers h5a (capture)"))
        guest = st5.interfaces.get(SW5_PORTS["guest5"])
        policed = guest is not None and guest.ingress_policing_rate == d.police_rate
        self.add_grade_element(title=no_tr("p5_policing"), max_grade=2, grade_part=part5, grade=2 * int(policed),
                               description=tr("l'entrée de guest5 est limitée au débit demandé"))
        guest_kbps = _kbps(iperf_guest)
        self.add_grade_element(title=no_tr("p5_rate"), max_grade=2, grade_part=part5,
                               grade=2 * int(policed and RATE_LOW * d.police_rate <= guest_kbps <= RATE_HIGH * d.police_rate),
                               description=tr("le débit que srv5 reçoit de guest5 est limité (iperf3)"))

        q5_answers = {"policing_unit": "kbps", "qos_unit": "bps"}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Les unités de la qualité de service"),
            hash="18cf566d00c22d57",
            description=tr("""
Sections @@ref:policing@@ et @@ref:htb@@.

- l'unité de `ingress_policing_rate` : @@{policing_unit:>bit/s>>>bps|octets/s>>>Bps|kbit/s>>>kbps|paquets/s>>>pps}@@
- l'unité de `other_config:max-rate` d'une QoS ou d'une file : @@{qos_unit:>kbit/s>>>kbps|Mbit/s>>>mbps|bit/s>>>bps|octets/s>>>Bps}@@
""")
            + hint(tr("""
**Indice 1.** Chaque unité est écrite là où la colonne est décrite : la première dans la section
@@ref:policing@@, la seconde dans la section @@ref:htb@@.
"""))
            + hint(tr("""
**Indice 2.**

- OVS confie les deux réglages au noyau, et `tc` les affiche avec leur unité : comparez ce qu'il montre
  au nombre écrit dans la base.
- Dans `tc`, `Kbit` et `Mbit` sont des kbit/s et des Mbit/s.
- Traitez les deux colonnes séparément : elles sont dans deux tables différentes de la base.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw5`, une fois `guest5` limité, comparez le nombre de la première commande au `rate`
de la seconde :

```
ovs-vsctl get interface eth3 ingress_policing_rate
tc filter show dev eth3 ingress
```

Pour `max-rate`, une fois faite la QoS de la question suivante, comparez de même les `max-rate` de la
base aux `ceil` des classes :

```
ovs-vsctl list queue
tc class show dev eth4
```

Sans elle, lisez dans la section @@ref:htb@@ le point sur `other_config:max-rate`.
"""), level=3)
            + instructor(tr("**Réponses.** kbit/s ; bit/s.")),
            cheat_answers={"final": q5_answers, "solve_part5": q5_answers},
        )
        self.add_grade_element(title=no_tr("answer_policing_unit"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(q5.get("policing_unit") == "kbps"), description=tr("l'unité de la limitation"))
        self.add_grade_element(title=no_tr("answer_qos_unit"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(q5.get("qos_unit") == "bps"), description=tr("l'unité d'une QoS"))

        # =====================================================================
        # Bonus — files d'attente HTB
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Files d'attente HTB"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une file d'attente pour h5b"),
            hash="449bcf99849a0b26",
            description=tr("""
Section @@ref:htb@@. Sur le port de `srv5` (`eth4`) de `sw5`, créez une QoS `linux-htb` de débit maximal
{maxm} Mbit/s avec deux files : la file 0 ({maxm} Mbit/s) et la file {qid}, limitée à **{qrate} kbit/s**.
Faites passer par la file {qid} le trafic IP émis par `h5b` (une entrée de flux avec `set_queue`), le
reste du trafic restant traité en `NORMAL`. Mesurez : `iperf3 -c srv5 -p {qport} -u -b {qsent}k` depuis
`h5b`, puis depuis `h5a`.
""").format(maxm=QOS_MAX_RATE // 1_000_000, qid=QUEUE_ID, qrate=d.queue_rate, qport=IPERF_QUEUE_PORT,
            qsent=IPERF_FACTOR * d.queue_rate)
            + hint(tr("""
**Indice 1.** La transaction qui crée la QoS et ses files, l'entrée avec `set_queue` et la façon de tout
effacer sont dans la section @@ref:htb@@.
"""))
            + hint(tr("""
**Indice 2.**

- Les noms `@q`, `@q0`, `@q1` n'existent que dans la transaction : la QoS, ses deux files et le port se
  règlent en une seule commande.
- Écrivez `ip` devant `nw_src`. Sinon `ovs-ofctl` affiche `normalization changed ofp_match`, oublie
  l'adresse, et toutes les machines passent par la file.
- `h5b` garde tout son débit : regardez `n_packets` de votre entrée (`dump-flows`), puis les compteurs
  de la file (`ovs-appctl qos/show eth4`).
- Une seconde QoS ne remplace pas la première dans la base : avant de recommencer, effacez-la comme
  l'indique la fin de la section.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw5` :

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```
""").format(maxr=QOS_MAX_RATE, qid=QUEUE_ID, qbps=d.queue_rate * 1000,
                  flow=self.net_scheme.queue_flow()), level=3)
            + instructor(
                tr("""
**Solution.**

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```

`h5b` est limité à environ {qrate} kbit/s, `h5a` ne l'est pas (file 0).
""").format(maxr=QOS_MAX_RATE, qid=QUEUE_ID, qbps=d.queue_rate * 1000, flow=self.net_scheme.queue_flow(), qrate=d.queue_rate)
            ),
        )
        srv_port = st5.port_of(SW5_PORTS["srv5"])
        qos = srv_port.qos if srv_port is not None else None
        good_queues = sorted(n for n, q in (qos.queues.items() if qos is not None else ())
                             if q.other_config.get("max-rate") == str(d.queue_rate * 1000))
        qos_ok = qos is not None and qos.type == "linux-htb" and bool(good_queues)
        self.add_grade_element(title=no_tr("bonus_qos"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(qos_ok),
                               description=tr("une QoS linux-htb sur le port de srv5, avec une file au débit demandé"))
        h5b_match = {("ipv4_src", ip("h5b")), ("in_port", str(d.ofport5("h5b"))), ("eth_src", mac("h5b"))}
        queued = qos_ok and any(set(_queue_ids(f)) & set(good_queues) and f.outputs()
                                and set(f.fields().items()) & h5b_match for f in flows5)
        self.add_grade_element(title=no_tr("bonus_flow"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(queued),
                               description=tr("une entrée de flux envoie le trafic de h5b dans cette file"))
        queue_kbps = _kbps(iperf_queue)
        self.add_grade_element(title=no_tr("bonus_rate"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(queued and RATE_LOW * d.queue_rate <= queue_kbps <= RATE_HIGH * d.queue_rate),
                               description=tr("le débit que srv5 reçoit de h5b est limité (iperf3)"))


_TRANSLATIONS = {
    'en': {
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part5` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- `tor2` : agrégat `bond0` (`eth0`, `eth1`), LACP actif rapide, `balance-tcp`, `lacp-system-id` {sysid}.
- `fw4` : numéros OpenFlow {ofports4} ; `sw5` : {ofports5}.
- L'évaluation, en trois étapes : `ovs-vsctl list`, `bond/show`, `lacp/show`, `dump-flows` sur les switchs ;
  ping entre les machines des parties 1 à 3 (et ping DF de {df} octets dans la partie 3) ; requêtes HTTP
  vers les serveurs d'écho de `web4` (port {web}) et `client4` (port {cport}) ; deux `ofproto/trace
  --ct-next trk,new` et `dpctl/dump-conntrack` sur `fw4` ; une capture ICMP sur `ids5` pendant un ping de
  `h5b` vers `h5a` ; iperf3 UDP de `guest5` vers `srv5` à {gsent} kbit/s et de `h5b` vers `srv5` à {qsent}
  kbit/s.
""":
            """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The states `solve_part1` to `solve_part5` and `solve_bonus` apply the solution of one part,
`final` all of them; they fill the forms.

- `tor2`: bond `bond0` (`eth0`, `eth1`), fast active LACP, `balance-tcp`, `lacp-system-id` {sysid}.
- `fw4`: OpenFlow port numbers {ofports4}; `sw5`: {ofports5}.
- The evaluation, in three steps: `ovs-vsctl list`, `bond/show`, `lacp/show`, `dump-flows` on the switches;
  ping between the machines of parts 1 to 3 (and a DF ping of {df} bytes in part 3); HTTP requests to the
  echo servers of `web4` (port {web}) and `client4` (port {cport}); two `ofproto/trace --ct-next trk,new`
  and `dpctl/dump-conntrack` on `fw4`; an ICMP capture on `ids5` during a ping from `h5b` to `h5a`; UDP
  iperf3 from `guest5` to `srv5` at {gsent} kbit/s and from `h5b` to `srv5` at {qsent} kbit/s.
""",
        """
**Solution.**

```
# sw1a et sw1b
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
# sw1a seulement
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```

Sur `sw1a`, `fdb/show` montre les adresses de `user1b` et `srv1b` apprises sur le port du trunk, chacune
dans son VLAN.
""":
            """
**Solution.**

```
# sw1a and sw1b
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
# sw1a only
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```

On `sw1a`, `fdb/show` shows the addresses of `user1b` and `srv1b` learned on the trunk port, each in its
VLAN.
""",
        """**Réponses.** Achemine tous les VLAN ; port d'accès du VLAN 10 (`trunks` ignoré, avec un avertissement dans le journal) ; `internal` ; 65534 (le port `LOCAL`).""":
            """**Answers.** Carries every VLAN; access port of VLAN 10 (`trunks` ignored, with a warning in the log); `internal`; 65534 (the `LOCAL` port).""",
        """
**Solution.**

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```

Deux ports ordinaires feraient deux chemins parallèles entre `hv2` et `tor2` : une boucle, sans STP. Ici
`tor2`, qui attend LACP, laisse ses liens désactivés tant qu'il ne reçoit pas de LACPDU : rien ne passe
(essayés après l'agrégat, ils laissent encore passer le trafic pendant trois secondes environ, le temps
que `tor2` ne voie plus de LACPDU). Lien coupé : le membre passe `disabled`, le trafic continue sur
l'autre.
""":
            """
**Solution.**

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```

Two ordinary ports would make two parallel paths between `hv2` and `tor2`: a loop, without STP. Here
`tor2`, which expects LACP, keeps its links disabled as long as it receives no LACPDU: nothing goes through
(tried after the bond, they still let the traffic through for about three seconds, until `tor2` notices
that the LACPDUs have stopped). Link cut: the member becomes `disabled`, the traffic goes on over the
other one.
""",
        """**Réponses.** `{sysid}` (`partner sys_id` de `lacp/show`) ; `balance-tcp` ; 2 (un par membre).""":
            """**Answers.** `{sysid}` (`partner sys_id` of `lacp/show`); `balance-tcp`; 2 (one per member).""",
        """
**Solution.**

```
# hv3a
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
# hv3b
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```

La capture montre des paquets UDP entre les deux hyperviseurs, port 4789 (VXLAN, `vni {vr}`) et 6081
(Geneve, `vni {vb_hex}` : {vb} écrit en hexadécimal), qui contiennent les trames des machines
virtuelles. Avec une MTU de 1500, le ping DF de 1500 octets échoue : l'hyperviseur renvoie un
*fragmentation needed* (MTU 1450).
""":
            """
**Solution.**

```
# hv3a
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
# hv3b
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```

The capture shows UDP packets between the two hypervisors, port 4789 (VXLAN, `vni {vr}`) and 6081
(Geneve, `vni {vb_hex}`: {vb} written in hexadecimal), carrying the frames of the virtual machines.
With an MTU of 1500, the DF ping of 1500 bytes fails: the hypervisor sends back a *fragmentation needed*
(MTU 1450).
""",
        """**Réponses.** 4789 ; 6081 ; 50 (14 + 20 + 8 + 8) ; `vxlan_sys_4789`.""":
            """**Answers.** 4789; 6081; 50 (14 + 20 + 8 + 8); `vxlan_sys_4789`.""",
        """
**Solution.** `/root/fw.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/fw.flows` :

```
{flows}```

La trace du SYN+ACK sans connexion se termine par `Datapath actions: drop` (état `new`, aucune entrée ne
l'autorise) ; une règle sans état `tcp,nw_src=web4,tp_src={web},actions=NORMAL` le laisserait passer.
""":
            """
**Solution.** `/root/fw.flows`, then `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/fw.flows`:

```
{flows}```

The trace of the SYN+ACK without connection ends with `Datapath actions: drop` (state `new`, no entry
allows it); a stateless rule `tcp,nw_src=web4,tp_src={web},actions=NORMAL` would let it through.
""",
        """**Réponses.** `+trk+new` ; `est` (`rpl` ne marque que le sens de la réponse) ; `commit`.""":
            """**Answers.** `+trk+new`; `est` (`rpl` marks the reply direction only); `commit`.""",
        """
**Solution.**

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

`tcpdump -n -i eth0 icmp` sur `ids5` montre les demandes et les réponses entre `h5b` et `h5a`. iperf3
envoie {sent} kbit/s ; `srv5` en reçoit environ {rate}.
""":
            """
**Solution.**

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

`tcpdump -n -i eth0 icmp` on `ids5` shows the requests and the replies between `h5b` and `h5a`. iperf3
sends {sent} kbit/s; `srv5` receives about {rate}.
""",
        """**Réponses.** kbit/s ; bit/s.""":
            """**Answers.** kbit/s; bit/s.""",
        """
**Solution.**

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```

`h5b` est limité à environ {qrate} kbit/s, `h5a` ne l'est pas (file 0).
""":
            """
**Solution.**

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```

`h5b` is limited to about {qrate} kbit/s, `h5a` is not (queue 0).
""",
        "Open vSwitch : VLAN, agrégation, tunnels, pare-feu avec état et QoS": "Open vSwitch: VLANs, bonding, tunnels, stateful firewall and QoS",
        """**Sommaire**
""": """**Contents**
""",
        "Un switch dans chaque hyperviseur": "A switch in every hypervisor",
        """

Les machines virtuelles d'un hyperviseur (KVM, Xen) et les conteneurs d'un hôte ont besoin d'un réseau :
leurs interfaces virtuelles (`tap`, `veth`) doivent être reliées entre elles et au réseau physique.
Le pont Linux (`bridge`) fait un switch simple ; **Open vSwitch** (OVS) est un switch logiciel complet :

- des **VLAN** 802.1Q, des **agrégats** de liens avec LACP, des **tunnels** (VXLAN, Geneve, GRE) qui
  relient les hyperviseurs à travers un réseau IP ;
- une table de flux **OpenFlow** programmable, du filtrage **avec état** (suivi de connexions du noyau),
  des **miroirs** de ports, de la **qualité de service** ;
- une base de configuration (**OVSDB**) que l'on modifie par des transactions, en local ou à distance.

On le trouve dans les hyperviseurs (libvirt, Proxmox, XenServer), dans OpenStack (Neutron), dans
Kubernetes (OVN-Kubernetes, Antrea) et dans les cartes réseau programmables (*SmartNIC*). Un contrôleur
peut le piloter (SDN), mais il fonctionne très bien seul, en switch classique enrichi : c'est le cas de
ce TP.
""": """

The virtual machines of a hypervisor (KVM, Xen) and the containers of a host need a network: their
virtual interfaces (`tap`, `veth`) must be connected to each other and to the physical network. The
Linux bridge (`bridge`) makes a simple switch; **Open vSwitch** (OVS) is a full-featured software switch:

- 802.1Q **VLANs**, link **bonds** with LACP, **tunnels** (VXLAN, Geneve, GRE) that connect the
  hypervisors across an IP network;
- a programmable **OpenFlow** flow table, **stateful** filtering (the connection tracking of the kernel),
  port **mirrors**, **quality of service**;
- a configuration database (**OVSDB**) modified through transactions, locally or remotely.

It is found in hypervisors (libvirt, Proxmox, XenServer), in OpenStack (Neutron), in Kubernetes
(OVN-Kubernetes, Antrea) and in programmable network cards (*SmartNIC*). A controller can drive it
(SDN), but it works very well on its own, as an enhanced classic switch: that is the case in this lab.
""",
        "L'architecture d'Open vSwitch": "The architecture of Open vSwitch",
        "Les composants": "The components",
        """

| composant | rôle |
|-----------|------|
| `ovsdb-server` | la base de configuration (`/etc/openvswitch/conf.db`) ; protocole OVSDB (RFC 7047) |
| `ovs-vswitchd` | le démon qui fait le switch : il lit la base, tient les tables de flux, apprend les adresses MAC, négocie LACP, parle OpenFlow |
| le **datapath** | le module `openvswitch` du noyau : le chemin rapide. Il garde un cache des décisions (*megaflows*) et remonte à `ovs-vswitchd` le premier paquet de chaque nouvelle combinaison (*upcall*) |

Un **pont** (*bridge*) est un switch indépendant. Il a toujours un port interne qui porte son nom
(le port `LOCAL` d'OpenFlow). Tous les ponts d'une machine partagent un seul datapath du noyau,
`ovs-system`.
""": """

| component | role |
|-----------|------|
| `ovsdb-server` | the configuration database (`/etc/openvswitch/conf.db`); OVSDB protocol (RFC 7047) |
| `ovs-vswitchd` | the daemon that does the switching: it reads the database, keeps the flow tables, learns the MAC addresses, negotiates LACP, speaks OpenFlow |
| the **datapath** | the `openvswitch` kernel module: the fast path. It keeps a cache of the decisions (*megaflows*) and passes up to `ovs-vswitchd` the first packet of each new combination (*upcall*) |

A **bridge** is an independent switch. It always has an internal port bearing its name (the OpenFlow
`LOCAL` port). All the bridges of a machine share a single kernel datapath, `ovs-system`.
""",
        "La base OVSDB": "The OVSDB database",
        """

La configuration est faite de **tables** liées entre elles :

```
Open_vSwitch ── Bridge ──┬── Port ── Interface
                         ├── Mirror
                         └── Controller
                Port ── QoS ── Queue
```

- un **port** est ce que voit la logique du switch (VLAN, agrégat, QoS) ; une **interface** est un
  périphérique réseau (type, options, numéro OpenFlow `ofport`). Un port ordinaire a une interface, un
  **agrégat** (*bond*) est un port à plusieurs interfaces ;
- `ovs-vsctl` modifie la base par **transactions** : plusieurs commandes séparées par `--` s'appliquent
  ensemble ou pas du tout ; `--id=@nom` nomme une ligne créée dans la transaction pour la référencer plus
  loin.

| commande | effet |
|----------|-------|
| `ovs-vsctl show` | vue d'ensemble |
| `ovs-vsctl list port eth1` | toutes les colonnes d'une ligne (ici, de la table Port) |
| `ovs-vsctl find interface type=vxlan` | les lignes qui vérifient une condition |
| `ovs-vsctl set port eth1 tag=10` | écrire une colonne ; `other_config:clé=valeur` pour une colonne de type dictionnaire |
| `ovs-vsctl clear port eth1 trunks` / `remove port eth1 trunks 20` | vider une colonne, retirer une valeur |
| `ovs-vsctl get interface eth1 ofport` | lire une colonne |
""": """

The configuration is made of **tables** linked to each other:

```
Open_vSwitch ── Bridge ──┬── Port ── Interface
                         ├── Mirror
                         └── Controller
                Port ── QoS ── Queue
```

- a **port** is what the switch logic sees (VLAN, bond, QoS); an **interface** is a network device (type,
  options, OpenFlow number `ofport`). An ordinary port has one interface, a **bond** is a port with
  several interfaces;
- `ovs-vsctl` modifies the database through **transactions**: several commands separated by `--` apply
  together or not at all; `--id=@name` names a row created in the transaction so that it can be
  referenced further on.

| command | effect |
|---------|--------|
| `ovs-vsctl show` | overview |
| `ovs-vsctl list port eth1` | every column of a row (here, of the Port table) |
| `ovs-vsctl find interface type=vxlan` | the rows that meet a condition |
| `ovs-vsctl set port eth1 tag=10` | write a column; `other_config:key=value` for a column of type map |
| `ovs-vsctl clear port eth1 trunks` / `remove port eth1 trunks 20` | empty a column, remove a value |
| `ovs-vsctl get interface eth1 ofport` | read a column |
""",
        "Les types de ports": "The port types",
        """

| type d'interface | usage |
|------------------|-------|
| (vide) `system` | une interface existante de la machine (`eth1`, un `tap` de machine virtuelle) |
| `internal` | une interface créée par OVS dans la pile réseau de la machine : elle peut porter une adresse IP |
| `patch` | un lien entre deux ponts de la même machine (`options:peer=...`) |
| `vxlan`, `geneve`, `gre` | un tunnel vers une autre machine (`options:remote_ip=...`) |
""": """

| interface type | use |
|----------------|-----|
| (empty) `system` | an existing interface of the machine (`eth1`, the `tap` of a virtual machine) |
| `internal` | an interface created by OVS in the network stack of the machine: it can carry an IP address |
| `patch` | a link between two bridges of the same machine (`options:peer=...`) |
| `vxlan`, `geneve`, `gre` | a tunnel to another machine (`options:remote_ip=...`) |
""",
        "Les VLAN": "VLANs",
        """

Les colonnes `tag`, `trunks` et `vlan_mode` d'un port :

| configuration | comportement |
|---------------|--------------|
| `tag=10` | port d'**accès** du VLAN 10 : trames non étiquetées, rangées dans le VLAN 10 |
| ni `tag` ni `trunks` | **trunk de tous les VLAN** (trames étiquetées ; les trames non étiquetées sont dans le VLAN 0) |
| `trunks=10,20` | trunk limité à ces VLAN : les autres sont jetés à l'entrée et jamais émis |
| `tag=10 trunks=20,30 vlan_mode=native-untagged` | trunk des VLAN 20 et 30, le VLAN 10 circule **sans étiquette** (VLAN natif) |
| `vlan_mode=native-tagged` | idem, mais le VLAN natif est émis étiqueté |

`vlan_mode` vaut `access`, `trunk`, `native-tagged` ou `native-untagged`. Sans `vlan_mode`, un port qui
a un `tag` est un port d'accès, et son `trunks` est ignoré (avec un avertissement dans le journal
d'`ovs-vswitchd`).

```
ovs-vsctl add-port br0 eth1 tag=10                          # accès
ovs-vsctl add-port br0 eth0 trunks=10,20                    # trunk limité
ovs-vsctl set port eth0 trunks=10,20,30                     # modifier
```

**Router entre les VLAN.** Un port `internal` étiqueté donne à la machine une interface dans ce VLAN ;
avec une adresse IP sur chacune et le routage activé, la machine route entre les VLAN (un *router on a
stick* intégré au switch) :

```
ovs-vsctl add-port br0 vlan10 tag=10 -- set interface vlan10 type=internal
ip addr add 192.0.2.1/24 dev vlan10 ; ip link set vlan10 up
```

(Un **faux pont** fait la même chose : `ovs-vsctl add-br br0-10 br0 10` crée un « pont » `br0-10` qui
n'est qu'un port interne du VLAN 10 de `br0`.)

`ovs-appctl fdb/show br0` affiche la table MAC apprise, avec le VLAN de chaque adresse.
""": """

The `tag`, `trunks` and `vlan_mode` columns of a port:

| configuration | behaviour |
|---------------|-----------|
| `tag=10` | **access** port of VLAN 10: untagged frames, placed in VLAN 10 |
| neither `tag` nor `trunks` | **trunk of every VLAN** (tagged frames; untagged frames are in VLAN 0) |
| `trunks=10,20` | trunk limited to these VLANs: the others are dropped on input and never sent |
| `tag=10 trunks=20,30 vlan_mode=native-untagged` | trunk of VLANs 20 and 30, VLAN 10 travels **untagged** (native VLAN) |
| `vlan_mode=native-tagged` | the same, but the native VLAN is sent tagged |

`vlan_mode` is `access`, `trunk`, `native-tagged` or `native-untagged`. Without `vlan_mode`, a port that
has a `tag` is an access port, and its `trunks` is ignored (with a warning in the log of
`ovs-vswitchd`).

```
ovs-vsctl add-port br0 eth1 tag=10                          # access
ovs-vsctl add-port br0 eth0 trunks=10,20                    # limited trunk
ovs-vsctl set port eth0 trunks=10,20,30                     # modify
```

**Routing between the VLANs.** A tagged `internal` port gives the machine an interface in that VLAN;
with an IP address on each one and routing enabled, the machine routes between the VLANs (a *router on
a stick* built into the switch):

```
ovs-vsctl add-port br0 vlan10 tag=10 -- set interface vlan10 type=internal
ip addr add 192.0.2.1/24 dev vlan10 ; ip link set vlan10 up
```

(A **fake bridge** does the same: `ovs-vsctl add-br br0-10 br0 10` creates a "bridge" `br0-10` that is
only an internal port of VLAN 10 of `br0`.)

`ovs-appctl fdb/show br0` shows the learned MAC table, with the VLAN of each address.
""",
        "Agrégation de liens": "Link aggregation",
        """

Un **agrégat** (*bond*) réunit plusieurs liens vers le même équipement en un seul port logique : plus de
débit, et la survie à la perte d'un lien. Sans agrégat, deux liens parallèles entre deux switchs font
une **boucle**.

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-slb
```

| `bond_mode` | répartition | exige LACP |
|-------------|-------------|------------|
| `active-backup` | un seul membre actif, les autres en secours | non |
| `balance-slb` | par adresse MAC source et VLAN (le switch d'en face n'a rien à configurer) | non |
| `balance-tcp` | par flux (adresses et ports L3 / L4) | **oui** |

**LACP** (802.1AX, ex-802.3ad) : les deux extrémités échangent des LACPDU (adresse
`01:80:c2:00:00:02`) pour vérifier qu'elles parlent bien du même agrégat et pour détecter un membre
défaillant.

- `lacp=active` (envoie des LACPDU), `passive` (répond seulement), `off` ;
- `other_config:lacp-time=fast` : un LACPDU par seconde (une panne vue en 3 s) au lieu de 30 s (90 s) ;
- `other_config:lacp-system-id`, `lacp-system-priority` : l'identité annoncée (par défaut l'adresse MAC
  du pont) ;
- sans partenaire LACP, un agrégat `lacp=active` est **désactivé** (sauf `other_config:lacp-fallback-ab=true`) :
  aucun trafic plutôt qu'une boucle.

| commande | contenu |
|----------|---------|
| `ovs-appctl bond/show [bond0]` | mode, état LACP (`negotiated`), membres actifs, répartition des flux |
| `ovs-appctl lacp/show [bond0]` | identités et états LACP de l'acteur (soi) et du partenaire, pour chaque membre |

Chaque **membre** d'un agrégat reste une interface avec son propre numéro OpenFlow.
""": """

A **bond** joins several links to the same device into a single logical port: more throughput, and
survival when a link is lost. Without a bond, two parallel links between two switches make a **loop**.

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-slb
```

| `bond_mode` | load sharing | requires LACP |
|-------------|--------------|---------------|
| `active-backup` | a single active member, the others on standby | no |
| `balance-slb` | by source MAC address and VLAN (nothing to configure on the switch opposite) | no |
| `balance-tcp` | by flow (L3 / L4 addresses and ports) | **yes** |

**LACP** (802.1AX, formerly 802.3ad): the two ends exchange LACPDUs (address `01:80:c2:00:00:02`) to
check that they are indeed talking about the same bond and to detect a failed member.

- `lacp=active` (sends LACPDUs), `passive` (only answers), `off`;
- `other_config:lacp-time=fast`: one LACPDU per second (a failure seen in 3 s) instead of 30 s (90 s);
- `other_config:lacp-system-id`, `lacp-system-priority`: the identity announced (by default the MAC
  address of the bridge);
- without an LACP partner, a `lacp=active` bond is **disabled** (unless `other_config:lacp-fallback-ab=true`):
  no traffic rather than a loop.

| command | content |
|---------|---------|
| `ovs-appctl bond/show [bond0]` | mode, LACP status (`negotiated`), active members, distribution of the flows |
| `ovs-appctl lacp/show [bond0]` | LACP identities and states of the actor (self) and of the partner, for each member |

Each **member** of a bond remains an interface with its own OpenFlow number.
""",
        "Tunnels et réseaux overlay": "Tunnels and overlay networks",
        "VXLAN, Geneve, GRE": "VXLAN, Geneve and GRE",
        """

Un **réseau overlay** transporte des trames Ethernet entre des machines à travers un réseau IP (le réseau
**sous-jacent**, *underlay*) : deux machines virtuelles de deux hyperviseurs distants sont dans le même
réseau L2, sans VLAN à étendre dans le data centre.

| encapsulation | transport | identifiant | surcoût sur IPv4 |
|---------------|-----------|-------------|------------------|
| **VXLAN** (RFC 7348) | UDP, port **4789** | VNI, 24 bits | 50 octets (Ethernet 14 + IP 20 + UDP 8 + VXLAN 8) |
| **Geneve** (RFC 8926) | UDP, port **6081** | VNI, 24 bits, et des options extensibles | 50 octets + options |
| **GRE** (RFC 2784) | IP, protocole 47 | clé de 32 bits (option) | 42 octets avec clé (Ethernet 14 + IP 20 + GRE 8) |

Dans OVS, un tunnel est un port :

```
ovs-vsctl add-port br-int vx0 -- set interface vx0 type=vxlan \\
          options:remote_ip=198.51.100.2 options:key=5000
```

- `options:remote_ip` : l'autre extrémité (le **VTEP** distant) ; `options:local_ip` : l'adresse
  source (sinon, celle que donne la table de routage) ;
- `options:key` : le VNI (ou la clé GRE) ; `key=flow` : le VNI est choisi par les entrées de flux
  (`set_field:5000->tun_id`) ;
- les paquets encapsulés sont **routés par la machine** (sa table de routage, ses interfaces) : l'interface
  vers le réseau sous-jacent n'est pas dans le pont ;
- le datapath du noyau utilise une interface par type de tunnel, créée par OVS : `vxlan_sys_4789`,
  `genev_sys_6081`, `gre_sys` (visibles avec `ip link`).

Un port de tunnel est un port comme un autre : il peut avoir un `tag`.
""": """

An **overlay network** carries Ethernet frames between machines across an IP network (the **underlay**
network): two virtual machines on two distant hypervisors are in the same L2 network, with no VLAN to
stretch across the data centre.

| encapsulation | transport | identifier | overhead over IPv4 |
|---------------|-----------|------------|--------------------|
| **VXLAN** (RFC 7348) | UDP, port **4789** | VNI, 24 bits | 50 bytes (Ethernet 14 + IP 20 + UDP 8 + VXLAN 8) |
| **Geneve** (RFC 8926) | UDP, port **6081** | VNI, 24 bits, and extensible options | 50 bytes + options |
| **GRE** (RFC 2784) | IP, protocol 47 | 32-bit key (optional) | 42 bytes with a key (Ethernet 14 + IP 20 + GRE 8) |

In OVS, a tunnel is a port:

```
ovs-vsctl add-port br-int vx0 -- set interface vx0 type=vxlan \\
          options:remote_ip=198.51.100.2 options:key=5000
```

- `options:remote_ip`: the other end (the remote **VTEP**); `options:local_ip`: the source address
  (otherwise, the one given by the routing table);
- `options:key`: the VNI (or the GRE key); `key=flow`: the VNI is chosen by the flow entries
  (`set_field:5000->tun_id`);
- the encapsulated packets are **routed by the machine** (its routing table, its interfaces): the
  interface towards the underlay network is not in the bridge;
- the kernel datapath uses one interface per tunnel type, created by OVS: `vxlan_sys_4789`,
  `genev_sys_6081`, `gre_sys` (visible with `ip link`).

A tunnel port is a port like any other: it can have a `tag`.
""",
        "La MTU": "The MTU",
        """

Une trame de 1500 octets de charge utile devient, encapsulée en VXLAN, un paquet IP de 1550 octets. Si
l'interface du réseau sous-jacent a une MTU de 1500, ce paquet ne passe pas : OVS renvoie à la machine
virtuelle un ICMP *fragmentation needed* (MTU 1450), ou le paquet est perdu. Deux solutions :

- **augmenter la MTU du réseau sous-jacent** (≥ 1550, souvent 1600 ou 9000 : les trames géantes,
  *jumbo frames*), sur les interfaces des hyperviseurs **et** de tout le chemin ;
- **réduire la MTU des machines virtuelles** à 1450 (ce que fait OpenStack, par DHCP).

Pour tester : `ping -M do -s 1472 <destination>` (1472 + 8 + 20 = un paquet IP de 1500 octets, sans
fragmentation). Une machine qui a reçu un *fragmentation needed* garde la MTU réduite en cache dix minutes
(`ip route get <destination>` affiche `mtu 1450`) ; `ip route flush cache` l'efface (dans un conteneur,
après `mount -o rw,remount /proc/sys`).
""": """

A frame with a 1500-byte payload becomes, once encapsulated in VXLAN, an IP packet of 1550 bytes. If the
interface towards the underlay network has an MTU of 1500, this packet does not get through: OVS sends
the virtual machine an ICMP *fragmentation needed* (MTU 1450), or the packet is lost. Two solutions:

- **raise the MTU of the underlay network** (≥ 1550, often 1600 or 9000: *jumbo frames*), on the
  interfaces of the hypervisors **and** of the whole path;
- **lower the MTU of the virtual machines** to 1450 (what OpenStack does, through DHCP).

To test: `ping -M do -s 1472 <destination>` (1472 + 8 + 20 = an IP packet of 1500 bytes, without
fragmentation). A machine that has received a *fragmentation needed* keeps the reduced MTU in its cache
for ten minutes (`ip route get <destination>` shows `mtu 1450`); `ip route flush cache` clears it (in a
container, after `mount -o rw,remount /proc/sys`).
""",
        "VNI et VLAN locaux : l'exemple d'OpenStack": "VNIs and local VLANs: the example of OpenStack",
        """

Dans un hyperviseur, chaque réseau de locataire reçoit un **VLAN local**, choisi par cet hyperviseur ;
le réseau est identifié globalement par son **VNI**. Le même réseau peut donc avoir le VLAN 3 sur un
hyperviseur et le VLAN 7 sur un autre : c'est le tunnel qui fait la correspondance VLAN local ↔ VNI.

OpenStack Neutron organise ainsi chaque hyperviseur : un pont `br-int` (les machines virtuelles, dans
leur VLAN local) relié par des ports `patch` à un pont `br-tun` (les tunnels, `key=flow`), dont les
entrées de flux traduisent le VLAN local en VNI à l'émission et le VNI en VLAN local à la réception.
Avec un port de tunnel par réseau, `tag=<VLAN local>` et `options:key=<VNI>` font la même traduction
sans écrire de flux.
""": """

In a hypervisor, each tenant network gets a **local VLAN**, chosen by that hypervisor; the network is
identified globally by its **VNI**. The same network can thus have VLAN 3 on one hypervisor and VLAN 7
on another: the tunnel does the mapping local VLAN ↔ VNI.

OpenStack Neutron organises each hypervisor this way: a bridge `br-int` (the virtual machines, in their
local VLAN) connected by `patch` ports to a bridge `br-tun` (the tunnels, `key=flow`), whose flow entries
translate the local VLAN into the VNI on sending and the VNI into the local VLAN on receiving. With one
tunnel port per network, `tag=<local VLAN>` and `options:key=<VNI>` do the same translation without
writing any flow.
""",
        "Le pipeline OpenFlow d'OVS": "The OpenFlow pipeline of OVS",
        """

Chaque pont a des tables de flux numérotées à partir de 0. Un pont sans contrôleur, en mode `standalone`,
n'a qu'une entrée, `priority=0 actions=NORMAL` : le traitement d'un switch classique (apprentissage MAC,
VLAN, agrégats). Les entrées que l'on ajoute passent devant elle si leur priorité est plus forte.

```
ovs-ofctl -O OpenFlow13 add-flow br0 "table=0,priority=100,arp,actions=NORMAL"
ovs-ofctl -O OpenFlow13 add-flows br0 fichier          # une entrée par ligne
ovs-ofctl -O OpenFlow13 replace-flows br0 fichier      # remplacer toute la table
ovs-ofctl -O OpenFlow13 dump-flows br0                 # entrées et compteurs
ovs-ofctl -O OpenFlow13 del-flows br0                  # tout supprimer
```

| écriture | sens |
|----------|------|
| `table=N` | la table de l'entrée (0 si absent) |
| `priority=N` | la plus forte gagne (32768 si absent) |
| `in_port=N`, `dl_src`, `dl_dst` | port d'entrée (numéro OpenFlow), adresses MAC |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | protocoles (`tcp` = IPv4 + TCP...) |
| `nw_src`, `nw_dst`, `tp_src`, `tp_dst` | adresses IPv4, ports TCP / UDP |
| `actions=NORMAL`, `output:N`, `drop` | traitement classique, émettre sur un port, jeter |
| `actions=goto_table:1` / `resubmit(,1)` | continuer dans la table 1 |
| `actions=set_queue:1,NORMAL` | choisir la file d'attente 1 du port de sortie, puis traitement classique |

`ovs-appctl ofproto/trace br0 "in_port=1,tcp,nw_src=...,nw_dst=...,tcp_dst=80"` **simule** un paquet :
les entrées qu'il traverse, table par table, et à la dernière ligne (`Datapath actions:`) son sort :
`drop`, ou les ports de sortie. Dans une trace, les drapeaux TCP s'écrivent exactement
(`tcp_flags=0x012` pour SYN+ACK).
""": """

Each bridge has flow tables numbered from 0. A bridge without a controller, in `standalone` mode, has a
single entry, `priority=0 actions=NORMAL`: the processing of a classic switch (MAC learning, VLANs,
bonds). The entries you add go before it if their priority is higher.

```
ovs-ofctl -O OpenFlow13 add-flow br0 "table=0,priority=100,arp,actions=NORMAL"
ovs-ofctl -O OpenFlow13 add-flows br0 file             # one entry per line
ovs-ofctl -O OpenFlow13 replace-flows br0 file         # replace the whole table
ovs-ofctl -O OpenFlow13 dump-flows br0                 # entries and counters
ovs-ofctl -O OpenFlow13 del-flows br0                  # delete everything
```

| syntax | meaning |
|--------|---------|
| `table=N` | the table of the entry (0 if absent) |
| `priority=N` | the highest wins (32768 if absent) |
| `in_port=N`, `dl_src`, `dl_dst` | input port (OpenFlow number), MAC addresses |
| `arp`, `ip`, `icmp`, `tcp`, `udp` | protocols (`tcp` = IPv4 + TCP...) |
| `nw_src`, `nw_dst`, `tp_src`, `tp_dst` | IPv4 addresses, TCP / UDP ports |
| `actions=NORMAL`, `output:N`, `drop` | classic processing, send out of a port, drop |
| `actions=goto_table:1` / `resubmit(,1)` | continue in table 1 |
| `actions=set_queue:1,NORMAL` | choose queue 1 of the output port, then classic processing |

`ovs-appctl ofproto/trace br0 "in_port=1,tcp,nw_src=...,nw_dst=...,tcp_dst=80"` **simulates** a packet:
the entries it goes through, table by table, and on the last line (`Datapath actions:`) its fate:
`drop`, or the output ports. In a trace, the TCP flags are written exactly (`tcp_flags=0x012` for
SYN+ACK).
""",
        "Pare-feu avec état : le suivi de connexions": "Stateful firewall: connection tracking",
        """

Un filtrage **sans état** juge chaque paquet seul : pour laisser revenir les réponses d'un serveur web,
il faut autoriser tout ce qui vient de son port 80, même un paquet qu'aucun client n'a demandé. Le
**suivi de connexions** du noyau (*conntrack*, celui de netfilter) retient les connexions ouvertes ; OVS
s'en sert avec l'action `ct` et le champ `ct_state` :

- `ct(table=1)` passe le paquet au suivi de connexions, puis le **recircule** (le fait repasser) dans la
  table 1 avec son état ;
- `ct(commit)` **enregistre** la connexion : sans `commit`, le noyau l'oublie et ses paquets suivants
  restent `new` ;
- `ct(zone=N)` : des tables de connexions séparées (un locataire par zone).

| drapeau de `ct_state` | sens |
|-----------------------|------|
| `trk` | le paquet est passé par le suivi de connexions (`-trk` : pas encore) |
| `new` | premier paquet d'une connexion inconnue |
| `est` | paquet d'une connexion enregistrée, **dans un sens ou dans l'autre** |
| `rel` | paquet lié à une connexion enregistrée (un ICMP d'erreur, une connexion de données FTP) |
| `rpl` | paquet dans le sens de la réponse |
| `inv` | paquet invalide (incohérent avec l'état TCP...) |

On écrit `ct_state=+trk+est` (ces drapeaux présents), `ct_state=-trk` (absent). Le schéma habituel :

```
table=0,priority=100,ip,ct_state=-trk,actions=ct(table=1)
table=1,priority=100,ip,ct_state=+trk+est,actions=NORMAL
table=1,priority=100,ip,ct_state=+trk+new,<ce qui est autorisé>,actions=ct(commit),NORMAL
table=1,priority=0,actions=drop
```

L'ARP n'est pas de l'IP : il passe par sa propre entrée. `ovs-appctl dpctl/dump-conntrack` affiche les
connexions suivies ; dans une trace, `--ct-next trk,new` (ou `trk,est`) donne l'état que le suivi de
connexions attribuerait au paquet après `ct()`.
""": """

**Stateless** filtering judges each packet on its own: to let the replies of a web server back in, you
must allow everything that comes from its port 80, even a packet no client asked for. The **connection
tracking** of the kernel (*conntrack*, that of netfilter) remembers the open connections; OVS uses it
with the `ct` action and the `ct_state` field:

- `ct(table=1)` hands the packet to the connection tracking, then **recirculates** it (sends it through
  again) in table 1 with its state;
- `ct(commit)` **records** the connection: without `commit`, the kernel forgets it and its next packets
  stay `new`;
- `ct(zone=N)`: separate connection tables (one tenant per zone).

| `ct_state` flag | meaning |
|-----------------|---------|
| `trk` | the packet went through the connection tracking (`-trk`: not yet) |
| `new` | first packet of an unknown connection |
| `est` | packet of a recorded connection, **in either direction** |
| `rel` | packet related to a recorded connection (an ICMP error, an FTP data connection) |
| `rpl` | packet in the reply direction |
| `inv` | invalid packet (inconsistent with the TCP state...) |

You write `ct_state=+trk+est` (these flags present), `ct_state=-trk` (absent). The usual pattern:

```
table=0,priority=100,ip,ct_state=-trk,actions=ct(table=1)
table=1,priority=100,ip,ct_state=+trk+est,actions=NORMAL
table=1,priority=100,ip,ct_state=+trk+new,<what is allowed>,actions=ct(commit),NORMAL
table=1,priority=0,actions=drop
```

ARP is not IP: it goes through its own entry. `ovs-appctl dpctl/dump-conntrack` shows the tracked
connections; in a trace, `--ct-next trk,new` (or `trk,est`) gives the state the connection tracking
would assign to the packet after `ct()`.
""",
        "Miroirs de ports": "Port mirrors",
        """

Un **miroir** (*SPAN*, *port mirroring*) envoie une copie de trafic vers un port d'analyse (une sonde, un
IDS). Une ligne de la table Mirror, référencée par la colonne `mirrors` du pont :

| colonne | sens |
|---------|------|
| `select_src_port` | copier ce qu'**émettent** ces ports vers le switch (ce que le switch reçoit d'eux) |
| `select_dst_port` | copier ce que le switch **émet** vers ces ports |
| `select_all` | tout le trafic du pont |
| `select_vlan` | seulement ces VLAN |
| `output_port` | le port qui reçoit les copies (il ne sert plus au trafic normal) |
| `output_vlan` | à la place d'un port, un VLAN qui transporte les copies vers une sonde distante (*RSPAN*) |

```
ovs-vsctl -- --id=@p get port eth1 -- --id=@o get port eth9 \\
          -- --id=@m create mirror name=m0 select_src_port=@p select_dst_port=@p output_port=@o \\
          -- set bridge br0 mirrors=@m
ovs-vsctl clear bridge br0 mirrors                      # supprimer
```
""": """

A **mirror** (*SPAN*, *port mirroring*) sends a copy of traffic to an analysis port (a probe, an IDS).
A row of the Mirror table, referenced by the `mirrors` column of the bridge:

| column | meaning |
|--------|---------|
| `select_src_port` | copy what these ports **send** to the switch (what the switch receives from them) |
| `select_dst_port` | copy what the switch **sends** to these ports |
| `select_all` | all the traffic of the bridge |
| `select_vlan` | only these VLANs |
| `output_port` | the port that receives the copies (it no longer carries normal traffic) |
| `output_vlan` | instead of a port, a VLAN that carries the copies to a remote probe (*RSPAN*) |

```
ovs-vsctl -- --id=@p get port eth1 -- --id=@o get port eth9 \\
          -- --id=@m create mirror name=m0 select_src_port=@p select_dst_port=@p output_port=@o \\
          -- set bridge br0 mirrors=@m
ovs-vsctl clear bridge br0 mirrors                      # delete
```
""",
        "Qualité de service": "Quality of service",
        "Limitation à l'entrée": "Ingress policing",
        """

La **limitation** (*policing*) jette ce qui dépasse un débit, à l'**entrée** du switch : elle porte sur ce
qu'émet la machine reliée au port. Deux colonnes de l'**interface** :

- `ingress_policing_rate` : le débit, en **kbit/s** (0 : pas de limite) ;
- `ingress_policing_burst` : la rafale tolérée, en **kbit** (au moins 10 % du débit est conseillé).

```
ovs-vsctl set interface eth3 ingress_policing_rate=1000 ingress_policing_burst=100
```

OVS l'applique par un filtre `tc` (`tc filter show dev eth3 ingress`). Le TCP s'adapte mal à des pertes
aussi brutales : on mesure plutôt avec un flux UDP (`iperf3 -u -b ...`), dont on lit le débit reçu.
""": """

**Policing** drops what exceeds a rate, on **input** to the switch: it applies to what the machine
connected to the port sends. Two columns of the **interface**:

- `ingress_policing_rate`: the rate, in **kbit/s** (0: no limit);
- `ingress_policing_burst`: the burst tolerated, in **kbit** (at least 10% of the rate is advised).

```
ovs-vsctl set interface eth3 ingress_policing_rate=1000 ingress_policing_burst=100
```

OVS applies it through a `tc` filter (`tc filter show dev eth3 ingress`). TCP copes badly with such
abrupt losses: measure rather with a UDP flow (`iperf3 -u -b ...`), whose received rate you read.
""",
        "Files d'attente": "Queues",
        """

À la **sortie** d'un port, une **QoS** répartit le débit entre des **files** (*queues*), en façonnant le
trafic (*shaping*) au lieu de le jeter brutalement. Une ligne de la table QoS, référencée par la colonne
`qos` du **port**, et ses lignes de la table Queue :

- `type=linux-htb` (Hierarchical Token Bucket) : OVS crée les classes `tc` du port (`tc class show dev
  eth4` : la file N est la classe `1:N+1`) ;
- `other_config:max-rate` de la QoS (le débit total) et de chaque file (`max-rate`, `min-rate`) : en
  **bit/s** ;
- la file 0 reçoit le trafic par défaut ; une entrée de flux choisit une autre file avec
  `set_queue:N` avant sa sortie.

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate=100000000 queues:0=@q0 queues:1=@q1 \\
          -- --id=@q0 create queue other_config:max-rate=100000000 \\
          -- --id=@q1 create queue other_config:max-rate=1000000
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,ip,nw_src=192.0.2.9,actions=set_queue:1,NORMAL"
```

Les lignes QoS et Queue ne disparaissent pas d'elles-mêmes quand plus rien ne les référence :
`ovs-vsctl clear port eth4 qos`, puis `ovs-vsctl --all destroy qos -- --all destroy queue`.
""": """

On the **output** of a port, a **QoS** shares the rate between **queues**, shaping the traffic instead
of dropping it abruptly. A row of the QoS table, referenced by the `qos` column of the **port**, and its
rows of the Queue table:

- `type=linux-htb` (Hierarchical Token Bucket): OVS creates the `tc` classes of the port (`tc class show
  dev eth4`: queue N is class `1:N+1`);
- `other_config:max-rate` of the QoS (the total rate) and of each queue (`max-rate`, `min-rate`): in
  **bit/s**;
- queue 0 receives the traffic by default; a flow entry chooses another queue with `set_queue:N` before
  its output.

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate=100000000 queues:0=@q0 queues:1=@q1 \\
          -- --id=@q0 create queue other_config:max-rate=100000000 \\
          -- --id=@q1 create queue other_config:max-rate=1000000
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,ip,nw_src=192.0.2.9,actions=set_queue:1,NORMAL"
```

The QoS and Queue rows do not disappear by themselves once nothing references them any more:
`ovs-vsctl clear port eth4 qos`, then `ovs-vsctl --all destroy qos -- --all destroy queue`.
""",
        "Les outils de diagnostic": "The diagnostic tools",
        """

| commande | usage |
|----------|-------|
| `ovs-vsctl show`, `list`, `find` | la configuration (OVSDB) |
| `ovs-ofctl -O OpenFlow13 show br0` | les ports et leurs numéros OpenFlow |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | les entrées de flux et leurs compteurs |
| `ovs-ofctl -O OpenFlow13 dump-ports br0` | les compteurs des ports |
| `ovs-appctl fdb/show br0` | la table MAC (port, VLAN, adresse, âge) |
| `ovs-appctl bond/show`, `lacp/show` | les agrégats |
| `ovs-appctl ofproto/trace br0 "<paquet>"` | simuler un paquet |
| `ovs-appctl dpctl/dump-conntrack` | les connexions suivies |
| `ovs-appctl dpctl/dump-flows` | le cache du datapath (*megaflows*) |
| `ovs-appctl dpif/show` | les ports du datapath, avec leurs numéros |
| `/var/log/openvswitch/ovs-vswitchd.log` | le journal (avertissements, erreurs de configuration) |
""": """

| command | use |
|---------|-----|
| `ovs-vsctl show`, `list`, `find` | the configuration (OVSDB) |
| `ovs-ofctl -O OpenFlow13 show br0` | the ports and their OpenFlow numbers |
| `ovs-ofctl -O OpenFlow13 dump-flows br0` | the flow entries and their counters |
| `ovs-ofctl -O OpenFlow13 dump-ports br0` | the port counters |
| `ovs-appctl fdb/show br0` | the MAC table (port, VLAN, address, age) |
| `ovs-appctl bond/show`, `lacp/show` | the bonds |
| `ovs-appctl ofproto/trace br0 "<packet>"` | simulate a packet |
| `ovs-appctl dpctl/dump-conntrack` | the tracked connections |
| `ovs-appctl dpctl/dump-flows` | the cache of the datapath (*megaflows*) |
| `ovs-appctl dpif/show` | the ports of the datapath, with their numbers |
| `/var/log/openvswitch/ovs-vswitchd.log` | the log (warnings, configuration errors) |
""",
        "Dans ce TP": "In this lab",
        """

- Les switchs et les hyperviseurs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd`
  (démarrés pour vous). Leur datapath est le module `openvswitch` du noyau de la machine hôte. Ne relancez
  pas Open vSwitch ; si c'est nécessaire : `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- Les interfaces `ethN` des switchs n'ont pas d'adresse IP : ce sont leurs ports (sauf l'interface vers le
  réseau sous-jacent d'un hyperviseur).
- Les « machines virtuelles » sont des conteneurs reliés aux ports des hyperviseurs.
- Pour capturer : `tcpdump -n -i eth0` (`-e` affiche les adresses MAC et les étiquettes VLAN). Il écrit le
  VNI en décimal pour VXLAN, en hexadécimal (`0x...`) pour Geneve.
""": """

- The switches and the hypervisors are containers running `ovsdb-server` and `ovs-vswitchd` (started
  for you). Their datapath is the `openvswitch` module of the kernel of the host machine. Do not restart
  Open vSwitch; if it is necessary: `/usr/share/openvswitch/scripts/ovs-ctl restart`.
- The `ethN` interfaces of the switches have no IP address: they are their ports (except the interface
  towards the underlay network of a hypervisor).
- The "virtual machines" are containers connected to the ports of the hypervisors.
- To capture: `tcpdump -n -i eth0` (`-e` shows the MAC addresses and the VLAN tags). It writes the VNI in
  decimal for VXLAN, in hexadecimal (`0x...`) for Geneve.
""",
        "Partie 1 : solution (trunk, VLAN et ports internes)": "Part 1: solution (trunk, VLANs and internal ports)",
        "Partie 2 : solution (agrégat LACP de hv2)": "Part 2: solution (LACP bond of hv2)",
        "Partie 3 : solution (tunnels VXLAN et Geneve, MTU)": "Part 3: solution (VXLAN and Geneve tunnels, MTU)",
        "Partie 4 : solution (pare-feu avec état de fw4)": "Part 4: solution (stateful firewall of fw4)",
        "Partie 5 : solution (miroir et limitation de guest5)": "Part 5: solution (mirror and policing of guest5)",
        "Bonus : solution (files d'attente HTB et set_queue)": "Bonus: solution (HTB queues and set_queue)",
        "Solution de référence : toutes les parties et le bonus, formulaires remplis.": "Reference solution: every part and the bonus, forms filled.",
        "Organisation du TP": "Organisation of the lab",
        """
Lisez l'onglet **Informations** : il présente Open vSwitch, sa base de configuration, les VLAN, les
agrégats, les tunnels, le suivi de connexions, les miroirs et la qualité de service. Le TP a cinq parties
indépendantes, chacune sur son propre site, et un bonus à la fin de la cinquième.

| partie | switchs | machines |
|--------|---------|----------|
| 1 | `sw1a`, `sw1b` : Open vSwitch démarré, aucun pont ; reliés par leur `eth0` | sur `sw1a` : `user1a` {user1a} (`eth1`), `srv1a` {srv1a} (`eth2`) ; sur `sw1b` : `user1b` {user1b} (`eth1`), `srv1b` {srv1b} (`eth2`) |
| 2 | `hv2` : pont `br0` avec `vm2` ; `tor2` : switch du data centre, pas de terminal | `vm2` {vm2} (`eth2` de `hv2`) ; `nas2` {nas2} (derrière `tor2`) ; liens `eth0` et `eth1` entre `hv2` et `tor2` |
| 3 | `hv3a` {hv3a}, `hv3b` {hv3b} : Open vSwitch démarré, aucun pont | routeur `core3` entre les deux ; `red3a` {red3a}, `blue3a` {blue3a} sur `hv3a` ; `red3b` {red3b}, `blue3b` {blue3b} sur `hv3b` |
| 4 | `fw4` : pont `br0` en switch classique | `client4` {client4}, `web4` {web4} |
| 5 | `sw5` : pont `br0` en switch classique | `h5a` {h5a} (`eth0`), `h5b` {h5b} (`eth1`), `ids5` {ids5} (`eth2`), `guest5` {guest5} (`eth3`), `srv5` {srv5} (`eth4`) |

Tous les noms sont dans `/etc/hosts`. Les ports des switchs n'ont pas d'adresse IP.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration des switchs (`ovs-vsctl`, `ovs-appctl`, `ovs-ofctl`), fait passer du
trafic entre les machines (ping, requêtes TCP, iperf3), capture sur `ids5` et simule sur `fw4` des paquets
que la partie 4 doit refuser (`ovs-appctl ofproto/trace`).
""": """
Read the **Informations** tab: it presents Open vSwitch, its configuration database, VLANs, bonds,
tunnels, connection tracking, mirrors and quality of service. The lab has five independent parts, each
on its own site, and a bonus at the end of the fifth.

| part | switches | machines |
|------|----------|----------|
| 1 | `sw1a`, `sw1b`: Open vSwitch started, no bridge; connected by their `eth0` | on `sw1a`: `user1a` {user1a} (`eth1`), `srv1a` {srv1a} (`eth2`); on `sw1b`: `user1b` {user1b} (`eth1`), `srv1b` {srv1b} (`eth2`) |
| 2 | `hv2`: bridge `br0` with `vm2`; `tor2`: switch of the data centre, no terminal | `vm2` {vm2} (`eth2` of `hv2`); `nas2` {nas2} (behind `tor2`); links `eth0` and `eth1` between `hv2` and `tor2` |
| 3 | `hv3a` {hv3a}, `hv3b` {hv3b}: Open vSwitch started, no bridge | router `core3` between the two; `red3a` {red3a}, `blue3a` {blue3a} on `hv3a`; `red3b` {red3b}, `blue3b` {blue3b} on `hv3b` |
| 4 | `fw4`: bridge `br0` as a classic switch | `client4` {client4}, `web4` {web4} |
| 5 | `sw5`: bridge `br0` as a classic switch | `h5a` {h5a} (`eth0`), `h5b` {h5b} (`eth1`), `ids5` {ids5} (`eth2`), `guest5` {guest5} (`eth3`), `srv5` {srv5} (`eth4`) |

All the names are in `/etc/hosts`. The ports of the switches have no IP address.

The work and the behaviour of your machines are evaluated automatically (evaluation button): the
evaluation reads the configuration of the switches (`ovs-vsctl`, `ovs-appctl`, `ovs-ofctl`), sends
traffic between the machines (ping, TCP requests, iperf3), captures on `ids5` and simulates on `fw4`
packets that part 4 must refuse (`ovs-appctl ofproto/trace`).
""",
        "Partie 1 — Trunk 802.1Q et ports internes": "Part 1 — 802.1Q trunk and internal ports",
        "Deux switchs, deux VLAN, un trunk et une passerelle": "Two switches, two VLANs, a trunk and a gateway",
        """
Sections @@ref:ovsdb@@ et @@ref:vlan@@. Sur `sw1a` et `sw1b`, Open vSwitch tourne mais n'a aucun pont.
Deux VLAN : **users** (VLAN **{vu}**, réseau {users1}) et **servers** (VLAN **{vs}**, réseau {servers1}).

1. Sur chaque switch, créez le pont `br0` avec ses trois interfaces : `eth1` (vers `user1a` / `user1b`)
   dans le VLAN users, `eth2` (vers `srv1a` / `srv1b`) dans le VLAN servers, et `eth0`, le lien entre
   les deux switchs.
2. Faites de `eth0` un trunk qui ne transporte **que** ces deux VLAN. `user1a` doit joindre `user1b`, et
   `srv1a` joindre `srv1b`.
3. Les machines ont pour passerelle {gwu} (VLAN users) et {gws} (VLAN servers). Créez sur `sw1a` les ports
   internes `gw-users` et `gw-servers`, chacun dans son VLAN, avec ces adresses (/24). `sw1a` route déjà
   (`ip_forward` vaut 1) : `user1a` doit joindre `srv1b`.
4. Regardez `ovs-vsctl show`, la ligne du trunk (`ovs-vsctl list port eth0`) et la table MAC
   (`ovs-appctl fdb/show br0`) : dans quel VLAN chaque adresse est-elle apprise ?
""": """
Sections @@ref:ovsdb@@ and @@ref:vlan@@. On `sw1a` and `sw1b`, Open vSwitch runs but has no bridge.
Two VLANs: **users** (VLAN **{vu}**, network {users1}) and **servers** (VLAN **{vs}**, network {servers1}).

1. On each switch, create the bridge `br0` with its three interfaces: `eth1` (towards `user1a` / `user1b`)
   in the users VLAN, `eth2` (towards `srv1a` / `srv1b`) in the servers VLAN, and `eth0`, the link
   between the two switches.
2. Make `eth0` a trunk that carries **only** these two VLANs. `user1a` must reach `user1b`, and `srv1a`
   must reach `srv1b`.
3. The machines have {gwu} (users VLAN) and {gws} (servers VLAN) as their gateway. On `sw1a`, create the
   internal ports `gw-users` and `gw-servers`, each in its VLAN, with these addresses (/24). `sw1a` already
   routes (`ip_forward` is 1): `user1a` must reach `srv1b`.
4. Look at `ovs-vsctl show`, the row of the trunk (`ovs-vsctl list port eth0`) and the MAC table
   (`ovs-appctl fdb/show br0`): in which VLAN is each address learned?
""",
        """
**Indice 1.** Les commandes d'un port d'accès, d'un trunk limité et d'un port `internal` avec son adresse
sont dans la section @@ref:vlan@@ ; relire ou modifier une colonne d'un port déjà créé, dans la section
@@ref:ovsdb@@.
""": """
**Hint 1.** The commands for an access port, a limited trunk and an `internal` port with its address
are in section @@ref:vlan@@; reading or changing a column of an existing port is in section
@@ref:ovsdb@@.
""",
        """
**Indice 2.**

- `cannot create a port named eth0 because a port named eth0 already exists` : le port est déjà là.
  Changez sa colonne avec `ovs-vsctl set port`, ou retirez-le avec `ovs-vsctl del-port br0 eth0`.
- `could not open network device gw-users (No such device)` : OVS a cherché une interface existante. Le
  type se donne dans la même commande que `add-port`, après `--`.
- Un port interne est éteint à sa création : après l'adresse, `ip link set … up`.
- Lisez `ovs-vsctl list port eth0` sur les **deux** switchs : `tag` doit être vide et `trunks` contenir
  exactement les deux VLAN.
""": """
**Hint 2.**

- `cannot create a port named eth0 because a port named eth0 already exists`: the port is already there.
  Change its column with `ovs-vsctl set port`, or remove it with `ovs-vsctl del-port br0 eth0`.
- `could not open network device gw-users (No such device)`: OVS looked for an existing interface. The
  type is given in the same command as `add-port`, after `--`.
- An internal port is down when it is created: after the address, `ip link set … up`.
- Read `ovs-vsctl list port eth0` on **both** switches: `tag` must be empty and `trunks` hold exactly
  the two VLANs.
""",
        """
**Indice 3.** Sur `sw1a` **et** sur `sw1b` :

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
```

Sur `sw1a` seulement :

```
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```
""": """
**Hint 3.** On `sw1a` **and** on `sw1b`:

```
ovs-vsctl add-br br0
ovs-vsctl add-port br0 eth0 trunks={trunks}
ovs-vsctl add-port br0 eth1 tag={vu}
ovs-vsctl add-port br0 eth2 tag={vs}
```

On `sw1a` only:

```
ovs-vsctl add-port br0 gw-users tag={vu} -- set interface gw-users type=internal
ovs-vsctl add-port br0 gw-servers tag={vs} -- set interface gw-servers type=internal
ip addr add {gwu} dev gw-users
ip addr add {gws} dev gw-servers
ip link set gw-users up
ip link set gw-servers up
```
""",
        "sw1a et sw1b ont chacun un pont avec eth0, eth1 et eth2": "sw1a and sw1b each have a bridge with eth0, eth1 and eth2",
        "les ports d'accès sont dans les bons VLAN": "the access ports are in the right VLANs",
        "eth0 est un trunk limité aux deux VLAN, des deux côtés": "eth0 is a trunk limited to the two VLANs, on both sides",
        "user1a joint user1b et srv1a joint srv1b à travers le trunk": "user1a reaches user1b and srv1a reaches srv1b across the trunk",
        "sw1a a un port interne avec l'adresse de la passerelle dans chaque VLAN": "sw1a has an internal port with the gateway address in each VLAN",
        "user1a joint srv1b et srv1a joint user1b (routage par sw1a)": "user1a reaches srv1b and srv1a reaches user1b (routing by sw1a)",
        "Ports, VLAN et types d'interfaces": "Ports, VLANs and interface types",
        """
Sections @@ref:ovsdb@@, @@ref:porttypes@@ et @@ref:vlan@@.

- un port sans `tag` dont la colonne `trunks` est vide : @@{empty:>n'achemine aucun VLAN>>>none|n'achemine que le VLAN 1>>>vlan1|achemine tous les VLAN>>>all|est désactivé>>>disabled}@@
- un port avec `tag=10 trunks=20,30` et sans `vlan_mode` : @@{both:>trunk des VLAN 10, 20 et 30>>>trunk|trunk des VLAN 20 et 30, le VLAN 10 sans étiquette>>>native|port d'accès du VLAN 10, trunks ignoré>>>access|refusé : erreur de configuration>>>error}@@
- le type de l'interface qui donne au switch une adresse IP dans un VLAN : @@{type:>system>>>system|patch>>>patch|internal>>>internal|vxlan>>>vxlan}@@
- le numéro OpenFlow (colonne `ofport`) de l'interface qui porte le nom du pont (`br0`) : @@{local:[0-9]+}@@
""": """
Sections @@ref:ovsdb@@, @@ref:porttypes@@ and @@ref:vlan@@.

- a port without `tag` whose `trunks` column is empty: @@{empty:>carries no VLAN>>>none|carries VLAN 1 only>>>vlan1|carries every VLAN>>>all|is disabled>>>disabled}@@
- a port with `tag=10 trunks=20,30` and no `vlan_mode`: @@{both:>trunk of VLANs 10, 20 and 30>>>trunk|trunk of VLANs 20 and 30, VLAN 10 untagged>>>native|access port of VLAN 10, trunks ignored>>>access|refused: configuration error>>>error}@@
- the type of the interface that gives the switch an IP address in a VLAN: @@{type:>system>>>system|patch>>>patch|internal>>>internal|vxlan>>>vxlan}@@
- the OpenFlow number (`ofport` column) of the interface bearing the name of the bridge (`br0`): @@{local:[0-9]+}@@
""",
        """
**Indice 1.** Les deux premières réponses sont dans la section @@ref:vlan@@ : le tableau des colonnes et
le paragraphe sur `vlan_mode` qui le suit. Le type est dans le tableau de la section @@ref:porttypes@@.
Le numéro se lit sur `sw1a`, dans la colonne `ofport` de l'interface `br0` (section @@ref:ovsdb@@).
""": """
**Hint 1.** The first two answers are in section @@ref:vlan@@: the table of the columns and the
paragraph on `vlan_mode` that follows it. The type is in the table of section @@ref:porttypes@@. The
number is read on `sw1a`, in the `ofport` column of the interface `br0` (section @@ref:ovsdb@@).
""",
        """
**Indice 2.**

- Pour le premier port, cherchez la ligne du tableau où aucune des deux colonnes n'est remplie.
- Pour le deuxième, ne vous arrêtez pas à la ligne du tableau qui a `tag` et `trunks` : elle a aussi un
  `vlan_mode`. Le cas où il manque est décrit juste après le tableau.
- `ofport` est une colonne de la table Interface, pas de la table Port : `ovs-vsctl get port br0 ofport`
  est refusé.
""": """
**Hint 2.**

- For the first port, look for the row of the table where neither of the two columns is filled.
- For the second one, do not stop at the row of the table that has `tag` and `trunks`: it also has a
  `vlan_mode`. The case where it is missing is described just after the table.
- `ofport` is a column of the Interface table, not of the Port table: `ovs-vsctl get port br0 ofport` is
  refused.
""",
        """
**Indice 3.** Sur `sw1a`, la première commande donne le numéro demandé ; dans la seconde, la ligne
`type:` de vos ports `gw-users` et `gw-servers`, qui portent les adresses, donne le type :

```
ovs-vsctl get interface br0 ofport
ovs-vsctl show
```

Les deux autres réponses se lisent dans la section @@ref:vlan@@ : la deuxième ligne du tableau, puis la
phrase qui commence par « Sans `vlan_mode` ».
""": """
**Hint 3.** On `sw1a`, the first command gives the number asked for; in the second one, the `type:`
line of your ports `gw-users` and `gw-servers`, which hold the addresses, gives the type:

```
ovs-vsctl get interface br0 ofport
ovs-vsctl show
```

The two other answers are read in section @@ref:vlan@@: the second row of the table, then the sentence
that begins with "Without `vlan_mode`".
""",
        "un trunk sans liste": "a trunk without a list",
        "tag et trunks sans vlan_mode": "tag and trunks without vlan_mode",
        "le type internal": "the internal type",
        "le numéro OpenFlow du port LOCAL": "the OpenFlow number of the LOCAL port",
        "Partie 2 — Agrégation de liens et LACP": "Part 2 — Link aggregation and LACP",
        "Relier l'hyperviseur hv2 par deux liens": "Connecting the hypervisor hv2 with two links",
        """
Section @@ref:bond@@. `hv2` est un hyperviseur : sa machine virtuelle `vm2` est sur `eth2`, port du pont
`br0`. Il est relié au switch du data centre `tor2` par deux liens, `eth0` et `eth1`, qui ne sont encore
dans aucun pont. `tor2` (pas de terminal : il est géré par l'équipe réseau) attend un agrégat **LACP
actif**, en mode **`balance-tcp`**, avec des LACPDU **rapides** ; `nas2` est derrière lui.

1. Pourquoi ne faut-il pas ajouter `eth0` et `eth1` à `br0` comme deux ports ordinaires ?
2. Créez sur `hv2` l'agrégat `bond0` de `eth0` et `eth1`, configuré comme celui de `tor2`.
3. Vérifiez avec `ovs-appctl bond/show` et `ovs-appctl lacp/show` ; `vm2` doit joindre `nas2`.
4. Coupez un lien (`ip link set eth1 down` sur `hv2`) : que deviennent l'agrégat et un ping en cours ?
   Remettez-le (`ip link set eth1 up`).
""": """
Section @@ref:bond@@. `hv2` is a hypervisor: its virtual machine `vm2` is on `eth2`, a port of the bridge
`br0`. It is connected to the data centre switch `tor2` by two links, `eth0` and `eth1`, which are not in
any bridge yet. `tor2` (no terminal: it is managed by the network team) expects an **active LACP** bond,
in **`balance-tcp`** mode, with **fast** LACPDUs; `nas2` is behind it.

1. Why must `eth0` and `eth1` not be added to `br0` as two ordinary ports?
2. On `hv2`, create the bond `bond0` of `eth0` and `eth1`, configured like that of `tor2`.
3. Check with `ovs-appctl bond/show` and `ovs-appctl lacp/show`; `vm2` must reach `nas2`.
4. Cut a link (`ip link set eth1 down` on `hv2`): what happens to the bond and to a running ping?
   Bring it back (`ip link set eth1 up`).
""",
        """
**Indice 1.** La commande `add-bond`, les modes, les options de LACP et les deux commandes de
vérification sont dans la section @@ref:bond@@.
""": """
**Hint 1.** The `add-bond` command, the modes, the LACP options and the two commands to check are in
section @@ref:bond@@.
""",
        """
**Indice 2.**

- `cannot create an interface named eth0 because a port named eth0 already exists` : vous avez déjà
  ajouté `eth0` au pont. Retirez-le (`ovs-vsctl del-port br0 eth0`, de même pour `eth1`) avant
  l'agrégat.
- `lacp_status: off` dans `bond/show` : le mode est donné, mais LACP n'est pas activé sur le port. Le
  ping vers `nas2` peut répondre quelques secondes, puis s'arrête.
- `lacp_time: slow` dans `lacp/show` : il manque l'option des LACPDU rapides. Elle va dans la colonne
  `other_config` du port `bond0`.
- Après l'essai de coupure, remettez `eth1` : les deux membres doivent être `enabled`, et
  `current attached` dans `lacp/show`.
""": """
**Hint 2.**

- `cannot create an interface named eth0 because a port named eth0 already exists`: you have already
  added `eth0` to the bridge. Remove it (`ovs-vsctl del-port br0 eth0`, the same for `eth1`) before the
  bond.
- `lacp_status: off` in `bond/show`: the mode is given, but LACP is not enabled on the port. The ping to
  `nas2` may answer for a few seconds, then stops.
- `lacp_time: slow` in `lacp/show`: the option for fast LACPDUs is missing. It goes in the
  `other_config` column of the port `bond0`.
- After the test with the cut link, bring `eth1` back: both members must be `enabled`, and
  `current attached` in `lacp/show`.
""",
        """
**Indice 3.** Sur `hv2`, une seule commande crée l'agrégat ; les deux autres le vérifient :

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
ovs-appctl bond/show bond0
ovs-appctl lacp/show bond0
```

Juste après la création, les membres sont encore `disabled` : relancez les deux vérifications quelques
secondes plus tard. Si `bond0` existe déjà, complétez-le sur place :

```
ovs-vsctl set port bond0 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```
""": """
**Hint 3.** On `hv2`, a single command creates the bond; the two others check it:

```
ovs-vsctl add-bond br0 bond0 eth0 eth1 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
ovs-appctl bond/show bond0
ovs-appctl lacp/show bond0
```

Just after the creation, the members are still `disabled`: run the two checks again a few seconds later.
If `bond0` already exists, complete it in place:

```
ovs-vsctl set port bond0 bond_mode=balance-tcp lacp=active other_config:lacp-time=fast
```
""",
        "un port de hv2 réunit eth0 et eth1": "a port of hv2 joins eth0 and eth1",
        "LACP est négocié avec tor2 sur les deux liens": "LACP is negotiated with tor2 on both links",
        "l'agrégat répartit par flux (balance-tcp)": "the bond shares the load by flow (balance-tcp)",
        "LACP rapide": "fast LACP",
        "vm2 joint nas2 à travers l'agrégat": "vm2 reaches nas2 across the bond",
        "Ce que disent bond/show et lacp/show": "What bond/show and lacp/show say",
        """
Section @@ref:bond@@.

- l'identifiant système LACP (`sys_id`) de `tor2`, le partenaire de votre agrégat : @@{partner:.+}@@
- le mode d'agrégat qui exige LACP : @@{lacp_mode:>active-backup>>>ab|balance-slb>>>slb|balance-tcp>>>tcp}@@
- le nombre de ports OpenFlow (`ovs-ofctl -O OpenFlow13 show br0`) qu'occupe `bond0` : @@{ofports:[0-9]+}@@
""": """
Section @@ref:bond@@.

- the LACP system ID (`sys_id`) of `tor2`, the partner of your bond: @@{partner:.+}@@
- the bond mode that requires LACP: @@{lacp_mode:>active-backup>>>ab|balance-slb>>>slb|balance-tcp>>>tcp}@@
- the number of OpenFlow ports (`ovs-ofctl -O OpenFlow13 show br0`) that `bond0` takes up: @@{ofports:[0-9]+}@@
""",
        """
**Indice 1.** L'identifiant est dans `ovs-appctl lacp/show`, sur `hv2` ; le mode, dans le tableau des
`bond_mode` de la section @@ref:bond@@. Pour les ports OpenFlow, lisez la commande donnée dans la
question et la dernière phrase de la même section.
""": """
**Hint 1.** The system ID is in `ovs-appctl lacp/show`, on `hv2`; the mode, in the table of the
`bond_mode` values of section @@ref:bond@@. For the OpenFlow ports, read the command given in the
question and the last sentence of the same section.
""",
        """
**Indice 2.**

- `lacp/show` montre plusieurs `sys_id` : celui du début et ceux des lignes `actor` sont les vôtres ;
  celui de `tor2` est sur les lignes `partner`.
- Le tableau des modes a une colonne « exige LACP ».
- `ovs-ofctl show br0` ne contient pas le nom `bond0`. `ovs-vsctl show` donne les interfaces de ce
  port : cherchez-les dans la première commande.
""": """
**Hint 2.**

- `lacp/show` prints several `sys_id`: the one at the beginning and those of the `actor` lines are
  yours; the one of `tor2` is on the `partner` lines.
- The table of the modes has a "requires LACP" column.
- `ovs-ofctl show br0` does not contain the name `bond0`. `ovs-vsctl show` gives the interfaces of this
  port: look for them in the first command.
""",
        """
**Indice 3.** Sur `hv2` :

```
ovs-appctl lacp/show bond0 | grep 'partner sys_id'
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

La première commande affiche l'identifiant demandé, le même pour chaque membre. Dans la seconde, chaque
ligne est un port OpenFlow, avec son interface entre parenthèses : comptez les interfaces de `bond0`.
""": """
**Hint 3.** On `hv2`:

```
ovs-appctl lacp/show bond0 | grep 'partner sys_id'
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

The first command prints the system ID asked for, the same for each member. In the second one, each line
is an OpenFlow port, with its interface in parentheses: count the interfaces of `bond0`.
""",
        "l'identifiant système de tor2": "the system ID of tor2",
        "le mode qui exige LACP": "the mode that requires LACP",
        "les ports OpenFlow d'un agrégat": "the OpenFlow ports of a bond",
        "Partie 3 — Overlay VXLAN et Geneve entre hyperviseurs": "Part 3 — VXLAN and Geneve overlay between hypervisors",
        "Relier les machines virtuelles de deux hyperviseurs": "Connecting the virtual machines of two hypervisors",
        """
Sections @@ref:tunnels@@ et @@ref:neutron@@. Deux hyperviseurs, `hv3a` ({hv3a}) et `hv3b` ({hv3b}), sont
dans deux réseaux séparés par le routeur `core3` : c'est le réseau sous-jacent. Chacun héberge une machine
du locataire **rouge** (sur `eth1`) et une du locataire **bleu** (sur `eth2`), toutes dans le même réseau
IP {tenant3}.

| locataire | encapsulation | VNI (clé) | VLAN local sur `hv3a` | VLAN local sur `hv3b` |
|-----------|---------------|-----------|-----------------------|-----------------------|
| rouge | VXLAN | {vr} | {rta} | {rtb} |
| bleu | Geneve | {vb} | {bta} | {btb} |

1. Sur chaque hyperviseur, créez le pont `br-int` avec les ports des machines virtuelles, chacun dans
   le VLAN local de son locataire (`eth0`, l'interface vers `core3`, reste hors du pont).
2. Ajoutez les ports de tunnel `vxlan-red` (VXLAN, clé {vr}) et `geneve-blue` (Geneve, clé {vb}) vers
   l'autre hyperviseur, chacun dans le VLAN local de son locataire. Les rouges doivent se joindre, les
   bleus aussi ; un rouge ne doit jamais joindre un bleu.
3. Capturez sur `core3` (`tcpdump -n -i eth0 udp`) pendant un ping : que voyez-vous ?
4. Un paquet de 1500 octets d'une machine virtuelle passe-t-il (`ping -M do -s {df} ...`) ? Le routeur
   `core3` accepte les trames géantes : portez la MTU de `eth0` des deux hyperviseurs à **{mtu}** et
   vérifiez (section @@ref:mtu@@).
""": """
Sections @@ref:tunnels@@ and @@ref:neutron@@. Two hypervisors, `hv3a` ({hv3a}) and `hv3b` ({hv3b}), are
in two networks separated by the router `core3`: this is the underlay network. Each one hosts a machine
of the **red** tenant (on `eth1`) and one of the **blue** tenant (on `eth2`), all in the same IP network
{tenant3}.

| tenant | encapsulation | VNI (key) | local VLAN on `hv3a` | local VLAN on `hv3b` |
|--------|---------------|-----------|----------------------|----------------------|
| red | VXLAN | {vr} | {rta} | {rtb} |
| blue | Geneve | {vb} | {bta} | {btb} |

1. On each hypervisor, create the bridge `br-int` with the ports of the virtual machines, each in the
   local VLAN of its tenant (`eth0`, the interface towards `core3`, stays out of the bridge).
2. Add the tunnel ports `vxlan-red` (VXLAN, key {vr}) and `geneve-blue` (Geneve, key {vb}) towards the
   other hypervisor, each in the local VLAN of its tenant. The red machines must reach each other, the
   blue ones too; a red machine must never reach a blue one.
3. Capture on `core3` (`tcpdump -n -i eth0 udp`) during a ping: what do you see?
4. Does a 1500-byte packet from a virtual machine get through (`ping -M do -s {df} ...`)? The router
   `core3` accepts jumbo frames: raise the MTU of `eth0` of both hypervisors to **{mtu}** and check
   (section @@ref:mtu@@).
""",
        """
**Indice 1.** La commande d'un port de tunnel et ses options `remote_ip` et `key` sont dans la section
@@ref:encaps@@, le rôle du `tag` posé sur ce port dans la section @@ref:neutron@@, et le test de la MTU
dans la section @@ref:mtu@@.
""": """
**Hint 1.** The command for a tunnel port and its options `remote_ip` and `key` are in section
@@ref:encaps@@, the role of the `tag` set on this port in section @@ref:neutron@@, and the MTU test in
section @@ref:mtu@@.
""",
        """
**Indice 2.**

- D'un hyperviseur à l'autre, seule la clé est la même : `remote_ip` est l'adresse de **l'autre**, et le
  `tag` est le VLAN local, différent de chaque côté.
- Un ping sans réponse : capturez sur `core3`. Le `vni` affiché (en hexadécimal pour Geneve) doit être
  le même dans les deux sens ; si aucun paquet ne part, comparez le `tag` du port de tunnel et celui du
  port de la machine (`ovs-vsctl show`).
- `ping: sendmsg: Message too long` alors que la MTU est corrigée : la machine garde la valeur réduite
  en cache. Videz-le comme l'indique la section @@ref:mtu@@ ; sans le `mount`, la commande répond
  `Read-only file system`.
- Le ping de 1500 octets se perd sans aucun message : un seul hyperviseur a sa nouvelle MTU, et la
  réponse est perdue sur l'autre.
""": """
**Hint 2.**

- From one hypervisor to the other, only the key is the same: `remote_ip` is the address of
  **the other one**, and the `tag` is the local VLAN, different on each side.
- A ping without an answer: capture on `core3`. The `vni` displayed (in hexadecimal for Geneve) must be
  the same in both directions; if no packet leaves, compare the `tag` of the tunnel port and that of the
  port of the machine (`ovs-vsctl show`).
- `ping: sendmsg: Message too long` although the MTU is corrected: the machine keeps the reduced value
  in its cache. Empty it as section @@ref:mtu@@ says; without the `mount`, the command answers
  `Read-only file system`.
- The 1500-byte ping is lost without any message: only one hypervisor has its new MTU, and the reply is
  lost on the other one.
""",
        """
**Indice 3.** Sur `hv3a` :

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
```

Sur `hv3b` :

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```
""": """
**Hint 3.** On `hv3a`:

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rta}
ovs-vsctl add-port br-int eth2 tag={bta}
ovs-vsctl add-port br-int vxlan-red tag={rta} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3b} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={bta} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3b} options:key={vb}
ip link set eth0 mtu {mtu}
```

On `hv3b`:

```
ovs-vsctl add-br br-int
ovs-vsctl add-port br-int eth1 tag={rtb}
ovs-vsctl add-port br-int eth2 tag={btb}
ovs-vsctl add-port br-int vxlan-red tag={rtb} \\
          -- set interface vxlan-red type=vxlan options:remote_ip={hv3a} options:key={vr}
ovs-vsctl add-port br-int geneve-blue tag={btb} \\
          -- set interface geneve-blue type=geneve options:remote_ip={hv3a} options:key={vb}
ip link set eth0 mtu {mtu}
```
""",
        "les tunnels VXLAN et Geneve de {hv} : extrémité et clé": "the VXLAN and Geneve tunnels of {hv}: remote end and key",
        "red3a joint red3b à travers le tunnel": "red3a reaches red3b through the tunnel",
        "blue3a joint blue3b à travers le tunnel": "blue3a reaches blue3b through the tunnel",
        "aucun rouge ne joint un bleu, sur le même hyperviseur ou à travers les tunnels": "no red machine reaches a blue one, on the same hypervisor or through the tunnels",
        "des paquets de 1500 octets passent dans les deux sens (MTU du réseau sous-jacent)": "1500-byte packets get through in both directions (MTU of the underlay network)",
        "Ce que montre la capture": "What the capture shows",
        """
Sections @@ref:encaps@@ et @@ref:mtu@@.

- le port UDP de destination des paquets du locataire rouge, sur `core3` : @@{vxlan_port:[0-9]+}@@
- celui des paquets du locataire bleu : @@{geneve_port:[0-9]+}@@
- le surcoût de l'encapsulation VXLAN sur IPv4, en octets : @@{overhead:[0-9]+}@@
- le nom de l'interface du noyau qu'Open vSwitch a créée sur `hv3a` pour les ports VXLAN (`ip link`) : @@{device:.+}@@
""": """
Sections @@ref:encaps@@ and @@ref:mtu@@.

- the UDP destination port of the packets of the red tenant, on `core3`: @@{vxlan_port:[0-9]+}@@
- that of the packets of the blue tenant: @@{geneve_port:[0-9]+}@@
- the overhead of VXLAN encapsulation over IPv4, in bytes: @@{overhead:[0-9]+}@@
- the name of the kernel interface Open vSwitch created on `hv3a` for the VXLAN ports (`ip link`): @@{device:.+}@@
""",
        """
**Indice 1.** Les deux ports se lisent dans une capture sur `core3` et dans le tableau de la section
@@ref:encaps@@, qui détaille aussi le surcoût. Le nom de l'interface se lit avec `ip link` sur `hv3a` ;
le dernier point de la même section dit à quoi elle sert.
""": """
**Hint 1.** Both ports are read in a capture on `core3` and in the table of section @@ref:encaps@@,
which also details the overhead. The name of the interface is read with `ip link` on `hv3a`; the last
item of the same section says what it is for.
""",
        """
**Indice 2.**

- Lancez `tcpdump` avant le ping. Une ligne se lit `source.port > destination.port` : prenez le nombre
  collé à l'adresse qui suit `>`. Celui de la source varie d'un flux à l'autre.
- Pinguez d'abord entre les machines rouges, puis entre les bleues : la capture nomme l'encapsulation de
  chaque paquet.
- Le surcoût est la somme des quatre en-têtes du tableau. C'est aussi l'écart entre 1500 et la MTU
  annoncée par le *fragmentation needed* de la question précédente.
- Dans `ip link`, écartez `ovs-system`, qui est le datapath, et les ports du pont.
""": """
**Hint 2.**

- Start `tcpdump` before the ping. A line reads `source.port > destination.port`: take the number
  attached to the address after `>`. The one of the source varies from one flow to another.
- Ping between the red machines first, then between the blue ones: the capture names the encapsulation
  of each packet.
- The overhead is the sum of the four headers of the table. It is also the gap between 1500 and the MTU
  announced by the *fragmentation needed* of the previous question.
- In `ip link`, leave out `ovs-system`, which is the datapath, and the ports of the bridge.
""",
        """
**Indice 3.** Sur `core3`, pendant un `ping red3b` lancé depuis `red3a`, puis un `ping blue3b` lancé
depuis `blue3a` :

```
tcpdump -n -i eth0 udp
```

Sur `hv3a`, le nom demandé est entre le numéro et les deux-points :

```
ip link show type vxlan
```

Pour le surcoût, additionnez les en-têtes Ethernet, IP, UDP et VXLAN du tableau de la section
@@ref:encaps@@.
""": """
**Hint 3.** On `core3`, during a `ping red3b` run from `red3a`, then a `ping blue3b` run from `blue3a`:

```
tcpdump -n -i eth0 udp
```

On `hv3a`, the name asked for is between the number and the colon:

```
ip link show type vxlan
```

For the overhead, add up the Ethernet, IP, UDP and VXLAN headers of the table of section @@ref:encaps@@.
""",
        "le port de VXLAN": "the port of VXLAN",
        "le port de Geneve": "the port of Geneve",
        "le surcoût de VXLAN": "the overhead of VXLAN",
        "l'interface VXLAN du noyau": "the VXLAN interface of the kernel",
        "Partie 4 — Pare-feu avec état et suivi de connexions": "Part 4 — Stateful firewall and connection tracking",
        "Un pare-feu avec état sur fw4": "A stateful firewall on fw4",
        """
Sections @@ref:pipeline@@ et @@ref:conntrack@@. Le pont `br0` de `fw4` relie `client4` ({client4}) et
`web4` ({web4}) ; il se comporte pour l'instant en switch classique (`NORMAL`). `web4` a un site web
(port {web}) et `client4` un service sur le port {cport}. Écrivez avec `ovs-ofctl -O OpenFlow13` une
politique **avec état** :

- l'ARP passe ;
- `client4` peut ouvrir des connexions TCP vers le port {web} de `web4`, et pinguer `web4` ;
- `web4` ne peut **rien** ouvrir vers `client4` (ni connexion TCP, ni ping) : seules passent ses
  réponses à ce qu'a ouvert `client4` ;
- tout le reste est jeté.

Utilisez le suivi de connexions et deux tables : la table 0 confie le trafic IP au suivi de connexions,
qui le fait repasser dans la table 1 ; la table 1 décide selon l'état.

1. Trouvez les numéros OpenFlow des ports (`ovs-ofctl -O OpenFlow13 show br0`).
2. Écrivez la table (un fichier et `replace-flows` sont commodes) ; testez avec du vrai trafic (`curl
   http://web4/` depuis `client4`, `curl http://client4:{cport}/` depuis `web4`) et regardez
   `ovs-appctl dpctl/dump-conntrack`.
3. Simulez avec `ofproto/trace ... --ct-next trk,new` un SYN+ACK qui viendrait du port {web} de `web4`
   sans connexion ouverte : passe-t-il ? Passerait-il avec une règle sans état qui autorise ce qui vient
   du port {web} ?
""": """
Sections @@ref:pipeline@@ and @@ref:conntrack@@. The bridge `br0` of `fw4` connects `client4` ({client4})
and `web4` ({web4}); for now it behaves as a classic switch (`NORMAL`). `web4` has a web site (port {web})
and `client4` a service on port {cport}. Write a **stateful** policy with `ovs-ofctl -O OpenFlow13`:

- ARP goes through;
- `client4` can open TCP connections to port {web} of `web4`, and ping `web4`;
- `web4` can open **nothing** towards `client4` (neither a TCP connection nor a ping): only its replies
  to what `client4` opened go through;
- everything else is dropped.

Use the connection tracking and two tables: table 0 hands the IP traffic to the connection tracking,
which sends it through table 1 again; table 1 decides according to the state.

1. Find the OpenFlow numbers of the ports (`ovs-ofctl -O OpenFlow13 show br0`).
2. Write the table (a file and `replace-flows` are handy); test with real traffic (`curl
   http://web4/` from `client4`, `curl http://client4:{cport}/` from `web4`) and look at
   `ovs-appctl dpctl/dump-conntrack`.
3. Simulate with `ofproto/trace ... --ct-next trk,new` a SYN+ACK that would come from port {web} of `web4`
   without an open connection: does it get through? Would it get through with a stateless rule that
   allows what comes from port {web}?
""",
        """
**Indice 1.** La syntaxe des entrées et `replace-flows` sont dans la section @@ref:pipeline@@. L'action
`ct`, les drapeaux de `ct_state` et un schéma de quatre lignes à compléter sont dans la section
@@ref:conntrack@@.
""": """
**Hint 1.** The syntax of the entries and `replace-flows` are in section @@ref:pipeline@@. The `ct`
action, the flags of `ct_state` and a four-line pattern to complete are in section @@ref:conntrack@@.
""",
        """
**Indice 2.**

- Une entrée avec `nw_src` ou `tp_dst` doit nommer le protocole (`ip`, `tcp`, `icmp`). Sinon `ovs-ofctl`
  affiche `normalization changed ofp_match`, oublie l'adresse, et l'entrée laisse tout passer.
- `replace-flows` remplace toute la table ; `add-flows` laisserait l'entrée `priority=0 actions=NORMAL`
  du départ.
- `curl http://web4/` se termine par `Connection timed out` et `dump-conntrack` est vide : la connexion
  n'est pas enregistrée. Relisez les trois formes de l'action `ct` dans la section @@ref:conntrack@@.
- Le sens des connexions se décide sur l'entrée des paquets sans connexion connue : elle n'accepte que
  ce qui part de `client4`. Les réponses de `web4` n'ont pas besoin d'une entrée à elles.
""": """
**Hint 2.**

- An entry with `nw_src` or `tp_dst` must name the protocol (`ip`, `tcp`, `icmp`). Otherwise `ovs-ofctl`
  prints `normalization changed ofp_match`, forgets the address, and the entry lets everything through.
- `replace-flows` replaces the whole table; `add-flows` would leave the initial
  `priority=0 actions=NORMAL` entry.
- `curl http://web4/` ends with `Connection timed out` and `dump-conntrack` is empty: the connection is
  not recorded. Read again the three forms of the `ct` action in section @@ref:conntrack@@.
- The direction of the connections is decided on the entry for the packets without a known connection:
  it only accepts what comes from `client4`. The replies of `web4` do not need an entry of their own.
""",
        """
**Indice 3.** Sur `fw4`, copiez dans `{file}` les quatre lignes du schéma de la section
@@ref:conntrack@@. La ligne qui contient `<ce qui est autorisé>` s'écrit deux fois, avec à cette place :

```
tcp,nw_src={c},nw_dst={w},tp_dst={web}
icmp,nw_src={c},nw_dst={w}
```

Ajoutez deux lignes, pour l'ARP et pour le reste :

```
table=0,priority=200,arp,actions=NORMAL
table=0,priority=0,actions=drop
```

puis chargez le fichier et relisez la table :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-ofctl -O OpenFlow13 dump-flows br0
```

La simulation du SYN+ACK de `web4` ; son sort est sur la dernière ligne `Datapath actions:` :

```
ovs-appctl ofproto/trace br0 \\
  "in_port={port},tcp,nw_src={w},nw_dst={c},tcp_src={web},tcp_dst=40000,tcp_flags=0x012" --ct-next trk,new
```
""": """
**Hint 3.** On `fw4`, copy the four lines of the pattern of section @@ref:conntrack@@ into `{file}`.
The line that contains `<what is allowed>` is written twice, with in this place:

```
tcp,nw_src={c},nw_dst={w},tp_dst={web}
icmp,nw_src={c},nw_dst={w}
```

Add two lines, for ARP and for the rest:

```
table=0,priority=200,arp,actions=NORMAL
table=0,priority=0,actions=drop
```

then load the file and read the table again:

```
ovs-ofctl -O OpenFlow13 replace-flows br0 {file}
ovs-ofctl -O OpenFlow13 dump-flows br0
```

The simulation of the SYN+ACK from `web4`; its fate is on the last `Datapath actions:` line:

```
ovs-appctl ofproto/trace br0 \\
  "in_port={port},tcp,nw_src={w},nw_dst={c},tcp_src={web},tcp_dst=40000,tcp_flags=0x012" --ct-next trk,new
```
""",
        "client4 atteint le site web de web4, le reste étant filtré": "client4 reaches the web site of web4, the rest being filtered",
        "client4 pingue web4, le reste étant filtré": "client4 pings web4, the rest being filtered",
        "web4 n'ouvre rien vers client4 (ni TCP, ni ping)": "web4 opens nothing towards client4 (neither TCP nor ping)",
        "un SYN+ACK de web4 sans connexion ouverte est jeté (trace)": "a SYN+ACK from web4 without an open connection is dropped (trace)",
        "la connexion de client4 vers web4 est enregistrée (commit)": "the connection from client4 to web4 is recorded (commit)",
        "le reste est jeté (trace d'un flux UDP de client4 vers web4)": "the rest is dropped (trace of a UDP flow from client4 to web4)",
        "Les états du suivi de connexions": "The states of the connection tracking",
        """
Section @@ref:conntrack@@.

- l'état (`ct_state`) du premier paquet d'une connexion, après `ct()` : @@{first:>-trk>>>untracked|+trk+est>>>est|+trk+new>>>new|+trk+inv>>>inv}@@
- le drapeau que portent ensuite les paquets de la connexion, dans les deux sens : @@{flag:>rpl>>>rpl|new>>>new|rel>>>rel|est>>>est}@@
- l'argument de l'action `ct` qui fait retenir la connexion par le noyau : @@{commit:.+}@@
""": """
Section @@ref:conntrack@@.

- the state (`ct_state`) of the first packet of a connection, after `ct()`: @@{first:>-trk>>>untracked|+trk+est>>>est|+trk+new>>>new|+trk+inv>>>inv}@@
- the flag the packets of the connection then carry, in both directions: @@{flag:>rpl>>>rpl|new>>>new|rel>>>rel|est>>>est}@@
- the argument of the `ct` action that makes the kernel remember the connection: @@{commit:.+}@@
""",
        """
**Indice 1.** Le tableau des drapeaux de `ct_state` et, avant lui, la liste des formes de l'action `ct`
sont dans la section @@ref:conntrack@@. Vos propres entrées de la table 1 contiennent aussi les trois
réponses.
""": """
**Hint 1.** The table of the `ct_state` flags and, before it, the list of the forms of the `ct` action
are in section @@ref:conntrack@@. Your own entries of table 1 also hold the three answers.
""",
        """
**Indice 2.**

- Pour le premier paquet, demandez-vous ce que le noyau sait de la connexion au moment où il la juge.
- Pour le deuxième, plusieurs drapeaux concernent une connexion enregistrée. Lisez dans le tableau
  lequel vaut dans les deux sens, et non pour les seules réponses.
- Pour le troisième, cherchez ce qui manque à `ct(table=1)` pour que le noyau retienne la connexion.
""": """
**Hint 2.**

- For the first packet, ask yourself what the kernel knows of the connection when it judges the packet.
- For the second one, several flags concern a recorded connection. Read in the table which one holds in
  both directions, and not for the replies only.
- For the third one, look for what `ct(table=1)` lacks for the kernel to remember the connection.
""",
        """
**Indice 3.** Observez les compteurs de vos entrées. Sur `fw4`, avant et après un `curl http://web4/`
lancé depuis `client4` :

```
ovs-ofctl -O OpenFlow13 dump-flows br0
```

Dans la table 1, l'entrée dont `n_packets` augmente d'un seul paquet par connexion a l'état du premier
paquet dans son `ct_state` ; l'argument de son action `ct(…)` est la troisième réponse. L'entrée qui
compte tous les autres paquets, demandes et réponses, porte le drapeau demandé.
""": """
**Hint 3.** Watch the counters of your entries. On `fw4`, before and after a `curl http://web4/` run
from `client4`:

```
ovs-ofctl -O OpenFlow13 dump-flows br0
```

In table 1, the entry whose `n_packets` grows by a single packet per connection has the state of the
first packet in its `ct_state`; the argument of its `ct(…)` action is the third answer. The entry that
counts all the other packets, requests and replies, has the flag asked for.
""",
        "l'état du premier paquet": "the state of the first packet",
        "le drapeau est": "the est flag",
        "l'argument commit": "the commit argument",
        "Partie 5 — Miroir de port et limitation de débit": "Part 5 — Port mirror and rate limiting",
        "Observer h5a, limiter guest5": "Watching h5a, limiting guest5",
        """
Sections @@ref:mirror@@ et @@ref:policing@@. Le pont `br0` de `sw5` est un switch classique.

1. Le poste de sécurité `ids5` (port `eth2`) doit recevoir une copie de tout ce qu'émet et reçoit `h5a`
   (port `eth0`). Créez le miroir, puis vérifiez par une capture sur `ids5` pendant un ping de `h5b` vers
   `h5a`. (Sans miroir, `ids5` ne voit pas ce trafic : le switch connaît les adresses MAC.)
2. L'invité `guest5` (port `eth3`) ne doit pas émettre plus de **{rate} kbit/s** : limitez-le à l'entrée du
   switch, avec une rafale d'un dixième de ce débit. Mesurez avant et après : `iperf3 -c srv5 -p {gport} -u
   -b {sent}k` depuis `guest5` (le débit reçu est à la fin).
""": """
Sections @@ref:mirror@@ and @@ref:policing@@. The bridge `br0` of `sw5` is a classic switch.

1. The security host `ids5` (port `eth2`) must receive a copy of everything `h5a` (port `eth0`) sends
   and receives. Create the mirror, then check with a capture on `ids5` during a ping from `h5b` to
   `h5a`. (Without a mirror, `ids5` does not see this traffic: the switch knows the MAC addresses.)
2. The guest `guest5` (port `eth3`) must not send more than **{rate} kbit/s**: police it on input to the
   switch, with a burst of one tenth of that rate. Measure before and after: `iperf3 -c srv5 -p {gport} -u
   -b {sent}k` from `guest5` (the received rate is at the end).
""",
        """
**Indice 1.** Les colonnes d'un miroir et la transaction qui le crée sont dans la section
@@ref:mirror@@ ; les deux colonnes de la limitation, avec leur commande, dans la section
@@ref:policing@@.
""": """
**Hint 1.** The columns of a mirror and the transaction that creates it are in section @@ref:mirror@@;
the two columns of policing, with their command, in section @@ref:policing@@.
""",
        """
**Indice 2.**

- La capture ne montre que les demandes, ou que les réponses : il manque l'une des deux colonnes
  `select_src_port` et `select_dst_port`. Relisez le miroir avec `ovs-vsctl list mirror`.
- `applying "create" command to table Mirror without --id option will have no effect` : une ligne que le
  pont ne référence pas est aussitôt effacée. `set bridge br0 mirrors=…` va dans la **même**
  transaction.
- `ids5` ne répond plus aux pings une fois le miroir en place : c'est normal, son port ne sert plus
  qu'aux copies.
- `Port does not contain a column whose name matches "ingress_policing_rate"` : la limitation est une
  propriété de l'**interface**.
- Dans `iperf3`, lisez la ligne `receiver` : la ligne `sender` donne toujours le débit envoyé.
""": """
**Hint 2.**

- The capture shows only the requests, or only the replies: one of the two columns `select_src_port` and
  `select_dst_port` is missing. Read the mirror again with `ovs-vsctl list mirror`.
- `applying "create" command to table Mirror without --id option will have no effect`: a row that the
  bridge does not reference is deleted at once. `set bridge br0 mirrors=…` goes in the **same**
  transaction.
- `ids5` no longer answers pings once the mirror is in place: this is normal, its port only serves the
  copies.
- `Port does not contain a column whose name matches "ingress_policing_rate"`: policing is a property of
  the **interface**.
- In `iperf3`, read the `receiver` line: the `sender` line always gives the rate sent.
""",
        """
**Indice 3.** Sur `sw5`, le miroir en une transaction, puis la limitation de `guest5` :

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

Pour vérifier, sur `ids5`, pendant un `ping h5a` lancé depuis `h5b` :

```
tcpdump -n -i eth0 icmp
```
""": """
**Hint 3.** On `sw5`, the mirror in one transaction, then the policing of `guest5`:

```
ovs-vsctl -- --id=@a get port eth0 -- --id=@ids get port eth2 \\
          -- --id=@m create mirror name=span select_src_port=@a select_dst_port=@a output_port=@ids \\
          -- set bridge br0 mirrors=@m
ovs-vsctl set interface eth3 ingress_policing_rate={rate} ingress_policing_burst={burst}
```

To check, on `ids5`, during a `ping h5a` run from `h5b`:

```
tcpdump -n -i eth0 icmp
```
""",
        "un miroir copie vers ids5 ce qu'émet et reçoit h5a": "a mirror copies to ids5 what h5a sends and receives",
        "ids5 voit le ping de h5b vers h5a (capture)": "ids5 sees the ping from h5b to h5a (capture)",
        "l'entrée de guest5 est limitée au débit demandé": "the input of guest5 is policed at the requested rate",
        "le débit que srv5 reçoit de guest5 est limité (iperf3)": "the rate srv5 receives from guest5 is limited (iperf3)",
        "Les unités de la qualité de service": "The units of quality of service",
        """
Sections @@ref:policing@@ et @@ref:htb@@.

- l'unité de `ingress_policing_rate` : @@{policing_unit:>bit/s>>>bps|octets/s>>>Bps|kbit/s>>>kbps|paquets/s>>>pps}@@
- l'unité de `other_config:max-rate` d'une QoS ou d'une file : @@{qos_unit:>kbit/s>>>kbps|Mbit/s>>>mbps|bit/s>>>bps|octets/s>>>Bps}@@
""": """
Sections @@ref:policing@@ and @@ref:htb@@.

- the unit of `ingress_policing_rate`: @@{policing_unit:>bit/s>>>bps|bytes/s>>>Bps|kbit/s>>>kbps|packets/s>>>pps}@@
- the unit of `other_config:max-rate` of a QoS or of a queue: @@{qos_unit:>kbit/s>>>kbps|Mbit/s>>>mbps|bit/s>>>bps|bytes/s>>>Bps}@@
""",
        """
**Indice 1.** Chaque unité est écrite là où la colonne est décrite : la première dans la section
@@ref:policing@@, la seconde dans la section @@ref:htb@@.
""": """
**Hint 1.** Each unit is written where the column is described: the first one in section
@@ref:policing@@, the second one in section @@ref:htb@@.
""",
        """
**Indice 2.**

- OVS confie les deux réglages au noyau, et `tc` les affiche avec leur unité : comparez ce qu'il montre
  au nombre écrit dans la base.
- Dans `tc`, `Kbit` et `Mbit` sont des kbit/s et des Mbit/s.
- Traitez les deux colonnes séparément : elles sont dans deux tables différentes de la base.
""": """
**Hint 2.**

- OVS hands both settings to the kernel, and `tc` prints them with their unit: compare what it shows
  with the number written in the database.
- In `tc`, `Kbit` and `Mbit` are kbit/s and Mbit/s.
- Deal with the two columns separately: they are in two different tables of the database.
""",
        """
**Indice 3.** Sur `sw5`, une fois `guest5` limité, comparez le nombre de la première commande au `rate`
de la seconde :

```
ovs-vsctl get interface eth3 ingress_policing_rate
tc filter show dev eth3 ingress
```

Pour `max-rate`, une fois faite la QoS de la question suivante, comparez de même les `max-rate` de la
base aux `ceil` des classes :

```
ovs-vsctl list queue
tc class show dev eth4
```

Sans elle, lisez dans la section @@ref:htb@@ le point sur `other_config:max-rate`.
""": """
**Hint 3.** On `sw5`, once `guest5` is policed, compare the number of the first command with the `rate`
of the second one:

```
ovs-vsctl get interface eth3 ingress_policing_rate
tc filter show dev eth3 ingress
```

For `max-rate`, once the QoS of the next question is done, compare in the same way the `max-rate` values
of the database with the `ceil` of the classes:

```
ovs-vsctl list queue
tc class show dev eth4
```

Without it, read the item on `other_config:max-rate` in section @@ref:htb@@.
""",
        "l'unité de la limitation": "the unit of policing",
        "l'unité d'une QoS": "the unit of a QoS",
        "Bonus — Files d'attente HTB": "Bonus — HTB queues",
        "Une file d'attente pour h5b": "A queue for h5b",
        """
Section @@ref:htb@@. Sur le port de `srv5` (`eth4`) de `sw5`, créez une QoS `linux-htb` de débit maximal
{maxm} Mbit/s avec deux files : la file 0 ({maxm} Mbit/s) et la file {qid}, limitée à **{qrate} kbit/s**.
Faites passer par la file {qid} le trafic IP émis par `h5b` (une entrée de flux avec `set_queue`), le
reste du trafic restant traité en `NORMAL`. Mesurez : `iperf3 -c srv5 -p {qport} -u -b {qsent}k` depuis
`h5b`, puis depuis `h5a`.
""": """
Section @@ref:htb@@. On the port of `srv5` (`eth4`) of `sw5`, create a `linux-htb` QoS with a maximum rate
of {maxm} Mbit/s and two queues: queue 0 ({maxm} Mbit/s) and queue {qid}, limited to **{qrate} kbit/s**.
Send the IP traffic sent by `h5b` through queue {qid} (a flow entry with `set_queue`), the rest of the
traffic still being processed by `NORMAL`. Measure: `iperf3 -c srv5 -p {qport} -u -b {qsent}k` from
`h5b`, then from `h5a`.
""",
        """
**Indice 1.** La transaction qui crée la QoS et ses files, l'entrée avec `set_queue` et la façon de tout
effacer sont dans la section @@ref:htb@@.
""": """
**Hint 1.** The transaction that creates the QoS and its queues, the entry with `set_queue` and the way
to delete everything are in section @@ref:htb@@.
""",
        """
**Indice 2.**

- Les noms `@q`, `@q0`, `@q1` n'existent que dans la transaction : la QoS, ses deux files et le port se
  règlent en une seule commande.
- Écrivez `ip` devant `nw_src`. Sinon `ovs-ofctl` affiche `normalization changed ofp_match`, oublie
  l'adresse, et toutes les machines passent par la file.
- `h5b` garde tout son débit : regardez `n_packets` de votre entrée (`dump-flows`), puis les compteurs
  de la file (`ovs-appctl qos/show eth4`).
- Une seconde QoS ne remplace pas la première dans la base : avant de recommencer, effacez-la comme
  l'indique la fin de la section.
""": """
**Hint 2.**

- The names `@q`, `@q0`, `@q1` exist only in the transaction: the QoS, its two queues and the port are
  set in a single command.
- Write `ip` before `nw_src`. Otherwise `ovs-ofctl` prints `normalization changed ofp_match`, forgets
  the address, and every machine goes through the queue.
- `h5b` keeps its full rate: look at `n_packets` of your entry (`dump-flows`), then at the counters of
  the queue (`ovs-appctl qos/show eth4`).
- A second QoS does not replace the first one in the database: before starting again, delete it as the
  end of the section says.
""",
        """
**Indice 3.** Sur `sw5` :

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```
""": """
**Hint 3.** On `sw5`:

```
ovs-vsctl -- set port eth4 qos=@q \\
          -- --id=@q create qos type=linux-htb other_config:max-rate={maxr} queues:0=@q0 queues:{qid}=@q1 \\
          -- --id=@q0 create queue other_config:max-rate={maxr} \\
          -- --id=@q1 create queue other_config:max-rate={qbps}
ovs-ofctl -O OpenFlow13 add-flow br0 "{flow}"
```
""",
        "une QoS linux-htb sur le port de srv5, avec une file au débit demandé": "a linux-htb QoS on the port of srv5, with a queue at the requested rate",
        "une entrée de flux envoie le trafic de h5b dans cette file": "a flow entry sends the traffic of h5b into this queue",
        "le débit que srv5 reçoit de h5b est limité (iperf3)": "the rate srv5 receives from h5b is limited (iperf3)",
    },
}
