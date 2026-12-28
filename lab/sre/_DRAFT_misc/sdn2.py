"""SDN 2 lab: OpenFlow pipelines, groups, controller applications and the security of the control
channel (sdn1.py: the basics).

Four independent sites, one subject per part:

1. ``sw1``: a two-table pipeline written with ``ovs-ofctl``: port security (anti-spoofing: port, MAC,
   IP, ARP) in table 0, forwarding by destination MAC in table 1 (``h11``, ``h12``, ``h13``);
2. ``sw2``: a stateless load balancer: a ``select`` group rewrites the virtual IP of ``client2``'s
   requests to ``web2a`` or ``web2b``, the replies are rewritten back;
3. ``sw3a`` / ``sw3b``: two links between the switches, a ``fast_failover`` group on each side that
   moves to the backup link when the primary one goes down (``h3a``, ``h3b``);
4. ``ctl4`` → ``sw4`` (no terminal): the students write their own OS-Ken application, a learning
   switch with a policy (``guest4`` reaches ``srv4`` only), its entries marked with a cookie;
   bonus: ``ctl5`` ↔ ``sw5`` over TLS (certificates, ``ssl:`` target, ``osken-manager --ctl-cert``).

Grading: ``ovs-vsctl`` / ``ovs-ofctl`` (flows, groups) read on the switches, real traffic between the
hosts (ping, the HTTP echo servers of ``lib/server_echo.py``), ``ovs-appctl ofproto/trace`` for the
spoofed packets of part 1 and for the bucket a fast-failover group picks.  The evaluation of part 3
brings the primary link down on both switches (step 2), tests, brings it up (step 4) and tests
again.  The state ``final`` applies the reference solution (``solve_<part>`` one part); every
question ends with its solution, shown to the instructor only.

Image: ``sysreseval/netdev13`` (Open vSwitch 3.5, OS-Ken 3.0 and our ``simple_switch_13``) for the
switches and controllers; base13 for the hosts.
"""

import random
import re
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
    get_flows,
    get_groups,
    get_ovs_state,
    get_ssl,
    get_trace,
    osken_start_cmd,
    ovs_bridge_cmd,
    ovs_policing_cmd,
    ovs_start_cmd,
    table_miss,
    trace_flow,
)
from server_echo_helpers import get_http_echo_burst, install_echo_server
from tls import generate_ca_pem, generate_client_cert_pem, generate_server_cert_pem

default_language = "fr"
tr = make_tr(default_language)

title = tr("SDN 2 : pipelines, groupes et applications de contrôle",
           en="SDN 2: pipelines, groups and controller applications")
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
BROADCAST = "ff:ff:ff:ff:ff:ff"
P1_HOSTS = ("h11", "h12", "h13")
P2_HOSTS = ("client2", "web2a", "web2b")
P3_HOSTS = ("h3a", "h3b")
P4_HOSTS = ("h41", "h42", "guest4", "srv4")
BONUS_HOSTS = ("h51", "h52")
HOSTS = P1_HOSTS + P2_HOSTS + P3_HOSTS + P4_HOSTS + BONUS_HOSTS
SWITCHES = ("sw1", "sw2", "sw3a", "sw3b", "sw4", "sw5")
# the machines with an address on a control network
CONTROL_MACHINES = ("ctl4", "sw4", "ctl5", "sw5")
# the interface of each switch towards each neighbour (fixed by the topology)
SW1_PORTS = {"h11": "eth0", "h12": "eth1", "h13": "eth2"}
SW2_PORTS = {"client2": "eth0", "web2a": "eth1", "web2b": "eth2"}
SW3_PORTS = {"host": "eth0", "primary": "eth1", "backup": "eth2"}  # the same on sw3a and sw3b
SW4_PORTS = {"h41": "eth1", "h42": "eth2", "guest4": "eth3", "srv4": "eth4"}
SW5_PORTS = {"h51": "eth1", "h52": "eth2"}
WEB_PORT = 80
LB_REQUESTS = 12  # both servers among 12 connections: missed with probability 2 / 2**12
GROUP_ID = 1  # the group of the reference solutions (any number is accepted)
# a storm guard on the links of part 3 (a FLOOD between the two switches loops): 2 Mbit/s each way
POLICING_KBPS, POLICING_BURST_KB = 2000, 200
APPS_DIR = "/root/apps"
HUB_APP = f"{APPS_DIR}/hub.py"
STUDENT_APP = f"{APPS_DIR}/policy_switch.py"
CTL5_PKI = "/root/pki"
SW5_PKI = "/etc/openvswitch/pki"
CHOICE_SCOPE = params.EXO_EVAL_SCOPE  # a dropdown answer counts for the instructor only


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # the OpenFlow port numbers (interface -> ofport) of sw1, sw2, sw3a, sw3b, sw4
    ofports1: dict = field(default_factory=dict)
    ofports2: dict = field(default_factory=dict)
    ofports3a: dict = field(default_factory=dict)
    ofports3b: dict = field(default_factory=dict)
    ofports4: dict = field(default_factory=dict)
    # part 4: the cookie every entry of the students' application carries
    cookie4: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        # OpenFlow port numbers outside the course examples (1, 2, 3)
        for name, ports in (("ofports1", SW1_PORTS), ("ofports2", SW2_PORTS), ("ofports3a", SW3_PORTS),
                            ("ofports3b", SW3_PORTS), ("ofports4", SW4_PORTS)):
            setattr(data, name, dict(zip(ports.values(), random.sample(range(5, 49), len(ports)))))
        data.cookie4 = random.randint(0x10000000, 0xFFFFFFFF)
        (data.nets.lan1, data.nets.lan2, data.nets.lan3, data.nets.lan4, data.nets.lan5, data.nets.ctrl4,
         data.nets.ctrl5) = random_ipv4networks(masks=[24] * 7, from_private_network=True,
                                                exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])
        data.ips.h11, data.ips.h12, data.ips.h13 = random_ipv4s(data.nets.lan1, 3)
        data.ips.client2, data.ips.web2a, data.ips.web2b, data.ips.vip2 = random_ipv4s(data.nets.lan2, 4)
        data.ips.h3a, data.ips.h3b = random_ipv4s(data.nets.lan3, 2)
        data.ips.h41, data.ips.h42, data.ips.guest4, data.ips.srv4 = random_ipv4s(data.nets.lan4, 4)
        data.ips.h51, data.ips.h52 = random_ipv4s(data.nets.lan5, 2)
        data.ips.ctl4, data.ips.sw4 = random_ipv4s(data.nets.ctrl4, 2)
        data.ips.ctl5, data.ips.sw5 = random_ipv4s(data.nets.ctrl5, 2)
        names = HOSTS + ("vip2",)
        for name, mac in zip(names, random_mac_address(prefix=MAC_PREFIX, n=len(names))):
            setattr(data.macs, name, mac)
        return data

    # -- derived values ------------------------------------------------------------------------

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def mac(self, name: str) -> str:
        return str(getattr(self.macs, name)).replace("-", ":").lower()

    def ofport1(self, host: str) -> int:
        return self.ofports1[SW1_PORTS[host]]

    def ofport2(self, host: str) -> int:
        return self.ofports2[SW2_PORTS[host]]

    def ofport3(self, switch: str, role: str) -> int:
        """The OpenFlow number of the port *role* (host, primary, backup) of sw3a / sw3b."""
        return (self.ofports3a if switch == "sw3a" else self.ofports3b)[SW3_PORTS[role]]

    def ofport4(self, host: str) -> int:
        return self.ofports4[SW4_PORTS[host]]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

_LINKS = {
    # network: {machine: interface}
    "sw1_h11": {"sw1": 0, "h11": 0},
    "sw1_h12": {"sw1": 1, "h12": 0},
    "sw1_h13": {"sw1": 2, "h13": 0},
    "sw2_client2": {"sw2": 0, "client2": 0},
    "sw2_web2a": {"sw2": 1, "web2a": 0},
    "sw2_web2b": {"sw2": 2, "web2b": 0},
    "sw3a_h3a": {"sw3a": 0, "h3a": 0},
    "sw3b_h3b": {"sw3b": 0, "h3b": 0},
    "link3p": {"sw3a": 1, "sw3b": 1},
    "link3s": {"sw3a": 2, "sw3b": 2},
    "ctrl4": {"ctl4": 0, "sw4": 0},
    "sw4_h41": {"sw4": 1, "h41": 0},
    "sw4_h42": {"sw4": 2, "h42": 0},
    "sw4_guest4": {"sw4": 3, "guest4": 0},
    "sw4_srv4": {"sw4": 4, "srv4": 0},
    "ctrl5": {"ctl5": 0, "sw5": 0},
    "sw5_h51": {"sw5": 1, "h51": 0},
    "sw5_h52": {"sw5": 2, "h52": 0},
}

HUB_SOURCE = '''"""A hub: every packet reaches the controller, which floods it (PACKET_OUT).

Run it in the background:
    setsid -f osken-manager --log-file /var/log/osken-manager.log /root/apps/hub.py
Copy it to /root/apps/policy_switch.py to write your own application.
"""
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ethernet, packet
from os_ken.ofproto import ofproto_v1_3


class Hub(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def add_flow(self, datapath, priority, match, actions, cookie=0, idle_timeout=0):
        """Install a flow entry: match -> actions (an empty list of actions drops)."""
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        datapath.send_msg(parser.OFPFlowMod(datapath=datapath, priority=priority, match=match,
                                            instructions=inst, cookie=cookie, idle_timeout=idle_timeout))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """A switch has connected: its table-miss entry sends everything to the controller."""
        datapath = ev.msg.datapath
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, parser.OFPMatch(), actions)
        self.logger.info("switch %016x connected", datapath.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """A packet no entry has taken: flood it."""
        msg = ev.msg
        datapath = msg.datapath
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]
        eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        self.logger.info("packet in: port %s, %s -> %s", in_port, eth.src, eth.dst)
        actions = [parser.OFPActionOutput(ofp.OFPP_FLOOD)]
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
                                              actions=actions, data=data))
'''

POLICY_SOURCE = '''"""A learning switch with a policy: guest4 reaches srv4 only (lab SDN 2, part 4)."""
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ethernet, packet
from os_ken.ofproto import ofproto_v1_3

COOKIE = {cookie:#x}
GUEST = "{guest}"
FORBIDDEN = {{"{h41}", "{h42}"}}  # what GUEST must not reach (nor be reached from)
LEARNED_PRIORITY = 10
POLICY_PRIORITY = 20
IDLE_TIMEOUT = 120


class PolicySwitch(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {{}}  # {{dpid: {{mac: port}}}}

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0):
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        datapath.send_msg(parser.OFPFlowMod(datapath=datapath, priority=priority, match=match,
                                            instructions=inst, cookie=COOKIE, idle_timeout=idle_timeout))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, parser.OFPMatch(), actions)
        self.logger.info("switch %016x connected", datapath.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]
        eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        src, dst = eth.src, eth.dst
        table = self.mac_to_port.setdefault(datapath.id, {{}})
        if table.get(src) != in_port:
            self.logger.info("learned %s on port %s", src, in_port)
        table[src] = in_port
        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
        if (src == GUEST and dst in FORBIDDEN) or (dst == GUEST and src in FORBIDDEN):
            self.add_flow(datapath, POLICY_PRIORITY, match, [], idle_timeout=IDLE_TIMEOUT)
            self.logger.info("policy: %s -> %s dropped", src, dst)
            return
        out_port = table.get(dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            self.add_flow(datapath, LEARNED_PRIORITY, match, actions, idle_timeout=IDLE_TIMEOUT)
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
                                              actions=actions, data=data))
'''


class NetScheme(NetScheme0):
    _machine_specs = {
        "sw1": {**SDN, "color": "lightblue"},
        "h11": {"color": "lightgreen"},
        "h12": {"color": "lightgreen"},
        "h13": {"color": "lightgreen"},
        "sw2": {**SDN, "color": "lightblue"},
        "client2": {"color": "lightgreen"},
        "web2a": {"color": "khaki"},
        "web2b": {"color": "khaki"},
        "sw3a": {**SDN, "color": "lightblue"},
        "sw3b": {**SDN, "color": "lightblue"},
        "h3a": {"color": "lightgreen"},
        "h3b": {"color": "lightgreen"},
        "ctl4": {**SDN, "color": "orange"},
        "sw4": {**SDN, "color": "lightblue", "allow_connection": False},
        "h41": {"color": "lightgreen"},
        "h42": {"color": "lightgreen"},
        "guest4": {"color": "lightgrey"},
        "srv4": {"color": "khaki"},
        "ctl5": {**SDN, "color": "orange"},
        "sw5": {**SDN, "color": "lightblue"},
        "h51": {"color": "lightgreen"},
        "h52": {"color": "lightgreen"},
    }
    _network_specs = {net: {"mode": "cable", "color": "orange" if net.startswith("ctrl") else "lightgrey"}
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
            + info_subtitle(tr("Rappels"), tag="recap")
            + tr("""

Ce TP suit le TP SDN 1 (OpenFlow, Open vSwitch, contrôleurs, API REST). L'essentiel :

- un switch OpenFlow a des **tables de flux** ; une **entrée** a un *match*, une **priorité**, des
  **instructions** (actions, aller à une autre table, compteur de débit), des compteurs, un *cookie* ;
- la plus prioritaire des entrées qui correspondent gagne ; un paquet que rien ne prend est jeté, sauf
  entrée **table-miss** (priorité 0, aucun champ) ;
- un pont Open vSwitch en mode `secure` n'applique que les entrées installées ; en mode `standalone`
  sans contrôleur, il a une entrée `priority=0 actions=NORMAL` (switch classique) ;
- les commandes : `ovs-ofctl -O OpenFlow13 add-flow br0 "<entrée>"`, `add-flows br0 fichier`,
  `replace-flows br0 fichier`, `dump-flows br0`, `del-flows br0` ; `ovs-appctl ofproto/trace br0
  "<paquet>"` simule un paquet et donne son verdict (`Datapath actions:`) ;
- un contrôleur OS-Ken s'écrit en Python et se lance par `osken-manager` ; les switchs s'y connectent
  sur le port 6653.
""")
            + info_subtitle(tr("Le pipeline OpenFlow"), tag="pipeline")
            + info_subtitle(tr("Plusieurs tables"), level=2, tag="tables")
            + tr("""

Depuis OpenFlow 1.1, un switch a plusieurs tables, numérotées à partir de 0. Tout paquet commence
dans la **table 0** ; l'instruction **`goto_table:N`** le fait continuer dans la table N, qui doit avoir
un numéro **supérieur** (un paquet ne revient jamais en arrière : pas de boucle). Le paquet emporte ses
actions accumulées et peut porter une **métadonnée** de 64 bits (`write_metadata`), qu'une table
suivante compare (`metadata=...`).

Chaque table a sa propre entrée table-miss : un paquet qui n'est pris par aucune entrée de la table 1
est jeté, même si la table 0 l'a accepté.

Découper le traitement en tables évite le produit cartésien des conditions : avec 3 ports et
3 destinations, une seule table qui vérifie à la fois la source et la destination demande 3 × 3 entrées ;
deux tables (« d'où vient-il ? », puis « où va-t-il ? ») en demandent 3 + 3. Les réseaux de production en
ont des dizaines (OpenStack Neutron, OVN, Faucet).

```
table=0,priority=100,in_port=7,actions=goto_table:1
table=1,priority=100,dl_dst=02:00:00:00:00:02,actions=output:9
table=1,priority=0,actions=drop
```

Une entrée écrite sans `table=` va dans la table 0. `dump-flows br0 table=1` n'affiche qu'une table ;
`ofproto/trace` montre le passage d'une table à l'autre (`0. ...`, puis `1. ...`). Open vSwitch a aussi
son extension **`resubmit(,N)`**, qui traite le paquet dans la table N puis revient (et peut remonter
vers une table inférieure) ; `goto_table` est la forme standard.
""")
            + info_subtitle(tr("Exemple : la sécurité des ports"), level=2, tag="portsec")
            + tr("""

Un hôte peut mentir : envoyer des trames avec l'adresse MAC d'un autre (**usurpation de MAC**), des
paquets avec l'adresse IP d'un autre (**usurpation d'IP**), ou des réponses ARP qui associent l'adresse
IP du routeur à sa propre adresse MAC (**empoisonnement ARP**, l'attaque de l'homme du milieu). Un
switch qui connaît chaque hôte peut l'en empêcher : c'est la **sécurité des ports** (*port security*,
les « groupes de sécurité » anti-usurpation d'OpenStack).

Le pipeline classique :

| table | rôle | entrées |
|-------|------|---------|
| 0 : admission | ce qui entre par un port doit venir de l'hôte de ce port | par port : `in_port` + `dl_src` + `nw_src` pour IPv4, `in_port` + `dl_src` + `arp_spa` (+ `arp_sha`) pour ARP, vers `goto_table:1` ; le reste est jeté |
| 1 : acheminement | envoyer vers la destination | par hôte : `dl_dst` vers `output:N` ; `dl_dst=ff:ff:ff:ff:ff:ff` (ARP) vers `FLOOD` ; le reste est jeté |

Les champs ARP : `arp_op` (1 demande, 2 réponse), `arp_spa` / `arp_tpa` (adresses IP de l'émetteur et
de la cible), `arp_sha` / `arp_tha` (adresses MAC). L'action `FLOOD` envoie sur tous les ports sauf
celui d'entrée.

Pour vérifier une table d'admission, rien ne vaut `ofproto/trace` : un hôte honnête ne sait pas
envoyer de paquet usurpé, mais une trace décrit le paquet qu'on veut :

```
ovs-appctl ofproto/trace br0 'in_port=7,icmp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.99,nw_dst=192.0.2.2'
ovs-appctl ofproto/trace br0 'in_port=7,arp,dl_src=02:00:00:00:00:01,dl_dst=ff:ff:ff:ff:ff:ff,arp_spa=192.0.2.99,arp_tpa=192.0.2.2,arp_op=1'
```
""")
            + info_subtitle(tr("Les groupes"), tag="groups")
            + info_subtitle(tr("Types et buckets"), level=2, tag="grouptypes")
            + tr("""

Un **groupe** est une liste de **buckets**, chacun une liste d'actions. Une entrée de flux y envoie ses
paquets par l'action **`group:N`** ; plusieurs entrées peuvent partager un groupe (le changer change
leur comportement à toutes).

| type | ce que fait le groupe | usage |
|------|-----------------------|-------|
| `all` | chaque bucket reçoit une copie du paquet | diffusion, miroir |
| `select` | un seul bucket, choisi par le switch (Open vSwitch : un **hachage** des adresses et des ports du paquet ; poids `weight`) | répartition de charge, ECMP |
| `indirect` | un seul bucket, toujours le même | une action partagée par beaucoup d'entrées (un prochain saut) |
| `fast_failover` | le **premier bucket vivant**, dans l'ordre ; un bucket est vivant si son port surveillé (`watch_port`) est en état de marche | secours sans attendre le contrôleur |

Les commandes (les groupes demandent OpenFlow 1.1 au moins : `-O OpenFlow13`) :

```
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=1,type=select,bucket=output:5,bucket=output:6'
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=2,type=fast_failover,bucket=watch_port:5,actions=output:5,bucket=watch_port:6,actions=output:6'
ovs-ofctl -O OpenFlow13 mod-group br0 'group_id=1,type=select,bucket=output:5'
ovs-ofctl -O OpenFlow13 dump-groups br0          # les groupes (fast_failover s'y écrit ff)
ovs-ofctl -O OpenFlow13 dump-group-stats br0     # les compteurs par bucket
ovs-ofctl -O OpenFlow13 del-groups br0 group_id=1
ovs-ofctl -O OpenFlow13 add-flow br0 'priority=100,in_port=4,actions=group:1'
```

Un bucket accepte les mêmes actions qu'une entrée : `mod_dl_dst:<mac>`, `mod_nw_dst:<ip>` (ou leur forme
standard `set_field:<valeur>->eth_dst`), `output:N`... `add-group` refuse un groupe qui existe déjà :
`mod-group` le remplace.
""")
            + info_subtitle(tr("Répartir la charge sans état"), level=2, tag="lb")
            + tr("""

Un **équilibreur de charge** présente aux clients une **adresse virtuelle** (VIP) et envoie chaque
connexion à l'un des serveurs réels. Avec un groupe `select`, le switch le fait lui-même :

1. une entrée prend ce qui va vers la VIP (`tcp,nw_dst=<VIP>,tp_dst=80`) et l'envoie au groupe ;
2. chaque bucket **réécrit** la destination vers un serveur (adresse MAC et adresse IP) et l'émet vers
   son port ;
3. les réponses du serveur partent avec son adresse à lui : une entrée par serveur réécrit la
   **source** (`mod_dl_src:<MAC de la VIP>`, `mod_nw_src:<VIP>`) avant de les remettre au client, qui
   croit parler à la VIP ; sinon, le client jette ces réponses d'une adresse inconnue.

Le hachage d'Open vSwitch porte sur les adresses et les ports : tous les paquets d'une connexion
(même source, même port source) vont au même serveur, et des connexions différentes se répartissent.
Le switch ne garde **aucun état** : changer le nombre de buckets déplace des connexions en cours, et
les réponses d'un serveur à un client qui l'aurait joint directement sont réécrites elles aussi. Les
vrais équilibreurs gardent l'état des connexions (le suivi de connexions `ct()` d'Open vSwitch, ou une
application du contrôleur).

Reste l'ARP de la VIP : qui répond « VIP est à telle adresse MAC » ? Une entrée statique sur le client
(c'est le cas dans ce TP), une réponse construite par le switch lui-même (des actions `move` / `load`
qui transforment la demande en réponse), ou le contrôleur.
""")
            + info_subtitle(tr("Le secours rapide"), level=2, tag="failover")
            + tr("""

Quand un lien tombe, un contrôleur réactif apprend la panne par un message PORT_STATUS, recalcule et
réinstalle des entrées : des dizaines ou des centaines de millisecondes, et rien ne se fait si le
contrôleur est injoignable. Un groupe **`fast_failover`** met la décision dans le switch : chaque
bucket surveille un port (`watch_port`), le switch prend le premier bucket dont le port est vivant et
bascule **dès que** l'état du port change (perte de porteuse, port administrativement arrêté ; Open
vSwitch sait aussi surveiller un lien par BFD ou CFM).

- Chaque switch décide pour ce qu'**il** émet : pour qu'une conversation survive, chaque extrémité a
  son groupe.
- Si aucun bucket n'est vivant, le paquet est jeté.
- Le premier bucket est le chemin préféré : il est repris dès que son port revient.
- `ofproto/trace` montre le bucket choisi (`-> using bucket 1`, `bucket 0: not live due to port 7`).

Attention aux **boucles** : deux liens entre deux switchs forment une boucle ; une entrée qui diffuse
(`FLOOD`, `ALL`) sur les deux liens fait tourner les trames sans fin (tempête de diffusion). Avec des
entrées explicites (chaque trame vers un seul lien), il n'y a pas de boucle.
""")
            + info_subtitle(tr("Écrire une application de contrôle"), tag="apps")
            + info_subtitle(tr("Le modèle d'OS-Ken"), level=2, tag="osken")
            + tr("""

Une application OS-Ken est une classe Python dérivée de `app_manager.OSKenApp`. Ses méthodes décorées
par **`@set_ev_cls(événement, phase)`** sont appelées quand l'événement arrive :

| événement (`ofp_event.`) | quand |
|--------------------------|-------|
| `EventOFPSwitchFeatures` | un switch vient de se connecter (FEATURES_REPLY) : c'est là qu'on installe les entrées de départ (table-miss...) |
| `EventOFPPacketIn` | un paquet arrive au contrôleur (PACKET_IN) |
| `EventOFPPortStatus` | un port est apparu, a disparu, a changé d'état |
| `EventOFPFlowRemoved` | une entrée a expiré (si elle l'a demandé) |
| `EventOFPErrorMsg` | le switch a refusé un message |

La **phase** (*dispatcher*) dit à quel moment de la vie de la connexion la méthode est appelée :
`HANDSHAKE_DISPATCHER` (échange des HELLO), `CONFIG_DISPATCHER` (le contrôleur attend le
FEATURES_REPLY : c'est la phase de `EventOFPSwitchFeatures`), `MAIN_DISPATCHER` (le fonctionnement
normal : PACKET_IN...), `DEAD_DISPATCHER` (la connexion est perdue).

L'événement porte le message reçu (`ev.msg`), qui porte le switch (`msg.datapath`). Du switch on tire :

| attribut | contenu |
|----------|---------|
| `datapath.id` | le dpid |
| `datapath.ofproto` | les constantes de la version d'OpenFlow (`OFPP_FLOOD`, `OFPP_CONTROLLER`, `OFPIT_APPLY_ACTIONS`...) |
| `datapath.ofproto_parser` | les classes des messages (`OFPMatch`, `OFPFlowMod`, `OFPPacketOut`...) |
| `datapath.send_msg(m)` | envoyer un message au switch |
""")
            + info_subtitle(tr("Construire les messages"), level=2, tag="ofmessages")
            + tr("""

```
parser = datapath.ofproto_parser
match = parser.OFPMatch(in_port=3, eth_src="02:00:00:00:00:01", eth_dst="02:00:00:00:00:02")
match = parser.OFPMatch(eth_type=0x0800, ipv4_src="192.0.2.1", ip_proto=6, tcp_dst=80)
actions = [parser.OFPActionOutput(5)]                    # [] : jeter
actions = [parser.OFPActionSetField(eth_dst="02:00:00:00:00:09"), parser.OFPActionOutput(5)]
inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
inst = [parser.OFPInstructionGotoTable(1)]
datapath.send_msg(parser.OFPFlowMod(datapath=datapath, table_id=0, priority=10, match=match,
                                    instructions=inst, cookie=0x1234, idle_timeout=60))
```

- `OFPMatch` prend les noms d'OpenFlow 1.3 (`eth_src`, `ipv4_dst`, `tcp_dst`...) et leurs
  **prérequis** (`eth_type=0x0800` avant une adresse IPv4, `ip_proto=6` avant un port TCP).
- `OFPFlowMod` ajoute une entrée (`command=ofp.OFPFC_ADD` par défaut ; `OFPFC_DELETE` supprime) ; le
  **`cookie`** est une valeur à vous, qui permet de retrouver vos entrées
  (`ovs-ofctl dump-flows br0 cookie=0x1234/-1`).
- `OFPPacketOut(datapath=..., buffer_id=..., in_port=..., actions=..., data=...)` fait émettre un
  paquet ; avec l'entrée table-miss `OFPCML_NO_BUFFER`, le paquet entier arrive dans `msg.data` et
  repart dans `data`.

Le contenu d'un paquet se lit avec la bibliothèque `os_ken.lib.packet` :

```
from os_ken.lib.packet import packet, ethernet, ipv4, arp
pkt = packet.Packet(msg.data)
eth = pkt.get_protocol(ethernet.ethernet)        # eth.src, eth.dst, eth.ethertype
ip = pkt.get_protocol(ipv4.ipv4)                 # None si ce n'est pas de l'IPv4 ; ip.src, ip.dst
```
""")
            + info_subtitle(tr("Lancer et déboguer"), level=2, tag="run")
            + tr("""

```
setsid -f osken-manager --log-file /var/log/osken-manager.log /root/apps/mon_app.py
```

- `osken-manager` accepte le chemin d'un fichier ou le nom d'un module (`os_ken.app.simple_switch_13`),
  et plusieurs applications à la fois (par exemple la vôtre et `os_ken.app.ofctl_rest`, pour lire les
  tables par l'API REST).
- Ce qu'écrit `self.logger.info(...)` va dans le journal, comme les erreurs : une exception dans une
  méthode est écrite avec sa pile d'appels, et l'application continue avec l'événement suivant.
- Pour recharger une application modifiée, arrêtez `osken-manager` (`kill $(pgrep -f osken-manager)`) et
  relancez-le : le switch se reconnecte de lui-même en quelques secondes. Les entrées installées restent
  (pont `secure`) ; l'événement `EventOFPSwitchFeatures` arrive de nouveau.
- N'en laissez tourner qu'un (`pgrep -a -x osken-manager`) : un second `osken-manager` démarre sans erreur
  et écoute aussi sur le port 6653. Un switch déjà connecté reste avec le premier, et votre nouvelle version
  ne reçoit rien ; un switch qui se connecte va à l'un ou à l'autre.
- Un message refusé par le switch (un prérequis oublié) n'arrête rien : le switch répond par un message
  ERROR, que l'application peut afficher (`EventOFPErrorMsg`).
""")
            + info_subtitle(tr("Sécuriser le canal de contrôle"), tag="security")
            + info_subtitle(tr("OpenFlow sur TLS"), level=2, tag="tls")
            + tr("""

En TCP simple, OpenFlow n'est ni chiffré ni authentifié : qui joint le port 6653 d'un contrôleur peut
s'y présenter comme un switch, et qui se place sur le chemin peut se faire passer pour le contrôleur et
programmer le réseau à sa guise. OpenFlow passe donc sur **TLS**, avec une authentification **mutuelle**
par certificats : le switch vérifie le certificat du contrôleur, le contrôleur celui du switch.

`ovs-pki` gère une petite infrastructure de clés : deux autorités, `controllerca` (signe les certificats
des contrôleurs) et `switchca` (ceux des switchs).

```
ovs-pki --dir=/root/pki init                     # les deux autorités
ovs-pki --dir=/root/pki req+sign ctl controller  # ctl-privkey.pem + ctl-cert.pem
ovs-pki --dir=/root/pki req+sign sw switch       # sw-privkey.pem + sw-cert.pem
```

| où | quoi |
|----|------|
| switch | `ovs-vsctl set-ssl <clé privée> <certificat> <certificat de l'autorité des contrôleurs>`, puis `ovs-vsctl set-controller br0 ssl:<contrôleur>:6653` ; `ovs-vsctl get-ssl` relit la configuration |
| contrôleur | `osken-manager --ctl-privkey <clé> --ctl-cert <certificat> --ca-certs <certificat de l'autorité des switchs> <applications>` : il écoute alors en TLS sur 6653 (et 6633) ; sans `--ca-certs`, il accepte n'importe quel switch |

La clé privée ne quitte pas la machine qui s'en sert : seuls les certificats voyagent (ici, par le
répertoire `/shared`, commun à toutes les machines du projet). Les messages d'erreur des deux côtés
(journal du contrôleur, `/var/log/openvswitch/ovs-vswitchd.log`) disent quelle vérification a échoué.
Le même mécanisme protège OVSDB (`pssl:6640`, `ovs-vsctl --db=ssl:...`).
""")
            + info_subtitle(tr("Plusieurs contrôleurs"), level=2, tag="roles")
            + tr("""

Un contrôleur unique est un point de défaillance. Un pont peut en avoir plusieurs
(`ovs-vsctl set-controller br0 tcp:A:6653 tcp:B:6653`) : il se connecte à tous. Chacun a un **rôle**,
qu'il demande au switch (message ROLE_REQUEST) :

| rôle | droits |
|------|--------|
| `equal` (par défaut, `other` dans OVSDB) | tout : chaque contrôleur reçoit les PACKET_IN et peut modifier les tables |
| `master` | tout ; un seul maître à la fois (le switch fait passer l'ancien en `slave`) |
| `slave` | lecture seule : pas de PACKET_IN, pas de modification des tables |

La colonne `role` de la table `Controller` montre le rôle de chaque connexion. Les contrôleurs
répartis (ONOS, OpenDaylight) élisent entre eux le maître de chaque switch.
""")
            + info_subtitle(tr("Au-delà"), tag="beyond")
            + tr("""

- **OVN** (*Open Virtual Network*) décrit des réseaux logiques (switchs, routeurs, listes d'accès) et
  les compile en pipelines OpenFlow de dizaines de tables, sur les Open vSwitch de chaque hyperviseur.
- **P4** décrit le plan de données lui-même (quels en-têtes analyser, quelles tables, quelles actions)
  et **P4Runtime** remplit ses tables : là où OpenFlow fixe les champs, P4 les laisse définir.
- Les **réseaux d'intention** (ONOS) : l'application décrit le résultat (« relier A et B, avec un
  secours ») et le contrôleur calcule les chemins, les groupes et les entrées.
""")
            + info_subtitle(tr("Dans ce TP"), tag="lab")
            + tr("""

- Les switchs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd` (démarrés pour vous) ;
  leurs interfaces `ethN` n'ont pas d'adresse IP : ce sont leurs ports. Les numéros OpenFlow des ports
  ne sont pas ceux des interfaces : `ovs-ofctl -O OpenFlow13 show br0`.
- Les groupes, `goto_table` et les compteurs de débit demandent `-O OpenFlow13` à `ovs-ofctl`.
- Le répertoire `/shared` est commun à toutes les machines du projet : il sert à copier un fichier
  d'une machine à l'autre.
- Les deux liens de la partie 3 sont limités à {policing} kbit/s dans chaque sens (`ingress_policing_rate`),
  pour qu'une boucle ne sature pas la machine hôte.
- Un contrôleur lancé dans un terminal s'arrête avec ce terminal : lancez-le en arrière-plan
  (`setsid -f osken-manager ...`).
""").format(policing=POLICING_KBPS)
        )

    # -- reference solutions ---------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        lines = ["127.0.0.1\tlocalhost"]
        for name in HOSTS + CONTROL_MACHINES:
            lines.append(f"{d.ip(name)}\t{name}")
        return "\n".join(lines) + "\n"

    def pipeline_flows(self) -> str:
        """The reference pipeline of sw1: admission per port in table 0, forwarding in table 1."""
        d = self.data
        lines = []
        for h in P1_HOSTS:
            port, mac, ip = d.ofport1(h), d.mac(h), d.ip(h)
            lines.append(f"table=0,priority=100,ip,in_port={port},dl_src={mac},nw_src={ip},actions=goto_table:1")
            lines.append(f"table=0,priority=100,arp,in_port={port},dl_src={mac},arp_spa={ip},actions=goto_table:1")
        lines.append("table=0,priority=0,actions=drop")
        for h in P1_HOSTS:
            lines.append(f"table=1,priority=100,dl_dst={d.mac(h)},actions=output:{d.ofport1(h)}")
        lines.append(f"table=1,priority=50,dl_dst={BROADCAST},actions=FLOOD")
        lines.append("table=1,priority=0,actions=drop")
        return "\n".join(lines) + "\n"

    def lb_group(self) -> str:
        d = self.data
        buckets = ",".join(f"bucket=mod_dl_dst:{d.mac(w)},mod_nw_dst:{d.ip(w)},output:{d.ofport2(w)}"
                           for w in ("web2a", "web2b"))
        return f"group_id={GROUP_ID},type=select,{buckets}"

    def lb_flows(self) -> str:
        d = self.data
        vip, vmac, client = d.ip("vip2"), d.mac("vip2"), d.ofport2("client2")
        lines = [f"priority=100,tcp,nw_dst={vip},tp_dst={WEB_PORT},actions=group:{GROUP_ID}"]
        for w in ("web2a", "web2b"):
            lines.append(f"priority=100,tcp,in_port={d.ofport2(w)},nw_src={d.ip(w)},tp_src={WEB_PORT},"
                         f"actions=mod_dl_src:{vmac},mod_nw_src:{vip},output:{client}")
        return "\n".join(lines) + "\n"

    def ff_group(self, switch: str) -> str:
        d = self.data
        primary, backup = d.ofport3(switch, "primary"), d.ofport3(switch, "backup")
        return (f"group_id={GROUP_ID},type=fast_failover,bucket=watch_port:{primary},actions=output:{primary},"
                f"bucket=watch_port:{backup},actions=output:{backup}")

    def ff_flows(self, switch: str) -> str:
        d = self.data
        host, primary, backup = (d.ofport3(switch, r) for r in ("host", "primary", "backup"))
        return (f"priority=100,in_port={host},actions=group:{GROUP_ID}\n"
                f"priority=100,in_port={primary},actions=output:{host}\n"
                f"priority=100,in_port={backup},actions=output:{host}\n")

    def policy_app(self) -> str:
        d = self.data
        return POLICY_SOURCE.format(cookie=d.cookie4, guest=d.mac("guest4"), h41=d.mac("h41"), h42=d.mac("h42"))

    def tls_osken_args(self) -> list:
        return ["--ctl-privkey", f"{CTL5_PKI}/ctl5-privkey.pem", "--ctl-cert", f"{CTL5_PKI}/ctl5-cert.pem",
                "--ca-certs", f"{CTL5_PKI}/cacert.pem", "os_ken.app.simple_switch_13"]

    def tls_switch_cmd(self) -> str:
        d = self.data
        return (f"ovs-vsctl --timeout=5 set-ssl {SW5_PKI}/sw5-privkey.pem {SW5_PKI}/sw5-cert.pem "
                f"{SW5_PKI}/cacert.pem -- set-controller {BRIDGE} ssl:{d.ip('ctl5')}:{OPENFLOW_PORT}")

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

        def ports(ofports):
            return sorted(ofports.items(), key=lambda item: item[1])

        # sw1: secure, empty: nothing passes
        self.cmd("sw1", ovs_bridge_cmd(BRIDGE, ports(d.ofports1), fail_mode="secure"))
        # sw2: a classic switch (standalone: NORMAL), the VIP known by client2 only through a static entry
        self.cmd("sw2", ovs_bridge_cmd(BRIDGE, ports(d.ofports2)))
        self.cmd("client2", f"ip neigh replace {d.ip('vip2')} lladdr {d.mac('vip2')} dev eth0 nud permanent")
        install_echo_server(self, "web2a", ports=(WEB_PORT,))
        install_echo_server(self, "web2b", ports=(WEB_PORT,))
        # sw3a / sw3b: secure, empty; the two links policed (a loop between them stays small)
        for sw, ofports in (("sw3a", d.ofports3a), ("sw3b", d.ofports3b)):
            self.cmd(sw, ovs_bridge_cmd(BRIDGE, ports(ofports), fail_mode="secure"))
            for role in ("primary", "backup"):
                self.cmd(sw, ovs_policing_cmd(SW3_PORTS[role], POLICING_KBPS, POLICING_BURST_KB))
        # sw4: secure, pointed at ctl4, where only the skeleton of an application is given
        self.cmd("sw4", ovs_bridge_cmd(BRIDGE, ports(d.ofports4), fail_mode="secure",
                                       controller=f"tcp:{d.ip('ctl4')}:{OPENFLOW_PORT}")
                 + f" -- set controller {BRIDGE} max_backoff=2000")
        self.file("ctl4", HUB_APP, HUB_SOURCE)
        # sw5: secure, no controller yet (the bonus connects it over TLS)
        self.cmd("sw5", ovs_bridge_cmd(BRIDGE, [(SW5_PORTS[h], None) for h in BONUS_HOSTS], fail_mode="secure"))

    # The solve helpers can be applied again.
    def _solve_part1(self):
        self.file("sw1", "/root/pipeline.flows", self.pipeline_flows())
        self.cmd("sw1", f"ovs-ofctl -O OpenFlow13 replace-flows {BRIDGE} /root/pipeline.flows")

    def _solve_part2(self):
        group = self.lb_group()
        self.file("sw2", "/root/lb.flows", self.lb_flows())
        self.cmd("sw2", f"ovs-ofctl -O OpenFlow13 add-group {BRIDGE} '{group}' 2>/dev/null || "
                        f"ovs-ofctl -O OpenFlow13 mod-group {BRIDGE} '{group}'; "
                        f"ovs-ofctl -O OpenFlow13 add-flows {BRIDGE} /root/lb.flows")

    def _solve_part3(self):
        for sw in ("sw3a", "sw3b"):
            group = self.ff_group(sw)
            self.file(sw, "/root/ff.flows", self.ff_flows(sw))
            self.cmd(sw, f"ip link set {SW3_PORTS['primary']} up; ip link set {SW3_PORTS['backup']} up; "
                         f"ovs-ofctl -O OpenFlow13 add-group {BRIDGE} '{group}' 2>/dev/null || "
                         f"ovs-ofctl -O OpenFlow13 mod-group {BRIDGE} '{group}'; "
                         f"ovs-ofctl -O OpenFlow13 replace-flows {BRIDGE} /root/ff.flows")

    def _solve_part4(self):
        self.file("ctl4", STUDENT_APP, self.policy_app())
        self.cmd("ctl4", osken_start_cmd([STUDENT_APP]), timeout=30)
        self.cmd("sw4", "for i in $(seq 75); do ovs-vsctl --columns=is_connected list controller | grep -q true "
                        "&& break; sleep 0.2; done", step=2, timeout=30)

    def _solve_bonus(self):
        # one authority signs both certificates (ovs-pki would make two: the files play the same parts)
        ca_cert, ca_key = generate_ca_pem("sdn2 lab CA")
        ctl_cert, ctl_key = generate_server_cert_pem(ca_cert, ca_key, "ctl5")
        sw_cert, sw_key = generate_client_cert_pem(ca_cert, ca_key, "sw5")
        for machine, pki, name, cert, key in (("ctl5", CTL5_PKI, "ctl5", ctl_cert, ctl_key),
                                              ("sw5", SW5_PKI, "sw5", sw_cert, sw_key)):
            self.file(machine, f"{pki}/cacert.pem", ca_cert)
            self.file(machine, f"{pki}/{name}-cert.pem", cert)
            self.file(machine, f"{pki}/{name}-privkey.pem", key, permissions=0o600)
        self.cmd("ctl5", osken_start_cmd(self.tls_osken_args()), timeout=30)
        self.cmd("sw5", self.tls_switch_cmd(), step=2)
        self.cmd("sw5", "for i in $(seq 75); do ovs-vsctl --columns=is_connected list controller | grep -q true "
                        "&& break; sleep 0.2; done", step=2, timeout=30)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (le pipeline de sw1)",
                                                  en="Part 1: solution (the pipeline of sw1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (l'équilibreur de sw2)",
                                                  en="Part 2: solution (the load balancer of sw2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (les groupes de secours de sw3a et sw3b)",
                                                  en="Part 3: solution (the fast-failover groups of sw3a and sw3b)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (l'application de ctl4)",
                                                  en="Part 4: solution (the application of ctl4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (sw5 relié à ctl5 en TLS)",
                                                  en="Bonus: solution (sw5 connected to ctl5 over TLS)"))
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
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _int_answer(s):
    text = str(s or "").strip()
    return int(text) if text.isdigit() else None


def _processes(text: str, name: str) -> list:
    """The command lines of the processes *name* in a ``ps -eo args`` output (the program, or the
    script of an interpreter: ``/usr/bin/python3 /usr/bin/osken-manager ...``)."""
    return [line for line in (text or "").splitlines()
            if any(word.rsplit("/", 1)[-1] == name for word in line.split()[:2])]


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
        # part 1: real traffic for the honest hosts, traces for the spoofed packets
        st1 = get_ovs_state(self, "sw1")
        flows1 = get_flows(self, "sw1", BRIDGE)
        pings1 = [eval_ping(self, a, ip(b), count=2, deadline=3, allow_error=True)
                  for a, b in (("h11", "h12"), ("h12", "h13"), ("h13", "h11"))]

        def trace1(port_of, proto, eth_src, eth_dst, ip_src, ip_dst):
            flow = trace_flow(in_port=d.ofport1(port_of), proto=proto, eth_src=eth_src, eth_dst=eth_dst,
                              ip_src=ip_src, ip_dst=ip_dst)
            return get_trace(self, "sw1", BRIDGE, flow)

        # h12 claims the address of h13; h13 claims the MAC (and address) of h11; h11 claims in ARP the
        # address of h12
        t_ip_spoof = trace1("h12", "icmp", mac("h12"), mac("h11"), ip("h13"), ip("h11"))
        t_mac_spoof = trace1("h13", "icmp", mac("h11"), mac("h12"), ip("h11"), ip("h12"))
        t_arp_spoof = trace1("h11", "arp", mac("h11"), BROADCAST, ip("h12"), ip("h13"))
        # part 2
        groups2 = get_groups(self, "sw2", BRIDGE)
        flows2 = get_flows(self, "sw2", BRIDGE)
        served_by = [a["server"] for a in get_http_echo_burst(self, "client2", ip("vip2"), WEB_PORT, count=LB_REQUESTS)]
        # part 3: both links up (1), the primary down on both switches (2-3), up again (4-5)
        groups3 = {sw: get_groups(self, sw, BRIDGE) for sw in ("sw3a", "sw3b")}
        flows3 = {sw: get_flows(self, sw, BRIDGE) for sw in ("sw3a", "sw3b")}
        primary = SW3_PORTS["primary"]

        def traces3(step):
            result = {}
            for sw, src, dst in (("sw3a", "h3a", "h3b"), ("sw3b", "h3b", "h3a")):
                flow = trace_flow(in_port=d.ofport3(sw, "host"), proto="icmp", eth_src=mac(src), eth_dst=mac(dst),
                                  ip_src=ip(src), ip_dst=ip(dst))
                result[sw] = get_trace(self, sw, BRIDGE, flow, step=step)
            return result

        ping3_up = eval_ping(self, "h3a", ip("h3b"), count=3, deadline=4, allow_error=True)
        trace3_up = traces3(1)
        for sw in ("sw3a", "sw3b"):
            self.test(sw, f"ip link set {primary} down; sleep 1", step=2, timeout=10, allow_error=True)
        ping3_down = eval_ping(self, "h3a", ip("h3b"), step=3, count=3, deadline=5, allow_error=True)
        trace3_down = traces3(3)
        for sw in ("sw3a", "sw3b"):
            self.test(sw, f"ip link set {primary} up; sleep 2", step=4, timeout=10, allow_error=True)
        ping3_back = eval_ping(self, "h3a", ip("h3b"), step=5, count=3, deadline=5, allow_error=True)
        trace3_back = traces3(5)
        # part 4: traffic first, then the switch and the controller
        ping4 = {(a, b): eval_ping(self, a, ip(b), count=3, deadline=4, allow_error=True)
                 for a, b in (("h41", "h42"), ("guest4", "srv4"), ("guest4", "h41"), ("guest4", "h42"),
                              ("h41", "srv4"), ("h42", "srv4"))}
        st4 = get_ovs_state(self, "sw4", step=2)
        flows4 = get_flows(self, "sw4", BRIDGE, step=2)
        ps4, _ = self.test("ctl4", "ps -eo args", step=2, allow_error=True)
        # bonus
        st5 = get_ovs_state(self, "sw5", step=2)
        ssl5 = get_ssl(self, "sw5")
        ping5 = eval_ping(self, "h51", ip("h52"), count=3, deadline=4, allow_error=True)
        ps5, _ = self.test("ctl5", "ps -eo args", step=2, allow_error=True)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="2c7281ed84a035a6",
            description=tr("""
Lisez l'onglet **Informations** : il présente les pipelines, les groupes, l'écriture d'une application
OS-Ken et la sécurité du canal de contrôle ; il suppose connues les bases du TP SDN 1. Le TP a quatre
parties indépendantes, chacune sur son propre site, et un bonus sur un cinquième site.

**Les sites et les machines** (tous les noms sont dans `/etc/hosts` ; les ports des switchs n'ont pas
d'adresse IP).

| partie | switch(s) | machines (adresse, adresse MAC) |
|--------|-----------|---------------------------------|
| 1 | `sw1` : pont `br0`, mode `secure`, sans contrôleur, table vide | `h11` {h11} {m_h11} (sur `eth0` de `sw1`) ; `h12` {h12} {m_h12} (`eth1`) ; `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2` : pont `br0`, mode `standalone` (switch classique) | `client2` {client2} {m_client2} (`eth0`) ; `web2a` {web2a} {m_web2a} (`eth1`) et `web2b` {web2b} {m_web2b} (`eth2`), serveurs web ; adresse virtuelle {vip} {m_vip} |
| 3 | `sw3a`, `sw3b` : ponts `br0`, mode `secure`, tables vides ; reliés par `link3p` (`eth1`) et `link3s` (`eth2`) | `h3a` {h3a} {m_h3a} (sur `eth0` de `sw3a`) ; `h3b` {h3b} {m_h3b} (sur `eth0` de `sw3b`) |
| 4 | `sw4` : pont `br0`, mode `secure`, relié au contrôleur `ctl4` ({ctl4}) par `ctrl4` ; pas de terminal | `h41` {h41} {m_h41} (`eth1`) ; `h42` {h42} {m_h42} (`eth2`) ; `guest4` {guest4} {m_guest4} (`eth3`) ; `srv4` {srv4} {m_srv4} (`eth4`) |
| bonus | `sw5` : pont `br0`, mode `secure`, sans contrôleur ; réseau de contrôle `ctrl5` : `sw5` {sw5}, contrôleur `ctl5` {ctl5} | `h51` {h51} (`eth1`) ; `h52` {h52} (`eth2`) |

Les machines d'une partie sont sur le même réseau IP : elles se joignent directement, à travers le
switch.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration, les tables et les groupes des switchs, fait passer du trafic entre
les machines (ping, requêtes HTTP), simule avec `ovs-appctl ofproto/trace` les paquets usurpés de la
partie 1 et, pour la partie 3, **coupe le lien `link3p` quelques secondes** puis le rétablit.
""").format(h11=ip("h11"), h12=ip("h12"), h13=ip("h13"), m_h11=mac("h11"), m_h12=mac("h12"), m_h13=mac("h13"),
            client2=ip("client2"), web2a=ip("web2a"), web2b=ip("web2b"), vip=ip("vip2"),
            m_client2=mac("client2"), m_web2a=mac("web2a"), m_web2b=mac("web2b"), m_vip=mac("vip2"),
            h3a=ip("h3a"), h3b=ip("h3b"), m_h3a=mac("h3a"), m_h3b=mac("h3b"), ctl4=ip("ctl4"),
            h41=ip("h41"), h42=ip("h42"), guest4=ip("guest4"), srv4=ip("srv4"), m_h41=mac("h41"),
            m_h42=mac("h42"), m_guest4=mac("guest4"), m_srv4=mac("srv4"), sw5=ip("sw5"), ctl5=ip("ctl5"),
            h51=ip("h51"), h52=ip("h52"))
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part4` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- Numéros OpenFlow : `sw1` {ofports1} ; `sw2` {ofports2} ; `sw3a` {ofports3a} ; `sw3b` {ofports3b} ;
  `sw4` {ofports4}. Cookie de la partie 4 : `{cookie:#x}`.
- L'évaluation, en cinq étapes : 1. `ovs-vsctl list`, `dump-flows`, `dump-groups`, `get-ssl`, trois
  `ofproto/trace` usurpés sur `sw1`, {requests} requêtes HTTP vers la VIP, les ping des parties 1, 3
  (deux liens), 4 et du bonus, deux traces sur `sw3a` / `sw3b` ; 2. `link3p` arrêté sur `sw3a` et `sw3b`
  (`ip link set eth1 down`), l'état de `sw4` et `sw5`, `ps` sur `ctl4` et `ctl5` ; 3. ping et traces
  sans `link3p` ; 4. `link3p` rétabli ; 5. ping et traces de nouveau.
""").format(ofports1=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports1.items())),
            ofports2=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports2.items())),
            ofports3a=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports3a.items())),
            ofports3b=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports3b.items())),
            ofports4=", ".join(f"`{i}` = {p}" for i, p in sorted(d.ofports4.items())),
            cookie=d.cookie4, requests=LB_REQUESTS)
            ),
        )

        # =====================================================================
        # Partie 1 — un pipeline : la sécurité des ports
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Un pipeline : la sécurité des ports"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Écrire le pipeline de sw1"),
            hash="6197ac7f11d66734",
            description=tr("""
Sections @@ref:tables@@ et @@ref:portsec@@. Le pont `br0` de `sw1` est en mode `secure`, sans contrôleur
et sans aucune entrée : rien ne passe. Écrivez avec `ovs-ofctl -O OpenFlow13` un pipeline de deux
tables :

- **table 0, l'admission** : un paquet IPv4 n'est accepté que s'il entre par le port de son hôte, avec
  l'adresse MAC et l'adresse IP de cet hôte ; une trame ARP, que si elle entre par le port de son hôte,
  avec son adresse MAC, et annonce son adresse IP (`arp_spa`). Ce qui est accepté passe à la table 1
  (`goto_table:1`) ; tout le reste est jeté.
- **table 1, l'acheminement** : chaque trame part vers le port de son adresse MAC de destination
  (`output:N`), une diffusion (`ff:ff:ff:ff:ff:ff`) vers tous les ports sauf celui d'entrée ; rien
  d'autre ne passe. L'action `NORMAL` n'est pas permise.

1. Trouvez les numéros OpenFlow des ports (`ovs-ofctl -O OpenFlow13 show br0`) : ce ne sont pas 1, 2, 3.
2. Écrivez les entrées dans un fichier et chargez-le (`replace-flows`).
3. Vérifiez que `h11`, `h12` et `h13` se pinguent, puis, avec `ovs-appctl ofproto/trace`, que sont
   jetés : un paquet de `h12` qui annonce l'adresse IP de `h13`, un paquet qui entre par le port de
   `h13` avec l'adresse MAC de `h11`, une demande ARP de `h11` qui annonce l'adresse IP de `h12`.
""")
            + hint(tr("""
**Indice 1.** Le tableau des deux tables, avec les champs à comparer pour IPv4 et pour ARP, est dans la
section @@ref:portsec@@, comme les traces d'un paquet usurpé. La syntaxe de `table=` et de `goto_table`
est dans la section @@ref:tables@@.
"""))
            + hint(tr("""
**Indice 2.**

- Il faut deux entrées par hôte dans la table 0, une pour `ip` et une pour `arp`. Sans celle d'`arp`, le
  ping échoue, et la trace d'une demande ARP s'arrête dans la table 0.
- `normalization changed ofp_match` : il manque `ip` devant `nw_src`, ou `arp` devant `arp_spa`. OVS
  oublie l'adresse, et l'entrée accepte tout ce qui vient du port.
- Si la trace est jetée dans la table 1 (`1. No match.`, ou votre entrée de priorité 0), il y manque
  l'entrée de cette destination. N'oubliez pas la diffusion, qui sert à l'ARP.
- Trois pings réussis ne prouvent pas que l'usurpation est arrêtée : faites les trois traces de
  l'énoncé, qui doivent finir par `Datapath actions: drop`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1`, dans `/root/pipeline.flows` :

```
{flows}
```

Remplacez `<h13>` par le numéro du port `eth2` lu dans `show br0`, et `<action>` par l'action que le
tableau de la section @@ref:portsec@@ donne pour une diffusion. Puis :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows
ovs-appctl ofproto/trace br0 \\
           'in_port=eth1,icmp,dl_src={m12},dl_dst={m11},nw_src={ip13},nw_dst={ip11}'
```

Cette trace est celle d'un paquet de `h12` qui annonce l'adresse IP de `h13` : il doit être jeté.
""").format(flows=re.sub(r"(in_port=|output:)%d\b"%d.ofport1("h13"),r"\1<h13>",self.net_scheme.pipeline_flows()).replace("FLOOD","<action>").strip(),
                  m12=d.mac("h12"), m11=d.mac("h11"), ip13=d.ip("h13"), ip11=d.ip("h11")), level=3)
            + instructor(
                tr("""
**Solution.** `/root/pipeline.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows` :

```
{flows}```
""").format(flows=self.net_scheme.pipeline_flows())
            ),
        )
        bridge1 = st1.bridge(BRIDGE)
        secure1 = bridge1 is not None and bridge1.fail_mode == "secure" and not bridge1.controllers
        table0 = [f for f in flows1 if f.table == 0]
        table1 = [f for f in flows1 if f.table == 1]
        no_normal = not any("NORMAL" in f.outputs() for f in flows1)
        pipeline = (secure1 and no_normal and any(1 in f.goto_tables() for f in table0)
                    and any(f.outputs() for f in table1))
        self.add_grade_element(title=no_tr("ps_pipeline"), max_grade=3, grade_part=part1, grade=3 * int(pipeline),
                               description=tr("la table 0 envoie à la table 1, qui achemine sans NORMAL"))
        traffic1 = secure1 and all(pings1)
        self.add_grade_element(title=no_tr("ps_traffic"), max_grade=4, grade_part=part1, grade=4 * int(traffic1),
                               description=tr("h11, h12 et h13 se joignent deux à deux"))
        for name, trace, text in (("ps_ip_spoof", t_ip_spoof, tr("une adresse IP usurpée est jetée")),
                                  ("ps_mac_spoof", t_mac_spoof, tr("une adresse MAC usurpée est jetée")),
                                  ("ps_arp_spoof", t_arp_spoof, tr("une annonce ARP usurpée est jetée"))):
            self.add_grade_element(title=no_tr(name), max_grade=2, grade_part=part1,
                                   grade=2 * int(traffic1 and trace.dropped), description=text)

        q1_answers = {"flood": "flood", "goto": "higher", "ofport": str(d.ofport1("h13"))}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Tables et actions"),
            hash="7dc96d2012121b0d",
            description=tr("""
Sections @@ref:tables@@ et @@ref:portsec@@.

- l'action qui émet sur tous les ports sauf celui d'entrée : @@{flood:>ALL>>>all|IN_PORT>>>in_port|NORMAL>>>normal|FLOOD>>>flood}@@
- vers quelle table une instruction `goto_table` peut-elle envoyer ? @@{goto:>n'importe laquelle>>>any|seulement la table 0>>>zero|seulement une table de numéro supérieur>>>higher|seulement la table suivante>>>next}@@
- le numéro OpenFlow du port de `sw1` relié à `h13` : @@{ofport:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** L'action est nommée sous le tableau de la section @@ref:portsec@@ ; la règle de
`goto_table`, au début de la section @@ref:tables@@. Le numéro du port se lit sur `sw1` avec
`ovs-ofctl -O OpenFlow13 show br0`.
"""))
            + hint(tr("""
**Indice 2.**

- Pour l'action, cherchez celle que porte l'entrée de diffusion de votre table 1.
- Pour `goto_table`, pensez à ce qui empêche un paquet de tourner sans fin d'une table à l'autre.
- Le tableau de la première question dit quelle interface de `sw1` mène à `h13`. Dans `show`, le numéro
  demandé est **devant** la parenthèse.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw1`, le port de `h13` est la ligne `(eth2)` :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

Pour `goto_table`, `parse-flow` vérifie une entrée sans l'installer. Voyez lesquelles sont refusées :

```
for t in 0 1 2 3 7; do
    echo "== de la table 2 vers la table $t"
    ovs-ofctl -O OpenFlow13 parse-flow "table=2,actions=goto_table:$t"
done
```

L'action est écrite dans le paragraphe sur les champs ARP, juste sous le tableau de la section
@@ref:portsec@@.
"""), level=3)
            + instructor(tr("**Réponses.** `FLOOD` ; une table de numéro supérieur ; {ofport}.").format(
                ofport=d.ofport1("h13"))),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        self.add_grade_element(title=no_tr("answer_flood"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(q1.get("flood") == "flood"), description=tr("l'action FLOOD"))
        self.add_grade_element(title=no_tr("answer_goto"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(q1.get("goto") == "higher"), description=tr("goto_table va plus loin"))
        self.add_grade_element(title=no_tr("answer_ofport1"), max_grade=1, grade_part=part1,
                               grade=int(_int_answer(q1.get("ofport")) == d.ofport1("h13")),
                               description=tr("le numéro OpenFlow du port de h13"))

        # =====================================================================
        # Partie 2 — un équilibreur de charge
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Un équilibreur de charge"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Répartir les connexions de client2"),
            hash="e3fcf6275f7d44ce",
            description=tr("""
Sections @@ref:grouptypes@@ et @@ref:lb@@. `web2a` et `web2b` sont deux serveurs web identiques (un
serveur d'écho : `curl http://{web2a}/` répond qui il est et qui vous êtes). Les clients doivent les
joindre par l'**adresse virtuelle** {vip} (adresse MAC {m_vip}), que `client2` connaît par une entrée
ARP statique ; aucune machine ne la porte. `sw2` est pour l'instant un switch classique (mode
`standalone`, entrée `NORMAL`) : gardez-le ainsi pour le reste du trafic.

1. Créez sur `sw2` un groupe de type `select` à deux buckets : l'un réécrit la destination (adresse MAC
   et adresse IP) vers `web2a` et l'émet vers son port, l'autre fait de même vers `web2b`.
2. Envoyez au groupe ce qui va vers la VIP en TCP, port {port}.
3. Réécrivez la source des réponses des deux serveurs, pour que `client2` reçoive des réponses de la
   VIP.
4. Testez plusieurs fois `curl http://{vip}/` depuis `client2` : les deux serveurs doivent répondre.
   Regardez les compteurs des buckets (`dump-group-stats`).
""").format(web2a=ip("web2a"), vip=ip("vip2"), m_vip=mac("vip2"), port=WEB_PORT)
            + hint(tr("""
**Indice 1.** Les commandes sur les groupes et les actions d'un bucket sont dans la section
@@ref:grouptypes@@. Les trois entrées à écrire, une vers la VIP et une par serveur pour les réponses,
sont décrites dans la section @@ref:lb@@.
"""))
            + hint(tr("""
**Indice 2.**

- `OFPBAC_BAD_OUT_GROUP` : l'entrée nomme un groupe qui n'existe pas encore, créez-le d'abord.
  `OFPGMFC_GROUP_EXISTS` : il existe déjà, corrigez-le avec `mod-group`.
- Ajoutez vos entrées avec `add-flows`. `replace-flows` efface l'entrée `NORMAL`, et plus rien ne passe.
- `curl` vers la VIP expire : le bucket oublie l'adresse MAC ou l'adresse IP du serveur, ou les réponses
  ne sont pas réécrites. Une trace dit `no live bucket` pour un groupe `select` même quand il marche :
  testez avec `curl`.
- Une fois les réponses réécrites, un `curl` direct vers `web2a` expire à son tour. C'est normal : le
  switch ne garde aucun état.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw2`, le groupe :

```
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=select,\\
bucket=mod_dl_dst:{ma},mod_nw_dst:{ipa},output:{pa},\\
bucket=mod_dl_dst:{mb},mod_nw_dst:{ipb},output:{pb}"
```

les entrées, dans `/root/lb.flows` :

```
{flows}
```

puis `ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows`. Depuis `client2`, `curl http://{vip}/`
plusieurs fois.
""").format(ma=d.mac("web2a"), ipa=d.ip("web2a"), pa=d.ofport2("web2a"), mb=d.mac("web2b"),
                  ipb=d.ip("web2b"), pb=d.ofport2("web2b"), flows=self.net_scheme.lb_flows().strip(),
                  vip=d.ip("vip2")), level=3)
            + instructor(
                tr("""
**Solution.**

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group}'
cat > /root/lb.flows <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows
```

(`add-flows` ajoute les entrées sans effacer l'entrée `NORMAL` du mode `standalone`, ce que ferait
`replace-flows`.) Effet de bord de l'absence d'état : `client2` ne peut plus joindre `web2a` en direct
sur le port {port}, ses réponses sont réécrites aussi.
""").format(group=self.net_scheme.lb_group(), flows=self.net_scheme.lb_flows(), port=WEB_PORT)
            ),
        )
        server_ports = {str(d.ofport2("web2a")), str(d.ofport2("web2b"))}
        good_groups = {g.group_id for g in groups2.values()
                       if g.type == "select" and len(g.buckets) >= 2
                       and server_ports <= {o for b in g.buckets for o in b.outputs()}}
        self.add_grade_element(title=no_tr("lb_group"), max_grade=3, grade_part=part2, grade=3 * int(bool(good_groups)),
                               description=tr("un groupe select a un bucket vers chaque serveur"))
        to_group = any(set(f.groups()) & good_groups and f.fields().get("ipv4_dst") == ip("vip2") for f in flows2)
        self.add_grade_element(title=no_tr("lb_flow"), max_grade=2, grade_part=part2, grade=2 * int(to_group),
                               description=tr("ce qui va vers la VIP passe par ce groupe"))
        served = (bool(good_groups) and len(served_by) == LB_REQUESTS
                  and all(name in ("web2a", "web2b") for name in served_by))
        self.add_grade_element(title=no_tr("lb_served"), max_grade=4, grade_part=part2, grade=4 * int(served),
                               description=tr("chaque requête vers la VIP reçoit une réponse"))
        both = served and {"web2a", "web2b"} <= set(served_by)
        self.add_grade_element(title=no_tr("lb_both"), max_grade=4, grade_part=part2, grade=4 * int(both),
                               description=tr("les deux serveurs répondent"))

        q2_answers = {"copy": "all", "backup": "fast_failover", "sticky": "hash"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Les types de groupes"),
            hash="e5ff037988d20fe4",
            description=tr("""
Sections @@ref:grouptypes@@ et @@ref:lb@@.

- le type de groupe qui envoie une copie du paquet à chaque bucket : @@{copy:>select>>>select|fast_failover>>>fast_failover|indirect>>>indirect|all>>>all}@@
- le type de groupe qui prend le premier bucket dont le port surveillé est vivant : @@{backup:>all>>>all|select>>>select|fast_failover>>>fast_failover|indirect>>>indirect}@@
- pourquoi tous les paquets d'une connexion vont-ils au même serveur ? @@{sticky:>le switch se souvient de chaque connexion>>>state|le bucket est choisi par un hachage des adresses et des ports du paquet, les mêmes pour toute la connexion>>>hash|les buckets sont pris à tour de rôle>>>round_robin|le serveur renvoie au client un cookie>>>cookie}@@
""")
            + hint(tr("""
**Indice 1.** Les quatre types sont dans le tableau de la section @@ref:grouptypes@@. Le choix du serveur
pour une connexion est expliqué dans la section @@ref:lb@@, juste après les trois étapes de
l'équilibreur.
"""))
            + hint(tr("""
**Indice 2.**

- Pour les deux types, lisez la colonne du milieu : combien de buckets reçoivent le paquet, et comment
  ils sont choisis.
- Pour la dernière, demandez-vous ce que `sw2` retient d'une connexion entre deux paquets, et ce que
  tous ses paquets ont en commun.
"""), level=2)
            + hint(tr("""
**Indice 3.** Depuis `client2`, affichez pour chaque connexion le serveur qui répond et le port source du
client :

```
for i in 1 2 3 4 5 6 7 8; do curl -s http://{vip}/ | grep -E "^SERVER=|CLIENT_PORT"; done
```

Relevez ce qui diffère entre deux connexions quand le serveur change, puis relisez le paragraphe qui
suit les trois étapes dans la section @@ref:lb@@. Pour les deux types, un seul mot de la colonne du
milieu distingue chacun des autres : « copie » pour l'un, « vivant » pour l'autre.
""").format(vip=d.ip("vip2")), level=3)
            + instructor(tr("**Réponses.** `all` ; `fast_failover` ; le hachage des adresses et des ports.")),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        for name, expected, text in (("copy", "all", tr("le type all")),
                                     ("backup", "fast_failover", tr("le type fast_failover")),
                                     ("sticky", "hash", tr("le hachage du select"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                                   grade=int(q2.get(name) == expected), description=text)

        # =====================================================================
        # Partie 3 — le secours rapide
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Le secours rapide"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux liens, un groupe de secours"),
            hash="72d0e94824a339b3",
            description=tr("""
Section @@ref:failover@@. `sw3a` et `sw3b` sont reliés par deux liens : `link3p` (le lien principal,
`eth1` des deux côtés) et `link3s` (le lien de secours, `eth2`). Leurs ponts sont en mode `secure`,
sans entrée : `h3a` et `h3b` ne se joignent pas.

Sur **chacun** des deux switchs :

1. créez un groupe qui émet sur `link3p` tant que ce lien est en marche, sur `link3s` sinon (son type est
   à choisir : section @@ref:grouptypes@@) ;
2. envoyez à ce groupe tout ce qui vient de l'hôte ; remettez à l'hôte ce qui arrive par l'un ou
   l'autre lien. Aucune entrée ne doit diffuser sur les deux liens à la fois (ils forment une boucle).
3. Pinguez `h3b` depuis `h3a` en continu, et coupez `link3p` (`ip link set eth1 down` sur `sw3a`
   **et** sur `sw3b`) : combien de paquets perdus ? Regardez les compteurs (`dump-group-stats`) et une
   trace. Rétablissez le lien (`ip link set eth1 up`).

L'évaluation fait de même : elle coupe `link3p` sur les deux switchs quelques secondes, vérifie que le
trafic passe par `link3s`, puis le rétablit.
""")
            + hint(tr("""
**Indice 1.** Un groupe de secours complet est dans les commandes de la section @@ref:grouptypes@@ ;
`watch_port`, le choix du bucket et ce que montre une trace, dans la section @@ref:failover@@.
"""))
            + hint(tr("""
**Indice 2.**

- Créez le groupe avant l'entrée qui l'utilise, sinon `OFPBAC_BAD_OUT_GROUP`. Sans `watch_port` dans un
  bucket : `fast failover bucket requires watch_port or watch_group`.
- `watch_port` et `output` prennent le numéro OpenFlow du port, qui n'est pas le même sur `sw3a` et sur
  `sw3b`.
- Trois entrées par switch suffisent. Celles qui ne comparent que `in_port` prennent aussi l'ARP.
- Si le ping s'arrête après la coupure, vous n'avez coupé qu'un côté : l'autre switch voit son port
  toujours en marche et continue d'émettre sur `link3p`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Les mêmes commandes sur `sw3a`, puis sur `sw3b` : les trois premières lignes lisent les
numéros OpenFlow du port de l'hôte, du lien principal et du lien de secours.

```
H=$(ovs-vsctl get interface eth0 ofport)
P=$(ovs-vsctl get interface eth1 ofport)
S=$(ovs-vsctl get interface eth2 ofport)
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=fast_failover,\\
bucket=watch_port:$P,actions=output:$P,bucket=watch_port:$S,actions=output:$S"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$H,actions=group:1"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$P,actions=output:$H"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$S,actions=output:$H"
```

Si le groupe existe déjà, écrivez `mod-group` à la place d'`add-group`. Après l'essai,
`ip link set eth1 up` des deux côtés.
"""), level=3)
            + instructor(
                tr("""
**Solution.** Sur `sw3a` :

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_a}'
cat > /root/ff.flows <<EOF
{flows_a}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

Sur `sw3b` :

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_b}'
cat > /root/ff.flows <<EOF
{flows_b}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

La bascule est immédiate : aucun ping perdu quand le lien est coupé des deux côtés.
""").format(group_a=self.net_scheme.ff_group("sw3a"), flows_a=self.net_scheme.ff_flows("sw3a"),
            group_b=self.net_scheme.ff_group("sw3b"), flows_b=self.net_scheme.ff_flows("sw3b"))
            ),
        )

        def ff_ready(sw):
            p, b, h = (str(d.ofport3(sw, r)) for r in ("primary", "backup", "host"))
            ids = {g.group_id for g in groups3[sw].values()
                   if g.type == "fast_failover" and len(g.buckets) >= 2
                   and g.buckets[0].watch_port == p and g.buckets[0].outputs() == [p]
                   and any(x.watch_port == b and x.outputs() == [b] for x in g.buckets[1:])}
            return bool(ids) and any(f.match.get("in_port") == h and set(f.groups()) & ids for f in flows3[sw])

        def uses(traces, role):
            return all(traces[sw].outputs()[-1:] == [str(d.ofport3(sw, role))] for sw in ("sw3a", "sw3b"))

        groups_ok = ff_ready("sw3a") and ff_ready("sw3b")
        self.add_grade_element(title=no_tr("ff_groups"), max_grade=3, grade_part=part3, grade=3 * int(groups_ok),
                               description=tr("chaque switch envoie le trafic de son hôte à un groupe de secours"))
        self.add_grade_element(title=no_tr("ff_normal"), max_grade=3, grade_part=part3,
                               grade=3 * int(groups_ok and ping3_up and uses(trace3_up, "primary")),
                               description=tr("les deux liens en marche : le trafic passe par link3p"))
        self.add_grade_element(title=no_tr("ff_failover"), max_grade=5, grade_part=part3,
                               grade=5 * int(groups_ok and ping3_down and uses(trace3_down, "backup")),
                               description=tr("link3p coupé : le trafic passe par link3s"))
        self.add_grade_element(title=no_tr("ff_restore"), max_grade=2, grade_part=part3,
                               grade=2 * int(groups_ok and ping3_back and uses(trace3_back, "primary")),
                               description=tr("link3p rétabli : le trafic y revient"))

        q3_answers = {"ofport": str(d.ofport3("sw3a", "backup")), "none": "drop", "who": "switch"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Ce que décide le switch"),
            hash="65182c2e27cd9cdb",
            description=tr("""
Section @@ref:failover@@.

- le numéro OpenFlow du port de `sw3a` sur `link3s` : @@{ofport:[0-9]+}@@
- les deux liens sont coupés ; que devient un paquet envoyé au groupe ? @@{none:>il est diffusé sur tous les ports>>>flood|il est envoyé au contrôleur>>>controller|il suit le dernier bucket utilisé>>>last|aucun bucket n'est vivant : il est jeté>>>drop}@@
- qui décide de passer sur le lien de secours ? @@{who:>le contrôleur, prévenu par un PORT_STATUS>>>controller|l'administrateur, avec ovs-ofctl mod-group>>>admin|le switch lui-même, dès que le port surveillé tombe>>>switch|les hôtes, par un nouvel ARP>>>hosts}@@
""")
            + hint(tr("""
**Indice 1.** Le numéro se lit sur `sw3a` avec `ovs-ofctl -O OpenFlow13 show br0`. Les deux autres
réponses sont dans la section @@ref:failover@@ : le premier paragraphe dit qui décide, la liste ce que
devient le paquet.
"""))
            + hint(tr("""
**Indice 2.**

- `link3s` est branché sur `eth2` de `sw3a`. Le numéro demandé est devant la parenthèse, et non le
  chiffre du nom de l'interface.
- Pour le paquet, coupez les deux liens et regardez : le ping dit s'il arrive, une trace dit ce que le
  switch en fait.
- Pour la décision, cherchez qui d'autre que le pont est intervenu pendant votre essai : `sw3a` a-t-il
  un contrôleur ? Avez-vous changé le groupe ?
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw3a`, prenez le nombre qui précède `(eth2)`, puis coupez les deux liens et lisez la
fin de la trace :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
ip link set eth1 down
ip link set eth2 down
ovs-appctl ofproto/trace br0 in_port=eth0
ip link set eth1 up
ip link set eth2 up
```

`ovs-vsctl show` n'affiche aucun contrôleur, et la trace donne pour chaque bucket la raison du choix :
vous savez alors où la décision est prise.
"""), level=3)
            + instructor(tr("**Réponses.** {ofport} ; il est jeté ; le switch lui-même.").format(
                ofport=d.ofport3("sw3a", "backup"))),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        self.add_grade_element(title=no_tr("answer_ofport3"), max_grade=1, grade_part=part3,
                               grade=int(_int_answer(q3.get("ofport")) == d.ofport3("sw3a", "backup")),
                               description=tr("le numéro OpenFlow du port de secours"))
        for name, expected, text in (("none", "drop", tr("plus aucun lien")),
                                     ("who", "switch", tr("la décision du switch"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                                   grade=int(q3.get(name) == expected), description=text)

        # =====================================================================
        # Partie 4 — une application de contrôle
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Votre application de contrôle"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Écrire l'application de ctl4"),
            hash="37dae04de91b6a93",
            description=tr("""
Sections @@ref:osken@@, @@ref:ofmessages@@ et @@ref:run@@. `sw4` est en mode `secure` et cherche son
contrôleur sur `ctl4`, port {port}, où rien ne tourne encore ; vous n'avez pas de terminal sur `sw4`.
Sur `ctl4`, `{hub}` est une application qui marche : un concentrateur (*hub*) qui fait diffuser chaque
paquet par le contrôleur.

1. Lancez `{hub}` (en arrière-plan, avec un journal), pinguez entre les machines et suivez le journal.
2. Copiez-la dans **`{app}`** et faites-en un switch à apprentissage, comme `simple_switch_13` : une
   adresse MAC source apprise sur un port ; une destination connue donne une entrée de flux (le port
   d'entrée et les deux adresses MAC → le port de sortie), les paquets suivants ne passent plus par le
   contrôleur ; une destination inconnue est diffusée.
3. Ajoutez une politique : `guest4` (adresse MAC {m_guest4}) ne doit joindre que `srv4`, et ni `h41`
   ({m_h41}) ni `h42` ({m_h42}) ne doivent le joindre. Pour une paire interdite, votre application
   installe une entrée qui **jette** et ne fait pas suivre le paquet.
4. **Toutes** les entrées que votre application installe, table-miss comprise, portent le cookie
   **`{cookie:#x}`**.
5. Lancez `osken-manager` avec `{app}` et testez : `h41` et `h42` se joignent, joignent `srv4`, `guest4`
   joint `srv4` et rien d'autre.
""").format(port=OPENFLOW_PORT, hub=HUB_APP, app=STUDENT_APP, m_guest4=mac("guest4"), m_h41=mac("h41"),
            m_h42=mac("h42"), cookie=d.cookie4)
            + hint(tr("""
**Indice 1.** Partez de `{hub}`, dont la dernière méthode reçoit les paquets. Les classes des messages et
le `cookie` sont dans la section @@ref:ofmessages@@ ; le lancement, le journal et le rechargement, dans
la section @@ref:run@@.
""").format(hub=HUB_APP))
            + hint(tr("""
**Indice 2.**

- Donnez au cookie sa valeur par défaut dans `add_flow` : l'entrée table-miss, installée par la même
  fonction, la prend aussi.
- Dans la dernière méthode, l'ordre compte : apprendre la source, puis tester la paire interdite, puis
  chercher la destination. Pour une paire interdite, installez une entrée dont la liste d'actions est
  vide et sortez (`return`), sinon la fin de la méthode émet quand même le paquet.
- Si le ping échoue, lisez la fin du journal : une exception y est écrite avec sa ligne, par exemple
  `has no attribute 'mac_to_port'` quand le dictionnaire n'est pas créé dans `__init__`.
- Arrêtez l'ancien `osken-manager` avant de relancer : un second démarre sans erreur, mais `sw4` peut
  rester relié au premier. `pgrep -x osken-manager` ne doit donner qu'un numéro.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ctl4`, `cp {hub} {app}`, puis quatre changements dans la copie. Sous les `import` :

```
COOKIE = {cookie:#x}
GUEST = "{guest}"
FORBIDDEN = ("{h41}", "{h42}")
```

Dans la classe, sous la ligne `OFP_VERSIONS` :

```
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {{}}
```

Dans la ligne `def add_flow`, `cookie=0` devient `cookie=COOKIE`. Dans la dernière méthode, la ligne qui
contient `OFPP_FLOOD` est remplacée par :

```
        src, dst = eth.src, eth.dst
        table = self.mac_to_port.setdefault(datapath.id, {{}})
        table[src] = in_port
        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
        if (src == GUEST and dst in FORBIDDEN) or (dst == GUEST and src in FORBIDDEN):
            self.add_flow(datapath, 20, match, [], idle_timeout=120)
            return
        out_port = table.get(dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            self.add_flow(datapath, 10, match, actions, idle_timeout=120)
```

La fin de la méthode ne change pas. Arrêtez le concentrateur s'il tourne (`pkill -x osken-manager`),
puis :

```
setsid -f osken-manager --log-file /var/log/osken-manager.log {app}
```
""").format(hub=HUB_APP, app=STUDENT_APP, cookie=d.cookie4, guest=d.mac("guest4"), h41=d.mac("h41"),
                  h42=d.mac("h42")), level=3)
            + instructor(
                tr("""
**Solution.** `{app}` :

```
{code}```

puis `setsid -f osken-manager --log-file /var/log/osken-manager.log {app}` sur `ctl4`. La politique est
appliquée par paire d'adresses MAC : la demande ARP de `guest4` est diffusée, mais la réponse de `h41`
tombe sur une entrée qui jette, si bien que `guest4` ne trouve jamais l'adresse MAC de `h41`.
""").format(app=STUDENT_APP, code=self.net_scheme.policy_app())
            ),
        )
        bridge4 = st4.bridge(BRIDGE)
        connected4 = bridge4 is not None and any(c.is_connected for c in bridge4.controllers)
        apps4 = [line for line in _processes(ps4, "osken-manager") if "policy_switch.py" in line]
        running = connected4 and bool(apps4)
        self.add_grade_element(title=no_tr("app_running"), max_grade=2, grade_part=part4, grade=2 * int(running),
                               description=tr("osken-manager tourne avec policy_switch.py, sw4 y est connecté"))
        miss4 = table_miss(flows4)
        self.add_grade_element(title=no_tr("app_table_miss"), max_grade=1, grade_part=part4,
                               grade=int(running and miss4 is not None and "CONTROLLER" in miss4.outputs()
                                         and miss4.cookie == d.cookie4),
                               description=tr("l'entrée table-miss envoie au contrôleur, avec le cookie"))
        mine = [f for f in flows4 if f.cookie == d.cookie4 and f.priority >= 1]
        learned = [f for f in mine if f.outputs() and not {"CONTROLLER", "FLOOD", "NORMAL"} & set(f.outputs())
                   and f.n_packets > 0]
        self.add_grade_element(title=no_tr("app_learning"), max_grade=4, grade_part=part4,
                               grade=4 * int(running and ping4[("h41", "h42")] and len(learned) >= 2),
                               description=tr("h41 et h42 se joignent par des entrées apprises, avec le cookie"))
        policy = (running and ping4[("guest4", "srv4")] and not ping4[("guest4", "h41")]
                  and not ping4[("guest4", "h42")] and any(f.drops for f in mine))
        self.add_grade_element(title=no_tr("app_policy"), max_grade=4, grade_part=part4, grade=4 * int(policy),
                               description=tr("guest4 joint srv4 et seulement lui, par des entrées qui jettent"))
        self.add_grade_element(title=no_tr("app_server"), max_grade=2, grade_part=part4,
                               grade=2 * int(running and ping4[("h41", "srv4")] and ping4[("h42", "srv4")]),
                               description=tr("h41 et h42 joignent srv4"))

        q4_answers = {"event": "packet_in", "phase": "config", "ofport": str(d.ofport4("srv4"))}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Le modèle d'une application"),
            hash="c2694c2321afce03",
            description=tr("""
Sections @@ref:osken@@ et @@ref:run@@.

- l'événement que reçoit l'application quand un paquet arrive au contrôleur : @@{event:>EventOFPSwitchFeatures>>>features|EventOFPPortStatus>>>port_status|EventOFPPacketIn>>>packet_in|EventOFPFlowRemoved>>>flow_removed}@@
- la phase pendant laquelle on reçoit `EventOFPSwitchFeatures` (et on installe la table-miss) : @@{phase:>MAIN_DISPATCHER>>>main|DEAD_DISPATCHER>>>dead|CONFIG_DISPATCHER>>>config|HANDSHAKE_DISPATCHER>>>handshake}@@
- le numéro OpenFlow du port de `sw4` relié à `srv4` (votre application l'apprend) : @@{ofport:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les événements et les phases sont dans le tableau et le paragraphe de la section
@@ref:osken@@ ; `{hub}` montre les deux couples qu'il utilise, au-dessus de ses méthodes. Le numéro du
port est dans le journal du contrôleur.
""").format(hub=HUB_APP))
            + hint(tr("""
**Indice 2.**

- Un décorateur `@set_ev_cls` donne d'abord l'événement, puis la phase. Dans `{hub}`, une méthode écrit
  dans le journal à la connexion d'un switch, l'autre à chaque paquet : cherchez laquelle est laquelle.
- Vous n'avez pas de terminal sur `sw4`, mais le concentrateur écrit pour chaque paquet son port
  d'entrée et ses adresses MAC. Il suffit d'un paquet **envoyé par** `srv4`.
""").format(hub=HUB_APP), level=2)
            + hint(tr("""
**Indice 3.** Faites un ping de `srv4` depuis `h41`, puis sur `ctl4` :

```
grep -A2 "@set_ev_cls" {hub}
grep "{srv} ->" /var/log/osken-manager.log
```

La première commande montre chaque décorateur avec le commentaire de sa méthode. La seconde montre les
paquets envoyés par `srv4` : le numéro demandé suit `port`. Si elle n'affiche rien, votre application a
perdu cette ligne de journal : relancez `{hub}` le temps d'un ping.
""").format(hub=HUB_APP, srv=d.mac("srv4")), level=3)
            + instructor(tr("**Réponses.** `EventOFPPacketIn` ; `CONFIG_DISPATCHER` ; {ofport}.").format(
                ofport=d.ofport4("srv4"))),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        for name, expected, text in (("event", "packet_in", tr("l'événement PACKET_IN")),
                                     ("phase", "config", tr("la phase CONFIG_DISPATCHER"))):
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                                   grade=int(q4.get(name) == expected), description=text)
        self.add_grade_element(title=no_tr("answer_ofport4"), max_grade=1, grade_part=part4,
                               grade=int(_int_answer(q4.get("ofport")) == d.ofport4("srv4")),
                               description=tr("le numéro OpenFlow du port de srv4"))

        # =====================================================================
        # Bonus — OpenFlow sur TLS
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — OpenFlow sur TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Relier sw5 à ctl5 en TLS"),
            hash="4da4d5e1ca651cea",
            description=tr("""
Section @@ref:tls@@. Le pont `br0` de `sw5` est en mode `secure`, sans contrôleur. Reliez-le au
contrôleur `ctl5` par OpenFlow sur **TLS**, avec une authentification mutuelle :

1. créez les certificats (`ovs-pki`, sur `ctl5` par exemple) : un pour le contrôleur, un pour le switch ;
2. copiez sur `sw5` sa clé privée, son certificat et le certificat qui permet de vérifier celui du
   contrôleur (le répertoire `/shared` est commun aux deux machines) ;
3. lancez sur `ctl5` `osken-manager` avec `os_ken.app.simple_switch_13`, sa clé, son certificat et le
   certificat qui permet de vérifier celui des switchs (`--ca-certs`) ;
4. configurez sur `sw5` les fichiers TLS (`set-ssl`) et le contrôleur `ssl:{ctl5}:{port}` ;
5. vérifiez la connexion (`is_connected`) et que `h51` et `h52` se joignent.
""").format(ctl5=ip("ctl5"), port=OPENFLOW_PORT)
            + hint(tr("""
**Indice 1.** Les commandes d'`ovs-pki`, les fichiers que chaque côté reçoit et les options
d'`osken-manager` sont dans la section @@ref:tls@@.
"""))
            + hint(tr("""
**Indice 2.**

- `req+sign` écrit dans le répertoire courant : faites d'abord `cd /root/pki`. Le certificat de chaque
  autorité est `controllerca/cacert.pem` ou `switchca/cacert.pem`.
- Les autorités se croisent : `sw5` reçoit celle qui a signé le certificat de `ctl5`, et `--ca-certs`
  celle qui a signé le certificat de `sw5`.
- Le journal `/var/log/openvswitch/ovs-vswitchd.log` de `sw5` dit ce qui bloque.
  `certificate verify failed` : `sw5` n'a pas la bonne autorité. `unknown ca` : c'est `ctl5` qui n'a pas
  la bonne. `wrong version number` : le contrôleur tourne sans TLS.
- Après une correction, `sw5` attend jusqu'à huit secondes avant de réessayer.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ctl5` :

```
ovs-pki --dir=/root/pki init
cd /root/pki
ovs-pki --dir=/root/pki req+sign ctl5 controller
ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log \\
       --ctl-privkey /root/pki/ctl5-privkey.pem --ctl-cert /root/pki/ctl5-cert.pem \\
       --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
```

Sur `sw5` :

```
mkdir -p /etc/openvswitch/pki
cd /etc/openvswitch/pki
mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem .
ovs-vsctl set-ssl $PWD/sw5-privkey.pem $PWD/sw5-cert.pem $PWD/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

Quelques secondes plus tard, `ovs-vsctl show` affiche `is_connected: true`.
""").format(ctl5=d.ip("ctl5"), port=OPENFLOW_PORT), level=3)
            + instructor(
                tr("""
**Solution.**

```
# ctl5
ovs-pki --dir=/root/pki init
cd /root/pki && ovs-pki --dir=/root/pki req+sign ctl5 controller && ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log --ctl-privkey /root/pki/ctl5-privkey.pem \\
    --ctl-cert /root/pki/ctl5-cert.pem --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
# sw5
mkdir -p /etc/openvswitch/pki && mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem /etc/openvswitch/pki/
ovs-vsctl set-ssl /etc/openvswitch/pki/sw5-privkey.pem /etc/openvswitch/pki/sw5-cert.pem /etc/openvswitch/pki/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

(L'état `solve_bonus` signe les deux certificats par une même autorité, créée en Python : la clé privée
d'un switch reste alors la seule chose à protéger sur `sw5`.)
""").format(ctl5=ip("ctl5"), port=OPENFLOW_PORT)
            ),
        )
        bridge5 = st5.bridge(BRIDGE)
        ssl_target = re.compile(rf"ssl:({re.escape(ip('ctl5'))}|ctl5):({OPENFLOW_PORT}|6633)$")
        tls5 = [c for c in (bridge5.controllers if bridge5 else []) if ssl_target.match(c.target)]
        self.add_grade_element(title=no_tr("tls_ssl"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(ssl5.configured and bool(tls5)),
                               description=tr("sw5 a ses fichiers TLS et un contrôleur ssl: vers ctl5"))
        verifying = [line for line in _processes(ps5, "osken-manager")
                     if all(option in line.split() for option in ("--ctl-privkey", "--ctl-cert", "--ca-certs"))]
        connected5 = (ssl5.configured and any(c.is_connected for c in tls5) and bool(verifying)
                      and bridge5.fail_mode == "secure")
        self.add_grade_element(title=no_tr("tls_connected"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(connected5),
                               description=tr("la connexion TLS est établie, le contrôleur vérifie le certificat du switch"))
        self.add_grade_element(title=no_tr("tls_traffic"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(connected5 and ping5),
                               description=tr("h51 et h52 se joignent à travers le contrôleur"))


_TRANSLATIONS = {
    'en': {
        'SDN 2 : pipelines, groupes et applications de contrôle':
            'SDN 2: pipelines, groups and controller applications',
        'Partie 1 : solution (le pipeline de sw1)':
            'Part 1: solution (the pipeline of sw1)',
        "Partie 2 : solution (l'équilibreur de sw2)":
            'Part 2: solution (the load balancer of sw2)',
        'Partie 3 : solution (les groupes de secours de sw3a et sw3b)':
            'Part 3: solution (the fast-failover groups of sw3a and sw3b)',
        "Partie 4 : solution (l'application de ctl4)":
            'Part 4: solution (the application of ctl4)',
        'Bonus : solution (sw5 relié à ctl5 en TLS)':
            'Bonus: solution (sw5 connected to ctl5 over TLS)',
        'Solution de référence : toutes les parties et le bonus, formulaires remplis.':
            'Reference solution: every part and the bonus, forms filled.',
        """**Sommaire**
""":
            """**Contents**
""",
        'Rappels':
            'Reminders',
        """

Ce TP suit le TP SDN 1 (OpenFlow, Open vSwitch, contrôleurs, API REST). L'essentiel :

- un switch OpenFlow a des **tables de flux** ; une **entrée** a un *match*, une **priorité**, des
  **instructions** (actions, aller à une autre table, compteur de débit), des compteurs, un *cookie* ;
- la plus prioritaire des entrées qui correspondent gagne ; un paquet que rien ne prend est jeté, sauf
  entrée **table-miss** (priorité 0, aucun champ) ;
- un pont Open vSwitch en mode `secure` n'applique que les entrées installées ; en mode `standalone`
  sans contrôleur, il a une entrée `priority=0 actions=NORMAL` (switch classique) ;
- les commandes : `ovs-ofctl -O OpenFlow13 add-flow br0 "<entrée>"`, `add-flows br0 fichier`,
  `replace-flows br0 fichier`, `dump-flows br0`, `del-flows br0` ; `ovs-appctl ofproto/trace br0
  "<paquet>"` simule un paquet et donne son verdict (`Datapath actions:`) ;
- un contrôleur OS-Ken s'écrit en Python et se lance par `osken-manager` ; les switchs s'y connectent
  sur le port 6653.
""":
            """

This lab follows the SDN 1 lab (OpenFlow, Open vSwitch, controllers, REST API). The essentials:

- an OpenFlow switch has **flow tables**; an **entry** has a *match*, a **priority**, **instructions**
  (actions, go to another table, meter), counters, a *cookie*;
- the highest-priority matching entry wins; a packet nothing takes is dropped, unless there is a
  **table-miss** entry (priority 0, no field);
- an Open vSwitch bridge in `secure` mode applies only the installed entries; in `standalone` mode
  without controller, it has an entry `priority=0 actions=NORMAL` (a classic switch);
- the commands: `ovs-ofctl -O OpenFlow13 add-flow br0 "<entry>"`, `add-flows br0 file`,
  `replace-flows br0 file`, `dump-flows br0`, `del-flows br0`; `ovs-appctl ofproto/trace br0
  "<packet>"` simulates a packet and gives its verdict (`Datapath actions:`);
- an OS-Ken controller is written in Python and started by `osken-manager`; the switches connect to
  it on port 6653.
""",
        'Le pipeline OpenFlow':
            'The OpenFlow pipeline',
        'Plusieurs tables':
            'Several tables',
        """

Depuis OpenFlow 1.1, un switch a plusieurs tables, numérotées à partir de 0. Tout paquet commence
dans la **table 0** ; l'instruction **`goto_table:N`** le fait continuer dans la table N, qui doit avoir
un numéro **supérieur** (un paquet ne revient jamais en arrière : pas de boucle). Le paquet emporte ses
actions accumulées et peut porter une **métadonnée** de 64 bits (`write_metadata`), qu'une table
suivante compare (`metadata=...`).

Chaque table a sa propre entrée table-miss : un paquet qui n'est pris par aucune entrée de la table 1
est jeté, même si la table 0 l'a accepté.

Découper le traitement en tables évite le produit cartésien des conditions : avec 3 ports et
3 destinations, une seule table qui vérifie à la fois la source et la destination demande 3 × 3 entrées ;
deux tables (« d'où vient-il ? », puis « où va-t-il ? ») en demandent 3 + 3. Les réseaux de production en
ont des dizaines (OpenStack Neutron, OVN, Faucet).

```
table=0,priority=100,in_port=7,actions=goto_table:1
table=1,priority=100,dl_dst=02:00:00:00:00:02,actions=output:9
table=1,priority=0,actions=drop
```

Une entrée écrite sans `table=` va dans la table 0. `dump-flows br0 table=1` n'affiche qu'une table ;
`ofproto/trace` montre le passage d'une table à l'autre (`0. ...`, puis `1. ...`). Open vSwitch a aussi
son extension **`resubmit(,N)`**, qui traite le paquet dans la table N puis revient (et peut remonter
vers une table inférieure) ; `goto_table` est la forme standard.
""":
            """

Since OpenFlow 1.1, a switch has several tables, numbered from 0. Every packet starts in **table 0**;
the instruction **`goto_table:N`** makes it go on in table N, which must have a **higher** number (a
packet never goes back: no loop). The packet carries its accumulated actions and may carry 64 bits
of **metadata** (`write_metadata`), which a later table compares (`metadata=...`).

Each table has its own table-miss entry: a packet no entry of table 1 takes is dropped, even if
table 0 accepted it.

Splitting the processing into tables avoids the Cartesian product of the conditions: with 3 ports
and 3 destinations, a single table checking both the source and the destination needs 3 × 3
entries; two tables ("where does it come from?", then "where does it go?") need 3 + 3. Production
networks have dozens of them (OpenStack Neutron, OVN, Faucet).

```
table=0,priority=100,in_port=7,actions=goto_table:1
table=1,priority=100,dl_dst=02:00:00:00:00:02,actions=output:9
table=1,priority=0,actions=drop
```

An entry written without `table=` goes into table 0. `dump-flows br0 table=1` shows a single table;
`ofproto/trace` shows the move from one table to the next (`0. ...`, then `1. ...`). Open vSwitch
also has its extension **`resubmit(,N)`**, which processes the packet in table N and then comes back
(and may go back to a lower table); `goto_table` is the standard form.
""",
        'Exemple : la sécurité des ports':
            'Example: port security',
        """

Un hôte peut mentir : envoyer des trames avec l'adresse MAC d'un autre (**usurpation de MAC**), des
paquets avec l'adresse IP d'un autre (**usurpation d'IP**), ou des réponses ARP qui associent l'adresse
IP du routeur à sa propre adresse MAC (**empoisonnement ARP**, l'attaque de l'homme du milieu). Un
switch qui connaît chaque hôte peut l'en empêcher : c'est la **sécurité des ports** (*port security*,
les « groupes de sécurité » anti-usurpation d'OpenStack).

Le pipeline classique :

| table | rôle | entrées |
|-------|------|---------|
| 0 : admission | ce qui entre par un port doit venir de l'hôte de ce port | par port : `in_port` + `dl_src` + `nw_src` pour IPv4, `in_port` + `dl_src` + `arp_spa` (+ `arp_sha`) pour ARP, vers `goto_table:1` ; le reste est jeté |
| 1 : acheminement | envoyer vers la destination | par hôte : `dl_dst` vers `output:N` ; `dl_dst=ff:ff:ff:ff:ff:ff` (ARP) vers `FLOOD` ; le reste est jeté |

Les champs ARP : `arp_op` (1 demande, 2 réponse), `arp_spa` / `arp_tpa` (adresses IP de l'émetteur et
de la cible), `arp_sha` / `arp_tha` (adresses MAC). L'action `FLOOD` envoie sur tous les ports sauf
celui d'entrée.

Pour vérifier une table d'admission, rien ne vaut `ofproto/trace` : un hôte honnête ne sait pas
envoyer de paquet usurpé, mais une trace décrit le paquet qu'on veut :

```
ovs-appctl ofproto/trace br0 'in_port=7,icmp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.99,nw_dst=192.0.2.2'
ovs-appctl ofproto/trace br0 'in_port=7,arp,dl_src=02:00:00:00:00:01,dl_dst=ff:ff:ff:ff:ff:ff,arp_spa=192.0.2.99,arp_tpa=192.0.2.2,arp_op=1'
```
""":
            """

A host can lie: send frames with the MAC address of another one (**MAC spoofing**), packets with the
IP address of another one (**IP spoofing**), or ARP replies that bind the IP address of the router to
its own MAC address (**ARP poisoning**, the man-in-the-middle attack). A switch that knows each host
can prevent it: this is **port security** (OpenStack's anti-spoofing "security groups").

The classic pipeline:

| table | role | entries |
|-------|------|---------|
| 0: admission | what enters through a port must come from the host of that port | per port: `in_port` + `dl_src` + `nw_src` for IPv4, `in_port` + `dl_src` + `arp_spa` (+ `arp_sha`) for ARP, towards `goto_table:1`; the rest is dropped |
| 1: forwarding | send towards the destination | per host: `dl_dst` towards `output:N`; `dl_dst=ff:ff:ff:ff:ff:ff` (ARP) towards `FLOOD`; the rest is dropped |

The ARP fields: `arp_op` (1 request, 2 reply), `arp_spa` / `arp_tpa` (IP addresses of the sender and
of the target), `arp_sha` / `arp_tha` (MAC addresses). The `FLOOD` action sends on every port but
the input one.

To check an admission table, nothing beats `ofproto/trace`: an honest host cannot send a spoofed
packet, but a trace describes whatever packet you want:

```
ovs-appctl ofproto/trace br0 'in_port=7,icmp,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02,nw_src=192.0.2.99,nw_dst=192.0.2.2'
ovs-appctl ofproto/trace br0 'in_port=7,arp,dl_src=02:00:00:00:00:01,dl_dst=ff:ff:ff:ff:ff:ff,arp_spa=192.0.2.99,arp_tpa=192.0.2.2,arp_op=1'
```
""",
        'Les groupes':
            'Groups',
        'Types et buckets':
            'Types and buckets',
        """

Un **groupe** est une liste de **buckets**, chacun une liste d'actions. Une entrée de flux y envoie ses
paquets par l'action **`group:N`** ; plusieurs entrées peuvent partager un groupe (le changer change
leur comportement à toutes).

| type | ce que fait le groupe | usage |
|------|-----------------------|-------|
| `all` | chaque bucket reçoit une copie du paquet | diffusion, miroir |
| `select` | un seul bucket, choisi par le switch (Open vSwitch : un **hachage** des adresses et des ports du paquet ; poids `weight`) | répartition de charge, ECMP |
| `indirect` | un seul bucket, toujours le même | une action partagée par beaucoup d'entrées (un prochain saut) |
| `fast_failover` | le **premier bucket vivant**, dans l'ordre ; un bucket est vivant si son port surveillé (`watch_port`) est en état de marche | secours sans attendre le contrôleur |

Les commandes (les groupes demandent OpenFlow 1.1 au moins : `-O OpenFlow13`) :

```
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=1,type=select,bucket=output:5,bucket=output:6'
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=2,type=fast_failover,bucket=watch_port:5,actions=output:5,bucket=watch_port:6,actions=output:6'
ovs-ofctl -O OpenFlow13 mod-group br0 'group_id=1,type=select,bucket=output:5'
ovs-ofctl -O OpenFlow13 dump-groups br0          # les groupes (fast_failover s'y écrit ff)
ovs-ofctl -O OpenFlow13 dump-group-stats br0     # les compteurs par bucket
ovs-ofctl -O OpenFlow13 del-groups br0 group_id=1
ovs-ofctl -O OpenFlow13 add-flow br0 'priority=100,in_port=4,actions=group:1'
```

Un bucket accepte les mêmes actions qu'une entrée : `mod_dl_dst:<mac>`, `mod_nw_dst:<ip>` (ou leur forme
standard `set_field:<valeur>->eth_dst`), `output:N`... `add-group` refuse un groupe qui existe déjà :
`mod-group` le remplace.
""":
            """

A **group** is a list of **buckets**, each one a list of actions. A flow entry sends its packets to it
with the action **`group:N`**; several entries can share a group (changing it changes the behaviour
of all of them).

| type | what the group does | use |
|------|---------------------|-----|
| `all` | each bucket receives a copy of the packet | broadcast, mirroring |
| `select` | a single bucket, chosen by the switch (Open vSwitch: a **hash** of the addresses and ports of the packet; `weight`) | load balancing, ECMP |
| `indirect` | a single bucket, always the same | an action shared by many entries (a next hop) |
| `fast_failover` | the **first live bucket**, in order; a bucket is live if its watched port (`watch_port`) is up | backup without waiting for the controller |

The commands (groups need OpenFlow 1.1 at least: `-O OpenFlow13`):

```
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=1,type=select,bucket=output:5,bucket=output:6'
ovs-ofctl -O OpenFlow13 add-group br0 'group_id=2,type=fast_failover,bucket=watch_port:5,actions=output:5,bucket=watch_port:6,actions=output:6'
ovs-ofctl -O OpenFlow13 mod-group br0 'group_id=1,type=select,bucket=output:5'
ovs-ofctl -O OpenFlow13 dump-groups br0          # the groups (fast_failover is written ff there)
ovs-ofctl -O OpenFlow13 dump-group-stats br0     # the counters per bucket
ovs-ofctl -O OpenFlow13 del-groups br0 group_id=1
ovs-ofctl -O OpenFlow13 add-flow br0 'priority=100,in_port=4,actions=group:1'
```

A bucket takes the same actions as an entry: `mod_dl_dst:<mac>`, `mod_nw_dst:<ip>` (or their standard
form `set_field:<value>->eth_dst`), `output:N`... `add-group` refuses a group that already exists:
`mod-group` replaces it.
""",
        'Répartir la charge sans état':
            'Stateless load balancing',
        """

Un **équilibreur de charge** présente aux clients une **adresse virtuelle** (VIP) et envoie chaque
connexion à l'un des serveurs réels. Avec un groupe `select`, le switch le fait lui-même :

1. une entrée prend ce qui va vers la VIP (`tcp,nw_dst=<VIP>,tp_dst=80`) et l'envoie au groupe ;
2. chaque bucket **réécrit** la destination vers un serveur (adresse MAC et adresse IP) et l'émet vers
   son port ;
3. les réponses du serveur partent avec son adresse à lui : une entrée par serveur réécrit la
   **source** (`mod_dl_src:<MAC de la VIP>`, `mod_nw_src:<VIP>`) avant de les remettre au client, qui
   croit parler à la VIP ; sinon, le client jette ces réponses d'une adresse inconnue.

Le hachage d'Open vSwitch porte sur les adresses et les ports : tous les paquets d'une connexion
(même source, même port source) vont au même serveur, et des connexions différentes se répartissent.
Le switch ne garde **aucun état** : changer le nombre de buckets déplace des connexions en cours, et
les réponses d'un serveur à un client qui l'aurait joint directement sont réécrites elles aussi. Les
vrais équilibreurs gardent l'état des connexions (le suivi de connexions `ct()` d'Open vSwitch, ou une
application du contrôleur).

Reste l'ARP de la VIP : qui répond « VIP est à telle adresse MAC » ? Une entrée statique sur le client
(c'est le cas dans ce TP), une réponse construite par le switch lui-même (des actions `move` / `load`
qui transforment la demande en réponse), ou le contrôleur.
""":
            """

A **load balancer** shows the clients a **virtual address** (VIP) and sends each connection to one
of the real servers. With a `select` group, the switch does it itself:

1. an entry takes what goes to the VIP (`tcp,nw_dst=<VIP>,tp_dst=80`) and sends it to the group;
2. each bucket **rewrites** the destination towards a server (MAC address and IP address) and sends it
   out of its port;
3. the replies of the server leave with its own address: one entry per server rewrites the
   **source** (`mod_dl_src:<MAC of the VIP>`, `mod_nw_src:<VIP>`) before delivering them to the
   client, which believes it talks to the VIP; otherwise the client drops these replies from an
   unknown address.

The hash of Open vSwitch covers the addresses and the ports: all the packets of a connection (same
source, same source port) go to the same server, and different connections are spread. The switch
keeps **no state**: changing the number of buckets moves running connections, and the replies of a
server to a client that reached it directly are rewritten too. Real load balancers keep the state of
the connections (the connection tracking `ct()` of Open vSwitch, or an application of the
controller).

There remains the ARP of the VIP: who answers "the VIP is at such MAC address"? A static entry on the
client (the case in this lab), a reply built by the switch itself (`move` / `load` actions that turn
the request into a reply), or the controller.
""",
        'Le secours rapide':
            'Fast failover',
        """

Quand un lien tombe, un contrôleur réactif apprend la panne par un message PORT_STATUS, recalcule et
réinstalle des entrées : des dizaines ou des centaines de millisecondes, et rien ne se fait si le
contrôleur est injoignable. Un groupe **`fast_failover`** met la décision dans le switch : chaque
bucket surveille un port (`watch_port`), le switch prend le premier bucket dont le port est vivant et
bascule **dès que** l'état du port change (perte de porteuse, port administrativement arrêté ; Open
vSwitch sait aussi surveiller un lien par BFD ou CFM).

- Chaque switch décide pour ce qu'**il** émet : pour qu'une conversation survive, chaque extrémité a
  son groupe.
- Si aucun bucket n'est vivant, le paquet est jeté.
- Le premier bucket est le chemin préféré : il est repris dès que son port revient.
- `ofproto/trace` montre le bucket choisi (`-> using bucket 1`, `bucket 0: not live due to port 7`).

Attention aux **boucles** : deux liens entre deux switchs forment une boucle ; une entrée qui diffuse
(`FLOOD`, `ALL`) sur les deux liens fait tourner les trames sans fin (tempête de diffusion). Avec des
entrées explicites (chaque trame vers un seul lien), il n'y a pas de boucle.
""":
            """

When a link goes down, a reactive controller learns of the failure through a PORT_STATUS message,
computes again and installs new entries: tens or hundreds of milliseconds, and nothing happens if the
controller cannot be reached. A **`fast_failover`** group puts the decision in the switch: each
bucket watches a port (`watch_port`), the switch takes the first bucket whose port is live and
switches over **as soon as** the state of the port changes (loss of carrier, port administratively
down; Open vSwitch can also watch a link with BFD or CFM).

- Each switch decides for what **it** sends: for a conversation to survive, each end has its group.
- If no bucket is live, the packet is dropped.
- The first bucket is the preferred path: it is used again as soon as its port comes back.
- `ofproto/trace` shows the chosen bucket (`-> using bucket 1`, `bucket 0: not live due to port 7`).

Beware of **loops**: two links between two switches form a loop; an entry that broadcasts (`FLOOD`,
`ALL`) on both links makes the frames go round forever (broadcast storm). With explicit entries (each
frame towards a single link), there is no loop.
""",
        'Écrire une application de contrôle':
            'Writing a controller application',
        "Le modèle d'OS-Ken":
            'The model of OS-Ken',
        """

Une application OS-Ken est une classe Python dérivée de `app_manager.OSKenApp`. Ses méthodes décorées
par **`@set_ev_cls(événement, phase)`** sont appelées quand l'événement arrive :

| événement (`ofp_event.`) | quand |
|--------------------------|-------|
| `EventOFPSwitchFeatures` | un switch vient de se connecter (FEATURES_REPLY) : c'est là qu'on installe les entrées de départ (table-miss...) |
| `EventOFPPacketIn` | un paquet arrive au contrôleur (PACKET_IN) |
| `EventOFPPortStatus` | un port est apparu, a disparu, a changé d'état |
| `EventOFPFlowRemoved` | une entrée a expiré (si elle l'a demandé) |
| `EventOFPErrorMsg` | le switch a refusé un message |

La **phase** (*dispatcher*) dit à quel moment de la vie de la connexion la méthode est appelée :
`HANDSHAKE_DISPATCHER` (échange des HELLO), `CONFIG_DISPATCHER` (le contrôleur attend le
FEATURES_REPLY : c'est la phase de `EventOFPSwitchFeatures`), `MAIN_DISPATCHER` (le fonctionnement
normal : PACKET_IN...), `DEAD_DISPATCHER` (la connexion est perdue).

L'événement porte le message reçu (`ev.msg`), qui porte le switch (`msg.datapath`). Du switch on tire :

| attribut | contenu |
|----------|---------|
| `datapath.id` | le dpid |
| `datapath.ofproto` | les constantes de la version d'OpenFlow (`OFPP_FLOOD`, `OFPP_CONTROLLER`, `OFPIT_APPLY_ACTIONS`...) |
| `datapath.ofproto_parser` | les classes des messages (`OFPMatch`, `OFPFlowMod`, `OFPPacketOut`...) |
| `datapath.send_msg(m)` | envoyer un message au switch |
""":
            """

An OS-Ken application is a Python class derived from `app_manager.OSKenApp`. Its methods decorated with
**`@set_ev_cls(event, phase)`** are called when the event arrives:

| event (`ofp_event.`) | when |
|----------------------|------|
| `EventOFPSwitchFeatures` | a switch has just connected (FEATURES_REPLY): this is where the initial entries are installed (table-miss...) |
| `EventOFPPacketIn` | a packet reaches the controller (PACKET_IN) |
| `EventOFPPortStatus` | a port has appeared, disappeared, changed state |
| `EventOFPFlowRemoved` | an entry has expired (if it asked for it) |
| `EventOFPErrorMsg` | the switch has refused a message |

The **phase** (*dispatcher*) tells at which moment of the life of the connection the method is called:
`HANDSHAKE_DISPATCHER` (exchange of the HELLO messages), `CONFIG_DISPATCHER` (the controller waits for
the FEATURES_REPLY: the phase of `EventOFPSwitchFeatures`), `MAIN_DISPATCHER` (normal operation:
PACKET_IN...), `DEAD_DISPATCHER` (the connection is lost).

The event carries the message received (`ev.msg`), which carries the switch (`msg.datapath`). From the
switch you get:

| attribute | content |
|-----------|---------|
| `datapath.id` | the dpid |
| `datapath.ofproto` | the constants of the OpenFlow version (`OFPP_FLOOD`, `OFPP_CONTROLLER`, `OFPIT_APPLY_ACTIONS`...) |
| `datapath.ofproto_parser` | the classes of the messages (`OFPMatch`, `OFPFlowMod`, `OFPPacketOut`...) |
| `datapath.send_msg(m)` | send a message to the switch |
""",
        'Construire les messages':
            'Building the messages',
        """

```
parser = datapath.ofproto_parser
match = parser.OFPMatch(in_port=3, eth_src="02:00:00:00:00:01", eth_dst="02:00:00:00:00:02")
match = parser.OFPMatch(eth_type=0x0800, ipv4_src="192.0.2.1", ip_proto=6, tcp_dst=80)
actions = [parser.OFPActionOutput(5)]                    # [] : jeter
actions = [parser.OFPActionSetField(eth_dst="02:00:00:00:00:09"), parser.OFPActionOutput(5)]
inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
inst = [parser.OFPInstructionGotoTable(1)]
datapath.send_msg(parser.OFPFlowMod(datapath=datapath, table_id=0, priority=10, match=match,
                                    instructions=inst, cookie=0x1234, idle_timeout=60))
```

- `OFPMatch` prend les noms d'OpenFlow 1.3 (`eth_src`, `ipv4_dst`, `tcp_dst`...) et leurs
  **prérequis** (`eth_type=0x0800` avant une adresse IPv4, `ip_proto=6` avant un port TCP).
- `OFPFlowMod` ajoute une entrée (`command=ofp.OFPFC_ADD` par défaut ; `OFPFC_DELETE` supprime) ; le
  **`cookie`** est une valeur à vous, qui permet de retrouver vos entrées
  (`ovs-ofctl dump-flows br0 cookie=0x1234/-1`).
- `OFPPacketOut(datapath=..., buffer_id=..., in_port=..., actions=..., data=...)` fait émettre un
  paquet ; avec l'entrée table-miss `OFPCML_NO_BUFFER`, le paquet entier arrive dans `msg.data` et
  repart dans `data`.

Le contenu d'un paquet se lit avec la bibliothèque `os_ken.lib.packet` :

```
from os_ken.lib.packet import packet, ethernet, ipv4, arp
pkt = packet.Packet(msg.data)
eth = pkt.get_protocol(ethernet.ethernet)        # eth.src, eth.dst, eth.ethertype
ip = pkt.get_protocol(ipv4.ipv4)                 # None si ce n'est pas de l'IPv4 ; ip.src, ip.dst
```
""":
            """

```
parser = datapath.ofproto_parser
match = parser.OFPMatch(in_port=3, eth_src="02:00:00:00:00:01", eth_dst="02:00:00:00:00:02")
match = parser.OFPMatch(eth_type=0x0800, ipv4_src="192.0.2.1", ip_proto=6, tcp_dst=80)
actions = [parser.OFPActionOutput(5)]                    # []: drop
actions = [parser.OFPActionSetField(eth_dst="02:00:00:00:00:09"), parser.OFPActionOutput(5)]
inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
inst = [parser.OFPInstructionGotoTable(1)]
datapath.send_msg(parser.OFPFlowMod(datapath=datapath, table_id=0, priority=10, match=match,
                                    instructions=inst, cookie=0x1234, idle_timeout=60))
```

- `OFPMatch` takes the names of OpenFlow 1.3 (`eth_src`, `ipv4_dst`, `tcp_dst`...) and their
  **prerequisites** (`eth_type=0x0800` before an IPv4 address, `ip_proto=6` before a TCP port).
- `OFPFlowMod` adds an entry (`command=ofp.OFPFC_ADD` by default; `OFPFC_DELETE` deletes); the
  **`cookie`** is a value of yours, which lets you find your entries again
  (`ovs-ofctl dump-flows br0 cookie=0x1234/-1`).
- `OFPPacketOut(datapath=..., buffer_id=..., in_port=..., actions=..., data=...)` sends a packet out;
  with the table-miss entry `OFPCML_NO_BUFFER`, the whole packet arrives in `msg.data` and leaves in
  `data`.

The content of a packet is read with the library `os_ken.lib.packet`:

```
from os_ken.lib.packet import packet, ethernet, ipv4, arp
pkt = packet.Packet(msg.data)
eth = pkt.get_protocol(ethernet.ethernet)        # eth.src, eth.dst, eth.ethertype
ip = pkt.get_protocol(ipv4.ipv4)                 # None if it is not IPv4; ip.src, ip.dst
```
""",
        'Lancer et déboguer':
            'Running and debugging',
        """

```
setsid -f osken-manager --log-file /var/log/osken-manager.log /root/apps/mon_app.py
```

- `osken-manager` accepte le chemin d'un fichier ou le nom d'un module (`os_ken.app.simple_switch_13`),
  et plusieurs applications à la fois (par exemple la vôtre et `os_ken.app.ofctl_rest`, pour lire les
  tables par l'API REST).
- Ce qu'écrit `self.logger.info(...)` va dans le journal, comme les erreurs : une exception dans une
  méthode est écrite avec sa pile d'appels, et l'application continue avec l'événement suivant.
- Pour recharger une application modifiée, arrêtez `osken-manager` (`kill $(pgrep -f osken-manager)`) et
  relancez-le : le switch se reconnecte de lui-même en quelques secondes. Les entrées installées restent
  (pont `secure`) ; l'événement `EventOFPSwitchFeatures` arrive de nouveau.
- N'en laissez tourner qu'un (`pgrep -a -x osken-manager`) : un second `osken-manager` démarre sans erreur
  et écoute aussi sur le port 6653. Un switch déjà connecté reste avec le premier, et votre nouvelle version
  ne reçoit rien ; un switch qui se connecte va à l'un ou à l'autre.
- Un message refusé par le switch (un prérequis oublié) n'arrête rien : le switch répond par un message
  ERROR, que l'application peut afficher (`EventOFPErrorMsg`).
""":
            """

```
setsid -f osken-manager --log-file /var/log/osken-manager.log /root/apps/mon_app.py
```

- `osken-manager` takes the path of a file or the name of a module (`os_ken.app.simple_switch_13`),
  and several applications at once (for instance yours and `os_ken.app.ofctl_rest`, to read the
  tables through the REST API).
- What `self.logger.info(...)` writes goes to the log, like the errors: an exception in a method is
  written with its call stack, and the application goes on with the next event.
- To reload a modified application, stop `osken-manager` (`kill $(pgrep -f osken-manager)`) and start
  it again: the switch reconnects by itself within a few seconds. The installed entries stay
  (`secure` bridge); the event `EventOFPSwitchFeatures` arrives again.
- Let only one run (`pgrep -a -x osken-manager`): a second `osken-manager` starts without an error and
  listens on port 6653 too. A switch that is already connected stays with the first one, and your new
  version receives nothing; a switch that connects goes to either of them.
- A message the switch refuses (a forgotten prerequisite) stops nothing: the switch answers with an
  ERROR message, which the application can show (`EventOFPErrorMsg`).
""",
        'Sécuriser le canal de contrôle':
            'Securing the control channel',
        'OpenFlow sur TLS':
            'OpenFlow over TLS',
        """

En TCP simple, OpenFlow n'est ni chiffré ni authentifié : qui joint le port 6653 d'un contrôleur peut
s'y présenter comme un switch, et qui se place sur le chemin peut se faire passer pour le contrôleur et
programmer le réseau à sa guise. OpenFlow passe donc sur **TLS**, avec une authentification **mutuelle**
par certificats : le switch vérifie le certificat du contrôleur, le contrôleur celui du switch.

`ovs-pki` gère une petite infrastructure de clés : deux autorités, `controllerca` (signe les certificats
des contrôleurs) et `switchca` (ceux des switchs).

```
ovs-pki --dir=/root/pki init                     # les deux autorités
ovs-pki --dir=/root/pki req+sign ctl controller  # ctl-privkey.pem + ctl-cert.pem
ovs-pki --dir=/root/pki req+sign sw switch       # sw-privkey.pem + sw-cert.pem
```

| où | quoi |
|----|------|
| switch | `ovs-vsctl set-ssl <clé privée> <certificat> <certificat de l'autorité des contrôleurs>`, puis `ovs-vsctl set-controller br0 ssl:<contrôleur>:6653` ; `ovs-vsctl get-ssl` relit la configuration |
| contrôleur | `osken-manager --ctl-privkey <clé> --ctl-cert <certificat> --ca-certs <certificat de l'autorité des switchs> <applications>` : il écoute alors en TLS sur 6653 (et 6633) ; sans `--ca-certs`, il accepte n'importe quel switch |

La clé privée ne quitte pas la machine qui s'en sert : seuls les certificats voyagent (ici, par le
répertoire `/shared`, commun à toutes les machines du projet). Les messages d'erreur des deux côtés
(journal du contrôleur, `/var/log/openvswitch/ovs-vswitchd.log`) disent quelle vérification a échoué.
Le même mécanisme protège OVSDB (`pssl:6640`, `ovs-vsctl --db=ssl:...`).
""":
            """

Over plain TCP, OpenFlow is neither encrypted nor authenticated: whoever reaches port 6653 of a
controller can present itself as a switch, and whoever sits on the path can pretend to be the
controller and program the network at will. OpenFlow therefore runs over **TLS**, with a **mutual**
authentication by certificates: the switch checks the certificate of the controller, the controller
that of the switch.

`ovs-pki` manages a small key infrastructure: two authorities, `controllerca` (signs the certificates
of the controllers) and `switchca` (those of the switches).

```
ovs-pki --dir=/root/pki init                     # the two authorities
ovs-pki --dir=/root/pki req+sign ctl controller  # ctl-privkey.pem + ctl-cert.pem
ovs-pki --dir=/root/pki req+sign sw switch       # sw-privkey.pem + sw-cert.pem
```

| where | what |
|-------|------|
| switch | `ovs-vsctl set-ssl <private key> <certificate> <certificate of the authority of the controllers>`, then `ovs-vsctl set-controller br0 ssl:<controller>:6653`; `ovs-vsctl get-ssl` reads the configuration back |
| controller | `osken-manager --ctl-privkey <key> --ctl-cert <certificate> --ca-certs <certificate of the authority of the switches> <applications>`: it then listens over TLS on 6653 (and 6633); without `--ca-certs`, it accepts any switch |

The private key never leaves the machine that uses it: only the certificates travel (here, through
the directory `/shared`, common to every machine of the project). The error messages on both sides
(the log of the controller, `/var/log/openvswitch/ovs-vswitchd.log`) tell which check failed. The
same mechanism protects OVSDB (`pssl:6640`, `ovs-vsctl --db=ssl:...`).
""",
        'Plusieurs contrôleurs':
            'Several controllers',
        """

Un contrôleur unique est un point de défaillance. Un pont peut en avoir plusieurs
(`ovs-vsctl set-controller br0 tcp:A:6653 tcp:B:6653`) : il se connecte à tous. Chacun a un **rôle**,
qu'il demande au switch (message ROLE_REQUEST) :

| rôle | droits |
|------|--------|
| `equal` (par défaut, `other` dans OVSDB) | tout : chaque contrôleur reçoit les PACKET_IN et peut modifier les tables |
| `master` | tout ; un seul maître à la fois (le switch fait passer l'ancien en `slave`) |
| `slave` | lecture seule : pas de PACKET_IN, pas de modification des tables |

La colonne `role` de la table `Controller` montre le rôle de chaque connexion. Les contrôleurs
répartis (ONOS, OpenDaylight) élisent entre eux le maître de chaque switch.
""":
            """

A single controller is a single point of failure. A bridge can have several
(`ovs-vsctl set-controller br0 tcp:A:6653 tcp:B:6653`): it connects to all of them. Each one has a
**role**, which it asks the switch for (ROLE_REQUEST message):

| role | rights |
|------|--------|
| `equal` (by default, `other` in OVSDB) | everything: each controller receives the PACKET_IN messages and can change the tables |
| `master` | everything; a single master at a time (the switch makes the former one `slave`) |
| `slave` | read only: no PACKET_IN, no change of the tables |

The column `role` of the table `Controller` shows the role of each connection. Distributed controllers
(ONOS, OpenDaylight) elect among themselves the master of each switch.
""",
        'Au-delà':
            'Beyond',
        """

- **OVN** (*Open Virtual Network*) décrit des réseaux logiques (switchs, routeurs, listes d'accès) et
  les compile en pipelines OpenFlow de dizaines de tables, sur les Open vSwitch de chaque hyperviseur.
- **P4** décrit le plan de données lui-même (quels en-têtes analyser, quelles tables, quelles actions)
  et **P4Runtime** remplit ses tables : là où OpenFlow fixe les champs, P4 les laisse définir.
- Les **réseaux d'intention** (ONOS) : l'application décrit le résultat (« relier A et B, avec un
  secours ») et le contrôleur calcule les chemins, les groupes et les entrées.
""":
            """

- **OVN** (*Open Virtual Network*) describes logical networks (switches, routers, access lists) and
  compiles them into OpenFlow pipelines of dozens of tables, on the Open vSwitch of each hypervisor.
- **P4** describes the data plane itself (which headers to parse, which tables, which actions) and
  **P4Runtime** fills its tables: where OpenFlow fixes the fields, P4 lets you define them.
- **Intent-based networks** (ONOS): the application describes the result ("join A and B, with a
  backup") and the controller computes the paths, the groups and the entries.
""",
        'Dans ce TP':
            'In this lab',
        """

- Les switchs sont des conteneurs où tournent `ovsdb-server` et `ovs-vswitchd` (démarrés pour vous) ;
  leurs interfaces `ethN` n'ont pas d'adresse IP : ce sont leurs ports. Les numéros OpenFlow des ports
  ne sont pas ceux des interfaces : `ovs-ofctl -O OpenFlow13 show br0`.
- Les groupes, `goto_table` et les compteurs de débit demandent `-O OpenFlow13` à `ovs-ofctl`.
- Le répertoire `/shared` est commun à toutes les machines du projet : il sert à copier un fichier
  d'une machine à l'autre.
- Les deux liens de la partie 3 sont limités à {policing} kbit/s dans chaque sens (`ingress_policing_rate`),
  pour qu'une boucle ne sature pas la machine hôte.
- Un contrôleur lancé dans un terminal s'arrête avec ce terminal : lancez-le en arrière-plan
  (`setsid -f osken-manager ...`).
""":
            """

- The switches are containers running `ovsdb-server` and `ovs-vswitchd` (started for you); their
  `ethN` interfaces have no IP address: they are their ports. The OpenFlow numbers of the ports are not
  those of the interfaces: `ovs-ofctl -O OpenFlow13 show br0`.
- Groups, `goto_table` and meters need `-O OpenFlow13` for `ovs-ofctl`.
- The directory `/shared` is common to every machine of the project: use it to copy a file from one
  machine to another.
- The two links of part 3 are limited to {policing} kbit/s in each direction (`ingress_policing_rate`),
  so that a loop does not saturate the host machine.
- A controller started in a terminal stops with that terminal: start it in the background
  (`setsid -f osken-manager ...`).
""",
        'Organisation du TP':
            'Organisation of the lab',
        """
Lisez l'onglet **Informations** : il présente les pipelines, les groupes, l'écriture d'une application
OS-Ken et la sécurité du canal de contrôle ; il suppose connues les bases du TP SDN 1. Le TP a quatre
parties indépendantes, chacune sur son propre site, et un bonus sur un cinquième site.

**Les sites et les machines** (tous les noms sont dans `/etc/hosts` ; les ports des switchs n'ont pas
d'adresse IP).

| partie | switch(s) | machines (adresse, adresse MAC) |
|--------|-----------|---------------------------------|
| 1 | `sw1` : pont `br0`, mode `secure`, sans contrôleur, table vide | `h11` {h11} {m_h11} (sur `eth0` de `sw1`) ; `h12` {h12} {m_h12} (`eth1`) ; `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2` : pont `br0`, mode `standalone` (switch classique) | `client2` {client2} {m_client2} (`eth0`) ; `web2a` {web2a} {m_web2a} (`eth1`) et `web2b` {web2b} {m_web2b} (`eth2`), serveurs web ; adresse virtuelle {vip} {m_vip} |
| 3 | `sw3a`, `sw3b` : ponts `br0`, mode `secure`, tables vides ; reliés par `link3p` (`eth1`) et `link3s` (`eth2`) | `h3a` {h3a} {m_h3a} (sur `eth0` de `sw3a`) ; `h3b` {h3b} {m_h3b} (sur `eth0` de `sw3b`) |
| 4 | `sw4` : pont `br0`, mode `secure`, relié au contrôleur `ctl4` ({ctl4}) par `ctrl4` ; pas de terminal | `h41` {h41} {m_h41} (`eth1`) ; `h42` {h42} {m_h42} (`eth2`) ; `guest4` {guest4} {m_guest4} (`eth3`) ; `srv4` {srv4} {m_srv4} (`eth4`) |
| bonus | `sw5` : pont `br0`, mode `secure`, sans contrôleur ; réseau de contrôle `ctrl5` : `sw5` {sw5}, contrôleur `ctl5` {ctl5} | `h51` {h51} (`eth1`) ; `h52` {h52} (`eth2`) |

Les machines d'une partie sont sur le même réseau IP : elles se joignent directement, à travers le
switch.

Le travail et le comportement de vos machines sont évalués automatiquement (bouton d'évaluation) :
l'évaluation lit la configuration, les tables et les groupes des switchs, fait passer du trafic entre
les machines (ping, requêtes HTTP), simule avec `ovs-appctl ofproto/trace` les paquets usurpés de la
partie 1 et, pour la partie 3, **coupe le lien `link3p` quelques secondes** puis le rétablit.
""":
            """
Read the **Informations** tab: it presents pipelines, groups, writing an OS-Ken application and the
security of the control channel; it assumes the basics of the SDN 1 lab. The lab has four independent
parts, each on its own site, and a bonus on a fifth site.

**The sites and the machines** (all the names are in `/etc/hosts`; the ports of the switches have no
IP address).

| part | switch(es) | machines (address, MAC address) |
|------|------------|---------------------------------|
| 1 | `sw1`: bridge `br0`, `secure` mode, no controller, empty table | `h11` {h11} {m_h11} (on `eth0` of `sw1`); `h12` {h12} {m_h12} (`eth1`); `h13` {h13} {m_h13} (`eth2`) |
| 2 | `sw2`: bridge `br0`, `standalone` mode (classic switch) | `client2` {client2} {m_client2} (`eth0`); `web2a` {web2a} {m_web2a} (`eth1`) and `web2b` {web2b} {m_web2b} (`eth2`), web servers; virtual address {vip} {m_vip} |
| 3 | `sw3a`, `sw3b`: bridges `br0`, `secure` mode, empty tables; linked by `link3p` (`eth1`) and `link3s` (`eth2`) | `h3a` {h3a} {m_h3a} (on `eth0` of `sw3a`); `h3b` {h3b} {m_h3b} (on `eth0` of `sw3b`) |
| 4 | `sw4`: bridge `br0`, `secure` mode, connected to the controller `ctl4` ({ctl4}) through `ctrl4`; no terminal | `h41` {h41} {m_h41} (`eth1`); `h42` {h42} {m_h42} (`eth2`); `guest4` {guest4} {m_guest4} (`eth3`); `srv4` {srv4} {m_srv4} (`eth4`) |
| bonus | `sw5`: bridge `br0`, `secure` mode, no controller; control network `ctrl5`: `sw5` {sw5}, controller `ctl5` {ctl5} | `h51` {h51} (`eth1`); `h52` {h52} (`eth2`) |

The machines of a part are on the same IP network: they reach each other directly, through the switch.

Your work and the behaviour of your machines are evaluated automatically (evaluation button): the
evaluation reads the configuration, the tables and the groups of the switches, sends traffic between
the machines (ping, HTTP requests), simulates with `ovs-appctl ofproto/trace` the spoofed packets of
part 1 and, for part 3, **cuts the link `link3p` for a few seconds** then restores it.
""",
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part4` et `solve_bonus` appliquent la solution d'une partie,
`final` toutes ; ils remplissent les formulaires.

- Numéros OpenFlow : `sw1` {ofports1} ; `sw2` {ofports2} ; `sw3a` {ofports3a} ; `sw3b` {ofports3b} ;
  `sw4` {ofports4}. Cookie de la partie 4 : `{cookie:#x}`.
- L'évaluation, en cinq étapes : 1. `ovs-vsctl list`, `dump-flows`, `dump-groups`, `get-ssl`, trois
  `ofproto/trace` usurpés sur `sw1`, {requests} requêtes HTTP vers la VIP, les ping des parties 1, 3
  (deux liens), 4 et du bonus, deux traces sur `sw3a` / `sw3b` ; 2. `link3p` arrêté sur `sw3a` et `sw3b`
  (`ip link set eth1 down`), l'état de `sw4` et `sw5`, `ps` sur `ctl4` et `ctl5` ; 3. ping et traces
  sans `link3p` ; 4. `link3p` rétabli ; 5. ping et traces de nouveau.
""":
            """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The states `solve_part1` to `solve_part4` and `solve_bonus` apply the solution of one part,
`final` all of them; they fill the forms.

- OpenFlow numbers: `sw1` {ofports1}; `sw2` {ofports2}; `sw3a` {ofports3a}; `sw3b` {ofports3b};
  `sw4` {ofports4}. Cookie of part 4: `{cookie:#x}`.
- The evaluation, in five steps: 1. `ovs-vsctl list`, `dump-flows`, `dump-groups`, `get-ssl`, three
  spoofed `ofproto/trace` on `sw1`, {requests} HTTP requests to the VIP, the pings of parts 1, 3 (two
  links), 4 and of the bonus, two traces on `sw3a` / `sw3b`; 2. `link3p` down on `sw3a` and `sw3b`
  (`ip link set eth1 down`), the state of `sw4` and `sw5`, `ps` on `ctl4` and `ctl5`; 3. pings and
  traces without `link3p`; 4. `link3p` restored; 5. pings and traces again.
""",
        'Partie 1 — Un pipeline : la sécurité des ports':
            'Part 1 — A pipeline: port security',
        'Écrire le pipeline de sw1':
            'Writing the pipeline of sw1',
        """
Sections @@ref:tables@@ et @@ref:portsec@@. Le pont `br0` de `sw1` est en mode `secure`, sans contrôleur
et sans aucune entrée : rien ne passe. Écrivez avec `ovs-ofctl -O OpenFlow13` un pipeline de deux
tables :

- **table 0, l'admission** : un paquet IPv4 n'est accepté que s'il entre par le port de son hôte, avec
  l'adresse MAC et l'adresse IP de cet hôte ; une trame ARP, que si elle entre par le port de son hôte,
  avec son adresse MAC, et annonce son adresse IP (`arp_spa`). Ce qui est accepté passe à la table 1
  (`goto_table:1`) ; tout le reste est jeté.
- **table 1, l'acheminement** : chaque trame part vers le port de son adresse MAC de destination
  (`output:N`), une diffusion (`ff:ff:ff:ff:ff:ff`) vers tous les ports sauf celui d'entrée ; rien
  d'autre ne passe. L'action `NORMAL` n'est pas permise.

1. Trouvez les numéros OpenFlow des ports (`ovs-ofctl -O OpenFlow13 show br0`) : ce ne sont pas 1, 2, 3.
2. Écrivez les entrées dans un fichier et chargez-le (`replace-flows`).
3. Vérifiez que `h11`, `h12` et `h13` se pinguent, puis, avec `ovs-appctl ofproto/trace`, que sont
   jetés : un paquet de `h12` qui annonce l'adresse IP de `h13`, un paquet qui entre par le port de
   `h13` avec l'adresse MAC de `h11`, une demande ARP de `h11` qui annonce l'adresse IP de `h12`.
""":
            """
Sections @@ref:tables@@ and @@ref:portsec@@. The bridge `br0` of `sw1` is in `secure` mode, without
controller and without any entry: nothing passes. Write with `ovs-ofctl -O OpenFlow13` a pipeline of
two tables:

- **table 0, admission**: an IPv4 packet is accepted only if it enters through the port of its host,
  with the MAC address and the IP address of that host; an ARP frame, only if it enters through the
  port of its host, with its MAC address, and announces its IP address (`arp_spa`). What is accepted
  goes on to table 1 (`goto_table:1`); everything else is dropped.
- **table 1, forwarding**: each frame leaves towards the port of its destination MAC address
  (`output:N`), a broadcast (`ff:ff:ff:ff:ff:ff`) towards every port but the input one; nothing else
  passes. The `NORMAL` action is not allowed.

1. Find the OpenFlow numbers of the ports (`ovs-ofctl -O OpenFlow13 show br0`): they are not 1, 2, 3.
2. Write the entries in a file and load it (`replace-flows`).
3. Check that `h11`, `h12` and `h13` ping each other, then, with `ovs-appctl ofproto/trace`, that
   these are dropped: a packet of `h12` announcing the IP address of `h13`, a packet entering through
   the port of `h13` with the MAC address of `h11`, an ARP request of `h11` announcing the IP address
   of `h12`.
""",
        """
**Indice 1.** Le tableau des deux tables, avec les champs à comparer pour IPv4 et pour ARP, est dans la
section @@ref:portsec@@, comme les traces d'un paquet usurpé. La syntaxe de `table=` et de `goto_table`
est dans la section @@ref:tables@@.
""": """
**Hint 1.** The table of the two tables, with the fields to compare for IPv4 and for ARP, is in section
@@ref:portsec@@, as are the traces of a spoofed packet. The syntax of `table=` and `goto_table` is in
section @@ref:tables@@.
""",
        """
**Indice 2.**

- Il faut deux entrées par hôte dans la table 0, une pour `ip` et une pour `arp`. Sans celle d'`arp`, le
  ping échoue, et la trace d'une demande ARP s'arrête dans la table 0.
- `normalization changed ofp_match` : il manque `ip` devant `nw_src`, ou `arp` devant `arp_spa`. OVS
  oublie l'adresse, et l'entrée accepte tout ce qui vient du port.
- Si la trace est jetée dans la table 1 (`1. No match.`, ou votre entrée de priorité 0), il y manque
  l'entrée de cette destination. N'oubliez pas la diffusion, qui sert à l'ARP.
- Trois pings réussis ne prouvent pas que l'usurpation est arrêtée : faites les trois traces de
  l'énoncé, qui doivent finir par `Datapath actions: drop`.
""": """
**Hint 2.**

- Two entries per host are needed in table 0, one for `ip` and one for `arp`. Without the `arp` one, the
  ping fails, and the trace of an ARP request stops in table 0.
- `normalization changed ofp_match`: `ip` is missing before `nw_src`, or `arp` before `arp_spa`. OVS
  forgets the address, and the entry accepts everything that comes from the port.
- If the trace is dropped in table 1 (`1. No match.`, or your entry of priority 0), the entry for this
  destination is missing there. Do not forget the broadcast, which ARP uses.
- Three successful pings do not prove that spoofing is stopped: make the three traces of the question,
  which must end with `Datapath actions: drop`.
""",
        """
**Indice 3.** Sur `sw1`, dans `/root/pipeline.flows` :

```
{flows}
```

Remplacez `<h13>` par le numéro du port `eth2` lu dans `show br0`, et `<action>` par l'action que le
tableau de la section @@ref:portsec@@ donne pour une diffusion. Puis :

```
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows
ovs-appctl ofproto/trace br0 \\
           'in_port=eth1,icmp,dl_src={m12},dl_dst={m11},nw_src={ip13},nw_dst={ip11}'
```

Cette trace est celle d'un paquet de `h12` qui annonce l'adresse IP de `h13` : il doit être jeté.
""": """
**Hint 3.** On `sw1`, in `/root/pipeline.flows`:

```
{flows}
```

Replace `<h13>` with the number of the port `eth2` read in `show br0`, and `<action>` with the action
that the table of section @@ref:portsec@@ gives for a broadcast. Then:

```
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows
ovs-appctl ofproto/trace br0 \\
           'in_port=eth1,icmp,dl_src={m12},dl_dst={m11},nw_src={ip13},nw_dst={ip11}'
```

This trace is that of a packet of `h12` that announces the IP address of `h13`: it must be dropped.
""",
        """
**Solution.** `/root/pipeline.flows`, puis `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows` :

```
{flows}```
""":
            """
**Solution.** `/root/pipeline.flows`, then `ovs-ofctl -O OpenFlow13 replace-flows br0 /root/pipeline.flows`:

```
{flows}```
""",
        'la table 0 envoie à la table 1, qui achemine sans NORMAL':
            'table 0 sends to table 1, which forwards without NORMAL',
        'h11, h12 et h13 se joignent deux à deux':
            'h11, h12 and h13 reach each other',
        'une adresse IP usurpée est jetée':
            'a spoofed IP address is dropped',
        'une adresse MAC usurpée est jetée':
            'a spoofed MAC address is dropped',
        'une annonce ARP usurpée est jetée':
            'a spoofed ARP announcement is dropped',
        'Tables et actions':
            'Tables and actions',
        """
Sections @@ref:tables@@ et @@ref:portsec@@.

- l'action qui émet sur tous les ports sauf celui d'entrée : @@{flood:>ALL>>>all|IN_PORT>>>in_port|NORMAL>>>normal|FLOOD>>>flood}@@
- vers quelle table une instruction `goto_table` peut-elle envoyer ? @@{goto:>n'importe laquelle>>>any|seulement la table 0>>>zero|seulement une table de numéro supérieur>>>higher|seulement la table suivante>>>next}@@
- le numéro OpenFlow du port de `sw1` relié à `h13` : @@{ofport:[0-9]+}@@
""":
            """
Sections @@ref:tables@@ and @@ref:portsec@@.

- the action that sends on every port but the input one: @@{flood:>ALL>>>all|IN_PORT>>>in_port|NORMAL>>>normal|FLOOD>>>flood}@@
- to which table can a `goto_table` instruction send? @@{goto:>any of them>>>any|only table 0>>>zero|only a table with a higher number>>>higher|only the next table>>>next}@@
- the OpenFlow number of the port of `sw1` linked to `h13`: @@{ofport:[0-9]+}@@
""",
        """
**Indice 1.** L'action est nommée sous le tableau de la section @@ref:portsec@@ ; la règle de
`goto_table`, au début de la section @@ref:tables@@. Le numéro du port se lit sur `sw1` avec
`ovs-ofctl -O OpenFlow13 show br0`.
""": """
**Hint 1.** The action is named under the table of section @@ref:portsec@@; the rule of `goto_table`,
at the beginning of section @@ref:tables@@. The number of the port is read on `sw1` with
`ovs-ofctl -O OpenFlow13 show br0`.
""",
        """
**Indice 2.**

- Pour l'action, cherchez celle que porte l'entrée de diffusion de votre table 1.
- Pour `goto_table`, pensez à ce qui empêche un paquet de tourner sans fin d'une table à l'autre.
- Le tableau de la première question dit quelle interface de `sw1` mène à `h13`. Dans `show`, le numéro
  demandé est **devant** la parenthèse.
""": """
**Hint 2.**

- For the action, look for the one that the broadcast entry of your table 1 carries.
- For `goto_table`, think of what prevents a packet from going round from one table to another without
  end.
- The table of the first question says which interface of `sw1` leads to `h13`. In `show`, the number
  asked for is **before** the parenthesis.
""",
        """
**Indice 3.** Sur `sw1`, le port de `h13` est la ligne `(eth2)` :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

Pour `goto_table`, `parse-flow` vérifie une entrée sans l'installer. Voyez lesquelles sont refusées :

```
for t in 0 1 2 3 7; do
    echo "== de la table 2 vers la table $t"
    ovs-ofctl -O OpenFlow13 parse-flow "table=2,actions=goto_table:$t"
done
```

L'action est écrite dans le paragraphe sur les champs ARP, juste sous le tableau de la section
@@ref:portsec@@.
""": """
**Hint 3.** On `sw1`, the port of `h13` is the `(eth2)` line:

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
```

For `goto_table`, `parse-flow` checks an entry without installing it. See which ones are refused:

```
for t in 0 1 2 3 7; do
    echo "== from table 2 to table $t"
    ovs-ofctl -O OpenFlow13 parse-flow "table=2,actions=goto_table:$t"
done
```

The action is written in the paragraph on the ARP fields, just under the table of section
@@ref:portsec@@.
""",
        '**Réponses.** `FLOOD` ; une table de numéro supérieur ; {ofport}.':
            '**Answers.** `FLOOD`; a table with a higher number; {ofport}.',
        "l'action FLOOD":
            'the FLOOD action',
        'goto_table va plus loin':
            'goto_table goes further',
        'le numéro OpenFlow du port de h13':
            'the OpenFlow number of the port of h13',
        'Partie 2 — Un équilibreur de charge':
            'Part 2 — A load balancer',
        'Répartir les connexions de client2':
            'Spreading the connections of client2',
        """
Sections @@ref:grouptypes@@ et @@ref:lb@@. `web2a` et `web2b` sont deux serveurs web identiques (un
serveur d'écho : `curl http://{web2a}/` répond qui il est et qui vous êtes). Les clients doivent les
joindre par l'**adresse virtuelle** {vip} (adresse MAC {m_vip}), que `client2` connaît par une entrée
ARP statique ; aucune machine ne la porte. `sw2` est pour l'instant un switch classique (mode
`standalone`, entrée `NORMAL`) : gardez-le ainsi pour le reste du trafic.

1. Créez sur `sw2` un groupe de type `select` à deux buckets : l'un réécrit la destination (adresse MAC
   et adresse IP) vers `web2a` et l'émet vers son port, l'autre fait de même vers `web2b`.
2. Envoyez au groupe ce qui va vers la VIP en TCP, port {port}.
3. Réécrivez la source des réponses des deux serveurs, pour que `client2` reçoive des réponses de la
   VIP.
4. Testez plusieurs fois `curl http://{vip}/` depuis `client2` : les deux serveurs doivent répondre.
   Regardez les compteurs des buckets (`dump-group-stats`).
""":
            """
Sections @@ref:grouptypes@@ and @@ref:lb@@. `web2a` and `web2b` are two identical web servers (an
echo server: `curl http://{web2a}/` answers who it is and who you are). The clients must reach them
through the **virtual address** {vip} (MAC address {m_vip}), which `client2` knows through a static
ARP entry; no machine holds it. `sw2` is for now a classic switch (`standalone` mode, `NORMAL` entry):
keep it so for the rest of the traffic.

1. Create on `sw2` a group of type `select` with two buckets: one rewrites the destination (MAC address
   and IP address) towards `web2a` and sends it out of its port, the other does the same towards
   `web2b`.
2. Send to the group what goes to the VIP over TCP, port {port}.
3. Rewrite the source of the replies of both servers, so that `client2` receives replies from the
   VIP.
4. Test `curl http://{vip}/` several times from `client2`: both servers must answer. Look at the
   counters of the buckets (`dump-group-stats`).
""",
        """
**Indice 1.** Les commandes sur les groupes et les actions d'un bucket sont dans la section
@@ref:grouptypes@@. Les trois entrées à écrire, une vers la VIP et une par serveur pour les réponses,
sont décrites dans la section @@ref:lb@@.
""": """
**Hint 1.** The commands on the groups and the actions of a bucket are in section @@ref:grouptypes@@.
The three entries to write, one towards the VIP and one per server for the replies, are described in
section @@ref:lb@@.
""",
        """
**Indice 2.**

- `OFPBAC_BAD_OUT_GROUP` : l'entrée nomme un groupe qui n'existe pas encore, créez-le d'abord.
  `OFPGMFC_GROUP_EXISTS` : il existe déjà, corrigez-le avec `mod-group`.
- Ajoutez vos entrées avec `add-flows`. `replace-flows` efface l'entrée `NORMAL`, et plus rien ne passe.
- `curl` vers la VIP expire : le bucket oublie l'adresse MAC ou l'adresse IP du serveur, ou les réponses
  ne sont pas réécrites. Une trace dit `no live bucket` pour un groupe `select` même quand il marche :
  testez avec `curl`.
- Une fois les réponses réécrites, un `curl` direct vers `web2a` expire à son tour. C'est normal : le
  switch ne garde aucun état.
""": """
**Hint 2.**

- `OFPBAC_BAD_OUT_GROUP`: the entry names a group that does not exist yet, create it first.
  `OFPGMFC_GROUP_EXISTS`: it already exists, correct it with `mod-group`.
- Add your entries with `add-flows`. `replace-flows` erases the `NORMAL` entry, and nothing gets through
  any more.
- `curl` to the VIP times out: the bucket forgets the MAC address or the IP address of the server, or
  the replies are not rewritten. A trace says `no live bucket` for a `select` group even when it works:
  test with `curl`.
- Once the replies are rewritten, a direct `curl` to `web2a` times out in turn. This is normal: the
  switch keeps no state.
""",
        """
**Indice 3.** Sur `sw2`, le groupe :

```
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=select,\\
bucket=mod_dl_dst:{ma},mod_nw_dst:{ipa},output:{pa},\\
bucket=mod_dl_dst:{mb},mod_nw_dst:{ipb},output:{pb}"
```

les entrées, dans `/root/lb.flows` :

```
{flows}
```

puis `ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows`. Depuis `client2`, `curl http://{vip}/`
plusieurs fois.
""": """
**Hint 3.** On `sw2`, the group:

```
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=select,\\
bucket=mod_dl_dst:{ma},mod_nw_dst:{ipa},output:{pa},\\
bucket=mod_dl_dst:{mb},mod_nw_dst:{ipb},output:{pb}"
```

the entries, in `/root/lb.flows`:

```
{flows}
```

then `ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows`. From `client2`, `curl http://{vip}/`
several times.
""",
        """
**Solution.**

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group}'
cat > /root/lb.flows <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows
```

(`add-flows` ajoute les entrées sans effacer l'entrée `NORMAL` du mode `standalone`, ce que ferait
`replace-flows`.) Effet de bord de l'absence d'état : `client2` ne peut plus joindre `web2a` en direct
sur le port {port}, ses réponses sont réécrites aussi.
""":
            """
**Solution.**

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group}'
cat > /root/lb.flows <<EOF
{flows}EOF
ovs-ofctl -O OpenFlow13 add-flows br0 /root/lb.flows
```

(`add-flows` adds the entries without erasing the `NORMAL` entry of the `standalone` mode, which
`replace-flows` would do.) A side effect of having no state: `client2` can no longer reach `web2a`
directly on port {port}, its replies are rewritten too.
""",
        'un groupe select a un bucket vers chaque serveur':
            'a select group has a bucket towards each server',
        'ce qui va vers la VIP passe par ce groupe':
            'what goes to the VIP goes through that group',
        'chaque requête vers la VIP reçoit une réponse':
            'each request to the VIP gets a reply',
        'les deux serveurs répondent':
            'both servers answer',
        'Les types de groupes':
            'The types of groups',
        """
Sections @@ref:grouptypes@@ et @@ref:lb@@.

- le type de groupe qui envoie une copie du paquet à chaque bucket : @@{copy:>select>>>select|fast_failover>>>fast_failover|indirect>>>indirect|all>>>all}@@
- le type de groupe qui prend le premier bucket dont le port surveillé est vivant : @@{backup:>all>>>all|select>>>select|fast_failover>>>fast_failover|indirect>>>indirect}@@
- pourquoi tous les paquets d'une connexion vont-ils au même serveur ? @@{sticky:>le switch se souvient de chaque connexion>>>state|le bucket est choisi par un hachage des adresses et des ports du paquet, les mêmes pour toute la connexion>>>hash|les buckets sont pris à tour de rôle>>>round_robin|le serveur renvoie au client un cookie>>>cookie}@@
""":
            """
Sections @@ref:grouptypes@@ and @@ref:lb@@.

- the type of group that sends a copy of the packet to each bucket: @@{copy:>select>>>select|fast_failover>>>fast_failover|indirect>>>indirect|all>>>all}@@
- the type of group that takes the first bucket whose watched port is live: @@{backup:>all>>>all|select>>>select|fast_failover>>>fast_failover|indirect>>>indirect}@@
- why do all the packets of a connection go to the same server? @@{sticky:>the switch remembers each connection>>>state|the bucket is chosen by a hash of the addresses and ports of the packet, the same for the whole connection>>>hash|the buckets are taken in turn>>>round_robin|the server sends the client a cookie>>>cookie}@@
""",
        """
**Indice 1.** Les quatre types sont dans le tableau de la section @@ref:grouptypes@@. Le choix du serveur
pour une connexion est expliqué dans la section @@ref:lb@@, juste après les trois étapes de
l'équilibreur.
""": """
**Hint 1.** The four types are in the table of section @@ref:grouptypes@@. The choice of the server for
a connection is explained in section @@ref:lb@@, just after the three steps of the load balancer.
""",
        """
**Indice 2.**

- Pour les deux types, lisez la colonne du milieu : combien de buckets reçoivent le paquet, et comment
  ils sont choisis.
- Pour la dernière, demandez-vous ce que `sw2` retient d'une connexion entre deux paquets, et ce que
  tous ses paquets ont en commun.
""": """
**Hint 2.**

- For the two types, read the middle column: how many buckets receive the packet, and how they are
  chosen.
- For the last one, ask yourself what `sw2` remembers of a connection between two packets, and what all
  its packets have in common.
""",
        """
**Indice 3.** Depuis `client2`, affichez pour chaque connexion le serveur qui répond et le port source du
client :

```
for i in 1 2 3 4 5 6 7 8; do curl -s http://{vip}/ | grep -E "^SERVER=|CLIENT_PORT"; done
```

Relevez ce qui diffère entre deux connexions quand le serveur change, puis relisez le paragraphe qui
suit les trois étapes dans la section @@ref:lb@@. Pour les deux types, un seul mot de la colonne du
milieu distingue chacun des autres : « copie » pour l'un, « vivant » pour l'autre.
""": """
**Hint 3.** From `client2`, display for each connection the server that answers and the source port of
the client:

```
for i in 1 2 3 4 5 6 7 8; do curl -s http://{vip}/ | grep -E "^SERVER=|CLIENT_PORT"; done
```

Note what differs between two connections when the server changes, then read again the paragraph after
the three steps in section @@ref:lb@@. For the two types, a single word of the middle column tells each
one from the others: "copy" for one, "live" for the other.
""",
        '**Réponses.** `all` ; `fast_failover` ; le hachage des adresses et des ports.':
            '**Answers.** `all`; `fast_failover`; the hash of the addresses and ports.',
        'le type all':
            'the type all',
        'le type fast_failover':
            'the type fast_failover',
        'le hachage du select':
            'the hash of select',
        'Partie 3 — Le secours rapide':
            'Part 3 — Fast failover',
        'Deux liens, un groupe de secours':
            'Two links, a backup group',
        """
Section @@ref:failover@@. `sw3a` et `sw3b` sont reliés par deux liens : `link3p` (le lien principal,
`eth1` des deux côtés) et `link3s` (le lien de secours, `eth2`). Leurs ponts sont en mode `secure`,
sans entrée : `h3a` et `h3b` ne se joignent pas.

Sur **chacun** des deux switchs :

1. créez un groupe qui émet sur `link3p` tant que ce lien est en marche, sur `link3s` sinon (son type est
   à choisir : section @@ref:grouptypes@@) ;
2. envoyez à ce groupe tout ce qui vient de l'hôte ; remettez à l'hôte ce qui arrive par l'un ou
   l'autre lien. Aucune entrée ne doit diffuser sur les deux liens à la fois (ils forment une boucle).
3. Pinguez `h3b` depuis `h3a` en continu, et coupez `link3p` (`ip link set eth1 down` sur `sw3a`
   **et** sur `sw3b`) : combien de paquets perdus ? Regardez les compteurs (`dump-group-stats`) et une
   trace. Rétablissez le lien (`ip link set eth1 up`).

L'évaluation fait de même : elle coupe `link3p` sur les deux switchs quelques secondes, vérifie que le
trafic passe par `link3s`, puis le rétablit.
""":
            """
Section @@ref:failover@@. `sw3a` and `sw3b` are linked by two links: `link3p` (the primary link,
`eth1` on both sides) and `link3s` (the backup link, `eth2`). Their bridges are in `secure` mode,
without entries: `h3a` and `h3b` do not reach each other.

On **each** of the two switches:

1. create a group that sends on `link3p` as long as this link is up, on `link3s` otherwise (its type is
   yours to choose: section @@ref:grouptypes@@);
2. send to this group everything that comes from the host; deliver to the host what arrives through
   either link. No entry may broadcast on both links at once (they form a loop).
3. Ping `h3b` from `h3a` continuously, and cut `link3p` (`ip link set eth1 down` on `sw3a` **and** on
   `sw3b`): how many packets are lost? Look at the counters (`dump-group-stats`) and at a trace.
   Restore the link (`ip link set eth1 up`).

The evaluation does the same: it cuts `link3p` on both switches for a few seconds, checks that the
traffic goes through `link3s`, then restores it.
""",
        """
**Indice 1.** Un groupe de secours complet est dans les commandes de la section @@ref:grouptypes@@ ;
`watch_port`, le choix du bucket et ce que montre une trace, dans la section @@ref:failover@@.
""": """
**Hint 1.** A complete failover group is in the commands of section @@ref:grouptypes@@; `watch_port`,
the choice of the bucket and what a trace shows, in section @@ref:failover@@.
""",
        """
**Indice 2.**

- Créez le groupe avant l'entrée qui l'utilise, sinon `OFPBAC_BAD_OUT_GROUP`. Sans `watch_port` dans un
  bucket : `fast failover bucket requires watch_port or watch_group`.
- `watch_port` et `output` prennent le numéro OpenFlow du port, qui n'est pas le même sur `sw3a` et sur
  `sw3b`.
- Trois entrées par switch suffisent. Celles qui ne comparent que `in_port` prennent aussi l'ARP.
- Si le ping s'arrête après la coupure, vous n'avez coupé qu'un côté : l'autre switch voit son port
  toujours en marche et continue d'émettre sur `link3p`.
""": """
**Hint 2.**

- Create the group before the entry that uses it, otherwise `OFPBAC_BAD_OUT_GROUP`. Without `watch_port`
  in a bucket: `fast failover bucket requires watch_port or watch_group`.
- `watch_port` and `output` take the OpenFlow number of the port, which is not the same on `sw3a` and on
  `sw3b`.
- Three entries per switch are enough. Those that only compare `in_port` also match ARP.
- If the ping stops after the cut, you have cut one side only: the other switch still sees its port up
  and keeps sending on `link3p`.
""",
        """
**Indice 3.** Les mêmes commandes sur `sw3a`, puis sur `sw3b` : les trois premières lignes lisent les
numéros OpenFlow du port de l'hôte, du lien principal et du lien de secours.

```
H=$(ovs-vsctl get interface eth0 ofport)
P=$(ovs-vsctl get interface eth1 ofport)
S=$(ovs-vsctl get interface eth2 ofport)
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=fast_failover,\\
bucket=watch_port:$P,actions=output:$P,bucket=watch_port:$S,actions=output:$S"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$H,actions=group:1"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$P,actions=output:$H"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$S,actions=output:$H"
```

Si le groupe existe déjà, écrivez `mod-group` à la place d'`add-group`. Après l'essai,
`ip link set eth1 up` des deux côtés.
""": """
**Hint 3.** The same commands on `sw3a`, then on `sw3b`: the first three lines read the OpenFlow
numbers of the port of the host, of the primary link and of the backup link.

```
H=$(ovs-vsctl get interface eth0 ofport)
P=$(ovs-vsctl get interface eth1 ofport)
S=$(ovs-vsctl get interface eth2 ofport)
ovs-ofctl -O OpenFlow13 add-group br0 "group_id=1,type=fast_failover,\\
bucket=watch_port:$P,actions=output:$P,bucket=watch_port:$S,actions=output:$S"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$H,actions=group:1"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$P,actions=output:$H"
ovs-ofctl -O OpenFlow13 add-flow br0 "priority=100,in_port=$S,actions=output:$H"
```

If the group already exists, write `mod-group` instead of `add-group`. After the test,
`ip link set eth1 up` on both sides.
""",
        """
**Solution.** Sur `sw3a` :

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_a}'
cat > /root/ff.flows <<EOF
{flows_a}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

Sur `sw3b` :

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_b}'
cat > /root/ff.flows <<EOF
{flows_b}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

La bascule est immédiate : aucun ping perdu quand le lien est coupé des deux côtés.
""":
            """
**Solution.** On `sw3a`:

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_a}'
cat > /root/ff.flows <<EOF
{flows_a}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

On `sw3b`:

```
ovs-ofctl -O OpenFlow13 add-group br0 '{group_b}'
cat > /root/ff.flows <<EOF
{flows_b}EOF
ovs-ofctl -O OpenFlow13 replace-flows br0 /root/ff.flows
```

The switchover is immediate: no ping is lost when the link is cut on both sides.
""",
        'chaque switch envoie le trafic de son hôte à un groupe de secours':
            'each switch sends the traffic of its host to a fast-failover group',
        'les deux liens en marche : le trafic passe par link3p':
            'both links up: the traffic goes through link3p',
        'link3p coupé : le trafic passe par link3s':
            'link3p cut: the traffic goes through link3s',
        'link3p rétabli : le trafic y revient':
            'link3p restored: the traffic comes back to it',
        'Ce que décide le switch':
            'What the switch decides',
        """
Section @@ref:failover@@.

- le numéro OpenFlow du port de `sw3a` sur `link3s` : @@{ofport:[0-9]+}@@
- les deux liens sont coupés ; que devient un paquet envoyé au groupe ? @@{none:>il est diffusé sur tous les ports>>>flood|il est envoyé au contrôleur>>>controller|il suit le dernier bucket utilisé>>>last|aucun bucket n'est vivant : il est jeté>>>drop}@@
- qui décide de passer sur le lien de secours ? @@{who:>le contrôleur, prévenu par un PORT_STATUS>>>controller|l'administrateur, avec ovs-ofctl mod-group>>>admin|le switch lui-même, dès que le port surveillé tombe>>>switch|les hôtes, par un nouvel ARP>>>hosts}@@
""":
            """
Section @@ref:failover@@.

- the OpenFlow number of the port of `sw3a` on `link3s`: @@{ofport:[0-9]+}@@
- both links are cut; what becomes of a packet sent to the group? @@{none:>it is broadcast on every port>>>flood|it is sent to the controller>>>controller|it follows the last bucket used>>>last|no bucket is live: it is dropped>>>drop}@@
- who decides to move to the backup link? @@{who:>the controller, told by a PORT_STATUS>>>controller|the administrator, with ovs-ofctl mod-group>>>admin|the switch itself, as soon as the watched port goes down>>>switch|the hosts, through a new ARP>>>hosts}@@
""",
        """
**Indice 1.** Le numéro se lit sur `sw3a` avec `ovs-ofctl -O OpenFlow13 show br0`. Les deux autres
réponses sont dans la section @@ref:failover@@ : le premier paragraphe dit qui décide, la liste ce que
devient le paquet.
""": """
**Hint 1.** The number is read on `sw3a` with `ovs-ofctl -O OpenFlow13 show br0`. The two other answers
are in section @@ref:failover@@: the first paragraph says who decides, the list what happens to the
packet.
""",
        """
**Indice 2.**

- `link3s` est branché sur `eth2` de `sw3a`. Le numéro demandé est devant la parenthèse, et non le
  chiffre du nom de l'interface.
- Pour le paquet, coupez les deux liens et regardez : le ping dit s'il arrive, une trace dit ce que le
  switch en fait.
- Pour la décision, cherchez qui d'autre que le pont est intervenu pendant votre essai : `sw3a` a-t-il
  un contrôleur ? Avez-vous changé le groupe ?
""": """
**Hint 2.**

- `link3s` is plugged into `eth2` of `sw3a`. The number asked for is before the parenthesis, and not the
  digit of the name of the interface.
- For the packet, cut both links and look: the ping says whether it arrives, a trace says what the
  switch does with it.
- For the decision, look for who else than the bridge took part in your test: does `sw3a` have a
  controller? Did you change the group?
""",
        """
**Indice 3.** Sur `sw3a`, prenez le nombre qui précède `(eth2)`, puis coupez les deux liens et lisez la
fin de la trace :

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
ip link set eth1 down
ip link set eth2 down
ovs-appctl ofproto/trace br0 in_port=eth0
ip link set eth1 up
ip link set eth2 up
```

`ovs-vsctl show` n'affiche aucun contrôleur, et la trace donne pour chaque bucket la raison du choix :
vous savez alors où la décision est prise.
""": """
**Hint 3.** On `sw3a`, take the number before `(eth2)`, then cut both links and read the end of the
trace:

```
ovs-ofctl -O OpenFlow13 show br0 | grep addr
ip link set eth1 down
ip link set eth2 down
ovs-appctl ofproto/trace br0 in_port=eth0
ip link set eth1 up
ip link set eth2 up
```

`ovs-vsctl show` displays no controller, and the trace gives the reason of the choice for each bucket:
you then know where the decision is made.
""",
        '**Réponses.** {ofport} ; il est jeté ; le switch lui-même.':
            '**Answers.** {ofport}; it is dropped; the switch itself.',
        'le numéro OpenFlow du port de secours':
            'the OpenFlow number of the backup port',
        'plus aucun lien':
            'no link left',
        'la décision du switch':
            'the decision of the switch',
        'Partie 4 — Votre application de contrôle':
            'Part 4 — Your controller application',
        "Écrire l'application de ctl4":
            'Writing the application of ctl4',
        """
Sections @@ref:osken@@, @@ref:ofmessages@@ et @@ref:run@@. `sw4` est en mode `secure` et cherche son
contrôleur sur `ctl4`, port {port}, où rien ne tourne encore ; vous n'avez pas de terminal sur `sw4`.
Sur `ctl4`, `{hub}` est une application qui marche : un concentrateur (*hub*) qui fait diffuser chaque
paquet par le contrôleur.

1. Lancez `{hub}` (en arrière-plan, avec un journal), pinguez entre les machines et suivez le journal.
2. Copiez-la dans **`{app}`** et faites-en un switch à apprentissage, comme `simple_switch_13` : une
   adresse MAC source apprise sur un port ; une destination connue donne une entrée de flux (le port
   d'entrée et les deux adresses MAC → le port de sortie), les paquets suivants ne passent plus par le
   contrôleur ; une destination inconnue est diffusée.
3. Ajoutez une politique : `guest4` (adresse MAC {m_guest4}) ne doit joindre que `srv4`, et ni `h41`
   ({m_h41}) ni `h42` ({m_h42}) ne doivent le joindre. Pour une paire interdite, votre application
   installe une entrée qui **jette** et ne fait pas suivre le paquet.
4. **Toutes** les entrées que votre application installe, table-miss comprise, portent le cookie
   **`{cookie:#x}`**.
5. Lancez `osken-manager` avec `{app}` et testez : `h41` et `h42` se joignent, joignent `srv4`, `guest4`
   joint `srv4` et rien d'autre.
""":
            """
Sections @@ref:osken@@, @@ref:ofmessages@@ and @@ref:run@@. `sw4` is in `secure` mode and looks for its
controller on `ctl4`, port {port}, where nothing runs yet; you have no terminal on `sw4`. On `ctl4`,
`{hub}` is an application that works: a hub that has the controller flood every packet.

1. Start `{hub}` (in the background, with a log), ping between the machines and follow the log.
2. Copy it to **`{app}`** and turn it into a learning switch, like `simple_switch_13`: a source MAC
   address learned on a port; a known destination gives a flow entry (the input port and both MAC
   addresses → the output port), the next packets no longer go through the controller; an unknown
   destination is flooded.
3. Add a policy: `guest4` (MAC address {m_guest4}) must reach `srv4` only, and neither `h41`
   ({m_h41}) nor `h42` ({m_h42}) may reach it. For a forbidden pair, your application installs an
   entry that **drops** and does not forward the packet.
4. **All** the entries your application installs, table-miss included, carry the cookie
   **`{cookie:#x}`**.
5. Start `osken-manager` with `{app}` and test: `h41` and `h42` reach each other, reach `srv4`,
   `guest4` reaches `srv4` and nothing else.
""",
        """
**Indice 1.** Partez de `{hub}`, dont la dernière méthode reçoit les paquets. Les classes des messages et
le `cookie` sont dans la section @@ref:ofmessages@@ ; le lancement, le journal et le rechargement, dans
la section @@ref:run@@.
""": """
**Hint 1.** Start from `{hub}`, whose last method receives the packets. The classes of the messages and
the `cookie` are in section @@ref:ofmessages@@; the start, the log and the reload, in section
@@ref:run@@.
""",
        """
**Indice 2.**

- Donnez au cookie sa valeur par défaut dans `add_flow` : l'entrée table-miss, installée par la même
  fonction, la prend aussi.
- Dans la dernière méthode, l'ordre compte : apprendre la source, puis tester la paire interdite, puis
  chercher la destination. Pour une paire interdite, installez une entrée dont la liste d'actions est
  vide et sortez (`return`), sinon la fin de la méthode émet quand même le paquet.
- Si le ping échoue, lisez la fin du journal : une exception y est écrite avec sa ligne, par exemple
  `has no attribute 'mac_to_port'` quand le dictionnaire n'est pas créé dans `__init__`.
- Arrêtez l'ancien `osken-manager` avant de relancer : un second démarre sans erreur, mais `sw4` peut
  rester relié au premier. `pgrep -x osken-manager` ne doit donner qu'un numéro.
""": """
**Hint 2.**

- Give the cookie its default value in `add_flow`: the table-miss entry, installed by the same function,
  takes it too.
- In the last method, the order matters: learn the source, then test the forbidden pair, then look for
  the destination. For a forbidden pair, install an entry whose list of actions is empty and leave
  (`return`), otherwise the end of the method sends the packet all the same.
- If the ping fails, read the end of the log: an exception is written there with its line, for example
  `has no attribute 'mac_to_port'` when the dictionary is not created in `__init__`.
- Stop the old `osken-manager` before starting again: a second one starts without an error, but `sw4`
  may stay connected to the first one. `pgrep -x osken-manager` must give a single number.
""",
        """
**Indice 3.** Sur `ctl4`, `cp {hub} {app}`, puis quatre changements dans la copie. Sous les `import` :

```
COOKIE = {cookie:#x}
GUEST = "{guest}"
FORBIDDEN = ("{h41}", "{h42}")
```

Dans la classe, sous la ligne `OFP_VERSIONS` :

```
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {{}}
```

Dans la ligne `def add_flow`, `cookie=0` devient `cookie=COOKIE`. Dans la dernière méthode, la ligne qui
contient `OFPP_FLOOD` est remplacée par :

```
        src, dst = eth.src, eth.dst
        table = self.mac_to_port.setdefault(datapath.id, {{}})
        table[src] = in_port
        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
        if (src == GUEST and dst in FORBIDDEN) or (dst == GUEST and src in FORBIDDEN):
            self.add_flow(datapath, 20, match, [], idle_timeout=120)
            return
        out_port = table.get(dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            self.add_flow(datapath, 10, match, actions, idle_timeout=120)
```

La fin de la méthode ne change pas. Arrêtez le concentrateur s'il tourne (`pkill -x osken-manager`),
puis :

```
setsid -f osken-manager --log-file /var/log/osken-manager.log {app}
```
""": """
**Hint 3.** On `ctl4`, `cp {hub} {app}`, then four changes in the copy. Under the `import` lines:

```
COOKIE = {cookie:#x}
GUEST = "{guest}"
FORBIDDEN = ("{h41}", "{h42}")
```

In the class, under the `OFP_VERSIONS` line:

```
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {{}}
```

In the `def add_flow` line, `cookie=0` becomes `cookie=COOKIE`. In the last method, the line that
contains `OFPP_FLOOD` is replaced with:

```
        src, dst = eth.src, eth.dst
        table = self.mac_to_port.setdefault(datapath.id, {{}})
        table[src] = in_port
        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
        if (src == GUEST and dst in FORBIDDEN) or (dst == GUEST and src in FORBIDDEN):
            self.add_flow(datapath, 20, match, [], idle_timeout=120)
            return
        out_port = table.get(dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            self.add_flow(datapath, 10, match, actions, idle_timeout=120)
```

The end of the method does not change. Stop the hub if it runs (`pkill -x osken-manager`), then:

```
setsid -f osken-manager --log-file /var/log/osken-manager.log {app}
```
""",
        """
**Solution.** `{app}` :

```
{code}```

puis `setsid -f osken-manager --log-file /var/log/osken-manager.log {app}` sur `ctl4`. La politique est
appliquée par paire d'adresses MAC : la demande ARP de `guest4` est diffusée, mais la réponse de `h41`
tombe sur une entrée qui jette, si bien que `guest4` ne trouve jamais l'adresse MAC de `h41`.
""":
            """
**Solution.** `{app}`:

```
{code}```

then `setsid -f osken-manager --log-file /var/log/osken-manager.log {app}` on `ctl4`. The policy is
applied per pair of MAC addresses: the ARP request of `guest4` is flooded, but the reply of `h41` hits
an entry that drops, so that `guest4` never learns the MAC address of `h41`.
""",
        'osken-manager tourne avec policy_switch.py, sw4 y est connecté':
            'osken-manager runs with policy_switch.py, sw4 is connected to it',
        "l'entrée table-miss envoie au contrôleur, avec le cookie":
            'the table-miss entry sends to the controller, with the cookie',
        'h41 et h42 se joignent par des entrées apprises, avec le cookie':
            'h41 and h42 reach each other through learned entries, with the cookie',
        'guest4 joint srv4 et seulement lui, par des entrées qui jettent':
            'guest4 reaches srv4 and only it, through entries that drop',
        'h41 et h42 joignent srv4':
            'h41 and h42 reach srv4',
        "Le modèle d'une application":
            'The model of an application',
        """
Sections @@ref:osken@@ et @@ref:run@@.

- l'événement que reçoit l'application quand un paquet arrive au contrôleur : @@{event:>EventOFPSwitchFeatures>>>features|EventOFPPortStatus>>>port_status|EventOFPPacketIn>>>packet_in|EventOFPFlowRemoved>>>flow_removed}@@
- la phase pendant laquelle on reçoit `EventOFPSwitchFeatures` (et on installe la table-miss) : @@{phase:>MAIN_DISPATCHER>>>main|DEAD_DISPATCHER>>>dead|CONFIG_DISPATCHER>>>config|HANDSHAKE_DISPATCHER>>>handshake}@@
- le numéro OpenFlow du port de `sw4` relié à `srv4` (votre application l'apprend) : @@{ofport:[0-9]+}@@
""":
            """
Sections @@ref:osken@@ and @@ref:run@@.

- the event the application receives when a packet reaches the controller: @@{event:>EventOFPSwitchFeatures>>>features|EventOFPPortStatus>>>port_status|EventOFPPacketIn>>>packet_in|EventOFPFlowRemoved>>>flow_removed}@@
- the phase during which `EventOFPSwitchFeatures` is received (and the table-miss installed): @@{phase:>MAIN_DISPATCHER>>>main|DEAD_DISPATCHER>>>dead|CONFIG_DISPATCHER>>>config|HANDSHAKE_DISPATCHER>>>handshake}@@
- the OpenFlow number of the port of `sw4` linked to `srv4` (your application learns it): @@{ofport:[0-9]+}@@
""",
        """
**Indice 1.** Les événements et les phases sont dans le tableau et le paragraphe de la section
@@ref:osken@@ ; `{hub}` montre les deux couples qu'il utilise, au-dessus de ses méthodes. Le numéro du
port est dans le journal du contrôleur.
""": """
**Hint 1.** The events and the phases are in the table and the paragraph of section @@ref:osken@@;
`{hub}` shows the two pairs it uses, above its methods. The number of the port is in the log of the
controller.
""",
        """
**Indice 2.**

- Un décorateur `@set_ev_cls` donne d'abord l'événement, puis la phase. Dans `{hub}`, une méthode écrit
  dans le journal à la connexion d'un switch, l'autre à chaque paquet : cherchez laquelle est laquelle.
- Vous n'avez pas de terminal sur `sw4`, mais le concentrateur écrit pour chaque paquet son port
  d'entrée et ses adresses MAC. Il suffit d'un paquet **envoyé par** `srv4`.
""": """
**Hint 2.**

- A `@set_ev_cls` decorator gives the event first, then the phase. In `{hub}`, one method writes to the
  log when a switch connects, the other one at each packet: find out which is which.
- You have no terminal on `sw4`, but the hub writes the input port and the MAC addresses of each packet.
  One packet **sent by** `srv4` is enough.
""",
        """
**Indice 3.** Faites un ping de `srv4` depuis `h41`, puis sur `ctl4` :

```
grep -A2 "@set_ev_cls" {hub}
grep "{srv} ->" /var/log/osken-manager.log
```

La première commande montre chaque décorateur avec le commentaire de sa méthode. La seconde montre les
paquets envoyés par `srv4` : le numéro demandé suit `port`. Si elle n'affiche rien, votre application a
perdu cette ligne de journal : relancez `{hub}` le temps d'un ping.
""": """
**Hint 3.** Ping `srv4` from `h41`, then on `ctl4`:

```
grep -A2 "@set_ev_cls" {hub}
grep "{srv} ->" /var/log/osken-manager.log
```

The first command shows each decorator with the comment of its method. The second one shows the packets
sent by `srv4`: the number asked for follows `port`. If it displays nothing, your application has lost
this log line: start `{hub}` again for the time of a ping.
""",
        '**Réponses.** `EventOFPPacketIn` ; `CONFIG_DISPATCHER` ; {ofport}.':
            '**Answers.** `EventOFPPacketIn`; `CONFIG_DISPATCHER`; {ofport}.',
        "l'événement PACKET_IN":
            'the PACKET_IN event',
        'la phase CONFIG_DISPATCHER':
            'the phase CONFIG_DISPATCHER',
        'le numéro OpenFlow du port de srv4':
            'the OpenFlow number of the port of srv4',
        'Bonus — OpenFlow sur TLS':
            'Bonus — OpenFlow over TLS',
        'Relier sw5 à ctl5 en TLS':
            'Connecting sw5 to ctl5 over TLS',
        """
Section @@ref:tls@@. Le pont `br0` de `sw5` est en mode `secure`, sans contrôleur. Reliez-le au
contrôleur `ctl5` par OpenFlow sur **TLS**, avec une authentification mutuelle :

1. créez les certificats (`ovs-pki`, sur `ctl5` par exemple) : un pour le contrôleur, un pour le switch ;
2. copiez sur `sw5` sa clé privée, son certificat et le certificat qui permet de vérifier celui du
   contrôleur (le répertoire `/shared` est commun aux deux machines) ;
3. lancez sur `ctl5` `osken-manager` avec `os_ken.app.simple_switch_13`, sa clé, son certificat et le
   certificat qui permet de vérifier celui des switchs (`--ca-certs`) ;
4. configurez sur `sw5` les fichiers TLS (`set-ssl`) et le contrôleur `ssl:{ctl5}:{port}` ;
5. vérifiez la connexion (`is_connected`) et que `h51` et `h52` se joignent.
""":
            """
Section @@ref:tls@@. The bridge `br0` of `sw5` is in `secure` mode, without controller. Connect it to the
controller `ctl5` with OpenFlow over **TLS**, with a mutual authentication:

1. create the certificates (`ovs-pki`, on `ctl5` for instance): one for the controller, one for the
   switch;
2. copy to `sw5` its private key, its certificate and the certificate that checks that of the
   controller (the directory `/shared` is common to both machines);
3. start on `ctl5` `osken-manager` with `os_ken.app.simple_switch_13`, its key, its certificate and the
   certificate that checks those of the switches (`--ca-certs`);
4. configure on `sw5` the TLS files (`set-ssl`) and the controller `ssl:{ctl5}:{port}`;
5. check the connection (`is_connected`) and that `h51` and `h52` reach each other.
""",
        """
**Indice 1.** Les commandes d'`ovs-pki`, les fichiers que chaque côté reçoit et les options
d'`osken-manager` sont dans la section @@ref:tls@@.
""": """
**Hint 1.** The `ovs-pki` commands, the files that each side receives and the options of
`osken-manager` are in section @@ref:tls@@.
""",
        """
**Indice 2.**

- `req+sign` écrit dans le répertoire courant : faites d'abord `cd /root/pki`. Le certificat de chaque
  autorité est `controllerca/cacert.pem` ou `switchca/cacert.pem`.
- Les autorités se croisent : `sw5` reçoit celle qui a signé le certificat de `ctl5`, et `--ca-certs`
  celle qui a signé le certificat de `sw5`.
- Le journal `/var/log/openvswitch/ovs-vswitchd.log` de `sw5` dit ce qui bloque.
  `certificate verify failed` : `sw5` n'a pas la bonne autorité. `unknown ca` : c'est `ctl5` qui n'a pas
  la bonne. `wrong version number` : le contrôleur tourne sans TLS.
- Après une correction, `sw5` attend jusqu'à huit secondes avant de réessayer.
""": """
**Hint 2.**

- `req+sign` writes in the current directory: first do `cd /root/pki`. The certificate of each authority
  is `controllerca/cacert.pem` or `switchca/cacert.pem`.
- The authorities cross over: `sw5` receives the one that signed the certificate of `ctl5`, and
  `--ca-certs` the one that signed the certificate of `sw5`.
- The log `/var/log/openvswitch/ovs-vswitchd.log` of `sw5` says what blocks.
  `certificate verify failed`: `sw5` does not have the right authority. `unknown ca`: it is `ctl5` that
  does not have the right one. `wrong version number`: the controller runs without TLS.
- After a correction, `sw5` waits up to eight seconds before trying again.
""",
        """
**Indice 3.** Sur `ctl5` :

```
ovs-pki --dir=/root/pki init
cd /root/pki
ovs-pki --dir=/root/pki req+sign ctl5 controller
ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log \\
       --ctl-privkey /root/pki/ctl5-privkey.pem --ctl-cert /root/pki/ctl5-cert.pem \\
       --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
```

Sur `sw5` :

```
mkdir -p /etc/openvswitch/pki
cd /etc/openvswitch/pki
mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem .
ovs-vsctl set-ssl $PWD/sw5-privkey.pem $PWD/sw5-cert.pem $PWD/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

Quelques secondes plus tard, `ovs-vsctl show` affiche `is_connected: true`.
""": """
**Hint 3.** On `ctl5`:

```
ovs-pki --dir=/root/pki init
cd /root/pki
ovs-pki --dir=/root/pki req+sign ctl5 controller
ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log \\
       --ctl-privkey /root/pki/ctl5-privkey.pem --ctl-cert /root/pki/ctl5-cert.pem \\
       --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
```

On `sw5`:

```
mkdir -p /etc/openvswitch/pki
cd /etc/openvswitch/pki
mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem .
ovs-vsctl set-ssl $PWD/sw5-privkey.pem $PWD/sw5-cert.pem $PWD/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

A few seconds later, `ovs-vsctl show` displays `is_connected: true`.
""",
        """
**Solution.**

```
# ctl5
ovs-pki --dir=/root/pki init
cd /root/pki && ovs-pki --dir=/root/pki req+sign ctl5 controller && ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log --ctl-privkey /root/pki/ctl5-privkey.pem \\
    --ctl-cert /root/pki/ctl5-cert.pem --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
# sw5
mkdir -p /etc/openvswitch/pki && mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem /etc/openvswitch/pki/
ovs-vsctl set-ssl /etc/openvswitch/pki/sw5-privkey.pem /etc/openvswitch/pki/sw5-cert.pem /etc/openvswitch/pki/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

(L'état `solve_bonus` signe les deux certificats par une même autorité, créée en Python : la clé privée
d'un switch reste alors la seule chose à protéger sur `sw5`.)
""":
            """
**Solution.**

```
# ctl5
ovs-pki --dir=/root/pki init
cd /root/pki && ovs-pki --dir=/root/pki req+sign ctl5 controller && ovs-pki --dir=/root/pki req+sign sw5 switch
cp sw5-privkey.pem sw5-cert.pem controllerca/cacert.pem /shared/
setsid -f osken-manager --log-file /var/log/osken-manager.log --ctl-privkey /root/pki/ctl5-privkey.pem \\
    --ctl-cert /root/pki/ctl5-cert.pem --ca-certs /root/pki/switchca/cacert.pem os_ken.app.simple_switch_13
# sw5
mkdir -p /etc/openvswitch/pki && mv /shared/sw5-privkey.pem /shared/sw5-cert.pem /shared/cacert.pem /etc/openvswitch/pki/
ovs-vsctl set-ssl /etc/openvswitch/pki/sw5-privkey.pem /etc/openvswitch/pki/sw5-cert.pem /etc/openvswitch/pki/cacert.pem
ovs-vsctl set-controller br0 ssl:{ctl5}:{port}
```

(The state `solve_bonus` signs both certificates with one authority, created in Python: the private
key of a switch then remains the only thing to protect on `sw5`.)
""",
        'sw5 a ses fichiers TLS et un contrôleur ssl: vers ctl5':
            'sw5 has its TLS files and an ssl: controller towards ctl5',
        'la connexion TLS est établie, le contrôleur vérifie le certificat du switch':
            'the TLS connection is established, the controller checks the certificate of the switch',
        'h51 et h52 se joignent à travers le contrôleur':
            'h51 and h52 reach each other through the controller',
    },
}
