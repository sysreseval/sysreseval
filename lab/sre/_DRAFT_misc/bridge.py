"""Bridge lab (TP6 "Pont réseaux" of the R306 course, converted and extended from the Marionnet
handout): a Linux bridge joining two switches, its transparency (MAC addresses untouched, what a
third machine sees through a switch), its MAC table and ageing time, layer-2 filtering with the
nftables bridge family, an IP address on the bridge, and the spanning tree protocol with two
redundant bridges.

Six independent parts, 100 points.  Each topic has a site of its own: an IP network spread over
two switches ``s<N>1`` and ``s<N>2`` (N = the number of the part) that only the bridge machine of
the site can join (``eth0`` on ``s<N>1``, ``eth1`` on ``s<N>2``).  Every bridge machine starts
unconfigured (interfaces down) and is configured by the students in its own part, so a part is
never done by another one::

    part  points  site                                              what is asked
    1     4       s21: m21, gw   -- b2 --          s22: m22, m23    nothing to configure: the form (no bridge yet)
    2     23      (the same site)                                   br0 on b2, transparency and latency forms
    3     13      s31: m31       -- b3 --          s32: m32, m33    br0 on b3, its MAC table, ageing time 30 s
    4     14      s41: m41, gw   -- b4 --          s42: m42, m43    br0 on b4, m42 cut from the outside (nft bridge)
    5     14      s51: m51, gw   -- b5 --          s52: m52         br0 on b5 with the address of b5, default route
    6     32      s61: m61, gw   -- b6a || b6b --  s62: m62         two STP bridges in parallel, root by priority

``gw`` (given, never configured by the students) has one interface in the upper switch of the
sites 2, 4, 5 and 6 and routes them to the network ``ext`` ("the outside", with ``ext1``); the
site of part 3 has no way out.  The switches are Kathara ``switch`` collision domains (learning
switches, so ``m23`` does not see the unicast traffic of ``m22``).  The ports of ``b6a`` and
``b6b`` are rate-limited (``tc`` tbf) so that a broadcast storm, if the students bridge without
STP, stays bounded; it stays inside its site (``gw`` routes, it does not bridge).  Every machine
but the bridges runs the echo server of ``lib/server_echo.py`` (HTTP on ports 80 and 8080, UDP on
ports 530 and 630: it answers with its name and the addresses and ports of both ends), TCP and
UDP flows for the students to capture through the bridges and to filter by port; nothing is
graded on them.  Every interface of the sites has a fixed MAC address (``data.macs``) so that the
answers typed by the students (MAC of a host, MAC of the bridge), the ports of the MAC table and
the root bridge election of part 6 (equal priorities: the lowest MAC wins) are known in advance.

The addressing is chosen by a startup form (``Flavor``): random private networks (default) or
fixed ones (``192.168.N.0/24`` for the site of part N, ``10.10.10.0/24`` outside); the host
parts are the same in both cases (``m<N>1`` = ``.1``, ``b5`` = ``.110``, ``gw`` = ``.254``).

States: ``initial``; ``solve_part1`` (nothing to configure: the answers of the form) to
``solve_part6``, each applying the reference solution of its own site only; ``final``, all of
them.  Every question ends with its solution in an instructor-only block.  Texts are French
(``tr()``) with their English in ``_TRANSLATIONS``, identifiers English.

Grading: ``ip -j -d link`` on every bridge machine (the bridge, its ports, the STP state),
``bridge -j fdb`` on ``b3`` after the pings of the evaluation, ``nft list ruleset`` on ``b4``,
the addresses and routes of ``b5``, and pings from the hosts of each site.  A part reads its own
site only; an element that must see something blocked (part 4) is gated on a positive probe of
the same site.

Facts used (iproute2 and kernel sources, confirmed live, see ``lib/bridging.py``): the bridge
timers are in centiseconds, ``ip`` prints a bridge id with the octets of the MAC address
unpadded (``8000.2:53:52:a:b:c``), a bridge with STP off floods the BPDUs, a port needs 2 x
forward_delay (30 s) to forward, ``tcpdump -v`` shows the timers of a BPDU, the kernel lowers
the ageing time to 30 s during a topology change, and turning STP off (``stp_state 0``) leaves a
blocked port blocking (a port brought up on a bridge without STP forwards at once: that is how
the optional storm of question 8 is started).
"""
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import List

from SRE import params
from SRE.lib_sre import Data0, Flavor0, Grade0, NetScheme0, instructor, make_tr, no_tr, sre_state
from firewall import get_ruleset
from SRE.lib_sre import info_subtitle, info_toc
from ips import random_ipv4networks, random_mac_address
from net_config import get_routes, set_ip_forward
from server_echo_helpers import install_echo_server
from bridging import (
    addresses_of, bridge_info, bridge_ports, drop_rules_for, fdb_port_of, get_fdb, get_ip_addresses_json,
    get_ip_links, interface_of_address, link_up, normalize_mac, parse_bridge_rules, port_states,
)

default_language = 'fr'
tr = make_tr(default_language)

# evaluated at import time, before _TRANSLATIONS (end of the file): the English inline too
title = tr("Ponts Ethernet : pont Linux, table MAC, filtrage et STP",
           en="Ethernet bridges: Linux bridge, MAC table, filtering and STP")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
export_kathara_project = True
# An evaluation runs sixteen pings from the students' machines (one of them must fail: 4 s).
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

flavor_form_at_startup = True

BRIDGE = "br0"                 # the name of the bridges the students create (imposed)
DEFAULT_PRIORITY = 32768       # STP default priority
ROOT_PRIORITY = 4096           # part 6c: the priority that makes the other bridge the root
# part 3: ageing time asked for the MAC table of br0.  30 s is also what the kernel applies by itself
# during an STP topology change (2 x forward_delay, restored ~35 s later).
AGEING_SECONDS = 30
FILTER_TABLE = "filter"        # nft bridge family table / chain of the reference solution
FILTER_CHAIN = "forward"
MAC_PREFIX = "02:53:52"        # locally administered addresses ("SR" + random)
DOMAIN = "lab"
STP_HELLO, STP_MAX_AGE, STP_FORWARD_DELAY = 2, 20, 15   # 802.1D defaults (seconds)
PING = "ping -c 2 -w 4"

#: One site per part, numbered like it (part 1 observes the site of part 2 before its bridge
#: exists): the hosts of the upper switch s<N>1 (where gw is, when the site has a way out) and of
#: the lower switch s<N>2, and the bridge machine(s) between the two (eth0 up, eth1 down).
SITES = {
    2: {'upper': ('m21',), 'lower': ('m22', 'm23'), 'bridges': ('b2',), 'gw': True},
    3: {'upper': ('m31',), 'lower': ('m32', 'm33'), 'bridges': ('b3',), 'gw': False},
    4: {'upper': ('m41',), 'lower': ('m42', 'm43'), 'bridges': ('b4',), 'gw': True},
    5: {'upper': ('m51',), 'lower': ('m52',), 'bridges': ('b5',), 'gw': True},
    6: {'upper': ('m61',), 'lower': ('m62',), 'bridges': ('b6a', 'b6b'), 'gw': True},
}
SITE_COLORS = {2: 'lightcyan', 3: 'honeydew', 4: 'lavender', 5: 'lemonchiffon', 6: 'mistyrose'}
HOSTS = tuple(m for site in SITES.values() for m in site['upper'] + site['lower'])
BRIDGES = tuple(b for site in SITES.values() for b in site['bridges'])
GW_SITES = tuple(n for n, site in SITES.items() if site['gw'])
SITE_OF = {m: n for n, site in SITES.items() for m in site['upper'] + site['lower'] + site['bridges']}
STP_BRIDGES = SITES[6]['bridges']     # the two bridges of part 6, in parallel between s61 and s62
ADDRESSED_BRIDGE = 'b5'               # the bridge machine that gets an IP address (part 5)
#: every machine but the bridges runs an echo server (lib/server_echo.py): HTTP on HTTP_PORTS, UDP on
#: UDP_PORTS, answering with its name and the addresses / ports of both ends (not graded: TCP and
#: UDP flows for the students to capture through the bridges and to filter by port)
SERVER_MACHINES = HOSTS + ('gw', 'ext1')
HTTP_PORTS = (80, 8080)
UDP_PORTS = (530, 630)
#: the ports of the two STP bridges are rate-limited: a broadcast storm in the loop of part 6 (two
#: bridges without STP) stays harmless for the host, and the students can even observe one
STORM_CAP_RATE = "1mbit"
STORM_CAP = "tc qdisc replace dev {dev} root tbf rate " + STORM_CAP_RATE + " burst 32kbit latency 50ms"

#: the interface of gw in each site (eth0, eth1... in the order of GW_SITES), then towards ext
GW_INTERFACES = {n: f"eth{i}" for i, n in enumerate(GW_SITES)}
GW_EXT_INTERFACE = f"eth{len(GW_SITES)}"

#: the networks of the flavor "fixed"; the host parts below are used in both flavors
FIXED_NETWORKS = {**{f'lan{n}': IPv4Network(f"192.168.{n}.0/24") for n in SITES}, 'ext': IPv4Network("10.10.10.0/24")}
BRIDGE_HOST_PART, GW_HOST_PART, EXT1_HOST_PART = 110, 254, 51
#: ips.<key> -> (network, host part): m<N><k> is .k in lan<N>
ADDRESSED = {
    **{m: (f'lan{SITE_OF[m]}', int(m[-1])) for m in HOSTS},
    ADDRESSED_BRIDGE: (f'lan{SITE_OF[ADDRESSED_BRIDGE]}', BRIDGE_HOST_PART),
    **{f'gw_lan{n}': (f'lan{n}', GW_HOST_PART) for n in GW_SITES},
    'gw_ext': ('ext', GW_HOST_PART), 'ext1': ('ext', EXT1_HOST_PART),
}


def _site_topology():
    """``{network: {machine: interface number}}`` of the five sites and of the outside."""
    topology = {}
    for n, site in SITES.items():
        upper, lower = f's{n}1', f's{n}2'
        topology[upper] = {m: 0 for m in site['upper']}
        topology[lower] = {m: 0 for m in site['lower']}
        if site['gw']:
            topology[upper]['gw'] = int(GW_INTERFACES[n][3:])
        for bridge in site['bridges']:
            topology[upper][bridge] = 0
            topology[lower][bridge] = 1
    topology['ext'] = {'gw': int(GW_EXT_INTERFACE[3:]), 'ext1': 0}
    return topology


_TOPOLOGY = _site_topology()


def _mac_key(machine: str, network: str):
    """macs.<key> of the interface of *machine* in *network* (``None`` outside the sites): the
    name of a host, ``gw_lan<N>``, ``<bridge>_eth0`` / ``<bridge>_eth1``."""
    if network == 'ext':
        return None
    if machine == 'gw':
        return f'gw_lan{network[1:-1]}'
    if machine in BRIDGES:
        return f"{machine}_eth{_TOPOLOGY[network][machine]}"
    return machine


#: (machine, network) -> macs.<key>: the fixed MAC addresses of the interfaces of the sites
MAC_KEYS = {(machine, network): _mac_key(machine, network)
            for network, machines in _TOPOLOGY.items() if network != 'ext' for machine in machines}
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

# ---------------------------------------------------------------------------
# Flavor: the addressing is chosen when the project starts
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Flavor(Flavor0):
    ip_choice: str = "random"

    form_size = (760, 320)
    flavor_form = (
        no_tr("# ") + title + no_tr("\n\n")
        + tr("**Adresses IP des réseaux :**\n", en="**IP addresses of the networks:**\n")
        + tr("@@{ip_choice:>Aléatoires, propres à cette instance>>>random|"
             "Fixes : 192.168.N.0/24 pour le site de la partie N (et 10.10.10.0/24 pour l'extérieur)>>>fixed}@@\n\n",
             en="@@{ip_choice:>Random, specific to this instance>>>random|"
                "Fixed: 192.168.N.0/24 for the site of part N (and 10.10.10.0/24 for the outside)>>>fixed}@@\n\n")
        + tr("Les numéros de machine sont les mêmes dans les deux cas (`m21` = `.1`, `b5` = `.110`, `gw` = `.254`...).\n\n",
             en="The machine numbers are the same in both cases (`m21` = `.1`, `b5` = `.110`, `gw` = `.254`...).\n\n")
        # the label of the submit button alone in tr(): the translation checks read a `:Label`
        # spec as a text field whose regex must not change
        + no_tr("@@{name::") + tr("Démarrer le projet", en="Start the project") + no_tr("}@@")
    )


Flavor.random = Flavor(ip_choice="random")
Flavor.fixed = Flavor(ip_choice="fixed")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls, flavor: Flavor = None):
        if flavor is None:
            flavor = Flavor()
        data = cls()
        names = list(FIXED_NETWORKS)
        if getattr(flavor, 'ip_choice', 'random') == "fixed":
            nets = dict(FIXED_NETWORKS)
        else:
            drawn = random_ipv4networks(masks=[24] * len(names), from_private_network=True,
                                        exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
            nets = dict(zip(names, drawn))
        for name, net in nets.items():
            setattr(data.nets, name, net)
        for key, (net, host) in ADDRESSED.items():
            setattr(data.ips, key, IPv4Interface(f"{nets[net].network_address + host}/{nets[net].prefixlen}"))
        # Fixed MAC addresses of the interfaces of the sites: the MAC tables, the bridge ids and
        # the answers typed by the students become predictable.
        keys = sorted(set(MAC_KEYS.values()))
        for key, mac in zip(keys, random_mac_address(prefix=MAC_PREFIX, n=len(keys))):
            setattr(data.macs, key, mac)
        return data


def mac_text(mac) -> str:
    """``02:53:52:xx:xx:xx`` of a ``macs`` entry (what the students read in ``ip link``)."""
    return normalize_mac(mac)


def bridge_mac(data, machine: str) -> str:
    """The MAC address br0 takes on *machine*: the lowest of its two ports."""
    return mac_text(min(getattr(data.macs, machine + '_eth0'), getattr(data.macs, machine + '_eth1'), key=int))


def ip_bridge_id(priority: int, mac: str) -> str:
    """A bridge id as ``ip -d link`` prints it: the priority in hexadecimal, then the MAC address
    with its octets unpadded (``8000.2:53:52:a:b:c``; tcpdump pads them: ``8000.02:53:52:0a:0b:0c``)."""
    return f"{priority:04x}." + ":".join(octet.lstrip('0') or '0' for octet in mac.split(':'))


def stp_roots(data):
    """``(first root, final root)`` of part 6: with equal priorities the bridge with the lowest
    MAC address (lowest bridge id) is elected, then the other one gets ROOT_PRIORITY."""
    first, second = STP_BRIDGES
    return (first, second) if bridge_mac(data, first) < bridge_mac(data, second) else (second, first)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        **{m: ({'color': 'lightyellow'} if m in BRIDGES else {})
           for n, site in SITES.items() for m in site['upper'] + site['bridges'] + site['lower']},
        'gw': {'color': 'lightgreen'},
        'ext1': {'color': 'lightgrey'},
    }
    _network_specs = {
        # learning switches: a third machine does not see the unicast traffic of its neighbours
        **{f's{n}{k}': {'mode': 'switch', 'color': SITE_COLORS[n]} for n in SITES for k in (1, 2)},
        'ext': {'mode': 'switch', 'color': 'lightgrey'},
    }

    @property
    def _topology(self):
        macs = self.data.macs
        topology = {}
        for net, machines in _TOPOLOGY.items():
            topology[net] = {}
            for machine, iface in machines.items():
                key = MAC_KEYS.get((machine, net))
                topology[net][machine] = (iface, getattr(macs, key)) if key else iface
        return topology

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Rappels : trames, adresses MAC, hubs et switchs"), tag="recap")
            + tr("""

Une **trame Ethernet** porte une adresse MAC de destination, une adresse MAC source (48 bits,
`00:00:5e:00:53:0a`), un type et des données, dans cet ordre :

```
                  <--------------- trame : 64 à 1518 octets ---------------->
+-----------+-----+-------------+-------------+------+----------------+-----+
| préambule | SFD | MAC         | MAC         | type | données        | FCS |
|           |     | destination | source      |      | (IP, ARP...)   |     |
+-----------+-----+-------------+-------------+------+----------------+-----+
      7        1         6             6         2       46 à 1500       4  (octets)
                  <------ en-tête : 14 octets ------->
```

- le **préambule** et le **SFD** (*Start Frame Delimiter*) synchronisent le récepteur et annoncent
  le début de la trame ; la carte réseau les retire : ni le pont ni tcpdump ne les voient ;
- le **type** (*EtherType*) renseigne sur les données : `0x0800` pour IPv4, `0x0806` pour ARP, `0x86dd` pour
  IPv6. Ce champ a deux usages : à partir de 1536 (`0x0600`), c'est un **type** (trame Ethernet II,
  celles d'IP et d'ARP) ; à 1500 ou moins, c'est la **longueur** des données (trame IEEE 802.3), et
  le protocole est alors donné par un en-tête LLC au début des données : c'est le format des BPDU
  de STP (section @@ref:stp@@) ;
- les **données** font de 46 à 1500 octets (la MTU) ; un paquet plus court est complété
  (*padding*) jusqu'à 46 octets. Les trames *jumbo*, hors norme, portent jusqu'à environ 9000
  octets de données : leur champ type contient toujours un type, jamais une longueur ;
- le **FCS** (*Frame Check Sequence*) est un CRC-32 calculé sur la trame : le récepteur détruit une
  trame dont le FCS ne correspond pas. La carte réseau le vérifie puis le retire : tcpdump ne
  l'affiche pas.

`tcpdump -e` affiche l'en-tête de chaque trame, **la source en premier** :
`00:00:5e:00:53:0a > 00:00:5e:00:53:0b, ethertype IPv4 (0x0800), length 98: 192.0.2.10 > 192.0.2.11: ICMP echo request, ...`
se lit « MAC source > MAC destination, type, longueur de la trame » (sans préambule ni FCS : ici
14 octets d'en-tête et un paquet IP de 84 octets, celui d'un `ping`).

L'adresse `ff:ff:ff:ff:ff:ff` est la **diffusion** (*broadcast*) : toutes les machines du réseau la
reçoivent (c'est ainsi qu'ARP demande « qui a l'adresse IP X ? »). Une adresse dont le premier
octet est impair (`01:...`, `33:33:...`) est une adresse multicast.

Un **hub** répète chaque trame sur tous ses ports. Un **switch** (commutateur) apprend sur quel
port se trouve chaque adresse MAC source qu'il voit passer (sa **table MAC**) et ne transmet une
trame unicast que sur le port de son destinataire ; les diffusions, les multicasts et les trames
dont le destinataire est encore inconnu sont envoyés sur tous les ports (*flooding*). Toutes les
machines reliées par des hubs et des switchs forment un seul **domaine de diffusion** : un réseau
IP (`192.0.2.0/24`) occupe normalement un domaine de diffusion. Deux switchs reliés par un
câble forment un seul domaine ; deux switchs **non reliés** forment deux domaines, et une
machine de l'un ne peut pas joindre une machine de l'autre, même avec des adresses IP du même
réseau : sa requête ARP n'arrive jamais.
""")
            + info_subtitle(tr("Le pont réseau"), tag="transparent-bridge")
            + tr("""

Un **pont** (*bridge*, IEEE 802.1D) relie deux segments Ethernet au niveau 2 : il reçoit chaque
trame sur un port, la mémorise entièrement (*store and forward*), lit l'adresse source pour
apprendre sur quel port est l'émetteur, puis la réémet sur le port de son destinataire (ou sur
tous les autres ports s'il ne le connaît pas). Un switch n'est rien d'autre qu'un pont à
beaucoup de ports.

Le pont est **transparent** : il ne modifie pas les trames (adresses MAC source et destination
inchangées, pas de champ TTL décrémenté), il n'a pas besoin d'adresse IP et les machines ne
savent pas qu'il existe : dans la table ARP d'une machine, l'adresse IP d'une voisine située de
l'autre côté du pont correspond à la vraie adresse MAC de cette voisine, pas à celle du pont. Un
**routeur**, au contraire, termine les trames (elles
lui sont adressées) et en émet de nouvelles avec ses propres adresses MAC, relie des réseaux IP
différents et décrémente le TTL. Le prix de la transparence : un pont ajoute un délai (il attend
la trame complète avant de la réémettre) et il **prolonge le domaine de diffusion** (une
tempête de broadcast le traverse).

Les entrées de la table MAC d'un pont ont une durée de vie (*ageing time*, 300 s par défaut) :
une adresse qui n'a plus émis depuis ce délai est oubliée, et les trames qui lui sont destinées
sont de nouveau diffusées sur tous les ports jusqu'à ce qu'elle se manifeste. Une machine
déplacée d'un port à l'autre est réapprise dès qu'elle émet.
""")
            + info_subtitle(tr("Les ponts sous Linux"), tag="linux-bridges")
            + tr("""

Le noyau Linux contient un pont logiciel : une interface virtuelle `brX` à laquelle on rattache
des **ports** (des interfaces physiques, ou virtuelles). Les ports n'ont **pas** d'adresse IP et
doivent être `up` ; le pont lui-même peut porter une adresse IP si la machine doit être
joignable (elle est alors à la fois le switch et une machine branchée dessus).

```
ip link set eth0 up ; ip link set eth1 up        # les ports doivent être actifs
ip link add br0 type bridge                      # crée le pont (STP désactivé par défaut)
ip link set eth0 master br0                      # eth0 devient un port de br0
ip link set eth1 master br0
ip link set br0 up                               # active le pont : il commute
bridge link                                      # les ports de chaque pont et leur état
bridge fdb show br br0                           # la table MAC de br0 (fdb : forwarding database)
ip -d link show br0                              # les paramètres du pont (-d : détails)
ip link set eth1 nomaster                        # retire un port
ip link del br0                                  # supprime le pont
```

(`brctl addbr br0`, `brctl addif br0 eth0`, `brctl show`, `brctl showmacs br0` du paquet
historique `bridge-utils` font la même chose.)

L'adresse MAC du pont est, sauf si on la fixe, **la plus petite des adresses MAC de ses ports**
(`ip link show br0`). Dans `bridge fdb show br br0`, les lignes `permanent` sont les adresses des
ports eux-mêmes ; les autres sont les adresses apprises, avec le port (`dev`) où la machine a été
vue ; `bridge -s fdb show br br0` ajoute le temps écoulé depuis la dernière trame. La durée de
vie des entrées se règle en **centièmes de seconde** : `ip link set br0 type bridge ageing_time
3000` (30 s ; `ip -d link show br0` affiche `ageing_time 3000`). Pour donner une adresse IP à la
machine dans le réseau ponté, l'adresse va sur `br0` (`ip address add 192.0.2.110/24 dev
br0`), jamais sur un port.

Une adresse IP laissée sur une interface devenue port ne fonctionne plus : `ip addr` la montre
toujours, mais tout ce que le port reçoit est remis au pont et remonte par `br0`. Pire, la route
de son réseau passe toujours par le port : si `br0` reçoit une adresse du même réseau, la machine
continue d'envoyer par le port et de recevoir les réponses par `br0`, et elle ne joint plus
personne, même avec l'adresse de `br0` (le pont, lui, commute normalement). L'adresse doit être
retirée du port (`ip addr del`) et mise sur `br0`.
""")
            + info_subtitle(tr("Observer un pont"), tag="observing")
            + tr("""

`tcpdump -e -n -i eth0 icmp` (`-e` affiche l'en-tête Ethernet, `-n` évite les résolutions de
noms) sur un port du pont montre les trames **telles qu'elles sont commutées** : les adresses
MAC source et destination sont celles des machines qui dialoguent, le pont n'y apparaît pas. Sur
`br0`, `tcpdump -p -i br0` (`-p` : sans le mode *promiscuous*) ne voit que les trames qui remontent
à la machine elle-même (celles qui lui sont adressées ou diffusées) ; sans `-p`, la capture met
`br0` en mode *promiscuous* et le pont lui remet aussi les trames qu'il commute. `ip neigh` affiche
la table ARP d'une machine (adresse IP → adresse MAC apprise), `ip neigh flush all` la vide.

Un switch ne livre une trame unicast qu'à son destinataire : une capture sur une troisième
machine du même switch ne voit que les diffusions (ARP) et les trames dont le destinataire n'est
pas encore dans la table du switch. Avec un hub, elle verrait tout.

`ping` affiche pour chaque réponse le temps aller-retour (`time=0.345 ms`) et, à la fin, les
temps minimum / moyen / maximum (`rtt min/avg/max/mdev`) : `ping -c 10` donne une moyenne sur
dix essais.

Pour observer autre chose que des `ping`, chaque machine du TP sauf les ponts (les machines
`m…`, `gw` et `ext1`) sert un petit **serveur de test**, en HTTP sur les ports TCP **80 et 8080**
et en UDP sur les ports **530 et 630** (`ss -tulnp` les liste). Il répond par son nom et par les
adresses et ports des deux bouts de l'échange, tels qu'il les voit :

```
m21:~# curl http://m22/                 # ou curl http://m22:8080/
SERVER=m22
SERVER_IP=192.0.2.2
SERVER_PORT=80
CLIENT_IP=192.0.2.1
CLIENT_PORT=47152
TTL=64
m21:~# echo bonjour | nc -u -w 1 m22 530  # un datagramme UDP vers le port 530 (ou 630) : même réponse
```

`TTL=` est celui du paquet reçu : 64 depuis le même réseau, 63 après un routeur, un pont ne le
change pas. Ces échanges se capturent sur un port du pont (`tcpdump -e -n -i eth0 tcp port 80`,
`tcpdump -e -n -i eth0 udp port 530`) et permettent d'essayer les critères de port du filtrage
de niveau 2 (`tcp dport 8080`, `udp dport 530`, section @@ref:filtering@@).
""")
            + info_subtitle(tr("Filtrer au niveau 2 : nftables, famille `bridge`"), tag="filtering")
            + tr("""

Les règles de la famille **`bridge`** de nftables s'appliquent aux trames qui traversent un pont
Linux, avant tout routage. Ses hooks : `prerouting` (à l'entrée d'un port), `input` (vers la
machine elle-même), **`forward`** (commutée d'un port vers un autre), `output`, `postrouting`.
Une table contient des chaînes, une chaîne attachée à un hook contient des règles, et chaque
règle est une suite de critères terminée par un verdict :

```
nft add table bridge <table>
nft 'add chain bridge <table> <chaîne> { type filter hook <hook> priority 0; policy accept; }'
nft add rule bridge <table> <chaîne> <critère> [<critère>...] <verdict>
nft list ruleset                             # vérifier (famille bridge)
nft flush table bridge <table>               # vider ; nft delete table bridge <table> supprime
```

Les critères disponibles sont ceux de la trame et de ce qu'elle contient : `ether saddr`,
`ether daddr` (adresses MAC), `ether type` (`ip`, `arp`, `vlan`), `ip saddr`, `ip daddr`,
`ip protocol`, `tcp dport`, `udp dport`, `arp operation`, `iifname` / `oifname` (ports d'entrée
et de sortie) ; `!=` nie un critère (`ip daddr != 198.51.100.0/24`). Les verdicts : `accept`,
`drop`. Tous les critères d'une règle doivent être vrais pour que son verdict s'applique ; les
critères IP se combinent avec les critères MAC : `ip saddr X` suffit, nftables ajoute lui-même le
test « c'est de l'IPv4 ».

Par exemple, avec une table `filter` et une chaîne `forward` attachée au hook du même nom :

```
nft add table bridge filter
nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge filter forward ether saddr 00:00:5e:00:53:0a tcp dport 8080 drop
nft add rule bridge filter forward ip saddr 192.0.2.7 ip daddr 198.51.100.0/24 udp dport 530 drop
```

La première règle bloque ce que la machine d'adresse MAC `00:00:5e:00:53:0a` envoie vers le port
TCP 8080 de n'importe quel serveur ; la seconde, les datagrammes UDP de `192.0.2.7` vers le port
530 des machines du réseau `198.51.100.0/24`.

Une trame bloquée dans `forward` n'est pas commutée : la machine émettrice n'obtient aucune
réponse. Bloquer un seul sens suffit à interdire une communication (les requêtes ne passent pas,
donc aucune réponse ne revient). Les adresses MAC des machines se lisent dans `ip link` sur la machine, dans
`ip neigh` sur ses voisines ou dans `bridge fdb show` sur le pont. Historiquement ce filtrage
était celui d'`ebtables` (chaîne `FORWARD`, syntaxe d'iptables) ; l'`ebtables` de Debian 13 est
une réimplémentation sur nftables, dont les règles apparaissent dans `nft list ruleset`.
""")
            + info_subtitle(tr("Boucles, redondance et STP"), tag="stp")
            + tr("""

Deux ponts entre les mêmes segments forment une **boucle**. Sans précaution, une seule trame de
diffusion tourne indéfiniment, dupliquée à chaque tour (**tempête de diffusion**, *broadcast
storm*) et les tables MAC deviennent instables (la même adresse est vue tour à tour sur les deux
ports) : le réseau s'effondre en quelques secondes. La redondance est pourtant souhaitable (un
pont peut tomber en panne).

Le **STP** (*Spanning Tree Protocol*, IEEE 802.1D) résout le problème : les ponts échangent des
**BPDU** (*Bridge Protocol Data Units*, trames multicast vers `01:80:c2:00:00:00`, une toutes
les deux secondes, *hello time*) et élisent une **racine** : le pont dont l'**identifiant** est
le plus petit, l'identifiant étant la **priorité** (16 bits, 32768 par défaut, écrite en
hexadécimal : `8000.`) suivie de l'adresse MAC du pont. Chaque autre pont garde un seul chemin
vers la racine : son **port racine** (le plus proche de la racine, au coût le plus faible), et
sur chaque segment un seul pont est **désigné** pour y transmettre les trames. Tout port qui
n'est ni racine ni désigné est **bloqué** (*blocking*) : il ne transmet rien, mais écoute les
BPDU, pour se réactiver si un chemin disparaît. L'arbre couvrant ainsi obtenu n'a plus de boucle.

Un port passe par les états *blocking* → *listening* (15 s) → *learning* (15 s) → *forwarding*
(*forward delay*, 15 s par étape) : un pont STP met donc **environ 30 s** à commuter après son
activation, et une reconfiguration prend 30 à 50 s (*max age* 20 s : délai sans BPDU avant de
considérer un chemin perdu). Le **RSTP** (802.1w) converge en quelques secondes et le MSTP
(802.1s) gère un arbre par groupe de VLAN ; le noyau Linux ne fait que le STP classique (`mstpd`
pour les autres).

Sous Linux :

```
ip link set br0 type bridge stp_state 1          # active STP (0 : désactive)
ip link set br0 type bridge priority 4096        # priorité (0 à 65535 ; plus petite = racine)
bridge link                                      # état de chaque port : forwarding, blocking...
ip -d link show br0                              # bridge_id, root_id (l'identifiant de la racine),
                                                 # root_port, hello_time, max_age, forward_delay (centièmes de seconde)
tcpdump -n -v -i eth0 stp                        # les BPDU (-v : les temporisateurs et root-id)
```

`ip` écrit un identifiant de pont sans les zéros de tête des octets de l'adresse MAC : le pont
d'adresse `00:00:5e:00:53:0a` et de priorité 32768 a pour `bridge_id` `8000.0:0:5e:0:53:a` ;
`tcpdump` écrit `8000.00:00:5e:00:53:0a`.

Un pont dont STP est désactivé laisse passer les BPDU des autres (il est pour eux un simple
câble) : si un seul pont de la boucle fait du STP, il reçoit ses propres BPDU et bloque lui-même
l'un de ses ports.

Deux ponts de même priorité : le plus petit identifiant est celui dont l'**adresse MAC** est la
plus petite, ce qui fait une racine choisie par le hasard des adresses ; en pratique on fixe la
racine en lui donnant une priorité plus petite (et une priorité de secours au pont suivant).
Dans un pont qui n'est pas la racine, le port racine est celui par lequel les BPDU de la racine
arrivent au meilleur coût ; à coût égal, celui qui reçoit les BPDU du port de la racine au plus
petit **identifiant de port** (le premier port ajouté au pont racine est le port 1).

Après un changement de topologie, les ponts STP oublient vite les adresses apprises : le
drapeau *topology change* des BPDU leur fait raccourcir la durée de vie des entrées de leur table
MAC (30 s sous Linux, le temps du changement) ; un switch qui ne fait pas de STP, lui, garde ses
entrées jusqu'à leur expiration : une adresse apprise derrière un port depuis bloqué reste
injoignable jusqu'à ce qu'une trame de diffusion (ARP) venant d'elle lui fasse réapprendre le bon
port.
""")
            + info_subtitle(tr("Aide-mémoire"), tag="cheatsheet")
            + tr("""

| besoin | commande |
|--------|----------|
| interfaces, adresses MAC, adresses IP | `ip link`, `ip -br link`, `ip -br address`, `ip -d link show br0` |
| pont | `ip link add br0 type bridge`, `ip link set ethX master br0`, `ip link set br0 up`, `bridge link` |
| table MAC du pont | `bridge fdb show br br0`, `bridge -s fdb show br br0`, `ip link set br0 type bridge ageing_time 3000` |
| table ARP | `ip neigh`, `ip neigh flush all` |
| capture | `tcpdump -e -n -i eth0 icmp`, `tcpdump -n -v -i eth0 stp`, `tshark -i eth0`, `wireshark` |
| latence | `ping -c 10 192.0.2.1` (ligne `rtt min/avg/max`) |
| serveurs de test (TCP 80 et 8080, UDP 530 et 630) | `curl http://m22/`, `curl http://m22:8080/`, `echo bonjour | nc -u -w 1 m22 530`, `ss -tulnp` |
| filtrage niveau 2 | `nft add table bridge filter`, `nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'`, `nft add rule bridge filter forward ... drop`, `nft list ruleset` |
| adresse sur le pont | `ip address add A.B.C.D/24 dev br0`, `ip route add default via ...` |
| STP | `ip link set br0 type bridge stp_state 1`, `ip link set br0 type bridge priority N`, `bridge link`, `ip -d link show br0` |
""")
        )

    # -- the commands of the reference solution (used by the solve states and the instructor texts) ----

    def cmds_bridge(self) -> List[str]:
        """br0 with eth0 and eth1 as ports, STP off as the handout asks (the bridge of parts 2 to 5)."""
        return ["ip link set eth0 up", "ip link set eth1 up", f"ip link add {BRIDGE} type bridge",
                f"ip link set eth0 master {BRIDGE}", f"ip link set eth1 master {BRIDGE}", f"ip link set {BRIDGE} up"]

    def cmds_ageing(self) -> List[str]:
        """Part 3: the ageing time of the MAC table, in centiseconds."""
        return [f"ip link set {BRIDGE} type bridge ageing_time {AGEING_SECONDS * 100}"]

    def cmds_filter(self) -> List[str]:
        """Part 4: m42 cannot reach the exterior any more (frames from m42 to the MAC of gw)."""
        d = self.data
        return [f"nft add table bridge {FILTER_TABLE}",
                f"nft 'add chain bridge {FILTER_TABLE} {FILTER_CHAIN} "
                "{ type filter hook forward priority 0; policy accept; }'",
                f"nft add rule bridge {FILTER_TABLE} {FILTER_CHAIN} ether saddr {mac_text(d.macs.m42)} "
                f"ether daddr {mac_text(d.macs.gw_lan4)} drop"]

    def cmds_filter_by_ip(self) -> List[str]:
        """Part 4, the variant by IP addresses shown in the solution."""
        d = self.data
        return [f"nft add rule bridge {FILTER_TABLE} {FILTER_CHAIN} ip saddr {d.ips.m42.ip} ip daddr != {d.nets.lan4} drop"]

    def cmds_bridge_address(self) -> List[str]:
        """Part 5: the address of b5 on the bridge and its default route."""
        d = self.data
        return [f"ip address add {d.ips.b5} dev {BRIDGE}", f"ip route replace default via {d.ips.gw_lan5.ip}"]

    def cmds_stp_bridge(self) -> List[str]:
        """Part 6a: br0 with STP on each of the two bridges (STP on before the ports: no storm)."""
        return ["ip link set eth0 up", "ip link set eth1 up", f"ip link add {BRIDGE} type bridge stp_state 1",
                f"ip link set eth0 master {BRIDGE}", f"ip link set eth1 master {BRIDGE}", f"ip link set {BRIDGE} up"]

    def cmds_root(self) -> List[str]:
        """Part 6c: the bridge that was not elected becomes the root."""
        return [f"ip link set {BRIDGE} type bridge priority {ROOT_PRIORITY}"]

    # -- states -----------------------------------------------------------------------------

    def hosts_content(self, machine: str) -> str:
        """/etc/hosts of *machine*: every host, b5, ext1, and `gw` as the gateway of its own site."""
        d = self.data
        entries = [(m, getattr(d.ips, m)) for m in HOSTS]
        entries += [(ADDRESSED_BRIDGE, getattr(d.ips, ADDRESSED_BRIDGE)), ('ext1', d.ips.ext1), ('gw_ext', d.ips.gw_ext)]
        site = SITE_OF.get(machine)
        if site in GW_SITES:
            entries.append(('gw', getattr(d.ips, f'gw_lan{site}')))
        elif machine == 'ext1':
            entries.append(('gw', d.ips.gw_ext))
        lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}", ""]
        lines += [f"{ip.ip}\t\t{name}.{DOMAIN}\t{name}" for name, ip in entries]
        return "\n".join(lines) + "\n"

    def _configure_network(self):
        d = self.data
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1; set_ip_forward() also remounts
            # /proc/sys read-write, which the students need for their own `sysctl -w`.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == 'gw'))
        for n, site in SITES.items():
            for m in site['upper'] + site['lower']:
                # the hosts of the lower switch reach nothing beyond it until the bridge of the site forwards
                self.cmd(m, f"ip address add {getattr(d.ips, m)} dev eth0")
                if site['gw']:
                    self.cmd(m, f"ip route add default via {getattr(d.ips, f'gw_lan{n}').ip}")
            if site['gw']:
                dev = GW_INTERFACES[n]
                self.cmd('gw', f"ip link set {dev} up; ip address add {getattr(d.ips, f'gw_lan{n}')} dev {dev}")
            for m in site['bridges']:
                # the handout: the interfaces of the bridge machines are not configured
                self.cmd(m, "ip link set eth0 down; ip link set eth1 down")
        self.cmd('gw', f"ip link set {GW_EXT_INTERFACE} up; ip address add {d.ips.gw_ext} dev {GW_EXT_INTERFACE}")
        self.cmd('ext1', f"ip address add {d.ips.ext1} dev eth0")
        self.cmd('ext1', f"ip route add default via {d.ips.gw_ext.ip}")
        for m in STP_BRIDGES:
            for dev in ('eth0', 'eth1'):
                self.cmd(m, STORM_CAP.format(dev=dev))

    @sre_state(user_allowed=False)
    def initial(self):
        self._configure_network()
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", self.hosts_content(m))
            # no DNS in the lab: an empty resolver fails fast instead of timing out
            self.file(m, "/etc/resolv.conf", "")
        for m in SERVER_MACHINES:
            install_echo_server(net_scheme=self, machine=m, ports=HTTP_PORTS, udp_ports=UDP_PORTS)

    # The solution of each part, applicable more than once: what an earlier application or the
    # students left on the bridge machine of the part is removed first.

    def _solve_part2(self):
        self.cmd('b2', f"ip link del {BRIDGE} 2>/dev/null; true")
        for c in self.cmds_bridge():
            self.cmd('b2', c)

    def _solve_part3(self):
        self.cmd('b3', f"ip link del {BRIDGE} 2>/dev/null; true")
        for c in self.cmds_bridge() + self.cmds_ageing():
            self.cmd('b3', c)

    def _solve_part4(self):
        self.cmd('b4', f"ip link del {BRIDGE} 2>/dev/null; nft delete table bridge {FILTER_TABLE} 2>/dev/null; true")
        for c in self.cmds_bridge() + self.cmds_filter():
            self.cmd('b4', c)

    def _solve_part5(self):
        self.cmd('b5', f"ip link del {BRIDGE} 2>/dev/null; ip address flush dev eth0; ip address flush dev eth1; true")
        for c in self.cmds_bridge() + self.cmds_bridge_address():
            self.cmd('b5', c)

    def _solve_part6(self):
        """The ports of the two STP bridges need about 30 s to reach the forwarding state."""
        _first_root, final_root = stp_roots(self.data)
        for m in STP_BRIDGES:
            self.cmd(m, f"ip link del {BRIDGE} 2>/dev/null; true")
            for c in self.cmds_stp_bridge():
                self.cmd(m, c)
        for c in self.cmds_root():
            self.cmd(final_root, c)

    @sre_state(user_allowed=False, description=tr("Partie 1 : rien à configurer, les réponses du formulaire",
                                                  en="Part 1: nothing to configure, the answers of the form"))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Partie 2 : le pont br0 sur b2",
                                                  en="Part 2: the bridge br0 on b2"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : le pont br0 sur b3 et la durée de vie de sa table MAC",
                                                  en="Part 3: the bridge br0 on b3 and the lifetime of its MAC table"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : le pont br0 sur b4 et le filtrage de m42",
                                                  en="Part 4: the bridge br0 on b4 and the filtering of m42"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : le pont br0 sur b5, son adresse IP et sa route par défaut",
                                                  en="Part 5: the bridge br0 on b5, its IP address and its default route"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Partie 6 : les ponts STP b6a et b6b, la racine fixée par la priorité "
                                                  "(attendre 30 s)",
                                                  en="Part 6: the STP bridges b6a and b6b, the root set by the priority "
                                                     "(wait 30 s)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Solution complète : les six parties (attendre 30 s pour STP)",
                                                  en="Complete solution: the six parts (wait 30 s for STP)"))
    def final(self):
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()

# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower()


def _digits(s) -> str:
    return ''.join(ch for ch in (s or '') if ch.isdigit())


def _is_int(answer, expected: int) -> bool:
    return _digits(answer) == str(expected)


def _same_mac(answer, expected) -> bool:
    return normalize_mac(answer) != '' and normalize_mac(answer) == normalize_mac(expected)


def _float_in(answer, low: float, high: float) -> bool:
    try:
        value = float((answer or '').strip().replace(',', '.').replace('ms', ''))
    except ValueError:
        return False
    return low < value < high


def _is_priority(answer, expected: int) -> bool:
    """The priority of a bridge id typed in decimal (4096) or as tcpdump / ip print it (1000, 0x1000)."""
    text = _norm(answer).replace('0x', '')
    if text.isdigit() and int(text) == expected:
        return True
    try:
        return int(text, 16) == expected and len(text) == 4
    except ValueError:
        return False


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
        for m in BRIDGES:
            for c in ("bridge link", f"ip -d link show {BRIDGE}"):
                self.test(m, c, allow_error=True)
        self.test('b3', "bridge fdb show", allow_error=True)
        self.test('b4', "nft list ruleset", allow_error=True)
        for c in ("ip -br address", "ip route"):
            self.test('b5', c, allow_error=True)

        # ---------------- the state of the machines (every test is registered on every pass) --
        links = {m: get_ip_links(self, m) for m in BRIDGES}
        infos = {m: bridge_info(links[m], BRIDGE) for m in BRIDGES}
        states = {m: port_states(infos[m]) for m in STP_BRIDGES}
        first_root, final_root = stp_roots(d)
        addrs_b5 = get_ip_addresses_json(self, 'b5')
        routes_b5 = get_routes(self, 'b5')
        rules = parse_bridge_rules(get_ruleset(self, 'b4'))
        # the MAC table is read at step 2, after the pings of step 1 have crossed the bridge
        fdb = get_fdb(self, 'b3', BRIDGE, step=2)

        def built(m):
            # br0 exists on m with eth0 and eth1 as its ports, the three interfaces up
            ports = bridge_ports(links[m]).get(BRIDGE)
            return (ports is not None and 'eth0' in ports and 'eth1' in ports
                    and link_up(links[m], BRIDGE) and link_up(links[m], 'eth0') and link_up(links[m], 'eth1'))

        def ping(src, dest, flush_arp=False):
            # flush_arp: the switches s61 / s62 keep a stale MAC entry towards a port STP has just
            # blocked until it expires (~100 s); the broadcast ARP request of the pinging machine
            # makes them learn again (and its reply refreshes the other switch)
            prefix = "ip neigh flush all; " if flush_arp else ""
            out, _ = self.test(src, f"{prefix}{PING} {dest.ip}", allow_error=True)
            return 'bytes from' in (out or '')

        p = {
            'm22_m21': ping('m22', d.ips.m21), 'm21_m22': ping('m21', d.ips.m22), 'm22_ext1': ping('m22', d.ips.ext1),
            # part 3: these two only fill the MAC table of b3, read at step 2
            'm32_m31': ping('m32', d.ips.m31), 'm33_m31': ping('m33', d.ips.m31),
            'm42_m41': ping('m42', d.ips.m41), 'm41_m42': ping('m41', d.ips.m42),
            'm42_ext1': ping('m42', d.ips.ext1), 'm43_ext1': ping('m43', d.ips.ext1),
            'm51_b5': ping('m51', d.ips.b5), 'm52_b5': ping('m52', d.ips.b5), 'gw_b5': ping('gw', d.ips.b5),
            'b5_ext1': ping('b5', d.ips.ext1),
            'm62_m61': ping('m62', d.ips.m61, flush_arp=True), 'm61_m62': ping('m61', d.ips.m62, flush_arp=True),
            'm62_ext1': ping('m62', d.ips.ext1, flush_arp=True),
        }
        ports_b2 = bridge_ports(links['b2']).get(BRIDGE)
        blocking = {m: [port for port, state in states[m].items() if state == 'blocking'] for m in STP_BRIDGES}
        concerned = drop_rules_for(rules, mac=d.macs.m42, ip=d.ips.m42)

        # The texts of a question are not indented: the first one starts at the margin, so an
        # indented one would be drawn as a code block.
        values = {**{m: getattr(d.ips, m).ip for m in HOSTS},
                  **{f'lan{n}': getattr(d.nets, f'lan{n}') for n in SITES},
                  **{f'gw{n}': getattr(d.ips, f'gw_lan{n}').ip for n in GW_SITES},
                  'b5': d.ips.b5.ip, 'ext': d.nets.ext, 'ext1': d.ips.ext1.ip, 'gw_ext': d.ips.gw_ext.ip}
        addressing = tr("""
| partie | réseau du site | switch `sN1` | pont | switch `sN2` |
|--------|----------------|--------------|------|--------------|
| 1 et 2 | `{lan2}` | `m21` (`{m21}`), `gw` (`{gw2}`) | `b2` | `m22` (`{m22}`), `m23` (`{m23}`) |
| 3 | `{lan3}` | `m31` (`{m31}`) | `b3` | `m32` (`{m32}`), `m33` (`{m33}`) |
| 4 | `{lan4}` | `m41` (`{m41}`), `gw` (`{gw4}`) | `b4` | `m42` (`{m42}`), `m43` (`{m43}`) |
| 5 | `{lan5}` | `m51` (`{m51}`), `gw` (`{gw5}`) | `b5` (à venir : `{b5}` sur `br0`) | `m52` (`{m52}`) |
| 6 | `{lan6}` | `m61` (`{m61}`), `gw` (`{gw6}`) | `b6a` et `b6b`, en parallèle | `m62` (`{m62}`) |

`gw` est la passerelle des sites des parties 2, 4, 5 et 6 (une interface dans chacun) vers le
réseau `ext` (`{ext}`), « l'extérieur », où se trouve `ext1` (`{ext1}`) ; l'adresse de `gw` y est
`{gw_ext}`. Le site de la partie 3 n'a pas de passerelle.
""").format(**values)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="e509aaa32ad38066",
            description=tr("""
Lisez l'onglet **Informations** : il présente les ponts Ethernet, leur réalisation sous Linux,
la façon de les observer, le filtrage de niveau 2 avec nftables et le protocole STP.

**La maquette** (onglet *Schéma*) est faite de cinq **sites indépendants**, un par thème. Chaque
site est un réseau IP réparti sur deux switchs, `sN1` et `sN2` (N est le numéro de la partie), que
seule une machine pont peut relier : `eth0` du pont est sur `sN1`, `eth1` sur `sN2`. Les
interfaces des machines pont ne sont **pas configurées** : dans chaque partie, c'est à vous d'en
faire un pont. Tant qu'il n'existe pas, les machines de `sN2` sont isolées.
""")
            + addressing
            + tr("""
Déjà en place (ne pas modifier) : les adresses ci-dessus (sauf celle de `b5`, partie 5), la
route par défaut vers `gw` des machines des sites qui ont une passerelle et de `ext1`, le routage
sur `gw`, les noms dans `/etc/hosts` (ceux des machines, `b5`, `ext1`, et `gw` pour la passerelle
du site). Il n'y a pas de DNS. Sur chaque machine sauf les ponts tourne un **serveur de test**
HTTP (ports TCP 80 et 8080) et UDP (ports 530 et 630) qui répond par son nom et par les adresses
et ports du serveur et du client (`curl http://m21/`, `echo bonjour | nc -u -w 1 m21 530` ;
section @@ref:observing@@ des Informations) : de quoi observer et filtrer autre chose que des
`ping`.
Les adresses **MAC** ne sont pas données : lisez-les sur les machines (`ip link`, `ip neigh`,
`bridge fdb show`). Par sécurité, les interfaces de `b6a` et `b6b` sont bridées à {cap} (`tc qdisc
show`) : une tempête de diffusion dans la boucle de la partie 6 reste dans son site et ne sature
pas votre machine.

**Plan du TP.**

1. **Sans pont** (site de la partie 2, avant d'y créer le pont) : m21 et m22 ne se joignent pas ;
2. **Le pont `br0`** sur b2 : m22 joint m21 et l'extérieur ; transparence (captures, ARP, adresse
   MAC du pont) ; latence avec ou sans pont ;
3. **Table MAC** du pont de b3 et durée de vie des entrées ;
4. **Filtrage** sur le pont de b4 : m42 ne doit plus joindre l'extérieur (famille `bridge` de
   nftables) ;
5. **Adresse IP** sur le pont de b5 : b5 joignable et joint l'extérieur ;
6. **Redondance et STP** : deux ponts `b6a` et `b6b` en parallèle ; élection de la racine, port
   bloqué, BPDU, puis changement de racine par la priorité.

Règles valables pour tout le TP :

- les six parties sont **indépendantes** : chacune a son site et sa machine pont, et se fait
  sans les autres, dans l'ordre que vous voulez (la partie 1 s'observe sur le site de la partie 2
  **avant** d'y créer le pont) ;
- la configuration d'une partie terminée reste en place (l'évaluation vérifie l'état final de
  tout) ;
- toute la configuration de ce TP est volatile (`ip`, `nft`) : elle ne survit pas au redémarrage
  d'une machine ;
- le nom des ponts est imposé : **`{bridge}`** sur chaque machine pont ;
- avec STP actif, un pont met **30 secondes** à commuter : patientez avant de conclure ;
- l'évaluation observe la maquette telle qu'elle tourne (`ip -d link` sur les machines pont,
  `bridge fdb` sur `b3`, `nft list ruleset` sur `b4`, les adresses de `b5`, l'état STP de `b6a` et
  `b6b`, puis des `ping` **depuis vos machines**).
""").format(bridge=BRIDGE, cap=STORM_CAP_RATE.replace('mbit', ' Mbit/s'))
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. Les états `solve_part1` à `solve_part6` (onglet *Appliquer une configuration*) appliquent
chacun la solution de leur partie, sur son site seulement, et remplissent ses formulaires ; `final`
les applique tous : `br0` sur `b2` ; `br0` sur `b3` avec `ageing_time` de 30 s ; `br0` sur `b4` avec
la table `bridge filter` et sa règle `drop` ; `br0` sur `b5` avec l'adresse `{b5}` et la route par
défaut ; `br0` avec STP sur `b6a` et `b6b` et la priorité {root_priority} sur `{final_root}`. Ils sont
ré-applicables. Après `solve_part6` ou `final`, il faut attendre **30 s** (états *listening* puis
*learning* des ports STP) avant une évaluation complète.

Adresses MAC de cette instance : {host_macs} ; `gw` : {gw_macs}. Ponts : {bridge_macs}. À priorité
égale, **`{first_root}`** est élue racine de la partie 6 (plus petite adresse MAC), puis `{final_root}`
le devient avec la priorité {root_priority}.

L'évaluation lit `ip -j -d link` sur les six machines pont (ponts, ports, états STP, `root_id` /
`bridge_id`, `ageing_time`), `bridge -j fdb show br br0` sur `b3` après ses pings, `nft list ruleset`
sur `b4` (famille `bridge` : une règle `drop` concernant `m42`), `ip -j -4 addr` et `ip route` sur
`b5`, puis seize `ping` depuis les machines des sites, `gw` et `b5` (celui de `m42` vers `ext1` doit
échouer : 4 s ; ceux de la partie 6 sont précédés de `ip neigh flush all`). Chaque partie ne lit que
son site : une partie non commencée vaut 0, une partie terminée vaut tous ses points quoi qu'il en
soit des autres. Les ports de `b6a` et `b6b` sont bridés par `tc` (tbf {cap}) : deux ponts sans STP
font une tempête de diffusion visible sur leur site mais inoffensive. Les serveurs de test (HTTP
80 / 8080 et UDP 530 / 630 sur toutes les machines sauf les ponts, journal
`/var/log/sre_server_echo.log`) ne sont pas évalués.
""").format(b5=d.ips.b5.ip, root_priority=ROOT_PRIORITY, final_root=final_root, first_root=first_root,
            host_macs=", ".join(f"{m} `{mac_text(getattr(d.macs, m))}`" for m in HOSTS),
            gw_macs=", ".join(f"site {n} `{mac_text(getattr(d.macs, f'gw_lan{n}'))}`" for n in GW_SITES),
            bridge_macs=", ".join(f"{b} eth0 `{mac_text(getattr(d.macs, b + '_eth0'))}` / eth1 "
                                  f"`{mac_text(getattr(d.macs, b + '_eth1'))}` (`br0` = `{bridge_mac(d, b)}`)"
                                  for b in BRIDGES),
            cap=STORM_CAP_RATE.replace('mbit', ' Mbit/s'))),
        )

        # =====================================================================
        # Part 1 — without a bridge (question 1), on the site of part 2
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Sans pont (question 1)"))

        q1_answers = {"why": "two_domains", "m22_m23": "same_switch"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Deux switchs sans pont"),
            hash="51083d5d95846312",
            description=tr("""
Sur le site de la partie 2, les interfaces de la machine `b2` ne sont pas configurées (`ip link`
sur `b2` : `eth0` et `eth1` sont `DOWN`). **Avant d'y créer le pont**, vérifiez que `m21` (`{m21}`)
et `m22` (`{m22}`) ne peuvent pas communiquer (`ping`), alors que `m22` et `m23` (`{m23}`) le
peuvent, et que `m21` joint `ext1` (`{ext1}`) par `gw`. Pendant le `ping {m21}` de `m22`, capturez
sur `m22` avec `tcpdump -e -n -i eth0` : que fait `m22` ?
""").format(m21=d.ips.m21.ip, m22=d.ips.m22.ip, m23=d.ips.m23.ip, ext1=d.ips.ext1.ip)
            + tr("""
- pourquoi m21 et m22 ne se joignent-elles pas, bien qu'elles aient des adresses du même réseau ? @@{why:>s21 et s22 ne sont reliés par rien : deux domaines de diffusion séparés, la requête ARP de m22 (diffusion) n'arrive jamais à m21>>>two_domains|il manque une route sur m22 vers le réseau de m21>>>route|gw bloque le trafic entre s21 et s22>>>gw_blocks|m21 et m22 sont dans deux réseaux IP différents>>>different_networks}@@
- et m22 et m23 ? @@{m22_m23:>elles se joignent : même switch s22, donc même domaine de diffusion>>>same_switch|elles ne se joignent pas non plus>>>no|elles se joignent grâce à gw>>>via_gw}@@
""")
            + instructor(tr("""
**Solution.** Rien à configurer. `m22` émet des requêtes ARP `who-has {m21} tell {m22}` en diffusion
(`ff:ff:ff:ff:ff:ff`) qui ne quittent pas `s22` : `ping` affiche `Destination Host Unreachable`.
`m22` et `m23` sont sur le même switch, `m21` joint `ext1` par `gw` (sur `s21`).

- Réponses : deux domaines de diffusion séparés ; m22 et m23 se joignent (même switch).
- Cette question n'est évaluée que par le formulaire (l'état final de la maquette a un pont).
""").format(m21=d.ips.m21.ip, m22=d.ips.m22.ip)),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )

        self.add_grade_element(
            title=no_tr("q_no_bridge"), max_grade=4, grade_part=part1, scope=CHOICE_SCOPE,
            grade=3 * int(_norm(q1.get("why")) == "two_domains") + int(_norm(q1.get("m22_m23")) == "same_switch"),
            description=tr("sans pont : deux domaines de diffusion séparés ; m22 et m23 sur le même switch"),
        )

        # =====================================================================
        # Part 2 — the bridge br0 on b2 (questions 2 to 4)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Le pont br0 (questions 2 à 4)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Le pont br0 sur b2"),
            hash="8989ae1e04f27d30",
            description=tr("""
Sur `b2`, activez les deux interfaces puis créez un pont nommé **`{bridge}`** entre `eth0` et
`eth1` (section @@ref:linux-bridges@@ des Informations), **sans STP** (c'est le réglage par défaut ; avec STP le
pont mettrait 30 s à commuter), et activez-le. Vérifiez qu'à présent `m22` (`{m22}`) joint `m21`
(`{m21}`) et l'extérieur (`ext1`, `{ext1}`), et que `m21` joint `m22`. Regardez `bridge link` et
`ip -d link show {bridge}` sur `b2`.
""").format(bridge=BRIDGE, m21=d.ips.m21.ip, m22=d.ips.m22.ip, ext1=d.ips.ext1.ip)
            + instructor(tr("""
**Solution.** Sur `b2` :

```
{cmds}```

(`brctl addbr br0 ; brctl stp br0 off ; brctl addif br0 eth0 ; brctl addif br0 eth1 ; ip link set br0
up` dans le sujet d'origine.) `b2` ne fait que commuter : aucune adresse IP n'est nécessaire. `ip -d
link show br0` montre `stp_state 0`, `bridge_id {id_br0}` (priorité 32768 en hexadécimal, puis
l'adresse MAC du pont `{mac_br0}`, que `ip` écrit sans les zéros de tête de ses octets).
L'évaluation vérifie `br0` (type `bridge`, ports `eth0` et `eth1` : `master br0`), les trois
interfaces `up`, et des `ping` de `m22` vers `m21`, de `m21` vers `m22` et de `m22` vers `ext1`.
""").format(cmds=_lines(self.net_scheme.cmds_bridge()), mac_br0=bridge_mac(d, 'b2'),
            id_br0=ip_bridge_id(DEFAULT_PRIORITY, bridge_mac(d, 'b2')))),
        )

        q3_answers = {"src_mac": "m22", "arp": "m22_mac", "m23_sees": "nothing", "br0_mac": bridge_mac(d, 'b2'),
                      "br0_mac_origin": "lowest_port"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Transparence du pont"),
            hash="c804d2e1ad0b5ad2",
            description=tr("""
Depuis `m22`, lancez `ping {m21}` et observez :

- sur `b2`, `tcpdump -e -n -i eth0 icmp` puis `tcpdump -e -n -i eth1 icmp` (les trames telles
  qu'elles entrent et sortent du pont) ;
- sur `m21`, `ip neigh` (sa table ARP) après le ping ;
- sur `m23`, `tcpdump -e -n -i eth0` pendant le ping de `m22` vers `m21` (videz d'abord la table
  ARP de `m22` avec `ip neigh flush all` pour revoir l'échange ARP) ;
- sur `b2`, `ip link show {bridge}` : l'adresse MAC du pont, à comparer à celles de `eth0` et
  `eth1`.

**Questions.**
""").format(m21=d.ips.m21.ip, bridge=BRIDGE)
            + tr("""
- adresse MAC **source** des trames ICMP vues sur `eth0` de `b2` (du côté de m21) : @@{src_mac:>celle de m22 : le pont ne modifie pas les trames>>>m22|celle de eth1 de b2 : le pont réémet avec sa propre adresse>>>b2_eth1|celle de eth0 de b2>>>b2_eth0|celle de gw>>>gw}@@
- dans la table ARP de `m21`, l'adresse IP de `m22` correspond à : @@{arp:>l'adresse MAC de m22>>>m22_mac|l'adresse MAC du pont br0>>>bridge_mac|l'adresse MAC de gw>>>gw_mac|rien : m21 n'a pas d'entrée pour m22>>>none}@@
- sur `m23`, pendant le ping de m22 vers m21 : @@{m23_sees:>seulement la requête ARP de m22 (diffusion), pas les trames ICMP : le switch s22 ne les lui transmet pas>>>nothing|toutes les trames ICMP du ping : s22 répète tout>>>all|les trames ICMP aller mais pas les réponses>>>requests_only|la requête ARP et la réponse ARP de m21>>>arp_both}@@
- adresse MAC du pont `br0` : @@{br0_mac:[0-9a-fA-F:-]+}@@
- d'où vient-elle ? @@{br0_mac_origin:>c'est la plus petite des adresses MAC de ses ports>>>lowest_port|c'est une adresse aléatoire sans lien avec les ports>>>random|c'est celle de eth0, le premier port ajouté>>>first_port|c'est celle de la machine m21>>>m21}@@
""")
            + instructor(tr("""
**Solution.** Sur `eth0` comme sur `eth1` de `b2`, les trames ICMP vont de `{mac_m22}` (m22) à
`{mac_m21}` (m21) et retour : le pont les commute sans les modifier. `ip neigh` sur `m21` donne
`{m22} dev eth0 lladdr {mac_m22}`. Sur `m23`, seule la requête ARP de `m22` (diffusion) passe ; la
réponse ARP de `m21` est unicast vers `m22` et les trames ICMP aussi : le switch `s22` les livre au seul
port de `m22`. `br0` a pris l'adresse `{mac_br0}`, la plus petite de `{mac_b2_eth0}` (eth0) et
`{mac_b2_eth1}` (eth1).

- Réponses : celle de m22 ; l'adresse MAC de m22 ; seulement la requête ARP ; `{mac_br0}` ; la plus petite des
  adresses de ses ports.
""").format(mac_m22=mac_text(d.macs.m22), mac_m21=mac_text(d.macs.m21), m22=d.ips.m22.ip, mac_br0=bridge_mac(d, 'b2'),
            mac_b2_eth0=mac_text(d.macs.b2_eth0), mac_b2_eth1=mac_text(d.macs.b2_eth1))),
            cheat_answers={"final": q3_answers, "solve_part2": q3_answers},
        )

        q4_answers = {"rtt_bridged": "0.5", "rtt_direct": "0.2", "conclusion": "bridge_delay"}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Latence avec et sans pont"),
            hash="338cdd86da44c550",
            description=tr("""
Déterminez la durée moyenne du `ping` entre `m22` et `m21` (`{m21}`, à travers le pont) puis entre
`m22` et `m23` (`{m23}`, sur le même switch), sur une dizaine d'essais chacun (`ping -c 10`, ligne
`rtt min/avg/max`). Qu'en concluez-vous ?
""").format(m21=d.ips.m21.ip, m23=d.ips.m23.ip)
            + tr("""
- durée moyenne m22 → m21, en ms : @@{rtt_bridged:[0-9.,]+}@@
- durée moyenne m22 → m23, en ms : @@{rtt_direct:[0-9.,]+}@@
- conclusion : @@{conclusion:>le trajet par le pont est plus long : chaque trame est reçue en entier puis réémise par b2 (store and forward), et traverse un second switch>>>bridge_delay|les deux durées sont identiques : un pont est transparent, donc sans effet sur le délai>>>same|le trajet par le pont est plus court : b2 accélère les trames>>>faster|le trajet par le pont est plus long parce que b2 route les paquets>>>routing}@@
""")
            + instructor(tr("""
**Solution.** Les valeurs dépendent de la machine hôte (quelques dixièmes de milliseconde) ; le
trajet `m22` → `m21` traverse `s22`, le pont `b2` (réception complète de la trame, consultation de la
table MAC, réémission) puis `s21` : il est en moyenne plus long que `m22` → `m23` (un seul switch). Le
formulaire est évalué sur la conclusion et sur la présence de deux mesures plausibles (0 à 1000 ms).

- Réponses : les deux moyennes mesurées (ligne `rtt min/avg/max` de chaque `ping -c 10`) ; le trajet
  par le pont est plus long (store and forward, second switch).
""")),
            cheat_answers={"final": q4_answers, "solve_part2": q4_answers},
        )

        self.add_grade_element(
            title=no_tr("bridge_ports"), max_grade=4, grade_part=part2,
            grade=0 if ports_b2 is None else 2 * int('eth0' in ports_b2) + 2 * int('eth1' in ports_b2),
            description=tr("{bridge} est un pont dont eth0 et eth1 sont les ports (sur b2)").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("bridge_up"), max_grade=2, grade_part=part2,
            grade=2 * int(link_up(links['b2'], BRIDGE) and link_up(links['b2'], 'eth0') and link_up(links['b2'], 'eth1')),
            description=tr("{bridge}, eth0 et eth1 sont actives (up) sur b2").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("bridged_connectivity"), max_grade=6, grade_part=part2,
            grade=2 * int(p['m22_m21']) + 2 * int(p['m21_m22']) + 2 * int(p['m22_ext1']),
            description=tr("à travers le pont : m22 joint m21, m21 joint m22, m22 joint ext1"),
        )
        self.add_grade_element(
            title=no_tr("q_transparency_typed"), max_grade=1, grade_part=part2,
            grade=int(_same_mac(q3.get("br0_mac"), bridge_mac(d, 'b2'))),
            description=tr("transparence : adresse MAC de br0"),
        )
        self.add_grade_element(
            title=no_tr("q_transparency"), max_grade=5, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_norm(q3.get("src_mac")) == "m22") + int(_norm(q3.get("arp")) == "m22_mac")
                  + 2 * int(_norm(q3.get("m23_sees")) == "nothing")
                  + int(_norm(q3.get("br0_mac_origin")) == "lowest_port"),
            description=tr("transparence : adresses MAC inchangées, table ARP de m21, ce que voit m23, origine de "
                           "l'adresse MAC de br0"),
        )
        self.add_grade_element(
            title=no_tr("q_latency_typed"), max_grade=2, grade_part=part2,
            grade=int(_float_in(q4.get("rtt_bridged"), 0, 1000)) + int(_float_in(q4.get("rtt_direct"), 0, 1000)),
            description=tr("latence : deux mesures"),
        )
        self.add_grade_element(
            title=no_tr("q_latency"), max_grade=3, grade_part=part2, scope=CHOICE_SCOPE,
            grade=3 * int(_norm(q4.get("conclusion")) == "bridge_delay"),
            description=tr("latence : la conclusion (le pont ajoute un délai)"),
        )

        # =====================================================================
        # Part 3 — the MAC table of the bridge of b3 (question 5)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Table MAC du pont (question 5)"))

        q5_answers = {"port_m31": "eth0", "port_m33": "eth1", "mac_m33": mac_text(d.macs.m33)}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Table MAC et durée de vie des entrées"),
            hash="5242eed1f9d9071b",
            description=tr("""
Sur le site de la partie 3 (`m31` sur `s31`, `m32` et `m33` sur `s32`), faites de la machine `b3`
un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section @@ref:linux-bridges@@ des
Informations), et vérifiez que `m32` joint `m31` (`{m31}`).

Après des `ping` de `m32` vers `m31` et de `m33` vers `m31`, affichez la table MAC du pont sur `b3`
(`bridge fdb show br {bridge}` ; `bridge -s fdb show br {bridge}` ajoute l'ancienneté de chaque
entrée). Repérez les adresses apprises (sans `permanent`) et le port où chacune a été vue.

Réglez ensuite la durée de vie des entrées à **{ageing} secondes** (`ageing_time`, en centièmes
de seconde), vérifiez-la avec `ip -d link show {bridge}`, puis que l'entrée de `m33` disparaît
{ageing} s après son dernier échange (en l'absence de tout trafic de `m33`).

**Questions.**
""").format(bridge=BRIDGE, ageing=AGEING_SECONDS, m31=d.ips.m31.ip)
            + tr("""
- port de `br0` sur lequel l'adresse MAC de `m31` est apprise : @@{port_m31:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- port sur lequel celle de `m33` est apprise : @@{port_m33:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- adresse MAC de `m33` : @@{mac_m33:[0-9a-fA-F:-]+}@@
""")
            + instructor(tr("""
**Solution.** Sur `b3`, le pont :

```
{bridge_cmds}```

Après les `ping`, `bridge fdb show br br0` donne `{mac_m31} dev eth0 master br0` (m31, côté `s31`),
`{mac_m32} dev eth1 master br0` et `{mac_m33} dev eth1 master br0` (m32 et m33, côté `s32`) ; les
lignes `permanent` sont les adresses de `eth0` et `eth1`. Puis :

```
{cmds}```

`ip -d link show br0` affiche `ageing_time {centi}`. Sans trafic de `m33`, son entrée disparaît
après {ageing} s (`bridge -s fdb show br br0` montre l'ancienneté). Remarque : pendant un changement de
topologie STP (partie 6), le noyau ramène de lui-même la durée de vie à 2 × *forward delay* = 30 s
(`ageing_time 3000` apparaît alors pendant ~35 s même sans réglage), puis restaure la valeur réglée.

- Réponses : eth0 ; eth1 ; `{mac_m33}`.
- L'évaluation vérifie `br0` sur `b3` (ports `eth0` et `eth1`, interfaces `up`), relit la table après
  ses propres pings (m31 sur eth0, m32 et m33 sur eth1) et `ageing_time` ({centi} centièmes = {ageing} s).
""").format(mac_m31=mac_text(d.macs.m31), mac_m32=mac_text(d.macs.m32), mac_m33=mac_text(d.macs.m33),
            bridge_cmds=_lines(self.net_scheme.cmds_bridge()),
            cmds=_lines(self.net_scheme.cmds_ageing()), centi=AGEING_SECONDS * 100, ageing=AGEING_SECONDS)),
            cheat_answers={"final": q5_answers, "solve_part3": q5_answers},
        )

        self.add_grade_element(
            title=no_tr("mac_site_bridge"), max_grade=2, grade_part=part3,
            grade=2 * int(built('b3')),
            description=tr("{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b3)").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("q_fdb_typed"), max_grade=2, grade_part=part3,
            grade=2 * int(_same_mac(q5.get("mac_m33"), d.macs.m33)),
            description=tr("table MAC : adresse MAC de m33"),
        )
        self.add_grade_element(
            title=no_tr("q_fdb"), max_grade=2, grade_part=part3, scope=CHOICE_SCOPE,
            grade=int(_norm(q5.get("port_m31")) == "eth0") + int(_norm(q5.get("port_m33")) == "eth1"),
            description=tr("table MAC : port de m31, port de m33"),
        )
        self.add_grade_element(
            title=no_tr("fdb_learned"), max_grade=3, grade_part=part3,
            grade=int(fdb_port_of(fdb, d.macs.m31) == 'eth0') + int(fdb_port_of(fdb, d.macs.m32) == 'eth1')
                  + int(fdb_port_of(fdb, d.macs.m33) == 'eth1'),
            description=tr("le pont apprend m31 sur eth0, m32 et m33 sur eth1 (table lue après les pings de l'évaluation)"),
        )
        self.add_grade_element(
            title=no_tr("ageing_time"), max_grade=4, grade_part=part3,
            grade=4 * int(bool(infos['b3']) and infos['b3']['ageing_time'] == AGEING_SECONDS),
            description=tr("durée de vie des entrées de la table MAC de {bridge} : {ageing} s").format(
                bridge=BRIDGE, ageing=AGEING_SECONDS),
        )

        # =====================================================================
        # Part 4 — layer-2 filtering on the bridge of b4 (question 6)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Filtrage de niveau 2 (question 6)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("m42 ne doit plus joindre l'extérieur"),
            hash="3635e81495b525a6",
            description=tr("""
Sur le site de la partie 4 (`m41` et `gw` sur `s41`, `m42` et `m43` sur `s42`), faites de la
machine `b4` un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section
@@ref:linux-bridges@@ des Informations), et vérifiez que `m42` et `m43` joignent `m41` et
l'extérieur (`ext1`, `{ext1}`).

En utilisant la famille **`bridge`** de nftables et le hook **`forward`** (section @@ref:filtering@@ des
Informations), interdisez ensuite à `m42` (`{m42}`) de communiquer avec l'extérieur (au-delà de
`gw`), sans toucher aux autres communications : `m41` et `m42` doivent toujours se joindre, et
`m43` ne doit pas être affectée (elle joint toujours `ext1`). Les trames de `m42` vers l'extérieur
ont pour destination l'adresse MAC de `gw` : lisez-la dans `ip neigh` sur `m42` ou dans la table
du pont. Vérifiez avec `ping` depuis `m42`, `m41` et `m43`, et affichez votre règle avec `nft list
ruleset`.
""").format(bridge=BRIDGE, m42=d.ips.m42.ip, ext1=d.ips.ext1.ip)
            + instructor(tr("""
**Solution.** Sur `b4`, le pont :

```
{bridge_cmds}```

puis le filtre, par adresses MAC (m42 `{mac_m42}` → gw `{mac_gw}`) :

```
{cmds}```

ou, à la place de la dernière commande, par adresses IP (tout ce que m42 envoie hors de son réseau) :

```
{by_ip}```

Les requêtes de `m42` vers `ext1` ne sont plus commutées vers `s41` : `ping` n'a pas de réponse
(100 % de pertes). Les trames de `m42` vers `m41` (autre adresse MAC de destination) passent, celles
de `m43` aussi. L'évaluation vérifie `br0` sur `b4`, que `m42` ne joint plus `ext1` alors que `m43`
la joint et que `m41` et `m42` se joignent, et cherche dans la famille `bridge` de `nft list
ruleset` une règle `drop` qui mentionne `m42` (`ether saddr` / `ether daddr` ou `ip saddr` /
`ip daddr`), de préférence dans une chaîne du hook `forward`.
""").format(mac_m42=mac_text(d.macs.m42), mac_gw=mac_text(d.macs.gw_lan4),
            bridge_cmds=_lines(self.net_scheme.cmds_bridge()), cmds=_lines(self.net_scheme.cmds_filter()),
            by_ip=_lines(self.net_scheme.cmds_filter_by_ip()))),
        )

        # "blocked" needs its positive probe (m42 still reaches m41 through the bridge), and the
        # other communications only count once m42 no longer reaches the outside: a bridge
        # without a filter scores nothing here but its own element
        self.add_grade_element(
            title=no_tr("filter_site_bridge"), max_grade=2, grade_part=part4,
            grade=2 * int(built('b4')),
            description=tr("{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b4)").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("filter_m2_blocked"), max_grade=5, grade_part=part4,
            grade=5 * int(not p['m42_ext1'] and p['m42_m41']),
            description=tr("m42 ne joint plus ext1 (et joint toujours m41)"),
        )
        self.add_grade_element(
            title=no_tr("filter_others_ok"), max_grade=3, grade_part=part4,
            grade=int(not p['m42_ext1']) * (2 * int(p['m43_ext1']) + int(p['m42_m41'] and p['m41_m42'])),
            description=tr("une fois m42 coupée de l'extérieur : m43 joint toujours ext1, m41 et m42 se joignent toujours"),
        )
        self.add_grade_element(
            title=no_tr("filter_rule"), max_grade=4, grade_part=part4,
            grade=2 * int(bool(concerned)) + 2 * int(any(rule['hook'] == 'forward' for rule in concerned)),
            description=tr("une règle drop de la famille bridge concernant m42, dans le hook forward"),
        )

        # =====================================================================
        # Part 5 — an IP address on the bridge of b5 (question 7)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Adresse IP sur le pont (question 7)"))

        q7_answers = {"why_br0": "port_frames_to_bridge"}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("b5 joignable : une adresse sur br0"),
            hash="5b965e4d571f16fa",
            description=tr("""
Sur le site de la partie 5 (`m51` et `gw` sur `s51`, `m52` sur `s52`), faites de la machine `b5`
un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section @@ref:linux-bridges@@ des
Informations), et vérifiez que `m52` joint `m51` (`{m51}`).

Ajoutez ensuite l'adresse IP `{b5}` à la machine `b5`, **sur l'interface `{bridge}`**, et vérifiez
qu'elle devient joignable depuis `m51`, `m52` et `gw`. Ajoutez aussi à `b5` une route par
défaut vers `gw` (`{gw}`) et vérifiez qu'elle joint `ext1` (`{ext1}`). Pourquoi l'adresse va-t-elle
sur `{bridge}` et non sur `eth0` ou `eth1` ?
""").format(b5=d.ips.b5, bridge=BRIDGE, gw=d.ips.gw_lan5.ip, ext1=d.ips.ext1.ip, m51=d.ips.m51.ip)
            + tr("""
- pourquoi sur `br0` ? @@{why_br0:>eth0 et eth1 sont des ports : les trames qu'ils reçoivent sont remises au pont, qui les commute ; br0 est l'interface de la machine dans le réseau ponté>>>port_frames_to_bridge|parce que eth0 et eth1 n'ont pas d'adresse MAC>>>no_mac|parce qu'une adresse sur eth0 ne serait joignable que depuis s51>>>only_s51|c'est une convention : eth0 fonctionnerait aussi bien>>>convention}@@
""")
            + instructor(tr("""
**Solution.** Sur `b5`, le pont :

```
{bridge_cmds}```

puis l'adresse et la route :

```
{cmds}```

Une interface devenue port d'un pont ne traite plus les trames qu'elle reçoit : elles sont remises
au pont, qui les commute ou, si leur adresse MAC de destination est celle du pont, les livre à la
pile IP de la machine par `br0`. L'adresse doit donc être sur `br0`, qui répond aux ARP des deux
côtés.

- Réponse : `eth0` et `eth1` sont des ports, leurs trames sont remises au pont ; `br0` est l'interface
  de la machine dans le réseau ponté.
- L'évaluation vérifie `br0` sur `b5`, l'adresse sur `br0` (et aucune sur `eth0` / `eth1`), puis, une
  fois l'adresse sur `br0`, les `ping` de `m51`, `m52` et `gw` vers `{b5}`, la route par défaut et le
  `ping` de `b5` vers `ext1`.
""").format(bridge_cmds=_lines(self.net_scheme.cmds_bridge()), cmds=_lines(self.net_scheme.cmds_bridge_address()),
            b5=d.ips.b5.ip)),
            cheat_answers={"final": q7_answers, "solve_part5": q7_answers},
        )

        # the reachability and the route only count for an address that is on br0: an address on
        # a port of a machine that is not a bridge answers too, and is not what the part asks
        on_bridge = interface_of_address(addrs_b5, d.ips.b5) == BRIDGE
        self.add_grade_element(
            title=no_tr("address_site_bridge"), max_grade=2, grade_part=part5,
            grade=2 * int(built('b5')),
            description=tr("{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b5)").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("bridge_address"), max_grade=4, grade_part=part5,
            grade=3 * int(on_bridge)
                  + int(on_bridge and not addresses_of(addrs_b5, 'eth0') and not addresses_of(addrs_b5, 'eth1')),
            description=tr("{b5} sur {bridge} de b5, rien sur eth0 ni eth1").format(b5=d.ips.b5.ip, bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("bridge_reachable"), max_grade=3, grade_part=part5,
            grade=int(on_bridge) * (int(p['m51_b5']) + int(p['m52_b5']) + int(p['gw_b5'])),
            description=tr("b5 ({b5}, sur {bridge}) est joignable depuis m51, m52 et gw").format(
                b5=d.ips.b5.ip, bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("bridge_default_route"), max_grade=2, grade_part=part5,
            grade=int(on_bridge) * (int(routes_b5.get(('0.0.0.0', 0), ('',))[0] == str(d.ips.gw_lan5.ip))
                                    + int(p['b5_ext1'])),
            description=tr("route par défaut de b5 via gw, b5 joint ext1 (avec son adresse sur {bridge})").format(
                bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("q_address_on_bridge"), max_grade=3, grade_part=part5, scope=CHOICE_SCOPE,
            grade=3 * int(_norm(q7.get("why_br0")) == "port_frames_to_bridge"),
            description=tr("pourquoi l'adresse va sur br0 et non sur un port"),
        )

        # =====================================================================
        # Part 6 — STP between s61 and s62 (question 8)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Redondance et STP (question 8)"))

        # the port of the first root that blocks once the other bridge is the root: its root port is
        # the one hearing the lowest port id of the new root (eth0 when enslaved first, as the solve
        # state does); the form answer is graded against the live state, this is the cheat answer only
        q8_answers = {"root_bridge": first_root, "why_root": "lowest_mac", "root_priority": str(DEFAULT_PRIORITY),
                      "hello": str(STP_HELLO), "max_age": str(STP_MAX_AGE), "forward_delay": str(STP_FORWARD_DELAY),
                      "blocked_port": f"{first_root}_eth1", "without_stp": "storm"}
        live_blocked = f"{first_root}_{blocking[first_root][0]}" if len(blocking[first_root]) == 1 else None
        q8 = self.question_form(
            section=self.section(0),
            title=tr("Deux ponts en parallèle : boucle et STP"),
            hash="43db0a3f26906627",
            description=tr("""
Sur le site de la partie 6, le switch `s62` (avec `m62`, `{m62}`) est relié à `s61` (avec `m61`,
`{m61}`, et la passerelle `gw`) par deux machines `b6a` et `b6b` non configurées, chacune avec
`eth0` sur `s61` et `eth1` sur `s62`. Deux ponts entre les mêmes switchs forment une **boucle**
(`s61` → `b6a` → `s62` → `b6b` → `s61`) : sans STP, la première trame de diffusion (une requête
ARP, d'où qu'elle vienne sur le site) tournerait indéfiniment (section @@ref:stp@@ des Informations).
Tant qu'aucun pont ne commute, `m62` est isolée ; pontée, elle joint `m61`, `gw` et, par sa route
par défaut, `ext1`.

**(a)** Faites de `b6a` **et** de `b6b` des ponts `{bridge}` entre `eth0` et `eth1`, **avec STP
activé dès la création** (`ip link add {bridge} type bridge stp_state 1`, avant d'ajouter les
ports). Attendez une trentaine de secondes, vérifiez depuis `m62` que `m61` et `ext1` répondent, puis
regardez `bridge link` et `ip -d link show {bridge}` sur les deux ponts : quel pont est la racine
(`root_id` égal à `bridge_id`) et pourquoi ? Sur l'autre pont, un port est *blocking*.

*Facultatif* : les interfaces de `b6a` et `b6b` sont bridées à {cap}, vous pouvez donc observer
sans danger une tempête, qui reste dans ce site. Désactivez STP sur les deux ponts (`stp_state 0`) :
rien ne se passe, le port *blocking* le reste (arrêter STP ne change pas l'état des ports). Sur ce
pont, désactivez puis réactivez ce port (`ip link set eth1 down`, `ip link set eth1 up`) : sans
STP, un port qui s'active commute aussitôt, et la boucle est fermée. Capturez sur `m62` ou sur
`m61` avec `tcpdump -e -n -i eth0` : chaque diffusion du site (les requêtes ARP) tourne et se
multiplie. Rétablissez STP (`stp_state 1`) : la tempête cesse en une dizaine de secondes ; attendez 30 s
et videz la table ARP de `m62` (`ip neigh flush all`) avant de refaire un `ping` (voir la remarque
du (c)).

**(b)** Sur `m62`, capturez quelques BPDU avec `tcpdump -n -v -i eth0 stp` (`-v` affiche les
temporisateurs et `root-id`) : relevez la priorité de la racine (dans `root-id`, en hexadécimal)
et les trois temporisateurs.

**(c)** Faites de **l'autre pont** la racine en lui donnant une priorité plus petite
(`ip link set {bridge} type bridge priority N`), attendez encore une trentaine de secondes et
vérifiez : `root_id` égal à `bridge_id` sur ce pont, ses deux ports en `forwarding`, un port de
l'ancienne racine *blocking*, `m62` joint toujours `m61` et `ext1`. Si le `ping` échoue juste après
le changement, videz la table ARP de la machine d'où vous le lancez (`ip neigh flush all` sur
`m62`) : les switchs `s61` et `s62` ne participent pas à STP et gardent jusqu'à ~100 s une entrée
périmée vers le port qui vient d'être bloqué (ou vers un pont qui n'a plus de port actif pour
commuter), jusqu'à ce qu'une diffusion de cette machine (sa requête ARP) leur fasse réapprendre
les adresses. Que se passerait-il sans STP ?

**Questions.**
""").format(m61=d.ips.m61.ip, m62=d.ips.m62.ip, bridge=BRIDGE, cap=STORM_CAP_RATE.replace('mbit', ' Mbit/s'))
            + tr("""
- (a) pont élu racine : @@{root_bridge:>b6a>>>b6a|b6b>>>b6b}@@
- (a) pourquoi lui ? @@{why_root:>même priorité (32768) sur les deux ponts : l'identifiant le plus petit est celui dont l'adresse MAC est la plus petite>>>lowest_mac|sa priorité est plus petite>>>priority|il a été activé le premier>>>first|son port eth0 a été ajouté le premier>>>first_port}@@
- (b) priorité de la racine lue dans les BPDU (en décimal ou en hexadécimal) : @@{root_priority:[0-9a-fA-Fx]+}@@
- (b) *hello time*, en secondes : @@{hello:[0-9.]+}@@
- (b) *max age*, en secondes : @@{max_age:[0-9.]+}@@
- (b) *forward delay*, en secondes : @@{forward_delay:[0-9.]+}@@
- (c) port *blocking* une fois la nouvelle racine en place : @@{blocked_port:>eth0 de b6a>>>b6a_eth0|eth1 de b6a>>>b6a_eth1|eth0 de b6b>>>b6b_eth0|eth1 de b6b>>>b6b_eth1|aucun>>>none}@@
- (c) sans STP, avec cette boucle : @@{without_stp:>une tempête de diffusion : chaque trame de diffusion tourne indéfiniment en se multipliant, et les tables MAC deviennent instables>>>storm|rien de particulier : les deux ponts se partagent le trafic>>>load_balance|les trames unicast sont dupliquées mais les diffusions passent normalement>>>unicast_only|le second pont refuse de commuter tant que le premier commute>>>second_waits}@@
""")
            + instructor(tr("""
**Solution.** (a) Sur `b6a` et sur `b6b` :

```
{cmds}```

Après 30 s, les deux ponts ont la priorité 32768 : la racine est le pont dont l'identifiant
(la priorité, `8000.`, puis l'adresse MAC du pont, la plus petite de ses ports) est le plus petit,
ici **`{first_root}`** (`{mac_first}` contre `{mac_final}` pour `{final_root}`) ; `ip -d link show br0`
y donne `root_id` = `bridge_id` = `{id_first}` (`ip` écrit les octets sans leur zéro de tête). Sur
`{final_root}`, `bridge link` montre `eth0 ... state forwarding` (port racine : il reçoit les BPDU du
port 1 de la racine, sur `s61`) et `eth1 ... state blocking`.

(b) `tcpdump -n -v -i eth0 stp` sur `m62` : `STP 802.1d, Config, Flags [none], bridge-id
8000.{mac_first}.8002, length 35` (`Flags [Topology change]` pendant la demi-minute qui suit un
changement), puis `message-age 0.00s, max-age {max_age}.00s, hello-time {hello}.00s, forwarding-delay
{forward_delay}.00s` et `root-id 8000.{mac_first}, root-pathcost 0`. Priorité de la racine : 0x8000 =
{default_priority} ; hello {hello} s, max age {max_age} s, forward delay {forward_delay} s.

(c) Sur `{final_root}` : `{root}` (toute valeur inférieure à {default_priority} convient, 0 compris).
Après 30 s, `root_id` = `bridge_id` = `{id_final}` sur `{final_root}`, ses deux ports `forwarding`, et
`{first_root}` bloque son `eth1` (son port racine est `eth0`, qui entend le port 1 de la nouvelle racine
sur `s61` ; ce serait `eth0` si `eth1` de `{final_root}` avait été ajouté le premier). Les switchs `s61` /
`s62` (vde, sans STP) gardent ~100 s l'entrée de `m62` / `m61` vers `{first_root}`, qui ne commute plus :
`ping` échoue jusqu'à une diffusion ARP de la machine qui l'émet (l'évaluation vide la table ARP de `m62`
et de `m61` avant ses pings, un étudiant fait `ip neigh flush all`). Sans STP, la boucle ferait tourner
indéfiniment chaque trame de diffusion du site (tempête, bridée ici à {cap}) et les tables MAC verraient
chaque adresse sur les deux ports. Tempête facultative du (a) : arrêter STP laisse le port bloqué dans
cet état, c'est `ip link set eth1 down` / `up` sur ce port qui ferme la boucle ; la tempête reste dans le
site de la partie 6 (les autres parties ne sont pas touchées), l'évaluation pendant la tempête y perd des
points, et tout rentre dans l'ordre une dizaine de secondes après `stp_state 1`.

- Réponses : {first_root} ; même priorité, plus petite adresse MAC ; {default_priority} (0x8000) ; {hello} ;
  {max_age} ; {forward_delay} ; eth1 de {first_root} (le port réellement bloqué est accepté) ; tempête.
- L'évaluation lit sur `b6a` et `b6b` `stp_state`, les ports, `root_id` / `bridge_id` et l'état des ports
  (`{final_root}` racine avec une priorité inférieure à {default_priority} et deux ports `forwarding`,
  `{first_root}` avec un seul port `blocking` et `{final_root}` pour racine), puis `ping` de `m62` vers `m61`
  et `ext1` et de `m61` vers `m62` (précédés de `ip neigh flush all`).
""").format(cmds=_lines(self.net_scheme.cmds_stp_bridge()), first_root=first_root, final_root=final_root,
            mac_first=bridge_mac(d, first_root), mac_final=bridge_mac(d, final_root),
            id_first=ip_bridge_id(DEFAULT_PRIORITY, bridge_mac(d, first_root)),
            id_final=ip_bridge_id(ROOT_PRIORITY, bridge_mac(d, final_root)),
            max_age=STP_MAX_AGE, hello=STP_HELLO, forward_delay=STP_FORWARD_DELAY, default_priority=DEFAULT_PRIORITY,
            root=self.net_scheme.cmds_root()[0], cap=STORM_CAP_RATE.replace('mbit', ' Mbit/s'))),
            cheat_answers={"final": q8_answers, "solve_part6": q8_answers},
        )

        def stp_bridge_ok(m):
            ports = bridge_ports(links[m]).get(BRIDGE)
            return int(ports is not None and 'eth0' in ports and 'eth1' in ports) + int(bool(infos[m]) and infos[m]['stp'])

        self.add_grade_element(
            title=no_tr("stp_bridges"), max_grade=4, grade_part=part6,
            grade=sum(stp_bridge_ok(m) for m in STP_BRIDGES),
            description=tr("{bridge} avec les ports eth0 et eth1 et STP actif sur b6a et sur b6b").format(bridge=BRIDGE),
        )
        self.add_grade_element(
            title=no_tr("stp_connectivity"), max_grade=4, grade_part=part6,
            grade=int(p['m62_m61']) + int(p['m61_m62']) + 2 * int(p['m62_ext1']),
            description=tr("m62 joint m61 et, par sa route par défaut, ext1 à travers la boucle ; m61 joint m62"),
        )
        self.add_grade_element(
            title=no_tr("q_root_election"), max_grade=3, grade_part=part6, scope=CHOICE_SCOPE,
            grade=2 * int(_norm(q8.get("root_bridge")) == first_root) + int(_norm(q8.get("why_root")) == "lowest_mac"),
            description=tr("pont élu racine à priorité égale ({first_root}) et pourquoi (plus petite adresse MAC)").format(
                first_root=first_root),
        )
        self.add_grade_element(
            title=no_tr("q_bpdu"), max_grade=4, grade_part=part6,
            grade=int(_is_priority(q8.get("root_priority"), DEFAULT_PRIORITY))
                  + int(_float_in(q8.get("hello"), STP_HELLO - 0.01, STP_HELLO + 0.01))
                  + int(_float_in(q8.get("max_age"), STP_MAX_AGE - 0.01, STP_MAX_AGE + 0.01))
                  + int(_float_in(q8.get("forward_delay"), STP_FORWARD_DELAY - 0.01, STP_FORWARD_DELAY + 0.01)),
            description=tr("BPDU : priorité de la racine, hello time, max age, forward delay"),
        )
        new_root = infos[final_root]
        # any priority below the default makes the other bridge the root, 0 included
        lowered = bool(new_root) and new_root['priority'] is not None and new_root['priority'] < DEFAULT_PRIORITY
        self.add_grade_element(
            title=no_tr("new_root"), max_grade=7, grade_part=part6,
            grade=4 * int(bool(new_root) and new_root['stp'] and new_root['is_root'] and lowered)
                  + 3 * int(states[final_root].get('eth0') == 'forwarding' and states[final_root].get('eth1') == 'forwarding'),
            description=tr("{final_root} est la racine (priorité abaissée, root_id = bridge_id) avec ses deux ports en forwarding").format(
                final_root=final_root),
        )
        old_root = infos[first_root]
        self.add_grade_element(
            title=no_tr("old_root_blocks"), max_grade=5, grade_part=part6,
            grade=3 * int(bool(old_root) and old_root['stp'] and len(states[first_root]) == 2 and len(blocking[first_root]) == 1
                          and 'forwarding' in states[first_root].values())
                  + 2 * int(bool(old_root) and bool(new_root) and old_root['root_id'] == new_root['bridge_id'] and new_root['is_root']),
            description=tr("{first_root} bloque un seul de ses ports et reconnaît {final_root} comme racine").format(
                first_root=first_root, final_root=final_root),
        )
        self.add_grade_element(
            title=no_tr("q_blocked_port"), max_grade=3, grade_part=part6, scope=CHOICE_SCOPE,
            grade=3 * int(live_blocked is not None and _norm(q8.get("blocked_port")) == live_blocked),
            description=tr("le port bloqué une fois la nouvelle racine en place (comparé à l'état réel de {first_root})").format(
                first_root=first_root),
        )
        self.add_grade_element(
            title=no_tr("q_without_stp"), max_grade=2, grade_part=part6, scope=CHOICE_SCOPE,
            grade=2 * int(_norm(q8.get("without_stp")) == "storm"),
            description=tr("sans STP : tempête de diffusion"),
        )

_TRANSLATIONS = {'en': {
    "Ponts Ethernet : pont Linux, table MAC, filtrage et STP": "Ethernet bridges: Linux bridge, MAC table, filtering and STP",
    """**Adresses IP des réseaux :**
""": """**IP addresses of the networks:**
""",
    "@@{ip_choice:>Aléatoires, propres à cette instance>>>random|"
             "Fixes : 192.168.N.0/24 pour le site de la partie N (et 10.10.10.0/24 pour l'extérieur)>>>fixed}@@\n\n": """@@{ip_choice:>Random, specific to this instance>>>random|Fixed: 192.168.N.0/24 for the site of part N (and 10.10.10.0/24 for the outside)>>>fixed}@@

""",
    "Les numéros de machine sont les mêmes dans les deux cas (`m21` = `.1`, `b5` = `.110`, `gw` = `.254`...).\n\n": """The machine numbers are the same in both cases (`m21` = `.1`, `b5` = `.110`, `gw` = `.254`...).

""",
    "Démarrer le projet": "Start the project",
    """**Sommaire**
""": """**Contents**
""",
    "Rappels : trames, adresses MAC, hubs et switchs": "Reminders: frames, MAC addresses, hubs and switches",
    """

Une **trame Ethernet** porte une adresse MAC de destination, une adresse MAC source (48 bits,
`00:00:5e:00:53:0a`), un type et des données, dans cet ordre :

```
                  <--------------- trame : 64 à 1518 octets ---------------->
+-----------+-----+-------------+-------------+------+----------------+-----+
| préambule | SFD | MAC         | MAC         | type | données        | FCS |
|           |     | destination | source      |      | (IP, ARP...)   |     |
+-----------+-----+-------------+-------------+------+----------------+-----+
      7        1         6             6         2       46 à 1500       4  (octets)
                  <------ en-tête : 14 octets ------->
```

- le **préambule** et le **SFD** (*Start Frame Delimiter*) synchronisent le récepteur et annoncent
  le début de la trame ; la carte réseau les retire : ni le pont ni tcpdump ne les voient ;
- le **type** (*EtherType*) renseigne sur les données : `0x0800` pour IPv4, `0x0806` pour ARP, `0x86dd` pour
  IPv6. Ce champ a deux usages : à partir de 1536 (`0x0600`), c'est un **type** (trame Ethernet II,
  celles d'IP et d'ARP) ; à 1500 ou moins, c'est la **longueur** des données (trame IEEE 802.3), et
  le protocole est alors donné par un en-tête LLC au début des données : c'est le format des BPDU
  de STP (section @@ref:stp@@) ;
- les **données** font de 46 à 1500 octets (la MTU) ; un paquet plus court est complété
  (*padding*) jusqu'à 46 octets. Les trames *jumbo*, hors norme, portent jusqu'à environ 9000
  octets de données : leur champ type contient toujours un type, jamais une longueur ;
- le **FCS** (*Frame Check Sequence*) est un CRC-32 calculé sur la trame : le récepteur détruit une
  trame dont le FCS ne correspond pas. La carte réseau le vérifie puis le retire : tcpdump ne
  l'affiche pas.

`tcpdump -e` affiche l'en-tête de chaque trame, **la source en premier** :
`00:00:5e:00:53:0a > 00:00:5e:00:53:0b, ethertype IPv4 (0x0800), length 98: 192.0.2.10 > 192.0.2.11: ICMP echo request, ...`
se lit « MAC source > MAC destination, type, longueur de la trame » (sans préambule ni FCS : ici
14 octets d'en-tête et un paquet IP de 84 octets, celui d'un `ping`).

L'adresse `ff:ff:ff:ff:ff:ff` est la **diffusion** (*broadcast*) : toutes les machines du réseau la
reçoivent (c'est ainsi qu'ARP demande « qui a l'adresse IP X ? »). Une adresse dont le premier
octet est impair (`01:...`, `33:33:...`) est une adresse multicast.

Un **hub** répète chaque trame sur tous ses ports. Un **switch** (commutateur) apprend sur quel
port se trouve chaque adresse MAC source qu'il voit passer (sa **table MAC**) et ne transmet une
trame unicast que sur le port de son destinataire ; les diffusions, les multicasts et les trames
dont le destinataire est encore inconnu sont envoyés sur tous les ports (*flooding*). Toutes les
machines reliées par des hubs et des switchs forment un seul **domaine de diffusion** : un réseau
IP (`192.0.2.0/24`) occupe normalement un domaine de diffusion. Deux switchs reliés par un
câble forment un seul domaine ; deux switchs **non reliés** forment deux domaines, et une
machine de l'un ne peut pas joindre une machine de l'autre, même avec des adresses IP du même
réseau : sa requête ARP n'arrive jamais.
""": """

An **Ethernet frame** carries a destination MAC address, a source MAC address (48 bits,
`00:00:5e:00:53:0a`), a type and data, in that order:

```
                  <---------------- frame: 64 to 1518 bytes ---------------->
+-----------+-----+-------------+-------------+------+----------------+-----+
| preamble  | SFD | destination | source      | type | data           | FCS |
|           |     | MAC         | MAC         |      | (IP, ARP...)   |     |
+-----------+-----+-------------+-------------+------+----------------+-----+
      7        1         6             6         2       46 to 1500      4  (bytes)
                  <-------- header: 14 bytes -------->
```

- the **preamble** and the **SFD** (*Start Frame Delimiter*) synchronise the receiver and announce
  the start of the frame; the network card removes them: neither the bridge nor tcpdump sees them;
- the **type** (*EtherType*) identifies the data: `0x0800` for IPv4, `0x0806` for ARP, `0x86dd` for
  IPv6. This field has two uses: from 1536 (`0x0600`) up, it is a **type** (an Ethernet II frame,
  those of IP and ARP); at 1500 or less, it is the **length** of the data (an IEEE 802.3 frame),
  and the protocol is then given by an LLC header at the start of the data: that is the format of
  the STP BPDUs (section @@ref:stp@@);
- the **data** is 46 to 1500 bytes long (the MTU); a shorter packet is padded up to 46 bytes.
  *Jumbo* frames, outside the standard, carry up to about 9000 bytes of data: their type field
  always holds a type, never a length;
- the **FCS** (*Frame Check Sequence*) is a CRC-32 computed over the frame: the receiver discards
  a frame whose FCS does not match. The network card checks it then removes it: tcpdump does not
  show it.

`tcpdump -e` prints the header of each frame, **source first**:
`00:00:5e:00:53:0a > 00:00:5e:00:53:0b, ethertype IPv4 (0x0800), length 98: 192.0.2.10 > 192.0.2.11: ICMP echo request, ...`
reads "source MAC > destination MAC, type, length of the frame" (without preamble or FCS: here
14 bytes of header and an IP packet of 84 bytes, that of a `ping`).

The address `ff:ff:ff:ff:ff:ff` is the **broadcast** address: every machine of the network
receives it (that is how ARP asks "who has IP address X?"). An address whose first octet is odd
(`01:...`, `33:33:...`) is a multicast address.

A **hub** repeats every frame on all its ports. A **switch** learns on which port each source
MAC address it sees go by is located (its **MAC table**) and forwards a unicast frame only on
the port of its recipient; broadcasts, multicasts and frames whose recipient is still unknown
are sent on every port (*flooding*). All the machines joined by hubs and switches form a single
**broadcast domain**: an IP network (`192.0.2.0/24`) normally occupies one broadcast domain.
Two switches joined by a cable form a single domain; two switches that are **not joined** form
two domains, and a machine of one cannot reach a machine of the other, even with IP addresses
of the same network: its ARP request never arrives.
""",
    "Le pont réseau": "The network bridge",
    """

Un **pont** (*bridge*, IEEE 802.1D) relie deux segments Ethernet au niveau 2 : il reçoit chaque
trame sur un port, la mémorise entièrement (*store and forward*), lit l'adresse source pour
apprendre sur quel port est l'émetteur, puis la réémet sur le port de son destinataire (ou sur
tous les autres ports s'il ne le connaît pas). Un switch n'est rien d'autre qu'un pont à
beaucoup de ports.

Le pont est **transparent** : il ne modifie pas les trames (adresses MAC source et destination
inchangées, pas de champ TTL décrémenté), il n'a pas besoin d'adresse IP et les machines ne
savent pas qu'il existe : dans la table ARP d'une machine, l'adresse IP d'une voisine située de
l'autre côté du pont correspond à la vraie adresse MAC de cette voisine, pas à celle du pont. Un
**routeur**, au contraire, termine les trames (elles
lui sont adressées) et en émet de nouvelles avec ses propres adresses MAC, relie des réseaux IP
différents et décrémente le TTL. Le prix de la transparence : un pont ajoute un délai (il attend
la trame complète avant de la réémettre) et il **prolonge le domaine de diffusion** (une
tempête de broadcast le traverse).

Les entrées de la table MAC d'un pont ont une durée de vie (*ageing time*, 300 s par défaut) :
une adresse qui n'a plus émis depuis ce délai est oubliée, et les trames qui lui sont destinées
sont de nouveau diffusées sur tous les ports jusqu'à ce qu'elle se manifeste. Une machine
déplacée d'un port à l'autre est réapprise dès qu'elle émet.
""": """

A **bridge** (IEEE 802.1D) joins two Ethernet segments at layer 2: it receives each frame on a
port, stores it entirely (*store and forward*), reads the source address to learn on which port
the sender is, then sends the frame out again on the port of its recipient (or on every other
port if it does not know it). A switch is nothing but a bridge with many ports.

The bridge is **transparent**: it does not modify the frames (source and destination MAC
addresses unchanged, no TTL field decremented), it needs no IP address and the machines do not
know it exists: in the ARP table of a machine, the IP address of a neighbour on the other side
of the bridge maps to the real MAC address of that neighbour, not to that of the bridge. A
**router**, on the contrary, terminates the frames (they
are addressed to it) and sends new ones with its own MAC addresses, joins different IP networks
and decrements the TTL. The price of transparency: a bridge adds a delay (it waits for the
complete frame before sending it out again) and it **extends the broadcast domain** (a
broadcast storm crosses it).

The entries of the MAC table of a bridge have a lifetime (*ageing time*, 300 s by default): an
address that has sent nothing for that long is forgotten, and the frames addressed to it are
flooded on every port again until it shows up. A machine moved from one port to another is
learned again as soon as it sends.
""",
    "Les ponts sous Linux": "Bridges on Linux",
    """

Le noyau Linux contient un pont logiciel : une interface virtuelle `brX` à laquelle on rattache
des **ports** (des interfaces physiques, ou virtuelles). Les ports n'ont **pas** d'adresse IP et
doivent être `up` ; le pont lui-même peut porter une adresse IP si la machine doit être
joignable (elle est alors à la fois le switch et une machine branchée dessus).

```
ip link set eth0 up ; ip link set eth1 up        # les ports doivent être actifs
ip link add br0 type bridge                      # crée le pont (STP désactivé par défaut)
ip link set eth0 master br0                      # eth0 devient un port de br0
ip link set eth1 master br0
ip link set br0 up                               # active le pont : il commute
bridge link                                      # les ports de chaque pont et leur état
bridge fdb show br br0                           # la table MAC de br0 (fdb : forwarding database)
ip -d link show br0                              # les paramètres du pont (-d : détails)
ip link set eth1 nomaster                        # retire un port
ip link del br0                                  # supprime le pont
```

(`brctl addbr br0`, `brctl addif br0 eth0`, `brctl show`, `brctl showmacs br0` du paquet
historique `bridge-utils` font la même chose.)

L'adresse MAC du pont est, sauf si on la fixe, **la plus petite des adresses MAC de ses ports**
(`ip link show br0`). Dans `bridge fdb show br br0`, les lignes `permanent` sont les adresses des
ports eux-mêmes ; les autres sont les adresses apprises, avec le port (`dev`) où la machine a été
vue ; `bridge -s fdb show br br0` ajoute le temps écoulé depuis la dernière trame. La durée de
vie des entrées se règle en **centièmes de seconde** : `ip link set br0 type bridge ageing_time
3000` (30 s ; `ip -d link show br0` affiche `ageing_time 3000`). Pour donner une adresse IP à la
machine dans le réseau ponté, l'adresse va sur `br0` (`ip address add 192.0.2.110/24 dev
br0`), jamais sur un port.

Une adresse IP laissée sur une interface devenue port ne fonctionne plus : `ip addr` la montre
toujours, mais tout ce que le port reçoit est remis au pont et remonte par `br0`. Pire, la route
de son réseau passe toujours par le port : si `br0` reçoit une adresse du même réseau, la machine
continue d'envoyer par le port et de recevoir les réponses par `br0`, et elle ne joint plus
personne, même avec l'adresse de `br0` (le pont, lui, commute normalement). L'adresse doit être
retirée du port (`ip addr del`) et mise sur `br0`.
""": """

The Linux kernel contains a software bridge: a virtual interface `brX` to which **ports**
(physical or virtual interfaces) are attached. The ports have **no** IP address and must be
`up`; the bridge itself may carry an IP address if the machine must be reachable (it is then
both the switch and a machine plugged into it).

```
ip link set eth0 up ; ip link set eth1 up        # the ports must be up
ip link add br0 type bridge                      # creates the bridge (STP off by default)
ip link set eth0 master br0                      # eth0 becomes a port of br0
ip link set eth1 master br0
ip link set br0 up                               # brings the bridge up: it switches
bridge link                                      # the ports of each bridge and their state
bridge fdb show br br0                           # the MAC table of br0 (fdb: forwarding database)
ip -d link show br0                              # the parameters of the bridge (-d: details)
ip link set eth1 nomaster                        # removes a port
ip link del br0                                  # deletes the bridge
```

(`brctl addbr br0`, `brctl addif br0 eth0`, `brctl show`, `brctl showmacs br0` of the legacy
`bridge-utils` package do the same.)

The MAC address of the bridge is, unless it is set by hand, **the lowest of the MAC addresses
of its ports** (`ip link show br0`). In `bridge fdb show br br0`, the `permanent` lines are the
addresses of the ports themselves; the others are the learned addresses, with the port (`dev`)
where the machine was seen; `bridge -s fdb show br br0` adds the time elapsed since the last
frame. The lifetime of the entries is set in **hundredths of a second**: `ip link set br0 type
bridge ageing_time 3000` (30 s; `ip -d link show br0` shows `ageing_time 3000`). To give the
machine an IP address in the bridged network, the address goes on `br0` (`ip address add
192.0.2.110/24 dev br0`), never on a port.

An IP address left on an interface that has become a port no longer works: `ip addr` still
shows it, but everything the port receives is handed to the bridge and goes up through `br0`.
Worse, the route of its network still goes through the port: if `br0` gets an address of the
same network, the machine keeps sending through the port and receiving the replies through
`br0`, and it no longer reaches anyone, even with the address of `br0` (the bridge itself
switches normally). The address must be removed from the port (`ip addr del`) and put on `br0`.
""",
    "Observer un pont": "Observing a bridge",
    """

`tcpdump -e -n -i eth0 icmp` (`-e` affiche l'en-tête Ethernet, `-n` évite les résolutions de
noms) sur un port du pont montre les trames **telles qu'elles sont commutées** : les adresses
MAC source et destination sont celles des machines qui dialoguent, le pont n'y apparaît pas. Sur
`br0`, `tcpdump -p -i br0` (`-p` : sans le mode *promiscuous*) ne voit que les trames qui remontent
à la machine elle-même (celles qui lui sont adressées ou diffusées) ; sans `-p`, la capture met
`br0` en mode *promiscuous* et le pont lui remet aussi les trames qu'il commute. `ip neigh` affiche
la table ARP d'une machine (adresse IP → adresse MAC apprise), `ip neigh flush all` la vide.

Un switch ne livre une trame unicast qu'à son destinataire : une capture sur une troisième
machine du même switch ne voit que les diffusions (ARP) et les trames dont le destinataire n'est
pas encore dans la table du switch. Avec un hub, elle verrait tout.

`ping` affiche pour chaque réponse le temps aller-retour (`time=0.345 ms`) et, à la fin, les
temps minimum / moyen / maximum (`rtt min/avg/max/mdev`) : `ping -c 10` donne une moyenne sur
dix essais.

Pour observer autre chose que des `ping`, chaque machine du TP sauf les ponts (les machines
`m…`, `gw` et `ext1`) sert un petit **serveur de test**, en HTTP sur les ports TCP **80 et 8080**
et en UDP sur les ports **530 et 630** (`ss -tulnp` les liste). Il répond par son nom et par les
adresses et ports des deux bouts de l'échange, tels qu'il les voit :

```
m21:~# curl http://m22/                 # ou curl http://m22:8080/
SERVER=m22
SERVER_IP=192.0.2.2
SERVER_PORT=80
CLIENT_IP=192.0.2.1
CLIENT_PORT=47152
TTL=64
m21:~# echo bonjour | nc -u -w 1 m22 530  # un datagramme UDP vers le port 530 (ou 630) : même réponse
```

`TTL=` est celui du paquet reçu : 64 depuis le même réseau, 63 après un routeur, un pont ne le
change pas. Ces échanges se capturent sur un port du pont (`tcpdump -e -n -i eth0 tcp port 80`,
`tcpdump -e -n -i eth0 udp port 530`) et permettent d'essayer les critères de port du filtrage
de niveau 2 (`tcp dport 8080`, `udp dport 530`, section @@ref:filtering@@).
""": """

`tcpdump -e -n -i eth0 icmp` (`-e` shows the Ethernet header, `-n` avoids name resolution) on
a port of the bridge shows the frames **as they are switched**: the source and destination MAC
addresses are those of the machines talking to each other, the bridge does not appear in them.
On `br0`, `tcpdump -p -i br0` (`-p`: without *promiscuous* mode) sees only the frames that go up
to the machine itself (those addressed to it or broadcast); without `-p`, the capture puts `br0`
in *promiscuous* mode and the bridge also hands it the frames it switches. `ip neigh` shows the
ARP table of a machine (IP address → learned MAC address), `ip neigh flush all` empties it.

A switch delivers a unicast frame only to its recipient: a capture on a third machine of the
same switch sees only the broadcasts (ARP) and the frames whose recipient is not in the table
of the switch yet. With a hub, it would see everything.

For each reply, `ping` shows the round-trip time (`time=0.345 ms`) and, at the end, the
minimum / average / maximum times (`rtt min/avg/max/mdev`): `ping -c 10` gives an average over
ten attempts.

To observe something other than `ping`, every machine of the lab except the bridges (the
machines `m…`, `gw` and `ext1`) runs a small **test server**, in HTTP on TCP ports **80 and
8080** and in UDP on ports **530 and 630** (`ss -tulnp` lists them). It answers with its name
and with the addresses and ports of both ends of the exchange, as it sees them:

```
m21:~# curl http://m22/                 # or curl http://m22:8080/
SERVER=m22
SERVER_IP=192.0.2.2
SERVER_PORT=80
CLIENT_IP=192.0.2.1
CLIENT_PORT=47152
TTL=64
m21:~# echo bonjour | nc -u -w 1 m22 530  # a UDP datagram to port 530 (or 630): same reply
```

`TTL=` is that of the packet received: 64 from the same network, 63 after a router; a bridge
does not change it. These exchanges can be captured on a port of the bridge (`tcpdump -e -n -i
eth0 tcp port 80`, `tcpdump -e -n -i eth0 udp port 530`) and let you try the port criteria of
layer-2 filtering (`tcp dport 8080`, `udp dport 530`, section @@ref:filtering@@).
""",
    "Filtrer au niveau 2 : nftables, famille `bridge`": "Filtering at layer 2: nftables, `bridge` family",
    """

Les règles de la famille **`bridge`** de nftables s'appliquent aux trames qui traversent un pont
Linux, avant tout routage. Ses hooks : `prerouting` (à l'entrée d'un port), `input` (vers la
machine elle-même), **`forward`** (commutée d'un port vers un autre), `output`, `postrouting`.
Une table contient des chaînes, une chaîne attachée à un hook contient des règles, et chaque
règle est une suite de critères terminée par un verdict :

```
nft add table bridge <table>
nft 'add chain bridge <table> <chaîne> { type filter hook <hook> priority 0; policy accept; }'
nft add rule bridge <table> <chaîne> <critère> [<critère>...] <verdict>
nft list ruleset                             # vérifier (famille bridge)
nft flush table bridge <table>               # vider ; nft delete table bridge <table> supprime
```

Les critères disponibles sont ceux de la trame et de ce qu'elle contient : `ether saddr`,
`ether daddr` (adresses MAC), `ether type` (`ip`, `arp`, `vlan`), `ip saddr`, `ip daddr`,
`ip protocol`, `tcp dport`, `udp dport`, `arp operation`, `iifname` / `oifname` (ports d'entrée
et de sortie) ; `!=` nie un critère (`ip daddr != 198.51.100.0/24`). Les verdicts : `accept`,
`drop`. Tous les critères d'une règle doivent être vrais pour que son verdict s'applique ; les
critères IP se combinent avec les critères MAC : `ip saddr X` suffit, nftables ajoute lui-même le
test « c'est de l'IPv4 ».

Par exemple, avec une table `filter` et une chaîne `forward` attachée au hook du même nom :

```
nft add table bridge filter
nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge filter forward ether saddr 00:00:5e:00:53:0a tcp dport 8080 drop
nft add rule bridge filter forward ip saddr 192.0.2.7 ip daddr 198.51.100.0/24 udp dport 530 drop
```

La première règle bloque ce que la machine d'adresse MAC `00:00:5e:00:53:0a` envoie vers le port
TCP 8080 de n'importe quel serveur ; la seconde, les datagrammes UDP de `192.0.2.7` vers le port
530 des machines du réseau `198.51.100.0/24`.

Une trame bloquée dans `forward` n'est pas commutée : la machine émettrice n'obtient aucune
réponse. Bloquer un seul sens suffit à interdire une communication (les requêtes ne passent pas,
donc aucune réponse ne revient). Les adresses MAC des machines se lisent dans `ip link` sur la machine, dans
`ip neigh` sur ses voisines ou dans `bridge fdb show` sur le pont. Historiquement ce filtrage
était celui d'`ebtables` (chaîne `FORWARD`, syntaxe d'iptables) ; l'`ebtables` de Debian 13 est
une réimplémentation sur nftables, dont les règles apparaissent dans `nft list ruleset`.
""": """

The rules of the **`bridge`** family of nftables apply to the frames that cross a Linux bridge,
before any routing. Its hooks: `prerouting` (on entering a port), `input` (to the machine
itself), **`forward`** (switched from one port to another), `output`, `postrouting`. A table
holds chains, a chain attached to a hook holds rules, and each rule is a sequence of criteria
ended by a verdict:

```
nft add table bridge <table>
nft 'add chain bridge <table> <chain> { type filter hook <hook> priority 0; policy accept; }'
nft add rule bridge <table> <chain> <criterion> [<criterion>...] <verdict>
nft list ruleset                             # check (bridge family)
nft flush table bridge <table>               # empty it; nft delete table bridge <table> deletes it
```

The available criteria are those of the frame and of what it contains: `ether saddr`,
`ether daddr` (MAC addresses), `ether type` (`ip`, `arp`, `vlan`), `ip saddr`, `ip daddr`,
`ip protocol`, `tcp dport`, `udp dport`, `arp operation`, `iifname` / `oifname` (input and
output ports); `!=` negates a criterion (`ip daddr != 198.51.100.0/24`). The verdicts: `accept`,
`drop`. Every criterion of a rule must be true for its verdict to apply; IP criteria combine
with MAC criteria: `ip saddr X` is enough, nftables adds the "this is IPv4" test by itself.

For example, with a table `filter` and a chain `forward` attached to the hook of the same name:

```
nft add table bridge filter
nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'
nft add rule bridge filter forward ether saddr 00:00:5e:00:53:0a tcp dport 8080 drop
nft add rule bridge filter forward ip saddr 192.0.2.7 ip daddr 198.51.100.0/24 udp dport 530 drop
```

The first rule blocks what the machine with the MAC address `00:00:5e:00:53:0a` sends to TCP
port 8080 of any server; the second, the UDP datagrams from `192.0.2.7` to port 530 of the
machines of the network `198.51.100.0/24`.

A frame blocked in `forward` is not switched: the sending machine gets no reply. Blocking a
single direction is enough to forbid a communication (the requests do not get through, hence no
reply comes back). The MAC addresses of the machines can be read in `ip link` on the machine, in
`ip neigh` on its neighbours or in `bridge fdb show` on the bridge. Historically this filtering
was done by `ebtables` (`FORWARD` chain, iptables syntax); the `ebtables` of Debian 13 is a
reimplementation on top of nftables, whose rules appear in `nft list ruleset`.
""",
    "Boucles, redondance et STP": "Loops, redundancy and STP",
    """

Deux ponts entre les mêmes segments forment une **boucle**. Sans précaution, une seule trame de
diffusion tourne indéfiniment, dupliquée à chaque tour (**tempête de diffusion**, *broadcast
storm*) et les tables MAC deviennent instables (la même adresse est vue tour à tour sur les deux
ports) : le réseau s'effondre en quelques secondes. La redondance est pourtant souhaitable (un
pont peut tomber en panne).

Le **STP** (*Spanning Tree Protocol*, IEEE 802.1D) résout le problème : les ponts échangent des
**BPDU** (*Bridge Protocol Data Units*, trames multicast vers `01:80:c2:00:00:00`, une toutes
les deux secondes, *hello time*) et élisent une **racine** : le pont dont l'**identifiant** est
le plus petit, l'identifiant étant la **priorité** (16 bits, 32768 par défaut, écrite en
hexadécimal : `8000.`) suivie de l'adresse MAC du pont. Chaque autre pont garde un seul chemin
vers la racine : son **port racine** (le plus proche de la racine, au coût le plus faible), et
sur chaque segment un seul pont est **désigné** pour y transmettre les trames. Tout port qui
n'est ni racine ni désigné est **bloqué** (*blocking*) : il ne transmet rien, mais écoute les
BPDU, pour se réactiver si un chemin disparaît. L'arbre couvrant ainsi obtenu n'a plus de boucle.

Un port passe par les états *blocking* → *listening* (15 s) → *learning* (15 s) → *forwarding*
(*forward delay*, 15 s par étape) : un pont STP met donc **environ 30 s** à commuter après son
activation, et une reconfiguration prend 30 à 50 s (*max age* 20 s : délai sans BPDU avant de
considérer un chemin perdu). Le **RSTP** (802.1w) converge en quelques secondes et le MSTP
(802.1s) gère un arbre par groupe de VLAN ; le noyau Linux ne fait que le STP classique (`mstpd`
pour les autres).

Sous Linux :

```
ip link set br0 type bridge stp_state 1          # active STP (0 : désactive)
ip link set br0 type bridge priority 4096        # priorité (0 à 65535 ; plus petite = racine)
bridge link                                      # état de chaque port : forwarding, blocking...
ip -d link show br0                              # bridge_id, root_id (l'identifiant de la racine),
                                                 # root_port, hello_time, max_age, forward_delay (centièmes de seconde)
tcpdump -n -v -i eth0 stp                        # les BPDU (-v : les temporisateurs et root-id)
```

`ip` écrit un identifiant de pont sans les zéros de tête des octets de l'adresse MAC : le pont
d'adresse `00:00:5e:00:53:0a` et de priorité 32768 a pour `bridge_id` `8000.0:0:5e:0:53:a` ;
`tcpdump` écrit `8000.00:00:5e:00:53:0a`.

Un pont dont STP est désactivé laisse passer les BPDU des autres (il est pour eux un simple
câble) : si un seul pont de la boucle fait du STP, il reçoit ses propres BPDU et bloque lui-même
l'un de ses ports.

Deux ponts de même priorité : le plus petit identifiant est celui dont l'**adresse MAC** est la
plus petite, ce qui fait une racine choisie par le hasard des adresses ; en pratique on fixe la
racine en lui donnant une priorité plus petite (et une priorité de secours au pont suivant).
Dans un pont qui n'est pas la racine, le port racine est celui par lequel les BPDU de la racine
arrivent au meilleur coût ; à coût égal, celui qui reçoit les BPDU du port de la racine au plus
petit **identifiant de port** (le premier port ajouté au pont racine est le port 1).

Après un changement de topologie, les ponts STP oublient vite les adresses apprises : le
drapeau *topology change* des BPDU leur fait raccourcir la durée de vie des entrées de leur table
MAC (30 s sous Linux, le temps du changement) ; un switch qui ne fait pas de STP, lui, garde ses
entrées jusqu'à leur expiration : une adresse apprise derrière un port depuis bloqué reste
injoignable jusqu'à ce qu'une trame de diffusion (ARP) venant d'elle lui fasse réapprendre le bon
port.
""": """

Two bridges between the same segments form a **loop**. Without precautions, a single broadcast
frame circulates forever, duplicated on every turn (**broadcast storm**), and the MAC tables
become unstable (the same address is seen alternately on both ports): the network collapses
within seconds. Redundancy is nevertheless desirable (a bridge can fail).

**STP** (*Spanning Tree Protocol*, IEEE 802.1D) solves the problem: the bridges exchange
**BPDUs** (*Bridge Protocol Data Units*, multicast frames to `01:80:c2:00:00:00`, one every two
seconds, the *hello time*) and elect a **root**: the bridge whose **identifier** is the lowest,
the identifier being the **priority** (16 bits, 32768 by default, written in hexadecimal:
`8000.`) followed by the MAC address of the bridge. Every other bridge keeps a single path to
the root: its **root port** (the closest to the root, at the lowest cost), and on each segment
a single bridge is **designated** to forward the frames onto it. Any port that is neither root
nor designated is **blocked** (*blocking*): it forwards nothing, but listens to the BPDUs, so as
to come back into service if a path disappears. The spanning tree thus obtained has no loop
left.

A port goes through the states *blocking* → *listening* (15 s) → *learning* (15 s) →
*forwarding* (*forward delay*, 15 s per stage): an STP bridge therefore takes **about 30 s** to
switch after it is brought up, and a reconfiguration takes 30 to 50 s (*max age* 20 s: the time
without BPDUs before a path is considered lost). **RSTP** (802.1w) converges in a few seconds
and MSTP (802.1s) handles one tree per group of VLANs; the Linux kernel only does classic STP
(`mstpd` for the others).

On Linux:

```
ip link set br0 type bridge stp_state 1          # turns STP on (0: off)
ip link set br0 type bridge priority 4096        # priority (0 to 65535; lower = root)
bridge link                                      # state of each port: forwarding, blocking...
ip -d link show br0                              # bridge_id, root_id (the identifier of the root),
                                                 # root_port, hello_time, max_age, forward_delay (hundredths of a second)
tcpdump -n -v -i eth0 stp                        # the BPDUs (-v: the timers and root-id)
```

`ip` writes a bridge identifier without the leading zeros of the octets of the MAC address: the
bridge with the address `00:00:5e:00:53:0a` and the priority 32768 has the `bridge_id`
`8000.0:0:5e:0:53:a`; `tcpdump` writes `8000.00:00:5e:00:53:0a`.

A bridge with STP off lets the BPDUs of the others through (for them it is a mere cable): if a
single bridge of the loop runs STP, it receives its own BPDUs and blocks one of its ports
itself.

Two bridges with the same priority: the lowest identifier is the one whose **MAC address** is
the lowest, which leaves the choice of the root to the chance of the addresses; in practice the
root is fixed by giving it a lower priority (and a backup priority to the next bridge). In a
bridge that is not the root, the root port is the one through which the BPDUs of the root
arrive at the best cost; at equal cost, the one that receives the BPDUs from the port of the
root with the lowest **port identifier** (the first port added to the root bridge is port 1).

After a topology change, STP bridges quickly forget the addresses they learned: the *topology
change* flag of the BPDUs makes them shorten the lifetime of the entries of their MAC table
(30 s on Linux, for the duration of the change); a switch that does not run STP, on the other
hand, keeps its entries until they expire: an address learned behind a port that has since been
blocked stays unreachable until a broadcast frame (ARP) coming from it makes the switch learn
the right port again.
""",
    "Aide-mémoire": "Cheat sheet",
    """

| besoin | commande |
|--------|----------|
| interfaces, adresses MAC, adresses IP | `ip link`, `ip -br link`, `ip -br address`, `ip -d link show br0` |
| pont | `ip link add br0 type bridge`, `ip link set ethX master br0`, `ip link set br0 up`, `bridge link` |
| table MAC du pont | `bridge fdb show br br0`, `bridge -s fdb show br br0`, `ip link set br0 type bridge ageing_time 3000` |
| table ARP | `ip neigh`, `ip neigh flush all` |
| capture | `tcpdump -e -n -i eth0 icmp`, `tcpdump -n -v -i eth0 stp`, `tshark -i eth0`, `wireshark` |
| latence | `ping -c 10 192.0.2.1` (ligne `rtt min/avg/max`) |
| serveurs de test (TCP 80 et 8080, UDP 530 et 630) | `curl http://m22/`, `curl http://m22:8080/`, `echo bonjour | nc -u -w 1 m22 530`, `ss -tulnp` |
| filtrage niveau 2 | `nft add table bridge filter`, `nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'`, `nft add rule bridge filter forward ... drop`, `nft list ruleset` |
| adresse sur le pont | `ip address add A.B.C.D/24 dev br0`, `ip route add default via ...` |
| STP | `ip link set br0 type bridge stp_state 1`, `ip link set br0 type bridge priority N`, `bridge link`, `ip -d link show br0` |
""": """

| need | command |
|--------|----------|
| interfaces, MAC addresses, IP addresses | `ip link`, `ip -br link`, `ip -br address`, `ip -d link show br0` |
| bridge | `ip link add br0 type bridge`, `ip link set ethX master br0`, `ip link set br0 up`, `bridge link` |
| MAC table of the bridge | `bridge fdb show br br0`, `bridge -s fdb show br br0`, `ip link set br0 type bridge ageing_time 3000` |
| ARP table | `ip neigh`, `ip neigh flush all` |
| capture | `tcpdump -e -n -i eth0 icmp`, `tcpdump -n -v -i eth0 stp`, `tshark -i eth0`, `wireshark` |
| latency | `ping -c 10 192.0.2.1` (line `rtt min/avg/max`) |
| test servers (TCP 80 and 8080, UDP 530 and 630) | `curl http://m22/`, `curl http://m22:8080/`, `echo bonjour | nc -u -w 1 m22 530`, `ss -tulnp` |
| layer-2 filtering | `nft add table bridge filter`, `nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'`, `nft add rule bridge filter forward ... drop`, `nft list ruleset` |
| address on the bridge | `ip address add A.B.C.D/24 dev br0`, `ip route add default via ...` |
| STP | `ip link set br0 type bridge stp_state 1`, `ip link set br0 type bridge priority N`, `bridge link`, `ip -d link show br0` |
""",
    "Partie 1 : rien à configurer, les réponses du formulaire": "Part 1: nothing to configure, the answers of the form",
    "Partie 2 : le pont br0 sur b2": "Part 2: the bridge br0 on b2",
    "Partie 3 : le pont br0 sur b3 et la durée de vie de sa table MAC": "Part 3: the bridge br0 on b3 and the lifetime of its MAC table",
    "Partie 4 : le pont br0 sur b4 et le filtrage de m42": "Part 4: the bridge br0 on b4 and the filtering of m42",
    "Partie 5 : le pont br0 sur b5, son adresse IP et sa route par défaut": "Part 5: the bridge br0 on b5, its IP address and its default route",
    "Partie 6 : les ponts STP b6a et b6b, la racine fixée par la priorité "
                                                  "(attendre 30 s)": "Part 6: the STP bridges b6a and b6b, the root set by the priority (wait 30 s)",
    "Solution complète : les six parties (attendre 30 s pour STP)": "Complete solution: the six parts (wait 30 s for STP)",
    """
| partie | réseau du site | switch `sN1` | pont | switch `sN2` |
|--------|----------------|--------------|------|--------------|
| 1 et 2 | `{lan2}` | `m21` (`{m21}`), `gw` (`{gw2}`) | `b2` | `m22` (`{m22}`), `m23` (`{m23}`) |
| 3 | `{lan3}` | `m31` (`{m31}`) | `b3` | `m32` (`{m32}`), `m33` (`{m33}`) |
| 4 | `{lan4}` | `m41` (`{m41}`), `gw` (`{gw4}`) | `b4` | `m42` (`{m42}`), `m43` (`{m43}`) |
| 5 | `{lan5}` | `m51` (`{m51}`), `gw` (`{gw5}`) | `b5` (à venir : `{b5}` sur `br0`) | `m52` (`{m52}`) |
| 6 | `{lan6}` | `m61` (`{m61}`), `gw` (`{gw6}`) | `b6a` et `b6b`, en parallèle | `m62` (`{m62}`) |

`gw` est la passerelle des sites des parties 2, 4, 5 et 6 (une interface dans chacun) vers le
réseau `ext` (`{ext}`), « l'extérieur », où se trouve `ext1` (`{ext1}`) ; l'adresse de `gw` y est
`{gw_ext}`. Le site de la partie 3 n'a pas de passerelle.
""": """
| part | network of the site | switch `sN1` | bridge | switch `sN2` |
|------|---------------------|--------------|--------|--------------|
| 1 and 2 | `{lan2}` | `m21` (`{m21}`), `gw` (`{gw2}`) | `b2` | `m22` (`{m22}`), `m23` (`{m23}`) |
| 3 | `{lan3}` | `m31` (`{m31}`) | `b3` | `m32` (`{m32}`), `m33` (`{m33}`) |
| 4 | `{lan4}` | `m41` (`{m41}`), `gw` (`{gw4}`) | `b4` | `m42` (`{m42}`), `m43` (`{m43}`) |
| 5 | `{lan5}` | `m51` (`{m51}`), `gw` (`{gw5}`) | `b5` (to come: `{b5}` on `br0`) | `m52` (`{m52}`) |
| 6 | `{lan6}` | `m61` (`{m61}`), `gw` (`{gw6}`) | `b6a` and `b6b`, in parallel | `m62` (`{m62}`) |

`gw` is the gateway of the sites of parts 2, 4, 5 and 6 (one interface in each) to the network
`ext` (`{ext}`), "the outside", where `ext1` (`{ext1}`) is; the address of `gw` there is
`{gw_ext}`. The site of part 3 has no gateway.
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente les ponts Ethernet, leur réalisation sous Linux,
la façon de les observer, le filtrage de niveau 2 avec nftables et le protocole STP.

**La maquette** (onglet *Schéma*) est faite de cinq **sites indépendants**, un par thème. Chaque
site est un réseau IP réparti sur deux switchs, `sN1` et `sN2` (N est le numéro de la partie), que
seule une machine pont peut relier : `eth0` du pont est sur `sN1`, `eth1` sur `sN2`. Les
interfaces des machines pont ne sont **pas configurées** : dans chaque partie, c'est à vous d'en
faire un pont. Tant qu'il n'existe pas, les machines de `sN2` sont isolées.
""": """
Read the **Informations** tab: it presents Ethernet bridges, how they are implemented on Linux,
how to observe them, layer-2 filtering with nftables and the STP protocol.

**The setup** (*Schema* tab) is made of five **independent sites**, one per topic. Each site is
an IP network spread over two switches, `sN1` and `sN2` (N is the number of the part), that only
a bridge machine can join: `eth0` of the bridge is on `sN1`, `eth1` on `sN2`. The interfaces of
the bridge machines are **not configured**: in each part, it is up to you to turn the machine
into a bridge. As long as the bridge does not exist, the machines of `sN2` are isolated.
""",
    """
Déjà en place (ne pas modifier) : les adresses ci-dessus (sauf celle de `b5`, partie 5), la
route par défaut vers `gw` des machines des sites qui ont une passerelle et de `ext1`, le routage
sur `gw`, les noms dans `/etc/hosts` (ceux des machines, `b5`, `ext1`, et `gw` pour la passerelle
du site). Il n'y a pas de DNS. Sur chaque machine sauf les ponts tourne un **serveur de test**
HTTP (ports TCP 80 et 8080) et UDP (ports 530 et 630) qui répond par son nom et par les adresses
et ports du serveur et du client (`curl http://m21/`, `echo bonjour | nc -u -w 1 m21 530` ;
section @@ref:observing@@ des Informations) : de quoi observer et filtrer autre chose que des
`ping`.
Les adresses **MAC** ne sont pas données : lisez-les sur les machines (`ip link`, `ip neigh`,
`bridge fdb show`). Par sécurité, les interfaces de `b6a` et `b6b` sont bridées à {cap} (`tc qdisc
show`) : une tempête de diffusion dans la boucle de la partie 6 reste dans son site et ne sature
pas votre machine.

**Plan du TP.**

1. **Sans pont** (site de la partie 2, avant d'y créer le pont) : m21 et m22 ne se joignent pas ;
2. **Le pont `br0`** sur b2 : m22 joint m21 et l'extérieur ; transparence (captures, ARP, adresse
   MAC du pont) ; latence avec ou sans pont ;
3. **Table MAC** du pont de b3 et durée de vie des entrées ;
4. **Filtrage** sur le pont de b4 : m42 ne doit plus joindre l'extérieur (famille `bridge` de
   nftables) ;
5. **Adresse IP** sur le pont de b5 : b5 joignable et joint l'extérieur ;
6. **Redondance et STP** : deux ponts `b6a` et `b6b` en parallèle ; élection de la racine, port
   bloqué, BPDU, puis changement de racine par la priorité.

Règles valables pour tout le TP :

- les six parties sont **indépendantes** : chacune a son site et sa machine pont, et se fait
  sans les autres, dans l'ordre que vous voulez (la partie 1 s'observe sur le site de la partie 2
  **avant** d'y créer le pont) ;
- la configuration d'une partie terminée reste en place (l'évaluation vérifie l'état final de
  tout) ;
- toute la configuration de ce TP est volatile (`ip`, `nft`) : elle ne survit pas au redémarrage
  d'une machine ;
- le nom des ponts est imposé : **`{bridge}`** sur chaque machine pont ;
- avec STP actif, un pont met **30 secondes** à commuter : patientez avant de conclure ;
- l'évaluation observe la maquette telle qu'elle tourne (`ip -d link` sur les machines pont,
  `bridge fdb` sur `b3`, `nft list ruleset` sur `b4`, les adresses de `b5`, l'état STP de `b6a` et
  `b6b`, puis des `ping` **depuis vos machines**).
""": """
Already in place (do not modify): the addresses above (except that of `b5`, part 5), the
default route via `gw` of the machines of the sites that have a gateway and of `ext1`, routing
on `gw`, the names in `/etc/hosts` (those of the machines, `b5`, `ext1`, and `gw` for the gateway
of the site). There is no DNS. Every machine except the bridges runs a **test server** in HTTP
(TCP ports 80 and 8080) and in UDP (ports 530 and 630) that answers with its name and with the
addresses and ports of the server and of the client (`curl http://m21/`, `echo bonjour | nc -u -w 1 m21 530`;
section @@ref:observing@@ of the Informations tab): enough to observe and filter something other
than `ping`.
The **MAC** addresses are not given: read them on the machines (`ip link`, `ip neigh`,
`bridge fdb show`). For safety, the interfaces of `b6a` and `b6b` are capped at {cap} (`tc qdisc
show`): a broadcast storm in the loop of part 6 stays in its site and does not saturate your
machine.

**Outline of the lab.**

1. **Without a bridge** (site of part 2, before its bridge is created): m21 and m22 cannot reach
   each other;
2. **The bridge `br0`** on b2: m22 reaches m21 and the outside; transparency (captures, ARP, MAC
   address of the bridge); latency with and without a bridge;
3. **MAC table** of the bridge of b3 and lifetime of its entries;
4. **Filtering** on the bridge of b4: m42 must no longer reach the outside (`bridge` family of
   nftables);
5. **IP address** on the bridge of b5: b5 is reachable and reaches the outside;
6. **Redundancy and STP**: two bridges `b6a` and `b6b` in parallel; election of the root,
   blocked port, BPDUs, then change of root through the priority.

Rules for the whole lab:

- the six parts are **independent**: each has its own site and its own bridge machine, and is
  done without the others, in the order you like (part 1 is observed on the site of part 2
  **before** its bridge is created);
- the configuration of a finished part stays in place (the evaluation checks the final state of
  everything);
- all the configuration of this lab is volatile (`ip`, `nft`): it does not survive a restart of
  a machine;
- the name of the bridges is imposed: **`{bridge}`** on every bridge machine;
- with STP on, a bridge takes **30 seconds** to switch: wait before drawing conclusions;
- the evaluation observes the setup as it runs (`ip -d link` on the bridge machines,
  `bridge fdb` on `b3`, `nft list ruleset` on `b4`, the addresses of `b5`, the STP state of `b6a` and
  `b6b`, then `ping`s **from your machines**).
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. Les états `solve_part1` à `solve_part6` (onglet *Appliquer une configuration*) appliquent
chacun la solution de leur partie, sur son site seulement, et remplissent ses formulaires ; `final`
les applique tous : `br0` sur `b2` ; `br0` sur `b3` avec `ageing_time` de 30 s ; `br0` sur `b4` avec
la table `bridge filter` et sa règle `drop` ; `br0` sur `b5` avec l'adresse `{b5}` et la route par
défaut ; `br0` avec STP sur `b6a` et `b6b` et la priorité {root_priority} sur `{final_root}`. Ils sont
ré-applicables. Après `solve_part6` ou `final`, il faut attendre **30 s** (états *listening* puis
*learning* des ports STP) avant une évaluation complète.

Adresses MAC de cette instance : {host_macs} ; `gw` : {gw_macs}. Ponts : {bridge_macs}. À priorité
égale, **`{first_root}`** est élue racine de la partie 6 (plus petite adresse MAC), puis `{final_root}`
le devient avec la priorité {root_priority}.

L'évaluation lit `ip -j -d link` sur les six machines pont (ponts, ports, états STP, `root_id` /
`bridge_id`, `ageing_time`), `bridge -j fdb show br br0` sur `b3` après ses pings, `nft list ruleset`
sur `b4` (famille `bridge` : une règle `drop` concernant `m42`), `ip -j -4 addr` et `ip route` sur
`b5`, puis seize `ping` depuis les machines des sites, `gw` et `b5` (celui de `m42` vers `ext1` doit
échouer : 4 s ; ceux de la partie 6 sont précédés de `ip neigh flush all`). Chaque partie ne lit que
son site : une partie non commencée vaut 0, une partie terminée vaut tous ses points quoi qu'il en
soit des autres. Les ports de `b6a` et `b6b` sont bridés par `tc` (tbf {cap}) : deux ponts sans STP
font une tempête de diffusion visible sur leur site mais inoffensive. Les serveurs de test (HTTP
80 / 8080 et UDP 530 / 630 sur toutes les machines sauf les ponts, journal
`/var/log/sre_server_echo.log`) ne sont pas évalués.
""": """
**For the instructor.** Every question ends with its solution, computed for the addresses of
this project. The states `solve_part1` to `solve_part6` (*Apply Configuration* tab) each apply
the solution of their part, on its site only, and fill in its forms; `final` applies them all:
`br0` on `b2`; `br0` on `b3` with an `ageing_time` of 30 s; `br0` on `b4` with the table
`bridge filter` and its `drop` rule; `br0` on `b5` with the address `{b5}` and the default route;
`br0` with STP on `b6a` and `b6b` and the priority {root_priority} on `{final_root}`. They can be
applied again. After `solve_part6` or `final`, you must wait **30 s** (*listening* then
*learning* states of the STP ports) before a complete evaluation.

MAC addresses of this instance: {host_macs}; `gw`: {gw_macs}. Bridges: {bridge_macs}. With equal
priorities, **`{first_root}`** is elected root of part 6 (lowest MAC address), then `{final_root}`
becomes the root with the priority {root_priority}.

The evaluation reads `ip -j -d link` on the six bridge machines (bridges, ports, STP states, `root_id` /
`bridge_id`, `ageing_time`), `bridge -j fdb show br br0` on `b3` after its pings, `nft list ruleset`
on `b4` (`bridge` family: a `drop` rule concerning `m42`), `ip -j -4 addr` and `ip route` on
`b5`, then sixteen `ping`s from the machines of the sites, `gw` and `b5` (the one from `m42` to `ext1` must
fail: 4 s; those of part 6 are preceded by `ip neigh flush all`). Each part reads its own site
only: a part not started is worth 0, a finished part is worth all its points whatever the state
of the others. The ports of `b6a` and `b6b` are capped by `tc` (tbf {cap}): two bridges without STP
make a broadcast storm visible on their site but harmless. The test servers (HTTP
80 / 8080 and UDP 530 / 630 on every machine except the bridges, log
`/var/log/sre_server_echo.log`) are not graded.
""",
    "Partie 1 — Sans pont (question 1)": "Part 1 — Without a bridge (question 1)",
    "Deux switchs sans pont": "Two switches without a bridge",
    """
Sur le site de la partie 2, les interfaces de la machine `b2` ne sont pas configurées (`ip link`
sur `b2` : `eth0` et `eth1` sont `DOWN`). **Avant d'y créer le pont**, vérifiez que `m21` (`{m21}`)
et `m22` (`{m22}`) ne peuvent pas communiquer (`ping`), alors que `m22` et `m23` (`{m23}`) le
peuvent, et que `m21` joint `ext1` (`{ext1}`) par `gw`. Pendant le `ping {m21}` de `m22`, capturez
sur `m22` avec `tcpdump -e -n -i eth0` : que fait `m22` ?
""": """
On the site of part 2, the interfaces of the machine `b2` are not configured (`ip link`
on `b2`: `eth0` and `eth1` are `DOWN`). **Before creating its bridge**, check that `m21` (`{m21}`)
and `m22` (`{m22}`) cannot communicate (`ping`), whereas `m22` and `m23` (`{m23}`) can, and that
`m21` reaches `ext1` (`{ext1}`) through `gw`. During the `ping {m21}` of `m22`, capture
on `m22` with `tcpdump -e -n -i eth0`: what does `m22` do?
""",
    """
- pourquoi m21 et m22 ne se joignent-elles pas, bien qu'elles aient des adresses du même réseau ? @@{why:>s21 et s22 ne sont reliés par rien : deux domaines de diffusion séparés, la requête ARP de m22 (diffusion) n'arrive jamais à m21>>>two_domains|il manque une route sur m22 vers le réseau de m21>>>route|gw bloque le trafic entre s21 et s22>>>gw_blocks|m21 et m22 sont dans deux réseaux IP différents>>>different_networks}@@
- et m22 et m23 ? @@{m22_m23:>elles se joignent : même switch s22, donc même domaine de diffusion>>>same_switch|elles ne se joignent pas non plus>>>no|elles se joignent grâce à gw>>>via_gw}@@
""": """
- why do m21 and m22 not reach each other, although they have addresses of the same network? @@{why:>s21 and s22 are joined by nothing: two separate broadcast domains, the ARP request of m22 (a broadcast) never reaches m21>>>two_domains|a route to the network of m21 is missing on m22>>>route|gw blocks the traffic between s21 and s22>>>gw_blocks|m21 and m22 are in two different IP networks>>>different_networks}@@
- and m22 and m23? @@{m22_m23:>they reach each other: same switch s22, hence same broadcast domain>>>same_switch|they do not reach each other either>>>no|they reach each other thanks to gw>>>via_gw}@@
""",
    """
**Solution.** Rien à configurer. `m22` émet des requêtes ARP `who-has {m21} tell {m22}` en diffusion
(`ff:ff:ff:ff:ff:ff`) qui ne quittent pas `s22` : `ping` affiche `Destination Host Unreachable`.
`m22` et `m23` sont sur le même switch, `m21` joint `ext1` par `gw` (sur `s21`).

- Réponses : deux domaines de diffusion séparés ; m22 et m23 se joignent (même switch).
- Cette question n'est évaluée que par le formulaire (l'état final de la maquette a un pont).
""": """
**Solution.** Nothing to configure. `m22` sends ARP requests `who-has {m21} tell {m22}` as broadcasts
(`ff:ff:ff:ff:ff:ff`) that do not leave `s22`: `ping` shows `Destination Host Unreachable`.
`m22` and `m23` are on the same switch, `m21` reaches `ext1` through `gw` (on `s21`).

- Answers: two separate broadcast domains; m22 and m23 reach each other (same switch).
- This question is graded by the form only (the final state of the setup has a bridge).
""",
    "sans pont : deux domaines de diffusion séparés ; m22 et m23 sur le même switch": "without a bridge: two separate broadcast domains; m22 and m23 on the same switch",
    "Partie 2 — Le pont br0 (questions 2 à 4)": "Part 2 — The bridge br0 (questions 2 to 4)",
    "Le pont br0 sur b2": "The bridge br0 on b2",
    """
Sur `b2`, activez les deux interfaces puis créez un pont nommé **`{bridge}`** entre `eth0` et
`eth1` (section @@ref:linux-bridges@@ des Informations), **sans STP** (c'est le réglage par défaut ; avec STP le
pont mettrait 30 s à commuter), et activez-le. Vérifiez qu'à présent `m22` (`{m22}`) joint `m21`
(`{m21}`) et l'extérieur (`ext1`, `{ext1}`), et que `m21` joint `m22`. Regardez `bridge link` et
`ip -d link show {bridge}` sur `b2`.
""": """
On `b2`, bring the two interfaces up, then create a bridge named **`{bridge}`** between `eth0` and
`eth1` (section @@ref:linux-bridges@@ of the Informations tab), **without STP** (the default setting; with STP the
bridge would take 30 s to switch), and bring it up. Check that `m22` (`{m22}`) now reaches `m21`
(`{m21}`) and the outside (`ext1`, `{ext1}`), and that `m21` reaches `m22`. Look at `bridge link` and
`ip -d link show {bridge}` on `b2`.
""",
    """
**Solution.** Sur `b2` :

```
{cmds}```

(`brctl addbr br0 ; brctl stp br0 off ; brctl addif br0 eth0 ; brctl addif br0 eth1 ; ip link set br0
up` dans le sujet d'origine.) `b2` ne fait que commuter : aucune adresse IP n'est nécessaire. `ip -d
link show br0` montre `stp_state 0`, `bridge_id {id_br0}` (priorité 32768 en hexadécimal, puis
l'adresse MAC du pont `{mac_br0}`, que `ip` écrit sans les zéros de tête de ses octets).
L'évaluation vérifie `br0` (type `bridge`, ports `eth0` et `eth1` : `master br0`), les trois
interfaces `up`, et des `ping` de `m22` vers `m21`, de `m21` vers `m22` et de `m22` vers `ext1`.
""": """
**Solution.** On `b2`:

```
{cmds}```

(`brctl addbr br0 ; brctl stp br0 off ; brctl addif br0 eth0 ; brctl addif br0 eth1 ; ip link set br0
up` in the original handout.) `b2` only switches: no IP address is needed. `ip -d
link show br0` shows `stp_state 0`, `bridge_id {id_br0}` (priority 32768 in hexadecimal, then
the MAC address of the bridge `{mac_br0}`, which `ip` writes without the leading zeros of its octets).
The evaluation checks `br0` (type `bridge`, ports `eth0` and `eth1`: `master br0`), the three
interfaces `up`, and `ping`s from `m22` to `m21`, from `m21` to `m22` and from `m22` to `ext1`.
""",
    "Transparence du pont": "Transparency of the bridge",
    """
Depuis `m22`, lancez `ping {m21}` et observez :

- sur `b2`, `tcpdump -e -n -i eth0 icmp` puis `tcpdump -e -n -i eth1 icmp` (les trames telles
  qu'elles entrent et sortent du pont) ;
- sur `m21`, `ip neigh` (sa table ARP) après le ping ;
- sur `m23`, `tcpdump -e -n -i eth0` pendant le ping de `m22` vers `m21` (videz d'abord la table
  ARP de `m22` avec `ip neigh flush all` pour revoir l'échange ARP) ;
- sur `b2`, `ip link show {bridge}` : l'adresse MAC du pont, à comparer à celles de `eth0` et
  `eth1`.

**Questions.**
""": """
From `m22`, run `ping {m21}` and observe:

- on `b2`, `tcpdump -e -n -i eth0 icmp` then `tcpdump -e -n -i eth1 icmp` (the frames as they
  enter and leave the bridge);
- on `m21`, `ip neigh` (its ARP table) after the ping;
- on `m23`, `tcpdump -e -n -i eth0` during the ping from `m22` to `m21` (first empty the ARP table
  of `m22` with `ip neigh flush all` to see the ARP exchange again);
- on `b2`, `ip link show {bridge}`: the MAC address of the bridge, to compare with those of `eth0` and
  `eth1`.

**Questions.**
""",
    """
- adresse MAC **source** des trames ICMP vues sur `eth0` de `b2` (du côté de m21) : @@{src_mac:>celle de m22 : le pont ne modifie pas les trames>>>m22|celle de eth1 de b2 : le pont réémet avec sa propre adresse>>>b2_eth1|celle de eth0 de b2>>>b2_eth0|celle de gw>>>gw}@@
- dans la table ARP de `m21`, l'adresse IP de `m22` correspond à : @@{arp:>l'adresse MAC de m22>>>m22_mac|l'adresse MAC du pont br0>>>bridge_mac|l'adresse MAC de gw>>>gw_mac|rien : m21 n'a pas d'entrée pour m22>>>none}@@
- sur `m23`, pendant le ping de m22 vers m21 : @@{m23_sees:>seulement la requête ARP de m22 (diffusion), pas les trames ICMP : le switch s22 ne les lui transmet pas>>>nothing|toutes les trames ICMP du ping : s22 répète tout>>>all|les trames ICMP aller mais pas les réponses>>>requests_only|la requête ARP et la réponse ARP de m21>>>arp_both}@@
- adresse MAC du pont `br0` : @@{br0_mac:[0-9a-fA-F:-]+}@@
- d'où vient-elle ? @@{br0_mac_origin:>c'est la plus petite des adresses MAC de ses ports>>>lowest_port|c'est une adresse aléatoire sans lien avec les ports>>>random|c'est celle de eth0, le premier port ajouté>>>first_port|c'est celle de la machine m21>>>m21}@@
""": """
- **source** MAC address of the ICMP frames seen on `eth0` of `b2` (the m21 side): @@{src_mac:>that of m22: the bridge does not modify the frames>>>m22|that of eth1 of b2: the bridge sends them out again with its own address>>>b2_eth1|that of eth0 of b2>>>b2_eth0|that of gw>>>gw}@@
- in the ARP table of `m21`, the IP address of `m22` maps to: @@{arp:>the MAC address of m22>>>m22_mac|the MAC address of the bridge br0>>>bridge_mac|the MAC address of gw>>>gw_mac|nothing: m21 has no entry for m22>>>none}@@
- on `m23`, during the ping from m22 to m21: @@{m23_sees:>only the ARP request of m22 (a broadcast), not the ICMP frames: the switch s22 does not forward them to it>>>nothing|all the ICMP frames of the ping: s22 repeats everything>>>all|the outgoing ICMP frames but not the replies>>>requests_only|the ARP request and the ARP reply of m21>>>arp_both}@@
- MAC address of the bridge `br0`: @@{br0_mac:[0-9a-fA-F:-]+}@@
- where does it come from? @@{br0_mac_origin:>it is the lowest of the MAC addresses of its ports>>>lowest_port|it is a random address unrelated to the ports>>>random|it is that of eth0, the first port added>>>first_port|it is that of the machine m21>>>m21}@@
""",
    """
**Solution.** Sur `eth0` comme sur `eth1` de `b2`, les trames ICMP vont de `{mac_m22}` (m22) à
`{mac_m21}` (m21) et retour : le pont les commute sans les modifier. `ip neigh` sur `m21` donne
`{m22} dev eth0 lladdr {mac_m22}`. Sur `m23`, seule la requête ARP de `m22` (diffusion) passe ; la
réponse ARP de `m21` est unicast vers `m22` et les trames ICMP aussi : le switch `s22` les livre au seul
port de `m22`. `br0` a pris l'adresse `{mac_br0}`, la plus petite de `{mac_b2_eth0}` (eth0) et
`{mac_b2_eth1}` (eth1).

- Réponses : celle de m22 ; l'adresse MAC de m22 ; seulement la requête ARP ; `{mac_br0}` ; la plus petite des
  adresses de ses ports.
""": """
**Solution.** On `eth0` as on `eth1` of `b2`, the ICMP frames go from `{mac_m22}` (m22) to
`{mac_m21}` (m21) and back: the bridge switches them without modifying them. `ip neigh` on `m21` gives
`{m22} dev eth0 lladdr {mac_m22}`. On `m23`, only the ARP request of `m22` (a broadcast) gets through; the
ARP reply of `m21` is unicast to `m22`, and so are the ICMP frames: the switch `s22` delivers them to the
port of `m22` only. `br0` took the address `{mac_br0}`, the lowest of `{mac_b2_eth0}` (eth0) and
`{mac_b2_eth1}` (eth1).

- Answers: that of m22; the MAC address of m22; only the ARP request; `{mac_br0}`; the lowest of the
  addresses of its ports.
""",
    "Latence avec et sans pont": "Latency with and without a bridge",
    """
Déterminez la durée moyenne du `ping` entre `m22` et `m21` (`{m21}`, à travers le pont) puis entre
`m22` et `m23` (`{m23}`, sur le même switch), sur une dizaine d'essais chacun (`ping -c 10`, ligne
`rtt min/avg/max`). Qu'en concluez-vous ?
""": """
Determine the average time of a `ping` between `m22` and `m21` (`{m21}`, through the bridge), then between
`m22` and `m23` (`{m23}`, on the same switch), over about ten attempts each (`ping -c 10`, line
`rtt min/avg/max`). What do you conclude?
""",
    """
- durée moyenne m22 → m21, en ms : @@{rtt_bridged:[0-9.,]+}@@
- durée moyenne m22 → m23, en ms : @@{rtt_direct:[0-9.,]+}@@
- conclusion : @@{conclusion:>le trajet par le pont est plus long : chaque trame est reçue en entier puis réémise par b2 (store and forward), et traverse un second switch>>>bridge_delay|les deux durées sont identiques : un pont est transparent, donc sans effet sur le délai>>>same|le trajet par le pont est plus court : b2 accélère les trames>>>faster|le trajet par le pont est plus long parce que b2 route les paquets>>>routing}@@
""": """
- average time m22 → m21, in ms: @@{rtt_bridged:[0-9.,]+}@@
- average time m22 → m23, in ms: @@{rtt_direct:[0-9.,]+}@@
- conclusion: @@{conclusion:>the path through the bridge is longer: each frame is received entirely then sent out again by b2 (store and forward), and crosses a second switch>>>bridge_delay|both times are the same: a bridge is transparent, hence has no effect on the delay>>>same|the path through the bridge is shorter: b2 speeds the frames up>>>faster|the path through the bridge is longer because b2 routes the packets>>>routing}@@
""",
    """
**Solution.** Les valeurs dépendent de la machine hôte (quelques dixièmes de milliseconde) ; le
trajet `m22` → `m21` traverse `s22`, le pont `b2` (réception complète de la trame, consultation de la
table MAC, réémission) puis `s21` : il est en moyenne plus long que `m22` → `m23` (un seul switch). Le
formulaire est évalué sur la conclusion et sur la présence de deux mesures plausibles (0 à 1000 ms).

- Réponses : les deux moyennes mesurées (ligne `rtt min/avg/max` de chaque `ping -c 10`) ; le trajet
  par le pont est plus long (store and forward, second switch).
""": """
**Solution.** The values depend on the host machine (a few tenths of a millisecond); the
path `m22` → `m21` crosses `s22`, the bridge `b2` (complete reception of the frame, lookup in the
MAC table, retransmission) then `s21`: on average it is longer than `m22` → `m23` (a single switch). The
form is graded on the conclusion and on the presence of two plausible measurements (0 to 1000 ms).

- Answers: the two averages measured (line `rtt min/avg/max` of each `ping -c 10`); the path
  through the bridge is longer (store and forward, second switch).
""",
    "{bridge} est un pont dont eth0 et eth1 sont les ports (sur b2)": "{bridge} is a bridge whose ports are eth0 and eth1 (on b2)",
    "{bridge}, eth0 et eth1 sont actives (up) sur b2": "{bridge}, eth0 and eth1 are up on b2",
    "à travers le pont : m22 joint m21, m21 joint m22, m22 joint ext1": "through the bridge: m22 reaches m21, m21 reaches m22, m22 reaches ext1",
    "transparence : adresse MAC de br0": "transparency: MAC address of br0",
    "transparence : adresses MAC inchangées, table ARP de m21, ce que voit m23, origine de "
                           "l'adresse MAC de br0": "transparency: MAC addresses unchanged, ARP table of m21, what m23 sees, origin of the MAC address of br0",
    "latence : deux mesures": "latency: two measurements",
    "latence : la conclusion (le pont ajoute un délai)": "latency: the conclusion (the bridge adds a delay)",
    "Partie 3 — Table MAC du pont (question 5)": "Part 3 — MAC table of the bridge (question 5)",
    "Table MAC et durée de vie des entrées": "MAC table and lifetime of the entries",
    """
Sur le site de la partie 3 (`m31` sur `s31`, `m32` et `m33` sur `s32`), faites de la machine `b3`
un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section @@ref:linux-bridges@@ des
Informations), et vérifiez que `m32` joint `m31` (`{m31}`).

Après des `ping` de `m32` vers `m31` et de `m33` vers `m31`, affichez la table MAC du pont sur `b3`
(`bridge fdb show br {bridge}` ; `bridge -s fdb show br {bridge}` ajoute l'ancienneté de chaque
entrée). Repérez les adresses apprises (sans `permanent`) et le port où chacune a été vue.

Réglez ensuite la durée de vie des entrées à **{ageing} secondes** (`ageing_time`, en centièmes
de seconde), vérifiez-la avec `ip -d link show {bridge}`, puis que l'entrée de `m33` disparaît
{ageing} s après son dernier échange (en l'absence de tout trafic de `m33`).

**Questions.**
""": """
On the site of part 3 (`m31` on `s31`, `m32` and `m33` on `s32`), turn the machine `b3`
into a bridge **`{bridge}`** between `eth0` and `eth1`, without STP (section @@ref:linux-bridges@@ of the
Informations tab), and check that `m32` reaches `m31` (`{m31}`).

After `ping`s from `m32` to `m31` and from `m33` to `m31`, display the MAC table of the bridge on `b3`
(`bridge fdb show br {bridge}`; `bridge -s fdb show br {bridge}` adds the age of each
entry). Identify the learned addresses (without `permanent`) and the port where each one was seen.

Then set the lifetime of the entries to **{ageing} seconds** (`ageing_time`, in hundredths
of a second), check it with `ip -d link show {bridge}`, then check that the entry of `m33` disappears
{ageing} s after its last exchange (in the absence of any traffic from `m33`).

**Questions.**
""",
    """
- port de `br0` sur lequel l'adresse MAC de `m31` est apprise : @@{port_m31:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- port sur lequel celle de `m33` est apprise : @@{port_m33:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- adresse MAC de `m33` : @@{mac_m33:[0-9a-fA-F:-]+}@@
""": """
- port of `br0` on which the MAC address of `m31` is learned: @@{port_m31:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- port on which that of `m33` is learned: @@{port_m33:>eth0>>>eth0|eth1>>>eth1|br0>>>br0}@@
- MAC address of `m33`: @@{mac_m33:[0-9a-fA-F:-]+}@@
""",
    """
**Solution.** Sur `b3`, le pont :

```
{bridge_cmds}```

Après les `ping`, `bridge fdb show br br0` donne `{mac_m31} dev eth0 master br0` (m31, côté `s31`),
`{mac_m32} dev eth1 master br0` et `{mac_m33} dev eth1 master br0` (m32 et m33, côté `s32`) ; les
lignes `permanent` sont les adresses de `eth0` et `eth1`. Puis :

```
{cmds}```

`ip -d link show br0` affiche `ageing_time {centi}`. Sans trafic de `m33`, son entrée disparaît
après {ageing} s (`bridge -s fdb show br br0` montre l'ancienneté). Remarque : pendant un changement de
topologie STP (partie 6), le noyau ramène de lui-même la durée de vie à 2 × *forward delay* = 30 s
(`ageing_time 3000` apparaît alors pendant ~35 s même sans réglage), puis restaure la valeur réglée.

- Réponses : eth0 ; eth1 ; `{mac_m33}`.
- L'évaluation vérifie `br0` sur `b3` (ports `eth0` et `eth1`, interfaces `up`), relit la table après
  ses propres pings (m31 sur eth0, m32 et m33 sur eth1) et `ageing_time` ({centi} centièmes = {ageing} s).
""": """
**Solution.** On `b3`, the bridge:

```
{bridge_cmds}```

After the `ping`s, `bridge fdb show br br0` gives `{mac_m31} dev eth0 master br0` (m31, the `s31` side),
`{mac_m32} dev eth1 master br0` and `{mac_m33} dev eth1 master br0` (m32 and m33, the `s32` side); the
`permanent` lines are the addresses of `eth0` and `eth1`. Then:

```
{cmds}```

`ip -d link show br0` shows `ageing_time {centi}`. Without traffic from `m33`, its entry disappears
after {ageing} s (`bridge -s fdb show br br0` shows the age). Note: during an STP topology
change (part 6), the kernel brings the lifetime down to 2 × *forward delay* = 30 s by itself
(`ageing_time 3000` then appears for ~35 s even without any setting), then restores the configured value.

- Answers: eth0; eth1; `{mac_m33}`.
- The evaluation checks `br0` on `b3` (ports `eth0` and `eth1`, interfaces `up`), reads the table again after
  its own pings (m31 on eth0, m32 and m33 on eth1) and `ageing_time` ({centi} hundredths = {ageing} s).
""",
    "{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b3)": "{bridge} is an active bridge whose ports are eth0 and eth1 (on b3)",
    "table MAC : adresse MAC de m33": "MAC table: MAC address of m33",
    "table MAC : port de m31, port de m33": "MAC table: port of m31, port of m33",
    "le pont apprend m31 sur eth0, m32 et m33 sur eth1 (table lue après les pings de l'évaluation)": "the bridge learns m31 on eth0, m32 and m33 on eth1 (table read after the pings of the evaluation)",
    "durée de vie des entrées de la table MAC de {bridge} : {ageing} s": "lifetime of the entries of the MAC table of {bridge}: {ageing} s",
    "Partie 4 — Filtrage de niveau 2 (question 6)": "Part 4 — Layer-2 filtering (question 6)",
    "m42 ne doit plus joindre l'extérieur": "m42 must no longer reach the outside",
    """
Sur le site de la partie 4 (`m41` et `gw` sur `s41`, `m42` et `m43` sur `s42`), faites de la
machine `b4` un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section
@@ref:linux-bridges@@ des Informations), et vérifiez que `m42` et `m43` joignent `m41` et
l'extérieur (`ext1`, `{ext1}`).

En utilisant la famille **`bridge`** de nftables et le hook **`forward`** (section @@ref:filtering@@ des
Informations), interdisez ensuite à `m42` (`{m42}`) de communiquer avec l'extérieur (au-delà de
`gw`), sans toucher aux autres communications : `m41` et `m42` doivent toujours se joindre, et
`m43` ne doit pas être affectée (elle joint toujours `ext1`). Les trames de `m42` vers l'extérieur
ont pour destination l'adresse MAC de `gw` : lisez-la dans `ip neigh` sur `m42` ou dans la table
du pont. Vérifiez avec `ping` depuis `m42`, `m41` et `m43`, et affichez votre règle avec `nft list
ruleset`.
""": """
On the site of part 4 (`m41` and `gw` on `s41`, `m42` and `m43` on `s42`), turn the
machine `b4` into a bridge **`{bridge}`** between `eth0` and `eth1`, without STP (section
@@ref:linux-bridges@@ of the Informations tab), and check that `m42` and `m43` reach `m41` and
the outside (`ext1`, `{ext1}`).

Then, using the **`bridge`** family of nftables and the **`forward`** hook (section @@ref:filtering@@ of the
Informations tab), forbid `m42` (`{m42}`) to communicate with the outside (beyond
`gw`), without touching the other communications: `m41` and `m42` must still reach each other, and
`m43` must not be affected (it still reaches `ext1`). The frames from `m42` to the outside
have the MAC address of `gw` as their destination: read it in `ip neigh` on `m42` or in the table
of the bridge. Check with `ping` from `m42`, `m41` and `m43`, and display your rule with `nft list
ruleset`.
""",
    """
**Solution.** Sur `b4`, le pont :

```
{bridge_cmds}```

puis le filtre, par adresses MAC (m42 `{mac_m42}` → gw `{mac_gw}`) :

```
{cmds}```

ou, à la place de la dernière commande, par adresses IP (tout ce que m42 envoie hors de son réseau) :

```
{by_ip}```

Les requêtes de `m42` vers `ext1` ne sont plus commutées vers `s41` : `ping` n'a pas de réponse
(100 % de pertes). Les trames de `m42` vers `m41` (autre adresse MAC de destination) passent, celles
de `m43` aussi. L'évaluation vérifie `br0` sur `b4`, que `m42` ne joint plus `ext1` alors que `m43`
la joint et que `m41` et `m42` se joignent, et cherche dans la famille `bridge` de `nft list
ruleset` une règle `drop` qui mentionne `m42` (`ether saddr` / `ether daddr` ou `ip saddr` /
`ip daddr`), de préférence dans une chaîne du hook `forward`.
""": """
**Solution.** On `b4`, the bridge:

```
{bridge_cmds}```

then the filter, by MAC addresses (m42 `{mac_m42}` → gw `{mac_gw}`):

```
{cmds}```

or, in place of the last command, by IP addresses (everything m42 sends outside its network):

```
{by_ip}```

The requests from `m42` to `ext1` are no longer switched to `s41`: `ping` gets no reply
(100% packet loss). The frames from `m42` to `m41` (another destination MAC address) get through, and so do
those of `m43`. The evaluation checks `br0` on `b4`, that `m42` no longer reaches `ext1` while `m43`
reaches it and that `m41` and `m42` reach each other, and looks in the `bridge` family of `nft list
ruleset` for a `drop` rule that mentions `m42` (`ether saddr` / `ether daddr` or `ip saddr` /
`ip daddr`), preferably in a chain of the `forward` hook.
""",
    "{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b4)": "{bridge} is an active bridge whose ports are eth0 and eth1 (on b4)",
    "m42 ne joint plus ext1 (et joint toujours m41)": "m42 no longer reaches ext1 (and still reaches m41)",
    "une fois m42 coupée de l'extérieur : m43 joint toujours ext1, m41 et m42 se joignent toujours": "once m42 is cut off from the outside: m43 still reaches ext1, m41 and m42 still reach each other",
    "une règle drop de la famille bridge concernant m42, dans le hook forward": "a drop rule of the bridge family concerning m42, in the forward hook",
    "Partie 5 — Adresse IP sur le pont (question 7)": "Part 5 — IP address on the bridge (question 7)",
    "b5 joignable : une adresse sur br0": "b5 reachable: an address on br0",
    """
Sur le site de la partie 5 (`m51` et `gw` sur `s51`, `m52` sur `s52`), faites de la machine `b5`
un pont **`{bridge}`** entre `eth0` et `eth1`, sans STP (section @@ref:linux-bridges@@ des
Informations), et vérifiez que `m52` joint `m51` (`{m51}`).

Ajoutez ensuite l'adresse IP `{b5}` à la machine `b5`, **sur l'interface `{bridge}`**, et vérifiez
qu'elle devient joignable depuis `m51`, `m52` et `gw`. Ajoutez aussi à `b5` une route par
défaut vers `gw` (`{gw}`) et vérifiez qu'elle joint `ext1` (`{ext1}`). Pourquoi l'adresse va-t-elle
sur `{bridge}` et non sur `eth0` ou `eth1` ?
""": """
On the site of part 5 (`m51` and `gw` on `s51`, `m52` on `s52`), turn the machine `b5`
into a bridge **`{bridge}`** between `eth0` and `eth1`, without STP (section @@ref:linux-bridges@@ of the
Informations tab), and check that `m52` reaches `m51` (`{m51}`).

Then add the IP address `{b5}` to the machine `b5`, **on the interface `{bridge}`**, and check
that it becomes reachable from `m51`, `m52` and `gw`. Also add to `b5` a default route
via `gw` (`{gw}`) and check that it reaches `ext1` (`{ext1}`). Why does the address go
on `{bridge}` and not on `eth0` or `eth1`?
""",
    """
- pourquoi sur `br0` ? @@{why_br0:>eth0 et eth1 sont des ports : les trames qu'ils reçoivent sont remises au pont, qui les commute ; br0 est l'interface de la machine dans le réseau ponté>>>port_frames_to_bridge|parce que eth0 et eth1 n'ont pas d'adresse MAC>>>no_mac|parce qu'une adresse sur eth0 ne serait joignable que depuis s51>>>only_s51|c'est une convention : eth0 fonctionnerait aussi bien>>>convention}@@
""": """
- why on `br0`? @@{why_br0:>eth0 and eth1 are ports: the frames they receive are handed to the bridge, which switches them; br0 is the interface of the machine in the bridged network>>>port_frames_to_bridge|because eth0 and eth1 have no MAC address>>>no_mac|because an address on eth0 would only be reachable from s51>>>only_s51|it is a convention: eth0 would work just as well>>>convention}@@
""",
    """
**Solution.** Sur `b5`, le pont :

```
{bridge_cmds}```

puis l'adresse et la route :

```
{cmds}```

Une interface devenue port d'un pont ne traite plus les trames qu'elle reçoit : elles sont remises
au pont, qui les commute ou, si leur adresse MAC de destination est celle du pont, les livre à la
pile IP de la machine par `br0`. L'adresse doit donc être sur `br0`, qui répond aux ARP des deux
côtés.

- Réponse : `eth0` et `eth1` sont des ports, leurs trames sont remises au pont ; `br0` est l'interface
  de la machine dans le réseau ponté.
- L'évaluation vérifie `br0` sur `b5`, l'adresse sur `br0` (et aucune sur `eth0` / `eth1`), puis, une
  fois l'adresse sur `br0`, les `ping` de `m51`, `m52` et `gw` vers `{b5}`, la route par défaut et le
  `ping` de `b5` vers `ext1`.
""": """
**Solution.** On `b5`, the bridge:

```
{bridge_cmds}```

then the address and the route:

```
{cmds}```

An interface that has become a port of a bridge no longer processes the frames it receives: they are handed
to the bridge, which switches them or, if their destination MAC address is that of the bridge, delivers them to
the IP stack of the machine through `br0`. The address must therefore be on `br0`, which answers the ARP
requests from both sides.

- Answer: `eth0` and `eth1` are ports, their frames are handed to the bridge; `br0` is the interface
  of the machine in the bridged network.
- The evaluation checks `br0` on `b5`, the address on `br0` (and none on `eth0` / `eth1`), then, once
  the address is on `br0`, the `ping`s from `m51`, `m52` and `gw` to `{b5}`, the default route and the
  `ping` from `b5` to `ext1`.
""",
    "{bridge} est un pont actif dont eth0 et eth1 sont les ports (sur b5)": "{bridge} is an active bridge whose ports are eth0 and eth1 (on b5)",
    "{b5} sur {bridge} de b5, rien sur eth0 ni eth1": "{b5} on {bridge} of b5, nothing on eth0 or eth1",
    "b5 ({b5}, sur {bridge}) est joignable depuis m51, m52 et gw": "b5 ({b5}, on {bridge}) is reachable from m51, m52 and gw",
    "route par défaut de b5 via gw, b5 joint ext1 (avec son adresse sur {bridge})": "default route of b5 via gw, b5 reaches ext1 (with its address on {bridge})",
    "pourquoi l'adresse va sur br0 et non sur un port": "why the address goes on br0 and not on a port",
    "Partie 6 — Redondance et STP (question 8)": "Part 6 — Redundancy and STP (question 8)",
    "Deux ponts en parallèle : boucle et STP": "Two bridges in parallel: loop and STP",
    """
Sur le site de la partie 6, le switch `s62` (avec `m62`, `{m62}`) est relié à `s61` (avec `m61`,
`{m61}`, et la passerelle `gw`) par deux machines `b6a` et `b6b` non configurées, chacune avec
`eth0` sur `s61` et `eth1` sur `s62`. Deux ponts entre les mêmes switchs forment une **boucle**
(`s61` → `b6a` → `s62` → `b6b` → `s61`) : sans STP, la première trame de diffusion (une requête
ARP, d'où qu'elle vienne sur le site) tournerait indéfiniment (section @@ref:stp@@ des Informations).
Tant qu'aucun pont ne commute, `m62` est isolée ; pontée, elle joint `m61`, `gw` et, par sa route
par défaut, `ext1`.

**(a)** Faites de `b6a` **et** de `b6b` des ponts `{bridge}` entre `eth0` et `eth1`, **avec STP
activé dès la création** (`ip link add {bridge} type bridge stp_state 1`, avant d'ajouter les
ports). Attendez une trentaine de secondes, vérifiez depuis `m62` que `m61` et `ext1` répondent, puis
regardez `bridge link` et `ip -d link show {bridge}` sur les deux ponts : quel pont est la racine
(`root_id` égal à `bridge_id`) et pourquoi ? Sur l'autre pont, un port est *blocking*.

*Facultatif* : les interfaces de `b6a` et `b6b` sont bridées à {cap}, vous pouvez donc observer
sans danger une tempête, qui reste dans ce site. Désactivez STP sur les deux ponts (`stp_state 0`) :
rien ne se passe, le port *blocking* le reste (arrêter STP ne change pas l'état des ports). Sur ce
pont, désactivez puis réactivez ce port (`ip link set eth1 down`, `ip link set eth1 up`) : sans
STP, un port qui s'active commute aussitôt, et la boucle est fermée. Capturez sur `m62` ou sur
`m61` avec `tcpdump -e -n -i eth0` : chaque diffusion du site (les requêtes ARP) tourne et se
multiplie. Rétablissez STP (`stp_state 1`) : la tempête cesse en une dizaine de secondes ; attendez 30 s
et videz la table ARP de `m62` (`ip neigh flush all`) avant de refaire un `ping` (voir la remarque
du (c)).

**(b)** Sur `m62`, capturez quelques BPDU avec `tcpdump -n -v -i eth0 stp` (`-v` affiche les
temporisateurs et `root-id`) : relevez la priorité de la racine (dans `root-id`, en hexadécimal)
et les trois temporisateurs.

**(c)** Faites de **l'autre pont** la racine en lui donnant une priorité plus petite
(`ip link set {bridge} type bridge priority N`), attendez encore une trentaine de secondes et
vérifiez : `root_id` égal à `bridge_id` sur ce pont, ses deux ports en `forwarding`, un port de
l'ancienne racine *blocking*, `m62` joint toujours `m61` et `ext1`. Si le `ping` échoue juste après
le changement, videz la table ARP de la machine d'où vous le lancez (`ip neigh flush all` sur
`m62`) : les switchs `s61` et `s62` ne participent pas à STP et gardent jusqu'à ~100 s une entrée
périmée vers le port qui vient d'être bloqué (ou vers un pont qui n'a plus de port actif pour
commuter), jusqu'à ce qu'une diffusion de cette machine (sa requête ARP) leur fasse réapprendre
les adresses. Que se passerait-il sans STP ?

**Questions.**
""": """
On the site of part 6, the switch `s62` (with `m62`, `{m62}`) is joined to `s61` (with `m61`,
`{m61}`, and the gateway `gw`) by two unconfigured machines `b6a` and `b6b`, each with
`eth0` on `s61` and `eth1` on `s62`. Two bridges between the same switches form a **loop**
(`s61` → `b6a` → `s62` → `b6b` → `s61`): without STP, the first broadcast frame (an ARP
request, wherever it comes from on the site) would circulate forever (section @@ref:stp@@ of the Informations tab).
As long as no bridge switches, `m62` is isolated; once bridged, it reaches `m61`, `gw` and, through its
default route, `ext1`.

**(a)** Turn `b6a` **and** `b6b` into bridges `{bridge}` between `eth0` and `eth1`, **with STP
on from their creation** (`ip link add {bridge} type bridge stp_state 1`, before adding the
ports). Wait about thirty seconds, check from `m62` that `m61` and `ext1` answer, then
look at `bridge link` and `ip -d link show {bridge}` on both bridges: which bridge is the root
(`root_id` equal to `bridge_id`) and why? On the other bridge, a port is *blocking*.

*Optional*: the interfaces of `b6a` and `b6b` are capped at {cap}, so you can safely observe
a storm, which stays in this site. Turn STP off on both bridges (`stp_state 0`):
nothing happens, the *blocking* port stays blocking (stopping STP does not change the state of the ports). On that
bridge, take that port down and up again (`ip link set eth1 down`, `ip link set eth1 up`): without
STP, a port that comes up forwards at once, and the loop is closed. Capture on `m62` or on
`m61` with `tcpdump -e -n -i eth0`: every broadcast of the site (the ARP requests) circulates and
multiplies. Turn STP back on (`stp_state 1`): the storm stops within about ten seconds; wait 30 s
and empty the ARP table of `m62` (`ip neigh flush all`) before pinging again (see the remark
in (c)).

**(b)** On `m62`, capture a few BPDUs with `tcpdump -n -v -i eth0 stp` (`-v` shows the
timers and `root-id`): note the priority of the root (in `root-id`, in hexadecimal)
and the three timers.

**(c)** Make **the other bridge** the root by giving it a lower priority
(`ip link set {bridge} type bridge priority N`), wait another thirty seconds or so and
check: `root_id` equal to `bridge_id` on that bridge, both its ports `forwarding`, one port of
the former root *blocking*, `m62` still reaches `m61` and `ext1`. If the `ping` fails right after
the change, empty the ARP table of the machine you run it from (`ip neigh flush all` on
`m62`): the switches `s61` and `s62` take no part in STP and keep, for up to ~100 s, a stale
entry towards the port that has just been blocked (or towards a bridge that no longer has an
active port to switch on), until a broadcast from that machine (its ARP request) makes them
learn the addresses again. What would happen without STP?

**Questions.**
""",
    """
- (a) pont élu racine : @@{root_bridge:>b6a>>>b6a|b6b>>>b6b}@@
- (a) pourquoi lui ? @@{why_root:>même priorité (32768) sur les deux ponts : l'identifiant le plus petit est celui dont l'adresse MAC est la plus petite>>>lowest_mac|sa priorité est plus petite>>>priority|il a été activé le premier>>>first|son port eth0 a été ajouté le premier>>>first_port}@@
- (b) priorité de la racine lue dans les BPDU (en décimal ou en hexadécimal) : @@{root_priority:[0-9a-fA-Fx]+}@@
- (b) *hello time*, en secondes : @@{hello:[0-9.]+}@@
- (b) *max age*, en secondes : @@{max_age:[0-9.]+}@@
- (b) *forward delay*, en secondes : @@{forward_delay:[0-9.]+}@@
- (c) port *blocking* une fois la nouvelle racine en place : @@{blocked_port:>eth0 de b6a>>>b6a_eth0|eth1 de b6a>>>b6a_eth1|eth0 de b6b>>>b6b_eth0|eth1 de b6b>>>b6b_eth1|aucun>>>none}@@
- (c) sans STP, avec cette boucle : @@{without_stp:>une tempête de diffusion : chaque trame de diffusion tourne indéfiniment en se multipliant, et les tables MAC deviennent instables>>>storm|rien de particulier : les deux ponts se partagent le trafic>>>load_balance|les trames unicast sont dupliquées mais les diffusions passent normalement>>>unicast_only|le second pont refuse de commuter tant que le premier commute>>>second_waits}@@
""": """
- (a) bridge elected root: @@{root_bridge:>b6a>>>b6a|b6b>>>b6b}@@
- (a) why that one? @@{why_root:>same priority (32768) on both bridges: the lowest identifier is the one whose MAC address is the lowest>>>lowest_mac|its priority is lower>>>priority|it was brought up first>>>first|its port eth0 was added first>>>first_port}@@
- (b) priority of the root read in the BPDUs (in decimal or in hexadecimal): @@{root_priority:[0-9a-fA-Fx]+}@@
- (b) *hello time*, in seconds: @@{hello:[0-9.]+}@@
- (b) *max age*, in seconds: @@{max_age:[0-9.]+}@@
- (b) *forward delay*, in seconds: @@{forward_delay:[0-9.]+}@@
- (c) *blocking* port once the new root is in place: @@{blocked_port:>eth0 of b6a>>>b6a_eth0|eth1 of b6a>>>b6a_eth1|eth0 of b6b>>>b6b_eth0|eth1 of b6b>>>b6b_eth1|none>>>none}@@
- (c) without STP, with this loop: @@{without_stp:>a broadcast storm: each broadcast frame circulates forever, multiplying, and the MAC tables become unstable>>>storm|nothing special: the two bridges share the traffic>>>load_balance|the unicast frames are duplicated but the broadcasts get through normally>>>unicast_only|the second bridge refuses to switch as long as the first one switches>>>second_waits}@@
""",
    """
**Solution.** (a) Sur `b6a` et sur `b6b` :

```
{cmds}```

Après 30 s, les deux ponts ont la priorité 32768 : la racine est le pont dont l'identifiant
(la priorité, `8000.`, puis l'adresse MAC du pont, la plus petite de ses ports) est le plus petit,
ici **`{first_root}`** (`{mac_first}` contre `{mac_final}` pour `{final_root}`) ; `ip -d link show br0`
y donne `root_id` = `bridge_id` = `{id_first}` (`ip` écrit les octets sans leur zéro de tête). Sur
`{final_root}`, `bridge link` montre `eth0 ... state forwarding` (port racine : il reçoit les BPDU du
port 1 de la racine, sur `s61`) et `eth1 ... state blocking`.

(b) `tcpdump -n -v -i eth0 stp` sur `m62` : `STP 802.1d, Config, Flags [none], bridge-id
8000.{mac_first}.8002, length 35` (`Flags [Topology change]` pendant la demi-minute qui suit un
changement), puis `message-age 0.00s, max-age {max_age}.00s, hello-time {hello}.00s, forwarding-delay
{forward_delay}.00s` et `root-id 8000.{mac_first}, root-pathcost 0`. Priorité de la racine : 0x8000 =
{default_priority} ; hello {hello} s, max age {max_age} s, forward delay {forward_delay} s.

(c) Sur `{final_root}` : `{root}` (toute valeur inférieure à {default_priority} convient, 0 compris).
Après 30 s, `root_id` = `bridge_id` = `{id_final}` sur `{final_root}`, ses deux ports `forwarding`, et
`{first_root}` bloque son `eth1` (son port racine est `eth0`, qui entend le port 1 de la nouvelle racine
sur `s61` ; ce serait `eth0` si `eth1` de `{final_root}` avait été ajouté le premier). Les switchs `s61` /
`s62` (vde, sans STP) gardent ~100 s l'entrée de `m62` / `m61` vers `{first_root}`, qui ne commute plus :
`ping` échoue jusqu'à une diffusion ARP de la machine qui l'émet (l'évaluation vide la table ARP de `m62`
et de `m61` avant ses pings, un étudiant fait `ip neigh flush all`). Sans STP, la boucle ferait tourner
indéfiniment chaque trame de diffusion du site (tempête, bridée ici à {cap}) et les tables MAC verraient
chaque adresse sur les deux ports. Tempête facultative du (a) : arrêter STP laisse le port bloqué dans
cet état, c'est `ip link set eth1 down` / `up` sur ce port qui ferme la boucle ; la tempête reste dans le
site de la partie 6 (les autres parties ne sont pas touchées), l'évaluation pendant la tempête y perd des
points, et tout rentre dans l'ordre une dizaine de secondes après `stp_state 1`.

- Réponses : {first_root} ; même priorité, plus petite adresse MAC ; {default_priority} (0x8000) ; {hello} ;
  {max_age} ; {forward_delay} ; eth1 de {first_root} (le port réellement bloqué est accepté) ; tempête.
- L'évaluation lit sur `b6a` et `b6b` `stp_state`, les ports, `root_id` / `bridge_id` et l'état des ports
  (`{final_root}` racine avec une priorité inférieure à {default_priority} et deux ports `forwarding`,
  `{first_root}` avec un seul port `blocking` et `{final_root}` pour racine), puis `ping` de `m62` vers `m61`
  et `ext1` et de `m61` vers `m62` (précédés de `ip neigh flush all`).
""": """
**Solution.** (a) On `b6a` and on `b6b`:

```
{cmds}```

After 30 s, both bridges have the priority 32768: the root is the bridge whose identifier
(the priority, `8000.`, then the MAC address of the bridge, the lowest of its ports) is the lowest,
here **`{first_root}`** (`{mac_first}` against `{mac_final}` for `{final_root}`); there, `ip -d link show br0`
gives `root_id` = `bridge_id` = `{id_first}` (`ip` writes the octets without their leading zero). On
`{final_root}`, `bridge link` shows `eth0 ... state forwarding` (root port: it receives the BPDUs of
port 1 of the root, on `s61`) and `eth1 ... state blocking`.

(b) `tcpdump -n -v -i eth0 stp` on `m62`: `STP 802.1d, Config, Flags [none], bridge-id
8000.{mac_first}.8002, length 35` (`Flags [Topology change]` during the half-minute that follows a
change), then `message-age 0.00s, max-age {max_age}.00s, hello-time {hello}.00s, forwarding-delay
{forward_delay}.00s` and `root-id 8000.{mac_first}, root-pathcost 0`. Priority of the root: 0x8000 =
{default_priority}; hello {hello} s, max age {max_age} s, forward delay {forward_delay} s.

(c) On `{final_root}`: `{root}` (any value below {default_priority} will do, 0 included).
After 30 s, `root_id` = `bridge_id` = `{id_final}` on `{final_root}`, both its ports `forwarding`, and
`{first_root}` blocks its `eth1` (its root port is `eth0`, which hears port 1 of the new root
on `s61`; the blocked port would be `eth0` if `eth1` of `{final_root}` had been added first). The switches `s61` /
`s62` (vde, without STP) keep for ~100 s the entry of `m62` / `m61` towards `{first_root}`, which no longer switches:
`ping` fails until an ARP broadcast from the machine sending it (the evaluation empties the ARP table of `m62`
and of `m61` before its pings, a student runs `ip neigh flush all`). Without STP, the loop would make
every broadcast frame of the site circulate forever (a storm, capped here at {cap}) and the MAC tables would see
each address on both ports. Optional storm of (a): stopping STP leaves the blocked port in
that state, it is `ip link set eth1 down` / `up` on that port that closes the loop; the storm stays in the
site of part 6 (the other parts are not affected), the evaluation during the storm loses points
there, and everything is back to normal about ten seconds after `stp_state 1`.

- Answers: {first_root}; same priority, lowest MAC address; {default_priority} (0x8000); {hello};
  {max_age}; {forward_delay}; eth1 of {first_root} (the port actually blocked is accepted); storm.
- On `b6a` and `b6b`, the evaluation reads `stp_state`, the ports, `root_id` / `bridge_id` and the state of
  the ports (`{final_root}` root with a priority below {default_priority} and two `forwarding` ports,
  `{first_root}` with a single `blocking` port and `{final_root}` as its root), then `ping`s from `m62` to
  `m61` and `ext1` and from `m61` to `m62` (preceded by `ip neigh flush all`).
""",
    "{bridge} avec les ports eth0 et eth1 et STP actif sur b6a et sur b6b": "{bridge} with the ports eth0 and eth1 and STP enabled on b6a and on b6b",
    "m62 joint m61 et, par sa route par défaut, ext1 à travers la boucle ; m61 joint m62": "m62 reaches m61 and, through its default route, ext1 across the loop; m61 reaches m62",
    "pont élu racine à priorité égale ({first_root}) et pourquoi (plus petite adresse MAC)": "bridge elected root with equal priorities ({first_root}) and why (lowest MAC address)",
    "BPDU : priorité de la racine, hello time, max age, forward delay": "BPDUs: priority of the root, hello time, max age, forward delay",
    "{final_root} est la racine (priorité abaissée, root_id = bridge_id) avec ses deux ports en forwarding": "{final_root} is the root (lowered priority, root_id = bridge_id) with both its ports forwarding",
    "{first_root} bloque un seul de ses ports et reconnaît {final_root} comme racine": "{first_root} blocks a single one of its ports and recognises {final_root} as the root",
    "le port bloqué une fois la nouvelle racine en place (comparé à l'état réel de {first_root})": "the blocked port once the new root is in place (compared with the actual state of {first_root})",
    "sans STP : tempête de diffusion": "without STP: broadcast storm",
}}
