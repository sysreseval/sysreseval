"""TP DHCP (ISC DHCP : dhclient, dhcpd, dhcrelay).

Trois réseaux reliés par le routeur r1.  lan0 : serveur srv0 pré-configuré (DHCP + DNS) et
client m0 ; lan1 : serveurs srv1 et srv2 à configurer, clients m1 et m2 (adresse fixe) ;
lan2 : clients m3 et m4 (adresse fixe), servis à travers un relais sur r1.
lan3 : serveur srv3, derrière le routeur r2 de lan1 ; r1 ne connaît pas ce réseau, les clients de
lan1 en reçoivent la route de leur serveur DHCP (option 121).
La machine cachée ``sonde`` envoie les requêtes DHCP de test de l'évaluation.
L'état ``final`` applique la solution de référence.
Sauvegarde / restauration : ``save`` note les démons DHCP en marche sur les machines des
étudiants, ``restore`` reconfigure le réseau puis les relance (serveurs et relais, puis clients).
Chaque question se termine par sa solution dans un bloc ``instructor()`` (mode enseignant).
"""

import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dhcp import (
    CLASSLESS_ROUTES_DECLARATION,
    CLASSLESS_ROUTES_OPTION,
    DhcpRelayParameters,
    set_dhcp_relay,
    render_dhcp_relay,
    check_running_dhcp_relay,
    get_dhcpd_interfaces,
    get_dhcp_failover_state,
    get_dhclient_leases,
    install_dhcp_probe,
    dhcp_probe,
    dhcp_probe_query,
    parse_classless_routes,
    render_classless_routes,
)
from ips import (
    random_ipv4networks,
    random_ipv4s,
    random_ipv4s_with_range,
    random_mac_address,
)
from net_config import (
    NetConfigEntry,
    set_net_config_entry,
    set_ip_forward,
    get_persistent_net_config_entry,
)
from ping import eval_ping
from state_helpers import (
    WAIT_FOR_SYSTEMD_CMD,
    forget_saved_daemons,
    read_saved_daemons,
    restart_saved_daemons,
    save_daemons,
)

default_language = "fr"
tr = make_tr(default_language)

title = tr("DHCP (Dynamic Host Configuration Protocol)",
           en="DHCP (Dynamic Host Configuration Protocol)",
           de="DHCP: dynamische Host-Konfiguration")
lab_version = "1.1"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal srv0's configuration and the grader's probe.
export_kathara_project = False
# Every evaluation sends test DHCP queries that show up in the students' server logs.
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False
# Data holds nothing the students do not see (addresses and lease times are in the questions):
# the save files stay in clear.
allow_save_restore = True

DOMAIN = "tp-dhcp.lan"
CLIENTS = ["m0", "m1", "m2", "m3", "m4"]
SERVERS = ["srv1", "srv2"]
SYSTEMD_MACHINES = [
    "srv1",
    "srv2",
    "r1",
]  # real systemd (init13 image): systemctl, journalctl
STUDENT_MACHINES = SYSTEMD_MACHINES + CLIENTS
# Daemons recorded by the save state on the students' machines and relaunched by restore.
SAVED_DAEMONS = ("dhcpd", "dhcrelay", "dhclient")
# Services the init system of srv1 / srv2 / r1 starts at boot (sysv scripts of the init13
# image), with their daemon.
BOOT_SERVICES = {
    "srv1": ("isc-dhcp-server", "dhcpd"),
    "srv2": ("isc-dhcp-server", "dhcpd"),
    "r1": ("isc-dhcp-relay", "dhcrelay"),
}
# Locally administered prefix of every MAC address chosen by the lab ("SR" in ASCII).
MAC_PREFIX = "02:53:52"
# TEST-NET-1 address, foreign to every lab network: an authoritative server answers
# DHCPNAK to an INIT-REBOOT request for it.
FOREIGN_ADDRESS = "192.0.2.77"
# Lease asked by the second DISCOVER of the probe: above any max-lease-time of the lab.
LONG_LEASE = 4000000
FAILOVER_NAME = "lan2"
INIT_MACHINE = {
    "image": sre_docker_image("init13"),
    "privileged": True,
    "entrypoint": "/sbin/init",
}
DHCP_INTERFACES = "auto eth0\niface eth0 inet dhcp\n"
DHCPD_DEFAULTS = 'INTERFACESv4="eth0"\nINTERFACESv6=""\n'  # /etc/default/isc-dhcp-server of srv1 / srv2


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    lease0: int = 0  # part 1: default-lease-time of srv0 (short: renewals are visible)
    default_lease: int = 0  # part 2: default-lease-time of srv1 / srv2
    max_lease: int = 0  # part 2: max-lease-time of srv1 / srv2
    mclt: int = 0  # part 7: failover MCLT (shorter than default_lease)

    @classmethod
    def generate(cls):
        data = cls()
        data.lease0 = random.choice([120, 150, 180, 240])
        # Away from the ISC defaults (43200 / 86400) so that an unconfigured value is detected.
        data.default_lease = random.choice([600, 900, 1200, 1800])
        data.max_lease = random.choice([3600, 5400, 7200])
        data.mclt = random.choice([60, 90, 120])

        (
            data.nets.lan0,
            data.nets.lan1,
            data.nets.lan2,
            data.nets.lan3,
        ) = random_ipv4networks(
            masks=[24, 24, 24, 24],
            from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")],
        )

        def edges(net: IPv4Network):
            return [
                IPv4Interface(f"{net.network_address}/{net.prefixlen}"),
                IPv4Interface(f"{net.broadcast_address}/{net.prefixlen}"),
            ]

        # Every range holds at least 30 addresses: each evaluation keeps a few of them
        # "offered" to the probe for two minutes on each server.
        (data.ips.pool0_min, data.ips.pool0_max, data.ips.srv0, data.ips.r1_lan0) = (
            random_ipv4s_with_range(
                data.nets.lan0,
                gap=random.randint(30, 60),
                n=2,
                exclude_ips=edges(data.nets.lan0),
            )
        )
        # lan1: range A is served by srv1, range B by srv2 (split scope).  r2 is its second
        # router, towards lan3.
        (
            data.ips.a_min,
            data.ips.a_max,
            data.ips.b_min,
            data.ips.b_max,
            data.ips.r1_lan1,
            data.ips.srv1,
            data.ips.srv2,
            data.ips.m2,
            data.ips.r2_lan1,
        ) = random_ipv4s_with_range(
            data.nets.lan1,
            gap=[random.randint(30, 50), random.randint(30, 50)],
            n=5,
            exclude_ips=edges(data.nets.lan1),
        )
        # lan2: range C, served by srv1 through the relay (then shared with srv2 by failover).
        (data.ips.c_min, data.ips.c_max, data.ips.r1_lan2, data.ips.m4) = (
            random_ipv4s_with_range(
                data.nets.lan2,
                gap=random.randint(30, 60),
                n=2,
                exclude_ips=edges(data.nets.lan2),
            )
        )

        # lan3: only reachable through r2 (part 4: route given to the lan1 clients by option 121).
        data.ips.r2_lan3, data.ips.srv3 = random_ipv4s(data.nets.lan3, 2)

        # m2 / m4: reserved clients; sonde_*: interfaces of the hidden probe; probe / nak:
        # client addresses announced by the probe (dynamic allocation, INIT-REBOOT request).
        (
            data.macs.m2,
            data.macs.m4,
            data.macs.sonde_lan1,
            data.macs.sonde_lan2,
            data.macs.probe,
            data.macs.nak,
        ) = random_mac_address(prefix=MAC_PREFIX, n=6)
        return data


def _mac(eui) -> str:
    """MAC address in the aa:bb:cc:dd:ee:ff form used by ip, tcpdump and dhcpd.conf."""
    return str(eui).replace("-", ":").lower()


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "srv0": {"allow_connection": False, "color": "lightgrey"},
        "srv1": {**INIT_MACHINE, "color": "lightgreen"},
        "srv2": {**INIT_MACHINE, "color": "lightgreen"},
        "r1": {**INIT_MACHINE, "color": "lightblue"},
        # Pre-configured, like srv0: the second router of lan1 and the server behind it.
        "r2": {"allow_connection": False, "color": "lightgrey"},
        "srv3": {"allow_connection": False, "color": "lightgrey"},
        "m0": {},
        "m1": {},
        "m2": {},
        "m3": {},
        "m4": {},
        # Hidden helper used only by the auto-grader: it sends the test DHCP queries, so that
        # the checks do not depend on machines the students reconfigure.
        "sonde": {"hidden": True},
    }
    _network_specs = {
        "lan0": {"color": "lightgrey"},
        "lan1": {"color": "lightyellow"},
        "lan2": {"color": "lightyellow"},
        "lan3": {"mode": "cable", "color": "lightgrey"},
    }

    @property
    def _topology(self):
        macs = self.data.macs
        return {
            "lan0": {"r1": 0, "srv0": 0, "m0": 0},
            "lan1": {
                "r1": 1,
                "r2": 0,
                "srv1": 0,
                "srv2": 0,
                "m1": 0,
                "m2": (0, macs.m2),
                "sonde": (0, macs.sonde_lan1),
            },
            "lan2": {
                "r1": 2,
                "m3": 0,
                "m4": (0, macs.m4),
                "sonde": (1, macs.sonde_lan2),
            },
            "lan3": {"r2": 1, "srv3": 0},
        }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")

        # Clients and the probe have no static address (None: interface left unconfigured).
        self.net_config: Dict[str, NetConfigEntry] = {
            "r1": [([d.ips.r1_lan0], []), ([d.ips.r1_lan1], []), ([d.ips.r1_lan2], [])],
            # r1 has no route to lan3 and r2 none to lan0 / lan2: lan3 is for the lan1 machines only
            "r2": [([d.ips.r2_lan1], []), ([d.ips.r2_lan3], [])],
            "srv3": [([d.ips.srv3], [(default, d.ips.r2_lan3.ip)])],
            "srv0": [([d.ips.srv0], [(default, d.ips.r1_lan0.ip)])],
            "srv1": [([d.ips.srv1], [(default, d.ips.r1_lan1.ip)])],
            "srv2": [([d.ips.srv2], [(default, d.ips.r1_lan1.ip)])],
            **{m: [None] for m in CLIENTS},
            "sonde": [None, None],
        }

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Introduction"), tag="why")
            + tr("""

Pour communiquer en IPv4, une machine a besoin de multiples informations : son **adresse IP**,
le **masque** de son réseau, l'adresse du **routeur par défaut** (et éventuellement
les autres routes statiques nécessaires). et celle d'un **serveur DNS**.
Les saisir à la main est fastidieux et de fait impossible dans le cas de portables qui se connectent
à différents réseaux ou dès que le parc de machines considéré atteint une certaine taille.

**DHCP** automatise cette configuration : un serveur DHCP fournit ces informations sur demande aux clients
DHCP et s'assure qu'une adresse IP n'est allouée qu'à une machine à la fois.

Le serveur peut également fournir d'autres informations au client comme par exemple son nom (*hostname*), les adresses des serveurs de synchronisation du temps (NTP).

Un serveur peut attribuer une adresse de deux façons :

- **adresse dynamique** : l'adresse est prise dans une plage et **allouée pour une durée limitée** (durée du *bail*). Rendue ou expirée, 
elle pourra être attribuée à une autre machine.
- **adresse fixe** (*réservation*) : l'administrateur a associé une adresse à une machine
  précise, identifiée par l'adresse MAC de son interface réseau.

DHCP a été créé en 1993. Il prolonge **BOOTP** (1985), conçu pour démarrer des stations sans disque,
dont il garde le format de message et les ports UDP : c'est pourquoi les outils de capture
parlent de `BOOTP/DHCP`. 

Textes de référence actuels (en anglais) : [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (le protocole, 1997),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (les options, 1997),
[RFC 3046](https://www.rfc-editor.org/rfc/rfc3046) (l'option ajoutée par les relais, 2001).
""")
            + info_subtitle(tr("Obtention d'un bail"), tag="dora")
            + tr("""

Une machine qui démarre sans configuration ne connaît ni son adresse, ni son réseau, ni même
l'adresse d'un serveur : elle ne peut qu'envoyer une demande à l'adresse de broadcast de son réseau local.
L'échange nécessaire à l'attribution d'une adresse IP comporte quatre messages :

```
   client                                            serveur
     |                                                  |
     |--- DHCPDISCOVER (diffusion) -------------------->|   y a-t-il un serveur sur le réseau ?
     |<--- DHCPOFFER -----------------------------------|   proposition d'une adresse et d'une durée de bail par le serveur
     |--- DHCPREQUEST (diffusion) --------------------->|   acceptation d'une offre (pour une certaine durée) par le client
     |<--- DHCPACK -------------------------------------|   le serveur accuse réception de la demande du client, qui peut utiliser l'IP allouée
     |                                                  |
```

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPDISCOVER` | client | recherche des serveurs DHCP sur le réseau |
| `DHCPOFFER` | serveur | propose une adresse, une durée de bail et des paramètres |
| `DHCPREQUEST` | client | accepte **une** offre en nommant le serveur retenu et la durée de bail (ou prolonge un bail) |
| `DHCPACK` | serveur | confirme : le bail est accordé, le client configure son interface |

Sans réponse, le client répète son `DHCPDISCOVER` à intervalles de plus en plus longs. Si
plusieurs serveurs répondent, il reçoit plusieurs offres et en retient une, en général la
première. Une adresse proposée reste mise de côté par le serveur pendant deux minutes environ : si
le client ne la confirme pas, elle redevient disponible.

### @@sec@@ Transport et adresses


DHCP est transporté par **UDP** : le serveur (comme le relais) écoute sur le port **67**, le
client sur le port **68**. Tant que le client n'a pas d'adresse :

- il émet avec l'adresse source `0.0.0.0` (« pas encore d'adresse ») vers l'adresse de diffusion
  `255.255.255.255`, dans une trame Ethernet destinée à `ff:ff:ff:ff:ff:ff` : toutes les machines
  du réseau local la reçoivent, aucun routeur ne la fait suivre ;
- le serveur lui répond directement (trame envoyée à l'adresse MAC du client, paquet destiné à
  l'adresse qu'il lui propose), ou en diffusion si le client l'a demandé par le drapeau
  *broadcast* du message ;
- le `DHCPREQUEST` est encore **diffusé**, alors que le client sait à quel serveur il s'adresse :
  c'est ainsi que les **autres** serveurs apprennent que leur offre n'est pas retenue.

### @@sec@@ Les autres messages

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPNAK` | serveur | refuse un `DHCPREQUEST` (adresse étrangère au réseau, bail expiré et réattribué…) : le client recommence à zéro par un `DHCPDISCOVER` |
| `DHCPDECLINE` | client | signale que l'adresse reçue est déjà utilisée par une autre machine : le serveur la met à l'écart |
| `DHCPRELEASE` | client | rend son adresse avant la fin du bail (arrêt propre de l'interface) |
| `DHCPINFORM` | client | demande seulement des paramètres (DNS, domaine…) pour une adresse qu'il a déjà, configurée à la main |
""")
            + info_subtitle(tr("Le format des messages et les options"), tag="format")
            + tr("""

Tous les messages ont le même format, hérité de BOOTP : des champs fixes, puis une liste
d'**options**.

| champ | contenu | dans `tcpdump -v` |
|-------|---------|-------------------|
| `op` | sens du message : requête (du client) ou réponse (du serveur) | `Request` / `Reply` |
| `xid` | identifiant de transaction, choisi par le client et recopié par le serveur : il relie les réponses à la demande | `xid` |
| `secs` | secondes écoulées depuis que le client cherche une adresse | `secs` |
| `flags` | drapeau *broadcast* : « répondez-moi en diffusion » | `Flags` |
| `ciaddr` | adresse **actuelle** du client, quand il en a déjà une (renouvellement) | `Client-IP` |
| `yiaddr` | *your address* : l'adresse que le serveur attribue au client | `Your-IP` |
| `siaddr` | serveur à contacter pour un démarrage par le réseau | `Server-IP` |
| `giaddr` | adresse du relais qui a fait suivre la demande (nulle sans relais) | `Gateway-IP` |
| `chaddr` | adresse matérielle (MAC) du client | `Client-Ethernet-Address` |
| `hops` | nombre de relais traversés | `hops` |

`tcpdump` n'affiche que les champs non nuls : pas de `Gateway-IP` sans relais, pas de `Your-IP`
dans un message du client.

Tout le reste voyage dans les options, chacune identifiée par un **code**. Le type du message
est lui-même une option (53) ; le client liste les paramètres qu'il souhaite (option 55) et le
serveur lui renvoie ceux qu'il connaît.

| code | nom dans `dhcpd.conf` et dans les fichiers de baux | contenu | dans `tcpdump -v` |
|------|------|---------|-------------------|
| 1 | `subnet-mask` | masque du réseau | `Subnet-Mask` |
| 3 | `routers` | routeur(s) par défaut | `Default-Gateway` |
| 6 | `domain-name-servers` | serveur(s) DNS | `Domain-Name-Server` |
| 12 | `host-name` | nom de la machine | `Hostname` |
| 15 | `domain-name` | domaine DNS, qui complète les noms courts (`ping srv1`) | `Domain-Name` |
| 28 | `broadcast-address` | adresse de diffusion du réseau | `BR` |
| 33 | `static-routes` | routes vers des adresses, sans masque (section @@ref:routes@@) | `Static-Route` |
| 42 | `ntp-servers` | serveurs de temps | `NTP` |
| 50 | `dhcp-requested-address` | adresse que le client souhaite obtenir | `Requested-IP` |
| 51 | `dhcp-lease-time` | durée du bail, en secondes | `Lease-Time` |
| 53 | `dhcp-message-type` | type du message (`DHCPDISCOVER`, `DHCPOFFER`…) | `DHCP-Message` |
| 54 | `dhcp-server-identifier` | adresse du serveur qui fait l'offre, ou que le client retient | `Server-ID` |
| 55 | `dhcp-parameter-request-list` | liste des options demandées par le client | `Parameter-Request` |
| 58 | `dhcp-renewal-time` | instant T1 (section @@ref:lease@@) | `RN` |
| 59 | `dhcp-rebinding-time` | instant T2 (section @@ref:lease@@) | `RB` |
| 61 | `dhcp-client-identifier` | identifiant du client, quand il n'utilise pas son adresse MAC | `Client-ID` |
| 82 | (ajoutée par un relais) | informations sur le point de raccordement du client | `Agent-Information` |
| 121 | `rfc3442-classless-static-routes` (à déclarer) | routes vers des réseaux, en plus de la route par défaut (section @@ref:routes@@) | `Classless-Static-Route` |
""")
            + info_subtitle(tr("La vie d'un bail"), tag="lease")
            + tr("""

L'adresse n'est pas donnée mais **allouée temporairement** : le bail a une durée (option 51) au terme de
laquelle le client doit cesser d'utiliser l'adresse s'il n'a pas obtenu de prolongation.

```
  obtention            T1 = 50 %                 T2 = 87,5 %      expiration
  |------------------------|--------------------------|----------------|
  | bail en cours          | renouvellement :         | rattachement : |
  | (rien n'est émis)      | DHCPREQUEST en unicast   | DHCPREQUEST    |
  |                        | au serveur du bail       | diffusé        |
```

- **à T1**, la moitié du bail : le client demande la prolongation par un `DHCPREQUEST` envoyé
  **en unicast au serveur qui a accordé le bail** ; celui-ci répond par un `DHCPACK` et le bail
  repart pour une durée entière. Il n'y a ni `DHCPDISCOVER` ni `DHCPOFFER` ;
- **à T2**, 87,5 % du bail, si ce serveur n'a pas répondu : le client **diffuse** son
  `DHCPREQUEST`, pour que n'importe quel serveur du réseau puisse prolonger le bail ;
- **à l'expiration** : le client retire l'adresse de son interface et reprend tout depuis le
  `DHCPDISCOVER`.

En fonctionnement normal un bail est donc prolongé bien avant son terme et la machine garde la
même adresse indéfiniment : elle ne la perd que si aucun serveur ne lui répond pendant toute la
seconde moitié du bail.

### @@sec@@ Libération, redémarrage, changement de réseau

- **Libération** : un client qui s'arrête proprement envoie un `DHCPRELEASE` et le serveur peut
  réattribuer l'adresse aussitôt. Un client éteint brutalement n'envoie rien : son adresse reste
  immobilisée jusqu'à l'expiration du bail.
- **Redémarrage** : un client qui a gardé la trace d'un bail encore valide ne repart pas du
  `DHCPDISCOVER`, il diffuse directement un `DHCPREQUEST` pour son ancienne adresse. Si elle
  convient toujours, le serveur répond `DHCPACK`.
- **Changement de réseau** : si l'adresse redemandée n'appartient pas au réseau où le client se
  trouve maintenant (cas d'un téléphone ou d'un ordinateur portable déplacé), un serveur répond `DHCPNAK` ; le client abandonne cette adresse et recommence par un
  `DHCPDISCOVER`. Sans ce refus, il attend inutilement avant de s'y résoudre.

### @@sec@@ Éviter les doublons

Pour éviter qu'une adresse de la plage d'allocation du serveur ne soit utilisée par une machine configurée à la main et ensuite attribuée par le serveur
à une deuxième machine, deux garde-fous existent :

- avant de proposer une adresse dynamique, `dhcpd` lui envoie un `ping` et attend une seconde
  (c'est pourquoi une première offre arrive avec une seconde de retard). Si une machine répond,
  l'adresse est mise à l'écart (*abandonnée*) et le client, qui répète sa demande, s'en voit
  proposer une autre ;
- le client peut vérifier de son côté, par une requête ARP, que personne n'utilise l'adresse
  reçue et la refuser par un `DHCPDECLINE`.

### @@sec@@ Durée de bail

On configure la durée du bail proposée par les serveurs DHCP en fonction de l'usage :

- si le bail est court (quelques minutes), les adresses des machines parties sont vite récupérées.
  C'est le cas par exemple des réseaux des lieux publics, où il peut venir plus de machines en une
  journée qu'il n'y a d'adresses disponibles ;
- si le bail est long (plusieurs heures à plusieurs jours), il y a moins de trafic réseau et
  surtout les postes restent fonctionnels malgré une longue panne du serveur.
""")
            + info_subtitle(tr("Le client : dhclient et ifupdown"), tag="client")
            + tr("""

```
dhclient -v eth0       # demande un bail, configure l'interface, puis reste en arrière-plan
dhclient -r -v eth0    # libère le bail et arrête le client
```

Avec `-v`, `dhclient` affiche le dialogue avec le serveur :

```
DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3
DHCPOFFER of 192.0.2.101 from 192.0.2.2
DHCPREQUEST for 192.0.2.101 on eth0 to 255.255.255.255 port 67
DHCPACK of 192.0.2.101 from 192.0.2.2
bound to 192.0.2.101 -- renewal in 1527 seconds.
```

Une fois le bail obtenu, `dhclient` configure l'adresse de l'interface, la route par défaut et
`/etc/resolv.conf` (par le script `/sbin/dhclient-script`), puis reste en arrière-plan pour
renouveler le bail. Dans `ip a`, l'adresse est marquée `dynamic` et sa durée de validité
restante est affichée (`valid_lft`).

| fichier | rôle |
|---------|------|
| `/etc/dhcp/dhclient.conf` | réglages du client |
| `/var/lib/dhcp/dhclient.leases` | baux obtenus par un `dhclient` lancé à la main |
| `/var/lib/dhcp/dhclient.eth0.leases` | baux obtenus par `ifup eth0` |

### @@sec@@ Le fichier de baux du client

`dhclient` y inscrit chaque bail obtenu ou prolongé ; le dernier bloc est le bail en cours.

```
lease {
  interface "eth0";
  fixed-address 192.0.2.101;                  # l'adresse obtenue
  option subnet-mask 255.255.255.0;
  option routers 192.0.2.1;
  option dhcp-lease-time 3600;                # durée du bail
  option dhcp-message-type 5;                 # 5 = DHCPACK
  option domain-name-servers 192.0.2.53;
  option dhcp-server-identifier 192.0.2.2;    # le serveur qui a accordé le bail
  option domain-name "example.org";
  renew 3 2026/10/07 08:28:11;                # T1
  rebind 3 2026/10/07 08:52:30;               # T2
  expire 3 2026/10/07 09:00:00;               # fin du bail
}
```

Les dates sont en temps universel (UTC), précédées du numéro du jour de la semaine.

### @@sec@@ Les réglages du client

| instruction de `dhclient.conf` | effet |
|--------------------------------|-------|
| `request subnet-mask, routers, …;` | options demandées au serveur (option 55) |
| `send dhcp-lease-time 86400;` | valeur envoyée au serveur, ici la durée de bail souhaitée |
| `supersede domain-name "example.org";` | valeur imposée, quelle que soit la réponse du serveur |
| `prepend domain-name-servers 192.0.2.53;` | valeur placée avant celles du serveur |
| `timeout 60;` | secondes de recherche avant d'abandonner (60 par défaut) |

### @@sec@@ Configuration persistante : ifupdown

Pour une configuration **persistante** (appliquée à chaque démarrage), on déclare
l'interface dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

puis on l'active avec `ifup eth0` (et on la désactive avec `ifdown eth0`, qui libère le
bail). `ifup` lance son propre `dhclient`, avec son propre fichier de baux
(`/var/lib/dhcp/dhclient.eth0.leases`) : libérez d'abord un bail obtenu à la main
(`dhclient -r eth0`) et n'utilisez ensuite plus que `ifup` / `ifdown`.
""")
            + info_subtitle(tr("Le serveur : dhcpd"), tag="server")
            + tr("""

| fichier | rôle |
|---------|------|
| `/etc/default/isc-dhcp-server` | interfaces d'écoute : `INTERFACESv4="eth0"` |
| `/etc/dhcp/dhcpd.conf` | configuration |
| `/var/lib/dhcp/dhcpd.leases` | baux accordés (écrit par `dhcpd`, à ne pas modifier) |

### @@sec@@ Structure de dhcpd.conf

Le fichier contient des **paramètres** et des **déclarations**. Chaque instruction se termine
par `;`, un bloc est délimité par des accolades, un commentaire commence par `#`.

- un **paramètre** règle le comportement du serveur (`default-lease-time 3600;`) ; précédé du mot
  `option`, il désigne une option DHCP envoyée aux clients (`option routers 192.0.2.1;`) ;
- une **déclaration** décrit le réseau et délimite la **portée** des paramètres qu'elle contient :

| déclaration | décrit |
|-------------|--------|
| `subnet … netmask … { }` | un réseau IP |
| `range début fin;` | dans un `subnet` ou un `pool` : la plage des adresses attribuées dynamiquement |
| `pool { }` | dans un `subnet` : une plage soumise à des règles particulières (clients admis, failover) |
| `host nom { }` | une machine particulière : adresse fixe, options qui lui sont propres |
| `group { }` | des déclarations qui partagent les mêmes paramètres |
| `shared-network nom { }` | plusieurs réseaux IP portés par le même réseau physique |
| `class "nom" { }` | une catégorie de clients, reconnus à ce qu'ils envoient |

Un paramètre écrit hors de tout bloc est **global**. Pour un client donné, c'est la valeur de
la portée **la plus précise** qui l'emporte : `host`, puis `class`, `pool`, `subnet`,
`shared-network`, et enfin les paramètres globaux. On écrit donc une seule fois, globalement, ce
qui vaut partout (serveur DNS, domaine, durées de bail) et dans chaque `subnet` ce qui lui est
propre (le routeur).

### @@sec@@ Exemple

```
authoritative;                         # ce serveur fait autorité sur ses réseaux
default-lease-time 3600;               # durée de bail en secondes accordée si le client ne demande rien
max-lease-time 7200;                   # bail maximal accordé si le client demande plus que default-lease-time
option domain-name "example.org";      # options globales : valables pour tous les réseaux
option domain-name-servers 192.0.2.53;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;     # plage des adresses attribuées dynamiquement
    option routers 192.0.2.1;          # option propre à ce réseau
}

host imprimante {                      # adresse fixe (réservation) pour une machine
    hardware ethernet 00:11:22:33:44:55;
    fixed-address 192.0.2.10;          # en dehors de toute plage dynamique
}
```

`dhcpd` exige une déclaration `subnet` pour le réseau de chaque interface sur laquelle il
écoute, et il en faut une pour chaque réseau qu'il sert. Un serveur `authoritative` répond
`DHCPNAK` à un client qui redemande une adresse étrangère au réseau (machine venant d'un autre
réseau) : sans cela le client attend inutilement.

### @@sec@@ Les durées de bail

| paramètre | rôle | sans réglage |
|-----------|------|--------------|
| `default-lease-time` | durée accordée à un client qui ne demande rien | 43200 s (12 h) |
| `max-lease-time` | plafond appliqué à un client qui demande une durée | 86400 s (24 h) |
| `min-lease-time` | plancher : aucun bail plus court n'est accordé | 300 s |

### @@sec@@ Les adresses fixes

Une réservation (bloc `host`) identifie le client par son **adresse MAC** (`ip link show eth0`
sur le client) et lui donne toujours la même adresse :

- l'adresse fixe se choisit **en dehors** des plages dynamiques, mais dans le réseau défini par le serveur :
la réservation ne s'applique que si le client se présente sur le `subnet` qui
  contient cette adresse ;
- Il est possible d'ajouter des options spécifiquement pour ce client dans le bloc `host`, en plus de celles du 
`subnet` et des options globales ;
- le nom donné au bloc `host` n'est pas utilisé : c'est l'adresse MAC qui désigne la machine.

### @@sec@@ Choisir les clients servis

Par défaut `dhcpd` sert toute machine qui se présente. L'option `deny unknown-clients;` réserve les adresses dynamiques 
aux machines déclarées par un bloc `host`.

### @@sec@@ Le registre des baux : dhcpd.leases

`dhcpd` note dans `/var/lib/dhcp/dhcpd.leases` les baux des adresses de ses plages dynamiques,
pour les retrouver après un redémarrage. C'est un journal : chaque changement **ajoute** un bloc,
et pour une adresse donnée c'est le **dernier** bloc qui compte.

```
lease 192.0.2.101 {
  starts 3 2026/10/07 08:00:00;          # début du bail (UTC)
  ends 3 2026/10/07 09:00:00;            # fin du bail
  cltt 3 2026/10/07 08:00:00;            # dernier échange avec le client
  binding state active;                  # état du bail
  next binding state free;               # état qu'il prendra à son terme
  hardware ethernet 00:11:22:33:44:55;   # le client
  client-hostname "portable";
}
```

| état (`binding state`) | signification |
|------------------------|---------------|
| `active` | bail en cours |
| `free` | adresse disponible : bail terminé ou rendu |
| `abandoned` | adresse écartée : elle a répondu au `ping` du serveur, ou un client l'a refusée |
| `backup` | failover : adresse disponible confiée au serveur secondaire |
| `expired`, `released` | failover : états de passage d'un bail terminé ou rendu, avant `free` |

Une offre n'est pas un bail : rien n'est écrit tant que le client n'a pas confirmé par un
`DHCPREQUEST`. La commande `dhcp-lease-list` donne un résumé lisible des baux en cours.

### @@sec@@ Lancer et contrôler le serveur

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf      # vérifie la syntaxe sans lancer le serveur
systemctl restart isc-dhcp-server      # à refaire après CHAQUE modification
systemctl status isc-dhcp-server
journalctl -u isc-dhcp-server -f       # journal en continu : une ligne par message DHCP
ps -C dhcpd -o pid,args                # le processus et ses arguments
dhcp-lease-list                        # résumé des baux en cours
```

Le journal montre chaque message reçu ou émis :

```
DHCPDISCOVER from 00:11:22:33:44:55 via eth0
DHCPOFFER on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
DHCPREQUEST for 192.0.2.101 (192.0.2.2) from 00:11:22:33:44:55 (portable) via eth0
DHCPACK on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
```

`via eth0` désigne l'interface par laquelle la demande est arrivée ; dans le `DHCPREQUEST`,
l'adresse entre parenthèses est celle du serveur que le client a retenu.

Si `INTERFACESv4` est vide, le service est déclaré en échec alors qu'un `dhcpd` continue de
tourner sur toutes les interfaces : corrigez le fichier, tuez ce processus (`pkill dhcpd`)
puis relancez le service.
""")
            + info_subtitle(tr("Distribuer d'autres routes statiques"), tag="routes")
            + tr("""

L'option `routers` ne donne au client qu'une **route par défaut**. C'est insuffisant lorsque le
réseau comporte plusieurs routeurs et que le routeur par défaut ne connaît pas tous les réseaux. Dans ce cas le serveur
 DHCP peut distribuer d'autres routes.

| option | code | contenu |
|--------|------|---------|
| `static-routes` | 33 | des routes sans masque, vers des adresses : conçue avant les réseaux sans classe, à éviter |
| routes sans classe (*classless static routes*) | 121 | des routes vers des réseaux de préfixe quelconque ([RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), 2002) : c'est elle qu'on utilise |

### @@sec@@ Le codage de l'option 121

L'option est une suite d'octets. Chaque route s'y écrit : la **longueur du préfixe**, puis les
seuls **octets significatifs** de l'adresse du réseau (ceux que couvre le préfixe), puis les
**quatre octets du routeur**.

| route | codage |
|-------|--------|
| `198.51.100.0/24` par `192.0.2.254` | `24, 198,51,100, 192,0,2,254` |
| `172.16.0.0/12` par `192.0.2.254` | `12, 172,16, 192,0,2,254` |
| `10.0.0.0/8` par `192.0.2.254` | `8, 10, 192,0,2,254` |
| route par défaut par `192.0.2.1` | `0, 192,0,2,1` |

### @@sec@@ Configuration du serveur

`dhcpd` ne connaît pas cette option par son nom : il faut la **déclarer**, une fois et hors de
tout bloc, avant de lui donner une valeur dans le `subnet` concerné.

```
option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;
    option routers 192.0.2.1;
    option rfc3442-classless-static-routes 24, 198,51,100, 192,0,2,254, 0, 192,0,2,1;
}
```

Trois règles :

- **un client qui reçoit l'option 121 ignore l'option `routers`** : la route par défaut doit donc
  figurer **aussi** dans l'option 121. On garde `option routers` pour les clients qui ne
  connaissent pas l'option 121 ;
- les routeurs cités doivent être sur le réseau du client : l'option se place dans le `subnet` de
  ce réseau, pas parmi les options globales ;
- `dhcpd` n'envoie l'option qu'aux clients qui la demandent (option 55), ce que fait `dhclient`.

Le nom donné à l'option est libre, puisque seul le code 121 voyage. Celui de l'exemple est le nom
qu'emploie `dhclient`.

### @@sec@@ Utilisation par le client

`dhclient` installe les routes reçues **à l'obtention d'un bail**, pas lors d'un simple
renouvellement : après une modification sur le serveur, il faut dedemander un bail (`ifdown eth0` puis
`ifup eth0`).

```
ip route                                             # les routes installées
grep classless /var/lib/dhcp/dhclient.eth0.leases    # l'option reçue
```

Dans le fichier de baux, l'option apparaît telle que le serveur l'a envoyée :

```
  option rfc3442-classless-static-routes 24,198,51,100,192,0,2,254,0,192,0,2,1;
```
""")
            + info_subtitle(tr("Plusieurs serveurs sur un même réseau"), tag="servers")
            + tr("""

Pour pallier au risque de défaillance d'un serveur DHCP unique sur un réseau, rien
n'interdit d'avoir plusieurs serveurs DHCP sur un réseau : tous reçoivent le `DHCPDISCOVER`,
tous répondent par un `DHCPOFFER`, et le client choisit (en général la première offre). 

On peut les configurer de deux façons :

- avec des **plages disjointes** (*split scope*) : les deux serveurs sont indépendants et ne se
  connaissent pas. Ils ne partagent pas leurs baux : leurs plages dynamiques ne doivent
  donc avoir **aucune adresse commune**, tandis que les options et les réservations doivent
  être **identiques** sur les deux ;
- **failover** : les deux serveurs partagent **la même plage** et se synchronisent par une
  connexion TCP.

### @@sec@@ Plages disjointes

C'est la solution la plus simple, et elle fonctionne avec n'importe quels serveurs. Ses limites :
chaque serveur ne dispose que de sa part des adresses (si l'un tombe, l'autre doit pouvoir
servir seul toutes les machines), toute modification est à reporter à la main sur les deux, et
une machine peut changer d'adresse en changeant de serveur.

### @@sec@@ Failover

La plage est placée dans un `pool` rattaché à une relation `failover peer` déclarée sur les
deux serveurs (l'un `primary`, l'autre `secondary`) :

```
failover peer "lan2" {
    primary;                           # "secondary;" sur l'autre serveur
    address 192.0.2.2;                 # adresse de ce serveur
    port 647;
    peer address 192.0.2.3;            # adresse de l'autre serveur
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt 120;                          # sur le serveur primaire uniquement
    split 128;                         # sur le serveur primaire uniquement
}

subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool {
        failover peer "lan2";
        deny dynamic bootp clients;
        range 198.51.100.100 198.51.100.150;
    }
}
```

| paramètre | rôle |
|-----------|------|
| `address`, `port`, `peer address`, `peer port` | les deux extrémités de la connexion TCP entre les serveurs |
| `max-response-delay` | secondes de silence du partenaire avant de considérer la liaison comme coupée |
| `max-unacked-updates` | nombre de mises à jour qui peuvent rester sans accusé de réception du partenaire |
| `split 128` | répartition des clients entre les serveurs : 128 sur 256, soit moitié-moitié |
| `load balance max seconds` | au-delà de cette attente du client (champ `secs`), les deux serveurs lui répondent |
| `mclt` | *Maximum Client Lead Time* : avance maximale d'un bail sur ce que le partenaire en sait |

En fonctionnement normal (`Both servers normal` dans le journal) les serveurs se
répartissent les clients (`split 128` : moitié-moitié) et un seul répond à un client donné ;
si l'un tombe, l'autre sert tout le monde. Tant qu'un bail n'a pas été confirmé par les deux
serveurs, sa durée est limitée au **MCLT** (*Maximum Client Lead Time*) : le premier bail d'un
client est donc court, et c'est en le renouvelant qu'il obtient la durée normale.

Les adresses libres du `pool` sont réparties entre les deux serveurs (`free` pour le primaire,
`backup` pour le secondaire dans `dhcpd.leases`), si bien que chacun peut encore en attribuer
quand il est seul. L'état de la relation est noté dans le journal et dans `dhcpd.leases` :

| état | situation |
|------|-----------|
| `recover`, `recover-done` | démarrage : les serveurs échangent ce qu'ils savent des baux |
| `normal` | les deux serveurs se voient et se synchronisent |
| `communications-interrupted` | le partenaire ne répond plus : chacun continue avec ses propres adresses libres, les baux étant limités au MCLT |
| `partner-down` | le partenaire est déclaré hors service par l'administrateur : le serveur restant reprend toute la plage |

Les deux serveurs doivent déclarer le même `pool`, et leurs horloges doivent être à la même
heure.
""")
            + info_subtitle(tr("Le relais DHCP"), tag="relay")
            + tr("""

Une diffusion n'est jamais routé : un client ne peut pas atteindre un serveur situé
sur un autre réseau. Un **agent relais**, placé sur le routeur, écoute les diffusions des
clients et les retransmet **en unicast** au(x) serveur(s) après avoir inscrit dans le champ
**`giaddr`** du message sa propre adresse sur le réseau du client.

```
   client                relais (routeur)                            serveur
     |                          |                                        |
     |--- DHCPDISCOVER -------->|                                        |
     |    (diffusion)           |--- DHCPDISCOVER ---------------------->|
     |                          |    unicast, giaddr = adresse du relais |
     |                          |<--- DHCPOFFER -------------------------|
     |<--- DHCPOFFER -----------|    envoyé à l'adresse giaddr           |
     |                          |                                        |
     |   puis, par le même chemin : DHCPREQUEST et DHCPACK               |
```

Le serveur :

- choisit le `subnet` (et donc la plage) d'après `giaddr` : il lui faut une déclaration
  `subnet` pour le réseau distant, avec une option `routers` **propre à ce réseau** ;
- répond au relais, à l'adresse `giaddr` (il doit donc avoir une route vers ce réseau) ;
  le relais remet la réponse au client.

Un seul serveur peut ainsi servir tous les réseaux d'un site, sans y avoir d'interface. Les
**renouvellements**, eux, ne passent pas par le relais : le client, qui a désormais une adresse,
écrit directement au serveur, ce qui suppose que le routage fonctionne entre les deux réseaux.
Un relais peut ajouter à la demande l'option 82, qui indique au serveur par où le client est
raccordé. 

Le serveur relais de l'ISC se configure dans `/etc/default/isc-dhcp-relay` :

```
SERVERS="192.0.2.2"          # adresse(s) du ou des serveurs, séparées par des espaces
INTERFACES="eth1 eth2"       # interfaces d'écoute
OPTIONS=""
```

`dhcrelay` doit écouter sur l'interface des **clients** et sur celle par laquelle arrivent
les **réponses des serveurs** (sinon les demandes partent mais les réponses sont ignorées).
On peut préciser le rôle de chaque interface avec `INTERFACES=""` et
`OPTIONS="-id eth2 -iu eth1"` (`-id` : côté clients, `-iu` : côté serveurs).

```
systemctl restart isc-dhcp-relay
ps -C dhcrelay -o pid,args             # seule vérification fiable que le relais tourne
dhcrelay -d -i eth1 -i eth2 192.0.2.2  # au premier plan, avec les messages (Ctrl-C pour arrêter)
```

`systemctl` annonce le service actif même quand `dhcrelay` a refusé de démarrer.
""")
            + info_subtitle(tr("Capturer les échanges de trames"), tag="diagnostic")
            + tr("""

### @@sec@@ Utiliser `tcpdump`

```
tcpdump -n -e -v -i eth0 port 67 or port 68
```

affiche pour chaque message les adresses MAC et IP, puis le contenu DHCP : `Your-IP`
(adresse proposée), `Gateway-IP` (`giaddr`), `Client-Ethernet-Address`, et les options
(`DHCP-Message` donne le type du message). Ouvrez un second terminal sur la machine pour
laisser la capture tourner pendant vos essais. Début d'un message (extrait simplifié) :

```
02:53:52:aa:bb:cc > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 342: (tos 0x10, ttl 128, …)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:53:52:aa:bb:cc, length 300, xid 0x6b3f2a1c
          Client-Ethernet-Address 02:53:52:aa:bb:cc
          Vendor-rfc1048 Extensions
            DHCP-Message (53), length 1: Discover
            Hostname (12), length 2: "m0"
            Parameter-Request (55), length 13:
              Subnet-Mask (1), BR (28), Time-Zone (2), Default-Gateway (3), …
```

### @@sec@@ Utiliser `tshark`

`tshark`, la version en ligne de commande de Wireshark, résume chaque
trame en une ligne, avec son type et son identifiant de transaction :

```
tshark -n -i eth0 -f "port 67 or port 68"
```

```
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x6b3f2a1c
    2   1.001234     10.0.0.1 → 10.0.0.23    DHCP 342 DHCP Offer    - Transaction ID 0x6b3f2a1c
```

`-f` prend un *filtre de capture*, dans la syntaxe de `tcpdump` ; `-Y` un *filtre d'affichage*,
qui utilise les noms de champs de Wireshark : `-Y dhcp` (tous les messages DHCP),
`-Y "dhcp.option.dhcp == 2"` (les offres seulement). `-V` affiche le décodage complet de chaque
message, `-O dhcp` seulement sa partie DHCP, chaque champ étant nommé en clair (extrait d'une offre) :

```
Dynamic Host Configuration Protocol (Offer)
    Message type: Boot Reply (2)
    Transaction ID: 0x6b3f2a1c
    Your (client) IP address: 10.0.0.23
    Relay agent IP address: 0.0.0.0
    Client MAC address: 02:53:52:aa:bb:cc
    Option: (53) DHCP Message Type (Offer)
    Option: (54) DHCP Server Identifier (10.0.0.1)
    Option: (51) IP Address Lease Time
        IP Address Lease Time: (600s) 10 minutes
```

Enfin `-T fields -e <champ>` n'affiche que les champs demandés, un message par ligne, séparés
par des tabulations :

```
tshark -n -i eth0 -f "port 67 or port 68" -T fields -e dhcp.option.dhcp -e dhcp.hw.mac_addr \\
       -e dhcp.ip.your -e dhcp.ip.relay -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

| ce que l'on cherche | où le lire dans `tcpdump` | champ Wireshark (`tshark -Y`, `-e`) |
|---------------------|---------------------------|-------------------------------------|
| adresses MAC source et destination | début de la première ligne (option `-e`) | `eth.src`, `eth.dst` |
| adresses IP et ports | `0.0.0.0.68 > 255.255.255.255.67` : le dernier nombre de chaque côté est le port UDP | `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport` |
| sens du message | `Request` (venant d'un client) ou `Reply` (venant d'un serveur) | `dhcp.type` : 1 (requête) ou 2 (réponse) |
| type du message | option `DHCP-Message` | `dhcp.option.dhcp` : 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK |
| adresse attribuée | `Your-IP` | `dhcp.ip.your` |
| passage par un relais | `Gateway-IP` | `dhcp.ip.relay` |
| serveur qui répond, ou serveur retenu par le client | option `Server-ID` | `dhcp.option.dhcp_server_id` |
| durée du bail | option `Lease-Time` | `dhcp.option.ip_address_lease_time` (en secondes) |
""")
            + info_subtitle(tr("Sécurité"), tag="security")
            + tr("""

DHCP ne comporte **aucune authentification** : le client fait confiance au premier serveur qui
lui répond, et le serveur à l'adresse MAC que le client annonce. Cela permet de multiples attaques :

- **Serveur pirate** (*rogue DHCP server*) : n'importe quelle machine du réseau peut répondre
  aux `DHCPDISCOVER`. Ainsi un attaquant qui s'annonce comme routeur par défaut ou comme serveur DNS
  voit passer ou détourne tout le trafic de ses victimes.
- **Épuisement de la plage** (*DHCP starvation*) : un attaquant demande des baux sous des
  milliers d'adresses MAC inventées, jusqu'à vider la plage : les vraies machines n'obtiennent
  plus rien.
- **Usurpation** : en prenant l'adresse MAC d'une machine, un attaquant obtient l'adresse qui lui est
  réservée.
""")

        #     La parade se trouve dans les commutateurs. Le **DHCP snooping** n'accepte les messages de
        #     serveur (`DHCPOFFER`, `DHCPACK`) que sur les ports déclarés de confiance, limite le débit des
        # demandes sur les autres, et retient quelle adresse a été attribuée à quelle machine sur quel
        # port, ce que d'autres protections réutilisent (contre l'usurpation ARP notamment).


#             + tr("""
# ## 12. Pour aller plus loin
#
# - **DNS dynamique** : le serveur DHCP peut inscrire dans le DNS le nom de chaque machine à
#   laquelle il attribue une adresse (`ddns-update-style`). Ce mécanisme n'est pas utilisé ici.
# - **Démarrage par le réseau** (PXE) : les paramètres `next-server` et `filename` de `dhcpd.conf`
#   indiquent à une machine sans système où télécharger son programme de démarrage.
# - **IPv6** : l'autoconfiguration sans serveur (SLAAC, à partir des annonces des routeurs) suffit
#   souvent. **DHCPv6** ([RFC 8415](https://www.rfc-editor.org/rfc/rfc8415), 2018) est un protocole
#   distinct : ports UDP 546 (client) et 547
#   (serveur), multidiffusion vers `ff02::1:2` au lieu de la diffusion, messages `SOLICIT`,
#   `ADVERTISE`, `REQUEST` et `REPLY`, clients identifiés par un DUID et non par leur adresse MAC.
#   Il ne distribue pas la route par défaut, toujours apprise des annonces des routeurs.
# - **Kea** : ISC DHCP n'est plus développé depuis 2022. Son successeur, Kea, se configure en
#   JSON mais reprend les mêmes notions (réseaux, plages, réservations, relais, haute
#   disponibilité). ISC DHCP reste très répandu et sa configuration illustre directement les
#   mécanismes du protocole.
#
# Documentation : `man dhcpd.conf`, `man dhcp-options`, `man dhcpd.leases`, `man dhclient.conf`,
# `man dhcrelay` ; [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) et
# [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (1997, en anglais).
# """)
        )

    # -- configuration files -------------------------------------------------------

    def _unbound_conf(self) -> str:
        """unbound on srv0: serves the static names of the lab (zone DOMAIN)."""
        d = self.data
        names = {
            "srv0": [d.ips.srv0],
            "srv1": [d.ips.srv1],
            "srv2": [d.ips.srv2],
            "r1": [d.ips.r1_lan0, d.ips.r1_lan1, d.ips.r1_lan2],
            "r2": [d.ips.r2_lan1],
            "srv3": [d.ips.srv3],
            "m2": [d.ips.m2],
            "m4": [d.ips.m4],
        }
        lines = [
            "server:",
            "    interface: 0.0.0.0",
            "    access-control: 0.0.0.0/0 allow",
            '    chroot: ""',
            # no DNSSEC validation and no recursion: the lab has no Internet access, any
            # name outside the zone gets an immediate NXDOMAIN instead of a long timeout
            '    module-config: "iterator"',
            '    local-zone: "." static',
            f'    local-zone: "{DOMAIN}." static',
        ]
        for name, ips in names.items():
            for ip in ips:
                lines.append(f'    local-data: "{name}.{DOMAIN}. IN A {ip.ip}"')
        return "\n".join(lines) + "\n"

    def _dhcpd_globals(self, default_lease: int, max_lease: int) -> list:
        return [
            "ddns-update-style none;",
            "authoritative;",
            f"default-lease-time {default_lease};",
            f"max-lease-time {max_lease};",
            f'option domain-name "{DOMAIN}";',
            f"option domain-name-servers {self.data.ips.srv0.ip};",
            "",
        ]

    def _srv0_dhcpd_conf(self) -> str:
        d = self.data
        lines = [
            "# dhcpd.conf de srv0 (généré par le TP)",
            # dhcpd never grants less than min-lease-time (300 s by default)
            "min-lease-time 60;",
        ]
        lines += self._dhcpd_globals(d.lease0, 2 * d.lease0)
        lines += [
            f"subnet {d.nets.lan0.network_address} netmask {d.nets.lan0.netmask} {{",
            f"    range {d.ips.pool0_min.ip} {d.ips.pool0_max.ip};",
            f"    option routers {d.ips.r1_lan0.ip};",
            "}",
        ]
        return "\n".join(lines) + "\n"

    def _solution_host(self, name: str) -> list:
        """`host` declaration reserving the fixed address of m2 / m4."""
        d = self.data
        return [
            f"host {name} {{",
            f"    hardware ethernet {_mac(getattr(d.macs, name))};",
            f"    fixed-address {getattr(d.ips, name).ip};",
            "}",
        ]

    def _solution_lan2_subnet(self, failover: bool) -> list:
        """`subnet` declaration of lan2: a plain range (part 6, srv1 alone), then the same range
        in a failover pool (part 7, both servers)."""
        d = self.data
        if failover:
            body = [
                f"    option routers {d.ips.r1_lan2.ip};",
                "    pool {",
                f'        failover peer "{FAILOVER_NAME}";',
                "        deny dynamic bootp clients;",
                f"        range {d.ips.c_min.ip} {d.ips.c_max.ip};",
                "    }",
            ]
        else:
            body = [
                f"    range {d.ips.c_min.ip} {d.ips.c_max.ip};",
                f"    option routers {d.ips.r1_lan2.ip};",
            ]
        return [
            f"subnet {d.nets.lan2.network_address} netmask {d.nets.lan2.netmask} {{",
            *body,
            "}",
        ]

    def _solution_routes(self) -> list:
        """Routes the lan1 clients receive by option 121 (part 4): lan3 through r2, and the
        default route, which a client no longer takes from `routers` once it gets this option."""
        d = self.data
        return [
            (d.nets.lan3, d.ips.r2_lan1.ip),
            (IPv4Network("0.0.0.0/0"), d.ips.r1_lan1.ip),
        ]

    def _solution_lan1_subnet(self, server: str, routes: bool) -> list:
        """`subnet` declaration of lan1: range A on srv1, range B on srv2 (split scope), with
        the classless static routes from part 4 on."""
        d = self.data
        low, high = (
            (d.ips.a_min, d.ips.a_max) if server == "srv1" else (d.ips.b_min, d.ips.b_max)
        )
        lines = [
            f"subnet {d.nets.lan1.network_address} netmask {d.nets.lan1.netmask} {{",
            f"    range {low.ip} {high.ip};",
            f"    option routers {d.ips.r1_lan1.ip};",
        ]
        if routes:
            value = render_classless_routes(self._solution_routes())
            lines.append(f"    option {CLASSLESS_ROUTES_OPTION} {value};")
        return lines + ["}"]

    def _solution_dhcpd_conf(self, server: str, part: int = 7) -> str:
        """Reference dhcpd.conf of srv1 / srv2 at the end of *part*.  Part 7 is the file the `final`
        state writes: split scope on lan1, failover pool on lan2.  The earlier ones are shown to
        the instructor: lan1 alone (part 2), then with the reservation of m2 (part 3) and the
        classless static routes (parts 4 and 5, srv2 being configured in part 5), then on srv1
        with lan2 and the reservation of m4 (part 6)."""
        d = self.data
        primary = server == "srv1"
        routes = part >= 4
        failover = part >= 7
        lan2 = failover or (primary and part >= 6)
        me, peer = (
            (d.ips.srv1.ip, d.ips.srv2.ip)
            if primary
            else (d.ips.srv2.ip, d.ips.srv1.ip)
        )
        lines = [f"# dhcpd.conf de {server} (solution de référence)"]
        lines += self._dhcpd_globals(d.default_lease, d.max_lease)
        if routes:
            lines += [CLASSLESS_ROUTES_DECLARATION, ""]
        if failover:
            lines += [
                f'failover peer "{FAILOVER_NAME}" {{',
                "    primary;" if primary else "    secondary;",
                f"    address {me};",
                "    port 647;",
                f"    peer address {peer};",
                "    peer port 647;",
                "    max-response-delay 30;",
                "    max-unacked-updates 10;",
                "    load balance max seconds 3;",
            ]
            if primary:
                lines += [f"    mclt {d.mclt};", "    split 128;"]
            lines += ["}", ""]
        lines += self._solution_lan1_subnet(server, routes)
        if lan2:
            lines += ["", *self._solution_lan2_subnet(failover)]
        if part >= 3:
            lines += ["", *self._solution_host("m2")]
        if lan2:
            lines += self._solution_host("m4")
        return "\n".join(lines) + "\n"

    def _solution_relay(self, part: int = 7) -> DhcpRelayParameters:
        """Relay of r1: towards srv1 (part 6), then towards both failover peers (part 7)."""
        d = self.data
        servers = [d.ips.srv1.ip, d.ips.srv2.ip] if part >= 7 else [d.ips.srv1.ip]
        return DhcpRelayParameters(servers=servers, interfaces=["eth1", "eth2"])

    # -- states ------------------------------------------------------------------

    def _runtime_config(self):
        """Everything of the initial state, applied again by restore(): addresses, routes,
        sysctls and daemons do not survive `sre restore`, nor /etc/hosts and /etc/resolv.conf
        (left out of Kathara's filesystem diff)."""
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only (r1, r2).
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, f"sysctl -w net.ipv4.ip_forward={int(m == 'r1')}")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == "r2"))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n")
        for m in ("r1", "srv0", "srv1", "srv2"):
            self.file(
                m, "/etc/resolv.conf", f"search {DOMAIN}\nnameserver {d.ips.srv0.ip}\n"
            )

        # Clients: link up, no address, no resolver (DHCP will provide everything).
        for m in CLIENTS:
            self.cmd(m, "ip link set eth0 up")
            self.file(m, "/etc/resolv.conf", "")
            # ifup keeps its state in /run/network, which only an init system creates.
            self.cmd(m, "mkdir -p /run/network")

        # srv0: DNS for the lab names, DHCP for lan0.  Both daemons are started directly (no
        # init system in this container) with their output dropped so that the commands
        # return.  `systemctl start unbound` would first run unbound-anchor, which waits
        # more than a minute for the Internet before unbound answers.
        self.file("srv0", "/etc/unbound/unbound.conf", self._unbound_conf())
        self.cmd(
            "srv0",
            "sh -c 'pkill -x unbound; unbound -c /etc/unbound/unbound.conf >/dev/null 2>&1'",
        )
        self.file("srv0", "/etc/dhcp/dhcpd.conf", self._srv0_dhcpd_conf())
        self.cmd(
            "srv0",
            "sh -c 'touch /var/lib/dhcp/dhcpd.leases; "
            "dhcpd -4 -q -cf /etc/dhcp/dhcpd.conf eth0 >/dev/null 2>&1'",
        )

        for iface in ("eth0", "eth1"):
            self.cmd("sonde", f"ip link set {iface} up")
        install_dhcp_probe(net_scheme=self, machine="sonde")

    @sre_state(user_allowed=False)
    def initial(self):
        self._runtime_config()

    @sre_state(user_allowed=False)
    def save(self):
        """Record the DHCP daemons running on the students' machines (a save keeps files only);
        srv0 and the probe are the lab's own and always come back."""
        for m in STUDENT_MACHINES:
            save_daemons(self, m, SAVED_DAEMONS)

    @sre_state(user_allowed=False, multi_pass=True)
    def restore(self):
        """Put the lab back, then relaunch the daemons recorded by save().

        Step 1: the configuration of the initial state, and the records are read.  Step 2: on
        srv1 / srv2 / r1, once systemd has booted, what it started at boot is stopped (started
        before the addresses existed, or not running at the time of the save; its failed state is
        reset), then the recorded dhcpd / dhcrelay are relaunched (`systemctl start` for the service, the same command
        line for a daemon launched by hand).  Step 3: the clients, once their servers are up
        (`ifup`, or the recorded dhclient, both detached: the restored lease files make them ask
        for their old address; without an answer dhclient keeps its recorded lease after ~80 s).
        Step 4: the records are removed.

        Not kept: the addresses and routes set by hand, edits of /etc/hosts and
        /etc/resolv.conf; m0 / m1 / m3 get new MAC addresses, hence maybe a new dynamic address.
        The failover pair needs ~10 s to get back to `normal`.
        """
        self._runtime_config()
        saved = {m: read_saved_daemons(self, m) for m in STUDENT_MACHINES}
        for m, (service, daemon) in BOOT_SERVICES.items():
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, step=2)
            # the boot attempt failed without addresses: reset-failed shows the unit inactive again
            self.cmd(m, f"systemctl stop {service}; pkill -x {daemon}; "
                        f"systemctl reset-failed {service} 2>/dev/null; true", step=2)
            restart_saved_daemons(self, m, saved[m], step=2)
        for m in CLIENTS:
            restart_saved_daemons(self, m, saved[m], step=3)
        for m in STUDENT_MACHINES:
            forget_saved_daemons(self, m, step=4)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution: every grade element reaches its maximum.

        Step 1 configures and restarts dhcpd on srv1 / srv2 (leases wiped, so that the state
        can be re-applied) and the relay on r1; step 2 restarts every client from scratch
        with a persistent configuration.  The failover pair needs a few seconds to reach
        `normal`: wait ~10 s before an evaluation.  Forms are filled through cheat_answers.
        """
        d = self.data
        for srv in SERVERS:
            self.cmd(
                srv,
                "sh -c 'systemctl stop isc-dhcp-server; pkill -x dhcpd; "
                "rm -f /var/run/dhcpd.pid /var/lib/dhcp/dhcpd.leases*; true'",
            )
            self.file(srv, "/etc/default/isc-dhcp-server", DHCPD_DEFAULTS)
            self.file(srv, "/etc/dhcp/dhcpd.conf", self._solution_dhcpd_conf(srv))
            self.cmd(srv, "systemctl restart isc-dhcp-server")
        self.cmd(
            "r1",
            "sh -c 'systemctl stop isc-dhcp-relay; pkill -x dhcrelay; rm -f /var/run/dhcrelay.pid; true'",
        )
        set_dhcp_relay(
            net_scheme=self, machine="r1", relay_params=self._solution_relay()
        )

        for m in CLIENTS:
            self.file(m, "/etc/network/interfaces", DHCP_INTERFACES, step=2)
            self.cmd(
                m,
                "sh -c 'mkdir -p /run/network; ifdown --force eth0 >/dev/null 2>&1; pkill -x dhclient; "
                "rm -f /run/dhclient*.pid /var/lib/dhcp/dhclient*.leases; ip -4 addr flush dev eth0; "
                "timeout 90 ifup eth0 >/tmp/ifup.log 2>&1'",
                step=2,
            )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip(".")


def _int(s, default: int = -1) -> int:
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return default


def _same_ip(answer, expected) -> bool:
    return _norm(answer) == str(expected)


def _dynamic_addresses(output: str) -> list:
    """Addresses flagged `dynamic` in `ip -4 -o addr show`: set with a lifetime by dhclient."""
    result = []
    for line in output.splitlines():
        m = re.search(r"\binet (\d+\.\d+\.\d+\.\d+/\d+) .*\bdynamic\b", line)
        if m:
            result.append(IPv4Interface(m.group(1)))
    return result


def _in_range(ip, low: IPv4Interface, high: IPv4Interface) -> bool:
    return ip is not None and low.ip <= ip <= high.ip


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        srv_ip = {s: getattr(d.ips, s).ip for s in SERVERS}
        mac_m2, mac_m4 = _mac(d.macs.m2), _mac(d.macs.m4)
        # part 4: what option 121 must give to the lan1 clients
        lan1_routes = self.net_scheme._solution_routes()
        lan3_route, default_route = lan1_routes

        # ---------------- diagnostics kept in the archive -------------------------
        for s in SERVERS:
            for c in (
                "grep -Ev '^[[:space:]]*(#|$)' /etc/dhcp/dhcpd.conf",
                "grep -Ev '^[[:space:]]*(#|$)' /etc/default/isc-dhcp-server",
                "journalctl -u isc-dhcp-server --no-pager -n 40",
            ):
                self.test(s, c, allow_error=True)
        for c in (
            "grep -Ev '^[[:space:]]*(#|$)' /etc/default/isc-dhcp-relay",
            "journalctl -u isc-dhcp-relay --no-pager -n 20",
        ):
            self.test("r1", c, allow_error=True)

        # ---------------- active probe (every call unconditional: two-pass contract) --
        # The spec only depends on the lab data: the command is the same on every pass.
        probe_mac = _mac(d.macs.probe)
        replies = dhcp_probe(
            self,
            "sonde",
            {
                "wait": 2.5,
                "late_wait": 2.0,
                "interfaces": {
                    "eth0": [
                        dhcp_probe_query("dyn", probe_mac, hostname="sonde"),
                        dhcp_probe_query("fixed", mac_m2, hostname="sonde"),
                        dhcp_probe_query(
                            "nak",
                            _mac(d.macs.nak),
                            msg_type="request",
                            requested=FOREIGN_ADDRESS,
                            hostname="sonde",
                        ),
                        # Late queries are sent once 'dyn' has been answered: a second DISCOVER of
                        # the same client is dropped while the first offer is being ping-checked.
                        dhcp_probe_query(
                            "max",
                            probe_mac,
                            lease=LONG_LEASE,
                            late=True,
                            hostname="sonde",
                        ),
                    ],
                    "eth1": [
                        dhcp_probe_query("dyn", probe_mac, hostname="sonde"),
                        dhcp_probe_query("fixed", mac_m4, hostname="sonde"),
                        dhcp_probe_query(
                            "retry", probe_mac, late=True, hostname="sonde"
                        ),
                    ],
                },
            },
        )
        lan1, lan2 = replies.get("eth0", {}), replies.get("eth1", {})

        def answers(
            lan: dict, query: str, server: str, msg_type: str = "OFFER"
        ) -> list:
            """Replies of `server` (by server identifier) to a probe query.  The relay may
            duplicate them on lan1 (same content, giaddr set): all of them are returned."""
            return [
                r
                for r in lan.get(query, [])
                if r.msg_type == msg_type and r.server_id == srv_ip[server]
            ]

        def every(items: list, predicate) -> bool:
            return bool(items) and all(predicate(r) for r in items)

        def lan1_server(server: str, low: IPv4Interface, high: IPv4Interface) -> dict:
            dyn, longest = answers(lan1, "dyn", server), answers(lan1, "max", server)
            # When the address picked for 'dyn' answers the server's ping check (it is in use
            # without a lease), dhcpd abandons it and sends nothing: the late query is then
            # the first offer.  Everything but the default lease time can be read from it.
            offers = dyn + longest
            return {
                "offer": bool(offers),
                "range": every(offers, lambda r: _in_range(r.yiaddr, low, high)),
                "mask_router": every(
                    offers,
                    lambda r: (
                        r.subnet_mask == d.nets.lan1.netmask
                        and r.routers == [d.ips.r1_lan1.ip]
                    ),
                ),
                "dns": every(offers, lambda r: r.dns_servers == [d.ips.srv0.ip]),
                "domain": every(offers, lambda r: _norm(r.domain_name) == DOMAIN),
                "default_lease": every(dyn, lambda r: r.lease_time == d.default_lease),
                "max_lease": every(longest, lambda r: r.lease_time == d.max_lease),
                "nak": bool(answers(lan1, "nak", server, "NAK")),
                "fixed": every(
                    answers(lan1, "fixed", server), lambda r: r.yiaddr == d.ips.m2.ip
                ),
                "route_lan3": every(offers, lambda r: lan3_route in r.classless_routes),
                # exactly one default route in the option, the one of `routers`
                "route_default": every(
                    offers,
                    lambda r: (
                        [gw for net, gw in r.classless_routes if net == default_route[0]]
                        == [default_route[1]]
                    ),
                ),
            }

        srv1 = lan1_server("srv1", d.ips.a_min, d.ips.a_max)
        srv2 = lan1_server("srv2", d.ips.b_min, d.ips.b_max)
        lan2_dyn = {
            s: answers(lan2, "dyn", s) + answers(lan2, "retry", s) for s in SERVERS
        }
        lan2_fixed = {s: answers(lan2, "fixed", s) for s in SERVERS}

        # ---------------- servers and relay ---------------------------------------
        dhcpd_ifaces = {m: get_dhcpd_interfaces(self, m) for m in SERVERS + ["r1"]}
        relay_running, relay = check_running_dhcp_relay(self, "r1")
        failover_state = {s: get_dhcp_failover_state(self, s) for s in SERVERS}
        failover_conf = {
            s: self.test(
                s,
                "grep -c '^[^#]*failover peer' /etc/dhcp/dhcpd.conf",
                allow_error=True,
            )[0]
            for s in SERVERS
        }

        # ---------------- clients -------------------------------------------------
        client = {}
        for m in CLIENTS:
            addr_out, _ = self.test(m, "ip -4 -o addr show dev eth0", allow_error=True)
            route_out, _ = self.test(m, "ip -4 route show", allow_error=True)
            leases = get_dhclient_leases(self, m)
            leased = {lease.get("fixed-address") for lease in leases}
            persistent, _errors = get_persistent_net_config_entry(self, m)
            # obtained by DHCP: lifetime set by dhclient-script and lease recorded by dhclient
            addresses = [
                a.ip for a in _dynamic_addresses(addr_out) if str(a.ip) in leased
            ]
            client[m] = {
                "addresses": addresses,
                "gateways": re.findall(r"^default via (\S+)", route_out, re.MULTILINE),
                "persistent": persistent[:1] == ["dhcp"],
                # routes of the kernel through a router, as (network, router) strings
                "routes": set(
                    re.findall(
                        r"^(\d+\.\d+\.\d+\.\d+/\d+) via (\S+)", route_out, re.MULTILINE
                    )
                ),
                # routes of option 121 in the leases recorded for the current address
                "lease_routes": {
                    route
                    for lease in leases
                    if lease.get("fixed-address") in [str(a) for a in addresses]
                    for route in parse_classless_routes(
                        lease.get(CLASSLESS_ROUTES_OPTION)
                    )
                },
            }

        def has_address(
            m: str, low: IPv4Interface, high: IPv4Interface, gateway: IPv4Interface
        ) -> bool:
            c = client[m]
            return any(_in_range(a, low, high) for a in c["addresses"]) and c[
                "gateways"
            ] == [str(gateway.ip)]

        def has_dhcp_route(m: str) -> bool:
            """The route to lan3 is installed and was given by the lease (not typed by hand)."""
            c = client[m]
            installed = (str(lan3_route[0]), str(lan3_route[1])) in c["routes"]
            return installed and lan3_route in c["lease_routes"]

        def resolves(m: str, name: str, expected: IPv4Interface) -> bool:
            out, _ = self.test(m, f"timeout 5 getent hosts {name}", allow_error=True)
            return str(expected.ip) in out.split()

        def ping(src: str, dest: IPv4Interface) -> bool:
            return eval_ping(
                self, src=src, dest=dest.ip, count=2, deadline=3, allow_error=True
            )

        # The texts of a question are not indented: the first one starts at the margin, so an
        # indented one would be drawn as a code block.
        addressing = tr("""
| réseau | préfixe | machines |
""") + no_tr(f"""|--------|---------|----------|
| `lan0` | `{d.nets.lan0}` | `srv0` (`{d.ips.srv0.ip}`), `r1` eth0 (`{d.ips.r1_lan0.ip}`), `m0` |
| `lan1` | `{d.nets.lan1}` | `srv1` (`{d.ips.srv1.ip}`), `srv2` (`{d.ips.srv2.ip}`), `r1` eth1 (`{d.ips.r1_lan1.ip}`), `r2` eth0 (`{d.ips.r2_lan1.ip}`), `m1`, `m2` |
| `lan2` | `{d.nets.lan2}` | `r1` eth2 (`{d.ips.r1_lan2.ip}`), `m3`, `m4` |
| `lan3` | `{d.nets.lan3}` | `r2` eth1 (`{d.ips.r2_lan3.ip}`), `srv3` (`{d.ips.srv3.ip}`) |
""")

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="cad79605e287869d41befef1e8ce3b9793568600524440c9d803b88cf51c0db9",
            description= tr("""
Ce TP met en œuvre **DHCP** (*Dynamic Host Configuration Protocol*,
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), 1997) avec les
logiciels de l'**ISC** fournis par Debian : le client `dhclient`, le serveur `dhcpd` (paquet
`isc-dhcp-server`) et le relais `dhcrelay` (paquet `isc-dhcp-relay`).

Le routeur `r1` relie les réseaux `lan0`, `lan1` et `lan2`. Un second routeur, `r2`, relie
`lan1` à `lan3` ; `r1` ne connaît pas `lan3` :
""")
            + addressing
            + tr("""
Le serveur `srv0` est **déjà configuré** : il est serveur DHCP pour `lan0` et serveur DNS du
domaine `tp-dhcp.lan` (vous ne pouvez pas vous y connecter). Le routeur `r2` et le serveur
`srv3` sont eux aussi déjà configurés, et vous ne pouvez pas non plus vous y connecter. Les
serveurs `srv1` et `srv2` et le routeur `r1` ont leur configuration IP statique mais aucun
service DHCP. Les machines `m0` à `m4` n'ont **aucune** configuration réseau : ni adresse, ni
route, ni serveur DNS.

Les noms `srv0` à `srv3`, `r1`, `r2`, `m2` et `m4` ne sont connus que du serveur DNS `srv0` :
un client ne peut donc les utiliser (`ping srv1`) qu'après avoir été configuré par DHCP.
""")

            + tr("""
## Particularités du TP

- chaque client doit recevoir une configuration **persistante** (`/etc/network/interfaces`)
          activée par `ifup eth0` ;
- après chaque modification d'un fichier de configuration, **relancez le service** et
          vérifiez dans le journal qu'il a bien démarré ;
- l'évaluation interroge les serveurs tels qu'ils tournent au moment où elle est lancée :
          un serveur arrêté pour un essai doit être relancé.
- Le réseau virtuel se comporte comme un **concentrateur** (*hub*) : une capture sur
  n'importe quelle machine montre **toutes** les trames de son réseau, y compris les
  échanges unicast entre d'autres machines (par exemple entre le relais et un serveur) ;
- À chaque évaluation, une sonde émet sur `lan1` et `lan2` quelques requêtes DHCP de test.
  Elles viennent d'adresses MAC commençant par `02:53:52` avec le nom d'hôte `sonde`, ou
  reprennent l'adresse MAC de `m2` ou de `m4`. Vous les verrez dans les journaux et les
  captures ; elles ne sont jamais suivies d'un `DHCPREQUEST`, donc aucun bail n'est
  enregistré.
- Les parties sont à faire **dans l'ordre**.
""")
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit les
  formulaires. Il efface les baux des serveurs et redemande ceux des clients : attendre une
  dizaine de secondes, le temps que le failover passe en état `normal`, avant de lancer une évaluation.
- L'évaluation porte sur le comportement des serveurs : la machine cachée `sonde`, reliée à `lan1` et à
  `lan2`, émet des requêtes de test et l'on note ce que lui répond chaque serveur, reconnu à son
  `dhcp-server-identifier`. La forme des fichiers `dhcpd.conf` est donc libre (seule la partie 7 y
  cherche `failover peer`).
- Sont lus en plus : la ligne de commande des processus `dhcpd` et `dhcrelay`, l'état du failover dans
  `dhcpd.leases`, et sur chaque client l'adresse, la route par défaut, les baux de `dhclient` et
  `/etc/network/interfaces`.
- Un client n'est compté que si son adresse vient de DHCP (marquée `dynamic` dans `ip a` et inscrite
  dans un fichier `/var/lib/dhcp/dhclient*.leases`) et s'il n'a qu'une route par défaut, vers le routeur
  de son réseau : une adresse ajoutée avec `ip addr add` ne rapporte rien.
- Configuration persistante d'un client : `iface eth0 inet dhcp` dans `/etc/network/interfaces` ; un
  fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
""")
            ),
        )

        # =====================================================================
        # Partie 1 — Client DHCP
        # =====================================================================
        part1 = self.add_grade_part(
            no_tr("partie1"), tr("Partie 1 — Client DHCP et observation du protocole")
        )
        q1_answers = {
            "server": str(d.ips.srv0.ip),
            "lease": str(d.lease0),
            "router": str(d.ips.r1_lan0.ip),
            "dns": str(d.ips.srv0.ip),
            "domain": DOMAIN,
            "port_server": "67",
            "port_client": "68",
            "disc_src": "0.0.0.0",
            "disc_dst": "255.255.255.255",
            "disc_mac": "ff:ff:ff:ff:ff:ff",
            "msg1": "DHCPDISCOVER",
            "msg2": "DHCPOFFER",
            "msg3": "DHCPREQUEST",
            "msg4": "DHCPACK",
            "release": "DHCPRELEASE",
            "renew_msg": "DHCPREQUEST",
            "renew_dst": "adressé en unicast au serveur",
        }
        # One question for the whole part: the work to do, then the two groups of fields.
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Client DHCP et observation du protocole"),
            hash="21f8750f4e4e26e279ca58a22daa9c5674db0376b291aa392f6a2986dd7714bb",
            description=tr("""
Sur `m0` (réseau `lan0`, serveur `srv0`) :

1. constatez avec `ip a`, `ip route` et `cat /etc/resolv.conf` que rien n'est configuré ;
2. dans un second terminal sur `m0`, lancez la capture
   `tcpdump -n -e -v -i eth0 port 67 or port 68` et laissez-la tourner ;
3. demandez un bail avec `dhclient -v eth0`. Refaites les vérifications du point 1, testez
   `ping srv1`, et lisez le bail enregistré dans `/var/lib/dhcp/dhclient.leases` ;
4. libérez le bail avec `dhclient -r -v eth0` et observez le message émis ;
5. rendez la configuration **persistante** (`/etc/network/interfaces`) et activez-la avec
   `ifup eth0` ;
6. laissez la capture tourner quelques minutes pour observer un **renouvellement** du bail.
""")
            # Hints (free): 1 the course, 2 the method and the pitfalls, 3 the key lines; the
            # texts after a group of fields say where to read them, never the value.
            + hint(tr("""
**Indice 1.** Le déroulement de l'échange et le rôle de chaque message sont décrits dans les
sections @@ref:dora@@ et @@ref:lease@@ de l'onglet Informations ; `dhclient`, ses fichiers de baux
et `/etc/network/interfaces` dans la section @@ref:client@@.
"""))
            + hint(tr("""
**Indice 2.**

- `ping srv1` ne fonctionne que si `m0` a reçu un serveur DNS **et** le nom de domaine : `srv1`
  est un nom court, complété par le domaine inscrit dans `/etc/resolv.conf`.
- Avant `ifup eth0`, arrêtez le client lancé à la main (`dhclient -r eth0`) : sinon deux
  `dhclient` gèrent la même interface, chacun avec son propre fichier de baux.
- Un renouvellement a lieu à T1, la moitié de la durée du bail que vous avez relevée : laissez la
  capture tourner au moins ce temps après l'obtention du bail.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m0`, rendez d'abord le bail obtenu à la main (`dhclient -r -v eth0`), puis
écrivez dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

et lancez `ifup eth0` : dans `ip a`, l'adresse de `eth0` est alors marquée `dynamic`, et le bail
est inscrit dans `/var/lib/dhcp/dhclient.eth0.leases`.
"""), level=3)
            + instructor(
                tr("""
**Solution.** Sur `m0` :

```
dhclient -v eth0       # DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPACK
dhclient -r -v eth0    # DHCPRELEASE
```

puis, dans `/etc/network/interfaces` :

```
{interfaces}
```

et `ifup eth0`.

- `srv0` donne à `m0` une adresse de `{pool_min}` à `{pool_max}`, la route par défaut `{router}`, le
  serveur DNS `{dns}` et le domaine `{domain}` : `ping srv1` fonctionne alors (nom résolu par `srv0`,
  paquets routés par `r1`).
- Le bail dure {lease} s : un renouvellement (`DHCPREQUEST` puis `DHCPACK`, tous deux en unicast)
  s'observe au plus tard à la moitié du bail, soit au bout de {renewal} s.
""").format(
                    interfaces=DHCP_INTERFACES.strip(),
                    pool_min=d.ips.pool0_min.ip,
                    pool_max=d.ips.pool0_max.ip,
                    router=d.ips.r1_lan0.ip,
                    dns=d.ips.srv0.ip,
                    domain=DOMAIN,
                    lease=d.lease0,
                    renewal=d.lease0 // 2,
                )
            )
            + tr("""
**Le bail obtenu par m0.** D'après le fichier de baux de `m0` :

- adresse IP du serveur DHCP (`dhcp-server-identifier`) : @@{server:[0-9.]+}@@
- durée du bail en secondes : @@{lease:[0-9]+}@@
- routeur par défaut : @@{router:[0-9.]+}@@ ; serveur DNS : @@{dns:[0-9.]+}@@
- nom de domaine : @@{domain:[a-zA-Z0-9.-]+}@@
""")
            + hint(tr("""
**Indice 1.** Ces valeurs sont dans le dernier bloc `lease { … }` de
`/var/lib/dhcp/dhclient.leases` sur `m0`, une option par ligne (section @@ref:client@@) ; le nom
de chaque option est dans la table de la section @@ref:format@@.
"""))
            + instructor(
                tr("""
**Réponses.**

- serveur DHCP : `{server}` (`srv0`)
- durée du bail : `{lease}` s
- routeur : `{router}` (`r1`) ; serveur DNS : `{dns}` (`srv0`)
- nom de domaine : `{domain}`
""").format(**q1_answers)
            )
            + tr("""
**Les messages DHCP.** D'après la capture sur `m0` :

- port UDP du serveur : @@{port_server:[0-9]+}@@ ; port UDP du client : @@{port_client:[0-9]+}@@
- `DHCPDISCOVER` : adresse IP source @@{disc_src:[0-9.]+}@@, adresse IP destination
  @@{disc_dst:[0-9.]+}@@, adresse MAC destination @@{disc_mac:[0-9a-fA-F:]+}@@
- ordre des quatre messages de l'obtention d'un bail :
  @@{msg1:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg2:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg3:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg4:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@
- message émis par `dhclient -r` : @@{release:>DHCPDECLINE|DHCPINFORM|DHCPNAK|DHCPRELEASE}@@
- lors d'un renouvellement, le client envoie un
  @@{renew_msg:>DHCPDISCOVER|DHCPINFORM|DHCPREQUEST}@@ qui est
  @@{renew_dst:>diffusé sur le réseau|adressé en unicast au serveur}@@
""")
            + hint(tr("""
**Indice 1.** Avec `tcpdump -n -e -v`, chaque message commence par une ligne
`MAC source > MAC destination`, suivie d'une ligne `IP.port source > IP.port destination` ; son
type est donné par l'option `DHCP-Message`. Pour le renouvellement, comparez l'adresse de
destination de son `DHCPREQUEST` à celle du `DHCPREQUEST` qui a suivi la première offre.
"""))
            + instructor(
                tr("""
**Réponses.**

- ports UDP : `{port_server}` (serveur) et `{port_client}` (client)
- `DHCPDISCOVER` : de `{disc_src}` vers `{disc_dst}`, adresse MAC destination `{disc_mac}`
- ordre des messages : `{msg1}`, `{msg2}`, `{msg3}`, `{msg4}`
- `dhclient -r` émet un `{release}`
- renouvellement : un `{renew_msg}` {renew_dst}
""").format(**q1_answers)
            ),
            cheat_answers={"final": q1_answers},
        )
        self.add_grade_element(
            title=no_tr("client_bail_serveur"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                _same_ip(q1.get("server"), d.ips.srv0.ip)
                and _int(q1.get("lease")) == d.lease0
            ),
            description=tr("identifiant du serveur et durée du bail de m0"),
        )
        self.add_grade_element(
            title=no_tr("client_bail_options"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                _same_ip(q1.get("router"), d.ips.r1_lan0.ip)
                and _same_ip(q1.get("dns"), d.ips.srv0.ip)
                and _norm(q1.get("domain")) == DOMAIN
            ),
            description=tr("routeur, serveur DNS et domaine reçus par m0"),
        )
        self.add_grade_element(
            title=no_tr("client_ports"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                _int(q1.get("port_server")) == 67
                and _int(q1.get("port_client")) == 68
            ),
            description=tr("ports UDP du serveur et du client"),
        )
        self.add_grade_element(
            title=no_tr("client_discover_adresses"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                _norm(q1.get("disc_src")) == "0.0.0.0"
                and _norm(q1.get("disc_dst")) == "255.255.255.255"
                and _norm(q1.get("disc_mac")) == "ff:ff:ff:ff:ff:ff"
            ),
            description=tr("adresses IP et MAC d'un DHCPDISCOVER"),
        )
        self.add_grade_element(
            title=no_tr("client_ordre_messages"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                [_norm(q1.get(f"msg{i}")) for i in range(1, 5)]
                == ["dhcpdiscover", "dhcpoffer", "dhcprequest", "dhcpack"]
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("ordre des quatre messages"),
        )
        self.add_grade_element(
            title=no_tr("client_liberation_renouvellement"),
            max_grade=1,
            grade_part=part1,
            grade=int(
                _norm(q1.get("release")) == "dhcprelease"
                and _norm(q1.get("renew_msg")) == "dhcprequest"
                and "unicast" in _norm(q1.get("renew_dst"))
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("libération et renouvellement d'un bail"),
        )
        self.add_grade_element(
            title=no_tr("client_m0_adresse"),
            max_grade=2,
            grade_part=part1,
            grade=2
            * int(has_address("m0", d.ips.pool0_min, d.ips.pool0_max, d.ips.r1_lan0)),
            description=tr("m0 a obtenu son adresse et sa route par défaut par DHCP"),
        )
        self.add_grade_element(
            title=no_tr("client_m0_persistant"),
            max_grade=1,
            grade_part=part1,
            grade=int(client["m0"]["persistent"]),
            description=tr("configuration persistante de m0"),
        )
        self.add_grade_element(
            title=no_tr("client_m0_dns"),
            max_grade=1,
            grade_part=part1,
            grade=int(resolves("m0", "srv1", d.ips.srv1)),
            description=tr("m0 résout le nom srv1"),
        )

        # =====================================================================
        # Partie 2 — Serveur DHCP sur srv1
        # =====================================================================
        part2 = self.add_grade_part(
            no_tr("partie2"), tr("Partie 2 — Serveur DHCP sur srv1")
        )
        q2_answers = {"state": "active", "asked": str(d.max_lease)}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Serveur DHCP sur srv1"),
            hash="d8dbf0e14f1872a7",
            description=tr("""
Configurez `dhcpd` sur `srv1` pour le réseau `lan1` (`{lan1}`) :

- écoute sur l'interface `eth0` **uniquement** ;
- plage dynamique de `{a_min}` à `{a_max}` ;
- routeur par défaut `{router}`, serveur DNS `{dns}`, nom de domaine `{domain}` ;
- durée de bail par défaut **{default_lease} s**, durée maximale **{max_lease} s** ;
- serveur `authoritative`.

Vérifiez la syntaxe (`dhcpd -t`), lancez le service et contrôlez le journal. Puis sur `m1` :
configuration persistante, `ifup eth0`, et vérifications (`ip a`, `ip route`, `ping srv0`).
Sur `srv1`, suivez l'échange dans le journal et retrouvez le bail de `m1` dans
`/var/lib/dhcp/dhcpd.leases`.
""").format(
                lan1=d.nets.lan1,
                a_min=d.ips.a_min.ip,
                a_max=d.ips.a_max.ip,
                router=d.ips.r1_lan1.ip,
                dns=d.ips.srv0.ip,
                domain=DOMAIN,
                default_lease=d.default_lease,
                max_lease=d.max_lease,
            )
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:server@@ : les interfaces d'écoute se déclarent dans
`/etc/default/isc-dhcp-server`, le reste dans `/etc/dhcp/dhcpd.conf`, dont la section donne la
structure et un exemple complet, à adapter aux adresses de `lan1`.
"""))
            + hint(tr("""
**Indice 2.**

- `dhcpd -t -cf /etc/dhcp/dhcpd.conf` vérifie le fichier sans lancer le serveur et donne le numéro
  de la ligne où il trouve une erreur (pour un `;` oublié, la ligne qui suit) ; après chaque
  `systemctl restart isc-dhcp-server`, lisez la fin du journal (`journalctl -u isc-dhcp-server -n 20`).
- `dhcpd` ne démarre pas sans bloc `subnet` pour le réseau de `eth0`
  (`No subnet declaration for eth0` dans le journal) : vérifiez l'adresse du réseau et son masque.
- Si `INTERFACESv4` a été laissé vide, un `dhcpd` tourne sur toutes les interfaces malgré l'échec
  du service, et `systemctl restart` ne le remplace pas : `ps -C dhcpd -o args` doit se terminer
  par `eth0`, sinon `pkill dhcpd` puis relancez le service.
- Les paramètres valables pour tous les réseaux (`authoritative`, durées de bail, serveur DNS,
  domaine) s'écrivent une seule fois, hors de tout bloc.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv1`, dans `/etc/default/isc-dhcp-server` : `INTERFACESv4="eth0"`. Dans
`/etc/dhcp/dhcpd.conf`, le bloc du réseau `lan1` :

```
subnet {net} netmask {mask} {{
    range {a_min} {a_max};
    option routers {router};
}}
```

et, hors du bloc, `authoritative;`, `default-lease-time`, `max-lease-time`, `option domain-name`
et `option domain-name-servers`, avec les valeurs de l'énoncé.
""").format(
                net=d.nets.lan1.network_address,
                mask=d.nets.lan1.netmask,
                a_min=d.ips.a_min.ip,
                a_max=d.ips.a_max.ip,
                router=d.ips.r1_lan1.ip,
            ), level=3)
            + instructor(
                tr("""
**Solution.** Sur `srv1`, `/etc/default/isc-dhcp-server` :

```
{defaults}
```

`/etc/dhcp/dhcpd.conf` :

```
{conf}
```

puis :

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf
systemctl restart isc-dhcp-server
journalctl -u isc-dhcp-server -n 20
```

Sur `m1` : `/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- La sonde doit recevoir de `srv1` une offre dans la plage, avec le masque, le routeur, le serveur DNS,
  le domaine et un bail de {default_lease} s. Elle demande ensuite un bail très long, qui doit être
  ramené à {max_lease} s. `authoritative` se vérifie au `DHCPNAK` opposé à la demande d'une adresse
  étrangère au réseau.
- Interface d'écoute : c'est la ligne de commande du processus qui est lue (`ps -C dhcpd -o args` ne
  doit nommer que `eth0`). Avec `INTERFACESv4` vide, le service est en échec mais un `dhcpd` tourne sur
  toutes les interfaces, et `systemctl restart` ne le remplace pas : `pkill dhcpd`, puis relancer.
- `m1` peut tenir son adresse de `srv1` ou, à partir de la partie 5, de `srv2`.
""").format(
                    defaults=DHCPD_DEFAULTS.strip(),
                    conf=self.net_scheme._solution_dhcpd_conf("srv1", part=2).strip(),
                    default_lease=d.default_lease,
                    max_lease=d.max_lease,
                )
            )
            + tr("""
**Baux accordés.**

- état (`binding state`) du bail de `m1` dans `dhcpd.leases` :
  @@{state:>abandoned|active|backup|expired|free}@@
- sur `m1`, ajoutez la ligne `send dhcp-lease-time 86400;` à `/etc/dhcp/dhclient.conf` puis
  redemandez un bail (`ifdown eth0` puis `ifup eth0`). Durée du bail obtenu, en secondes :
  @@{asked:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** `dhcpd.leases` est un journal : cherchez le **dernier** bloc `lease` de l'adresse
de `m1` (`ip a` sur `m1`) ; son état est la ligne `binding state` (section @@ref:server@@). La
durée obtenue se lit dans le dernier bloc de `/var/lib/dhcp/dhclient.eth0.leases` sur `m1`, le
fichier de baux de `ifup` (`option dhcp-lease-time`).
"""))
            + instructor(
                tr("""
**Réponses.** état `{state}` ; bail de `{asked}` s : le serveur ramène les 86400 s demandées à son
`max-lease-time`.
""").format(**q2_answers)
            ),
            cheat_answers={"final": q2_answers},
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_actif"),
            max_grade=2,
            grade_part=part2,
            grade=2 * int(dhcpd_ifaces["srv1"] is not None),
            description=tr("dhcpd tourne sur srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_interface"),
            max_grade=1,
            grade_part=part2,
            grade=int(dhcpd_ifaces["srv1"] == ["eth0"]),
            description=tr("dhcpd de srv1 lancé sur eth0 uniquement"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_offre"),
            max_grade=2,
            grade_part=part2,
            grade=2 * int(srv1["offer"]),
            description=tr("srv1 répond à un DHCPDISCOVER sur lan1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_plage"),
            max_grade=2,
            grade_part=part2,
            grade=2 * int(srv1["range"]),
            description=tr(
                "adresse proposée par srv1 dans la plage {a_min} – {a_max}"
            ).format(a_min=d.ips.a_min.ip, a_max=d.ips.a_max.ip),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_masque_routeur"),
            max_grade=2,
            grade_part=part2,
            grade=2 * int(srv1["mask_router"]),
            description=tr("masque et routeur par défaut proposés par srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_dns"),
            max_grade=1,
            grade_part=part2,
            grade=int(srv1["dns"]),
            description=tr("serveur DNS proposé par srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_domaine"),
            max_grade=1,
            grade_part=part2,
            grade=int(srv1["domain"]),
            description=tr("nom de domaine proposé par srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_bail_defaut"),
            max_grade=1,
            grade_part=part2,
            grade=int(srv1["default_lease"]),
            description=tr("durée de bail par défaut de srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_bail_max"),
            max_grade=1,
            grade_part=part2,
            grade=int(srv1["max_lease"]),
            description=tr("durée de bail maximale de srv1"),
        )
        self.add_grade_element(
            title=no_tr("serveur_srv1_authoritative"),
            max_grade=1,
            grade_part=part2,
            grade=int(srv1["nak"]),
            description=tr("srv1 refuse (DHCPNAK) une adresse étrangère au réseau"),
        )
        # m1 may be served by srv1 (range A) or, from part 5 on, by srv2 (range B).
        m1_ok = has_address(
            "m1", d.ips.a_min, d.ips.a_max, d.ips.r1_lan1
        ) or has_address("m1", d.ips.b_min, d.ips.b_max, d.ips.r1_lan1)
        self.add_grade_element(
            title=no_tr("serveur_m1_adresse"),
            max_grade=2,
            grade_part=part2,
            grade=2 * int(m1_ok),
            description=tr(
                "m1 a obtenu par DHCP une adresse dynamique de lan1 et sa route par défaut"
            ),
        )
        # Register both tests on the first pass: no short-circuit around test() calls.
        m1_reach = all([ping("m1", d.ips.srv0), resolves("m1", "srv0", d.ips.srv0)])
        self.add_grade_element(
            title=no_tr("serveur_m1_acces"),
            max_grade=1,
            grade_part=part2,
            grade=int(m1_reach and client["m1"]["persistent"]),
            description=tr(
                "m1 (configuration persistante) joint srv0 et résout son nom"
            ),
        )
        self.add_grade_element(
            title=no_tr("serveur_bail_etat"),
            max_grade=1,
            grade_part=part2,
            grade=int(_norm(q2.get("state")) == "active"),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("état du bail de m1 dans dhcpd.leases"),
        )
        self.add_grade_element(
            title=no_tr("serveur_bail_demande"),
            max_grade=1,
            grade_part=part2,
            grade=int(_int(q2.get("asked")) == d.max_lease),
            description=tr("durée obtenue quand le client demande un bail d'un jour"),
        )

        # =====================================================================
        # Partie 3 — Adresse fixe
        # =====================================================================
        part3 = self.add_grade_part(
            no_tr("partie3"), tr("Partie 3 — Adresse fixe pour m2")
        )
        q3_answers = {"mac": mac_m2, "in_leases": "non"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Adresse fixe pour m2"),
            hash="3b0e1c804e40079a",
            description=tr("""
La machine `m2` doit toujours recevoir l'adresse **`{m2}`** (en dehors de la plage dynamique).

1. relevez l'adresse MAC de l'interface `eth0` de `m2` ;
2. sur `srv1`, déclarez la réservation correspondante puis relancez le service ;
3. sur `m2` : configuration persistante, `ifup eth0`, vérifications ;
4. sur `srv1`, comparez les lignes du journal pour `m1` et pour `m2`, et cherchez `m2` dans
   `/var/lib/dhcp/dhcpd.leases`.
""").format(m2=d.ips.m2.ip)
            + hint(tr("""
**Indice 1.** Une réservation est un bloc `host` de `dhcpd.conf`, qui reconnaît le client à
l'adresse MAC de son interface : voir la section @@ref:server@@ (les adresses fixes).
"""))
            + hint(tr("""
**Indice 2.**

- Le nom donné au bloc `host` est libre : c'est l'adresse MAC qui désigne la machine. L'adresse
  fixe est en dehors de la plage dynamique, mais dans le réseau `lan1`.
- Relancez le service sur `srv1` après la modification et vérifiez le journal.
- Si `m2` avait déjà reçu une adresse de la plage dynamique, redemandez un bail : `ifdown eth0`
  puis `ifup eth0`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, hors du bloc `subnet` :

```
host m2 {{
    hardware ethernet <adresse MAC de eth0 sur m2>;
    fixed-address {m2};
}}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2`, la configuration persistante de `m0`, puis
`ifup eth0`.
""").format(m2=d.ips.m2.ip), level=3)
            + instructor(
                tr("""
**Solution.** L'adresse MAC de `m2` (`ip link show eth0` sur `m2`) est `{mac}`. À ajouter à
`/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{host}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2` : `/etc/network/interfaces` comme sur `m0`, puis
`ifup eth0`.

- L'offre faite à `m2` est immédiate ; celle faite à `m1` suit son `DHCPDISCOVER` d'une seconde
  environ, le temps pour `dhcpd` de vérifier par un `ping` que l'adresse dynamique est libre.
- Une adresse fixe n'est jamais inscrite dans `dhcpd.leases`.
- Évaluation : la sonde se présente avec l'adresse MAC de `m2`, et `srv1` doit lui proposer `{m2}`.
""").format(
                    mac=mac_m2,
                    host="\n".join(self.net_scheme._solution_host("m2")),
                    m2=d.ips.m2.ip,
                )
            )
            + tr("""
**Réservation.**

- adresse MAC de `m2` : @@{mac:[0-9a-fA-F:]+}@@
- le bail de `m2` est-il enregistré dans `dhcpd.leases` ? @@{in_leases:>non|oui}@@
""")
            + hint(tr("""
**Indice 1.** L'adresse MAC est sur la ligne `link/ether` de `ip link show eth0` sur `m2`. Pour
la seconde question, cherchez l'adresse fixe de `m2` dans `/var/lib/dhcp/dhcpd.leases` sur `srv1`
(`grep`) : chaque bloc `lease` commence par l'adresse qu'il accorde. Un bloc qui porte l'adresse MAC
de `m2` vient, s'il y en a un, d'une adresse dynamique qu'elle a reçue avant la réservation.
"""))
            + instructor(
                tr("""
**Réponses.** adresse MAC `{mac}` ; `{in_leases}` : `dhcpd` n'inscrit rien dans `dhcpd.leases` pour une
adresse fixe.
""").format(**q3_answers)
            ),
            cheat_answers={"final": q3_answers},
        )
        self.add_grade_element(
            title=no_tr("fixe_srv1_offre"),
            max_grade=2,
            grade_part=part3,
            grade=2 * int(srv1["fixed"]),
            description=tr("srv1 propose {m2} à l'adresse MAC de m2").format(
                m2=d.ips.m2.ip
            ),
        )
        self.add_grade_element(
            title=no_tr("fixe_m2_adresse"),
            max_grade=2,
            grade_part=part3,
            grade=2 * int(has_address("m2", d.ips.m2, d.ips.m2, d.ips.r1_lan1)),
            description=tr("m2 a obtenu {m2} par DHCP").format(m2=d.ips.m2.ip),
        )
        self.add_grade_element(
            title=no_tr("fixe_m2_persistant"),
            max_grade=1,
            grade_part=part3,
            grade=int(client["m2"]["persistent"]),
            description=tr("configuration persistante de m2"),
        )
        self.add_grade_element(
            title=no_tr("fixe_questions"),
            max_grade=1,
            grade_part=part3,
            grade=int(
                _norm(q3.get("mac")) == mac_m2 and _norm(q3.get("in_leases")) in ("non", "no")
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("adresse MAC de m2 et absence de bail enregistré"),
        )

        # =====================================================================
        # Partie 4 — Routes distribuées par DHCP
        # =====================================================================
        part4 = self.add_grade_part(
            no_tr("partie4"), tr("Partie 4 — Routes distribuées par DHCP")
        )
        q4_answers = {
            "option": render_classless_routes(lan1_routes).replace(" ", ""),
            "no_default": "n'a plus de route par défaut",
        }
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Routes distribuées par DHCP"),
            hash="7c5b586b2794a29d",
            description=tr("""
Le réseau `lan1` a un second routeur, `r2` (`{r2}`), qui mène au réseau `lan3` (`{lan3}`) où se
trouve le serveur `srv3`. Le routeur `r1` ne connaît pas `lan3` : avec leur seule route par
défaut, les machines de `lan1` ne peuvent pas joindre `srv3` (essayez `ping srv3` sur `m1`).

Un serveur DHCP peut distribuer d'autres routes que la route par défaut, par l'option 121
(voir l'onglet Informations, section @@ref:routes@@) :

1. sur `srv1`, faites distribuer aux clients de `lan1`, et à eux seuls, la route vers `{lan3}`
   par `{r2}`, **en plus** de la route par défaut par `{r1}`, puis relancez le service ;
2. redemandez un bail sur `m1` et sur `m2` (`ifdown eth0` puis `ifup eth0`) ;
3. vérifiez sur `m1` : `ip route`, `ping srv3`, `ping srv0`, et retrouvez l'option dans le
   fichier de baux ;
4. essai : retirez la route par défaut de l'option 121 (en laissant `option routers`),
   relancez le service, redemandez un bail sur `m1` et regardez `ip route`. **Rétablissez
   ensuite la configuration du point 1** et redemandez un bail sur `m1`.
""").format(r2=d.ips.r2_lan1.ip, lan3=d.nets.lan3, r1=d.ips.r1_lan1.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:routes@@ explique l'option 121 : son codage, sa déclaration dans
`dhcpd.conf` et les trois règles à respecter ; elle se termine par ce que le client fait des routes
reçues.
"""))
            + hint(tr("""
**Indice 2.**

- Sans la ligne qui déclare l'option, une fois et hors de tout bloc, `dhcpd` ne démarre pas : le
  journal parle d'une option inconnue.
- La valeur de l'option se donne dans le bloc `subnet` de `lan1` seulement : les routeurs qu'elle
  cite ne sont pas sur les autres réseaux.
- L'option contient **deux** routes : celle de `lan3` et la route par défaut.
- `dhclient` n'installe les routes qu'à l'obtention d'un bail : après chaque changement sur le
  serveur, `ifdown eth0` puis `ifup eth0` sur `m1` et sur `m2`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, la déclaration, hors de tout bloc :

```
{declaration}
```

puis, dans le bloc `subnet {net} netmask {mask}`, une ligne
`option rfc3442-classless-static-routes …;` qui donne les deux routes à la suite, séparées par des
virgules : la route vers `{lan3}` par `{r2}`, qui commence par `{prefix}` (la longueur du préfixe),
puis la route par défaut par `{r1}`, qui commence par `0`. Le codage de chaque route est dans la
table de la section @@ref:routes@@.
""").format(
                declaration=CLASSLESS_ROUTES_DECLARATION,
                net=d.nets.lan1.network_address,
                mask=d.nets.lan1.netmask,
                lan3=d.nets.lan3,
                r2=d.ips.r2_lan1.ip,
                prefix=d.nets.lan3.prefixlen,
                r1=d.ips.r1_lan1.ip,
            ), level=3)
            + instructor(
                tr("""
**Solution.** Dans `/etc/dhcp/dhcpd.conf` sur `srv1`, déclarer l'option une fois, hors de tout bloc,
puis lui donner sa valeur dans le `subnet` de `lan1` :

```
{declaration}

{subnet}
```

puis `systemctl restart isc-dhcp-server`, et `ifdown eth0` puis `ifup eth0` sur `m1` et `m2`.
`ip route` sur `m1` montre alors, entre autres :

```
default via {r1} dev eth0
{lan3} via {r2} dev eth0
```

- Codage de l'option : pour chaque route, la longueur du préfixe, les octets significatifs du réseau,
  puis les quatre octets du routeur ; `0` suivi d'un routeur est la route par défaut.
- Sans la déclaration, `dhcpd` ne démarre pas (`unknown option dhcp.rfc3442-classless-static-routes`).
  Le nom donné à l'option est libre : c'est le code 121 qui compte.
- Un client qui reçoit l'option 121 ignore l'option `routers` : à l'essai du point 4, `m1` n'a plus de
  route par défaut (`ping srv0` échoue), alors que `routers` est toujours envoyé.
- `dhclient` n'installe ces routes qu'à l'obtention d'un bail, pas à son renouvellement : d'où
  `ifdown` puis `ifup` après chaque changement sur le serveur.
- Écrite hors du `subnet` de `lan1`, l'option serait aussi envoyée aux clients de `lan2` (partie 6), qui
  perdraient leur route par défaut : les routeurs qu'elle cite ne sont pas sur leur réseau.
- Évaluation : la sonde lit l'option 121 dans les offres de `srv1`. Sur `m1` et `m2`, la route doit être
  installée **et** figurer dans le bail : une route ajoutée avec `ip route add` ne compte pas.
""").format(
                    declaration=CLASSLESS_ROUTES_DECLARATION,
                    subnet="\n".join(
                        self.net_scheme._solution_lan1_subnet("srv1", routes=True)
                    ),
                    r1=d.ips.r1_lan1.ip,
                    r2=d.ips.r2_lan1.ip,
                    lan3=d.nets.lan3,
                )
            )
            + tr("""
**Routes reçues.**

- valeur de l'option `rfc3442-classless-static-routes` dans le bail de `m1` (les nombres,
  séparés par des virgules) : @@{option:[0-9, ]+}@@
- à l'essai du point 4, `m1` :
  @@{no_default:>garde sa route par défaut|n'a plus de route par défaut}@@
""")
            + hint(tr("""
**Indice 1.** Sur `m1`, `grep classless /var/lib/dhcp/dhclient.eth0.leases` : la dernière ligne
est celle du bail en cours. Pour l'essai, regardez la ligne `default` de `ip route` sur `m1` une
fois le nouveau bail obtenu.
"""))
            + instructor(
                tr("""
**Réponses.** option `{option}` (les deux routes, dans n'importe quel ordre) ; à l'essai, `m1`
{no_default}.
""").format(**q4_answers)
            ),
            cheat_answers={"final": q4_answers},
        )
        self.add_grade_element(
            title=no_tr("routes_srv1_lan3"),
            max_grade=2,
            grade_part=part4,
            grade=2 * int(srv1["route_lan3"]),
            description=tr("srv1 distribue la route vers lan3 par r2 (option 121)"),
        )
        self.add_grade_element(
            title=no_tr("routes_srv1_defaut"),
            max_grade=1,
            grade_part=part4,
            grade=int(srv1["route_default"]),
            description=tr("l'option 121 de srv1 contient aussi la route par défaut"),
        )
        self.add_grade_element(
            title=no_tr("routes_m1_route"),
            max_grade=2,
            grade_part=part4,
            grade=2 * int(has_dhcp_route("m1") and m1_ok),
            description=tr(
                "m1 a reçu par DHCP la route vers lan3 et garde sa route par défaut"
            ),
        )
        self.add_grade_element(
            title=no_tr("routes_m1_acces"),
            max_grade=1,
            grade_part=part4,
            grade=int(ping("m1", d.ips.srv3)),
            description=tr("m1 joint srv3"),
        )
        self.add_grade_element(
            title=no_tr("routes_m2_route"),
            max_grade=1,
            grade_part=part4,
            grade=int(
                has_dhcp_route("m2")
                and has_address("m2", d.ips.m2, d.ips.m2, d.ips.r1_lan1)
            ),
            description=tr("m2 (adresse fixe) a reçu les mêmes routes"),
        )
        self.add_grade_element(
            title=no_tr("routes_option_bail"),
            max_grade=1,
            grade_part=part4,
            grade=int(
                set(parse_classless_routes(q4.get("option"))) == set(lan1_routes)
            ),
            description=tr("valeur de l'option 121 dans le bail de m1"),
        )
        self.add_grade_element(
            title=no_tr("routes_question_defaut"),
            max_grade=1,
            grade_part=part4,
            grade=int(any(s in _norm(q4.get("no_default")) for s in ("plus de route", "no longer"))),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("effet d'une option 121 sans route par défaut"),
        )

        # =====================================================================
        # Partie 5 — Second serveur
        # =====================================================================
        part5 = self.add_grade_part(
            no_tr("partie5"), tr("Partie 5 — Second serveur DHCP sur lan1")
        )
        q5_answers = {
            "offers": "2",
            "refusal": "en recevant le DHCPREQUEST diffusé",
            "overlap": "deux machines pourraient recevoir la même adresse",
        }
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Second serveur DHCP sur lan1"),
            hash="bef863e1b39e4d86",
            description=tr("""
Pour que `lan1` reste servi si `srv1` tombe en panne, configurez `srv2` comme second serveur
DHCP **indépendant** du même réseau :

- mêmes paramètres que `srv1` (interface, routeur, routes de l'option 121, DNS, domaine,
  durées de bail, `authoritative`) ;
- plage dynamique de `{b_min}` à `{b_max}` : elle n'a aucune adresse commune avec celle de
  `srv1`, qui reste inchangée ;
- même réservation pour `m2`.

Observations, avec une capture sur `m1` :

1. redemandez un bail sur `m1` (`ifdown eth0` puis `ifup eth0`) et comptez les `DHCPOFFER` ;
   repérez dans le `DHCPREQUEST` l'option qui désigne le serveur retenu ;
2. arrêtez `dhcpd` sur `srv1` (`systemctl stop isc-dhcp-server`), redemandez un bail sur
   `m1` puis sur `m2` : qui répond ? quelles adresses obtiennent-elles ?
3. **relancez `dhcpd` sur `srv1`**.
""").format(b_min=d.ips.b_min.ip, b_max=d.ips.b_max.ip)
            + hint(tr("""
**Indice 1.** La section @@ref:servers@@ décrit les deux façons de faire tourner deux serveurs sur
un même réseau ; il s'agit ici de **plages disjointes** : deux serveurs indépendants, avec les
mêmes options et les mêmes réservations, sans aucune adresse dynamique en commun.
"""))
            + hint(tr("""
**Indice 2.**

- Partez des fichiers de `srv1` : seule la ligne `range` change.
- `srv2` a besoin, lui aussi, de `/etc/default/isc-dhcp-server`, de la déclaration de l'option 121
  et du bloc `host` de `m2`.
- Relancez le service sur `srv2` et vérifiez que `ps -C dhcpd -o args` se termine par `eth0`.
- Comptez les offres avant de mettre en place le relais de la partie 6, qui en ajoute.
"""), level=2)
            + hint(tr("""
**Indice 3.** Le répertoire `/shared` est commun aux machines du TP. Sur `srv1` :

```
cp /etc/default/isc-dhcp-server /etc/dhcp/dhcpd.conf /shared/
```

puis sur `srv2` :

```
cp /shared/isc-dhcp-server /etc/default/
cp /shared/dhcpd.conf /etc/dhcp/
```

Dans `/etc/dhcp/dhcpd.conf` de `srv2`, remplacez la ligne `range` du réseau `lan1` par
`range {b_min} {b_max};` (si `srv1` sert déjà `lan2`, retirez aussi le bloc `subnet` de `lan2`),
puis `systemctl restart isc-dhcp-server`.
""").format(b_min=d.ips.b_min.ip, b_max=d.ips.b_max.ip), level=3)
            + instructor(
                tr("""
**Solution.** Sur `srv2`, `/etc/default/isc-dhcp-server` comme sur `srv1`, et `/etc/dhcp/dhcpd.conf`,
celui de `srv1` à la plage près :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`.

- Capture sur `m1` : deux `DHCPOFFER`, un par serveur, chacun dans sa plage. Le `DHCPREQUEST`, diffusé,
  désigne le serveur retenu par l'option 54 (`Server-ID` dans `tcpdump`) : l'autre serveur y lit que
  son offre n'est pas retenue.
- `srv1` arrêté, `srv2` répond seul : `m1` reçoit une adresse de `{b_min}` à `{b_max}`, et `m2` garde
  `{m2}` puisque la réservation est déclarée sur les deux serveurs.
- L'évaluation interroge les deux serveurs : un `srv1` resté arrêté perd tous ses points.
- Sans l'option 121 sur `srv2`, une machine qui tient son bail de `srv2` n'a plus la route vers `lan3` :
  les points de `m1` et de `m2` dans la partie 4 dépendent alors du serveur qui leur a répondu.
""").format(
                    conf=self.net_scheme._solution_dhcpd_conf("srv2", part=5).strip(),
                    b_min=d.ips.b_min.ip,
                    b_max=d.ips.b_max.ip,
                    m2=d.ips.m2.ip,
                )
            )
            + tr("""
**Deux serveurs.**

- nombre de `DHCPOFFER` reçus par `m1` quand les deux serveurs tournent (avant la mise en
  place du relais de la partie 6) : @@{offers:[0-9]+}@@
- le serveur dont l'offre n'est pas retenue l'apprend :
  @@{refusal:>en recevant un DHCPDECLINE|en recevant un DHCPNAK|en recevant le DHCPREQUEST diffusé|jamais}@@
- si les deux plages dynamiques avaient des adresses communes :
  @@{overlap:>dhcpd refuserait de démarrer|deux machines pourraient recevoir la même adresse|les serveurs se synchroniseraient}@@
""")
            + hint(tr("""
**Indice 1.** Dans la capture sur `m1`, chaque `DHCPOFFER` porte l'option `Server-ID` du serveur
qui l'envoie. Pour les deux autres questions, la section @@ref:dora@@ (transport et adresses) dit
comment un serveur apprend que son offre n'est pas retenue, et la section @@ref:servers@@ pourquoi
deux plages indépendantes ne doivent avoir aucune adresse commune.
"""))
            + instructor(
                tr("""
**Réponses.** `{offers}` offres, une par serveur ; `{refusal}` ; `{overlap}`.

Une fois le relais de la partie 6 à l'écoute sur `eth1`, il relaie aussi les diffusions de `lan1` : `m1`
reçoit alors des offres supplémentaires (`giaddr` = `{giaddr}`), d'où la précision de la question.
""").format(giaddr=d.ips.r1_lan1.ip, **q5_answers)
            ),
            cheat_answers={"final": q5_answers},
        )
        self.add_grade_element(
            title=no_tr("second_srv2_actif"),
            max_grade=1,
            grade_part=part5,
            grade=int(dhcpd_ifaces["srv2"] == ["eth0"]),
            description=tr("dhcpd tourne sur srv2, sur eth0 uniquement"),
        )
        self.add_grade_element(
            title=no_tr("second_srv2_plage"),
            max_grade=3,
            grade_part=part5,
            grade=3 * int(srv2["range"]),
            description=tr(
                "srv2 propose une adresse de la plage {b_min} – {b_max}"
            ).format(b_min=d.ips.b_min.ip, b_max=d.ips.b_max.ip),
        )
        srv2_options = all(
            srv2[k]
            for k in ("mask_router", "dns", "domain", "default_lease", "max_lease")
        )
        self.add_grade_element(
            title=no_tr("second_srv2_options"),
            max_grade=2,
            grade_part=part5,
            grade=2 * int(srv2_options),
            description=tr("srv2 propose les mêmes options et durées de bail que srv1"),
        )
        self.add_grade_element(
            title=no_tr("second_srv2_routes"),
            max_grade=1,
            grade_part=part5,
            grade=int(srv2["route_lan3"] and srv2["route_default"]),
            description=tr("srv2 distribue les mêmes routes que srv1 (option 121)"),
        )
        self.add_grade_element(
            title=no_tr("second_srv2_authoritative"),
            max_grade=1,
            grade_part=part5,
            grade=int(srv2["nak"]),
            description=tr("srv2 refuse (DHCPNAK) une adresse étrangère au réseau"),
        )
        self.add_grade_element(
            title=no_tr("second_srv2_reservation"),
            max_grade=2,
            grade_part=part5,
            grade=2 * int(srv2["fixed"]),
            description=tr("srv2 propose aussi {m2} à l'adresse MAC de m2").format(
                m2=d.ips.m2.ip
            ),
        )
        self.add_grade_element(
            title=no_tr("second_nombre_offres"),
            max_grade=1,
            grade_part=part5,
            grade=int(_int(q5.get("offers")) == 2),
            description=tr("nombre d'offres reçues par m1"),
        )
        self.add_grade_element(
            title=no_tr("second_questions"),
            max_grade=1,
            grade_part=part5,
            grade=int(
                "dhcprequest" in _norm(q5.get("refusal"))
                and any(s in _norm(q5.get("overlap")) for s in ("deux machines", "two machines"))
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr("offre non retenue et risque des plages communes"),
        )

        # =====================================================================
        # Partie 6 — Relais
        # =====================================================================
        part6 = self.add_grade_part(
            no_tr("partie6"), tr("Partie 6 — Relais DHCP pour lan2")
        )
        q6_answers = {
            "giaddr": str(d.ips.r1_lan2.ip),
            "offer_src": str(d.ips.r1_lan2.ip),
            "server": str(d.ips.srv1.ip),
            "choice": "le champ giaddr",
        }
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Relais DHCP pour lan2"),
            hash="a759c0c41d200f03",
            description=tr("""
Le réseau `lan2` (`{lan2}`) n'a pas de serveur DHCP. Essayez `dhclient -v eth0` sur `m3` en
capturant sur `m3` puis sur `m1` : les diffusions de `m3` ne sortent pas de `lan2`
(interrompez `dhclient` avec Ctrl-C puis arrêtez-le complètement avec `dhclient -r eth0`).
C'est `srv1` qui servira `lan2`, à travers un relais installé sur `r1` :

1. sur `srv1`, ajoutez le réseau `lan2` : plage dynamique de `{c_min}` à `{c_max}`, routeur
   par défaut `{router}`, et une réservation donnant toujours **`{m4}`** à `m4` ;
2. sur `r1`, configurez et lancez le relais `isc-dhcp-relay` vers `srv1`
   (`{srv1}`). `r1` ne doit pas devenir serveur DHCP ;
3. sur `m3` et `m4` : configuration persistante, `ifup eth0`, vérifications (`ping srv0`).

Observez l'échange complet : capture sur `m3` (côté client) et capture sur `m1` ou `srv1`
(côté serveur : `lan1` montre les messages échangés entre `r1` et `srv1`). Repérez le
champ `Gateway-IP` et regardez dans le journal de `srv1` comment la demande est notée.
Le journal de `srv2` signale ces mêmes demandes avec `unknown network segment` : à cause du
concentrateur il voit passer les messages destinés à `srv1`, mais il ne connaît pas `lan2`.
""").format(
                lan2=d.nets.lan2,
                c_min=d.ips.c_min.ip,
                c_max=d.ips.c_max.ip,
                router=d.ips.r1_lan2.ip,
                m4=d.ips.m4.ip,
                srv1=d.ips.srv1.ip,
            )
            + hint(tr("""
**Indice 1.** La section @@ref:relay@@ décrit le relais : ce qu'il fait des diffusions des
clients, ce dont le serveur a besoin pour servir un réseau distant, et le fichier
`/etc/default/isc-dhcp-relay`.
"""))
            + hint(tr("""
**Indice 2.**

- Sur `r1`, `eth0` est sur `lan0`, `eth1` sur `lan1` et `eth2` sur `lan2` (table de la première
  question).
- Le relais doit écouter sur l'interface des clients **et** sur celle par où arrivent les réponses
  de `srv1`. Dans `SERVERS`, écrivez l'adresse IP de `srv1` donnée par l'énoncé plutôt que son nom :
  c'est cette adresse que l'évaluation cherche dans la ligne de commande de `dhcrelay`.
- `systemctl` annonce le relais actif même quand `dhcrelay` a refusé de démarrer : vérifiez avec
  `ps -C dhcrelay -o pid,args`. Pour voir passer les messages, arrêtez le service et lancez le
  relais au premier plan (`dhcrelay -d …`, Ctrl-C pour l'arrêter), puis relancez le service.
- Sur `srv1`, le réseau `lan2` a besoin de son bloc `subnet`, avec son propre `option routers` ;
  `srv1` joint déjà `lan2` par sa route par défaut.
- Sur `m3`, arrêtez le `dhclient` de l'essai (`dhclient -r eth0`) avant `ifup eth0`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv1`, à ajouter à `/etc/dhcp/dhcpd.conf` :

```
subnet {net} netmask {mask} {{
    range {c_min} {c_max};
    option routers {router};
}}

host m4 {{
    hardware ethernet <adresse MAC de eth0 sur m4>;
    fixed-address {m4};
}}
```

Sur `r1`, dans `/etc/default/isc-dhcp-relay` : `SERVERS="{srv1}"` et `INTERFACES="eth1 eth2"`.
Relancez les deux services.
""").format(
                net=d.nets.lan2.network_address,
                mask=d.nets.lan2.netmask,
                c_min=d.ips.c_min.ip,
                c_max=d.ips.c_max.ip,
                router=d.ips.r1_lan2.ip,
                m4=d.ips.m4.ip,
                srv1=d.ips.srv1.ip,
            ), level=3)
            + instructor(
                tr("""
**Solution.** À ajouter à `/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay` et `ps -C dhcrelay -o pid,args`. Sur `m3` et `m4` :
`/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- Le relais écoute sur `eth2` (les clients) **et** sur `eth1` (les réponses de `srv1`). Conviennent
  aussi `INTERFACES=""` seul (toutes les interfaces) ou avec `OPTIONS="-id eth2 -iu eth1"` ; avec
  `INTERFACES="eth2"`, les demandes partent mais les réponses sont perdues.
- Évaluation du relais : un processus `dhcrelay` lancé vers l'adresse `{srv1}` (un nom dans `SERVERS`
  n'est pas reconnu), pas de `dhcpd` sur `r1`, et sur `lan2` une offre de `srv1` portant
  `giaddr` = `{giaddr}`.
- Journal de `srv1` : une demande relayée est notée `via {giaddr}` au lieu de `via eth0`.
- `srv1` joint déjà `lan2` par sa route par défaut (`r1`) : aucune route à ajouter.
""").format(
                    conf="\n".join(
                        self.net_scheme._solution_lan2_subnet(failover=False)
                        + [""]
                        + self.net_scheme._solution_host("m4")
                    ),
                    relay=render_dhcp_relay(
                        self.net_scheme._solution_relay(part=6)
                    ).strip(),
                    srv1=d.ips.srv1.ip,
                    giaddr=d.ips.r1_lan2.ip,
                )
            )
            + tr("""
**Messages relayés.**

- valeur du champ `giaddr` (`Gateway-IP`) des messages relayés pour `m3` : @@{giaddr:[0-9.]+}@@
- adresse IP **source** du `DHCPOFFER` tel que `m3` le reçoit : @@{offer_src:[0-9.]+}@@
- adresse du serveur DHCP enregistrée dans le bail de `m3` (`dhcp-server-identifier`) :
  @@{server:[0-9.]+}@@
- `srv1` choisit le réseau (`subnet`) dans lequel prendre l'adresse d'après :
  @@{choice:>l'adresse MAC du client|l'interface de réception|le champ giaddr|le nom du client}@@
""")
            + hint(tr("""
**Indice 1.** Dans `tcpdump -v`, le champ `giaddr` s'affiche `Gateway-IP` ; l'adresse source d'un
message est au début de sa ligne IP dans la capture sur `m3`. Le serveur inscrit dans le bail est
l'option `dhcp-server-identifier` de `/var/lib/dhcp/dhclient.eth0.leases` sur `m3`. La dernière
question est traitée dans la section @@ref:relay@@ (ce que fait le serveur).
"""))
            + instructor(
                tr("""
**Réponses.**

- `giaddr` : `{giaddr}`, l'adresse de `r1` sur `lan2`
- adresse source de l'offre : `{offer_src}`, c'est le relais qui la remet à `m3`
- serveur inscrit dans le bail : `{server}` (`srv1` ; l'adresse de `srv2` est acceptée aussi, pour une
  réponse donnée après la partie 7)
- `srv1` choisit le réseau d'après {choice}
""").format(**q6_answers)
            ),
            cheat_answers={"final": q6_answers},
        )
        relay_to_srv1 = relay_running and str(d.ips.srv1.ip) in relay["servers"]
        self.add_grade_element(
            title=no_tr("relais_processus"),
            max_grade=2,
            grade_part=part6,
            grade=2 * int(relay_to_srv1 and dhcpd_ifaces["r1"] is None),
            description=tr(
                "dhcrelay tourne sur r1 vers srv1 (et r1 n'est pas serveur DHCP)"
            ),
        )
        via_relay = every(lan2_dyn["srv1"], lambda r: r.giaddr == d.ips.r1_lan2.ip)
        self.add_grade_element(
            title=no_tr("relais_offre"),
            max_grade=2,
            grade_part=part6,
            grade=2 * int(via_relay),
            description=tr(
                "srv1 répond sur lan2 à travers le relais (giaddr {giaddr})"
            ).format(giaddr=d.ips.r1_lan2.ip),
        )
        self.add_grade_element(
            title=no_tr("relais_plage"),
            max_grade=2,
            grade_part=part6,
            grade=2
            * int(
                every(
                    lan2_dyn["srv1"],
                    lambda r: _in_range(r.yiaddr, d.ips.c_min, d.ips.c_max),
                )
            ),
            description=tr(
                "adresse proposée sur lan2 dans la plage {c_min} – {c_max}"
            ).format(c_min=d.ips.c_min.ip, c_max=d.ips.c_max.ip),
        )
        self.add_grade_element(
            title=no_tr("relais_routeur"),
            max_grade=1,
            grade_part=part6,
            grade=int(
                every(
                    lan2_dyn["srv1"],
                    lambda r: (
                        r.subnet_mask == d.nets.lan2.netmask
                        and r.routers == [d.ips.r1_lan2.ip]
                    ),
                )
            ),
            description=tr("masque et routeur par défaut proposés sur lan2"),
        )
        self.add_grade_element(
            title=no_tr("relais_m3_adresse"),
            max_grade=2,
            grade_part=part6,
            grade=2 * int(has_address("m3", d.ips.c_min, d.ips.c_max, d.ips.r1_lan2)),
            description=tr(
                "m3 a obtenu par DHCP une adresse dynamique de lan2 et sa route par défaut"
            ),
        )
        m3_reach = all([ping("m3", d.ips.srv0), resolves("m3", "srv0", d.ips.srv0)])
        self.add_grade_element(
            title=no_tr("relais_m3_acces"),
            max_grade=1,
            grade_part=part6,
            grade=int(m3_reach),
            description=tr("m3 joint srv0 et résout son nom"),
        )
        self.add_grade_element(
            title=no_tr("relais_m4_reservation"),
            max_grade=1,
            grade_part=part6,
            grade=int(every(lan2_fixed["srv1"], lambda r: r.yiaddr == d.ips.m4.ip)),
            description=tr("srv1 propose {m4} à l'adresse MAC de m4").format(
                m4=d.ips.m4.ip
            ),
        )
        self.add_grade_element(
            title=no_tr("relais_m4_adresse"),
            max_grade=1,
            grade_part=part6,
            grade=int(has_address("m4", d.ips.m4, d.ips.m4, d.ips.r1_lan2)),
            description=tr("m4 a obtenu {m4} par DHCP").format(m4=d.ips.m4.ip),
        )
        self.add_grade_element(
            title=no_tr("relais_persistant"),
            max_grade=1,
            grade_part=part6,
            grade=int(client["m3"]["persistent"] and client["m4"]["persistent"]),
            description=tr("configuration persistante de m3 et m4"),
        )
        self.add_grade_element(
            title=no_tr("relais_giaddr"),
            max_grade=1,
            grade_part=part6,
            grade=int(
                _same_ip(q6.get("giaddr"), d.ips.r1_lan2.ip)
                and _same_ip(q6.get("offer_src"), d.ips.r1_lan2.ip)
            ),
            description=tr("giaddr et adresse source de l'offre reçue par m3"),
        )
        self.add_grade_element(
            title=no_tr("relais_questions"),
            max_grade=1,
            grade_part=part6,
            grade=int(
                _norm(q6.get("server")) in (str(srv_ip["srv1"]), str(srv_ip["srv2"]))
                and "giaddr" in _norm(q6.get("choice"))
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr(
                "identifiant du serveur dans le bail de m3 et choix du réseau par le serveur"
            ),
        )

        # =====================================================================
        # Partie 7 — Failover
        # =====================================================================
        part7 = self.add_grade_part(
            no_tr("partie7"), tr("Partie 7 — Failover pour lan2")
        )
        q7_answers = {"first_lease": str(d.mclt), "responders": "1"}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Failover pour lan2"),
            hash="ebe7e824a52eb2fd",
            description=tr("""
`lan2` ne dépend encore que de `srv1`. Plutôt que de découper sa plage, faites
partager **la même plage** (`{c_min}` à `{c_max}`) à `srv1` et `srv2` par le protocole
**failover** (voir l'onglet Informations, section @@ref:servers@@) :

1. sur `srv1` (**primaire**) et `srv2` (**secondaire**), déclarez la relation
   `failover peer` avec le port 647 des deux côtés, `load balance max seconds 3`, et sur le
   primaire `mclt {mclt}` et `split 128` ;
2. sur les deux serveurs, déclarez le réseau `lan2` avec la plage placée dans un `pool`
   rattaché à cette relation, le routeur `{router}` et la réservation de `m4`. La
   configuration de `lan1` (plages disjointes) ne change pas ;
3. relancez les deux serveurs et attendez `Both servers normal` dans leurs journaux ;
4. sur `r1`, faites suivre les demandes aux **deux** serveurs (dans cette maquette `srv2`
   voit déjà passer les demandes relayées vers `srv1`, à cause du concentrateur ; sur un
   réseau commuté réel il ne les recevrait que grâce à cette configuration).

Essais : redemandez un bail sur `m3` (`ifdown eth0` puis `ifup eth0`) en capturant sur
`m3`, notez la durée du bail, puis celle obtenue au premier renouvellement. Arrêtez `srv1`
et vérifiez que `m3` obtient toujours une adresse ; **relancez `srv1`**.
""").format(
                c_min=d.ips.c_min.ip,
                c_max=d.ips.c_max.ip,
                mclt=d.mclt,
                router=d.ips.r1_lan2.ip,
            )
            + hint(tr("""
**Indice 1.** La section @@ref:servers@@ (failover) donne un exemple complet : la relation
`failover peer`, déclarée sur les deux serveurs, et le `pool` qui s'y rattache dans le bloc
`subnet` ; elle explique aussi le MCLT et les états de la relation.
"""))
            + hint(tr("""
**Indice 2.**

- Le bloc `failover peer` n'est pas le même sur les deux serveurs : `primary;` sur `srv1`,
  `secondary;` sur `srv2`, et `address` (ce serveur) et `peer address` (l'autre) sont échangées.
- `mclt` et `split` ne s'écrivent que sur le primaire : sur le secondaire, `dhcpd` refuse `split`
  (`secondary may not define load balance settings`).
- Les deux serveurs déclarent le même `pool` : même nom de relation, même plage ; la réservation
  de `m4` est elle aussi sur les deux.
- Les blocs de `lan1` ne changent pas.
- Après les deux redémarrages, attendez `Both servers normal` dans le journal
  (`journalctl -u isc-dhcp-server -f`) ; l'état de la relation est aussi noté dans
  `/var/lib/dhcp/dhcpd.leases` (`failover peer … state`).
- Sur `r1`, `SERVERS` contient les deux adresses ; relancez le relais.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv1`, hors de tout bloc :

```
failover peer "{name}" {{
    primary;
    address {srv1};
    port 647;
    peer address {srv2};
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt {mclt};
    split 128;
}}
```

Sur `srv2`, le même bloc avec `secondary;`, `address {srv2}` et `peer address {srv1}`, sans `mclt`
ni `split`. Sur les deux serveurs, le bloc `subnet` de `lan2` (à ajouter sur `srv2`, avec le bloc
`host` de `m4`) a, à la place de sa ligne `range` :

```
pool {{
    failover peer "{name}";
    deny dynamic bootp clients;
    range {c_min} {c_max};
}}
```

Sur `r1` : `SERVERS="{srv1} {srv2}"`.
""").format(
                name=FAILOVER_NAME,
                srv1=d.ips.srv1.ip,
                srv2=d.ips.srv2.ip,
                mclt=d.mclt,
                c_min=d.ips.c_min.ip,
                c_max=d.ips.c_max.ip,
            ), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/dhcp/dhcpd.conf` de `srv1` (primaire) :

```
{conf1}
```

et de `srv2` (secondaire) :

```
{conf2}
```

puis `systemctl restart isc-dhcp-server` sur les deux serveurs. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay`.

- Partis de fichiers de baux vides (c'est ce que fait l'état `final`), les deux serveurs sont en état
  `normal` en quelques secondes. L'évaluation lit cet état dans `dhcpd.leases`
  (`failover peer "{failover}" state`) et demande que `dhcpd.conf` contienne au moins deux lignes
  `failover peer` : la déclaration et le `pool`.
- Premier bail de `m3` : {mclt} s, le MCLT ; dès le premier renouvellement, {default_lease} s.
- En état `normal`, un seul serveur répond à un client donné, choisi d'après son adresse MAC. La sonde
  annonce un champ `secs` supérieur à `load balance max seconds` : les deux serveurs lui répondent,
  chacun avec une adresse de sa part de la plage et un bail de {mclt} s.
- La configuration de `lan1` ne change pas : les parties 2 à 6 gardent leurs points.
""").format(
                    conf1=self.net_scheme._solution_dhcpd_conf("srv1").strip(),
                    conf2=self.net_scheme._solution_dhcpd_conf("srv2").strip(),
                    relay=render_dhcp_relay(self.net_scheme._solution_relay()).strip(),
                    failover=FAILOVER_NAME,
                    mclt=d.mclt,
                    default_lease=d.default_lease,
                )
            )
            + tr("""
**Failover.**

- durée en secondes du **premier** bail accordé à `m3` après la mise en place du failover :
  @@{first_lease:[0-9]+}@@
- nombre de serveurs **différents** qui répondent au `DHCPDISCOVER` de `m3` quand les deux
  sont en état `normal` : @@{responders:>0|1|2}@@
""")
            + hint(tr("""
**Indice 1.** La durée d'un bail est l'option `Lease-Time` du `DHCPACK` dans la capture sur `m3`
(ou `option dhcp-lease-time` dans `/var/lib/dhcp/dhclient.eth0.leases`) : comparez la première à
celle d'un renouvellement et aux paramètres du bloc `failover peer`. Pour la seconde question,
comptez les `Server-ID` différents des `DHCPOFFER` qui répondent au premier `DHCPDISCOVER` de
`m3`.
"""))
            + instructor(
                tr("""
**Réponses.** premier bail de `{first_lease}` s, le MCLT ; `{responders}` seul serveur répond à `m3`.
""").format(**q7_answers)
            ),
            cheat_answers={"final": q7_answers},
        )
        failover_normal = [
            _int(failover_conf[s], 0) >= 2
            and any(
                st.get("my_state") == "normal" and st.get("partner_state") == "normal"
                for st in failover_state[s].values()
            )
            for s in SERVERS
        ]
        self.add_grade_element(
            title=no_tr("failover_etat"),
            max_grade=3,
            grade_part=part7,
            grade=3 * int(all(failover_normal)),
            description=tr(
                "relation failover déclarée et en état normal sur srv1 et srv2"
            ),
        )
        # The probe announces a high `secs`, above `load balance max seconds`: both peers
        # answer, each with an address of its own share of the pool and an MCLT-long lease.
        shared_pool = all(
            every(
                lan2_dyn[s],
                lambda r: (
                    _in_range(r.yiaddr, d.ips.c_min, d.ips.c_max)
                    and r.giaddr == d.ips.r1_lan2.ip
                    and r.lease_time == d.mclt
                ),
            )
            for s in SERVERS
        )
        distinct = not (
            {r.yiaddr for r in lan2_dyn["srv1"]} & {r.yiaddr for r in lan2_dyn["srv2"]}
        )
        self.add_grade_element(
            title=no_tr("failover_offres"),
            max_grade=2,
            grade_part=part7,
            grade=2 * int(shared_pool and distinct),
            description=tr(
                "srv1 et srv2 servent la plage de lan2 en failover (bail limité au MCLT)"
            ),
        )
        self.add_grade_element(
            title=no_tr("failover_relais"),
            max_grade=1,
            grade_part=part7,
            grade=int(
                relay_running
                and all(str(srv_ip[s]) in relay["servers"] for s in SERVERS)
            ),
            description=tr(
                "le relais fait suivre les demandes à srv1 et à srv2"
            ),
        )
        self.add_grade_element(
            title=no_tr("failover_m4_reservation"),
            max_grade=1,
            grade_part=part7,
            grade=int(every(lan2_fixed["srv2"], lambda r: r.yiaddr == d.ips.m4.ip)),
            description=tr(
                "srv2 propose aussi {m4} à l'adresse MAC de m4"
            ).format(m4=d.ips.m4.ip),
        )
        self.add_grade_element(
            title=no_tr("failover_questions"),
            max_grade=1,
            grade_part=part7,
            grade=int(
                _int(q7.get("first_lease")) == d.mclt
                and _norm(q7.get("responders")) == "1"
            ),
            scope=params.EXO_EVAL_SCOPE,
            description=tr(
                "durée du premier bail et nombre de serveurs qui répondent"
            ),
        )
_TRANSLATIONS = {
    'en': {
        """

### @@sec@@ Utiliser `tcpdump`

```
tcpdump -n -e -v -i eth0 port 67 or port 68
```

affiche pour chaque message les adresses MAC et IP, puis le contenu DHCP : `Your-IP`
(adresse proposée), `Gateway-IP` (`giaddr`), `Client-Ethernet-Address`, et les options
(`DHCP-Message` donne le type du message). Ouvrez un second terminal sur la machine pour
laisser la capture tourner pendant vos essais. Début d'un message (extrait simplifié) :

```
02:53:52:aa:bb:cc > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 342: (tos 0x10, ttl 128, …)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:53:52:aa:bb:cc, length 300, xid 0x6b3f2a1c
          Client-Ethernet-Address 02:53:52:aa:bb:cc
          Vendor-rfc1048 Extensions
            DHCP-Message (53), length 1: Discover
            Hostname (12), length 2: "m0"
            Parameter-Request (55), length 13:
              Subnet-Mask (1), BR (28), Time-Zone (2), Default-Gateway (3), …
```

### @@sec@@ Utiliser `tshark`

`tshark`, la version en ligne de commande de Wireshark, résume chaque
trame en une ligne, avec son type et son identifiant de transaction :

```
tshark -n -i eth0 -f "port 67 or port 68"
```

```
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x6b3f2a1c
    2   1.001234     10.0.0.1 → 10.0.0.23    DHCP 342 DHCP Offer    - Transaction ID 0x6b3f2a1c
```

`-f` prend un *filtre de capture*, dans la syntaxe de `tcpdump` ; `-Y` un *filtre d'affichage*,
qui utilise les noms de champs de Wireshark : `-Y dhcp` (tous les messages DHCP),
`-Y "dhcp.option.dhcp == 2"` (les offres seulement). `-V` affiche le décodage complet de chaque
message, `-O dhcp` seulement sa partie DHCP, chaque champ étant nommé en clair (extrait d'une offre) :

```
Dynamic Host Configuration Protocol (Offer)
    Message type: Boot Reply (2)
    Transaction ID: 0x6b3f2a1c
    Your (client) IP address: 10.0.0.23
    Relay agent IP address: 0.0.0.0
    Client MAC address: 02:53:52:aa:bb:cc
    Option: (53) DHCP Message Type (Offer)
    Option: (54) DHCP Server Identifier (10.0.0.1)
    Option: (51) IP Address Lease Time
        IP Address Lease Time: (600s) 10 minutes
```

Enfin `-T fields -e <champ>` n'affiche que les champs demandés, un message par ligne, séparés
par des tabulations :

```
tshark -n -i eth0 -f "port 67 or port 68" -T fields -e dhcp.option.dhcp -e dhcp.hw.mac_addr \\
       -e dhcp.ip.your -e dhcp.ip.relay -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

| ce que l'on cherche | où le lire dans `tcpdump` | champ Wireshark (`tshark -Y`, `-e`) |
|---------------------|---------------------------|-------------------------------------|
| adresses MAC source et destination | début de la première ligne (option `-e`) | `eth.src`, `eth.dst` |
| adresses IP et ports | `0.0.0.0.68 > 255.255.255.255.67` : le dernier nombre de chaque côté est le port UDP | `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport` |
| sens du message | `Request` (venant d'un client) ou `Reply` (venant d'un serveur) | `dhcp.type` : 1 (requête) ou 2 (réponse) |
| type du message | option `DHCP-Message` | `dhcp.option.dhcp` : 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK |
| adresse attribuée | `Your-IP` | `dhcp.ip.your` |
| passage par un relais | `Gateway-IP` | `dhcp.ip.relay` |
| serveur qui répond, ou serveur retenu par le client | option `Server-ID` | `dhcp.option.dhcp_server_id` |
| durée du bail | option `Lease-Time` | `dhcp.option.ip_address_lease_time` (en secondes) |
""": """

### @@sec@@ Using `tcpdump`

```
tcpdump -n -e -v -i eth0 port 67 or port 68
```

shows for every message the MAC and IP addresses, then the DHCP content: `Your-IP` (proposed
address), `Gateway-IP` (`giaddr`), `Client-Ethernet-Address`, and the options (`DHCP-Message`
gives the type of the message). Open a second terminal on the machine to let the capture run
during your tests. Beginning of a message (simplified extract):

```
02:53:52:aa:bb:cc > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 342: (tos 0x10, ttl 128, …)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:53:52:aa:bb:cc, length 300, xid 0x6b3f2a1c
          Client-Ethernet-Address 02:53:52:aa:bb:cc
          Vendor-rfc1048 Extensions
            DHCP-Message (53), length 1: Discover
            Hostname (12), length 2: "m0"
            Parameter-Request (55), length 13:
              Subnet-Mask (1), BR (28), Time-Zone (2), Default-Gateway (3), …
```

### @@sec@@ Using `tshark`

`tshark`, the command-line version of Wireshark, summarises each frame on one line, with its
type and its transaction identifier:

```
tshark -n -i eth0 -f "port 67 or port 68"
```

```
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x6b3f2a1c
    2   1.001234     10.0.0.1 → 10.0.0.23    DHCP 342 DHCP Offer    - Transaction ID 0x6b3f2a1c
```

`-f` takes a *capture filter*, in the syntax of `tcpdump`; `-Y` a *display filter*, which uses
the field names of Wireshark: `-Y dhcp` (every DHCP message), `-Y "dhcp.option.dhcp == 2"`
(the offers only). `-V` shows the full decoding of each message, `-O dhcp` only its DHCP part,
every field being named in clear (extract of an offer):

```
Dynamic Host Configuration Protocol (Offer)
    Message type: Boot Reply (2)
    Transaction ID: 0x6b3f2a1c
    Your (client) IP address: 10.0.0.23
    Relay agent IP address: 0.0.0.0
    Client MAC address: 02:53:52:aa:bb:cc
    Option: (53) DHCP Message Type (Offer)
    Option: (54) DHCP Server Identifier (10.0.0.1)
    Option: (51) IP Address Lease Time
        IP Address Lease Time: (600s) 10 minutes
```

Finally `-T fields -e <field>` prints only the requested fields, one message per line,
separated by tabs:

```
tshark -n -i eth0 -f "port 67 or port 68" -T fields -e dhcp.option.dhcp -e dhcp.hw.mac_addr \\
       -e dhcp.ip.your -e dhcp.ip.relay -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

| what to look for | where to read it in `tcpdump` | Wireshark field (`tshark -Y`, `-e`) |
|------------------|-------------------------------|-------------------------------------|
| source and destination MAC addresses | start of the first line (option `-e`) | `eth.src`, `eth.dst` |
| IP addresses and ports | `0.0.0.0.68 > 255.255.255.255.67`: the last number on each side is the UDP port | `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport` |
| direction of the message | `Request` (from a client) or `Reply` (from a server) | `dhcp.type`: 1 (request) or 2 (reply) |
| type of the message | option `DHCP-Message` | `dhcp.option.dhcp`: 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK |
| assigned address | `Your-IP` | `dhcp.ip.your` |
| passage through a relay | `Gateway-IP` | `dhcp.ip.relay` |
| server that answers, or server chosen by the client | option `Server-ID` | `dhcp.option.dhcp_server_id` |
| lease time | option `Lease-Time` | `dhcp.option.ip_address_lease_time` (in seconds) |
""",
        """

DHCP ne comporte **aucune authentification** : le client fait confiance au premier serveur qui
lui répond, et le serveur à l'adresse MAC que le client annonce. Cela permet de multiples attaques :

- **Serveur pirate** (*rogue DHCP server*) : n'importe quelle machine du réseau peut répondre
  aux `DHCPDISCOVER`. Ainsi un attaquant qui s'annonce comme routeur par défaut ou comme serveur DNS
  voit passer ou détourne tout le trafic de ses victimes.
- **Épuisement de la plage** (*DHCP starvation*) : un attaquant demande des baux sous des
  milliers d'adresses MAC inventées, jusqu'à vider la plage : les vraies machines n'obtiennent
  plus rien.
- **Usurpation** : en prenant l'adresse MAC d'une machine, un attaquant obtient l'adresse qui lui est
  réservée.
""": """

DHCP has **no authentication at all**: the client trusts the first server that answers it, and
the server trusts the MAC address the client announces. This allows many attacks:

- **Rogue server** (*rogue DHCP server*): any machine of the network can answer the
  `DHCPDISCOVER`s. An attacker who announces itself as the default router or as the DNS server
  thus watches or hijacks all the traffic of its victims.
- **Pool exhaustion** (*DHCP starvation*): an attacker requests leases under thousands of
  made-up MAC addresses until the range is empty: the real machines get nothing any more.
- **Spoofing**: by taking the MAC address of a machine, an attacker obtains the address
  reserved for it.
""",
        """

L'adresse n'est pas donnée mais **allouée temporairement** : le bail a une durée (option 51) au terme de
laquelle le client doit cesser d'utiliser l'adresse s'il n'a pas obtenu de prolongation.

```
  obtention            T1 = 50 %                 T2 = 87,5 %      expiration
  |------------------------|--------------------------|----------------|
  | bail en cours          | renouvellement :         | rattachement : |
  | (rien n'est émis)      | DHCPREQUEST en unicast   | DHCPREQUEST    |
  |                        | au serveur du bail       | diffusé        |
```

- **à T1**, la moitié du bail : le client demande la prolongation par un `DHCPREQUEST` envoyé
  **en unicast au serveur qui a accordé le bail** ; celui-ci répond par un `DHCPACK` et le bail
  repart pour une durée entière. Il n'y a ni `DHCPDISCOVER` ni `DHCPOFFER` ;
- **à T2**, 87,5 % du bail, si ce serveur n'a pas répondu : le client **diffuse** son
  `DHCPREQUEST`, pour que n'importe quel serveur du réseau puisse prolonger le bail ;
- **à l'expiration** : le client retire l'adresse de son interface et reprend tout depuis le
  `DHCPDISCOVER`.

En fonctionnement normal un bail est donc prolongé bien avant son terme et la machine garde la
même adresse indéfiniment : elle ne la perd que si aucun serveur ne lui répond pendant toute la
seconde moitié du bail.

### @@sec@@ Libération, redémarrage, changement de réseau

- **Libération** : un client qui s'arrête proprement envoie un `DHCPRELEASE` et le serveur peut
  réattribuer l'adresse aussitôt. Un client éteint brutalement n'envoie rien : son adresse reste
  immobilisée jusqu'à l'expiration du bail.
- **Redémarrage** : un client qui a gardé la trace d'un bail encore valide ne repart pas du
  `DHCPDISCOVER`, il diffuse directement un `DHCPREQUEST` pour son ancienne adresse. Si elle
  convient toujours, le serveur répond `DHCPACK`.
- **Changement de réseau** : si l'adresse redemandée n'appartient pas au réseau où le client se
  trouve maintenant (cas d'un téléphone ou d'un ordinateur portable déplacé), un serveur répond `DHCPNAK` ; le client abandonne cette adresse et recommence par un
  `DHCPDISCOVER`. Sans ce refus, il attend inutilement avant de s'y résoudre.

### @@sec@@ Éviter les doublons

Pour éviter qu'une adresse de la plage d'allocation du serveur ne soit utilisée par une machine configurée à la main et ensuite attribuée par le serveur
à une deuxième machine, deux garde-fous existent :

- avant de proposer une adresse dynamique, `dhcpd` lui envoie un `ping` et attend une seconde
  (c'est pourquoi une première offre arrive avec une seconde de retard). Si une machine répond,
  l'adresse est mise à l'écart (*abandonnée*) et le client, qui répète sa demande, s'en voit
  proposer une autre ;
- le client peut vérifier de son côté, par une requête ARP, que personne n'utilise l'adresse
  reçue et la refuser par un `DHCPDECLINE`.

### @@sec@@ Durée de bail

On configure la durée du bail proposée par les serveurs DHCP en fonction de l'usage :

- si le bail est court (quelques minutes), les adresses des machines parties sont vite récupérées.
  C'est le cas par exemple des réseaux des lieux publics, où il peut venir plus de machines en une
  journée qu'il n'y a d'adresses disponibles ;
- si le bail est long (plusieurs heures à plusieurs jours), il y a moins de trafic réseau et
  surtout les postes restent fonctionnels malgré une longue panne du serveur.
""": """

The address is not given away but **allocated temporarily**: the lease has a duration (option 51)
at the end of which the client must stop using the address unless it has obtained an extension.

```
  obtained             T1 = 50 %                 T2 = 87.5 %      expiry
  |------------------------|--------------------------|----------------|
  | lease in progress      | renewing:                | rebinding:     |
  | (nothing is sent)      | unicast DHCPREQUEST      | broadcast      |
  |                        | to the lease's server    | DHCPREQUEST    |
```

- **at T1**, half the lease: the client asks for an extension with a `DHCPREQUEST` sent
  **in unicast to the server that granted the lease**; that server answers with a `DHCPACK`
  and the lease starts again for its full duration. There is neither `DHCPDISCOVER` nor
  `DHCPOFFER`;
- **at T2**, 87.5 % of the lease, if that server has not answered: the client **broadcasts**
  its `DHCPREQUEST`, so that any server of the network can extend the lease;
- **at expiry**: the client removes the address from its interface and starts all over again
  from the `DHCPDISCOVER`.

In normal operation a lease is therefore extended well before its end and the machine keeps the
same address indefinitely: it only loses it if no server answers during the whole second half
of the lease.

### @@sec@@ Release, reboot, change of network

- **Release**: a client that shuts down cleanly sends a `DHCPRELEASE` and the server may
  reassign the address at once. A client switched off abruptly sends nothing: its address stays
  tied up until the lease expires.
- **Reboot**: a client that kept track of a still valid lease does not start from the
  `DHCPDISCOVER`, it directly broadcasts a `DHCPREQUEST` for its old address. If that address
  is still suitable, the server answers `DHCPACK`.
- **Change of network**: if the requested address does not belong to the network where the
  client now is (a phone or a laptop that has moved), a server answers `DHCPNAK`; the client
  gives up that address and starts again with a `DHCPDISCOVER`. Without that refusal, it waits
  needlessly before resigning itself to it.

### @@sec@@ Avoiding duplicates

To prevent an address of the server's allocation range from being used by a hand-configured
machine and then assigned by the server to a second machine, two safeguards exist:

- before proposing a dynamic address, `dhcpd` sends it a `ping` and waits one second (this is
  why a first offer arrives one second late). If a machine answers, the address is set aside
  (*abandoned*) and the client, which repeats its request, is offered another one;
- the client can check on its side, with an ARP request, that nobody uses the address it
  received, and refuse it with a `DHCPDECLINE`.

### @@sec@@ Lease time

The lease time offered by the DHCP servers is set according to the use of the network:

- with a short lease (a few minutes), the addresses of the machines that have left are quickly
  recovered. This is the case, for example, of the networks of public places, where more
  machines may come in a day than there are addresses available;
- with a long lease (several hours to several days), there is less network traffic and, above
  all, the workstations keep working through a long outage of the server.
""",
        """

L'option `routers` ne donne au client qu'une **route par défaut**. C'est insuffisant lorsque le
réseau comporte plusieurs routeurs et que le routeur par défaut ne connaît pas tous les réseaux. Dans ce cas le serveur
 DHCP peut distribuer d'autres routes.

| option | code | contenu |
|--------|------|---------|
| `static-routes` | 33 | des routes sans masque, vers des adresses : conçue avant les réseaux sans classe, à éviter |
| routes sans classe (*classless static routes*) | 121 | des routes vers des réseaux de préfixe quelconque ([RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), 2002) : c'est elle qu'on utilise |

### @@sec@@ Le codage de l'option 121

L'option est une suite d'octets. Chaque route s'y écrit : la **longueur du préfixe**, puis les
seuls **octets significatifs** de l'adresse du réseau (ceux que couvre le préfixe), puis les
**quatre octets du routeur**.

| route | codage |
|-------|--------|
| `198.51.100.0/24` par `192.0.2.254` | `24, 198,51,100, 192,0,2,254` |
| `172.16.0.0/12` par `192.0.2.254` | `12, 172,16, 192,0,2,254` |
| `10.0.0.0/8` par `192.0.2.254` | `8, 10, 192,0,2,254` |
| route par défaut par `192.0.2.1` | `0, 192,0,2,1` |

### @@sec@@ Configuration du serveur

`dhcpd` ne connaît pas cette option par son nom : il faut la **déclarer**, une fois et hors de
tout bloc, avant de lui donner une valeur dans le `subnet` concerné.

```
option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;
    option routers 192.0.2.1;
    option rfc3442-classless-static-routes 24, 198,51,100, 192,0,2,254, 0, 192,0,2,1;
}
```

Trois règles :

- **un client qui reçoit l'option 121 ignore l'option `routers`** : la route par défaut doit donc
  figurer **aussi** dans l'option 121. On garde `option routers` pour les clients qui ne
  connaissent pas l'option 121 ;
- les routeurs cités doivent être sur le réseau du client : l'option se place dans le `subnet` de
  ce réseau, pas parmi les options globales ;
- `dhcpd` n'envoie l'option qu'aux clients qui la demandent (option 55), ce que fait `dhclient`.

Le nom donné à l'option est libre, puisque seul le code 121 voyage. Celui de l'exemple est le nom
qu'emploie `dhclient`.

### @@sec@@ Utilisation par le client

`dhclient` installe les routes reçues **à l'obtention d'un bail**, pas lors d'un simple
renouvellement : après une modification sur le serveur, il faut dedemander un bail (`ifdown eth0` puis
`ifup eth0`).

```
ip route                                             # les routes installées
grep classless /var/lib/dhcp/dhclient.eth0.leases    # l'option reçue
```

Dans le fichier de baux, l'option apparaît telle que le serveur l'a envoyée :

```
  option rfc3442-classless-static-routes 24,198,51,100,192,0,2,254,0,192,0,2,1;
```
""": """

The `routers` option only gives the client a **default route**. That is not enough when the
network has several routers and the default router does not know every network. The DHCP
server can then distribute other routes.

| option | code | content |
|--------|------|---------|
| `static-routes` | 33 | routes without a mask, to addresses: designed before classless networks, to be avoided |
| classless static routes | 121 | routes to networks of any prefix length ([RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), 2002): the one to use |

### @@sec@@ Encoding of option 121

The option is a sequence of bytes. Each route is written as: the **prefix length**, then only
the **significant bytes** of the network address (those covered by the prefix), then the
**four bytes of the router**.

| route | encoding |
|-------|----------|
| `198.51.100.0/24` via `192.0.2.254` | `24, 198,51,100, 192,0,2,254` |
| `172.16.0.0/12` via `192.0.2.254` | `12, 172,16, 192,0,2,254` |
| `10.0.0.0/8` via `192.0.2.254` | `8, 10, 192,0,2,254` |
| default route via `192.0.2.1` | `0, 192,0,2,1` |

### @@sec@@ Server configuration

`dhcpd` does not know this option by name: it must be **declared**, once and outside any
block, before it is given a value in the `subnet` concerned.

```
option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;
    option routers 192.0.2.1;
    option rfc3442-classless-static-routes 24, 198,51,100, 192,0,2,254, 0, 192,0,2,1;
}
```

Three rules:

- **a client that receives option 121 ignores the `routers` option**: the default route must
  therefore **also** appear in option 121. `option routers` is kept for the clients that do not
  know option 121;
- the routers named must be on the client's network: the option goes in the `subnet` of that
  network, not among the global options;
- `dhcpd` only sends the option to the clients that ask for it (option 55), which `dhclient` does.

The name given to the option is free, since only the code 121 travels. The one of the example
is the name `dhclient` uses.

### @@sec@@ Use by the client

`dhclient` installs the routes received **when it obtains a lease**, not on a mere renewal:
after a change on the server, a lease must be requested again (`ifdown eth0` then `ifup eth0`).

```
ip route                                             # the routes installed
grep classless /var/lib/dhcp/dhclient.eth0.leases    # the option received
```

In the lease file, the option appears as the server sent it:

```
  option rfc3442-classless-static-routes 24,198,51,100,192,0,2,254,0,192,0,2,1;
```
""",
        """

Pour communiquer en IPv4, une machine a besoin de multiples informations : son **adresse IP**,
le **masque** de son réseau, l'adresse du **routeur par défaut** (et éventuellement
les autres routes statiques nécessaires). et celle d'un **serveur DNS**.
Les saisir à la main est fastidieux et de fait impossible dans le cas de portables qui se connectent
à différents réseaux ou dès que le parc de machines considéré atteint une certaine taille.

**DHCP** automatise cette configuration : un serveur DHCP fournit ces informations sur demande aux clients
DHCP et s'assure qu'une adresse IP n'est allouée qu'à une machine à la fois.

Le serveur peut également fournir d'autres informations au client comme par exemple son nom (*hostname*), les adresses des serveurs de synchronisation du temps (NTP).

Un serveur peut attribuer une adresse de deux façons :

- **adresse dynamique** : l'adresse est prise dans une plage et **allouée pour une durée limitée** (durée du *bail*). Rendue ou expirée, 
elle pourra être attribuée à une autre machine.
- **adresse fixe** (*réservation*) : l'administrateur a associé une adresse à une machine
  précise, identifiée par l'adresse MAC de son interface réseau.

DHCP a été créé en 1993. Il prolonge **BOOTP** (1985), conçu pour démarrer des stations sans disque,
dont il garde le format de message et les ports UDP : c'est pourquoi les outils de capture
parlent de `BOOTP/DHCP`. 

Textes de référence actuels (en anglais) : [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (le protocole, 1997),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (les options, 1997),
[RFC 3046](https://www.rfc-editor.org/rfc/rfc3046) (l'option ajoutée par les relais, 2001).
""": """

To communicate over IPv4, a machine needs several pieces of information: its **IP address**,
the **mask** of its network, the address of its **default router** (and possibly the other
static routes it needs) and that of a **DNS server**.
Entering them by hand is tedious, and in practice impossible for laptops that connect to
different networks, or as soon as the number of machines reaches a certain size.

**DHCP** automates this configuration: a DHCP server supplies this information on demand to DHCP
clients and makes sure that an IP address is allocated to only one machine at a time.

The server can also give the client other information, such as its name (*hostname*) or the
addresses of the time synchronisation servers (NTP).

A server can assign an address in two ways:

- **dynamic address**: the address is taken from a range and **allocated for a limited time**
  (the duration of the *lease*). Once returned or expired, it may be assigned to another machine.
- **fixed address** (*reservation*): the administrator has associated an address with one
  particular machine, identified by the MAC address of its network interface.

DHCP was created in 1993. It extends **BOOTP** (1985), designed to boot diskless workstations,
and keeps its message format and UDP ports: this is why capture tools speak of `BOOTP/DHCP`.

Current reference texts: [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (the protocol, 1997),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (the options, 1997),
[RFC 3046](https://www.rfc-editor.org/rfc/rfc3046) (the option added by relays, 2001).
""",
        """

Pour pallier au risque de défaillance d'un serveur DHCP unique sur un réseau, rien
n'interdit d'avoir plusieurs serveurs DHCP sur un réseau : tous reçoivent le `DHCPDISCOVER`,
tous répondent par un `DHCPOFFER`, et le client choisit (en général la première offre). 

On peut les configurer de deux façons :

- avec des **plages disjointes** (*split scope*) : les deux serveurs sont indépendants et ne se
  connaissent pas. Ils ne partagent pas leurs baux : leurs plages dynamiques ne doivent
  donc avoir **aucune adresse commune**, tandis que les options et les réservations doivent
  être **identiques** sur les deux ;
- **failover** : les deux serveurs partagent **la même plage** et se synchronisent par une
  connexion TCP.

### @@sec@@ Plages disjointes

C'est la solution la plus simple, et elle fonctionne avec n'importe quels serveurs. Ses limites :
chaque serveur ne dispose que de sa part des adresses (si l'un tombe, l'autre doit pouvoir
servir seul toutes les machines), toute modification est à reporter à la main sur les deux, et
une machine peut changer d'adresse en changeant de serveur.

### @@sec@@ Failover

La plage est placée dans un `pool` rattaché à une relation `failover peer` déclarée sur les
deux serveurs (l'un `primary`, l'autre `secondary`) :

```
failover peer "lan2" {
    primary;                           # "secondary;" sur l'autre serveur
    address 192.0.2.2;                 # adresse de ce serveur
    port 647;
    peer address 192.0.2.3;            # adresse de l'autre serveur
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt 120;                          # sur le serveur primaire uniquement
    split 128;                         # sur le serveur primaire uniquement
}

subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool {
        failover peer "lan2";
        deny dynamic bootp clients;
        range 198.51.100.100 198.51.100.150;
    }
}
```

| paramètre | rôle |
|-----------|------|
| `address`, `port`, `peer address`, `peer port` | les deux extrémités de la connexion TCP entre les serveurs |
| `max-response-delay` | secondes de silence du partenaire avant de considérer la liaison comme coupée |
| `max-unacked-updates` | nombre de mises à jour qui peuvent rester sans accusé de réception du partenaire |
| `split 128` | répartition des clients entre les serveurs : 128 sur 256, soit moitié-moitié |
| `load balance max seconds` | au-delà de cette attente du client (champ `secs`), les deux serveurs lui répondent |
| `mclt` | *Maximum Client Lead Time* : avance maximale d'un bail sur ce que le partenaire en sait |

En fonctionnement normal (`Both servers normal` dans le journal) les serveurs se
répartissent les clients (`split 128` : moitié-moitié) et un seul répond à un client donné ;
si l'un tombe, l'autre sert tout le monde. Tant qu'un bail n'a pas été confirmé par les deux
serveurs, sa durée est limitée au **MCLT** (*Maximum Client Lead Time*) : le premier bail d'un
client est donc court, et c'est en le renouvelant qu'il obtient la durée normale.

Les adresses libres du `pool` sont réparties entre les deux serveurs (`free` pour le primaire,
`backup` pour le secondaire dans `dhcpd.leases`), si bien que chacun peut encore en attribuer
quand il est seul. L'état de la relation est noté dans le journal et dans `dhcpd.leases` :

| état | situation |
|------|-----------|
| `recover`, `recover-done` | démarrage : les serveurs échangent ce qu'ils savent des baux |
| `normal` | les deux serveurs se voient et se synchronisent |
| `communications-interrupted` | le partenaire ne répond plus : chacun continue avec ses propres adresses libres, les baux étant limités au MCLT |
| `partner-down` | le partenaire est déclaré hors service par l'administrateur : le serveur restant reprend toute la plage |

Les deux serveurs doivent déclarer le même `pool`, et leurs horloges doivent être à la même
heure.
""": """

To guard against the failure of a single DHCP server on a network, nothing forbids having
several DHCP servers on it: all of them receive the `DHCPDISCOVER`, all of them answer with a
`DHCPOFFER`, and the client chooses (usually the first offer).

They can be set up in two ways:

- with **disjoint ranges** (*split scope*): the two servers are independent and do not know
  each other. They do not share their leases: their dynamic ranges must therefore have **no
  address in common**, while the options and the reservations must be **identical** on both;
- **failover**: the two servers share **the same range** and synchronise over a TCP connection.

### @@sec@@ Disjoint ranges

This is the simplest solution, and it works with any servers. Its limits: each server only has
its share of the addresses (if one fails, the other must be able to serve every machine on its
own), every change must be copied by hand to both, and a machine may change address when it
changes server.

### @@sec@@ Failover

The range is placed in a `pool` attached to a `failover peer` relationship declared on both
servers (one `primary`, the other `secondary`):

```
failover peer "lan2" {
    primary;                           # "secondary;" on the other server
    address 192.0.2.2;                 # address of this server
    port 647;
    peer address 192.0.2.3;            # address of the other server
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt 120;                          # on the primary server only
    split 128;                         # on the primary server only
}

subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool {
        failover peer "lan2";
        deny dynamic bootp clients;
        range 198.51.100.100 198.51.100.150;
    }
}
```

| parameter | role |
|-----------|------|
| `address`, `port`, `peer address`, `peer port` | the two ends of the TCP connection between the servers |
| `max-response-delay` | seconds of silence from the partner before the link is considered down |
| `max-unacked-updates` | number of updates that may remain unacknowledged by the partner |
| `split 128` | distribution of the clients between the servers: 128 out of 256, i.e. half and half |
| `load balance max seconds` | beyond this waiting time of the client (`secs` field), both servers answer it |
| `mclt` | *Maximum Client Lead Time*: how far a lease may run ahead of what the partner knows of it |

In normal operation (`Both servers normal` in the journal) the servers share the clients
(`split 128`: half and half) and only one of them answers a given client; if one fails, the
other serves everybody. As long as a lease has not been confirmed by both servers, its duration
is limited to the **MCLT** (*Maximum Client Lead Time*): the first lease of a client is
therefore short, and it is by renewing it that the client gets the normal duration.

The free addresses of the `pool` are shared between the two servers (`free` for the primary,
`backup` for the secondary in `dhcpd.leases`), so that each one can still assign some when it
is alone. The state of the relationship is recorded in the journal and in `dhcpd.leases`:

| state | situation |
|-------|-----------|
| `recover`, `recover-done` | start-up: the servers exchange what they know of the leases |
| `normal` | the two servers see each other and synchronise |
| `communications-interrupted` | the partner no longer answers: each goes on with its own free addresses, the leases being limited to the MCLT |
| `partner-down` | the partner has been declared out of service by the administrator: the remaining server takes over the whole range |

The two servers must declare the same `pool`, and their clocks must show the same time.
""",
        """

Tous les messages ont le même format, hérité de BOOTP : des champs fixes, puis une liste
d'**options**.

| champ | contenu | dans `tcpdump -v` |
|-------|---------|-------------------|
| `op` | sens du message : requête (du client) ou réponse (du serveur) | `Request` / `Reply` |
| `xid` | identifiant de transaction, choisi par le client et recopié par le serveur : il relie les réponses à la demande | `xid` |
| `secs` | secondes écoulées depuis que le client cherche une adresse | `secs` |
| `flags` | drapeau *broadcast* : « répondez-moi en diffusion » | `Flags` |
| `ciaddr` | adresse **actuelle** du client, quand il en a déjà une (renouvellement) | `Client-IP` |
| `yiaddr` | *your address* : l'adresse que le serveur attribue au client | `Your-IP` |
| `siaddr` | serveur à contacter pour un démarrage par le réseau | `Server-IP` |
| `giaddr` | adresse du relais qui a fait suivre la demande (nulle sans relais) | `Gateway-IP` |
| `chaddr` | adresse matérielle (MAC) du client | `Client-Ethernet-Address` |
| `hops` | nombre de relais traversés | `hops` |

`tcpdump` n'affiche que les champs non nuls : pas de `Gateway-IP` sans relais, pas de `Your-IP`
dans un message du client.

Tout le reste voyage dans les options, chacune identifiée par un **code**. Le type du message
est lui-même une option (53) ; le client liste les paramètres qu'il souhaite (option 55) et le
serveur lui renvoie ceux qu'il connaît.

| code | nom dans `dhcpd.conf` et dans les fichiers de baux | contenu | dans `tcpdump -v` |
|------|------|---------|-------------------|
| 1 | `subnet-mask` | masque du réseau | `Subnet-Mask` |
| 3 | `routers` | routeur(s) par défaut | `Default-Gateway` |
| 6 | `domain-name-servers` | serveur(s) DNS | `Domain-Name-Server` |
| 12 | `host-name` | nom de la machine | `Hostname` |
| 15 | `domain-name` | domaine DNS, qui complète les noms courts (`ping srv1`) | `Domain-Name` |
| 28 | `broadcast-address` | adresse de diffusion du réseau | `BR` |
| 33 | `static-routes` | routes vers des adresses, sans masque (section @@ref:routes@@) | `Static-Route` |
| 42 | `ntp-servers` | serveurs de temps | `NTP` |
| 50 | `dhcp-requested-address` | adresse que le client souhaite obtenir | `Requested-IP` |
| 51 | `dhcp-lease-time` | durée du bail, en secondes | `Lease-Time` |
| 53 | `dhcp-message-type` | type du message (`DHCPDISCOVER`, `DHCPOFFER`…) | `DHCP-Message` |
| 54 | `dhcp-server-identifier` | adresse du serveur qui fait l'offre, ou que le client retient | `Server-ID` |
| 55 | `dhcp-parameter-request-list` | liste des options demandées par le client | `Parameter-Request` |
| 58 | `dhcp-renewal-time` | instant T1 (section @@ref:lease@@) | `RN` |
| 59 | `dhcp-rebinding-time` | instant T2 (section @@ref:lease@@) | `RB` |
| 61 | `dhcp-client-identifier` | identifiant du client, quand il n'utilise pas son adresse MAC | `Client-ID` |
| 82 | (ajoutée par un relais) | informations sur le point de raccordement du client | `Agent-Information` |
| 121 | `rfc3442-classless-static-routes` (à déclarer) | routes vers des réseaux, en plus de la route par défaut (section @@ref:routes@@) | `Classless-Static-Route` |
""": """

Every message has the same format, inherited from BOOTP: fixed fields, then a list of
**options**.

| field | content | in `tcpdump -v` |
|-------|---------|-----------------|
| `op` | direction of the message: request (from the client) or reply (from the server) | `Request` / `Reply` |
| `xid` | transaction identifier, chosen by the client and copied by the server: it ties the replies to the request | `xid` |
| `secs` | seconds elapsed since the client started looking for an address | `secs` |
| `flags` | *broadcast* flag: "answer me by broadcast" | `Flags` |
| `ciaddr` | the client's **current** address, when it already has one (renewal) | `Client-IP` |
| `yiaddr` | *your address*: the address the server assigns to the client | `Your-IP` |
| `siaddr` | server to contact for a network boot | `Server-IP` |
| `giaddr` | address of the relay that forwarded the request (zero without a relay) | `Gateway-IP` |
| `chaddr` | hardware (MAC) address of the client | `Client-Ethernet-Address` |
| `hops` | number of relays crossed | `hops` |

`tcpdump` only shows the non-zero fields: no `Gateway-IP` without a relay, no `Your-IP` in a
message from the client.

Everything else travels in the options, each identified by a **code**. The message type is
itself an option (53); the client lists the parameters it wants (option 55) and the server
returns those it knows.

| code | name in `dhcpd.conf` and in the lease files | content | in `tcpdump -v` |
|------|------|---------|-----------------|
| 1 | `subnet-mask` | network mask | `Subnet-Mask` |
| 3 | `routers` | default router(s) | `Default-Gateway` |
| 6 | `domain-name-servers` | DNS server(s) | `Domain-Name-Server` |
| 12 | `host-name` | name of the machine | `Hostname` |
| 15 | `domain-name` | DNS domain, which completes short names (`ping srv1`) | `Domain-Name` |
| 28 | `broadcast-address` | broadcast address of the network | `BR` |
| 33 | `static-routes` | routes to addresses, without a mask (section @@ref:routes@@) | `Static-Route` |
| 42 | `ntp-servers` | time servers | `NTP` |
| 50 | `dhcp-requested-address` | address the client would like to get | `Requested-IP` |
| 51 | `dhcp-lease-time` | lease time, in seconds | `Lease-Time` |
| 53 | `dhcp-message-type` | type of the message (`DHCPDISCOVER`, `DHCPOFFER`…) | `DHCP-Message` |
| 54 | `dhcp-server-identifier` | address of the server making the offer, or chosen by the client | `Server-ID` |
| 55 | `dhcp-parameter-request-list` | list of the options requested by the client | `Parameter-Request` |
| 58 | `dhcp-renewal-time` | time T1 (section @@ref:lease@@) | `RN` |
| 59 | `dhcp-rebinding-time` | time T2 (section @@ref:lease@@) | `RB` |
| 61 | `dhcp-client-identifier` | identifier of the client, when it does not use its MAC address | `Client-ID` |
| 82 | (added by a relay) | information on the client's point of attachment | `Agent-Information` |
| 121 | `rfc3442-classless-static-routes` (must be declared) | routes to networks, in addition to the default route (section @@ref:routes@@) | `Classless-Static-Route` |
""",
        """

Une diffusion n'est jamais routé : un client ne peut pas atteindre un serveur situé
sur un autre réseau. Un **agent relais**, placé sur le routeur, écoute les diffusions des
clients et les retransmet **en unicast** au(x) serveur(s) après avoir inscrit dans le champ
**`giaddr`** du message sa propre adresse sur le réseau du client.

```
   client                relais (routeur)                            serveur
     |                          |                                        |
     |--- DHCPDISCOVER -------->|                                        |
     |    (diffusion)           |--- DHCPDISCOVER ---------------------->|
     |                          |    unicast, giaddr = adresse du relais |
     |                          |<--- DHCPOFFER -------------------------|
     |<--- DHCPOFFER -----------|    envoyé à l'adresse giaddr           |
     |                          |                                        |
     |   puis, par le même chemin : DHCPREQUEST et DHCPACK               |
```

Le serveur :

- choisit le `subnet` (et donc la plage) d'après `giaddr` : il lui faut une déclaration
  `subnet` pour le réseau distant, avec une option `routers` **propre à ce réseau** ;
- répond au relais, à l'adresse `giaddr` (il doit donc avoir une route vers ce réseau) ;
  le relais remet la réponse au client.

Un seul serveur peut ainsi servir tous les réseaux d'un site, sans y avoir d'interface. Les
**renouvellements**, eux, ne passent pas par le relais : le client, qui a désormais une adresse,
écrit directement au serveur, ce qui suppose que le routage fonctionne entre les deux réseaux.
Un relais peut ajouter à la demande l'option 82, qui indique au serveur par où le client est
raccordé. 

Le serveur relais de l'ISC se configure dans `/etc/default/isc-dhcp-relay` :

```
SERVERS="192.0.2.2"          # adresse(s) du ou des serveurs, séparées par des espaces
INTERFACES="eth1 eth2"       # interfaces d'écoute
OPTIONS=""
```

`dhcrelay` doit écouter sur l'interface des **clients** et sur celle par laquelle arrivent
les **réponses des serveurs** (sinon les demandes partent mais les réponses sont ignorées).
On peut préciser le rôle de chaque interface avec `INTERFACES=""` et
`OPTIONS="-id eth2 -iu eth1"` (`-id` : côté clients, `-iu` : côté serveurs).

```
systemctl restart isc-dhcp-relay
ps -C dhcrelay -o pid,args             # seule vérification fiable que le relais tourne
dhcrelay -d -i eth1 -i eth2 192.0.2.2  # au premier plan, avec les messages (Ctrl-C pour arrêter)
```

`systemctl` annonce le service actif même quand `dhcrelay` a refusé de démarrer.
""": """

A broadcast is never routed: a client cannot reach a server located on another network. A
**relay agent**, placed on the router, listens to the clients' broadcasts and forwards them
**in unicast** to the server(s) after writing its own address on the client's network in the
**`giaddr`** field of the message.

```
   client                relay (router)                              server
     |                          |                                        |
     |--- DHCPDISCOVER -------->|                                        |
     |    (broadcast)           |--- DHCPDISCOVER ---------------------->|
     |                          |    unicast, giaddr = relay's address   |
     |                          |<--- DHCPOFFER -------------------------|
     |<--- DHCPOFFER -----------|    sent to the giaddr address          |
     |                          |                                        |
     |   then, along the same path: DHCPREQUEST and DHCPACK              |
```

The server:

- chooses the `subnet` (hence the range) from `giaddr`: it needs a `subnet` declaration for
  the remote network, with a `routers` option **specific to that network**;
- answers the relay, at the `giaddr` address (so it must have a route to that network); the
  relay hands the answer to the client.

A single server can thus serve every network of a site without having an interface on them.
**Renewals**, however, do not go through the relay: the client, which now has an address,
writes directly to the server, which assumes that routing works between the two networks.
A relay may add option 82 to the request, which tells the server where the client is attached.

The ISC relay is configured in `/etc/default/isc-dhcp-relay`:

```
SERVERS="192.0.2.2"          # address(es) of the server(s), separated by spaces
INTERFACES="eth1 eth2"       # listening interfaces
OPTIONS=""
```

`dhcrelay` must listen on the **clients'** interface and on the one through which the
**servers' answers** arrive (otherwise the requests leave but the answers are ignored).
The role of each interface can be stated with `INTERFACES=""` and
`OPTIONS="-id eth2 -iu eth1"` (`-id`: client side, `-iu`: server side).

```
systemctl restart isc-dhcp-relay
ps -C dhcrelay -o pid,args             # the only reliable check that the relay is running
dhcrelay -d -i eth1 -i eth2 192.0.2.2  # in the foreground, with the messages (Ctrl-C to stop)
```

`systemctl` reports the service as active even when `dhcrelay` refused to start.
""",
        """

Une machine qui démarre sans configuration ne connaît ni son adresse, ni son réseau, ni même
l'adresse d'un serveur : elle ne peut qu'envoyer une demande à l'adresse de broadcast de son réseau local.
L'échange nécessaire à l'attribution d'une adresse IP comporte quatre messages :

```
   client                                            serveur
     |                                                  |
     |--- DHCPDISCOVER (diffusion) -------------------->|   y a-t-il un serveur sur le réseau ?
     |<--- DHCPOFFER -----------------------------------|   proposition d'une adresse et d'une durée de bail par le serveur
     |--- DHCPREQUEST (diffusion) --------------------->|   acceptation d'une offre (pour une certaine durée) par le client
     |<--- DHCPACK -------------------------------------|   le serveur accuse réception de la demande du client, qui peut utiliser l'IP allouée
     |                                                  |
```

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPDISCOVER` | client | recherche des serveurs DHCP sur le réseau |
| `DHCPOFFER` | serveur | propose une adresse, une durée de bail et des paramètres |
| `DHCPREQUEST` | client | accepte **une** offre en nommant le serveur retenu et la durée de bail (ou prolonge un bail) |
| `DHCPACK` | serveur | confirme : le bail est accordé, le client configure son interface |

Sans réponse, le client répète son `DHCPDISCOVER` à intervalles de plus en plus longs. Si
plusieurs serveurs répondent, il reçoit plusieurs offres et en retient une, en général la
première. Une adresse proposée reste mise de côté par le serveur pendant deux minutes environ : si
le client ne la confirme pas, elle redevient disponible.

### @@sec@@ Transport et adresses


DHCP est transporté par **UDP** : le serveur (comme le relais) écoute sur le port **67**, le
client sur le port **68**. Tant que le client n'a pas d'adresse :

- il émet avec l'adresse source `0.0.0.0` (« pas encore d'adresse ») vers l'adresse de diffusion
  `255.255.255.255`, dans une trame Ethernet destinée à `ff:ff:ff:ff:ff:ff` : toutes les machines
  du réseau local la reçoivent, aucun routeur ne la fait suivre ;
- le serveur lui répond directement (trame envoyée à l'adresse MAC du client, paquet destiné à
  l'adresse qu'il lui propose), ou en diffusion si le client l'a demandé par le drapeau
  *broadcast* du message ;
- le `DHCPREQUEST` est encore **diffusé**, alors que le client sait à quel serveur il s'adresse :
  c'est ainsi que les **autres** serveurs apprennent que leur offre n'est pas retenue.

### @@sec@@ Les autres messages

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPNAK` | serveur | refuse un `DHCPREQUEST` (adresse étrangère au réseau, bail expiré et réattribué…) : le client recommence à zéro par un `DHCPDISCOVER` |
| `DHCPDECLINE` | client | signale que l'adresse reçue est déjà utilisée par une autre machine : le serveur la met à l'écart |
| `DHCPRELEASE` | client | rend son adresse avant la fin du bail (arrêt propre de l'interface) |
| `DHCPINFORM` | client | demande seulement des paramètres (DNS, domaine…) pour une adresse qu'il a déjà, configurée à la main |
""": """

A machine that boots without any configuration knows neither its address, nor its network, nor
even the address of a server: all it can do is send a request to the broadcast address of its
local network. Assigning an IP address takes an exchange of four messages:

```
   client                                            server
     |                                                  |
     |--- DHCPDISCOVER (broadcast) -------------------->|   is there a server on the network?
     |<--- DHCPOFFER -----------------------------------|   the server proposes an address and a lease time
     |--- DHCPREQUEST (broadcast) --------------------->|   the client accepts an offer (for a given time)
     |<--- DHCPACK -------------------------------------|   the server acknowledges the request: the client may use the allocated IP
     |                                                  |
```

| message | sender | role |
|---------|--------|------|
| `DHCPDISCOVER` | client | looks for DHCP servers on the network |
| `DHCPOFFER` | server | proposes an address, a lease time and parameters |
| `DHCPREQUEST` | client | accepts **one** offer, naming the chosen server and the lease time (or extends a lease) |
| `DHCPACK` | server | confirms: the lease is granted, the client configures its interface |

Without an answer, the client repeats its `DHCPDISCOVER` at longer and longer intervals. If
several servers answer, it receives several offers and keeps one, usually the first. A proposed
address is set aside by the server for about two minutes: if the client does not confirm it, it
becomes available again.

### @@sec@@ Transport and addresses

DHCP is carried over **UDP**: the server (like the relay) listens on port **67**, the client on
port **68**. As long as the client has no address:

- it sends from the source address `0.0.0.0` ("no address yet") to the broadcast address
  `255.255.255.255`, in an Ethernet frame addressed to `ff:ff:ff:ff:ff:ff`: every machine of the
  local network receives it, no router forwards it;
- the server answers it directly (a frame sent to the client's MAC address, a packet addressed
  to the address it proposes), or by broadcast if the client asked for it with the *broadcast*
  flag of the message;
- the `DHCPREQUEST` is still **broadcast**, although the client knows which server it is
  talking to: this is how the **other** servers learn that their offer was not kept.

### @@sec@@ The other messages

| message | sender | role |
|---------|--------|------|
| `DHCPNAK` | server | refuses a `DHCPREQUEST` (address foreign to the network, lease expired and reassigned…): the client starts over with a `DHCPDISCOVER` |
| `DHCPDECLINE` | client | reports that the address received is already used by another machine: the server sets it aside |
| `DHCPRELEASE` | client | returns its address before the end of the lease (clean shutdown of the interface) |
| `DHCPINFORM` | client | only asks for parameters (DNS, domain…) for an address it already has, configured by hand |
""",
        """

```
dhclient -v eth0       # demande un bail, configure l'interface, puis reste en arrière-plan
dhclient -r -v eth0    # libère le bail et arrête le client
```

Avec `-v`, `dhclient` affiche le dialogue avec le serveur :

```
DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3
DHCPOFFER of 192.0.2.101 from 192.0.2.2
DHCPREQUEST for 192.0.2.101 on eth0 to 255.255.255.255 port 67
DHCPACK of 192.0.2.101 from 192.0.2.2
bound to 192.0.2.101 -- renewal in 1527 seconds.
```

Une fois le bail obtenu, `dhclient` configure l'adresse de l'interface, la route par défaut et
`/etc/resolv.conf` (par le script `/sbin/dhclient-script`), puis reste en arrière-plan pour
renouveler le bail. Dans `ip a`, l'adresse est marquée `dynamic` et sa durée de validité
restante est affichée (`valid_lft`).

| fichier | rôle |
|---------|------|
| `/etc/dhcp/dhclient.conf` | réglages du client |
| `/var/lib/dhcp/dhclient.leases` | baux obtenus par un `dhclient` lancé à la main |
| `/var/lib/dhcp/dhclient.eth0.leases` | baux obtenus par `ifup eth0` |

### @@sec@@ Le fichier de baux du client

`dhclient` y inscrit chaque bail obtenu ou prolongé ; le dernier bloc est le bail en cours.

```
lease {
  interface "eth0";
  fixed-address 192.0.2.101;                  # l'adresse obtenue
  option subnet-mask 255.255.255.0;
  option routers 192.0.2.1;
  option dhcp-lease-time 3600;                # durée du bail
  option dhcp-message-type 5;                 # 5 = DHCPACK
  option domain-name-servers 192.0.2.53;
  option dhcp-server-identifier 192.0.2.2;    # le serveur qui a accordé le bail
  option domain-name "example.org";
  renew 3 2026/10/07 08:28:11;                # T1
  rebind 3 2026/10/07 08:52:30;               # T2
  expire 3 2026/10/07 09:00:00;               # fin du bail
}
```

Les dates sont en temps universel (UTC), précédées du numéro du jour de la semaine.

### @@sec@@ Les réglages du client

| instruction de `dhclient.conf` | effet |
|--------------------------------|-------|
| `request subnet-mask, routers, …;` | options demandées au serveur (option 55) |
| `send dhcp-lease-time 86400;` | valeur envoyée au serveur, ici la durée de bail souhaitée |
| `supersede domain-name "example.org";` | valeur imposée, quelle que soit la réponse du serveur |
| `prepend domain-name-servers 192.0.2.53;` | valeur placée avant celles du serveur |
| `timeout 60;` | secondes de recherche avant d'abandonner (60 par défaut) |

### @@sec@@ Configuration persistante : ifupdown

Pour une configuration **persistante** (appliquée à chaque démarrage), on déclare
l'interface dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

puis on l'active avec `ifup eth0` (et on la désactive avec `ifdown eth0`, qui libère le
bail). `ifup` lance son propre `dhclient`, avec son propre fichier de baux
(`/var/lib/dhcp/dhclient.eth0.leases`) : libérez d'abord un bail obtenu à la main
(`dhclient -r eth0`) et n'utilisez ensuite plus que `ifup` / `ifdown`.
""": """

```
dhclient -v eth0       # requests a lease, configures the interface, then stays in the background
dhclient -r -v eth0    # releases the lease and stops the client
```

With `-v`, `dhclient` shows the dialogue with the server:

```
DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3
DHCPOFFER of 192.0.2.101 from 192.0.2.2
DHCPREQUEST for 192.0.2.101 on eth0 to 255.255.255.255 port 67
DHCPACK of 192.0.2.101 from 192.0.2.2
bound to 192.0.2.101 -- renewal in 1527 seconds.
```

Once the lease is obtained, `dhclient` configures the address of the interface, the default
route and `/etc/resolv.conf` (through the script `/sbin/dhclient-script`), then stays in the
background to renew the lease. In `ip a`, the address is marked `dynamic` and its remaining
validity is shown (`valid_lft`).

| file | role |
|------|------|
| `/etc/dhcp/dhclient.conf` | client settings |
| `/var/lib/dhcp/dhclient.leases` | leases obtained by a `dhclient` started by hand |
| `/var/lib/dhcp/dhclient.eth0.leases` | leases obtained by `ifup eth0` |

### @@sec@@ The client's lease file

`dhclient` writes every lease obtained or extended there; the last block is the current lease.

```
lease {
  interface "eth0";
  fixed-address 192.0.2.101;                  # the address obtained
  option subnet-mask 255.255.255.0;
  option routers 192.0.2.1;
  option dhcp-lease-time 3600;                # lease time
  option dhcp-message-type 5;                 # 5 = DHCPACK
  option domain-name-servers 192.0.2.53;
  option dhcp-server-identifier 192.0.2.2;    # the server that granted the lease
  option domain-name "example.org";
  renew 3 2026/10/07 08:28:11;                # T1
  rebind 3 2026/10/07 08:52:30;               # T2
  expire 3 2026/10/07 09:00:00;               # end of the lease
}
```

The dates are in universal time (UTC), preceded by the number of the day of the week.

### @@sec@@ The client's settings

| `dhclient.conf` statement | effect |
|---------------------------|--------|
| `request subnet-mask, routers, …;` | options requested from the server (option 55) |
| `send dhcp-lease-time 86400;` | value sent to the server, here the desired lease time |
| `supersede domain-name "example.org";` | value imposed, whatever the server answers |
| `prepend domain-name-servers 192.0.2.53;` | value placed before those of the server |
| `timeout 60;` | seconds of searching before giving up (60 by default) |

### @@sec@@ Persistent configuration: ifupdown

For a **persistent** configuration (applied at every boot), the interface is declared in
`/etc/network/interfaces`:

```
auto eth0
iface eth0 inet dhcp
```

then brought up with `ifup eth0` (and brought down with `ifdown eth0`, which releases the
lease). `ifup` starts its own `dhclient`, with its own lease file
(`/var/lib/dhcp/dhclient.eth0.leases`): first release a lease obtained by hand
(`dhclient -r eth0`), then use nothing but `ifup` / `ifdown`.
""",
        """

| fichier | rôle |
|---------|------|
| `/etc/default/isc-dhcp-server` | interfaces d'écoute : `INTERFACESv4="eth0"` |
| `/etc/dhcp/dhcpd.conf` | configuration |
| `/var/lib/dhcp/dhcpd.leases` | baux accordés (écrit par `dhcpd`, à ne pas modifier) |

### @@sec@@ Structure de dhcpd.conf

Le fichier contient des **paramètres** et des **déclarations**. Chaque instruction se termine
par `;`, un bloc est délimité par des accolades, un commentaire commence par `#`.

- un **paramètre** règle le comportement du serveur (`default-lease-time 3600;`) ; précédé du mot
  `option`, il désigne une option DHCP envoyée aux clients (`option routers 192.0.2.1;`) ;
- une **déclaration** décrit le réseau et délimite la **portée** des paramètres qu'elle contient :

| déclaration | décrit |
|-------------|--------|
| `subnet … netmask … { }` | un réseau IP |
| `range début fin;` | dans un `subnet` ou un `pool` : la plage des adresses attribuées dynamiquement |
| `pool { }` | dans un `subnet` : une plage soumise à des règles particulières (clients admis, failover) |
| `host nom { }` | une machine particulière : adresse fixe, options qui lui sont propres |
| `group { }` | des déclarations qui partagent les mêmes paramètres |
| `shared-network nom { }` | plusieurs réseaux IP portés par le même réseau physique |
| `class "nom" { }` | une catégorie de clients, reconnus à ce qu'ils envoient |

Un paramètre écrit hors de tout bloc est **global**. Pour un client donné, c'est la valeur de
la portée **la plus précise** qui l'emporte : `host`, puis `class`, `pool`, `subnet`,
`shared-network`, et enfin les paramètres globaux. On écrit donc une seule fois, globalement, ce
qui vaut partout (serveur DNS, domaine, durées de bail) et dans chaque `subnet` ce qui lui est
propre (le routeur).

### @@sec@@ Exemple

```
authoritative;                         # ce serveur fait autorité sur ses réseaux
default-lease-time 3600;               # durée de bail en secondes accordée si le client ne demande rien
max-lease-time 7200;                   # bail maximal accordé si le client demande plus que default-lease-time
option domain-name "example.org";      # options globales : valables pour tous les réseaux
option domain-name-servers 192.0.2.53;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;     # plage des adresses attribuées dynamiquement
    option routers 192.0.2.1;          # option propre à ce réseau
}

host imprimante {                      # adresse fixe (réservation) pour une machine
    hardware ethernet 00:11:22:33:44:55;
    fixed-address 192.0.2.10;          # en dehors de toute plage dynamique
}
```

`dhcpd` exige une déclaration `subnet` pour le réseau de chaque interface sur laquelle il
écoute, et il en faut une pour chaque réseau qu'il sert. Un serveur `authoritative` répond
`DHCPNAK` à un client qui redemande une adresse étrangère au réseau (machine venant d'un autre
réseau) : sans cela le client attend inutilement.

### @@sec@@ Les durées de bail

| paramètre | rôle | sans réglage |
|-----------|------|--------------|
| `default-lease-time` | durée accordée à un client qui ne demande rien | 43200 s (12 h) |
| `max-lease-time` | plafond appliqué à un client qui demande une durée | 86400 s (24 h) |
| `min-lease-time` | plancher : aucun bail plus court n'est accordé | 300 s |

### @@sec@@ Les adresses fixes

Une réservation (bloc `host`) identifie le client par son **adresse MAC** (`ip link show eth0`
sur le client) et lui donne toujours la même adresse :

- l'adresse fixe se choisit **en dehors** des plages dynamiques, mais dans le réseau défini par le serveur :
la réservation ne s'applique que si le client se présente sur le `subnet` qui
  contient cette adresse ;
- Il est possible d'ajouter des options spécifiquement pour ce client dans le bloc `host`, en plus de celles du 
`subnet` et des options globales ;
- le nom donné au bloc `host` n'est pas utilisé : c'est l'adresse MAC qui désigne la machine.

### @@sec@@ Choisir les clients servis

Par défaut `dhcpd` sert toute machine qui se présente. L'option `deny unknown-clients;` réserve les adresses dynamiques 
aux machines déclarées par un bloc `host`.

### @@sec@@ Le registre des baux : dhcpd.leases

`dhcpd` note dans `/var/lib/dhcp/dhcpd.leases` les baux des adresses de ses plages dynamiques,
pour les retrouver après un redémarrage. C'est un journal : chaque changement **ajoute** un bloc,
et pour une adresse donnée c'est le **dernier** bloc qui compte.

```
lease 192.0.2.101 {
  starts 3 2026/10/07 08:00:00;          # début du bail (UTC)
  ends 3 2026/10/07 09:00:00;            # fin du bail
  cltt 3 2026/10/07 08:00:00;            # dernier échange avec le client
  binding state active;                  # état du bail
  next binding state free;               # état qu'il prendra à son terme
  hardware ethernet 00:11:22:33:44:55;   # le client
  client-hostname "portable";
}
```

| état (`binding state`) | signification |
|------------------------|---------------|
| `active` | bail en cours |
| `free` | adresse disponible : bail terminé ou rendu |
| `abandoned` | adresse écartée : elle a répondu au `ping` du serveur, ou un client l'a refusée |
| `backup` | failover : adresse disponible confiée au serveur secondaire |
| `expired`, `released` | failover : états de passage d'un bail terminé ou rendu, avant `free` |

Une offre n'est pas un bail : rien n'est écrit tant que le client n'a pas confirmé par un
`DHCPREQUEST`. La commande `dhcp-lease-list` donne un résumé lisible des baux en cours.

### @@sec@@ Lancer et contrôler le serveur

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf      # vérifie la syntaxe sans lancer le serveur
systemctl restart isc-dhcp-server      # à refaire après CHAQUE modification
systemctl status isc-dhcp-server
journalctl -u isc-dhcp-server -f       # journal en continu : une ligne par message DHCP
ps -C dhcpd -o pid,args                # le processus et ses arguments
dhcp-lease-list                        # résumé des baux en cours
```

Le journal montre chaque message reçu ou émis :

```
DHCPDISCOVER from 00:11:22:33:44:55 via eth0
DHCPOFFER on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
DHCPREQUEST for 192.0.2.101 (192.0.2.2) from 00:11:22:33:44:55 (portable) via eth0
DHCPACK on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
```

`via eth0` désigne l'interface par laquelle la demande est arrivée ; dans le `DHCPREQUEST`,
l'adresse entre parenthèses est celle du serveur que le client a retenu.

Si `INTERFACESv4` est vide, le service est déclaré en échec alors qu'un `dhcpd` continue de
tourner sur toutes les interfaces : corrigez le fichier, tuez ce processus (`pkill dhcpd`)
puis relancez le service.
""": """

| file | role |
|------|------|
| `/etc/default/isc-dhcp-server` | listening interfaces: `INTERFACESv4="eth0"` |
| `/etc/dhcp/dhcpd.conf` | configuration |
| `/var/lib/dhcp/dhcpd.leases` | leases granted (written by `dhcpd`, not to be edited) |

### @@sec@@ Structure of dhcpd.conf

The file holds **parameters** and **declarations**. Every statement ends with `;`, a block is
delimited by braces, a comment starts with `#`.

- a **parameter** sets the behaviour of the server (`default-lease-time 3600;`); preceded by
  the word `option`, it names a DHCP option sent to the clients (`option routers 192.0.2.1;`);
- a **declaration** describes the network and delimits the **scope** of the parameters it
  contains:

| declaration | describes |
|-------------|-----------|
| `subnet … netmask … { }` | an IP network |
| `range first last;` | in a `subnet` or a `pool`: the range of the dynamically assigned addresses |
| `pool { }` | in a `subnet`: a range subject to particular rules (admitted clients, failover) |
| `host name { }` | one particular machine: fixed address, options of its own |
| `group { }` | declarations that share the same parameters |
| `shared-network name { }` | several IP networks carried by the same physical network |
| `class "name" { }` | a category of clients, recognised by what they send |

A parameter written outside any block is **global**. For a given client, the value of the
**most specific** scope wins: `host`, then `class`, `pool`, `subnet`, `shared-network`, and
finally the global parameters. So what applies everywhere (DNS server, domain, lease times) is
written once, globally, and what is specific to each `subnet` (the router) is written in it.

### @@sec@@ Example

```
authoritative;                         # this server is authoritative on its networks
default-lease-time 3600;               # lease time in seconds granted when the client asks for nothing
max-lease-time 7200;                   # maximum lease granted when the client asks for more than default-lease-time
option domain-name "example.org";      # global options: valid for every network
option domain-name-servers 192.0.2.53;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;     # range of the dynamically assigned addresses
    option routers 192.0.2.1;          # option specific to this network
}

host printer {                         # fixed address (reservation) for one machine
    hardware ethernet 00:11:22:33:44:55;
    fixed-address 192.0.2.10;          # outside any dynamic range
}
```

`dhcpd` requires a `subnet` declaration for the network of every interface it listens on, and
one is needed for every network it serves. An `authoritative` server answers `DHCPNAK` to a
client that asks again for an address foreign to the network (a machine coming from another
network): without it the client waits needlessly.

### @@sec@@ Lease times

| parameter | role | default |
|-----------|------|---------|
| `default-lease-time` | time granted to a client that asks for nothing | 43200 s (12 h) |
| `max-lease-time` | ceiling applied to a client that asks for a time | 86400 s (24 h) |
| `min-lease-time` | floor: no shorter lease is granted | 300 s |

### @@sec@@ Fixed addresses

A reservation (`host` block) identifies the client by its **MAC address** (`ip link show eth0`
on the client) and always gives it the same address:

- the fixed address is chosen **outside** the dynamic ranges, but inside the network defined by
  the server: the reservation only applies if the client shows up on the `subnet` that
  contains that address;
- options may be added specifically for that client in the `host` block, on top of those of
  the `subnet` and of the global options;
- the name given to the `host` block is not used: the MAC address is what designates the machine.

### @@sec@@ Choosing the clients served

By default `dhcpd` serves every machine that shows up. The statement `deny unknown-clients;`
reserves the dynamic addresses to the machines declared by a `host` block.

### @@sec@@ The lease registry: dhcpd.leases

`dhcpd` records in `/var/lib/dhcp/dhcpd.leases` the leases of the addresses of its dynamic
ranges, to find them again after a restart. It is a journal: every change **appends** a block,
and for a given address the **last** block is the one that counts.

```
lease 192.0.2.101 {
  starts 3 2026/10/07 08:00:00;          # start of the lease (UTC)
  ends 3 2026/10/07 09:00:00;            # end of the lease
  cltt 3 2026/10/07 08:00:00;            # last exchange with the client
  binding state active;                  # state of the lease
  next binding state free;               # state it will take at its end
  hardware ethernet 00:11:22:33:44:55;   # the client
  client-hostname "laptop";
}
```

| state (`binding state`) | meaning |
|-------------------------|---------|
| `active` | lease in progress |
| `free` | address available: lease ended or returned |
| `abandoned` | address set aside: it answered the server's `ping`, or a client refused it |
| `backup` | failover: available address entrusted to the secondary server |
| `expired`, `released` | failover: transient states of an ended or returned lease, before `free` |

An offer is not a lease: nothing is written until the client has confirmed with a
`DHCPREQUEST`. The command `dhcp-lease-list` gives a readable summary of the current leases.

### @@sec@@ Starting and controlling the server

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf      # checks the syntax without starting the server
systemctl restart isc-dhcp-server      # to run again after EVERY change
systemctl status isc-dhcp-server
journalctl -u isc-dhcp-server -f       # live journal: one line per DHCP message
ps -C dhcpd -o pid,args                # the process and its arguments
dhcp-lease-list                        # summary of the current leases
```

The journal shows every message received or sent:

```
DHCPDISCOVER from 00:11:22:33:44:55 via eth0
DHCPOFFER on 192.0.2.101 to 00:11:22:33:44:55 (laptop) via eth0
DHCPREQUEST for 192.0.2.101 (192.0.2.2) from 00:11:22:33:44:55 (laptop) via eth0
DHCPACK on 192.0.2.101 to 00:11:22:33:44:55 (laptop) via eth0
```

`via eth0` names the interface the request came in on; in the `DHCPREQUEST`, the address in
parentheses is that of the server the client has chosen.

If `INTERFACESv4` is empty, the service is reported as failed while a `dhcpd` keeps running on
every interface: fix the file, kill that process (`pkill dhcpd`) then restart the service.
""",
        """
## Particularités du TP

- chaque client doit recevoir une configuration **persistante** (`/etc/network/interfaces`)
          activée par `ifup eth0` ;
- après chaque modification d'un fichier de configuration, **relancez le service** et
          vérifiez dans le journal qu'il a bien démarré ;
- l'évaluation interroge les serveurs tels qu'ils tournent au moment où elle est lancée :
          un serveur arrêté pour un essai doit être relancé.
- Le réseau virtuel se comporte comme un **concentrateur** (*hub*) : une capture sur
  n'importe quelle machine montre **toutes** les trames de son réseau, y compris les
  échanges unicast entre d'autres machines (par exemple entre le relais et un serveur) ;
- À chaque évaluation, une sonde émet sur `lan1` et `lan2` quelques requêtes DHCP de test.
  Elles viennent d'adresses MAC commençant par `02:53:52` avec le nom d'hôte `sonde`, ou
  reprennent l'adresse MAC de `m2` ou de `m4`. Vous les verrez dans les journaux et les
  captures ; elles ne sont jamais suivies d'un `DHCPREQUEST`, donc aucun bail n'est
  enregistré.
- Les parties sont à faire **dans l'ordre**.
""": """
## Specifics of the lab

- every client must end up with a **persistent** configuration (`/etc/network/interfaces`)
  brought up with `ifup eth0`;
- after every change to a configuration file, **restart the service** and check in the
  journal that it did start;
- the evaluation queries the servers as they are running when it is launched: a server stopped
  for a test must be restarted.
- The virtual network behaves like a **hub**: a capture on any machine shows **every** frame
  of its network, including the unicast exchanges between other machines (for example between
  the relay and a server);
- At every evaluation, a probe sends a few test DHCP requests on `lan1` and `lan2`. They come
  from MAC addresses starting with `02:53:52` with the hostname `sonde`, or reuse the MAC
  address of `m2` or of `m4`. You will see them in the journals and in the captures; they are
  never followed by a `DHCPREQUEST`, so no lease is recorded.
- The parts must be done **in order**.
""",
        """
**Baux accordés.**

- état (`binding state`) du bail de `m1` dans `dhcpd.leases` :
  @@{state:>abandoned|active|backup|expired|free}@@
- sur `m1`, ajoutez la ligne `send dhcp-lease-time 86400;` à `/etc/dhcp/dhclient.conf` puis
  redemandez un bail (`ifdown eth0` puis `ifup eth0`). Durée du bail obtenu, en secondes :
  @@{asked:[0-9]+}@@
""": """
**Leases granted.**

- state (`binding state`) of the lease of `m1` in `dhcpd.leases`:
  @@{state:>abandoned|active|backup|expired|free}@@
- on `m1`, add the line `send dhcp-lease-time 86400;` to `/etc/dhcp/dhclient.conf` then
  request a lease again (`ifdown eth0` then `ifup eth0`). Duration of the lease obtained, in
  seconds: @@{asked:[0-9]+}@@
""",
        """
**Deux serveurs.**

- nombre de `DHCPOFFER` reçus par `m1` quand les deux serveurs tournent (avant la mise en
  place du relais de la partie 6) : @@{offers:[0-9]+}@@
- le serveur dont l'offre n'est pas retenue l'apprend :
  @@{refusal:>en recevant un DHCPDECLINE|en recevant un DHCPNAK|en recevant le DHCPREQUEST diffusé|jamais}@@
- si les deux plages dynamiques avaient des adresses communes :
  @@{overlap:>dhcpd refuserait de démarrer|deux machines pourraient recevoir la même adresse|les serveurs se synchroniseraient}@@
""": """
**Two servers.**

- number of `DHCPOFFER`s received by `m1` when both servers are running (before the relay of
  part 6 is set up): @@{offers:[0-9]+}@@
- the server whose offer is not kept learns it:
  @@{refusal:>by receiving a DHCPDECLINE|by receiving a DHCPNAK|by receiving the broadcast DHCPREQUEST|never}@@
- if the two dynamic ranges had addresses in common:
  @@{overlap:>dhcpd would refuse to start|two machines could receive the same address|the servers would synchronise}@@
""",
        """
**Failover.**

- durée en secondes du **premier** bail accordé à `m3` après la mise en place du failover :
  @@{first_lease:[0-9]+}@@
- nombre de serveurs **différents** qui répondent au `DHCPDISCOVER` de `m3` quand les deux
  sont en état `normal` : @@{responders:>0|1|2}@@
""": """
**Failover.**

- duration in seconds of the **first** lease granted to `m3` after the failover was set up:
  @@{first_lease:[0-9]+}@@
- number of **different** servers that answer the `DHCPDISCOVER` of `m3` when both are in the
  `normal` state: @@{responders:>0|1|2}@@
""",
        """
**Le bail obtenu par m0.** D'après le fichier de baux de `m0` :

- adresse IP du serveur DHCP (`dhcp-server-identifier`) : @@{server:[0-9.]+}@@
- durée du bail en secondes : @@{lease:[0-9]+}@@
- routeur par défaut : @@{router:[0-9.]+}@@ ; serveur DNS : @@{dns:[0-9.]+}@@
- nom de domaine : @@{domain:[a-zA-Z0-9.-]+}@@
""": """
**The lease obtained by m0.** According to the lease file of `m0`:

- IP address of the DHCP server (`dhcp-server-identifier`): @@{server:[0-9.]+}@@
- lease time in seconds: @@{lease:[0-9]+}@@
- default router: @@{router:[0-9.]+}@@; DNS server: @@{dns:[0-9.]+}@@
- domain name: @@{domain:[a-zA-Z0-9.-]+}@@
""",
        """
**Les messages DHCP.** D'après la capture sur `m0` :

- port UDP du serveur : @@{port_server:[0-9]+}@@ ; port UDP du client : @@{port_client:[0-9]+}@@
- `DHCPDISCOVER` : adresse IP source @@{disc_src:[0-9.]+}@@, adresse IP destination
  @@{disc_dst:[0-9.]+}@@, adresse MAC destination @@{disc_mac:[0-9a-fA-F:]+}@@
- ordre des quatre messages de l'obtention d'un bail :
  @@{msg1:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg2:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg3:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg4:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@
- message émis par `dhclient -r` : @@{release:>DHCPDECLINE|DHCPINFORM|DHCPNAK|DHCPRELEASE}@@
- lors d'un renouvellement, le client envoie un
  @@{renew_msg:>DHCPDISCOVER|DHCPINFORM|DHCPREQUEST}@@ qui est
  @@{renew_dst:>diffusé sur le réseau|adressé en unicast au serveur}@@
""": """
**The DHCP messages.** According to the capture on `m0`:

- UDP port of the server: @@{port_server:[0-9]+}@@; UDP port of the client: @@{port_client:[0-9]+}@@
- `DHCPDISCOVER`: source IP address @@{disc_src:[0-9.]+}@@, destination IP address
  @@{disc_dst:[0-9.]+}@@, destination MAC address @@{disc_mac:[0-9a-fA-F:]+}@@
- order of the four messages when obtaining a lease:
  @@{msg1:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ then
  @@{msg2:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ then
  @@{msg3:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ then
  @@{msg4:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@
- message sent by `dhclient -r`: @@{release:>DHCPDECLINE|DHCPINFORM|DHCPNAK|DHCPRELEASE}@@
- on a renewal, the client sends a
  @@{renew_msg:>DHCPDISCOVER|DHCPINFORM|DHCPREQUEST}@@ which is
  @@{renew_dst:>broadcast on the network|sent in unicast to the server}@@
""",
        """
**Messages relayés.**

- valeur du champ `giaddr` (`Gateway-IP`) des messages relayés pour `m3` : @@{giaddr:[0-9.]+}@@
- adresse IP **source** du `DHCPOFFER` tel que `m3` le reçoit : @@{offer_src:[0-9.]+}@@
- adresse du serveur DHCP enregistrée dans le bail de `m3` (`dhcp-server-identifier`) :
  @@{server:[0-9.]+}@@
- `srv1` choisit le réseau (`subnet`) dans lequel prendre l'adresse d'après :
  @@{choice:>l'adresse MAC du client|l'interface de réception|le champ giaddr|le nom du client}@@
""": """
**Relayed messages.**

- value of the `giaddr` field (`Gateway-IP`) of the messages relayed for `m3`: @@{giaddr:[0-9.]+}@@
- **source** IP address of the `DHCPOFFER` as `m3` receives it: @@{offer_src:[0-9.]+}@@
- address of the DHCP server recorded in the lease of `m3` (`dhcp-server-identifier`):
  @@{server:[0-9.]+}@@
- `srv1` chooses the network (`subnet`) to take the address from according to:
  @@{choice:>the client's MAC address|the receiving interface|the giaddr field|the client's name}@@
""",
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit les
  formulaires. Il efface les baux des serveurs et redemande ceux des clients : attendre une
  dizaine de secondes, le temps que le failover passe en état `normal`, avant de lancer une évaluation.
- L'évaluation porte sur le comportement des serveurs : la machine cachée `sonde`, reliée à `lan1` et à
  `lan2`, émet des requêtes de test et l'on note ce que lui répond chaque serveur, reconnu à son
  `dhcp-server-identifier`. La forme des fichiers `dhcpd.conf` est donc libre (seule la partie 7 y
  cherche `failover peer`).
- Sont lus en plus : la ligne de commande des processus `dhcpd` et `dhcrelay`, l'état du failover dans
  `dhcpd.leases`, et sur chaque client l'adresse, la route par défaut, les baux de `dhclient` et
  `/etc/network/interfaces`.
- Un client n'est compté que si son adresse vient de DHCP (marquée `dynamic` dans `ip a` et inscrite
  dans un fichier `/var/lib/dhcp/dhclient*.leases`) et s'il n'a qu'une route par défaut, vers le routeur
  de son réseau : une adresse ajoutée avec `ip addr add` ne rapporte rien.
- Configuration persistante d'un client : `iface eth0 inet dhcp` dans `/etc/network/interfaces` ; un
  fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
""": """
**For the instructor.** Each question ends with its solution, computed for the addresses of
this project.

- The `final` state (*Apply Configuration* tab) applies the whole solution and fills in the
  forms. It erases the leases of the servers and requests those of the clients again: wait
  about ten seconds, the time for the failover to reach the `normal` state, before launching an
  evaluation.
- The evaluation bears on the behaviour of the servers: the hidden machine `sonde`, attached
  to `lan1` and `lan2`, sends test requests and what each server answers it is recorded, the
  server being recognised by its `dhcp-server-identifier`. The form of the `dhcpd.conf` files
  is therefore free (only part 7 looks for `failover peer` in them).
- Also read: the command line of the `dhcpd` and `dhcrelay` processes, the failover state in
  `dhcpd.leases`, and on each client the address, the default route, the `dhclient` leases and
  `/etc/network/interfaces`.
- A client only counts if its address comes from DHCP (marked `dynamic` in `ip a` and recorded
  in a `/var/lib/dhcp/dhclient*.leases` file) and if it has a single default route, to the
  router of its network: an address added with `ip addr add` earns nothing.
- Persistent configuration of a client: `iface eth0 inet dhcp` in `/etc/network/interfaces`; a
  file of `/etc/network/interfaces.d/` is only read if `/etc/network/interfaces` contains the
  line `source /etc/network/interfaces.d/*`.
""",
        """
**Routes reçues.**

- valeur de l'option `rfc3442-classless-static-routes` dans le bail de `m1` (les nombres,
  séparés par des virgules) : @@{option:[0-9, ]+}@@
- à l'essai du point 4, `m1` :
  @@{no_default:>garde sa route par défaut|n'a plus de route par défaut}@@
""": """
**Routes received.**

- value of the option `rfc3442-classless-static-routes` in the lease of `m1` (the numbers,
  separated by commas): @@{option:[0-9, ]+}@@
- in the experiment of step 4, `m1`:
  @@{no_default:>keeps its default route|no longer has a default route}@@
""",
        """
**Réponses.**

- `giaddr` : `{giaddr}`, l'adresse de `r1` sur `lan2`
- adresse source de l'offre : `{offer_src}`, c'est le relais qui la remet à `m3`
- serveur inscrit dans le bail : `{server}` (`srv1` ; l'adresse de `srv2` est acceptée aussi, pour une
  réponse donnée après la partie 7)
- `srv1` choisit le réseau d'après {choice}
""": """
**Answers.**

- `giaddr`: `{giaddr}`, the address of `r1` on `lan2`
- source address of the offer: `{offer_src}`, the relay is what hands it to `m3`
- server recorded in the lease: `{server}` (`srv1`; the address of `srv2` is accepted too, for
  an answer given after part 7)
- `srv1` chooses the network according to {choice}
""",
        """
**Réponses.**

- ports UDP : `{port_server}` (serveur) et `{port_client}` (client)
- `DHCPDISCOVER` : de `{disc_src}` vers `{disc_dst}`, adresse MAC destination `{disc_mac}`
- ordre des messages : `{msg1}`, `{msg2}`, `{msg3}`, `{msg4}`
- `dhclient -r` émet un `{release}`
- renouvellement : un `{renew_msg}` {renew_dst}
""": """
**Answers.**

- UDP ports: `{port_server}` (server) and `{port_client}` (client)
- `DHCPDISCOVER`: from `{disc_src}` to `{disc_dst}`, destination MAC address `{disc_mac}`
- order of the messages: `{msg1}`, `{msg2}`, `{msg3}`, `{msg4}`
- `dhclient -r` sends a `{release}`
- renewal: a `{renew_msg}` {renew_dst}
""",
        """
**Réponses.**

- serveur DHCP : `{server}` (`srv0`)
- durée du bail : `{lease}` s
- routeur : `{router}` (`r1`) ; serveur DNS : `{dns}` (`srv0`)
- nom de domaine : `{domain}`
""": """
**Answers.**

- DHCP server: `{server}` (`srv0`)
- lease time: `{lease}` s
- router: `{router}` (`r1`); DNS server: `{dns}` (`srv0`)
- domain name: `{domain}`
""",
        """
**Réponses.** `{offers}` offres, une par serveur ; `{refusal}` ; `{overlap}`.

Une fois le relais de la partie 6 à l'écoute sur `eth1`, il relaie aussi les diffusions de `lan1` : `m1`
reçoit alors des offres supplémentaires (`giaddr` = `{giaddr}`), d'où la précision de la question.
""": """
**Answers.** `{offers}` offers, one per server; `{refusal}`; `{overlap}`.

Once the relay of part 6 listens on `eth1`, it also relays the broadcasts of `lan1`: `m1` then
receives extra offers (`giaddr` = `{giaddr}`), hence the wording of the question.
""",
        """
**Réponses.** adresse MAC `{mac}` ; `{in_leases}` : `dhcpd` n'inscrit rien dans `dhcpd.leases` pour une
adresse fixe.
""": """
**Answers.** MAC address `{mac}`; `{in_leases}`: `dhcpd` writes nothing in `dhcpd.leases` for a
fixed address.
""",
        """
**Réponses.** option `{option}` (les deux routes, dans n'importe quel ordre) ; à l'essai, `m1`
{no_default}.
""": """
**Answers.** option `{option}` (the two routes, in any order); in the experiment, `m1`
{no_default}.
""",
        """
**Réponses.** premier bail de `{first_lease}` s, le MCLT ; `{responders}` seul serveur répond à `m3`.
""": """
**Answers.** first lease of `{first_lease}` s, the MCLT; `{responders}` single server answers `m3`.
""",
        """
**Réponses.** état `{state}` ; bail de `{asked}` s : le serveur ramène les 86400 s demandées à son
`max-lease-time`.
""": """
**Answers.** state `{state}`; lease of `{asked}` s: the server brings the 86400 s requested
down to its `max-lease-time`.
""",
        """
**Réservation.**

- adresse MAC de `m2` : @@{mac:[0-9a-fA-F:]+}@@
- le bail de `m2` est-il enregistré dans `dhcpd.leases` ? @@{in_leases:>non|oui}@@
""": """
**Reservation.**

- MAC address of `m2`: @@{mac:[0-9a-fA-F:]+}@@
- is the lease of `m2` recorded in `dhcpd.leases`? @@{in_leases:>no|yes}@@
""",
        """
**Solution.** Dans `/etc/dhcp/dhcpd.conf` sur `srv1`, déclarer l'option une fois, hors de tout bloc,
puis lui donner sa valeur dans le `subnet` de `lan1` :

```
{declaration}

{subnet}
```

puis `systemctl restart isc-dhcp-server`, et `ifdown eth0` puis `ifup eth0` sur `m1` et `m2`.
`ip route` sur `m1` montre alors, entre autres :

```
default via {r1} dev eth0
{lan3} via {r2} dev eth0
```

- Codage de l'option : pour chaque route, la longueur du préfixe, les octets significatifs du réseau,
  puis les quatre octets du routeur ; `0` suivi d'un routeur est la route par défaut.
- Sans la déclaration, `dhcpd` ne démarre pas (`unknown option dhcp.rfc3442-classless-static-routes`).
  Le nom donné à l'option est libre : c'est le code 121 qui compte.
- Un client qui reçoit l'option 121 ignore l'option `routers` : à l'essai du point 4, `m1` n'a plus de
  route par défaut (`ping srv0` échoue), alors que `routers` est toujours envoyé.
- `dhclient` n'installe ces routes qu'à l'obtention d'un bail, pas à son renouvellement : d'où
  `ifdown` puis `ifup` après chaque changement sur le serveur.
- Écrite hors du `subnet` de `lan1`, l'option serait aussi envoyée aux clients de `lan2` (partie 6), qui
  perdraient leur route par défaut : les routeurs qu'elle cite ne sont pas sur leur réseau.
- Évaluation : la sonde lit l'option 121 dans les offres de `srv1`. Sur `m1` et `m2`, la route doit être
  installée **et** figurer dans le bail : une route ajoutée avec `ip route add` ne compte pas.
""": """
**Solution.** In `/etc/dhcp/dhcpd.conf` on `srv1`, declare the option once, outside any block,
then give it its value in the `subnet` of `lan1`:

```
{declaration}

{subnet}
```

then `systemctl restart isc-dhcp-server`, and `ifdown eth0` then `ifup eth0` on `m1` and `m2`.
`ip route` on `m1` then shows, among others:

```
default via {r1} dev eth0
{lan3} via {r2} dev eth0
```

- Encoding of the option: for each route, the prefix length, the significant bytes of the
  network, then the four bytes of the router; `0` followed by a router is the default route.
- Without the declaration, `dhcpd` does not start (`unknown option dhcp.rfc3442-classless-static-routes`).
  The name given to the option is free: the code 121 is what counts.
- A client that receives option 121 ignores the `routers` option: in the experiment of step 4,
  `m1` has no default route any more (`ping srv0` fails), although `routers` is still sent.
- `dhclient` only installs these routes when it obtains a lease, not on its renewal: hence
  `ifdown` then `ifup` after every change on the server.
- Written outside the `subnet` of `lan1`, the option would also be sent to the clients of `lan2`
  (part 6), which would lose their default route: the routers it names are not on their network.
- Evaluation: the probe reads option 121 in the offers of `srv1`. On `m1` and `m2`, the route
  must be installed **and** appear in the lease: a route added with `ip route add` does not count.
""",
        """
**Solution.** L'adresse MAC de `m2` (`ip link show eth0` sur `m2`) est `{mac}`. À ajouter à
`/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{host}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2` : `/etc/network/interfaces` comme sur `m0`, puis
`ifup eth0`.

- L'offre faite à `m2` est immédiate ; celle faite à `m1` suit son `DHCPDISCOVER` d'une seconde
  environ, le temps pour `dhcpd` de vérifier par un `ping` que l'adresse dynamique est libre.
- Une adresse fixe n'est jamais inscrite dans `dhcpd.leases`.
- Évaluation : la sonde se présente avec l'adresse MAC de `m2`, et `srv1` doit lui proposer `{m2}`.
""": """
**Solution.** The MAC address of `m2` (`ip link show eth0` on `m2`) is `{mac}`. To add to
`/etc/dhcp/dhcpd.conf` on `srv1`:

```
{host}
```

then `systemctl restart isc-dhcp-server`. On `m2`: `/etc/network/interfaces` as on `m0`, then
`ifup eth0`.

- The offer made to `m2` is immediate; the one made to `m1` follows its `DHCPDISCOVER` by about
  one second, the time for `dhcpd` to check with a `ping` that the dynamic address is free.
- A fixed address is never written in `dhcpd.leases`.
- Evaluation: the probe shows up with the MAC address of `m2`, and `srv1` must offer it `{m2}`.
""",
        """
**Solution.** Sur `m0` :

```
dhclient -v eth0       # DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPACK
dhclient -r -v eth0    # DHCPRELEASE
```

puis, dans `/etc/network/interfaces` :

```
{interfaces}
```

et `ifup eth0`.

- `srv0` donne à `m0` une adresse de `{pool_min}` à `{pool_max}`, la route par défaut `{router}`, le
  serveur DNS `{dns}` et le domaine `{domain}` : `ping srv1` fonctionne alors (nom résolu par `srv0`,
  paquets routés par `r1`).
- Le bail dure {lease} s : un renouvellement (`DHCPREQUEST` puis `DHCPACK`, tous deux en unicast)
  s'observe au plus tard à la moitié du bail, soit au bout de {renewal} s.
""": """
**Solution.** On `m0`:

```
dhclient -v eth0       # DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPACK
dhclient -r -v eth0    # DHCPRELEASE
```

then, in `/etc/network/interfaces`:

```
{interfaces}
```

and `ifup eth0`.

- `srv0` gives `m0` an address from `{pool_min}` to `{pool_max}`, the default route `{router}`,
  the DNS server `{dns}` and the domain `{domain}`: `ping srv1` then works (name resolved by
  `srv0`, packets routed by `r1`).
- The lease lasts {lease} s: a renewal (`DHCPREQUEST` then `DHCPACK`, both in unicast) can be
  observed at the latest at half the lease, i.e. after {renewal} s.
""",
        """
**Solution.** Sur `srv1`, `/etc/default/isc-dhcp-server` :

```
{defaults}
```

`/etc/dhcp/dhcpd.conf` :

```
{conf}
```

puis :

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf
systemctl restart isc-dhcp-server
journalctl -u isc-dhcp-server -n 20
```

Sur `m1` : `/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- La sonde doit recevoir de `srv1` une offre dans la plage, avec le masque, le routeur, le serveur DNS,
  le domaine et un bail de {default_lease} s. Elle demande ensuite un bail très long, qui doit être
  ramené à {max_lease} s. `authoritative` se vérifie au `DHCPNAK` opposé à la demande d'une adresse
  étrangère au réseau.
- Interface d'écoute : c'est la ligne de commande du processus qui est lue (`ps -C dhcpd -o args` ne
  doit nommer que `eth0`). Avec `INTERFACESv4` vide, le service est en échec mais un `dhcpd` tourne sur
  toutes les interfaces, et `systemctl restart` ne le remplace pas : `pkill dhcpd`, puis relancer.
- `m1` peut tenir son adresse de `srv1` ou, à partir de la partie 5, de `srv2`.
""": """
**Solution.** On `srv1`, `/etc/default/isc-dhcp-server`:

```
{defaults}
```

`/etc/dhcp/dhcpd.conf`:

```
{conf}
```

then:

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf
systemctl restart isc-dhcp-server
journalctl -u isc-dhcp-server -n 20
```

On `m1`: `/etc/network/interfaces` as on `m0`, then `ifup eth0`.

- The probe must receive from `srv1` an offer in the range, with the mask, the router, the DNS
  server, the domain and a lease of {default_lease} s. It then asks for a very long lease,
  which must be brought down to {max_lease} s. `authoritative` is checked by the `DHCPNAK`
  returned to the request of an address foreign to the network.
- Listening interface: the command line of the process is what is read (`ps -C dhcpd -o args`
  must name `eth0` only). With `INTERFACESv4` empty, the service is failed but a `dhcpd` runs
  on every interface, and `systemctl restart` does not replace it: `pkill dhcpd`, then restart.
- `m1` may hold its address from `srv1` or, from part 5 on, from `srv2`.
""",
        """
**Solution.** Sur `srv2`, `/etc/default/isc-dhcp-server` comme sur `srv1`, et `/etc/dhcp/dhcpd.conf`,
celui de `srv1` à la plage près :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`.

- Capture sur `m1` : deux `DHCPOFFER`, un par serveur, chacun dans sa plage. Le `DHCPREQUEST`, diffusé,
  désigne le serveur retenu par l'option 54 (`Server-ID` dans `tcpdump`) : l'autre serveur y lit que
  son offre n'est pas retenue.
- `srv1` arrêté, `srv2` répond seul : `m1` reçoit une adresse de `{b_min}` à `{b_max}`, et `m2` garde
  `{m2}` puisque la réservation est déclarée sur les deux serveurs.
- L'évaluation interroge les deux serveurs : un `srv1` resté arrêté perd tous ses points.
- Sans l'option 121 sur `srv2`, une machine qui tient son bail de `srv2` n'a plus la route vers `lan3` :
  les points de `m1` et de `m2` dans la partie 4 dépendent alors du serveur qui leur a répondu.
""": """
**Solution.** On `srv2`, `/etc/default/isc-dhcp-server` as on `srv1`, and `/etc/dhcp/dhcpd.conf`,
the one of `srv1` except for the range:

```
{conf}
```

then `systemctl restart isc-dhcp-server`.

- Capture on `m1`: two `DHCPOFFER`s, one per server, each in its own range. The `DHCPREQUEST`,
  broadcast, names the chosen server through option 54 (`Server-ID` in `tcpdump`): the other
  server reads there that its offer was not kept.
- With `srv1` stopped, `srv2` answers alone: `m1` receives an address from `{b_min}` to
  `{b_max}`, and `m2` keeps `{m2}` since the reservation is declared on both servers.
- The evaluation queries both servers: a `srv1` left stopped loses all its points.
- Without option 121 on `srv2`, a machine that holds its lease from `srv2` no longer has the
  route to `lan3`: the points of `m1` and `m2` in part 4 then depend on the server that
  answered them.
""",
        """
**Solution.** `/etc/dhcp/dhcpd.conf` de `srv1` (primaire) :

```
{conf1}
```

et de `srv2` (secondaire) :

```
{conf2}
```

puis `systemctl restart isc-dhcp-server` sur les deux serveurs. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay`.

- Partis de fichiers de baux vides (c'est ce que fait l'état `final`), les deux serveurs sont en état
  `normal` en quelques secondes. L'évaluation lit cet état dans `dhcpd.leases`
  (`failover peer "{failover}" state`) et demande que `dhcpd.conf` contienne au moins deux lignes
  `failover peer` : la déclaration et le `pool`.
- Premier bail de `m3` : {mclt} s, le MCLT ; dès le premier renouvellement, {default_lease} s.
- En état `normal`, un seul serveur répond à un client donné, choisi d'après son adresse MAC. La sonde
  annonce un champ `secs` supérieur à `load balance max seconds` : les deux serveurs lui répondent,
  chacun avec une adresse de sa part de la plage et un bail de {mclt} s.
- La configuration de `lan1` ne change pas : les parties 2 à 6 gardent leurs points.
""": """
**Solution.** `/etc/dhcp/dhcpd.conf` of `srv1` (primary):

```
{conf1}
```

and of `srv2` (secondary):

```
{conf2}
```

then `systemctl restart isc-dhcp-server` on both servers. On `r1`, `/etc/default/isc-dhcp-relay`:

```
{relay}
```

then `systemctl restart isc-dhcp-relay`.

- Starting from empty lease files (which is what the `final` state does), the two servers are
  in the `normal` state within a few seconds. The evaluation reads that state in `dhcpd.leases`
  (`failover peer "{failover}" state`) and requires `dhcpd.conf` to hold at least two
  `failover peer` lines: the declaration and the `pool`.
- First lease of `m3`: {mclt} s, the MCLT; from the first renewal on, {default_lease} s.
- In the `normal` state, a single server answers a given client, chosen from its MAC address.
  The probe announces a `secs` field greater than `load balance max seconds`: both servers
  answer it, each with an address of its share of the range and a lease of {mclt} s.
- The configuration of `lan1` does not change: parts 2 to 6 keep their points.
""",
        """
**Solution.** À ajouter à `/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay` et `ps -C dhcrelay -o pid,args`. Sur `m3` et `m4` :
`/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- Le relais écoute sur `eth2` (les clients) **et** sur `eth1` (les réponses de `srv1`). Conviennent
  aussi `INTERFACES=""` seul (toutes les interfaces) ou avec `OPTIONS="-id eth2 -iu eth1"` ; avec
  `INTERFACES="eth2"`, les demandes partent mais les réponses sont perdues.
- Évaluation du relais : un processus `dhcrelay` lancé vers l'adresse `{srv1}` (un nom dans `SERVERS`
  n'est pas reconnu), pas de `dhcpd` sur `r1`, et sur `lan2` une offre de `srv1` portant
  `giaddr` = `{giaddr}`.
- Journal de `srv1` : une demande relayée est notée `via {giaddr}` au lieu de `via eth0`.
- `srv1` joint déjà `lan2` par sa route par défaut (`r1`) : aucune route à ajouter.
""": """
**Solution.** To add to `/etc/dhcp/dhcpd.conf` on `srv1`:

```
{conf}
```

then `systemctl restart isc-dhcp-server`. On `r1`, `/etc/default/isc-dhcp-relay`:

```
{relay}
```

then `systemctl restart isc-dhcp-relay` and `ps -C dhcrelay -o pid,args`. On `m3` and `m4`:
`/etc/network/interfaces` as on `m0`, then `ifup eth0`.

- The relay listens on `eth2` (the clients) **and** on `eth1` (the answers of `srv1`).
  `INTERFACES=""` alone (every interface) or with `OPTIONS="-id eth2 -iu eth1"` also work;
  with `INTERFACES="eth2"`, the requests leave but the answers are lost.
- Evaluation of the relay: a `dhcrelay` process started towards the address `{srv1}` (a name in
  `SERVERS` is not recognised), no `dhcpd` on `r1`, and on `lan2` an offer of `srv1` carrying
  `giaddr` = `{giaddr}`.
- Journal of `srv1`: a relayed request is recorded `via {giaddr}` instead of `via eth0`.
- `srv1` already reaches `lan2` through its default route (`r1`): no route to add.
""",
        """
| réseau | préfixe | machines |
""": """
| network | prefix | machines |
""",
        """
Ce TP met en œuvre **DHCP** (*Dynamic Host Configuration Protocol*,
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), 1997) avec les
logiciels de l'**ISC** fournis par Debian : le client `dhclient`, le serveur `dhcpd` (paquet
`isc-dhcp-server`) et le relais `dhcrelay` (paquet `isc-dhcp-relay`).

Le routeur `r1` relie les réseaux `lan0`, `lan1` et `lan2`. Un second routeur, `r2`, relie
`lan1` à `lan3` ; `r1` ne connaît pas `lan3` :
""": """
This lab uses **DHCP** (*Dynamic Host Configuration Protocol*,
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), 1997) with the **ISC** software shipped
by Debian: the client `dhclient`, the server `dhcpd` (package `isc-dhcp-server`) and the relay
`dhcrelay` (package `isc-dhcp-relay`).

The router `r1` connects the networks `lan0`, `lan1` and `lan2`. A second router, `r2`,
connects `lan1` to `lan3`; `r1` does not know `lan3`:
""",
        """
Configurez `dhcpd` sur `srv1` pour le réseau `lan1` (`{lan1}`) :

- écoute sur l'interface `eth0` **uniquement** ;
- plage dynamique de `{a_min}` à `{a_max}` ;
- routeur par défaut `{router}`, serveur DNS `{dns}`, nom de domaine `{domain}` ;
- durée de bail par défaut **{default_lease} s**, durée maximale **{max_lease} s** ;
- serveur `authoritative`.

Vérifiez la syntaxe (`dhcpd -t`), lancez le service et contrôlez le journal. Puis sur `m1` :
configuration persistante, `ifup eth0`, et vérifications (`ip a`, `ip route`, `ping srv0`).
Sur `srv1`, suivez l'échange dans le journal et retrouvez le bail de `m1` dans
`/var/lib/dhcp/dhcpd.leases`.
""": """
Configure `dhcpd` on `srv1` for the network `lan1` (`{lan1}`):

- listening on the interface `eth0` **only**;
- dynamic range from `{a_min}` to `{a_max}`;
- default router `{router}`, DNS server `{dns}`, domain name `{domain}`;
- default lease time **{default_lease} s**, maximum lease time **{max_lease} s**;
- `authoritative` server.

Check the syntax (`dhcpd -t`), start the service and check the journal. Then on `m1`:
persistent configuration, `ifup eth0`, and checks (`ip a`, `ip route`, `ping srv0`).
On `srv1`, follow the exchange in the journal and find the lease of `m1` in
`/var/lib/dhcp/dhcpd.leases`.
""",
        """
La machine `m2` doit toujours recevoir l'adresse **`{m2}`** (en dehors de la plage dynamique).

1. relevez l'adresse MAC de l'interface `eth0` de `m2` ;
2. sur `srv1`, déclarez la réservation correspondante puis relancez le service ;
3. sur `m2` : configuration persistante, `ifup eth0`, vérifications ;
4. sur `srv1`, comparez les lignes du journal pour `m1` et pour `m2`, et cherchez `m2` dans
   `/var/lib/dhcp/dhcpd.leases`.
""": """
The machine `m2` must always receive the address **`{m2}`** (outside the dynamic range).

1. note the MAC address of the interface `eth0` of `m2`;
2. on `srv1`, declare the corresponding reservation then restart the service;
3. on `m2`: persistent configuration, `ifup eth0`, checks;
4. on `srv1`, compare the journal lines for `m1` and for `m2`, and look for `m2` in
   `/var/lib/dhcp/dhcpd.leases`.
""",
        """
Le réseau `lan1` a un second routeur, `r2` (`{r2}`), qui mène au réseau `lan3` (`{lan3}`) où se
trouve le serveur `srv3`. Le routeur `r1` ne connaît pas `lan3` : avec leur seule route par
défaut, les machines de `lan1` ne peuvent pas joindre `srv3` (essayez `ping srv3` sur `m1`).

Un serveur DHCP peut distribuer d'autres routes que la route par défaut, par l'option 121
(voir l'onglet Informations, section @@ref:routes@@) :

1. sur `srv1`, faites distribuer aux clients de `lan1`, et à eux seuls, la route vers `{lan3}`
   par `{r2}`, **en plus** de la route par défaut par `{r1}`, puis relancez le service ;
2. redemandez un bail sur `m1` et sur `m2` (`ifdown eth0` puis `ifup eth0`) ;
3. vérifiez sur `m1` : `ip route`, `ping srv3`, `ping srv0`, et retrouvez l'option dans le
   fichier de baux ;
4. essai : retirez la route par défaut de l'option 121 (en laissant `option routers`),
   relancez le service, redemandez un bail sur `m1` et regardez `ip route`. **Rétablissez
   ensuite la configuration du point 1** et redemandez un bail sur `m1`.
""": """
The network `lan1` has a second router, `r2` (`{r2}`), which leads to the network `lan3`
(`{lan3}`) where the server `srv3` is. The router `r1` does not know `lan3`: with their default
route alone, the machines of `lan1` cannot reach `srv3` (try `ping srv3` on `m1`).

A DHCP server can distribute other routes than the default route, through option 121 (see the
Informations tab, section @@ref:routes@@):

1. on `srv1`, have the route to `{lan3}` via `{r2}` distributed to the clients of `lan1`, and
   to them only, **in addition to** the default route via `{r1}`, then restart the service;
2. request a lease again on `m1` and on `m2` (`ifdown eth0` then `ifup eth0`);
3. check on `m1`: `ip route`, `ping srv3`, `ping srv0`, and find the option in the lease file;
4. experiment: remove the default route from option 121 (keeping `option routers`), restart
   the service, request a lease again on `m1` and look at `ip route`. **Then restore the
   configuration of step 1** and request a lease again on `m1`.
""",
        """
Le réseau `lan2` (`{lan2}`) n'a pas de serveur DHCP. Essayez `dhclient -v eth0` sur `m3` en
capturant sur `m3` puis sur `m1` : les diffusions de `m3` ne sortent pas de `lan2`
(interrompez `dhclient` avec Ctrl-C puis arrêtez-le complètement avec `dhclient -r eth0`).
C'est `srv1` qui servira `lan2`, à travers un relais installé sur `r1` :

1. sur `srv1`, ajoutez le réseau `lan2` : plage dynamique de `{c_min}` à `{c_max}`, routeur
   par défaut `{router}`, et une réservation donnant toujours **`{m4}`** à `m4` ;
2. sur `r1`, configurez et lancez le relais `isc-dhcp-relay` vers `srv1`
   (`{srv1}`). `r1` ne doit pas devenir serveur DHCP ;
3. sur `m3` et `m4` : configuration persistante, `ifup eth0`, vérifications (`ping srv0`).

Observez l'échange complet : capture sur `m3` (côté client) et capture sur `m1` ou `srv1`
(côté serveur : `lan1` montre les messages échangés entre `r1` et `srv1`). Repérez le
champ `Gateway-IP` et regardez dans le journal de `srv1` comment la demande est notée.
Le journal de `srv2` signale ces mêmes demandes avec `unknown network segment` : à cause du
concentrateur il voit passer les messages destinés à `srv1`, mais il ne connaît pas `lan2`.
""": """
The network `lan2` (`{lan2}`) has no DHCP server. Try `dhclient -v eth0` on `m3` while
capturing on `m3` then on `m1`: the broadcasts of `m3` do not leave `lan2` (interrupt
`dhclient` with Ctrl-C then stop it completely with `dhclient -r eth0`).
`srv1` will serve `lan2`, through a relay installed on `r1`:

1. on `srv1`, add the network `lan2`: dynamic range from `{c_min}` to `{c_max}`, default
   router `{router}`, and a reservation always giving **`{m4}`** to `m4`;
2. on `r1`, configure and start the relay `isc-dhcp-relay` towards `srv1` (`{srv1}`). `r1`
   must not become a DHCP server;
3. on `m3` and `m4`: persistent configuration, `ifup eth0`, checks (`ping srv0`).

Watch the whole exchange: capture on `m3` (client side) and capture on `m1` or `srv1` (server
side: `lan1` shows the messages exchanged between `r1` and `srv1`). Spot the `Gateway-IP`
field and look in the journal of `srv1` at how the request is recorded.
The journal of `srv2` reports these same requests with `unknown network segment`: because of
the hub it sees the messages meant for `srv1` go by, but it does not know `lan2`.
""",
        """
Le serveur `srv0` est **déjà configuré** : il est serveur DHCP pour `lan0` et serveur DNS du
domaine `tp-dhcp.lan` (vous ne pouvez pas vous y connecter). Le routeur `r2` et le serveur
`srv3` sont eux aussi déjà configurés, et vous ne pouvez pas non plus vous y connecter. Les
serveurs `srv1` et `srv2` et le routeur `r1` ont leur configuration IP statique mais aucun
service DHCP. Les machines `m0` à `m4` n'ont **aucune** configuration réseau : ni adresse, ni
route, ni serveur DNS.

Les noms `srv0` à `srv3`, `r1`, `r2`, `m2` et `m4` ne sont connus que du serveur DNS `srv0` :
un client ne peut donc les utiliser (`ping srv1`) qu'après avoir été configuré par DHCP.
""": """
The server `srv0` is **already configured**: it is the DHCP server of `lan0` and the DNS server
of the domain `tp-dhcp.lan` (you cannot log in to it). The router `r2` and the server `srv3`
are also already configured, and you cannot log in to them either. The servers `srv1` and
`srv2` and the router `r1` have their static IP configuration but no DHCP service. The
machines `m0` to `m4` have **no** network configuration at all: no address, no route, no DNS
server.

The names `srv0` to `srv3`, `r1`, `r2`, `m2` and `m4` are only known to the DNS server `srv0`:
a client can therefore only use them (`ping srv1`) once it has been configured by DHCP.
""",
        """
Pour que `lan1` reste servi si `srv1` tombe en panne, configurez `srv2` comme second serveur
DHCP **indépendant** du même réseau :

- mêmes paramètres que `srv1` (interface, routeur, routes de l'option 121, DNS, domaine,
  durées de bail, `authoritative`) ;
- plage dynamique de `{b_min}` à `{b_max}` : elle n'a aucune adresse commune avec celle de
  `srv1`, qui reste inchangée ;
- même réservation pour `m2`.

Observations, avec une capture sur `m1` :

1. redemandez un bail sur `m1` (`ifdown eth0` puis `ifup eth0`) et comptez les `DHCPOFFER` ;
   repérez dans le `DHCPREQUEST` l'option qui désigne le serveur retenu ;
2. arrêtez `dhcpd` sur `srv1` (`systemctl stop isc-dhcp-server`), redemandez un bail sur
   `m1` puis sur `m2` : qui répond ? quelles adresses obtiennent-elles ?
3. **relancez `dhcpd` sur `srv1`**.
""": """
So that `lan1` stays served if `srv1` fails, configure `srv2` as a second DHCP server,
**independent**, on the same network:

- same parameters as `srv1` (interface, router, routes of option 121, DNS, domain, lease
  times, `authoritative`);
- dynamic range from `{b_min}` to `{b_max}`: it has no address in common with that of `srv1`,
  which stays unchanged;
- same reservation for `m2`.

Observations, with a capture on `m1`:

1. request a lease again on `m1` (`ifdown eth0` then `ifup eth0`) and count the `DHCPOFFER`s;
   spot in the `DHCPREQUEST` the option that names the chosen server;
2. stop `dhcpd` on `srv1` (`systemctl stop isc-dhcp-server`), request a lease again on `m1`
   then on `m2`: who answers? which addresses do they get?
3. **restart `dhcpd` on `srv1`**.
""",
        """
Sur `m0` (réseau `lan0`, serveur `srv0`) :

1. constatez avec `ip a`, `ip route` et `cat /etc/resolv.conf` que rien n'est configuré ;
2. dans un second terminal sur `m0`, lancez la capture
   `tcpdump -n -e -v -i eth0 port 67 or port 68` et laissez-la tourner ;
3. demandez un bail avec `dhclient -v eth0`. Refaites les vérifications du point 1, testez
   `ping srv1`, et lisez le bail enregistré dans `/var/lib/dhcp/dhclient.leases` ;
4. libérez le bail avec `dhclient -r -v eth0` et observez le message émis ;
5. rendez la configuration **persistante** (`/etc/network/interfaces`) et activez-la avec
   `ifup eth0` ;
6. laissez la capture tourner quelques minutes pour observer un **renouvellement** du bail.
""": """
On `m0` (network `lan0`, server `srv0`):

1. check with `ip a`, `ip route` and `cat /etc/resolv.conf` that nothing is configured;
2. in a second terminal on `m0`, start the capture
   `tcpdump -n -e -v -i eth0 port 67 or port 68` and let it run;
3. request a lease with `dhclient -v eth0`. Repeat the checks of step 1, try `ping srv1`, and
   read the lease recorded in `/var/lib/dhcp/dhclient.leases`;
4. release the lease with `dhclient -r -v eth0` and watch the message sent;
5. make the configuration **persistent** (`/etc/network/interfaces`) and bring it up with
   `ifup eth0`;
6. let the capture run for a few minutes to observe a **renewal** of the lease.
""",
        """
`lan2` ne dépend encore que de `srv1`. Plutôt que de découper sa plage, faites
partager **la même plage** (`{c_min}` à `{c_max}`) à `srv1` et `srv2` par le protocole
**failover** (voir l'onglet Informations, section @@ref:servers@@) :

1. sur `srv1` (**primaire**) et `srv2` (**secondaire**), déclarez la relation
   `failover peer` avec le port 647 des deux côtés, `load balance max seconds 3`, et sur le
   primaire `mclt {mclt}` et `split 128` ;
2. sur les deux serveurs, déclarez le réseau `lan2` avec la plage placée dans un `pool`
   rattaché à cette relation, le routeur `{router}` et la réservation de `m4`. La
   configuration de `lan1` (plages disjointes) ne change pas ;
3. relancez les deux serveurs et attendez `Both servers normal` dans leurs journaux ;
4. sur `r1`, faites suivre les demandes aux **deux** serveurs (dans cette maquette `srv2`
   voit déjà passer les demandes relayées vers `srv1`, à cause du concentrateur ; sur un
   réseau commuté réel il ne les recevrait que grâce à cette configuration).

Essais : redemandez un bail sur `m3` (`ifdown eth0` puis `ifup eth0`) en capturant sur
`m3`, notez la durée du bail, puis celle obtenue au premier renouvellement. Arrêtez `srv1`
et vérifiez que `m3` obtient toujours une adresse ; **relancez `srv1`**.
""": """
`lan2` still depends on `srv1` alone. Rather than splitting its range, have `srv1` and `srv2`
share **the same range** (`{c_min}` to `{c_max}`) through the **failover** protocol (see the
Informations tab, section @@ref:servers@@):

1. on `srv1` (**primary**) and `srv2` (**secondary**), declare the `failover peer`
   relationship with port 647 on both sides, `load balance max seconds 3`, and on the primary
   `mclt {mclt}` and `split 128`;
2. on both servers, declare the network `lan2` with the range placed in a `pool` attached to
   that relationship, the router `{router}` and the reservation of `m4`. The configuration of
   `lan1` (disjoint ranges) does not change;
3. restart both servers and wait for `Both servers normal` in their journals;
4. on `r1`, forward the requests to **both** servers (in this lab `srv2` already sees the
   requests relayed to `srv1` go by, because of the hub; on a real switched network it would
   only receive them thanks to this configuration).

Experiments: request a lease again on `m3` (`ifdown eth0` then `ifup eth0`) while capturing
on `m3`, note the lease time, then the one obtained at the first renewal. Stop `srv1` and
check that `m3` still obtains an address; **restart `srv1`**.
""",
        """**Sommaire**
""": """**Contents**
""",
        'Adresse fixe pour m2': 'Fixed address for m2',
        'Capturer les échanges de trames': 'Capturing the frames',
        'Client DHCP et observation du protocole': 'DHCP client and protocol observation',
        'DHCP (Dynamic Host Configuration Protocol)': 'DHCP (Dynamic Host Configuration Protocol)',
        "Distribuer d'autres routes statiques": 'Distributing other static routes',
        'Failover pour lan2': 'Failover for lan2',
        'Introduction': 'Introduction',
        "La vie d'un bail": 'The life of a lease',
        'Le client : dhclient et ifupdown': 'The client: dhclient and ifupdown',
        'Le format des messages et les options': 'Message format and options',
        'Le relais DHCP': 'The DHCP relay',
        'Le serveur : dhcpd': 'The server: dhcpd',
        "Obtention d'un bail": 'Obtaining a lease',
        'Organisation du TP': 'Organisation of the lab',
        'Partie 1 — Client DHCP et observation du protocole': 'Part 1 — DHCP client and protocol observation',
        'Partie 2 — Serveur DHCP sur srv1': 'Part 2 — DHCP server on srv1',
        'Partie 3 — Adresse fixe pour m2': 'Part 3 — Fixed address for m2',
        'Partie 4 — Routes distribuées par DHCP': 'Part 4 — Routes distributed by DHCP',
        'Partie 5 — Second serveur DHCP sur lan1': 'Part 5 — Second DHCP server on lan1',
        'Partie 6 — Relais DHCP pour lan2': 'Part 6 — DHCP relay for lan2',
        'Partie 7 — Failover pour lan2': 'Part 7 — Failover for lan2',
        'Plusieurs serveurs sur un même réseau': 'Several servers on the same network',
        'Relais DHCP pour lan2': 'DHCP relay for lan2',
        'Routes distribuées par DHCP': 'Routes distributed by DHCP',
        'Second serveur DHCP sur lan1': 'Second DHCP server on lan1',
        'Serveur DHCP sur srv1': 'DHCP server on srv1',
        'Sécurité': 'Security',
        'adresse MAC de m2 et absence de bail enregistré': 'MAC address of m2 and absence of a recorded lease',
        'adresse proposée par srv1 dans la plage {a_min} – {a_max}': 'address offered by srv1 within the range {a_min} – {a_max}',
        'adresse proposée sur lan2 dans la plage {c_min} – {c_max}': 'address offered on lan2 within the range {c_min} – {c_max}',
        "adresses IP et MAC d'un DHCPDISCOVER": 'IP and MAC addresses of a DHCPDISCOVER',
        'configuration persistante de m0': 'persistent configuration of m0',
        'configuration persistante de m2': 'persistent configuration of m2',
        'configuration persistante de m3 et m4': 'persistent configuration of m3 and m4',
        'dhcpd de srv1 lancé sur eth0 uniquement': 'dhcpd of srv1 started on eth0 only',
        'dhcpd tourne sur srv1': 'dhcpd is running on srv1',
        'dhcpd tourne sur srv2, sur eth0 uniquement': 'dhcpd is running on srv2, on eth0 only',
        "dhcrelay tourne sur r1 vers srv1 (et r1 n'est pas serveur DHCP)": 'dhcrelay is running on r1 towards srv1 (and r1 is not a DHCP server)',
        'durée de bail maximale de srv1': 'maximum lease time of srv1',
        'durée de bail par défaut de srv1': 'default lease time of srv1',
        'durée du premier bail et nombre de serveurs qui répondent': 'duration of the first lease and number of servers that answer',
        "durée obtenue quand le client demande un bail d'un jour": 'duration obtained when the client asks for a one-day lease',
        "effet d'une option 121 sans route par défaut": 'effect of an option 121 without a default route',
        "giaddr et adresse source de l'offre reçue par m3": 'giaddr and source address of the offer received by m3',
        'identifiant du serveur dans le bail de m3 et choix du réseau par le serveur': 'server identifier in the lease of m3 and choice of the network by the server',
        'identifiant du serveur et durée du bail de m0': 'server identifier and lease time of m0',
        "l'option 121 de srv1 contient aussi la route par défaut": 'option 121 of srv1 also holds the default route',
        'le relais fait suivre les demandes à srv1 et à srv2': 'the relay forwards the requests to srv1 and to srv2',
        "libération et renouvellement d'un bail": 'release and renewal of a lease',
        'm0 a obtenu son adresse et sa route par défaut par DHCP': 'm0 obtained its address and its default route by DHCP',
        'm0 résout le nom srv1': 'm0 resolves the name srv1',
        'm1 (configuration persistante) joint srv0 et résout son nom': 'm1 (persistent configuration) reaches srv0 and resolves its name',
        'm1 a obtenu par DHCP une adresse dynamique de lan1 et sa route par défaut': 'm1 obtained by DHCP a dynamic address of lan1 and its default route',
        'm1 a reçu par DHCP la route vers lan3 et garde sa route par défaut': 'm1 received by DHCP the route to lan3 and keeps its default route',
        'm1 joint srv3': 'm1 reaches srv3',
        'm2 (adresse fixe) a reçu les mêmes routes': 'm2 (fixed address) received the same routes',
        'm2 a obtenu {m2} par DHCP': 'm2 obtained {m2} by DHCP',
        'm3 a obtenu par DHCP une adresse dynamique de lan2 et sa route par défaut': 'm3 obtained by DHCP a dynamic address of lan2 and its default route',
        'm3 joint srv0 et résout son nom': 'm3 reaches srv0 and resolves its name',
        'm4 a obtenu {m4} par DHCP': 'm4 obtained {m4} by DHCP',
        'masque et routeur par défaut proposés par srv1': 'mask and default router offered by srv1',
        'masque et routeur par défaut proposés sur lan2': 'mask and default router offered on lan2',
        'nom de domaine proposé par srv1': 'domain name offered by srv1',
        "nombre d'offres reçues par m1": 'number of offers received by m1',
        'offre non retenue et risque des plages communes': 'offer not kept and risk of overlapping ranges',
        'ordre des quatre messages': 'order of the four messages',
        'ports UDP du serveur et du client': 'UDP ports of the server and of the client',
        'relation failover déclarée et en état normal sur srv1 et srv2': 'failover relationship declared and in the normal state on srv1 and srv2',
        'routeur, serveur DNS et domaine reçus par m0': 'router, DNS server and domain received by m0',
        'serveur DNS proposé par srv1': 'DNS server offered by srv1',
        'srv1 distribue la route vers lan3 par r2 (option 121)': 'srv1 distributes the route to lan3 via r2 (option 121)',
        'srv1 et srv2 servent la plage de lan2 en failover (bail limité au MCLT)': 'srv1 and srv2 serve the range of lan2 in failover (lease limited to the MCLT)',
        "srv1 propose {m2} à l'adresse MAC de m2": 'srv1 offers {m2} to the MAC address of m2',
        "srv1 propose {m4} à l'adresse MAC de m4": 'srv1 offers {m4} to the MAC address of m4',
        'srv1 refuse (DHCPNAK) une adresse étrangère au réseau': 'srv1 refuses (DHCPNAK) an address foreign to the network',
        'srv1 répond sur lan2 à travers le relais (giaddr {giaddr})': 'srv1 answers on lan2 through the relay (giaddr {giaddr})',
        'srv1 répond à un DHCPDISCOVER sur lan1': 'srv1 answers a DHCPDISCOVER on lan1',
        'srv2 distribue les mêmes routes que srv1 (option 121)': 'srv2 distributes the same routes as srv1 (option 121)',
        "srv2 propose aussi {m2} à l'adresse MAC de m2": 'srv2 also offers {m2} to the MAC address of m2',
        "srv2 propose aussi {m4} à l'adresse MAC de m4": 'srv2 also offers {m4} to the MAC address of m4',
        'srv2 propose les mêmes options et durées de bail que srv1': 'srv2 offers the same options and lease times as srv1',
        'srv2 propose une adresse de la plage {b_min} – {b_max}': 'srv2 offers an address of the range {b_min} – {b_max}',
        'srv2 refuse (DHCPNAK) une adresse étrangère au réseau': 'srv2 refuses (DHCPNAK) an address foreign to the network',
        "valeur de l'option 121 dans le bail de m1": 'value of option 121 in the lease of m1',
        'état du bail de m1 dans dhcpd.leases': 'state of the lease of m1 in dhcpd.leases',
        """
**Indice 1.** Le déroulement de l'échange et le rôle de chaque message sont décrits dans les
sections @@ref:dora@@ et @@ref:lease@@ de l'onglet Informations ; `dhclient`, ses fichiers de baux
et `/etc/network/interfaces` dans la section @@ref:client@@.
""": """
**Hint 1.** The course of the exchange and the role of each message are described in sections
@@ref:dora@@ and @@ref:lease@@ of the Informations tab; `dhclient`, its lease files and
`/etc/network/interfaces` in section @@ref:client@@.
""",
        """
**Indice 2.**

- `ping srv1` ne fonctionne que si `m0` a reçu un serveur DNS **et** le nom de domaine : `srv1`
  est un nom court, complété par le domaine inscrit dans `/etc/resolv.conf`.
- Avant `ifup eth0`, arrêtez le client lancé à la main (`dhclient -r eth0`) : sinon deux
  `dhclient` gèrent la même interface, chacun avec son propre fichier de baux.
- Un renouvellement a lieu à T1, la moitié de la durée du bail que vous avez relevée : laissez la
  capture tourner au moins ce temps après l'obtention du bail.
""": """
**Hint 2.**

- `ping srv1` only works if `m0` has received a DNS server **and** the domain name: `srv1` is a
  short name, completed with the domain written in `/etc/resolv.conf`.
- Before `ifup eth0`, stop the client started by hand (`dhclient -r eth0`): otherwise two
  `dhclient`s manage the same interface, each with its own lease file.
- A renewal happens at T1, half the lease time you noted: let the capture run at least that long
  after the lease was obtained.
""",
        """
**Indice 3.** Sur `m0`, rendez d'abord le bail obtenu à la main (`dhclient -r -v eth0`), puis
écrivez dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

et lancez `ifup eth0` : dans `ip a`, l'adresse de `eth0` est alors marquée `dynamic`, et le bail
est inscrit dans `/var/lib/dhcp/dhclient.eth0.leases`.
""": """
**Hint 3.** On `m0`, first give back the lease obtained by hand (`dhclient -r -v eth0`), then
write in `/etc/network/interfaces`:

```
auto eth0
iface eth0 inet dhcp
```

and run `ifup eth0`: in `ip a`, the address of `eth0` is then marked `dynamic`, and the lease is
recorded in `/var/lib/dhcp/dhclient.eth0.leases`.
""",
        """
**Indice 1.** Ces valeurs sont dans le dernier bloc `lease { … }` de
`/var/lib/dhcp/dhclient.leases` sur `m0`, une option par ligne (section @@ref:client@@) ; le nom
de chaque option est dans la table de la section @@ref:format@@.
""": """
**Hint 1.** These values are in the last `lease { … }` block of `/var/lib/dhcp/dhclient.leases`
on `m0`, one option per line (section @@ref:client@@); the name of each option is in the table of
section @@ref:format@@.
""",
        """
**Indice 1.** Avec `tcpdump -n -e -v`, chaque message commence par une ligne
`MAC source > MAC destination`, suivie d'une ligne `IP.port source > IP.port destination` ; son
type est donné par l'option `DHCP-Message`. Pour le renouvellement, comparez l'adresse de
destination de son `DHCPREQUEST` à celle du `DHCPREQUEST` qui a suivi la première offre.
""": """
**Hint 1.** With `tcpdump -n -e -v`, each message starts with a line
`source MAC > destination MAC`, followed by a line `source IP.port > destination IP.port`; its
type is given by the option `DHCP-Message`. For the renewal, compare the destination address of
its `DHCPREQUEST` with that of the `DHCPREQUEST` that followed the first offer.
""",
        """
**Indice 1.** Tout est dans la section @@ref:server@@ : les interfaces d'écoute se déclarent dans
`/etc/default/isc-dhcp-server`, le reste dans `/etc/dhcp/dhcpd.conf`, dont la section donne la
structure et un exemple complet, à adapter aux adresses de `lan1`.
""": """
**Hint 1.** Everything is in section @@ref:server@@: the listening interfaces are declared in
`/etc/default/isc-dhcp-server`, the rest in `/etc/dhcp/dhcpd.conf`, whose structure and a
complete example the section gives, to be adapted to the addresses of `lan1`.
""",
        """
**Indice 2.**

- `dhcpd -t -cf /etc/dhcp/dhcpd.conf` vérifie le fichier sans lancer le serveur et donne le numéro
  de la ligne où il trouve une erreur (pour un `;` oublié, la ligne qui suit) ; après chaque
  `systemctl restart isc-dhcp-server`, lisez la fin du journal (`journalctl -u isc-dhcp-server -n 20`).
- `dhcpd` ne démarre pas sans bloc `subnet` pour le réseau de `eth0`
  (`No subnet declaration for eth0` dans le journal) : vérifiez l'adresse du réseau et son masque.
- Si `INTERFACESv4` a été laissé vide, un `dhcpd` tourne sur toutes les interfaces malgré l'échec
  du service, et `systemctl restart` ne le remplace pas : `ps -C dhcpd -o args` doit se terminer
  par `eth0`, sinon `pkill dhcpd` puis relancez le service.
- Les paramètres valables pour tous les réseaux (`authoritative`, durées de bail, serveur DNS,
  domaine) s'écrivent une seule fois, hors de tout bloc.
""": """
**Hint 2.**

- `dhcpd -t -cf /etc/dhcp/dhcpd.conf` checks the file without starting the server and gives the
  number of the line where it finds an error (for a forgotten `;`, the next line); after each
  `systemctl restart isc-dhcp-server`, read the end of the journal (`journalctl -u isc-dhcp-server -n 20`).
- `dhcpd` does not start without a `subnet` block for the network of `eth0`
  (`No subnet declaration for eth0` in the journal): check the address of the network and its mask.
- If `INTERFACESv4` was left empty, a `dhcpd` runs on every interface although the service failed,
  and `systemctl restart` does not replace it: `ps -C dhcpd -o args` must end with `eth0`,
  otherwise `pkill dhcpd` then restart the service.
- The parameters valid for every network (`authoritative`, lease times, DNS server, domain) are
  written once, outside any block.
""",
        """
**Indice 3.** Sur `srv1`, dans `/etc/default/isc-dhcp-server` : `INTERFACESv4="eth0"`. Dans
`/etc/dhcp/dhcpd.conf`, le bloc du réseau `lan1` :

```
subnet {net} netmask {mask} {{
    range {a_min} {a_max};
    option routers {router};
}}
```

et, hors du bloc, `authoritative;`, `default-lease-time`, `max-lease-time`, `option domain-name`
et `option domain-name-servers`, avec les valeurs de l'énoncé.
""": """
**Hint 3.** On `srv1`, in `/etc/default/isc-dhcp-server`: `INTERFACESv4="eth0"`. In
`/etc/dhcp/dhcpd.conf`, the block of the network `lan1`:

```
subnet {net} netmask {mask} {{
    range {a_min} {a_max};
    option routers {router};
}}
```

and, outside the block, `authoritative;`, `default-lease-time`, `max-lease-time`,
`option domain-name` and `option domain-name-servers`, with the values of the task.
""",
        """
**Indice 1.** `dhcpd.leases` est un journal : cherchez le **dernier** bloc `lease` de l'adresse
de `m1` (`ip a` sur `m1`) ; son état est la ligne `binding state` (section @@ref:server@@). La
durée obtenue se lit dans le dernier bloc de `/var/lib/dhcp/dhclient.eth0.leases` sur `m1`, le
fichier de baux de `ifup` (`option dhcp-lease-time`).
""": """
**Hint 1.** `dhcpd.leases` is a journal: look for the **last** `lease` block of the address of
`m1` (`ip a` on `m1`); its state is the line `binding state` (section @@ref:server@@). The lease
time obtained is read in the last block of `/var/lib/dhcp/dhclient.eth0.leases` on `m1`, the
lease file of `ifup` (`option dhcp-lease-time`).
""",
        """
**Indice 1.** Une réservation est un bloc `host` de `dhcpd.conf`, qui reconnaît le client à
l'adresse MAC de son interface : voir la section @@ref:server@@ (les adresses fixes).
""": """
**Hint 1.** A reservation is a `host` block of `dhcpd.conf`, which recognises the client by the
MAC address of its interface: see section @@ref:server@@ (fixed addresses).
""",
        """
**Indice 2.**

- Le nom donné au bloc `host` est libre : c'est l'adresse MAC qui désigne la machine. L'adresse
  fixe est en dehors de la plage dynamique, mais dans le réseau `lan1`.
- Relancez le service sur `srv1` après la modification et vérifiez le journal.
- Si `m2` avait déjà reçu une adresse de la plage dynamique, redemandez un bail : `ifdown eth0`
  puis `ifup eth0`.
""": """
**Hint 2.**

- The name given to the `host` block is free: the MAC address designates the machine. The fixed
  address is outside the dynamic range, but in the network `lan1`.
- Restart the service on `srv1` after the change and check the journal.
- If `m2` had already received an address from the dynamic range, request a lease again:
  `ifdown eth0` then `ifup eth0`.
""",
        """
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, hors du bloc `subnet` :

```
host m2 {{
    hardware ethernet <adresse MAC de eth0 sur m2>;
    fixed-address {m2};
}}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2`, la configuration persistante de `m0`, puis
`ifup eth0`.
""": """
**Hint 3.** In `/etc/dhcp/dhcpd.conf` of `srv1`, outside the `subnet` block:

```
host m2 {{
    hardware ethernet <MAC address of eth0 on m2>;
    fixed-address {m2};
}}
```

then `systemctl restart isc-dhcp-server`. On `m2`, the persistent configuration of `m0`, then
`ifup eth0`.
""",
        """
**Indice 1.** L'adresse MAC est sur la ligne `link/ether` de `ip link show eth0` sur `m2`. Pour
la seconde question, cherchez l'adresse fixe de `m2` dans `/var/lib/dhcp/dhcpd.leases` sur `srv1`
(`grep`) : chaque bloc `lease` commence par l'adresse qu'il accorde. Un bloc qui porte l'adresse MAC
de `m2` vient, s'il y en a un, d'une adresse dynamique qu'elle a reçue avant la réservation.
""": """
**Hint 1.** The MAC address is on the line `link/ether` of `ip link show eth0` on `m2`. For the
second question, look for the fixed address of `m2` in `/var/lib/dhcp/dhcpd.leases` on `srv1`
(`grep`): each `lease` block starts with the address it grants. A block that carries the MAC
address of `m2`, if any, comes from a dynamic address it received before the reservation.
""",
        """
**Indice 1.** La section @@ref:routes@@ explique l'option 121 : son codage, sa déclaration dans
`dhcpd.conf` et les trois règles à respecter ; elle se termine par ce que le client fait des routes
reçues.
""": """
**Hint 1.** Section @@ref:routes@@ explains option 121: its encoding, its declaration in
`dhcpd.conf` and the three rules to follow; it ends with what the client does with the routes it
receives.
""",
        """
**Indice 2.**

- Sans la ligne qui déclare l'option, une fois et hors de tout bloc, `dhcpd` ne démarre pas : le
  journal parle d'une option inconnue.
- La valeur de l'option se donne dans le bloc `subnet` de `lan1` seulement : les routeurs qu'elle
  cite ne sont pas sur les autres réseaux.
- L'option contient **deux** routes : celle de `lan3` et la route par défaut.
- `dhclient` n'installe les routes qu'à l'obtention d'un bail : après chaque changement sur le
  serveur, `ifdown eth0` puis `ifup eth0` sur `m1` et sur `m2`.
""": """
**Hint 2.**

- Without the line that declares the option, once and outside any block, `dhcpd` does not start:
  the journal speaks of an unknown option.
- The value of the option is given in the `subnet` block of `lan1` only: the routers it names are
  not on the other networks.
- The option holds **two** routes: the one to `lan3` and the default route.
- `dhclient` installs the routes only when it obtains a lease: after each change on the server,
  `ifdown eth0` then `ifup eth0` on `m1` and on `m2`.
""",
        """
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, la déclaration, hors de tout bloc :

```
{declaration}
```

puis, dans le bloc `subnet {net} netmask {mask}`, une ligne
`option rfc3442-classless-static-routes …;` qui donne les deux routes à la suite, séparées par des
virgules : la route vers `{lan3}` par `{r2}`, qui commence par `{prefix}` (la longueur du préfixe),
puis la route par défaut par `{r1}`, qui commence par `0`. Le codage de chaque route est dans la
table de la section @@ref:routes@@.
""": """
**Hint 3.** In `/etc/dhcp/dhcpd.conf` of `srv1`, the declaration, outside any block:

```
{declaration}
```

then, in the block `subnet {net} netmask {mask}`, a line
`option rfc3442-classless-static-routes …;` that gives the two routes one after the other,
separated by commas: the route to `{lan3}` via `{r2}`, which starts with `{prefix}` (the prefix
length), then the default route via `{r1}`, which starts with `0`. The encoding of each route is
in the table of section @@ref:routes@@.
""",
        """
**Indice 1.** Sur `m1`, `grep classless /var/lib/dhcp/dhclient.eth0.leases` : la dernière ligne
est celle du bail en cours. Pour l'essai, regardez la ligne `default` de `ip route` sur `m1` une
fois le nouveau bail obtenu.
""": """
**Hint 1.** On `m1`, `grep classless /var/lib/dhcp/dhclient.eth0.leases`: the last line is the
one of the current lease. For the experiment, look at the line `default` of `ip route` on `m1`
once the new lease is obtained.
""",
        """
**Indice 1.** La section @@ref:servers@@ décrit les deux façons de faire tourner deux serveurs sur
un même réseau ; il s'agit ici de **plages disjointes** : deux serveurs indépendants, avec les
mêmes options et les mêmes réservations, sans aucune adresse dynamique en commun.
""": """
**Hint 1.** Section @@ref:servers@@ describes the two ways of running two servers on the same
network; here they are **disjoint ranges**: two independent servers, with the same options and
the same reservations, without any dynamic address in common.
""",
        """
**Indice 2.**

- Partez des fichiers de `srv1` : seule la ligne `range` change.
- `srv2` a besoin, lui aussi, de `/etc/default/isc-dhcp-server`, de la déclaration de l'option 121
  et du bloc `host` de `m2`.
- Relancez le service sur `srv2` et vérifiez que `ps -C dhcpd -o args` se termine par `eth0`.
- Comptez les offres avant de mettre en place le relais de la partie 6, qui en ajoute.
""": """
**Hint 2.**

- Start from the files of `srv1`: only the `range` line changes.
- `srv2` too needs `/etc/default/isc-dhcp-server`, the declaration of option 121 and the `host`
  block of `m2`.
- Restart the service on `srv2` and check that `ps -C dhcpd -o args` ends with `eth0`.
- Count the offers before setting up the relay of part 6, which adds some.
""",
        """
**Indice 3.** Le répertoire `/shared` est commun aux machines du TP. Sur `srv1` :

```
cp /etc/default/isc-dhcp-server /etc/dhcp/dhcpd.conf /shared/
```

puis sur `srv2` :

```
cp /shared/isc-dhcp-server /etc/default/
cp /shared/dhcpd.conf /etc/dhcp/
```

Dans `/etc/dhcp/dhcpd.conf` de `srv2`, remplacez la ligne `range` du réseau `lan1` par
`range {b_min} {b_max};` (si `srv1` sert déjà `lan2`, retirez aussi le bloc `subnet` de `lan2`),
puis `systemctl restart isc-dhcp-server`.
""": """
**Hint 3.** The directory `/shared` is common to the machines of the lab. On `srv1`:

```
cp /etc/default/isc-dhcp-server /etc/dhcp/dhcpd.conf /shared/
```

then on `srv2`:

```
cp /shared/isc-dhcp-server /etc/default/
cp /shared/dhcpd.conf /etc/dhcp/
```

In `/etc/dhcp/dhcpd.conf` of `srv2`, replace the `range` line of the network `lan1` with
`range {b_min} {b_max};` (if `srv1` already serves `lan2`, also remove the `subnet` block of
`lan2`), then `systemctl restart isc-dhcp-server`.
""",
        """
**Indice 1.** Dans la capture sur `m1`, chaque `DHCPOFFER` porte l'option `Server-ID` du serveur
qui l'envoie. Pour les deux autres questions, la section @@ref:dora@@ (transport et adresses) dit
comment un serveur apprend que son offre n'est pas retenue, et la section @@ref:servers@@ pourquoi
deux plages indépendantes ne doivent avoir aucune adresse commune.
""": """
**Hint 1.** In the capture on `m1`, each `DHCPOFFER` carries the option `Server-ID` of the server
that sends it. For the two other questions, section @@ref:dora@@ (transport and addresses) says
how a server learns that its offer is not chosen, and section @@ref:servers@@ why two independent
ranges must have no address in common.
""",
        """
**Indice 1.** La section @@ref:relay@@ décrit le relais : ce qu'il fait des diffusions des
clients, ce dont le serveur a besoin pour servir un réseau distant, et le fichier
`/etc/default/isc-dhcp-relay`.
""": """
**Hint 1.** Section @@ref:relay@@ describes the relay: what it does with the broadcasts of the
clients, what the server needs to serve a remote network, and the file
`/etc/default/isc-dhcp-relay`.
""",
        """
**Indice 2.**

- Sur `r1`, `eth0` est sur `lan0`, `eth1` sur `lan1` et `eth2` sur `lan2` (table de la première
  question).
- Le relais doit écouter sur l'interface des clients **et** sur celle par où arrivent les réponses
  de `srv1`. Dans `SERVERS`, écrivez l'adresse IP de `srv1` donnée par l'énoncé plutôt que son nom :
  c'est cette adresse que l'évaluation cherche dans la ligne de commande de `dhcrelay`.
- `systemctl` annonce le relais actif même quand `dhcrelay` a refusé de démarrer : vérifiez avec
  `ps -C dhcrelay -o pid,args`. Pour voir passer les messages, arrêtez le service et lancez le
  relais au premier plan (`dhcrelay -d …`, Ctrl-C pour l'arrêter), puis relancez le service.
- Sur `srv1`, le réseau `lan2` a besoin de son bloc `subnet`, avec son propre `option routers` ;
  `srv1` joint déjà `lan2` par sa route par défaut.
- Sur `m3`, arrêtez le `dhclient` de l'essai (`dhclient -r eth0`) avant `ifup eth0`.
""": """
**Hint 2.**

- On `r1`, `eth0` is on `lan0`, `eth1` on `lan1` and `eth2` on `lan2` (table of the first
  question).
- The relay must listen on the interface of the clients **and** on the one through which the
  replies of `srv1` arrive. In `SERVERS`, write the IP address of `srv1` given by the task rather
  than its name: that address is what the evaluation looks for on the command line of `dhcrelay`.
- `systemctl` reports the relay as active even when `dhcrelay` refused to start: check with
  `ps -C dhcrelay -o pid,args`. To watch the messages go by, stop the service and run the relay in
  the foreground (`dhcrelay -d …`, Ctrl-C to stop it), then restart the service.
- On `srv1`, the network `lan2` needs its `subnet` block, with its own `option routers`; `srv1`
  already reaches `lan2` through its default route.
- On `m3`, stop the `dhclient` of the first try (`dhclient -r eth0`) before `ifup eth0`.
""",
        """
**Indice 3.** Sur `srv1`, à ajouter à `/etc/dhcp/dhcpd.conf` :

```
subnet {net} netmask {mask} {{
    range {c_min} {c_max};
    option routers {router};
}}

host m4 {{
    hardware ethernet <adresse MAC de eth0 sur m4>;
    fixed-address {m4};
}}
```

Sur `r1`, dans `/etc/default/isc-dhcp-relay` : `SERVERS="{srv1}"` et `INTERFACES="eth1 eth2"`.
Relancez les deux services.
""": """
**Hint 3.** On `srv1`, to be added to `/etc/dhcp/dhcpd.conf`:

```
subnet {net} netmask {mask} {{
    range {c_min} {c_max};
    option routers {router};
}}

host m4 {{
    hardware ethernet <MAC address of eth0 on m4>;
    fixed-address {m4};
}}
```

On `r1`, in `/etc/default/isc-dhcp-relay`: `SERVERS="{srv1}"` and `INTERFACES="eth1 eth2"`.
Restart both services.
""",
        """
**Indice 1.** Dans `tcpdump -v`, le champ `giaddr` s'affiche `Gateway-IP` ; l'adresse source d'un
message est au début de sa ligne IP dans la capture sur `m3`. Le serveur inscrit dans le bail est
l'option `dhcp-server-identifier` de `/var/lib/dhcp/dhclient.eth0.leases` sur `m3`. La dernière
question est traitée dans la section @@ref:relay@@ (ce que fait le serveur).
""": """
**Hint 1.** In `tcpdump -v`, the field `giaddr` is shown as `Gateway-IP`; the source address of a
message is at the start of its IP line in the capture on `m3`. The server recorded in the lease
is the option `dhcp-server-identifier` of `/var/lib/dhcp/dhclient.eth0.leases` on `m3`. The last
question is answered in section @@ref:relay@@ (what the server does).
""",
        """
**Indice 1.** La section @@ref:servers@@ (failover) donne un exemple complet : la relation
`failover peer`, déclarée sur les deux serveurs, et le `pool` qui s'y rattache dans le bloc
`subnet` ; elle explique aussi le MCLT et les états de la relation.
""": """
**Hint 1.** Section @@ref:servers@@ (failover) gives a complete example: the `failover peer`
relationship, declared on both servers, and the `pool` attached to it in the `subnet` block; it
also explains the MCLT and the states of the relationship.
""",
        """
**Indice 2.**

- Le bloc `failover peer` n'est pas le même sur les deux serveurs : `primary;` sur `srv1`,
  `secondary;` sur `srv2`, et `address` (ce serveur) et `peer address` (l'autre) sont échangées.
- `mclt` et `split` ne s'écrivent que sur le primaire : sur le secondaire, `dhcpd` refuse `split`
  (`secondary may not define load balance settings`).
- Les deux serveurs déclarent le même `pool` : même nom de relation, même plage ; la réservation
  de `m4` est elle aussi sur les deux.
- Les blocs de `lan1` ne changent pas.
- Après les deux redémarrages, attendez `Both servers normal` dans le journal
  (`journalctl -u isc-dhcp-server -f`) ; l'état de la relation est aussi noté dans
  `/var/lib/dhcp/dhcpd.leases` (`failover peer … state`).
- Sur `r1`, `SERVERS` contient les deux adresses ; relancez le relais.
""": """
**Hint 2.**

- The `failover peer` block is not the same on both servers: `primary;` on `srv1`, `secondary;`
  on `srv2`, and `address` (this server) and `peer address` (the other one) are swapped.
- `mclt` and `split` are written on the primary only: on the secondary, `dhcpd` refuses `split`
  (`secondary may not define load balance settings`).
- Both servers declare the same `pool`: same relationship name, same range; the reservation of
  `m4` is on both too.
- The blocks of `lan1` do not change.
- After both restarts, wait for `Both servers normal` in the journal
  (`journalctl -u isc-dhcp-server -f`); the state of the relationship is also recorded in
  `/var/lib/dhcp/dhcpd.leases` (`failover peer … state`).
- On `r1`, `SERVERS` holds both addresses; restart the relay.
""",
        """
**Indice 3.** Sur `srv1`, hors de tout bloc :

```
failover peer "{name}" {{
    primary;
    address {srv1};
    port 647;
    peer address {srv2};
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt {mclt};
    split 128;
}}
```

Sur `srv2`, le même bloc avec `secondary;`, `address {srv2}` et `peer address {srv1}`, sans `mclt`
ni `split`. Sur les deux serveurs, le bloc `subnet` de `lan2` (à ajouter sur `srv2`, avec le bloc
`host` de `m4`) a, à la place de sa ligne `range` :

```
pool {{
    failover peer "{name}";
    deny dynamic bootp clients;
    range {c_min} {c_max};
}}
```

Sur `r1` : `SERVERS="{srv1} {srv2}"`.
""": """
**Hint 3.** On `srv1`, outside any block:

```
failover peer "{name}" {{
    primary;
    address {srv1};
    port 647;
    peer address {srv2};
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt {mclt};
    split 128;
}}
```

On `srv2`, the same block with `secondary;`, `address {srv2}` and `peer address {srv1}`, without
`mclt` or `split`. On both servers, the `subnet` block of `lan2` (to be added on `srv2`, with the
`host` block of `m4`) has, in place of its `range` line:

```
pool {{
    failover peer "{name}";
    deny dynamic bootp clients;
    range {c_min} {c_max};
}}
```

On `r1`: `SERVERS="{srv1} {srv2}"`.
""",
        """
**Indice 1.** La durée d'un bail est l'option `Lease-Time` du `DHCPACK` dans la capture sur `m3`
(ou `option dhcp-lease-time` dans `/var/lib/dhcp/dhclient.eth0.leases`) : comparez la première à
celle d'un renouvellement et aux paramètres du bloc `failover peer`. Pour la seconde question,
comptez les `Server-ID` différents des `DHCPOFFER` qui répondent au premier `DHCPDISCOVER` de
`m3`.
""": """
**Hint 1.** The lease time is the option `Lease-Time` of the `DHCPACK` in the capture on `m3` (or
`option dhcp-lease-time` in `/var/lib/dhcp/dhclient.eth0.leases`): compare the first one with that
of a renewal and with the parameters of the `failover peer` block. For the second question, count
the different `Server-ID`s of the `DHCPOFFER`s that answer the first `DHCPDISCOVER` of `m3`.
""",
    },
    'de': {
        """

### @@sec@@ Utiliser `tcpdump`

```
tcpdump -n -e -v -i eth0 port 67 or port 68
```

affiche pour chaque message les adresses MAC et IP, puis le contenu DHCP : `Your-IP`
(adresse proposée), `Gateway-IP` (`giaddr`), `Client-Ethernet-Address`, et les options
(`DHCP-Message` donne le type du message). Ouvrez un second terminal sur la machine pour
laisser la capture tourner pendant vos essais. Début d'un message (extrait simplifié) :

```
02:53:52:aa:bb:cc > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 342: (tos 0x10, ttl 128, …)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:53:52:aa:bb:cc, length 300, xid 0x6b3f2a1c
          Client-Ethernet-Address 02:53:52:aa:bb:cc
          Vendor-rfc1048 Extensions
            DHCP-Message (53), length 1: Discover
            Hostname (12), length 2: "m0"
            Parameter-Request (55), length 13:
              Subnet-Mask (1), BR (28), Time-Zone (2), Default-Gateway (3), …
```

### @@sec@@ Utiliser `tshark`

`tshark`, la version en ligne de commande de Wireshark, résume chaque
trame en une ligne, avec son type et son identifiant de transaction :

```
tshark -n -i eth0 -f "port 67 or port 68"
```

```
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x6b3f2a1c
    2   1.001234     10.0.0.1 → 10.0.0.23    DHCP 342 DHCP Offer    - Transaction ID 0x6b3f2a1c
```

`-f` prend un *filtre de capture*, dans la syntaxe de `tcpdump` ; `-Y` un *filtre d'affichage*,
qui utilise les noms de champs de Wireshark : `-Y dhcp` (tous les messages DHCP),
`-Y "dhcp.option.dhcp == 2"` (les offres seulement). `-V` affiche le décodage complet de chaque
message, `-O dhcp` seulement sa partie DHCP, chaque champ étant nommé en clair (extrait d'une offre) :

```
Dynamic Host Configuration Protocol (Offer)
    Message type: Boot Reply (2)
    Transaction ID: 0x6b3f2a1c
    Your (client) IP address: 10.0.0.23
    Relay agent IP address: 0.0.0.0
    Client MAC address: 02:53:52:aa:bb:cc
    Option: (53) DHCP Message Type (Offer)
    Option: (54) DHCP Server Identifier (10.0.0.1)
    Option: (51) IP Address Lease Time
        IP Address Lease Time: (600s) 10 minutes
```

Enfin `-T fields -e <champ>` n'affiche que les champs demandés, un message par ligne, séparés
par des tabulations :

```
tshark -n -i eth0 -f "port 67 or port 68" -T fields -e dhcp.option.dhcp -e dhcp.hw.mac_addr \\
       -e dhcp.ip.your -e dhcp.ip.relay -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

| ce que l'on cherche | où le lire dans `tcpdump` | champ Wireshark (`tshark -Y`, `-e`) |
|---------------------|---------------------------|-------------------------------------|
| adresses MAC source et destination | début de la première ligne (option `-e`) | `eth.src`, `eth.dst` |
| adresses IP et ports | `0.0.0.0.68 > 255.255.255.255.67` : le dernier nombre de chaque côté est le port UDP | `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport` |
| sens du message | `Request` (venant d'un client) ou `Reply` (venant d'un serveur) | `dhcp.type` : 1 (requête) ou 2 (réponse) |
| type du message | option `DHCP-Message` | `dhcp.option.dhcp` : 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK |
| adresse attribuée | `Your-IP` | `dhcp.ip.your` |
| passage par un relais | `Gateway-IP` | `dhcp.ip.relay` |
| serveur qui répond, ou serveur retenu par le client | option `Server-ID` | `dhcp.option.dhcp_server_id` |
| durée du bail | option `Lease-Time` | `dhcp.option.ip_address_lease_time` (en secondes) |
""": """

### @@sec@@ `tcpdump` verwenden

```
tcpdump -n -e -v -i eth0 port 67 or port 68
```

zeigt für jede Nachricht die MAC- und IP-Adressen, dann den DHCP-Inhalt: `Your-IP`
(angebotene Adresse), `Gateway-IP` (`giaddr`), `Client-Ethernet-Address` und die Optionen
(`DHCP-Message` gibt den Typ der Nachricht an). Öffnen Sie ein zweites Terminal auf der Maschine, um
den Mitschnitt während Ihrer Versuche laufen zu lassen. Anfang einer Nachricht (vereinfachter Auszug):

```
02:53:52:aa:bb:cc > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 342: (tos 0x10, ttl 128, …)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:53:52:aa:bb:cc, length 300, xid 0x6b3f2a1c
          Client-Ethernet-Address 02:53:52:aa:bb:cc
          Vendor-rfc1048 Extensions
            DHCP-Message (53), length 1: Discover
            Hostname (12), length 2: "m0"
            Parameter-Request (55), length 13:
              Subnet-Mask (1), BR (28), Time-Zone (2), Default-Gateway (3), …
```

### @@sec@@ `tshark` verwenden

`tshark`, die Kommandozeilenversion von Wireshark, fasst jeden Frame in einer Zeile zusammen,
mit seinem Typ und seiner Transaktionskennung:

```
tshark -n -i eth0 -f "port 67 or port 68"
```

```
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x6b3f2a1c
    2   1.001234     10.0.0.1 → 10.0.0.23    DHCP 342 DHCP Offer    - Transaction ID 0x6b3f2a1c
```

`-f` nimmt einen *Capture-Filter* in der Syntax von `tcpdump`; `-Y` einen *Anzeigefilter*, der die
Feldnamen von Wireshark verwendet: `-Y dhcp` (alle DHCP-Nachrichten), `-Y "dhcp.option.dhcp == 2"`
(nur die Angebote). `-V` zeigt die vollständige Dekodierung jeder Nachricht, `-O dhcp` nur ihren
DHCP-Teil, wobei jedes Feld im Klartext benannt ist (Auszug aus einem Angebot):

```
Dynamic Host Configuration Protocol (Offer)
    Message type: Boot Reply (2)
    Transaction ID: 0x6b3f2a1c
    Your (client) IP address: 10.0.0.23
    Relay agent IP address: 0.0.0.0
    Client MAC address: 02:53:52:aa:bb:cc
    Option: (53) DHCP Message Type (Offer)
    Option: (54) DHCP Server Identifier (10.0.0.1)
    Option: (51) IP Address Lease Time
        IP Address Lease Time: (600s) 10 minutes
```

Schließlich gibt `-T fields -e <Feld>` nur die angeforderten Felder aus, eine Nachricht pro Zeile,
durch Tabulatoren getrennt:

```
tshark -n -i eth0 -f "port 67 or port 68" -T fields -e dhcp.option.dhcp -e dhcp.hw.mac_addr \\
       -e dhcp.ip.your -e dhcp.ip.relay -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

| was man sucht | wo man es in `tcpdump` liest | Wireshark-Feld (`tshark -Y`, `-e`) |
|---------------|------------------------------|------------------------------------|
| Quell- und Ziel-MAC-Adressen | Anfang der ersten Zeile (Option `-e`) | `eth.src`, `eth.dst` |
| IP-Adressen und Ports | `0.0.0.0.68 > 255.255.255.255.67`: Die letzte Zahl auf jeder Seite ist der UDP-Port | `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport` |
| Richtung der Nachricht | `Request` (von einem Client) oder `Reply` (von einem Server) | `dhcp.type`: 1 (Anfrage) oder 2 (Antwort) |
| Typ der Nachricht | Option `DHCP-Message` | `dhcp.option.dhcp`: 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK |
| zugewiesene Adresse | `Your-IP` | `dhcp.ip.your` |
| Weg über ein Relay | `Gateway-IP` | `dhcp.ip.relay` |
| antwortender Server oder vom Client gewählter Server | Option `Server-ID` | `dhcp.option.dhcp_server_id` |
| Leasedauer | Option `Lease-Time` | `dhcp.option.ip_address_lease_time` (in Sekunden) |
""",
        """

DHCP ne comporte **aucune authentification** : le client fait confiance au premier serveur qui
lui répond, et le serveur à l'adresse MAC que le client annonce. Cela permet de multiples attaques :

- **Serveur pirate** (*rogue DHCP server*) : n'importe quelle machine du réseau peut répondre
  aux `DHCPDISCOVER`. Ainsi un attaquant qui s'annonce comme routeur par défaut ou comme serveur DNS
  voit passer ou détourne tout le trafic de ses victimes.
- **Épuisement de la plage** (*DHCP starvation*) : un attaquant demande des baux sous des
  milliers d'adresses MAC inventées, jusqu'à vider la plage : les vraies machines n'obtiennent
  plus rien.
- **Usurpation** : en prenant l'adresse MAC d'une machine, un attaquant obtient l'adresse qui lui est
  réservée.
""": """

DHCP hat **keinerlei Authentifizierung**: Der Client vertraut dem ersten Server, der ihm
antwortet, und der Server der MAC-Adresse, die der Client angibt. Das ermöglicht zahlreiche Angriffe:

- **Unautorisierter Server** (*rogue DHCP server*): Jede beliebige Maschine des Netzes kann auf die
  `DHCPDISCOVER`-Nachrichten antworten. So sieht ein Angreifer, der sich als Default-Router oder als DNS-Server
  ausgibt, den gesamten Verkehr seiner Opfer oder leitet ihn um.
- **Erschöpfung des Bereichs** (*DHCP starvation*): Ein Angreifer fordert Leases unter Tausenden
  erfundener MAC-Adressen an, bis der Bereich leer ist: Die echten Maschinen erhalten
  nichts mehr.
- **Spoofing**: Indem ein Angreifer die MAC-Adresse einer Maschine übernimmt, erhält er die Adresse,
  die für sie reserviert ist.
""",
        """

L'adresse n'est pas donnée mais **allouée temporairement** : le bail a une durée (option 51) au terme de
laquelle le client doit cesser d'utiliser l'adresse s'il n'a pas obtenu de prolongation.

```
  obtention            T1 = 50 %                 T2 = 87,5 %      expiration
  |------------------------|--------------------------|----------------|
  | bail en cours          | renouvellement :         | rattachement : |
  | (rien n'est émis)      | DHCPREQUEST en unicast   | DHCPREQUEST    |
  |                        | au serveur du bail       | diffusé        |
```

- **à T1**, la moitié du bail : le client demande la prolongation par un `DHCPREQUEST` envoyé
  **en unicast au serveur qui a accordé le bail** ; celui-ci répond par un `DHCPACK` et le bail
  repart pour une durée entière. Il n'y a ni `DHCPDISCOVER` ni `DHCPOFFER` ;
- **à T2**, 87,5 % du bail, si ce serveur n'a pas répondu : le client **diffuse** son
  `DHCPREQUEST`, pour que n'importe quel serveur du réseau puisse prolonger le bail ;
- **à l'expiration** : le client retire l'adresse de son interface et reprend tout depuis le
  `DHCPDISCOVER`.

En fonctionnement normal un bail est donc prolongé bien avant son terme et la machine garde la
même adresse indéfiniment : elle ne la perd que si aucun serveur ne lui répond pendant toute la
seconde moitié du bail.

### @@sec@@ Libération, redémarrage, changement de réseau

- **Libération** : un client qui s'arrête proprement envoie un `DHCPRELEASE` et le serveur peut
  réattribuer l'adresse aussitôt. Un client éteint brutalement n'envoie rien : son adresse reste
  immobilisée jusqu'à l'expiration du bail.
- **Redémarrage** : un client qui a gardé la trace d'un bail encore valide ne repart pas du
  `DHCPDISCOVER`, il diffuse directement un `DHCPREQUEST` pour son ancienne adresse. Si elle
  convient toujours, le serveur répond `DHCPACK`.
- **Changement de réseau** : si l'adresse redemandée n'appartient pas au réseau où le client se
  trouve maintenant (cas d'un téléphone ou d'un ordinateur portable déplacé), un serveur répond `DHCPNAK` ; le client abandonne cette adresse et recommence par un
  `DHCPDISCOVER`. Sans ce refus, il attend inutilement avant de s'y résoudre.

### @@sec@@ Éviter les doublons

Pour éviter qu'une adresse de la plage d'allocation du serveur ne soit utilisée par une machine configurée à la main et ensuite attribuée par le serveur
à une deuxième machine, deux garde-fous existent :

- avant de proposer une adresse dynamique, `dhcpd` lui envoie un `ping` et attend une seconde
  (c'est pourquoi une première offre arrive avec une seconde de retard). Si une machine répond,
  l'adresse est mise à l'écart (*abandonnée*) et le client, qui répète sa demande, s'en voit
  proposer une autre ;
- le client peut vérifier de son côté, par une requête ARP, que personne n'utilise l'adresse
  reçue et la refuser par un `DHCPDECLINE`.

### @@sec@@ Durée de bail

On configure la durée du bail proposée par les serveurs DHCP en fonction de l'usage :

- si le bail est court (quelques minutes), les adresses des machines parties sont vite récupérées.
  C'est le cas par exemple des réseaux des lieux publics, où il peut venir plus de machines en une
  journée qu'il n'y a d'adresses disponibles ;
- si le bail est long (plusieurs heures à plusieurs jours), il y a moins de trafic réseau et
  surtout les postes restent fonctionnels malgré une longue panne du serveur.
""": """

Die Adresse wird nicht verschenkt, sondern **vorübergehend zugeteilt**: Die Lease hat eine Dauer (Option 51),
nach deren Ablauf der Client die Adresse nicht mehr verwenden darf, wenn er keine Verlängerung erhalten hat.

```
  Erhalt               T1 = 50 %                 T2 = 87,5 %      Ablauf
  |------------------------|--------------------------|----------------|
  | laufende Lease         | Erneuerung:              | Rebinding:     |
  | (nichts wird gesendet) | Unicast-DHCPREQUEST      | DHCPREQUEST    |
  |                        | an den Server der Lease  | per Broadcast  |
```

- **bei T1**, der Hälfte der Lease: Der Client bittet um Verlängerung mit einem `DHCPREQUEST`, der
  **per Unicast an den Server gesendet wird, der die Lease gewährt hat**; dieser antwortet mit einem
  `DHCPACK`, und die Lease beginnt erneut für ihre volle Dauer. Es gibt weder `DHCPDISCOVER` noch `DHCPOFFER`;
- **bei T2**, 87,5 % der Lease, wenn dieser Server nicht geantwortet hat: Der Client sendet seinen
  `DHCPREQUEST` **per Broadcast**, damit jeder beliebige Server des Netzes die Lease verlängern kann;
- **beim Ablauf**: Der Client entfernt die Adresse von seinem Interface und beginnt wieder ganz von vorn
  mit dem `DHCPDISCOVER`.

Im Normalbetrieb wird eine Lease also lange vor ihrem Ende verlängert, und die Maschine behält
dieselbe Adresse unbegrenzt: Sie verliert sie nur, wenn während der gesamten zweiten Hälfte der
Lease kein Server antwortet.

### @@sec@@ Freigabe, Neustart, Netzwechsel

- **Freigabe**: Ein Client, der sich ordnungsgemäß beendet, sendet ein `DHCPRELEASE`, und der Server
  kann die Adresse sofort neu vergeben. Ein abrupt ausgeschalteter Client sendet nichts: Seine Adresse
  bleibt bis zum Ablauf der Lease blockiert.
- **Neustart**: Ein Client, der sich eine noch gültige Lease gemerkt hat, beginnt nicht beim
  `DHCPDISCOVER`, sondern sendet direkt einen `DHCPREQUEST` für seine alte Adresse per Broadcast. Passt
  sie noch, antwortet der Server mit `DHCPACK`.
- **Netzwechsel**: Gehört die erneut angeforderte Adresse nicht zu dem Netz, in dem sich der Client
  jetzt befindet (etwa ein Telefon oder ein Laptop, das den Ort gewechselt hat), antwortet ein Server mit `DHCPNAK`; der Client gibt diese Adresse auf und beginnt neu mit einem
  `DHCPDISCOVER`. Ohne diese Ablehnung wartet er unnötig lange, bevor er sich damit abfindet.

### @@sec@@ Doppelte Adressen vermeiden

Damit eine Adresse aus dem Vergabebereich des Servers nicht von einer von Hand konfigurierten Maschine verwendet und anschließend vom Server
einer zweiten Maschine zugewiesen wird, gibt es zwei Schutzmechanismen:

- bevor `dhcpd` eine dynamische Adresse anbietet, sendet er einen `ping` an sie und wartet eine Sekunde
  (deshalb kommt ein erstes Angebot mit einer Sekunde Verzögerung an). Antwortet eine Maschine, wird
  die Adresse beiseitegelegt (*abandoned*), und dem Client, der seine Anfrage wiederholt, wird eine
  andere angeboten;
- der Client kann seinerseits mit einer ARP-Anfrage prüfen, dass niemand die erhaltene Adresse
  verwendet, und sie mit einem `DHCPDECLINE` ablehnen.

### @@sec@@ Leasedauer

Die von den DHCP-Servern angebotene Leasedauer wird je nach Verwendung des Netzes konfiguriert:

- bei einer kurzen Lease (einige Minuten) werden die Adressen der Maschinen, die gegangen sind, schnell
  zurückgewonnen. Das ist zum Beispiel bei den Netzen öffentlicher Orte der Fall, wo an einem Tag mehr
  Maschinen kommen können, als Adressen verfügbar sind;
- bei einer langen Lease (mehrere Stunden bis mehrere Tage) gibt es weniger Netzverkehr, und vor
  allem bleiben die Arbeitsplatzrechner trotz eines langen Ausfalls des Servers funktionsfähig.
""",
        """

L'option `routers` ne donne au client qu'une **route par défaut**. C'est insuffisant lorsque le
réseau comporte plusieurs routeurs et que le routeur par défaut ne connaît pas tous les réseaux. Dans ce cas le serveur
 DHCP peut distribuer d'autres routes.

| option | code | contenu |
|--------|------|---------|
| `static-routes` | 33 | des routes sans masque, vers des adresses : conçue avant les réseaux sans classe, à éviter |
| routes sans classe (*classless static routes*) | 121 | des routes vers des réseaux de préfixe quelconque ([RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), 2002) : c'est elle qu'on utilise |

### @@sec@@ Le codage de l'option 121

L'option est une suite d'octets. Chaque route s'y écrit : la **longueur du préfixe**, puis les
seuls **octets significatifs** de l'adresse du réseau (ceux que couvre le préfixe), puis les
**quatre octets du routeur**.

| route | codage |
|-------|--------|
| `198.51.100.0/24` par `192.0.2.254` | `24, 198,51,100, 192,0,2,254` |
| `172.16.0.0/12` par `192.0.2.254` | `12, 172,16, 192,0,2,254` |
| `10.0.0.0/8` par `192.0.2.254` | `8, 10, 192,0,2,254` |
| route par défaut par `192.0.2.1` | `0, 192,0,2,1` |

### @@sec@@ Configuration du serveur

`dhcpd` ne connaît pas cette option par son nom : il faut la **déclarer**, une fois et hors de
tout bloc, avant de lui donner une valeur dans le `subnet` concerné.

```
option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;
    option routers 192.0.2.1;
    option rfc3442-classless-static-routes 24, 198,51,100, 192,0,2,254, 0, 192,0,2,1;
}
```

Trois règles :

- **un client qui reçoit l'option 121 ignore l'option `routers`** : la route par défaut doit donc
  figurer **aussi** dans l'option 121. On garde `option routers` pour les clients qui ne
  connaissent pas l'option 121 ;
- les routeurs cités doivent être sur le réseau du client : l'option se place dans le `subnet` de
  ce réseau, pas parmi les options globales ;
- `dhcpd` n'envoie l'option qu'aux clients qui la demandent (option 55), ce que fait `dhclient`.

Le nom donné à l'option est libre, puisque seul le code 121 voyage. Celui de l'exemple est le nom
qu'emploie `dhclient`.

### @@sec@@ Utilisation par le client

`dhclient` installe les routes reçues **à l'obtention d'un bail**, pas lors d'un simple
renouvellement : après une modification sur le serveur, il faut dedemander un bail (`ifdown eth0` puis
`ifup eth0`).

```
ip route                                             # les routes installées
grep classless /var/lib/dhcp/dhclient.eth0.leases    # l'option reçue
```

Dans le fichier de baux, l'option apparaît telle que le serveur l'a envoyée :

```
  option rfc3442-classless-static-routes 24,198,51,100,192,0,2,254,0,192,0,2,1;
```
""": """

Die Option `routers` gibt dem Client nur eine **Default-Route**. Das reicht nicht, wenn das
Netz mehrere Router hat und der Default-Router nicht alle Netze kennt. In diesem Fall kann der
DHCP-Server weitere Routen verteilen.

| Option | Code | Inhalt |
|--------|------|--------|
| `static-routes` | 33 | Routen ohne Maske, zu Adressen: vor den klassenlosen Netzen entworfen, zu vermeiden |
| klassenlose Routen (*classless static routes*) | 121 | Routen zu Netzen mit beliebiger Präfixlänge ([RFC 3442](https://www.rfc-editor.org/rfc/rfc3442), 2002): Diese Option verwendet man |

### @@sec@@ Die Kodierung der Option 121

Die Option ist eine Folge von Bytes. Jede Route wird darin so geschrieben: die **Präfixlänge**, dann
nur die **signifikanten Bytes** der Netzadresse (die vom Präfix abgedeckten), dann die
**vier Bytes des Routers**.

| Route | Kodierung |
|-------|-----------|
| `198.51.100.0/24` über `192.0.2.254` | `24, 198,51,100, 192,0,2,254` |
| `172.16.0.0/12` über `192.0.2.254` | `12, 172,16, 192,0,2,254` |
| `10.0.0.0/8` über `192.0.2.254` | `8, 10, 192,0,2,254` |
| Default-Route über `192.0.2.1` | `0, 192,0,2,1` |

### @@sec@@ Konfiguration des Servers

`dhcpd` kennt diese Option nicht unter ihrem Namen: Sie muss **deklariert** werden, einmal und
außerhalb jedes Blocks, bevor ihr im betreffenden `subnet` ein Wert gegeben wird.

```
option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;
    option routers 192.0.2.1;
    option rfc3442-classless-static-routes 24, 198,51,100, 192,0,2,254, 0, 192,0,2,1;
}
```

Drei Regeln:

- **Ein Client, der die Option 121 erhält, ignoriert die Option `routers`**: Die Default-Route muss
  daher **auch** in der Option 121 stehen. `option routers` behält man für die Clients, die die
  Option 121 nicht kennen;
- die genannten Router müssen im Netz des Clients liegen: Die Option gehört in das `subnet` dieses
  Netzes, nicht zu den globalen Optionen;
- `dhcpd` sendet die Option nur an die Clients, die sie anfordern (Option 55), was `dhclient` tut.

Der Name der Option ist frei wählbar, da nur der Code 121 übertragen wird. Der Name im Beispiel ist
der, den `dhclient` verwendet.

### @@sec@@ Verwendung durch den Client

`dhclient` installiert die erhaltenen Routen **beim Erhalt einer Lease**, nicht bei einer bloßen
Erneuerung: Nach einer Änderung am Server muss erneut eine Lease angefordert werden (`ifdown eth0`, dann
`ifup eth0`).

```
ip route                                             # die installierten Routen
grep classless /var/lib/dhcp/dhclient.eth0.leases    # die erhaltene Option
```

In der Lease-Datei erscheint die Option so, wie der Server sie gesendet hat:

```
  option rfc3442-classless-static-routes 24,198,51,100,192,0,2,254,0,192,0,2,1;
```
""",
        """

Pour communiquer en IPv4, une machine a besoin de multiples informations : son **adresse IP**,
le **masque** de son réseau, l'adresse du **routeur par défaut** (et éventuellement
les autres routes statiques nécessaires). et celle d'un **serveur DNS**.
Les saisir à la main est fastidieux et de fait impossible dans le cas de portables qui se connectent
à différents réseaux ou dès que le parc de machines considéré atteint une certaine taille.

**DHCP** automatise cette configuration : un serveur DHCP fournit ces informations sur demande aux clients
DHCP et s'assure qu'une adresse IP n'est allouée qu'à une machine à la fois.

Le serveur peut également fournir d'autres informations au client comme par exemple son nom (*hostname*), les adresses des serveurs de synchronisation du temps (NTP).

Un serveur peut attribuer une adresse de deux façons :

- **adresse dynamique** : l'adresse est prise dans une plage et **allouée pour une durée limitée** (durée du *bail*). Rendue ou expirée, 
elle pourra être attribuée à une autre machine.
- **adresse fixe** (*réservation*) : l'administrateur a associé une adresse à une machine
  précise, identifiée par l'adresse MAC de son interface réseau.

DHCP a été créé en 1993. Il prolonge **BOOTP** (1985), conçu pour démarrer des stations sans disque,
dont il garde le format de message et les ports UDP : c'est pourquoi les outils de capture
parlent de `BOOTP/DHCP`. 

Textes de référence actuels (en anglais) : [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (le protocole, 1997),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (les options, 1997),
[RFC 3046](https://www.rfc-editor.org/rfc/rfc3046) (l'option ajoutée par les relais, 2001).
""": """

Um über IPv4 zu kommunizieren, braucht eine Maschine zahlreiche Informationen: ihre **IP-Adresse**,
die **Maske** ihres Netzes, die Adresse des **Default-Routers** (und gegebenenfalls die weiteren
nötigen statischen Routen) und die eines **DNS-Servers**.
Sie von Hand einzugeben ist mühsam und praktisch unmöglich bei Laptops, die sich mit verschiedenen
Netzen verbinden, oder sobald der betrachtete Maschinenpark eine gewisse Größe erreicht.

**DHCP** automatisiert diese Konfiguration: Ein DHCP-Server liefert diese Informationen auf Anfrage an die
DHCP-Clients und stellt sicher, dass eine IP-Adresse immer nur einer Maschine zugeteilt ist.

Der Server kann dem Client auch weitere Informationen liefern, zum Beispiel seinen Namen (*hostname*) oder die Adressen der Zeitserver (NTP).

Ein Server kann eine Adresse auf zwei Arten zuweisen:

- **dynamische Adresse**: Die Adresse wird aus einem Bereich genommen und **für eine begrenzte Zeit zugeteilt** (die Dauer der *Lease*).
  Zurückgegeben oder abgelaufen, kann sie einer anderen Maschine zugewiesen werden.
- **feste Adresse** (*Reservierung*): Der Administrator hat einer bestimmten Maschine, erkennbar an der
  MAC-Adresse ihres Netzwerk-Interfaces, eine Adresse zugeordnet.

DHCP wurde 1993 geschaffen. Es erweitert **BOOTP** (1985), das zum Starten plattenloser Arbeitsstationen
entworfen wurde, und übernimmt dessen Nachrichtenformat und UDP-Ports: Deshalb sprechen die Mitschnittwerkzeuge
von `BOOTP/DHCP`.

Aktuelle Referenztexte (auf Englisch): [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (das Protokoll, 1997),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) (die Optionen, 1997),
[RFC 3046](https://www.rfc-editor.org/rfc/rfc3046) (die von den Relays hinzugefügte Option, 2001).
""",
        """

Pour pallier au risque de défaillance d'un serveur DHCP unique sur un réseau, rien
n'interdit d'avoir plusieurs serveurs DHCP sur un réseau : tous reçoivent le `DHCPDISCOVER`,
tous répondent par un `DHCPOFFER`, et le client choisit (en général la première offre). 

On peut les configurer de deux façons :

- avec des **plages disjointes** (*split scope*) : les deux serveurs sont indépendants et ne se
  connaissent pas. Ils ne partagent pas leurs baux : leurs plages dynamiques ne doivent
  donc avoir **aucune adresse commune**, tandis que les options et les réservations doivent
  être **identiques** sur les deux ;
- **failover** : les deux serveurs partagent **la même plage** et se synchronisent par une
  connexion TCP.

### @@sec@@ Plages disjointes

C'est la solution la plus simple, et elle fonctionne avec n'importe quels serveurs. Ses limites :
chaque serveur ne dispose que de sa part des adresses (si l'un tombe, l'autre doit pouvoir
servir seul toutes les machines), toute modification est à reporter à la main sur les deux, et
une machine peut changer d'adresse en changeant de serveur.

### @@sec@@ Failover

La plage est placée dans un `pool` rattaché à une relation `failover peer` déclarée sur les
deux serveurs (l'un `primary`, l'autre `secondary`) :

```
failover peer "lan2" {
    primary;                           # "secondary;" sur l'autre serveur
    address 192.0.2.2;                 # adresse de ce serveur
    port 647;
    peer address 192.0.2.3;            # adresse de l'autre serveur
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt 120;                          # sur le serveur primaire uniquement
    split 128;                         # sur le serveur primaire uniquement
}

subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool {
        failover peer "lan2";
        deny dynamic bootp clients;
        range 198.51.100.100 198.51.100.150;
    }
}
```

| paramètre | rôle |
|-----------|------|
| `address`, `port`, `peer address`, `peer port` | les deux extrémités de la connexion TCP entre les serveurs |
| `max-response-delay` | secondes de silence du partenaire avant de considérer la liaison comme coupée |
| `max-unacked-updates` | nombre de mises à jour qui peuvent rester sans accusé de réception du partenaire |
| `split 128` | répartition des clients entre les serveurs : 128 sur 256, soit moitié-moitié |
| `load balance max seconds` | au-delà de cette attente du client (champ `secs`), les deux serveurs lui répondent |
| `mclt` | *Maximum Client Lead Time* : avance maximale d'un bail sur ce que le partenaire en sait |

En fonctionnement normal (`Both servers normal` dans le journal) les serveurs se
répartissent les clients (`split 128` : moitié-moitié) et un seul répond à un client donné ;
si l'un tombe, l'autre sert tout le monde. Tant qu'un bail n'a pas été confirmé par les deux
serveurs, sa durée est limitée au **MCLT** (*Maximum Client Lead Time*) : le premier bail d'un
client est donc court, et c'est en le renouvelant qu'il obtient la durée normale.

Les adresses libres du `pool` sont réparties entre les deux serveurs (`free` pour le primaire,
`backup` pour le secondaire dans `dhcpd.leases`), si bien que chacun peut encore en attribuer
quand il est seul. L'état de la relation est noté dans le journal et dans `dhcpd.leases` :

| état | situation |
|------|-----------|
| `recover`, `recover-done` | démarrage : les serveurs échangent ce qu'ils savent des baux |
| `normal` | les deux serveurs se voient et se synchronisent |
| `communications-interrupted` | le partenaire ne répond plus : chacun continue avec ses propres adresses libres, les baux étant limités au MCLT |
| `partner-down` | le partenaire est déclaré hors service par l'administrateur : le serveur restant reprend toute la plage |

Les deux serveurs doivent déclarer le même `pool`, et leurs horloges doivent être à la même
heure.
""": """

Um dem Risiko des Ausfalls eines einzigen DHCP-Servers in einem Netz zu begegnen, spricht
nichts dagegen, mehrere DHCP-Server in einem Netz zu betreiben: Alle empfangen den `DHCPDISCOVER`,
alle antworten mit einem `DHCPOFFER`, und der Client wählt (im Allgemeinen das erste Angebot).

Man kann sie auf zwei Arten konfigurieren:

- mit **disjunkten Bereichen** (*split scope*): Die beiden Server sind unabhängig und kennen
  einander nicht. Sie teilen ihre Leases nicht: Ihre dynamischen Bereiche dürfen daher
  **keine gemeinsame Adresse** haben, während die Optionen und die Reservierungen auf beiden
  **identisch** sein müssen;
- **Failover**: Die beiden Server teilen sich **denselben Bereich** und synchronisieren sich über eine
  TCP-Verbindung.

### @@sec@@ Disjunkte Bereiche

Das ist die einfachste Lösung, und sie funktioniert mit beliebigen Servern. Ihre Grenzen:
Jeder Server verfügt nur über seinen Teil der Adressen (fällt einer aus, muss der andere allein
alle Maschinen versorgen können), jede Änderung muss von Hand auf beide übertragen werden, und
eine Maschine kann ihre Adresse wechseln, wenn sie den Server wechselt.

### @@sec@@ Failover

Der Bereich wird in einen `pool` gelegt, der an eine auf beiden Servern deklarierte
`failover peer`-Beziehung gebunden ist (der eine `primary`, der andere `secondary`):

```
failover peer "lan2" {
    primary;                           # "secondary;" auf dem anderen Server
    address 192.0.2.2;                 # Adresse dieses Servers
    port 647;
    peer address 192.0.2.3;            # Adresse des anderen Servers
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt 120;                          # nur auf dem primären Server
    split 128;                         # nur auf dem primären Server
}

subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool {
        failover peer "lan2";
        deny dynamic bootp clients;
        range 198.51.100.100 198.51.100.150;
    }
}
```

| Parameter | Rolle |
|-----------|-------|
| `address`, `port`, `peer address`, `peer port` | die beiden Enden der TCP-Verbindung zwischen den Servern |
| `max-response-delay` | Sekunden ohne Nachricht vom Partner, bevor die Verbindung als unterbrochen gilt |
| `max-unacked-updates` | Anzahl der Aktualisierungen, die vom Partner unbestätigt bleiben dürfen |
| `split 128` | Aufteilung der Clients auf die Server: 128 von 256, also je zur Hälfte |
| `load balance max seconds` | wartet der Client länger (Feld `secs`), antworten ihm beide Server |
| `mclt` | *Maximum Client Lead Time*: maximaler Vorsprung einer Lease gegenüber dem, was der Partner von ihr weiß |

Im Normalbetrieb (`Both servers normal` im Journal) teilen sich die Server die
Clients (`split 128`: je zur Hälfte), und nur einer antwortet einem bestimmten Client;
fällt einer aus, versorgt der andere alle. Solange eine Lease nicht von beiden
Servern bestätigt wurde, ist ihre Dauer auf die **MCLT** (*Maximum Client Lead Time*) begrenzt: Die erste
Lease eines Clients ist daher kurz, und erst durch ihre Erneuerung erhält er die normale Dauer.

Die freien Adressen des `pool` werden zwischen den beiden Servern aufgeteilt (`free` für den primären,
`backup` für den sekundären in `dhcpd.leases`), sodass jeder noch welche vergeben kann,
wenn er allein ist. Der Zustand der Beziehung wird im Journal und in `dhcpd.leases` vermerkt:

| Zustand | Situation |
|---------|-----------|
| `recover`, `recover-done` | Start: Die Server tauschen aus, was sie über die Leases wissen |
| `normal` | Die beiden Server sehen sich und synchronisieren sich |
| `communications-interrupted` | Der Partner antwortet nicht mehr: Jeder macht mit seinen eigenen freien Adressen weiter, die Leases sind auf die MCLT begrenzt |
| `partner-down` | Der Partner wurde vom Administrator für außer Betrieb erklärt: Der verbleibende Server übernimmt den ganzen Bereich |

Die beiden Server müssen denselben `pool` deklarieren, und ihre Uhren müssen dieselbe Zeit
anzeigen.
""",
        """

Tous les messages ont le même format, hérité de BOOTP : des champs fixes, puis une liste
d'**options**.

| champ | contenu | dans `tcpdump -v` |
|-------|---------|-------------------|
| `op` | sens du message : requête (du client) ou réponse (du serveur) | `Request` / `Reply` |
| `xid` | identifiant de transaction, choisi par le client et recopié par le serveur : il relie les réponses à la demande | `xid` |
| `secs` | secondes écoulées depuis que le client cherche une adresse | `secs` |
| `flags` | drapeau *broadcast* : « répondez-moi en diffusion » | `Flags` |
| `ciaddr` | adresse **actuelle** du client, quand il en a déjà une (renouvellement) | `Client-IP` |
| `yiaddr` | *your address* : l'adresse que le serveur attribue au client | `Your-IP` |
| `siaddr` | serveur à contacter pour un démarrage par le réseau | `Server-IP` |
| `giaddr` | adresse du relais qui a fait suivre la demande (nulle sans relais) | `Gateway-IP` |
| `chaddr` | adresse matérielle (MAC) du client | `Client-Ethernet-Address` |
| `hops` | nombre de relais traversés | `hops` |

`tcpdump` n'affiche que les champs non nuls : pas de `Gateway-IP` sans relais, pas de `Your-IP`
dans un message du client.

Tout le reste voyage dans les options, chacune identifiée par un **code**. Le type du message
est lui-même une option (53) ; le client liste les paramètres qu'il souhaite (option 55) et le
serveur lui renvoie ceux qu'il connaît.

| code | nom dans `dhcpd.conf` et dans les fichiers de baux | contenu | dans `tcpdump -v` |
|------|------|---------|-------------------|
| 1 | `subnet-mask` | masque du réseau | `Subnet-Mask` |
| 3 | `routers` | routeur(s) par défaut | `Default-Gateway` |
| 6 | `domain-name-servers` | serveur(s) DNS | `Domain-Name-Server` |
| 12 | `host-name` | nom de la machine | `Hostname` |
| 15 | `domain-name` | domaine DNS, qui complète les noms courts (`ping srv1`) | `Domain-Name` |
| 28 | `broadcast-address` | adresse de diffusion du réseau | `BR` |
| 33 | `static-routes` | routes vers des adresses, sans masque (section @@ref:routes@@) | `Static-Route` |
| 42 | `ntp-servers` | serveurs de temps | `NTP` |
| 50 | `dhcp-requested-address` | adresse que le client souhaite obtenir | `Requested-IP` |
| 51 | `dhcp-lease-time` | durée du bail, en secondes | `Lease-Time` |
| 53 | `dhcp-message-type` | type du message (`DHCPDISCOVER`, `DHCPOFFER`…) | `DHCP-Message` |
| 54 | `dhcp-server-identifier` | adresse du serveur qui fait l'offre, ou que le client retient | `Server-ID` |
| 55 | `dhcp-parameter-request-list` | liste des options demandées par le client | `Parameter-Request` |
| 58 | `dhcp-renewal-time` | instant T1 (section @@ref:lease@@) | `RN` |
| 59 | `dhcp-rebinding-time` | instant T2 (section @@ref:lease@@) | `RB` |
| 61 | `dhcp-client-identifier` | identifiant du client, quand il n'utilise pas son adresse MAC | `Client-ID` |
| 82 | (ajoutée par un relais) | informations sur le point de raccordement du client | `Agent-Information` |
| 121 | `rfc3442-classless-static-routes` (à déclarer) | routes vers des réseaux, en plus de la route par défaut (section @@ref:routes@@) | `Classless-Static-Route` |
""": """

Alle Nachrichten haben dasselbe, von BOOTP geerbte Format: feste Felder, dann eine Liste von
**Optionen**.

| Feld | Inhalt | in `tcpdump -v` |
|------|--------|-----------------|
| `op` | Richtung der Nachricht: Anfrage (vom Client) oder Antwort (vom Server) | `Request` / `Reply` |
| `xid` | Transaktionskennung, vom Client gewählt und vom Server übernommen: Sie ordnet die Antworten der Anfrage zu | `xid` |
| `secs` | Sekunden, seit der Client nach einer Adresse sucht | `secs` |
| `flags` | *Broadcast*-Flag: „Antworten Sie mir per Broadcast“ | `Flags` |
| `ciaddr` | **aktuelle** Adresse des Clients, wenn er schon eine hat (Erneuerung) | `Client-IP` |
| `yiaddr` | *your address*: die Adresse, die der Server dem Client zuweist | `Your-IP` |
| `siaddr` | Server, der für einen Start über das Netz zu kontaktieren ist | `Server-IP` |
| `giaddr` | Adresse des Relays, das die Anfrage weitergeleitet hat (null ohne Relay) | `Gateway-IP` |
| `chaddr` | Hardwareadresse (MAC) des Clients | `Client-Ethernet-Address` |
| `hops` | Anzahl der durchlaufenen Relays | `hops` |

`tcpdump` zeigt nur die Felder an, die nicht null sind: kein `Gateway-IP` ohne Relay, kein `Your-IP`
in einer Nachricht des Clients.

Alles Übrige wird in den Optionen übertragen, jede durch einen **Code** gekennzeichnet. Der Nachrichtentyp
ist selbst eine Option (53); der Client listet die gewünschten Parameter auf (Option 55), und der
Server schickt ihm diejenigen zurück, die er kennt.

| Code | Name in `dhcpd.conf` und in den Lease-Dateien | Inhalt | in `tcpdump -v` |
|------|------|---------|-------------------|
| 1 | `subnet-mask` | Netzmaske | `Subnet-Mask` |
| 3 | `routers` | Default-Router | `Default-Gateway` |
| 6 | `domain-name-servers` | DNS-Server | `Domain-Name-Server` |
| 12 | `host-name` | Name der Maschine | `Hostname` |
| 15 | `domain-name` | DNS-Domain, die kurze Namen ergänzt (`ping srv1`) | `Domain-Name` |
| 28 | `broadcast-address` | Broadcast-Adresse des Netzes | `BR` |
| 33 | `static-routes` | Routen zu Adressen, ohne Maske (Abschnitt @@ref:routes@@) | `Static-Route` |
| 42 | `ntp-servers` | Zeitserver | `NTP` |
| 50 | `dhcp-requested-address` | Adresse, die der Client erhalten möchte | `Requested-IP` |
| 51 | `dhcp-lease-time` | Leasedauer in Sekunden | `Lease-Time` |
| 53 | `dhcp-message-type` | Typ der Nachricht (`DHCPDISCOVER`, `DHCPOFFER`…) | `DHCP-Message` |
| 54 | `dhcp-server-identifier` | Adresse des Servers, der das Angebot macht, oder den der Client wählt | `Server-ID` |
| 55 | `dhcp-parameter-request-list` | Liste der vom Client angeforderten Optionen | `Parameter-Request` |
| 58 | `dhcp-renewal-time` | Zeitpunkt T1 (Abschnitt @@ref:lease@@) | `RN` |
| 59 | `dhcp-rebinding-time` | Zeitpunkt T2 (Abschnitt @@ref:lease@@) | `RB` |
| 61 | `dhcp-client-identifier` | Kennung des Clients, wenn er nicht seine MAC-Adresse verwendet | `Client-ID` |
| 82 | (von einem Relay hinzugefügt) | Informationen über den Anschlusspunkt des Clients | `Agent-Information` |
| 121 | `rfc3442-classless-static-routes` (zu deklarieren) | Routen zu Netzen, zusätzlich zur Default-Route (Abschnitt @@ref:routes@@) | `Classless-Static-Route` |
""",
        """

Une diffusion n'est jamais routé : un client ne peut pas atteindre un serveur situé
sur un autre réseau. Un **agent relais**, placé sur le routeur, écoute les diffusions des
clients et les retransmet **en unicast** au(x) serveur(s) après avoir inscrit dans le champ
**`giaddr`** du message sa propre adresse sur le réseau du client.

```
   client                relais (routeur)                            serveur
     |                          |                                        |
     |--- DHCPDISCOVER -------->|                                        |
     |    (diffusion)           |--- DHCPDISCOVER ---------------------->|
     |                          |    unicast, giaddr = adresse du relais |
     |                          |<--- DHCPOFFER -------------------------|
     |<--- DHCPOFFER -----------|    envoyé à l'adresse giaddr           |
     |                          |                                        |
     |   puis, par le même chemin : DHCPREQUEST et DHCPACK               |
```

Le serveur :

- choisit le `subnet` (et donc la plage) d'après `giaddr` : il lui faut une déclaration
  `subnet` pour le réseau distant, avec une option `routers` **propre à ce réseau** ;
- répond au relais, à l'adresse `giaddr` (il doit donc avoir une route vers ce réseau) ;
  le relais remet la réponse au client.

Un seul serveur peut ainsi servir tous les réseaux d'un site, sans y avoir d'interface. Les
**renouvellements**, eux, ne passent pas par le relais : le client, qui a désormais une adresse,
écrit directement au serveur, ce qui suppose que le routage fonctionne entre les deux réseaux.
Un relais peut ajouter à la demande l'option 82, qui indique au serveur par où le client est
raccordé. 

Le serveur relais de l'ISC se configure dans `/etc/default/isc-dhcp-relay` :

```
SERVERS="192.0.2.2"          # adresse(s) du ou des serveurs, séparées par des espaces
INTERFACES="eth1 eth2"       # interfaces d'écoute
OPTIONS=""
```

`dhcrelay` doit écouter sur l'interface des **clients** et sur celle par laquelle arrivent
les **réponses des serveurs** (sinon les demandes partent mais les réponses sont ignorées).
On peut préciser le rôle de chaque interface avec `INTERFACES=""` et
`OPTIONS="-id eth2 -iu eth1"` (`-id` : côté clients, `-iu` : côté serveurs).

```
systemctl restart isc-dhcp-relay
ps -C dhcrelay -o pid,args             # seule vérification fiable que le relais tourne
dhcrelay -d -i eth1 -i eth2 192.0.2.2  # au premier plan, avec les messages (Ctrl-C pour arrêter)
```

`systemctl` annonce le service actif même quand `dhcrelay` a refusé de démarrer.
""": """

Ein Broadcast wird nie geroutet: Ein Client kann keinen Server erreichen, der sich in einem
anderen Netz befindet. Ein **Relay-Agent** auf dem Router empfängt die Broadcasts der
Clients und leitet sie **per Unicast** an den oder die Server weiter, nachdem er in das Feld
**`giaddr`** der Nachricht seine eigene Adresse im Netz des Clients eingetragen hat.

```
   Client                Relay (Router)                              Server
     |                          |                                        |
     |--- DHCPDISCOVER -------->|                                        |
     |    (Broadcast)           |--- DHCPDISCOVER ---------------------->|
     |                          |    Unicast, giaddr = Relay-Adresse     |
     |                          |<--- DHCPOFFER -------------------------|
     |<--- DHCPOFFER -----------|    an die Adresse giaddr gesendet      |
     |                          |                                        |
     |   dann auf demselben Weg: DHCPREQUEST und DHCPACK                 |
```

Der Server:

- wählt das `subnet` (und damit den Bereich) anhand von `giaddr`: Er braucht eine `subnet`-Deklaration
  für das entfernte Netz, mit einer Option `routers`, die **diesem Netz eigen** ist;
- antwortet dem Relay an der Adresse `giaddr` (er muss also eine Route zu diesem Netz haben);
  das Relay übergibt die Antwort dem Client.

So kann ein einziger Server alle Netze eines Standorts versorgen, ohne dort ein Interface zu haben. Die
**Erneuerungen** dagegen laufen nicht über das Relay: Der Client, der jetzt eine Adresse hat,
schreibt direkt an den Server, was voraussetzt, dass das Routing zwischen den beiden Netzen funktioniert.
Ein Relay kann der Anfrage die Option 82 hinzufügen, die dem Server mitteilt, wo der Client
angeschlossen ist.

Das Relay von ISC wird in `/etc/default/isc-dhcp-relay` konfiguriert:

```
SERVERS="192.0.2.2"          # Adresse(n) des Servers oder der Server, durch Leerzeichen getrennt
INTERFACES="eth1 eth2"       # Interfaces, auf denen gelauscht wird
OPTIONS=""
```

`dhcrelay` muss auf dem Interface der **Clients** lauschen und auf dem, über das die
**Antworten der Server** ankommen (sonst gehen die Anfragen hinaus, aber die Antworten werden ignoriert).
Die Rolle jedes Interfaces lässt sich mit `INTERFACES=""` und
`OPTIONS="-id eth2 -iu eth1"` angeben (`-id`: Seite der Clients, `-iu`: Seite der Server).

```
systemctl restart isc-dhcp-relay
ps -C dhcrelay -o pid,args             # einzige zuverlässige Prüfung, dass das Relay läuft
dhcrelay -d -i eth1 -i eth2 192.0.2.2  # im Vordergrund, mit den Meldungen (Strg-C zum Beenden)
```

`systemctl` meldet den Dienst als aktiv, selbst wenn `dhcrelay` den Start verweigert hat.
""",
        """

Une machine qui démarre sans configuration ne connaît ni son adresse, ni son réseau, ni même
l'adresse d'un serveur : elle ne peut qu'envoyer une demande à l'adresse de broadcast de son réseau local.
L'échange nécessaire à l'attribution d'une adresse IP comporte quatre messages :

```
   client                                            serveur
     |                                                  |
     |--- DHCPDISCOVER (diffusion) -------------------->|   y a-t-il un serveur sur le réseau ?
     |<--- DHCPOFFER -----------------------------------|   proposition d'une adresse et d'une durée de bail par le serveur
     |--- DHCPREQUEST (diffusion) --------------------->|   acceptation d'une offre (pour une certaine durée) par le client
     |<--- DHCPACK -------------------------------------|   le serveur accuse réception de la demande du client, qui peut utiliser l'IP allouée
     |                                                  |
```

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPDISCOVER` | client | recherche des serveurs DHCP sur le réseau |
| `DHCPOFFER` | serveur | propose une adresse, une durée de bail et des paramètres |
| `DHCPREQUEST` | client | accepte **une** offre en nommant le serveur retenu et la durée de bail (ou prolonge un bail) |
| `DHCPACK` | serveur | confirme : le bail est accordé, le client configure son interface |

Sans réponse, le client répète son `DHCPDISCOVER` à intervalles de plus en plus longs. Si
plusieurs serveurs répondent, il reçoit plusieurs offres et en retient une, en général la
première. Une adresse proposée reste mise de côté par le serveur pendant deux minutes environ : si
le client ne la confirme pas, elle redevient disponible.

### @@sec@@ Transport et adresses


DHCP est transporté par **UDP** : le serveur (comme le relais) écoute sur le port **67**, le
client sur le port **68**. Tant que le client n'a pas d'adresse :

- il émet avec l'adresse source `0.0.0.0` (« pas encore d'adresse ») vers l'adresse de diffusion
  `255.255.255.255`, dans une trame Ethernet destinée à `ff:ff:ff:ff:ff:ff` : toutes les machines
  du réseau local la reçoivent, aucun routeur ne la fait suivre ;
- le serveur lui répond directement (trame envoyée à l'adresse MAC du client, paquet destiné à
  l'adresse qu'il lui propose), ou en diffusion si le client l'a demandé par le drapeau
  *broadcast* du message ;
- le `DHCPREQUEST` est encore **diffusé**, alors que le client sait à quel serveur il s'adresse :
  c'est ainsi que les **autres** serveurs apprennent que leur offre n'est pas retenue.

### @@sec@@ Les autres messages

| message | émetteur | rôle |
|---------|----------|------|
| `DHCPNAK` | serveur | refuse un `DHCPREQUEST` (adresse étrangère au réseau, bail expiré et réattribué…) : le client recommence à zéro par un `DHCPDISCOVER` |
| `DHCPDECLINE` | client | signale que l'adresse reçue est déjà utilisée par une autre machine : le serveur la met à l'écart |
| `DHCPRELEASE` | client | rend son adresse avant la fin du bail (arrêt propre de l'interface) |
| `DHCPINFORM` | client | demande seulement des paramètres (DNS, domaine…) pour une adresse qu'il a déjà, configurée à la main |
""": """

Eine Maschine, die ohne Konfiguration startet, kennt weder ihre Adresse noch ihr Netz noch auch nur
die Adresse eines Servers: Sie kann nur eine Anfrage an die Broadcast-Adresse ihres lokalen Netzes senden.
Der Austausch, der für die Zuweisung einer IP-Adresse nötig ist, umfasst vier Nachrichten:

```
   Client                                            Server
     |                                                  |
     |--- DHCPDISCOVER (Broadcast) -------------------->|   gibt es einen Server im Netz?
     |<--- DHCPOFFER -----------------------------------|   der Server schlägt eine Adresse und eine Leasedauer vor
     |--- DHCPREQUEST (Broadcast) --------------------->|   der Client nimmt ein Angebot an (für eine bestimmte Dauer)
     |<--- DHCPACK -------------------------------------|   der Server bestätigt die Anfrage: Der Client darf die zugeteilte IP verwenden
     |                                                  |
```

| Nachricht | Absender | Rolle |
|-----------|----------|-------|
| `DHCPDISCOVER` | Client | sucht DHCP-Server im Netz |
| `DHCPOFFER` | Server | schlägt eine Adresse, eine Leasedauer und Parameter vor |
| `DHCPREQUEST` | Client | nimmt **ein** Angebot an und nennt dabei den gewählten Server und die Leasedauer (oder verlängert eine Lease) |
| `DHCPACK` | Server | bestätigt: Die Lease ist gewährt, der Client konfiguriert sein Interface |

Ohne Antwort wiederholt der Client seinen `DHCPDISCOVER` in immer längeren Abständen. Antworten
mehrere Server, erhält er mehrere Angebote und wählt eines aus, im Allgemeinen das
erste. Eine angebotene Adresse hält der Server etwa zwei Minuten lang zurück: Bestätigt
der Client sie nicht, wird sie wieder verfügbar.

### @@sec@@ Transport und Adressen


DHCP wird über **UDP** übertragen: Der Server (wie auch das Relay) lauscht auf Port **67**, der
Client auf Port **68**. Solange der Client keine Adresse hat:

- sendet er mit der Quelladresse `0.0.0.0` („noch keine Adresse“) an die Broadcast-Adresse
  `255.255.255.255`, in einem Ethernet-Frame an `ff:ff:ff:ff:ff:ff`: Alle Maschinen
  des lokalen Netzes empfangen ihn, kein Router leitet ihn weiter;
- antwortet ihm der Server direkt (Frame an die MAC-Adresse des Clients, Paket an
  die Adresse, die er ihm anbietet) oder per Broadcast, wenn der Client dies mit dem
  *Broadcast*-Flag der Nachricht verlangt hat;
- wird der `DHCPREQUEST` noch **per Broadcast** gesendet, obwohl der Client weiß, an welchen Server er sich wendet:
  So erfahren die **anderen** Server, dass ihr Angebot nicht angenommen wurde.

### @@sec@@ Die übrigen Nachrichten

| Nachricht | Absender | Rolle |
|-----------|----------|-------|
| `DHCPNAK` | Server | lehnt einen `DHCPREQUEST` ab (netzfremde Adresse, Lease abgelaufen und neu vergeben…): Der Client beginnt mit einem `DHCPDISCOVER` von vorn |
| `DHCPDECLINE` | Client | meldet, dass die erhaltene Adresse bereits von einer anderen Maschine verwendet wird: Der Server legt sie beiseite |
| `DHCPRELEASE` | Client | gibt seine Adresse vor dem Ende der Lease zurück (ordnungsgemäßes Deaktivieren des Interfaces) |
| `DHCPINFORM` | Client | fordert nur Parameter an (DNS, Domain…) für eine Adresse, die er schon hat und die von Hand konfiguriert ist |
""",
        """

```
dhclient -v eth0       # demande un bail, configure l'interface, puis reste en arrière-plan
dhclient -r -v eth0    # libère le bail et arrête le client
```

Avec `-v`, `dhclient` affiche le dialogue avec le serveur :

```
DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3
DHCPOFFER of 192.0.2.101 from 192.0.2.2
DHCPREQUEST for 192.0.2.101 on eth0 to 255.255.255.255 port 67
DHCPACK of 192.0.2.101 from 192.0.2.2
bound to 192.0.2.101 -- renewal in 1527 seconds.
```

Une fois le bail obtenu, `dhclient` configure l'adresse de l'interface, la route par défaut et
`/etc/resolv.conf` (par le script `/sbin/dhclient-script`), puis reste en arrière-plan pour
renouveler le bail. Dans `ip a`, l'adresse est marquée `dynamic` et sa durée de validité
restante est affichée (`valid_lft`).

| fichier | rôle |
|---------|------|
| `/etc/dhcp/dhclient.conf` | réglages du client |
| `/var/lib/dhcp/dhclient.leases` | baux obtenus par un `dhclient` lancé à la main |
| `/var/lib/dhcp/dhclient.eth0.leases` | baux obtenus par `ifup eth0` |

### @@sec@@ Le fichier de baux du client

`dhclient` y inscrit chaque bail obtenu ou prolongé ; le dernier bloc est le bail en cours.

```
lease {
  interface "eth0";
  fixed-address 192.0.2.101;                  # l'adresse obtenue
  option subnet-mask 255.255.255.0;
  option routers 192.0.2.1;
  option dhcp-lease-time 3600;                # durée du bail
  option dhcp-message-type 5;                 # 5 = DHCPACK
  option domain-name-servers 192.0.2.53;
  option dhcp-server-identifier 192.0.2.2;    # le serveur qui a accordé le bail
  option domain-name "example.org";
  renew 3 2026/10/07 08:28:11;                # T1
  rebind 3 2026/10/07 08:52:30;               # T2
  expire 3 2026/10/07 09:00:00;               # fin du bail
}
```

Les dates sont en temps universel (UTC), précédées du numéro du jour de la semaine.

### @@sec@@ Les réglages du client

| instruction de `dhclient.conf` | effet |
|--------------------------------|-------|
| `request subnet-mask, routers, …;` | options demandées au serveur (option 55) |
| `send dhcp-lease-time 86400;` | valeur envoyée au serveur, ici la durée de bail souhaitée |
| `supersede domain-name "example.org";` | valeur imposée, quelle que soit la réponse du serveur |
| `prepend domain-name-servers 192.0.2.53;` | valeur placée avant celles du serveur |
| `timeout 60;` | secondes de recherche avant d'abandonner (60 par défaut) |

### @@sec@@ Configuration persistante : ifupdown

Pour une configuration **persistante** (appliquée à chaque démarrage), on déclare
l'interface dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

puis on l'active avec `ifup eth0` (et on la désactive avec `ifdown eth0`, qui libère le
bail). `ifup` lance son propre `dhclient`, avec son propre fichier de baux
(`/var/lib/dhcp/dhclient.eth0.leases`) : libérez d'abord un bail obtenu à la main
(`dhclient -r eth0`) et n'utilisez ensuite plus que `ifup` / `ifdown`.
""": """

```
dhclient -v eth0       # fordert eine Lease an, konfiguriert das Interface und bleibt dann im Hintergrund
dhclient -r -v eth0    # gibt die Lease frei und beendet den Client
```

Mit `-v` zeigt `dhclient` den Dialog mit dem Server:

```
DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3
DHCPOFFER of 192.0.2.101 from 192.0.2.2
DHCPREQUEST for 192.0.2.101 on eth0 to 255.255.255.255 port 67
DHCPACK of 192.0.2.101 from 192.0.2.2
bound to 192.0.2.101 -- renewal in 1527 seconds.
```

Sobald die Lease erhalten ist, konfiguriert `dhclient` die Adresse des Interfaces, die Default-Route und
`/etc/resolv.conf` (über das Skript `/sbin/dhclient-script`) und bleibt dann im Hintergrund, um
die Lease zu erneuern. In `ip a` ist die Adresse als `dynamic` markiert, und ihre verbleibende
Gültigkeitsdauer wird angezeigt (`valid_lft`).

| Datei | Rolle |
|-------|-------|
| `/etc/dhcp/dhclient.conf` | Einstellungen des Clients |
| `/var/lib/dhcp/dhclient.leases` | Leases, die ein von Hand gestarteter `dhclient` erhalten hat |
| `/var/lib/dhcp/dhclient.eth0.leases` | Leases, die durch `ifup eth0` erhalten wurden |

### @@sec@@ Die Lease-Datei des Clients

`dhclient` trägt dort jede erhaltene oder verlängerte Lease ein; der letzte Block ist die laufende Lease.

```
lease {
  interface "eth0";
  fixed-address 192.0.2.101;                  # die erhaltene Adresse
  option subnet-mask 255.255.255.0;
  option routers 192.0.2.1;
  option dhcp-lease-time 3600;                # Leasedauer
  option dhcp-message-type 5;                 # 5 = DHCPACK
  option domain-name-servers 192.0.2.53;
  option dhcp-server-identifier 192.0.2.2;    # der Server, der die Lease gewährt hat
  option domain-name "example.org";
  renew 3 2026/10/07 08:28:11;                # T1
  rebind 3 2026/10/07 08:52:30;               # T2
  expire 3 2026/10/07 09:00:00;               # Ende der Lease
}
```

Die Daten sind in Weltzeit (UTC) angegeben, mit der Nummer des Wochentags davor.

### @@sec@@ Die Einstellungen des Clients

| Anweisung in `dhclient.conf` | Wirkung |
|------------------------------|---------|
| `request subnet-mask, routers, …;` | beim Server angeforderte Optionen (Option 55) |
| `send dhcp-lease-time 86400;` | an den Server gesendeter Wert, hier die gewünschte Leasedauer |
| `supersede domain-name "example.org";` | erzwungener Wert, unabhängig von der Antwort des Servers |
| `prepend domain-name-servers 192.0.2.53;` | Wert, der vor die Werte des Servers gesetzt wird |
| `timeout 60;` | Sekunden der Suche, bevor aufgegeben wird (Standard: 60) |

### @@sec@@ Dauerhafte Konfiguration: ifupdown

Für eine **dauerhafte** Konfiguration (bei jedem Start angewandt) deklariert man
das Interface in `/etc/network/interfaces`:

```
auto eth0
iface eth0 inet dhcp
```

und aktiviert es dann mit `ifup eth0` (und deaktiviert es mit `ifdown eth0`, was die
Lease freigibt). `ifup` startet seinen eigenen `dhclient` mit seiner eigenen Lease-Datei
(`/var/lib/dhcp/dhclient.eth0.leases`): Geben Sie zuerst eine von Hand erhaltene Lease frei
(`dhclient -r eth0`) und verwenden Sie danach nur noch `ifup` / `ifdown`.
""",
        """

| fichier | rôle |
|---------|------|
| `/etc/default/isc-dhcp-server` | interfaces d'écoute : `INTERFACESv4="eth0"` |
| `/etc/dhcp/dhcpd.conf` | configuration |
| `/var/lib/dhcp/dhcpd.leases` | baux accordés (écrit par `dhcpd`, à ne pas modifier) |

### @@sec@@ Structure de dhcpd.conf

Le fichier contient des **paramètres** et des **déclarations**. Chaque instruction se termine
par `;`, un bloc est délimité par des accolades, un commentaire commence par `#`.

- un **paramètre** règle le comportement du serveur (`default-lease-time 3600;`) ; précédé du mot
  `option`, il désigne une option DHCP envoyée aux clients (`option routers 192.0.2.1;`) ;
- une **déclaration** décrit le réseau et délimite la **portée** des paramètres qu'elle contient :

| déclaration | décrit |
|-------------|--------|
| `subnet … netmask … { }` | un réseau IP |
| `range début fin;` | dans un `subnet` ou un `pool` : la plage des adresses attribuées dynamiquement |
| `pool { }` | dans un `subnet` : une plage soumise à des règles particulières (clients admis, failover) |
| `host nom { }` | une machine particulière : adresse fixe, options qui lui sont propres |
| `group { }` | des déclarations qui partagent les mêmes paramètres |
| `shared-network nom { }` | plusieurs réseaux IP portés par le même réseau physique |
| `class "nom" { }` | une catégorie de clients, reconnus à ce qu'ils envoient |

Un paramètre écrit hors de tout bloc est **global**. Pour un client donné, c'est la valeur de
la portée **la plus précise** qui l'emporte : `host`, puis `class`, `pool`, `subnet`,
`shared-network`, et enfin les paramètres globaux. On écrit donc une seule fois, globalement, ce
qui vaut partout (serveur DNS, domaine, durées de bail) et dans chaque `subnet` ce qui lui est
propre (le routeur).

### @@sec@@ Exemple

```
authoritative;                         # ce serveur fait autorité sur ses réseaux
default-lease-time 3600;               # durée de bail en secondes accordée si le client ne demande rien
max-lease-time 7200;                   # bail maximal accordé si le client demande plus que default-lease-time
option domain-name "example.org";      # options globales : valables pour tous les réseaux
option domain-name-servers 192.0.2.53;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;     # plage des adresses attribuées dynamiquement
    option routers 192.0.2.1;          # option propre à ce réseau
}

host imprimante {                      # adresse fixe (réservation) pour une machine
    hardware ethernet 00:11:22:33:44:55;
    fixed-address 192.0.2.10;          # en dehors de toute plage dynamique
}
```

`dhcpd` exige une déclaration `subnet` pour le réseau de chaque interface sur laquelle il
écoute, et il en faut une pour chaque réseau qu'il sert. Un serveur `authoritative` répond
`DHCPNAK` à un client qui redemande une adresse étrangère au réseau (machine venant d'un autre
réseau) : sans cela le client attend inutilement.

### @@sec@@ Les durées de bail

| paramètre | rôle | sans réglage |
|-----------|------|--------------|
| `default-lease-time` | durée accordée à un client qui ne demande rien | 43200 s (12 h) |
| `max-lease-time` | plafond appliqué à un client qui demande une durée | 86400 s (24 h) |
| `min-lease-time` | plancher : aucun bail plus court n'est accordé | 300 s |

### @@sec@@ Les adresses fixes

Une réservation (bloc `host`) identifie le client par son **adresse MAC** (`ip link show eth0`
sur le client) et lui donne toujours la même adresse :

- l'adresse fixe se choisit **en dehors** des plages dynamiques, mais dans le réseau défini par le serveur :
la réservation ne s'applique que si le client se présente sur le `subnet` qui
  contient cette adresse ;
- Il est possible d'ajouter des options spécifiquement pour ce client dans le bloc `host`, en plus de celles du 
`subnet` et des options globales ;
- le nom donné au bloc `host` n'est pas utilisé : c'est l'adresse MAC qui désigne la machine.

### @@sec@@ Choisir les clients servis

Par défaut `dhcpd` sert toute machine qui se présente. L'option `deny unknown-clients;` réserve les adresses dynamiques 
aux machines déclarées par un bloc `host`.

### @@sec@@ Le registre des baux : dhcpd.leases

`dhcpd` note dans `/var/lib/dhcp/dhcpd.leases` les baux des adresses de ses plages dynamiques,
pour les retrouver après un redémarrage. C'est un journal : chaque changement **ajoute** un bloc,
et pour une adresse donnée c'est le **dernier** bloc qui compte.

```
lease 192.0.2.101 {
  starts 3 2026/10/07 08:00:00;          # début du bail (UTC)
  ends 3 2026/10/07 09:00:00;            # fin du bail
  cltt 3 2026/10/07 08:00:00;            # dernier échange avec le client
  binding state active;                  # état du bail
  next binding state free;               # état qu'il prendra à son terme
  hardware ethernet 00:11:22:33:44:55;   # le client
  client-hostname "portable";
}
```

| état (`binding state`) | signification |
|------------------------|---------------|
| `active` | bail en cours |
| `free` | adresse disponible : bail terminé ou rendu |
| `abandoned` | adresse écartée : elle a répondu au `ping` du serveur, ou un client l'a refusée |
| `backup` | failover : adresse disponible confiée au serveur secondaire |
| `expired`, `released` | failover : états de passage d'un bail terminé ou rendu, avant `free` |

Une offre n'est pas un bail : rien n'est écrit tant que le client n'a pas confirmé par un
`DHCPREQUEST`. La commande `dhcp-lease-list` donne un résumé lisible des baux en cours.

### @@sec@@ Lancer et contrôler le serveur

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf      # vérifie la syntaxe sans lancer le serveur
systemctl restart isc-dhcp-server      # à refaire après CHAQUE modification
systemctl status isc-dhcp-server
journalctl -u isc-dhcp-server -f       # journal en continu : une ligne par message DHCP
ps -C dhcpd -o pid,args                # le processus et ses arguments
dhcp-lease-list                        # résumé des baux en cours
```

Le journal montre chaque message reçu ou émis :

```
DHCPDISCOVER from 00:11:22:33:44:55 via eth0
DHCPOFFER on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
DHCPREQUEST for 192.0.2.101 (192.0.2.2) from 00:11:22:33:44:55 (portable) via eth0
DHCPACK on 192.0.2.101 to 00:11:22:33:44:55 (portable) via eth0
```

`via eth0` désigne l'interface par laquelle la demande est arrivée ; dans le `DHCPREQUEST`,
l'adresse entre parenthèses est celle du serveur que le client a retenu.

Si `INTERFACESv4` est vide, le service est déclaré en échec alors qu'un `dhcpd` continue de
tourner sur toutes les interfaces : corrigez le fichier, tuez ce processus (`pkill dhcpd`)
puis relancez le service.
""": """

| Datei | Rolle |
|-------|-------|
| `/etc/default/isc-dhcp-server` | Interfaces, auf denen gelauscht wird: `INTERFACESv4="eth0"` |
| `/etc/dhcp/dhcpd.conf` | Konfiguration |
| `/var/lib/dhcp/dhcpd.leases` | gewährte Leases (von `dhcpd` geschrieben, nicht zu verändern) |

### @@sec@@ Aufbau von dhcpd.conf

Die Datei enthält **Parameter** und **Deklarationen**. Jede Anweisung endet
mit `;`, ein Block wird durch geschweifte Klammern begrenzt, ein Kommentar beginnt mit `#`.

- ein **Parameter** steuert das Verhalten des Servers (`default-lease-time 3600;`); mit vorangestelltem Wort
  `option` bezeichnet er eine DHCP-Option, die an die Clients gesendet wird (`option routers 192.0.2.1;`);
- eine **Deklaration** beschreibt das Netz und begrenzt den **Geltungsbereich** der Parameter, die sie enthält:

| Deklaration | beschreibt |
|-------------|------------|
| `subnet … netmask … { }` | ein IP-Netz |
| `range Anfang Ende;` | in einem `subnet` oder einem `pool`: den Bereich der dynamisch zugewiesenen Adressen |
| `pool { }` | in einem `subnet`: einen Bereich mit besonderen Regeln (zugelassene Clients, Failover) |
| `host Name { }` | eine bestimmte Maschine: feste Adresse, eigene Optionen |
| `group { }` | Deklarationen, die dieselben Parameter teilen |
| `shared-network Name { }` | mehrere IP-Netze auf demselben physischen Netz |
| `class "Name" { }` | eine Kategorie von Clients, erkannt an dem, was sie senden |

Ein Parameter außerhalb jedes Blocks ist **global**. Für einen bestimmten Client gilt der Wert
des **genauesten** Geltungsbereichs: `host`, dann `class`, `pool`, `subnet`,
`shared-network` und schließlich die globalen Parameter. Man schreibt also einmal, global, was
überall gilt (DNS-Server, Domain, Leasedauern), und in jedes `subnet`, was ihm
eigen ist (den Router).

### @@sec@@ Beispiel

```
authoritative;                         # dieser Server ist für seine Netze autoritativ
default-lease-time 3600;               # gewährte Leasedauer in Sekunden, wenn der Client nichts verlangt
max-lease-time 7200;                   # maximale gewährte Lease, wenn der Client mehr als default-lease-time verlangt
option domain-name "example.org";      # globale Optionen: gültig für alle Netze
option domain-name-servers 192.0.2.53;

subnet 192.0.2.0 netmask 255.255.255.0 {
    range 192.0.2.100 192.0.2.150;     # Bereich der dynamisch zugewiesenen Adressen
    option routers 192.0.2.1;          # Option, die diesem Netz eigen ist
}

host drucker {                         # feste Adresse (Reservierung) für eine Maschine
    hardware ethernet 00:11:22:33:44:55;
    fixed-address 192.0.2.10;          # außerhalb jedes dynamischen Bereichs
}
```

`dhcpd` verlangt eine `subnet`-Deklaration für das Netz jedes Interfaces, auf dem er
lauscht, und für jedes Netz, das er versorgt, braucht es eine. Ein `authoritative`-Server antwortet
mit `DHCPNAK` auf einen Client, der erneut eine netzfremde Adresse anfordert (eine Maschine aus einem anderen
Netz): Ohne dies wartet der Client unnötig.

### @@sec@@ Die Leasedauern

| Parameter | Rolle | ohne Einstellung |
|-----------|-------|------------------|
| `default-lease-time` | Dauer, die einem Client gewährt wird, der nichts verlangt | 43200 s (12 h) |
| `max-lease-time` | Obergrenze für einen Client, der eine Dauer verlangt | 86400 s (24 h) |
| `min-lease-time` | Untergrenze: Keine kürzere Lease wird gewährt | 300 s |

### @@sec@@ Die festen Adressen

Eine Reservierung (Block `host`) erkennt den Client an seiner **MAC-Adresse** (`ip link show eth0`
auf dem Client) und gibt ihm immer dieselbe Adresse:

- die feste Adresse wird **außerhalb** der dynamischen Bereiche gewählt, aber im vom Server definierten Netz:
  Die Reservierung gilt nur, wenn sich der Client in dem `subnet` meldet, das
  diese Adresse enthält;
- im Block `host` können zusätzlich zu denen des `subnet` und den globalen Optionen weitere Optionen
  speziell für diesen Client angegeben werden;
- der Name des Blocks `host` wird nicht verwendet: Die MAC-Adresse bezeichnet die Maschine.

### @@sec@@ Die versorgten Clients auswählen

Standardmäßig versorgt `dhcpd` jede Maschine, die sich meldet. Die Anweisung `deny unknown-clients;` behält die dynamischen Adressen
den Maschinen vor, die durch einen Block `host` deklariert sind.

### @@sec@@ Das Lease-Register: dhcpd.leases

`dhcpd` vermerkt in `/var/lib/dhcp/dhcpd.leases` die Leases der Adressen seiner dynamischen Bereiche,
um sie nach einem Neustart wiederzufinden. Es ist ein Journal: Jede Änderung **hängt** einen Block **an**,
und für eine bestimmte Adresse zählt der **letzte** Block.

```
lease 192.0.2.101 {
  starts 3 2026/10/07 08:00:00;          # Beginn der Lease (UTC)
  ends 3 2026/10/07 09:00:00;            # Ende der Lease
  cltt 3 2026/10/07 08:00:00;            # letzter Austausch mit dem Client
  binding state active;                  # Zustand der Lease
  next binding state free;               # Zustand, den sie an ihrem Ende annimmt
  hardware ethernet 00:11:22:33:44:55;   # der Client
  client-hostname "laptop";
}
```

| Zustand (`binding state`) | Bedeutung |
|---------------------------|-----------|
| `active` | laufende Lease |
| `free` | Adresse verfügbar: Lease beendet oder zurückgegeben |
| `abandoned` | Adresse beiseitegelegt: Sie hat auf den `ping` des Servers geantwortet, oder ein Client hat sie abgelehnt |
| `backup` | Failover: verfügbare Adresse, die dem sekundären Server anvertraut ist |
| `expired`, `released` | Failover: Übergangszustände einer beendeten oder zurückgegebenen Lease, vor `free` |

Ein Angebot ist keine Lease: Es wird nichts geschrieben, solange der Client nicht mit einem
`DHCPREQUEST` bestätigt hat. Der Befehl `dhcp-lease-list` gibt eine lesbare Übersicht über die laufenden Leases.

### @@sec@@ Den Server starten und kontrollieren

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf      # prüft die Syntax, ohne den Server zu starten
systemctl restart isc-dhcp-server      # nach JEDER Änderung erneut auszuführen
systemctl status isc-dhcp-server
journalctl -u isc-dhcp-server -f       # Journal fortlaufend: eine Zeile pro DHCP-Nachricht
ps -C dhcpd -o pid,args                # der Prozess und seine Argumente
dhcp-lease-list                        # Übersicht über die laufenden Leases
```

Das Journal zeigt jede empfangene oder gesendete Nachricht:

```
DHCPDISCOVER from 00:11:22:33:44:55 via eth0
DHCPOFFER on 192.0.2.101 to 00:11:22:33:44:55 (laptop) via eth0
DHCPREQUEST for 192.0.2.101 (192.0.2.2) from 00:11:22:33:44:55 (laptop) via eth0
DHCPACK on 192.0.2.101 to 00:11:22:33:44:55 (laptop) via eth0
```

`via eth0` bezeichnet das Interface, über das die Anfrage angekommen ist; im `DHCPREQUEST`
ist die Adresse in Klammern die des Servers, den der Client gewählt hat.

Ist `INTERFACESv4` leer, wird der Dienst als fehlgeschlagen gemeldet, während ein `dhcpd` auf allen
Interfaces weiterläuft: Korrigieren Sie die Datei, beenden Sie diesen Prozess (`pkill dhcpd`)
und starten Sie den Dienst dann neu.
""",
        """
## Particularités du TP

- chaque client doit recevoir une configuration **persistante** (`/etc/network/interfaces`)
          activée par `ifup eth0` ;
- après chaque modification d'un fichier de configuration, **relancez le service** et
          vérifiez dans le journal qu'il a bien démarré ;
- l'évaluation interroge les serveurs tels qu'ils tournent au moment où elle est lancée :
          un serveur arrêté pour un essai doit être relancé.
- Le réseau virtuel se comporte comme un **concentrateur** (*hub*) : une capture sur
  n'importe quelle machine montre **toutes** les trames de son réseau, y compris les
  échanges unicast entre d'autres machines (par exemple entre le relais et un serveur) ;
- À chaque évaluation, une sonde émet sur `lan1` et `lan2` quelques requêtes DHCP de test.
  Elles viennent d'adresses MAC commençant par `02:53:52` avec le nom d'hôte `sonde`, ou
  reprennent l'adresse MAC de `m2` ou de `m4`. Vous les verrez dans les journaux et les
  captures ; elles ne sont jamais suivies d'un `DHCPREQUEST`, donc aucun bail n'est
  enregistré.
- Les parties sont à faire **dans l'ordre**.
""": """
## Besonderheiten des Labors

- jeder Client muss eine **dauerhafte** Konfiguration (`/etc/network/interfaces`) erhalten,
  aktiviert durch `ifup eth0`;
- starten Sie nach jeder Änderung einer Konfigurationsdatei **den Dienst neu** und
  prüfen Sie im Journal, dass er tatsächlich gestartet ist;
- die Bewertung fragt die Server so ab, wie sie zum Zeitpunkt ihres Starts laufen:
  Ein für einen Versuch angehaltener Server muss wieder gestartet werden.
- Das virtuelle Netz verhält sich wie ein **Hub**: Ein Mitschnitt auf einer
  beliebigen Maschine zeigt **alle** Frames ihres Netzes, einschließlich des
  Unicast-Austauschs zwischen anderen Maschinen (zum Beispiel zwischen dem Relay und einem Server);
- Bei jeder Bewertung sendet eine Sonde auf `lan1` und `lan2` einige DHCP-Testanfragen.
  Sie kommen von MAC-Adressen, die mit `02:53:52` beginnen, mit dem Hostnamen `sonde`, oder
  übernehmen die MAC-Adresse von `m2` oder von `m4`. Sie sehen sie in den Journalen und den
  Mitschnitten; auf sie folgt nie ein `DHCPREQUEST`, daher wird keine Lease
  registriert.
- Die Teile sind **der Reihe nach** zu bearbeiten.
""",
        """
**Baux accordés.**

- état (`binding state`) du bail de `m1` dans `dhcpd.leases` :
  @@{state:>abandoned|active|backup|expired|free}@@
- sur `m1`, ajoutez la ligne `send dhcp-lease-time 86400;` à `/etc/dhcp/dhclient.conf` puis
  redemandez un bail (`ifdown eth0` puis `ifup eth0`). Durée du bail obtenu, en secondes :
  @@{asked:[0-9]+}@@
""": """
**Gewährte Leases.**

- Zustand (`binding state`) der Lease von `m1` in `dhcpd.leases`:
  @@{state:>abandoned|active|backup|expired|free}@@
- fügen Sie auf `m1` die Zeile `send dhcp-lease-time 86400;` zu `/etc/dhcp/dhclient.conf` hinzu und
  fordern Sie dann erneut eine Lease an (`ifdown eth0`, dann `ifup eth0`). Dauer der erhaltenen Lease in Sekunden:
  @@{asked:[0-9]+}@@
""",
        """
**Deux serveurs.**

- nombre de `DHCPOFFER` reçus par `m1` quand les deux serveurs tournent (avant la mise en
  place du relais de la partie 6) : @@{offers:[0-9]+}@@
- le serveur dont l'offre n'est pas retenue l'apprend :
  @@{refusal:>en recevant un DHCPDECLINE|en recevant un DHCPNAK|en recevant le DHCPREQUEST diffusé|jamais}@@
- si les deux plages dynamiques avaient des adresses communes :
  @@{overlap:>dhcpd refuserait de démarrer|deux machines pourraient recevoir la même adresse|les serveurs se synchroniseraient}@@
""": """
**Zwei Server.**

- Anzahl der von `m1` empfangenen `DHCPOFFER`, wenn beide Server laufen (vor der Einrichtung
  des Relays in Teil 6): @@{offers:[0-9]+}@@
- der Server, dessen Angebot nicht angenommen wird, erfährt es:
  @@{refusal:>durch den Empfang eines DHCPDECLINE>>>en recevant un DHCPDECLINE|durch den Empfang eines DHCPNAK>>>en recevant un DHCPNAK|durch den Empfang des per Broadcast gesendeten DHCPREQUEST>>>en recevant le DHCPREQUEST diffusé|nie>>>jamais}@@
- wenn die beiden dynamischen Bereiche gemeinsame Adressen hätten:
  @@{overlap:>dhcpd würde den Start verweigern>>>dhcpd refuserait de démarrer|zwei Maschinen könnten dieselbe Adresse erhalten>>>deux machines pourraient recevoir la même adresse|die Server würden sich synchronisieren>>>les serveurs se synchroniseraient}@@
""",
        """
**Failover.**

- durée en secondes du **premier** bail accordé à `m3` après la mise en place du failover :
  @@{first_lease:[0-9]+}@@
- nombre de serveurs **différents** qui répondent au `DHCPDISCOVER` de `m3` quand les deux
  sont en état `normal` : @@{responders:>0|1|2}@@
""": """
**Failover.**

- Dauer in Sekunden der **ersten** Lease, die `m3` nach der Einrichtung des Failovers gewährt wird:
  @@{first_lease:[0-9]+}@@
- Anzahl der **verschiedenen** Server, die auf den `DHCPDISCOVER` von `m3` antworten, wenn beide
  im Zustand `normal` sind: @@{responders:>0|1|2}@@
""",
        """
**Le bail obtenu par m0.** D'après le fichier de baux de `m0` :

- adresse IP du serveur DHCP (`dhcp-server-identifier`) : @@{server:[0-9.]+}@@
- durée du bail en secondes : @@{lease:[0-9]+}@@
- routeur par défaut : @@{router:[0-9.]+}@@ ; serveur DNS : @@{dns:[0-9.]+}@@
- nom de domaine : @@{domain:[a-zA-Z0-9.-]+}@@
""": """
**Die von m0 erhaltene Lease.** Laut der Lease-Datei von `m0`:

- IP-Adresse des DHCP-Servers (`dhcp-server-identifier`): @@{server:[0-9.]+}@@
- Leasedauer in Sekunden: @@{lease:[0-9]+}@@
- Default-Router: @@{router:[0-9.]+}@@; DNS-Server: @@{dns:[0-9.]+}@@
- Domainname: @@{domain:[a-zA-Z0-9.-]+}@@
""",
        """
**Les messages DHCP.** D'après la capture sur `m0` :

- port UDP du serveur : @@{port_server:[0-9]+}@@ ; port UDP du client : @@{port_client:[0-9]+}@@
- `DHCPDISCOVER` : adresse IP source @@{disc_src:[0-9.]+}@@, adresse IP destination
  @@{disc_dst:[0-9.]+}@@, adresse MAC destination @@{disc_mac:[0-9a-fA-F:]+}@@
- ordre des quatre messages de l'obtention d'un bail :
  @@{msg1:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg2:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg3:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ puis
  @@{msg4:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@
- message émis par `dhclient -r` : @@{release:>DHCPDECLINE|DHCPINFORM|DHCPNAK|DHCPRELEASE}@@
- lors d'un renouvellement, le client envoie un
  @@{renew_msg:>DHCPDISCOVER|DHCPINFORM|DHCPREQUEST}@@ qui est
  @@{renew_dst:>diffusé sur le réseau|adressé en unicast au serveur}@@
""": """
**Die DHCP-Nachrichten.** Laut dem Mitschnitt auf `m0`:

- UDP-Port des Servers: @@{port_server:[0-9]+}@@; UDP-Port des Clients: @@{port_client:[0-9]+}@@
- `DHCPDISCOVER`: Quell-IP-Adresse @@{disc_src:[0-9.]+}@@, Ziel-IP-Adresse
  @@{disc_dst:[0-9.]+}@@, Ziel-MAC-Adresse @@{disc_mac:[0-9a-fA-F:]+}@@
- Reihenfolge der vier Nachrichten beim Erhalt einer Lease:
  @@{msg1:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ dann
  @@{msg2:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ dann
  @@{msg3:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@ dann
  @@{msg4:>DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST}@@
- von `dhclient -r` gesendete Nachricht: @@{release:>DHCPDECLINE|DHCPINFORM|DHCPNAK|DHCPRELEASE}@@
- bei einer Erneuerung sendet der Client einen
  @@{renew_msg:>DHCPDISCOVER|DHCPINFORM|DHCPREQUEST}@@, der
  @@{renew_dst:>per Broadcast ins Netz gesendet wird>>>diffusé sur le réseau|per Unicast an den Server adressiert wird>>>adressé en unicast au serveur}@@
""",
        """
**Messages relayés.**

- valeur du champ `giaddr` (`Gateway-IP`) des messages relayés pour `m3` : @@{giaddr:[0-9.]+}@@
- adresse IP **source** du `DHCPOFFER` tel que `m3` le reçoit : @@{offer_src:[0-9.]+}@@
- adresse du serveur DHCP enregistrée dans le bail de `m3` (`dhcp-server-identifier`) :
  @@{server:[0-9.]+}@@
- `srv1` choisit le réseau (`subnet`) dans lequel prendre l'adresse d'après :
  @@{choice:>l'adresse MAC du client|l'interface de réception|le champ giaddr|le nom du client}@@
""": """
**Weitergeleitete Nachrichten.**

- Wert des Feldes `giaddr` (`Gateway-IP`) der für `m3` weitergeleiteten Nachrichten: @@{giaddr:[0-9.]+}@@
- **Quell**-IP-Adresse des `DHCPOFFER`, so wie `m3` ihn empfängt: @@{offer_src:[0-9.]+}@@
- in der Lease von `m3` eingetragene Adresse des DHCP-Servers (`dhcp-server-identifier`):
  @@{server:[0-9.]+}@@
- `srv1` wählt das Netz (`subnet`), aus dem die Adresse genommen wird, anhand:
  @@{choice:>der MAC-Adresse des Clients>>>l'adresse MAC du client|des Empfangs-Interfaces>>>l'interface de réception|des Feldes giaddr>>>le champ giaddr|des Namens des Clients>>>le nom du client}@@
""",
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit les
  formulaires. Il efface les baux des serveurs et redemande ceux des clients : attendre une
  dizaine de secondes, le temps que le failover passe en état `normal`, avant de lancer une évaluation.
- L'évaluation porte sur le comportement des serveurs : la machine cachée `sonde`, reliée à `lan1` et à
  `lan2`, émet des requêtes de test et l'on note ce que lui répond chaque serveur, reconnu à son
  `dhcp-server-identifier`. La forme des fichiers `dhcpd.conf` est donc libre (seule la partie 7 y
  cherche `failover peer`).
- Sont lus en plus : la ligne de commande des processus `dhcpd` et `dhcrelay`, l'état du failover dans
  `dhcpd.leases`, et sur chaque client l'adresse, la route par défaut, les baux de `dhclient` et
  `/etc/network/interfaces`.
- Un client n'est compté que si son adresse vient de DHCP (marquée `dynamic` dans `ip a` et inscrite
  dans un fichier `/var/lib/dhcp/dhclient*.leases`) et s'il n'a qu'une route par défaut, vers le routeur
  de son réseau : une adresse ajoutée avec `ip addr add` ne rapporte rien.
- Configuration persistante d'un client : `iface eth0 inet dhcp` dans `/etc/network/interfaces` ; un
  fichier de `/etc/network/interfaces.d/` n'est lu que si `/etc/network/interfaces` contient la ligne
  `source /etc/network/interfaces.d/*`.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung, berechnet für die Adressen dieses
Projekts.

- Der Zustand `final` (Reiter *Konfiguration anwenden*) wendet die gesamte Lösung an und füllt die
  Formulare aus. Er löscht die Leases der Server und fordert die der Clients neu an: Warten Sie etwa
  zehn Sekunden, bis der Failover in den Zustand `normal` übergegangen ist, bevor Sie eine Bewertung starten.
- Die Bewertung betrifft das Verhalten der Server: Die versteckte Maschine `sonde`, verbunden mit `lan1` und
  `lan2`, sendet Testanfragen, und es wird festgehalten, was jeder Server ihr antwortet, erkannt an seinem
  `dhcp-server-identifier`. Die Form der Dateien `dhcpd.conf` ist daher frei (nur Teil 7 sucht darin
  nach `failover peer`).
- Zusätzlich gelesen werden: die Befehlszeile der Prozesse `dhcpd` und `dhcrelay`, der Failover-Zustand in
  `dhcpd.leases` sowie auf jedem Client die Adresse, die Default-Route, die Leases von `dhclient` und
  `/etc/network/interfaces`.
- Ein Client zählt nur, wenn seine Adresse von DHCP stammt (in `ip a` als `dynamic` markiert und in
  einer Datei `/var/lib/dhcp/dhclient*.leases` eingetragen) und wenn er nur eine Default-Route hat, zum Router
  seines Netzes: Eine mit `ip addr add` hinzugefügte Adresse bringt nichts.
- Dauerhafte Konfiguration eines Clients: `iface eth0 inet dhcp` in `/etc/network/interfaces`; eine
  Datei in `/etc/network/interfaces.d/` wird nur gelesen, wenn `/etc/network/interfaces` die Zeile
  `source /etc/network/interfaces.d/*` enthält.
""",
        """
**Routes reçues.**

- valeur de l'option `rfc3442-classless-static-routes` dans le bail de `m1` (les nombres,
  séparés par des virgules) : @@{option:[0-9, ]+}@@
- à l'essai du point 4, `m1` :
  @@{no_default:>garde sa route par défaut|n'a plus de route par défaut}@@
""": """
**Erhaltene Routen.**

- Wert der Option `rfc3442-classless-static-routes` in der Lease von `m1` (die Zahlen,
  durch Kommas getrennt): @@{option:[0-9, ]+}@@
- `m1` beim Versuch aus Punkt 4:
  @@{no_default:>behält seine Default-Route>>>garde sa route par défaut|hat keine Default-Route mehr>>>n'a plus de route par défaut}@@
""",
        """
**Réponses.**

- `giaddr` : `{giaddr}`, l'adresse de `r1` sur `lan2`
- adresse source de l'offre : `{offer_src}`, c'est le relais qui la remet à `m3`
- serveur inscrit dans le bail : `{server}` (`srv1` ; l'adresse de `srv2` est acceptée aussi, pour une
  réponse donnée après la partie 7)
- `srv1` choisit le réseau d'après {choice}
""": """
**Antworten.**

- `giaddr`: `{giaddr}`, die Adresse von `r1` in `lan2`
- Quelladresse des Angebots: `{offer_src}`, es ist das Relay, das es `m3` übergibt
- in der Lease eingetragener Server: `{server}` (`srv1`; die Adresse von `srv2` wird ebenfalls akzeptiert, für eine
  Antwort, die nach Teil 7 gegeben wurde)
- `srv1` wählt das Netz anhand von: {choice}
""",
        """
**Réponses.**

- ports UDP : `{port_server}` (serveur) et `{port_client}` (client)
- `DHCPDISCOVER` : de `{disc_src}` vers `{disc_dst}`, adresse MAC destination `{disc_mac}`
- ordre des messages : `{msg1}`, `{msg2}`, `{msg3}`, `{msg4}`
- `dhclient -r` émet un `{release}`
- renouvellement : un `{renew_msg}` {renew_dst}
""": """
**Antworten.**

- UDP-Ports: `{port_server}` (Server) und `{port_client}` (Client)
- `DHCPDISCOVER`: von `{disc_src}` an `{disc_dst}`, Ziel-MAC-Adresse `{disc_mac}`
- Reihenfolge der Nachrichten: `{msg1}`, `{msg2}`, `{msg3}`, `{msg4}`
- `dhclient -r` sendet einen `{release}`
- Erneuerung: ein `{renew_msg}`, {renew_dst}
""",
        """
**Réponses.**

- serveur DHCP : `{server}` (`srv0`)
- durée du bail : `{lease}` s
- routeur : `{router}` (`r1`) ; serveur DNS : `{dns}` (`srv0`)
- nom de domaine : `{domain}`
""": """
**Antworten.**

- DHCP-Server: `{server}` (`srv0`)
- Leasedauer: `{lease}` s
- Router: `{router}` (`r1`); DNS-Server: `{dns}` (`srv0`)
- Domainname: `{domain}`
""",
        """
**Réponses.** `{offers}` offres, une par serveur ; `{refusal}` ; `{overlap}`.

Une fois le relais de la partie 6 à l'écoute sur `eth1`, il relaie aussi les diffusions de `lan1` : `m1`
reçoit alors des offres supplémentaires (`giaddr` = `{giaddr}`), d'où la précision de la question.
""": """
**Antworten.** `{offers}` Angebote, eines pro Server; `{refusal}`; `{overlap}`.

Sobald das Relay aus Teil 6 auf `eth1` lauscht, leitet es auch die Broadcasts von `lan1` weiter: `m1`
erhält dann zusätzliche Angebote (`giaddr` = `{giaddr}`), daher die Einschränkung in der Frage.
""",
        """
**Réponses.** adresse MAC `{mac}` ; `{in_leases}` : `dhcpd` n'inscrit rien dans `dhcpd.leases` pour une
adresse fixe.
""": """
**Antworten.** MAC-Adresse `{mac}`; `{in_leases}`: `dhcpd` trägt für eine feste Adresse nichts in
`dhcpd.leases` ein.
""",
        """
**Réponses.** option `{option}` (les deux routes, dans n'importe quel ordre) ; à l'essai, `m1`
{no_default}.
""": """
**Antworten.** Option `{option}` (die beiden Routen, in beliebiger Reihenfolge); beim Versuch: `m1`
{no_default}.
""",
        """
**Réponses.** premier bail de `{first_lease}` s, le MCLT ; `{responders}` seul serveur répond à `m3`.
""": """
**Antworten.** Erste Lease von `{first_lease}` s, die MCLT; nur `{responders}` Server antwortet `m3`.
""",
        """
**Réponses.** état `{state}` ; bail de `{asked}` s : le serveur ramène les 86400 s demandées à son
`max-lease-time`.
""": """
**Antworten.** Zustand `{state}`; Lease von `{asked}` s: Der Server begrenzt die angeforderten 86400 s auf seine
`max-lease-time`.
""",
        """
**Réservation.**

- adresse MAC de `m2` : @@{mac:[0-9a-fA-F:]+}@@
- le bail de `m2` est-il enregistré dans `dhcpd.leases` ? @@{in_leases:>non|oui}@@
""": """
**Reservierung.**

- MAC-Adresse von `m2`: @@{mac:[0-9a-fA-F:]+}@@
- ist die Lease von `m2` in `dhcpd.leases` eingetragen? @@{in_leases:>nein>>>non|ja>>>oui}@@
""",
        """
**Solution.** Dans `/etc/dhcp/dhcpd.conf` sur `srv1`, déclarer l'option une fois, hors de tout bloc,
puis lui donner sa valeur dans le `subnet` de `lan1` :

```
{declaration}

{subnet}
```

puis `systemctl restart isc-dhcp-server`, et `ifdown eth0` puis `ifup eth0` sur `m1` et `m2`.
`ip route` sur `m1` montre alors, entre autres :

```
default via {r1} dev eth0
{lan3} via {r2} dev eth0
```

- Codage de l'option : pour chaque route, la longueur du préfixe, les octets significatifs du réseau,
  puis les quatre octets du routeur ; `0` suivi d'un routeur est la route par défaut.
- Sans la déclaration, `dhcpd` ne démarre pas (`unknown option dhcp.rfc3442-classless-static-routes`).
  Le nom donné à l'option est libre : c'est le code 121 qui compte.
- Un client qui reçoit l'option 121 ignore l'option `routers` : à l'essai du point 4, `m1` n'a plus de
  route par défaut (`ping srv0` échoue), alors que `routers` est toujours envoyé.
- `dhclient` n'installe ces routes qu'à l'obtention d'un bail, pas à son renouvellement : d'où
  `ifdown` puis `ifup` après chaque changement sur le serveur.
- Écrite hors du `subnet` de `lan1`, l'option serait aussi envoyée aux clients de `lan2` (partie 6), qui
  perdraient leur route par défaut : les routeurs qu'elle cite ne sont pas sur leur réseau.
- Évaluation : la sonde lit l'option 121 dans les offres de `srv1`. Sur `m1` et `m2`, la route doit être
  installée **et** figurer dans le bail : une route ajoutée avec `ip route add` ne compte pas.
""": """
**Lösung.** In `/etc/dhcp/dhcpd.conf` auf `srv1` die Option einmal außerhalb jedes Blocks deklarieren
und ihr dann im `subnet` von `lan1` ihren Wert geben:

```
{declaration}

{subnet}
```

dann `systemctl restart isc-dhcp-server` und `ifdown eth0`, dann `ifup eth0` auf `m1` und `m2`.
`ip route` auf `m1` zeigt dann unter anderem:

```
default via {r1} dev eth0
{lan3} via {r2} dev eth0
```

- Kodierung der Option: für jede Route die Präfixlänge, die signifikanten Bytes des Netzes,
  dann die vier Bytes des Routers; `0` gefolgt von einem Router ist die Default-Route.
- Ohne die Deklaration startet `dhcpd` nicht (`unknown option dhcp.rfc3442-classless-static-routes`).
  Der Name der Option ist frei wählbar: Es zählt der Code 121.
- Ein Client, der die Option 121 erhält, ignoriert die Option `routers`: Beim Versuch aus Punkt 4 hat `m1` keine
  Default-Route mehr (`ping srv0` schlägt fehl), obwohl `routers` weiterhin gesendet wird.
- `dhclient` installiert diese Routen nur beim Erhalt einer Lease, nicht bei ihrer Erneuerung: daher
  `ifdown`, dann `ifup` nach jeder Änderung am Server.
- Außerhalb des `subnet` von `lan1` geschrieben, würde die Option auch an die Clients von `lan2` (Teil 6) gesendet, die
  ihre Default-Route verlieren würden: Die Router, die sie nennt, liegen nicht in ihrem Netz.
- Bewertung: Die Sonde liest die Option 121 in den Angeboten von `srv1`. Auf `m1` und `m2` muss die Route
  installiert sein **und** in der Lease stehen: Eine mit `ip route add` hinzugefügte Route zählt nicht.
""",
        """
**Solution.** L'adresse MAC de `m2` (`ip link show eth0` sur `m2`) est `{mac}`. À ajouter à
`/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{host}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2` : `/etc/network/interfaces` comme sur `m0`, puis
`ifup eth0`.

- L'offre faite à `m2` est immédiate ; celle faite à `m1` suit son `DHCPDISCOVER` d'une seconde
  environ, le temps pour `dhcpd` de vérifier par un `ping` que l'adresse dynamique est libre.
- Une adresse fixe n'est jamais inscrite dans `dhcpd.leases`.
- Évaluation : la sonde se présente avec l'adresse MAC de `m2`, et `srv1` doit lui proposer `{m2}`.
""": """
**Lösung.** Die MAC-Adresse von `m2` (`ip link show eth0` auf `m2`) ist `{mac}`. In
`/etc/dhcp/dhcpd.conf` auf `srv1` hinzuzufügen:

```
{host}
```

dann `systemctl restart isc-dhcp-server`. Auf `m2`: `/etc/network/interfaces` wie auf `m0`, dann
`ifup eth0`.

- Das Angebot an `m2` kommt sofort; das an `m1` folgt seinem `DHCPDISCOVER` mit etwa einer Sekunde
  Abstand, der Zeit, die `dhcpd` braucht, um mit einem `ping` zu prüfen, dass die dynamische Adresse frei ist.
- Eine feste Adresse wird nie in `dhcpd.leases` eingetragen.
- Bewertung: Die Sonde meldet sich mit der MAC-Adresse von `m2`, und `srv1` muss ihr `{m2}` anbieten.
""",
        """
**Solution.** Sur `m0` :

```
dhclient -v eth0       # DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPACK
dhclient -r -v eth0    # DHCPRELEASE
```

puis, dans `/etc/network/interfaces` :

```
{interfaces}
```

et `ifup eth0`.

- `srv0` donne à `m0` une adresse de `{pool_min}` à `{pool_max}`, la route par défaut `{router}`, le
  serveur DNS `{dns}` et le domaine `{domain}` : `ping srv1` fonctionne alors (nom résolu par `srv0`,
  paquets routés par `r1`).
- Le bail dure {lease} s : un renouvellement (`DHCPREQUEST` puis `DHCPACK`, tous deux en unicast)
  s'observe au plus tard à la moitié du bail, soit au bout de {renewal} s.
""": """
**Lösung.** Auf `m0`:

```
dhclient -v eth0       # DHCPDISCOVER, DHCPOFFER, DHCPREQUEST, DHCPACK
dhclient -r -v eth0    # DHCPRELEASE
```

dann in `/etc/network/interfaces`:

```
{interfaces}
```

und `ifup eth0`.

- `srv0` gibt `m0` eine Adresse von `{pool_min}` bis `{pool_max}`, die Default-Route `{router}`, den
  DNS-Server `{dns}` und die Domain `{domain}`: `ping srv1` funktioniert dann (Name von `srv0` aufgelöst,
  Pakete von `r1` geroutet).
- Die Lease dauert {lease} s: Eine Erneuerung (`DHCPREQUEST`, dann `DHCPACK`, beide per Unicast)
  ist spätestens nach der Hälfte der Lease zu beobachten, also nach {renewal} s.
""",
        """
**Solution.** Sur `srv1`, `/etc/default/isc-dhcp-server` :

```
{defaults}
```

`/etc/dhcp/dhcpd.conf` :

```
{conf}
```

puis :

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf
systemctl restart isc-dhcp-server
journalctl -u isc-dhcp-server -n 20
```

Sur `m1` : `/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- La sonde doit recevoir de `srv1` une offre dans la plage, avec le masque, le routeur, le serveur DNS,
  le domaine et un bail de {default_lease} s. Elle demande ensuite un bail très long, qui doit être
  ramené à {max_lease} s. `authoritative` se vérifie au `DHCPNAK` opposé à la demande d'une adresse
  étrangère au réseau.
- Interface d'écoute : c'est la ligne de commande du processus qui est lue (`ps -C dhcpd -o args` ne
  doit nommer que `eth0`). Avec `INTERFACESv4` vide, le service est en échec mais un `dhcpd` tourne sur
  toutes les interfaces, et `systemctl restart` ne le remplace pas : `pkill dhcpd`, puis relancer.
- `m1` peut tenir son adresse de `srv1` ou, à partir de la partie 5, de `srv2`.
""": """
**Lösung.** Auf `srv1`, `/etc/default/isc-dhcp-server`:

```
{defaults}
```

`/etc/dhcp/dhcpd.conf`:

```
{conf}
```

dann:

```
dhcpd -t -cf /etc/dhcp/dhcpd.conf
systemctl restart isc-dhcp-server
journalctl -u isc-dhcp-server -n 20
```

Auf `m1`: `/etc/network/interfaces` wie auf `m0`, dann `ifup eth0`.

- Die Sonde muss von `srv1` ein Angebot im Bereich erhalten, mit der Maske, dem Router, dem DNS-Server,
  der Domain und einer Lease von {default_lease} s. Anschließend fordert sie eine sehr lange Lease an, die
  auf {max_lease} s begrenzt werden muss. `authoritative` wird am `DHCPNAK` geprüft, mit dem die Anfrage
  nach einer netzfremden Adresse abgelehnt wird.
- Interface, auf dem gelauscht wird: Gelesen wird die Befehlszeile des Prozesses (`ps -C dhcpd -o args`
  darf nur `eth0` nennen). Mit leerem `INTERFACESv4` ist der Dienst fehlgeschlagen, aber ein `dhcpd` läuft auf
  allen Interfaces, und `systemctl restart` ersetzt ihn nicht: `pkill dhcpd`, dann neu starten.
- `m1` kann seine Adresse von `srv1` haben oder, ab Teil 5, von `srv2`.
""",
        """
**Solution.** Sur `srv2`, `/etc/default/isc-dhcp-server` comme sur `srv1`, et `/etc/dhcp/dhcpd.conf`,
celui de `srv1` à la plage près :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`.

- Capture sur `m1` : deux `DHCPOFFER`, un par serveur, chacun dans sa plage. Le `DHCPREQUEST`, diffusé,
  désigne le serveur retenu par l'option 54 (`Server-ID` dans `tcpdump`) : l'autre serveur y lit que
  son offre n'est pas retenue.
- `srv1` arrêté, `srv2` répond seul : `m1` reçoit une adresse de `{b_min}` à `{b_max}`, et `m2` garde
  `{m2}` puisque la réservation est déclarée sur les deux serveurs.
- L'évaluation interroge les deux serveurs : un `srv1` resté arrêté perd tous ses points.
- Sans l'option 121 sur `srv2`, une machine qui tient son bail de `srv2` n'a plus la route vers `lan3` :
  les points de `m1` et de `m2` dans la partie 4 dépendent alors du serveur qui leur a répondu.
""": """
**Lösung.** Auf `srv2` `/etc/default/isc-dhcp-server` wie auf `srv1`, und `/etc/dhcp/dhcpd.conf`,
das von `srv1` bis auf den Bereich:

```
{conf}
```

dann `systemctl restart isc-dhcp-server`.

- Mitschnitt auf `m1`: zwei `DHCPOFFER`, einer pro Server, jeder in seinem Bereich. Der per Broadcast
  gesendete `DHCPREQUEST` bezeichnet den gewählten Server mit der Option 54 (`Server-ID` in `tcpdump`): Der andere
  Server liest darin, dass sein Angebot nicht angenommen wurde.
- Ist `srv1` angehalten, antwortet `srv2` allein: `m1` erhält eine Adresse von `{b_min}` bis `{b_max}`, und `m2` behält
  `{m2}`, da die Reservierung auf beiden Servern deklariert ist.
- Die Bewertung fragt beide Server ab: Ein angehalten gebliebener `srv1` verliert alle seine Punkte.
- Ohne die Option 121 auf `srv2` hat eine Maschine, die ihre Lease von `srv2` hat, keine Route mehr zu `lan3`:
  Die Punkte von `m1` und `m2` in Teil 4 hängen dann davon ab, welcher Server ihnen geantwortet hat.
""",
        """
**Solution.** `/etc/dhcp/dhcpd.conf` de `srv1` (primaire) :

```
{conf1}
```

et de `srv2` (secondaire) :

```
{conf2}
```

puis `systemctl restart isc-dhcp-server` sur les deux serveurs. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay`.

- Partis de fichiers de baux vides (c'est ce que fait l'état `final`), les deux serveurs sont en état
  `normal` en quelques secondes. L'évaluation lit cet état dans `dhcpd.leases`
  (`failover peer "{failover}" state`) et demande que `dhcpd.conf` contienne au moins deux lignes
  `failover peer` : la déclaration et le `pool`.
- Premier bail de `m3` : {mclt} s, le MCLT ; dès le premier renouvellement, {default_lease} s.
- En état `normal`, un seul serveur répond à un client donné, choisi d'après son adresse MAC. La sonde
  annonce un champ `secs` supérieur à `load balance max seconds` : les deux serveurs lui répondent,
  chacun avec une adresse de sa part de la plage et un bail de {mclt} s.
- La configuration de `lan1` ne change pas : les parties 2 à 6 gardent leurs points.
""": """
**Lösung.** `/etc/dhcp/dhcpd.conf` von `srv1` (primär):

```
{conf1}
```

und von `srv2` (sekundär):

```
{conf2}
```

dann `systemctl restart isc-dhcp-server` auf beiden Servern. Auf `r1`, `/etc/default/isc-dhcp-relay`:

```
{relay}
```

dann `systemctl restart isc-dhcp-relay`.

- Ausgehend von leeren Lease-Dateien (das macht der Zustand `final`) sind die beiden Server innerhalb weniger
  Sekunden im Zustand `normal`. Die Bewertung liest diesen Zustand in `dhcpd.leases`
  (`failover peer "{failover}" state`) und verlangt, dass `dhcpd.conf` mindestens zwei Zeilen
  `failover peer` enthält: die Deklaration und den `pool`.
- Erste Lease von `m3`: {mclt} s, die MCLT; ab der ersten Erneuerung {default_lease} s.
- Im Zustand `normal` antwortet nur ein Server einem bestimmten Client, ausgewählt anhand seiner MAC-Adresse. Die Sonde
  gibt ein Feld `secs` an, das größer als `load balance max seconds` ist: Beide Server antworten ihr,
  jeder mit einer Adresse aus seinem Teil des Bereichs und einer Lease von {mclt} s.
- Die Konfiguration von `lan1` ändert sich nicht: Die Teile 2 bis 6 behalten ihre Punkte.
""",
        """
**Solution.** À ajouter à `/etc/dhcp/dhcpd.conf` sur `srv1` :

```
{conf}
```

puis `systemctl restart isc-dhcp-server`. Sur `r1`, `/etc/default/isc-dhcp-relay` :

```
{relay}
```

puis `systemctl restart isc-dhcp-relay` et `ps -C dhcrelay -o pid,args`. Sur `m3` et `m4` :
`/etc/network/interfaces` comme sur `m0`, puis `ifup eth0`.

- Le relais écoute sur `eth2` (les clients) **et** sur `eth1` (les réponses de `srv1`). Conviennent
  aussi `INTERFACES=""` seul (toutes les interfaces) ou avec `OPTIONS="-id eth2 -iu eth1"` ; avec
  `INTERFACES="eth2"`, les demandes partent mais les réponses sont perdues.
- Évaluation du relais : un processus `dhcrelay` lancé vers l'adresse `{srv1}` (un nom dans `SERVERS`
  n'est pas reconnu), pas de `dhcpd` sur `r1`, et sur `lan2` une offre de `srv1` portant
  `giaddr` = `{giaddr}`.
- Journal de `srv1` : une demande relayée est notée `via {giaddr}` au lieu de `via eth0`.
- `srv1` joint déjà `lan2` par sa route par défaut (`r1`) : aucune route à ajouter.
""": """
**Lösung.** In `/etc/dhcp/dhcpd.conf` auf `srv1` hinzuzufügen:

```
{conf}
```

dann `systemctl restart isc-dhcp-server`. Auf `r1`, `/etc/default/isc-dhcp-relay`:

```
{relay}
```

dann `systemctl restart isc-dhcp-relay` und `ps -C dhcrelay -o pid,args`. Auf `m3` und `m4`:
`/etc/network/interfaces` wie auf `m0`, dann `ifup eth0`.

- Das Relay lauscht auf `eth2` (die Clients) **und** auf `eth1` (die Antworten von `srv1`). Ebenfalls geeignet
  sind `INTERFACES=""` allein (alle Interfaces) oder mit `OPTIONS="-id eth2 -iu eth1"`; mit
  `INTERFACES="eth2"` gehen die Anfragen hinaus, aber die Antworten gehen verloren.
- Bewertung des Relays: ein `dhcrelay`-Prozess, der zur Adresse `{srv1}` gestartet wurde (ein Name in `SERVERS`
  wird nicht erkannt), kein `dhcpd` auf `r1`, und in `lan2` ein Angebot von `srv1` mit
  `giaddr` = `{giaddr}`.
- Journal von `srv1`: Eine weitergeleitete Anfrage wird mit `via {giaddr}` statt `via eth0` vermerkt.
- `srv1` erreicht `lan2` bereits über seine Default-Route (`r1`): Es ist keine Route hinzuzufügen.
""",
        """
| réseau | préfixe | machines |
""": """
| Netz | Präfix | Maschinen |
""",
        """
Ce TP met en œuvre **DHCP** (*Dynamic Host Configuration Protocol*,
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), 1997) avec les
logiciels de l'**ISC** fournis par Debian : le client `dhclient`, le serveur `dhcpd` (paquet
`isc-dhcp-server`) et le relais `dhcrelay` (paquet `isc-dhcp-relay`).

Le routeur `r1` relie les réseaux `lan0`, `lan1` et `lan2`. Un second routeur, `r2`, relie
`lan1` à `lan3` ; `r1` ne connaît pas `lan3` :
""": """
Dieses Labor setzt **DHCP** (*Dynamic Host Configuration Protocol*,
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131), 1997) mit der
Software von **ISC** ein, die Debian bereitstellt: den Client `dhclient`, den Server `dhcpd` (Paket
`isc-dhcp-server`) und das Relay `dhcrelay` (Paket `isc-dhcp-relay`).

Der Router `r1` verbindet die Netze `lan0`, `lan1` und `lan2`. Ein zweiter Router, `r2`, verbindet
`lan1` mit `lan3`; `r1` kennt `lan3` nicht:
""",
        """
Configurez `dhcpd` sur `srv1` pour le réseau `lan1` (`{lan1}`) :

- écoute sur l'interface `eth0` **uniquement** ;
- plage dynamique de `{a_min}` à `{a_max}` ;
- routeur par défaut `{router}`, serveur DNS `{dns}`, nom de domaine `{domain}` ;
- durée de bail par défaut **{default_lease} s**, durée maximale **{max_lease} s** ;
- serveur `authoritative`.

Vérifiez la syntaxe (`dhcpd -t`), lancez le service et contrôlez le journal. Puis sur `m1` :
configuration persistante, `ifup eth0`, et vérifications (`ip a`, `ip route`, `ping srv0`).
Sur `srv1`, suivez l'échange dans le journal et retrouvez le bail de `m1` dans
`/var/lib/dhcp/dhcpd.leases`.
""": """
Konfigurieren Sie `dhcpd` auf `srv1` für das Netz `lan1` (`{lan1}`):

- Lauschen **ausschließlich** auf dem Interface `eth0`;
- dynamischer Bereich von `{a_min}` bis `{a_max}`;
- Default-Router `{router}`, DNS-Server `{dns}`, Domainname `{domain}`;
- Standard-Leasedauer **{default_lease} s**, maximale Leasedauer **{max_lease} s**;
- `authoritative`-Server.

Prüfen Sie die Syntax (`dhcpd -t`), starten Sie den Dienst und kontrollieren Sie das Journal. Dann auf `m1`:
dauerhafte Konfiguration, `ifup eth0` und Prüfungen (`ip a`, `ip route`, `ping srv0`).
Verfolgen Sie auf `srv1` den Austausch im Journal und suchen Sie die Lease von `m1` in
`/var/lib/dhcp/dhcpd.leases`.
""",
        """
La machine `m2` doit toujours recevoir l'adresse **`{m2}`** (en dehors de la plage dynamique).

1. relevez l'adresse MAC de l'interface `eth0` de `m2` ;
2. sur `srv1`, déclarez la réservation correspondante puis relancez le service ;
3. sur `m2` : configuration persistante, `ifup eth0`, vérifications ;
4. sur `srv1`, comparez les lignes du journal pour `m1` et pour `m2`, et cherchez `m2` dans
   `/var/lib/dhcp/dhcpd.leases`.
""": """
Die Maschine `m2` muss immer die Adresse **`{m2}`** erhalten (außerhalb des dynamischen Bereichs).

1. ermitteln Sie die MAC-Adresse des Interfaces `eth0` von `m2`;
2. deklarieren Sie auf `srv1` die entsprechende Reservierung und starten Sie dann den Dienst neu;
3. auf `m2`: dauerhafte Konfiguration, `ifup eth0`, Prüfungen;
4. vergleichen Sie auf `srv1` die Zeilen des Journals für `m1` und für `m2`, und suchen Sie `m2` in
   `/var/lib/dhcp/dhcpd.leases`.
""",
        """
Le réseau `lan1` a un second routeur, `r2` (`{r2}`), qui mène au réseau `lan3` (`{lan3}`) où se
trouve le serveur `srv3`. Le routeur `r1` ne connaît pas `lan3` : avec leur seule route par
défaut, les machines de `lan1` ne peuvent pas joindre `srv3` (essayez `ping srv3` sur `m1`).

Un serveur DHCP peut distribuer d'autres routes que la route par défaut, par l'option 121
(voir l'onglet Informations, section @@ref:routes@@) :

1. sur `srv1`, faites distribuer aux clients de `lan1`, et à eux seuls, la route vers `{lan3}`
   par `{r2}`, **en plus** de la route par défaut par `{r1}`, puis relancez le service ;
2. redemandez un bail sur `m1` et sur `m2` (`ifdown eth0` puis `ifup eth0`) ;
3. vérifiez sur `m1` : `ip route`, `ping srv3`, `ping srv0`, et retrouvez l'option dans le
   fichier de baux ;
4. essai : retirez la route par défaut de l'option 121 (en laissant `option routers`),
   relancez le service, redemandez un bail sur `m1` et regardez `ip route`. **Rétablissez
   ensuite la configuration du point 1** et redemandez un bail sur `m1`.
""": """
Das Netz `lan1` hat einen zweiten Router, `r2` (`{r2}`), der zum Netz `lan3` (`{lan3}`) führt, in dem sich
der Server `srv3` befindet. Der Router `r1` kennt `lan3` nicht: Mit ihrer Default-Route allein
können die Maschinen von `lan1` `srv3` nicht erreichen (versuchen Sie `ping srv3` auf `m1`).

Ein DHCP-Server kann außer der Default-Route weitere Routen verteilen, mit der Option 121
(siehe Reiter Informationen, Abschnitt @@ref:routes@@):

1. lassen Sie auf `srv1` den Clients von `lan1`, und nur ihnen, die Route zu `{lan3}`
   über `{r2}` **zusätzlich** zur Default-Route über `{r1}` verteilen und starten Sie dann den Dienst neu;
2. fordern Sie auf `m1` und auf `m2` erneut eine Lease an (`ifdown eth0`, dann `ifup eth0`);
3. prüfen Sie auf `m1`: `ip route`, `ping srv3`, `ping srv0`, und suchen Sie die Option in der
   Lease-Datei;
4. Versuch: Entfernen Sie die Default-Route aus der Option 121 (`option routers` bleibt stehen),
   starten Sie den Dienst neu, fordern Sie auf `m1` erneut eine Lease an und sehen Sie sich `ip route` an. **Stellen Sie
   anschließend die Konfiguration aus Punkt 1 wieder her** und fordern Sie auf `m1` erneut eine Lease an.
""",
        """
Le réseau `lan2` (`{lan2}`) n'a pas de serveur DHCP. Essayez `dhclient -v eth0` sur `m3` en
capturant sur `m3` puis sur `m1` : les diffusions de `m3` ne sortent pas de `lan2`
(interrompez `dhclient` avec Ctrl-C puis arrêtez-le complètement avec `dhclient -r eth0`).
C'est `srv1` qui servira `lan2`, à travers un relais installé sur `r1` :

1. sur `srv1`, ajoutez le réseau `lan2` : plage dynamique de `{c_min}` à `{c_max}`, routeur
   par défaut `{router}`, et une réservation donnant toujours **`{m4}`** à `m4` ;
2. sur `r1`, configurez et lancez le relais `isc-dhcp-relay` vers `srv1`
   (`{srv1}`). `r1` ne doit pas devenir serveur DHCP ;
3. sur `m3` et `m4` : configuration persistante, `ifup eth0`, vérifications (`ping srv0`).

Observez l'échange complet : capture sur `m3` (côté client) et capture sur `m1` ou `srv1`
(côté serveur : `lan1` montre les messages échangés entre `r1` et `srv1`). Repérez le
champ `Gateway-IP` et regardez dans le journal de `srv1` comment la demande est notée.
Le journal de `srv2` signale ces mêmes demandes avec `unknown network segment` : à cause du
concentrateur il voit passer les messages destinés à `srv1`, mais il ne connaît pas `lan2`.
""": """
Das Netz `lan2` (`{lan2}`) hat keinen DHCP-Server. Versuchen Sie `dhclient -v eth0` auf `m3`, während Sie
auf `m3` und dann auf `m1` mitschneiden: Die Broadcasts von `m3` verlassen `lan2` nicht
(unterbrechen Sie `dhclient` mit Strg-C und beenden Sie ihn dann vollständig mit `dhclient -r eth0`).
`srv1` wird `lan2` versorgen, über ein auf `r1` installiertes Relay:

1. fügen Sie auf `srv1` das Netz `lan2` hinzu: dynamischer Bereich von `{c_min}` bis `{c_max}`, Default-Router
   `{router}` und eine Reservierung, die `m4` immer **`{m4}`** gibt;
2. konfigurieren und starten Sie auf `r1` das Relay `isc-dhcp-relay` zu `srv1`
   (`{srv1}`). `r1` darf nicht zum DHCP-Server werden;
3. auf `m3` und `m4`: dauerhafte Konfiguration, `ifup eth0`, Prüfungen (`ping srv0`).

Beobachten Sie den vollständigen Austausch: Mitschnitt auf `m3` (Seite des Clients) und Mitschnitt auf `m1` oder `srv1`
(Seite des Servers: `lan1` zeigt die zwischen `r1` und `srv1` ausgetauschten Nachrichten). Suchen Sie das
Feld `Gateway-IP` und sehen Sie im Journal von `srv1` nach, wie die Anfrage vermerkt wird.
Das Journal von `srv2` meldet dieselben Anfragen mit `unknown network segment`: Wegen des
Hubs sieht `srv2` die für `srv1` bestimmten Nachrichten vorbeikommen, kennt aber `lan2` nicht.
""",
        """
Le serveur `srv0` est **déjà configuré** : il est serveur DHCP pour `lan0` et serveur DNS du
domaine `tp-dhcp.lan` (vous ne pouvez pas vous y connecter). Le routeur `r2` et le serveur
`srv3` sont eux aussi déjà configurés, et vous ne pouvez pas non plus vous y connecter. Les
serveurs `srv1` et `srv2` et le routeur `r1` ont leur configuration IP statique mais aucun
service DHCP. Les machines `m0` à `m4` n'ont **aucune** configuration réseau : ni adresse, ni
route, ni serveur DNS.

Les noms `srv0` à `srv3`, `r1`, `r2`, `m2` et `m4` ne sont connus que du serveur DNS `srv0` :
un client ne peut donc les utiliser (`ping srv1`) qu'après avoir été configuré par DHCP.
""": """
Der Server `srv0` ist **bereits konfiguriert**: Er ist DHCP-Server für `lan0` und DNS-Server der
Domain `tp-dhcp.lan` (Sie können sich nicht bei ihm anmelden). Der Router `r2` und der Server
`srv3` sind ebenfalls bereits konfiguriert, und auch bei ihnen können Sie sich nicht anmelden. Die
Server `srv1` und `srv2` und der Router `r1` haben ihre statische IP-Konfiguration, aber keinen
DHCP-Dienst. Die Maschinen `m0` bis `m4` haben **keinerlei** Netzkonfiguration: weder Adresse noch
Route noch DNS-Server.

Die Namen `srv0` bis `srv3`, `r1`, `r2`, `m2` und `m4` sind nur dem DNS-Server `srv0` bekannt:
Ein Client kann sie also erst verwenden (`ping srv1`), nachdem er per DHCP konfiguriert wurde.
""",
        """
Pour que `lan1` reste servi si `srv1` tombe en panne, configurez `srv2` comme second serveur
DHCP **indépendant** du même réseau :

- mêmes paramètres que `srv1` (interface, routeur, routes de l'option 121, DNS, domaine,
  durées de bail, `authoritative`) ;
- plage dynamique de `{b_min}` à `{b_max}` : elle n'a aucune adresse commune avec celle de
  `srv1`, qui reste inchangée ;
- même réservation pour `m2`.

Observations, avec une capture sur `m1` :

1. redemandez un bail sur `m1` (`ifdown eth0` puis `ifup eth0`) et comptez les `DHCPOFFER` ;
   repérez dans le `DHCPREQUEST` l'option qui désigne le serveur retenu ;
2. arrêtez `dhcpd` sur `srv1` (`systemctl stop isc-dhcp-server`), redemandez un bail sur
   `m1` puis sur `m2` : qui répond ? quelles adresses obtiennent-elles ?
3. **relancez `dhcpd` sur `srv1`**.
""": """
Damit `lan1` weiter versorgt wird, wenn `srv1` ausfällt, konfigurieren Sie `srv2` als zweiten,
**unabhängigen** DHCP-Server desselben Netzes:

- dieselben Parameter wie `srv1` (Interface, Router, Routen der Option 121, DNS, Domain,
  Leasedauern, `authoritative`);
- dynamischer Bereich von `{b_min}` bis `{b_max}`: Er hat keine gemeinsame Adresse mit dem von
  `srv1`, der unverändert bleibt;
- dieselbe Reservierung für `m2`.

Beobachtungen, mit einem Mitschnitt auf `m1`:

1. fordern Sie auf `m1` erneut eine Lease an (`ifdown eth0`, dann `ifup eth0`) und zählen Sie die `DHCPOFFER`;
   suchen Sie im `DHCPREQUEST` die Option, die den gewählten Server bezeichnet;
2. halten Sie `dhcpd` auf `srv1` an (`systemctl stop isc-dhcp-server`), fordern Sie erneut eine Lease auf
   `m1` und dann auf `m2` an: Wer antwortet? Welche Adressen erhalten sie?
3. **starten Sie `dhcpd` auf `srv1` wieder**.
""",
        """
Sur `m0` (réseau `lan0`, serveur `srv0`) :

1. constatez avec `ip a`, `ip route` et `cat /etc/resolv.conf` que rien n'est configuré ;
2. dans un second terminal sur `m0`, lancez la capture
   `tcpdump -n -e -v -i eth0 port 67 or port 68` et laissez-la tourner ;
3. demandez un bail avec `dhclient -v eth0`. Refaites les vérifications du point 1, testez
   `ping srv1`, et lisez le bail enregistré dans `/var/lib/dhcp/dhclient.leases` ;
4. libérez le bail avec `dhclient -r -v eth0` et observez le message émis ;
5. rendez la configuration **persistante** (`/etc/network/interfaces`) et activez-la avec
   `ifup eth0` ;
6. laissez la capture tourner quelques minutes pour observer un **renouvellement** du bail.
""": """
Auf `m0` (Netz `lan0`, Server `srv0`):

1. stellen Sie mit `ip a`, `ip route` und `cat /etc/resolv.conf` fest, dass nichts konfiguriert ist;
2. starten Sie in einem zweiten Terminal auf `m0` den Mitschnitt
   `tcpdump -n -e -v -i eth0 port 67 or port 68` und lassen Sie ihn laufen;
3. fordern Sie mit `dhclient -v eth0` eine Lease an. Wiederholen Sie die Prüfungen aus Punkt 1, testen Sie
   `ping srv1` und lesen Sie die in `/var/lib/dhcp/dhclient.leases` gespeicherte Lease;
4. geben Sie die Lease mit `dhclient -r -v eth0` frei und beobachten Sie die gesendete Nachricht;
5. machen Sie die Konfiguration **dauerhaft** (`/etc/network/interfaces`) und aktivieren Sie sie mit
   `ifup eth0`;
6. lassen Sie den Mitschnitt einige Minuten laufen, um eine **Erneuerung** der Lease zu beobachten.
""",
        """
`lan2` ne dépend encore que de `srv1`. Plutôt que de découper sa plage, faites
partager **la même plage** (`{c_min}` à `{c_max}`) à `srv1` et `srv2` par le protocole
**failover** (voir l'onglet Informations, section @@ref:servers@@) :

1. sur `srv1` (**primaire**) et `srv2` (**secondaire**), déclarez la relation
   `failover peer` avec le port 647 des deux côtés, `load balance max seconds 3`, et sur le
   primaire `mclt {mclt}` et `split 128` ;
2. sur les deux serveurs, déclarez le réseau `lan2` avec la plage placée dans un `pool`
   rattaché à cette relation, le routeur `{router}` et la réservation de `m4`. La
   configuration de `lan1` (plages disjointes) ne change pas ;
3. relancez les deux serveurs et attendez `Both servers normal` dans leurs journaux ;
4. sur `r1`, faites suivre les demandes aux **deux** serveurs (dans cette maquette `srv2`
   voit déjà passer les demandes relayées vers `srv1`, à cause du concentrateur ; sur un
   réseau commuté réel il ne les recevrait que grâce à cette configuration).

Essais : redemandez un bail sur `m3` (`ifdown eth0` puis `ifup eth0`) en capturant sur
`m3`, notez la durée du bail, puis celle obtenue au premier renouvellement. Arrêtez `srv1`
et vérifiez que `m3` obtient toujours une adresse ; **relancez `srv1`**.
""": """
`lan2` hängt noch allein von `srv1` ab. Statt seinen Bereich aufzuteilen, lassen Sie
`srv1` und `srv2` **denselben Bereich** (`{c_min}` bis `{c_max}`) über das Protokoll
**Failover** gemeinsam nutzen (siehe Reiter Informationen, Abschnitt @@ref:servers@@):

1. deklarieren Sie auf `srv1` (**primär**) und `srv2` (**sekundär**) die Beziehung
   `failover peer` mit Port 647 auf beiden Seiten, `load balance max seconds 3` und auf dem
   primären Server `mclt {mclt}` und `split 128`;
2. deklarieren Sie auf beiden Servern das Netz `lan2` mit dem Bereich in einem `pool`, der an
   diese Beziehung gebunden ist, dem Router `{router}` und der Reservierung von `m4`. Die
   Konfiguration von `lan1` (disjunkte Bereiche) ändert sich nicht;
3. starten Sie beide Server neu und warten Sie auf `Both servers normal` in ihren Journalen;
4. lassen Sie auf `r1` die Anfragen an **beide** Server weiterleiten (in diesem Aufbau sieht `srv2`
   die an `srv1` weitergeleiteten Anfragen bereits vorbeikommen, wegen des Hubs; in einem
   realen geswitchten Netz würde er sie nur dank dieser Konfiguration erhalten).

Versuche: Fordern Sie auf `m3` erneut eine Lease an (`ifdown eth0`, dann `ifup eth0`), während Sie auf
`m3` mitschneiden, notieren Sie die Leasedauer und dann die bei der ersten Erneuerung erhaltene. Halten Sie `srv1` an
und prüfen Sie, dass `m3` weiterhin eine Adresse erhält; **starten Sie `srv1` wieder**.
""",
        """**Sommaire**
""": """**Inhalt**
""",
        'Adresse fixe pour m2': "Feste Adresse für m2",
        'Capturer les échanges de trames': "Den Austausch der Frames mitschneiden",
        'Client DHCP et observation du protocole': "DHCP-Client und Beobachtung des Protokolls",
        'DHCP (Dynamic Host Configuration Protocol)': "DHCP: dynamische Host-Konfiguration",
        "Distribuer d'autres routes statiques": "Weitere statische Routen verteilen",
        'Failover pour lan2': "Failover für lan2",
        'Introduction': "Einführung",
        "La vie d'un bail": "Das Leben einer Lease",
        'Le client : dhclient et ifupdown': "Der Client: dhclient und ifupdown",
        'Le format des messages et les options': "Das Format der Nachrichten und die Optionen",
        'Le relais DHCP': "Das DHCP-Relay",
        'Le serveur : dhcpd': "Der Server: dhcpd",
        "Obtention d'un bail": "Erhalt einer Lease",
        'Organisation du TP': "Aufbau des Labors",
        'Partie 1 — Client DHCP et observation du protocole': "Teil 1 — DHCP-Client und Beobachtung des Protokolls",
        'Partie 2 — Serveur DHCP sur srv1': "Teil 2 — DHCP-Server auf srv1",
        'Partie 3 — Adresse fixe pour m2': "Teil 3 — Feste Adresse für m2",
        'Partie 4 — Routes distribuées par DHCP': "Teil 4 — Per DHCP verteilte Routen",
        'Partie 5 — Second serveur DHCP sur lan1': "Teil 5 — Zweiter DHCP-Server in lan1",
        'Partie 6 — Relais DHCP pour lan2': "Teil 6 — DHCP-Relay für lan2",
        'Partie 7 — Failover pour lan2': "Teil 7 — Failover für lan2",
        'Plusieurs serveurs sur un même réseau': "Mehrere Server in einem Netz",
        'Relais DHCP pour lan2': "DHCP-Relay für lan2",
        'Routes distribuées par DHCP': "Per DHCP verteilte Routen",
        'Second serveur DHCP sur lan1': "Zweiter DHCP-Server in lan1",
        'Serveur DHCP sur srv1': "DHCP-Server auf srv1",
        'Sécurité': "Sicherheit",
        'adresse MAC de m2 et absence de bail enregistré': "MAC-Adresse von m2 und fehlende eingetragene Lease",
        'adresse proposée par srv1 dans la plage {a_min} – {a_max}': "von srv1 angebotene Adresse im Bereich {a_min} – {a_max}",
        'adresse proposée sur lan2 dans la plage {c_min} – {c_max}': "in lan2 angebotene Adresse im Bereich {c_min} – {c_max}",
        "adresses IP et MAC d'un DHCPDISCOVER": "IP- und MAC-Adressen eines DHCPDISCOVER",
        'configuration persistante de m0': "dauerhafte Konfiguration von m0",
        'configuration persistante de m2': "dauerhafte Konfiguration von m2",
        'configuration persistante de m3 et m4': "dauerhafte Konfiguration von m3 und m4",
        'dhcpd de srv1 lancé sur eth0 uniquement': "dhcpd von srv1 nur auf eth0 gestartet",
        'dhcpd tourne sur srv1': "dhcpd läuft auf srv1",
        'dhcpd tourne sur srv2, sur eth0 uniquement': "dhcpd läuft auf srv2, nur auf eth0",
        "dhcrelay tourne sur r1 vers srv1 (et r1 n'est pas serveur DHCP)": "dhcrelay läuft auf r1 zu srv1 (und r1 ist kein DHCP-Server)",
        'durée de bail maximale de srv1': "maximale Leasedauer von srv1",
        'durée de bail par défaut de srv1': "Standard-Leasedauer von srv1",
        'durée du premier bail et nombre de serveurs qui répondent': "Dauer der ersten Lease und Anzahl der antwortenden Server",
        "durée obtenue quand le client demande un bail d'un jour": "erhaltene Dauer, wenn der Client eine Lease von einem Tag anfordert",
        "effet d'une option 121 sans route par défaut": "Wirkung einer Option 121 ohne Default-Route",
        "giaddr et adresse source de l'offre reçue par m3": "giaddr und Quelladresse des von m3 empfangenen Angebots",
        'identifiant du serveur dans le bail de m3 et choix du réseau par le serveur': "Serverkennung in der Lease von m3 und Wahl des Netzes durch den Server",
        'identifiant du serveur et durée du bail de m0': "Serverkennung und Leasedauer von m0",
        "l'option 121 de srv1 contient aussi la route par défaut": "die Option 121 von srv1 enthält auch die Default-Route",
        'le relais fait suivre les demandes à srv1 et à srv2': "das Relay leitet die Anfragen an srv1 und an srv2 weiter",
        "libération et renouvellement d'un bail": "Freigabe und Erneuerung einer Lease",
        'm0 a obtenu son adresse et sa route par défaut par DHCP': "m0 hat seine Adresse und seine Default-Route per DHCP erhalten",
        'm0 résout le nom srv1': "m0 löst den Namen srv1 auf",
        'm1 (configuration persistante) joint srv0 et résout son nom': "m1 (dauerhafte Konfiguration) erreicht srv0 und löst seinen Namen auf",
        'm1 a obtenu par DHCP une adresse dynamique de lan1 et sa route par défaut': "m1 hat per DHCP eine dynamische Adresse aus lan1 und seine Default-Route erhalten",
        'm1 a reçu par DHCP la route vers lan3 et garde sa route par défaut': "m1 hat per DHCP die Route zu lan3 erhalten und behält seine Default-Route",
        'm1 joint srv3': "m1 erreicht srv3",
        'm2 (adresse fixe) a reçu les mêmes routes': "m2 (feste Adresse) hat dieselben Routen erhalten",
        'm2 a obtenu {m2} par DHCP': "m2 hat {m2} per DHCP erhalten",
        'm3 a obtenu par DHCP une adresse dynamique de lan2 et sa route par défaut': "m3 hat per DHCP eine dynamische Adresse aus lan2 und seine Default-Route erhalten",
        'm3 joint srv0 et résout son nom': "m3 erreicht srv0 und löst seinen Namen auf",
        'm4 a obtenu {m4} par DHCP': "m4 hat {m4} per DHCP erhalten",
        'masque et routeur par défaut proposés par srv1': "von srv1 angebotene Maske und Default-Router",
        'masque et routeur par défaut proposés sur lan2': "in lan2 angebotene Maske und Default-Router",
        'nom de domaine proposé par srv1': "von srv1 angebotener Domainname",
        "nombre d'offres reçues par m1": "Anzahl der von m1 empfangenen Angebote",
        'offre non retenue et risque des plages communes': "nicht angenommenes Angebot und Risiko gemeinsamer Bereiche",
        'ordre des quatre messages': "Reihenfolge der vier Nachrichten",
        'ports UDP du serveur et du client': "UDP-Ports des Servers und des Clients",
        'relation failover déclarée et en état normal sur srv1 et srv2': "Failover-Beziehung auf srv1 und srv2 deklariert und im Zustand normal",
        'routeur, serveur DNS et domaine reçus par m0': "von m0 empfangene Router, DNS-Server und Domain",
        'serveur DNS proposé par srv1': "von srv1 angebotener DNS-Server",
        'srv1 distribue la route vers lan3 par r2 (option 121)': "srv1 verteilt die Route zu lan3 über r2 (Option 121)",
        'srv1 et srv2 servent la plage de lan2 en failover (bail limité au MCLT)': "srv1 und srv2 versorgen den Bereich von lan2 im Failover (Lease auf die MCLT begrenzt)",
        "srv1 propose {m2} à l'adresse MAC de m2": "srv1 bietet der MAC-Adresse von m2 {m2} an",
        "srv1 propose {m4} à l'adresse MAC de m4": "srv1 bietet der MAC-Adresse von m4 {m4} an",
        'srv1 refuse (DHCPNAK) une adresse étrangère au réseau': "srv1 lehnt eine netzfremde Adresse ab (DHCPNAK)",
        'srv1 répond sur lan2 à travers le relais (giaddr {giaddr})': "srv1 antwortet in lan2 über das Relay (giaddr {giaddr})",
        'srv1 répond à un DHCPDISCOVER sur lan1': "srv1 antwortet auf einen DHCPDISCOVER in lan1",
        'srv2 distribue les mêmes routes que srv1 (option 121)': "srv2 verteilt dieselben Routen wie srv1 (Option 121)",
        "srv2 propose aussi {m2} à l'adresse MAC de m2": "srv2 bietet der MAC-Adresse von m2 ebenfalls {m2} an",
        "srv2 propose aussi {m4} à l'adresse MAC de m4": "srv2 bietet der MAC-Adresse von m4 ebenfalls {m4} an",
        'srv2 propose les mêmes options et durées de bail que srv1': "srv2 bietet dieselben Optionen und Leasedauern wie srv1 an",
        'srv2 propose une adresse de la plage {b_min} – {b_max}': "srv2 bietet eine Adresse aus dem Bereich {b_min} – {b_max} an",
        'srv2 refuse (DHCPNAK) une adresse étrangère au réseau': "srv2 lehnt eine netzfremde Adresse ab (DHCPNAK)",
        "valeur de l'option 121 dans le bail de m1": "Wert der Option 121 in der Lease von m1",
        'état du bail de m1 dans dhcpd.leases': "Zustand der Lease von m1 in dhcpd.leases",
        """
**Indice 1.** Le déroulement de l'échange et le rôle de chaque message sont décrits dans les
sections @@ref:dora@@ et @@ref:lease@@ de l'onglet Informations ; `dhclient`, ses fichiers de baux
et `/etc/network/interfaces` dans la section @@ref:client@@.
""": """
**Hinweis 1.** Der Ablauf des Austauschs und die Rolle jeder Nachricht sind in den Abschnitten
@@ref:dora@@ und @@ref:lease@@ des Reiters Informationen beschrieben; `dhclient`, seine
Lease-Dateien und `/etc/network/interfaces` im Abschnitt @@ref:client@@.
""",
        """
**Indice 2.**

- `ping srv1` ne fonctionne que si `m0` a reçu un serveur DNS **et** le nom de domaine : `srv1`
  est un nom court, complété par le domaine inscrit dans `/etc/resolv.conf`.
- Avant `ifup eth0`, arrêtez le client lancé à la main (`dhclient -r eth0`) : sinon deux
  `dhclient` gèrent la même interface, chacun avec son propre fichier de baux.
- Un renouvellement a lieu à T1, la moitié de la durée du bail que vous avez relevée : laissez la
  capture tourner au moins ce temps après l'obtention du bail.
""": """
**Hinweis 2.**

- `ping srv1` funktioniert nur, wenn `m0` einen DNS-Server **und** den Domainnamen erhalten hat:
  `srv1` ist ein Kurzname, der um die in `/etc/resolv.conf` eingetragene Domain ergänzt wird.
- Beenden Sie vor `ifup eth0` den von Hand gestarteten Client (`dhclient -r eth0`): Sonst verwalten
  zwei `dhclient` dasselbe Interface, jeder mit seiner eigenen Lease-Datei.
- Eine Erneuerung findet zu T1 statt, nach der Hälfte der Leasedauer, die Sie notiert haben: Lassen
  Sie den Mitschnitt nach dem Erhalt der Lease mindestens so lange laufen.
""",
        """
**Indice 3.** Sur `m0`, rendez d'abord le bail obtenu à la main (`dhclient -r -v eth0`), puis
écrivez dans `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet dhcp
```

et lancez `ifup eth0` : dans `ip a`, l'adresse de `eth0` est alors marquée `dynamic`, et le bail
est inscrit dans `/var/lib/dhcp/dhclient.eth0.leases`.
""": """
**Hinweis 3.** Geben Sie auf `m0` zuerst die von Hand erhaltene Lease zurück
(`dhclient -r -v eth0`) und schreiben Sie dann in `/etc/network/interfaces`:

```
auto eth0
iface eth0 inet dhcp
```

und starten Sie `ifup eth0`: In `ip a` ist die Adresse von `eth0` dann als `dynamic` markiert, und
die Lease steht in `/var/lib/dhcp/dhclient.eth0.leases`.
""",
        """
**Indice 1.** Ces valeurs sont dans le dernier bloc `lease { … }` de
`/var/lib/dhcp/dhclient.leases` sur `m0`, une option par ligne (section @@ref:client@@) ; le nom
de chaque option est dans la table de la section @@ref:format@@.
""": """
**Hinweis 1.** Diese Werte stehen im letzten Block `lease { … }` von
`/var/lib/dhcp/dhclient.leases` auf `m0`, eine Option pro Zeile (Abschnitt @@ref:client@@); der
Name jeder Option steht in der Tabelle des Abschnitts @@ref:format@@.
""",
        """
**Indice 1.** Avec `tcpdump -n -e -v`, chaque message commence par une ligne
`MAC source > MAC destination`, suivie d'une ligne `IP.port source > IP.port destination` ; son
type est donné par l'option `DHCP-Message`. Pour le renouvellement, comparez l'adresse de
destination de son `DHCPREQUEST` à celle du `DHCPREQUEST` qui a suivi la première offre.
""": """
**Hinweis 1.** Mit `tcpdump -n -e -v` beginnt jede Nachricht mit einer Zeile
`Quell-MAC > Ziel-MAC`, gefolgt von einer Zeile `Quell-IP.Port > Ziel-IP.Port`; ihren Typ gibt die
Option `DHCP-Message` an. Vergleichen Sie für die Erneuerung die Zieladresse ihres `DHCPREQUEST`
mit der des `DHCPREQUEST`, der auf das erste Angebot folgte.
""",
        """
**Indice 1.** Tout est dans la section @@ref:server@@ : les interfaces d'écoute se déclarent dans
`/etc/default/isc-dhcp-server`, le reste dans `/etc/dhcp/dhcpd.conf`, dont la section donne la
structure et un exemple complet, à adapter aux adresses de `lan1`.
""": """
**Hinweis 1.** Alles steht im Abschnitt @@ref:server@@: Die Interfaces, auf denen gelauscht wird,
werden in `/etc/default/isc-dhcp-server` deklariert, der Rest in `/etc/dhcp/dhcpd.conf`, dessen
Aufbau und ein vollständiges Beispiel der Abschnitt zeigt, an die Adressen von `lan1` anzupassen.
""",
        """
**Indice 2.**

- `dhcpd -t -cf /etc/dhcp/dhcpd.conf` vérifie le fichier sans lancer le serveur et donne le numéro
  de la ligne où il trouve une erreur (pour un `;` oublié, la ligne qui suit) ; après chaque
  `systemctl restart isc-dhcp-server`, lisez la fin du journal (`journalctl -u isc-dhcp-server -n 20`).
- `dhcpd` ne démarre pas sans bloc `subnet` pour le réseau de `eth0`
  (`No subnet declaration for eth0` dans le journal) : vérifiez l'adresse du réseau et son masque.
- Si `INTERFACESv4` a été laissé vide, un `dhcpd` tourne sur toutes les interfaces malgré l'échec
  du service, et `systemctl restart` ne le remplace pas : `ps -C dhcpd -o args` doit se terminer
  par `eth0`, sinon `pkill dhcpd` puis relancez le service.
- Les paramètres valables pour tous les réseaux (`authoritative`, durées de bail, serveur DNS,
  domaine) s'écrivent une seule fois, hors de tout bloc.
""": """
**Hinweis 2.**

- `dhcpd -t -cf /etc/dhcp/dhcpd.conf` prüft die Datei, ohne den Server zu starten, und nennt die
  Nummer der Zeile, in der er einen Fehler findet (bei einem vergessenen `;` die folgende Zeile); lesen
  Sie nach jedem `systemctl restart isc-dhcp-server` das Ende des Journals
  (`journalctl -u isc-dhcp-server -n 20`).
- `dhcpd` startet nicht ohne `subnet`-Block für das Netz von `eth0`
  (`No subnet declaration for eth0` im Journal): Prüfen Sie die Netzadresse und ihre Maske.
- Wurde `INTERFACESv4` leer gelassen, läuft trotz des fehlgeschlagenen Dienstes ein `dhcpd` auf
  allen Interfaces, und `systemctl restart` ersetzt ihn nicht: `ps -C dhcpd -o args` muss mit
  `eth0` enden, sonst `pkill dhcpd` und den Dienst neu starten.
- Die Parameter, die für alle Netze gelten (`authoritative`, Leasedauern, DNS-Server, Domain),
  werden einmal außerhalb jedes Blocks geschrieben.
""",
        """
**Indice 3.** Sur `srv1`, dans `/etc/default/isc-dhcp-server` : `INTERFACESv4="eth0"`. Dans
`/etc/dhcp/dhcpd.conf`, le bloc du réseau `lan1` :

```
subnet {net} netmask {mask} {{
    range {a_min} {a_max};
    option routers {router};
}}
```

et, hors du bloc, `authoritative;`, `default-lease-time`, `max-lease-time`, `option domain-name`
et `option domain-name-servers`, avec les valeurs de l'énoncé.
""": """
**Hinweis 3.** Auf `srv1` in `/etc/default/isc-dhcp-server`: `INTERFACESv4="eth0"`. In
`/etc/dhcp/dhcpd.conf` der Block des Netzes `lan1`:

```
subnet {net} netmask {mask} {{
    range {a_min} {a_max};
    option routers {router};
}}
```

und außerhalb des Blocks `authoritative;`, `default-lease-time`, `max-lease-time`,
`option domain-name` und `option domain-name-servers` mit den Werten der Aufgabe.
""",
        """
**Indice 1.** `dhcpd.leases` est un journal : cherchez le **dernier** bloc `lease` de l'adresse
de `m1` (`ip a` sur `m1`) ; son état est la ligne `binding state` (section @@ref:server@@). La
durée obtenue se lit dans le dernier bloc de `/var/lib/dhcp/dhclient.eth0.leases` sur `m1`, le
fichier de baux de `ifup` (`option dhcp-lease-time`).
""": """
**Hinweis 1.** `dhcpd.leases` ist ein Journal: Suchen Sie den **letzten** `lease`-Block der Adresse
von `m1` (`ip a` auf `m1`); sein Zustand ist die Zeile `binding state` (Abschnitt @@ref:server@@).
Die erhaltene Leasedauer steht im letzten Block von `/var/lib/dhcp/dhclient.eth0.leases` auf
`m1`, der Lease-Datei von `ifup` (`option dhcp-lease-time`).
""",
        """
**Indice 1.** Une réservation est un bloc `host` de `dhcpd.conf`, qui reconnaît le client à
l'adresse MAC de son interface : voir la section @@ref:server@@ (les adresses fixes).
""": """
**Hinweis 1.** Eine Reservierung ist ein `host`-Block in `dhcpd.conf`, der den Client an der
MAC-Adresse seines Interfaces erkennt: siehe Abschnitt @@ref:server@@ (feste Adressen).
""",
        """
**Indice 2.**

- Le nom donné au bloc `host` est libre : c'est l'adresse MAC qui désigne la machine. L'adresse
  fixe est en dehors de la plage dynamique, mais dans le réseau `lan1`.
- Relancez le service sur `srv1` après la modification et vérifiez le journal.
- Si `m2` avait déjà reçu une adresse de la plage dynamique, redemandez un bail : `ifdown eth0`
  puis `ifup eth0`.
""": """
**Hinweis 2.**

- Der Name des `host`-Blocks ist frei: Die MAC-Adresse bezeichnet die Maschine. Die feste Adresse
  liegt außerhalb des dynamischen Bereichs, aber im Netz `lan1`.
- Starten Sie den Dienst auf `srv1` nach der Änderung neu und prüfen Sie das Journal.
- Hatte `m2` bereits eine Adresse aus dem dynamischen Bereich erhalten, fordern Sie erneut eine
  Lease an: `ifdown eth0`, dann `ifup eth0`.
""",
        """
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, hors du bloc `subnet` :

```
host m2 {{
    hardware ethernet <adresse MAC de eth0 sur m2>;
    fixed-address {m2};
}}
```

puis `systemctl restart isc-dhcp-server`. Sur `m2`, la configuration persistante de `m0`, puis
`ifup eth0`.
""": """
**Hinweis 3.** In `/etc/dhcp/dhcpd.conf` von `srv1`, außerhalb des `subnet`-Blocks:

```
host m2 {{
    hardware ethernet <MAC-Adresse von eth0 auf m2>;
    fixed-address {m2};
}}
```

dann `systemctl restart isc-dhcp-server`. Auf `m2` die dauerhafte Konfiguration von `m0`, dann
`ifup eth0`.
""",
        """
**Indice 1.** L'adresse MAC est sur la ligne `link/ether` de `ip link show eth0` sur `m2`. Pour
la seconde question, cherchez l'adresse fixe de `m2` dans `/var/lib/dhcp/dhcpd.leases` sur `srv1`
(`grep`) : chaque bloc `lease` commence par l'adresse qu'il accorde. Un bloc qui porte l'adresse MAC
de `m2` vient, s'il y en a un, d'une adresse dynamique qu'elle a reçue avant la réservation.
""": """
**Hinweis 1.** Die MAC-Adresse steht in der Zeile `link/ether` von `ip link show eth0` auf `m2`.
Suchen Sie für die zweite Frage die feste Adresse von `m2` in `/var/lib/dhcp/dhcpd.leases` auf
`srv1` (`grep`): Jeder `lease`-Block beginnt mit der Adresse, die er vergibt. Ein Block mit der
MAC-Adresse von `m2` stammt, falls es einen gibt, von einer dynamischen Adresse, die sie vor der
Reservierung erhalten hat.
""",
        """
**Indice 1.** La section @@ref:routes@@ explique l'option 121 : son codage, sa déclaration dans
`dhcpd.conf` et les trois règles à respecter ; elle se termine par ce que le client fait des routes
reçues.
""": """
**Hinweis 1.** Der Abschnitt @@ref:routes@@ erklärt die Option 121: ihre Codierung, ihre
Deklaration in `dhcpd.conf` und die drei Regeln, die einzuhalten sind; am Ende steht, was der
Client mit den empfangenen Routen macht.
""",
        """
**Indice 2.**

- Sans la ligne qui déclare l'option, une fois et hors de tout bloc, `dhcpd` ne démarre pas : le
  journal parle d'une option inconnue.
- La valeur de l'option se donne dans le bloc `subnet` de `lan1` seulement : les routeurs qu'elle
  cite ne sont pas sur les autres réseaux.
- L'option contient **deux** routes : celle de `lan3` et la route par défaut.
- `dhclient` n'installe les routes qu'à l'obtention d'un bail : après chaque changement sur le
  serveur, `ifdown eth0` puis `ifup eth0` sur `m1` et sur `m2`.
""": """
**Hinweis 2.**

- Ohne die Zeile, die die Option deklariert, einmal und außerhalb jedes Blocks, startet `dhcpd`
  nicht: Das Journal spricht von einer unbekannten Option.
- Der Wert der Option wird nur im `subnet`-Block von `lan1` angegeben: Die Router, die sie nennt,
  liegen nicht in den anderen Netzen.
- Die Option enthält **zwei** Routen: die zu `lan3` und die Default-Route.
- `dhclient` installiert die Routen nur beim Erhalt einer Lease: Nach jeder Änderung am Server
  `ifdown eth0`, dann `ifup eth0` auf `m1` und auf `m2`.
""",
        """
**Indice 3.** Dans `/etc/dhcp/dhcpd.conf` de `srv1`, la déclaration, hors de tout bloc :

```
{declaration}
```

puis, dans le bloc `subnet {net} netmask {mask}`, une ligne
`option rfc3442-classless-static-routes …;` qui donne les deux routes à la suite, séparées par des
virgules : la route vers `{lan3}` par `{r2}`, qui commence par `{prefix}` (la longueur du préfixe),
puis la route par défaut par `{r1}`, qui commence par `0`. Le codage de chaque route est dans la
table de la section @@ref:routes@@.
""": """
**Hinweis 3.** In `/etc/dhcp/dhcpd.conf` von `srv1` die Deklaration, außerhalb jedes Blocks:

```
{declaration}
```

dann im Block `subnet {net} netmask {mask}` eine Zeile
`option rfc3442-classless-static-routes …;`, die die beiden Routen nacheinander angibt, durch
Kommas getrennt: die Route zu `{lan3}` über `{r2}`, die mit `{prefix}` beginnt (der Präfixlänge),
dann die Default-Route über `{r1}`, die mit `0` beginnt. Die Codierung jeder Route steht in der
Tabelle des Abschnitts @@ref:routes@@.
""",
        """
**Indice 1.** Sur `m1`, `grep classless /var/lib/dhcp/dhclient.eth0.leases` : la dernière ligne
est celle du bail en cours. Pour l'essai, regardez la ligne `default` de `ip route` sur `m1` une
fois le nouveau bail obtenu.
""": """
**Hinweis 1.** Auf `m1` `grep classless /var/lib/dhcp/dhclient.eth0.leases`: Die letzte Zeile
ist die der aktuellen Lease. Sehen Sie sich für den Versuch die Zeile `default` von `ip route` auf
`m1` an, sobald die neue Lease erhalten ist.
""",
        """
**Indice 1.** La section @@ref:servers@@ décrit les deux façons de faire tourner deux serveurs sur
un même réseau ; il s'agit ici de **plages disjointes** : deux serveurs indépendants, avec les
mêmes options et les mêmes réservations, sans aucune adresse dynamique en commun.
""": """
**Hinweis 1.** Der Abschnitt @@ref:servers@@ beschreibt die zwei Arten, zwei Server im selben Netz
zu betreiben; hier sind es **disjunkte Bereiche**: zwei unabhängige Server mit denselben Optionen
und denselben Reservierungen, ohne gemeinsame dynamische Adresse.
""",
        """
**Indice 2.**

- Partez des fichiers de `srv1` : seule la ligne `range` change.
- `srv2` a besoin, lui aussi, de `/etc/default/isc-dhcp-server`, de la déclaration de l'option 121
  et du bloc `host` de `m2`.
- Relancez le service sur `srv2` et vérifiez que `ps -C dhcpd -o args` se termine par `eth0`.
- Comptez les offres avant de mettre en place le relais de la partie 6, qui en ajoute.
""": """
**Hinweis 2.**

- Gehen Sie von den Dateien von `srv1` aus: Nur die Zeile `range` ändert sich.
- Auch `srv2` braucht `/etc/default/isc-dhcp-server`, die Deklaration der Option 121 und den
  `host`-Block von `m2`.
- Starten Sie den Dienst auf `srv2` neu und prüfen Sie, dass `ps -C dhcpd -o args` mit `eth0`
  endet.
- Zählen Sie die Angebote, bevor Sie das Relay von Teil 6 einrichten, das weitere hinzufügt.
""",
        """
**Indice 3.** Le répertoire `/shared` est commun aux machines du TP. Sur `srv1` :

```
cp /etc/default/isc-dhcp-server /etc/dhcp/dhcpd.conf /shared/
```

puis sur `srv2` :

```
cp /shared/isc-dhcp-server /etc/default/
cp /shared/dhcpd.conf /etc/dhcp/
```

Dans `/etc/dhcp/dhcpd.conf` de `srv2`, remplacez la ligne `range` du réseau `lan1` par
`range {b_min} {b_max};` (si `srv1` sert déjà `lan2`, retirez aussi le bloc `subnet` de `lan2`),
puis `systemctl restart isc-dhcp-server`.
""": """
**Hinweis 3.** Das Verzeichnis `/shared` ist allen Maschinen des Labors gemeinsam. Auf `srv1`:

```
cp /etc/default/isc-dhcp-server /etc/dhcp/dhcpd.conf /shared/
```

dann auf `srv2`:

```
cp /shared/isc-dhcp-server /etc/default/
cp /shared/dhcpd.conf /etc/dhcp/
```

Ersetzen Sie in `/etc/dhcp/dhcpd.conf` von `srv2` die Zeile `range` des Netzes `lan1` durch
`range {b_min} {b_max};` (versorgt `srv1` bereits `lan2`, entfernen Sie auch den `subnet`-Block
von `lan2`), dann `systemctl restart isc-dhcp-server`.
""",
        """
**Indice 1.** Dans la capture sur `m1`, chaque `DHCPOFFER` porte l'option `Server-ID` du serveur
qui l'envoie. Pour les deux autres questions, la section @@ref:dora@@ (transport et adresses) dit
comment un serveur apprend que son offre n'est pas retenue, et la section @@ref:servers@@ pourquoi
deux plages indépendantes ne doivent avoir aucune adresse commune.
""": """
**Hinweis 1.** Im Mitschnitt auf `m1` trägt jedes `DHCPOFFER` die Option `Server-ID` des Servers,
der es sendet. Für die beiden anderen Fragen sagt der Abschnitt @@ref:dora@@ (Transport und
Adressen), wie ein Server erfährt, dass sein Angebot nicht gewählt wurde, und der Abschnitt
@@ref:servers@@, warum zwei unabhängige Bereiche keine gemeinsame Adresse haben dürfen.
""",
        """
**Indice 1.** La section @@ref:relay@@ décrit le relais : ce qu'il fait des diffusions des
clients, ce dont le serveur a besoin pour servir un réseau distant, et le fichier
`/etc/default/isc-dhcp-relay`.
""": """
**Hinweis 1.** Der Abschnitt @@ref:relay@@ beschreibt das Relay: was es mit den Broadcasts der
Clients macht, was der Server braucht, um ein entferntes Netz zu versorgen, und die Datei
`/etc/default/isc-dhcp-relay`.
""",
        """
**Indice 2.**

- Sur `r1`, `eth0` est sur `lan0`, `eth1` sur `lan1` et `eth2` sur `lan2` (table de la première
  question).
- Le relais doit écouter sur l'interface des clients **et** sur celle par où arrivent les réponses
  de `srv1`. Dans `SERVERS`, écrivez l'adresse IP de `srv1` donnée par l'énoncé plutôt que son nom :
  c'est cette adresse que l'évaluation cherche dans la ligne de commande de `dhcrelay`.
- `systemctl` annonce le relais actif même quand `dhcrelay` a refusé de démarrer : vérifiez avec
  `ps -C dhcrelay -o pid,args`. Pour voir passer les messages, arrêtez le service et lancez le
  relais au premier plan (`dhcrelay -d …`, Ctrl-C pour l'arrêter), puis relancez le service.
- Sur `srv1`, le réseau `lan2` a besoin de son bloc `subnet`, avec son propre `option routers` ;
  `srv1` joint déjà `lan2` par sa route par défaut.
- Sur `m3`, arrêtez le `dhclient` de l'essai (`dhclient -r eth0`) avant `ifup eth0`.
""": """
**Hinweis 2.**

- Auf `r1` liegt `eth0` in `lan0`, `eth1` in `lan1` und `eth2` in `lan2` (Tabelle der ersten
  Frage).
- Das Relay muss auf dem Interface der Clients **und** auf dem lauschen, über das die Antworten von
  `srv1` ankommen. Schreiben Sie in `SERVERS` die IP-Adresse von `srv1` aus der Aufgabe statt seines
  Namens: Diese Adresse sucht die Bewertung in der Befehlszeile von `dhcrelay`.
- `systemctl` meldet das Relay als aktiv, auch wenn `dhcrelay` den Start verweigert hat: Prüfen Sie
  mit `ps -C dhcrelay -o pid,args`. Um die Nachrichten zu sehen, beenden Sie den Dienst und starten
  Sie das Relay im Vordergrund (`dhcrelay -d …`, Strg-C zum Beenden), dann den Dienst neu.
- Auf `srv1` braucht das Netz `lan2` seinen `subnet`-Block mit einem eigenen `option routers`;
  `srv1` erreicht `lan2` bereits über seine Default-Route.
- Beenden Sie auf `m3` den `dhclient` des ersten Versuchs (`dhclient -r eth0`) vor `ifup eth0`.
""",
        """
**Indice 3.** Sur `srv1`, à ajouter à `/etc/dhcp/dhcpd.conf` :

```
subnet {net} netmask {mask} {{
    range {c_min} {c_max};
    option routers {router};
}}

host m4 {{
    hardware ethernet <adresse MAC de eth0 sur m4>;
    fixed-address {m4};
}}
```

Sur `r1`, dans `/etc/default/isc-dhcp-relay` : `SERVERS="{srv1}"` et `INTERFACES="eth1 eth2"`.
Relancez les deux services.
""": """
**Hinweis 3.** Auf `srv1` in `/etc/dhcp/dhcpd.conf` hinzuzufügen:

```
subnet {net} netmask {mask} {{
    range {c_min} {c_max};
    option routers {router};
}}

host m4 {{
    hardware ethernet <MAC-Adresse von eth0 auf m4>;
    fixed-address {m4};
}}
```

Auf `r1` in `/etc/default/isc-dhcp-relay`: `SERVERS="{srv1}"` und `INTERFACES="eth1 eth2"`.
Starten Sie beide Dienste neu.
""",
        """
**Indice 1.** Dans `tcpdump -v`, le champ `giaddr` s'affiche `Gateway-IP` ; l'adresse source d'un
message est au début de sa ligne IP dans la capture sur `m3`. Le serveur inscrit dans le bail est
l'option `dhcp-server-identifier` de `/var/lib/dhcp/dhclient.eth0.leases` sur `m3`. La dernière
question est traitée dans la section @@ref:relay@@ (ce que fait le serveur).
""": """
**Hinweis 1.** In `tcpdump -v` wird das Feld `giaddr` als `Gateway-IP` angezeigt; die
Quelladresse einer Nachricht steht am Anfang ihrer IP-Zeile im Mitschnitt auf `m3`. Der in der
Lease eingetragene Server ist die Option `dhcp-server-identifier` von
`/var/lib/dhcp/dhclient.eth0.leases` auf `m3`. Die letzte Frage behandelt der Abschnitt
@@ref:relay@@ (was der Server macht).
""",
        """
**Indice 1.** La section @@ref:servers@@ (failover) donne un exemple complet : la relation
`failover peer`, déclarée sur les deux serveurs, et le `pool` qui s'y rattache dans le bloc
`subnet` ; elle explique aussi le MCLT et les états de la relation.
""": """
**Hinweis 1.** Der Abschnitt @@ref:servers@@ (Failover) gibt ein vollständiges Beispiel: die
Beziehung `failover peer`, auf beiden Servern deklariert, und der daran gebundene `pool` im
`subnet`-Block; er erklärt auch die MCLT und die Zustände der Beziehung.
""",
        """
**Indice 2.**

- Le bloc `failover peer` n'est pas le même sur les deux serveurs : `primary;` sur `srv1`,
  `secondary;` sur `srv2`, et `address` (ce serveur) et `peer address` (l'autre) sont échangées.
- `mclt` et `split` ne s'écrivent que sur le primaire : sur le secondaire, `dhcpd` refuse `split`
  (`secondary may not define load balance settings`).
- Les deux serveurs déclarent le même `pool` : même nom de relation, même plage ; la réservation
  de `m4` est elle aussi sur les deux.
- Les blocs de `lan1` ne changent pas.
- Après les deux redémarrages, attendez `Both servers normal` dans le journal
  (`journalctl -u isc-dhcp-server -f`) ; l'état de la relation est aussi noté dans
  `/var/lib/dhcp/dhcpd.leases` (`failover peer … state`).
- Sur `r1`, `SERVERS` contient les deux adresses ; relancez le relais.
""": """
**Hinweis 2.**

- Der Block `failover peer` ist auf den beiden Servern nicht gleich: `primary;` auf `srv1`,
  `secondary;` auf `srv2`, und `address` (dieser Server) und `peer address` (der andere) sind
  vertauscht.
- `mclt` und `split` stehen nur auf dem primären Server: Auf dem sekundären lehnt `dhcpd` `split` ab
  (`secondary may not define load balance settings`).
- Beide Server deklarieren denselben `pool`: derselbe Name der Beziehung, derselbe Bereich; die
  Reservierung von `m4` steht ebenfalls auf beiden.
- Die Blöcke von `lan1` ändern sich nicht.
- Warten Sie nach beiden Neustarts auf `Both servers normal` im Journal
  (`journalctl -u isc-dhcp-server -f`); der Zustand der Beziehung steht auch in
  `/var/lib/dhcp/dhcpd.leases` (`failover peer … state`).
- Auf `r1` enthält `SERVERS` beide Adressen; starten Sie das Relay neu.
""",
        """
**Indice 3.** Sur `srv1`, hors de tout bloc :

```
failover peer "{name}" {{
    primary;
    address {srv1};
    port 647;
    peer address {srv2};
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt {mclt};
    split 128;
}}
```

Sur `srv2`, le même bloc avec `secondary;`, `address {srv2}` et `peer address {srv1}`, sans `mclt`
ni `split`. Sur les deux serveurs, le bloc `subnet` de `lan2` (à ajouter sur `srv2`, avec le bloc
`host` de `m4`) a, à la place de sa ligne `range` :

```
pool {{
    failover peer "{name}";
    deny dynamic bootp clients;
    range {c_min} {c_max};
}}
```

Sur `r1` : `SERVERS="{srv1} {srv2}"`.
""": """
**Hinweis 3.** Auf `srv1`, außerhalb jedes Blocks:

```
failover peer "{name}" {{
    primary;
    address {srv1};
    port 647;
    peer address {srv2};
    peer port 647;
    max-response-delay 30;
    max-unacked-updates 10;
    load balance max seconds 3;
    mclt {mclt};
    split 128;
}}
```

Auf `srv2` derselbe Block mit `secondary;`, `address {srv2}` und `peer address {srv1}`, ohne
`mclt` und `split`. Auf beiden Servern hat der `subnet`-Block von `lan2` (auf `srv2` hinzuzufügen,
mit dem `host`-Block von `m4`) anstelle seiner Zeile `range`:

```
pool {{
    failover peer "{name}";
    deny dynamic bootp clients;
    range {c_min} {c_max};
}}
```

Auf `r1`: `SERVERS="{srv1} {srv2}"`.
""",
        """
**Indice 1.** La durée d'un bail est l'option `Lease-Time` du `DHCPACK` dans la capture sur `m3`
(ou `option dhcp-lease-time` dans `/var/lib/dhcp/dhclient.eth0.leases`) : comparez la première à
celle d'un renouvellement et aux paramètres du bloc `failover peer`. Pour la seconde question,
comptez les `Server-ID` différents des `DHCPOFFER` qui répondent au premier `DHCPDISCOVER` de
`m3`.
""": """
**Hinweis 1.** Die Leasedauer ist die Option `Lease-Time` des `DHCPACK` im Mitschnitt auf `m3`
(oder `option dhcp-lease-time` in `/var/lib/dhcp/dhclient.eth0.leases`): Vergleichen Sie die
erste mit der einer Erneuerung und mit den Parametern des Blocks `failover peer`. Zählen Sie für
die zweite Frage die verschiedenen `Server-ID` der `DHCPOFFER`, die auf das erste `DHCPDISCOVER`
von `m3` antworten.
""",
    },
}
