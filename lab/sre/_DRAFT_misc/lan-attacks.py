"""LAN attacks: ARP, man in the middle, rogue DHCP, ICMP redirect and their defences (grown from the
TP5 "Attaques et parades autour du protocole ARP", Réseau S3, IUT d'Orsay). French first, English in
``_TRANSLATIONS['en']``.

Theme: an attacker on the local network has **several** ways to become a man in the middle (ARP
poisoning, a rogue DHCP server, an ICMP redirect); each attack is shown, then its defence applied,
and the lesson is **defence in depth** (a static ARP entry does nothing against a rogue DHCP lease).

Machines: a switch `s1` joins `m1` (the ARP victim), `m2`, `mx` (the attacker), `pc` (a **DHCP
client**, its address reserved by the legitimate server) and `router` (the gateway, legitimate
**DHCP + DNS** server of the lan with dnsmasq; `eth1` to the outside network `ext`, where `ext1`
runs a cleartext echo web server).  A hidden addressless machine `spy` on `s1` is the grader's:
forged ARP replies and ICMP redirects to `m1`, DHCP DISCOVERs to count the servers (raw AF_PACKET
sockets: ``lib/arp_probe.py``, ``lib/dhcp_probe.py``).

Parts (155 points, no bonus; each part independent):

1. reconnaissance (6): ``nmap -sn`` from `mx`, form (`pc`'s address, ARP sweep);
2. the ARP protocol (20): the gateway's IP and MAC, the frame, why ARP is insecure (forms);
3. poisoning and man in the middle (28): ``ettercap``, the forged frames, what the attacker gains
   (forms; the relay is transparent: `ext1` still sees `m1`'s address);
4. filtering with nftables, family ``arp`` (28), written in ``/etc/nftables.conf`` of `m1` (the loaded
   table alone is read): structure of ``table arp filter`` (``policy drop``, accept of the gateway's
   MAC, alone or in a set) and behaviour (the forged reply of `spy` does not poison `m1`, which still
   reaches the gateway, counted only with the filter there: a permanent entry alone blocks the
   poisoning too), then the side effect: what `m2` sees (form) and `m2` let through the filter (its
   ping of `m1`);
5. permanent entry and ARP sysctls (20): ``PERMANENT`` entry of the gateway, forms;
6. monitoring (18): ``arpwatch`` running on `router` (it needs ``/var/lib/arpwatch/arp.dat``), form;
7. rogue DHCP (17): a rogue dnsmasq on `mx` seen by `spy`'s DHCP probe, form;
8. ICMP redirect (18): ``accept_redirects=0`` on `all` and `eth0` of `m1` read, and the behaviour:
   `m1` gets a permanent neighbour entry for a decoy gateway (``.77``, the MAC of `spy`), `spy` sends
   a redirect "for `ext1`, go through the decoy" on behalf of the gateway, and ``ip route get`` on
   `m1` must still show the gateway; the decoy entry and the redirect are removed right after.

States: ``initial`` (addresses, routes, dnsmasq on `router`, `pc`'s lease, the echo server, the
probes on `spy`), ``solve_part1`` ... ``solve_part8`` (one part each, with its form answers; parts
1-3 are forms only) and ``final`` (every part). Grading steps: 1 m1 pings the gateway (clean entry)
and the filter / arpwatch are read; 2 the clean cache, and `m2` pings `m1`; 3 `spy` forges
"gateway at spy's MAC"; 4 the cache and a ping after it; 5 the cache of `m1` flushed; 6 the DHCP probe, the sysctls, the
decoy entry; 7 the forged redirect; 8 the route to `ext1`, then the decoy and redirect removed.

No form at the start: the addresses are random, the last number of `pc`'s included (part 1 asks for
it), or those of the handout with the preset ``fixed``; the options of the dropdowns are in an order
drawn per project.

Checked live on 2026-12-30 (base13 1.55, kernel 6.12, Kathara and Podman).
Helpers: ``lib/arp.py`` (probe commands and parsers), ``lib/dhcp.py`` (DHCP probe),
``lib/server_echo_helpers.py`` (the echo server of `ext1`).
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import List

from SRE import params
from SRE.lib_sre import (Data0, Flavor0, Grade0, NetScheme0, info_subtitle, info_toc, hint, instructor,
                         make_tr, no_tr, shuffled_choices, sre_state)
from ips import random_ipv4networks, random_mac_address
from net_config import set_ip_forward
from bridging import normalize_mac, get_sysctl_int
from arp import (arp_filter_accepts_mac, arp_filter_input_drops, arp_spoof, get_neigh,
                 get_nft_arp_text, icmp_redirect, install_arp_probe, is_permanent, neigh_lladdr,
                 redirect_check_cmd, redirect_prepare_cmd, route_via)
from dhcp import install_dhcp_probe, dhcp_probe, dhcp_probe_query
from server_echo_helpers import install_echo_server

default_language = 'fr'
tr = make_tr(default_language)

title = tr("Attaques LAN : ARP, homme du milieu, DHCP pirate, redirect ICMP et parades",
           en="LAN attacks: ARP, MITM, rogue DHCP, ICMP redirect and defences")
lab_version = "2.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
export_kathara_project = True
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# No form: every project draws its addresses (the default Flavor).  True asks the form of Flavor again.
flavor_form_at_startup = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAC_PREFIX = "02:53:52"            # locally administered addresses ("SR" + random)
DOMAIN = "lab"
PING = "ping -c 2 -w 3"
ARP_TABLE = "filter"              # nft table of family arp
ARP_CHAIN = "input"
NFT_CONF = "/etc/nftables.conf"      # the file of m1 the filter is written in (never read by the grade)

#: the legit DHCP server (the router) hands out this range, and reserves `pc`'s fixed address
DHCP_RANGE = (100, 150)
PC_DHCP_PART = 50                 # the address reserved for `pc` (by its fixed MAC) in the handout
#: the rogue DHCP server (mx, the attacker) hands out a competing range announcing itself as gateway
ROGUE_DHCP_RANGE = (200, 210)
#: a name the legit DNS (the router) resolves to `ext1`'s web server — the DNS-spoofing target
WEB_NAME = f"shop.{DOMAIN}"
#: the sysctl that disables ICMP-redirect acceptance (the redirect parade, read on `m1`)
REDIRECT_SYSCTLS = ("net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.eth0.accept_redirects")
#: the host part of the decoy gateway of the forged ICMP redirect (an unused address of the lan: no
#: machine, outside both DHCP ranges); m1 is given a permanent neighbour entry for it, at the MAC of
#: `spy`, for the time of the check
REDIRECT_DECOY_PART = 77
#: the host parts `pc`'s address is drawn from (flavor "random"): no other machine, outside both DHCP
#: ranges, not the decoy
PC_DHCP_PARTS = [part for part in range(20, 100) if part != REDIRECT_DECOY_PART]

#: the networks of the handout (flavor "fixed"); the host parts below are used in both flavors, but
#: for `pc`, whose address the students look for in part 1: drawn from PC_DHCP_PARTS (flavor "random")
FIXED_NETWORKS = {'lan': IPv4Network("192.168.1.0/24"), 'ext': IPv4Network("10.10.10.0/24")}
HOST_PARTS = {'m1': 1, 'm2': 2, 'mx': 3, 'pc': PC_DHCP_PART, 'spy': 9,
              'router': 254, 'router_ext': 254, 'ext1': 1}
#: ips.<key> -> subnet name (pc is addressed by DHCP, but its reserved address is computed here too)
ADDRESSED = {'m1': 'lan', 'm2': 'lan', 'mx': 'lan', 'pc': 'lan', 'spy': 'lan', 'router': 'lan',
             'router_ext': 'ext', 'ext1': 'ext'}
#: (machine, network) -> macs.<key>: the fixed MAC addresses of the lan interfaces (what the
#: students read and type, what the forged replies name, and what the DHCP reservation keys on)
MAC_KEYS = {('m1', 's1'): 'm1', ('m2', 's1'): 'm2', ('mx', 's1'): 'mx', ('pc', 's1'): 'pc',
            ('router', 's1'): 'router', ('spy', 's1'): 'spy'}

_TOPOLOGY = {
    's1': {'m1': 0, 'm2': 0, 'mx': 0, 'pc': 0, 'router': 0, 'spy': 0},
    'ext': {'router': 1, 'ext1': 0},
}

# ---------------------------------------------------------------------------
# Flavor: the addressing, random unless the preset "fixed" is asked
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Flavor(Flavor0):
    ip_choice: str = "random"

    form_size = (760, 300)
    flavor_form = (
        no_tr("# ") + title + no_tr("\n\n")
        + tr("**Adresses IP des réseaux :**\n", en="**IP addresses of the networks:**\n")
        + tr("@@{ip_choice:>Aléatoires, propres à cette instance>>>random|"
             "Celles du sujet : 192.168.1.0/24 (et 10.10.10.0/24 pour l'extérieur)>>>fixed}@@\n\n",
             en="@@{ip_choice:>Random, specific to this instance>>>random|"
                "Those of the handout: 192.168.1.0/24 (and 10.10.10.0/24 for the outside)>>>fixed}@@\n\n")
        + tr("Les numéros de machine sont les mêmes dans les deux cas (`m1` = `.1`, `mx` = `.3`, "
             "`router` = `.254`...), sauf celui de `pc`.\n\n",
             en="The machine numbers are the same in both cases (`m1` = `.1`, `mx` = `.3`, "
                "`router` = `.254`...), except that of `pc`.\n\n")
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
    #: the order of the options of the dropdowns (shuffled_choices(); 0: a project of before, as written)
    choice_seed: int = 0

    @classmethod
    def generate(cls, flavor: Flavor = None):
        if flavor is None:
            flavor = Flavor()
        data = cls()
        if getattr(flavor, 'ip_choice', 'random') == "fixed":
            nets, parts = dict(FIXED_NETWORKS), HOST_PARTS
        else:
            lan, ext = random_ipv4networks(masks=[24, 24], from_private_network=True,
                                           exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
            nets, parts = {'lan': lan, 'ext': ext}, dict(HOST_PARTS, pc=random.choice(PC_DHCP_PARTS))
        for name, net in nets.items():
            setattr(data.nets, name, net)
        for key, net in ADDRESSED.items():
            setattr(data.ips, key, IPv4Interface(f"{nets[net].network_address + parts[key]}/{nets[net].prefixlen}"))
        # Fixed MAC addresses of the s1 interfaces: the cache, the forged replies and the answers
        # typed by the students become predictable.
        keys = sorted(set(MAC_KEYS.values()))
        macs = random_mac_address(prefix=MAC_PREFIX, n=len(keys))
        for key, mac in zip(keys, random.sample(macs, len(macs))):
            setattr(data.macs, key, mac)
        data.choice_seed = random.randint(1, 2**31)
        return data


def mac_text(mac) -> str:
    """``02:53:52:xx:xx:xx`` of a ``macs`` entry (what the students read in ``ip link``)."""
    return normalize_mac(mac)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        'm1': {'color': 'lightyellow'},
        'm2': {},
        'mx': {'color': 'mistyrose'},            # the attacker
        'pc': {'color': 'lightcyan'},            # a DHCP-client victim (rogue-DHCP theme)
        'router': {'color': 'lightgreen'},      # gateway + legit DHCP/DNS server
        'ext1': {'color': 'lightgrey'},          # the "external" web server (echo server)
        'spy': {'hidden': True},                 # the grader's forged-ARP / DHCP-probe source
    }
    _network_specs = {
        # a learning switch: mx does not see the unicast traffic between m1 and the router
        # (that is exactly why poisoning is useful to the attacker)
        's1': {'mode': 'switch', 'color': 'lightcyan'},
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
            + info_subtitle(tr("Reconnaissance du réseau local"), tag="recon")
            + tr("""

Avant d'attaquer, l'intrus **cartographie** le réseau local : quelles machines sont présentes et
à quelles adresses. Sur un segment Ethernet, le plus simple est un **balayage ARP** : on émet une
requête ARP pour chaque adresse du préfixe et toute machine présente répond. `nmap` le fait avec
l'option `-sn` (*ping scan* : pas de scan de ports) :

```
nmap -sn RÉSEAU/PRÉFIXE          # p.ex. nmap -sn 192.0.2.0/24
```

Chaque machine vivante est listée avec son adresse IP **et son adresse MAC** (lue dans la réponse
ARP). ARP « fuite » donc la liste des machines du réseau : impossible de s'y cacher. On lit aussi
le voisinage déjà appris avec `ip neigh`.
""")
            + info_subtitle(tr("Le protocole ARP"), tag="arp-recap")
            + tr("""

Sur un réseau local (un domaine de diffusion Ethernet), une machine qui veut envoyer un paquet
IP à une adresse du même réseau doit connaître l'**adresse MAC** (48 bits, `02:53:52:0a:0b:0c`)
correspondant à cette adresse IP. C'est le rôle d'**ARP** (*Address Resolution Protocol*,
[RFC 826](https://www.rfc-editor.org/rfc/rfc826)) :

- la machine émet une **requête ARP** en **diffusion** (adresse MAC de destination
  `ff:ff:ff:ff:ff:ff`) : « qui a l'adresse IP `X` ? dites-le à `Y` » (*who-has X tell Y*).
  Toutes les machines du réseau la reçoivent ;
- la machine qui possède `X` répond par une **réponse ARP** en **unicast** (directement à `Y`) :
  « `X` est à telle adresse MAC » ;
- `Y` range alors le couple `(IP, MAC)` dans son **cache ARP** (ou *table de voisinage*,
  `ip neigh`) pour ne pas refaire la résolution à chaque paquet. Au bout de quelques dizaines de
  secondes, une entrée passe à l'état `STALE` : elle reste dans le cache et sert encore, mais le
  noyau vérifie l'adresse MAC quand il l'utilise de nouveau.

Pour joindre une machine d'un **autre** réseau, on ne résout pas son adresse : on envoie le
paquet à la **passerelle** (le `router`), donc on résout l'adresse MAC de la passerelle.

Commandes utiles : `ip neigh` (afficher le cache), `ip neigh flush all` (le vider),
`ip -br link` / `ip link` (les adresses MAC des interfaces locales).
""")
            + info_subtitle(tr("Format d'une trame ARP"), tag="arp-frame")
            + tr("""

Une trame Ethernet porte une adresse MAC de **destination**, une adresse MAC **source**, un
**type** (`0x0800` pour IPv4, `0x0806` pour ARP) et des données. Quand le type vaut `0x0806`, les
données sont un message ARP qui contient notamment :

- une **opération** : `1` = requête (*request*), `2` = réponse (*reply*) ;
- l'adresse MAC et l'adresse IP de l'**émetteur** (*sender*) ;
- l'adresse MAC et l'adresse IP de la **cible** (*target*).

Point essentiel : **c'est le couple (IP émetteur, MAC émetteur) du message ARP qui alimente le
cache** du destinataire, indépendamment des adresses de l'en-tête Ethernet.

On lit les trames avec `tshark -i eth0 -V` (option `-V` : détail) ou `tcpdump -e -n arp`.
""")
            + info_subtitle(tr("Pourquoi ARP est vulnérable"), tag="why-insecure")
            + tr("""

ARP est un protocole **sans état** et **sans authentification** : une machine qui reçoit une
réponse ARP la **croit sur parole** et met son cache à jour, même si elle n'avait rien demandé
(réponse **non sollicitée**). Rien ne prouve que l'émetteur possède réellement
l'adresse IP qu'il annonce.

Un attaquant du réseau local peut donc envoyer de fausses réponses associant l'adresse IP d'une
autre machine (par exemple la **passerelle**) à **sa propre** adresse MAC. Le cache de la victime
est alors « empoisonné » : voir la section @@ref:poisoning@@.
""")
            + info_subtitle(tr("L'empoisonnement du cache ARP"), tag="poisoning")
            + tr("""

L'**empoisonnement du cache ARP** (*ARP cache poisoning* ou *ARP spoofing*) consiste, pour
l'attaquant, à envoyer à la victime des réponses ARP forgées : « l'adresse IP de la passerelle
est à **mon** adresse MAC ». La victime range ce faux couple dans son cache et envoie désormais
vers l'attaquant tout le trafic destiné à la passerelle.

L'attaquant empoisonne généralement **les deux** extrémités (la victime *et* la passerelle) et
**relaie** le trafic entre elles : il se place ainsi en **homme du milieu** (*man-in-the-middle*)
et peut observer ou modifier ce trafic, alors même qu'un switch empêche normalement d'écouter les
échanges unicast des autres. `ettercap` réexpédie lui-même les paquets : il coupe même le routage
du noyau (`ip_forward`) le temps de l'attaque, et le rétablit en s'arrêtant.

L'outil `ettercap` automatise l'attaque :

```
ettercap -T -q -i eth0 -M arp:remote /IP_PASSERELLE// /IP_VICTIME//
```

Un switch n'y change rien : les fausses réponses sont des trames unicast adressées directement à
la victime. Pour s'en protéger, on ne peut pas faire confiance au réseau : il faut agir sur la
victime (sections @@ref:protection-filter@@ et @@ref:protection-static@@) ou surveiller
(section @@ref:monitoring@@).
""")
            + info_subtitle(tr("Ce que permet l'homme du milieu"), tag="mitm-payoff")
            + tr("""

Une fois en homme du milieu, l'attaquant **relaie** le trafic de la victime : il le voit passer et
peut le lire ou le modifier. Deux conséquences typiques :

- **Écoute du trafic en clair.** Tout ce qui n'est pas chiffré (HTTP, DNS, un mot de passe envoyé
  en clair...) est lisible par l'attaquant avec `tcpdump`/`tshark` sur sa machine. Dans la
  maquette, `ext1` répond à une requête HTTP par un écho qui indique notamment l'adresse du
  **client vue par le serveur** : pendant l'attaque, elle reste celle de `m1`. L'homme du milieu
  est **transparent** : il relaie les paquets sans toucher aux adresses IP, et ni la victime ni le
  serveur ne voient de différence. C'est sur `mx` qu'on voit l'attaque : `tcpdump` y affiche la
  requête HTTP en clair, chaque paquet deux fois (reçu de `m1`, puis réexpédié vers la passerelle).
- **Usurpation DNS (*DNS spoofing*).** L'attaquant, qui voit les requêtes DNS de la victime, peut
  forger de fausses réponses : « `{web}` est à **mon** adresse ». La victime se connecte alors au
  serveur de l'attaquant en croyant aller sur le vrai site. `ettercap` automatise cela
  (greffon `dns_spoof`).

La parade n'est pas sur le réseau local mais dans les **protocoles** : avec **HTTPS** ou **SSH**,
l'attaquant relaie des octets chiffrés qu'il ne peut ni lire ni falsifier (le certificat du serveur
l'authentifie), et **DNSSEC** signe les réponses DNS. C'est pourquoi on chiffre de bout en bout.
""").format(web=WEB_NAME)
            + info_subtitle(tr("Se protéger par filtrage (nftables, famille arp)"), tag="protection-filter")
            + tr("""

`nftables` possède une famille **`arp`** dédiée aux paquets ARP, avec un crochet (*hook*)
`input` pour les paquets ARP reçus par la machine. On peut y **n'accepter les réponses ARP que
de la passerelle** et jeter tout le reste — l'équivalent moderne de l'ancien `arptables`.

Le filtre s'écrit dans le fichier `/etc/nftables.conf` :

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {
    chain input {
        type filter hook input priority 0; policy drop;
        arp saddr ether MAC_DE_LA_PASSERELLE accept
    }
}
```

La table `arp filter` contient une chaîne `input` dont la politique par défaut est **`drop`** ; la
règle de cette chaîne accepte l'ARP dont l'adresse MAC émettrice est celle de la passerelle. En tête
du fichier, `flush ruleset` vide le jeu de règles en place : recharger le fichier remplace le filtre,
au lieu d'y ajouter ses règles une seconde fois.

```
nft -c -f /etc/nftables.conf      # vérifie le fichier sans rien changer
nft -f /etc/nftables.conf         # le charge
nft list table arp filter         # affiche la table chargée
```

**Effet de bord à connaître** : avec une politique aussi stricte, `m1` ne traite plus les
requêtes ARP des *autres* machines du réseau (seule la passerelle est acceptée). `m1` ne répond
donc plus à un `ping` venant de `m2` : c'est le prix d'un filtrage « passerelle seulement ». On
l'élargit en acceptant explicitement les MAC des machines légitimes.
""")
            + info_subtitle(tr("Entrées ARP statiques"), tag="protection-static")
            + tr("""

Une autre parade, complémentaire, consiste à figer le couple `(IP, MAC)` de la passerelle dans
une entrée **permanente** du cache :

```
ip neigh replace IP_PASSERELLE lladdr MAC_DE_LA_PASSERELLE nud permanent dev eth0
```

Une entrée `PERMANENT` n'est **jamais** modifiée par une réponse ARP, forgée ou non : la victime
ignore purement et simplement l'empoisonnement pour cette adresse. L'inconvénient est la
maintenance (il faut mettre à jour l'entrée si la passerelle change de carte). On vérifie l'état
d'une entrée avec `ip neigh` (colonne `PERMANENT`, `REACHABLE`, `STALE`...).
""")
            + info_subtitle(tr("Durcir le noyau : les paramètres ARP"), tag="arp-sysctls")
            + tr("""

Le noyau Linux expose des paramètres (`sysctl`, sous `/proc/sys/net/ipv4/conf/`) qui influent sur
le comportement d'ARP :

- **`arp_accept`** (0 par défaut) : à 0, une réponse ARP non sollicitée ne **crée** pas d'entrée
  pour une IP inconnue. Attention : elle **met quand même à jour** une entrée **déjà présente** —
  c'est pourquoi l'empoisonnement fonctionne dès que la victime a résolu la passerelle une fois, et
  pourquoi aucun `sysctl` ne remplace à lui seul l'entrée statique ou le filtrage.
- **`arp_ignore`** / **`arp_announce`** : contrôlent à quelles requêtes la machine répond et quelle
  adresse source elle annonce (utile sur une machine multi-interfaces).
- **`drop_gratuitous_arp`** (noyaux récents) : à 1, ignore les *gratuitous ARP*, c'est-à-dire les
  trames dont l'adresse IP émettrice est aussi l'adresse IP cible. Une réponse forgée adressée à la
  victime n'en est pas une : ce réglage ne l'arrête pas.

À retenir : ces réglages **durcissent** la machine mais ne suffisent pas ; la protection sûre d'une
adresse reste l'entrée **statique** (section @@ref:protection-static@@) ou le **filtrage**
(section @@ref:protection-filter@@). On lit un paramètre avec
`cat /proc/sys/net/ipv4/conf/eth0/arp_accept` et on le règle avec `sysctl -w`.

**Et côté commutateur ?** Le filtre et l'entrée statique protègent une seule machine, et se règlent sur
chacune. Un commutateur administrable peut protéger tout le réseau : avec l'**inspection ARP dynamique**
(*dynamic ARP inspection*, DAI), il n'accepte sur chaque port que les réponses ARP dont le couple
`(IP, MAC)` est celui de la machine branchée là, configuré ou appris des échanges DHCP
(section @@ref:rogue-dhcp@@). C'est le sujet du TP « Attaques et parades sur les switchs ».
""")
            + info_subtitle(tr("Surveiller et détecter : arpwatch"), tag="monitoring")
            + tr("""

`arpwatch` est un démon qui observe les couples `(IP, MAC)` d'un réseau et signale les
**changements** : nouvelle machine (`new station`), adresse MAC changée pour une IP connue
(`changed ethernet address`), ou va-et-vient rapide entre deux MAC pour une même IP
(`flip flop`) — la signature typique d'une attaque en cours.

```
touch /var/lib/arpwatch/arp.dat      # son fichier de données, à créer une fois
arpwatch -d -i eth0
```

`arpwatch` enregistre les couples vus dans `/var/lib/arpwatch/arp.dat` : si ce fichier n'existe
pas, il s'arrête aussitôt, **sans aucun message** (code de retour 1). L'option `-d` (*debug*) le
garde au premier plan et affiche les alertes directement au terminal au lieu de les envoyer par
courrier ; pendant une attaque, chaque paquet forgé qu'il voit y ajoute une ligne
`ethernet mismatch`. Sur un cache, l'attaque se repère aussi à l'œil : l'IP de la passerelle pointe soudain
vers une adresse MAC inhabituelle (celle de l'attaquant), parfois celle d'une autre machine du
réseau.
""")
            + info_subtitle(tr("Un autre vecteur : le serveur DHCP pirate"), tag="rogue-dhcp")
            + tr("""

L'empoisonnement ARP n'est pas le seul moyen de se placer en homme du milieu. Un poste qui obtient
sa configuration par **DHCP** (`pc` dans la maquette) demande en diffusion « qui me configure ? » ;
**n'importe quelle** machine du réseau peut répondre. Un attaquant lance alors un **serveur DHCP
pirate** qui s'annonce comme **passerelle** (option 3) et comme **DNS** (option 6). Si sa réponse
arrive la première, la victime route tout son trafic vers l'attaquant — **sans aucune trame ARP
forgée**. Une entrée ARP statique ou un filtre `arp` ne protègent donc en **rien** contre ce
vecteur : c'est l'argument de la **défense en profondeur**.

```
# sur l'attaquant (mx), un dnsmasq pirate qui s'annonce passerelle :
dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping --dhcp-authoritative \\
        --dhcp-range=<plage> --dhcp-option=3,<IP_DE_MX> --dhcp-option=6,<IP_DE_MX>
```

**Détection.** Sur un réseau sain, il ne doit y avoir **qu'un** serveur DHCP. On détecte un
intrus en envoyant une requête DHCP et en comptant les serveurs qui répondent (chaque réponse
porte l'adresse du serveur, *server identifier*). C'est ce que fait la sonde cachée de
l'évaluation ; à la main, `nmap --script broadcast-dhcp-discover -e eth0` diffuse une requête
DHCP et liste chaque réponse avec son *Server Identifier* et la passerelle annoncée (*Router*).
**Parade** côté réseau : le ***DHCP snooping*** du commutateur (il n'accepte les
réponses DHCP que sur le port du serveur légitime) ; c'est une fonction du commutateur, pas de l'hôte.
""")
            + info_subtitle(tr("Un autre vecteur : la redirection ICMP"), tag="icmp-redirect")
            + tr("""

Troisième vecteur : la **redirection ICMP** (*ICMP redirect*, type 5). Une passerelle peut
légitimement dire à un hôte « pour cette destination, passe plutôt par telle autre passerelle du
même réseau ». Un attaquant peut **forger** un tel message (en se faisant passer pour la vraie
passerelle) pour détourner une route de la victime vers lui.

**Parade**, côté hôte, par `sysctl` :

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
```

`accept_redirects=0` fait **ignorer** les redirections ICMP reçues. Il faut le mettre sur `all`
**et** sur l'interface : sur une machine qui ne route pas, une redirection est acceptée dès que
l'un des deux vaut 1. `secure_redirects` (n'accepter que les redirections vers une passerelle par
défaut déjà connue) ne joue que si `shared_media` vaut 0 ; or `shared_media` vaut 1 par défaut :
avec les réglages par défaut, Linux accepte une redirection vers n'importe quelle adresse du
réseau, pourvu qu'il connaisse déjà l'adresse MAC de cette nouvelle passerelle (sinon il la
résout et ignore le message). On peut aussi jeter ces messages avec `nftables`
(`icmp type redirect drop` dans une chaîne `input`). Écrivez alors la règle dans `/etc/nftables.conf` :
tapée à la main, elle disparaît au prochain chargement de ce fichier, qui commence par `flush ruleset`.

Une redirection acceptée se voit avec `ip route get DESTINATION` (`via NOUVELLE_PASSERELLE`, suivi
de `cache <redirected>`) ; elle expire au bout de 5 minutes, et `ip route flush cache` l'efface.
""")
            + info_subtitle(tr("Mémo des commandes"), tag="commands")
            + tr("""

| but | commande |
|-----|----------|
| reconnaissance du réseau | `nmap -sn RÉSEAU/PRÉFIXE` |
| cache ARP (table de voisinage) | `ip neigh`, `ip neigh flush all` |
| entrée statique permanente | `ip neigh replace IP lladdr MAC nud permanent dev eth0` |
| adresses MAC locales | `ip -br link`, `ip link` |
| capturer l'ARP / le trafic | `tshark -i eth0 -V`, `tcpdump -e -n arp`, `tcpdump -n -i eth0` |
| attaque (homme du milieu) | `ettercap -T -q -i eth0 -M arp:remote /PASSERELLE// /VICTIME//` |
| filtrage ARP (nftables) | `nft -c -f /etc/nftables.conf` (vérifier), `nft -f /etc/nftables.conf` (charger), `nft list table arp filter` (afficher) |
| le même filtre, commande par commande | `nft add table arp filter`, `nft 'add chain arp filter input { type filter hook input priority 0; policy drop; }'`, `nft add rule arp filter input arp saddr ether MAC accept` |
| paramètres ARP (sysctl) | `cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, `sysctl -w net.ipv4.conf.eth0.arp_accept=0` |
| surveillance | `touch /var/lib/arpwatch/arp.dat`, `arpwatch -d -i eth0` |
| client DHCP | `dhclient -v eth0`, `cat /var/lib/dhcp/dhclient.leases` |
| serveurs DHCP qui répondent | `nmap --script broadcast-dhcp-discover -e eth0` |
| serveur DHCP pirate | `dnsmasq --conf-file=/dev/null -i eth0 --bind-interfaces --no-ping --dhcp-authoritative --dhcp-range=A,B --dhcp-option=3,IP --dhcp-option=6,IP` |
| durcir les redirections ICMP | `sysctl -w net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.eth0.accept_redirects=0` |
| voir une redirection acceptée | `ip route get DESTINATION`, `ip route flush cache` |
""")
        )

    # -- the commands of the reference solution (used by `final` and the instructor texts) ----

    def nft_arp_conf(self, with_m2: bool = False) -> str:
        """Protection by filtering, the ``/etc/nftables.conf`` of m1: accept ARP only from the
        gateway's MAC (question 8), and from m2's *with_m2* (question 9), drop the rest."""
        accepted = [self.data.macs.router] + ([self.data.macs.m2] if with_m2 else [])
        return ("#!/usr/sbin/nft -f\n"
                "flush ruleset\n"
                "\n"
                f"table arp {ARP_TABLE} {{\n"
                f"    chain {ARP_CHAIN} {{\n"
                "        type filter hook input priority 0; policy drop;\n"
                + "".join(f"        arp saddr ether {mac_text(mac)} accept\n" for mac in accepted) +
                "    }\n"
                "}\n")

    def cmds_static_arp(self) -> List[str]:
        """Protection by a permanent neighbour entry for the gateway."""
        d = self.data
        return [f"ip neigh replace {d.ips.router.ip} lladdr {mac_text(d.macs.router)} nud permanent dev eth0"]

    def cmds_arpwatch(self) -> List[str]:
        """Start arpwatch on the router (re-applicable: the running one is stopped first).

        arpwatch drops to the ``arpwatch`` user and then **exits 1 silently when its data file
        ``/var/lib/arpwatch/arp.dat`` does not exist** (seen live on 2026-11-13), so the file is
        created and handed to that user before the daemon is launched."""
        return ["pkill -x arpwatch 2>/dev/null; true",
                "mkdir -p /var/lib/arpwatch",
                "touch /var/lib/arpwatch/arp.dat && chown arpwatch:arpwatch /var/lib/arpwatch/arp.dat",
                "setsid sh -c 'arpwatch -d -i eth0 >/var/log/arpwatch.log 2>&1' </dev/null >/dev/null 2>&1 &"]

    def _dhcp_addr(self, part: int):
        """An address of the lan by its host part (e.g. the DHCP range bounds)."""
        return self.data.nets.lan.network_address + part

    def cmds_legit_dhcp(self) -> List[str]:
        """The legitimate DHCP+DNS server on the router (re-applicable): hands out a range,
        reserves `pc`'s address by its MAC, announces itself as gateway and DNS, and resolves the
        web name to `ext1`.  ``--no-ping`` so offers are not delayed by dnsmasq's address check."""
        d = self.data
        gw = d.ips.router.ip
        lo, hi = self._dhcp_addr(DHCP_RANGE[0]), self._dhcp_addr(DHCP_RANGE[1])
        return ["pkill dnsmasq 2>/dev/null; true",
                f"dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping "
                f"--dhcp-authoritative --dhcp-range={lo},{hi},2m "
                f"--dhcp-option=3,{gw} --dhcp-option=6,{gw} "
                f"--dhcp-host={mac_text(d.macs.pc)},{d.ips.pc.ip} "
                f"--address=/{WEB_NAME}/{d.ips.ext1.ip} --log-facility=/var/log/dnsmasq.log"]

    def cmds_rogue_dhcp(self) -> List[str]:
        """The attacker's rogue DHCP server on mx (announces mx as gateway and DNS)."""
        d = self.data
        mx = d.ips.mx.ip
        lo, hi = self._dhcp_addr(ROGUE_DHCP_RANGE[0]), self._dhcp_addr(ROGUE_DHCP_RANGE[1])
        return ["pkill dnsmasq 2>/dev/null; true",
                f"dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping "
                f"--dhcp-authoritative --dhcp-range={lo},{hi},2m "
                f"--dhcp-option=3,{mx} --dhcp-option=6,{mx} --log-facility=/var/log/rogue-dhcp.log"]

    def cmds_harden_redirect(self) -> List[str]:
        """Disable ICMP-redirect acceptance on m1 (the redirect parade)."""
        return ["sysctl -w net.ipv4.conf.all.accept_redirects=0 "
                "net.ipv4.conf.eth0.accept_redirects=0 >/dev/null"]

    # -- states -----------------------------------------------------------------------------

    def hosts_content(self, machine: str) -> str:
        d = self.data
        # pc is left out: its address comes from DHCP, and finding it is the question of part 1
        entries = [('m1', d.ips.m1), ('m2', d.ips.m2), ('mx', d.ips.mx),
                   ('router', d.ips.router), ('router_ext', d.ips.router_ext), ('ext1', d.ips.ext1)]
        lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}", ""]
        lines += [f"{ip.ip}\t\t{name}.{DOMAIN}\t{name}" for name, ip in entries]
        return "\n".join(lines) + "\n"

    def _configure_network(self):
        d = self.data
        for m in self.get_machine_names():
            # set_ip_forward() also remounts /proc/sys read-write, which the students (and
            # ettercap on mx) need for their own `sysctl -w`.
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == 'router'))
        # static hosts (m1/m2/mx): fixed address + default route
        for m in ('m1', 'm2', 'mx'):
            self.cmd(m, f"ip address add {getattr(d.ips, m)} dev eth0")
            self.cmd(m, f"ip route add default via {d.ips.router.ip}")
        # spy stays addressless so a reconnaissance scan (nmap -sn) never reveals it; its forged
        # ARP replies and DHCP probes use raw AF_PACKET sockets, which need no IP (only an up link)
        self.cmd('spy', "ip link set eth0 up")
        # the gateway, and the legitimate DHCP+DNS server of the lan (step 1: up before pc asks)
        self.cmd('router', f"ip address add {d.ips.router} dev eth0")
        self.cmd('router', f"ip link set eth1 up; ip address add {d.ips.router_ext} dev eth1")
        for c in self.cmds_legit_dhcp():
            self.cmd('router', c)
        self.cmd('ext1', f"ip address add {d.ips.ext1} dev eth0")
        self.cmd('ext1', f"ip route add default via {d.ips.router_ext.ip}")
        # pc is a DHCP client: it gets its address, gateway and DNS from the router (step 2, after
        # the server of step 1 is up); it reliably receives the reserved address keyed on its MAC
        self.cmd('pc', "dhclient -1 -v eth0", step=2)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._configure_network()
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", self.hosts_content(m))
            # the lan's DNS is the router (dnsmasq); pc gets the same resolver from DHCP
            self.file(m, "/etc/resolv.conf", f"nameserver {d.ips.router.ip}\n")
        # ext1 hosts a cleartext web service (the echo server): the MITM target to sniff
        install_echo_server(net_scheme=self, machine='ext1', name='ext1', ports=(80, 8080))
        # the grader's hidden probes: forged ARP replies and ICMP redirects, and DHCP DISCOVERs to
        # count servers
        install_arp_probe(net_scheme=self, machine='spy')
        install_dhcp_probe(net_scheme=self, machine='spy')

    # -- the solution of each part, applicable more than once (what an earlier application or the
    # students left is removed first); parts 1 to 3 are answered in their forms only

    def _solve_part4(self):
        self.file('m1', NFT_CONF, self.nft_arp_conf(with_m2=True))
        self.cmd('m1', f"nft -f {NFT_CONF}")

    def _solve_part5(self):
        for c in self.cmds_static_arp():
            self.cmd('m1', c)

    def _solve_part6(self):
        for c in self.cmds_arpwatch():
            self.cmd('router', c)

    def _solve_part7(self):
        # the graded task of the rogue-DHCP part is to run a rogue server and have it detected
        for c in self.cmds_rogue_dhcp():
            self.cmd('mx', c)

    def _solve_part8(self):
        for c in self.cmds_harden_redirect():
            self.cmd('m1', c)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (le formulaire de la reconnaissance)",
                                                  en="Part 1: solution (the form of the reconnaissance)"))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (les formulaires sur ARP)",
                                                  en="Part 2: solution (the forms on ARP)"))
    def solve_part2(self):
        pass

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (les formulaires sur l'empoisonnement)",
                                                  en="Part 3: solution (the forms on the poisoning)"))
    def solve_part3(self):
        pass

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (le filtre nftables arp sur m1)",
                                                  en="Part 4: solution (the nftables arp filter on m1)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (l'entrée permanente de la passerelle sur m1)",
                                                  en="Part 5: solution (the permanent entry of the gateway on m1)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Partie 6 : solution (arpwatch sur router)",
                                                  en="Part 6: solution (arpwatch on router)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Partie 7 : solution (le serveur DHCP pirate sur mx)",
                                                  en="Part 7: solution (the rogue DHCP server on mx)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Partie 8 : solution (accept_redirects=0 sur m1)",
                                                  en="Part 8: solution (accept_redirects=0 on m1)"))
    def solve_part8(self):
        self._solve_part8()

    @sre_state(user_allowed=False, description=tr("Solution complète : toutes les parties",
                                                  en="Complete solution: every part"))
    def final(self):
        """Every part: on m1 the nft arp filter, the permanent gateway entry and the ICMP-redirect
        hardening; arpwatch on the router; a rogue dnsmasq on mx."""
        self._solve_part4()
        self._solve_part5()
        self._solve_part8()
        self._solve_part6()
        self._solve_part7()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower()


def _same_mac(answer, expected) -> bool:
    return normalize_mac(answer) != '' and normalize_mac(answer) == normalize_mac(expected)


def _same_ip(answer, expected) -> bool:
    return _norm(answer).split('/')[0] == str(expected)


def _tells_a_changed_mac(answer) -> bool:
    """The title of the arpwatch report on a changed MAC address (the first time, or back and forth),
    with or without the ``Subject:`` before it and the name of the machine after it."""
    title = ' '.join(_norm(answer).removeprefix('subject:').split())
    return title.startswith(("changed ethernet address", "flip flop"))


def _lines(commands: List[str]) -> str:
    return "\n".join(commands) + "\n"


def _code_block(commands: List[str]) -> str:
    """A markdown code block of *commands*, as a plain string (no tr()/format: the commands may
    hold literal braces, e.g. the nft chain declaration)."""
    return "\n```\n" + _lines(commands) + "```\n"


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        gw_ip, gw_mac = d.ips.router.ip, mac_text(d.macs.router)
        mx_mac, spy_mac = mac_text(d.macs.mx), mac_text(d.macs.spy)
        decoy_ip = d.nets.lan.network_address + REDIRECT_DECOY_PART

        # ---------------- diagnostics kept in the archive ---------------------------------
        for c in ("ip neigh", "nft list ruleset"):
            self.test('m1', c, step=1, allow_error=True)
        self.test('router', "pgrep -a arpwatch", step=1, allow_error=True)

        # ---------------- behavioural capture, step by step --------------------------------
        # step 1: m1 resolves the gateway (and seeds a clean cache entry)
        self.test('m1', f"{PING} {gw_ip}", step=1, allow_error=True)
        nft_arp = get_nft_arp_text(self, 'm1', step=1)
        arpwatch_out, _ = self.test('router', "pgrep -x arpwatch", step=1, allow_error=True)
        arpwatch_running = bool((arpwatch_out or '').strip())
        # step 2: the clean cache (before the forged reply of step 3)
        neigh_clean = get_neigh(self, 'm1', step=2)
        # ... and m2, which resolves m1 again: does the filter of m1 let its request in?
        m2_out, _ = self.test('m2', f"ip neigh flush to {d.ips.m1.ip} dev eth0; {PING} {d.ips.m1.ip}", step=2,
                              allow_error=True)
        # step 3: the hidden sonde sends a forged reply (gateway IP at the sonde's MAC)
        arp_spoof(self, 'spy', iface='eth0', claim_ip=gw_ip, as_mac=spy_mac,
                  target_ip=d.ips.m1.ip, target_mac=mac_text(d.macs.m1), count=4, step=3)
        # step 4: the cache after the attack, and the gateway still reachable?
        neigh_after = get_neigh(self, 'm1', step=4)
        after_out, _ = self.test('m1', f"{PING} {gw_ip}", step=4, allow_error=True)
        # step 5: leave m1 clean whatever happened
        self.test('m1', f"ip neigh flush all; {PING} {gw_ip}", step=5, allow_error=True)

        poison_blocked = neigh_lladdr(neigh_after, gw_ip) == gw_mac
        reaches_after = 'bytes from' in (after_out or '')
        m2_reaches_m1 = 'bytes from' in (m2_out or '')
        filter_drops = arp_filter_input_drops(nft_arp)
        filter_accepts_gw = arp_filter_accepts_mac(nft_arp, gw_mac)
        static_ok = is_permanent(neigh_clean, gw_ip, gw_mac) or is_permanent(neigh_after, gw_ip, gw_mac)
        # a permanent entry (part 5) also keeps the forged reply out of the cache: the behaviour of the
        # filter counts only when the filter is there, so that part 4 never scores on part 5's work
        filter_in_place = filter_drops and filter_accepts_gw

        # ---------------- other MITM vectors (independent of the ARP steps) -----------------
        # step 6: the hidden probe sends a DHCP DISCOVER and we count the servers that answer.
        # A rogue server betrays itself by advertising a gateway (option 3) other than the router.
        dhcp_spec = {'interfaces': {'eth0': [dhcp_probe_query('d', "02:53:52:00:00:fe")]}, 'wait': 6}
        dhcp_offers = [o for lst in dhcp_probe(self, 'spy', dhcp_spec, step=6, timeout=20)
                       .get('eth0', {}).values() for o in lst]
        dhcp_server_ids = sorted({str(o.server_id) for o in dhcp_offers if o.server_id})
        rogue_detected = any(o.routers and o.routers[0] != gw_ip for o in dhcp_offers)
        # step 6: m1 ignores ICMP redirects (accept_redirects disabled on all and on eth0). Both
        # reads are done first (never behind a short-circuit) so each test is always registered.
        redir_all = get_sysctl_int(self, 'm1', 'net.ipv4.conf.all.accept_redirects', step=6)
        redir_eth0 = get_sysctl_int(self, 'm1', 'net.ipv4.conf.eth0.accept_redirects', step=6)
        redirect_hardened = (redir_all == 0 and redir_eth0 == 0)
        # steps 6-8: a forged ICMP redirect "for ext1, go through the decoy" sent by spy on behalf of
        # the gateway. Linux applies a redirect only to a gateway whose MAC it knows, and part 4's
        # filter keeps m1 from resolving any machine but the gateway: m1 is given a permanent entry
        # for the decoy (step 6); its route to ext1 then tells whether the redirect was applied, and
        # the decoy entry and the redirect are removed in the same command (step 8).
        self.test('m1', redirect_prepare_cmd(decoy_ip, spy_mac), step=6, allow_error=True)
        redirect_probe = icmp_redirect(self, 'spy', iface='eth0', target_ip=d.ips.m1.ip,
                                       target_mac=mac_text(d.macs.m1), gateway_ip=gw_ip,
                                       new_gateway=decoy_ip, destination=d.ips.ext1.ip, step=7)
        route_out, _ = self.test('m1', redirect_check_cmd(d.ips.ext1.ip, decoy_ip), step=8, allow_error=True)
        # the probe must have sent its redirect, and the route must still go through the gateway (an
        # output without route, or a probe that failed, gives nothing)
        redirect_ignored = (bool(redirect_probe['result'].get('sent')) and not redirect_probe['errors']
                            and route_via(route_out) == str(gw_ip))

        addressing = tr("""
| réseau | préfixe | machines |
|--------|---------|----------|
| `lan` (le switch `s1`) | `{lan}` | `m1` (`{m1}`, la victime), `m2` (`{m2}`), `mx` (`{mx}`, l'attaquant), `pc` (**client DHCP** : son adresse vient du serveur DHCP), `router` eth0 (`{router}`, passerelle + serveur DHCP/DNS) |
| `ext` (« l'extérieur ») | `{ext}` | `ext1` (`{ext1}`, serveur web en clair), `router` eth1 (`{router_ext}`) |
""").format(lan=d.nets.lan, m1=d.ips.m1.ip, m2=d.ips.m2.ip, mx=d.ips.mx.ip,
            router=d.ips.router.ip, ext=d.nets.ext, ext1=d.ips.ext1.ip, router_ext=d.ips.router_ext.ip)

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="b0eba9ba8e155f0e",
            description=tr("""
Lisez l'onglet **Informations** : il présente la reconnaissance, le protocole ARP, l'attaque par
empoisonnement du cache et ce qu'elle permet (écoute, usurpation DNS), les parades (filtrage
nftables, entrées statiques, durcissement sysctl, surveillance `arpwatch`) et les **autres
vecteurs** d'homme du milieu (serveur DHCP pirate, redirection ICMP).

**La maquette** (onglet *Schéma*) : un switch `s1` relie `m1` (la victime ARP), `m2`, `mx` (votre
machine d'attaque), `pc` (un poste client DHCP) et le `router` (passerelle vers l'extérieur `ext`
où se trouve `ext1`, et **serveur DHCP + DNS** du réseau).
""")
            + addressing
            + tr("""
Déjà en place (ne pas modifier) : les adresses ci-dessus, les routes par défaut vers le
`router`, le routage sur le `router`, les noms dans `/etc/hosts`, le **serveur DHCP + DNS** sur
le `router` (il résout `{web}` vers `ext1`) et le serveur web d'écho de `ext1`. `pc` reçoit sa
configuration par **DHCP**. Les adresses **MAC** ne sont pas données : lisez-les sur les machines
(`ip link`, `ip neigh`).

`s1` est un **switch** (commutateur), pas un concentrateur : `mx` ne voit donc pas, par défaut,
les échanges unicast entre `m1` et le `router` — c'est justement ce que l'empoisonnement ARP
permet de contourner.

Règles valables pour tout le TP :

- chaque **partie est indépendante** : la terminer donne ses points quel que soit l'état des
  autres. La configuration d'une partie terminée reste en place (l'évaluation vérifie l'état final) ;
- l'évaluation est surtout **comportementale** : une machine cachée `spy`, sur `s1`, envoie à `m1`
  une réponse ARP forgée (la passerelle à une fausse MAC) et regarde si le cache bascule, émet
  une requête DHCP pour compter les serveurs, et envoie à `m1` une redirection ICMP forgée (vers
  une adresse inutilisée du réseau, que l'évaluation ajoute un instant au cache de `m1`). Elle
  remet ensuite le cache et les routes de `m1` au propre. Vous pouvez donc voir, pendant une
  évaluation, un bref changement dans le cache de `m1` : c'est normal.
- la configuration de ce TP est volatile (`ip`, `nft`, `sysctl`, démons) : elle ne survit pas au
  redémarrage d'une machine. Le fichier `/etc/nftables.conf` de la partie 4 reste sur le disque, mais
  rien ne le charge au démarrage.
""").format(web=WEB_NAME)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de
ce projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution, et il
est ré-applicable : sur `m1`, la table `arp filter` (chaîne `input`, politique `drop`, accept de la
MAC de la passerelle et de celle de `m2`), écrite dans `/etc/nftables.conf` et chargée par `nft -f`, l'entrée permanente de la passerelle et `accept_redirects=0` ; sur le
`router`, `arpwatch` ; sur `mx`, un serveur DHCP **pirate** (pour que la partie « DHCP pirate »
soit détectée). Les états `solve_part1` à `solve_part8` appliquent chacun une seule partie (avec
les réponses de ses formulaires). Le serveur DHCP+DNS légitime et le serveur web de `ext1` sont
montés dès `initial`.

Adresses MAC de cette instance : m1 `{mac_m1}`, m2 `{mac_m2}`, mx `{mac_mx}`, pc `{mac_pc}`,
router eth0 `{mac_router}`, spy (cachée) `{mac_spy}`.

L'évaluation (machine cachée `spy`) : `spy` envoie à `m1` une réponse ARP forgée annonçant
`{gw_ip}` à `{mac_spy}`, puis on lit `ip -j neigh` sur `m1` ; protégée, `m1` garde `{mac_router}`
pour `{gw_ip}` et joint toujours la passerelle. `spy` émet aussi une requête DHCP et compte les
serveurs (un pirate s'annonce passerelle ≠ `router`). Enfin, l'évaluation donne à `m1` une entrée
permanente pour une passerelle leurre `{decoy}` (adresse inutilisée, MAC de `spy`), `spy` envoie à
`m1` une redirection ICMP « pour `{ext1}`, passe par `{decoy}` » au nom de `{gw_ip}`, et
`ip route get {ext1}` dit si `m1` l'a appliquée ; l'entrée leurre et la redirection sont ensuite
effacées (`ip route flush cache`). Sont lus aussi : `nft list table arp filter`, l'état
`PERMANENT` de l'entrée `{gw_ip}`, `accept_redirects` sur `m1`, et `pgrep arpwatch` sur le
`router`. Le cache de `m1` est remis au propre en fin d'évaluation.

Vérifié en conteneur (2026-12-10, base13 1.38, noyau 6.12) : filtrage famille `arp` (`drop`
en `input` empêche la mise à jour du cache), `ettercap` (il met `ip_forward` à 0 le temps de
l'attaque et relaie lui-même ; l'écho de `ext1` montre toujours l'adresse de `m1`), `arpwatch`
(il s'arrête sans message tant que `/var/lib/arpwatch/arp.dat` n'existe pas), DHCP
légitime/pirate (`dnsmasq --no-ping`, vus tous deux par `nmap --script broadcast-dhcp-discover`)
et la redirection ICMP : acceptée avec les réglages par défaut (et avec `accept_redirects=0` sur
`all` **ou** `eth0` seulement), ignorée avec les deux à 0 ou une règle `nftables`
`icmp type redirect drop` ; le filtre `arp` de la partie 4 ne change rien à cette mesure.
""").format(mac_m1=mac_text(d.macs.m1), mac_m2=mac_text(d.macs.m2), mac_mx=mx_mac,
            mac_pc=mac_text(d.macs.pc), mac_router=gw_mac, mac_spy=spy_mac, gw_ip=gw_ip,
            decoy=decoy_ip, ext1=d.ips.ext1.ip)),
        )

        # =====================================================================
        # Part 1 — reconnaissance
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Reconnaissance du réseau"))

        q0_answers = {"pc_ip": str(d.ips.pc.ip), "scan_tech": "arp"}
        q0 = self.question_form(
            section=self.section(0),
            title=tr("Balayer le réseau local"),
            hash="ef21fa146d5de454",
            description=tr("""
Depuis `mx`, cartographiez le réseau local (section @@ref:recon@@) :

```
nmap -sn {net}
```

La commande liste les machines vivantes avec leur IP et leur MAC.
""").format(net=d.nets.lan)
            + hint(tr("""
**Indice 1.** Ce que fait `nmap -sn` et ce qu'il affiche pour chaque machine est décrit dans la
section @@ref:recon@@.
"""))
            + hint(tr("""
**Indice 2.**

- `nmap` affiche plusieurs lignes par machine : son nom et son adresse IP sont sur la ligne
  `Nmap scan report for`, son adresse MAC sur la ligne `MAC Address`.
- `mx` se liste elle-même, sans ligne `MAC Address`.
- L'adresse de `pc` n'est pas dans le tableau de la première question : si un nom manque dans la sortie,
  trouvez-la par élimination.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx` :

```
nmap -sn {net} | grep 'scan report'
```

Chaque ligne donne un nom, puis l'adresse entre parenthèses : prenez celle de `pc`. Les autres (`m1`,
`m2`, `mx` et `router`) sont dans le tableau de la première question.
""").format(net=d.nets.lan), level=3)
            + shuffled_choices(tr("""
- adresse IP du poste `pc` (le client DHCP), relevée dans le balayage : @@{pc_ip:[0-9.]+}@@
- sur un réseau local, `nmap -sn` repère les machines grâce à : @@{scan_tech:>un balayage ARP (une requête ARP par adresse)>>>arp|un scan de ports TCP>>>ports|une requête DNS>>>dns}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** L'adresse de `pc` se lit dans la sortie de `nmap`. Pour la méthode, lisez la section
@@ref:recon@@, ou regardez ce que `mx` émet pendant le balayage : `tcpdump -n -i eth0` dans un second
terminal.
"""))
            + instructor(tr("""
**Solution.** `pc` a l'adresse `{pc_ip}` (bail DHCP réservé). Sur un segment Ethernet, `nmap -sn`
émet une requête ARP par adresse du préfixe : toute machine présente répond, révélant IP et MAC.
La machine cachée `spy` n'a **pas** d'adresse IP : elle n'apparaît donc pas au balayage.
""").format(pc_ip=d.ips.pc.ip)),
            cheat_answers={"final": q0_answers, "solve_part1": q0_answers},
        )
        self.add_grade_element(
            title=no_tr("q_recon"), max_grade=6, grade_part=part1, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_same_ip(q0.get("pc_ip"), d.ips.pc.ip)) + 3 * int(_norm(q0.get("scan_tech")) == "arp"),
            description=tr("reconnaissance : IP de pc trouvée au balayage ; nmap -sn repose sur ARP"),
        )

        # =====================================================================
        # Part 2 — the ARP protocol
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Le protocole ARP"))

        q1_answers = {"gw_ip": str(gw_ip), "gw_mac": gw_mac}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("La passerelle de m1"),
            hash="1f45516b42850b66",
            description=tr("""
Sur `m1`, videz le cache ARP (`ip neigh flush all`), puis lancez `{ping} {ext1}` (une machine de
l'extérieur, jointe **par la passerelle**). Affichez le cache (`ip neigh`). Lisez les adresses
MAC avec `ip link` sur les machines.
""").format(ping=PING, ext1=d.ips.ext1.ip)
            + hint(tr("""
**Indice 1.** Le rôle de la passerelle et les commandes `ip neigh` et `ip link` sont dans la section
@@ref:arp-recap@@.
"""))
            + hint(tr("""
**Indice 2.**

- Ne cherchez pas `ext1` dans le cache de `m1` : elle n'est pas sur le même réseau, elle n'y figure
  jamais.
- L'adresse après `lladdr` est celle qui sert à joindre la machine de la ligne ; `ip -br link` sur
  `router`, `m2` et `mx` dit à qui elle appartient.
- Faites cette lecture quand aucun `ettercap` ne tourne : pendant une attaque, le cache de `m1` est
  faux.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1` :

```
ip route show default
ip neigh flush all
{ping} {ext1}
ip neigh
```

La première commande donne l'adresse IP de la passerelle, après `via` ; dans la sortie de la dernière,
prenez la ligne qui commence par cette adresse.
""").format(ping=PING, ext1=d.ips.ext1.ip), level=3)
            + tr("""
- adresse IP de la passerelle de `m1` : @@{gw_ip:[0-9.]+}@@
- adresse MAC de la passerelle (celle que `m1` range dans son cache pour joindre l'extérieur) : @@{gw_mac:[0-9a-fA-F:]+}@@
""")
            + hint(tr("""
**Indice 1.** L'adresse IP est après `via` dans `ip route` sur `m1` ; l'adresse MAC après `lladdr`,
sur la ligne de cette adresse dans `ip neigh`. Vérifiez la seconde avec `ip -br link show eth0` sur
`router`.
"""))
            + instructor(tr("""
**Solution.** La passerelle de `m1` est le `router` : IP `{gw_ip}`, MAC `{gw_mac}`. Pour joindre
`ext1` (hors du réseau `lan`), `m1` résout l'adresse MAC de la **passerelle**, pas celle de `ext1`.
Vérifiable : `ip neigh` sur `m1` montre `{gw_ip} ... lladdr {gw_mac}`.
""").format(gw_ip=gw_ip, gw_mac=gw_mac)),
            cheat_answers={"final": q1_answers, "solve_part2": q1_answers},
        )
        self.add_grade_element(
            title=no_tr("q_gateway"), max_grade=6, grade_part=part2, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_same_ip(q1.get("gw_ip"), gw_ip)) + 3 * int(_same_mac(q1.get("gw_mac"), gw_mac)),
            description=tr("adresse IP et adresse MAC de la passerelle de m1"),
        )

        q2_answers = {"req_mac": "ff:ff:ff:ff:ff:ff", "fills_cache": "reply"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("La trame ARP"),
            hash="d701e80d313a9920",
            description=tr("""
Toujours sur `m1`, videz le cache puis, pendant un `ip neigh flush all; {ping} {ext1}`, capturez
sur `m1` avec `tcpdump -e -n arp` (ou `tshark -i eth0 -V`). Observez la requête et la réponse ARP.
""").format(ping=PING, ext1=d.ips.ext1.ip)
            + hint(tr("""
**Indice 1.** L'échange (requête puis réponse) est décrit dans la section @@ref:arp-recap@@, les
champs de la trame dans la section @@ref:arp-frame@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lancez la capture **avant** de vider le cache, dans un autre terminal de `m1`.
- Une ligne de `tcpdump -e` commence par l'heure, puis `MAC source > MAC destination` : l'adresse de
  destination est après le `>`.
- Aucune trame ARP pour la passerelle ? `ip neigh flush all` ne retire pas une entrée `PERMANENT` (celle
  de la partie 5, si vous l'avez déjà faite) : `m1` n'a alors rien à demander.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, dans deux terminaux :

```
tcpdump -e -n arp
```

```
ip neigh flush all; {ping} {ext1}; ip neigh
```

Dans la capture, prenez la ligne `Request who-has` puis la ligne `Reply` qui la suit : comparez leurs
adresses MAC de destination, et cherchez laquelle des deux contient l'adresse MAC que montre ensuite
`ip neigh`.
""").format(ping=PING, ext1=d.ips.ext1.ip), level=3)
            + shuffled_choices(tr("""
- une **requête** ARP est envoyée à l'adresse MAC de destination : @@{req_mac:[0-9a-fA-F:]+}@@
- après la requête émise par `m1`, quelle trame alimente son cache ARP ? @@{fills_cache:>la réponse ARP (opération 2), reçue en unicast>>>reply|la requête ARP (opération 1)>>>request|aucune, le cache est statique>>>none}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** La destination est après le `>` de la ligne `Request who-has`. Pour la trame qui
alimente le cache, lisez le « point essentiel » de la section @@ref:arp-frame@@ et le dernier point de
la section @@ref:arp-recap@@.
"""))
            + instructor(tr("""
**Solution.** La requête part en diffusion (`ff:ff:ff:ff:ff:ff`) : « who-has {gw_ip} tell {m1} ».
C'est la **réponse** ARP (opération 2), reçue en unicast, qui alimente le cache avec le couple
(IP émetteur, MAC émetteur). Question évaluée uniquement par le formulaire.
""").format(gw_ip=gw_ip, m1=d.ips.m1.ip)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        self.add_grade_element(
            title=no_tr("q_frame"), max_grade=4, grade_part=part2, scope=params.EXO_EVAL_SCOPE,
            grade=2 * int(_same_mac(q2.get("req_mac"), "ff:ff:ff:ff:ff:ff"))
                  + 2 * int(_norm(q2.get("fills_cache")) == "reply"),
            description=tr("requête en diffusion ; la réponse alimente le cache"),
        )

        # the gateway's MAC read in m1's cache, from the form alone: the cache itself depends on the
        # protections of parts 4 and 5 (a mistyped MAC there must not cost this part); hidden from the
        # self-evaluation, like q_gateway
        self.add_grade_element(
            title=no_tr("resolves_gateway"), max_grade=4, grade_part=part2, scope=params.EXO_EVAL_SCOPE,
            grade=4 * int(_same_mac(q1.get("gw_mac"), gw_mac)),
            description=tr("m1 résout la passerelle : l'adresse MAC rangée dans son cache pour l'IP de la passerelle est donnée dans la question"),
        )

        q3_answers = {"why": "no_auth"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Pourquoi ARP est vulnérable"),
            hash="33d6b996e2c21aff",
            description=shuffled_choices(tr("""
D'après la section @@ref:why-insecure@@ des Informations :

- pourquoi une machine peut-elle être trompée par une fausse réponse ARP ? @@{why:>ARP est sans authentification : une réponse (même non sollicitée) est crue sur parole et met le cache à jour>>>no_auth|ARP chiffre mal ses messages>>>crypto|le switch route mal les trames ARP>>>switch|ARP n'existe qu'en IPv6>>>ipv6}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** La réponse est dans le premier paragraphe de la section @@ref:why-insecure@@.
"""))
            + hint(tr("""
**Indice 2.**

- Demandez-vous ce que `m1` vérifie avant de ranger dans son cache le couple (IP, MAC) d'une réponse.
- Vos captures contredisent deux des propositions : ARP s'y lit en clair, et il y sert à joindre des
  adresses IPv4.
"""), level=2)
            + hint(tr("""
**Indice 3.** Relisez tous les champs d'une vraie réponse ARP. Sur `m1`, dans deux terminaux :

```
tshark -i eth0 -V -f arp
```

```
ip neigh flush all; {ping} {ext1}
```

Dans la réponse (`Opcode: reply`), cherchez un champ qui permettrait à `m1` de contrôler qui l'a écrite,
puis relisez la première phrase de la section @@ref:why-insecure@@.
""").format(ping=PING, ext1=d.ips.ext1.ip), level=3)
            + instructor(tr("""
**Solution.** ARP est sans état et sans authentification : rien ne prouve que l'émetteur d'une
réponse possède l'IP annoncée, et une réponse non sollicitée est acceptée.
""")),
            cheat_answers={"final": q3_answers, "solve_part2": q3_answers},
        )
        self.add_grade_element(
            title=no_tr("q_why_insecure"), max_grade=6, grade_part=part2, scope=params.EXO_EVAL_SCOPE,
            grade=6 * int(_norm(q3.get("why")) == "no_auth"),
            description=tr("ARP n'authentifie pas : la réponse est crue sur parole"),
        )

        # =====================================================================
        # Part 3 — ARP cache poisoning
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Empoisonnement du cache et homme du milieu"))

        q4_answers = {"gw_mac_after": mx_mac, "role": "mitm"}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("L'attaque depuis mx"),
            hash="f5d65dcf4355a533",
            description=tr("""
Sur `m1`, lancez une capture (`tcpdump -e -n arp` ou `tshark -i eth0`) et affichez le cache
(`ip neigh`). Depuis `mx`, lancez l'attaque contre `m1` et la passerelle :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

Ré-affichez le cache ARP de `m1`, puis faites un `{ping} {ext1}` depuis `m1` et observez, sur
`mx`, que le trafic passe à présent par elle. Quittez `ettercap` par `q` et vérifiez que le cache
de `m1` se restaure.
""").format(gw_ip=gw_ip, m1=d.ips.m1.ip, ping=PING, ext1=d.ips.ext1.ip)
            + hint(tr("""
**Indice 1.** Le principe de l'attaque et la commande `ettercap` sont dans la section
@@ref:poisoning@@, ce qu'elle permet dans la section @@ref:mitm-payoff@@.
"""))
            + hint(tr("""
**Indice 2.**

- Attendez environ cinq secondes après le lancement avant de relire `ip neigh` sur `m1` : `ettercap`
  commence par chercher ses deux cibles, qu'il affiche en `GROUP 1` et `GROUP 2`.
- Seul `GROUP 1` s'affiche, et rien ne change dans le cache ? Les parades des parties 4 et 5, si elles
  sont déjà en place sur `m1`, empêchent l'attaque : `nft list ruleset` et une entrée `PERMANENT` dans
  `ip neigh` les montrent.
- Quittez par la touche `q`, dans le terminal d'`ettercap` : c'est en s'arrêtant qu'il renvoie les vrais
  couples à ses victimes.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans l'ordre : sur `m1`, le cache avant l'attaque ; sur `mx`, l'attaque, à laisser
tourner.

```
{ping} {gw_ip}; ip neigh
```

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

Dans un second terminal de `mx` :

```
tcpdump -n -i eth0 icmp
```

puis de nouveau sur `m1` :

```
ip neigh
{ping} {ext1}
```

Comparez, avant et pendant, la ligne de `{gw_ip}` ; `ip -br link show eth0` sur chaque machine dit à qui
appartient la nouvelle adresse MAC.
""").format(gw_ip=gw_ip, m1=d.ips.m1.ip, ping=PING, ext1=d.ips.ext1.ip), level=3)
            + shuffled_choices(tr("""
- après l'attaque, l'adresse IP de la passerelle pointe dans le cache de `m1` vers quelle adresse MAC ? @@{gw_mac_after:[0-9a-fA-F:]+}@@
- en quoi `mx` s'est-elle transformée ? @@{role:>un homme du milieu (man-in-the-middle) : elle relaie et peut lire le trafic>>>mitm|un serveur DNS>>>dns|un second routeur officiel>>>router|rien, l'attaque a échoué>>>none}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** L'adresse MAC est après `lladdr`, sur la ligne de la passerelle dans `ip neigh` de `m1`,
`ettercap` en marche. Le nom de la position prise par `mx` est dans la section @@ref:poisoning@@.
"""))
            + instructor(tr("""
**Solution.** Le cache de `m1` associe désormais `{gw_ip}` à la MAC de `mx` (`{mac_mx}`). Tout le
trafic de `m1` vers l'extérieur passe par `mx`, qui le relaie (c'est `ettercap` qui réexpédie les
paquets ; il met même `ip_forward` à 0 le temps de l'attaque) : c'est un homme du milieu. À l'arrêt d'`ettercap`, les vrais couples sont rétablis.
""").format(gw_ip=gw_ip, mac_mx=mx_mac)),
            cheat_answers={"final": q4_answers, "solve_part3": q4_answers},
        )
        self.add_grade_element(
            title=no_tr("q_poison"), max_grade=8, grade_part=part3, scope=params.EXO_EVAL_SCOPE,
            grade=4 * int(_same_mac(q4.get("gw_mac_after"), mx_mac)) + 4 * int(_norm(q4.get("role")) == "mitm"),
            description=tr("après l'attaque, l'IP de la passerelle pointe vers la MAC de mx ; mx est un homme du milieu"),
        )

        q5_answers = {"opcode": "2", "sender_ip": str(gw_ip), "sender_mac": mx_mac}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Analyse des trames forgées"),
            hash="dc6eac3a8b163700",
            description=tr("""
Dans votre capture sur `m1` pendant l'attaque, repérez les fausses réponses ARP émises par `mx`.
""")
            + hint(tr("""
**Indice 1.** Les champs d'un message ARP sont dans la section @@ref:arp-frame@@, le contenu d'une
fausse réponse dans la section @@ref:poisoning@@.
"""))
            + hint(tr("""
**Indice 2.**

- Pour ne garder que les trames de `mx`, repérez son adresse MAC (`ip -br link show eth0` sur `mx`) au
  début des lignes de `tcpdump -e`, avant le `>`.
- Les trames cherchées reviennent environ toutes les dix secondes tant que l'attaque dure, sans que `m1`
  ait rien demandé : laissez tourner la capture.
- L'émetteur demandé est celui du **message ARP**, à la fin de la ligne, pas celui de l'en-tête
  Ethernet.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, pendant l'attaque, avec l'adresse MAC que donne `ip -br link show eth0` sur
`mx` :

```
tcpdump -e -n arp and ether src MAC_DE_MX
```

Le mot qui suit `length 60:` est l'opération ; viennent ensuite l'adresse IP annoncée, puis, après
`is-at`, l'adresse MAC annoncée. `tshark -i eth0 -V -f arp` donne les mêmes champs avec leur nom
(`Opcode`, `Sender IP address`, `Sender MAC address`).
"""), level=3)
            + shuffled_choices(tr("""
- le numéro de leur opération ARP (champ `Opcode`) : @@{opcode:[0-9]+}@@
- l'adresse IP émettrice qu'elles annoncent : @@{sender_ip:[0-9.]+}@@
- l'adresse MAC émettrice qu'elles annoncent : @@{sender_mac:[0-9a-fA-F:]+}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Les trois valeurs sont dans `tshark -i eth0 -V` sur `m1`, dans une trame émise par
`mx` : lignes `Opcode`, `Sender IP address` et `Sender MAC address`.
"""))
            + instructor(tr("""
**Solution.** Les trames forgées sont des **réponses** ARP (opération 2) annonçant « `{gw_ip}` est
à `{mac_mx}` » : IP émettrice = l'IP de la passerelle, MAC émettrice = la MAC de `mx`. C'est ce
couple (IP émetteur, MAC émetteur) qui empoisonne le cache.
""").format(gw_ip=gw_ip, mac_mx=mx_mac)),
            cheat_answers={"final": q5_answers, "solve_part3": q5_answers},
        )
        self.add_grade_element(
            title=no_tr("q_capture"), max_grade=12, grade_part=part3, scope=params.EXO_EVAL_SCOPE,
            grade=4 * int(_norm(q5.get("opcode")) == "2") + 4 * int(_same_ip(q5.get("sender_ip"), gw_ip))
                  + 4 * int(_same_mac(q5.get("sender_mac"), mx_mac)),
            description=tr("trames forgées : réponse ARP, IP émettrice = passerelle, MAC émettrice = mx"),
        )

        q_payoff_answers = {"client_ip": str(d.ips.m1.ip), "payoff": "sniff_dns", "defence": "encryption"}
        qp = self.question_form(
            section=self.section(0),
            title=tr("Ce que rapporte l'attaque"),
            hash="49650b840eae2bb8",
            description=tr("""
Pendant que l'attaque tourne (`m1` empoisonnée, `ettercap` relaie le trafic), faites depuis `m1` une
requête web vers `ext1` : `curl -s http://{ext1}/` (ou `http://{web}/`). `ext1` renvoie un écho
indiquant l'adresse du **client vue par le serveur**. Capturez aussi le trafic sur `mx`
(`tcpdump -n -i eth0`). Voir la section @@ref:mitm-payoff@@.
""").format(ext1=d.ips.ext1.ip, web=WEB_NAME)
            + hint(tr("""
**Indice 1.** La section @@ref:mitm-payoff@@ décrit ce que voit l'attaquant, ce que voit le serveur et
la parade.
"""))
            + hint(tr("""
**Indice 2.**

- Vérifiez d'abord que l'attaque agit encore : dans `ip neigh` de `m1`, la ligne de la passerelle doit
  porter l'adresse MAC de `mx`. Sinon la requête va droit au `router` et vous n'observez rien.
- Gardez trois terminaux : `ettercap` et `tcpdump` sur `mx`, `curl` sur `m1`.
- L'option `-A` de `tcpdump` affiche aussi le contenu des paquets.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx`, dans un second terminal, l'attaque tournant dans le premier :

```
tcpdump -n -A -i eth0 'tcp port 80 or udp port 53'
```

puis sur `m1` :

```
curl -s http://{ext1}/ | grep CLIENT_IP
curl -s http://{web}/ | grep CLIENT_IP
```

Cherchez l'adresse affichée dans le tableau de la première question. Sur `mx`, repérez la question DNS
pour `{web}` et la ligne `GET /`.
""").format(ext1=d.ips.ext1.ip, web=WEB_NAME), level=3)
            + shuffled_choices(tr("""
- pendant l'attaque, l'adresse du client (`CLIENT_IP`) dans l'écho de `ext1` est : @@{client_ip:[0-9.]+}@@
- que permet la position d'homme du milieu ? @@{payoff:>lire le trafic en clair et forger de fausses réponses DNS>>>sniff_dns|accélérer le réseau>>>speed|rien d'utile>>>nothing}@@
- qu'est-ce qui met l'échange hors de portée de l'attaquant ? @@{defence:>le chiffrement de bout en bout (HTTPS, SSH) et DNSSEC>>>encryption|un câble plus court>>>cable|vider le cache ARP>>>flush}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.**

- L'adresse du client : la ligne `CLIENT_IP` de la réponse de `ext1`, à chercher dans le tableau
  d'adresses de la première question.
- Ce que permet la position : les deux points en gras de la section @@ref:mitm-payoff@@ ; la parade :
  son dernier paragraphe.
"""))
            + instructor(tr("""
**Solution.** Sous MITM, l'écho de `ext1` montre toujours l'adresse de `m1` (`{m1}`) : le relais est
transparent, aucune adresse IP n'est modifiée. C'est sur `mx` que `tcpdump` montre la requête HTTP
en clair (chaque paquet deux fois : reçu de `m1`, puis réexpédié). L'homme du milieu lit le trafic en clair (HTTP, DNS) et peut forger des réponses DNS
(`ettercap -P dns_spoof`). HTTPS/SSH (de bout en bout, serveur authentifié par certificat) et
DNSSEC rendent l'écoute et l'usurpation inopérantes. Question évaluée par le formulaire.
""").format(m1=d.ips.m1.ip)),
            cheat_answers={"final": q_payoff_answers, "solve_part3": q_payoff_answers},
        )
        self.add_grade_element(
            title=no_tr("q_payoff"), max_grade=8, grade_part=part3, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_same_ip(qp.get("client_ip"), d.ips.m1.ip)) + 3 * int(_norm(qp.get("payoff")) == "sniff_dns")
                  + 2 * int(_norm(qp.get("defence")) == "encryption"),
            description=tr("position d'homme du milieu : ext1 voit toujours m1 comme client (relais transparent) ; écoute/DNS spoofing ; parade = chiffrement"),
        )

        # =====================================================================
        # Part 4 — protection by nftables (arp family)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Protection par filtrage (nftables)"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Filtrer les réponses ARP"),
            hash="b4d8b546218f7b2f",
            description=tr("""
Sur `m1`, protégez le cache avec la famille `arp` de `nftables` (section @@ref:protection-filter@@
des Informations) : une table `arp filter`, une chaîne `input` de politique **`drop`**, et une
règle qui **accepte** l'ARP venant de la MAC de la passerelle (trouvée en partie 2). Écrivez ce filtre
dans le fichier `/etc/nftables.conf`, puis chargez-le.
""")
            + tr("""
Relancez l'attaque depuis `mx` : le cache de `m1` ne doit plus basculer, et `m1` doit toujours
joindre l'extérieur. L'évaluation le vérifie avec sa sonde cachée.
""")
            + hint(tr("""
**Indice 1.** Le rôle de chaque ligne du fichier `/etc/nftables.conf`, et les commandes qui le vérifient,
le chargent et affichent la table, sont dans la section @@ref:protection-filter@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez l'adresse MAC de la passerelle **avant** de charger le filtre, et sans attaque en cours :
  ensuite, `m1` ne peut plus résoudre personne, et pendant une attaque son cache contient l'adresse de
  `mx`.
- Le fichier `/etc/nftables.conf` existe déjà : le paquet Debian y a mis un squelette. Remplacez tout son
  contenu, et commencez-le par `flush ruleset` : sans cette ligne, le recharger ajoute ses règles une
  seconde fois.
- Après chaque modification du fichier (`nano /etc/nftables.conf`, ou `vim`),
  `nft -c -f /etc/nftables.conf` le vérifie sans rien changer, puis `nft -f /etc/nftables.conf` le
  charge : un fichier modifié mais pas rechargé ne filtre rien.
- `m1` ne joint plus la passerelle ? L'adresse MAC de la règle est fausse : corrigez-la dans le fichier et
  rechargez-le (`nft flush ruleset` retire le filtre, le temps de relire l'adresse).
- Vous tapez plutôt les commandes une à une (section @@ref:commands@@) ? Gardez les apostrophes autour de
  la déclaration de la chaîne : sans elles, le shell coupe la ligne aux `;` et répond
  `syntax error near unexpected token`. Dans le fichier, il n'en faut pas.
- Contre `m1` protégée, `ettercap` n'affiche plus que `GROUP 1` : il ne trouve plus sa victime, c'est le
  résultat attendu.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, sans attaque en cours, lisez l'adresse MAC de la passerelle dans le cache (après
`lladdr`) :

```
ping -c 1 {gw_ip}
ip neigh show {gw_ip}
```

Ce doit être l'adresse que donne `ip -br link show eth0` sur `router`. Mettez-la à la place de
`MAC_DE_LA_PASSERELLE` dans le fichier `/etc/nftables.conf` :

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {{
    chain input {{
        type filter hook input priority 0; policy drop;
        arp saddr ether MAC_DE_LA_PASSERELLE accept
    }}
}}
```

puis chargez-le et relisez la table :

```
nft -f /etc/nftables.conf
nft list table arp filter
```
""").format(gw_ip=gw_ip), level=3)
            + instructor(tr("""
**Solution.** Sur `m1`, le fichier `/etc/nftables.conf` :

```
{conf}```

à charger avec :

```
nft -f /etc/nftables.conf
```

Les commandes `nft add …` de la section @@ref:commands@@, tapées une à une, donnent la même table : seul
compte le filtre chargé, l'évaluation ne lit pas le fichier. L'adresse de la passerelle peut être seule
dans la règle, dans un ensemble (`{{ …, … }}`) ou dans un ensemble nommé.

La sonde `spy` envoie une réponse forgée (`{gw_ip}` à `{mac_spy}`) : avec le filtre, `m1` garde
`{gw_mac}` et continue de joindre la passerelle.
""").format(conf=self.net_scheme.nft_arp_conf(), gw_ip=gw_ip, mac_spy=spy_mac, gw_mac=gw_mac)),
        )
        self.add_grade_element(
            title=no_tr("filter_policy_drop"), max_grade=6, grade_part=part4,
            grade=6 * int(filter_drops),
            description=tr("table arp filter : chaîne input de politique drop"),
        )
        self.add_grade_element(
            title=no_tr("filter_accepts_gateway"), max_grade=8, grade_part=part4,
            grade=8 * int(filter_accepts_gw),
            description=tr("une règle accepte l'ARP de la MAC de la passerelle"),
        )
        self.add_grade_element(
            title=no_tr("poison_blocked"), max_grade=6, grade_part=part4,
            grade=6 * int(poison_blocked and filter_in_place),
            description=tr("avec le filtre en place, la réponse forgée de la sonde n'empoisonne pas le cache de m1"),
        )
        self.add_grade_element(
            title=no_tr("still_reaches_gateway"), max_grade=4, grade_part=part4,
            grade=4 * int(reaches_after and filter_in_place),
            description=tr("avec le filtre en place, m1 joint toujours la passerelle malgré l'attaque"),
        )

        q6_answers = {"m2_state": "FAILED", "why_m2": "dropped"}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("L'effet de bord du filtrage"),
            hash="cd83503d903f6a9d",
            description=tr("""
Le filtre de la question précédente a un effet de bord (section @@ref:protection-filter@@). Avant de le
modifier, videz le cache de `m2`, lancez-y un `{ping} {m1}` et observez.

Élargissez ensuite le filtre de `m1` pour que `m2` joigne de nouveau `m1`, tout en continuant à jeter l'ARP
des autres machines. L'évaluation le vérifie par un `ping` de `m2` vers `m1`.
""").format(ping=PING, m1=d.ips.m1.ip)
            + hint(tr("""
**Indice 1.** L'effet du filtre sur les autres machines, et la façon de l'élargir, sont au dernier
paragraphe de la section @@ref:protection-filter@@.
"""))
            + hint(tr("""
**Indice 2.**

- Videz d'abord le cache de `m2` (`ip neigh flush all`) : avec une ancienne entrée, vous n'observez pas
  la résolution.
- Après le `ping`, regardez l'état de l'entrée de `m1` dans `ip neigh` sur `m2`.
- `tcpdump` sur `m1` voit les trames **avant** le filtre : une requête qui arrive et reste sans réponse,
  c'est `m1` qui l'a ignorée.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, dans deux terminaux :

```
tcpdump -e -n arp
```

```
nft list table arp filter
```

puis sur `m2` :

```
ip neigh flush all; {ping} {m1}; ip neigh
```

Pour élargir le filtre, lisez l'adresse MAC de `m2` (`ip -br link show eth0` sur `m2`), puis ajoutez cette
ligne sous celle de la passerelle, dans le fichier `/etc/nftables.conf` de `m1` :

```
arp saddr ether MAC_DE_M2 accept
```

et rechargez-le (`nft -f /etc/nftables.conf`). Le `ping` de `m2` doit de nouveau répondre.
""").format(ping=PING, m1=d.ips.m1.ip), level=3)
            + shuffled_choices(tr("""
- avec le filtre « passerelle seulement », l'état de l'entrée de `m1` dans `ip neigh` sur `m2`, après le `ping` : @@{m2_state:[A-Za-z]+}@@
- que se passe-t-il et pourquoi ? @@{why_m2:>m2 ne joint plus m1 : sa requête ARP est jetée (politique drop), m1 ne répond pas>>>dropped|m2 joint m1 normalement>>>ok|m1 plante>>>crash}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Le résultat se lit dans le `ping` de `m2`, la cause dans `tcpdump -e -n arp` sur `m1` et
la politique de la chaîne ; l'élargissement est la dernière phrase de la section
@@ref:protection-filter@@.
"""))
            + instructor(tr("""
**Solution.** `m2` n'arrive plus à joindre `m1` : la requête ARP de `m2` (MAC émettrice `{mac_m2}`)
est jetée par la politique `drop`, donc `m1` ne répond pas. Sur `m2`, l'entrée de `m1` est `INCOMPLETE`
pendant la résolution, puis `FAILED` ; les deux réponses sont acceptées. On élargit le filtre en acceptant
aussi l'adresse MAC de `m2`, dans le fichier `/etc/nftables.conf` de `m1` :

```
{conf}```

rechargé par `nft -f /etc/nftables.conf`. Le `ping` de l'évaluation ne compte que si la politique est
toujours `drop` et la passerelle toujours acceptée.
""").format(mac_m2=mac_text(d.macs.m2), conf=self.net_scheme.nft_arp_conf(with_m2=True))),
            cheat_answers={"final": q6_answers, "solve_part4": q6_answers},
        )
        self.add_grade_element(
            title=no_tr("q_tradeoff"), max_grade=2, grade_part=part4, scope=params.EXO_EVAL_SCOPE,
            grade=(int(_norm(q6.get("m2_state")) in ("incomplete", "failed"))
                   + int(_norm(q6.get("why_m2")) == "dropped")),
            description=tr("effet de bord du filtre « passerelle seulement » : m2 ne joint plus m1 (ARP jeté)"),
        )
        self.add_grade_element(
            title=no_tr("m2_allowed"), max_grade=2, grade_part=part4,
            grade=2 * int(m2_reaches_m1 and filter_in_place),
            description=tr("le filtre toujours en place, m2 joint de nouveau m1"),
        )

        # =====================================================================
        # Part 5 — protection by a static entry
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Entrée statique et durcissement"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Figer la passerelle"),
            hash="1040e0176e9be2ec",
            description=tr("""
Sur `m1`, ajoutez au cache ARP une entrée **permanente** pour la passerelle (`{gw_ip}`), vers sa MAC
trouvée en partie 2 (section @@ref:protection-static@@).

Vérifiez avec `ip neigh` que l'entrée est `PERMANENT`. Une telle entrée n'est jamais modifiée par
une réponse ARP, même acceptée par le filtre.
""").format(gw_ip=gw_ip)
            + hint(tr("""
**Indice 1.** La commande et la façon de vérifier l'état d'une entrée sont dans la section
@@ref:protection-static@@.
"""))
            + hint(tr("""
**Indice 2.**

- Prenez l'adresse MAC sans attaque en cours, et vérifiez-la sur `router` (`ip -br link show eth0`) :
  figer celle de `mx` rendrait l'attaque permanente.
- Une adresse fausse ne donne aucun message, mais la passerelle ne répond plus au `ping`. Relancez la
  commande avec l'adresse lue sur `router` (le cache de `m1` ne contient plus que la fausse) : `replace`
  remplace l'entrée.
- `ip neigh flush all` ne retire pas l'entrée `PERMANENT` : c'est normal.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, sans attaque en cours ; `$MAC` est l'adresse MAC de la passerelle, lue dans le
cache :

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
ip neigh show {gw_ip}
ping -c 1 {gw_ip}
```
""").format(gw_ip=gw_ip), level=3)
            + instructor(tr("""
**Solution.**
```
{cmds}```
L'évaluation lit `ip -j neigh` sur `m1` : l'entrée `{gw_ip}` doit être `PERMANENT` et pointer vers
`{gw_mac}`.
""").format(cmds=_lines(self.net_scheme.cmds_static_arp()), gw_ip=gw_ip, gw_mac=gw_mac)),
        )
        self.add_grade_element(
            title=no_tr("static_permanent"), max_grade=10, grade_part=part5,
            grade=10 * int(static_ok),
            description=tr("entrée permanente (PERMANENT) de la passerelle vers sa vraie MAC sur m1"),
        )

        q7_answers = {"why_static": "immutable"}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Statique contre filtrage"),
            hash="fb46a5ee3df23bd5",
            description=shuffled_choices(tr("""
- en quoi une entrée `PERMANENT` protège-t-elle, même par rapport au filtrage ? @@{why_static:>elle n'est jamais remplacée par une réponse ARP, forgée ou non>>>immutable|elle chiffre le cache>>>crypto|elle bloque ip_forward>>>forward|elle n'apporte rien de plus>>>nothing}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** La réponse est dans le paragraphe qui suit la commande de la section
@@ref:protection-static@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le filtre décide quelles trames entrent ; demandez-vous ce qu'il advient, dans le cache, d'une fausse
  réponse qui aurait franchi le filtre.
- Le dernier mot d'une ligne de `ip neigh` est l'état de l'entrée : comparez celui de la passerelle avec
  celui d'une entrée apprise.
"""), level=2)
            + hint(tr("""
**Indice 3.** Faites l'essai sur `m2`, qui n'a pas de filtre. Sur `m2` :

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
watch -n 1 ip neigh show {gw_ip}
```

et sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Regardez si l'adresse MAC et l'état de la ligne changent, puis choisissez la proposition qui décrit ce
que vous voyez. Remettez `m2` en état avec `ip neigh del {gw_ip} dev eth0`.
""").format(gw_ip=gw_ip, m2=d.ips.m2.ip), level=3)
            + instructor(tr("""
**Solution.** Une entrée permanente est immuable : aucune réponse ARP ne la remplace. Elle protège
donc l'adresse figée même si une fausse réponse franchit le filtre. Inconvénient : il faut la
maintenir à la main.
""")),
            cheat_answers={"final": q7_answers, "solve_part5": q7_answers},
        )
        self.add_grade_element(
            title=no_tr("q_static"), max_grade=4, grade_part=part5, scope=params.EXO_EVAL_SCOPE,
            grade=4 * int(_norm(q7.get("why_static")) == "immutable"),
            description=tr("une entrée permanente n'est jamais remplacée par une réponse ARP"),
        )

        q_sysctl_answers = {"arp_accept": "existing", "enough": "no"}
        q8s = self.question_form(
            section=self.section(0),
            title=tr("Les paramètres ARP du noyau"),
            hash="cc865903eb0b031d",
            description=tr("""
Lisez la section @@ref:arp-sysctls@@ et les paramètres sur `m1`
(`cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, etc.).
""")
            + hint(tr("""
**Indice 1.** Chaque paramètre est décrit dans la section @@ref:arp-sysctls@@ ; les fichiers sont dans
`/proc/sys/net/ipv4/conf/eth0/`.
"""))
            + hint(tr("""
**Indice 2.**

- Distinguez deux cas pour une réponse non sollicitée : l'adresse IP est inconnue du cache, ou elle y
  est déjà.
- Rappelez-vous la partie 3 : la passerelle était-elle déjà dans le cache de `m1` quand l'attaque a
  commencé, et que valait alors `arp_accept` ?
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, tous les paramètres d'un coup :

```
cd /proc/sys/net/ipv4/conf/eth0
grep . arp_accept arp_ignore arp_announce drop_gratuitous_arp
```

Ce sont les valeurs qu'avait `m1` quand l'attaque de la partie 3 a réussi. Lisez ensuite la description
d'`arp_accept` jusqu'au bout, puis le paragraphe « À retenir » de la section @@ref:arp-sysctls@@.
"""), level=3)
            + shuffled_choices(tr("""
- avec `arp_accept=0` (la valeur par défaut), une réponse ARP non sollicitée : @@{arp_accept:>ne crée pas d'entrée nouvelle mais met à jour une entrée déjà présente>>>existing|est toujours ignorée>>>never|crée toujours une entrée>>>always}@@
- les sysctl ARP suffisent-ils à eux seuls à empêcher l'empoisonnement de la passerelle ? @@{enough:>non : il faut l'entrée statique ou le filtrage>>>no|oui, arp_accept=0 suffit>>>yes}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Le premier point de la section @@ref:arp-sysctls@@ répond à la première question, son
dernier paragraphe à la seconde.
"""))
            + instructor(tr("""
**Solution.** `arp_accept=0` (défaut) empêche la **création** d'une entrée depuis une réponse non
sollicitée, mais une entrée **existante** est quand même mise à jour — d'où le besoin de pinger la
passerelle d'abord pour que l'empoisonnement prenne. Aucun sysctl ne protège donc à lui seul :
c'est l'entrée statique `PERMANENT` ou le filtrage `arp` qui figent le couple. Question évaluée
par le formulaire.
""")),
            cheat_answers={"final": q_sysctl_answers, "solve_part5": q_sysctl_answers},
        )
        self.add_grade_element(
            title=no_tr("q_arp_sysctls"), max_grade=6, grade_part=part5, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_norm(q8s.get("arp_accept")) == "existing") + 3 * int(_norm(q8s.get("enough")) == "no"),
            description=tr("arp_accept met à jour une entrée existante ; les sysctl seuls ne suffisent pas"),
        )

        # =====================================================================
        # Part 6 — monitoring and detection
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Surveillance et détection"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Surveiller avec arpwatch"),
            hash="7e1848ee70399785",
            description=tr("""
Sur le `router`, créez le fichier de données d'`arpwatch`, puis lancez-le (section
@@ref:monitoring@@) :

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

Laissez-le tourner (gardez ce terminal ouvert). Attaquez cette fois `m2`, et non `m1` : vos parades
des parties 4 et 5 protègent `m1`, et `ettercap` ne parviendrait même pas à la joindre. Sur `m2`,
faites d'abord `ip neigh flush all` puis un `ping` de la passerelle, pour qu'`arpwatch` apprenne le
vrai couple de `m2` ; puis, depuis `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /PASSERELLE// /M2//
```

Observez les alertes d'`arpwatch`.
""")
            + hint(tr("""
**Indice 1.** `arpwatch`, son fichier de données et ses alertes sont décrits dans la section
@@ref:monitoring@@ ; la commande d'attaque est celle de la section @@ref:poisoning@@, avec `m2` pour
victime.
"""))
            + hint(tr("""
**Indice 2.**

- `arpwatch` rend la main aussitôt, sans message ? Le fichier `/var/lib/arpwatch/arp.dat` manque.
- L'ordre compte : `arpwatch` d'abord, puis le `ping` de `m2`, puis l'attaque. S'il n'a pas vu le vrai
  couple de `m2`, il ne peut pas signaler un changement.
- Au moment de l'évaluation, `arpwatch` doit encore tourner : `pgrep -a arpwatch` dans un autre terminal
  de `router`. `Ctrl-C` ou la fermeture du terminal l'arrêtent.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `router`, dans un terminal qui reste ouvert :

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

puis sur `m2` :

```
ip neigh flush all
ping -c 1 {gw_ip}
```

et sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Quittez `ettercap` par `q`, et laissez `arpwatch` tourner.
""").format(gw_ip=gw_ip, m2=d.ips.m2.ip), level=3)
            + instructor(tr("""
**Solution.**
```
{cmds}```
L'évaluation vérifie avec `pgrep` qu'`arpwatch` tourne sur le `router`. L'attaque observée : sur
`m2`, `ip neigh flush all; ping -c 1 {gw_ip}` ; sur `mx`,
`ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//`. Le `router` reçoit lui aussi de fausses
réponses (« l'IP de `m2` est à la MAC de `mx` ») : `arpwatch` affiche
`changed ethernet address (m2.lab)`, puis une ligne `ethernet mismatch` par fausse réponse
(`flip flop` désigne un retour à la MAC précédente). Contre `m1` protégée (parties 4 et 5),
l'attaque échoue dès la résolution (`m1` ne répond pas aux requêtes ARP de `mx`) et `arpwatch` ne
signale rien.
""").format(cmds=_lines(self.net_scheme.cmds_arpwatch()), gw_ip=gw_ip, m2=d.ips.m2.ip)),
        )
        self.add_grade_element(
            title=no_tr("arpwatch_running"), max_grade=8, grade_part=part6,
            grade=8 * int(arpwatch_running),
            description=tr("arpwatch tourne sur `router`"),
        )

        q8_answers = {"alert_title": "changed ethernet address", "spot": "two_macs"}
        q8 = self.question_form(
            section=self.section(0),
            title=tr("Reconnaître l'attaque"),
            hash="9dae5349145aa869",
            description=shuffled_choices(tr("""
- le titre (en anglais, sans le nom de la machine) du rapport par lequel `arpwatch` signale une MAC changée pour une IP connue : @@{alert_title:[A-Za-z0-9 ().:-]+}@@
- à l'œil, dans le cache (`ip neigh`), comment repère-t-on l'empoisonnement ? @@{spot:>l'IP de la passerelle pointe vers une MAC inhabituelle (celle de l'attaquant)>>>two_macs|le cache est vide>>>empty|les entrées deviennent PERMANENT toutes seules>>>permanent}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Les alertes d'`arpwatch`, et ce que l'attaque change dans un cache, sont dans la section
@@ref:monitoring@@.
"""))
            + hint(tr("""
**Indice 2.**

- Chaque rapport d'`arpwatch` a un titre, sur sa ligne `Subject:`, suivi du nom de la machine : comparez
  celui qui paraît quand `m2` fait son premier `ping` et celui qui paraît quand l'attaque commence.
- Dans un cache, regardez la ligne de la passerelle avant et pendant l'attaque.
"""), level=2)
            + hint(tr("""
**Indice 3.** Refaites l'attaque contre `m2`, `arpwatch -d -i eth0` tournant sur `router`. Sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Sur `router`, lisez le titre du rapport sur `m2` qui donne à la fois une nouvelle et une ancienne
adresse MAC. Sur `m2`, avant puis pendant l'attaque :

```
ip neigh show {gw_ip}
```

et comparez l'adresse MAC avec celles de `router` et de `mx` (`ip -br link show eth0`).
""").format(gw_ip=gw_ip, m2=d.ips.m2.ip), level=3)
            + instructor(tr("""
**Solution.** `changed ethernet address` (ou `flip flop` en cas de va-et-vient) signale une MAC
changée pour une IP connue. Dans le cache, l'empoisonnement se voit à l'IP de la passerelle qui
pointe soudain vers la MAC de l'attaquant au lieu de la vraie.
""")),
            cheat_answers={"final": q8_answers, "solve_part6": q8_answers},
        )
        self.add_grade_element(
            title=no_tr("q_detect"), max_grade=10, grade_part=part6, scope=params.EXO_EVAL_SCOPE,
            grade=6 * int(_tells_a_changed_mac(q8.get("alert_title"))) + 4 * int(_norm(q8.get("spot")) == "two_macs"),
            description=tr("alerte 'changed ethernet address' ; l'IP de la passerelle pointe vers une MAC inhabituelle"),
        )

        # =====================================================================
        # Part 7 — another MITM vector: a rogue DHCP server
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Serveur DHCP pirate"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Monter un serveur DHCP pirate"),
            hash="eb12b838d5ec1fd2",
            description=tr("""
`pc` reçoit sa configuration par **DHCP** du `router`. Un attaquant peut se placer en homme du
milieu **sans ARP** en lançant un serveur DHCP pirate qui s'annonce comme passerelle
(section @@ref:rogue-dhcp@@). Sur `mx`, lancez :
""")
            + no_tr(_code_block(self.net_scheme.cmds_rogue_dhcp()))
            + tr("""
Depuis `m2`, listez les serveurs DHCP qui répondent (section @@ref:rogue-dhcp@@) :
`nmap --script broadcast-dhcp-discover -e eth0`. Un second serveur répond désormais : il
s'annonce passerelle (*Router*) `{mx}`. L'évaluation le détecte avec sa sonde cachée, qui compte les serveurs DHCP. **Remarque :**
une entrée ARP statique ou un filtre `arp` sur `m1` ne changent **rien** ici — c'est un autre
vecteur. La parade est côté commutateur (*DHCP snooping*).
""").format(mx=d.ips.mx.ip)
            + hint(tr("""
**Indice 1.** Le serveur pirate et la façon de compter les serveurs DHCP sont dans la section
@@ref:rogue-dhcp@@ ; les options de `dnsmasq` y sont commentées.
"""))
            + hint(tr("""
**Indice 2.**

- `dnsmasq` n'affiche rien et passe en arrière-plan : `pgrep -a dnsmasq` sur `mx` dit s'il tourne, et
  `/var/log/rogue-dhcp.log` ce qu'il a fait.
- `failed to create listening socket … Address already in use` : un `dnsmasq` tourne déjà sur `mx` ;
  relancez les deux lignes, la première l'arrête.
- `nmap` doit annoncer deux réponses (`Response 1 of 2`, `Response 2 of 2`). Il doit encore répondre au
  moment de l'évaluation : n'arrêtez pas `dnsmasq` après l'observation.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx` :

```
{cmds}pgrep -a dnsmasq
```

puis sur `m2` :

```
nmap --script broadcast-dhcp-discover -e eth0
```

Laissez `dnsmasq` tourner sur `mx`.
""").format(cmds=_lines(self.net_scheme.cmds_rogue_dhcp())), level=3)
            + instructor(tr("""
**Solution.**
```
{cmds}```
La sonde (`spy`) envoie une requête DHCP et voit **deux** serveurs : le `router` (`{gw_ip}`) et le
pirate sur `mx` (`{mx}`), qui s'annonce passerelle. `rogue_detected` est vrai dès qu'une réponse
DHCP annonce une passerelle ≠ `router`. Sur `m2`, `nmap --script broadcast-dhcp-discover -e eth0`
liste les deux réponses (*Server Identifier* `{gw_ip}` et `{mx}`).
""").format(cmds=_lines(self.net_scheme.cmds_rogue_dhcp()), gw_ip=gw_ip, mx=d.ips.mx.ip)),
        )
        self.add_grade_element(
            title=no_tr("rogue_dhcp_detected"), max_grade=8, grade_part=part7,
            grade=8 * int(rogue_detected),
            description=tr("un serveur DHCP pirate (passerelle ≠ `router`) répond sur le réseau"),
        )

        q_dhcp_answers = {"why_mitm": "gateway", "arp_helps": "no", "parade": "snooping"}
        qd = self.question_form(
            section=self.section(0),
            title=tr("DHCP pirate : comprendre et parer"),
            hash="01bbe204254874fd",
            description=shuffled_choices(tr("""
- comment un serveur DHCP pirate place-t-il l'attaquant en homme du milieu ? @@{why_mitm:>il annonce l'attaquant comme passerelle (et DNS) de la victime>>>gateway|il chiffre le trafic>>>crypto|il éteint le vrai routeur>>>kill}@@
- une entrée ARP statique sur `m1` protège-t-elle contre ce vecteur ? @@{arp_helps:>non, c'est un autre vecteur (défense en profondeur)>>>no|oui, elle bloque tout>>>yes}@@
- quelle parade, côté réseau, contre un DHCP pirate ? @@{parade:>le DHCP snooping du commutateur (réponses DHCP admises sur le seul port du serveur)>>>snooping|augmenter le bail>>>lease|désactiver ARP>>>noarp}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Les trois réponses sont dans la section @@ref:rogue-dhcp@@ : ce que le pirate annonce,
ce que valent les parades des parties 4 et 5 contre lui, et la parade côté réseau.
"""))
            + hint(tr("""
**Indice 2.**

- Dans la sortie de `nmap` sur `m2`, comparez les lignes `Router` et `Domain Name Server` des deux
  réponses.
- Pour l'entrée statique : demandez-vous si l'attaquant a eu besoin d'envoyer une fausse réponse ARP.
- Pour la parade, cherchez l'équipement par lequel passent toutes les réponses DHCP du réseau.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m2`, le serveur de `mx` étant lancé :

```
nmap --script broadcast-dhcp-discover -e eth0 | grep -E 'Response|Identifier|Router|Domain Name'
```

Prenez la réponse dont le `Server Identifier` est l'adresse de `mx` et lisez vers qui un client qui
l'accepte enverrait ses paquets et ses questions DNS. Relisez ensuite la fin du premier paragraphe et le
paragraphe « Parade » de la section @@ref:rogue-dhcp@@.
"""), level=3)
            + instructor(tr("""
**Solution.** Le pirate s'annonce passerelle/DNS : la victime route tout vers l'attaquant, sans
trame ARP forgée. Une entrée ARP statique n'y change rien (vecteur différent → défense en
profondeur). La parade réseau est le *DHCP snooping* du commutateur. Question évaluée par le
formulaire.
""")),
            cheat_answers={"final": q_dhcp_answers, "solve_part7": q_dhcp_answers},
        )
        self.add_grade_element(
            title=no_tr("q_rogue_dhcp"), max_grade=9, grade_part=part7, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_norm(qd.get("why_mitm")) == "gateway") + 3 * int(_norm(qd.get("arp_helps")) == "no")
                  + 3 * int(_norm(qd.get("parade")) == "snooping"),
            description=tr("DHCP pirate : annonce une passerelle ; ARP statique n'aide pas ; parade = DHCP snooping"),
        )

        # =====================================================================
        # Part 8 — another MITM vector: ICMP redirect
        # =====================================================================
        part8 = self.add_grade_part(no_tr("part8"), tr("Partie 8 — Redirection ICMP"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Durcir m1 contre les redirections ICMP"),
            hash="c0228947624b0d0e",
            description=tr("""
Dernier vecteur : la **redirection ICMP** (section @@ref:icmp-redirect@@). Durcissez `m1` pour
qu'elle ignore les redirections qu'elle reçoit sur `eth0`.
""")
            + tr("""
L'évaluation lit `accept_redirects` sur `m1` (il doit valoir `0` sur `all` et sur `eth0`), puis sa
sonde cachée envoie à `m1` une redirection forgée : `m1` doit l'ignorer (`ip route get` montre
toujours la passerelle `router`).
""")
            + hint(tr("""
**Indice 1.** Le paramètre `accept_redirects`, et la raison des deux réglages, sont dans la section
@@ref:icmp-redirect@@.
"""))
            + hint(tr("""
**Indice 2.**

- Après le réglage, relisez les deux valeurs avec `sysctl`, sans `-w`.
- Un seul des deux réglages ne protège pas : `m1` accepte la redirection dès que `all` **ou** `eth0`
  vaut 1.
- Le réglage se fait sur `m1`, la victime, pas sur `router`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1` :

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
sysctl net.ipv4.conf.all.accept_redirects net.ipv4.conf.eth0.accept_redirects
ip route get {ext1}
```

Les deux valeurs doivent être `0`, et la route vers `ext1` passer `via` l'adresse de `router`.
""").format(ext1=d.ips.ext1.ip), level=3)
            + instructor(tr("""
**Solution.**
```
{cmds}```
`accept_redirects=0` (sur `all` **et** `eth0`) fait ignorer les redirections ICMP : la redirection
forgée par la sonde (« pour `{ext1}`, passe par `{decoy}` ») laisse `ip route get {ext1}` sur
`via {gw_ip}`. Une règle `nftables` `icmp type redirect drop` dans une chaîne `input` a le même
effet (l'élément `redirect_ignored` la compte, `redirect_hardened` ne lit que le sysctl).
""").format(cmds=_lines(self.net_scheme.cmds_harden_redirect()), ext1=d.ips.ext1.ip,
                    decoy=decoy_ip, gw_ip=gw_ip)),
        )
        self.add_grade_element(
            title=no_tr("redirect_hardened"), max_grade=6, grade_part=part8,
            grade=6 * int(redirect_hardened),
            description=tr("m1 ignore les redirections ICMP (accept_redirects=0 sur all et eth0)"),
        )
        self.add_grade_element(
            title=no_tr("redirect_ignored"), max_grade=6, grade_part=part8,
            grade=6 * int(redirect_ignored),
            description=tr("m1 ignore la redirection ICMP forgée par la sonde (sa route vers ext1 passe toujours par la passerelle)"),
        )

        q_redir_answers = {"attack": "reroute", "parade": "accept_redirects"}
        qr = self.question_form(
            section=self.section(0),
            title=tr("Redirection ICMP : comprendre et parer"),
            hash="9e1d15b7d422f982",
            description=shuffled_choices(tr("""
- que permet une redirection ICMP forgée ? @@{attack:>détourner une route de la victime vers l'attaquant>>>reroute|chiffrer le trafic>>>crypto|scanner les ports>>>scan}@@
- quel paramètre durcit la victime ? @@{parade:>net.ipv4.conf.*.accept_redirects=0>>>accept_redirects|ip_forward=1>>>forward|arp_accept=1>>>arp}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** Le début de la section @@ref:icmp-redirect@@ dit à quoi sert une redirection et ce qu'en
fait un attaquant ; son paragraphe « Parade » nomme le paramètre.
"""))
            + hint(tr("""
**Indice 2.**

- Une redirection acceptée se voit dans `ip route get` : demandez-vous quel mot de sa réponse elle
  change.
- Pour le paramètre, cherchez lequel décide de ce que `m1` fait d'une redirection reçue.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1` :

```
ip route get {ext1}
```

L'adresse après `via` est ce qu'une redirection forgée remplace : cherchez, au dernier paragraphe de la
section @@ref:icmp-redirect@@, par quoi. Le paramètre est celui que vous avez réglé à la question
précédente.
""").format(ext1=d.ips.ext1.ip), level=3)
            + instructor(tr("""
**Solution.** Une redirection ICMP forgée (type 5, source = la vraie passerelle) détourne une route
de la victime vers l'attaquant. On s'en protège avec `accept_redirects=0` sur `all` **et** sur
l'interface (`secure_redirects`, activé par défaut, ne joue pas tant que `shared_media` vaut 1, sa
valeur par défaut). Question évaluée par le formulaire.
""")),
            cheat_answers={"final": q_redir_answers, "solve_part8": q_redir_answers},
        )
        self.add_grade_element(
            title=no_tr("q_icmp_redirect"), max_grade=6, grade_part=part8, scope=params.EXO_EVAL_SCOPE,
            grade=3 * int(_norm(qr.get("attack")) == "reroute") + 3 * int(_norm(qr.get("parade")) == "accept_redirects"),
            description=tr("redirection ICMP : détourne une route ; parade = accept_redirects=0"),
        )


_TRANSLATIONS = {'en': {
    "Partie 1 : solution (le formulaire de la reconnaissance)": "Part 1: solution (the form of the reconnaissance)",
    "Partie 2 : solution (les formulaires sur ARP)": "Part 2: solution (the forms on ARP)",
    "Partie 3 : solution (les formulaires sur l'empoisonnement)": "Part 3: solution (the forms on the poisoning)",
    "Partie 4 : solution (le filtre nftables arp sur m1)": "Part 4: solution (the nftables arp filter on m1)",
    "Partie 5 : solution (l'entrée permanente de la passerelle sur m1)": "Part 5: solution (the permanent entry of the gateway on m1)",
    "Partie 6 : solution (arpwatch sur router)": "Part 6: solution (arpwatch on router)",
    "Partie 7 : solution (le serveur DHCP pirate sur mx)": "Part 7: solution (the rogue DHCP server on mx)",
    "Partie 8 : solution (accept_redirects=0 sur m1)": "Part 8: solution (accept_redirects=0 on m1)",
    "Solution complète : toutes les parties": "Complete solution: every part",
    "Attaques LAN : ARP, homme du milieu, DHCP pirate, redirect ICMP et parades": "LAN attacks: ARP, MITM, rogue DHCP, ICMP redirect and defences",
    """**Adresses IP des réseaux :**
""": """**IP addresses of the networks:**
""",
    """@@{ip_choice:>Aléatoires, propres à cette instance>>>random|Celles du sujet : 192.168.1.0/24 (et 10.10.10.0/24 pour l'extérieur)>>>fixed}@@

""": """@@{ip_choice:>Random, specific to this instance>>>random|Those of the handout: 192.168.1.0/24 (and 10.10.10.0/24 for the outside)>>>fixed}@@

""",
    """Les numéros de machine sont les mêmes dans les deux cas (`m1` = `.1`, `mx` = `.3`, `router` = `.254`...), sauf celui de `pc`.

""": """The machine numbers are the same in both cases (`m1` = `.1`, `mx` = `.3`, `router` = `.254`...), except that of `pc`.

""",
    "Démarrer le projet": "Start the project",
    """**Sommaire**
""": """**Contents**
""",
    "Reconnaissance du réseau local": "Reconnaissance of the local network",
    """

Avant d'attaquer, l'intrus **cartographie** le réseau local : quelles machines sont présentes et
à quelles adresses. Sur un segment Ethernet, le plus simple est un **balayage ARP** : on émet une
requête ARP pour chaque adresse du préfixe et toute machine présente répond. `nmap` le fait avec
l'option `-sn` (*ping scan* : pas de scan de ports) :

```
nmap -sn RÉSEAU/PRÉFIXE          # p.ex. nmap -sn 192.0.2.0/24
```

Chaque machine vivante est listée avec son adresse IP **et son adresse MAC** (lue dans la réponse
ARP). ARP « fuite » donc la liste des machines du réseau : impossible de s'y cacher. On lit aussi
le voisinage déjà appris avec `ip neigh`.
""": """

Before attacking, the intruder **maps** the local network: which machines are present and at
which addresses. On an Ethernet segment, the simplest way is an **ARP sweep**: an ARP request is
sent for every address of the prefix and every machine present answers. `nmap` does this with
the `-sn` option (*ping scan*: no port scan):

```
nmap -sn NETWORK/PREFIX          # e.g. nmap -sn 192.0.2.0/24
```

Every live machine is listed with its IP address **and its MAC address** (read from the ARP
reply). ARP therefore "leaks" the list of the machines of the network: there is no hiding from it.
The neighbours already learnt are also shown by `ip neigh`.
""",
    "Le protocole ARP": "The ARP protocol",
    """

Sur un réseau local (un domaine de diffusion Ethernet), une machine qui veut envoyer un paquet
IP à une adresse du même réseau doit connaître l'**adresse MAC** (48 bits, `02:53:52:0a:0b:0c`)
correspondant à cette adresse IP. C'est le rôle d'**ARP** (*Address Resolution Protocol*,
[RFC 826](https://www.rfc-editor.org/rfc/rfc826)) :

- la machine émet une **requête ARP** en **diffusion** (adresse MAC de destination
  `ff:ff:ff:ff:ff:ff`) : « qui a l'adresse IP `X` ? dites-le à `Y` » (*who-has X tell Y*).
  Toutes les machines du réseau la reçoivent ;
- la machine qui possède `X` répond par une **réponse ARP** en **unicast** (directement à `Y`) :
  « `X` est à telle adresse MAC » ;
- `Y` range alors le couple `(IP, MAC)` dans son **cache ARP** (ou *table de voisinage*,
  `ip neigh`) pour ne pas refaire la résolution à chaque paquet. Au bout de quelques dizaines de
  secondes, une entrée passe à l'état `STALE` : elle reste dans le cache et sert encore, mais le
  noyau vérifie l'adresse MAC quand il l'utilise de nouveau.

Pour joindre une machine d'un **autre** réseau, on ne résout pas son adresse : on envoie le
paquet à la **passerelle** (le `router`), donc on résout l'adresse MAC de la passerelle.

Commandes utiles : `ip neigh` (afficher le cache), `ip neigh flush all` (le vider),
`ip -br link` / `ip link` (les adresses MAC des interfaces locales).
""": """

On a local network (an Ethernet broadcast domain), a machine that wants to send an IP packet to
an address of the same network must know the **MAC address** (48 bits, `02:53:52:0a:0b:0c`)
matching that IP address. This is the job of **ARP** (*Address Resolution Protocol*,
[RFC 826](https://www.rfc-editor.org/rfc/rfc826)):

- the machine sends an **ARP request** as a **broadcast** (destination MAC address
  `ff:ff:ff:ff:ff:ff`): "who has the IP address `X`? tell `Y`" (*who-has X tell Y*).
  Every machine of the network receives it;
- the machine that owns `X` answers with an **ARP reply** in **unicast** (directly to `Y`):
  "`X` is at such and such MAC address";
- `Y` then stores the pair `(IP, MAC)` in its **ARP cache** (or *neighbour table*,
  `ip neigh`) so as not to resolve the address again for every packet. After a few tens of seconds
  an entry goes to the `STALE` state: it stays in the cache and is still used, but the kernel
  checks the MAC address when it uses it again.

To reach a machine of **another** network, its address is not resolved: the packet is sent to
the **gateway** (the `router`), so it is the MAC address of the gateway that is resolved.

Useful commands: `ip neigh` (show the cache), `ip neigh flush all` (empty it),
`ip -br link` / `ip link` (the MAC addresses of the local interfaces).
""",
    "Format d'une trame ARP": "Format of an ARP frame",
    """

Une trame Ethernet porte une adresse MAC de **destination**, une adresse MAC **source**, un
**type** (`0x0800` pour IPv4, `0x0806` pour ARP) et des données. Quand le type vaut `0x0806`, les
données sont un message ARP qui contient notamment :

- une **opération** : `1` = requête (*request*), `2` = réponse (*reply*) ;
- l'adresse MAC et l'adresse IP de l'**émetteur** (*sender*) ;
- l'adresse MAC et l'adresse IP de la **cible** (*target*).

Point essentiel : **c'est le couple (IP émetteur, MAC émetteur) du message ARP qui alimente le
cache** du destinataire, indépendamment des adresses de l'en-tête Ethernet.

On lit les trames avec `tshark -i eth0 -V` (option `-V` : détail) ou `tcpdump -e -n arp`.
""": """

An Ethernet frame carries a **destination** MAC address, a **source** MAC address, a
**type** (`0x0800` for IPv4, `0x0806` for ARP) and data. When the type is `0x0806`, the data
is an ARP message which contains in particular:

- an **operation**: `1` = request, `2` = reply;
- the MAC address and the IP address of the **sender**;
- the MAC address and the IP address of the **target**.

The key point: **it is the pair (sender IP, sender MAC) of the ARP message that feeds the
cache** of the recipient, whatever the addresses of the Ethernet header.

Frames are read with `tshark -i eth0 -V` (option `-V`: details) or `tcpdump -e -n arp`.
""",
    "Pourquoi ARP est vulnérable": "Why ARP is vulnerable",
    """

ARP est un protocole **sans état** et **sans authentification** : une machine qui reçoit une
réponse ARP la **croit sur parole** et met son cache à jour, même si elle n'avait rien demandé
(réponse **non sollicitée**). Rien ne prouve que l'émetteur possède réellement
l'adresse IP qu'il annonce.

Un attaquant du réseau local peut donc envoyer de fausses réponses associant l'adresse IP d'une
autre machine (par exemple la **passerelle**) à **sa propre** adresse MAC. Le cache de la victime
est alors « empoisonné » : voir la section @@ref:poisoning@@.
""": """

ARP is a **stateless** protocol **without authentication**: a machine that receives an ARP
reply **takes it at its word** and updates its cache, even if it had asked for nothing
(an **unsolicited** reply). Nothing proves that the sender really owns the IP
address it announces.

An attacker on the local network can therefore send false replies associating the IP address of
another machine (for instance the **gateway**) with **its own** MAC address. The victim's cache
is then "poisoned": see section @@ref:poisoning@@.
""",
    "L'empoisonnement du cache ARP": "ARP cache poisoning",
    """

L'**empoisonnement du cache ARP** (*ARP cache poisoning* ou *ARP spoofing*) consiste, pour
l'attaquant, à envoyer à la victime des réponses ARP forgées : « l'adresse IP de la passerelle
est à **mon** adresse MAC ». La victime range ce faux couple dans son cache et envoie désormais
vers l'attaquant tout le trafic destiné à la passerelle.

L'attaquant empoisonne généralement **les deux** extrémités (la victime *et* la passerelle) et
**relaie** le trafic entre elles : il se place ainsi en **homme du milieu** (*man-in-the-middle*)
et peut observer ou modifier ce trafic, alors même qu'un switch empêche normalement d'écouter les
échanges unicast des autres. `ettercap` réexpédie lui-même les paquets : il coupe même le routage
du noyau (`ip_forward`) le temps de l'attaque, et le rétablit en s'arrêtant.

L'outil `ettercap` automatise l'attaque :

```
ettercap -T -q -i eth0 -M arp:remote /IP_PASSERELLE// /IP_VICTIME//
```

Un switch n'y change rien : les fausses réponses sont des trames unicast adressées directement à
la victime. Pour s'en protéger, on ne peut pas faire confiance au réseau : il faut agir sur la
victime (sections @@ref:protection-filter@@ et @@ref:protection-static@@) ou surveiller
(section @@ref:monitoring@@).
""": """

**ARP cache poisoning** (or *ARP spoofing*) means that the attacker sends the victim forged ARP
replies: "the IP address of the gateway is at **my** MAC address". The victim stores this false
pair in its cache and from then on sends the attacker all the traffic meant for the gateway.

The attacker usually poisons **both** ends (the victim *and* the gateway) and **relays** the
traffic between them: it thus becomes a **man in the middle** (*man-in-the-middle*) and can watch
or modify that traffic, even though a switch normally prevents listening to the unicast exchanges
of the others. `ettercap` forwards the packets itself: it even turns the kernel's routing
(`ip_forward`) off for the time of the attack, and puts it back when it stops.

The `ettercap` tool automates the attack:

```
ettercap -T -q -i eth0 -M arp:remote /GATEWAY_IP// /VICTIM_IP//
```

A switch changes nothing: the false replies are unicast frames addressed directly to the victim.
To protect against it, the network cannot be trusted: one must act on the victim (sections
@@ref:protection-filter@@ and @@ref:protection-static@@) or monitor (section
@@ref:monitoring@@).
""",
    "Ce que permet l'homme du milieu": "What the man in the middle gains",
    """

Une fois en homme du milieu, l'attaquant **relaie** le trafic de la victime : il le voit passer et
peut le lire ou le modifier. Deux conséquences typiques :

- **Écoute du trafic en clair.** Tout ce qui n'est pas chiffré (HTTP, DNS, un mot de passe envoyé
  en clair...) est lisible par l'attaquant avec `tcpdump`/`tshark` sur sa machine. Dans la
  maquette, `ext1` répond à une requête HTTP par un écho qui indique notamment l'adresse du
  **client vue par le serveur** : pendant l'attaque, elle reste celle de `m1`. L'homme du milieu
  est **transparent** : il relaie les paquets sans toucher aux adresses IP, et ni la victime ni le
  serveur ne voient de différence. C'est sur `mx` qu'on voit l'attaque : `tcpdump` y affiche la
  requête HTTP en clair, chaque paquet deux fois (reçu de `m1`, puis réexpédié vers la passerelle).
- **Usurpation DNS (*DNS spoofing*).** L'attaquant, qui voit les requêtes DNS de la victime, peut
  forger de fausses réponses : « `{web}` est à **mon** adresse ». La victime se connecte alors au
  serveur de l'attaquant en croyant aller sur le vrai site. `ettercap` automatise cela
  (greffon `dns_spoof`).

La parade n'est pas sur le réseau local mais dans les **protocoles** : avec **HTTPS** ou **SSH**,
l'attaquant relaie des octets chiffrés qu'il ne peut ni lire ni falsifier (le certificat du serveur
l'authentifie), et **DNSSEC** signe les réponses DNS. C'est pourquoi on chiffre de bout en bout.
""": """

Once in the middle, the attacker **relays** the victim's traffic: it sees it go through and can
read or modify it. Two typical consequences:

- **Sniffing cleartext traffic.** Everything that is not encrypted (HTTP, DNS, a password sent
  in clear...) can be read by the attacker with `tcpdump`/`tshark` on its machine. In the lab,
  `ext1` answers an HTTP request with an echo which gives in particular the address of the
  **client as seen by the server**: during the attack, it stays that of `m1`. The man in the
  middle is **transparent**: it relays the packets without touching the IP addresses, and neither
  the victim nor the server sees a difference. The attack shows on `mx`: `tcpdump` there prints the
  HTTP request in clear, each packet twice (received from `m1`, then sent on to the gateway).
- **DNS spoofing.** The attacker, who sees the victim's DNS queries, can forge false replies:
  "`{web}` is at **my** address". The victim then connects to the attacker's server believing it
  is going to the real site. `ettercap` automates this (the `dns_spoof` plugin).

The defence is not on the local network but in the **protocols**: with **HTTPS** or **SSH**, the
attacker relays encrypted bytes it can neither read nor tamper with (the server's certificate
authenticates it), and **DNSSEC** signs the DNS replies. That is why traffic is encrypted end to
end.
""",
    "Se protéger par filtrage (nftables, famille arp)": "Protecting by filtering (nftables, arp family)",
    """

`nftables` possède une famille **`arp`** dédiée aux paquets ARP, avec un crochet (*hook*)
`input` pour les paquets ARP reçus par la machine. On peut y **n'accepter les réponses ARP que
de la passerelle** et jeter tout le reste — l'équivalent moderne de l'ancien `arptables`.

Le filtre s'écrit dans le fichier `/etc/nftables.conf` :

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {
    chain input {
        type filter hook input priority 0; policy drop;
        arp saddr ether MAC_DE_LA_PASSERELLE accept
    }
}
```

La table `arp filter` contient une chaîne `input` dont la politique par défaut est **`drop`** ; la
règle de cette chaîne accepte l'ARP dont l'adresse MAC émettrice est celle de la passerelle. En tête
du fichier, `flush ruleset` vide le jeu de règles en place : recharger le fichier remplace le filtre,
au lieu d'y ajouter ses règles une seconde fois.

```
nft -c -f /etc/nftables.conf      # vérifie le fichier sans rien changer
nft -f /etc/nftables.conf         # le charge
nft list table arp filter         # affiche la table chargée
```

**Effet de bord à connaître** : avec une politique aussi stricte, `m1` ne traite plus les
requêtes ARP des *autres* machines du réseau (seule la passerelle est acceptée). `m1` ne répond
donc plus à un `ping` venant de `m2` : c'est le prix d'un filtrage « passerelle seulement ». On
l'élargit en acceptant explicitement les MAC des machines légitimes.
""": """

`nftables` has an **`arp`** family dedicated to ARP packets, with an `input` *hook* for the ARP
packets received by the machine. There one can **accept ARP replies from the gateway only** and
drop everything else — the modern equivalent of the old `arptables`.

The filter is written in the file `/etc/nftables.conf`:

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {
    chain input {
        type filter hook input priority 0; policy drop;
        arp saddr ether GATEWAY_MAC accept
    }
}
```

The `arp filter` table contains an `input` chain whose default policy is **`drop`**; the rule of this
chain accepts ARP whose sender MAC address is that of the gateway. At the top of the file,
`flush ruleset` empties the ruleset in place: reloading the file replaces the filter, instead of adding
its rules a second time.

```
nft -c -f /etc/nftables.conf      # checks the file without changing anything
nft -f /etc/nftables.conf         # loads it
nft list table arp filter         # displays the loaded table
```

**A side effect to know about**: with such a strict policy, `m1` no longer processes the ARP
requests of the *other* machines of the network (only the gateway is accepted). `m1` therefore
no longer answers a `ping` from `m2`: that is the price of "gateway only" filtering. It is
widened by explicitly accepting the MACs of the legitimate machines.
""",
    "Entrées ARP statiques": "Static ARP entries",
    """

Une autre parade, complémentaire, consiste à figer le couple `(IP, MAC)` de la passerelle dans
une entrée **permanente** du cache :

```
ip neigh replace IP_PASSERELLE lladdr MAC_DE_LA_PASSERELLE nud permanent dev eth0
```

Une entrée `PERMANENT` n'est **jamais** modifiée par une réponse ARP, forgée ou non : la victime
ignore purement et simplement l'empoisonnement pour cette adresse. L'inconvénient est la
maintenance (il faut mettre à jour l'entrée si la passerelle change de carte). On vérifie l'état
d'une entrée avec `ip neigh` (colonne `PERMANENT`, `REACHABLE`, `STALE`...).
""": """

Another, complementary defence is to freeze the pair `(IP, MAC)` of the gateway in a
**permanent** entry of the cache:

```
ip neigh replace GATEWAY_IP lladdr GATEWAY_MAC nud permanent dev eth0
```

A `PERMANENT` entry is **never** modified by an ARP reply, forged or not: the victim simply
ignores the poisoning for that address. The drawback is maintenance (the entry must be updated
if the gateway changes its network card). The state of an entry is checked with `ip neigh`
(column `PERMANENT`, `REACHABLE`, `STALE`...).
""",
    "Durcir le noyau : les paramètres ARP": "Hardening the kernel: the ARP parameters",
    """

Le noyau Linux expose des paramètres (`sysctl`, sous `/proc/sys/net/ipv4/conf/`) qui influent sur
le comportement d'ARP :

- **`arp_accept`** (0 par défaut) : à 0, une réponse ARP non sollicitée ne **crée** pas d'entrée
  pour une IP inconnue. Attention : elle **met quand même à jour** une entrée **déjà présente** —
  c'est pourquoi l'empoisonnement fonctionne dès que la victime a résolu la passerelle une fois, et
  pourquoi aucun `sysctl` ne remplace à lui seul l'entrée statique ou le filtrage.
- **`arp_ignore`** / **`arp_announce`** : contrôlent à quelles requêtes la machine répond et quelle
  adresse source elle annonce (utile sur une machine multi-interfaces).
- **`drop_gratuitous_arp`** (noyaux récents) : à 1, ignore les *gratuitous ARP*, c'est-à-dire les
  trames dont l'adresse IP émettrice est aussi l'adresse IP cible. Une réponse forgée adressée à la
  victime n'en est pas une : ce réglage ne l'arrête pas.

À retenir : ces réglages **durcissent** la machine mais ne suffisent pas ; la protection sûre d'une
adresse reste l'entrée **statique** (section @@ref:protection-static@@) ou le **filtrage**
(section @@ref:protection-filter@@). On lit un paramètre avec
`cat /proc/sys/net/ipv4/conf/eth0/arp_accept` et on le règle avec `sysctl -w`.

**Et côté commutateur ?** Le filtre et l'entrée statique protègent une seule machine, et se règlent sur
chacune. Un commutateur administrable peut protéger tout le réseau : avec l'**inspection ARP dynamique**
(*dynamic ARP inspection*, DAI), il n'accepte sur chaque port que les réponses ARP dont le couple
`(IP, MAC)` est celui de la machine branchée là, configuré ou appris des échanges DHCP
(section @@ref:rogue-dhcp@@). C'est le sujet du TP « Attaques et parades sur les switchs ».
""": """

The Linux kernel exposes parameters (`sysctl`, under `/proc/sys/net/ipv4/conf/`) that affect the
behaviour of ARP:

- **`arp_accept`** (0 by default): at 0, an unsolicited ARP reply does not **create** an entry
  for an unknown IP. Beware: it **still updates** an entry **already present** —
  which is why poisoning works as soon as the victim has resolved the gateway once, and why no
  `sysctl` alone replaces the static entry or the filtering.
- **`arp_ignore`** / **`arp_announce`**: control which requests the machine answers and which
  source address it announces (useful on a machine with several interfaces).
- **`drop_gratuitous_arp`** (recent kernels): at 1, ignores *gratuitous ARP*, that is the frames whose
  sender IP address is also the target IP address. A forged reply addressed to the victim is not one:
  this setting does not stop it.

To remember: these settings **harden** the machine but are not enough; the safe protection of an
address remains the **static** entry (section @@ref:protection-static@@) or **filtering**
(section @@ref:protection-filter@@). A parameter is read with
`cat /proc/sys/net/ipv4/conf/eth0/arp_accept` and set with `sysctl -w`.

**And on the switch side?** The filter and the static entry protect a single machine, and are set on
each one. A managed switch can protect the whole network: with **dynamic ARP inspection** (DAI), it
accepts on each port only the ARP replies whose `(IP, MAC)` pair is that of the machine plugged in
there, configured or learned from the DHCP exchanges (section @@ref:rogue-dhcp@@). This is the subject
of the lab "Switch attacks and defences".
""",
    "Surveiller et détecter : arpwatch": "Monitoring and detecting: arpwatch",
    """

`arpwatch` est un démon qui observe les couples `(IP, MAC)` d'un réseau et signale les
**changements** : nouvelle machine (`new station`), adresse MAC changée pour une IP connue
(`changed ethernet address`), ou va-et-vient rapide entre deux MAC pour une même IP
(`flip flop`) — la signature typique d'une attaque en cours.

```
touch /var/lib/arpwatch/arp.dat      # son fichier de données, à créer une fois
arpwatch -d -i eth0
```

`arpwatch` enregistre les couples vus dans `/var/lib/arpwatch/arp.dat` : si ce fichier n'existe
pas, il s'arrête aussitôt, **sans aucun message** (code de retour 1). L'option `-d` (*debug*) le
garde au premier plan et affiche les alertes directement au terminal au lieu de les envoyer par
courrier ; pendant une attaque, chaque paquet forgé qu'il voit y ajoute une ligne
`ethernet mismatch`. Sur un cache, l'attaque se repère aussi à l'œil : l'IP de la passerelle pointe soudain
vers une adresse MAC inhabituelle (celle de l'attaquant), parfois celle d'une autre machine du
réseau.
""": """

`arpwatch` is a daemon that watches the pairs `(IP, MAC)` of a network and reports the
**changes**: a new machine (`new station`), a changed MAC address for a known IP
(`changed ethernet address`), or a quick back and forth between two MACs for the same IP
(`flip flop`) — the typical signature of an attack in progress.

```
touch /var/lib/arpwatch/arp.dat      # its data file, to create once
arpwatch -d -i eth0
```

`arpwatch` records the pairs it sees in `/var/lib/arpwatch/arp.dat`: when that file does not
exist, it stops at once, **without any message** (exit status 1). The `-d` option (*debug*) keeps
it in the foreground and prints the alerts directly to the terminal instead of sending them by
mail; during an attack, each forged packet it sees adds an `ethernet mismatch` line. In a cache, the attack can also be spotted by eye: the IP of the gateway suddenly points
to an unusual MAC address (the attacker's), sometimes that of another machine of the network.
""",
    "Un autre vecteur : le serveur DHCP pirate": "Another vector: the rogue DHCP server",
    """

L'empoisonnement ARP n'est pas le seul moyen de se placer en homme du milieu. Un poste qui obtient
sa configuration par **DHCP** (`pc` dans la maquette) demande en diffusion « qui me configure ? » ;
**n'importe quelle** machine du réseau peut répondre. Un attaquant lance alors un **serveur DHCP
pirate** qui s'annonce comme **passerelle** (option 3) et comme **DNS** (option 6). Si sa réponse
arrive la première, la victime route tout son trafic vers l'attaquant — **sans aucune trame ARP
forgée**. Une entrée ARP statique ou un filtre `arp` ne protègent donc en **rien** contre ce
vecteur : c'est l'argument de la **défense en profondeur**.

```
# sur l'attaquant (mx), un dnsmasq pirate qui s'annonce passerelle :
dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping --dhcp-authoritative \\
        --dhcp-range=<plage> --dhcp-option=3,<IP_DE_MX> --dhcp-option=6,<IP_DE_MX>
```

**Détection.** Sur un réseau sain, il ne doit y avoir **qu'un** serveur DHCP. On détecte un
intrus en envoyant une requête DHCP et en comptant les serveurs qui répondent (chaque réponse
porte l'adresse du serveur, *server identifier*). C'est ce que fait la sonde cachée de
l'évaluation ; à la main, `nmap --script broadcast-dhcp-discover -e eth0` diffuse une requête
DHCP et liste chaque réponse avec son *Server Identifier* et la passerelle annoncée (*Router*).
**Parade** côté réseau : le ***DHCP snooping*** du commutateur (il n'accepte les
réponses DHCP que sur le port du serveur légitime) ; c'est une fonction du commutateur, pas de l'hôte.
""": """

ARP poisoning is not the only way to become a man in the middle. A host that gets its
configuration by **DHCP** (`pc` in the lab) asks by broadcast "who configures me?";
**any** machine of the network can answer. An attacker then runs a **rogue DHCP server** that
announces itself as the **gateway** (option 3) and as the **DNS** server (option 6). If its reply
arrives first, the victim routes all its traffic to the attacker — **without a single forged ARP
frame**. A static ARP entry or an `arp` filter therefore protects **in no way** against this
vector: this is the argument for **defence in depth**.

```
# on the attacker (mx), a rogue dnsmasq announcing itself as the gateway:
dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping --dhcp-authoritative \\
        --dhcp-range=<range> --dhcp-option=3,<MX_IP> --dhcp-option=6,<MX_IP>
```

**Detection.** On a healthy network there must be **only one** DHCP server. An intruder is
detected by sending a DHCP request and counting the servers that answer (each reply carries the
address of its server, the *server identifier*). This is what the hidden probe of the evaluation
does; by hand, `nmap --script broadcast-dhcp-discover -e eth0` broadcasts a DHCP request and
lists each reply with its *Server Identifier* and the gateway it announces (*Router*).
**Defence** on the network side: the ***DHCP snooping*** of the switch (it accepts DHCP
replies only on the port of the legitimate server); this is a function of the switch, not of the
host.
""",
    "Un autre vecteur : la redirection ICMP": "Another vector: the ICMP redirect",
    """

Troisième vecteur : la **redirection ICMP** (*ICMP redirect*, type 5). Une passerelle peut
légitimement dire à un hôte « pour cette destination, passe plutôt par telle autre passerelle du
même réseau ». Un attaquant peut **forger** un tel message (en se faisant passer pour la vraie
passerelle) pour détourner une route de la victime vers lui.

**Parade**, côté hôte, par `sysctl` :

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
```

`accept_redirects=0` fait **ignorer** les redirections ICMP reçues. Il faut le mettre sur `all`
**et** sur l'interface : sur une machine qui ne route pas, une redirection est acceptée dès que
l'un des deux vaut 1. `secure_redirects` (n'accepter que les redirections vers une passerelle par
défaut déjà connue) ne joue que si `shared_media` vaut 0 ; or `shared_media` vaut 1 par défaut :
avec les réglages par défaut, Linux accepte une redirection vers n'importe quelle adresse du
réseau, pourvu qu'il connaisse déjà l'adresse MAC de cette nouvelle passerelle (sinon il la
résout et ignore le message). On peut aussi jeter ces messages avec `nftables`
(`icmp type redirect drop` dans une chaîne `input`). Écrivez alors la règle dans `/etc/nftables.conf` :
tapée à la main, elle disparaît au prochain chargement de ce fichier, qui commence par `flush ruleset`.

Une redirection acceptée se voit avec `ip route get DESTINATION` (`via NOUVELLE_PASSERELLE`, suivi
de `cache <redirected>`) ; elle expire au bout de 5 minutes, et `ip route flush cache` l'efface.
""": """

Third vector: the **ICMP redirect** (type 5). A gateway may legitimately tell a host "for this
destination, rather go through this other gateway of the same network". An attacker can
**forge** such a message (posing as the real gateway) to divert a route of the victim to itself.

**Defence**, on the host side, with `sysctl`:

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
```

`accept_redirects=0` makes the host **ignore** the ICMP redirects it receives. It must be set on
`all` **and** on the interface: on a machine that does not route, a redirect is accepted as soon
as one of the two is 1. `secure_redirects` (accept only redirects to a default gateway already
known) applies only when `shared_media` is 0; but `shared_media` is 1 by default: with the default
settings, Linux accepts a redirect to any address of the network, provided it already knows the
MAC address of that new gateway (otherwise it resolves it and ignores the message). These
messages can also be dropped with `nftables` (`icmp type redirect drop` in an `input` chain). Then write
the rule in `/etc/nftables.conf`: typed by hand, it disappears the next time that file is loaded, since
it starts with `flush ruleset`.

An accepted redirect shows in `ip route get DESTINATION` (`via NEW_GATEWAY`, followed by
`cache <redirected>`); it expires after 5 minutes, and `ip route flush cache` removes it.
""",
    "Mémo des commandes": "Command summary",
    """

| but | commande |
|-----|----------|
| reconnaissance du réseau | `nmap -sn RÉSEAU/PRÉFIXE` |
| cache ARP (table de voisinage) | `ip neigh`, `ip neigh flush all` |
| entrée statique permanente | `ip neigh replace IP lladdr MAC nud permanent dev eth0` |
| adresses MAC locales | `ip -br link`, `ip link` |
| capturer l'ARP / le trafic | `tshark -i eth0 -V`, `tcpdump -e -n arp`, `tcpdump -n -i eth0` |
| attaque (homme du milieu) | `ettercap -T -q -i eth0 -M arp:remote /PASSERELLE// /VICTIME//` |
| filtrage ARP (nftables) | `nft -c -f /etc/nftables.conf` (vérifier), `nft -f /etc/nftables.conf` (charger), `nft list table arp filter` (afficher) |
| le même filtre, commande par commande | `nft add table arp filter`, `nft 'add chain arp filter input { type filter hook input priority 0; policy drop; }'`, `nft add rule arp filter input arp saddr ether MAC accept` |
| paramètres ARP (sysctl) | `cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, `sysctl -w net.ipv4.conf.eth0.arp_accept=0` |
| surveillance | `touch /var/lib/arpwatch/arp.dat`, `arpwatch -d -i eth0` |
| client DHCP | `dhclient -v eth0`, `cat /var/lib/dhcp/dhclient.leases` |
| serveurs DHCP qui répondent | `nmap --script broadcast-dhcp-discover -e eth0` |
| serveur DHCP pirate | `dnsmasq --conf-file=/dev/null -i eth0 --bind-interfaces --no-ping --dhcp-authoritative --dhcp-range=A,B --dhcp-option=3,IP --dhcp-option=6,IP` |
| durcir les redirections ICMP | `sysctl -w net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.eth0.accept_redirects=0` |
| voir une redirection acceptée | `ip route get DESTINATION`, `ip route flush cache` |
""": """

| purpose | command |
|-----|----------|
| reconnaissance of the network | `nmap -sn NETWORK/PREFIX` |
| ARP cache (neighbour table) | `ip neigh`, `ip neigh flush all` |
| permanent static entry | `ip neigh replace IP lladdr MAC nud permanent dev eth0` |
| local MAC addresses | `ip -br link`, `ip link` |
| capture ARP / the traffic | `tshark -i eth0 -V`, `tcpdump -e -n arp`, `tcpdump -n -i eth0` |
| attack (man in the middle) | `ettercap -T -q -i eth0 -M arp:remote /GATEWAY// /VICTIM//` |
| ARP filtering (nftables) | `nft -c -f /etc/nftables.conf` (check), `nft -f /etc/nftables.conf` (load), `nft list table arp filter` (display) |
| the same filter, command by command | `nft add table arp filter`, `nft 'add chain arp filter input { type filter hook input priority 0; policy drop; }'`, `nft add rule arp filter input arp saddr ether MAC accept` |
| ARP parameters (sysctl) | `cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, `sysctl -w net.ipv4.conf.eth0.arp_accept=0` |
| monitoring | `touch /var/lib/arpwatch/arp.dat`, `arpwatch -d -i eth0` |
| DHCP client | `dhclient -v eth0`, `cat /var/lib/dhcp/dhclient.leases` |
| DHCP servers that answer | `nmap --script broadcast-dhcp-discover -e eth0` |
| rogue DHCP server | `dnsmasq --conf-file=/dev/null -i eth0 --bind-interfaces --no-ping --dhcp-authoritative --dhcp-range=A,B --dhcp-option=3,IP --dhcp-option=6,IP` |
| harden against ICMP redirects | `sysctl -w net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.eth0.accept_redirects=0` |
| see an accepted redirect | `ip route get DESTINATION`, `ip route flush cache` |
""",
    """
| réseau | préfixe | machines |
|--------|---------|----------|
| `lan` (le switch `s1`) | `{lan}` | `m1` (`{m1}`, la victime), `m2` (`{m2}`), `mx` (`{mx}`, l'attaquant), `pc` (**client DHCP** : son adresse vient du serveur DHCP), `router` eth0 (`{router}`, passerelle + serveur DHCP/DNS) |
| `ext` (« l'extérieur ») | `{ext}` | `ext1` (`{ext1}`, serveur web en clair), `router` eth1 (`{router_ext}`) |
""": """
| network | prefix | machines |
|--------|---------|----------|
| `lan` (the switch `s1`) | `{lan}` | `m1` (`{m1}`, the victim), `m2` (`{m2}`), `mx` (`{mx}`, the attacker), `pc` (**DHCP client**: its address comes from the DHCP server), `router` eth0 (`{router}`, gateway + DHCP/DNS server) |
| `ext` ("the outside") | `{ext}` | `ext1` (`{ext1}`, cleartext web server), `router` eth1 (`{router_ext}`) |
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente la reconnaissance, le protocole ARP, l'attaque par
empoisonnement du cache et ce qu'elle permet (écoute, usurpation DNS), les parades (filtrage
nftables, entrées statiques, durcissement sysctl, surveillance `arpwatch`) et les **autres
vecteurs** d'homme du milieu (serveur DHCP pirate, redirection ICMP).

**La maquette** (onglet *Schéma*) : un switch `s1` relie `m1` (la victime ARP), `m2`, `mx` (votre
machine d'attaque), `pc` (un poste client DHCP) et le `router` (passerelle vers l'extérieur `ext`
où se trouve `ext1`, et **serveur DHCP + DNS** du réseau).
""": """
Read the **Informations** tab: it presents reconnaissance, the ARP protocol, the cache poisoning
attack and what it gains (sniffing, DNS spoofing), the defences (nftables filtering, static
entries, sysctl hardening, `arpwatch` monitoring) and the **other vectors** of man-in-the-middle
attacks (rogue DHCP server, ICMP redirect).

**The lab** (*Schema* tab): a switch `s1` connects `m1` (the ARP victim), `m2`, `mx` (your
attacking machine), `pc` (a DHCP client host) and the `router` (gateway to the outside `ext`
where `ext1` is, and **DHCP + DNS server** of the network).
""",
    """
Déjà en place (ne pas modifier) : les adresses ci-dessus, les routes par défaut vers le
`router`, le routage sur le `router`, les noms dans `/etc/hosts`, le **serveur DHCP + DNS** sur
le `router` (il résout `{web}` vers `ext1`) et le serveur web d'écho de `ext1`. `pc` reçoit sa
configuration par **DHCP**. Les adresses **MAC** ne sont pas données : lisez-les sur les machines
(`ip link`, `ip neigh`).

`s1` est un **switch** (commutateur), pas un concentrateur : `mx` ne voit donc pas, par défaut,
les échanges unicast entre `m1` et le `router` — c'est justement ce que l'empoisonnement ARP
permet de contourner.

Règles valables pour tout le TP :

- chaque **partie est indépendante** : la terminer donne ses points quel que soit l'état des
  autres. La configuration d'une partie terminée reste en place (l'évaluation vérifie l'état final) ;
- l'évaluation est surtout **comportementale** : une machine cachée `spy`, sur `s1`, envoie à `m1`
  une réponse ARP forgée (la passerelle à une fausse MAC) et regarde si le cache bascule, émet
  une requête DHCP pour compter les serveurs, et envoie à `m1` une redirection ICMP forgée (vers
  une adresse inutilisée du réseau, que l'évaluation ajoute un instant au cache de `m1`). Elle
  remet ensuite le cache et les routes de `m1` au propre. Vous pouvez donc voir, pendant une
  évaluation, un bref changement dans le cache de `m1` : c'est normal.
- la configuration de ce TP est volatile (`ip`, `nft`, `sysctl`, démons) : elle ne survit pas au
  redémarrage d'une machine. Le fichier `/etc/nftables.conf` de la partie 4 reste sur le disque, mais
  rien ne le charge au démarrage.
""": """
Already in place (do not modify): the addresses above, the default routes to the
`router`, routing on the `router`, the names in `/etc/hosts`, the **DHCP + DNS server** on
the `router` (it resolves `{web}` to `ext1`) and the echo web server of `ext1`. `pc` gets its
configuration by **DHCP**. The **MAC** addresses are not given: read them on the machines
(`ip link`, `ip neigh`).

`s1` is a **switch**, not a hub: by default `mx` therefore does not see the unicast exchanges
between `m1` and the `router` — which is exactly what ARP poisoning lets the attacker get
around.

Rules for the whole lab:

- every **part is independent**: completing it gives its points whatever the state of the
  others. The configuration of a completed part stays in place (the evaluation checks the final
  state);
- the evaluation is mostly **behavioural**: a hidden machine `spy`, on `s1`, sends `m1` a forged
  ARP reply (the gateway at a fake MAC) and checks whether the cache flips, sends a DHCP request
  to count the servers, and sends `m1` a forged ICMP redirect (to an unused address of the
  network, which the evaluation adds to the cache of `m1` for a moment). It then cleans up the
  cache and the routes of `m1`. So during an evaluation you may see a brief change in the cache of
  `m1`: this is normal.
- the configuration of this lab is volatile (`ip`, `nft`, `sysctl`, daemons): it does not survive the
  restart of a machine. The file `/etc/nftables.conf` of part 4 stays on the disk, but nothing loads it
  at start-up.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de
ce projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution, et il
est ré-applicable : sur `m1`, la table `arp filter` (chaîne `input`, politique `drop`, accept de la
MAC de la passerelle et de celle de `m2`), écrite dans `/etc/nftables.conf` et chargée par `nft -f`, l'entrée permanente de la passerelle et `accept_redirects=0` ; sur le
`router`, `arpwatch` ; sur `mx`, un serveur DHCP **pirate** (pour que la partie « DHCP pirate »
soit détectée). Les états `solve_part1` à `solve_part8` appliquent chacun une seule partie (avec
les réponses de ses formulaires). Le serveur DHCP+DNS légitime et le serveur web de `ext1` sont
montés dès `initial`.

Adresses MAC de cette instance : m1 `{mac_m1}`, m2 `{mac_m2}`, mx `{mac_mx}`, pc `{mac_pc}`,
router eth0 `{mac_router}`, spy (cachée) `{mac_spy}`.

L'évaluation (machine cachée `spy`) : `spy` envoie à `m1` une réponse ARP forgée annonçant
`{gw_ip}` à `{mac_spy}`, puis on lit `ip -j neigh` sur `m1` ; protégée, `m1` garde `{mac_router}`
pour `{gw_ip}` et joint toujours la passerelle. `spy` émet aussi une requête DHCP et compte les
serveurs (un pirate s'annonce passerelle ≠ `router`). Enfin, l'évaluation donne à `m1` une entrée
permanente pour une passerelle leurre `{decoy}` (adresse inutilisée, MAC de `spy`), `spy` envoie à
`m1` une redirection ICMP « pour `{ext1}`, passe par `{decoy}` » au nom de `{gw_ip}`, et
`ip route get {ext1}` dit si `m1` l'a appliquée ; l'entrée leurre et la redirection sont ensuite
effacées (`ip route flush cache`). Sont lus aussi : `nft list table arp filter`, l'état
`PERMANENT` de l'entrée `{gw_ip}`, `accept_redirects` sur `m1`, et `pgrep arpwatch` sur le
`router`. Le cache de `m1` est remis au propre en fin d'évaluation.

Vérifié en conteneur (2026-12-10, base13 1.38, noyau 6.12) : filtrage famille `arp` (`drop`
en `input` empêche la mise à jour du cache), `ettercap` (il met `ip_forward` à 0 le temps de
l'attaque et relaie lui-même ; l'écho de `ext1` montre toujours l'adresse de `m1`), `arpwatch`
(il s'arrête sans message tant que `/var/lib/arpwatch/arp.dat` n'existe pas), DHCP
légitime/pirate (`dnsmasq --no-ping`, vus tous deux par `nmap --script broadcast-dhcp-discover`)
et la redirection ICMP : acceptée avec les réglages par défaut (et avec `accept_redirects=0` sur
`all` **ou** `eth0` seulement), ignorée avec les deux à 0 ou une règle `nftables`
`icmp type redirect drop` ; le filtre `arp` de la partie 4 ne change rien à cette mesure.
""": """
**For the instructor.** Every question ends with its solution, computed for the addresses of
this project. The `final` state (*Apply Configuration* tab) applies the whole solution, and it
can be applied again: on `m1`, the `arp filter` table (`input` chain, `drop` policy, accept of
the MACs of the gateway and of `m2`), written in `/etc/nftables.conf` and loaded by `nft -f`, the permanent entry of the gateway and `accept_redirects=0`; on the
`router`, `arpwatch`; on `mx`, a **rogue** DHCP server (so that the "rogue DHCP" part is
detected). The states `solve_part1` to `solve_part8` each apply one part only (with the answers of
its forms). The legitimate DHCP+DNS server and the web server of `ext1` are set up from `initial`.

MAC addresses of this instance: m1 `{mac_m1}`, m2 `{mac_m2}`, mx `{mac_mx}`, pc `{mac_pc}`,
router eth0 `{mac_router}`, spy (hidden) `{mac_spy}`.

The evaluation (hidden machine `spy`): `spy` sends `m1` a forged ARP reply announcing
`{gw_ip}` at `{mac_spy}`, then `ip -j neigh` is read on `m1`; when protected, `m1` keeps
`{mac_router}` for `{gw_ip}` and still reaches the gateway. `spy` also sends a DHCP request and
counts the servers (a rogue one announces a gateway ≠ `router`). Last, the evaluation gives `m1`
a permanent entry for a decoy gateway `{decoy}` (an unused address, the MAC of `spy`), `spy` sends
`m1` an ICMP redirect "for `{ext1}`, go through `{decoy}`" on behalf of `{gw_ip}`, and
`ip route get {ext1}` tells whether `m1` applied it; the decoy entry and the redirect are then
removed (`ip route flush cache`). Also read: `nft list table arp filter`, the `PERMANENT` state of
the entry `{gw_ip}`, `accept_redirects` on `m1`, and `pgrep arpwatch` on the `router`. The cache
of `m1` is cleaned up at the end of the evaluation.

Checked in containers (2026-12-10, base13 1.38, kernel 6.12): `arp` family filtering (`drop`
in `input` prevents the cache update), `ettercap` (it sets `ip_forward` to 0 for the time of the
attack and relays the packets itself; the echo of `ext1` still shows the address of `m1`),
`arpwatch` (it stops without a message as long as `/var/lib/arpwatch/arp.dat` does not exist),
legitimate and rogue DHCP (`dnsmasq --no-ping`, both seen by `nmap --script
broadcast-dhcp-discover`) and the ICMP redirect: accepted with the default settings (and with
`accept_redirects=0` on `all` **or** `eth0` only), ignored with both at 0 or an `nftables` rule
`icmp type redirect drop`; the `arp` filter of part 4 changes nothing to this check.
""",
    "Partie 1 — Reconnaissance du réseau": "Part 1 — Reconnaissance of the network",
    "Balayer le réseau local": "Sweeping the local network",
    """
Depuis `mx`, cartographiez le réseau local (section @@ref:recon@@) :

```
nmap -sn {net}
```

La commande liste les machines vivantes avec leur IP et leur MAC.
""": """
From `mx`, map the local network (section @@ref:recon@@):

```
nmap -sn {net}
```

The command lists the live machines with their IP and their MAC.
""",
    """
**Indice 1.** Ce que fait `nmap -sn` et ce qu'il affiche pour chaque machine est décrit dans la
section @@ref:recon@@.
""": """
**Hint 1.** What `nmap -sn` does and what it displays for each machine is described in section
@@ref:recon@@.
""",
    """
**Indice 2.**

- `nmap` affiche plusieurs lignes par machine : son nom et son adresse IP sont sur la ligne
  `Nmap scan report for`, son adresse MAC sur la ligne `MAC Address`.
- `mx` se liste elle-même, sans ligne `MAC Address`.
- L'adresse de `pc` n'est pas dans le tableau de la première question : si un nom manque dans la sortie,
  trouvez-la par élimination.
""": """
**Hint 2.**

- `nmap` displays several lines per machine: its name and its IP address are on the line
  `Nmap scan report for`, its MAC address on the line `MAC Address`.
- `mx` lists itself, without a `MAC Address` line.
- The address of `pc` is not in the table of the first question: if a name is missing in the output,
  find it by elimination.
""",
    """
**Indice 3.** Sur `mx` :

```
nmap -sn {net} | grep 'scan report'
```

Chaque ligne donne un nom, puis l'adresse entre parenthèses : prenez celle de `pc`. Les autres (`m1`,
`m2`, `mx` et `router`) sont dans le tableau de la première question.
""": """
**Hint 3.** On `mx`:

```
nmap -sn {net} | grep 'scan report'
```

Each line gives a name, then the address in parentheses: take the one of `pc`. The others (`m1`, `m2`,
`mx` and `router`) are in the table of the first question.
""",
    """
- adresse IP du poste `pc` (le client DHCP), relevée dans le balayage : @@{pc_ip:[0-9.]+}@@
- sur un réseau local, `nmap -sn` repère les machines grâce à : @@{scan_tech:>un balayage ARP (une requête ARP par adresse)>>>arp|un scan de ports TCP>>>ports|une requête DNS>>>dns}@@
""": """
- IP address of the host `pc` (the DHCP client), read from the sweep: @@{pc_ip:[0-9.]+}@@
- on a local network, `nmap -sn` finds the machines by means of: @@{scan_tech:>an ARP sweep (one ARP request per address)>>>arp|a TCP port scan>>>ports|a DNS query>>>dns}@@
""",
    """
**Indice 1.** L'adresse de `pc` se lit dans la sortie de `nmap`. Pour la méthode, lisez la section
@@ref:recon@@, ou regardez ce que `mx` émet pendant le balayage : `tcpdump -n -i eth0` dans un second
terminal.
""": """
**Hint 1.** The address of `pc` is read in the output of `nmap`. For the method, read section
@@ref:recon@@, or look at what `mx` sends during the scan: `tcpdump -n -i eth0` in a second terminal.
""",
    """
**Solution.** `pc` a l'adresse `{pc_ip}` (bail DHCP réservé). Sur un segment Ethernet, `nmap -sn`
émet une requête ARP par adresse du préfixe : toute machine présente répond, révélant IP et MAC.
La machine cachée `spy` n'a **pas** d'adresse IP : elle n'apparaît donc pas au balayage.
""": """
**Solution.** `pc` has the address `{pc_ip}` (reserved DHCP lease). On an Ethernet segment,
`nmap -sn` sends an ARP request for every address of the prefix: every machine present answers,
revealing its IP and MAC. The hidden machine `spy` has **no** IP address: it therefore does not
show up in the sweep.
""",
    "reconnaissance : IP de pc trouvée au balayage ; nmap -sn repose sur ARP": "reconnaissance: IP of pc found by the sweep; nmap -sn relies on ARP",
    "Partie 2 — Le protocole ARP": "Part 2 — The ARP protocol",
    "La passerelle de m1": "The gateway of m1",
    """
Sur `m1`, videz le cache ARP (`ip neigh flush all`), puis lancez `{ping} {ext1}` (une machine de
l'extérieur, jointe **par la passerelle**). Affichez le cache (`ip neigh`). Lisez les adresses
MAC avec `ip link` sur les machines.
""": """
On `m1`, empty the ARP cache (`ip neigh flush all`), then run `{ping} {ext1}` (a machine of the
outside, reached **through the gateway**). Show the cache (`ip neigh`). Read the MAC addresses
with `ip link` on the machines.
""",
    """
**Indice 1.** Le rôle de la passerelle et les commandes `ip neigh` et `ip link` sont dans la section
@@ref:arp-recap@@.
""": """
**Hint 1.** The role of the gateway and the commands `ip neigh` and `ip link` are in section
@@ref:arp-recap@@.
""",
    """
**Indice 2.**

- Ne cherchez pas `ext1` dans le cache de `m1` : elle n'est pas sur le même réseau, elle n'y figure
  jamais.
- L'adresse après `lladdr` est celle qui sert à joindre la machine de la ligne ; `ip -br link` sur
  `router`, `m2` et `mx` dit à qui elle appartient.
- Faites cette lecture quand aucun `ettercap` ne tourne : pendant une attaque, le cache de `m1` est
  faux.
""": """
**Hint 2.**

- Do not look for `ext1` in the cache of `m1`: it is not on the same network, it is never there.
- The address after `lladdr` is the one used to reach the machine of the line; `ip -br link` on
  `router`, `m2` and `mx` tells whose it is.
- Read it when no `ettercap` is running: during an attack, the cache of `m1` is wrong.
""",
    """
**Indice 3.** Sur `m1` :

```
ip route show default
ip neigh flush all
{ping} {ext1}
ip neigh
```

La première commande donne l'adresse IP de la passerelle, après `via` ; dans la sortie de la dernière,
prenez la ligne qui commence par cette adresse.
""": """
**Hint 3.** On `m1`:

```
ip route show default
ip neigh flush all
{ping} {ext1}
ip neigh
```

The first command gives the IP address of the gateway, after `via`; in the output of the last one, take
the line that starts with that address.
""",
    """
- adresse IP de la passerelle de `m1` : @@{gw_ip:[0-9.]+}@@
- adresse MAC de la passerelle (celle que `m1` range dans son cache pour joindre l'extérieur) : @@{gw_mac:[0-9a-fA-F:]+}@@
""": """
- IP address of the gateway of `m1`: @@{gw_ip:[0-9.]+}@@
- MAC address of the gateway (the one `m1` stores in its cache to reach the outside): @@{gw_mac:[0-9a-fA-F:]+}@@
""",
    """
**Indice 1.** L'adresse IP est après `via` dans `ip route` sur `m1` ; l'adresse MAC après `lladdr`,
sur la ligne de cette adresse dans `ip neigh`. Vérifiez la seconde avec `ip -br link show eth0` sur
`router`.
""": """
**Hint 1.** The IP address is after `via` in `ip route` on `m1`; the MAC address after `lladdr`, on
the line of that address in `ip neigh`. Check the second one with `ip -br link show eth0` on `router`.
""",
    """
**Solution.** La passerelle de `m1` est le `router` : IP `{gw_ip}`, MAC `{gw_mac}`. Pour joindre
`ext1` (hors du réseau `lan`), `m1` résout l'adresse MAC de la **passerelle**, pas celle de `ext1`.
Vérifiable : `ip neigh` sur `m1` montre `{gw_ip} ... lladdr {gw_mac}`.
""": """
**Solution.** The gateway of `m1` is the `router`: IP `{gw_ip}`, MAC `{gw_mac}`. To reach
`ext1` (outside the `lan` network), `m1` resolves the MAC address of the **gateway**, not that of
`ext1`. Can be checked: `ip neigh` on `m1` shows `{gw_ip} ... lladdr {gw_mac}`.
""",
    "adresse IP et adresse MAC de la passerelle de m1": "IP address and MAC address of the gateway of m1",
    "La trame ARP": "The ARP frame",
    """
Toujours sur `m1`, videz le cache puis, pendant un `ip neigh flush all; {ping} {ext1}`, capturez
sur `m1` avec `tcpdump -e -n arp` (ou `tshark -i eth0 -V`). Observez la requête et la réponse ARP.
""": """
Still on `m1`, empty the cache then, during an `ip neigh flush all; {ping} {ext1}`, capture
on `m1` with `tcpdump -e -n arp` (or `tshark -i eth0 -V`). Observe the ARP request and reply.
""",
    """
**Indice 1.** L'échange (requête puis réponse) est décrit dans la section @@ref:arp-recap@@, les
champs de la trame dans la section @@ref:arp-frame@@.
""": """
**Hint 1.** The exchange (request then reply) is described in section @@ref:arp-recap@@, the fields
of the frame in section @@ref:arp-frame@@.
""",
    """
**Indice 2.**

- Lancez la capture **avant** de vider le cache, dans un autre terminal de `m1`.
- Une ligne de `tcpdump -e` commence par l'heure, puis `MAC source > MAC destination` : l'adresse de
  destination est après le `>`.
- Aucune trame ARP pour la passerelle ? `ip neigh flush all` ne retire pas une entrée `PERMANENT` (celle
  de la partie 5, si vous l'avez déjà faite) : `m1` n'a alors rien à demander.
""": """
**Hint 2.**

- Start the capture **before** emptying the cache, in another terminal of `m1`.
- A line of `tcpdump -e` starts with the time, then `source MAC > destination MAC`: the destination
  address is after the `>`.
- No ARP frame for the gateway? `ip neigh flush all` does not remove a `PERMANENT` entry (the one of
  part 5, if you have already done it): `m1` then has nothing to ask.
""",
    """
**Indice 3.** Sur `m1`, dans deux terminaux :

```
tcpdump -e -n arp
```

```
ip neigh flush all; {ping} {ext1}; ip neigh
```

Dans la capture, prenez la ligne `Request who-has` puis la ligne `Reply` qui la suit : comparez leurs
adresses MAC de destination, et cherchez laquelle des deux contient l'adresse MAC que montre ensuite
`ip neigh`.
""": """
**Hint 3.** On `m1`, in two terminals:

```
tcpdump -e -n arp
```

```
ip neigh flush all; {ping} {ext1}; ip neigh
```

In the capture, take the line `Request who-has` then the line `Reply` that follows it: compare their
destination MAC addresses, and look for which of the two contains the MAC address that `ip neigh` shows
afterwards.
""",
    """
- une **requête** ARP est envoyée à l'adresse MAC de destination : @@{req_mac:[0-9a-fA-F:]+}@@
- après la requête émise par `m1`, quelle trame alimente son cache ARP ? @@{fills_cache:>la réponse ARP (opération 2), reçue en unicast>>>reply|la requête ARP (opération 1)>>>request|aucune, le cache est statique>>>none}@@
""": """
- an ARP **request** is sent to the destination MAC address: @@{req_mac:[0-9a-fA-F:]+}@@
- after the request sent by `m1`, which frame feeds its ARP cache? @@{fills_cache:>the ARP reply (operation 2), received in unicast>>>reply|the ARP request (operation 1)>>>request|none, the cache is static>>>none}@@
""",
    """
**Indice 1.** La destination est après le `>` de la ligne `Request who-has`. Pour la trame qui
alimente le cache, lisez le « point essentiel » de la section @@ref:arp-frame@@ et le dernier point de
la section @@ref:arp-recap@@.
""": """
**Hint 1.** The destination is after the `>` of the line `Request who-has`. For the frame that fills
the cache, read the "key point" of section @@ref:arp-frame@@ and the last item of section
@@ref:arp-recap@@.
""",
    """
**Solution.** La requête part en diffusion (`ff:ff:ff:ff:ff:ff`) : « who-has {gw_ip} tell {m1} ».
C'est la **réponse** ARP (opération 2), reçue en unicast, qui alimente le cache avec le couple
(IP émetteur, MAC émetteur). Question évaluée uniquement par le formulaire.
""": """
**Solution.** The request goes out as a broadcast (`ff:ff:ff:ff:ff:ff`): "who-has {gw_ip} tell {m1}".
It is the ARP **reply** (operation 2), received in unicast, that feeds the cache with the pair
(sender IP, sender MAC). Question graded only by the form.
""",
    "requête en diffusion ; la réponse alimente le cache": "request sent as a broadcast; the reply feeds the cache",
    "m1 résout la passerelle : l'adresse MAC rangée dans son cache pour l'IP de la passerelle est donnée dans la question": "m1 resolves the gateway: the MAC address cached for the IP of the gateway is given in the question",
    """
D'après la section @@ref:why-insecure@@ des Informations :

- pourquoi une machine peut-elle être trompée par une fausse réponse ARP ? @@{why:>ARP est sans authentification : une réponse (même non sollicitée) est crue sur parole et met le cache à jour>>>no_auth|ARP chiffre mal ses messages>>>crypto|le switch route mal les trames ARP>>>switch|ARP n'existe qu'en IPv6>>>ipv6}@@
""": """
According to section @@ref:why-insecure@@ of the Informations:

- why can a machine be fooled by a false ARP reply? @@{why:>ARP has no authentication: a reply (even unsolicited) is taken at its word and updates the cache>>>no_auth|ARP encrypts its messages badly>>>crypto|the switch routes ARP frames badly>>>switch|ARP exists only in IPv6>>>ipv6}@@
""",
    """
**Indice 1.** La réponse est dans le premier paragraphe de la section @@ref:why-insecure@@.
""": """
**Hint 1.** The answer is in the first paragraph of section @@ref:why-insecure@@.
""",
    """
**Indice 2.**

- Demandez-vous ce que `m1` vérifie avant de ranger dans son cache le couple (IP, MAC) d'une réponse.
- Vos captures contredisent deux des propositions : ARP s'y lit en clair, et il y sert à joindre des
  adresses IPv4.
""": """
**Hint 2.**

- Ask yourself what `m1` checks before it puts the (IP, MAC) pair of a reply in its cache.
- Your captures contradict two of the options: ARP is read there in the clear, and it is used there to
  reach IPv4 addresses.
""",
    """
**Indice 3.** Relisez tous les champs d'une vraie réponse ARP. Sur `m1`, dans deux terminaux :

```
tshark -i eth0 -V -f arp
```

```
ip neigh flush all; {ping} {ext1}
```

Dans la réponse (`Opcode: reply`), cherchez un champ qui permettrait à `m1` de contrôler qui l'a écrite,
puis relisez la première phrase de la section @@ref:why-insecure@@.
""": """
**Hint 3.** Read again all the fields of a real ARP reply. On `m1`, in two terminals:

```
tshark -i eth0 -V -f arp
```

```
ip neigh flush all; {ping} {ext1}
```

In the reply (`Opcode: reply`), look for a field with which `m1` could check who wrote it, then read
again the first sentence of section @@ref:why-insecure@@.
""",
    """
**Solution.** ARP est sans état et sans authentification : rien ne prouve que l'émetteur d'une
réponse possède l'IP annoncée, et une réponse non sollicitée est acceptée.
""": """
**Solution.** ARP is stateless and has no authentication: nothing proves that the sender of a
reply owns the IP it announces, and an unsolicited reply is accepted.
""",
    "ARP n'authentifie pas : la réponse est crue sur parole": "ARP does not authenticate: the reply is taken at its word",
    "Partie 3 — Empoisonnement du cache et homme du milieu": "Part 3 — Cache poisoning and man in the middle",
    "L'attaque depuis mx": "The attack from mx",
    """
Sur `m1`, lancez une capture (`tcpdump -e -n arp` ou `tshark -i eth0`) et affichez le cache
(`ip neigh`). Depuis `mx`, lancez l'attaque contre `m1` et la passerelle :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

Ré-affichez le cache ARP de `m1`, puis faites un `{ping} {ext1}` depuis `m1` et observez, sur
`mx`, que le trafic passe à présent par elle. Quittez `ettercap` par `q` et vérifiez que le cache
de `m1` se restaure.
""": """
On `m1`, start a capture (`tcpdump -e -n arp` or `tshark -i eth0`) and show the cache
(`ip neigh`). From `mx`, launch the attack against `m1` and the gateway:

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

Show the ARP cache of `m1` again, then run a `{ping} {ext1}` from `m1` and observe, on
`mx`, that the traffic now goes through it. Quit `ettercap` with `q` and check that the cache
of `m1` is restored.
""",
    """
**Indice 1.** Le principe de l'attaque et la commande `ettercap` sont dans la section
@@ref:poisoning@@, ce qu'elle permet dans la section @@ref:mitm-payoff@@.
""": """
**Hint 1.** The principle of the attack and the `ettercap` command are in section @@ref:poisoning@@,
what it allows in section @@ref:mitm-payoff@@.
""",
    """
**Indice 2.**

- Attendez environ cinq secondes après le lancement avant de relire `ip neigh` sur `m1` : `ettercap`
  commence par chercher ses deux cibles, qu'il affiche en `GROUP 1` et `GROUP 2`.
- Seul `GROUP 1` s'affiche, et rien ne change dans le cache ? Les parades des parties 4 et 5, si elles
  sont déjà en place sur `m1`, empêchent l'attaque : `nft list ruleset` et une entrée `PERMANENT` dans
  `ip neigh` les montrent.
- Quittez par la touche `q`, dans le terminal d'`ettercap` : c'est en s'arrêtant qu'il renvoie les vrais
  couples à ses victimes.
""": """
**Hint 2.**

- Wait about five seconds after the start before you read `ip neigh` on `m1` again: `ettercap` first
  looks for its two targets, which it displays as `GROUP 1` and `GROUP 2`.
- Only `GROUP 1` is displayed, and nothing changes in the cache? The defences of parts 4 and 5, if they
  are already in place on `m1`, prevent the attack: `nft list ruleset` and a `PERMANENT` entry in
  `ip neigh` show them.
- Quit with the `q` key, in the terminal of `ettercap`: it is when it stops that it sends the true pairs
  back to its victims.
""",
    """
**Indice 3.** Dans l'ordre : sur `m1`, le cache avant l'attaque ; sur `mx`, l'attaque, à laisser
tourner.

```
{ping} {gw_ip}; ip neigh
```

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

Dans un second terminal de `mx` :

```
tcpdump -n -i eth0 icmp
```

puis de nouveau sur `m1` :

```
ip neigh
{ping} {ext1}
```

Comparez, avant et pendant, la ligne de `{gw_ip}` ; `ip -br link show eth0` sur chaque machine dit à qui
appartient la nouvelle adresse MAC.
""": """
**Hint 3.** In this order: on `m1`, the cache before the attack; on `mx`, the attack, to be left
running.

```
{ping} {gw_ip}; ip neigh
```

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m1}//
```

In a second terminal of `mx`:

```
tcpdump -n -i eth0 icmp
```

then again on `m1`:

```
ip neigh
{ping} {ext1}
```

Compare, before and during, the line of `{gw_ip}`; `ip -br link show eth0` on each machine tells whose
the new MAC address is.
""",
    """
- après l'attaque, l'adresse IP de la passerelle pointe dans le cache de `m1` vers quelle adresse MAC ? @@{gw_mac_after:[0-9a-fA-F:]+}@@
- en quoi `mx` s'est-elle transformée ? @@{role:>un homme du milieu (man-in-the-middle) : elle relaie et peut lire le trafic>>>mitm|un serveur DNS>>>dns|un second routeur officiel>>>router|rien, l'attaque a échoué>>>none}@@
""": """
- after the attack, which MAC address does the IP address of the gateway point to in the cache of `m1`? @@{gw_mac_after:[0-9a-fA-F:]+}@@
- what has `mx` turned into? @@{role:>a man in the middle (man-in-the-middle): it relays and can read the traffic>>>mitm|a DNS server>>>dns|a second official router>>>router|nothing, the attack failed>>>none}@@
""",
    """
**Indice 1.** L'adresse MAC est après `lladdr`, sur la ligne de la passerelle dans `ip neigh` de `m1`,
`ettercap` en marche. Le nom de la position prise par `mx` est dans la section @@ref:poisoning@@.
""": """
**Hint 1.** The MAC address is after `lladdr`, on the line of the gateway in `ip neigh` of `m1`,
with `ettercap` running. The name of the position taken by `mx` is in section @@ref:poisoning@@.
""",
    """
**Solution.** Le cache de `m1` associe désormais `{gw_ip}` à la MAC de `mx` (`{mac_mx}`). Tout le
trafic de `m1` vers l'extérieur passe par `mx`, qui le relaie (c'est `ettercap` qui réexpédie les
paquets ; il met même `ip_forward` à 0 le temps de l'attaque) : c'est un homme du milieu. À l'arrêt d'`ettercap`, les vrais couples sont rétablis.
""": """
**Solution.** The cache of `m1` now associates `{gw_ip}` with the MAC of `mx` (`{mac_mx}`). All
the traffic of `m1` to the outside goes through `mx`, which relays it (`ettercap` forwards the
packets itself; it even sets `ip_forward` to 0 for the time of the attack): it is a man in the
middle. When `ettercap` stops, the real pairs are restored.
""",
    "après l'attaque, l'IP de la passerelle pointe vers la MAC de mx ; mx est un homme du milieu": "after the attack, the IP of the gateway points to the MAC of mx; mx is a man in the middle",
    "Analyse des trames forgées": "Analysing the forged frames",
    """
Dans votre capture sur `m1` pendant l'attaque, repérez les fausses réponses ARP émises par `mx`.
""": """
In your capture on `m1` during the attack, find the false ARP replies sent by `mx`.
""",
    """
**Indice 1.** Les champs d'un message ARP sont dans la section @@ref:arp-frame@@, le contenu d'une
fausse réponse dans la section @@ref:poisoning@@.
""": """
**Hint 1.** The fields of an ARP message are in section @@ref:arp-frame@@, the content of a false
reply in section @@ref:poisoning@@.
""",
    """
**Indice 2.**

- Pour ne garder que les trames de `mx`, repérez son adresse MAC (`ip -br link show eth0` sur `mx`) au
  début des lignes de `tcpdump -e`, avant le `>`.
- Les trames cherchées reviennent environ toutes les dix secondes tant que l'attaque dure, sans que `m1`
  ait rien demandé : laissez tourner la capture.
- L'émetteur demandé est celui du **message ARP**, à la fin de la ligne, pas celui de l'en-tête
  Ethernet.
""": """
**Hint 2.**

- To keep only the frames of `mx`, look for its MAC address (`ip -br link show eth0` on `mx`) at the
  start of the lines of `tcpdump -e`, before the `>`.
- The frames you are looking for come back about every ten seconds as long as the attack lasts, although
  `m1` has asked nothing: let the capture run.
- The sender asked for is the one of the **ARP message**, at the end of the line, not the one of the
  Ethernet header.
""",
    """
**Indice 3.** Sur `m1`, pendant l'attaque, avec l'adresse MAC que donne `ip -br link show eth0` sur
`mx` :

```
tcpdump -e -n arp and ether src MAC_DE_MX
```

Le mot qui suit `length 60:` est l'opération ; viennent ensuite l'adresse IP annoncée, puis, après
`is-at`, l'adresse MAC annoncée. `tshark -i eth0 -V -f arp` donne les mêmes champs avec leur nom
(`Opcode`, `Sender IP address`, `Sender MAC address`).
""": """
**Hint 3.** On `m1`, during the attack, with the MAC address that `ip -br link show eth0` gives on
`mx`:

```
tcpdump -e -n arp and ether src MAC_OF_MX
```

The word that follows `length 60:` is the operation; then come the announced IP address and, after
`is-at`, the announced MAC address. `tshark -i eth0 -V -f arp` gives the same fields with their names
(`Opcode`, `Sender IP address`, `Sender MAC address`).
""",
    """
- le numéro de leur opération ARP (champ `Opcode`) : @@{opcode:[0-9]+}@@
- l'adresse IP émettrice qu'elles annoncent : @@{sender_ip:[0-9.]+}@@
- l'adresse MAC émettrice qu'elles annoncent : @@{sender_mac:[0-9a-fA-F:]+}@@
""": """
- the number of their ARP operation (field `Opcode`): @@{opcode:[0-9]+}@@
- the sender IP address they announce: @@{sender_ip:[0-9.]+}@@
- the sender MAC address they announce: @@{sender_mac:[0-9a-fA-F:]+}@@
""",
    """
**Indice 1.** Les trois valeurs sont dans `tshark -i eth0 -V` sur `m1`, dans une trame émise par
`mx` : lignes `Opcode`, `Sender IP address` et `Sender MAC address`.
""": """
**Hint 1.** The three values are in `tshark -i eth0 -V` on `m1`, in a frame sent by `mx`: lines
`Opcode`, `Sender IP address` and `Sender MAC address`.
""",
    """
**Solution.** Les trames forgées sont des **réponses** ARP (opération 2) annonçant « `{gw_ip}` est
à `{mac_mx}` » : IP émettrice = l'IP de la passerelle, MAC émettrice = la MAC de `mx`. C'est ce
couple (IP émetteur, MAC émetteur) qui empoisonne le cache.
""": """
**Solution.** The forged frames are ARP **replies** (operation 2) announcing "`{gw_ip}` is
at `{mac_mx}`": sender IP = the IP of the gateway, sender MAC = the MAC of `mx`. It is this
pair (sender IP, sender MAC) that poisons the cache.
""",
    "trames forgées : réponse ARP, IP émettrice = passerelle, MAC émettrice = mx": "forged frames: ARP reply, sender IP = gateway, sender MAC = mx",
    "Ce que rapporte l'attaque": "What the attack gains",
    """
Pendant que l'attaque tourne (`m1` empoisonnée, `ettercap` relaie le trafic), faites depuis `m1` une
requête web vers `ext1` : `curl -s http://{ext1}/` (ou `http://{web}/`). `ext1` renvoie un écho
indiquant l'adresse du **client vue par le serveur**. Capturez aussi le trafic sur `mx`
(`tcpdump -n -i eth0`). Voir la section @@ref:mitm-payoff@@.
""": """
While the attack is running (`m1` poisoned, `ettercap` relaying the traffic), send from `m1` a web request
to `ext1`: `curl -s http://{ext1}/` (or `http://{web}/`). `ext1` sends back an echo giving the
address of the **client as seen by the server**. Also capture the traffic on `mx`
(`tcpdump -n -i eth0`). See section @@ref:mitm-payoff@@.
""",
    """
**Indice 1.** La section @@ref:mitm-payoff@@ décrit ce que voit l'attaquant, ce que voit le serveur et
la parade.
""": """
**Hint 1.** Section @@ref:mitm-payoff@@ describes what the attacker sees, what the server sees and
the defence.
""",
    """
**Indice 2.**

- Vérifiez d'abord que l'attaque agit encore : dans `ip neigh` de `m1`, la ligne de la passerelle doit
  porter l'adresse MAC de `mx`. Sinon la requête va droit au `router` et vous n'observez rien.
- Gardez trois terminaux : `ettercap` et `tcpdump` sur `mx`, `curl` sur `m1`.
- L'option `-A` de `tcpdump` affiche aussi le contenu des paquets.
""": """
**Hint 2.**

- First check that the attack still acts: in `ip neigh` of `m1`, the line of the gateway must have the
  MAC address of `mx`. Otherwise the request goes straight to the `router` and you observe nothing.
- Keep three terminals: `ettercap` and `tcpdump` on `mx`, `curl` on `m1`.
- The `-A` option of `tcpdump` also displays the content of the packets.
""",
    """
**Indice 3.** Sur `mx`, dans un second terminal, l'attaque tournant dans le premier :

```
tcpdump -n -A -i eth0 'tcp port 80 or udp port 53'
```

puis sur `m1` :

```
curl -s http://{ext1}/ | grep CLIENT_IP
curl -s http://{web}/ | grep CLIENT_IP
```

Cherchez l'adresse affichée dans le tableau de la première question. Sur `mx`, repérez la question DNS
pour `{web}` et la ligne `GET /`.
""": """
**Hint 3.** On `mx`, in a second terminal, with the attack running in the first one:

```
tcpdump -n -A -i eth0 'tcp port 80 or udp port 53'
```

then on `m1`:

```
curl -s http://{ext1}/ | grep CLIENT_IP
curl -s http://{web}/ | grep CLIENT_IP
```

Look for the address displayed in the table of the first question. On `mx`, find the DNS question for
`{web}` and the line `GET /`.
""",
    """
- pendant l'attaque, l'adresse du client (`CLIENT_IP`) dans l'écho de `ext1` est : @@{client_ip:[0-9.]+}@@
- que permet la position d'homme du milieu ? @@{payoff:>lire le trafic en clair et forger de fausses réponses DNS>>>sniff_dns|accélérer le réseau>>>speed|rien d'utile>>>nothing}@@
- qu'est-ce qui met l'échange hors de portée de l'attaquant ? @@{defence:>le chiffrement de bout en bout (HTTPS, SSH) et DNSSEC>>>encryption|un câble plus court>>>cable|vider le cache ARP>>>flush}@@
""": """
- during the attack, the address of the client (`CLIENT_IP`) in the echo of `ext1` is: @@{client_ip:[0-9.]+}@@
- what does the man-in-the-middle position allow? @@{payoff:>reading the cleartext traffic and forging false DNS replies>>>sniff_dns|speeding up the network>>>speed|nothing useful>>>nothing}@@
- what puts the exchange out of the attacker's reach? @@{defence:>end-to-end encryption (HTTPS, SSH) and DNSSEC>>>encryption|a shorter cable>>>cable|emptying the ARP cache>>>flush}@@
""",
    """
**Indice 1.**

- L'adresse du client : la ligne `CLIENT_IP` de la réponse de `ext1`, à chercher dans le tableau
  d'adresses de la première question.
- Ce que permet la position : les deux points en gras de la section @@ref:mitm-payoff@@ ; la parade :
  son dernier paragraphe.
""": """
**Hint 1.**

- The address of the client: the `CLIENT_IP` line of the answer of `ext1`, to look for in the table of
  addresses of the first question.
- What the position allows: the two items in bold of section @@ref:mitm-payoff@@; the defence: its last
  paragraph.
""",
    """
**Solution.** Sous MITM, l'écho de `ext1` montre toujours l'adresse de `m1` (`{m1}`) : le relais est
transparent, aucune adresse IP n'est modifiée. C'est sur `mx` que `tcpdump` montre la requête HTTP
en clair (chaque paquet deux fois : reçu de `m1`, puis réexpédié). L'homme du milieu lit le trafic en clair (HTTP, DNS) et peut forger des réponses DNS
(`ettercap -P dns_spoof`). HTTPS/SSH (de bout en bout, serveur authentifié par certificat) et
DNSSEC rendent l'écoute et l'usurpation inopérantes. Question évaluée par le formulaire.
""": """
**Solution.** Under MITM, the echo of `ext1` still shows the address of `m1` (`{m1}`): the relay is
transparent, no IP address is changed. It is on `mx` that `tcpdump` shows the HTTP request in
clear (each packet twice: received from `m1`, then sent on). The man in the middle reads the cleartext traffic (HTTP, DNS) and can forge
DNS replies (`ettercap -P dns_spoof`). HTTPS/SSH (end to end, server authenticated by its
certificate) and DNSSEC make sniffing and spoofing useless. Question graded by the form.
""",
    "position d'homme du milieu : ext1 voit toujours m1 comme client (relais transparent) ; écoute/DNS spoofing ; parade = chiffrement": "man-in-the-middle position: ext1 still sees m1 as the client (transparent relay); sniffing/DNS spoofing; defence = encryption",
    "Partie 4 — Protection par filtrage (nftables)": "Part 4 — Protection by filtering (nftables)",
    "Filtrer les réponses ARP": "Filtering the ARP replies",
    """
Sur `m1`, protégez le cache avec la famille `arp` de `nftables` (section @@ref:protection-filter@@
des Informations) : une table `arp filter`, une chaîne `input` de politique **`drop`**, et une
règle qui **accepte** l'ARP venant de la MAC de la passerelle (trouvée en partie 2). Écrivez ce filtre
dans le fichier `/etc/nftables.conf`, puis chargez-le.
""": """
On `m1`, protect the cache with the `arp` family of `nftables` (section @@ref:protection-filter@@
of the Informations): an `arp filter` table, an `input` chain with a **`drop`** policy, and a
rule that **accepts** ARP coming from the MAC of the gateway (found in Part 2). Write this filter in the
file `/etc/nftables.conf`, then load it.
""",
    """
Relancez l'attaque depuis `mx` : le cache de `m1` ne doit plus basculer, et `m1` doit toujours
joindre l'extérieur. L'évaluation le vérifie avec sa sonde cachée.
""": """
Launch the attack again from `mx`: the cache of `m1` must no longer flip, and `m1` must still
reach the outside. The evaluation checks this with its hidden probe.
""",
    """
**Indice 1.** Le rôle de chaque ligne du fichier `/etc/nftables.conf`, et les commandes qui le vérifient,
le chargent et affichent la table, sont dans la section @@ref:protection-filter@@.
""": """
**Hint 1.** The role of each line of the file `/etc/nftables.conf`, and the commands that check it, load it
and display the table, are in section @@ref:protection-filter@@.
""",
    """
**Indice 2.**

- Lisez l'adresse MAC de la passerelle **avant** de charger le filtre, et sans attaque en cours :
  ensuite, `m1` ne peut plus résoudre personne, et pendant une attaque son cache contient l'adresse de
  `mx`.
- Le fichier `/etc/nftables.conf` existe déjà : le paquet Debian y a mis un squelette. Remplacez tout son
  contenu, et commencez-le par `flush ruleset` : sans cette ligne, le recharger ajoute ses règles une
  seconde fois.
- Après chaque modification du fichier (`nano /etc/nftables.conf`, ou `vim`),
  `nft -c -f /etc/nftables.conf` le vérifie sans rien changer, puis `nft -f /etc/nftables.conf` le
  charge : un fichier modifié mais pas rechargé ne filtre rien.
- `m1` ne joint plus la passerelle ? L'adresse MAC de la règle est fausse : corrigez-la dans le fichier et
  rechargez-le (`nft flush ruleset` retire le filtre, le temps de relire l'adresse).
- Vous tapez plutôt les commandes une à une (section @@ref:commands@@) ? Gardez les apostrophes autour de
  la déclaration de la chaîne : sans elles, le shell coupe la ligne aux `;` et répond
  `syntax error near unexpected token`. Dans le fichier, il n'en faut pas.
- Contre `m1` protégée, `ettercap` n'affiche plus que `GROUP 1` : il ne trouve plus sa victime, c'est le
  résultat attendu.
""": """
**Hint 2.**

- Read the MAC address of the gateway **before** loading the filter, and with no attack running:
  afterwards `m1` can no longer resolve anyone, and during an attack its cache holds the address of
  `mx`.
- The file `/etc/nftables.conf` exists already: the Debian package put a skeleton there. Replace its whole
  content, and start it with `flush ruleset`: without this line, reloading it adds its rules a second
  time.
- After each change of the file (`nano /etc/nftables.conf`, or `vim`), `nft -c -f /etc/nftables.conf`
  checks it without changing anything, then `nft -f /etc/nftables.conf` loads it: a file changed but not
  reloaded filters nothing.
- `m1` no longer reaches the gateway? The MAC address of the rule is wrong: correct it in the file and
  reload it (`nft flush ruleset` removes the filter while you read the address again).
- Would you rather type the commands one by one (section @@ref:commands@@)? Keep the quotes around the
  declaration of the chain: without them, the shell cuts the line at the `;` and answers
  `syntax error near unexpected token`. The file needs none.
- Against a protected `m1`, `ettercap` only displays `GROUP 1`: it no longer finds its victim, which is
  the expected result.
""",
    """
**Indice 3.** Sur `m1`, sans attaque en cours, lisez l'adresse MAC de la passerelle dans le cache (après
`lladdr`) :

```
ping -c 1 {gw_ip}
ip neigh show {gw_ip}
```

Ce doit être l'adresse que donne `ip -br link show eth0` sur `router`. Mettez-la à la place de
`MAC_DE_LA_PASSERELLE` dans le fichier `/etc/nftables.conf` :

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {{
    chain input {{
        type filter hook input priority 0; policy drop;
        arp saddr ether MAC_DE_LA_PASSERELLE accept
    }}
}}
```

puis chargez-le et relisez la table :

```
nft -f /etc/nftables.conf
nft list table arp filter
```
""": """
**Hint 3.** On `m1`, with no attack running, read the MAC address of the gateway in the cache (after
`lladdr`):

```
ping -c 1 {gw_ip}
ip neigh show {gw_ip}
```

It must be the address that `ip -br link show eth0` gives on `router`. Put it in place of `GATEWAY_MAC`
in the file `/etc/nftables.conf`:

```
#!/usr/sbin/nft -f
flush ruleset

table arp filter {{
    chain input {{
        type filter hook input priority 0; policy drop;
        arp saddr ether GATEWAY_MAC accept
    }}
}}
```

then load it and read the table again:

```
nft -f /etc/nftables.conf
nft list table arp filter
```
""",
    """
**Solution.** Sur `m1`, le fichier `/etc/nftables.conf` :

```
{conf}```

à charger avec :

```
nft -f /etc/nftables.conf
```

Les commandes `nft add …` de la section @@ref:commands@@, tapées une à une, donnent la même table : seul
compte le filtre chargé, l'évaluation ne lit pas le fichier. L'adresse de la passerelle peut être seule
dans la règle, dans un ensemble (`{{ …, … }}`) ou dans un ensemble nommé.

La sonde `spy` envoie une réponse forgée (`{gw_ip}` à `{mac_spy}`) : avec le filtre, `m1` garde
`{gw_mac}` et continue de joindre la passerelle.
""": """
**Solution.** On `m1`, the file `/etc/nftables.conf`:

```
{conf}```

to be loaded with:

```
nft -f /etc/nftables.conf
```

The `nft add …` commands of section @@ref:commands@@, typed one by one, give the same table: only the
loaded filter counts, the evaluation does not read the file. The address of the gateway may be alone in
the rule, in a set (`{{ …, … }}`) or in a named set.

The probe `spy` sends a forged reply (`{gw_ip}` at `{mac_spy}`): with the filter, `m1` keeps
`{gw_mac}` and still reaches the gateway.
""",
    "table arp filter : chaîne input de politique drop": "arp filter table: input chain with a drop policy",
    "une règle accepte l'ARP de la MAC de la passerelle": "a rule accepts ARP from the MAC of the gateway",
    "avec le filtre en place, la réponse forgée de la sonde n'empoisonne pas le cache de m1": "with the filter in place, the forged reply of the probe does not poison the cache of m1",
    "avec le filtre en place, m1 joint toujours la passerelle malgré l'attaque": "with the filter in place, m1 still reaches the gateway despite the attack",
    "L'effet de bord du filtrage": "The side effect of filtering",
    """
Le filtre de la question précédente a un effet de bord (section @@ref:protection-filter@@). Avant de le
modifier, videz le cache de `m2`, lancez-y un `{ping} {m1}` et observez.

Élargissez ensuite le filtre de `m1` pour que `m2` joigne de nouveau `m1`, tout en continuant à jeter l'ARP
des autres machines. L'évaluation le vérifie par un `ping` de `m2` vers `m1`.
""": """
The filter of the previous question has a side effect (section @@ref:protection-filter@@). Before you
change it, empty the cache of `m2`, run a `{ping} {m1}` there and observe.

Then widen the filter of `m1` so that `m2` reaches `m1` again, while the ARP of the other machines is still
dropped. The evaluation checks it with a `ping` from `m2` to `m1`.
""",
    """
**Indice 1.** L'effet du filtre sur les autres machines, et la façon de l'élargir, sont au dernier
paragraphe de la section @@ref:protection-filter@@.
""": """
**Hint 1.** The effect of the filter on the other machines, and how to widen it, are in the last
paragraph of section @@ref:protection-filter@@.
""",
    """
**Indice 2.**

- Videz d'abord le cache de `m2` (`ip neigh flush all`) : avec une ancienne entrée, vous n'observez pas
  la résolution.
- Après le `ping`, regardez l'état de l'entrée de `m1` dans `ip neigh` sur `m2`.
- `tcpdump` sur `m1` voit les trames **avant** le filtre : une requête qui arrive et reste sans réponse,
  c'est `m1` qui l'a ignorée.
""": """
**Hint 2.**

- First empty the cache of `m2` (`ip neigh flush all`): with an old entry you do not observe the
  resolution.
- After the `ping`, look at the state of the entry of `m1` in `ip neigh` on `m2`.
- `tcpdump` on `m1` sees the frames **before** the filter: a request that arrives and stays without a
  reply was ignored by `m1`.
""",
    """
**Indice 3.** Sur `m1`, dans deux terminaux :

```
tcpdump -e -n arp
```

```
nft list table arp filter
```

puis sur `m2` :

```
ip neigh flush all; {ping} {m1}; ip neigh
```

Pour élargir le filtre, lisez l'adresse MAC de `m2` (`ip -br link show eth0` sur `m2`), puis ajoutez cette
ligne sous celle de la passerelle, dans le fichier `/etc/nftables.conf` de `m1` :

```
arp saddr ether MAC_DE_M2 accept
```

et rechargez-le (`nft -f /etc/nftables.conf`). Le `ping` de `m2` doit de nouveau répondre.
""": """
**Hint 3.** On `m1`, in two terminals:

```
tcpdump -e -n arp
```

```
nft list table arp filter
```

then on `m2`:

```
ip neigh flush all; {ping} {m1}; ip neigh
```

To widen the filter, read the MAC address of `m2` (`ip -br link show eth0` on `m2`), then add this line
below the one of the gateway, in the file `/etc/nftables.conf` of `m1`:

```
arp saddr ether M2_MAC accept
```

and load it again (`nft -f /etc/nftables.conf`). The `ping` of `m2` must answer again.
""",
    """
- avec le filtre « passerelle seulement », l'état de l'entrée de `m1` dans `ip neigh` sur `m2`, après le `ping` : @@{m2_state:[A-Za-z]+}@@
- que se passe-t-il et pourquoi ? @@{why_m2:>m2 ne joint plus m1 : sa requête ARP est jetée (politique drop), m1 ne répond pas>>>dropped|m2 joint m1 normalement>>>ok|m1 plante>>>crash}@@
""": """
- with the "gateway only" filter, the state of the entry of `m1` in `ip neigh` on `m2`, after the `ping`: @@{m2_state:[A-Za-z]+}@@
- what happens, and why? @@{why_m2:>m2 no longer reaches m1: its ARP request is dropped (drop policy), m1 does not answer>>>dropped|m2 reaches m1 normally>>>ok|m1 crashes>>>crash}@@
""",
    """
**Indice 1.** Le résultat se lit dans le `ping` de `m2`, la cause dans `tcpdump -e -n arp` sur `m1` et
la politique de la chaîne ; l'élargissement est la dernière phrase de la section
@@ref:protection-filter@@.
""": """
**Hint 1.** The result is read in the `ping` of `m2`, the cause in `tcpdump -e -n arp` on `m1` and
in the policy of the chain; the widening is the last sentence of section @@ref:protection-filter@@.
""",
    """
**Solution.** `m2` n'arrive plus à joindre `m1` : la requête ARP de `m2` (MAC émettrice `{mac_m2}`)
est jetée par la politique `drop`, donc `m1` ne répond pas. Sur `m2`, l'entrée de `m1` est `INCOMPLETE`
pendant la résolution, puis `FAILED` ; les deux réponses sont acceptées. On élargit le filtre en acceptant
aussi l'adresse MAC de `m2`, dans le fichier `/etc/nftables.conf` de `m1` :

```
{conf}```

rechargé par `nft -f /etc/nftables.conf`. Le `ping` de l'évaluation ne compte que si la politique est
toujours `drop` et la passerelle toujours acceptée.
""": """
**Solution.** `m2` can no longer reach `m1`: the ARP request of `m2` (sender MAC `{mac_m2}`)
is dropped by the `drop` policy, so `m1` does not answer. On `m2`, the entry of `m1` is `INCOMPLETE`
during the resolution, then `FAILED`; both answers are accepted. The filter is widened by also accepting
the MAC address of `m2`, in the file `/etc/nftables.conf` of `m1`:

```
{conf}```

reloaded with `nft -f /etc/nftables.conf`. The `ping` of the evaluation counts only if the policy is still
`drop` and the gateway still accepted.
""",
    "effet de bord du filtre « passerelle seulement » : m2 ne joint plus m1 (ARP jeté)": "side effect of the \"gateway only\" filter: m2 no longer reaches m1 (ARP dropped)",
    "le filtre toujours en place, m2 joint de nouveau m1": "with the filter still in place, m2 reaches m1 again",
    "Partie 5 — Entrée statique et durcissement": "Part 5 — Static entry and hardening",
    "Figer la passerelle": "Pinning the gateway",
    """
Sur `m1`, ajoutez au cache ARP une entrée **permanente** pour la passerelle (`{gw_ip}`), vers sa MAC
trouvée en partie 2 (section @@ref:protection-static@@).

Vérifiez avec `ip neigh` que l'entrée est `PERMANENT`. Une telle entrée n'est jamais modifiée par
une réponse ARP, même acceptée par le filtre.
""": """
On `m1`, add to the ARP cache a **permanent** entry for the gateway (`{gw_ip}`), to its MAC found in
Part 2 (section @@ref:protection-static@@).

Check with `ip neigh` that the entry is `PERMANENT`. Such an entry is never modified by an ARP
reply, even one accepted by the filter.
""",
    """
**Indice 1.** La commande et la façon de vérifier l'état d'une entrée sont dans la section
@@ref:protection-static@@.
""": """
**Hint 1.** The command and how to check the state of an entry are in section
@@ref:protection-static@@.
""",
    """
**Indice 2.**

- Prenez l'adresse MAC sans attaque en cours, et vérifiez-la sur `router` (`ip -br link show eth0`) :
  figer celle de `mx` rendrait l'attaque permanente.
- Une adresse fausse ne donne aucun message, mais la passerelle ne répond plus au `ping`. Relancez la
  commande avec l'adresse lue sur `router` (le cache de `m1` ne contient plus que la fausse) : `replace`
  remplace l'entrée.
- `ip neigh flush all` ne retire pas l'entrée `PERMANENT` : c'est normal.
""": """
**Hint 2.**

- Take the MAC address with no attack running, and check it on `router` (`ip -br link show eth0`):
  freezing the one of `mx` would make the attack permanent.
- A wrong address gives no message, but the gateway no longer answers the `ping`. Run the command again
  with the address read on `router` (the cache of `m1` now only holds the wrong one): `replace` replaces
  the entry.
- `ip neigh flush all` does not remove the `PERMANENT` entry: this is normal.
""",
    """
**Indice 3.** Sur `m1`, sans attaque en cours ; `$MAC` est l'adresse MAC de la passerelle, lue dans le
cache :

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
ip neigh show {gw_ip}
ping -c 1 {gw_ip}
```
""": """
**Hint 3.** On `m1`, with no attack running; `$MAC` is the MAC address of the gateway, read in the
cache:

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
ip neigh show {gw_ip}
ping -c 1 {gw_ip}
```
""",
    """
**Solution.**
```
{cmds}```
L'évaluation lit `ip -j neigh` sur `m1` : l'entrée `{gw_ip}` doit être `PERMANENT` et pointer vers
`{gw_mac}`.
""": """
**Solution.**
```
{cmds}```
The evaluation reads `ip -j neigh` on `m1`: the entry `{gw_ip}` must be `PERMANENT` and point to
`{gw_mac}`.
""",
    "entrée permanente (PERMANENT) de la passerelle vers sa vraie MAC sur m1": "permanent entry (PERMANENT) of the gateway to its real MAC on m1",
    "Statique contre filtrage": "Static entry versus filtering",
    """
- en quoi une entrée `PERMANENT` protège-t-elle, même par rapport au filtrage ? @@{why_static:>elle n'est jamais remplacée par une réponse ARP, forgée ou non>>>immutable|elle chiffre le cache>>>crypto|elle bloque ip_forward>>>forward|elle n'apporte rien de plus>>>nothing}@@
""": """
- how does a `PERMANENT` entry protect, even compared with filtering? @@{why_static:>it is never replaced by an ARP reply, forged or not>>>immutable|it encrypts the cache>>>crypto|it blocks ip_forward>>>forward|it adds nothing>>>nothing}@@
""",
    """
**Indice 1.** La réponse est dans le paragraphe qui suit la commande de la section
@@ref:protection-static@@.
""": """
**Hint 1.** The answer is in the paragraph that follows the command of section
@@ref:protection-static@@.
""",
    """
**Indice 2.**

- Le filtre décide quelles trames entrent ; demandez-vous ce qu'il advient, dans le cache, d'une fausse
  réponse qui aurait franchi le filtre.
- Le dernier mot d'une ligne de `ip neigh` est l'état de l'entrée : comparez celui de la passerelle avec
  celui d'une entrée apprise.
""": """
**Hint 2.**

- The filter decides which frames come in; ask yourself what would happen, in the cache, to a false
  reply that had passed the filter.
- The last word of a line of `ip neigh` is the state of the entry: compare the one of the gateway with
  the one of a learnt entry.
""",
    """
**Indice 3.** Faites l'essai sur `m2`, qui n'a pas de filtre. Sur `m2` :

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
watch -n 1 ip neigh show {gw_ip}
```

et sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Regardez si l'adresse MAC et l'état de la ligne changent, puis choisissez la proposition qui décrit ce
que vous voyez. Remettez `m2` en état avec `ip neigh del {gw_ip} dev eth0`.
""": """
**Hint 3.** Try it on `m2`, which has no filter. On `m2`:

```
ping -c 1 {gw_ip}
MAC=$(ip neigh show {gw_ip} | awk '{{print $5}}')
ip neigh replace {gw_ip} lladdr $MAC nud permanent dev eth0
watch -n 1 ip neigh show {gw_ip}
```

and on `mx`:

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Look whether the MAC address and the state of the line change, then choose the option that describes
what you see. Put `m2` back in order with `ip neigh del {gw_ip} dev eth0`.
""",
    """
**Solution.** Une entrée permanente est immuable : aucune réponse ARP ne la remplace. Elle protège
donc l'adresse figée même si une fausse réponse franchit le filtre. Inconvénient : il faut la
maintenir à la main.
""": """
**Solution.** A permanent entry is immutable: no ARP reply replaces it. It therefore protects
the pinned address even if a false reply gets through the filter. Drawback: it has to be
maintained by hand.
""",
    "une entrée permanente n'est jamais remplacée par une réponse ARP": "a permanent entry is never replaced by an ARP reply",
    "Les paramètres ARP du noyau": "The ARP parameters of the kernel",
    """
Lisez la section @@ref:arp-sysctls@@ et les paramètres sur `m1`
(`cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, etc.).
""": """
Read section @@ref:arp-sysctls@@ and the parameters on `m1`
(`cat /proc/sys/net/ipv4/conf/eth0/arp_accept`, etc.).
""",
    """
**Indice 1.** Chaque paramètre est décrit dans la section @@ref:arp-sysctls@@ ; les fichiers sont dans
`/proc/sys/net/ipv4/conf/eth0/`.
""": """
**Hint 1.** Each parameter is described in section @@ref:arp-sysctls@@; the files are in
`/proc/sys/net/ipv4/conf/eth0/`.
""",
    """
**Indice 2.**

- Distinguez deux cas pour une réponse non sollicitée : l'adresse IP est inconnue du cache, ou elle y
  est déjà.
- Rappelez-vous la partie 3 : la passerelle était-elle déjà dans le cache de `m1` quand l'attaque a
  commencé, et que valait alors `arp_accept` ?
""": """
**Hint 2.**

- Separate two cases for an unsolicited reply: the IP address is unknown to the cache, or it is already
  there.
- Remember part 3: was the gateway already in the cache of `m1` when the attack started, and what was
  `arp_accept` then?
""",
    """
**Indice 3.** Sur `m1`, tous les paramètres d'un coup :

```
cd /proc/sys/net/ipv4/conf/eth0
grep . arp_accept arp_ignore arp_announce drop_gratuitous_arp
```

Ce sont les valeurs qu'avait `m1` quand l'attaque de la partie 3 a réussi. Lisez ensuite la description
d'`arp_accept` jusqu'au bout, puis le paragraphe « À retenir » de la section @@ref:arp-sysctls@@.
""": """
**Hint 3.** On `m1`, all the parameters at once:

```
cd /proc/sys/net/ipv4/conf/eth0
grep . arp_accept arp_ignore arp_announce drop_gratuitous_arp
```

These are the values `m1` had when the attack of part 3 succeeded. Then read the description of
`arp_accept` to the end, and the paragraph "To remember" of section @@ref:arp-sysctls@@.
""",
    """
- avec `arp_accept=0` (la valeur par défaut), une réponse ARP non sollicitée : @@{arp_accept:>ne crée pas d'entrée nouvelle mais met à jour une entrée déjà présente>>>existing|est toujours ignorée>>>never|crée toujours une entrée>>>always}@@
- les sysctl ARP suffisent-ils à eux seuls à empêcher l'empoisonnement de la passerelle ? @@{enough:>non : il faut l'entrée statique ou le filtrage>>>no|oui, arp_accept=0 suffit>>>yes}@@
""": """
- with `arp_accept=0` (the default value), an unsolicited ARP reply: @@{arp_accept:>does not create a new entry but updates an entry already present>>>existing|is always ignored>>>never|always creates an entry>>>always}@@
- are the ARP sysctls enough on their own to prevent the poisoning of the gateway? @@{enough:>no: the static entry or filtering is needed>>>no|yes, arp_accept=0 is enough>>>yes}@@
""",
    """
**Indice 1.** Le premier point de la section @@ref:arp-sysctls@@ répond à la première question, son
dernier paragraphe à la seconde.
""": """
**Hint 1.** The first item of section @@ref:arp-sysctls@@ answers the first question, its last
paragraph the second one.
""",
    """
**Solution.** `arp_accept=0` (défaut) empêche la **création** d'une entrée depuis une réponse non
sollicitée, mais une entrée **existante** est quand même mise à jour — d'où le besoin de pinger la
passerelle d'abord pour que l'empoisonnement prenne. Aucun sysctl ne protège donc à lui seul :
c'est l'entrée statique `PERMANENT` ou le filtrage `arp` qui figent le couple. Question évaluée
par le formulaire.
""": """
**Solution.** `arp_accept=0` (the default) prevents the **creation** of an entry from an
unsolicited reply, but an **existing** entry is still updated — hence the need to ping the
gateway first for the poisoning to take hold. No sysctl therefore protects on its own: it is
the static `PERMANENT` entry or the `arp` filtering that freezes the pair. Question graded
by the form.
""",
    "arp_accept met à jour une entrée existante ; les sysctl seuls ne suffisent pas": "arp_accept updates an existing entry; the sysctls alone are not enough",
    "Partie 7 — Serveur DHCP pirate": "Part 7 — Rogue DHCP server",
    "Monter un serveur DHCP pirate": "Setting up a rogue DHCP server",
    """
`pc` reçoit sa configuration par **DHCP** du `router`. Un attaquant peut se placer en homme du
milieu **sans ARP** en lançant un serveur DHCP pirate qui s'annonce comme passerelle
(section @@ref:rogue-dhcp@@). Sur `mx`, lancez :
""": """
`pc` gets its configuration by **DHCP** from the `router`. An attacker can become a man in the
middle **without ARP** by running a rogue DHCP server that announces itself as the gateway
(section @@ref:rogue-dhcp@@). On `mx`, run:
""",
    """
Depuis `m2`, listez les serveurs DHCP qui répondent (section @@ref:rogue-dhcp@@) :
`nmap --script broadcast-dhcp-discover -e eth0`. Un second serveur répond désormais : il
s'annonce passerelle (*Router*) `{mx}`. L'évaluation le détecte avec sa sonde cachée, qui compte les serveurs DHCP. **Remarque :**
une entrée ARP statique ou un filtre `arp` sur `m1` ne changent **rien** ici — c'est un autre
vecteur. La parade est côté commutateur (*DHCP snooping*).
""": """
From `m2`, list the DHCP servers that answer (section @@ref:rogue-dhcp@@):
`nmap --script broadcast-dhcp-discover -e eth0`. A second server now answers: it announces
itself as gateway (*Router*) `{mx}`. The evaluation detects it with its hidden probe, which counts the DHCP servers. **Note:**
a static ARP entry or an `arp` filter on `m1` changes **nothing** here — this is another
vector. The defence is on the switch side (*DHCP snooping*).
""",
    """
**Indice 1.** Le serveur pirate et la façon de compter les serveurs DHCP sont dans la section
@@ref:rogue-dhcp@@ ; les options de `dnsmasq` y sont commentées.
""": """
**Hint 1.** The rogue server and how to count the DHCP servers are in section @@ref:rogue-dhcp@@;
the options of `dnsmasq` are commented there.
""",
    """
**Indice 2.**

- `dnsmasq` n'affiche rien et passe en arrière-plan : `pgrep -a dnsmasq` sur `mx` dit s'il tourne, et
  `/var/log/rogue-dhcp.log` ce qu'il a fait.
- `failed to create listening socket … Address already in use` : un `dnsmasq` tourne déjà sur `mx` ;
  relancez les deux lignes, la première l'arrête.
- `nmap` doit annoncer deux réponses (`Response 1 of 2`, `Response 2 of 2`). Il doit encore répondre au
  moment de l'évaluation : n'arrêtez pas `dnsmasq` après l'observation.
""": """
**Hint 2.**

- `dnsmasq` displays nothing and goes to the background: `pgrep -a dnsmasq` on `mx` tells whether it is
  running, and `/var/log/rogue-dhcp.log` what it did.
- `failed to create listening socket … Address already in use`: a `dnsmasq` is already running on `mx`;
  run the two lines again, the first one stops it.
- `nmap` must announce two answers (`Response 1 of 2`, `Response 2 of 2`). It must still answer at the
  time of the evaluation: do not stop `dnsmasq` after the observation.
""",
    """
**Indice 3.** Sur `mx` :

```
{cmds}pgrep -a dnsmasq
```

puis sur `m2` :

```
nmap --script broadcast-dhcp-discover -e eth0
```

Laissez `dnsmasq` tourner sur `mx`.
""": """
**Hint 3.** On `mx`:

```
{cmds}pgrep -a dnsmasq
```

then on `m2`:

```
nmap --script broadcast-dhcp-discover -e eth0
```

Leave `dnsmasq` running on `mx`.
""",
    """
**Solution.**
```
{cmds}```
La sonde (`spy`) envoie une requête DHCP et voit **deux** serveurs : le `router` (`{gw_ip}`) et le
pirate sur `mx` (`{mx}`), qui s'annonce passerelle. `rogue_detected` est vrai dès qu'une réponse
DHCP annonce une passerelle ≠ `router`. Sur `m2`, `nmap --script broadcast-dhcp-discover -e eth0`
liste les deux réponses (*Server Identifier* `{gw_ip}` et `{mx}`).
""": """
**Solution.**
```
{cmds}```
The probe (`spy`) sends a DHCP request and sees **two** servers: the `router` (`{gw_ip}`) and the
rogue one on `mx` (`{mx}`), which announces itself as the gateway. `rogue_detected` is true as soon
as a DHCP reply announces a gateway ≠ `router`. On `m2`, `nmap --script broadcast-dhcp-discover -e
eth0` lists both replies (*Server Identifier* `{gw_ip}` and `{mx}`).
""",
    "un serveur DHCP pirate (passerelle ≠ `router`) répond sur le réseau": "a rogue DHCP server (gateway ≠ `router`) answers on the network",
    "DHCP pirate : comprendre et parer": "Rogue DHCP: understanding and defending",
    """
- comment un serveur DHCP pirate place-t-il l'attaquant en homme du milieu ? @@{why_mitm:>il annonce l'attaquant comme passerelle (et DNS) de la victime>>>gateway|il chiffre le trafic>>>crypto|il éteint le vrai routeur>>>kill}@@
- une entrée ARP statique sur `m1` protège-t-elle contre ce vecteur ? @@{arp_helps:>non, c'est un autre vecteur (défense en profondeur)>>>no|oui, elle bloque tout>>>yes}@@
- quelle parade, côté réseau, contre un DHCP pirate ? @@{parade:>le DHCP snooping du commutateur (réponses DHCP admises sur le seul port du serveur)>>>snooping|augmenter le bail>>>lease|désactiver ARP>>>noarp}@@
""": """
- how does a rogue DHCP server make the attacker a man in the middle? @@{why_mitm:>it announces the attacker as the victim's gateway (and DNS server)>>>gateway|it encrypts the traffic>>>crypto|it shuts down the real router>>>kill}@@
- does a static ARP entry on `m1` protect against this vector? @@{arp_helps:>no, it is another vector (defence in depth)>>>no|yes, it blocks everything>>>yes}@@
- which defence, on the network side, against a rogue DHCP server? @@{parade:>DHCP snooping on the switch (DHCP replies allowed only on the port of the server)>>>snooping|lengthening the lease>>>lease|turning off ARP>>>noarp}@@
""",
    """
**Indice 1.** Les trois réponses sont dans la section @@ref:rogue-dhcp@@ : ce que le pirate annonce,
ce que valent les parades des parties 4 et 5 contre lui, et la parade côté réseau.
""": """
**Hint 1.** The three answers are in section @@ref:rogue-dhcp@@: what the rogue announces, what the
defences of parts 4 and 5 are worth against it, and the defence on the network side.
""",
    """
**Indice 2.**

- Dans la sortie de `nmap` sur `m2`, comparez les lignes `Router` et `Domain Name Server` des deux
  réponses.
- Pour l'entrée statique : demandez-vous si l'attaquant a eu besoin d'envoyer une fausse réponse ARP.
- Pour la parade, cherchez l'équipement par lequel passent toutes les réponses DHCP du réseau.
""": """
**Hint 2.**

- In the output of `nmap` on `m2`, compare the lines `Router` and `Domain Name Server` of the two
  answers.
- For the static entry: ask yourself whether the attacker had to send a false ARP reply.
- For the defence, look for the device through which all the DHCP answers of the network pass.
""",
    """
**Indice 3.** Sur `m2`, le serveur de `mx` étant lancé :

```
nmap --script broadcast-dhcp-discover -e eth0 | grep -E 'Response|Identifier|Router|Domain Name'
```

Prenez la réponse dont le `Server Identifier` est l'adresse de `mx` et lisez vers qui un client qui
l'accepte enverrait ses paquets et ses questions DNS. Relisez ensuite la fin du premier paragraphe et le
paragraphe « Parade » de la section @@ref:rogue-dhcp@@.
""": """
**Hint 3.** On `m2`, with the server of `mx` running:

```
nmap --script broadcast-dhcp-discover -e eth0 | grep -E 'Response|Identifier|Router|Domain Name'
```

Take the answer whose `Server Identifier` is the address of `mx` and read to whom a client that accepts
it would send its packets and its DNS questions. Then read again the end of the first paragraph and the
"Defence" paragraph of section @@ref:rogue-dhcp@@.
""",
    """
**Solution.** Le pirate s'annonce passerelle/DNS : la victime route tout vers l'attaquant, sans
trame ARP forgée. Une entrée ARP statique n'y change rien (vecteur différent → défense en
profondeur). La parade réseau est le *DHCP snooping* du commutateur. Question évaluée par le
formulaire.
""": """
**Solution.** The rogue server announces itself as gateway/DNS: the victim routes everything to
the attacker, without a single forged ARP frame. A static ARP entry changes nothing (a different
vector → defence in depth). The network defence is *DHCP snooping* on the switch. Question graded
by the form.
""",
    "DHCP pirate : annonce une passerelle ; ARP statique n'aide pas ; parade = DHCP snooping": "rogue DHCP: announces a gateway; static ARP does not help; defence = DHCP snooping",
    "Partie 8 — Redirection ICMP": "Part 8 — ICMP redirect",
    "Durcir m1 contre les redirections ICMP": "Hardening m1 against ICMP redirects",
    """
Dernier vecteur : la **redirection ICMP** (section @@ref:icmp-redirect@@). Durcissez `m1` pour
qu'elle ignore les redirections qu'elle reçoit sur `eth0`.
""": """
Last vector: the **ICMP redirect** (section @@ref:icmp-redirect@@). Harden `m1` so that it
ignores the redirects it receives on `eth0`.
""",
    """
L'évaluation lit `accept_redirects` sur `m1` (il doit valoir `0` sur `all` et sur `eth0`), puis sa
sonde cachée envoie à `m1` une redirection forgée : `m1` doit l'ignorer (`ip route get` montre
toujours la passerelle `router`).
""": """
The evaluation reads `accept_redirects` on `m1` (it must be `0` on `all` and on `eth0`), then its
hidden probe sends `m1` a forged redirect: `m1` must ignore it (`ip route get` still shows the
gateway `router`).
""",
    """
**Indice 1.** Le paramètre `accept_redirects`, et la raison des deux réglages, sont dans la section
@@ref:icmp-redirect@@.
""": """
**Hint 1.** The `accept_redirects` parameter, and the reason for the two settings, are in section
@@ref:icmp-redirect@@.
""",
    """
**Indice 2.**

- Après le réglage, relisez les deux valeurs avec `sysctl`, sans `-w`.
- Un seul des deux réglages ne protège pas : `m1` accepte la redirection dès que `all` **ou** `eth0`
  vaut 1.
- Le réglage se fait sur `m1`, la victime, pas sur `router`.
""": """
**Hint 2.**

- After the setting, read the two values again with `sysctl`, without `-w`.
- Only one of the two settings does not protect: `m1` accepts the redirect as soon as `all` **or**
  `eth0` is 1.
- The setting is made on `m1`, the victim, not on `router`.
""",
    """
**Indice 3.** Sur `m1` :

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
sysctl net.ipv4.conf.all.accept_redirects net.ipv4.conf.eth0.accept_redirects
ip route get {ext1}
```

Les deux valeurs doivent être `0`, et la route vers `ext1` passer `via` l'adresse de `router`.
""": """
**Hint 3.** On `m1`:

```
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.eth0.accept_redirects=0
sysctl net.ipv4.conf.all.accept_redirects net.ipv4.conf.eth0.accept_redirects
ip route get {ext1}
```

Both values must be `0`, and the route to `ext1` must go `via` the address of `router`.
""",
    """
**Solution.**
```
{cmds}```
`accept_redirects=0` (sur `all` **et** `eth0`) fait ignorer les redirections ICMP : la redirection
forgée par la sonde (« pour `{ext1}`, passe par `{decoy}` ») laisse `ip route get {ext1}` sur
`via {gw_ip}`. Une règle `nftables` `icmp type redirect drop` dans une chaîne `input` a le même
effet (l'élément `redirect_ignored` la compte, `redirect_hardened` ne lit que le sysctl).
""": """
**Solution.**
```
{cmds}```
`accept_redirects=0` (on `all` **and** `eth0`) makes the host ignore ICMP redirects: the redirect
forged by the probe ("for `{ext1}`, go through `{decoy}`") leaves `ip route get {ext1}` on
`via {gw_ip}`. An `nftables` rule `icmp type redirect drop` in an `input` chain has the same
effect (the element `redirect_ignored` counts it, `redirect_hardened` reads the sysctl only).
""",
    "m1 ignore les redirections ICMP (accept_redirects=0 sur all et eth0)": "m1 ignores ICMP redirects (accept_redirects=0 on all and eth0)",
    "m1 ignore la redirection ICMP forgée par la sonde (sa route vers ext1 passe toujours par la passerelle)": "m1 ignores the ICMP redirect forged by the probe (its route to ext1 still goes through the gateway)",
    "Redirection ICMP : comprendre et parer": "ICMP redirect: understanding and defending",
    """
- que permet une redirection ICMP forgée ? @@{attack:>détourner une route de la victime vers l'attaquant>>>reroute|chiffrer le trafic>>>crypto|scanner les ports>>>scan}@@
- quel paramètre durcit la victime ? @@{parade:>net.ipv4.conf.*.accept_redirects=0>>>accept_redirects|ip_forward=1>>>forward|arp_accept=1>>>arp}@@
""": """
- what does a forged ICMP redirect allow? @@{attack:>diverting a route of the victim to the attacker>>>reroute|encrypting the traffic>>>crypto|scanning the ports>>>scan}@@
- which parameter hardens the victim? @@{parade:>net.ipv4.conf.*.accept_redirects=0>>>accept_redirects|ip_forward=1>>>forward|arp_accept=1>>>arp}@@
""",
    """
**Indice 1.** Le début de la section @@ref:icmp-redirect@@ dit à quoi sert une redirection et ce qu'en
fait un attaquant ; son paragraphe « Parade » nomme le paramètre.
""": """
**Hint 1.** The start of section @@ref:icmp-redirect@@ says what a redirect is for and what an
attacker does with it; its "Defence" paragraph names the parameter.
""",
    """
**Indice 2.**

- Une redirection acceptée se voit dans `ip route get` : demandez-vous quel mot de sa réponse elle
  change.
- Pour le paramètre, cherchez lequel décide de ce que `m1` fait d'une redirection reçue.
""": """
**Hint 2.**

- An accepted redirect shows in `ip route get`: ask yourself which word of its answer it changes.
- For the parameter, look for the one that decides what `m1` does with a redirect it receives.
""",
    """
**Indice 3.** Sur `m1` :

```
ip route get {ext1}
```

L'adresse après `via` est ce qu'une redirection forgée remplace : cherchez, au dernier paragraphe de la
section @@ref:icmp-redirect@@, par quoi. Le paramètre est celui que vous avez réglé à la question
précédente.
""": """
**Hint 3.** On `m1`:

```
ip route get {ext1}
```

The address after `via` is what a forged redirect replaces: look, in the last paragraph of section
@@ref:icmp-redirect@@, for what replaces it. The parameter is the one you set in the previous question.
""",
    """
**Solution.** Une redirection ICMP forgée (type 5, source = la vraie passerelle) détourne une route
de la victime vers l'attaquant. On s'en protège avec `accept_redirects=0` sur `all` **et** sur
l'interface (`secure_redirects`, activé par défaut, ne joue pas tant que `shared_media` vaut 1, sa
valeur par défaut). Question évaluée par le formulaire.
""": """
**Solution.** A forged ICMP redirect (type 5, source = the real gateway) diverts a route of the
victim to the attacker. The protection is `accept_redirects=0` on `all` **and** on the interface
(`secure_redirects`, on by default, plays no part as long as `shared_media` is 1, its default
value). Question graded by the form.
""",
    "redirection ICMP : détourne une route ; parade = accept_redirects=0": "ICMP redirect: diverts a route; defence = accept_redirects=0",
    "Partie 6 — Surveillance et détection": "Part 6 — Monitoring and detection",
    "Surveiller avec arpwatch": "Monitoring with arpwatch",
    """
Sur le `router`, créez le fichier de données d'`arpwatch`, puis lancez-le (section
@@ref:monitoring@@) :

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

Laissez-le tourner (gardez ce terminal ouvert). Attaquez cette fois `m2`, et non `m1` : vos parades
des parties 4 et 5 protègent `m1`, et `ettercap` ne parviendrait même pas à la joindre. Sur `m2`,
faites d'abord `ip neigh flush all` puis un `ping` de la passerelle, pour qu'`arpwatch` apprenne le
vrai couple de `m2` ; puis, depuis `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /PASSERELLE// /M2//
```

Observez les alertes d'`arpwatch`.
""": """
On the `router`, create the data file of `arpwatch`, then run it (section
@@ref:monitoring@@):

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

Leave it running (keep this terminal open). This time attack `m2`, not `m1`: your defences of parts
4 and 5 protect `m1`, and `ettercap` would not even reach it. On `m2`, first run `ip neigh flush
all` then a `ping` of the gateway, so that `arpwatch` learns the real pair of `m2`; then, from `mx`:

```
ettercap -T -q -i eth0 -M arp:remote /GATEWAY// /M2//
```

Observe the alerts of `arpwatch`.
""",
    """
**Indice 1.** `arpwatch`, son fichier de données et ses alertes sont décrits dans la section
@@ref:monitoring@@ ; la commande d'attaque est celle de la section @@ref:poisoning@@, avec `m2` pour
victime.
""": """
**Hint 1.** `arpwatch`, its data file and its alerts are described in section @@ref:monitoring@@;
the attack command is the one of section @@ref:poisoning@@, with `m2` as the victim.
""",
    """
**Indice 2.**

- `arpwatch` rend la main aussitôt, sans message ? Le fichier `/var/lib/arpwatch/arp.dat` manque.
- L'ordre compte : `arpwatch` d'abord, puis le `ping` de `m2`, puis l'attaque. S'il n'a pas vu le vrai
  couple de `m2`, il ne peut pas signaler un changement.
- Au moment de l'évaluation, `arpwatch` doit encore tourner : `pgrep -a arpwatch` dans un autre terminal
  de `router`. `Ctrl-C` ou la fermeture du terminal l'arrêtent.
""": """
**Hint 2.**

- `arpwatch` returns at once, without a message? The file `/var/lib/arpwatch/arp.dat` is missing.
- The order matters: `arpwatch` first, then the `ping` of `m2`, then the attack. If it has not seen the
  true pair of `m2`, it cannot report a change.
- At the time of the evaluation, `arpwatch` must still be running: `pgrep -a arpwatch` in another
  terminal of `router`. `Ctrl-C` or closing the terminal stops it.
""",
    """
**Indice 3.** Sur `router`, dans un terminal qui reste ouvert :

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

puis sur `m2` :

```
ip neigh flush all
ping -c 1 {gw_ip}
```

et sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Quittez `ettercap` par `q`, et laissez `arpwatch` tourner.
""": """
**Hint 3.** On `router`, in a terminal that stays open:

```
touch /var/lib/arpwatch/arp.dat
arpwatch -d -i eth0
```

then on `m2`:

```
ip neigh flush all
ping -c 1 {gw_ip}
```

and on `mx`:

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Quit `ettercap` with `q`, and leave `arpwatch` running.
""",
    """
**Solution.**
```
{cmds}```
L'évaluation vérifie avec `pgrep` qu'`arpwatch` tourne sur le `router`. L'attaque observée : sur
`m2`, `ip neigh flush all; ping -c 1 {gw_ip}` ; sur `mx`,
`ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//`. Le `router` reçoit lui aussi de fausses
réponses (« l'IP de `m2` est à la MAC de `mx` ») : `arpwatch` affiche
`changed ethernet address (m2.lab)`, puis une ligne `ethernet mismatch` par fausse réponse
(`flip flop` désigne un retour à la MAC précédente). Contre `m1` protégée (parties 4 et 5),
l'attaque échoue dès la résolution (`m1` ne répond pas aux requêtes ARP de `mx`) et `arpwatch` ne
signale rien.
""": """
**Solution.**
```
{cmds}```
The evaluation checks with `pgrep` that `arpwatch` runs on the `router`. The attack watched: on
`m2`, `ip neigh flush all; ping -c 1 {gw_ip}`; on `mx`,
`ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//`. The `router` also receives false
replies ("the IP of `m2` is at the MAC of `mx`"): `arpwatch` prints
`changed ethernet address (m2.lab)`, then one `ethernet mismatch` line per false reply (`flip flop`
means a return to the previous MAC). Against `m1` protected (parts 4 and 5), the attack fails at
the resolution (`m1` does not answer the ARP requests of `mx`) and `arpwatch` reports nothing.
""",
    "arpwatch tourne sur `router`": "arpwatch runs on `router`",
    "Reconnaître l'attaque": "Recognising the attack",
    """
- le titre (en anglais, sans le nom de la machine) du rapport par lequel `arpwatch` signale une MAC changée pour une IP connue : @@{alert_title:[A-Za-z0-9 ().:-]+}@@
- à l'œil, dans le cache (`ip neigh`), comment repère-t-on l'empoisonnement ? @@{spot:>l'IP de la passerelle pointe vers une MAC inhabituelle (celle de l'attaquant)>>>two_macs|le cache est vide>>>empty|les entrées deviennent PERMANENT toutes seules>>>permanent}@@
""": """
- the title (without the name of the machine) of the report with which `arpwatch` tells a changed MAC for a known IP: @@{alert_title:[A-Za-z0-9 ().:-]+}@@
- by eye, in the cache (`ip neigh`), how is the poisoning spotted? @@{spot:>the IP of the gateway points to an unusual MAC (the attacker's)>>>two_macs|the cache is empty>>>empty|the entries become PERMANENT by themselves>>>permanent}@@
""",
    """
**Indice 1.** Les alertes d'`arpwatch`, et ce que l'attaque change dans un cache, sont dans la section
@@ref:monitoring@@.
""": """
**Hint 1.** The alerts of `arpwatch`, and what the attack changes in a cache, are in section
@@ref:monitoring@@.
""",
    """
**Indice 2.**

- Chaque rapport d'`arpwatch` a un titre, sur sa ligne `Subject:`, suivi du nom de la machine : comparez
  celui qui paraît quand `m2` fait son premier `ping` et celui qui paraît quand l'attaque commence.
- Dans un cache, regardez la ligne de la passerelle avant et pendant l'attaque.
""": """
**Hint 2.**

- Each report of `arpwatch` has a title, on its `Subject:` line, followed by the name of the machine:
  compare the one that appears when `m2` does its first `ping` with the one that appears when the attack
  starts.
- In a cache, look at the line of the gateway before and during the attack.
""",
    """
**Indice 3.** Refaites l'attaque contre `m2`, `arpwatch -d -i eth0` tournant sur `router`. Sur `mx` :

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

Sur `router`, lisez le titre du rapport sur `m2` qui donne à la fois une nouvelle et une ancienne
adresse MAC. Sur `m2`, avant puis pendant l'attaque :

```
ip neigh show {gw_ip}
```

et comparez l'adresse MAC avec celles de `router` et de `mx` (`ip -br link show eth0`).
""": """
**Hint 3.** Do the attack against `m2` again, with `arpwatch -d -i eth0` running on `router`. On
`mx`:

```
ettercap -T -q -i eth0 -M arp:remote /{gw_ip}// /{m2}//
```

On `router`, read the title of the report on `m2` that gives both a new and an old MAC address. On `m2`,
before then during the attack:

```
ip neigh show {gw_ip}
```

and compare the MAC address with those of `router` and of `mx` (`ip -br link show eth0`).
""",
    """
**Solution.** `changed ethernet address` (ou `flip flop` en cas de va-et-vient) signale une MAC
changée pour une IP connue. Dans le cache, l'empoisonnement se voit à l'IP de la passerelle qui
pointe soudain vers la MAC de l'attaquant au lieu de la vraie.
""": """
**Solution.** `changed ethernet address` (or `flip flop` when it goes back and forth) reports a
changed MAC for a known IP. In the cache, the poisoning shows as the IP of the gateway suddenly
pointing to the MAC of the attacker instead of the real one.
""",
    "alerte 'changed ethernet address' ; l'IP de la passerelle pointe vers une MAC inhabituelle": "alert 'changed ethernet address'; the IP of the gateway points to an unusual MAC",
}}
