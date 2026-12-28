"""nftables-nat — Traduction d'adresses : six thèmes, un routeur par thème.

Six small sites share one "Internet" (the network ``wan``); the part N of the lab is done on the
router ``rN`` of site N and on that router only, so that every part is independent of the others:

1. ``r1`` — source NAT: ``masquerade`` for a private LAN (nothing answers without it: the Internet
   hosts have no route to the private networks);
2. ``r2`` — static 1:1 NAT: a second public address dedicated to a server (``dnat`` in, ``snat to``
   out, placed before the masquerade that is given);
3. ``r3`` — publishing a server: port forwarding for the Internet, for the router itself (``nat``
   chain of the ``output`` hook) and for the LAN (hairpin NAT);
4. ``r4`` — layer-4 load balancing (``numgen``);
5. ``r5`` — transparent proxy (``redirect``) and an exception placed before it;
6. ``r6`` — NAT is not a firewall: a ``forward`` filter chain next to a NAT that is given.

Every router has ``eth0`` on its LAN and ``eth1`` on the WAN.  ``r2``, ``r5`` and ``r6`` start with
rules already loaded (``/etc/nftables.conf``): what their part must not depend on.

Grading uses the "hidden mirror" of ``lib/hidden_mirror.py`` / ``lib/firewall.py``: the ruleset
loaded on each ``rN`` is transplanted on its hidden clone ``rN_h`` at each evaluation, and the test
HTTP servers (which answer SERVER / SERVER_IP / SERVER_PORT / CLIENT_IP / CLIENT_PORT) are
questioned from the clones of the hosts, so that the effect of each translation is *observed*.  No
NAT statement is parsed: any correct way of writing a rule is accepted.  The clones of the Internet
hosts have a route to every LAN (the visible ones have none), so that no probe needs a translation
for its return path.  What blocks counts only when a flow of the same part that must pass does (part 6:
the intrusion of the neighbour is blocked only if a connection that must cross ``r6`` still does).  The
forms (typed observations) are graded from the generated data.  States: ``solve_part1`` to
``solve_part6``, each writing and loading the reference file of its router only, with the forms of its
part (each gives its part and nothing else); ``final``, the six of them (100/100).  Texts are French
(``tr()``) with their English in ``_TRANSLATIONS``, identifiers English.
"""

import base64
import random
from dataclasses import dataclass
from ipaddress import IPv4Network, ip_address
from typing import Dict, List

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr
from SRE.lib_sre import hint, info_subtitle, info_toc, instructor, shuffled_choices
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import set_net_config_entry, set_ip_forward, set_sysctl, get_net_config_from_topology
from state_helpers import restore_firewall, save_firewall
import firewall
import hidden_mirror

default_language = "fr"
tr = make_tr(default_language)

# evaluated at import time, before _TRANSLATIONS (end of the file): the English inline too
title = tr("nftables : NAT, répartition de charge et proxy (nat)",
           en="nftables: NAT, load balancing and proxy (nat)")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
export_kathara_project = True
# An evaluation loads six rulesets and runs about thirty probes on 36 containers.
eval_interval_without_exam_mode = 120
eval_before_exit = True
allow_save_restore = True

SVC_PORT = 9000        # the "Internet" service of ext1 (to observe a source NAT)
FWD_PORT = 8080        # WAN port of r3 (and r6) forwarded to port 80 of the published server
VIP_PORT = 80          # WAN port of r4 shared between web4a and web4b
PROXY_PORT = 3128      # the local proxy of r5
INTRANET_PORT = 8081   # the service of srv6 that is NOT published
LB_REQUESTS = 8        # requests of the load-balancing probe

# The evaluation: the rulesets are read at step 1, loaded on the clones at LOAD_STEP, probed at PROBE_STEP.
LOAD_STEP, PROBE_STEP = 2, 3

# The addresses of the "Internet": never routed (RFC 2544), visibly not private, and not the
# documentation addresses of the examples of the course.
WAN_RANGE = IPv4Network("198.18.0.0/15")

SITES = (1, 2, 3, 4, 5, 6)
ROUTERS = tuple(f"r{n}" for n in SITES)
WAN_HOSTS = ("ext1", "ext2")
# The hosts of each site (site N = part N = router rN); every router: eth0 = its LAN, eth1 = the WAN.
SITE_HOSTS = {
    1: ("pc1",),
    2: ("srv2", "pc2"),
    3: ("web3", "pc3"),
    4: ("web4a", "web4b"),
    5: ("pc5", "admin"),
    6: ("srv6",),
}
HOST_SITE = {host: n for n, hosts in SITE_HOSTS.items() for host in hosts}

_TOPOLOGY = {f"lan{n}": {f"r{n}": 0, **{host: 0 for host in SITE_HOSTS[n]}} for n in SITES}
_TOPOLOGY["wan"] = {**{router: 1 for router in ROUTERS}, **{host: 0 for host in WAN_HOSTS}}

_SPECS = {
    **{router: {"color": "salmon"} for router in ROUTERS},
    **{host: {} for host in HOST_SITE},
    **{host: {"color": "lightgreen"} for host in ("srv2", "web3", "web4a", "web4b", "srv6")},
    **{host: {"color": "lightgrey"} for host in WAN_HOSTS},
}
_FULL_TOPOLOGY, _FULL_SPECS = hidden_mirror.expand_topology(_TOPOLOGY, _SPECS)

# The test HTTP servers (machine, port, name answered in SERVER=), on the visible machines and on
# their clones.
SERVERS = (
    ("ext1", 80, "ext1"), ("ext1", SVC_PORT, "ext1"),
    ("pc1", 80, "pc1"),
    ("srv2", 80, "srv2"),
    ("web3", 80, "web3"),
    ("web4a", 80, "web4a"), ("web4b", 80, "web4b"),
    ("r5", PROXY_PORT, "proxy"),
    ("srv6", 80, "srv6"), ("srv6", INTRANET_PORT, "intranet"),
)

# A Linux router that sends a packet back through the interface it came in by (hairpin) also sends
# an ICMP redirect to the sender: turned off, the captures of part 3 only show the connection.
NO_REDIRECTS = {f"net.ipv4.conf.{scope}.send_redirects": 0 for scope in ("all", "default", "eth0", "eth1")}

# The tables of the reference solution and their base chains ({table: {chain: declaration}}): the
# text loaded by `initial` (the rules given on r2 / r5 / r6) and by `final`, and quoted in the
# instructor's solutions.
NAT_TABLE = "ip nat"
FILTER_TABLE = "ip filter"
CHAINS = {
    NAT_TABLE: {
        "prerouting": "type nat hook prerouting priority dstnat; policy accept;",
        "output": "type nat hook output priority -100; policy accept;",
        "postrouting": "type nat hook postrouting priority srcnat; policy accept;",
    },
    FILTER_TABLE: {
        "forward": "type filter hook forward priority filter; policy drop;",
    },
}
CONF_FILE = "/etc/nftables.conf"
CONF_HEADER = "#!/usr/sbin/nft -f\nflush ruleset\n\n"
# A form answer that a few tries would find (a choice in a list, an exit code, a count, one of two or
# three addresses) is graded for the instructor only: shown in a self-evaluation, its grade would let a
# student try them all. The other answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE


def render_tables(tables: Dict[str, Dict[str, List[str]]]) -> str:
    """The ``table … { … }`` blocks of an nftables file holding the given rules
    (``{table: {chain: [rule, ...]}}``, the tables and chains being those of ``CHAINS``)."""
    lines = []
    for table, chains in tables.items():
        lines.append(f"table {table} {{")
        for name, rules in chains.items():
            lines += [f"    chain {name} {{", f"        {CHAINS[table][name]}"]
            lines += [f"        {rule}" for rule in rules]
            lines.append("    }")
        lines.append("}")
    return "\n".join(lines) + "\n"


def nft_chain(table: str, chain: str) -> str:
    """The command line that creates a base chain of ``CHAINS``."""
    return f"nft 'add chain {table} {chain} {{ {CHAINS[table][chain]} }}'"


def nft_rule(table: str, chain: str, rule: str, verb: str = "add") -> str:
    """The command line that adds (``add``: at the end, ``insert``: first) a rule to a chain."""
    return f"nft '{verb} rule {table} {chain} {rule}'"


def visible(machine: str) -> str:
    """The name of the visible machine a clone copies (the name itself for a visible machine)."""
    return machine[:-2] if machine.endswith("_h") else machine


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # the order of the options of the dropdowns (0: as written, a project of before this field)
    choice_seed: int = 0

    @classmethod
    def generate(cls):
        data = cls()
        data.nets.wan = random_ipv4networks(24, from_network=WAN_RANGE)[0]
        lans = random_ipv4networks(
            masks=[24] * len(SITES),
            from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")],
        )
        for n, lan in zip(SITES, lans):
            setattr(data.nets, f"lan{n}", lan)
        random_ips_from_topology(data, _TOPOLOGY)
        # the second public address of r2 (part 2), in the WAN like the first one
        used = [ip for ip in vars(data.ips).values() if ip.network == data.nets.wan]
        data.ips.r2_public = random_ipv4s(data.nets.wan, 1, exclude_ips=used)[0]
        hidden_mirror.copy_addressing(data, _TOPOLOGY)
        data.choice_seed = random.randint(1, 2**31)
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _FULL_TOPOLOGY
    _machine_specs = _FULL_SPECS
    _network_specs = {'lan1': {'mode': 'cable'}, 'lan6': {'mode': 'cable'}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.routers = sorted(hidden_mirror.router_machines(self._topology))  # r1 … r6 and their clones
        self.net_config = self.build_net_config()

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("La traduction d'adresses"), tag="nat")
            + tr("""
La **traduction d'adresses** (NAT, *Network Address Translation*) consiste, pour un routeur, à
**réécrire les adresses IP**, et souvent les ports, des paquets qui le traversent.

### @@sec:why@@ Pourquoi traduire

Le NAT est né de la pénurie d'adresses IPv4. Les réseaux internes utilisent des adresses
**privées** (RFC 1918 : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), que chacun peut
réutiliser chez soi parce qu'elles ne sont pas routées sur Internet. Une machine qui n'a qu'une
adresse privée ne peut donc pas recevoir de réponse d'Internet : le routeur de sortie doit
substituer à son adresse une adresse **publique**, la sienne. La traduction sert aussi à
**publier** un serveur interne derrière l'adresse publique du routeur, à **répartir** des
connexions entre plusieurs serveurs et à **détourner** un trafic vers un mandataire (*proxy*).

### @@sec:vocabulary@@ Le vocabulaire

| terme | ce qui est réécrit | usage |
|-------|--------------------|-------|
| SNAT (*source NAT*) | l'adresse **source**, et au besoin le port source | faire sortir un réseau privé derrière une adresse publique fixe |
| *masquerade* | l'adresse source, remplacée par celle de l'interface de sortie | la même chose, quand l'adresse publique n'est pas connue d'avance |
| DNAT (*destination NAT*) | l'adresse de **destination**, et éventuellement le port | publier un serveur interne, répartir la charge |
| redirection de port (*port forwarding*) | la destination d'une connexion qui vise un port du routeur | « le port 8080 du routeur mène au port 80 du serveur interne » |
| *redirect* | la destination, remplacée par la machine elle-même | remettre un trafic à un proxy local (proxy transparent) |

Quand plusieurs machines sortent derrière **une seule** adresse, le routeur doit parfois changer
aussi le **port source** pour distinguer leurs connexions : on parle de NAPT, ou de PAT (*port
address translation*). C'est ce que fait une box d'accès à Internet.

### @@sec:not-a-firewall@@ Ce que le NAT n'est pas

Le NAT n'est **pas un pare-feu** : il traduit, il ne filtre pas. Un réseau privé n'est
injoignable de l'extérieur que parce que ses adresses n'y sont pas routées : une machine placée du
côté extérieur du routeur (chez le fournisseur d'accès, sur le même réseau d'immeuble) qui se
donne une route vers le réseau privé **à travers le routeur** l'atteint sans obstacle, puisque le
routeur fait suivre ce qu'aucune règle n'arrête. La vraie protection est le filtrage (chaîne
`forward`, section @@ref:nat-filter@@). Le NAT a aussi un coût : le
serveur ne voit plus la véritable adresse du client, et les protocoles qui transportent des
adresses dans leurs données (FTP, SIP) ne fonctionnent qu'avec des modules d'assistance du noyau
(*helpers*).

**Comment lire ce cours.** La section @@ref:basics@@ résume nftables (hooks, tables, chaînes,
règles, commande `nft`) : parcourez-la si le filtrage avec nftables vous est familier, lisez-la
sinon. Les sections @@ref:conntrack@@ et @@ref:chains@@ valent pour toutes les traductions ; les
sections @@ref:snat@@ à @@ref:nat-filter@@ traitent chacune d'un usage, dans l'ordre des parties du
TP (sortir d'un réseau privé, publier un serveur, répartir la charge, détourner vers un proxy,
filtrer ce qui est traduit) ; la section @@ref:observe@@ dit comment vérifier une traduction, et
les deux dernières rassemblent les bonnes pratiques et les commandes. Les sous-sections marquées
« pour aller plus loin » ne servent pas au TP.
""")
            + info_subtitle(tr("nftables en bref"), tag="basics")
            + tr("""
Sous Linux, la traduction d'adresses est faite **dans le noyau** par Netfilter, comme le
filtrage, et se configure avec la même commande, **`nft`** (nftables). Cette section résume ce
qu'il faut savoir de nftables pour ce TP. Les machines du TP ont nftables 1.1.3
(`nft --version`), la version de Debian 13.

### @@sec:hooks@@ Le trajet d'un paquet : les hooks

Un **hook** (point d'accrochage) est un endroit du trajet d'un paquet dans le noyau où Netfilter
appelle les chaînes qui s'y sont accrochées :

```
                              +-------- processus locaux --------+
                              ^                                  |
                            input                              output
                              ^                                  v
 --> ingress --> prerouting --+--> forward ----------------------+--> postrouting --> egress -->
                 DNAT     (routage)                                   SNAT
                 redirect                                             masquerade
```

- `prerouting` : tous les paquets **reçus**, avant la décision de routage (« ce paquet est-il
  pour moi, ou à faire suivre ? ») ;
- `input` : les paquets **destinés à la machine** ;
- `forward` : les paquets qui **traversent** la machine, reçus par une interface et routés vers
  une autre (elle doit faire office de routeur : `net.ipv4.ip_forward=1`) ;
- `output` : les paquets **émis par les processus de la machine** ;
- `postrouting` : tous les paquets qui **partent**, routés ou émis localement, juste avant
  d'être confiés à l'interface de sortie.

| paquet | hooks traversés, dans l'ordre |
|--------|-------------------------------|
| reçu et destiné à la machine | `prerouting`, `input` |
| reçu et routé vers une autre machine | `prerouting`, `forward`, `postrouting` |
| émis par la machine | `output`, `postrouting` |

Deux autres hooks sont attachés à une interface, au ras de la carte réseau : `ingress`, avant
`prerouting` (familles `netdev` et `inet`), et `egress`, après `postrouting` (famille `netdev`).
Ils servent à filtrer très tôt ou très tard ; la traduction d'adresses ne s'y fait pas.

### @@sec:structure@@ Tables, chaînes de base et priorités

Un jeu de règles (*ruleset*) est fait de **tables**, qui contiennent des **chaînes**, qui
contiennent des **règles**. Il est vide au départ, et les noms des tables et des chaînes sont
libres.

- une **table** appartient à une **famille**, qui fixe les paquets qu'elle voit : `ip` (IPv4),
  `ip6` (IPv6) ou `inet` (les deux) ; les familles `arp`, `bridge` et `netdev` ne servent pas
  ici ;
- une **chaîne de base** est accrochée à un hook. Sa déclaration donne son **type** (`filter`
  pour filtrer, `nat` pour traduire), son **hook**, sa **priorité** et sa **politique** par
  défaut, le verdict des paquets qu'aucune règle n'a arrêtés (`accept` ou `drop` ; `accept` si
  l'on ne dit rien) ;
- une **chaîne régulière** n'a pas de hook : on y arrive par un saut (`jump`, `goto`) depuis une
  autre chaîne de la même table.

En ligne de commande :

```
nft add table <famille> <table>
nft 'add chain <famille> <table> <chaîne> { type <type> hook <hook> priority <priorité>; policy <politique>; }'
nft add chain <famille> <table> <chaîne>          # une chaîne régulière
```

Par exemple, la table `ip nat` et sa chaîne `postrouting` :

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

La **priorité** ordonne les chaînes accrochées à un même hook, de la plus petite valeur à la
plus grande. Les valeurs usuelles ont un nom :

| nom | valeur | usage |
|-----|--------|-------|
| `raw` | -300 | avant le suivi de connexion |
| (pas de nom) | -200 | le suivi de connexion lui-même, aux hooks `prerouting` et `output` |
| `mangle` | -150 | modification des paquets |
| `dstnat` | -100 | traduction de la destination (hook `prerouting`) |
| `filter` | 0 | filtrage |
| `security` | 50 | modules de sécurité (SELinux) |
| `srcnat` | 100 | traduction de la source (hook `postrouting`) |

À son arrivée, un paquet passe donc par le suivi de connexion, puis par la traduction de sa
destination, puis par le filtrage ; à son départ, par le filtrage puis par la traduction de sa
source.

Plusieurs chaînes de base, de la même table ou de tables différentes, peuvent être accrochées au
même hook : un paquet les traverse **toutes**. `drop` est définitif (le paquet est détruit, plus
aucune chaîne ne le voit) ; `accept` ne vaut que pour la chaîne de base en cours : le paquet
passe à la suivante, qui peut encore le détruire.

### @@sec:rules@@ Règles et critères

Une **règle** est une suite de **critères** puis d'**actions**, évalués de gauche à droite ; dès
qu'un critère n'est pas satisfait, le paquet passe à la règle suivante. Les règles d'une chaîne
sont évaluées **dans l'ordre**, et la première qui rend un verdict décide : l'ordre des règles
fait partie de la politique.

```
nft add rule <famille> <table> <chaîne> <critères…> <actions…>
```

par exemple `nft add rule ip nat postrouting ip saddr 192.168.1.0/24 masquerade`.

| critère | signification |
|---------|---------------|
| `iifname "eth1"` | interface d'**entrée** (aux hooks `prerouting`, `input` et `forward`) |
| `oifname "eth1"` | interface de **sortie** (aux hooks `forward`, `output` et `postrouting`) |
| `ip saddr 192.168.1.0/24`, `ip daddr 203.0.113.1` | adresse source, destination (une adresse, un réseau, une plage `A-B`) |
| `tcp dport 8080`, `udp dport 53` | port de destination (`sport` : port source) ; nommer le port implique le protocole |
| `tcp dport { 80, 443 }` | un **ensemble** de valeurs |
| `meta l4proto tcp` | protocole de niveau 4 |
| `ct state established,related` | état de la connexion (section @@ref:ct-states@@) |
| `ct status dnat` | la connexion a subi un DNAT (`ct status snat` : un SNAT) |
| `ip saddr != 192.168.1.0/24` | négation d'un critère |

Les verdicts sont `accept` (le paquet passe), `drop` (il est détruit en silence), `reject` (il
est détruit et l'émetteur est prévenu) et `jump` / `goto` (vers une chaîne régulière). `counter`
(compter) et `log` (journaliser) agissent sans rendre de verdict. Les **traductions** (`snat`,
`masquerade`, `dnat`, `redirect`) sont des actions propres aux chaînes de type `nat`
(section @@ref:chains@@).

### @@sec:ct-states@@ Le suivi de connexion

Netfilter mémorise les **connexions** en cours (*connection tracking*, ou *conntrack*) : une
connexion TCP, mais aussi un échange UDP ou ICMP, reconnus à leurs adresses et à leurs ports.
Chaque paquet reçoit ainsi un **état**, que les règles testent avec `ct state` :

- `new` : le paquet ouvre une connexion, ou appartient à une connexion dont on n'a encore vu
  qu'un seul sens ;
- `established` : le paquet appartient à une connexion dont on a vu des paquets dans les deux
  sens ; la toute première réponse est déjà dans cet état ;
- `related` : le paquet est lié à une connexion connue (une erreur ICMP qui la concerne) ;
- `invalid` : le paquet ne correspond à rien de connu.

Un filtre s'en sert pour distinguer le sens d'un échange : la règle `ct state
established,related accept`, placée en tête d'une chaîne de filtrage, accepte d'un coup toutes
les réponses, et il ne reste à autoriser que les **nouvelles** connexions voulues. La traduction
d'adresses s'en sert plus encore (section @@ref:conntrack@@).

### @@sec:nft-cli@@ La commande nft et les fichiers de règles

```
nft list ruleset                       # tout le jeu de règles (vide au départ)
nft -a list ruleset                    # avec le handle (numéro) de chaque règle
nft list table ip nat                  # une table
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add rule ip nat prerouting iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80'
nft 'insert rule ip nat prerouting iifname "eth0" tcp dport 80 redirect to :3128'
nft delete rule ip nat prerouting handle 3
nft flush chain ip nat prerouting
nft delete table ip nat
nft flush ruleset
```

- `add rule` ajoute la règle en **fin** de chaîne, `insert rule` en **tête** ;
- `delete rule … handle 3` supprime la règle dont `nft -a list ruleset` affiche `# handle 3` ;
  `flush chain` vide une chaîne, `delete table` supprime une table et tout son contenu, `flush
  ruleset` efface **toutes** les tables ;
- **le shell passe avant `nft`** : les points-virgules, les guillemets et les accolades ont un
  sens pour lui. Dès qu'une commande en contient, entourez d'apostrophes tout ce qui suit `nft`.

Le **handle** d'une règle est le numéro que `nft -a` affiche en fin de ligne :

```
r3:~# nft -a list chain ip nat prerouting
table ip nat {
        chain prerouting { # handle 1
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80 # handle 2
                iifname "eth1" tcp dport 8443 dnat to 192.168.1.10:443 # handle 3
        }
}
```

`nft insert rule ip nat prerouting handle 3 …` place une règle avant la règle 3, `add rule …
handle 3` après ; `replace rule … handle 3` la remplace. Un handle n'est pas un numéro de ligne :
il ne change pas quand on ajoute ou retire d'autres règles, et un handle qui n'existe pas donne
`Error: Could not process rule: No such file or directory`.

Sur un vrai routeur, les règles s'écrivent dans un **fichier**, dans la syntaxe qu'affiche `nft
list ruleset` :

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

```
nft -c -f /etc/nftables.conf      # vérifie le fichier sans rien changer
nft -f /etc/nftables.conf         # le charge
```

Le chargement est **atomique** : le fichier est appliqué en entier ou, à la moindre erreur, pas
du tout. Il commence par `flush ruleset` : sans cela, le recharger ajouterait ses règles une
seconde fois à la suite des premières ; pour ne remplacer que sa propre table, il commence par
`destroy table ip nat` à la place.
`{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf` sauvegarde le jeu de règles
en place, `flush ruleset` en tête. Les règles tapées avec `nft` sont
**volatiles** : elles disparaissent au redémarrage ; sous Debian, le service `nftables` charge
`/etc/nftables.conf` au démarrage.
""")
            + info_subtitle(tr("NAT et suivi de connexion"), tag="conntrack")
            + tr("""
La traduction d'adresses repose entièrement sur le **suivi de connexion**
(section @@ref:ct-states@@) : le noyau ne traduit pas des paquets isolés, il traduit des
**connexions**.

### @@sec:first-packet@@ Une décision par connexion

- la traduction est **décidée une seule fois**, sur le **premier paquet** de la connexion (état
  `new`) : lui seul parcourt les chaînes de type `nat`, et la décision est inscrite dans l'entrée
  de la connexion ;
- les paquets suivants de la connexion sont traduits de la même façon, sans que les règles
  soient consultées ;
- les paquets **de retour** sont traduits **en sens inverse**, automatiquement : on n'écrit
  jamais de règle pour le retour.

### @@sec:tuples@@ Les deux sens d'une connexion

L'entrée d'une connexion contient deux descriptions : le sens **aller** (*original*), tel que
le premier paquet est arrivé, et le sens **retour** (*reply*), tel que les réponses sont
attendues. Sans traduction, la seconde est le miroir de la première ; une traduction la modifie.
La commande `conntrack -L` (paquet `conntrack`, installé sur les machines du TP) affiche les
connexions suivies, chacune sur une ligne (coupée en deux ici) : le sens aller, puis le sens
retour. Après un SNAT :

```
tcp      6 431995 ESTABLISHED src=192.168.1.20 dst=198.51.100.7 sport=40312 dport=80
                              src=198.51.100.7 dst=203.0.113.1 sport=80 dport=40312 [ASSURED] mark=0 use=1
```

le client `192.168.1.20` s'adresse à `198.51.100.7`, dont les réponses sont attendues vers
`203.0.113.1`, l'adresse publique du routeur : le routeur les reconnaît et les rend au client.
Après un DNAT du port 8080 du routeur vers le port 80 du serveur interne `192.168.1.10` :

```
tcp      6 431990 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=51514 dport=8080
                              src=192.168.1.10 dst=198.51.100.7 sport=80 dport=51514 [ASSURED] mark=0 use=1
```

le client a visé `203.0.113.1:8080`, et les réponses sont attendues de `192.168.1.10:80`.

La traduction inverse se fait au hook symétrique. La réponse à une connexion qui a subi un SNAT
retrouve sa vraie destination en `prerouting`, donc **avant** le routage : le routeur sait alors
vers quelle machine interne la faire suivre. La réponse à une connexion qui a subi un DNAT
retrouve l'adresse publique comme source en `postrouting`, juste avant de partir.

### @@sec:ct-consequences@@ Conséquences pratiques

- modifier ou supprimer une règle ne change rien aux connexions **déjà suivies** : elles gardent
  leur traduction jusqu'à leur fin. Pour essayer une règle, ouvrez une **nouvelle** connexion
  (chaque `curl` en ouvre une) ; `conntrack -F` vide la table des connexions ;
- une règle de traduction ne peut tester que ce que porte le premier paquet : interface,
  adresses, protocole, ports ;
- le compteur (`counter`) d'une règle de traduction avance d'un paquet par **connexion**, pas
  par paquet ;
- un échange UDP ou ICMP est suivi comme une connexion ; son entrée, et sa traduction avec elle,
  disparaît après 30 secondes sans trafic (120 secondes pour un flux UDP établi, 5 jours pour une
  connexion TCP établie).
""")
            + info_subtitle(tr("Les chaînes de type nat"), tag="chains")
            + tr("""
Les règles de traduction se placent dans des chaînes de base de **type `nat`**, et nulle part
ailleurs : `nft` refuse une traduction dans une chaîne de type `filter`. Le type `nat` existe
dans les familles `ip`, `ip6` et `inet`.

### @@sec:nat-hooks@@ Les quatre hooks du type nat

| hook | priorité | traductions permises | paquets concernés |
|------|----------|----------------------|-------------------|
| `prerouting` | `dstnat` (-100) | `dnat`, `redirect` | ce qui **arrive** par une interface |
| `output` | `dstnat` (-100) | `dnat`, `redirect` | ce que le routeur **émet lui-même** |
| `postrouting` | `srcnat` (100) | `snat`, `masquerade` | ce qui **part** par une interface |
| `input` | `srcnat` (100) | `snat` | ce qui est **destiné au routeur** (rare) |

- le **DNAT** se fait **avant** la décision de routage : la destination doit être changée avant
  que le noyau décide si le paquet est pour lui ou à faire suivre, et par où l'envoyer ;
- le **SNAT** se fait **après** le routage, juste avant l'émission : l'interface de sortie est
  alors connue, et tout le reste du traitement (le routage, le filtrage) a vu la vraie source ;
- les paquets que le routeur émet lui-même ne passent pas par `prerouting` : un DNAT qui doit
  valoir pour eux s'écrit dans une chaîne `output` (section @@ref:nat-output@@).

`nft` refuse une traduction placée au mauvais hook (un `dnat` ou un `redirect` en `postrouting`, un
`masquerade` en `prerouting`) ou dans une chaîne de type `filter` :
`Error: Could not process rule: Operation not supported`.

### @@sec:nat-table@@ Déclarer la table et ses chaînes

```
table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

soit, en ligne de commande (les apostrophes protègent du shell les accolades et les
points-virgules) :

```
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

Le nom de la table est libre (`nat` par habitude), et l'on ne déclare que les chaînes dont on a
besoin. La politique reste `accept` : une chaîne `nat` traduit, elle ne filtre pas.

### @@sec:nat-rules@@ Les règles d'une chaîne nat

- une chaîne `nat` n'est parcourue que par le **premier paquet** de chaque connexion
  (section @@ref:first-packet@@) ;
- la **première règle** dont tous les critères sont satisfaits et qui porte une traduction
  (`snat`, `masquerade`, `dnat`, `redirect`) décide pour la connexion : les règles suivantes ne
  sont pas consultées. L'ordre des règles compte donc ici aussi ;
- une connexion qui n'en satisfait aucune passe **sans traduction** ;
- une règle `accept` placée avant une traduction en dispense les connexions qu'elle désigne :
  `ip daddr 192.168.0.0/16 accept` avant un `masquerade` laisse leur adresse aux paquets destinés
  à d'autres réseaux privés ;
- le critère d'interface est `iifname` en `prerouting` (par où le paquet est arrivé) et
  `oifname` en `postrouting` (par où il sort) ; `oifname` n'a pas de sens en `prerouting`, le
  routage n'ayant pas encore eu lieu ;
- on ne **filtre** pas dans une chaîne `nat` : elle ne voit qu'un paquet par connexion. Le
  filtrage se fait dans des chaînes de type `filter` (section @@ref:nat-filter@@) ;
- le routeur doit **router** : `sysctl net.ipv4.ip_forward` doit afficher 1.

### @@sec:nat-inet@@ Dans une table inet (pour aller plus loin)

Une table de la famille `inet` traduit IPv4 et IPv6 (depuis le noyau 5.2). Quand la traduction
donne une adresse, on précise la version d'IP : `dnat ip to 192.168.1.10:80`, `snat ip to
203.0.113.1`. Sans elle, `nft` refuse la règle et demande `dnat ip` ou `dnat ip6`, sauf si la règle
teste déjà un champ IPv4 (`ip daddr …`) ; il la réaffiche de toute façon avec `dnat ip to`.
`masquerade` et `redirect`, qui ne donnent pas d'adresse, s'écrivent sans changement.
""")
            + info_subtitle(tr("SNAT et masquerade"), tag="snat")
            + tr("""
La traduction de la source s'écrit dans la chaîne `postrouting`. Dans les exemples de ce cours,
le réseau privé est `192.168.1.0/24`, du côté de l'interface `eth0` du routeur, et l'extérieur
du côté de son interface `eth1`, dont l'adresse publique est `203.0.113.1`.

### @@sec:snat-to@@ snat : une adresse fixe

```
<critères…> snat to <adresse>
```

Par exemple :

```
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 oifname "eth1" snat to 203.0.113.1
}
```

Toute connexion qui vient du réseau privé `192.168.1.0/24` et sort par `eth1` part avec
l'adresse source `203.0.113.1`. Le serveur distant ne voit que cette adresse et lui répond ; le
routeur reconnaît la connexion et rend la réponse à la bonne machine interne.

### @@sec:masquerade@@ masquerade : l'adresse de l'interface de sortie

`masquerade` est un SNAT dont on n'écrit pas l'adresse : le noyau prend celle de l'interface par
laquelle la connexion sort.

```
<critères…> masquerade
```

Par exemple :

```
ip saddr 192.168.1.0/24 oifname "eth1" masquerade
```

| critère | `snat to A` | `masquerade` |
|---------|-------------|--------------|
| adresse source après traduction | l'adresse A, écrite dans la règle | celle de l'interface de sortie |
| à utiliser quand | l'adresse publique est fixe, ou l'interface en porte plusieurs | l'adresse n'est pas connue d'avance (DHCP, PPP…) |
| hook | `postrouting` (et `input`) | `postrouting` seulement |

### @@sec:snat-options@@ Ports, groupes d'adresses et options (pour aller plus loin)

- le routeur garde le **port source** quand il le peut ; si ce port sert déjà à une autre
  connexion traduite, il en choisit un autre : c'est ainsi que plusieurs machines partagent une
  seule adresse ;
- `ip protocol tcp snat to 203.0.113.1:1024-65535` et `ip protocol tcp masquerade to
  :1024-65535` restreignent les ports source utilisables (une traduction qui nomme des ports
  exige que la règle dise d'abord le protocole) ;
- `snat to 203.0.113.10-203.0.113.20` répartit les connexions sur un **groupe** d'adresses ;
- des options se placent en fin de règle : `random` ou `fully-random` (ports tirés au hasard),
  `persistent` (un même client garde la même adresse du groupe à chaque connexion). Exemple :
  `masquerade random,persistent`.

### @@sec:snat-scope@@ Restreindre la règle

Restreignez toujours une traduction de source : `ip saddr` du réseau privé, `oifname` de
l'interface extérieure. Un `masquerade` sans critère traduirait aussi ce qui **entre** vers le
réseau interne, dont les serveurs ne verraient plus que l'adresse du routeur ; et il n'y a rien
à traduire entre deux réseaux internes qui se joignent déjà.
""")
            + info_subtitle(tr("DNAT et redirection de port"), tag="dnat")
            + tr("""
La traduction de la destination s'écrit dans la chaîne `prerouting`.

### @@sec:dnat-to@@ dnat : publier un serveur interne

```
<critères…> dnat to <adresse>
<critères…> dnat to <adresse>:<port>
```

Par exemple :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
}
```

Une connexion qui arrive par `eth1` sur le port TCP 8080 du routeur est envoyée au port 80 du
serveur interne `192.168.1.10` : c'est la **redirection de port**, qui publie un service
interne derrière l'adresse du routeur.

| règle | effet |
|-------|-------|
| `tcp dport 80 dnat to 192.168.1.10` | change l'adresse de destination ; le port est conservé |
| `tcp dport 8080 dnat to 192.168.1.10:80` | change l'adresse **et** le port |
| `tcp dport 8000-8010 dnat to 192.168.1.10` | toute une plage de ports, conservés tels quels |
| `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` | ne vaut que pour une des adresses du routeur, quelle que soit l'interface d'arrivée |

Une traduction qui nomme un port (`:80`) exige que la règle dise le protocole : `tcp dport …`
le fait (sinon : `transport protocol mapping is only valid after transport protocol match`).
Restreignez la règle à ce que vous publiez (interface ou adresse visée, protocole, port) : un
`dnat` sans critère enverrait au serveur tout ce qui arrive au routeur.

### @@sec:static-nat@@ NAT statique : une adresse publique pour une machine

Quand le routeur dispose de **plusieurs adresses publiques**, il peut en consacrer une à une
machine interne : c'est le NAT statique, ou « un pour un » (1:1). L'adresse publique `203.0.113.2`,
seconde adresse de l'interface `eth1` du routeur, est ici celle du serveur `192.168.1.10` :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.2 dnat to 192.168.1.10
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2
        ip saddr 192.168.1.0/24 oifname "eth1" masquerade
}
```

- **ce qui entre** : tout ce qui est destiné à `203.0.113.2` est envoyé au serveur. La règle n'a
  ni protocole ni port : tous les ports sont concernés, et conservés ;
- **ce qui sort** : les connexions que le serveur ouvre partent sous cette même adresse. `snat
  to` est ici nécessaire : `masquerade` prendrait l'adresse **principale** de l'interface (la
  première, `203.0.113.1`) ;
- **l'ordre** : la règle du serveur précède la règle générale du réseau. Placée après, elle ne
  serait jamais atteinte, la règle `masquerade` convenant déjà aux connexions du serveur
  (section @@ref:nat-rules@@) ;
- le routeur doit **porter** l'adresse (`ip addr add 203.0.113.2/24 dev eth1`) : c'est lui qui
  répond aux requêtes ARP qui la cherchent.

Vu d'Internet, le serveur a alors sa propre adresse publique, dans les deux sens ; le filtrage de
ce qui lui parvient reste l'affaire de la chaîne `forward` (section @@ref:nat-filter@@).

### @@sec:return-path@@ Le chemin du retour

Le serveur interne voit l'adresse **réelle** du client : seule la destination a changé. Sa
réponse doit **repasser par le routeur**, qui lui rend son adresse publique comme source : le
serveur doit donc avoir une route vers le client **par ce routeur** (sa route par défaut, en
général). Sinon la réponse arrive au client avec une adresse source qu'il ne connaît pas, et il
la rejette.

### @@sec:nat-output@@ Les paquets émis par le routeur lui-même

Ce que le routeur émet lui-même ne passe pas par `prerouting` : un `curl` lancé sur le routeur
vers sa propre adresse publique n'est pas traduit par les règles de cette chaîne. Pour que la
redirection vaille aussi pour lui, on la répète dans une chaîne `nat` du hook `output` :

```
nft 'add chain ip nat output { type nat hook output priority -100; policy accept; }'
nft 'add rule ip nat output ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80'
```

La priorité `-100` est la valeur du nom `dstnat`, que `nft list ruleset` affiche à sa place (on
peut aussi écrire `priority dstnat`). Le critère est l'adresse visée (`ip daddr`) : un paquet émis
par la machine n'a pas d'interface d'entrée.

### @@sec:hairpin@@ Le client et le serveur sur le même réseau (hairpin)

Une machine du réseau interne qui s'adresse à l'**adresse publique** du routeur pour joindre le
serveur interne se heurte à deux obstacles :

1. la règle de DNAT doit la concerner : `iifname "eth1"` ne vaut que pour ce qui arrive de
   l'extérieur ; `ip daddr 203.0.113.1`, qui désigne l'adresse visée, vaut pour les deux côtés ;
2. le serveur reçoit un paquet dont la source est une machine de son propre réseau, et lui
   répond **directement**, sans repasser par le routeur. Le client, qui s'est adressé à
   `203.0.113.1`, reçoit une réponse de `192.168.1.10` et la rejette.

Le remède est d'ajouter une traduction de source pour ces connexions-là, afin que le serveur
réponde au routeur (*hairpin NAT*) :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade
}
```

Le serveur ne voit plus alors que l'adresse du routeur pour ces clients internes ; l'autre
solution est de leur faire résoudre le nom du service en l'adresse interne du serveur.
""")
            + info_subtitle(tr("Dictionnaires et répartition de charge"), tag="load-balancing")
            + tr("""
L'adresse que donne une traduction n'est pas forcément écrite en dur : elle peut être
**calculée**, à partir d'un champ du paquet ou d'un numéro que le noyau fabrique.

### @@sec:nat-maps@@ Un dictionnaire dans une traduction

Un **dictionnaire** (*map*) associe une valeur à chaque clé. Écrit dans une règle de
traduction, il choisit l'adresse d'après un champ du paquet :

```
dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }
snat to ip saddr map { 192.168.1.0/24 : 203.0.113.1, 192.168.2.0/24 : 203.0.113.2 }
```

La première règle publie deux serveurs en une seule règle : le port 8080 mène au premier, le
port 8081 au second (le port est conservé). La seconde fait sortir deux réseaux privés derrière
deux adresses publiques. Une connexion dont le champ n'est pas une clé du dictionnaire n'est pas
traduite par la règle.

### @@sec:numgen@@ numgen : le tourniquet

Pour **répartir** des connexions entre plusieurs serveurs, la clé du dictionnaire est un numéro
que fabrique `numgen` :

```
iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

| expression | numéros obtenus | répartition |
|------------|-----------------|-------------|
| `numgen inc mod 2` | 0, 1, 0, 1… (un compteur) | un **tourniquet** (*round-robin*) strict |
| `numgen random mod 2` | 0 ou 1, au hasard | équilibrée en moyenne seulement |
| `numgen inc mod 10` avec `{ 0-5 : A, 6-9 : B }` | 0 à 9 | **pondérée** : six connexions sur dix au serveur A |

Avec trois serveurs : `mod 3`, et trois entrées dans le dictionnaire. Les critères de la règle
se placent **avant** `dnat` : le compteur n'avance que pour les connexions qui les satisfont.
Le numéro peut aussi choisir un **port** plutôt qu'une adresse :
`ip protocol tcp dnat to 192.168.1.10 : numgen inc mod 2 map { 0 : 4040, 1 : 4050 }`.

### @@sec:jhash@@ jhash : toujours le même serveur pour un client

`jhash` calcule le numéro à partir de champs du paquet : deux paquets qui ont les mêmes champs
obtiennent le même numéro.

```
iifname "eth1" tcp dport 80 dnat to jhash ip saddr mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

Un même client (une même adresse source) retombe ainsi toujours sur le même serveur : c'est la
**persistance**, utile quand le serveur garde un état de session. `jhash ip saddr . tcp dport`
hache plusieurs champs à la fois.

### @@sec:lb-limits@@ Ce que cette répartition fait, et ne fait pas

- comme toute règle de traduction, celle-ci n'est parcourue que par le **premier paquet** de
  chaque connexion : la répartition se fait **par connexion**, et tous les paquets d'une
  connexion vont au même serveur ;
- le serveur voit l'adresse réelle du client, et sa réponse doit repasser par le routeur
  (section @@ref:return-path@@) ;
- c'est une répartition de niveau 4, **sans surveillance** : le routeur continue d'envoyer des
  connexions à un serveur en panne. Un vrai répartiteur de charge teste ses serveurs et retire
  celui qui ne répond plus.
""")
            + info_subtitle(tr("redirect et proxy transparent"), tag="redirect")
            + tr("""
### @@sec:redirect-to@@ redirect : vers la machine elle-même

**`redirect`** est un DNAT vers **la machine elle-même** : la destination devient l'adresse du
routeur sur l'interface par laquelle le paquet est arrivé, et le port celui que l'on indique :

```
<critères…> redirect to :<port>
```

Par exemple :

```
iifname "eth0" tcp dport 80 redirect to :3128
```

Toute connexion HTTP (port 80) qui arrive par `eth0`, **quelle que soit sa destination**, est
remise au processus local qui écoute sur le port 3128. Sans `to`, `redirect` garde le port : il
ne change que l'adresse.

`redirect` se place en `prerouting` (ce qui arrive au routeur) ou en `output` (ce que la machine
émet elle-même). Restreignez-le à l'interface du réseau interne : sans `iifname "eth0"`, la
règle capterait aussi le port 80 du côté extérieur.

### @@sec:transparent-proxy@@ Le proxy transparent

C'est le principe du **proxy transparent** : le client croit parler au serveur distant, sans
aucune configuration de son côté. Le proxy reçoit la requête, retrouve le serveur visé (par
l'en-tête `Host:` de la requête, ou par la destination d'origine, que le suivi de connexion a
gardée), peut filtrer, journaliser ou mettre en cache, puis interroge le vrai serveur à la
place du client. Les portails captifs des réseaux Wi-Fi publics fonctionnent ainsi.

Ses limites : le serveur final voit l'adresse du proxy, pas celle du client ; et HTTPS ne se
laisse pas intercepter ainsi, le proxy n'ayant pas le certificat du serveur visé.
""")
            + info_subtitle(tr("Translation et filtrage"), tag="nat-filter")
            + tr("""
Sur un vrai routeur, la traduction (chaînes `nat`) et le filtrage (chaînes `filter`)
cohabitent. Un routeur qui traduit sans filtrer fait suivre tout ce qu'il sait router, traduit ou
non : c'est le filtre, et lui seul, qui décide de ce qui passe.

### @@sec:what-forward-sees@@ Ce que voit la chaîne forward

Les priorités (section @@ref:structure@@) fixent ce que chaque chaîne voit : le DNAT se fait en
`prerouting`, **avant** le filtrage ; le SNAT en `postrouting`, **après** lui. Une chaîne
`forward` de type `filter` voit donc les paquets **après le DNAT et avant le SNAT** :

| connexion | ce que voit la chaîne `forward` |
|-----------|---------------------------------|
| du réseau interne vers l'extérieur (SNAT) | la source **d'origine** : l'adresse privée du client, pas l'adresse publique du routeur |
| de l'extérieur vers un serveur publié (DNAT) | la destination **réelle** : l'adresse et le port du serveur interne, pas ceux du routeur |

Il en va de même des réponses, puisque la traduction inverse se fait aux hooks symétriques
(section @@ref:tuples@@) : la chaîne `forward` raisonne toujours sur les adresses **internes**.

### @@sec:filter-rules@@ Les règles de filtrage d'un routeur qui traduit

```
table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                iifname "eth1" ip daddr 192.168.1.10 tcp dport 80 accept
        }
}
```

- la première règle accepte les réponses, dans les deux sens ;
- la deuxième laisse sortir le réseau interne ;
- la troisième ouvre le service publié, par son adresse et son port **internes** : le port 8080
  du routeur n'apparaît pas dans le filtre. On peut aussi écrire `ct status dnat accept`, qui
  accepte toute connexion à laquelle une règle de DNAT s'est appliquée : une seule règle pour
  tous les services publiés.

Une redirection de port demande donc **deux** règles : la traduction, dans une chaîne `nat`, et
l'autorisation, dans la chaîne `forward`. Oublier la seconde est l'erreur la plus courante sur
un routeur dont la politique est `drop`. De même, un trafic remis à un processus du routeur par
`redirect` (section @@ref:redirect@@) arrive dans sa chaîne `input`, avec le port du processus
comme destination : c'est ce port-là que le filtre doit ouvrir.
""")
            + info_subtitle(tr("Observer et vérifier une traduction"), tag="observe")
            + tr("""
### @@sec:test-servers@@ Les serveurs de test

Le plus direct est d'interroger avec `curl` un serveur de test qui **répond par ce qu'il voit** :
son nom, l'adresse et le port où la connexion lui est arrivée, l'adresse et le port du client.

```
SERVER=web1                # qui a répondu
SERVER_IP=192.168.1.10     # l'adresse où la connexion est arrivée...
SERVER_PORT=80             # ... et le port
CLIENT_IP=203.0.113.1      # le client, tel que le serveur le voit
CLIENT_PORT=40312
```

| traduction | ce que montre la réponse |
|------------|--------------------------|
| SNAT, `masquerade` | `CLIENT_IP` est l'adresse extérieure du routeur, et non celle du client |
| DNAT | `SERVER`, `SERVER_IP` et `SERVER_PORT` désignent le serveur interne, alors que le client a visé l'adresse et le port du routeur |
| répartition de charge | `SERVER` change d'une requête à l'autre |
| proxy transparent | c'est le proxy qui répond, sous son nom et sur son port |

### @@sec:capture@@ tcpdump, des deux côtés du routeur

`tcpdump` capture au ras de l'interface, à l'extérieur de tous les hooks : ce qu'il montre sur
une interface du routeur est le paquet tel qu'il circule sur le réseau de ce côté-là.

- sur l'interface **extérieure** (`tcpdump -n -i eth1 tcp port 80`), on ne voit que des adresses
  publiques : les paquets sortants **après** le SNAT, les paquets entrants **avant** le DNAT ;
- sur l'interface **intérieure** (`tcpdump -n -i eth0 tcp port 80`), on voit les adresses
  internes : la vraie source des clients, la vraie destination des serveurs.

Comparer les deux captures montre le même paquet **avant** et **après** sa traduction. Une
capture sur le serveur ou sur le client dit ce que chacun reçoit vraiment.

### @@sec:counters@@ Compteurs, connexions suivies, trace

- `nft list ruleset` : le jeu de règles est-il bien celui que vous croyez avoir chargé ?
- avec `counter` dans une règle de traduction (`… counter masquerade`), le compteur avance d'un
  paquet par **connexion** traduite : s'il ne bouge pas, la règle n'a pas été atteinte, ou ses
  critères ne conviennent pas ;
- `conntrack -L` montre la traduction retenue pour chaque connexion (section @@ref:tuples@@) ;
- pour suivre un paquet à travers toutes les chaînes, on le **trace** : une règle `meta nftrace
  set 1`, dans une chaîne de type `filter` accrochée à `prerouting` avec la priorité `raw`,
  marque les paquets à suivre, et `nft monitor trace` affiche les chaînes traversées, les règles
  satisfaites et leur verdict.

```
nft 'add chain ip nat trace_chain { type filter hook prerouting priority raw; }'
nft add rule ip nat trace_chain tcp dport 8080 meta nftrace set 1
nft monitor trace
```

### @@sec:pitfalls@@ Les pièges courants

| symptôme | cause probable |
|----------|----------------|
| rien ne traverse le routeur | le routage est désactivé (`sysctl net.ipv4.ip_forward` affiche 0) |
| la règle `dnat` semble sans effet | elle est testée **du mauvais côté** : une règle `iifname "eth1"` ne concerne ni une requête venue du réseau interne, ni une requête émise par le routeur lui-même (sections @@ref:nat-output@@ et @@ref:hairpin@@) |
| la nouvelle règle ne change rien | la connexion était déjà suivie et garde son ancienne traduction : refaites une requête (chaque `curl` ouvre une nouvelle connexion) |
| une autre règle s'applique à sa place | l'ordre des règles : la première qui convient l'emporte |
| le serveur reçoit la requête, le client n'a pas de réponse | la route de retour du serveur ne passe pas par le routeur (section @@ref:return-path@@) |
| le serveur ne voit plus que l'adresse du routeur | un `masquerade` trop large traduit aussi ce qui entre (section @@ref:snat-scope@@) |
| la traduction se fait, mais la connexion n'aboutit pas | sur un routeur qui filtre, la chaîne `forward` ne l'autorise pas (section @@ref:nat-filter@@) |
| `nft` refuse la règle | `Operation not supported` : une traduction dans une chaîne de type `filter`, ou au mauvais hook (section @@ref:nat-hooks@@) ; `transport protocol mapping…` : un port traduit sans protocole dans la règle (section @@ref:dnat-to@@) ; des guillemets ou des accolades que le shell a interprétés |
""")
            + info_subtitle(tr("Bonnes pratiques"), tag="practices")
            + tr("""
### @@sec:router-file@@ Le fichier type d'un routeur d'accès

Un routeur qui fait sortir son réseau interne (`eth0`) derrière son adresse extérieure
(`eth1`), publie un serveur web interne et filtre ce qui le traverse :

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                ip saddr 192.168.1.0/24 oifname "eth1" masquerade
        }
}

table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                ct status dnat accept
        }
}
```

### @@sec:principles@@ Les principes

- **traduire dans les chaînes `nat`, filtrer dans les chaînes `filter`** : une traduction
  n'autorise rien, et ne protège de rien ;
- **restreindre chaque traduction** : réseau source et interface de sortie pour un SNAT,
  interface ou adresse visée, protocole et port pour un DNAT ;
- **`masquerade`** quand l'adresse extérieure peut changer, **`snat to`** quand elle est fixe ;
- **penser au retour** : la réponse d'un serveur publié doit repasser par le routeur ;
- **penser au filtre** : une redirection de port demande aussi une règle dans `forward`, qui
  nomme l'adresse et le port **internes** ;
- **vérifier ce que voient les deux bouts** (les serveurs de test, `tcpdump`) plutôt que de
  relire seulement les règles ;
- **un fichier, chargé d'un bloc** et vérifié d'abord avec `nft -c -f`, plutôt que des commandes
  tapées une à une : les règles tapées avec `nft` disparaissent au redémarrage.
""")
            + info_subtitle(tr("Aide-mémoire"), tag="cheatsheet")
            + tr("""
| besoin | commande ou règle |
|--------|-------------------|
| état | `nft list ruleset`, `nft list table ip nat`, `nft -a list ruleset` (avec le numéro, *handle*, de chaque règle) |
| table et chaînes | `nft add table ip nat`, `nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'`, `nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'` |
| ajouter une règle | `nft 'add rule ip nat postrouting …'` (en fin de chaîne), `nft 'insert rule ip nat prerouting …'` (en tête) |
| SNAT | `ip saddr 192.168.1.0/24 oifname "eth1" masquerade`, `… snat to 203.0.113.1` |
| redirection de port | `iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80` |
| le routeur lui-même | chaîne `nat` du hook `output` (priorité `-100`) : `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` |
| *hairpin* | `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` et, en `postrouting`, `ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade` |
| NAT statique | `ip daddr 203.0.113.2 dnat to 192.168.1.10` et, en `postrouting` avant le `masquerade`, `ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2` |
| plusieurs services | `dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }` |
| répartition de charge | `iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }` |
| proxy transparent | `iifname "eth0" tcp dport 80 redirect to :3128` |
| filtrer ce qui est traduit | chaîne `forward` de type `filter` : `ip daddr 192.168.1.10 tcp dport 80 accept`, ou `ct status dnat accept` |
| supprimer | `nft delete rule ip nat prerouting handle N`, `nft flush chain ip nat prerouting`, `nft delete table ip nat` |
| fichier de règles | `nft -c -f fichier` (vérifier), `nft -f fichier` (charger) ; le fichier commence par `flush ruleset` et se charge d'un bloc ; `{ echo 'flush ruleset'; nft -s list ruleset; } > fichier` (sauvegarder) |
| tests | `curl -s -m 3 http://ADRESSE:PORT/`, `tcpdump -n -i eth1 tcp port 80`, `sysctl net.ipv4.ip_forward`, `conntrack -L` |
""")
        )

    # -- addresses and routes -------------------------------------------------------------------

    def build_net_config(self):
        """The addresses of the topology with the routes of a real access network: a default route
        through the router of the site on the LAN hosts, nothing but the connected networks on the
        routers and on the Internet hosts.  Only the hidden clones of the Internet hosts know the
        LANs (through each router): a probe never needs a translation for its return path, and the
        clone of ext2 is the neighbour who added a route.  r2 and its clone carry the second public
        address on eth1, after the first one (which stays the primary address: the one
        ``masquerade`` uses)."""
        d = self.data
        config = get_net_config_from_topology(net_scheme=self, gateway=None)
        default = IPv4Network("0.0.0.0/0")
        lan_routes = [(self.lan(n), self.wan_ip(n)) for n in SITES]
        for machine, entry in config.items():
            name = visible(machine)
            if name in HOST_SITE:
                routes = [(default, self.lan_ip(HOST_SITE[name]))]
            elif name in WAN_HOSTS and machine != name:
                routes = lan_routes
            else:
                routes = []
            for i, interface in enumerate(entry):
                if isinstance(interface, tuple):
                    entry[i] = (list(interface[0]), routes if i == 0 else [])
        for router in ("r2", "r2_h"):
            addresses, routes = config[router][1]
            config[router][1] = (addresses + [d.ips.r2_public], routes)
        return config

    def lan(self, n: int):
        """The private network of site *n*."""
        return getattr(self.data.nets, f"lan{n}")

    def wan_ip(self, n: int):
        """The (first) public address of the router of site *n*."""
        return getattr(self.data.ips, f"r{n}_wan").ip

    def lan_ip(self, n: int):
        """The address of the router of site *n* in its LAN."""
        return getattr(self.data.ips, f"r{n}_lan{n}").ip

    def host_ip(self, name: str):
        return getattr(self.data.ips, name).ip

    # -- the rules of the reference solution (used by `initial`, `final` and the instructor texts) --
    # every router: eth0 = LAN, eth1 = WAN

    def rule_masquerade(self, n: int) -> str:
        """What comes from the LAN of site *n* and leaves by the WAN interface is masqueraded
        (part 1 on r1; given on r2, r5 and r6)."""
        return f'ip saddr {self.lan(n)} oifname "eth1" masquerade'

    def rule_static_in(self) -> str:
        """Part 2: everything sent to the second public address of r2 goes to srv2."""
        return f'ip daddr {self.data.ips.r2_public.ip} dnat to {self.host_ip("srv2")}'

    def rule_static_out(self) -> str:
        """Part 2: srv2 leaves under the second public address (before the masquerade)."""
        return f'ip saddr {self.host_ip("srv2")} oifname "eth1" snat to {self.data.ips.r2_public.ip}'

    def rule_port_forward(self, n: int, by_interface: bool = False) -> str:
        """WAN:FWD_PORT of the router of site *n* -> port 80 of its server (part 3 on r3, by the
        address aimed at so that it also holds for the LAN; given on r6, by the interface)."""
        server = {3: "web3", 6: "srv6"}[n]
        criterion = 'iifname "eth1"' if by_interface else f"ip daddr {self.wan_ip(n)}"
        return f"{criterion} tcp dport {FWD_PORT} dnat to {self.host_ip(server)}:80"

    def rule_hairpin(self) -> str:
        """Part 3: a LAN client sent to web3 by the port forward is masqueraded, so that web3
        answers to r3."""
        return f'ip saddr {self.lan(3)} ip daddr {self.host_ip("web3")} tcp dport 80 masquerade'

    def rule_load_balancing(self) -> str:
        """Part 4: WAN:VIP_PORT of r4 -> web4a and web4b in turn."""
        return (f'iifname "eth1" tcp dport {VIP_PORT} dnat to numgen inc mod 2 '
                f'map {{ 0 : {self.host_ip("web4a")}, 1 : {self.host_ip("web4b")} }}')

    def rule_proxy_exception(self) -> str:
        """Part 5: the HTTP of admin is not handed to the proxy (placed before `rule_proxy`)."""
        return f'iifname "eth0" ip saddr {self.host_ip("admin")} tcp dport 80 accept'

    def rule_proxy(self) -> str:
        """Part 5: the HTTP leaving the LAN is handed to the local proxy of r5."""
        return f'iifname "eth0" tcp dport 80 redirect to :{PROXY_PORT}'

    def rules_forward(self) -> List[str]:
        """Part 6: the forward chain of r6 (policy drop): answers, the LAN going out, what the
        port forward translated."""
        return ["ct state established,related accept",
                'iifname "eth0" oifname "eth1" accept',
                "ct status dnat accept"]

    def given_tables(self, router: str) -> Dict[str, Dict[str, List[str]]]:
        """The rules loaded at start on *router* (r2, r5, r6): what its part relies on."""
        if router in ("r2", "r5"):
            return {NAT_TABLE: {"postrouting": [self.rule_masquerade(int(router[1]))]}}
        if router == "r6":
            return {NAT_TABLE: {"prerouting": [self.rule_port_forward(6, by_interface=True)],
                                "postrouting": [self.rule_masquerade(6)]}}
        return {}

    def reference_tables(self, router: str) -> Dict[str, Dict[str, List[str]]]:
        """The whole ruleset of *router* in the reference solution (given rules included)."""
        if router == "r1":
            return {NAT_TABLE: {"postrouting": [self.rule_masquerade(1)]}}
        if router == "r2":
            return {NAT_TABLE: {"prerouting": [self.rule_static_in()],
                                "postrouting": [self.rule_static_out(), self.rule_masquerade(2)]}}
        if router == "r3":
            return {NAT_TABLE: {"prerouting": [self.rule_port_forward(3)],
                                "output": [self.rule_port_forward(3)],
                                "postrouting": [self.rule_hairpin()]}}
        if router == "r4":
            return {NAT_TABLE: {"prerouting": [self.rule_load_balancing()]}}
        if router == "r5":
            return {NAT_TABLE: {"prerouting": [self.rule_proxy_exception(), self.rule_proxy()],
                                "postrouting": [self.rule_masquerade(5)]}}
        return {**self.given_tables("r6"), FILTER_TABLE: {"forward": self.rules_forward()}}

    def given_conf(self, router: str) -> str:
        """The ``/etc/nftables.conf`` written and loaded on *router* by `initial`."""
        return CONF_HEADER + render_tables(self.given_tables(router))

    def reference_conf(self, router: str) -> str:
        """The ``/etc/nftables.conf`` of *router* in the reference solution."""
        return CONF_HEADER + render_tables(self.reference_tables(router))

    def _start_config(self, given_file: bool):
        """What the machines need at start: addresses, routes, forwarding, empty rulesets on the
        routers, the given rules of r2 / r5 / r6, the test servers.  At start (*given_file*) the
        given rules are written into /etc/nftables.conf and loaded from it; restore() never
        rewrites that file, which the students edit (a save keeps it), and loads the same rules
        from the lab's text, before the recorded ruleset replaces them."""
        for m in self.get_machine_names():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=self.net_config[m])
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in self.routers))

        for router in self.routers:
            set_sysctl(self, router, NO_REDIRECTS)
            firewall.flush_ruleset(self, router)
        # The rules a part relies on without asking for them: on the visible routers only (a clone
        # gets the ruleset of its router at each evaluation).
        for router in ROUTERS:
            if self.given_tables(router):
                if given_file:
                    self.file(router, CONF_FILE, self.given_conf(router), permissions=0o644)
                    self.cmd(router, f"nft -f {CONF_FILE}")
                else:
                    self.cmd(router, self.given_load_cmd(router))

        # The test HTTP servers: the same ones on the visible machines (the students check their
        # translations by hand with curl) and on their hidden clones (the probes of the
        # evaluation).  A clone answers with the name of the machine it copies.
        for suffix in ("", "_h"):
            for machine, port, name in SERVERS:
                firewall.setup_http_server(self, machine + suffix, port, name)

    def given_load_cmd(self, router: str) -> str:
        """The given rules of *router* loaded without any file (base64, immune to quoting)."""
        encoded = base64.b64encode(self.given_conf(router).encode()).decode()
        return f"echo {encoded} | base64 -d | nft -f -"

    @sre_state(user_allowed=False)
    def initial(self):
        self._start_config(given_file=True)

    @sre_state(user_allowed=False)
    def save(self):
        """The work of the students is the firewall loaded in the kernel of the six routers (the
        grade probes it on their clones, never reading /etc/nftables.conf): the firewall of each
        router, nftables and iptables, is recorded with its counters.  The hosts carry nothing of
        theirs, and the hidden clones are loaded again at each evaluation."""
        for router in ROUTERS:
            save_firewall(self, router)

    @sre_state(user_allowed=False)
    def restore(self):
        """The configuration of the start without writing /etc/nftables.conf, then (step 2) the
        recorded firewall of each router in place of the given rules (a rule the student had
        removed stays removed); the records are removed."""
        self._start_config(given_file=False)
        for router in ROUTERS:
            restore_firewall(self, router, step=2)

    def _apply_reference(self, router: str):
        """The reference file of *router* written and loaded (the other routers untouched)."""
        self.file(router, CONF_FILE, self.reference_conf(router), permissions=0o644)
        self.cmd(router, f"nft -f {CONF_FILE}")

    @sre_state(user_allowed=False, description=tr("Partie 1 : le fichier de référence de r1 et les formulaires",
                                                  en="Part 1: the reference file of r1 and the forms"))
    def solve_part1(self):
        self._apply_reference("r1")

    @sre_state(user_allowed=False, description=tr("Partie 2 : le fichier de référence de r2 et le formulaire",
                                                  en="Part 2: the reference file of r2 and the form"))
    def solve_part2(self):
        self._apply_reference("r2")

    @sre_state(user_allowed=False, description=tr("Partie 3 : le fichier de référence de r3 et les formulaires",
                                                  en="Part 3: the reference file of r3 and the forms"))
    def solve_part3(self):
        self._apply_reference("r3")

    @sre_state(user_allowed=False, description=tr("Partie 4 : le fichier de référence de r4 et le formulaire",
                                                  en="Part 4: the reference file of r4 and the form"))
    def solve_part4(self):
        self._apply_reference("r4")

    @sre_state(user_allowed=False, description=tr("Partie 5 : le fichier de référence de r5 et les formulaires",
                                                  en="Part 5: the reference file of r5 and the forms"))
    def solve_part5(self):
        self._apply_reference("r5")

    @sre_state(user_allowed=False, description=tr("Partie 6 : le fichier de référence de r6 et les formulaires",
                                                  en="Part 6: the reference file of r6 and the forms"))
    def solve_part6(self):
        self._apply_reference("r6")

    @sre_state(user_allowed=False, description=tr("Toutes les parties : le fichier de référence de chaque routeur et les "
                                                  "formulaires",
                                                  en="Every part: the reference file of each router and the forms"))
    def final(self):
        """The reference solution (every point): the file of each router written and loaded."""
        for router in ROUTERS:
            self._apply_reference(router)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower()


def _is_int(answer, expected: int) -> bool:
    return ''.join(ch for ch in (answer or '') if ch.isdigit()) == str(expected)


def _same_ip(answer, expected) -> bool:
    """The address typed by a student (with or without a prefix) is *expected* (an interface or address)."""
    try:
        return ip_address(_norm(answer).split('/')[0]) == ip_address(str(expected).split('/')[0])
    except ValueError:
        return False


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        ext1, ext2 = d.ips.ext1.ip, d.ips.ext2.ip
        wan = {n: ns.wan_ip(n) for n in SITES}        # the public address of each router
        gw = {n: ns.lan_ip(n) for n in SITES}         # its address in its LAN
        lan = {n: ns.lan(n) for n in SITES}
        public2 = d.ips.r2_public.ip
        host = {name: ns.host_ip(name) for name in HOST_SITE}

        # ---- diagnostics, and the ruleset of each router loaded on its clone ----
        for router in ROUTERS:
            clone = router + "_h"
            for m in (router, clone):
                for cmd in ("ip -4 addr", "ip route", "cat /proc/sys/net/ipv4/ip_forward"):
                    self.test(m, cmd, allow_error=True)
            firewall.transplant_ruleset(self, src=router, dst=clone, apply_step=LOAD_STEP)
            self.test(clone, "nft list ruleset", step=PROBE_STEP, allow_error=True)

        # ---- the probes, from and to the clones ----
        def http(src, dst, port):
            """The answer of the test server *dst*:*port* asked from the clone *src*.  Each call
            registers its command: none may sit behind an `and` / `or`."""
            body, _ = firewall.probe_http(self, src, dst, port=port, step=PROBE_STEP)
            return body

        field = firewall.http_field

        # part 1 (r1): pc1 goes out; an Internet host that reaches pc1 keeps its address
        p1_out = http("pc1_h", ext1, SVC_PORT)
        p1_in = http("ext2_h", host["pc1"], 80)
        # part 2 (r2): the second public address leads to srv2; srv2 leaves under it, pc2 does not
        p2_in = http("ext2_h", public2, 80)
        p2_out = http("srv2_h", ext1, SVC_PORT)
        p2_other = http("pc2_h", ext1, SVC_PORT)
        # part 3 (r3): the published port from the Internet, from the router, from the LAN
        p3_wan = http("ext2_h", wan[3], FWD_PORT)
        p3_router = http("r3_h", wan[3], FWD_PORT)
        p3_lan = http("pc3_h", wan[3], FWD_PORT)
        # part 4 (r4): who answers LB_REQUESTS requests in a row.  Sent by the clone of ext1, so that a
        # balancing towards dead addresses (eight time-outs) does not delay the probes the clone of
        # ext2 runs for the other parts.
        p4_servers = firewall.probe_http_backends(self, "ext1_h", wan[4], port=VIP_PORT, n=LB_REQUESTS, step=PROBE_STEP)
        # part 5 (r5): the HTTP of pc5 and of admin, and the port 80 of the WAN side
        p5_lan = http("pc5_h", ext1, 80)
        p5_admin = http("admin_h", ext1, 80)
        p5_wan = http("ext2_h", wan[5], 80)
        # part 6 (r6): the neighbour with a route, the LAN going out, the published service
        p6_rules = firewall.get_nft_json(self, "r6")
        p6_service = http("r6_h", host["srv6"], INTRANET_PORT)
        p6_direct = firewall.probe_tcp_verdict(self, "ext2_h", host["srv6"], INTRANET_PORT, step=PROBE_STEP)
        p6_ping = firewall.probe_ping(self, "ext2_h", host["srv6"], step=PROBE_STEP)
        p6_out = http("srv6_h", ext1, SVC_PORT)
        p6_published = http("ext2_h", wan[6], FWD_PORT)

        # ---- what the probes say ----
        masquerade = field(p1_out, "CLIENT_IP") == str(wan[1])
        inbound_kept = field(p1_in, "SERVER") == "pc1" and field(p1_in, "CLIENT_IP") == str(ext2)

        static_in = field(p2_in, "SERVER") == "srv2"
        static_out = field(p2_out, "CLIENT_IP") == str(public2)
        others_kept = field(p2_other, "CLIENT_IP") == str(wan[2])

        port_forward = field(p3_wan, "SERVER") == "web3" and field(p3_wan, "SERVER_PORT") == "80"
        router_itself = field(p3_router, "SERVER") == "web3"
        hairpin = field(p3_lan, "SERVER") == "web3"
        internet_kept = port_forward and field(p3_wan, "CLIENT_IP") == str(ext2)

        answering = {name for name in p4_servers if name in ("web4a", "web4b")}

        redirect = field(p5_lan, "SERVER") == "proxy"
        wan_spared = field(p5_wan, "SERVER") != "proxy"
        admin_spared = field(p5_admin, "SERVER") == "ext1"

        forward_drop = firewall.hook_policy(p6_rules, "forward") == "drop"
        lan_out = field(p6_out, "SERVER") == "ext1"
        published = field(p6_published, "SERVER") == "srv6"
        # the negative probes only mean something while the service runs on the clone and while a connection that
        # must cross r6 still does (a bare policy drop blocks the intrusion and everything else)
        service_up = field(p6_service, "SERVER") == "intranet"
        intrusion_blocked = (service_up and p6_direct in ("dropped", "refused") and not p6_ping
                             and (lan_out or published))

        # The texts of a question are not indented: the first one starts at the margin, so an
        # indented one would be drawn as a code block.
        sites = tr("""
| partie | routeur : adresse LAN (`eth0`) / WAN (`eth1`) | réseau privé | machines du site |
|--------|-----------------------------------------------|--------------|------------------|
| 1 | **`r1`** : `{g1}` / `{w1}` | `lan1` : `{l1}` | `pc1` (`{pc1}`) |
| 2 | **`r2`** : `{g2}` / `{w2}` et `{public2}` | `lan2` : `{l2}` | `srv2` (`{srv2}`), `pc2` (`{pc2}`) |
| 3 | **`r3`** : `{g3}` / `{w3}` | `lan3` : `{l3}` | `web3` (`{web3}`), `pc3` (`{pc3}`) |
| 4 | **`r4`** : `{g4}` / `{w4}` | `lan4` : `{l4}` | `web4a` (`{web4a}`), `web4b` (`{web4b}`) |
| 5 | **`r5`** : `{g5}` / `{w5}` | `lan5` : `{l5}` | `pc5` (`{pc5}`), `admin` (`{admin}`) |
| 6 | **`r6`** : `{g6}` / `{w6}` | `lan6` : `{l6}` | `srv6` (`{srv6}`) |
| Internet | | `wan` : `{wan}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`) |
""").format(public2=public2, wan=d.nets.wan, ext1=ext1, ext2=ext2, **host,
            **{f"g{n}": gw[n] for n in SITES}, **{f"w{n}": wan[n] for n in SITES},
            **{f"l{n}": lan[n] for n in SITES})

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="9ab19156e8c00e18",
            description=tr("""
Lisez l'onglet **Informations** : il présente la traduction d'adresses avec nftables (suivi de
connexion, chaînes de type `nat`, SNAT et masquerade, DNAT et redirection de port, NAT statique,
*hairpin*, répartition de charge, `redirect` et proxy transparent, translation et filtrage) et la
façon de vérifier une traduction.

**La maquette** (onglet *Schéma*). Six petits sites sont reliés au réseau `wan`, qui joue
**Internet**. Chaque site a un routeur `rN`, dont **`eth0` est du côté de son réseau privé `lanN`**
et **`eth1` du côté d'Internet**, et une ou deux machines. Sur `wan` se trouvent aussi `ext1`, un
serveur web d'Internet, et `ext2`, le poste d'un internaute.

**Une partie, un site, un routeur.** La partie N du TP se fait sur le routeur `rN`, et sur lui
seul : les six parties sont **indépendantes**. Faites-les dans l'ordre que vous voulez ; ce que
vous configurez sur un routeur ne change rien aux autres parties.
""")
            + sites
            + tr("""
**Déjà en place** (ne pas modifier) :

- les adresses ;
- le routage sur les six routeurs (`net.ipv4.ip_forward=1`) ;
- sur chaque machine d'un site, une route par défaut par le routeur du site.

**Comme sur le véritable Internet, `ext1` et `ext2` n'ont aucune route vers les réseaux
privés** : ils ne connaissent que `wan`.

Le jeu de règles nftables de `r1`, `r3` et `r4` est vide. Celui de `r2`, `r5` et `r6` contient
déjà quelques règles, présentées au début de leur partie et écrites dans leur fichier
`{conf_file}` : si vous les perdez, `nft -f {conf_file}` les recharge (et efface celles que vous
n'y avez pas écrites). `r2` porte deux adresses publiques sur `eth1`.

Dans vos commandes, désignez les machines par leurs adresses (tableau ci-dessus).

**Les serveurs de test** répondent par leur nom et par les adresses des deux bouts de la
connexion, telles qu'ils les voient : `SERVER=`, `SERVER_IP=`, `SERVER_PORT=`, `CLIENT_IP=`,
`CLIENT_PORT=` (section @@ref:test-servers@@ des Informations).

| machine | port | nom (`SERVER=`) |
|---------|------|-----------------|
| `ext1` | 80 et {svc} | `ext1` |
| `pc1`, `srv2`, `web3`, `web4a`, `web4b` | 80 | le nom de la machine |
| `r5` | {proxy} | `proxy` : il tient lieu de proxy web |
| `srv6` | 80 | `srv6` |
| `srv6` | {intranet} | `intranet` : un service interne, qui n'est pas publié |

**Pour tester.** `curl -s -m 5 http://ADRESSE:PORT/ ; echo "code $?"` affiche la réponse du
serveur puis le code de retour de `curl` :

- **0** avec une réponse ;
- **7** pour un échec immédiat (connexion refusée) ;
- **28** quand le délai de 5 secondes est dépassé (aucune réponse).

Chaque `curl` ouvre une nouvelle connexion : c'est ce qu'il faut pour essayer une règle (section
@@ref:ct-consequences@@).

`tcpdump -n -i eth0 tcp` (ou `-i eth1`) montre ce qui circule d'un côté d'un routeur (section
@@ref:capture@@). Les réseaux de la maquette sont des concentrateurs (*hubs*) : une machine y
voit aussi les paquets destinés à ses voisines ; `lan1` et `lan6`, qui n'ont que deux machines,
sont de simples câbles. Sur un routeur, `conntrack -L` affiche les connexions suivies et la
traduction retenue pour chacune (section @@ref:tuples@@).

Règles valables pour tout le TP :

- configurez les routeurs avec **`nft`** (pas avec `iptables`), en commandes ou dans un fichier
  (méthode conseillée plus bas). L'évaluation lit le jeu de règles **chargé** sur chaque routeur
  (`nft list ruleset`), pas un fichier ;
- ce jeu de règles est **recopié sur une copie cachée du routeur**, entourée de copies cachées des
  machines (mêmes adresses, mêmes serveurs de test), où l'évaluation refait avec `curl` les
  requêtes des questions et lit les réponses. Seul compte donc le jeu de règles chargé sur `rN`,
  pas ce que vous faites sur les autres machines ;
- certaines questions ont un **formulaire** : notez-y ce que vous observez. Les réponses que
  quelques essais suffiraient à trouver (un choix dans une liste, un code de retour, un nombre,
  une adresse parmi deux ou trois) ne comptent pas dans l'auto-évaluation : elles sont notées avec
  le reste à la fin du TP ;
- une traduction est décidée au premier paquet d'une connexion : après avoir changé une règle,
  refaites une requête.
""").format(conf_file=CONF_FILE, svc=SVC_PORT, proxy=PROXY_PORT, intranet=INTRANET_PORT)
            + tr("""
**Méthode conseillée : les règles de chaque routeur dans son fichier.** Plutôt que de taper les
règles une à une, écrivez celles de `rN` dans **son** fichier `/etc/nftables.conf` et rechargez-le
d'un bloc (section @@ref:nft-cli@@ des Informations). Vous y gagnez :

- plus de guillemets pour le shell ;
- plus de handle à chercher pour placer une règle : on l'écrit à sa place, avant ou après celles
  qui sont données ;
- des commentaires (`#`) pour s'y retrouver.

Selon le routeur :

- sur `r2`, `r5` et `r6`, ce fichier contient déjà les règles données : complétez-le ;
- sur `r1`, `r3` et `r4`, il contient le squelette mis par le paquet Debian, une table
  `inet filter` aux chaînes vides, qui ne filtre rien : remplacez-le par un fichier de la même
  forme que celui de `r2` (`flush ruleset` en tête, puis vos tables, `table ip nat { … }`).

Après chaque modification (`nano /etc/nftables.conf`, ou `vim`), sur le routeur concerné :

```
nft -c -f /etc/nftables.conf      # vérifie sans rien changer ; aucun message : correct
nft -f /etc/nftables.conf         # remplace tout le jeu de règles par celui du fichier
nft list ruleset                  # ce qui est réellement chargé
```

- chaque erreur est signalée par le nom du fichier, les numéros de ligne et de colonne, et des
  `^^^` sous le mot fautif. Le chargement est atomique : en cas d'erreur, **rien** ne change et
  l'ancien jeu de règles reste en place ;
- **l'évaluation ne lit pas ces fichiers**, seulement le jeu de règles chargé sur chaque routeur :
  un fichier modifié mais pas rechargé ne compte pas, et aucun service ne les charge dans les
  machines du TP ;
- `flush ruleset` en tête : recharger le fichier remplace tout le jeu de règles du routeur, sans
  doublon (aucune autre table n'est à garder sur les routeurs). Les connexions déjà traduites le
  restent : refaites une requête après chaque chargement ;
- reportez dans le fichier **toute** modification faite en ligne de commande : le prochain `nft -f`
  efface ce qu'il ne contient pas (les règles données comprises, si vous les en avez retirées) ;
- déjà commencé à la main ? `{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf`
  transforme le jeu de règles en place en fichier.
""")
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution : il écrit
dans `{conf_file}` de chaque routeur son fichier de référence, celui que montre le début de sa partie
(questions 1 à 6), et le charge ; il remplit aussi les formulaires. Il est ré-applicable et donne
100/100. Les états `solve_part1` à `solve_part6` font de même pour un seul routeur, avec les
formulaires de sa partie : appliqué seul, chacun donne tous les points de sa partie et aucun des
autres.

L'évaluation (miroir caché, `lib/hidden_mirror.py` / `lib/firewall.py`) : `nft list ruleset` sur
`r1` … `r6` (étape 1), chargé tel quel sur leurs copies `r1_h` … `r6_h` après un `nft flush ruleset`
(étape 2), puis les sondes (étape 3) : des `curl -s -m 5` depuis les copies cachées des machines,
une connexion TCP et un `ping` pour la partie 6. Les copies de `ext1` et de `ext2` ont, elles, une
route vers chaque réseau privé par le routeur du site : aucune sonde ne dépend d'une traduction
pour son retour, et la copie de `ext2` joue le voisin qui a ajouté une route. Chaque partie a son
routeur : rien de ce qui est fait dans une partie ne change les points d'une autre. Les éléments
`q_…` des formulaires qui notent une réponse que quelques essais trouveraient (un choix dans une
liste, un code de retour, un nombre, une adresse parmi deux ou trois) ne comptent que dans
l'évaluation finale ; les autres (`q_…_typed`, `q_publish`, `q_hairpin`, `q_proxy`, `q_forward`)
comptent aussi dans l'auto-évaluation. Les choix de la liste de la question 1.3 sont dans un ordre
tiré au hasard pour chaque projet. Barème : 15 + 15 + 22 + 12 + 18 + 18 = 100.
""").format(conf_file=CONF_FILE)),
        )

        # =====================================================================
        # Part 1 — r1: masquerade
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Sortir d'un réseau privé : masquerade"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Sortir d'un réseau privé : masquerade"),
            hash="66069fbd702c5c26",
            description=tr("""
**Site 1** : `pc1` (`{pc1}`) dans le réseau privé `lan1` (`{lan}`), derrière **`r1`** (`eth0` :
`{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r1` est vide.

**But** : les machines de `lan1` accèdent à Internet sous l'adresse publique de `r1`. **À lire** :
sections @@ref:snat@@, @@ref:chains@@ et @@ref:conntrack@@ des Informations.
""").format(pc1=host["pc1"], lan=lan[1], gw=gw[1], wan=wan[1])
            + hint(tr("""
**Indice 1.** Le cours donne tout dans l'ordre : les chaînes `nat` (section @@ref:nat-hooks@@), la
règle (sections @@ref:masquerade@@ et @@ref:snat-scope@@), ce que l'on observe (section
@@ref:capture@@). Les règles de `r1` s'écrivent dans son fichier `/etc/nftables.conf`, ou en
commandes `nft` (section @@ref:nft-cli@@).
"""))
            + hint(tr("""
**Indice 2.** Une seule des trois questions demande des règles :

- question 1.1 : ne configurez rien, observez ce qui manque sans traduction ;
- question 1.2 : une table, une chaîne, une règle, sur `r1` seulement. `pc1` a déjà sa route par
  défaut, et `ext1` n'a besoin de rien ;
- question 1.3 : la règle en place, observez la même requête des deux côtés de `r1`.

À chaque essai, une nouvelle requête depuis `pc1`, et `nft list ruleset` sur `r1` pour voir ce qui
est vraiment chargé.
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout ce que `r1` doit contenir à la fin de la partie, dans `table {table}` :

- une chaîne `postrouting` : `{chain}` ;
- une règle dans cette chaîne : `{rule}`.
""").format(table=NAT_TABLE, chain=CHAINS[NAT_TABLE]["postrouting"], rule=ns.rule_masquerade(1)), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r1` (état `final`) :

```
{conf}```

Barème de la partie : `masquerade` 6, `masquerade_scope` 3, formulaires `q_without_nat_typed` 1,
`q_without_nat` 1, `q_masquerade_typed` 3 et `q_masquerade` 1.
""").format(conf=ns.reference_conf("r1"))),
        )
        # The hints of the heading of a part are about the whole part (its level 3 gives all the rules): each
        # grade element names the heading of its part and its own question, for a directory whose titles.json
        # makes the hints cost points (hint_penalties).  In this lab they are free.
        heading1 = self.last_question_hash

        q11_answers = {"src_seen": str(host["pc1"]), "curl_code": "28"}
        q11 = self.question_form(
            section=self.section(1),
            title=tr("Sans traduction"),
            hash="1d9ae08ec217d66e",
            description=tr("""
**(a)** Sur `ext1`, lancez une capture : `tcpdump -n -i eth0 tcp port {svc}`.

**(b)** Sur `pc1`, interrogez le serveur d'Internet :
`curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.

**(c)** Lisez la capture et répondez :

- les paquets de `pc1` arrivent-ils à `ext1` ? Sous quelle adresse source ?
- `ext1` leur répond-il ?
- affichez sa table de routage (`ip route`) : connaît-il un chemin vers `{lan}` ?

C'est la situation de toute machine d'Internet devant une adresse privée (section @@ref:why@@).
""").format(svc=SVC_PORT, ext1=ext1, lan=lan[1])
            + hint(tr("""
**Indice 1.** Lisez la section @@ref:why@@ (pourquoi une adresse privée ne reçoit pas de réponse
d'Internet) et la section @@ref:capture@@ (`tcpdump`). Il n'y a rien à configurer.
"""))
            + hint(tr("""
**Indice 2.** Lancez la capture **avant** le `curl`, dans un autre terminal : `tcpdump` ne montre pas
ce qui est déjà passé.

- Une ligne de capture se lit `IP source.port > destination.port: Flags [...]` : `[S]` est une
  demande de connexion, `[S.]` la réponse à cette demande.
- Une demande qui revient plusieurs fois, à l'identique, est une demande restée sans réponse.
- Dans `ip route`, une adresse n'est joignable que si une ligne contient son réseau, ou s'il y a
  une ligne `default`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans l'ordre :

1. sur `ext1` : `tcpdump -n -i eth0 tcp port {svc}` ;
2. sur `pc1` : `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"` (attendez la fin de la
   commande) ;
3. dans la capture, la ligne `IP … > {ext1}.{svc}: Flags [S]` donne, avant le `>`, l'adresse et le
   port du client ; cherchez une ligne `IP {ext1}.{svc} > …` ;
4. sur `ext1`, `ip route` : cherchez `{lan}`, puis une ligne `default`.
""").format(svc=SVC_PORT, ext1=ext1, lan=lan[1]), level=3)
            + tr("""
- Adresse source des paquets que reçoit `ext1` : @@{src_seen:[0-9.]+}@@
- Code qu'affiche la commande lancée sur `pc1` : @@{curl_code:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** L'adresse source est dans la capture de `ext1`, avant le `>` : les quatre premiers
nombres, sans le port qui les suit. Le code est le nombre qu'affiche la dernière ligne du terminal
de `pc1`, une fois la commande terminée.
"""))
            + instructor(tr("""
**Solution.** Rien à configurer. `r1` route le paquet tel quel : la capture de `ext1` montre les
SYN de `{pc1}` vers `{ext1}.{svc}` (`Flags [S]`, répétés après 1 s, 2 s…) et aucune réponse. `ip
route` sur `ext1` n'affiche que `{wan_net}` : `ext1` n'a aucun chemin vers `{lan}` et ne peut pas
répondre à une adresse privée. `curl` attend ses 5 secondes : `code 28`.

- Réponses : `{pc1}` ; 28.
- Cette question n'est évaluée que par le formulaire (`q_without_nat_typed` et `q_without_nat`,
  1 point par réponse).
""").format(pc1=host["pc1"], ext1=ext1, svc=SVC_PORT, wan_net=d.nets.wan, lan=lan[1])),
            cheat_answers={"final": q11_answers, "solve_part1": q11_answers},
        )
        self.add_grade_element(
            title=no_tr("q_without_nat_typed"), max_grade=1, grade_part=part1,
            grade=int(_same_ip(q11.get("src_seen"), host["pc1"])),
            description=tr("sans traduction : l'adresse source des paquets que reçoit ext1"),
            hints=[heading1, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_without_nat"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_is_int(q11.get("curl_code"), 28)),
            description=tr("sans traduction : ext1 ne peut pas répondre"),
            hints=[heading1, self.last_question_hash],
        )

        self.question_dummy(
            section=self.section(1),
            title=tr("La règle masquerade"),
            hash="a6c83e62075f47e5",
            description=tr("""
Sur **`r1`** :

**(a)** créez une table `ip nat` et, dans cette table, une chaîne de base de type `nat` accrochée
au hook `postrouting` (section @@ref:nat-table@@) ;

**(b)** ajoutez-y la règle qui remplace l'adresse source par celle de `r1` (`masquerade`, section
@@ref:masquerade@@) pour les connexions qui **viennent de `lan1`** (`{lan}`) et qui **sortent par
`eth1`** : ces deux critères font partie de la règle (section @@ref:snat-scope@@) ;

**(c)** vérifiez : `nft list ruleset` sur `r1`, puis sur `pc1` le `curl` de la question
précédente. `ext1` répond maintenant (`code 0`).

Ce qui **entre** dans `lan1` ne doit pas être traduit : l'évaluation vérifie aussi qu'une machine
d'Internet qui atteint `pc1` est vue par `pc1` sous sa propre adresse.

Pour l'essayer vous-même, sur `ext2` :

- `ip route add {lan} via {wan}` (un voisin de `r1` qui s'ajoute une route vers le réseau privé) ;
- puis `curl -s -m 5 http://{pc1}/` : `CLIENT_IP` doit être `{ext2}`, pas `{gw}`.
""").format(lan=lan[1], wan=wan[1], pc1=host["pc1"], ext2=ext2, gw=gw[1])
            + hint(tr("""
**Indice 1.** La table et la chaîne : section @@ref:nat-table@@. La règle : section
@@ref:masquerade@@, et la section @@ref:snat-scope@@ pour ses critères. Dans un fichier, tout va dans
`/etc/nftables.conf` de `r1`, à la place du squelette Debian.
"""))
            + hint(tr("""
**Indice 2.** Une règle se lit de gauche à droite : d'où vient le paquet (`ip saddr`, un réseau), par
où il sort (`oifname`), puis l'action. En ligne de commande, entourez d'apostrophes ce qui suit
`nft`.

- `Error: Could not process rule: Operation not supported` : la chaîne n'est pas de type `nat`, ou
  pas accrochée à `postrouting`.
- `pc1` n'a toujours pas de réponse : la règle ne convient pas au paquet. Ajoutez `counter` juste
  avant `masquerade` et refaites la requête : un compteur resté à 0 désigne un critère faux,
  souvent l'interface (`eth1` est celle d'Internet).
- `pc1` a sa réponse, mais il voit `ext2` sous l'adresse de `r1` : il manque un critère, la règle
  traduit aussi ce qui entre.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r1` :

```
nft add table {table}
{chain}
{rule}
```

Puis, sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.
""").format(table=NAT_TABLE, chain=nft_chain(NAT_TABLE, "postrouting"),
                rule=nft_rule(NAT_TABLE, "postrouting", ns.rule_masquerade(1)), ext1=ext1, svc=SVC_PORT), level=3)
            + instructor(tr("""
**Solution.** Sur `r1` :

```
{conf}```

En ligne de commande : `nft add table {table}`, `{chain}` puis `{rule}`. L'adresse publique de
`r1` étant fixe, `ip saddr {lan} oifname "eth1" snat to {wan}` convient aussi.

Vérification : sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/` renvoie `SERVER=ext1` et
`CLIENT_IP={wan}`.

Pièges : une chaîne de type `filter` (`nft` y refuse `masquerade` : `Error: Could not process
rule: Operation not supported`) ; `oifname "eth0"` (le LAN) au lieu de `"eth1"` ; un `masquerade`
sans aucun critère, qui traduit aussi ce qui entre (`pc1` voit alors `ext2` sous l'adresse
`{gw}`).

- L'évaluation : `masquerade` (6 points : depuis la copie de `pc1`, `curl` vers
  `http://{ext1}:{svc}/` doit renvoyer `CLIENT_IP={wan}`) et `masquerade_scope` (3 points, comptés
  seulement avec le précédent : depuis la copie de `ext2`, qui a une route vers `{lan}`, `curl`
  vers `http://{pc1}/` doit renvoyer `SERVER=pc1` et `CLIENT_IP={ext2}`).
""").format(conf=render_tables(ns.reference_tables("r1")), table=NAT_TABLE,
            chain=nft_chain(NAT_TABLE, "postrouting"),
            rule=nft_rule(NAT_TABLE, "postrouting", ns.rule_masquerade(1)),
            lan=lan[1], wan=wan[1], gw=gw[1], ext1=ext1, ext2=ext2, svc=SVC_PORT, pc1=host["pc1"])),
        )
        self.add_grade_element(
            title=no_tr("masquerade"), max_grade=6, grade_part=part1, grade=6 * int(masquerade),
            description=tr("pc1 sort vers Internet sous l'adresse publique de r1"),
            hints=[heading1, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("masquerade_scope"), max_grade=3, grade_part=part1,
            grade=3 * int(masquerade and inbound_kept),
            description=tr("ce qui entre dans lan1 n'est pas traduit (compté avec le masquerade)"),
            hints=[heading1, self.last_question_hash],
        )

        q13_answers = {"client_ip": str(wan[1]), "src_lan": str(host["pc1"]), "src_wan": str(wan[1]),
                       "return_rule": "none"}
        q13 = self.question_form(
            section=self.section(1),
            title=tr("Observer la traduction"),
            hash="3aec57008bec44b2",
            description=tr("""
**(a)** Sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/` : lisez `CLIENT_IP=` dans la réponse de
`ext1`.

**(b)** Sur `r1`, capturez des deux côtés du routeur, dans deux terminaux :
`tcpdump -n -i eth0 tcp port {svc}` et `tcpdump -n -i eth1 tcp port {svc}`.

Refaites la requête et comparez, dans les deux captures, le premier paquet de la connexion
(`Flags [S]`) : c'est le même paquet, avant et après sa traduction (section @@ref:capture@@).

**(c)** Les réponses de `ext1` arrivent à l'adresse de `r1` et parviennent pourtant à `pc1`.
Quelle règle avez-vous écrite pour elles (section @@ref:first-packet@@) ?
""").format(ext1=ext1, svc=SVC_PORT)
            + hint(tr("""
**Indice 1.** Lisez la section @@ref:capture@@ (ce que montre chaque côté d'un routeur) et, pour
l'étape (c), les sections @@ref:first-packet@@ et @@ref:tuples@@. Il n'y a rien à configurer.
"""))
            + hint(tr("""
**Indice 2.** Lancez les deux captures avant la requête. Dans chacune, le premier paquet de la
connexion est la première ligne `Flags [S]` : les deux lignes vont vers la même destination, seule
une adresse change de l'une à l'autre. Le port du client, en général le même des deux côtés, aide à
les apparier.

Pour l'étape (c), relisez ce que vous avez écrit : `nft list ruleset` sur `r1` montre toutes vos
règles. Puis `conntrack -L` sur `r1` montre, pour chaque connexion, le sens aller et le sens retour.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans trois terminaux :

1. sur `r1` : `tcpdump -n -i eth0 tcp port {svc}` ;
2. sur `r1` : `tcpdump -n -i eth1 tcp port {svc}` ;
3. sur `pc1` : `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=`.

Dans chaque capture, lisez la ligne `IP … > {ext1}.{svc}: Flags [S]` : l'adresse source est avant le
`>`. Enfin, sur `r1` : `nft list table {table}` (y a-t-il une règle pour ce qui revient de `ext1` ?)
et `conntrack -L` (dans la seconde moitié de la ligne, `dst=` est l'adresse où `r1` attend les
réponses).
""").format(ext1=ext1, svc=SVC_PORT, table=NAT_TABLE), level=3)
            + shuffled_choices(tr("""
- `CLIENT_IP=` dans la réponse de `ext1` : @@{client_ip:[0-9.]+}@@
- Adresse source du premier paquet sur `eth0` de `r1` : @@{src_lan:[0-9.]+}@@
- Adresse source du même paquet sur `eth1` de `r1` : @@{src_wan:[0-9.]+}@@
- Pour les réponses de `ext1`, vous avez écrit : @@{return_rule:>une règle dnat dans une chaîne prerouting>>>dnat|aucune règle : le suivi de connexion les traduit en sens inverse>>>none|une seconde règle masquerade>>>masquerade}@@
"""), d.choice_seed)
            + hint(tr("""
**Indice 1.** `CLIENT_IP=` se lit sur `pc1`, dans la réponse du `curl` ; les deux adresses source,
dans les deux captures de `r1`, avant le `>` de la première ligne `Flags [S]`, sans le port. Pour la
dernière réponse, comparez les choix à la liste de vos règles (`nft list ruleset` sur `r1`).
"""))
            + instructor(tr("""
**Solution.** `CLIENT_IP={wan}` : `ext1` ne voit que l'adresse publique de `r1`. Sur `eth0`, le
SYN va de `{pc1}` à `{ext1}.{svc}` ; sur `eth1`, le même SYN part de `{wan}` (le port source est
conservé quand il est libre). Aucune règle pour le retour : la traduction, décidée au premier
paquet, est inscrite dans l'entrée de la connexion, et les réponses sont traduites en sens inverse
(elles retrouvent `{pc1}` comme destination dès `prerouting`, avant le routage).

- Réponses : `{wan}` ; `{pc1}` ; `{wan}` ; aucune règle.
- Cette question n'est évaluée que par le formulaire (`q_masquerade_typed` et `q_masquerade`,
  1 point par réponse).
""").format(wan=wan[1], pc1=host["pc1"], ext1=ext1, svc=SVC_PORT)),
            cheat_answers={"final": q13_answers, "solve_part1": q13_answers},
        )
        self.add_grade_element(
            title=no_tr("q_masquerade_typed"), max_grade=3, grade_part=part1,
            grade=int(_same_ip(q13.get("client_ip"), wan[1])) + int(_same_ip(q13.get("src_lan"), host["pc1"]))
                  + int(_same_ip(q13.get("src_wan"), wan[1])),
            description=tr("la traduction observée : ce que voit ext1, le paquet des deux côtés de r1"),
            hints=[heading1, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_masquerade"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q13.get("return_rule")) == "none"),
            description=tr("la traduction observée : le retour"),
            hints=[heading1, self.last_question_hash],
        )

        # =====================================================================
        # Part 2 — r2: static 1:1 NAT
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — NAT statique : une adresse publique pour un serveur"))

        self.question_dummy(
            section=self.section(0),
            title=tr("NAT statique : une adresse publique pour un serveur"),
            hash="d6ecc0e9e8857044",
            description=tr("""
**Site 2** : `srv2` (`{srv2}`) et `pc2` (`{pc2}`) dans `lan2` (`{lan}`), derrière **`r2`** (`eth0` :
`{gw}`). `r2` a **deux adresses publiques** sur `eth1` : `{wan}`, son adresse principale, et
`{public2}`, réservée à `srv2`. Son jeu de règles fait déjà sortir `lan2` sous l'adresse
principale :

```
{given}```

**But** : `srv2` est joignable d'Internet à l'adresse `{public2}` et sort sous cette même adresse ;
les autres machines de `lan2` continuent de sortir sous l'adresse principale. **À lire** : sections
@@ref:static-nat@@, @@ref:snat-to@@ et @@ref:nat-rules@@ des Informations.
""").format(srv2=host["srv2"], pc2=host["pc2"], lan=lan[2], gw=gw[2], wan=wan[2], public2=public2,
            given=render_tables(ns.given_tables("r2")))
            + hint(tr("""
**Indice 1.** La section @@ref:static-nat@@ traite exactement ce cas, dans les deux sens. L'ordre des
règles d'une chaîne : section @@ref:nat-rules@@. Le fichier `/etc/nftables.conf` de `r2` contient déjà
la règle donnée.
"""))
            + hint(tr("""
**Indice 2.** Une traduction par sens, donc deux règles dans deux chaînes :

- ce qui **entre** (question 2.1) : une règle `dnat`, dans une chaîne `prerouting` à créer ;
- ce qui **sort** (question 2.2) : une règle `snat`, dans la chaîne `postrouting` qui existe déjà. Là,
  sa place par rapport à la règle donnée compte.

Gardez la table et la chaîne données. Essayez chaque sens depuis l'autre bout : de `ext2` vers
`{public2}` pour ce qui entre, de `srv2` **et** de `pc2` vers `ext1` pour ce qui sort.
""").format(public2=public2), level=2)
            + hint(tr("""
**Indice 3.** Tout ce qu'il faut ajouter à `table {table}` de `r2`, à la fin de la partie :

- une chaîne `prerouting` (`{chain}`) avec la règle `{static_in}` ;
- dans la chaîne `postrouting`, **avant** la règle `masquerade` donnée : `{static_out}`.
""").format(table=NAT_TABLE, chain=CHAINS[NAT_TABLE]["prerouting"], static_in=ns.rule_static_in(),
                static_out=ns.rule_static_out()), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r2` (état `final`) :

```
{conf}```

Barème de la partie : `static_in` 5, `static_out` 5, `static_scope` 2, formulaires
`q_static_typed` 2 et `q_static` 1.
""").format(conf=ns.reference_conf("r2"))),
        )
        heading2 = self.last_question_hash

        self.question_dummy(
            section=self.section(1),
            title=tr("Ce qui entre : dnat"),
            hash="42fbd7f3106002eb",
            description=tr("""
**(a)** L'état de départ, sur `r2` : `ip -4 addr show dev eth1` (les deux adresses) et
`nft list ruleset`.

Puis, depuis `ext2` :

- `curl -s -m 5 http://{public2}/ ; echo "code $?"` : échec immédiat, rien n'écoute sur le port 80
  de `r2` ;
- `ping -c 1 {public2}` aboutit, lui : c'est `r2` qui répond (`ttl=64`), l'adresse est la sienne.

**(b)** Dans la table `ip nat` de `r2`, créez une chaîne de base de type `nat` accrochée au hook
`prerouting`, et la règle qui envoie à `srv2` (`{srv2}`) **tout ce qui est destiné à
`{public2}`** : critère `ip daddr`, action `dnat to` sans port ni protocole (section
@@ref:dnat-to@@).

**(c)** Vérifiez depuis `ext2` :

- le même `curl` renvoie `SERVER=srv2` ;
- le `ping` affiche maintenant `ttl=63` : c'est `srv2` qui répond, un routeur plus loin.
""").format(public2=public2, srv2=host["srv2"])
            + hint(tr("""
**Indice 1.** La règle : sections @@ref:dnat-to@@ (le premier tableau) et @@ref:static-nat@@. Le hook :
section @@ref:nat-hooks@@.
"""))
            + hint(tr("""
**Indice 2.** Deux commandes : la chaîne, puis la règle ; la table `ip nat` existe déjà. La règle n'a
qu'un critère, l'adresse visée, et une action : ni interface, ni protocole, ni port.

- `Error: Could not process rule: Operation not supported` : la règle est dans la chaîne
  `postrouting`, où `dnat` est refusé.
- Le `ping` dit qui répond : `ttl=64`, la machine d'à côté (`r2`) ; un de moins par routeur
  traversé.
- Avec `iifname "eth1"` à la place de `ip daddr`, tout ce qui arrive d'Internet irait à `srv2`, même
  ce qui vise l'adresse principale de `r2`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r2` :

```
{chain}
{rule}
```

Puis, sur `ext2`, `curl -s -m 5 http://{public2}/` et `ping -c 1 {public2}`.
""").format(chain=nft_chain(NAT_TABLE, "prerouting"),
                rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_static_in()), public2=public2), level=3)
            + instructor(tr("""
**Solution.** Sur `r2` : `{chain}` puis `{rule}`, soit dans la table `{table}` :

```
{conf}```

Vérification : depuis `ext2`, `curl -s -m 5 http://{public2}/` renvoie `SERVER=srv2`,
`SERVER_IP={srv2}` et `CLIENT_IP={ext2}`. `r2` répond aux requêtes ARP pour `{public2}`, qui est
une de ses adresses ; la règle n'a ni protocole ni port : tout ce qui vise cette adresse va à
`srv2`, ports conservés.

Pièges : `iifname "eth1"` sans `ip daddr` (tout ce qui arrive d'Internet irait à `srv2`, y compris
ce qui vise `{wan}`) ; la règle écrite dans la chaîne `postrouting`.

- L'évaluation : `static_in` (5 points : depuis la copie de `ext2`, `curl` vers
  `http://{public2}/` doit renvoyer `SERVER=srv2`).
""").format(chain=nft_chain(NAT_TABLE, "prerouting"), rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_static_in()),
            table=NAT_TABLE, conf=render_tables({NAT_TABLE: {"prerouting": [ns.rule_static_in()]}}),
            public2=public2, srv2=host["srv2"], ext2=ext2, wan=wan[2])),
        )
        self.add_grade_element(
            title=no_tr("static_in"), max_grade=5, grade_part=part2, grade=5 * int(static_in),
            description=tr("la seconde adresse publique de r2 mène à srv2"),
            hints=[heading2, self.last_question_hash],
        )

        q22_answers = {"client_srv2": str(public2), "client_pc2": str(wan[2]),
                       "client_appended": str(wan[2])}
        q22 = self.question_form(
            section=self.section(1),
            title=tr("Ce qui sort : snat, et l'ordre des règles"),
            hash="aae41ac981743fe6",
            description=tr("""
**(a)** Depuis `srv2`, `curl -s -m 5 http://{ext1}:{svc}/` : sous quelle adresse `ext1` voit-il
`srv2` pour l'instant ? C'est l'effet de la règle `masquerade` déjà en place.

**(b)** Dans la chaîne `postrouting` **existante**, écrivez la règle qui fait sortir `srv2` sous
son adresse publique : `snat to {public2}` pour ce qui vient de `{srv2}` et sort par `eth1`
(section @@ref:snat-to@@). Placez-la d'abord **à la fin** de la chaîne, après la règle
`masquerade` : `nft add rule`, ou la dernière ligne de la chaîne dans le fichier.

Refaites la requête depuis `srv2` et notez `CLIENT_IP=`.

**(c)** Dans une chaîne `nat`, **la première règle qui convient décide** (section
@@ref:nat-rules@@) : la vôtre doit être évaluée **avant** la règle `masquerade`. Déplacez-la en
tête de la chaîne : supprimez-la par son handle (section @@ref:nft-cli@@), puis remettez-la avec
`nft insert rule` ; dans le fichier, déplacez la ligne et rechargez.

**(d)** Vérifiez l'ordre (`nft list ruleset`), puis refaites la requête depuis `srv2` et depuis
`pc2`.
""").format(ext1=ext1, svc=SVC_PORT, public2=public2, srv2=host["srv2"])
            + hint(tr("""
**Indice 1.** La règle : section @@ref:snat-to@@. L'ordre : section @@ref:nat-rules@@. Supprimer une règle
par son handle et en placer une en tête : section @@ref:nft-cli@@.
"""))
            + hint(tr("""
**Indice 2.** La règle a deux critères, comme la règle `masquerade` donnée, mais pour une seule machine
au lieu d'un réseau ; son action écrit l'adresse.

- `nft -a list chain ip nat postrouting` affiche chaque règle avec `# handle N` : c'est ce nombre
  que demande `nft delete rule`.
- `nft insert rule` sans supprimer la première laisse la règle en double : sans danger, mais inutile.
- Refaites une requête après chaque changement, depuis `srv2` **et** depuis `pc2`. Si `pc2` sort lui
  aussi sous la seconde adresse, il manque le critère `ip saddr`.
- N'ajoutez pas une seconde chaîne `postrouting` : placée après celle qui existe, elle ne décide de
  rien.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r2`, l'étape (b), puis l'étape (c), où `N` est le nombre affiché après `# handle` sur
la ligne de la règle `snat` :

```
{append}
nft -a list chain {table} postrouting
nft delete rule {table} postrouting handle N
{insert}
```

Entre les deux, et à la fin : `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=` depuis `srv2`,
puis depuis `pc2`.
""").format(append=nft_rule(NAT_TABLE, "postrouting", ns.rule_static_out()), table=NAT_TABLE,
                insert=nft_rule(NAT_TABLE, "postrouting", ns.rule_static_out(), verb="insert"), ext1=ext1,
                svc=SVC_PORT), level=3)
            + tr("""
- À l'étape (b), votre règle en fin de chaîne, `CLIENT_IP=` pour une requête de `srv2` : @@{client_appended:[0-9.]+}@@
- À l'étape (d), votre règle en tête, `CLIENT_IP=` pour une requête de `srv2` : @@{client_srv2:[0-9.]+}@@
- À l'étape (d), `CLIENT_IP=` pour une requête de `pc2` : @@{client_pc2:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** Les trois valeurs sont la ligne `CLIENT_IP=` de la réponse de `ext1`, lue sur la machine
qui lance le `curl`. Pour la première, la règle `snat` doit être sur la dernière ligne de la chaîne ;
pour les deux autres, sur la première (`nft list ruleset` sur `r2`).
"""))
            + instructor(tr("""
**Solution.** Sur `r2`, d'abord en fin de chaîne : `{append}`. `ext1` voit encore `srv2` sous
`{wan}` : la règle `masquerade`, placée avant, convient déjà à `srv2` et décide ; la règle `snat`
n'est jamais atteinte.

Puis `nft -a list chain {table} postrouting` (le handle `N` de la règle `snat`),
`nft delete rule {table} postrouting handle N` et `{rule}`, ce qui donne la chaîne :

```
{conf}```

`CLIENT_IP={public2}` pour `srv2` et toujours `CLIENT_IP={wan}` pour `pc2`.

Différence entre les deux actions : `snat to` écrit l'adresse dans la règle (ici la seconde
adresse de l'interface) ; `masquerade` prend l'adresse principale de l'interface de sortie.

Pièges : une règle `snat` sans `ip saddr` (toutes les machines de `lan2` sortiraient sous
`{public2}`) ; la règle créée dans une seconde chaîne `postrouting` de priorité plus grande que
celle de la chaîne donnée : elle ne décide pas non plus.

- Réponses : `{wan}` ; `{public2}` ; `{wan}`.
- L'évaluation : `static_out` (5 points : depuis la copie de `srv2`, `curl` vers
  `http://{ext1}:{svc}/` doit renvoyer `CLIENT_IP={public2}`), `static_scope` (2 points, comptés
  avec le précédent : depuis la copie de `pc2`, `CLIENT_IP={wan}`) et le formulaire
  (`q_static_typed` et `q_static`, 1 point par réponse).
""").format(append=nft_rule(NAT_TABLE, "postrouting", ns.rule_static_out()), table=NAT_TABLE,
            rule=nft_rule(NAT_TABLE, "postrouting", ns.rule_static_out(), verb="insert"),
            conf=render_tables({NAT_TABLE: {"postrouting": [ns.rule_static_out(), ns.rule_masquerade(2)]}}),
            wan=wan[2], public2=public2, ext1=ext1, svc=SVC_PORT)),
            cheat_answers={"final": q22_answers, "solve_part2": q22_answers},
        )
        self.add_grade_element(
            title=no_tr("static_out"), max_grade=5, grade_part=part2, grade=5 * int(static_out),
            description=tr("srv2 sort vers Internet sous la seconde adresse publique de r2"),
            hints=[heading2, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("static_scope"), max_grade=2, grade_part=part2, grade=2 * int(static_out and others_kept),
            description=tr("pc2 sort toujours sous l'adresse principale de r2 (compté avec la sortie de srv2)"),
            hints=[heading2, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_static_typed"), max_grade=2, grade_part=part2,
            grade=int(_same_ip(q22.get("client_srv2"), public2)) + int(_same_ip(q22.get("client_pc2"), wan[2])),
            description=tr("NAT statique : les adresses vues par ext1"),
            hints=[heading2, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_static"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
            grade=int(_same_ip(q22.get("client_appended"), wan[2])),
            description=tr("NAT statique : l'effet de l'ordre des règles"),
            hints=[heading2, self.last_question_hash],
        )

        # =====================================================================
        # Part 3 — r3: publishing a server (port forward, the router itself, hairpin)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Publier un serveur : redirection de port"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Publier un serveur : redirection de port"),
            hash="386886d49bcfb511",
            description=tr("""
**Site 3** : le serveur `web3` (`{web3}`) et le poste `pc3` (`{pc3}`) dans `lan3` (`{lan}`),
derrière **`r3`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r3` est vide.

**But** : le port {fwd} de l'adresse publique de `r3` mène au port 80 de `web3`, pour un client
d'Internet, puis pour `r3` lui-même, puis pour les machines de `lan3`. **À lire** : section
@@ref:dnat@@ des Informations.
""").format(web3=host["web3"], pc3=host["pc3"], lan=lan[3], gw=gw[3], wan=wan[3], fwd=FWD_PORT)
            + hint(tr("""
**Indice 1.** Chaque question a sa section : @@ref:dnat-to@@ pour un client d'Internet,
@@ref:nat-output@@ pour `r3` lui-même, @@ref:hairpin@@ pour une machine de `lan3`. Le tableau de la
section @@ref:pitfalls@@ aide quand une requête échoue.
"""))
            + hint(tr("""
**Indice 2.** La traduction est toujours la même (vers le port 80 de `web3`) ; ce qui change est le
chemin du premier paquet dans `r3` :

- d'Internet : il arrive par `eth1` et passe par `prerouting` ;
- de `r3` lui-même : il n'arrive de nulle part et passe par `output` ;
- de `lan3` : il arrive par `eth0` et passe par `prerouting`, mais la réponse de `web3` doit aussi
  être forcée à repasser par `r3`, ce qui demande une seconde traduction, en `postrouting`.

Un critère sur l'adresse visée (`ip daddr`) convient aux trois cas ; `iifname "eth1"`, au premier
seulement. Une question faite, vérifiez que les précédentes fonctionnent toujours.
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout ce que `table {table}` de `r3` doit contenir à la fin de la partie :

- une chaîne `prerouting` (`{prerouting}`) et une chaîne `output` (`{output}`), avec la même règle :
  `{forward}` ;
- une chaîne `postrouting` (`{postrouting}`) avec la règle `{hairpin}`.
""").format(table=NAT_TABLE, prerouting=CHAINS[NAT_TABLE]["prerouting"], output=CHAINS[NAT_TABLE]["output"],
                forward=ns.rule_port_forward(3), postrouting=CHAINS[NAT_TABLE]["postrouting"],
                hairpin=ns.rule_hairpin()), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r3` (état `final`) :

```
{conf}```

Barème de la partie : `port_forward` 6, `router_itself` 4, `hairpin` 6, `hairpin_scope` 2,
formulaires `q_publish` 2 et `q_hairpin` 2.
""").format(conf=ns.reference_conf("r3"))),
        )
        heading3 = self.last_question_hash

        q31_answers = {"server_ip": str(host["web3"]), "client_ip": str(ext2)}
        q31 = self.question_form(
            section=self.section(1),
            title=tr("Depuis Internet"),
            hash="a49656c054ec64d3",
            description=tr("""
**(a)** Depuis `ext2` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat : rien
n'écoute sur le port {fwd} de `r3`.

**(b)** Sur `r3`, créez une table `ip nat`, une chaîne de base de type `nat` accrochée au hook
`prerouting` (priorité `dstnat`) et la règle de redirection de port : ce qui **arrive par `eth1`**
sur le port TCP {fwd} est envoyé au **port 80 de `web3`** (`{web3}`) (section @@ref:dnat-to@@).

**(c)** Refaites la requête depuis `ext2` et lisez la réponse. Sur `web3`,
`tcpdump -n -i eth0 tcp port 80` montre la connexion telle qu'elle lui arrive.

Par où la réponse de `web3` repart-elle, et sous quelle adresse source `ext2` la reçoit-il
(section @@ref:return-path@@) ?
""").format(wan=wan[3], fwd=FWD_PORT, web3=host["web3"])
            + hint(tr("""
**Indice 1.** La règle : section @@ref:dnat-to@@. Le chemin de la réponse : section @@ref:return-path@@. Ce
que dit la réponse du serveur : section @@ref:test-servers@@.
"""))
            + hint(tr("""
**Indice 2.** Deux critères (l'interface d'arrivée, le port TCP visé), puis l'action avec l'adresse
**et** le port du serveur.

- `transport protocol mapping is only valid after transport protocol match` : la règle donne un port
  sans avoir dit `tcp dport`.
- Un échec immédiat (`code 7`) après avoir écrit la règle : elle ne convient pas au paquet
  (`iifname`, `tcp dport`), ou elle garde le port {fwd}, sur lequel rien n'écoute dans `web3`.
- Essayez depuis `ext2`, pas depuis `pc3` ni depuis `r3` : cette règle ne les concerne pas.
- Pour le chemin de la réponse, `ip route` sur `web3`.
""").format(fwd=FWD_PORT), level=2)
            + hint(tr("""
**Indice 3.** Sur `r3` :

```
nft add table {table}
{chain}
{rule}
```

Puis, sur `ext2`, `curl -s -m 5 http://{wan}:{fwd}/`.
""").format(table=NAT_TABLE, chain=nft_chain(NAT_TABLE, "prerouting"),
                rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_port_forward(3, by_interface=True)), wan=wan[3],
                fwd=FWD_PORT), level=3)
            + tr("""
- `SERVER_IP=` dans la réponse reçue par `ext2` : @@{server_ip:[0-9.]+}@@
- `CLIENT_IP=` dans cette réponse : @@{client_ip:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux valeurs sont dans la réponse affichée sur `ext2` à l'étape (c), une fois la règle
en place : la ligne `SERVER_IP=` (l'adresse où la connexion est arrivée) et la ligne `CLIENT_IP=` (le
client tel que le serveur le voit).
"""))
            + instructor(tr("""
**Solution.** Sur `r3` : `nft add table {table}`, `{chain}` puis `{rule}`, soit :

```
{conf}```

Vérification : depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` renvoie `SERVER=web3`,
`SERVER_IP={web3}`, `SERVER_PORT=80` et `CLIENT_IP={ext2}` : seule la destination a changé, le
serveur voit le vrai client. Sa réponse repart par sa route par défaut, donc par `r3`, qui lui
rend `{wan}` (port {fwd}) comme source : `ext2` n'a besoin d'aucune route vers `{lan}`.

Pièges : la règle écrite dans une chaîne `postrouting` (`nft` refuse `dnat` à ce hook) ;
`iifname "eth0"` ; un `dnat to {web3}` sans port (le port {fwd} serait conservé, et rien n'y
écoute sur `web3`) ; le test lancé depuis `pc3` ou depuis `r3`, que cette règle ne concerne pas
(questions suivantes).

- Réponses : `{web3}` ; `{ext2}`.
- L'évaluation : `port_forward` (6 points : depuis la copie de `ext2`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3` et `SERVER_PORT=80`) et le formulaire
  `q_publish` (1 point par réponse).
""").format(table=NAT_TABLE, chain=nft_chain(NAT_TABLE, "prerouting"),
            rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_port_forward(3, by_interface=True)),
            conf=render_tables({NAT_TABLE: {"prerouting": [ns.rule_port_forward(3, by_interface=True)]}}),
            wan=wan[3], fwd=FWD_PORT, web3=host["web3"], ext2=ext2, lan=lan[3])),
            cheat_answers={"final": q31_answers, "solve_part3": q31_answers},
        )
        self.add_grade_element(
            title=no_tr("port_forward"), max_grade=6, grade_part=part3, grade=6 * int(port_forward),
            description=tr("d'Internet, le port {port} de r3 mène au port 80 de web3").format(port=FWD_PORT),
            hints=[heading3, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_publish"), max_grade=2, grade_part=part3,
            grade=int(_same_ip(q31.get("server_ip"), host["web3"])) + int(_same_ip(q31.get("client_ip"), ext2)),
            description=tr("redirection de port : le serveur qui répond et le client qu'il voit"),
            hints=[heading3, self.last_question_hash],
        )

        self.question_dummy(
            section=self.section(1),
            title=tr("Depuis le routeur lui-même"),
            hash="4f2f7e000c9aae6a",
            description=tr("""
**(a)** Sur `r3` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat, alors que
la règle de la question précédente est en place : ce que `r3` émet lui-même ne passe pas par
`prerouting` (section @@ref:nat-output@@).

**(b)** Ajoutez à la table `ip nat` une chaîne de base de type `nat` accrochée au hook
**`output`**, de priorité `-100`, et dans cette chaîne la règle qui redirige vers le port 80 de
`web3` ce qui est destiné au port TCP {fwd} de `{wan}`.

Le critère est ici l'adresse visée (`ip daddr`) : un paquet émis par la machine n'a pas
d'interface d'entrée.

**(c)** Refaites le `curl` sur `r3` : `SERVER=web3`. Sous quelle adresse `web3` voit-il `r3` ?
""").format(wan=wan[3], fwd=FWD_PORT)
            + hint(tr("""
**Indice 1.** Lisez la section @@ref:nat-output@@ ; la section @@ref:hooks@@ montre par quels hooks passe un
paquet que la machine émet.
"""))
            + hint(tr("""
**Indice 2.** Une chaîne de plus dans la même table, et la même traduction qu'à la question
précédente ; seuls le hook de la chaîne et le premier critère changent.

- Pas d'`iifname` dans cette chaîne : un paquet que `r3` émet n'est arrivé par aucune interface, la
  règle ne lui conviendrait jamais (`code 7`).
- Gardez la chaîne `prerouting` : elle sert toujours aux clients d'Internet.
- `nft list ruleset` affiche la priorité `-100` sous son nom, `dstnat`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r3` :

```
{chain}
{rule}
curl -s -m 5 http://{wan}:{fwd}/
```
""").format(chain=nft_chain(NAT_TABLE, "output"),
                rule=nft_rule(NAT_TABLE, "output", ns.rule_port_forward(3)), wan=wan[3], fwd=FWD_PORT), level=3)
            + instructor(tr("""
**Solution.** Sur `r3` : `{chain}` puis `{rule}`, soit :

```
{conf}```

Vérification : sur `r3`, `curl -s -m 5 http://{wan}:{fwd}/` renvoie `SERVER=web3` et
`CLIENT_IP={wan}` : `r3` a choisi son adresse source avant la traduction (il s'adressait à
lui-même), le paquet est ensuite routé vers `web3`, dont la réponse revient à `r3`. Aucune règle
`postrouting` n'est nécessaire.

Pièges : `iifname` dans la règle ; croire que la chaîne `prerouting` suffit.

- L'évaluation : `router_itself` (4 points : sur la copie de `r3`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3`).
""").format(chain=nft_chain(NAT_TABLE, "output"), rule=nft_rule(NAT_TABLE, "output", ns.rule_port_forward(3)),
            conf=render_tables({NAT_TABLE: {"output": [ns.rule_port_forward(3)]}}), wan=wan[3], fwd=FWD_PORT)),
        )
        self.add_grade_element(
            title=no_tr("router_itself"), max_grade=4, grade_part=part3, grade=4 * int(router_itself),
            description=tr("r3 lui-même atteint web3 par son adresse publique (chaîne nat du hook output)"),
            hints=[heading3, self.last_question_hash],
        )

        q33_answers = {"reply_src": str(host["web3"]), "client_after": str(gw[3])}
        q33 = self.question_form(
            section=self.section(1),
            title=tr("Depuis le réseau interne : hairpin"),
            hash="b0aadb90bc8a4d54",
            description=tr("""
`pc3` veut joindre le serveur par son adresse publique, comme tout le monde (section
@@ref:hairpin@@).

**(a)** Depuis `pc3` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat (`code
7`) : la règle de la question 3.1 ne vaut que pour ce qui arrive par `eth1`, et le paquet de `pc3`
arrive par `eth0`.

**(b)** Faites en sorte que la redirection vaille quelle que soit l'interface d'arrivée : dans la
chaîne `prerouting`, désignez **l'adresse visée** (`ip daddr {wan}`) au lieu de l'interface, en
remplaçant la règle de la question 3.1 ou en en ajoutant une seconde.

**(c)** Sur `pc3`, lancez `tcpdump -n -i eth0 tcp` dans un second terminal et refaites la requête :
cette fois le délai est dépassé (`code 28`). Le réseau étant un concentrateur, la capture montre
aussi la copie du paquet que `r3` fait suivre à `web3`.

Dans la capture, `pc3` s'adresse à `{wan}.{fwd}` :

- de quelle adresse vient la réponse qu'il reçoit (`Flags [S.]`) ?
- qu'en fait-il (`Flags [R]`) ?

**(d)** Obligez `web3` à répondre à `r3` : dans une chaîne de base de type `nat` accrochée au hook
`postrouting`, ajoutez une règle `masquerade` pour les connexions qui **viennent de `lan3`**
(`{lan}`) et **vont au port 80 de `web3`** (`{web3}`).

Refaites la requête depuis `pc3` : `SERVER=web3` ; lisez `CLIENT_IP`.

Vérifiez enfin, depuis `ext2`, que `web3` voit toujours un client d'Internet sous sa vraie adresse.
""").format(wan=wan[3], fwd=FWD_PORT, lan=lan[3], web3=host["web3"])
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:hairpin@@ : les deux obstacles, puis le remède. Pour lire la
capture : section @@ref:capture@@.
"""))
            + hint(tr("""
**Indice 2.** Un obstacle après l'autre :

- passer de `code 7` à `code 28` à l'étape (c) est un progrès : la requête atteint `web3`, c'est la
  réponse qui ne convient pas à `pc3` ;
- la règle de l'étape (d) est lue **après** la traduction de la destination : elle nomme l'adresse
  et le port de `web3`, pas ceux de `r3` ;
- ces connexions entrent et sortent par `eth0` : pas d'`oifname "eth1"` ici ;
- sans `ip saddr {lan}`, les clients d'Internet seraient traduits eux aussi : `CLIENT_IP=` le montre
  depuis `ext2`.
""").format(lan=lan[3]), level=2)
            + hint(tr("""
**Indice 3.** Sur `r3`, l'étape (b) :

```
nft flush chain {table} prerouting
{forward}
```

Faites alors la capture de l'étape (c) : dans la ligne `Flags [S.]`, l'adresse de l'émetteur est avant
le `>`. Puis l'étape (d) :

```
{chain}
{hairpin}
```

Depuis `pc3`, puis depuis `ext2` : `curl -s -m 5 http://{wan}:{fwd}/`.
""").format(table=NAT_TABLE, forward=nft_rule(NAT_TABLE, "prerouting", ns.rule_port_forward(3)),
                chain=nft_chain(NAT_TABLE, "postrouting"),
                hairpin=nft_rule(NAT_TABLE, "postrouting", ns.rule_hairpin()), wan=wan[3], fwd=FWD_PORT), level=3)
            + tr("""
- À l'étape (c), adresse source de la réponse `Flags [S.]` que reçoit `pc3` : @@{reply_src:[0-9.]+}@@
- À l'étape (d), `CLIENT_IP=` dans la réponse que reçoit `pc3` : @@{client_after:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** La première valeur est dans la capture de `pc3`, à l'étape (c), donc avant d'ajouter la
règle `masquerade` : l'adresse avant le `>` de la ligne `Flags [S.]`, sans le port. La seconde est la
ligne `CLIENT_IP=` de la réponse que `pc3` obtient à l'étape (d).
"""))
            + instructor(tr("""
**Solution.** Sur `r3`, la règle de redirection désigne l'adresse visée, et une règle
`masquerade` traduit la source des clients internes :

```
{conf}```

En ligne de commande : `nft flush chain {table} prerouting`, `{forward}`, `{chain}` puis
`{hairpin}`.

Les trois étapes vues de `pc3` : (a) le paquet arrive par `eth0`, aucune règle ne lui convient, il
est destiné à `r3` lui-même où rien n'écoute sur le port {fwd} : refus immédiat, `code 7` ; (c) la
destination est traduite, `web3` reçoit un SYN de `{pc3}` et répond **directement** à `pc3`, qui
est dans son réseau : `pc3` reçoit un `Flags [S.]` de `{web3}.80` alors qu'il s'est adressé à
`{wan}.{fwd}`, il le rejette (`Flags [R]`) et `curl` attend en vain, `code 28` ; (d) `web3` voit
`r3` comme client et lui répond : `SERVER=web3`, `CLIENT_IP={gw}`.

Pièges : une règle `masquerade` sans `ip saddr {lan}` (par exemple `oifname "eth0" masquerade`),
qui traduit aussi les clients d'Internet : `web3` ne verrait plus que `{gw}` ; `oifname "eth1"`
par habitude (ces connexions sortent par `eth0`).

- Réponses : `{web3}` ; `{gw}`.
- L'évaluation : `hairpin` (6 points : depuis la copie de `pc3`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3`), `hairpin_scope` (2 points, comptés avec le
  précédent : la requête de la copie de `ext2` renvoie toujours `CLIENT_IP={ext2}`) et le
  formulaire `q_hairpin` (1 point par réponse).
""").format(conf=render_tables({NAT_TABLE: {"prerouting": [ns.rule_port_forward(3)],
                                            "postrouting": [ns.rule_hairpin()]}}),
            table=NAT_TABLE, forward=nft_rule(NAT_TABLE, "prerouting", ns.rule_port_forward(3)),
            chain=nft_chain(NAT_TABLE, "postrouting"), hairpin=nft_rule(NAT_TABLE, "postrouting", ns.rule_hairpin()),
            fwd=FWD_PORT, pc3=host["pc3"], web3=host["web3"], wan=wan[3], gw=gw[3], lan=lan[3], ext2=ext2)),
            cheat_answers={"final": q33_answers, "solve_part3": q33_answers},
        )
        self.add_grade_element(
            title=no_tr("hairpin"), max_grade=6, grade_part=part3, grade=6 * int(hairpin),
            description=tr("une machine de lan3 atteint web3 par l'adresse publique de r3 (hairpin)"),
            hints=[heading3, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("hairpin_scope"), max_grade=2, grade_part=part3, grade=2 * int(hairpin and internet_kept),
            description=tr("web3 voit toujours les clients d'Internet sous leur adresse (compté avec le hairpin)"),
            hints=[heading3, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_hairpin"), max_grade=2, grade_part=part3,
            grade=int(_same_ip(q33.get("reply_src"), host["web3"])) + int(_same_ip(q33.get("client_after"), gw[3])),
            description=tr("hairpin : d'où vient la réponse sans traduction de source, ce que voit web3 ensuite"),
            hints=[heading3, self.last_question_hash],
        )

        # =====================================================================
        # Part 4 — r4: load balancing
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Répartir la charge entre deux serveurs"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Répartir la charge entre deux serveurs"),
            hash="1d9dee0d16ba006a",
            description=tr("""
**Site 4** : deux serveurs web identiques, `web4a` (`{web4a}`) et `web4b` (`{web4b}`), dans `lan4`
(`{lan}`), derrière **`r4`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r4` est
vide.

**But** : les connexions qui arrivent d'Internet sur le port {vip} de `r4` sont réparties à tour
de rôle entre les deux serveurs. **À lire** : section @@ref:load-balancing@@ des Informations.
""").format(web4a=host["web4a"], web4b=host["web4b"], lan=lan[4], gw=gw[4], wan=wan[4], vip=VIP_PORT)
            + hint(tr("""
**Indice 1.** Un dictionnaire dans une traduction : section @@ref:nat-maps@@. Le tourniquet : section
@@ref:numgen@@. Ce que cette répartition ne fait pas : section @@ref:lb-limits@@.
"""))
            + hint(tr("""
**Indice 2.** Une seule règle à écrire, sur `r4`. Allez-y en deux temps : d'abord `dnat to` vers un
seul des deux serveurs, essayé depuis `ext2` ; puis remplacez l'adresse par l'expression `numgen …
map …`. Dans un fichier (`/etc/nftables.conf`), pas d'apostrophes : c'est le plus simple pour une
règle à accolades.

La règle en place, il reste à observer : qui répond, quel client les serveurs voient, et ce qui se
passe quand l'un d'eux ne répond plus.
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout ce que `table {table}` de `r4` doit contenir : une chaîne `prerouting` (`{chain}`) avec
la règle `{rule}`.
""").format(table=NAT_TABLE, chain=CHAINS[NAT_TABLE]["prerouting"], rule=ns.rule_load_balancing()), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r4` (état `final`) :

```
{conf}```

Barème de la partie : `load_balancing` 9, formulaires `q_balancing_typed` 1 et `q_balancing` 2.
""").format(conf=ns.reference_conf("r4"))),
        )
        heading4 = self.last_question_hash

        q41_answers = {"answers_web4a": str(LB_REQUESTS // 2), "client_ip": str(ext2),
                       "failed_requests": str(LB_REQUESTS // 2)}
        q41 = self.question_form(
            section=self.section(1),
            title=tr("Le tourniquet numgen"),
            hash="2a8dcad3638876a9",
            description=tr("""
**(a)** Sur `r4`, créez une table `ip nat`, une chaîne de base `prerouting` de type `nat`, et une
règle `dnat to numgen inc mod 2 map {{ … }}` pour ce qui arrive par `eth1` sur le port TCP {vip} :
un **tourniquet strict** (`inc`) entre `{web4a}` et `{web4b}` (section @@ref:numgen@@).

Entourez d'apostrophes ce qui suit `nft` : le shell interpréterait les accolades.

**(b)** Depuis `ext2`, envoyez huit requêtes :
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 5 http://{wan}/ | grep SERVER=; done`.

Les deux serveurs doivent répondre : combien de réponses viennent de `web4a` ? Une requête est une
connexion : tous ses paquets vont au même serveur (section @@ref:lb-limits@@).

**(c)** Lisez `CLIENT_IP=` dans une réponse complète de `web4b`.

**(d)** Mettez `web4b` en panne : chargez-y cette table, qui détruit tout ce qui lui arrive :
`nft 'table inet outage {{ chain input {{ type filter hook input priority 0; policy drop; }}; }}'`.

Depuis `ext2`, refaites huit requêtes, avec un délai plus court et un mot pour chaque échec :
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout; done`.

Combien restent sans réponse ? `r4` s'est-il aperçu de la panne ?

Remettez `web4b` en service (`nft delete table inet outage`, sur `web4b`) et vérifiez que les deux
serveurs répondent de nouveau.

**(e)** Facultatif : remplacez `numgen inc mod 2` par `jhash ip saddr mod 2` et refaites l'étape
(b) depuis `ext2`, puis depuis `ext1` : que constatez-vous (section @@ref:jhash@@) ?

**Remettez ensuite le tourniquet** : l'évaluation envoie huit requêtes d'un même client et attend
des réponses des deux serveurs.
""").format(vip=VIP_PORT, web4a=host["web4a"], web4b=host["web4b"], wan=wan[4])
            + hint(tr("""
**Indice 1.** La règle : section @@ref:numgen@@. La panne d'un serveur : section @@ref:lb-limits@@. Pour
l'étape facultative : section @@ref:jhash@@.
"""))
            + hint(tr("""
**Indice 2.** Les critères (`iifname`, `tcp dport`) viennent avant `dnat`. `numgen inc mod 2` donne 0
ou 1 : ce sont les deux clés du dictionnaire, chacune avec l'adresse d'un serveur, sans port.

- Deux règles `dnat` l'une après l'autre ne répartissent rien : la première décide pour toutes les
  connexions.
- `numgen random` mélange les réponses, mais n'est pas un tourniquet.
- Pour compter, ajoutez `| sort | uniq -c` après le `done` de la boucle.
- À l'étape (d), la boucle dure plus longtemps : chaque requête sans réponse attend 2 secondes.
  N'oubliez pas de supprimer ensuite la table `inet outage` sur `web4b`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r4` :

```
nft add table {table}
{chain}
{rule}
```

Pour compter, sur `ext2`, aux étapes (b) et (d) :

```
for i in 1 2 3 4 5 6 7 8; do
  curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout
done | sort | uniq -c
```

Chaque ligne affichée est un nombre suivi de ce qu'il compte.
""").format(table=NAT_TABLE, chain=nft_chain(NAT_TABLE, "prerouting"),
                rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_load_balancing()), wan=wan[4]), level=3)
            + tr("""
- À l'étape (b), nombre de réponses de `web4a` sur les huit requêtes : @@{answers_web4a:[0-9]+}@@
- `CLIENT_IP=` dans une réponse de `web4b` à `ext2` : @@{client_ip:[0-9.]+}@@
- À l'étape (d), nombre de requêtes sans réponse sur les huit : @@{failed_requests:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux nombres se comptent sur `ext2`, dans ce qu'affiche la boucle : les lignes
`SERVER=web4a` à l'étape (b), les lignes `timeout` à l'étape (d), pendant que `web4b` est en panne.
`CLIENT_IP=` se lit dans une réponse entière (un `curl` sans `grep`), quand c'est `web4b` qui répond.
"""))
            + instructor(tr("""
**Solution.** Sur `r4` : `nft add table {table}`, `{chain}` puis `{rule}`, soit :

```
{conf}```

`numgen inc mod 2` est un compteur qui vaut 0, 1, 0, 1… ; le dictionnaire associe 0 à `web4a` et
1 à `web4b`, et le port ({vip}) est conservé. La règle n'est parcourue que par le premier paquet
de chaque connexion : les connexions alternent, tous les paquets d'une connexion vont au même
serveur, et le serveur voit le vrai client (`CLIENT_IP={ext2}`) : quatre réponses de chaque serveur
sur huit. Rien ne surveille les serveurs : `web4b` en panne, `r4` continue de lui
envoyer une connexion sur deux, et quatre requêtes sur huit dépassent le délai.

Variantes : `numgen random mod 2` répartit au hasard (les huit requêtes de l'évaluation tombent
sur le même serveur une fois sur 128) ; `jhash ip saddr mod 2` envoie toujours un même client au
même serveur et ne rapporte que 4 points sur 9, comme un simple `dnat to {web4a}`.

- Réponses : 4 ; `{ext2}` ; 4.
- L'évaluation : `load_balancing` ({n} `curl` vers `http://{wan}/?probe=N` depuis la copie de
  `ext1`, un client d'Internet comme un autre : 9 points si `web4a` **et** `web4b` répondent, 4 si
  un seul des deux répond) et le formulaire (`q_balancing_typed` et `q_balancing`, 1 point par
  réponse).
""").format(table=NAT_TABLE, chain=nft_chain(NAT_TABLE, "prerouting"),
            rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_load_balancing()),
            conf=render_tables(ns.reference_tables("r4")), vip=VIP_PORT, ext2=ext2, web4a=host["web4a"],
            wan=wan[4], n=LB_REQUESTS)),
            cheat_answers={"final": q41_answers, "solve_part4": q41_answers},
        )
        self.add_grade_element(
            title=no_tr("load_balancing"), max_grade=9, grade_part=part4,
            grade=(9 if len(answering) == 2 else 4 * len(answering)),
            description=tr("les connexions au port {port} de r4 sont réparties entre web4a et web4b").format(port=VIP_PORT),
            hints=[heading4, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_balancing_typed"), max_grade=1, grade_part=part4,
            grade=int(_same_ip(q41.get("client_ip"), ext2)),
            description=tr("répartition de charge : CLIENT_IP vu par web4b"),
            hints=[heading4, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_balancing"), max_grade=2, grade_part=part4, scope=CHOICE_SCOPE,
            grade=int(_is_int(q41.get("answers_web4a"), LB_REQUESTS // 2))
                  + int(_is_int(q41.get("failed_requests"), LB_REQUESTS // 2)),
            description=tr("répartition de charge : la part de web4a, et les requêtes perdues quand web4b est en panne"),
            hints=[heading4, self.last_question_hash],
        )

        # =====================================================================
        # Part 5 — r5: transparent proxy and its exception
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Proxy transparent"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Proxy transparent"),
            hash="d38cb0fd9a10b74a",
            description=tr("""
**Site 5** : les postes `pc5` (`{pc5}`) et `admin` (`{admin}`) dans `lan5` (`{lan}`), derrière
**`r5`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Sur `r5`, un serveur de test nommé `proxy` écoute sur
le port {proxy} : il tient lieu de proxy web. Le jeu de règles de `r5` fait déjà sortir `lan5`
sous son adresse publique :

```
{given}```

**But** : le HTTP (port 80) que les machines de `lan5` envoient vers Internet est remis au proxy
de `r5`, sans rien configurer sur les postes ; celui du poste `admin` y échappe. **À lire** :
section @@ref:redirect@@ des Informations.
""").format(pc5=host["pc5"], admin=host["admin"], lan=lan[5], gw=gw[5], wan=wan[5], proxy=PROXY_PORT,
            given=render_tables(ns.given_tables("r5")))
            + hint(tr("""
**Indice 1.** L'action `redirect` : section @@ref:redirect-to@@. Ce qu'est un proxy transparent : section
@@ref:transparent-proxy@@. Dispenser une machine de traduction : section @@ref:nat-rules@@.
"""))
            + hint(tr("""
**Indice 2.** Une seule chaîne à ajouter à la table donnée, `prerouting`, et deux règles à la fin : la
redirection (question 5.1) et l'exception (question 5.2). La règle `masquerade` donnée reste telle
quelle : elle sert encore à `admin` et à tout ce qui n'est pas du HTTP.

Avant d'écrire la moindre règle, faites l'étape (a) de la question 5.1 : elle montre l'état de
départ. Ensuite, trois essais à chaque changement : `pc5`, `admin`, et `ext2` qui ne doit jamais
atteindre le proxy.
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout ce qu'il faut ajouter à `table {table}` de `r5`, à la fin de la partie : une chaîne
`prerouting` (`{chain}`) avec ces deux règles, dans cet ordre :

```
{exception}
{proxy}
```
""").format(table=NAT_TABLE, chain=CHAINS[NAT_TABLE]["prerouting"], exception=ns.rule_proxy_exception(),
                proxy=ns.rule_proxy()), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r5` (état `final`) :

```
{conf}```

Barème de la partie : `redirect` 6, `redirect_lan_only` 2, `proxy_exception` 5, formulaires
`q_proxy` 3, `q_exception_typed` 1 et `q_exception` 1.
""").format(conf=ns.reference_conf("r5"))),
        )
        heading5 = self.last_question_hash

        q51_answers = {"client_before": str(wan[5]), "server_ip": str(gw[5]), "server_port": str(PROXY_PORT)}
        q51 = self.question_form(
            section=self.section(1),
            title=tr("Intercepter le HTTP qui sort"),
            hash="9f9dd3104b034140",
            description=tr("""
**(a)** Avant de rien changer : depuis `pc5`, `curl -s -m 5 http://{ext1}/`. Qui répond, et sous
quelle adresse `ext1` voit-il `pc5` ?

**(b)** Dans la table `ip nat` de `r5`, créez une chaîne de base de type `nat` accrochée au hook
`prerouting`, et la règle `redirect` qui remet au port {proxy} de `r5` les connexions TCP vers le
port 80 qui **arrivent par `eth0`**, quelle que soit leur destination (section
@@ref:redirect-to@@).

**(c)** Refaites la requête depuis `pc5` et lisez `SERVER=`, `SERVER_IP=` et `SERVER_PORT=` :
`pc5` croit toujours parler à `{ext1}` (section @@ref:transparent-proxy@@).

Depuis `ext2`, `curl -s -m 5 http://{wan}/ ; echo "code $?"` doit échouer (`code 7`) : le proxy
n'est pas offert à Internet.
""").format(ext1=ext1, proxy=PROXY_PORT, wan=wan[5])
            + hint(tr("""
**Indice 1.** La règle : section @@ref:redirect-to@@. Le hook et ses critères : sections @@ref:nat-hooks@@ et
@@ref:nat-rules@@. Les champs de la réponse : section @@ref:test-servers@@.
"""))
            + hint(tr("""
**Indice 2.** Faites et notez l'étape (a) avant d'écrire la règle. La règle a deux critères,
l'interface d'arrivée et le port TCP visé, et pas d'adresse de destination : elle doit valoir pour
tous les serveurs d'Internet. L'action ne donne qu'un port, précédé de `:`.

- `ext2` obtient une réponse du proxy en visant `{wan}` : il manque `iifname "eth0"`.
- `oifname` n'a pas de sens ici : en `prerouting`, le noyau ne sait pas encore par où le paquet
  sortira.
- `pc5` reçoit toujours la réponse de `ext1` : la règle n'est pas atteinte ; `nft list ruleset` sur
  `r5`, puis une nouvelle requête.
""").format(wan=wan[5]), level=2)
            + hint(tr("""
**Indice 3.** Sur `pc5`, d'abord `curl -s -m 5 http://{ext1}/` (l'étape (a)). Puis, sur `r5` :

```
{chain}
{rule}
```

et la même requête depuis `pc5`.
""").format(ext1=ext1, chain=nft_chain(NAT_TABLE, "prerouting"),
                rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy())), level=3)
            + tr("""
- À l'étape (a), `CLIENT_IP=` dans la réponse de `ext1` : @@{client_before:[0-9.]+}@@
- À l'étape (c), `SERVER_IP=` dans la réponse que reçoit `pc5` : @@{server_ip:[0-9.]+}@@
- À l'étape (c), `SERVER_PORT=` dans cette réponse : @@{server_port:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les trois valeurs se lisent sur `pc5`. La première est dans la réponse d'**avant** la
règle ; si elle est déjà en place, videz la chaîne (`nft flush chain ip nat prerouting` sur `r5`),
refaites la requête, puis remettez la règle. Les deux autres sont les lignes `SERVER_IP=` et
`SERVER_PORT=` de la réponse d'après.
"""))
            + instructor(tr("""
**Solution.** Sur `r5` : `{chain}` puis `{rule}`, soit dans la table `{table}` :

```
{conf}```

Avant : `SERVER=ext1` et `CLIENT_IP={wan}` (la règle `masquerade` donnée). Après : `SERVER=proxy`,
`SERVER_IP={gw}`, `SERVER_PORT={proxy}`, `CLIENT_IP={pc5}` : `redirect` remplace la destination
par l'adresse de `r5` sur l'interface d'arrivée et le port par {proxy} ; `dnat to {gw}:{proxy}`
aurait ici le même effet.

Pièges : sans `iifname "eth0"`, la règle capte aussi le port 80 du côté d'Internet (`ext2` obtient
alors `SERVER=proxy` en visant `{wan}`) ; `oifname` n'a pas de sens en `prerouting`.

- Réponses : `{wan}` ; `{gw}` ; {proxy}.
- L'évaluation : `redirect` (6 points : depuis la copie de `pc5`, `curl` vers `http://{ext1}/`
  doit renvoyer `SERVER=proxy`), `redirect_lan_only` (2 points, comptés avec le précédent : depuis
  la copie de `ext2`, `curl` vers `http://{wan}/` ne doit pas être servi par le proxy) et le
  formulaire `q_proxy` (1 point par réponse).
""").format(chain=nft_chain(NAT_TABLE, "prerouting"), rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy()),
            table=NAT_TABLE, conf=render_tables({NAT_TABLE: {"prerouting": [ns.rule_proxy()]}}),
            wan=wan[5], gw=gw[5], proxy=PROXY_PORT, pc5=host["pc5"], ext1=ext1)),
            cheat_answers={"final": q51_answers, "solve_part5": q51_answers},
        )
        self.add_grade_element(
            title=no_tr("redirect"), max_grade=6, grade_part=part5, grade=6 * int(redirect),
            description=tr("le HTTP qui sort de lan5 est remis au proxy de r5"),
            hints=[heading5, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("redirect_lan_only"), max_grade=2, grade_part=part5, grade=2 * int(redirect and wan_spared),
            description=tr("le port 80 du côté d'Internet n'est pas remis au proxy (compté avec la redirection)"),
            hints=[heading5, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_proxy"), max_grade=3, grade_part=part5,
            grade=int(_same_ip(q51.get("client_before"), wan[5])) + int(_same_ip(q51.get("server_ip"), gw[5]))
                  + int(_is_int(q51.get("server_port"), PROXY_PORT)),
            description=tr("proxy transparent : qui répond avant et après la redirection"),
            hints=[heading5, self.last_question_hash],
        )

        q52_answers = {"appended_server": "proxy", "admin_server": "ext1"}
        q52 = self.question_form(
            section=self.section(1),
            title=tr("Une exception : l'ordre des règles"),
            hash="6683204a2c1f3a2f",
            description=tr("""
**(a)** Depuis `admin` (`{admin}`), `curl -s -m 5 http://{ext1}/` : le proxy répond, comme à
`pc5`.

**(b)** Le poste `admin` ne doit pas passer par le proxy. Dans une chaîne `nat`, une règle
`accept` dispense de traduction les connexions qu'elle désigne (section @@ref:nat-rules@@).

Écrivez une règle `accept` pour le HTTP qui arrive par `eth0` avec l'adresse source `{admin}`.
Placez-la d'abord **à la fin** de la chaîne `prerouting`, après la règle `redirect` : `nft add
rule`, ou la dernière ligne de la chaîne dans le fichier.

Refaites la requête depuis `admin` : qui répond, et pourquoi ?

**(c)** Déplacez votre règle en tête de la chaîne : supprimez-la par son handle (section
@@ref:nft-cli@@), puis remettez-la avec `nft insert rule` ; dans le fichier, déplacez la ligne et
rechargez.

**(d)** Vérifiez l'ordre des règles (`nft -a list table ip nat`), puis refaites la requête depuis
`admin` et depuis `pc5`.
""").format(admin=host["admin"], ext1=ext1)
            + hint(tr("""
**Indice 1.** La règle `accept` d'une chaîne `nat` et l'ordre des règles : section @@ref:nat-rules@@.
Déplacer une règle (`nft -a`, `delete`, `insert`) : section @@ref:nft-cli@@.
"""))
            + hint(tr("""
**Indice 2.** La règle a les mêmes critères que la règle `redirect`, plus l'adresse source de `admin` ;
son action est `accept`, sans rien d'autre.

- Le handle à supprimer est celui de la règle `accept`, pas celui de `redirect`.
- Une nouvelle requête après chaque changement : une connexion garde la décision prise à son premier
  paquet.
- Essayez aussi `pc5` à la fin : s'il échappe lui aussi au proxy, il manque `ip saddr`.
- Une règle `accept` dans une chaîne de type `filter` ne dispense pas de traduction.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r5`, l'étape (b), puis l'étape (c), où `N` est le nombre affiché après `# handle` sur
la ligne de la règle `accept` :

```
{append}
nft -a list chain {table} prerouting
nft delete rule {table} prerouting handle N
{insert}
```

Entre les deux, et à la fin : `curl -s -m 5 http://{ext1}/ | grep SERVER=` depuis `admin`, puis depuis
`pc5`.
""").format(append=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy_exception()), table=NAT_TABLE,
                insert=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy_exception(), verb="insert"), ext1=ext1), level=3)
            + tr("""
- À l'étape (b), la règle `accept` en fin de chaîne, `SERVER=` dans la réponse que reçoit `admin` : @@{appended_server:[a-z0-9]+}@@
- À l'étape (d), la règle `accept` en tête, `SERVER=` dans la réponse que reçoit `admin` : @@{admin_server:[a-z0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux valeurs sont la ligne `SERVER=` de la réponse affichée sur `admin` : la première
quand la règle `accept` est la dernière de la chaîne, la seconde quand elle est la première
(`nft list ruleset` sur `r5`).
"""))
            + instructor(tr("""
**Solution.** Sur `r5`, d'abord en fin de chaîne : `{append}`. `admin` reçoit encore
`SERVER=proxy` : la règle `redirect`, placée avant, a déjà décidé pour lui ; la règle `accept` n'est
jamais atteinte.

Puis `nft -a list chain {table} prerouting` (le handle `N` de la règle `accept`),
`nft delete rule {table} prerouting handle N` et `{rule}`, ce qui donne la chaîne :

```
{conf}```

Depuis `admin` : `SERVER=ext1` et `CLIENT_IP={wan}` (sa connexion, dispensée du `redirect`, sort
par la règle `masquerade`) ; depuis `pc5`, toujours `SERVER=proxy`. `return` à la place de
`accept`, ou le critère `ip saddr != {admin}` dans la règle `redirect`, conviennent aussi.

Piège : une règle `accept` sans `ip saddr {admin}`, en tête de la chaîne : plus aucune machine de
`lan5` ne passe par le proxy.

- Réponses : `proxy` ; `ext1`.
- L'évaluation : `proxy_exception` (5 points, comptés seulement si la redirection fonctionne pour
  `pc5` : depuis la copie de `admin`, `curl` vers `http://{ext1}/` doit renvoyer `SERVER=ext1`) et
  le formulaire (`q_exception_typed` et `q_exception`, 1 point par réponse).
""").format(append=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy_exception()), table=NAT_TABLE,
            rule=nft_rule(NAT_TABLE, "prerouting", ns.rule_proxy_exception(), verb="insert"),
            conf=render_tables({NAT_TABLE: {"prerouting": [ns.rule_proxy_exception(), ns.rule_proxy()]}}),
            wan=wan[5], admin=host["admin"], ext1=ext1)),
            cheat_answers={"final": q52_answers, "solve_part5": q52_answers},
        )
        self.add_grade_element(
            title=no_tr("proxy_exception"), max_grade=5, grade_part=part5, grade=5 * int(redirect and admin_spared),
            description=tr("le HTTP du poste admin échappe au proxy (compté avec la redirection)"),
            hints=[heading5, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_exception_typed"), max_grade=1, grade_part=part5,
            grade=int(_norm(q52.get("admin_server")) == "ext1"),
            description=tr("exception au proxy : qui répond à admin"),
            hints=[heading5, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_exception"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
            grade=int(_norm(q52.get("appended_server")) == "proxy"),
            description=tr("exception au proxy : qui répond à admin quand la règle accept est en fin de chaîne"),
            hints=[heading5, self.last_question_hash],
        )

        # =====================================================================
        # Part 6 — r6: NAT is not a firewall
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Le NAT n'est pas un pare-feu"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Le NAT n'est pas un pare-feu"),
            hash="c4e4af64c09d7e1c",
            description=tr("""
**Site 6** : le serveur `srv6` (`{srv6}`) dans `lan6` (`{lan}`), derrière **`r6`** (`eth0` : `{gw}`,
`eth1` : `{wan}`). `srv6` a deux services : son site web (port 80), **publié** sur le port {fwd} de
`r6`, et un service interne (port {intranet}, `SERVER=intranet`) qui ne doit pas sortir du site.
Le jeu de règles de `r6` traduit déjà ce qu'il faut :

```
{given}```

**But** : constater que cette traduction ne protège pas `lan6`, puis filtrer ce qui traverse `r6`
sans rien casser de ce qui doit fonctionner. **À lire** : sections @@ref:not-a-firewall@@ et
@@ref:nat-filter@@ des Informations.
""").format(srv6=host["srv6"], lan=lan[6], gw=gw[6], wan=wan[6], fwd=FWD_PORT, intranet=INTRANET_PORT,
            given=render_tables(ns.given_tables("r6")))
            + hint(tr("""
**Indice 1.** Pourquoi la traduction ne protège pas : section @@ref:not-a-firewall@@. Le filtre : sections
@@ref:what-forward-sees@@ et @@ref:filter-rules@@. Le fichier `/etc/nftables.conf` de `r6` contient déjà
la table `ip nat` donnée : ajoutez la nouvelle table à sa suite.
"""))
            + hint(tr("""
**Indice 2.** À la question 6.1, ne configurez rien sur `r6` : la route se met sur `ext2`, et elle doit
rester en place pour vérifier la question 6.2.

À la question 6.2, une politique `drop` seule bloque tout, les réponses comprises : écrivez la
politique et ses trois règles ensemble, dans le fichier, et chargez-les d'un bloc. Puis refaites
**quatre** essais : le service interne et le `ping` depuis `ext2` (ils doivent échouer), le service
publié depuis `ext2` et la sortie de `srv6` (ils doivent réussir).
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout ce qu'il faut ajouter à `r6`, à côté de la table `ip nat` donnée : une table `{table}`
avec une chaîne `forward` (`{chain}`) et ces trois règles :

```
{rules}
```
""").format(table=FILTER_TABLE, chain=CHAINS[FILTER_TABLE]["forward"], rules="\n".join(ns.rules_forward())), level=3)
            + instructor(tr("""
**Pour l'enseignant.** Le fichier de référence de `r6` (état `final`) :

```
{conf}```

Barème de la partie : `forward_policy` 2, `intrusion_blocked` 5, `lan_out` 3, `published_kept` 4,
formulaires `q_intrusion_typed` 1, `q_intrusion` 1 et `q_forward` 2.
""").format(conf=ns.reference_conf("r6"))),
        )
        heading6 = self.last_question_hash

        q61_answers = {"intruder_server": "intranet", "intruder_client": str(ext2)}
        q61 = self.question_form(
            section=self.section(1),
            title=tr("Entrer malgré le NAT"),
            hash="d1bcefc3caf82168",
            description=tr("""
**(a)** Ce qui fonctionne déjà :

- depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` : le service publié répond ;
- depuis `srv6`, `curl -s -m 5 http://{ext1}:{svc}/` : `srv6` sort sous l'adresse de `r6`.

**(b)** Jouez le voisin indélicat, celui qui partage avec `r6` le réseau du fournisseur d'accès.
Sur `ext2` :

- ajoutez une route vers le réseau privé à travers `r6` : `ip route add {lan} via {wan}` ;
- puis visez directement l'adresse privée : `curl -s -m 5 http://{srv6}:{intranet}/` et
  `ping -c 1 {srv6}`.

**(c)** Qui a répondu, et sous quelle adresse ce serveur voit-il `ext2` ? `r6` est un routeur : il
fait suivre ce paquet comme un autre, et aucune règle de traduction ne s'y oppose (section
@@ref:not-a-firewall@@).
""").format(wan=wan[6], fwd=FWD_PORT, ext1=ext1, svc=SVC_PORT, lan=lan[6], srv6=host["srv6"],
            intranet=INTRANET_PORT)
            + hint(tr("""
**Indice 1.** Lisez la section @@ref:not-a-firewall@@ ; les champs de la réponse sont expliqués à la
section @@ref:test-servers@@. Rien à configurer sur `r6`.
"""))
            + hint(tr("""
**Indice 2.** Tout se passe sur `ext2`. Sans la route, il ne sait pas où envoyer un paquet pour
`{lan}` ; avec elle, il le confie à `r6`, qui le fait suivre. Vérifiez-la avec `ip route` avant le
`curl`, et gardez-la pour la question suivante.

La réponse, comme à chaque fois, dit qui a répondu et quel client il a vu : comparez cette adresse à
celles du tableau de la première question, et demandez-vous si une traduction a eu lieu.
""").format(lan=lan[6]), level=2)
            + hint(tr("""
**Indice 3.** Sur `ext2` :

```
ip route add {lan} via {wan}
ip route
curl -s -m 5 http://{srv6}:{intranet}/
ping -c 1 {srv6}
```

Lisez les lignes `SERVER=` et `CLIENT_IP=` de la réponse.
""").format(lan=lan[6], wan=wan[6], srv6=host["srv6"], intranet=INTRANET_PORT), level=3)
            + tr("""
- À l'étape (b), `SERVER=` dans la réponse que reçoit `ext2` : @@{intruder_server:[a-z0-9]+}@@
- À l'étape (b), `CLIENT_IP=` dans cette réponse : @@{intruder_client:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** Les deux valeurs sont dans la réponse du `curl` lancé sur `ext2` vers l'adresse privée de
`srv6` (pas vers l'adresse publique de `r6`) : la ligne `SERVER=` et la ligne `CLIENT_IP=`.
"""))
            + instructor(tr("""
**Solution.** Rien à configurer sur `r6`. Avec la route, `ext2` envoie à `r6` un paquet destiné à
`{srv6}` ; `r6` le route vers `lan6` (aucune règle `nat` ne lui convient, et il n'y a pas de
filtre) ; la réponse de `srv6` appartient à une connexion déjà suivie : la règle `masquerade` ne
la concerne pas, elle repart telle quelle. `curl` renvoie `SERVER=intranet`, `SERVER_IP={srv6}`,
`CLIENT_IP={ext2}`, et le `ping` aboutit. Seul le fait que `{lan}` ne soit pas routé sur Internet
« protégeait » `srv6` ; il suffit d'être du bon côté de `r6` pour s'en affranchir.

- Réponses : `intranet` ; `{ext2}`.
- Cette question n'est évaluée que par le formulaire (`q_intrusion_typed` et `q_intrusion`,
  1 point par réponse).
""").format(srv6=host["srv6"], ext2=ext2, lan=lan[6])),
            cheat_answers={"final": q61_answers, "solve_part6": q61_answers},
        )
        self.add_grade_element(
            title=no_tr("q_intrusion_typed"), max_grade=1, grade_part=part6,
            grade=int(_norm(q61.get("intruder_server")) == "intranet"),
            description=tr("un voisin qui s'ajoute une route : le serveur qui lui répond"),
            hints=[heading6, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_intrusion"), max_grade=1, grade_part=part6, scope=CHOICE_SCOPE,
            grade=int(_same_ip(q61.get("intruder_client"), ext2)),
            description=tr("le service interne voit ce voisin sous sa propre adresse : rien n'a été traduit"),
            hints=[heading6, self.last_question_hash],
        )

        q62_answers = {"forward_daddr": str(host["srv6"]), "forward_dport": "80"}
        q62 = self.question_form(
            section=self.section(1),
            title=tr("Filtrer ce qui traverse le routeur"),
            hash="86b6ad42d24aa94e",
            description=tr("""
Sur `r6`, **sans toucher à la table `ip nat`**, créez une table `ip filter` et une chaîne de base
`forward` de type `filter` (priorité `filter`) dont la **politique est `drop`** (section
@@ref:filter-rules@@), avec les règles qui acceptent :

**(a)** les paquets des connexions déjà établies, ou liées à elles (`ct state`) ;

**(b)** les nouvelles connexions qui **sortent** : entrées par `eth0`, sorties par `eth1` ;

**(c)** le service publié : les connexions que la règle `dnat` a traduites (`ct status dnat`) ou,
ce qui revient au même ici, celles qui vont à l'adresse et au port que la chaîne `forward` **voit**
pour ce service (section @@ref:what-forward-sees@@).

Vérifiez :

- depuis `ext2`, `curl -s -m 5 http://{srv6}:{intranet}/` et `ping -c 1 -W 2 {srv6}`
  n'aboutissent plus ;
- depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` répond toujours ;
- depuis `srv6`, `curl -s -m 5 http://{ext1}:{svc}/` aussi.

Faites ces essais avec de **nouvelles** connexions : une connexion ou un `ping` commencés avant le
filtre restent acceptés, comme « établis ».
""").format(srv6=host["srv6"], intranet=INTRANET_PORT, wan=wan[6], fwd=FWD_PORT, ext1=ext1, svc=SVC_PORT)
            + hint(tr("""
**Indice 1.** Le modèle est dans la section @@ref:filter-rules@@. L'adresse et le port que voit la chaîne
`forward` : section @@ref:what-forward-sees@@. Les états `established` et `related` : section
@@ref:ct-states@@.
"""))
            + hint(tr("""
**Indice 2.** Une règle par besoin, dans l'ordre (a), (b), (c), et la politique `drop` pour tout le
reste. Une règle de filtrage peut donner les deux interfaces, `iifname` et `oifname` : dans
`forward`, la route est déjà choisie.

- Plus rien ne passe : il manque la règle `ct state`, sans laquelle aucune réponse ne revient.
- `ext2` atteint encore le service interne : la politique n'est pas `drop`, ou une règle accepte tout
  ce qui entre par `eth1`.
- Le service publié ne répond plus : la règle (c) manque ou nomme une adresse ou un port que la chaîne
  ne voit pas, ou la table `ip nat` a disparu (`nft list ruleset`).
- Un `ping` lancé avant le filtre continue de passer : arrêtez-le et relancez-le.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `r6` :

```
nft add table {table}
{chain}
{rules}
```

Les essais sont ceux de l'énoncé : deux doivent échouer, deux doivent réussir.
""").format(table=FILTER_TABLE, chain=nft_chain(FILTER_TABLE, "forward"),
                rules="\n".join(nft_rule(FILTER_TABLE, "forward", rule) for rule in ns.rules_forward())), level=3)
            + tr("""
- Pour une connexion de `ext2` au port publié de `r6`, adresse de destination que voit la chaîne `forward` : @@{forward_daddr:[0-9.]+}@@
- Port de destination qu'elle voit pour cette connexion : @@{forward_dport:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** La chaîne `forward` voit le paquet après la traduction de sa destination : l'adresse et le
port sont ceux où la connexion arrive vraiment. Ce sont les lignes `SERVER_IP=` et `SERVER_PORT=` de la
réponse au `curl` de `ext2` vers le service publié.
"""))
            + instructor(tr("""
**Solution.** Sur `r6` : `nft add table {table}`, `{chain}` puis les trois règles, soit :

```
{conf}```

La chaîne `forward` voit les paquets après le DNAT (fait en `prerouting`) et avant le SNAT (fait
en `postrouting`) : pour le service publié, la destination `{srv6}`, port 80, et non `{wan}`, port
{fwd}. `iifname "eth1" ip daddr {srv6} tcp dport 80 accept` convient donc à la place de `ct status
dnat accept` (mais laisse aussi passer le voisin qui vise directement `{srv6}:80`).

Pièges : la politique `drop` sans la règle `ct state established,related accept` (plus aucune
réponse ne passe) ; ouvrir le port {fwd} dans le filtre (la chaîne `forward` ne le voit jamais) ;
`nft flush ruleset` ou un fichier qui ne reprend pas la table `ip nat` donnée.

- Réponses : `{srv6}` ; 80.
- L'évaluation : `forward_policy` (2 points : `nft -j list ruleset` de `r6` montre une chaîne de
  base de type `filter` accrochée à `forward` dont la politique est `drop`), `intrusion_blocked`
  (5 points : depuis la copie de `ext2`, qui a la route, la connexion TCP au port {intranet} de
  `{srv6}` et le `ping` échouent, alors que la copie de `r6` joint ce service et qu'une connexion
  qui doit traverser `r6` aboutit : celle de `srv6` vers Internet ou celle du service publié ; une
  politique `drop` seule n'y suffit donc pas), puis, comptés
  seulement quand l'intrusion est bloquée, `lan_out` (3 points : depuis la copie de `srv6`, `curl`
  vers `http://{ext1}:{svc}/` répond) et `published_kept` (4 points : depuis la copie de `ext2`,
  `curl` vers `http://{wan}:{fwd}/` renvoie `SERVER=srv6`) ; et le formulaire `q_forward` (1 point
  par réponse).
""").format(table=FILTER_TABLE, chain=nft_chain(FILTER_TABLE, "forward"),
            conf=render_tables({FILTER_TABLE: {"forward": ns.rules_forward()}}), srv6=host["srv6"],
            wan=wan[6], fwd=FWD_PORT, intranet=INTRANET_PORT, ext1=ext1, svc=SVC_PORT)),
            cheat_answers={"final": q62_answers, "solve_part6": q62_answers},
        )
        self.add_grade_element(
            title=no_tr("forward_policy"), max_grade=2, grade_part=part6, grade=2 * int(forward_drop),
            description=tr("une chaîne forward de type filter dont la politique est drop"),
            hints=[heading6, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("intrusion_blocked"), max_grade=5, grade_part=part6, grade=5 * int(intrusion_blocked),
            description=tr("le voisin qui a une route n'atteint plus le service interne de srv6, ni son ping (compté quand une "
                           "connexion qui doit traverser r6 passe)"),
            hints=[heading6, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("lan_out"), max_grade=3, grade_part=part6, grade=3 * int(intrusion_blocked and lan_out),
            description=tr("srv6 accède toujours à Internet (compté une fois l'intrusion bloquée)"),
            hints=[heading6, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("published_kept"), max_grade=4, grade_part=part6,
            grade=4 * int(intrusion_blocked and published),
            description=tr("le service publié répond toujours à Internet (compté une fois l'intrusion bloquée)"),
            hints=[heading6, self.last_question_hash],
        )
        self.add_grade_element(
            title=no_tr("q_forward"), max_grade=2, grade_part=part6,
            grade=int(_same_ip(q62.get("forward_daddr"), host["srv6"])) + int(_is_int(q62.get("forward_dport"), 80)),
            description=tr("ce que voit la chaîne forward pour le service publié : adresse et port de destination"),
            hints=[heading6, self.last_question_hash],
        )


# The English of every tr() text, looked up by its French text (the default language).
_TRANSLATIONS = {'en': {
    "nftables : NAT, répartition de charge et proxy (nat)": "nftables: NAT, load balancing and proxy (nat)",
    """
**Sommaire**
""": """
**Contents**
""",
    "La traduction d'adresses": "Address translation",
    """
La **traduction d'adresses** (NAT, *Network Address Translation*) consiste, pour un routeur, à
**réécrire les adresses IP**, et souvent les ports, des paquets qui le traversent.

### @@sec:why@@ Pourquoi traduire

Le NAT est né de la pénurie d'adresses IPv4. Les réseaux internes utilisent des adresses
**privées** (RFC 1918 : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), que chacun peut
réutiliser chez soi parce qu'elles ne sont pas routées sur Internet. Une machine qui n'a qu'une
adresse privée ne peut donc pas recevoir de réponse d'Internet : le routeur de sortie doit
substituer à son adresse une adresse **publique**, la sienne. La traduction sert aussi à
**publier** un serveur interne derrière l'adresse publique du routeur, à **répartir** des
connexions entre plusieurs serveurs et à **détourner** un trafic vers un mandataire (*proxy*).

### @@sec:vocabulary@@ Le vocabulaire

| terme | ce qui est réécrit | usage |
|-------|--------------------|-------|
| SNAT (*source NAT*) | l'adresse **source**, et au besoin le port source | faire sortir un réseau privé derrière une adresse publique fixe |
| *masquerade* | l'adresse source, remplacée par celle de l'interface de sortie | la même chose, quand l'adresse publique n'est pas connue d'avance |
| DNAT (*destination NAT*) | l'adresse de **destination**, et éventuellement le port | publier un serveur interne, répartir la charge |
| redirection de port (*port forwarding*) | la destination d'une connexion qui vise un port du routeur | « le port 8080 du routeur mène au port 80 du serveur interne » |
| *redirect* | la destination, remplacée par la machine elle-même | remettre un trafic à un proxy local (proxy transparent) |

Quand plusieurs machines sortent derrière **une seule** adresse, le routeur doit parfois changer
aussi le **port source** pour distinguer leurs connexions : on parle de NAPT, ou de PAT (*port
address translation*). C'est ce que fait une box d'accès à Internet.

### @@sec:not-a-firewall@@ Ce que le NAT n'est pas

Le NAT n'est **pas un pare-feu** : il traduit, il ne filtre pas. Un réseau privé n'est
injoignable de l'extérieur que parce que ses adresses n'y sont pas routées : une machine placée du
côté extérieur du routeur (chez le fournisseur d'accès, sur le même réseau d'immeuble) qui se
donne une route vers le réseau privé **à travers le routeur** l'atteint sans obstacle, puisque le
routeur fait suivre ce qu'aucune règle n'arrête. La vraie protection est le filtrage (chaîne
`forward`, section @@ref:nat-filter@@). Le NAT a aussi un coût : le
serveur ne voit plus la véritable adresse du client, et les protocoles qui transportent des
adresses dans leurs données (FTP, SIP) ne fonctionnent qu'avec des modules d'assistance du noyau
(*helpers*).

**Comment lire ce cours.** La section @@ref:basics@@ résume nftables (hooks, tables, chaînes,
règles, commande `nft`) : parcourez-la si le filtrage avec nftables vous est familier, lisez-la
sinon. Les sections @@ref:conntrack@@ et @@ref:chains@@ valent pour toutes les traductions ; les
sections @@ref:snat@@ à @@ref:nat-filter@@ traitent chacune d'un usage, dans l'ordre des parties du
TP (sortir d'un réseau privé, publier un serveur, répartir la charge, détourner vers un proxy,
filtrer ce qui est traduit) ; la section @@ref:observe@@ dit comment vérifier une traduction, et
les deux dernières rassemblent les bonnes pratiques et les commandes. Les sous-sections marquées
« pour aller plus loin » ne servent pas au TP.
""": """
**Address translation** (NAT, *Network Address Translation*) means that a router **rewrites the
IP addresses**, and often the ports, of the packets that cross it.

### @@sec:why@@ Why translate

NAT was born of the shortage of IPv4 addresses. Internal networks use **private** addresses
(RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), which anyone can reuse at home
because they are not routed on the Internet. A machine that only has a private address therefore
cannot receive an answer from the Internet: the exit router must replace its address with a
**public** address, its own. Translation is also used to **publish** an internal server behind
the public address of the router, to **spread** connections over several servers and to
**divert** traffic to a *proxy*.

### @@sec:vocabulary@@ The vocabulary

| term | what is rewritten | use |
|-------|--------------------|-------|
| SNAT (*source NAT*) | the **source** address, and the source port if needed | let a private network out behind a fixed public address |
| *masquerade* | the source address, replaced by that of the outgoing interface | the same thing, when the public address is not known in advance |
| DNAT (*destination NAT*) | the **destination** address, and possibly the port | publish an internal server, balance the load |
| *port forwarding* | the destination of a connection aimed at a port of the router | "port 8080 of the router leads to port 80 of the internal server" |
| *redirect* | the destination, replaced by the machine itself | hand traffic to a local proxy (transparent proxy) |

When several machines go out behind **a single** address, the router sometimes also has to change
the **source port** to tell their connections apart: this is called NAPT, or PAT (*port address
translation*). This is what a home Internet access box does.

### @@sec:not-a-firewall@@ What NAT is not

NAT is **not a firewall**: it translates, it does not filter. A private network cannot be reached
from outside only because its addresses are not routed there: a machine placed on the outer side
of the router (at the Internet service provider, on the same building network) that gives itself
a route to the private network **through the router** reaches it without hindrance, since the
router forwards whatever no rule stops. The real protection is filtering (`forward` chain,
section @@ref:nat-filter@@). NAT also has a cost: the server no longer sees the real address of
the client, and the protocols that carry addresses in their data (FTP, SIP) only work with
assistance modules of the kernel (*helpers*).

**How to read this course.** Section @@ref:basics@@ sums up nftables (hooks, tables, chains,
rules, the `nft` command): skim through it if filtering with nftables is familiar to you, read it
otherwise. Sections @@ref:conntrack@@ and @@ref:chains@@ hold for every translation; sections
@@ref:snat@@ to @@ref:nat-filter@@ each deal with one use, in the order of the parts of the lab
(leaving a private network, publishing a server, balancing the load, diverting to a proxy,
filtering what is translated); section @@ref:observe@@ says how to check a translation, and the
last two gather the good practices and the commands. The sub-sections marked "going further" are
not needed for the lab.
""",
    "nftables en bref": "nftables in brief",
    """
Sous Linux, la traduction d'adresses est faite **dans le noyau** par Netfilter, comme le
filtrage, et se configure avec la même commande, **`nft`** (nftables). Cette section résume ce
qu'il faut savoir de nftables pour ce TP. Les machines du TP ont nftables 1.1.3
(`nft --version`), la version de Debian 13.

### @@sec:hooks@@ Le trajet d'un paquet : les hooks

Un **hook** (point d'accrochage) est un endroit du trajet d'un paquet dans le noyau où Netfilter
appelle les chaînes qui s'y sont accrochées :

```
                              +-------- processus locaux --------+
                              ^                                  |
                            input                              output
                              ^                                  v
 --> ingress --> prerouting --+--> forward ----------------------+--> postrouting --> egress -->
                 DNAT     (routage)                                   SNAT
                 redirect                                             masquerade
```

- `prerouting` : tous les paquets **reçus**, avant la décision de routage (« ce paquet est-il
  pour moi, ou à faire suivre ? ») ;
- `input` : les paquets **destinés à la machine** ;
- `forward` : les paquets qui **traversent** la machine, reçus par une interface et routés vers
  une autre (elle doit faire office de routeur : `net.ipv4.ip_forward=1`) ;
- `output` : les paquets **émis par les processus de la machine** ;
- `postrouting` : tous les paquets qui **partent**, routés ou émis localement, juste avant
  d'être confiés à l'interface de sortie.

| paquet | hooks traversés, dans l'ordre |
|--------|-------------------------------|
| reçu et destiné à la machine | `prerouting`, `input` |
| reçu et routé vers une autre machine | `prerouting`, `forward`, `postrouting` |
| émis par la machine | `output`, `postrouting` |

Deux autres hooks sont attachés à une interface, au ras de la carte réseau : `ingress`, avant
`prerouting` (familles `netdev` et `inet`), et `egress`, après `postrouting` (famille `netdev`).
Ils servent à filtrer très tôt ou très tard ; la traduction d'adresses ne s'y fait pas.

### @@sec:structure@@ Tables, chaînes de base et priorités

Un jeu de règles (*ruleset*) est fait de **tables**, qui contiennent des **chaînes**, qui
contiennent des **règles**. Il est vide au départ, et les noms des tables et des chaînes sont
libres.

- une **table** appartient à une **famille**, qui fixe les paquets qu'elle voit : `ip` (IPv4),
  `ip6` (IPv6) ou `inet` (les deux) ; les familles `arp`, `bridge` et `netdev` ne servent pas
  ici ;
- une **chaîne de base** est accrochée à un hook. Sa déclaration donne son **type** (`filter`
  pour filtrer, `nat` pour traduire), son **hook**, sa **priorité** et sa **politique** par
  défaut, le verdict des paquets qu'aucune règle n'a arrêtés (`accept` ou `drop` ; `accept` si
  l'on ne dit rien) ;
- une **chaîne régulière** n'a pas de hook : on y arrive par un saut (`jump`, `goto`) depuis une
  autre chaîne de la même table.

En ligne de commande :

```
nft add table <famille> <table>
nft 'add chain <famille> <table> <chaîne> { type <type> hook <hook> priority <priorité>; policy <politique>; }'
nft add chain <famille> <table> <chaîne>          # une chaîne régulière
```

Par exemple, la table `ip nat` et sa chaîne `postrouting` :

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

La **priorité** ordonne les chaînes accrochées à un même hook, de la plus petite valeur à la
plus grande. Les valeurs usuelles ont un nom :

| nom | valeur | usage |
|-----|--------|-------|
| `raw` | -300 | avant le suivi de connexion |
| (pas de nom) | -200 | le suivi de connexion lui-même, aux hooks `prerouting` et `output` |
| `mangle` | -150 | modification des paquets |
| `dstnat` | -100 | traduction de la destination (hook `prerouting`) |
| `filter` | 0 | filtrage |
| `security` | 50 | modules de sécurité (SELinux) |
| `srcnat` | 100 | traduction de la source (hook `postrouting`) |

À son arrivée, un paquet passe donc par le suivi de connexion, puis par la traduction de sa
destination, puis par le filtrage ; à son départ, par le filtrage puis par la traduction de sa
source.

Plusieurs chaînes de base, de la même table ou de tables différentes, peuvent être accrochées au
même hook : un paquet les traverse **toutes**. `drop` est définitif (le paquet est détruit, plus
aucune chaîne ne le voit) ; `accept` ne vaut que pour la chaîne de base en cours : le paquet
passe à la suivante, qui peut encore le détruire.

### @@sec:rules@@ Règles et critères

Une **règle** est une suite de **critères** puis d'**actions**, évalués de gauche à droite ; dès
qu'un critère n'est pas satisfait, le paquet passe à la règle suivante. Les règles d'une chaîne
sont évaluées **dans l'ordre**, et la première qui rend un verdict décide : l'ordre des règles
fait partie de la politique.

```
nft add rule <famille> <table> <chaîne> <critères…> <actions…>
```

par exemple `nft add rule ip nat postrouting ip saddr 192.168.1.0/24 masquerade`.

| critère | signification |
|---------|---------------|
| `iifname "eth1"` | interface d'**entrée** (aux hooks `prerouting`, `input` et `forward`) |
| `oifname "eth1"` | interface de **sortie** (aux hooks `forward`, `output` et `postrouting`) |
| `ip saddr 192.168.1.0/24`, `ip daddr 203.0.113.1` | adresse source, destination (une adresse, un réseau, une plage `A-B`) |
| `tcp dport 8080`, `udp dport 53` | port de destination (`sport` : port source) ; nommer le port implique le protocole |
| `tcp dport { 80, 443 }` | un **ensemble** de valeurs |
| `meta l4proto tcp` | protocole de niveau 4 |
| `ct state established,related` | état de la connexion (section @@ref:ct-states@@) |
| `ct status dnat` | la connexion a subi un DNAT (`ct status snat` : un SNAT) |
| `ip saddr != 192.168.1.0/24` | négation d'un critère |

Les verdicts sont `accept` (le paquet passe), `drop` (il est détruit en silence), `reject` (il
est détruit et l'émetteur est prévenu) et `jump` / `goto` (vers une chaîne régulière). `counter`
(compter) et `log` (journaliser) agissent sans rendre de verdict. Les **traductions** (`snat`,
`masquerade`, `dnat`, `redirect`) sont des actions propres aux chaînes de type `nat`
(section @@ref:chains@@).

### @@sec:ct-states@@ Le suivi de connexion

Netfilter mémorise les **connexions** en cours (*connection tracking*, ou *conntrack*) : une
connexion TCP, mais aussi un échange UDP ou ICMP, reconnus à leurs adresses et à leurs ports.
Chaque paquet reçoit ainsi un **état**, que les règles testent avec `ct state` :

- `new` : le paquet ouvre une connexion, ou appartient à une connexion dont on n'a encore vu
  qu'un seul sens ;
- `established` : le paquet appartient à une connexion dont on a vu des paquets dans les deux
  sens ; la toute première réponse est déjà dans cet état ;
- `related` : le paquet est lié à une connexion connue (une erreur ICMP qui la concerne) ;
- `invalid` : le paquet ne correspond à rien de connu.

Un filtre s'en sert pour distinguer le sens d'un échange : la règle `ct state
established,related accept`, placée en tête d'une chaîne de filtrage, accepte d'un coup toutes
les réponses, et il ne reste à autoriser que les **nouvelles** connexions voulues. La traduction
d'adresses s'en sert plus encore (section @@ref:conntrack@@).

### @@sec:nft-cli@@ La commande nft et les fichiers de règles

```
nft list ruleset                       # tout le jeu de règles (vide au départ)
nft -a list ruleset                    # avec le handle (numéro) de chaque règle
nft list table ip nat                  # une table
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add rule ip nat prerouting iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80'
nft 'insert rule ip nat prerouting iifname "eth0" tcp dport 80 redirect to :3128'
nft delete rule ip nat prerouting handle 3
nft flush chain ip nat prerouting
nft delete table ip nat
nft flush ruleset
```

- `add rule` ajoute la règle en **fin** de chaîne, `insert rule` en **tête** ;
- `delete rule … handle 3` supprime la règle dont `nft -a list ruleset` affiche `# handle 3` ;
  `flush chain` vide une chaîne, `delete table` supprime une table et tout son contenu, `flush
  ruleset` efface **toutes** les tables ;
- **le shell passe avant `nft`** : les points-virgules, les guillemets et les accolades ont un
  sens pour lui. Dès qu'une commande en contient, entourez d'apostrophes tout ce qui suit `nft`.

Le **handle** d'une règle est le numéro que `nft -a` affiche en fin de ligne :

```
r3:~# nft -a list chain ip nat prerouting
table ip nat {
        chain prerouting { # handle 1
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80 # handle 2
                iifname "eth1" tcp dport 8443 dnat to 192.168.1.10:443 # handle 3
        }
}
```

`nft insert rule ip nat prerouting handle 3 …` place une règle avant la règle 3, `add rule …
handle 3` après ; `replace rule … handle 3` la remplace. Un handle n'est pas un numéro de ligne :
il ne change pas quand on ajoute ou retire d'autres règles, et un handle qui n'existe pas donne
`Error: Could not process rule: No such file or directory`.

Sur un vrai routeur, les règles s'écrivent dans un **fichier**, dans la syntaxe qu'affiche `nft
list ruleset` :

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

```
nft -c -f /etc/nftables.conf      # vérifie le fichier sans rien changer
nft -f /etc/nftables.conf         # le charge
```

Le chargement est **atomique** : le fichier est appliqué en entier ou, à la moindre erreur, pas
du tout. Il commence par `flush ruleset` : sans cela, le recharger ajouterait ses règles une
seconde fois à la suite des premières ; pour ne remplacer que sa propre table, il commence par
`destroy table ip nat` à la place.
`{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf` sauvegarde le jeu de règles
en place, `flush ruleset` en tête. Les règles tapées avec `nft` sont
**volatiles** : elles disparaissent au redémarrage ; sous Debian, le service `nftables` charge
`/etc/nftables.conf` au démarrage.
""": """
On Linux, address translation is done **in the kernel** by Netfilter, like filtering, and is
configured with the same command, **`nft`** (nftables). This section sums up what you need to
know about nftables for this lab. The machines of the lab have nftables 1.1.3
(`nft --version`), the version of Debian 13.

### @@sec:hooks@@ The path of a packet: the hooks

A **hook** is a place on the path of a packet in the kernel where Netfilter calls the chains
attached to it:

```
                              +-------- local processes ---------+
                              ^                                  |
                            input                              output
                              ^                                  v
 --> ingress --> prerouting --+--> forward ----------------------+--> postrouting --> egress -->
                 DNAT     (routing)                                   SNAT
                 redirect                                             masquerade
```

- `prerouting`: every packet **received**, before the routing decision ("is this packet for
  me, or to be forwarded?");
- `input`: the packets **destined to the machine**;
- `forward`: the packets that **cross** the machine, received by one interface and routed
  towards another (it must act as a router: `net.ipv4.ip_forward=1`);
- `output`: the packets **sent by the processes of the machine**;
- `postrouting`: every packet that **leaves**, routed or sent locally, just before it is
  handed to the outgoing interface.

| packet | hooks crossed, in order |
|--------|-------------------------------|
| received and destined to the machine | `prerouting`, `input` |
| received and routed to another machine | `prerouting`, `forward`, `postrouting` |
| sent by the machine | `output`, `postrouting` |

Two other hooks are attached to an interface, right at the network card: `ingress`, before
`prerouting` (families `netdev` and `inet`), and `egress`, after `postrouting` (family `netdev`).
They are used to filter very early or very late; address translation is not done there.

### @@sec:structure@@ Tables, base chains and priorities

A *ruleset* is made of **tables**, which contain **chains**, which contain **rules**. It is
empty at first, and the names of the tables and chains are free.

- a **table** belongs to a **family**, which sets the packets it sees: `ip` (IPv4),
  `ip6` (IPv6) or `inet` (both); the families `arp`, `bridge` and `netdev` are not used
  here;
- a **base chain** is attached to a hook. Its declaration gives its **type** (`filter`
  to filter, `nat` to translate), its **hook**, its **priority** and its default **policy**,
  the verdict of the packets no rule has stopped (`accept` or `drop`; `accept` when nothing is
  said);
- a **regular chain** has no hook: it is reached by a jump (`jump`, `goto`) from another
  chain of the same table.

On the command line:

```
nft add table <family> <table>
nft 'add chain <family> <table> <chain> { type <type> hook <hook> priority <priority>; policy <policy>; }'
nft add chain <family> <table> <chain>            # a regular chain
```

For example, the `ip nat` table and its `postrouting` chain:

```
nft add table ip nat
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

The **priority** orders the chains attached to the same hook, from the smallest value to the
largest. The usual values have a name:

| name | value | use |
|-----|--------|-------|
| `raw` | -300 | before connection tracking |
| (no name) | -200 | connection tracking itself, at the `prerouting` and `output` hooks |
| `mangle` | -150 | packet modification |
| `dstnat` | -100 | destination translation (`prerouting` hook) |
| `filter` | 0 | filtering |
| `security` | 50 | security modules (SELinux) |
| `srcnat` | 100 | source translation (`postrouting` hook) |

On arrival, a packet therefore goes through connection tracking, then the translation of its
destination, then filtering; on departure, through filtering then the translation of its
source.

Several base chains, of the same table or of different tables, can be attached to the same hook:
a packet crosses **all** of them. `drop` is final (the packet is destroyed, no chain sees it any
more); `accept` only holds for the current base chain: the packet moves on to the next one, which
can still destroy it.

### @@sec:rules@@ Rules and matches

A **rule** is a sequence of **matches** then **actions**, evaluated from left to right; as soon
as a match is not satisfied, the packet moves on to the next rule. The rules of a chain are
evaluated **in order**, and the first one that returns a verdict decides: the order of the rules
is part of the policy.

```
nft add rule <family> <table> <chain> <matches…> <actions…>
```

for example `nft add rule ip nat postrouting ip saddr 192.168.1.0/24 masquerade`.

| match | meaning |
|---------|---------------|
| `iifname "eth1"` | **input** interface (at the `prerouting`, `input` and `forward` hooks) |
| `oifname "eth1"` | **output** interface (at the `forward`, `output` and `postrouting` hooks) |
| `ip saddr 192.168.1.0/24`, `ip daddr 203.0.113.1` | source, destination address (an address, a network, a range `A-B`) |
| `tcp dport 8080`, `udp dport 53` | destination port (`sport`: source port); naming the port implies the protocol |
| `tcp dport { 80, 443 }` | a **set** of values |
| `meta l4proto tcp` | layer 4 protocol |
| `ct state established,related` | state of the connection (section @@ref:ct-states@@) |
| `ct status dnat` | the connection went through a DNAT (`ct status snat`: a SNAT) |
| `ip saddr != 192.168.1.0/24` | negation of a match |

The verdicts are `accept` (the packet goes through), `drop` (it is silently destroyed), `reject`
(it is destroyed and the sender is told) and `jump` / `goto` (to a regular chain). `counter`
(count) and `log` act without returning a verdict. The **translations** (`snat`,
`masquerade`, `dnat`, `redirect`) are actions specific to chains of type `nat`
(section @@ref:chains@@).

### @@sec:ct-states@@ Connection tracking

Netfilter remembers the ongoing **connections** (*connection tracking*, or *conntrack*): a TCP
connection, but also a UDP or ICMP exchange, recognised by their addresses and ports. Each packet
thus gets a **state**, which the rules test with `ct state`:

- `new`: the packet opens a connection, or belongs to a connection of which only one direction
  has been seen so far;
- `established`: the packet belongs to a connection with packets seen in both directions; the
  very first reply is already in this state;
- `related`: the packet is related to a known connection (an ICMP error concerning it);
- `invalid`: the packet matches nothing known.

A filter uses it to tell the direction of an exchange: the rule `ct state
established,related accept`, placed at the head of a filtering chain, accepts all the replies at
once, and only the wanted **new** connections remain to be allowed. Address translation uses it
even more (section @@ref:conntrack@@).

### @@sec:nft-cli@@ The nft command and rule files

```
nft list ruleset                       # the whole ruleset (empty at first)
nft -a list ruleset                    # with the handle (number) of each rule
nft list table ip nat                  # one table
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add rule ip nat prerouting iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80'
nft 'insert rule ip nat prerouting iifname "eth0" tcp dport 80 redirect to :3128'
nft delete rule ip nat prerouting handle 3
nft flush chain ip nat prerouting
nft delete table ip nat
nft flush ruleset
```

- `add rule` adds the rule at the **end** of the chain, `insert rule` at the **head**;
- `delete rule … handle 3` deletes the rule for which `nft -a list ruleset` shows `# handle 3`;
  `flush chain` empties a chain, `delete table` deletes a table and all its content, `flush
  ruleset` erases **all** the tables;
- **the shell comes before `nft`**: semicolons, quotes and braces mean something to it. As soon
  as a command contains any, put everything that follows `nft` between single quotes.

The **handle** of a rule is the number `nft -a` shows at the end of the line:

```
r3:~# nft -a list chain ip nat prerouting
table ip nat {
        chain prerouting { # handle 1
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80 # handle 2
                iifname "eth1" tcp dport 8443 dnat to 192.168.1.10:443 # handle 3
        }
}
```

`nft insert rule ip nat prerouting handle 3 …` places a rule before rule 3, `add rule … handle 3`
after it; `replace rule … handle 3` replaces it. A handle is not a line number: it does not change
when other rules are added or removed, and a handle that does not exist gives
`Error: Could not process rule: No such file or directory`.

On a real router, the rules are written in a **file**, in the syntax that `nft list ruleset`
prints:

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

```
nft -c -f /etc/nftables.conf      # checks the file without changing anything
nft -f /etc/nftables.conf         # loads it
```

Loading is **atomic**: the file is applied as a whole or, at the slightest error, not at all. It
starts with `flush ruleset`: without it, reloading it would add its rules a second time after the
first ones; to replace only one's own table, it starts with `destroy table ip nat` instead.
`{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf` saves the ruleset in place,
`flush ruleset` at its head. The rules typed with `nft` are **volatile**: they disappear at reboot; on
Debian, the `nftables` service loads `/etc/nftables.conf` at boot.
""",
    "NAT et suivi de connexion": "NAT and connection tracking",
    """
La traduction d'adresses repose entièrement sur le **suivi de connexion**
(section @@ref:ct-states@@) : le noyau ne traduit pas des paquets isolés, il traduit des
**connexions**.

### @@sec:first-packet@@ Une décision par connexion

- la traduction est **décidée une seule fois**, sur le **premier paquet** de la connexion (état
  `new`) : lui seul parcourt les chaînes de type `nat`, et la décision est inscrite dans l'entrée
  de la connexion ;
- les paquets suivants de la connexion sont traduits de la même façon, sans que les règles
  soient consultées ;
- les paquets **de retour** sont traduits **en sens inverse**, automatiquement : on n'écrit
  jamais de règle pour le retour.

### @@sec:tuples@@ Les deux sens d'une connexion

L'entrée d'une connexion contient deux descriptions : le sens **aller** (*original*), tel que
le premier paquet est arrivé, et le sens **retour** (*reply*), tel que les réponses sont
attendues. Sans traduction, la seconde est le miroir de la première ; une traduction la modifie.
La commande `conntrack -L` (paquet `conntrack`, installé sur les machines du TP) affiche les
connexions suivies, chacune sur une ligne (coupée en deux ici) : le sens aller, puis le sens
retour. Après un SNAT :

```
tcp      6 431995 ESTABLISHED src=192.168.1.20 dst=198.51.100.7 sport=40312 dport=80
                              src=198.51.100.7 dst=203.0.113.1 sport=80 dport=40312 [ASSURED] mark=0 use=1
```

le client `192.168.1.20` s'adresse à `198.51.100.7`, dont les réponses sont attendues vers
`203.0.113.1`, l'adresse publique du routeur : le routeur les reconnaît et les rend au client.
Après un DNAT du port 8080 du routeur vers le port 80 du serveur interne `192.168.1.10` :

```
tcp      6 431990 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=51514 dport=8080
                              src=192.168.1.10 dst=198.51.100.7 sport=80 dport=51514 [ASSURED] mark=0 use=1
```

le client a visé `203.0.113.1:8080`, et les réponses sont attendues de `192.168.1.10:80`.

La traduction inverse se fait au hook symétrique. La réponse à une connexion qui a subi un SNAT
retrouve sa vraie destination en `prerouting`, donc **avant** le routage : le routeur sait alors
vers quelle machine interne la faire suivre. La réponse à une connexion qui a subi un DNAT
retrouve l'adresse publique comme source en `postrouting`, juste avant de partir.

### @@sec:ct-consequences@@ Conséquences pratiques

- modifier ou supprimer une règle ne change rien aux connexions **déjà suivies** : elles gardent
  leur traduction jusqu'à leur fin. Pour essayer une règle, ouvrez une **nouvelle** connexion
  (chaque `curl` en ouvre une) ; `conntrack -F` vide la table des connexions ;
- une règle de traduction ne peut tester que ce que porte le premier paquet : interface,
  adresses, protocole, ports ;
- le compteur (`counter`) d'une règle de traduction avance d'un paquet par **connexion**, pas
  par paquet ;
- un échange UDP ou ICMP est suivi comme une connexion ; son entrée, et sa traduction avec elle,
  disparaît après 30 secondes sans trafic (120 secondes pour un flux UDP établi, 5 jours pour une
  connexion TCP établie).
""": """
Address translation relies entirely on **connection tracking**
(section @@ref:ct-states@@): the kernel does not translate isolated packets, it translates
**connections**.

### @@sec:first-packet@@ One decision per connection

- the translation is **decided only once**, on the **first packet** of the connection (state
  `new`): it alone goes through the chains of type `nat`, and the decision is written into the
  entry of the connection;
- the following packets of the connection are translated the same way, without the rules being
  consulted;
- the **return** packets are translated **in reverse**, automatically: one never writes a rule
  for the return.

### @@sec:tuples@@ The two directions of a connection

The entry of a connection holds two descriptions: the **original** direction, as the first
packet arrived, and the **reply** direction, as the replies are expected. Without translation,
the second is the mirror of the first; a translation modifies it. The command `conntrack -L`
(package `conntrack`, installed on the machines of the lab) shows the tracked connections, each
on one line (split in two here): the original direction, then the reply direction. After a SNAT:

```
tcp      6 431995 ESTABLISHED src=192.168.1.20 dst=198.51.100.7 sport=40312 dport=80
                              src=198.51.100.7 dst=203.0.113.1 sport=80 dport=40312 [ASSURED] mark=0 use=1
```

the client `192.168.1.20` talks to `198.51.100.7`, whose replies are expected towards
`203.0.113.1`, the public address of the router: the router recognises them and hands them back
to the client. After a DNAT of port 8080 of the router to port 80 of the internal server
`192.168.1.10`:

```
tcp      6 431990 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=51514 dport=8080
                              src=192.168.1.10 dst=198.51.100.7 sport=80 dport=51514 [ASSURED] mark=0 use=1
```

the client aimed at `203.0.113.1:8080`, and the replies are expected from `192.168.1.10:80`.

The reverse translation is done at the symmetrical hook. The reply to a connection that went
through a SNAT gets its real destination back in `prerouting`, hence **before** routing: the
router then knows to which internal machine it must forward it. The reply to a connection that
went through a DNAT gets the public address back as its source in `postrouting`, just before
leaving.

### @@sec:ct-consequences@@ Practical consequences

- modifying or deleting a rule changes nothing for the connections **already tracked**: they
  keep their translation until they end. To try a rule, open a **new** connection (each `curl`
  opens one); `conntrack -F` empties the connection table;
- a translation rule can only test what the first packet carries: interface, addresses,
  protocol, ports;
- the counter (`counter`) of a translation rule advances by one packet per **connection**, not
  per packet;
- a UDP or ICMP exchange is tracked as a connection; its entry, and its translation with it,
  disappears after 30 seconds without traffic (120 seconds for an established UDP stream, 5 days
  for an established TCP connection).
""",
    "Les chaînes de type nat": "Chains of type nat",
    """
Les règles de traduction se placent dans des chaînes de base de **type `nat`**, et nulle part
ailleurs : `nft` refuse une traduction dans une chaîne de type `filter`. Le type `nat` existe
dans les familles `ip`, `ip6` et `inet`.

### @@sec:nat-hooks@@ Les quatre hooks du type nat

| hook | priorité | traductions permises | paquets concernés |
|------|----------|----------------------|-------------------|
| `prerouting` | `dstnat` (-100) | `dnat`, `redirect` | ce qui **arrive** par une interface |
| `output` | `dstnat` (-100) | `dnat`, `redirect` | ce que le routeur **émet lui-même** |
| `postrouting` | `srcnat` (100) | `snat`, `masquerade` | ce qui **part** par une interface |
| `input` | `srcnat` (100) | `snat` | ce qui est **destiné au routeur** (rare) |

- le **DNAT** se fait **avant** la décision de routage : la destination doit être changée avant
  que le noyau décide si le paquet est pour lui ou à faire suivre, et par où l'envoyer ;
- le **SNAT** se fait **après** le routage, juste avant l'émission : l'interface de sortie est
  alors connue, et tout le reste du traitement (le routage, le filtrage) a vu la vraie source ;
- les paquets que le routeur émet lui-même ne passent pas par `prerouting` : un DNAT qui doit
  valoir pour eux s'écrit dans une chaîne `output` (section @@ref:nat-output@@).

`nft` refuse une traduction placée au mauvais hook (un `dnat` ou un `redirect` en `postrouting`, un
`masquerade` en `prerouting`) ou dans une chaîne de type `filter` :
`Error: Could not process rule: Operation not supported`.

### @@sec:nat-table@@ Déclarer la table et ses chaînes

```
table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

soit, en ligne de commande (les apostrophes protègent du shell les accolades et les
points-virgules) :

```
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

Le nom de la table est libre (`nat` par habitude), et l'on ne déclare que les chaînes dont on a
besoin. La politique reste `accept` : une chaîne `nat` traduit, elle ne filtre pas.

### @@sec:nat-rules@@ Les règles d'une chaîne nat

- une chaîne `nat` n'est parcourue que par le **premier paquet** de chaque connexion
  (section @@ref:first-packet@@) ;
- la **première règle** dont tous les critères sont satisfaits et qui porte une traduction
  (`snat`, `masquerade`, `dnat`, `redirect`) décide pour la connexion : les règles suivantes ne
  sont pas consultées. L'ordre des règles compte donc ici aussi ;
- une connexion qui n'en satisfait aucune passe **sans traduction** ;
- une règle `accept` placée avant une traduction en dispense les connexions qu'elle désigne :
  `ip daddr 192.168.0.0/16 accept` avant un `masquerade` laisse leur adresse aux paquets destinés
  à d'autres réseaux privés ;
- le critère d'interface est `iifname` en `prerouting` (par où le paquet est arrivé) et
  `oifname` en `postrouting` (par où il sort) ; `oifname` n'a pas de sens en `prerouting`, le
  routage n'ayant pas encore eu lieu ;
- on ne **filtre** pas dans une chaîne `nat` : elle ne voit qu'un paquet par connexion. Le
  filtrage se fait dans des chaînes de type `filter` (section @@ref:nat-filter@@) ;
- le routeur doit **router** : `sysctl net.ipv4.ip_forward` doit afficher 1.

### @@sec:nat-inet@@ Dans une table inet (pour aller plus loin)

Une table de la famille `inet` traduit IPv4 et IPv6 (depuis le noyau 5.2). Quand la traduction
donne une adresse, on précise la version d'IP : `dnat ip to 192.168.1.10:80`, `snat ip to
203.0.113.1`. Sans elle, `nft` refuse la règle et demande `dnat ip` ou `dnat ip6`, sauf si la règle
teste déjà un champ IPv4 (`ip daddr …`) ; il la réaffiche de toute façon avec `dnat ip to`.
`masquerade` et `redirect`, qui ne donnent pas d'adresse, s'écrivent sans changement.
""": """
Translation rules are placed in base chains of **type `nat`**, and nowhere else: `nft` refuses
a translation in a chain of type `filter`. The `nat` type exists in the families `ip`, `ip6`
and `inet`.

### @@sec:nat-hooks@@ The four hooks of the nat type

| hook | priority | translations allowed | packets concerned |
|------|----------|----------------------|-------------------|
| `prerouting` | `dstnat` (-100) | `dnat`, `redirect` | what **arrives** through an interface |
| `output` | `dstnat` (-100) | `dnat`, `redirect` | what the router **sends itself** |
| `postrouting` | `srcnat` (100) | `snat`, `masquerade` | what **leaves** through an interface |
| `input` | `srcnat` (100) | `snat` | what is **destined to the router** (rare) |

- **DNAT** is done **before** the routing decision: the destination must be changed before
  the kernel decides whether the packet is for it or to be forwarded, and where to send it;
- **SNAT** is done **after** routing, just before transmission: the outgoing interface is
  then known, and all the rest of the processing (routing, filtering) has seen the real source;
- the packets the router sends itself do not go through `prerouting`: a DNAT that must hold for
  them is written in an `output` chain (section @@ref:nat-output@@).

`nft` refuses a translation placed at the wrong hook (a `dnat` or a `redirect` in `postrouting`, a
`masquerade` in `prerouting`) or in a chain of type `filter`:
`Error: Could not process rule: Operation not supported`.

### @@sec:nat-table@@ Declaring the table and its chains

```
table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
        }
}
```

or, on the command line (the single quotes protect the braces and the semicolons from the
shell):

```
nft add table ip nat
nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
```

The name of the table is free (`nat` by habit), and only the chains that are needed are
declared. The policy stays `accept`: a `nat` chain translates, it does not filter.

### @@sec:nat-rules@@ The rules of a nat chain

- a `nat` chain is only gone through by the **first packet** of each connection
  (section @@ref:first-packet@@);
- the **first rule** whose matches are all satisfied and which carries a translation
  (`snat`, `masquerade`, `dnat`, `redirect`) decides for the connection: the following rules are
  not consulted. The order of the rules therefore matters here too;
- a connection that satisfies none of them passes **without translation**;
- an `accept` rule placed before a translation exempts from it the connections it designates:
  `ip daddr 192.168.0.0/16 accept` before a `masquerade` leaves their address to the packets
  destined to other private networks;
- the interface match is `iifname` in `prerouting` (where the packet came in) and `oifname` in
  `postrouting` (where it goes out); `oifname` has no meaning in `prerouting`, routing not having
  taken place yet;
- one does not **filter** in a `nat` chain: it only sees one packet per connection. Filtering
  is done in chains of type `filter` (section @@ref:nat-filter@@);
- the router must **route**: `sysctl net.ipv4.ip_forward` must print 1.

### @@sec:nat-inet@@ In an inet table (going further)

A table of the `inet` family translates IPv4 and IPv6 (since kernel 5.2). When the translation
gives an address, the IP version is specified: `dnat ip to 192.168.1.10:80`, `snat ip to
203.0.113.1`. Without it, `nft` refuses the rule and asks for `dnat ip` or `dnat ip6`, unless the
rule already matches an IPv4 field (`ip daddr …`); it lists it with `dnat ip to` anyway.
`masquerade` and `redirect`, which give no address, are written unchanged.
""",
    "SNAT et masquerade": "SNAT and masquerade",
    """
La traduction de la source s'écrit dans la chaîne `postrouting`. Dans les exemples de ce cours,
le réseau privé est `192.168.1.0/24`, du côté de l'interface `eth0` du routeur, et l'extérieur
du côté de son interface `eth1`, dont l'adresse publique est `203.0.113.1`.

### @@sec:snat-to@@ snat : une adresse fixe

```
<critères…> snat to <adresse>
```

Par exemple :

```
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 oifname "eth1" snat to 203.0.113.1
}
```

Toute connexion qui vient du réseau privé `192.168.1.0/24` et sort par `eth1` part avec
l'adresse source `203.0.113.1`. Le serveur distant ne voit que cette adresse et lui répond ; le
routeur reconnaît la connexion et rend la réponse à la bonne machine interne.

### @@sec:masquerade@@ masquerade : l'adresse de l'interface de sortie

`masquerade` est un SNAT dont on n'écrit pas l'adresse : le noyau prend celle de l'interface par
laquelle la connexion sort.

```
<critères…> masquerade
```

Par exemple :

```
ip saddr 192.168.1.0/24 oifname "eth1" masquerade
```

| critère | `snat to A` | `masquerade` |
|---------|-------------|--------------|
| adresse source après traduction | l'adresse A, écrite dans la règle | celle de l'interface de sortie |
| à utiliser quand | l'adresse publique est fixe, ou l'interface en porte plusieurs | l'adresse n'est pas connue d'avance (DHCP, PPP…) |
| hook | `postrouting` (et `input`) | `postrouting` seulement |

### @@sec:snat-options@@ Ports, groupes d'adresses et options (pour aller plus loin)

- le routeur garde le **port source** quand il le peut ; si ce port sert déjà à une autre
  connexion traduite, il en choisit un autre : c'est ainsi que plusieurs machines partagent une
  seule adresse ;
- `ip protocol tcp snat to 203.0.113.1:1024-65535` et `ip protocol tcp masquerade to
  :1024-65535` restreignent les ports source utilisables (une traduction qui nomme des ports
  exige que la règle dise d'abord le protocole) ;
- `snat to 203.0.113.10-203.0.113.20` répartit les connexions sur un **groupe** d'adresses ;
- des options se placent en fin de règle : `random` ou `fully-random` (ports tirés au hasard),
  `persistent` (un même client garde la même adresse du groupe à chaque connexion). Exemple :
  `masquerade random,persistent`.

### @@sec:snat-scope@@ Restreindre la règle

Restreignez toujours une traduction de source : `ip saddr` du réseau privé, `oifname` de
l'interface extérieure. Un `masquerade` sans critère traduirait aussi ce qui **entre** vers le
réseau interne, dont les serveurs ne verraient plus que l'adresse du routeur ; et il n'y a rien
à traduire entre deux réseaux internes qui se joignent déjà.
""": """
Source translation is written in the `postrouting` chain. In the examples of this course, the
private network is `192.168.1.0/24`, on the side of the `eth0` interface of the router, and the
outside on the side of its `eth1` interface, whose public address is `203.0.113.1`.

### @@sec:snat-to@@ snat: a fixed address

```
<matches…> snat to <address>
```

For example:

```
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 oifname "eth1" snat to 203.0.113.1
}
```

Every connection that comes from the private network `192.168.1.0/24` and leaves through `eth1`
goes out with the source address `203.0.113.1`. The remote server only sees this address and
answers it; the router recognises the connection and hands the answer back to the right internal
machine.

### @@sec:masquerade@@ masquerade: the address of the outgoing interface

`masquerade` is a SNAT whose address is not written: the kernel takes that of the interface
through which the connection leaves.

```
<matches…> masquerade
```

For example:

```
ip saddr 192.168.1.0/24 oifname "eth1" masquerade
```

| criterion | `snat to A` | `masquerade` |
|---------|-------------|--------------|
| source address after translation | the address A, written in the rule | that of the outgoing interface |
| to be used when | the public address is fixed, or the interface carries several | the address is not known in advance (DHCP, PPP…) |
| hook | `postrouting` (and `input`) | `postrouting` only |

### @@sec:snat-options@@ Ports, address pools and options (going further)

- the router keeps the **source port** when it can; if that port is already used by another
  translated connection, it picks another one: this is how several machines share a single
  address;
- `ip protocol tcp snat to 203.0.113.1:1024-65535` and `ip protocol tcp masquerade to
  :1024-65535` restrict the source ports that can be used (a translation that names ports
  requires the rule to state the protocol first);
- `snat to 203.0.113.10-203.0.113.20` spreads the connections over a **pool** of addresses;
- options go at the end of the rule: `random` or `fully-random` (ports drawn at random),
  `persistent` (a given client keeps the same address of the pool at each connection). Example:
  `masquerade random,persistent`.

### @@sec:snat-scope@@ Restricting the rule

Always restrict a source translation: `ip saddr` of the private network, `oifname` of the outer
interface. A `masquerade` without any match would also translate what **comes in** towards the
internal network, whose servers would then only see the address of the router; and there is
nothing to translate between two internal networks that already reach each other.
""",
    "DNAT et redirection de port": "DNAT and port forwarding",
    """
La traduction de la destination s'écrit dans la chaîne `prerouting`.

### @@sec:dnat-to@@ dnat : publier un serveur interne

```
<critères…> dnat to <adresse>
<critères…> dnat to <adresse>:<port>
```

Par exemple :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
}
```

Une connexion qui arrive par `eth1` sur le port TCP 8080 du routeur est envoyée au port 80 du
serveur interne `192.168.1.10` : c'est la **redirection de port**, qui publie un service
interne derrière l'adresse du routeur.

| règle | effet |
|-------|-------|
| `tcp dport 80 dnat to 192.168.1.10` | change l'adresse de destination ; le port est conservé |
| `tcp dport 8080 dnat to 192.168.1.10:80` | change l'adresse **et** le port |
| `tcp dport 8000-8010 dnat to 192.168.1.10` | toute une plage de ports, conservés tels quels |
| `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` | ne vaut que pour une des adresses du routeur, quelle que soit l'interface d'arrivée |

Une traduction qui nomme un port (`:80`) exige que la règle dise le protocole : `tcp dport …`
le fait (sinon : `transport protocol mapping is only valid after transport protocol match`).
Restreignez la règle à ce que vous publiez (interface ou adresse visée, protocole, port) : un
`dnat` sans critère enverrait au serveur tout ce qui arrive au routeur.

### @@sec:static-nat@@ NAT statique : une adresse publique pour une machine

Quand le routeur dispose de **plusieurs adresses publiques**, il peut en consacrer une à une
machine interne : c'est le NAT statique, ou « un pour un » (1:1). L'adresse publique `203.0.113.2`,
seconde adresse de l'interface `eth1` du routeur, est ici celle du serveur `192.168.1.10` :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.2 dnat to 192.168.1.10
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2
        ip saddr 192.168.1.0/24 oifname "eth1" masquerade
}
```

- **ce qui entre** : tout ce qui est destiné à `203.0.113.2` est envoyé au serveur. La règle n'a
  ni protocole ni port : tous les ports sont concernés, et conservés ;
- **ce qui sort** : les connexions que le serveur ouvre partent sous cette même adresse. `snat
  to` est ici nécessaire : `masquerade` prendrait l'adresse **principale** de l'interface (la
  première, `203.0.113.1`) ;
- **l'ordre** : la règle du serveur précède la règle générale du réseau. Placée après, elle ne
  serait jamais atteinte, la règle `masquerade` convenant déjà aux connexions du serveur
  (section @@ref:nat-rules@@) ;
- le routeur doit **porter** l'adresse (`ip addr add 203.0.113.2/24 dev eth1`) : c'est lui qui
  répond aux requêtes ARP qui la cherchent.

Vu d'Internet, le serveur a alors sa propre adresse publique, dans les deux sens ; le filtrage de
ce qui lui parvient reste l'affaire de la chaîne `forward` (section @@ref:nat-filter@@).

### @@sec:return-path@@ Le chemin du retour

Le serveur interne voit l'adresse **réelle** du client : seule la destination a changé. Sa
réponse doit **repasser par le routeur**, qui lui rend son adresse publique comme source : le
serveur doit donc avoir une route vers le client **par ce routeur** (sa route par défaut, en
général). Sinon la réponse arrive au client avec une adresse source qu'il ne connaît pas, et il
la rejette.

### @@sec:nat-output@@ Les paquets émis par le routeur lui-même

Ce que le routeur émet lui-même ne passe pas par `prerouting` : un `curl` lancé sur le routeur
vers sa propre adresse publique n'est pas traduit par les règles de cette chaîne. Pour que la
redirection vaille aussi pour lui, on la répète dans une chaîne `nat` du hook `output` :

```
nft 'add chain ip nat output { type nat hook output priority -100; policy accept; }'
nft 'add rule ip nat output ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80'
```

La priorité `-100` est la valeur du nom `dstnat`, que `nft list ruleset` affiche à sa place (on
peut aussi écrire `priority dstnat`). Le critère est l'adresse visée (`ip daddr`) : un paquet émis
par la machine n'a pas d'interface d'entrée.

### @@sec:hairpin@@ Le client et le serveur sur le même réseau (hairpin)

Une machine du réseau interne qui s'adresse à l'**adresse publique** du routeur pour joindre le
serveur interne se heurte à deux obstacles :

1. la règle de DNAT doit la concerner : `iifname "eth1"` ne vaut que pour ce qui arrive de
   l'extérieur ; `ip daddr 203.0.113.1`, qui désigne l'adresse visée, vaut pour les deux côtés ;
2. le serveur reçoit un paquet dont la source est une machine de son propre réseau, et lui
   répond **directement**, sans repasser par le routeur. Le client, qui s'est adressé à
   `203.0.113.1`, reçoit une réponse de `192.168.1.10` et la rejette.

Le remède est d'ajouter une traduction de source pour ces connexions-là, afin que le serveur
réponde au routeur (*hairpin NAT*) :

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade
}
```

Le serveur ne voit plus alors que l'adresse du routeur pour ces clients internes ; l'autre
solution est de leur faire résoudre le nom du service en l'adresse interne du serveur.
""": """
Destination translation is written in the `prerouting` chain.

### @@sec:dnat-to@@ dnat: publishing an internal server

```
<matches…> dnat to <address>
<matches…> dnat to <address>:<port>
```

For example:

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
}
```

A connection that arrives through `eth1` on TCP port 8080 of the router is sent to port 80 of
the internal server `192.168.1.10`: this is **port forwarding**, which publishes an internal
service behind the address of the router.

| rule | effect |
|-------|-------|
| `tcp dport 80 dnat to 192.168.1.10` | changes the destination address; the port is kept |
| `tcp dport 8080 dnat to 192.168.1.10:80` | changes the address **and** the port |
| `tcp dport 8000-8010 dnat to 192.168.1.10` | a whole range of ports, kept as they are |
| `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` | only holds for one of the addresses of the router, whatever the incoming interface |

A translation that names a port (`:80`) requires the rule to state the protocol: `tcp dport …`
does so (otherwise: `transport protocol mapping is only valid after transport protocol match`).
Restrict the rule to what you publish (interface or address aimed at, protocol, port): a `dnat`
without any match would send to the server everything that reaches the router.

### @@sec:static-nat@@ Static NAT: one public address for one machine

When the router has **several public addresses**, it can dedicate one of them to an internal
machine: this is static NAT, or "one to one" (1:1) NAT. The public address `203.0.113.2`, second
address of the `eth1` interface of the router, is here that of the server `192.168.1.10`:

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.2 dnat to 192.168.1.10
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2
        ip saddr 192.168.1.0/24 oifname "eth1" masquerade
}
```

- **what comes in**: everything destined to `203.0.113.2` is sent to the server. The rule has
  neither protocol nor port: every port is concerned, and kept;
- **what goes out**: the connections the server opens leave under this same address. `snat
  to` is needed here: `masquerade` would take the **primary** address of the interface (the
  first one, `203.0.113.1`);
- **the order**: the rule of the server comes before the general rule of the network. Placed
  after it, it would never be reached, the `masquerade` rule already matching the connections of
  the server (section @@ref:nat-rules@@);
- the router must **carry** the address (`ip addr add 203.0.113.2/24 dev eth1`): it is the
  router that answers the ARP requests looking for it.

Seen from the Internet, the server then has its own public address, in both directions;
filtering what reaches it remains the business of the `forward` chain (section @@ref:nat-filter@@).

### @@sec:return-path@@ The return path

The internal server sees the **real** address of the client: only the destination has changed.
Its reply must **go back through the router**, which gives it its public address back as the
source: the server must therefore have a route to the client **through this router** (its
default route, in general). Otherwise the reply reaches the client with a source address it does
not know, and the client rejects it.

### @@sec:nat-output@@ The packets sent by the router itself

What the router sends itself does not go through `prerouting`: a `curl` run on the router
towards its own public address is not translated by the rules of that chain. For the forwarding
to hold for the router too, it is repeated in a `nat` chain of the `output` hook:

```
nft 'add chain ip nat output { type nat hook output priority -100; policy accept; }'
nft 'add rule ip nat output ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80'
```

The priority `-100` is the value of the name `dstnat`, which `nft list ruleset` prints in its
place (one can also write `priority dstnat`). The match is the address aimed at (`ip daddr`): a
packet sent by the machine has no input interface.

### @@sec:hairpin@@ The client and the server on the same network (hairpin)

A machine of the internal network that talks to the **public address** of the router to reach
the internal server runs into two obstacles:

1. the DNAT rule must concern it: `iifname "eth1"` only holds for what arrives from
   outside; `ip daddr 203.0.113.1`, which designates the address aimed at, holds for both sides;
2. the server receives a packet whose source is a machine of its own network, and answers it
   **directly**, without going back through the router. The client, which talked to
   `203.0.113.1`, receives an answer from `192.168.1.10` and rejects it.

The remedy is to add a source translation for those connections, so that the server answers the
router (*hairpin NAT*):

```
chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80
}
chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade
}
```

The server then only sees the address of the router for these internal clients; the other
solution is to have them resolve the name of the service to the internal address of the server.
""",
    "Translation et filtrage": "Translation and filtering",
    """
Sur un vrai routeur, la traduction (chaînes `nat`) et le filtrage (chaînes `filter`)
cohabitent. Un routeur qui traduit sans filtrer fait suivre tout ce qu'il sait router, traduit ou
non : c'est le filtre, et lui seul, qui décide de ce qui passe.

### @@sec:what-forward-sees@@ Ce que voit la chaîne forward

Les priorités (section @@ref:structure@@) fixent ce que chaque chaîne voit : le DNAT se fait en
`prerouting`, **avant** le filtrage ; le SNAT en `postrouting`, **après** lui. Une chaîne
`forward` de type `filter` voit donc les paquets **après le DNAT et avant le SNAT** :

| connexion | ce que voit la chaîne `forward` |
|-----------|---------------------------------|
| du réseau interne vers l'extérieur (SNAT) | la source **d'origine** : l'adresse privée du client, pas l'adresse publique du routeur |
| de l'extérieur vers un serveur publié (DNAT) | la destination **réelle** : l'adresse et le port du serveur interne, pas ceux du routeur |

Il en va de même des réponses, puisque la traduction inverse se fait aux hooks symétriques
(section @@ref:tuples@@) : la chaîne `forward` raisonne toujours sur les adresses **internes**.

### @@sec:filter-rules@@ Les règles de filtrage d'un routeur qui traduit

```
table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                iifname "eth1" ip daddr 192.168.1.10 tcp dport 80 accept
        }
}
```

- la première règle accepte les réponses, dans les deux sens ;
- la deuxième laisse sortir le réseau interne ;
- la troisième ouvre le service publié, par son adresse et son port **internes** : le port 8080
  du routeur n'apparaît pas dans le filtre. On peut aussi écrire `ct status dnat accept`, qui
  accepte toute connexion à laquelle une règle de DNAT s'est appliquée : une seule règle pour
  tous les services publiés.

Une redirection de port demande donc **deux** règles : la traduction, dans une chaîne `nat`, et
l'autorisation, dans la chaîne `forward`. Oublier la seconde est l'erreur la plus courante sur
un routeur dont la politique est `drop`. De même, un trafic remis à un processus du routeur par
`redirect` (section @@ref:redirect@@) arrive dans sa chaîne `input`, avec le port du processus
comme destination : c'est ce port-là que le filtre doit ouvrir.
""": """
On a real router, translation (`nat` chains) and filtering (`filter` chains) live side by side.
A router that translates without filtering forwards everything it can route, translated or not:
it is the filter, and the filter alone, that decides what goes through.

### @@sec:what-forward-sees@@ What the forward chain sees

The priorities (section @@ref:structure@@) set what each chain sees: DNAT is done in
`prerouting`, **before** filtering; SNAT in `postrouting`, **after** it. A `forward` chain of
type `filter` therefore sees the packets **after DNAT and before SNAT**:

| connection | what the `forward` chain sees |
|-----------|---------------------------------|
| from the internal network to the outside (SNAT) | the **original** source: the private address of the client, not the public address of the router |
| from the outside to a published server (DNAT) | the **real** destination: the address and port of the internal server, not those of the router |

The same goes for the replies, since the reverse translation is done at the symmetrical hooks
(section @@ref:tuples@@): the `forward` chain always reasons on the **internal** addresses.

### @@sec:filter-rules@@ The filtering rules of a router that translates

```
table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                iifname "eth1" ip daddr 192.168.1.10 tcp dport 80 accept
        }
}
```

- the first rule accepts the replies, in both directions;
- the second lets the internal network out;
- the third opens the published service, by its **internal** address and port: port 8080 of
  the router does not appear in the filter. One can also write `ct status dnat accept`, which
  accepts every connection a DNAT rule applied to: a single rule for all the published services.

A port forward therefore needs **two** rules: the translation, in a `nat` chain, and the
authorisation, in the `forward` chain. Forgetting the second one is the most common mistake on a
router whose policy is `drop`. Likewise, traffic handed to a process of the router by
`redirect` (section @@ref:redirect@@) arrives in its `input` chain, with the port of the process
as its destination: that is the port the filter must open.
""",
    "Dictionnaires et répartition de charge": "Maps and load balancing",
    """
L'adresse que donne une traduction n'est pas forcément écrite en dur : elle peut être
**calculée**, à partir d'un champ du paquet ou d'un numéro que le noyau fabrique.

### @@sec:nat-maps@@ Un dictionnaire dans une traduction

Un **dictionnaire** (*map*) associe une valeur à chaque clé. Écrit dans une règle de
traduction, il choisit l'adresse d'après un champ du paquet :

```
dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }
snat to ip saddr map { 192.168.1.0/24 : 203.0.113.1, 192.168.2.0/24 : 203.0.113.2 }
```

La première règle publie deux serveurs en une seule règle : le port 8080 mène au premier, le
port 8081 au second (le port est conservé). La seconde fait sortir deux réseaux privés derrière
deux adresses publiques. Une connexion dont le champ n'est pas une clé du dictionnaire n'est pas
traduite par la règle.

### @@sec:numgen@@ numgen : le tourniquet

Pour **répartir** des connexions entre plusieurs serveurs, la clé du dictionnaire est un numéro
que fabrique `numgen` :

```
iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

| expression | numéros obtenus | répartition |
|------------|-----------------|-------------|
| `numgen inc mod 2` | 0, 1, 0, 1… (un compteur) | un **tourniquet** (*round-robin*) strict |
| `numgen random mod 2` | 0 ou 1, au hasard | équilibrée en moyenne seulement |
| `numgen inc mod 10` avec `{ 0-5 : A, 6-9 : B }` | 0 à 9 | **pondérée** : six connexions sur dix au serveur A |

Avec trois serveurs : `mod 3`, et trois entrées dans le dictionnaire. Les critères de la règle
se placent **avant** `dnat` : le compteur n'avance que pour les connexions qui les satisfont.
Le numéro peut aussi choisir un **port** plutôt qu'une adresse :
`ip protocol tcp dnat to 192.168.1.10 : numgen inc mod 2 map { 0 : 4040, 1 : 4050 }`.

### @@sec:jhash@@ jhash : toujours le même serveur pour un client

`jhash` calcule le numéro à partir de champs du paquet : deux paquets qui ont les mêmes champs
obtiennent le même numéro.

```
iifname "eth1" tcp dport 80 dnat to jhash ip saddr mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

Un même client (une même adresse source) retombe ainsi toujours sur le même serveur : c'est la
**persistance**, utile quand le serveur garde un état de session. `jhash ip saddr . tcp dport`
hache plusieurs champs à la fois.

### @@sec:lb-limits@@ Ce que cette répartition fait, et ne fait pas

- comme toute règle de traduction, celle-ci n'est parcourue que par le **premier paquet** de
  chaque connexion : la répartition se fait **par connexion**, et tous les paquets d'une
  connexion vont au même serveur ;
- le serveur voit l'adresse réelle du client, et sa réponse doit repasser par le routeur
  (section @@ref:return-path@@) ;
- c'est une répartition de niveau 4, **sans surveillance** : le routeur continue d'envoyer des
  connexions à un serveur en panne. Un vrai répartiteur de charge teste ses serveurs et retire
  celui qui ne répond plus.
""": """
The address a translation gives is not necessarily hard-coded: it can be **computed**, from a
field of the packet or from a number the kernel generates.

### @@sec:nat-maps@@ A map in a translation

A **map** associates a value with each key. Written in a translation rule, it chooses the
address according to a field of the packet:

```
dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }
snat to ip saddr map { 192.168.1.0/24 : 203.0.113.1, 192.168.2.0/24 : 203.0.113.2 }
```

The first rule publishes two servers in a single rule: port 8080 leads to the first one, port
8081 to the second (the port is kept). The second rule lets two private networks out behind two
public addresses. A connection whose field is not a key of the map is not translated by the
rule.

### @@sec:numgen@@ numgen: round robin

To **spread** connections over several servers, the key of the map is a number generated by
`numgen`:

```
iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

| expression | numbers obtained | distribution |
|------------|-----------------|-------------|
| `numgen inc mod 2` | 0, 1, 0, 1… (a counter) | a strict **round robin** |
| `numgen random mod 2` | 0 or 1, at random | balanced on average only |
| `numgen inc mod 10` with `{ 0-5 : A, 6-9 : B }` | 0 to 9 | **weighted**: six connections out of ten to server A |

With three servers: `mod 3`, and three entries in the map. The matches of the rule go
**before** `dnat`: the counter only advances for the connections that satisfy them.
The number can also choose a **port** rather than an address:
`ip protocol tcp dnat to 192.168.1.10 : numgen inc mod 2 map { 0 : 4040, 1 : 4050 }`.

### @@sec:jhash@@ jhash: always the same server for a client

`jhash` computes the number from fields of the packet: two packets that have the same fields get
the same number.

```
iifname "eth1" tcp dport 80 dnat to jhash ip saddr mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }
```

A given client (a given source address) thus always lands on the same server: this is
**persistence**, useful when the server keeps a session state. `jhash ip saddr . tcp dport`
hashes several fields at once.

### @@sec:lb-limits@@ What this balancing does, and does not do

- like any translation rule, this one is only gone through by the **first packet** of each
  connection: the balancing is done **per connection**, and all the packets of a connection go
  to the same server;
- the server sees the real address of the client, and its reply must go back through the router
  (section @@ref:return-path@@);
- it is layer 4 balancing, **without health checks**: the router keeps sending connections to a
  failed server. A real load balancer tests its servers and removes the one that no longer
  answers.
""",
    "redirect et proxy transparent": "redirect and transparent proxy",
    """
### @@sec:redirect-to@@ redirect : vers la machine elle-même

**`redirect`** est un DNAT vers **la machine elle-même** : la destination devient l'adresse du
routeur sur l'interface par laquelle le paquet est arrivé, et le port celui que l'on indique :

```
<critères…> redirect to :<port>
```

Par exemple :

```
iifname "eth0" tcp dport 80 redirect to :3128
```

Toute connexion HTTP (port 80) qui arrive par `eth0`, **quelle que soit sa destination**, est
remise au processus local qui écoute sur le port 3128. Sans `to`, `redirect` garde le port : il
ne change que l'adresse.

`redirect` se place en `prerouting` (ce qui arrive au routeur) ou en `output` (ce que la machine
émet elle-même). Restreignez-le à l'interface du réseau interne : sans `iifname "eth0"`, la
règle capterait aussi le port 80 du côté extérieur.

### @@sec:transparent-proxy@@ Le proxy transparent

C'est le principe du **proxy transparent** : le client croit parler au serveur distant, sans
aucune configuration de son côté. Le proxy reçoit la requête, retrouve le serveur visé (par
l'en-tête `Host:` de la requête, ou par la destination d'origine, que le suivi de connexion a
gardée), peut filtrer, journaliser ou mettre en cache, puis interroge le vrai serveur à la
place du client. Les portails captifs des réseaux Wi-Fi publics fonctionnent ainsi.

Ses limites : le serveur final voit l'adresse du proxy, pas celle du client ; et HTTPS ne se
laisse pas intercepter ainsi, le proxy n'ayant pas le certificat du serveur visé.
""": """
### @@sec:redirect-to@@ redirect: towards the machine itself

**`redirect`** is a DNAT towards **the machine itself**: the destination becomes the address of
the router on the interface through which the packet arrived, and the port the one given:

```
<matches…> redirect to :<port>
```

For example:

```
iifname "eth0" tcp dport 80 redirect to :3128
```

Every HTTP connection (port 80) that arrives through `eth0`, **whatever its destination**, is
handed to the local process listening on port 3128. Without `to`, `redirect` keeps the port: it
only changes the address.

`redirect` goes in `prerouting` (what arrives at the router) or in `output` (what the machine
sends itself). Restrict it to the interface of the internal network: without `iifname "eth0"`,
the rule would also catch port 80 on the outer side.

### @@sec:transparent-proxy@@ The transparent proxy

This is the principle of the **transparent proxy**: the client believes it is talking to the
remote server, without any configuration on its side. The proxy receives the request, finds the
server aimed at (by the `Host:` header of the request, or by the original destination, which
connection tracking has kept), can filter, log or cache, then queries the real server in place
of the client. The captive portals of public Wi-Fi networks work this way.

Its limits: the final server sees the address of the proxy, not that of the client; and HTTPS
cannot be intercepted this way, since the proxy does not have the certificate of the server
aimed at.
""",
    "Observer et vérifier une traduction": "Observing and checking a translation",
    """
### @@sec:test-servers@@ Les serveurs de test

Le plus direct est d'interroger avec `curl` un serveur de test qui **répond par ce qu'il voit** :
son nom, l'adresse et le port où la connexion lui est arrivée, l'adresse et le port du client.

```
SERVER=web1                # qui a répondu
SERVER_IP=192.168.1.10     # l'adresse où la connexion est arrivée...
SERVER_PORT=80             # ... et le port
CLIENT_IP=203.0.113.1      # le client, tel que le serveur le voit
CLIENT_PORT=40312
```

| traduction | ce que montre la réponse |
|------------|--------------------------|
| SNAT, `masquerade` | `CLIENT_IP` est l'adresse extérieure du routeur, et non celle du client |
| DNAT | `SERVER`, `SERVER_IP` et `SERVER_PORT` désignent le serveur interne, alors que le client a visé l'adresse et le port du routeur |
| répartition de charge | `SERVER` change d'une requête à l'autre |
| proxy transparent | c'est le proxy qui répond, sous son nom et sur son port |

### @@sec:capture@@ tcpdump, des deux côtés du routeur

`tcpdump` capture au ras de l'interface, à l'extérieur de tous les hooks : ce qu'il montre sur
une interface du routeur est le paquet tel qu'il circule sur le réseau de ce côté-là.

- sur l'interface **extérieure** (`tcpdump -n -i eth1 tcp port 80`), on ne voit que des adresses
  publiques : les paquets sortants **après** le SNAT, les paquets entrants **avant** le DNAT ;
- sur l'interface **intérieure** (`tcpdump -n -i eth0 tcp port 80`), on voit les adresses
  internes : la vraie source des clients, la vraie destination des serveurs.

Comparer les deux captures montre le même paquet **avant** et **après** sa traduction. Une
capture sur le serveur ou sur le client dit ce que chacun reçoit vraiment.

### @@sec:counters@@ Compteurs, connexions suivies, trace

- `nft list ruleset` : le jeu de règles est-il bien celui que vous croyez avoir chargé ?
- avec `counter` dans une règle de traduction (`… counter masquerade`), le compteur avance d'un
  paquet par **connexion** traduite : s'il ne bouge pas, la règle n'a pas été atteinte, ou ses
  critères ne conviennent pas ;
- `conntrack -L` montre la traduction retenue pour chaque connexion (section @@ref:tuples@@) ;
- pour suivre un paquet à travers toutes les chaînes, on le **trace** : une règle `meta nftrace
  set 1`, dans une chaîne de type `filter` accrochée à `prerouting` avec la priorité `raw`,
  marque les paquets à suivre, et `nft monitor trace` affiche les chaînes traversées, les règles
  satisfaites et leur verdict.

```
nft 'add chain ip nat trace_chain { type filter hook prerouting priority raw; }'
nft add rule ip nat trace_chain tcp dport 8080 meta nftrace set 1
nft monitor trace
```

### @@sec:pitfalls@@ Les pièges courants

| symptôme | cause probable |
|----------|----------------|
| rien ne traverse le routeur | le routage est désactivé (`sysctl net.ipv4.ip_forward` affiche 0) |
| la règle `dnat` semble sans effet | elle est testée **du mauvais côté** : une règle `iifname "eth1"` ne concerne ni une requête venue du réseau interne, ni une requête émise par le routeur lui-même (sections @@ref:nat-output@@ et @@ref:hairpin@@) |
| la nouvelle règle ne change rien | la connexion était déjà suivie et garde son ancienne traduction : refaites une requête (chaque `curl` ouvre une nouvelle connexion) |
| une autre règle s'applique à sa place | l'ordre des règles : la première qui convient l'emporte |
| le serveur reçoit la requête, le client n'a pas de réponse | la route de retour du serveur ne passe pas par le routeur (section @@ref:return-path@@) |
| le serveur ne voit plus que l'adresse du routeur | un `masquerade` trop large traduit aussi ce qui entre (section @@ref:snat-scope@@) |
| la traduction se fait, mais la connexion n'aboutit pas | sur un routeur qui filtre, la chaîne `forward` ne l'autorise pas (section @@ref:nat-filter@@) |
| `nft` refuse la règle | `Operation not supported` : une traduction dans une chaîne de type `filter`, ou au mauvais hook (section @@ref:nat-hooks@@) ; `transport protocol mapping…` : un port traduit sans protocole dans la règle (section @@ref:dnat-to@@) ; des guillemets ou des accolades que le shell a interprétés |
""": """
### @@sec:test-servers@@ The test servers

The most direct way is to query with `curl` a test server that **answers with what it sees**:
its name, the address and port where the connection reached it, the address and port of the
client.

```
SERVER=web1                # who answered
SERVER_IP=192.168.1.10     # the address where the connection arrived...
SERVER_PORT=80             # ... and the port
CLIENT_IP=203.0.113.1      # the client, as the server sees it
CLIENT_PORT=40312
```

| translation | what the answer shows |
|------------|--------------------------|
| SNAT, `masquerade` | `CLIENT_IP` is the outer address of the router, not that of the client |
| DNAT | `SERVER`, `SERVER_IP` and `SERVER_PORT` designate the internal server, whereas the client aimed at the address and port of the router |
| load balancing | `SERVER` changes from one request to the next |
| transparent proxy | the proxy answers, under its name and on its port |

### @@sec:capture@@ tcpdump, on both sides of the router

`tcpdump` captures right at the interface, outside all the hooks: what it shows on an interface
of the router is the packet as it travels on the network on that side.

- on the **outer** interface (`tcpdump -n -i eth1 tcp port 80`), only public addresses are
  seen: the outgoing packets **after** SNAT, the incoming packets **before** DNAT;
- on the **inner** interface (`tcpdump -n -i eth0 tcp port 80`), the internal addresses are
  seen: the real source of the clients, the real destination of the servers.

Comparing the two captures shows the same packet **before** and **after** its translation. A
capture on the server or on the client tells what each of them really receives.

### @@sec:counters@@ Counters, tracked connections, trace

- `nft list ruleset`: is the ruleset really the one you think you loaded?
- with `counter` in a translation rule (`… counter masquerade`), the counter advances by one
  packet per translated **connection**: if it does not move, the rule was not reached, or its
  matches do not fit;
- `conntrack -L` shows the translation chosen for each connection (section @@ref:tuples@@);
- to follow a packet through all the chains, you **trace** it: a rule `meta nftrace
  set 1`, in a chain of type `filter` attached to `prerouting` with the priority `raw`,
  marks the packets to follow, and `nft monitor trace` shows the chains crossed, the rules
  matched and their verdict.

```
nft 'add chain ip nat trace_chain { type filter hook prerouting priority raw; }'
nft add rule ip nat trace_chain tcp dport 8080 meta nftrace set 1
nft monitor trace
```

### @@sec:pitfalls@@ Common pitfalls

| symptom | probable cause |
|----------|----------------|
| nothing crosses the router | routing is disabled (`sysctl net.ipv4.ip_forward` prints 0) |
| the `dnat` rule seems to have no effect | it is tested **from the wrong side**: an `iifname "eth1"` rule concerns neither a request coming from the internal network, nor a request sent by the router itself (sections @@ref:nat-output@@ and @@ref:hairpin@@) |
| the new rule changes nothing | the connection was already tracked and keeps its old translation: make the request again (each `curl` opens a new connection) |
| another rule applies instead | the order of the rules: the first one that fits wins |
| the server receives the request, the client gets no answer | the return route of the server does not go through the router (section @@ref:return-path@@) |
| the server only sees the address of the router | a `masquerade` that is too broad also translates what comes in (section @@ref:snat-scope@@) |
| the translation is done, but the connection does not succeed | on a router that filters, the `forward` chain does not allow it (section @@ref:nat-filter@@) |
| `nft` refuses the rule | `Operation not supported`: a translation in a chain of type `filter`, or at the wrong hook (section @@ref:nat-hooks@@); `transport protocol mapping…`: a translated port without a protocol in the rule (section @@ref:dnat-to@@); quotes or braces that the shell interpreted |
""",
    "Bonnes pratiques": "Good practices",
    """
### @@sec:router-file@@ Le fichier type d'un routeur d'accès

Un routeur qui fait sortir son réseau interne (`eth0`) derrière son adresse extérieure
(`eth1`), publie un serveur web interne et filtre ce qui le traverse :

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                ip saddr 192.168.1.0/24 oifname "eth1" masquerade
        }
}

table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                ct status dnat accept
        }
}
```

### @@sec:principles@@ Les principes

- **traduire dans les chaînes `nat`, filtrer dans les chaînes `filter`** : une traduction
  n'autorise rien, et ne protège de rien ;
- **restreindre chaque traduction** : réseau source et interface de sortie pour un SNAT,
  interface ou adresse visée, protocole et port pour un DNAT ;
- **`masquerade`** quand l'adresse extérieure peut changer, **`snat to`** quand elle est fixe ;
- **penser au retour** : la réponse d'un serveur publié doit repasser par le routeur ;
- **penser au filtre** : une redirection de port demande aussi une règle dans `forward`, qui
  nomme l'adresse et le port **internes** ;
- **vérifier ce que voient les deux bouts** (les serveurs de test, `tcpdump`) plutôt que de
  relire seulement les règles ;
- **un fichier, chargé d'un bloc** et vérifié d'abord avec `nft -c -f`, plutôt que des commandes
  tapées une à une : les règles tapées avec `nft` disparaissent au redémarrage.
""": """
### @@sec:router-file@@ The typical file of an access router

A router that lets its internal network (`eth0`) out behind its outer address (`eth1`),
publishes an internal web server and filters what crosses it:

```
#!/usr/sbin/nft -f
flush ruleset

table ip nat {
        chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
                iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80
        }
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                ip saddr 192.168.1.0/24 oifname "eth1" masquerade
        }
}

table ip filter {
        chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "eth0" oifname "eth1" accept
                ct status dnat accept
        }
}
```

### @@sec:principles@@ The principles

- **translate in the `nat` chains, filter in the `filter` chains**: a translation allows
  nothing, and protects from nothing;
- **restrict each translation**: source network and outgoing interface for a SNAT, interface
  or address aimed at, protocol and port for a DNAT;
- **`masquerade`** when the outer address can change, **`snat to`** when it is fixed;
- **think of the return path**: the reply of a published server must go back through the router;
- **think of the filter**: a port forward also needs a rule in `forward`, which names the
  **internal** address and port;
- **check what both ends see** (the test servers, `tcpdump`) rather than only rereading the
  rules;
- **one file, loaded in one go** and checked first with `nft -c -f`, rather than commands
  typed one by one: the rules typed with `nft` disappear at reboot.
""",
    "Aide-mémoire": "Cheat sheet",
    """
| besoin | commande ou règle |
|--------|-------------------|
| état | `nft list ruleset`, `nft list table ip nat`, `nft -a list ruleset` (avec le numéro, *handle*, de chaque règle) |
| table et chaînes | `nft add table ip nat`, `nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'`, `nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'` |
| ajouter une règle | `nft 'add rule ip nat postrouting …'` (en fin de chaîne), `nft 'insert rule ip nat prerouting …'` (en tête) |
| SNAT | `ip saddr 192.168.1.0/24 oifname "eth1" masquerade`, `… snat to 203.0.113.1` |
| redirection de port | `iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80` |
| le routeur lui-même | chaîne `nat` du hook `output` (priorité `-100`) : `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` |
| *hairpin* | `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` et, en `postrouting`, `ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade` |
| NAT statique | `ip daddr 203.0.113.2 dnat to 192.168.1.10` et, en `postrouting` avant le `masquerade`, `ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2` |
| plusieurs services | `dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }` |
| répartition de charge | `iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }` |
| proxy transparent | `iifname "eth0" tcp dport 80 redirect to :3128` |
| filtrer ce qui est traduit | chaîne `forward` de type `filter` : `ip daddr 192.168.1.10 tcp dport 80 accept`, ou `ct status dnat accept` |
| supprimer | `nft delete rule ip nat prerouting handle N`, `nft flush chain ip nat prerouting`, `nft delete table ip nat` |
| fichier de règles | `nft -c -f fichier` (vérifier), `nft -f fichier` (charger) ; le fichier commence par `flush ruleset` et se charge d'un bloc ; `{ echo 'flush ruleset'; nft -s list ruleset; } > fichier` (sauvegarder) |
| tests | `curl -s -m 3 http://ADRESSE:PORT/`, `tcpdump -n -i eth1 tcp port 80`, `sysctl net.ipv4.ip_forward`, `conntrack -L` |
""": """
| need | command or rule |
|--------|-------------------|
| status | `nft list ruleset`, `nft list table ip nat`, `nft -a list ruleset` (with the number, *handle*, of each rule) |
| table and chains | `nft add table ip nat`, `nft 'add chain ip nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'`, `nft 'add chain ip nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'` |
| add a rule | `nft 'add rule ip nat postrouting …'` (at the end of the chain), `nft 'insert rule ip nat prerouting …'` (at the head) |
| SNAT | `ip saddr 192.168.1.0/24 oifname "eth1" masquerade`, `… snat to 203.0.113.1` |
| port forwarding | `iifname "eth1" tcp dport 8080 dnat to 192.168.1.10:80` |
| the router itself | `nat` chain of the `output` hook (priority `-100`): `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` |
| *hairpin* | `ip daddr 203.0.113.1 tcp dport 8080 dnat to 192.168.1.10:80` and, in `postrouting`, `ip saddr 192.168.1.0/24 ip daddr 192.168.1.10 tcp dport 80 masquerade` |
| static NAT | `ip daddr 203.0.113.2 dnat to 192.168.1.10` and, in `postrouting` before the `masquerade`, `ip saddr 192.168.1.10 oifname "eth1" snat to 203.0.113.2` |
| several services | `dnat to tcp dport map { 8080 : 192.168.1.10, 8081 : 192.168.1.11 }` |
| load balancing | `iifname "eth1" tcp dport 80 dnat to numgen inc mod 2 map { 0 : 192.168.1.10, 1 : 192.168.1.11 }` |
| transparent proxy | `iifname "eth0" tcp dport 80 redirect to :3128` |
| filter what is translated | `forward` chain of type `filter`: `ip daddr 192.168.1.10 tcp dport 80 accept`, or `ct status dnat accept` |
| delete | `nft delete rule ip nat prerouting handle N`, `nft flush chain ip nat prerouting`, `nft delete table ip nat` |
| rule file | `nft -c -f file` (check), `nft -f file` (load); the file starts with `flush ruleset` and is loaded in one go; `{ echo 'flush ruleset'; nft -s list ruleset; } > file` (save) |
| tests | `curl -s -m 3 http://ADDRESS:PORT/`, `tcpdump -n -i eth1 tcp port 80`, `sysctl net.ipv4.ip_forward`, `conntrack -L` |
""",
    """
| partie | routeur : adresse LAN (`eth0`) / WAN (`eth1`) | réseau privé | machines du site |
|--------|-----------------------------------------------|--------------|------------------|
| 1 | **`r1`** : `{g1}` / `{w1}` | `lan1` : `{l1}` | `pc1` (`{pc1}`) |
| 2 | **`r2`** : `{g2}` / `{w2}` et `{public2}` | `lan2` : `{l2}` | `srv2` (`{srv2}`), `pc2` (`{pc2}`) |
| 3 | **`r3`** : `{g3}` / `{w3}` | `lan3` : `{l3}` | `web3` (`{web3}`), `pc3` (`{pc3}`) |
| 4 | **`r4`** : `{g4}` / `{w4}` | `lan4` : `{l4}` | `web4a` (`{web4a}`), `web4b` (`{web4b}`) |
| 5 | **`r5`** : `{g5}` / `{w5}` | `lan5` : `{l5}` | `pc5` (`{pc5}`), `admin` (`{admin}`) |
| 6 | **`r6`** : `{g6}` / `{w6}` | `lan6` : `{l6}` | `srv6` (`{srv6}`) |
| Internet | | `wan` : `{wan}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`) |
""": """
| part | router: LAN (`eth0`) / WAN (`eth1`) address | private network | machines of the site |
|--------|-----------------------------------------------|--------------|------------------|
| 1 | **`r1`**: `{g1}` / `{w1}` | `lan1`: `{l1}` | `pc1` (`{pc1}`) |
| 2 | **`r2`**: `{g2}` / `{w2}` and `{public2}` | `lan2`: `{l2}` | `srv2` (`{srv2}`), `pc2` (`{pc2}`) |
| 3 | **`r3`**: `{g3}` / `{w3}` | `lan3`: `{l3}` | `web3` (`{web3}`), `pc3` (`{pc3}`) |
| 4 | **`r4`**: `{g4}` / `{w4}` | `lan4`: `{l4}` | `web4a` (`{web4a}`), `web4b` (`{web4b}`) |
| 5 | **`r5`**: `{g5}` / `{w5}` | `lan5`: `{l5}` | `pc5` (`{pc5}`), `admin` (`{admin}`) |
| 6 | **`r6`**: `{g6}` / `{w6}` | `lan6`: `{l6}` | `srv6` (`{srv6}`) |
| Internet | | `wan`: `{wan}` | `ext1` (`{ext1}`), `ext2` (`{ext2}`) |
""",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente la traduction d'adresses avec nftables (suivi de
connexion, chaînes de type `nat`, SNAT et masquerade, DNAT et redirection de port, NAT statique,
*hairpin*, répartition de charge, `redirect` et proxy transparent, translation et filtrage) et la
façon de vérifier une traduction.

**La maquette** (onglet *Schéma*). Six petits sites sont reliés au réseau `wan`, qui joue
**Internet**. Chaque site a un routeur `rN`, dont **`eth0` est du côté de son réseau privé `lanN`**
et **`eth1` du côté d'Internet**, et une ou deux machines. Sur `wan` se trouvent aussi `ext1`, un
serveur web d'Internet, et `ext2`, le poste d'un internaute.

**Une partie, un site, un routeur.** La partie N du TP se fait sur le routeur `rN`, et sur lui
seul : les six parties sont **indépendantes**. Faites-les dans l'ordre que vous voulez ; ce que
vous configurez sur un routeur ne change rien aux autres parties.
""": """
Read the **Informations** tab: it presents address translation with nftables (connection
tracking, chains of type `nat`, SNAT and masquerade, DNAT and port forwarding, static NAT,
*hairpin*, load balancing, `redirect` and transparent proxy, translation and filtering) and how
to check a translation.

**The setup** (*Schema* tab). Six small sites are connected to the `wan` network, which plays
**the Internet**. Each site has a router `rN`, whose **`eth0` is on the side of its private
network `lanN`** and **`eth1` on the side of the Internet**, and one or two machines. On `wan`
there are also `ext1`, a web server of the Internet, and `ext2`, the host of an Internet user.

**One part, one site, one router.** Part N of the lab is done on router `rN`, and on it alone:
the six parts are **independent**. Do them in any order you like; what you configure on one
router changes nothing in the other parts.
""",
    """
**Déjà en place** (ne pas modifier) :

- les adresses ;
- le routage sur les six routeurs (`net.ipv4.ip_forward=1`) ;
- sur chaque machine d'un site, une route par défaut par le routeur du site.

**Comme sur le véritable Internet, `ext1` et `ext2` n'ont aucune route vers les réseaux
privés** : ils ne connaissent que `wan`.

Le jeu de règles nftables de `r1`, `r3` et `r4` est vide. Celui de `r2`, `r5` et `r6` contient
déjà quelques règles, présentées au début de leur partie et écrites dans leur fichier
`{conf_file}` : si vous les perdez, `nft -f {conf_file}` les recharge (et efface celles que vous
n'y avez pas écrites). `r2` porte deux adresses publiques sur `eth1`.

Dans vos commandes, désignez les machines par leurs adresses (tableau ci-dessus).

**Les serveurs de test** répondent par leur nom et par les adresses des deux bouts de la
connexion, telles qu'ils les voient : `SERVER=`, `SERVER_IP=`, `SERVER_PORT=`, `CLIENT_IP=`,
`CLIENT_PORT=` (section @@ref:test-servers@@ des Informations).

| machine | port | nom (`SERVER=`) |
|---------|------|-----------------|
| `ext1` | 80 et {svc} | `ext1` |
| `pc1`, `srv2`, `web3`, `web4a`, `web4b` | 80 | le nom de la machine |
| `r5` | {proxy} | `proxy` : il tient lieu de proxy web |
| `srv6` | 80 | `srv6` |
| `srv6` | {intranet} | `intranet` : un service interne, qui n'est pas publié |

**Pour tester.** `curl -s -m 5 http://ADRESSE:PORT/ ; echo "code $?"` affiche la réponse du
serveur puis le code de retour de `curl` :

- **0** avec une réponse ;
- **7** pour un échec immédiat (connexion refusée) ;
- **28** quand le délai de 5 secondes est dépassé (aucune réponse).

Chaque `curl` ouvre une nouvelle connexion : c'est ce qu'il faut pour essayer une règle (section
@@ref:ct-consequences@@).

`tcpdump -n -i eth0 tcp` (ou `-i eth1`) montre ce qui circule d'un côté d'un routeur (section
@@ref:capture@@). Les réseaux de la maquette sont des concentrateurs (*hubs*) : une machine y
voit aussi les paquets destinés à ses voisines ; `lan1` et `lan6`, qui n'ont que deux machines,
sont de simples câbles. Sur un routeur, `conntrack -L` affiche les connexions suivies et la
traduction retenue pour chacune (section @@ref:tuples@@).

Règles valables pour tout le TP :

- configurez les routeurs avec **`nft`** (pas avec `iptables`), en commandes ou dans un fichier
  (méthode conseillée plus bas). L'évaluation lit le jeu de règles **chargé** sur chaque routeur
  (`nft list ruleset`), pas un fichier ;
- ce jeu de règles est **recopié sur une copie cachée du routeur**, entourée de copies cachées des
  machines (mêmes adresses, mêmes serveurs de test), où l'évaluation refait avec `curl` les
  requêtes des questions et lit les réponses. Seul compte donc le jeu de règles chargé sur `rN`,
  pas ce que vous faites sur les autres machines ;
- certaines questions ont un **formulaire** : notez-y ce que vous observez. Les réponses que
  quelques essais suffiraient à trouver (un choix dans une liste, un code de retour, un nombre,
  une adresse parmi deux ou trois) ne comptent pas dans l'auto-évaluation : elles sont notées avec
  le reste à la fin du TP ;
- une traduction est décidée au premier paquet d'une connexion : après avoir changé une règle,
  refaites une requête.
""": """
**Already in place** (do not modify):

- the addresses;
- routing on the six routers (`net.ipv4.ip_forward=1`);
- on each machine of a site, a default route through the router of the site.

**As on the real Internet, `ext1` and `ext2` have no route to the private networks**: they only
know `wan`.

The nftables ruleset of `r1`, `r3` and `r4` is empty. That of `r2`, `r5` and `r6` already holds a
few rules, presented at the start of their part and written in their file `{conf_file}`: if you
lose them, `nft -f {conf_file}` reloads them (and erases the ones you did not write there). `r2`
carries two public addresses on `eth1`.

In your commands, refer to the machines by their addresses (table above).

**The test servers** answer with their name and with the addresses of both ends of the
connection, as they see them: `SERVER=`, `SERVER_IP=`, `SERVER_PORT=`, `CLIENT_IP=`,
`CLIENT_PORT=` (section @@ref:test-servers@@ of the Informations tab).

| machine | port | name (`SERVER=`) |
|---------|------|-----------------|
| `ext1` | 80 and {svc} | `ext1` |
| `pc1`, `srv2`, `web3`, `web4a`, `web4b` | 80 | the name of the machine |
| `r5` | {proxy} | `proxy`: it stands in for a web proxy |
| `srv6` | 80 | `srv6` |
| `srv6` | {intranet} | `intranet`: an internal service, which is not published |

**To test.** `curl -s -m 5 http://ADDRESS:PORT/ ; echo "code $?"` prints the answer of the
server then the exit code of `curl`:

- **0** with an answer;
- **7** for an immediate failure (connection refused);
- **28** when the 5-second time-out is exceeded (no answer).

Each `curl` opens a new connection: this is what is needed to try a rule (section
@@ref:ct-consequences@@).

`tcpdump -n -i eth0 tcp` (or `-i eth1`) shows what travels on one side of a router (section
@@ref:capture@@). The networks of the setup are *hubs*: a machine also sees on them the packets
destined to its neighbours; `lan1` and `lan6`, which only have two machines, are plain cables. On
a router, `conntrack -L` shows the tracked connections and the translation chosen for each of them
(section @@ref:tuples@@).

Rules for the whole lab:

- configure the routers with **`nft`** (not with `iptables`), with commands or in a file
  (method recommended below). The evaluation reads the ruleset **loaded** on each router
  (`nft list ruleset`), not a file;
- this ruleset is **copied onto a hidden copy of the router**, surrounded by hidden copies of
  the machines (same addresses, same test servers), where the evaluation repeats with `curl` the
  requests of the questions and reads the answers. Only the ruleset loaded on `rN` counts, then,
  not what you do on the other machines;
- some questions have a **form**: write in it what you observe. The answers that a few tries
  would be enough to find (a choice in a list, an exit code, a count, one of two or three
  addresses) do not count in the self-evaluation: they are graded with the rest at the end of the
  lab;
- a translation is decided at the first packet of a connection: after changing a rule, make the
  request again.
""",
    """
**Méthode conseillée : les règles de chaque routeur dans son fichier.** Plutôt que de taper les
règles une à une, écrivez celles de `rN` dans **son** fichier `/etc/nftables.conf` et rechargez-le
d'un bloc (section @@ref:nft-cli@@ des Informations). Vous y gagnez :

- plus de guillemets pour le shell ;
- plus de handle à chercher pour placer une règle : on l'écrit à sa place, avant ou après celles
  qui sont données ;
- des commentaires (`#`) pour s'y retrouver.

Selon le routeur :

- sur `r2`, `r5` et `r6`, ce fichier contient déjà les règles données : complétez-le ;
- sur `r1`, `r3` et `r4`, il contient le squelette mis par le paquet Debian, une table
  `inet filter` aux chaînes vides, qui ne filtre rien : remplacez-le par un fichier de la même
  forme que celui de `r2` (`flush ruleset` en tête, puis vos tables, `table ip nat { … }`).

Après chaque modification (`nano /etc/nftables.conf`, ou `vim`), sur le routeur concerné :

```
nft -c -f /etc/nftables.conf      # vérifie sans rien changer ; aucun message : correct
nft -f /etc/nftables.conf         # remplace tout le jeu de règles par celui du fichier
nft list ruleset                  # ce qui est réellement chargé
```

- chaque erreur est signalée par le nom du fichier, les numéros de ligne et de colonne, et des
  `^^^` sous le mot fautif. Le chargement est atomique : en cas d'erreur, **rien** ne change et
  l'ancien jeu de règles reste en place ;
- **l'évaluation ne lit pas ces fichiers**, seulement le jeu de règles chargé sur chaque routeur :
  un fichier modifié mais pas rechargé ne compte pas, et aucun service ne les charge dans les
  machines du TP ;
- `flush ruleset` en tête : recharger le fichier remplace tout le jeu de règles du routeur, sans
  doublon (aucune autre table n'est à garder sur les routeurs). Les connexions déjà traduites le
  restent : refaites une requête après chaque chargement ;
- reportez dans le fichier **toute** modification faite en ligne de commande : le prochain `nft -f`
  efface ce qu'il ne contient pas (les règles données comprises, si vous les en avez retirées) ;
- déjà commencé à la main ? `{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf`
  transforme le jeu de règles en place en fichier.
""": """
**Recommended method: the rules of each router in its file.** Rather than typing the rules one
by one, write those of `rN` in **its** file `/etc/nftables.conf` and reload it in one go (section
@@ref:nft-cli@@ of the Informations tab). What you gain:

- no more quotes for the shell;
- no handle to look for to place a rule: you write it in its place, before or after the given
  ones;
- comments (`#`) to find your way around.

Depending on the router:

- on `r2`, `r5` and `r6`, this file already holds the given rules: complete it;
- on `r1`, `r3` and `r4`, it holds the skeleton installed by the Debian package, an
  `inet filter` table with empty chains, which filters nothing: replace it with a file of the same
  form as that of `r2` (`flush ruleset` at the head, then your tables, `table ip nat { … }`).

After each change (`nano /etc/nftables.conf`, or `vim`), on the router concerned:

```
nft -c -f /etc/nftables.conf      # checks without changing anything; no message: correct
nft -f /etc/nftables.conf         # replaces the whole ruleset with that of the file
nft list ruleset                  # what is really loaded
```

- each error is reported with the name of the file, the line and column numbers, and `^^^`
  under the faulty word. Loading is atomic: on error, **nothing** changes and the old ruleset
  stays in place;
- **the evaluation does not read these files**, only the ruleset loaded on each router: a file
  modified but not reloaded does not count, and no service loads them in the machines of the lab;
- `flush ruleset` at the head: reloading the file replaces the whole ruleset of the router,
  without duplicates (no other table needs to be kept on the routers). The connections already
  translated stay so: make a new request after each load;
- copy into the file **every** change made on the command line: the next `nft -f` erases what
  it does not contain (the given rules included, if you removed them from it);
- already started by hand? `{ echo 'flush ruleset'; nft -s list ruleset; } > /etc/nftables.conf`
  turns the ruleset in place into a file.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet. L'état `final` (onglet *Appliquer une configuration*) applique toute la solution : il écrit
dans `{conf_file}` de chaque routeur son fichier de référence, celui que montre le début de sa partie
(questions 1 à 6), et le charge ; il remplit aussi les formulaires. Il est ré-applicable et donne
100/100. Les états `solve_part1` à `solve_part6` font de même pour un seul routeur, avec les
formulaires de sa partie : appliqué seul, chacun donne tous les points de sa partie et aucun des
autres.

L'évaluation (miroir caché, `lib/hidden_mirror.py` / `lib/firewall.py`) : `nft list ruleset` sur
`r1` … `r6` (étape 1), chargé tel quel sur leurs copies `r1_h` … `r6_h` après un `nft flush ruleset`
(étape 2), puis les sondes (étape 3) : des `curl -s -m 5` depuis les copies cachées des machines,
une connexion TCP et un `ping` pour la partie 6. Les copies de `ext1` et de `ext2` ont, elles, une
route vers chaque réseau privé par le routeur du site : aucune sonde ne dépend d'une traduction
pour son retour, et la copie de `ext2` joue le voisin qui a ajouté une route. Chaque partie a son
routeur : rien de ce qui est fait dans une partie ne change les points d'une autre. Les éléments
`q_…` des formulaires qui notent une réponse que quelques essais trouveraient (un choix dans une
liste, un code de retour, un nombre, une adresse parmi deux ou trois) ne comptent que dans
l'évaluation finale ; les autres (`q_…_typed`, `q_publish`, `q_hairpin`, `q_proxy`, `q_forward`)
comptent aussi dans l'auto-évaluation. Les choix de la liste de la question 1.3 sont dans un ordre
tiré au hasard pour chaque projet. Barème : 15 + 15 + 22 + 12 + 18 + 18 = 100.
""": """
**For the instructor.** Each question ends with its solution, computed for the addresses of this
project. The `final` state (*Apply Configuration* tab) applies the whole solution: it writes into
`{conf_file}` of each router its reference file, the one the start of its part shows (questions 1
to 6), and loads it; it also fills in the forms. It can be applied again and gives 100/100. The
states `solve_part1` to `solve_part6` do the same for one router only, with the forms of its part:
applied alone, each gives every point of its part and none of the others.

The evaluation (hidden mirror, `lib/hidden_mirror.py` / `lib/firewall.py`): `nft list ruleset` on
`r1` … `r6` (step 1), loaded as is on their copies `r1_h` … `r6_h` after an `nft flush ruleset`
(step 2), then the probes (step 3): `curl -s -m 5` from the hidden copies of the machines, a TCP
connection and a `ping` for part 6. The copies of `ext1` and `ext2`, for their part, have a route
to each private network through the router of the site: no probe depends on a translation for
its return path, and the copy of `ext2` plays the neighbour who added a route. Each part has its
own router: nothing done in one part changes the points of another. The form elements `q_…` that
grade an answer a few tries would find (a choice in a list, an exit code, a count, one of two or
three addresses) only count in the final evaluation; the others (`q_…_typed`, `q_publish`,
`q_hairpin`, `q_proxy`, `q_forward`) also count in the self-evaluation. The choices of the list of
question 1.3 are in an order drawn for each project. Marking scheme: 15 + 15 + 22 + 12 + 18 + 18 = 100.
""",
    "Partie 1 — Sortir d'un réseau privé : masquerade": "Part 1 — Leaving a private network: masquerade",
    "Sortir d'un réseau privé : masquerade": "Leaving a private network: masquerade",
    """
**Site 1** : `pc1` (`{pc1}`) dans le réseau privé `lan1` (`{lan}`), derrière **`r1`** (`eth0` :
`{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r1` est vide.

**But** : les machines de `lan1` accèdent à Internet sous l'adresse publique de `r1`. **À lire** :
sections @@ref:snat@@, @@ref:chains@@ et @@ref:conntrack@@ des Informations.
""": """
**Site 1**: `pc1` (`{pc1}`) in the private network `lan1` (`{lan}`), behind **`r1`** (`eth0`:
`{gw}`, `eth1`: `{wan}`). The ruleset of `r1` is empty.

**Goal**: the machines of `lan1` access the Internet under the public address of `r1`. **To
read**: sections @@ref:snat@@, @@ref:chains@@ and @@ref:conntrack@@ of the Informations tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r1` (état `final`) :

```
{conf}```

Barème de la partie : `masquerade` 6, `masquerade_scope` 3, formulaires `q_without_nat_typed` 1,
`q_without_nat` 1, `q_masquerade_typed` 3 et `q_masquerade` 1.
""": """
**For the instructor.** The reference file of `r1` (`final` state):

```
{conf}```

Marking scheme of the part: `masquerade` 6, `masquerade_scope` 3, forms `q_without_nat_typed` 1,
`q_without_nat` 1, `q_masquerade_typed` 3 and `q_masquerade` 1.
""",
    "Sans traduction": "Without translation",
    """
**(a)** Sur `ext1`, lancez une capture : `tcpdump -n -i eth0 tcp port {svc}`.

**(b)** Sur `pc1`, interrogez le serveur d'Internet :
`curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.

**(c)** Lisez la capture et répondez :

- les paquets de `pc1` arrivent-ils à `ext1` ? Sous quelle adresse source ?
- `ext1` leur répond-il ?
- affichez sa table de routage (`ip route`) : connaît-il un chemin vers `{lan}` ?

C'est la situation de toute machine d'Internet devant une adresse privée (section @@ref:why@@).
""": """
**(a)** On `ext1`, start a capture: `tcpdump -n -i eth0 tcp port {svc}`.

**(b)** On `pc1`, query the Internet server:
`curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.

**(c)** Read the capture and answer:

- do the packets of `pc1` reach `ext1`? With which source address?
- does `ext1` answer them?
- display its routing table (`ip route`): does it know a path to `{lan}`?

This is the situation of any Internet machine facing a private address (section @@ref:why@@).
""",
    """
- Adresse source des paquets que reçoit `ext1` : @@{src_seen:[0-9.]+}@@
- Code qu'affiche la commande lancée sur `pc1` : @@{curl_code:[0-9]+}@@
""": """
- Source address of the packets `ext1` receives: @@{src_seen:[0-9.]+}@@
- Code printed by the command run on `pc1`: @@{curl_code:[0-9]+}@@
""",
    """
**Solution.** Rien à configurer. `r1` route le paquet tel quel : la capture de `ext1` montre les
SYN de `{pc1}` vers `{ext1}.{svc}` (`Flags [S]`, répétés après 1 s, 2 s…) et aucune réponse. `ip
route` sur `ext1` n'affiche que `{wan_net}` : `ext1` n'a aucun chemin vers `{lan}` et ne peut pas
répondre à une adresse privée. `curl` attend ses 5 secondes : `code 28`.

- Réponses : `{pc1}` ; 28.
- Cette question n'est évaluée que par le formulaire (`q_without_nat_typed` et `q_without_nat`,
  1 point par réponse).
""": """
**Solution.** Nothing to configure. `r1` routes the packet as it is: the capture of `ext1` shows
the SYNs from `{pc1}` to `{ext1}.{svc}` (`Flags [S]`, repeated after 1 s, 2 s…) and no answer.
`ip route` on `ext1` only shows `{wan_net}`: `ext1` has no path to `{lan}` and cannot answer a
private address. `curl` waits its 5 seconds: `code 28`.

- Answers: `{pc1}`; 28.
- This question is only graded through the form (`q_without_nat_typed` and `q_without_nat`,
  1 point per answer).
""",
    "sans traduction : l'adresse source des paquets que reçoit ext1": "without translation: the source address of the packets ext1 receives",
    "sans traduction : ext1 ne peut pas répondre": "without translation: ext1 cannot answer",
    "La règle masquerade": "The masquerade rule",
    """
Sur **`r1`** :

**(a)** créez une table `ip nat` et, dans cette table, une chaîne de base de type `nat` accrochée
au hook `postrouting` (section @@ref:nat-table@@) ;

**(b)** ajoutez-y la règle qui remplace l'adresse source par celle de `r1` (`masquerade`, section
@@ref:masquerade@@) pour les connexions qui **viennent de `lan1`** (`{lan}`) et qui **sortent par
`eth1`** : ces deux critères font partie de la règle (section @@ref:snat-scope@@) ;

**(c)** vérifiez : `nft list ruleset` sur `r1`, puis sur `pc1` le `curl` de la question
précédente. `ext1` répond maintenant (`code 0`).

Ce qui **entre** dans `lan1` ne doit pas être traduit : l'évaluation vérifie aussi qu'une machine
d'Internet qui atteint `pc1` est vue par `pc1` sous sa propre adresse.

Pour l'essayer vous-même, sur `ext2` :

- `ip route add {lan} via {wan}` (un voisin de `r1` qui s'ajoute une route vers le réseau privé) ;
- puis `curl -s -m 5 http://{pc1}/` : `CLIENT_IP` doit être `{ext2}`, pas `{gw}`.
""": """
On **`r1`**:

**(a)** create an `ip nat` table and, in this table, a base chain of type `nat` attached to the
`postrouting` hook (section @@ref:nat-table@@);

**(b)** add to it the rule that replaces the source address with that of `r1` (`masquerade`,
section @@ref:masquerade@@) for the connections that **come from `lan1`** (`{lan}`) and that
**leave through `eth1`**: these two matches are part of the rule (section @@ref:snat-scope@@);

**(c)** check: `nft list ruleset` on `r1`, then on `pc1` the `curl` of the previous question.
`ext1` now answers (`code 0`).

What **comes into** `lan1` must not be translated: the evaluation also checks that an Internet
machine that reaches `pc1` is seen by `pc1` under its own address.

To try it yourself, on `ext2`:

- `ip route add {lan} via {wan}` (a neighbour of `r1` that adds itself a route to the private
  network);
- then `curl -s -m 5 http://{pc1}/`: `CLIENT_IP` must be `{ext2}`, not `{gw}`.
""",
    """
**Solution.** Sur `r1` :

```
{conf}```

En ligne de commande : `nft add table {table}`, `{chain}` puis `{rule}`. L'adresse publique de
`r1` étant fixe, `ip saddr {lan} oifname "eth1" snat to {wan}` convient aussi.

Vérification : sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/` renvoie `SERVER=ext1` et
`CLIENT_IP={wan}`.

Pièges : une chaîne de type `filter` (`nft` y refuse `masquerade` : `Error: Could not process
rule: Operation not supported`) ; `oifname "eth0"` (le LAN) au lieu de `"eth1"` ; un `masquerade`
sans aucun critère, qui traduit aussi ce qui entre (`pc1` voit alors `ext2` sous l'adresse
`{gw}`).

- L'évaluation : `masquerade` (6 points : depuis la copie de `pc1`, `curl` vers
  `http://{ext1}:{svc}/` doit renvoyer `CLIENT_IP={wan}`) et `masquerade_scope` (3 points, comptés
  seulement avec le précédent : depuis la copie de `ext2`, qui a une route vers `{lan}`, `curl`
  vers `http://{pc1}/` doit renvoyer `SERVER=pc1` et `CLIENT_IP={ext2}`).
""": """
**Solution.** On `r1`:

```
{conf}```

On the command line: `nft add table {table}`, `{chain}` then `{rule}`. Since the public address
of `r1` is fixed, `ip saddr {lan} oifname "eth1" snat to {wan}` also works.

Check: on `pc1`, `curl -s -m 5 http://{ext1}:{svc}/` returns `SERVER=ext1` and
`CLIENT_IP={wan}`.

Pitfalls: a chain of type `filter` (`nft` refuses `masquerade` there: `Error: Could not process
rule: Operation not supported`); `oifname "eth0"` (the LAN) instead of `"eth1"`; a `masquerade`
without any match, which also translates what comes in (`pc1` then sees `ext2` under the address
`{gw}`).

- The evaluation: `masquerade` (6 points: from the copy of `pc1`, `curl` to
  `http://{ext1}:{svc}/` must return `CLIENT_IP={wan}`) and `masquerade_scope` (3 points, counted
  only with the previous one: from the copy of `ext2`, which has a route to `{lan}`, `curl`
  to `http://{pc1}/` must return `SERVER=pc1` and `CLIENT_IP={ext2}`).
""",
    "pc1 sort vers Internet sous l'adresse publique de r1": "pc1 goes out to the Internet under the public address of r1",
    "ce qui entre dans lan1 n'est pas traduit (compté avec le masquerade)": "what comes into lan1 is not translated (counted with the masquerade)",
    "Observer la traduction": "Observing the translation",
    """
**(a)** Sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/` : lisez `CLIENT_IP=` dans la réponse de
`ext1`.

**(b)** Sur `r1`, capturez des deux côtés du routeur, dans deux terminaux :
`tcpdump -n -i eth0 tcp port {svc}` et `tcpdump -n -i eth1 tcp port {svc}`.

Refaites la requête et comparez, dans les deux captures, le premier paquet de la connexion
(`Flags [S]`) : c'est le même paquet, avant et après sa traduction (section @@ref:capture@@).

**(c)** Les réponses de `ext1` arrivent à l'adresse de `r1` et parviennent pourtant à `pc1`.
Quelle règle avez-vous écrite pour elles (section @@ref:first-packet@@) ?
""": """
**(a)** On `pc1`, `curl -s -m 5 http://{ext1}:{svc}/`: read `CLIENT_IP=` in the answer of
`ext1`.

**(b)** On `r1`, capture on both sides of the router, in two terminals:
`tcpdump -n -i eth0 tcp port {svc}` and `tcpdump -n -i eth1 tcp port {svc}`.

Make the request again and compare, in the two captures, the first packet of the connection
(`Flags [S]`): it is the same packet, before and after its translation (section @@ref:capture@@).

**(c)** The replies of `ext1` arrive at the address of `r1` and yet reach `pc1`. Which rule did
you write for them (section @@ref:first-packet@@)?
""",
    """
- `CLIENT_IP=` dans la réponse de `ext1` : @@{client_ip:[0-9.]+}@@
- Adresse source du premier paquet sur `eth0` de `r1` : @@{src_lan:[0-9.]+}@@
- Adresse source du même paquet sur `eth1` de `r1` : @@{src_wan:[0-9.]+}@@
- Pour les réponses de `ext1`, vous avez écrit : @@{return_rule:>une règle dnat dans une chaîne prerouting>>>dnat|aucune règle : le suivi de connexion les traduit en sens inverse>>>none|une seconde règle masquerade>>>masquerade}@@
""": """
- `CLIENT_IP=` in the answer of `ext1`: @@{client_ip:[0-9.]+}@@
- Source address of the first packet on `eth0` of `r1`: @@{src_lan:[0-9.]+}@@
- Source address of the same packet on `eth1` of `r1`: @@{src_wan:[0-9.]+}@@
- For the replies of `ext1`, you wrote: @@{return_rule:>a dnat rule in a prerouting chain>>>dnat|no rule: connection tracking translates them in reverse>>>none|a second masquerade rule>>>masquerade}@@
""",
    """
**Solution.** `CLIENT_IP={wan}` : `ext1` ne voit que l'adresse publique de `r1`. Sur `eth0`, le
SYN va de `{pc1}` à `{ext1}.{svc}` ; sur `eth1`, le même SYN part de `{wan}` (le port source est
conservé quand il est libre). Aucune règle pour le retour : la traduction, décidée au premier
paquet, est inscrite dans l'entrée de la connexion, et les réponses sont traduites en sens inverse
(elles retrouvent `{pc1}` comme destination dès `prerouting`, avant le routage).

- Réponses : `{wan}` ; `{pc1}` ; `{wan}` ; aucune règle.
- Cette question n'est évaluée que par le formulaire (`q_masquerade_typed` et `q_masquerade`,
  1 point par réponse).
""": """
**Solution.** `CLIENT_IP={wan}`: `ext1` only sees the public address of `r1`. On `eth0`, the
SYN goes from `{pc1}` to `{ext1}.{svc}`; on `eth1`, the same SYN leaves from `{wan}` (the source
port is kept when it is free). No rule for the return: the translation, decided at the first
packet, is written into the entry of the connection, and the replies are translated in reverse
(they get `{pc1}` back as their destination as early as `prerouting`, before routing).

- Answers: `{wan}`; `{pc1}`; `{wan}`; no rule.
- This question is only graded through the form (`q_masquerade_typed` and `q_masquerade`,
  1 point per answer).
""",
    "la traduction observée : ce que voit ext1, le paquet des deux côtés de r1": "the observed translation: what ext1 sees, the packet on both sides of r1",
    "la traduction observée : le retour": "the observed translation: the return",
    "Partie 2 — NAT statique : une adresse publique pour un serveur": "Part 2 — Static NAT: one public address for a server",
    "NAT statique : une adresse publique pour un serveur": "Static NAT: one public address for a server",
    """
**Site 2** : `srv2` (`{srv2}`) et `pc2` (`{pc2}`) dans `lan2` (`{lan}`), derrière **`r2`** (`eth0` :
`{gw}`). `r2` a **deux adresses publiques** sur `eth1` : `{wan}`, son adresse principale, et
`{public2}`, réservée à `srv2`. Son jeu de règles fait déjà sortir `lan2` sous l'adresse
principale :

```
{given}```

**But** : `srv2` est joignable d'Internet à l'adresse `{public2}` et sort sous cette même adresse ;
les autres machines de `lan2` continuent de sortir sous l'adresse principale. **À lire** : sections
@@ref:static-nat@@, @@ref:snat-to@@ et @@ref:nat-rules@@ des Informations.
""": """
**Site 2**: `srv2` (`{srv2}`) and `pc2` (`{pc2}`) in `lan2` (`{lan}`), behind **`r2`** (`eth0`:
`{gw}`). `r2` has **two public addresses** on `eth1`: `{wan}`, its primary address, and
`{public2}`, reserved for `srv2`. Its ruleset already lets `lan2` out under the primary
address:

```
{given}```

**Goal**: `srv2` can be reached from the Internet at the address `{public2}` and goes out under
this same address; the other machines of `lan2` keep going out under the primary address. **To
read**: sections @@ref:static-nat@@, @@ref:snat-to@@ and @@ref:nat-rules@@ of the Informations
tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r2` (état `final`) :

```
{conf}```

Barème de la partie : `static_in` 5, `static_out` 5, `static_scope` 2, formulaires
`q_static_typed` 2 et `q_static` 1.
""": """
**For the instructor.** The reference file of `r2` (`final` state):

```
{conf}```

Marking scheme of the part: `static_in` 5, `static_out` 5, `static_scope` 2, forms
`q_static_typed` 2 and `q_static` 1.
""",
    "Ce qui entre : dnat": "What comes in: dnat",
    """
**(a)** L'état de départ, sur `r2` : `ip -4 addr show dev eth1` (les deux adresses) et
`nft list ruleset`.

Puis, depuis `ext2` :

- `curl -s -m 5 http://{public2}/ ; echo "code $?"` : échec immédiat, rien n'écoute sur le port 80
  de `r2` ;
- `ping -c 1 {public2}` aboutit, lui : c'est `r2` qui répond (`ttl=64`), l'adresse est la sienne.

**(b)** Dans la table `ip nat` de `r2`, créez une chaîne de base de type `nat` accrochée au hook
`prerouting`, et la règle qui envoie à `srv2` (`{srv2}`) **tout ce qui est destiné à
`{public2}`** : critère `ip daddr`, action `dnat to` sans port ni protocole (section
@@ref:dnat-to@@).

**(c)** Vérifiez depuis `ext2` :

- le même `curl` renvoie `SERVER=srv2` ;
- le `ping` affiche maintenant `ttl=63` : c'est `srv2` qui répond, un routeur plus loin.
""": """
**(a)** The starting state, on `r2`: `ip -4 addr show dev eth1` (the two addresses) and
`nft list ruleset`.

Then, from `ext2`:

- `curl -s -m 5 http://{public2}/ ; echo "code $?"`: immediate failure, nothing listens on port
  80 of `r2`;
- `ping -c 1 {public2}`, on the other hand, succeeds: it is `r2` that answers (`ttl=64`), the
  address is its own.

**(b)** In the `ip nat` table of `r2`, create a base chain of type `nat` attached to the
`prerouting` hook, and the rule that sends to `srv2` (`{srv2}`) **everything destined to
`{public2}`**: match `ip daddr`, action `dnat to` without port or protocol (section
@@ref:dnat-to@@).

**(c)** Check from `ext2`:

- the same `curl` returns `SERVER=srv2`;
- the `ping` now shows `ttl=63`: it is `srv2` that answers, one router further away.
""",
    """
**Solution.** Sur `r2` : `{chain}` puis `{rule}`, soit dans la table `{table}` :

```
{conf}```

Vérification : depuis `ext2`, `curl -s -m 5 http://{public2}/` renvoie `SERVER=srv2`,
`SERVER_IP={srv2}` et `CLIENT_IP={ext2}`. `r2` répond aux requêtes ARP pour `{public2}`, qui est
une de ses adresses ; la règle n'a ni protocole ni port : tout ce qui vise cette adresse va à
`srv2`, ports conservés.

Pièges : `iifname "eth1"` sans `ip daddr` (tout ce qui arrive d'Internet irait à `srv2`, y compris
ce qui vise `{wan}`) ; la règle écrite dans la chaîne `postrouting`.

- L'évaluation : `static_in` (5 points : depuis la copie de `ext2`, `curl` vers
  `http://{public2}/` doit renvoyer `SERVER=srv2`).
""": """
**Solution.** On `r2`: `{chain}` then `{rule}`, that is, in the table `{table}`:

```
{conf}```

Check: from `ext2`, `curl -s -m 5 http://{public2}/` returns `SERVER=srv2`,
`SERVER_IP={srv2}` and `CLIENT_IP={ext2}`. `r2` answers the ARP requests for `{public2}`, which
is one of its addresses; the rule has neither protocol nor port: everything aimed at this address
goes to `srv2`, ports kept.

Pitfalls: `iifname "eth1"` without `ip daddr` (everything arriving from the Internet would go to
`srv2`, including what is aimed at `{wan}`); the rule written in the `postrouting` chain.

- The evaluation: `static_in` (5 points: from the copy of `ext2`, `curl` to
  `http://{public2}/` must return `SERVER=srv2`).
""",
    "la seconde adresse publique de r2 mène à srv2": "the second public address of r2 leads to srv2",
    "Ce qui sort : snat, et l'ordre des règles": "What goes out: snat, and the order of the rules",
    """
**(a)** Depuis `srv2`, `curl -s -m 5 http://{ext1}:{svc}/` : sous quelle adresse `ext1` voit-il
`srv2` pour l'instant ? C'est l'effet de la règle `masquerade` déjà en place.

**(b)** Dans la chaîne `postrouting` **existante**, écrivez la règle qui fait sortir `srv2` sous
son adresse publique : `snat to {public2}` pour ce qui vient de `{srv2}` et sort par `eth1`
(section @@ref:snat-to@@). Placez-la d'abord **à la fin** de la chaîne, après la règle
`masquerade` : `nft add rule`, ou la dernière ligne de la chaîne dans le fichier.

Refaites la requête depuis `srv2` et notez `CLIENT_IP=`.

**(c)** Dans une chaîne `nat`, **la première règle qui convient décide** (section
@@ref:nat-rules@@) : la vôtre doit être évaluée **avant** la règle `masquerade`. Déplacez-la en
tête de la chaîne : supprimez-la par son handle (section @@ref:nft-cli@@), puis remettez-la avec
`nft insert rule` ; dans le fichier, déplacez la ligne et rechargez.

**(d)** Vérifiez l'ordre (`nft list ruleset`), puis refaites la requête depuis `srv2` et depuis
`pc2`.
""": """
**(a)** From `srv2`, `curl -s -m 5 http://{ext1}:{svc}/`: under which address does `ext1` see
`srv2` for now? This is the effect of the `masquerade` rule already in place.

**(b)** In the **existing** `postrouting` chain, write the rule that lets `srv2` out under its
public address: `snat to {public2}` for what comes from `{srv2}` and leaves through `eth1`
(section @@ref:snat-to@@). First place it **at the end** of the chain, after the `masquerade`
rule: `nft add rule`, or the last line of the chain in the file.

Make the request again from `srv2` and note `CLIENT_IP=`.

**(c)** In a `nat` chain, **the first rule that fits decides** (section @@ref:nat-rules@@): yours
must be evaluated **before** the `masquerade` rule. Move it to the head of the chain: delete it by
its handle (section @@ref:nft-cli@@), then put it back with `nft insert rule`; in the file, move
the line and reload.

**(d)** Check the order (`nft list ruleset`), then make the request again from `srv2` and from
`pc2`.
""",
    """
- À l'étape (b), votre règle en fin de chaîne, `CLIENT_IP=` pour une requête de `srv2` : @@{client_appended:[0-9.]+}@@
- À l'étape (d), votre règle en tête, `CLIENT_IP=` pour une requête de `srv2` : @@{client_srv2:[0-9.]+}@@
- À l'étape (d), `CLIENT_IP=` pour une requête de `pc2` : @@{client_pc2:[0-9.]+}@@
""": """
- At step (b), your rule at the end of the chain, `CLIENT_IP=` for a request from `srv2`: @@{client_appended:[0-9.]+}@@
- At step (d), your rule at the head, `CLIENT_IP=` for a request from `srv2`: @@{client_srv2:[0-9.]+}@@
- At step (d), `CLIENT_IP=` for a request from `pc2`: @@{client_pc2:[0-9.]+}@@
""",
    """
**Solution.** Sur `r2`, d'abord en fin de chaîne : `{append}`. `ext1` voit encore `srv2` sous
`{wan}` : la règle `masquerade`, placée avant, convient déjà à `srv2` et décide ; la règle `snat`
n'est jamais atteinte.

Puis `nft -a list chain {table} postrouting` (le handle `N` de la règle `snat`),
`nft delete rule {table} postrouting handle N` et `{rule}`, ce qui donne la chaîne :

```
{conf}```

`CLIENT_IP={public2}` pour `srv2` et toujours `CLIENT_IP={wan}` pour `pc2`.

Différence entre les deux actions : `snat to` écrit l'adresse dans la règle (ici la seconde
adresse de l'interface) ; `masquerade` prend l'adresse principale de l'interface de sortie.

Pièges : une règle `snat` sans `ip saddr` (toutes les machines de `lan2` sortiraient sous
`{public2}`) ; la règle créée dans une seconde chaîne `postrouting` de priorité plus grande que
celle de la chaîne donnée : elle ne décide pas non plus.

- Réponses : `{wan}` ; `{public2}` ; `{wan}`.
- L'évaluation : `static_out` (5 points : depuis la copie de `srv2`, `curl` vers
  `http://{ext1}:{svc}/` doit renvoyer `CLIENT_IP={public2}`), `static_scope` (2 points, comptés
  avec le précédent : depuis la copie de `pc2`, `CLIENT_IP={wan}`) et le formulaire
  (`q_static_typed` et `q_static`, 1 point par réponse).
""": """
**Solution.** On `r2`, first at the end of the chain: `{append}`. `ext1` still sees `srv2` under
`{wan}`: the `masquerade` rule, placed before, already fits `srv2` and decides; the `snat` rule is
never reached.

Then `nft -a list chain {table} postrouting` (the handle `N` of the `snat` rule),
`nft delete rule {table} postrouting handle N` and `{rule}`, which gives the chain:

```
{conf}```

`CLIENT_IP={public2}` for `srv2` and still `CLIENT_IP={wan}` for `pc2`.

Difference between the two actions: `snat to` writes the address in the rule (here the second
address of the interface); `masquerade` takes the primary address of the outgoing interface.

Pitfalls: a `snat` rule without `ip saddr` (every machine of `lan2` would go out under
`{public2}`); the rule created in a second `postrouting` chain whose priority is greater than
that of the given chain: it does not decide either.

- Answers: `{wan}`; `{public2}`; `{wan}`.
- The evaluation: `static_out` (5 points: from the copy of `srv2`, `curl` to
  `http://{ext1}:{svc}/` must return `CLIENT_IP={public2}`), `static_scope` (2 points, counted
  with the previous one: from the copy of `pc2`, `CLIENT_IP={wan}`) and the form
  (`q_static_typed` and `q_static`, 1 point per answer).
""",
    "srv2 sort vers Internet sous la seconde adresse publique de r2": "srv2 goes out to the Internet under the second public address of r2",
    "pc2 sort toujours sous l'adresse principale de r2 (compté avec la sortie de srv2)": "pc2 still goes out under the primary address of r2 (counted with srv2 going out)",
    "NAT statique : les adresses vues par ext1": "static NAT: the addresses seen by ext1",
    "NAT statique : l'effet de l'ordre des règles": "static NAT: the effect of the order of the rules",
    "Partie 3 — Publier un serveur : redirection de port": "Part 3 — Publishing a server: port forwarding",
    "Publier un serveur : redirection de port": "Publishing a server: port forwarding",
    """
**Site 3** : le serveur `web3` (`{web3}`) et le poste `pc3` (`{pc3}`) dans `lan3` (`{lan}`),
derrière **`r3`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r3` est vide.

**But** : le port {fwd} de l'adresse publique de `r3` mène au port 80 de `web3`, pour un client
d'Internet, puis pour `r3` lui-même, puis pour les machines de `lan3`. **À lire** : section
@@ref:dnat@@ des Informations.
""": """
**Site 3**: the server `web3` (`{web3}`) and the host `pc3` (`{pc3}`) in `lan3` (`{lan}`),
behind **`r3`** (`eth0`: `{gw}`, `eth1`: `{wan}`). The ruleset of `r3` is empty.

**Goal**: port {fwd} of the public address of `r3` leads to port 80 of `web3`, for an Internet
client, then for `r3` itself, then for the machines of `lan3`. **To read**: section
@@ref:dnat@@ of the Informations tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r3` (état `final`) :

```
{conf}```

Barème de la partie : `port_forward` 6, `router_itself` 4, `hairpin` 6, `hairpin_scope` 2,
formulaires `q_publish` 2 et `q_hairpin` 2.
""": """
**For the instructor.** The reference file of `r3` (`final` state):

```
{conf}```

Marking scheme of the part: `port_forward` 6, `router_itself` 4, `hairpin` 6, `hairpin_scope` 2,
forms `q_publish` 2 and `q_hairpin` 2.
""",
    "Depuis Internet": "From the Internet",
    """
**(a)** Depuis `ext2` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat : rien
n'écoute sur le port {fwd} de `r3`.

**(b)** Sur `r3`, créez une table `ip nat`, une chaîne de base de type `nat` accrochée au hook
`prerouting` (priorité `dstnat`) et la règle de redirection de port : ce qui **arrive par `eth1`**
sur le port TCP {fwd} est envoyé au **port 80 de `web3`** (`{web3}`) (section @@ref:dnat-to@@).

**(c)** Refaites la requête depuis `ext2` et lisez la réponse. Sur `web3`,
`tcpdump -n -i eth0 tcp port 80` montre la connexion telle qu'elle lui arrive.

Par où la réponse de `web3` repart-elle, et sous quelle adresse source `ext2` la reçoit-il
(section @@ref:return-path@@) ?
""": """
**(a)** From `ext2`: `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Immediate failure:
nothing listens on port {fwd} of `r3`.

**(b)** On `r3`, create an `ip nat` table, a base chain of type `nat` attached to the
`prerouting` hook (priority `dstnat`) and the port forwarding rule: what **arrives through
`eth1`** on TCP port {fwd} is sent to **port 80 of `web3`** (`{web3}`) (section @@ref:dnat-to@@).

**(c)** Make the request again from `ext2` and read the answer. On `web3`,
`tcpdump -n -i eth0 tcp port 80` shows the connection as it reaches it.

Which way does the reply of `web3` go back, and with which source address does `ext2` receive it
(section @@ref:return-path@@)?
""",
    """
- `SERVER_IP=` dans la réponse reçue par `ext2` : @@{server_ip:[0-9.]+}@@
- `CLIENT_IP=` dans cette réponse : @@{client_ip:[0-9.]+}@@
""": """
- `SERVER_IP=` in the answer received by `ext2`: @@{server_ip:[0-9.]+}@@
- `CLIENT_IP=` in this answer: @@{client_ip:[0-9.]+}@@
""",
    """
**Solution.** Sur `r3` : `nft add table {table}`, `{chain}` puis `{rule}`, soit :

```
{conf}```

Vérification : depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` renvoie `SERVER=web3`,
`SERVER_IP={web3}`, `SERVER_PORT=80` et `CLIENT_IP={ext2}` : seule la destination a changé, le
serveur voit le vrai client. Sa réponse repart par sa route par défaut, donc par `r3`, qui lui
rend `{wan}` (port {fwd}) comme source : `ext2` n'a besoin d'aucune route vers `{lan}`.

Pièges : la règle écrite dans une chaîne `postrouting` (`nft` refuse `dnat` à ce hook) ;
`iifname "eth0"` ; un `dnat to {web3}` sans port (le port {fwd} serait conservé, et rien n'y
écoute sur `web3`) ; le test lancé depuis `pc3` ou depuis `r3`, que cette règle ne concerne pas
(questions suivantes).

- Réponses : `{web3}` ; `{ext2}`.
- L'évaluation : `port_forward` (6 points : depuis la copie de `ext2`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3` et `SERVER_PORT=80`) et le formulaire
  `q_publish` (1 point par réponse).
""": """
**Solution.** On `r3`: `nft add table {table}`, `{chain}` then `{rule}`, that is:

```
{conf}```

Check: from `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` returns `SERVER=web3`,
`SERVER_IP={web3}`, `SERVER_PORT=80` and `CLIENT_IP={ext2}`: only the destination has changed,
the server sees the real client. Its reply goes back through its default route, hence through
`r3`, which gives it `{wan}` (port {fwd}) back as its source: `ext2` needs no route to `{lan}`.

Pitfalls: the rule written in a `postrouting` chain (`nft` refuses `dnat` at this hook);
`iifname "eth0"`; a `dnat to {web3}` without port (port {fwd} would be kept, and nothing listens
on it on `web3`); the test run from `pc3` or from `r3`, which this rule does not concern
(following questions).

- Answers: `{web3}`; `{ext2}`.
- The evaluation: `port_forward` (6 points: from the copy of `ext2`, `curl` to
  `http://{wan}:{fwd}/` must return `SERVER=web3` and `SERVER_PORT=80`) and the form
  `q_publish` (1 point per answer).
""",
    "d'Internet, le port {port} de r3 mène au port 80 de web3": "from the Internet, port {port} of r3 leads to port 80 of web3",
    "redirection de port : le serveur qui répond et le client qu'il voit": "port forwarding: the server that answers and the client it sees",
    "Depuis le routeur lui-même": "From the router itself",
    """
**(a)** Sur `r3` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat, alors que
la règle de la question précédente est en place : ce que `r3` émet lui-même ne passe pas par
`prerouting` (section @@ref:nat-output@@).

**(b)** Ajoutez à la table `ip nat` une chaîne de base de type `nat` accrochée au hook
**`output`**, de priorité `-100`, et dans cette chaîne la règle qui redirige vers le port 80 de
`web3` ce qui est destiné au port TCP {fwd} de `{wan}`.

Le critère est ici l'adresse visée (`ip daddr`) : un paquet émis par la machine n'a pas
d'interface d'entrée.

**(c)** Refaites le `curl` sur `r3` : `SERVER=web3`. Sous quelle adresse `web3` voit-il `r3` ?
""": """
**(a)** On `r3`: `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Immediate failure, even
though the rule of the previous question is in place: what `r3` sends itself does not go through
`prerouting` (section @@ref:nat-output@@).

**(b)** Add to the `ip nat` table a base chain of type `nat` attached to the **`output`** hook,
of priority `-100`, and in this chain the rule that redirects to port 80 of `web3` what is
destined to TCP port {fwd} of `{wan}`.

The match is here the address aimed at (`ip daddr`): a packet sent by the machine has no input
interface.

**(c)** Run the `curl` on `r3` again: `SERVER=web3`. Under which address does `web3` see `r3`?
""",
    """
**Solution.** Sur `r3` : `{chain}` puis `{rule}`, soit :

```
{conf}```

Vérification : sur `r3`, `curl -s -m 5 http://{wan}:{fwd}/` renvoie `SERVER=web3` et
`CLIENT_IP={wan}` : `r3` a choisi son adresse source avant la traduction (il s'adressait à
lui-même), le paquet est ensuite routé vers `web3`, dont la réponse revient à `r3`. Aucune règle
`postrouting` n'est nécessaire.

Pièges : `iifname` dans la règle ; croire que la chaîne `prerouting` suffit.

- L'évaluation : `router_itself` (4 points : sur la copie de `r3`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3`).
""": """
**Solution.** On `r3`: `{chain}` then `{rule}`, that is:

```
{conf}```

Check: on `r3`, `curl -s -m 5 http://{wan}:{fwd}/` returns `SERVER=web3` and
`CLIENT_IP={wan}`: `r3` chose its source address before the translation (it was talking to
itself), the packet is then routed to `web3`, whose reply comes back to `r3`. No `postrouting`
rule is needed.

Pitfalls: `iifname` in the rule; believing that the `prerouting` chain is enough.

- The evaluation: `router_itself` (4 points: on the copy of `r3`, `curl` to
  `http://{wan}:{fwd}/` must return `SERVER=web3`).
""",
    "r3 lui-même atteint web3 par son adresse publique (chaîne nat du hook output)": "r3 itself reaches web3 through its public address (nat chain of the output hook)",
    "Depuis le réseau interne : hairpin": "From the internal network: hairpin",
    """
`pc3` veut joindre le serveur par son adresse publique, comme tout le monde (section
@@ref:hairpin@@).

**(a)** Depuis `pc3` : `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Échec immédiat (`code
7`) : la règle de la question 3.1 ne vaut que pour ce qui arrive par `eth1`, et le paquet de `pc3`
arrive par `eth0`.

**(b)** Faites en sorte que la redirection vaille quelle que soit l'interface d'arrivée : dans la
chaîne `prerouting`, désignez **l'adresse visée** (`ip daddr {wan}`) au lieu de l'interface, en
remplaçant la règle de la question 3.1 ou en en ajoutant une seconde.

**(c)** Sur `pc3`, lancez `tcpdump -n -i eth0 tcp` dans un second terminal et refaites la requête :
cette fois le délai est dépassé (`code 28`). Le réseau étant un concentrateur, la capture montre
aussi la copie du paquet que `r3` fait suivre à `web3`.

Dans la capture, `pc3` s'adresse à `{wan}.{fwd}` :

- de quelle adresse vient la réponse qu'il reçoit (`Flags [S.]`) ?
- qu'en fait-il (`Flags [R]`) ?

**(d)** Obligez `web3` à répondre à `r3` : dans une chaîne de base de type `nat` accrochée au hook
`postrouting`, ajoutez une règle `masquerade` pour les connexions qui **viennent de `lan3`**
(`{lan}`) et **vont au port 80 de `web3`** (`{web3}`).

Refaites la requête depuis `pc3` : `SERVER=web3` ; lisez `CLIENT_IP`.

Vérifiez enfin, depuis `ext2`, que `web3` voit toujours un client d'Internet sous sa vraie adresse.
""": """
`pc3` wants to reach the server through its public address, like everyone else (section
@@ref:hairpin@@).

**(a)** From `pc3`: `curl -s -m 5 http://{wan}:{fwd}/ ; echo "code $?"`. Immediate failure
(`code 7`): the rule of question 3.1 only holds for what arrives through `eth1`, and the packet
of `pc3` arrives through `eth0`.

**(b)** Make the forwarding hold whatever the incoming interface: in the `prerouting` chain,
designate **the address aimed at** (`ip daddr {wan}`) instead of the interface, by replacing the
rule of question 3.1 or by adding a second one.

**(c)** On `pc3`, run `tcpdump -n -i eth0 tcp` in a second terminal and make the request again:
this time the time-out is exceeded (`code 28`). The network being a hub, the capture also shows
the copy of the packet that `r3` forwards to `web3`.

In the capture, `pc3` talks to `{wan}.{fwd}`:

- from which address does the reply it receives (`Flags [S.]`) come?
- what does it do with it (`Flags [R]`)?

**(d)** Force `web3` to answer `r3`: in a base chain of type `nat` attached to the `postrouting`
hook, add a `masquerade` rule for the connections that **come from `lan3`** (`{lan}`) and **go
to port 80 of `web3`** (`{web3}`).

Make the request again from `pc3`: `SERVER=web3`; read `CLIENT_IP`.

Finally check, from `ext2`, that `web3` still sees an Internet client under its real address.
""",
    """
- À l'étape (c), adresse source de la réponse `Flags [S.]` que reçoit `pc3` : @@{reply_src:[0-9.]+}@@
- À l'étape (d), `CLIENT_IP=` dans la réponse que reçoit `pc3` : @@{client_after:[0-9.]+}@@
""": """
- At step (c), source address of the reply `Flags [S.]` that `pc3` receives: @@{reply_src:[0-9.]+}@@
- At step (d), `CLIENT_IP=` in the answer that `pc3` receives: @@{client_after:[0-9.]+}@@
""",
    """
**Solution.** Sur `r3`, la règle de redirection désigne l'adresse visée, et une règle
`masquerade` traduit la source des clients internes :

```
{conf}```

En ligne de commande : `nft flush chain {table} prerouting`, `{forward}`, `{chain}` puis
`{hairpin}`.

Les trois étapes vues de `pc3` : (a) le paquet arrive par `eth0`, aucune règle ne lui convient, il
est destiné à `r3` lui-même où rien n'écoute sur le port {fwd} : refus immédiat, `code 7` ; (c) la
destination est traduite, `web3` reçoit un SYN de `{pc3}` et répond **directement** à `pc3`, qui
est dans son réseau : `pc3` reçoit un `Flags [S.]` de `{web3}.80` alors qu'il s'est adressé à
`{wan}.{fwd}`, il le rejette (`Flags [R]`) et `curl` attend en vain, `code 28` ; (d) `web3` voit
`r3` comme client et lui répond : `SERVER=web3`, `CLIENT_IP={gw}`.

Pièges : une règle `masquerade` sans `ip saddr {lan}` (par exemple `oifname "eth0" masquerade`),
qui traduit aussi les clients d'Internet : `web3` ne verrait plus que `{gw}` ; `oifname "eth1"`
par habitude (ces connexions sortent par `eth0`).

- Réponses : `{web3}` ; `{gw}`.
- L'évaluation : `hairpin` (6 points : depuis la copie de `pc3`, `curl` vers
  `http://{wan}:{fwd}/` doit renvoyer `SERVER=web3`), `hairpin_scope` (2 points, comptés avec le
  précédent : la requête de la copie de `ext2` renvoie toujours `CLIENT_IP={ext2}`) et le
  formulaire `q_hairpin` (1 point par réponse).
""": """
**Solution.** On `r3`, the forwarding rule designates the address aimed at, and a `masquerade`
rule translates the source of the internal clients:

```
{conf}```

On the command line: `nft flush chain {table} prerouting`, `{forward}`, `{chain}` then
`{hairpin}`.

The three steps seen from `pc3`: (a) the packet arrives through `eth0`, no rule fits it, it is
destined to `r3` itself where nothing listens on port {fwd}: immediate refusal, `code 7`; (c) the
destination is translated, `web3` receives a SYN from `{pc3}` and answers `pc3` **directly**,
since `pc3` is in its network: `pc3` receives a `Flags [S.]` from `{web3}.80` whereas it talked to
`{wan}.{fwd}`, so it rejects it (`Flags [R]`) and `curl` waits in vain, `code 28`; (d) `web3` sees
`r3` as the client and answers it: `SERVER=web3`, `CLIENT_IP={gw}`.

Pitfalls: a `masquerade` rule without `ip saddr {lan}` (for example `oifname "eth0" masquerade`),
which also translates the Internet clients: `web3` would only see `{gw}`; `oifname "eth1"` out
of habit (these connections leave through `eth0`).

- Answers: `{web3}`; `{gw}`.
- The evaluation: `hairpin` (6 points: from the copy of `pc3`, `curl` to
  `http://{wan}:{fwd}/` must return `SERVER=web3`), `hairpin_scope` (2 points, counted with the
  previous one: the request of the copy of `ext2` still returns `CLIENT_IP={ext2}`) and the
  form `q_hairpin` (1 point per answer).
""",
    "une machine de lan3 atteint web3 par l'adresse publique de r3 (hairpin)": "a machine of lan3 reaches web3 through the public address of r3 (hairpin)",
    "web3 voit toujours les clients d'Internet sous leur adresse (compté avec le hairpin)": "web3 still sees the Internet clients under their own address (counted with the hairpin)",
    "hairpin : d'où vient la réponse sans traduction de source, ce que voit web3 ensuite": "hairpin: where the reply comes from without source translation, what web3 sees afterwards",
    "Partie 4 — Répartir la charge entre deux serveurs": "Part 4 — Balancing the load between two servers",
    "Répartir la charge entre deux serveurs": "Balancing the load between two servers",
    """
**Site 4** : deux serveurs web identiques, `web4a` (`{web4a}`) et `web4b` (`{web4b}`), dans `lan4`
(`{lan}`), derrière **`r4`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Le jeu de règles de `r4` est
vide.

**But** : les connexions qui arrivent d'Internet sur le port {vip} de `r4` sont réparties à tour
de rôle entre les deux serveurs. **À lire** : section @@ref:load-balancing@@ des Informations.
""": """
**Site 4**: two identical web servers, `web4a` (`{web4a}`) and `web4b` (`{web4b}`), in `lan4`
(`{lan}`), behind **`r4`** (`eth0`: `{gw}`, `eth1`: `{wan}`). The ruleset of `r4` is
empty.

**Goal**: the connections that arrive from the Internet on port {vip} of `r4` are spread in turn
between the two servers. **To read**: section @@ref:load-balancing@@ of the Informations tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r4` (état `final`) :

```
{conf}```

Barème de la partie : `load_balancing` 9, formulaires `q_balancing_typed` 1 et `q_balancing` 2.
""": """
**For the instructor.** The reference file of `r4` (`final` state):

```
{conf}```

Marking scheme of the part: `load_balancing` 9, forms `q_balancing_typed` 1 and `q_balancing` 2.
""",
    "Le tourniquet numgen": "The numgen round robin",
    """
**(a)** Sur `r4`, créez une table `ip nat`, une chaîne de base `prerouting` de type `nat`, et une
règle `dnat to numgen inc mod 2 map {{ … }}` pour ce qui arrive par `eth1` sur le port TCP {vip} :
un **tourniquet strict** (`inc`) entre `{web4a}` et `{web4b}` (section @@ref:numgen@@).

Entourez d'apostrophes ce qui suit `nft` : le shell interpréterait les accolades.

**(b)** Depuis `ext2`, envoyez huit requêtes :
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 5 http://{wan}/ | grep SERVER=; done`.

Les deux serveurs doivent répondre : combien de réponses viennent de `web4a` ? Une requête est une
connexion : tous ses paquets vont au même serveur (section @@ref:lb-limits@@).

**(c)** Lisez `CLIENT_IP=` dans une réponse complète de `web4b`.

**(d)** Mettez `web4b` en panne : chargez-y cette table, qui détruit tout ce qui lui arrive :
`nft 'table inet outage {{ chain input {{ type filter hook input priority 0; policy drop; }}; }}'`.

Depuis `ext2`, refaites huit requêtes, avec un délai plus court et un mot pour chaque échec :
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout; done`.

Combien restent sans réponse ? `r4` s'est-il aperçu de la panne ?

Remettez `web4b` en service (`nft delete table inet outage`, sur `web4b`) et vérifiez que les deux
serveurs répondent de nouveau.

**(e)** Facultatif : remplacez `numgen inc mod 2` par `jhash ip saddr mod 2` et refaites l'étape
(b) depuis `ext2`, puis depuis `ext1` : que constatez-vous (section @@ref:jhash@@) ?

**Remettez ensuite le tourniquet** : l'évaluation envoie huit requêtes d'un même client et attend
des réponses des deux serveurs.
""": """
**(a)** On `r4`, create an `ip nat` table, a base chain `prerouting` of type `nat`, and a
rule `dnat to numgen inc mod 2 map {{ … }}` for what arrives through `eth1` on TCP port {vip}:
a **strict round robin** (`inc`) between `{web4a}` and `{web4b}` (section @@ref:numgen@@).

Put what follows `nft` between single quotes: the shell would interpret the braces.

**(b)** From `ext2`, send eight requests:
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 5 http://{wan}/ | grep SERVER=; done`.

Both servers must answer: how many answers come from `web4a`? A request is a connection: all its
packets go to the same server (section @@ref:lb-limits@@).

**(c)** Read `CLIENT_IP=` in a complete answer of `web4b`.

**(d)** Make `web4b` fail: load this table on it, which destroys everything that reaches it:
`nft 'table inet outage {{ chain input {{ type filter hook input priority 0; policy drop; }}; }}'`.

From `ext2`, send eight requests again, with a shorter time-out and a word for each failure:
`for i in 1 2 3 4 5 6 7 8; do curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout; done`.

How many remain without an answer? Did `r4` notice the failure?

Put `web4b` back in service (`nft delete table inet outage`, on `web4b`) and check that both
servers answer again.

**(e)** Optional: replace `numgen inc mod 2` with `jhash ip saddr mod 2` and repeat step
(b) from `ext2`, then from `ext1`: what do you notice (section @@ref:jhash@@)?

**Then put the round robin back**: the evaluation sends eight requests from a single client and
expects answers from both servers.
""",
    """
- À l'étape (b), nombre de réponses de `web4a` sur les huit requêtes : @@{answers_web4a:[0-9]+}@@
- `CLIENT_IP=` dans une réponse de `web4b` à `ext2` : @@{client_ip:[0-9.]+}@@
- À l'étape (d), nombre de requêtes sans réponse sur les huit : @@{failed_requests:[0-9]+}@@
""": """
- At step (b), number of answers from `web4a` out of the eight requests: @@{answers_web4a:[0-9]+}@@
- `CLIENT_IP=` in an answer of `web4b` to `ext2`: @@{client_ip:[0-9.]+}@@
- At step (d), number of requests without an answer out of the eight: @@{failed_requests:[0-9]+}@@
""",
    """
**Solution.** Sur `r4` : `nft add table {table}`, `{chain}` puis `{rule}`, soit :

```
{conf}```

`numgen inc mod 2` est un compteur qui vaut 0, 1, 0, 1… ; le dictionnaire associe 0 à `web4a` et
1 à `web4b`, et le port ({vip}) est conservé. La règle n'est parcourue que par le premier paquet
de chaque connexion : les connexions alternent, tous les paquets d'une connexion vont au même
serveur, et le serveur voit le vrai client (`CLIENT_IP={ext2}`) : quatre réponses de chaque serveur
sur huit. Rien ne surveille les serveurs : `web4b` en panne, `r4` continue de lui
envoyer une connexion sur deux, et quatre requêtes sur huit dépassent le délai.

Variantes : `numgen random mod 2` répartit au hasard (les huit requêtes de l'évaluation tombent
sur le même serveur une fois sur 128) ; `jhash ip saddr mod 2` envoie toujours un même client au
même serveur et ne rapporte que 4 points sur 9, comme un simple `dnat to {web4a}`.

- Réponses : 4 ; `{ext2}` ; 4.
- L'évaluation : `load_balancing` ({n} `curl` vers `http://{wan}/?probe=N` depuis la copie de
  `ext1`, un client d'Internet comme un autre : 9 points si `web4a` **et** `web4b` répondent, 4 si
  un seul des deux répond) et le formulaire (`q_balancing_typed` et `q_balancing`, 1 point par
  réponse).
""": """
**Solution.** On `r4`: `nft add table {table}`, `{chain}` then `{rule}`, that is:

```
{conf}```

`numgen inc mod 2` is a counter worth 0, 1, 0, 1…; the map associates 0 with `web4a` and
1 with `web4b`, and the port ({vip}) is kept. The rule is only gone through by the first packet
of each connection: the connections alternate, all the packets of a connection go to the same
server, and the server sees the real client (`CLIENT_IP={ext2}`): four answers of each server out
of eight. Nothing monitors the servers: when `web4b` fails, `r4` keeps sending it one
connection out of two, and four requests out of eight exceed the time-out.

Variants: `numgen random mod 2` spreads at random (the eight requests of the evaluation land on
the same server once in 128); `jhash ip saddr mod 2` always sends a given client to the same
server and only earns 4 points out of 9, like a mere `dnat to {web4a}`.

- Answers: 4; `{ext2}`; 4.
- The evaluation: `load_balancing` ({n} `curl` to `http://{wan}/?probe=N` from the copy of
  `ext1`, an Internet client like any other: 9 points if `web4a` **and** `web4b` answer, 4 if
  only one of them answers) and the form (`q_balancing_typed` and `q_balancing`, 1 point per
  answer).
""",
    "les connexions au port {port} de r4 sont réparties entre web4a et web4b": "the connections to port {port} of r4 are spread between web4a and web4b",
    "répartition de charge : CLIENT_IP vu par web4b": "load balancing: CLIENT_IP seen by web4b",
    "répartition de charge : la part de web4a, et les requêtes perdues quand web4b est en panne":
        "load balancing: the share of web4a, and the requests lost when web4b fails",
    "Partie 5 — Proxy transparent": "Part 5 — Transparent proxy",
    "Proxy transparent": "Transparent proxy",
    """
**Site 5** : les postes `pc5` (`{pc5}`) et `admin` (`{admin}`) dans `lan5` (`{lan}`), derrière
**`r5`** (`eth0` : `{gw}`, `eth1` : `{wan}`). Sur `r5`, un serveur de test nommé `proxy` écoute sur
le port {proxy} : il tient lieu de proxy web. Le jeu de règles de `r5` fait déjà sortir `lan5`
sous son adresse publique :

```
{given}```

**But** : le HTTP (port 80) que les machines de `lan5` envoient vers Internet est remis au proxy
de `r5`, sans rien configurer sur les postes ; celui du poste `admin` y échappe. **À lire** :
section @@ref:redirect@@ des Informations.
""": """
**Site 5**: the hosts `pc5` (`{pc5}`) and `admin` (`{admin}`) in `lan5` (`{lan}`), behind
**`r5`** (`eth0`: `{gw}`, `eth1`: `{wan}`). On `r5`, a test server named `proxy` listens on
port {proxy}: it stands in for a web proxy. The ruleset of `r5` already lets `lan5` out under
its public address:

```
{given}```

**Goal**: the HTTP (port 80) that the machines of `lan5` send to the Internet is handed to the
proxy of `r5`, without configuring anything on the hosts; that of the `admin` host escapes it.
**To read**: section @@ref:redirect@@ of the Informations tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r5` (état `final`) :

```
{conf}```

Barème de la partie : `redirect` 6, `redirect_lan_only` 2, `proxy_exception` 5, formulaires
`q_proxy` 3, `q_exception_typed` 1 et `q_exception` 1.
""": """
**For the instructor.** The reference file of `r5` (`final` state):

```
{conf}```

Marking scheme of the part: `redirect` 6, `redirect_lan_only` 2, `proxy_exception` 5, forms
`q_proxy` 3, `q_exception_typed` 1 and `q_exception` 1.
""",
    "Intercepter le HTTP qui sort": "Intercepting the outgoing HTTP",
    """
**(a)** Avant de rien changer : depuis `pc5`, `curl -s -m 5 http://{ext1}/`. Qui répond, et sous
quelle adresse `ext1` voit-il `pc5` ?

**(b)** Dans la table `ip nat` de `r5`, créez une chaîne de base de type `nat` accrochée au hook
`prerouting`, et la règle `redirect` qui remet au port {proxy} de `r5` les connexions TCP vers le
port 80 qui **arrivent par `eth0`**, quelle que soit leur destination (section
@@ref:redirect-to@@).

**(c)** Refaites la requête depuis `pc5` et lisez `SERVER=`, `SERVER_IP=` et `SERVER_PORT=` :
`pc5` croit toujours parler à `{ext1}` (section @@ref:transparent-proxy@@).

Depuis `ext2`, `curl -s -m 5 http://{wan}/ ; echo "code $?"` doit échouer (`code 7`) : le proxy
n'est pas offert à Internet.
""": """
**(a)** Before changing anything: from `pc5`, `curl -s -m 5 http://{ext1}/`. Who answers, and
under which address does `ext1` see `pc5`?

**(b)** In the `ip nat` table of `r5`, create a base chain of type `nat` attached to the
`prerouting` hook, and the `redirect` rule that hands to port {proxy} of `r5` the TCP
connections to port 80 that **arrive through `eth0`**, whatever their destination (section
@@ref:redirect-to@@).

**(c)** Make the request again from `pc5` and read `SERVER=`, `SERVER_IP=` and `SERVER_PORT=`:
`pc5` still believes it is talking to `{ext1}` (section @@ref:transparent-proxy@@).

From `ext2`, `curl -s -m 5 http://{wan}/ ; echo "code $?"` must fail (`code 7`): the proxy is not
offered to the Internet.
""",
    """
- À l'étape (a), `CLIENT_IP=` dans la réponse de `ext1` : @@{client_before:[0-9.]+}@@
- À l'étape (c), `SERVER_IP=` dans la réponse que reçoit `pc5` : @@{server_ip:[0-9.]+}@@
- À l'étape (c), `SERVER_PORT=` dans cette réponse : @@{server_port:[0-9]+}@@
""": """
- At step (a), `CLIENT_IP=` in the answer of `ext1`: @@{client_before:[0-9.]+}@@
- At step (c), `SERVER_IP=` in the answer that `pc5` receives: @@{server_ip:[0-9.]+}@@
- At step (c), `SERVER_PORT=` in this answer: @@{server_port:[0-9]+}@@
""",
    """
**Solution.** Sur `r5` : `{chain}` puis `{rule}`, soit dans la table `{table}` :

```
{conf}```

Avant : `SERVER=ext1` et `CLIENT_IP={wan}` (la règle `masquerade` donnée). Après : `SERVER=proxy`,
`SERVER_IP={gw}`, `SERVER_PORT={proxy}`, `CLIENT_IP={pc5}` : `redirect` remplace la destination
par l'adresse de `r5` sur l'interface d'arrivée et le port par {proxy} ; `dnat to {gw}:{proxy}`
aurait ici le même effet.

Pièges : sans `iifname "eth0"`, la règle capte aussi le port 80 du côté d'Internet (`ext2` obtient
alors `SERVER=proxy` en visant `{wan}`) ; `oifname` n'a pas de sens en `prerouting`.

- Réponses : `{wan}` ; `{gw}` ; {proxy}.
- L'évaluation : `redirect` (6 points : depuis la copie de `pc5`, `curl` vers `http://{ext1}/`
  doit renvoyer `SERVER=proxy`), `redirect_lan_only` (2 points, comptés avec le précédent : depuis
  la copie de `ext2`, `curl` vers `http://{wan}/` ne doit pas être servi par le proxy) et le
  formulaire `q_proxy` (1 point par réponse).
""": """
**Solution.** On `r5`: `{chain}` then `{rule}`, that is, in the table `{table}`:

```
{conf}```

Before: `SERVER=ext1` and `CLIENT_IP={wan}` (the given `masquerade` rule). After: `SERVER=proxy`,
`SERVER_IP={gw}`, `SERVER_PORT={proxy}`, `CLIENT_IP={pc5}`: `redirect` replaces the destination
with the address of `r5` on the incoming interface and the port with {proxy}; `dnat to
{gw}:{proxy}` would have the same effect here.

Pitfalls: without `iifname "eth0"`, the rule also catches port 80 on the Internet side (`ext2`
then gets `SERVER=proxy` when aiming at `{wan}`); `oifname` has no meaning in `prerouting`.

- Answers: `{wan}`; `{gw}`; {proxy}.
- The evaluation: `redirect` (6 points: from the copy of `pc5`, `curl` to `http://{ext1}/`
  must return `SERVER=proxy`), `redirect_lan_only` (2 points, counted with the previous one: from
  the copy of `ext2`, `curl` to `http://{wan}/` must not be served by the proxy) and the form
  `q_proxy` (1 point per answer).
""",
    "le HTTP qui sort de lan5 est remis au proxy de r5": "the HTTP leaving lan5 is handed to the proxy of r5",
    "le port 80 du côté d'Internet n'est pas remis au proxy (compté avec la redirection)": "port 80 on the Internet side is not handed to the proxy (counted with the redirection)",
    "proxy transparent : qui répond avant et après la redirection": "transparent proxy: who answers before and after the redirection",
    "Une exception : l'ordre des règles": "An exception: the order of the rules",
    """
**(a)** Depuis `admin` (`{admin}`), `curl -s -m 5 http://{ext1}/` : le proxy répond, comme à
`pc5`.

**(b)** Le poste `admin` ne doit pas passer par le proxy. Dans une chaîne `nat`, une règle
`accept` dispense de traduction les connexions qu'elle désigne (section @@ref:nat-rules@@).

Écrivez une règle `accept` pour le HTTP qui arrive par `eth0` avec l'adresse source `{admin}`.
Placez-la d'abord **à la fin** de la chaîne `prerouting`, après la règle `redirect` : `nft add
rule`, ou la dernière ligne de la chaîne dans le fichier.

Refaites la requête depuis `admin` : qui répond, et pourquoi ?

**(c)** Déplacez votre règle en tête de la chaîne : supprimez-la par son handle (section
@@ref:nft-cli@@), puis remettez-la avec `nft insert rule` ; dans le fichier, déplacez la ligne et
rechargez.

**(d)** Vérifiez l'ordre des règles (`nft -a list table ip nat`), puis refaites la requête depuis
`admin` et depuis `pc5`.
""": """
**(a)** From `admin` (`{admin}`), `curl -s -m 5 http://{ext1}/`: the proxy answers, as it does
for `pc5`.

**(b)** The `admin` host must not go through the proxy. In a `nat` chain, an `accept` rule
exempts from translation the connections it designates (section @@ref:nat-rules@@).

Write an `accept` rule for the HTTP that arrives through `eth0` with the source address `{admin}`.
First place it **at the end** of the `prerouting` chain, after the `redirect` rule: `nft add rule`,
or the last line of the chain in the file.

Make the request again from `admin`: who answers, and why?

**(c)** Move your rule to the head of the chain: delete it by its handle (section
@@ref:nft-cli@@), then put it back with `nft insert rule`; in the file, move the line and reload.

**(d)** Check the order of the rules (`nft -a list table ip nat`), then make the request again
from `admin` and from `pc5`.
""",
    """
- À l'étape (b), la règle `accept` en fin de chaîne, `SERVER=` dans la réponse que reçoit `admin` : @@{appended_server:[a-z0-9]+}@@
- À l'étape (d), la règle `accept` en tête, `SERVER=` dans la réponse que reçoit `admin` : @@{admin_server:[a-z0-9]+}@@
""": """
- At step (b), the `accept` rule at the end of the chain, `SERVER=` in the answer that `admin` receives: @@{appended_server:[a-z0-9]+}@@
- At step (d), the `accept` rule at the head, `SERVER=` in the answer that `admin` receives: @@{admin_server:[a-z0-9]+}@@
""",
    """
**Solution.** Sur `r5`, d'abord en fin de chaîne : `{append}`. `admin` reçoit encore
`SERVER=proxy` : la règle `redirect`, placée avant, a déjà décidé pour lui ; la règle `accept` n'est
jamais atteinte.

Puis `nft -a list chain {table} prerouting` (le handle `N` de la règle `accept`),
`nft delete rule {table} prerouting handle N` et `{rule}`, ce qui donne la chaîne :

```
{conf}```

Depuis `admin` : `SERVER=ext1` et `CLIENT_IP={wan}` (sa connexion, dispensée du `redirect`, sort
par la règle `masquerade`) ; depuis `pc5`, toujours `SERVER=proxy`. `return` à la place de
`accept`, ou le critère `ip saddr != {admin}` dans la règle `redirect`, conviennent aussi.

Piège : une règle `accept` sans `ip saddr {admin}`, en tête de la chaîne : plus aucune machine de
`lan5` ne passe par le proxy.

- Réponses : `proxy` ; `ext1`.
- L'évaluation : `proxy_exception` (5 points, comptés seulement si la redirection fonctionne pour
  `pc5` : depuis la copie de `admin`, `curl` vers `http://{ext1}/` doit renvoyer `SERVER=ext1`) et
  le formulaire (`q_exception_typed` et `q_exception`, 1 point par réponse).
""": """
**Solution.** On `r5`, first at the end of the chain: `{append}`. `admin` still receives
`SERVER=proxy`: the `redirect` rule, placed before, has already decided for it; the `accept` rule is
never reached.

Then `nft -a list chain {table} prerouting` (the handle `N` of the `accept` rule),
`nft delete rule {table} prerouting handle N` and `{rule}`, which gives the chain:

```
{conf}```

From `admin`: `SERVER=ext1` and `CLIENT_IP={wan}` (its connection, exempted from the `redirect`,
goes out through the `masquerade` rule); from `pc5`, still `SERVER=proxy`. `return` instead of
`accept`, or the match `ip saddr != {admin}` in the `redirect` rule, also work.

Pitfall: an `accept` rule without `ip saddr {admin}`, at the head of the chain: no machine of
`lan5` goes through the proxy any more.

- Answers: `proxy`; `ext1`.
- The evaluation: `proxy_exception` (5 points, counted only if the redirection works for
  `pc5`: from the copy of `admin`, `curl` to `http://{ext1}/` must return `SERVER=ext1`) and
  the form (`q_exception_typed` and `q_exception`, 1 point per answer).
""",
    "le HTTP du poste admin échappe au proxy (compté avec la redirection)": "the HTTP of the admin host escapes the proxy (counted with the redirection)",
    "exception au proxy : qui répond à admin": "proxy exception: who answers admin",
    "exception au proxy : qui répond à admin quand la règle accept est en fin de chaîne":
        "proxy exception: who answers admin when the accept rule is at the end of the chain",
    "Partie 6 — Le NAT n'est pas un pare-feu": "Part 6 — NAT is not a firewall",
    "Le NAT n'est pas un pare-feu": "NAT is not a firewall",
    """
**Site 6** : le serveur `srv6` (`{srv6}`) dans `lan6` (`{lan}`), derrière **`r6`** (`eth0` : `{gw}`,
`eth1` : `{wan}`). `srv6` a deux services : son site web (port 80), **publié** sur le port {fwd} de
`r6`, et un service interne (port {intranet}, `SERVER=intranet`) qui ne doit pas sortir du site.
Le jeu de règles de `r6` traduit déjà ce qu'il faut :

```
{given}```

**But** : constater que cette traduction ne protège pas `lan6`, puis filtrer ce qui traverse `r6`
sans rien casser de ce qui doit fonctionner. **À lire** : sections @@ref:not-a-firewall@@ et
@@ref:nat-filter@@ des Informations.
""": """
**Site 6**: the server `srv6` (`{srv6}`) in `lan6` (`{lan}`), behind **`r6`** (`eth0`: `{gw}`,
`eth1`: `{wan}`). `srv6` has two services: its web site (port 80), **published** on port {fwd}
of `r6`, and an internal service (port {intranet}, `SERVER=intranet`) that must not leave the
site. The ruleset of `r6` already translates what is needed:

```
{given}```

**Goal**: see that this translation does not protect `lan6`, then filter what crosses `r6`
without breaking anything that must work. **To read**: sections @@ref:not-a-firewall@@ and
@@ref:nat-filter@@ of the Informations tab.
""",
    """
**Pour l'enseignant.** Le fichier de référence de `r6` (état `final`) :

```
{conf}```

Barème de la partie : `forward_policy` 2, `intrusion_blocked` 5, `lan_out` 3, `published_kept` 4,
formulaires `q_intrusion_typed` 1, `q_intrusion` 1 et `q_forward` 2.
""": """
**For the instructor.** The reference file of `r6` (`final` state):

```
{conf}```

Marking scheme of the part: `forward_policy` 2, `intrusion_blocked` 5, `lan_out` 3, `published_kept` 4,
forms `q_intrusion_typed` 1, `q_intrusion` 1 and `q_forward` 2.
""",
    "Entrer malgré le NAT": "Getting in despite NAT",
    """
**(a)** Ce qui fonctionne déjà :

- depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` : le service publié répond ;
- depuis `srv6`, `curl -s -m 5 http://{ext1}:{svc}/` : `srv6` sort sous l'adresse de `r6`.

**(b)** Jouez le voisin indélicat, celui qui partage avec `r6` le réseau du fournisseur d'accès.
Sur `ext2` :

- ajoutez une route vers le réseau privé à travers `r6` : `ip route add {lan} via {wan}` ;
- puis visez directement l'adresse privée : `curl -s -m 5 http://{srv6}:{intranet}/` et
  `ping -c 1 {srv6}`.

**(c)** Qui a répondu, et sous quelle adresse ce serveur voit-il `ext2` ? `r6` est un routeur : il
fait suivre ce paquet comme un autre, et aucune règle de traduction ne s'y oppose (section
@@ref:not-a-firewall@@).
""": """
**(a)** What already works:

- from `ext2`, `curl -s -m 5 http://{wan}:{fwd}/`: the published service answers;
- from `srv6`, `curl -s -m 5 http://{ext1}:{svc}/`: `srv6` goes out under the address of `r6`.

**(b)** Play the unscrupulous neighbour, the one who shares the network of the Internet service
provider with `r6`. On `ext2`:

- add a route to the private network through `r6`: `ip route add {lan} via {wan}`;
- then aim directly at the private address: `curl -s -m 5 http://{srv6}:{intranet}/` and
  `ping -c 1 {srv6}`.

**(c)** Who answered, and under which address does this server see `ext2`? `r6` is a router: it
forwards this packet like any other, and no translation rule stands in the way (section
@@ref:not-a-firewall@@).
""",
    """
- À l'étape (b), `SERVER=` dans la réponse que reçoit `ext2` : @@{intruder_server:[a-z0-9]+}@@
- À l'étape (b), `CLIENT_IP=` dans cette réponse : @@{intruder_client:[0-9.]+}@@
""": """
- At step (b), `SERVER=` in the answer that `ext2` receives: @@{intruder_server:[a-z0-9]+}@@
- At step (b), `CLIENT_IP=` in this answer: @@{intruder_client:[0-9.]+}@@
""",
    """
**Solution.** Rien à configurer sur `r6`. Avec la route, `ext2` envoie à `r6` un paquet destiné à
`{srv6}` ; `r6` le route vers `lan6` (aucune règle `nat` ne lui convient, et il n'y a pas de
filtre) ; la réponse de `srv6` appartient à une connexion déjà suivie : la règle `masquerade` ne
la concerne pas, elle repart telle quelle. `curl` renvoie `SERVER=intranet`, `SERVER_IP={srv6}`,
`CLIENT_IP={ext2}`, et le `ping` aboutit. Seul le fait que `{lan}` ne soit pas routé sur Internet
« protégeait » `srv6` ; il suffit d'être du bon côté de `r6` pour s'en affranchir.

- Réponses : `intranet` ; `{ext2}`.
- Cette question n'est évaluée que par le formulaire (`q_intrusion_typed` et `q_intrusion`,
  1 point par réponse).
""": """
**Solution.** Nothing to configure on `r6`. With the route, `ext2` sends `r6` a packet destined
to `{srv6}`; `r6` routes it to `lan6` (no `nat` rule fits it, and there is no filter); the
reply of `srv6` belongs to a connection already tracked: the `masquerade` rule does not concern
it, it goes back as it is. `curl` returns `SERVER=intranet`, `SERVER_IP={srv6}`,
`CLIENT_IP={ext2}`, and the `ping` succeeds. Only the fact that `{lan}` is not routed on the
Internet "protected" `srv6`; being on the right side of `r6` is enough to get round it.

- Answers: `intranet`; `{ext2}`.
- This question is only graded through the form (`q_intrusion_typed` and `q_intrusion`,
  1 point per answer).
""",
    "un voisin qui s'ajoute une route : le serveur qui lui répond": "a neighbour who adds a route for itself: the server that answers it",
    "le service interne voit ce voisin sous sa propre adresse : rien n'a été traduit":
        "the internal service sees this neighbour under its own address: nothing was translated",
    "Filtrer ce qui traverse le routeur": "Filtering what crosses the router",
    """
Sur `r6`, **sans toucher à la table `ip nat`**, créez une table `ip filter` et une chaîne de base
`forward` de type `filter` (priorité `filter`) dont la **politique est `drop`** (section
@@ref:filter-rules@@), avec les règles qui acceptent :

**(a)** les paquets des connexions déjà établies, ou liées à elles (`ct state`) ;

**(b)** les nouvelles connexions qui **sortent** : entrées par `eth0`, sorties par `eth1` ;

**(c)** le service publié : les connexions que la règle `dnat` a traduites (`ct status dnat`) ou,
ce qui revient au même ici, celles qui vont à l'adresse et au port que la chaîne `forward` **voit**
pour ce service (section @@ref:what-forward-sees@@).

Vérifiez :

- depuis `ext2`, `curl -s -m 5 http://{srv6}:{intranet}/` et `ping -c 1 -W 2 {srv6}`
  n'aboutissent plus ;
- depuis `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` répond toujours ;
- depuis `srv6`, `curl -s -m 5 http://{ext1}:{svc}/` aussi.

Faites ces essais avec de **nouvelles** connexions : une connexion ou un `ping` commencés avant le
filtre restent acceptés, comme « établis ».
""": """
On `r6`, **without touching the `ip nat` table**, create an `ip filter` table and a base chain
`forward` of type `filter` (priority `filter`) whose **policy is `drop`** (section
@@ref:filter-rules@@), with the rules that accept:

**(a)** the packets of the connections already established, or related to them (`ct state`);

**(b)** the new connections that **go out**: coming in through `eth0`, going out through `eth1`;

**(c)** the published service: the connections that the `dnat` rule translated (`ct status dnat`)
or, which amounts to the same thing here, those that go to the address and port that the
`forward` chain **sees** for this service (section @@ref:what-forward-sees@@).

Check:

- from `ext2`, `curl -s -m 5 http://{srv6}:{intranet}/` and `ping -c 1 -W 2 {srv6}` no longer
  succeed;
- from `ext2`, `curl -s -m 5 http://{wan}:{fwd}/` still answers;
- from `srv6`, `curl -s -m 5 http://{ext1}:{svc}/` does too.

Make these tries with **new** connections: a connection or a `ping` started before the filter
remain accepted, as "established".
""",
    """
- Pour une connexion de `ext2` au port publié de `r6`, adresse de destination que voit la chaîne `forward` : @@{forward_daddr:[0-9.]+}@@
- Port de destination qu'elle voit pour cette connexion : @@{forward_dport:[0-9]+}@@
""": """
- For a connection from `ext2` to the published port of `r6`, destination address that the `forward` chain sees: @@{forward_daddr:[0-9.]+}@@
- Destination port it sees for this connection: @@{forward_dport:[0-9]+}@@
""",
    """
**Solution.** Sur `r6` : `nft add table {table}`, `{chain}` puis les trois règles, soit :

```
{conf}```

La chaîne `forward` voit les paquets après le DNAT (fait en `prerouting`) et avant le SNAT (fait
en `postrouting`) : pour le service publié, la destination `{srv6}`, port 80, et non `{wan}`, port
{fwd}. `iifname "eth1" ip daddr {srv6} tcp dport 80 accept` convient donc à la place de `ct status
dnat accept` (mais laisse aussi passer le voisin qui vise directement `{srv6}:80`).

Pièges : la politique `drop` sans la règle `ct state established,related accept` (plus aucune
réponse ne passe) ; ouvrir le port {fwd} dans le filtre (la chaîne `forward` ne le voit jamais) ;
`nft flush ruleset` ou un fichier qui ne reprend pas la table `ip nat` donnée.

- Réponses : `{srv6}` ; 80.
- L'évaluation : `forward_policy` (2 points : `nft -j list ruleset` de `r6` montre une chaîne de
  base de type `filter` accrochée à `forward` dont la politique est `drop`), `intrusion_blocked`
  (5 points : depuis la copie de `ext2`, qui a la route, la connexion TCP au port {intranet} de
  `{srv6}` et le `ping` échouent, alors que la copie de `r6` joint ce service et qu'une connexion
  qui doit traverser `r6` aboutit : celle de `srv6` vers Internet ou celle du service publié ; une
  politique `drop` seule n'y suffit donc pas), puis, comptés
  seulement quand l'intrusion est bloquée, `lan_out` (3 points : depuis la copie de `srv6`, `curl`
  vers `http://{ext1}:{svc}/` répond) et `published_kept` (4 points : depuis la copie de `ext2`,
  `curl` vers `http://{wan}:{fwd}/` renvoie `SERVER=srv6`) ; et le formulaire `q_forward` (1 point
  par réponse).
""": """
**Solution.** On `r6`: `nft add table {table}`, `{chain}` then the three rules, that is:

```
{conf}```

The `forward` chain sees the packets after DNAT (done in `prerouting`) and before SNAT (done in
`postrouting`): for the published service, the destination `{srv6}`, port 80, and not `{wan}`,
port {fwd}. `iifname "eth1" ip daddr {srv6} tcp dport 80 accept` therefore works instead of `ct
status dnat accept` (but it also lets through the neighbour who aims directly at `{srv6}:80`).

Pitfalls: the `drop` policy without the rule `ct state established,related accept` (no reply
gets through any more); opening port {fwd} in the filter (the `forward` chain never sees it);
`nft flush ruleset` or a file that does not include the given `ip nat` table.

- Answers: `{srv6}`; 80.
- The evaluation: `forward_policy` (2 points: `nft -j list ruleset` of `r6` shows a base chain
  of type `filter` attached to `forward` whose policy is `drop`), `intrusion_blocked`
  (5 points: from the copy of `ext2`, which has the route, the TCP connection to port {intranet}
  of `{srv6}` and the `ping` fail, whereas the copy of `r6` reaches this service and a connection
  that must cross `r6` gets through: the one of `srv6` to the Internet or the one of the published
  service; a bare `drop` policy is therefore not enough), then, counted
  only when the intrusion is blocked, `lan_out` (3 points: from the copy of `srv6`, `curl`
  to `http://{ext1}:{svc}/` answers) and `published_kept` (4 points: from the copy of `ext2`,
  `curl` to `http://{wan}:{fwd}/` returns `SERVER=srv6`); and the form `q_forward` (1 point
  per answer).
""",
    "une chaîne forward de type filter dont la politique est drop": "a forward chain of type filter whose policy is drop",
    "le voisin qui a une route n'atteint plus le service interne de srv6, ni son ping (compté quand une "
    "connexion qui doit traverser r6 passe)":
        "the neighbour with a route no longer reaches the internal service of srv6, and its ping fails (counted when "
        "a connection that must cross r6 gets through)",
    "Partie 1 : le fichier de référence de r1 et les formulaires": "Part 1: the reference file of r1 and the forms",
    "Partie 2 : le fichier de référence de r2 et le formulaire": "Part 2: the reference file of r2 and the form",
    "Partie 3 : le fichier de référence de r3 et les formulaires": "Part 3: the reference file of r3 and the forms",
    "Partie 4 : le fichier de référence de r4 et le formulaire": "Part 4: the reference file of r4 and the form",
    "Partie 5 : le fichier de référence de r5 et les formulaires": "Part 5: the reference file of r5 and the forms",
    "Partie 6 : le fichier de référence de r6 et les formulaires": "Part 6: the reference file of r6 and the forms",
    "Toutes les parties : le fichier de référence de chaque routeur et les formulaires":
        "Every part: the reference file of each router and the forms",
    "srv6 accède toujours à Internet (compté une fois l'intrusion bloquée)": "srv6 still accesses the Internet (counted once the intrusion is blocked)",
    "le service publié répond toujours à Internet (compté une fois l'intrusion bloquée)": "the published service still answers the Internet (counted once the intrusion is blocked)",
    "ce que voit la chaîne forward pour le service publié : adresse et port de destination": "what the forward chain sees for the published service: destination address and port",
    """
**Indice 1.** Le cours donne tout dans l'ordre : les chaînes `nat` (section @@ref:nat-hooks@@), la
règle (sections @@ref:masquerade@@ et @@ref:snat-scope@@), ce que l'on observe (section
@@ref:capture@@). Les règles de `r1` s'écrivent dans son fichier `/etc/nftables.conf`, ou en
commandes `nft` (section @@ref:nft-cli@@).
""": """
**Hint 1.** The course gives everything in order: the `nat` chains (section @@ref:nat-hooks@@), the
rule (sections @@ref:masquerade@@ and @@ref:snat-scope@@), what you observe (section
@@ref:capture@@). The rules of `r1` are written in its file `/etc/nftables.conf`, or as `nft`
commands (section @@ref:nft-cli@@).
""",
    """
**Indice 2.** Une seule des trois questions demande des règles :

- question 1.1 : ne configurez rien, observez ce qui manque sans traduction ;
- question 1.2 : une table, une chaîne, une règle, sur `r1` seulement. `pc1` a déjà sa route par
  défaut, et `ext1` n'a besoin de rien ;
- question 1.3 : la règle en place, observez la même requête des deux côtés de `r1`.

À chaque essai, une nouvelle requête depuis `pc1`, et `nft list ruleset` sur `r1` pour voir ce qui
est vraiment chargé.
""": """
**Hint 2.** Only one of the three questions asks for rules:

- question 1.1: configure nothing, observe what is missing without translation;
- question 1.2: one table, one chain, one rule, on `r1` only. `pc1` already has its default route,
  and `ext1` needs nothing;
- question 1.3: with the rule in place, observe the same request on both sides of `r1`.

For each try, a new request from `pc1`, and `nft list ruleset` on `r1` to see what is really
loaded.
""",
    """
**Indice 3.** Tout ce que `r1` doit contenir à la fin de la partie, dans `table {table}` :

- une chaîne `postrouting` : `{chain}` ;
- une règle dans cette chaîne : `{rule}`.
""": """
**Hint 3.** All that `r1` must hold at the end of the part, in `table {table}`:

- one chain `postrouting`: `{chain}`;
- one rule in this chain: `{rule}`.
""",
    """
**Indice 1.** Lisez la section @@ref:why@@ (pourquoi une adresse privée ne reçoit pas de réponse
d'Internet) et la section @@ref:capture@@ (`tcpdump`). Il n'y a rien à configurer.
""": """
**Hint 1.** Read section @@ref:why@@ (why a private address gets no answer from the Internet) and
section @@ref:capture@@ (`tcpdump`). There is nothing to configure.
""",
    """
**Indice 2.** Lancez la capture **avant** le `curl`, dans un autre terminal : `tcpdump` ne montre pas
ce qui est déjà passé.

- Une ligne de capture se lit `IP source.port > destination.port: Flags [...]` : `[S]` est une
  demande de connexion, `[S.]` la réponse à cette demande.
- Une demande qui revient plusieurs fois, à l'identique, est une demande restée sans réponse.
- Dans `ip route`, une adresse n'est joignable que si une ligne contient son réseau, ou s'il y a
  une ligne `default`.
""": """
**Hint 2.** Start the capture **before** the `curl`, in another terminal: `tcpdump` does not show
what has already gone by.

- A capture line reads `IP source.port > destination.port: Flags [...]`: `[S]` is a connection
  request, `[S.]` the reply to this request.
- A request that comes back several times, unchanged, is a request left without a reply.
- In `ip route`, an address can only be reached if a line contains its network, or if there is a
  `default` line.
""",
    """
**Indice 3.** Dans l'ordre :

1. sur `ext1` : `tcpdump -n -i eth0 tcp port {svc}` ;
2. sur `pc1` : `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"` (attendez la fin de la
   commande) ;
3. dans la capture, la ligne `IP … > {ext1}.{svc}: Flags [S]` donne, avant le `>`, l'adresse et le
   port du client ; cherchez une ligne `IP {ext1}.{svc} > …` ;
4. sur `ext1`, `ip route` : cherchez `{lan}`, puis une ligne `default`.
""": """
**Hint 3.** In order:

1. on `ext1`: `tcpdump -n -i eth0 tcp port {svc}`;
2. on `pc1`: `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"` (wait for the end of the
   command);
3. in the capture, the line `IP … > {ext1}.{svc}: Flags [S]` gives, before the `>`, the address and
   the port of the client; look for a line `IP {ext1}.{svc} > …`;
4. on `ext1`, `ip route`: look for `{lan}`, then for a `default` line.
""",
    """
**Indice 1.** L'adresse source est dans la capture de `ext1`, avant le `>` : les quatre premiers
nombres, sans le port qui les suit. Le code est le nombre qu'affiche la dernière ligne du terminal
de `pc1`, une fois la commande terminée.
""": """
**Hint 1.** The source address is in the capture of `ext1`, before the `>`: the first four numbers,
without the port that follows them. The code is the number on the last line of the terminal of
`pc1`, once the command has ended.
""",
    """
**Indice 1.** La table et la chaîne : section @@ref:nat-table@@. La règle : section
@@ref:masquerade@@, et la section @@ref:snat-scope@@ pour ses critères. Dans un fichier, tout va dans
`/etc/nftables.conf` de `r1`, à la place du squelette Debian.
""": """
**Hint 1.** The table and the chain: section @@ref:nat-table@@. The rule: section
@@ref:masquerade@@, and section @@ref:snat-scope@@ for its matches. In a file, everything goes into
`/etc/nftables.conf` of `r1`, in place of the Debian skeleton.
""",
    """
**Indice 2.** Une règle se lit de gauche à droite : d'où vient le paquet (`ip saddr`, un réseau), par
où il sort (`oifname`), puis l'action. En ligne de commande, entourez d'apostrophes ce qui suit
`nft`.

- `Error: Could not process rule: Operation not supported` : la chaîne n'est pas de type `nat`, ou
  pas accrochée à `postrouting`.
- `pc1` n'a toujours pas de réponse : la règle ne convient pas au paquet. Ajoutez `counter` juste
  avant `masquerade` et refaites la requête : un compteur resté à 0 désigne un critère faux,
  souvent l'interface (`eth1` est celle d'Internet).
- `pc1` a sa réponse, mais il voit `ext2` sous l'adresse de `r1` : il manque un critère, la règle
  traduit aussi ce qui entre.
""": """
**Hint 2.** A rule reads from left to right: where the packet comes from (`ip saddr`, a network),
where it leaves (`oifname`), then the action. On the command line, put what follows `nft` between
single quotes.

- `Error: Could not process rule: Operation not supported`: the chain is not of type `nat`, or not
  attached to `postrouting`.
- `pc1` still has no answer: the rule does not fit the packet. Add `counter` right before
  `masquerade` and make the request again: a counter still at 0 points to a wrong match, often the
  interface (`eth1` is the one of the Internet).
- `pc1` has its answer, but it sees `ext2` under the address of `r1`: a match is missing, the rule
  also translates what comes in.
""",
    """
**Indice 3.** Sur `r1` :

```
nft add table {table}
{chain}
{rule}
```

Puis, sur `pc1`, `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.
""": """
**Hint 3.** On `r1`:

```
nft add table {table}
{chain}
{rule}
```

Then, on `pc1`, `curl -s -m 5 http://{ext1}:{svc}/ ; echo "code $?"`.
""",
    """
**Indice 1.** Lisez la section @@ref:capture@@ (ce que montre chaque côté d'un routeur) et, pour
l'étape (c), les sections @@ref:first-packet@@ et @@ref:tuples@@. Il n'y a rien à configurer.
""": """
**Hint 1.** Read section @@ref:capture@@ (what each side of a router shows) and, for step (c),
sections @@ref:first-packet@@ and @@ref:tuples@@. There is nothing to configure.
""",
    """
**Indice 2.** Lancez les deux captures avant la requête. Dans chacune, le premier paquet de la
connexion est la première ligne `Flags [S]` : les deux lignes vont vers la même destination, seule
une adresse change de l'une à l'autre. Le port du client, en général le même des deux côtés, aide à
les apparier.

Pour l'étape (c), relisez ce que vous avez écrit : `nft list ruleset` sur `r1` montre toutes vos
règles. Puis `conntrack -L` sur `r1` montre, pour chaque connexion, le sens aller et le sens retour.
""": """
**Hint 2.** Start both captures before the request. In each of them, the first packet of the
connection is the first line with `Flags [S]`: both lines go to the same destination, only one
address changes from one to the other. The port of the client, usually the same on both sides,
helps to match them.

For step (c), read again what you wrote: `nft list ruleset` on `r1` shows all your rules. Then
`conntrack -L` on `r1` shows, for each connection, the original way and the way back.
""",
    """
**Indice 3.** Dans trois terminaux :

1. sur `r1` : `tcpdump -n -i eth0 tcp port {svc}` ;
2. sur `r1` : `tcpdump -n -i eth1 tcp port {svc}` ;
3. sur `pc1` : `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=`.

Dans chaque capture, lisez la ligne `IP … > {ext1}.{svc}: Flags [S]` : l'adresse source est avant le
`>`. Enfin, sur `r1` : `nft list table {table}` (y a-t-il une règle pour ce qui revient de `ext1` ?)
et `conntrack -L` (dans la seconde moitié de la ligne, `dst=` est l'adresse où `r1` attend les
réponses).
""": """
**Hint 3.** In three terminals:

1. on `r1`: `tcpdump -n -i eth0 tcp port {svc}`;
2. on `r1`: `tcpdump -n -i eth1 tcp port {svc}`;
3. on `pc1`: `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=`.

In each capture, read the line `IP … > {ext1}.{svc}: Flags [S]`: the source address is before the
`>`. Finally, on `r1`: `nft list table {table}` (is there a rule for what comes back from `ext1`?)
and `conntrack -L` (in the second half of the line, `dst=` is the address where `r1` expects the
replies).
""",
    """
**Indice 1.** `CLIENT_IP=` se lit sur `pc1`, dans la réponse du `curl` ; les deux adresses source,
dans les deux captures de `r1`, avant le `>` de la première ligne `Flags [S]`, sans le port. Pour la
dernière réponse, comparez les choix à la liste de vos règles (`nft list ruleset` sur `r1`).
""": """
**Hint 1.** `CLIENT_IP=` is read on `pc1`, in the answer to the `curl`; the two source addresses, in
the two captures of `r1`, before the `>` of the first line with `Flags [S]`, without the port. For
the last answer, compare the choices with the list of your rules (`nft list ruleset` on `r1`).
""",
    """
**Indice 1.** La section @@ref:static-nat@@ traite exactement ce cas, dans les deux sens. L'ordre des
règles d'une chaîne : section @@ref:nat-rules@@. Le fichier `/etc/nftables.conf` de `r2` contient déjà
la règle donnée.
""": """
**Hint 1.** Section @@ref:static-nat@@ covers exactly this case, in both directions. The order of the
rules of a chain: section @@ref:nat-rules@@. The file `/etc/nftables.conf` of `r2` already holds the
given rule.
""",
    """
**Indice 2.** Une traduction par sens, donc deux règles dans deux chaînes :

- ce qui **entre** (question 2.1) : une règle `dnat`, dans une chaîne `prerouting` à créer ;
- ce qui **sort** (question 2.2) : une règle `snat`, dans la chaîne `postrouting` qui existe déjà. Là,
  sa place par rapport à la règle donnée compte.

Gardez la table et la chaîne données. Essayez chaque sens depuis l'autre bout : de `ext2` vers
`{public2}` pour ce qui entre, de `srv2` **et** de `pc2` vers `ext1` pour ce qui sort.
""": """
**Hint 2.** One translation per direction, hence two rules in two chains:

- what **comes in** (question 2.1): a `dnat` rule, in a `prerouting` chain to create;
- what **goes out** (question 2.2): a `snat` rule, in the `postrouting` chain that already exists.
  There, its place relative to the given rule matters.

Keep the given table and chain. Try each direction from the other end: from `ext2` towards
`{public2}` for what comes in, from `srv2` **and** from `pc2` towards `ext1` for what goes out.
""",
    """
**Indice 3.** Tout ce qu'il faut ajouter à `table {table}` de `r2`, à la fin de la partie :

- une chaîne `prerouting` (`{chain}`) avec la règle `{static_in}` ;
- dans la chaîne `postrouting`, **avant** la règle `masquerade` donnée : `{static_out}`.
""": """
**Hint 3.** All that must be added to `table {table}` of `r2`, at the end of the part:

- a `prerouting` chain (`{chain}`) with the rule `{static_in}`;
- in the `postrouting` chain, **before** the given `masquerade` rule: `{static_out}`.
""",
    """
**Indice 1.** La règle : sections @@ref:dnat-to@@ (le premier tableau) et @@ref:static-nat@@. Le hook :
section @@ref:nat-hooks@@.
""": """
**Hint 1.** The rule: sections @@ref:dnat-to@@ (the first table) and @@ref:static-nat@@. The hook:
section @@ref:nat-hooks@@.
""",
    """
**Indice 2.** Deux commandes : la chaîne, puis la règle ; la table `ip nat` existe déjà. La règle n'a
qu'un critère, l'adresse visée, et une action : ni interface, ni protocole, ni port.

- `Error: Could not process rule: Operation not supported` : la règle est dans la chaîne
  `postrouting`, où `dnat` est refusé.
- Le `ping` dit qui répond : `ttl=64`, la machine d'à côté (`r2`) ; un de moins par routeur
  traversé.
- Avec `iifname "eth1"` à la place de `ip daddr`, tout ce qui arrive d'Internet irait à `srv2`, même
  ce qui vise l'adresse principale de `r2`.
""": """
**Hint 2.** Two commands: the chain, then the rule; the table `ip nat` already exists. The rule has
only one match, the address aimed at, and one action: no interface, no protocol, no port.

- `Error: Could not process rule: Operation not supported`: the rule is in the `postrouting` chain,
  where `dnat` is refused.
- The `ping` tells who answers: `ttl=64`, the machine next door (`r2`); one less per router crossed.
- With `iifname "eth1"` in place of `ip daddr`, everything that arrives from the Internet would go
  to `srv2`, even what aims at the primary address of `r2`.
""",
    """
**Indice 3.** Sur `r2` :

```
{chain}
{rule}
```

Puis, sur `ext2`, `curl -s -m 5 http://{public2}/` et `ping -c 1 {public2}`.
""": """
**Hint 3.** On `r2`:

```
{chain}
{rule}
```

Then, on `ext2`, `curl -s -m 5 http://{public2}/` and `ping -c 1 {public2}`.
""",
    """
**Indice 1.** La règle : section @@ref:snat-to@@. L'ordre : section @@ref:nat-rules@@. Supprimer une règle
par son handle et en placer une en tête : section @@ref:nft-cli@@.
""": """
**Hint 1.** The rule: section @@ref:snat-to@@. The order: section @@ref:nat-rules@@. Deleting a rule by
its handle and placing one at the head: section @@ref:nft-cli@@.
""",
    """
**Indice 2.** La règle a deux critères, comme la règle `masquerade` donnée, mais pour une seule machine
au lieu d'un réseau ; son action écrit l'adresse.

- `nft -a list chain ip nat postrouting` affiche chaque règle avec `# handle N` : c'est ce nombre
  que demande `nft delete rule`.
- `nft insert rule` sans supprimer la première laisse la règle en double : sans danger, mais inutile.
- Refaites une requête après chaque changement, depuis `srv2` **et** depuis `pc2`. Si `pc2` sort lui
  aussi sous la seconde adresse, il manque le critère `ip saddr`.
- N'ajoutez pas une seconde chaîne `postrouting` : placée après celle qui existe, elle ne décide de
  rien.
""": """
**Hint 2.** The rule has two matches, like the given `masquerade` rule, but for a single machine
instead of a network; its action writes the address.

- `nft -a list chain ip nat postrouting` shows each rule with `# handle N`: this is the number that
  `nft delete rule` asks for.
- `nft insert rule` without deleting the first one leaves the rule twice: harmless, but useless.
- Make a new request after each change, from `srv2` **and** from `pc2`. If `pc2` also goes out under
  the second address, the `ip saddr` match is missing.
- Do not add a second `postrouting` chain: placed after the one that exists, it decides nothing.
""",
    """
**Indice 3.** Sur `r2`, l'étape (b), puis l'étape (c), où `N` est le nombre affiché après `# handle` sur
la ligne de la règle `snat` :

```
{append}
nft -a list chain {table} postrouting
nft delete rule {table} postrouting handle N
{insert}
```

Entre les deux, et à la fin : `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=` depuis `srv2`,
puis depuis `pc2`.
""": """
**Hint 3.** On `r2`, step (b), then step (c), where `N` is the number shown after `# handle` on the
line of the `snat` rule:

```
{append}
nft -a list chain {table} postrouting
nft delete rule {table} postrouting handle N
{insert}
```

In between, and at the end: `curl -s -m 5 http://{ext1}:{svc}/ | grep CLIENT_IP=` from `srv2`, then
from `pc2`.
""",
    """
**Indice 1.** Les trois valeurs sont la ligne `CLIENT_IP=` de la réponse de `ext1`, lue sur la machine
qui lance le `curl`. Pour la première, la règle `snat` doit être sur la dernière ligne de la chaîne ;
pour les deux autres, sur la première (`nft list ruleset` sur `r2`).
""": """
**Hint 1.** The three values are the `CLIENT_IP=` line of the answer of `ext1`, read on the machine that
runs the `curl`. For the first one, the `snat` rule must be on the last line of the chain; for the
two others, on the first (`nft list ruleset` on `r2`).
""",
    """
**Indice 1.** Chaque question a sa section : @@ref:dnat-to@@ pour un client d'Internet,
@@ref:nat-output@@ pour `r3` lui-même, @@ref:hairpin@@ pour une machine de `lan3`. Le tableau de la
section @@ref:pitfalls@@ aide quand une requête échoue.
""": """
**Hint 1.** Each question has its section: @@ref:dnat-to@@ for an Internet client, @@ref:nat-output@@
for `r3` itself, @@ref:hairpin@@ for a machine of `lan3`. The table of section @@ref:pitfalls@@ helps
when a request fails.
""",
    """
**Indice 2.** La traduction est toujours la même (vers le port 80 de `web3`) ; ce qui change est le
chemin du premier paquet dans `r3` :

- d'Internet : il arrive par `eth1` et passe par `prerouting` ;
- de `r3` lui-même : il n'arrive de nulle part et passe par `output` ;
- de `lan3` : il arrive par `eth0` et passe par `prerouting`, mais la réponse de `web3` doit aussi
  être forcée à repasser par `r3`, ce qui demande une seconde traduction, en `postrouting`.

Un critère sur l'adresse visée (`ip daddr`) convient aux trois cas ; `iifname "eth1"`, au premier
seulement. Une question faite, vérifiez que les précédentes fonctionnent toujours.
""": """
**Hint 2.** The translation is always the same (towards port 80 of `web3`); what changes is the path of
the first packet in `r3`:

- from the Internet: it arrives through `eth1` and goes through `prerouting`;
- from `r3` itself: it arrives from nowhere and goes through `output`;
- from `lan3`: it arrives through `eth0` and goes through `prerouting`, but the reply of `web3` must
  also be forced to come back through `r3`, which asks for a second translation, in `postrouting`.

A match on the address aimed at (`ip daddr`) fits the three cases; `iifname "eth1"`, the first one
only. Once a question is done, check that the previous ones still work.
""",
    """
**Indice 3.** Tout ce que `table {table}` de `r3` doit contenir à la fin de la partie :

- une chaîne `prerouting` (`{prerouting}`) et une chaîne `output` (`{output}`), avec la même règle :
  `{forward}` ;
- une chaîne `postrouting` (`{postrouting}`) avec la règle `{hairpin}`.
""": """
**Hint 3.** All that `table {table}` of `r3` must hold at the end of the part:

- a `prerouting` chain (`{prerouting}`) and an `output` chain (`{output}`), with the same rule:
  `{forward}`;
- a `postrouting` chain (`{postrouting}`) with the rule `{hairpin}`.
""",
    """
**Indice 1.** La règle : section @@ref:dnat-to@@. Le chemin de la réponse : section @@ref:return-path@@. Ce
que dit la réponse du serveur : section @@ref:test-servers@@.
""": """
**Hint 1.** The rule: section @@ref:dnat-to@@. The path of the reply: section @@ref:return-path@@. What the
answer of the server says: section @@ref:test-servers@@.
""",
    """
**Indice 2.** Deux critères (l'interface d'arrivée, le port TCP visé), puis l'action avec l'adresse
**et** le port du serveur.

- `transport protocol mapping is only valid after transport protocol match` : la règle donne un port
  sans avoir dit `tcp dport`.
- Un échec immédiat (`code 7`) après avoir écrit la règle : elle ne convient pas au paquet
  (`iifname`, `tcp dport`), ou elle garde le port {fwd}, sur lequel rien n'écoute dans `web3`.
- Essayez depuis `ext2`, pas depuis `pc3` ni depuis `r3` : cette règle ne les concerne pas.
- Pour le chemin de la réponse, `ip route` sur `web3`.
""": """
**Hint 2.** Two matches (the incoming interface, the TCP port aimed at), then the action with the
address **and** the port of the server.

- `transport protocol mapping is only valid after transport protocol match`: the rule gives a port
  without having said `tcp dport`.
- An immediate failure (`code 7`) once the rule is written: it does not fit the packet (`iifname`,
  `tcp dport`), or it keeps port {fwd}, on which nothing listens in `web3`.
- Try from `ext2`, not from `pc3` nor from `r3`: this rule does not concern them.
- For the path of the reply, `ip route` on `web3`.
""",
    """
**Indice 3.** Sur `r3` :

```
nft add table {table}
{chain}
{rule}
```

Puis, sur `ext2`, `curl -s -m 5 http://{wan}:{fwd}/`.
""": """
**Hint 3.** On `r3`:

```
nft add table {table}
{chain}
{rule}
```

Then, on `ext2`, `curl -s -m 5 http://{wan}:{fwd}/`.
""",
    """
**Indice 1.** Les deux valeurs sont dans la réponse affichée sur `ext2` à l'étape (c), une fois la règle
en place : la ligne `SERVER_IP=` (l'adresse où la connexion est arrivée) et la ligne `CLIENT_IP=` (le
client tel que le serveur le voit).
""": """
**Hint 1.** Both values are in the answer printed on `ext2` at step (c), once the rule is in place: the
`SERVER_IP=` line (the address where the connection arrived) and the `CLIENT_IP=` line (the client as
the server sees it).
""",
    """
**Indice 1.** Lisez la section @@ref:nat-output@@ ; la section @@ref:hooks@@ montre par quels hooks passe un
paquet que la machine émet.
""": """
**Hint 1.** Read section @@ref:nat-output@@; section @@ref:hooks@@ shows which hooks a packet sent by the
machine goes through.
""",
    """
**Indice 2.** Une chaîne de plus dans la même table, et la même traduction qu'à la question
précédente ; seuls le hook de la chaîne et le premier critère changent.

- Pas d'`iifname` dans cette chaîne : un paquet que `r3` émet n'est arrivé par aucune interface, la
  règle ne lui conviendrait jamais (`code 7`).
- Gardez la chaîne `prerouting` : elle sert toujours aux clients d'Internet.
- `nft list ruleset` affiche la priorité `-100` sous son nom, `dstnat`.
""": """
**Hint 2.** One more chain in the same table, and the same translation as in the previous question;
only the hook of the chain and the first match change.

- No `iifname` in this chain: a packet that `r3` sends has not arrived through any interface, the
  rule would never fit it (`code 7`).
- Keep the `prerouting` chain: it still serves the Internet clients.
- `nft list ruleset` shows the priority `-100` under its name, `dstnat`.
""",
    """
**Indice 3.** Sur `r3` :

```
{chain}
{rule}
curl -s -m 5 http://{wan}:{fwd}/
```
""": """
**Hint 3.** On `r3`:

```
{chain}
{rule}
curl -s -m 5 http://{wan}:{fwd}/
```
""",
    """
**Indice 1.** Tout est dans la section @@ref:hairpin@@ : les deux obstacles, puis le remède. Pour lire la
capture : section @@ref:capture@@.
""": """
**Hint 1.** Everything is in section @@ref:hairpin@@: the two obstacles, then the remedy. To read the
capture: section @@ref:capture@@.
""",
    """
**Indice 2.** Un obstacle après l'autre :

- passer de `code 7` à `code 28` à l'étape (c) est un progrès : la requête atteint `web3`, c'est la
  réponse qui ne convient pas à `pc3` ;
- la règle de l'étape (d) est lue **après** la traduction de la destination : elle nomme l'adresse
  et le port de `web3`, pas ceux de `r3` ;
- ces connexions entrent et sortent par `eth0` : pas d'`oifname "eth1"` ici ;
- sans `ip saddr {lan}`, les clients d'Internet seraient traduits eux aussi : `CLIENT_IP=` le montre
  depuis `ext2`.
""": """
**Hint 2.** One obstacle after the other:

- going from `code 7` to `code 28` at step (c) is progress: the request reaches `web3`, it is the
  reply that does not suit `pc3`;
- the rule of step (d) is read **after** the translation of the destination: it names the address
  and the port of `web3`, not those of `r3`;
- these connections come in and go out through `eth0`: no `oifname "eth1"` here;
- without `ip saddr {lan}`, the Internet clients would be translated too: `CLIENT_IP=` shows it from
  `ext2`.
""",
    """
**Indice 3.** Sur `r3`, l'étape (b) :

```
nft flush chain {table} prerouting
{forward}
```

Faites alors la capture de l'étape (c) : dans la ligne `Flags [S.]`, l'adresse de l'émetteur est avant
le `>`. Puis l'étape (d) :

```
{chain}
{hairpin}
```

Depuis `pc3`, puis depuis `ext2` : `curl -s -m 5 http://{wan}:{fwd}/`.
""": """
**Hint 3.** On `r3`, step (b):

```
nft flush chain {table} prerouting
{forward}
```

Then make the capture of step (c): in the line with `Flags [S.]`, the address of the sender is before
the `>`. Then step (d):

```
{chain}
{hairpin}
```

From `pc3`, then from `ext2`: `curl -s -m 5 http://{wan}:{fwd}/`.
""",
    """
**Indice 1.** La première valeur est dans la capture de `pc3`, à l'étape (c), donc avant d'ajouter la
règle `masquerade` : l'adresse avant le `>` de la ligne `Flags [S.]`, sans le port. La seconde est la
ligne `CLIENT_IP=` de la réponse que `pc3` obtient à l'étape (d).
""": """
**Hint 1.** The first value is in the capture of `pc3`, at step (c), so before the `masquerade` rule is
added: the address before the `>` of the line with `Flags [S.]`, without the port. The second one is
the `CLIENT_IP=` line of the answer that `pc3` gets at step (d).
""",
    """
**Indice 1.** Un dictionnaire dans une traduction : section @@ref:nat-maps@@. Le tourniquet : section
@@ref:numgen@@. Ce que cette répartition ne fait pas : section @@ref:lb-limits@@.
""": """
**Hint 1.** A map in a translation: section @@ref:nat-maps@@. The round robin: section @@ref:numgen@@. What
this balancing does not do: section @@ref:lb-limits@@.
""",
    """
**Indice 2.** Une seule règle à écrire, sur `r4`. Allez-y en deux temps : d'abord `dnat to` vers un
seul des deux serveurs, essayé depuis `ext2` ; puis remplacez l'adresse par l'expression `numgen …
map …`. Dans un fichier (`/etc/nftables.conf`), pas d'apostrophes : c'est le plus simple pour une
règle à accolades.

La règle en place, il reste à observer : qui répond, quel client les serveurs voient, et ce qui se
passe quand l'un d'eux ne répond plus.
""": """
**Hint 2.** Only one rule to write, on `r4`. Go in two steps: first `dnat to` towards one of the two
servers only, tried from `ext2`; then replace the address with the expression `numgen … map …`. In a
file (`/etc/nftables.conf`), no quotes: this is the simplest for a rule with braces.

With the rule in place, what is left is to observe: who answers, which client the servers see, and
what happens when one of them no longer answers.
""",
    """
**Indice 3.** Tout ce que `table {table}` de `r4` doit contenir : une chaîne `prerouting` (`{chain}`) avec
la règle `{rule}`.
""": """
**Hint 3.** All that `table {table}` of `r4` must hold: a `prerouting` chain (`{chain}`) with the rule
`{rule}`.
""",
    """
**Indice 1.** La règle : section @@ref:numgen@@. La panne d'un serveur : section @@ref:lb-limits@@. Pour
l'étape facultative : section @@ref:jhash@@.
""": """
**Hint 1.** The rule: section @@ref:numgen@@. The failure of a server: section @@ref:lb-limits@@. For the
optional step: section @@ref:jhash@@.
""",
    """
**Indice 2.** Les critères (`iifname`, `tcp dport`) viennent avant `dnat`. `numgen inc mod 2` donne 0
ou 1 : ce sont les deux clés du dictionnaire, chacune avec l'adresse d'un serveur, sans port.

- Deux règles `dnat` l'une après l'autre ne répartissent rien : la première décide pour toutes les
  connexions.
- `numgen random` mélange les réponses, mais n'est pas un tourniquet.
- Pour compter, ajoutez `| sort | uniq -c` après le `done` de la boucle.
- À l'étape (d), la boucle dure plus longtemps : chaque requête sans réponse attend 2 secondes.
  N'oubliez pas de supprimer ensuite la table `inet outage` sur `web4b`.
""": """
**Hint 2.** The matches (`iifname`, `tcp dport`) come before `dnat`. `numgen inc mod 2` gives 0 or 1:
these are the two keys of the map, each with the address of a server, without a port.

- Two `dnat` rules one after the other spread nothing: the first one decides for all the
  connections.
- `numgen random` mixes the answers, but is not a round robin.
- To count, add `| sort | uniq -c` after the `done` of the loop.
- At step (d), the loop takes longer: each request without an answer waits 2 seconds. Do not forget
  to delete the `inet outage` table on `web4b` afterwards.
""",
    """
**Indice 3.** Sur `r4` :

```
nft add table {table}
{chain}
{rule}
```

Pour compter, sur `ext2`, aux étapes (b) et (d) :

```
for i in 1 2 3 4 5 6 7 8; do
  curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout
done | sort | uniq -c
```

Chaque ligne affichée est un nombre suivi de ce qu'il compte.
""": """
**Hint 3.** On `r4`:

```
nft add table {table}
{chain}
{rule}
```

To count, on `ext2`, at steps (b) and (d):

```
for i in 1 2 3 4 5 6 7 8; do
  curl -s -m 2 http://{wan}/ | grep SERVER= || echo timeout
done | sort | uniq -c
```

Each line printed is a number followed by what it counts.
""",
    """
**Indice 1.** Les deux nombres se comptent sur `ext2`, dans ce qu'affiche la boucle : les lignes
`SERVER=web4a` à l'étape (b), les lignes `timeout` à l'étape (d), pendant que `web4b` est en panne.
`CLIENT_IP=` se lit dans une réponse entière (un `curl` sans `grep`), quand c'est `web4b` qui répond.
""": """
**Hint 1.** Both numbers are counted on `ext2`, in what the loop prints: the `SERVER=web4a` lines at step
(b), the `timeout` lines at step (d), while `web4b` is failing. `CLIENT_IP=` is read in a whole answer
(a `curl` without `grep`), when it is `web4b` that answers.
""",
    """
**Indice 1.** L'action `redirect` : section @@ref:redirect-to@@. Ce qu'est un proxy transparent : section
@@ref:transparent-proxy@@. Dispenser une machine de traduction : section @@ref:nat-rules@@.
""": """
**Hint 1.** The `redirect` action: section @@ref:redirect-to@@. What a transparent proxy is: section
@@ref:transparent-proxy@@. Exempting a machine from translation: section @@ref:nat-rules@@.
""",
    """
**Indice 2.** Une seule chaîne à ajouter à la table donnée, `prerouting`, et deux règles à la fin : la
redirection (question 5.1) et l'exception (question 5.2). La règle `masquerade` donnée reste telle
quelle : elle sert encore à `admin` et à tout ce qui n'est pas du HTTP.

Avant d'écrire la moindre règle, faites l'étape (a) de la question 5.1 : elle montre l'état de
départ. Ensuite, trois essais à chaque changement : `pc5`, `admin`, et `ext2` qui ne doit jamais
atteindre le proxy.
""": """
**Hint 2.** Only one chain to add to the given table, `prerouting`, and two rules at the end: the
redirection (question 5.1) and the exception (question 5.2). The given `masquerade` rule stays as it
is: it still serves `admin` and everything that is not HTTP.

Before writing any rule, do step (a) of question 5.1: it shows the starting state. Then, three tries
after each change: `pc5`, `admin`, and `ext2`, which must never reach the proxy.
""",
    """
**Indice 3.** Tout ce qu'il faut ajouter à `table {table}` de `r5`, à la fin de la partie : une chaîne
`prerouting` (`{chain}`) avec ces deux règles, dans cet ordre :

```
{exception}
{proxy}
```
""": """
**Hint 3.** All that must be added to `table {table}` of `r5`, at the end of the part: a `prerouting`
chain (`{chain}`) with these two rules, in this order:

```
{exception}
{proxy}
```
""",
    """
**Indice 1.** La règle : section @@ref:redirect-to@@. Le hook et ses critères : sections @@ref:nat-hooks@@ et
@@ref:nat-rules@@. Les champs de la réponse : section @@ref:test-servers@@.
""": """
**Hint 1.** The rule: section @@ref:redirect-to@@. The hook and its matches: sections @@ref:nat-hooks@@ and
@@ref:nat-rules@@. The fields of the answer: section @@ref:test-servers@@.
""",
    """
**Indice 2.** Faites et notez l'étape (a) avant d'écrire la règle. La règle a deux critères,
l'interface d'arrivée et le port TCP visé, et pas d'adresse de destination : elle doit valoir pour
tous les serveurs d'Internet. L'action ne donne qu'un port, précédé de `:`.

- `ext2` obtient une réponse du proxy en visant `{wan}` : il manque `iifname "eth0"`.
- `oifname` n'a pas de sens ici : en `prerouting`, le noyau ne sait pas encore par où le paquet
  sortira.
- `pc5` reçoit toujours la réponse de `ext1` : la règle n'est pas atteinte ; `nft list ruleset` sur
  `r5`, puis une nouvelle requête.
""": """
**Hint 2.** Do step (a) and note its result before writing the rule. The rule has two matches, the
incoming interface and the TCP port aimed at, and no destination address: it must hold for every
server of the Internet. The action only gives a port, preceded by `:`.

- `ext2` gets an answer from the proxy when it aims at `{wan}`: `iifname "eth0"` is missing.
- `oifname` has no meaning here: in `prerouting`, the kernel does not know yet through which
  interface the packet will leave.
- `pc5` still receives the answer of `ext1`: the rule is not reached; `nft list ruleset` on `r5`, then
  a new request.
""",
    """
**Indice 3.** Sur `pc5`, d'abord `curl -s -m 5 http://{ext1}/` (l'étape (a)). Puis, sur `r5` :

```
{chain}
{rule}
```

et la même requête depuis `pc5`.
""": """
**Hint 3.** On `pc5`, first `curl -s -m 5 http://{ext1}/` (step (a)). Then, on `r5`:

```
{chain}
{rule}
```

and the same request from `pc5`.
""",
    """
**Indice 1.** Les trois valeurs se lisent sur `pc5`. La première est dans la réponse d'**avant** la
règle ; si elle est déjà en place, videz la chaîne (`nft flush chain ip nat prerouting` sur `r5`),
refaites la requête, puis remettez la règle. Les deux autres sont les lignes `SERVER_IP=` et
`SERVER_PORT=` de la réponse d'après.
""": """
**Hint 1.** The three values are read on `pc5`. The first one is in the answer from **before** the rule; if
the rule is already in place, empty the chain (`nft flush chain ip nat prerouting` on `r5`), make the
request again, then put the rule back. The two others are the `SERVER_IP=` and `SERVER_PORT=` lines of
the answer from after.
""",
    """
**Indice 1.** La règle `accept` d'une chaîne `nat` et l'ordre des règles : section @@ref:nat-rules@@.
Déplacer une règle (`nft -a`, `delete`, `insert`) : section @@ref:nft-cli@@.
""": """
**Hint 1.** The `accept` rule of a `nat` chain and the order of the rules: section @@ref:nat-rules@@. Moving
a rule (`nft -a`, `delete`, `insert`): section @@ref:nft-cli@@.
""",
    """
**Indice 2.** La règle a les mêmes critères que la règle `redirect`, plus l'adresse source de `admin` ;
son action est `accept`, sans rien d'autre.

- Le handle à supprimer est celui de la règle `accept`, pas celui de `redirect`.
- Une nouvelle requête après chaque changement : une connexion garde la décision prise à son premier
  paquet.
- Essayez aussi `pc5` à la fin : s'il échappe lui aussi au proxy, il manque `ip saddr`.
- Une règle `accept` dans une chaîne de type `filter` ne dispense pas de traduction.
""": """
**Hint 2.** The rule has the same matches as the `redirect` rule, plus the source address of `admin`; its
action is `accept`, and nothing else.

- The handle to delete is that of the `accept` rule, not that of `redirect`.
- A new request after each change: a connection keeps the decision taken at its first packet.
- Also try `pc5` at the end: if it escapes the proxy too, `ip saddr` is missing.
- An `accept` rule in a chain of type `filter` does not exempt from translation.
""",
    """
**Indice 3.** Sur `r5`, l'étape (b), puis l'étape (c), où `N` est le nombre affiché après `# handle` sur
la ligne de la règle `accept` :

```
{append}
nft -a list chain {table} prerouting
nft delete rule {table} prerouting handle N
{insert}
```

Entre les deux, et à la fin : `curl -s -m 5 http://{ext1}/ | grep SERVER=` depuis `admin`, puis depuis
`pc5`.
""": """
**Hint 3.** On `r5`, step (b), then step (c), where `N` is the number shown after `# handle` on the line
of the `accept` rule:

```
{append}
nft -a list chain {table} prerouting
nft delete rule {table} prerouting handle N
{insert}
```

In between, and at the end: `curl -s -m 5 http://{ext1}/ | grep SERVER=` from `admin`, then from `pc5`.
""",
    """
**Indice 1.** Les deux valeurs sont la ligne `SERVER=` de la réponse affichée sur `admin` : la première
quand la règle `accept` est la dernière de la chaîne, la seconde quand elle est la première
(`nft list ruleset` sur `r5`).
""": """
**Hint 1.** Both values are the `SERVER=` line of the answer printed on `admin`: the first one when the
`accept` rule is the last of the chain, the second one when it is the first (`nft list ruleset` on
`r5`).
""",
    """
**Indice 1.** Pourquoi la traduction ne protège pas : section @@ref:not-a-firewall@@. Le filtre : sections
@@ref:what-forward-sees@@ et @@ref:filter-rules@@. Le fichier `/etc/nftables.conf` de `r6` contient déjà
la table `ip nat` donnée : ajoutez la nouvelle table à sa suite.
""": """
**Hint 1.** Why translation does not protect: section @@ref:not-a-firewall@@. The filter: sections
@@ref:what-forward-sees@@ and @@ref:filter-rules@@. The file `/etc/nftables.conf` of `r6` already holds the
given `ip nat` table: add the new table after it.
""",
    """
**Indice 2.** À la question 6.1, ne configurez rien sur `r6` : la route se met sur `ext2`, et elle doit
rester en place pour vérifier la question 6.2.

À la question 6.2, une politique `drop` seule bloque tout, les réponses comprises : écrivez la
politique et ses trois règles ensemble, dans le fichier, et chargez-les d'un bloc. Puis refaites
**quatre** essais : le service interne et le `ping` depuis `ext2` (ils doivent échouer), le service
publié depuis `ext2` et la sortie de `srv6` (ils doivent réussir).
""": """
**Hint 2.** In question 6.1, configure nothing on `r6`: the route goes on `ext2`, and it must stay in
place to check question 6.2.

In question 6.2, a `drop` policy alone blocks everything, the replies included: write the policy and
its three rules together, in the file, and load them in one go. Then make **four** tries: the internal
service and the `ping` from `ext2` (they must fail), the published service from `ext2` and the way out
of `srv6` (they must succeed).
""",
    """
**Indice 3.** Tout ce qu'il faut ajouter à `r6`, à côté de la table `ip nat` donnée : une table `{table}`
avec une chaîne `forward` (`{chain}`) et ces trois règles :

```
{rules}
```
""": """
**Hint 3.** All that must be added to `r6`, beside the given `ip nat` table: a table `{table}` with a
`forward` chain (`{chain}`) and these three rules:

```
{rules}
```
""",
    """
**Indice 1.** Lisez la section @@ref:not-a-firewall@@ ; les champs de la réponse sont expliqués à la
section @@ref:test-servers@@. Rien à configurer sur `r6`.
""": """
**Hint 1.** Read section @@ref:not-a-firewall@@; the fields of the answer are explained in section
@@ref:test-servers@@. Nothing to configure on `r6`.
""",
    """
**Indice 2.** Tout se passe sur `ext2`. Sans la route, il ne sait pas où envoyer un paquet pour
`{lan}` ; avec elle, il le confie à `r6`, qui le fait suivre. Vérifiez-la avec `ip route` avant le
`curl`, et gardez-la pour la question suivante.

La réponse, comme à chaque fois, dit qui a répondu et quel client il a vu : comparez cette adresse à
celles du tableau de la première question, et demandez-vous si une traduction a eu lieu.
""": """
**Hint 2.** Everything happens on `ext2`. Without the route, it does not know where to send a packet for
`{lan}`; with it, it hands the packet to `r6`, which forwards it. Check it with `ip route` before the
`curl`, and keep it for the next question.

The answer, as always, tells who answered and which client it saw: compare this address with those of
the table of the first question, and ask yourself whether a translation took place.
""",
    """
**Indice 3.** Sur `ext2` :

```
ip route add {lan} via {wan}
ip route
curl -s -m 5 http://{srv6}:{intranet}/
ping -c 1 {srv6}
```

Lisez les lignes `SERVER=` et `CLIENT_IP=` de la réponse.
""": """
**Hint 3.** On `ext2`:

```
ip route add {lan} via {wan}
ip route
curl -s -m 5 http://{srv6}:{intranet}/
ping -c 1 {srv6}
```

Read the `SERVER=` and `CLIENT_IP=` lines of the answer.
""",
    """
**Indice 1.** Les deux valeurs sont dans la réponse du `curl` lancé sur `ext2` vers l'adresse privée de
`srv6` (pas vers l'adresse publique de `r6`) : la ligne `SERVER=` et la ligne `CLIENT_IP=`.
""": """
**Hint 1.** Both values are in the answer to the `curl` run on `ext2` towards the private address of
`srv6` (not towards the public address of `r6`): the `SERVER=` line and the `CLIENT_IP=` line.
""",
    """
**Indice 1.** Le modèle est dans la section @@ref:filter-rules@@. L'adresse et le port que voit la chaîne
`forward` : section @@ref:what-forward-sees@@. Les états `established` et `related` : section
@@ref:ct-states@@.
""": """
**Hint 1.** The model is in section @@ref:filter-rules@@. The address and the port that the `forward` chain
sees: section @@ref:what-forward-sees@@. The states `established` and `related`: section
@@ref:ct-states@@.
""",
    """
**Indice 2.** Une règle par besoin, dans l'ordre (a), (b), (c), et la politique `drop` pour tout le
reste. Une règle de filtrage peut donner les deux interfaces, `iifname` et `oifname` : dans
`forward`, la route est déjà choisie.

- Plus rien ne passe : il manque la règle `ct state`, sans laquelle aucune réponse ne revient.
- `ext2` atteint encore le service interne : la politique n'est pas `drop`, ou une règle accepte tout
  ce qui entre par `eth1`.
- Le service publié ne répond plus : la règle (c) manque ou nomme une adresse ou un port que la chaîne
  ne voit pas, ou la table `ip nat` a disparu (`nft list ruleset`).
- Un `ping` lancé avant le filtre continue de passer : arrêtez-le et relancez-le.
""": """
**Hint 2.** One rule per need, in the order (a), (b), (c), and the `drop` policy for all the rest. A filter
rule can give both interfaces, `iifname` and `oifname`: in `forward`, the route is already chosen.

- Nothing goes through any more: the `ct state` rule is missing, without which no reply comes back.
- `ext2` still reaches the internal service: the policy is not `drop`, or a rule accepts everything
  that comes in through `eth1`.
- The published service no longer answers: rule (c) is missing or names an address or a port that the
  chain does not see, or the `ip nat` table is gone (`nft list ruleset`).
- A `ping` started before the filter keeps going through: stop it and start it again.
""",
    """
**Indice 3.** Sur `r6` :

```
nft add table {table}
{chain}
{rules}
```

Les essais sont ceux de l'énoncé : deux doivent échouer, deux doivent réussir.
""": """
**Hint 3.** On `r6`:

```
nft add table {table}
{chain}
{rules}
```

The tries are those of the question: two must fail, two must succeed.
""",
    """
**Indice 1.** La chaîne `forward` voit le paquet après la traduction de sa destination : l'adresse et le
port sont ceux où la connexion arrive vraiment. Ce sont les lignes `SERVER_IP=` et `SERVER_PORT=` de la
réponse au `curl` de `ext2` vers le service publié.
""": """
**Hint 1.** The `forward` chain sees the packet after the translation of its destination: the address and
the port are those where the connection really arrives. They are the `SERVER_IP=` and `SERVER_PORT=`
lines of the answer to the `curl` of `ext2` towards the published service.
""",
}}
