from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv4Interface
from typing import Dict

import utils
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_toc
from SRE.params import sre_docker_image
from grade_helpers import eval_tcp_server, test_dig
from ips import random_ipv4networks, random_ipv4s
from net_config import (
    NetConfigEntry,
    set_net_config_entry,
    set_sysctl,
    get_net_config_from_topology,
    set_ip_forward,
)
from state_helpers import set_nat_gateway

default_language = 'fr'
tr = make_tr(default_language)
title = no_tr("DNS 1")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
export_kathara_project = False
default_language = "fr"

LAB_ZONE = "lab.sysreseval"
BIND_ZONE = "enterprise.lan"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


class AttrDict(dict):
    """dict that also supports attribute access (d.foo ↔ d['foo'])."""

    __getattr__ = dict.__getitem__
    __setattr__ = dict.__setitem__
    __delattr__ = dict.__delitem__


# /etc/bind/db.local, the zone file the question of part 3 gives as a template.  The bind9 package
# of Debian 12 installed it; the one of Debian 13 does not (BIND's own `empty-zones` replaced the
# default zones of the package): `initial` writes it on ns2, as Debian 12 had it.
DB_LOCAL = """;
; BIND data file for local loopback interface
;
$TTL\t604800
@\tIN\tSOA\tlocalhost. root.localhost. (
\t\t\t      2\t\t; Serial
\t\t\t 604800\t\t; Refresh
\t\t\t  86400\t\t; Retry
\t\t\t2419200\t\t; Expire
\t\t\t 604800 )\t; Negative Cache TTL
;
@\tIN\tNS\tlocalhost.
@\tIN\tA\t127.0.0.1
@\tIN\tAAAA\t::1
"""


@dataclass(slots=True)
class Data(Data0):
    # part1: values served by unbound on gw (zone LAB_ZONE)
    # part3: values the student must put in the bind zone on ns2
    part1: dict = field(default_factory=AttrDict)
    part3: dict = field(default_factory=AttrDict)

    def __post_init__(self):
        # Call Data0.__post_init__ explicitly: @dataclass(slots=True) rebuilds
        # the class, breaking super() (which still binds to the pre-rebuild class).
        Data0.__post_init__(self)
        # Rewrap on reload — from_dict gives us plain dicts.
        if not isinstance(self.part1, AttrDict):
            self.part1 = AttrDict(self.part1)
        if not isinstance(self.part3, AttrDict):
            self.part3 = AttrDict(self.part3)

    @classmethod
    def generate(cls):
        data = cls()
        data.nets.net1, data.nets.net2 = random_ipv4networks(
            masks=[24, 24],
            from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")],
        )
        (
            data.ips.gw,
            data.ips.m1,
            data.ips.ns1,
            data.ips.ns2,
            data.ips.r1_net1,
            data.ips.h1,
        ) = random_ipv4s(data.nets.net1, 6)
        data.ips.r1_net2, data.ips.m2, data.ips.h2 = random_ipv4s(data.nets.net2, 3)

        # Use TEST-NET-3 (203.0.113.0/24) and TEST-NET-2 (198.51.100.0/24) for
        # records served by gw / ns2 — guaranteed not to collide with anything real.
        host1, host2 = random_ipv4s(IPv4Network("203.0.113.0/24"), 2)
        data.part1.host1_ip = str(host1.ip)
        data.part1.host2_ip = str(host2.ip)
        data.part1.mx_priority = 10
        data.part1.txt_secret = utils.random_password(20)

        www, mail = random_ipv4s(IPv4Network("198.51.100.0/24"), 2)
        data.part3.bind_www_ip = str(www.ip)
        data.part3.bind_mail_ip = str(mail.ip)
        data.part3.bind_mx_priority = 20
        data.part3.bind_txt_secret = utils.random_password(20)

        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "gw": {"bridged": True, "allow_connection": False, "color": "red"},
        "m1": {},
        "ns1": {
            "privileged": True,
            "entrypoint": "/sbin/init",
            "image": sre_docker_image("init13"),
            "color": "lightgreen",
        },
        "ns2": {
            "privileged": True,
            "entrypoint": "/sbin/init",
            "image": sre_docker_image("init13"),
            "color": "lightgreen",
        },
        "r1": {},
        "m2": {},
        # Hidden helpers used only by the auto-grader so the dig probes do not
        # depend on machines that students can reconfigure (resolv.conf, etc.).
        "h1": {"hidden": True},
        "h2": {"hidden": True},
    }
    _network_specs = {"net2": {"mode": "cable-hub"}}
    _topology = {
        "net1": {"gw": 0, "m1": 0, "ns1": 0, "ns2": 0, "r1": 0, "h1": 0},
        "net2": {"r1": 1, "m2": 0, "h2": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        d = self.data

        # static routes are obtained directly from topology:
        self.net_config = get_net_config_from_topology(net_scheme=self, gateway="gw")
        # default = IPv4Network("0.0.0.0/0")
        # self.net_config: Dict[str, NetConfigEntry] = {
        #     'gw': [([d.ips.gw], [(d.nets.net2, d.ips.r1_net1)])],
        #     'm1': [([d.ips.m1], [(default, d.ips.gw)])],
        #     'ns1': [([d.ips.ns1], [(default, d.ips.gw)])],
        #     'ns2': [([d.ips.ns2], [(default, d.ips.gw)])],
        #     'r1': [([d.ips.r1_net1], [(default, d.ips.gw)]),
        #            ([d.ips.r1_net2], [])],
        #     'm2': [([d.ips.m2], [(default, d.ips.r1_net2)])],
        #     'h1': [([d.ips.h1], [(default, d.ips.gw)])],
        #     'h2': [([d.ips.h2], [(default, d.ips.r1_net2)])],
        # }

        self.informations = (
                no_tr("##")
                + title
                + no_tr("##\n")
                + tr("\n**Sommaire**\n") + info_toc()
                + tr("""
## @@sec:intro@@ Introduction

Le **DNS** (*Domain Name System*) est le service qui traduit les **noms de
domaine** lisibles par un humain (par exemple `www.example.com`) en
**adresses IP** utilisables par les machines (`93.184.216.34`).

Au delà des adresses IP : il permet aussi
de publier toutes sortes d'informations associées à un nom de domaine. 

### Principaux types d'enregistrement

- **`A`** : adresse IPv4 d'un nom ;
- **`AAAA`** : adresse IPv6 d'un nom ;
- **`SOA`** (*Start of Authority*) : paramètres généraux de la zone —
  serveur primaire, adresse de l'administrateur, numéro de série et délais
  de rafraîchissement / nouvelle tentative / expiration / TTL négatif ; il
  y en a exactement un par zone ;
- **`NS`** : les serveurs de nom du domaine ;
- **`CNAME`** : *alias* — fait pointer un nom vers un autre nom canonique
  (un nom portant un `CNAME` ne peut posséder aucun autre enregistrement) ;
- **`DNAME`** : *alias de sous-arbre* — redirige d'un coup tout un
  sous-domaine vers un autre ;
- **`MX`** : nom des serveurs qui reçoivent le courrier du domaine (et
  leur priorité, plus petit = préféré) ;
- **`TXT`** : texte libre, utilisé notamment pour la politique anti-spam
  **SPF**, les signatures **DKIM**, la validation **DMARC**, ou la preuve
  de possession d'un domaine demandée par certains services (Google,
  Microsoft 365, Let's Encrypt en mode DNS-01, …) ;
- **`SRV`** : localisation d'un service (host + port), utilisé par exemple
  par SIP, XMPP, Active Directory, Minecraft… ;
- **`HTTPS`** / **`SVCB`** (*service binding*, RFC 9460) : paramètres de
  connexion à un service publiés dès la requête DNS — support de **HTTP/3**,
  port alternatif, et chiffrement du *ClientHello* (**ECH**) ; de plus en
  plus utilisé par les navigateurs ;
- **`CAA`** : liste des autorités de certification autorisées à émettre un
  certificat TLS pour le domaine ;
- **`TLSA`** (DANE) : empreinte du certificat TLS attendu pour un service ;
- **`SSHFP`** : empreinte de la clé publique SSH d'une machine ;
- **`DNSKEY`** / **`DS`** / **`RRSIG`** / **`NSEC`** (NSEC3) : enregistrements
  de **DNSSEC**, qui signent cryptographiquement la zone pour garantir
  l'authenticité et l'intégrité des réponses (voir plus bas) ;
- **`PTR`** : nom canonique associé à une adresse IP — résolution inverse
  (zone `…in-addr.arpa.`).

### Transport

Historiquement, le DNS fonctionne en **UDP/53** (cas général) et en
**TCP/53** (réponses volumineuses, transferts de zone). Une requête
typique tient dans un seul paquet UDP.

Pour éviter que les requêtes (et donc l'historique de navigation) ne
circulent en clair, des transports chiffrés ont été ajoutés :

- **DoT** — *DNS over TLS* (RFC 7858), port **TCP/853** ;
- **DoH** — *DNS over HTTPS* (RFC 8484), port **TCP/443**, indistinguable
  d'un trafic web classique ;
- **DoQ** — *DNS over QUIC* (RFC 9250), port **UDP/853**, équivalent à
  DoT mais sur QUIC (moins de latence, pas de blocage de tête de file).

Ces transports protègent la confidentialité et l'intégrité **entre le
client et son résolveur**, mais **ne sécurisent pas le contenu des
enregistrements** eux-mêmes (c'est le rôle de DNSSEC).

""")
                + tr("""## @@sec:namespace@@ Espace de noms hiérarchique

Les noms DNS forment un arbre lu **de droite à gauche**, séparé par des
points :

```
    .                           ← racine (point final)
    |
    com   fr   org   ...        ← TLD (Top-Level Domains)
    |
    example                     ← domaine de 2ᵉ niveau
    |
    www   mail   ns1            ← sous-domaines / hôtes
```

Un nom **pleinement qualifié** (FQDN) se termine par un point :
`www.example.com.`. À chaque niveau, un **serveur faisant autorité** gère
sa **zone** et délègue les sous-zones via des enregistrements **NS**.

### Format d'un nom de domaine

Chaque composant entre deux points est appelé un **label**. Le format est
défini à l'origine par les RFC 952 / 1035 (règle dite *LDH — Letters,
Digits, Hyphen*) :

- caractères autorisés : lettres **`a–z`**, chiffres **`0–9`** et **trait
  d'union** `-` ;
- un label ne peut **pas** commencer ni se terminer par `-` ;
- longueur d'un label : **1 à 63 octets** ;
- longueur totale du FQDN : **253 octets** maximum ;
- **insensible à la casse** : `Example.COM` ≡ `example.com`.

L'underscore `_` n'est pas autorisé dans un nom d'hôte au sens strict,
mais il est couramment utilisé dans des labels « techniques »
(par exemple `_sip._tcp.example.com` pour un enregistrement SRV,
`_dmarc.example.com` pour DMARC).

### Noms non-ASCII (IDN)

Le DNS « historique » ne transporte que de l'ASCII. Pour permettre les
domaines comprenant des caractères Unicode (accentués, idéogrammes,
cyrillique, arabe…), la norme **IDNA** (*Internationalized Domain Names
in Applications*, RFC 5890 et suivantes) définit un encodage réversible
appelé **Punycode** (RFC 3492). Chaque label non-ASCII est transformé en
une chaîne ASCII préfixée par **`xn--`**, par exemple :

| nom Unicode    | forme ASCII (Punycode) |
|----------------|------------------------|
| `café.fr`      | `xn--caf-dma.fr`       |
| `münchen.de`   | `xn--mnchen-3ya.de`    |
| `日本.jp`      | `xn--wgv71a.jp`        |

Les serveurs DNS ne voient que la forme `xn--…`. C'est le **client**
(navigateur, client mail…) qui convertit dans les deux sens. Cela ouvre
la porte à des attaques d'**homographie** (`pаypal.com` avec un `а`
cyrillique ressemble à `paypal.com`) — les navigateurs affichent donc
parfois la forme Punycode lorsque le mélange de scripts est jugé
suspect.

""")
                + tr("""## @@sec:resolution@@ Résolution récursive et itérative

Deux modes de requête coexistent dans le DNS, et il est important de
bien les distinguer.

### Requête récursive (du client vers son résolveur)

Le client (votre navigateur, `dig` sans option particulière, la fonction
`getaddrinfo()` de la libc…) envoie **une seule requête** à son
résolveur et attend **la réponse finale**. Il délègue tout le travail au
résolveur.

Exemple : votre poste demande à son résolveur `www.example.com A` ; il
ne veut pas savoir comment, mais il veut l'adresse IP.

### Requêtes itératives (du résolveur vers les serveurs ayant autorité)

Pour honorer la requête récursive, le résolveur effectue lui-même une
**série de requêtes itératives**. À chaque étape, le serveur interrogé
répond, soit **avec la réponse**, soit avec un **renvoi (*referral*)**
vers les serveurs plus proches de la réponse. Le résolveur descend ainsi
l'arbre, de la racine jusqu'au serveur autoritatif final.

Pour résoudre `www.example.com` depuis un cache vide :

1. Le client interroge son **résolveur** (typiquement le serveur indiqué
   dans `/etc/resolv.conf`) → **requête récursive**.
2. Le résolveur questionne un serveur racine `.` → reçoit **un renvoi**
   vers les serveurs `.com` (section `AUTHORITY` de la réponse).
3. Il interroge `.com` → reçoit un renvoi vers les serveurs de
   `example.com`.
4. Il interroge le serveur de `example.com` → reçoit la **réponse
   finale** : `www.example.com` ↔ `93.184.216.34`.
5. Il **met en cache** la réponse (selon le **TTL** — voir section @@ref:delegation@@) et la
   renvoie au client (qui n'a vu, lui, qu'une seule requête et une
   seule réponse).

Les serveurs racine et les TLD ne font **que** de l'itératif : ils
n'accepteront jamais de résoudre un nom complet pour vous. Inversement,
un résolveur public (FAI, `1.1.1.1`, `8.8.8.8`, votre `unbound`…)
accepte le récursif.

Avec `dig`, l'option **`+norecurse`** envoie une requête sans demander
la récursivité (équivalent itératif). C'est ainsi qu'on peut observer
manuellement chaque étape :

```
dig +norecurse @a.root-servers.net   www.example.com   # renvoie le NS de .com
dig +norecurse @<NS-de-.com>         www.example.com   # renvoie le NS de example.com
dig +norecurse @<NS-de-example.com>  www.example.com   # renvoie la réponse
```

On distingue ainsi deux rôles de serveur :

- **Serveur autoritatif** : détient les données d'une zone (ex. `bind9`
  configuré avec un fichier de zone). Il répond avec le flag **`aa`**
  (*authoritative answer*) et **ne fait pas de récursion**.
- **Serveur récursif / cache** : ne détient aucune zone, il résout pour
  le compte d'un client en faisant les requêtes itératives à sa place,
  puis met en cache (ex. `unbound`).

""")
                + tr("""## @@sec:delegation@@ Délégation et TTL

### Délégation

Aucun serveur ne détient l'intégralité du DNS mondial : chaque zone est
**déléguée** à un ou plusieurs serveurs autoritatifs. Cette délégation
se matérialise par un enregistrement **`NS`** dans la zone **parente**.

Exemple : dans la zone `.com`, on trouve

```
example.com.   172800   IN   NS   ns1.example.com.
example.com.   172800   IN   NS   ns2.example.com.
```

Cela signifie : « pour tout ce qui finit en `example.com`, interrogez
`ns1.example.com` ou `ns2.example.com` ». La zone parente ne contient
pas les autres enregistrements de la zone fille — elle ne fait
qu'**aiguiller** le résolveur.

#### Glue records

Petit problème de logique : pour interroger `ns1.example.com`, il faut
connaître son adresse IP… qui elle-même est dans la zone `example.com`.
On a une **dépendance circulaire**. La solution : la zone parente
(`.com`) publie aussi l'adresse IP des serveurs de noms situés *dans* la
zone fille. Ces enregistrements `A`/`AAAA` complémentaires s'appellent
des **glue records** :

```
example.com.       172800  IN  NS    ns1.example.com.
ns1.example.com.   172800  IN  A     192.0.2.53     ← glue
```

### TTL (Time To Live)

Chaque enregistrement DNS est servi avec un **TTL**, exprimé en
secondes, qui indique pendant **combien de temps** un résolveur a le
droit de garder la réponse en cache avant d'aller la rechercher à
nouveau. C'est ce qui permet au DNS de **passer à l'échelle** : sans
cache, les serveurs racine seraient noyés par les requêtes du monde
entier.

Le TTL est un compromis :

- **TTL long** (ex. `86400` = 1 jour) → peu de requêtes, faible charge
  sur les autoritatifs, mais une modification met **longtemps** à se
  propager ;
- **TTL court** (ex. `60` = 1 minute) → mises à jour quasi immédiates,
  mais beaucoup de requêtes, donc plus de latence ressentie et plus de
  charge sur le serveur.

**Bonnes pratiques** :

- Pour des enregistrements stables, prendre **plusieurs heures à
  plusieurs jours**.
- Quelques jours **avant** une migration prévue (changement d'IP),
  baisser préventivement le TTL (par exemple à 60–300 s) pour que le
  basculement soit rapide, puis remonter le TTL une fois la migration
  validée.
- Un TTL court permet aussi de faire de la **répartition de charge**
  (*load balancing*) très simple, sans aucun équipement dédié :

    - **DNS round-robin** : on publie plusieurs enregistrements `A`
      pour le même nom, un par serveur ; le résolveur reçoit la liste
      complète mais l'**ordre est permuté** à chaque réponse, ce qui
      répartit les clients sur les différents backends :

      ```
      $TTL 60
      www  IN  A  192.0.2.10
      www  IN  A  192.0.2.11
      www  IN  A  192.0.2.12
      ```

    - **Failover** : si un backend tombe, on retire son enregistrement
      `A` ; un TTL court (30–60 s) garantit que les clients arrêtent
      vite de l'utiliser. Avec un TTL long, le serveur en panne
      continuerait d'être contacté pendant des heures.
    - **Géo-DNS / réponse contextuelle** : un serveur autoritatif
      « intelligent » (route53, PowerDNS, …) renvoie un A différent
      selon la zone géographique du résolveur ; ne fonctionne que si
      le TTL est suffisamment court pour ne pas figer un mauvais
      choix.

  Limites à connaître : le DNS ne sait pas si un backend est sain
  (pas de health-check natif), les clients peuvent ignorer l'ordre des
  réponses, et certains résolveurs ne respectent pas strictement le
  TTL (ils l'allongent ou le raccourcissent à leur sauce).

Dans un fichier de zone bind, on définit un TTL **par défaut** avec
`$TTL` (en tête de fichier) et on peut le surcharger
**par enregistrement** :

```
$TTL 3600                              ; défaut : 1 h
www      IN  A    192.0.2.10           ; hérite du $TTL
api  60  IN  A    192.0.2.20           ; TTL spécifique : 60 s
```

Le **SOA** porte aussi un champ « TTL minimum » : depuis la RFC 2308,
celui-ci sert de TTL pour les **réponses négatives** (`NXDOMAIN`),
c'est-à-dire combien de temps le résolveur a le droit de garder en
cache le fait qu'un nom **n'existe pas**.

""")
                + tr("""## @@sec:reverse@@ DNS inverse (résolution inverse)

Jusqu'ici nous avons traduit un **nom** en **adresse IP** (résolution
*directe*). L'opération opposée — retrouver le **nom** associé à une
**adresse IP** — s'appelle la **résolution inverse** (*reverse DNS*).
Elle est utilisée par exemple par les serveurs de messagerie (un serveur
SMTP dont l'IP « ne résout pas en inverse » est souvent jugé suspect),
par les journaux (`sshd`, serveurs web) pour afficher un nom plutôt
qu'une IP, ou encore par `traceroute`.

### L'arborescence `in-addr.arpa`

Le DNS ne sait parcourir son arbre que **de droite à gauche** (du TLD
vers les feuilles). Pour pouvoir « chercher » une adresse IP comme on
cherche un nom, on la représente sous forme de nom de domaine dans une
zone spéciale : **`in-addr.arpa`** (pour IPv4) et **`ip6.arpa`** (pour
IPv6).

L'astuce : la partie **la plus significative** d'une adresse IP est **à
gauche** (`192` dans `192.0.2.10`), alors que la partie la plus
significative d'un nom DNS est **à droite** (`com` dans
`www.example.com`). On **inverse donc l'ordre des octets** avant
d'ajouter le suffixe `.in-addr.arpa` :

```
adresse IP           192.0.2.10
nom PTR         10.2.0.192.in-addr.arpa.
```

Cela respecte la délégation : le bloc `192.0.2.0/24` correspond à la
zone `2.0.192.in-addr.arpa`, déléguée par le propriétaire du bloc
(typiquement votre RIR ou votre FAI), exactement comme `example.com` est
délégué dans `.com`.

### L'enregistrement `PTR`

Dans la zone inverse, chaque adresse pointe vers son nom canonique via
un enregistrement **`PTR`** :

```
10   IN   PTR   www.example.com.
```

(ici `10` est relatif à la zone `2.0.192.in-addr.arpa`, l'entrée
complète est donc `10.2.0.192.in-addr.arpa. → www.example.com.`)

⚠️ Résolution directe et résolution inverse sont **indépendantes** :
rien n'oblige le `PTR` d'une IP à correspondre au `A` du nom. Un `A`
peut exister sans `PTR` et inversement. Les deux zones sont gérées
séparément, souvent même par des entités différentes : vous gérez le
`A` de votre nom, mais c'est votre FAI qui contrôle le `PTR` de votre
adresse.



### Interroger avec `dig`

`dig` propose l'option **`-x`** qui construit automatiquement le nom
`in-addr.arpa` pour vous :

```
dig -x 192.0.2.10                          # résolution inverse (PTR)
dig 10.2.0.192.in-addr.arpa. PTR +short    # forme explicite équivalente
```

### Résolution inverse en IPv6 (`ip6.arpa`)

Le principe est le même qu'en IPv4, mais la zone spéciale est
**`ip6.arpa`** et le découpage se fait au **quartet** (un chiffre
hexadécimal, soit 4 bits) et non plus à l'octet. L'adresse est d'abord
**développée en forme complète** (sans `::`, tous les zéros écrits),
puis on **inverse l'ordre des quartets** et on intercale un point entre
chacun :

```
adresse IPv6     2001:db8::1
forme étendue    2001:0db8:0000:0000:0000:0000:0000:0001
nom PTR          1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
```

Le nom inverse comporte donc toujours **32 quartets** (128 bits / 4),
séparés par des points, suivis du suffixe `.ip6.arpa.`. La délégation
suit le même principe qu'en IPv4 : un préfixe `/48` correspond à une
zone de 12 quartets sous `ip6.arpa`, un `/64` à 16 quartets, etc.

Dans le fichier de zone, l'enregistrement `PTR` s'écrit comme en
IPv4 :

```
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR www.example.com.
```

`dig -x` gère également les adresses IPv6 et construit automatiquement
le nom `ip6.arpa` correspondant :

```
dig -x 2001:db8::1                         # résolution inverse IPv6 (PTR)
```

""")
                + tr("""## @@sec:unbound@@ Le résolveur cache `unbound`

**Unbound** (NLnet Labs) est un serveur DNS **récursif** et **cache**
(section @@ref:resolution@@) : il résout les noms pour le compte de ses
clients, garde les réponses en cache le temps de leur TTL (section
@@ref:delegation@@) et **valide DNSSEC** par défaut (section
@@ref:dnssec@@). Il ne fait autorité sur aucune zone : pour publier une
zone, on utilise un serveur autoritatif comme `bind9` (section
@@ref:zonefile@@) ; unbound sait tout au plus servir quelques
enregistrements locaux. Sous Debian : paquet `unbound`, service systemd
`unbound`.

### Les fichiers de configuration (Debian)

- `/etc/unbound/unbound.conf` : le fichier principal ; sous Debian il ne
  contient qu'une ligne utile,
  `include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"` ;
- `/etc/unbound/unbound.conf.d/*.conf` : tous ces fichiers sont lus. Le
  paquet y place `root-auto-trust-anchor-file.conf` (l'ancre de confiance
  DNSSEC de la racine, `/var/lib/unbound/root.key`) et
  `remote-control.conf` (qui active `unbound-control`, voir plus bas).
  On écrit **sa** configuration dans un fichier à soi (par exemple
  `lab.conf`), sans toucher aux fichiers du paquet.

Le fichier `/var/lib/unbound/root.key` n'est créé que lorsque le service
démarre (même si ce démarrage échoue) : sur une machine où unbound n'a
jamais été lancé, `unbound-checkconf` s'arrête sur
`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`,
sans que votre configuration soit en cause.

### Syntaxe

La configuration est découpée en **clauses** — `server:`,
`forward-zone:`, `stub-zone:`, `remote-control:` — suivies de lignes
`option: valeur` qui appartiennent à la dernière clause ouverte.
L'indentation n'est qu'une convention ; `#` commence un commentaire ;
beaucoup d'options se répètent (plusieurs `interface:`,
`access-control:`, `forward-addr:`…) et une clause `server:` peut figurer
dans plusieurs fichiers.

### Les options principales de `server:`

| option (exemple)                    | rôle                                                       | par défaut                              |
|-------------------------------------|------------------------------------------------------------|-----------------------------------------|
| `interface: 0.0.0.0`                | adresse d'écoute, une ligne par adresse (`0.0.0.0` : toutes les adresses IPv4) | `127.0.0.1` et `::1` seulement |
| `port: 53`                          | port d'écoute, en UDP et en TCP                            | `53`                                    |
| `access-control: 192.0.2.0/24 allow`| qui a le droit d'interroger le serveur                     | `127.0.0.0/8` et `::1` seulement        |
| `domain-insecure: "example.lan"`    | pas de validation DNSSEC pour ce nom et ses sous-domaines  | —                                       |
| `do-ip6: no`                        | ne pas utiliser IPv6 (ni pour écouter, ni pour interroger) | `yes`                                   |
| `cache-max-ttl: 86400`              | TTL maximal d'une réponse gardée en cache (`cache-min-ttl` : minimal) | `86400` (`0`)                |
| `verbosity: 1`                      | niveau de détail du journal (0 à 5)                        | `1`                                     |
| `log-queries: yes`                  | une ligne par requête reçue dans le journal (`info: 192.0.2.20 www.example.com. A IN`) | `no` |

⚠️ Les machines du TP n'ont pas d'IPv6 : avec la configuration par défaut,
unbound ne peut pas écouter sur `::1` et **ne démarre pas**
(`can't bind socket: Cannot assign requested address for ::1 port 53`,
puis `fatal error: could not open ports`). Une ligne `interface:` (ou
`do-ip6: no`) règle le problème.

Les actions d'`access-control` :

- `allow` : répond aux requêtes **récursives** ; une requête sans le bit
  `RD` (`dig +norecurse`) reçoit `REFUSED` ;
- `allow_snoop` : accepte aussi les requêtes non récursives (on peut alors
  lire le contenu du cache) ;
- `refuse` : répond `REFUSED` — c'est le sort de toute adresse non
  listée ;
- `deny` : ne répond rien du tout (le client attend, puis `timed out`).

Le réseau le plus précis l'emporte, et la machine elle-même
(`127.0.0.0/8`) reste autorisée même si on ne la cite pas.

### Résoudre soi-même ou transmettre : `forward-zone`, `stub-zone`

Sans autre indication, unbound résout **lui-même** chaque nom en partant
des serveurs racine, dont il connaît les adresses (requêtes itératives,
section @@ref:resolution@@). Deux clauses changent cela pour une partie
de l'arbre.

Avec **`forward-zone`**, les requêtes pour les noms sous `name` sont
**transmises** à un autre **résolveur** (celui du FAI, de l'entreprise…),
avec le bit `RD` : ce résolveur fait tout le travail et renvoie la réponse
finale, qu'unbound garde en cache. `name: "."` couvre tout l'arbre :

```
forward-zone:
    name: "."                    # tous les noms
    forward-addr: 192.0.2.53     # un ou plusieurs résolveurs amont
```

Avec **`stub-zone`**, unbound interroge directement les **serveurs
autoritatifs** d'une zone que la racine ne lui ferait pas trouver (une
zone interne), comme si une délégation les lui avait indiqués :

```
stub-zone:
    name: "example.lan"
    stub-addr: 192.0.2.10        # serveur autoritatif de example.lan
```

La zone la plus précise l'emporte : avec les deux clauses ci-dessus, les
noms sous `example.lan` vont à `192.0.2.10`, tous les autres à
`192.0.2.53`. Une zone interne n'existe pas dans la racine publique : la
validation DNSSEC échoue (`SERVFAIL`) tant qu'on ne la déclare pas avec
`domain-insecure` (section @@ref:dnssec@@).

### Données locales : `local-zone`, `local-data`

unbound peut répondre lui-même pour quelques noms, sans serveur
autoritatif — c'est ainsi que `gw` sert la zone de la partie 1 :

```
server:
    local-zone: "example.lan." static
    local-data: "www.example.lan.  IN A 192.0.2.10"
    local-data: "mail.example.lan. IN A 192.0.2.25"
    local-data: "example.lan.      IN MX 10 mail.example.lan."
    local-data: 'example.lan.      IN TXT "v=spf1 -all"'
    local-data-ptr: "192.0.2.10 www.example.lan."
```

- `static` : un nom de la zone sans `local-data` reçoit `NXDOMAIN` ;
  `transparent` : il est résolu normalement ;
- ces réponses portent le flag `aa` ; leur TTL est de 3600 s, sauf s'il
  est écrit dans la ligne (`"www.example.lan. 300 IN A 192.0.2.10"`) ;
- `local-data-ptr` crée le `PTR` de la résolution inverse (section
  @@ref:reverse@@).

unbound a aussi une centaine de zones locales à lui, auxquelles il répond
`NXDOMAIN` sans rien demander à personne : `test.`, `invalid.`,
`onion.`, `home.arpa.`, et les zones inverses des réseaux privés
(RFC 1918 : `10.in-addr.arpa.`, `168.192.in-addr.arpa.`…) et des réseaux
de documentation ; `localhost` y donne `127.0.0.1`.
`unbound-control list_local_zones` les liste toutes. Un `dig -x` d'une
adresse privée, comme celles de ce TP, reçoit donc `NXDOMAIN` d'unbound
lui-même ; pour qu'il transmette quand même une de ces zones, on la
déclare `nodefault` (`local-zone: "10.in-addr.arpa." nodefault`).

### Un exemple complet

`/etc/unbound/unbound.conf.d/lab.conf` d'un résolveur qui sert le réseau
`192.0.2.0/24` et transmet toutes les requêtes au résolveur
`198.51.100.53` ; la zone interne `example.lan` n'est pas validée :

```
server:
    interface: 0.0.0.0                   # toutes les adresses IPv4 de la machine
    access-control: 192.0.2.0/24 allow   # le réseau local (127.0.0.0/8 l'est déjà)
    domain-insecure: "example.lan"       # zone interne : pas de validation DNSSEC

forward-zone:
    name: "."
    forward-addr: 198.51.100.53
```

### Démarrer, vérifier, dépanner

```
unbound-checkconf                  # « no errors in /etc/unbound/unbound.conf »
systemctl restart unbound          # (re)démarre avec la nouvelle configuration
systemctl enable unbound           # démarrage automatique au boot
systemctl status unbound           # état et dernières lignes du journal
journalctl -u unbound              # tout le journal du service
ss -tulnp | grep :53               # écoute-t-il, en UDP et en TCP, et sur quelles adresses ?
dig @127.0.0.1 www.example.com     # une requête depuis la machine elle-même
```

`unbound-checkconf` donne le fichier et la ligne de chaque erreur :

```
/etc/unbound/unbound.conf.d/lab.conf:3: error: unknown keyword 'acces-control'
```

Avec une erreur, `systemctl restart unbound` échoue et le serveur ne
répond plus. systemd relance alors le service tout seul ; après cinq
échecs en dix secondes, il refuse de le démarrer
(`Start request repeated too quickly`), même une fois la configuration
corrigée : attendez une dizaine de secondes, ou tapez
`systemctl reset-failed unbound`, puis `systemctl restart unbound`.

Côté client, `dig` dit où chercher :

- `communications error … connection refused` : rien n'écoute sur cette
  adresse (unbound arrêté, ou il n'écoute que sur `127.0.0.1`) ;
- `timed out` : la requête n'a pas eu de réponse (`deny`, machine
  injoignable) ;
- `status: REFUSED` : unbound a reçu la requête mais `access-control` ne
  l'autorise pas ;
- `status: SERVFAIL` : la résolution a échoué (serveur amont injoignable,
  validation DNSSEC en échec…).

### `unbound-control` et le cache

`unbound-control` pilote le serveur en marche, par la socket
`/run/unbound.ctl` que déclare `remote-control.conf` :

```
unbound-control status                   # version, durée de fonctionnement…
unbound-control reload                   # relit la configuration (et vide le cache)
unbound-control list_forwards            # les forward-zone en place
unbound-control list_stubs               # les stub-zone (et la racine)
unbound-control list_local_zones         # les zones locales
unbound-control lookup www.example.com   # les serveurs qu'il interrogerait pour ce nom
unbound-control dump_cache               # le contenu du cache
unbound-control flush www.example.com    # oublie ce nom
unbound-control flush_zone example.com   # oublie toute une zone
```

Le cache s'observe avec `dig` : la même requête, répétée quelques secondes
plus tard, renvoie un TTL diminué du temps écoulé (`3600`, puis `3594`) ;
la réponse vient du cache, sans nouvelle question au serveur amont. Ces
réponses portent les flags `rd ra` mais pas `aa` : elles viennent d'un
cache, pas d'un serveur qui fait autorité (seules les données locales
d'unbound portent `aa`).

""")
                + tr("""## @@sec:zonefile@@ Le fichier de zone (bind9)

Exemple minimal pour la zone `example.lan` :

```
$TTL 3600
@   IN  SOA  ns1.example.lan. admin.example.lan. (
                 2026010101  ; serial (à incrémenter !)
                 3600        ; refresh
                 1800        ; retry
                 604800      ; expire
                 86400 )     ; minimum TTL
@    IN  NS   ns1.example.lan.
ns1  IN  A    192.0.2.1
www  IN  A    192.0.2.10
@    IN  MX   10 mail.example.lan.
@    IN  TXT  "v=spf1 -all"
```

`@` désigne le nom de la zone elle-même. Le **serial** doit être
**incrémenté** à chaque modification, sinon les secondaires ne
rafraîchissent pas la zone.

""")
                + tr("""## @@sec:dig@@ Le client `dig`

`dig` (*Domain Information Groper*) interroge un serveur DNS et affiche
la réponse en détail. Syntaxe :

```
dig [@serveur] <nom> [type]
```

Exemples utiles :

```
dig www.example.lan A              # IPv4
dig www.example.lan CNAME          # alias
dig example.lan MX                 # serveur mail + priorité
dig example.lan TXT                # champ TXT
dig -x 192.0.2.10                  # résolution inverse (PTR)
dig @192.0.2.1 example.lan SOA     # interroge un serveur précis
dig www.example.lan +short         # n'affiche que la réponse utile
```

Lecture d'une sortie `dig` :

- `status: NOERROR` → réponse OK ; `NXDOMAIN` → nom inexistant ;
  `REFUSED` → le serveur refuse de répondre ; `SERVFAIL` → erreur
  interne (DNSSEC en échec, upstream injoignable…).
- `flags: qr aa rd ra` → `aa` signifie *authoritative answer*.
- Section `ANSWER` : la réponse à la question posée.

""")
                + tr("""## @@sec:dnssec@@ DNSSEC, en deux mots

**DNSSEC** (*DNS Security Extensions*, RFC 4033–4035) ajoute au DNS une
**signature cryptographique** des réponses. Chaque zone signe ses
enregistrements avec sa clé privée et publie la clé publique
correspondante ; cette clé est elle-même signée par la zone parente,
formant une **chaîne de confiance** qui remonte jusqu'à la racine `.`
(dont la clé est connue de tous les résolveurs validants).

DNSSEC garantit l'**authenticité** et l'**intégrité** des réponses
(« cette réponse vient bien du serveur autoritatif et n'a pas été
modifiée en chemin »). Il **ne chiffre rien** : pour la
confidentialité, voir DoT/DoH/DoQ (section @@ref:intro@@).

Un résolveur validant (comme `unbound` par défaut) **refuse**
(`SERVFAIL`) toute réponse pour une zone publique dont la signature est
invalide ou manquante alors que la chaîne parente prétend qu'elle
devrait être signée. Pour des **zones internes** (qui n'existent pas
dans la racine publique), il faut indiquer au résolveur de ne pas
valider :

```
domain-insecure: "ma-zone-interne.lan"
```

Nouveaux types d'enregistrements introduits par DNSSEC :

- **`DNSKEY`** : clé publique de la zone ;
- **`RRSIG`** : signature d'un jeu d'enregistrements ;
- **`DS`** (*Delegation Signer*) : empreinte de la `DNSKEY` de la zone
  fille, publiée dans la zone parente — c'est ce qui forme la chaîne
  de confiance ;
- **`NSEC`** / **`NSEC3`** : preuve **signée** de non-existence d'un
  nom (sinon un attaquant pourrait forger un `NXDOMAIN`).

""")
        )

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data

        for m in self.get_machine_names():
            set_net_config_entry(
                net_scheme=self, machine_name=m, nc_entry=self.net_config[m]
            )

            # Kathara has all the containers start with ip_forward=1...
            set_ip_forward(
                net_scheme=self, machine_name=m, ip_forward=(m in ["gw", "r1"])
            )
            self.file(
                machine=m,
                filename="/etc/resolv.conf",
                content=f"nameserver {d.ips.gw.ip}\n",
            )

        # gw NATs to the bridged interface (eth1) to give the lab access to the outside world (not strictly required but useful).
        set_nat_gateway(net_scheme=self, machine="gw")

        # /etc/unbound/unbound.conf served by gw — defines the LAB_ZONE used in part 1.
        unbound_conf = f"""# Generated by the lab — gw serves the internal zone "{LAB_ZONE}".
include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"
server:
    interface: 0.0.0.0
    access-control: 0.0.0.0/0 allow
    do-not-query-localhost: no

    # Forward zone "{LAB_ZONE}"
    local-zone: "{LAB_ZONE}." static
    local-data: "host1.{LAB_ZONE}. IN A {d.part1.host1_ip}"
    local-data: "host2.{LAB_ZONE}. IN A {d.part1.host2_ip}"
    local-data: "mail.{LAB_ZONE}.  IN A {d.part1.host1_ip}"
    local-data: "www.{LAB_ZONE}.   IN CNAME host1.{LAB_ZONE}."
    local-data: "{LAB_ZONE}.       IN MX {d.part1.mx_priority} mail.{LAB_ZONE}."
    local-data: '{LAB_ZONE}.       IN TXT "{d.part1.txt_secret}"'

    # Reverse zone for the same /24
    local-zone: "113.0.203.in-addr.arpa." static
    local-data-ptr: "{d.part1.host1_ip} host1.{LAB_ZONE}."
"""
        self.file(
            machine="gw", filename="/etc/unbound/unbound.conf", content=unbound_conf
        )
        self.cmd("gw", "systemctl restart unbound")

        # Make sure ns1/ns2 do not start a DNS server before the student configures one.
        # Also stop systemd-resolved — it listens on 127.0.0.53:53 and would block
        # any later 0.0.0.0:53 / "any" bind by unbound or named.
        # cmd() runs its command line under sh (exetests.py): the redirections and
        # `|| true` below are shell-evaluated as they are, no `sh -c` wrapper needed.
        for m in ("ns1", "ns2"):
            self.cmd(
                m,
                "systemctl stop systemd-resolved 2>/dev/null || true; "
                "systemctl mask systemd-resolved 2>/dev/null || true",
            )
            self.cmd(m, "systemctl stop unbound 2>/dev/null || true")
            self.cmd(m, "systemctl stop named   2>/dev/null || true")
            self.cmd(m, "systemctl stop bind9   2>/dev/null || true")
        # the template of the zone file of part 3 (not in the bind9 package of Debian 13)
        self.file(machine="ns2", filename="/etc/bind/db.local", content=DB_LOCAL)

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution: configure ns1 (unbound cache) and ns2 (bind9 authoritative).

        Running `sre state <lab> final` brings the lab to a state where every grade
        element should reach its maximum. The form question for part 1 is auto-filled
        via the cheat_answers mechanism.
        """
        d = self.data
        gw_ip = str(d.ips.gw.ip)
        ns2_ip = str(d.ips.ns2.ip)
        net1 = str(d.nets.net1)

        # ---- Part 2 — unbound cache server on ns1 ------------------------
        # Drop our config into /etc/unbound/unbound.conf.d/lab.conf — this matches
        # what students are told to do and keeps the default /etc/unbound/unbound.conf
        # (which already includes everything in unbound.conf.d/*.conf) untouched.
        ns1_lab_conf = f"""server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow

    # La zone {LAB_ZONE} est interne au TP : elle n'existe pas dans la racine
    # DNS publique, donc unbound (qui valide DNSSEC par défaut) refuserait la
    # réponse renvoyée par gw avec SERVFAIL. On marque la zone comme insecure
    # pour désactiver la validation DNSSEC.
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
"""
        self.file(
            machine="ns1",
            filename="/etc/unbound/unbound.conf.d/lab.conf",
            content=ns1_lab_conf,
        )
        # Stop systemd-resolved here too in case the running lab was started before
        # initial() began handling it.
        self.cmd("ns1", "systemctl stop systemd-resolved")
        self.cmd("ns1", "systemctl mask systemd-resolved")
        self.cmd("ns1", "systemctl daemon-reload")
        self.cmd("ns1", "systemctl reset-failed unbound")
        self.cmd("ns1", "systemctl restart unbound")

        # ---- Part 3 — bind9 authoritative server on ns2 ------------------
        # Override named.conf.options so bind listens everywhere, accepts queries
        # from anyone, and does not try to validate DNSSEC root keys (we are
        # authoritative-only, not a recursive resolver).
        named_conf_options = """options {
    directory "/var/cache/bind";
    listen-on { any; };
    listen-on-v6 { any; };
    allow-query { any; };
    recursion no;
    dnssec-validation no;
};
"""
        self.file(
            machine="ns2",
            filename="/etc/bind/named.conf.options",
            content=named_conf_options,
        )

        named_conf_local = f"""zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
"""
        self.file(
            machine="ns2",
            filename="/etc/bind/named.conf.local",
            content=named_conf_local,
        )

        zone_file = f"""$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {d.part3.bind_www_ip}
mail IN  A    {d.part3.bind_mail_ip}
@    IN  MX   {d.part3.bind_mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{d.part3.bind_txt_secret}"
"""
        self.file(
            machine="ns2", filename=f"/etc/bind/db.{BIND_ZONE}", content=zone_file
        )

        # The systemd unit may be called `named` (recent Debian) or `bind9`
        # (older releases). chgrp/reset-failed/restart all run in one command line
        # (cmd() runs it under sh) so the error masking works. Stop systemd-resolved
        # first so it does not hold 127.0.0.53:53 against named's `listen-on { any; }`.
        self.cmd(
            "ns2",
            "systemctl stop systemd-resolved 2>/dev/null || true; "
            "systemctl mask systemd-resolved 2>/dev/null || true; "
            f"chgrp bind /etc/bind/db.{BIND_ZONE} 2>/dev/null || true; "
            "systemctl daemon-reload; "
            "systemctl reset-failed named 2>/dev/null || true; "
            "systemctl reset-failed bind9 2>/dev/null || true; "
            "systemctl restart named 2>/dev/null || systemctl restart bind9",
        )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()

        d = self.get_data()
        gw_ip = str(d.ips.gw.ip)
        ns1_ip = str(d.ips.ns1.ip)
        ns2_ip = str(d.ips.ns2.ip)
        m2_ip = str(d.ips.m2.ip)

        # ---------------- diagnostics utiles -------------------------------
        diag_cmds = [
            "ip a",
            "ip route",
            "cat /etc/resolv.conf",
            "ss -tulnp",
            "systemctl status unbound 2>&1 | head -n 20",
            "systemctl status named 2>&1 | head -n 20",
            "systemctl status bind9 2>&1 | head -n 20",
        ]
        for m in self.net_scheme.get_visible_machine_names():
            for cmd in diag_cmds:
                self.test(machine_name=m, command=cmd, allow_error=True)

        self.question_dummy(
            title=tr("Plan du TP"),
            hash="d0878a310ed0f85c2e34f2dae6fd28268ef2cf23b57c4d7e6172994942dc53be",
            description=tr("""Le TP est composé de trois parties indépendantes mais à réaliser dans
l'ordre :

1. **Client DNS — `dig`** : interrogation du serveur DNS local (sur
   `gw`, autoritatif sur la zone `{LAB_ZONE}`) pour récupérer différents
   types d'enregistrements.
2. **Serveur DNS *cache* — `unbound`** : mise en place sur `ns1` d'un
   serveur `unbound` qui transfère (*forward*) les requêtes vers `gw`.
3. **Serveur DNS *autoritatif* — `bind9`** : mise en place sur `ns2`
   d'un serveur `bind9` faisant autorité sur la zone `{BIND_ZONE}`.""").format(LAB_ZONE=LAB_ZONE, BIND_ZONE=BIND_ZONE)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) configure `unbound` sur `ns1` et `bind9` sur `ns2`
  et remplit le formulaire de la partie 1 ; compter quelques secondes avant l'évaluation.
- Le serveur de `gw` (`{gw_ip}`) est un `unbound` dont `/etc/unbound/unbound.conf` porte la zone
  `{LAB_ZONE}` en `local-data` (et la zone inverse `113.0.203.in-addr.arpa`).
- Les requêtes de l'évaluation partent de deux machines cachées : `h1` (`{h1_ip}`, dans `net1`) et `h2`
  (`{h2_ip}`, dans `net2`) ; la configuration de `m1` et `m2` n'intervient pas.
""").format(gw_ip=gw_ip, LAB_ZONE=LAB_ZONE, h1_ip=str(d.ips.h1.ip), h2_ip=str(d.ips.h2.ip))),
        )

        # =================================================================
        # Partie 1 — Client DNS dig
        # =================================================================

        part1 = self.add_grade_part("part1", tr("Client DNS dig"))

        q1 = self.question_form(
            section=self.section(0),
            title=tr("Requêtes sur la zone {LAB_ZONE}").format(LAB_ZONE=LAB_ZONE),
            description=tr("""            
À partir de la machine `m1`, le serveur DNS configuré (`/etc/resolv.conf`) est `gw` (`{gw_ip}`). 
Ce serveur fait autorité sur la zone interne **`{LAB_ZONE}`**.

Utilisez `dig` pour interroger ce serveur et répondre aux questions ci-dessous :

- adresse IPv4 de `host1.{LAB_ZONE}` : @@{{host1_a:[0-9.]+}}@@
- adresse IPv4 de `host2.{LAB_ZONE}` : @@{{host2_a:[0-9.]+}}@@
- cible du `CNAME` de `www.{LAB_ZONE}` (FQDN, sans le point final) : @@{{www_cname:[A-Za-z0-9._-]+}}@@
- nom du serveur de messagerie (MX) du domaine `{LAB_ZONE}` (FQDN, sans le point final) : @@{{mx_target:[A-Za-z0-9._-]+}}@@
- priorité du champ MX : @@{{mx_priority:[0-9]+}}@@
- valeur du champ TXT du domaine `{LAB_ZONE}` (sans les guillemets) : @@{{txt:.+}}@@
- nom (PTR) associé à l'adresse `{_arg0}` (FQDN, sans le point final) : @@{{ptr:[A-Za-z0-9._-]+}}@@
""").format(gw_ip=gw_ip, LAB_ZONE=LAB_ZONE, _arg0=d.part1.host1_ip)
            + instructor(tr("""
**Solution.** Depuis `m1` (`gw` est le serveur de `/etc/resolv.conf` : `@{gw_ip}` est facultatif) :

```
dig +short host1.{LAB_ZONE} A          # {host1_ip}
dig +short host2.{LAB_ZONE} A          # {host2_ip}
dig +short www.{LAB_ZONE} CNAME        # host1.{LAB_ZONE}.
dig +short {LAB_ZONE} MX               # {mx_priority} mail.{LAB_ZONE}.
dig +short {LAB_ZONE} TXT              # "{txt}"
dig +short -x {host1_ip}               # host1.{LAB_ZONE}.
```

Réponses : `{host1_ip}`, `{host2_ip}`, `host1.{LAB_ZONE}`, `mail.{LAB_ZONE}`, `{mx_priority}`, `{txt}`,
`host1.{LAB_ZONE}` (l'évaluation ignore le point final et les guillemets).
""").format(gw_ip=gw_ip, LAB_ZONE=LAB_ZONE, host1_ip=d.part1.host1_ip,
                                                     host2_ip=d.part1.host2_ip, mx_priority=d.part1.mx_priority,
                                                     txt=d.part1.txt_secret)),
            cheat_answers={
                "final": {
                    "host1_a": d.part1.host1_ip,
                    "host2_a": d.part1.host2_ip,
                    "www_cname": f"host1.{LAB_ZONE}",
                    "mx_target": f"mail.{LAB_ZONE}",
                    "mx_priority": str(d.part1.mx_priority),
                    "txt": d.part1.txt_secret,
                    "ptr": f"host1.{LAB_ZONE}",
                },
            },
        )

        def _norm(s):
            return (s or "").strip().rstrip(".").strip('"')

        host1_ok = _norm(q1.get("host1_a")) == d.part1.host1_ip
        host2_ok = _norm(q1.get("host2_a")) == d.part1.host2_ip
        www_ok = _norm(q1.get("www_cname")).lower() == f"host1.{LAB_ZONE}"
        mx_ok = _norm(q1.get("mx_target")).lower() == f"mail.{LAB_ZONE}"
        prio_ok = _norm(q1.get("mx_priority")) == str(d.part1.mx_priority)
        txt_ok = _norm(q1.get("txt")) == d.part1.txt_secret
        ptr_ok = _norm(q1.get("ptr")).lower() == f"host1.{LAB_ZONE}"

        self.add_grade_element(
            title=no_tr("dig_host1_a"),
            max_grade=1,
            grade=int(host1_ok),
            grade_part=part1,
            description=tr("dig — A de host1"),
        )
        self.add_grade_element(
            title=no_tr("dig_host2_a"),
            max_grade=1,
            grade=int(host2_ok),
            grade_part=part1,
            description=tr("dig — A de host2"),
        )
        self.add_grade_element(
            title=no_tr("dig_www_cname"),
            max_grade=1,
            grade=int(www_ok),
            grade_part=part1,
            description=tr("dig — CNAME de www"),
        )
        self.add_grade_element(
            title=no_tr("dig_mx_target"),
            max_grade=1,
            grade=int(mx_ok),
            grade_part=part1,
            description=tr("dig — cible MX"),
        )
        self.add_grade_element(
            title=no_tr("dig_mx_priority"),
            max_grade=1,
            grade=int(prio_ok),
            grade_part=part1,
            description=tr("dig — priorité MX"),
        )
        self.add_grade_element(
            title=no_tr("dig_txt"), max_grade=1, grade=int(txt_ok), grade_part=part1, description=tr("dig — TXT")
        )
        self.add_grade_element(
            title=no_tr("dig_ptr"),
            max_grade=1,
            grade=int(ptr_ok),
            grade_part=part1,
            description=tr("dig — PTR (reverse)"),
        )

        # =================================================================
        # Partie 2 — Serveur DNS cache (unbound) sur ns1
        # =================================================================

        part2 = self.add_grade_part("part2", tr("Serveur DNS cache Unbound"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Serveur DNS cache — unbound sur ns1"),
            hash="0146ab562ea0b4656601c2d64a39148cb272f9c7ed0bd2f4cb28f68054b7c8fd",
            description=tr("""
Sur la machine **`ns1`** (IP `{ns1_ip}`), installez et configurez un serveur
`unbound` qui :

- écoute sur l'interface du LAN (UDP/53 et TCP/53) ;
- accepte les requêtes provenant uniquement du réseau `{_arg0}` ;
- transfère (forward) toutes les requêtes vers le serveur amont `gw`
  (`{gw_ip}`).

Vous éviterez de toucher à `/etc/unbound/unbound.conf` (qui inclut déjà
`/etc/unbound/unbound.conf.d/*.conf`) ; placez plutôt votre configuration dans
un fichier `/etc/unbound/unbound.conf.d/lab.conf`.

La directive de transfert est :

```
forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

⚠️ **Piège DNSSEC** : par défaut, `unbound` valide les réponses contre la
chaîne DNSSEC ancrée à la racine `.`. Or la zone `{LAB_ZONE}` est interne au
TP — elle n'existe pas dans la racine DNS publique, donc la validation
échoue et `unbound` renvoie `SERVFAIL` à la place de la réponse de `gw`.
Désactivez la validation DNSSEC pour cette zone en ajoutant, dans la
section `server:` :

```
domain-insecure: "{LAB_ZONE}"
```

Démarrez le service avec `systemctl start unbound` une fois la configuration
écrite : les machines du TP n'ont pas d'IPv6, et avec sa configuration par
défaut `unbound` ne démarre pas (il veut écouter sur `::1`). Après plusieurs
échecs, systemd refuse de le relancer pendant une dizaine de secondes
(`systemctl reset-failed unbound` lève ce blocage ; voir la section
@@ref:unbound@@ des Informations). Vérifiez avec
`ss -tulnp | grep :53` qu'il écoute bien.

Testez ensuite le serveur en effectuant des requêtes avec `dig` depuis `m1` (qui est dans `net1`, donc autorisé)  et
depuis `m2` (qui doit donner un statut `REFUSED`).
""").format(ns1_ip=ns1_ip, _arg0=d.nets.net1, gw_ip=gw_ip, LAB_ZONE=LAB_ZONE)
            + instructor(tr("""
**Solution.** `/etc/unbound/unbound.conf.d/lab.conf` sur `ns1` :

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

puis `systemctl restart unbound` et `unbound-checkconf` (`ss -tulnp | grep :53` montre `unbound` en UDP et
en TCP). Dans cet ordre : sur un `ns1` neuf, `unbound-checkconf` échoue tant que le service n'a pas démarré
une fois (`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`), car c'est ce
démarrage qui crée le fichier ; et si un `systemctl start unbound` a échoué avant la configuration, il faut
d'abord `systemctl reset-failed unbound` (ou attendre une dizaine de secondes). Par défaut `unbound` n'écoute
que sur `127.0.0.1` et `::1` (sans IPv6, il ne démarre donc pas sans la ligne `interface:`) et refuse
(`REFUSED`) toute adresse absente de `access-control`, ce qui couvre `net2`. Vérification :

```
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m1 : NOERROR, {host1_ip}
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m2 : status: REFUSED
```

Sans `domain-insecure`, la réponse est `SERVFAIL` (validation DNSSEC d'une zone inconnue de la racine).
L'évaluation interroge `ns1` depuis `h1` (`net1`) pour `host1.{LAB_ZONE} A` et `{LAB_ZONE} TXT`, et
depuis `h2` (`net2`) en attendant `REFUSED`.
""").format(net1=d.nets.net1, LAB_ZONE=LAB_ZONE, gw_ip=gw_ip, ns1_ip=ns1_ip,
                                                     host1_ip=d.part1.host1_ip)),
        )

        # 2.a — unbound écoute sur le port 53 de ns1
        ns1_ports = eval_tcp_server(
            grade=self, machine_name="ns1", server_name="unbound"
        )
        ns1_listens = ns1_ports is not None and 53 in ns1_ports
        self.add_grade_element(
            title=no_tr("ns1_unbound_running"),
            max_grade=2,
            grade=2 * int(ns1_listens),
            grade_part=part2,
            description=tr("unbound écoute sur le port 53 de ns1"),
        )

        # 2.b — unbound de ns1 répond pour la zone LAB_ZONE (forwarding vers gw)
        # — exécuté depuis h1 (machine cachée dans net1) pour ne pas dépendre de
        #   la configuration de m1 que l'étudiant peut modifier.
        out_a, code_a = self.test(
            "h1",
            f"dig +time=2 +tries=1 +short @{ns1_ip} host1.{LAB_ZONE} A",
            allow_error=True,
        )
        ns1_forwards_a = code_a == 0 and d.part1.host1_ip in (out_a or "")
        self.add_grade_element(
            title=no_tr("ns1_forwards_a"),
            max_grade=2,
            grade=2 * int(ns1_forwards_a),
            grade_part=part2,
            description=tr("ns1 répond pour host1.{LAB_ZONE} (A)").format(LAB_ZONE=LAB_ZONE),
        )

        out_t, code_t = self.test(
            "h1",
            f"dig +time=2 +tries=1 +short @{ns1_ip} {LAB_ZONE} TXT",
            allow_error=True,
        )
        ns1_forwards_t = code_t == 0 and d.part1.txt_secret in (out_t or "")
        self.add_grade_element(
            title=no_tr("ns1_forwards_txt"),
            max_grade=1,
            grade=int(ns1_forwards_t),
            grade_part=part2,
            description=tr("ns1 répond pour {LAB_ZONE} (TXT)").format(LAB_ZONE=LAB_ZONE),
        )

        # 2.c — depuis h2 (machine cachée dans net2) la requête doit être refusée
        #       par l'access-control de l'unbound de ns1.
        out_h2, code_h2 = self.test(
            "h2", f"dig +time=2 +tries=1 @{ns1_ip} host1.{LAB_ZONE} A", allow_error=True
        )
        ns1_refuses_outside = "status: REFUSED" in (
                out_h2 or ""
        ) and d.part1.host1_ip not in (out_h2 or "")
        self.add_grade_element(
            title=no_tr("ns1_refuses_outside"),
            max_grade=2,
            grade=2 * int(ns1_refuses_outside),
            grade_part=part2,
            description=tr("ns1 refuse (REFUSED) les requêtes provenant de net2 ({_arg0})").format(_arg0=d.nets.net2),
        )

        # =================================================================
        # Partie 3 — Serveur DNS autoritatif (bind9) sur ns2
        # =================================================================
        part3 = self.add_grade_part("part3", tr("Serveur DNS autoritatif bind9"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Serveur DNS autoritatif — bind9 sur ns2 (zone {BIND_ZONE})").format(BIND_ZONE=BIND_ZONE),
            hash="de0f864dd888c4876c7f1538cc82a9e0dff82b4d113d5f0973721028325b874b",
            description=tr("""
Sur la machine **`ns2`**, installez et configurez un serveur
`bind9` faisant **autorité** sur la zone `{BIND_ZONE}`.

La zone devra contenir **exactement** les enregistrements suivants (en plus du
SOA et du NS qui désigne `ns2.{BIND_ZONE}`) :

| nom                          |   type    | valeur                                |
|------------------------------|-----------|---------------------------------------|
| `ns2.{BIND_ZONE}`            | A         | `{ns2_ip}`                            |
| `www.{BIND_ZONE}`            | A         | `{_arg0}`                     |
| `mail.{BIND_ZONE}`           | A         | `{_arg1}`                    |
| `{BIND_ZONE}`                | MX        | `{_arg2} mail.{BIND_ZONE}.` |
| `{BIND_ZONE}`                | TXT       | `"{_arg3}"`               |

Marche à suivre (`bind9` est déjà installé sur la machine) :

1. Déclarer la zone dans `/etc/bind/named.conf.local` :
   ```
   zone "{BIND_ZONE}" {{
       type master;
       file "/etc/bind/db.{BIND_ZONE}";
   }};
   ```
2. Créer le fichier de zone `/etc/bind/db.{BIND_ZONE}` (vous pouvez vous
   inspirer de `/etc/bind/db.local`). N'oubliez pas d'incrémenter le
   numéro de série du SOA à chaque modification.
3. Vérifier la configuration et la zone :
   ```
   named-checkconf
   named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
   ```
4. Démarrer le service : `systemctl restart named` (ou `bind9` selon la
   distribution).

Testez le serveur depuis `m1` en effectuant des requêtes avec `dig`.
""").format(BIND_ZONE=BIND_ZONE, ns2_ip=ns2_ip, _arg0=d.part3.bind_www_ip, _arg1=d.part3.bind_mail_ip,
            _arg2=d.part3.bind_mx_priority, _arg3=d.part3.bind_txt_secret)
            + instructor(tr("""
**Solution.** Sur `ns2`, `/etc/bind/named.conf.local` :

```
zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
```

`/etc/bind/db.{BIND_ZONE}` :

```
$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {www_ip}
mail IN  A    {mail_ip}
@    IN  MX   {mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{txt}"
```

puis :

```
named-checkconf
named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
systemctl restart named            # ou bind9
dig @{ns2_ip} {BIND_ZONE} SOA       # "flags: qr aa ..."
```

Pièges : un nom sans point final est complété par le nom de la zone (`mail.{BIND_ZONE}` sans point dans
le `MX` donnerait `mail.{BIND_ZONE}.{BIND_ZONE}.`) ; le fichier doit être lisible par l'utilisateur `bind` ;
`journalctl -u named` explique un démarrage refusé. L'état `final` écrit aussi
`/etc/bind/named.conf.options` (`listen-on {{ any; }}`, `allow-query {{ any; }}`, `recursion no`,
`dnssec-validation no`), facultatif ici : les valeurs par défaut servent déjà la zone à tout le monde.
L'évaluation interroge `ns2` depuis `h1` : `SOA` avec le drapeau `aa`, les trois `A`, le `MX` et le `TXT`.
""").format(BIND_ZONE=BIND_ZONE, ns2_ip=ns2_ip, www_ip=d.part3.bind_www_ip,
                                                     mail_ip=d.part3.bind_mail_ip, mx_priority=d.part3.bind_mx_priority,
                                                     txt=d.part3.bind_txt_secret)),
        )

        # 3.a — named écoute sur le port 53 de ns2
        ns2_ports_named = eval_tcp_server(
            grade=self, machine_name="ns2", server_name="named"
        )
        ns2_listens = ns2_ports_named is not None and 53 in ns2_ports_named
        self.add_grade_element(
            title=no_tr("ns2_bind_running"),
            max_grade=2,
            grade=2 * int(ns2_listens),
            grade_part=part3,
            description=tr("bind9 (named) écoute sur le port 53 de ns2"),
        )

        # 3.b — réponses correctes pour chaque enregistrement
        # Exécutées depuis h1 (machine cachée dans net1) pour ne pas dépendre de
        # la configuration de m1.

        # SOA — réponse non vide et flag aa (autorité) côté serveur. Utilise
        # `self.test` directement car nous avons besoin de la sortie complète
        # (status / flags), pas seulement de la réponse `+short`.
        out_soa, code_soa = self.test(
            "h1",
            f"dig +time=2 +tries=1 +noshort @{ns2_ip} {BIND_ZONE} SOA",
            allow_error=True,
        )
        soa_ok = (
                code_soa == 0
                and "status: NOERROR" in (out_soa or "")
                and "flags:" in (out_soa or "")
                and " aa " in (out_soa or "").split("flags:", 1)[1].split(";", 1)[0]
        )
        self.add_grade_element(
            title=no_tr("ns2_soa"),
            max_grade=2,
            grade=2 * int(soa_ok),
            grade_part=part3,
            description=tr("ns2 fait autorité (flag aa) sur la zone {BIND_ZONE}").format(BIND_ZONE=BIND_ZONE),
        )

        # A records
        for name, expected, key, points in (
                (f"www.{BIND_ZONE}", d.part3.bind_www_ip, "ns2_www_a", 2),
                (f"mail.{BIND_ZONE}", d.part3.bind_mail_ip, "ns2_mail_a", 1),
                (f"ns2.{BIND_ZONE}", ns2_ip, "ns2_ns2_a", 1),
        ):
            out, code = test_dig(
                grade=self, machine_name="h1", server_ip=ns2_ip, request=f"{name} A"
            )
            ok = code == 0 and expected in out
            self.add_grade_element(
                title=key,
                max_grade=points,
                grade=points * int(ok),
                grade_part=part3,
                description=tr("A {name} → {expected}").format(name=name, expected=expected),
            )

        # MX
        out_mx, code_mx = test_dig(
            grade=self, machine_name="h1", server_ip=ns2_ip, request=f"{BIND_ZONE} MX"
        )
        mx_ok = (
                code_mx == 0
                and str(d.part3.bind_mx_priority) in out_mx
                and f"mail.{BIND_ZONE}" in out_mx
        )
        self.add_grade_element(
            title=no_tr("ns2_mx"),
            max_grade=2,
            grade=2 * int(mx_ok),
            grade_part=part3,
            description=tr("MX {BIND_ZONE} → {_arg0} mail.{BIND_ZONE}").format(BIND_ZONE=BIND_ZONE,
                                                                               _arg0=d.part3.bind_mx_priority),
        )

        # TXT
        out_txt, code_txt = test_dig(
            grade=self, machine_name="h1", server_ip=ns2_ip, request=f"{BIND_ZONE} TXT"
        )
        txt_ok = code_txt == 0 and d.part3.bind_txt_secret in out_txt
        self.add_grade_element(
            title=no_tr("ns2_txt"),
            max_grade=1,
            grade=int(txt_ok),
            grade_part=part3,
            description=tr("TXT {BIND_ZONE}").format(BIND_ZONE=BIND_ZONE),
        )


_TRANSLATIONS = {
    'en': {
        """
**Sommaire**
""": """
**Contents**
""",
        """
## @@sec:intro@@ Introduction

Le **DNS** (*Domain Name System*) est le service qui traduit les **noms de
domaine** lisibles par un humain (par exemple `www.example.com`) en
**adresses IP** utilisables par les machines (`93.184.216.34`).

Au delà des adresses IP : il permet aussi
de publier toutes sortes d'informations associées à un nom de domaine. 

### Principaux types d'enregistrement

- **`A`** : adresse IPv4 d'un nom ;
- **`AAAA`** : adresse IPv6 d'un nom ;
- **`SOA`** (*Start of Authority*) : paramètres généraux de la zone —
  serveur primaire, adresse de l'administrateur, numéro de série et délais
  de rafraîchissement / nouvelle tentative / expiration / TTL négatif ; il
  y en a exactement un par zone ;
- **`NS`** : les serveurs de nom du domaine ;
- **`CNAME`** : *alias* — fait pointer un nom vers un autre nom canonique
  (un nom portant un `CNAME` ne peut posséder aucun autre enregistrement) ;
- **`DNAME`** : *alias de sous-arbre* — redirige d'un coup tout un
  sous-domaine vers un autre ;
- **`MX`** : nom des serveurs qui reçoivent le courrier du domaine (et
  leur priorité, plus petit = préféré) ;
- **`TXT`** : texte libre, utilisé notamment pour la politique anti-spam
  **SPF**, les signatures **DKIM**, la validation **DMARC**, ou la preuve
  de possession d'un domaine demandée par certains services (Google,
  Microsoft 365, Let's Encrypt en mode DNS-01, …) ;
- **`SRV`** : localisation d'un service (host + port), utilisé par exemple
  par SIP, XMPP, Active Directory, Minecraft… ;
- **`HTTPS`** / **`SVCB`** (*service binding*, RFC 9460) : paramètres de
  connexion à un service publiés dès la requête DNS — support de **HTTP/3**,
  port alternatif, et chiffrement du *ClientHello* (**ECH**) ; de plus en
  plus utilisé par les navigateurs ;
- **`CAA`** : liste des autorités de certification autorisées à émettre un
  certificat TLS pour le domaine ;
- **`TLSA`** (DANE) : empreinte du certificat TLS attendu pour un service ;
- **`SSHFP`** : empreinte de la clé publique SSH d'une machine ;
- **`DNSKEY`** / **`DS`** / **`RRSIG`** / **`NSEC`** (NSEC3) : enregistrements
  de **DNSSEC**, qui signent cryptographiquement la zone pour garantir
  l'authenticité et l'intégrité des réponses (voir plus bas) ;
- **`PTR`** : nom canonique associé à une adresse IP — résolution inverse
  (zone `…in-addr.arpa.`).

### Transport

Historiquement, le DNS fonctionne en **UDP/53** (cas général) et en
**TCP/53** (réponses volumineuses, transferts de zone). Une requête
typique tient dans un seul paquet UDP.

Pour éviter que les requêtes (et donc l'historique de navigation) ne
circulent en clair, des transports chiffrés ont été ajoutés :

- **DoT** — *DNS over TLS* (RFC 7858), port **TCP/853** ;
- **DoH** — *DNS over HTTPS* (RFC 8484), port **TCP/443**, indistinguable
  d'un trafic web classique ;
- **DoQ** — *DNS over QUIC* (RFC 9250), port **UDP/853**, équivalent à
  DoT mais sur QUIC (moins de latence, pas de blocage de tête de file).

Ces transports protègent la confidentialité et l'intégrité **entre le
client et son résolveur**, mais **ne sécurisent pas le contenu des
enregistrements** eux-mêmes (c'est le rôle de DNSSEC).

""": """
## @@sec:intro@@ Introduction

**DNS** (*Domain Name System*) is the service that translates human-readable
**domain names** (e.g. `www.example.com`) into **IP addresses** usable by
machines (`93.184.216.34`).

Beyond IP addresses, DNS is also used to publish all sorts of information
attached to a domain name.

### Main record types

- **`A`**: IPv4 address of a name;
- **`AAAA`**: IPv6 address of a name;
- **`SOA`** (*Start of Authority*): zone-wide parameters — primary server,
  administrator's address, serial number, and refresh / retry / expire /
  negative TTL timers; there is exactly one per zone;
- **`NS`**: the name servers for the domain;
- **`CNAME`**: *alias* — points a name to another canonical name
  (a name carrying a `CNAME` cannot hold any other record);
- **`DNAME`**: *subtree alias* — redirects an entire sub-domain to another;
- **`MX`**: names of the mail servers for the domain (and their priority,
  smaller = preferred);
- **`TXT`**: free-form text, used notably for the anti-spam **SPF** policy,
  **DKIM** signatures, **DMARC** validation, or to prove ownership of a
  domain to a third-party service (Google, Microsoft 365, Let's Encrypt in
  DNS-01 mode, …);
- **`SRV`**: location of a service (host + port), used for example by SIP,
  XMPP, Active Directory, Minecraft…;
- **`HTTPS`** / **`SVCB`** (*service binding*, RFC 9460): service connection
  parameters published directly in the DNS reply — support for **HTTP/3**,
  alternative port, and *ClientHello* encryption (**ECH**); increasingly
  used by browsers;
- **`CAA`**: list of certificate authorities authorised to issue a TLS
  certificate for the domain;
- **`TLSA`** (DANE): fingerprint of the TLS certificate expected for a service;
- **`SSHFP`**: fingerprint of a machine's SSH public key;
- **`DNSKEY`** / **`DS`** / **`RRSIG`** / **`NSEC`** (NSEC3): **DNSSEC**
  records, which cryptographically sign a zone to guarantee the authenticity
  and integrity of responses (see below);
- **`PTR`**: canonical name associated with an IP address — reverse
  resolution (zone `…in-addr.arpa.`).

### Transport

Historically, DNS runs over **UDP/53** (general case) and **TCP/53** (large
responses, zone transfers). A typical query fits inside a single UDP packet.

To prevent queries (and therefore browsing history) from travelling in the
clear, encrypted transports were added:

- **DoT** — *DNS over TLS* (RFC 7858), port **TCP/853**;
- **DoH** — *DNS over HTTPS* (RFC 8484), port **TCP/443**, indistinguishable
  from regular web traffic;
- **DoQ** — *DNS over QUIC* (RFC 9250), port **UDP/853**, equivalent to DoT
  but over QUIC (lower latency, no head-of-line blocking).

These transports protect the confidentiality and integrity of traffic
**between the client and its resolver**, but **do not secure the contents of
the records themselves** (that is DNSSEC's job).

""",
        """
Sur la machine **`ns1`** (IP `{ns1_ip}`), installez et configurez un serveur
`unbound` qui :

- écoute sur l'interface du LAN (UDP/53 et TCP/53) ;
- accepte les requêtes provenant uniquement du réseau `{_arg0}` ;
- transfère (forward) toutes les requêtes vers le serveur amont `gw`
  (`{gw_ip}`).

Vous éviterez de toucher à `/etc/unbound/unbound.conf` (qui inclut déjà
`/etc/unbound/unbound.conf.d/*.conf`) ; placez plutôt votre configuration dans
un fichier `/etc/unbound/unbound.conf.d/lab.conf`.

La directive de transfert est :

```
forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

⚠️ **Piège DNSSEC** : par défaut, `unbound` valide les réponses contre la
chaîne DNSSEC ancrée à la racine `.`. Or la zone `{LAB_ZONE}` est interne au
TP — elle n'existe pas dans la racine DNS publique, donc la validation
échoue et `unbound` renvoie `SERVFAIL` à la place de la réponse de `gw`.
Désactivez la validation DNSSEC pour cette zone en ajoutant, dans la
section `server:` :

```
domain-insecure: "{LAB_ZONE}"
```

Démarrez le service avec `systemctl start unbound` une fois la configuration
écrite : les machines du TP n'ont pas d'IPv6, et avec sa configuration par
défaut `unbound` ne démarre pas (il veut écouter sur `::1`). Après plusieurs
échecs, systemd refuse de le relancer pendant une dizaine de secondes
(`systemctl reset-failed unbound` lève ce blocage ; voir la section
@@ref:unbound@@ des Informations). Vérifiez avec
`ss -tulnp | grep :53` qu'il écoute bien.

Testez ensuite le serveur en effectuant des requêtes avec `dig` depuis `m1` (qui est dans `net1`, donc autorisé)  et
depuis `m2` (qui doit donner un statut `REFUSED`).
""": """
On machine **`ns1`** (IP `{ns1_ip}`), install and configure an
`unbound` server that:

- listens on the LAN interface (UDP/53 and TCP/53);
- accepts queries from the `{_arg0}` network only;
- forwards every query to the upstream server `gw` (`{gw_ip}`).

Avoid editing `/etc/unbound/unbound.conf` (which already includes
`/etc/unbound/unbound.conf.d/*.conf`); place your configuration in a separate
file `/etc/unbound/unbound.conf.d/lab.conf` instead.

The forwarding directive is:

```
forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

⚠️ **DNSSEC pitfall**: by default, `unbound` validates responses against the
DNSSEC chain anchored at the root `.`. The `{LAB_ZONE}` zone is internal to
the lab — it does not exist in the public DNS root, so validation fails and
`unbound` returns `SERVFAIL` instead of `gw`'s response. Disable DNSSEC
validation for this zone by adding the following inside the `server:`
section:

```
domain-insecure: "{LAB_ZONE}"
```

Start the service with `systemctl start unbound` once the configuration is
written: the machines of this lab have no IPv6, and with its default
configuration `unbound` does not start (it wants to listen on `::1`). After
several failures, systemd refuses to start it again for about ten seconds
(`systemctl reset-failed unbound` lifts that block; see section
@@ref:unbound@@ of the Informations tab). Confirm it is listening
with `ss -tulnp | grep :53`.

Then test the server with `dig` from `m1` (which is in `net1` and therefore
allowed) and from `m2` (which should get a `REFUSED` status).
""",
        """
Sur la machine **`ns2`**, installez et configurez un serveur
`bind9` faisant **autorité** sur la zone `{BIND_ZONE}`.

La zone devra contenir **exactement** les enregistrements suivants (en plus du
SOA et du NS qui désigne `ns2.{BIND_ZONE}`) :

| nom                          |   type    | valeur                                |
|------------------------------|-----------|---------------------------------------|
| `ns2.{BIND_ZONE}`            | A         | `{ns2_ip}`                            |
| `www.{BIND_ZONE}`            | A         | `{_arg0}`                     |
| `mail.{BIND_ZONE}`           | A         | `{_arg1}`                    |
| `{BIND_ZONE}`                | MX        | `{_arg2} mail.{BIND_ZONE}.` |
| `{BIND_ZONE}`                | TXT       | `"{_arg3}"`               |

Marche à suivre (`bind9` est déjà installé sur la machine) :

1. Déclarer la zone dans `/etc/bind/named.conf.local` :
   ```
   zone "{BIND_ZONE}" {{
       type master;
       file "/etc/bind/db.{BIND_ZONE}";
   }};
   ```
2. Créer le fichier de zone `/etc/bind/db.{BIND_ZONE}` (vous pouvez vous
   inspirer de `/etc/bind/db.local`). N'oubliez pas d'incrémenter le
   numéro de série du SOA à chaque modification.
3. Vérifier la configuration et la zone :
   ```
   named-checkconf
   named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
   ```
4. Démarrer le service : `systemctl restart named` (ou `bind9` selon la
   distribution).

Testez le serveur depuis `m1` en effectuant des requêtes avec `dig`.
""": """
On machine **`ns2`**, install and configure a `bind9` server that is
**authoritative** for the `{BIND_ZONE}` zone.

The zone must contain **exactly** the following records (in addition to the
SOA and the NS pointing to `ns2.{BIND_ZONE}`):

| name                         |   type    | value                                 |
|------------------------------|-----------|---------------------------------------|
| `ns2.{BIND_ZONE}`            | A         | `{ns2_ip}`                            |
| `www.{BIND_ZONE}`            | A         | `{_arg0}`                             |
| `mail.{BIND_ZONE}`           | A         | `{_arg1}`                             |
| `{BIND_ZONE}`                | MX        | `{_arg2} mail.{BIND_ZONE}.`           |
| `{BIND_ZONE}`                | TXT       | `"{_arg3}"`                           |

Procedure (`bind9` is already installed on the machine):

1. Declare the zone in `/etc/bind/named.conf.local`:
   ```
   zone "{BIND_ZONE}" {{
       type master;
       file "/etc/bind/db.{BIND_ZONE}";
   }};
   ```
2. Create the zone file `/etc/bind/db.{BIND_ZONE}` (you can use
   `/etc/bind/db.local` as a template). Don't forget to increment the SOA
   serial number after each change.
3. Check the configuration and the zone:
   ```
   named-checkconf
   named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
   ```
4. Start the service: `systemctl restart named` (or `bind9` depending on the
   distribution).

Test the server from `m1` using `dig`.
""",
        """            
À partir de la machine `m1`, le serveur DNS configuré (`/etc/resolv.conf`) est `gw` (`{gw_ip}`). 
Ce serveur fait autorité sur la zone interne **`{LAB_ZONE}`**.

Utilisez `dig` pour interroger ce serveur et répondre aux questions ci-dessous :

- adresse IPv4 de `host1.{LAB_ZONE}` : @@{{host1_a:[0-9.]+}}@@
- adresse IPv4 de `host2.{LAB_ZONE}` : @@{{host2_a:[0-9.]+}}@@
- cible du `CNAME` de `www.{LAB_ZONE}` (FQDN, sans le point final) : @@{{www_cname:[A-Za-z0-9._-]+}}@@
- nom du serveur de messagerie (MX) du domaine `{LAB_ZONE}` (FQDN, sans le point final) : @@{{mx_target:[A-Za-z0-9._-]+}}@@
- priorité du champ MX : @@{{mx_priority:[0-9]+}}@@
- valeur du champ TXT du domaine `{LAB_ZONE}` (sans les guillemets) : @@{{txt:.+}}@@
- nom (PTR) associé à l'adresse `{_arg0}` (FQDN, sans le point final) : @@{{ptr:[A-Za-z0-9._-]+}}@@
""": """
From machine `m1`, the configured DNS server (`/etc/resolv.conf`) is `gw` (`{gw_ip}`).
That server is authoritative for the internal zone **`{LAB_ZONE}`**.

Use `dig` to query this server and answer the questions below:

- IPv4 address of `host1.{LAB_ZONE}`: @@{{host1_a:[0-9.]+}}@@
- IPv4 address of `host2.{LAB_ZONE}`: @@{{host2_a:[0-9.]+}}@@
- target of the `CNAME` for `www.{LAB_ZONE}` (FQDN, without the trailing dot): @@{{www_cname:[A-Za-z0-9._-]+}}@@
- name of the mail server (MX) for domain `{LAB_ZONE}` (FQDN, without the trailing dot): @@{{mx_target:[A-Za-z0-9._-]+}}@@
- priority of the MX record: @@{{mx_priority:[0-9]+}}@@
- value of the TXT record for domain `{LAB_ZONE}` (without quotes): @@{{txt:.+}}@@
- name (PTR) associated with address `{_arg0}` (FQDN, without the trailing dot): @@{{ptr:[A-Za-z0-9._-]+}}@@
""",
        """## @@sec:namespace@@ Espace de noms hiérarchique

Les noms DNS forment un arbre lu **de droite à gauche**, séparé par des
points :

```
    .                           ← racine (point final)
    |
    com   fr   org   ...        ← TLD (Top-Level Domains)
    |
    example                     ← domaine de 2ᵉ niveau
    |
    www   mail   ns1            ← sous-domaines / hôtes
```

Un nom **pleinement qualifié** (FQDN) se termine par un point :
`www.example.com.`. À chaque niveau, un **serveur faisant autorité** gère
sa **zone** et délègue les sous-zones via des enregistrements **NS**.

### Format d'un nom de domaine

Chaque composant entre deux points est appelé un **label**. Le format est
défini à l'origine par les RFC 952 / 1035 (règle dite *LDH — Letters,
Digits, Hyphen*) :

- caractères autorisés : lettres **`a–z`**, chiffres **`0–9`** et **trait
  d'union** `-` ;
- un label ne peut **pas** commencer ni se terminer par `-` ;
- longueur d'un label : **1 à 63 octets** ;
- longueur totale du FQDN : **253 octets** maximum ;
- **insensible à la casse** : `Example.COM` ≡ `example.com`.

L'underscore `_` n'est pas autorisé dans un nom d'hôte au sens strict,
mais il est couramment utilisé dans des labels « techniques »
(par exemple `_sip._tcp.example.com` pour un enregistrement SRV,
`_dmarc.example.com` pour DMARC).

### Noms non-ASCII (IDN)

Le DNS « historique » ne transporte que de l'ASCII. Pour permettre les
domaines comprenant des caractères Unicode (accentués, idéogrammes,
cyrillique, arabe…), la norme **IDNA** (*Internationalized Domain Names
in Applications*, RFC 5890 et suivantes) définit un encodage réversible
appelé **Punycode** (RFC 3492). Chaque label non-ASCII est transformé en
une chaîne ASCII préfixée par **`xn--`**, par exemple :

| nom Unicode    | forme ASCII (Punycode) |
|----------------|------------------------|
| `café.fr`      | `xn--caf-dma.fr`       |
| `münchen.de`   | `xn--mnchen-3ya.de`    |
| `日本.jp`      | `xn--wgv71a.jp`        |

Les serveurs DNS ne voient que la forme `xn--…`. C'est le **client**
(navigateur, client mail…) qui convertit dans les deux sens. Cela ouvre
la porte à des attaques d'**homographie** (`pаypal.com` avec un `а`
cyrillique ressemble à `paypal.com`) — les navigateurs affichent donc
parfois la forme Punycode lorsque le mélange de scripts est jugé
suspect.

""": """## @@sec:namespace@@ Hierarchical namespace

DNS names form a tree read **right to left**, separated by dots:

```
    .                           ← root (trailing dot)
    |
    com   fr   org   ...        ← TLDs (Top-Level Domains)
    |
    example                     ← 2nd-level domain
    |
    www   mail   ns1            ← sub-domains / hosts
```

A **fully qualified name** (FQDN) ends with a dot: `www.example.com.`. At
each level, an **authoritative server** manages its **zone** and delegates
sub-zones via **NS** records.

### Domain-name format

Each component between two dots is called a **label**. The format was
originally defined by RFC 952 / 1035 (the so-called *LDH — Letters, Digits,
Hyphen* rule):

- allowed characters: letters **`a–z`**, digits **`0–9`** and the
  **hyphen** `-`;
- a label **cannot** start or end with `-`;
- label length: **1 to 63 bytes**;
- total FQDN length: **253 bytes** maximum;
- **case-insensitive**: `Example.COM` ≡ `example.com`.

The underscore `_` is not allowed in a host name in the strict sense, but it
is commonly used in "technical" labels (e.g. `_sip._tcp.example.com` for an
SRV record, `_dmarc.example.com` for DMARC).

### Non-ASCII names (IDN)

Historical DNS only carries ASCII. To support domains containing Unicode
characters (accented letters, ideographs, Cyrillic, Arabic, …), the **IDNA**
standard (*Internationalized Domain Names in Applications*, RFC 5890 and
following) defines a reversible encoding called **Punycode** (RFC 3492).
Each non-ASCII label is rewritten as an ASCII string prefixed by **`xn--`**,
for example:

| Unicode name   | ASCII form (Punycode)  |
|----------------|------------------------|
| `café.fr`      | `xn--caf-dma.fr`       |
| `münchen.de`   | `xn--mnchen-3ya.de`    |
| `日本.jp`      | `xn--wgv71a.jp`        |

DNS servers only ever see the `xn--…` form. It is the **client** (browser,
mail client, …) that converts back and forth. This opens the door to
**homograph** attacks (`pаypal.com` with a Cyrillic `а` looks like
`paypal.com`) — browsers therefore sometimes show the Punycode form when a
suspicious mix of scripts is detected.

""",
        """## @@sec:resolution@@ Résolution récursive et itérative

Deux modes de requête coexistent dans le DNS, et il est important de
bien les distinguer.

### Requête récursive (du client vers son résolveur)

Le client (votre navigateur, `dig` sans option particulière, la fonction
`getaddrinfo()` de la libc…) envoie **une seule requête** à son
résolveur et attend **la réponse finale**. Il délègue tout le travail au
résolveur.

Exemple : votre poste demande à son résolveur `www.example.com A` ; il
ne veut pas savoir comment, mais il veut l'adresse IP.

### Requêtes itératives (du résolveur vers les serveurs ayant autorité)

Pour honorer la requête récursive, le résolveur effectue lui-même une
**série de requêtes itératives**. À chaque étape, le serveur interrogé
répond, soit **avec la réponse**, soit avec un **renvoi (*referral*)**
vers les serveurs plus proches de la réponse. Le résolveur descend ainsi
l'arbre, de la racine jusqu'au serveur autoritatif final.

Pour résoudre `www.example.com` depuis un cache vide :

1. Le client interroge son **résolveur** (typiquement le serveur indiqué
   dans `/etc/resolv.conf`) → **requête récursive**.
2. Le résolveur questionne un serveur racine `.` → reçoit **un renvoi**
   vers les serveurs `.com` (section `AUTHORITY` de la réponse).
3. Il interroge `.com` → reçoit un renvoi vers les serveurs de
   `example.com`.
4. Il interroge le serveur de `example.com` → reçoit la **réponse
   finale** : `www.example.com` ↔ `93.184.216.34`.
5. Il **met en cache** la réponse (selon le **TTL** — voir section @@ref:delegation@@) et la
   renvoie au client (qui n'a vu, lui, qu'une seule requête et une
   seule réponse).

Les serveurs racine et les TLD ne font **que** de l'itératif : ils
n'accepteront jamais de résoudre un nom complet pour vous. Inversement,
un résolveur public (FAI, `1.1.1.1`, `8.8.8.8`, votre `unbound`…)
accepte le récursif.

Avec `dig`, l'option **`+norecurse`** envoie une requête sans demander
la récursivité (équivalent itératif). C'est ainsi qu'on peut observer
manuellement chaque étape :

```
dig +norecurse @a.root-servers.net   www.example.com   # renvoie le NS de .com
dig +norecurse @<NS-de-.com>         www.example.com   # renvoie le NS de example.com
dig +norecurse @<NS-de-example.com>  www.example.com   # renvoie la réponse
```

On distingue ainsi deux rôles de serveur :

- **Serveur autoritatif** : détient les données d'une zone (ex. `bind9`
  configuré avec un fichier de zone). Il répond avec le flag **`aa`**
  (*authoritative answer*) et **ne fait pas de récursion**.
- **Serveur récursif / cache** : ne détient aucune zone, il résout pour
  le compte d'un client en faisant les requêtes itératives à sa place,
  puis met en cache (ex. `unbound`).

""": """## @@sec:resolution@@ Recursive and iterative resolution

Two query modes coexist in DNS, and it's important to tell them apart.

### Recursive query (client → its resolver)

The client (your browser, `dig` with no special option, libc's
`getaddrinfo()`, …) sends **a single query** to its resolver and waits for
**the final answer**. It delegates all the work to the resolver.

Example: your machine asks its resolver for `www.example.com A`; it doesn't
care how the resolver gets there, it just wants the IP address.

### Iterative queries (resolver → authoritative servers)

To honour a recursive query, the resolver itself issues a **series of
iterative queries**. At each step, the queried server replies either **with
the answer**, or with a **referral** to servers closer to the answer. The
resolver works its way down the tree, from the root to the final
authoritative server.

To resolve `www.example.com` from an empty cache:

1. The client queries its **resolver** (typically the server listed in
   `/etc/resolv.conf`) → **recursive query**.
2. The resolver asks a `.` root server → receives **a referral** to the
   `.com` servers (`AUTHORITY` section of the reply).
3. It asks `.com` → receives a referral to the servers for `example.com`.
4. It asks an `example.com` server → receives the **final answer**:
   `www.example.com` ↔ `93.184.216.34`.
5. It **caches** the reply (according to its **TTL** — see section @@ref:delegation@@) and returns
   it to the client (which has only seen one query and one reply).

Root servers and TLDs are **iterative only**: they will never resolve a
full name for you. Conversely, a public resolver (your ISP, `1.1.1.1`,
`8.8.8.8`, your own `unbound`, …) accepts recursive queries.

With `dig`, the **`+norecurse`** option sends a query without asking for
recursion (the iterative equivalent). This lets you walk each step
manually:

```
dig +norecurse @a.root-servers.net   www.example.com   # returns the NS of .com
dig +norecurse @<NS-of-.com>         www.example.com   # returns the NS of example.com
dig +norecurse @<NS-of-example.com>  www.example.com   # returns the final answer
```

Two server roles emerge from this:

- **Authoritative server**: holds the data for a zone (e.g. `bind9`
  configured with a zone file). It replies with the **`aa`** flag
  (*authoritative answer*) and **does not perform recursion**.
- **Recursive / caching server**: holds no zone of its own; it resolves on
  a client's behalf by issuing iterative queries and then caches the
  results (e.g. `unbound`).

""",
        """## @@sec:delegation@@ Délégation et TTL

### Délégation

Aucun serveur ne détient l'intégralité du DNS mondial : chaque zone est
**déléguée** à un ou plusieurs serveurs autoritatifs. Cette délégation
se matérialise par un enregistrement **`NS`** dans la zone **parente**.

Exemple : dans la zone `.com`, on trouve

```
example.com.   172800   IN   NS   ns1.example.com.
example.com.   172800   IN   NS   ns2.example.com.
```

Cela signifie : « pour tout ce qui finit en `example.com`, interrogez
`ns1.example.com` ou `ns2.example.com` ». La zone parente ne contient
pas les autres enregistrements de la zone fille — elle ne fait
qu'**aiguiller** le résolveur.

#### Glue records

Petit problème de logique : pour interroger `ns1.example.com`, il faut
connaître son adresse IP… qui elle-même est dans la zone `example.com`.
On a une **dépendance circulaire**. La solution : la zone parente
(`.com`) publie aussi l'adresse IP des serveurs de noms situés *dans* la
zone fille. Ces enregistrements `A`/`AAAA` complémentaires s'appellent
des **glue records** :

```
example.com.       172800  IN  NS    ns1.example.com.
ns1.example.com.   172800  IN  A     192.0.2.53     ← glue
```

### TTL (Time To Live)

Chaque enregistrement DNS est servi avec un **TTL**, exprimé en
secondes, qui indique pendant **combien de temps** un résolveur a le
droit de garder la réponse en cache avant d'aller la rechercher à
nouveau. C'est ce qui permet au DNS de **passer à l'échelle** : sans
cache, les serveurs racine seraient noyés par les requêtes du monde
entier.

Le TTL est un compromis :

- **TTL long** (ex. `86400` = 1 jour) → peu de requêtes, faible charge
  sur les autoritatifs, mais une modification met **longtemps** à se
  propager ;
- **TTL court** (ex. `60` = 1 minute) → mises à jour quasi immédiates,
  mais beaucoup de requêtes, donc plus de latence ressentie et plus de
  charge sur le serveur.

**Bonnes pratiques** :

- Pour des enregistrements stables, prendre **plusieurs heures à
  plusieurs jours**.
- Quelques jours **avant** une migration prévue (changement d'IP),
  baisser préventivement le TTL (par exemple à 60–300 s) pour que le
  basculement soit rapide, puis remonter le TTL une fois la migration
  validée.
- Un TTL court permet aussi de faire de la **répartition de charge**
  (*load balancing*) très simple, sans aucun équipement dédié :

    - **DNS round-robin** : on publie plusieurs enregistrements `A`
      pour le même nom, un par serveur ; le résolveur reçoit la liste
      complète mais l'**ordre est permuté** à chaque réponse, ce qui
      répartit les clients sur les différents backends :

      ```
      $TTL 60
      www  IN  A  192.0.2.10
      www  IN  A  192.0.2.11
      www  IN  A  192.0.2.12
      ```

    - **Failover** : si un backend tombe, on retire son enregistrement
      `A` ; un TTL court (30–60 s) garantit que les clients arrêtent
      vite de l'utiliser. Avec un TTL long, le serveur en panne
      continuerait d'être contacté pendant des heures.
    - **Géo-DNS / réponse contextuelle** : un serveur autoritatif
      « intelligent » (route53, PowerDNS, …) renvoie un A différent
      selon la zone géographique du résolveur ; ne fonctionne que si
      le TTL est suffisamment court pour ne pas figer un mauvais
      choix.

  Limites à connaître : le DNS ne sait pas si un backend est sain
  (pas de health-check natif), les clients peuvent ignorer l'ordre des
  réponses, et certains résolveurs ne respectent pas strictement le
  TTL (ils l'allongent ou le raccourcissent à leur sauce).

Dans un fichier de zone bind, on définit un TTL **par défaut** avec
`$TTL` (en tête de fichier) et on peut le surcharger
**par enregistrement** :

```
$TTL 3600                              ; défaut : 1 h
www      IN  A    192.0.2.10           ; hérite du $TTL
api  60  IN  A    192.0.2.20           ; TTL spécifique : 60 s
```

Le **SOA** porte aussi un champ « TTL minimum » : depuis la RFC 2308,
celui-ci sert de TTL pour les **réponses négatives** (`NXDOMAIN`),
c'est-à-dire combien de temps le résolveur a le droit de garder en
cache le fait qu'un nom **n'existe pas**.

""": """## @@sec:delegation@@ Delegation and TTL

### Delegation

No single server holds the entire global DNS: each zone is **delegated** to
one or more authoritative servers. This delegation takes the form of an
**`NS`** record in the **parent** zone.

Example: in the `.com` zone, we find

```
example.com.   172800   IN   NS   ns1.example.com.
example.com.   172800   IN   NS   ns2.example.com.
```

This means: "for anything ending in `example.com`, ask `ns1.example.com` or
`ns2.example.com`". The parent zone does not hold the other records of the
child zone — it only **points** the resolver to the right place.

#### Glue records

There is a chicken-and-egg problem: to query `ns1.example.com`, you need
its IP address… which itself lives inside the `example.com` zone. That's a
**circular dependency**. The fix: the parent zone (`.com`) also publishes
the IP addresses of name servers that sit *inside* the child zone. These
extra `A` / `AAAA` records are called **glue records**:

```
example.com.       172800  IN  NS    ns1.example.com.
ns1.example.com.   172800  IN  A     192.0.2.53     ← glue
```

### TTL (Time To Live)

Every DNS record is served with a **TTL**, expressed in seconds, which
tells a resolver **how long** it may keep the answer in cache before
fetching it again. That is what lets DNS **scale**: without caching, the
root servers would be swamped by queries from the entire planet.

The TTL is a trade-off:

- **long TTL** (e.g. `86400` = 1 day) → few queries, low load on the
  authoritative servers, but a change takes a **long time** to propagate;
- **short TTL** (e.g. `60` = 1 minute) → near-instant updates, but lots of
  queries, so more perceived latency and more load on the server.

**Best practices**:

- For stable records, use **several hours to several days**.
- A few days **before** a planned migration (IP change), preemptively
  lower the TTL (e.g. to 60–300 s) so the switch-over is quick, then raise
  the TTL again once the migration is validated.
- A short TTL also enables very simple **load balancing** without any
  dedicated hardware:

    - **DNS round-robin**: publish several `A` records for the same name,
      one per server; the resolver gets the full list but the **order is
      rotated** on each response, spreading clients across the backends:

      ```
      $TTL 60
      www  IN  A  192.0.2.10
      www  IN  A  192.0.2.11
      www  IN  A  192.0.2.12
      ```

    - **Failover**: if a backend goes down, remove its `A` record; a short
      TTL (30–60 s) ensures clients stop using it quickly. With a long
      TTL, the failed server would keep being contacted for hours.
    - **Geo-DNS / context-aware responses**: a "smart" authoritative
      server (Route 53, PowerDNS, …) returns a different `A` depending on
      the resolver's geographical region; only useful if the TTL is short
      enough not to lock in a bad choice.

  Caveats to keep in mind: DNS has no native notion of backend health (no
  health checks), clients may ignore the order of records, and some
  resolvers don't strictly honour the TTL (they may extend or shorten it).

In a bind zone file, you set a **default** TTL with `$TTL` (at the top of
the file) and can override it **per record**:

```
$TTL 3600                              ; default: 1 h
www      IN  A    192.0.2.10           ; inherits $TTL
api  60  IN  A    192.0.2.20           ; specific TTL: 60 s
```

The **SOA** also carries a "minimum TTL" field: since RFC 2308 this is
used as the TTL for **negative responses** (`NXDOMAIN`) — i.e. how long a
resolver may cache the fact that a name **does not exist**.

""",
        """## @@sec:reverse@@ DNS inverse (résolution inverse)

Jusqu'ici nous avons traduit un **nom** en **adresse IP** (résolution
*directe*). L'opération opposée — retrouver le **nom** associé à une
**adresse IP** — s'appelle la **résolution inverse** (*reverse DNS*).
Elle est utilisée par exemple par les serveurs de messagerie (un serveur
SMTP dont l'IP « ne résout pas en inverse » est souvent jugé suspect),
par les journaux (`sshd`, serveurs web) pour afficher un nom plutôt
qu'une IP, ou encore par `traceroute`.

### L'arborescence `in-addr.arpa`

Le DNS ne sait parcourir son arbre que **de droite à gauche** (du TLD
vers les feuilles). Pour pouvoir « chercher » une adresse IP comme on
cherche un nom, on la représente sous forme de nom de domaine dans une
zone spéciale : **`in-addr.arpa`** (pour IPv4) et **`ip6.arpa`** (pour
IPv6).

L'astuce : la partie **la plus significative** d'une adresse IP est **à
gauche** (`192` dans `192.0.2.10`), alors que la partie la plus
significative d'un nom DNS est **à droite** (`com` dans
`www.example.com`). On **inverse donc l'ordre des octets** avant
d'ajouter le suffixe `.in-addr.arpa` :

```
adresse IP           192.0.2.10
nom PTR         10.2.0.192.in-addr.arpa.
```

Cela respecte la délégation : le bloc `192.0.2.0/24` correspond à la
zone `2.0.192.in-addr.arpa`, déléguée par le propriétaire du bloc
(typiquement votre RIR ou votre FAI), exactement comme `example.com` est
délégué dans `.com`.

### L'enregistrement `PTR`

Dans la zone inverse, chaque adresse pointe vers son nom canonique via
un enregistrement **`PTR`** :

```
10   IN   PTR   www.example.com.
```

(ici `10` est relatif à la zone `2.0.192.in-addr.arpa`, l'entrée
complète est donc `10.2.0.192.in-addr.arpa. → www.example.com.`)

⚠️ Résolution directe et résolution inverse sont **indépendantes** :
rien n'oblige le `PTR` d'une IP à correspondre au `A` du nom. Un `A`
peut exister sans `PTR` et inversement. Les deux zones sont gérées
séparément, souvent même par des entités différentes : vous gérez le
`A` de votre nom, mais c'est votre FAI qui contrôle le `PTR` de votre
adresse.



### Interroger avec `dig`

`dig` propose l'option **`-x`** qui construit automatiquement le nom
`in-addr.arpa` pour vous :

```
dig -x 192.0.2.10                          # résolution inverse (PTR)
dig 10.2.0.192.in-addr.arpa. PTR +short    # forme explicite équivalente
```

### Résolution inverse en IPv6 (`ip6.arpa`)

Le principe est le même qu'en IPv4, mais la zone spéciale est
**`ip6.arpa`** et le découpage se fait au **quartet** (un chiffre
hexadécimal, soit 4 bits) et non plus à l'octet. L'adresse est d'abord
**développée en forme complète** (sans `::`, tous les zéros écrits),
puis on **inverse l'ordre des quartets** et on intercale un point entre
chacun :

```
adresse IPv6     2001:db8::1
forme étendue    2001:0db8:0000:0000:0000:0000:0000:0001
nom PTR          1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
```

Le nom inverse comporte donc toujours **32 quartets** (128 bits / 4),
séparés par des points, suivis du suffixe `.ip6.arpa.`. La délégation
suit le même principe qu'en IPv4 : un préfixe `/48` correspond à une
zone de 12 quartets sous `ip6.arpa`, un `/64` à 16 quartets, etc.

Dans le fichier de zone, l'enregistrement `PTR` s'écrit comme en
IPv4 :

```
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR www.example.com.
```

`dig -x` gère également les adresses IPv6 et construit automatiquement
le nom `ip6.arpa` correspondant :

```
dig -x 2001:db8::1                         # résolution inverse IPv6 (PTR)
```

""": """## @@sec:reverse@@ Reverse DNS (reverse resolution)

So far we have been translating a **name** into an **IP address** (*forward*
resolution). The opposite operation — finding the **name** associated with
an **IP address** — is called **reverse resolution** (*reverse DNS*). It
is used, for example, by mail servers (an SMTP server whose IP "doesn't
reverse-resolve" is often considered suspect), by log readers (`sshd`,
web servers) to display a name rather than an IP, or by `traceroute`.

### The `in-addr.arpa` tree

DNS can only walk its tree **right to left** (from TLD towards the
leaves). To be able to "look up" an IP address the same way we look up a
name, the address is represented as a domain name in a special zone:
**`in-addr.arpa`** (for IPv4) and **`ip6.arpa`** (for IPv6).

The trick: the **most significant** part of an IP address sits on the
**left** (`192` in `192.0.2.10`), whereas the most significant part of a
DNS name sits on the **right** (`com` in `www.example.com`). We therefore
**reverse the byte order** before appending the `.in-addr.arpa` suffix:

```
IP address           192.0.2.10
PTR name        10.2.0.192.in-addr.arpa.
```

This honours delegation: the `192.0.2.0/24` block corresponds to the zone
`2.0.192.in-addr.arpa`, delegated by the owner of the block (typically
your RIR or ISP), exactly as `example.com` is delegated under `.com`.

### The `PTR` record

In the reverse zone, each address points to its canonical name via a
**`PTR`** record:

```
10   IN   PTR   www.example.com.
```

(here `10` is relative to the zone `2.0.192.in-addr.arpa`, so the full
entry is `10.2.0.192.in-addr.arpa. → www.example.com.`)

⚠️ Forward and reverse resolutions are **independent**: nothing forces an
IP's `PTR` to match its name's `A` record. An `A` can exist without a
`PTR`, and vice versa. The two zones are managed separately, often by
different parties: you manage the `A` of your name, but your ISP controls
the `PTR` for your address.



### Querying with `dig`

`dig` offers the **`-x`** option, which automatically builds the
`in-addr.arpa` name for you:

```
dig -x 192.0.2.10                          # reverse resolution (PTR)
dig 10.2.0.192.in-addr.arpa. PTR +short    # equivalent explicit form
```

### IPv6 reverse resolution (`ip6.arpa`)

The principle is the same as in IPv4, but the special zone is
**`ip6.arpa`** and the split happens at the **nibble** (one hex digit,
i.e. 4 bits) rather than the byte. The address is first **expanded to its
full form** (no `::`, all zeros written out), then the **nibbles are
reversed** and joined with dots:

```
IPv6 address     2001:db8::1
expanded form    2001:0db8:0000:0000:0000:0000:0000:0001
PTR name         1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
```

The reverse name therefore always contains **32 nibbles** (128 bits / 4),
separated by dots, followed by the `.ip6.arpa.` suffix. Delegation follows
the same principle as in IPv4: a `/48` prefix corresponds to a 12-nibble
zone under `ip6.arpa`, a `/64` to 16 nibbles, etc.

In the zone file the `PTR` record is written exactly as in IPv4:

```
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR www.example.com.
```

`dig -x` also handles IPv6 addresses and builds the corresponding
`ip6.arpa` name automatically:

```
dig -x 2001:db8::1                         # IPv6 reverse resolution (PTR)
```

""",
        """## @@sec:unbound@@ Le résolveur cache `unbound`

**Unbound** (NLnet Labs) est un serveur DNS **récursif** et **cache**
(section @@ref:resolution@@) : il résout les noms pour le compte de ses
clients, garde les réponses en cache le temps de leur TTL (section
@@ref:delegation@@) et **valide DNSSEC** par défaut (section
@@ref:dnssec@@). Il ne fait autorité sur aucune zone : pour publier une
zone, on utilise un serveur autoritatif comme `bind9` (section
@@ref:zonefile@@) ; unbound sait tout au plus servir quelques
enregistrements locaux. Sous Debian : paquet `unbound`, service systemd
`unbound`.

### Les fichiers de configuration (Debian)

- `/etc/unbound/unbound.conf` : le fichier principal ; sous Debian il ne
  contient qu'une ligne utile,
  `include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"` ;
- `/etc/unbound/unbound.conf.d/*.conf` : tous ces fichiers sont lus. Le
  paquet y place `root-auto-trust-anchor-file.conf` (l'ancre de confiance
  DNSSEC de la racine, `/var/lib/unbound/root.key`) et
  `remote-control.conf` (qui active `unbound-control`, voir plus bas).
  On écrit **sa** configuration dans un fichier à soi (par exemple
  `lab.conf`), sans toucher aux fichiers du paquet.

Le fichier `/var/lib/unbound/root.key` n'est créé que lorsque le service
démarre (même si ce démarrage échoue) : sur une machine où unbound n'a
jamais été lancé, `unbound-checkconf` s'arrête sur
`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`,
sans que votre configuration soit en cause.

### Syntaxe

La configuration est découpée en **clauses** — `server:`,
`forward-zone:`, `stub-zone:`, `remote-control:` — suivies de lignes
`option: valeur` qui appartiennent à la dernière clause ouverte.
L'indentation n'est qu'une convention ; `#` commence un commentaire ;
beaucoup d'options se répètent (plusieurs `interface:`,
`access-control:`, `forward-addr:`…) et une clause `server:` peut figurer
dans plusieurs fichiers.

### Les options principales de `server:`

| option (exemple)                    | rôle                                                       | par défaut                              |
|-------------------------------------|------------------------------------------------------------|-----------------------------------------|
| `interface: 0.0.0.0`                | adresse d'écoute, une ligne par adresse (`0.0.0.0` : toutes les adresses IPv4) | `127.0.0.1` et `::1` seulement |
| `port: 53`                          | port d'écoute, en UDP et en TCP                            | `53`                                    |
| `access-control: 192.0.2.0/24 allow`| qui a le droit d'interroger le serveur                     | `127.0.0.0/8` et `::1` seulement        |
| `domain-insecure: "example.lan"`    | pas de validation DNSSEC pour ce nom et ses sous-domaines  | —                                       |
| `do-ip6: no`                        | ne pas utiliser IPv6 (ni pour écouter, ni pour interroger) | `yes`                                   |
| `cache-max-ttl: 86400`              | TTL maximal d'une réponse gardée en cache (`cache-min-ttl` : minimal) | `86400` (`0`)                |
| `verbosity: 1`                      | niveau de détail du journal (0 à 5)                        | `1`                                     |
| `log-queries: yes`                  | une ligne par requête reçue dans le journal (`info: 192.0.2.20 www.example.com. A IN`) | `no` |

⚠️ Les machines du TP n'ont pas d'IPv6 : avec la configuration par défaut,
unbound ne peut pas écouter sur `::1` et **ne démarre pas**
(`can't bind socket: Cannot assign requested address for ::1 port 53`,
puis `fatal error: could not open ports`). Une ligne `interface:` (ou
`do-ip6: no`) règle le problème.

Les actions d'`access-control` :

- `allow` : répond aux requêtes **récursives** ; une requête sans le bit
  `RD` (`dig +norecurse`) reçoit `REFUSED` ;
- `allow_snoop` : accepte aussi les requêtes non récursives (on peut alors
  lire le contenu du cache) ;
- `refuse` : répond `REFUSED` — c'est le sort de toute adresse non
  listée ;
- `deny` : ne répond rien du tout (le client attend, puis `timed out`).

Le réseau le plus précis l'emporte, et la machine elle-même
(`127.0.0.0/8`) reste autorisée même si on ne la cite pas.

### Résoudre soi-même ou transmettre : `forward-zone`, `stub-zone`

Sans autre indication, unbound résout **lui-même** chaque nom en partant
des serveurs racine, dont il connaît les adresses (requêtes itératives,
section @@ref:resolution@@). Deux clauses changent cela pour une partie
de l'arbre.

Avec **`forward-zone`**, les requêtes pour les noms sous `name` sont
**transmises** à un autre **résolveur** (celui du FAI, de l'entreprise…),
avec le bit `RD` : ce résolveur fait tout le travail et renvoie la réponse
finale, qu'unbound garde en cache. `name: "."` couvre tout l'arbre :

```
forward-zone:
    name: "."                    # tous les noms
    forward-addr: 192.0.2.53     # un ou plusieurs résolveurs amont
```

Avec **`stub-zone`**, unbound interroge directement les **serveurs
autoritatifs** d'une zone que la racine ne lui ferait pas trouver (une
zone interne), comme si une délégation les lui avait indiqués :

```
stub-zone:
    name: "example.lan"
    stub-addr: 192.0.2.10        # serveur autoritatif de example.lan
```

La zone la plus précise l'emporte : avec les deux clauses ci-dessus, les
noms sous `example.lan` vont à `192.0.2.10`, tous les autres à
`192.0.2.53`. Une zone interne n'existe pas dans la racine publique : la
validation DNSSEC échoue (`SERVFAIL`) tant qu'on ne la déclare pas avec
`domain-insecure` (section @@ref:dnssec@@).

### Données locales : `local-zone`, `local-data`

unbound peut répondre lui-même pour quelques noms, sans serveur
autoritatif — c'est ainsi que `gw` sert la zone de la partie 1 :

```
server:
    local-zone: "example.lan." static
    local-data: "www.example.lan.  IN A 192.0.2.10"
    local-data: "mail.example.lan. IN A 192.0.2.25"
    local-data: "example.lan.      IN MX 10 mail.example.lan."
    local-data: 'example.lan.      IN TXT "v=spf1 -all"'
    local-data-ptr: "192.0.2.10 www.example.lan."
```

- `static` : un nom de la zone sans `local-data` reçoit `NXDOMAIN` ;
  `transparent` : il est résolu normalement ;
- ces réponses portent le flag `aa` ; leur TTL est de 3600 s, sauf s'il
  est écrit dans la ligne (`"www.example.lan. 300 IN A 192.0.2.10"`) ;
- `local-data-ptr` crée le `PTR` de la résolution inverse (section
  @@ref:reverse@@).

unbound a aussi une centaine de zones locales à lui, auxquelles il répond
`NXDOMAIN` sans rien demander à personne : `test.`, `invalid.`,
`onion.`, `home.arpa.`, et les zones inverses des réseaux privés
(RFC 1918 : `10.in-addr.arpa.`, `168.192.in-addr.arpa.`…) et des réseaux
de documentation ; `localhost` y donne `127.0.0.1`.
`unbound-control list_local_zones` les liste toutes. Un `dig -x` d'une
adresse privée, comme celles de ce TP, reçoit donc `NXDOMAIN` d'unbound
lui-même ; pour qu'il transmette quand même une de ces zones, on la
déclare `nodefault` (`local-zone: "10.in-addr.arpa." nodefault`).

### Un exemple complet

`/etc/unbound/unbound.conf.d/lab.conf` d'un résolveur qui sert le réseau
`192.0.2.0/24` et transmet toutes les requêtes au résolveur
`198.51.100.53` ; la zone interne `example.lan` n'est pas validée :

```
server:
    interface: 0.0.0.0                   # toutes les adresses IPv4 de la machine
    access-control: 192.0.2.0/24 allow   # le réseau local (127.0.0.0/8 l'est déjà)
    domain-insecure: "example.lan"       # zone interne : pas de validation DNSSEC

forward-zone:
    name: "."
    forward-addr: 198.51.100.53
```

### Démarrer, vérifier, dépanner

```
unbound-checkconf                  # « no errors in /etc/unbound/unbound.conf »
systemctl restart unbound          # (re)démarre avec la nouvelle configuration
systemctl enable unbound           # démarrage automatique au boot
systemctl status unbound           # état et dernières lignes du journal
journalctl -u unbound              # tout le journal du service
ss -tulnp | grep :53               # écoute-t-il, en UDP et en TCP, et sur quelles adresses ?
dig @127.0.0.1 www.example.com     # une requête depuis la machine elle-même
```

`unbound-checkconf` donne le fichier et la ligne de chaque erreur :

```
/etc/unbound/unbound.conf.d/lab.conf:3: error: unknown keyword 'acces-control'
```

Avec une erreur, `systemctl restart unbound` échoue et le serveur ne
répond plus. systemd relance alors le service tout seul ; après cinq
échecs en dix secondes, il refuse de le démarrer
(`Start request repeated too quickly`), même une fois la configuration
corrigée : attendez une dizaine de secondes, ou tapez
`systemctl reset-failed unbound`, puis `systemctl restart unbound`.

Côté client, `dig` dit où chercher :

- `communications error … connection refused` : rien n'écoute sur cette
  adresse (unbound arrêté, ou il n'écoute que sur `127.0.0.1`) ;
- `timed out` : la requête n'a pas eu de réponse (`deny`, machine
  injoignable) ;
- `status: REFUSED` : unbound a reçu la requête mais `access-control` ne
  l'autorise pas ;
- `status: SERVFAIL` : la résolution a échoué (serveur amont injoignable,
  validation DNSSEC en échec…).

### `unbound-control` et le cache

`unbound-control` pilote le serveur en marche, par la socket
`/run/unbound.ctl` que déclare `remote-control.conf` :

```
unbound-control status                   # version, durée de fonctionnement…
unbound-control reload                   # relit la configuration (et vide le cache)
unbound-control list_forwards            # les forward-zone en place
unbound-control list_stubs               # les stub-zone (et la racine)
unbound-control list_local_zones         # les zones locales
unbound-control lookup www.example.com   # les serveurs qu'il interrogerait pour ce nom
unbound-control dump_cache               # le contenu du cache
unbound-control flush www.example.com    # oublie ce nom
unbound-control flush_zone example.com   # oublie toute une zone
```

Le cache s'observe avec `dig` : la même requête, répétée quelques secondes
plus tard, renvoie un TTL diminué du temps écoulé (`3600`, puis `3594`) ;
la réponse vient du cache, sans nouvelle question au serveur amont. Ces
réponses portent les flags `rd ra` mais pas `aa` : elles viennent d'un
cache, pas d'un serveur qui fait autorité (seules les données locales
d'unbound portent `aa`).

""": """## @@sec:unbound@@ The `unbound` caching resolver

**Unbound** (NLnet Labs) is a **recursive**, **caching** DNS server
(section @@ref:resolution@@): it resolves names on behalf of its clients,
keeps the answers in its cache for as long as their TTL allows (section
@@ref:delegation@@) and **validates DNSSEC** by default (section
@@ref:dnssec@@). It is authoritative for no zone: to publish a zone, you
use an authoritative server such as `bind9` (section @@ref:zonefile@@);
at most, unbound can serve a few local records. On Debian: package
`unbound`, systemd service `unbound`.

### Configuration files (Debian)

- `/etc/unbound/unbound.conf`: the main file; on Debian its only useful
  line is
  `include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"`;
- `/etc/unbound/unbound.conf.d/*.conf`: every one of these files is read.
  The package puts `root-auto-trust-anchor-file.conf` there (the DNSSEC
  trust anchor of the root, `/var/lib/unbound/root.key`) and
  `remote-control.conf` (which enables `unbound-control`, see below).
  You write **your** configuration in a file of your own (for example
  `lab.conf`), without touching the package's files.

The file `/var/lib/unbound/root.key` is only created when the service
starts (even if that start fails): on a machine where unbound has never
been started, `unbound-checkconf` stops on
`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`,
through no fault of your configuration.

### Syntax

The configuration is split into **clauses** — `server:`,
`forward-zone:`, `stub-zone:`, `remote-control:` — followed by
`option: value` lines that belong to the last clause opened. Indentation
is only a convention; `#` starts a comment; many options can be repeated
(several `interface:`, `access-control:`, `forward-addr:`…) and a
`server:` clause may appear in several files.

### The main options of `server:`

| option (example)                    | purpose                                                    | default                                 |
|-------------------------------------|------------------------------------------------------------|-----------------------------------------|
| `interface: 0.0.0.0`                | address to listen on, one line per address (`0.0.0.0`: every IPv4 address) | `127.0.0.1` and `::1` only |
| `port: 53`                          | port to listen on, over UDP and TCP                        | `53`                                    |
| `access-control: 192.0.2.0/24 allow`| who may query the server                                   | `127.0.0.0/8` and `::1` only            |
| `domain-insecure: "example.lan"`    | no DNSSEC validation for this name and its subdomains      | —                                       |
| `do-ip6: no`                        | do not use IPv6 (neither to listen nor to send queries)    | `yes`                                   |
| `cache-max-ttl: 86400`              | highest TTL of an answer kept in the cache (`cache-min-ttl`: lowest) | `86400` (`0`)                 |
| `verbosity: 1`                      | level of detail of the log (0 to 5)                        | `1`                                     |
| `log-queries: yes`                  | one line per query received in the log (`info: 192.0.2.20 www.example.com. A IN`) | `no` |

⚠️ The machines of this lab have no IPv6: with the default configuration,
unbound cannot listen on `::1` and **does not start**
(`can't bind socket: Cannot assign requested address for ::1 port 53`,
then `fatal error: could not open ports`). An `interface:` line (or
`do-ip6: no`) solves the problem.

The actions of `access-control`:

- `allow`: answers **recursive** queries; a query without the `RD` bit
  (`dig +norecurse`) gets `REFUSED`;
- `allow_snoop`: also accepts non-recursive queries (which then lets one
  read the contents of the cache);
- `refuse`: answers `REFUSED` — what every address not listed gets;
- `deny`: answers nothing at all (the client waits, then `timed out`).

The most specific network wins, and the machine itself (`127.0.0.0/8`)
stays allowed even when it is not listed.

### Resolving or forwarding: `forward-zone`, `stub-zone`

Unless told otherwise, unbound resolves every name **itself**, starting
from the root servers, whose addresses it knows (iterative queries,
section @@ref:resolution@@). Two clauses change that for a part of the
tree.

With **`forward-zone`**, the queries for the names under `name` are
**forwarded** to another **resolver** (the ISP's, the company's…), with
the `RD` bit: that resolver does all the work and returns the final
answer, which unbound keeps in its cache. `name: "."` covers the whole
tree:

```
forward-zone:
    name: "."                    # every name
    forward-addr: 192.0.2.53     # one or more upstream resolvers
```

With **`stub-zone`**, unbound queries the **authoritative servers** of a
zone directly, a zone the root would not lead it to (an internal zone),
as if a delegation had pointed it to them:

```
stub-zone:
    name: "example.lan"
    stub-addr: 192.0.2.10        # authoritative server of example.lan
```

The most specific zone wins: with both clauses above, the names under
`example.lan` go to `192.0.2.10`, every other name to `192.0.2.53`. An
internal zone does not exist in the public root: DNSSEC validation fails
(`SERVFAIL`) until the zone is declared with `domain-insecure` (section
@@ref:dnssec@@).

### Local data: `local-zone`, `local-data`

unbound can answer for a few names itself, without an authoritative
server — this is how `gw` serves the zone of part 1:

```
server:
    local-zone: "example.lan." static
    local-data: "www.example.lan.  IN A 192.0.2.10"
    local-data: "mail.example.lan. IN A 192.0.2.25"
    local-data: "example.lan.      IN MX 10 mail.example.lan."
    local-data: 'example.lan.      IN TXT "v=spf1 -all"'
    local-data-ptr: "192.0.2.10 www.example.lan."
```

- `static`: a name of the zone without `local-data` gets `NXDOMAIN`;
  `transparent`: it is resolved as usual;
- these answers carry the `aa` flag; their TTL is 3600 s, unless the
  line gives one (`"www.example.lan. 300 IN A 192.0.2.10"`);
- `local-data-ptr` creates the `PTR` record of reverse resolution
  (section @@ref:reverse@@).

unbound also has about a hundred local zones of its own, for which it
answers `NXDOMAIN` without asking anybody: `test.`, `invalid.`, `onion.`,
`home.arpa.`, and the reverse zones of the private networks (RFC 1918:
`10.in-addr.arpa.`, `168.192.in-addr.arpa.`…) and of the documentation
networks; `localhost` gives `127.0.0.1` there.
`unbound-control list_local_zones` lists them all. A `dig -x` of a
private address, such as those of this lab, therefore gets `NXDOMAIN`
from unbound itself; to have one of these zones forwarded anyway, declare
it `nodefault` (`local-zone: "10.in-addr.arpa." nodefault`).

### A complete example

`/etc/unbound/unbound.conf.d/lab.conf` of a resolver that serves the
network `192.0.2.0/24` and forwards every query to the resolver
`198.51.100.53`; the internal zone `example.lan` is not validated:

```
server:
    interface: 0.0.0.0                   # every IPv4 address of the machine
    access-control: 192.0.2.0/24 allow   # the local network (127.0.0.0/8 already is)
    domain-insecure: "example.lan"       # internal zone: no DNSSEC validation

forward-zone:
    name: "."
    forward-addr: 198.51.100.53
```

### Starting, checking, troubleshooting

```
unbound-checkconf                  # "no errors in /etc/unbound/unbound.conf"
systemctl restart unbound          # (re)starts with the new configuration
systemctl enable unbound           # start at boot
systemctl status unbound           # state and last lines of the log
journalctl -u unbound              # the whole log of the service
ss -tulnp | grep :53               # is it listening, over UDP and TCP, and on which addresses?
dig @127.0.0.1 www.example.com     # a query from the machine itself
```

`unbound-checkconf` gives the file and the line of each error:

```
/etc/unbound/unbound.conf.d/lab.conf:3: error: unknown keyword 'acces-control'
```

With an error, `systemctl restart unbound` fails and the server no longer
answers. systemd then restarts the service by itself; after five
failures within ten seconds, it refuses to start it
(`Start request repeated too quickly`), even once the configuration is
fixed: wait about ten seconds, or type
`systemctl reset-failed unbound`, then `systemctl restart unbound`.

On the client side, `dig` tells where to look:

- `communications error … connection refused`: nothing listens on that
  address (unbound stopped, or listening on `127.0.0.1` only);
- `timed out`: the query got no answer (`deny`, machine unreachable);
- `status: REFUSED`: unbound received the query but `access-control`
  does not allow it;
- `status: SERVFAIL`: resolution failed (upstream server unreachable,
  DNSSEC validation failed…).

### `unbound-control` and the cache

`unbound-control` drives the running server, through the socket
`/run/unbound.ctl` that `remote-control.conf` declares:

```
unbound-control status                   # version, uptime…
unbound-control reload                   # reads the configuration again (and empties the cache)
unbound-control list_forwards            # the forward-zones in place
unbound-control list_stubs               # the stub-zones (and the root)
unbound-control list_local_zones         # the local zones
unbound-control lookup www.example.com   # the servers it would query for this name
unbound-control dump_cache               # the contents of the cache
unbound-control flush www.example.com    # forgets this name
unbound-control flush_zone example.com   # forgets a whole zone
```

The cache can be watched with `dig`: the same query, repeated a few
seconds later, returns a TTL lowered by the time elapsed (`3600`, then
`3594`); the answer comes from the cache, without a new question to the
upstream server. These answers carry the `rd ra` flags but not `aa`:
they come from a cache, not from a server that is authoritative (only
unbound's local data carry `aa`).

""",
        """## @@sec:zonefile@@ Le fichier de zone (bind9)

Exemple minimal pour la zone `example.lan` :

```
$TTL 3600
@   IN  SOA  ns1.example.lan. admin.example.lan. (
                 2026010101  ; serial (à incrémenter !)
                 3600        ; refresh
                 1800        ; retry
                 604800      ; expire
                 86400 )     ; minimum TTL
@    IN  NS   ns1.example.lan.
ns1  IN  A    192.0.2.1
www  IN  A    192.0.2.10
@    IN  MX   10 mail.example.lan.
@    IN  TXT  "v=spf1 -all"
```

`@` désigne le nom de la zone elle-même. Le **serial** doit être
**incrémenté** à chaque modification, sinon les secondaires ne
rafraîchissent pas la zone.

""": """## @@sec:zonefile@@ The zone file (bind9)

A minimal example for the zone `example.lan`:

```
$TTL 3600
@   IN  SOA  ns1.example.lan. admin.example.lan. (
                 2026010101  ; serial (must be incremented!)
                 3600        ; refresh
                 1800        ; retry
                 604800      ; expire
                 86400 )     ; minimum TTL
@    IN  NS   ns1.example.lan.
ns1  IN  A    192.0.2.1
www  IN  A    192.0.2.10
@    IN  MX   10 mail.example.lan.
@    IN  TXT  "v=spf1 -all"
```

`@` stands for the name of the zone itself. The **serial** must be
**incremented** on every change, otherwise the secondary servers will not
refresh the zone.

""",
        """## @@sec:dig@@ Le client `dig`

`dig` (*Domain Information Groper*) interroge un serveur DNS et affiche
la réponse en détail. Syntaxe :

```
dig [@serveur] <nom> [type]
```

Exemples utiles :

```
dig www.example.lan A              # IPv4
dig www.example.lan CNAME          # alias
dig example.lan MX                 # serveur mail + priorité
dig example.lan TXT                # champ TXT
dig -x 192.0.2.10                  # résolution inverse (PTR)
dig @192.0.2.1 example.lan SOA     # interroge un serveur précis
dig www.example.lan +short         # n'affiche que la réponse utile
```

Lecture d'une sortie `dig` :

- `status: NOERROR` → réponse OK ; `NXDOMAIN` → nom inexistant ;
  `REFUSED` → le serveur refuse de répondre ; `SERVFAIL` → erreur
  interne (DNSSEC en échec, upstream injoignable…).
- `flags: qr aa rd ra` → `aa` signifie *authoritative answer*.
- Section `ANSWER` : la réponse à la question posée.

""": """## @@sec:dig@@ The `dig` client

`dig` (*Domain Information Groper*) queries a DNS server and prints the
reply in detail. Syntax:

```
dig [@server] <name> [type]
```

Useful examples:

```
dig www.example.lan A              # IPv4
dig www.example.lan CNAME          # alias
dig example.lan MX                 # mail server + priority
dig example.lan TXT                # TXT record
dig -x 192.0.2.10                  # reverse resolution (PTR)
dig @192.0.2.1 example.lan SOA     # queries a specific server
dig www.example.lan +short         # show only the useful answer
```

Reading `dig` output:

- `status: NOERROR` → reply OK; `NXDOMAIN` → name does not exist;
  `REFUSED` → server refuses to answer; `SERVFAIL` → internal error
  (DNSSEC failure, upstream unreachable, …).
- `flags: qr aa rd ra` → `aa` means *authoritative answer*.
- The `ANSWER` section contains the reply to the query.

""",
        """## @@sec:dnssec@@ DNSSEC, en deux mots

**DNSSEC** (*DNS Security Extensions*, RFC 4033–4035) ajoute au DNS une
**signature cryptographique** des réponses. Chaque zone signe ses
enregistrements avec sa clé privée et publie la clé publique
correspondante ; cette clé est elle-même signée par la zone parente,
formant une **chaîne de confiance** qui remonte jusqu'à la racine `.`
(dont la clé est connue de tous les résolveurs validants).

DNSSEC garantit l'**authenticité** et l'**intégrité** des réponses
(« cette réponse vient bien du serveur autoritatif et n'a pas été
modifiée en chemin »). Il **ne chiffre rien** : pour la
confidentialité, voir DoT/DoH/DoQ (section @@ref:intro@@).

Un résolveur validant (comme `unbound` par défaut) **refuse**
(`SERVFAIL`) toute réponse pour une zone publique dont la signature est
invalide ou manquante alors que la chaîne parente prétend qu'elle
devrait être signée. Pour des **zones internes** (qui n'existent pas
dans la racine publique), il faut indiquer au résolveur de ne pas
valider :

```
domain-insecure: "ma-zone-interne.lan"
```

Nouveaux types d'enregistrements introduits par DNSSEC :

- **`DNSKEY`** : clé publique de la zone ;
- **`RRSIG`** : signature d'un jeu d'enregistrements ;
- **`DS`** (*Delegation Signer*) : empreinte de la `DNSKEY` de la zone
  fille, publiée dans la zone parente — c'est ce qui forme la chaîne
  de confiance ;
- **`NSEC`** / **`NSEC3`** : preuve **signée** de non-existence d'un
  nom (sinon un attaquant pourrait forger un `NXDOMAIN`).

""": """## @@sec:dnssec@@ DNSSEC in a nutshell

**DNSSEC** (*DNS Security Extensions*, RFC 4033–4035) adds a
**cryptographic signature** to DNS responses. Each zone signs its records
with its private key and publishes the matching public key; that key is
itself signed by the parent zone, forming a **chain of trust** that goes
all the way up to the root `.` (whose key is known to every validating
resolver).

DNSSEC guarantees the **authenticity** and **integrity** of responses
("this reply really comes from the authoritative server and was not
modified in transit"). It **does not encrypt anything**: for
confidentiality, see DoT/DoH/DoQ (section @@ref:intro@@).

A validating resolver (such as `unbound` by default) **refuses**
(`SERVFAIL`) any response for a public zone whose signature is invalid or
missing when the parent chain claims it should be signed. For **internal
zones** (which do not exist in the public root), you must tell the
resolver not to validate them:

```
domain-insecure: "my-internal-zone.lan"
```

New record types introduced by DNSSEC:

- **`DNSKEY`**: the zone's public key;
- **`RRSIG`**: signature over a record set;
- **`DS`** (*Delegation Signer*): fingerprint of the child zone's
  `DNSKEY`, published in the parent zone — this is what forms the chain
  of trust;
- **`NSEC`** / **`NSEC3`**: **signed** proof that a name does not exist
  (otherwise an attacker could forge an `NXDOMAIN`).

""",
        'A {name} → {expected}': 'A {name} → {expected}',
        """Le TP est composé de trois parties indépendantes mais à réaliser dans
l'ordre :

1. **Client DNS — `dig`** : interrogation du serveur DNS local (sur
   `gw`, autoritatif sur la zone `{LAB_ZONE}`) pour récupérer différents
   types d'enregistrements.
2. **Serveur DNS *cache* — `unbound`** : mise en place sur `ns1` d'un
   serveur `unbound` qui transfère (*forward*) les requêtes vers `gw`.
3. **Serveur DNS *autoritatif* — `bind9`** : mise en place sur `ns2`
   d'un serveur `bind9` faisant autorité sur la zone `{BIND_ZONE}`.""": """This lab is made of three independent parts, to be done in order:

1. **DNS client — `dig`**: query the local DNS server (on `gw`, authoritative
   for the zone `{LAB_ZONE}`) to retrieve various record types.
2. **Caching DNS server — `unbound`**: set up an `unbound` server on `ns1`
   that forwards (*forward*) queries to `gw`.
3. **Authoritative DNS server — `bind9`**: set up a `bind9` server on `ns2`
   that is authoritative for the zone `{BIND_ZONE}`.""",
        'MX {BIND_ZONE} → {_arg0} mail.{BIND_ZONE}': 'MX {BIND_ZONE} → {_arg0} mail.{BIND_ZONE}',
        'Plan du TP': 'Lab plan',
        'Requêtes sur la zone {LAB_ZONE}': 'Queries against the {LAB_ZONE} zone',
        'Serveur DNS autoritatif — bind9 sur ns2 (zone {BIND_ZONE})': 'Authoritative DNS server — bind9 on ns2 (zone {BIND_ZONE})',
        'Serveur DNS cache — unbound sur ns1': 'Caching DNS server — unbound on ns1',
        'TXT {BIND_ZONE}': 'TXT {BIND_ZONE}',
        'bind9 (named) écoute sur le port 53 de ns2': 'bind9 (named) listens on port 53 on ns2',
        'dig — A de host1': 'dig — A of host1',
        'dig — A de host2': 'dig — A of host2',
        'dig — CNAME de www': 'dig — CNAME of www',
        'dig — PTR (reverse)': 'dig — PTR (reverse)',
        'dig — TXT': 'dig — TXT',
        'dig — cible MX': 'dig — MX target',
        'dig — priorité MX': 'dig — MX priority',
        'ns1 refuse (REFUSED) les requêtes provenant de net2 ({_arg0})': 'ns1 refuses (REFUSED) queries coming from net2 ({_arg0})',
        'ns1 répond pour host1.{LAB_ZONE} (A)': 'ns1 answers queries for host1.{LAB_ZONE} (A)',
        'ns1 répond pour {LAB_ZONE} (TXT)': 'ns1 answers queries for {LAB_ZONE} (TXT)',
        'ns2 fait autorité (flag aa) sur la zone {BIND_ZONE}': 'ns2 is authoritative (flag aa) for the zone {BIND_ZONE}',
        'unbound écoute sur le port 53 de ns1': 'unbound listens on port 53 on ns1',
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) configure `unbound` sur `ns1` et `bind9` sur `ns2`
  et remplit le formulaire de la partie 1 ; compter quelques secondes avant l'évaluation.
- Le serveur de `gw` (`{gw_ip}`) est un `unbound` dont `/etc/unbound/unbound.conf` porte la zone
  `{LAB_ZONE}` en `local-data` (et la zone inverse `113.0.203.in-addr.arpa`).
- Les requêtes de l'évaluation partent de deux machines cachées : `h1` (`{h1_ip}`, dans `net1`) et `h2`
  (`{h2_ip}`, dans `net2`) ; la configuration de `m1` et `m2` n'intervient pas.
""": """
**For the instructor.** Every question ends with its solution, computed for this project.

- The `final` state (*Apply configuration* tab) configures `unbound` on `ns1` and `bind9` on `ns2` and
  fills in the form of part 1; allow a few seconds before evaluating.
- The server on `gw` (`{gw_ip}`) is an `unbound` whose `/etc/unbound/unbound.conf` holds the
  `{LAB_ZONE}` zone as `local-data` (and the reverse zone `113.0.203.in-addr.arpa`).
- The evaluation queries come from two hidden machines: `h1` (`{h1_ip}`, in `net1`) and `h2`
  (`{h2_ip}`, in `net2`); the configuration of `m1` and `m2` plays no part.
""",
        """
**Solution.** Depuis `m1` (`gw` est le serveur de `/etc/resolv.conf` : `@{gw_ip}` est facultatif) :

```
dig +short host1.{LAB_ZONE} A          # {host1_ip}
dig +short host2.{LAB_ZONE} A          # {host2_ip}
dig +short www.{LAB_ZONE} CNAME        # host1.{LAB_ZONE}.
dig +short {LAB_ZONE} MX               # {mx_priority} mail.{LAB_ZONE}.
dig +short {LAB_ZONE} TXT              # "{txt}"
dig +short -x {host1_ip}               # host1.{LAB_ZONE}.
```

Réponses : `{host1_ip}`, `{host2_ip}`, `host1.{LAB_ZONE}`, `mail.{LAB_ZONE}`, `{mx_priority}`, `{txt}`,
`host1.{LAB_ZONE}` (l'évaluation ignore le point final et les guillemets).
""": """
**Solution.** From `m1` (`gw` is the server of `/etc/resolv.conf`: `@{gw_ip}` is optional):

```
dig +short host1.{LAB_ZONE} A          # {host1_ip}
dig +short host2.{LAB_ZONE} A          # {host2_ip}
dig +short www.{LAB_ZONE} CNAME        # host1.{LAB_ZONE}.
dig +short {LAB_ZONE} MX               # {mx_priority} mail.{LAB_ZONE}.
dig +short {LAB_ZONE} TXT              # "{txt}"
dig +short -x {host1_ip}               # host1.{LAB_ZONE}.
```

Answers: `{host1_ip}`, `{host2_ip}`, `host1.{LAB_ZONE}`, `mail.{LAB_ZONE}`, `{mx_priority}`, `{txt}`,
`host1.{LAB_ZONE}` (the evaluation ignores the trailing dot and the quotes).
""",
        """
**Solution.** `/etc/unbound/unbound.conf.d/lab.conf` sur `ns1` :

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

puis `systemctl restart unbound` et `unbound-checkconf` (`ss -tulnp | grep :53` montre `unbound` en UDP et
en TCP). Dans cet ordre : sur un `ns1` neuf, `unbound-checkconf` échoue tant que le service n'a pas démarré
une fois (`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`), car c'est ce
démarrage qui crée le fichier ; et si un `systemctl start unbound` a échoué avant la configuration, il faut
d'abord `systemctl reset-failed unbound` (ou attendre une dizaine de secondes). Par défaut `unbound` n'écoute
que sur `127.0.0.1` et `::1` (sans IPv6, il ne démarre donc pas sans la ligne `interface:`) et refuse
(`REFUSED`) toute adresse absente de `access-control`, ce qui couvre `net2`. Vérification :

```
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m1 : NOERROR, {host1_ip}
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m2 : status: REFUSED
```

Sans `domain-insecure`, la réponse est `SERVFAIL` (validation DNSSEC d'une zone inconnue de la racine).
L'évaluation interroge `ns1` depuis `h1` (`net1`) pour `host1.{LAB_ZONE} A` et `{LAB_ZONE} TXT`, et
depuis `h2` (`net2`) en attendant `REFUSED`.
""": """
**Solution.** `/etc/unbound/unbound.conf.d/lab.conf` on `ns1`:

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

then `systemctl restart unbound` and `unbound-checkconf` (`ss -tulnp | grep :53` shows `unbound` on UDP
and TCP). In that order: on a fresh `ns1`, `unbound-checkconf` fails until the service has started once
(`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`), since that start
creates the file; and if a `systemctl start unbound` failed before the configuration, run
`systemctl reset-failed unbound` first (or wait about ten seconds). By default `unbound` listens on
`127.0.0.1` and `::1` only (without IPv6 it therefore does not start without the `interface:` line) and
refuses (`REFUSED`) every address missing from `access-control`, which covers `net2`. Check:

```
dig @{ns1_ip} host1.{LAB_ZONE}     # from m1: NOERROR, {host1_ip}
dig @{ns1_ip} host1.{LAB_ZONE}     # from m2: status: REFUSED
```

Without `domain-insecure`, the answer is `SERVFAIL` (DNSSEC validation of a zone unknown to the root).
The evaluation queries `ns1` from `h1` (`net1`) for `host1.{LAB_ZONE} A` and `{LAB_ZONE} TXT`, and from
`h2` (`net2`) expecting `REFUSED`.
""",
        """
**Solution.** Sur `ns2`, `/etc/bind/named.conf.local` :

```
zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
```

`/etc/bind/db.{BIND_ZONE}` :

```
$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {www_ip}
mail IN  A    {mail_ip}
@    IN  MX   {mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{txt}"
```

puis :

```
named-checkconf
named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
systemctl restart named            # ou bind9
dig @{ns2_ip} {BIND_ZONE} SOA       # "flags: qr aa ..."
```

Pièges : un nom sans point final est complété par le nom de la zone (`mail.{BIND_ZONE}` sans point dans
le `MX` donnerait `mail.{BIND_ZONE}.{BIND_ZONE}.`) ; le fichier doit être lisible par l'utilisateur `bind` ;
`journalctl -u named` explique un démarrage refusé. L'état `final` écrit aussi
`/etc/bind/named.conf.options` (`listen-on {{ any; }}`, `allow-query {{ any; }}`, `recursion no`,
`dnssec-validation no`), facultatif ici : les valeurs par défaut servent déjà la zone à tout le monde.
L'évaluation interroge `ns2` depuis `h1` : `SOA` avec le drapeau `aa`, les trois `A`, le `MX` et le `TXT`.
""": """
**Solution.** On `ns2`, `/etc/bind/named.conf.local`:

```
zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
```

`/etc/bind/db.{BIND_ZONE}`:

```
$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {www_ip}
mail IN  A    {mail_ip}
@    IN  MX   {mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{txt}"
```

then:

```
named-checkconf
named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
systemctl restart named            # or bind9
dig @{ns2_ip} {BIND_ZONE} SOA       # "flags: qr aa ..."
```

Pitfalls: a name without a trailing dot gets the zone name appended (`mail.{BIND_ZONE}` without a dot in
the `MX` would give `mail.{BIND_ZONE}.{BIND_ZONE}.`); the file must be readable by the `bind` user;
`journalctl -u named` explains a refused start. The `final` state also writes
`/etc/bind/named.conf.options` (`listen-on {{ any; }}`, `allow-query {{ any; }}`, `recursion no`,
`dnssec-validation no`), optional here: the default values already serve the zone to everyone.
The evaluation queries `ns2` from `h1`: `SOA` with the `aa` flag, the three `A`, the `MX` and the `TXT`.
""",
        "Client DNS dig": "dig DNS client",
        "Serveur DNS cache Unbound": "Unbound caching DNS server",
        "Serveur DNS autoritatif bind9": "bind9 authoritative DNS server",
    },
    'de': {
        """
**Sommaire**
""": """
**Inhalt**
""",
        """
## @@sec:intro@@ Introduction

Le **DNS** (*Domain Name System*) est le service qui traduit les **noms de
domaine** lisibles par un humain (par exemple `www.example.com`) en
**adresses IP** utilisables par les machines (`93.184.216.34`).

Au delà des adresses IP : il permet aussi
de publier toutes sortes d'informations associées à un nom de domaine. 

### Principaux types d'enregistrement

- **`A`** : adresse IPv4 d'un nom ;
- **`AAAA`** : adresse IPv6 d'un nom ;
- **`SOA`** (*Start of Authority*) : paramètres généraux de la zone —
  serveur primaire, adresse de l'administrateur, numéro de série et délais
  de rafraîchissement / nouvelle tentative / expiration / TTL négatif ; il
  y en a exactement un par zone ;
- **`NS`** : les serveurs de nom du domaine ;
- **`CNAME`** : *alias* — fait pointer un nom vers un autre nom canonique
  (un nom portant un `CNAME` ne peut posséder aucun autre enregistrement) ;
- **`DNAME`** : *alias de sous-arbre* — redirige d'un coup tout un
  sous-domaine vers un autre ;
- **`MX`** : nom des serveurs qui reçoivent le courrier du domaine (et
  leur priorité, plus petit = préféré) ;
- **`TXT`** : texte libre, utilisé notamment pour la politique anti-spam
  **SPF**, les signatures **DKIM**, la validation **DMARC**, ou la preuve
  de possession d'un domaine demandée par certains services (Google,
  Microsoft 365, Let's Encrypt en mode DNS-01, …) ;
- **`SRV`** : localisation d'un service (host + port), utilisé par exemple
  par SIP, XMPP, Active Directory, Minecraft… ;
- **`HTTPS`** / **`SVCB`** (*service binding*, RFC 9460) : paramètres de
  connexion à un service publiés dès la requête DNS — support de **HTTP/3**,
  port alternatif, et chiffrement du *ClientHello* (**ECH**) ; de plus en
  plus utilisé par les navigateurs ;
- **`CAA`** : liste des autorités de certification autorisées à émettre un
  certificat TLS pour le domaine ;
- **`TLSA`** (DANE) : empreinte du certificat TLS attendu pour un service ;
- **`SSHFP`** : empreinte de la clé publique SSH d'une machine ;
- **`DNSKEY`** / **`DS`** / **`RRSIG`** / **`NSEC`** (NSEC3) : enregistrements
  de **DNSSEC**, qui signent cryptographiquement la zone pour garantir
  l'authenticité et l'intégrité des réponses (voir plus bas) ;
- **`PTR`** : nom canonique associé à une adresse IP — résolution inverse
  (zone `…in-addr.arpa.`).

### Transport

Historiquement, le DNS fonctionne en **UDP/53** (cas général) et en
**TCP/53** (réponses volumineuses, transferts de zone). Une requête
typique tient dans un seul paquet UDP.

Pour éviter que les requêtes (et donc l'historique de navigation) ne
circulent en clair, des transports chiffrés ont été ajoutés :

- **DoT** — *DNS over TLS* (RFC 7858), port **TCP/853** ;
- **DoH** — *DNS over HTTPS* (RFC 8484), port **TCP/443**, indistinguable
  d'un trafic web classique ;
- **DoQ** — *DNS over QUIC* (RFC 9250), port **UDP/853**, équivalent à
  DoT mais sur QUIC (moins de latence, pas de blocage de tête de file).

Ces transports protègent la confidentialité et l'intégrité **entre le
client et son résolveur**, mais **ne sécurisent pas le contenu des
enregistrements** eux-mêmes (c'est le rôle de DNSSEC).

""": """
## @@sec:intro@@ Einführung

Das **DNS** (*Domain Name System*) ist der Dienst, der für Menschen lesbare
**Domainnamen** (zum Beispiel `www.example.com`) in von Maschinen
verwendbare **IP-Adressen** (`93.184.216.34`) übersetzt.

Über IP-Adressen hinaus erlaubt es auch, alle möglichen Informationen zu
veröffentlichen, die mit einem Domainnamen verknüpft sind.

### Die wichtigsten Eintragstypen

- **`A`**: IPv4-Adresse eines Namens;
- **`AAAA`**: IPv6-Adresse eines Namens;
- **`SOA`** (*Start of Authority*): allgemeine Parameter der Zone —
  primärer Server, Adresse des Administrators, Seriennummer sowie die
  Zeiten für Refresh / Retry / Expire / negativen TTL; davon gibt es
  genau einen pro Zone;
- **`NS`**: die Nameserver der Domain;
- **`CNAME`**: *Alias* — lässt einen Namen auf einen anderen, kanonischen
  Namen zeigen (ein Name mit einem `CNAME` darf keinen weiteren Eintrag
  besitzen);
- **`DNAME`**: *Alias für einen Teilbaum* — leitet auf einen Schlag eine
  ganze Subdomain auf eine andere um;
- **`MX`**: Namen der Server, die die E-Mails der Domain empfangen (und
  ihre Priorität, kleiner = bevorzugt);
- **`TXT`**: freier Text, insbesondere verwendet für die Anti-Spam-Policy
  **SPF**, die **DKIM**-Signaturen, die **DMARC**-Validierung oder den
  Nachweis des Besitzes einer Domain, den manche Dienste verlangen (Google,
  Microsoft 365, Let's Encrypt im DNS-01-Modus, …);
- **`SRV`**: Ort eines Dienstes (Host + Port), zum Beispiel verwendet von
  SIP, XMPP, Active Directory, Minecraft…;
- **`HTTPS`** / **`SVCB`** (*service binding*, RFC 9460): Verbindungsparameter
  eines Dienstes, die schon mit der DNS-Anfrage veröffentlicht werden —
  Unterstützung von **HTTP/3**, alternativer Port und Verschlüsselung des
  *ClientHello* (**ECH**); von Browsern zunehmend genutzt;
- **`CAA`**: Liste der Zertifizierungsstellen, die ein TLS-Zertifikat für
  die Domain ausstellen dürfen;
- **`TLSA`** (DANE): Fingerabdruck des für einen Dienst erwarteten TLS-Zertifikats;
- **`SSHFP`**: Fingerabdruck des öffentlichen SSH-Schlüssels einer Maschine;
- **`DNSKEY`** / **`DS`** / **`RRSIG`** / **`NSEC`** (NSEC3): Einträge von
  **DNSSEC**, die die Zone kryptografisch signieren, um die Authentizität
  und die Integrität der Antworten zu garantieren (siehe unten);
- **`PTR`**: einer IP-Adresse zugeordneter kanonischer Name —
  Rückwärtsauflösung (Zone `…in-addr.arpa.`).

### Transport

Historisch arbeitet das DNS über **UDP/53** (Normalfall) und über
**TCP/53** (große Antworten, Zonentransfers). Eine typische Anfrage passt
in ein einziges UDP-Paket.

Damit die Anfragen (und damit der Browserverlauf) nicht im Klartext
übertragen werden, wurden verschlüsselte Transporte hinzugefügt:

- **DoT** — *DNS over TLS* (RFC 7858), Port **TCP/853**;
- **DoH** — *DNS over HTTPS* (RFC 8484), Port **TCP/443**, nicht von
  gewöhnlichem Webverkehr zu unterscheiden;
- **DoQ** — *DNS over QUIC* (RFC 9250), Port **UDP/853**, gleichwertig zu
  DoT, aber über QUIC (geringere Latenz, kein Head-of-Line-Blocking).

Diese Transporte schützen Vertraulichkeit und Integrität **zwischen dem
Client und seinem Resolver**, **sichern aber nicht den Inhalt der
Einträge** selbst ab (das ist die Aufgabe von DNSSEC).

""",
        """
Sur la machine **`ns1`** (IP `{ns1_ip}`), installez et configurez un serveur
`unbound` qui :

- écoute sur l'interface du LAN (UDP/53 et TCP/53) ;
- accepte les requêtes provenant uniquement du réseau `{_arg0}` ;
- transfère (forward) toutes les requêtes vers le serveur amont `gw`
  (`{gw_ip}`).

Vous éviterez de toucher à `/etc/unbound/unbound.conf` (qui inclut déjà
`/etc/unbound/unbound.conf.d/*.conf`) ; placez plutôt votre configuration dans
un fichier `/etc/unbound/unbound.conf.d/lab.conf`.

La directive de transfert est :

```
forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

⚠️ **Piège DNSSEC** : par défaut, `unbound` valide les réponses contre la
chaîne DNSSEC ancrée à la racine `.`. Or la zone `{LAB_ZONE}` est interne au
TP — elle n'existe pas dans la racine DNS publique, donc la validation
échoue et `unbound` renvoie `SERVFAIL` à la place de la réponse de `gw`.
Désactivez la validation DNSSEC pour cette zone en ajoutant, dans la
section `server:` :

```
domain-insecure: "{LAB_ZONE}"
```

Démarrez le service avec `systemctl start unbound` une fois la configuration
écrite : les machines du TP n'ont pas d'IPv6, et avec sa configuration par
défaut `unbound` ne démarre pas (il veut écouter sur `::1`). Après plusieurs
échecs, systemd refuse de le relancer pendant une dizaine de secondes
(`systemctl reset-failed unbound` lève ce blocage ; voir la section
@@ref:unbound@@ des Informations). Vérifiez avec
`ss -tulnp | grep :53` qu'il écoute bien.

Testez ensuite le serveur en effectuant des requêtes avec `dig` depuis `m1` (qui est dans `net1`, donc autorisé)  et
depuis `m2` (qui doit donner un statut `REFUSED`).
""": """
Installieren und konfigurieren Sie auf der Maschine **`ns1`** (IP `{ns1_ip}`)
einen `unbound`-Server, der:

- auf dem Interface des LAN lauscht (UDP/53 und TCP/53);
- nur Anfragen aus dem Netz `{_arg0}` annimmt;
- alle Anfragen an den vorgelagerten Server `gw` (`{gw_ip}`) weiterleitet
  (Forwarding).

Vermeiden Sie es, `/etc/unbound/unbound.conf` zu verändern (die bereits
`/etc/unbound/unbound.conf.d/*.conf` einbindet); legen Sie Ihre
Konfiguration stattdessen in einer Datei
`/etc/unbound/unbound.conf.d/lab.conf` ab.

Die Weiterleitungsdirektive lautet:

```
forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

⚠️ **DNSSEC-Falle**: Standardmäßig validiert `unbound` die Antworten gegen
die an der Wurzel `.` verankerte DNSSEC-Kette. Die Zone `{LAB_ZONE}`
existiert jedoch nur innerhalb des Labors — sie ist in der öffentlichen
DNS-Wurzel nicht vorhanden, daher schlägt die Validierung fehl und
`unbound` liefert `SERVFAIL` anstelle der Antwort von `gw`. Deaktivieren
Sie die DNSSEC-Validierung für diese Zone, indem Sie im Abschnitt
`server:` Folgendes hinzufügen:

```
domain-insecure: "{LAB_ZONE}"
```

Starten Sie den Dienst mit `systemctl start unbound`, sobald die
Konfiguration geschrieben ist: Die Maschinen dieses Praktikums haben kein
IPv6, und mit seiner Standardkonfiguration startet `unbound` nicht (er will
auf `::1` lauschen). Nach mehreren Fehlschlägen verweigert systemd etwa zehn
Sekunden lang einen neuen Start (`systemctl reset-failed unbound` hebt diese
Sperre auf; siehe Abschnitt @@ref:unbound@@ im Reiter Informationen). Prüfen
Sie mit `ss -tulnp | grep :53`, dass er tatsächlich lauscht.

Testen Sie den Server anschließend mit `dig`-Anfragen von `m1` aus (das in
`net1` liegt und daher zugelassen ist) und von `m2` aus (das einen Status
`REFUSED` erhalten muss).
""",
        """
Sur la machine **`ns2`**, installez et configurez un serveur
`bind9` faisant **autorité** sur la zone `{BIND_ZONE}`.

La zone devra contenir **exactement** les enregistrements suivants (en plus du
SOA et du NS qui désigne `ns2.{BIND_ZONE}`) :

| nom                          |   type    | valeur                                |
|------------------------------|-----------|---------------------------------------|
| `ns2.{BIND_ZONE}`            | A         | `{ns2_ip}`                            |
| `www.{BIND_ZONE}`            | A         | `{_arg0}`                     |
| `mail.{BIND_ZONE}`           | A         | `{_arg1}`                    |
| `{BIND_ZONE}`                | MX        | `{_arg2} mail.{BIND_ZONE}.` |
| `{BIND_ZONE}`                | TXT       | `"{_arg3}"`               |

Marche à suivre (`bind9` est déjà installé sur la machine) :

1. Déclarer la zone dans `/etc/bind/named.conf.local` :
   ```
   zone "{BIND_ZONE}" {{
       type master;
       file "/etc/bind/db.{BIND_ZONE}";
   }};
   ```
2. Créer le fichier de zone `/etc/bind/db.{BIND_ZONE}` (vous pouvez vous
   inspirer de `/etc/bind/db.local`). N'oubliez pas d'incrémenter le
   numéro de série du SOA à chaque modification.
3. Vérifier la configuration et la zone :
   ```
   named-checkconf
   named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
   ```
4. Démarrer le service : `systemctl restart named` (ou `bind9` selon la
   distribution).

Testez le serveur depuis `m1` en effectuant des requêtes avec `dig`.
""": """
Installieren und konfigurieren Sie auf der Maschine **`ns2`** einen
`bind9`-Server, der für die Zone `{BIND_ZONE}` **autoritativ** ist.

Die Zone muss **genau** die folgenden Einträge enthalten (zusätzlich zum
SOA und zum NS, der auf `ns2.{BIND_ZONE}` verweist):

| Name                         |   Typ     | Wert                                  |
|------------------------------|-----------|---------------------------------------|
| `ns2.{BIND_ZONE}`            | A         | `{ns2_ip}`                            |
| `www.{BIND_ZONE}`            | A         | `{_arg0}`                             |
| `mail.{BIND_ZONE}`           | A         | `{_arg1}`                             |
| `{BIND_ZONE}`                | MX        | `{_arg2} mail.{BIND_ZONE}.`           |
| `{BIND_ZONE}`                | TXT       | `"{_arg3}"`                           |

Vorgehensweise (`bind9` ist auf der Maschine bereits installiert):

1. Die Zone in `/etc/bind/named.conf.local` deklarieren:
   ```
   zone "{BIND_ZONE}" {{
       type master;
       file "/etc/bind/db.{BIND_ZONE}";
   }};
   ```
2. Die Zonendatei `/etc/bind/db.{BIND_ZONE}` anlegen (Sie können sich an
   `/etc/bind/db.local` orientieren). Vergessen Sie nicht, die Seriennummer
   des SOA bei jeder Änderung zu erhöhen.
3. Konfiguration und Zone prüfen:
   ```
   named-checkconf
   named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
   ```
4. Den Dienst starten: `systemctl restart named` (oder `bind9`, je nach
   Distribution).

Testen Sie den Server von `m1` aus mit `dig`-Anfragen.
""",
        """            
À partir de la machine `m1`, le serveur DNS configuré (`/etc/resolv.conf`) est `gw` (`{gw_ip}`). 
Ce serveur fait autorité sur la zone interne **`{LAB_ZONE}`**.

Utilisez `dig` pour interroger ce serveur et répondre aux questions ci-dessous :

- adresse IPv4 de `host1.{LAB_ZONE}` : @@{{host1_a:[0-9.]+}}@@
- adresse IPv4 de `host2.{LAB_ZONE}` : @@{{host2_a:[0-9.]+}}@@
- cible du `CNAME` de `www.{LAB_ZONE}` (FQDN, sans le point final) : @@{{www_cname:[A-Za-z0-9._-]+}}@@
- nom du serveur de messagerie (MX) du domaine `{LAB_ZONE}` (FQDN, sans le point final) : @@{{mx_target:[A-Za-z0-9._-]+}}@@
- priorité du champ MX : @@{{mx_priority:[0-9]+}}@@
- valeur du champ TXT du domaine `{LAB_ZONE}` (sans les guillemets) : @@{{txt:.+}}@@
- nom (PTR) associé à l'adresse `{_arg0}` (FQDN, sans le point final) : @@{{ptr:[A-Za-z0-9._-]+}}@@
""": """            
Auf der Maschine `m1` ist `gw` (`{gw_ip}`) der konfigurierte DNS-Server (`/etc/resolv.conf`).
Dieser Server ist für die interne Zone **`{LAB_ZONE}`** autoritativ.

Fragen Sie diesen Server mit `dig` ab und beantworten Sie die folgenden Fragen:

- IPv4-Adresse von `host1.{LAB_ZONE}`: @@{{host1_a:[0-9.]+}}@@
- IPv4-Adresse von `host2.{LAB_ZONE}`: @@{{host2_a:[0-9.]+}}@@
- Ziel des `CNAME` von `www.{LAB_ZONE}` (FQDN, ohne abschließenden Punkt): @@{{www_cname:[A-Za-z0-9._-]+}}@@
- Name des Mailservers (MX) der Domain `{LAB_ZONE}` (FQDN, ohne abschließenden Punkt): @@{{mx_target:[A-Za-z0-9._-]+}}@@
- Priorität des MX-Eintrags: @@{{mx_priority:[0-9]+}}@@
- Wert des TXT-Eintrags der Domain `{LAB_ZONE}` (ohne Anführungszeichen): @@{{txt:.+}}@@
- Name (PTR) zur Adresse `{_arg0}` (FQDN, ohne abschließenden Punkt): @@{{ptr:[A-Za-z0-9._-]+}}@@
""",
        """## @@sec:namespace@@ Espace de noms hiérarchique

Les noms DNS forment un arbre lu **de droite à gauche**, séparé par des
points :

```
    .                           ← racine (point final)
    |
    com   fr   org   ...        ← TLD (Top-Level Domains)
    |
    example                     ← domaine de 2ᵉ niveau
    |
    www   mail   ns1            ← sous-domaines / hôtes
```

Un nom **pleinement qualifié** (FQDN) se termine par un point :
`www.example.com.`. À chaque niveau, un **serveur faisant autorité** gère
sa **zone** et délègue les sous-zones via des enregistrements **NS**.

### Format d'un nom de domaine

Chaque composant entre deux points est appelé un **label**. Le format est
défini à l'origine par les RFC 952 / 1035 (règle dite *LDH — Letters,
Digits, Hyphen*) :

- caractères autorisés : lettres **`a–z`**, chiffres **`0–9`** et **trait
  d'union** `-` ;
- un label ne peut **pas** commencer ni se terminer par `-` ;
- longueur d'un label : **1 à 63 octets** ;
- longueur totale du FQDN : **253 octets** maximum ;
- **insensible à la casse** : `Example.COM` ≡ `example.com`.

L'underscore `_` n'est pas autorisé dans un nom d'hôte au sens strict,
mais il est couramment utilisé dans des labels « techniques »
(par exemple `_sip._tcp.example.com` pour un enregistrement SRV,
`_dmarc.example.com` pour DMARC).

### Noms non-ASCII (IDN)

Le DNS « historique » ne transporte que de l'ASCII. Pour permettre les
domaines comprenant des caractères Unicode (accentués, idéogrammes,
cyrillique, arabe…), la norme **IDNA** (*Internationalized Domain Names
in Applications*, RFC 5890 et suivantes) définit un encodage réversible
appelé **Punycode** (RFC 3492). Chaque label non-ASCII est transformé en
une chaîne ASCII préfixée par **`xn--`**, par exemple :

| nom Unicode    | forme ASCII (Punycode) |
|----------------|------------------------|
| `café.fr`      | `xn--caf-dma.fr`       |
| `münchen.de`   | `xn--mnchen-3ya.de`    |
| `日本.jp`      | `xn--wgv71a.jp`        |

Les serveurs DNS ne voient que la forme `xn--…`. C'est le **client**
(navigateur, client mail…) qui convertit dans les deux sens. Cela ouvre
la porte à des attaques d'**homographie** (`pаypal.com` avec un `а`
cyrillique ressemble à `paypal.com`) — les navigateurs affichent donc
parfois la forme Punycode lorsque le mélange de scripts est jugé
suspect.

""": """## @@sec:namespace@@ Hierarchischer Namensraum

DNS-Namen bilden einen Baum, der **von rechts nach links** gelesen wird,
getrennt durch Punkte:

```
    .                           ← Wurzel (abschließender Punkt)
    |
    com   fr   org   ...        ← TLD (Top-Level-Domains)
    |
    example                     ← Domain der 2. Ebene
    |
    www   mail   ns1            ← Subdomains / Hosts
```

Ein **vollqualifizierter** Name (FQDN) endet mit einem Punkt:
`www.example.com.`. Auf jeder Ebene verwaltet ein **autoritativer Server**
seine **Zone** und delegiert die Unterzonen über **NS**-Einträge.

### Format eines Domainnamens

Jeder Bestandteil zwischen zwei Punkten heißt **Label**. Das Format wurde
ursprünglich in RFC 952 / 1035 festgelegt (die sogenannte Regel *LDH —
Letters, Digits, Hyphen*):

- erlaubte Zeichen: Buchstaben **`a–z`**, Ziffern **`0–9`** und der
  **Bindestrich** `-`;
- ein Label darf mit `-` **weder** beginnen noch enden;
- Länge eines Labels: **1 bis 63 Byte**;
- Gesamtlänge des FQDN: höchstens **253 Byte**;
- **ohne Unterscheidung von Groß- und Kleinschreibung**: `Example.COM` ≡ `example.com`.

Der Unterstrich `_` ist in einem Hostnamen im strengen Sinn nicht erlaubt,
wird aber häufig in „technischen“ Labels verwendet (zum Beispiel
`_sip._tcp.example.com` für einen SRV-Eintrag, `_dmarc.example.com` für
DMARC).

### Nicht-ASCII-Namen (IDN)

Das „historische“ DNS transportiert nur ASCII. Um Domains mit
Unicode-Zeichen (Buchstaben mit Akzent, Ideogramme, Kyrillisch,
Arabisch…) zu ermöglichen, definiert der Standard **IDNA**
(*Internationalized Domain Names in Applications*, RFC 5890 ff.) eine
umkehrbare Kodierung namens **Punycode** (RFC 3492). Jedes Nicht-ASCII-Label
wird in eine ASCII-Zeichenkette mit dem Präfix **`xn--`** umgewandelt, zum
Beispiel:

| Unicode-Name   | ASCII-Form (Punycode)  |
|----------------|------------------------|
| `café.fr`      | `xn--caf-dma.fr`       |
| `münchen.de`   | `xn--mnchen-3ya.de`    |
| `日本.jp`      | `xn--wgv71a.jp`        |

Die DNS-Server sehen nur die Form `xn--…`. Der **Client** (Browser,
Mailclient…) wandelt in beide Richtungen um. Das öffnet Angriffen durch
**Homographen** die Tür (`pаypal.com` mit einem kyrillischen `а` sieht aus
wie `paypal.com`) — Browser zeigen daher manchmal die Punycode-Form an,
wenn die Mischung von Schriftsystemen als verdächtig eingestuft wird.

""",
        """## @@sec:resolution@@ Résolution récursive et itérative

Deux modes de requête coexistent dans le DNS, et il est important de
bien les distinguer.

### Requête récursive (du client vers son résolveur)

Le client (votre navigateur, `dig` sans option particulière, la fonction
`getaddrinfo()` de la libc…) envoie **une seule requête** à son
résolveur et attend **la réponse finale**. Il délègue tout le travail au
résolveur.

Exemple : votre poste demande à son résolveur `www.example.com A` ; il
ne veut pas savoir comment, mais il veut l'adresse IP.

### Requêtes itératives (du résolveur vers les serveurs ayant autorité)

Pour honorer la requête récursive, le résolveur effectue lui-même une
**série de requêtes itératives**. À chaque étape, le serveur interrogé
répond, soit **avec la réponse**, soit avec un **renvoi (*referral*)**
vers les serveurs plus proches de la réponse. Le résolveur descend ainsi
l'arbre, de la racine jusqu'au serveur autoritatif final.

Pour résoudre `www.example.com` depuis un cache vide :

1. Le client interroge son **résolveur** (typiquement le serveur indiqué
   dans `/etc/resolv.conf`) → **requête récursive**.
2. Le résolveur questionne un serveur racine `.` → reçoit **un renvoi**
   vers les serveurs `.com` (section `AUTHORITY` de la réponse).
3. Il interroge `.com` → reçoit un renvoi vers les serveurs de
   `example.com`.
4. Il interroge le serveur de `example.com` → reçoit la **réponse
   finale** : `www.example.com` ↔ `93.184.216.34`.
5. Il **met en cache** la réponse (selon le **TTL** — voir section @@ref:delegation@@) et la
   renvoie au client (qui n'a vu, lui, qu'une seule requête et une
   seule réponse).

Les serveurs racine et les TLD ne font **que** de l'itératif : ils
n'accepteront jamais de résoudre un nom complet pour vous. Inversement,
un résolveur public (FAI, `1.1.1.1`, `8.8.8.8`, votre `unbound`…)
accepte le récursif.

Avec `dig`, l'option **`+norecurse`** envoie une requête sans demander
la récursivité (équivalent itératif). C'est ainsi qu'on peut observer
manuellement chaque étape :

```
dig +norecurse @a.root-servers.net   www.example.com   # renvoie le NS de .com
dig +norecurse @<NS-de-.com>         www.example.com   # renvoie le NS de example.com
dig +norecurse @<NS-de-example.com>  www.example.com   # renvoie la réponse
```

On distingue ainsi deux rôles de serveur :

- **Serveur autoritatif** : détient les données d'une zone (ex. `bind9`
  configuré avec un fichier de zone). Il répond avec le flag **`aa`**
  (*authoritative answer*) et **ne fait pas de récursion**.
- **Serveur récursif / cache** : ne détient aucune zone, il résout pour
  le compte d'un client en faisant les requêtes itératives à sa place,
  puis met en cache (ex. `unbound`).

""": """## @@sec:resolution@@ Rekursive und iterative Auflösung

Im DNS existieren zwei Anfragemodi nebeneinander, und es ist wichtig, sie
klar zu unterscheiden.

### Rekursive Anfrage (vom Client an seinen Resolver)

Der Client (Ihr Browser, `dig` ohne besondere Option, die Funktion
`getaddrinfo()` der libc…) sendet **eine einzige Anfrage** an seinen
Resolver und wartet auf **die endgültige Antwort**. Er überlässt die ganze
Arbeit dem Resolver.

Beispiel: Ihr Rechner fragt seinen Resolver nach `www.example.com A`; wie
das geschieht, will er nicht wissen, aber er will die IP-Adresse.

### Iterative Anfragen (vom Resolver an die autoritativen Server)

Um die rekursive Anfrage zu erfüllen, stellt der Resolver selbst eine
**Reihe iterativer Anfragen**. Bei jedem Schritt antwortet der befragte
Server entweder **mit der Antwort** oder mit einem **Verweis (*Referral*)**
auf Server, die der Antwort näher sind. So steigt der Resolver im Baum
hinab, von der Wurzel bis zum endgültigen autoritativen Server.

Um `www.example.com` mit leerem Cache aufzulösen:

1. Der Client fragt seinen **Resolver** (typischerweise den in
   `/etc/resolv.conf` angegebenen Server) → **rekursive Anfrage**.
2. Der Resolver fragt einen Root-Server `.` → erhält **einen Verweis**
   auf die Server von `.com` (Abschnitt `AUTHORITY` der Antwort).
3. Er fragt `.com` → erhält einen Verweis auf die Server von
   `example.com`.
4. Er fragt den Server von `example.com` → erhält die **endgültige
   Antwort**: `www.example.com` ↔ `93.184.216.34`.
5. Er legt die Antwort **im Cache** ab (gemäß dem **TTL** — siehe Abschnitt @@ref:delegation@@) und
   gibt sie an den Client zurück (der seinerseits nur eine einzige Anfrage
   und eine einzige Antwort gesehen hat).

Die Root-Server und die TLD-Server arbeiten **ausschließlich** iterativ:
Sie lösen niemals einen vollständigen Namen für Sie auf. Umgekehrt nimmt
ein öffentlicher Resolver (Internetanbieter, `1.1.1.1`, `8.8.8.8`, Ihr
`unbound`…) rekursive Anfragen an.

Mit `dig` sendet die Option **`+norecurse`** eine Anfrage, ohne Rekursion
anzufordern (das iterative Gegenstück). So lässt sich jeder Schritt von
Hand beobachten:

```
dig +norecurse @a.root-servers.net   www.example.com   # liefert den NS von .com
dig +norecurse @<NS-von-.com>        www.example.com   # liefert den NS von example.com
dig +norecurse @<NS-von-example.com> www.example.com   # liefert die Antwort
```

So unterscheidet man zwei Server-Rollen:

- **Autoritativer Server**: hält die Daten einer Zone (z. B. `bind9`, mit
  einer Zonendatei konfiguriert). Er antwortet mit dem Flag **`aa`**
  (*authoritative answer*) und **führt keine Rekursion durch**.
- **Rekursiver / Caching-Server**: hält keine Zone; er löst im Auftrag
  eines Clients auf, indem er an dessen Stelle die iterativen Anfragen
  stellt, und legt die Ergebnisse dann im Cache ab (z. B. `unbound`).

""",
        """## @@sec:delegation@@ Délégation et TTL

### Délégation

Aucun serveur ne détient l'intégralité du DNS mondial : chaque zone est
**déléguée** à un ou plusieurs serveurs autoritatifs. Cette délégation
se matérialise par un enregistrement **`NS`** dans la zone **parente**.

Exemple : dans la zone `.com`, on trouve

```
example.com.   172800   IN   NS   ns1.example.com.
example.com.   172800   IN   NS   ns2.example.com.
```

Cela signifie : « pour tout ce qui finit en `example.com`, interrogez
`ns1.example.com` ou `ns2.example.com` ». La zone parente ne contient
pas les autres enregistrements de la zone fille — elle ne fait
qu'**aiguiller** le résolveur.

#### Glue records

Petit problème de logique : pour interroger `ns1.example.com`, il faut
connaître son adresse IP… qui elle-même est dans la zone `example.com`.
On a une **dépendance circulaire**. La solution : la zone parente
(`.com`) publie aussi l'adresse IP des serveurs de noms situés *dans* la
zone fille. Ces enregistrements `A`/`AAAA` complémentaires s'appellent
des **glue records** :

```
example.com.       172800  IN  NS    ns1.example.com.
ns1.example.com.   172800  IN  A     192.0.2.53     ← glue
```

### TTL (Time To Live)

Chaque enregistrement DNS est servi avec un **TTL**, exprimé en
secondes, qui indique pendant **combien de temps** un résolveur a le
droit de garder la réponse en cache avant d'aller la rechercher à
nouveau. C'est ce qui permet au DNS de **passer à l'échelle** : sans
cache, les serveurs racine seraient noyés par les requêtes du monde
entier.

Le TTL est un compromis :

- **TTL long** (ex. `86400` = 1 jour) → peu de requêtes, faible charge
  sur les autoritatifs, mais une modification met **longtemps** à se
  propager ;
- **TTL court** (ex. `60` = 1 minute) → mises à jour quasi immédiates,
  mais beaucoup de requêtes, donc plus de latence ressentie et plus de
  charge sur le serveur.

**Bonnes pratiques** :

- Pour des enregistrements stables, prendre **plusieurs heures à
  plusieurs jours**.
- Quelques jours **avant** une migration prévue (changement d'IP),
  baisser préventivement le TTL (par exemple à 60–300 s) pour que le
  basculement soit rapide, puis remonter le TTL une fois la migration
  validée.
- Un TTL court permet aussi de faire de la **répartition de charge**
  (*load balancing*) très simple, sans aucun équipement dédié :

    - **DNS round-robin** : on publie plusieurs enregistrements `A`
      pour le même nom, un par serveur ; le résolveur reçoit la liste
      complète mais l'**ordre est permuté** à chaque réponse, ce qui
      répartit les clients sur les différents backends :

      ```
      $TTL 60
      www  IN  A  192.0.2.10
      www  IN  A  192.0.2.11
      www  IN  A  192.0.2.12
      ```

    - **Failover** : si un backend tombe, on retire son enregistrement
      `A` ; un TTL court (30–60 s) garantit que les clients arrêtent
      vite de l'utiliser. Avec un TTL long, le serveur en panne
      continuerait d'être contacté pendant des heures.
    - **Géo-DNS / réponse contextuelle** : un serveur autoritatif
      « intelligent » (route53, PowerDNS, …) renvoie un A différent
      selon la zone géographique du résolveur ; ne fonctionne que si
      le TTL est suffisamment court pour ne pas figer un mauvais
      choix.

  Limites à connaître : le DNS ne sait pas si un backend est sain
  (pas de health-check natif), les clients peuvent ignorer l'ordre des
  réponses, et certains résolveurs ne respectent pas strictement le
  TTL (ils l'allongent ou le raccourcissent à leur sauce).

Dans un fichier de zone bind, on définit un TTL **par défaut** avec
`$TTL` (en tête de fichier) et on peut le surcharger
**par enregistrement** :

```
$TTL 3600                              ; défaut : 1 h
www      IN  A    192.0.2.10           ; hérite du $TTL
api  60  IN  A    192.0.2.20           ; TTL spécifique : 60 s
```

Le **SOA** porte aussi un champ « TTL minimum » : depuis la RFC 2308,
celui-ci sert de TTL pour les **réponses négatives** (`NXDOMAIN`),
c'est-à-dire combien de temps le résolveur a le droit de garder en
cache le fait qu'un nom **n'existe pas**.

""": """## @@sec:delegation@@ Delegation und TTL

### Delegation

Kein Server hält das gesamte weltweite DNS: Jede Zone ist an einen oder
mehrere autoritative Server **delegiert**. Diese Delegation besteht
konkret aus einem **`NS`**-Eintrag in der **übergeordneten** Zone.

Beispiel: In der Zone `.com` findet man

```
example.com.   172800   IN   NS   ns1.example.com.
example.com.   172800   IN   NS   ns2.example.com.
```

Das bedeutet: „Für alles, was auf `example.com` endet, fragen Sie
`ns1.example.com` oder `ns2.example.com`.“ Die übergeordnete Zone enthält
nicht die übrigen Einträge der untergeordneten Zone — sie **lotst** den
Resolver lediglich weiter.

#### Glue-Records

Ein kleines logisches Problem: Um `ns1.example.com` abzufragen, muss man
seine IP-Adresse kennen… die selbst in der Zone `example.com` steht. Das
ist eine **zirkuläre Abhängigkeit**. Die Lösung: Die übergeordnete Zone
(`.com`) veröffentlicht auch die IP-Adresse der Nameserver, die sich
*innerhalb* der untergeordneten Zone befinden. Diese zusätzlichen
`A`/`AAAA`-Einträge heißen **Glue-Records**:

```
example.com.       172800  IN  NS    ns1.example.com.
ns1.example.com.   172800  IN  A     192.0.2.53     ← glue
```

### TTL (Time To Live)

Jeder DNS-Eintrag wird mit einem **TTL** in Sekunden ausgeliefert, der
angibt, **wie lange** ein Resolver die Antwort im Cache behalten darf,
bevor er sie erneut abfragt. Das erlaubt dem DNS zu **skalieren**: Ohne
Cache würden die Root-Server von den Anfragen der ganzen Welt überflutet.

Der TTL ist ein Kompromiss:

- **langer TTL** (z. B. `86400` = 1 Tag) → wenige Anfragen, geringe Last
  auf den autoritativen Servern, aber eine Änderung braucht **lange**, bis
  sie sich verbreitet;
- **kurzer TTL** (z. B. `60` = 1 Minute) → nahezu sofortige
  Aktualisierungen, aber viele Anfragen, also mehr spürbare Latenz und
  mehr Last auf dem Server.

**Bewährte Praxis**:

- Für stabile Einträge **mehrere Stunden bis mehrere Tage** wählen.
- Einige Tage **vor** einer geplanten Migration (Wechsel der IP) den TTL
  vorsorglich senken (zum Beispiel auf 60–300 s), damit die Umstellung
  schnell geht, und den TTL wieder anheben, sobald die Migration
  bestätigt ist.
- Ein kurzer TTL erlaubt auch eine sehr einfache **Lastverteilung**
  (*load balancing*), ganz ohne dedizierte Hardware:

    - **DNS-Round-Robin**: Man veröffentlicht mehrere `A`-Einträge
      für denselben Namen, einen pro Server; der Resolver erhält die
      vollständige Liste, aber die **Reihenfolge wechselt** bei jeder
      Antwort, was die Clients auf die verschiedenen Backends verteilt:

      ```
      $TTL 60
      www  IN  A  192.0.2.10
      www  IN  A  192.0.2.11
      www  IN  A  192.0.2.12
      ```

    - **Failover**: Fällt ein Backend aus, entfernt man seinen
      `A`-Eintrag; ein kurzer TTL (30–60 s) stellt sicher, dass die
      Clients ihn schnell nicht mehr verwenden. Mit einem langen TTL
      würde der ausgefallene Server noch stundenlang kontaktiert.
    - **Geo-DNS / kontextabhängige Antwort**: Ein „intelligenter“
      autoritativer Server (route53, PowerDNS, …) liefert je nach
      geografischer Region des Resolvers einen anderen A-Eintrag; das
      funktioniert nur, wenn der TTL kurz genug ist, um eine schlechte
      Wahl nicht festzuschreiben.

  Grenzen, die man kennen sollte: Das DNS weiß nicht, ob ein Backend
  gesund ist (kein eingebauter Health Check), Clients können die
  Reihenfolge der Antworten ignorieren, und manche Resolver halten sich
  nicht strikt an den TTL (sie verlängern oder verkürzen ihn nach
  eigenem Gutdünken).

In einer bind-Zonendatei legt man mit `$TTL` (am Anfang der Datei) einen
**Standard**-TTL fest und kann ihn **pro Eintrag** überschreiben:

```
$TTL 3600                              ; Standard: 1 h
www      IN  A    192.0.2.10           ; erbt $TTL
api  60  IN  A    192.0.2.20           ; eigener TTL: 60 s
```

Der **SOA** enthält außerdem ein Feld „minimaler TTL“: Seit RFC 2308
dient es als TTL für **negative Antworten** (`NXDOMAIN`), also dafür, wie
lange der Resolver die Tatsache im Cache behalten darf, dass ein Name
**nicht existiert**.

""",
        """## @@sec:reverse@@ DNS inverse (résolution inverse)

Jusqu'ici nous avons traduit un **nom** en **adresse IP** (résolution
*directe*). L'opération opposée — retrouver le **nom** associé à une
**adresse IP** — s'appelle la **résolution inverse** (*reverse DNS*).
Elle est utilisée par exemple par les serveurs de messagerie (un serveur
SMTP dont l'IP « ne résout pas en inverse » est souvent jugé suspect),
par les journaux (`sshd`, serveurs web) pour afficher un nom plutôt
qu'une IP, ou encore par `traceroute`.

### L'arborescence `in-addr.arpa`

Le DNS ne sait parcourir son arbre que **de droite à gauche** (du TLD
vers les feuilles). Pour pouvoir « chercher » une adresse IP comme on
cherche un nom, on la représente sous forme de nom de domaine dans une
zone spéciale : **`in-addr.arpa`** (pour IPv4) et **`ip6.arpa`** (pour
IPv6).

L'astuce : la partie **la plus significative** d'une adresse IP est **à
gauche** (`192` dans `192.0.2.10`), alors que la partie la plus
significative d'un nom DNS est **à droite** (`com` dans
`www.example.com`). On **inverse donc l'ordre des octets** avant
d'ajouter le suffixe `.in-addr.arpa` :

```
adresse IP           192.0.2.10
nom PTR         10.2.0.192.in-addr.arpa.
```

Cela respecte la délégation : le bloc `192.0.2.0/24` correspond à la
zone `2.0.192.in-addr.arpa`, déléguée par le propriétaire du bloc
(typiquement votre RIR ou votre FAI), exactement comme `example.com` est
délégué dans `.com`.

### L'enregistrement `PTR`

Dans la zone inverse, chaque adresse pointe vers son nom canonique via
un enregistrement **`PTR`** :

```
10   IN   PTR   www.example.com.
```

(ici `10` est relatif à la zone `2.0.192.in-addr.arpa`, l'entrée
complète est donc `10.2.0.192.in-addr.arpa. → www.example.com.`)

⚠️ Résolution directe et résolution inverse sont **indépendantes** :
rien n'oblige le `PTR` d'une IP à correspondre au `A` du nom. Un `A`
peut exister sans `PTR` et inversement. Les deux zones sont gérées
séparément, souvent même par des entités différentes : vous gérez le
`A` de votre nom, mais c'est votre FAI qui contrôle le `PTR` de votre
adresse.



### Interroger avec `dig`

`dig` propose l'option **`-x`** qui construit automatiquement le nom
`in-addr.arpa` pour vous :

```
dig -x 192.0.2.10                          # résolution inverse (PTR)
dig 10.2.0.192.in-addr.arpa. PTR +short    # forme explicite équivalente
```

### Résolution inverse en IPv6 (`ip6.arpa`)

Le principe est le même qu'en IPv4, mais la zone spéciale est
**`ip6.arpa`** et le découpage se fait au **quartet** (un chiffre
hexadécimal, soit 4 bits) et non plus à l'octet. L'adresse est d'abord
**développée en forme complète** (sans `::`, tous les zéros écrits),
puis on **inverse l'ordre des quartets** et on intercale un point entre
chacun :

```
adresse IPv6     2001:db8::1
forme étendue    2001:0db8:0000:0000:0000:0000:0000:0001
nom PTR          1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
```

Le nom inverse comporte donc toujours **32 quartets** (128 bits / 4),
séparés par des points, suivis du suffixe `.ip6.arpa.`. La délégation
suit le même principe qu'en IPv4 : un préfixe `/48` correspond à une
zone de 12 quartets sous `ip6.arpa`, un `/64` à 16 quartets, etc.

Dans le fichier de zone, l'enregistrement `PTR` s'écrit comme en
IPv4 :

```
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR www.example.com.
```

`dig -x` gère également les adresses IPv6 et construit automatiquement
le nom `ip6.arpa` correspondant :

```
dig -x 2001:db8::1                         # résolution inverse IPv6 (PTR)
```

""": """## @@sec:reverse@@ Reverse-DNS (Rückwärtsauflösung)

Bisher haben wir einen **Namen** in eine **IP-Adresse** übersetzt
(*Vorwärtsauflösung*). Die umgekehrte Operation — den zu einer
**IP-Adresse** gehörenden **Namen** zu finden — heißt
**Rückwärtsauflösung** (*reverse DNS*). Sie wird zum Beispiel von
Mailservern verwendet (ein SMTP-Server, dessen IP sich „nicht rückwärts
auflösen lässt“, gilt oft als verdächtig), beim Protokollieren (`sshd`,
Webserver), um in den Logs einen Namen statt einer IP anzuzeigen, oder
auch von `traceroute`.

### Der Baum `in-addr.arpa`

Das DNS kann seinen Baum nur **von rechts nach links** durchlaufen (von
der TLD zu den Blättern). Um eine IP-Adresse so „suchen“ zu können, wie
man einen Namen sucht, stellt man sie als Domainnamen in einer speziellen
Zone dar: **`in-addr.arpa`** (für IPv4) und **`ip6.arpa`** (für IPv6).

Der Trick: Der **höchstwertige** Teil einer IP-Adresse steht **links**
(`192` in `192.0.2.10`), während der höchstwertige Teil eines DNS-Namens
**rechts** steht (`com` in `www.example.com`). Man **kehrt daher die
Reihenfolge der Bytes um**, bevor man das Suffix `.in-addr.arpa`
anhängt:

```
IP-Adresse           192.0.2.10
PTR-Name        10.2.0.192.in-addr.arpa.
```

Das respektiert die Delegation: Der Block `192.0.2.0/24` entspricht der
Zone `2.0.192.in-addr.arpa`, die vom Inhaber des Blocks delegiert wird
(typischerweise Ihre RIR oder Ihr Internetanbieter), genau so, wie
`example.com` in `.com` delegiert wird.

### Der Eintrag `PTR`

In der Reverse-Zone verweist jede Adresse über einen **`PTR`**-Eintrag
auf ihren kanonischen Namen:

```
10   IN   PTR   www.example.com.
```

(hier ist `10` relativ zur Zone `2.0.192.in-addr.arpa`, der vollständige
Eintrag lautet also `10.2.0.192.in-addr.arpa. → www.example.com.`)

⚠️ Vorwärts- und Rückwärtsauflösung sind **unabhängig** voneinander:
Nichts verlangt, dass der `PTR`-Eintrag einer IP zum `A`-Eintrag des
Namens passt. Ein `A` kann ohne `PTR` existieren und umgekehrt. Die
beiden Zonen werden getrennt verwaltet, oft sogar von verschiedenen
Stellen: Sie verwalten den `A`-Eintrag Ihres Namens, aber Ihr
Internetanbieter kontrolliert den `PTR`-Eintrag Ihrer Adresse.



### Abfragen mit `dig`

`dig` bietet die Option **`-x`**, die den Namen unter `in-addr.arpa`
automatisch für Sie bildet:

```
dig -x 192.0.2.10                          # Rückwärtsauflösung (PTR)
dig 10.2.0.192.in-addr.arpa. PTR +short    # gleichwertige explizite Form
```

### Rückwärtsauflösung in IPv6 (`ip6.arpa`)

Das Prinzip ist dasselbe wie bei IPv4, aber die spezielle Zone ist
**`ip6.arpa`**, und die Aufteilung erfolgt pro **Nibble** (eine
Hexadezimalziffer, also 4 Bit) statt pro Byte. Die Adresse wird zuerst
**in die vollständige Form gebracht** (ohne `::`, alle Nullen
ausgeschrieben), dann **kehrt man die Reihenfolge der Nibbles um** und
setzt zwischen je zwei Nibbles einen Punkt:

```
IPv6-Adresse     2001:db8::1
volle Form       2001:0db8:0000:0000:0000:0000:0000:0001
PTR-Name         1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
```

Der Reverse-Name besteht also immer aus **32 Nibbles** (128 Bit / 4),
durch Punkte getrennt, gefolgt vom Suffix `.ip6.arpa.`. Die Delegation
folgt demselben Prinzip wie bei IPv4: Ein Präfix `/48` entspricht einer
Zone aus 12 Nibbles unter `ip6.arpa`, ein `/64` einer aus 16 Nibbles usw.

In der Zonendatei wird der `PTR`-Eintrag wie bei IPv4 geschrieben:

```
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR www.example.com.
```

`dig -x` verarbeitet auch IPv6-Adressen und bildet automatisch den
passenden Namen unter `ip6.arpa`:

```
dig -x 2001:db8::1                         # IPv6-Rückwärtsauflösung (PTR)
```

""",
        """## @@sec:unbound@@ Le résolveur cache `unbound`

**Unbound** (NLnet Labs) est un serveur DNS **récursif** et **cache**
(section @@ref:resolution@@) : il résout les noms pour le compte de ses
clients, garde les réponses en cache le temps de leur TTL (section
@@ref:delegation@@) et **valide DNSSEC** par défaut (section
@@ref:dnssec@@). Il ne fait autorité sur aucune zone : pour publier une
zone, on utilise un serveur autoritatif comme `bind9` (section
@@ref:zonefile@@) ; unbound sait tout au plus servir quelques
enregistrements locaux. Sous Debian : paquet `unbound`, service systemd
`unbound`.

### Les fichiers de configuration (Debian)

- `/etc/unbound/unbound.conf` : le fichier principal ; sous Debian il ne
  contient qu'une ligne utile,
  `include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"` ;
- `/etc/unbound/unbound.conf.d/*.conf` : tous ces fichiers sont lus. Le
  paquet y place `root-auto-trust-anchor-file.conf` (l'ancre de confiance
  DNSSEC de la racine, `/var/lib/unbound/root.key`) et
  `remote-control.conf` (qui active `unbound-control`, voir plus bas).
  On écrit **sa** configuration dans un fichier à soi (par exemple
  `lab.conf`), sans toucher aux fichiers du paquet.

Le fichier `/var/lib/unbound/root.key` n'est créé que lorsque le service
démarre (même si ce démarrage échoue) : sur une machine où unbound n'a
jamais été lancé, `unbound-checkconf` s'arrête sur
`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`,
sans que votre configuration soit en cause.

### Syntaxe

La configuration est découpée en **clauses** — `server:`,
`forward-zone:`, `stub-zone:`, `remote-control:` — suivies de lignes
`option: valeur` qui appartiennent à la dernière clause ouverte.
L'indentation n'est qu'une convention ; `#` commence un commentaire ;
beaucoup d'options se répètent (plusieurs `interface:`,
`access-control:`, `forward-addr:`…) et une clause `server:` peut figurer
dans plusieurs fichiers.

### Les options principales de `server:`

| option (exemple)                    | rôle                                                       | par défaut                              |
|-------------------------------------|------------------------------------------------------------|-----------------------------------------|
| `interface: 0.0.0.0`                | adresse d'écoute, une ligne par adresse (`0.0.0.0` : toutes les adresses IPv4) | `127.0.0.1` et `::1` seulement |
| `port: 53`                          | port d'écoute, en UDP et en TCP                            | `53`                                    |
| `access-control: 192.0.2.0/24 allow`| qui a le droit d'interroger le serveur                     | `127.0.0.0/8` et `::1` seulement        |
| `domain-insecure: "example.lan"`    | pas de validation DNSSEC pour ce nom et ses sous-domaines  | —                                       |
| `do-ip6: no`                        | ne pas utiliser IPv6 (ni pour écouter, ni pour interroger) | `yes`                                   |
| `cache-max-ttl: 86400`              | TTL maximal d'une réponse gardée en cache (`cache-min-ttl` : minimal) | `86400` (`0`)                |
| `verbosity: 1`                      | niveau de détail du journal (0 à 5)                        | `1`                                     |
| `log-queries: yes`                  | une ligne par requête reçue dans le journal (`info: 192.0.2.20 www.example.com. A IN`) | `no` |

⚠️ Les machines du TP n'ont pas d'IPv6 : avec la configuration par défaut,
unbound ne peut pas écouter sur `::1` et **ne démarre pas**
(`can't bind socket: Cannot assign requested address for ::1 port 53`,
puis `fatal error: could not open ports`). Une ligne `interface:` (ou
`do-ip6: no`) règle le problème.

Les actions d'`access-control` :

- `allow` : répond aux requêtes **récursives** ; une requête sans le bit
  `RD` (`dig +norecurse`) reçoit `REFUSED` ;
- `allow_snoop` : accepte aussi les requêtes non récursives (on peut alors
  lire le contenu du cache) ;
- `refuse` : répond `REFUSED` — c'est le sort de toute adresse non
  listée ;
- `deny` : ne répond rien du tout (le client attend, puis `timed out`).

Le réseau le plus précis l'emporte, et la machine elle-même
(`127.0.0.0/8`) reste autorisée même si on ne la cite pas.

### Résoudre soi-même ou transmettre : `forward-zone`, `stub-zone`

Sans autre indication, unbound résout **lui-même** chaque nom en partant
des serveurs racine, dont il connaît les adresses (requêtes itératives,
section @@ref:resolution@@). Deux clauses changent cela pour une partie
de l'arbre.

Avec **`forward-zone`**, les requêtes pour les noms sous `name` sont
**transmises** à un autre **résolveur** (celui du FAI, de l'entreprise…),
avec le bit `RD` : ce résolveur fait tout le travail et renvoie la réponse
finale, qu'unbound garde en cache. `name: "."` couvre tout l'arbre :

```
forward-zone:
    name: "."                    # tous les noms
    forward-addr: 192.0.2.53     # un ou plusieurs résolveurs amont
```

Avec **`stub-zone`**, unbound interroge directement les **serveurs
autoritatifs** d'une zone que la racine ne lui ferait pas trouver (une
zone interne), comme si une délégation les lui avait indiqués :

```
stub-zone:
    name: "example.lan"
    stub-addr: 192.0.2.10        # serveur autoritatif de example.lan
```

La zone la plus précise l'emporte : avec les deux clauses ci-dessus, les
noms sous `example.lan` vont à `192.0.2.10`, tous les autres à
`192.0.2.53`. Une zone interne n'existe pas dans la racine publique : la
validation DNSSEC échoue (`SERVFAIL`) tant qu'on ne la déclare pas avec
`domain-insecure` (section @@ref:dnssec@@).

### Données locales : `local-zone`, `local-data`

unbound peut répondre lui-même pour quelques noms, sans serveur
autoritatif — c'est ainsi que `gw` sert la zone de la partie 1 :

```
server:
    local-zone: "example.lan." static
    local-data: "www.example.lan.  IN A 192.0.2.10"
    local-data: "mail.example.lan. IN A 192.0.2.25"
    local-data: "example.lan.      IN MX 10 mail.example.lan."
    local-data: 'example.lan.      IN TXT "v=spf1 -all"'
    local-data-ptr: "192.0.2.10 www.example.lan."
```

- `static` : un nom de la zone sans `local-data` reçoit `NXDOMAIN` ;
  `transparent` : il est résolu normalement ;
- ces réponses portent le flag `aa` ; leur TTL est de 3600 s, sauf s'il
  est écrit dans la ligne (`"www.example.lan. 300 IN A 192.0.2.10"`) ;
- `local-data-ptr` crée le `PTR` de la résolution inverse (section
  @@ref:reverse@@).

unbound a aussi une centaine de zones locales à lui, auxquelles il répond
`NXDOMAIN` sans rien demander à personne : `test.`, `invalid.`,
`onion.`, `home.arpa.`, et les zones inverses des réseaux privés
(RFC 1918 : `10.in-addr.arpa.`, `168.192.in-addr.arpa.`…) et des réseaux
de documentation ; `localhost` y donne `127.0.0.1`.
`unbound-control list_local_zones` les liste toutes. Un `dig -x` d'une
adresse privée, comme celles de ce TP, reçoit donc `NXDOMAIN` d'unbound
lui-même ; pour qu'il transmette quand même une de ces zones, on la
déclare `nodefault` (`local-zone: "10.in-addr.arpa." nodefault`).

### Un exemple complet

`/etc/unbound/unbound.conf.d/lab.conf` d'un résolveur qui sert le réseau
`192.0.2.0/24` et transmet toutes les requêtes au résolveur
`198.51.100.53` ; la zone interne `example.lan` n'est pas validée :

```
server:
    interface: 0.0.0.0                   # toutes les adresses IPv4 de la machine
    access-control: 192.0.2.0/24 allow   # le réseau local (127.0.0.0/8 l'est déjà)
    domain-insecure: "example.lan"       # zone interne : pas de validation DNSSEC

forward-zone:
    name: "."
    forward-addr: 198.51.100.53
```

### Démarrer, vérifier, dépanner

```
unbound-checkconf                  # « no errors in /etc/unbound/unbound.conf »
systemctl restart unbound          # (re)démarre avec la nouvelle configuration
systemctl enable unbound           # démarrage automatique au boot
systemctl status unbound           # état et dernières lignes du journal
journalctl -u unbound              # tout le journal du service
ss -tulnp | grep :53               # écoute-t-il, en UDP et en TCP, et sur quelles adresses ?
dig @127.0.0.1 www.example.com     # une requête depuis la machine elle-même
```

`unbound-checkconf` donne le fichier et la ligne de chaque erreur :

```
/etc/unbound/unbound.conf.d/lab.conf:3: error: unknown keyword 'acces-control'
```

Avec une erreur, `systemctl restart unbound` échoue et le serveur ne
répond plus. systemd relance alors le service tout seul ; après cinq
échecs en dix secondes, il refuse de le démarrer
(`Start request repeated too quickly`), même une fois la configuration
corrigée : attendez une dizaine de secondes, ou tapez
`systemctl reset-failed unbound`, puis `systemctl restart unbound`.

Côté client, `dig` dit où chercher :

- `communications error … connection refused` : rien n'écoute sur cette
  adresse (unbound arrêté, ou il n'écoute que sur `127.0.0.1`) ;
- `timed out` : la requête n'a pas eu de réponse (`deny`, machine
  injoignable) ;
- `status: REFUSED` : unbound a reçu la requête mais `access-control` ne
  l'autorise pas ;
- `status: SERVFAIL` : la résolution a échoué (serveur amont injoignable,
  validation DNSSEC en échec…).

### `unbound-control` et le cache

`unbound-control` pilote le serveur en marche, par la socket
`/run/unbound.ctl` que déclare `remote-control.conf` :

```
unbound-control status                   # version, durée de fonctionnement…
unbound-control reload                   # relit la configuration (et vide le cache)
unbound-control list_forwards            # les forward-zone en place
unbound-control list_stubs               # les stub-zone (et la racine)
unbound-control list_local_zones         # les zones locales
unbound-control lookup www.example.com   # les serveurs qu'il interrogerait pour ce nom
unbound-control dump_cache               # le contenu du cache
unbound-control flush www.example.com    # oublie ce nom
unbound-control flush_zone example.com   # oublie toute une zone
```

Le cache s'observe avec `dig` : la même requête, répétée quelques secondes
plus tard, renvoie un TTL diminué du temps écoulé (`3600`, puis `3594`) ;
la réponse vient du cache, sans nouvelle question au serveur amont. Ces
réponses portent les flags `rd ra` mais pas `aa` : elles viennent d'un
cache, pas d'un serveur qui fait autorité (seules les données locales
d'unbound portent `aa`).

""": """## @@sec:unbound@@ Der Caching-Resolver `unbound`

**Unbound** (NLnet Labs) ist ein **rekursiver** DNS-Server mit **Cache**
(Abschnitt @@ref:resolution@@): Er löst Namen im Auftrag seiner Clients
auf, hält die Antworten so lange im Cache, wie ihr TTL es erlaubt
(Abschnitt @@ref:delegation@@), und **validiert DNSSEC** in der
Standardeinstellung (Abschnitt @@ref:dnssec@@). Er ist für keine Zone
autoritativ: Um eine Zone zu veröffentlichen, verwendet man einen
autoritativen Server wie `bind9` (Abschnitt @@ref:zonefile@@); unbound
kann höchstens einige lokale Einträge ausliefern. Unter Debian: Paket
`unbound`, systemd-Dienst `unbound`.

### Die Konfigurationsdateien (Debian)

- `/etc/unbound/unbound.conf`: die Hauptdatei; unter Debian enthält sie
  nur eine wirksame Zeile,
  `include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"`;
- `/etc/unbound/unbound.conf.d/*.conf`: Alle diese Dateien werden
  gelesen. Das Paket legt dort `root-auto-trust-anchor-file.conf` ab (den
  DNSSEC-Vertrauensanker der Wurzel, `/var/lib/unbound/root.key`) und
  `remote-control.conf` (das `unbound-control` aktiviert, siehe unten).
  Die **eigene** Konfiguration schreibt man in eine eigene Datei (zum
  Beispiel `lab.conf`), ohne die Dateien des Pakets anzufassen.

Die Datei `/var/lib/unbound/root.key` wird erst beim Start des Dienstes
angelegt (auch wenn dieser Start scheitert): Auf einer Maschine, auf der
unbound noch nie gestartet wurde, bricht `unbound-checkconf` mit
`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`
ab, ohne dass Ihre Konfiguration daran schuld ist.

### Syntax

Die Konfiguration ist in **Klauseln** gegliedert — `server:`,
`forward-zone:`, `stub-zone:`, `remote-control:` —, gefolgt von Zeilen
`Option: Wert`, die zur zuletzt geöffneten Klausel gehören. Die
Einrückung ist nur eine Konvention; `#` leitet einen Kommentar ein; viele
Optionen dürfen mehrfach vorkommen (mehrere `interface:`,
`access-control:`, `forward-addr:`…), und eine Klausel `server:` darf in
mehreren Dateien stehen.

### Die wichtigsten Optionen von `server:`

| Option (Beispiel)                   | Zweck                                                      | Standardwert                            |
|-------------------------------------|------------------------------------------------------------|-----------------------------------------|
| `interface: 0.0.0.0`                | Adresse, auf der gelauscht wird, eine Zeile pro Adresse (`0.0.0.0`: alle IPv4-Adressen) | nur `127.0.0.1` und `::1` |
| `port: 53`                          | Port, auf dem gelauscht wird, über UDP und TCP             | `53`                                    |
| `access-control: 192.0.2.0/24 allow`| wer den Server befragen darf                               | nur `127.0.0.0/8` und `::1`             |
| `domain-insecure: "example.lan"`    | keine DNSSEC-Validierung für diesen Namen und seine Subdomains | —                                   |
| `do-ip6: no`                        | kein IPv6 verwenden (weder zum Lauschen noch zum Anfragen) | `yes`                                   |
| `cache-max-ttl: 86400`              | höchster TTL einer Antwort im Cache (`cache-min-ttl`: niedrigster) | `86400` (`0`)                   |
| `verbosity: 1`                      | Detailgrad des Protokolls (0 bis 5)                        | `1`                                     |
| `log-queries: yes`                  | eine Zeile pro empfangener Anfrage im Protokoll (`info: 192.0.2.20 www.example.com. A IN`) | `no` |

⚠️ Die Maschinen dieses Praktikums haben kein IPv6: Mit der
Standardkonfiguration kann unbound nicht auf `::1` lauschen und **startet
nicht** (`can't bind socket: Cannot assign requested address for ::1 port 53`,
dann `fatal error: could not open ports`). Eine Zeile `interface:` (oder
`do-ip6: no`) behebt das Problem.

Die Aktionen von `access-control`:

- `allow`: beantwortet **rekursive** Anfragen; eine Anfrage ohne das
  Bit `RD` (`dig +norecurse`) erhält `REFUSED`;
- `allow_snoop`: nimmt auch nicht rekursive Anfragen an (womit sich der
  Inhalt des Caches auslesen lässt);
- `refuse`: antwortet `REFUSED` — das erhält jede nicht aufgeführte
  Adresse;
- `deny`: antwortet überhaupt nicht (der Client wartet, dann
  `timed out`).

Das genaueste Netz hat Vorrang, und die Maschine selbst (`127.0.0.0/8`)
bleibt zugelassen, auch wenn sie nicht aufgeführt ist.

### Selbst auflösen oder weiterleiten: `forward-zone`, `stub-zone`

Ohne weitere Angabe löst unbound jeden Namen **selbst** auf, ausgehend
von den Root-Servern, deren Adressen er kennt (iterative Anfragen,
Abschnitt @@ref:resolution@@). Zwei Klauseln ändern das für einen Teil
des Baums.

Mit **`forward-zone`** werden die Anfragen für die Namen unter `name` an
einen anderen **Resolver** **weitergeleitet** (den des Internetanbieters,
des Unternehmens…), mit dem Bit `RD`: Dieser Resolver erledigt die ganze
Arbeit und liefert die endgültige Antwort, die unbound im Cache behält.
`name: "."` deckt den ganzen Baum ab:

```
forward-zone:
    name: "."                    # alle Namen
    forward-addr: 192.0.2.53     # ein oder mehrere vorgelagerte Resolver
```

Mit **`stub-zone`** fragt unbound direkt die **autoritativen Server**
einer Zone, zu der ihn die Wurzel nicht führen würde (eine interne Zone),
so als hätte eine Delegation sie ihm genannt:

```
stub-zone:
    name: "example.lan"
    stub-addr: 192.0.2.10        # autoritativer Server von example.lan
```

Die genaueste Zone hat Vorrang: Mit den beiden Klauseln oben gehen die
Namen unter `example.lan` an `192.0.2.10`, alle anderen an
`192.0.2.53`. Eine interne Zone existiert in der öffentlichen Wurzel
nicht: Die DNSSEC-Validierung scheitert (`SERVFAIL`), solange man die
Zone nicht mit `domain-insecure` angibt (Abschnitt @@ref:dnssec@@).

### Lokale Daten: `local-zone`, `local-data`

unbound kann für einige Namen selbst antworten, ohne autoritativen
Server — so stellt `gw` die Zone von Teil 1 bereit:

```
server:
    local-zone: "example.lan." static
    local-data: "www.example.lan.  IN A 192.0.2.10"
    local-data: "mail.example.lan. IN A 192.0.2.25"
    local-data: "example.lan.      IN MX 10 mail.example.lan."
    local-data: 'example.lan.      IN TXT "v=spf1 -all"'
    local-data-ptr: "192.0.2.10 www.example.lan."
```

- `static`: Ein Name der Zone ohne `local-data` erhält `NXDOMAIN`;
  `transparent`: Er wird normal aufgelöst;
- diese Antworten tragen das Flag `aa`; ihr TTL beträgt 3600 s, außer
  er steht in der Zeile (`"www.example.lan. 300 IN A 192.0.2.10"`);
- `local-data-ptr` legt den `PTR`-Eintrag der Rückwärtsauflösung an
  (Abschnitt @@ref:reverse@@).

unbound hat außerdem rund hundert eigene lokale Zonen, für die er selbst
`NXDOMAIN` antwortet, ohne jemanden zu fragen: `test.`, `invalid.`,
`onion.`, `home.arpa.` sowie die Rückwärtszonen der privaten Netze
(RFC 1918: `10.in-addr.arpa.`, `168.192.in-addr.arpa.`…) und der
Dokumentationsnetze; `localhost` ergibt dort `127.0.0.1`.
`unbound-control list_local_zones` listet sie alle auf. Ein `dig -x` auf
eine private Adresse, wie die dieses Praktikums, erhält also `NXDOMAIN`
von unbound selbst; damit er eine dieser Zonen trotzdem weiterleitet,
erklärt man sie als `nodefault`
(`local-zone: "10.in-addr.arpa." nodefault`).

### Ein vollständiges Beispiel

`/etc/unbound/unbound.conf.d/lab.conf` eines Resolvers, der das Netz
`192.0.2.0/24` bedient und alle Anfragen an den Resolver
`198.51.100.53` weiterleitet; die interne Zone `example.lan` wird nicht
validiert:

```
server:
    interface: 0.0.0.0                   # alle IPv4-Adressen der Maschine
    access-control: 192.0.2.0/24 allow   # das lokale Netz (127.0.0.0/8 ist es schon)
    domain-insecure: "example.lan"       # interne Zone: keine DNSSEC-Validierung

forward-zone:
    name: "."
    forward-addr: 198.51.100.53
```

### Starten, prüfen, Fehler suchen

```
unbound-checkconf                  # „no errors in /etc/unbound/unbound.conf“
systemctl restart unbound          # (neu) starten mit der neuen Konfiguration
systemctl enable unbound           # beim Booten automatisch starten
systemctl status unbound           # Zustand und letzte Zeilen des Protokolls
journalctl -u unbound              # das ganze Protokoll des Dienstes
ss -tulnp | grep :53               # lauscht er, über UDP und TCP, und auf welchen Adressen?
dig @127.0.0.1 www.example.com     # eine Anfrage von der Maschine selbst
```

`unbound-checkconf` nennt Datei und Zeile jedes Fehlers:

```
/etc/unbound/unbound.conf.d/lab.conf:3: error: unknown keyword 'acces-control'
```

Bei einem Fehler scheitert `systemctl restart unbound`, und der Server
antwortet nicht mehr. systemd startet den Dienst dann von selbst neu;
nach fünf Fehlschlägen innerhalb von zehn Sekunden verweigert es den
Start (`Start request repeated too quickly`), selbst wenn die
Konfiguration inzwischen korrigiert ist: Warten Sie etwa zehn Sekunden
oder geben Sie `systemctl reset-failed unbound` ein, dann
`systemctl restart unbound`.

Auf der Client-Seite zeigt `dig`, wo man suchen muss:

- `communications error … connection refused`: Auf dieser Adresse lauscht
  nichts (unbound gestoppt, oder er lauscht nur auf `127.0.0.1`);
- `timed out`: Die Anfrage blieb ohne Antwort (`deny`, Maschine nicht
  erreichbar);
- `status: REFUSED`: unbound hat die Anfrage erhalten, aber
  `access-control` erlaubt sie nicht;
- `status: SERVFAIL`: Die Auflösung ist gescheitert (vorgelagerter Server
  nicht erreichbar, DNSSEC-Validierung fehlgeschlagen…).

### `unbound-control` und der Cache

`unbound-control` steuert den laufenden Server über den Socket
`/run/unbound.ctl`, den `remote-control.conf` festlegt:

```
unbound-control status                   # Version, Laufzeit…
unbound-control reload                   # liest die Konfiguration neu ein (und leert den Cache)
unbound-control list_forwards            # die aktiven forward-zones
unbound-control list_stubs               # die stub-zones (und die Wurzel)
unbound-control list_local_zones         # die lokalen Zonen
unbound-control lookup www.example.com   # die Server, die er für diesen Namen fragen würde
unbound-control dump_cache               # der Inhalt des Caches
unbound-control flush www.example.com    # vergisst diesen Namen
unbound-control flush_zone example.com   # vergisst eine ganze Zone
```

Den Cache beobachtet man mit `dig`: Dieselbe Anfrage, einige Sekunden
später wiederholt, liefert einen um die verstrichene Zeit verringerten TTL
(`3600`, dann `3594`); die Antwort stammt aus dem Cache, ohne neue Frage
an den vorgelagerten Server. Diese Antworten tragen die Flags `rd ra`,
aber nicht `aa`: Sie stammen aus einem Cache, nicht von einem Server, der
autoritativ ist (nur die lokalen Daten von unbound tragen `aa`).

""",
        """## @@sec:zonefile@@ Le fichier de zone (bind9)

Exemple minimal pour la zone `example.lan` :

```
$TTL 3600
@   IN  SOA  ns1.example.lan. admin.example.lan. (
                 2026010101  ; serial (à incrémenter !)
                 3600        ; refresh
                 1800        ; retry
                 604800      ; expire
                 86400 )     ; minimum TTL
@    IN  NS   ns1.example.lan.
ns1  IN  A    192.0.2.1
www  IN  A    192.0.2.10
@    IN  MX   10 mail.example.lan.
@    IN  TXT  "v=spf1 -all"
```

`@` désigne le nom de la zone elle-même. Le **serial** doit être
**incrémenté** à chaque modification, sinon les secondaires ne
rafraîchissent pas la zone.

""": """## @@sec:zonefile@@ Die Zonendatei (bind9)

Minimales Beispiel für die Zone `example.lan`:

```
$TTL 3600
@   IN  SOA  ns1.example.lan. admin.example.lan. (
                 2026010101  ; serial (muss erhöht werden!)
                 3600        ; refresh
                 1800        ; retry
                 604800      ; expire
                 86400 )     ; minimum TTL
@    IN  NS   ns1.example.lan.
ns1  IN  A    192.0.2.1
www  IN  A    192.0.2.10
@    IN  MX   10 mail.example.lan.
@    IN  TXT  "v=spf1 -all"
```

`@` bezeichnet den Namen der Zone selbst. Die **Seriennummer** (*serial*)
muss bei jeder Änderung **erhöht** werden, sonst aktualisieren die
sekundären Server die Zone nicht.

""",
        """## @@sec:dig@@ Le client `dig`

`dig` (*Domain Information Groper*) interroge un serveur DNS et affiche
la réponse en détail. Syntaxe :

```
dig [@serveur] <nom> [type]
```

Exemples utiles :

```
dig www.example.lan A              # IPv4
dig www.example.lan CNAME          # alias
dig example.lan MX                 # serveur mail + priorité
dig example.lan TXT                # champ TXT
dig -x 192.0.2.10                  # résolution inverse (PTR)
dig @192.0.2.1 example.lan SOA     # interroge un serveur précis
dig www.example.lan +short         # n'affiche que la réponse utile
```

Lecture d'une sortie `dig` :

- `status: NOERROR` → réponse OK ; `NXDOMAIN` → nom inexistant ;
  `REFUSED` → le serveur refuse de répondre ; `SERVFAIL` → erreur
  interne (DNSSEC en échec, upstream injoignable…).
- `flags: qr aa rd ra` → `aa` signifie *authoritative answer*.
- Section `ANSWER` : la réponse à la question posée.

""": """## @@sec:dig@@ Der Client `dig`

`dig` (*Domain Information Groper*) fragt einen DNS-Server ab und zeigt
die Antwort im Detail an. Syntax:

```
dig [@Server] <Name> [Typ]
```

Nützliche Beispiele:

```
dig www.example.lan A              # IPv4
dig www.example.lan CNAME          # Alias
dig example.lan MX                 # Mailserver + Priorität
dig example.lan TXT                # TXT-Eintrag
dig -x 192.0.2.10                  # Rückwärtsauflösung (PTR)
dig @192.0.2.1 example.lan SOA     # fragt einen bestimmten Server ab
dig www.example.lan +short         # zeigt nur die eigentliche Antwort
```

Eine `dig`-Ausgabe lesen:

- `status: NOERROR` → Antwort OK; `NXDOMAIN` → Name existiert nicht;
  `REFUSED` → der Server verweigert die Antwort; `SERVFAIL` → interner
  Fehler (DNSSEC fehlgeschlagen, Upstream nicht erreichbar…).
- `flags: qr aa rd ra` → `aa` bedeutet *authoritative answer*.
- Abschnitt `ANSWER`: die Antwort auf die gestellte Frage.

""",
        """## @@sec:dnssec@@ DNSSEC, en deux mots

**DNSSEC** (*DNS Security Extensions*, RFC 4033–4035) ajoute au DNS une
**signature cryptographique** des réponses. Chaque zone signe ses
enregistrements avec sa clé privée et publie la clé publique
correspondante ; cette clé est elle-même signée par la zone parente,
formant une **chaîne de confiance** qui remonte jusqu'à la racine `.`
(dont la clé est connue de tous les résolveurs validants).

DNSSEC garantit l'**authenticité** et l'**intégrité** des réponses
(« cette réponse vient bien du serveur autoritatif et n'a pas été
modifiée en chemin »). Il **ne chiffre rien** : pour la
confidentialité, voir DoT/DoH/DoQ (section @@ref:intro@@).

Un résolveur validant (comme `unbound` par défaut) **refuse**
(`SERVFAIL`) toute réponse pour une zone publique dont la signature est
invalide ou manquante alors que la chaîne parente prétend qu'elle
devrait être signée. Pour des **zones internes** (qui n'existent pas
dans la racine publique), il faut indiquer au résolveur de ne pas
valider :

```
domain-insecure: "ma-zone-interne.lan"
```

Nouveaux types d'enregistrements introduits par DNSSEC :

- **`DNSKEY`** : clé publique de la zone ;
- **`RRSIG`** : signature d'un jeu d'enregistrements ;
- **`DS`** (*Delegation Signer*) : empreinte de la `DNSKEY` de la zone
  fille, publiée dans la zone parente — c'est ce qui forme la chaîne
  de confiance ;
- **`NSEC`** / **`NSEC3`** : preuve **signée** de non-existence d'un
  nom (sinon un attaquant pourrait forger un `NXDOMAIN`).

""": """## @@sec:dnssec@@ DNSSEC in Kürze

**DNSSEC** (*DNS Security Extensions*, RFC 4033–4035) ergänzt das DNS um
eine **kryptografische Signatur** der Antworten. Jede Zone signiert ihre
Einträge mit ihrem privaten Schlüssel und veröffentlicht den zugehörigen
öffentlichen Schlüssel; dieser Schlüssel wird seinerseits von der
übergeordneten Zone signiert, wodurch eine **Vertrauenskette** entsteht,
die bis zur Wurzel `.` hinaufreicht (deren Schlüssel allen validierenden
Resolvern bekannt ist).

DNSSEC garantiert die **Authentizität** und die **Integrität** der
Antworten („diese Antwort stammt wirklich vom autoritativen Server und
wurde unterwegs nicht verändert“). Es **verschlüsselt nichts**: Für die
Vertraulichkeit siehe DoT/DoH/DoQ (Abschnitt @@ref:intro@@).

Ein validierender Resolver (wie `unbound` in der Standardeinstellung)
**verwirft** (`SERVFAIL`) jede Antwort für eine öffentliche Zone, deren
Signatur ungültig ist oder fehlt, obwohl die übergeordnete Kette
behauptet, sie müsste signiert sein. Für **interne Zonen** (die in der
öffentlichen Wurzel nicht existieren) muss man dem Resolver mitteilen,
nicht zu validieren:

```
domain-insecure: "meine-interne-zone.lan"
```

Neue, mit DNSSEC eingeführte Eintragstypen:

- **`DNSKEY`**: öffentlicher Schlüssel der Zone;
- **`RRSIG`**: Signatur eines Satzes von Einträgen;
- **`DS`** (*Delegation Signer*): Fingerabdruck des `DNSKEY` der
  untergeordneten Zone, in der übergeordneten Zone veröffentlicht — daraus
  entsteht die Vertrauenskette;
- **`NSEC`** / **`NSEC3`**: **signierter** Nachweis, dass ein Name nicht
  existiert (sonst könnte ein Angreifer ein `NXDOMAIN` fälschen).

""",
        'A {name} → {expected}': "A-Eintrag {name} → {expected}",
        """Le TP est composé de trois parties indépendantes mais à réaliser dans
l'ordre :

1. **Client DNS — `dig`** : interrogation du serveur DNS local (sur
   `gw`, autoritatif sur la zone `{LAB_ZONE}`) pour récupérer différents
   types d'enregistrements.
2. **Serveur DNS *cache* — `unbound`** : mise en place sur `ns1` d'un
   serveur `unbound` qui transfère (*forward*) les requêtes vers `gw`.
3. **Serveur DNS *autoritatif* — `bind9`** : mise en place sur `ns2`
   d'un serveur `bind9` faisant autorité sur la zone `{BIND_ZONE}`.""": """Das Labor besteht aus drei unabhängigen Teilen, die aber der Reihe nach
zu bearbeiten sind:

1. **DNS-Client — `dig`**: Abfrage des lokalen DNS-Servers (auf `gw`,
   autoritativ für die Zone `{LAB_ZONE}`), um verschiedene Eintragstypen
   abzurufen.
2. **Caching-DNS-Server — `unbound`**: Einrichtung eines
   `unbound`-Servers auf `ns1`, der die Anfragen an `gw` weiterleitet
   (*forward*).
3. **Autoritativer DNS-Server — `bind9`**: Einrichtung eines
   `bind9`-Servers auf `ns2`, der für die Zone `{BIND_ZONE}` autoritativ
   ist.""",
        'MX {BIND_ZONE} → {_arg0} mail.{BIND_ZONE}': "MX-Eintrag {BIND_ZONE} → {_arg0} mail.{BIND_ZONE}",
        'Plan du TP': "Ablauf des Labors",
        'Requêtes sur la zone {LAB_ZONE}': "Anfragen an die Zone {LAB_ZONE}",
        'Serveur DNS autoritatif — bind9 sur ns2 (zone {BIND_ZONE})': "Autoritativer DNS-Server — bind9 auf ns2 (Zone {BIND_ZONE})",
        'Serveur DNS cache — unbound sur ns1': "Caching-DNS-Server — unbound auf ns1",
        'TXT {BIND_ZONE}': "TXT-Eintrag {BIND_ZONE}",
        'bind9 (named) écoute sur le port 53 de ns2': "bind9 (named) lauscht auf Port 53 von ns2",
        'dig — A de host1': "dig — A von host1",
        'dig — A de host2': "dig — A von host2",
        'dig — CNAME de www': "dig — CNAME von www",
        'dig — PTR (reverse)': "dig — PTR (Reverse-DNS)",
        'dig — TXT': "dig — TXT-Eintrag",
        'dig — cible MX': "dig — MX-Ziel",
        'dig — priorité MX': "dig — MX-Priorität",
        'ns1 refuse (REFUSED) les requêtes provenant de net2 ({_arg0})': "ns1 verweigert (REFUSED) die Anfragen aus net2 ({_arg0})",
        'ns1 répond pour host1.{LAB_ZONE} (A)': "ns1 antwortet für host1.{LAB_ZONE} (A)",
        'ns1 répond pour {LAB_ZONE} (TXT)': "ns1 antwortet für {LAB_ZONE} (TXT)",
        'ns2 fait autorité (flag aa) sur la zone {BIND_ZONE}': "ns2 ist autoritativ (Flag aa) für die Zone {BIND_ZONE}",
        'unbound écoute sur le port 53 de ns1': "unbound lauscht auf Port 53 von ns1",
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) configure `unbound` sur `ns1` et `bind9` sur `ns2`
  et remplit le formulaire de la partie 1 ; compter quelques secondes avant l'évaluation.
- Le serveur de `gw` (`{gw_ip}`) est un `unbound` dont `/etc/unbound/unbound.conf` porte la zone
  `{LAB_ZONE}` en `local-data` (et la zone inverse `113.0.203.in-addr.arpa`).
- Les requêtes de l'évaluation partent de deux machines cachées : `h1` (`{h1_ip}`, dans `net1`) et `h2`
  (`{h2_ip}`, dans `net2`) ; la configuration de `m1` et `m2` n'intervient pas.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung, berechnet für dieses Projekt.

- Der Zustand `final` (Reiter *Konfiguration anwenden*) konfiguriert `unbound` auf `ns1` und `bind9` auf `ns2`
  und füllt das Formular von Teil 1 aus; vor der Bewertung einige Sekunden warten.
- Der Server von `gw` (`{gw_ip}`) ist ein `unbound`, dessen `/etc/unbound/unbound.conf` die Zone
  `{LAB_ZONE}` als `local-data` enthält (sowie die Reverse-Zone `113.0.203.in-addr.arpa`).
- Die Anfragen der Bewertung gehen von zwei versteckten Maschinen aus: `h1` (`{h1_ip}`, in `net1`) und `h2`
  (`{h2_ip}`, in `net2`); die Konfiguration von `m1` und `m2` spielt keine Rolle.
""",
        """
**Solution.** Depuis `m1` (`gw` est le serveur de `/etc/resolv.conf` : `@{gw_ip}` est facultatif) :

```
dig +short host1.{LAB_ZONE} A          # {host1_ip}
dig +short host2.{LAB_ZONE} A          # {host2_ip}
dig +short www.{LAB_ZONE} CNAME        # host1.{LAB_ZONE}.
dig +short {LAB_ZONE} MX               # {mx_priority} mail.{LAB_ZONE}.
dig +short {LAB_ZONE} TXT              # "{txt}"
dig +short -x {host1_ip}               # host1.{LAB_ZONE}.
```

Réponses : `{host1_ip}`, `{host2_ip}`, `host1.{LAB_ZONE}`, `mail.{LAB_ZONE}`, `{mx_priority}`, `{txt}`,
`host1.{LAB_ZONE}` (l'évaluation ignore le point final et les guillemets).
""": """
**Lösung.** Von `m1` aus (`gw` ist der Server von `/etc/resolv.conf`: `@{gw_ip}` ist optional):

```
dig +short host1.{LAB_ZONE} A          # {host1_ip}
dig +short host2.{LAB_ZONE} A          # {host2_ip}
dig +short www.{LAB_ZONE} CNAME        # host1.{LAB_ZONE}.
dig +short {LAB_ZONE} MX               # {mx_priority} mail.{LAB_ZONE}.
dig +short {LAB_ZONE} TXT              # "{txt}"
dig +short -x {host1_ip}               # host1.{LAB_ZONE}.
```

Antworten: `{host1_ip}`, `{host2_ip}`, `host1.{LAB_ZONE}`, `mail.{LAB_ZONE}`, `{mx_priority}`, `{txt}`,
`host1.{LAB_ZONE}` (die Bewertung ignoriert den abschließenden Punkt und die Anführungszeichen).
""",
        """
**Solution.** `/etc/unbound/unbound.conf.d/lab.conf` sur `ns1` :

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

puis `systemctl restart unbound` et `unbound-checkconf` (`ss -tulnp | grep :53` montre `unbound` en UDP et
en TCP). Dans cet ordre : sur un `ns1` neuf, `unbound-checkconf` échoue tant que le service n'a pas démarré
une fois (`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`), car c'est ce
démarrage qui crée le fichier ; et si un `systemctl start unbound` a échoué avant la configuration, il faut
d'abord `systemctl reset-failed unbound` (ou attendre une dizaine de secondes). Par défaut `unbound` n'écoute
que sur `127.0.0.1` et `::1` (sans IPv6, il ne démarre donc pas sans la ligne `interface:`) et refuse
(`REFUSED`) toute adresse absente de `access-control`, ce qui couvre `net2`. Vérification :

```
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m1 : NOERROR, {host1_ip}
dig @{ns1_ip} host1.{LAB_ZONE}     # depuis m2 : status: REFUSED
```

Sans `domain-insecure`, la réponse est `SERVFAIL` (validation DNSSEC d'une zone inconnue de la racine).
L'évaluation interroge `ns1` depuis `h1` (`net1`) pour `host1.{LAB_ZONE} A` et `{LAB_ZONE} TXT`, et
depuis `h2` (`net2`) en attendant `REFUSED`.
""": """
**Lösung.** `/etc/unbound/unbound.conf.d/lab.conf` auf `ns1`:

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    domain-insecure: "{LAB_ZONE}"

forward-zone:
    name: "."
    forward-addr: {gw_ip}
```

dann `systemctl restart unbound` und `unbound-checkconf` (`ss -tulnp | grep :53` zeigt `unbound` auf UDP und
auf TCP). In dieser Reihenfolge: Auf einem frischen `ns1` scheitert `unbound-checkconf`, bis der Dienst einmal
gestartet ist (`fatal error: auto-trust-anchor-file: "/var/lib/unbound/root.key" does not exist`), denn erst
dieser Start legt die Datei an; und ist ein `systemctl start unbound` vor der Konfiguration gescheitert, kommt
zuerst `systemctl reset-failed unbound` (oder etwa zehn Sekunden warten). Standardmäßig lauscht `unbound` nur
auf `127.0.0.1` und `::1` (ohne IPv6 startet er daher nicht ohne die Zeile `interface:`) und verweigert
(`REFUSED`) jede Adresse, die in `access-control` fehlt, was `net2` abdeckt. Prüfung:

```
dig @{ns1_ip} host1.{LAB_ZONE}     # von m1: NOERROR, {host1_ip}
dig @{ns1_ip} host1.{LAB_ZONE}     # von m2: status: REFUSED
```

Ohne `domain-insecure` lautet die Antwort `SERVFAIL` (DNSSEC-Validierung einer der Wurzel unbekannten Zone).
Die Bewertung fragt `ns1` von `h1` (`net1`) aus nach `host1.{LAB_ZONE} A` und `{LAB_ZONE} TXT` ab, sowie von
`h2` (`net2`) aus, wo sie `REFUSED` erwartet.
""",
        """
**Solution.** Sur `ns2`, `/etc/bind/named.conf.local` :

```
zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
```

`/etc/bind/db.{BIND_ZONE}` :

```
$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {www_ip}
mail IN  A    {mail_ip}
@    IN  MX   {mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{txt}"
```

puis :

```
named-checkconf
named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
systemctl restart named            # ou bind9
dig @{ns2_ip} {BIND_ZONE} SOA       # "flags: qr aa ..."
```

Pièges : un nom sans point final est complété par le nom de la zone (`mail.{BIND_ZONE}` sans point dans
le `MX` donnerait `mail.{BIND_ZONE}.{BIND_ZONE}.`) ; le fichier doit être lisible par l'utilisateur `bind` ;
`journalctl -u named` explique un démarrage refusé. L'état `final` écrit aussi
`/etc/bind/named.conf.options` (`listen-on {{ any; }}`, `allow-query {{ any; }}`, `recursion no`,
`dnssec-validation no`), facultatif ici : les valeurs par défaut servent déjà la zone à tout le monde.
L'évaluation interroge `ns2` depuis `h1` : `SOA` avec le drapeau `aa`, les trois `A`, le `MX` et le `TXT`.
""": """
**Lösung.** Auf `ns2`, `/etc/bind/named.conf.local`:

```
zone "{BIND_ZONE}" {{
    type master;
    file "/etc/bind/db.{BIND_ZONE}";
}};
```

`/etc/bind/db.{BIND_ZONE}`:

```
$TTL 3600
@   IN  SOA  ns2.{BIND_ZONE}. admin.{BIND_ZONE}. (
                 2026010101 ; serial
                 3600       ; refresh
                 1800       ; retry
                 604800     ; expire
                 86400 )    ; minimum TTL
@    IN  NS   ns2.{BIND_ZONE}.
ns2  IN  A    {ns2_ip}
www  IN  A    {www_ip}
mail IN  A    {mail_ip}
@    IN  MX   {mx_priority} mail.{BIND_ZONE}.
@    IN  TXT  "{txt}"
```

dann:

```
named-checkconf
named-checkzone {BIND_ZONE} /etc/bind/db.{BIND_ZONE}
systemctl restart named            # oder bind9
dig @{ns2_ip} {BIND_ZONE} SOA       # "flags: qr aa ..."
```

Fallstricke: Ein Name ohne abschließenden Punkt wird um den Namen der Zone ergänzt (`mail.{BIND_ZONE}` ohne
Punkt im `MX` ergäbe `mail.{BIND_ZONE}.{BIND_ZONE}.`); die Datei muss für den Benutzer `bind` lesbar sein;
`journalctl -u named` zeigt, warum ein Start scheitert. Der Zustand `final` schreibt außerdem
`/etc/bind/named.conf.options` (`listen-on {{ any; }}`, `allow-query {{ any; }}`, `recursion no`,
`dnssec-validation no`), was hier optional ist: Die Standardwerte stellen die Zone bereits allen bereit.
Die Bewertung fragt `ns2` von `h1` aus ab: `SOA` mit dem Flag `aa`, die drei `A`-Einträge, den `MX`- und den
`TXT`-Eintrag.
""",
        "Client DNS dig": "DNS-Client dig",
        "Serveur DNS cache Unbound": "Caching-DNS-Server Unbound",
        "Serveur DNS autoritatif bind9": "Autoritativer DNS-Server bind9",
    },
}
