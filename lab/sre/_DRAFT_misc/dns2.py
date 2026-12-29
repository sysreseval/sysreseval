"""DNS 2: a private DNS root, the site's recursive resolver (unbound: root hints, access control, cache,
private reverse zones, an internal zone through a stub-zone, RPZ filtering), an authoritative zone with its
reverse zone and its registration at the registry, a secondary with TSIG transfers, NOTIFY and dynamic
updates, split-horizon views, the troubleshooting of a broken server and, as a bonus, a sub-delegation.

Sequel of ``lab/sre/dns1.py`` (dig, a forwarding unbound, a first bind zone).  No TLS and no DNSSEC: both
are in ``dns3.py`` (DNSSEC) and ``dns4.py`` (DoT, DoH, XoT); TSIG (HMAC with a shared secret) is here.

The lab is closed: a private root ``.`` on ``root`` and the TLD ``tp.`` on ``tld`` (the "registry",
dynamic, one TSIG key per customer domain; it also serves ``partner.tp`` and the reverse zone of the
partner's private network) replace the Internet.  ``net1`` is the site (``m1``, ``resolver``, ``ns1``,
``intra``, ``ns3``, ``split``), ``net2`` "the Internet" (``root``, ``tld``, ``ns4``, ``legacy``, ``ns6``,
``ns7``, ``m2``), ``r1`` routes between them.  Two hidden probes ``h1`` (net1) and ``h2`` (net2) run the
evaluation; each runs a **reference unbound** on the private root (``lib/dns.py``
``render_reference_unbound``), so that a resolution of the end-to-end checks never goes through the
student's resolver of part 1; ``m2`` uses the one of ``h2`` as "its ISP's resolver".

Parts, each on its own servers (an untouched project scores 0, each solve state alone gives its part):

1. the site resolver ``resolver`` (unbound): private root, ``access-control``, cache and negative cache
   (a typed answer: the negative TTL, the SOA minimum of ``partner.tp`` drawn per instance), the default
   local zone of a private reverse zone lifted, a stub-zone for ``<word>.internal`` (served by ``intra``,
   given, no terminal), RPZ (20);
2. ``example.tp`` and the reverse zone of net1 on ``ns1``, NS + glue registered at the registry with
   ``nsupdate`` and the key ``registry-example-tp`` (18);
3. ``shop.tp``: ``ns3`` (given primary, running) and ``ns4`` (empty) — TSIG transfers, NOTIFY of a
   record added by hand, dynamic updates (the grader's signed update must reach ``ns4``) (16);
4. split-horizon views of ``portal.tp`` on ``split`` (12);
5. ``legacy``, the broken server of ``oldsite.tp``: three faults drawn per instance, one per family
   (the zone does not load / the server does not answer the network / the data or the delegation is
   wrong) (14);
6. bonus: the sub-delegation ``<label>.branch.tp`` from ``ns6`` (given parent) to ``ns7`` (empty) (+6).

States: ``initial``; ``solve_part1`` … ``solve_part5``, ``solve_bonus`` (one part each); ``final`` (all).

Texts are French (``tr()``) with their English in ``_TRANSLATIONS['en']``, identifiers English.
"""
import random
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Network
from typing import Dict

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dns import (
    NAMED_LOCAL, NAMED_OPTIONS, NAMED_ROOT_HINTS, NO_HINT_ZONE, REFERENCE_ROOT_HINTS, REFERENCE_UNBOUND_CONF,
    UNBOUND_DEFAULTS, UNBOUND_IANA_ANCHOR, dig_cmd, dig_query, fqdn, get_named_journal, get_named_transfers,
    get_unbound_log,
    journal_events, listening_sockets, listens_on, nsupdate_cmd, nsupdate_run, owner_key, parse_dig,
    random_tsig_secret, reference_unbound_cmd,
    referral, render_named_options, render_reference_unbound, render_root_hints, render_rpz_zone, render_tsig_key,
    render_zone_block, render_zone_file, reverse_label, reverse_zone_name, rpz_hits, txt_strings,
    unbound_default_local_zone,
)
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import NetConfigEntry, get_net_config_from_topology, set_ip_forward, set_net_config_entry

default_language = 'fr'
tr = make_tr(default_language)

title = tr("DNS 2 : racine privée, résolveur, zones, délégation, secondaires, mises à jour dynamiques, vues et "
           "dépannage",
           en="DNS 2: private root, resolver, zones, delegation, secondaries, dynamic updates, views and "
              "troubleshooting")
lab_version = "1.1"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the hidden probes and the secrets.
export_kathara_project = False
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# ---------------------------------------------------------------------------
# names, files, keys
# ---------------------------------------------------------------------------

TLD = "tp"
ROOT_NS = "ns.root"             # the only server of the private root
TLD_NS = "ns.nic.tp"            # the registry
DOMAIN = "example.tp"           # part 2
PARTNER = "partner.tp"          # part 1 (served by tld)
SHOP = "shop.tp"                # part 3
PORTAL = "portal.tp"            # part 4
OLDSITE = "oldsite.tp"          # part 5
BRANCH = "branch.tp"            # bonus
INTERNAL_TLD = "internal"       # part 1: <word>.internal, the TLD reserved for private use (ICANN, 2024)

KEY_REGISTRY = "registry-example-tp"    # NS and glue of example.tp in tp. (part 2)
KEY_TRANSFER = "transfer-shop-tp"       # ns3 -> ns4 transfers (part 3)
KEY_DDNS = "ddns-shop-tp"               # dynamic updates of shop.tp (part 3; the grader uses it too)
KEY_OLDSITE = "registry-oldsite-tp"     # NS and glue of oldsite.tp in tp. (part 5)
KEY_TLD_ADMIN = "tld-admin"             # lab only: the states edit tp. with it

ZONE_DIR = "/var/lib/bind"              # writable by named: journals of dynamic zones
EXAMPLE_FILE = f"{ZONE_DIR}/db.{DOMAIN}"
SHOP_FILE = f"{ZONE_DIR}/db.{SHOP}"
PORTAL_INT_FILE = f"{ZONE_DIR}/db.{PORTAL}.internal"
PORTAL_EXT_FILE = f"{ZONE_DIR}/db.{PORTAL}.external"
OLDSITE_FILE = f"{ZONE_DIR}/db.{OLDSITE}"
BRANCH_FILE = f"{ZONE_DIR}/db.{BRANCH}"
UNBOUND_CONF = "/etc/unbound/unbound.conf.d/resolver.conf"
ROOT_HINTS = "/etc/unbound/root.hints"
RPZ_FILE = "/etc/unbound/rpz.zone"
RPZ_ZONE = f"rpz.{DOMAIN}"
RPZ_LOG_NAME = "site-rpz"
PROBE_RECORD = f"probe.{SHOP}"           # TXT record the grader adds and removes (part 3)
TLD_TTL = 300                            # short TTLs in tp.: changes and repairs show quickly
VIEW_INT, VIEW_EXT = "internal", "external"

INIT_MACHINE = {'image': sre_docker_image("init13"), 'privileged': True, 'entrypoint': "/sbin/init"}
SYSTEMD_MACHINES = ('resolver', 'ns1', 'intra', 'ns3', 'split', 'root', 'tld', 'ns4', 'legacy', 'ns6', 'ns7')
NET1_MACHINES = ('m1', 'resolver', 'ns1', 'intra', 'ns3', 'split', 'h1')
NET2_MACHINES = ('root', 'tld', 'ns4', 'legacy', 'ns6', 'ns7', 'm2', 'h2')
_TOPOLOGY = {
    'net1': {**{m: 0 for m in NET1_MACHINES}, 'r1': 0},
    'net2': {'r1': 1, **{m: 0 for m in NET2_MACHINES}},
}

# the values each instance draws from (rule 16); the course examples stay outside them
NEGATIVE_TTLS = (120, 150, 180, 240, 270, 330, 360, 420, 450, 480, 540, 600, 660, 720)
BLOCKED_WORDS = ('tracker', 'popup', 'metrics', 'beacon', 'adserver')
FILE_WORDS = ('files', 'backup', 'print', 'vpn', 'gateway')
INTERNAL_WORDS = ('office', 'staff', 'hq', 'team', 'site')
INTERNAL_HOSTS = ('wiki', 'git', 'hr', 'tickets', 'planning')
ALIAS_WORDS = ('blog', 'news', 'docs', 'store')
SRV_SERVICES = (('_imaps._tcp', 993), ('_submission._tcp', 587), ('_pop3s._tcp', 995), ('_sieve._tcp', 4190))
HAND_WORDS = ('promo', 'sale', 'deals', 'outlet')
HOST_WORDS = ('kiosk', 'till', 'scanner', 'label')
INTRA_ONLY_WORDS = ('intranet', 'extranet', 'payroll', 'staffzone')
CHILD_WORDS = ('rd', 'dev', 'labs', 'eng', 'ops')

#: the faults of legacy (part 5): one drawn in each family
FAULTS_LOAD = ('cname_conflict', 'file_perm', 'ns_no_address')     # the zone does not load
FAULTS_SERVE = ('listen_local', 'allow_query_local')               # the server does not answer the network
FAULTS_DATA = ('missing_dot', 'wrong_glue')                        # wrong data or wrong delegation
FAULTS = FAULTS_LOAD + FAULTS_SERVE + FAULTS_DATA


def _ip(obj) -> str:
    return str(obj.ip) if hasattr(obj, 'ip') else str(obj)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    serial: int = 0               # serial of the lab's zones (YYYYMMDD01)
    probe_token: str = ""         # the grader's TXT record (part 3) and its nonexistent names
    registry_secret: str = ""     # TSIG secrets (base64)
    transfer_secret: str = ""
    ddns_secret: str = ""
    oldsite_secret: str = ""
    admin_secret: str = ""
    # part 1
    partner_www: str = ""         # TEST-NET-2
    partner_mail: str = ""
    negative_ttl: int = 0         # the SOA minimum of partner.tp
    blocked_label: str = ""       # <blocked_label>.partner.tp, filtered by the RPZ
    blocked_ip: str = ""
    file_label: str = ""          # <file_label>.partner.tp, a host of the partner's private network (PTR)
    internal_word: str = ""       # <internal_word>.internal
    internal_label: str = ""      # <internal_label>.<internal_word>.internal
    # part 2
    www_ip: str = ""              # TEST-NET-3
    mail_ip: str = ""
    txt_code: str = ""
    alias_label: str = ""         # <alias>.example.tp CNAME www
    srv_service: str = ""         # _imaps._tcp ...
    srv_port: int = 0
    # part 3
    shop_www: str = ""
    hand_label: str = ""          # added by hand on ns3 (NOTIFY)
    hand_ip: str = ""
    host_label: str = ""          # added with nsupdate
    host_ip: str = ""
    # part 4
    portal_www_ext: str = ""
    intra_only_label: str = ""
    # part 5
    oldsite_www: str = ""
    oldsite_mail: str = ""
    faults: list = field(default_factory=list)
    # bonus
    child_label: str = ""
    child_www: str = ""
    branch_www: str = ""          # www of the parent zone branch.tp (given)

    @classmethod
    def generate(cls):
        data = cls()
        data.nets.net1, data.nets.net2 = random_ipv4networks(
            masks=[24, 24], from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        random_ips_from_topology(data, _TOPOLOGY)
        # the partner's private network: one of the three RFC 1918 blocks, whose default local zone of
        # unbound differs (10.in-addr.arpa, NN.172.in-addr.arpa, 168.192.in-addr.arpa)
        block = random.choice((IPv4Network("10.0.0.0/8"), IPv4Network("172.16.0.0/12"),
                               IPv4Network("192.168.0.0/16")))
        data.nets.partner = random_ipv4networks(
            masks=24, from_network=block,
            exclude=[data.nets.net1, data.nets.net2, IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])[0]
        data.ips.partner_host = random_ipv4s(data.nets.partner, 1)[0]
        used = [getattr(data.ips, n) for n in (*NET1_MACHINES, 'r1_net1')]
        data.ips.internal_host, data.ips.portal_www_int, data.ips.portal_only = random_ipv4s(
            data.nets.net1, 3, exclude_ips=used)
        (www, mail, shop_www, hand, host, portal_ext, old_www, old_mail, child_www, branch_www) = random_ipv4s(
            IPv4Network("203.0.113.0/24"), 10)
        data.www_ip, data.mail_ip, data.shop_www = _ip(www), _ip(mail), _ip(shop_www)
        data.hand_ip, data.host_ip, data.portal_www_ext = _ip(hand), _ip(host), _ip(portal_ext)
        data.oldsite_www, data.oldsite_mail = _ip(old_www), _ip(old_mail)
        data.child_www, data.branch_www = _ip(child_www), _ip(branch_www)
        pw, pm, pb = random_ipv4s(IPv4Network("198.51.100.0/24"), 3)
        data.partner_www, data.partner_mail, data.blocked_ip = _ip(pw), _ip(pm), _ip(pb)
        data.negative_ttl = random.choice(NEGATIVE_TTLS)
        data.blocked_label = f"{random.choice(BLOCKED_WORDS)}{random.randint(10, 99)}"
        data.file_label = random.choice(FILE_WORDS)
        data.internal_word = random.choice(INTERNAL_WORDS)
        data.internal_label = random.choice(INTERNAL_HOSTS)
        data.txt_code = secrets.token_hex(6)
        data.alias_label = random.choice(ALIAS_WORDS)
        data.srv_service, data.srv_port = random.choice(SRV_SERVICES)
        data.hand_label = f"{random.choice(HAND_WORDS)}{random.randint(10, 99)}"
        data.host_label = f"{random.choice(HOST_WORDS)}{random.randint(10, 99)}"
        data.intra_only_label = random.choice(INTRA_ONLY_WORDS)
        data.faults = [random.choice(FAULTS_LOAD), random.choice(FAULTS_SERVE), random.choice(FAULTS_DATA)]
        data.child_label = random.choice(CHILD_WORDS)
        data.probe_token = secrets.token_hex(8)
        (data.registry_secret, data.transfer_secret, data.ddns_secret, data.oldsite_secret,
         data.admin_secret) = (random_tsig_secret() for _ in range(5))
        data.serial = int(datetime.now().strftime('%Y%m%d')) * 100 + 1
        return data

    # -- names of the instance -------------------------------------------------------------

    @property
    def internal_zone(self) -> str:
        return f"{self.internal_word}.{INTERNAL_TLD}"

    @property
    def child_zone(self) -> str:
        return f"{self.child_label}.{BRANCH}"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        'm1': {'color': 'lightyellow'},
        'resolver': {**INIT_MACHINE, 'color': 'lightblue'},
        'ns1': {**INIT_MACHINE, 'color': 'lightgreen'},
        'intra': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'ns3': {**INIT_MACHINE, 'color': 'lightgreen'},
        'split': {**INIT_MACHINE, 'color': 'lightgreen'},
        'r1': {'color': 'white'},
        'root': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'tld': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'ns4': {**INIT_MACHINE, 'color': 'lightgreen'},
        'legacy': {**INIT_MACHINE, 'color': 'orange'},
        'ns6': {**INIT_MACHINE, 'color': 'lightgreen'},
        'ns7': {**INIT_MACHINE, 'color': 'lightgreen'},
        'm2': {'color': 'lightyellow'},
        'h1': {'hidden': True, 'allow_connection': False},
        'h2': {'hidden': True, 'allow_connection': False},
    }
    _network_specs = {'net1': {'color': 'lightyellow'}, 'net2': {'color': 'lightcyan'}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        # static routes through r1 between net1 and net2, no default route
        self.net_config: Dict[str, NetConfigEntry] = get_net_config_from_topology(net_scheme=self)
        self.reverse_zone = reverse_zone_name(d.nets.net1)
        self.reverse_file = f"{ZONE_DIR}/db.{self.reverse_zone}"
        self.partner_reverse = reverse_zone_name(d.nets.partner)

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Rappels : résolveur, serveur autoritatif, dig et fichier de zone"), tag="basics")
            + tr("""
- Un **résolveur récursif** (unbound) répond à ses clients en interrogeant lui-même, de manière
  **itérative**, la racine, puis le TLD, puis le serveur autoritatif ; il garde les réponses en
  **cache** pendant leur **TTL**. Un **serveur autoritatif** (bind9, `named`) détient une **zone**
  et répond avec le drapeau `aa` ; il ne fait pas de récursion.
- `dig [@serveur] nom [type]` : `status` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`), `flags`
  (`aa` : réponse d'un serveur autoritatif, `rd` : récursion demandée, `ra` : récursion disponible),
  sections `ANSWER` / `AUTHORITY` / `ADDITIONAL`. Options utiles : `+short`, `+norecurse` (une seule
  étape itérative), `+trace` (toute la chaîne depuis la racine), `+tcp`, `-x adresse` (résolution
  inverse), `-y hmac-sha256:nom:secret` (requête signée TSIG, section @@ref:tsig@@).
- Fichier de zone : `$TTL`, le `SOA` (serveur primaire, adresse de l'administrateur, **serial**,
  refresh, retry, expire, TTL négatif), les `NS`, puis les enregistrements ; un nom sans point
  final est **relatif à la zone** (`www` = `www.example.org.`, mais `mail.example.org` sans point =
  `mail.example.org.example.org.` — l'erreur classique).
""")
            + info_subtitle(tr("Racine, root hints et racine privée"), tag="root")
            + tr("""
Un résolveur commence toujours par les **serveurs racine**, dont les adresses sont dans son fichier
de **root hints** (chez unbound : `root-hints:`) : les `NS` de la zone `.` et leurs adresses. La
racine délègue chaque TLD aux serveurs de son registre, avec leurs enregistrements de colle
(*glue*), et `in-addr.arpa.` pour la résolution inverse.

Un réseau fermé (une maquette, un réseau isolé d'Internet) peut avoir sa **propre racine** : un
serveur autoritatif pour la zone `.`, qui délègue les TLD dont ce réseau a besoin. Conséquences
pour un résolveur de ce réseau :

- il faut **remplacer** les root hints par défaut (ceux de la vraie racine, injoignable) par un
  fichier de deux lignes désignant le serveur racine privé : le `NS` de `.` et le `A` de ce
  serveur, avec un grand TTL ;
- `dig +trace` fonctionne : il demande au résolveur les `NS` de `.`, puis interroge lui-même la
  racine, le TLD et le serveur de la zone (trois sauts).

Root hints d'une racine privée dont le seul serveur s'appelle `a.root.` :

```
.           3600000  IN  NS  a.root.
a.root.     3600000  IN  A   192.0.2.1
```

Le paquet Debian d'unbound installe aussi l'**ancre de confiance DNSSEC** de la vraie racine
(`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`) : elle ne vaut rien pour une racine
privée, et elle a été retirée des machines de ce TP. DNSSEC est le sujet du TP DNS 3.
""")
            + info_subtitle(tr("Le résolveur unbound"), tag="unbound")
            + tr("""
### @@sec@@ Configuration

Debian lit `/etc/unbound/unbound.conf`, qui inclut `/etc/unbound/unbound.conf.d/*.conf` : on met
sa configuration dans un fichier de ce répertoire. Options de la clause `server:` :

```
server:
    interface: 0.0.0.0                    # écouter sur toutes les adresses (port 53)
    access-control: 192.0.2.0/24 allow    # qui a le droit de poser des questions récursives
    access-control: 127.0.0.0/8 allow
    root-hints: "/etc/unbound/root.hints"
```

Vérification : `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`,
`ss -ulnp | grep :53`. Les requêtes venant d'une adresse hors des `access-control ... allow` sont
**refusées** (`REFUSED`) : un résolveur ouvert à tout Internet sert d'arme aux attaques par
amplification.

### @@sec:cache@@ Cache, cache négatif et minimisation du nom

Le cache : `unbound-control dump_cache`, `unbound-control flush_zone nom` (oublier tout ce qui
concerne une zone), `unbound-control stats_noreset` (compteurs `total.num.cachehits`…). Chaque
réponse servie depuis le cache porte un **TTL décrémenté**. Un `NXDOMAIN` est aussi mis en cache :
c'est le **cache négatif** (RFC 2308), d'une durée égale au plus petit du TTL du `SOA` et de son
dernier champ (le « TTL négatif ») ; le serveur autoritatif joint ce `SOA` à sa réponse, en section
`AUTHORITY`, avec cette durée pour TTL. Par défaut unbound pratique la **minimisation du nom**
(`qname-minimisation`, RFC 9156) : il ne révèle à la racine que le label du TLD, et au TLD que le
domaine de second niveau.

### @@sec:localzones@@ Zones locales par défaut

⚠️ unbound répond lui-même **`NXDOMAIN`** pour les zones inverses des adresses privées (RFC 1918 :
`10.in-addr.arpa`, `16.172.in-addr.arpa` à `31.172.in-addr.arpa`, `168.192.in-addr.arpa`) et pour
quelques autres noms spéciaux (`localhost`, `test`, `invalid`, `onion`, `home.arpa`…) : ce sont ses
*default local zones* (`unbound-control list_local_zones`). Ainsi les adresses privées d'un réseau
ne fuient pas vers la racine publique. Pour qu'il résolve la zone inverse d'un réseau privé par la
délégation normale (section @@ref:reverse@@), il faut lever celle qui la recouvre :
`local-zone: "10.in-addr.arpa." nodefault` pour un réseau pris dans `10.0.0.0/8`,
`"168.192.in-addr.arpa."` pour `192.168.0.0/16`, `"16.172.in-addr.arpa."` à `"31.172.in-addr.arpa."`
pour `172.16.0.0/12`.

### @@sec:stub@@ Zones privées : stub-zone et forward-zone

Une entreprise a souvent une zone **interne** que l'arbre public ne délègue pas : un annuaire, un
contrôleur de domaine, des noms de serveurs internes. Depuis 2024, l'ICANN réserve le TLD
**`.internal`** à cet usage : il ne sera jamais délégué par la racine (`acme.internal` pour
l'entreprise Acme). Son résolveur doit savoir où trouver cette zone :

```
stub-zone:
    name: "acme.internal"
    stub-addr: 192.0.2.10        # le serveur autoritatif de la zone, interrogé sans récursion
```

`stub-zone` interroge un **serveur autoritatif** comme le ferait la délégation (le résolveur garde son
cache et ses vérifications) ; `forward-zone` (`forward-addr:`) envoie les questions à un **autre
résolveur**, qui fait la récursion à sa place. `unbound-control list_stubs` et `list_forwards`
montrent ce qui est en place ; un oubli de configuration (une `forward-zone` vers un serveur disparu)
est une panne classique.

### @@sec:rpz@@ RPZ : filtrer au résolveur

Une **Response Policy Zone** (RPZ) est une zone ordinaire dont les enregistrements sont des
**règles** appliquées par le résolveur : `nom CNAME .` → répondre `NXDOMAIN`, `*.nom CNAME .` → les
sous-domaines aussi, `nom CNAME *.` → `NODATA`, `nom A 192.0.2.99` → rediriger, `nom CNAME
rpz-passthru.` → laisser passer. unbound la charge avec une clause `rpz:` (`name:`, `zonefile:`,
`rpz-log: yes`, `rpz-log-name:`) et exige le module `respip` :
`module-config: "respip validator iterator"` dans `server:`. Les blocages sont journalisés
(`journalctl -u unbound | grep rpz`). C'est le principe des filtres anti-malware et des listes de
blocage d'entreprise. Zone RPZ qui bloque `ads.example.net` et ses sous-domaines :

```
$TTL 300
@                IN SOA  localhost. root.localhost. ( 1 3600 900 604800 300 )
@                IN NS   localhost.
ads.example.net    CNAME .
*.ads.example.net  CNAME .
```
""")
            + info_subtitle(tr("Délégation, colle et registre"), tag="delegation")
            + tr("""
La zone parente ne contient, pour un domaine délégué, que ses **`NS`** (et la **colle** : les
`A` des serveurs de noms situés *dans* la zone déléguée, sans quoi la résolution tourne en rond).
Ces enregistrements appartiennent au **registre** du TLD ; dans la vraie vie on les lui transmet via un
bureau d'enregistrement (protocole EPP, interface web). Dans une maquette, le registre peut plus
simplement accepter des **mises à jour dynamiques signées** (`nsupdate`, RFC 2136, section
@@ref:ddns@@) : le titulaire d'un domaine reçoit une clé TSIG, à laquelle la zone du TLD n'accorde
que les `NS` et `A` sous ce domaine (`update-policy { grant NOM subdomain example.org. NS A; };`).

```
nsupdate -y hmac-sha256:NOM:SECRET
> server 198.51.100.10
> zone org.
> update add example.org. 300 NS ns1.example.org.
> update add ns1.example.org. 300 A 192.0.2.53
> send
> quit
```

(`198.51.100.10` : le serveur du registre ; `update delete nom [type]` retire ; un script
`printf 'server …\\nzone org.\\n…\\nsend\\n' | nsupdate -y …` fait la même chose sans dialogue.)
On vérifie ensuite la délégation telle que la voit un résolveur :
`dig +norecurse @198.51.100.10 example.org NS` (renvoi : `NS` en `AUTHORITY`, colle en `ADDITIONAL`,
pas de drapeau `aa`), puis `dig +trace www.example.org` depuis un poste. Un serveur de noms déclaré
mais qui ne répond pas pour la zone est une **délégation boiteuse** (*lame delegation*) ; une colle
fausse envoie les résolveurs vers une mauvaise adresse.
""")
            + info_subtitle(tr("Zones bind9 (BIND 9.20)"), tag="bind")
            + tr("""
Fichiers de configuration (Debian) : `/etc/bind/named.conf` inclut `named.conf.options` (bloc
`options`), `named.conf.local` (vos clés et zones) et `named.conf.root-hints` (la zone d'amorce
`.` : les serveurs de la racine publique). Un serveur strictement **autoritatif** a dans son bloc
`options` : `recursion no;`, `dnssec-validation no;` et l'écoute sur toutes les adresses
(`listen-on { any; };`). Déclaration d'une zone primaire :

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
};
```

et son fichier :

```
$TTL 3600
@      IN  SOA  ns1.example.org. hostmaster.example.org. ( 2026010101 3600 900 604800 300 )
@      IN  NS   ns1.example.org.
ns1    IN  A    192.0.2.53
www    IN  A    192.0.2.80
mail   IN  A    192.0.2.25
@      IN  MX   10 mail.example.org.
@      IN  TXT  "un texte"
web    IN  CNAME www
_imap._tcp IN SRV 10 0 143 mail.example.org.
```

- `MX` : priorité puis serveur de messagerie ; `TXT` : du texte libre (SPF, vérifications de
  propriété) ; `SRV` (RFC 2782) : `_service._proto` puis priorité, poids, port et serveur.
- `CNAME` : un **alias** ; un nom qui porte un `CNAME` ne peut porter **aucun autre**
  enregistrement (*CNAME and other data* : la zone ne se charge pas), d'où l'interdiction d'un
  `CNAME` à l'apex de la zone (qui porte le `SOA` et les `NS`).
- Chaque `NS` situé dans la zone doit avoir son `A` (*NS has no address records* : la zone ne se
  charge pas).

Mettez les fichiers de zone dans **`/var/lib/bind/`** : `named` tourne sous l'utilisateur `bind`,
qui doit pouvoir les lire (et écrire à côté les journaux des mises à jour dynamiques), pas dans
`/etc/bind/`. Après chaque modification : `named-checkconf`, `named-checkzone example.org FICHIER`
(lancé par root, il lit le fichier même quand `bind` ne le peut pas), `rndc reload` (ou
`systemctl restart named`), `journalctl -u named -n 30`. Et **incrémentez le serial** à chaque
changement du fichier de zone : c'est lui qui déclenche les transferts.
""")
            + info_subtitle(tr("Zone inverse"), tag="reverse")
            + tr("""
La résolution inverse (d'une adresse vers un nom) interroge l'arbre `in-addr.arpa.` : le nom de
`192.0.2.53` y est `53.2.0.192.in-addr.arpa.` (les octets à l'envers), de type `PTR`. La zone
inverse d'un réseau `/24` comme `192.0.2.0/24` est donc `2.0.192.in-addr.arpa` (deux octets pour un
`/16`, un seul pour un `/8`) ; elle contient, outre son `SOA` et ses `NS`, un `PTR` par adresse
(`53  IN  PTR  ns1.example.org.`, le nom complet avec son point final). Comme toute zone, elle doit
être **déléguée** par son parent (le gestionnaire de `in-addr.arpa.` ou du bloc d'adresses) aux
serveurs qui la servent. Pour un réseau privé, un résolveur unbound doit en plus lever sa *default
local zone* (section @@ref:localzones@@). Test : `dig -x ADRESSE`.
""")
            + info_subtitle(tr("Secondaires, transferts, TSIG et NOTIFY"), tag="transfer")
            + tr("""
Un **secondaire** (`type secondary; primaries { ADRESSE key NOM; };`) récupère la zone par
**transfert** : `AXFR` (zone complète, en TCP) ou `IXFR` (différentiel, quand le primaire tient un
journal). Il la rafraîchit selon les temporisateurs du `SOA` (*refresh*, *retry*, *expire* : un
secondaire qui ne joint plus son primaire répond encore jusqu'à l'*expire*) et surtout dès
réception d'un **NOTIFY** envoyé par le primaire à chaque changement de serial (automatique vers les
`NS` de la zone, `also-notify` pour d'autres). Il ne transfère que si le serial du primaire est
**plus grand** que le sien. Le primaire **limite** qui peut transférer (`allow-transfer { … };` ;
sans ce réglage BIND 9.20 refuse tout transfert, alors que les versions précédentes les acceptaient
tous) : une zone transférable par n'importe qui livre tout l'annuaire d'un coup
(`dig @ns1 example.org AXFR`).

### @@sec:tsig@@ TSIG

La bonne pratique est d'exiger une **clé TSIG** (RFC 8945) : un **secret partagé** par les deux
serveurs, avec lequel chaque message est **authentifié** par un HMAC (il n'est pas chiffré pour
autant). `tsig-keygen NOM` génère le bloc `key` à déclarer sur les deux serveurs :

```
key "NOM" {
    algorithm hmac-sha256;
    secret "SECRET";
};
```

Le primaire écrit `allow-transfer { key NOM; };`, le secondaire `primaries { 192.0.2.53 key NOM; };`.
Côté client : `dig -y hmac-sha256:NOM:SECRET @192.0.2.53 example.org AXFR`. Les journaux
(`journalctl -u named`) disent `Transfer status: success`, `zone transfer '…/AXFR/IN' denied`,
`sending notifies (serial N)`, ou `zone serial (N) unchanged. zone may fail to transfer to
secondaries` quand on a oublié d'incrémenter le serial.
""")
            + info_subtitle(tr("Mises à jour dynamiques"), tag="ddns")
            + tr("""
`nsupdate` modifie une zone **sans éditer le fichier** : le primaire écrit les changements dans un
**journal** (`FICHIER.jnl`), incrémente le serial, prévient ses secondaires (`NOTIFY`, puis `IXFR`),
et reporte les changements dans le fichier plus tard (`rndc sync`). Il faut l'autoriser :
`allow-update { key NOM; };` ou, plus fin, `update-policy { grant NOM zonesub ANY; };` (la clé peut
tout modifier dans la zone). Une mise à jour non signée ou signée avec une autre clé est
**`REFUSED`**, comme toute mise à jour d'une zone sans aucune autorisation ; `NOTAUTH` vient d'un
serveur qui ne sert pas la zone. Pour éditer à la main le fichier d'une zone dynamique :
`rndc freeze ZONE` (les mises à jour sont alors refusées), éditer, incrémenter le serial,
`rndc thaw ZONE`. Un serveur DHCP (`ddns-update-style`) utilise exactement ce mécanisme
pour enregistrer les noms des clients.

```
printf '%s\\n' 'server 192.0.2.53' 'zone example.org' \\
  'update add pc12.example.org. 300 A 192.0.2.112' send | nsupdate -y hmac-sha256:NOM:SECRET
```
""")
            + info_subtitle(tr("Vues (split horizon)"), tag="views")
            + tr("""
Un serveur BIND peut servir **des contenus différents selon le client** :

```
view "internal" {
    match-clients { 192.0.2.0/24; localhost; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.internal"; };
};
view "external" {
    match-clients { any; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.external"; };
};
```

Les vues sont examinées **dans l'ordre**, et le client reçoit la **première** dont `match-clients`
le désigne. Dès qu'une vue existe, **toutes** les zones doivent être dans une vue (les blocs `key`
peuvent rester au niveau global) — y compris la zone d'amorce que déclare le paquet Debian
(`named.conf.root-hints`), sans quoi `named-checkconf` refuse la configuration (*when using 'view'
statements, all zones must be in views*) : un serveur qui ne fait qu'autorité n'en a pas besoin, on
vide ce fichier. Chaque vue a sa propre instance de la zone, donc son propre fichier : `www` peut
valoir une adresse privée pour le site et une adresse publique pour le reste du monde, et un nom
n'exister que pour le site. Pièges :

- un secondaire reçoit la vue que son **adresse** sélectionne (un secondaire hébergé hors du site
  transfère la vue externe) ; une clé TSIG peut aussi servir de critère (`match-clients { key NOM; }`) ;
- un résolveur du site doit interroger le serveur à vues depuis une adresse du site ;
- les commandes `rndc` prennent la vue : `rndc reload example.org IN internal`.
""")
            + info_subtitle(tr("Sous-délégation"), tag="subdelegation")
            + tr("""
Le titulaire d'une zone peut à son tour **déléguer** une partie de son espace de noms à d'autres
serveurs : `lab.example.org` confié au serveur de l'équipe du laboratoire. Dans le fichier de la
zone parente `example.org` :

```
lab        IN  NS  ns.lab.example.org.
ns.lab     IN  A   192.0.2.70        ; la colle : le serveur est dans la zone déléguée
```

(puis le serial incrémenté et `rndc reload`). Le parent ne fait alors plus autorité sur
`lab.example.org` : il répond par un **renvoi** (sans `aa`), et le serveur de la zone fille porte
son propre `SOA` et ses `NS`. C'est exactement ce que fait le registre pour `example.org`, un cran
plus haut.
""")
            + info_subtitle(tr("Diagnostiquer une panne DNS"), tag="diagnosis")
            + tr("""
Méthode : (1) la question vient-elle du **résolveur** ou du **serveur autoritatif** ? Interroger
chacun directement (`dig @…`, avec `+norecurse`) ; (2) suivre la **délégation** (`dig +trace`, colle
publiée par le parent : `dig +norecurse @parent zone NS`) ; (3) le serveur **répond-il** sur
l'adresse attendue (`ss -ulnp`, `dig @127.0.0.1` sur le serveur lui-même, puis depuis une autre
machine) ; (4) la zone est-elle **chargée** (`rndc zonestatus ZONE`, `journalctl -u named`,
`named-checkconf -z`, `named-checkzone`) ; (5) comparer les **serials** du primaire et des
secondaires ; (6) **vider le cache** du résolveur avant de retester (`unbound-control flush_zone`).

Pannes classiques : point final oublié, serial non incrémenté (le secondaire garde l'ancienne
zone), `CNAME` à côté d'autres données ou `NS` sans adresse (la zone ne se charge pas : `SERVFAIL`),
fichier de zone illisible par `bind` (*permission denied*), `listen-on` limité à `127.0.0.1` ou
`allow-query { localhost; }` (le serveur ne répond qu'à lui-même : `localhost` désigne toutes ses
propres adresses), délégation boiteuse ou colle fausse, zone gelée par `rndc freeze`, restes de
configuration (`forward-zone` vers un serveur disparu).
""")
        )

    # -- small helpers -------------------------------------------------------------------------

    def ip(self, machine: str) -> str:
        return _ip(getattr(self.data.ips, machine))

    def _hosts(self, machine: str) -> str:
        """/etc/hosts: only the names of the visible machines (every other name goes through the DNS)."""
        d = self.data
        lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}"]
        for m in (*NET1_MACHINES, *NET2_MACHINES):
            if m not in ('h1', 'h2') and m != machine:
                lines.append(f"{self.ip(m)}\t{m}")
        lines.append(f"{_ip(d.ips.r1_net1)}\tr1")
        return "\n".join(lines) + "\n"

    def _zone(self, origin: str, mname: str, records, serial: int | None = None, ttl: int = 3600,
              minimum: int = TLD_TTL) -> str:
        """Text of a zone file of the lab (hostmaster@<origin>)."""
        rname = f"hostmaster.{owner_key(origin) or 'root'}"
        return render_zone_file(origin, mname, rname, serial or self.data.serial, records, ttl=ttl,
                                minimum=minimum)

    def _write(self, machine: str, path: str, text: str, step: int = 1, mode: int = 0o644,
               owner: str = "bind:bind"):
        self.file(machine, path, text, permissions=mode, owner=owner, step=step)

    def _tld_update(self, ops, step: int = 1, key: tuple | None = None):
        """Edit tp. on the registry (the lab's key by default)."""
        d = self.data
        self.cmd('tld', nsupdate_cmd('127.0.0.1', TLD, ops, key=key or (KEY_TLD_ADMIN, d.admin_secret)),
                 step=step, allow_error=True)

    # -- the given servers ---------------------------------------------------------------------

    def _root_conf(self) -> dict:
        """{path: text} of root: the private root ".", "arpa." and "in-addr.arpa." with the delegations
        of the reverse zones of net1 (to ns1.example.tp, part 2) and of the partner's network."""
        d = self.data
        root_file, arpa_file, inaddr_file = (f"{ZONE_DIR}/db.root", f"{ZONE_DIR}/db.arpa",
                                             f"{ZONE_DIR}/db.in-addr.arpa")
        files = {
            root_file: self._zone('.', ROOT_NS, [
                ('@', 'NS', fqdn(ROOT_NS)), (fqdn(ROOT_NS), 'A', self.ip('root')),
                (fqdn(TLD), 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld')),
                ('arpa.', 'NS', fqdn(ROOT_NS))]),
            arpa_file: self._zone('arpa.', ROOT_NS, [('@', 'NS', fqdn(ROOT_NS)),
                                                     ('in-addr.arpa.', 'NS', fqdn(ROOT_NS))]),
            inaddr_file: self._zone('in-addr.arpa.', ROOT_NS, [
                ('@', 'NS', fqdn(ROOT_NS)),
                (fqdn(self.reverse_zone), 'NS', f"ns1.{DOMAIN}."),
                (fqdn(self.partner_reverse), 'NS', f"ns.{PARTNER}.")]),
        }
        files[NAMED_LOCAL] = (render_zone_block('.', file=root_file) + render_zone_block('arpa', file=arpa_file)
                              + render_zone_block('in-addr.arpa', file=inaddr_file))
        return files

    def _tp_records(self) -> list:
        """The records of tp. at start: the delegations given (partner, shop, portal, oldsite with the
        glue of the fault wrong_glue when drawn, branch); example.tp is registered by part 2."""
        d = self.data
        oldsite_glue = self.ip('m2') if 'wrong_glue' in d.faults else self.ip('legacy')
        return [('@', 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld')),
                (fqdn(PARTNER), 'NS', f"ns.{PARTNER}."), (f"ns.{PARTNER}.", 'A', self.ip('tld')),
                (fqdn(SHOP), 'NS', f"ns1.{SHOP}."), (fqdn(SHOP), 'NS', f"ns2.{SHOP}."),
                (f"ns1.{SHOP}.", 'A', self.ip('ns3')), (f"ns2.{SHOP}.", 'A', self.ip('ns4')),
                (fqdn(PORTAL), 'NS', f"ns.{PORTAL}."), (f"ns.{PORTAL}.", 'A', self.ip('split')),
                (fqdn(OLDSITE), 'NS', f"ns.{OLDSITE}."), (f"ns.{OLDSITE}.", 'A', oldsite_glue),
                (fqdn(BRANCH), 'NS', f"ns.{BRANCH}."), (f"ns.{BRANCH}.", 'A', self.ip('ns6'))]

    def _tld_conf(self) -> dict:
        """{path: text} of tld: the dynamic tp. (the registry), partner.tp and the reverse zone of the
        partner's private network."""
        d = self.data
        tp_file, partner_file = f"{ZONE_DIR}/db.{TLD}", f"{ZONE_DIR}/db.{PARTNER}"
        prev_file = f"{ZONE_DIR}/db.{self.partner_reverse}"
        files = {
            tp_file: self._zone(TLD, TLD_NS, self._tp_records(), ttl=TLD_TTL),
            partner_file: self._zone(PARTNER, f"ns.{PARTNER}", [
                ('@', 'NS', f"ns.{PARTNER}."), ('ns', 'A', self.ip('tld')), ('www', 'A', d.partner_www),
                ('mail', 'A', d.partner_mail), ('@', 'MX', f"10 mail.{PARTNER}."), ('@', 'TXT', 'v=spf1 mx -all'),
                (d.blocked_label, 'A', d.blocked_ip), (d.file_label, 'A', _ip(d.ips.partner_host))],
                minimum=d.negative_ttl),
            prev_file: self._zone(self.partner_reverse, f"ns.{PARTNER}", [
                ('@', 'NS', f"ns.{PARTNER}."),
                (reverse_label(d.ips.partner_host, d.nets.partner), 'PTR', f"{d.file_label}.{PARTNER}.")]),
        }
        files[NAMED_LOCAL] = (
            render_tsig_key(KEY_REGISTRY, d.registry_secret) + render_tsig_key(KEY_OLDSITE, d.oldsite_secret)
            + render_tsig_key(KEY_TLD_ADMIN, d.admin_secret)
            + render_zone_block(TLD, file=tp_file, update_policy=(
                f"grant {KEY_REGISTRY} subdomain {DOMAIN}. NS A", f"grant {KEY_OLDSITE} subdomain {OLDSITE}. NS A",
                f"grant {KEY_TLD_ADMIN} zonesub ANY"))
            + render_zone_block(PARTNER, file=partner_file)
            + render_zone_block(self.partner_reverse, file=prev_file))
        return files

    def _intra_conf(self) -> dict:
        """{path: text} of intra: the internal zone <word>.internal (not delegated by the root)."""
        d = self.data
        path = f"{ZONE_DIR}/db.{d.internal_zone}"
        return {path: self._zone(d.internal_zone, f"ns.{d.internal_zone}", [
                    ('@', 'NS', f"ns.{d.internal_zone}."), ('ns', 'A', self.ip('intra')),
                    (d.internal_label, 'A', _ip(d.ips.internal_host))]),
                NAMED_LOCAL: render_zone_block(d.internal_zone, file=path)}

    def shop_records(self, hand: bool = False) -> list:
        d = self.data
        records = [('@', 'NS', f"ns1.{SHOP}."), ('@', 'NS', f"ns2.{SHOP}."), ('ns1', 'A', self.ip('ns3')),
                   ('ns2', 'A', self.ip('ns4')), ('www', 'A', d.shop_www), ('@', 'MX', f"10 www.{SHOP}.")]
        if hand:
            records.append((d.hand_label, 'A', d.hand_ip))
        return records

    def _ns3_given(self) -> dict:
        """{path: text} of ns3 at start: shop.tp primary, static, transfers refused (BIND 9.20's default)."""
        return {SHOP_FILE: self._zone(SHOP, f"ns1.{SHOP}", self.shop_records()),
                NAMED_LOCAL: render_zone_block(SHOP, file=SHOP_FILE)}

    def branch_records(self, delegation: bool = False) -> list:
        d = self.data
        records = [('@', 'NS', f"ns.{BRANCH}."), ('ns', 'A', self.ip('ns6')), ('www', 'A', d.branch_www)]
        if delegation:
            records += [(d.child_label, 'NS', f"ns.{d.child_zone}."), (f"ns.{d.child_label}", 'A', self.ip('ns7'))]
        return records

    def _ns6_given(self) -> dict:
        return {BRANCH_FILE: self._zone(BRANCH, f"ns.{BRANCH}", self.branch_records()),
                NAMED_LOCAL: render_zone_block(BRANCH, file=BRANCH_FILE)}

    def oldsite_records(self, faults=()) -> list:
        d = self.data
        mx = f"10 mail.{OLDSITE}" if 'missing_dot' in faults else f"10 mail.{OLDSITE}."
        records = [('@', 'NS', f"ns.{OLDSITE}."), ('ns', 'A', self.ip('legacy')), ('www', 'A', d.oldsite_www),
                   ('mail', 'A', d.oldsite_mail), ('@', 'MX', mx)]
        if 'cname_conflict' in faults:
            records.append(('www', 'CNAME', f"web.{OLDSITE}."))
        if 'ns_no_address' in faults:
            records.insert(1, ('@', 'NS', f"ns2.{OLDSITE}."))
        return records

    def legacy_files(self, faults=()) -> dict:
        """{path: text} of legacy, with *faults* (the drawn ones at start, none for the repair)."""
        options = render_named_options(listen_on=('127.0.0.1',) if 'listen_local' in faults else ('any',))
        allow_query = ('localhost',) if 'allow_query_local' in faults else None
        return {NAMED_OPTIONS: options,
                OLDSITE_FILE: self._zone(OLDSITE, f"ns.{OLDSITE}", self.oldsite_records(faults)),
                NAMED_LOCAL: render_zone_block(OLDSITE, file=OLDSITE_FILE, allow_query=allow_query)}

    def _reference_conf(self, probe: str) -> str:
        d = self.data
        nodefault = sorted({z for z in (unbound_default_local_zone(d.nets.net1), unbound_default_local_zone(d.nets.net2),
                                        unbound_default_local_zone(d.nets.partner)) if z})
        if probe == 'h2':
            # also "the ISP's resolver" of m2
            return render_reference_unbound(listen=('127.0.0.1', self.ip('h2')),
                                            access=('127.0.0.0/8', str(d.nets.net2)), nodefault=nodefault)
        return render_reference_unbound(nodefault=nodefault)

    # -- the solutions (states and instructor texts) ---------------------------------------------

    def root_hints(self) -> str:
        return render_root_hints(ROOT_NS, self.data.ips.root)

    def rpz_zone(self) -> str:
        d = self.data
        return render_rpz_zone(RPZ_ZONE, [f"{d.blocked_label}.{PARTNER}"])

    def resolver_conf(self) -> str:
        d = self.data
        nodefault = unbound_default_local_zone(d.nets.partner)
        return (f"server:\n    interface: 0.0.0.0\n    access-control: 127.0.0.0/8 allow\n"
                f"    access-control: {d.nets.net1} allow\n    root-hints: \"{ROOT_HINTS}\"\n"
                f"    local-zone: \"{nodefault}.\" nodefault\n"
                f"    module-config: \"respip validator iterator\"\n"
                f"stub-zone:\n    name: \"{d.internal_zone}\"\n    stub-addr: {self.ip('intra')}\n"
                f"rpz:\n    name: \"{RPZ_ZONE}\"\n    zonefile: \"{RPZ_FILE}\"\n    rpz-log: yes\n"
                f"    rpz-log-name: \"{RPZ_LOG_NAME}\"\n")

    def example_records(self) -> list:
        d = self.data
        return [('@', 'NS', f"ns1.{DOMAIN}."), ('ns1', 'A', self.ip('ns1')), ('www', 'A', d.www_ip),
                ('mail', 'A', d.mail_ip), ('@', 'MX', f"10 mail.{DOMAIN}."), ('@', 'TXT', d.txt_code),
                (d.alias_label, 'CNAME', f"www.{DOMAIN}."),
                (d.srv_service, 'SRV', f"10 0 {d.srv_port} mail.{DOMAIN}.")]

    def ptr_names(self) -> list:
        """(machine, name) of the PTR records of the reverse zone of net1 (part 2)."""
        return [('ns1', f"ns1.{DOMAIN}"), ('resolver', f"dns.{DOMAIN}"), ('m1', f"m1.{DOMAIN}")]

    def reverse_records(self) -> list:
        d = self.data
        return ([('@', 'NS', f"ns1.{DOMAIN}.")]
                + [(reverse_label(getattr(d.ips, m), d.nets.net1), 'PTR', fqdn(name)) for m, name in self.ptr_names()])

    def ns1_conf(self) -> str:
        return (render_zone_block(DOMAIN, file=EXAMPLE_FILE)
                + render_zone_block(self.reverse_zone, file=self.reverse_file))

    def registration_ops(self) -> list:
        return [f"update delete {DOMAIN}. NS", f"update delete ns1.{DOMAIN}. A",
                f"update add {DOMAIN}. {TLD_TTL} NS ns1.{DOMAIN}.",
                f"update add ns1.{DOMAIN}. {TLD_TTL} A {self.ip('ns1')}"]

    def ns3_conf(self) -> str:
        d = self.data
        return (render_tsig_key(KEY_TRANSFER, d.transfer_secret) + render_tsig_key(KEY_DDNS, d.ddns_secret)
                + render_zone_block(SHOP, file=SHOP_FILE, allow_transfer=(f"key {KEY_TRANSFER}",),
                                    update_policy=(f"grant {KEY_DDNS} zonesub ANY",)))

    def ns4_conf(self) -> str:
        d = self.data
        return (render_tsig_key(KEY_TRANSFER, d.transfer_secret)
                + render_zone_block(SHOP, kind='secondary', file=SHOP_FILE,
                                    primaries=(f"{self.ip('ns3')} key {KEY_TRANSFER}",), allow_transfer=('none',)))

    def host_ops(self) -> list:
        d = self.data
        return [f"update delete {d.host_label}.{SHOP}. A", f"update add {d.host_label}.{SHOP}. 300 A {d.host_ip}"]

    def portal_records(self, view: str) -> list:
        d = self.data
        records = [('@', 'NS', f"ns.{PORTAL}."), ('ns', 'A', self.ip('split'))]
        if view == VIEW_INT:
            records += [('www', 'A', _ip(d.ips.portal_www_int)), (d.intra_only_label, 'A', _ip(d.ips.portal_only))]
        else:
            records += [('www', 'A', d.portal_www_ext)]
        return records

    def split_conf(self) -> str:
        d = self.data
        return (f'view "{VIEW_INT}" {{\n    match-clients {{ {d.nets.net1}; localhost; }};\n'
                + render_zone_block(PORTAL, file=PORTAL_INT_FILE, indent='    ') + '};\n'
                + f'view "{VIEW_EXT}" {{\n    match-clients {{ any; }};\n'
                + render_zone_block(PORTAL, file=PORTAL_EXT_FILE, indent='    ') + '};\n')

    def oldsite_glue_ops(self) -> list:
        return [f"update delete ns.{OLDSITE}. A", f"update add ns.{OLDSITE}. {TLD_TTL} A {self.ip('legacy')}"]

    def child_records(self) -> list:
        d = self.data
        return [('@', 'NS', f"ns.{d.child_zone}."), ('ns', 'A', self.ip('ns7')), ('www', 'A', d.child_www)]

    def child_file(self) -> str:
        return f"{ZONE_DIR}/db.{self.data.child_zone}"

    # -- states ----------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == 'r1'))
            if m not in ('h1', 'h2'):
                self.file(m, "/etc/hosts", self._hosts(m))
            if m in ('resolver', 'root', 'tld', 'intra', 'h1', 'h2'):
                nameserver = "127.0.0.1"
            elif m in NET1_MACHINES or m == 'r1':
                nameserver = self.ip('resolver')            # the site's resolver (part 1)
            else:
                nameserver = self.ip('h2')                  # the resolver of the ISP of net2
            self.file(m, "/etc/resolv.conf", f"nameserver {nameserver}\n")
        for m in SYSTEMD_MACHINES:
            self.cmd(m, "systemctl stop systemd-resolved 2>/dev/null; systemctl mask systemd-resolved 2>/dev/null; "
                        "true")

        # the given servers: root, tld, intra (no terminal), ns3 (shop.tp), ns6 (branch.tp), legacy (broken)
        given = {'root': self._root_conf(), 'tld': self._tld_conf(), 'intra': self._intra_conf(),
                 'ns3': self._ns3_given(), 'ns6': self._ns6_given(), 'legacy': self.legacy_files(d.faults)}
        for m in SYSTEMD_MACHINES:
            self.file(m, NAMED_OPTIONS, render_named_options())
        # the root server is primary for "." : the hint zone of the package must go (on split, part 4 asks it)
        self.file('root', NAMED_ROOT_HINTS, NO_HINT_ZONE)
        for m, files in given.items():
            self.cmd(m, f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/*.jnl; true")
            for path, text in files.items():
                self._write(m, path, text)
        if 'file_perm' in d.faults:
            self.cmd('legacy', f"chown root:root {OLDSITE_FILE} && chmod 600 {OLDSITE_FILE}")
        for m in given:
            self.cmd(m, "systemctl restart named", allow_error=True)
        # the servers of the students: bind installed, authoritative-only options, nothing running
        for m in ('ns1', 'ns4', 'split', 'ns7'):
            self.cmd(m, f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/db.* {ZONE_DIR}/*.jnl; true")
            self._write(m, NAMED_LOCAL, "// zones of this server\n")
        # resolver: unbound stopped, Debian's IANA anchor and its updater removed (a private root)
        self.cmd('resolver', f"systemctl stop unbound 2>/dev/null; systemctl stop named 2>/dev/null; "
                             f"rm -f {UNBOUND_IANA_ANCHOR} {UNBOUND_CONF} {ROOT_HINTS} {RPZ_FILE}; true")
        self.file('resolver', "/etc/default/unbound", UNBOUND_DEFAULTS)
        # the probes: their reference resolver
        for probe in ('h1', 'h2'):
            self.file(probe, REFERENCE_ROOT_HINTS, self.root_hints())
            self.file(probe, REFERENCE_UNBOUND_CONF, self._reference_conf(probe))
            self.cmd(probe, reference_unbound_cmd(), allow_error=True)

    def _solve_part1(self):
        self.cmd('resolver', "systemctl stop unbound 2>/dev/null; true")
        self.file('resolver', ROOT_HINTS, self.root_hints())
        self.file('resolver', RPZ_FILE, self.rpz_zone())
        self.file('resolver', UNBOUND_CONF, self.resolver_conf())
        self.cmd('resolver', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                             "systemctl restart unbound")

    def _solve_part2(self):
        d = self.data
        self.cmd('ns1', f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/*.jnl; true")
        self._write('ns1', EXAMPLE_FILE, self._zone(DOMAIN, f"ns1.{DOMAIN}", self.example_records()))
        self._write('ns1', self.reverse_file, self._zone(self.reverse_zone, f"ns1.{DOMAIN}", self.reverse_records()))
        self._write('ns1', NAMED_LOCAL, self.ns1_conf())
        self.cmd('ns1', "named-checkconf -z >/dev/null && systemctl restart named")
        self._tld_update(self.registration_ops(), key=(KEY_REGISTRY, d.registry_secret))

    def _solve_part3(self):
        d = self.data
        for m in ('ns3', 'ns4'):
            self.cmd(m, f"rndc thaw {SHOP} >/dev/null 2>&1; systemctl stop named 2>/dev/null; "
                        f"rm -f {ZONE_DIR}/*.jnl {SHOP_FILE}; true")
        # the journal and ns4's copy are gone: any serial is new to both (a serial is 32 bits: never a date with
        # its hour, 11 digits, which named-checkzone refuses)
        serial = d.serial + 1
        self._write('ns3', SHOP_FILE, self._zone(SHOP, f"ns1.{SHOP}", self.shop_records(hand=True), serial=serial))
        self._write('ns3', NAMED_LOCAL, self.ns3_conf())
        self._write('ns4', NAMED_LOCAL, self.ns4_conf())
        self.cmd('ns3', "named-checkconf -z >/dev/null && systemctl restart named")
        self.cmd('ns4', "named-checkconf >/dev/null && systemctl restart named", step=2)
        self.cmd('m1', nsupdate_cmd(self.ip('ns3'), SHOP, self.host_ops(), key=(KEY_DDNS, d.ddns_secret)),
                 step=3, allow_error=True)

    def _solve_part4(self):
        self.cmd('split', f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/*.jnl; true")
        for view, path in ((VIEW_INT, PORTAL_INT_FILE), (VIEW_EXT, PORTAL_EXT_FILE)):
            self._write('split', path, self._zone(PORTAL, f"ns.{PORTAL}", self.portal_records(view)))
        self._write('split', NAMED_LOCAL, self.split_conf())
        self.file('split', NAMED_ROOT_HINTS, NO_HINT_ZONE)
        self.cmd('split', "named-checkconf -z >/dev/null && systemctl restart named")

    def _solve_part5(self):
        d = self.data
        self.cmd('legacy', "systemctl stop named 2>/dev/null; true")
        for path, text in self.legacy_files().items():
            self._write('legacy', path, text)
        self.cmd('legacy', "named-checkconf -z >/dev/null && systemctl restart named")
        self._tld_update(self.oldsite_glue_ops(), key=(KEY_OLDSITE, d.oldsite_secret))

    def _solve_bonus(self):
        d = self.data
        self.cmd('ns7', f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/*.jnl; true")
        self._write('ns7', self.child_file(), self._zone(d.child_zone, f"ns.{d.child_zone}", self.child_records()))
        self._write('ns7', NAMED_LOCAL, render_zone_block(d.child_zone, file=self.child_file()))
        self.cmd('ns7', "named-checkconf -z >/dev/null && systemctl restart named")
        self._write('ns6', BRANCH_FILE, self._zone(BRANCH, f"ns.{BRANCH}", self.branch_records(delegation=True),
                                                   serial=d.serial + 1))
        self.cmd('ns6', f"rndc reload {BRANCH} >/dev/null 2>&1 || systemctl restart named")

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (le résolveur unbound du site)",
                                                  en="Part 1: solution (the site's unbound resolver)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (example.tp, sa zone inverse et sa délégation)",
                                                  en="Part 2: solution (example.tp, its reverse zone and its delegation)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False,
               description=tr("Partie 3 : solution (shop.tp : secondaire, transferts TSIG, mises à jour dynamiques)",
                              en="Part 3: solution (shop.tp: secondary, TSIG transfers, dynamic updates)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (les vues de portal.tp)",
                                                  en="Part 4: solution (the views of portal.tp)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (legacy réparé)",
                                                  en="Part 5: solution (legacy repaired)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (la sous-délégation de branch.tp)",
                                                  en="Bonus: solution (the sub-delegation of branch.tp)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : les cinq parties et le bonus, formulaire rempli.",
                              en="Reference solution: the five parts and the bonus, form filled in."))
    def final(self):
        """Every grade element at its maximum, bonus included (the form through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _a(result) -> set:
    return set(result.rdata('A'))


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _listens(self, machine: str, process: str) -> bool:
        """*process* runs on *machine* and listens on TCP port 53 (``ss -tlnp``, never an error)."""
        out, _ = self.test(machine, "ss -tlnp", allow_error=True)
        return listens_on(listening_sockets(out, process), 53)

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        ip = ns.ip
        rev = ns.reverse_zone
        transfer_key, ddns_key = (KEY_TRANSFER, d.transfer_secret), (KEY_DDNS, d.ddns_secret)
        blocked = f"{d.blocked_label}.{PARTNER}"
        internal_name = f"{d.internal_label}.{d.internal_zone}"

        # ---------------- the probes' reference resolvers: started, cache emptied ------------------
        self.test('h1', reference_unbound_cmd(), timeout=10, allow_error=True)
        self.test('h2', reference_unbound_cmd(), timeout=10, allow_error=True)

        # ---------------- diagnostics kept in the archive -------------------------------------------
        for c in ("unbound-checkconf 2>&1", f"cat {UNBOUND_CONF} 2>&1", "ls -l /etc/unbound /etc/unbound/unbound.conf.d",
                  "systemctl is-active unbound", "unbound-control list_stubs 2>&1",
                  "unbound-control list_local_zones 2>&1 | grep -v ' static$' | head -n 20"):
            self.test('resolver', c, allow_error=True)
        for m in ('ns1', 'ns3', 'ns4', 'split', 'legacy', 'ns6', 'ns7'):
            for c in ("named-checkconf -z 2>&1 | head -n 30", f"cat {NAMED_LOCAL} 2>&1", f"ls -l {ZONE_DIR}",
                      "systemctl is-active named"):
                self.test(m, c, allow_error=True)

        # ---------------- part 1: the site's resolver ------------------------------------------------
        resolver_up = self._listens('resolver', 'unbound')
        r_partner = dig_query(self, 'h1', ip('resolver'), f"www.{PARTNER} A", timeout=3)
        r_acl = dig_query(self, 'h2', ip('resolver'), f"www.{PARTNER} A", timeout=3)
        # tld serves every name asked here: only the NS of "." shows that the resolver starts from the root
        r_root_ns = dig_query(self, 'h1', ip('resolver'), ". NS", timeout=3)
        twice = dig_cmd(ip('resolver'), f"mail.{PARTNER} A", timeout=3, extra=('+noall', '+answer'))
        cache_out, _ = self.test('h1', f"{twice}; sleep 1; {twice}", timeout=12, allow_error=True)
        cache_ttls = [rr.ttl for rr in parse_dig(cache_out).rrs('A') if rr.ttl is not None]
        r_negative = dig_query(self, 'h1', ip('resolver'), f"nx-{d.probe_token[:6]}.{PARTNER} A", timeout=3)
        r_ptr = dig_query(self, 'h1', ip('resolver'), f"-x {_ip(d.ips.partner_host)}", timeout=3)
        r_internal = dig_query(self, 'h1', ip('resolver'), f"{internal_name} A", timeout=3)
        r_rpz = dig_query(self, 'h1', ip('resolver'), f"{blocked} A", timeout=3)
        r_rpz_sub = dig_query(self, 'h1', ip('resolver'), f"sub.{blocked} A", timeout=3)
        rpz_direct = dig_query(self, 'h2', ip('tld'), f"{blocked} A", norecurse=True)
        unbound_log = get_unbound_log(self, 'resolver', step=2)

        # ---------------- part 2: example.tp on ns1, its delegation ---------------------------------
        ns1_up = self._listens('ns1', 'named')
        soa_ns1 = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} SOA")
        ns_ns1 = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} NS")
        www_ns1 = dig_query(self, 'h1', ip('ns1'), f"www.{DOMAIN} A")
        mail_ns1 = dig_query(self, 'h1', ip('ns1'), f"mail.{DOMAIN} A")
        mx_ns1 = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} MX")
        txt_ns1 = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} TXT")
        alias_ns1 = dig_query(self, 'h1', ip('ns1'), f"{d.alias_label}.{DOMAIN} CNAME")
        srv_ns1 = dig_query(self, 'h1', ip('ns1'), f"{d.srv_service}.{DOMAIN} SRV")
        rev_soa_ns1 = dig_query(self, 'h1', ip('ns1'), f"{rev} SOA")
        deleg = dig_query(self, 'h2', ip('tld'), f"{DOMAIN} NS", norecurse=True)
        full = dig_query(self, 'h2', '127.0.0.1', f"www.{DOMAIN} A", timeout=3)
        ptr = {name: dig_query(self, 'h1', '127.0.0.1', f"-x {ip(m)}", timeout=3) for m, name in ns.ptr_names()}

        # ---------------- part 3: shop.tp on ns3 and ns4 ----------------------------------------------
        ns4_up = self._listens('ns4', 'named')
        axfr_open = dig_query(self, 'h2', ip('ns3'), f"{SHOP} AXFR", timeout=3)
        axfr_open_net1 = dig_query(self, 'h1', ip('ns3'), f"{SHOP} AXFR", timeout=3)
        axfr_key = dig_query(self, 'h2', ip('ns3'), f"{SHOP} AXFR", key=transfer_key, timeout=3)
        hand = {m: dig_query(self, 'h2', ip(m), f"{d.hand_label}.{SHOP} A") for m in ('ns3', 'ns4')}
        host = {m: dig_query(self, 'h2', ip(m), f"{d.host_label}.{SHOP} A") for m in ('ns3', 'ns4')}
        intruder = {'h2': f"intruder-{d.probe_token[:6]}.{SHOP}.", 'h1': f"intruder1-{d.probe_token[:6]}.{SHOP}."}
        upd_unsigned_ok, _ = nsupdate_run(self, 'h2', ip('ns3'), SHOP, [f"update add {intruder['h2']} 60 TXT \"x\""])
        upd_unsigned_net1_ok, _ = nsupdate_run(self, 'h1', ip('ns3'), SHOP,
                                               [f"update add {intruder['h1']} 60 TXT \"x\""])
        upd_signed_ok, _ = nsupdate_run(self, 'h2', ip('ns3'), SHOP,
                                        [f"update delete {PROBE_RECORD}. TXT",
                                         f"update add {PROBE_RECORD}. 60 TXT \"{d.probe_token}\""], key=ddns_key)
        # named sends a NOTIFY at most every 5 s (notify-delay): wait until ns4 has the serial of ns3, unless
        # it does not answer
        serial_of = {m: f"$(dig +short +time=1 +tries=1 @{ip(m)} {SHOP} SOA 2>&1)" for m in ('ns3', 'ns4')}
        self.test('h2', f"for i in 1 2 3 4 5 6 7; do a={serial_of['ns3']}; b={serial_of['ns4']}; "
                        "case \"$b\" in ';;'*|'') break;; esac; [ \"$a\" = \"$b\" ] && break; sleep 1; done; "
                        "echo waited $i", step=2, timeout=25, allow_error=True)
        hand_late = dig_query(self, 'h2', ip('ns4'), f"{d.hand_label}.{SHOP} A", step=2)
        host_late = dig_query(self, 'h2', ip('ns4'), f"{d.host_label}.{SHOP} A", step=2)
        soa_ns3 = dig_query(self, 'h2', ip('ns3'), f"{SHOP} SOA", step=2)
        soa_ns4 = dig_query(self, 'h2', ip('ns4'), f"{SHOP} SOA", step=2)
        probe_ns3 = dig_query(self, 'h2', ip('ns3'), f"{PROBE_RECORD} TXT", step=2)
        probe_ns4 = dig_query(self, 'h2', ip('ns4'), f"{PROBE_RECORD} TXT", step=2)
        journal_ns4 = get_named_journal(self, 'ns4', step=2)
        transfers_ns4 = get_named_transfers(self, 'ns4', step=2)        # older than the lines of journal_ns4
        nsupdate_run(self, 'h2', ip('ns3'), SHOP, [f"update delete {PROBE_RECORD}. TXT"], key=ddns_key, step=3)
        # a zone open to unsigned updates took the records of the two attempts: removed the same way
        for m, name in intruder.items():
            nsupdate_run(self, m, ip('ns3'), SHOP, [f"update delete {name} TXT"], step=3)

        # ---------------- part 4: the views of portal.tp on split ---------------------------------------
        split_up = self._listens('split', 'named')
        int_www = dig_query(self, 'h1', ip('split'), f"www.{PORTAL} A")
        ext_www = dig_query(self, 'h2', ip('split'), f"www.{PORTAL} A")
        int_only = dig_query(self, 'h1', ip('split'), f"{d.intra_only_label}.{PORTAL} A")
        ext_only = dig_query(self, 'h2', ip('split'), f"{d.intra_only_label}.{PORTAL} A")
        ref_int = dig_query(self, 'h1', '127.0.0.1', f"www.{PORTAL} A", timeout=3)
        ref_ext = dig_query(self, 'h2', '127.0.0.1', f"www.{PORTAL} A", timeout=3)

        # ---------------- part 5: legacy -------------------------------------------------------------------
        old_local = dig_query(self, 'legacy', '127.0.0.1', f"{OLDSITE} SOA")
        old_remote = dig_query(self, 'h2', ip('legacy'), f"{OLDSITE} SOA")
        old_www = dig_query(self, 'h2', '127.0.0.1', f"www.{OLDSITE} A", timeout=3)
        old_mx = dig_query(self, 'h2', '127.0.0.1', f"{OLDSITE} MX", timeout=3)
        old_ns = dig_query(self, 'h2', ip('legacy'), f"{OLDSITE} NS")
        old_mail = dig_query(self, 'h2', '127.0.0.1', f"mail.{OLDSITE} A", timeout=3)
        old_glue = dig_query(self, 'h2', ip('tld'), f"{OLDSITE} NS", norecurse=True)
        self.test('legacy', f"named-checkzone {OLDSITE} {OLDSITE_FILE} 2>&1", allow_error=True)
        self.test('legacy', f"ls -l {OLDSITE_FILE}; ss -ulnp | grep ':53 '", allow_error=True)

        # ---------------- bonus: the sub-delegation ---------------------------------------------------------
        child_soa = dig_query(self, 'h2', ip('ns7'), f"{d.child_zone} SOA")
        parent_ref = dig_query(self, 'h2', ip('ns6'), f"www.{d.child_zone} A", norecurse=True)
        child_res = dig_query(self, 'h2', '127.0.0.1', f"www.{d.child_zone} A", timeout=3)

        # ---------------- derived facts ------------------------------------------------------------------
        resolver_root = r_partner.ok and _a(r_partner) == {d.partner_www}
        root_ns_ok = {_norm(v) for v in r_root_ns.rdata('NS')} == {ROOT_NS}
        acl_ok = r_acl.status == 'REFUSED' and resolver_root
        cache_ok = len(cache_ttls) >= 2 and cache_ttls[-1] < cache_ttls[0]
        negative_ok = r_negative.status == 'NXDOMAIN' and bool(r_negative.rrs('SOA', 'authority'))
        ptr_partner_ok = any(_norm(v) == f"{d.file_label}.{PARTNER}" for v in r_ptr.rdata('PTR'))
        internal_ok = _a(r_internal) == {_ip(d.ips.internal_host)}
        rpz_blocked = (r_rpz.status == 'NXDOMAIN' and rpz_direct.ok and _a(rpz_direct) == {d.blocked_ip}
                       and resolver_root)
        # tld answers NXDOMAIN for the subdomain too, with the SOA of partner.tp; the RPZ answers without it
        rpz_sub_blocked = (r_rpz_sub.status == 'NXDOMAIN'
                           and not any(_norm(rr.owner) == PARTNER for rr in r_rpz_sub.rrs('SOA', 'authority')))
        rpz_logged = bool(rpz_hits(unbound_log, blocked))

        soa_rdata = soa_ns1.rdata('SOA')
        soa_ok = soa_ns1.ok and soa_ns1.has_flag('aa') and bool(soa_rdata) and _norm(soa_rdata[0].split()[0]) == f"ns1.{DOMAIN}"
        ns_ok = {_norm(v) for v in ns_ns1.rdata('NS')} == {f"ns1.{DOMAIN}"}
        www_ok = _a(www_ns1) == {d.www_ip}
        mail_ok = _a(mail_ns1) == {d.mail_ip} and any(
            v.split()[0] == '10' and _norm(v.split()[-1]) == f"mail.{DOMAIN}" for v in mx_ns1.rdata('MX'))
        txt_ok = any(txt_strings(v) == d.txt_code for v in txt_ns1.rdata('TXT'))
        alias_ok = any(_norm(v) == f"www.{DOMAIN}" for v in alias_ns1.rdata('CNAME'))
        srv_ok = any(v.split()[:3] == ['10', '0', str(d.srv_port)] and _norm(v.split()[-1]) == f"mail.{DOMAIN}"
                     for v in srv_ns1.rdata('SRV'))
        deleg_names, deleg_glue = referral(deleg)
        deleg_ok = deleg_names == {f"ns1.{DOMAIN}"}
        glue_ok = deleg_ok and deleg_glue.get(f"ns1.{DOMAIN}") == [ip('ns1')]
        full_ok = full.ok and _a(full) == {d.www_ip}
        rev_ok = rev_soa_ns1.ok and rev_soa_ns1.has_flag('aa')
        ptr_ok = {name: any(_norm(v) == name for v in r.rdata('PTR')) for name, r in ptr.items()}

        transfer_key_ok = bool(axfr_key.rrs('SOA')) and axfr_key.error is None
        transfer_refused = transfer_key_ok and not axfr_open.rrs('SOA') and not axfr_open_net1.rrs('SOA')
        serials_equal = (soa_ns4.has_flag('aa') and soa_ns3.soa_serial() is not None
                         and soa_ns4.soa_serial() == soa_ns3.soa_serial())
        ns4_transferred = bool([e for e in journal_events(journal_ns4 + transfers_ns4, 'transfer', SHOP)
                                if e['status'].startswith('success')] or journal_events(journal_ns4, 'transferred', SHOP))

        def token_in(result) -> bool:
            return any(txt_strings(v) == d.probe_token for v in result.rdata('TXT'))

        hand_ok = {m: _a(r) == {d.hand_ip} for m, r in hand.items()}
        host_ok = {m: _a(r) == {d.host_ip} for m, r in host.items()}
        hand_ok['ns4'] = hand_ok['ns4'] or _a(hand_late) == {d.hand_ip}
        host_ok['ns4'] = host_ok['ns4'] or _a(host_late) == {d.host_ip}
        update_signed = upd_signed_ok and token_in(probe_ns3)
        update_refused = update_signed and not upd_unsigned_ok and not upd_unsigned_net1_ok
        update_propagated = update_signed and token_in(probe_ns4) and serials_equal

        int_ok = _a(int_www) == {_ip(d.ips.portal_www_int)}
        ext_ok = _a(ext_www) == {d.portal_www_ext}
        only_ok = ext_ok and _a(int_only) == {_ip(d.ips.portal_only)} and ext_only.status == 'NXDOMAIN'
        views_res_ok = _a(ref_int) == {_ip(d.ips.portal_www_int)} and _a(ref_ext) == {d.portal_www_ext}

        old_reachable = old_remote.ok and old_remote.has_flag('aa')
        # a named that listens on its address only, or an allow-query without localhost, is a right repair too
        old_loaded = old_reachable or (old_local.ok and old_local.has_flag('aa'))
        old_ns_ok = {_norm(v) for v in old_ns.rdata('NS')} == {f"ns.{OLDSITE}"}
        old_resolved = (_a(old_www) == {d.oldsite_www} and old_mx.rdata('MX') == [f"10 mail.{OLDSITE}."]
                        and _a(old_mail) == {d.oldsite_mail})
        _, old_glue_map = referral(old_glue)

        child_ok = child_soa.ok and child_soa.has_flag('aa')
        parent_names, parent_glue = referral(parent_ref)
        parent_ok = (not parent_ref.has_flag('aa') and parent_names == {f"ns.{d.child_zone}"}
                     and parent_glue.get(f"ns.{d.child_zone}") == [ip('ns7')])
        child_res_ok = _a(child_res) == {d.child_www}

        # ---------------- the session ----------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="ab3c28ddad5fc4b8",
            description=tr("""
Lisez l'onglet **Informations** : c'est le cours (résolveur et racine, zones locales et zones
privées, RPZ, délégation, zones bind9, zone inverse, transferts et TSIG, mises à jour dynamiques,
vues, sous-délégation, diagnostic). Cette page décrit la maquette, ce qui est en place au départ, les
**valeurs propres à votre instance** et le déroulement du TP.

Ce TP prolonge **DNS 1** (`dig`, un `unbound` qui transfère, une première zone `bind9`). Il se déroule
dans un **Internet miniature fermé** : une **racine privée** `.` et le TLD `{tld}.` remplacent le vrai
DNS, ce qui permet de tout voir — la délégation, les transferts, les mises à jour — sans dépendre de
l'extérieur. Il n'utilise ni TLS ni DNSSEC (sujets de DNS 3 et DNS 4).

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site : `dig`, `nsupdate`, `tcpdump` ; son résolveur est `resolver` |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**) : partie 1 |
| `ns1` | net1 | `{ns1}` | serveur autoritatif de `{domain}` (**bind9**) : partie 2 |
| `intra` | net1 | `{intra}` | serveur de la zone interne `{internal_zone}` (pas de terminal) |
| `ns3` | net1 | `{ns3}` | primaire de `{shop}`, en service : partie 3 |
| `split` | net1 | `{split}` | serveur de `{portal}` : partie 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | le serveur racine privé `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : zone `{tld}.`, et `{partner}` (pas de terminal) |
| `ns4` | net2 | `{ns4}` | futur secondaire de `{shop}`, chez un hébergeur : partie 3 |
| `legacy` | net2 | `{legacy}` | l'ancien serveur de `{oldsite}`, en panne : partie 5 |
| `ns6` | net2 | `{ns6}` | serveur de `{branch}`, en service : bonus |
| `ns7` | net2 | `{ns7}` | futur serveur de `{child_zone}` : bonus |
| `m2` | net2 | `{m2}` | poste extérieur ; il utilise le résolveur de son fournisseur d'accès (dans `/etc/resolv.conf`) |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : **toute autre résolution
  passe par le DNS**. `root`, `tld`, `intra`, `ns3`, `ns6` et `legacy` servent déjà leurs zones ;
  `resolver`, `ns1`, `ns4`, `split` et `ns7` n'ont aucun service DNS actif. Sur les serveurs bind9,
  `{named_options}` est déjà strictement autoritatif (`recursion no`, écoute sur toutes les
  adresses). Sur `resolver`, l'ancre de confiance DNSSEC de Debian a été retirée. Tant que la partie 1 n'est pas faite, `m1` ne résout rien : interrogez les serveurs par
  leur adresse (`dig @…`), ou travaillez depuis `m2`.
- **Le registre.** `tld` accepte les **mises à jour dynamiques signées** (`nsupdate`) : la clé
  `{key_registry}` peut écrire les `NS` et `A` sous `{domain}.`, la clé `{key_oldsite}` ceux sous
  `{oldsite}.`. Il a déjà délégué `{partner}`, `{shop}`, `{portal}`, `{oldsite}` et `{branch}`, et la
  racine a déjà délégué la zone inverse de `net1`, `{reverse_zone}`, à `ns1.{domain}`.
""").format(tld=TLD, domain=DOMAIN, m1=ip('m1'), resolver=ip('resolver'), ns1=ip('ns1'), intra=ip('intra'),
            internal_zone=d.internal_zone, ns3=ip('ns3'), shop=SHOP, split=ip('split'), portal=PORTAL,
            r1_net1=_ip(d.ips.r1_net1), r1_net2=_ip(d.ips.r1_net2), root=ip('root'), root_ns=ROOT_NS,
            tld_ip=ip('tld'), tld_ns=TLD_NS, partner=PARTNER, ns4=ip('ns4'), legacy=ip('legacy'), oldsite=OLDSITE,
            ns6=ip('ns6'), branch=BRANCH, ns7=ip('ns7'), child_zone=d.child_zone, m2=ip('m2'),
            named_options=NAMED_OPTIONS, key_registry=KEY_REGISTRY,
            key_oldsite=KEY_OLDSITE, reverse_zone=rev)
            + tr("""
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles ; les clés TSIG sont imposées (ne les générez pas avec `tsig-keygen`).

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseau du site `net1` / zone inverse | `{net1}` / `{reverse_zone}` |
| réseau privé du partenaire | `{partner_net}` |
| zone interne du site (sur `intra`) | `{internal_zone}` |
| nom à bloquer au résolveur (partie 1) | `{blocked}` |
| clé TSIG du registre pour `{domain}` | `{key_registry}` : `{registry_secret}` |
| clé TSIG des transferts `ns3` → `ns4` | `{key_transfer}` : `{transfer_secret}` |
| clé TSIG des mises à jour de `{shop}` | `{key_ddns}` : `{ddns_secret}` |
| clé TSIG du registre pour `{oldsite}` | `{key_oldsite}` : `{oldsite_secret}` |
""").format(net1=d.nets.net1, reverse_zone=rev, partner_net=d.nets.partner, internal_zone=d.internal_zone,
            blocked=blocked, domain=DOMAIN, key_registry=KEY_REGISTRY, registry_secret=d.registry_secret,
            key_transfer=KEY_TRANSFER, transfer_secret=d.transfer_secret, shop=SHOP, key_ddns=KEY_DDNS,
            ddns_secret=d.ddns_secret, oldsite=OLDSITE, key_oldsite=KEY_OLDSITE, oldsite_secret=d.oldsite_secret)
            + tr("""
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres serveurs
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. Le résolveur du site | 20 | @@ref:root@@, @@ref:unbound@@ |
| 2. La zone `{domain}`, sa zone inverse et sa délégation | 18 | @@ref:delegation@@, @@ref:bind@@, @@ref:reverse@@ |
| 3. `{shop}` : secondaire, transferts et mises à jour dynamiques | 16 | @@ref:transfer@@, @@ref:ddns@@ |
| 4. Les vues de `{portal}` | 12 | @@ref:views@@ |
| 5. Dépannage de `{oldsite}` | 14 | @@ref:diagnosis@@ |
| Bonus. Une sous-délégation | +6 | @@ref:subdelegation@@ |

L'évaluation (≈ 20 s) interroge les serveurs tels qu'ils tournent au moment où elle est lancée,
depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, chacune avec son propre résolveur
(qui ne passe jamais par `resolver`) ; elle lit les journaux de `resolver` et `ns4`. Pour la
partie 3 elle ajoute puis retire un enregistrement `TXT` nommé `{probe_record}` avec la clé
`{key_ddns}`. Les fichiers sont attendus aux emplacements indiqués dans chaque partie.
""").format(domain=DOMAIN, shop=SHOP, portal=PORTAL, oldsite=OLDSITE, probe_record=PROBE_RECORD, key_ddns=KEY_DDNS)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa
  partie, `final` toutes ; compter une vingtaine de secondes avant l'évaluation. `final` remplit le
  formulaire de la partie 1.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2) font tourner chacune un unbound de
  référence sur la racine privée (`{ref_conf}`), relancé et vidé à chaque évaluation ; celui de `h2`
  sert aussi de résolveur à `m2`. Le `TXT` de la sonde vaut `{token}`.
- Clé du registre réservée au TP (`{key_admin}`) : `{admin_secret}`.
- Pannes de `legacy` dans ce projet : {faults}.
""").format(h1=ip('h1'), h2=ip('h2'), ref_conf=REFERENCE_UNBOUND_CONF, token=d.probe_token,
            key_admin=KEY_TLD_ADMIN, admin_secret=d.admin_secret,
            faults=", ".join(f"`{f}`" for f in d.faults))),
        )

        # =====================================================================
        # Partie 1 — Le résolveur du site
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Le résolveur du site"))
        self.question_dummy(
            section=self.section(0),
            title=tr("unbound sur la racine privée"),
            hash="0e39deffe3b2e950",
            description=tr("""
Sections @@ref:root@@ et @@ref:unbound@@. Sur **`resolver`** (`{resolver_ip}`) :

1. Écrivez le fichier de *root hints* `{root_hints}` : le `NS` de `.` vers `{root_ns}.` et le `A`
   de `{root_ns}.` (`{root_ip}`), avec un grand TTL (`3600000`). Vérifiez avec
   `dig +norecurse @{root_ip} . NS` que la racine répond bien cela.
2. Dans `{unbound_conf}`, clause `server:` : `interface: 0.0.0.0`, des `access-control` qui
   autorisent `{net1}` et `127.0.0.0/8`, `root-hints: "{root_hints}"`.
3. `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`, puis depuis `m1` :
   `dig www.{partner}` deux fois de suite (comparez les TTL), `dig nexistepas.{partner}`,
   `dig +trace www.{partner}` ; depuis `m2` : `dig @{resolver_ip} www.{partner}`.
4. Dans un second terminal sur `resolver`, `tcpdump -n -i eth0 port 53 and host {root_ip}`
   pendant un `unbound-control flush_zone {tld}` (le résolveur oublie tout ce qui est sous `{tld}.`) puis
   un `dig www.{partner}` sur `m1` : quel nom le résolveur demande-t-il à la racine ? (minimisation du
   nom, section @@ref:cache@@)
""").format(resolver_ip=ip('resolver'), root_hints=ROOT_HINTS, root_ns=ROOT_NS, root_ip=ip('root'),
            unbound_conf=UNBOUND_CONF, net1=d.nets.net1, partner=PARTNER, tld=TLD)
            + hint(tr("""
**Indice 1.** La racine privée et son fichier de *root hints* sont dans la section @@ref:root@@, les options de la
clause `server:` et les commandes de vérification dans la section @@ref:unbound@@ ; `man unbound.conf`
décrit chaque option.
"""))
            + hint(tr("""
**Indice 2.**

- `unbound-checkconf` d'abord : il nomme le fichier et la ligne d'une faute de frappe. Après plusieurs
  démarrages ratés, systemd refuse même une configuration corrigée (`Start request repeated too
  quickly`) : `systemctl reset-failed unbound`, puis `systemctl restart unbound`.
- `dig @{resolver_ip} www.{partner}` depuis `m1` : `REFUSED` veut dire qu'aucun `access-control` ne
  couvre `m1`, `SERVFAIL` que les *root hints* ne mènent pas à `{root_ip}`.
- `REFUSED` depuis `m2` est le résultat attendu : n'ouvrez pas le résolveur à `net2`.
""").format(root_ip=ip('root'), partner=PARTNER, resolver_ip=ip('resolver')), level=2)
            + hint(tr("""
**Indice 3.** Sur `resolver`, dans `{root_hints}` :

```
{hints}```

et dans `{unbound_conf}` :

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    root-hints: "{root_hints}"
```

puis `unbound-checkconf` et `systemctl restart unbound`.
""").format(root_hints=ROOT_HINTS, hints=ns.root_hints(), unbound_conf=UNBOUND_CONF, net1=d.nets.net1), level=3)
            + instructor(tr("""
**Solution.** `{root_hints}` :

```
{hints}```

puis la clause `server:` de l'étape 2, `unbound-checkconf` et `systemctl restart unbound`. Avec la
minimisation du nom, la racine ne voit que `A? {tld}.` (après un redémarrage d'unbound s'y ajoutent
l'amorçage `NS? .` et l'adresse de `ns.root.`) ; `m2` obtient `REFUSED`. La configuration complète de
la partie (questions 1 à 3) est à la fin de la partie.
""").format(root_hints=ROOT_HINTS, hints=ns.root_hints(), tld=TLD)),
        )
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Le cache négatif"),
            hash="378668b10b57f377",
            description=tr("""
Section @@ref:cache@@. Depuis `m1`, `dig nexistepas.{partner}` : la réponse `NXDOMAIN` porte, en
section `AUTHORITY`, le `SOA` de `{partner}`. Interrogez aussi directement le serveur qui fait
autorité (`dig +norecurse @{tld_ip} nexistepas.{partner}`).

**Question.**

- pendant combien de secondes le résolveur garde-t-il en cache une réponse `NXDOMAIN` pour un nom de
  `{partner}` ? @@{{negative_ttl:[0-9]+}}@@
""").format(partner=PARTNER, tld_ip=ip('tld'))
            + hint(tr("""
**Indice 1.** La section @@ref:cache@@ dit de quels deux nombres du `SOA` dépend cette durée ; l'ordre des champs du
`SOA` est dans la section @@ref:basics@@. Lisez la ligne `SOA` de la section `AUTHORITY` : le nombre
qui suit `{partner}.` est son TTL, et les données finissent par cinq nombres, du serial au TTL
négatif.
""").format(partner=PARTNER))
            + hint(tr("""
**Indice 2.**

- Lisez la valeur chez le serveur qui fait autorité, pas chez le résolveur : dans une réponse servie
  depuis le cache, le TTL a déjà diminué (relancez la commande, il baisse encore).
- Le résolveur n'est pas indispensable pour répondre : le serveur du partenaire répond directement à
  `dig +norecurse @…`, même si la question précédente n'est pas finie.
- Ne confondez pas les cinq nombres : *refresh*, *retry* et *expire* concernent les serveurs
  secondaires, pas le cache des résolveurs.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1` :

```
dig +norecurse @{tld_ip} {partner} SOA
dig +norecurse @{tld_ip} nexistepas.{partner}
```

Dans la première réponse, relevez le TTL de la ligne `SOA` et le **dernier** nombre de ses données : la
durée cherchée est le plus petit des deux. La seconde réponse permet de vérifier : le TTL du `SOA`
joint en `AUTHORITY` doit être le même nombre.
""").format(tld_ip=ip('tld'), partner=PARTNER), level=3)
            + instructor(tr("""
**Réponse.** {ttl} : le dernier champ du `SOA` de `{partner}` (plus petit que le TTL du `SOA`,
3600), qui est aussi le TTL du `SOA` joint à la réponse du serveur autoritatif.
""").format(ttl=d.negative_ttl, partner=PARTNER)),
            cheat_answers={"final": {"negative_ttl": str(d.negative_ttl)},
                           "solve_part1": {"negative_ttl": str(d.negative_ttl)}},
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Zones privées et filtrage"),
            hash="eaa430f11348bd67",
            description=tr("""
Sections @@ref:localzones@@, @@ref:stub@@ et @@ref:rpz@@. Toujours sur `resolver` :

1. Le partenaire numérote son réseau privé `{partner_net}` ; `tld` sert la zone inverse
   `{partner_reverse}`, déléguée par la racine. Depuis `m1`, `dig -x {partner_host}` : que répond le
   résolveur, et pourquoi ? Levez la zone locale par défaut qui la recouvre (`local-zone: "…"
   nodefault`, `unbound-control reload`) et recommencez.
2. Le site a une zone interne `{internal_zone}`, servie par `intra` (`{intra}`) et inconnue de la
   racine. Depuis `m1`, `dig {internal_name}` ; ajoutez une `stub-zone:` qui envoie cette zone à
   `intra`, et recommencez.
3. Le site interdit **`{blocked}`** (et ses sous-domaines) à ses postes. Écrivez la zone RPZ
   `{rpz_file}` (origine `{rpz_zone}`, `SOA`, `NS`, puis `{blocked} CNAME .` et `*.{blocked} CNAME .`),
   puis dans `{unbound_conf}` : `module-config: "respip validator iterator"` dans `server:` et une
   clause `rpz:` (`name: "{rpz_zone}"`, `zonefile: "{rpz_file}"`, `rpz-log: yes`,
   `rpz-log-name: "{rpz_log}"`). `unbound-checkconf`, `systemctl restart unbound`, puis depuis `m1`
   `dig {blocked}` (`NXDOMAIN`) et `dig www.{partner}` (toujours servi) ;
   `journalctl -u unbound | grep rpz`.
""").format(partner_net=d.nets.partner, partner_reverse=ns.partner_reverse, partner_host=_ip(d.ips.partner_host),
            internal_zone=d.internal_zone, intra=ip('intra'), internal_name=internal_name, blocked=blocked,
            rpz_file=RPZ_FILE, rpz_zone=RPZ_ZONE, unbound_conf=UNBOUND_CONF, rpz_log=RPZ_LOG_NAME, partner=PARTNER)
            + hint(tr("""
**Indice 1.** La zone locale par défaut à lever selon le réseau est à la fin de la section @@ref:localzones@@, la
clause `stub-zone:` dans la section @@ref:stub@@, la clause `rpz:`, le module à ajouter et un exemple
de zone RPZ dans la section @@ref:rpz@@.
"""))
            + hint(tr("""
**Indice 2.**

- `NXDOMAIN` avec `SOA localhost. nobody.invalid.` : c'est unbound lui-même qui répond. La zone à
  lever est celle que montre `unbound-control list_local_zones`, plus large que `{partner_reverse}` :
  pour cette dernière, `unbound-checkconf` avertit `there is no such default local-zone`.
- Les clauses `stub-zone:` et `rpz:` sont au même niveau que `server:`, alors que `local-zone` et
  `module-config` vont **dans** `server:`. `unbound-control list_stubs` doit montrer
  `{internal_zone}.`.
- Dans le fichier RPZ, `{blocked}` s'écrit **sans** point final : le nom est relatif à l'origine de la
  zone. Un oubli fréquent : `RPZ requires the respip module`. Le blocage n'apparaît dans le journal
  qu'après une requête bloquée.
""").format(partner_reverse=ns.partner_reverse, blocked=blocked, internal_zone=d.internal_zone), level=2)
            + hint(tr("""
**Indice 3.** Sur `resolver`, `{unbound_conf}` en entier, avec les options de la première question :

```
{conf}```

et `{rpz_file}` :

```
{rpz}```

puis `unbound-checkconf`, `systemctl restart unbound`, et `dig {blocked}` depuis `m1`.
""").format(unbound_conf=UNBOUND_CONF, conf=ns.resolver_conf(), rpz_file=RPZ_FILE,
                  rpz=ns.rpz_zone(), blocked=blocked), level=3)
            + instructor(tr("""
**Solution.** Avant la correction, `dig -x` répond `NXDOMAIN` avec `SOA localhost. nobody.invalid.` :
c'est la *default local zone* `{default_rev}` d'unbound. Avant la `stub-zone`, la racine répond
`NXDOMAIN` pour `{internal_zone}` (le TLD `{internal_tld}` n'existe pas). La configuration complète,
`{unbound_conf}` :

```
{conf}```

et la zone RPZ `{rpz_file}` :

```
{rpz}```

puis `unbound-checkconf` et `systemctl restart unbound`.

Le journal dit `rpz: applied [{rpz_log}] {blocked}. rpz-nxdomain …`. Évaluation depuis la sonde de
`net1` : `www.{partner}` = `{partner_www}` et le `NS` de `.` (`ns.root.` : un résolveur qui transfère
tout à `tld` répond `SERVFAIL`), `REFUSED` depuis celle de `net2`, TTL décroissant entre deux requêtes
à une seconde d'intervalle, `NXDOMAIN` avec le `SOA` en `AUTHORITY`, le `PTR` de `{partner_host}`,
`{internal_name}` = `{internal_ip}`, `{blocked}` en `NXDOMAIN` alors que `tld` le sert, `sub.{blocked}`
bloqué lui aussi (sans le `SOA` de `{partner}`), et la ligne de journal.
""").format(default_rev=unbound_default_local_zone(d.nets.partner), internal_zone=d.internal_zone,
            internal_tld=INTERNAL_TLD, unbound_conf=UNBOUND_CONF, conf=ns.resolver_conf(), rpz_file=RPZ_FILE,
            rpz=ns.rpz_zone(), rpz_log=RPZ_LOG_NAME, blocked=blocked, partner=PARTNER, partner_www=d.partner_www,
            partner_host=_ip(d.ips.partner_host), internal_name=internal_name,
            internal_ip=_ip(d.ips.internal_host))),
        )
        self.add_grade_element(title=no_tr("resolver_listens"), max_grade=1, grade_part=part1,
                               grade=int(resolver_up),
                               description=tr("unbound tourne sur resolver et écoute le port 53"))
        self.add_grade_element(title=no_tr("resolver_root"), max_grade=3, grade_part=part1,
                               grade=3 * int(resolver_root and root_ns_ok),
                               description=tr("le résolveur résout www.{partner} par la racine privée").format(
                                   partner=PARTNER))
        self.add_grade_element(title=no_tr("resolver_acl"), max_grade=2, grade_part=part1, grade=2 * int(acl_ok),
                               description=tr("les requêtes venant de net2 sont refusées (REFUSED), net1 est servi"))
        self.add_grade_element(title=no_tr("resolver_cache"), max_grade=2, grade_part=part1, grade=2 * int(cache_ok),
                               description=tr("une réponse servie depuis le cache porte un TTL décrémenté"))
        self.add_grade_element(title=no_tr("resolver_negative"), max_grade=1, grade_part=part1,
                               grade=int(negative_ok),
                               description=tr("un nom inexistant donne NXDOMAIN avec le SOA de la zone en AUTHORITY"))
        self.add_grade_element(title=no_tr("q_negative_ttl"), max_grade=2, grade_part=part1,
                               grade=2 * int(q1.get("negative_ttl", "").strip() == str(d.negative_ttl)),
                               description=tr("durée du cache négatif"))
        self.add_grade_element(title=no_tr("private_reverse"), max_grade=3, grade_part=part1,
                               grade=3 * int(ptr_partner_ok),
                               description=tr("le résolveur résout l'inverse du réseau privé du partenaire "
                                              "(zone locale par défaut levée)"))
        self.add_grade_element(title=no_tr("internal_stub"), max_grade=3, grade_part=part1, grade=3 * int(internal_ok),
                               description=tr("le résolveur résout la zone interne {zone} (stub-zone vers intra)").format(
                                   zone=d.internal_zone))
        self.add_grade_element(title=no_tr("rpz_blocked"), max_grade=2, grade_part=part1,
                               grade=2 * int(rpz_blocked and rpz_sub_blocked),
                               description=tr("{blocked} et ses sous-domaines sont bloqués par la RPZ du "
                                              "résolveur").format(blocked=blocked))
        self.add_grade_element(title=no_tr("rpz_log"), max_grade=1, grade_part=part1, grade=int(rpz_logged),
                               description=tr("le journal d'unbound trace le blocage (rpz-log)"))

        # =====================================================================
        # Partie 2 — La zone example.tp, sa zone inverse et sa délégation
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — La zone du site, sa zone inverse et sa délégation"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Les zones de ns1"),
            hash="9afb6b5d2992503a",
            description=tr("""
Sections @@ref:bind@@ et @@ref:reverse@@. Sur **`ns1`** (`{ns1_ip}`) :

1. Déclarez la zone `{domain}` dans `{named_local}` (`type primary; file "{zone_file}";`) et
   écrivez `{zone_file}` : `SOA` (`ns1.{domain}.`, `hostmaster.{domain}.`, un serial,
   `3600 900 604800 300`), un seul `NS` → `ns1.{domain}.`, puis :

| nom | type | valeur |
|-----|------|--------|
| `ns1` | A | `{ns1_ip}` |
| `www` | A | `{www}` |
| `mail` | A | `{mail}` |
| `@` | MX | `10 mail.{domain}.` |
| `@` | TXT | `"{txt}"` |
| `{alias}` | CNAME | `www.{domain}.` |
| `{srv}` | SRV | `10 0 {port} mail.{domain}.` |

2. Déclarez aussi la zone inverse de `net1`, **`{rev}`** (fichier `{rev_file}`), avec le même `NS` et
   les `PTR` : `{l_ns1}` → `ns1.{domain}.`, `{l_resolver}` → `dns.{domain}.`, `{l_m1}` → `m1.{domain}.`.
3. `named-checkconf`, `named-checkzone {domain} {zone_file}`, `systemctl restart named`, puis
   `dig @{ns1_ip} {domain} SOA` depuis `m1` (drapeau `aa`).
""").format(ns1_ip=ip('ns1'), domain=DOMAIN, named_local=NAMED_LOCAL, zone_file=EXAMPLE_FILE, www=d.www_ip,
            mail=d.mail_ip, txt=d.txt_code, alias=d.alias_label, srv=d.srv_service, port=d.srv_port, rev=rev,
            rev_file=ns.reverse_file, l_ns1=reverse_label(d.ips.ns1, d.nets.net1),
            l_resolver=reverse_label(d.ips.resolver, d.nets.net1), l_m1=reverse_label(d.ips.m1, d.nets.net1))
            + hint(tr("""
**Indice 1.** La déclaration d'une zone, un fichier de zone complet et le répertoire où le mettre sont dans la section
@@ref:bind@@, le nom d'une zone inverse et ses `PTR` dans la section @@ref:reverse@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le point final : `mail.{domain}` sans point devient `mail.{domain}.{domain}.`. Vérifiez les valeurs du
  `MX`, du `CNAME`, du `SRV` et des `PTR` avec `dig @{ns1_ip}` : la réponse montre le nom complet.
- `named-checkconf` ne lit pas les fichiers de zone ; `named-checkconf -z` les charge tous et nomme la
  ligne fautive. Dans le journal, une zone chargée donne `loaded serial`.
- `SERVFAIL` : la zone est déclarée mais n'est pas chargée (`journalctl -u named`). `REFUSED` : le nom
  demandé n'est dans aucune zone déclarée (faute de frappe dans `zone "…"`).
- `named` doit pouvoir lire les fichiers de `{zone_dir}` : `ls -l`.
""").format(domain=DOMAIN, zone_dir=ZONE_DIR, ns1_ip=ip('ns1')), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns1`, dans `{named_local}` :

```
{conf}```

dans `{zone_file}` :

```
{zone}```

et dans `{rev_file}` :

```
{rev_zone}```

puis `named-checkconf -z` et `systemctl restart named`.
""").format(named_local=NAMED_LOCAL, conf=ns.ns1_conf(), zone_file=EXAMPLE_FILE,
                  zone=ns._zone(DOMAIN, f"ns1.{DOMAIN}", ns.example_records()), rev_file=ns.reverse_file,
                  rev_zone=ns._zone(rev, f"ns1.{DOMAIN}", ns.reverse_records())), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` :

```
{conf}```

`{zone_file}` :

```
{zone}```

`{rev_file}` :

```
{rev_zone}```

puis `named-checkconf -z` et `systemctl restart named`.
""").format(named_local=NAMED_LOCAL, conf=ns.ns1_conf(), zone_file=EXAMPLE_FILE,
            zone=ns._zone(DOMAIN, f"ns1.{DOMAIN}", ns.example_records()), rev_file=ns.reverse_file,
            rev_zone=ns._zone(rev, f"ns1.{DOMAIN}", ns.reverse_records()))),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Enregistrer la délégation chez le registre"),
            hash="3d650c793c46f022",
            description=tr("""
Section @@ref:delegation@@.

1. Avec `nsupdate` et la clé `{key_registry}` (tableau de l'*Organisation du TP*), transmettez au
   registre (`tld`, `{tld_ip}`, zone `{tld}.`) le `NS` de `{domain}.` et la colle `A` de
   `ns1.{domain}.` (TTL 300). Essayez aussi d'ajouter un `TXT` dans `{tld}.` avec cette clé.
2. Vérifiez avec `dig +norecurse @{tld_ip} {domain} NS` (renvoi, colle), puis depuis `m2` :
   `dig www.{domain}`, `dig +trace www.{domain}`, `dig -x {ns1_ip}`.
""").format(key_registry=KEY_REGISTRY, tld_ip=ip('tld'), tld=TLD, domain=DOMAIN, ns1_ip=ip('ns1'))
            + hint(tr("""
**Indice 1.** Un dialogue `nsupdate` complet avec un registre, et la même chose en une ligne, sont dans la section
@@ref:delegation@@ ; le secret de la clé est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- La zone à modifier est celle du **parent**, `{tld}.`, chez `{tld_ip}`. Avec `zone {domain}`, le registre
  répond `update failed: NOTAUTH` : il ne sert pas cette zone.
- Rien n'est transmis avant `send` ; ensuite, `nsupdate` reste muet quand la mise à jour est acceptée.
- Un enregistrement faux déjà envoyé reste publié à côté du bon : retirez-le par `update delete`.
- Si `m2` a demandé `www.{domain}` trop tôt, son résolveur garde la réponse négative une minute :
  interrogez le registre directement, ou patientez.
""").format(tld=TLD, domain=DOMAIN, tld_ip=ip('tld')), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, en une ligne (les deux `update delete` effacent un essai précédent) :

```
{cmd}
```
""").format(cmd=nsupdate_cmd(ip('tld'), TLD, ns.registration_ops(), key=(KEY_REGISTRY,
                  d.registry_secret)).replace(" 2>&1", "")), level=3)
            + instructor(tr("""
**Solution.**

```
{cmd}
```

Un `TXT` dans `{tld}.` est refusé (`update failed: REFUSED`) : la politique du registre n'accorde que
`NS` et `A` sous `{domain}`. Évaluation : `aa` et `SOA` de `ns1`, son `NS`, les sept
enregistrements, le `SOA` de la zone inverse, le renvoi et la colle publiés par le registre, puis
`www.{domain}` et les trois `PTR` résolus par les résolveurs des sondes (racine → `{tld}` → `ns1`).
""").format(cmd=nsupdate_cmd(ip('tld'), TLD, ns.registration_ops(), key=(KEY_REGISTRY, d.registry_secret))
            .replace(" 2>&1", ""), tld=TLD, domain=DOMAIN)),
        )
        self.add_grade_element(title=no_tr("ns1_listens"), max_grade=1, grade_part=part2,
                               grade=int(ns1_up),
                               description=tr("named tourne sur ns1 et écoute le port 53"))
        self.add_grade_element(title=no_tr("ns1_soa"), max_grade=2, grade_part=part2, grade=2 * int(soa_ok),
                               description=tr("ns1 fait autorité (aa) sur {domain}, SOA avec ns1 pour primaire").format(
                                   domain=DOMAIN))
        self.add_grade_element(title=no_tr("ns1_ns"), max_grade=1, grade_part=part2, grade=int(ns_ok),
                               description=tr("le NS de la zone est ns1"))
        self.add_grade_element(title=no_tr("records"), max_grade=5, grade_part=part2,
                               grade=int(www_ok) + int(mail_ok) + int(txt_ok) + int(alias_ok) + int(srv_ok),
                               description=tr("enregistrements www, mail et MX, TXT, CNAME et SRV"))
        self.add_grade_element(title=no_tr("delegation"), max_grade=2, grade_part=part2, grade=2 * int(deleg_ok),
                               description=tr("le registre délègue {domain} à ns1").format(domain=DOMAIN))
        self.add_grade_element(title=no_tr("glue"), max_grade=1, grade_part=part2, grade=int(glue_ok),
                               description=tr("le registre publie la colle de ns1.{domain}").format(domain=DOMAIN))
        self.add_grade_element(title=no_tr("full_resolution"), max_grade=2, grade_part=part2, grade=2 * int(full_ok),
                               description=tr("www.{domain} se résout depuis net2 par la chaîne racine → tp → ns1").format(
                                   domain=DOMAIN))
        self.add_grade_element(title=no_tr("reverse_zone"), max_grade=1, grade_part=part2, grade=int(rev_ok),
                               description=tr("ns1 fait autorité sur {rev}").format(rev=rev))
        self.add_grade_element(title=no_tr("ptr"), max_grade=3, grade_part=part2,
                               grade=sum(int(v) for v in ptr_ok.values()),
                               description=tr("les PTR de ns1, resolver et m1 se résolvent (délégation in-addr.arpa)"))

        # =====================================================================
        # Partie 3 — shop.tp : secondaire, transferts TSIG, mises à jour dynamiques
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"),
                                    tr("Partie 3 — {shop} : secondaire, transferts et mises à jour dynamiques").format(
                                        shop=SHOP))
        self.question_dummy(
            section=self.section(0),
            title=tr("Le secondaire ns4 et les transferts TSIG"),
            hash="3315b2c905c35b4c",
            description=tr("""
Sections @@ref:transfer@@ et @@ref:tsig@@. `{shop}` a deux serveurs de noms : `ns1.{shop}` = `ns3`
(`{ns3_ip}`, primaire, en service, fichier `{shop_file}`) et `ns2.{shop}` = `ns4` (`{ns4_ip}`, chez un
hébergeur, pas encore configuré). Le registre publie déjà les deux.

1. Sur `ns3`, déclarez la clé `{key_transfer}` dans `{named_local}` et limitez les transferts de
   `{shop}` à cette clé (`allow-transfer {{ key {key_transfer}; }};`). `rndc reconfig`.
2. Sur **`ns4`**, déclarez la même clé et la zone en secondaire :
   `type secondary; primaries {{ {ns3_ip} key {key_transfer}; }}; file "{shop_file}";` puis
   `systemctl restart named` et regardez `journalctl -u named` (`Transfer status: success`).
3. Depuis `m2` : `dig @{ns3_ip} {shop} AXFR` (refusé), puis
   `dig -y hmac-sha256:{key_transfer}:SECRET @{ns3_ip} {shop} AXFR` ; `dig @{ns4_ip} {shop} SOA` (`aa`,
   même serial que `ns3`).
4. Ajoutez à la main, sur `ns3`, l'enregistrement **`{hand}.{shop}` → `{hand_ip}`**, d'abord **sans**
   incrémenter le serial (`rndc reload {shop}` : que dit le journal ? `ns4` le sert-il ?), puis en
   l'incrémentant. Observez le `NOTIFY` dans les journaux des deux serveurs.
""").format(shop=SHOP, ns3_ip=ip('ns3'), shop_file=SHOP_FILE, ns4_ip=ip('ns4'), key_transfer=KEY_TRANSFER,
            named_local=NAMED_LOCAL, hand=d.hand_label, hand_ip=d.hand_ip)
            + hint(tr("""
**Indice 1.** Les blocs `zone` du primaire et du secondaire, le serial et le `NOTIFY` sont dans la section
@@ref:transfer@@, le bloc `key` et les messages des journaux dans la section @@ref:tsig@@ ; le secret
de la clé est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- Le bloc `key` est au premier niveau du fichier, **hors** du bloc `zone`, avec le même nom et le même
  secret sur les deux serveurs. `named-checkconf` avant chaque rechargement.
- Le journal de `ns4` dit pourquoi un transfert échoue : `Transfer status: REFUSED`, `ns3` ne
  l'autorise pas encore ; `tsig indicates error`, la clé n'est pas la même des deux côtés. Une fois
  l'erreur corrigée, `rndc retransfer {shop}` sur `ns4` relance le transfert.
- `; Transfer failed.` est la réponse attendue à un `AXFR` sans clé. Avec la clé, la zone entière
  s'affiche, du `SOA` au `SOA`.
- `{hand}` servi par `ns3` et pas par `ns4` : comparez les serials (`dig @… {shop} SOA`). Le journal de
  `ns3` signale un serial oublié par `zone serial (…) unchanged`.
""").format(shop=SHOP, hand=d.hand_label), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns3`, dans `{named_local}`, puis `rndc reconfig` :

```
{ns3_conf}```

Sur `ns4`, dans `{named_local}`, puis `systemctl restart named` :

```
{ns4_conf}```

Sur `ns3`, dans `{shop_file}`, remplacez le serial `{serial}` par `{next_serial}` et ajoutez la ligne :

```
{hand}  IN  A  {hand_ip}
```

puis `rndc reload {shop}`. (Si la zone est déjà dynamique : `rndc freeze {shop}` avant d'éditer, un
serial plus grand que celui du fichier, et `rndc thaw {shop}` à la place de `rndc reload`.)
""").format(named_local=NAMED_LOCAL, ns3_conf=render_tsig_key(KEY_TRANSFER, d.transfer_secret) +
                  render_zone_block(SHOP, file=SHOP_FILE, allow_transfer=(f"key {KEY_TRANSFER}",)),
                  ns4_conf=ns.ns4_conf(), shop=SHOP, shop_file=SHOP_FILE, hand=d.hand_label,
                  hand_ip=d.hand_ip, serial=d.serial, next_serial=d.serial + 1), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` de `ns3`, puis `rndc reconfig` :

```
{ns3_conf}```

`{named_local}` de `ns4`, puis `systemctl restart named` :

```
{ns4_conf}```

Dans `{shop_file}` de `ns3`, la ligne :

```
{hand}  IN  A  {hand_ip}
```

puis `rndc reload {shop}` : le journal de `ns3` dit `zone serial (N) unchanged. zone may fail to transfer
to secondaries` et `ns4` garde l'ancienne zone. Le serial `{serial}` remplacé par `{next_serial}`, un
nouveau `rndc reload {shop}` envoie le `NOTIFY`, et `ns4` sert l'enregistrement. Si la question suivante
est déjà faite, la zone est dynamique et `rndc reload` échoue (`dynamic zone`) : `rndc freeze {shop}`,
éditer, puis `rndc thaw {shop}`.
""").format(named_local=NAMED_LOCAL, ns3_conf=render_tsig_key(KEY_TRANSFER, d.transfer_secret) +
                  render_zone_block(SHOP, file=SHOP_FILE, allow_transfer=(f"key {KEY_TRANSFER}",)),
                  ns4_conf=ns.ns4_conf(), shop=SHOP, shop_file=SHOP_FILE, hand=d.hand_label, hand_ip=d.hand_ip,
                  serial=d.serial, next_serial=d.serial + 1)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Mises à jour dynamiques de {shop}").format(shop=SHOP),
            hash="b55a167641d26242",
            description=tr("""
Section @@ref:ddns@@.

1. Sur `ns3`, déclarez la clé `{key_ddns}` et autorisez-la à modifier `{shop}` :
   `update-policy {{ grant {key_ddns} zonesub ANY; }};` (`rndc reconfig`).
2. Depuis `m1`, ajoutez l'hôte **`{host}.{shop}` → `{host_ip}`** avec
   `nsupdate -y hmac-sha256:{key_ddns}:SECRET` (`server {ns3_ip}`, `zone {shop}`, `update add …`,
   `send`). Vérifiez sur `ns3` **et** sur `ns4`, regardez `{zone_dir}/` (journal `.jnl`) et
   `journalctl -u named` ; essayez la même mise à jour **sans** clé.
3. La zone est maintenant dynamique : pour l'éditer à la main, `rndc freeze {shop}`, éditer,
   incrémenter le serial, `rndc thaw {shop}`.
""").format(key_ddns=KEY_DDNS, shop=SHOP, host=d.host_label, host_ip=d.host_ip, ns3_ip=ip('ns3'), zone_dir=ZONE_DIR)
            + hint(tr("""
**Indice 1.** `update-policy`, les réponses d'un serveur à une mise à jour et un `nsupdate` en une ligne sont dans la
section @@ref:ddns@@ ; le secret de la clé est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- `update failed: REFUSED` : requête sans clé, clé que `update-policy` ne nomme pas, `rndc reconfig`
  oublié ou zone gelée. `NOTAUTH(BADKEY)` : `ns3` ne connaît aucune clé de ce nom ; `NOTAUTH(BADSIG)` :
  le secret n'est pas le même des deux côtés.
- `update-policy` va dans le bloc `zone "{shop}"`, à côté de `allow-transfer` : les deux clés ont chacune
  leur rôle, gardez-les toutes les deux.
- La zone est à vous **et** à `named` désormais : `rndc reload {shop}` répond `'reload' failed: dynamic
  zone`. Éditez entre `rndc freeze {shop}` et `rndc thaw {shop}`, sans oublier le `thaw`.
""").format(shop=SHOP), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns3`, `{named_local}` en entier, avec la clé des transferts, puis `rndc reconfig` :

```
{ns3_conf}```

Sur `m1`, en une ligne :

```
{cmd}
```
""").format(named_local=NAMED_LOCAL, ns3_conf=ns.ns3_conf(), cmd=nsupdate_cmd(ip('ns3'), SHOP,
                  ns.host_ops(), key=(KEY_DDNS, d.ddns_secret)).replace(" 2>&1", "")), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` de `ns3` (étape 1 des deux questions de cette partie) :

```
{ns3_conf}```

puis `rndc reconfig` et, depuis `m1` :

```
{cmd}
```

Sans clé : `update failed: REFUSED`. Évaluation : un transfert sans clé refusé aux deux sondes et avec
la clé accepté, `ns4` en `aa` avec le serial de `ns3`, un transfert réussi dans son journal, `{hand}` et
`{host}` servis par les deux serveurs ; la sonde ajoute `{probe}` `TXT "{token}"` avec la clé,
vérifie l'enregistrement sur `ns3` puis sur `ns4` (NOTIFY + IXFR), et le retire ; une mise à jour non
signée doit être refusée aux deux sondes.
""").format(named_local=NAMED_LOCAL, ns3_conf=ns.ns3_conf(),
            cmd=nsupdate_cmd(ip('ns3'), SHOP, ns.host_ops(), key=(KEY_DDNS, d.ddns_secret)).replace(" 2>&1", ""),
            hand=d.hand_label, host=d.host_label, probe=PROBE_RECORD, token=d.probe_token)),
        )
        self.add_grade_element(title=no_tr("transfer_key"), max_grade=2, grade_part=part3, grade=2 * int(transfer_key_ok),
                               description=tr("un transfert signé avec la clé {key} est accepté par ns3").format(
                                   key=KEY_TRANSFER))
        self.add_grade_element(title=no_tr("transfer_refused"), max_grade=2, grade_part=part3,
                               grade=2 * int(transfer_refused),
                               description=tr("un transfert de zone sans clé est refusé par ns3"))
        self.add_grade_element(title=no_tr("ns4_secondary"), max_grade=2, grade_part=part3,
                               grade=int(ns4_up) + int(serials_equal),
                               description=tr("ns4 tourne et fait autorité sur {shop} avec le serial de ns3").format(
                                   shop=SHOP))
        self.add_grade_element(title=no_tr("ns4_transfer_log"), max_grade=1, grade_part=part3,
                               grade=int(ns4_transferred),
                               description=tr("le journal de ns4 montre un transfert réussi de la zone"))
        self.add_grade_element(title=no_tr("notify_record"), max_grade=2, grade_part=part3,
                               grade=int(hand_ok['ns3']) + int(hand_ok['ns3'] and hand_ok['ns4']),
                               description=tr("{hand}.{shop} servi par ns3 puis propagé à ns4").format(
                                   hand=d.hand_label, shop=SHOP))
        self.add_grade_element(title=no_tr("update_signed"), max_grade=2, grade_part=part3, grade=2 * int(update_signed),
                               description=tr("une mise à jour signée avec {key} est acceptée").format(key=KEY_DDNS))
        self.add_grade_element(title=no_tr("update_refused"), max_grade=1, grade_part=part3, grade=int(update_refused),
                               description=tr("une mise à jour non signée est refusée"))
        self.add_grade_element(title=no_tr("update_propagated"), max_grade=2, grade_part=part3,
                               grade=2 * int(update_propagated),
                               description=tr("la mise à jour est propagée à ns4 (NOTIFY + IXFR, serials égaux)"))
        self.add_grade_element(title=no_tr("host_added"), max_grade=2, grade_part=part3,
                               grade=int(host_ok['ns3']) + int(host_ok['ns3'] and host_ok['ns4']),
                               description=tr("{host}.{shop} ajouté par nsupdate, sur ns3 et ns4").format(
                                   host=d.host_label, shop=SHOP))

        # =====================================================================
        # Partie 4 — Les vues de portal.tp
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Les vues de {portal}").format(portal=PORTAL))
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux vues sur split"),
            hash="674eeff2da22d766",
            description=tr("""
Section @@ref:views@@. `{portal}` est délégué à `ns.{portal}` = `split` (`{split_ip}`). Le site veut
que `www.{portal}` vaille **`{www_int}`** pour les postes de `{net1}` et **`{www_ext}`** pour le reste
du monde, et que **`{only}.{portal}`** → `{only_ip}` n'existe que pour le site.

1. Sur `split`, écrivez dans `{named_local}` une vue `{view_int}`
   (`match-clients {{ {net1}; localhost; }};`) puis une vue `{view_ext}` (`match-clients {{ any; }};`),
   chacune avec sa zone `{portal}` : fichier `{file_int}` pour la vue interne, `{file_ext}` pour
   l'externe. Chaque fichier : `SOA`, `NS` → `ns.{portal}.`, `ns` → `{split_ip}`, puis ses données.
2. `named-checkconf` : que dit-il de la zone d'amorce de `{root_hints}` ? Videz ce fichier.
3. `systemctl restart named`, puis `dig @{split_ip} www.{portal}` et `dig @{split_ip} {only}.{portal}`
   depuis `m1` et depuis `m2`.
""").format(portal=PORTAL, split_ip=ip('split'), www_int=_ip(d.ips.portal_www_int), net1=d.nets.net1,
            www_ext=d.portal_www_ext, only=d.intra_only_label, only_ip=_ip(d.ips.portal_only), named_local=NAMED_LOCAL,
            view_int=VIEW_INT, view_ext=VIEW_EXT, file_int=PORTAL_INT_FILE, file_ext=PORTAL_EXT_FILE,
            root_hints=NAMED_ROOT_HINTS)
            + hint(tr("""
**Indice 1.** Deux vues complètes, l'ordre dans lequel elles sont examinées et le cas de la zone d'amorce sont dans la
section @@ref:views@@ ; la forme d'un fichier de zone est dans la section @@ref:bind@@.
"""))
            + hint(tr("""
**Indice 2.**

- `when using 'view' statements, all zones must be in views` : il reste une zone hors des vues, celle de
  `{root_hints}`. Videz le fichier, mais ne le supprimez pas : `named.conf` l'inclut.
- `m1` reçoit l'adresse publique : la vue `{view_int}` doit être la **première**, et son `match-clients`
  contenir le réseau du site.
- Une zone `{portal}` par vue, et un fichier par zone. `named-checkconf -z` les charge les deux ;
  `SERVFAIL` depuis une seule des deux machines : c'est le fichier de cette vue qui est faux.
""").format(root_hints=NAMED_ROOT_HINTS, portal=PORTAL, view_int=VIEW_INT), level=2)
            + hint(tr("""
**Indice 3.** Sur `split`, dans `{named_local}` :

```
{conf}```

dans `{file_int}` :

```
{zone_int}```

dans `{file_ext}` :

```
{zone_ext}```

puis :

```
truncate -s 0 {root_hints}
named-checkconf -z
systemctl restart named
```
""").format(named_local=NAMED_LOCAL, conf=ns.split_conf(), file_int=PORTAL_INT_FILE,
                  zone_int=ns._zone(PORTAL, f"ns.{PORTAL}", ns.portal_records(VIEW_INT)),
                  file_ext=PORTAL_EXT_FILE, zone_ext=ns._zone(PORTAL, f"ns.{PORTAL}",
                  ns.portal_records(VIEW_EXT)), root_hints=NAMED_ROOT_HINTS), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` :

```
{conf}```

`{file_int}` :

```
{zone_int}```

`{file_ext}` :

```
{zone_ext}```

et `{root_hints}` vidé, puis `systemctl restart named`. Évaluation : la sonde de `net1` reçoit
`{www_int}` et `{only}`, celle de `net2` `{www_ext}` et `NXDOMAIN`, directement et par leurs résolveurs.
""").format(named_local=NAMED_LOCAL, conf=ns.split_conf(), file_int=PORTAL_INT_FILE,
            zone_int=ns._zone(PORTAL, f"ns.{PORTAL}", ns.portal_records(VIEW_INT)), file_ext=PORTAL_EXT_FILE,
            zone_ext=ns._zone(PORTAL, f"ns.{PORTAL}", ns.portal_records(VIEW_EXT)), root_hints=NAMED_ROOT_HINTS,
            www_int=_ip(d.ips.portal_www_int), only=d.intra_only_label, www_ext=d.portal_www_ext)),
        )
        self.add_grade_element(title=no_tr("split_listens"), max_grade=1, grade_part=part4,
                               grade=int(split_up),
                               description=tr("named tourne sur split et écoute le port 53"))
        self.add_grade_element(title=no_tr("internal_www"), max_grade=3, grade_part=part4, grade=3 * int(int_ok),
                               description=tr("depuis net1, split répond {ip} pour www.{portal}").format(
                                   ip=_ip(d.ips.portal_www_int), portal=PORTAL))
        self.add_grade_element(title=no_tr("external_www"), max_grade=3, grade_part=part4, grade=3 * int(ext_ok),
                               description=tr("depuis net2, split répond {ip} pour www.{portal}").format(
                                   ip=d.portal_www_ext, portal=PORTAL))
        self.add_grade_element(title=no_tr("internal_only"), max_grade=2, grade_part=part4, grade=2 * int(only_ok),
                               description=tr("{only}.{portal} n'existe que pour net1").format(
                                   only=d.intra_only_label, portal=PORTAL))
        self.add_grade_element(title=no_tr("views_resolution"), max_grade=3, grade_part=part4,
                               grade=3 * int(views_res_ok),
                               description=tr("chaque résolveur reçoit l'adresse de sa vue par la délégation"))

        # =====================================================================
        # Partie 5 — Dépannage de oldsite.tp
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Dépannage de {oldsite}").format(oldsite=OLDSITE))
        self.question_dummy(
            section=self.section(0),
            title=tr("Réparer legacy"),
            hash="ee9fbbffc25134c0",
            description=tr("""
Section @@ref:diagnosis@@. `legacy` (`{legacy_ip}`) est l'ancien serveur de `{oldsite}`, et plus
personne ne résout ce domaine. Ce qu'il doit servir :

| nom | type | valeur |
|-----|------|--------|
| `{oldsite}` | NS | `ns.{oldsite}.` (un seul serveur) |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

Son ancien administrateur a laissé **trois erreurs** : une qui empêche la zone de se charger, une
qui empêche le serveur de répondre aux autres machines, une dans les données ou dans la délégation
publiée par le registre. Trouvez-les et corrigez-les (le fichier de zone est `{file}` ; la clé
`{key}` permet de corriger la délégation chez le registre).

Pistes : `journalctl -u named`, `named-checkconf -z`, `named-checkzone`, `rndc zonestatus {oldsite}`,
`ls -l {zone_dir}`, `ss -ulnp`, `dig @127.0.0.1` sur `legacy`, puis `dig @{legacy_ip}` depuis `m2`,
`dig +norecurse @{tld_ip} {oldsite} NS`, `dig +trace www.{oldsite}` depuis `m2`.
""").format(legacy_ip=ip('legacy'), oldsite=OLDSITE, www=d.oldsite_www, mail=d.oldsite_mail, file=OLDSITE_FILE,
            key=KEY_OLDSITE, zone_dir=ZONE_DIR, tld_ip=ip('tld'))
            + hint(tr("""
**Indice 1.** La méthode, étape par étape, et les pannes classiques sont dans la section @@ref:diagnosis@@. Sur
`legacy`, trois fichiers à lire : `{options}`, `{named_local}` et le fichier de zone (sections
@@ref:bind@@ pour leur forme, @@ref:delegation@@ pour ce que publie le registre).
""").format(options=NAMED_OPTIONS, named_local=NAMED_LOCAL))
            + hint(tr("""
**Indice 2.** Une erreur en cache une autre : cherchez-les dans cet ordre.

- **Chargement**, sur `legacy` : `dig @127.0.0.1 {oldsite} SOA` répond `SERVFAIL` tant que la zone n'est
  pas chargée ; la ligne de `journalctl -u named` qui nomme `{oldsite}` dit pourquoi. Si
  `named-checkzone` lancé par root ne trouve rien, comparez les droits du fichier à l'utilisateur
  `bind`.
- **Service**, depuis `m2`, une fois la zone chargée : `dig @{legacy_ip} {oldsite} SOA` donne `REFUSED`
  si un `allow-query` écarte `m2`, et `connection refused` si `named` n'écoute pas sur cette adresse
  (`ss -ulnp`).
- **Données** : le `MX` que sert `legacy`, puis la colle que publie le registre
  (`dig +norecurse @{tld_ip} {oldsite} NS`), comparés au tableau. Un nom répété deux fois dans une
  réponse est un point final oublié.
""").format(oldsite=OLDSITE, legacy_ip=ip('legacy'), tld_ip=ip('tld')), level=2)
            + hint(tr("""
**Indice 3.** Sur `legacy`, comparez chaque fichier à ce qu'il doit être :

- dans `{options}` : `listen-on {{ any; }};` ;
- dans `{named_local}`, le bloc de la zone n'a que `type` et `file` : pas d'`allow-query` ;
- `{file}`, sans autre ligne que celles-ci :

```
{zone}```

puis, le fichier de zone rendu à `bind` :

```
chown bind:bind {file}
chmod 644 {file}
named-checkconf -z
systemctl restart named
```

Pour la colle, sur `m1` ou `m2`, en une ligne :

```
{cmd}
```
""").format(options=NAMED_OPTIONS, named_local=NAMED_LOCAL, file=OLDSITE_FILE,
                  zone=ns.legacy_files()[OLDSITE_FILE], cmd=nsupdate_cmd(ip('tld'), TLD,
                  ns.oldsite_glue_ops(), key=(KEY_OLDSITE, d.oldsite_secret)).replace(" 2>&1", "")), level=3)
            + instructor(
                tr("""
**Solution.** Les erreurs de ce projet :

""")
                # the faults of this project, inside instructor(): a stripped file keeps none of them
                + (tr("- `cname_conflict` : `www` porte à la fois un `A` et un `CNAME` (*CNAME and other "
                      "data* : la zone ne se charge pas) ; supprimer le `CNAME`.") + no_tr("\n")
                   if 'cname_conflict' in d.faults else no_tr(""))
                + (tr("- `file_perm` : `{file}` appartient à `root` en mode 600 (*permission denied* : la zone "
                      "ne se charge pas, alors que `named-checkzone` lancé par root la lit) ; "
                      "`chown bind:bind`, `chmod 644`.").format(file=OLDSITE_FILE) + no_tr("\n")
                   if 'file_perm' in d.faults else no_tr(""))
                + (tr("- `ns_no_address` : un second `NS` `ns2.{oldsite}.` sans adresse (*NS has no address "
                      "records* : la zone ne se charge pas) ; le supprimer.").format(oldsite=OLDSITE) + no_tr("\n")
                   if 'ns_no_address' in d.faults else no_tr(""))
                + (tr("- `listen_local` : `listen-on {{ 127.0.0.1; }};` dans `{options}` : `named` ne répond "
                      "qu'à lui-même ; `listen-on {{ any; }};`.").format(options=NAMED_OPTIONS) + no_tr("\n")
                   if 'listen_local' in d.faults else no_tr(""))
                + (tr("- `allow_query_local` : `allow-query {{ localhost; }};` dans la zone : les autres "
                      "machines reçoivent `REFUSED` ; le retirer.").format() + no_tr("\n")
                   if 'allow_query_local' in d.faults else no_tr(""))
                + (tr("- `missing_dot` : le `MX` vaut `10 mail.{oldsite}` sans point final, soit "
                      "`mail.{oldsite}.{oldsite}.` ; ajouter le point.").format(oldsite=OLDSITE) + no_tr("\n")
                   if 'missing_dot' in d.faults else no_tr(""))
                + (tr("- `wrong_glue` : le registre publie la colle `ns.{oldsite}` → `{wrong}` (l'adresse de "
                      "`m2`) : les résolveurs interrogent `m2` ; corriger avec la clé `{key}`.").format(
                          oldsite=OLDSITE, wrong=ip('m2'), key=KEY_OLDSITE) + no_tr("\n")
                   if 'wrong_glue' in d.faults else no_tr(""))
                + tr("""
Une solution complète : le fichier `{file}` réécrit sans erreur (serial incrémenté), lisible par
`bind` (`chown bind:bind`, `chmod 644`), `listen-on {{ any; }};` dans `{options}`, aucun
`allow-query` dans la zone, `systemctl restart named`, et la colle corrigée :

```
{cmd}
```

Évaluation : la zone chargée (`SOA` `aa` en local sur `legacy`), servie aux autres machines (`SOA`
`aa` depuis la sonde de `net2` : la seconde vaut pour la première), `ns.{oldsite}.` pour seul `NS`, et `www`,
le `MX` et `mail` résolus par le résolveur de cette sonde.
""").format(file=OLDSITE_FILE, options=NAMED_OPTIONS, oldsite=OLDSITE,
            cmd=nsupdate_cmd(ip('tld'), TLD, ns.oldsite_glue_ops(), key=(KEY_OLDSITE, d.oldsite_secret))
            .replace(" 2>&1", ""))),
        )
        self.add_grade_element(title=no_tr("oldsite_loaded"), max_grade=5, grade_part=part5, grade=5 * int(old_loaded),
                               description=tr("la zone {oldsite} se charge sur legacy").format(oldsite=OLDSITE))
        self.add_grade_element(title=no_tr("oldsite_reachable"), max_grade=4, grade_part=part5,
                               grade=4 * int(old_reachable),
                               description=tr("legacy répond aux autres machines pour {oldsite}").format(
                                   oldsite=OLDSITE))
        self.add_grade_element(title=no_tr("oldsite_resolution"), max_grade=5, grade_part=part5,
                               grade=5 * int(old_resolved and old_ns_ok
                                             and old_glue_map.get(f"ns.{OLDSITE}") == [ip('legacy')]),
                               description=tr("www, le MX et mail de {oldsite} se résolvent depuis net2, et la "
                                              "zone n'a qu'un NS").format(oldsite=OLDSITE))

        # =====================================================================
        # Bonus — une sous-délégation
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Une sous-délégation"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Déléguer {child} à ns7").format(child=d.child_zone),
            hash="fce75e6605d41348",
            description=tr("""
Section @@ref:subdelegation@@. `{branch}` est servie par `ns6` (`{ns6_ip}`, fichier `{branch_file}`).
L'équipe `{child}` veut son propre serveur, `ns7` (`{ns7_ip}`).

1. Sur `ns7`, créez la zone **`{child}`** : `SOA`, `NS` → `ns.{child}.`, `ns` → `{ns7_ip}`,
   `www` → `{www}`, puis `systemctl restart named`.
2. Sur `ns6`, déléguez `{child}` à `ns.{child}` dans le fichier de `{branch}` (le `NS` et la colle),
   incrémentez le serial, `rndc reload {branch}`.
3. Depuis `m2` : `dig +norecurse @{ns6_ip} www.{child}` (un renvoi), `dig +trace www.{child}`.
""").format(branch=BRANCH, ns6_ip=ip('ns6'), branch_file=BRANCH_FILE, child=d.child_zone, ns7_ip=ip('ns7'),
            www=d.child_www)
            + hint(tr("""
**Indice 1.** Les deux lignes à ajouter dans la zone parente, et ce que répond alors le parent, sont dans la section
@@ref:subdelegation@@ ; la déclaration et le fichier d'une zone, dans la section @@ref:bind@@.
"""))
            + hint(tr("""
**Indice 2.**

- Commencez par `ns7` et vérifiez-le seul : `dig @{ns7_ip} {child} SOA` doit répondre avec `aa`.
- Dans le fichier de `{branch}`, `{label}` et `ns.{label}` sans point final sont relatifs à la zone : c'est
  ce qu'il faut à gauche. À droite du `NS`, le nom complet avec son point.
- `dig +norecurse @{ns6_ip} www.{child}` : `NXDOMAIN` avec `aa`, `ns6` n'a pas relu son fichier ou la
  délégation y manque ; un renvoi sans `ADDITIONAL`, c'est la colle qui manque.
- Le résolveur de `m2` garde une minute en cache un nom demandé avant que la délégation existe.
""").format(child=d.child_zone, label=d.child_label, branch=BRANCH, ns6_ip=ip('ns6'), ns7_ip=ip('ns7')), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns7`, dans `{named_local}` :

```
{conf}```

et dans `{child_file}`, puis `systemctl restart named` :

```
{child_zone}```

Sur `ns6`, dans `{branch_file}`, remplacez le serial `{serial}` par `{next_serial}` et ajoutez :

```
{label}     IN  NS  ns.{child}.
ns.{label}  IN  A   {ns7_ip}
```

puis `rndc reload {branch}`.
""").format(named_local=NAMED_LOCAL, conf=render_zone_block(d.child_zone, file=ns.child_file()),
                  child_file=ns.child_file(), child_zone=ns._zone(d.child_zone, f"ns.{d.child_zone}",
                  ns.child_records()), branch=BRANCH, branch_file=BRANCH_FILE, child=d.child_zone,
                  label=d.child_label, ns7_ip=ip('ns7'), serial=d.serial, next_serial=d.serial + 1), level=3)
            + instructor(tr("""
**Solution.** Sur `ns7`, `{named_local}` : `zone "{child}" {{ type primary; file "{child_file}"; }};` et
`{child_file}` :

```
{child_zone}```

puis `systemctl restart named`. Sur `ns6`, à ajouter dans `{branch_file}` (serial incrémenté) :

```
{label}       IN  NS  ns.{child}.
ns.{label}    IN  A   {ns7_ip}
```

puis `rndc reload {branch}`. Évaluation : `ns7` en `aa` sur `{child}`, le renvoi de `ns6` avec la
colle, et `www.{child}` résolu depuis `net2`.
""").format(named_local=NAMED_LOCAL, child=d.child_zone, child_file=ns.child_file(),
            child_zone=ns._zone(d.child_zone, f"ns.{d.child_zone}", ns.child_records()), branch_file=BRANCH_FILE,
            branch=BRANCH, label=d.child_label, ns7_ip=ip('ns7'))),
        )
        self.add_grade_element(title=no_tr("child_zone"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(child_ok),
                               description=tr("ns7 fait autorité sur {child}").format(child=d.child_zone))
        self.add_grade_element(title=no_tr("parent_referral"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(parent_ok),
                               description=tr("ns6 renvoie vers ns.{child} avec la colle").format(child=d.child_zone))
        self.add_grade_element(title=no_tr("child_resolution"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(child_res_ok),
                               description=tr("www.{child} se résout depuis net2").format(child=d.child_zone))


_TRANSLATIONS = {'en': {
    "DNS 2 : racine privée, résolveur, zones, délégation, secondaires, mises à jour dynamiques, vues et "
           "dépannage": "DNS 2: private root, resolver, zones, delegation, secondaries, dynamic updates, views and troubleshooting",
    "\n**Sommaire**\n": """
**Contents**
""",
    "Rappels : résolveur, serveur autoritatif, dig et fichier de zone": "Refresher: resolver, authoritative server, dig and zone file",
    """
- Un **résolveur récursif** (unbound) répond à ses clients en interrogeant lui-même, de manière
  **itérative**, la racine, puis le TLD, puis le serveur autoritatif ; il garde les réponses en
  **cache** pendant leur **TTL**. Un **serveur autoritatif** (bind9, `named`) détient une **zone**
  et répond avec le drapeau `aa` ; il ne fait pas de récursion.
- `dig [@serveur] nom [type]` : `status` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`), `flags`
  (`aa` : réponse d'un serveur autoritatif, `rd` : récursion demandée, `ra` : récursion disponible),
  sections `ANSWER` / `AUTHORITY` / `ADDITIONAL`. Options utiles : `+short`, `+norecurse` (une seule
  étape itérative), `+trace` (toute la chaîne depuis la racine), `+tcp`, `-x adresse` (résolution
  inverse), `-y hmac-sha256:nom:secret` (requête signée TSIG, section @@ref:tsig@@).
- Fichier de zone : `$TTL`, le `SOA` (serveur primaire, adresse de l'administrateur, **serial**,
  refresh, retry, expire, TTL négatif), les `NS`, puis les enregistrements ; un nom sans point
  final est **relatif à la zone** (`www` = `www.example.org.`, mais `mail.example.org` sans point =
  `mail.example.org.example.org.` — l'erreur classique).
""": """
- A **recursive resolver** (unbound) answers its clients by querying, itself and
  **iteratively**, the root, then the TLD, then the authoritative server; it keeps the answers in
  its **cache** for their **TTL**. An **authoritative server** (bind9, `named`) holds a **zone**
  and answers with the `aa` flag; it does no recursion.
- `dig [@server] name [type]`: `status` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`), `flags`
  (`aa`: answer from an authoritative server, `rd`: recursion desired, `ra`: recursion available),
  sections `ANSWER` / `AUTHORITY` / `ADDITIONAL`. Useful options: `+short`, `+norecurse` (a single
  iterative step), `+trace` (the whole chain from the root), `+tcp`, `-x address` (reverse
  lookup), `-y hmac-sha256:name:secret` (TSIG-signed query, section @@ref:tsig@@).
- Zone file: `$TTL`, the `SOA` (primary server, administrator's address, **serial**,
  refresh, retry, expire, negative TTL), the `NS`, then the records; a name without a trailing
  dot is **relative to the zone** (`www` = `www.example.org.`, but `mail.example.org` without a dot =
  `mail.example.org.example.org.` — the classic mistake).
""",
    "Racine, root hints et racine privée": "Root, root hints and private root",
    """
Un résolveur commence toujours par les **serveurs racine**, dont les adresses sont dans son fichier
de **root hints** (chez unbound : `root-hints:`) : les `NS` de la zone `.` et leurs adresses. La
racine délègue chaque TLD aux serveurs de son registre, avec leurs enregistrements de colle
(*glue*), et `in-addr.arpa.` pour la résolution inverse.

Un réseau fermé (une maquette, un réseau isolé d'Internet) peut avoir sa **propre racine** : un
serveur autoritatif pour la zone `.`, qui délègue les TLD dont ce réseau a besoin. Conséquences
pour un résolveur de ce réseau :

- il faut **remplacer** les root hints par défaut (ceux de la vraie racine, injoignable) par un
  fichier de deux lignes désignant le serveur racine privé : le `NS` de `.` et le `A` de ce
  serveur, avec un grand TTL ;
- `dig +trace` fonctionne : il demande au résolveur les `NS` de `.`, puis interroge lui-même la
  racine, le TLD et le serveur de la zone (trois sauts).

Root hints d'une racine privée dont le seul serveur s'appelle `a.root.` :

```
.           3600000  IN  NS  a.root.
a.root.     3600000  IN  A   192.0.2.1
```

Le paquet Debian d'unbound installe aussi l'**ancre de confiance DNSSEC** de la vraie racine
(`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`) : elle ne vaut rien pour une racine
privée, et elle a été retirée des machines de ce TP. DNSSEC est le sujet du TP DNS 3.
""": """
A resolver always starts with the **root servers**, whose addresses are in its **root hints**
file (in unbound: `root-hints:`): the `NS` of the zone `.` and their addresses. The root
delegates each TLD to the servers of its registry, with their *glue* records, and
`in-addr.arpa.` for reverse lookups.

A closed network (a lab network, a network isolated from the Internet) can have its **own root**: an
authoritative server for the zone `.`, which delegates the TLDs that network needs. Consequences
for a resolver of that network:

- the default root hints (those of the real root, unreachable) must be **replaced** by a
  two-line file naming the private root server: the `NS` of `.` and the `A` of that
  server, with a large TTL;
- `dig +trace` works: it asks the resolver for the `NS` of `.`, then queries the root, the TLD
  and the zone's server itself (three hops).

Root hints of a private root whose only server is called `a.root.`:

```
.           3600000  IN  NS  a.root.
a.root.     3600000  IN  A   192.0.2.1
```

Debian's unbound package also installs the **DNSSEC trust anchor** of the real root
(`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`): it is worthless for a private
root, and it has been removed from the machines of this lab. DNSSEC is the subject of the DNS 3 lab.
""",
    "Le résolveur unbound": "The unbound resolver",
    """
### @@sec@@ Configuration

Debian lit `/etc/unbound/unbound.conf`, qui inclut `/etc/unbound/unbound.conf.d/*.conf` : on met
sa configuration dans un fichier de ce répertoire. Options de la clause `server:` :

```
server:
    interface: 0.0.0.0                    # écouter sur toutes les adresses (port 53)
    access-control: 192.0.2.0/24 allow    # qui a le droit de poser des questions récursives
    access-control: 127.0.0.0/8 allow
    root-hints: "/etc/unbound/root.hints"
```

Vérification : `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`,
`ss -ulnp | grep :53`. Les requêtes venant d'une adresse hors des `access-control ... allow` sont
**refusées** (`REFUSED`) : un résolveur ouvert à tout Internet sert d'arme aux attaques par
amplification.

### @@sec:cache@@ Cache, cache négatif et minimisation du nom

Le cache : `unbound-control dump_cache`, `unbound-control flush_zone nom` (oublier tout ce qui
concerne une zone), `unbound-control stats_noreset` (compteurs `total.num.cachehits`…). Chaque
réponse servie depuis le cache porte un **TTL décrémenté**. Un `NXDOMAIN` est aussi mis en cache :
c'est le **cache négatif** (RFC 2308), d'une durée égale au plus petit du TTL du `SOA` et de son
dernier champ (le « TTL négatif ») ; le serveur autoritatif joint ce `SOA` à sa réponse, en section
`AUTHORITY`, avec cette durée pour TTL. Par défaut unbound pratique la **minimisation du nom**
(`qname-minimisation`, RFC 9156) : il ne révèle à la racine que le label du TLD, et au TLD que le
domaine de second niveau.

### @@sec:localzones@@ Zones locales par défaut

⚠️ unbound répond lui-même **`NXDOMAIN`** pour les zones inverses des adresses privées (RFC 1918 :
`10.in-addr.arpa`, `16.172.in-addr.arpa` à `31.172.in-addr.arpa`, `168.192.in-addr.arpa`) et pour
quelques autres noms spéciaux (`localhost`, `test`, `invalid`, `onion`, `home.arpa`…) : ce sont ses
*default local zones* (`unbound-control list_local_zones`). Ainsi les adresses privées d'un réseau
ne fuient pas vers la racine publique. Pour qu'il résolve la zone inverse d'un réseau privé par la
délégation normale (section @@ref:reverse@@), il faut lever celle qui la recouvre :
`local-zone: "10.in-addr.arpa." nodefault` pour un réseau pris dans `10.0.0.0/8`,
`"168.192.in-addr.arpa."` pour `192.168.0.0/16`, `"16.172.in-addr.arpa."` à `"31.172.in-addr.arpa."`
pour `172.16.0.0/12`.

### @@sec:stub@@ Zones privées : stub-zone et forward-zone

Une entreprise a souvent une zone **interne** que l'arbre public ne délègue pas : un annuaire, un
contrôleur de domaine, des noms de serveurs internes. Depuis 2024, l'ICANN réserve le TLD
**`.internal`** à cet usage : il ne sera jamais délégué par la racine (`acme.internal` pour
l'entreprise Acme). Son résolveur doit savoir où trouver cette zone :

```
stub-zone:
    name: "acme.internal"
    stub-addr: 192.0.2.10        # le serveur autoritatif de la zone, interrogé sans récursion
```

`stub-zone` interroge un **serveur autoritatif** comme le ferait la délégation (le résolveur garde son
cache et ses vérifications) ; `forward-zone` (`forward-addr:`) envoie les questions à un **autre
résolveur**, qui fait la récursion à sa place. `unbound-control list_stubs` et `list_forwards`
montrent ce qui est en place ; un oubli de configuration (une `forward-zone` vers un serveur disparu)
est une panne classique.

### @@sec:rpz@@ RPZ : filtrer au résolveur

Une **Response Policy Zone** (RPZ) est une zone ordinaire dont les enregistrements sont des
**règles** appliquées par le résolveur : `nom CNAME .` → répondre `NXDOMAIN`, `*.nom CNAME .` → les
sous-domaines aussi, `nom CNAME *.` → `NODATA`, `nom A 192.0.2.99` → rediriger, `nom CNAME
rpz-passthru.` → laisser passer. unbound la charge avec une clause `rpz:` (`name:`, `zonefile:`,
`rpz-log: yes`, `rpz-log-name:`) et exige le module `respip` :
`module-config: "respip validator iterator"` dans `server:`. Les blocages sont journalisés
(`journalctl -u unbound | grep rpz`). C'est le principe des filtres anti-malware et des listes de
blocage d'entreprise. Zone RPZ qui bloque `ads.example.net` et ses sous-domaines :

```
$TTL 300
@                IN SOA  localhost. root.localhost. ( 1 3600 900 604800 300 )
@                IN NS   localhost.
ads.example.net    CNAME .
*.ads.example.net  CNAME .
```
""": """
### @@sec@@ Configuration

Debian reads `/etc/unbound/unbound.conf`, which includes `/etc/unbound/unbound.conf.d/*.conf`: you put
your configuration in a file of that directory. Options of the `server:` clause:

```
server:
    interface: 0.0.0.0                    # listen on every address (port 53)
    access-control: 192.0.2.0/24 allow    # who may ask recursive questions
    access-control: 127.0.0.0/8 allow
    root-hints: "/etc/unbound/root.hints"
```

Checks: `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`,
`ss -ulnp | grep :53`. Queries coming from an address outside the `access-control ... allow` are
**refused** (`REFUSED`): a resolver open to the whole Internet becomes a weapon for amplification
attacks.

### @@sec:cache@@ Cache, negative cache and QNAME minimisation

The cache: `unbound-control dump_cache`, `unbound-control flush_zone name` (forget everything about
a zone), `unbound-control stats_noreset` (counters `total.num.cachehits`…). Every answer served
from the cache carries a **decremented TTL**. An `NXDOMAIN` is cached too: this is the
**negative cache** (RFC 2308), kept for the smaller of the TTL of the `SOA` and its last field
(the "negative TTL"); the authoritative server attaches this `SOA` to its answer, in the
`AUTHORITY` section, with that duration as its TTL. By default unbound performs **QNAME
minimisation** (`qname-minimisation`, RFC 9156): it reveals only the TLD label to the root, and
only the second-level domain to the TLD.

### @@sec:localzones@@ Default local zones

⚠️ unbound itself answers **`NXDOMAIN`** for the reverse zones of private addresses (RFC 1918:
`10.in-addr.arpa`, `16.172.in-addr.arpa` to `31.172.in-addr.arpa`, `168.192.in-addr.arpa`) and for
a few other special names (`localhost`, `test`, `invalid`, `onion`, `home.arpa`…): these are its
*default local zones* (`unbound-control list_local_zones`). This way the private addresses of a
network do not leak to the public root. For it to resolve the reverse zone of a private network
through the normal delegation (section @@ref:reverse@@), the one covering it must be lifted:
`local-zone: "10.in-addr.arpa." nodefault` for a network taken from `10.0.0.0/8`,
`"168.192.in-addr.arpa."` for `192.168.0.0/16`, `"16.172.in-addr.arpa."` to `"31.172.in-addr.arpa."`
for `172.16.0.0/12`.

### @@sec:stub@@ Private zones: stub-zone and forward-zone

A company often has an **internal** zone that the public tree does not delegate: a directory, a
domain controller, the names of internal servers. Since 2024, ICANN has reserved the TLD
**`.internal`** for this use: it will never be delegated by the root (`acme.internal` for the
company Acme). The company's resolver must know where to find that zone:

```
stub-zone:
    name: "acme.internal"
    stub-addr: 192.0.2.10        # the zone's authoritative server, queried without recursion
```

`stub-zone` queries an **authoritative server** as the delegation would (the resolver keeps its
cache and its checks); `forward-zone` (`forward-addr:`) sends the questions to **another
resolver**, which does the recursion in its place. `unbound-control list_stubs` and `list_forwards`
show what is in place; a forgotten piece of configuration (a `forward-zone` to a vanished server)
is a classic fault.

### @@sec:rpz@@ RPZ: filtering at the resolver

A **Response Policy Zone** (RPZ) is an ordinary zone whose records are **rules** applied by the
resolver: `name CNAME .` → answer `NXDOMAIN`, `*.name CNAME .` → the subdomains too,
`name CNAME *.` → `NODATA`, `name A 192.0.2.99` → redirect, `name CNAME
rpz-passthru.` → let through. unbound loads it with an `rpz:` clause (`name:`, `zonefile:`,
`rpz-log: yes`, `rpz-log-name:`) and requires the `respip` module:
`module-config: "respip validator iterator"` in `server:`. The blocked queries are logged
(`journalctl -u unbound | grep rpz`). This is the principle of anti-malware filters and corporate
blocklists. An RPZ zone that blocks `ads.example.net` and its subdomains:

```
$TTL 300
@                IN SOA  localhost. root.localhost. ( 1 3600 900 604800 300 )
@                IN NS   localhost.
ads.example.net    CNAME .
*.ads.example.net  CNAME .
```
""",
    "Délégation, colle et registre": "Delegation, glue and registry",
    """
La zone parente ne contient, pour un domaine délégué, que ses **`NS`** (et la **colle** : les
`A` des serveurs de noms situés *dans* la zone déléguée, sans quoi la résolution tourne en rond).
Ces enregistrements appartiennent au **registre** du TLD ; dans la vraie vie on les lui transmet via un
bureau d'enregistrement (protocole EPP, interface web). Dans une maquette, le registre peut plus
simplement accepter des **mises à jour dynamiques signées** (`nsupdate`, RFC 2136, section
@@ref:ddns@@) : le titulaire d'un domaine reçoit une clé TSIG, à laquelle la zone du TLD n'accorde
que les `NS` et `A` sous ce domaine (`update-policy { grant NOM subdomain example.org. NS A; };`).

```
nsupdate -y hmac-sha256:NOM:SECRET
> server 198.51.100.10
> zone org.
> update add example.org. 300 NS ns1.example.org.
> update add ns1.example.org. 300 A 192.0.2.53
> send
> quit
```

(`198.51.100.10` : le serveur du registre ; `update delete nom [type]` retire ; un script
`printf 'server …\\nzone org.\\n…\\nsend\\n' | nsupdate -y …` fait la même chose sans dialogue.)
On vérifie ensuite la délégation telle que la voit un résolveur :
`dig +norecurse @198.51.100.10 example.org NS` (renvoi : `NS` en `AUTHORITY`, colle en `ADDITIONAL`,
pas de drapeau `aa`), puis `dig +trace www.example.org` depuis un poste. Un serveur de noms déclaré
mais qui ne répond pas pour la zone est une **délégation boiteuse** (*lame delegation*) ; une colle
fausse envoie les résolveurs vers une mauvaise adresse.
""": """
For a delegated domain, the parent zone contains only its **`NS`** (and the **glue**: the
`A` records of the name servers located *inside* the delegated zone, without which resolution goes
round in circles). These records belong to the TLD's **registry**; in real life they are sent to it
through a registrar (EPP protocol, web interface). In a lab network, the registry can more
simply accept **signed dynamic updates** (`nsupdate`, RFC 2136, section
@@ref:ddns@@): the holder of a domain receives a TSIG key, to which the TLD's zone grants
only the `NS` and `A` records under that domain (`update-policy { grant NAME subdomain example.org. NS A; };`).

```
nsupdate -y hmac-sha256:NAME:SECRET
> server 198.51.100.10
> zone org.
> update add example.org. 300 NS ns1.example.org.
> update add ns1.example.org. 300 A 192.0.2.53
> send
> quit
```

(`198.51.100.10`: the registry's server; `update delete name [type]` removes; a script
`printf 'server …\\nzone org.\\n…\\nsend\\n' | nsupdate -y …` does the same without a dialogue.)
Then check the delegation as a resolver sees it:
`dig +norecurse @198.51.100.10 example.org NS` (referral: `NS` in `AUTHORITY`, glue in `ADDITIONAL`,
no `aa` flag), then `dig +trace www.example.org` from a workstation. A name server that is declared
but does not answer for the zone is a **lame delegation**; wrong glue sends the resolvers to a
wrong address.
""",
    "Zones bind9 (BIND 9.20)": "bind9 zones (BIND 9.20)",
    """
Fichiers de configuration (Debian) : `/etc/bind/named.conf` inclut `named.conf.options` (bloc
`options`), `named.conf.local` (vos clés et zones) et `named.conf.root-hints` (la zone d'amorce
`.` : les serveurs de la racine publique). Un serveur strictement **autoritatif** a dans son bloc
`options` : `recursion no;`, `dnssec-validation no;` et l'écoute sur toutes les adresses
(`listen-on { any; };`). Déclaration d'une zone primaire :

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
};
```

et son fichier :

```
$TTL 3600
@      IN  SOA  ns1.example.org. hostmaster.example.org. ( 2026010101 3600 900 604800 300 )
@      IN  NS   ns1.example.org.
ns1    IN  A    192.0.2.53
www    IN  A    192.0.2.80
mail   IN  A    192.0.2.25
@      IN  MX   10 mail.example.org.
@      IN  TXT  "un texte"
web    IN  CNAME www
_imap._tcp IN SRV 10 0 143 mail.example.org.
```

- `MX` : priorité puis serveur de messagerie ; `TXT` : du texte libre (SPF, vérifications de
  propriété) ; `SRV` (RFC 2782) : `_service._proto` puis priorité, poids, port et serveur.
- `CNAME` : un **alias** ; un nom qui porte un `CNAME` ne peut porter **aucun autre**
  enregistrement (*CNAME and other data* : la zone ne se charge pas), d'où l'interdiction d'un
  `CNAME` à l'apex de la zone (qui porte le `SOA` et les `NS`).
- Chaque `NS` situé dans la zone doit avoir son `A` (*NS has no address records* : la zone ne se
  charge pas).

Mettez les fichiers de zone dans **`/var/lib/bind/`** : `named` tourne sous l'utilisateur `bind`,
qui doit pouvoir les lire (et écrire à côté les journaux des mises à jour dynamiques), pas dans
`/etc/bind/`. Après chaque modification : `named-checkconf`, `named-checkzone example.org FICHIER`
(lancé par root, il lit le fichier même quand `bind` ne le peut pas), `rndc reload` (ou
`systemctl restart named`), `journalctl -u named -n 30`. Et **incrémentez le serial** à chaque
changement du fichier de zone : c'est lui qui déclenche les transferts.
""": """
Configuration files (Debian): `/etc/bind/named.conf` includes `named.conf.options` (the
`options` block), `named.conf.local` (your keys and zones) and `named.conf.root-hints` (the hint
zone `.`: the servers of the public root). A strictly **authoritative** server has in its
`options` block: `recursion no;`, `dnssec-validation no;` and listening on every address
(`listen-on { any; };`). Declaration of a primary zone:

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
};
```

and its file:

```
$TTL 3600
@      IN  SOA  ns1.example.org. hostmaster.example.org. ( 2026010101 3600 900 604800 300 )
@      IN  NS   ns1.example.org.
ns1    IN  A    192.0.2.53
www    IN  A    192.0.2.80
mail   IN  A    192.0.2.25
@      IN  MX   10 mail.example.org.
@      IN  TXT  "some text"
web    IN  CNAME www
_imap._tcp IN SRV 10 0 143 mail.example.org.
```

- `MX`: priority then mail server; `TXT`: free text (SPF, ownership checks);
  `SRV` (RFC 2782): `_service._proto` then priority, weight, port and server.
- `CNAME`: an **alias**; a name that carries a `CNAME` may carry **no other**
  record (*CNAME and other data*: the zone does not load), hence the ban on a
  `CNAME` at the apex of the zone (which carries the `SOA` and the `NS`).
- Every `NS` located inside the zone must have its `A` (*NS has no address records*: the zone does
  not load).

Put the zone files in **`/var/lib/bind/`**, not in `/etc/bind/`: `named` runs as the user `bind`,
which must be able to read them (and to write the journals of the dynamic updates next to them).
After every change: `named-checkconf`, `named-checkzone example.org FILE`
(run by root, it reads the file even when `bind` cannot), `rndc reload` (or
`systemctl restart named`), `journalctl -u named -n 30`. And **increment the serial** at every
change of the zone file: it is what triggers the transfers.
""",
    "Zone inverse": "Reverse zone",
    """
La résolution inverse (d'une adresse vers un nom) interroge l'arbre `in-addr.arpa.` : le nom de
`192.0.2.53` y est `53.2.0.192.in-addr.arpa.` (les octets à l'envers), de type `PTR`. La zone
inverse d'un réseau `/24` comme `192.0.2.0/24` est donc `2.0.192.in-addr.arpa` (deux octets pour un
`/16`, un seul pour un `/8`) ; elle contient, outre son `SOA` et ses `NS`, un `PTR` par adresse
(`53  IN  PTR  ns1.example.org.`, le nom complet avec son point final). Comme toute zone, elle doit
être **déléguée** par son parent (le gestionnaire de `in-addr.arpa.` ou du bloc d'adresses) aux
serveurs qui la servent. Pour un réseau privé, un résolveur unbound doit en plus lever sa *default
local zone* (section @@ref:localzones@@). Test : `dig -x ADRESSE`.
""": """
Reverse resolution (from an address to a name) queries the `in-addr.arpa.` tree: the name of
`192.0.2.53` there is `53.2.0.192.in-addr.arpa.` (the octets reversed), of type `PTR`. The reverse
zone of a `/24` network such as `192.0.2.0/24` is therefore `2.0.192.in-addr.arpa` (two octets for a
`/16`, a single one for a `/8`); besides its `SOA` and its `NS`, it contains one `PTR` per address
(`53  IN  PTR  ns1.example.org.`, the full name with its trailing dot). Like any zone, it must be
**delegated** by its parent (the manager of `in-addr.arpa.` or of the address block) to the
servers that serve it. For a private network, an unbound resolver must also lift its *default
local zone* (section @@ref:localzones@@). Test: `dig -x ADDRESS`.
""",
    "Secondaires, transferts, TSIG et NOTIFY": "Secondaries, transfers, TSIG and NOTIFY",
    """
Un **secondaire** (`type secondary; primaries { ADRESSE key NOM; };`) récupère la zone par
**transfert** : `AXFR` (zone complète, en TCP) ou `IXFR` (différentiel, quand le primaire tient un
journal). Il la rafraîchit selon les temporisateurs du `SOA` (*refresh*, *retry*, *expire* : un
secondaire qui ne joint plus son primaire répond encore jusqu'à l'*expire*) et surtout dès
réception d'un **NOTIFY** envoyé par le primaire à chaque changement de serial (automatique vers les
`NS` de la zone, `also-notify` pour d'autres). Il ne transfère que si le serial du primaire est
**plus grand** que le sien. Le primaire **limite** qui peut transférer (`allow-transfer { … };` ;
sans ce réglage BIND 9.20 refuse tout transfert, alors que les versions précédentes les acceptaient
tous) : une zone transférable par n'importe qui livre tout l'annuaire d'un coup
(`dig @ns1 example.org AXFR`).

### @@sec:tsig@@ TSIG

La bonne pratique est d'exiger une **clé TSIG** (RFC 8945) : un **secret partagé** par les deux
serveurs, avec lequel chaque message est **authentifié** par un HMAC (il n'est pas chiffré pour
autant). `tsig-keygen NOM` génère le bloc `key` à déclarer sur les deux serveurs :

```
key "NOM" {
    algorithm hmac-sha256;
    secret "SECRET";
};
```

Le primaire écrit `allow-transfer { key NOM; };`, le secondaire `primaries { 192.0.2.53 key NOM; };`.
Côté client : `dig -y hmac-sha256:NOM:SECRET @192.0.2.53 example.org AXFR`. Les journaux
(`journalctl -u named`) disent `Transfer status: success`, `zone transfer '…/AXFR/IN' denied`,
`sending notifies (serial N)`, ou `zone serial (N) unchanged. zone may fail to transfer to
secondaries` quand on a oublié d'incrémenter le serial.
""": """
A **secondary** (`type secondary; primaries { ADDRESS key NAME; };`) fetches the zone by
**transfer**: `AXFR` (whole zone, over TCP) or `IXFR` (incremental, when the primary keeps a
journal). It refreshes it according to the timers of the `SOA` (*refresh*, *retry*, *expire*: a
secondary that can no longer reach its primary keeps answering until the *expire*) and above all as
soon as it receives a **NOTIFY** sent by the primary at every change of serial (automatically to the
`NS` of the zone, `also-notify` for others). It transfers only if the primary's serial is
**greater** than its own. The primary **restricts** who may transfer (`allow-transfer { … };`;
without this setting BIND 9.20 refuses every transfer, whereas earlier versions accepted them
all): a zone that anyone can transfer gives away the whole directory at once
(`dig @ns1 example.org AXFR`).

### @@sec:tsig@@ TSIG

Good practice is to require a **TSIG key** (RFC 8945): a **secret shared** by the two
servers, with which every message is **authenticated** by an HMAC (it is not encrypted for all
that). `tsig-keygen NAME` generates the `key` block to declare on both servers:

```
key "NAME" {
    algorithm hmac-sha256;
    secret "SECRET";
};
```

The primary writes `allow-transfer { key NAME; };`, the secondary `primaries { 192.0.2.53 key NAME; };`.
On the client side: `dig -y hmac-sha256:NAME:SECRET @192.0.2.53 example.org AXFR`. The logs
(`journalctl -u named`) say `Transfer status: success`, `zone transfer '…/AXFR/IN' denied`,
`sending notifies (serial N)`, or `zone serial (N) unchanged. zone may fail to transfer to
secondaries` when the serial was not incremented.
""",
    "Mises à jour dynamiques": "Dynamic updates",
    """
`nsupdate` modifie une zone **sans éditer le fichier** : le primaire écrit les changements dans un
**journal** (`FICHIER.jnl`), incrémente le serial, prévient ses secondaires (`NOTIFY`, puis `IXFR`),
et reporte les changements dans le fichier plus tard (`rndc sync`). Il faut l'autoriser :
`allow-update { key NOM; };` ou, plus fin, `update-policy { grant NOM zonesub ANY; };` (la clé peut
tout modifier dans la zone). Une mise à jour non signée ou signée avec une autre clé est
**`REFUSED`**, comme toute mise à jour d'une zone sans aucune autorisation ; `NOTAUTH` vient d'un
serveur qui ne sert pas la zone. Pour éditer à la main le fichier d'une zone dynamique :
`rndc freeze ZONE` (les mises à jour sont alors refusées), éditer, incrémenter le serial,
`rndc thaw ZONE`. Un serveur DHCP (`ddns-update-style`) utilise exactement ce mécanisme
pour enregistrer les noms des clients.

```
printf '%s\\n' 'server 192.0.2.53' 'zone example.org' \\
  'update add pc12.example.org. 300 A 192.0.2.112' send | nsupdate -y hmac-sha256:NOM:SECRET
```
""": """
`nsupdate` changes a zone **without editing the file**: the primary writes the changes into a
**journal** (`FILE.jnl`), increments the serial, warns its secondaries (`NOTIFY`, then `IXFR`),
and carries the changes over into the file later (`rndc sync`). It must be allowed:
`allow-update { key NAME; };` or, more finely, `update-policy { grant NAME zonesub ANY; };` (the key
may change anything in the zone). An update that is unsigned or signed with another key is
**`REFUSED`**, like any update of a zone without any permission; `NOTAUTH` comes from a server that
does not serve the zone. To edit the file of a dynamic zone by hand: `rndc freeze ZONE` (updates are
then refused), edit, increment the serial, `rndc thaw ZONE`. A DHCP server (`ddns-update-style`) uses exactly this mechanism to register the
names of its clients.

```
printf '%s\\n' 'server 192.0.2.53' 'zone example.org' \\
  'update add pc12.example.org. 300 A 192.0.2.112' send | nsupdate -y hmac-sha256:NAME:SECRET
```
""",
    "Vues (split horizon)": "Views (split horizon)",
    """
Un serveur BIND peut servir **des contenus différents selon le client** :

```
view "internal" {
    match-clients { 192.0.2.0/24; localhost; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.internal"; };
};
view "external" {
    match-clients { any; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.external"; };
};
```

Les vues sont examinées **dans l'ordre**, et le client reçoit la **première** dont `match-clients`
le désigne. Dès qu'une vue existe, **toutes** les zones doivent être dans une vue (les blocs `key`
peuvent rester au niveau global) — y compris la zone d'amorce que déclare le paquet Debian
(`named.conf.root-hints`), sans quoi `named-checkconf` refuse la configuration (*when using 'view'
statements, all zones must be in views*) : un serveur qui ne fait qu'autorité n'en a pas besoin, on
vide ce fichier. Chaque vue a sa propre instance de la zone, donc son propre fichier : `www` peut
valoir une adresse privée pour le site et une adresse publique pour le reste du monde, et un nom
n'exister que pour le site. Pièges :

- un secondaire reçoit la vue que son **adresse** sélectionne (un secondaire hébergé hors du site
  transfère la vue externe) ; une clé TSIG peut aussi servir de critère (`match-clients { key NOM; }`) ;
- un résolveur du site doit interroger le serveur à vues depuis une adresse du site ;
- les commandes `rndc` prennent la vue : `rndc reload example.org IN internal`.
""": """
A BIND server can serve **different contents depending on the client**:

```
view "internal" {
    match-clients { 192.0.2.0/24; localhost; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.internal"; };
};
view "external" {
    match-clients { any; };
    zone "example.org" { type primary; file "/var/lib/bind/db.example.org.external"; };
};
```

Views are examined **in order**, and the client gets the **first** one whose `match-clients`
names it. As soon as one view exists, **all** zones must be in a view (the `key` blocks may stay
at the global level) — including the hint zone that the Debian package declares
(`named.conf.root-hints`), otherwise `named-checkconf` rejects the configuration (*when using 'view'
statements, all zones must be in views*): a server that is only authoritative does not need it,
so that file is emptied. Each view has its own instance of the zone, hence its own file: `www` can
be a private address for the site and a public address for the rest of the world, and a name can
exist for the site only. Pitfalls:

- a secondary receives the view its **address** selects (a secondary hosted outside the site
  transfers the external view); a TSIG key can also be used as a criterion (`match-clients { key NAME; }`);
- a resolver of the site must query the server with views from an address of the site;
- the `rndc` commands take the view: `rndc reload example.org IN internal`.
""",
    "Sous-délégation": "Sub-delegation",
    """
Le titulaire d'une zone peut à son tour **déléguer** une partie de son espace de noms à d'autres
serveurs : `lab.example.org` confié au serveur de l'équipe du laboratoire. Dans le fichier de la
zone parente `example.org` :

```
lab        IN  NS  ns.lab.example.org.
ns.lab     IN  A   192.0.2.70        ; la colle : le serveur est dans la zone déléguée
```

(puis le serial incrémenté et `rndc reload`). Le parent ne fait alors plus autorité sur
`lab.example.org` : il répond par un **renvoi** (sans `aa`), et le serveur de la zone fille porte
son propre `SOA` et ses `NS`. C'est exactement ce que fait le registre pour `example.org`, un cran
plus haut.
""": """
The holder of a zone can in turn **delegate** part of its name space to other servers:
`lab.example.org` handed over to the server of the research lab's team. In the file of the
parent zone `example.org`:

```
lab        IN  NS  ns.lab.example.org.
ns.lab     IN  A   192.0.2.70        ; the glue: the server is inside the delegated zone
```

(then the serial incremented and `rndc reload`). The parent is then no longer authoritative for
`lab.example.org`: it answers with a **referral** (without `aa`), and the server of the child zone
carries its own `SOA` and its `NS`. This is exactly what the registry does for `example.org`, one
level up.
""",
    "Diagnostiquer une panne DNS": "Diagnosing a DNS fault",
    """
Méthode : (1) la question vient-elle du **résolveur** ou du **serveur autoritatif** ? Interroger
chacun directement (`dig @…`, avec `+norecurse`) ; (2) suivre la **délégation** (`dig +trace`, colle
publiée par le parent : `dig +norecurse @parent zone NS`) ; (3) le serveur **répond-il** sur
l'adresse attendue (`ss -ulnp`, `dig @127.0.0.1` sur le serveur lui-même, puis depuis une autre
machine) ; (4) la zone est-elle **chargée** (`rndc zonestatus ZONE`, `journalctl -u named`,
`named-checkconf -z`, `named-checkzone`) ; (5) comparer les **serials** du primaire et des
secondaires ; (6) **vider le cache** du résolveur avant de retester (`unbound-control flush_zone`).

Pannes classiques : point final oublié, serial non incrémenté (le secondaire garde l'ancienne
zone), `CNAME` à côté d'autres données ou `NS` sans adresse (la zone ne se charge pas : `SERVFAIL`),
fichier de zone illisible par `bind` (*permission denied*), `listen-on` limité à `127.0.0.1` ou
`allow-query { localhost; }` (le serveur ne répond qu'à lui-même : `localhost` désigne toutes ses
propres adresses), délégation boiteuse ou colle fausse, zone gelée par `rndc freeze`, restes de
configuration (`forward-zone` vers un serveur disparu).
""": """
Method: (1) does the problem come from the **resolver** or from the **authoritative server**? Query
each one directly (`dig @…`, with `+norecurse`); (2) follow the **delegation** (`dig +trace`, glue
published by the parent: `dig +norecurse @parent zone NS`); (3) does the server **answer** on
the expected address (`ss -ulnp`, `dig @127.0.0.1` on the server itself, then from another
machine); (4) is the zone **loaded** (`rndc zonestatus ZONE`, `journalctl -u named`,
`named-checkconf -z`, `named-checkzone`); (5) compare the **serials** of the primary and of the
secondaries; (6) **flush the resolver's cache** before testing again (`unbound-control flush_zone`).

Classic faults: trailing dot forgotten, serial not incremented (the secondary keeps the old
zone), `CNAME` next to other data or `NS` without an address (the zone does not load: `SERVFAIL`),
zone file unreadable by `bind` (*permission denied*), `listen-on` restricted to `127.0.0.1` or
`allow-query { localhost; }` (the server answers only itself: `localhost` means all its own
addresses), lame delegation or wrong glue, zone frozen by `rndc freeze`, leftover configuration
(`forward-zone` to a vanished server).
""",
    "Partie 1 : solution (le résolveur unbound du site)": "Part 1: solution (the site's unbound resolver)",
    "Partie 2 : solution (example.tp, sa zone inverse et sa délégation)": "Part 2: solution (example.tp, its reverse zone and its delegation)",
    "Partie 3 : solution (shop.tp : secondaire, transferts TSIG, mises à jour dynamiques)": "Part 3: solution (shop.tp: secondary, TSIG transfers, dynamic updates)",
    "Partie 4 : solution (les vues de portal.tp)": "Part 4: solution (the views of portal.tp)",
    "Partie 5 : solution (legacy réparé)": "Part 5: solution (legacy repaired)",
    "Bonus : solution (la sous-délégation de branch.tp)": "Bonus: solution (the sub-delegation of branch.tp)",
    "Solution de référence : les cinq parties et le bonus, formulaire rempli.": "Reference solution: the five parts and the bonus, form filled in.",
    "Organisation du TP": "How the lab works",
    """
Lisez l'onglet **Informations** : c'est le cours (résolveur et racine, zones locales et zones
privées, RPZ, délégation, zones bind9, zone inverse, transferts et TSIG, mises à jour dynamiques,
vues, sous-délégation, diagnostic). Cette page décrit la maquette, ce qui est en place au départ, les
**valeurs propres à votre instance** et le déroulement du TP.

Ce TP prolonge **DNS 1** (`dig`, un `unbound` qui transfère, une première zone `bind9`). Il se déroule
dans un **Internet miniature fermé** : une **racine privée** `.` et le TLD `{tld}.` remplacent le vrai
DNS, ce qui permet de tout voir — la délégation, les transferts, les mises à jour — sans dépendre de
l'extérieur. Il n'utilise ni TLS ni DNSSEC (sujets de DNS 3 et DNS 4).

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site : `dig`, `nsupdate`, `tcpdump` ; son résolveur est `resolver` |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**) : partie 1 |
| `ns1` | net1 | `{ns1}` | serveur autoritatif de `{domain}` (**bind9**) : partie 2 |
| `intra` | net1 | `{intra}` | serveur de la zone interne `{internal_zone}` (pas de terminal) |
| `ns3` | net1 | `{ns3}` | primaire de `{shop}`, en service : partie 3 |
| `split` | net1 | `{split}` | serveur de `{portal}` : partie 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | le serveur racine privé `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : zone `{tld}.`, et `{partner}` (pas de terminal) |
| `ns4` | net2 | `{ns4}` | futur secondaire de `{shop}`, chez un hébergeur : partie 3 |
| `legacy` | net2 | `{legacy}` | l'ancien serveur de `{oldsite}`, en panne : partie 5 |
| `ns6` | net2 | `{ns6}` | serveur de `{branch}`, en service : bonus |
| `ns7` | net2 | `{ns7}` | futur serveur de `{child_zone}` : bonus |
| `m2` | net2 | `{m2}` | poste extérieur ; il utilise le résolveur de son fournisseur d'accès (dans `/etc/resolv.conf`) |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : **toute autre résolution
  passe par le DNS**. `root`, `tld`, `intra`, `ns3`, `ns6` et `legacy` servent déjà leurs zones ;
  `resolver`, `ns1`, `ns4`, `split` et `ns7` n'ont aucun service DNS actif. Sur les serveurs bind9,
  `{named_options}` est déjà strictement autoritatif (`recursion no`, écoute sur toutes les
  adresses). Sur `resolver`, l'ancre de confiance DNSSEC de Debian a été retirée. Tant que la partie 1 n'est pas faite, `m1` ne résout rien : interrogez les serveurs par
  leur adresse (`dig @…`), ou travaillez depuis `m2`.
- **Le registre.** `tld` accepte les **mises à jour dynamiques signées** (`nsupdate`) : la clé
  `{key_registry}` peut écrire les `NS` et `A` sous `{domain}.`, la clé `{key_oldsite}` ceux sous
  `{oldsite}.`. Il a déjà délégué `{partner}`, `{shop}`, `{portal}`, `{oldsite}` et `{branch}`, et la
  racine a déjà délégué la zone inverse de `net1`, `{reverse_zone}`, à `ns1.{domain}`.
""": """
Read the **Informations** tab: it is the course (resolver and root, local zones and private
zones, RPZ, delegation, bind9 zones, reverse zone, transfers and TSIG, dynamic updates,
views, sub-delegation, diagnosis). This page describes the lab network, what is in place at the
start, the **values specific to your instance** and how the lab unfolds.

This lab follows on from **DNS 1** (`dig`, a forwarding `unbound`, a first `bind9` zone). It takes
place in a **closed miniature Internet**: a **private root** `.` and the TLD `{tld}.` replace the real
DNS, which makes it possible to see everything — the delegation, the transfers, the updates — without
depending on the outside world. It uses neither TLS nor DNSSEC (the subjects of DNS 3 and DNS 4).

**The lab network.** The site (network `net1`) is linked by the router `r1` to "the Internet" (`net2`).

| machine | network | address | role |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | workstation of the site: `dig`, `nsupdate`, `tcpdump`; its resolver is `resolver` |
| `resolver` | net1 | `{resolver}` | the site's resolver (**unbound**): part 1 |
| `ns1` | net1 | `{ns1}` | authoritative server of `{domain}` (**bind9**): part 2 |
| `intra` | net1 | `{intra}` | server of the internal zone `{internal_zone}` (no terminal) |
| `ns3` | net1 | `{ns3}` | primary of `{shop}`, in service: part 3 |
| `split` | net1 | `{split}` | server of `{portal}`: part 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | router |
| `root` | net2 | `{root}` | the private root server `{root_ns}.` (no terminal) |
| `tld` | net2 | `{tld_ip}` | the registry `{tld_ns}.`: zone `{tld}.`, and `{partner}` (no terminal) |
| `ns4` | net2 | `{ns4}` | future secondary of `{shop}`, at a hosting provider: part 3 |
| `legacy` | net2 | `{legacy}` | the old server of `{oldsite}`, broken: part 5 |
| `ns6` | net2 | `{ns6}` | server of `{branch}`, in service: bonus |
| `ns7` | net2 | `{ns7}` | future server of `{child_zone}`: bonus |
| `m2` | net2 | `{m2}` | outside workstation; it uses its Internet provider's resolver (in `/etc/resolv.conf`) |

- **At the start.** `/etc/hosts` contains only the names of the machines: **every other lookup
  goes through the DNS**. `root`, `tld`, `intra`, `ns3`, `ns6` and `legacy` already serve their zones;
  `resolver`, `ns1`, `ns4`, `split` and `ns7` have no DNS service running. On the bind9 servers,
  `{named_options}` is already strictly authoritative (`recursion no`, listening on every
  address). On `resolver`, Debian's DNSSEC trust anchor has been removed. Until part 1 is done,
  `m1` resolves nothing: query the servers by their address (`dig @…`), or work from `m2`.
- **The registry.** `tld` accepts **signed dynamic updates** (`nsupdate`): the key
  `{key_registry}` may write the `NS` and `A` records under `{domain}.`, the key `{key_oldsite}` those
  under `{oldsite}.`. It has already delegated `{partner}`, `{shop}`, `{portal}`, `{oldsite}` and
  `{branch}`, and the root has already delegated the reverse zone of `net1`, `{reverse_zone}`, to
  `ns1.{domain}`.
""",
    """
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles ; les clés TSIG sont imposées (ne les générez pas avec `tsig-keygen`).

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseau du site `net1` / zone inverse | `{net1}` / `{reverse_zone}` |
| réseau privé du partenaire | `{partner_net}` |
| zone interne du site (sur `intra`) | `{internal_zone}` |
| nom à bloquer au résolveur (partie 1) | `{blocked}` |
| clé TSIG du registre pour `{domain}` | `{key_registry}` : `{registry_secret}` |
| clé TSIG des transferts `ns3` → `ns4` | `{key_transfer}` : `{transfer_secret}` |
| clé TSIG des mises à jour de `{shop}` | `{key_ddns}` : `{ddns_secret}` |
| clé TSIG du registre pour `{oldsite}` | `{key_oldsite}` : `{oldsite_secret}` |
""": """
**Values of your instance.** They are specific to your instance and must be used as they are;
the TSIG keys are imposed (do not generate them with `tsig-keygen`).

| parameter | value for **your** instance |
|-----------|--------------------------------|
| site network `net1` / reverse zone | `{net1}` / `{reverse_zone}` |
| the partner's private network | `{partner_net}` |
| internal zone of the site (on `intra`) | `{internal_zone}` |
| name to block at the resolver (part 1) | `{blocked}` |
| TSIG key of the registry for `{domain}` | `{key_registry}`: `{registry_secret}` |
| TSIG key of the transfers `ns3` → `ns4` | `{key_transfer}`: `{transfer_secret}` |
| TSIG key of the updates of `{shop}` | `{key_ddns}`: `{ddns_secret}` |
| TSIG key of the registry for `{oldsite}` | `{key_oldsite}`: `{oldsite_secret}` |
""",
    """
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres serveurs
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. Le résolveur du site | 20 | @@ref:root@@, @@ref:unbound@@ |
| 2. La zone `{domain}`, sa zone inverse et sa délégation | 18 | @@ref:delegation@@, @@ref:bind@@, @@ref:reverse@@ |
| 3. `{shop}` : secondaire, transferts et mises à jour dynamiques | 16 | @@ref:transfer@@, @@ref:ddns@@ |
| 4. Les vues de `{portal}` | 12 | @@ref:views@@ |
| 5. Dépannage de `{oldsite}` | 14 | @@ref:diagnosis@@ |
| Bonus. Une sous-délégation | +6 | @@ref:subdelegation@@ |

L'évaluation (≈ 20 s) interroge les serveurs tels qu'ils tournent au moment où elle est lancée,
depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, chacune avec son propre résolveur
(qui ne passe jamais par `resolver`) ; elle lit les journaux de `resolver` et `ns4`. Pour la
partie 3 elle ajoute puis retire un enregistrement `TXT` nommé `{probe_record}` avec la clé
`{key_ddns}`. Les fichiers sont attendus aux emplacements indiqués dans chaque partie.
""": """
**Lab plan and marking scheme.** The parts are **independent**: each one concerns its own servers
and they can be done in any order. The last column gives the sections of the course useful for each.

| part | points | course sections |
|--------|--------|-------------------|
| 1. The site's resolver | 20 | @@ref:root@@, @@ref:unbound@@ |
| 2. The zone `{domain}`, its reverse zone and its delegation | 18 | @@ref:delegation@@, @@ref:bind@@, @@ref:reverse@@ |
| 3. `{shop}`: secondary, transfers and dynamic updates | 16 | @@ref:transfer@@, @@ref:ddns@@ |
| 4. The views of `{portal}` | 12 | @@ref:views@@ |
| 5. Troubleshooting `{oldsite}` | 14 | @@ref:diagnosis@@ |
| Bonus. A sub-delegation | +6 | @@ref:subdelegation@@ |

The evaluation (≈ 20 s) queries the servers as they are running at the moment it is started,
from two hidden probes, one in `net1`, the other in `net2`, each with its own resolver
(which never goes through `resolver`); it reads the logs of `resolver` and `ns4`. For
part 3 it adds then removes a `TXT` record named `{probe_record}` with the key
`{key_ddns}`. The files are expected at the locations given in each part.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa
  partie, `final` toutes ; compter une vingtaine de secondes avant l'évaluation. `final` remplit le
  formulaire de la partie 1.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2) font tourner chacune un unbound de
  référence sur la racine privée (`{ref_conf}`), relancé et vidé à chaque évaluation ; celui de `h2`
  sert aussi de résolveur à `m2`. Le `TXT` de la sonde vaut `{token}`.
- Clé du registre réservée au TP (`{key_admin}`) : `{admin_secret}`.
- Pannes de `legacy` dans ce projet : {faults}.
""": """
**For the instructor.** Each question ends with its solution, computed for this project.

- The states `solve_part1` … `solve_part5` and `solve_bonus` each apply the solution of their
  part, `final` all of them; allow about twenty seconds before the evaluation. `final` fills in the
  form of part 1.
- The hidden probes `h1` (`{h1}`, net1) and `h2` (`{h2}`, net2) each run a reference unbound
  on the private root (`{ref_conf}`), restarted and flushed at every evaluation; the one of `h2`
  is also the resolver of `m2`. The probe's `TXT` is `{token}`.
- Registry key reserved for the lab (`{key_admin}`): `{admin_secret}`.
- Faults of `legacy` in this project: {faults}.
""",
    "Partie 1 — Le résolveur du site": "Part 1 — The site's resolver",
    "unbound sur la racine privée": "unbound on the private root",
    """
Sections @@ref:root@@ et @@ref:unbound@@. Sur **`resolver`** (`{resolver_ip}`) :

1. Écrivez le fichier de *root hints* `{root_hints}` : le `NS` de `.` vers `{root_ns}.` et le `A`
   de `{root_ns}.` (`{root_ip}`), avec un grand TTL (`3600000`). Vérifiez avec
   `dig +norecurse @{root_ip} . NS` que la racine répond bien cela.
2. Dans `{unbound_conf}`, clause `server:` : `interface: 0.0.0.0`, des `access-control` qui
   autorisent `{net1}` et `127.0.0.0/8`, `root-hints: "{root_hints}"`.
3. `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`, puis depuis `m1` :
   `dig www.{partner}` deux fois de suite (comparez les TTL), `dig nexistepas.{partner}`,
   `dig +trace www.{partner}` ; depuis `m2` : `dig @{resolver_ip} www.{partner}`.
4. Dans un second terminal sur `resolver`, `tcpdump -n -i eth0 port 53 and host {root_ip}`
   pendant un `unbound-control flush_zone {tld}` (le résolveur oublie tout ce qui est sous `{tld}.`) puis
   un `dig www.{partner}` sur `m1` : quel nom le résolveur demande-t-il à la racine ? (minimisation du
   nom, section @@ref:cache@@)
""": """
Sections @@ref:root@@ and @@ref:unbound@@. On **`resolver`** (`{resolver_ip}`):

1. Write the *root hints* file `{root_hints}`: the `NS` of `.` pointing to `{root_ns}.` and the `A`
   of `{root_ns}.` (`{root_ip}`), with a large TTL (`3600000`). Check with
   `dig +norecurse @{root_ip} . NS` that the root does answer this.
2. In `{unbound_conf}`, `server:` clause: `interface: 0.0.0.0`, `access-control` lines that
   allow `{net1}` and `127.0.0.0/8`, `root-hints: "{root_hints}"`.
3. `unbound-checkconf`, `systemctl restart unbound`, `journalctl -u unbound`, then from `m1`:
   `dig www.{partner}` twice in a row (compare the TTLs), `dig nexistepas.{partner}`,
   `dig +trace www.{partner}`; from `m2`: `dig @{resolver_ip} www.{partner}`.
4. In a second terminal on `resolver`, `tcpdump -n -i eth0 port 53 and host {root_ip}`
   during an `unbound-control flush_zone {tld}` (the resolver forgets everything under `{tld}.`) followed
   by a `dig www.{partner}` on `m1`: which name does the resolver ask the root for? (QNAME minimisation,
   section @@ref:cache@@)
""",
    """
**Indice 1.** La racine privée et son fichier de *root hints* sont dans la section @@ref:root@@, les options de la
clause `server:` et les commandes de vérification dans la section @@ref:unbound@@ ; `man unbound.conf`
décrit chaque option.
""": """
**Hint 1.** The private root and its *root hints* file are in section @@ref:root@@, the options of the `server:`
clause and the checking commands in section @@ref:unbound@@; `man unbound.conf` describes each
option.
""",
    """
**Indice 2.**

- `unbound-checkconf` d'abord : il nomme le fichier et la ligne d'une faute de frappe. Après plusieurs
  démarrages ratés, systemd refuse même une configuration corrigée (`Start request repeated too
  quickly`) : `systemctl reset-failed unbound`, puis `systemctl restart unbound`.
- `dig @{resolver_ip} www.{partner}` depuis `m1` : `REFUSED` veut dire qu'aucun `access-control` ne
  couvre `m1`, `SERVFAIL` que les *root hints* ne mènent pas à `{root_ip}`.
- `REFUSED` depuis `m2` est le résultat attendu : n'ouvrez pas le résolveur à `net2`.
""": """
**Hint 2.**

- `unbound-checkconf` first: it names the file and the line of a typing mistake. After several failed
  starts, systemd refuses even a corrected configuration (`Start request repeated too quickly`):
  `systemctl reset-failed unbound`, then `systemctl restart unbound`.
- `dig @{resolver_ip} www.{partner}` from `m1`: `REFUSED` means that no `access-control` covers `m1`,
  `SERVFAIL` that the *root hints* do not lead to `{root_ip}`.
- `REFUSED` from `m2` is the expected result: do not open the resolver to `net2`.
""",
    """
**Indice 3.** Sur `resolver`, dans `{root_hints}` :

```
{hints}```

et dans `{unbound_conf}` :

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    root-hints: "{root_hints}"
```

puis `unbound-checkconf` et `systemctl restart unbound`.
""": """
**Hint 3.** On `resolver`, in `{root_hints}`:

```
{hints}```

and in `{unbound_conf}`:

```
server:
    interface: 0.0.0.0
    access-control: 127.0.0.0/8 allow
    access-control: {net1} allow
    root-hints: "{root_hints}"
```

then `unbound-checkconf` and `systemctl restart unbound`.
""",
    """
**Solution.** `{root_hints}` :

```
{hints}```

puis la clause `server:` de l'étape 2, `unbound-checkconf` et `systemctl restart unbound`. Avec la
minimisation du nom, la racine ne voit que `A? {tld}.` (après un redémarrage d'unbound s'y ajoutent
l'amorçage `NS? .` et l'adresse de `ns.root.`) ; `m2` obtient `REFUSED`. La configuration complète de
la partie (questions 1 à 3) est à la fin de la partie.
""": """
**Solution.** `{root_hints}`:

```
{hints}```

then the `server:` clause of step 2, `unbound-checkconf` and `systemctl restart unbound`. With QNAME
minimisation, the root sees only `A? {tld}.` (after a restart of unbound, also the priming query
`NS? .` and the address of `ns.root.`); `m2` gets `REFUSED`. The complete configuration of the part
(questions 1 to 3) is at the end of the part.
""",
    "Le cache négatif": "The negative cache",
    """
Section @@ref:cache@@. Depuis `m1`, `dig nexistepas.{partner}` : la réponse `NXDOMAIN` porte, en
section `AUTHORITY`, le `SOA` de `{partner}`. Interrogez aussi directement le serveur qui fait
autorité (`dig +norecurse @{tld_ip} nexistepas.{partner}`).

**Question.**

- pendant combien de secondes le résolveur garde-t-il en cache une réponse `NXDOMAIN` pour un nom de
  `{partner}` ? @@{{negative_ttl:[0-9]+}}@@
""": """
Section @@ref:cache@@. From `m1`, `dig nexistepas.{partner}`: the `NXDOMAIN` answer carries, in the
`AUTHORITY` section, the `SOA` of `{partner}`. Also query the authoritative server
directly (`dig +norecurse @{tld_ip} nexistepas.{partner}`).

**Question.**

- for how many seconds does the resolver keep an `NXDOMAIN` answer for a name of `{partner}` in
  its cache? @@{{negative_ttl:[0-9]+}}@@
""",
    """
**Indice 1.** La section @@ref:cache@@ dit de quels deux nombres du `SOA` dépend cette durée ; l'ordre des champs du
`SOA` est dans la section @@ref:basics@@. Lisez la ligne `SOA` de la section `AUTHORITY` : le nombre
qui suit `{partner}.` est son TTL, et les données finissent par cinq nombres, du serial au TTL
négatif.
""": """
**Hint 1.** Section @@ref:cache@@ says on which two numbers of the `SOA` this duration depends; the order of the
fields of the `SOA` is in section @@ref:basics@@. Read the `SOA` line of the `AUTHORITY` section: the
number after `{partner}.` is its TTL, and the data end with five numbers, from the serial to the
negative TTL.
""",
    """
**Indice 2.**

- Lisez la valeur chez le serveur qui fait autorité, pas chez le résolveur : dans une réponse servie
  depuis le cache, le TTL a déjà diminué (relancez la commande, il baisse encore).
- Le résolveur n'est pas indispensable pour répondre : le serveur du partenaire répond directement à
  `dig +norecurse @…`, même si la question précédente n'est pas finie.
- Ne confondez pas les cinq nombres : *refresh*, *retry* et *expire* concernent les serveurs
  secondaires, pas le cache des résolveurs.
""": """
**Hint 2.**

- Read the value at the authoritative server, not at the resolver: in an answer served from the cache,
  the TTL has already decreased (run the command again, it goes down further).
- The resolver is not needed to answer: the server of the partner answers `dig +norecurse @…`
  directly, even if the previous question is not finished.
- Do not mix up the five numbers: *refresh*, *retry* and *expire* are for the secondary servers, not
  for the cache of the resolvers.
""",
    """
**Indice 3.** Sur `m1` :

```
dig +norecurse @{tld_ip} {partner} SOA
dig +norecurse @{tld_ip} nexistepas.{partner}
```

Dans la première réponse, relevez le TTL de la ligne `SOA` et le **dernier** nombre de ses données : la
durée cherchée est le plus petit des deux. La seconde réponse permet de vérifier : le TTL du `SOA`
joint en `AUTHORITY` doit être le même nombre.
""": """
**Hint 3.** On `m1`:

```
dig +norecurse @{tld_ip} {partner} SOA
dig +norecurse @{tld_ip} nexistepas.{partner}
```

In the first answer, note the TTL of the `SOA` line and the **last** number of its data: the duration
you are looking for is the smaller of the two. The second answer lets you check: the TTL of the `SOA`
attached in `AUTHORITY` must be the same number.
""",
    """
**Réponse.** {ttl} : le dernier champ du `SOA` de `{partner}` (plus petit que le TTL du `SOA`,
3600), qui est aussi le TTL du `SOA` joint à la réponse du serveur autoritatif.
""": """
**Answer.** {ttl}: the last field of the `SOA` of `{partner}` (smaller than the TTL of the `SOA`,
3600), which is also the TTL of the `SOA` attached to the answer of the authoritative server.
""",
    "Zones privées et filtrage": "Private zones and filtering",
    """
Sections @@ref:localzones@@, @@ref:stub@@ et @@ref:rpz@@. Toujours sur `resolver` :

1. Le partenaire numérote son réseau privé `{partner_net}` ; `tld` sert la zone inverse
   `{partner_reverse}`, déléguée par la racine. Depuis `m1`, `dig -x {partner_host}` : que répond le
   résolveur, et pourquoi ? Levez la zone locale par défaut qui la recouvre (`local-zone: "…"
   nodefault`, `unbound-control reload`) et recommencez.
2. Le site a une zone interne `{internal_zone}`, servie par `intra` (`{intra}`) et inconnue de la
   racine. Depuis `m1`, `dig {internal_name}` ; ajoutez une `stub-zone:` qui envoie cette zone à
   `intra`, et recommencez.
3. Le site interdit **`{blocked}`** (et ses sous-domaines) à ses postes. Écrivez la zone RPZ
   `{rpz_file}` (origine `{rpz_zone}`, `SOA`, `NS`, puis `{blocked} CNAME .` et `*.{blocked} CNAME .`),
   puis dans `{unbound_conf}` : `module-config: "respip validator iterator"` dans `server:` et une
   clause `rpz:` (`name: "{rpz_zone}"`, `zonefile: "{rpz_file}"`, `rpz-log: yes`,
   `rpz-log-name: "{rpz_log}"`). `unbound-checkconf`, `systemctl restart unbound`, puis depuis `m1`
   `dig {blocked}` (`NXDOMAIN`) et `dig www.{partner}` (toujours servi) ;
   `journalctl -u unbound | grep rpz`.
""": """
Sections @@ref:localzones@@, @@ref:stub@@ and @@ref:rpz@@. Still on `resolver`:

1. The partner numbers its private network `{partner_net}`; `tld` serves the reverse zone
   `{partner_reverse}`, delegated by the root. From `m1`, `dig -x {partner_host}`: what does the
   resolver answer, and why? Lift the default local zone that covers it (`local-zone: "…"
   nodefault`, `unbound-control reload`) and try again.
2. The site has an internal zone `{internal_zone}`, served by `intra` (`{intra}`) and unknown to the
   root. From `m1`, `dig {internal_name}`; add a `stub-zone:` that sends this zone to
   `intra`, and try again.
3. The site forbids **`{blocked}`** (and its subdomains) to its workstations. Write the RPZ zone
   `{rpz_file}` (origin `{rpz_zone}`, `SOA`, `NS`, then `{blocked} CNAME .` and `*.{blocked} CNAME .`),
   then in `{unbound_conf}`: `module-config: "respip validator iterator"` in `server:` and an
   `rpz:` clause (`name: "{rpz_zone}"`, `zonefile: "{rpz_file}"`, `rpz-log: yes`,
   `rpz-log-name: "{rpz_log}"`). `unbound-checkconf`, `systemctl restart unbound`, then from `m1`
   `dig {blocked}` (`NXDOMAIN`) and `dig www.{partner}` (still served);
   `journalctl -u unbound | grep rpz`.
""",
    """
**Indice 1.** La zone locale par défaut à lever selon le réseau est à la fin de la section @@ref:localzones@@, la
clause `stub-zone:` dans la section @@ref:stub@@, la clause `rpz:`, le module à ajouter et un exemple
de zone RPZ dans la section @@ref:rpz@@.
""": """
**Hint 1.** The default local zone to lift for each network is at the end of section @@ref:localzones@@, the
`stub-zone:` clause in section @@ref:stub@@, the `rpz:` clause, the module to add and an example of
RPZ zone in section @@ref:rpz@@.
""",
    """
**Indice 2.**

- `NXDOMAIN` avec `SOA localhost. nobody.invalid.` : c'est unbound lui-même qui répond. La zone à
  lever est celle que montre `unbound-control list_local_zones`, plus large que `{partner_reverse}` :
  pour cette dernière, `unbound-checkconf` avertit `there is no such default local-zone`.
- Les clauses `stub-zone:` et `rpz:` sont au même niveau que `server:`, alors que `local-zone` et
  `module-config` vont **dans** `server:`. `unbound-control list_stubs` doit montrer
  `{internal_zone}.`.
- Dans le fichier RPZ, `{blocked}` s'écrit **sans** point final : le nom est relatif à l'origine de la
  zone. Un oubli fréquent : `RPZ requires the respip module`. Le blocage n'apparaît dans le journal
  qu'après une requête bloquée.
""": """
**Hint 2.**

- `NXDOMAIN` with `SOA localhost. nobody.invalid.`: unbound itself is answering. The zone to lift is
  the one that `unbound-control list_local_zones` shows, wider than `{partner_reverse}`: for the latter,
  `unbound-checkconf` warns `there is no such default local-zone`.
- The `stub-zone:` and `rpz:` clauses are at the same level as `server:`, while `local-zone` and
  `module-config` go **inside** `server:`. `unbound-control list_stubs` must show `{internal_zone}.`.
- In the RPZ file, `{blocked}` is written **without** a final dot: the name is relative to the origin
  of the zone. A frequent omission: `RPZ requires the respip module`. The blocking appears in the log
  only after a blocked query.
""",
    """
**Indice 3.** Sur `resolver`, `{unbound_conf}` en entier, avec les options de la première question :

```
{conf}```

et `{rpz_file}` :

```
{rpz}```

puis `unbound-checkconf`, `systemctl restart unbound`, et `dig {blocked}` depuis `m1`.
""": """
**Hint 3.** On `resolver`, the whole of `{unbound_conf}`, with the options of the first question:

```
{conf}```

and `{rpz_file}`:

```
{rpz}```

then `unbound-checkconf`, `systemctl restart unbound`, and `dig {blocked}` from `m1`.
""",
    """
**Solution.** Avant la correction, `dig -x` répond `NXDOMAIN` avec `SOA localhost. nobody.invalid.` :
c'est la *default local zone* `{default_rev}` d'unbound. Avant la `stub-zone`, la racine répond
`NXDOMAIN` pour `{internal_zone}` (le TLD `{internal_tld}` n'existe pas). La configuration complète,
`{unbound_conf}` :

```
{conf}```

et la zone RPZ `{rpz_file}` :

```
{rpz}```

puis `unbound-checkconf` et `systemctl restart unbound`.

Le journal dit `rpz: applied [{rpz_log}] {blocked}. rpz-nxdomain …`. Évaluation depuis la sonde de
`net1` : `www.{partner}` = `{partner_www}` et le `NS` de `.` (`ns.root.` : un résolveur qui transfère
tout à `tld` répond `SERVFAIL`), `REFUSED` depuis celle de `net2`, TTL décroissant entre deux requêtes
à une seconde d'intervalle, `NXDOMAIN` avec le `SOA` en `AUTHORITY`, le `PTR` de `{partner_host}`,
`{internal_name}` = `{internal_ip}`, `{blocked}` en `NXDOMAIN` alors que `tld` le sert, `sub.{blocked}`
bloqué lui aussi (sans le `SOA` de `{partner}`), et la ligne de journal.
""": """
**Solution.** Before the fix, `dig -x` answers `NXDOMAIN` with `SOA localhost. nobody.invalid.`:
this is unbound's *default local zone* `{default_rev}`. Before the `stub-zone`, the root answers
`NXDOMAIN` for `{internal_zone}` (the TLD `{internal_tld}` does not exist). The complete
configuration, `{unbound_conf}`:

```
{conf}```

and the RPZ zone `{rpz_file}`:

```
{rpz}```

then `unbound-checkconf` and `systemctl restart unbound`.

The log says `rpz: applied [{rpz_log}] {blocked}. rpz-nxdomain …`. Grading from the probe of
`net1`: `www.{partner}` = `{partner_www}` and the `NS` of `.` (`ns.root.`: a resolver that forwards
everything to `tld` answers `SERVFAIL`), `REFUSED` from the one of `net2`, a decreasing TTL between two
queries one second apart, `NXDOMAIN` with the `SOA` in `AUTHORITY`, the `PTR` of `{partner_host}`,
`{internal_name}` = `{internal_ip}`, `{blocked}` as `NXDOMAIN` while `tld` serves it, `sub.{blocked}`
blocked too (without the `SOA` of `{partner}`), and the log line.
""",
    "unbound tourne sur resolver et écoute le port 53": "unbound runs on resolver and listens on port 53",
    "le résolveur résout www.{partner} par la racine privée": "the resolver resolves www.{partner} through the private root",
    "les requêtes venant de net2 sont refusées (REFUSED), net1 est servi": "queries coming from net2 are refused (REFUSED), net1 is served",
    "une réponse servie depuis le cache porte un TTL décrémenté": "an answer served from the cache carries a decremented TTL",
    "un nom inexistant donne NXDOMAIN avec le SOA de la zone en AUTHORITY": "a non-existent name gives NXDOMAIN with the SOA of the zone in AUTHORITY",
    "durée du cache négatif": "duration of the negative cache",
    "le résolveur résout l'inverse du réseau privé du partenaire "
                                              "(zone locale par défaut levée)": "the resolver resolves the reverse of the partner's private network (default local zone lifted)",
    "le résolveur résout la zone interne {zone} (stub-zone vers intra)": "the resolver resolves the internal zone {zone} (stub-zone to intra)",
    "{blocked} et ses sous-domaines sont bloqués par la RPZ du résolveur": "{blocked} and its subdomains are blocked by the RPZ of the resolver",
    "le journal d'unbound trace le blocage (rpz-log)": "unbound's log records the blocking (rpz-log)",
    "Partie 2 — La zone du site, sa zone inverse et sa délégation": "Part 2 — The site's zone, its reverse zone and its delegation",
    "Les zones de ns1": "The zones of ns1",
    """
Sections @@ref:bind@@ et @@ref:reverse@@. Sur **`ns1`** (`{ns1_ip}`) :

1. Déclarez la zone `{domain}` dans `{named_local}` (`type primary; file "{zone_file}";`) et
   écrivez `{zone_file}` : `SOA` (`ns1.{domain}.`, `hostmaster.{domain}.`, un serial,
   `3600 900 604800 300`), un seul `NS` → `ns1.{domain}.`, puis :

| nom | type | valeur |
|-----|------|--------|
| `ns1` | A | `{ns1_ip}` |
| `www` | A | `{www}` |
| `mail` | A | `{mail}` |
| `@` | MX | `10 mail.{domain}.` |
| `@` | TXT | `"{txt}"` |
| `{alias}` | CNAME | `www.{domain}.` |
| `{srv}` | SRV | `10 0 {port} mail.{domain}.` |

2. Déclarez aussi la zone inverse de `net1`, **`{rev}`** (fichier `{rev_file}`), avec le même `NS` et
   les `PTR` : `{l_ns1}` → `ns1.{domain}.`, `{l_resolver}` → `dns.{domain}.`, `{l_m1}` → `m1.{domain}.`.
3. `named-checkconf`, `named-checkzone {domain} {zone_file}`, `systemctl restart named`, puis
   `dig @{ns1_ip} {domain} SOA` depuis `m1` (drapeau `aa`).
""": """
Sections @@ref:bind@@ and @@ref:reverse@@. On **`ns1`** (`{ns1_ip}`):

1. Declare the zone `{domain}` in `{named_local}` (`type primary; file "{zone_file}";`) and
   write `{zone_file}`: `SOA` (`ns1.{domain}.`, `hostmaster.{domain}.`, a serial,
   `3600 900 604800 300`), a single `NS` → `ns1.{domain}.`, then:

| name | type | value |
|-----|------|--------|
| `ns1` | A | `{ns1_ip}` |
| `www` | A | `{www}` |
| `mail` | A | `{mail}` |
| `@` | MX | `10 mail.{domain}.` |
| `@` | TXT | `"{txt}"` |
| `{alias}` | CNAME | `www.{domain}.` |
| `{srv}` | SRV | `10 0 {port} mail.{domain}.` |

2. Also declare the reverse zone of `net1`, **`{rev}`** (file `{rev_file}`), with the same `NS` and
   the `PTR` records: `{l_ns1}` → `ns1.{domain}.`, `{l_resolver}` → `dns.{domain}.`, `{l_m1}` → `m1.{domain}.`.
3. `named-checkconf`, `named-checkzone {domain} {zone_file}`, `systemctl restart named`, then
   `dig @{ns1_ip} {domain} SOA` from `m1` (`aa` flag).
""",
    """
**Indice 1.** La déclaration d'une zone, un fichier de zone complet et le répertoire où le mettre sont dans la section
@@ref:bind@@, le nom d'une zone inverse et ses `PTR` dans la section @@ref:reverse@@.
""": """
**Hint 1.** The declaration of a zone, a complete zone file and the directory where to put it are in section
@@ref:bind@@, the name of a reverse zone and its `PTR` records in section @@ref:reverse@@.
""",
    """
**Indice 2.**

- Le point final : `mail.{domain}` sans point devient `mail.{domain}.{domain}.`. Vérifiez les valeurs du
  `MX`, du `CNAME`, du `SRV` et des `PTR` avec `dig @{ns1_ip}` : la réponse montre le nom complet.
- `named-checkconf` ne lit pas les fichiers de zone ; `named-checkconf -z` les charge tous et nomme la
  ligne fautive. Dans le journal, une zone chargée donne `loaded serial`.
- `SERVFAIL` : la zone est déclarée mais n'est pas chargée (`journalctl -u named`). `REFUSED` : le nom
  demandé n'est dans aucune zone déclarée (faute de frappe dans `zone "…"`).
- `named` doit pouvoir lire les fichiers de `{zone_dir}` : `ls -l`.
""": """
**Hint 2.**

- The final dot: `mail.{domain}` without a dot becomes `mail.{domain}.{domain}.`. Check the values of
  the `MX`, the `CNAME`, the `SRV` and the `PTR` records with `dig @{ns1_ip}`: the answer shows the full
  name.
- `named-checkconf` does not read the zone files; `named-checkconf -z` loads them all and names the
  faulty line. In the log, a loaded zone gives `loaded serial`.
- `SERVFAIL`: the zone is declared but not loaded (`journalctl -u named`). `REFUSED`: the name queried
  is in no declared zone (a typing mistake in `zone "…"`).
- `named` must be able to read the files of `{zone_dir}`: `ls -l`.
""",
    """
**Indice 3.** Sur `ns1`, dans `{named_local}` :

```
{conf}```

dans `{zone_file}` :

```
{zone}```

et dans `{rev_file}` :

```
{rev_zone}```

puis `named-checkconf -z` et `systemctl restart named`.
""": """
**Hint 3.** On `ns1`, in `{named_local}`:

```
{conf}```

in `{zone_file}`:

```
{zone}```

and in `{rev_file}`:

```
{rev_zone}```

then `named-checkconf -z` and `systemctl restart named`.
""",
    """
**Solution.** `{named_local}` :

```
{conf}```

`{zone_file}` :

```
{zone}```

`{rev_file}` :

```
{rev_zone}```

puis `named-checkconf -z` et `systemctl restart named`.
""": """
**Solution.** `{named_local}`:

```
{conf}```

`{zone_file}`:

```
{zone}```

`{rev_file}`:

```
{rev_zone}```

then `named-checkconf -z` and `systemctl restart named`.
""",
    "Enregistrer la délégation chez le registre": "Registering the delegation at the registry",
    """
Section @@ref:delegation@@.

1. Avec `nsupdate` et la clé `{key_registry}` (tableau de l'*Organisation du TP*), transmettez au
   registre (`tld`, `{tld_ip}`, zone `{tld}.`) le `NS` de `{domain}.` et la colle `A` de
   `ns1.{domain}.` (TTL 300). Essayez aussi d'ajouter un `TXT` dans `{tld}.` avec cette clé.
2. Vérifiez avec `dig +norecurse @{tld_ip} {domain} NS` (renvoi, colle), puis depuis `m2` :
   `dig www.{domain}`, `dig +trace www.{domain}`, `dig -x {ns1_ip}`.
""": """
Section @@ref:delegation@@.

1. With `nsupdate` and the key `{key_registry}` (table of *How the lab works*), send the registry
   (`tld`, `{tld_ip}`, zone `{tld}.`) the `NS` of `{domain}.` and the `A` glue of
   `ns1.{domain}.` (TTL 300). Also try to add a `TXT` to `{tld}.` with this key.
2. Check with `dig +norecurse @{tld_ip} {domain} NS` (referral, glue), then from `m2`:
   `dig www.{domain}`, `dig +trace www.{domain}`, `dig -x {ns1_ip}`.
""",
    """
**Indice 1.** Un dialogue `nsupdate` complet avec un registre, et la même chose en une ligne, sont dans la section
@@ref:delegation@@ ; le secret de la clé est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** A complete `nsupdate` dialogue with a registry, and the same on one line, are in section
@@ref:delegation@@; the secret of the key is in the table of the values of your instance.
""",
    """
**Indice 2.**

- La zone à modifier est celle du **parent**, `{tld}.`, chez `{tld_ip}`. Avec `zone {domain}`, le registre
  répond `update failed: NOTAUTH` : il ne sert pas cette zone.
- Rien n'est transmis avant `send` ; ensuite, `nsupdate` reste muet quand la mise à jour est acceptée.
- Un enregistrement faux déjà envoyé reste publié à côté du bon : retirez-le par `update delete`.
- Si `m2` a demandé `www.{domain}` trop tôt, son résolveur garde la réponse négative une minute :
  interrogez le registre directement, ou patientez.
""": """
**Hint 2.**

- The zone to change is the one of the **parent**, `{tld}.`, at `{tld_ip}`. With `zone {domain}`, the
  registry answers `update failed: NOTAUTH`: it does not serve that zone.
- Nothing is sent before `send`; then `nsupdate` prints nothing when the update is accepted.
- A wrong record already sent stays published beside the good one: remove it with `update delete`.
- If `m2` asked for `www.{domain}` too early, its resolver keeps the negative answer for one minute:
  query the registry directly, or wait.
""",
    """
**Indice 3.** Sur `m1`, en une ligne (les deux `update delete` effacent un essai précédent) :

```
{cmd}
```
""": """
**Hint 3.** On `m1`, on one line (the two `update delete` erase a previous attempt):

```
{cmd}
```
""",
    """
**Solution.**

```
{cmd}
```

Un `TXT` dans `{tld}.` est refusé (`update failed: REFUSED`) : la politique du registre n'accorde que
`NS` et `A` sous `{domain}`. Évaluation : `aa` et `SOA` de `ns1`, son `NS`, les sept
enregistrements, le `SOA` de la zone inverse, le renvoi et la colle publiés par le registre, puis
`www.{domain}` et les trois `PTR` résolus par les résolveurs des sondes (racine → `{tld}` → `ns1`).
""": """
**Solution.**

```
{cmd}
```

A `TXT` in `{tld}.` is refused (`update failed: REFUSED`): the registry's policy grants only
`NS` and `A` under `{domain}`. Grading: `aa` and `SOA` of `ns1`, its `NS`, the seven
records, the `SOA` of the reverse zone, the referral and the glue published by the registry, then
`www.{domain}` and the three `PTR` records resolved by the resolvers of the probes (root → `{tld}` → `ns1`).
""",
    "named tourne sur ns1 et écoute le port 53": "named runs on ns1 and listens on port 53",
    "ns1 fait autorité (aa) sur {domain}, SOA avec ns1 pour primaire": "ns1 is authoritative (aa) for {domain}, SOA with ns1 as primary",
    "le NS de la zone est ns1": "the NS of the zone is ns1",
    "enregistrements www, mail et MX, TXT, CNAME et SRV": "www, mail and MX, TXT, CNAME and SRV records",
    "le registre délègue {domain} à ns1": "the registry delegates {domain} to ns1",
    "le registre publie la colle de ns1.{domain}": "the registry publishes the glue of ns1.{domain}",
    "www.{domain} se résout depuis net2 par la chaîne racine → tp → ns1": "www.{domain} resolves from net2 through the chain root → tp → ns1",
    "ns1 fait autorité sur {rev}": "ns1 is authoritative for {rev}",
    "les PTR de ns1, resolver et m1 se résolvent (délégation in-addr.arpa)": "the PTR records of ns1, resolver and m1 resolve (in-addr.arpa delegation)",
    "Partie 3 — {shop} : secondaire, transferts et mises à jour dynamiques": "Part 3 — {shop}: secondary, transfers and dynamic updates",
    "Le secondaire ns4 et les transferts TSIG": "The secondary ns4 and the TSIG transfers",
    """
Sections @@ref:transfer@@ et @@ref:tsig@@. `{shop}` a deux serveurs de noms : `ns1.{shop}` = `ns3`
(`{ns3_ip}`, primaire, en service, fichier `{shop_file}`) et `ns2.{shop}` = `ns4` (`{ns4_ip}`, chez un
hébergeur, pas encore configuré). Le registre publie déjà les deux.

1. Sur `ns3`, déclarez la clé `{key_transfer}` dans `{named_local}` et limitez les transferts de
   `{shop}` à cette clé (`allow-transfer {{ key {key_transfer}; }};`). `rndc reconfig`.
2. Sur **`ns4`**, déclarez la même clé et la zone en secondaire :
   `type secondary; primaries {{ {ns3_ip} key {key_transfer}; }}; file "{shop_file}";` puis
   `systemctl restart named` et regardez `journalctl -u named` (`Transfer status: success`).
3. Depuis `m2` : `dig @{ns3_ip} {shop} AXFR` (refusé), puis
   `dig -y hmac-sha256:{key_transfer}:SECRET @{ns3_ip} {shop} AXFR` ; `dig @{ns4_ip} {shop} SOA` (`aa`,
   même serial que `ns3`).
4. Ajoutez à la main, sur `ns3`, l'enregistrement **`{hand}.{shop}` → `{hand_ip}`**, d'abord **sans**
   incrémenter le serial (`rndc reload {shop}` : que dit le journal ? `ns4` le sert-il ?), puis en
   l'incrémentant. Observez le `NOTIFY` dans les journaux des deux serveurs.
""": """
Sections @@ref:transfer@@ and @@ref:tsig@@. `{shop}` has two name servers: `ns1.{shop}` = `ns3`
(`{ns3_ip}`, primary, in service, file `{shop_file}`) and `ns2.{shop}` = `ns4` (`{ns4_ip}`, at a
hosting provider, not configured yet). The registry already publishes both.

1. On `ns3`, declare the key `{key_transfer}` in `{named_local}` and restrict the transfers of
   `{shop}` to this key (`allow-transfer {{ key {key_transfer}; }};`). `rndc reconfig`.
2. On **`ns4`**, declare the same key and the zone as a secondary:
   `type secondary; primaries {{ {ns3_ip} key {key_transfer}; }}; file "{shop_file}";` then
   `systemctl restart named` and look at `journalctl -u named` (`Transfer status: success`).
3. From `m2`: `dig @{ns3_ip} {shop} AXFR` (refused), then
   `dig -y hmac-sha256:{key_transfer}:SECRET @{ns3_ip} {shop} AXFR`; `dig @{ns4_ip} {shop} SOA` (`aa`,
   same serial as `ns3`).
4. On `ns3`, add the record **`{hand}.{shop}` → `{hand_ip}`** by hand, first **without**
   incrementing the serial (`rndc reload {shop}`: what does the log say? does `ns4` serve it?), then
   incrementing it. Observe the `NOTIFY` in the logs of both servers.
""",
    """
**Indice 1.** Les blocs `zone` du primaire et du secondaire, le serial et le `NOTIFY` sont dans la section
@@ref:transfer@@, le bloc `key` et les messages des journaux dans la section @@ref:tsig@@ ; le secret
de la clé est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** The `zone` blocks of the primary and of the secondary, the serial and the `NOTIFY` are in section
@@ref:transfer@@, the `key` block and the log messages in section @@ref:tsig@@; the secret of the key
is in the table of the values of your instance.
""",
    """
**Indice 2.**

- Le bloc `key` est au premier niveau du fichier, **hors** du bloc `zone`, avec le même nom et le même
  secret sur les deux serveurs. `named-checkconf` avant chaque rechargement.
- Le journal de `ns4` dit pourquoi un transfert échoue : `Transfer status: REFUSED`, `ns3` ne
  l'autorise pas encore ; `tsig indicates error`, la clé n'est pas la même des deux côtés. Une fois
  l'erreur corrigée, `rndc retransfer {shop}` sur `ns4` relance le transfert.
- `; Transfer failed.` est la réponse attendue à un `AXFR` sans clé. Avec la clé, la zone entière
  s'affiche, du `SOA` au `SOA`.
- `{hand}` servi par `ns3` et pas par `ns4` : comparez les serials (`dig @… {shop} SOA`). Le journal de
  `ns3` signale un serial oublié par `zone serial (…) unchanged`.
""": """
**Hint 2.**

- The `key` block is at the top level of the file, **outside** the `zone` block, with the same name and
  the same secret on both servers. `named-checkconf` before each reload.
- The log of `ns4` says why a transfer fails: `Transfer status: REFUSED`, `ns3` does not allow it yet;
  `tsig indicates error`, the key is not the same on both sides. Once the error is corrected,
  `rndc retransfer {shop}` on `ns4` starts the transfer again.
- `; Transfer failed.` is the expected answer to an `AXFR` without a key. With the key, the whole zone
  is displayed, from `SOA` to `SOA`.
- `{hand}` served by `ns3` and not by `ns4`: compare the serials (`dig @… {shop} SOA`). The log of `ns3`
  reports a forgotten serial with `zone serial (…) unchanged`.
""",
    """
**Indice 3.** Sur `ns3`, dans `{named_local}`, puis `rndc reconfig` :

```
{ns3_conf}```

Sur `ns4`, dans `{named_local}`, puis `systemctl restart named` :

```
{ns4_conf}```

Sur `ns3`, dans `{shop_file}`, remplacez le serial `{serial}` par `{next_serial}` et ajoutez la ligne :

```
{hand}  IN  A  {hand_ip}
```

puis `rndc reload {shop}`. (Si la zone est déjà dynamique : `rndc freeze {shop}` avant d'éditer, un
serial plus grand que celui du fichier, et `rndc thaw {shop}` à la place de `rndc reload`.)
""": """
**Hint 3.** On `ns3`, in `{named_local}`, then `rndc reconfig`:

```
{ns3_conf}```

On `ns4`, in `{named_local}`, then `systemctl restart named`:

```
{ns4_conf}```

On `ns3`, in `{shop_file}`, replace the serial `{serial}` with `{next_serial}` and add the line:

```
{hand}  IN  A  {hand_ip}
```

then `rndc reload {shop}`. (If the zone is already dynamic: `rndc freeze {shop}` before editing, a
serial greater than the one of the file, and `rndc thaw {shop}` instead of `rndc reload`.)
""",
    """
**Solution.** `{named_local}` de `ns3`, puis `rndc reconfig` :

```
{ns3_conf}```

`{named_local}` de `ns4`, puis `systemctl restart named` :

```
{ns4_conf}```

Dans `{shop_file}` de `ns3`, la ligne :

```
{hand}  IN  A  {hand_ip}
```

puis `rndc reload {shop}` : le journal de `ns3` dit `zone serial (N) unchanged. zone may fail to transfer
to secondaries` et `ns4` garde l'ancienne zone. Le serial `{serial}` remplacé par `{next_serial}`, un
nouveau `rndc reload {shop}` envoie le `NOTIFY`, et `ns4` sert l'enregistrement. Si la question suivante
est déjà faite, la zone est dynamique et `rndc reload` échoue (`dynamic zone`) : `rndc freeze {shop}`,
éditer, puis `rndc thaw {shop}`.
""": """
**Solution.** `{named_local}` of `ns3`, then `rndc reconfig`:

```
{ns3_conf}```

`{named_local}` of `ns4`, then `systemctl restart named`:

```
{ns4_conf}```

In `{shop_file}` of `ns3`, the line:

```
{hand}  IN  A  {hand_ip}
```

then `rndc reload {shop}`: the log of `ns3` says `zone serial (N) unchanged. zone may fail to transfer
to secondaries` and `ns4` keeps the old zone. Once the serial `{serial}` is replaced with `{next_serial}`,
another `rndc reload {shop}` sends the `NOTIFY`, and `ns4` serves the record. If the next question is
already done, the zone is dynamic and `rndc reload` fails (`dynamic zone`): `rndc freeze {shop}`, edit,
then `rndc thaw {shop}`.
""",
    "Mises à jour dynamiques de {shop}": "Dynamic updates of {shop}",
    """
Section @@ref:ddns@@.

1. Sur `ns3`, déclarez la clé `{key_ddns}` et autorisez-la à modifier `{shop}` :
   `update-policy {{ grant {key_ddns} zonesub ANY; }};` (`rndc reconfig`).
2. Depuis `m1`, ajoutez l'hôte **`{host}.{shop}` → `{host_ip}`** avec
   `nsupdate -y hmac-sha256:{key_ddns}:SECRET` (`server {ns3_ip}`, `zone {shop}`, `update add …`,
   `send`). Vérifiez sur `ns3` **et** sur `ns4`, regardez `{zone_dir}/` (journal `.jnl`) et
   `journalctl -u named` ; essayez la même mise à jour **sans** clé.
3. La zone est maintenant dynamique : pour l'éditer à la main, `rndc freeze {shop}`, éditer,
   incrémenter le serial, `rndc thaw {shop}`.
""": """
Section @@ref:ddns@@.

1. On `ns3`, declare the key `{key_ddns}` and allow it to change `{shop}`:
   `update-policy {{ grant {key_ddns} zonesub ANY; }};` (`rndc reconfig`).
2. From `m1`, add the host **`{host}.{shop}` → `{host_ip}`** with
   `nsupdate -y hmac-sha256:{key_ddns}:SECRET` (`server {ns3_ip}`, `zone {shop}`, `update add …`,
   `send`). Check on `ns3` **and** on `ns4`, look at `{zone_dir}/` (`.jnl` journal) and
   `journalctl -u named`; try the same update **without** a key.
3. The zone is now dynamic: to edit it by hand, `rndc freeze {shop}`, edit,
   increment the serial, `rndc thaw {shop}`.
""",
    """
**Indice 1.** `update-policy`, les réponses d'un serveur à une mise à jour et un `nsupdate` en une ligne sont dans la
section @@ref:ddns@@ ; le secret de la clé est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** `update-policy`, the answers of a server to an update and a one-line `nsupdate` are in section
@@ref:ddns@@; the secret of the key is in the table of the values of your instance.
""",
    """
**Indice 2.**

- `update failed: REFUSED` : requête sans clé, clé que `update-policy` ne nomme pas, `rndc reconfig`
  oublié ou zone gelée. `NOTAUTH(BADKEY)` : `ns3` ne connaît aucune clé de ce nom ; `NOTAUTH(BADSIG)` :
  le secret n'est pas le même des deux côtés.
- `update-policy` va dans le bloc `zone "{shop}"`, à côté de `allow-transfer` : les deux clés ont chacune
  leur rôle, gardez-les toutes les deux.
- La zone est à vous **et** à `named` désormais : `rndc reload {shop}` répond `'reload' failed: dynamic
  zone`. Éditez entre `rndc freeze {shop}` et `rndc thaw {shop}`, sans oublier le `thaw`.
""": """
**Hint 2.**

- `update failed: REFUSED`: a request without a key, a key that `update-policy` does not name, a
  forgotten `rndc reconfig` or a frozen zone. `NOTAUTH(BADKEY)`: `ns3` knows no key of that name;
  `NOTAUTH(BADSIG)`: the secret is not the same on both sides.
- `update-policy` goes into the `zone "{shop}"` block, beside `allow-transfer`: each of the two keys has
  its own role, keep them both.
- The zone now belongs to you **and** to `named`: `rndc reload {shop}` answers `'reload' failed: dynamic
  zone`. Edit between `rndc freeze {shop}` and `rndc thaw {shop}`, without forgetting the `thaw`.
""",
    """
**Indice 3.** Sur `ns3`, `{named_local}` en entier, avec la clé des transferts, puis `rndc reconfig` :

```
{ns3_conf}```

Sur `m1`, en une ligne :

```
{cmd}
```
""": """
**Hint 3.** On `ns3`, the whole of `{named_local}`, with the key of the transfers, then `rndc reconfig`:

```
{ns3_conf}```

On `m1`, on one line:

```
{cmd}
```
""",
    """
**Solution.** `{named_local}` de `ns3` (étape 1 des deux questions de cette partie) :

```
{ns3_conf}```

puis `rndc reconfig` et, depuis `m1` :

```
{cmd}
```

Sans clé : `update failed: REFUSED`. Évaluation : un transfert sans clé refusé aux deux sondes et avec
la clé accepté, `ns4` en `aa` avec le serial de `ns3`, un transfert réussi dans son journal, `{hand}` et
`{host}` servis par les deux serveurs ; la sonde ajoute `{probe}` `TXT "{token}"` avec la clé,
vérifie l'enregistrement sur `ns3` puis sur `ns4` (NOTIFY + IXFR), et le retire ; une mise à jour non
signée doit être refusée aux deux sondes.
""": """
**Solution.** `{named_local}` of `ns3` (step 1 of both questions of this part):

```
{ns3_conf}```

then `rndc reconfig` and, from `m1`:

```
{cmd}
```

Without a key: `update failed: REFUSED`. Grading: a transfer without a key refused to both probes and
one with the key accepted, `ns4` answering `aa` with the serial of `ns3`, a successful transfer in its
log, `{hand}` and `{host}` served by both servers; the probe adds `{probe}` `TXT "{token}"` with the key,
checks the record on `ns3` then on `ns4` (NOTIFY + IXFR), and removes it; an unsigned update must
be refused to both probes.
""",
    "un transfert signé avec la clé {key} est accepté par ns3": "a transfer signed with the key {key} is accepted by ns3",
    "un transfert de zone sans clé est refusé par ns3": "a zone transfer without a key is refused by ns3",
    "ns4 tourne et fait autorité sur {shop} avec le serial de ns3": "ns4 runs and is authoritative for {shop} with the serial of ns3",
    "le journal de ns4 montre un transfert réussi de la zone": "the log of ns4 shows a successful transfer of the zone",
    "{hand}.{shop} servi par ns3 puis propagé à ns4": "{hand}.{shop} served by ns3 then propagated to ns4",
    "une mise à jour signée avec {key} est acceptée": "an update signed with {key} is accepted",
    "une mise à jour non signée est refusée": "an unsigned update is refused",
    "la mise à jour est propagée à ns4 (NOTIFY + IXFR, serials égaux)": "the update is propagated to ns4 (NOTIFY + IXFR, equal serials)",
    "{host}.{shop} ajouté par nsupdate, sur ns3 et ns4": "{host}.{shop} added by nsupdate, on ns3 and ns4",
    "Partie 4 — Les vues de {portal}": "Part 4 — The views of {portal}",
    "Deux vues sur split": "Two views on split",
    """
Section @@ref:views@@. `{portal}` est délégué à `ns.{portal}` = `split` (`{split_ip}`). Le site veut
que `www.{portal}` vaille **`{www_int}`** pour les postes de `{net1}` et **`{www_ext}`** pour le reste
du monde, et que **`{only}.{portal}`** → `{only_ip}` n'existe que pour le site.

1. Sur `split`, écrivez dans `{named_local}` une vue `{view_int}`
   (`match-clients {{ {net1}; localhost; }};`) puis une vue `{view_ext}` (`match-clients {{ any; }};`),
   chacune avec sa zone `{portal}` : fichier `{file_int}` pour la vue interne, `{file_ext}` pour
   l'externe. Chaque fichier : `SOA`, `NS` → `ns.{portal}.`, `ns` → `{split_ip}`, puis ses données.
2. `named-checkconf` : que dit-il de la zone d'amorce de `{root_hints}` ? Videz ce fichier.
3. `systemctl restart named`, puis `dig @{split_ip} www.{portal}` et `dig @{split_ip} {only}.{portal}`
   depuis `m1` et depuis `m2`.
""": """
Section @@ref:views@@. `{portal}` is delegated to `ns.{portal}` = `split` (`{split_ip}`). The site wants
`www.{portal}` to be **`{www_int}`** for the workstations of `{net1}` and **`{www_ext}`** for the rest
of the world, and **`{only}.{portal}`** → `{only_ip}` to exist for the site only.

1. On `split`, write in `{named_local}` a view `{view_int}`
   (`match-clients {{ {net1}; localhost; }};`) then a view `{view_ext}` (`match-clients {{ any; }};`),
   each with its zone `{portal}`: file `{file_int}` for the internal view, `{file_ext}` for
   the external one. Each file: `SOA`, `NS` → `ns.{portal}.`, `ns` → `{split_ip}`, then its data.
2. `named-checkconf`: what does it say about the hint zone of `{root_hints}`? Empty that file.
3. `systemctl restart named`, then `dig @{split_ip} www.{portal}` and `dig @{split_ip} {only}.{portal}`
   from `m1` and from `m2`.
""",
    """
**Indice 1.** Deux vues complètes, l'ordre dans lequel elles sont examinées et le cas de la zone d'amorce sont dans la
section @@ref:views@@ ; la forme d'un fichier de zone est dans la section @@ref:bind@@.
""": """
**Hint 1.** Two complete views, the order in which they are examined and the case of the hint zone are in section
@@ref:views@@; the form of a zone file is in section @@ref:bind@@.
""",
    """
**Indice 2.**

- `when using 'view' statements, all zones must be in views` : il reste une zone hors des vues, celle de
  `{root_hints}`. Videz le fichier, mais ne le supprimez pas : `named.conf` l'inclut.
- `m1` reçoit l'adresse publique : la vue `{view_int}` doit être la **première**, et son `match-clients`
  contenir le réseau du site.
- Une zone `{portal}` par vue, et un fichier par zone. `named-checkconf -z` les charge les deux ;
  `SERVFAIL` depuis une seule des deux machines : c'est le fichier de cette vue qui est faux.
""": """
**Hint 2.**

- `when using 'view' statements, all zones must be in views`: one zone is left outside the views, the one
  of `{root_hints}`. Empty the file, but do not delete it: `named.conf` includes it.
- `m1` gets the public address: the view `{view_int}` must be the **first** one, and its `match-clients`
  must hold the network of the site.
- One zone `{portal}` per view, and one file per zone. `named-checkconf -z` loads both of them;
  `SERVFAIL` from only one of the two machines: the file of that view is the wrong one.
""",
    """
**Indice 3.** Sur `split`, dans `{named_local}` :

```
{conf}```

dans `{file_int}` :

```
{zone_int}```

dans `{file_ext}` :

```
{zone_ext}```

puis :

```
truncate -s 0 {root_hints}
named-checkconf -z
systemctl restart named
```
""": """
**Hint 3.** On `split`, in `{named_local}`:

```
{conf}```

in `{file_int}`:

```
{zone_int}```

in `{file_ext}`:

```
{zone_ext}```

then:

```
truncate -s 0 {root_hints}
named-checkconf -z
systemctl restart named
```
""",
    """
**Solution.** `{named_local}` :

```
{conf}```

`{file_int}` :

```
{zone_int}```

`{file_ext}` :

```
{zone_ext}```

et `{root_hints}` vidé, puis `systemctl restart named`. Évaluation : la sonde de `net1` reçoit
`{www_int}` et `{only}`, celle de `net2` `{www_ext}` et `NXDOMAIN`, directement et par leurs résolveurs.
""": """
**Solution.** `{named_local}`:

```
{conf}```

`{file_int}`:

```
{zone_int}```

`{file_ext}`:

```
{zone_ext}```

and `{root_hints}` emptied, then `systemctl restart named`. Grading: the probe of `net1` gets
`{www_int}` and `{only}`, the one of `net2` gets `{www_ext}` and `NXDOMAIN`, directly and through their
resolvers.
""",
    "named tourne sur split et écoute le port 53": "named runs on split and listens on port 53",
    "depuis net1, split répond {ip} pour www.{portal}": "from net1, split answers {ip} for www.{portal}",
    "depuis net2, split répond {ip} pour www.{portal}": "from net2, split answers {ip} for www.{portal}",
    "{only}.{portal} n'existe que pour net1": "{only}.{portal} exists for net1 only",
    "chaque résolveur reçoit l'adresse de sa vue par la délégation": "each resolver gets the address of its view through the delegation",
    "Partie 5 — Dépannage de {oldsite}": "Part 5 — Troubleshooting {oldsite}",
    "Réparer legacy": "Repairing legacy",
    """
Section @@ref:diagnosis@@. `legacy` (`{legacy_ip}`) est l'ancien serveur de `{oldsite}`, et plus
personne ne résout ce domaine. Ce qu'il doit servir :

| nom | type | valeur |
|-----|------|--------|
| `{oldsite}` | NS | `ns.{oldsite}.` (un seul serveur) |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

Son ancien administrateur a laissé **trois erreurs** : une qui empêche la zone de se charger, une
qui empêche le serveur de répondre aux autres machines, une dans les données ou dans la délégation
publiée par le registre. Trouvez-les et corrigez-les (le fichier de zone est `{file}` ; la clé
`{key}` permet de corriger la délégation chez le registre).

Pistes : `journalctl -u named`, `named-checkconf -z`, `named-checkzone`, `rndc zonestatus {oldsite}`,
`ls -l {zone_dir}`, `ss -ulnp`, `dig @127.0.0.1` sur `legacy`, puis `dig @{legacy_ip}` depuis `m2`,
`dig +norecurse @{tld_ip} {oldsite} NS`, `dig +trace www.{oldsite}` depuis `m2`.
""": """
Section @@ref:diagnosis@@. `legacy` (`{legacy_ip}`) is the old server of `{oldsite}`, and nobody
resolves that domain any more. What it must serve:

| name | type | value |
|-----|------|--------|
| `{oldsite}` | NS | `ns.{oldsite}.` (a single server) |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

Its former administrator left **three errors**: one that prevents the zone from loading, one
that prevents the server from answering the other machines, one in the data or in the delegation
published by the registry. Find them and fix them (the zone file is `{file}`; the key
`{key}` lets you fix the delegation at the registry).

Hints: `journalctl -u named`, `named-checkconf -z`, `named-checkzone`, `rndc zonestatus {oldsite}`,
`ls -l {zone_dir}`, `ss -ulnp`, `dig @127.0.0.1` on `legacy`, then `dig @{legacy_ip}` from `m2`,
`dig +norecurse @{tld_ip} {oldsite} NS`, `dig +trace www.{oldsite}` from `m2`.
""",
    """
**Indice 1.** La méthode, étape par étape, et les pannes classiques sont dans la section @@ref:diagnosis@@. Sur
`legacy`, trois fichiers à lire : `{options}`, `{named_local}` et le fichier de zone (sections
@@ref:bind@@ pour leur forme, @@ref:delegation@@ pour ce que publie le registre).
""": """
**Hint 1.** The method, step by step, and the classic failures are in section @@ref:diagnosis@@. On `legacy`, three
files to read: `{options}`, `{named_local}` and the zone file (sections @@ref:bind@@ for their form,
@@ref:delegation@@ for what the registry publishes).
""",
    """
**Indice 2.** Une erreur en cache une autre : cherchez-les dans cet ordre.

- **Chargement**, sur `legacy` : `dig @127.0.0.1 {oldsite} SOA` répond `SERVFAIL` tant que la zone n'est
  pas chargée ; la ligne de `journalctl -u named` qui nomme `{oldsite}` dit pourquoi. Si
  `named-checkzone` lancé par root ne trouve rien, comparez les droits du fichier à l'utilisateur
  `bind`.
- **Service**, depuis `m2`, une fois la zone chargée : `dig @{legacy_ip} {oldsite} SOA` donne `REFUSED`
  si un `allow-query` écarte `m2`, et `connection refused` si `named` n'écoute pas sur cette adresse
  (`ss -ulnp`).
- **Données** : le `MX` que sert `legacy`, puis la colle que publie le registre
  (`dig +norecurse @{tld_ip} {oldsite} NS`), comparés au tableau. Un nom répété deux fois dans une
  réponse est un point final oublié.
""": """
**Hint 2.** One error hides another: look for them in this order.

- **Loading**, on `legacy`: `dig @127.0.0.1 {oldsite} SOA` answers `SERVFAIL` as long as the zone is not
  loaded; the line of `journalctl -u named` that names `{oldsite}` says why. If `named-checkzone` run by
  root finds nothing, compare the permissions of the file with the user `bind`.
- **Service**, from `m2`, once the zone is loaded: `dig @{legacy_ip} {oldsite} SOA` gives `REFUSED` if an
  `allow-query` leaves `m2` out, and `connection refused` if `named` does not listen on that address
  (`ss -ulnp`).
- **Data**: the `MX` that `legacy` serves, then the glue that the registry publishes
  (`dig +norecurse @{tld_ip} {oldsite} NS`), compared with the table. A name repeated twice in an answer
  is a forgotten final dot.
""",
    """
**Indice 3.** Sur `legacy`, comparez chaque fichier à ce qu'il doit être :

- dans `{options}` : `listen-on {{ any; }};` ;
- dans `{named_local}`, le bloc de la zone n'a que `type` et `file` : pas d'`allow-query` ;
- `{file}`, sans autre ligne que celles-ci :

```
{zone}```

puis, le fichier de zone rendu à `bind` :

```
chown bind:bind {file}
chmod 644 {file}
named-checkconf -z
systemctl restart named
```

Pour la colle, sur `m1` ou `m2`, en une ligne :

```
{cmd}
```
""": """
**Hint 3.** On `legacy`, compare each file with what it must be:

- in `{options}`: `listen-on {{ any; }};`;
- in `{named_local}`, the block of the zone has only `type` and `file`: no `allow-query`;
- `{file}`, with no other line than these:

```
{zone}```

then, with the zone file given back to `bind`:

```
chown bind:bind {file}
chmod 644 {file}
named-checkconf -z
systemctl restart named
```

For the glue, on `m1` or `m2`, on one line:

```
{cmd}
```
""",
    """
**Solution.** Les erreurs de ce projet :

""": """
**Solution.** The errors of this project:

""",
    """
Une solution complète : le fichier `{file}` réécrit sans erreur (serial incrémenté), lisible par
`bind` (`chown bind:bind`, `chmod 644`), `listen-on {{ any; }};` dans `{options}`, aucun
`allow-query` dans la zone, `systemctl restart named`, et la colle corrigée :

```
{cmd}
```

Évaluation : la zone chargée (`SOA` `aa` en local sur `legacy`), servie aux autres machines (`SOA`
`aa` depuis la sonde de `net2` : la seconde vaut pour la première), `ns.{oldsite}.` pour seul `NS`, et `www`,
le `MX` et `mail` résolus par le résolveur de cette sonde.
""": """
A complete solution: the file `{file}` rewritten without errors (serial incremented), readable by
`bind` (`chown bind:bind`, `chmod 644`), `listen-on {{ any; }};` in `{options}`, no
`allow-query` in the zone, `systemctl restart named`, and the glue fixed:

```
{cmd}
```

Grading: the zone loaded (`SOA` `aa` locally on `legacy`), served to the other machines (`SOA`
`aa` from the probe of `net2`: the second one counts for the first), `ns.{oldsite}.` as the only `NS`, and
`www`, the `MX` and `mail` resolved by the resolver of that probe.
""",
    "la zone {oldsite} se charge sur legacy": "the zone {oldsite} loads on legacy",
    "legacy répond aux autres machines pour {oldsite}": "legacy answers the other machines for {oldsite}",
    "www, le MX et mail de {oldsite} se résolvent depuis net2, et la zone n'a qu'un NS": "www, the MX and mail of {oldsite} resolve from net2, and the zone has a single NS",
    "Bonus — Une sous-délégation": "Bonus — A sub-delegation",
    "Déléguer {child} à ns7": "Delegating {child} to ns7",
    """
Section @@ref:subdelegation@@. `{branch}` est servie par `ns6` (`{ns6_ip}`, fichier `{branch_file}`).
L'équipe `{child}` veut son propre serveur, `ns7` (`{ns7_ip}`).

1. Sur `ns7`, créez la zone **`{child}`** : `SOA`, `NS` → `ns.{child}.`, `ns` → `{ns7_ip}`,
   `www` → `{www}`, puis `systemctl restart named`.
2. Sur `ns6`, déléguez `{child}` à `ns.{child}` dans le fichier de `{branch}` (le `NS` et la colle),
   incrémentez le serial, `rndc reload {branch}`.
3. Depuis `m2` : `dig +norecurse @{ns6_ip} www.{child}` (un renvoi), `dig +trace www.{child}`.
""": """
Section @@ref:subdelegation@@. `{branch}` is served by `ns6` (`{ns6_ip}`, file `{branch_file}`).
The `{child}` team wants its own server, `ns7` (`{ns7_ip}`).

1. On `ns7`, create the zone **`{child}`**: `SOA`, `NS` → `ns.{child}.`, `ns` → `{ns7_ip}`,
   `www` → `{www}`, then `systemctl restart named`.
2. On `ns6`, delegate `{child}` to `ns.{child}` in the file of `{branch}` (the `NS` and the glue),
   increment the serial, `rndc reload {branch}`.
3. From `m2`: `dig +norecurse @{ns6_ip} www.{child}` (a referral), `dig +trace www.{child}`.
""",
    """
**Indice 1.** Les deux lignes à ajouter dans la zone parente, et ce que répond alors le parent, sont dans la section
@@ref:subdelegation@@ ; la déclaration et le fichier d'une zone, dans la section @@ref:bind@@.
""": """
**Hint 1.** The two lines to add to the parent zone, and what the parent then answers, are in section
@@ref:subdelegation@@; the declaration and the file of a zone, in section @@ref:bind@@.
""",
    """
**Indice 2.**

- Commencez par `ns7` et vérifiez-le seul : `dig @{ns7_ip} {child} SOA` doit répondre avec `aa`.
- Dans le fichier de `{branch}`, `{label}` et `ns.{label}` sans point final sont relatifs à la zone : c'est
  ce qu'il faut à gauche. À droite du `NS`, le nom complet avec son point.
- `dig +norecurse @{ns6_ip} www.{child}` : `NXDOMAIN` avec `aa`, `ns6` n'a pas relu son fichier ou la
  délégation y manque ; un renvoi sans `ADDITIONAL`, c'est la colle qui manque.
- Le résolveur de `m2` garde une minute en cache un nom demandé avant que la délégation existe.
""": """
**Hint 2.**

- Start with `ns7` and check it alone: `dig @{ns7_ip} {child} SOA` must answer with `aa`.
- In the file of `{branch}`, `{label}` and `ns.{label}` without a final dot are relative to the zone: this
  is what you need on the left. On the right of the `NS`, the full name with its dot.
- `dig +norecurse @{ns6_ip} www.{child}`: `NXDOMAIN` with `aa`, `ns6` has not read its file again or the
  delegation is missing from it; a referral without `ADDITIONAL`, the glue is missing.
- The resolver of `m2` keeps in its cache for one minute a name queried before the delegation exists.
""",
    """
**Indice 3.** Sur `ns7`, dans `{named_local}` :

```
{conf}```

et dans `{child_file}`, puis `systemctl restart named` :

```
{child_zone}```

Sur `ns6`, dans `{branch_file}`, remplacez le serial `{serial}` par `{next_serial}` et ajoutez :

```
{label}     IN  NS  ns.{child}.
ns.{label}  IN  A   {ns7_ip}
```

puis `rndc reload {branch}`.
""": """
**Hint 3.** On `ns7`, in `{named_local}`:

```
{conf}```

and in `{child_file}`, then `systemctl restart named`:

```
{child_zone}```

On `ns6`, in `{branch_file}`, replace the serial `{serial}` with `{next_serial}` and add:

```
{label}     IN  NS  ns.{child}.
ns.{label}  IN  A   {ns7_ip}
```

then `rndc reload {branch}`.
""",
    """
**Solution.** Sur `ns7`, `{named_local}` : `zone "{child}" {{ type primary; file "{child_file}"; }};` et
`{child_file}` :

```
{child_zone}```

puis `systemctl restart named`. Sur `ns6`, à ajouter dans `{branch_file}` (serial incrémenté) :

```
{label}       IN  NS  ns.{child}.
ns.{label}    IN  A   {ns7_ip}
```

puis `rndc reload {branch}`. Évaluation : `ns7` en `aa` sur `{child}`, le renvoi de `ns6` avec la
colle, et `www.{child}` résolu depuis `net2`.
""": """
**Solution.** On `ns7`, `{named_local}`: `zone "{child}" {{ type primary; file "{child_file}"; }};` and
`{child_file}`:

```
{child_zone}```

then `systemctl restart named`. On `ns6`, to add to `{branch_file}` (serial incremented):

```
{label}       IN  NS  ns.{child}.
ns.{label}    IN  A   {ns7_ip}
```

then `rndc reload {branch}`. Grading: `ns7` answering `aa` for `{child}`, the referral of `ns6` with the
glue, and `www.{child}` resolved from `net2`.
""",
    "ns7 fait autorité sur {child}": "ns7 is authoritative for {child}",
    "ns6 renvoie vers ns.{child} avec la colle": "ns6 refers to ns.{child} with the glue",
    "www.{child} se résout depuis net2": "www.{child} resolves from net2",
    "- `cname_conflict` : `www` porte à la fois un `A` et un `CNAME` (*CNAME and other "
                             "data* : la zone ne se charge pas) ; supprimer le `CNAME`.": "- `cname_conflict`: `www` carries both an `A` and a `CNAME` (*CNAME and other data*: the zone does not load); delete the `CNAME`.",
    "- `file_perm` : `{file}` appartient à `root` en mode 600 (*permission denied* : la zone "
                        "ne se charge pas, alors que `named-checkzone` lancé par root la lit) ; "
                        "`chown bind:bind`, `chmod 644`.": "- `file_perm`: `{file}` belongs to `root` with mode 600 (*permission denied*: the zone does not load, although `named-checkzone` run by root reads it); `chown bind:bind`, `chmod 644`.",
    "- `ns_no_address` : un second `NS` `ns2.{oldsite}.` sans adresse (*NS has no address "
                            "records* : la zone ne se charge pas) ; le supprimer.": "- `ns_no_address`: a second `NS` `ns2.{oldsite}.` without an address (*NS has no address records*: the zone does not load); delete it.",
    "- `listen_local` : `listen-on {{ 127.0.0.1; }};` dans `{options}` : `named` ne répond "
                           "qu'à lui-même ; `listen-on {{ any; }};`.": "- `listen_local`: `listen-on {{ 127.0.0.1; }};` in `{options}`: `named` answers only itself; `listen-on {{ any; }};`.",
    "- `allow_query_local` : `allow-query {{ localhost; }};` dans la zone : les autres "
                                "machines reçoivent `REFUSED` ; le retirer.": "- `allow_query_local`: `allow-query {{ localhost; }};` in the zone: the other machines get `REFUSED`; remove it.",
    "- `missing_dot` : le `MX` vaut `10 mail.{oldsite}` sans point final, soit "
                          "`mail.{oldsite}.{oldsite}.` ; ajouter le point.": "- `missing_dot`: the `MX` is `10 mail.{oldsite}` without a trailing dot, i.e. `mail.{oldsite}.{oldsite}.`; add the dot.",
    "- `wrong_glue` : le registre publie la colle `ns.{oldsite}` → `{wrong}` (l'adresse de "
                         "`m2`) : les résolveurs interrogent `m2` ; corriger avec la clé `{key}`.": "- `wrong_glue`: the registry publishes the glue `ns.{oldsite}` → `{wrong}` (the address of `m2`): the resolvers query `m2`; fix it with the key `{key}`.",
}}
