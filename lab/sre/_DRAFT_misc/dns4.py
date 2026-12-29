"""DNS 4: encrypted DNS. DoT and DoH served by unbound with a certificate of the lab's CA, the encrypted clients
(stubby, systemd-resolved, Firefox) of a resolver that serves nothing in clear, a resolver that forwards over TLS,
zone transfers over TLS (XoT) between two BIND 9.20 servers, the troubleshooting of a broken DoT / DoH resolver and,
as a bonus, the pinning of a server's public key.

Sequel of ``dns2.py`` (resolver, zones, delegation, TSIG transfers) and of the TLS lab (a CA, a CSR, the signature,
the subjectAltName).  No DNSSEC (``dns3.py``): every zone is unsigned.

The lab is closed, as dns2: a private root ``.`` on ``root`` and the TLD ``tp.`` on ``tld`` (which also serves
``partner.tp``, ``isp.tp``, ``example.tp`` and the zone of the broken resolver's name).  ``net1`` is the site
(``m1``, ``m3``, ``resolver``, ``ns3``), ``net2`` "the Internet" (``root``, ``tld``, ``isp``, ``branch``, ``ns4``,
``oldres``, ``m2``), ``r1`` routes between them.  ``isp`` (no terminal) is the access provider's resolver
``<word><NN>.isp.tp``: it serves only DoT (853) and DoH (443, a drawn path) on its address, so a client that does
not encrypt gets nothing from it.  The lab's CA ``ca.tp`` is drawn in ``Data`` (``lib/tls.py``), with the ISP's
certificate and the faulty material of part 5; the students issue the other certificates with openssl and the CA's
key given on the machine of the part.  Two hidden probes ``h1`` (net1) and ``h2`` (net2) run the evaluation
(kdig with the CA and the expected name); each runs a reference unbound on the private root (``m2`` uses the one
of ``h2``).

Parts, each on its own machines (an untouched project scores 0, each solve state alone gives its part):

1. DoT and DoH on the site resolver ``resolver`` (given a working plain unbound): a certificate for the drawn
   name ``dns<NN>.example.tp`` (SAN name + address) signed by the CA, the interfaces @853 / @443 (13);
2. encrypted clients of the ISP: stubby on ``m1`` (resolv.conf at 127.0.0.1), systemd-resolved on ``m3``
   (DoT to ``ip#name``, the CA in the system store, resolv.conf at 127.0.0.53), Firefox's DoH policy on ``m1`` (11);
3. ``branch`` (given an unbound that forwards "." to the ISP in clear: broken) forwards over TLS (5);
4. XoT for ``shop.tp`` between ``ns3`` (primary, a certificate for ``ns1.shop.tp``) and ``ns4`` (secondary, strict
   TLS), given working TSIG transfers over TCP 53, then a drawn record that must reach ``ns4`` over TLS (13);
5. ``oldres``, a DoT / DoH resolver with two faults drawn per instance: one certificate fault among
   ``expired_cert``, ``wrong_san``, ``missing_intermediate``, ``key_mismatch`` (each breaks both transports) and
   one transport fault among ``tls_port``, ``wrong_endpoint`` (each breaks one) (10);
6. bonus: stubby on ``m1`` pins the SPKI of the ISP's key (+4).  The stubby elements of part 2 need ``tls_ca_file``,
   those of the bonus the pin: a configuration with both scores both, ``final`` writes it.

Grading: every point is read on the machines (no form): kdig DoT / DoH and AXFR over TLS from the probes, the
files and services of m1 / m3 / branch / ns4, the journal of ns4.

States: ``initial``; ``solve_part1`` … ``solve_part5``, ``solve_bonus`` (one part each); ``final`` (all).

Texts are French (``tr()``) with their English in ``_TRANSLATIONS['en']``, identifiers English.
"""
import json
import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from typing import Dict

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dns import (
    NAMED_LOCAL, NAMED_OPTIONS, NAMED_ROOT_HINTS, NO_HINT_ZONE, REFERENCE_ROOT_HINTS, REFERENCE_UNBOUND_CONF,
    UNBOUND_DEFAULTS, UNBOUND_IANA_ANCHOR, dig_query, forward_target, fqdn, get_firefox_doh, get_named_conf,
    get_named_journal, get_named_transfers, get_resolv_conf, get_stubby_conf, journal_events, kdig_axfr_cmd,
    kdig_query, listening_sockets, listens_on, named_zone, owner_key, parse_kdig_axfr, parse_resolvectl_query,
    parse_resolvectl_status, parse_unbound_conf, primaries_tls,
    random_tsig_secret, reference_unbound_cmd, render_named_options, render_reference_unbound, render_root_hints,
    render_stubby_yml, render_tsig_key, render_zone_block, render_zone_file, spki_pin, unbound_values,
    unbound_zone_clause,
)
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import NetConfigEntry, get_net_config_from_topology, set_ip_forward, set_net_config_entry
from tls import (eval_certificate_validity, generate_ca_pem, generate_intermediate_ca_pem, generate_server_cert_pem,
                 get_certificate_san)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("DNS 4 : DNS chiffré — DoT, DoH, stubby, systemd-resolved et XoT",
           en="DNS 4: encrypted DNS — DoT, DoH, stubby, systemd-resolved and XoT")
lab_version = "1.1"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the hidden probes, the CA's key and the TSIG secret.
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
PARTNER = "partner.tp"          # the name every check resolves
PROBE_NAME = f"www.{PARTNER}"
ISP_ZONE = "isp.tp"             # the access provider: <isp_label>.isp.tp
SITE_ZONE = "example.tp"        # the site: <resolver_label>.example.tp (part 1)
SHOP = "shop.tp"                # part 4
SHOP_PRIMARY = f"ns1.{SHOP}"    # ns3, the name of its XoT certificate
SHOP_SECONDARY = f"ns2.{SHOP}"  # ns4
KEY_TRANSFER = "transfer-shop-tp"
DOH_DEFAULT_PATH = "/dns-query"
CA_CN = "ca.tp"
INTERMEDIATE_CN = "ca.tp intermediate"

ZONE_DIR = "/var/lib/bind"
SHOP_FILE = f"{ZONE_DIR}/db.{SHOP}"
CA_DIR = "/root/ca"                              # the CA with its key: resolver, ns3, oldres
CA_CERT = f"{CA_DIR}/ca.tp.pem"
CA_KEY = f"{CA_DIR}/ca.tp.key"
CLIENT_CA = "/root/ca.tp.pem"                    # the CA alone: m1, m2, m3, branch, h1, h2
SYSTEM_CA = "/usr/local/share/ca-certificates/ca.tp.crt"
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
UNBOUND_DIR = "/etc/unbound"
ROOT_HINTS = f"{UNBOUND_DIR}/root.hints"
RESOLVER_CONF = f"{UNBOUND_DIR}/unbound.conf.d/resolver.conf"
RESOLVER_KEY = f"{UNBOUND_DIR}/server.key"
RESOLVER_CERT = f"{UNBOUND_DIR}/server.crt"
ISP_CONF = f"{UNBOUND_DIR}/unbound.conf.d/isp.conf"
ISP_KEY = f"{UNBOUND_DIR}/isp.key"
ISP_CERT = f"{UNBOUND_DIR}/isp.crt"
BRANCH_CONF = f"{UNBOUND_DIR}/unbound.conf.d/branch.conf"
OLDRES_CONF = f"{UNBOUND_DIR}/unbound.conf.d/oldres.conf"
OLDRES_KEY = f"{UNBOUND_DIR}/oldres.key"
OLDRES_CERT = f"{UNBOUND_DIR}/oldres.crt"
OLDRES_STALE_KEY = f"{UNBOUND_DIR}/oldres-2025.key"     # key_mismatch: the key of an older certificate
OLDRES_INTERMEDIATE = f"{UNBOUND_DIR}/intermediate.crt"  # missing_intermediate
OLDRES_CHAIN = f"{UNBOUND_DIR}/oldres-chain.crt"         # its repair: the certificate, then the intermediate
STUBBY_CONF = "/etc/stubby/stubby.yml"
RESOLVED_DROPIN = "/etc/systemd/resolved.conf.d/dot.conf"
FIREFOX_POLICY = "/etc/firefox-esr/policies/policies.json"
FIREFOX_DIST_POLICY = "/usr/lib/firefox-esr/distribution/policies.json"    # a link to FIREFOX_POLICY
BIND_TLS_DIR = "/etc/bind/tls"
XOT_KEY = f"{BIND_TLS_DIR}/{SHOP_PRIMARY}.key"
XOT_CERT = f"{BIND_TLS_DIR}/{SHOP_PRIMARY}.crt"
NS4_CA = f"{BIND_TLS_DIR}/ca.tp.pem"
XOT_TLS = "xot"                 # the tls block of ns3 (the name the questions suggest)
NS4_TLS = "to-ns3"              # the tls block of ns4
TLD_TTL = 300
STRICT_STUBBY = "GETDNS_AUTHENTICATION_REQUIRED"
TLS_ONLY_STUBBY = ["GETDNS_TRANSPORT_TLS"]      # another transport in the list: stubby may send the names in clear

INIT_MACHINE = {'image': sre_docker_image("init13"), 'privileged': True, 'entrypoint': "/sbin/init"}
SYSTEMD_MACHINES = ('m3', 'resolver', 'ns3', 'root', 'tld', 'isp', 'branch', 'ns4', 'oldres')
NET1_MACHINES = ('m1', 'm3', 'resolver', 'ns3', 'h1')
NET2_MACHINES = ('root', 'tld', 'isp', 'branch', 'ns4', 'oldres', 'm2', 'h2')
PROBES = ('h1', 'h2')
UNBOUND_MACHINES = ('resolver', 'isp', 'branch', 'oldres')
BIND_MACHINES = ('root', 'tld', 'ns3', 'ns4')
_TOPOLOGY = {
    'net1': {**{m: 0 for m in NET1_MACHINES}, 'r1': 0},
    'net2': {'r1': 1, **{m: 0 for m in NET2_MACHINES}},
}

# the values each instance draws from (rule 16); the course examples (example.org, 192.0.2.0/24,
# /dns-query) stay outside them
ISP_WORDS = ('nova', 'fibra', 'orbit', 'zenith', 'kite', 'comet')
DOH_WORDS = ('secure', 'private', 'family', 'fast', 'safe', 'home')
SITE_WORDS = ('campus', 'clinic', 'factory', 'library', 'museum', 'harbor')
RECORD_WORDS = ('promo', 'sale', 'deals', 'outlet', 'catalog')

#: the faults of oldres (part 5): one drawn in each family
CERT_FAULTS = ('expired_cert', 'wrong_san', 'missing_intermediate', 'key_mismatch')    # both transports broken
TRANSPORT_FAULTS = ('tls_port', 'wrong_endpoint')                                    # one transport broken
FAULTS = CERT_FAULTS + TRANSPORT_FAULTS


def _ip(obj) -> str:
    return str(obj.ip) if hasattr(obj, 'ip') else str(obj)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    serial: int = 0               # serial of the lab's zones (YYYYMMDD01)
    ca_cert: str = ""             # the lab's CA ca.tp (PEM) and its key
    ca_key: str = ""
    partner_www: str = ""         # www.partner.tp (TEST-NET-2): the name every check resolves
    # part 1
    resolver_label: str = ""      # dns<NN>: <resolver_label>.example.tp
    # parts 2 and 3, bonus: the ISP
    isp_label: str = ""           # <word><NN>: <isp_label>.isp.tp
    doh_path: str = ""            # /<word>-query
    isp_cert: str = ""
    isp_key: str = ""
    # part 4
    transfer_secret: str = ""     # TSIG secret of transfer-shop-tp
    shop_www: str = ""
    xot_label: str = ""           # <xot_label>.shop.tp, added on ns3 once XoT works
    xot_ip: str = ""
    # part 5
    site_word: str = ""           # oldres serves dns.<site_word>.tp
    faults: list = field(default_factory=list)      # [certificate fault, transport fault]
    oldres_cert: str = ""         # the certificate file of oldres at start (faulty but for key_mismatch)
    oldres_key: str = ""          # the key matching oldres_cert
    oldres_extra: str = ""        # missing_intermediate: the intermediate's certificate; key_mismatch: a stale key

    @classmethod
    def generate(cls):
        data = cls()
        data.nets.net1, data.nets.net2 = random_ipv4networks(
            masks=[24, 24], from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        random_ips_from_topology(data, _TOPOLOGY)
        data.partner_www = _ip(random_ipv4s(IPv4Network("198.51.100.0/24"), 1)[0])
        shop_www, xot_ip = random_ipv4s(IPv4Network("203.0.113.0/24"), 2)
        data.shop_www, data.xot_ip = _ip(shop_www), _ip(xot_ip)
        data.resolver_label = f"dns{random.randint(10, 99)}"
        data.isp_label = f"{random.choice(ISP_WORDS)}{random.randint(10, 99)}"
        data.doh_path = f"/{random.choice(DOH_WORDS)}-query"
        data.xot_label = f"{random.choice(RECORD_WORDS)}{random.randint(10, 99)}"
        data.site_word = random.choice(SITE_WORDS)
        data.faults = [random.choice(CERT_FAULTS), random.choice(TRANSPORT_FAULTS)]
        data.transfer_secret = random_tsig_secret()
        data.serial = int(datetime.now().strftime('%Y%m%d')) * 100 + 1
        data.make_certificates()
        return data

    def make_certificates(self):
        """The CA, the ISP's certificate (its name and address in the SAN) and the material of oldres."""
        self.ca_cert, self.ca_key = generate_ca_pem(CA_CN)
        self.isp_cert, self.isp_key = generate_server_cert_pem(self.ca_cert, self.ca_key, self.isp_name,
                                                               ip_addresses=(self.ips.isp,))
        self.make_oldres_material(self.faults[0])

    def make_oldres_material(self, fault: str):
        """The certificate, key and extra file of oldres at start for the certificate *fault*."""
        ca, key, name, address = self.ca_cert, self.ca_key, self.oldres_name, self.ips.oldres
        self.oldres_extra = ""
        if fault == 'expired_cert':
            now = datetime.now(timezone.utc)
            self.oldres_cert, self.oldres_key = generate_server_cert_pem(
                ca, key, name, ip_addresses=(address,), not_valid_before=now - timedelta(days=400),
                not_valid_after=now - timedelta(days=35))
        elif fault == 'wrong_san':
            self.oldres_cert, self.oldres_key = generate_server_cert_pem(ca, key, self.wrong_san_name,
                                                                         ip_addresses=(address,))
        elif fault == 'missing_intermediate':
            inter, inter_key = generate_intermediate_ca_pem(ca, key, INTERMEDIATE_CN)
            self.oldres_cert, self.oldres_key = generate_server_cert_pem(inter, inter_key, name,
                                                                         ip_addresses=(address,))
            self.oldres_extra = inter
        else:   # key_mismatch: the right certificate and key, and the key of an older certificate
            self.oldres_cert, self.oldres_key = generate_server_cert_pem(ca, key, name, ip_addresses=(address,))
            self.oldres_extra = generate_server_cert_pem(ca, key, name, ip_addresses=(address,))[1]

    # -- names of the instance -------------------------------------------------------------

    @property
    def isp_name(self) -> str:
        return f"{self.isp_label}.{ISP_ZONE}"

    @property
    def doh_url(self) -> str:
        return f"https://{self.isp_name}{self.doh_path}"

    @property
    def resolver_name(self) -> str:
        return f"{self.resolver_label}.{SITE_ZONE}"

    @property
    def oldres_zone(self) -> str:
        return f"{self.site_word}.{TLD}"

    @property
    def oldres_name(self) -> str:
        return f"dns.{self.oldres_zone}"

    @property
    def wrong_san_name(self) -> str:
        """The name of the certificate of the fault wrong_san: the resolver of another site."""
        other = SITE_WORDS[(SITE_WORDS.index(self.site_word) + 1) % len(SITE_WORDS)] if self.site_word else 'x'
        return f"dns.{other}.{TLD}"

    @property
    def cert_fault(self) -> str:
        return self.faults[0] if self.faults else ''

    @property
    def transport_fault(self) -> str:
        return self.faults[1] if len(self.faults) > 1 else ''


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        # m1 is also linked to the workstation (last interface): Firefox is displayed on the student's screen
        'm1': {'bridged': True, 'x11_host': True, 'color': 'lightyellow'},
        'm3': {**INIT_MACHINE, 'color': 'lightyellow'},
        'resolver': {**INIT_MACHINE, 'color': 'lightblue'},
        'ns3': {**INIT_MACHINE, 'color': 'lightgreen'},
        'r1': {'color': 'white'},
        'root': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'tld': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'isp': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'branch': {**INIT_MACHINE, 'color': 'lightblue'},
        'ns4': {**INIT_MACHINE, 'color': 'lightgreen'},
        'oldres': {**INIT_MACHINE, 'color': 'orange'},
        'm2': {'color': 'lightyellow'},
        'h1': {'hidden': True, 'allow_connection': False},
        'h2': {'hidden': True, 'allow_connection': False},
    }
    _network_specs = {'net1': {'color': 'lightyellow'}, 'net2': {'color': 'lightcyan'}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        # static routes through r1 between net1 and net2, no default route (m1's bridged interface keeps Docker's)
        self.net_config: Dict[str, NetConfigEntry] = get_net_config_from_topology(net_scheme=self)

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi chiffrer le DNS"), tag="why")
            + tr("""
Les requêtes DNS circulent **en clair** sur UDP ou TCP, port 53. Tout ce qui se trouve sur le chemin
entre un poste et son résolveur — le Wi-Fi d'un café, le réseau d'un fournisseur d'accès, un
équipement d'entreprise — voit **chaque nom demandé** et peut **modifier les réponses** (redirection,
censure, injection). Les noms consultés en disent long : les sites visités, les logiciels utilisés,
les services d'une entreprise.

- **DNSSEC** (TP DNS 3) **signe** les données : un résolveur qui valide détecte une réponse falsifiée.
  Mais rien n'est chiffré : un observateur lit toujours les questions et les réponses.
- Le **chiffrement du transport** (ce TP) protège la **confidentialité** et l'**intégrité** du trajet
  entre deux machines, le plus souvent entre le client et son résolveur. Il ne dit rien de
  l'authenticité des données elles-mêmes, et le résolveur, lui, voit toujours tout : on déplace la
  confiance vers lui, et le choix du résolveur devient important.
- Entre le résolveur et les serveurs autoritatifs, le trafic reste presque toujours en clair ; la
  minimisation du nom (TP DNS 2) limite ce qu'il révèle.

Les deux protections se complètent. Les TP DNS 2 (zones, délégation, transferts, TSIG), DNS 3
(DNSSEC) et DNS 4 (ce TP : le transport chiffré) forment une suite ; celui-ci suppose aussi le TP TLS
(autorité de certification, demande de signature, extensions d'un certificat).
""")
            + info_subtitle(tr("Les transports chiffrés : DoT, DoH, DoQ, XoT"), tag="transports")
            + tr("""
| protocole | RFC | transport | port | remarque |
|-----------|-----|-----------|------|----------|
| **DoT** (*DNS over TLS*) | 7858 | TLS sur TCP | 853 | un port à lui : facile à repérer et à bloquer |
| **DoH** (*DNS over HTTPS*) | 8484 | HTTPS (HTTP/2) | 443 | se fond dans le trafic web |
| **DoQ** (*DNS over QUIC*) | 9250 | QUIC sur UDP | 853 | pour aller plus loin |
| **XoT** (*zone transfer over TLS*) | 9103 | TLS sur TCP | 853 | les transferts de zone entre serveurs |

- **DoT** : les messages DNS habituels, précédés de leur longueur comme en TCP, dans une session TLS
  (identifiant ALPN `dot`) ; la connexion reste ouverte pour les requêtes suivantes.
- **DoH** : chaque message DNS est le corps d'une requête HTTP, de type `application/dns-message`,
  envoyée à une URL dont le chemin usuel est `/dns-query` : `POST` avec le message en corps, ou `GET`
  avec le message encodé en base64url dans le paramètre `?dns=`. Un navigateur peut l'utiliser
  lui-même, sans passer par le résolveur du système.
- **DoQ** (pour aller plus loin) : le même service sur QUIC (ALPN `doq`), sans le blocage en tête de
  file de TCP. Le paquet unbound de Debian 13 est compilé sans la bibliothèque QUIC qu'il lui
  faudrait (`ngtcp2`) : pas de DoQ dans ce TP.
- **XoT** (section @@ref:xot@@) : un transfert `AXFR` / `IXFR` dans une session TLS, toujours
  authentifié par TSIG.

Le chiffrement cache le contenu, pas la taille : l'option EDNS(0) de **remplissage** (*padding*,
RFC 7830) complète chaque message jusqu'à un multiple d'une taille de bloc (le RFC 8467 recommande
128 octets pour les questions, 468 pour les réponses), pour que la longueur ne trahisse pas le nom
demandé.
""")
            + info_subtitle(tr("Le certificat d'un serveur DNS"), tag="certificate")
            + tr("""
Un client qui veut être sûr de parler au bon serveur vérifie son certificat, comme un navigateur
pour un site web :

- **le nom** : le client connaît le nom du serveur (son *nom d'authentification*, configuré à côté
  de son adresse : un client qui ne connaît qu'une adresse ne peut pas le deviner) et le cherche dans
  l'extension **`subjectAltName`** (SAN) du certificat, entrées `DNS:` ; un client qui ne vérifie que
  l'adresse la cherche dans les entrées `IP:` ;
- **la chaîne** : le certificat doit remonter, d'émetteur en émetteur, à une **autorité de
  certification (AC) de confiance** du client. Un serveur dont le certificat est signé par une **AC
  intermédiaire** doit **envoyer l'intermédiaire** avec son certificat (le fichier du serveur contient
  le certificat puis l'intermédiaire, à la suite) : le client ne connaît en général que l'AC racine ;
- **la validité** : les dates `notBefore` / `notAfter` ;
- **l'usage** : `extendedKeyUsage = serverAuth`.

Le RFC 8310 distingue deux profils pour un client DoT / DoH :

- **opportuniste** : le client chiffre mais ne vérifie rien, ou continue quand la vérification
  échoue (il peut même revenir au clair) : il résiste à un observateur passif, pas à un attaquant
  actif qui se fait passer pour le serveur ;
- **strict** : le client exige un certificat valide pour le nom attendu, sinon pas de résolution.

### @@sec:openssl@@ Émettre un certificat avec openssl

Une clé, une demande de signature (CSR), puis la signature par l'AC, avec les extensions dans un
fichier (ici pour `dns.example.org`, d'adresse `192.0.2.53`) :

```
openssl req -new -newkey rsa:2048 -nodes -keyout dns.key -subj /CN=dns.example.org -out dns.csr
printf 'subjectAltName=DNS:dns.example.org,IP:192.0.2.53\\nextendedKeyUsage=serverAuth\\n' > dns.ext
openssl x509 -req -in dns.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile dns.ext -out dns.crt
openssl x509 -in dns.crt -noout -text
openssl verify -CAfile ca.pem dns.crt
```

Pour **renouveler** un certificat en gardant la clé : `openssl req -new -key dns.key …` au lieu de
`-newkey … -keyout …`. `openssl x509 -noout -dates`, `-ext subjectAltName`, `-issuer` montrent un
champ à la fois.
""")
            + info_subtitle(tr("unbound, serveur DoT et DoH"), tag="unbound")
            + tr("""
unbound (1.26) sert lui-même DoT et DoH : il lui faut une clé, un certificat et des interfaces sur
les bons ports. Dans la clause `server:` :

```
server:
    interface: 0.0.0.0              # DNS en clair, port 53
    interface: 0.0.0.0@853          # DoT
    interface: 0.0.0.0@443          # DoH
    tls-port: 853                   # les interfaces de ce port parlent TLS (853 par défaut)
    https-port: 443                 # les interfaces de ce port parlent DoH (443 par défaut)
    tls-service-key: "/etc/unbound/dns.key"
    tls-service-pem: "/etc/unbound/dns.crt"     # le certificat, suivi des intermédiaires
    http-endpoint: "/dns-query"     # le chemin des requêtes DoH (valeur par défaut)
```

- `tls-port` et `https-port` ne créent aucune interface : ils disent lesquelles, parmi celles des
  lignes `interface:`, parlent TLS et DoH. Une interface `@853` avec `tls-port: 8853` sert donc du
  DNS **en clair** sur TCP 853.
- unbound lit sa clé et son certificat au démarrage, avant d'abandonner les droits de root ; une clé
  qui ne correspond pas au certificat l'empêche de démarrer (`key values mismatch` dans
  `journalctl -u unbound`).
- Après quelques échecs rapprochés, systemd refuse de relancer le service (*Start request repeated
  too quickly*) : `systemctl reset-failed unbound` avant le `systemctl restart unbound` suivant.
- `unbound-control get_option http-endpoint` (ou `tls-port`, `https-port`…) affiche la valeur
  qu'utilise le serveur en marche ; `ss -tlnp | grep unbound` montre les ports ouverts.
- Le DoH d'unbound passe par HTTP/2 ; il ne sert que son chemin et répond `404` à tout autre.
- Pour ne servir **que** du chiffré sur une adresse, on ne déclare que `ADRESSE@853` et
  `ADRESSE@443` (et `127.0.0.1` pour la machine elle-même) : un client en clair n'obtient rien.
""")
            + info_subtitle(tr("Les clients"), tag="clients")
            + tr("""
### @@sec:kdig@@ kdig

`kdig` (paquet `knot-dnsutils`) s'utilise comme `dig`, avec en plus le transport chiffré :

| option | effet |
|--------|-------|
| `+tls` | DoT, port 853, **sans vérification** (opportuniste) |
| `+tls-ca=FICHIER` | DoT en vérifiant la chaîne avec les AC du fichier (`+tls-ca` seul : celles du système) |
| `+tls-hostname=NOM` | le nom attendu dans le certificat |
| `+tls-pin=EMPREINTE` | l'empreinte attendue de la clé publique (section @@ref:pinning@@) |
| `+https` / `+https=/chemin` | DoH (port 443) au chemin `/dns-query` / à un autre chemin |

```
kdig @192.0.2.53 +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
kdig @192.0.2.53 +https +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
```

La première ligne de la réponse décrit la session : `;; TLS session (TLS1.3)-(ECDHE-X25519)-…` ; en
DoH, une seconde ligne `;; HTTP session (HTTP/2-POST)-(dns.example.org/dns-query)-(status: 200)`.
`dig` (BIND 9.20) connaît aussi `+tls` et `+https`.

### @@sec:stubby@@ stubby

**stubby** est un *stub resolver* local : il écoute sur `127.0.0.1:53` et envoie **en DoT** tout ce
que les programmes de la machine demandent ; `/etc/resolv.conf` contient alors `nameserver
127.0.0.1`. Sa configuration, `/etc/stubby/stubby.yml` (du YAML : l'indentation compte) :

```
resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
tls_ca_file: "/etc/ssl/certs/ca-certificates.crt"
listen_addresses:
  - 127.0.0.1
upstream_recursive_servers:
  - address_data: 192.0.2.53
    tls_port: 853
    tls_auth_name: "dns.example.org"
```

`GETDNS_AUTHENTICATION_REQUIRED` est le profil strict : le certificat doit être valide pour
`tls_auth_name`, avec les AC de `tls_ca_file` (celles du système par défaut). `stubby -i -C FICHIER`
vérifie et affiche la configuration ; `stubby -g -C FICHIER` le lance en arrière-plan (`pkill -x
stubby` l'arrête), `stubby -l -C FICHIER` au premier plan avec son journal ; avec systemd,
`systemctl restart stubby`.

### @@sec:resolved@@ systemd-resolved

Le résolveur local de systemd parle aussi DoT (pas DoH). Il écoute sur `127.0.0.53:53` (le *stub*)
et lit `/etc/systemd/resolved.conf` puis les fichiers `/etc/systemd/resolved.conf.d/*.conf` :

```
[Resolve]
DNS=192.0.2.53#dns.example.org
DNSOverTLS=yes
Domains=~.
```

- `ADRESSE#NOM` donne le nom attendu dans le certificat. `DNSOverTLS=yes` est le profil strict : le
  certificat est vérifié avec le **magasin du système**, où une AC privée doit être installée
  (`cp ca.pem /usr/local/share/ca-certificates/ca.crt`, puis `update-ca-certificates`) ;
  `DNSOverTLS=opportunistic` chiffre si possible et revient au clair sinon. `Domains=~.` envoie
  tous les noms à ce serveur.
- `systemctl enable --now systemd-resolved` (`systemctl restart systemd-resolved` après une
  modification) ; `/etc/resolv.conf` doit désigner le stub, `nameserver 127.0.0.53`. Debian en fait
  d'habitude un lien vers `/run/systemd/resolve/stub-resolv.conf` ; `resolvectl status` affiche
  `resolv.conf mode: foreign` quand c'est un fichier ordinaire.
- `resolvectl status` (le protocole `+DNSOverTLS`, les serveurs), `resolvectl query NOM` (la ligne
  `Data was acquired via local or encrypted transport: yes`), `resolvectl flush-caches`,
  `journalctl -u systemd-resolved`.

### @@sec:firefox@@ Firefox

Firefox fait son propre DoH (*Trusted Recursive Resolver*, TRR), sans passer par le résolveur du
système. Réglages : `network.trr.mode` (0 : désactivé, la valeur par défaut ; 2 : DoH d'abord, le
résolveur du système en secours ; 3 : DoH seulement ; 5 : désactivé par choix) et
`network.trr.uri` (l'URL complète, chemin compris) ; dans l'interface, *Paramètres → Vie privée et
sécurité → DNS via HTTPS*. Firefox a son propre magasin de certificats : une AC privée y entre par
une politique.

En entreprise, on impose ces réglages par une **politique** : un fichier `policies.json`, dans le
répertoire `distribution/` de l'installation de Firefox (`/usr/lib/firefox-esr/distribution/` pour
le Firefox ESR de Debian) ou dans `/etc/firefox/policies/` :

```
{"policies": {
  "Certificates": {"Install": ["/etc/ssl/ca.pem"]},
  "DNSOverHTTPS": {"Enabled": true, "ProviderURL": "https://dns.example.org/dns-query", "Fallback": false,
                   "Locked": true}
}}
```

`"Fallback": false` donne le mode 3. Sans lui, la politique donne le mode 2, où Firefox n'emploie le
serveur DoH qu'après un essai : il lui demande les `NS` de `example.com`. Si la réponse n'en contient
pas (un Internet fermé, un serveur qui filtre ce nom), tous les noms passent par le résolveur du
système, sans message.

`about:policies` montre les politiques actives, `about:networking#dns` les noms résolus et s'ils
l'ont été par TRR. Sans politique ni choix de l'utilisateur, Firefox renonce à son DoH par défaut
quand le résolveur du réseau répond `NXDOMAIN` pour le nom « canari » `use-application-dns.net` :
c'est ainsi qu'un réseau d'entreprise signale qu'il filtre son DNS.
""")
            + info_subtitle(tr("Un résolveur qui transfère en TLS"), tag="forward")
            + tr("""
Un résolveur peut confier toute la récursion à un autre (celui d'un fournisseur d'accès, d'un
siège) : c'est un **transfert** (*forwarding*). Quand ce trajet traverse un réseau qu'on ne contrôle
pas, on le chiffre :

```
server:
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
forward-zone:
    name: "."
    forward-addr: 192.0.2.53@853#dns.example.org
    forward-tls-upstream: yes
```

- `ADRESSE@PORT#NOM` : le port (853 pour DoT) et le nom attendu dans le certificat du serveur ;
- `forward-tls-upstream: yes` : parler TLS à ces serveurs ;
- `tls-cert-bundle` : les AC avec lesquelles unbound vérifie les certificats (ici le magasin du
  système, où l'AC privée doit être installée).

`unbound-control list_forwards` montre ce qui est en place ; un transfert qui échoue donne
`SERVFAIL` aux clients et laisse une trace dans `journalctl -u unbound`.
""")
            + info_subtitle(tr("XoT : les transferts de zone chiffrés (BIND 9.20)"), tag="xot")
            + tr("""
Le RFC 9103 chiffre les transferts de zone, qui livrent le contenu entier d'une zone (souvent des noms
internes). Les deux serveurs gardent leur clé **TSIG**, qui authentifie les messages ; TLS ajoute la
confidentialité. Avec BIND 9.20, un bloc `tls` décrit les paramètres d'une connexion TLS : côté
**primaire** pour écouter, côté **secondaire** pour se connecter.

Le primaire (`named.conf.local` pour le bloc `tls` et la zone, `named.conf.options` pour l'écoute) :

```
tls "local-tls" {
    cert-file "/etc/bind/tls/ns1.example.org.crt";
    key-file "/etc/bind/tls/ns1.example.org.key";
};
options {
    listen-on { any; };                         // le DNS en clair, port 53 (à garder)
    listen-on port 853 tls local-tls { any; };  // XoT
};
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    allow-transfer port 853 transport tls { key "xfr-key"; };
};
```

Le secondaire :

```
tls "to-primary" {
    ca-file "/etc/bind/tls/ca.pem";
    remote-hostname "ns1.example.org";
};
zone "example.org" {
    type secondary;
    file "/var/lib/bind/db.example.org";
    primaries { 192.0.2.53 port 853 key "xfr-key" tls to-primary; };
};
```

- `allow-transfer port 853 transport tls { … }` n'accepte les transferts **que** sur TLS : un
  `dig -y … AXFR` ordinaire (TCP 53) obtient `; Transfer failed.`
- Avec `ca-file` et `remote-hostname`, le secondaire vérifie le certificat du primaire (profil
  strict) ; un bloc `tls` sans eux chiffre sans vérifier l'identité du primaire.
- Par précaution, donnez les fichiers de clé et de certificat à `bind` (`chown bind:bind`, la clé en
  `640`).
- Le journal du secondaire (`journalctl -u named`) nomme le port : `transfer of 'example.org/IN' from
  192.0.2.53#853: connected using 192.0.2.53#853 TSIG xfr-key`, puis `Transfer status: success` (ou
  `up to date` quand rien n'a changé) ; un mauvais nom donne `TLS peer certificate verification
  failed`.
- Depuis un client : `kdig -y hmac-sha256:xfr-key:SECRET @192.0.2.53 +tls-ca=ca.pem
  +tls-hostname=ns1.example.org -t AXFR example.org.` (la dernière ligne dit
  `;; From 192.0.2.53@853(TLS)`).
- `rndc retransfer example.org` sur le secondaire force un transfert complet.
""")
            + info_subtitle(tr("L'épinglage de la clé"), tag="pinning")
            + tr("""
L'**épinglage** (*pinning*, RFC 7858 section 4.2) remplace ou complète la vérification par une AC :
le client connaît d'avance l'**empreinte de la clé publique** du serveur et refuse toute autre clé,
même présentée dans un certificat valide. L'empreinte est le SHA-256, en base64, de la structure
`SubjectPublicKeyInfo` du certificat (la clé publique et son algorithme). Celle du serveur qui
répond sur `192.0.2.53:853` :

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64
```

kdig la vérifie avec `+tls-pin=EMPREINTE` ; stubby, dans l'entrée du serveur de
`upstream_recursive_servers` :

```
    tls_pubkey_pinset:
      - digest: "sha256"
        value: EMPREINTE
```

Ce que l'épinglage protège : une AC compromise ou trop généreuse ne suffit plus pour se faire passer
pour le serveur. Son risque : le jour où le serveur change de clé, les clients épinglés ne résolvent
plus rien. On publie donc aussi une empreinte **de secours** (celle de la clé suivante, préparée
d'avance) et on renouvelle le certificat en gardant la clé. Les navigateurs ont abandonné
l'épinglage HTTP (HPKP) à cause de ce risque.
""")
            + info_subtitle(tr("Diagnostiquer"), tag="diagnosis")
            + tr("""
Méthode : (1) le serveur **écoute**-t-il sur le port (`ss -tlnp`, `journalctl -u unbound`) ? (2) la
**session TLS** s'établit-elle (`kdig +tls` sans vérification, puis avec `+tls-ca` et
`+tls-hostname`) ? (3) le **certificat** est-il le bon, et la chaîne complète ? (4) le **chemin**
DoH est-il le bon ?

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org -CAfile ca.pem -verify_hostname dns.example.org -showcerts < /dev/null
```

`-showcerts` affiche les certificats que le serveur envoie, la fin dit `Verify return code: 0 (ok)`
ou la raison du refus.

| symptôme | cause probable |
|----------|----------------|
| `Verify return code: 10 (certificate has expired)` | certificat expiré (`openssl x509 -noout -dates`) |
| `Verify return code: 62 (hostname mismatch)` | le SAN ne contient pas le nom attendu |
| `Verify return code: 21 (unable to verify the first certificate)` | le serveur n'envoie que son certificat : l'intermédiaire manque, ou le client n'a pas l'AC qui l'a signé |
| `Verify return code: 20 (unable to get local issuer certificate)` | le serveur envoie aussi l'intermédiaire, mais le client n'a pas l'AC |
| kdig : `TLS, handshake failed (Error in the certificate.)` | l'une des quatre causes précédentes |
| unbound ne démarre pas : `key values mismatch` | la clé ne correspond pas au certificat |
| kdig `+tls` : `TLS, peer took too long to respond` | le port sert du DNS en clair (`tls-port`) |
| kdig `+https` : `(status: 404)` | mauvais chemin (`http-endpoint`) |
| kdig : `can't connect to IP@853(TLS)` | rien n'écoute sur ce port |
| `resolve call failed` (resolvectl), `SERVFAIL` d'un résolveur qui transfère | client sans l'AC, mauvais nom, serveur qui refuse le client |

Comparer une clé et un certificat : `openssl x509 -in CERT -noout -pubkey | sha256sum` et
`openssl pkey -in CLE -pubout | sha256sum` donnent la même somme quand ils vont ensemble.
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
            if m not in PROBES and m != machine:
                lines.append(f"{self.ip(m)}\t{m}")
        lines.append(f"{_ip(d.ips.r1_net1)}\tr1")
        return "\n".join(lines) + "\n"

    def _zone(self, origin: str, mname: str, records, serial: int | None = None) -> str:
        """Text of a zone file of the lab (hostmaster@<origin>)."""
        rname = f"hostmaster.{owner_key(origin) or 'root'}"
        return render_zone_file(origin, mname, rname, serial or self.data.serial, records, minimum=TLD_TTL)

    def _write(self, machine: str, path: str, text: str, step: int = 1, mode: int = 0o644, owner: str = "bind:bind"):
        self.file(machine, path, text, permissions=mode, owner=owner, step=step)

    def isp_pin(self) -> str:
        """The SPKI pin (SHA-256, base64) of the ISP's key."""
        return spki_pin(self.data.isp_cert)

    def issue_commands(self, name: str, address: str, key: str, cert: str, stem: str, new_key: bool = True) -> list:
        """The openssl commands, run in CA_DIR, that issue a certificate for *name* / *address* signed by the lab's
        CA (a new key in *key*, or the key already there with *new_key* False: a renewal)."""
        key_option = f"-newkey rsa:2048 -nodes -keyout {key}" if new_key else f"-key {key}"
        return [f"cd {CA_DIR}",
                f"openssl req -new {key_option} -subj /CN={name} -out {stem}.csr",
                f"printf 'subjectAltName=DNS:{name},IP:{address}\\nextendedKeyUsage=serverAuth\\n' > {stem}.ext",
                f"openssl x509 -req -in {stem}.csr -CA {CA_CERT} -CAkey {CA_KEY} -CAcreateserial -days 365 "
                f"-extfile {stem}.ext -out {cert}"]

    @staticmethod
    def run_commands(commands: list) -> str:
        """*commands* as one command of a state (in a subshell: its cd stays there, its output is dropped)."""
        return "(" + " && ".join(commands) + ") >/dev/null 2>&1"

    @staticmethod
    def shown(commands: list) -> str:
        """*commands* one per line, for a code block of a solution."""
        return "\n".join(commands) + "\n"

    # -- the given servers ---------------------------------------------------------------------

    def root_hints(self) -> str:
        return render_root_hints(ROOT_NS, self.data.ips.root)

    def _root_conf(self) -> dict:
        """{path: text} of root: the private root "." delegating tp. to the registry."""
        root_file = f"{ZONE_DIR}/db.root"
        return {root_file: self._zone('.', ROOT_NS, [
                    ('@', 'NS', fqdn(ROOT_NS)), (fqdn(ROOT_NS), 'A', self.ip('root')),
                    (fqdn(TLD), 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld'))]),
                NAMED_LOCAL: render_zone_block('.', file=root_file)}

    def _small_zones(self) -> dict:
        """{zone: [records]} of the zones tld serves besides tp.: each with its NS ns.<zone> on tld."""
        d = self.data
        return {PARTNER: [('www', 'A', d.partner_www)],
                ISP_ZONE: [(d.isp_label, 'A', self.ip('isp'))],
                SITE_ZONE: [(d.resolver_label, 'A', self.ip('resolver'))],
                d.oldres_zone: [('dns', 'A', self.ip('oldres'))]}

    def _tld_conf(self) -> dict:
        """{path: text} of tld: tp. (delegations of the small zones to itself, shop.tp to ns3 / ns4) and the
        small zones."""
        tp_file = f"{ZONE_DIR}/db.{TLD}"
        records = [('@', 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld'))]
        zones = self._small_zones()
        for zone in zones:
            records += [(fqdn(zone), 'NS', f"ns.{zone}."), (f"ns.{zone}.", 'A', self.ip('tld'))]
        records += [(fqdn(SHOP), 'NS', fqdn(SHOP_PRIMARY)), (fqdn(SHOP), 'NS', fqdn(SHOP_SECONDARY)),
                    (fqdn(SHOP_PRIMARY), 'A', self.ip('ns3')), (fqdn(SHOP_SECONDARY), 'A', self.ip('ns4'))]
        files = {tp_file: self._zone(TLD, TLD_NS, records)}
        local = render_zone_block(TLD, file=tp_file)
        for zone, zone_records in zones.items():
            path = f"{ZONE_DIR}/db.{zone}"
            files[path] = self._zone(zone, f"ns.{zone}", [('@', 'NS', f"ns.{zone}."), ('ns', 'A', self.ip('tld'))]
                                     + zone_records)
            local += render_zone_block(zone, file=path)
        files[NAMED_LOCAL] = local
        return files

    def shop_records(self, xot: bool = False) -> list:
        d = self.data
        records = [('@', 'NS', fqdn(SHOP_PRIMARY)), ('@', 'NS', fqdn(SHOP_SECONDARY)), ('ns1', 'A', self.ip('ns3')),
                   ('ns2', 'A', self.ip('ns4')), ('www', 'A', d.shop_www)]
        if xot:
            records.append((d.xot_label, 'A', d.xot_ip))
        return records

    def shop_zone(self, xot: bool = False) -> str:
        """The zone file of shop.tp on ns3: the given one, or with the record of part 4 and the serial + 1."""
        return self._zone(SHOP, SHOP_PRIMARY, self.shop_records(xot), serial=self.data.serial + int(xot))

    def ns3_given(self) -> str:
        """named.conf.local of ns3 at start: TSIG transfers over TCP 53."""
        return (render_tsig_key(KEY_TRANSFER, self.data.transfer_secret)
                + render_zone_block(SHOP, file=SHOP_FILE, allow_transfer=(f"key {KEY_TRANSFER}",)))

    def ns4_given(self) -> str:
        """named.conf.local of ns4 at start: the secondary of shop.tp, TSIG transfers over TCP 53."""
        return (render_tsig_key(KEY_TRANSFER, self.data.transfer_secret)
                + render_zone_block(SHOP, kind='secondary', file=SHOP_FILE,
                                    primaries=(f"{self.ip('ns3')} key {KEY_TRANSFER}",), allow_transfer=('none',)))

    def _unbound_server(self, lines) -> str:
        return "server:\n" + "".join(f"    {line}\n" for line in lines)

    def resolver_given(self) -> str:
        d = self.data
        return self._unbound_server(("interface: 0.0.0.0", "access-control: 127.0.0.0/8 allow",
                                     f"access-control: {d.nets.net1} allow", f'root-hints: "{ROOT_HINTS}"'))

    def isp_conf(self) -> str:
        """The ISP: encrypted transports only on its address (plain DNS on 127.0.0.1 for itself)."""
        d = self.data
        isp = self.ip('isp')
        return self._unbound_server((
            "interface: 127.0.0.1", f"interface: {isp}@853", f"interface: {isp}@443", "tls-port: 853",
            "https-port: 443", f'http-endpoint: "{d.doh_path}"', f'tls-service-key: "{ISP_KEY}"',
            f'tls-service-pem: "{ISP_CERT}"', "access-control: 127.0.0.0/8 allow",
            f"access-control: {d.nets.net1} allow", f"access-control: {d.nets.net2} allow",
            f'root-hints: "{ROOT_HINTS}"'))

    def _branch_server(self) -> list:
        d = self.data
        return ["interface: 0.0.0.0", "access-control: 127.0.0.0/8 allow", f"access-control: {d.nets.net1} allow",
                f"access-control: {d.nets.net2} allow"]

    def branch_given(self) -> str:
        """branch at start: everything forwarded to the ISP in clear (which does not answer)."""
        return (self._unbound_server(self._branch_server())
                + f'forward-zone:\n    name: "."\n    forward-addr: {self.ip("isp")}\n')

    def oldres_conf(self, faults=()) -> str:
        """oldres.conf with *faults* (the drawn ones at start, none for the repair)."""
        d = self.data
        key = OLDRES_STALE_KEY if 'key_mismatch' in faults else OLDRES_KEY
        # the repair of missing_intermediate serves the chain
        cert = OLDRES_CHAIN if (not faults and d.cert_fault == 'missing_intermediate') else OLDRES_CERT
        return self._unbound_server((
            "interface: 0.0.0.0", "interface: 0.0.0.0@853", "interface: 0.0.0.0@443",
            f"tls-port: {8853 if 'tls_port' in faults else 853}", "https-port: 443",
            f'http-endpoint: "{"/dns" if "wrong_endpoint" in faults else DOH_DEFAULT_PATH}"',
            f'tls-service-key: "{key}"', f'tls-service-pem: "{cert}"', "access-control: 127.0.0.0/8 allow",
            f"access-control: {d.nets.net1} allow", f"access-control: {d.nets.net2} allow",
            f'root-hints: "{ROOT_HINTS}"'))

    def oldres_files(self) -> dict:
        """{path: (text, mode)} of the TLS material of oldres at start."""
        d = self.data
        files = {OLDRES_CERT: (d.oldres_cert, 0o644), OLDRES_KEY: (d.oldres_key, 0o600)}
        if d.cert_fault == 'missing_intermediate':
            files[OLDRES_INTERMEDIATE] = (d.oldres_extra, 0o644)
        elif d.cert_fault == 'key_mismatch':
            files[OLDRES_STALE_KEY] = (d.oldres_extra, 0o600)
        return files

    def firefox_policy(self, doh: bool = False) -> str:
        policies = {"Certificates": {"Install": [CLIENT_CA]}}
        if doh:
            # without Fallback, Firefox tries the DoH server with the NS records of example.com, which this closed
            # Internet does not have, and then sends every name to the system's resolver
            policies["DNSOverHTTPS"] = {"Enabled": True, "ProviderURL": self.data.doh_url, "Fallback": False,
                                        "Locked": False}
        return json.dumps({"policies": policies}, indent=2) + "\n"

    def _reference_conf(self, probe: str) -> str:
        d = self.data
        if probe == 'h2':
            # also the resolver of m2 and ns4 ("the Internet")
            return render_reference_unbound(listen=('127.0.0.1', self.ip('h2')),
                                            access=('127.0.0.0/8', str(d.nets.net2)))
        return render_reference_unbound()

    # -- the solutions (states and instructor texts) ---------------------------------------------

    def resolver_commands(self) -> list:
        d = self.data
        return self.issue_commands(d.resolver_name, self.ip('resolver'), RESOLVER_KEY, RESOLVER_CERT, "server")

    def resolver_conf(self) -> str:
        d = self.data
        return self._unbound_server((
            "interface: 0.0.0.0", "interface: 0.0.0.0@853", "interface: 0.0.0.0@443",
            "access-control: 127.0.0.0/8 allow", f"access-control: {d.nets.net1} allow", f'root-hints: "{ROOT_HINTS}"',
            "tls-port: 853", "https-port: 443", f'tls-service-key: "{RESOLVER_KEY}"',
            f'tls-service-pem: "{RESOLVER_CERT}"'))

    def stubby_conf(self, ca: bool = True, pin: bool = False) -> str:
        d = self.data
        return render_stubby_yml(self.ip('isp'), d.isp_name, ca_file=CLIENT_CA if ca else None,
                                 pinset=[self.isp_pin()] if pin else None)

    def resolved_dropin(self) -> str:
        return f"[Resolve]\nDNS={self.ip('isp')}#{self.data.isp_name}\nDNSOverTLS=yes\nDomains=~.\n"

    def m3_commands(self) -> list:
        return [f"cp {CLIENT_CA} {SYSTEM_CA}", "update-ca-certificates"]

    def branch_conf(self) -> str:
        d = self.data
        return (self._unbound_server([*self._branch_server(), f'tls-cert-bundle: "{SYSTEM_BUNDLE}"'])
                + f'forward-zone:\n    name: "."\n    forward-addr: {self.ip("isp")}@853#{d.isp_name}\n'
                  f'    forward-tls-upstream: yes\n')

    def xot_commands(self) -> list:
        return ([f"mkdir -p {BIND_TLS_DIR}"]
                + self.issue_commands(SHOP_PRIMARY, self.ip('ns3'), XOT_KEY, XOT_CERT, "ns1")
                + [f"chown bind:bind {XOT_KEY} {XOT_CERT}", f"chmod 640 {XOT_KEY}"])

    def ns3_options(self) -> str:
        return render_named_options(extra=(f"listen-on port 853 tls {XOT_TLS} {{ any; }}",))

    def ns3_conf(self) -> str:
        return (render_tsig_key(KEY_TRANSFER, self.data.transfer_secret)
                + f'tls "{XOT_TLS}" {{\n    cert-file "{XOT_CERT}";\n    key-file "{XOT_KEY}";\n}};\n'
                + render_zone_block(SHOP, file=SHOP_FILE,
                                    extra=(f"allow-transfer port 853 transport tls {{ key {KEY_TRANSFER}; }}",)))

    def ns4_conf(self) -> str:
        return (render_tsig_key(KEY_TRANSFER, self.data.transfer_secret)
                + f'tls "{NS4_TLS}" {{\n    ca-file "{NS4_CA}";\n    remote-hostname "{SHOP_PRIMARY}";\n}};\n'
                + render_zone_block(SHOP, kind='secondary', file=SHOP_FILE,
                                    primaries=(f"{self.ip('ns3')} port 853 key {KEY_TRANSFER} tls {NS4_TLS}",),
                                    allow_transfer=('none',)))

    def oldres_commands(self) -> list:
        """The shell commands of the repair of the certificate fault of oldres (the configuration is rewritten
        apart): a renewal, the chain, or (key_mismatch) the check that the right key matches the certificate."""
        d = self.data
        if d.cert_fault in ('expired_cert', 'wrong_san'):
            return self.issue_commands(d.oldres_name, self.ip('oldres'), OLDRES_KEY, OLDRES_CERT, "oldres",
                                       new_key=False)
        if d.cert_fault == 'missing_intermediate':
            return [f"cat {OLDRES_CERT} {OLDRES_INTERMEDIATE} > {OLDRES_CHAIN}"]
        return [f"openssl x509 -in {OLDRES_CERT} -noout -pubkey | sha256sum",
                f"openssl pkey -in {OLDRES_KEY} -pubout | sha256sum"]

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
            if m not in PROBES:
                self.file(m, "/etc/hosts", self._hosts(m))
            if m in (*UNBOUND_MACHINES, 'root', 'tld', *PROBES):
                nameserver = "127.0.0.1"
            elif m in NET1_MACHINES or m == 'r1':
                nameserver = self.ip('resolver')            # the site's resolver, in clear
            else:
                nameserver = self.ip('h2')                  # "the Internet": the reference resolver of h2
            self.file(m, "/etc/resolv.conf", f"nameserver {nameserver}\n")
        for m in SYSTEMD_MACHINES:
            if m == 'm3':
                # part 2: installed and stopped, not masked
                self.cmd(m, "systemctl stop systemd-resolved 2>/dev/null; systemctl disable systemd-resolved "
                            "2>/dev/null; true")
            else:
                self.cmd(m, "systemctl stop systemd-resolved 2>/dev/null; systemctl mask systemd-resolved "
                            "2>/dev/null; true")

        # the lab's CA: with its key where certificates are issued, alone where they are checked
        for m in ('resolver', 'ns3', 'oldres'):
            self.cmd(m, f"rm -rf {CA_DIR}; mkdir -m 700 {CA_DIR}")
            self.file(m, CA_CERT, d.ca_cert)
            self.file(m, CA_KEY, d.ca_key, permissions=0o600)
        for m in ('m1', 'm2', 'm3', 'branch', *PROBES):
            self.file(m, CLIENT_CA, d.ca_cert)
        for m in ('m1', 'branch'):
            self.file(m, SYSTEM_CA, d.ca_cert)
            self.cmd(m, "update-ca-certificates >/dev/null 2>&1; true")
        # m3: the CA is not in its system store (part 2 installs it)
        self.cmd('m3', f"rm -f {SYSTEM_CA}; update-ca-certificates --fresh >/dev/null 2>&1; true")

        # the authoritative servers: root, tld, ns3 (shop.tp, primary) and ns4 (its secondary)
        for m in BIND_MACHINES:
            self.cmd(m, f"systemctl stop named 2>/dev/null; rm -f {ZONE_DIR}/*.jnl; true")
            self.file(m, NAMED_OPTIONS, render_named_options())
        # the root server is primary for "." : the hint zone of the package must go
        self.file('root', NAMED_ROOT_HINTS, NO_HINT_ZONE)
        given = {'root': self._root_conf(), 'tld': self._tld_conf(),
                 'ns3': {SHOP_FILE: self.shop_zone(), NAMED_LOCAL: self.ns3_given()}}
        for m, files in given.items():
            for path, text in files.items():
                self._write(m, path, text)
        self.cmd('ns3', f"rm -rf {BIND_TLS_DIR}")
        # ns4: no copy of the zone, a first transfer (TSIG over TCP 53) once ns3 runs
        self.cmd('ns4', f"rm -rf {SHOP_FILE} {BIND_TLS_DIR}")
        self._write('ns4', NAMED_LOCAL, self.ns4_given())
        self._write('ns4', NS4_CA, d.ca_cert)
        for m in ('root', 'tld', 'ns3'):
            self.cmd(m, "systemctl restart named", allow_error=True)
        self.cmd('ns4', "sleep 1; systemctl restart named", step=2, allow_error=True)

        # the resolvers: resolver (plain, part 1), isp, branch (broken, part 3), oldres (broken, part 5)
        for m in UNBOUND_MACHINES:
            self.cmd(m, f"systemctl stop unbound 2>/dev/null; systemctl stop named 2>/dev/null; "
                        f"rm -f {UNBOUND_IANA_ANCHOR} {RESOLVER_CONF} {ISP_CONF} {BRANCH_CONF} {OLDRES_CONF} "
                        f"{UNBOUND_DIR}/*.key {UNBOUND_DIR}/*.crt; true")
            self.file(m, "/etc/default/unbound", UNBOUND_DEFAULTS)
            if m != 'branch':
                self.file(m, ROOT_HINTS, self.root_hints())
        self.file('resolver', RESOLVER_CONF, self.resolver_given())
        self.file('isp', ISP_KEY, d.isp_key, permissions=0o600)
        self.file('isp', ISP_CERT, d.isp_cert)
        self.file('isp', ISP_CONF, self.isp_conf())
        self.file('branch', BRANCH_CONF, self.branch_given())
        for path, (text, mode) in self.oldres_files().items():
            self.file('oldres', path, text, permissions=mode)
        self.file('oldres', OLDRES_CONF, self.oldres_conf(d.faults))
        for m in UNBOUND_MACHINES:
            self.cmd(m, "systemctl reset-failed unbound 2>/dev/null; systemctl restart unbound", allow_error=True)

        # m1: the CA in Firefox's policy (one file, the other a link to it), stubby not running
        self.cmd('m1', "pkill -x stubby; mkdir -p /etc/firefox-esr/policies /usr/lib/firefox-esr/distribution; true")
        self.file('m1', FIREFOX_POLICY, self.firefox_policy())
        self.cmd('m1', f"ln -sf {FIREFOX_POLICY} {FIREFOX_DIST_POLICY}")

        # the probes: their reference resolver
        for probe in PROBES:
            self.file(probe, REFERENCE_ROOT_HINTS, self.root_hints())
            self.file(probe, REFERENCE_UNBOUND_CONF, self._reference_conf(probe))
            self.cmd(probe, reference_unbound_cmd(), allow_error=True)

    def _solve_part1(self):
        self.cmd('resolver', self.run_commands(self.resolver_commands()))
        self.file('resolver', RESOLVER_CONF, self.resolver_conf())
        self.cmd('resolver', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                             "systemctl restart unbound")

    def _stubby(self, ca: bool, pin: bool):
        """m1: stubby towards the ISP (*ca*: tls_ca_file, *pin*: the pinset), the resolver of m1."""
        self.file('m1', STUBBY_CONF, self.stubby_conf(ca=ca, pin=pin))
        self.file('m1', "/etc/resolv.conf", "nameserver 127.0.0.1\n")
        self.cmd('m1', f"pkill -x stubby; sleep 0.5; stubby -g -C {STUBBY_CONF} >/dev/null 2>&1; true")

    def _solve_part2(self, pin: bool = False):
        self._stubby(ca=True, pin=pin)
        self.file('m1', FIREFOX_POLICY, self.firefox_policy(doh=True))
        self.cmd('m3', self.run_commands(self.m3_commands()))
        self.file('m3', RESOLVED_DROPIN, self.resolved_dropin())
        self.cmd('m3', "systemctl enable systemd-resolved >/dev/null 2>&1; systemctl restart systemd-resolved")
        self.file('m3', "/etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0 trust-ad\n")

    def _solve_part3(self):
        self.file('branch', BRANCH_CONF, self.branch_conf())
        self.cmd('branch', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                           "systemctl restart unbound")

    def _solve_part4(self):
        # ns3: its certificate, XoT only, the record of the part (serial + 1)
        self.cmd('ns3', "systemctl stop named 2>/dev/null; true")
        self.cmd('ns3', self.run_commands(self.xot_commands()))
        self._write('ns3', NAMED_OPTIONS, self.ns3_options())
        self._write('ns3', NAMED_LOCAL, self.ns3_conf())
        self._write('ns3', SHOP_FILE, self.shop_zone(xot=True))
        self.cmd('ns3', "named-checkconf -z >/dev/null && systemctl restart named")
        # ns4: strict TLS towards ns3; its copy of the zone removed, so that it transfers again (over TLS)
        self.cmd('ns4', f"systemctl stop named 2>/dev/null; rm -f {SHOP_FILE} {ZONE_DIR}/*.jnl; true")
        self._write('ns4', NAMED_LOCAL, self.ns4_conf())
        self.cmd('ns4', "sleep 1; named-checkconf >/dev/null && systemctl restart named", step=2)

    def _solve_part5(self):
        self.cmd('oldres', "systemctl stop unbound 2>/dev/null; true")
        self.cmd('oldres', self.run_commands(self.oldres_commands()))
        self.file('oldres', OLDRES_CONF, self.oldres_conf())
        self.cmd('oldres', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                           "systemctl restart unbound")

    def _solve_bonus(self):
        # the pin alone, without tls_ca_file: the stubby elements of part 2 stay at 0 (final writes both)
        self._stubby(ca=False, pin=True)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (DoT et DoH sur resolver)",
                                                  en="Part 1: solution (DoT and DoH on resolver)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False,
               description=tr("Partie 2 : solution (stubby et Firefox sur m1, systemd-resolved sur m3)",
                              en="Part 2: solution (stubby and Firefox on m1, systemd-resolved on m3)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (branch transfère en TLS)",
                                                  en="Part 3: solution (branch forwards over TLS)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (XoT entre ns3 et ns4)",
                                                  en="Part 4: solution (XoT between ns3 and ns4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (oldres réparé)",
                                                  en="Part 5: solution (oldres repaired)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (stubby épingle la clé du fournisseur)",
                                                  en="Bonus: solution (stubby pins the provider's key)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : les cinq parties et le bonus.",
                              en="Reference solution: the five parts and the bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included: stubby gets the CA file and the pin."""
        self._solve_part1()
        self._solve_part2(pin=True)
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _a(result) -> set:
    return set(result.rdata('A'))


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip('.')


def _getent_addresses(output: str) -> set:
    """The addresses of a ``getent hosts NAME`` output."""
    return {line.split()[0] for line in (output or '').splitlines() if line.split()}


def _served(result, session: str, addresses: set) -> bool:
    """A kdig query answered over *session* ('TLS' or 'HTTPS') with exactly *addresses*."""
    ok = result.session == session and result.ok and _a(result) == addresses
    return ok and (session != 'HTTPS' or result.http_status == 200)


def _isp_upstreams(conf: dict, address: str, name: str) -> list:
    """The upstreams of a parsed stubby.yml that are the ISP over DoT with its authentication name."""
    return [u for u in conf.get('upstreams', []) if u['address'] == address and _norm(u['auth_name']) == name
            and u['port'] == 853]


def _url(value) -> str:
    return (value or '').strip().lower().rstrip('/')


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _sockets(self, machine: str, process: str, udp: bool = False) -> set:
        """The sockets *process* listens on (one ``ss``, never an error)."""
        out, _ = self.test(machine, "ss -tulnp" if udp else "ss -tlnp", allow_error=True)
        return listening_sockets(out, process)

    def _getent(self, machine: str) -> set:
        out, _ = self.test(machine, f"timeout 5 getent hosts {PROBE_NAME}", timeout=8, allow_error=True)
        return _getent_addresses(out)

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        ip = ns.ip
        transfer_key = (KEY_TRANSFER, d.transfer_secret)
        partner = {d.partner_www}

        # ---------------- the probes' reference resolvers: started, cache emptied ------------------
        self.test('h1', reference_unbound_cmd(), timeout=10, allow_error=True)
        self.test('h2', reference_unbound_cmd(), timeout=10, allow_error=True)

        # ---------------- diagnostics kept in the archive -------------------------------------------
        for m, conf in (('resolver', RESOLVER_CONF), ('branch', BRANCH_CONF), ('oldres', OLDRES_CONF)):
            for c in ("unbound-checkconf 2>&1", f"cat {conf} 2>&1", "systemctl is-active unbound",
                      f"ls -l {UNBOUND_DIR}", "journalctl -u unbound --no-pager -n 20 2>&1"):
                self.test(m, c, allow_error=True)
        for c in ("pgrep -a stubby", f"cat {FIREFOX_POLICY} 2>&1"):
            self.test('m1', c, allow_error=True)
        for c in ("systemctl is-active systemd-resolved", f"cat {RESOLVED_DROPIN} 2>&1", "ss -tnp"):
            self.test('m3', c, allow_error=True)
        for m in ('ns3', 'ns4'):
            for c in ("named-checkconf 2>&1 | head -n 20", f"cat {NAMED_LOCAL} 2>&1", "systemctl is-active named",
                      f"ls -l {BIND_TLS_DIR} {ZONE_DIR}"):
                self.test(m, c, allow_error=True)

        # ---------------- part 1: DoT and DoH on resolver ---------------------------------------------
        resolver_sockets = self._sockets('resolver', 'unbound')
        cert_valid = eval_certificate_validity(self, 'resolver', RESOLVER_CERT, CA_CERT)
        san = [_norm(s) for s in get_certificate_san(self, 'resolver', RESOLVER_CERT)]
        dot = kdig_query(self, 'h1', ip('resolver'), PROBE_NAME, tls=True, ca_file=CLIENT_CA,
                         hostname=d.resolver_name)
        doh = kdig_query(self, 'h1', ip('resolver'), PROBE_NAME, https=True, ca_file=CLIENT_CA,
                         hostname=d.resolver_name)

        # ---------------- part 2 and bonus: the clients of the ISP ------------------------------------
        stubby = get_stubby_conf(self, 'm1', path=STUBBY_CONF)
        stubby_sockets = self._sockets('m1', 'stubby', udp=True)
        resolv_m1 = get_resolv_conf(self, 'm1')
        getent_m1 = self._getent('m1')
        firefox = get_firefox_doh(self, 'm1')
        status_out, _ = self.test('m3', "timeout 5 resolvectl status 2>&1", timeout=8, allow_error=True)
        query_out, _ = self.test('m3', f"timeout 8 resolvectl query {PROBE_NAME} 2>&1", timeout=12, allow_error=True)
        resolv_m3 = get_resolv_conf(self, 'm3')
        getent_m3 = self._getent('m3')

        # ---------------- part 3: branch -------------------------------------------------------------
        branch_answer = dig_query(self, 'h2', ip('branch'), f"{PROBE_NAME} A", timeout=4)
        branch_text, _ = self.test('branch', f"cat {UNBOUND_DIR}/unbound.conf {UNBOUND_DIR}/unbound.conf.d/*.conf "
                                             f"2>/dev/null", allow_error=True)
        branch_conf = parse_unbound_conf(branch_text)

        # ---------------- part 4: XoT -----------------------------------------------------------------
        xfr_out, _ = self.test('h2', kdig_axfr_cmd(ip('ns3'), SHOP, key=transfer_key, tls=True, ca_file=CLIENT_CA,
                                                   hostname=SHOP_PRIMARY), timeout=10, allow_error=True)
        xot = parse_kdig_axfr(xfr_out)
        plain = dig_query(self, 'h2', ip('ns3'), f"{SHOP} AXFR", key=transfer_key, timeout=3)
        keyless_out, _ = self.test('h2', kdig_axfr_cmd(ip('ns3'), SHOP, tls=True, ca_file=CLIENT_CA,
                                                       hostname=SHOP_PRIMARY), timeout=10, allow_error=True)
        keyless = parse_kdig_axfr(keyless_out)
        ns4_journal = get_named_journal(self, 'ns4')
        ns4_transfers = get_named_transfers(self, 'ns4')
        ns4_conf = get_named_conf(self, 'ns4')
        record_ns4 = dig_query(self, 'h2', ip('ns4'), f"{d.xot_label}.{SHOP} A")

        # ---------------- part 5: oldres --------------------------------------------------------------
        old_dot = kdig_query(self, 'h2', ip('oldres'), PROBE_NAME, tls=True, ca_file=CLIENT_CA,
                             hostname=d.oldres_name)
        old_doh = kdig_query(self, 'h2', ip('oldres'), PROBE_NAME, https=True, ca_file=CLIENT_CA,
                             hostname=d.oldres_name)

        # ---------------- derived facts ------------------------------------------------------------------
        cert_ok = cert_valid and d.resolver_name in san
        cert_ip_ok = cert_ok and ip('resolver') in san
        site_served = listens_on(resolver_sockets, 53, ip('resolver'))      # the site still asks in clear
        dot_listens = site_served and listens_on(resolver_sockets, 853)
        doh_listens = site_served and listens_on(resolver_sockets, 443)
        dot_ok = _served(dot, 'TLS', partner)
        doh_ok = _served(doh, 'HTTPS', partner)

        isp_upstreams = _isp_upstreams(stubby, ip('isp'), d.isp_name)
        strict = stubby.get('tls_authentication') == STRICT_STUBBY and stubby['transports'] == TLS_ONLY_STUBBY
        stubby_config = bool(isp_upstreams) and strict and bool(stubby.get('tls_ca_file'))
        m1_through_stubby = (listens_on(stubby_sockets, 53, '127.0.0.1') and resolv_m1['nameservers'] == ['127.0.0.1']
                             and getent_m1 == partner)
        stubby_used = stubby_config and m1_through_stubby
        pin = ns.isp_pin()
        stubby_pin = bool(isp_upstreams) and strict and any(pin in u['pins'] for u in isp_upstreams)
        stubby_pinned = stubby_pin and m1_through_stubby
        status = parse_resolvectl_status(status_out)
        resolved_dot = (status['dns_over_tls'] is True
                        and f"{ip('isp')}#{d.isp_name}" in [s.lower() for s in status['servers']])
        query = parse_resolvectl_query(query_out)
        resolved_used = (resolved_dot and d.partner_www in query['addresses'] and query['encrypted'] is True
                         and resolv_m3['nameservers'] == ['127.0.0.53'] and getent_m3 == partner)
        firefox_ok = (bool(firefox.get('enabled')) and _url(firefox.get('url')) == _url(d.doh_url)
                      and bool(firefox['certificates']))

        forward = unbound_zone_clause(branch_conf, 'forward-zone', '.') or {}
        tls_upstream = ('yes' in [v.lower() for v in forward.get('forward-tls-upstream', [])]
                        or 'yes' in [v.lower() for v in unbound_values(branch_conf, 'server', 'tls-upstream')])
        targets = [forward_target(v) for v in forward.get('forward-addr', [])]
        # {(address, port): name}: unbound keeps the last line of an address and port; it does not check a server
        # that has no name
        servers = {(a, p or (853 if n else 53)): n for a, p, n in targets}
        branch_config = (tls_upstream and servers.get((ip('isp'), 853)) == d.isp_name
                         and all(n for (_, p), n in servers.items() if p == 853))
        branch_ok = branch_config and branch_answer.ok and _a(branch_answer) == partner

        xot_served = xot.ok and xot.transport == 'TLS' and xot.port == 853
        xot_ok = xot_served and not keyless.records
        plain_refused = xot_served and plain.error == 'transfer failed'     # refused by a server that answers
        port4, tls4 = primaries_tls(named_zone(ns4_conf, SHOP), ip('ns3'))
        block4 = ns4_conf.get('tls', {}).get(tls4) if tls4 else None
        tls_port4 = tls4 is not None and port4 in (None, 853)               # 853: the default port with tls
        secondary_strict = bool(tls_port4 and block4 and block4.get('ca-file')
                                and _norm(block4.get('remote-hostname')) == SHOP_PRIMARY)
        tls_transfers = [e for e in journal_events(ns4_journal + ns4_transfers, 'transfer', SHOP)
                         if e.get('port') == 853 and (e['status'] or '').startswith(('success', 'up to date'))]
        secondary_over_tls = bool(tls_transfers) and tls_port4
        xot_record = secondary_over_tls and _a(record_ns4) == {d.xot_ip}

        old_dot_ok = _served(old_dot, 'TLS', partner)
        old_doh_ok = _served(old_doh, 'HTTPS', partner)

        # ---------------- the session ----------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="c97f9412c52075a3",
            description=tr("""
Lisez l'onglet **Informations** : c'est le cours (pourquoi chiffrer, DoT / DoH / DoQ / XoT, le
certificat d'un serveur DNS, unbound en DoT et DoH, les clients kdig, stubby, systemd-resolved et
Firefox, le transfert en TLS, XoT, l'épinglage, le diagnostic). Cette page décrit la maquette, ce qui
est en place au départ, les **valeurs propres à votre instance** et le déroulement du TP.

Ce TP fait suite à **DNS 2** et au TP **TLS** (AC, demande de signature, extensions). Comme DNS 2, il
se déroule dans un **Internet miniature fermé** : une **racine privée** `.` et le TLD `{tld}.`
remplacent le vrai DNS. Aucune zone n'est signée (DNSSEC est le sujet de DNS 3).

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site, affiché sur votre écran : `kdig`, `stubby`, **`firefox`** : partie 2 et bonus |
| `m3` | net1 | `{m3}` | poste du site avec systemd : `systemd-resolved` : partie 2 |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**), en service en clair : partie 1 |
| `ns3` | net1 | `{ns3}` | `{primary}`, primaire de `{shop}` (**bind9**) : partie 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | la racine privée `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : `{tld}.` et quelques zones dont `{partner}` (pas de terminal) |
| `isp` | net2 | `{isp}` | le résolveur du fournisseur d'accès, `{isp_name}` (pas de terminal) |
| `branch` | net2 | `{branch}` | le résolveur d'une agence (**unbound**) : partie 3 |
| `ns4` | net2 | `{ns4}` | `{secondary}`, secondaire de `{shop}` chez un hébergeur : partie 4 |
| `oldres` | net2 | `{oldres}` | un ancien résolveur DoT / DoH, `{oldres_name}`, en panne : partie 5 |
| `m2` | net2 | `{m2}` | poste extérieur ; il utilise le résolveur de son fournisseur d'accès (`/etc/resolv.conf`) |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : toute autre résolution passe
  par le DNS. `root` et `tld` servent leurs zones ; `resolver` sert le site **en clair** (`m1`, `m3`
  et `ns3` l'utilisent) ; `ns3` et `ns4` servent `{shop}`, transférée de l'un à l'autre avec la clé
  TSIG `{key}` sur TCP 53 ; `branch` et `oldres` ne servent rien d'utile.
- **Le fournisseur d'accès** `isp` ne sert **que du chiffré** sur son adresse : DoT sur le port 853
  et DoH sur le port 443 au chemin `{doh_path}`. Un client qui lui parle en clair n'obtient rien.
- **L'AC du TP** `{ca_cn}` : son certificat et sa clé sont dans `{ca_dir}/` sur `resolver`, `ns3`
  et `oldres` (pour signer) ; son certificat seul est `{client_ca}` sur `m1`, `m2`, `m3` et
  `branch`, et `{ns4_ca}` sur `ns4`. Il est déjà dans le magasin du système de `m1` et de `branch`,
  et dans la politique de Firefox sur `m1` (`{policy}`), mais **pas** dans celui de `m3`.
""").format(tld=TLD, m1=ip('m1'), m3=ip('m3'), resolver=ip('resolver'), ns3=ip('ns3'), primary=SHOP_PRIMARY,
            shop=SHOP, r1_net1=_ip(d.ips.r1_net1), r1_net2=_ip(d.ips.r1_net2), root=ip('root'), root_ns=ROOT_NS,
            tld_ip=ip('tld'), tld_ns=TLD_NS, partner=PARTNER, isp=ip('isp'), isp_name=d.isp_name,
            branch=ip('branch'), ns4=ip('ns4'), secondary=SHOP_SECONDARY, oldres=ip('oldres'),
            oldres_name=d.oldres_name, m2=ip('m2'), key=KEY_TRANSFER, doh_path=d.doh_path, ca_cn=CA_CN,
            ca_dir=CA_DIR, client_ca=CLIENT_CA, ns4_ca=NS4_CA, policy=FIREFOX_POLICY)
            + tr("""
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles.

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseaux `net1` / `net2` | `{net1}` / `{net2}` |
| nom DoT / DoH de `resolver` (partie 1) | `{resolver_name}` |
| résolveur du fournisseur d'accès | `{isp_name}` = `{isp}` ; DoT port 853 ; DoH `{doh_url}` |
| clé TSIG des transferts de `{shop}` | `{key}` : `{secret}` |
| enregistrement à faire passer en XoT (partie 4) | `{record}.{shop}` → `{record_ip}` |
| ancien résolveur (partie 5) | `{oldres_name}` = `{oldres}` |
| nom à résoudre pour vos essais | `{probe}` |
""").format(net1=d.nets.net1, net2=d.nets.net2, resolver_name=d.resolver_name, isp_name=d.isp_name, isp=ip('isp'),
            doh_url=d.doh_url, shop=SHOP, key=KEY_TRANSFER, secret=d.transfer_secret, record=d.xot_label,
            record_ip=d.xot_ip, oldres_name=d.oldres_name, oldres=ip('oldres'), probe=PROBE_NAME)
            + tr("""
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres machines
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. DoT et DoH sur le résolveur du site | 13 | @@ref:certificate@@, @@ref:unbound@@, @@ref:kdig@@ |
| 2. Des clients chiffrés pour le fournisseur d'accès | 11 | @@ref:stubby@@, @@ref:resolved@@, @@ref:firefox@@ |
| 3. L'agence transfère en TLS | 5 | @@ref:forward@@ |
| 4. Des transferts de zone chiffrés (XoT) | 13 | @@ref:xot@@ |
| 5. Dépannage d'un résolveur DoT / DoH | 10 | @@ref:diagnosis@@ |
| Bonus. Épingler la clé du fournisseur | +4 | @@ref:pinning@@ |

L'évaluation (≈ 20 s) interroge les serveurs tels qu'ils tournent au moment où elle est lancée,
depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, qui connaissent l'AC du TP et
vérifient les certificats (nom et chaîne) ; elle lit les fichiers et les services de `m1`, `m3`,
`branch` et `ns4`, et le journal de `ns4`. Les fichiers sont attendus aux emplacements indiqués dans
chaque partie.
""")
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa
  partie, `final` toutes ; compter une vingtaine de secondes avant l'évaluation. `solve_bonus` écrit
  un `stubby.yml` avec l'empreinte seule (sans `tls_ca_file`) : les éléments stubby de la partie 2
  restent à 0 ; `final` écrit les deux.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2) font tourner chacune un unbound de
  référence sur la racine privée (`{ref_conf}`), relancé et vidé à chaque évaluation ; celui de `h2`
  sert aussi de résolveur à `m2` et `ns4`. L'AC y est dans `{client_ca}`.
- Empreinte SPKI de la clé du fournisseur : `{pin}`.
- Pannes de `oldres` dans ce projet : {faults}.
""").format(h1=ip('h1'), h2=ip('h2'), ref_conf=REFERENCE_UNBOUND_CONF, client_ca=CLIENT_CA, pin=ns.isp_pin(),
            faults=", ".join(f"`{f}`" for f in d.faults))),
        )

        # =====================================================================
        # Partie 1 — DoT et DoH sur le résolveur du site
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — DoT et DoH sur le résolveur du site"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un certificat et deux transports chiffrés pour resolver"),
            hash="575423e175aa796d",
            description=tr("""
Sections @@ref:certificate@@, @@ref:unbound@@ et @@ref:kdig@@. `resolver` (`{resolver_ip}`) sert le
site en clair (`{conf}`). Il doit aussi servir DoT et DoH sous le nom **`{name}`**.

1. Sur `resolver`, dans `{ca_dir}` (l'AC du TP : `{ca_cert}` et sa clé `{ca_key}`) : créez une clé
   RSA `{key}`, une demande de signature pour `{name}`, puis un certificat `{cert}` signé par l'AC,
   valable un an, avec `subjectAltName` = `DNS:{name}` **et** `IP:{resolver_ip}`, et
   `extendedKeyUsage = serverAuth`. Vérifiez-le : `openssl x509 -in {cert} -noout -text`,
   `openssl verify -CAfile {ca_cert} {cert}`.
2. Dans `{conf}`, ajoutez les interfaces `0.0.0.0@853` (DoT) et `0.0.0.0@443` (DoH, au chemin par
   défaut `/dns-query`), `tls-service-key` et `tls-service-pem` ; `unbound-checkconf`, `systemctl restart unbound`,
   `ss -tlnp | grep unbound`.
3. Depuis `m1` (l'AC y est dans `{client_ca}`) :
   `kdig @{resolver_ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, la même chose en DoH
   (`+https`), puis avec `+tls-hostname=autre.{site}` (que se passe-t-il ?), et enfin
   `kdig @{resolver_ip} +tls {probe}` (opportuniste).
4. Sur `resolver`, `tcpdump -n -A -i eth0 port 53 or port 853` pendant un `dig {probe}` puis un
   `kdig +tls` depuis `m1` : que lit-on dans chaque cas ?
""").format(resolver_ip=ip('resolver'), conf=RESOLVER_CONF, name=d.resolver_name, ca_dir=CA_DIR, ca_cert=CA_CERT,
            ca_key=CA_KEY, key=RESOLVER_KEY, cert=RESOLVER_CERT, client_ca=CLIENT_CA, probe=PROBE_NAME, site=SITE_ZONE)
            + hint(tr("""
**Indice 1.** La clé, la demande et la signature, commande par commande, sont dans la section @@ref:openssl@@ ; le rôle
du SAN dans la section @@ref:certificate@@ ; les lignes de la clause `server:` dans la section
@@ref:unbound@@ ; les options de `kdig` dans la section @@ref:kdig@@.
"""))
            + hint(tr("""
**Indice 2.**

- Les extensions sont ajoutées à la **signature** (`openssl x509 -req … -extfile`), pas à la demande.
  `openssl x509 -in {cert} -noout -ext subjectAltName` doit montrer `DNS:` et `IP Address:`.
- Gardez `interface: 0.0.0.0` : les machines du site utilisent encore le port 53.
- unbound ne démarre pas : `journalctl -u unbound` ; `key values mismatch`, la clé et le certificat ne vont
  pas ensemble. Après plusieurs échecs, `systemctl reset-failed unbound` avant le `restart`.
- `handshake failed (Error in the certificate.)` alors que `kdig @{resolver_ip} +tls {probe}` répond : le
  transport marche, c'est le certificat qui est refusé (nom absent du SAN, ou autre AC).
""").format(cert=RESOLVER_CERT, resolver_ip=ip('resolver'), probe=PROBE_NAME), level=2)
            + hint(tr("""
**Indice 3.** Sur `resolver` :

```
{commands}```

puis `{conf}` en entier :

```
{unbound}```

puis `unbound-checkconf` et `systemctl restart unbound`.
""").format(commands=ns.shown(ns.resolver_commands()), conf=RESOLVER_CONF, unbound=ns.resolver_conf()), level=3)
            + instructor(tr("""
**Solution.** Sur `resolver` :

```
{commands}```

puis `{conf}` :

```
{unbound}```

et `unbound-checkconf`, `systemctl restart unbound`. Avec un autre nom, kdig dit `;; WARNING: TLS,
handshake failed (Error in the certificate.)` ; `+tls` seul passe sans rien vérifier. tcpdump montre
le nom demandé en clair sur le port 53, rien de lisible sur le port 853. Évaluation depuis la sonde de
`net1` : le certificat de `{cert}` vérifié avec l'AC et son SAN (le nom, l'adresse), unbound à
l'écoute sur 853 et 443, et toujours sur 53 (sans lui, ces deux points sont perdus), `{probe}` =
`{www}` en DoT puis en DoH (`/dns-query`, statut 200), avec l'AC et le nom `{name}`.
""").format(commands=ns.shown(ns.resolver_commands()), conf=RESOLVER_CONF, unbound=ns.resolver_conf(),
            cert=RESOLVER_CERT, probe=PROBE_NAME, www=d.partner_www, name=d.resolver_name)),
        )
        self.add_grade_element(title=no_tr("dns_certificate"), max_grade=2, grade_part=part1, grade=2 * int(cert_ok),
                               description=tr("le certificat de resolver est signé par l'AC du TP et porte le nom "
                                              "{name}").format(name=d.resolver_name))
        self.add_grade_element(title=no_tr("certificate_ip"), max_grade=1, grade_part=part1, grade=int(cert_ip_ok),
                               description=tr("le SAN du certificat porte aussi l'adresse de resolver"))
        self.add_grade_element(title=no_tr("dot_listens"), max_grade=1, grade_part=part1, grade=int(dot_listens),
                               description=tr("unbound écoute le port TCP 853 sur resolver, et toujours "
                                              "le port 53"))
        self.add_grade_element(title=no_tr("dot"), max_grade=4, grade_part=part1, grade=4 * int(dot_ok),
                               description=tr("une requête DoT vérifiée (AC du TP, nom {name}) est servie").format(
                                   name=d.resolver_name))
        self.add_grade_element(title=no_tr("doh_listens"), max_grade=1, grade_part=part1, grade=int(doh_listens),
                               description=tr("unbound écoute le port TCP 443 sur resolver, et toujours "
                                              "le port 53"))
        self.add_grade_element(title=no_tr("doh"), max_grade=4, grade_part=part1, grade=4 * int(doh_ok),
                               description=tr("une requête DoH vérifiée (AC du TP, nom {name}, /dns-query) est "
                                              "servie").format(name=d.resolver_name))

        # =====================================================================
        # Partie 2 — Des clients chiffrés pour le fournisseur d'accès
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"),
                                    tr("Partie 2 — Des clients chiffrés pour le fournisseur d'accès"))
        self.question_dummy(
            section=self.section(0),
            title=tr("stubby sur m1"),
            hash="1023d5ccb11fdf79",
            description=tr("""
Sections @@ref:transports@@ et @@ref:stubby@@. Le fournisseur d'accès offre un résolveur **chiffré
seulement** : `{isp_name}` (`{isp_ip}`), DoT sur le port 853, DoH à `{doh_url}` ; il ne répond pas en
clair sur son adresse. `m1` (l'AC du TP est dans son magasin système et dans `{client_ca}`) doit
l'utiliser pour toutes ses résolutions.

1. Depuis `m1` : `dig @{isp_ip} {probe}` (rien), puis
   `kdig @{isp_ip} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}` et
   `kdig @{isp_ip} +https={doh_path} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}`.
2. Écrivez `{stubby_conf}` : DoT seulement, authentification exigée
   (`GETDNS_AUTHENTICATION_REQUIRED`), `tls_ca_file` = l'AC du TP, écoute sur `127.0.0.1`, un seul
   serveur : `{isp_ip}`, port 853, `tls_auth_name: "{isp_name}"`.
3. `stubby -i -C {stubby_conf}`, puis lancez-le en arrière-plan (`stubby -g -C {stubby_conf}`) et
   faites-en le résolveur de `m1` : `/etc/resolv.conf` = `nameserver 127.0.0.1`, seul. Vérifiez avec
   `getent hosts {probe}` et `ss -tnp | grep :853`.
""").format(isp_name=d.isp_name, isp_ip=ip('isp'), doh_url=d.doh_url, client_ca=CLIENT_CA, probe=PROBE_NAME,
            doh_path=d.doh_path, stubby_conf=STUBBY_CONF)
            + hint(tr("""
**Indice 1.** Un `stubby.yml` complet, avec le sens de chaque ligne, est dans la section @@ref:stubby@@ ; les options
de `kdig` dans la section @@ref:kdig@@. L'adresse et le nom du serveur sont dans le tableau des valeurs
de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- Remplacez le contenu de `{stubby_conf}` : le fichier du paquet désigne d'autres serveurs.
- YAML : des espaces, jamais de tabulation ; `tls_port` et `tls_auth_name` sont alignés sous
  `address_data`, qui suit le tiret. `stubby -i -C {stubby_conf}` donne la ligne d'une faute.
- `GETDNS_TRANSPORT_TLS` est seul dans `dns_transport_list` : avec UDP ou TCP dans la liste, stubby peut
  envoyer les noms en clair.
- Commencez par la commande `kdig` avec `+tls-ca` et `+tls-hostname={isp_name}` : si elle répond, une panne
  de stubby est dans son fichier. `stubby -l -C {stubby_conf}` au premier plan montre son journal
  (`Verify failed` et la raison, si le certificat est refusé).
- `Not starting because a running stubby was found` : l'ancien tourne toujours, avec l'ancienne
  configuration ; `pkill -x stubby` avant de le relancer.
- `getent hosts {probe}` n'affiche rien : `ss -tulnp | grep stubby` doit montrer `127.0.0.1:53`, et
  `/etc/resolv.conf` une seule ligne `nameserver`.
""").format(stubby_conf=STUBBY_CONF, isp_name=d.isp_name, probe=PROBE_NAME), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, `{stubby_conf}` en entier :

```
{stubby}```

puis :

```
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
getent hosts {probe}
```
""").format(stubby_conf=STUBBY_CONF, stubby=ns.stubby_conf(), probe=PROBE_NAME), level=3)
            + instructor(tr("""
**Solution.** `{stubby_conf}` :

```
{stubby}```

puis `pkill -x stubby ; stubby -g -C {stubby_conf}` et `echo nameserver 127.0.0.1 > /etc/resolv.conf`.
Le `dig` en clair n'obtient rien (*connection refused*). Évaluation : un serveur `{isp_ip}` port 853 de
nom `{isp_name}` avec `tls_ca_file` et l'authentification exigée, `GETDNS_TRANSPORT_TLS` seul dans
`dns_transport_list` ; stubby à l'écoute sur `127.0.0.1:53`,
`/etc/resolv.conf` à `127.0.0.1` seul et `getent hosts {probe}` = `{www}`.
""").format(stubby_conf=STUBBY_CONF, stubby=ns.stubby_conf(), isp_ip=ip('isp'), isp_name=d.isp_name,
            probe=PROBE_NAME, www=d.partner_www)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("systemd-resolved sur m3"),
            hash="e331b5a1bd94e9c1",
            description=tr("""
Section @@ref:resolved@@. `m3` (`{m3_ip}`) est un poste avec systemd ; `systemd-resolved` y est
installé mais arrêté, et son `/etc/resolv.conf` désigne encore `resolver`. Il doit, lui aussi, ne
plus résoudre qu'en DoT, par le fournisseur d'accès.

1. Installez l'AC du TP (`{client_ca}`) dans le magasin du système de `m3` (`{system_ca}`, puis
   `update-ca-certificates`).
2. Créez le répertoire `{dropin_dir}`, puis écrivez `{dropin}` : le serveur `{isp_ip}` avec son nom
   `{isp_name}`, DoT obligatoire, tous les domaines (`Domains=~.`).
   `systemctl enable --now systemd-resolved` (`restart` ensuite).
3. `/etc/resolv.conf` = `nameserver 127.0.0.53` (et `options edns0 trust-ad`). Vérifiez avec
   `resolvectl status`, `resolvectl query {probe}`, `getent hosts {probe}`, `ss -tnp | grep :853`.
   Que donne `resolvectl query` si l'AC n'est pas installée ?
""").format(m3_ip=ip('m3'), client_ca=CLIENT_CA, system_ca=SYSTEM_CA, dropin=RESOLVED_DROPIN,
            dropin_dir=RESOLVED_DROPIN.rsplit('/', 1)[0], isp_ip=ip('isp'), isp_name=d.isp_name, probe=PROBE_NAME)
            + hint(tr("""
**Indice 1.** Le fichier à écrire, le magasin du système et les commandes `resolvectl` sont dans la section
@@ref:resolved@@ ; la différence entre les profils opportuniste et strict, dans la section
@@ref:certificate@@.
"""))
            + hint(tr("""
**Indice 2.**

- `update-ca-certificates` doit dire `1 added` ; il ne lit que les fichiers en `.crt`.
- Le répertoire `{dropin_dir}` se crée avant le fichier. Celui-ci commence par la ligne `[Resolve]`
  et il est relu par `systemctl restart systemd-resolved`.
- `resolvectl status` doit montrer `+DNSOverTLS` et le serveur suivi de `#{isp_name}`.
- `resolve call failed: All attempts to contact name servers or networks failed` alors que `status` est
  bon : l'AC manque dans le magasin, ou le nom après `#` n'est pas celui du certificat.
- `resolvectl query` réussit, mais `ss` ne montre pas le port 853 pour `getent` : `/etc/resolv.conf`
  désigne encore `resolver`.
""").format(isp_name=d.isp_name, dropin_dir=RESOLVED_DROPIN.rsplit('/', 1)[0]), level=2)
            + hint(tr("""
**Indice 3.** Sur `m3`, l'AC, et le répertoire du fichier à écrire :

```
{commands}```

puis `{dropin}` :

```
{conf}```

puis `/etc/resolv.conf` en entier :

```
nameserver 127.0.0.53
options edns0 trust-ad
```

et `systemctl enable systemd-resolved`, `systemctl restart systemd-resolved`.
""").format(commands=ns.shown([*ns.m3_commands(), "mkdir -p " + RESOLVED_DROPIN.rsplit('/', 1)[0]]),
                  dropin=RESOLVED_DROPIN, conf=ns.resolved_dropin()), level=3)
            + instructor(tr("""
**Solution.** Sur `m3` :

```
{commands}```

`{dropin}` :

```
{conf}```

puis `systemctl enable --now systemd-resolved` (ou `restart`), et `/etc/resolv.conf` :
`nameserver 127.0.0.53` et `options edns0 trust-ad`. Sans l'AC, la vérification du certificat
échoue et `resolvectl query` ne donne rien. Évaluation : `resolvectl status` montre `+DNSOverTLS` et
le serveur `{isp_ip}#{isp_name}` ; `resolvectl query {probe}` donne `{www}` avec `encrypted transport:
yes`, `/etc/resolv.conf` désigne `127.0.0.53` seul et `getent hosts {probe}` donne `{www}`.
""").format(commands=ns.shown([*ns.m3_commands(), "mkdir -p " + RESOLVED_DROPIN.rsplit('/', 1)[0]]),
            dropin=RESOLVED_DROPIN, conf=ns.resolved_dropin(),
            isp_ip=ip('isp'), isp_name=d.isp_name, probe=PROBE_NAME, www=d.partner_www)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Firefox sur m1"),
            hash="85cf132895ae6f65",
            description=tr("""
Section @@ref:firefox@@. Lancez `firefox` sur `m1` (il s'affiche sur votre écran) : `about:policies`
montre la politique déjà en place, qui installe l'AC du TP. Cette politique est `{policy}`
(`{dist_policy}` est un lien vers ce fichier).

1. Ajoutez-lui le DoH du fournisseur : `"DNSOverHTTPS": {{"Enabled": true, "ProviderURL":
   "{doh_url}", "Fallback": false}}`, en gardant `Certificates` (`Fallback` à `false` : DoH
   seulement, sans repli sur le résolveur du système). Fermez Firefox, relancez-le, vérifiez
   `about:policies`.
2. Faites demander à Firefox un nom de `{tld}.` (par exemple `http://{probe}/`, même sans serveur
   web), puis ouvrez `about:networking#dns` : la colonne TRR dit si le nom a été résolu par DoH.
""").format(policy=FIREFOX_POLICY, dist_policy=FIREFOX_DIST_POLICY, doh_url=d.doh_url, tld=TLD, probe=PROBE_NAME)
            + hint(tr("""
**Indice 1.** Un `policies.json` avec un certificat et DoH est à la fin de la section @@ref:firefox@@ ; l'URL du
fournisseur est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- `DNSOverHTTPS` se place **dans** `policies`, à côté de `Certificates`, avec une virgule entre les deux.
  `python3 -m json.tool {policy}` montre une faute de syntaxe et sa ligne. `true` et `false`
  s'écrivent sans guillemets.
- Gardez `Certificates` : sans l'AC du TP, Firefox refuse le serveur DoH.
- Le chemin de l'URL est celui du fournisseur, `{doh_path}`, pas `/dns-query`.
- Firefox lit la politique à son démarrage : fermez toutes ses fenêtres avant de le relancer.
""").format(policy=FIREFOX_POLICY, doh_path=d.doh_path), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, `{policy}` en entier :

```
{json}```
""").format(policy=FIREFOX_POLICY, json=ns.firefox_policy(doh=True)), level=3)
            + instructor(tr("""
**Solution.** `{policy}` :

```
{json}```

Évaluation : une politique (ou, à défaut, `network.trr.mode` 2 ou 3 avec `network.trr.uri` dans le
profil) qui active DoH vers `{doh_url}`, chemin compris, et un certificat installé par la politique
(`Certificates`). `Fallback` n'est pas noté : sans lui, Firefox reste ici au résolveur du système, et la
colonne TRR dit `false`.
""").format(policy=FIREFOX_POLICY, json=ns.firefox_policy(doh=True), doh_url=d.doh_url)),
        )
        self.add_grade_element(title=no_tr("stubby_config"), max_grade=2, grade_part=part2,
                               grade=2 * int(stubby_config),
                               description=tr("stubby.yml : TLS seul, le fournisseur sur le port 853 avec son "
                                              "nom, une AC (tls_ca_file), l'authentification exigée"))
        self.add_grade_element(title=no_tr("stubby_used"), max_grade=2, grade_part=part2, grade=2 * int(stubby_used),
                               description=tr("stubby tourne sur 127.0.0.1, m1 l'utilise (resolv.conf) et résout "
                                              "{probe}").format(probe=PROBE_NAME))
        self.add_grade_element(title=no_tr("resolved_dot"), max_grade=2, grade_part=part2, grade=2 * int(resolved_dot),
                               description=tr("systemd-resolved sur m3 : DoT obligatoire vers {server}").format(
                                   server=f"{ip('isp')}#{d.isp_name}"))
        self.add_grade_element(title=no_tr("resolved_used"), max_grade=3, grade_part=part2,
                               grade=3 * int(resolved_used),
                               description=tr("m3 résout {probe} par systemd-resolved, en transport chiffré").format(
                                   probe=PROBE_NAME))
        self.add_grade_element(title=no_tr("firefox_doh"), max_grade=2, grade_part=part2, grade=2 * int(firefox_ok),
                               description=tr("politique de Firefox sur m1 : le DoH du fournisseur ({url}) "
                                              "et l'AC installée").format(
                                   url=d.doh_url))

        # =====================================================================
        # Partie 3 — L'agence transfère en TLS
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — L'agence transfère en TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("branch transfère au fournisseur en DoT"),
            hash="f20d10b718752c13",
            description=tr("""
Section @@ref:forward@@. `branch` (`{branch_ip}`) est le résolveur d'une agence. Son unbound
(`{conf}`) confie toutes les questions au fournisseur d'accès, mais en clair : depuis `m2`,
`dig @{branch_ip} {probe}` répond `SERVFAIL`. L'AC du TP est déjà dans le magasin du système de
`branch` (`{bundle}`).

1. Lisez `{conf}` et `journalctl -u unbound` ; regardez ce qui part vers le fournisseur
   (`tcpdump -n -i eth0 host {isp_ip}`) pendant un `dig @127.0.0.1 {probe}` sur `branch`.
2. Faites-le transférer en DoT, en vérifiant le certificat du fournisseur (`{isp_name}`) :
   `unbound-checkconf`, `systemctl restart unbound`, `unbound-control list_forwards`, puis
   `dig @{branch_ip} {probe}` depuis `m2`.
""").format(branch_ip=ip('branch'), conf=BRANCH_CONF, probe=PROBE_NAME, bundle=SYSTEM_BUNDLE, isp_ip=ip('isp'),
            isp_name=d.isp_name)
            + hint(tr("""
**Indice 1.** Les trois éléments d'un transfert en TLS (l'adresse avec son port et son nom, l'option qui demande TLS,
les AC de confiance) sont dans la section @@ref:forward@@.
"""))
            + hint(tr("""
**Indice 2.**

- `tls-cert-bundle` va dans la clause `server:`, `forward-tls-upstream` dans `forward-zone:`.
- `ADRESSE@853#NOM` s'écrit sans espace : après un espace, `#` commence un commentaire. Sans le nom,
  unbound chiffre mais ne vérifie pas à qui il parle : la nouvelle ligne remplace l'ancienne.
- Toujours `SERVFAIL` : `journalctl -u unbound` sur `branch` donne la raison (`unable to get local issuer
  certificate` : unbound ne connaît pas l'AC) ; depuis `m2`,
  `kdig @{isp_ip} +tls-ca=/root/ca.tp.pem +tls-hostname={isp_name} …` dit si le fournisseur répond.
- `unbound-control list_forwards` ne montre que l'adresse, ni le port ni TLS : `ss -tn | grep :853` sur
  `branch`, juste après une question, montre la connexion.
""").format(isp_name=d.isp_name, isp_ip=ip('isp')), level=2)
            + hint(tr("""
**Indice 3.** Sur `branch`, `{conf}` en entier :

```
{unbound}```

puis `unbound-checkconf` et `systemctl restart unbound`.
""").format(conf=BRANCH_CONF, unbound=ns.branch_conf()), level=3)
            + instructor(tr("""
**Solution.** `{conf}` :

```
{unbound}```

et `systemctl restart unbound`. Évaluation : depuis la sonde de `net2`, `{probe}` = `{www}` par
`branch`, dont la configuration transfère `.` en TLS (`forward-tls-upstream: yes`) à
`{isp_ip}@853#{isp_name}`, et à aucun serveur du port 853 sans son nom.
""").format(conf=BRANCH_CONF, unbound=ns.branch_conf(), probe=PROBE_NAME, www=d.partner_www, isp_ip=ip('isp'),
            isp_name=d.isp_name)),
        )
        self.add_grade_element(title=no_tr("branch_forwards_tls"), max_grade=4, grade_part=part3,
                               grade=4 * int(branch_ok),
                               description=tr("branch résout {probe} en transférant au fournisseur en TLS").format(
                                   probe=PROBE_NAME))
        self.add_grade_element(title=no_tr("branch_config"), max_grade=1, grade_part=part3, grade=int(branch_config),
                               description=tr("branch : forward-tls-upstream, le fournisseur avec son nom dans "
                                              "forward-addr, aucun serveur TLS sans nom"))

        # =====================================================================
        # Partie 4 — Des transferts de zone chiffrés (XoT)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Des transferts de zone chiffrés (XoT)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Le primaire ns3 en XoT"),
            hash="af828fa1a786304b",
            description=tr("""
Section @@ref:xot@@. `{shop}` est servie par `ns3` (`{ns3_ip}`, `{primary}`, primaire) et `ns4`
(`{ns4_ip}`, `{secondary}`, secondaire chez un hébergeur). Les transferts traversent Internet,
authentifiés par la clé TSIG `{key}` (déclarée dans `{named_local}` des deux serveurs), mais le
contenu de la zone passe en clair. Ils doivent passer en **XoT**, et seulement en XoT.

1. Sur `ns3`, créez le répertoire `{tls_dir}`. Puis, dans `{ca_dir}` : une clé `{xot_key}` et un
   certificat `{xot_cert}` signé par l'AC du TP pour `{primary}` (SAN `DNS:{primary}` et
   `IP:{ns3_ip}`, `serverAuth`), donnés à `bind` (`chown bind:bind`, la clé en `640`).
2. Dans `{named_local}`, un bloc `tls "{xot_tls}"` avec ce certificat et cette clé ; dans
   `{named_options}`, `listen-on port 853 tls {xot_tls} {{ any; }};` en plus du
   `listen-on {{ any; }};` ; dans la zone, `allow-transfer port 853 transport tls {{ key {key}; }};`
   à la place de l'`allow-transfer` actuel. `named-checkconf`, `systemctl restart named`,
   `ss -tlnp | grep named`.
3. Depuis `m2` : `dig -y hmac-sha256:{key}:SECRET @{ns3_ip} {shop} AXFR` (refusé), puis
   `kdig -y hmac-sha256:{key}:SECRET @{ns3_ip} +tls-ca={client_ca} +tls-hostname={primary} -t AXFR {shop}.`,
   et la même commande sans `-y` (refusée aussi).
""").format(shop=SHOP, ns3_ip=ip('ns3'), primary=SHOP_PRIMARY, ns4_ip=ip('ns4'), secondary=SHOP_SECONDARY,
            key=KEY_TRANSFER, named_local=NAMED_LOCAL, tls_dir=BIND_TLS_DIR, ca_dir=CA_DIR, xot_key=XOT_KEY, xot_cert=XOT_CERT,
            xot_tls=XOT_TLS, named_options=NAMED_OPTIONS, client_ca=CLIENT_CA)
            + hint(tr("""
**Indice 1.** Le bloc `tls`, l'écoute et l'`allow-transfer` du primaire sont dans la section @@ref:xot@@ ; le
certificat s'émet comme dans la section @@ref:openssl@@.
"""))
            + hint(tr("""
**Indice 2.**

- `{tls_dir}/` se crée sur `ns3` avant de lancer `openssl`, qui y écrit la clé et le certificat.
- `listen-on {{ any; }};` reste : avec la seule ligne du port 853, `ns3` ne répondrait plus sur le port 53.
- Un seul `allow-transfer` dans la zone : le nouveau remplace l'ancien (sinon `'allow-transfer' redefined`).
  Il garde `key {key};` : avec `any`, n'importe qui obtiendrait la zone par TLS.
- named ne démarre pas, et son journal dit `Permission denied` puis `TLS error` : la clé n'est pas lisible
  par `bind`, ce que `named-checkconf` lancé par root ne voit pas.
- `; Transfer failed.` pour le `dig` sur le port 53 est le résultat attendu ; `dig @{ns3_ip} {shop} SOA`
  doit toujours répondre.
""").format(tls_dir=BIND_TLS_DIR, ns3_ip=ip('ns3'), shop=SHOP, key=KEY_TRANSFER), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns3`, le certificat :

```
{commands}```

puis `{named_local}` en entier :

```
{conf}```

`{named_options}` en entier :

```
{options}```

puis `named-checkconf` et `systemctl restart named`.
""").format(commands=ns.shown(ns.xot_commands()), named_local=NAMED_LOCAL, conf=ns.ns3_conf(),
                  named_options=NAMED_OPTIONS, options=ns.ns3_options()), level=3)
            + instructor(tr("""
**Solution.** Sur `ns3` :

```
{commands}```

`{named_local}` :

```
{conf}```

`{named_options}` :

```
{options}```

puis `named-checkconf` et `systemctl restart named`.
""").format(commands=ns.shown(ns.xot_commands()), named_local=NAMED_LOCAL, conf=ns.ns3_conf(),
            named_options=NAMED_OPTIONS, options=ns.ns3_options())),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Le secondaire ns4 en XoT"),
            hash="2140b3d81127eba3",
            description=tr("""
Section @@ref:xot@@.

1. Sur `ns4` (l'AC du TP y est dans `{ns4_ca}`), déclarez un bloc `tls "{ns4_tls}"` qui vérifie le
   primaire (`ca-file` et `remote-hostname "{primary}"`), et prenez la zone sur le port 853 avec ce
   bloc : `primaries {{ {ns3_ip} port 853 key {key} tls {ns4_tls}; }};`. `named-checkconf`,
   `systemctl restart named`, `journalctl -u named -n 20`.
2. Sur `ns3`, ajoutez à `{shop_file}` l'enregistrement **`{record}.{shop}` → `{record_ip}`**,
   incrémentez le serial, `rndc reload {shop}`. Vérifiez que `ns4` le sert
   (`dig @{ns4_ip} {record}.{shop}`) et que son journal montre un transfert par le port 853
   (`rndc retransfer {shop}` sur `ns4` force un transfert).
3. Essayez un `remote-hostname` faux : que dit le journal de `ns4` ?
""").format(ns4_ca=NS4_CA, ns4_tls=NS4_TLS, primary=SHOP_PRIMARY, ns3_ip=ip('ns3'), key=KEY_TRANSFER,
            shop_file=SHOP_FILE, record=d.xot_label, shop=SHOP, record_ip=d.xot_ip, ns4_ip=ip('ns4'))
            + hint(tr("""
**Indice 1.** La configuration du secondaire, les lignes de son journal et `rndc retransfer` sont dans la section
@@ref:xot@@ ; l'enregistrement à ajouter est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- `ns3` doit déjà servir le port 853 (question précédente).
- `primaries` désigne le bloc par son nom, après le mot `tls` ; la nouvelle ligne remplace l'ancienne.
- Dans le journal de `ns4`, lisez le port après `#` : `#53` est un transfert d'avant, `#853` un transfert
  XoT. Rien de neuf ? `ns4` a déjà ce serial : `rndc retransfer {shop}`.
- `TLS peer certificate verification failed` : `remote-hostname` n'est pas `{primary}`, ou `ca-file`
  n'est pas l'AC du TP.
- L'enregistrement n'arrive pas : le serial n'a pas augmenté (`zone serial (…) unchanged` dans le journal de
  `ns3`), et `ns4` ne voit rien de neuf.
""").format(shop=SHOP, primary=SHOP_PRIMARY), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns4`, `{named_local}` en entier :

```
{conf}```

puis `named-checkconf` et `systemctl restart named`. Sur `ns3`, l'enregistrement et le serial (celui du
départ est {old}) :

```
echo '{record} IN A {record_ip}' >> {shop_file}
sed -i 's/{old}/{new}/' {shop_file}
rndc reload {shop}
```

Enfin, sur `ns4`, `rndc retransfer {shop}`.
""").format(named_local=NAMED_LOCAL, conf=ns.ns4_conf(), shop=SHOP, record=d.xot_label,
                  record_ip=d.xot_ip, old=d.serial, new=d.serial + 1, shop_file=SHOP_FILE), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` de `ns4` :

```
{conf}```

puis `systemctl restart named`. Sur `ns3`, `{shop_file}` devient :

```
{zone}```

et `rndc reload {shop}`. Avec un faux nom, le journal de `ns4` dit `TLS peer certificate verification
failed`. Évaluation : depuis la sonde de `net2`, un `AXFR` signé par TLS (AC, nom `{primary}`) obtient
la zone, le même sans la clé n'obtient rien, un `AXFR` signé sur TCP 53 est refusé par `ns3`, qui répond
donc toujours sur ce port ; le bloc `tls` des `primaries` de `ns4` a `ca-file` et
`remote-hostname "{primary}"` ; son journal montre un transfert réussi depuis `{ns3_ip}#853` ; il
sert `{record}.{shop}` = `{record_ip}`.
""").format(named_local=NAMED_LOCAL, conf=ns.ns4_conf(), shop_file=SHOP_FILE, zone=ns.shop_zone(xot=True), shop=SHOP,
            primary=SHOP_PRIMARY, ns3_ip=ip('ns3'), record=d.xot_label, record_ip=d.xot_ip)),
        )
        self.add_grade_element(title=no_tr("xot_transfer"), max_grade=3, grade_part=part4, grade=3 * int(xot_ok),
                               description=tr("ns3 livre la zone en XoT (TLS vérifié) avec la clé {key}, "
                                              "et sans elle à personne").format(
                                   key=KEY_TRANSFER))
        self.add_grade_element(title=no_tr("plain_refused"), max_grade=3, grade_part=part4,
                               grade=3 * int(plain_refused),
                               description=tr("ns3 répond toujours sur TCP 53 et y refuse le transfert, même "
                                              "avec la clé"))
        self.add_grade_element(title=no_tr("secondary_over_tls"), max_grade=3, grade_part=part4,
                               grade=3 * int(secondary_over_tls),
                               description=tr("ns4 transfère la zone depuis ns3 par le port 853 (journal)"))
        self.add_grade_element(title=no_tr("secondary_strict"), max_grade=2, grade_part=part4,
                               grade=2 * int(secondary_strict),
                               description=tr("ns4 vérifie le certificat de ns3 (ca-file, remote-hostname "
                                              "{primary})").format(primary=SHOP_PRIMARY))
        self.add_grade_element(title=no_tr("xot_record"), max_grade=2, grade_part=part4, grade=2 * int(xot_record),
                               description=tr("{record}.{shop} est arrivé sur ns4 par XoT").format(
                                   record=d.xot_label, shop=SHOP))

        # =====================================================================
        # Partie 5 — Dépannage d'un résolveur DoT / DoH
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Dépannage d'un résolveur DoT / DoH"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Réparer oldres"),
            hash="e7d5055c0d371186",
            description=tr("""
Section @@ref:diagnosis@@. `oldres` (`{ip}`) est un ancien résolveur qui doit servir DoT (port 853)
et DoH (port 443, chemin `/dns-query`) sous le nom **`{name}`**, avec un certificat de l'AC du TP.
Plus aucun client chiffré n'en obtient de réponse. Son ancien administrateur a laissé **deux
erreurs** : l'une dans le certificat ou la clé, l'autre dans la configuration d'un des deux
transports. Trouvez-les et corrigez-les, sans changer le nom ni les ports. La configuration est
`{conf}`, les fichiers TLS sont dans `{dir}/` ; l'AC du TP (`{ca_cert}`, `{ca_key}`) permet de
réémettre un certificat.

Pistes : depuis `m2`, `kdig @{ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, la même chose
avec `+https` ;
`openssl s_client -connect {ip}:853 -servername {name} -CAfile {client_ca} -verify_hostname {name} -showcerts < /dev/null` ;
sur `oldres`, `systemctl status unbound`, `journalctl -u unbound`, `ss -tlnp`,
`unbound-control get_option tls-port`.
""").format(ip=ip('oldres'), name=d.oldres_name, conf=OLDRES_CONF, dir=UNBOUND_DIR, ca_cert=CA_CERT, ca_key=CA_KEY,
            client_ca=CLIENT_CA, probe=PROBE_NAME)
            + hint(tr("""
**Indice 1.** La méthode en quatre temps et le tableau « symptôme, cause probable » sont dans la section
@@ref:diagnosis@@ ; ce qu'un client vérifie, dans la section @@ref:certificate@@ ; le renouvellement en
gardant la clé, dans la section @@ref:openssl@@ ; les options des deux transports, dans la section
@@ref:unbound@@.
"""))
            + hint(tr("""
**Indice 2.** Séparez les deux erreurs : celle du certificat ou de la clé gêne les deux transports, l'autre un seul.

- `systemctl is-active unbound` d'abord. S'il ne tourne pas, `journalctl -u unbound` dit pourquoi, un peu
  au-dessus de la fin : comparez alors chaque clé de `{dir}/` au certificat (fin de la section
  @@ref:diagnosis@@).
- S'il tourne, lisez la fin d'`openssl s_client` (`Verify return code`) sur le port 853, ou sur le 443 si
  le 853 reste muet : le certificat est le même. Le tableau donne la cause de chaque code.
- Le transport : `kdig +tls` puis `kdig +https`, **sans** `+tls-ca` ni `+tls-hostname`, ne s'occupent pas
  du certificat. Celui des deux qui échoue encore désigne la ligne à corriger dans `{conf}`.
- Réémettre un certificat : gardez la clé en place et mettez le nom **et** l'adresse dans le SAN. Puis
  `systemctl restart unbound` : il ne relit pas ses fichiers tout seul.
""").format(dir=UNBOUND_DIR, conf=OLDRES_CONF), level=2)
            + hint(tr("""
**Indice 3.** Ces commandes, sur `oldres`, remettent tout en ordre, quelles que soient les erreurs. Un certificat signé
directement par l'AC du TP, pour la clé `{key}` :

```
{commands}```

puis les lignes de `{conf}` :

```
sed -i 's|tls-service-key:.*|tls-service-key: "{key}"|' {conf}
sed -i 's|tls-service-pem:.*|tls-service-pem: "{cert}"|' {conf}
sed -i 's|tls-port:.*|tls-port: 853|; s|http-endpoint:.*|http-endpoint: "/dns-query"|' {conf}
unbound-checkconf
systemctl reset-failed unbound
systemctl restart unbound
```
""").format(commands=ns.shown(ns.issue_commands(d.oldres_name, ip('oldres'), OLDRES_KEY,
                  OLDRES_CERT, "oldres", new_key=False)), key=OLDRES_KEY, cert=OLDRES_CERT,
                  conf=OLDRES_CONF), level=3)
            + instructor(
                tr("""
**Solution.** Les erreurs de ce projet :

""")
                + _fault_explanations(ns)
                + tr("""
Une solution complète, sur `oldres` :

```
{commands}```

`{conf}` :

```
{unbound}```

puis `systemctl reset-failed unbound` et `systemctl restart unbound`. Évaluation : depuis la sonde de
`net2`, `{probe}` = `{www}` en DoT puis en DoH (`/dns-query`, statut 200), avec l'AC et le nom
`{name}`.
""").format(commands=ns.shown(ns.oldres_commands()), conf=OLDRES_CONF, unbound=ns.oldres_conf(),
            probe=PROBE_NAME, www=d.partner_www, name=d.oldres_name)),
        )
        self.add_grade_element(title=no_tr("oldres_dot"), max_grade=5, grade_part=part5, grade=5 * int(old_dot_ok),
                               description=tr("oldres répond en DoT vérifié (AC du TP, nom {name})").format(
                                   name=d.oldres_name))
        self.add_grade_element(title=no_tr("oldres_doh"), max_grade=5, grade_part=part5, grade=5 * int(old_doh_ok),
                               description=tr("oldres répond en DoH vérifié à /dns-query (AC du TP, nom {name})").format(
                                   name=d.oldres_name))

        # =====================================================================
        # Bonus — épingler la clé du fournisseur
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Épingler la clé du fournisseur"))
        self.question_dummy(
            section=self.section(0),
            title=tr("L'empreinte de la clé du fournisseur"),
            hash="2c698a18e59b3646",
            description=tr("""
Section @@ref:pinning@@. Sur `m1` :

1. Calculez l'empreinte SPKI (SHA-256, base64) de la clé publique que présente `{isp_name}` sur le
   port 853 de `{isp_ip}`.
2. Vérifiez-la : `kdig @{isp_ip} +tls-pin=EMPREINTE {probe}`, puis avec une empreinte fausse.
3. Ajoutez-la à l'entrée du fournisseur dans `{stubby_conf}` (`tls_pubkey_pinset`), relancez stubby :
   `getent hosts {probe}` doit toujours répondre.
""").format(isp_name=d.isp_name, isp_ip=ip('isp'), probe=PROBE_NAME, stubby_conf=STUBBY_CONF)
            + hint(tr("""
**Indice 1.** Le calcul de l'empreinte et l'entrée `tls_pubkey_pinset` sont dans la section @@ref:pinning@@.
"""))
            + hint(tr("""
**Indice 2.**

- Une empreinte fait 44 caractères et finit par `=`. Toujours la même quel que soit le serveur :
  `openssl s_client` n'a rien reçu, et vous avez l'empreinte d'un texte vide (relancez sans `2>/dev/null`).
- `tls_pubkey_pinset:` s'aligne sur `tls_auth_name` : l'empreinte appartient à cette entrée, pas au fichier.
- Gardez `tls_ca_file`, `GETDNS_AUTHENTICATION_REQUIRED` et `GETDNS_TRANSPORT_TLS` seul.
- `getent` ne répond plus après l'ajout : `stubby -i -C {stubby_conf}` montre ce que stubby a lu ; comparez
  l'empreinte avec celle que `kdig +tls-pin` accepte. Puis `pkill -x stubby` avant de le relancer.
""").format(stubby_conf=STUBBY_CONF), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, l'empreinte :

```
PIN=$(openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64)
echo $PIN
```

puis, dans le même terminal, le fichier en entier et stubby relancé :

```
cat > {stubby_conf} <<EOF
{stubby}EOF
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
```
""").format(isp_ip=ip('isp'), isp_name=d.isp_name, stubby_conf=STUBBY_CONF,
                  stubby=ns.stubby_conf(pin=True).replace(ns.isp_pin(), '$PIN')), level=3)
            + instructor(tr("""
**Solution.**

```
openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64
```

donne `{pin}`. `{stubby_conf}` (la partie 2 et le bonus) :

```
{stubby}```

puis `pkill -x stubby ; stubby -g -C {stubby_conf}`. Avec une empreinte fausse, kdig refuse la
session. Évaluation : l'entrée `{isp_ip}` de `{stubby_conf}` porte cette empreinte (authentification
exigée, TLS seul), stubby tourne, `m1` l'utilise et résout `{probe}`. Une configuration avec l'empreinte et sans
`tls_ca_file` donne le bonus mais pas les points stubby de la partie 2.
""").format(isp_ip=ip('isp'), isp_name=d.isp_name, pin=ns.isp_pin(), stubby_conf=STUBBY_CONF,
            stubby=ns.stubby_conf(ca=True, pin=True), probe=PROBE_NAME)),
        )
        self.add_grade_element(title=no_tr("stubby_pin"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(stubby_pin),
                               description=tr("stubby.yml : l'empreinte de la clé du fournisseur dans son entrée, "
                                              "TLS seul et authentification exigée"))
        self.add_grade_element(title=no_tr("stubby_pinned"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(stubby_pinned),
                               description=tr("m1 résout {probe} par stubby avec l'empreinte en place").format(
                                   probe=PROBE_NAME))


def _fault_explanations(ns):
    """The explanation of the two faults drawn for oldres (instructor text)."""
    d = ns.data
    texts = {
        'expired_cert': tr("- `expired_cert` : le certificat `{cert}` a expiré (`openssl x509 -noout -dates`, "
                           "*certificate has expired*) : le renouveler avec la même clé.").format(cert=OLDRES_CERT),
        'wrong_san': tr("- `wrong_san` : le certificat `{cert}` a été émis pour `{wrong}` (son SAN), pas pour "
                        "`{name}` (*hostname mismatch*) : en émettre un pour `{name}`, avec la même clé.").format(
                            cert=OLDRES_CERT, wrong=d.wrong_san_name, name=d.oldres_name),
        'missing_intermediate': tr("- `missing_intermediate` : le certificat est signé par une AC intermédiaire "
                                   "(`{inter_cn}`, dont le certificat est `{inter}`) que le serveur n'envoie pas ; "
                                   "les clients ne connaissent que l'AC racine (`Verify return code: 21`, *unable to "
                                   "verify the first certificate*) : servir le certificat suivi de l'intermédiaire.").format(
                                       inter_cn=INTERMEDIATE_CN, inter=OLDRES_INTERMEDIATE),
        'key_mismatch': tr("- `key_mismatch` : `tls-service-key` désigne `{stale}`, la clé d'un ancien "
                           "certificat : unbound refuse de démarrer (*key values mismatch*) ; désigner "
                           "`{key}`.").format(stale=OLDRES_STALE_KEY, key=OLDRES_KEY),
        'tls_port': tr("- `tls_port` : `tls-port: 8853` alors que l'interface est `@853` : le port 853 sert du "
                       "DNS en clair (kdig `+tls` : *peer took too long to respond*) ; `tls-port: 853`."),
        'wrong_endpoint': tr("- `wrong_endpoint` : `http-endpoint: \"/dns\"` : DoH répond `404` au chemin "
                             "`/dns-query` ; `http-endpoint: \"/dns-query\"` (ou la ligne retirée)."),
    }
    result = no_tr("")
    for fault in d.faults:
        result = result + texts[fault] + no_tr("\n")
    return result


_TRANSLATIONS = {'en': {
    "DNS 4 : DNS chiffré — DoT, DoH, stubby, systemd-resolved et XoT": "DNS 4: encrypted DNS — DoT, DoH, stubby, systemd-resolved and XoT",
    "\n**Sommaire**\n": """
**Contents**
""",
    "Pourquoi chiffrer le DNS": "Why encrypt the DNS",
    """
Les requêtes DNS circulent **en clair** sur UDP ou TCP, port 53. Tout ce qui se trouve sur le chemin
entre un poste et son résolveur — le Wi-Fi d'un café, le réseau d'un fournisseur d'accès, un
équipement d'entreprise — voit **chaque nom demandé** et peut **modifier les réponses** (redirection,
censure, injection). Les noms consultés en disent long : les sites visités, les logiciels utilisés,
les services d'une entreprise.

- **DNSSEC** (TP DNS 3) **signe** les données : un résolveur qui valide détecte une réponse falsifiée.
  Mais rien n'est chiffré : un observateur lit toujours les questions et les réponses.
- Le **chiffrement du transport** (ce TP) protège la **confidentialité** et l'**intégrité** du trajet
  entre deux machines, le plus souvent entre le client et son résolveur. Il ne dit rien de
  l'authenticité des données elles-mêmes, et le résolveur, lui, voit toujours tout : on déplace la
  confiance vers lui, et le choix du résolveur devient important.
- Entre le résolveur et les serveurs autoritatifs, le trafic reste presque toujours en clair ; la
  minimisation du nom (TP DNS 2) limite ce qu'il révèle.

Les deux protections se complètent. Les TP DNS 2 (zones, délégation, transferts, TSIG), DNS 3
(DNSSEC) et DNS 4 (ce TP : le transport chiffré) forment une suite ; celui-ci suppose aussi le TP TLS
(autorité de certification, demande de signature, extensions d'un certificat).
""": """
DNS queries travel **in clear** over UDP or TCP, port 53. Anything on the path between a
workstation and its resolver — a café's Wi-Fi, an access provider's network, a piece of company
equipment — sees **every name asked** and can **change the answers** (redirection, censorship,
injection). The names looked up say a lot: the sites visited, the software used, the services of a
company.

- **DNSSEC** (lab DNS 3) **signs** the data: a validating resolver detects a forged answer. But
  nothing is encrypted: an observer still reads the questions and the answers.
- **Encrypting the transport** (this lab) protects the **confidentiality** and the **integrity** of
  the path between two machines, most often between the client and its resolver. It says nothing
  about the authenticity of the data themselves, and the resolver still sees everything: the trust
  moves to it, and the choice of the resolver becomes important.
- Between the resolver and the authoritative servers, the traffic almost always stays in clear;
  name minimisation (lab DNS 2) limits what it reveals.

The two protections complement each other. The labs DNS 2 (zones, delegation, transfers, TSIG),
DNS 3 (DNSSEC) and DNS 4 (this lab: the encrypted transport) form a series; this one also assumes
the TLS lab (certification authority, signing request, extensions of a certificate).
""",
    "Les transports chiffrés : DoT, DoH, DoQ, XoT": "The encrypted transports: DoT, DoH, DoQ, XoT",
    """
| protocole | RFC | transport | port | remarque |
|-----------|-----|-----------|------|----------|
| **DoT** (*DNS over TLS*) | 7858 | TLS sur TCP | 853 | un port à lui : facile à repérer et à bloquer |
| **DoH** (*DNS over HTTPS*) | 8484 | HTTPS (HTTP/2) | 443 | se fond dans le trafic web |
| **DoQ** (*DNS over QUIC*) | 9250 | QUIC sur UDP | 853 | pour aller plus loin |
| **XoT** (*zone transfer over TLS*) | 9103 | TLS sur TCP | 853 | les transferts de zone entre serveurs |

- **DoT** : les messages DNS habituels, précédés de leur longueur comme en TCP, dans une session TLS
  (identifiant ALPN `dot`) ; la connexion reste ouverte pour les requêtes suivantes.
- **DoH** : chaque message DNS est le corps d'une requête HTTP, de type `application/dns-message`,
  envoyée à une URL dont le chemin usuel est `/dns-query` : `POST` avec le message en corps, ou `GET`
  avec le message encodé en base64url dans le paramètre `?dns=`. Un navigateur peut l'utiliser
  lui-même, sans passer par le résolveur du système.
- **DoQ** (pour aller plus loin) : le même service sur QUIC (ALPN `doq`), sans le blocage en tête de
  file de TCP. Le paquet unbound de Debian 13 est compilé sans la bibliothèque QUIC qu'il lui
  faudrait (`ngtcp2`) : pas de DoQ dans ce TP.
- **XoT** (section @@ref:xot@@) : un transfert `AXFR` / `IXFR` dans une session TLS, toujours
  authentifié par TSIG.

Le chiffrement cache le contenu, pas la taille : l'option EDNS(0) de **remplissage** (*padding*,
RFC 7830) complète chaque message jusqu'à un multiple d'une taille de bloc (le RFC 8467 recommande
128 octets pour les questions, 468 pour les réponses), pour que la longueur ne trahisse pas le nom
demandé.
""": """
| protocol | RFC | transport | port | remark |
|-----------|-----|-----------|------|----------|
| **DoT** (*DNS over TLS*) | 7858 | TLS over TCP | 853 | a port of its own: easy to spot and to block |
| **DoH** (*DNS over HTTPS*) | 8484 | HTTPS (HTTP/2) | 443 | blends into web traffic |
| **DoQ** (*DNS over QUIC*) | 9250 | QUIC over UDP | 853 | going further |
| **XoT** (*zone transfer over TLS*) | 9103 | TLS over TCP | 853 | the zone transfers between servers |

- **DoT**: the usual DNS messages, preceded by their length as over TCP, inside a TLS session (ALPN
  identifier `dot`); the connection stays open for the next queries.
- **DoH**: each DNS message is the body of an HTTP request, of type `application/dns-message`, sent
  to a URL whose usual path is `/dns-query`: `POST` with the message as body, or `GET` with the
  message encoded in base64url in the parameter `?dns=`. A browser can use it itself, without going
  through the system's resolver.
- **DoQ** (going further): the same service over QUIC (ALPN `doq`), without TCP's head-of-line
  blocking. Debian 13's unbound package is built without the QUIC library it would need (`ngtcp2`):
  no DoQ in this lab.
- **XoT** (section @@ref:xot@@): an `AXFR` / `IXFR` transfer inside a TLS session, still
  authenticated by TSIG.

Encryption hides the content, not the size: the EDNS(0) **padding** option (RFC 7830) fills each
message up to a multiple of a block size (RFC 8467 recommends 128 bytes for the questions, 468 for
the answers), so that the length does not give the name asked away.
""",
    "Le certificat d'un serveur DNS": "The certificate of a DNS server",
    """
Un client qui veut être sûr de parler au bon serveur vérifie son certificat, comme un navigateur
pour un site web :

- **le nom** : le client connaît le nom du serveur (son *nom d'authentification*, configuré à côté
  de son adresse : un client qui ne connaît qu'une adresse ne peut pas le deviner) et le cherche dans
  l'extension **`subjectAltName`** (SAN) du certificat, entrées `DNS:` ; un client qui ne vérifie que
  l'adresse la cherche dans les entrées `IP:` ;
- **la chaîne** : le certificat doit remonter, d'émetteur en émetteur, à une **autorité de
  certification (AC) de confiance** du client. Un serveur dont le certificat est signé par une **AC
  intermédiaire** doit **envoyer l'intermédiaire** avec son certificat (le fichier du serveur contient
  le certificat puis l'intermédiaire, à la suite) : le client ne connaît en général que l'AC racine ;
- **la validité** : les dates `notBefore` / `notAfter` ;
- **l'usage** : `extendedKeyUsage = serverAuth`.

Le RFC 8310 distingue deux profils pour un client DoT / DoH :

- **opportuniste** : le client chiffre mais ne vérifie rien, ou continue quand la vérification
  échoue (il peut même revenir au clair) : il résiste à un observateur passif, pas à un attaquant
  actif qui se fait passer pour le serveur ;
- **strict** : le client exige un certificat valide pour le nom attendu, sinon pas de résolution.

### @@sec:openssl@@ Émettre un certificat avec openssl

Une clé, une demande de signature (CSR), puis la signature par l'AC, avec les extensions dans un
fichier (ici pour `dns.example.org`, d'adresse `192.0.2.53`) :

```
openssl req -new -newkey rsa:2048 -nodes -keyout dns.key -subj /CN=dns.example.org -out dns.csr
printf 'subjectAltName=DNS:dns.example.org,IP:192.0.2.53\\nextendedKeyUsage=serverAuth\\n' > dns.ext
openssl x509 -req -in dns.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile dns.ext -out dns.crt
openssl x509 -in dns.crt -noout -text
openssl verify -CAfile ca.pem dns.crt
```

Pour **renouveler** un certificat en gardant la clé : `openssl req -new -key dns.key …` au lieu de
`-newkey … -keyout …`. `openssl x509 -noout -dates`, `-ext subjectAltName`, `-issuer` montrent un
champ à la fois.
""": """
A client that wants to be sure it talks to the right server checks its certificate, as a browser
does for a web site:

- **the name**: the client knows the name of the server (its *authentication name*, configured next
  to its address: a client that knows only an address cannot guess it) and looks for it in the
  **`subjectAltName`** (SAN) extension of the certificate, entries `DNS:`; a client that checks only
  the address looks for it in the entries `IP:`;
- **the chain**: the certificate must lead, from issuer to issuer, to a **certification authority
  (CA) the client trusts**. A server whose certificate is signed by an **intermediate CA** must
  **send the intermediate** with its certificate (the server's file holds the certificate then the
  intermediate, one after the other): the client usually knows the root CA only;
- **the validity**: the dates `notBefore` / `notAfter`;
- **the usage**: `extendedKeyUsage = serverAuth`.

RFC 8310 defines two profiles for a DoT / DoH client:

- **opportunistic**: the client encrypts but checks nothing, or goes on when the check fails (it may
  even fall back to clear text): it resists a passive observer, not an active attacker who
  impersonates the server;
- **strict**: the client requires a valid certificate for the expected name, otherwise no
  resolution.

### @@sec:openssl@@ Issuing a certificate with openssl

A key, a certificate signing request (CSR), then the signature by the CA, with the extensions in a
file (here for `dns.example.org`, address `192.0.2.53`):

```
openssl req -new -newkey rsa:2048 -nodes -keyout dns.key -subj /CN=dns.example.org -out dns.csr
printf 'subjectAltName=DNS:dns.example.org,IP:192.0.2.53\\nextendedKeyUsage=serverAuth\\n' > dns.ext
openssl x509 -req -in dns.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile dns.ext -out dns.crt
openssl x509 -in dns.crt -noout -text
openssl verify -CAfile ca.pem dns.crt
```

To **renew** a certificate while keeping the key: `openssl req -new -key dns.key …` instead of
`-newkey … -keyout …`. `openssl x509 -noout -dates`, `-ext subjectAltName`, `-issuer` show one field
at a time.
""",
    "unbound, serveur DoT et DoH": "unbound as a DoT and DoH server",
    """
unbound (1.26) sert lui-même DoT et DoH : il lui faut une clé, un certificat et des interfaces sur
les bons ports. Dans la clause `server:` :

```
server:
    interface: 0.0.0.0              # DNS en clair, port 53
    interface: 0.0.0.0@853          # DoT
    interface: 0.0.0.0@443          # DoH
    tls-port: 853                   # les interfaces de ce port parlent TLS (853 par défaut)
    https-port: 443                 # les interfaces de ce port parlent DoH (443 par défaut)
    tls-service-key: "/etc/unbound/dns.key"
    tls-service-pem: "/etc/unbound/dns.crt"     # le certificat, suivi des intermédiaires
    http-endpoint: "/dns-query"     # le chemin des requêtes DoH (valeur par défaut)
```

- `tls-port` et `https-port` ne créent aucune interface : ils disent lesquelles, parmi celles des
  lignes `interface:`, parlent TLS et DoH. Une interface `@853` avec `tls-port: 8853` sert donc du
  DNS **en clair** sur TCP 853.
- unbound lit sa clé et son certificat au démarrage, avant d'abandonner les droits de root ; une clé
  qui ne correspond pas au certificat l'empêche de démarrer (`key values mismatch` dans
  `journalctl -u unbound`).
- Après quelques échecs rapprochés, systemd refuse de relancer le service (*Start request repeated
  too quickly*) : `systemctl reset-failed unbound` avant le `systemctl restart unbound` suivant.
- `unbound-control get_option http-endpoint` (ou `tls-port`, `https-port`…) affiche la valeur
  qu'utilise le serveur en marche ; `ss -tlnp | grep unbound` montre les ports ouverts.
- Le DoH d'unbound passe par HTTP/2 ; il ne sert que son chemin et répond `404` à tout autre.
- Pour ne servir **que** du chiffré sur une adresse, on ne déclare que `ADRESSE@853` et
  `ADRESSE@443` (et `127.0.0.1` pour la machine elle-même) : un client en clair n'obtient rien.
""": """
unbound (1.26) serves DoT and DoH itself: it needs a key, a certificate and interfaces on the right
ports. In the `server:` clause:

```
server:
    interface: 0.0.0.0              # DNS in clear, port 53
    interface: 0.0.0.0@853          # DoT
    interface: 0.0.0.0@443          # DoH
    tls-port: 853                   # the interfaces of this port speak TLS (853 by default)
    https-port: 443                 # the interfaces of this port speak DoH (443 by default)
    tls-service-key: "/etc/unbound/dns.key"
    tls-service-pem: "/etc/unbound/dns.crt"     # the certificate, followed by the intermediates
    http-endpoint: "/dns-query"     # the path of the DoH queries (default value)
```

- `tls-port` and `https-port` create no interface: they say which ones, among those of the
  `interface:` lines, speak TLS and DoH. An interface `@853` with `tls-port: 8853` therefore serves
  DNS **in clear** over TCP 853.
- unbound reads its key and its certificate at start, before giving up root's rights; a key that
  does not match the certificate prevents it from starting (`key values mismatch` in
  `journalctl -u unbound`).
- After a few failures in a row, systemd refuses to start the service again (*Start request
  repeated too quickly*): `systemctl reset-failed unbound` before the next `systemctl restart unbound`.
- `unbound-control get_option http-endpoint` (or `tls-port`, `https-port`…) shows the value the
  running server uses; `ss -tlnp | grep unbound` shows the open ports.
- unbound's DoH goes through HTTP/2; it serves only its path and answers `404` to any other.
- To serve **only** encrypted transports on an address, declare only `ADDRESS@853` and
  `ADDRESS@443` (and `127.0.0.1` for the machine itself): a client in clear gets nothing.
""",
    "Les clients": "The clients",
    """
### @@sec:kdig@@ kdig

`kdig` (paquet `knot-dnsutils`) s'utilise comme `dig`, avec en plus le transport chiffré :

| option | effet |
|--------|-------|
| `+tls` | DoT, port 853, **sans vérification** (opportuniste) |
| `+tls-ca=FICHIER` | DoT en vérifiant la chaîne avec les AC du fichier (`+tls-ca` seul : celles du système) |
| `+tls-hostname=NOM` | le nom attendu dans le certificat |
| `+tls-pin=EMPREINTE` | l'empreinte attendue de la clé publique (section @@ref:pinning@@) |
| `+https` / `+https=/chemin` | DoH (port 443) au chemin `/dns-query` / à un autre chemin |

```
kdig @192.0.2.53 +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
kdig @192.0.2.53 +https +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
```

La première ligne de la réponse décrit la session : `;; TLS session (TLS1.3)-(ECDHE-X25519)-…` ; en
DoH, une seconde ligne `;; HTTP session (HTTP/2-POST)-(dns.example.org/dns-query)-(status: 200)`.
`dig` (BIND 9.20) connaît aussi `+tls` et `+https`.

### @@sec:stubby@@ stubby

**stubby** est un *stub resolver* local : il écoute sur `127.0.0.1:53` et envoie **en DoT** tout ce
que les programmes de la machine demandent ; `/etc/resolv.conf` contient alors `nameserver
127.0.0.1`. Sa configuration, `/etc/stubby/stubby.yml` (du YAML : l'indentation compte) :

```
resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
tls_ca_file: "/etc/ssl/certs/ca-certificates.crt"
listen_addresses:
  - 127.0.0.1
upstream_recursive_servers:
  - address_data: 192.0.2.53
    tls_port: 853
    tls_auth_name: "dns.example.org"
```

`GETDNS_AUTHENTICATION_REQUIRED` est le profil strict : le certificat doit être valide pour
`tls_auth_name`, avec les AC de `tls_ca_file` (celles du système par défaut). `stubby -i -C FICHIER`
vérifie et affiche la configuration ; `stubby -g -C FICHIER` le lance en arrière-plan (`pkill -x
stubby` l'arrête), `stubby -l -C FICHIER` au premier plan avec son journal ; avec systemd,
`systemctl restart stubby`.

### @@sec:resolved@@ systemd-resolved

Le résolveur local de systemd parle aussi DoT (pas DoH). Il écoute sur `127.0.0.53:53` (le *stub*)
et lit `/etc/systemd/resolved.conf` puis les fichiers `/etc/systemd/resolved.conf.d/*.conf` :

```
[Resolve]
DNS=192.0.2.53#dns.example.org
DNSOverTLS=yes
Domains=~.
```

- `ADRESSE#NOM` donne le nom attendu dans le certificat. `DNSOverTLS=yes` est le profil strict : le
  certificat est vérifié avec le **magasin du système**, où une AC privée doit être installée
  (`cp ca.pem /usr/local/share/ca-certificates/ca.crt`, puis `update-ca-certificates`) ;
  `DNSOverTLS=opportunistic` chiffre si possible et revient au clair sinon. `Domains=~.` envoie
  tous les noms à ce serveur.
- `systemctl enable --now systemd-resolved` (`systemctl restart systemd-resolved` après une
  modification) ; `/etc/resolv.conf` doit désigner le stub, `nameserver 127.0.0.53`. Debian en fait
  d'habitude un lien vers `/run/systemd/resolve/stub-resolv.conf` ; `resolvectl status` affiche
  `resolv.conf mode: foreign` quand c'est un fichier ordinaire.
- `resolvectl status` (le protocole `+DNSOverTLS`, les serveurs), `resolvectl query NOM` (la ligne
  `Data was acquired via local or encrypted transport: yes`), `resolvectl flush-caches`,
  `journalctl -u systemd-resolved`.

### @@sec:firefox@@ Firefox

Firefox fait son propre DoH (*Trusted Recursive Resolver*, TRR), sans passer par le résolveur du
système. Réglages : `network.trr.mode` (0 : désactivé, la valeur par défaut ; 2 : DoH d'abord, le
résolveur du système en secours ; 3 : DoH seulement ; 5 : désactivé par choix) et
`network.trr.uri` (l'URL complète, chemin compris) ; dans l'interface, *Paramètres → Vie privée et
sécurité → DNS via HTTPS*. Firefox a son propre magasin de certificats : une AC privée y entre par
une politique.

En entreprise, on impose ces réglages par une **politique** : un fichier `policies.json`, dans le
répertoire `distribution/` de l'installation de Firefox (`/usr/lib/firefox-esr/distribution/` pour
le Firefox ESR de Debian) ou dans `/etc/firefox/policies/` :

```
{"policies": {
  "Certificates": {"Install": ["/etc/ssl/ca.pem"]},
  "DNSOverHTTPS": {"Enabled": true, "ProviderURL": "https://dns.example.org/dns-query", "Fallback": false,
                   "Locked": true}
}}
```

`"Fallback": false` donne le mode 3. Sans lui, la politique donne le mode 2, où Firefox n'emploie le
serveur DoH qu'après un essai : il lui demande les `NS` de `example.com`. Si la réponse n'en contient
pas (un Internet fermé, un serveur qui filtre ce nom), tous les noms passent par le résolveur du
système, sans message.

`about:policies` montre les politiques actives, `about:networking#dns` les noms résolus et s'ils
l'ont été par TRR. Sans politique ni choix de l'utilisateur, Firefox renonce à son DoH par défaut
quand le résolveur du réseau répond `NXDOMAIN` pour le nom « canari » `use-application-dns.net` :
c'est ainsi qu'un réseau d'entreprise signale qu'il filtre son DNS.
""": """
### @@sec:kdig@@ kdig

`kdig` (package `knot-dnsutils`) is used like `dig`, with the encrypted transport on top:

| option | effect |
|--------|-------|
| `+tls` | DoT, port 853, **without any check** (opportunistic) |
| `+tls-ca=FILE` | DoT, checking the chain with the CAs of the file (`+tls-ca` alone: those of the system) |
| `+tls-hostname=NAME` | the name expected in the certificate |
| `+tls-pin=FINGERPRINT` | the expected fingerprint of the public key (section @@ref:pinning@@) |
| `+https` / `+https=/path` | DoH (port 443) at the path `/dns-query` / at another path |

```
kdig @192.0.2.53 +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
kdig @192.0.2.53 +https +tls-ca=ca.pem +tls-hostname=dns.example.org www.example.org
```

The first line of the answer describes the session: `;; TLS session (TLS1.3)-(ECDHE-X25519)-…`; with
DoH, a second line `;; HTTP session (HTTP/2-POST)-(dns.example.org/dns-query)-(status: 200)`.
`dig` (BIND 9.20) knows `+tls` and `+https` too.

### @@sec:stubby@@ stubby

**stubby** is a local *stub resolver*: it listens on `127.0.0.1:53` and sends **over DoT**
everything the programs of the machine ask; `/etc/resolv.conf` then holds `nameserver
127.0.0.1`. Its configuration, `/etc/stubby/stubby.yml` (YAML: the indentation matters):

```
resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
tls_ca_file: "/etc/ssl/certs/ca-certificates.crt"
listen_addresses:
  - 127.0.0.1
upstream_recursive_servers:
  - address_data: 192.0.2.53
    tls_port: 853
    tls_auth_name: "dns.example.org"
```

`GETDNS_AUTHENTICATION_REQUIRED` is the strict profile: the certificate must be valid for
`tls_auth_name`, with the CAs of `tls_ca_file` (those of the system by default). `stubby -i -C FILE`
checks and prints the configuration; `stubby -g -C FILE` starts it in the background (`pkill -x
stubby` stops it), `stubby -l -C FILE` in the foreground with its log; with systemd,
`systemctl restart stubby`.

### @@sec:resolved@@ systemd-resolved

systemd's local resolver speaks DoT too (not DoH). It listens on `127.0.0.53:53` (the *stub*) and
reads `/etc/systemd/resolved.conf` then the files `/etc/systemd/resolved.conf.d/*.conf`:

```
[Resolve]
DNS=192.0.2.53#dns.example.org
DNSOverTLS=yes
Domains=~.
```

- `ADDRESS#NAME` gives the name expected in the certificate. `DNSOverTLS=yes` is the strict profile:
  the certificate is checked with the **system's store**, where a private CA must be installed
  (`cp ca.pem /usr/local/share/ca-certificates/ca.crt`, then `update-ca-certificates`);
  `DNSOverTLS=opportunistic` encrypts when it can and falls back to clear text otherwise.
  `Domains=~.` sends every name to this server.
- `systemctl enable --now systemd-resolved` (`systemctl restart systemd-resolved` after a change);
  `/etc/resolv.conf` must name the stub, `nameserver 127.0.0.53`. Debian usually makes it a link to
  `/run/systemd/resolve/stub-resolv.conf`; `resolvectl status` shows `resolv.conf mode: foreign`
  when it is an ordinary file.
- `resolvectl status` (the protocol `+DNSOverTLS`, the servers), `resolvectl query NAME` (the line
  `Data was acquired via local or encrypted transport: yes`), `resolvectl flush-caches`,
  `journalctl -u systemd-resolved`.

### @@sec:firefox@@ Firefox

Firefox does its own DoH (*Trusted Recursive Resolver*, TRR), without going through the system's
resolver. Settings: `network.trr.mode` (0: off, the default value; 2: DoH first, the system's
resolver as a fallback; 3: DoH only; 5: off by choice) and `network.trr.uri` (the full URL, path
included); in the interface, *Settings → Privacy & Security → DNS over HTTPS*. Firefox has its own
certificate store: a private CA gets into it through a policy.

In a company, these settings are imposed by a **policy**: a file `policies.json`, in the
`distribution/` directory of the Firefox installation (`/usr/lib/firefox-esr/distribution/` for
Debian's Firefox ESR) or in `/etc/firefox/policies/`:

```
{"policies": {
  "Certificates": {"Install": ["/etc/ssl/ca.pem"]},
  "DNSOverHTTPS": {"Enabled": true, "ProviderURL": "https://dns.example.org/dns-query", "Fallback": false,
                   "Locked": true}
}}
```

`"Fallback": false` gives mode 3. Without it the policy gives mode 2, where Firefox uses the DoH
server only after a trial: it asks it for the `NS` records of `example.com`. When the answer holds
none (a closed Internet, a server that filters that name), every name goes through the system's
resolver, without a message.

`about:policies` shows the active policies, `about:networking#dns` the names resolved and whether
TRR resolved them. Without a policy or a choice of the user, Firefox gives its default DoH up when
the network's resolver answers `NXDOMAIN` for the "canary" name `use-application-dns.net`: that is
how a company network signals that it filters its DNS.
""",
    "Un résolveur qui transfère en TLS": "A resolver that forwards over TLS",
    """
Un résolveur peut confier toute la récursion à un autre (celui d'un fournisseur d'accès, d'un
siège) : c'est un **transfert** (*forwarding*). Quand ce trajet traverse un réseau qu'on ne contrôle
pas, on le chiffre :

```
server:
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
forward-zone:
    name: "."
    forward-addr: 192.0.2.53@853#dns.example.org
    forward-tls-upstream: yes
```

- `ADRESSE@PORT#NOM` : le port (853 pour DoT) et le nom attendu dans le certificat du serveur ;
- `forward-tls-upstream: yes` : parler TLS à ces serveurs ;
- `tls-cert-bundle` : les AC avec lesquelles unbound vérifie les certificats (ici le magasin du
  système, où l'AC privée doit être installée).

`unbound-control list_forwards` montre ce qui est en place ; un transfert qui échoue donne
`SERVFAIL` aux clients et laisse une trace dans `journalctl -u unbound`.
""": """
A resolver can hand the whole recursion to another one (an access provider's, a head office's):
that is **forwarding**. When this path crosses a network one does not control, it is encrypted:

```
server:
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
forward-zone:
    name: "."
    forward-addr: 192.0.2.53@853#dns.example.org
    forward-tls-upstream: yes
```

- `ADDRESS@PORT#NAME`: the port (853 for DoT) and the name expected in the server's certificate;
- `forward-tls-upstream: yes`: speak TLS to these servers;
- `tls-cert-bundle`: the CAs unbound checks the certificates with (here the system's store, where
  the private CA must be installed).

`unbound-control list_forwards` shows what is in place; a forwarding that fails gives `SERVFAIL` to
the clients and leaves a trace in `journalctl -u unbound`.
""",
    "XoT : les transferts de zone chiffrés (BIND 9.20)": "XoT: encrypted zone transfers (BIND 9.20)",
    """
Le RFC 9103 chiffre les transferts de zone, qui livrent le contenu entier d'une zone (souvent des noms
internes). Les deux serveurs gardent leur clé **TSIG**, qui authentifie les messages ; TLS ajoute la
confidentialité. Avec BIND 9.20, un bloc `tls` décrit les paramètres d'une connexion TLS : côté
**primaire** pour écouter, côté **secondaire** pour se connecter.

Le primaire (`named.conf.local` pour le bloc `tls` et la zone, `named.conf.options` pour l'écoute) :

```
tls "local-tls" {
    cert-file "/etc/bind/tls/ns1.example.org.crt";
    key-file "/etc/bind/tls/ns1.example.org.key";
};
options {
    listen-on { any; };                         // le DNS en clair, port 53 (à garder)
    listen-on port 853 tls local-tls { any; };  // XoT
};
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    allow-transfer port 853 transport tls { key "xfr-key"; };
};
```

Le secondaire :

```
tls "to-primary" {
    ca-file "/etc/bind/tls/ca.pem";
    remote-hostname "ns1.example.org";
};
zone "example.org" {
    type secondary;
    file "/var/lib/bind/db.example.org";
    primaries { 192.0.2.53 port 853 key "xfr-key" tls to-primary; };
};
```

- `allow-transfer port 853 transport tls { … }` n'accepte les transferts **que** sur TLS : un
  `dig -y … AXFR` ordinaire (TCP 53) obtient `; Transfer failed.`
- Avec `ca-file` et `remote-hostname`, le secondaire vérifie le certificat du primaire (profil
  strict) ; un bloc `tls` sans eux chiffre sans vérifier l'identité du primaire.
- Par précaution, donnez les fichiers de clé et de certificat à `bind` (`chown bind:bind`, la clé en
  `640`).
- Le journal du secondaire (`journalctl -u named`) nomme le port : `transfer of 'example.org/IN' from
  192.0.2.53#853: connected using 192.0.2.53#853 TSIG xfr-key`, puis `Transfer status: success` (ou
  `up to date` quand rien n'a changé) ; un mauvais nom donne `TLS peer certificate verification
  failed`.
- Depuis un client : `kdig -y hmac-sha256:xfr-key:SECRET @192.0.2.53 +tls-ca=ca.pem
  +tls-hostname=ns1.example.org -t AXFR example.org.` (la dernière ligne dit
  `;; From 192.0.2.53@853(TLS)`).
- `rndc retransfer example.org` sur le secondaire force un transfert complet.
""": """
RFC 9103 encrypts the zone transfers, which hand over the whole content of a zone (often internal
names). Both servers keep their **TSIG** key, which authenticates the messages; TLS adds the
confidentiality. With BIND 9.20, a `tls` block describes the parameters of a TLS connection: on the
**primary** side to listen, on the **secondary** side to connect.

The primary (`named.conf.local` for the `tls` block and the zone, `named.conf.options` for the
listening):

```
tls "local-tls" {
    cert-file "/etc/bind/tls/ns1.example.org.crt";
    key-file "/etc/bind/tls/ns1.example.org.key";
};
options {
    listen-on { any; };                         // DNS in clear, port 53 (keep it)
    listen-on port 853 tls local-tls { any; };  // XoT
};
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    allow-transfer port 853 transport tls { key "xfr-key"; };
};
```

The secondary:

```
tls "to-primary" {
    ca-file "/etc/bind/tls/ca.pem";
    remote-hostname "ns1.example.org";
};
zone "example.org" {
    type secondary;
    file "/var/lib/bind/db.example.org";
    primaries { 192.0.2.53 port 853 key "xfr-key" tls to-primary; };
};
```

- `allow-transfer port 853 transport tls { … }` accepts transfers **only** over TLS: an ordinary
  `dig -y … AXFR` (TCP 53) gets `; Transfer failed.`
- With `ca-file` and `remote-hostname`, the secondary checks the primary's certificate (strict
  profile); a `tls` block without them encrypts without checking the identity of the primary.
- As a precaution, give the key and certificate files to `bind` (`chown bind:bind`, the key in
  `640`).
- The secondary's log (`journalctl -u named`) names the port: `transfer of 'example.org/IN' from
  192.0.2.53#853: connected using 192.0.2.53#853 TSIG xfr-key`, then `Transfer status: success` (or
  `up to date` when nothing changed); a wrong name gives `TLS peer certificate verification
  failed`.
- From a client: `kdig -y hmac-sha256:xfr-key:SECRET @192.0.2.53 +tls-ca=ca.pem
  +tls-hostname=ns1.example.org -t AXFR example.org.` (the last line says
  `;; From 192.0.2.53@853(TLS)`).
- `rndc retransfer example.org` on the secondary forces a full transfer.
""",
    "L'épinglage de la clé": "Pinning the key",
    """
L'**épinglage** (*pinning*, RFC 7858 section 4.2) remplace ou complète la vérification par une AC :
le client connaît d'avance l'**empreinte de la clé publique** du serveur et refuse toute autre clé,
même présentée dans un certificat valide. L'empreinte est le SHA-256, en base64, de la structure
`SubjectPublicKeyInfo` du certificat (la clé publique et son algorithme). Celle du serveur qui
répond sur `192.0.2.53:853` :

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64
```

kdig la vérifie avec `+tls-pin=EMPREINTE` ; stubby, dans l'entrée du serveur de
`upstream_recursive_servers` :

```
    tls_pubkey_pinset:
      - digest: "sha256"
        value: EMPREINTE
```

Ce que l'épinglage protège : une AC compromise ou trop généreuse ne suffit plus pour se faire passer
pour le serveur. Son risque : le jour où le serveur change de clé, les clients épinglés ne résolvent
plus rien. On publie donc aussi une empreinte **de secours** (celle de la clé suivante, préparée
d'avance) et on renouvelle le certificat en gardant la clé. Les navigateurs ont abandonné
l'épinglage HTTP (HPKP) à cause de ce risque.
""": """
**Pinning** (RFC 7858 section 4.2) replaces or completes the check by a CA: the client knows in
advance the **fingerprint of the server's public key** and refuses any other key, even one shown in
a valid certificate. The fingerprint is the SHA-256, in base64, of the `SubjectPublicKeyInfo`
structure of the certificate (the public key and its algorithm). That of the server answering on
`192.0.2.53:853`:

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64
```

kdig checks it with `+tls-pin=FINGERPRINT`; stubby, in the entry of the server in
`upstream_recursive_servers`:

```
    tls_pubkey_pinset:
      - digest: "sha256"
        value: FINGERPRINT
```

What pinning protects against: a compromised or too lenient CA is no longer enough to impersonate
the server. Its risk: the day the server changes its key, the pinned clients resolve nothing any
more. So a **backup** fingerprint is published too (that of the next key, prepared in advance) and
the certificate is renewed with the same key. Browsers gave HTTP pinning (HPKP) up because of this
risk.
""",
    "Diagnostiquer": "Troubleshooting",
    """
Méthode : (1) le serveur **écoute**-t-il sur le port (`ss -tlnp`, `journalctl -u unbound`) ? (2) la
**session TLS** s'établit-elle (`kdig +tls` sans vérification, puis avec `+tls-ca` et
`+tls-hostname`) ? (3) le **certificat** est-il le bon, et la chaîne complète ? (4) le **chemin**
DoH est-il le bon ?

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org -CAfile ca.pem -verify_hostname dns.example.org -showcerts < /dev/null
```

`-showcerts` affiche les certificats que le serveur envoie, la fin dit `Verify return code: 0 (ok)`
ou la raison du refus.

| symptôme | cause probable |
|----------|----------------|
| `Verify return code: 10 (certificate has expired)` | certificat expiré (`openssl x509 -noout -dates`) |
| `Verify return code: 62 (hostname mismatch)` | le SAN ne contient pas le nom attendu |
| `Verify return code: 21 (unable to verify the first certificate)` | le serveur n'envoie que son certificat : l'intermédiaire manque, ou le client n'a pas l'AC qui l'a signé |
| `Verify return code: 20 (unable to get local issuer certificate)` | le serveur envoie aussi l'intermédiaire, mais le client n'a pas l'AC |
| kdig : `TLS, handshake failed (Error in the certificate.)` | l'une des quatre causes précédentes |
| unbound ne démarre pas : `key values mismatch` | la clé ne correspond pas au certificat |
| kdig `+tls` : `TLS, peer took too long to respond` | le port sert du DNS en clair (`tls-port`) |
| kdig `+https` : `(status: 404)` | mauvais chemin (`http-endpoint`) |
| kdig : `can't connect to IP@853(TLS)` | rien n'écoute sur ce port |
| `resolve call failed` (resolvectl), `SERVFAIL` d'un résolveur qui transfère | client sans l'AC, mauvais nom, serveur qui refuse le client |

Comparer une clé et un certificat : `openssl x509 -in CERT -noout -pubkey | sha256sum` et
`openssl pkey -in CLE -pubout | sha256sum` donnent la même somme quand ils vont ensemble.
""": """
Method: (1) does the server **listen** on the port (`ss -tlnp`, `journalctl -u unbound`)? (2) is
the **TLS session** set up (`kdig +tls` without checks, then with `+tls-ca` and `+tls-hostname`)?
(3) is the **certificate** the right one, and the chain complete? (4) is the DoH **path** the right
one?

```
openssl s_client -connect 192.0.2.53:853 -servername dns.example.org -CAfile ca.pem -verify_hostname dns.example.org -showcerts < /dev/null
```

`-showcerts` shows the certificates the server sends, the end says `Verify return code: 0 (ok)` or
the reason of the refusal.

| symptom | likely cause |
|----------|----------------|
| `Verify return code: 10 (certificate has expired)` | expired certificate (`openssl x509 -noout -dates`) |
| `Verify return code: 62 (hostname mismatch)` | the SAN does not hold the expected name |
| `Verify return code: 21 (unable to verify the first certificate)` | the server sends its certificate only: the intermediate is missing, or the client lacks the CA that signed it |
| `Verify return code: 20 (unable to get local issuer certificate)` | the server sends the intermediate too, but the client lacks the CA |
| kdig: `TLS, handshake failed (Error in the certificate.)` | one of the four causes above |
| unbound does not start: `key values mismatch` | the key does not match the certificate |
| kdig `+tls`: `TLS, peer took too long to respond` | the port serves DNS in clear (`tls-port`) |
| kdig `+https`: `(status: 404)` | wrong path (`http-endpoint`) |
| kdig: `can't connect to IP@853(TLS)` | nothing listens on this port |
| `resolve call failed` (resolvectl), `SERVFAIL` from a forwarding resolver | client without the CA, wrong name, server refusing the client |

Comparing a key and a certificate: `openssl x509 -in CERT -noout -pubkey | sha256sum` and
`openssl pkey -in KEY -pubout | sha256sum` give the same sum when they belong together.
""",
    "Partie 1 : solution (DoT et DoH sur resolver)": "Part 1: solution (DoT and DoH on resolver)",
    "Partie 2 : solution (stubby et Firefox sur m1, systemd-resolved sur m3)": "Part 2: solution (stubby and Firefox on m1, systemd-resolved on m3)",
    "Partie 3 : solution (branch transfère en TLS)": "Part 3: solution (branch forwards over TLS)",
    "Partie 4 : solution (XoT entre ns3 et ns4)": "Part 4: solution (XoT between ns3 and ns4)",
    "Partie 5 : solution (oldres réparé)": "Part 5: solution (oldres repaired)",
    "Bonus : solution (stubby épingle la clé du fournisseur)": "Bonus: solution (stubby pins the provider's key)",
    "Solution de référence : les cinq parties et le bonus.": "Reference solution: the five parts and the bonus.",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : c'est le cours (pourquoi chiffrer, DoT / DoH / DoQ / XoT, le
certificat d'un serveur DNS, unbound en DoT et DoH, les clients kdig, stubby, systemd-resolved et
Firefox, le transfert en TLS, XoT, l'épinglage, le diagnostic). Cette page décrit la maquette, ce qui
est en place au départ, les **valeurs propres à votre instance** et le déroulement du TP.

Ce TP fait suite à **DNS 2** et au TP **TLS** (AC, demande de signature, extensions). Comme DNS 2, il
se déroule dans un **Internet miniature fermé** : une **racine privée** `.` et le TLD `{tld}.`
remplacent le vrai DNS. Aucune zone n'est signée (DNSSEC est le sujet de DNS 3).

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site, affiché sur votre écran : `kdig`, `stubby`, **`firefox`** : partie 2 et bonus |
| `m3` | net1 | `{m3}` | poste du site avec systemd : `systemd-resolved` : partie 2 |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**), en service en clair : partie 1 |
| `ns3` | net1 | `{ns3}` | `{primary}`, primaire de `{shop}` (**bind9**) : partie 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | la racine privée `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : `{tld}.` et quelques zones dont `{partner}` (pas de terminal) |
| `isp` | net2 | `{isp}` | le résolveur du fournisseur d'accès, `{isp_name}` (pas de terminal) |
| `branch` | net2 | `{branch}` | le résolveur d'une agence (**unbound**) : partie 3 |
| `ns4` | net2 | `{ns4}` | `{secondary}`, secondaire de `{shop}` chez un hébergeur : partie 4 |
| `oldres` | net2 | `{oldres}` | un ancien résolveur DoT / DoH, `{oldres_name}`, en panne : partie 5 |
| `m2` | net2 | `{m2}` | poste extérieur ; il utilise le résolveur de son fournisseur d'accès (`/etc/resolv.conf`) |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : toute autre résolution passe
  par le DNS. `root` et `tld` servent leurs zones ; `resolver` sert le site **en clair** (`m1`, `m3`
  et `ns3` l'utilisent) ; `ns3` et `ns4` servent `{shop}`, transférée de l'un à l'autre avec la clé
  TSIG `{key}` sur TCP 53 ; `branch` et `oldres` ne servent rien d'utile.
- **Le fournisseur d'accès** `isp` ne sert **que du chiffré** sur son adresse : DoT sur le port 853
  et DoH sur le port 443 au chemin `{doh_path}`. Un client qui lui parle en clair n'obtient rien.
- **L'AC du TP** `{ca_cn}` : son certificat et sa clé sont dans `{ca_dir}/` sur `resolver`, `ns3`
  et `oldres` (pour signer) ; son certificat seul est `{client_ca}` sur `m1`, `m2`, `m3` et
  `branch`, et `{ns4_ca}` sur `ns4`. Il est déjà dans le magasin du système de `m1` et de `branch`,
  et dans la politique de Firefox sur `m1` (`{policy}`), mais **pas** dans celui de `m3`.
""": """
Read the **Informations** tab: it is the course (why encrypt, DoT / DoH / DoQ / XoT, the
certificate of a DNS server, unbound with DoT and DoH, the clients kdig, stubby, systemd-resolved and
Firefox, forwarding over TLS, XoT, pinning, troubleshooting). This page describes the network, what
is in place at start, the **values of your own instance** and how the lab runs.

This lab follows **DNS 2** and the **TLS** lab (CA, signing request, extensions). As DNS 2, it takes
place in a **closed miniature Internet**: a **private root** `.` and the TLD `{tld}.` replace the
real DNS. No zone is signed (DNSSEC is the subject of DNS 3).

**The network.** The site (network `net1`) is linked by the router `r1` to "the Internet" (`net2`).

| machine | network | address | role |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | workstation of the site, displayed on your screen: `kdig`, `stubby`, **`firefox`**: part 2 and bonus |
| `m3` | net1 | `{m3}` | workstation of the site with systemd: `systemd-resolved`: part 2 |
| `resolver` | net1 | `{resolver}` | the site's resolver (**unbound**), running in clear: part 1 |
| `ns3` | net1 | `{ns3}` | `{primary}`, primary of `{shop}` (**bind9**): part 4 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | router |
| `root` | net2 | `{root}` | the private root `{root_ns}.` (no terminal) |
| `tld` | net2 | `{tld_ip}` | the registry `{tld_ns}.`: `{tld}.` and a few zones, among them `{partner}` (no terminal) |
| `isp` | net2 | `{isp}` | the access provider's resolver, `{isp_name}` (no terminal) |
| `branch` | net2 | `{branch}` | the resolver of a branch office (**unbound**): part 3 |
| `ns4` | net2 | `{ns4}` | `{secondary}`, secondary of `{shop}` at a hosting provider: part 4 |
| `oldres` | net2 | `{oldres}` | an old DoT / DoH resolver, `{oldres_name}`, broken: part 5 |
| `m2` | net2 | `{m2}` | outside workstation; it uses the resolver of its access provider (`/etc/resolv.conf`) |

- **At start.** `/etc/hosts` holds only the names of the machines: any other resolution goes
  through the DNS. `root` and `tld` serve their zones; `resolver` serves the site **in clear** (`m1`,
  `m3` and `ns3` use it); `ns3` and `ns4` serve `{shop}`, transferred from one to the other with the
  TSIG key `{key}` over TCP 53; `branch` and `oldres` serve nothing useful.
- **The access provider** `isp` serves **only encrypted transports** on its address: DoT on port
  853 and DoH on port 443 at the path `{doh_path}`. A client that talks to it in clear gets nothing.
- **The lab's CA** `{ca_cn}`: its certificate and its key are in `{ca_dir}/` on `resolver`, `ns3` and
  `oldres` (to sign); its certificate alone is `{client_ca}` on `m1`, `m2`, `m3` and `branch`, and
  `{ns4_ca}` on `ns4`. It is already in the system store of `m1` and of `branch`, and in the Firefox
  policy on `m1` (`{policy}`), but **not** in that of `m3`.
""",
    """
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles.

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseaux `net1` / `net2` | `{net1}` / `{net2}` |
| nom DoT / DoH de `resolver` (partie 1) | `{resolver_name}` |
| résolveur du fournisseur d'accès | `{isp_name}` = `{isp}` ; DoT port 853 ; DoH `{doh_url}` |
| clé TSIG des transferts de `{shop}` | `{key}` : `{secret}` |
| enregistrement à faire passer en XoT (partie 4) | `{record}.{shop}` → `{record_ip}` |
| ancien résolveur (partie 5) | `{oldres_name}` = `{oldres}` |
| nom à résoudre pour vos essais | `{probe}` |
""": """
**Values of your instance.** They are specific to your instance and must be used as they are.

| parameter | value for **your** instance |
|-----------|--------------------------------|
| networks `net1` / `net2` | `{net1}` / `{net2}` |
| DoT / DoH name of `resolver` (part 1) | `{resolver_name}` |
| resolver of the access provider | `{isp_name}` = `{isp}`; DoT port 853; DoH `{doh_url}` |
| TSIG key of the transfers of `{shop}` | `{key}`: `{secret}` |
| record to send through XoT (part 4) | `{record}.{shop}` → `{record_ip}` |
| old resolver (part 5) | `{oldres_name}` = `{oldres}` |
| name to resolve for your tests | `{probe}` |
""",
    """
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres machines
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. DoT et DoH sur le résolveur du site | 13 | @@ref:certificate@@, @@ref:unbound@@, @@ref:kdig@@ |
| 2. Des clients chiffrés pour le fournisseur d'accès | 11 | @@ref:stubby@@, @@ref:resolved@@, @@ref:firefox@@ |
| 3. L'agence transfère en TLS | 5 | @@ref:forward@@ |
| 4. Des transferts de zone chiffrés (XoT) | 13 | @@ref:xot@@ |
| 5. Dépannage d'un résolveur DoT / DoH | 10 | @@ref:diagnosis@@ |
| Bonus. Épingler la clé du fournisseur | +4 | @@ref:pinning@@ |

L'évaluation (≈ 20 s) interroge les serveurs tels qu'ils tournent au moment où elle est lancée,
depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, qui connaissent l'AC du TP et
vérifient les certificats (nom et chaîne) ; elle lit les fichiers et les services de `m1`, `m3`,
`branch` et `ns4`, et le journal de `ns4`. Les fichiers sont attendus aux emplacements indiqués dans
chaque partie.
""": """
**Plan of the lab and marks.** The parts are **independent**: each one is about its own machines and
can be done in any order. The last column gives the sections of the course useful to each.

| part | points | sections of the course |
|--------|--------|-------------------|
| 1. DoT and DoH on the site's resolver | 13 | @@ref:certificate@@, @@ref:unbound@@, @@ref:kdig@@ |
| 2. Encrypted clients for the access provider | 11 | @@ref:stubby@@, @@ref:resolved@@, @@ref:firefox@@ |
| 3. The branch office forwards over TLS | 5 | @@ref:forward@@ |
| 4. Encrypted zone transfers (XoT) | 13 | @@ref:xot@@ |
| 5. Troubleshooting a DoT / DoH resolver | 10 | @@ref:diagnosis@@ |
| Bonus. Pinning the provider's key | +4 | @@ref:pinning@@ |

The evaluation (≈ 20 s) queries the servers as they run when it is launched, from two hidden
probes, one in `net1`, the other in `net2`, which know the lab's CA and check the certificates (name
and chain); it reads the files and services of `m1`, `m3`, `branch` and `ns4`, and the log of `ns4`.
The files are expected at the places each part gives.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa
  partie, `final` toutes ; compter une vingtaine de secondes avant l'évaluation. `solve_bonus` écrit
  un `stubby.yml` avec l'empreinte seule (sans `tls_ca_file`) : les éléments stubby de la partie 2
  restent à 0 ; `final` écrit les deux.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2) font tourner chacune un unbound de
  référence sur la racine privée (`{ref_conf}`), relancé et vidé à chaque évaluation ; celui de `h2`
  sert aussi de résolveur à `m2` et `ns4`. L'AC y est dans `{client_ca}`.
- Empreinte SPKI de la clé du fournisseur : `{pin}`.
- Pannes de `oldres` dans ce projet : {faults}.
""": """
**For the teacher.** Each question ends with its solution, computed for this project.

- The states `solve_part1` … `solve_part5` and `solve_bonus` each apply the solution of their part,
  `final` all of them; allow about twenty seconds before the evaluation. `solve_bonus` writes a
  `stubby.yml` with the fingerprint alone (without `tls_ca_file`): the stubby elements of part 2
  stay at 0; `final` writes both.
- The hidden probes `h1` (`{h1}`, net1) and `h2` (`{h2}`, net2) each run a reference unbound on the
  private root (`{ref_conf}`), restarted and emptied at each evaluation; that of `h2` is also the
  resolver of `m2` and `ns4`. The CA is in `{client_ca}` there.
- SPKI fingerprint of the provider's key: `{pin}`.
- Faults of `oldres` in this project: {faults}.
""",
    "Partie 1 — DoT et DoH sur le résolveur du site": "Part 1 — DoT and DoH on the site's resolver",
    "Un certificat et deux transports chiffrés pour resolver": "A certificate and two encrypted transports for resolver",
    """
Sections @@ref:certificate@@, @@ref:unbound@@ et @@ref:kdig@@. `resolver` (`{resolver_ip}`) sert le
site en clair (`{conf}`). Il doit aussi servir DoT et DoH sous le nom **`{name}`**.

1. Sur `resolver`, dans `{ca_dir}` (l'AC du TP : `{ca_cert}` et sa clé `{ca_key}`) : créez une clé
   RSA `{key}`, une demande de signature pour `{name}`, puis un certificat `{cert}` signé par l'AC,
   valable un an, avec `subjectAltName` = `DNS:{name}` **et** `IP:{resolver_ip}`, et
   `extendedKeyUsage = serverAuth`. Vérifiez-le : `openssl x509 -in {cert} -noout -text`,
   `openssl verify -CAfile {ca_cert} {cert}`.
2. Dans `{conf}`, ajoutez les interfaces `0.0.0.0@853` (DoT) et `0.0.0.0@443` (DoH, au chemin par
   défaut `/dns-query`), `tls-service-key` et `tls-service-pem` ; `unbound-checkconf`, `systemctl restart unbound`,
   `ss -tlnp | grep unbound`.
3. Depuis `m1` (l'AC y est dans `{client_ca}`) :
   `kdig @{resolver_ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, la même chose en DoH
   (`+https`), puis avec `+tls-hostname=autre.{site}` (que se passe-t-il ?), et enfin
   `kdig @{resolver_ip} +tls {probe}` (opportuniste).
4. Sur `resolver`, `tcpdump -n -A -i eth0 port 53 or port 853` pendant un `dig {probe}` puis un
   `kdig +tls` depuis `m1` : que lit-on dans chaque cas ?
""": """
Sections @@ref:certificate@@, @@ref:unbound@@ and @@ref:kdig@@. `resolver` (`{resolver_ip}`) serves
the site in clear (`{conf}`). It must also serve DoT and DoH under the name **`{name}`**.

1. On `resolver`, in `{ca_dir}` (the lab's CA: `{ca_cert}` and its key `{ca_key}`): create an RSA
   key `{key}`, a signing request for `{name}`, then a certificate `{cert}` signed by the CA, valid
   for a year, with `subjectAltName` = `DNS:{name}` **and** `IP:{resolver_ip}`, and
   `extendedKeyUsage = serverAuth`. Check it: `openssl x509 -in {cert} -noout -text`,
   `openssl verify -CAfile {ca_cert} {cert}`.
2. In `{conf}`, add the interfaces `0.0.0.0@853` (DoT) and `0.0.0.0@443` (DoH, at the default path
   `/dns-query`), `tls-service-key` and `tls-service-pem`; `unbound-checkconf`, `systemctl restart unbound`,
   `ss -tlnp | grep unbound`.
3. From `m1` (the CA is in `{client_ca}` there):
   `kdig @{resolver_ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, the same over DoH
   (`+https`), then with `+tls-hostname=other.{site}` (what happens?), and last
   `kdig @{resolver_ip} +tls {probe}` (opportunistic).
4. On `resolver`, `tcpdump -n -A -i eth0 port 53 or port 853` during a `dig {probe}` then a
   `kdig +tls` from `m1`: what can be read in each case?
""",
    """
**Indice 1.** La clé, la demande et la signature, commande par commande, sont dans la section @@ref:openssl@@ ; le rôle
du SAN dans la section @@ref:certificate@@ ; les lignes de la clause `server:` dans la section
@@ref:unbound@@ ; les options de `kdig` dans la section @@ref:kdig@@.
""": """
**Hint 1.** The key, the request and the signature, command by command, are in section @@ref:openssl@@; the role of
the SAN in section @@ref:certificate@@; the lines of the `server:` clause in section @@ref:unbound@@; the
options of `kdig` in section @@ref:kdig@@.
""",
    """
**Indice 2.**

- Les extensions sont ajoutées à la **signature** (`openssl x509 -req … -extfile`), pas à la demande.
  `openssl x509 -in {cert} -noout -ext subjectAltName` doit montrer `DNS:` et `IP Address:`.
- Gardez `interface: 0.0.0.0` : les machines du site utilisent encore le port 53.
- unbound ne démarre pas : `journalctl -u unbound` ; `key values mismatch`, la clé et le certificat ne vont
  pas ensemble. Après plusieurs échecs, `systemctl reset-failed unbound` avant le `restart`.
- `handshake failed (Error in the certificate.)` alors que `kdig @{resolver_ip} +tls {probe}` répond : le
  transport marche, c'est le certificat qui est refusé (nom absent du SAN, ou autre AC).
""": """
**Hint 2.**

- The extensions are added at the **signature** (`openssl x509 -req … -extfile`), not in the request.
  `openssl x509 -in {cert} -noout -ext subjectAltName` must show `DNS:` and `IP Address:`.
- Keep `interface: 0.0.0.0`: the machines of the site still use port 53.
- unbound does not start: `journalctl -u unbound`; `key values mismatch`, the key and the certificate do
  not go together. After several failures, `systemctl reset-failed unbound` before the `restart`.
- `handshake failed (Error in the certificate.)` while `kdig @{resolver_ip} +tls {probe}` answers: the
  transport works, it is the certificate that is refused (name not in the SAN, or another CA).
""",
    """
**Indice 3.** Sur `resolver` :

```
{commands}```

puis `{conf}` en entier :

```
{unbound}```

puis `unbound-checkconf` et `systemctl restart unbound`.
""": """
**Hint 3.** On `resolver`:

```
{commands}```

then the whole of `{conf}`:

```
{unbound}```

then `unbound-checkconf` and `systemctl restart unbound`.
""",
    """
**Solution.** Sur `resolver` :

```
{commands}```

puis `{conf}` :

```
{unbound}```

et `unbound-checkconf`, `systemctl restart unbound`. Avec un autre nom, kdig dit `;; WARNING: TLS,
handshake failed (Error in the certificate.)` ; `+tls` seul passe sans rien vérifier. tcpdump montre
le nom demandé en clair sur le port 53, rien de lisible sur le port 853. Évaluation depuis la sonde de
`net1` : le certificat de `{cert}` vérifié avec l'AC et son SAN (le nom, l'adresse), unbound à
l'écoute sur 853 et 443, et toujours sur 53 (sans lui, ces deux points sont perdus), `{probe}` =
`{www}` en DoT puis en DoH (`/dns-query`, statut 200), avec l'AC et le nom `{name}`.
""": """
**Solution.** On `resolver`:

```
{commands}```

then `{conf}`:

```
{unbound}```

and `unbound-checkconf`, `systemctl restart unbound`. With another name, kdig says `;; WARNING: TLS,
handshake failed (Error in the certificate.)`; `+tls` alone goes through without checking anything.
tcpdump shows the name asked in clear on port 53, nothing readable on port 853. Evaluation from the
probe of `net1`: the certificate of `{cert}` checked with the CA and its SAN (the name, the address),
unbound listening on 853 and 443, and still on 53 (without it, these two points are lost), `{probe}` =
`{www}` over DoT then over DoH (`/dns-query`, status 200), with the CA and the name `{name}`.
""",
    "le certificat de resolver est signé par l'AC du TP et porte le nom "
                                              "{name}": "the certificate of resolver is signed by the lab's CA and carries the name {name}",
    "le SAN du certificat porte aussi l'adresse de resolver": "the SAN of the certificate also carries the address of resolver",
    "unbound écoute le port TCP 853 sur resolver, et toujours le port 53": "unbound listens on TCP port 853 on resolver, and still on port 53",
    "une requête DoT vérifiée (AC du TP, nom {name}) est servie": "a checked DoT query (lab's CA, name {name}) is answered",
    "unbound écoute le port TCP 443 sur resolver, et toujours le port 53": "unbound listens on TCP port 443 on resolver, and still on port 53",
    "une requête DoH vérifiée (AC du TP, nom {name}, /dns-query) est "
                                              "servie": "a checked DoH query (lab's CA, name {name}, /dns-query) is answered",
    "Partie 2 — Des clients chiffrés pour le fournisseur d'accès": "Part 2 — Encrypted clients for the access provider",
    "stubby sur m1": "stubby on m1",
    """
Sections @@ref:transports@@ et @@ref:stubby@@. Le fournisseur d'accès offre un résolveur **chiffré
seulement** : `{isp_name}` (`{isp_ip}`), DoT sur le port 853, DoH à `{doh_url}` ; il ne répond pas en
clair sur son adresse. `m1` (l'AC du TP est dans son magasin système et dans `{client_ca}`) doit
l'utiliser pour toutes ses résolutions.

1. Depuis `m1` : `dig @{isp_ip} {probe}` (rien), puis
   `kdig @{isp_ip} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}` et
   `kdig @{isp_ip} +https={doh_path} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}`.
2. Écrivez `{stubby_conf}` : DoT seulement, authentification exigée
   (`GETDNS_AUTHENTICATION_REQUIRED`), `tls_ca_file` = l'AC du TP, écoute sur `127.0.0.1`, un seul
   serveur : `{isp_ip}`, port 853, `tls_auth_name: "{isp_name}"`.
3. `stubby -i -C {stubby_conf}`, puis lancez-le en arrière-plan (`stubby -g -C {stubby_conf}`) et
   faites-en le résolveur de `m1` : `/etc/resolv.conf` = `nameserver 127.0.0.1`, seul. Vérifiez avec
   `getent hosts {probe}` et `ss -tnp | grep :853`.
""": """
Sections @@ref:transports@@ and @@ref:stubby@@. The access provider offers an **encrypted-only**
resolver: `{isp_name}` (`{isp_ip}`), DoT on port 853, DoH at `{doh_url}`; it does not answer in
clear on its address. `m1` (the lab's CA is in its system store and in `{client_ca}`) must use it
for all its resolutions.

1. From `m1`: `dig @{isp_ip} {probe}` (nothing), then
   `kdig @{isp_ip} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}` and
   `kdig @{isp_ip} +https={doh_path} +tls-ca={client_ca} +tls-hostname={isp_name} {probe}`.
2. Write `{stubby_conf}`: DoT only, authentication required
   (`GETDNS_AUTHENTICATION_REQUIRED`), `tls_ca_file` = the lab's CA, listening on `127.0.0.1`, a
   single server: `{isp_ip}`, port 853, `tls_auth_name: "{isp_name}"`.
3. `stubby -i -C {stubby_conf}`, then start it in the background (`stubby -g -C {stubby_conf}`) and
   make it the resolver of `m1`: `/etc/resolv.conf` = `nameserver 127.0.0.1`, alone. Check with
   `getent hosts {probe}` and `ss -tnp | grep :853`.
""",
    """
**Indice 1.** Un `stubby.yml` complet, avec le sens de chaque ligne, est dans la section @@ref:stubby@@ ; les options
de `kdig` dans la section @@ref:kdig@@. L'adresse et le nom du serveur sont dans le tableau des valeurs
de votre instance.
""": """
**Hint 1.** A complete `stubby.yml`, with the meaning of each line, is in section @@ref:stubby@@; the options of
`kdig` in section @@ref:kdig@@. The address and the name of the server are in the table of the values of
your instance.
""",
    """
**Indice 2.**

- Remplacez le contenu de `{stubby_conf}` : le fichier du paquet désigne d'autres serveurs.
- YAML : des espaces, jamais de tabulation ; `tls_port` et `tls_auth_name` sont alignés sous
  `address_data`, qui suit le tiret. `stubby -i -C {stubby_conf}` donne la ligne d'une faute.
- `GETDNS_TRANSPORT_TLS` est seul dans `dns_transport_list` : avec UDP ou TCP dans la liste, stubby peut
  envoyer les noms en clair.
- Commencez par la commande `kdig` avec `+tls-ca` et `+tls-hostname={isp_name}` : si elle répond, une panne
  de stubby est dans son fichier. `stubby -l -C {stubby_conf}` au premier plan montre son journal
  (`Verify failed` et la raison, si le certificat est refusé).
- `Not starting because a running stubby was found` : l'ancien tourne toujours, avec l'ancienne
  configuration ; `pkill -x stubby` avant de le relancer.
- `getent hosts {probe}` n'affiche rien : `ss -tulnp | grep stubby` doit montrer `127.0.0.1:53`, et
  `/etc/resolv.conf` une seule ligne `nameserver`.
""": """
**Hint 2.**

- Replace the content of `{stubby_conf}`: the file of the package names other servers.
- YAML: spaces, never a tab; `tls_port` and `tls_auth_name` are aligned under `address_data`, which follows
  the dash. `stubby -i -C {stubby_conf}` gives the line of a mistake.
- `GETDNS_TRANSPORT_TLS` is alone in `dns_transport_list`: with UDP or TCP in the list, stubby may send the
  names in clear.
- Begin with the `kdig` command with `+tls-ca` and `+tls-hostname={isp_name}`: if it answers, a failure of
  stubby is in its file. `stubby -l -C {stubby_conf}` in the foreground shows its log (`Verify failed` and
  the reason, if the certificate is refused).
- `Not starting because a running stubby was found`: the old one still runs, with the old configuration;
  `pkill -x stubby` before you start it again.
- `getent hosts {probe}` prints nothing: `ss -tulnp | grep stubby` must show `127.0.0.1:53`, and
  `/etc/resolv.conf` a single `nameserver` line.
""",
    """
**Indice 3.** Sur `m1`, `{stubby_conf}` en entier :

```
{stubby}```

puis :

```
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
getent hosts {probe}
```
""": """
**Hint 3.** On `m1`, the whole of `{stubby_conf}`:

```
{stubby}```

then:

```
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
getent hosts {probe}
```
""",
    """
**Solution.** `{stubby_conf}` :

```
{stubby}```

puis `pkill -x stubby ; stubby -g -C {stubby_conf}` et `echo nameserver 127.0.0.1 > /etc/resolv.conf`.
Le `dig` en clair n'obtient rien (*connection refused*). Évaluation : un serveur `{isp_ip}` port 853 de
nom `{isp_name}` avec `tls_ca_file` et l'authentification exigée, `GETDNS_TRANSPORT_TLS` seul dans
`dns_transport_list` ; stubby à l'écoute sur `127.0.0.1:53`,
`/etc/resolv.conf` à `127.0.0.1` seul et `getent hosts {probe}` = `{www}`.
""": """
**Solution.** `{stubby_conf}`:

```
{stubby}```

then `pkill -x stubby ; stubby -g -C {stubby_conf}` and `echo nameserver 127.0.0.1 > /etc/resolv.conf`.
The `dig` in clear gets nothing (*connection refused*). Evaluation: a server `{isp_ip}` port 853 named
`{isp_name}` with `tls_ca_file` and authentication required, `GETDNS_TRANSPORT_TLS` alone in
`dns_transport_list`; stubby listening on `127.0.0.1:53`,
`/etc/resolv.conf` at `127.0.0.1` alone and `getent hosts {probe}` = `{www}`.
""",
    "systemd-resolved sur m3": "systemd-resolved on m3",
    """
Section @@ref:resolved@@. `m3` (`{m3_ip}`) est un poste avec systemd ; `systemd-resolved` y est
installé mais arrêté, et son `/etc/resolv.conf` désigne encore `resolver`. Il doit, lui aussi, ne
plus résoudre qu'en DoT, par le fournisseur d'accès.

1. Installez l'AC du TP (`{client_ca}`) dans le magasin du système de `m3` (`{system_ca}`, puis
   `update-ca-certificates`).
2. Créez le répertoire `{dropin_dir}`, puis écrivez `{dropin}` : le serveur `{isp_ip}` avec son nom
   `{isp_name}`, DoT obligatoire, tous les domaines (`Domains=~.`).
   `systemctl enable --now systemd-resolved` (`restart` ensuite).
3. `/etc/resolv.conf` = `nameserver 127.0.0.53` (et `options edns0 trust-ad`). Vérifiez avec
   `resolvectl status`, `resolvectl query {probe}`, `getent hosts {probe}`, `ss -tnp | grep :853`.
   Que donne `resolvectl query` si l'AC n'est pas installée ?
""": """
Section @@ref:resolved@@. `m3` (`{m3_ip}`) is a workstation with systemd; `systemd-resolved` is
installed there but stopped, and its `/etc/resolv.conf` still names `resolver`. It too must resolve
only over DoT, through the access provider.

1. Install the lab's CA (`{client_ca}`) in the system store of `m3` (`{system_ca}`, then
   `update-ca-certificates`).
2. Create the directory `{dropin_dir}`, then write `{dropin}`: the server `{isp_ip}` with its name
   `{isp_name}`, DoT mandatory, every domain (`Domains=~.`).
   `systemctl enable --now systemd-resolved` (`restart` afterwards).
3. `/etc/resolv.conf` = `nameserver 127.0.0.53` (and `options edns0 trust-ad`). Check with
   `resolvectl status`, `resolvectl query {probe}`, `getent hosts {probe}`, `ss -tnp | grep :853`.
   What does `resolvectl query` give when the CA is not installed?
""",
    """
**Indice 1.** Le fichier à écrire, le magasin du système et les commandes `resolvectl` sont dans la section
@@ref:resolved@@ ; la différence entre les profils opportuniste et strict, dans la section
@@ref:certificate@@.
""": """
**Hint 1.** The file to write, the system store and the `resolvectl` commands are in section @@ref:resolved@@; the
difference between the opportunistic and strict profiles, in section @@ref:certificate@@.
""",
    """
**Indice 2.**

- `update-ca-certificates` doit dire `1 added` ; il ne lit que les fichiers en `.crt`.
- Le répertoire `{dropin_dir}` se crée avant le fichier. Celui-ci commence par la ligne `[Resolve]`
  et il est relu par `systemctl restart systemd-resolved`.
- `resolvectl status` doit montrer `+DNSOverTLS` et le serveur suivi de `#{isp_name}`.
- `resolve call failed: All attempts to contact name servers or networks failed` alors que `status` est
  bon : l'AC manque dans le magasin, ou le nom après `#` n'est pas celui du certificat.
- `resolvectl query` réussit, mais `ss` ne montre pas le port 853 pour `getent` : `/etc/resolv.conf`
  désigne encore `resolver`.
""": """
**Hint 2.**

- `update-ca-certificates` must say `1 added`; it only reads the files in `.crt`.
- The directory `{dropin_dir}` is created before the file. The file begins with the line `[Resolve]` and
  is read again by `systemctl restart systemd-resolved`.
- `resolvectl status` must show `+DNSOverTLS` and the server followed by `#{isp_name}`.
- `resolve call failed: All attempts to contact name servers or networks failed` while `status` is right:
  the CA is missing in the store, or the name after `#` is not the one of the certificate.
- `resolvectl query` succeeds, but `ss` does not show port 853 for `getent`: `/etc/resolv.conf` still names
  `resolver`.
""",
    """
**Indice 3.** Sur `m3`, l'AC, et le répertoire du fichier à écrire :

```
{commands}```

puis `{dropin}` :

```
{conf}```

puis `/etc/resolv.conf` en entier :

```
nameserver 127.0.0.53
options edns0 trust-ad
```

et `systemctl enable systemd-resolved`, `systemctl restart systemd-resolved`.
""": """
**Hint 3.** On `m3`, the CA, and the directory of the file to write:

```
{commands}```

then `{dropin}`:

```
{conf}```

then the whole of `/etc/resolv.conf`:

```
nameserver 127.0.0.53
options edns0 trust-ad
```

and `systemctl enable systemd-resolved`, `systemctl restart systemd-resolved`.
""",
    """
**Solution.** Sur `m3` :

```
{commands}```

`{dropin}` :

```
{conf}```

puis `systemctl enable --now systemd-resolved` (ou `restart`), et `/etc/resolv.conf` :
`nameserver 127.0.0.53` et `options edns0 trust-ad`. Sans l'AC, la vérification du certificat
échoue et `resolvectl query` ne donne rien. Évaluation : `resolvectl status` montre `+DNSOverTLS` et
le serveur `{isp_ip}#{isp_name}` ; `resolvectl query {probe}` donne `{www}` avec `encrypted transport:
yes`, `/etc/resolv.conf` désigne `127.0.0.53` seul et `getent hosts {probe}` donne `{www}`.
""": """
**Solution.** On `m3`:

```
{commands}```

`{dropin}`:

```
{conf}```

then `systemctl enable --now systemd-resolved` (or `restart`), and `/etc/resolv.conf`:
`nameserver 127.0.0.53` and `options edns0 trust-ad`. Without the CA, the check of the certificate
fails and `resolvectl query` gives nothing. Evaluation: `resolvectl status` shows `+DNSOverTLS` and
the server `{isp_ip}#{isp_name}`; `resolvectl query {probe}` gives `{www}` with `encrypted transport:
yes`, `/etc/resolv.conf` names `127.0.0.53` alone and `getent hosts {probe}` gives `{www}`.
""",
    "Firefox sur m1": "Firefox on m1",
    """
Section @@ref:firefox@@. Lancez `firefox` sur `m1` (il s'affiche sur votre écran) : `about:policies`
montre la politique déjà en place, qui installe l'AC du TP. Cette politique est `{policy}`
(`{dist_policy}` est un lien vers ce fichier).

1. Ajoutez-lui le DoH du fournisseur : `"DNSOverHTTPS": {{"Enabled": true, "ProviderURL":
   "{doh_url}", "Fallback": false}}`, en gardant `Certificates` (`Fallback` à `false` : DoH
   seulement, sans repli sur le résolveur du système). Fermez Firefox, relancez-le, vérifiez
   `about:policies`.
2. Faites demander à Firefox un nom de `{tld}.` (par exemple `http://{probe}/`, même sans serveur
   web), puis ouvrez `about:networking#dns` : la colonne TRR dit si le nom a été résolu par DoH.
""": """
Section @@ref:firefox@@. Start `firefox` on `m1` (it is displayed on your screen): `about:policies`
shows the policy already in place, which installs the lab's CA. This policy is `{policy}`
(`{dist_policy}` is a link to that file).

1. Add the provider's DoH to it: `"DNSOverHTTPS": {{"Enabled": true, "ProviderURL":
   "{doh_url}", "Fallback": false}}`, keeping `Certificates` (`Fallback` set to `false`: DoH only,
   never the system's resolver). Close Firefox, start it again, check `about:policies`.
2. Make Firefox ask for a name of `{tld}.` (for instance `http://{probe}/`, even without a web
   server), then open `about:networking#dns`: the TRR column says whether DoH resolved the name.
""",
    """
**Indice 1.** Un `policies.json` avec un certificat et DoH est à la fin de la section @@ref:firefox@@ ; l'URL du
fournisseur est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** A `policies.json` with a certificate and DoH is at the end of section @@ref:firefox@@; the URL of the
provider is in the table of the values of your instance.
""",
    """
**Indice 2.**

- `DNSOverHTTPS` se place **dans** `policies`, à côté de `Certificates`, avec une virgule entre les deux.
  `python3 -m json.tool {policy}` montre une faute de syntaxe et sa ligne. `true` et `false`
  s'écrivent sans guillemets.
- Gardez `Certificates` : sans l'AC du TP, Firefox refuse le serveur DoH.
- Le chemin de l'URL est celui du fournisseur, `{doh_path}`, pas `/dns-query`.
- Firefox lit la politique à son démarrage : fermez toutes ses fenêtres avant de le relancer.
""": """
**Hint 2.**

- `DNSOverHTTPS` goes **inside** `policies`, beside `Certificates`, with a comma between the two.
  `python3 -m json.tool {policy}` shows a syntax error and its line. `true` and `false` are written
  without quotes.
- Keep `Certificates`: without the lab's CA, Firefox refuses the DoH server.
- The path of the URL is the one of the provider, `{doh_path}`, not `/dns-query`.
- Firefox reads the policy when it starts: close all its windows before you start it again.
""",
    """
**Indice 3.** Sur `m1`, `{policy}` en entier :

```
{json}```
""": """
**Hint 3.** On `m1`, the whole of `{policy}`:

```
{json}```
""",
    """
**Solution.** `{policy}` :

```
{json}```

Évaluation : une politique (ou, à défaut, `network.trr.mode` 2 ou 3 avec `network.trr.uri` dans le
profil) qui active DoH vers `{doh_url}`, chemin compris, et un certificat installé par la politique
(`Certificates`). `Fallback` n'est pas noté : sans lui, Firefox reste ici au résolveur du système, et la
colonne TRR dit `false`.
""": """
**Solution.** `{policy}`:

```
{json}```

Evaluation: a policy (or, failing that, `network.trr.mode` 2 or 3 with `network.trr.uri` in the
profile) that enables DoH to `{doh_url}`, path included, and a certificate installed by the policy
(`Certificates`). `Fallback` is not graded: without it, Firefox stays here with the system's resolver, and
the TRR column says `false`.
""",
    "stubby.yml : TLS seul, le fournisseur sur le port 853 avec son nom, une AC "
                                              "(tls_ca_file), l'authentification exigée": "stubby.yml: TLS alone, the provider on port 853 with its name, a CA (tls_ca_file), authentication required",
    "stubby tourne sur 127.0.0.1, m1 l'utilise (resolv.conf) et résout "
                                              "{probe}": "stubby runs on 127.0.0.1, m1 uses it (resolv.conf) and resolves {probe}",
    "systemd-resolved sur m3 : DoT obligatoire vers {server}": "systemd-resolved on m3: mandatory DoT to {server}",
    "m3 résout {probe} par systemd-resolved, en transport chiffré": "m3 resolves {probe} through systemd-resolved, over an encrypted transport",
    "politique de Firefox sur m1 : le DoH du fournisseur ({url}) et l'AC installée": "Firefox policy on m1: the provider's DoH ({url}) and the CA installed",
    "Partie 3 — L'agence transfère en TLS": "Part 3 — The branch office forwards over TLS",
    "branch transfère au fournisseur en DoT": "branch forwards to the provider over DoT",
    """
Section @@ref:forward@@. `branch` (`{branch_ip}`) est le résolveur d'une agence. Son unbound
(`{conf}`) confie toutes les questions au fournisseur d'accès, mais en clair : depuis `m2`,
`dig @{branch_ip} {probe}` répond `SERVFAIL`. L'AC du TP est déjà dans le magasin du système de
`branch` (`{bundle}`).

1. Lisez `{conf}` et `journalctl -u unbound` ; regardez ce qui part vers le fournisseur
   (`tcpdump -n -i eth0 host {isp_ip}`) pendant un `dig @127.0.0.1 {probe}` sur `branch`.
2. Faites-le transférer en DoT, en vérifiant le certificat du fournisseur (`{isp_name}`) :
   `unbound-checkconf`, `systemctl restart unbound`, `unbound-control list_forwards`, puis
   `dig @{branch_ip} {probe}` depuis `m2`.
""": """
Section @@ref:forward@@. `branch` (`{branch_ip}`) is the resolver of a branch office. Its unbound
(`{conf}`) hands every question to the access provider, but in clear: from `m2`,
`dig @{branch_ip} {probe}` answers `SERVFAIL`. The lab's CA is already in the system store of
`branch` (`{bundle}`).

1. Read `{conf}` and `journalctl -u unbound`; look at what goes to the provider
   (`tcpdump -n -i eth0 host {isp_ip}`) during a `dig @127.0.0.1 {probe}` on `branch`.
2. Make it forward over DoT, checking the provider's certificate (`{isp_name}`):
   `unbound-checkconf`, `systemctl restart unbound`, `unbound-control list_forwards`, then
   `dig @{branch_ip} {probe}` from `m2`.
""",
    """
**Indice 1.** Les trois éléments d'un transfert en TLS (l'adresse avec son port et son nom, l'option qui demande TLS,
les AC de confiance) sont dans la section @@ref:forward@@.
""": """
**Hint 1.** The three elements of forwarding over TLS (the address with its port and its name, the option that asks
for TLS, the trusted CAs) are in section @@ref:forward@@.
""",
    """
**Indice 2.**

- `tls-cert-bundle` va dans la clause `server:`, `forward-tls-upstream` dans `forward-zone:`.
- `ADRESSE@853#NOM` s'écrit sans espace : après un espace, `#` commence un commentaire. Sans le nom,
  unbound chiffre mais ne vérifie pas à qui il parle : la nouvelle ligne remplace l'ancienne.
- Toujours `SERVFAIL` : `journalctl -u unbound` sur `branch` donne la raison (`unable to get local issuer
  certificate` : unbound ne connaît pas l'AC) ; depuis `m2`,
  `kdig @{isp_ip} +tls-ca=/root/ca.tp.pem +tls-hostname={isp_name} …` dit si le fournisseur répond.
- `unbound-control list_forwards` ne montre que l'adresse, ni le port ni TLS : `ss -tn | grep :853` sur
  `branch`, juste après une question, montre la connexion.
""": """
**Hint 2.**

- `tls-cert-bundle` goes in the `server:` clause, `forward-tls-upstream` in `forward-zone:`.
- `ADDRESS@853#NAME` is written without a space: after a space, `#` begins a comment. Without the name,
  unbound encrypts but does not check whom it talks to: the new line replaces the old one.
- Still `SERVFAIL`: `journalctl -u unbound` on `branch` gives the reason (`unable to get local issuer
  certificate`: unbound does not know the CA); from `m2`,
  `kdig @{isp_ip} +tls-ca=/root/ca.tp.pem +tls-hostname={isp_name} …` says whether the provider answers.
- `unbound-control list_forwards` shows the address only, neither the port nor TLS: `ss -tn | grep :853` on
  `branch`, just after a query, shows the connection.
""",
    """
**Indice 3.** Sur `branch`, `{conf}` en entier :

```
{unbound}```

puis `unbound-checkconf` et `systemctl restart unbound`.
""": """
**Hint 3.** On `branch`, the whole of `{conf}`:

```
{unbound}```

then `unbound-checkconf` and `systemctl restart unbound`.
""",
    """
**Solution.** `{conf}` :

```
{unbound}```

et `systemctl restart unbound`. Évaluation : depuis la sonde de `net2`, `{probe}` = `{www}` par
`branch`, dont la configuration transfère `.` en TLS (`forward-tls-upstream: yes`) à
`{isp_ip}@853#{isp_name}`, et à aucun serveur du port 853 sans son nom.
""": """
**Solution.** `{conf}`:

```
{unbound}```

and `systemctl restart unbound`. Evaluation: from the probe of `net2`, `{probe}` = `{www}` through
`branch`, whose configuration forwards `.` over TLS (`forward-tls-upstream: yes`) to
`{isp_ip}@853#{isp_name}`, and to no server on port 853 without its name.
""",
    "branch résout {probe} en transférant au fournisseur en TLS": "branch resolves {probe} by forwarding to the provider over TLS",
    "branch : forward-tls-upstream, le fournisseur avec son nom dans "
                                              "forward-addr, aucun serveur TLS sans nom": "branch: forward-tls-upstream, the provider with its name in forward-addr, no TLS server without a name",
    "Partie 4 — Des transferts de zone chiffrés (XoT)": "Part 4 — Encrypted zone transfers (XoT)",
    "Le primaire ns3 en XoT": "The primary ns3 with XoT",
    """
Section @@ref:xot@@. `{shop}` est servie par `ns3` (`{ns3_ip}`, `{primary}`, primaire) et `ns4`
(`{ns4_ip}`, `{secondary}`, secondaire chez un hébergeur). Les transferts traversent Internet,
authentifiés par la clé TSIG `{key}` (déclarée dans `{named_local}` des deux serveurs), mais le
contenu de la zone passe en clair. Ils doivent passer en **XoT**, et seulement en XoT.

1. Sur `ns3`, créez le répertoire `{tls_dir}`. Puis, dans `{ca_dir}` : une clé `{xot_key}` et un
   certificat `{xot_cert}` signé par l'AC du TP pour `{primary}` (SAN `DNS:{primary}` et
   `IP:{ns3_ip}`, `serverAuth`), donnés à `bind` (`chown bind:bind`, la clé en `640`).
2. Dans `{named_local}`, un bloc `tls "{xot_tls}"` avec ce certificat et cette clé ; dans
   `{named_options}`, `listen-on port 853 tls {xot_tls} {{ any; }};` en plus du
   `listen-on {{ any; }};` ; dans la zone, `allow-transfer port 853 transport tls {{ key {key}; }};`
   à la place de l'`allow-transfer` actuel. `named-checkconf`, `systemctl restart named`,
   `ss -tlnp | grep named`.
3. Depuis `m2` : `dig -y hmac-sha256:{key}:SECRET @{ns3_ip} {shop} AXFR` (refusé), puis
   `kdig -y hmac-sha256:{key}:SECRET @{ns3_ip} +tls-ca={client_ca} +tls-hostname={primary} -t AXFR {shop}.`,
   et la même commande sans `-y` (refusée aussi).
""": """
Section @@ref:xot@@. `{shop}` is served by `ns3` (`{ns3_ip}`, `{primary}`, primary) and `ns4`
(`{ns4_ip}`, `{secondary}`, secondary at a hosting provider). The transfers cross the Internet,
authenticated by the TSIG key `{key}` (declared in `{named_local}` of both servers), but the
content of the zone travels in clear. They must go over **XoT**, and over XoT only.

1. On `ns3`, create the directory `{tls_dir}`. Then, in `{ca_dir}`: a key `{xot_key}` and a
   certificate `{xot_cert}` signed by the lab's CA for `{primary}` (SAN `DNS:{primary}` and
   `IP:{ns3_ip}`, `serverAuth`), given to `bind` (`chown bind:bind`, the key in `640`).
2. In `{named_local}`, a block `tls "{xot_tls}"` with this certificate and this key; in
   `{named_options}`, `listen-on port 853 tls {xot_tls} {{ any; }};` besides the
   `listen-on {{ any; }};`; in the zone, `allow-transfer port 853 transport tls {{ key {key}; }};`
   in place of the current `allow-transfer`. `named-checkconf`, `systemctl restart named`,
   `ss -tlnp | grep named`.
3. From `m2`: `dig -y hmac-sha256:{key}:SECRET @{ns3_ip} {shop} AXFR` (refused), then
   `kdig -y hmac-sha256:{key}:SECRET @{ns3_ip} +tls-ca={client_ca} +tls-hostname={primary} -t AXFR {shop}.`,
   and the same command without `-y` (refused too).
""",
    """
**Indice 1.** Le bloc `tls`, l'écoute et l'`allow-transfer` du primaire sont dans la section @@ref:xot@@ ; le
certificat s'émet comme dans la section @@ref:openssl@@.
""": """
**Hint 1.** The `tls` block, the listener and the `allow-transfer` of the primary are in section @@ref:xot@@; the
certificate is issued as in section @@ref:openssl@@.
""",
    """
**Indice 2.**

- `{tls_dir}/` se crée sur `ns3` avant de lancer `openssl`, qui y écrit la clé et le certificat.
- `listen-on {{ any; }};` reste : avec la seule ligne du port 853, `ns3` ne répondrait plus sur le port 53.
- Un seul `allow-transfer` dans la zone : le nouveau remplace l'ancien (sinon `'allow-transfer' redefined`).
  Il garde `key {key};` : avec `any`, n'importe qui obtiendrait la zone par TLS.
- named ne démarre pas, et son journal dit `Permission denied` puis `TLS error` : la clé n'est pas lisible
  par `bind`, ce que `named-checkconf` lancé par root ne voit pas.
- `; Transfer failed.` pour le `dig` sur le port 53 est le résultat attendu ; `dig @{ns3_ip} {shop} SOA`
  doit toujours répondre.
""": """
**Hint 2.**

- `{tls_dir}/` is created on `ns3` before you run `openssl`, which writes the key and the certificate there.
- `listen-on {{ any; }};` stays: with the line of port 853 alone, `ns3` would no longer answer on port 53.
- A single `allow-transfer` in the zone: the new one replaces the old one (otherwise `'allow-transfer'
  redefined`). It keeps `key {key};`: with `any`, anyone would get the zone over TLS.
- named does not start, and its log says `Permission denied` then `TLS error`: the key is not readable by
  `bind`, which `named-checkconf` run by root does not see.
- `; Transfer failed.` for the `dig` on port 53 is the expected result; `dig @{ns3_ip} {shop} SOA` must
  still answer.
""",
    """
**Indice 3.** Sur `ns3`, le certificat :

```
{commands}```

puis `{named_local}` en entier :

```
{conf}```

`{named_options}` en entier :

```
{options}```

puis `named-checkconf` et `systemctl restart named`.
""": """
**Hint 3.** On `ns3`, the certificate:

```
{commands}```

then the whole of `{named_local}`:

```
{conf}```

the whole of `{named_options}`:

```
{options}```

then `named-checkconf` and `systemctl restart named`.
""",
    """
**Solution.** Sur `ns3` :

```
{commands}```

`{named_local}` :

```
{conf}```

`{named_options}` :

```
{options}```

puis `named-checkconf` et `systemctl restart named`.
""": """
**Solution.** On `ns3`:

```
{commands}```

`{named_local}`:

```
{conf}```

`{named_options}`:

```
{options}```

then `named-checkconf` and `systemctl restart named`.
""",
    "Le secondaire ns4 en XoT": "The secondary ns4 with XoT",
    """
Section @@ref:xot@@.

1. Sur `ns4` (l'AC du TP y est dans `{ns4_ca}`), déclarez un bloc `tls "{ns4_tls}"` qui vérifie le
   primaire (`ca-file` et `remote-hostname "{primary}"`), et prenez la zone sur le port 853 avec ce
   bloc : `primaries {{ {ns3_ip} port 853 key {key} tls {ns4_tls}; }};`. `named-checkconf`,
   `systemctl restart named`, `journalctl -u named -n 20`.
2. Sur `ns3`, ajoutez à `{shop_file}` l'enregistrement **`{record}.{shop}` → `{record_ip}`**,
   incrémentez le serial, `rndc reload {shop}`. Vérifiez que `ns4` le sert
   (`dig @{ns4_ip} {record}.{shop}`) et que son journal montre un transfert par le port 853
   (`rndc retransfer {shop}` sur `ns4` force un transfert).
3. Essayez un `remote-hostname` faux : que dit le journal de `ns4` ?
""": """
Section @@ref:xot@@.

1. On `ns4` (the lab's CA is in `{ns4_ca}` there), declare a block `tls "{ns4_tls}"` that checks the
   primary (`ca-file` and `remote-hostname "{primary}"`), and take the zone on port 853 with this
   block: `primaries {{ {ns3_ip} port 853 key {key} tls {ns4_tls}; }};`. `named-checkconf`,
   `systemctl restart named`, `journalctl -u named -n 20`.
2. On `ns3`, add to `{shop_file}` the record **`{record}.{shop}` → `{record_ip}`**, increment the
   serial, `rndc reload {shop}`. Check that `ns4` serves it (`dig @{ns4_ip} {record}.{shop}`) and
   that its log shows a transfer through port 853 (`rndc retransfer {shop}` on `ns4` forces a
   transfer).
3. Try a wrong `remote-hostname`: what does the log of `ns4` say?
""",
    """
**Indice 1.** La configuration du secondaire, les lignes de son journal et `rndc retransfer` sont dans la section
@@ref:xot@@ ; l'enregistrement à ajouter est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** The configuration of the secondary, the lines of its log and `rndc retransfer` are in section
@@ref:xot@@; the record to add is in the table of the values of your instance.
""",
    """
**Indice 2.**

- `ns3` doit déjà servir le port 853 (question précédente).
- `primaries` désigne le bloc par son nom, après le mot `tls` ; la nouvelle ligne remplace l'ancienne.
- Dans le journal de `ns4`, lisez le port après `#` : `#53` est un transfert d'avant, `#853` un transfert
  XoT. Rien de neuf ? `ns4` a déjà ce serial : `rndc retransfer {shop}`.
- `TLS peer certificate verification failed` : `remote-hostname` n'est pas `{primary}`, ou `ca-file`
  n'est pas l'AC du TP.
- L'enregistrement n'arrive pas : le serial n'a pas augmenté (`zone serial (…) unchanged` dans le journal de
  `ns3`), et `ns4` ne voit rien de neuf.
""": """
**Hint 2.**

- `ns3` must already serve port 853 (previous question).
- `primaries` refers to the block by its name, after the word `tls`; the new line replaces the old one.
- In the log of `ns4`, read the port after `#`: `#53` is a transfer of before, `#853` an XoT transfer.
  Nothing new? `ns4` already has this serial: `rndc retransfer {shop}`.
- `TLS peer certificate verification failed`: `remote-hostname` is not `{primary}`, or `ca-file` is not
  the CA of the lab.
- The record does not arrive: the serial has not increased (`zone serial (…) unchanged` in the log of `ns3`),
  and `ns4` sees nothing new.
""",
    """
**Indice 3.** Sur `ns4`, `{named_local}` en entier :

```
{conf}```

puis `named-checkconf` et `systemctl restart named`. Sur `ns3`, l'enregistrement et le serial (celui du
départ est {old}) :

```
echo '{record} IN A {record_ip}' >> {shop_file}
sed -i 's/{old}/{new}/' {shop_file}
rndc reload {shop}
```

Enfin, sur `ns4`, `rndc retransfer {shop}`.
""": """
**Hint 3.** On `ns4`, the whole of `{named_local}`:

```
{conf}```

then `named-checkconf` and `systemctl restart named`. On `ns3`, the record and the serial (the one at the
start is {old}):

```
echo '{record} IN A {record_ip}' >> {shop_file}
sed -i 's/{old}/{new}/' {shop_file}
rndc reload {shop}
```

Last, on `ns4`, `rndc retransfer {shop}`.
""",
    """
**Solution.** `{named_local}` de `ns4` :

```
{conf}```

puis `systemctl restart named`. Sur `ns3`, `{shop_file}` devient :

```
{zone}```

et `rndc reload {shop}`. Avec un faux nom, le journal de `ns4` dit `TLS peer certificate verification
failed`. Évaluation : depuis la sonde de `net2`, un `AXFR` signé par TLS (AC, nom `{primary}`) obtient
la zone, le même sans la clé n'obtient rien, un `AXFR` signé sur TCP 53 est refusé par `ns3`, qui répond
donc toujours sur ce port ; le bloc `tls` des `primaries` de `ns4` a `ca-file` et
`remote-hostname "{primary}"` ; son journal montre un transfert réussi depuis `{ns3_ip}#853` ; il
sert `{record}.{shop}` = `{record_ip}`.
""": """
**Solution.** `{named_local}` of `ns4`:

```
{conf}```

then `systemctl restart named`. On `ns3`, `{shop_file}` becomes:

```
{zone}```

and `rndc reload {shop}`. With a wrong name, the log of `ns4` says `TLS peer certificate verification
failed`. Evaluation: from the probe of `net2`, an `AXFR` signed over TLS (CA, name `{primary}`) gets
the zone, the same one without the key gets nothing, an `AXFR` signed over TCP 53 is refused by `ns3`,
which therefore still answers on that port; the `tls` block of the `primaries` of `ns4` has
`ca-file` and `remote-hostname "{primary}"`; its log shows a successful transfer from `{ns3_ip}#853`;
it serves `{record}.{shop}` = `{record_ip}`.
""",
    "ns3 livre la zone en XoT (TLS vérifié) avec la clé {key}, et sans elle à personne": "ns3 hands the zone over XoT (checked TLS) with the key {key}, and to nobody without it",
    "ns3 répond toujours sur TCP 53 et y refuse le transfert, même avec la clé": "ns3 still answers over TCP 53 and refuses the transfer there, even with the key",
    "ns4 transfère la zone depuis ns3 par le port 853 (journal)": "ns4 transfers the zone from ns3 through port 853 (log)",
    "ns4 vérifie le certificat de ns3 (ca-file, remote-hostname "
                                              "{primary})": "ns4 checks the certificate of ns3 (ca-file, remote-hostname {primary})",
    "{record}.{shop} est arrivé sur ns4 par XoT": "{record}.{shop} reached ns4 over XoT",
    "Partie 5 — Dépannage d'un résolveur DoT / DoH": "Part 5 — Troubleshooting a DoT / DoH resolver",
    "Réparer oldres": "Repairing oldres",
    """
Section @@ref:diagnosis@@. `oldres` (`{ip}`) est un ancien résolveur qui doit servir DoT (port 853)
et DoH (port 443, chemin `/dns-query`) sous le nom **`{name}`**, avec un certificat de l'AC du TP.
Plus aucun client chiffré n'en obtient de réponse. Son ancien administrateur a laissé **deux
erreurs** : l'une dans le certificat ou la clé, l'autre dans la configuration d'un des deux
transports. Trouvez-les et corrigez-les, sans changer le nom ni les ports. La configuration est
`{conf}`, les fichiers TLS sont dans `{dir}/` ; l'AC du TP (`{ca_cert}`, `{ca_key}`) permet de
réémettre un certificat.

Pistes : depuis `m2`, `kdig @{ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, la même chose
avec `+https` ;
`openssl s_client -connect {ip}:853 -servername {name} -CAfile {client_ca} -verify_hostname {name} -showcerts < /dev/null` ;
sur `oldres`, `systemctl status unbound`, `journalctl -u unbound`, `ss -tlnp`,
`unbound-control get_option tls-port`.
""": """
Section @@ref:diagnosis@@. `oldres` (`{ip}`) is an old resolver that must serve DoT (port 853) and
DoH (port 443, path `/dns-query`) under the name **`{name}`**, with a certificate of the lab's CA.
No encrypted client gets an answer from it any more. Its former administrator left **two errors**:
one in the certificate or the key, the other in the configuration of one of the two transports.
Find them and fix them, without changing the name or the ports. The configuration is `{conf}`, the
TLS files are in `{dir}/`; the lab's CA (`{ca_cert}`, `{ca_key}`) can issue a certificate again.

Hints: from `m2`, `kdig @{ip} +tls-ca={client_ca} +tls-hostname={name} {probe}`, the same with
`+https`;
`openssl s_client -connect {ip}:853 -servername {name} -CAfile {client_ca} -verify_hostname {name} -showcerts < /dev/null`;
on `oldres`, `systemctl status unbound`, `journalctl -u unbound`, `ss -tlnp`,
`unbound-control get_option tls-port`.
""",
    """
**Indice 1.** La méthode en quatre temps et le tableau « symptôme, cause probable » sont dans la section
@@ref:diagnosis@@ ; ce qu'un client vérifie, dans la section @@ref:certificate@@ ; le renouvellement en
gardant la clé, dans la section @@ref:openssl@@ ; les options des deux transports, dans la section
@@ref:unbound@@.
""": """
**Hint 1.** The method in four steps and the table of the symptoms and their probable causes are in section
@@ref:diagnosis@@; what a client checks, in section @@ref:certificate@@; the renewal that keeps the key, in
section @@ref:openssl@@; the options of the two transports, in section @@ref:unbound@@.
""",
    """
**Indice 2.** Séparez les deux erreurs : celle du certificat ou de la clé gêne les deux transports, l'autre un seul.

- `systemctl is-active unbound` d'abord. S'il ne tourne pas, `journalctl -u unbound` dit pourquoi, un peu
  au-dessus de la fin : comparez alors chaque clé de `{dir}/` au certificat (fin de la section
  @@ref:diagnosis@@).
- S'il tourne, lisez la fin d'`openssl s_client` (`Verify return code`) sur le port 853, ou sur le 443 si
  le 853 reste muet : le certificat est le même. Le tableau donne la cause de chaque code.
- Le transport : `kdig +tls` puis `kdig +https`, **sans** `+tls-ca` ni `+tls-hostname`, ne s'occupent pas
  du certificat. Celui des deux qui échoue encore désigne la ligne à corriger dans `{conf}`.
- Réémettre un certificat : gardez la clé en place et mettez le nom **et** l'adresse dans le SAN. Puis
  `systemctl restart unbound` : il ne relit pas ses fichiers tout seul.
""": """
**Hint 2.** Separate the two errors: the one of the certificate or the key disturbs both transports, the other one a
single one.

- `systemctl is-active unbound` first. If it does not run, `journalctl -u unbound` says why, a little above
  the end: then compare each key of `{dir}/` with the certificate (end of section @@ref:diagnosis@@).
- If it runs, read the end of `openssl s_client` (`Verify return code`) on port 853, or on port 443 if 853
  stays silent: the certificate is the same. The table gives the cause of each code.
- The transport: `kdig +tls` then `kdig +https`, **without** `+tls-ca` or `+tls-hostname`, do not care about
  the certificate. The one that still fails points to the line to correct in `{conf}`.
- Issuing a certificate again: keep the key in place and put the name **and** the address in the SAN. Then
  `systemctl restart unbound`: it does not read its files again by itself.
""",
    """
**Indice 3.** Ces commandes, sur `oldres`, remettent tout en ordre, quelles que soient les erreurs. Un certificat signé
directement par l'AC du TP, pour la clé `{key}` :

```
{commands}```

puis les lignes de `{conf}` :

```
sed -i 's|tls-service-key:.*|tls-service-key: "{key}"|' {conf}
sed -i 's|tls-service-pem:.*|tls-service-pem: "{cert}"|' {conf}
sed -i 's|tls-port:.*|tls-port: 853|; s|http-endpoint:.*|http-endpoint: "/dns-query"|' {conf}
unbound-checkconf
systemctl reset-failed unbound
systemctl restart unbound
```
""": """
**Hint 3.** These commands, on `oldres`, put everything in order, whatever the errors. A certificate signed directly by
the CA of the lab, for the key `{key}`:

```
{commands}```

then the lines of `{conf}`:

```
sed -i 's|tls-service-key:.*|tls-service-key: "{key}"|' {conf}
sed -i 's|tls-service-pem:.*|tls-service-pem: "{cert}"|' {conf}
sed -i 's|tls-port:.*|tls-port: 853|; s|http-endpoint:.*|http-endpoint: "/dns-query"|' {conf}
unbound-checkconf
systemctl reset-failed unbound
systemctl restart unbound
```
""",
    """
**Solution.** Les erreurs de ce projet :

""": """
**Solution.** The errors of this project:

""",
    """
Une solution complète, sur `oldres` :

```
{commands}```

`{conf}` :

```
{unbound}```

puis `systemctl reset-failed unbound` et `systemctl restart unbound`. Évaluation : depuis la sonde de
`net2`, `{probe}` = `{www}` en DoT puis en DoH (`/dns-query`, statut 200), avec l'AC et le nom
`{name}`.
""": """
A complete solution, on `oldres`:

```
{commands}```

`{conf}`:

```
{unbound}```

then `systemctl reset-failed unbound` and `systemctl restart unbound`. Evaluation: from the probe of
`net2`, `{probe}` = `{www}` over DoT then over DoH (`/dns-query`, status 200), with the CA and the
name `{name}`.
""",
    "oldres répond en DoT vérifié (AC du TP, nom {name})": "oldres answers over checked DoT (lab's CA, name {name})",
    "oldres répond en DoH vérifié à /dns-query (AC du TP, nom {name})": "oldres answers over checked DoH at /dns-query (lab's CA, name {name})",
    "Bonus — Épingler la clé du fournisseur": "Bonus — Pinning the provider's key",
    "L'empreinte de la clé du fournisseur": "The fingerprint of the provider's key",
    """
Section @@ref:pinning@@. Sur `m1` :

1. Calculez l'empreinte SPKI (SHA-256, base64) de la clé publique que présente `{isp_name}` sur le
   port 853 de `{isp_ip}`.
2. Vérifiez-la : `kdig @{isp_ip} +tls-pin=EMPREINTE {probe}`, puis avec une empreinte fausse.
3. Ajoutez-la à l'entrée du fournisseur dans `{stubby_conf}` (`tls_pubkey_pinset`), relancez stubby :
   `getent hosts {probe}` doit toujours répondre.
""": """
Section @@ref:pinning@@. On `m1`:

1. Compute the SPKI fingerprint (SHA-256, base64) of the public key `{isp_name}` shows on port 853
   of `{isp_ip}`.
2. Check it: `kdig @{isp_ip} +tls-pin=FINGERPRINT {probe}`, then with a wrong fingerprint.
3. Add it to the provider's entry in `{stubby_conf}` (`tls_pubkey_pinset`), restart stubby:
   `getent hosts {probe}` must still answer.
""",
    """
**Indice 1.** Le calcul de l'empreinte et l'entrée `tls_pubkey_pinset` sont dans la section @@ref:pinning@@.
""": """
**Hint 1.** The computation of the pin and the `tls_pubkey_pinset` entry are in section @@ref:pinning@@.
""",
    """
**Indice 2.**

- Une empreinte fait 44 caractères et finit par `=`. Toujours la même quel que soit le serveur :
  `openssl s_client` n'a rien reçu, et vous avez l'empreinte d'un texte vide (relancez sans `2>/dev/null`).
- `tls_pubkey_pinset:` s'aligne sur `tls_auth_name` : l'empreinte appartient à cette entrée, pas au fichier.
- Gardez `tls_ca_file`, `GETDNS_AUTHENTICATION_REQUIRED` et `GETDNS_TRANSPORT_TLS` seul.
- `getent` ne répond plus après l'ajout : `stubby -i -C {stubby_conf}` montre ce que stubby a lu ; comparez
  l'empreinte avec celle que `kdig +tls-pin` accepte. Puis `pkill -x stubby` avant de le relancer.
""": """
**Hint 2.**

- A pin has 44 characters and ends with `=`. Always the same one whatever the server: `openssl s_client`
  has received nothing, and you have the pin of an empty text (run it again without `2>/dev/null`).
- `tls_pubkey_pinset:` is aligned with `tls_auth_name`: the pin belongs to this entry, not to the file.
- Keep `tls_ca_file`, `GETDNS_AUTHENTICATION_REQUIRED` and `GETDNS_TRANSPORT_TLS` alone.
- `getent` no longer answers after the addition: `stubby -i -C {stubby_conf}` shows what stubby has read;
  compare the pin with the one that `kdig +tls-pin` accepts. Then `pkill -x stubby` before you start it
  again.
""",
    """
**Indice 3.** Sur `m1`, l'empreinte :

```
PIN=$(openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64)
echo $PIN
```

puis, dans le même terminal, le fichier en entier et stubby relancé :

```
cat > {stubby_conf} <<EOF
{stubby}EOF
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
```
""": """
**Hint 3.** On `m1`, the pin:

```
PIN=$(openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null \\
  | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \\
  | openssl dgst -sha256 -binary | openssl base64)
echo $PIN
```

then, in the same terminal, the whole file and stubby started again:

```
cat > {stubby_conf} <<EOF
{stubby}EOF
pkill -x stubby
stubby -g -C {stubby_conf}
echo nameserver 127.0.0.1 > /etc/resolv.conf
```
""",
    """
**Solution.**

```
openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64
```

donne `{pin}`. `{stubby_conf}` (la partie 2 et le bonus) :

```
{stubby}```

puis `pkill -x stubby ; stubby -g -C {stubby_conf}`. Avec une empreinte fausse, kdig refuse la
session. Évaluation : l'entrée `{isp_ip}` de `{stubby_conf}` porte cette empreinte (authentification
exigée, TLS seul), stubby tourne, `m1` l'utilise et résout `{probe}`. Une configuration avec l'empreinte et sans
`tls_ca_file` donne le bonus mais pas les points stubby de la partie 2.
""": """
**Solution.**

```
openssl s_client -connect {isp_ip}:853 -servername {isp_name} < /dev/null 2>/dev/null | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64
```

gives `{pin}`. `{stubby_conf}` (part 2 and the bonus):

```
{stubby}```

then `pkill -x stubby ; stubby -g -C {stubby_conf}`. With a wrong fingerprint, kdig refuses the
session. Evaluation: the entry `{isp_ip}` of `{stubby_conf}` carries this fingerprint
(authentication required, TLS alone), stubby runs, `m1` uses it and resolves `{probe}`. A configuration with the
fingerprint and without `tls_ca_file` gets the bonus but not the stubby points of part 2.
""",
    "stubby.yml : l'empreinte de la clé du fournisseur dans son entrée, "
                                              "TLS seul et authentification exigée": "stubby.yml: the fingerprint of the provider's key in its entry, TLS alone and authentication required",
    "m1 résout {probe} par stubby avec l'empreinte en place": "m1 resolves {probe} through stubby with the fingerprint in place",
    "- `expired_cert` : le certificat `{cert}` a expiré (`openssl x509 -noout -dates`, "
                           "*certificate has expired*) : le renouveler avec la même clé.": "- `expired_cert`: the certificate `{cert}` has expired (`openssl x509 -noout -dates`, *certificate has expired*): renew it with the same key.",
    "- `wrong_san` : le certificat `{cert}` a été émis pour `{wrong}` (son SAN), pas pour "
                        "`{name}` (*hostname mismatch*) : en émettre un pour `{name}`, avec la même clé.": "- `wrong_san`: the certificate `{cert}` was issued for `{wrong}` (its SAN), not for `{name}` (*hostname mismatch*): issue one for `{name}`, with the same key.",
    "- `missing_intermediate` : le certificat est signé par une AC intermédiaire "
                                   "(`{inter_cn}`, dont le certificat est `{inter}`) que le serveur n'envoie pas ; "
                                   "les clients ne connaissent que l'AC racine (`Verify return code: 21`, *unable to "
                                   "verify the first certificate*) : servir le certificat suivi de l'intermédiaire.": "- `missing_intermediate`: the certificate is signed by an intermediate CA (`{inter_cn}`, whose certificate is `{inter}`) that the server does not send; the clients know the root CA only (`Verify return code: 21`, *unable to verify the first certificate*): serve the certificate followed by the intermediate.",
    "- `key_mismatch` : `tls-service-key` désigne `{stale}`, la clé d'un ancien "
                           "certificat : unbound refuse de démarrer (*key values mismatch*) ; désigner "
                           "`{key}`.": "- `key_mismatch`: `tls-service-key` names `{stale}`, the key of an older certificate: unbound refuses to start (*key values mismatch*); name `{key}`.",
    "- `tls_port` : `tls-port: 8853` alors que l'interface est `@853` : le port 853 sert du "
                       "DNS en clair (kdig `+tls` : *peer took too long to respond*) ; `tls-port: 853`.": "- `tls_port`: `tls-port: 8853` while the interface is `@853`: port 853 serves DNS in clear (kdig `+tls`: *peer took too long to respond*); `tls-port: 853`.",
    "- `wrong_endpoint` : `http-endpoint: \"/dns\"` : DoH répond `404` au chemin "
                             "`/dns-query` ; `http-endpoint: \"/dns-query\"` (ou la ligne retirée).": "- `wrong_endpoint`: `http-endpoint: \"/dns\"`: DoH answers `404` at the path `/dns-query`; `http-endpoint: \"/dns-query\"` (or the line removed).",
}}
