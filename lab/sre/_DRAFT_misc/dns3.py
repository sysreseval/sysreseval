"""DNS 3: DNSSEC.  Validation on a resolver, signing a zone with BIND 9.20 (NSEC3) and publishing its DS at
the registry, zone walking, DANE (TLSA) and SSHFP in a signed zone, the troubleshooting of a signed zone and
of a validating resolver and, as a bonus, a CSK rollover.

Sequel of ``dns2.py`` (resolver, zones, delegation, TSIG, ``nsupdate``); the encrypted transports (DoT, DoH,
XoT) are in ``dns4.py``.  Part 4 uses one ``openssl`` pipeline the course gives (the TLS lab helps).

The lab is closed: a **signed** private root ``.`` on ``root`` and the signed TLD ``tp.`` on ``tld`` (the
registry: dynamic, one TSIG key per customer domain; it also serves ``partner.tp`` (signed, NSEC),
``bogus.tp`` (its DS in ``tp.`` matches no key), ``plain.tp`` (no DS) and ``srv.tp`` (signed, dynamic)).
The keys of the lab's zones are drawn in ``Data`` (ECDSA P-256 CSK) and written with their ``.state`` file so
that ``dnssec-policy`` adopts them; the root's trust anchor is computed in Python.  ``net1`` is the site
(``m1``, ``resolver``, ``ns1``), ``net2`` "the Internet" (``root``, ``tld``, ``isp``, ``web``, ``legacy``,
``oldres``, ``ns6``, ``m2``), ``r1`` routes between them.  The hidden probes ``h1`` (net1) and ``h2``
(net2) and the ISP's resolver ``isp`` (no terminal, the resolver of ``m2``, of ``web`` and of the net2
servers) each run a **validating reference unbound** (``lib/dns.py`` ``render_reference_unbound`` with the
root anchor), restarted and emptied at each evaluation; ``h1``'s ``/etc/resolv.conf`` has ``options
trust-ad`` (the SSHFP check).

Parts, each on its own machines (an untouched project scores 0, each solve state alone gives its part):

1. validation on the site resolver ``resolver`` (given: a plain unbound on the private root, no anchor):
   ``ad`` on ``www.partner.tp``, ``SERVFAIL`` on ``www.bogus.tp`` and its data with ``+cd``, ``www.plain.tp``
   without ``ad``, a validated ``NXDOMAIN``, the ``validation failure`` line of ``val-log-level``; a typed
   answer: the key tag of the root key (14);
2. ``example.tp`` on ``ns1`` (given unsigned and delegated without DS): a ``dnssec-policy`` of the
   student's with NSEC3 (``iterations 0``, no salt), the DS published at the registry with ``nsupdate``
   and the key ``registry-example-tp``, ``rndc dnssec -checkds published`` (``DSPublish:`` in the key's
   ``.state`` file); the chain validated through the reference resolver (16);
3. walking the NSEC chain of ``partner.tp`` (decoy names drawn per instance, one hidden name whose TXT
   holds a drawn code word): two typed answers, the code word and the number of names of the chain (6);
4. DANE and SSHFP: the SSHFP and ``TLSA 3 1 1`` records of ``www.srv.tp`` (``web``, given: nginx with a
   certificate of the lab CA and sshd whose host keys ``initial`` regenerates) with the key
   ``dane-srv-tp``; ``m1`` made to trust the host key through the DNS (``isp`` + ``options trust-ad`` +
   ``VerifyHostKeyDNS yes``), checked by an ``ssh`` run on ``m1`` with its own configuration (16);
5. troubleshooting, two faults drawn per instance: one on the side of the zone ``oldsite.tp`` (served by
   ``legacy`` from a file signed by ``dnssec-signzone`` in ``initial``: the DS of another key at the
   registry, expired signatures, or the DNSKEY removed from the signed file), one on the side of the
   validating resolver ``oldres`` (a stale trust anchor, ``domain-insecure: "tp"`` or
   ``val-permissive-mode: yes`` left in a drop-in file) (13);
6. bonus: a CSK rollover of ``roll.tp`` on ``ns6`` (policy ``fast``, timings of seconds): the new key
   signs the DNSKEY RRset, the DS swapped at the registry with ``registry-roll-tp``, the chain still
   validated (+8).

States: ``initial``; ``solve_part1`` … ``solve_part5`` (``solve_part3`` only fills its form), ``solve_bonus``
(waits up to 150 s for the new DNSKEY to be omnipresent); ``final`` (all).

Texts are French (``tr()``) with their English in ``_TRANSLATIONS['en']``, identifiers English.
"""
import random
import secrets
import string
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Network
from typing import Dict

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dns import (
    NAMED_LOCAL, NAMED_OPTIONS, NAMED_ROOT_HINTS, NO_HINT_ZONE, REFERENCE_ROOT_HINTS, REFERENCE_UNBOUND_CONF,
    UNBOUND_DEFAULTS, UNBOUND_IANA_ANCHOR, dane_check_cmd, dig_query, dnskey_rdata_from_public, ds_matches,
    ds_published_tags, ds_rdata, fqdn, is_sep, keytag_of, new_ecdsa_key, normalize_hex_rdata,
    nsupdate_cmd, owner_key, parse_openssl_dane, parse_ssh_dns_verify, reference_unbound_cmd,
    render_bind_key_files, render_bind_trust_anchors, render_dnssec_policy, render_named_options,
    render_reference_unbound, render_root_hints, render_tsig_key, render_zone_block, render_zone_file,
    random_tsig_secret, rrsig_tags, ssh_dns_verify_cmd, sshfp_rdatas, tlsa_owner, tlsa_rdata, trust_anchor_line,
    unbound_validation_failures,
)
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import NetConfigEntry, get_net_config_from_topology, set_ip_forward, set_net_config_entry
from tls import generate_ca_pem, generate_server_cert_pem

default_language = 'fr'
tr = make_tr(default_language)

title = tr("DNS 3 : DNSSEC — validation, signature, NSEC3, DANE et SSHFP",
           en="DNS 3: DNSSEC — validation, signing, NSEC3, DANE and SSHFP")
lab_version = "1.1"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the hidden probes, the private keys and the secrets.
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
PARTNER = "partner.tp"          # signed with NSEC (parts 1 and 3)
BOGUS = "bogus.tp"              # unsigned, but tp. publishes a DS for it (part 1)
PLAIN = "plain.tp"              # unsigned, no DS (part 1)
DOMAIN = "example.tp"           # part 2
SRV = "srv.tp"                  # part 4 (signed, dynamic, on tld)
WWW_SRV = f"www.{SRV}"
OLDSITE = "oldsite.tp"          # part 5
ROLL = "roll.tp"                # bonus

KEY_REGISTRY = "registry-example-tp"    # NS, DS and glue of example.tp in tp. (part 2)
KEY_DANE = "dane-srv-tp"                # SSHFP and TLSA of srv.tp (part 4)
KEY_OLDSITE = "registry-oldsite-tp"     # NS, DS and glue of oldsite.tp in tp. (part 5)
KEY_ROLL = "registry-roll-tp"           # NS, DS and glue of roll.tp in tp. (bonus)
KEY_TLD_ADMIN = "tld-admin"             # lab only

ZONE_DIR = "/var/lib/bind"              # writable by named: journals, inline-signed copies
KEY_DIR = "/var/cache/bind"             # the key-directory of Debian's named (its `directory`)
LEGACY_KEY_DIR = f"{ZONE_DIR}/keys"     # the key of the zone signed by hand (part 5)
EXAMPLE_FILE = f"{ZONE_DIR}/db.{DOMAIN}"
OLDSITE_FILE = f"{ZONE_DIR}/db.{OLDSITE}"
OLDSITE_SIGNED = f"{OLDSITE_FILE}.signed"
ROLL_FILE = f"{ZONE_DIR}/db.{ROLL}"
UNBOUND_CONF = "/etc/unbound/unbound.conf.d/resolver.conf"      # resolver (part 1)
OLDRES_CONF = "/etc/unbound/unbound.conf.d/oldres.conf"         # oldres (part 5)
OLDRES_DROPIN = "/etc/unbound/unbound.conf.d/zz-branch.conf"    # oldres: settings kept from the old branch
ROOT_HINTS = "/etc/unbound/root.hints"
ANCHOR_FILE = "/etc/unbound/root-anchor.key"    # where unbound reads the anchor (readable by unbound)
ANCHOR_HOME = "/root/root-anchor.key"           # the anchor given "out of band" (unbound format)
ANCHOR_BIND = "/root/root-anchor.bind"          # the same as trust-anchors { } (delv -a)
SHARED_ANCHOR = "/shared/root-anchor.key"
SHARED_ANCHOR_BIND = "/shared/root-anchor.bind"
REFERENCE_ANCHOR = "/etc/unbound/reference-anchor.key"
SSH_DNS_CONF = "/etc/ssh/ssh_config.d/dns.conf"
WEB_TLS_DIR = "/etc/nginx/tls"
WEB_CERT = f"{WEB_TLS_DIR}/{WWW_SRV}.crt"
WEB_KEY = f"{WEB_TLS_DIR}/{WWW_SRV}.key"
WEB_SITE = f"/etc/nginx/conf.d/{WWW_SRV}.conf"
TLD_TTL = 300                           # short TTLs in tp.: changes and repairs show quickly
TLSA_OWNER = tlsa_owner(WWW_SRV, 443)

POLICY_LAB = "lab"                      # the lab's zones: one CSK, NSEC
POLICY_STUDENT = "standard"             # part 2 (the student names theirs)
POLICY_FAST = "fast"                    # roll.tp (bonus): timings of seconds, measured live
FAST_TIMINGS = {'dnskey-ttl': 60, 'max-zone-ttl': 60, 'publish-safety': 10, 'retire-safety': 10,
                'purge-keys': 60, 'zone-propagation-delay': 10, 'parent-ds-ttl': 60,
                'parent-propagation-delay': 10, 'signatures-validity': '1d', 'signatures-refresh': '12h'}
ROLL_TTL = 60                           # max-zone-ttl of the fast policy

INIT_MACHINE = {'image': sre_docker_image("init13"), 'privileged': True, 'entrypoint': "/sbin/init"}
SYSTEMD_MACHINES = ('resolver', 'ns1', 'root', 'tld', 'legacy', 'oldres', 'ns6')
NAMED_MACHINES = ('root', 'tld', 'ns1', 'legacy', 'ns6')
PROBES = ('h1', 'h2')
REFERENCE_MACHINES = ('h1', 'h2', 'isp')
NET1_MACHINES = ('m1', 'resolver', 'ns1', 'h1')
NET2_MACHINES = ('root', 'tld', 'isp', 'web', 'legacy', 'oldres', 'ns6', 'm2', 'h2')
_TOPOLOGY = {
    'net1': {**{m: 0 for m in NET1_MACHINES}, 'r1': 0},
    'net2': {'r1': 1, **{m: 0 for m in NET2_MACHINES}},
}

# the values each instance draws from (rule 16); the course examples stay outside them
DECOY_WORDS = ('api', 'cdn', 'vpn', 'files', 'shop', 'blog', 'git', 'wiki', 'smtp', 'imap', 'portal', 'docs',
               'status', 'ldap', 'proxy', 'backup', 'crm', 'erp', 'jira', 'monitor', 'chat', 'drive', 'sso',
               'billing')
CODE_WORDS = ('falcon', 'harbor', 'meadow', 'quartz', 'tundra', 'violet', 'ember', 'glacier', 'canyon', 'orchid')
DECOYS_MIN, DECOYS_MAX = 4, 8
HIDDEN_LENGTH = 10
#: the faults of part 5: one drawn in each family
FAULTS_ZONE = ('ds_mismatch', 'expired_sigs', 'missing_dnskey')     # oldsite.tp is bogus
FAULTS_RESOLVER = ('stale_anchor', 'domain_insecure', 'permissive')  # oldres does not validate
FAULTS = FAULTS_ZONE + FAULTS_RESOLVER
#: the keys of Data (ECDSA P-256 CSK): the lab's zones, the key of oldsite.tp, the other key whose DS the
#: fault ds_mismatch publishes, the stale anchor of oldres, the initial key of roll.tp
KEY_NAMES = ('root', 'tld', 'partner', 'srv', 'oldsite', 'other', 'stale', 'roll')


def _ip(obj) -> str:
    return str(obj.ip) if hasattr(obj, 'ip') else str(obj)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    serial: int = 0               # serial of the lab's zones (YYYYMMDD01: 32 bits)
    probe_token: str = ""         # the grader's nonexistent names
    admin_secret: str = ""        # TSIG secrets (base64)
    registry_secret: str = ""
    dane_secret: str = ""
    oldsite_secret: str = ""
    roll_secret: str = ""
    keys: dict = field(default_factory=dict)    # {name of KEY_NAMES: {'private': b64, 'public': b64}}
    bogus_ds: str = ""            # the DS of bogus.tp in tp. (matches no key)
    # part 1
    partner_www: str = ""         # TEST-NET-2
    partner_mail: str = ""
    bogus_www: str = ""
    plain_www: str = ""
    # part 2
    example_www: str = ""         # TEST-NET-3
    example_mail: str = ""
    example_txt: str = ""
    # part 3
    decoys: list = field(default_factory=list)       # labels of partner.tp
    decoy_ips: list = field(default_factory=list)
    hidden_label: str = ""        # the name holding the code word
    code_word: str = ""
    # part 4
    web_cert_pem: str = ""        # www.srv.tp, signed by the lab CA
    web_key_pem: str = ""
    # part 5
    oldsite_www: str = ""
    oldsite_mail: str = ""
    faults: list = field(default_factory=list)       # [zone fault, resolver fault]
    # bonus
    roll_www: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        data.nets.net1, data.nets.net2 = random_ipv4networks(
            masks=[24, 24], from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        random_ips_from_topology(data, _TOPOLOGY)
        count = random.randint(DECOYS_MIN, DECOYS_MAX)
        tn2 = random_ipv4s(IPv4Network("198.51.100.0/24"), 4 + count)
        data.partner_www, data.partner_mail, data.bogus_www, data.plain_www = (_ip(a) for a in tn2[:4])
        data.decoy_ips = [_ip(a) for a in tn2[4:]]
        data.decoys = random.sample(DECOY_WORDS, count)
        while True:
            data.hidden_label = ''.join(random.choices(string.ascii_lowercase, k=HIDDEN_LENGTH))
            if data.hidden_label not in (*data.decoys, 'www', 'mail', 'ns'):
                break
        data.code_word = f"{random.choice(CODE_WORDS)}-{secrets.token_hex(3)}"
        www, mail, old_www, old_mail, roll_www = random_ipv4s(IPv4Network("203.0.113.0/24"), 5)
        data.example_www, data.example_mail = _ip(www), _ip(mail)
        data.oldsite_www, data.oldsite_mail, data.roll_www = _ip(old_www), _ip(old_mail), _ip(roll_www)
        data.example_txt = secrets.token_hex(6)
        tags: set = set()
        data.keys = {name: new_ecdsa_key(tags) for name in KEY_NAMES}
        bogus_tag = random.randint(1, 65535)
        while bogus_tag in tags:
            bogus_tag = random.randint(1, 65535)
        data.bogus_ds = f"{bogus_tag} 13 2 {secrets.token_hex(32).upper()}"
        data.faults = [random.choice(FAULTS_ZONE), random.choice(FAULTS_RESOLVER)]
        ca_cert, ca_key = generate_ca_pem("ca.tp")
        data.web_cert_pem, data.web_key_pem = generate_server_cert_pem(
            ca_cert, ca_key, WWW_SRV, ip_addresses=(_ip(data.ips.web),))
        data.probe_token = secrets.token_hex(4)
        (data.admin_secret, data.registry_secret, data.dane_secret, data.oldsite_secret,
         data.roll_secret) = (random_tsig_secret() for _ in range(5))
        data.serial = int(datetime.now().strftime('%Y%m%d')) * 100 + 1
        return data

    # -- the DNSSEC values of the instance ---------------------------------------------------

    def dnskey(self, name: str) -> str:
        """DNSKEY rdata (CSK, flags 257) of the key *name* of KEY_NAMES."""
        return dnskey_rdata_from_public(self.keys[name]['public'])

    def tag(self, name: str) -> int:
        return keytag_of(self.dnskey(name))

    def ds(self, name: str, owner: str) -> str:
        return ds_rdata(owner, self.dnskey(name))

    @property
    def root_anchor(self) -> str:
        """The trust anchor of the private root (unbound ``trust-anchor-file`` format)."""
        return trust_anchor_line('.', self.dnskey('root'))

    @property
    def zone_fault(self) -> str:
        return self.faults[0] if self.faults else ''

    @property
    def resolver_fault(self) -> str:
        return self.faults[1] if len(self.faults) > 1 else ''

    @property
    def partner_labels(self) -> list:
        """The names of partner.tp below its apex, in the canonical order of the NSEC chain."""
        return sorted(['ns', 'www', 'mail', *self.decoys, self.hidden_label], key=lambda label: label.encode())

    @property
    def nsec_chain(self) -> list:
        """The owner names of the NSEC chain of partner.tp, apex first."""
        return [PARTNER] + [f"{label}.{PARTNER}" for label in self.partner_labels]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        'm1': {'color': 'lightyellow'},
        'resolver': {**INIT_MACHINE, 'color': 'lightblue'},
        'ns1': {**INIT_MACHINE, 'color': 'lightgreen'},
        'r1': {'color': 'white'},
        'h1': {'hidden': True, 'allow_connection': False},
        'root': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'tld': {**INIT_MACHINE, 'allow_connection': False, 'color': 'lightgrey'},
        'isp': {'allow_connection': False, 'color': 'lightgrey'},
        'web': {'color': 'pink'},
        'legacy': {**INIT_MACHINE, 'color': 'orange'},
        'oldres': {**INIT_MACHINE, 'color': 'orange'},
        'ns6': {**INIT_MACHINE, 'color': 'lightgreen'},
        'm2': {'color': 'lightyellow'},
        'h2': {'hidden': True, 'allow_connection': False},
    }
    _network_specs = {'net1': {'color': 'lightyellow'}, 'net2': {'color': 'lightcyan'}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        # static routes through r1 between net1 and net2, no default route
        self.net_config: Dict[str, NetConfigEntry] = get_net_config_from_topology(net_scheme=self)

        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi DNSSEC"), tag="why")
            + tr("""
Le DNS classique ne prouve rien : un résolveur accepte la première réponse qui porte le bon
identifiant de requête (16 bits) et revient sur le bon port. Un attaquant qui répond plus vite que le
vrai serveur (**usurpation**, *spoofing*) fait accepter une fausse adresse ; si la réponse forgée entre
dans le cache d'un résolveur, tous ses clients la reçoivent pendant son TTL (**empoisonnement de
cache** ; l'attaque de Kaminsky, en 2008, le rendait possible en quelques secondes). Le tirage au sort
du port source rend l'attaque plus difficile, pas impossible.

**DNSSEC** (RFC 4033 à 4035) fait **signer** les données par le gestionnaire de chaque zone ; un
résolveur **validant** vérifie les signatures avant de répondre. DNSSEC apporte :

- l'**authenticité** des données (elles viennent bien du gestionnaire de la zone) et leur
  **intégrité** (personne ne les a modifiées en route, ni dans un cache) ;
- la **preuve de non-existence** : un `NXDOMAIN` est signé lui aussi.

DNSSEC n'apporte **pas** la confidentialité : questions et réponses circulent en clair, signatures
comprises (le chiffrement entre un client et son résolveur, DoT et DoH, est le sujet du TP DNS 4). Les
signatures sont calculées une fois, à la source ; secondaires et caches les transmettent telles
quelles.
""")
            + info_subtitle(tr("Les enregistrements de DNSSEC"), tag="records")
            + tr("""
- **`DNSKEY`** : une clé publique de la zone, à son sommet (*apex*). `257 3 13 <clé en base64>` :
  les **drapeaux** (`256` : clé de signature de zone ; `257` : le bit **SEP** en plus, clé de
  signature de clés), le protocole (toujours `3`), l'**algorithme** (`8` = RSASHA256, `13` =
  ECDSAP256SHA256, le choix par défaut aujourd'hui, `15` = ED25519). Chaque clé a un **key tag**
  (*key id*) : une somme de contrôle de 16 bits qui sert à la désigner ;
  `dig +multi example.org DNSKEY` l'écrit en commentaire : `; KSK; alg = ECDSAP256SHA256 ; key id = NNNNN`.
- **KSK** (*key-signing key*) : signe l'ensemble des `DNSKEY` de la zone, c'est elle que désigne le
  parent ; **ZSK** (*zone-signing key*) : signe tout le reste. Une **CSK** (*combined signing key*)
  fait les deux : c'est ce que crée BIND par défaut.
- **`RRSIG`** : la signature d'un **RRset** (tous les enregistrements d'un même nom et d'un même
  type) :

        www.example.org. 300 IN RRSIG A 13 3 300 20270115000000 20261216000000 NNNNN example.org. <signature>

  le type couvert (`A`), l'algorithme, le nombre de labels du nom (`3`), le TTL d'origine, la date
  d'**expiration** puis celle de **début de validité** (UTC, `AAAAMMJJhhmmss`), le key tag de la clé
  qui a signé, le nom du signataire (la zone) et la signature.
- **`DS`** (*delegation signer*) : publié par la zone **parente**, à côté des `NS` de la délégation :
  `example.org. IN DS NNNNN 13 2 <empreinte>` : le key tag et l'algorithme de la KSK de l'enfant, le
  type d'empreinte (`2` = SHA-256) et l'empreinte (un hachage du nom de la zone et de sa `DNSKEY`).
  C'est le seul enregistrement DNSSEC que l'enfant confie à son parent.
- **`NSEC`**, **`NSEC3`** (et `NSEC3PARAM`) : la preuve qu'un nom ou un type n'existe pas (section
  @@ref:nsec@@).
- **`CDS`** / **`CDNSKEY`** : publiés par l'enfant à son sommet, ils disent quel `DS` il souhaite chez
  son parent (RFC 7344, 8078) ; un registre peut les relever lui-même. BIND garde aussi au sommet un
  enregistrement privé de type **`TYPE65534`** qui note l'avancement de ses signatures (à laisser).

Les réponses signées sont grosses : elles reposent sur EDNS (des messages UDP de plus de 512 octets)
et sur le repli en TCP.
""")
            + info_subtitle(tr("La chaîne de confiance"), tag="chain")
            + tr("""
Un résolveur validant part d'une **ancre de confiance** (*trust anchor*) : la clé (ou le `DS`) de la
racine, installée dans sa configuration. Puis, à chaque délégation :

1. la `DNSKEY` de la racine, reconnue grâce à l'ancre, vérifie le `RRSIG` du `DS` de `org.` ;
2. ce `DS` désigne la KSK de `org.`, qui vérifie l'ensemble des `DNSKEY` de `org.` ;
3. ces clés vérifient le `DS` de `example.org` publié par `org.` ;
4. et ainsi de suite jusqu'au `RRSIG` de la réponse.

Le résultat de la validation :

- **secure** : la chaîne est complète, la réponse porte le drapeau **`ad`** (*authenticated data*) ;
- **insecure** : à une délégation, le parent prouve (par un `NSEC` signé) qu'il n'y a **pas** de
  `DS` : la zone n'est pas signée, la réponse est servie normalement, **sans `ad`** ;
- **bogus** : la chaîne est cassée (signature fausse ou expirée, `DS` qui ne correspond à aucune
  `DNSKEY`, zone non signée alors que le parent publie un `DS`, `DNSKEY` absentes…) : le résolveur
  répond **`SERVFAIL`**.

Les bits de l'en-tête : **DO** (EDNS, *DNSSEC OK*) : le client veut les enregistrements DNSSEC
(`dig +dnssec`) ; **AD** : posé par un résolveur validant dans une réponse *secure* (`dig` le demande
par défaut) ; **CD** (*checking disabled*) : le client demande au résolveur de ne pas valider
(`dig +cd`), on voit alors les données d'une réponse *bogus*. Le drapeau `ad` ne vaut que si le chemin
entre le client et son résolveur est sûr (la même machine, un réseau de confiance) : c'est pourquoi la
glibc l'efface, sauf avec `options trust-ad` dans `/etc/resolv.conf` (section @@ref:dane@@).
""")
            + info_subtitle(tr("Valider avec unbound"), tag="validation")
            + tr("""
unbound valide dès qu'il connaît une ancre (son `module-config` par défaut est
`"validator iterator"`). Dans la clause `server:` :

```
server:
    trust-anchor-file: "/etc/unbound/root-anchor.key"   # la DNSKEY (ou le DS) de la racine
    val-log-level: 2                                     # journaliser chaque échec de validation
```

- `trust-anchor-file:` : un fichier au format d'une zone (`. 3600 IN DNSKEY 257 3 13 …`), lu au
  démarrage **après** qu'unbound a quitté les droits de root : il doit être lisible par l'utilisateur
  `unbound` (installez-le dans `/etc/unbound/` en mode 644, pas dans `/root`). `trust-anchor:` donne
  la même ligne directement dans la configuration ; `auto-trust-anchor-file:` désigne un fichier
  qu'unbound **met à jour** lui-même quand la racine change de KSK (RFC 5011 : il doit pouvoir
  l'écrire) — c'est ce que fait Debian pour la vraie racine
  (`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`, avec `unbound-anchor`).
- `val-log-level: 2` : une ligne par échec dans le journal (`journalctl -u unbound`) :
  `validation failure <www.example.org. A IN>:` suivie de la raison.
- `domain-insecure: "example.org"` : ne pas valider sous ce nom (une zone cassée qu'on tolère pour un
  temps, une zone interne). Oublié dans une configuration, il désactive DNSSEC pour tout un domaine.
- `val-permissive-mode: yes` : valider, mais servir quand même les réponses *bogus* (sans `ad`) au
  lieu de `SERVFAIL`. Pour un essai, jamais en production.
- `unbound-checkconf -o OPTION` affiche la valeur retenue d'une option ;
  `unbound-control flush_zone NOM` et `unbound-control flush_bogus` vident le cache (une réponse
  *bogus* y reste `val-bogus-ttl`, 60 s par défaut).

Côté client : `dig +dnssec +multi NOM` (les `RRSIG`, le drapeau `ad`), `dig +cd NOM` (les données,
même *bogus*), et **`delv`**, qui refait la validation lui-même à partir d'une ancre au format de BIND
(`trust-anchors { "." static-key 257 3 13 "…"; };`) : `delv @192.0.2.53 -a FICHIER www.example.org`
répond `; fully validated`, `; unsigned answer` (zone non signée), ou dit pourquoi la validation
échoue. `+vtrace` détaille chaque étape, et `+cdflag` est nécessaire quand le résolveur interrogé
valide lui-même (sinon il répond `SERVFAIL`, et `delv` ne dit que `resolution failed: failure`).
""")
            + info_subtitle(tr("Signer une zone avec BIND 9.20"), tag="signing")
            + tr("""
BIND signe et **re-signe tout seul** une zone à laquelle on donne une politique (`dnssec-policy`) :

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    dnssec-policy default;
};
```

- La politique `default` : une seule CSK ECDSAP256SHA256 sans fin de vie, des `NSEC`, des signatures
  valables deux semaines et renouvelées avant. Une politique à soi se déclare au premier niveau de la
  configuration (hors du bloc `options`), puis la zone la désigne par son nom
  (`dnssec-policy "standard";`) :

        dnssec-policy "standard" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            nsec3param iterations 0 optout no salt-length 0;
        };

- La signature est **inline** (`inline-signing yes`, la valeur par défaut avec une politique) : votre
  fichier de zone reste tel que vous l'avez écrit, BIND tient à côté la version signée
  (`db.example.org.signed` et son journal) ; le répertoire doit être modifiable par `bind`
  (`/var/lib/bind`). Une zone dynamique (`nsupdate`) est signée de la même façon.
- Les clés sont créées dans le `key-directory`, par défaut le `directory` des options
  (`/var/cache/bind` sous Debian) : `Kexample.org.+013+NNNNN.key` (la `DNSKEY`), `.private` (la clé
  privée, mode 600) et `.state` (l'état de la clé pour le gestionnaire de clés). Ne les modifiez pas à
  la main.
- Après une modification : `named-checkconf`, `rndc reconfig` (ou `systemctl restart named`), puis
  `rndc dnssec -status example.org` : la politique, chaque clé (rôle, `published`, `key signing`,
  `zone signing`) et ses états (`goal`, `dnskey`, `ds`, `zone rrsig`, `key rrsig`), qui passent par
  `hidden`, `rumoured`, `omnipresent` et `unretentive`.
- Vérification : `dig +dnssec @SERVEUR example.org DNSKEY` (drapeau `aa`, la clé `257`) et
  `dig +dnssec @SERVEUR www.example.org` (un `RRSIG` à côté de chaque réponse).

BIND attend avant d'annoncer que le `DS` peut être publié : que la nouvelle `DNSKEY` et les signatures
aient eu le temps d'atteindre tous les caches. Pour une zone qu'on vient de signer, c'est `max-zone-ttl`
plus `zone-propagation-delay`, un peu plus de 24 heures avec la politique `default` (la date
`SyncPublish` du fichier `.key`, avant laquelle il n'y a pas de `CDS`) ; pour une clé suivante, environ
deux heures. Dans une maquette où aucun cache ne connaît encore la zone, on peut publier le `DS` sans
attendre.
""")
            + info_subtitle(tr("Publier le DS chez le parent"), tag="ds")
            + tr("""
Le `DS` se calcule à partir de la KSK (ou de la CSK) :

- sur le serveur, `dnssec-dsfromkey -2 /var/cache/bind/Kexample.org.+013+NNNNN.key`, qui répond
  `example.org. IN DS NNNNN 13 2 <EMPREINTE>` ;
- de n'importe où, `dig @SERVEUR example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org` (une ligne
  par clé : gardez celle de la clé `257`) ;
- ou en lisant le `CDS` que BIND publie quand la clé est prête : `dig @SERVEUR example.org CDS`.

On le transmet au **registre** comme les `NS` (dans la vraie vie par le bureau d'enregistrement ; dans
une maquette par une mise à jour dynamique signée, `nsupdate` avec la clé TSIG du titulaire) :

```
nsupdate -y hmac-sha256:NOM:SECRET
> server 192.0.2.10
> zone org.
> update add example.org. 300 DS NNNNN 13 2 EMPREINTE
> send
```

Vérification : `dig +norecurse @192.0.2.10 example.org DS`. Puis on **prévient BIND** que le `DS` est
en place : `rndc dnssec -checkds published example.org` (`-key NNNNN` quand la zone a plusieurs KSK ;
`withdrawn` quand un `DS` a été retiré). Le gestionnaire de clés note la date (la ligne `DSPublish:` du
fichier `.state`) : sans elle, il ne fait jamais avancer un roulement de clé (section
@@ref:rollover@@). BIND 9.20 sait aussi vérifier la publication lui-même, auprès des serveurs du parent
(ou de ceux que liste `parental-agents`) ; sans `parental-agents`, il lui faut pour cela la validation
(`dnssec-validation`), coupée sur les serveurs de cette maquette.

Règle d'or : à tout instant, au moins un `DS` du parent doit désigner une clé que la zone publie et qui
signe ses `DNSKEY`, sinon toute la zone devient *bogus*.
""")
            + info_subtitle(tr("Prouver la non-existence : NSEC et NSEC3"), tag="nsec")
            + tr("""
Un serveur ne signe pas « ce nom n'existe pas » à la volée (il signe une fois, à l'avance) : il signe
une **chaîne** qui relie les noms existants.

**NSEC** : chaque nom de la zone désigne le nom suivant dans l'ordre canonique (le dernier désigne le
sommet) et liste les types qu'il porte :

        alpha.example.org.  300 IN NSEC  mail.example.org. A RRSIG NSEC

prouve qu'aucun nom n'existe entre `alpha` et `mail`, et que `alpha` n'a pas de `MX`. Un `NXDOMAIN`
demandé avec `dig +dnssec` porte ces `NSEC` en section `AUTHORITY`, avec leurs `RRSIG`.

**Parcourir une zone** (*zone walking*) : la chaîne donne tous les noms. On demande le `NSEC` du
sommet, puis celui du nom qu'il désigne, et ainsi de suite jusqu'à revenir au sommet :

        $ dig +short @192.0.2.53 example.org NSEC
        alpha.example.org. NS SOA MX TXT RRSIG NSEC DNSKEY CDS CDNSKEY TYPE65534
        $ dig +short @192.0.2.53 alpha.example.org NSEC
        mail.example.org. A RRSIG NSEC

(`ldns-walk` automatise la promenade.) Le transfert de zone a beau être fermé, la liste des noms fuit.

**NSEC3** (RFC 5155) remplace les noms par leur **haché** (SHA-1, écrit en base 32) : la chaîne relie
des hachés (`<haché>.example.org. NSEC3 1 0 0 - <haché suivant> A RRSIG`), et le sommet publie les
paramètres dans un `NSEC3PARAM` : `1 0 0 -` = l'algorithme (`1`, SHA-1), les drapeaux, le nombre
d'**itérations** supplémentaires et le **sel** (`-` : aucun). Une promenade ne donne plus que des
hachés, mais une attaque par dictionnaire hors ligne reste possible. La RFC 9276 recommande **0
itération et pas de sel** : davantage ne protège guère et coûte cher aux résolveurs, qui traitent les
zones aux itérations élevées comme non signées. L'**opt-out** (drapeau `1`) laisse hors de la chaîne
les délégations non signées (utile aux gros TLD). Avec BIND :
`nsec3param iterations 0 optout no salt-length 0;` dans la politique, puis
`dig @SERVEUR example.org NSEC3PARAM`. L'*opt-out* n'y apparaît jamais : il ne se voit que dans les `NSEC3`
d'un `NXDOMAIN` (`1 1 0 -`).
""")
            + info_subtitle(tr("Signer à la main"), tag="manual")
            + tr("""
Avant `dnssec-policy`, on signait avec des outils, et on le fait encore pour une zone statique préparée
ailleurs (une signature hors ligne, un serveur qui ne fait que servir un fichier) :

        dnssec-keygen -a ECDSAP256SHA256 -f KSK -K keys example.org
        dnssec-signzone -S -z -K keys -o example.org -f db.example.org.signed db.example.org

- `dnssec-keygen` écrit `keys/Kexample.org.+013+NNNNN.key` et `.private`.
- `dnssec-signzone` : `-S` (*smart signing*) prend les clés du répertoire `-K` et ajoute leurs `DNSKEY`
  à la zone ; `-z` : une seule clé signe tout (une CSK) ; `-o` : l'origine ; `-f` : le fichier signé ;
  `-s` / `-e` : le début et la fin de validité des signatures (par défaut une heure avant maintenant
  et 30 jours après) ; `-N increment` : augmenter le serial ; `-3 -` : `NSEC3` sans sel au lieu de
  `NSEC` ; `-P` : ne pas vérifier le résultat (sans cette option il refuse, par exemple, des
  signatures déjà expirées) ; `-O full` : une ligne complète par enregistrement, facile à traiter par
  un script.
- La zone déclare `file "/var/lib/bind/db.example.org.signed";`, sans politique : `named` sert ce
  fichier **tel quel**. Les signatures **expirent** : il faut re-signer avant (une tâche `cron`),
  sinon la zone devient *bogus* ; `named` charge une zone aux signatures expirées avec un simple
  avertissement (`signature has expired`). `dnssec-verify -o example.org db.example.org.signed`
  vérifie un fichier signé, et `rndc reload example.org` fait relire le fichier.
""")
            + info_subtitle(tr("DANE et SSHFP : publier des clés dans le DNS"), tag="dane")
            + tr("""
Une zone signée peut publier, avec la même garantie, l'empreinte des clés de ses serveurs.

**TLSA** (DANE, RFC 6698 et 7671) : au nom `_PORT._PROTO.HÔTE` (`_443._tcp.www.example.org`),
`TLSA usage sélecteur correspondance donnée` :

| champ | valeurs |
|-------|---------|
| usage | `0` PKIX-TA et `1` PKIX-EE (en plus de la vérification par une autorité), `2` DANE-TA (cette autorité, même privée), `3` DANE-EE (ce certificat lui-même, aucune autorité nécessaire) |
| sélecteur | `0` le certificat entier, `1` sa clé publique (*SubjectPublicKeyInfo* : elle survit au renouvellement d'un certificat qui garde sa clé) |
| correspondance | `0` la donnée entière, `1` SHA-256, `2` SHA-512 |

`3 1 1` est la forme la plus courante. Le hachage, à partir du certificat que sert le serveur :

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org < /dev/null 2>/dev/null | openssl x509 > www.pem
        openssl x509 -in www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256

Vérification d'un serveur avec un enregistrement donné :

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org -dane_tlsa_domain www.example.org \\
            -dane_tlsa_rrdata "3 1 1 HACHÉ" -verify_return_error < /dev/null

affiche `Verification: OK` et `DANE TLSA 3 1 1 …matched the EE certificate at depth 0` (sinon
`no matching DANE TLSA records`). DANE sert surtout entre serveurs de messagerie (SMTP) ; les
navigateurs ne l'utilisent pas.

**SSHFP** (RFC 4255, 6594, 7479) : `www.example.org. IN SSHFP 4 2 <empreinte>` : l'algorithme de la
clé d'hôte (`1` RSA, `3` ECDSA, `4` Ed25519) et le type d'empreinte (`1` SHA-1, `2` SHA-256). Sur le
serveur, `ssh-keygen -r www.example.org. -f /etc/ssh/ssh_host_ed25519_key.pub` écrit les lignes de sa
clé Ed25519 ; de l'extérieur, `ssh-keyscan -D 192.0.2.80` écrit celles de toutes ses clés (avec pour
nom ce qu'on lui a donné : à corriger).

Côté client, `VerifyHostKeyDNS yes` (dans `~/.ssh/config` ou dans un fichier de
`/etc/ssh/ssh_config.d/`) : une empreinte trouvée dans le DNS, **sûre** (validée par DNSSEC) et qui
correspond à la clé présentée rend cette clé de confiance sans question ; une empreinte non sûre ramène
à la question habituelle. `ssh -v` le dit : `found 2 secure fingerprints in DNS` ou
`found 2 insecure fingerprints in DNS`, puis `matching host key fingerprint found in DNS`.

« Sûre » suppose deux choses : un résolveur **validant** et de confiance, qui pose `ad`, et une
bibliothèque qui transmet ce drapeau au programme : la glibc l'efface, sauf avec `options trust-ad` dans
`/etc/resolv.conf`.
""")
            + info_subtitle(tr("Changer de clés (pour aller plus loin)"), tag="rollover")
            + tr("""
On change de clés quand une clé privée a pu fuir, quand on change d'algorithme, ou par politique (une
ZSK chaque année…). Le principe : à tout instant, chaque cache doit pouvoir valider avec ce qu'il a en
mémoire ; d'où des étapes séparées par des TTL.

- **ZSK, pré-publication** : publier la nouvelle `DNSKEY` ; attendre son TTL ; signer avec la nouvelle
  clé ; attendre le plus grand TTL de la zone (les anciennes signatures quittent les caches) ; retirer
  l'ancienne clé.
- **KSK, double DS** : publier chez le parent le `DS` de la nouvelle clé à côté de l'ancien ; attendre
  le TTL du `DS` ; basculer les `DNSKEY` ; retirer l'ancien `DS`. Ou **double KSK** : publier la
  nouvelle KSK (elle signe aussi les `DNSKEY`) ; attendre ; remplacer le `DS` chez le parent ;
  attendre le TTL du `DS` ; retirer l'ancienne clé.
- **CSK avec `dnssec-policy`** : BIND enchaîne lui-même les étapes, à la fin de vie de la clé
  (`lifetime`) ou sur demande, `rndc dnssec -rollover -key NNNNN example.org`. La nouvelle clé est
  publiée aussitôt (`dnskey: rumoured`) et signe déjà les `DNSKEY` ; quand elle est connue partout
  (`dnskey: omnipresent`), le `ds` de la nouvelle clé passe à `rumoured` (à publier : BIND met son
  `CDS` à jour) et celui de l'ancienne à `unretentive` (à retirer). On remplace alors le `DS` chez le
  parent, puis on le dit à BIND : `rndc dnssec -checkds -key NOUVELLE published example.org` et
  `rndc dnssec -checkds -key ANCIENNE withdrawn example.org`. L'ancienne clé reste publiée tant que
  des signatures faites avec elle peuvent être en cache, puis disparaît (`purge-keys`).
- Les délais de la politique : `dnskey-ttl`, `publish-safety`, `retire-safety`,
  `zone-propagation-delay`, `parent-ds-ttl`, `parent-propagation-delay`, `purge-keys` (des heures ou
  des jours par défaut). Une maquette les raccourcit à quelques secondes, par exemple :

        dnssec-policy "quick" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            dnskey-ttl 60; max-zone-ttl 60; publish-safety 10; retire-safety 10;
            zone-propagation-delay 10; parent-ds-ttl 60; parent-propagation-delay 10;
        };

La racine elle-même a changé de KSK en 2018, puis de nouveau depuis (clé 38696) : les résolveurs qui
suivent la RFC 5011 (`auto-trust-anchor-file`) ont appris chaque nouvelle ancre tout seuls.
""")
            + info_subtitle(tr("Diagnostiquer une panne DNSSEC"), tag="diagnosis")
            + tr("""
1. **Le résolveur ou la zone ?** La même question avec et sans `+cd` : `SERVFAIL` sans, une réponse
   avec : c'est la validation qui échoue. Une autre zone signée valide-t-elle (`ad`) ? Sinon, c'est le
   résolveur lui-même qui est en cause.
2. **Pourquoi ?** Le journal du résolveur (`val-log-level: 2` : `validation failure` et la raison), ou
   `delv +cdflag +vtrace`, qui nomme l'étape qui casse.
3. **Chaque maillon de la zone** :
    - le `DS` du parent (`dig +norecurse @PARENT example.org DS`) correspond-il à une `DNSKEY` de la
      zone (`dig @SERVEUR example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org`) ? Comparez les
      key tags, puis les empreintes ;
    - la zone publie-t-elle ses `DNSKEY` (`dig +dnssec @SERVEUR example.org DNSKEY`) ?
    - les dates des `RRSIG` (`dig +dnssec @SERVEUR example.org SOA`) : l'expiration est-elle passée ?
      L'horloge des machines est-elle juste ?
4. **Le résolveur** : son ancre est-elle la clé actuelle de la racine (comparez le key tag de
   `dig +multi . DNSKEY` et la clé de l'ancre) ? Reste-t-il un `domain-insecure` ou un
   `val-permissive-mode` dans un fichier oublié (`unbound-checkconf -o domain-insecure`,
   `grep -r` dans `/etc/unbound/`) ? Videz son cache après une correction
   (`unbound-control flush_zone`, `flush_bogus`, ou `systemctl restart unbound`).

Pannes classiques : un `DS` qui ne correspond plus à la clé (une clé changée sans prévenir le
registre), des signatures expirées (une zone signée à la main jamais re-signée), des `DNSKEY` absentes
(un fichier de zone réécrit sans les clés), une ancre périmée dans le résolveur, et les restes de
configuration qui masquent tout (`domain-insecure`, `val-permissive-mode`).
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

    def _resolv_conf(self, machine: str) -> str:
        if machine in PROBES:
            return "nameserver 127.0.0.1\noptions trust-ad\n"      # the SSHFP check of part 4
        if machine in ('resolver', 'oldres', 'isp', 'root', 'tld'):
            return "nameserver 127.0.0.1\n"
        if machine in ('m1', 'ns1', 'r1'):
            return f"nameserver {self.ip('resolver')}\n"           # the site's resolver (part 1)
        return f"nameserver {self.ip('isp')}\n"                    # the ISP's validating resolver

    def _zone(self, origin: str, mname: str, records, ttl: int = 3600, minimum: int = TLD_TTL) -> str:
        """Text of a zone file of the lab (hostmaster@<origin>, the serial of Data)."""
        rname = f"hostmaster.{owner_key(origin) or 'root'}"
        return render_zone_file(origin, mname, rname, self.data.serial, records, ttl=ttl, minimum=minimum)

    def _write(self, machine: str, path: str, text: str, step: int = 1, mode: int = 0o644,
               owner: str = "bind:bind"):
        self.file(machine, path, text, permissions=mode, owner=owner, step=step)

    def _key_files(self, owner: str, name: str, directory: str = KEY_DIR, state: bool = True) -> dict:
        """{path: text} of the key files of the key *name* of Data for the zone *owner*."""
        key = self.data.keys[name]
        files = render_bind_key_files(owner, key['private'], key['public'], state=state)
        return {f"{directory}/{filename}": text for filename, text in files.items()}

    def _write_files(self, machine: str, files: dict, step: int = 1):
        for path, text in files.items():
            self._write(machine, path, text, step=step, mode=0o600 if path.endswith('.private') else 0o644)

    # -- the given servers ---------------------------------------------------------------------

    def root_files(self) -> dict:
        """{path: text} of root: the signed private root, delegating tp. with its DS."""
        d = self.data
        path = f"{ZONE_DIR}/db.root"
        files = {path: self._zone('.', ROOT_NS, [
            ('@', 'NS', fqdn(ROOT_NS)), (fqdn(ROOT_NS), 'A', self.ip('root')),
            (fqdn(TLD), 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld')),
            (fqdn(TLD), 'DS', d.ds('tld', TLD))])}
        files.update(self._key_files('.', 'root'))
        files[NAMED_LOCAL] = render_dnssec_policy(POLICY_LAB) + render_zone_block('.', file=path,
                                                                                 dnssec_policy=POLICY_LAB)
        return files

    def tp_records(self) -> list:
        """The records of tp. at start: the delegations of the lab, with their DS where the zone is signed
        (bogus.tp: a DS matching no key; oldsite.tp: the DS of another key when the fault ds_mismatch is
        drawn); example.tp is delegated without DS (part 2 publishes it)."""
        d = self.data
        oldsite_ds = d.ds('other' if d.zone_fault == 'ds_mismatch' else 'oldsite', OLDSITE)
        records = [('@', 'NS', fqdn(TLD_NS)), (fqdn(TLD_NS), 'A', self.ip('tld'))]
        for zone, server, ds in ((PARTNER, 'tld', d.ds('partner', PARTNER)), (BOGUS, 'tld', d.bogus_ds),
                                 (PLAIN, 'tld', None), (SRV, 'tld', d.ds('srv', SRV)),
                                 (OLDSITE, 'legacy', oldsite_ds), (ROLL, 'ns6', d.ds('roll', ROLL))):
            records += [(fqdn(zone), 'NS', f"ns.{zone}."), (f"ns.{zone}.", 'A', self.ip(server))]
            if ds:
                records.append((fqdn(zone), 'DS', ds))
        records += [(fqdn(DOMAIN), 'NS', f"ns1.{DOMAIN}."), (f"ns1.{DOMAIN}.", 'A', self.ip('ns1'))]
        return records

    def partner_records(self) -> list:
        d = self.data
        records = [('@', 'NS', f"ns.{PARTNER}."), ('ns', 'A', self.ip('tld')), ('www', 'A', d.partner_www),
                   ('mail', 'A', d.partner_mail), ('@', 'MX', f"10 mail.{PARTNER}."), ('@', 'TXT', 'v=spf1 mx -all')]
        records += [(label, 'A', address) for label, address in zip(d.decoys, d.decoy_ips)]
        records.append((d.hidden_label, 'TXT', d.code_word))
        return records

    def tld_files(self) -> dict:
        """{path: text} of tld: the dynamic signed tp. (the registry), partner.tp (signed, NSEC), bogus.tp
        and plain.tp (unsigned), srv.tp (signed, dynamic: SSHFP and TLSA for the key dane-srv-tp)."""
        d = self.data
        paths = {zone: f"{ZONE_DIR}/db.{zone}" for zone in (TLD, PARTNER, BOGUS, PLAIN, SRV)}
        files = {
            paths[TLD]: self._zone(TLD, TLD_NS, self.tp_records(), ttl=TLD_TTL),
            paths[PARTNER]: self._zone(PARTNER, f"ns.{PARTNER}", self.partner_records()),
            paths[BOGUS]: self._zone(BOGUS, f"ns.{BOGUS}", [('@', 'NS', f"ns.{BOGUS}."), ('ns', 'A', self.ip('tld')),
                                                             ('www', 'A', d.bogus_www)]),
            paths[PLAIN]: self._zone(PLAIN, f"ns.{PLAIN}", [('@', 'NS', f"ns.{PLAIN}."), ('ns', 'A', self.ip('tld')),
                                                             ('www', 'A', d.plain_www)]),
            paths[SRV]: self._zone(SRV, f"ns.{SRV}", [('@', 'NS', f"ns.{SRV}."), ('ns', 'A', self.ip('tld')),
                                                       ('www', 'A', self.ip('web'))]),
        }
        for zone, name in ((TLD, 'tld'), (PARTNER, 'partner'), (SRV, 'srv')):
            files.update(self._key_files(zone, name))
        files[NAMED_LOCAL] = (
            render_tsig_key(KEY_REGISTRY, d.registry_secret) + render_tsig_key(KEY_OLDSITE, d.oldsite_secret)
            + render_tsig_key(KEY_ROLL, d.roll_secret) + render_tsig_key(KEY_DANE, d.dane_secret)
            + render_tsig_key(KEY_TLD_ADMIN, d.admin_secret)
            + render_dnssec_policy(POLICY_LAB)
            + render_zone_block(TLD, file=paths[TLD], dnssec_policy=POLICY_LAB, update_policy=(
                f"grant {KEY_REGISTRY} subdomain {DOMAIN}. NS DS A",
                f"grant {KEY_OLDSITE} subdomain {OLDSITE}. NS DS A",
                f"grant {KEY_ROLL} subdomain {ROLL}. NS DS A", f"grant {KEY_TLD_ADMIN} zonesub ANY"))
            + render_zone_block(PARTNER, file=paths[PARTNER], dnssec_policy=POLICY_LAB)
            + render_zone_block(BOGUS, file=paths[BOGUS])
            + render_zone_block(PLAIN, file=paths[PLAIN])
            + render_zone_block(SRV, file=paths[SRV], dnssec_policy=POLICY_LAB, update_policy=(
                f"grant {KEY_DANE} subdomain {SRV}. SSHFP TLSA", f"grant {KEY_TLD_ADMIN} zonesub ANY")))
        return files

    def example_records(self) -> list:
        d = self.data
        return [('@', 'NS', f"ns1.{DOMAIN}."), ('ns1', 'A', self.ip('ns1')), ('www', 'A', d.example_www),
                ('mail', 'A', d.example_mail), ('@', 'MX', f"10 mail.{DOMAIN}."), ('@', 'TXT', d.example_txt)]

    def ns1_files(self) -> dict:
        """{path: text} of ns1 at start: example.tp served unsigned."""
        return {EXAMPLE_FILE: self._zone(DOMAIN, f"ns1.{DOMAIN}", self.example_records()),
                NAMED_LOCAL: render_zone_block(DOMAIN, file=EXAMPLE_FILE)}

    def oldsite_records(self) -> list:
        d = self.data
        return [('@', 'NS', f"ns.{OLDSITE}."), ('ns', 'A', self.ip('legacy')), ('www', 'A', d.oldsite_www),
                ('mail', 'A', d.oldsite_mail), ('@', 'MX', f"10 mail.{OLDSITE}.")]

    def legacy_files(self) -> dict:
        """{path: text} of legacy: the unsigned source of oldsite.tp, its key (no .state: dnssec-signzone)
        and the zone declared from the signed file."""
        files = {OLDSITE_FILE: self._zone(OLDSITE, f"ns.{OLDSITE}", self.oldsite_records())}
        files.update(self._key_files(OLDSITE, 'oldsite', directory=LEGACY_KEY_DIR, state=False))
        files[NAMED_LOCAL] = render_zone_block(OLDSITE, file=OLDSITE_SIGNED)
        return files

    def sign_oldsite_cmd(self, fault: str = '') -> str:
        """dnssec-signzone on legacy, with the zone fault *fault* (expired_sigs: signatures valid from 60 to
        30 days ago, -P to skip the verification that refuses them; missing_dnskey: the DNSKEY records and
        their RRSIG removed afterwards from the one-record-per-line file); none for the repair."""
        opts = ''
        if fault == 'expired_sigs':
            opts = ('-P -s "$(date -u -d \'-60 days\' +%Y%m%d%H%M%S)" '
                    '-e "$(date -u -d \'-30 days\' +%Y%m%d%H%M%S)" ')
        signed = OLDSITE_SIGNED.rsplit('/', 1)[1]
        cmd = (f"cd {ZONE_DIR} && dnssec-signzone {opts}-S -z -K {LEGACY_KEY_DIR} -O full -o {OLDSITE} "
               f"-f {signed} {OLDSITE_FILE.rsplit('/', 1)[1]} >/dev/null 2>&1")
        if fault == 'missing_dnskey':
            cmd += (f" && awk '$4 != \"DNSKEY\" && !($4 == \"RRSIG\" && $5 == \"DNSKEY\")' {signed} > {signed}.tmp"
                    f" && mv {signed}.tmp {signed}")
        return cmd + f"; chown bind:bind {signed} 2>/dev/null; true"

    def roll_records(self) -> list:
        d = self.data
        return [('@', 'NS', f"ns.{ROLL}."), ('ns', 'A', self.ip('ns6')), ('www', 'A', d.roll_www)]

    def ns6_files(self) -> dict:
        """{path: text} of ns6: roll.tp signed with the policy "fast" and the key of Data (its .state)."""
        files = {ROLL_FILE: self._zone(ROLL, f"ns.{ROLL}", self.roll_records(), ttl=ROLL_TTL, minimum=ROLL_TTL)}
        files.update(self._key_files(ROLL, 'roll'))
        files[NAMED_LOCAL] = (render_dnssec_policy(POLICY_FAST, timings=FAST_TIMINGS)
                              + render_zone_block(ROLL, file=ROLL_FILE, dnssec_policy=POLICY_FAST))
        return files

    def root_hints(self) -> str:
        return render_root_hints(ROOT_NS, self.data.ips.root)

    def resolver_conf(self, validating: bool = False) -> str:
        """unbound of resolver: the given plain one, or the solution of part 1 (validating)."""
        d = self.data
        text = (f"server:\n    interface: 0.0.0.0\n    access-control: 127.0.0.0/8 allow\n"
                f"    access-control: {d.nets.net1} allow\n    root-hints: \"{ROOT_HINTS}\"\n")
        if validating:
            text += f"    trust-anchor-file: \"{ANCHOR_FILE}\"\n    val-log-level: 2\n"
        return text

    def oldres_conf(self) -> str:
        d = self.data
        return (f"server:\n    interface: 0.0.0.0\n    access-control: 127.0.0.0/8 allow\n"
                f"    access-control: {d.nets.net1} allow\n    access-control: {d.nets.net2} allow\n"
                f"    root-hints: \"{ROOT_HINTS}\"\n    trust-anchor-file: \"{ANCHOR_FILE}\"\n"
                f"    val-log-level: 2\n")

    def oldres_dropin(self, fault: str = '') -> str:
        """The drop-in of oldres: a harmless setting kept from the old branch, and the fault's leftover."""
        text = "# settings kept from the old branch office\nserver:\n    cache-max-ttl: 86400\n"
        if fault == 'domain_insecure':
            text += f"    domain-insecure: \"{TLD}\"\n"
        elif fault == 'permissive':
            text += "    val-permissive-mode: yes\n"
        return text

    def oldres_anchor(self, fault: str = '') -> str:
        d = self.data
        return trust_anchor_line('.', d.dnskey('stale')) if fault == 'stale_anchor' else d.root_anchor

    def _reference_conf(self, machine: str) -> str:
        d = self.data
        if machine == 'isp':
            return render_reference_unbound(listen=('127.0.0.1', self.ip('isp')),
                                            access=('127.0.0.0/8', str(d.nets.net1), str(d.nets.net2)),
                                            anchor_file=REFERENCE_ANCHOR)
        return render_reference_unbound(anchor_file=REFERENCE_ANCHOR)

    def web_site(self) -> str:
        return (f"server {{\n    listen 443 ssl;\n    server_name {WWW_SRV};\n    ssl_certificate {WEB_CERT};\n"
                f"    ssl_certificate_key {WEB_KEY};\n    location / {{\n        default_type text/plain;\n"
                f"        return 200 \"{WWW_SRV}\\n\";\n    }}\n}}\n")

    # -- the solutions (states and instructor texts) ---------------------------------------------

    def example_policy_conf(self) -> str:
        return (render_dnssec_policy(POLICY_STUDENT, nsec3=True)
                + render_zone_block(DOMAIN, file=EXAMPLE_FILE, dnssec_policy=POLICY_STUDENT))

    def example_ds_script(self) -> str:
        """On ns1, once named has created the key: the DS sent to the registry, BIND told."""
        d = self.data
        keys = f"{KEY_DIR}/K{DOMAIN}.+013+*.key"
        return (f"for i in $(seq 1 30); do ls {keys} >/dev/null 2>&1 && break; sleep 1; done; sleep 2; "
                f"{{ echo 'server {self.ip('tld')}'; echo 'zone {TLD}.'; echo 'update delete {DOMAIN}. DS'; "
                f"for f in {keys}; do grep -q 'DNSKEY 257 ' \"$f\" && echo \"update add {DOMAIN}. {TLD_TTL} DS "
                f"$(dnssec-dsfromkey -2 \"$f\" | awk '{{print $4, $5, $6, $7}}')\"; done; echo send; }} "
                f"| nsupdate -y hmac-sha256:{KEY_REGISTRY}:{d.registry_secret}; "
                f"rndc dnssec -checkds published {DOMAIN}; true")

    def dane_update_cmd(self) -> str:
        """On web: the SSHFP records of its Ed25519 host key and the TLSA 3 1 1 of its certificate."""
        d = self.data
        return (f"{{ echo 'server {self.ip('tld')}'; echo 'zone {SRV}.'; echo 'update delete {WWW_SRV}. SSHFP'; "
                f"ssh-keygen -r {WWW_SRV}. -f /etc/ssh/ssh_host_ed25519_key.pub "
                f"| awk '{{print \"update add \" $1 \" {TLD_TTL} SSHFP \" $4 \" \" $5 \" \" $6}}'; "
                f"echo 'update delete {TLSA_OWNER}. TLSA'; "
                f"echo 'update add {TLSA_OWNER}. {TLD_TTL} TLSA {tlsa_rdata(d.web_cert_pem)}'; echo send; }} "
                f"| nsupdate -y hmac-sha256:{KEY_DANE}:{d.dane_secret}")

    def oldsite_ds_ops(self) -> list:
        return [f"update delete {OLDSITE}. DS",
                f"update add {OLDSITE}. {TLD_TTL} DS {self.data.ds('oldsite', OLDSITE)}"]

    def rollover_script(self) -> str:
        """On ns6: the rollover of the initial key, the wait for the new DNSKEY to be omnipresent (at most
        150 s), the DS swapped at the registry, BIND told."""
        d = self.data
        return (f"Z={ROLL}; OLD={d.tag('roll')}; rndc dnssec -rollover -key $OLD $Z >/dev/null 2>&1; NEW=; "
                f"for i in $(seq 1 30); do NEW=$(rndc dnssec -status $Z | awk -v o=$OLD "
                f"'/^key:/ && $2 != o {{print $2; exit}}'); [ -n \"$NEW\" ] && break; sleep 2; done; "
                f"for i in $(seq 1 30); do rndc dnssec -status $Z | awk -v k=$NEW '/^key:/ {{c = ($2 == k)}} "
                f"c && /- dnskey:/ {{print $3}}' | grep -q omnipresent && break; sleep 5; done; "
                f"F={KEY_DIR}/K$Z.+013+$(printf %05d $NEW).key; "
                f"{{ echo 'server {self.ip('tld')}'; echo 'zone {TLD}.'; echo \"update delete $Z. DS\"; "
                f"echo \"update add $Z. {TLD_TTL} DS $(dnssec-dsfromkey -2 $F | awk '{{print $4, $5, $6, $7}}')\"; "
                f"echo send; }} | nsupdate -y hmac-sha256:{KEY_ROLL}:{d.roll_secret}; "
                f"rndc dnssec -checkds -key $NEW published $Z; rndc dnssec -checkds -key $OLD withdrawn $Z; true")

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
            self.file(m, "/etc/resolv.conf", self._resolv_conf(m))
        for m in SYSTEMD_MACHINES:
            self.cmd(m, "systemctl stop systemd-resolved 2>/dev/null; systemctl mask systemd-resolved 2>/dev/null; "
                        "true")

        # the bind9 servers: root, tld (no terminal), ns1 (example.tp unsigned), legacy (part 5), ns6 (bonus)
        for m in NAMED_MACHINES:
            self.cmd(m, f"systemctl stop named 2>/dev/null; rm -rf {ZONE_DIR}/db.* {ZONE_DIR}/*.jnl {LEGACY_KEY_DIR} "
                        f"{KEY_DIR}/K* {KEY_DIR}/*.jnl; true")
            self.file(m, NAMED_OPTIONS, render_named_options())
        # the root server is primary for "." : the hint zone of the package must go
        self.file('root', NAMED_ROOT_HINTS, NO_HINT_ZONE)
        self.cmd('legacy', f"mkdir -p {LEGACY_KEY_DIR} && chown bind:bind {LEGACY_KEY_DIR}")
        for m, files in (('root', self.root_files()), ('tld', self.tld_files()), ('ns1', self.ns1_files()),
                         ('legacy', self.legacy_files()), ('ns6', self.ns6_files())):
            self._write_files(m, files)
        self.cmd('legacy', self.sign_oldsite_cmd(d.zone_fault))
        for m in NAMED_MACHINES:
            self.cmd(m, "named-checkconf -z >/dev/null 2>&1; systemctl restart named", allow_error=True)

        # the validating resolvers: resolver (plain at start), oldres (with its fault)
        for m in ('resolver', 'oldres'):
            self.cmd(m, f"systemctl stop unbound 2>/dev/null; systemctl stop named 2>/dev/null; "
                        f"rm -f {UNBOUND_IANA_ANCHOR} {UNBOUND_CONF} {OLDRES_CONF} {OLDRES_DROPIN} {ANCHOR_FILE}; true")
            self.file(m, "/etc/default/unbound", UNBOUND_DEFAULTS)
            self.file(m, ROOT_HINTS, self.root_hints())
        self.file('resolver', UNBOUND_CONF, self.resolver_conf())
        self.file('oldres', OLDRES_CONF, self.oldres_conf())
        self.file('oldres', OLDRES_DROPIN, self.oldres_dropin(d.resolver_fault))
        self.file('oldres', ANCHOR_FILE, self.oldres_anchor(d.resolver_fault))
        for m in ('resolver', 'oldres'):
            self.cmd(m, "systemctl reset-failed unbound 2>/dev/null; systemctl restart unbound", allow_error=True)
        # the anchor of the private root, "out of band"
        anchor_bind = render_bind_trust_anchors('.', d.dnskey('root'))
        for m in ('resolver', 'm1'):
            self.file(m, ANCHOR_HOME, d.root_anchor)
            self.file(m, ANCHOR_BIND, anchor_bind)
        self.file('resolver', SHARED_ANCHOR, d.root_anchor)
        self.file('resolver', SHARED_ANCHOR_BIND, anchor_bind)
        self.cmd('m1', f"rm -f {SSH_DNS_CONF}; true")

        # web: www.srv.tp, nginx (HTTPS) and sshd with host keys of its own
        self.cmd('web', f"mkdir -p /run/systemd/system {WEB_TLS_DIR}; rm -f /etc/ssh/ssh_host_*; "
                        f"ssh-keygen -A >/dev/null 2>&1; systemctl start ssh >/dev/null 2>&1; true")
        self.file('web', WEB_CERT, d.web_cert_pem)
        self.file('web', WEB_KEY, d.web_key_pem, permissions=0o600)
        self.file('web', WEB_SITE, self.web_site())
        self.cmd('web', "nginx -t >/dev/null 2>&1 && systemctl start nginx >/dev/null 2>&1; true")

        # the reference resolvers: the probes and the ISP's
        for m in REFERENCE_MACHINES:
            self.file(m, REFERENCE_ROOT_HINTS, self.root_hints())
            self.file(m, REFERENCE_ANCHOR, d.root_anchor)
            self.file(m, REFERENCE_UNBOUND_CONF, self._reference_conf(m))
            self.cmd(m, reference_unbound_cmd(), allow_error=True)

    def _solve_part1(self):
        d = self.data
        self.cmd('resolver', "systemctl stop unbound 2>/dev/null; true")
        self.file('resolver', ANCHOR_FILE, d.root_anchor)
        self.file('resolver', UNBOUND_CONF, self.resolver_conf(validating=True))
        self.cmd('resolver', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                             "systemctl restart unbound")

    def _solve_part2(self):
        self._write('ns1', NAMED_LOCAL, self.example_policy_conf())
        self.cmd('ns1', "named-checkconf && systemctl restart named")
        self.cmd('ns1', self.example_ds_script(), step=2, timeout=90, allow_error=True)

    def _solve_part3(self):
        """Part 3 is answered in its form only (cheat_answers)."""

    def _solve_part4(self):
        self.cmd('web', self.dane_update_cmd(), allow_error=True)
        self.file('m1', "/etc/resolv.conf", f"nameserver {self.ip('isp')}\noptions trust-ad\n")
        self.file('m1', SSH_DNS_CONF, "VerifyHostKeyDNS yes\n")

    def _solve_part5(self):
        d = self.data
        self.cmd('legacy', self.sign_oldsite_cmd()
                 + f"; rndc reload {OLDSITE} >/dev/null 2>&1 || systemctl restart named")
        self.cmd('legacy', nsupdate_cmd(self.ip('tld'), TLD, self.oldsite_ds_ops(),
                                        key=(KEY_OLDSITE, d.oldsite_secret)), allow_error=True)
        self.cmd('oldres', "systemctl stop unbound 2>/dev/null; true")
        self.file('oldres', OLDRES_CONF, self.oldres_conf())
        self.file('oldres', OLDRES_DROPIN, self.oldres_dropin())
        self.file('oldres', ANCHOR_FILE, d.root_anchor)
        self.cmd('oldres', "unbound-checkconf >/dev/null && systemctl reset-failed unbound 2>/dev/null; "
                           "systemctl restart unbound")

    def _solve_bonus(self):
        self.cmd('ns6', self.rollover_script(), timeout=240, allow_error=True)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (la validation sur resolver)",
                                                  en="Part 1: solution (validation on resolver)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (example.tp signée avec NSEC3, son DS publié)",
                                                  en="Part 2: solution (example.tp signed with NSEC3, its DS published)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (le formulaire du parcours de zone)",
                                                  en="Part 3: solution (the form of the zone walk)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (SSHFP et TLSA de www.srv.tp, le client m1)",
                                                  en="Part 4: solution (SSHFP and TLSA of www.srv.tp, the client m1)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (oldsite.tp re-signée, oldres réparé)",
                                                  en="Part 5: solution (oldsite.tp signed again, oldres repaired)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus : solution (le roulement de la clé de roll.tp, environ 2 min)",
                                                  en="Bonus: solution (the rollover of the key of roll.tp, about 2 min)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : les cinq parties et le bonus, formulaires remplis.",
                              en="Reference solution: the five parts and the bonus, forms filled in."))
    def final(self):
        """Every grade element at its maximum, bonus included (the forms through cheat_answers)."""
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


def _code(value) -> str:
    return (value or '').strip().strip('"').strip().lower()


def _nsec_walk(d) -> str:
    """The NSEC chain of partner.tp as a walk shows it: one line per name, the next name and the types."""
    chain = d.nsec_chain
    lines = []
    for i, name in enumerate(chain):
        if i == 0:
            types = "NS SOA MX TXT RRSIG NSEC DNSKEY CDS CDNSKEY TYPE65534"
        elif name == f"{d.hidden_label}.{PARTNER}":
            types = "TXT RRSIG NSEC"
        else:
            types = "A RRSIG NSEC"
        lines.append(f"{name}. NSEC {chain[(i + 1) % len(chain)]}. {types}")
    return "\n".join(lines)


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        ip = ns.ip
        token = d.probe_token
        root_tag, roll_tag = d.tag('root'), d.tag('roll')

        # ---------------- the reference resolvers (probes, ISP): started, cache emptied ----------------
        for m in REFERENCE_MACHINES:
            self.test(m, reference_unbound_cmd(), timeout=10, allow_error=True)

        # ---------------- diagnostics kept in the archive -------------------------------------------
        for c in ("unbound-checkconf 2>&1", f"cat {UNBOUND_CONF} 2>&1",
                  "ls -l /etc/unbound /etc/unbound/unbound.conf.d", "systemctl is-active unbound"):
            self.test('resolver', c, allow_error=True)
        for c in ("named-checkconf -z 2>&1 | head -n 30", f"cat {NAMED_LOCAL} 2>&1", f"ls -l {ZONE_DIR} {KEY_DIR}",
                  f"rndc dnssec -status {DOMAIN} 2>&1", "systemctl is-active named"):
            self.test('ns1', c, allow_error=True)
        for c in ("cat /etc/resolv.conf", f"cat {SSH_DNS_CONF} 2>&1"):
            self.test('m1', c, allow_error=True)
        self.test('web', "ss -tlnp", allow_error=True)
        for c in ("named-checkconf -z 2>&1 | head -n 30", f"ls -l {ZONE_DIR} {LEGACY_KEY_DIR}",
                  f"dig +dnssec +norecurse +time=1 +tries=1 @127.0.0.1 {OLDSITE} SOA 2>&1 | grep -E 'status|RRSIG'"):
            self.test('legacy', c, allow_error=True)
        for c in ("unbound-checkconf 2>&1", "cat /etc/unbound/unbound.conf.d/*.conf 2>&1", f"cat {ANCHOR_FILE} 2>&1",
                  "systemctl is-active unbound"):
            self.test('oldres', c, allow_error=True)
        self.test('ns6', f"rndc dnssec -status {ROLL} 2>&1", allow_error=True)

        # ---------------- part 1: validation on resolver (from h1) ----------------------------------
        r_partner = dig_query(self, 'h1', ip('resolver'), f"www.{PARTNER} A", dnssec=True, timeout=3)
        r_bogus = dig_query(self, 'h1', ip('resolver'), f"www.{BOGUS} A", timeout=3)
        r_bogus_cd = dig_query(self, 'h1', ip('resolver'), f"www.{BOGUS} A", cd=True, timeout=3)
        r_plain = dig_query(self, 'h1', ip('resolver'), f"www.{PLAIN} A", timeout=3)
        r_nx = dig_query(self, 'h1', ip('resolver'), f"nx-{token}.{PARTNER} A", timeout=3)
        log_out, _ = self.test('resolver', "journalctl -u unbound --no-pager -n 500 2>&1 "
                                           "| grep -i 'validation failure' | tail -n 20", step=2, allow_error=True)

        # ---------------- part 2: example.tp signed on ns1, its DS at the registry ---------------------
        ns1_dnskey = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} DNSKEY", dnssec=True, norecurse=True)
        ns1_www = dig_query(self, 'h1', ip('ns1'), f"www.{DOMAIN} A", dnssec=True, norecurse=True)
        ns1_nx = dig_query(self, 'h1', ip('ns1'), f"nx-{token}.{DOMAIN} A", dnssec=True, norecurse=True)
        ns1_param = dig_query(self, 'h1', ip('ns1'), f"{DOMAIN} NSEC3PARAM", norecurse=True)
        example_ds = dig_query(self, 'h2', ip('tld'), f"{DOMAIN} DS", norecurse=True)
        ref_example = dig_query(self, 'h2', '127.0.0.1', f"www.{DOMAIN} A", timeout=3)
        ref_example_nx = dig_query(self, 'h2', '127.0.0.1', f"nx-{token}.{DOMAIN} A", timeout=3)
        checkds_out, _ = self.test('ns1', f"grep -l '^DSPublish:' {KEY_DIR}/K{DOMAIN}.+*.state "
                                          f"{ZONE_DIR}/K{DOMAIN}.+*.state 2>/dev/null; true", allow_error=True)

        # ---------------- part 4: SSHFP and TLSA of www.srv.tp, the ssh client of m1 ---------------------
        web_keys, _ = self.test('web', "cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null", allow_error=True)
        ref_sshfp = dig_query(self, 'h2', '127.0.0.1', f"{WWW_SRV} SSHFP", timeout=3)
        ref_tlsa = dig_query(self, 'h2', '127.0.0.1', f"{TLSA_OWNER} TLSA", timeout=3)
        ssh_h1, _ = self.test('h1', ssh_dns_verify_cmd(WWW_SRV, verify=True), timeout=20, allow_error=True)
        dane_h1, _ = self.test('h1', dane_check_cmd(ip('web'), 443, WWW_SRV), timeout=20, allow_error=True)
        # step 2: after the reload of isp, the resolver of m1 in the solution
        ssh_m1, _ = self.test('m1', ssh_dns_verify_cmd(WWW_SRV, verify=False), step=2, timeout=20, allow_error=True)

        # ---------------- part 5: oldsite.tp and oldres ------------------------------------------------
        ref_oldsite = dig_query(self, 'h2', '127.0.0.1', f"www.{OLDSITE} A", timeout=3)
        old_partner = dig_query(self, 'h2', ip('oldres'), f"www.{PARTNER} A", timeout=3)
        old_bogus = dig_query(self, 'h2', ip('oldres'), f"www.{BOGUS} A", timeout=3)
        old_oldsite = dig_query(self, 'h2', ip('oldres'), f"www.{OLDSITE} A", timeout=3)

        # ---------------- bonus: the rollover of roll.tp ------------------------------------------------
        roll_dnskey = dig_query(self, 'h2', ip('ns6'), f"{ROLL} DNSKEY", dnssec=True, norecurse=True)
        roll_ds = dig_query(self, 'h2', ip('tld'), f"{ROLL} DS", norecurse=True)
        ref_roll = dig_query(self, 'h2', '127.0.0.1', f"www.{ROLL} A", timeout=3)
        roll_told_out, _ = self.test('ns6', f"grep -l '^DSPublish:' {KEY_DIR}/K{ROLL}.+*.state 2>/dev/null; true",
                                     allow_error=True)

        # ---------------- derived facts ------------------------------------------------------------------
        partner_ad = (r_partner.ok and r_partner.has_flag('ad') and bool(r_partner.rrs('RRSIG'))
                      and _a(r_partner) == {d.partner_www})
        bogus_servfail = (partner_ad and r_bogus.status == 'SERVFAIL' and r_bogus_cd.ok
                          and _a(r_bogus_cd) == {d.bogus_www})
        plain_insecure = partner_ad and r_plain.ok and _a(r_plain) == {d.plain_www} and not r_plain.has_flag('ad')
        nx_validated = r_nx.status == 'NXDOMAIN' and r_nx.has_flag('ad')
        validation_logged = partner_ad and bool(unbound_validation_failures(log_out, BOGUS))

        keys_ns1 = [k for k in ns1_dnskey.rdata('DNSKEY') if is_sep(k)]
        zone_signed = (ns1_dnskey.has_flag('aa') and any(k.split()[2] == '13' for k in keys_ns1)
                       and ns1_www.ok and bool(ns1_www.rrs('RRSIG')))
        # opt-out shows in the NSEC3 records only: the flags of NSEC3PARAM are always 0 (RFC 5155, 4.1.2)
        nsec3_flags = {v.split()[1] for v in ns1_nx.rdata('NSEC3', 'authority')}
        nsec3_ok = (ns1_nx.status == 'NXDOMAIN' and nsec3_flags == {'0'}
                    and '1 0 0 -' in [' '.join(v.split()) for v in ns1_param.rdata('NSEC3PARAM')])
        # one key with its DS is enough: after a corrected policy, BIND keeps the former key published for hours
        keys_with_ds = [k for k, ok in ds_matches(example_ds.rdata('DS'), keys_ns1, DOMAIN).items() if ok]
        ds_published = bool(keys_with_ds)
        chain_ok = ref_example.ok and ref_example.has_flag('ad') and _a(ref_example) == {d.example_www}
        nx_example_ok = ref_example_nx.status == 'NXDOMAIN' and ref_example_nx.has_flag('ad')
        checkds_ok = bool(ds_published_tags(checkds_out) & {keytag_of(k) for k in keys_with_ds})

        expected_sshfp = set()
        for line in (web_keys or '').splitlines():
            expected_sshfp.update(sshfp_rdatas(line))
        sshfp_got = {normalize_hex_rdata(v) for v in ref_sshfp.rdata('SSHFP')}
        sshfp_ok = (ref_sshfp.ok and ref_sshfp.has_flag('ad') and bool(sshfp_got) and sshfp_got <= expected_sshfp
                    and any(r.split()[1] == '2' for r in sshfp_got))
        ssh_trusted = parse_ssh_dns_verify(ssh_h1)['trusted']
        dane_ok = parse_openssl_dane(dane_h1)['verified']
        tlsa_got = {normalize_hex_rdata(v) for v in ref_tlsa.rdata('TLSA')}
        tlsa_ok = (ref_tlsa.ok and ref_tlsa.has_flag('ad') and bool(tlsa_got)
                   and (tlsa_rdata(d.web_cert_pem) in tlsa_got or dane_ok))
        client_m1 = parse_ssh_dns_verify(ssh_m1)['trusted']

        oldsite_ok = ref_oldsite.ok and ref_oldsite.has_flag('ad') and _a(ref_oldsite) == {d.oldsite_www}
        oldres_validates = (old_partner.ok and old_partner.has_flag('ad') and _a(old_partner) == {d.partner_www}
                            and old_bogus.status == 'SERVFAIL')
        oldres_oldsite = (oldres_validates and old_oldsite.ok and old_oldsite.has_flag('ad')
                          and _a(old_oldsite) == {d.oldsite_www})

        signers = rrsig_tags(roll_dnskey, 'DNSKEY')
        rolled = roll_dnskey.has_flag('aa') and bool(signers - {roll_tag})
        new_keys = [k for k in roll_dnskey.rdata('DNSKEY') if is_sep(k) and keytag_of(k) != roll_tag]
        roll_ds_rdatas = roll_ds.rdata('DS')
        ds_swapped = (any(ds_matches(roll_ds_rdatas, new_keys, ROLL).values())
                      and not any(ds_matches(roll_ds_rdatas, [d.dnskey('roll')], ROLL).values()))
        roll_told = bool(ds_published_tags(roll_told_out) & {keytag_of(k) for k in new_keys})
        still_validated = (rolled and ds_swapped and roll_told and ref_roll.ok and ref_roll.has_flag('ad')
                           and _a(ref_roll) == {d.roll_www})

        # ---------------- the session ----------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="186285becb407b38",
            description=tr("""
Lisez l'onglet **Informations** : c'est le cours (pourquoi DNSSEC, ses enregistrements, la chaîne de
confiance, la validation avec unbound, la signature avec BIND, le `DS`, `NSEC` et `NSEC3`, la
signature à la main, DANE et SSHFP, les roulements de clés, le diagnostic). Cette page décrit la
maquette, ce qui est en place au départ, les **valeurs propres à votre instance** et le déroulement du
TP.

Ce TP suit **DNS 2** (résolveur, zones, délégation, TSIG, `nsupdate`) ; la partie 4 utilise `openssl`
comme le TP TLS. Il se déroule dans un **Internet miniature fermé** : une **racine privée** `.`,
**signée**, et le TLD `{tld}.`, signé lui aussi, remplacent le vrai DNS.

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site : `dig`, `delv`, `nsupdate`, `ssh`, `openssl` |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**) : partie 1 |
| `ns1` | net1 | `{ns1}` | serveur de `{domain}` (**bind9**) : partie 2 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | la racine privée `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : `{tld}.`, et les zones `{partner}`, `{bogus}`, `{plain}` et `{srv}` (pas de terminal) |
| `isp` | net2 | `{isp}` | le résolveur **validant** d'un fournisseur d'accès (pas de terminal) |
| `web` | net2 | `{web}` | `{www_srv}` : HTTPS (nginx) et SSH : partie 4 |
| `legacy` | net2 | `{legacy}` | le serveur de `{oldsite}` : partie 5 |
| `oldres` | net2 | `{oldres}` | le résolveur unbound d'une ancienne agence : partie 5 |
| `ns6` | net2 | `{ns6}` | le serveur de `{roll}` : bonus |
| `m2` | net2 | `{m2}` | poste extérieur ; son résolveur est `isp` |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : toute autre résolution passe par
  le DNS. Sur `resolver` tourne un unbound qui résout par la racine privée **sans valider** (l'ancre de
  la vraie racine a été retirée) : c'est le résolveur de `m1`. `ns1` sert `{domain}`, **non signée**,
  déjà déléguée par le registre (sans `DS`). `legacy`, `oldres` et `ns6` sont en service ; `isp`
  valide.
- **L'ancre de confiance de la racine privée** vous est donnée « hors bande » : au format d'unbound
  dans `{anchor_home}` et au format de BIND (pour `delv -a`) dans `{anchor_bind}`, sur `resolver` et
  sur `m1` ; et les deux dans `/shared/` sur toutes les machines.
- **Le registre** (`tld`, `{tld_ip}`, zone `{tld}.`) accepte les mises à jour dynamiques signées
  (`nsupdate`) : chaque clé TSIG ci-dessous n'y peut écrire que les enregistrements de sa partie.
""").format(tld=TLD, m1=ip('m1'), resolver=ip('resolver'), ns1=ip('ns1'), domain=DOMAIN,
            r1_net1=_ip(d.ips.r1_net1), r1_net2=_ip(d.ips.r1_net2), root=ip('root'), root_ns=ROOT_NS,
            tld_ip=ip('tld'), tld_ns=TLD_NS, partner=PARTNER, bogus=BOGUS, plain=PLAIN, srv=SRV, isp=ip('isp'),
            web=ip('web'), www_srv=WWW_SRV, legacy=ip('legacy'), oldsite=OLDSITE, oldres=ip('oldres'),
            ns6=ip('ns6'), roll=ROLL, m2=ip('m2'), anchor_home=ANCHOR_HOME, anchor_bind=ANCHOR_BIND)
            + tr("""
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles ; les clés TSIG sont imposées.

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseaux `net1` / `net2` | `{net1}` / `{net2}` |
| `www.{domain}` / `mail.{domain}` | `{example_www}` / `{example_mail}` |
| clé TSIG du registre pour `{domain}` (`NS`, `DS`, `A`) | `{key_registry}` : `{registry_secret}` |
| clé TSIG des `SSHFP` et `TLSA` de `{srv}` (sur `tld`, zone `{srv}.`) | `{key_dane}` : `{dane_secret}` |
| clé TSIG du registre pour `{oldsite}` (`NS`, `DS`, `A`) | `{key_oldsite}` : `{oldsite_secret}` |
| clé TSIG du registre pour `{roll}` (`NS`, `DS`, `A`) | `{key_roll}` : `{roll_secret}` |
""").format(net1=d.nets.net1, net2=d.nets.net2, domain=DOMAIN, example_www=d.example_www,
            example_mail=d.example_mail, key_registry=KEY_REGISTRY, registry_secret=d.registry_secret, srv=SRV,
            key_dane=KEY_DANE, dane_secret=d.dane_secret, oldsite=OLDSITE, key_oldsite=KEY_OLDSITE,
            oldsite_secret=d.oldsite_secret, roll=ROLL, key_roll=KEY_ROLL, roll_secret=d.roll_secret)
            + tr("""
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres machines
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. Valider sur le résolveur du site | 14 | @@ref:records@@, @@ref:chain@@, @@ref:validation@@ |
| 2. Signer `{domain}` avec `NSEC3` et publier son `DS` | 16 | @@ref:signing@@, @@ref:ds@@, @@ref:nsec@@ |
| 3. Parcourir une zone signée | 6 | @@ref:nsec@@ |
| 4. DANE et SSHFP | 16 | @@ref:dane@@ |
| 5. Dépannage d'une zone signée et d'un résolveur | 13 | @@ref:manual@@, @@ref:diagnosis@@ |
| Bonus. Un roulement de clé | +8 | @@ref:rollover@@ |

L'évaluation (quelques secondes) interroge les serveurs tels qu'ils tournent au moment où elle est
lancée, depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, chacune avec son propre
résolveur validant (qui ne passe jamais par `resolver` ni par `oldres`) ; elle lit aussi le journal
d'unbound sur `resolver`, les fichiers d'état des clés de `ns1` et de `ns6` et les clés d'hôte de `web`,
et lance `ssh` depuis `m1`.
""").format(domain=DOMAIN)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa partie
  (`solve_part3` ne fait que remplir son formulaire), `final` toutes ; `solve_bonus` attend jusqu'à
  150 s que la nouvelle clé de `{roll}` soit connue partout avant d'échanger le `DS`.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2), et `isp`, font tourner chacune un
  unbound de référence validant (`{ref_conf}`), relancé et vidé à chaque évaluation ; le
  `/etc/resolv.conf` de `h1` a `options trust-ad`.
- Clés DNSSEC du projet (CSK ECDSAP256SHA256) : `.` {root_tag}, `{tld}.` {tld_tag}, `{partner}`
  {partner_tag}, `{srv}` {srv_tag}, `{oldsite}` {oldsite_tag}, `{roll}` {roll_tag} (au départ) ;
  `DS` de `{bogus}` : `{bogus_ds}`.
- Clé du registre réservée au TP (`{key_admin}`) : `{admin_secret}`.
- Pannes de la partie 5 dans ce projet : `{zone_fault}` (zone) et `{resolver_fault}` (résolveur).
""").format(roll=ROLL, h1=ip('h1'), h2=ip('h2'), ref_conf=REFERENCE_UNBOUND_CONF, root_tag=root_tag,
            tld=TLD, tld_tag=d.tag('tld'), partner=PARTNER, partner_tag=d.tag('partner'), srv=SRV,
            srv_tag=d.tag('srv'), oldsite=OLDSITE, oldsite_tag=d.tag('oldsite'), roll_tag=roll_tag, bogus=BOGUS,
            bogus_ds=d.bogus_ds, key_admin=KEY_TLD_ADMIN, admin_secret=d.admin_secret, zone_fault=d.zone_fault,
            resolver_fault=d.resolver_fault)),
        )

        # =====================================================================
        # Partie 1 — Valider sur le résolveur du site
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Valider sur le résolveur du site"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Activer la validation sur resolver"),
            hash="1c9e2af8380508e0",
            description=tr("""
Sections @@ref:chain@@ et @@ref:validation@@. Sur **`resolver`** (`{resolver_ip}`), unbound tourne avec
`{unbound_conf}` : la racine privée, des `access-control` pour `net1`, aucune ancre.

1. Depuis `m1`, comparez `dig @{resolver_ip} www.{partner}`, `dig @{resolver_ip} www.{bogus}` et
   `dig @{resolver_ip} www.{plain}` (statut, drapeaux), puis `dig +dnssec @{resolver_ip} www.{partner}`.
2. Sur `resolver`, installez l'ancre de `{anchor_home}` dans `{anchor_file}`, lisible par `unbound`, et
   ajoutez à la clause `server:` de `{unbound_conf}` : `trust-anchor-file: "{anchor_file}"` et
   `val-log-level: 2`. `unbound-checkconf`, `systemctl restart unbound`.
3. Recommencez l'étape 1 : `www.{partner}` porte maintenant `ad` ; `www.{bogus}` donne `SERVFAIL` (son
   parent publie un `DS` qui ne correspond à aucune clé), mais `dig +cd @{resolver_ip} www.{bogus}` en
   montre l'adresse ; `www.{plain}` (aucun `DS`) répond sans `ad`. Un nom inexistant de `{partner}` :
   `NXDOMAIN` avec `ad`.
4. Sur `resolver`, `journalctl -u unbound | grep 'validation failure'`. Sur `m1`,
   `delv @{resolver_ip} -a {anchor_bind} www.{partner}`, puis la même chose pour `www.{bogus}` et
   `www.{plain}`.
""").format(resolver_ip=ip('resolver'), unbound_conf=UNBOUND_CONF, partner=PARTNER, bogus=BOGUS, plain=PLAIN,
            anchor_home=ANCHOR_HOME, anchor_file=ANCHOR_FILE, anchor_bind=ANCHOR_BIND)
            + hint(tr("""
**Indice 1.** Les trois résultats d'une validation et les drapeaux `ad` et `cd` sont dans la section @@ref:chain@@,
les deux options d'unbound, les droits du fichier de l'ancre et `delv` dans la section
@@ref:validation@@.
"""))
            + hint(tr("""
**Indice 2.**

- Copiez l'ancre, ne la désignez pas dans `/root` : `unbound` ne peut pas y entrer et ne démarre plus
  (`could not apply configuration settings` dans son journal), même si `unbound-checkconf` ne trouve rien.
  `ls -l {anchor_file}` doit montrer un fichier lisible par tous. Après plusieurs échecs, systemd refuse
  aussi la configuration corrigée (`Start request repeated too quickly`) :
  `systemctl reset-failed unbound`, puis redémarrez.
- Un seul changement distingue avant et après : `ad` sur `www.{partner}`. S'il manque, unbound n'a pas lu
  d'ancre : `unbound-checkconf -o trust-anchor-file`, puis `systemctl restart unbound`.
- `SERVFAIL` pour `www.{bogus}` est le résultat attendu, pas une panne à corriger ; la ligne du journal
  n'apparaît qu'après cette requête, et avec `val-log-level: 2`.
""").format(partner=PARTNER, bogus=BOGUS, anchor_file=ANCHOR_FILE), level=2)
            + hint(tr("""
**Indice 3.** Sur `resolver`, l'ancre :

```
install -m 644 {anchor_home} {anchor_file}
```

puis `{unbound_conf}` en entier (les deux dernières lignes sont nouvelles) :

```
{conf}```

puis `unbound-checkconf` et `systemctl restart unbound`. Depuis `m1`, `dig @{resolver_ip} www.{bogus}`
provoque la ligne du journal.
""").format(anchor_home=ANCHOR_HOME, anchor_file=ANCHOR_FILE, unbound_conf=UNBOUND_CONF,
                  conf=ns.resolver_conf(validating=True), bogus=BOGUS, resolver_ip=ip('resolver')), level=3)
            + instructor(tr("""
**Solution.** Sur `resolver` :

```
install -m 644 {anchor_home} {anchor_file}
```

et `{unbound_conf}` :

```
{conf}```

puis `unbound-checkconf && systemctl restart unbound`. `delv` répond `; fully validated` pour
`www.{partner}`, `; unsigned answer` pour `www.{plain}`, et un échec pour `www.{bogus}`. Évaluation,
depuis la sonde de `net1` : `www.{partner}` = `{partner_www}` avec `ad` et un `RRSIG` ; `www.{bogus}` en
`SERVFAIL` et `{bogus_www}` avec `+cd` ; `www.{plain}` = `{plain_www}` sans `ad` ; un `NXDOMAIN` avec
`ad` ; puis une ligne `validation failure` nommant `{bogus}` dans le journal d'unbound (la requête de
la sonde la provoque). Les éléments autres que le `NXDOMAIN` supposent que `www.{partner}` est validé.
""").format(anchor_home=ANCHOR_HOME, anchor_file=ANCHOR_FILE, unbound_conf=UNBOUND_CONF,
            conf=ns.resolver_conf(validating=True), partner=PARTNER, plain=PLAIN, bogus=BOGUS,
            partner_www=d.partner_www, bogus_www=d.bogus_www, plain_www=d.plain_www)),
        )
        q_root = self.question_form(
            section=self.section(1),
            title=tr("La clé de la racine"),
            hash="f6022a700d0ef413",
            description=tr("""
Section @@ref:records@@. Depuis `m1`, `dig +multi @{resolver_ip} . DNSKEY` : le commentaire qui suit la
clé donne son rôle, son algorithme et son key tag. Comparez la clé avec celle de l'ancre
(`{anchor_home}`).

**Question.**

- le key tag (*key id*) de la clé de la racine privée : @@{{root_keytag:[0-9]+}}@@
""").format(resolver_ip=ip('resolver'), anchor_home=ANCHOR_HOME)
            + hint(tr("""
**Indice 1.** Le key tag, et l'endroit où `dig +multi` l'écrit, sont au premier point de la section @@ref:records@@ :
c'est le nombre qui suit `key id =` dans le commentaire, à la fin de la `DNSKEY`.
"""))
            + hint(tr("""
**Indice 2.**

- Sans `+multi`, `dig` n'écrit aucun commentaire : seulement les drapeaux, le protocole, l'algorithme et
  la clé en base64. Aucun de ces nombres n'est le key tag.
- Le nom demandé est la racine : un point seul, avant `DNSKEY`.
- Le résolveur répond à cette question qu'il valide ou non. C'est la comparaison avec l'ancre de
  `{anchor_home}`, reçue hors bande, qui permet de croire la clé : regardez les derniers caractères.
""").format(anchor_home=ANCHOR_HOME), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1` :

```
dig +multi @{resolver_ip} . DNSKEY | grep 'key id'
dnssec-dsfromkey -2 -f {anchor_home} .
```

La première commande montre la ligne du commentaire. La seconde calcule le `DS` de l'ancre : le premier
nombre après `DS` doit être le même key tag.
""").format(resolver_ip=ip('resolver'), anchor_home=ANCHOR_HOME), level=3)
            + instructor(tr("""
**Réponse.** {tag} (`; KSK; alg = ECDSAP256SHA256 ; key id = {tag}`).
""").format(tag=root_tag)),
            cheat_answers={"final": {"root_keytag": str(root_tag)}, "solve_part1": {"root_keytag": str(root_tag)}},
        )
        self.add_grade_element(title=no_tr("partner_ad"), max_grade=3, grade_part=part1, grade=3 * int(partner_ad),
                               description=tr("resolver valide www.{partner} : drapeau ad et RRSIG").format(
                                   partner=PARTNER))
        self.add_grade_element(title=no_tr("bogus_servfail"), max_grade=3, grade_part=part1,
                               grade=3 * int(bogus_servfail),
                               description=tr("www.{bogus} donne SERVFAIL, et son adresse avec +cd").format(bogus=BOGUS))
        self.add_grade_element(title=no_tr("plain_insecure"), max_grade=2, grade_part=part1,
                               grade=2 * int(plain_insecure),
                               description=tr("www.{plain} (sans DS) est servi, sans ad").format(plain=PLAIN))
        self.add_grade_element(title=no_tr("nx_validated"), max_grade=2, grade_part=part1, grade=2 * int(nx_validated),
                               description=tr("un nom inexistant de {partner} : NXDOMAIN avec ad").format(
                                   partner=PARTNER))
        self.add_grade_element(title=no_tr("validation_log"), max_grade=2, grade_part=part1,
                               grade=2 * int(validation_logged),
                               description=tr("le journal d'unbound note l'échec de validation de {bogus}").format(
                                   bogus=BOGUS))
        self.add_grade_element(title=no_tr("q_root_keytag"), max_grade=2, grade_part=part1,
                               grade=2 * int(q_root.get("root_keytag", "").strip() == str(root_tag)),
                               description=tr("le key tag de la clé de la racine"))

        # =====================================================================
        # Partie 2 — Signer example.tp avec NSEC3 et publier son DS
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"),
                                    tr("Partie 2 — Signer {domain} avec NSEC3 et publier son DS").format(domain=DOMAIN))
        self.question_dummy(
            section=self.section(0),
            title=tr("Signer {domain}").format(domain=DOMAIN),
            hash="632e3c252e1bd9c3",
            description=tr("""
Sections @@ref:signing@@ et @@ref:nsec@@. Sur **`ns1`** (`{ns1_ip}`), `{domain}` est servie, non
signée, depuis `{zone_file}`, déclarée dans `{named_local}`.

1. Déclarez dans `{named_local}` une politique à vous (le nom de votre choix) : une CSK `ecdsa256`
   (algorithme 13) sans fin de vie, et `nsec3param iterations 0 optout no salt-length 0;` ; donnez-la à
   la zone (`dnssec-policy "…";`).
2. `named-checkconf`, `rndc reconfig`, puis `rndc dnssec -status {domain}` et `ls -l {key_dir} {zone_dir}`.
3. Depuis `m1` : `dig +dnssec @{ns1_ip} {domain} DNSKEY`, `dig +dnssec @{ns1_ip} www.{domain}`,
   `dig +dnssec @{ns1_ip} nosuchname.{domain}` (les `NSEC3`) et `dig @{ns1_ip} {domain} NSEC3PARAM`.
""").format(ns1_ip=ip('ns1'), domain=DOMAIN, zone_file=EXAMPLE_FILE, named_local=NAMED_LOCAL, key_dir=KEY_DIR,
            zone_dir=ZONE_DIR)
            + hint(tr("""
**Indice 1.** Une politique à soi, la ligne qui la donne à la zone et `rndc dnssec -status` sont dans la section
@@ref:signing@@ ; ce que veut dire `nsec3param`, et comment le vérifier, dans la section @@ref:nsec@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le bloc `dnssec-policy "…" {{ … }};` se place au premier niveau de `named.conf.local`, avant le bloc
  `zone` ; dans la zone, une simple ligne le désigne par le même nom.
- Ne modifiez pas `{zone_file}` : BIND écrit la version signée à côté, dans `{zone_file}.signed`.
- Un `NXDOMAIN` avec des `NSEC` au lieu de `NSEC3`, ou une réponse vide à `{domain} NSEC3PARAM` : la zone
  suit une politique sans `nsec3param` (la politique `default`, par exemple).
- Pas de `RRSIG` dans `dig +dnssec` : il manque `dnssec-policy` dans la zone, ou `rndc reconfig`.
- Des `NSEC3` qui commencent par `1 1 0` au lieu de `1 0 0` : la zone a été signée avec `optout yes`, et
  corriger la ligne ne suffit pas. Retirez la ligne `nsec3param`, `rndc reconfig`, remettez-la avec
  `optout no`, `rndc reconfig`.
""").format(domain=DOMAIN, zone_file=EXAMPLE_FILE), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns1`, `{named_local}` en entier :

```
{conf}```

puis `named-checkconf`, `rndc reconfig`, et quelques secondes plus tard `rndc dnssec -status {domain}`.
""").format(named_local=NAMED_LOCAL, conf=ns.example_policy_conf(), domain=DOMAIN), level=3)
            + instructor(tr("""
**Solution.** `{named_local}` :

```
{conf}```

puis `named-checkconf && rndc reconfig`. BIND crée la clé dans `{key_dir}` et la version signée
`{zone_file}.signed`. Évaluation : la `DNSKEY` `257` d'algorithme 13 avec `aa` et un `RRSIG` sur `www`,
un `NXDOMAIN` avec, en `AUTHORITY`, des `NSEC3` sans *opt-out* (`1 0 0 -`, et non `1 1 0 -`), et le
`NSEC3PARAM` `1 0 0 -` (ses drapeaux restent à `0` même avec *opt-out*).
""").format(named_local=NAMED_LOCAL, conf=ns.example_policy_conf(), key_dir=KEY_DIR, zone_file=EXAMPLE_FILE)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Publier le DS de {domain}").format(domain=DOMAIN),
            hash="87df573a8d2c0eb6",
            description=tr("""
Section @@ref:ds@@. Le registre (`tld`, `{tld_ip}`) délègue déjà `{domain}` à `ns1`, sans `DS`.

1. Calculez le `DS` de votre clé (`dnssec-dsfromkey -2` sur le fichier `.key` de `{key_dir}`).
2. Publiez-le chez le registre avec `nsupdate` et la clé `{key_registry}` (zone `{tld}.`, TTL 300) ;
   vérifiez avec `dig +norecurse @{tld_ip} {domain} DS`.
3. Prévenez BIND : `rndc dnssec -checkds published {domain}`, puis `rndc dnssec -status {domain}`.
4. Depuis `m2`, dont le résolveur valide : `dig www.{domain}` et `dig nosuchname.{domain}` (drapeau
   `ad`), `delv -a /shared/root-anchor.bind www.{domain}`.
""").format(tld_ip=ip('tld'), domain=DOMAIN, key_dir=KEY_DIR, key_registry=KEY_REGISTRY, tld=TLD)
            + hint(tr("""
**Indice 1.** Le calcul du `DS`, l'envoi au registre et `rndc dnssec -checkds` sont, dans cet ordre, dans la section
@@ref:ds@@ ; le secret de la clé TSIG est dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- Le `DS` se publie dans la zone du parent, `{tld}.`, au nom `{domain}.`. Un `DS`, ce sont quatre
  valeurs : key tag, `13`, `2`, empreinte. Recopiez-les toutes.
- Plusieurs fichiers `K{domain}.+*.key` dans `{key_dir}` : gardez la clé dont
  `rndc dnssec -status {domain}` donne `goal: omnipresent`, et nommez-la à BIND :
  `rndc dnssec -checkds -key NNNNN published {domain}`.
- `SERVFAIL` depuis `m2` après la publication : le `DS` publié ne correspond pas à la clé. Comparez
  `dig +norecurse @{tld_ip} {domain} DS` et `dnssec-dsfromkey`, et retirez le faux par `update delete` ;
  le résolveur garde le faux cinq minutes (son TTL).
- `m2` montre encore une réponse sans `ad` ? Pendant cinq minutes au plus, son résolveur se souvient d'une
  zone sans `DS`, et il garde une heure les réponses déjà reçues : attendez, puis essayez un autre nom de
  `{domain}`.
""").format(domain=DOMAIN, key_dir=KEY_DIR, tld=TLD, tld_ip=ip('tld')), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns1`, quand la zone est signée :

```
cd {key_dir}
DS=$(dnssec-dsfromkey -2 K{domain}.+013+*.key | cut -d' ' -f4-)
echo "$DS"
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' "update add {domain}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

`echo` doit montrer une seule ligne : le key tag, `13`, `2` et l'empreinte.
""").format(key_dir=KEY_DIR, domain=DOMAIN, tld_ip=ip('tld'), tld=TLD, key_registry=KEY_REGISTRY,
                  secret=d.registry_secret), level=3)
            + instructor(tr("""
**Solution.** Sur `ns1`, le `DS` calculé à partir de la clé que BIND a créée, envoyé au registre, et
BIND prévenu :

```
cd {key_dir}
dnssec-dsfromkey -2 K{domain}.+013+*.key        # {domain}. IN DS <tag> 13 2 <EMPREINTE>
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update add {domain}. 300 DS <tag> 13 2 <EMPREINTE>' send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

Évaluation : le `DS` publié par le registre correspond à une `DNSKEY` `257` servie par `ns1` ;
`www.{domain}` = `{www}` et un nom inexistant résolus **avec `ad`** par le résolveur de la sonde de
`net2` ; et le fichier `.state` de cette clé porte la ligne `DSPublish:` (écrite par
`rndc dnssec -checkds published`).
""").format(key_dir=KEY_DIR, domain=DOMAIN, tld_ip=ip('tld'), tld=TLD, key_registry=KEY_REGISTRY,
            secret=d.registry_secret, www=d.example_www)),
        )
        self.add_grade_element(title=no_tr("zone_signed"), max_grade=3, grade_part=part2, grade=3 * int(zone_signed),
                               description=tr("ns1 sert {domain} signée : DNSKEY 257 d'algorithme 13, RRSIG").format(
                                   domain=DOMAIN))
        self.add_grade_element(title=no_tr("nsec3"), max_grade=3, grade_part=part2, grade=3 * int(nsec3_ok),
                               description=tr("NSEC3 sans itération, ni sel, ni opt-out (1 0 0 -)"))
        self.add_grade_element(title=no_tr("ds_published"), max_grade=3, grade_part=part2, grade=3 * int(ds_published),
                               description=tr("le registre publie le DS de la clé de {domain}").format(domain=DOMAIN))
        self.add_grade_element(title=no_tr("chain_validated"), max_grade=4, grade_part=part2, grade=4 * int(chain_ok),
                               description=tr("www.{domain} est validé (ad) par un résolveur de net2").format(
                                   domain=DOMAIN))
        self.add_grade_element(title=no_tr("nx_validated2"), max_grade=1, grade_part=part2,
                               grade=int(nx_example_ok),
                               description=tr("un nom inexistant de {domain} : NXDOMAIN avec ad").format(domain=DOMAIN))
        self.add_grade_element(title=no_tr("checkds"), max_grade=2, grade_part=part2, grade=2 * int(checkds_ok),
                               description=tr("le DS est publié et BIND le sait (rndc dnssec -checkds)"))

        # =====================================================================
        # Partie 3 — Parcourir une zone signée
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Parcourir une zone signée"))
        chain = d.nsec_chain
        q_walk = self.question_form(
            section=self.section(0),
            title=tr("La chaîne NSEC de {partner}").format(partner=PARTNER),
            hash="5006a648ea1085b0",
            description=tr("""
Section @@ref:nsec@@. `{partner}` est signée avec des `NSEC` ; son serveur (`tld`, `{tld_ip}`) refuse
les transferts de zone. Depuis `m1`, parcourez la chaîne des `NSEC` à partir du sommet :
`dig +short @{tld_ip} {partner} NSEC`, puis le `NSEC` du nom qu'il désigne, et ainsi de suite jusqu'à
revenir au sommet. Notez chaque nom et les types qu'il porte.

Un seul nom, en dehors du sommet, porte un enregistrement `TXT` : il contient un mot de code.

**Questions.**

- le mot de code (le texte de ce `TXT`) : @@{{code_word:.+}}@@
- le nombre de noms de la chaîne des `NSEC`, sommet compris : @@{{names:[0-9]+}}@@
""").format(partner=PARTNER, tld_ip=ip('tld'))
            + hint(tr("""
**Indice 1.** La promenade est montrée pas à pas dans la section @@ref:nsec@@. Dans chaque réponse, le premier mot est
le **nom suivant**, le reste la liste des types du nom demandé. Le mot de code se lit dans la réponse
`TXT` du nom dont la liste contient ce type ; le nombre de noms est celui des `NSEC` que vous avez
demandés, celui de `{partner}` compris.
""").format(partner=PARTNER))
            + hint(tr("""
**Indice 2.**

- La chaîne est finie quand le nom suivant est de nouveau `{partner}.` : ne le comptez pas deux fois.
- Le sommet porte lui aussi un `TXT`, sans intérêt ici : cherchez l'autre nom.
- Une réponse vide : le nom est mal recopié, il n'existe pas. Demandez les noms complets, tels que la
  réponse précédente les écrit.
- Le mot de code est le texte entre guillemets, en entier.
""").format(partner=PARTNER), level=2)
            + hint(tr("""
**Indice 3.** Une boucle à taper sur `m1`, qui écrit une ligne par nom de la chaîne :

```
n={partner}.
while r=$(dig +short @{tld_ip} $n NSEC) && [ -n "$r" ]; do
    echo "$n -> $r"
    n=${{r%% *}}
    [ $n = {partner}. ] && break
done
```

Comptez les lignes. Puis, pour le nom qui a `TXT` dans sa liste et n'est pas le sommet :
`dig +short @{tld_ip} NOM TXT`.
""").format(partner=PARTNER, tld_ip=ip('tld')), level=3)
            + instructor(tr("""
**Réponses.** Le mot de code `{code}` (`dig +short @{tld_ip} {hidden} TXT`), et {count} noms :

```
{listing}
```
""").format(code=d.code_word, tld_ip=ip('tld'), hidden=f"{d.hidden_label}.{PARTNER}", count=len(chain),
            listing=_nsec_walk(d))),
            cheat_answers={"final": {"code_word": d.code_word, "names": str(len(chain))},
                           "solve_part3": {"code_word": d.code_word, "names": str(len(chain))}},
        )
        self.add_grade_element(title=no_tr("q_code_word"), max_grade=4, grade_part=part3,
                               grade=4 * int(_code(q_walk.get("code_word")) == d.code_word.lower()),
                               description=tr("le mot de code trouvé au bout de la chaîne NSEC"))
        self.add_grade_element(title=no_tr("q_names"), max_grade=2, grade_part=part3,
                               grade=2 * int((q_walk.get("names") or "").strip() == str(len(chain))),
                               description=tr("le nombre de noms de la chaîne NSEC"))

        # =====================================================================
        # Partie 4 — DANE et SSHFP
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — DANE et SSHFP"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Publier les SSHFP et le TLSA de {www}").format(www=WWW_SRV),
            hash="80a6b2974927c4da",
            description=tr("""
Section @@ref:dane@@. `{srv}` est une zone signée et dynamique servie par `tld` ; `{www}` → `{web_ip}`
est la machine `web`, qui sert HTTPS (nginx, port 443) et SSH. La clé `{key_dane}` permet d'y écrire
les `SSHFP` et `TLSA` (`nsupdate`, serveur `{tld_ip}`, zone `{srv}.`).

1. Les `SSHFP` de `{www}` : sur `web`, `ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub`
   (ou, depuis `m1`, `ssh-keyscan -D {web_ip}` en corrigeant le nom) ; publiez-les (TTL 300).
2. Le `TLSA 3 1 1` de `{tlsa}` : récupérez le certificat depuis `m1` (`openssl s_client`), calculez le
   hachage de sa clé publique, publiez l'enregistrement.
3. Depuis `m2` : `dig +dnssec {www} SSHFP` et `dig +dnssec {tlsa} TLSA` (drapeau `ad`), puis le
   contrôle DANE avec `openssl s_client -dane_tlsa_domain … -dane_tlsa_rrdata …`.
""").format(srv=SRV, www=WWW_SRV, web_ip=ip('web'), key_dane=KEY_DANE, tld_ip=ip('tld'), tlsa=TLSA_OWNER)
            + hint(tr("""
**Indice 1.** Les champs d'un `TLSA`, les commandes qui calculent le hachage, celles qui écrivent les `SSHFP` et le
contrôle par `openssl s_client` sont dans la section @@ref:dane@@ ; un dialogue `nsupdate`, dans la
section @@ref:ds@@ ; le secret de la clé TSIG, dans le tableau des valeurs de votre instance.
"""))
            + hint(tr("""
**Indice 2.**

- Ici la zone à modifier est `{srv}.` elle-même, pas celle du registre. `update failed: REFUSED` : autre
  zone, ou autre type que `SSHFP` et `TLSA`.
- `3 1 1` : le hachage de la **clé publique** au format DER, pas celui du certificat entier. Avec un
  mauvais hachage, `openssl s_client` répond `no matching DANE TLSA records`.
- Le `TLSA` se publie au nom `{tlsa}.`, pas à `{www}.` ; les `SSHFP` à `{www}.`, sans port.
- `ssh-keygen -r` écrit deux lignes par clé : `4 1` (SHA-1) et `4 2` (SHA-256). Il faut au moins la
  seconde. Un enregistrement faux à côté des bons se retire par `update delete`.
""").format(srv=SRV, www=WWW_SRV, tlsa=TLSA_OWNER), level=2)
            + hint(tr("""
**Indice 3.** Sur `web`, les lignes `SSHFP` et le hachage de la clé publique du certificat :

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub | sed 's/ IN / 300 /; s/^/update add /' > /tmp/fp
openssl s_client -connect {web_ip}:443 -servername {www} < /dev/null 2>/dev/null | openssl x509 > /tmp/www.pem
H=$(openssl x509 -in /tmp/www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r)
echo "update add {tlsa}. 300 TLSA 3 1 1 ${{H%% *}}" >> /tmp/fp
cat /tmp/fp
```

`cat` doit montrer trois lignes `update add`. Si elles sont bonnes, envoyez-les :

```
(printf '%s\\n' 'server {tld_ip}' 'zone {srv}.'; cat /tmp/fp; echo send) \\
  | nsupdate -y hmac-sha256:{key_dane}:{secret}
```
""").format(www=WWW_SRV, web_ip=ip('web'), tlsa=TLSA_OWNER, tld_ip=ip('tld'), srv=SRV,
                  key_dane=KEY_DANE, secret=d.dane_secret), level=3)
            + instructor(tr("""
**Solution.** Sur `web` (les `SSHFP` de la clé Ed25519, et le `TLSA` de la clé publique du
certificat) :

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub
openssl x509 -in {cert} -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

puis, avec les valeurs obtenues (le `TLSA` de ce projet est `{tlsa_rdata}`) :

```
nsupdate -y hmac-sha256:{key_dane}:{secret}
> server {tld_ip}
> zone {srv}.
> update add {www}. 300 SSHFP 4 1 <SHA-1>
> update add {www}. 300 SSHFP 4 2 <SHA-256>
> update add {tlsa}. 300 TLSA {tlsa_rdata}
> send
```

Évaluation : les `SSHFP` de `{www}`, validés (`ad`) par le résolveur de la sonde de `net2`,
correspondent tous aux clés d'hôte de `web` (au moins une empreinte SHA-256) ; `ssh` lancé depuis la
sonde de `net1` (`VerifyHostKeyDNS=yes`, `StrictHostKeyChecking=yes`, sans `known_hosts`) fait
confiance à la clé ; le `TLSA` validé est celui du certificat (ou un autre que le contrôle DANE
accepte) ; `openssl s_client -dane_…` depuis la sonde répond `Verification: OK`.
""").format(www=WWW_SRV, cert=WEB_CERT, tlsa_rdata=tlsa_rdata(d.web_cert_pem), key_dane=KEY_DANE,
            secret=d.dane_secret, tld_ip=ip('tld'), srv=SRV, tlsa=TLSA_OWNER)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("Le client ssh de m1"),
            hash="a0cc07f1da86ef8e",
            description=tr("""
Section @@ref:dane@@. On veut que `ssh {www}` sur `m1` fasse confiance à la clé de `web` grâce au DNS,
sans poser de question.

1. Sur `m1`, `ssh -v -o VerifyHostKeyDNS=yes {www}` : que dit-il des empreintes ? Pourquoi ?
2. Faites de `isp` (`{isp_ip}`, un résolveur validant) le résolveur de `m1`, avec `options trust-ad`
   dans `/etc/resolv.conf`, et écrivez `VerifyHostKeyDNS yes` dans `{ssh_conf}`.
3. `ssh -v {www}` : `found … secure fingerprints in DNS`, `matching host key fingerprint found in DNS`,
   puis la demande d'authentification (vous n'avez pas de compte sur `web` : `Ctrl-C`).
""").format(www=WWW_SRV, isp_ip=ip('isp'), ssh_conf=SSH_DNS_CONF)
            + hint(tr("""
**Indice 1.** Les deux conditions pour qu'une empreinte soit « sûre » sont à la fin de la section @@ref:dane@@ ; ce
que fait la glibc du drapeau `ad`, à la fin de la section @@ref:chain@@.
"""))
            + hint(tr("""
**Indice 2.**

- `found … insecure fingerprints in DNS` : l'une des deux conditions manque. `dig {www} SSHFP` sans `ad` :
  c'est le résolveur ; avec `ad` : c'est `options trust-ad`.
- Aucune ligne `fingerprints in DNS` : `VerifyHostKeyDNS` n'est pas lu (le fichier doit finir par
  `.conf`), ou les `SSHFP` ne sont pas encore publiés.
- `/etc/resolv.conf` : une seule ligne `nameserver`. Avec deux, l'ancien résolveur peut encore répondre.
""").format(www=WWW_SRV), level=2)
            + hint(tr("""
**Indice 3.** Sur `m1`, `/etc/resolv.conf` en entier :

```
nameserver {isp_ip}
options trust-ad
```

et dans `{ssh_conf}` :

```
VerifyHostKeyDNS yes
```
""").format(isp_ip=ip('isp'), ssh_conf=SSH_DNS_CONF), level=3)
            + instructor(tr("""
**Solution.** Avant : `found 2 insecure fingerprints in DNS` (le résolveur du site ne valide pas, ou
la glibc a effacé `ad`) puis la question habituelle. Sur `m1`, `/etc/resolv.conf` :

```
nameserver {isp_ip}
options trust-ad
```

et `{ssh_conf}` : `VerifyHostKeyDNS yes`. Évaluation : `ssh -v -o BatchMode=yes` lancé sur `m1`, avec
sa propre configuration et sans `known_hosts`, trouve des empreintes **sûres** qui correspondent à la
clé de `web`.
""").format(isp_ip=ip('isp'), ssh_conf=SSH_DNS_CONF)),
        )
        self.add_grade_element(title=no_tr("sshfp_published"), max_grade=3, grade_part=part4, grade=3 * int(sshfp_ok),
                               description=tr("les SSHFP de {www}, validés, correspondent aux clés de web").format(
                                   www=WWW_SRV))
        self.add_grade_element(title=no_tr("sshfp_trusted"), max_grade=3, grade_part=part4,
                               grade=3 * int(ssh_trusted),
                               description=tr("ssh fait confiance à la clé de web grâce aux SSHFP (sonde de net1)"))
        self.add_grade_element(title=no_tr("tlsa_published"), max_grade=3, grade_part=part4, grade=3 * int(tlsa_ok),
                               description=tr("le TLSA de {tlsa}, validé, correspond au certificat de web").format(
                                   tlsa=TLSA_OWNER))
        self.add_grade_element(title=no_tr("dane_verified"), max_grade=3, grade_part=part4, grade=3 * int(dane_ok),
                               description=tr("openssl s_client vérifie le serveur HTTPS de web par DANE"))
        self.add_grade_element(title=no_tr("client_m1"), max_grade=4, grade_part=part4, grade=4 * int(client_m1),
                               description=tr("sur m1, ssh {www} fait confiance à la clé par le DNS (sa configuration)").format(
                                   www=WWW_SRV))

        # =====================================================================
        # Partie 5 — Dépannage
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Dépannage d'une zone signée et d'un résolveur"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Réparer {oldsite} et oldres").format(oldsite=OLDSITE),
            hash="2eddc37e03fe6893",
            description=tr("""
Sections @@ref:manual@@ et @@ref:diagnosis@@. Une ancienne agence a laissé deux machines en panne.

**`legacy`** (`{legacy_ip}`) sert `{oldsite}`, une zone **signée à la main** : `{signed}`, produit par
`dnssec-signzone` à partir de `{source}` et de la clé de `{keys}`, et délégué par le registre avec son
`DS`. Il doit servir :

| nom | type | valeur |
|-----|------|--------|
| `{oldsite}` | NS | `ns.{oldsite}.` |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

et la zone doit **valider** : `www.{oldsite}` avec `ad` depuis n'importe quel résolveur validant.

**`oldres`** (`{oldres_ip}`) est le résolveur unbound de l'agence (`net1` et `net2` peuvent
l'interroger). Il doit **valider** avec l'ancre de la racine privée : `www.{partner}` avec `ad`,
`www.{bogus}` en `SERVFAIL`, et `www.{oldsite}` avec `ad`.

Il y a **deux pannes** : une du côté de la zone (sur `legacy`, ou dans ce que publie le registre : la
clé `{key}` permet de le corriger), une du côté de `oldres`. Trouvez-les et corrigez-les.

Pistes : depuis `m2`, `dig @{oldres_ip} …` avec et sans `+cd`, et
`delv -a /shared/root-anchor.bind +cdflag +vtrace www.{oldsite}` (par `isp`) ; `dig +norecurse @{tld_ip} {oldsite} DS` ;
`dig +dnssec @{legacy_ip} {oldsite} DNSKEY` et `… SOA` ; sur `oldres`, `journalctl -u unbound`,
`unbound-checkconf` et les fichiers de `/etc/unbound/unbound.conf.d/`.
""").format(legacy_ip=ip('legacy'), oldsite=OLDSITE, signed=OLDSITE_SIGNED, source=OLDSITE_FILE,
            keys=LEGACY_KEY_DIR, www=d.oldsite_www, mail=d.oldsite_mail, oldres_ip=ip('oldres'), partner=PARTNER,
            bogus=BOGUS, key=KEY_OLDSITE, tld_ip=ip('tld'))
            + hint(tr("""
**Indice 1.** La méthode, du symptôme au maillon fautif, et les pannes classiques sont dans la section
@@ref:diagnosis@@, la commande qui re-signe une zone dans la section @@ref:manual@@, les options
oubliées qui masquent la validation dans la section @@ref:validation@@.
"""))
            + hint(tr("""
**Indice 2.** Séparez les deux pannes : la zone se teste depuis `m2` par `isp`, sans passer par `oldres`.

- **La zone**, trois contrôles : `dig @{legacy_ip} {oldsite} DNSKEY` ne renvoie rien, les clés manquent
  dans le fichier signé ; `dig +dnssec @{legacy_ip} {oldsite} SOA` donne une expiration (la première des
  deux dates du `RRSIG`) déjà passée, il faut re-signer ; sinon, comparez le key tag du `DS`
  (`dig +norecurse @{tld_ip} {oldsite} DS`) à celui de la clé.
- **Le résolveur**, avec deux noms du registre : `dig @{oldres_ip} www.{partner}` en `SERVFAIL`, c'est
  l'ancre ; `www.{bogus}` servi au lieu de `SERVFAIL`, c'est une option qui affaiblit la validation : sans
  `ad` sur `www.{partner}`, `domain-insecure` ; avec `ad`, `val-permissive-mode`.
- Après une correction, un résolveur garde l'échec en cache une minute ou deux, et un `DS` faux cinq
  minutes (son TTL) : attendez, ou redémarrez unbound sur `oldres`.
""").format(oldsite=OLDSITE, legacy_ip=ip('legacy'), tld_ip=ip('tld'), oldres_ip=ip('oldres'),
                  partner=PARTNER, bogus=BOGUS), level=2)
            + hint(tr("""
**Indice 3.** Ces commandes remettent tout en ordre, quelles que soient les pannes. Sur `legacy`, re-signer, puis
publier le `DS` de la clé qui a signé :

```
cd {zone_dir}
dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name}
rndc reload {oldsite}
DS=$(dnssec-dsfromkey -2 {keys}/K{oldsite}.+013+*.key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' "update add {oldsite}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

Sur `oldres`, l'ancre de la racine, et les options oubliées retirées :

```
cp /shared/root-anchor.key {anchor}
sed -i '/domain-insecure/d; /val-permissive-mode/d' {dropin}
unbound-checkconf
systemctl restart unbound
```
""").format(zone_dir=ZONE_DIR, keys=LEGACY_KEY_DIR, oldsite=OLDSITE,
                  signed_name=OLDSITE_SIGNED.rsplit('/', 1)[1], source_name=OLDSITE_FILE.rsplit('/',
                  1)[1], tld_ip=ip('tld'), tld=TLD, key=KEY_OLDSITE, secret=d.oldsite_secret,
                  anchor=ANCHOR_FILE, dropin=OLDRES_DROPIN), level=3)
            + instructor(
                tr("""
**Solution.** Les pannes de ce projet :

""")
                + {
                    'ds_mismatch': tr("- `ds_mismatch` : le registre publie pour `{oldsite}` le `DS` d'une autre clé "
                                      "(tag {other}) alors que la zone est signée avec la clé {tag} : la chaîne est "
                                      "cassée, la zone est *bogus*. Publier le bon `DS` avec la clé `{key}`.").format(
                                          oldsite=OLDSITE, other=d.tag('other'), tag=d.tag('oldsite'), key=KEY_OLDSITE),
                    'expired_sigs': tr("- `expired_sigs` : la zone a été signée avec des signatures déjà expirées "
                                       "(`dnssec-signzone -P -s … -e …` dans le passé) ; `dig +dnssec @{legacy} "
                                       "{oldsite} SOA` montre une expiration passée. Re-signer.").format(
                                           legacy=ip('legacy'), oldsite=OLDSITE),
                    'missing_dnskey': tr("- `missing_dnskey` : les `DNSKEY` et leur `RRSIG` ont été retirées du "
                                         "fichier signé ; `dig @{legacy} {oldsite} DNSKEY` ne renvoie rien. Re-signer "
                                         "avec `-S`, qui les remet.").format(legacy=ip('legacy'), oldsite=OLDSITE),
                }[d.zone_fault]
                + no_tr("\n")
                + {
                    'stale_anchor': tr("- `stale_anchor` : l'ancre de `oldres` ({anchor}) est une autre clé (tag "
                                       "{stale}) que celle de la racine ({root}) : tout est *bogus*, même "
                                       "`www.{partner}`. Remettre l'ancre de `/shared/root-anchor.key`.").format(
                                           anchor=ANCHOR_FILE, stale=d.tag('stale'), root=root_tag, partner=PARTNER),
                    'domain_insecure': tr("- `domain_insecure` : `domain-insecure: \"{tld}\"` dans `{dropin}` : rien "
                                          "sous `{tld}.` n'est validé (pas de `ad`, `www.{bogus}` servi). Retirer la "
                                          "ligne.").format(tld=TLD, dropin=OLDRES_DROPIN, bogus=BOGUS),
                    'permissive': tr("- `permissive` : `val-permissive-mode: yes` dans `{dropin}` : les réponses "
                                     "*bogus* sont servies sans `ad` au lieu de `SERVFAIL`. Retirer la "
                                     "ligne.").format(dropin=OLDRES_DROPIN),
                }[d.resolver_fault]
                + no_tr("\n")
                + tr("""
Une réparation complète, quelles que soient les pannes : sur `legacy`, re-signer la zone et la
recharger ; publier chez le registre le `DS` de la clé de `{keys}` ; sur `oldres`, l'ancre de la
racine, aucun reste, et redémarrer unbound :

```
cd {zone_dir} && dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name} && rndc reload {oldsite}
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' 'update add {oldsite}. 300 DS {ds}' send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

Sur `oldres` : `cp /shared/root-anchor.key {anchor}`, retirer la ligne fautive de `{dropin}`,
`unbound-checkconf && systemctl restart unbound`. Évaluation : `www.{oldsite}` validé par le résolveur
de la sonde de `net2` ; par `oldres`, `www.{partner}` avec `ad` **et** `www.{bogus}` en `SERVFAIL` ;
puis `www.{oldsite}` avec `ad` par `oldres`.

La zone signée par BIND (`dnssec-policy`, avec `file "{source}"` et `key-directory "{keys}"`) est acceptée
aussi, à condition de supprimer d'abord l'ancien `{signed}`, que BIND refuse de relire : son journal dit
`loading from master file … failed: not implemented`, puis `not loaded due to errors`.
""").format(keys=LEGACY_KEY_DIR, zone_dir=ZONE_DIR, oldsite=OLDSITE, signed_name=OLDSITE_SIGNED.rsplit('/', 1)[1],
            source_name=OLDSITE_FILE.rsplit('/', 1)[1], tld_ip=ip('tld'), tld=TLD, ds=d.ds('oldsite', OLDSITE),
            key=KEY_OLDSITE, secret=d.oldsite_secret, anchor=ANCHOR_FILE, dropin=OLDRES_DROPIN, partner=PARTNER,
            bogus=BOGUS, source=OLDSITE_FILE, signed=OLDSITE_SIGNED)),
        )
        self.add_grade_element(title=no_tr("oldsite_secure"), max_grade=5, grade_part=part5, grade=5 * int(oldsite_ok),
                               description=tr("www.{oldsite} est validé (ad) par un résolveur de net2").format(
                                   oldsite=OLDSITE))
        self.add_grade_element(title=no_tr("oldres_validates"), max_grade=5, grade_part=part5,
                               grade=5 * int(oldres_validates),
                               description=tr("oldres valide : www.{partner} avec ad, www.{bogus} en SERVFAIL").format(
                                   partner=PARTNER, bogus=BOGUS))
        self.add_grade_element(title=no_tr("oldres_oldsite"), max_grade=3, grade_part=part5,
                               grade=3 * int(oldres_oldsite),
                               description=tr("oldres valide www.{oldsite}").format(oldsite=OLDSITE))

        # =====================================================================
        # Bonus — un roulement de clé
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Un roulement de clé"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Changer la clé de {roll}").format(roll=ROLL),
            hash="4134fbfca9d8fed9",
            description=tr("""
Section @@ref:rollover@@. `ns6` (`{ns6_ip}`) sert `{roll}`, signée par BIND avec la politique
`{policy}` (des délais de quelques secondes : voir `{named_local}`) ; le registre publie le `DS` de sa
clé actuelle. La clé `{key_roll}` permet de modifier ce `DS`.

1. `rndc dnssec -status {roll}` : notez le key tag de la clé.
2. Demandez un roulement : `rndc dnssec -rollover -key TAG {roll}`. Suivez `rndc dnssec -status {roll}`
   (environ 80 s) jusqu'à ce que la `dnskey` de la nouvelle clé soit `omnipresent` et son `ds`
   `rumoured`.
3. Remplacez le `DS` chez le registre (`dnssec-dsfromkey -2` sur la nouvelle clé de `{key_dir}` ;
   `nsupdate` : retirez l'ancien, ajoutez le nouveau), puis :
   `rndc dnssec -checkds -key NOUVELLE published {roll}` et
   `rndc dnssec -checkds -key ANCIENNE withdrawn {roll}`.
4. Depuis `m2`, `dig www.{roll}` garde son `ad` tout du long.
""").format(ns6_ip=ip('ns6'), roll=ROLL, policy=POLICY_FAST, named_local=NAMED_LOCAL, key_roll=KEY_ROLL,
            key_dir=KEY_DIR)
            + hint(tr("""
**Indice 1.** Les étapes du changement d'une CSK, avec les états que montre `rndc dnssec -status`, sont dans la section
@@ref:rollover@@, au point « CSK avec `dnssec-policy` » ; le calcul d'un `DS` et son envoi, dans la
section @@ref:ds@@.
"""))
            + hint(tr("""
**Indice 2.**

- Ne remplacez pas le `DS` tout de suite : tant que la `dnskey` de la nouvelle clé est `rumoured`, des
  caches peuvent ne connaître que l'ancienne. Relancez `rndc dnssec -status {roll}` toutes les dix
  secondes.
- La nouvelle clé est celle dont l'état `goal` est `omnipresent` ; l'ancienne a `goal: hidden`.
- Dans le nom du fichier, le key tag a toujours cinq chiffres (`K{roll}.+013+00712.key` pour la clé 712) ;
  `-key` prend le nombre tel que `-status` le montre.
- Retirez l'ancien `DS` et ajoutez le nouveau dans le **même** envoi : la zone garde toujours un `DS`.
""").format(roll=ROLL), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns6`, la clé de départ est {tag} :

```
rndc dnssec -rollover -key {tag} {roll}
```

Attendez (environ 80 s) que `rndc dnssec -status {roll}` montre `dnskey: omnipresent` et `ds: rumoured`
pour la nouvelle clé. Puis, en remplaçant `NOUVELLE` par son key tag :

```
NEW=NOUVELLE
DS=$(dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+$(printf %05d $NEW).key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' "update add {roll}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key $NEW published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```
""").format(tag=roll_tag, roll=ROLL, key_dir=KEY_DIR, tld_ip=ip('tld'), tld=TLD, key_roll=KEY_ROLL,
                  secret=d.roll_secret), level=3)
            + instructor(tr("""
**Solution.** La clé de départ est {tag}. Sur `ns6` :

```
rndc dnssec -rollover -key {tag} {roll}
rndc dnssec -status {roll}          # jusqu'à « dnskey: omnipresent » pour la nouvelle clé NOUVELLE
dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+NOUVELLE.key      # cinq chiffres : 00712 pour la clé 712
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' \\
  'update add {roll}. 300 DS <le DS de la nouvelle clé>' send | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key NOUVELLE published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```

Évaluation : l'ensemble des `DNSKEY` de `{roll}` est signé par une clé autre que {tag} ; le `DS`
publié par le registre correspond à une nouvelle clé servie par `ns6` et plus à {tag} ; `www.{roll}` =
`{www}` reste validé par le résolveur de la sonde de `net2`, et BIND a noté la publication du nouveau
`DS` (`DSPublish:` dans le fichier `.state` de la nouvelle clé).
""").format(tag=roll_tag, roll=ROLL, key_dir=KEY_DIR, tld_ip=ip('tld'), tld=TLD, key_roll=KEY_ROLL,
            secret=d.roll_secret, www=d.roll_www)),
        )
        self.add_grade_element(title=no_tr("rolled"), max_grade=2, grade_part=bonus, bonus=True, grade=2 * int(rolled),
                               description=tr("une nouvelle clé signe les DNSKEY de {roll}").format(roll=ROLL))
        self.add_grade_element(title=no_tr("ds_swapped"), max_grade=3, grade_part=bonus, bonus=True,
                               grade=3 * int(ds_swapped),
                               description=tr("le registre publie le DS de la nouvelle clé, et non plus celui de "
                                              "l'ancienne"))
        self.add_grade_element(title=no_tr("still_validated"), max_grade=3, grade_part=bonus, bonus=True,
                               grade=3 * int(still_validated),
                               description=tr("BIND sait que le DS a changé, et www.{roll} reste validé").format(roll=ROLL))


_TRANSLATIONS = {'en': {
    "DNS 3 : DNSSEC — validation, signature, NSEC3, DANE et SSHFP": "DNS 3: DNSSEC — validation, signing, NSEC3, DANE and SSHFP",
    "\n**Sommaire**\n": """
**Contents**
""",
    "Pourquoi DNSSEC": "Why DNSSEC",
    """
Le DNS classique ne prouve rien : un résolveur accepte la première réponse qui porte le bon
identifiant de requête (16 bits) et revient sur le bon port. Un attaquant qui répond plus vite que le
vrai serveur (**usurpation**, *spoofing*) fait accepter une fausse adresse ; si la réponse forgée entre
dans le cache d'un résolveur, tous ses clients la reçoivent pendant son TTL (**empoisonnement de
cache** ; l'attaque de Kaminsky, en 2008, le rendait possible en quelques secondes). Le tirage au sort
du port source rend l'attaque plus difficile, pas impossible.

**DNSSEC** (RFC 4033 à 4035) fait **signer** les données par le gestionnaire de chaque zone ; un
résolveur **validant** vérifie les signatures avant de répondre. DNSSEC apporte :

- l'**authenticité** des données (elles viennent bien du gestionnaire de la zone) et leur
  **intégrité** (personne ne les a modifiées en route, ni dans un cache) ;
- la **preuve de non-existence** : un `NXDOMAIN` est signé lui aussi.

DNSSEC n'apporte **pas** la confidentialité : questions et réponses circulent en clair, signatures
comprises (le chiffrement entre un client et son résolveur, DoT et DoH, est le sujet du TP DNS 4). Les
signatures sont calculées une fois, à la source ; secondaires et caches les transmettent telles
quelles.
""": """
Classic DNS proves nothing: a resolver accepts the first answer that carries the right query
identifier (16 bits) and comes back on the right port. An attacker who answers faster than the real
server (**spoofing**) gets a false address accepted; if the forged answer enters the cache of a
resolver, all its clients receive it for its TTL (**cache poisoning**; the Kaminsky attack, in 2008,
made it possible in a few seconds). Drawing the source port at random makes the attack harder, not
impossible.

**DNSSEC** (RFC 4033 to 4035) has the data **signed** by the manager of each zone; a **validating**
resolver checks the signatures before answering. DNSSEC brings:

- the **authenticity** of the data (it really comes from the manager of the zone) and its
  **integrity** (nobody changed it on the way, nor in a cache);
- the **proof of non-existence**: an `NXDOMAIN` is signed too.

DNSSEC does **not** bring confidentiality: questions and answers travel in clear text, signatures
included (the encryption between a client and its resolver, DoT and DoH, is the subject of the DNS 4
lab). The signatures are computed once, at the source; secondaries and caches pass them on as they
are.
""",
    "Les enregistrements de DNSSEC": "The DNSSEC records",
    """
- **`DNSKEY`** : une clé publique de la zone, à son sommet (*apex*). `257 3 13 <clé en base64>` :
  les **drapeaux** (`256` : clé de signature de zone ; `257` : le bit **SEP** en plus, clé de
  signature de clés), le protocole (toujours `3`), l'**algorithme** (`8` = RSASHA256, `13` =
  ECDSAP256SHA256, le choix par défaut aujourd'hui, `15` = ED25519). Chaque clé a un **key tag**
  (*key id*) : une somme de contrôle de 16 bits qui sert à la désigner ;
  `dig +multi example.org DNSKEY` l'écrit en commentaire : `; KSK; alg = ECDSAP256SHA256 ; key id = NNNNN`.
- **KSK** (*key-signing key*) : signe l'ensemble des `DNSKEY` de la zone, c'est elle que désigne le
  parent ; **ZSK** (*zone-signing key*) : signe tout le reste. Une **CSK** (*combined signing key*)
  fait les deux : c'est ce que crée BIND par défaut.
- **`RRSIG`** : la signature d'un **RRset** (tous les enregistrements d'un même nom et d'un même
  type) :

        www.example.org. 300 IN RRSIG A 13 3 300 20270115000000 20261216000000 NNNNN example.org. <signature>

  le type couvert (`A`), l'algorithme, le nombre de labels du nom (`3`), le TTL d'origine, la date
  d'**expiration** puis celle de **début de validité** (UTC, `AAAAMMJJhhmmss`), le key tag de la clé
  qui a signé, le nom du signataire (la zone) et la signature.
- **`DS`** (*delegation signer*) : publié par la zone **parente**, à côté des `NS` de la délégation :
  `example.org. IN DS NNNNN 13 2 <empreinte>` : le key tag et l'algorithme de la KSK de l'enfant, le
  type d'empreinte (`2` = SHA-256) et l'empreinte (un hachage du nom de la zone et de sa `DNSKEY`).
  C'est le seul enregistrement DNSSEC que l'enfant confie à son parent.
- **`NSEC`**, **`NSEC3`** (et `NSEC3PARAM`) : la preuve qu'un nom ou un type n'existe pas (section
  @@ref:nsec@@).
- **`CDS`** / **`CDNSKEY`** : publiés par l'enfant à son sommet, ils disent quel `DS` il souhaite chez
  son parent (RFC 7344, 8078) ; un registre peut les relever lui-même. BIND garde aussi au sommet un
  enregistrement privé de type **`TYPE65534`** qui note l'avancement de ses signatures (à laisser).

Les réponses signées sont grosses : elles reposent sur EDNS (des messages UDP de plus de 512 octets)
et sur le repli en TCP.
""": """
- **`DNSKEY`**: a public key of the zone, at its top (*apex*). `257 3 13 <base64 key>`: the
  **flags** (`256`: zone-signing key; `257`: the **SEP** bit on top, key-signing key), the protocol
  (always `3`), the **algorithm** (`8` = RSASHA256, `13` = ECDSAP256SHA256, the default choice
  today, `15` = ED25519). Each key has a **key tag** (*key id*): a 16-bit checksum used to name it;
  `dig +multi example.org DNSKEY` writes it as a comment: `; KSK; alg = ECDSAP256SHA256 ; key id = NNNNN`.
- **KSK** (*key-signing key*): signs the set of `DNSKEY` records of the zone, it is the one the
  parent points to; **ZSK** (*zone-signing key*): signs everything else. A **CSK** (*combined signing
  key*) does both: that is what BIND creates by default.
- **`RRSIG`**: the signature of an **RRset** (all the records of the same name and the same
  type):

        www.example.org. 300 IN RRSIG A 13 3 300 20270115000000 20261216000000 NNNNN example.org. <signature>

  the type covered (`A`), the algorithm, the number of labels of the name (`3`), the original TTL,
  the **expiration** date then the **inception** date (UTC, `YYYYMMDDhhmmss`), the key tag of the
  key that signed, the name of the signer (the zone) and the signature.
- **`DS`** (*delegation signer*): published by the **parent** zone, next to the `NS` of the
  delegation: `example.org. IN DS NNNNN 13 2 <digest>`: the key tag and the algorithm of the child's
  KSK, the digest type (`2` = SHA-256) and the digest (a hash of the name of the zone and of its
  `DNSKEY`). It is the only DNSSEC record the child entrusts to its parent.
- **`NSEC`**, **`NSEC3`** (and `NSEC3PARAM`): the proof that a name or a type does not exist (section
  @@ref:nsec@@).
- **`CDS`** / **`CDNSKEY`**: published by the child at its apex, they say which `DS` it wants at its
  parent (RFC 7344, 8078); a registry may pick them up by itself. BIND also keeps at the apex a
  private record of type **`TYPE65534`** that tracks the progress of its signing (leave it alone).

Signed answers are big: they rely on EDNS (UDP messages over 512 bytes) and on the fallback to
TCP.
""",
    "La chaîne de confiance": "The chain of trust",
    """
Un résolveur validant part d'une **ancre de confiance** (*trust anchor*) : la clé (ou le `DS`) de la
racine, installée dans sa configuration. Puis, à chaque délégation :

1. la `DNSKEY` de la racine, reconnue grâce à l'ancre, vérifie le `RRSIG` du `DS` de `org.` ;
2. ce `DS` désigne la KSK de `org.`, qui vérifie l'ensemble des `DNSKEY` de `org.` ;
3. ces clés vérifient le `DS` de `example.org` publié par `org.` ;
4. et ainsi de suite jusqu'au `RRSIG` de la réponse.

Le résultat de la validation :

- **secure** : la chaîne est complète, la réponse porte le drapeau **`ad`** (*authenticated data*) ;
- **insecure** : à une délégation, le parent prouve (par un `NSEC` signé) qu'il n'y a **pas** de
  `DS` : la zone n'est pas signée, la réponse est servie normalement, **sans `ad`** ;
- **bogus** : la chaîne est cassée (signature fausse ou expirée, `DS` qui ne correspond à aucune
  `DNSKEY`, zone non signée alors que le parent publie un `DS`, `DNSKEY` absentes…) : le résolveur
  répond **`SERVFAIL`**.

Les bits de l'en-tête : **DO** (EDNS, *DNSSEC OK*) : le client veut les enregistrements DNSSEC
(`dig +dnssec`) ; **AD** : posé par un résolveur validant dans une réponse *secure* (`dig` le demande
par défaut) ; **CD** (*checking disabled*) : le client demande au résolveur de ne pas valider
(`dig +cd`), on voit alors les données d'une réponse *bogus*. Le drapeau `ad` ne vaut que si le chemin
entre le client et son résolveur est sûr (la même machine, un réseau de confiance) : c'est pourquoi la
glibc l'efface, sauf avec `options trust-ad` dans `/etc/resolv.conf` (section @@ref:dane@@).
""": """
A validating resolver starts from a **trust anchor**: the key (or the `DS`) of the root, installed in
its configuration. Then, at each delegation:

1. the `DNSKEY` of the root, recognised thanks to the anchor, checks the `RRSIG` of the `DS` of `org.`;
2. this `DS` points to the KSK of `org.`, which checks the set of `DNSKEY` records of `org.`;
3. these keys check the `DS` of `example.org` published by `org.`;
4. and so on down to the `RRSIG` of the answer.

The outcome of the validation:

- **secure**: the chain is complete, the answer carries the **`ad`** flag (*authenticated data*);
- **insecure**: at a delegation, the parent proves (with a signed `NSEC`) that there is **no** `DS`:
  the zone is not signed, the answer is served normally, **without `ad`**;
- **bogus**: the chain is broken (a wrong or expired signature, a `DS` that matches no `DNSKEY`, an
  unsigned zone whereas the parent publishes a `DS`, missing `DNSKEY` records…): the resolver answers
  **`SERVFAIL`**.

The header bits: **DO** (EDNS, *DNSSEC OK*): the client wants the DNSSEC records (`dig +dnssec`);
**AD**: set by a validating resolver in a *secure* answer (`dig` asks for it by default); **CD**
(*checking disabled*): the client asks the resolver not to validate (`dig +cd`), and then sees the
data of a *bogus* answer. The `ad` flag is only worth something if the path between the client and
its resolver is safe (the same machine, a trusted network): that is why glibc clears it, except with
`options trust-ad` in `/etc/resolv.conf` (section @@ref:dane@@).
""",
    "Valider avec unbound": "Validating with unbound",
    """
unbound valide dès qu'il connaît une ancre (son `module-config` par défaut est
`"validator iterator"`). Dans la clause `server:` :

```
server:
    trust-anchor-file: "/etc/unbound/root-anchor.key"   # la DNSKEY (ou le DS) de la racine
    val-log-level: 2                                     # journaliser chaque échec de validation
```

- `trust-anchor-file:` : un fichier au format d'une zone (`. 3600 IN DNSKEY 257 3 13 …`), lu au
  démarrage **après** qu'unbound a quitté les droits de root : il doit être lisible par l'utilisateur
  `unbound` (installez-le dans `/etc/unbound/` en mode 644, pas dans `/root`). `trust-anchor:` donne
  la même ligne directement dans la configuration ; `auto-trust-anchor-file:` désigne un fichier
  qu'unbound **met à jour** lui-même quand la racine change de KSK (RFC 5011 : il doit pouvoir
  l'écrire) — c'est ce que fait Debian pour la vraie racine
  (`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`, avec `unbound-anchor`).
- `val-log-level: 2` : une ligne par échec dans le journal (`journalctl -u unbound`) :
  `validation failure <www.example.org. A IN>:` suivie de la raison.
- `domain-insecure: "example.org"` : ne pas valider sous ce nom (une zone cassée qu'on tolère pour un
  temps, une zone interne). Oublié dans une configuration, il désactive DNSSEC pour tout un domaine.
- `val-permissive-mode: yes` : valider, mais servir quand même les réponses *bogus* (sans `ad`) au
  lieu de `SERVFAIL`. Pour un essai, jamais en production.
- `unbound-checkconf -o OPTION` affiche la valeur retenue d'une option ;
  `unbound-control flush_zone NOM` et `unbound-control flush_bogus` vident le cache (une réponse
  *bogus* y reste `val-bogus-ttl`, 60 s par défaut).

Côté client : `dig +dnssec +multi NOM` (les `RRSIG`, le drapeau `ad`), `dig +cd NOM` (les données,
même *bogus*), et **`delv`**, qui refait la validation lui-même à partir d'une ancre au format de BIND
(`trust-anchors { "." static-key 257 3 13 "…"; };`) : `delv @192.0.2.53 -a FICHIER www.example.org`
répond `; fully validated`, `; unsigned answer` (zone non signée), ou dit pourquoi la validation
échoue. `+vtrace` détaille chaque étape, et `+cdflag` est nécessaire quand le résolveur interrogé
valide lui-même (sinon il répond `SERVFAIL`, et `delv` ne dit que `resolution failed: failure`).
""": """
unbound validates as soon as it knows an anchor (its default `module-config` is
`"validator iterator"`). In the `server:` clause:

```
server:
    trust-anchor-file: "/etc/unbound/root-anchor.key"   # the DNSKEY (or the DS) of the root
    val-log-level: 2                                     # log every validation failure
```

- `trust-anchor-file:`: a file in the format of a zone (`. 3600 IN DNSKEY 257 3 13 …`), read at start
  **after** unbound has given up the rights of root: it must be readable by the user `unbound`
  (install it in `/etc/unbound/` with mode 644, not in `/root`). `trust-anchor:` gives the same line
  directly in the configuration; `auto-trust-anchor-file:` names a file that unbound **updates**
  itself when the root changes its KSK (RFC 5011: it must be able to write it) — that is what Debian
  does for the real root (`/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf`, with
  `unbound-anchor`).
- `val-log-level: 2`: one line per failure in the journal (`journalctl -u unbound`):
  `validation failure <www.example.org. A IN>:` followed by the reason.
- `domain-insecure: "example.org"`: do not validate under this name (a broken zone tolerated for a
  while, an internal zone). Forgotten in a configuration, it disables DNSSEC for a whole domain.
- `val-permissive-mode: yes`: validate, but serve the *bogus* answers anyway (without `ad`) instead of
  `SERVFAIL`. For a test, never in production.
- `unbound-checkconf -o OPTION` prints the value an option takes;
  `unbound-control flush_zone NAME` and `unbound-control flush_bogus` empty the cache (a *bogus*
  answer stays there for `val-bogus-ttl`, 60 s by default).

On the client side: `dig +dnssec +multi NAME` (the `RRSIG` records, the `ad` flag), `dig +cd NAME`
(the data, even *bogus*), and **`delv`**, which does the validation itself from an anchor in BIND's
format (`trust-anchors { "." static-key 257 3 13 "…"; };`): `delv @192.0.2.53 -a FILE www.example.org`
answers `; fully validated`, `; unsigned answer` (unsigned zone), or says why the validation fails.
`+vtrace` details each step, and `+cdflag` is needed when the resolver asked validates itself (otherwise
it answers `SERVFAIL`, and `delv` only says `resolution failed: failure`).
""",
    "Signer une zone avec BIND 9.20": "Signing a zone with BIND 9.20",
    """
BIND signe et **re-signe tout seul** une zone à laquelle on donne une politique (`dnssec-policy`) :

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    dnssec-policy default;
};
```

- La politique `default` : une seule CSK ECDSAP256SHA256 sans fin de vie, des `NSEC`, des signatures
  valables deux semaines et renouvelées avant. Une politique à soi se déclare au premier niveau de la
  configuration (hors du bloc `options`), puis la zone la désigne par son nom
  (`dnssec-policy "standard";`) :

        dnssec-policy "standard" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            nsec3param iterations 0 optout no salt-length 0;
        };

- La signature est **inline** (`inline-signing yes`, la valeur par défaut avec une politique) : votre
  fichier de zone reste tel que vous l'avez écrit, BIND tient à côté la version signée
  (`db.example.org.signed` et son journal) ; le répertoire doit être modifiable par `bind`
  (`/var/lib/bind`). Une zone dynamique (`nsupdate`) est signée de la même façon.
- Les clés sont créées dans le `key-directory`, par défaut le `directory` des options
  (`/var/cache/bind` sous Debian) : `Kexample.org.+013+NNNNN.key` (la `DNSKEY`), `.private` (la clé
  privée, mode 600) et `.state` (l'état de la clé pour le gestionnaire de clés). Ne les modifiez pas à
  la main.
- Après une modification : `named-checkconf`, `rndc reconfig` (ou `systemctl restart named`), puis
  `rndc dnssec -status example.org` : la politique, chaque clé (rôle, `published`, `key signing`,
  `zone signing`) et ses états (`goal`, `dnskey`, `ds`, `zone rrsig`, `key rrsig`), qui passent par
  `hidden`, `rumoured`, `omnipresent` et `unretentive`.
- Vérification : `dig +dnssec @SERVEUR example.org DNSKEY` (drapeau `aa`, la clé `257`) et
  `dig +dnssec @SERVEUR www.example.org` (un `RRSIG` à côté de chaque réponse).

BIND attend avant d'annoncer que le `DS` peut être publié : que la nouvelle `DNSKEY` et les signatures
aient eu le temps d'atteindre tous les caches. Pour une zone qu'on vient de signer, c'est `max-zone-ttl`
plus `zone-propagation-delay`, un peu plus de 24 heures avec la politique `default` (la date
`SyncPublish` du fichier `.key`, avant laquelle il n'y a pas de `CDS`) ; pour une clé suivante, environ
deux heures. Dans une maquette où aucun cache ne connaît encore la zone, on peut publier le `DS` sans
attendre.
""": """
BIND signs and **re-signs by itself** a zone that is given a policy (`dnssec-policy`):

```
zone "example.org" {
    type primary;
    file "/var/lib/bind/db.example.org";
    dnssec-policy default;
};
```

- The `default` policy: a single ECDSAP256SHA256 CSK without end of life, `NSEC` records, signatures
  valid for two weeks and renewed before. A policy of one's own is declared at the top level of the
  configuration (outside the `options` block), then the zone names it (`dnssec-policy "standard";`):

        dnssec-policy "standard" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            nsec3param iterations 0 optout no salt-length 0;
        };

- The signing is **inline** (`inline-signing yes`, the default with a policy): your zone file stays as
  you wrote it, BIND keeps the signed version next to it (`db.example.org.signed` and its journal);
  the directory must be writable by `bind` (`/var/lib/bind`). A dynamic zone (`nsupdate`) is signed
  the same way.
- The keys are created in the `key-directory`, by default the `directory` of the options
  (`/var/cache/bind` on Debian): `Kexample.org.+013+NNNNN.key` (the `DNSKEY`), `.private` (the private
  key, mode 600) and `.state` (the state of the key for the key manager). Do not edit them by hand.
- After a change: `named-checkconf`, `rndc reconfig` (or `systemctl restart named`), then
  `rndc dnssec -status example.org`: the policy, each key (role, `published`, `key signing`,
  `zone signing`) and its states (`goal`, `dnskey`, `ds`, `zone rrsig`, `key rrsig`), which go through
  `hidden`, `rumoured`, `omnipresent` and `unretentive`.
- Checks: `dig +dnssec @SERVER example.org DNSKEY` (the `aa` flag, the `257` key) and
  `dig +dnssec @SERVER www.example.org` (an `RRSIG` next to each answer).

BIND waits before announcing that the `DS` can be published: for the new `DNSKEY` and the signatures to
have had the time to reach every cache. For a zone just signed, this is `max-zone-ttl` plus
`zone-propagation-delay`, a little over 24 hours with the `default` policy (the `SyncPublish` date of the
`.key` file, before which there is no `CDS`); for a later key, about two hours. In a lab where no cache
knows the zone yet, the `DS` can be published without waiting.
""",
    "Publier le DS chez le parent": "Publishing the DS at the parent",
    """
Le `DS` se calcule à partir de la KSK (ou de la CSK) :

- sur le serveur, `dnssec-dsfromkey -2 /var/cache/bind/Kexample.org.+013+NNNNN.key`, qui répond
  `example.org. IN DS NNNNN 13 2 <EMPREINTE>` ;
- de n'importe où, `dig @SERVEUR example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org` (une ligne
  par clé : gardez celle de la clé `257`) ;
- ou en lisant le `CDS` que BIND publie quand la clé est prête : `dig @SERVEUR example.org CDS`.

On le transmet au **registre** comme les `NS` (dans la vraie vie par le bureau d'enregistrement ; dans
une maquette par une mise à jour dynamique signée, `nsupdate` avec la clé TSIG du titulaire) :

```
nsupdate -y hmac-sha256:NOM:SECRET
> server 192.0.2.10
> zone org.
> update add example.org. 300 DS NNNNN 13 2 EMPREINTE
> send
```

Vérification : `dig +norecurse @192.0.2.10 example.org DS`. Puis on **prévient BIND** que le `DS` est
en place : `rndc dnssec -checkds published example.org` (`-key NNNNN` quand la zone a plusieurs KSK ;
`withdrawn` quand un `DS` a été retiré). Le gestionnaire de clés note la date (la ligne `DSPublish:` du
fichier `.state`) : sans elle, il ne fait jamais avancer un roulement de clé (section
@@ref:rollover@@). BIND 9.20 sait aussi vérifier la publication lui-même, auprès des serveurs du parent
(ou de ceux que liste `parental-agents`) ; sans `parental-agents`, il lui faut pour cela la validation
(`dnssec-validation`), coupée sur les serveurs de cette maquette.

Règle d'or : à tout instant, au moins un `DS` du parent doit désigner une clé que la zone publie et qui
signe ses `DNSKEY`, sinon toute la zone devient *bogus*.
""": """
The `DS` is computed from the KSK (or the CSK):

- on the server, `dnssec-dsfromkey -2 /var/cache/bind/Kexample.org.+013+NNNNN.key`, which answers
  `example.org. IN DS NNNNN 13 2 <DIGEST>`;
- from anywhere, `dig @SERVER example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org` (one line
  per key: keep the one of the `257` key);
- or by reading the `CDS` that BIND publishes when the key is ready: `dig @SERVER example.org CDS`.

It is sent to the **registry** like the `NS` records (in real life through the registrar; in a lab
by a signed dynamic update, `nsupdate` with the TSIG key of the holder):

```
nsupdate -y hmac-sha256:NAME:SECRET
> server 192.0.2.10
> zone org.
> update add example.org. 300 DS NNNNN 13 2 DIGEST
> send
```

Check: `dig +norecurse @192.0.2.10 example.org DS`. Then **tell BIND** that the `DS` is in place:
`rndc dnssec -checkds published example.org` (`-key NNNNN` when the zone has several KSKs;
`withdrawn` when a `DS` has been removed). The key manager records the date (the `DSPublish:` line
of the `.state` file): without it, it never moves a key rollover forward (section
@@ref:rollover@@). BIND 9.20 can also check the publication by itself, with the servers of the parent
(or those that `parental-agents` lists); without `parental-agents` it needs validation for that
(`dnssec-validation`), off on the servers of this lab.

Golden rule: at any time, at least one `DS` of the parent must point to a key that the zone publishes
and that signs its `DNSKEY` records, otherwise the whole zone becomes *bogus*.
""",
    "Prouver la non-existence : NSEC et NSEC3": "Proving non-existence: NSEC and NSEC3",
    """
Un serveur ne signe pas « ce nom n'existe pas » à la volée (il signe une fois, à l'avance) : il signe
une **chaîne** qui relie les noms existants.

**NSEC** : chaque nom de la zone désigne le nom suivant dans l'ordre canonique (le dernier désigne le
sommet) et liste les types qu'il porte :

        alpha.example.org.  300 IN NSEC  mail.example.org. A RRSIG NSEC

prouve qu'aucun nom n'existe entre `alpha` et `mail`, et que `alpha` n'a pas de `MX`. Un `NXDOMAIN`
demandé avec `dig +dnssec` porte ces `NSEC` en section `AUTHORITY`, avec leurs `RRSIG`.

**Parcourir une zone** (*zone walking*) : la chaîne donne tous les noms. On demande le `NSEC` du
sommet, puis celui du nom qu'il désigne, et ainsi de suite jusqu'à revenir au sommet :

        $ dig +short @192.0.2.53 example.org NSEC
        alpha.example.org. NS SOA MX TXT RRSIG NSEC DNSKEY CDS CDNSKEY TYPE65534
        $ dig +short @192.0.2.53 alpha.example.org NSEC
        mail.example.org. A RRSIG NSEC

(`ldns-walk` automatise la promenade.) Le transfert de zone a beau être fermé, la liste des noms fuit.

**NSEC3** (RFC 5155) remplace les noms par leur **haché** (SHA-1, écrit en base 32) : la chaîne relie
des hachés (`<haché>.example.org. NSEC3 1 0 0 - <haché suivant> A RRSIG`), et le sommet publie les
paramètres dans un `NSEC3PARAM` : `1 0 0 -` = l'algorithme (`1`, SHA-1), les drapeaux, le nombre
d'**itérations** supplémentaires et le **sel** (`-` : aucun). Une promenade ne donne plus que des
hachés, mais une attaque par dictionnaire hors ligne reste possible. La RFC 9276 recommande **0
itération et pas de sel** : davantage ne protège guère et coûte cher aux résolveurs, qui traitent les
zones aux itérations élevées comme non signées. L'**opt-out** (drapeau `1`) laisse hors de la chaîne
les délégations non signées (utile aux gros TLD). Avec BIND :
`nsec3param iterations 0 optout no salt-length 0;` dans la politique, puis
`dig @SERVEUR example.org NSEC3PARAM`. L'*opt-out* n'y apparaît jamais : il ne se voit que dans les `NSEC3`
d'un `NXDOMAIN` (`1 1 0 -`).
""": """
A server does not sign "this name does not exist" on the fly (it signs once, in advance): it signs a
**chain** that links the existing names.

**NSEC**: each name of the zone points to the next name in canonical order (the last one points to
the apex) and lists the types it holds:

        alpha.example.org.  300 IN NSEC  mail.example.org. A RRSIG NSEC

proves that no name exists between `alpha` and `mail`, and that `alpha` has no `MX`. An `NXDOMAIN`
asked for with `dig +dnssec` carries these `NSEC` records in the `AUTHORITY` section, with their
`RRSIG` records.

**Walking a zone** (*zone walking*): the chain gives all the names. Ask for the `NSEC` of the apex,
then for the one of the name it points to, and so on until you are back at the apex:

        $ dig +short @192.0.2.53 example.org NSEC
        alpha.example.org. NS SOA MX TXT RRSIG NSEC DNSKEY CDS CDNSKEY TYPE65534
        $ dig +short @192.0.2.53 alpha.example.org NSEC
        mail.example.org. A RRSIG NSEC

(`ldns-walk` automates the walk.) Zone transfers may well be closed, the list of names leaks anyway.

**NSEC3** (RFC 5155) replaces the names by their **hash** (SHA-1, written in base 32): the chain links
hashes (`<hash>.example.org. NSEC3 1 0 0 - <next hash> A RRSIG`), and the apex publishes the
parameters in an `NSEC3PARAM`: `1 0 0 -` = the algorithm (`1`, SHA-1), the flags, the number of
additional **iterations** and the **salt** (`-`: none). A walk now only gives hashes, but an offline
dictionary attack remains possible. RFC 9276 recommends **0 iterations and no salt**: more hardly
protects and costs the resolvers a lot, which treat zones with high iteration counts as unsigned.
**Opt-out** (flag `1`) leaves the unsigned delegations out of the chain (useful to big TLDs). With
BIND: `nsec3param iterations 0 optout no salt-length 0;` in the policy, then
`dig @SERVER example.org NSEC3PARAM`. Opt-out never shows there, only in the `NSEC3` records of an
`NXDOMAIN` (`1 1 0 -`).
""",
    "Signer à la main": "Signing by hand",
    """
Avant `dnssec-policy`, on signait avec des outils, et on le fait encore pour une zone statique préparée
ailleurs (une signature hors ligne, un serveur qui ne fait que servir un fichier) :

        dnssec-keygen -a ECDSAP256SHA256 -f KSK -K keys example.org
        dnssec-signzone -S -z -K keys -o example.org -f db.example.org.signed db.example.org

- `dnssec-keygen` écrit `keys/Kexample.org.+013+NNNNN.key` et `.private`.
- `dnssec-signzone` : `-S` (*smart signing*) prend les clés du répertoire `-K` et ajoute leurs `DNSKEY`
  à la zone ; `-z` : une seule clé signe tout (une CSK) ; `-o` : l'origine ; `-f` : le fichier signé ;
  `-s` / `-e` : le début et la fin de validité des signatures (par défaut une heure avant maintenant
  et 30 jours après) ; `-N increment` : augmenter le serial ; `-3 -` : `NSEC3` sans sel au lieu de
  `NSEC` ; `-P` : ne pas vérifier le résultat (sans cette option il refuse, par exemple, des
  signatures déjà expirées) ; `-O full` : une ligne complète par enregistrement, facile à traiter par
  un script.
- La zone déclare `file "/var/lib/bind/db.example.org.signed";`, sans politique : `named` sert ce
  fichier **tel quel**. Les signatures **expirent** : il faut re-signer avant (une tâche `cron`),
  sinon la zone devient *bogus* ; `named` charge une zone aux signatures expirées avec un simple
  avertissement (`signature has expired`). `dnssec-verify -o example.org db.example.org.signed`
  vérifie un fichier signé, et `rndc reload example.org` fait relire le fichier.
""": """
Before `dnssec-policy`, zones were signed with tools, and this is still done for a static zone
prepared elsewhere (offline signing, a server that only serves a file):

        dnssec-keygen -a ECDSAP256SHA256 -f KSK -K keys example.org
        dnssec-signzone -S -z -K keys -o example.org -f db.example.org.signed db.example.org

- `dnssec-keygen` writes `keys/Kexample.org.+013+NNNNN.key` and `.private`.
- `dnssec-signzone`: `-S` (*smart signing*) takes the keys of the `-K` directory and adds their
  `DNSKEY` records to the zone; `-z`: a single key signs everything (a CSK); `-o`: the origin; `-f`:
  the signed file; `-s` / `-e`: the start and the end of validity of the signatures (by default one
  hour before now and 30 days after); `-N increment`: increase the serial; `-3 -`: `NSEC3` without
  salt instead of `NSEC`; `-P`: do not verify the result (without this option it refuses, for
  example, signatures already expired); `-O full`: one complete line per record, easy to process by a
  script.
- The zone declares `file "/var/lib/bind/db.example.org.signed";`, without a policy: `named` serves
  this file **as it is**. The signatures **expire**: the zone must be signed again before (a `cron`
  job), otherwise it becomes *bogus*; `named` loads a zone with expired signatures with a mere warning
  (`signature has expired`). `dnssec-verify -o example.org db.example.org.signed` checks a signed
  file, and `rndc reload example.org` has the file read again.
""",
    "DANE et SSHFP : publier des clés dans le DNS": "DANE and SSHFP: publishing keys in the DNS",
    """
Une zone signée peut publier, avec la même garantie, l'empreinte des clés de ses serveurs.

**TLSA** (DANE, RFC 6698 et 7671) : au nom `_PORT._PROTO.HÔTE` (`_443._tcp.www.example.org`),
`TLSA usage sélecteur correspondance donnée` :

| champ | valeurs |
|-------|---------|
| usage | `0` PKIX-TA et `1` PKIX-EE (en plus de la vérification par une autorité), `2` DANE-TA (cette autorité, même privée), `3` DANE-EE (ce certificat lui-même, aucune autorité nécessaire) |
| sélecteur | `0` le certificat entier, `1` sa clé publique (*SubjectPublicKeyInfo* : elle survit au renouvellement d'un certificat qui garde sa clé) |
| correspondance | `0` la donnée entière, `1` SHA-256, `2` SHA-512 |

`3 1 1` est la forme la plus courante. Le hachage, à partir du certificat que sert le serveur :

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org < /dev/null 2>/dev/null | openssl x509 > www.pem
        openssl x509 -in www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256

Vérification d'un serveur avec un enregistrement donné :

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org -dane_tlsa_domain www.example.org \\
            -dane_tlsa_rrdata "3 1 1 HACHÉ" -verify_return_error < /dev/null

affiche `Verification: OK` et `DANE TLSA 3 1 1 …matched the EE certificate at depth 0` (sinon
`no matching DANE TLSA records`). DANE sert surtout entre serveurs de messagerie (SMTP) ; les
navigateurs ne l'utilisent pas.

**SSHFP** (RFC 4255, 6594, 7479) : `www.example.org. IN SSHFP 4 2 <empreinte>` : l'algorithme de la
clé d'hôte (`1` RSA, `3` ECDSA, `4` Ed25519) et le type d'empreinte (`1` SHA-1, `2` SHA-256). Sur le
serveur, `ssh-keygen -r www.example.org. -f /etc/ssh/ssh_host_ed25519_key.pub` écrit les lignes de sa
clé Ed25519 ; de l'extérieur, `ssh-keyscan -D 192.0.2.80` écrit celles de toutes ses clés (avec pour
nom ce qu'on lui a donné : à corriger).

Côté client, `VerifyHostKeyDNS yes` (dans `~/.ssh/config` ou dans un fichier de
`/etc/ssh/ssh_config.d/`) : une empreinte trouvée dans le DNS, **sûre** (validée par DNSSEC) et qui
correspond à la clé présentée rend cette clé de confiance sans question ; une empreinte non sûre ramène
à la question habituelle. `ssh -v` le dit : `found 2 secure fingerprints in DNS` ou
`found 2 insecure fingerprints in DNS`, puis `matching host key fingerprint found in DNS`.

« Sûre » suppose deux choses : un résolveur **validant** et de confiance, qui pose `ad`, et une
bibliothèque qui transmet ce drapeau au programme : la glibc l'efface, sauf avec `options trust-ad` dans
`/etc/resolv.conf`.
""": """
A signed zone can publish, with the same guarantee, the fingerprint of the keys of its servers.

**TLSA** (DANE, RFC 6698 and 7671): at the name `_PORT._PROTO.HOST` (`_443._tcp.www.example.org`),
`TLSA usage selector matching data`:

| field | values |
|-------|--------|
| usage | `0` PKIX-TA and `1` PKIX-EE (on top of the verification by an authority), `2` DANE-TA (this authority, even a private one), `3` DANE-EE (this certificate itself, no authority needed) |
| selector | `0` the whole certificate, `1` its public key (*SubjectPublicKeyInfo*: it survives the renewal of a certificate that keeps its key) |
| matching | `0` the whole data, `1` SHA-256, `2` SHA-512 |

`3 1 1` is the most common form. The hash, from the certificate the server serves:

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org < /dev/null 2>/dev/null | openssl x509 > www.pem
        openssl x509 -in www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256

Checking a server against a given record:

        openssl s_client -connect 192.0.2.80:443 -servername www.example.org -dane_tlsa_domain www.example.org \\
            -dane_tlsa_rrdata "3 1 1 HASH" -verify_return_error < /dev/null

prints `Verification: OK` and `DANE TLSA 3 1 1 …matched the EE certificate at depth 0` (otherwise
`no matching DANE TLSA records`). DANE is used mostly between mail servers (SMTP); browsers do not
use it.

**SSHFP** (RFC 4255, 6594, 7479): `www.example.org. IN SSHFP 4 2 <fingerprint>`: the algorithm of the
host key (`1` RSA, `3` ECDSA, `4` Ed25519) and the fingerprint type (`1` SHA-1, `2` SHA-256). On the
server, `ssh-keygen -r www.example.org. -f /etc/ssh/ssh_host_ed25519_key.pub` writes the lines of its
Ed25519 key; from outside, `ssh-keyscan -D 192.0.2.80` writes those of all its keys (named with what
it was given: to be fixed).

On the client side, `VerifyHostKeyDNS yes` (in `~/.ssh/config` or in a file of
`/etc/ssh/ssh_config.d/`): a fingerprint found in the DNS, **secure** (validated by DNSSEC) and
matching the key presented makes this key trusted without a question; an insecure fingerprint brings
back the usual question. `ssh -v` says so: `found 2 secure fingerprints in DNS` or
`found 2 insecure fingerprints in DNS`, then `matching host key fingerprint found in DNS`.

"Secure" needs two things: a **validating** and trusted resolver, which sets `ad`, and a library that
passes this flag on to the program: glibc clears it, except with `options trust-ad` in
`/etc/resolv.conf`.
""",
    "Changer de clés (pour aller plus loin)": "Changing keys (going further)",
    """
On change de clés quand une clé privée a pu fuir, quand on change d'algorithme, ou par politique (une
ZSK chaque année…). Le principe : à tout instant, chaque cache doit pouvoir valider avec ce qu'il a en
mémoire ; d'où des étapes séparées par des TTL.

- **ZSK, pré-publication** : publier la nouvelle `DNSKEY` ; attendre son TTL ; signer avec la nouvelle
  clé ; attendre le plus grand TTL de la zone (les anciennes signatures quittent les caches) ; retirer
  l'ancienne clé.
- **KSK, double DS** : publier chez le parent le `DS` de la nouvelle clé à côté de l'ancien ; attendre
  le TTL du `DS` ; basculer les `DNSKEY` ; retirer l'ancien `DS`. Ou **double KSK** : publier la
  nouvelle KSK (elle signe aussi les `DNSKEY`) ; attendre ; remplacer le `DS` chez le parent ;
  attendre le TTL du `DS` ; retirer l'ancienne clé.
- **CSK avec `dnssec-policy`** : BIND enchaîne lui-même les étapes, à la fin de vie de la clé
  (`lifetime`) ou sur demande, `rndc dnssec -rollover -key NNNNN example.org`. La nouvelle clé est
  publiée aussitôt (`dnskey: rumoured`) et signe déjà les `DNSKEY` ; quand elle est connue partout
  (`dnskey: omnipresent`), le `ds` de la nouvelle clé passe à `rumoured` (à publier : BIND met son
  `CDS` à jour) et celui de l'ancienne à `unretentive` (à retirer). On remplace alors le `DS` chez le
  parent, puis on le dit à BIND : `rndc dnssec -checkds -key NOUVELLE published example.org` et
  `rndc dnssec -checkds -key ANCIENNE withdrawn example.org`. L'ancienne clé reste publiée tant que
  des signatures faites avec elle peuvent être en cache, puis disparaît (`purge-keys`).
- Les délais de la politique : `dnskey-ttl`, `publish-safety`, `retire-safety`,
  `zone-propagation-delay`, `parent-ds-ttl`, `parent-propagation-delay`, `purge-keys` (des heures ou
  des jours par défaut). Une maquette les raccourcit à quelques secondes, par exemple :

        dnssec-policy "quick" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            dnskey-ttl 60; max-zone-ttl 60; publish-safety 10; retire-safety 10;
            zone-propagation-delay 10; parent-ds-ttl 60; parent-propagation-delay 10;
        };

La racine elle-même a changé de KSK en 2018, puis de nouveau depuis (clé 38696) : les résolveurs qui
suivent la RFC 5011 (`auto-trust-anchor-file`) ont appris chaque nouvelle ancre tout seuls.
""": """
Keys are changed when a private key may have leaked, when the algorithm changes, or by policy (a ZSK
every year…). The principle: at any time, every cache must be able to validate with what it has in
memory; hence steps separated by TTLs.

- **ZSK, pre-publication**: publish the new `DNSKEY`; wait for its TTL; sign with the new key; wait
  for the largest TTL of the zone (the old signatures leave the caches); remove the old key.
- **KSK, double DS**: publish at the parent the `DS` of the new key next to the old one; wait for the
  TTL of the `DS`; switch the `DNSKEY` records; remove the old `DS`. Or **double KSK**: publish the new
  KSK (it signs the `DNSKEY` records too); wait; replace the `DS` at the parent; wait for the TTL of
  the `DS`; remove the old key.
- **CSK with `dnssec-policy`**: BIND chains the steps itself, at the end of life of the key
  (`lifetime`) or on demand, `rndc dnssec -rollover -key NNNNN example.org`. The new key is published
  at once (`dnskey: rumoured`) and already signs the `DNSKEY` records; when it is known everywhere
  (`dnskey: omnipresent`), the `ds` of the new key goes to `rumoured` (to be published: BIND updates
  its `CDS`) and the one of the old key to `unretentive` (to be removed). Then replace the `DS` at
  the parent, and tell BIND: `rndc dnssec -checkds -key NEW published example.org` and
  `rndc dnssec -checkds -key OLD withdrawn example.org`. The old key stays published as long as
  signatures made with it may be in a cache, then disappears (`purge-keys`).
- The delays of the policy: `dnskey-ttl`, `publish-safety`, `retire-safety`,
  `zone-propagation-delay`, `parent-ds-ttl`, `parent-propagation-delay`, `purge-keys` (hours or days
  by default). A lab shortens them to a few seconds, for example:

        dnssec-policy "quick" {
            keys { csk key-directory lifetime unlimited algorithm ecdsa256; };
            dnskey-ttl 60; max-zone-ttl 60; publish-safety 10; retire-safety 10;
            zone-propagation-delay 10; parent-ds-ttl 60; parent-propagation-delay 10;
        };

The root itself changed its KSK in 2018, and again since (key 38696): the resolvers that follow RFC 5011
(`auto-trust-anchor-file`) learnt each new anchor by themselves.
""",
    "Diagnostiquer une panne DNSSEC": "Diagnosing a DNSSEC failure",
    """
1. **Le résolveur ou la zone ?** La même question avec et sans `+cd` : `SERVFAIL` sans, une réponse
   avec : c'est la validation qui échoue. Une autre zone signée valide-t-elle (`ad`) ? Sinon, c'est le
   résolveur lui-même qui est en cause.
2. **Pourquoi ?** Le journal du résolveur (`val-log-level: 2` : `validation failure` et la raison), ou
   `delv +cdflag +vtrace`, qui nomme l'étape qui casse.
3. **Chaque maillon de la zone** :
    - le `DS` du parent (`dig +norecurse @PARENT example.org DS`) correspond-il à une `DNSKEY` de la
      zone (`dig @SERVEUR example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org`) ? Comparez les
      key tags, puis les empreintes ;
    - la zone publie-t-elle ses `DNSKEY` (`dig +dnssec @SERVEUR example.org DNSKEY`) ?
    - les dates des `RRSIG` (`dig +dnssec @SERVEUR example.org SOA`) : l'expiration est-elle passée ?
      L'horloge des machines est-elle juste ?
4. **Le résolveur** : son ancre est-elle la clé actuelle de la racine (comparez le key tag de
   `dig +multi . DNSKEY` et la clé de l'ancre) ? Reste-t-il un `domain-insecure` ou un
   `val-permissive-mode` dans un fichier oublié (`unbound-checkconf -o domain-insecure`,
   `grep -r` dans `/etc/unbound/`) ? Videz son cache après une correction
   (`unbound-control flush_zone`, `flush_bogus`, ou `systemctl restart unbound`).

Pannes classiques : un `DS` qui ne correspond plus à la clé (une clé changée sans prévenir le
registre), des signatures expirées (une zone signée à la main jamais re-signée), des `DNSKEY` absentes
(un fichier de zone réécrit sans les clés), une ancre périmée dans le résolveur, et les restes de
configuration qui masquent tout (`domain-insecure`, `val-permissive-mode`).
""": """
1. **The resolver or the zone?** The same question with and without `+cd`: `SERVFAIL` without, an
   answer with: it is the validation that fails. Does another signed zone validate (`ad`)? If not, the
   resolver itself is at fault.
2. **Why?** The journal of the resolver (`val-log-level: 2`: `validation failure` and the reason), or
   `delv +cdflag +vtrace`, which names the step that breaks.
3. **Each link of the zone**:
    - does the `DS` of the parent (`dig +norecurse @PARENT example.org DS`) match a `DNSKEY` of the
      zone (`dig @SERVER example.org DNSKEY | dnssec-dsfromkey -2 -f - example.org`)? Compare the key
      tags, then the digests;
    - does the zone publish its `DNSKEY` records (`dig +dnssec @SERVER example.org DNSKEY`)?
    - the dates of the `RRSIG` records (`dig +dnssec @SERVER example.org SOA`): is the expiration
      past? Is the clock of the machines right?
4. **The resolver**: is its anchor the current key of the root (compare the key tag of
   `dig +multi . DNSKEY` and the key of the anchor)? Is there a `domain-insecure` or a
   `val-permissive-mode` left in a forgotten file (`unbound-checkconf -o domain-insecure`,
   `grep -r` in `/etc/unbound/`)? Empty its cache after a fix (`unbound-control flush_zone`,
   `flush_bogus`, or `systemctl restart unbound`).

Classic failures: a `DS` that no longer matches the key (a key changed without telling the
registry), expired signatures (a zone signed by hand never signed again), missing `DNSKEY` records (a
zone file rewritten without the keys), a stale anchor in the resolver, and the leftovers of
configuration that hide everything (`domain-insecure`, `val-permissive-mode`).
""",
    "Partie 1 : solution (la validation sur resolver)": "Part 1: solution (validation on resolver)",
    "Partie 2 : solution (example.tp signée avec NSEC3, son DS publié)": "Part 2: solution (example.tp signed with NSEC3, its DS published)",
    "Partie 3 : solution (le formulaire du parcours de zone)": "Part 3: solution (the form of the zone walk)",
    "Partie 4 : solution (SSHFP et TLSA de www.srv.tp, le client m1)": "Part 4: solution (SSHFP and TLSA of www.srv.tp, the client m1)",
    "Partie 5 : solution (oldsite.tp re-signée, oldres réparé)": "Part 5: solution (oldsite.tp signed again, oldres repaired)",
    "Bonus : solution (le roulement de la clé de roll.tp, environ 2 min)": "Bonus: solution (the rollover of the key of roll.tp, about 2 min)",
    "Solution de référence : les cinq parties et le bonus, formulaires remplis.": "Reference solution: the five parts and the bonus, forms filled in.",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : c'est le cours (pourquoi DNSSEC, ses enregistrements, la chaîne de
confiance, la validation avec unbound, la signature avec BIND, le `DS`, `NSEC` et `NSEC3`, la
signature à la main, DANE et SSHFP, les roulements de clés, le diagnostic). Cette page décrit la
maquette, ce qui est en place au départ, les **valeurs propres à votre instance** et le déroulement du
TP.

Ce TP suit **DNS 2** (résolveur, zones, délégation, TSIG, `nsupdate`) ; la partie 4 utilise `openssl`
comme le TP TLS. Il se déroule dans un **Internet miniature fermé** : une **racine privée** `.`,
**signée**, et le TLD `{tld}.`, signé lui aussi, remplacent le vrai DNS.

**La maquette.** Le site (réseau `net1`) est relié par le routeur `r1` à « l'Internet » (`net2`).

| machine | réseau | adresse | rôle |
|---------|--------|---------|------|
| `m1` | net1 | `{m1}` | poste du site : `dig`, `delv`, `nsupdate`, `ssh`, `openssl` |
| `resolver` | net1 | `{resolver}` | le résolveur du site (**unbound**) : partie 1 |
| `ns1` | net1 | `{ns1}` | serveur de `{domain}` (**bind9**) : partie 2 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | routeur |
| `root` | net2 | `{root}` | la racine privée `{root_ns}.` (pas de terminal) |
| `tld` | net2 | `{tld_ip}` | le registre `{tld_ns}.` : `{tld}.`, et les zones `{partner}`, `{bogus}`, `{plain}` et `{srv}` (pas de terminal) |
| `isp` | net2 | `{isp}` | le résolveur **validant** d'un fournisseur d'accès (pas de terminal) |
| `web` | net2 | `{web}` | `{www_srv}` : HTTPS (nginx) et SSH : partie 4 |
| `legacy` | net2 | `{legacy}` | le serveur de `{oldsite}` : partie 5 |
| `oldres` | net2 | `{oldres}` | le résolveur unbound d'une ancienne agence : partie 5 |
| `ns6` | net2 | `{ns6}` | le serveur de `{roll}` : bonus |
| `m2` | net2 | `{m2}` | poste extérieur ; son résolveur est `isp` |

- **Au départ.** `/etc/hosts` ne contient que les noms des machines : toute autre résolution passe par
  le DNS. Sur `resolver` tourne un unbound qui résout par la racine privée **sans valider** (l'ancre de
  la vraie racine a été retirée) : c'est le résolveur de `m1`. `ns1` sert `{domain}`, **non signée**,
  déjà déléguée par le registre (sans `DS`). `legacy`, `oldres` et `ns6` sont en service ; `isp`
  valide.
- **L'ancre de confiance de la racine privée** vous est donnée « hors bande » : au format d'unbound
  dans `{anchor_home}` et au format de BIND (pour `delv -a`) dans `{anchor_bind}`, sur `resolver` et
  sur `m1` ; et les deux dans `/shared/` sur toutes les machines.
- **Le registre** (`tld`, `{tld_ip}`, zone `{tld}.`) accepte les mises à jour dynamiques signées
  (`nsupdate`) : chaque clé TSIG ci-dessous n'y peut écrire que les enregistrements de sa partie.
""": """
Read the **Informations** tab: it is the course (why DNSSEC, its records, the chain of trust,
validation with unbound, signing with BIND, the `DS`, `NSEC` and `NSEC3`, signing by hand, DANE and
SSHFP, key rollovers, diagnosis). This page describes the testbed, what is in place at the start, the
**values specific to your instance** and how the lab runs.

This lab follows **DNS 2** (resolver, zones, delegation, TSIG, `nsupdate`); part 4 uses `openssl` as
the TLS lab does. It takes place in a **closed miniature Internet**: a **private root** `.`,
**signed**, and the TLD `{tld}.`, signed too, replace the real DNS.

**The testbed.** The site (network `net1`) is linked by the router `r1` to "the Internet" (`net2`).

| machine | network | address | role |
|---------|---------|---------|------|
| `m1` | net1 | `{m1}` | workstation of the site: `dig`, `delv`, `nsupdate`, `ssh`, `openssl` |
| `resolver` | net1 | `{resolver}` | the site's resolver (**unbound**): part 1 |
| `ns1` | net1 | `{ns1}` | server of `{domain}` (**bind9**): part 2 |
| `r1` | net1 / net2 | `{r1_net1}` / `{r1_net2}` | router |
| `root` | net2 | `{root}` | the private root `{root_ns}.` (no terminal) |
| `tld` | net2 | `{tld_ip}` | the registry `{tld_ns}.`: `{tld}.`, and the zones `{partner}`, `{bogus}`, `{plain}` and `{srv}` (no terminal) |
| `isp` | net2 | `{isp}` | the **validating** resolver of an Internet service provider (no terminal) |
| `web` | net2 | `{web}` | `{www_srv}`: HTTPS (nginx) and SSH: part 4 |
| `legacy` | net2 | `{legacy}` | the server of `{oldsite}`: part 5 |
| `oldres` | net2 | `{oldres}` | the unbound resolver of an old branch office: part 5 |
| `ns6` | net2 | `{ns6}` | the server of `{roll}`: bonus |
| `m2` | net2 | `{m2}` | outside workstation; its resolver is `isp` |

- **At the start.** `/etc/hosts` holds only the names of the machines: any other resolution goes
  through the DNS. On `resolver` runs an unbound that resolves through the private root **without
  validating** (the anchor of the real root has been removed): it is the resolver of `m1`. `ns1`
  serves `{domain}`, **unsigned**, already delegated by the registry (without `DS`). `legacy`,
  `oldres` and `ns6` are running; `isp` validates.
- **The trust anchor of the private root** is given to you "out of band": in unbound's format in
  `{anchor_home}` and in BIND's format (for `delv -a`) in `{anchor_bind}`, on `resolver` and on `m1`;
  and both in `/shared/` on every machine.
- **The registry** (`tld`, `{tld_ip}`, zone `{tld}.`) accepts signed dynamic updates (`nsupdate`):
  each TSIG key below can only write there the records of its part.
""",
    """
**Valeurs de votre instance.** Elles sont propres à votre instance et doivent être utilisées telles
quelles ; les clés TSIG sont imposées.

| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| réseaux `net1` / `net2` | `{net1}` / `{net2}` |
| `www.{domain}` / `mail.{domain}` | `{example_www}` / `{example_mail}` |
| clé TSIG du registre pour `{domain}` (`NS`, `DS`, `A`) | `{key_registry}` : `{registry_secret}` |
| clé TSIG des `SSHFP` et `TLSA` de `{srv}` (sur `tld`, zone `{srv}.`) | `{key_dane}` : `{dane_secret}` |
| clé TSIG du registre pour `{oldsite}` (`NS`, `DS`, `A`) | `{key_oldsite}` : `{oldsite_secret}` |
| clé TSIG du registre pour `{roll}` (`NS`, `DS`, `A`) | `{key_roll}` : `{roll_secret}` |
""": """
**Values of your instance.** They are specific to your instance and must be used as they are; the
TSIG keys are imposed.

| parameter | value for **your** instance |
|-----------|-----------------------------|
| networks `net1` / `net2` | `{net1}` / `{net2}` |
| `www.{domain}` / `mail.{domain}` | `{example_www}` / `{example_mail}` |
| TSIG key of the registry for `{domain}` (`NS`, `DS`, `A`) | `{key_registry}`: `{registry_secret}` |
| TSIG key of the `SSHFP` and `TLSA` records of `{srv}` (on `tld`, zone `{srv}.`) | `{key_dane}`: `{dane_secret}` |
| TSIG key of the registry for `{oldsite}` (`NS`, `DS`, `A`) | `{key_oldsite}`: `{oldsite_secret}` |
| TSIG key of the registry for `{roll}` (`NS`, `DS`, `A`) | `{key_roll}`: `{roll_secret}` |
""",
    """
**Plan du TP et barème.** Les parties sont **indépendantes** : chacune porte sur ses propres machines
et se fait dans l'ordre qu'on veut. La dernière colonne donne les sections du cours utiles à chacune.

| partie | points | sections du cours |
|--------|--------|-------------------|
| 1. Valider sur le résolveur du site | 14 | @@ref:records@@, @@ref:chain@@, @@ref:validation@@ |
| 2. Signer `{domain}` avec `NSEC3` et publier son `DS` | 16 | @@ref:signing@@, @@ref:ds@@, @@ref:nsec@@ |
| 3. Parcourir une zone signée | 6 | @@ref:nsec@@ |
| 4. DANE et SSHFP | 16 | @@ref:dane@@ |
| 5. Dépannage d'une zone signée et d'un résolveur | 13 | @@ref:manual@@, @@ref:diagnosis@@ |
| Bonus. Un roulement de clé | +8 | @@ref:rollover@@ |

L'évaluation (quelques secondes) interroge les serveurs tels qu'ils tournent au moment où elle est
lancée, depuis deux sondes cachées, l'une dans `net1`, l'autre dans `net2`, chacune avec son propre
résolveur validant (qui ne passe jamais par `resolver` ni par `oldres`) ; elle lit aussi le journal
d'unbound sur `resolver`, les fichiers d'état des clés de `ns1` et de `ns6` et les clés d'hôte de `web`,
et lance `ssh` depuis `m1`.
""": """
**Plan of the lab and marks.** The parts are **independent**: each one works on its own machines
and can be done in any order. The last column gives the sections of the course useful to each.

| part | points | sections of the course |
|------|--------|------------------------|
| 1. Validating on the site's resolver | 14 | @@ref:records@@, @@ref:chain@@, @@ref:validation@@ |
| 2. Signing `{domain}` with `NSEC3` and publishing its `DS` | 16 | @@ref:signing@@, @@ref:ds@@, @@ref:nsec@@ |
| 3. Walking a signed zone | 6 | @@ref:nsec@@ |
| 4. DANE and SSHFP | 16 | @@ref:dane@@ |
| 5. Troubleshooting a signed zone and a resolver | 13 | @@ref:manual@@, @@ref:diagnosis@@ |
| Bonus. A key rollover | +8 | @@ref:rollover@@ |

The evaluation (a few seconds) queries the servers as they run when it is started, from two hidden
probes, one in `net1`, the other in `net2`, each with its own validating resolver (which never goes
through `resolver` nor `oldres`); it also reads the journal of unbound on `resolver`, the state files of
the keys of `ns1` and `ns6` and the host keys of `web`, and runs `ssh` from `m1`.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- Les états `solve_part1` … `solve_part5` et `solve_bonus` appliquent chacun la solution de sa partie
  (`solve_part3` ne fait que remplir son formulaire), `final` toutes ; `solve_bonus` attend jusqu'à
  150 s que la nouvelle clé de `{roll}` soit connue partout avant d'échanger le `DS`.
- Les sondes cachées `h1` (`{h1}`, net1) et `h2` (`{h2}`, net2), et `isp`, font tourner chacune un
  unbound de référence validant (`{ref_conf}`), relancé et vidé à chaque évaluation ; le
  `/etc/resolv.conf` de `h1` a `options trust-ad`.
- Clés DNSSEC du projet (CSK ECDSAP256SHA256) : `.` {root_tag}, `{tld}.` {tld_tag}, `{partner}`
  {partner_tag}, `{srv}` {srv_tag}, `{oldsite}` {oldsite_tag}, `{roll}` {roll_tag} (au départ) ;
  `DS` de `{bogus}` : `{bogus_ds}`.
- Clé du registre réservée au TP (`{key_admin}`) : `{admin_secret}`.
- Pannes de la partie 5 dans ce projet : `{zone_fault}` (zone) et `{resolver_fault}` (résolveur).
""": """
**For the teacher.** Each question ends with its solution, computed for this project.

- The states `solve_part1` … `solve_part5` and `solve_bonus` each apply the solution of their part
  (`solve_part3` only fills its form), `final` all of them; `solve_bonus` waits up to 150 s for the
  new key of `{roll}` to be known everywhere before swapping the `DS`.
- The hidden probes `h1` (`{h1}`, net1) and `h2` (`{h2}`, net2), and `isp`, each run a validating
  reference unbound (`{ref_conf}`), restarted and emptied at each evaluation; the `/etc/resolv.conf`
  of `h1` has `options trust-ad`.
- DNSSEC keys of the project (ECDSAP256SHA256 CSK): `.` {root_tag}, `{tld}.` {tld_tag}, `{partner}`
  {partner_tag}, `{srv}` {srv_tag}, `{oldsite}` {oldsite_tag}, `{roll}` {roll_tag} (at the start);
  `DS` of `{bogus}`: `{bogus_ds}`.
- Key of the registry reserved for the lab (`{key_admin}`): `{admin_secret}`.
- Faults of part 5 in this project: `{zone_fault}` (zone) and `{resolver_fault}` (resolver).
""",
    "Partie 1 — Valider sur le résolveur du site": "Part 1 — Validating on the site's resolver",
    "Activer la validation sur resolver": "Enabling validation on resolver",
    """
Sections @@ref:chain@@ et @@ref:validation@@. Sur **`resolver`** (`{resolver_ip}`), unbound tourne avec
`{unbound_conf}` : la racine privée, des `access-control` pour `net1`, aucune ancre.

1. Depuis `m1`, comparez `dig @{resolver_ip} www.{partner}`, `dig @{resolver_ip} www.{bogus}` et
   `dig @{resolver_ip} www.{plain}` (statut, drapeaux), puis `dig +dnssec @{resolver_ip} www.{partner}`.
2. Sur `resolver`, installez l'ancre de `{anchor_home}` dans `{anchor_file}`, lisible par `unbound`, et
   ajoutez à la clause `server:` de `{unbound_conf}` : `trust-anchor-file: "{anchor_file}"` et
   `val-log-level: 2`. `unbound-checkconf`, `systemctl restart unbound`.
3. Recommencez l'étape 1 : `www.{partner}` porte maintenant `ad` ; `www.{bogus}` donne `SERVFAIL` (son
   parent publie un `DS` qui ne correspond à aucune clé), mais `dig +cd @{resolver_ip} www.{bogus}` en
   montre l'adresse ; `www.{plain}` (aucun `DS`) répond sans `ad`. Un nom inexistant de `{partner}` :
   `NXDOMAIN` avec `ad`.
4. Sur `resolver`, `journalctl -u unbound | grep 'validation failure'`. Sur `m1`,
   `delv @{resolver_ip} -a {anchor_bind} www.{partner}`, puis la même chose pour `www.{bogus}` et
   `www.{plain}`.
""": """
Sections @@ref:chain@@ and @@ref:validation@@. On **`resolver`** (`{resolver_ip}`), unbound runs with
`{unbound_conf}`: the private root, `access-control` lines for `net1`, no anchor.

1. From `m1`, compare `dig @{resolver_ip} www.{partner}`, `dig @{resolver_ip} www.{bogus}` and
   `dig @{resolver_ip} www.{plain}` (status, flags), then `dig +dnssec @{resolver_ip} www.{partner}`.
2. On `resolver`, install the anchor of `{anchor_home}` in `{anchor_file}`, readable by `unbound`, and
   add to the `server:` clause of `{unbound_conf}`: `trust-anchor-file: "{anchor_file}"` and
   `val-log-level: 2`. `unbound-checkconf`, `systemctl restart unbound`.
3. Do step 1 again: `www.{partner}` now carries `ad`; `www.{bogus}` gives `SERVFAIL` (its parent
   publishes a `DS` that matches no key), but `dig +cd @{resolver_ip} www.{bogus}` shows its address;
   `www.{plain}` (no `DS`) answers without `ad`. A nonexistent name of `{partner}`: `NXDOMAIN` with
   `ad`.
4. On `resolver`, `journalctl -u unbound | grep 'validation failure'`. On `m1`,
   `delv @{resolver_ip} -a {anchor_bind} www.{partner}`, then the same for `www.{bogus}` and
   `www.{plain}`.
""",
    """
**Indice 1.** Les trois résultats d'une validation et les drapeaux `ad` et `cd` sont dans la section @@ref:chain@@,
les deux options d'unbound, les droits du fichier de l'ancre et `delv` dans la section
@@ref:validation@@.
""": """
**Hint 1.** The three results of a validation and the flags `ad` and `cd` are in section @@ref:chain@@, the two
options of unbound, the permissions of the anchor file and `delv` in section @@ref:validation@@.
""",
    """
**Indice 2.**

- Copiez l'ancre, ne la désignez pas dans `/root` : `unbound` ne peut pas y entrer et ne démarre plus
  (`could not apply configuration settings` dans son journal), même si `unbound-checkconf` ne trouve rien.
  `ls -l {anchor_file}` doit montrer un fichier lisible par tous. Après plusieurs échecs, systemd refuse
  aussi la configuration corrigée (`Start request repeated too quickly`) :
  `systemctl reset-failed unbound`, puis redémarrez.
- Un seul changement distingue avant et après : `ad` sur `www.{partner}`. S'il manque, unbound n'a pas lu
  d'ancre : `unbound-checkconf -o trust-anchor-file`, puis `systemctl restart unbound`.
- `SERVFAIL` pour `www.{bogus}` est le résultat attendu, pas une panne à corriger ; la ligne du journal
  n'apparaît qu'après cette requête, et avec `val-log-level: 2`.
""": """
**Hint 2.**

- Copy the anchor, do not point to it in `/root`: `unbound` cannot enter that directory and does not start
  any more (`could not apply configuration settings` in its log), even if `unbound-checkconf` finds nothing.
  `ls -l {anchor_file}` must show a file that everyone can read. After several failures, systemd refuses the
  corrected configuration too (`Start request repeated too quickly`): `systemctl reset-failed unbound`, then
  restart.
- One change tells before from after: `ad` on `www.{partner}`. If it is missing, unbound has read no
  anchor: `unbound-checkconf -o trust-anchor-file`, then `systemctl restart unbound`.
- `SERVFAIL` for `www.{bogus}` is the expected result, not a failure to repair; the line of the log
  appears only after this query, and with `val-log-level: 2`.
""",
    """
**Indice 3.** Sur `resolver`, l'ancre :

```
install -m 644 {anchor_home} {anchor_file}
```

puis `{unbound_conf}` en entier (les deux dernières lignes sont nouvelles) :

```
{conf}```

puis `unbound-checkconf` et `systemctl restart unbound`. Depuis `m1`, `dig @{resolver_ip} www.{bogus}`
provoque la ligne du journal.
""": """
**Hint 3.** On `resolver`, the anchor:

```
install -m 644 {anchor_home} {anchor_file}
```

then the whole of `{unbound_conf}` (the last two lines are new):

```
{conf}```

then `unbound-checkconf` and `systemctl restart unbound`. From `m1`, `dig @{resolver_ip} www.{bogus}`
causes the line of the log.
""",
    """
**Solution.** Sur `resolver` :

```
install -m 644 {anchor_home} {anchor_file}
```

et `{unbound_conf}` :

```
{conf}```

puis `unbound-checkconf && systemctl restart unbound`. `delv` répond `; fully validated` pour
`www.{partner}`, `; unsigned answer` pour `www.{plain}`, et un échec pour `www.{bogus}`. Évaluation,
depuis la sonde de `net1` : `www.{partner}` = `{partner_www}` avec `ad` et un `RRSIG` ; `www.{bogus}` en
`SERVFAIL` et `{bogus_www}` avec `+cd` ; `www.{plain}` = `{plain_www}` sans `ad` ; un `NXDOMAIN` avec
`ad` ; puis une ligne `validation failure` nommant `{bogus}` dans le journal d'unbound (la requête de
la sonde la provoque). Les éléments autres que le `NXDOMAIN` supposent que `www.{partner}` est validé.
""": """
**Solution.** On `resolver`:

```
install -m 644 {anchor_home} {anchor_file}
```

and `{unbound_conf}`:

```
{conf}```

then `unbound-checkconf && systemctl restart unbound`. `delv` answers `; fully validated` for
`www.{partner}`, `; unsigned answer` for `www.{plain}`, and a failure for `www.{bogus}`. Evaluation,
from the probe of `net1`: `www.{partner}` = `{partner_www}` with `ad` and an `RRSIG`; `www.{bogus}` in
`SERVFAIL` and `{bogus_www}` with `+cd`; `www.{plain}` = `{plain_www}` without `ad`; an `NXDOMAIN` with
`ad`; then a `validation failure` line naming `{bogus}` in the journal of unbound (the query of the
probe causes it). The elements other than the `NXDOMAIN` require `www.{partner}` to be validated.
""",
    "La clé de la racine": "The key of the root",
    """
Section @@ref:records@@. Depuis `m1`, `dig +multi @{resolver_ip} . DNSKEY` : le commentaire qui suit la
clé donne son rôle, son algorithme et son key tag. Comparez la clé avec celle de l'ancre
(`{anchor_home}`).

**Question.**

- le key tag (*key id*) de la clé de la racine privée : @@{{root_keytag:[0-9]+}}@@
""": """
Section @@ref:records@@. From `m1`, `dig +multi @{resolver_ip} . DNSKEY`: the comment after the key
gives its role, its algorithm and its key tag. Compare the key with the one of the anchor
(`{anchor_home}`).

**Question.**

- the key tag (*key id*) of the key of the private root: @@{{root_keytag:[0-9]+}}@@
""",
    """
**Indice 1.** Le key tag, et l'endroit où `dig +multi` l'écrit, sont au premier point de la section @@ref:records@@ :
c'est le nombre qui suit `key id =` dans le commentaire, à la fin de la `DNSKEY`.
""": """
**Hint 1.** The key tag, and the place where `dig +multi` writes it, are in the first item of section
@@ref:records@@: it is the number after `key id =` in the comment, at the end of the `DNSKEY`.
""",
    """
**Indice 2.**

- Sans `+multi`, `dig` n'écrit aucun commentaire : seulement les drapeaux, le protocole, l'algorithme et
  la clé en base64. Aucun de ces nombres n'est le key tag.
- Le nom demandé est la racine : un point seul, avant `DNSKEY`.
- Le résolveur répond à cette question qu'il valide ou non. C'est la comparaison avec l'ancre de
  `{anchor_home}`, reçue hors bande, qui permet de croire la clé : regardez les derniers caractères.
""": """
**Hint 2.**

- Without `+multi`, `dig` writes no comment: only the flags, the protocol, the algorithm and the key in
  base64. None of these numbers is the key tag.
- The name queried is the root: a single dot, before `DNSKEY`.
- The resolver answers this question whether it validates or not. It is the comparison with the anchor
  of `{anchor_home}`, received out of band, that lets you believe the key: look at the last characters.
""",
    """
**Indice 3.** Sur `m1` :

```
dig +multi @{resolver_ip} . DNSKEY | grep 'key id'
dnssec-dsfromkey -2 -f {anchor_home} .
```

La première commande montre la ligne du commentaire. La seconde calcule le `DS` de l'ancre : le premier
nombre après `DS` doit être le même key tag.
""": """
**Hint 3.** On `m1`:

```
dig +multi @{resolver_ip} . DNSKEY | grep 'key id'
dnssec-dsfromkey -2 -f {anchor_home} .
```

The first command shows the line of the comment. The second one computes the `DS` of the anchor: the
first number after `DS` must be the same key tag.
""",
    """
**Réponse.** {tag} (`; KSK; alg = ECDSAP256SHA256 ; key id = {tag}`).
""": """
**Answer.** {tag} (`; KSK; alg = ECDSAP256SHA256 ; key id = {tag}`).
""",
    "resolver valide www.{partner} : drapeau ad et RRSIG": "resolver validates www.{partner}: ad flag and RRSIG",
    "www.{bogus} donne SERVFAIL, et son adresse avec +cd": "www.{bogus} gives SERVFAIL, and its address with +cd",
    "www.{plain} (sans DS) est servi, sans ad": "www.{plain} (without DS) is served, without ad",
    "un nom inexistant de {partner} : NXDOMAIN avec ad": "a nonexistent name of {partner}: NXDOMAIN with ad",
    "le journal d'unbound note l'échec de validation de {bogus}": "the journal of unbound records the validation failure of {bogus}",
    "le key tag de la clé de la racine": "the key tag of the key of the root",
    "Partie 2 — Signer {domain} avec NSEC3 et publier son DS": "Part 2 — Signing {domain} with NSEC3 and publishing its DS",
    "Signer {domain}": "Signing {domain}",
    """
Sections @@ref:signing@@ et @@ref:nsec@@. Sur **`ns1`** (`{ns1_ip}`), `{domain}` est servie, non
signée, depuis `{zone_file}`, déclarée dans `{named_local}`.

1. Déclarez dans `{named_local}` une politique à vous (le nom de votre choix) : une CSK `ecdsa256`
   (algorithme 13) sans fin de vie, et `nsec3param iterations 0 optout no salt-length 0;` ; donnez-la à
   la zone (`dnssec-policy "…";`).
2. `named-checkconf`, `rndc reconfig`, puis `rndc dnssec -status {domain}` et `ls -l {key_dir} {zone_dir}`.
3. Depuis `m1` : `dig +dnssec @{ns1_ip} {domain} DNSKEY`, `dig +dnssec @{ns1_ip} www.{domain}`,
   `dig +dnssec @{ns1_ip} nosuchname.{domain}` (les `NSEC3`) et `dig @{ns1_ip} {domain} NSEC3PARAM`.
""": """
Sections @@ref:signing@@ and @@ref:nsec@@. On **`ns1`** (`{ns1_ip}`), `{domain}` is served,
unsigned, from `{zone_file}`, declared in `{named_local}`.

1. Declare in `{named_local}` a policy of your own (the name of your choice): an `ecdsa256` CSK
   (algorithm 13) without end of life, and `nsec3param iterations 0 optout no salt-length 0;`; give it
   to the zone (`dnssec-policy "…";`).
2. `named-checkconf`, `rndc reconfig`, then `rndc dnssec -status {domain}` and `ls -l {key_dir} {zone_dir}`.
3. From `m1`: `dig +dnssec @{ns1_ip} {domain} DNSKEY`, `dig +dnssec @{ns1_ip} www.{domain}`,
   `dig +dnssec @{ns1_ip} nosuchname.{domain}` (the `NSEC3` records) and `dig @{ns1_ip} {domain} NSEC3PARAM`.
""",
    """
**Indice 1.** Une politique à soi, la ligne qui la donne à la zone et `rndc dnssec -status` sont dans la section
@@ref:signing@@ ; ce que veut dire `nsec3param`, et comment le vérifier, dans la section @@ref:nsec@@.
""": """
**Hint 1.** A policy of one's own, the line that gives it to the zone and `rndc dnssec -status` are in section
@@ref:signing@@; the meaning of `nsec3param`, and how to check it, in section @@ref:nsec@@.
""",
    """
**Indice 2.**

- Le bloc `dnssec-policy "…" {{ … }};` se place au premier niveau de `named.conf.local`, avant le bloc
  `zone` ; dans la zone, une simple ligne le désigne par le même nom.
- Ne modifiez pas `{zone_file}` : BIND écrit la version signée à côté, dans `{zone_file}.signed`.
- Un `NXDOMAIN` avec des `NSEC` au lieu de `NSEC3`, ou une réponse vide à `{domain} NSEC3PARAM` : la zone
  suit une politique sans `nsec3param` (la politique `default`, par exemple).
- Pas de `RRSIG` dans `dig +dnssec` : il manque `dnssec-policy` dans la zone, ou `rndc reconfig`.
- Des `NSEC3` qui commencent par `1 1 0` au lieu de `1 0 0` : la zone a été signée avec `optout yes`, et
  corriger la ligne ne suffit pas. Retirez la ligne `nsec3param`, `rndc reconfig`, remettez-la avec
  `optout no`, `rndc reconfig`.
""": """
**Hint 2.**

- The block `dnssec-policy "…" {{ … }};` goes at the top level of `named.conf.local`, before the `zone`
  block; in the zone, a single line refers to it by the same name.
- Do not change `{zone_file}`: BIND writes the signed version beside it, in `{zone_file}.signed`.
- An `NXDOMAIN` with `NSEC` instead of `NSEC3` records, or an empty answer to `{domain} NSEC3PARAM`: the
  zone follows a policy without `nsec3param` (the `default` policy, for example).
- No `RRSIG` in `dig +dnssec`: `dnssec-policy` is missing in the zone, or `rndc reconfig`.
- `NSEC3` records that start with `1 1 0` instead of `1 0 0`: the zone was signed with `optout yes`, and
  correcting the line is not enough. Take the `nsec3param` line out, `rndc reconfig`, put it back with
  `optout no`, `rndc reconfig`.
""",
    """
**Indice 3.** Sur `ns1`, `{named_local}` en entier :

```
{conf}```

puis `named-checkconf`, `rndc reconfig`, et quelques secondes plus tard `rndc dnssec -status {domain}`.
""": """
**Hint 3.** On `ns1`, the whole of `{named_local}`:

```
{conf}```

then `named-checkconf`, `rndc reconfig`, and a few seconds later `rndc dnssec -status {domain}`.
""",
    """
**Solution.** `{named_local}` :

```
{conf}```

puis `named-checkconf && rndc reconfig`. BIND crée la clé dans `{key_dir}` et la version signée
`{zone_file}.signed`. Évaluation : la `DNSKEY` `257` d'algorithme 13 avec `aa` et un `RRSIG` sur `www`,
un `NXDOMAIN` avec, en `AUTHORITY`, des `NSEC3` sans *opt-out* (`1 0 0 -`, et non `1 1 0 -`), et le
`NSEC3PARAM` `1 0 0 -` (ses drapeaux restent à `0` même avec *opt-out*).
""": """
**Solution.** `{named_local}`:

```
{conf}```

then `named-checkconf && rndc reconfig`. BIND creates the key in `{key_dir}` and the signed version
`{zone_file}.signed`. Evaluation: the `257` `DNSKEY` of algorithm 13 with `aa` and an `RRSIG` on `www`,
an `NXDOMAIN` with, in `AUTHORITY`, `NSEC3` records without opt-out (`1 0 0 -`, not `1 1 0 -`), and the
`NSEC3PARAM` `1 0 0 -` (its flags stay at `0` even with opt-out).
""",
    "Publier le DS de {domain}": "Publishing the DS of {domain}",
    """
Section @@ref:ds@@. Le registre (`tld`, `{tld_ip}`) délègue déjà `{domain}` à `ns1`, sans `DS`.

1. Calculez le `DS` de votre clé (`dnssec-dsfromkey -2` sur le fichier `.key` de `{key_dir}`).
2. Publiez-le chez le registre avec `nsupdate` et la clé `{key_registry}` (zone `{tld}.`, TTL 300) ;
   vérifiez avec `dig +norecurse @{tld_ip} {domain} DS`.
3. Prévenez BIND : `rndc dnssec -checkds published {domain}`, puis `rndc dnssec -status {domain}`.
4. Depuis `m2`, dont le résolveur valide : `dig www.{domain}` et `dig nosuchname.{domain}` (drapeau
   `ad`), `delv -a /shared/root-anchor.bind www.{domain}`.
""": """
Section @@ref:ds@@. The registry (`tld`, `{tld_ip}`) already delegates `{domain}` to `ns1`, without `DS`.

1. Compute the `DS` of your key (`dnssec-dsfromkey -2` on the `.key` file of `{key_dir}`).
2. Publish it at the registry with `nsupdate` and the key `{key_registry}` (zone `{tld}.`, TTL 300);
   check with `dig +norecurse @{tld_ip} {domain} DS`.
3. Tell BIND: `rndc dnssec -checkds published {domain}`, then `rndc dnssec -status {domain}`.
4. From `m2`, whose resolver validates: `dig www.{domain}` and `dig nosuchname.{domain}` (the `ad`
   flag), `delv -a /shared/root-anchor.bind www.{domain}`.
""",
    """
**Indice 1.** Le calcul du `DS`, l'envoi au registre et `rndc dnssec -checkds` sont, dans cet ordre, dans la section
@@ref:ds@@ ; le secret de la clé TSIG est dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** The computation of the `DS`, sending it to the registry and `rndc dnssec -checkds` are, in this order,
in section @@ref:ds@@; the secret of the TSIG key is in the table of the values of your instance.
""",
    """
**Indice 2.**

- Le `DS` se publie dans la zone du parent, `{tld}.`, au nom `{domain}.`. Un `DS`, ce sont quatre
  valeurs : key tag, `13`, `2`, empreinte. Recopiez-les toutes.
- Plusieurs fichiers `K{domain}.+*.key` dans `{key_dir}` : gardez la clé dont
  `rndc dnssec -status {domain}` donne `goal: omnipresent`, et nommez-la à BIND :
  `rndc dnssec -checkds -key NNNNN published {domain}`.
- `SERVFAIL` depuis `m2` après la publication : le `DS` publié ne correspond pas à la clé. Comparez
  `dig +norecurse @{tld_ip} {domain} DS` et `dnssec-dsfromkey`, et retirez le faux par `update delete` ;
  le résolveur garde le faux cinq minutes (son TTL).
- `m2` montre encore une réponse sans `ad` ? Pendant cinq minutes au plus, son résolveur se souvient d'une
  zone sans `DS`, et il garde une heure les réponses déjà reçues : attendez, puis essayez un autre nom de
  `{domain}`.
""": """
**Hint 2.**

- The `DS` is published in the zone of the parent, `{tld}.`, at the name `{domain}.`. A `DS` is four
  values: key tag, `13`, `2`, digest. Copy them all.
- Several files `K{domain}.+*.key` in `{key_dir}`: keep the key for which
  `rndc dnssec -status {domain}` gives `goal: omnipresent`, and name it to BIND:
  `rndc dnssec -checkds -key NNNNN published {domain}`.
- `SERVFAIL` from `m2` after the publication: the published `DS` does not match the key. Compare
  `dig +norecurse @{tld_ip} {domain} DS` and `dnssec-dsfromkey`, and remove the wrong one with
  `update delete`; the resolver keeps the wrong one for five minutes (its TTL).
- `m2` still shows an answer without `ad`? For up to five minutes, its resolver remembers a zone without a
  `DS`, and it keeps for an hour the answers already received: wait, then try another name of `{domain}`.
""",
    """
**Indice 3.** Sur `ns1`, quand la zone est signée :

```
cd {key_dir}
DS=$(dnssec-dsfromkey -2 K{domain}.+013+*.key | cut -d' ' -f4-)
echo "$DS"
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' "update add {domain}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

`echo` doit montrer une seule ligne : le key tag, `13`, `2` et l'empreinte.
""": """
**Hint 3.** On `ns1`, once the zone is signed:

```
cd {key_dir}
DS=$(dnssec-dsfromkey -2 K{domain}.+013+*.key | cut -d' ' -f4-)
echo "$DS"
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' "update add {domain}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

`echo` must show a single line: the key tag, `13`, `2` and the digest.
""",
    """
**Solution.** Sur `ns1`, le `DS` calculé à partir de la clé que BIND a créée, envoyé au registre, et
BIND prévenu :

```
cd {key_dir}
dnssec-dsfromkey -2 K{domain}.+013+*.key        # {domain}. IN DS <tag> 13 2 <EMPREINTE>
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update add {domain}. 300 DS <tag> 13 2 <EMPREINTE>' send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

Évaluation : le `DS` publié par le registre correspond à une `DNSKEY` `257` servie par `ns1` ;
`www.{domain}` = `{www}` et un nom inexistant résolus **avec `ad`** par le résolveur de la sonde de
`net2` ; et le fichier `.state` de cette clé porte la ligne `DSPublish:` (écrite par
`rndc dnssec -checkds published`).
""": """
**Solution.** On `ns1`, the `DS` computed from the key BIND created, sent to the registry, and BIND
told:

```
cd {key_dir}
dnssec-dsfromkey -2 K{domain}.+013+*.key        # {domain}. IN DS <tag> 13 2 <DIGEST>
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update add {domain}. 300 DS <tag> 13 2 <DIGEST>' send \\
  | nsupdate -y hmac-sha256:{key_registry}:{secret}
rndc dnssec -checkds published {domain}
```

Evaluation: the `DS` published by the registry matches a `257` `DNSKEY` served by `ns1`;
`www.{domain}` = `{www}` and a nonexistent name resolved **with `ad`** by the resolver of the probe of
`net2`; and the `.state` file of this key holds the line `DSPublish:` (written by
`rndc dnssec -checkds published`).
""",
    "ns1 sert {domain} signée : DNSKEY 257 d'algorithme 13, RRSIG": "ns1 serves {domain} signed: a 257 DNSKEY of algorithm 13, RRSIG records",
    "NSEC3 sans itération, ni sel, ni opt-out (1 0 0 -)": "NSEC3 without iterations, salt nor opt-out (1 0 0 -)",
    "le registre publie le DS de la clé de {domain}": "the registry publishes the DS of the key of {domain}",
    "www.{domain} est validé (ad) par un résolveur de net2": "www.{domain} is validated (ad) by a resolver of net2",
    "un nom inexistant de {domain} : NXDOMAIN avec ad": "a nonexistent name of {domain}: NXDOMAIN with ad",
    "le DS est publié et BIND le sait (rndc dnssec -checkds)": "the DS is published and BIND knows it (rndc dnssec -checkds)",
    "Partie 3 — Parcourir une zone signée": "Part 3 — Walking a signed zone",
    "La chaîne NSEC de {partner}": "The NSEC chain of {partner}",
    """
Section @@ref:nsec@@. `{partner}` est signée avec des `NSEC` ; son serveur (`tld`, `{tld_ip}`) refuse
les transferts de zone. Depuis `m1`, parcourez la chaîne des `NSEC` à partir du sommet :
`dig +short @{tld_ip} {partner} NSEC`, puis le `NSEC` du nom qu'il désigne, et ainsi de suite jusqu'à
revenir au sommet. Notez chaque nom et les types qu'il porte.

Un seul nom, en dehors du sommet, porte un enregistrement `TXT` : il contient un mot de code.

**Questions.**

- le mot de code (le texte de ce `TXT`) : @@{{code_word:.+}}@@
- le nombre de noms de la chaîne des `NSEC`, sommet compris : @@{{names:[0-9]+}}@@
""": """
Section @@ref:nsec@@. `{partner}` is signed with `NSEC` records; its server (`tld`, `{tld_ip}`) refuses
zone transfers. From `m1`, walk the chain of the `NSEC` records from the apex:
`dig +short @{tld_ip} {partner} NSEC`, then the `NSEC` of the name it points to, and so on until you
are back at the apex. Write down each name and the types it holds.

A single name, apart from the apex, holds a `TXT` record: it contains a code word.

**Questions.**

- the code word (the text of this `TXT`): @@{{code_word:.+}}@@
- the number of names of the chain of the `NSEC` records, apex included: @@{{names:[0-9]+}}@@
""",
    """
**Indice 1.** La promenade est montrée pas à pas dans la section @@ref:nsec@@. Dans chaque réponse, le premier mot est
le **nom suivant**, le reste la liste des types du nom demandé. Le mot de code se lit dans la réponse
`TXT` du nom dont la liste contient ce type ; le nombre de noms est celui des `NSEC` que vous avez
demandés, celui de `{partner}` compris.
""": """
**Hint 1.** The walk is shown step by step in section @@ref:nsec@@. In each answer, the first word is the **next
name**, the rest the list of the types of the name queried. The code word is read in the `TXT` answer of
the name whose list holds that type; the number of names is the number of `NSEC` records you asked for,
the one of `{partner}` included.
""",
    """
**Indice 2.**

- La chaîne est finie quand le nom suivant est de nouveau `{partner}.` : ne le comptez pas deux fois.
- Le sommet porte lui aussi un `TXT`, sans intérêt ici : cherchez l'autre nom.
- Une réponse vide : le nom est mal recopié, il n'existe pas. Demandez les noms complets, tels que la
  réponse précédente les écrit.
- Le mot de code est le texte entre guillemets, en entier.
""": """
**Hint 2.**

- The chain ends when the next name is `{partner}.` again: do not count it twice.
- The apex has a `TXT` as well, of no interest here: look for the other name.
- An empty answer: the name is badly copied, it does not exist. Ask for the full names, as the previous
  answer writes them.
- The code word is the text between the quotes, the whole of it.
""",
    """
**Indice 3.** Une boucle à taper sur `m1`, qui écrit une ligne par nom de la chaîne :

```
n={partner}.
while r=$(dig +short @{tld_ip} $n NSEC) && [ -n "$r" ]; do
    echo "$n -> $r"
    n=${{r%% *}}
    [ $n = {partner}. ] && break
done
```

Comptez les lignes. Puis, pour le nom qui a `TXT` dans sa liste et n'est pas le sommet :
`dig +short @{tld_ip} NOM TXT`.
""": """
**Hint 3.** A loop to type on `m1`, which writes one line per name of the chain:

```
n={partner}.
while r=$(dig +short @{tld_ip} $n NSEC) && [ -n "$r" ]; do
    echo "$n -> $r"
    n=${{r%% *}}
    [ $n = {partner}. ] && break
done
```

Count the lines. Then, for the name that has `TXT` in its list and is not the apex:
`dig +short @{tld_ip} NAME TXT`.
""",
    """
**Réponses.** Le mot de code `{code}` (`dig +short @{tld_ip} {hidden} TXT`), et {count} noms :

```
{listing}
```
""": """
**Answers.** The code word `{code}` (`dig +short @{tld_ip} {hidden} TXT`), and {count} names:

```
{listing}
```
""",
    "le mot de code trouvé au bout de la chaîne NSEC": "the code word found along the NSEC chain",
    "le nombre de noms de la chaîne NSEC": "the number of names of the NSEC chain",
    "Partie 4 — DANE et SSHFP": "Part 4 — DANE and SSHFP",
    "Publier les SSHFP et le TLSA de {www}": "Publishing the SSHFP and the TLSA of {www}",
    """
Section @@ref:dane@@. `{srv}` est une zone signée et dynamique servie par `tld` ; `{www}` → `{web_ip}`
est la machine `web`, qui sert HTTPS (nginx, port 443) et SSH. La clé `{key_dane}` permet d'y écrire
les `SSHFP` et `TLSA` (`nsupdate`, serveur `{tld_ip}`, zone `{srv}.`).

1. Les `SSHFP` de `{www}` : sur `web`, `ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub`
   (ou, depuis `m1`, `ssh-keyscan -D {web_ip}` en corrigeant le nom) ; publiez-les (TTL 300).
2. Le `TLSA 3 1 1` de `{tlsa}` : récupérez le certificat depuis `m1` (`openssl s_client`), calculez le
   hachage de sa clé publique, publiez l'enregistrement.
3. Depuis `m2` : `dig +dnssec {www} SSHFP` et `dig +dnssec {tlsa} TLSA` (drapeau `ad`), puis le
   contrôle DANE avec `openssl s_client -dane_tlsa_domain … -dane_tlsa_rrdata …`.
""": """
Section @@ref:dane@@. `{srv}` is a signed and dynamic zone served by `tld`; `{www}` → `{web_ip}` is
the machine `web`, which serves HTTPS (nginx, port 443) and SSH. The key `{key_dane}` lets you write
its `SSHFP` and `TLSA` records there (`nsupdate`, server `{tld_ip}`, zone `{srv}.`).

1. The `SSHFP` records of `{www}`: on `web`, `ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub`
   (or, from `m1`, `ssh-keyscan -D {web_ip}`, fixing the name); publish them (TTL 300).
2. The `TLSA 3 1 1` of `{tlsa}`: fetch the certificate from `m1` (`openssl s_client`), compute the
   hash of its public key, publish the record.
3. From `m2`: `dig +dnssec {www} SSHFP` and `dig +dnssec {tlsa} TLSA` (the `ad` flag), then the DANE
   check with `openssl s_client -dane_tlsa_domain … -dane_tlsa_rrdata …`.
""",
    """
**Indice 1.** Les champs d'un `TLSA`, les commandes qui calculent le hachage, celles qui écrivent les `SSHFP` et le
contrôle par `openssl s_client` sont dans la section @@ref:dane@@ ; un dialogue `nsupdate`, dans la
section @@ref:ds@@ ; le secret de la clé TSIG, dans le tableau des valeurs de votre instance.
""": """
**Hint 1.** The fields of a `TLSA`, the commands that compute the hash, those that write the `SSHFP` records and the
check with `openssl s_client` are in section @@ref:dane@@; an `nsupdate` dialogue, in section
@@ref:ds@@; the secret of the TSIG key, in the table of the values of your instance.
""",
    """
**Indice 2.**

- Ici la zone à modifier est `{srv}.` elle-même, pas celle du registre. `update failed: REFUSED` : autre
  zone, ou autre type que `SSHFP` et `TLSA`.
- `3 1 1` : le hachage de la **clé publique** au format DER, pas celui du certificat entier. Avec un
  mauvais hachage, `openssl s_client` répond `no matching DANE TLSA records`.
- Le `TLSA` se publie au nom `{tlsa}.`, pas à `{www}.` ; les `SSHFP` à `{www}.`, sans port.
- `ssh-keygen -r` écrit deux lignes par clé : `4 1` (SHA-1) et `4 2` (SHA-256). Il faut au moins la
  seconde. Un enregistrement faux à côté des bons se retire par `update delete`.
""": """
**Hint 2.**

- Here the zone to change is `{srv}.` itself, not the one of the registry. `update failed: REFUSED`:
  another zone, or a type other than `SSHFP` and `TLSA`.
- `3 1 1`: the hash of the **public key** in DER format, not the one of the whole certificate. With a
  wrong hash, `openssl s_client` answers `no matching DANE TLSA records`.
- The `TLSA` is published at the name `{tlsa}.`, not at `{www}.`; the `SSHFP` records at `{www}.`,
  without a port.
- `ssh-keygen -r` writes two lines per key: `4 1` (SHA-1) and `4 2` (SHA-256). At least the second one is
  needed. A wrong record beside the good ones is removed with `update delete`.
""",
    """
**Indice 3.** Sur `web`, les lignes `SSHFP` et le hachage de la clé publique du certificat :

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub | sed 's/ IN / 300 /; s/^/update add /' > /tmp/fp
openssl s_client -connect {web_ip}:443 -servername {www} < /dev/null 2>/dev/null | openssl x509 > /tmp/www.pem
H=$(openssl x509 -in /tmp/www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r)
echo "update add {tlsa}. 300 TLSA 3 1 1 ${{H%% *}}" >> /tmp/fp
cat /tmp/fp
```

`cat` doit montrer trois lignes `update add`. Si elles sont bonnes, envoyez-les :

```
(printf '%s\\n' 'server {tld_ip}' 'zone {srv}.'; cat /tmp/fp; echo send) \\
  | nsupdate -y hmac-sha256:{key_dane}:{secret}
```
""": """
**Hint 3.** On `web`, the `SSHFP` lines and the hash of the public key of the certificate:

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub | sed 's/ IN / 300 /; s/^/update add /' > /tmp/fp
openssl s_client -connect {web_ip}:443 -servername {www} < /dev/null 2>/dev/null | openssl x509 > /tmp/www.pem
H=$(openssl x509 -in /tmp/www.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r)
echo "update add {tlsa}. 300 TLSA 3 1 1 ${{H%% *}}" >> /tmp/fp
cat /tmp/fp
```

`cat` must show three `update add` lines. If they are right, send them:

```
(printf '%s\\n' 'server {tld_ip}' 'zone {srv}.'; cat /tmp/fp; echo send) \\
  | nsupdate -y hmac-sha256:{key_dane}:{secret}
```
""",
    """
**Solution.** Sur `web` (les `SSHFP` de la clé Ed25519, et le `TLSA` de la clé publique du
certificat) :

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub
openssl x509 -in {cert} -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

puis, avec les valeurs obtenues (le `TLSA` de ce projet est `{tlsa_rdata}`) :

```
nsupdate -y hmac-sha256:{key_dane}:{secret}
> server {tld_ip}
> zone {srv}.
> update add {www}. 300 SSHFP 4 1 <SHA-1>
> update add {www}. 300 SSHFP 4 2 <SHA-256>
> update add {tlsa}. 300 TLSA {tlsa_rdata}
> send
```

Évaluation : les `SSHFP` de `{www}`, validés (`ad`) par le résolveur de la sonde de `net2`,
correspondent tous aux clés d'hôte de `web` (au moins une empreinte SHA-256) ; `ssh` lancé depuis la
sonde de `net1` (`VerifyHostKeyDNS=yes`, `StrictHostKeyChecking=yes`, sans `known_hosts`) fait
confiance à la clé ; le `TLSA` validé est celui du certificat (ou un autre que le contrôle DANE
accepte) ; `openssl s_client -dane_…` depuis la sonde répond `Verification: OK`.
""": """
**Solution.** On `web` (the `SSHFP` records of the Ed25519 key, and the `TLSA` of the public key of
the certificate):

```
ssh-keygen -r {www}. -f /etc/ssh/ssh_host_ed25519_key.pub
openssl x509 -in {cert} -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

then, with the values obtained (the `TLSA` of this project is `{tlsa_rdata}`):

```
nsupdate -y hmac-sha256:{key_dane}:{secret}
> server {tld_ip}
> zone {srv}.
> update add {www}. 300 SSHFP 4 1 <SHA-1>
> update add {www}. 300 SSHFP 4 2 <SHA-256>
> update add {tlsa}. 300 TLSA {tlsa_rdata}
> send
```

Evaluation: the `SSHFP` records of `{www}`, validated (`ad`) by the resolver of the probe of `net2`,
all match the host keys of `web` (at least one SHA-256 fingerprint); `ssh` run from the probe of
`net1` (`VerifyHostKeyDNS=yes`, `StrictHostKeyChecking=yes`, no `known_hosts`) trusts the key; the
validated `TLSA` is the one of the certificate (or another one the DANE check accepts);
`openssl s_client -dane_…` from the probe answers `Verification: OK`.
""",
    "Le client ssh de m1": "The ssh client of m1",
    """
Section @@ref:dane@@. On veut que `ssh {www}` sur `m1` fasse confiance à la clé de `web` grâce au DNS,
sans poser de question.

1. Sur `m1`, `ssh -v -o VerifyHostKeyDNS=yes {www}` : que dit-il des empreintes ? Pourquoi ?
2. Faites de `isp` (`{isp_ip}`, un résolveur validant) le résolveur de `m1`, avec `options trust-ad`
   dans `/etc/resolv.conf`, et écrivez `VerifyHostKeyDNS yes` dans `{ssh_conf}`.
3. `ssh -v {www}` : `found … secure fingerprints in DNS`, `matching host key fingerprint found in DNS`,
   puis la demande d'authentification (vous n'avez pas de compte sur `web` : `Ctrl-C`).
""": """
Section @@ref:dane@@. We want `ssh {www}` on `m1` to trust the key of `web` thanks to the DNS,
without asking a question.

1. On `m1`, `ssh -v -o VerifyHostKeyDNS=yes {www}`: what does it say about the fingerprints? Why?
2. Make `isp` (`{isp_ip}`, a validating resolver) the resolver of `m1`, with `options trust-ad` in
   `/etc/resolv.conf`, and write `VerifyHostKeyDNS yes` in `{ssh_conf}`.
3. `ssh -v {www}`: `found … secure fingerprints in DNS`, `matching host key fingerprint found in DNS`,
   then the authentication prompt (you have no account on `web`: `Ctrl-C`).
""",
    """
**Indice 1.** Les deux conditions pour qu'une empreinte soit « sûre » sont à la fin de la section @@ref:dane@@ ; ce
que fait la glibc du drapeau `ad`, à la fin de la section @@ref:chain@@.
""": """
**Hint 1.** The two conditions for a fingerprint to be "secure" are at the end of section @@ref:dane@@; what the
glibc does with the `ad` flag, at the end of section @@ref:chain@@.
""",
    """
**Indice 2.**

- `found … insecure fingerprints in DNS` : l'une des deux conditions manque. `dig {www} SSHFP` sans `ad` :
  c'est le résolveur ; avec `ad` : c'est `options trust-ad`.
- Aucune ligne `fingerprints in DNS` : `VerifyHostKeyDNS` n'est pas lu (le fichier doit finir par
  `.conf`), ou les `SSHFP` ne sont pas encore publiés.
- `/etc/resolv.conf` : une seule ligne `nameserver`. Avec deux, l'ancien résolveur peut encore répondre.
""": """
**Hint 2.**

- `found … insecure fingerprints in DNS`: one of the two conditions is missing. `dig {www} SSHFP` without
  `ad`: it is the resolver; with `ad`: it is `options trust-ad`.
- No `fingerprints in DNS` line: `VerifyHostKeyDNS` is not read (the file must end with `.conf`), or the
  `SSHFP` records are not published yet.
- `/etc/resolv.conf`: a single `nameserver` line. With two, the old resolver may still answer.
""",
    """
**Indice 3.** Sur `m1`, `/etc/resolv.conf` en entier :

```
nameserver {isp_ip}
options trust-ad
```

et dans `{ssh_conf}` :

```
VerifyHostKeyDNS yes
```
""": """
**Hint 3.** On `m1`, the whole of `/etc/resolv.conf`:

```
nameserver {isp_ip}
options trust-ad
```

and in `{ssh_conf}`:

```
VerifyHostKeyDNS yes
```
""",
    """
**Solution.** Avant : `found 2 insecure fingerprints in DNS` (le résolveur du site ne valide pas, ou
la glibc a effacé `ad`) puis la question habituelle. Sur `m1`, `/etc/resolv.conf` :

```
nameserver {isp_ip}
options trust-ad
```

et `{ssh_conf}` : `VerifyHostKeyDNS yes`. Évaluation : `ssh -v -o BatchMode=yes` lancé sur `m1`, avec
sa propre configuration et sans `known_hosts`, trouve des empreintes **sûres** qui correspondent à la
clé de `web`.
""": """
**Solution.** Before: `found 2 insecure fingerprints in DNS` (the site's resolver does not validate,
or glibc cleared `ad`) then the usual question. On `m1`, `/etc/resolv.conf`:

```
nameserver {isp_ip}
options trust-ad
```

and `{ssh_conf}`: `VerifyHostKeyDNS yes`. Evaluation: `ssh -v -o BatchMode=yes` run on `m1`, with its
own configuration and without `known_hosts`, finds **secure** fingerprints that match the key of
`web`.
""",
    "les SSHFP de {www}, validés, correspondent aux clés de web": "the SSHFP records of {www}, validated, match the keys of web",
    "ssh fait confiance à la clé de web grâce aux SSHFP (sonde de net1)": "ssh trusts the key of web thanks to the SSHFP records (probe of net1)",
    "le TLSA de {tlsa}, validé, correspond au certificat de web": "the TLSA of {tlsa}, validated, matches the certificate of web",
    "openssl s_client vérifie le serveur HTTPS de web par DANE": "openssl s_client verifies the HTTPS server of web with DANE",
    "sur m1, ssh {www} fait confiance à la clé par le DNS (sa configuration)": "on m1, ssh {www} trusts the key through the DNS (its configuration)",
    "Partie 5 — Dépannage d'une zone signée et d'un résolveur": "Part 5 — Troubleshooting a signed zone and a resolver",
    "Réparer {oldsite} et oldres": "Repairing {oldsite} and oldres",
    """
Sections @@ref:manual@@ et @@ref:diagnosis@@. Une ancienne agence a laissé deux machines en panne.

**`legacy`** (`{legacy_ip}`) sert `{oldsite}`, une zone **signée à la main** : `{signed}`, produit par
`dnssec-signzone` à partir de `{source}` et de la clé de `{keys}`, et délégué par le registre avec son
`DS`. Il doit servir :

| nom | type | valeur |
|-----|------|--------|
| `{oldsite}` | NS | `ns.{oldsite}.` |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

et la zone doit **valider** : `www.{oldsite}` avec `ad` depuis n'importe quel résolveur validant.

**`oldres`** (`{oldres_ip}`) est le résolveur unbound de l'agence (`net1` et `net2` peuvent
l'interroger). Il doit **valider** avec l'ancre de la racine privée : `www.{partner}` avec `ad`,
`www.{bogus}` en `SERVFAIL`, et `www.{oldsite}` avec `ad`.

Il y a **deux pannes** : une du côté de la zone (sur `legacy`, ou dans ce que publie le registre : la
clé `{key}` permet de le corriger), une du côté de `oldres`. Trouvez-les et corrigez-les.

Pistes : depuis `m2`, `dig @{oldres_ip} …` avec et sans `+cd`, et
`delv -a /shared/root-anchor.bind +cdflag +vtrace www.{oldsite}` (par `isp`) ; `dig +norecurse @{tld_ip} {oldsite} DS` ;
`dig +dnssec @{legacy_ip} {oldsite} DNSKEY` et `… SOA` ; sur `oldres`, `journalctl -u unbound`,
`unbound-checkconf` et les fichiers de `/etc/unbound/unbound.conf.d/`.
""": """
Sections @@ref:manual@@ and @@ref:diagnosis@@. An old branch office left two broken machines.

**`legacy`** (`{legacy_ip}`) serves `{oldsite}`, a zone **signed by hand**: `{signed}`, produced by
`dnssec-signzone` from `{source}` and the key of `{keys}`, and delegated by the registry with its
`DS`. It must serve:

| name | type | value |
|------|------|-------|
| `{oldsite}` | NS | `ns.{oldsite}.` |
| `ns.{oldsite}` | A | `{legacy_ip}` |
| `www.{oldsite}` | A | `{www}` |
| `mail.{oldsite}` | A | `{mail}` |
| `{oldsite}` | MX | `10 mail.{oldsite}.` |

and the zone must **validate**: `www.{oldsite}` with `ad` from any validating resolver.

**`oldres`** (`{oldres_ip}`) is the unbound resolver of the branch office (`net1` and `net2` may query
it). It must **validate** with the anchor of the private root: `www.{partner}` with `ad`,
`www.{bogus}` in `SERVFAIL`, and `www.{oldsite}` with `ad`.

There are **two faults**: one on the side of the zone (on `legacy`, or in what the registry
publishes: the key `{key}` lets you fix it), one on the side of `oldres`. Find them and fix them.

Hints: from `m2`, `dig @{oldres_ip} …` with and without `+cd`, and
`delv -a /shared/root-anchor.bind +cdflag +vtrace www.{oldsite}` (through `isp`); `dig +norecurse @{tld_ip} {oldsite} DS`;
`dig +dnssec @{legacy_ip} {oldsite} DNSKEY` and `… SOA`; on `oldres`, `journalctl -u unbound`,
`unbound-checkconf` and the files of `/etc/unbound/unbound.conf.d/`.
""",
    """
**Indice 1.** La méthode, du symptôme au maillon fautif, et les pannes classiques sont dans la section
@@ref:diagnosis@@, la commande qui re-signe une zone dans la section @@ref:manual@@, les options
oubliées qui masquent la validation dans la section @@ref:validation@@.
""": """
**Hint 1.** The method, from the symptom to the faulty link, and the classic failures are in section
@@ref:diagnosis@@, the command that signs a zone again in section @@ref:manual@@, the forgotten options
that hide the validation in section @@ref:validation@@.
""",
    """
**Indice 2.** Séparez les deux pannes : la zone se teste depuis `m2` par `isp`, sans passer par `oldres`.

- **La zone**, trois contrôles : `dig @{legacy_ip} {oldsite} DNSKEY` ne renvoie rien, les clés manquent
  dans le fichier signé ; `dig +dnssec @{legacy_ip} {oldsite} SOA` donne une expiration (la première des
  deux dates du `RRSIG`) déjà passée, il faut re-signer ; sinon, comparez le key tag du `DS`
  (`dig +norecurse @{tld_ip} {oldsite} DS`) à celui de la clé.
- **Le résolveur**, avec deux noms du registre : `dig @{oldres_ip} www.{partner}` en `SERVFAIL`, c'est
  l'ancre ; `www.{bogus}` servi au lieu de `SERVFAIL`, c'est une option qui affaiblit la validation : sans
  `ad` sur `www.{partner}`, `domain-insecure` ; avec `ad`, `val-permissive-mode`.
- Après une correction, un résolveur garde l'échec en cache une minute ou deux, et un `DS` faux cinq
  minutes (son TTL) : attendez, ou redémarrez unbound sur `oldres`.
""": """
**Hint 2.** Separate the two failures: the zone is tested from `m2` through `isp`, without `oldres`.

- **The zone**, three checks: `dig @{legacy_ip} {oldsite} DNSKEY` returns nothing, the keys are missing
  from the signed file; `dig +dnssec @{legacy_ip} {oldsite} SOA` gives an expiration (the first of the two
  dates of the `RRSIG`) already past, the zone must be signed again; else compare the key tag of the `DS`
  (`dig +norecurse @{tld_ip} {oldsite} DS`) with the one of the key.
- **The resolver**, with two names of the registry: `dig @{oldres_ip} www.{partner}` in `SERVFAIL`, it is
  the anchor; `www.{bogus}` served instead of `SERVFAIL`, it is an option that weakens the validation:
  without `ad` on `www.{partner}`, `domain-insecure`; with `ad`, `val-permissive-mode`.
- After a correction, a resolver keeps the failure in its cache for a minute or two, and a wrong `DS` for
  five minutes (its TTL): wait, or restart unbound on `oldres`.
""",
    """
**Indice 3.** Ces commandes remettent tout en ordre, quelles que soient les pannes. Sur `legacy`, re-signer, puis
publier le `DS` de la clé qui a signé :

```
cd {zone_dir}
dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name}
rndc reload {oldsite}
DS=$(dnssec-dsfromkey -2 {keys}/K{oldsite}.+013+*.key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' "update add {oldsite}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

Sur `oldres`, l'ancre de la racine, et les options oubliées retirées :

```
cp /shared/root-anchor.key {anchor}
sed -i '/domain-insecure/d; /val-permissive-mode/d' {dropin}
unbound-checkconf
systemctl restart unbound
```
""": """
**Hint 3.** These commands put everything in order, whatever the failures. On `legacy`, sign again, then publish the
`DS` of the key that signed:

```
cd {zone_dir}
dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name}
rndc reload {oldsite}
DS=$(dnssec-dsfromkey -2 {keys}/K{oldsite}.+013+*.key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' "update add {oldsite}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

On `oldres`, the anchor of the root, and the forgotten options removed:

```
cp /shared/root-anchor.key {anchor}
sed -i '/domain-insecure/d; /val-permissive-mode/d' {dropin}
unbound-checkconf
systemctl restart unbound
```
""",
    """
**Solution.** Les pannes de ce projet :

""": """
**Solution.** The faults of this project:

""",
    """
Une réparation complète, quelles que soient les pannes : sur `legacy`, re-signer la zone et la
recharger ; publier chez le registre le `DS` de la clé de `{keys}` ; sur `oldres`, l'ancre de la
racine, aucun reste, et redémarrer unbound :

```
cd {zone_dir} && dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name} && rndc reload {oldsite}
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' 'update add {oldsite}. 300 DS {ds}' send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

Sur `oldres` : `cp /shared/root-anchor.key {anchor}`, retirer la ligne fautive de `{dropin}`,
`unbound-checkconf && systemctl restart unbound`. Évaluation : `www.{oldsite}` validé par le résolveur
de la sonde de `net2` ; par `oldres`, `www.{partner}` avec `ad` **et** `www.{bogus}` en `SERVFAIL` ;
puis `www.{oldsite}` avec `ad` par `oldres`.

La zone signée par BIND (`dnssec-policy`, avec `file "{source}"` et `key-directory "{keys}"`) est acceptée
aussi, à condition de supprimer d'abord l'ancien `{signed}`, que BIND refuse de relire : son journal dit
`loading from master file … failed: not implemented`, puis `not loaded due to errors`.
""": """
A complete repair, whatever the faults: on `legacy`, sign the zone again and reload it; publish at
the registry the `DS` of the key of `{keys}`; on `oldres`, the anchor of the root, no leftover, and
restart unbound:

```
cd {zone_dir} && dnssec-signzone -S -z -K {keys} -o {oldsite} -f {signed_name} {source_name}
chown bind:bind {signed_name} && rndc reload {oldsite}
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {oldsite}. DS' 'update add {oldsite}. 300 DS {ds}' send \\
  | nsupdate -y hmac-sha256:{key}:{secret}
```

On `oldres`: `cp /shared/root-anchor.key {anchor}`, remove the faulty line of `{dropin}`,
`unbound-checkconf && systemctl restart unbound`. Evaluation: `www.{oldsite}` validated by the
resolver of the probe of `net2`; through `oldres`, `www.{partner}` with `ad` **and** `www.{bogus}` in
`SERVFAIL`; then `www.{oldsite}` with `ad` through `oldres`.

The zone signed by BIND (`dnssec-policy`, with `file "{source}"` and `key-directory "{keys}"`) is accepted
too, provided that the former `{signed}` is removed first: BIND refuses to read it again, and its journal
says `loading from master file … failed: not implemented`, then `not loaded due to errors`.
""",
    "www.{oldsite} est validé (ad) par un résolveur de net2": "www.{oldsite} is validated (ad) by a resolver of net2",
    "oldres valide : www.{partner} avec ad, www.{bogus} en SERVFAIL": "oldres validates: www.{partner} with ad, www.{bogus} in SERVFAIL",
    "oldres valide www.{oldsite}": "oldres validates www.{oldsite}",
    "Bonus — Un roulement de clé": "Bonus — A key rollover",
    "Changer la clé de {roll}": "Changing the key of {roll}",
    """
Section @@ref:rollover@@. `ns6` (`{ns6_ip}`) sert `{roll}`, signée par BIND avec la politique
`{policy}` (des délais de quelques secondes : voir `{named_local}`) ; le registre publie le `DS` de sa
clé actuelle. La clé `{key_roll}` permet de modifier ce `DS`.

1. `rndc dnssec -status {roll}` : notez le key tag de la clé.
2. Demandez un roulement : `rndc dnssec -rollover -key TAG {roll}`. Suivez `rndc dnssec -status {roll}`
   (environ 80 s) jusqu'à ce que la `dnskey` de la nouvelle clé soit `omnipresent` et son `ds`
   `rumoured`.
3. Remplacez le `DS` chez le registre (`dnssec-dsfromkey -2` sur la nouvelle clé de `{key_dir}` ;
   `nsupdate` : retirez l'ancien, ajoutez le nouveau), puis :
   `rndc dnssec -checkds -key NOUVELLE published {roll}` et
   `rndc dnssec -checkds -key ANCIENNE withdrawn {roll}`.
4. Depuis `m2`, `dig www.{roll}` garde son `ad` tout du long.
""": """
Section @@ref:rollover@@. `ns6` (`{ns6_ip}`) serves `{roll}`, signed by BIND with the policy
`{policy}` (delays of a few seconds: see `{named_local}`); the registry publishes the `DS` of its
current key. The key `{key_roll}` lets you change this `DS`.

1. `rndc dnssec -status {roll}`: write down the key tag of the key.
2. Ask for a rollover: `rndc dnssec -rollover -key TAG {roll}`. Follow `rndc dnssec -status {roll}`
   (about 80 s) until the `dnskey` of the new key is `omnipresent` and its `ds` `rumoured`.
3. Replace the `DS` at the registry (`dnssec-dsfromkey -2` on the new key of `{key_dir}`; `nsupdate`:
   remove the old one, add the new one), then:
   `rndc dnssec -checkds -key NEW published {roll}` and
   `rndc dnssec -checkds -key OLD withdrawn {roll}`.
4. From `m2`, `dig www.{roll}` keeps its `ad` all along.
""",
    """
**Indice 1.** Les étapes du changement d'une CSK, avec les états que montre `rndc dnssec -status`, sont dans la section
@@ref:rollover@@, au point « CSK avec `dnssec-policy` » ; le calcul d'un `DS` et son envoi, dans la
section @@ref:ds@@.
""": """
**Hint 1.** The steps of the change of a CSK, with the states that `rndc dnssec -status` shows, are in section
@@ref:rollover@@, in the item about a CSK with `dnssec-policy`; the computation of a `DS` and sending it,
in section @@ref:ds@@.
""",
    """
**Indice 2.**

- Ne remplacez pas le `DS` tout de suite : tant que la `dnskey` de la nouvelle clé est `rumoured`, des
  caches peuvent ne connaître que l'ancienne. Relancez `rndc dnssec -status {roll}` toutes les dix
  secondes.
- La nouvelle clé est celle dont l'état `goal` est `omnipresent` ; l'ancienne a `goal: hidden`.
- Dans le nom du fichier, le key tag a toujours cinq chiffres (`K{roll}.+013+00712.key` pour la clé 712) ;
  `-key` prend le nombre tel que `-status` le montre.
- Retirez l'ancien `DS` et ajoutez le nouveau dans le **même** envoi : la zone garde toujours un `DS`.
""": """
**Hint 2.**

- Do not replace the `DS` at once: as long as the `dnskey` of the new key is `rumoured`, some caches may
  know only the old one. Run `rndc dnssec -status {roll}` again every ten seconds.
- The new key is the one whose `goal` state is `omnipresent`; the old one has `goal: hidden`.
- In the file name, the key tag always has five digits (`K{roll}.+013+00712.key` for the key 712); `-key`
  takes the number as `-status` shows it.
- Remove the old `DS` and add the new one in the **same** message: the zone always keeps a `DS`.
""",
    """
**Indice 3.** Sur `ns6`, la clé de départ est {tag} :

```
rndc dnssec -rollover -key {tag} {roll}
```

Attendez (environ 80 s) que `rndc dnssec -status {roll}` montre `dnskey: omnipresent` et `ds: rumoured`
pour la nouvelle clé. Puis, en remplaçant `NOUVELLE` par son key tag :

```
NEW=NOUVELLE
DS=$(dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+$(printf %05d $NEW).key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' "update add {roll}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key $NEW published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```
""": """
**Hint 3.** On `ns6`, the key at the start is {tag}:

```
rndc dnssec -rollover -key {tag} {roll}
```

Wait (about 80 s) until `rndc dnssec -status {roll}` shows `dnskey: omnipresent` and `ds: rumoured` for
the new key. Then, replacing `NEWTAG` with its key tag:

```
NEW=NEWTAG
DS=$(dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+$(printf %05d $NEW).key | cut -d' ' -f4-)
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' "update add {roll}. 300 DS $DS" send \\
  | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key $NEW published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```
""",
    """
**Solution.** La clé de départ est {tag}. Sur `ns6` :

```
rndc dnssec -rollover -key {tag} {roll}
rndc dnssec -status {roll}          # jusqu'à « dnskey: omnipresent » pour la nouvelle clé NOUVELLE
dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+NOUVELLE.key      # cinq chiffres : 00712 pour la clé 712
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' \\
  'update add {roll}. 300 DS <le DS de la nouvelle clé>' send | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key NOUVELLE published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```

Évaluation : l'ensemble des `DNSKEY` de `{roll}` est signé par une clé autre que {tag} ; le `DS`
publié par le registre correspond à une nouvelle clé servie par `ns6` et plus à {tag} ; `www.{roll}` =
`{www}` reste validé par le résolveur de la sonde de `net2`, et BIND a noté la publication du nouveau
`DS` (`DSPublish:` dans le fichier `.state` de la nouvelle clé).
""": """
**Solution.** The key at the start is {tag}. On `ns6`:

```
rndc dnssec -rollover -key {tag} {roll}
rndc dnssec -status {roll}          # until "dnskey: omnipresent" for the new key NEW
dnssec-dsfromkey -2 {key_dir}/K{roll}.+013+NEW.key      # five digits: 00712 for key 712
printf '%s\\n' 'server {tld_ip}' 'zone {tld}.' 'update delete {roll}. DS' \\
  'update add {roll}. 300 DS <the DS of the new key>' send | nsupdate -y hmac-sha256:{key_roll}:{secret}
rndc dnssec -checkds -key NEW published {roll}
rndc dnssec -checkds -key {tag} withdrawn {roll}
```

Evaluation: the set of `DNSKEY` records of `{roll}` is signed by a key other than {tag}; the `DS`
published by the registry matches a new key served by `ns6` and no longer {tag}; `www.{roll}` =
`{www}` stays validated by the resolver of the probe of `net2`, and BIND has recorded the publication of
the new `DS` (`DSPublish:` in the `.state` file of the new key).
""",
    "une nouvelle clé signe les DNSKEY de {roll}": "a new key signs the DNSKEY records of {roll}",
    "le registre publie le DS de la nouvelle clé, et non plus celui de "
                                              "l'ancienne": "the registry publishes the DS of the new key, and no longer the one of the old key",
    "BIND sait que le DS a changé, et www.{roll} reste validé": "BIND knows that the DS has changed, and www.{roll} stays validated",
    "- `ds_mismatch` : le registre publie pour `{oldsite}` le `DS` d'une autre clé (tag "
                          "{other}) alors que la zone est signée avec la clé {tag} : la chaîne est cassée, la zone "
                          "est *bogus*. Publier le bon `DS` avec la clé `{key}`.": "- `ds_mismatch`: the registry publishes for `{oldsite}` the `DS` of another key (tag {other}) whereas the zone is signed with the key {tag}: the chain is broken, the zone is *bogus*. Publish the right `DS` with the key `{key}`.",
    "- `expired_sigs` : la zone a été signée avec des signatures déjà expirées "
                           "(`dnssec-signzone -P -s … -e …` dans le passé) ; `dig +dnssec @{legacy} {oldsite} SOA` "
                           "montre une expiration passée. Re-signer.": "- `expired_sigs`: the zone was signed with signatures already expired (`dnssec-signzone -P -s … -e …` in the past); `dig +dnssec @{legacy} {oldsite} SOA` shows an expiration in the past. Sign it again.",
    "- `missing_dnskey` : les `DNSKEY` et leur `RRSIG` ont été retirées du fichier signé ; "
                             "`dig @{legacy} {oldsite} DNSKEY` ne renvoie rien. Re-signer avec `-S`, qui les "
                             "remet.": "- `missing_dnskey`: the `DNSKEY` records and their `RRSIG` were removed from the signed file; `dig @{legacy} {oldsite} DNSKEY` returns nothing. Sign it again with `-S`, which puts them back.",
    "- `stale_anchor` : l'ancre de `oldres` ({anchor}) est une autre clé (tag {stale}) que "
                           "celle de la racine ({root}) : tout est *bogus*, même `www.{partner}`. Remettre l'ancre "
                           "de `/shared/root-anchor.key`.": "- `stale_anchor`: the anchor of `oldres` ({anchor}) is another key (tag {stale}) than the one of the root ({root}): everything is *bogus*, even `www.{partner}`. Put back the anchor of `/shared/root-anchor.key`.",
    "- `domain_insecure` : `domain-insecure: \"{tld}\"` dans `{dropin}` : rien sous "
                              "`{tld}.` n'est validé (pas de `ad`, `www.{bogus}` servi). Retirer la ligne.": "- `domain_insecure`: `domain-insecure: \"{tld}\"` in `{dropin}`: nothing under `{tld}.` is validated (no `ad`, `www.{bogus}` served). Remove the line.",
    "- `permissive` : `val-permissive-mode: yes` dans `{dropin}` : les réponses *bogus* sont "
                         "servies sans `ad` au lieu de `SERVFAIL`. Retirer la ligne.": "- `permissive`: `val-permissive-mode: yes` in `{dropin}`: the *bogus* answers are served without `ad` instead of `SERVFAIL`. Remove the line.",
}}
