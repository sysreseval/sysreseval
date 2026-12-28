"""TP courrier 1 : le courrier électronique en clair (SMTP, Postfix, alias, file d'attente, IMAP).

Le domaine des étudiants ``alpha.tp`` est sur ``lan1`` : le serveur ``mx1`` (à configurer), le poste
``pc1`` d'Alice et le serveur DNS ``dns1``.  Le réseau ``wan`` est « l'extérieur » : ``mx2`` (``beta.tp``,
pré-configuré) et le poste ``pc2`` de Bob, ``relay`` (``smtp.isp.tp``, le relais authentifié du
fournisseur d'accès, pré-configuré), ``mx3`` (``gamma.tp``, un serveur qui fonctionne : on y travaille
les alias et la file d'attente) et ``mx4`` (``zeta.tp``, un serveur en panne : le bonus de dépannage).
Le routeur ``r1`` relie les deux réseaux.  Chaque partie se fait sur sa propre machine et s'évalue
seule : une partie terminée rapporte tous ses points, quel que soit l'état des autres.

Les machines cachées ``h1`` (lan1) et ``h2`` (wan) envoient les messages de test de l'évaluation
(sonde ``lib/smtp_probe.py``) ; ce qui doit arriver est lu dans les Maildir puis effacé.  Les états
``part1`` … ``part7`` et ``bonus`` appliquent la solution d'une partie seule, ``final`` toute la
solution ; chaque question se termine par sa solution dans un bloc ``instructor()``.  La suite,
TLS, soumission authentifiée, LMTP / Sieve, SPF / DKIM / DMARC et anti-spam, est le TP ``mail2.py``.

Image : ``sysreseval/identity13`` (``images/identity13``, sur ``init13`` : Postfix, Dovecot, swaks, mutt).
"""

import base64
import random
import re
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Dict

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from grade_helpers import eval_tcp_server, test_dig
from ips import random_ipv4networks, random_ipv4s
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward
from smtp import (
    PROBE_HEADER,
    PROBE_QUERY_HEADER,
    ProbeResult,
    body_contains,
    deferred_to,
    dovecot_mail_location,
    doveconf_value,
    find_messages,
    get_maildir_messages,
    get_mailq,
    get_postconf,
    imap_query,
    install_smtp_probe,
    is_bounce,
    mailbox_cleanup_command,
    maildir_write_command,
    mynetworks_covers,
    parse_doveconf,
    parse_dsn,
    queue_token_cleanup_command,
    received_hops,
    relayhost_target,
    render_unbound_records,
    smtp_probe,
    smtp_query,
)
from state_helpers import create_user
from utils import random_password, random_sentence

default_language = "fr"
tr = make_tr(default_language)

title = tr("SMTP et IMAP : courrier électronique avec Postfix", en="SMTP and IMAP: electronic mail with Postfix")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the reference servers' configuration and the grader's probe.
export_kathara_project = False
# Every evaluation sends test messages that show up in the students' mail logs.
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

DOMAIN_A = "alpha.tp"  # lan1: mx1, pc1, dns1 (the students' domain)
DOMAIN_B = "beta.tp"  # wan: mx2, pc2 (reference)
DOMAIN_C = "gamma.tp"  # wan: mx3 (working server: aliases and queue, parts 5 and 6)
DOMAIN_Z = "zeta.tp"  # wan: mx4 (broken server: the bonus)
DOMAIN_ISP = "isp.tp"  # wan: relay = smtp.isp.tp, the provider's authenticated relay (part 4)
DOMAIN_DOWN = "delta.tp"  # its MX refuses every connection: deferred mail (part 6)
RELAY_HOST = f"smtp.{DOMAIN_ISP}"
RELAY_LOGIN = "alpha"  # the account of alpha.tp at the provider
NOREPLY = f"noreply@{DOMAIN_A}"  # what root@alpha.tp becomes on pc1 (smtp_generic_maps)
FQDN = {
    "dns1": f"dns1.{DOMAIN_A}", "r1": f"r1.{DOMAIN_A}", "mx1": f"mx1.{DOMAIN_A}", "pc1": f"pc1.{DOMAIN_A}",
    "h1": f"h1.{DOMAIN_A}", "mx2": f"mx2.{DOMAIN_B}", "pc2": f"pc2.{DOMAIN_B}", "h2": f"h2.{DOMAIN_B}",
    "relay": RELAY_HOST, "mx3": f"mx3.{DOMAIN_C}", "mx4": f"mx4.{DOMAIN_Z}",
}
# The identity13 image (images/identity13: init13 + postfix, dovecot, opendkim, policyd-spf, swaks, mutt, nslcd),
# written in full so that `sre preload-images` finds it.
MAIL_MACHINE = {
    "image": sre_docker_image("identity13"),
    "privileged": True,
    "entrypoint": "/sbin/init",
}
SYSTEMD_MACHINES = ["mx1", "pc1", "mx2", "relay", "mx3", "mx4"]  # real systemd (init13 image)
PROBES = ["h1", "h2"]
PROBE_USER = "sonde"  # mailbox of mx2 receiving the grader's relayed messages
MX2_USERS = ["bob", "dave", PROBE_USER]
MX3_USERS = ["erin", "frank"]
ZETA_USER = "zoe"
MX1_MAILDIRS = ["/home/alice/Maildir"]
MX2_MAILDIRS = [f"/home/{u}/Maildir" for u in MX2_USERS]
MX3_MAILDIRS = [f"/home/{u}/Maildir" for u in MX3_USERS]
MX4_MAILDIRS = [f"/home/{ZETA_USER}/Maildir"]
ALPHA_ZONE_FILE = "/etc/unbound/unbound.conf.d/alpha-tp.conf"
SASL_PASSWD_FILE = "/etc/postfix/sasl_passwd"  # imposed (its mode is graded)
GENERIC_FILE = "/etc/postfix/generic"
ALIAS_NAMES = ["contact", "support", "info", "secretariat", "accueil"]
ZETA_ALIAS = "contact"  # the alias added to mx4's /etc/aliases without newaliases (bonus)
PLUS_ADDRESS = f"erin+news@{DOMAIN_C}"
MAILDIR_WAIT = 15  # seconds the grader waits for Postfix to deliver what the probes sent
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    pw_alice: str = ""
    pw_bob: str = ""
    pw_dave: str = ""
    pw_sonde: str = ""
    pw_erin: str = ""
    pw_frank: str = ""
    pw_relay: str = ""  # account alpha at smtp.isp.tp (part 4)
    pw_zoe: str = ""
    secret1: str = ""  # part 1: sentence typed by hand in the SMTP dialogue
    alias_name: str = ""  # part 5: alias of gamma.tp delivered to erin and frank
    probe_token: str = ""  # X-SRE-Probe header of the grader's messages

    @classmethod
    def generate(cls):
        data = cls()
        for name in ("alice", "bob", "dave", "sonde", "erin", "frank", "relay", "zoe"):
            setattr(data, f"pw_{name}", random_password(8))
        data.secret1 = " ".join(w.rstrip(",") for w in random_sentence(3).split())
        data.alias_name = random.choice(ALIAS_NAMES)
        data.probe_token = secrets.token_hex(8)
        data.nets.lan1, data.nets.wan = random_ipv4networks(
            masks=[24, 24],
            from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")],
        )
        (data.ips.dns1, data.ips.r1_lan1, data.ips.mx1, data.ips.pc1, data.ips.h1) = random_ipv4s(data.nets.lan1, 5)
        (data.ips.r1_wan, data.ips.mx2, data.ips.pc2, data.ips.relay, data.ips.mx3, data.ips.mx4,
         data.ips.h2) = random_ipv4s(data.nets.wan, 7)
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dns1": {"color": "lightgrey"},
        "r1": {"allow_connection": False, "color": "lightgrey"},
        "mx1": {**MAIL_MACHINE, "color": "lightgreen"},
        "pc1": {**MAIL_MACHINE, "color": "lightyellow"},
        "mx2": {**MAIL_MACHINE, "color": "lightblue"},
        "pc2": {"image": sre_docker_image("identity13"), "color": "lightyellow"},  # mutt, swaks; no init
        "relay": {**MAIL_MACHINE, "color": "lightblue"},
        "mx3": {**MAIL_MACHINE, "color": "lightblue"},
        "mx4": {**MAIL_MACHINE, "color": "pink"},
        # Hidden helpers used only by the auto-grader (one per network).
        "h1": {"hidden": True},
        "h2": {"hidden": True},
    }
    _network_specs = {"lan1": {"color": "lightgreen"}, "wan": {"color": "lightblue"}}
    _topology = {
        "lan1": {"dns1": 0, "r1": 0, "mx1": 0, "pc1": 0, "h1": 0},
        "wan": {"r1": 1, "mx2": 0, "pc2": 0, "relay": 0, "mx3": 0, "mx4": 0, "h2": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")
        gw1, gw2 = d.ips.r1_lan1.ip, d.ips.r1_wan.ip
        self.net_config: Dict[str, NetConfigEntry] = {
            "r1": [([d.ips.r1_lan1], []), ([d.ips.r1_wan], [])],
            **{m: [([getattr(d.ips, m)], [(default, gw1)])] for m in ("dns1", "mx1", "pc1", "h1")},
            **{m: [([getattr(d.ips, m)], [(default, gw2)])] for m in ("mx2", "pc2", "relay", "mx3", "mx4", "h2")},
        }
        self.domain_of = {m: DOMAIN_A for m in ("dns1", "r1", "mx1", "pc1", "h1")}
        self.domain_of.update({"mx2": DOMAIN_B, "pc2": DOMAIN_B, "h2": DOMAIN_B, "relay": DOMAIN_ISP,
                               "mx3": DOMAIN_C, "mx4": DOMAIN_Z})

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Les acteurs du courrier électronique"), tag="actors")
            + tr("""

Une adresse `alice@alpha.tp` désigne une **boîte aux lettres** (`alice`) hébergée par un
**domaine** (`alpha.tp`). Le courrier électronique est un système **à relais** : le message est
remis de serveur en serveur, chacun le rangeant dans une **file d'attente** jusqu'à sa remise au
suivant, exactement comme une lettre passe par plusieurs centres de tri. Les rôles :

| rôle | fonction | logiciels |
|------|----------|-----------|
| **MUA** (*Mail User Agent*) | le client de l'utilisateur : rédige, envoie, lit | Thunderbird, `mutt`, `swaks`, `mail` |
| **MSA** (*Mail Submission Agent*) | reçoit les messages des utilisateurs authentifiés (port 587) | Postfix, Exim |
| **MTA** (*Mail Transfer Agent*) | achemine le courrier de domaine en domaine (port 25) | Postfix, Exim, Sendmail |
| **MDA** (*Mail Delivery Agent*) | range le message dans la boîte du destinataire | `local` de Postfix, Dovecot LMTP, `procmail` |
| serveur d'accès | donne au MUA accès à la boîte (IMAP, POP3) | Dovecot, Cyrus |

Le chemin d'un message de `alice@alpha.tp` à `bob@beta.tp` :

```
  MUA d'alice ──(SMTP)──> MTA mx1.alpha.tp ──(DNS : MX de beta.tp ?)
                                  │
                             (SMTP, 25)
                                  v
                         MTA mx2.beta.tp ──> MDA ──> boîte de bob <──(IMAP, 143)── MUA de bob
```

Tout se passe avec un seul protocole d'envoi, **SMTP** (*Simple Mail Transfer Protocol*), et un
protocole de lecture, **IMAP** (ou l'ancien **POP3**). Ports à connaître :

| port | usage |
|------|-------|
| **25** | SMTP entre serveurs (MTA → MTA) |
| **587** | *submission* : dépôt d'un message par un utilisateur authentifié (STARTTLS) |
| 465 | *submissions* (SMTPS) : idem, en TLS implicite |
| **143** / 993 | IMAP / IMAP en TLS implicite |
| 110 / 995 | POP3 / POP3 en TLS implicite |

SMTP date de 1982 (RFC 821, Jon Postel) ; le texte de référence actuel est la RFC 5321 (2008),
accompagné de la RFC 5322 pour le format des messages. Le protocole d'origine n'a ni chiffrement, ni
authentification, ni vérification de l'expéditeur. Ce cours décrit le courrier « en clair », tel qu'il
circule entre serveurs et tel qu'on l'administre : la mise en place du chiffrement (certificats, IMAPS,
soumission authentifiée), la remise par Dovecot et la lutte contre l'usurpation et le spam (SPF, DKIM,
DMARC) sont le sujet d'un second TP.
""")
            + info_subtitle(tr("Le protocole SMTP"), tag="smtp")
            + tr(r"""

SMTP est un protocole **texte** sur TCP : le client envoie des commandes, le serveur répond par un
**code à trois chiffres** suivi d'un texte libre. Un envoi complet, tel qu'on peut le taper avec
`nc -C mx2.beta.tp 25` (ou `telnet`) ; `-C` termine chaque ligne par CRLF, comme SMTP le demande :

```
S: 220 mx2.beta.tp ESMTP Postfix (Debian)
C: EHLO pc1.alpha.tp
S: 250-mx2.beta.tp
S: 250-SIZE 10240000
S: 250-STARTTLS
S: 250 8BITMIME
C: MAIL FROM:<alice@alpha.tp>
S: 250 2.1.0 Ok
C: RCPT TO:<bob@beta.tp>
S: 250 2.1.5 Ok
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: alice@alpha.tp
C: To: bob@beta.tp
C: Subject: bonjour
C:
C: Le texte du message.
C: .
S: 250 2.0.0 Ok: queued as 4D3F1188285
C: QUIT
S: 221 2.0.0 Bye
```

| commande | rôle |
|----------|------|
| `EHLO nom` | se présenter (`HELO` dans le SMTP d'origine) ; la réponse liste les **extensions** du serveur |
| `MAIL FROM:<adresse>` | expéditeur de l'**enveloppe** (adresse de retour des erreurs) |
| `RCPT TO:<adresse>` | un destinataire ; répétée pour chaque destinataire |
| `DATA` | le message lui-même, terminé par une ligne ne contenant qu'un point |
| `RSET`, `NOOP`, `QUIT` | abandonner le message en cours, ne rien faire, fermer |
| `STARTTLS`, `AUTH` | passer en TLS, s'authentifier (extensions, section @@ref:smarthost@@) |

**Les codes de réponse** (RFC 5321) : le premier chiffre suffit à décider la suite.

| code | sens | exemples |
|------|------|----------|
| **2xx** | commande acceptée | `220` service prêt, `250` ok, `221` au revoir, `235` authentifié |
| **3xx** | continuez | `354` envoyez le message |
| **4xx** | erreur **temporaire** : réessayer plus tard | `421` service indisponible, `450` boîte indisponible, `454` relais refusé (temporaire) |
| **5xx** | erreur **permanente** : abandonner | `550` boîte inconnue, `554` relais refusé, `530` TLS ou authentification exigés |

Postfix ajoute un *code étendu* `x.y.z` (RFC 3463, extension `ENHANCEDSTATUSCODES`) :
`5.1.1` destinataire inconnu, `5.7.1` refus de politique, `4.4.1` connexion impossible...

**ESMTP.** La réponse à `EHLO` annonce les extensions : `SIZE` (taille maximale), `PIPELINING`
(commandes groupées), `STARTTLS`, `AUTH PLAIN LOGIN`, `8BITMIME`, `DSN`, `CHUNKING`. Un client qui
ne les connaît pas les ignore.

**Enveloppe et en-têtes.** Ce qui compte pour l'acheminement, c'est l'**enveloppe** (`MAIL FROM`,
`RCPT TO`), pas les en-têtes `From:` et `To:` du message, que le serveur ne lit pas : c'est ce qui
permet les copies cachées (`Bcc`) et les listes de diffusion, mais aussi l'usurpation du `From:`.
Le `MAIL FROM` devient l'en-tête `Return-Path:` à la remise finale.

Pour envoyer un message sans tout taper : `swaks --to bob@beta.tp --from alice@alpha.tp
--server mx2.beta.tp --body "bonjour"` affiche le dialogue complet (`-->` envoyé, `<--` reçu) ;
`mail -s sujet bob@beta.tp` (paquet `bsd-mailx`) et `sendmail` passent par le serveur local de la
machine.
""")
            + info_subtitle(tr("Le message"), tag="message")
            + tr(r"""

Un message (RFC 5322) est du texte : des **en-têtes** `Nom: valeur` (une ligne suivie
éventuellement de lignes de continuation commençant par un espace), une **ligne vide**, puis le
**corps**. En-têtes écrits par l'expéditeur :

| en-tête | contenu |
|---------|---------|
| `From:`, `To:`, `Cc:` | adresses affichées (le `Bcc:` n'est pas transmis) |
| `Subject:`, `Date:` | sujet et date d'écriture |
| `Message-ID:` | identifiant unique `<aléa@domaine>`, repris par les réponses (`In-Reply-To:`) |
| `Reply-To:` | adresse à utiliser pour répondre, si différente de `From:` |

En-têtes **ajoutés par les serveurs**, à lire de haut en bas pour remonter le chemin du message
(le plus récent est en premier) :

```
Return-Path: <alice@alpha.tp>          <- le MAIL FROM, posé à la remise finale
Delivered-To: bob@beta.tp              <- le RCPT TO, idem
Received: from mx1.alpha.tp (mx1.alpha.tp [192.0.2.10])
        by mx2.beta.tp (Postfix) with ESMTP id 4D3F1188285
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:07 +0000 (UTC)
Received: from pc1.alpha.tp (pc1.alpha.tp [192.0.2.20])
        by mx1.alpha.tp (Postfix) with ESMTP id 7A2B9
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:06 +0000 (UTC)
```

Chaque `Received:` note qui a remis le message (nom annoncé par `EHLO`, nom et adresse constatés),
qui l'a reçu, par quel protocole (`ESMTP`, `ESMTPS` = en TLS, `ESMTPSA` = en TLS et authentifié)
et quand : c'est la trace de référence pour tout diagnostic.

**MIME** (RFC 2045 à 2049) permet les pièces jointes et les caractères non ASCII : les en-têtes
`Content-Type:` (`text/plain; charset=utf-8`, `multipart/mixed; boundary=...`) et
`Content-Transfer-Encoding:` (`base64`, `quoted-printable`) décrivent chaque partie. Un rapport
d'erreur (section @@ref:queue@@) est lui-même un message `multipart/report`.
""")
            + info_subtitle(tr("DNS et courrier : les enregistrements MX"), tag="mx")
            + tr(r"""

Pour remettre un message à `bob@beta.tp`, le serveur `mx1` demande au DNS **quel serveur reçoit
le courrier de `beta.tp`** : c'est l'enregistrement **MX** (*Mail eXchanger*) du domaine, qui
désigne un nom, lui-même résolu en adresse (enregistrement A) :

```
beta.tp.        IN MX 10 mx2.beta.tp.
beta.tp.        IN MX 20 mx-secours.beta.tp.
mx2.beta.tp.    IN A  198.51.100.25
```

Le nombre est une **priorité** : le serveur essaie le MX de plus petite valeur, puis les suivants
si le premier ne répond pas (c'est ainsi qu'on déclare un serveur de secours). Sans aucun MX, le
courrier est tenté sur l'adresse A du domaine lui-même (RFC 5321). Un MX doit pointer vers un nom
ayant un enregistrement A, jamais vers un CNAME ni une adresse IP. L'enregistrement **PTR**
(résolution inverse) de l'adresse du serveur est contrôlé par beaucoup de destinataires : un
serveur sans nom inverse, ou dont le nom inverse ne correspond pas à son `EHLO`, passe pour
suspect. Les enregistrements **TXT** du domaine portent enfin ses politiques (SPF, DMARC).

Commandes : `dig MX beta.tp`, `dig +short MX beta.tp`, `dig -x 198.51.100.25`,
`dig @dns1 ...` pour interroger un serveur précis.

**Le DNS du TP.** `dns1` fait tourner **unbound**, qui sert ici des enregistrements statiques
(`local-data`) : pas de zone au sens de BIND, une ligne par enregistrement. Les enregistrements de
`alpha.tp` sont dans `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
server:
    local-data: "mx1.alpha.tp. IN A 192.0.2.10"
    local-data: "alpha.tp. IN MX 10 mx1.alpha.tp."
```

Après une modification : `unbound-checkconf`, `unbound-control reload`, puis vérification avec `dig`. Ne
rechargez que si `unbound-checkconf` répond `no errors` : un enregistrement mal écrit arrête `unbound`,
même quand `reload` a répondu `ok`.
""")
            + info_subtitle(tr("Postfix"), tag="postfix")
            + tr(r"""

**Postfix** (Wietse Venema, 1998) est le MTA de référence des distributions Linux : rapide, sûr,
et découpé en petits démons que le processus `master` lance à la demande, chacun avec le minimum
de privilèges. Ceux qu'on rencontre dans le journal :

| démon | rôle |
|-------|------|
| `master` | le superviseur ; lit `master.cf` |
| `smtpd` | **serveur** SMTP : reçoit les messages des clients et des autres serveurs |
| `pickup` | récupère les messages déposés localement par `sendmail` / `mail` |
| `cleanup` | complète les en-têtes (`Message-ID`, `Received`) et place le message dans la file |
| `qmgr` | gère la **file d'attente** et confie chaque message à un agent de remise |
| `smtp` | **client** SMTP : remet les messages aux autres serveurs (après une requête MX) |
| `local` | remise dans les boîtes locales (`/var/mail/alice` ou `~/Maildir`), alias, `.forward` |
| `bounce` | fabrique les rapports d'erreur |
| `trivial-rewrite` | complète les adresses (`alice` → `alice@alpha.tp`) et décide du transport |

**Deux fichiers**, dans `/etc/postfix/` :

- `main.cf` : les paramètres, `nom = valeur`, `$nom` pour réutiliser un paramètre. On le modifie
  avec un éditeur ou avec `postconf -e 'nom = valeur'` ; `postconf nom` affiche une valeur,
  `postconf -n` les valeurs explicitement fixées, `postconf -d` les valeurs par défaut,
  `postconf -x nom` une valeur avec ses `$variables` développées ;
- `master.cf` : les services (un par ligne) et leurs options `-o nom=valeur` qui surchargent
  `main.cf` pour ce service seulement. `postconf -M` les liste.

Paramètres essentiels de `main.cf` :

| paramètre | rôle |
|-----------|------|
| `myhostname` | nom complet du serveur (`mx1.alpha.tp`), annoncé dans la bannière et les `Received:` |
| `mydomain` | le domaine (`alpha.tp`) ; par défaut `myhostname` sans son premier composant |
| `myorigin` | domaine ajouté aux adresses sans domaine (`alice` → `alice@alpha.tp`) ; Debian le lit dans `/etc/mailname` |
| `mydestination` | domaines dont ce serveur **reçoit** le courrier et le range localement |
| `mynetworks` | réseaux dont ce serveur **relaie** le courrier sans authentification |
| `inet_interfaces` | adresses d'écoute (`all`, `loopback-only`) |
| `inet_protocols` | `ipv4`, `ipv6` ou `all` |
| `relayhost` | serveur auquel confier **tout** le courrier sortant (`[smtp.isp.tp]:587`, crochets = pas de requête MX) |
| `home_mailbox` | `Maildir/` pour des boîtes au format Maildir dans le répertoire personnel (sinon mbox `/var/mail/$user`) |
| `alias_maps` | table des alias (`hash:/etc/aliases`) |
| `recipient_delimiter` | `+` : `alice+promo@alpha.tp` est remis à `alice` (section @@ref:aliases@@) |
| `smtpd_relay_restrictions` | qui peut relayer (section @@ref:relay@@) |

Format d'une ligne de `master.cf` : `nom type private unpriv chroot wakeup maxproc commande`,
par exemple `smtp inet n - y - - smtpd` (le service `smtp` écoute sur le port TCP `smtp` = 25 et
lance `smtpd`).

Après toute modification : `systemctl reload postfix` (ou `postfix reload`) ; `systemctl restart
postfix` si `master.cf`, `inet_interfaces` ou `inet_protocols` ont changé. `postfix check`
signale les erreurs de configuration. **Journal** : `/var/log/mail.log` (ou `journalctl -u
postfix`), une ligne par étape, l'identifiant de file (`4D3F1188285`) reliant les lignes d'un même
message : `grep 4D3F /var/log/mail.log`.
""")
            + info_subtitle(tr("Relais et relais ouvert"), tag="relay")
            + tr(r"""

Un serveur SMTP qui reçoit `RCPT TO:<bob@beta.tp>` a deux attitudes possibles : si `beta.tp` est
l'un de ses domaines (`mydestination`), il **accepte** et remet le message localement ; sinon il
doit le **relayer** vers le MX de `beta.tp`, ce qu'il ne doit faire que pour ses propres
utilisateurs. Un serveur qui relaie pour n'importe qui est un **relais ouvert** (*open relay*) :
il sert aussitôt à expédier du spam et se retrouve sur les listes noires. Postfix décide avec
`smtpd_relay_restrictions`, évaluée à `RCPT TO` :

```
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
```

- `permit_mynetworks` : les clients de `mynetworks` peuvent relayer ;
- `permit_sasl_authenticated` : les clients authentifiés aussi (section @@ref:smarthost@@) ;
- `defer_unauth_destination` / `reject_unauth_destination` : tout autre destinataire étranger est
  refusé (`454 4.7.1 Relay access denied` temporaire, ou `554 5.7.1` permanent).

Un client est donc relayé **soit** parce qu'il vient d'un réseau de confiance, **soit** parce
qu'il s'est authentifié. Le test est simple : depuis une machine extérieure, essayer d'envoyer un
message vers un domaine étranger ; le serveur doit répondre `Relay access denied`. `mynetworks =
0.0.0.0/0`, ou un réseau trop large, fait un relais ouvert.

**Poste satellite.** Un poste de travail ou un serveur d'application n'a pas à remettre
lui-même le courrier aux quatre coins du monde : son Postfix (*null client*) confie tout à un
serveur relais avec `relayhost`, n'écoute que sur `localhost` (`inet_interfaces =
loopback-only`) et ne reçoit rien (`mydestination =` vide) ; `myorigin` donne le domaine des
adresses de la machine. Les commandes `mail` et `sendmail` de ce poste (les tâches `cron`, les
alertes des applications) passent alors par le relais.
""")
            + info_subtitle(tr("Relais authentifié et réécriture des adresses"), tag="smarthost")
            + tr(r"""

Beaucoup de fournisseurs d'accès bloquent le port 25 sortant de leurs clients (pour que les machines
infectées n'envoient pas de spam) et leur offrent à la place un **relais** (*smarthost*) : un serveur
qui relaie le courrier de ses clients **authentifiés**, sur le port **587** (*submission*, RFC 6409).
Le Postfix du poste se comporte alors comme un client de messagerie : il passe en TLS (`STARTTLS`),
s'authentifie (**SASL**, RFC 4954 : l'extension `AUTH`, mécanismes `PLAIN` ou `LOGIN`, identifiant et
mot de passe en base64, d'où l'exigence de TLS avant), puis envoie. Côté client (agent `smtp` de
Postfix) :

```
relayhost = [smtp.isp.tp]:587
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
smtp_tls_security_level = encrypt
```

```
# /etc/postfix/sasl_passwd                     (puis : postmap /etc/postfix/sasl_passwd)
[smtp.isp.tp]:587    identifiant:motdepasse
```

La clé de la table doit être écrite **exactement** comme `relayhost` (crochets et port compris). Le
fichier contient un mot de passe : `chmod 600` (le fichier `.db` aussi). `smtp_tls_security_level =
encrypt` impose TLS vers le relais (sans vérifier son certificat ; `verify` le vérifierait) : sans
lui, Postfix n'enverrait le mot de passe qu'en clair... ou pas du tout, le relais refusant `AUTH` hors
TLS (`530 5.7.0 Must issue a STARTTLS command first`). Le message arrive chez le destinataire avec un
`Received: ... by smtp.isp.tp with ESMTPSA` : déposé en TLS (`S`) par un client authentifié (`A`).

**Réécrire les adresses.** Un relais n'accepte souvent que les adresses d'expéditeur qui appartiennent à
son client (`553 5.7.1 Sender address rejected: not owned by user`), et le nom interne d'une machine
(`root@pc1.alpha.tp`) n'a rien à faire dehors. Postfix réécrit les adresses à plusieurs endroits :

| paramètre | quand | exemple |
|-----------|-------|---------|
| `myorigin` | adresse sans domaine (`root`) | `root` → `root@alpha.tp` |
| `masquerade_domains` | retire les sous-domaines | `root@pc1.alpha.tp` → `root@alpha.tp` |
| `canonical_maps`, `sender_canonical_maps` | à l'entrée, pour toute la suite (y compris la remise locale) | `root@alpha.tp` → `admin@alpha.tp` |
| `smtp_generic_maps` | à la **sortie** seulement, par l'agent `smtp` (enveloppe et en-têtes) | `root@alpha.tp` → `noreply@alpha.tp` |

```
# /etc/postfix/generic                            (puis : postmap /etc/postfix/generic)
root@alpha.tp      noreply@alpha.tp
```

`smtp_generic_maps = hash:/etc/postfix/generic` est fait pour une machine qui n'a pas d'adresses
publiques à elle : ce qui sort porte une adresse valide du domaine, ce qui reste local n'est pas
touché. Après un `postmap`, Postfix relit la table de lui-même ; `postmap -q root@alpha.tp
hash:/etc/postfix/generic` l'interroge.
""")
            + info_subtitle(tr("Alias, redirections et adresses étendues"), tag="aliases")
            + tr(r"""

Un **alias** fait correspondre une adresse locale à une ou plusieurs autres, sans créer de compte.
Le fichier `/etc/aliases` :

```
postmaster: root
root:       erin
contact:    erin, frank
rapport:    "|/usr/local/bin/traitement"
archive:    /var/mail/archive-contact
```

Un alias peut désigner des utilisateurs, une adresse externe (`support@beta.tp`), un fichier ou une
commande. Postfix ne lit pas le fichier texte mais la table `hash:/etc/aliases.db` : après chaque
modification, lancer **`newaliases`** (ou `postalias /etc/aliases`) ; `postalias -q contact
hash:/etc/aliases` montre ce que Postfix lit vraiment. L'alias `postmaster` est obligatoire (RFC
5321) : c'est l'adresse à laquelle on signale les problèmes du serveur ; le courrier de `root` doit
aboutir chez un administrateur réel (Postfix ne remet rien en tant que `root`).

Un utilisateur redirige lui-même son courrier avec le fichier **`~/.forward`**, qui contient les
adresses de destination (une par ligne ou séparées par des virgules, `\frank` pour garder aussi une
copie locale) ; il doit appartenir à l'utilisateur (ou à `root`) et ne pas être modifiable par tous,
sinon Postfix l'ignore et l'écrit dans son journal. Le message redirigé repart avec l'**enveloppe
d'origine** : l'expéditeur réel reste `MAIL FROM`.

**Adresses étendues.** Avec `recipient_delimiter = +`, l'adresse `erin+news@gamma.tp` est remise à
`erin` : chaque utilisateur peut donner une adresse différente à chaque site (`+news`, `+banque`)
pour trier son courrier ou savoir qui a divulgué son adresse ; l'adresse complète reste dans les
en-têtes `Delivered-To:` et `X-Original-To:`. Sans ce réglage, `erin+news` est un compte inconnu.

Pour des domaines **virtuels** (plusieurs domaines sur un serveur, adresses sans compte Unix),
Postfix utilise `virtual_alias_maps` et `virtual_mailbox_domains` : c'est l'objet du second TP.
""")
            + info_subtitle(tr("File d'attente et rapports d'erreur"), tag="queue")
            + tr(r"""

Postfix ne remet rien en direct : tout message accepté entre dans la **file d'attente**
(`/var/spool/postfix/`), d'où `qmgr` le fait remettre :

| file | contenu |
|------|---------|
| `maildrop` | messages déposés par `sendmail` / `mail`, pas encore pris par `pickup` |
| `incoming` | messages reçus, en attente de `cleanup` |
| `active` | messages en cours de remise |
| `deferred` | messages dont la remise a **échoué temporairement** (4xx, connexion impossible) |
| `hold` | messages bloqués par l'administrateur |

Un message différé est réessayé à intervalles croissants (`minimal_backoff_time` 300 s à
`maximal_backoff_time` 4000 s) pendant `maximal_queue_lifetime` (5 jours par défaut) ; passé ce
délai, ou dès la première erreur **permanente** (5xx), Postfix renvoie à l'expéditeur de
l'enveloppe un **rapport de non-remise** (*bounce*, DSN, RFC 3464) : un message de
`MAILER-DAEMON`, sujet *Undelivered Mail Returned to Sender*, de type `multipart/report`
contenant la raison (`Final-Recipient`, `Action: failed`, `Status: 5.1.1`, `Diagnostic-Code`) et
le message d'origine. Si le rapport lui-même ne peut être remis, il est abandonné (jamais de
rapport sur un rapport : c'est ce qui évite les boucles).

| commande | rôle |
|----------|------|
| `postqueue -p` (ou `mailq`) | affiche la file : identifiant, taille, date, expéditeur, raison du report, destinataires |
| `postqueue -j` | la même chose en JSON |
| `postqueue -f` | retente tout de suite les messages différés |
| `postcat -q ID` | affiche un message de la file |
| `postsuper -d ID` / `postsuper -d ALL deferred` | supprime un message / toute la file différée |
| `postsuper -h ID`, `postsuper -H ID` | bloque / débloque un message |

Dans le journal, chaque tentative se termine par `status=sent`, `status=deferred (raison)` ou
`status=bounced (raison)`.
""")
            + info_subtitle(tr("Lire son courrier : POP3, IMAP et Dovecot"), tag="imap")
            + tr(r"""

Le MDA a rangé le message dans la boîte ; le MUA de l'utilisateur vient le chercher avec l'un
des deux protocoles d'accès :

| | POP3 (RFC 1939) | IMAP (RFC 3501, 9051) |
|-|-----------------|-----------------------|
| principe | télécharge les messages puis les efface du serveur | les messages **restent sur le serveur**, le client en garde une copie |
| dossiers, état lu/non-lu, recherche | non | oui, synchronisés entre tous les appareils |
| usage | un seul poste, hors ligne | la règle aujourd'hui (webmail, téléphone, poste) |

**Formats de boîte.** *mbox* : tous les messages d'une boîte dans un seul fichier
(`/var/mail/alice`), séparés par des lignes `From `, simple mais fragile en écriture concurrente.
**Maildir** : un répertoire par boîte avec `tmp/`, `new/` (messages non lus) et `cur/`, un fichier
par message, sans verrou ; c'est le format recommandé avec IMAP (`home_mailbox = Maildir/` côté
Postfix).

**Dovecot** est le serveur IMAP/POP3 compagnon habituel de Postfix. Sa configuration est répartie
dans `/etc/dovecot/conf.d/`, et `dovecot.conf` inclut à la fin `local.conf`, un fichier local qui
**surcharge tout** (pratique pour regrouper ses réglages). Les réglages qui disent où sont les boîtes :

| paramètre | rôle |
|-----------|------|
| `mail_driver = maildir` | le format des boîtes |
| `mail_path = ~/Maildir` | le répertoire des dossiers de l'utilisateur |
| `mail_inbox_path = ~/Maildir` | la boîte de réception (`INBOX`) : le Maildir où Postfix dépose |
| `listen = *` | écouter sur toutes les adresses IPv4 (la valeur Debian, `*, ::`, demande IPv6) |

La configuration Debian (`conf.d/10-mail.conf`) est celle du format mbox, avec `mail_inbox_path =
/var/mail/%{user}` : sans les trois réglages, Dovecot cherche la boîte de réception dans
`/var/mail/alice` (`Permission denied` dans le journal) ; laissé vide, `mail_inbox_path` la placerait
dans `~/Maildir/.INBOX`. Les comptes Unix passent par PAM (`passdb pam { }`, configuration Debian).

**Mots de passe et TLS.** Par défaut Dovecot refuse un mot de passe envoyé en clair
(`auth_allow_cleartext = no` : la réponse à `LOGIN` sans TLS est `NO [PRIVACYREQUIRED] Cleartext
authentication disallowed`), et Debian le livre avec `ssl = yes` et un certificat auto-signé
(`/etc/ssl/certs/ssl-cert-snakeoil.pem`) : le client passe en TLS par la commande **`STARTTLS`** sur le
port 143, ou se connecte en TLS implicite sur le port 993. Remplacer ce certificat par un vrai est
l'affaire du second TP.

Ces noms sont ceux de **Dovecot 2.4** (Debian 13). La version 2.3, que décrivent encore beaucoup de
documentations, écrivait `mail_location = maildir:~/Maildir`, `disable_plaintext_auth`, `ssl_cert =
<fichier` et `ssl_key = <fichier` : Dovecot 2.4 refuse ces anciens noms (`Unknown setting`) et ne
démarre pas.

`doveconf -n` affiche la configuration qui diffère des valeurs par défaut, `doveconf mail_driver` une
valeur effective, `doveadm auth test alice` vérifie un mot de passe, `doveadm user alice` ce que
Dovecot sait d'un compte, `doveadm mailbox path -u alice INBOX` le répertoire de la boîte de
réception, `journalctl -u dovecot` le journal.

Clients : `mutt -f imap://alice@mx1.alpha.tp/` (avec `set ssl_starttls = yes` dans `~/.muttrc`),
`curl --ssl-reqd -k --url imap://mx1.alpha.tp/INBOX -u alice -X 'SEARCH ALL'`, et pour voir le
protocole lui-même `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` puis `a LOGIN alice
motdepasse`, `b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT` (chaque commande IMAP commence par
une étiquette, reprise dans la réponse finale `OK`, `NO` ou `BAD`).
""")
            + info_subtitle(tr("Observation et diagnostic"), tag="diagnostic")
            + tr(r"""

**Le journal d'abord.** `/var/log/mail.log` (ou `journalctl -u postfix -f`) raconte chaque message
en quatre à six lignes reliées par l'identifiant de file :

```
smtpd[900]: connect from pc2.beta.tp[198.51.100.20]
smtpd[900]: 40F661880F0: client=pc2.beta.tp[198.51.100.20]
cleanup[904]: 40F661880F0: message-id=<20261123101206.000894@pc2>
qmgr[892]: 40F661880F0: from=<bob@beta.tp>, size=422, nrcpt=1 (queue active)
local[905]: 40F661880F0: to=<alice@alpha.tp>, relay=local, delay=0.46, dsn=2.0.0,
           status=sent (delivered to maildir)
qmgr[892]: 40F661880F0: removed
```

**Sur le fil.** `tcpdump -n -A -i eth0 port 25` montre le dialogue en clair (`-A` affiche le texte),
`tshark -i eth0 -Y smtp` le décode ; après STARTTLS on ne voit plus que du TLS, ce qui est le but.

**Une méthode de dépannage.** Suivre le message dans l'ordre où il voyage, et vérifier chaque étape
avant de passer à la suivante :

1. le service tourne-t-il et écoute-t-il là où il faut ? (`systemctl status`, `ss -tlnp`, la fin de
   `journalctl -u ...` : une erreur de configuration y est écrite au démarrage) ;
2. le DNS donne-t-il les bons noms ? (`dig MX`, `dig A`, `dig -x`) ;
3. que répond le serveur, commande par commande ? (`swaks`, ou à la main) ;
4. que dit le journal pour cet identifiant de file ? (`status=`, raison entre parenthèses) ;
5. où le message a-t-il été rangé ? (`/home/*/Maildir/new/`, `/var/mail/`, `postqueue -p`) ;
6. comparer la configuration effective à ce qu'on croit avoir écrit (`postconf -n`, `doveconf -n`).

**Erreurs courantes :**

| symptôme | cause habituelle |
|----------|------------------|
| `Relay access denied` | le client n'est ni dans `mynetworks` ni authentifié, et le domaine n'est pas dans `mydestination` |
| relais accepté pour n'importe qui | `mynetworks` trop large (`0.0.0.0/0`) : relais ouvert |
| `User unknown in local recipient table` | compte inexistant, alias non compilé (`newaliases`), `recipient_delimiter` absent |
| `Name service error` / `Host or domain name not found` | pas de MX ni de A pour le domaine : DNS |
| `Connection refused` / `Connection timed out`, `status=deferred` | le MX ne répond pas ; le message attend dans `deferred` |
| `mail for alpha.tp loops back to myself` | le MX pointe vers ce serveur mais `alpha.tp` n'est pas dans `mydestination` |
| `SASL authentication failed` (côté client : `smtp_sasl_password_maps`) | mot de passe faux, table non compilée, clé différente de `relayhost` |
| `Sender address rejected: not owned by user` | l'adresse d'expéditeur n'appartient pas au compte authentifié : réécriture des adresses |
| `warning: ... is not a fully qualified name` | `myhostname` n'est pas réglé |
| message accepté mais introuvable | `home_mailbox` non réglé : regarder `/var/mail/$user` |
| `Unknown setting: mail_location` au démarrage de Dovecot | un réglage de Dovecot 2.3 (section @@ref:imap@@) |
| Dovecot répond mais la boîte de réception est vide | `mail_inbox_path` ne désigne pas le Maildir où Postfix dépose |
""")
        )

    # -- configuration helpers (reference solution and pre-configured machines) --------------

    def _ip(self, machine: str) -> str:
        return str(getattr(self.data.ips, machine).ip)

    def _lan1(self) -> str:
        return str(self.data.nets.lan1)

    def _unbound_conf(self) -> str:
        """unbound on dns1: static records of the outside domains, every reverse name, the
        alpha.tp file included from unbound.conf.d/ (Debian's remote-control.conf comes with it)."""
        d = self.data
        records = [(DOMAIN_B, "MX", f"10 {FQDN['mx2']}."), (DOMAIN_C, "MX", f"10 {FQDN['mx3']}."),
                   (DOMAIN_Z, "MX", f"10 {FQDN['mx4']}.")]
        records += [(FQDN[m], "A", self._ip(m)) for m in ("mx2", "pc2", "h2", "relay", "mx3", "mx4")]
        # delta.tp: its MX exists in the DNS but refuses every SMTP connection (dns1 has no port 25)
        records += [(DOMAIN_DOWN, "MX", f"10 mail.{DOMAIN_DOWN}."), (f"mail.{DOMAIN_DOWN}", "A", self._ip("dns1"))]
        records += [(self._ip(m), "PTR", FQDN[m]) for m in FQDN if m != "r1"]
        records += [(str(d.ips.r1_lan1.ip), "PTR", FQDN["r1"]), (str(d.ips.r1_wan.ip), "PTR", FQDN["r1"])]
        return (
            "# DNS du TP (unbound) : enregistrements statiques des autres domaines.\n"
            "# Ceux de alpha.tp sont dans unbound.conf.d/alpha-tp.conf.\n"
            'include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"\n'
            "server:\n"
            "    interface: 0.0.0.0\n"
            "    access-control: 0.0.0.0/0 allow\n"
            '    chroot: ""\n'
            # no DNSSEC validation and no recursion: the lab has no Internet access, any
            # name outside the lab zones gets an immediate NXDOMAIN instead of a long timeout
            '    module-config: "iterator"\n'
            '    local-zone: "." static\n'
            + render_unbound_records(records)
        )

    def _alpha_zone(self, mx: bool = False) -> str:
        """The alpha.tp records file of dns1; with the MX record of part 2 when asked."""
        records = [(FQDN[m], "A", self._ip(m)) for m in ("dns1", "mx1", "pc1", "h1")]
        records.append((FQDN["r1"], "A", str(self.data.ips.r1_lan1.ip)))
        if mx:
            records.append((DOMAIN_A, "MX", f"10 {FQDN['mx1']}."))
        return (
            f"# Enregistrements de {DOMAIN_A} : ajoutez les vôtres ici, puis `unbound-control reload`.\n"
            "server:\n" + render_unbound_records(records)
        )

    @staticmethod
    def _postconf_e(values: dict) -> str:
        return "postconf -e " + " ".join(f"'{k} = {v}'" for k, v in values.items())

    def _mx1_main_cf(self) -> dict:
        """main.cf of mx1 at the end of part 3 (ordered)."""
        return {
            "myhostname": FQDN["mx1"],
            "mydomain": DOMAIN_A,
            "myorigin": "$mydomain",
            "mydestination": "$myhostname, $mydomain, localhost",
            "mynetworks": f"127.0.0.0/8 {self._lan1()}",
            "inet_interfaces": "all",
            "home_mailbox": "Maildir/",
            # Debian's default, stated: Postfix refuses a restriction list without a reject
            "smtpd_relay_restrictions": "permit_mynetworks permit_sasl_authenticated defer_unauth_destination",
        }

    def _pc1_main_cf(self) -> dict:
        """main.cf of pc1, the null client relaying through the provider (part 4)."""
        return {
            "myhostname": FQDN["pc1"],
            "myorigin": DOMAIN_A,
            "mydestination": "",
            "inet_interfaces": "loopback-only",
            "relayhost": f"[{RELAY_HOST}]:587",
            "smtp_sasl_auth_enable": "yes",
            "smtp_sasl_password_maps": f"hash:{SASL_PASSWD_FILE}",
            "smtp_sasl_security_options": "noanonymous",
            "smtp_tls_security_level": "encrypt",
            "smtp_generic_maps": f"hash:{GENERIC_FILE}",
        }

    def _pc1_sasl_passwd(self) -> str:
        return f"[{RELAY_HOST}]:587    {RELAY_LOGIN}:{self.data.pw_relay}\n"

    @staticmethod
    def _pc1_generic() -> str:
        return f"root@{DOMAIN_A}    {NOREPLY}\n"

    def _mx2_main_cf(self) -> dict:
        return {
            "myhostname": FQDN["mx2"],
            "mydomain": DOMAIN_B,
            "myorigin": "$mydomain",
            "mydestination": "$myhostname, $mydomain, localhost",
            # pc2 (Bob's workstation) only: the other machines of wan are other domains
            "mynetworks": f"127.0.0.0/8 {self._ip('pc2')}/32",
            "inet_interfaces": "all",
            "home_mailbox": "Maildir/",
        }

    @staticmethod
    def _dovecot_maildir(cleartext: bool = False) -> str:
        """local.conf of a Dovecot serving the ~/Maildir of the Unix accounts."""
        text = (
            "listen = *\n"
            "mail_driver = maildir\n"
            "mail_path = ~/Maildir\n"
            "mail_inbox_path = ~/Maildir\n"
        )
        if cleartext:
            text += "auth_allow_cleartext = yes\n"
        return text

    def _relay_main_cf(self) -> dict:
        """smtp.isp.tp: relays for its authenticated customers only (submission, port 587)."""
        return {
            "myhostname": RELAY_HOST,
            "mydomain": DOMAIN_ISP,
            "myorigin": "$mydomain",
            "mydestination": "$myhostname, localhost",
            "mynetworks": "127.0.0.0/8",
            "inet_interfaces": "all",
            "smtpd_sasl_type": "dovecot",
            "smtpd_sasl_path": "private/auth",
            "smtpd_tls_auth_only": "yes",
            "smtpd_sender_login_maps": "hash:/etc/postfix/sender_login",
        }

    @staticmethod
    def _relay_submission() -> list:
        return [
            "postconf -Me 'submission/inet=submission inet n - y - - smtpd'",
            "postconf -P 'submission/inet/syslog_name=postfix/submission'"
            " 'submission/inet/smtpd_tls_security_level=encrypt'"
            " 'submission/inet/smtpd_sasl_auth_enable=yes'"
            " 'submission/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject'"
            " 'submission/inet/smtpd_sender_restrictions=reject_sender_login_mismatch'",
        ]

    @staticmethod
    def _relay_dovecot() -> str:
        return (
            "service auth {\n"
            "  unix_listener /var/spool/postfix/private/auth {\n"
            "    mode = 0660\n"
            "    user = postfix\n"
            "    group = postfix\n"
            "  }\n"
            "}\n"
        )

    def _mx3_main_cf(self) -> dict:
        """gamma.tp: a working MX, without the extended addresses (part 5 enables them)."""
        return {
            "myhostname": FQDN["mx3"],
            "mydomain": DOMAIN_C,
            "myorigin": "$mydomain",
            "mydestination": "$myhostname, $mydomain, localhost",
            "mynetworks": "127.0.0.0/8",
            "inet_interfaces": "all",
            "home_mailbox": "Maildir/",
            # Debian's main.cf enables it: off here, the students turn it on (part 5)
            "recipient_delimiter": "",
        }

    def _mx3_aliases(self) -> str:
        """/etc/aliases of mx3 at the end of part 5."""
        return f"postmaster: root\nroot: erin\n{self.data.alias_name}: erin, frank\n"

    def _mx4_main_cf(self, fixed: bool = False) -> dict:
        """zeta.tp: the broken server of the bonus (mydestination without the domain, open relay)."""
        return {
            "myhostname": FQDN["mx4"],
            "mydomain": DOMAIN_Z,
            "myorigin": "$mydomain",
            "mydestination": "$myhostname, $mydomain, localhost" if fixed else "$myhostname, localhost",
            "mynetworks": "127.0.0.0/8" if fixed else "0.0.0.0/0",
            "inet_interfaces": "all",
            "home_mailbox": "Maildir/",
        }

    @staticmethod
    def _mx4_dovecot_broken() -> str:
        return (
            "# Configuration reprise de l'ancien serveur.\n"
            "listen = *\n"
            "mail_location = maildir:~/Maildir\n"
        )

    @staticmethod
    def _muttrc(user: str, password: str, server: str, starttls: bool = False) -> str:
        return (
            f"set folder = imap://{user}@{server}/\n"
            "set spoolfile = +INBOX\n"
            f"set imap_user = {user}\n"
            f"set imap_pass = {password}\n"
            f"set ssl_starttls = {'yes' if starttls else 'no'}\n"
            "set ssl_force_tls = no\n"
            "set ssl_verify_host = no\n"
            "set certificate_file = ~/.mutt_certificates\n"
            "set imap_check_subscribed = yes\n"
        )

    # -- the reference solution, one part at a time --------------------------------------

    def _solve_part1(self, step: int = 1):
        """The message typed by hand on pc1, replayed with swaks."""
        self.cmd(
            "pc1",
            f"swaks --to bob@{DOMAIN_B} --from alice@{DOMAIN_A} --server {FQDN['mx2']}"
            f" --header 'Subject: partie 1' --body '{self.data.secret1}' >/dev/null 2>&1; true",
            step=step,
        )

    def _solve_part2(self, step: int = 1):
        self.file("dns1", ALPHA_ZONE_FILE, self._alpha_zone(mx=True), step=step)
        self.cmd("dns1", "unbound-control reload", step=step)

    def _solve_part3(self, step: int = 1):
        self.file("mx1", "/etc/mailname", f"{DOMAIN_A}\n", step=step)
        self.cmd("mx1", self._postconf_e(self._mx1_main_cf()), step=step)
        self.cmd("mx1", "systemctl enable postfix >/dev/null 2>&1; systemctl restart postfix", step=step)

    def _solve_part4(self, step: int = 1):
        self.file("pc1", "/etc/mailname", f"{DOMAIN_A}\n", step=step)
        self.file("pc1", SASL_PASSWD_FILE, self._pc1_sasl_passwd(), permissions=0o600, step=step)
        self.file("pc1", GENERIC_FILE, self._pc1_generic(), step=step)
        self.cmd("pc1", f"postmap {SASL_PASSWD_FILE} && chmod 600 {SASL_PASSWD_FILE}.db && postmap {GENERIC_FILE}",
                 step=step)
        self.cmd("pc1", self._postconf_e(self._pc1_main_cf()), step=step)
        self.cmd("pc1", "systemctl enable postfix >/dev/null 2>&1; systemctl restart postfix", step=step)

    def _solve_part5(self, step: int = 1):
        self.file("mx3", "/etc/aliases", self._mx3_aliases(), step=step)
        self.file("mx3", "/home/frank/.forward", f"dave@{DOMAIN_B}\n", owner="frank:frank", step=step)
        self.cmd("mx3", "newaliases && postconf -e 'recipient_delimiter = +' && systemctl reload postfix", step=step)

    def _solve_part6(self, step: int = 1):
        """The two sends of part 6, from mx3 itself: a deferred message and a bounce."""
        for rcpt, subject in ((f"x@{DOMAIN_DOWN}", "partie 6 file"), (f"inconnu@{DOMAIN_B}", "partie 6 rebond")):
            self.cmd("mx3", f"swaks --server 127.0.0.1 --from erin@{DOMAIN_C} --to {rcpt}"
                            f" --header 'Subject: {subject}' >/dev/null 2>&1; true", step=step)

    def _solve_part7(self, step: int = 1):
        self.file("mx1", "/etc/dovecot/local.conf", self._dovecot_maildir(), step=step)
        self.cmd("mx1", "systemctl enable dovecot >/dev/null 2>&1; systemctl restart dovecot", step=step)
        self.file("pc1", "/root/.muttrc", self._muttrc("alice", self.data.pw_alice, FQDN["mx1"], starttls=True),
                  step=step)

    def _solve_bonus(self, step: int = 1):
        self.cmd("mx4", self._postconf_e(self._mx4_main_cf(fixed=True)), step=step)
        self.cmd("mx4", "newaliases && systemctl restart postfix", step=step)
        self.file("mx4", "/etc/dovecot/local.conf", self._dovecot_maildir(), step=step)
        self.cmd("mx4", "systemctl restart dovecot", step=step)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: the router only.
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == "r1"))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n")
            # Before any Postfix start: the chrooted smtp client copies resolv.conf at start.
            ns = "127.0.0.1" if m == "dns1" else self._ip("dns1")
            self.file(m, "/etc/resolv.conf", f"search {self.domain_of[m]}\nnameserver {ns}\n")

        # dns1: unbound started directly (no init system in this container, and
        # `systemctl start unbound` would first run unbound-anchor, which waits more than a
        # minute for the Internet).  Debian's conf.d keeps remote-control.conf (unix socket:
        # `unbound-control reload` works), the DNSSEC anchor file goes.
        self.cmd("dns1", "rm -f /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf")
        self.file("dns1", "/etc/unbound/unbound.conf", self._unbound_conf())
        self.file("dns1", ALPHA_ZONE_FILE, self._alpha_zone())
        self.cmd("dns1", "sh -c 'pkill -x unbound; unbound -c /etc/unbound/unbound.conf >/dev/null 2>&1'")

        # mx1: Alice's account (parts 3 and 7); Postfix and Dovecot stay stopped.
        create_user(self, "mx1", "alice", d.pw_alice)

        # mx2: Postfix for beta.tp, Dovecot (IMAP in clear for pc2's mutt).
        for user in MX2_USERS:
            create_user(self, "mx2", user, getattr(d, f"pw_{user}"))
        self.file("mx2", "/etc/mailname", f"{DOMAIN_B}\n")
        self.cmd("mx2", self._postconf_e(self._mx2_main_cf()))
        self.file("mx2", "/etc/dovecot/local.conf", self._dovecot_maildir(cleartext=True))
        self.cmd("mx2", "systemctl restart dovecot postfix", step=2)
        self.file("pc2", "/root/.muttrc", self._muttrc("bob", d.pw_bob, FQDN["mx2"]))

        # relay = smtp.isp.tp: submission with SASL (its own Dovecot), alpha owns @alpha.tp.
        create_user(self, "relay", RELAY_LOGIN, d.pw_relay)
        self.file("relay", "/etc/mailname", f"{DOMAIN_ISP}\n")
        self.cmd("relay", self._postconf_e(self._relay_main_cf()))
        for c in self._relay_submission():
            self.cmd("relay", c)
        self.file("relay", "/etc/postfix/sender_login", f"@{DOMAIN_A}    {RELAY_LOGIN}\n")
        self.cmd("relay", "postmap /etc/postfix/sender_login")
        self.file("relay", "/etc/dovecot/local.conf", self._relay_dovecot())
        self.cmd("relay", "systemctl restart dovecot postfix", step=2)

        # mx3 = gamma.tp: a working MX (parts 5 and 6 are done there).
        for user in MX3_USERS:
            create_user(self, "mx3", user, getattr(d, f"pw_{user}"))
        self.file("mx3", "/etc/mailname", f"{DOMAIN_C}\n")
        self.cmd("mx3", self._postconf_e(self._mx3_main_cf()))
        self.cmd("mx3", "systemctl restart postfix", step=2)

        # mx4 = zeta.tp: four faults (bonus).
        create_user(self, "mx4", ZETA_USER, d.pw_zoe)
        self.file("mx4", "/etc/mailname", f"{DOMAIN_Z}\n")
        self.cmd("mx4", self._postconf_e(self._mx4_main_cf()))
        self.cmd("mx4", "newaliases")  # the table as installed, then a line it does not know yet
        self.append_to_file("mx4", "/etc/aliases", f"root: {ZETA_USER}\n{ZETA_ALIAS}: {ZETA_USER}\n")
        self.file("mx4", "/etc/dovecot/local.conf", self._mx4_dovecot_broken())
        self.cmd("mx4", "systemctl enable postfix dovecot >/dev/null 2>&1; systemctl restart postfix;"
                        " systemctl restart dovecot >/dev/null 2>&1; true", step=2)

        for m in PROBES:
            install_smtp_probe(net_scheme=self, machine=m)

    @sre_state(user_allowed=False, description=tr("Solution de la partie 1 seule : le message tapé à la main (rejoué par swaks depuis pc1)", en="Solution of part 1 alone: the hand-typed message (replayed by swaks from pc1)"))
    def part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 2 seule : l'enregistrement MX de alpha.tp sur dns1", en="Solution of part 2 alone: the MX record of alpha.tp on dns1"))
    def part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 3 seule : Postfix sur mx1", en="Solution of part 3 alone: Postfix on mx1"))
    def part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 4 seule : pc1 relayé par smtp.isp.tp", en="Solution of part 4 alone: pc1 relayed by smtp.isp.tp"))
    def part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 5 seule : alias, .forward et adresses étendues sur mx3", en="Solution of part 5 alone: aliases, .forward and extended addresses on mx3"))
    def part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 6 seule : un message différé et un rebond depuis mx3", en="Solution of part 6 alone: a deferred message and a bounce from mx3"))
    def part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 7 seule : Dovecot sur mx1", en="Solution of part 7 alone: Dovecot on mx1"))
    def part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Solution du bonus seul : mx4 réparé", en="Solution of the bonus alone: mx4 repaired"))
    def bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Solution de référence de tout le TP, bonus compris", en="Reference solution of the whole lab, bonus included"))
    def final(self):
        """Reference solution: every grade element reaches its maximum.

        Step 1 configures dns1, mx1, pc1, mx3 and mx4; step 2 replays the students' sends (the
        hand-typed message of part 1 from pc1, the deferred message and the bounce of part 6 from
        mx3).  Forms are filled through cheat_answers.  Wait ~10 s before an evaluation: the
        bounce comes back asynchronously.
        """
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part7()
        self._solve_bonus()
        self._solve_part1(step=2)
        self._solve_part6(step=2)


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


def _words(value: str) -> list:
    return [w for w in re.split(r"[\s,]+", (value or "").strip()) if w]


# The English labels of the right options of the dropdowns: the English forms show
# `English label>>>French option`, the answers stored (and graded) are the French options.
ANSWERS_EN = {
    "les commandes de l'enveloppe (MAIL FROM, RCPT TO)": "the envelope commands (MAIL FROM, RCPT TO)",
    "le MX de plus petite valeur est essayé en premier": "the MX with the lowest value is tried first",
    "un nom ayant un enregistrement A": "a name that has an A record",
    "le courrier est tenté sur l'adresse A du domaine lui-même":
        "delivery is attempted to the A address of the domain itself",
    "le fournisseur bloque le port 25 sortant et ne relaie que pour ses clients authentifiés":
        "the provider blocks outgoing port 25 and relays only for its authenticated customers",
    "construire la table /etc/aliases.db que Postfix lit réellement":
        "build the /etc/aliases.db table that Postfix actually reads",
    "le serveur MX de delta.tp refuse la connexion": "the MX server of delta.tp refuses the connection",
    "Postfix réessaie périodiquement, puis renvoie un rapport d'échec à l'expéditeur":
        "Postfix retries periodically, then returns a failure report to the sender",
}


def _with_answers(text: TranslatedText, answers: dict) -> TranslatedText:
    """*text* (a tr() text) formatted with the right *answers* of a form, each version in its language:
    in English, a French option becomes its label of ANSWERS_EN."""
    return TranslatedText({lang: version.format(**{k: ANSWERS_EN.get(v, v) if lang == "en" else v
                                                  for k, v in answers.items()})
                           for lang, version in text.items()})


def _imap_message(token: str, rcpt: str) -> str:
    """The message the grader writes straight into a Maildir for the IMAP checks."""
    return (f"From: SRE <sre@{DOMAIN_ISP}>\nTo: {rcpt}\nSubject: [SRE] imap\n"
            f"{PROBE_HEADER}: {token}\n{PROBE_QUERY_HEADER}: imap\n\nmessage de test\n")


def _dovecot_effective_cmd() -> str:
    return "doveconf mail_driver mail_path mail_inbox_path 2>/dev/null; true"


def _maildir_ok(eff: dict) -> bool:
    """mail_driver / mail_path / mail_inbox_path of a Dovecot serving ~/Maildir (effective values)."""
    location = dovecot_mail_location(eff).lower()
    inbox = doveconf_value(eff, "mail_inbox_path").rstrip("/")
    return (location.startswith("maildir:") and location.split(":", 1)[1].rstrip("/").endswith("maildir")
            and inbox.lower().endswith("maildir"))


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        tok = d.probe_token
        ip = ns._ip
        mx1_ip, pc1_ip, mx3_ip, mx4_ip = ip("mx1"), ip("pc1"), ip("mx3"), ip("mx4")
        alias = d.alias_name
        sonde = f"{PROBE_USER}@{DOMAIN_B}"

        # ---------------- diagnostics kept in the archive -------------------------
        for m in ("mx1", "pc1", "mx3", "mx4"):
            self.test(m, "postconf -n", allow_error=True)
            # non-ASCII bytes stripped: the test outputs must decode as UTF-8
            self.test(m, "tail -n 40 /var/log/mail.log | tr -cd '\\11\\12\\15\\40-\\176'", allow_error=True)
        self.test("mx1", "journalctl -u dovecot --no-pager -n 20 -o cat", allow_error=True)
        self.test("dns1", f"cat {ALPHA_ZONE_FILE}", allow_error=True)

        # ---------------- step 1: static reads, leftovers of a previous evaluation removed --
        mx_out, _ = test_dig(self, "h2", ip("dns1"), request=f"{DOMAIN_A} MX")
        pc = get_postconf(self, "mx1", ("myhostname", "mydomain", "myorigin", "mydestination", "mynetworks",
                                        "inet_interfaces", "home_mailbox"))
        mailname_out, _ = self.test("mx1", "cat /etc/mailname", allow_error=True)
        master_ports = eval_tcp_server(self, "mx1", "master") or []
        dovecot_ports = eval_tcp_server(self, "mx1", "dovecot") or []
        dove1 = parse_doveconf(self.test("mx1", _dovecot_effective_cmd(), allow_error=True)[0])
        pc1 = get_postconf(self, "pc1", ("myorigin", "mydestination", "inet_interfaces", "relayhost",
                                         "smtp_sasl_auth_enable", "smtp_sasl_password_maps",
                                         "smtp_tls_security_level", "smtp_generic_maps"))
        sasl_out, _ = self.test("pc1", f"stat -c '%a %U' {SASL_PASSWD_FILE} {SASL_PASSWD_FILE}.db 2>&1; true",
                                allow_error=True)
        mx3 = get_postconf(self, "mx3", ("recipient_delimiter",))
        alias_out, _ = self.test("mx3", f"postalias -q {alias} hash:/etc/aliases 2>/dev/null; true", allow_error=True)
        queue3 = get_mailq(self, "mx3")
        zeta_alias_out, _ = self.test("mx4", f"postalias -q {ZETA_ALIAS} hash:/etc/aliases 2>/dev/null; true",
                                      allow_error=True)
        # the grader's messages of a previous evaluation go, then the IMAP test messages are written
        self.test("mx1", mailbox_cleanup_command(["alice"], MX1_MAILDIRS, tok) + "; "
                  + maildir_write_command(MX1_MAILDIRS[0], "alice", _imap_message(tok, f"alice@{DOMAIN_A}"),
                                          f"sre-imap-{tok}"), allow_error=True)
        self.test("mx4", mailbox_cleanup_command([ZETA_USER], MX4_MAILDIRS, tok) + "; "
                  + maildir_write_command(MX4_MAILDIRS[0], ZETA_USER, _imap_message(tok, f"{ZETA_USER}@{DOMAIN_Z}"),
                                          f"sre-imap-{tok}"), allow_error=True)
        self.test("mx2", mailbox_cleanup_command([], MX2_MAILDIRS, tok), allow_error=True)
        self.test("mx3", mailbox_cleanup_command([], MX3_MAILDIRS, tok), allow_error=True)
        self.test("pc1", queue_token_cleanup_command(tok), allow_error=True)

        # ---------------- step 2: the probes send (every call unconditional: two-pass contract) --
        # The specs only depend on the lab data: the commands are the same on every pass.
        def q(query_id, host, rcpt, helo=FQDN["h2"], mail_from=f"h2@{DOMAIN_B}"):
            return smtp_query(query_id, host=host, helo=helo, mail_from=mail_from, rcpt_to=[rcpt], token=tok,
                              subject=f"[SRE] {query_id}", body="message de test")

        ext = smtp_probe(self, "h2", {"timeout": 5, "queries": [
            q("ext_in", mx1_ip, f"alice@{DOMAIN_A}"),
            q("ext_relay", mx1_ip, sonde),
            q("c_alias", mx3_ip, f"{alias}@{DOMAIN_C}"),
            q("c_fwd", mx3_ip, f"frank@{DOMAIN_C}"),
            q("c_plus", mx3_ip, PLUS_ADDRESS),
            q("c_postmaster", mx3_ip, f"postmaster@{DOMAIN_C}"),
            q("z_in", mx4_ip, f"{ZETA_USER}@{DOMAIN_Z}"),
            q("z_relay", mx4_ip, sonde),
        ]}, step=2, timeout=120)
        lan = smtp_probe(self, "h1", {"timeout": 5, "queries": [
            q("lan_relay", mx1_ip, sonde, helo=FQDN["h1"], mail_from=f"h1@{DOMAIN_A}"),
        ]}, step=2, timeout=30)
        # pc1: a message of root handed to the local Postfix (the satellite path pc1 -> smtp.isp.tp)
        self.test(
            "pc1",
            f"printf 'To: {sonde}\\nSubject: [SRE] pc1\\n{PROBE_HEADER}: {tok}\\n{PROBE_QUERY_HEADER}: pc1\\n"
            f"\\nmessage de test\\n' | sendmail {sonde}",
            step=2, allow_error=True,
        )

        # ---------------- step 3: what arrived (after Postfix delivered), IMAP ----------
        # Expected with the full solution: mx1 = ext_in + the IMAP message (alice); mx2 = lan_relay
        # and pc1 (sonde), c_fwd and the alias copy through frank's .forward (dave); mx3 = c_alias,
        # c_plus, c_postmaster (erin); mx4 = z_in + the IMAP message (zoe).  Fewer messages (partial
        # configuration) only make the read wait MAILDIR_WAIT seconds.
        mx1_mail = get_maildir_messages(self, "mx1", MX1_MAILDIRS, step=3, token=tok, expected=2, max_wait=MAILDIR_WAIT)
        mx2_mail = get_maildir_messages(self, "mx2", MX2_MAILDIRS, step=3, token=tok, expected=4, max_wait=MAILDIR_WAIT)
        mx3_mail = get_maildir_messages(self, "mx3", MX3_MAILDIRS, step=3, token=tok, expected=3, max_wait=MAILDIR_WAIT)
        mx4_mail = get_maildir_messages(self, "mx4", MX4_MAILDIRS, step=3, token=tok, expected=2, max_wait=MAILDIR_WAIT)
        imap1 = smtp_probe(self, "h1", {"timeout": 5, "queries": [
            imap_query("imap_alice", mx1_ip, "alice", d.pw_alice, starttls=True, token=tok, poll=5),
        ]}, step=3, timeout=30)
        imap4 = smtp_probe(self, "h2", {"timeout": 5, "queries": [
            imap_query("imap_zoe", mx4_ip, ZETA_USER, d.pw_zoe, starttls=True, token=tok, poll=5),
        ]}, step=3, timeout=30)

        # ---------------- step 4: the probe's messages are removed ---------------------
        self.test("mx1", mailbox_cleanup_command(["alice"], MX1_MAILDIRS, tok), step=4, allow_error=True)
        self.test("mx2", mailbox_cleanup_command([], MX2_MAILDIRS, tok), step=4, allow_error=True)
        self.test("mx3", mailbox_cleanup_command([], MX3_MAILDIRS, tok), step=4, allow_error=True)
        self.test("mx4", mailbox_cleanup_command([ZETA_USER], MX4_MAILDIRS, tok), step=4, allow_error=True)
        self.test("pc1", queue_token_cleanup_command(tok), step=4, allow_error=True)

        # ---------------- derived facts ------------------------------------------------
        def probe(results, query_id):
            return results.get(query_id) or ProbeResult(query_id=query_id)

        ext_in, ext_relay, lan_relay = probe(ext, "ext_in"), probe(ext, "ext_relay"), probe(lan, "lan_relay")
        z_relay = probe(ext, "z_relay")
        imap_alice, imap_zoe = probe(imap1, "imap_alice"), probe(imap4, "imap_zoe")

        def delivered(messages, query_id, user):
            return [m for m in find_messages(messages, tok, query_id) if m.user == user]

        mx_targets = [_norm(line.split()[-1]) for line in mx_out.splitlines() if len(line.split()) == 2]
        myorigin = _norm(pc.get("myorigin"))
        if myorigin.startswith("/"):
            myorigin = _norm(mailname_out)
        mydest = [_norm(w) for w in _words(pc.get("mydestination", ""))]
        inet_if = _norm(pc.get("inet_interfaces"))
        relayed = delivered(mx2_mail, "lan_relay", PROBE_USER)
        # part 1: the hand-typed message in bob's mailbox
        secret_direct, secret_relayed = False, False
        for m in mx2_mail:
            if m.user != "bob" or not body_contains(m.message, d.secret1):
                continue
            hops = received_hops(m.message)
            if hops and hops[0]["from_ip"] == pc1_ip:
                secret_direct = True
            elif any(h["from_ip"] == pc1_ip for h in hops):
                secret_relayed = True
        # part 4: the message of pc1 as it reached sonde@beta.tp
        pc1_msgs = delivered(mx2_mail, "pc1", PROBE_USER)
        via_relay = any(h["from_ip"] == pc1_ip and _norm(h["by"]).startswith(RELAY_HOST)
                        and "ESMTPSA" in h["with"].upper() for m in pc1_msgs for h in received_hops(m.message))
        return_path_ok = any(_norm(m.message.get("Return-Path", "")).strip("<>") == NOREPLY for m in pc1_msgs)
        from_ok = any(NOREPLY in _norm(m.message.get("From", "")) for m in pc1_msgs)
        relay_target = relayhost_target(pc1.get("relayhost", ""))
        sasl_modes = re.findall(r"^(\d{3}) (\S+)$", sasl_out or "", re.M)
        sasl_protected = len(sasl_modes) == 2 and all(mode in ("600", "400") and owner == "root"
                                                       for mode, owner in sasl_modes)
        # part 5
        alias_targets = [_norm(t) for t in _words(alias_out)]
        plus_msgs = delivered(mx3_mail, "c_plus", "erin")
        # part 6: a bounce for a beta.tp recipient in erin's mailbox
        bounce_ok = False
        for m in mx3_mail:
            if m.user != "erin" or not is_bounce(m.message):
                continue
            for r in parse_dsn(m.message)["recipients"]:
                if r["final_recipient"].lower().endswith("@" + DOMAIN_B) and r["status"].startswith("5"):
                    bounce_ok = True
        deferred = deferred_to(queue3, DOMAIN_DOWN)
        # part 7
        dovecot1_maildir = _maildir_ok(dove1)

        addressing = tr(f"""
| réseau | adresse | machines |
|--------|---------|----------|
| `lan1` ({DOMAIN_A}) | `{d.nets.lan1}` | `r1` eth0 (`{d.ips.r1_lan1.ip}`), `dns1` (`{ip('dns1')}`), `mx1` (`{mx1_ip}`), `pc1` (`{pc1_ip}`) |
| `wan` (l'extérieur) | `{d.nets.wan}` | `r1` eth1 (`{d.ips.r1_wan.ip}`), `mx2` = `{FQDN['mx2']}` (`{ip('mx2')}`), `pc2` (`{ip('pc2')}`), `relay` = `{RELAY_HOST}` (`{ip('relay')}`), `mx3` = `{FQDN['mx3']}` (`{mx3_ip}`), `mx4` = `{FQDN['mx4']}` (`{mx4_ip}`) |
""", en=f"""
| network | address | machines |
|---------|---------|----------|
| `lan1` ({DOMAIN_A}) | `{d.nets.lan1}` | `r1` eth0 (`{d.ips.r1_lan1.ip}`), `dns1` (`{ip('dns1')}`), `mx1` (`{mx1_ip}`), `pc1` (`{pc1_ip}`) |
| `wan` (the outside) | `{d.nets.wan}` | `r1` eth1 (`{d.ips.r1_wan.ip}`), `mx2` = `{FQDN['mx2']}` (`{ip('mx2')}`), `pc2` (`{ip('pc2')}`), `relay` = `{RELAY_HOST}` (`{ip('relay')}`), `mx3` = `{FQDN['mx3']}` (`{mx3_ip}`), `mx4` = `{FQDN['mx4']}` (`{mx4_ip}`) |
""")
        accounts = tr(f"""
| machine | compte | mot de passe |
|---------|--------|--------------|
| `mx1` | `alice` | `{d.pw_alice}` |
| `mx2` | `bob` | `{d.pw_bob}` |
| `mx2` | `dave` | `{d.pw_dave}` |
| `relay` ({RELAY_HOST}) | `{RELAY_LOGIN}` | `{d.pw_relay}` |
| `mx3` | `erin` | `{d.pw_erin}` |
| `mx3` | `frank` | `{d.pw_frank}` |
| `mx4` | `{ZETA_USER}` | `{d.pw_zoe}` |
""", en=f"""
| machine | account | password |
|---------|---------|----------|
| `mx1` | `alice` | `{d.pw_alice}` |
| `mx2` | `bob` | `{d.pw_bob}` |
| `mx2` | `dave` | `{d.pw_dave}` |
| `relay` ({RELAY_HOST}) | `{RELAY_LOGIN}` | `{d.pw_relay}` |
| `mx3` | `erin` | `{d.pw_erin}` |
| `mx3` | `frank` | `{d.pw_frank}` |
| `mx4` | `{ZETA_USER}` | `{d.pw_zoe}` |
""")

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="0f29df747fa62bbf",
            description=tr("""
Lisez l'onglet **Informations** : il présente le courrier électronique, le protocole SMTP, Postfix et
Dovecot. Vous administrez le courrier de plusieurs domaines :

- **`alpha.tp`**, le vôtre, sur `lan1` : le serveur de courrier `mx1`, le poste `pc1` d'Alice et le
  serveur DNS `dns1` (déjà en service : `dig @dns1 A mx1.alpha.tp`). Postfix et Dovecot sont installés
  sur `mx1` et `pc1` mais **rien n'est configuré** (le compte `alice` existe déjà sur `mx1`) ;
- sur `wan`, « l'extérieur » : le serveur `mx2` de **`beta.tp`** (Postfix + Dovecot, **déjà configuré**,
  ne le modifiez pas ; vous pouvez y lire `/var/log/mail.log` et les boîtes `/home/*/Maildir`) et le
  poste `pc2` de Bob (`mutt` y est réglé sur sa boîte) ; **`relay`** = `smtp.isp.tp`, le relais de
  votre fournisseur d'accès (déjà configuré, n'y touchez pas) ; **`mx3`**, le serveur de l'association
  **`gamma.tp`** que vous administrez aussi : Postfix y fonctionne déjà ; **`mx4`**, le serveur de
  **`zeta.tp`**, en panne (le bonus).

Le routeur `r1` relie les deux réseaux. Tous les noms sont servis par `dns1`. Chaque partie se fait
sur sa propre machine et s'évalue seule : vous pouvez les faire dans l'ordre que vous voulez (l'ordre
proposé est celui du cours).
""")
            + addressing
            + tr("""
Comptes utilisateurs :
""")
            + accounts
            + tr("""
Les réponses aux questions et l'état des serveurs sont évalués automatiquement (bouton
d'évaluation) : l'évaluation **envoie elle-même des messages de test** (expéditeurs `h1@alpha.tp`,
`h2@beta.tp`, sujet `[SRE] ...`), en dépose dans certaines boîtes, puis les efface ; ils apparaissent
dans les journaux, c'est normal. Les mots de passe, la phrase secrète et l'alias demandés sont propres
à votre instance du TP. Après chaque modification d'un fichier de configuration, **relancez le
service** et vérifiez dans le journal qu'il a bien démarré.
""")
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution (bonus compris) sur
  `dns1`, `mx1`, `pc1`, `mx3` et `mx4`, rejoue les envois demandés aux étudiants (le message de la
  partie 1 depuis `pc1`, le message différé et le rebond de la partie 6 depuis `mx3`) et remplit les
  formulaires. Attendre une dizaine de secondes avant une évaluation (le rebond revient de `mx2`). Les
  états `part1` à `part7` et `bonus` appliquent la solution d'une seule partie : chacune doit rapporter
  ses points, et seulement les siens.
- L'évaluation est comportementale : les machines cachées `h1` (sur `lan1`) et `h2` (sur `wan`)
  dialoguent avec `mx1`, `mx3` et `mx4` (port 25) et avec Dovecot (port 143, `STARTTLS`) ; un message
  de `root` est déposé sur `pc1` avec `sendmail` ; ce qui doit arriver est lu dans les boîtes Maildir de
  `mx1`, `mx2` (boîte cachée `sonde@beta.tp` pour le courrier relayé, `dave` pour la redirection),
  `mx3` et `mx4`, puis effacé. Les messages lus en IMAP sont écrits directement dans les Maildir :
  Dovecot est évalué sans dépendre de Postfix.
- Sont lus en plus : `postconf -x`, `postqueue -j` de `mx3`, `postalias -q`, `doveconf`, les ports en
  écoute, le mode de `/etc/postfix/sasl_passwd` sur `pc1` et l'enregistrement MX sur `dns1`.
- La forme des fichiers est libre (`local.conf` de Dovecot ou `conf.d/`, `postconf -e` ou éditeur) :
  seuls les paramètres effectifs comptent.
- Le domaine `delta.tp` a un MX qui refuse les connexions (c'est `dns1`, sans port 25) : les messages
  pour lui restent différés.
""")
            ),
        )

        # =====================================================================
        # Partie 1 — Le protocole SMTP à la main
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Le protocole SMTP à la main"))
        q1_answers = {
            "code_banner": "220", "code_data": "354", "code_end": "250", "code_quit": "221",
            "routing": "les commandes de l'enveloppe (MAIL FROM, RCPT TO)",
            "return_path": "MAIL FROM",
            "port_smtp": "25", "port_submission": "587", "port_imap": "143", "port_imaps": "993",
        }
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Le protocole SMTP à la main"),
            hash="8c405ccf70476257",
            description=tr("""
Le serveur `mx2.beta.tp` reçoit le courrier de `beta.tp`. Depuis `pc1` :

1. vérifiez que `dig +short MX beta.tp` puis `dig +short mx2.beta.tp` désignent bien `mx2` ;
2. ouvrez une connexion SMTP **à la main** avec `nc -C mx2.beta.tp 25` et envoyez un message à
   `bob@beta.tp` de la part de `alice@alpha.tp` (section @@ref:smtp@@ de l'onglet Informations). Le corps du
   message doit contenir la phrase secrète ci-dessous. Notez le code de chaque réponse ;
3. essayez ensuite `RCPT TO:<inconnu@beta.tp>` puis `RCPT TO:<bob@alpha.tp>` et observez les réponses ;
4. sur `pc2`, lisez le message avec `mutt`, ou sur `mx2` directement dans `/home/bob/Maildir/new/`.
   Comparez les en-têtes reçus (`Return-Path:`, `Received:`) à ce que vous avez tapé ;
5. recommencez avec `swaks --to bob@beta.tp --from alice@alpha.tp --server mx2.beta.tp` en
   regardant le dialogue, et avec `tcpdump -n -A port 25` sur `pc1` dans un second terminal.
""")
            + hint(tr("""
**Indice 1.** Un dialogue complet et le rôle de chaque commande sont dans la section @@ref:smtp@@ ; ce que l'on tape
après `DATA` (en-têtes, ligne vide, corps) est décrit au début de la section @@ref:message@@.
"""))
            + hint(tr("""
**Indice 2.**

- `mx2` ne répond plus après le point final : le `-C` de `nc` a été oublié. Chaque ligne finit alors par
  LF au lieu de CRLF, et `mx2` ne reconnaît pas le point. `Ctrl-C`, puis recommencez avec `nc -C`, ou
  avec `telnet`.
- Attendez la réponse à chaque commande avant de taper la suivante. Un `RCPT TO` refusé (étape 3) ne
  ferme pas le dialogue : tapez-en un autre aussitôt. Après le point final, en revanche, le serveur
  attend un nouvel expéditeur (`Error: need MAIL command`).
- La phrase secrète va dans le **corps**, après la ligne vide. Avec `swaks`, le corps se donne avec
  `--body` : sans cette option, le message ne contient que `This is a test mailing`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `pc1`, ouvrez la connexion :

```
nc -C mx2.beta.tp 25
```

et, une fois la bannière affichée, tapez ces lignes une par une :

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: test

{secret}
.
QUIT
```
""").format(secret=d.secret1), level=3)
            + tr(f"\nPhrase secrète à placer dans le corps du message : **`{d.secret1}`**\n",
                 en=f"\nSecret sentence to put in the body of the message: **`{d.secret1}`**\n")
            + instructor(
                tr("""
**Solution.** Sur `pc1`, `nc -C mx2.beta.tp 25` puis :

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: partie 1

{secret}
.
QUIT
```

Réponses : `220` à la connexion, `250` à chaque commande, `354` après `DATA`, `250 2.0.0 Ok: queued
as ...` après le point final, `221` après `QUIT`. `RCPT TO:<inconnu@beta.tp>` donne `550 5.1.1
Recipient address rejected: User unknown in local recipient table` ; `RCPT TO:<bob@alpha.tp>` donne
`454 4.7.1 Relay access denied` (`pc1` n'est pas dans `mynetworks` de `mx2`).

- Évaluation : un message contenant la phrase dans la boîte de `bob` sur `mx2`, dont le premier
  `Received:` vient de `{pc1}` (`pc1`) ; s'il est passé par un autre serveur, la moitié des points.
""").format(secret=d.secret1, pc1=pc1_ip)
            )
            + tr("""
**Le dialogue.** Codes de réponse observés :

- à la connexion (bannière) : @@{code_banner:[0-9]+}@@ ; après `DATA` : @@{code_data:[0-9]+}@@ ;
  après le point final : @@{code_end:[0-9]+}@@ ; après `QUIT` : @@{code_quit:[0-9]+}@@
- ce qui décide à qui le message est remis :
  @@{routing:>les commandes de l'enveloppe (MAIL FROM, RCPT TO)|les en-têtes From: et To: du message|l'en-tête Subject:}@@
- l'en-tête `Return-Path:` ajouté à la remise reprend : @@{return_path:>MAIL FROM|RCPT TO|From:|Reply-To:}@@
- ports TCP : SMTP entre serveurs @@{port_smtp:[0-9]+}@@, soumission @@{port_submission:[0-9]+}@@,
  IMAP @@{port_imap:[0-9]+}@@, IMAP en TLS implicite @@{port_imaps:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.**

- Les codes sont les trois premiers chiffres des réponses de `mx2` dans votre dialogue ; celui du point
  final est au début de la ligne qui le suit.
- Pour les deux listes, lisez le paragraphe « Enveloppe et en-têtes » de la section @@ref:smtp@@. Pour
  vérifier : envoyez un message dont le `From:` n'est pas l'adresse donnée dans l'enveloppe, et regardez
  laquelle des deux est dans `Return-Path:` (`/home/bob/Maildir/new/` sur `mx2`).
- Les ports sont dans le tableau de la section @@ref:actors@@.
"""))
            + instructor(
                _with_answers(tr("""
**Réponses.** `{code_banner}` (bannière), `{code_data}` (après DATA), `{code_end}` (message accepté),
`{code_quit}` (QUIT) ; le routage suit {routing} ; `Return-Path:` reprend `{return_path}` ;
ports `{port_smtp}`, `{port_submission}`, `{port_imap}`, `{port_imaps}`.
"""), q1_answers)
            ),
            cheat_answers={"final": q1_answers, "part1": q1_answers},
        )
        self.add_grade_element(
            title=no_tr("smtp_secret"), max_grade=4, grade_part=part1,
            grade=4 if secret_direct else 2 * int(secret_relayed),
            description=tr("le message tapé à la main est dans la boîte de bob sur mx2 (venu de pc1)"),
        )
        self.add_grade_element(
            title=no_tr("smtp_codes"), max_grade=2, grade_part=part1,
            grade=2 * int(all(_int(q1.get(k)) == int(v) for k, v in q1_answers.items() if k.startswith("code_"))),
            description=tr("codes de réponse du dialogue SMTP"),
        )
        self.add_grade_element(
            title=no_tr("smtp_envelope"), max_grade=2, grade_part=part1,
            grade=int("enveloppe" in _norm(q1.get("routing"))) + int(_norm(q1.get("return_path")) == "mail from"),
            scope=CHOICE_SCOPE, description=tr("enveloppe et en-têtes"),
        )
        self.add_grade_element(
            title=no_tr("smtp_ports"), max_grade=2, grade_part=part1,
            grade=2 * int(all(_int(q1.get(k)) == int(v) for k, v in q1_answers.items() if k.startswith("port_"))),
            description=tr("ports des protocoles du courrier"),
        )

        # =====================================================================
        # Partie 2 — Le DNS du courrier
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Le DNS du courrier : l'enregistrement MX"))
        q2_answers = {
            "ptr_mx2": f"{FQDN['mx2']}.",
            "priority": "le MX de plus petite valeur est essayé en premier",
            "mx_target": "un nom ayant un enregistrement A",
            "no_mx": "le courrier est tenté sur l'adresse A du domaine lui-même",
        }
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Le DNS du courrier : l'enregistrement MX de alpha.tp"),
            hash="e3aee6deff2388ef",
            description=tr("""
Le courrier destiné à `alpha.tp` ne peut pas arriver : le domaine n'a pas d'enregistrement **MX**
(section @@ref:mx@@ de l'onglet Informations).

1. depuis `pc1`, observez `dig +short MX beta.tp`, `dig +short MX alpha.tp` (pas de réponse) et
   `dig -x` sur l'adresse de `mx2` ;
2. sur `dns1`, ajoutez dans `/etc/unbound/unbound.conf.d/alpha-tp.conf` l'enregistrement MX de
   `alpha.tp` désignant `mx1.alpha.tp` (priorité 10) ; `unbound-control reload`, puis vérifiez avec
   `dig` depuis `pc1` et depuis `pc2`.
""")
            + hint(tr("""
**Indice 1.** Le fichier à compléter et la forme d'une ligne `local-data` sont à la fin de la section @@ref:mx@@.
"""))
            + hint(tr("""
**Indice 2.**

- Une seule ligne, de la même forme que celles du fichier : l'enregistrement entier entre guillemets
  doubles, la priorité entre `MX` et le nom du serveur.
- Lancez `unbound-checkconf` **avant** `unbound-control reload` : un enregistrement mal écrit
  (`Bad local-data RR`) arrête `unbound`, et plus aucun nom du TP n'est résolu. Dans ce cas, corrigez le
  fichier puis relancez le serveur avec `unbound -c /etc/unbound/unbound.conf`.
- Tant que la configuration n'est pas rechargée, `dig +short MX alpha.tp` ne répond toujours rien.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `dns1`, à la fin de `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
{record}
```

puis :

```
unbound-checkconf
unbound-control reload
dig +short MX alpha.tp
```
""").format(record=render_unbound_records([(DOMAIN_A, "MX", f"10 {FQDN['mx1']}.")]).rstrip()), level=3)
            + instructor(
                tr("""
**Solution.** Sur `dns1`, à la fin de `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
{record}
```

puis `unbound-control reload` ; `dig +short MX alpha.tp` doit répondre `10 mx1.alpha.tp.`.

- Évaluation : `dig MX alpha.tp` sur `dns1` doit désigner `mx1.alpha.tp`.
""").format(record=render_unbound_records([(DOMAIN_A, "MX", f"10 {FQDN['mx1']}.")]).rstrip())
            )
            + tr("""
**Questions.**

- ce que répond `dig +short -x` sur l'adresse de `mx2` : @@{ptr_mx2:[0-9A-Za-z. -]+}@@
- le nombre d'un enregistrement MX :
  @@{priority:>le MX de plus petite valeur est essayé en premier|le MX de plus grande valeur est essayé en premier|l'ordre n'a pas d'importance, les MX sont tirés au sort}@@
- un MX doit désigner : @@{mx_target:>un nom ayant un enregistrement A|une adresse IP|un CNAME|un enregistrement TXT}@@
- quand un domaine n'a aucun MX :
  @@{no_mx:>le courrier est tenté sur l'adresse A du domaine lui-même|le courrier est refusé par l'expéditeur|le courrier est remis au serveur racine|le courrier est envoyé au MX du domaine parent}@@
""")
            + hint(tr("""
**Indice 1.** L'adresse de `mx2` est dans le tableau de la question « Organisation du TP » : sur `pc1`, `dig +short -x`
suivi de cette adresse, et recopiez le nom affiché. Les trois listes se remplissent avec le paragraphe qui
suit l'exemple d'enregistrements, dans la section @@ref:mx@@.
"""))
            + instructor(
                _with_answers(tr("""
**Réponses.** `{ptr_mx2}` ; {priority} ; {mx_target} ; {no_mx}.
"""), q2_answers)
            ),
            cheat_answers={"final": q2_answers, "part2": q2_answers},
        )
        self.add_grade_element(
            title=no_tr("dns_mx"), max_grade=3, grade_part=part2,
            grade=3 * int(FQDN["mx1"] in mx_targets), description=tr("l'enregistrement MX de alpha.tp désigne mx1.alpha.tp"),
        )
        self.add_grade_element(
            title=no_tr("dns_ptr"), max_grade=1, grade_part=part2,
            grade=int(_norm(q2.get("ptr_mx2")) == FQDN["mx2"]), description=tr("le nom inverse de mx2"),
        )
        self.add_grade_element(
            title=no_tr("dns_questions"), max_grade=1, grade_part=part2,
            grade=int("petite" in _norm(q2.get("priority")) and "enregistrement a" in _norm(q2.get("mx_target"))
                      and "adresse a" in _norm(q2.get("no_mx"))),
            scope=CHOICE_SCOPE, description=tr("MX : priorité, cible, absence"),
        )

        # =====================================================================
        # Partie 3 — Postfix sur mx1
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Postfix : le serveur de courrier de alpha.tp"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Postfix sur mx1 : recevoir et relayer le courrier de alpha.tp"),
            hash="defddabe2017fb0c",
            description=tr("""
Faites de `mx1` le serveur de courrier de `alpha.tp` (sections @@ref:postfix@@ et @@ref:relay@@ de l'onglet
Informations) :

1. dans `/etc/postfix/main.cf` (`postconf -e`), réglez `myhostname`, `mydomain`, `myorigin` (ou
   `/etc/mailname`), `mydestination` (le serveur reçoit le courrier de `alpha.tp`), `mynetworks`
   (les machines de `lan1` peuvent relayer) et `home_mailbox = Maildir/` ; `inet_interfaces` doit
   permettre d'écouter sur le réseau ;
2. lancez Postfix (`systemctl restart postfix`), vérifiez le journal et `ss -tlnp` ;
3. depuis `pc2`, envoyez avec `swaks` un message à `alice@alpha.tp` directement à `mx1`
   (`--server mx1.alpha.tp`), puis, si l'enregistrement MX de la partie 2 est en place, en passant
   par `mx2` (`--server mx2.beta.tp`). Suivez-les dans les journaux et retrouvez-les dans
   `/home/alice/Maildir/new/` ;
4. depuis `pc1`, envoyez un message à `bob@beta.tp` en passant par `mx1` (`--server mx1.alpha.tp`) :
   `mx1` doit le relayer vers `mx2`. Vérifiez qu'il arrive, puis que depuis `pc2` le même envoi **via
   `mx1`** est refusé (`Relay access denied`) : `mx1` n'est pas un relais ouvert.
""")
            + hint(tr("""
**Indice 1.** Le tableau des paramètres de `main.cf`, la commande `postconf` et ce qu'il faut relancer après un
changement sont dans la section @@ref:postfix@@ ; qui a le droit de relayer, dans la section @@ref:relay@@.
"""))
            + hint(tr("""
**Indice 2.**

- Écrivez `postconf -e '…'` entre apostrophes : entre guillemets doubles, le shell remplacerait
  `$mydomain` par du vide. `postconf -x mydestination` montre la valeur une fois les variables développées.
- `ss -tlnp` ne montre pas le port 25 : Postfix est encore arrêté. `systemctl restart postfix` le démarre,
  et le relance s'il tournait déjà.
- `Relay access denied` depuis `pc2` pour `alice@alpha.tp` : `mx1` ne sait pas que `alpha.tp` est son
  domaine (`mydestination`). Le même refus depuis `pc1` pour `bob@beta.tp` : `lan1` n'est pas dans
  `mynetworks`. Ne mettez pas `wan` dans `mynetworks` : `pc2` pourrait alors relayer.
- `delivered to mailbox` dans le journal, au lieu de `delivered to maildir` : `home_mailbox` n'est pas
  réglé, le message est dans `/var/mail/alice`.
- `myorigin` est facile à oublier : par défaut il est lu dans `/etc/mailname`, qui contient ici
  `localhost.localdomain`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx1` :

```
{postconf}
systemctl restart postfix
```
""").format(postconf=ns._postconf_e(ns._mx1_main_cf()).replace("' '", "' \\\n    '")), level=3)
            + instructor(
                tr("""
**Solution.** Sur `mx1` :

```
{postconf}
systemctl restart postfix
```

- Évaluation : `h2` (wan) envoie un message à `alice@alpha.tp` sur `mx1` (il doit arriver dans
  `/home/alice/Maildir`), et un message à `sonde@beta.tp` que `mx1` doit refuser (`RCPT` ≠ 250) ;
  `h1` (lan1) envoie un message à `sonde@beta.tp` que `mx1` doit relayer jusqu'à `mx2`.
- `myorigin` est accepté sous la forme `alpha.tp`, `$mydomain` ou `/etc/mailname` contenant
  `alpha.tp` ; `mynetworks` doit contenir `{lan1}`.
""").format(postconf=ns._postconf_e(ns._mx1_main_cf()).replace("' '", "' \\\n    '"), lan1=ns._lan1())
            ),
        )
        self.add_grade_element(
            title=no_tr("postfix_listening"), max_grade=1, grade_part=part3,
            grade=int(25 in master_ports), description=tr("Postfix écoute sur le port 25 de mx1"),
        )
        self.add_grade_element(
            title=no_tr("postfix_identity"), max_grade=3, grade_part=part3,
            grade=int(_norm(pc.get("myhostname")) == FQDN["mx1"])
            + int(_norm(pc.get("mydomain")) == DOMAIN_A)
            + int(myorigin in (DOMAIN_A, FQDN["mx1"])),
            description=tr("myhostname, mydomain et myorigin"),
        )
        self.add_grade_element(
            title=no_tr("postfix_destination"), max_grade=2, grade_part=part3,
            grade=int(DOMAIN_A in mydest)
            + int(_norm(pc.get("home_mailbox")) == "maildir/" and (inet_if == "all" or mx1_ip in inet_if)),
            description=tr("mydestination contient alpha.tp ; boîtes Maildir ; écoute sur le réseau"),
        )
        self.add_grade_element(
            title=no_tr("postfix_mynetworks"), max_grade=2, grade_part=part3,
            grade=2 * int(mynetworks_covers(pc.get("mynetworks", ""), d.nets.lan1)
                          and not mynetworks_covers(pc.get("mynetworks", ""), d.nets.wan)),
            description=tr("mynetworks contient lan1 (et pas wan)"),
        )
        self.add_grade_element(
            title=no_tr("external_reception"), max_grade=3, grade_part=part3,
            grade=int(ext_in.accepted(f"alice@{DOMAIN_A}") and ext_in.sent)
            + 2 * int(bool(delivered(mx1_mail, "ext_in", "alice"))),
            description=tr("un message venu de wan pour alice@alpha.tp est accepté et rangé dans sa boîte"),
        )
        self.add_grade_element(
            title=no_tr("relay_lan1"), max_grade=3, grade_part=part3,
            grade=int(lan_relay.accepted(sonde) and lan_relay.sent) + 2 * int(bool(relayed)),
            description=tr("mx1 relaie vers mx2 un message venu de lan1"),
        )
        self.add_grade_element(
            title=no_tr("no_open_relay"), max_grade=3, grade_part=part3,
            grade=3 * int(ext_relay.code(ext_relay.banner) == 220 and not ext_relay.accepted(sonde)),
            description=tr("mx1 refuse de relayer un message venu de wan"),
        )

        # =====================================================================
        # Partie 4 — Poste satellite, relais authentifié, réécriture
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Poste satellite : le relais authentifié du fournisseur"))
        q4_answers = {
            "starttls_code": "530",
            "why_relay": "le fournisseur bloque le port 25 sortant et ne relaie que pour ses clients authentifiés",
        }
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Poste satellite : pc1 envoie par le relais authentifié du fournisseur"),
            hash="5880a2ad85e8def0",
            description=tr("""
`pc1` exécute des tâches automatiques qui envoient du courrier en tant que `root`. Votre fournisseur
d'accès bloque le port 25 sortant : tout doit passer par son relais **`smtp.isp.tp`**, sur le port
**587**, en TLS et authentifié avec le compte `alpha` (mot de passe dans le tableau de la première
question), et ce relais n'accepte que des expéditeurs `@alpha.tp` (sections @@ref:relay@@ et
@@ref:smarthost@@ de l'onglet Informations).

1. depuis `pc1`, regardez ce que le relais attend : `swaks --server smtp.isp.tp:587 --from
   alice@alpha.tp --to bob@beta.tp` (sans TLS ni authentification), puis avec `--tls --auth PLAIN
   --auth-user alpha` ;
2. faites de `pc1` un **poste satellite** : son Postfix n'écoute que sur `localhost`, ne reçoit rien
   (`mydestination` vide), donne le domaine `alpha.tp` aux adresses locales (`myorigin`) et confie tout
   au relais (`relayhost = [smtp.isp.tp]:587`) ;
3. donnez-lui le compte du relais : `smtp_sasl_auth_enable`, la table **`/etc/postfix/sasl_passwd`**
   (`postmap`, fichier en mode 600), `smtp_sasl_security_options = noanonymous`, et TLS obligatoire vers
   le relais (`smtp_tls_security_level = encrypt`) ;
4. le courrier de `root` doit sortir avec l'adresse **`noreply@alpha.tp`** (enveloppe et `From:`) :
   table `smtp_generic_maps` ;
5. relancez Postfix et testez : `echo test | mail -s essai bob@beta.tp` sur `pc1`, puis lisez le message
   chez Bob (sur `mx2`) : expéditeur et `Received:`. Suivez-le dans `/var/log/mail.log` de `pc1`.
""")
            + hint(tr("""
**Indice 1.** Le poste satellite (`relayhost`, `inet_interfaces`, `mydestination`) est à la fin de la section
@@ref:relay@@ ; le compte du relais, la table des mots de passe et `smtp_generic_maps` sont dans la section
@@ref:smarthost@@. Le mot de passe du compte `alpha` est dans le tableau des comptes de la question
« Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.** Après chaque essai, lisez la raison entre parenthèses à la fin de `/var/log/mail.log` de `pc1` :

- `open database /etc/postfix/….db: No such file or directory` : `postmap` n'a pas été lancé sur cette
  table. Le message attend dans la file ; `postqueue -f` le fait repartir une fois la table créée.
- `Recipient address rejected: Access denied` : `pc1` ne s'est pas authentifié. La clé de `sasl_passwd`
  doit être écrite exactement comme `relayhost`, crochets et port compris.
- `Sender address rejected: not owned by user alpha` : `root` sort avec un autre domaine que `alpha.tp`,
  réglez `myorigin`.

Pour `inet_interfaces`, un `reload` ne suffit pas : `systemctl restart postfix`, puis `ss -tlnp` ne doit
plus montrer que `127.0.0.1:25`. Cette commande démarre aussi Postfix, encore arrêté au début de cette
partie.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `pc1`, les deux tables :

```
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
```

puis la configuration :

```
{postconf}
systemctl restart postfix
```
""").format(sasl=ns._pc1_sasl_passwd().strip(), generic=ns._pc1_generic().strip(),
                  postconf=ns._postconf_e(ns._pc1_main_cf()).replace("' '", "' \\\n    '")), level=3)
            + instructor(
                tr("""
**Solution.** Sur `pc1` :

```
echo alpha.tp > /etc/mailname
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
{postconf}
systemctl restart postfix
```

Chez Bob : `Return-Path: <noreply@alpha.tp>`, `From: root <noreply@alpha.tp>` et `Received: from
pc1.alpha.tp (... [{pc1}]) by smtp.isp.tp (Postfix) with ESMTPSA`. Sans `smtp_generic_maps`, le relais
accepte encore `root@alpha.tp` ; avec un mauvais `myorigin` (`root@localhost.localdomain`), il refuse
(`553 5.7.1 Sender address rejected: not owned by user alpha`).

- Évaluation : `postconf` de `pc1` (`relayhost` vers `smtp.isp.tp` port 587, `smtp_sasl_auth_enable`,
  `smtp_sasl_password_maps`, `smtp_tls_security_level`, `inet_interfaces`, `mydestination`), le mode de
  `/etc/postfix/sasl_passwd` et de son `.db` (600, `root`), puis un message de `root` déposé avec
  `sendmail` pour `sonde@beta.tp` : il doit arriver sur `mx2` avec un `Received:` de `pc1` par
  `smtp.isp.tp` en `ESMTPSA`, et l'expéditeur `noreply@alpha.tp` (`Return-Path:` et `From:`).
""").format(sasl=ns._pc1_sasl_passwd().strip(), generic=ns._pc1_generic().strip(),
            postconf=ns._postconf_e(ns._pc1_main_cf()).replace("' '", "' \\\n    '"), pc1=pc1_ip)
            )
            + tr("""
**Questions.**

- le code de la réponse du relais à `MAIL FROM` sur le port 587, sans `STARTTLS` : @@{starttls_code:[0-9]+}@@
- pourquoi passer par le relais du fournisseur ?
  @@{why_relay:>le fournisseur bloque le port 25 sortant et ne relaie que pour ses clients authentifiés|le relais chiffre les messages jusqu'à la boîte du destinataire|le DNS ne permet pas à pc1 de trouver les MX|Postfix ne sait pas remettre un message sans relais}@@
""")
            + hint(tr("""
**Indice 1.** Le code est au début de la réponse à `MAIL FROM` que `swaks` affiche sans `--tls` (la ligne marquée
`<**`). La raison du relais est au début de l'énoncé, et dans le premier paragraphe de la section
@@ref:smarthost@@.
"""))
            + instructor(
                _with_answers(tr("""
**Réponses.** `{starttls_code}` (`5.7.0 Must issue a STARTTLS command first`) ; {why_relay}.
"""), q4_answers)
            ),
            cheat_answers={"final": q4_answers, "part4": q4_answers},
        )
        self.add_grade_element(
            title=no_tr("satellite_relayhost"), max_grade=1, grade_part=part4,
            grade=int(_norm(relay_target[0]) in (RELAY_HOST, ip("relay")) and relay_target[1] == 587),
            description=tr("relayhost = smtp.isp.tp, port 587"),
        )
        self.add_grade_element(
            title=no_tr("satellite_null_client"), max_grade=1, grade_part=part4,
            grade=int(_norm(pc1.get("inet_interfaces")) in ("loopback-only", "127.0.0.1", "localhost")
                      and not _words(pc1.get("mydestination", ""))),
            description=tr("pc1 n'écoute que sur localhost et ne reçoit aucun domaine"),
        )
        self.add_grade_element(
            title=no_tr("satellite_sasl"), max_grade=2, grade_part=part4,
            grade=int(_norm(pc1.get("smtp_sasl_auth_enable")) == "yes"
                      and SASL_PASSWD_FILE in pc1.get("smtp_sasl_password_maps", ""))
            + int(sasl_protected),
            description=tr("authentification SASL du client : la table des mots de passe, en mode 600"),
        )
        self.add_grade_element(
            title=no_tr("satellite_tls"), max_grade=1, grade_part=part4,
            grade=int(_norm(pc1.get("smtp_tls_security_level")) in ("encrypt", "verify", "secure")),
            description=tr("TLS obligatoire vers le relais"),
        )
        self.add_grade_element(
            title=no_tr("satellite_delivery"), max_grade=4, grade_part=part4,
            grade=2 * int(bool(pc1_msgs)) + 2 * int(via_relay),
            description=tr("un message déposé sur pc1 arrive sur mx2, relayé par smtp.isp.tp en ESMTPSA"),
        )
        self.add_grade_element(
            title=no_tr("satellite_rewrite"), max_grade=2, grade_part=part4,
            grade=int(return_path_ok) + int(from_ok),
            description=tr("le courrier de root sort avec l'adresse noreply@alpha.tp (enveloppe et From:)"),
        )
        self.add_grade_element(
            title=no_tr("satellite_questions_typed"), max_grade=0.5, grade_part=part4,
            grade=0.5 * int(_int(q4.get("starttls_code")) == 530), description=tr("réponse sans STARTTLS"),
        )
        self.add_grade_element(
            title=no_tr("satellite_questions"), max_grade=0.5, grade_part=part4,
            grade=0.5 * int("bloque le port 25" in _norm(q4.get("why_relay"))),
            scope=CHOICE_SCOPE, description=tr("pourquoi un relais"),
        )

        # =====================================================================
        # Partie 5 — Alias, redirection, adresses étendues (mx3)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Alias, redirection et adresses étendues"))
        q5_answers = {
            "newaliases": "construire la table /etc/aliases.db que Postfix lit réellement",
            "original_to": PLUS_ADDRESS,
        }
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Alias, redirection et adresses étendues sur mx3 (gamma.tp)"),
            hash="f5f4bd5598127138",
            description=tr("""
Le serveur `mx3` de `gamma.tp` fonctionne déjà (Postfix, boîtes Maildir, comptes `erin` et `frank`).
Sur `mx3` (section @@ref:aliases@@ de l'onglet Informations) :

1. dans `/etc/aliases`, faites aboutir le courrier de `postmaster` et de `root` chez `erin`, et créez
   l'alias **`{alias}`** remis à la fois à `erin` et à `frank` ; compilez la table et vérifiez avec
   `postalias -q` ;
2. `frank` redirige son courrier vers `dave@beta.tp` : créez son `~/.forward` (vérifiez qu'il lui
   appartient) ;
3. activez les **adresses étendues** (`recipient_delimiter = +`) : un message pour
   `erin+news@gamma.tp` doit arriver chez `erin` ;
4. testez depuis `pc2` (`swaks --server mx3.gamma.tp --to ...`) et suivez les messages dans le journal
   de `mx3` ; regardez les en-têtes `Delivered-To:` et `X-Original-To:` du message pour
   `erin+news@gamma.tp`.
""").format(alias=alias)
            + hint(tr("""
**Indice 1.** `/etc/aliases`, le fichier `.forward` et `recipient_delimiter` sont décrits dans cet ordre dans la section
@@ref:aliases@@.
"""))
            + hint(tr("""
**Indice 2.**

- `/etc/aliases` contient déjà `postmaster: root` : un alias peut mener à un autre, il ne manque que celui
  qui fait aboutir `root`.
- `postalias -q {alias} hash:/etc/aliases` qui n'affiche rien, ou `User unknown in local recipient table`
  pour `{alias}@gamma.tp` : la ligne est écrite, mais la table n'est pas compilée.
- La même erreur pour `erin+news@gamma.tp` : `recipient_delimiter` est encore vide (`postconf
  recipient_delimiter`).
- Un message qui reste chez `frank` : le journal dit pourquoi Postfix ignore le `.forward` (`has bad owner
  uid`, `is world writable`, `Permission denied`), comparez avec `ls -l /home/frank/.forward`. Quand il
  fonctionne, le journal montre `to=<dave@beta.tp>, orig_to=<frank@gamma.tp>`.
""").format(alias=alias), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx3`, à la fin de `/etc/aliases` :

```
root: erin
{alias}: erin, frank
```

puis :

```
newaliases
echo dave@beta.tp > /home/frank/.forward
chown frank: /home/frank/.forward
postconf -e 'recipient_delimiter = +'
systemctl reload postfix
```
""").format(alias=alias), level=3)
            + instructor(
                tr("""
**Solution.** Sur `mx3`, dans `/etc/aliases` :

```
{aliases}
```

puis `newaliases`. Redirection : `echo dave@beta.tp > /home/frank/.forward` et `chown frank:
/home/frank/.forward`. Adresses étendues : `postconf -e 'recipient_delimiter = +'` et `systemctl reload
postfix`.

- Évaluation : `postalias -q {alias} hash:/etc/aliases` doit donner `erin` et `frank` ; `h2` écrit à
  `{alias}@gamma.tp` (doit arriver chez `erin`), à `postmaster@gamma.tp` (chez `erin`), à
  `frank@gamma.tp` (doit arriver chez `dave` sur `mx2`) et à `erin+news@gamma.tp` (chez `erin`) ;
  `recipient_delimiter` doit valoir `+`.
""").format(aliases=ns._mx3_aliases().strip(), alias=alias)
            )
            + tr("""
**Questions.**

- à quoi sert `newaliases` ?
  @@{newaliases:>construire la table /etc/aliases.db que Postfix lit réellement|recharger la configuration de Postfix|vérifier que les utilisateurs existent|envoyer un message de test à chaque alias}@@
- l'adresse de l'en-tête `X-Original-To:` du message pour `erin+news@gamma.tp` : @@{original_to:[A-Za-z0-9@.+-]+}@@
""")
            + hint(tr("""
**Indice 1.** Le rôle de `newaliases` est dans le paragraphe qui suit l'exemple de `/etc/aliases`, dans la section
@@ref:aliases@@. Pour l'en-tête, envoyez le message de l'étape 4, puis sur `mx3` :
`grep -r X-Original-To /home/erin/Maildir/new/`.
"""))
            + instructor(
                _with_answers(tr("""
**Réponses.** {newaliases} ; `{original_to}` (l'adresse complète, extension comprise).
"""), q5_answers)
            ),
            cheat_answers={"final": q5_answers, "part5": q5_answers},
        )
        self.add_grade_element(
            title=no_tr("alias"), max_grade=3, grade_part=part5,
            grade=int("erin" in alias_targets and "frank" in alias_targets)
            + 2 * int(bool(delivered(mx3_mail, "c_alias", "erin"))),
            description=tr("l'alias {alias} est compilé et un message qui lui est adressé arrive chez erin").format(alias=alias),
        )
        self.add_grade_element(
            title=no_tr("postmaster"), max_grade=1, grade_part=part5,
            grade=int(bool(delivered(mx3_mail, "c_postmaster", "erin"))),
            description=tr("le courrier de postmaster arrive chez erin"),
        )
        self.add_grade_element(
            title=no_tr("forward"), max_grade=2, grade_part=part5,
            grade=2 * int(bool(delivered(mx2_mail, "c_fwd", "dave"))),
            description=tr("un message pour frank est redirigé vers dave@beta.tp"),
        )
        self.add_grade_element(
            title=no_tr("plus_addressing"), max_grade=3, grade_part=part5,
            grade=int(mx3.get("recipient_delimiter", "").strip() == "+") + 2 * int(bool(plus_msgs)),
            description=tr("recipient_delimiter = + ; un message pour erin+news@gamma.tp arrive chez erin"),
        )
        self.add_grade_element(
            title=no_tr("aliases_questions_typed"), max_grade=0.5, grade_part=part5,
            grade=0.5 * int(_norm(q5.get("original_to")) == PLUS_ADDRESS), description=tr("X-Original-To"),
        )
        self.add_grade_element(
            title=no_tr("aliases_questions"), max_grade=0.5, grade_part=part5,
            grade=0.5 * int("aliases.db" in _norm(q5.get("newaliases"))),
            scope=CHOICE_SCOPE, description=tr("rôle de newaliases"),
        )

        # =====================================================================
        # Partie 6 — File d'attente et rapports d'erreur (mx3)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — File d'attente et rapports d'erreur"))
        q6_answers = {
            "reason": "le serveur MX de delta.tp refuse la connexion",
            "command": "postqueue -p",
            "fate": "Postfix réessaie périodiquement, puis renvoie un rapport d'échec à l'expéditeur",
            "bounce_code": "550",
            "bounce_sender": "MAILER-DAEMON",
        }
        q6 = self.question_form(
            section=self.section(0),
            title=tr("File d'attente et rapports d'erreur sur mx3"),
            hash="44ce38ce00ce803c",
            description=tr("""
Sur `mx3` (section @@ref:queue@@ de l'onglet Informations), envoyez depuis le serveur lui-même
(`swaks --server 127.0.0.1 ...`, ou `mail`) :

1. un message de `erin@gamma.tp` à `x@delta.tp` : le domaine existe (`dig MX delta.tp`) mais son
   serveur ne répond pas. Observez le journal, puis `postqueue -p` ; **laissez ce message dans la
   file** (il est évalué) ;
2. un message de `erin@gamma.tp` à `inconnu@beta.tp` (compte inexistant) : regardez ce que `mx2`
   répond à `mx3` dans le journal de `mx3`, puis ce qu'Erin reçoit dans sa boîte quelques secondes plus
   tard (`/home/erin/Maildir/new/`) ;
3. affichez le message différé avec `postcat -q`, forcez une nouvelle tentative avec `postqueue -f`.
""")
            + hint(tr("""
**Indice 1.** Le sort d'un message que Postfix ne peut pas remettre et les commandes de la file sont dans la section
@@ref:queue@@ ; les options de `swaks`, à la fin de la section @@ref:smtp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Donnez l'expéditeur, avec `--from` pour `swaks` ou `-r` pour `mail` : sinon le message part au nom de
  `root@mx3`, et Erin ne reçoit rien.
- Envoyez depuis `mx3` lui-même : à une autre machine, il répond `Relay access denied` pour ces deux
  domaines.
- Comparez dans `/var/log/mail.log` les deux lignes `status=` et la raison entre parenthèses : l'une des
  erreurs est temporaire, l'autre définitive.
- N'effacez pas la file (`postsuper -d`) après vos essais.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx3` :

```
swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp
swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp
```

et quelques secondes plus tard :

```
grep status= /var/log/mail.log
cat /home/erin/Maildir/new/*
```

L'identifiant à donner à `postcat -q` est au début de la ligne du message différé.
"""), level=3)
            + instructor(
                tr("""
**Solution.** Sur `mx3` : `swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp` (journal :
`status=deferred (connect to mail.delta.tp[{dns1}]:25: Connection refused)`, le message reste dans
`postqueue -p` avec cette raison) et `swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp`
(journal : `status=bounced (host mx2.beta.tp said: 550 5.1.1 <inconnu@beta.tp>: Recipient address
rejected: User unknown in local recipient table)` ; Erin reçoit *Undelivered Mail Returned to Sender*
de `MAILER-DAEMON@gamma.tp`).

- Évaluation : `postqueue -j` de `mx3` doit contenir un message différé pour `delta.tp` avec la raison
  `Connection refused` ; la boîte d'`erin` doit contenir un rapport de non-remise (`multipart/report`)
  pour un destinataire de `beta.tp` avec un statut `5.x.x`.
""").format(dns1=ip("dns1"))
            )
            + tr("""
**Questions.**

- pourquoi le message pour `x@delta.tp` reste-t-il dans la file ?
  @@{reason:>le serveur MX de delta.tp refuse la connexion|le domaine delta.tp n'existe pas dans le DNS|l'utilisateur x est inconnu|mx3 n'a pas le droit de relayer}@@
- la commande qui affiche la file d'attente : @@{command:[a-zA-Z0-9 -]+}@@
- que devient ce message ?
  @@{fate:>Postfix réessaie périodiquement, puis renvoie un rapport d'échec à l'expéditeur|il est supprimé dès la première erreur|il est remis à l'administrateur (postmaster)|il attend indéfiniment}@@
- le message pour `inconnu@beta.tp` : code de réponse de `mx2` au `RCPT TO` : @@{bounce_code:[0-9]+}@@ ;
  expéditeur du rapport reçu par Erin : @@{bounce_sender:[A-Za-z@.-]+}@@
""")
            + hint(tr("""
**Indice 1.**

- La raison est entre parenthèses après `status=`, sur la ligne de `x@delta.tp` du journal de `mx3`.
- La commande est dans le second tableau de la section @@ref:queue@@ ; ce que devient le message, dans le
  paragraphe entre les deux tableaux.
- Le code est le premier nombre après `said:`, sur la ligne de `inconnu@beta.tp` du journal ; l'expéditeur
  du rapport est dans son en-tête `From:` (la partie avant `@` suffit).
"""))
            + instructor(
                _with_answers(tr("""
**Réponses.** {reason} (`Connection refused`, erreur temporaire) ; `{command}` (ou `mailq`,
`postqueue -j`) ; {fate} (`maximal_queue_lifetime`, 5 jours par défaut) ; `{bounce_code}` (`5.1.1 User
unknown`) ; rapport envoyé par `{bounce_sender}`.
"""), q6_answers)
            ),
            cheat_answers={"final": q6_answers, "part6": q6_answers},
        )
        self.add_grade_element(
            title=no_tr("deferred"), max_grade=3, grade_part=part6,
            grade=2 * int(bool(deferred))
            + int(any("refused" in reason.lower() for e in deferred for _, reason in e.recipients)),
            description=tr("un message pour delta.tp attend dans la file différée de mx3 (connexion refusée)"),
        )
        self.add_grade_element(
            title=no_tr("bounce"), max_grade=2, grade_part=part6,
            grade=2 * int(bounce_ok),
            description=tr("erin a reçu le rapport de non-remise pour inconnu@beta.tp"),
        )
        self.add_grade_element(
            title=no_tr("queue_questions_typed"), max_grade=1.5, grade_part=part6,
            grade=0.5 * int(_norm(q6.get("command")).replace(" ", "") in ("postqueue-p", "mailq", "postqueue-j"))
            + 0.5 * int(_int(q6.get("bounce_code")) == 550)
            + 0.5 * int("mailer-daemon" in _norm(q6.get("bounce_sender"))),
            description=tr("file d'attente : commande ; code 550 et expéditeur MAILER-DAEMON"),
        )
        self.add_grade_element(
            title=no_tr("queue_questions"), max_grade=1.5, grade_part=part6,
            grade=int("refuse" in _norm(q6.get("reason"))) + 0.5 * int("réessaie" in _norm(q6.get("fate"))),
            scope=CHOICE_SCOPE, description=tr("file d'attente : raison, devenir du message"),
        )

        # =====================================================================
        # Partie 7 — Dovecot (mx1)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Lire les boîtes avec IMAP : Dovecot sur mx1"))
        q7_answers = {
            "port_imaps": "993",
            "storage": "/home/alice/Maildir",
            "cleartext": "NO [PRIVACYREQUIRED] Cleartext authentication disallowed",
        }
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Lire les boîtes avec IMAP : Dovecot sur mx1"),
            hash="2f53dc4257385d2c",
            description=tr("""
Dovecot est installé sur `mx1` mais arrêté (section @@ref:imap@@ de l'onglet Informations) :

1. configurez-le (`/etc/dovecot/local.conf`, ou les fichiers de `conf.d/`) : écoute sur le réseau
   (`listen = *`), boîtes au format **Maildir** dans le répertoire personnel, le même que Postfix
   (`mail_driver`, `mail_path` et `mail_inbox_path`) ; les comptes Unix et le TLS de Debian
   (`STARTTLS` avec le certificat auto-signé) conviennent tels quels ;
2. lancez Dovecot (`systemctl restart dovecot`), vérifiez `doveconf -n`, `ss -tlnp`,
   `doveadm auth test alice` et `doveadm mailbox path -u alice INBOX` ;
3. depuis `pc1`, essayez `nc mx1.alpha.tp 143` puis `a LOGIN alice ...` : observez la réponse ; dialoguez
   ensuite en TLS avec `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` (`a LOGIN alice ...`,
   `b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT`), puis avec `mutt -f imap://alice@mx1.alpha.tp/`
   (`set ssl_starttls = yes` dans `~/.muttrc`) ;
4. sur `mx1`, observez ce que Dovecot a changé dans `/home/alice/Maildir/` (dossiers `new/` et
   `cur/`, fichiers `dovecot*`).
""")
            + hint(tr("""
**Indice 1.** Les réglages à écrire, le fichier `local.conf` et les commandes de vérification sont dans la section
@@ref:imap@@ ; `dovecot.conf` n'est pas à modifier.
"""))
            + hint(tr("""
**Indice 2.**

- Quatre lignes suffisent. Les comptes et le TLS de Debian conviennent : n'ajoutez ni `passdb` ni `ssl`.
- Dovecot ne démarre pas : `journalctl -u dovecot -n 20` nomme le fichier et la ligne en cause.
  `Unknown setting` : un nom de la version 2.3, trouvé dans une documentation plus ancienne.
- `doveadm mailbox path -u alice INBOX` qui donne un chemin de `/var/mail` : `mail_inbox_path` manque, et
  Alice verrait une boîte vide.
- `ss -tlnp` ne montre pas le port 143 : Dovecot est encore arrêté. `systemctl restart dovecot`, la
  première fois comme après chaque changement.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx1`, dans `/etc/dovecot/local.conf` :

```
{dovecot}
```

puis :

```
systemctl restart dovecot
doveadm mailbox path -u alice INBOX
```
""").format(dovecot=ns._dovecot_maildir().strip()), level=3)
            + instructor(
                tr("""
**Solution.** Sur `mx1`, `/etc/dovecot/local.conf` :

```
{dovecot}
```

puis `systemctl restart dovecot`. `mail_path` et `mail_inbox_path` désignent le `home_mailbox =
Maildir/` de Postfix (sans `mail_inbox_path`, la configuration Debian place `INBOX` dans
`/var/mail/alice`) ; les comptes Unix passent par `passdb pam {{ }}` (configuration Debian).

- Évaluation : `doveconf` (`mail_driver`, `mail_path`, `mail_inbox_path`), port 143 en écoute, puis `h1`
  se connecte (port 143, `STARTTLS`) avec le compte `alice` et cherche un message de test que
  l'évaluation a écrit directement dans `/home/alice/Maildir/new` (Postfix n'y est pour rien).
""").format(dovecot=ns._dovecot_maildir().strip())
            )
            + tr("""
**Questions.**

- port d'IMAP en TLS implicite : @@{port_imaps:[0-9]+}@@
- où sont stockés les messages d'Alice sur `mx1` ?
  @@{storage:>/home/alice/Maildir|/var/mail/alice|/var/spool/postfix/alice|/etc/dovecot/alice}@@
- ce que répond Dovecot à `a LOGIN alice ...` sans TLS :
  @@{cleartext:>NO [PRIVACYREQUIRED] Cleartext authentication disallowed|OK Logged in|BAD Error in IMAP command|NO [AUTHENTICATIONFAILED] Authentication failed}@@
""")
            + hint(tr("""
**Indice 1.**

- Le port est dans le tableau de la section @@ref:actors@@ ; `ss -tlnp` sur `mx1` montre ceux de Dovecot.
- L'emplacement est ce qu'affiche `doveadm mailbox path -u alice INBOX`, une fois Dovecot configuré.
- Pour la réponse à `LOGIN`, faites l'essai de l'étape 3 avec `nc` depuis `pc1`, et lisez la ligne qui
  commence par l'étiquette `a`.
"""))
            + instructor(
                tr("""
**Réponses.** `{port_imaps}` ; les messages sont dans `{storage}` (un fichier par message dans `new/`
puis `cur/`) ; `{cleartext}` (`auth_allow_cleartext = no` par défaut : un mot de passe ne circule
qu'en TLS).
""").format(**q7_answers)
            ),
            cheat_answers={"final": q7_answers, "part7": q7_answers},
        )
        self.add_grade_element(
            title=no_tr("dovecot_listening"), max_grade=1, grade_part=part7,
            grade=int(143 in dovecot_ports), description=tr("Dovecot écoute sur le port 143 de mx1"),
        )
        self.add_grade_element(
            title=no_tr("dovecot_maildir"), max_grade=2, grade_part=part7,
            grade=2 * int(dovecot1_maildir),
            description=tr("boîtes Maildir : mail_driver, mail_path, mail_inbox_path"),
        )
        self.add_grade_element(
            title=no_tr("imap_login"), max_grade=2, grade_part=part7,
            grade=2 * int(imap_alice.logged_in and dovecot1_maildir),
            description=tr("connexion IMAP d'alice acceptée (STARTTLS)"),
        )
        self.add_grade_element(
            title=no_tr("imap_message"), max_grade=2, grade_part=part7,
            grade=2 * int((imap_alice.count or 0) >= 1),
            description=tr("le message de test est visible par IMAP dans la boîte d'alice"),
        )
        self.add_grade_element(
            title=no_tr("imap_questions_typed"), max_grade=0.5, grade_part=part7,
            grade=0.5 * int(_int(q7.get("port_imaps")) == 993), description=tr("port d'IMAPS"),
        )
        self.add_grade_element(
            title=no_tr("imap_questions"), max_grade=0.5, grade_part=part7,
            grade=0.25 * int(_norm(q7.get("storage")) == "/home/alice/maildir")
            + 0.25 * int("privacyrequired" in _norm(q7.get("cleartext"))),
            scope=CHOICE_SCOPE, description=tr("emplacement des boîtes ; LOGIN sans TLS"),
        )

        # =====================================================================
        # Bonus — Dépannage (mx4)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Dépanner le serveur de zeta.tp"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : dépanner le serveur de zeta.tp"),
            hash="ba1565efe3ca8316",
            description=tr("""
Le serveur `mx4` de **`zeta.tp`** a été mal remonté après une migration. Les utilisateurs se
plaignent : `zoe@zeta.tp` ne reçoit plus rien, l'adresse `contact@zeta.tp` est « inconnue », le serveur
relaie le courrier de n'importe qui (il est déjà sur une liste noire !) et personne ne peut plus lire
sa boîte en IMAP. Le compte `zoe` et l'enregistrement MX de `zeta.tp` sont corrects.

Trouvez et corrigez les **quatre** pannes, sans réinstaller : la méthode et les erreurs courantes de la
section @@ref:diagnostic@@ de l'onglet Informations vous guident (journaux, `postconf -n`, `doveconf -n`,
`swaks` depuis `pc2`, `postalias -q`).
""")
            + hint(tr("""
**Indice 1.** La méthode en six étapes et le tableau des erreurs courantes sont dans la section @@ref:diagnostic@@ ; les
paramètres en cause, dans les sections @@ref:postfix@@, @@ref:relay@@, @@ref:aliases@@ et @@ref:imap@@.
"""))
            + hint(tr("""
**Indice 2.** Traitez les quatre plaintes séparément, avec `swaks --server mx4.zeta.tp --from bob@beta.tp --to …` sur
`pc2` :

- `zoe@zeta.tp` : `mx4` accepte le message, puis son journal dit `mail for zeta.tp loops back to myself`.
  Comparez `postconf mydestination` avec celui de `mx3`, qui fonctionne.
- `contact@zeta.tp` : comparez la fin de `/etc/aliases` à ce qu'affiche `postalias -q contact
  hash:/etc/aliases`.
- `dave@beta.tp` : `mx4` doit répondre `Relay access denied` à `pc2`. Regardez quels clients désigne
  `postconf mynetworks`.
- L'IMAP : `systemctl status dovecot`, puis `journalctl -u dovecot -n 20`, qui nomme le fichier et la ligne.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `mx4`, pour Postfix et les alias :

```
{postconf}
newaliases
systemctl restart postfix
```

Remplacez tout le contenu de `/etc/dovecot/local.conf` par :

```
{dovecot}
```

puis `systemctl restart dovecot`.
""").format(postconf=ns._postconf_e({k: ns._mx4_main_cf(fixed=True)[k] for k in ("mydestination",
                  "mynetworks")}).replace("' '", "' \\\n    '"), dovecot=ns._dovecot_maildir().strip()), level=3)
            + instructor(
                tr("""
**Solution.** Sur `mx4` :

1. `mydestination` ne contient pas `zeta.tp` : le serveur se croit relais pour son propre domaine
   (`mail for zeta.tp loops back to myself`) → `postconf -e 'mydestination = $myhostname, $mydomain,
   localhost'` ;
2. `/etc/aliases` contient `contact: zoe`, mais la table n'a pas été recompilée → `newaliases` ;
3. `mynetworks = 0.0.0.0/0` fait un relais ouvert → `postconf -e 'mynetworks = 127.0.0.0/8'` ;
4. Dovecot refuse de démarrer (`Unknown setting: mail_location`, réglage de la version 2.3) → dans
   `/etc/dovecot/local.conf`, remplacer la ligne par `mail_driver = maildir`, `mail_path = ~/Maildir`,
   `mail_inbox_path = ~/Maildir`, puis `systemctl restart dovecot`.

Puis `systemctl restart postfix`.

- Évaluation (1,5 point par panne) : `h2` écrit à `zoe@zeta.tp` (doit arriver dans sa boîte) ;
  `postalias -q contact` doit donner `zoe` ; `h2` tente de relayer vers `sonde@beta.tp` (doit être
  refusé, le serveur répondant) ; `h2` se connecte en IMAP (`STARTTLS`) avec le compte `zoe` et doit voir
  un message de test écrit dans sa boîte.
""")
            ),
        )
        self.add_grade_element(
            title=no_tr("fix_destination"), max_grade=1.5, grade_part=bonus, bonus=True,
            grade=1.5 * int(bool(delivered(mx4_mail, "z_in", ZETA_USER))),
            description=tr("un message pour zoe@zeta.tp est rangé dans sa boîte"),
        )
        self.add_grade_element(
            title=no_tr("fix_aliases"), max_grade=1.5, grade_part=bonus, bonus=True,
            grade=1.5 * int(_norm(zeta_alias_out) == ZETA_USER),
            description=tr("la table des alias de mx4 connaît contact"),
        )
        self.add_grade_element(
            title=no_tr("fix_open_relay"), max_grade=1.5, grade_part=bonus, bonus=True,
            grade=1.5 * int(z_relay.code(z_relay.banner) == 220 and not z_relay.accepted(sonde)),
            description=tr("mx4 n'est plus un relais ouvert"),
        )
        self.add_grade_element(
            title=no_tr("fix_dovecot"), max_grade=1.5, grade_part=bonus, bonus=True,
            grade=1.5 * int(imap_zoe.logged_in and (imap_zoe.count or 0) >= 1),
            description=tr("Dovecot démarre et zoe lit sa boîte en IMAP"),
        )


# ---------------------------------------------------------------------------
# English translations: texts are French (``tr()``) with their English here, identifiers English
# ---------------------------------------------------------------------------

_TRANSLATIONS = {
    "en": {
        "Solution de la partie 1 seule : le message tapé à la main (rejoué par swaks depuis pc1)": "Solution of part 1 alone: the hand-typed message (replayed by swaks from pc1)",
        "Solution de la partie 2 seule : l'enregistrement MX de alpha.tp sur dns1": "Solution of part 2 alone: the MX record of alpha.tp on dns1",
        "Solution de la partie 3 seule : Postfix sur mx1": "Solution of part 3 alone: Postfix on mx1",
        "Solution de la partie 4 seule : pc1 relayé par smtp.isp.tp": "Solution of part 4 alone: pc1 relayed by smtp.isp.tp",
        "Solution de la partie 5 seule : alias, .forward et adresses étendues sur mx3": "Solution of part 5 alone: aliases, .forward and extended addresses on mx3",
        "Solution de la partie 6 seule : un message différé et un rebond depuis mx3": "Solution of part 6 alone: a deferred message and a bounce from mx3",
        "Solution de la partie 7 seule : Dovecot sur mx1": "Solution of part 7 alone: Dovecot on mx1",
        "Solution du bonus seul : mx4 réparé": "Solution of the bonus alone: mx4 repaired",
        "Solution de référence de tout le TP, bonus compris": "Reference solution of the whole lab, bonus included",
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution (bonus compris) sur
  `dns1`, `mx1`, `pc1`, `mx3` et `mx4`, rejoue les envois demandés aux étudiants (le message de la
  partie 1 depuis `pc1`, le message différé et le rebond de la partie 6 depuis `mx3`) et remplit les
  formulaires. Attendre une dizaine de secondes avant une évaluation (le rebond revient de `mx2`). Les
  états `part1` à `part7` et `bonus` appliquent la solution d'une seule partie : chacune doit rapporter
  ses points, et seulement les siens.
- L'évaluation est comportementale : les machines cachées `h1` (sur `lan1`) et `h2` (sur `wan`)
  dialoguent avec `mx1`, `mx3` et `mx4` (port 25) et avec Dovecot (port 143, `STARTTLS`) ; un message
  de `root` est déposé sur `pc1` avec `sendmail` ; ce qui doit arriver est lu dans les boîtes Maildir de
  `mx1`, `mx2` (boîte cachée `sonde@beta.tp` pour le courrier relayé, `dave` pour la redirection),
  `mx3` et `mx4`, puis effacé. Les messages lus en IMAP sont écrits directement dans les Maildir :
  Dovecot est évalué sans dépendre de Postfix.
- Sont lus en plus : `postconf -x`, `postqueue -j` de `mx3`, `postalias -q`, `doveconf`, les ports en
  écoute, le mode de `/etc/postfix/sasl_passwd` sur `pc1` et l'enregistrement MX sur `dns1`.
- La forme des fichiers est libre (`local.conf` de Dovecot ou `conf.d/`, `postconf -e` ou éditeur) :
  seuls les paramètres effectifs comptent.
- Le domaine `delta.tp` a un MX qui refuse les connexions (c'est `dns1`, sans port 25) : les messages
  pour lui restent différés.
""": """
**For the instructor.** Every question ends with its solution, computed for the addresses of this
project.

- The `final` state (the *Apply Configuration* tab) applies the whole solution (bonus included) on
  `dns1`, `mx1`, `pc1`, `mx3` and `mx4`, replays the sends asked of the students (the message of part 1
  from `pc1`, the deferred message and the bounce of part 6 from `mx3`) and fills the forms. Wait about
  ten seconds before an evaluation (the bounce comes back from `mx2`). The states `part1` to `part7` and
  `bonus` apply the solution of a single part: each must give its points, and only its own.
- The evaluation is behavioural: the hidden machines `h1` (on `lan1`) and `h2` (on `wan`) talk to
  `mx1`, `mx3` and `mx4` (port 25) and to Dovecot (port 143, `STARTTLS`); a message from `root` is handed
  to `sendmail` on `pc1`; what must arrive is read in the Maildir mailboxes of `mx1`, `mx2` (hidden
  mailbox `sonde@beta.tp` for relayed mail, `dave` for the forwarding), `mx3` and `mx4`, then removed.
  The messages read over IMAP are written straight into the Maildirs: Dovecot is graded without
  depending on Postfix.
- Also read: `postconf -x`, `postqueue -j` of `mx3`, `postalias -q`, `doveconf`, the listening ports,
  the mode of `/etc/postfix/sasl_passwd` on `pc1` and the MX record on `dns1`.
- The form of the files is free (Dovecot's `local.conf` or `conf.d/`, `postconf -e` or an editor):
  only the effective parameters count.
- The domain `delta.tp` has an MX that refuses connections (it is `dns1`, without port 25): the
  messages for it stay deferred.
""",
        """
**Solution.** Sur `pc1`, `nc -C mx2.beta.tp 25` puis :

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: partie 1

{secret}
.
QUIT
```

Réponses : `220` à la connexion, `250` à chaque commande, `354` après `DATA`, `250 2.0.0 Ok: queued
as ...` après le point final, `221` après `QUIT`. `RCPT TO:<inconnu@beta.tp>` donne `550 5.1.1
Recipient address rejected: User unknown in local recipient table` ; `RCPT TO:<bob@alpha.tp>` donne
`454 4.7.1 Relay access denied` (`pc1` n'est pas dans `mynetworks` de `mx2`).

- Évaluation : un message contenant la phrase dans la boîte de `bob` sur `mx2`, dont le premier
  `Received:` vient de `{pc1}` (`pc1`) ; s'il est passé par un autre serveur, la moitié des points.
""": """
**Solution.** On `pc1`, `nc -C mx2.beta.tp 25` then:

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: partie 1

{secret}
.
QUIT
```

Replies: `220` on connection, `250` to each command, `354` after `DATA`, `250 2.0.0 Ok: queued
as ...` after the final dot, `221` after `QUIT`. `RCPT TO:<inconnu@beta.tp>` gives `550 5.1.1
Recipient address rejected: User unknown in local recipient table`; `RCPT TO:<bob@alpha.tp>` gives
`454 4.7.1 Relay access denied` (`pc1` is not in `mynetworks` of `mx2`).

- Evaluation: a message containing the sentence in `bob`'s mailbox on `mx2`, whose first `Received:`
  comes from `{pc1}` (`pc1`); if it went through another server, half the points.
""",
        """
**Réponses.** `{code_banner}` (bannière), `{code_data}` (après DATA), `{code_end}` (message accepté),
`{code_quit}` (QUIT) ; le routage suit {routing} ; `Return-Path:` reprend `{return_path}` ;
ports `{port_smtp}`, `{port_submission}`, `{port_imap}`, `{port_imaps}`.
""": """
**Answers.** `{code_banner}` (banner), `{code_data}` (after DATA), `{code_end}` (message accepted),
`{code_quit}` (QUIT); the routing follows {routing}; `Return-Path:` repeats `{return_path}`;
ports `{port_smtp}`, `{port_submission}`, `{port_imap}`, `{port_imaps}`.
""",
        """
**Solution.** Sur `dns1`, à la fin de `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
{record}
```

puis `unbound-control reload` ; `dig +short MX alpha.tp` doit répondre `10 mx1.alpha.tp.`.

- Évaluation : `dig MX alpha.tp` sur `dns1` doit désigner `mx1.alpha.tp`.
""": """
**Solution.** On `dns1`, at the end of `/etc/unbound/unbound.conf.d/alpha-tp.conf`:

```
{record}
```

then `unbound-control reload`; `dig +short MX alpha.tp` must answer `10 mx1.alpha.tp.`.

- Evaluation: `dig MX alpha.tp` on `dns1` must name `mx1.alpha.tp`.
""",
        """
**Réponses.** `{ptr_mx2}` ; {priority} ; {mx_target} ; {no_mx}.
""": """
**Answers.** `{ptr_mx2}`; {priority}; {mx_target}; {no_mx}.
""",
        """
**Solution.** Sur `mx1` :

```
{postconf}
systemctl restart postfix
```

- Évaluation : `h2` (wan) envoie un message à `alice@alpha.tp` sur `mx1` (il doit arriver dans
  `/home/alice/Maildir`), et un message à `sonde@beta.tp` que `mx1` doit refuser (`RCPT` ≠ 250) ;
  `h1` (lan1) envoie un message à `sonde@beta.tp` que `mx1` doit relayer jusqu'à `mx2`.
- `myorigin` est accepté sous la forme `alpha.tp`, `$mydomain` ou `/etc/mailname` contenant
  `alpha.tp` ; `mynetworks` doit contenir `{lan1}`.
""": """
**Solution.** On `mx1`:

```
{postconf}
systemctl restart postfix
```

- Evaluation: `h2` (wan) sends a message to `alice@alpha.tp` on `mx1` (it must reach
  `/home/alice/Maildir`), and a message to `sonde@beta.tp` that `mx1` must refuse (`RCPT` ≠ 250);
  `h1` (lan1) sends a message to `sonde@beta.tp` that `mx1` must relay to `mx2`.
- `myorigin` is accepted as `alpha.tp`, `$mydomain` or `/etc/mailname` holding `alpha.tp`;
  `mynetworks` must contain `{lan1}`.
""",
        """
**Solution.** Sur `pc1` :

```
echo alpha.tp > /etc/mailname
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
{postconf}
systemctl restart postfix
```

Chez Bob : `Return-Path: <noreply@alpha.tp>`, `From: root <noreply@alpha.tp>` et `Received: from
pc1.alpha.tp (... [{pc1}]) by smtp.isp.tp (Postfix) with ESMTPSA`. Sans `smtp_generic_maps`, le relais
accepte encore `root@alpha.tp` ; avec un mauvais `myorigin` (`root@localhost.localdomain`), il refuse
(`553 5.7.1 Sender address rejected: not owned by user alpha`).

- Évaluation : `postconf` de `pc1` (`relayhost` vers `smtp.isp.tp` port 587, `smtp_sasl_auth_enable`,
  `smtp_sasl_password_maps`, `smtp_tls_security_level`, `inet_interfaces`, `mydestination`), le mode de
  `/etc/postfix/sasl_passwd` et de son `.db` (600, `root`), puis un message de `root` déposé avec
  `sendmail` pour `sonde@beta.tp` : il doit arriver sur `mx2` avec un `Received:` de `pc1` par
  `smtp.isp.tp` en `ESMTPSA`, et l'expéditeur `noreply@alpha.tp` (`Return-Path:` et `From:`).
""": """
**Solution.** On `pc1`:

```
echo alpha.tp > /etc/mailname
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
{postconf}
systemctl restart postfix
```

At Bob's: `Return-Path: <noreply@alpha.tp>`, `From: root <noreply@alpha.tp>` and `Received: from
pc1.alpha.tp (... [{pc1}]) by smtp.isp.tp (Postfix) with ESMTPSA`. Without `smtp_generic_maps`, the
relay still accepts `root@alpha.tp`; with a wrong `myorigin` (`root@localhost.localdomain`), it refuses
(`553 5.7.1 Sender address rejected: not owned by user alpha`).

- Evaluation: `postconf` of `pc1` (`relayhost` to `smtp.isp.tp` port 587, `smtp_sasl_auth_enable`,
  `smtp_sasl_password_maps`, `smtp_tls_security_level`, `inet_interfaces`, `mydestination`), the mode of
  `/etc/postfix/sasl_passwd` and of its `.db` (600, `root`), then a message from `root` handed to
  `sendmail` for `sonde@beta.tp`: it must reach `mx2` with a `Received:` from `pc1` by `smtp.isp.tp` in
  `ESMTPSA`, and the sender `noreply@alpha.tp` (`Return-Path:` and `From:`).
""",
        """
**Réponses.** `{starttls_code}` (`5.7.0 Must issue a STARTTLS command first`) ; {why_relay}.
""": """
**Answers.** `{starttls_code}` (`5.7.0 Must issue a STARTTLS command first`); {why_relay}.
""",
        """
**Solution.** Sur `mx3`, dans `/etc/aliases` :

```
{aliases}
```

puis `newaliases`. Redirection : `echo dave@beta.tp > /home/frank/.forward` et `chown frank:
/home/frank/.forward`. Adresses étendues : `postconf -e 'recipient_delimiter = +'` et `systemctl reload
postfix`.

- Évaluation : `postalias -q {alias} hash:/etc/aliases` doit donner `erin` et `frank` ; `h2` écrit à
  `{alias}@gamma.tp` (doit arriver chez `erin`), à `postmaster@gamma.tp` (chez `erin`), à
  `frank@gamma.tp` (doit arriver chez `dave` sur `mx2`) et à `erin+news@gamma.tp` (chez `erin`) ;
  `recipient_delimiter` doit valoir `+`.
""": """
**Solution.** On `mx3`, in `/etc/aliases`:

```
{aliases}
```

then `newaliases`. Forwarding: `echo dave@beta.tp > /home/frank/.forward` and `chown frank:
/home/frank/.forward`. Extended addresses: `postconf -e 'recipient_delimiter = +'` and `systemctl reload
postfix`.

- Evaluation: `postalias -q {alias} hash:/etc/aliases` must give `erin` and `frank`; `h2` writes to
  `{alias}@gamma.tp` (must reach `erin`), to `postmaster@gamma.tp` (at `erin`'s), to `frank@gamma.tp`
  (must reach `dave` on `mx2`) and to `erin+news@gamma.tp` (at `erin`'s); `recipient_delimiter` must be
  `+`.
""",
        """
**Réponses.** {newaliases} ; `{original_to}` (l'adresse complète, extension comprise).
""": """
**Answers.** {newaliases}; `{original_to}` (the full address, extension included).
""",
        """
**Solution.** Sur `mx3` : `swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp` (journal :
`status=deferred (connect to mail.delta.tp[{dns1}]:25: Connection refused)`, le message reste dans
`postqueue -p` avec cette raison) et `swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp`
(journal : `status=bounced (host mx2.beta.tp said: 550 5.1.1 <inconnu@beta.tp>: Recipient address
rejected: User unknown in local recipient table)` ; Erin reçoit *Undelivered Mail Returned to Sender*
de `MAILER-DAEMON@gamma.tp`).

- Évaluation : `postqueue -j` de `mx3` doit contenir un message différé pour `delta.tp` avec la raison
  `Connection refused` ; la boîte d'`erin` doit contenir un rapport de non-remise (`multipart/report`)
  pour un destinataire de `beta.tp` avec un statut `5.x.x`.
""": """
**Solution.** On `mx3`: `swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp` (log:
`status=deferred (connect to mail.delta.tp[{dns1}]:25: Connection refused)`, the message stays in
`postqueue -p` with that reason) and `swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp`
(log: `status=bounced (host mx2.beta.tp said: 550 5.1.1 <inconnu@beta.tp>: Recipient address
rejected: User unknown in local recipient table)`; Erin receives *Undelivered Mail Returned to Sender*
from `MAILER-DAEMON@gamma.tp`).

- Evaluation: `postqueue -j` of `mx3` must hold a deferred message for `delta.tp` with the reason
  `Connection refused`; `erin`'s mailbox must hold a non-delivery report (`multipart/report`) for a
  recipient of `beta.tp` with a `5.x.x` status.
""",
        """
**Réponses.** {reason} (`Connection refused`, erreur temporaire) ; `{command}` (ou `mailq`,
`postqueue -j`) ; {fate} (`maximal_queue_lifetime`, 5 jours par défaut) ; `{bounce_code}` (`5.1.1 User
unknown`) ; rapport envoyé par `{bounce_sender}`.
""": """
**Answers.** {reason} (`Connection refused`, a temporary error); `{command}` (or `mailq`,
`postqueue -j`); {fate} (`maximal_queue_lifetime`, 5 days by default); `{bounce_code}` (`5.1.1 User
unknown`); report sent by `{bounce_sender}`.
""",
        """
**Solution.** Sur `mx1`, `/etc/dovecot/local.conf` :

```
{dovecot}
```

puis `systemctl restart dovecot`. `mail_path` et `mail_inbox_path` désignent le `home_mailbox =
Maildir/` de Postfix (sans `mail_inbox_path`, la configuration Debian place `INBOX` dans
`/var/mail/alice`) ; les comptes Unix passent par `passdb pam {{ }}` (configuration Debian).

- Évaluation : `doveconf` (`mail_driver`, `mail_path`, `mail_inbox_path`), port 143 en écoute, puis `h1`
  se connecte (port 143, `STARTTLS`) avec le compte `alice` et cherche un message de test que
  l'évaluation a écrit directement dans `/home/alice/Maildir/new` (Postfix n'y est pour rien).
""": """
**Solution.** On `mx1`, `/etc/dovecot/local.conf`:

```
{dovecot}
```

then `systemctl restart dovecot`. `mail_path` and `mail_inbox_path` name Postfix's `home_mailbox =
Maildir/` (without `mail_inbox_path`, Debian's configuration puts `INBOX` in `/var/mail/alice`); the Unix
accounts go through `passdb pam {{ }}` (Debian's configuration).

- Evaluation: `doveconf` (`mail_driver`, `mail_path`, `mail_inbox_path`), port 143 listening, then `h1`
  connects (port 143, `STARTTLS`) with the account `alice` and looks for a test message that the
  evaluation wrote straight into `/home/alice/Maildir/new` (Postfix plays no part in it).
""",
        """
**Réponses.** `{port_imaps}` ; les messages sont dans `{storage}` (un fichier par message dans `new/`
puis `cur/`) ; `{cleartext}` (`auth_allow_cleartext = no` par défaut : un mot de passe ne circule
qu'en TLS).
""": """
**Answers.** `{port_imaps}`; the messages are in `{storage}` (one file per message in `new/` then
`cur/`); `{cleartext}` (`auth_allow_cleartext = no` by default: a password only travels over TLS).
""",
        """
**Solution.** Sur `mx4` :

1. `mydestination` ne contient pas `zeta.tp` : le serveur se croit relais pour son propre domaine
   (`mail for zeta.tp loops back to myself`) → `postconf -e 'mydestination = $myhostname, $mydomain,
   localhost'` ;
2. `/etc/aliases` contient `contact: zoe`, mais la table n'a pas été recompilée → `newaliases` ;
3. `mynetworks = 0.0.0.0/0` fait un relais ouvert → `postconf -e 'mynetworks = 127.0.0.0/8'` ;
4. Dovecot refuse de démarrer (`Unknown setting: mail_location`, réglage de la version 2.3) → dans
   `/etc/dovecot/local.conf`, remplacer la ligne par `mail_driver = maildir`, `mail_path = ~/Maildir`,
   `mail_inbox_path = ~/Maildir`, puis `systemctl restart dovecot`.

Puis `systemctl restart postfix`.

- Évaluation (1,5 point par panne) : `h2` écrit à `zoe@zeta.tp` (doit arriver dans sa boîte) ;
  `postalias -q contact` doit donner `zoe` ; `h2` tente de relayer vers `sonde@beta.tp` (doit être
  refusé, le serveur répondant) ; `h2` se connecte en IMAP (`STARTTLS`) avec le compte `zoe` et doit voir
  un message de test écrit dans sa boîte.
""": """
**Solution.** On `mx4`:

1. `mydestination` does not contain `zeta.tp`: the server believes it relays for its own domain
   (`mail for zeta.tp loops back to myself`) → `postconf -e 'mydestination = $myhostname, $mydomain,
   localhost'`;
2. `/etc/aliases` contains `contact: zoe`, but the table was not rebuilt → `newaliases`;
3. `mynetworks = 0.0.0.0/0` makes an open relay → `postconf -e 'mynetworks = 127.0.0.0/8'`;
4. Dovecot refuses to start (`Unknown setting: mail_location`, a setting of version 2.3) → in
   `/etc/dovecot/local.conf`, replace the line with `mail_driver = maildir`, `mail_path = ~/Maildir`,
   `mail_inbox_path = ~/Maildir`, then `systemctl restart dovecot`.

Then `systemctl restart postfix`.

- Evaluation (1.5 points per fault): `h2` writes to `zoe@zeta.tp` (must reach her mailbox);
  `postalias -q contact` must give `zoe`; `h2` tries to relay to `sonde@beta.tp` (must be refused, the
  server answering); `h2` connects over IMAP (`STARTTLS`) with the account `zoe` and must see a test
  message written into her mailbox.
""",
        "SMTP et IMAP : courrier électronique avec Postfix": "SMTP and IMAP: electronic mail with Postfix",
        """**Sommaire**
""": """**Contents**
""",
        "Les acteurs du courrier électronique": "The actors of electronic mail",
        """

Une adresse `alice@alpha.tp` désigne une **boîte aux lettres** (`alice`) hébergée par un
**domaine** (`alpha.tp`). Le courrier électronique est un système **à relais** : le message est
remis de serveur en serveur, chacun le rangeant dans une **file d'attente** jusqu'à sa remise au
suivant, exactement comme une lettre passe par plusieurs centres de tri. Les rôles :

| rôle | fonction | logiciels |
|------|----------|-----------|
| **MUA** (*Mail User Agent*) | le client de l'utilisateur : rédige, envoie, lit | Thunderbird, `mutt`, `swaks`, `mail` |
| **MSA** (*Mail Submission Agent*) | reçoit les messages des utilisateurs authentifiés (port 587) | Postfix, Exim |
| **MTA** (*Mail Transfer Agent*) | achemine le courrier de domaine en domaine (port 25) | Postfix, Exim, Sendmail |
| **MDA** (*Mail Delivery Agent*) | range le message dans la boîte du destinataire | `local` de Postfix, Dovecot LMTP, `procmail` |
| serveur d'accès | donne au MUA accès à la boîte (IMAP, POP3) | Dovecot, Cyrus |

Le chemin d'un message de `alice@alpha.tp` à `bob@beta.tp` :

```
  MUA d'alice ──(SMTP)──> MTA mx1.alpha.tp ──(DNS : MX de beta.tp ?)
                                  │
                             (SMTP, 25)
                                  v
                         MTA mx2.beta.tp ──> MDA ──> boîte de bob <──(IMAP, 143)── MUA de bob
```

Tout se passe avec un seul protocole d'envoi, **SMTP** (*Simple Mail Transfer Protocol*), et un
protocole de lecture, **IMAP** (ou l'ancien **POP3**). Ports à connaître :

| port | usage |
|------|-------|
| **25** | SMTP entre serveurs (MTA → MTA) |
| **587** | *submission* : dépôt d'un message par un utilisateur authentifié (STARTTLS) |
| 465 | *submissions* (SMTPS) : idem, en TLS implicite |
| **143** / 993 | IMAP / IMAP en TLS implicite |
| 110 / 995 | POP3 / POP3 en TLS implicite |

SMTP date de 1982 (RFC 821, Jon Postel) ; le texte de référence actuel est la RFC 5321 (2008),
accompagné de la RFC 5322 pour le format des messages. Le protocole d'origine n'a ni chiffrement, ni
authentification, ni vérification de l'expéditeur. Ce cours décrit le courrier « en clair », tel qu'il
circule entre serveurs et tel qu'on l'administre : la mise en place du chiffrement (certificats, IMAPS,
soumission authentifiée), la remise par Dovecot et la lutte contre l'usurpation et le spam (SPF, DKIM,
DMARC) sont le sujet d'un second TP.
""": """

An address `alice@alpha.tp` designates a **mailbox** (`alice`) hosted by a **domain** (`alpha.tp`).
Electronic mail is a **relay** system: the message is handed on from server to server, each one keeping
it in a **queue** until it has been handed to the next, exactly as a letter goes through several sorting
centres. The roles:

| role | function | software |
|------|----------|----------|
| **MUA** (*Mail User Agent*) | the user's client: writes, sends, reads | Thunderbird, `mutt`, `swaks`, `mail` |
| **MSA** (*Mail Submission Agent*) | receives the messages of authenticated users (port 587) | Postfix, Exim |
| **MTA** (*Mail Transfer Agent*) | carries mail from domain to domain (port 25) | Postfix, Exim, Sendmail |
| **MDA** (*Mail Delivery Agent*) | stores the message in the recipient's mailbox | Postfix's `local`, Dovecot LMTP, `procmail` |
| access server | gives the MUA access to the mailbox (IMAP, POP3) | Dovecot, Cyrus |

The path of a message from `alice@alpha.tp` to `bob@beta.tp`:

```
  alice's MUA ──(SMTP)──> MTA mx1.alpha.tp ──(DNS: MX of beta.tp?)
                                  │
                             (SMTP, 25)
                                  v
                         MTA mx2.beta.tp ──> MDA ──> bob's mailbox <──(IMAP, 143)── bob's MUA
```

Everything happens with a single sending protocol, **SMTP** (*Simple Mail Transfer Protocol*), and a
reading protocol, **IMAP** (or the older **POP3**). Ports to know:

| port | use |
|------|-----|
| **25** | SMTP between servers (MTA → MTA) |
| **587** | *submission*: a message handed in by an authenticated user (STARTTLS) |
| 465 | *submissions* (SMTPS): the same, over implicit TLS |
| **143** / 993 | IMAP / IMAP over implicit TLS |
| 110 / 995 | POP3 / POP3 over implicit TLS |

SMTP dates from 1982 (RFC 821, Jon Postel); the current reference text is RFC 5321 (2008), together
with RFC 5322 for the message format. The original protocol has no encryption, no authentication and no
check of the sender. This course describes mail "in clear", as it travels between servers and as it is
administered: setting up encryption (certificates, IMAPS, authenticated submission), delivery by
Dovecot and the fight against spoofing and spam (SPF, DKIM, DMARC) are the subject of a second lab.
""",
        "Le protocole SMTP": "The SMTP protocol",
        """

SMTP est un protocole **texte** sur TCP : le client envoie des commandes, le serveur répond par un
**code à trois chiffres** suivi d'un texte libre. Un envoi complet, tel qu'on peut le taper avec
`nc -C mx2.beta.tp 25` (ou `telnet`) ; `-C` termine chaque ligne par CRLF, comme SMTP le demande :

```
S: 220 mx2.beta.tp ESMTP Postfix (Debian)
C: EHLO pc1.alpha.tp
S: 250-mx2.beta.tp
S: 250-SIZE 10240000
S: 250-STARTTLS
S: 250 8BITMIME
C: MAIL FROM:<alice@alpha.tp>
S: 250 2.1.0 Ok
C: RCPT TO:<bob@beta.tp>
S: 250 2.1.5 Ok
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: alice@alpha.tp
C: To: bob@beta.tp
C: Subject: bonjour
C:
C: Le texte du message.
C: .
S: 250 2.0.0 Ok: queued as 4D3F1188285
C: QUIT
S: 221 2.0.0 Bye
```

| commande | rôle |
|----------|------|
| `EHLO nom` | se présenter (`HELO` dans le SMTP d'origine) ; la réponse liste les **extensions** du serveur |
| `MAIL FROM:<adresse>` | expéditeur de l'**enveloppe** (adresse de retour des erreurs) |
| `RCPT TO:<adresse>` | un destinataire ; répétée pour chaque destinataire |
| `DATA` | le message lui-même, terminé par une ligne ne contenant qu'un point |
| `RSET`, `NOOP`, `QUIT` | abandonner le message en cours, ne rien faire, fermer |
| `STARTTLS`, `AUTH` | passer en TLS, s'authentifier (extensions, section @@ref:smarthost@@) |

**Les codes de réponse** (RFC 5321) : le premier chiffre suffit à décider la suite.

| code | sens | exemples |
|------|------|----------|
| **2xx** | commande acceptée | `220` service prêt, `250` ok, `221` au revoir, `235` authentifié |
| **3xx** | continuez | `354` envoyez le message |
| **4xx** | erreur **temporaire** : réessayer plus tard | `421` service indisponible, `450` boîte indisponible, `454` relais refusé (temporaire) |
| **5xx** | erreur **permanente** : abandonner | `550` boîte inconnue, `554` relais refusé, `530` TLS ou authentification exigés |

Postfix ajoute un *code étendu* `x.y.z` (RFC 3463, extension `ENHANCEDSTATUSCODES`) :
`5.1.1` destinataire inconnu, `5.7.1` refus de politique, `4.4.1` connexion impossible...

**ESMTP.** La réponse à `EHLO` annonce les extensions : `SIZE` (taille maximale), `PIPELINING`
(commandes groupées), `STARTTLS`, `AUTH PLAIN LOGIN`, `8BITMIME`, `DSN`, `CHUNKING`. Un client qui
ne les connaît pas les ignore.

**Enveloppe et en-têtes.** Ce qui compte pour l'acheminement, c'est l'**enveloppe** (`MAIL FROM`,
`RCPT TO`), pas les en-têtes `From:` et `To:` du message, que le serveur ne lit pas : c'est ce qui
permet les copies cachées (`Bcc`) et les listes de diffusion, mais aussi l'usurpation du `From:`.
Le `MAIL FROM` devient l'en-tête `Return-Path:` à la remise finale.

Pour envoyer un message sans tout taper : `swaks --to bob@beta.tp --from alice@alpha.tp
--server mx2.beta.tp --body "bonjour"` affiche le dialogue complet (`-->` envoyé, `<--` reçu) ;
`mail -s sujet bob@beta.tp` (paquet `bsd-mailx`) et `sendmail` passent par le serveur local de la
machine.
""": """

SMTP is a **text** protocol over TCP: the client sends commands, the server answers with a
**three-digit code** followed by free text. A complete send, as it can be typed with
`nc -C mx2.beta.tp 25` (or `telnet`); `-C` ends each line with CRLF, as SMTP requires:

```
S: 220 mx2.beta.tp ESMTP Postfix (Debian)
C: EHLO pc1.alpha.tp
S: 250-mx2.beta.tp
S: 250-SIZE 10240000
S: 250-STARTTLS
S: 250 8BITMIME
C: MAIL FROM:<alice@alpha.tp>
S: 250 2.1.0 Ok
C: RCPT TO:<bob@beta.tp>
S: 250 2.1.5 Ok
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: alice@alpha.tp
C: To: bob@beta.tp
C: Subject: hello
C:
C: The text of the message.
C: .
S: 250 2.0.0 Ok: queued as 4D3F1188285
C: QUIT
S: 221 2.0.0 Bye
```

| command | role |
|---------|------|
| `EHLO name` | introduce oneself (`HELO` in the original SMTP); the reply lists the server's **extensions** |
| `MAIL FROM:<address>` | sender of the **envelope** (the address errors are returned to) |
| `RCPT TO:<address>` | one recipient; repeated for each recipient |
| `DATA` | the message itself, ended by a line holding only a dot |
| `RSET`, `NOOP`, `QUIT` | abandon the current message, do nothing, close |
| `STARTTLS`, `AUTH` | switch to TLS, authenticate (extensions, section @@ref:smarthost@@) |

**The reply codes** (RFC 5321): the first digit is enough to decide what comes next.

| code | meaning | examples |
|------|---------|----------|
| **2xx** | command accepted | `220` service ready, `250` ok, `221` goodbye, `235` authenticated |
| **3xx** | go on | `354` send the message |
| **4xx** | **temporary** error: try again later | `421` service unavailable, `450` mailbox unavailable, `454` relay refused (temporary) |
| **5xx** | **permanent** error: give up | `550` unknown mailbox, `554` relay refused, `530` TLS or authentication required |

Postfix adds an *enhanced code* `x.y.z` (RFC 3463, extension `ENHANCEDSTATUSCODES`):
`5.1.1` unknown recipient, `5.7.1` policy refusal, `4.4.1` connection impossible...

**ESMTP.** The reply to `EHLO` announces the extensions: `SIZE` (maximum size), `PIPELINING`
(grouped commands), `STARTTLS`, `AUTH PLAIN LOGIN`, `8BITMIME`, `DSN`, `CHUNKING`. A client that
does not know them ignores them.

**Envelope and headers.** What counts for routing is the **envelope** (`MAIL FROM`, `RCPT TO`), not
the `From:` and `To:` headers of the message, which the server does not read: this is what makes blind
copies (`Bcc`) and mailing lists possible, but also the spoofing of the `From:`. The `MAIL FROM`
becomes the `Return-Path:` header at final delivery.

To send a message without typing everything: `swaks --to bob@beta.tp --from alice@alpha.tp
--server mx2.beta.tp --body "hello"` shows the complete dialogue (`-->` sent, `<--` received);
`mail -s subject bob@beta.tp` (package `bsd-mailx`) and `sendmail` go through the machine's local
server.
""",
        "Le message": "The message",
        """

Un message (RFC 5322) est du texte : des **en-têtes** `Nom: valeur` (une ligne suivie
éventuellement de lignes de continuation commençant par un espace), une **ligne vide**, puis le
**corps**. En-têtes écrits par l'expéditeur :

| en-tête | contenu |
|---------|---------|
| `From:`, `To:`, `Cc:` | adresses affichées (le `Bcc:` n'est pas transmis) |
| `Subject:`, `Date:` | sujet et date d'écriture |
| `Message-ID:` | identifiant unique `<aléa@domaine>`, repris par les réponses (`In-Reply-To:`) |
| `Reply-To:` | adresse à utiliser pour répondre, si différente de `From:` |

En-têtes **ajoutés par les serveurs**, à lire de haut en bas pour remonter le chemin du message
(le plus récent est en premier) :

```
Return-Path: <alice@alpha.tp>          <- le MAIL FROM, posé à la remise finale
Delivered-To: bob@beta.tp              <- le RCPT TO, idem
Received: from mx1.alpha.tp (mx1.alpha.tp [192.0.2.10])
        by mx2.beta.tp (Postfix) with ESMTP id 4D3F1188285
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:07 +0000 (UTC)
Received: from pc1.alpha.tp (pc1.alpha.tp [192.0.2.20])
        by mx1.alpha.tp (Postfix) with ESMTP id 7A2B9
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:06 +0000 (UTC)
```

Chaque `Received:` note qui a remis le message (nom annoncé par `EHLO`, nom et adresse constatés),
qui l'a reçu, par quel protocole (`ESMTP`, `ESMTPS` = en TLS, `ESMTPSA` = en TLS et authentifié)
et quand : c'est la trace de référence pour tout diagnostic.

**MIME** (RFC 2045 à 2049) permet les pièces jointes et les caractères non ASCII : les en-têtes
`Content-Type:` (`text/plain; charset=utf-8`, `multipart/mixed; boundary=...`) et
`Content-Transfer-Encoding:` (`base64`, `quoted-printable`) décrivent chaque partie. Un rapport
d'erreur (section @@ref:queue@@) est lui-même un message `multipart/report`.
""": """

A message (RFC 5322) is text: **headers** `Name: value` (one line, possibly followed by continuation
lines starting with a space), an **empty line**, then the **body**. Headers written by the sender:

| header | content |
|--------|---------|
| `From:`, `To:`, `Cc:` | displayed addresses (the `Bcc:` is not transmitted) |
| `Subject:`, `Date:` | subject and date of writing |
| `Message-ID:` | unique identifier `<random@domain>`, repeated by the replies (`In-Reply-To:`) |
| `Reply-To:` | address to use for replying, if different from `From:` |

Headers **added by the servers**, to be read from top to bottom to trace the path of the message back
(the most recent comes first):

```
Return-Path: <alice@alpha.tp>          <- the MAIL FROM, set at final delivery
Delivered-To: bob@beta.tp              <- the RCPT TO, likewise
Received: from mx1.alpha.tp (mx1.alpha.tp [192.0.2.10])
        by mx2.beta.tp (Postfix) with ESMTP id 4D3F1188285
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:07 +0000 (UTC)
Received: from pc1.alpha.tp (pc1.alpha.tp [192.0.2.20])
        by mx1.alpha.tp (Postfix) with ESMTP id 7A2B9
        for <bob@beta.tp>; Mon, 23 Nov 2026 10:12:06 +0000 (UTC)
```

Each `Received:` records who handed the message over (name announced by `EHLO`, name and address
observed), who received it, by which protocol (`ESMTP`, `ESMTPS` = over TLS, `ESMTPSA` = over TLS and
authenticated) and when: it is the reference trace for any diagnosis.

**MIME** (RFC 2045 to 2049) allows attachments and non-ASCII characters: the headers
`Content-Type:` (`text/plain; charset=utf-8`, `multipart/mixed; boundary=...`) and
`Content-Transfer-Encoding:` (`base64`, `quoted-printable`) describe each part. An error report
(section @@ref:queue@@) is itself a `multipart/report` message.
""",
        "DNS et courrier : les enregistrements MX": "DNS and mail: the MX records",
        """

Pour remettre un message à `bob@beta.tp`, le serveur `mx1` demande au DNS **quel serveur reçoit
le courrier de `beta.tp`** : c'est l'enregistrement **MX** (*Mail eXchanger*) du domaine, qui
désigne un nom, lui-même résolu en adresse (enregistrement A) :

```
beta.tp.        IN MX 10 mx2.beta.tp.
beta.tp.        IN MX 20 mx-secours.beta.tp.
mx2.beta.tp.    IN A  198.51.100.25
```

Le nombre est une **priorité** : le serveur essaie le MX de plus petite valeur, puis les suivants
si le premier ne répond pas (c'est ainsi qu'on déclare un serveur de secours). Sans aucun MX, le
courrier est tenté sur l'adresse A du domaine lui-même (RFC 5321). Un MX doit pointer vers un nom
ayant un enregistrement A, jamais vers un CNAME ni une adresse IP. L'enregistrement **PTR**
(résolution inverse) de l'adresse du serveur est contrôlé par beaucoup de destinataires : un
serveur sans nom inverse, ou dont le nom inverse ne correspond pas à son `EHLO`, passe pour
suspect. Les enregistrements **TXT** du domaine portent enfin ses politiques (SPF, DMARC).

Commandes : `dig MX beta.tp`, `dig +short MX beta.tp`, `dig -x 198.51.100.25`,
`dig @dns1 ...` pour interroger un serveur précis.

**Le DNS du TP.** `dns1` fait tourner **unbound**, qui sert ici des enregistrements statiques
(`local-data`) : pas de zone au sens de BIND, une ligne par enregistrement. Les enregistrements de
`alpha.tp` sont dans `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
server:
    local-data: "mx1.alpha.tp. IN A 192.0.2.10"
    local-data: "alpha.tp. IN MX 10 mx1.alpha.tp."
```

Après une modification : `unbound-checkconf`, `unbound-control reload`, puis vérification avec `dig`. Ne
rechargez que si `unbound-checkconf` répond `no errors` : un enregistrement mal écrit arrête `unbound`,
même quand `reload` a répondu `ok`.
""": """

To deliver a message to `bob@beta.tp`, the server `mx1` asks the DNS **which server receives the mail
of `beta.tp`**: this is the domain's **MX** (*Mail eXchanger*) record, which names a host, itself
resolved into an address (A record):

```
beta.tp.        IN MX 10 mx2.beta.tp.
beta.tp.        IN MX 20 mx-backup.beta.tp.
mx2.beta.tp.    IN A  198.51.100.25
```

The number is a **priority**: the server tries the MX with the lowest value, then the following ones
if the first does not answer (this is how a backup server is declared). Without any MX, delivery is
attempted to the A address of the domain itself (RFC 5321). An MX must point to a name that has an A
record, never to a CNAME or an IP address. The **PTR** record (reverse resolution) of the server's
address is checked by many recipients: a server without a reverse name, or whose reverse name does not
match its `EHLO`, looks suspicious. Finally, the domain's **TXT** records carry its policies (SPF,
DMARC).

Commands: `dig MX beta.tp`, `dig +short MX beta.tp`, `dig -x 198.51.100.25`,
`dig @dns1 ...` to query a given server.

**The DNS of the lab.** `dns1` runs **unbound**, which here serves static records (`local-data`): no
zone in the BIND sense, one line per record. The records of `alpha.tp` are in
`/etc/unbound/unbound.conf.d/alpha-tp.conf`:

```
server:
    local-data: "mx1.alpha.tp. IN A 192.0.2.10"
    local-data: "alpha.tp. IN MX 10 mx1.alpha.tp."
```

After a change: `unbound-checkconf`, `unbound-control reload`, then check with `dig`. Reload only if
`unbound-checkconf` answers `no errors`: a badly written record stops `unbound`, even when `reload`
answered `ok`.
""",
        "Postfix": "Postfix",
        """

**Postfix** (Wietse Venema, 1998) est le MTA de référence des distributions Linux : rapide, sûr,
et découpé en petits démons que le processus `master` lance à la demande, chacun avec le minimum
de privilèges. Ceux qu'on rencontre dans le journal :

| démon | rôle |
|-------|------|
| `master` | le superviseur ; lit `master.cf` |
| `smtpd` | **serveur** SMTP : reçoit les messages des clients et des autres serveurs |
| `pickup` | récupère les messages déposés localement par `sendmail` / `mail` |
| `cleanup` | complète les en-têtes (`Message-ID`, `Received`) et place le message dans la file |
| `qmgr` | gère la **file d'attente** et confie chaque message à un agent de remise |
| `smtp` | **client** SMTP : remet les messages aux autres serveurs (après une requête MX) |
| `local` | remise dans les boîtes locales (`/var/mail/alice` ou `~/Maildir`), alias, `.forward` |
| `bounce` | fabrique les rapports d'erreur |
| `trivial-rewrite` | complète les adresses (`alice` → `alice@alpha.tp`) et décide du transport |

**Deux fichiers**, dans `/etc/postfix/` :

- `main.cf` : les paramètres, `nom = valeur`, `$nom` pour réutiliser un paramètre. On le modifie
  avec un éditeur ou avec `postconf -e 'nom = valeur'` ; `postconf nom` affiche une valeur,
  `postconf -n` les valeurs explicitement fixées, `postconf -d` les valeurs par défaut,
  `postconf -x nom` une valeur avec ses `$variables` développées ;
- `master.cf` : les services (un par ligne) et leurs options `-o nom=valeur` qui surchargent
  `main.cf` pour ce service seulement. `postconf -M` les liste.

Paramètres essentiels de `main.cf` :

| paramètre | rôle |
|-----------|------|
| `myhostname` | nom complet du serveur (`mx1.alpha.tp`), annoncé dans la bannière et les `Received:` |
| `mydomain` | le domaine (`alpha.tp`) ; par défaut `myhostname` sans son premier composant |
| `myorigin` | domaine ajouté aux adresses sans domaine (`alice` → `alice@alpha.tp`) ; Debian le lit dans `/etc/mailname` |
| `mydestination` | domaines dont ce serveur **reçoit** le courrier et le range localement |
| `mynetworks` | réseaux dont ce serveur **relaie** le courrier sans authentification |
| `inet_interfaces` | adresses d'écoute (`all`, `loopback-only`) |
| `inet_protocols` | `ipv4`, `ipv6` ou `all` |
| `relayhost` | serveur auquel confier **tout** le courrier sortant (`[smtp.isp.tp]:587`, crochets = pas de requête MX) |
| `home_mailbox` | `Maildir/` pour des boîtes au format Maildir dans le répertoire personnel (sinon mbox `/var/mail/$user`) |
| `alias_maps` | table des alias (`hash:/etc/aliases`) |
| `recipient_delimiter` | `+` : `alice+promo@alpha.tp` est remis à `alice` (section @@ref:aliases@@) |
| `smtpd_relay_restrictions` | qui peut relayer (section @@ref:relay@@) |

Format d'une ligne de `master.cf` : `nom type private unpriv chroot wakeup maxproc commande`,
par exemple `smtp inet n - y - - smtpd` (le service `smtp` écoute sur le port TCP `smtp` = 25 et
lance `smtpd`).

Après toute modification : `systemctl reload postfix` (ou `postfix reload`) ; `systemctl restart
postfix` si `master.cf`, `inet_interfaces` ou `inet_protocols` ont changé. `postfix check`
signale les erreurs de configuration. **Journal** : `/var/log/mail.log` (ou `journalctl -u
postfix`), une ligne par étape, l'identifiant de file (`4D3F1188285`) reliant les lignes d'un même
message : `grep 4D3F /var/log/mail.log`.
""": """

**Postfix** (Wietse Venema, 1998) is the reference MTA of Linux distributions: fast, secure, and split
into small daemons that the `master` process starts on demand, each with the minimum of privileges.
Those you meet in the log:

| daemon | role |
|--------|------|
| `master` | the supervisor; reads `master.cf` |
| `smtpd` | SMTP **server**: receives the messages of clients and of other servers |
| `pickup` | collects the messages handed in locally by `sendmail` / `mail` |
| `cleanup` | completes the headers (`Message-ID`, `Received`) and puts the message in the queue |
| `qmgr` | manages the **queue** and hands each message to a delivery agent |
| `smtp` | SMTP **client**: delivers the messages to the other servers (after an MX lookup) |
| `local` | delivery into the local mailboxes (`/var/mail/alice` or `~/Maildir`), aliases, `.forward` |
| `bounce` | builds the error reports |
| `trivial-rewrite` | completes the addresses (`alice` → `alice@alpha.tp`) and chooses the transport |

**Two files**, in `/etc/postfix/`:

- `main.cf`: the parameters, `name = value`, `$name` to reuse a parameter. It is changed with an
  editor or with `postconf -e 'name = value'`; `postconf name` shows a value, `postconf -n` the values
  explicitly set, `postconf -d` the default values, `postconf -x name` a value with its `$variables`
  expanded;
- `master.cf`: the services (one per line) and their options `-o name=value`, which override `main.cf`
  for that service only. `postconf -M` lists them.

Essential parameters of `main.cf`:

| parameter | role |
|-----------|------|
| `myhostname` | full name of the server (`mx1.alpha.tp`), announced in the banner and the `Received:` headers |
| `mydomain` | the domain (`alpha.tp`); by default `myhostname` without its first component |
| `myorigin` | domain added to the addresses without a domain (`alice` → `alice@alpha.tp`); Debian reads it from `/etc/mailname` |
| `mydestination` | domains whose mail this server **receives** and stores locally |
| `mynetworks` | networks whose mail this server **relays** without authentication |
| `inet_interfaces` | listening addresses (`all`, `loopback-only`) |
| `inet_protocols` | `ipv4`, `ipv6` or `all` |
| `relayhost` | server to hand **all** outgoing mail to (`[smtp.isp.tp]:587`, brackets = no MX lookup) |
| `home_mailbox` | `Maildir/` for Maildir mailboxes in the home directory (otherwise mbox `/var/mail/$user`) |
| `alias_maps` | alias table (`hash:/etc/aliases`) |
| `recipient_delimiter` | `+`: `alice+promo@alpha.tp` is delivered to `alice` (section @@ref:aliases@@) |
| `smtpd_relay_restrictions` | who may relay (section @@ref:relay@@) |

Format of a line of `master.cf`: `name type private unpriv chroot wakeup maxproc command`,
for example `smtp inet n - y - - smtpd` (the `smtp` service listens on the TCP port `smtp` = 25 and
starts `smtpd`).

After any change: `systemctl reload postfix` (or `postfix reload`); `systemctl restart
postfix` if `master.cf`, `inet_interfaces` or `inet_protocols` have changed. `postfix check`
reports configuration errors. **Log**: `/var/log/mail.log` (or `journalctl -u
postfix`), one line per step, the queue identifier (`4D3F1188285`) linking the lines of one
message: `grep 4D3F /var/log/mail.log`.
""",
        "Relais et relais ouvert": "Relaying and open relays",
        """

Un serveur SMTP qui reçoit `RCPT TO:<bob@beta.tp>` a deux attitudes possibles : si `beta.tp` est
l'un de ses domaines (`mydestination`), il **accepte** et remet le message localement ; sinon il
doit le **relayer** vers le MX de `beta.tp`, ce qu'il ne doit faire que pour ses propres
utilisateurs. Un serveur qui relaie pour n'importe qui est un **relais ouvert** (*open relay*) :
il sert aussitôt à expédier du spam et se retrouve sur les listes noires. Postfix décide avec
`smtpd_relay_restrictions`, évaluée à `RCPT TO` :

```
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
```

- `permit_mynetworks` : les clients de `mynetworks` peuvent relayer ;
- `permit_sasl_authenticated` : les clients authentifiés aussi (section @@ref:smarthost@@) ;
- `defer_unauth_destination` / `reject_unauth_destination` : tout autre destinataire étranger est
  refusé (`454 4.7.1 Relay access denied` temporaire, ou `554 5.7.1` permanent).

Un client est donc relayé **soit** parce qu'il vient d'un réseau de confiance, **soit** parce
qu'il s'est authentifié. Le test est simple : depuis une machine extérieure, essayer d'envoyer un
message vers un domaine étranger ; le serveur doit répondre `Relay access denied`. `mynetworks =
0.0.0.0/0`, ou un réseau trop large, fait un relais ouvert.

**Poste satellite.** Un poste de travail ou un serveur d'application n'a pas à remettre
lui-même le courrier aux quatre coins du monde : son Postfix (*null client*) confie tout à un
serveur relais avec `relayhost`, n'écoute que sur `localhost` (`inet_interfaces =
loopback-only`) et ne reçoit rien (`mydestination =` vide) ; `myorigin` donne le domaine des
adresses de la machine. Les commandes `mail` et `sendmail` de ce poste (les tâches `cron`, les
alertes des applications) passent alors par le relais.
""": """

An SMTP server that receives `RCPT TO:<bob@beta.tp>` can take one of two attitudes: if `beta.tp` is one
of its domains (`mydestination`), it **accepts** and delivers the message locally; otherwise it must
**relay** it to the MX of `beta.tp`, which it must only do for its own users. A server that relays for
anyone is an **open relay**: it is immediately used to send spam and ends up on the blacklists.
Postfix decides with `smtpd_relay_restrictions`, evaluated at `RCPT TO`:

```
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
```

- `permit_mynetworks`: the clients of `mynetworks` may relay;
- `permit_sasl_authenticated`: so may authenticated clients (section @@ref:smarthost@@);
- `defer_unauth_destination` / `reject_unauth_destination`: any other foreign recipient is refused
  (`454 4.7.1 Relay access denied`, temporary, or `554 5.7.1`, permanent).

A client is therefore relayed **either** because it comes from a trusted network, **or** because it
has authenticated. The test is simple: from an outside machine, try to send a message to a foreign
domain; the server must answer `Relay access denied`. `mynetworks = 0.0.0.0/0`, or too wide a network,
makes an open relay.

**Satellite host.** A workstation or an application server has no business delivering mail itself to
the four corners of the world: its Postfix (*null client*) hands everything to a relay server with
`relayhost`, listens only on `localhost` (`inet_interfaces = loopback-only`) and receives nothing
(`mydestination =` empty); `myorigin` gives the domain of the machine's addresses. The `mail` and
`sendmail` commands of this host (the `cron` jobs, the alerts of the applications) then go through the
relay.
""",
        "Relais authentifié et réécriture des adresses": "Authenticated relay and address rewriting",
        """

Beaucoup de fournisseurs d'accès bloquent le port 25 sortant de leurs clients (pour que les machines
infectées n'envoient pas de spam) et leur offrent à la place un **relais** (*smarthost*) : un serveur
qui relaie le courrier de ses clients **authentifiés**, sur le port **587** (*submission*, RFC 6409).
Le Postfix du poste se comporte alors comme un client de messagerie : il passe en TLS (`STARTTLS`),
s'authentifie (**SASL**, RFC 4954 : l'extension `AUTH`, mécanismes `PLAIN` ou `LOGIN`, identifiant et
mot de passe en base64, d'où l'exigence de TLS avant), puis envoie. Côté client (agent `smtp` de
Postfix) :

```
relayhost = [smtp.isp.tp]:587
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
smtp_tls_security_level = encrypt
```

```
# /etc/postfix/sasl_passwd                     (puis : postmap /etc/postfix/sasl_passwd)
[smtp.isp.tp]:587    identifiant:motdepasse
```

La clé de la table doit être écrite **exactement** comme `relayhost` (crochets et port compris). Le
fichier contient un mot de passe : `chmod 600` (le fichier `.db` aussi). `smtp_tls_security_level =
encrypt` impose TLS vers le relais (sans vérifier son certificat ; `verify` le vérifierait) : sans
lui, Postfix n'enverrait le mot de passe qu'en clair... ou pas du tout, le relais refusant `AUTH` hors
TLS (`530 5.7.0 Must issue a STARTTLS command first`). Le message arrive chez le destinataire avec un
`Received: ... by smtp.isp.tp with ESMTPSA` : déposé en TLS (`S`) par un client authentifié (`A`).

**Réécrire les adresses.** Un relais n'accepte souvent que les adresses d'expéditeur qui appartiennent à
son client (`553 5.7.1 Sender address rejected: not owned by user`), et le nom interne d'une machine
(`root@pc1.alpha.tp`) n'a rien à faire dehors. Postfix réécrit les adresses à plusieurs endroits :

| paramètre | quand | exemple |
|-----------|-------|---------|
| `myorigin` | adresse sans domaine (`root`) | `root` → `root@alpha.tp` |
| `masquerade_domains` | retire les sous-domaines | `root@pc1.alpha.tp` → `root@alpha.tp` |
| `canonical_maps`, `sender_canonical_maps` | à l'entrée, pour toute la suite (y compris la remise locale) | `root@alpha.tp` → `admin@alpha.tp` |
| `smtp_generic_maps` | à la **sortie** seulement, par l'agent `smtp` (enveloppe et en-têtes) | `root@alpha.tp` → `noreply@alpha.tp` |

```
# /etc/postfix/generic                            (puis : postmap /etc/postfix/generic)
root@alpha.tp      noreply@alpha.tp
```

`smtp_generic_maps = hash:/etc/postfix/generic` est fait pour une machine qui n'a pas d'adresses
publiques à elle : ce qui sort porte une adresse valide du domaine, ce qui reste local n'est pas
touché. Après un `postmap`, Postfix relit la table de lui-même ; `postmap -q root@alpha.tp
hash:/etc/postfix/generic` l'interroge.
""": """

Many Internet service providers block outgoing port 25 for their customers (so that infected machines
do not send spam) and offer them a **relay** (*smarthost*) instead: a server that relays the mail of its
**authenticated** customers, on port **587** (*submission*, RFC 6409). The host's Postfix then behaves
like a mail client: it switches to TLS (`STARTTLS`), authenticates (**SASL**, RFC 4954: the `AUTH`
extension, mechanisms `PLAIN` or `LOGIN`, login and password in base64, hence the requirement of TLS
first), then sends. On the client side (Postfix's `smtp` agent):

```
relayhost = [smtp.isp.tp]:587
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
smtp_tls_security_level = encrypt
```

```
# /etc/postfix/sasl_passwd                     (then: postmap /etc/postfix/sasl_passwd)
[smtp.isp.tp]:587    login:password
```

The key of the table must be written **exactly** like `relayhost` (brackets and port included). The
file holds a password: `chmod 600` (the `.db` file too). `smtp_tls_security_level = encrypt` imposes
TLS towards the relay (without checking its certificate; `verify` would check it): without it, Postfix
would send the password only in clear... or not at all, the relay refusing `AUTH` outside TLS (`530
5.7.0 Must issue a STARTTLS command first`). The message reaches the recipient with a
`Received: ... by smtp.isp.tp with ESMTPSA`: handed in over TLS (`S`) by an authenticated client (`A`).

**Rewriting addresses.** A relay often accepts only the sender addresses that belong to its customer
(`553 5.7.1 Sender address rejected: not owned by user`), and the internal name of a machine
(`root@pc1.alpha.tp`) has no business outside. Postfix rewrites addresses in several places:

| parameter | when | example |
|-----------|------|---------|
| `myorigin` | address without a domain (`root`) | `root` → `root@alpha.tp` |
| `masquerade_domains` | strips the subdomains | `root@pc1.alpha.tp` → `root@alpha.tp` |
| `canonical_maps`, `sender_canonical_maps` | on entry, for everything that follows (local delivery included) | `root@alpha.tp` → `admin@alpha.tp` |
| `smtp_generic_maps` | on the **way out** only, by the `smtp` agent (envelope and headers) | `root@alpha.tp` → `noreply@alpha.tp` |

```
# /etc/postfix/generic                            (then: postmap /etc/postfix/generic)
root@alpha.tp      noreply@alpha.tp
```

`smtp_generic_maps = hash:/etc/postfix/generic` is meant for a machine that has no public addresses of
its own: what goes out carries a valid address of the domain, what stays local is not touched. After a
`postmap`, Postfix reads the table again by itself; `postmap -q root@alpha.tp
hash:/etc/postfix/generic` queries it.
""",
        "Alias, redirections et adresses étendues": "Aliases, forwarding and extended addresses",
        """

Un **alias** fait correspondre une adresse locale à une ou plusieurs autres, sans créer de compte.
Le fichier `/etc/aliases` :

```
postmaster: root
root:       erin
contact:    erin, frank
rapport:    "|/usr/local/bin/traitement"
archive:    /var/mail/archive-contact
```

Un alias peut désigner des utilisateurs, une adresse externe (`support@beta.tp`), un fichier ou une
commande. Postfix ne lit pas le fichier texte mais la table `hash:/etc/aliases.db` : après chaque
modification, lancer **`newaliases`** (ou `postalias /etc/aliases`) ; `postalias -q contact
hash:/etc/aliases` montre ce que Postfix lit vraiment. L'alias `postmaster` est obligatoire (RFC
5321) : c'est l'adresse à laquelle on signale les problèmes du serveur ; le courrier de `root` doit
aboutir chez un administrateur réel (Postfix ne remet rien en tant que `root`).

Un utilisateur redirige lui-même son courrier avec le fichier **`~/.forward`**, qui contient les
adresses de destination (une par ligne ou séparées par des virgules, `\\frank` pour garder aussi une
copie locale) ; il doit appartenir à l'utilisateur (ou à `root`) et ne pas être modifiable par tous,
sinon Postfix l'ignore et l'écrit dans son journal. Le message redirigé repart avec l'**enveloppe
d'origine** : l'expéditeur réel reste `MAIL FROM`.

**Adresses étendues.** Avec `recipient_delimiter = +`, l'adresse `erin+news@gamma.tp` est remise à
`erin` : chaque utilisateur peut donner une adresse différente à chaque site (`+news`, `+banque`)
pour trier son courrier ou savoir qui a divulgué son adresse ; l'adresse complète reste dans les
en-têtes `Delivered-To:` et `X-Original-To:`. Sans ce réglage, `erin+news` est un compte inconnu.

Pour des domaines **virtuels** (plusieurs domaines sur un serveur, adresses sans compte Unix),
Postfix utilise `virtual_alias_maps` et `virtual_mailbox_domains` : c'est l'objet du second TP.
""": """

An **alias** maps a local address to one or more others, without creating an account. The file
`/etc/aliases`:

```
postmaster: root
root:       erin
contact:    erin, frank
report:     "|/usr/local/bin/process"
archive:    /var/mail/archive-contact
```

An alias can name users, an external address (`support@beta.tp`), a file or a command. Postfix does not
read the text file but the table `hash:/etc/aliases.db`: after each change, run **`newaliases`** (or
`postalias /etc/aliases`); `postalias -q contact hash:/etc/aliases` shows what Postfix really reads. The
`postmaster` alias is mandatory (RFC 5321): it is the address to which the server's problems are
reported; the mail of `root` must end up with a real administrator (Postfix delivers nothing as
`root`).

A user forwards their own mail with the file **`~/.forward`**, which holds the destination addresses
(one per line or separated by commas, `\\frank` to keep a local copy as well); it must belong to the
user (or to `root`) and not be writable by everybody, otherwise Postfix ignores it and says so in its log.
The forwarded message leaves again with the **original envelope**: the real sender remains the
`MAIL FROM`.

**Extended addresses.** With `recipient_delimiter = +`, the address `erin+news@gamma.tp` is delivered
to `erin`: each user can give a different address to each site (`+news`, `+bank`) to sort their mail
or to find out who disclosed their address; the full address remains in the `Delivered-To:` and
`X-Original-To:` headers. Without this setting, `erin+news` is an unknown account.

For **virtual** domains (several domains on one server, addresses without a Unix account), Postfix
uses `virtual_alias_maps` and `virtual_mailbox_domains`: this is the subject of the second lab.
""",
        "File d'attente et rapports d'erreur": "Queue and error reports",
        """

Postfix ne remet rien en direct : tout message accepté entre dans la **file d'attente**
(`/var/spool/postfix/`), d'où `qmgr` le fait remettre :

| file | contenu |
|------|---------|
| `maildrop` | messages déposés par `sendmail` / `mail`, pas encore pris par `pickup` |
| `incoming` | messages reçus, en attente de `cleanup` |
| `active` | messages en cours de remise |
| `deferred` | messages dont la remise a **échoué temporairement** (4xx, connexion impossible) |
| `hold` | messages bloqués par l'administrateur |

Un message différé est réessayé à intervalles croissants (`minimal_backoff_time` 300 s à
`maximal_backoff_time` 4000 s) pendant `maximal_queue_lifetime` (5 jours par défaut) ; passé ce
délai, ou dès la première erreur **permanente** (5xx), Postfix renvoie à l'expéditeur de
l'enveloppe un **rapport de non-remise** (*bounce*, DSN, RFC 3464) : un message de
`MAILER-DAEMON`, sujet *Undelivered Mail Returned to Sender*, de type `multipart/report`
contenant la raison (`Final-Recipient`, `Action: failed`, `Status: 5.1.1`, `Diagnostic-Code`) et
le message d'origine. Si le rapport lui-même ne peut être remis, il est abandonné (jamais de
rapport sur un rapport : c'est ce qui évite les boucles).

| commande | rôle |
|----------|------|
| `postqueue -p` (ou `mailq`) | affiche la file : identifiant, taille, date, expéditeur, raison du report, destinataires |
| `postqueue -j` | la même chose en JSON |
| `postqueue -f` | retente tout de suite les messages différés |
| `postcat -q ID` | affiche un message de la file |
| `postsuper -d ID` / `postsuper -d ALL deferred` | supprime un message / toute la file différée |
| `postsuper -h ID`, `postsuper -H ID` | bloque / débloque un message |

Dans le journal, chaque tentative se termine par `status=sent`, `status=deferred (raison)` ou
`status=bounced (raison)`.
""": """

Postfix delivers nothing directly: every accepted message enters the **queue** (`/var/spool/postfix/`),
from which `qmgr` has it delivered:

| queue | content |
|-------|---------|
| `maildrop` | messages handed in by `sendmail` / `mail`, not yet taken by `pickup` |
| `incoming` | messages received, waiting for `cleanup` |
| `active` | messages being delivered |
| `deferred` | messages whose delivery **failed temporarily** (4xx, connection impossible) |
| `hold` | messages held by the administrator |

A deferred message is retried at increasing intervals (`minimal_backoff_time` 300 s to
`maximal_backoff_time` 4000 s) for `maximal_queue_lifetime` (5 days by default); after that time, or at
the first **permanent** error (5xx), Postfix returns to the envelope sender a **non-delivery report**
(*bounce*, DSN, RFC 3464): a message from `MAILER-DAEMON`, subject *Undelivered Mail Returned to
Sender*, of type `multipart/report`, holding the reason (`Final-Recipient`, `Action: failed`,
`Status: 5.1.1`, `Diagnostic-Code`) and the original message. If the report itself cannot be
delivered, it is dropped (never a report about a report: this is what prevents loops).

| command | role |
|---------|------|
| `postqueue -p` (or `mailq`) | shows the queue: identifier, size, date, sender, reason for the deferral, recipients |
| `postqueue -j` | the same in JSON |
| `postqueue -f` | retries the deferred messages at once |
| `postcat -q ID` | shows a message of the queue |
| `postsuper -d ID` / `postsuper -d ALL deferred` | deletes a message / the whole deferred queue |
| `postsuper -h ID`, `postsuper -H ID` | holds / releases a message |

In the log, each attempt ends with `status=sent`, `status=deferred (reason)` or
`status=bounced (reason)`.
""",
        "Lire son courrier : POP3, IMAP et Dovecot": "Reading mail: POP3, IMAP and Dovecot",
        """

Le MDA a rangé le message dans la boîte ; le MUA de l'utilisateur vient le chercher avec l'un
des deux protocoles d'accès :

| | POP3 (RFC 1939) | IMAP (RFC 3501, 9051) |
|-|-----------------|-----------------------|
| principe | télécharge les messages puis les efface du serveur | les messages **restent sur le serveur**, le client en garde une copie |
| dossiers, état lu/non-lu, recherche | non | oui, synchronisés entre tous les appareils |
| usage | un seul poste, hors ligne | la règle aujourd'hui (webmail, téléphone, poste) |

**Formats de boîte.** *mbox* : tous les messages d'une boîte dans un seul fichier
(`/var/mail/alice`), séparés par des lignes `From `, simple mais fragile en écriture concurrente.
**Maildir** : un répertoire par boîte avec `tmp/`, `new/` (messages non lus) et `cur/`, un fichier
par message, sans verrou ; c'est le format recommandé avec IMAP (`home_mailbox = Maildir/` côté
Postfix).

**Dovecot** est le serveur IMAP/POP3 compagnon habituel de Postfix. Sa configuration est répartie
dans `/etc/dovecot/conf.d/`, et `dovecot.conf` inclut à la fin `local.conf`, un fichier local qui
**surcharge tout** (pratique pour regrouper ses réglages). Les réglages qui disent où sont les boîtes :

| paramètre | rôle |
|-----------|------|
| `mail_driver = maildir` | le format des boîtes |
| `mail_path = ~/Maildir` | le répertoire des dossiers de l'utilisateur |
| `mail_inbox_path = ~/Maildir` | la boîte de réception (`INBOX`) : le Maildir où Postfix dépose |
| `listen = *` | écouter sur toutes les adresses IPv4 (la valeur Debian, `*, ::`, demande IPv6) |

La configuration Debian (`conf.d/10-mail.conf`) est celle du format mbox, avec `mail_inbox_path =
/var/mail/%{user}` : sans les trois réglages, Dovecot cherche la boîte de réception dans
`/var/mail/alice` (`Permission denied` dans le journal) ; laissé vide, `mail_inbox_path` la placerait
dans `~/Maildir/.INBOX`. Les comptes Unix passent par PAM (`passdb pam { }`, configuration Debian).

**Mots de passe et TLS.** Par défaut Dovecot refuse un mot de passe envoyé en clair
(`auth_allow_cleartext = no` : la réponse à `LOGIN` sans TLS est `NO [PRIVACYREQUIRED] Cleartext
authentication disallowed`), et Debian le livre avec `ssl = yes` et un certificat auto-signé
(`/etc/ssl/certs/ssl-cert-snakeoil.pem`) : le client passe en TLS par la commande **`STARTTLS`** sur le
port 143, ou se connecte en TLS implicite sur le port 993. Remplacer ce certificat par un vrai est
l'affaire du second TP.

Ces noms sont ceux de **Dovecot 2.4** (Debian 13). La version 2.3, que décrivent encore beaucoup de
documentations, écrivait `mail_location = maildir:~/Maildir`, `disable_plaintext_auth`, `ssl_cert =
<fichier` et `ssl_key = <fichier` : Dovecot 2.4 refuse ces anciens noms (`Unknown setting`) et ne
démarre pas.

`doveconf -n` affiche la configuration qui diffère des valeurs par défaut, `doveconf mail_driver` une
valeur effective, `doveadm auth test alice` vérifie un mot de passe, `doveadm user alice` ce que
Dovecot sait d'un compte, `doveadm mailbox path -u alice INBOX` le répertoire de la boîte de
réception, `journalctl -u dovecot` le journal.

Clients : `mutt -f imap://alice@mx1.alpha.tp/` (avec `set ssl_starttls = yes` dans `~/.muttrc`),
`curl --ssl-reqd -k --url imap://mx1.alpha.tp/INBOX -u alice -X 'SEARCH ALL'`, et pour voir le
protocole lui-même `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` puis `a LOGIN alice
motdepasse`, `b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT` (chaque commande IMAP commence par
une étiquette, reprise dans la réponse finale `OK`, `NO` ou `BAD`).
""": """

The MDA has stored the message in the mailbox; the user's MUA comes to fetch it with one of the two
access protocols:

| | POP3 (RFC 1939) | IMAP (RFC 3501, 9051) |
|-|-----------------|-----------------------|
| principle | downloads the messages then deletes them from the server | the messages **stay on the server**, the client keeps a copy |
| folders, read/unread state, search | no | yes, synchronised between all devices |
| use | a single host, offline | the rule today (webmail, phone, workstation) |

**Mailbox formats.** *mbox*: all the messages of a mailbox in a single file (`/var/mail/alice`),
separated by `From ` lines, simple but fragile under concurrent writes. **Maildir**: one directory per
mailbox with `tmp/`, `new/` (unread messages) and `cur/`, one file per message, no locking; it is the
recommended format with IMAP (`home_mailbox = Maildir/` on the Postfix side).

**Dovecot** is Postfix's usual companion IMAP/POP3 server. Its configuration is spread over
`/etc/dovecot/conf.d/`, and `dovecot.conf` includes `local.conf` at the end, a local file that
**overrides everything** (handy to group one's settings). The settings that say where the mailboxes are:

| parameter | role |
|-----------|------|
| `mail_driver = maildir` | the format of the mailboxes |
| `mail_path = ~/Maildir` | the directory of the user's folders |
| `mail_inbox_path = ~/Maildir` | the inbox (`INBOX`): the Maildir Postfix delivers into |
| `listen = *` | listen on all IPv4 addresses (the Debian value, `*, ::`, asks for IPv6) |

Debian's configuration (`conf.d/10-mail.conf`) is the one of the mbox format, with `mail_inbox_path =
/var/mail/%{user}`: without the three settings, Dovecot looks for the inbox in `/var/mail/alice`
(`Permission denied` in the log); left empty, `mail_inbox_path` would put it in `~/Maildir/.INBOX`.
The Unix accounts go through PAM (`passdb pam { }`, Debian's configuration).

**Passwords and TLS.** By default Dovecot refuses a password sent in clear (`auth_allow_cleartext =
no`: the reply to `LOGIN` without TLS is `NO [PRIVACYREQUIRED] Cleartext authentication disallowed`),
and Debian ships it with `ssl = yes` and a self-signed certificate
(`/etc/ssl/certs/ssl-cert-snakeoil.pem`): the client switches to TLS with the **`STARTTLS`** command on
port 143, or connects over implicit TLS on port 993. Replacing this certificate with a real one is the
business of the second lab.

These names are those of **Dovecot 2.4** (Debian 13). Version 2.3, which many documents still describe,
wrote `mail_location = maildir:~/Maildir`, `disable_plaintext_auth`, `ssl_cert = <file` and `ssl_key =
<file`: Dovecot 2.4 refuses these old names (`Unknown setting`) and does not start.

`doveconf -n` shows the configuration that differs from the default values, `doveconf mail_driver` an
effective value, `doveadm auth test alice` checks a password, `doveadm user alice` what Dovecot knows
about an account, `doveadm mailbox path -u alice INBOX` the directory of the inbox, `journalctl -u
dovecot` the log.

Clients: `mutt -f imap://alice@mx1.alpha.tp/` (with `set ssl_starttls = yes` in `~/.muttrc`),
`curl --ssl-reqd -k --url imap://mx1.alpha.tp/INBOX -u alice -X 'SEARCH ALL'`, and to see the protocol
itself `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` then `a LOGIN alice password`,
`b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT` (each IMAP command starts with a tag, repeated in
the final reply `OK`, `NO` or `BAD`).
""",
        "Observation et diagnostic": "Observation and diagnosis",
        """

**Le journal d'abord.** `/var/log/mail.log` (ou `journalctl -u postfix -f`) raconte chaque message
en quatre à six lignes reliées par l'identifiant de file :

```
smtpd[900]: connect from pc2.beta.tp[198.51.100.20]
smtpd[900]: 40F661880F0: client=pc2.beta.tp[198.51.100.20]
cleanup[904]: 40F661880F0: message-id=<20261123101206.000894@pc2>
qmgr[892]: 40F661880F0: from=<bob@beta.tp>, size=422, nrcpt=1 (queue active)
local[905]: 40F661880F0: to=<alice@alpha.tp>, relay=local, delay=0.46, dsn=2.0.0,
           status=sent (delivered to maildir)
qmgr[892]: 40F661880F0: removed
```

**Sur le fil.** `tcpdump -n -A -i eth0 port 25` montre le dialogue en clair (`-A` affiche le texte),
`tshark -i eth0 -Y smtp` le décode ; après STARTTLS on ne voit plus que du TLS, ce qui est le but.

**Une méthode de dépannage.** Suivre le message dans l'ordre où il voyage, et vérifier chaque étape
avant de passer à la suivante :

1. le service tourne-t-il et écoute-t-il là où il faut ? (`systemctl status`, `ss -tlnp`, la fin de
   `journalctl -u ...` : une erreur de configuration y est écrite au démarrage) ;
2. le DNS donne-t-il les bons noms ? (`dig MX`, `dig A`, `dig -x`) ;
3. que répond le serveur, commande par commande ? (`swaks`, ou à la main) ;
4. que dit le journal pour cet identifiant de file ? (`status=`, raison entre parenthèses) ;
5. où le message a-t-il été rangé ? (`/home/*/Maildir/new/`, `/var/mail/`, `postqueue -p`) ;
6. comparer la configuration effective à ce qu'on croit avoir écrit (`postconf -n`, `doveconf -n`).

**Erreurs courantes :**

| symptôme | cause habituelle |
|----------|------------------|
| `Relay access denied` | le client n'est ni dans `mynetworks` ni authentifié, et le domaine n'est pas dans `mydestination` |
| relais accepté pour n'importe qui | `mynetworks` trop large (`0.0.0.0/0`) : relais ouvert |
| `User unknown in local recipient table` | compte inexistant, alias non compilé (`newaliases`), `recipient_delimiter` absent |
| `Name service error` / `Host or domain name not found` | pas de MX ni de A pour le domaine : DNS |
| `Connection refused` / `Connection timed out`, `status=deferred` | le MX ne répond pas ; le message attend dans `deferred` |
| `mail for alpha.tp loops back to myself` | le MX pointe vers ce serveur mais `alpha.tp` n'est pas dans `mydestination` |
| `SASL authentication failed` (côté client : `smtp_sasl_password_maps`) | mot de passe faux, table non compilée, clé différente de `relayhost` |
| `Sender address rejected: not owned by user` | l'adresse d'expéditeur n'appartient pas au compte authentifié : réécriture des adresses |
| `warning: ... is not a fully qualified name` | `myhostname` n'est pas réglé |
| message accepté mais introuvable | `home_mailbox` non réglé : regarder `/var/mail/$user` |
| `Unknown setting: mail_location` au démarrage de Dovecot | un réglage de Dovecot 2.3 (section @@ref:imap@@) |
| Dovecot répond mais la boîte de réception est vide | `mail_inbox_path` ne désigne pas le Maildir où Postfix dépose |
""": """

**The log first.** `/var/log/mail.log` (or `journalctl -u postfix -f`) tells the story of each message
in four to six lines linked by the queue identifier:

```
smtpd[900]: connect from pc2.beta.tp[198.51.100.20]
smtpd[900]: 40F661880F0: client=pc2.beta.tp[198.51.100.20]
cleanup[904]: 40F661880F0: message-id=<20261123101206.000894@pc2>
qmgr[892]: 40F661880F0: from=<bob@beta.tp>, size=422, nrcpt=1 (queue active)
local[905]: 40F661880F0: to=<alice@alpha.tp>, relay=local, delay=0.46, dsn=2.0.0,
           status=sent (delivered to maildir)
qmgr[892]: 40F661880F0: removed
```

**On the wire.** `tcpdump -n -A -i eth0 port 25` shows the dialogue in clear (`-A` prints the text),
`tshark -i eth0 -Y smtp` decodes it; after STARTTLS only TLS can be seen, which is the point.

**A troubleshooting method.** Follow the message in the order in which it travels, and check each step
before moving on to the next:

1. is the service running and listening where it should? (`systemctl status`, `ss -tlnp`, the end of
   `journalctl -u ...`: a configuration error is written there at start-up);
2. does the DNS give the right names? (`dig MX`, `dig A`, `dig -x`);
3. what does the server answer, command by command? (`swaks`, or by hand);
4. what does the log say for this queue identifier? (`status=`, reason in brackets);
5. where was the message stored? (`/home/*/Maildir/new/`, `/var/mail/`, `postqueue -p`);
6. compare the effective configuration with what you think you wrote (`postconf -n`, `doveconf -n`).

**Common errors:**

| symptom | usual cause |
|---------|-------------|
| `Relay access denied` | the client is neither in `mynetworks` nor authenticated, and the domain is not in `mydestination` |
| relaying accepted for anyone | `mynetworks` too wide (`0.0.0.0/0`): open relay |
| `User unknown in local recipient table` | account does not exist, alias table not rebuilt (`newaliases`), `recipient_delimiter` missing |
| `Name service error` / `Host or domain name not found` | no MX and no A for the domain: DNS |
| `Connection refused` / `Connection timed out`, `status=deferred` | the MX does not answer; the message waits in `deferred` |
| `mail for alpha.tp loops back to myself` | the MX points to this server but `alpha.tp` is not in `mydestination` |
| `SASL authentication failed` (client side: `smtp_sasl_password_maps`) | wrong password, table not compiled, key different from `relayhost` |
| `Sender address rejected: not owned by user` | the sender address does not belong to the authenticated account: address rewriting |
| `warning: ... is not a fully qualified name` | `myhostname` is not set |
| message accepted but nowhere to be found | `home_mailbox` not set: look in `/var/mail/$user` |
| `Unknown setting: mail_location` when Dovecot starts | a Dovecot 2.3 setting (section @@ref:imap@@) |
| Dovecot answers but the inbox is empty | `mail_inbox_path` does not name the Maildir Postfix delivers into |
""",
        "Organisation du TP": "Organisation of the lab",
        """
Lisez l'onglet **Informations** : il présente le courrier électronique, le protocole SMTP, Postfix et
Dovecot. Vous administrez le courrier de plusieurs domaines :

- **`alpha.tp`**, le vôtre, sur `lan1` : le serveur de courrier `mx1`, le poste `pc1` d'Alice et le
  serveur DNS `dns1` (déjà en service : `dig @dns1 A mx1.alpha.tp`). Postfix et Dovecot sont installés
  sur `mx1` et `pc1` mais **rien n'est configuré** (le compte `alice` existe déjà sur `mx1`) ;
- sur `wan`, « l'extérieur » : le serveur `mx2` de **`beta.tp`** (Postfix + Dovecot, **déjà configuré**,
  ne le modifiez pas ; vous pouvez y lire `/var/log/mail.log` et les boîtes `/home/*/Maildir`) et le
  poste `pc2` de Bob (`mutt` y est réglé sur sa boîte) ; **`relay`** = `smtp.isp.tp`, le relais de
  votre fournisseur d'accès (déjà configuré, n'y touchez pas) ; **`mx3`**, le serveur de l'association
  **`gamma.tp`** que vous administrez aussi : Postfix y fonctionne déjà ; **`mx4`**, le serveur de
  **`zeta.tp`**, en panne (le bonus).

Le routeur `r1` relie les deux réseaux. Tous les noms sont servis par `dns1`. Chaque partie se fait
sur sa propre machine et s'évalue seule : vous pouvez les faire dans l'ordre que vous voulez (l'ordre
proposé est celui du cours).
""": """
Read the **Informations** tab: it presents electronic mail, the SMTP protocol, Postfix and Dovecot. You
administer the mail of several domains:

- **`alpha.tp`**, yours, on `lan1`: the mail server `mx1`, Alice's host `pc1` and the DNS server `dns1`
  (already in service: `dig @dns1 A mx1.alpha.tp`). Postfix and Dovecot are installed on `mx1` and
  `pc1` but **nothing is configured** (the account `alice` already exists on `mx1`);
- on `wan`, "the outside": the server `mx2` of **`beta.tp`** (Postfix + Dovecot, **already configured**,
  do not change it; you may read `/var/log/mail.log` and the mailboxes `/home/*/Maildir` there) and
  Bob's host `pc2` (`mutt` is set up there for his mailbox); **`relay`** = `smtp.isp.tp`, the relay of
  your Internet service provider (already configured, do not touch it); **`mx3`**, the server of the
  association **`gamma.tp`**, which you also administer: Postfix already works there; **`mx4`**, the
  server of **`zeta.tp`**, broken (the bonus).

The router `r1` connects the two networks. All the names are served by `dns1`. Each part is done on its
own machine and graded on its own: you may do them in any order you like (the order proposed is that of
the course).
""",
        """
Comptes utilisateurs :
""": """
User accounts:
""",
        """
Les réponses aux questions et l'état des serveurs sont évalués automatiquement (bouton
d'évaluation) : l'évaluation **envoie elle-même des messages de test** (expéditeurs `h1@alpha.tp`,
`h2@beta.tp`, sujet `[SRE] ...`), en dépose dans certaines boîtes, puis les efface ; ils apparaissent
dans les journaux, c'est normal. Les mots de passe, la phrase secrète et l'alias demandés sont propres
à votre instance du TP. Après chaque modification d'un fichier de configuration, **relancez le
service** et vérifiez dans le journal qu'il a bien démarré.
""": """
The answers to the questions and the state of the servers are graded automatically (evaluation
button): the evaluation **sends test messages itself** (senders `h1@alpha.tp`, `h2@beta.tp`, subject
`[SRE] ...`), drops some into certain mailboxes, then removes them; they show up in the logs, this is
normal. The passwords, the secret sentence and the alias asked for are specific to your instance of the
lab. After each change to a configuration file, **restart the service** and check in the log that it
started properly.
""",
        "Partie 1 — Le protocole SMTP à la main": "Part 1 — The SMTP protocol by hand",
        "Le protocole SMTP à la main": "The SMTP protocol by hand",
        """
Le serveur `mx2.beta.tp` reçoit le courrier de `beta.tp`. Depuis `pc1` :

1. vérifiez que `dig +short MX beta.tp` puis `dig +short mx2.beta.tp` désignent bien `mx2` ;
2. ouvrez une connexion SMTP **à la main** avec `nc -C mx2.beta.tp 25` et envoyez un message à
   `bob@beta.tp` de la part de `alice@alpha.tp` (section @@ref:smtp@@ de l'onglet Informations). Le corps du
   message doit contenir la phrase secrète ci-dessous. Notez le code de chaque réponse ;
3. essayez ensuite `RCPT TO:<inconnu@beta.tp>` puis `RCPT TO:<bob@alpha.tp>` et observez les réponses ;
4. sur `pc2`, lisez le message avec `mutt`, ou sur `mx2` directement dans `/home/bob/Maildir/new/`.
   Comparez les en-têtes reçus (`Return-Path:`, `Received:`) à ce que vous avez tapé ;
5. recommencez avec `swaks --to bob@beta.tp --from alice@alpha.tp --server mx2.beta.tp` en
   regardant le dialogue, et avec `tcpdump -n -A port 25` sur `pc1` dans un second terminal.
""": """
The server `mx2.beta.tp` receives the mail of `beta.tp`. From `pc1`:

1. check that `dig +short MX beta.tp` then `dig +short mx2.beta.tp` do name `mx2`;
2. open an SMTP connection **by hand** with `nc -C mx2.beta.tp 25` and send a message to
   `bob@beta.tp` on behalf of `alice@alpha.tp` (section @@ref:smtp@@ of the Informations tab). The body of
   the message must contain the secret sentence below. Note the code of each reply;
3. then try `RCPT TO:<inconnu@beta.tp>` then `RCPT TO:<bob@alpha.tp>` and observe the replies;
4. on `pc2`, read the message with `mutt`, or on `mx2` directly in `/home/bob/Maildir/new/`.
   Compare the headers received (`Return-Path:`, `Received:`) with what you typed;
5. do it again with `swaks --to bob@beta.tp --from alice@alpha.tp --server mx2.beta.tp` while
   watching the dialogue, and with `tcpdump -n -A port 25` on `pc1` in a second terminal.
""",
        """
**Indice 1.** Un dialogue complet et le rôle de chaque commande sont dans la section @@ref:smtp@@ ; ce que l'on tape
après `DATA` (en-têtes, ligne vide, corps) est décrit au début de la section @@ref:message@@.
""": """
**Hint 1.** A complete dialogue and the role of each command are in section @@ref:smtp@@; what is typed after
`DATA` (headers, empty line, body) is described at the beginning of section @@ref:message@@.
""",
        """
**Indice 2.**

- `mx2` ne répond plus après le point final : le `-C` de `nc` a été oublié. Chaque ligne finit alors par
  LF au lieu de CRLF, et `mx2` ne reconnaît pas le point. `Ctrl-C`, puis recommencez avec `nc -C`, ou
  avec `telnet`.
- Attendez la réponse à chaque commande avant de taper la suivante. Un `RCPT TO` refusé (étape 3) ne
  ferme pas le dialogue : tapez-en un autre aussitôt. Après le point final, en revanche, le serveur
  attend un nouvel expéditeur (`Error: need MAIL command`).
- La phrase secrète va dans le **corps**, après la ligne vide. Avec `swaks`, le corps se donne avec
  `--body` : sans cette option, le message ne contient que `This is a test mailing`.
""": """
**Hint 2.**

- `mx2` no longer answers after the final dot: the `-C` of `nc` was forgotten. Each line then ends with LF
  instead of CRLF, and `mx2` does not recognise the dot. `Ctrl-C`, then start again with `nc -C`, or with
  `telnet`.
- Wait for the reply to each command before typing the next one. A refused `RCPT TO` (step 3) does not
  close the dialogue: type another one at once. After the final dot, however, the server expects a new
  sender (`Error: need MAIL command`).
- The secret sentence goes into the **body**, after the empty line. With `swaks`, the body is given with
  `--body`: without this option, the message only contains `This is a test mailing`.
""",
        """
**Indice 3.** Sur `pc1`, ouvrez la connexion :

```
nc -C mx2.beta.tp 25
```

et, une fois la bannière affichée, tapez ces lignes une par une :

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: test

{secret}
.
QUIT
```
""": """
**Hint 3.** On `pc1`, open the connection:

```
nc -C mx2.beta.tp 25
```

and, once the banner is displayed, type these lines one by one:

```
EHLO pc1.alpha.tp
MAIL FROM:<alice@alpha.tp>
RCPT TO:<bob@beta.tp>
DATA
From: alice@alpha.tp
To: bob@beta.tp
Subject: test

{secret}
.
QUIT
```
""",
        """
**Le dialogue.** Codes de réponse observés :

- à la connexion (bannière) : @@{code_banner:[0-9]+}@@ ; après `DATA` : @@{code_data:[0-9]+}@@ ;
  après le point final : @@{code_end:[0-9]+}@@ ; après `QUIT` : @@{code_quit:[0-9]+}@@
- ce qui décide à qui le message est remis :
  @@{routing:>les commandes de l'enveloppe (MAIL FROM, RCPT TO)|les en-têtes From: et To: du message|l'en-tête Subject:}@@
- l'en-tête `Return-Path:` ajouté à la remise reprend : @@{return_path:>MAIL FROM|RCPT TO|From:|Reply-To:}@@
- ports TCP : SMTP entre serveurs @@{port_smtp:[0-9]+}@@, soumission @@{port_submission:[0-9]+}@@,
  IMAP @@{port_imap:[0-9]+}@@, IMAP en TLS implicite @@{port_imaps:[0-9]+}@@
""": """
**The dialogue.** Reply codes observed:

- on connection (banner): @@{code_banner:[0-9]+}@@; after `DATA`: @@{code_data:[0-9]+}@@;
  after the final dot: @@{code_end:[0-9]+}@@; after `QUIT`: @@{code_quit:[0-9]+}@@
- what decides to whom the message is delivered:
  @@{routing:>the envelope commands (MAIL FROM, RCPT TO)>>>les commandes de l'enveloppe (MAIL FROM, RCPT TO)|the From: and To: headers of the message>>>les en-têtes From: et To: du message|the Subject: header>>>l'en-tête Subject:}@@
- the `Return-Path:` header added at delivery repeats: @@{return_path:>MAIL FROM|RCPT TO|From:|Reply-To:}@@
- TCP ports: SMTP between servers @@{port_smtp:[0-9]+}@@, submission @@{port_submission:[0-9]+}@@,
  IMAP @@{port_imap:[0-9]+}@@, IMAP over implicit TLS @@{port_imaps:[0-9]+}@@
""",
        """
**Indice 1.**

- Les codes sont les trois premiers chiffres des réponses de `mx2` dans votre dialogue ; celui du point
  final est au début de la ligne qui le suit.
- Pour les deux listes, lisez le paragraphe « Enveloppe et en-têtes » de la section @@ref:smtp@@. Pour
  vérifier : envoyez un message dont le `From:` n'est pas l'adresse donnée dans l'enveloppe, et regardez
  laquelle des deux est dans `Return-Path:` (`/home/bob/Maildir/new/` sur `mx2`).
- Les ports sont dans le tableau de la section @@ref:actors@@.
""": """
**Hint 1.**

- The codes are the first three digits of the replies of `mx2` in your dialogue; the one of the final dot
  is at the beginning of the line that follows it.
- For the two lists, read the paragraph "Envelope and headers" of section @@ref:smtp@@. To check: send a
  message whose `From:` is not the address given in the envelope, and look at which of the two is in
  `Return-Path:` (`/home/bob/Maildir/new/` on `mx2`).
- The ports are in the table of section @@ref:actors@@.
""",
        "le message tapé à la main est dans la boîte de bob sur mx2 (venu de pc1)": "the hand-typed message is in bob's mailbox on mx2 (coming from pc1)",
        "codes de réponse du dialogue SMTP": "reply codes of the SMTP dialogue",
        "enveloppe et en-têtes": "envelope and headers",
        "ports des protocoles du courrier": "ports of the mail protocols",
        "Partie 2 — Le DNS du courrier : l'enregistrement MX": "Part 2 — The DNS of mail: the MX record",
        "Le DNS du courrier : l'enregistrement MX de alpha.tp": "The DNS of mail: the MX record of alpha.tp",
        """
Le courrier destiné à `alpha.tp` ne peut pas arriver : le domaine n'a pas d'enregistrement **MX**
(section @@ref:mx@@ de l'onglet Informations).

1. depuis `pc1`, observez `dig +short MX beta.tp`, `dig +short MX alpha.tp` (pas de réponse) et
   `dig -x` sur l'adresse de `mx2` ;
2. sur `dns1`, ajoutez dans `/etc/unbound/unbound.conf.d/alpha-tp.conf` l'enregistrement MX de
   `alpha.tp` désignant `mx1.alpha.tp` (priorité 10) ; `unbound-control reload`, puis vérifiez avec
   `dig` depuis `pc1` et depuis `pc2`.
""": """
Mail for `alpha.tp` cannot arrive: the domain has no **MX** record
(section @@ref:mx@@ of the Informations tab).

1. from `pc1`, observe `dig +short MX beta.tp`, `dig +short MX alpha.tp` (no answer) and
   `dig -x` on the address of `mx2`;
2. on `dns1`, add to `/etc/unbound/unbound.conf.d/alpha-tp.conf` the MX record of `alpha.tp`
   naming `mx1.alpha.tp` (priority 10); `unbound-control reload`, then check with `dig` from `pc1`
   and from `pc2`.
""",
        """
**Indice 1.** Le fichier à compléter et la forme d'une ligne `local-data` sont à la fin de la section @@ref:mx@@.
""": """
**Hint 1.** The file to complete and the form of a `local-data` line are at the end of section @@ref:mx@@.
""",
        """
**Indice 2.**

- Une seule ligne, de la même forme que celles du fichier : l'enregistrement entier entre guillemets
  doubles, la priorité entre `MX` et le nom du serveur.
- Lancez `unbound-checkconf` **avant** `unbound-control reload` : un enregistrement mal écrit
  (`Bad local-data RR`) arrête `unbound`, et plus aucun nom du TP n'est résolu. Dans ce cas, corrigez le
  fichier puis relancez le serveur avec `unbound -c /etc/unbound/unbound.conf`.
- Tant que la configuration n'est pas rechargée, `dig +short MX alpha.tp` ne répond toujours rien.
""": """
**Hint 2.**

- A single line, of the same form as those of the file: the whole record between double quotes, the
  priority between `MX` and the name of the server.
- Run `unbound-checkconf` **before** `unbound-control reload`: a badly written record (`Bad local-data
  RR`) stops `unbound`, and no name of the lab is resolved any more. In that case, correct the file, then
  start the server again with `unbound -c /etc/unbound/unbound.conf`.
- As long as the configuration has not been reloaded, `dig +short MX alpha.tp` still answers nothing.
""",
        """
**Indice 3.** Sur `dns1`, à la fin de `/etc/unbound/unbound.conf.d/alpha-tp.conf` :

```
{record}
```

puis :

```
unbound-checkconf
unbound-control reload
dig +short MX alpha.tp
```
""": """
**Hint 3.** On `dns1`, at the end of `/etc/unbound/unbound.conf.d/alpha-tp.conf`:

```
{record}
```

then:

```
unbound-checkconf
unbound-control reload
dig +short MX alpha.tp
```
""",
        """
**Questions.**

- ce que répond `dig +short -x` sur l'adresse de `mx2` : @@{ptr_mx2:[0-9A-Za-z. -]+}@@
- le nombre d'un enregistrement MX :
  @@{priority:>le MX de plus petite valeur est essayé en premier|le MX de plus grande valeur est essayé en premier|l'ordre n'a pas d'importance, les MX sont tirés au sort}@@
- un MX doit désigner : @@{mx_target:>un nom ayant un enregistrement A|une adresse IP|un CNAME|un enregistrement TXT}@@
- quand un domaine n'a aucun MX :
  @@{no_mx:>le courrier est tenté sur l'adresse A du domaine lui-même|le courrier est refusé par l'expéditeur|le courrier est remis au serveur racine|le courrier est envoyé au MX du domaine parent}@@
""": """
**Questions.**

- what `dig +short -x` answers for the address of `mx2`: @@{ptr_mx2:[0-9A-Za-z. -]+}@@
- the number of an MX record:
  @@{priority:>the MX with the lowest value is tried first>>>le MX de plus petite valeur est essayé en premier|the MX with the highest value is tried first>>>le MX de plus grande valeur est essayé en premier|the order does not matter, the MXs are drawn at random>>>l'ordre n'a pas d'importance, les MX sont tirés au sort}@@
- an MX must name: @@{mx_target:>a name that has an A record>>>un nom ayant un enregistrement A|an IP address>>>une adresse IP|a CNAME>>>un CNAME|a TXT record>>>un enregistrement TXT}@@
- when a domain has no MX at all:
  @@{no_mx:>delivery is attempted to the A address of the domain itself>>>le courrier est tenté sur l'adresse A du domaine lui-même|the mail is rejected by the sender>>>le courrier est refusé par l'expéditeur|the mail is delivered to the root server>>>le courrier est remis au serveur racine|the mail is sent to the MX of the parent domain>>>le courrier est envoyé au MX du domaine parent}@@
""",
        """
**Indice 1.** L'adresse de `mx2` est dans le tableau de la question « Organisation du TP » : sur `pc1`, `dig +short -x`
suivi de cette adresse, et recopiez le nom affiché. Les trois listes se remplissent avec le paragraphe qui
suit l'exemple d'enregistrements, dans la section @@ref:mx@@.
""": """
**Hint 1.** The address of `mx2` is in the table of the question about the organisation of the lab: on `pc1`,
`dig +short -x` followed by this address, and copy the name displayed. The three lists are answered by the
paragraph after the example of records, in section @@ref:mx@@.
""",
        "l'enregistrement MX de alpha.tp désigne mx1.alpha.tp": "the MX record of alpha.tp names mx1.alpha.tp",
        "le nom inverse de mx2": "the reverse name of mx2",
        "MX : priorité, cible, absence": "MX: priority, target, absence",
        "Partie 3 — Postfix : le serveur de courrier de alpha.tp": "Part 3 — Postfix: the mail server of alpha.tp",
        "Postfix sur mx1 : recevoir et relayer le courrier de alpha.tp": "Postfix on mx1: receiving and relaying the mail of alpha.tp",
        """
Faites de `mx1` le serveur de courrier de `alpha.tp` (sections @@ref:postfix@@ et @@ref:relay@@ de l'onglet
Informations) :

1. dans `/etc/postfix/main.cf` (`postconf -e`), réglez `myhostname`, `mydomain`, `myorigin` (ou
   `/etc/mailname`), `mydestination` (le serveur reçoit le courrier de `alpha.tp`), `mynetworks`
   (les machines de `lan1` peuvent relayer) et `home_mailbox = Maildir/` ; `inet_interfaces` doit
   permettre d'écouter sur le réseau ;
2. lancez Postfix (`systemctl restart postfix`), vérifiez le journal et `ss -tlnp` ;
3. depuis `pc2`, envoyez avec `swaks` un message à `alice@alpha.tp` directement à `mx1`
   (`--server mx1.alpha.tp`), puis, si l'enregistrement MX de la partie 2 est en place, en passant
   par `mx2` (`--server mx2.beta.tp`). Suivez-les dans les journaux et retrouvez-les dans
   `/home/alice/Maildir/new/` ;
4. depuis `pc1`, envoyez un message à `bob@beta.tp` en passant par `mx1` (`--server mx1.alpha.tp`) :
   `mx1` doit le relayer vers `mx2`. Vérifiez qu'il arrive, puis que depuis `pc2` le même envoi **via
   `mx1`** est refusé (`Relay access denied`) : `mx1` n'est pas un relais ouvert.
""": """
Make `mx1` the mail server of `alpha.tp` (sections @@ref:postfix@@ and @@ref:relay@@ of the
Informations tab):

1. in `/etc/postfix/main.cf` (`postconf -e`), set `myhostname`, `mydomain`, `myorigin` (or
   `/etc/mailname`), `mydestination` (the server receives the mail of `alpha.tp`), `mynetworks`
   (the machines of `lan1` may relay) and `home_mailbox = Maildir/`; `inet_interfaces` must
   allow listening on the network;
2. start Postfix (`systemctl restart postfix`), check the log and `ss -tlnp`;
3. from `pc2`, send a message to `alice@alpha.tp` with `swaks` directly to `mx1`
   (`--server mx1.alpha.tp`), then, if the MX record of part 2 is in place, through
   `mx2` (`--server mx2.beta.tp`). Follow them in the logs and find them in
   `/home/alice/Maildir/new/`;
4. from `pc1`, send a message to `bob@beta.tp` through `mx1` (`--server mx1.alpha.tp`):
   `mx1` must relay it to `mx2`. Check that it arrives, then that the same send from `pc2` **via
   `mx1`** is refused (`Relay access denied`): `mx1` is not an open relay.
""",
        """
**Indice 1.** Le tableau des paramètres de `main.cf`, la commande `postconf` et ce qu'il faut relancer après un
changement sont dans la section @@ref:postfix@@ ; qui a le droit de relayer, dans la section @@ref:relay@@.
""": """
**Hint 1.** The table of the parameters of `main.cf`, the `postconf` command and what to restart after a change are
in section @@ref:postfix@@; who is allowed to relay, in section @@ref:relay@@.
""",
        """
**Indice 2.**

- Écrivez `postconf -e '…'` entre apostrophes : entre guillemets doubles, le shell remplacerait
  `$mydomain` par du vide. `postconf -x mydestination` montre la valeur une fois les variables développées.
- `ss -tlnp` ne montre pas le port 25 : Postfix est encore arrêté. `systemctl restart postfix` le démarre,
  et le relance s'il tournait déjà.
- `Relay access denied` depuis `pc2` pour `alice@alpha.tp` : `mx1` ne sait pas que `alpha.tp` est son
  domaine (`mydestination`). Le même refus depuis `pc1` pour `bob@beta.tp` : `lan1` n'est pas dans
  `mynetworks`. Ne mettez pas `wan` dans `mynetworks` : `pc2` pourrait alors relayer.
- `delivered to mailbox` dans le journal, au lieu de `delivered to maildir` : `home_mailbox` n'est pas
  réglé, le message est dans `/var/mail/alice`.
- `myorigin` est facile à oublier : par défaut il est lu dans `/etc/mailname`, qui contient ici
  `localhost.localdomain`.
""": """
**Hint 2.**

- Write `postconf -e '…'` between single quotes: between double quotes, the shell would replace
  `$mydomain` with nothing. `postconf -x mydestination` shows the value once the variables are expanded.
- `ss -tlnp` does not show port 25: Postfix is still stopped. `systemctl restart postfix` starts it, and
  restarts it if it was already running.
- `Relay access denied` from `pc2` for `alice@alpha.tp`: `mx1` does not know that `alpha.tp` is its domain
  (`mydestination`). The same refusal from `pc1` for `bob@beta.tp`: `lan1` is not in `mynetworks`. Do not
  put `wan` in `mynetworks`: `pc2` could then relay.
- `delivered to mailbox` in the log, instead of `delivered to maildir`: `home_mailbox` is not set, the
  message is in `/var/mail/alice`.
- `myorigin` is easy to forget: by default it is read from `/etc/mailname`, which contains
  `localhost.localdomain` here.
""",
        """
**Indice 3.** Sur `mx1` :

```
{postconf}
systemctl restart postfix
```
""": """
**Hint 3.** On `mx1`:

```
{postconf}
systemctl restart postfix
```
""",
        "Postfix écoute sur le port 25 de mx1": "Postfix listens on port 25 of mx1",
        "myhostname, mydomain et myorigin": "myhostname, mydomain and myorigin",
        "mydestination contient alpha.tp ; boîtes Maildir ; écoute sur le réseau": "mydestination contains alpha.tp; Maildir mailboxes; listening on the network",
        "mynetworks contient lan1 (et pas wan)": "mynetworks contains lan1 (and not wan)",
        "un message venu de wan pour alice@alpha.tp est accepté et rangé dans sa boîte": "a message from wan for alice@alpha.tp is accepted and stored in her mailbox",
        "mx1 relaie vers mx2 un message venu de lan1": "mx1 relays to mx2 a message coming from lan1",
        "mx1 refuse de relayer un message venu de wan": "mx1 refuses to relay a message coming from wan",
        "Partie 4 — Poste satellite : le relais authentifié du fournisseur": "Part 4 — Satellite host: the provider's authenticated relay",
        "Poste satellite : pc1 envoie par le relais authentifié du fournisseur": "Satellite host: pc1 sends through the provider's authenticated relay",
        """
`pc1` exécute des tâches automatiques qui envoient du courrier en tant que `root`. Votre fournisseur
d'accès bloque le port 25 sortant : tout doit passer par son relais **`smtp.isp.tp`**, sur le port
**587**, en TLS et authentifié avec le compte `alpha` (mot de passe dans le tableau de la première
question), et ce relais n'accepte que des expéditeurs `@alpha.tp` (sections @@ref:relay@@ et
@@ref:smarthost@@ de l'onglet Informations).

1. depuis `pc1`, regardez ce que le relais attend : `swaks --server smtp.isp.tp:587 --from
   alice@alpha.tp --to bob@beta.tp` (sans TLS ni authentification), puis avec `--tls --auth PLAIN
   --auth-user alpha` ;
2. faites de `pc1` un **poste satellite** : son Postfix n'écoute que sur `localhost`, ne reçoit rien
   (`mydestination` vide), donne le domaine `alpha.tp` aux adresses locales (`myorigin`) et confie tout
   au relais (`relayhost = [smtp.isp.tp]:587`) ;
3. donnez-lui le compte du relais : `smtp_sasl_auth_enable`, la table **`/etc/postfix/sasl_passwd`**
   (`postmap`, fichier en mode 600), `smtp_sasl_security_options = noanonymous`, et TLS obligatoire vers
   le relais (`smtp_tls_security_level = encrypt`) ;
4. le courrier de `root` doit sortir avec l'adresse **`noreply@alpha.tp`** (enveloppe et `From:`) :
   table `smtp_generic_maps` ;
5. relancez Postfix et testez : `echo test | mail -s essai bob@beta.tp` sur `pc1`, puis lisez le message
   chez Bob (sur `mx2`) : expéditeur et `Received:`. Suivez-le dans `/var/log/mail.log` de `pc1`.
""": """
`pc1` runs automatic jobs that send mail as `root`. Your Internet service provider blocks outgoing
port 25: everything must go through its relay **`smtp.isp.tp`**, on port **587**, over TLS and
authenticated with the account `alpha` (password in the table of the first question), and this relay
only accepts senders `@alpha.tp` (sections @@ref:relay@@ and @@ref:smarthost@@ of the Informations
tab).

1. from `pc1`, look at what the relay expects: `swaks --server smtp.isp.tp:587 --from
   alice@alpha.tp --to bob@beta.tp` (without TLS or authentication), then with `--tls --auth PLAIN
   --auth-user alpha`;
2. make `pc1` a **satellite host**: its Postfix listens only on `localhost`, receives nothing
   (`mydestination` empty), gives the domain `alpha.tp` to the local addresses (`myorigin`) and hands
   everything to the relay (`relayhost = [smtp.isp.tp]:587`);
3. give it the relay account: `smtp_sasl_auth_enable`, the table **`/etc/postfix/sasl_passwd`**
   (`postmap`, file in mode 600), `smtp_sasl_security_options = noanonymous`, and TLS made mandatory
   towards the relay (`smtp_tls_security_level = encrypt`);
4. the mail of `root` must go out with the address **`noreply@alpha.tp`** (envelope and `From:`):
   table `smtp_generic_maps`;
5. restart Postfix and test: `echo test | mail -s test bob@beta.tp` on `pc1`, then read the message
   at Bob's (on `mx2`): sender and `Received:`. Follow it in `/var/log/mail.log` of `pc1`.
""",
        """
**Indice 1.** Le poste satellite (`relayhost`, `inet_interfaces`, `mydestination`) est à la fin de la section
@@ref:relay@@ ; le compte du relais, la table des mots de passe et `smtp_generic_maps` sont dans la section
@@ref:smarthost@@. Le mot de passe du compte `alpha` est dans le tableau des comptes de la question
« Organisation du TP ».
""": """
**Hint 1.** The satellite host (`relayhost`, `inet_interfaces`, `mydestination`) is at the end of section
@@ref:relay@@; the account of the relay, the table of passwords and `smtp_generic_maps` are in section
@@ref:smarthost@@. The password of the account `alpha` is in the table of accounts of the question about
the organisation of the lab.
""",
        """
**Indice 2.** Après chaque essai, lisez la raison entre parenthèses à la fin de `/var/log/mail.log` de `pc1` :

- `open database /etc/postfix/….db: No such file or directory` : `postmap` n'a pas été lancé sur cette
  table. Le message attend dans la file ; `postqueue -f` le fait repartir une fois la table créée.
- `Recipient address rejected: Access denied` : `pc1` ne s'est pas authentifié. La clé de `sasl_passwd`
  doit être écrite exactement comme `relayhost`, crochets et port compris.
- `Sender address rejected: not owned by user alpha` : `root` sort avec un autre domaine que `alpha.tp`,
  réglez `myorigin`.

Pour `inet_interfaces`, un `reload` ne suffit pas : `systemctl restart postfix`, puis `ss -tlnp` ne doit
plus montrer que `127.0.0.1:25`. Cette commande démarre aussi Postfix, encore arrêté au début de cette
partie.
""": """
**Hint 2.** After each attempt, read the reason in parentheses at the end of `/var/log/mail.log` of `pc1`:

- `open database /etc/postfix/….db: No such file or directory`: `postmap` was not run on this table. The
  message waits in the queue; `postqueue -f` sends it off again once the table is created.
- `Recipient address rejected: Access denied`: `pc1` did not authenticate. The key of `sasl_passwd` must be
  written exactly like `relayhost`, brackets and port included.
- `Sender address rejected: not owned by user alpha`: `root` goes out with another domain than `alpha.tp`,
  set `myorigin`.

For `inet_interfaces`, a `reload` is not enough: `systemctl restart postfix`, then `ss -tlnp` must show only
`127.0.0.1:25`. This command also starts Postfix, still stopped at the beginning of this part.
""",
        """
**Indice 3.** Sur `pc1`, les deux tables :

```
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
```

puis la configuration :

```
{postconf}
systemctl restart postfix
```
""": """
**Hint 3.** On `pc1`, the two tables:

```
echo '{sasl}' > /etc/postfix/sasl_passwd
echo '{generic}' > /etc/postfix/generic
postmap /etc/postfix/sasl_passwd /etc/postfix/generic
chmod 600 /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.db
```

then the configuration:

```
{postconf}
systemctl restart postfix
```
""",
        """
**Questions.**

- le code de la réponse du relais à `MAIL FROM` sur le port 587, sans `STARTTLS` : @@{starttls_code:[0-9]+}@@
- pourquoi passer par le relais du fournisseur ?
  @@{why_relay:>le fournisseur bloque le port 25 sortant et ne relaie que pour ses clients authentifiés|le relais chiffre les messages jusqu'à la boîte du destinataire|le DNS ne permet pas à pc1 de trouver les MX|Postfix ne sait pas remettre un message sans relais}@@
""": """
**Questions.**

- the code of the relay's reply to `MAIL FROM` on port 587, without `STARTTLS`: @@{starttls_code:[0-9]+}@@
- why go through the provider's relay?
  @@{why_relay:>the provider blocks outgoing port 25 and relays only for its authenticated customers>>>le fournisseur bloque le port 25 sortant et ne relaie que pour ses clients authentifiés|the relay encrypts the messages all the way to the recipient's mailbox>>>le relais chiffre les messages jusqu'à la boîte du destinataire|the DNS does not let pc1 find the MXs>>>le DNS ne permet pas à pc1 de trouver les MX|Postfix cannot deliver a message without a relay>>>Postfix ne sait pas remettre un message sans relais}@@
""",
        """
**Indice 1.** Le code est au début de la réponse à `MAIL FROM` que `swaks` affiche sans `--tls` (la ligne marquée
`<**`). La raison du relais est au début de l'énoncé, et dans le premier paragraphe de la section
@@ref:smarthost@@.
""": """
**Hint 1.** The code is at the beginning of the reply to `MAIL FROM` that `swaks` displays without `--tls` (the line
marked `<**`). The reason for the relay is at the beginning of the question, and in the first paragraph of
section @@ref:smarthost@@.
""",
        "relayhost = smtp.isp.tp, port 587": "relayhost = smtp.isp.tp, port 587",
        "pc1 n'écoute que sur localhost et ne reçoit aucun domaine": "pc1 listens only on localhost and receives no domain",
        "authentification SASL du client : la table des mots de passe, en mode 600": "client SASL authentication: the password table, in mode 600",
        "TLS obligatoire vers le relais": "TLS mandatory towards the relay",
        "un message déposé sur pc1 arrive sur mx2, relayé par smtp.isp.tp en ESMTPSA": "a message handed in on pc1 reaches mx2, relayed by smtp.isp.tp with ESMTPSA",
        "le courrier de root sort avec l'adresse noreply@alpha.tp (enveloppe et From:)": "root's mail goes out with the address noreply@alpha.tp (envelope and From:)",
        "réponse sans STARTTLS": "reply without STARTTLS",
        "pourquoi un relais": "why a relay",
        "Partie 5 — Alias, redirection et adresses étendues": "Part 5 — Aliases, forwarding and extended addresses",
        "Alias, redirection et adresses étendues sur mx3 (gamma.tp)": "Aliases, forwarding and extended addresses on mx3 (gamma.tp)",
        """
Le serveur `mx3` de `gamma.tp` fonctionne déjà (Postfix, boîtes Maildir, comptes `erin` et `frank`).
Sur `mx3` (section @@ref:aliases@@ de l'onglet Informations) :

1. dans `/etc/aliases`, faites aboutir le courrier de `postmaster` et de `root` chez `erin`, et créez
   l'alias **`{alias}`** remis à la fois à `erin` et à `frank` ; compilez la table et vérifiez avec
   `postalias -q` ;
2. `frank` redirige son courrier vers `dave@beta.tp` : créez son `~/.forward` (vérifiez qu'il lui
   appartient) ;
3. activez les **adresses étendues** (`recipient_delimiter = +`) : un message pour
   `erin+news@gamma.tp` doit arriver chez `erin` ;
4. testez depuis `pc2` (`swaks --server mx3.gamma.tp --to ...`) et suivez les messages dans le journal
   de `mx3` ; regardez les en-têtes `Delivered-To:` et `X-Original-To:` du message pour
   `erin+news@gamma.tp`.
""": """
The server `mx3` of `gamma.tp` already works (Postfix, Maildir mailboxes, accounts `erin` and `frank`).
On `mx3` (section @@ref:aliases@@ of the Informations tab):

1. in `/etc/aliases`, make the mail of `postmaster` and of `root` end up with `erin`, and create
   the alias **`{alias}`**, delivered to both `erin` and `frank`; compile the table and check with
   `postalias -q`;
2. `frank` forwards his mail to `dave@beta.tp`: create his `~/.forward` (check that it belongs to
   him);
3. enable the **extended addresses** (`recipient_delimiter = +`): a message for
   `erin+news@gamma.tp` must reach `erin`;
4. test from `pc2` (`swaks --server mx3.gamma.tp --to ...`) and follow the messages in the log
   of `mx3`; look at the `Delivered-To:` and `X-Original-To:` headers of the message for
   `erin+news@gamma.tp`.
""",
        """
**Indice 1.** `/etc/aliases`, le fichier `.forward` et `recipient_delimiter` sont décrits dans cet ordre dans la section
@@ref:aliases@@.
""": """
**Hint 1.** `/etc/aliases`, the `.forward` file and `recipient_delimiter` are described in this order in section
@@ref:aliases@@.
""",
        """
**Indice 2.**

- `/etc/aliases` contient déjà `postmaster: root` : un alias peut mener à un autre, il ne manque que celui
  qui fait aboutir `root`.
- `postalias -q {alias} hash:/etc/aliases` qui n'affiche rien, ou `User unknown in local recipient table`
  pour `{alias}@gamma.tp` : la ligne est écrite, mais la table n'est pas compilée.
- La même erreur pour `erin+news@gamma.tp` : `recipient_delimiter` est encore vide (`postconf
  recipient_delimiter`).
- Un message qui reste chez `frank` : le journal dit pourquoi Postfix ignore le `.forward` (`has bad owner
  uid`, `is world writable`, `Permission denied`), comparez avec `ls -l /home/frank/.forward`. Quand il
  fonctionne, le journal montre `to=<dave@beta.tp>, orig_to=<frank@gamma.tp>`.
""": """
**Hint 2.**

- `/etc/aliases` already contains `postmaster: root`: an alias can lead to another one, only the one that
  gives `root` a destination is missing.
- `postalias -q {alias} hash:/etc/aliases` that displays nothing, or `User unknown in local recipient table`
  for `{alias}@gamma.tp`: the line is written, but the table is not compiled.
- The same error for `erin+news@gamma.tp`: `recipient_delimiter` is still empty (`postconf
  recipient_delimiter`).
- A message that stays with `frank`: the log says why Postfix ignores the `.forward` (`has bad owner uid`,
  `is world writable`, `Permission denied`), compare with `ls -l /home/frank/.forward`. When it works, the
  log shows `to=<dave@beta.tp>, orig_to=<frank@gamma.tp>`.
""",
        """
**Indice 3.** Sur `mx3`, à la fin de `/etc/aliases` :

```
root: erin
{alias}: erin, frank
```

puis :

```
newaliases
echo dave@beta.tp > /home/frank/.forward
chown frank: /home/frank/.forward
postconf -e 'recipient_delimiter = +'
systemctl reload postfix
```
""": """
**Hint 3.** On `mx3`, at the end of `/etc/aliases`:

```
root: erin
{alias}: erin, frank
```

then:

```
newaliases
echo dave@beta.tp > /home/frank/.forward
chown frank: /home/frank/.forward
postconf -e 'recipient_delimiter = +'
systemctl reload postfix
```
""",
        """
**Questions.**

- à quoi sert `newaliases` ?
  @@{newaliases:>construire la table /etc/aliases.db que Postfix lit réellement|recharger la configuration de Postfix|vérifier que les utilisateurs existent|envoyer un message de test à chaque alias}@@
- l'adresse de l'en-tête `X-Original-To:` du message pour `erin+news@gamma.tp` : @@{original_to:[A-Za-z0-9@.+-]+}@@
""": """
**Questions.**

- what is `newaliases` for?
  @@{newaliases:>build the /etc/aliases.db table that Postfix actually reads>>>construire la table /etc/aliases.db que Postfix lit réellement|reload the Postfix configuration>>>recharger la configuration de Postfix|check that the users exist>>>vérifier que les utilisateurs existent|send a test message to each alias>>>envoyer un message de test à chaque alias}@@
- the address of the `X-Original-To:` header of the message for `erin+news@gamma.tp`: @@{original_to:[A-Za-z0-9@.+-]+}@@
""",
        """
**Indice 1.** Le rôle de `newaliases` est dans le paragraphe qui suit l'exemple de `/etc/aliases`, dans la section
@@ref:aliases@@. Pour l'en-tête, envoyez le message de l'étape 4, puis sur `mx3` :
`grep -r X-Original-To /home/erin/Maildir/new/`.
""": """
**Hint 1.** The role of `newaliases` is in the paragraph after the example of `/etc/aliases`, in section
@@ref:aliases@@. For the header, send the message of step 4, then on `mx3`:
`grep -r X-Original-To /home/erin/Maildir/new/`.
""",
        "l'alias {alias} est compilé et un message qui lui est adressé arrive chez erin": "the alias {alias} is compiled and a message addressed to it reaches erin",
        "le courrier de postmaster arrive chez erin": "the mail of postmaster reaches erin",
        "un message pour frank est redirigé vers dave@beta.tp": "a message for frank is forwarded to dave@beta.tp",
        "recipient_delimiter = + ; un message pour erin+news@gamma.tp arrive chez erin": "recipient_delimiter = +; a message for erin+news@gamma.tp reaches erin",
        "X-Original-To": "X-Original-To",
        "rôle de newaliases": "role of newaliases",
        "Partie 6 — File d'attente et rapports d'erreur": "Part 6 — Queue and error reports",
        "File d'attente et rapports d'erreur sur mx3": "Queue and error reports on mx3",
        """
Sur `mx3` (section @@ref:queue@@ de l'onglet Informations), envoyez depuis le serveur lui-même
(`swaks --server 127.0.0.1 ...`, ou `mail`) :

1. un message de `erin@gamma.tp` à `x@delta.tp` : le domaine existe (`dig MX delta.tp`) mais son
   serveur ne répond pas. Observez le journal, puis `postqueue -p` ; **laissez ce message dans la
   file** (il est évalué) ;
2. un message de `erin@gamma.tp` à `inconnu@beta.tp` (compte inexistant) : regardez ce que `mx2`
   répond à `mx3` dans le journal de `mx3`, puis ce qu'Erin reçoit dans sa boîte quelques secondes plus
   tard (`/home/erin/Maildir/new/`) ;
3. affichez le message différé avec `postcat -q`, forcez une nouvelle tentative avec `postqueue -f`.
""": """
On `mx3` (section @@ref:queue@@ of the Informations tab), send from the server itself
(`swaks --server 127.0.0.1 ...`, or `mail`):

1. a message from `erin@gamma.tp` to `x@delta.tp`: the domain exists (`dig MX delta.tp`) but its
   server does not answer. Observe the log, then `postqueue -p`; **leave this message in the
   queue** (it is graded);
2. a message from `erin@gamma.tp` to `inconnu@beta.tp` (an account that does not exist): look at what
   `mx2` answers `mx3` in the log of `mx3`, then at what Erin receives in her mailbox a few seconds
   later (`/home/erin/Maildir/new/`);
3. show the deferred message with `postcat -q`, force a new attempt with `postqueue -f`.
""",
        """
**Indice 1.** Le sort d'un message que Postfix ne peut pas remettre et les commandes de la file sont dans la section
@@ref:queue@@ ; les options de `swaks`, à la fin de la section @@ref:smtp@@.
""": """
**Hint 1.** What happens to a message that Postfix cannot deliver and the commands of the queue are in section
@@ref:queue@@; the options of `swaks`, at the end of section @@ref:smtp@@.
""",
        """
**Indice 2.**

- Donnez l'expéditeur, avec `--from` pour `swaks` ou `-r` pour `mail` : sinon le message part au nom de
  `root@mx3`, et Erin ne reçoit rien.
- Envoyez depuis `mx3` lui-même : à une autre machine, il répond `Relay access denied` pour ces deux
  domaines.
- Comparez dans `/var/log/mail.log` les deux lignes `status=` et la raison entre parenthèses : l'une des
  erreurs est temporaire, l'autre définitive.
- N'effacez pas la file (`postsuper -d`) après vos essais.
""": """
**Hint 2.**

- Give the sender, with `--from` for `swaks` or `-r` for `mail`: otherwise the message goes out in the name
  of `root@mx3`, and Erin receives nothing.
- Send from `mx3` itself: to another machine, it answers `Relay access denied` for these two domains.
- Compare in `/var/log/mail.log` the two `status=` lines and the reason in parentheses: one of the errors
  is temporary, the other one final.
- Do not empty the queue (`postsuper -d`) after your tests.
""",
        """
**Indice 3.** Sur `mx3` :

```
swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp
swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp
```

et quelques secondes plus tard :

```
grep status= /var/log/mail.log
cat /home/erin/Maildir/new/*
```

L'identifiant à donner à `postcat -q` est au début de la ligne du message différé.
""": """
**Hint 3.** On `mx3`:

```
swaks --server 127.0.0.1 --from erin@gamma.tp --to x@delta.tp
swaks --server 127.0.0.1 --from erin@gamma.tp --to inconnu@beta.tp
```

and a few seconds later:

```
grep status= /var/log/mail.log
cat /home/erin/Maildir/new/*
```

The identifier to give to `postcat -q` is at the beginning of the line of the deferred message.
""",
        """
**Questions.**

- pourquoi le message pour `x@delta.tp` reste-t-il dans la file ?
  @@{reason:>le serveur MX de delta.tp refuse la connexion|le domaine delta.tp n'existe pas dans le DNS|l'utilisateur x est inconnu|mx3 n'a pas le droit de relayer}@@
- la commande qui affiche la file d'attente : @@{command:[a-zA-Z0-9 -]+}@@
- que devient ce message ?
  @@{fate:>Postfix réessaie périodiquement, puis renvoie un rapport d'échec à l'expéditeur|il est supprimé dès la première erreur|il est remis à l'administrateur (postmaster)|il attend indéfiniment}@@
- le message pour `inconnu@beta.tp` : code de réponse de `mx2` au `RCPT TO` : @@{bounce_code:[0-9]+}@@ ;
  expéditeur du rapport reçu par Erin : @@{bounce_sender:[A-Za-z@.-]+}@@
""": """
**Questions.**

- why does the message for `x@delta.tp` stay in the queue?
  @@{reason:>the MX server of delta.tp refuses the connection>>>le serveur MX de delta.tp refuse la connexion|the domain delta.tp does not exist in the DNS>>>le domaine delta.tp n'existe pas dans le DNS|the user x is unknown>>>l'utilisateur x est inconnu|mx3 is not allowed to relay>>>mx3 n'a pas le droit de relayer}@@
- the command that shows the queue: @@{command:[a-zA-Z0-9 -]+}@@
- what becomes of this message?
  @@{fate:>Postfix retries periodically, then returns a failure report to the sender>>>Postfix réessaie périodiquement, puis renvoie un rapport d'échec à l'expéditeur|it is deleted at the first error>>>il est supprimé dès la première erreur|it is delivered to the administrator (postmaster)>>>il est remis à l'administrateur (postmaster)|it waits indefinitely>>>il attend indéfiniment}@@
- the message for `inconnu@beta.tp`: reply code of `mx2` to the `RCPT TO`: @@{bounce_code:[0-9]+}@@;
  sender of the report Erin received: @@{bounce_sender:[A-Za-z@.-]+}@@
""",
        """
**Indice 1.**

- La raison est entre parenthèses après `status=`, sur la ligne de `x@delta.tp` du journal de `mx3`.
- La commande est dans le second tableau de la section @@ref:queue@@ ; ce que devient le message, dans le
  paragraphe entre les deux tableaux.
- Le code est le premier nombre après `said:`, sur la ligne de `inconnu@beta.tp` du journal ; l'expéditeur
  du rapport est dans son en-tête `From:` (la partie avant `@` suffit).
""": """
**Hint 1.**

- The reason is in parentheses after `status=`, on the line of `x@delta.tp` in the log of `mx3`.
- The command is in the second table of section @@ref:queue@@; what becomes of the message, in the
  paragraph between the two tables.
- The code is the first number after `said:`, on the line of `inconnu@beta.tp` in the log; the sender of
  the report is in its `From:` header (the part before `@` is enough).
""",
        "un message pour delta.tp attend dans la file différée de mx3 (connexion refusée)": "a message for delta.tp waits in the deferred queue of mx3 (connection refused)",
        "erin a reçu le rapport de non-remise pour inconnu@beta.tp": "erin received the non-delivery report for inconnu@beta.tp",
        "file d'attente : commande ; code 550 et expéditeur MAILER-DAEMON": "queue: command; code 550 and sender MAILER-DAEMON",
        "file d'attente : raison, devenir du message": "queue: reason, fate of the message",
        "Partie 7 — Lire les boîtes avec IMAP : Dovecot sur mx1": "Part 7 — Reading the mailboxes with IMAP: Dovecot on mx1",
        "Lire les boîtes avec IMAP : Dovecot sur mx1": "Reading the mailboxes with IMAP: Dovecot on mx1",
        """
Dovecot est installé sur `mx1` mais arrêté (section @@ref:imap@@ de l'onglet Informations) :

1. configurez-le (`/etc/dovecot/local.conf`, ou les fichiers de `conf.d/`) : écoute sur le réseau
   (`listen = *`), boîtes au format **Maildir** dans le répertoire personnel, le même que Postfix
   (`mail_driver`, `mail_path` et `mail_inbox_path`) ; les comptes Unix et le TLS de Debian
   (`STARTTLS` avec le certificat auto-signé) conviennent tels quels ;
2. lancez Dovecot (`systemctl restart dovecot`), vérifiez `doveconf -n`, `ss -tlnp`,
   `doveadm auth test alice` et `doveadm mailbox path -u alice INBOX` ;
3. depuis `pc1`, essayez `nc mx1.alpha.tp 143` puis `a LOGIN alice ...` : observez la réponse ; dialoguez
   ensuite en TLS avec `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` (`a LOGIN alice ...`,
   `b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT`), puis avec `mutt -f imap://alice@mx1.alpha.tp/`
   (`set ssl_starttls = yes` dans `~/.muttrc`) ;
4. sur `mx1`, observez ce que Dovecot a changé dans `/home/alice/Maildir/` (dossiers `new/` et
   `cur/`, fichiers `dovecot*`).
""": """
Dovecot is installed on `mx1` but stopped (section @@ref:imap@@ of the Informations tab):

1. configure it (`/etc/dovecot/local.conf`, or the files of `conf.d/`): listening on the network
   (`listen = *`), mailboxes in **Maildir** format in the home directory, the same as Postfix's
   (`mail_driver`, `mail_path` and `mail_inbox_path`); the Unix accounts and Debian's TLS
   (`STARTTLS` with the self-signed certificate) are fine as they are;
2. start Dovecot (`systemctl restart dovecot`), check `doveconf -n`, `ss -tlnp`,
   `doveadm auth test alice` and `doveadm mailbox path -u alice INBOX`;
3. from `pc1`, try `nc mx1.alpha.tp 143` then `a LOGIN alice ...`: observe the reply; then talk
   over TLS with `openssl s_client -connect mx1.alpha.tp:143 -starttls imap` (`a LOGIN alice ...`,
   `b SELECT INBOX`, `c FETCH 1 BODY[HEADER]`, `d LOGOUT`), then with `mutt -f imap://alice@mx1.alpha.tp/`
   (`set ssl_starttls = yes` in `~/.muttrc`);
4. on `mx1`, observe what Dovecot changed in `/home/alice/Maildir/` (folders `new/` and
   `cur/`, files `dovecot*`).
""",
        """
**Indice 1.** Les réglages à écrire, le fichier `local.conf` et les commandes de vérification sont dans la section
@@ref:imap@@ ; `dovecot.conf` n'est pas à modifier.
""": """
**Hint 1.** The settings to write, the file `local.conf` and the commands to check them are in section @@ref:imap@@;
`dovecot.conf` is not to be changed.
""",
        """
**Indice 2.**

- Quatre lignes suffisent. Les comptes et le TLS de Debian conviennent : n'ajoutez ni `passdb` ni `ssl`.
- Dovecot ne démarre pas : `journalctl -u dovecot -n 20` nomme le fichier et la ligne en cause.
  `Unknown setting` : un nom de la version 2.3, trouvé dans une documentation plus ancienne.
- `doveadm mailbox path -u alice INBOX` qui donne un chemin de `/var/mail` : `mail_inbox_path` manque, et
  Alice verrait une boîte vide.
- `ss -tlnp` ne montre pas le port 143 : Dovecot est encore arrêté. `systemctl restart dovecot`, la
  première fois comme après chaque changement.
""": """
**Hint 2.**

- Four lines are enough. The accounts and Debian's TLS are fine: add neither `passdb` nor `ssl`.
- Dovecot does not start: `journalctl -u dovecot -n 20` names the file and the line at fault. `Unknown
  setting`: a name of version 2.3, found in an older documentation.
- `doveadm mailbox path -u alice INBOX` that gives a path in `/var/mail`: `mail_inbox_path` is missing, and
  Alice would see an empty mailbox.
- `ss -tlnp` does not show port 143: Dovecot is still stopped. `systemctl restart dovecot`, the first time
  as after each change.
""",
        """
**Indice 3.** Sur `mx1`, dans `/etc/dovecot/local.conf` :

```
{dovecot}
```

puis :

```
systemctl restart dovecot
doveadm mailbox path -u alice INBOX
```
""": """
**Hint 3.** On `mx1`, in `/etc/dovecot/local.conf`:

```
{dovecot}
```

then:

```
systemctl restart dovecot
doveadm mailbox path -u alice INBOX
```
""",
        """
**Questions.**

- port d'IMAP en TLS implicite : @@{port_imaps:[0-9]+}@@
- où sont stockés les messages d'Alice sur `mx1` ?
  @@{storage:>/home/alice/Maildir|/var/mail/alice|/var/spool/postfix/alice|/etc/dovecot/alice}@@
- ce que répond Dovecot à `a LOGIN alice ...` sans TLS :
  @@{cleartext:>NO [PRIVACYREQUIRED] Cleartext authentication disallowed|OK Logged in|BAD Error in IMAP command|NO [AUTHENTICATIONFAILED] Authentication failed}@@
""": """
**Questions.**

- port of IMAP over implicit TLS: @@{port_imaps:[0-9]+}@@
- where are Alice's messages stored on `mx1`?
  @@{storage:>/home/alice/Maildir|/var/mail/alice|/var/spool/postfix/alice|/etc/dovecot/alice}@@
- what Dovecot answers to `a LOGIN alice ...` without TLS:
  @@{cleartext:>NO [PRIVACYREQUIRED] Cleartext authentication disallowed|OK Logged in|BAD Error in IMAP command|NO [AUTHENTICATIONFAILED] Authentication failed}@@
""",
        """
**Indice 1.**

- Le port est dans le tableau de la section @@ref:actors@@ ; `ss -tlnp` sur `mx1` montre ceux de Dovecot.
- L'emplacement est ce qu'affiche `doveadm mailbox path -u alice INBOX`, une fois Dovecot configuré.
- Pour la réponse à `LOGIN`, faites l'essai de l'étape 3 avec `nc` depuis `pc1`, et lisez la ligne qui
  commence par l'étiquette `a`.
""": """
**Hint 1.**

- The port is in the table of section @@ref:actors@@; `ss -tlnp` on `mx1` shows those of Dovecot.
- The location is what `doveadm mailbox path -u alice INBOX` displays, once Dovecot is configured.
- For the reply to `LOGIN`, do the test of step 3 with `nc` from `pc1`, and read the line that begins with
  the tag `a`.
""",
        "Dovecot écoute sur le port 143 de mx1": "Dovecot listens on port 143 of mx1",
        "boîtes Maildir : mail_driver, mail_path, mail_inbox_path": "Maildir mailboxes: mail_driver, mail_path, mail_inbox_path",
        "connexion IMAP d'alice acceptée (STARTTLS)": "alice's IMAP login accepted (STARTTLS)",
        "le message de test est visible par IMAP dans la boîte d'alice": "the test message is visible over IMAP in alice's mailbox",
        "port d'IMAPS": "IMAPS port",
        "emplacement des boîtes ; LOGIN sans TLS": "location of the mailboxes; LOGIN without TLS",
        "Bonus — Dépanner le serveur de zeta.tp": "Bonus — Troubleshooting the server of zeta.tp",
        "Bonus : dépanner le serveur de zeta.tp": "Bonus: troubleshoot the server of zeta.tp",
        """
Le serveur `mx4` de **`zeta.tp`** a été mal remonté après une migration. Les utilisateurs se
plaignent : `zoe@zeta.tp` ne reçoit plus rien, l'adresse `contact@zeta.tp` est « inconnue », le serveur
relaie le courrier de n'importe qui (il est déjà sur une liste noire !) et personne ne peut plus lire
sa boîte en IMAP. Le compte `zoe` et l'enregistrement MX de `zeta.tp` sont corrects.

Trouvez et corrigez les **quatre** pannes, sans réinstaller : la méthode et les erreurs courantes de la
section @@ref:diagnostic@@ de l'onglet Informations vous guident (journaux, `postconf -n`, `doveconf -n`,
`swaks` depuis `pc2`, `postalias -q`).
""": """
The server `mx4` of **`zeta.tp`** was badly rebuilt after a migration. The users complain:
`zoe@zeta.tp` no longer receives anything, the address `contact@zeta.tp` is "unknown", the server
relays anyone's mail (it is already on a blacklist!) and nobody can read their mailbox over IMAP any
more. The account `zoe` and the MX record of `zeta.tp` are correct.

Find and fix the **four** faults, without reinstalling: the method and the common errors of
section @@ref:diagnostic@@ of the Informations tab guide you (logs, `postconf -n`, `doveconf -n`,
`swaks` from `pc2`, `postalias -q`).
""",
        """
**Indice 1.** La méthode en six étapes et le tableau des erreurs courantes sont dans la section @@ref:diagnostic@@ ; les
paramètres en cause, dans les sections @@ref:postfix@@, @@ref:relay@@, @@ref:aliases@@ et @@ref:imap@@.
""": """
**Hint 1.** The method in six steps and the table of common errors are in section @@ref:diagnostic@@; the parameters
involved, in sections @@ref:postfix@@, @@ref:relay@@, @@ref:aliases@@ and @@ref:imap@@.
""",
        """
**Indice 2.** Traitez les quatre plaintes séparément, avec `swaks --server mx4.zeta.tp --from bob@beta.tp --to …` sur
`pc2` :

- `zoe@zeta.tp` : `mx4` accepte le message, puis son journal dit `mail for zeta.tp loops back to myself`.
  Comparez `postconf mydestination` avec celui de `mx3`, qui fonctionne.
- `contact@zeta.tp` : comparez la fin de `/etc/aliases` à ce qu'affiche `postalias -q contact
  hash:/etc/aliases`.
- `dave@beta.tp` : `mx4` doit répondre `Relay access denied` à `pc2`. Regardez quels clients désigne
  `postconf mynetworks`.
- L'IMAP : `systemctl status dovecot`, puis `journalctl -u dovecot -n 20`, qui nomme le fichier et la ligne.
""": """
**Hint 2.** Handle the four complaints separately, with `swaks --server mx4.zeta.tp --from bob@beta.tp --to …` on
`pc2`:

- `zoe@zeta.tp`: `mx4` accepts the message, then its log says `mail for zeta.tp loops back to myself`.
  Compare `postconf mydestination` with the one of `mx3`, which works.
- `contact@zeta.tp`: compare the end of `/etc/aliases` with what `postalias -q contact hash:/etc/aliases`
  displays.
- `dave@beta.tp`: `mx4` must answer `Relay access denied` to `pc2`. Look at which clients `postconf
  mynetworks` designates.
- IMAP: `systemctl status dovecot`, then `journalctl -u dovecot -n 20`, which names the file and the line.
""",
        """
**Indice 3.** Sur `mx4`, pour Postfix et les alias :

```
{postconf}
newaliases
systemctl restart postfix
```

Remplacez tout le contenu de `/etc/dovecot/local.conf` par :

```
{dovecot}
```

puis `systemctl restart dovecot`.
""": """
**Hint 3.** On `mx4`, for Postfix and the aliases:

```
{postconf}
newaliases
systemctl restart postfix
```

Replace the whole content of `/etc/dovecot/local.conf` with:

```
{dovecot}
```

then `systemctl restart dovecot`.
""",
        "un message pour zoe@zeta.tp est rangé dans sa boîte": "a message for zoe@zeta.tp is stored in her mailbox",
        "la table des alias de mx4 connaît contact": "mx4's alias table knows contact",
        "mx4 n'est plus un relais ouvert": "mx4 is no longer an open relay",
        "Dovecot démarre et zoe lit sa boîte en IMAP": "Dovecot starts and zoe reads her mailbox over IMAP",
    },
}
