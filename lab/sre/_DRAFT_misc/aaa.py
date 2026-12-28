"""AAA lab: authentication, authorization and accounting of a small company — FreeRADIUS (local
users, an LDAP directory, two-factor TOTP, the administration of network devices, EAP), 802.1X
on a Linux switch, and Kerberos (administering a realm, kerberized services, a workstation login,
a cross-realm trust as the bonus).

Topology: one LAN (``lan``) with the students' FreeRADIUS ``radius``, the reference RADIUS server
of the switch ``nac`` (pre-configured, no terminal), the directory ``ldap`` (pre-configured slapd,
no terminal), the KDC ``kdc`` (realm ``CORP.LAN`` created by ``initial``), the bonus KDC ``kdc2``
(empty), the server ``srv`` (ssh + Apache to kerberize), the workstation ``ws`` (pam_krb5), the
network device ``router`` (pam_radius), the switch ``sw`` (``br0`` over eth0-eth3) and the hidden
probe ``probe``; three access ports ``port1``-``port3`` between ``sw`` and ``pc1`` (PEAP),
``pc2`` (EAP-TLS) and ``pc3`` (no 802.1X: must stay locked out).  Every machine runs the
``identity13`` image (``init13`` + FreeRADIUS, hostapd, wpa_supplicant, eapol_test, MIT Kerberos,
pam_krb5, pam_radius_auth, mod_auth_gssapi, oathtool, and the mail servers of the mail labs).

Parts (each one independent: its own machine or its own accounts; the parts on ``radius`` are
graded through the ``localhost`` client of the installed ``clients.conf``, except the first one
which declares ``sw``): 1. FreeRADIUS first steps; 2. FreeRADIUS on LDAP (authorization by
group); 3. two-factor TOTP; 4. administration of ``router`` through RADIUS; 5. EAP (PEAP and
EAP-TLS) on ``radius``; 6. 802.1X on ``sw`` with ``nac``; 7. administering the realm on ``kdc``;
8. kerberized services on ``srv``; 9. Kerberos login on ``ws``; bonus: the realm
``LAB.CORP.LAN`` on ``kdc2`` and a one-way trust towards ``CORP.LAN``.
"""
import random
import re
import secrets
import shlex
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List, Sequence, Tuple

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_mac_address
from bridging import normalize_mac
from openldap import (
    LDAPI_URI, install_login_probe, ldapmodify_cmd, ldappasswd_cmd, login_probe, render_base_ldif,
    render_ou_ldif, render_person_ldif, render_posix_group_ldif, render_service_account_ldif,
    render_slapd_config_ldif, ssha_hash,
)
from radius import (
    CERT_DIR, CLIENTS_FILE, DETAIL_DIR, FREERADIUS_DIR, HUNTGROUPS_FILE, LOCALHOST_SECRET, USERS_FILE, Raw, auth_attrs,
    get_detail_records, ldap_group_policy, normalize_station_id, parse_radclient, radclient_cmd, radius_request,
    random_base32_secret, render_client, render_default_site, render_eap_module, render_huntgroup, render_ldap_module,
    render_users_entry, reset_cmd, restart_cmd, totp_shell,
)
from dot1x import (
    PAE_GROUP_ADDRESS, WPA_CTRL, eapol_test, get_all_sta, get_wpa_status, render_action_script, render_hostapd_wired,
    render_network_block, render_port_control_nft, render_wpa_supplicant_wired, station_authorized,
    supplicant_authorized,
)
from kerberos import (
    KADM5_ACL, KDC_CONF, KRB5_CONF, create_realm_cmds, get_keytab, get_policy, get_principal, gssapi_ssh,
    kadmin_cmd, kadmin_local_cmd, kinit_test, negotiate_curl, parse_http, plain_curl, render_kadm5_acl,
    render_kdc_conf, render_krb5_conf, start_kdc_cmd,
)
from tls import generate_ca_pem, generate_client_cert_pem, generate_server_cert_pem

default_language = 'fr'
tr = make_tr(default_language)

title = tr("AAA : RADIUS, 802.1X, double authentification et Kerberos",
           en="AAA: RADIUS, 802.1X, two-factor authentication and Kerberos")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the hidden probe and the reference servers.
export_kathara_project = False
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

DOMAIN = "corp.lan"
REALM = "CORP.LAN"
LAB_REALM = "LAB.CORP.LAN"
AAA_IMAGE = sre_docker_image("identity13")
#: Weight measured on the machines of this lab (FreeRADIUS, slapd, a KDC, hostapd: 41 MiB); the image weighs 8.
AAA_WEIGHT = 10
INIT_MACHINE = {'image': AAA_IMAGE, 'privileged': True, 'entrypoint': "/sbin/init", 'weight': AAA_WEIGHT}
PLAIN_MACHINE = {'image': AAA_IMAGE, 'weight': AAA_WEIGHT}
SYSTEMD_MACHINES = ('radius', 'nac', 'ldap', 'kdc', 'kdc2', 'srv', 'ws', 'router', 'sw', 'pc1', 'pc2')
LAN_MACHINES = ('router', 'sw', 'radius', 'nac', 'ldap', 'kdc', 'kdc2', 'srv', 'ws', 'probe')
PCS = ('pc1', 'pc2', 'pc3')
#: the host part of every address (the network is drawn at random)
HOST_PARTS = {'router': 1, 'sw': 2, 'radius': 10, 'nac': 11, 'ldap': 12, 'kdc': 20, 'kdc2': 21, 'srv': 30,
              'ws': 31, 'pc1': 101, 'pc2': 102, 'pc3': 103, 'probe': 250}
ACCESS_PORTS = {'pc1': 'eth1', 'pc2': 'eth2', 'pc3': 'eth3'}   # the port of sw each pc is plugged into
BRIDGE = "br0"
MAC_PREFIX = "02:53:52"
PROBE = 'probe'

# RADIUS -----------------------------------------------------------------------------------
NAC_DOT1X_USER = "jdoe"                  # pc1's PEAP account on nac
PC2_IDENTITY = f"pc2.{DOMAIN}"           # pc2's certificate (EAP-TLS on nac)
PROBE_TLS_CN = f"sre-probe.{DOMAIN}"     # the grader's EAP-TLS certificate (part 5)
DEVICES_HUNTGROUP = "devices"
NETADMINS = ("netadmin",)
GRADER_DIR = "/var/lib/sre-probe"        # radius: the grader's eapol_test files (root only)
CA_DIR = "/root/ca"                      # radius: the lab CA (certificate + key) for part 5
CLIENT_CA = "/etc/ssl/corp/ca.crt"       # pcs and probe
PC2_CERT = "/etc/ssl/corp/pc2.crt"
PC2_KEY = "/etc/ssl/corp/pc2.key"
PORT_TABLE, PORT_SET = "dot1x", "authorized"
ACTION_SCRIPT = "/usr/local/sbin/dot1x-port"
WPA_CONF = "/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf"
DOT1X_WAIT = 40                          # seconds the states of part 6 wait at most for the ports to open
PAM_RADIUS_CONF = "/etc/pam_radius_auth.conf"

# LDAP (the reference directory of part 2) -----------------------------------------------------
LDAP_SUFFIX = "dc=corp,dc=lan"
LDAP_ADMIN_DN = f"cn=admin,{LDAP_SUFFIX}"
LDAP_PEOPLE = f"ou=people,{LDAP_SUFFIX}"
LDAP_GROUPS = f"ou=groups,{LDAP_SUFFIX}"
LDAP_RADIUS_DN = f"cn=radius,{LDAP_SUFFIX}"
LDAP_ACCESS = ("to attrs=userPassword by self write by anonymous auth by * none",
               "to attrs=shadowLastChange by self write by * read",
               "to * by users read by * none")
STAFF_GROUP, GUEST_GROUP = "wifi-staff", "wifi-guests"

# Kerberos ------------------------------------------------------------------------------------
KRB_ADMIN = f"admin/admin@{REALM}"
HELPDESK = "helpdesk"
STAFF_POLICY = "staff"
POLICY_MIN_LENGTH, POLICY_MIN_CLASSES = 10, 3
HTTP_KEYTAB = "/etc/apache2/http.keytab"
PRIVATE_URL = f"http://srv.{DOMAIN}/private/"
PRIVATE_PAGE = "/var/www/html/private/index.php"
GSSAPI_CONF = "/etc/apache2/conf-available/private-gssapi.conf"
SSHD_KERBEROS_CONF = "/etc/ssh/sshd_config.d/kerberos.conf"
# The hostname of srv is the short "srv": with the strict check sshd only accepts host/srv@CORP.LAN
# (verified live), the keytab holds host/srv.corp.lan.
SSHD_KERBEROS_CONTENT = "GSSAPIAuthentication yes\nGSSAPICleanupCredentials yes\nGSSAPIStrictAcceptorCheck no\n"
RESEARCHER = "researcher"

#: (machine, network) -> macs.<key>: the fixed MAC addresses of the pcs
MAC_KEYS = {('pc1', 'port1'): 'pc1', ('pc2', 'port2'): 'pc2', ('pc3', 'port3'): 'pc3'}
_TOPOLOGY = {
    'lan': {'router': 0, 'sw': 0, 'radius': 0, 'nac': 0, 'ldap': 0, 'kdc': 0, 'kdc2': 0, 'srv': 0, 'ws': 0,
            'probe': 0},
    'port1': {'sw': 1, 'pc1': 0},
    'port2': {'sw': 2, 'pc2': 0},
    'port3': {'sw': 3, 'pc3': 0},
}


def fqdn(machine: str) -> str:
    return f"{machine}.{DOMAIN}"


def strong_password(length: int = 12) -> str:
    """Letters and digits with at least one lower case, one upper case letter and one digit (three
    character classes: what the Kerberos policy of part 7 asks)."""
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = ''.join(random.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def render_slapd_default(services: str) -> str:
    """``/etc/default/slapd`` (the Debian file without its comments)."""
    return ('SLAPD_CONF=\nSLAPD_USER="openldap"\nSLAPD_GROUP="openldap"\nSLAPD_PIDFILE=\n'
            f'SLAPD_SERVICES="{services}"\nSLAPD_SENTINEL_FILE=/etc/ldap/noslapd\nSLAPD_OPTIONS=""\n')


PRIVATE_PAGE_CONTENT = """<?php
header('Content-Type: text/plain');
echo "REMOTE_USER=" . ($_SERVER['REMOTE_USER'] ?? '') . "\\n";
?>
"""


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # the lab CA and the certificates it signed
    ca_cert: str = ""
    ca_key: str = ""
    nac_cert: str = ""
    nac_key: str = ""
    radius_cert: str = ""               # the solution's server certificate of part 5
    radius_key: str = ""
    pc2_cert: str = ""
    pc2_key: str = ""
    probe_tls_cert: str = ""            # the grader's EAP-TLS client (part 5)
    probe_tls_key: str = ""
    rogue_cert: str = ""                # a client certificate of another CA: must be refused
    rogue_key: str = ""
    # RADIUS secrets
    sw_secret: str = ""                 # part 1: sw on radius
    router_secret: str = ""             # part 4: router on radius
    nac_secret: str = ""                # part 6: sw on nac
    # the accounts (login -> password)
    passwords: dict = field(default_factory=dict)
    reply_message: str = ""             # part 1: bob's Reply-Message
    vlan_staff: int = 0                 # part 2
    vlan_guest: int = 0
    guest_timeout: int = 0
    totp_secret: str = ""               # part 3: remy's TOTP secret (base32)
    ldap_admin_password: str = ""
    ldap_radius_password: str = ""
    krb_master_password: str = ""
    probe_token: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        data.ca_cert, data.ca_key = generate_ca_pem(f"CA {DOMAIN}")
        data.nac_cert, data.nac_key = generate_server_cert_pem(data.ca_cert, data.ca_key, fqdn('nac'))
        data.radius_cert, data.radius_key = generate_server_cert_pem(data.ca_cert, data.ca_key, fqdn('radius'))
        data.pc2_cert, data.pc2_key = generate_client_cert_pem(data.ca_cert, data.ca_key, PC2_IDENTITY)
        data.probe_tls_cert, data.probe_tls_key = generate_client_cert_pem(data.ca_cert, data.ca_key, PROBE_TLS_CN)
        rogue_ca, rogue_ca_key = generate_ca_pem(f"CA rogue.{DOMAIN}")
        data.rogue_cert, data.rogue_key = generate_client_cert_pem(rogue_ca, rogue_ca_key, PROBE_TLS_CN)
        data.sw_secret = strong_password(12)
        data.router_secret = strong_password(12)
        data.nac_secret = strong_password(12)
        logins = ("alice", "bob", "emma", "hugo", "ines", "remy", "netadmin", "auditor", "rescue", "carol",
                  NAC_DOT1X_USER, "dev1", "dev2", "leaver", "nina", "omar", HELPDESK, "kadmin", RESEARCHER)
        data.passwords = {login: strong_password(12) for login in logins}
        data.reply_message = f"Bonjour bob, session {secrets.token_hex(3)}"
        data.vlan_staff = random.randint(10, 99)
        data.vlan_guest = random.randint(100, 199)
        data.guest_timeout = random.choice((1800, 3600, 5400, 7200))
        data.totp_secret = random_base32_secret()
        data.ldap_admin_password = strong_password(12)
        data.ldap_radius_password = strong_password(12)
        data.krb_master_password = strong_password(16)
        data.probe_token = secrets.token_hex(6)
        data.nets.lan = random_ipv4networks(masks=[24], from_private_network=True,
                                            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])[0]
        lan = data.nets.lan
        for m, host in HOST_PARTS.items():
            setattr(data.ips, m, IPv4Interface(f"{lan.network_address + host}/{lan.prefixlen}"))
        for key, mac in zip(sorted(set(MAC_KEYS.values())), random_mac_address(prefix=MAC_PREFIX, n=len(MAC_KEYS))):
            setattr(data.macs, key, mac)
        return data

    def pw(self, login: str) -> str:
        return self.passwords[login]

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)


def mac_text(mac) -> str:
    return normalize_mac(mac)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        'radius': {**INIT_MACHINE, 'color': 'lightblue'},
        'nac': {**INIT_MACHINE, 'color': 'lightgrey', 'allow_connection': False},
        'ldap': {**INIT_MACHINE, 'color': 'lightgrey', 'allow_connection': False},
        'kdc': {**INIT_MACHINE, 'color': 'lightsalmon'},
        'kdc2': {**INIT_MACHINE, 'color': 'lightsalmon'},
        'srv': {**INIT_MACHINE, 'color': 'lightgreen'},
        'ws': {**INIT_MACHINE, 'color': 'lightgreen'},
        'router': {**INIT_MACHINE, 'color': 'lightyellow'},
        'sw': {**INIT_MACHINE, 'color': 'lightyellow'},
        'pc1': {**INIT_MACHINE},
        'pc2': {**INIT_MACHINE},
        'pc3': {**PLAIN_MACHINE, 'color': 'mistyrose'},
        'probe': {**PLAIN_MACHINE, 'hidden': True, 'allow_connection': False},
    }
    _network_specs = {
        'lan': {'color': 'lightyellow'},
        'port1': {'mode': 'cable'},
        'port2': {'mode': 'cable'},
        'port3': {'mode': 'cable'},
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
        self.informations = self.course()

    def course(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("AAA : authentifier, autoriser, tracer"), tag="aaa")
            + tr("""
**AAA** désigne les trois services qu'un réseau d'entreprise rend à chaque accès (à un port de switch,
au Wi-Fi, au VPN, à la console d'un routeur, à un serveur) :

- **Authentication** (authentification) : qui êtes-vous ? Un mot de passe, un certificat, un code
  à usage unique, un ticket ;
- **Authorization** (autorisation) : qu'avez-vous le droit de faire ? Un VLAN, une durée de session,
  un niveau de privilège, l'accès refusé à certains équipements ;
- **Accounting** (comptabilité, traçabilité) : qu'avez-vous fait ? Début et fin de session, durée,
  volume, commandes passées.

Trois acteurs reviennent toujours : l'**utilisateur** (ou son poste, le *supplicant*), l'équipement
d'accès qui lui ouvre ou non la porte, le **NAS** (*Network Access Server* : switch, point d'accès,
concentrateur VPN, routeur, serveur ssh) et le **serveur d'authentification**, qui seul connaît les
comptes et la politique. Le NAS ne décide rien : il pose la question au serveur et applique la réponse.
Centraliser ainsi évite de créer les comptes sur chaque équipement, et permet de couper un accès partout
d'un seul geste.

Les protocoles : **RADIUS** (le plus répandu : accès réseau, VPN, Wi-Fi), **TACACS+** (Cisco,
administration des équipements, commande par commande), **Diameter** (successeur de RADIUS dans les
réseaux des opérateurs mobiles), **Kerberos** (authentification unique dans un parc de machines et de
services : c'est le cœur d'Active Directory). Les comptes eux-mêmes vivent souvent dans un **annuaire
LDAP**, que le serveur RADIUS ou le KDC consultent.
""")
            + info_subtitle(tr("Le protocole RADIUS"), tag="radius")
            + tr("""
### @@sec@@ Requêtes et réponses

RADIUS (RFC 2865 pour l'authentification, RFC 2866 pour la comptabilité) circule sur **UDP**, port
**1812** (authentification) et **1813** (comptabilité) ; les anciens ports 1645/1646 existent encore.
Le NAS est le **client** RADIUS, le serveur ne répond qu'aux clients qu'il connaît (son adresse et un
**secret partagé**) et ignore silencieusement les autres.

| code | paquet | sens |
|---|---|---|
| 1 | `Access-Request` | NAS → serveur : un utilisateur demande l'accès |
| 2 | `Access-Accept` | serveur → NAS : accès accordé, avec les attributs d'autorisation |
| 3 | `Access-Reject` | serveur → NAS : accès refusé |
| 11 | `Access-Challenge` | serveur → NAS : il faut une information de plus (EAP, code à usage unique) |
| 4 / 5 | `Accounting-Request` / `-Response` | comptabilité : `Start`, `Interim-Update`, `Stop` |

Un paquet porte des **attributs** codés type-longueur-valeur, décrits par un dictionnaire :
`User-Name`, `User-Password`, `CHAP-Password`, `NAS-IP-Address`, `NAS-Identifier`,
`Calling-Station-Id` (l'adresse MAC du poste), `Called-Station-Id`, `Service-Type`, `Reply-Message`,
`Session-Timeout`, `Tunnel-Private-Group-Id`… Les constructeurs ajoutent les leurs (*Vendor-Specific*,
par exemple `Cisco-AVPair`).

### @@sec@@ Le secret partagé

Chaque requête porte un **Request Authenticator** de 16 octets aléatoires ; la réponse porte un
**Response Authenticator** = MD5(code, identifiant, longueur, Request Authenticator, attributs,
**secret**) : le NAS sait que la réponse vient du vrai serveur. Le mot de passe `User-Password` n'est
pas transmis en clair : il est combiné (XOR) avec MD5(secret + Request Authenticator). Ce n'est pas un
chiffrement moderne : qui capture l'échange et connaît (ou devine) le secret retrouve le mot de passe.
Avec **CHAP**, le mot de passe ne circule pas du tout : le client envoie MD5(identifiant, mot de passe,
défi). L'attribut **`Message-Authenticator`** (un HMAC-MD5 du paquet entier avec le secret) protège les
requêtes ; il est obligatoire avec EAP, et recommandé partout depuis l'attaque *BlastRADIUS* (2024).
Pour traverser un réseau non sûr on transporte RADIUS dans TLS (**RadSec**, RFC 6614).

### @@sec@@ Comptabilité et relais

Le NAS envoie un `Accounting-Request` `Start` à l'ouverture d'une session (avec `Acct-Session-Id`,
`Calling-Station-Id`…), des `Interim-Update` réguliers, puis un `Stop` avec la durée et les volumes
(`Acct-Session-Time`, `Acct-Input-Octets`). Un serveur peut aussi **relayer** (*proxy*) une requête vers
un autre selon le domaine du nom (`alice@univ.fr`) : c'est ainsi que fonctionne le réseau Wi-Fi
**eduroam** entre les universités.
""")
            + info_subtitle(tr("FreeRADIUS"), tag="freeradius")
            + tr("""
### @@sec@@ L'arborescence

FreeRADIUS 3 (Debian : `/etc/freeradius/3.0`, utilisateur `freerad`) :

| fichier | rôle |
|---|---|
| `radiusd.conf` | réglages généraux, journal `/var/log/freeradius/radius.log` |
| `clients.conf` | les clients RADIUS (NAS) : adresse, secret, nom court |
| `mods-available/`, `mods-enabled/` | la configuration des modules ; un lien symbolique active un module |
| `sites-available/`, `sites-enabled/` | les serveurs virtuels : `default` (les requêtes des NAS), `inner-tunnel` (la phase 2 de PEAP / TTLS) |
| `mods-config/files/authorize` | le fichier **`users`** (lien `users`), lu par le module `files` |
| `mods-config/preprocess/huntgroups` | les groupes de NAS, lu par le module `preprocess` |
| `certs/` | les certificats d'EAP |

Un client se déclare ainsi (puis on redémarre le service) :

```
client sw {
	ipaddr = 192.0.2.2
	secret = UnSecretLong
	shortname = sw
}
```

### @@sec@@ Le traitement d'une requête

Le serveur virtuel enchaîne des **sections**, chacune appelant des **modules** dans l'ordre :
`authorize` (trouver l'utilisateur et choisir la méthode : le module `files` lit `users`, `ldap`
interroge l'annuaire, `pap` / `chap` / `eap` repèrent le type de requête), `authenticate` (vérifier
selon l'`Auth-Type` choisi : `pap`, `chap`, `mschap`, `eap`, `ldap`…), `post-auth` (ajuster la réponse),
et pour la comptabilité `preacct` puis `accounting` (le module `detail` écrit chaque enregistrement
dans `/var/log/freeradius/radacct/ADRESSE_DU_NAS/detail-DATE`). Chaque module rend un code (`ok`,
`notfound`, `noop`, `reject`, `fail`, `updated`…) qui pilote la suite.

Les attributs se rangent dans des **listes** : `request` (le paquet reçu), `reply` (la réponse),
`control` (les informations internes : le mot de passe de référence `Cleartext-Password`,
`Auth-Type`…). Le langage **unlang** les manipule dans les sections :

```
if (&User-Name == "bob") {
	update reply {
		&Reply-Message := "Bonjour"
	}
}
elsif (&control:LDAP-UserDn) {
	reject
}
```

### @@sec@@ Le fichier users

Une entrée : le nom (ou `DEFAULT`), les **attributs de contrôle** sur la même ligne, puis les
**attributs de réponse** sur les lignes suivantes, indentées et séparées par des virgules :

```
bob	Cleartext-Password := "s3cret"
	Reply-Message := "Bonjour bob",
	Session-Timeout := 3600

DEFAULT	Huntgroup-Name == "devices", Auth-Type := Reject
	Reply-Message := "Accès refusé"
```

Les opérateurs : `:=` pose (remplace), `==` compare (l'entrée ne s'applique que si c'est vrai), `=`
ajoute s'il n'existe pas, `+=` ajoute, `!=`, `=~` / `!~` comparent à une expression régulière. Les
entrées sont essayées dans l'ordre et la première qui correspond **termine** la recherche, sauf si elle
porte `Fall-Through = Yes` : une règle `DEFAULT` qui doit s'appliquer à tous se met donc en tête.

### @@sec@@ Tester et déboguer

Le mode debug montre chaque requête, chaque module et chaque décision : `systemctl stop freeradius`,
puis `freeradius -X` (Ctrl-C pour arrêter, puis `systemctl start freeradius`). `freeradius -XC` vérifie
la configuration sans démarrer. Les clients de test :

```
radtest alice MOTDEPASSE radius.corp.lan 0 SECRET        # PAP (le 0 : le numéro de port du NAS)
radtest -t chap alice MOTDEPASSE 127.0.0.1 0 testing123   # CHAP, client localhost
echo 'User-Name = "alice", User-Password = "x"' | radclient -x 127.0.0.1 auth testing123
```
""")
            + info_subtitle(tr("FreeRADIUS et l'annuaire LDAP"), tag="rlm-ldap")
            + tr("""
### @@sec@@ Le module ldap

Le module `ldap` cherche l'utilisateur dans l'annuaire (avec un **compte de service**, qui ne doit
pouvoir que lire), puis l'authentifie de deux façons possibles : en lisant son `userPassword` (s'il a
le droit de le lire : le mot de passe haché `{SSHA}` sert alors de référence au module `pap`), ou, plus
sûr, en faisant un **bind LDAP** avec le mot de passe reçu (`Auth-Type LDAP`). Les réglages
principaux de `mods-available/ldap` :

| réglage | rôle |
|---|---|
| `server`, `identity`, `password` | l'annuaire et le compte de service |
| `base_dn` | la racine de l'annuaire |
| `user { base_dn, filter }` | où et comment chercher la personne (`(uid=%{User-Name})`) |
| `group { base_dn, filter, membership_filter }` | les groupes : `posixGroup` dont les membres sont dans `memberUid` (un `membership_filter` commenté le prévoit), ou `groupOfNames` (attribut `member`) |

On l'active par un lien (`ln -s ../mods-available/ldap mods-enabled/ldap`). Dans le serveur virtuel
`default`, la ligne `-ldap` d'`authorize` l'appelle (le `-` : ignorer le module s'il n'est pas
activé) ; comme rlm_ldap ne choisit pas lui-même la méthode, le fichier prévoit, en commentaire juste
après, le bloc qui choisit `Auth-Type LDAP` quand la personne a été trouvée, et dans `authenticate` le
bloc `Auth-Type LDAP { ldap }`. La personne trouvée laisse son DN dans `control:LDAP-UserDn`.

### @@sec@@ Autoriser selon les groupes

L'appartenance se teste en unlang par la comparaison `LDAP-Group == "nom"` (une recherche dans
l'annuaire à chaque test). La réponse porte alors les attributs d'autorisation, que le NAS applique :

| attribut | effet |
|---|---|
| `Tunnel-Type = VLAN` (13), `Tunnel-Medium-Type = IEEE-802` (6), `Tunnel-Private-Group-Id = "20"` | le switch place le port dans le VLAN 20 (**VLAN dynamique**) |
| `Session-Timeout = 3600` | la session est coupée (ou réauthentifiée) au bout d'une heure |
| `Filter-Id = "invites"` | le NAS applique un filtre configuré sous ce nom |
| `Reply-Message` | un message pour l'utilisateur |

Refuser quelqu'un dont le mot de passe est bon mais qui n'a pas sa place se fait par `reject` dans
`authorize` (ou `post-auth`) : c'est la différence entre authentification et autorisation.
""")
            + info_subtitle(tr("La double authentification : TOTP"), tag="totp")
            + tr("""
Un mot de passe se vole. La **double authentification** exige deux facteurs de nature différente :
ce que l'on **sait** (mot de passe), ce que l'on **possède** (téléphone, clé matérielle), ce que l'on
**est** (empreinte). Le second facteur le plus courant est un code à usage unique :

- **HOTP** (RFC 4226) : le serveur et l'application partagent un **secret** ; le code est
  HMAC-SHA1(secret, compteur), réduit à 6 chiffres par une troncature, et le compteur avance à chaque
  usage ;
- **TOTP** (RFC 6238) : le compteur est le temps, `⌊heure Unix / 30⌋` : un nouveau code toutes les
  **30 secondes**. Les horloges doivent être à l'heure ; le serveur accepte souvent le code précédent
  pour absorber un petit décalage.

Le secret est donné en **base32** (`JBSWY3DPEHPK3PXP`), souvent sous forme de QR code scanné par
l'application (Google Authenticator, FreeOTP, Aegis). En ligne de commande :
`oathtool --totp -b JBSWY3DPEHPK3PXP` affiche le code du moment, `-v` les paramètres.

Avec RADIUS et PAP, le plus simple est de taper le mot de passe **suivi** du code : le serveur sépare
les six derniers chiffres. (L'autre façon : un `Access-Challenge` qui demande le code dans un second
échange.) Le module **`totp`** de FreeRADIUS 3.2 ne s'emploie que dans `authenticate` : il compare
`&request:TOTP-Password` au code calculé à partir de `&control:TOTP-Secret` et rend `ok` ou `fail`. Le
découpage se fait en unlang dans `authorize`, avec une expression régulière dont les groupes sont
`%{1}`, `%{2}` :

```
if (&User-Password =~ /^(.*)([0-9]{6})$/) {
	update request {
		&User-Password := "%{1}"
		&TOTP-Password := "%{2}"
	}
}
```
""")
            + info_subtitle(tr("Administrer les équipements"), tag="device-admin")
            + tr("""
### @@sec@@ RADIUS ou TACACS+

Les sessions d'administration des routeurs et des switchs méritent un contrôle centralisé : un compte
par administrateur (et non un mot de passe partagé), des droits différents selon les équipements, une
trace. **TACACS+** (Cisco, TCP 49) est fait pour cela : il chiffre tout le paquet et sépare
l'authentification, l'autorisation (commande par commande) et la comptabilité (chaque commande
tapée). **RADIUS** sait aussi le faire, plus simplement : l'autorisation tient dans la réponse
(`Service-Type = Administrative-User`, un niveau de privilège dans `Cisco-AVPair = "shell:priv-lvl=15"`).
Debian n'a plus de serveur TACACS+ : nous utilisons RADIUS.

### @@sec@@ Sur l'équipement : pam_radius_auth

Sur un équipement Linux, c'est **PAM** qui vérifie les mots de passe de `sshd`. Le module
`pam_radius_auth` les envoie au serveur RADIUS (l'équipement est alors un NAS) :

- `/etc/pam_radius_auth.conf` : une ligne `serveur[:port] secret [délai]` par serveur (le fichier
  contient le secret : root seul doit pouvoir le lire) ;
- `/etc/pam.d/sshd` : `auth sufficient pam_radius_auth.so` **avant** `@include common-auth` ; avec
  `sufficient`, un succès RADIUS suffit et un échec laisse `pam_unix` essayer le mot de passe local
  (`pam-auth-update --enable radius` fait la même chose dans `common-auth`, pour tous les services).

Le compte doit exister localement (le système a besoin de son identifiant, de son répertoire), mais
sans mot de passe local : RADIUS seul l'ouvre. On garde toujours un **compte de secours** local (*break
glass*) pour le jour où le serveur RADIUS ne répond plus.

### @@sec@@ Sur le serveur : une politique par groupe de NAS

Le module `preprocess` classe chaque requête dans un **huntgroup** d'après le NAS
(`mods-config/preprocess/huntgroups`) :

```
devices		NAS-IP-Address == 192.0.2.1
devices		NAS-IP-Address == 192.0.2.254
```

La requête porte alors `Huntgroup-Name = "devices"`, que le fichier `users` ou unlang peuvent tester :
par exemple une entrée `DEFAULT` en tête du fichier qui refuse (`Auth-Type := Reject`) sur ce groupe
tout utilisateur qui n'est pas administrateur réseau. Un même compte peut ainsi entrer sur le Wi-Fi
et être refusé sur les routeurs.
""")
            + info_subtitle(tr("EAP"), tag="eap")
            + tr("""
### @@sec@@ Un cadre pour des méthodes

**EAP** (*Extensible Authentication Protocol*, RFC 3748) n'est pas une méthode mais un cadre : le
serveur envoie des `EAP-Request`, le client répond par des `EAP-Response`, jusqu'à un `EAP-Success` ou
un `EAP-Failure` (codes 1 à 4). Le premier échange demande l'identité (type 1, *Identity*), puis le
serveur propose une **méthode** ; le client peut la refuser (*NAK*) et en proposer une autre.

| type | méthode | principe |
|---|---|---|
| 4 | EAP-MD5 | défi-réponse sur un mot de passe, sans authentifier le serveur : à proscrire |
| 13 | **EAP-TLS** | une session TLS où client **et** serveur présentent un certificat |
| 21 | EAP-TTLS | un tunnel TLS (certificat du serveur seul), puis une méthode quelconque dedans |
| 25 | **PEAP** | un tunnel TLS, puis une seconde méthode EAP dedans, en général MSCHAPv2 |
| 26 | EAP-MSCHAPv2 | défi-réponse Microsoft sur un mot de passe, utilisé dans PEAP |

Dans PEAP et TTLS, l'identité de l'échange extérieur peut être anonyme (`anonymous`), la vraie identité
ne circule que dans le tunnel. Tout repose sur la vérification du **certificat du serveur** par le
client : sans elle, un faux point d'accès récupère l'échange MSCHAPv2 et casse le mot de passe hors
ligne. Le client doit donc connaître la CA (`ca_cert`) et le nom attendu (`domain_match`). En EAP-TLS,
le serveur vérifie à son tour le certificat du client par la CA qu'il connaît : faire confiance à
toutes les autorités publiques du système serait accepter n'importe quel certificat acheté.

### @@sec@@ EAP dans RADIUS

Le NAS ne comprend pas EAP : il recopie les messages EAP dans l'attribut `EAP-Message` des requêtes
RADIUS (avec `Message-Authenticator`), et le serveur répond par des `Access-Challenge` (l'attribut
`State` relie les tours), jusqu'à l'`Access-Accept` final qui porte l'`EAP-Success` et les clés.
Dans FreeRADIUS, le module `eap` (`mods-available/eap`) regroupe les méthodes ; la sous-section
`tls-config tls-common` donne le certificat du serveur (`certificate_file`), sa clé
(`private_key_file`, `private_key_password` si elle est chiffrée) et la CA des certificats clients
(`ca_file`) ; `default_eap_type` est la méthode proposée en premier. La phase 2 de PEAP est traitée
par le serveur virtuel `inner-tunnel` (qui lit aussi le fichier `users`). Les fichiers doivent être
lisibles par l'utilisateur `freerad`.

### @@sec@@ Tester avec eapol_test

`eapol_test` (paquet `eapoltest`) joue à la fois le client EAP et le NAS, et parle RADIUS directement au
serveur. Fichier `peap.conf` :

```
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="carol"
	password="SON_MOT_DE_PASSE"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	phase2="auth=MSCHAPV2"
}
```

et pour EAP-TLS (`tls.conf`), `eap=TLS`, l'identité, `ca_cert`, `client_cert="client.crt"` et
`private_key="client.key"`. Puis `eapol_test -c peap.conf -a 127.0.0.1 -s testing123` : la dernière
ligne est `SUCCESS` ou `FAILURE`, les lignes `CTRL-EVENT-EAP-PEER-CERT` montrent les certificats reçus.
""")
            + info_subtitle(tr("802.1X : le contrôle d'accès des ports"), tag="dot1x")
            + tr("""
### @@sec@@ Trois rôles, un protocole de transport

**IEEE 802.1X** contrôle l'accès à un port de switch (ou à un point d'accès Wi-Fi) : tant que le poste
ne s'est pas authentifié, le port ne laisse passer que les trames d'authentification.

- le **supplicant** : le poste (`wpa_supplicant` sous Linux) ;
- l'**authenticator** : le switch, qui relaie l'EAP entre le poste et le serveur et ouvre le port ;
- l'**authentication server** : le serveur RADIUS.

Entre le poste et le switch, EAP voyage dans **EAPOL** (*EAP over LAN*) : des trames Ethernet
d'EtherType **`0x888e`**, adressées à l'adresse de groupe **`01:80:c2:00:00:03`** (l'adresse PAE, qu'un
pont ne relaie jamais : la trame s'arrête au switch). Les types de trames : `EAPOL-Start` (le poste
demande à s'authentifier), `EAP-Packet` (un message EAP), `EAPOL-Logoff` (le poste se déconnecte),
`EAPOL-Key`. Le déroulement :

| | poste | switch | serveur RADIUS |
|---|---|---|---|
| 1 | `EAPOL-Start` → | | |
| 2 | ← `EAP-Request/Identity` | | |
| 3 | `EAP-Response/Identity` → | `Access-Request` → | |
| 4 | ← méthode (TLS…) → | ← `Access-Challenge` / `Access-Request` → | |
| 5 | ← `EAP-Success` | ← `Access-Accept` (+ VLAN…) | |
| 6 | port **autorisé** | `Accounting-Request Start` → | |

Les switchs du commerce ajoutent le **VLAN dynamique** (le VLAN de l'`Access-Accept`), un VLAN invité
pour les échecs, le **MAB** (*MAC Authentication Bypass* : l'adresse MAC sert d'identifiant pour les
imprimantes sans supplicant, protection faible), plusieurs postes par port, et la réauthentification
périodique. Un port 802.1X ne protège pas d'un poste qui partage son accès (un hub derrière lui) :
**MACsec** (802.1AE) chiffre et authentifie ensuite chaque trame.

### @@sec@@ Un switch Linux authentificateur : hostapd

`hostapd`, connu comme point d'accès Wi-Fi, est aussi un authentificateur filaire (pilote `wired`). Un
fichier par port (`/etc/hostapd/eth1.conf`, démarré par `systemctl start hostapd@eth1`) :

```
interface=eth1
driver=wired
ctrl_interface=/var/run/hostapd
ieee8021x=1
eapol_version=2
use_pae_group_addr=1
own_ip_addr=192.0.2.2
nas_identifier=sw
auth_server_addr=192.0.2.11
auth_server_port=1812
auth_server_shared_secret=SECRET
acct_server_addr=192.0.2.11
acct_server_port=1813
acct_server_shared_secret=SECRET
```

Le pilote `wired` mène l'authentification mais **ne ferme pas le port** : c'est à nous de filtrer. Sur
un pont Linux, une table nftables de la famille `bridge` jette les trames venant d'un port d'accès dont
l'adresse source n'est pas dans un *set* d'adresses autorisées :

```
table bridge dot1x {
	set authorized {
		type ether_addr
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether saddr != @authorized drop
	}
	chain input {
		type filter hook input priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether type != 0x888e ether saddr != @authorized drop
	}
}
```

La chaîne `input` protège `sw` lui-même ; elle doit laisser passer EAPOL, car les trames de l'adresse
`01:80:c2:00:00:03` traversent le crochet `input` du pont avant d'arriver à hostapd. Le *set* est tenu à
jour par `hostapd_cli` en mode action : `hostapd_cli -B -p /var/run/hostapd -i eth1 -a SCRIPT` lance
`SCRIPT interface événement adresse` à chaque événement, en particulier `AP-STA-CONNECTED` (poste
autorisé) et `AP-STA-DISCONNECTED` (plus autorisé : `EAPOL-Logoff`, échec, réauthentification ratée).
Le script ajoute ou retire l'adresse (`nft add element bridge dot1x authorized "{ $3 }"`).
`hostapd_cli -i eth1 all_sta` liste les postes vus par un port : `flags=[AUTHORIZED]`,
`dot1xAuthSessionUserName`, `last_eap_type_sta`. Attention : un événement survenu avant le lancement
de `hostapd_cli` est perdu (un poste qui s'authentifie juste après le démarrage de hostapd), et un
poste déjà autorisé qui se réauthentifie n'en produit pas de nouveau : après avoir lancé
`hostapd_cli`, ajoutez au *set* les postes que `all_sta` montre autorisés.

### @@sec@@ Le supplicant : wpa_supplicant

En filaire, `wpa_supplicant` prend le pilote `wired` et ne cherche pas de réseau (`ap_scan=0`) ;
`/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf`, démarré par
`systemctl start wpa_supplicant-wired@eth0` :

```
ctrl_interface=/var/run/wpa_supplicant
ap_scan=0
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="jdoe"
	password="SON_MOT_DE_PASSE"
	ca_cert="/etc/ssl/corp/ca.crt"
	domain_match="nac.corp.lan"
	phase2="auth=MSCHAPV2"
	eapol_flags=0
}
```

(pour EAP-TLS : `eap=TLS`, `client_cert=` et `private_key=` à la place du mot de passe). `wpa_cli -i
eth0 status` donne l'état (`suppPortStatus=Authorized`, `EAP state=SUCCESS`, `selectedMethod`) ;
`wpa_cli -i eth0 logoff` envoie un `EAPOL-Logoff`, `logon` relance l'authentification. Le supplicant
envoie quelques `EAPOL-Start` à son démarrage : s'il démarre avant hostapd, `logon` relance l'échange.
""")
            + info_subtitle(tr("Kerberos"), tag="kerberos")
            + tr("""
### @@sec@@ Une tierce partie de confiance

**Kerberos** (MIT, RFC 4120) authentifie les utilisateurs auprès des services d'un réseau **sans que le
mot de passe ne circule**, et une seule fois par journée (*single sign-on*). Le vocabulaire :

- le **royaume** (*realm*) : le domaine d'administration, en majuscules par convention (`CORP.LAN`) ;
- le **principal** : une identité du royaume, utilisateur (`dev1@CORP.LAN`, `admin/admin@CORP.LAN`) ou
  service (`host/srv.corp.lan@CORP.LAN` pour ssh, `HTTP/srv.corp.lan@CORP.LAN` pour le web) ;
- le **KDC** (*Key Distribution Center*) : le serveur qui connaît la clé secrète de chaque principal
  (dérivée du mot de passe pour un utilisateur, aléatoire pour un service). Il regroupe l'**AS**
  (*Authentication Service*) et le **TGS** (*Ticket Granting Service*) ;
- le **ticket** : une preuve d'identité chiffrée avec la clé du service visé, valable quelques heures,
  qui contient une **clé de session**.

### @@sec@@ Les échanges

1. **AS-REQ / AS-REP** (`kinit`) : le client demande un ticket pour le TGS ; le KDC répond par le
   **TGT** (*Ticket Granting Ticket*, principal de service `krbtgt/CORP.LAN@CORP.LAN`, chiffré avec la
   clé de `krbtgt`, illisible pour le client) et une clé de session chiffrée avec la clé de
   l'utilisateur : seul celui qui connaît le mot de passe peut l'utiliser. La **pré-authentification**
   (un horodatage chiffré dans la demande) empêche de récupérer de quoi attaquer le mot de passe sans
   le connaître.
2. **TGS-REQ / TGS-REP** : avec son TGT, le client demande un ticket de service (pour
   `host/srv.corp.lan`), chiffré avec la clé du service.
3. **AP-REQ** : le client présente ce ticket au service, qui le déchiffre avec sa propre clé, rangée
   dans un **keytab** (`/etc/krb5.keytab`) : le service n'a jamais besoin de parler au KDC.

Le KDC écoute sur le port **88** (UDP et TCP), `kadmind` (administration à distance) sur 749, le
changement de mot de passe sur 464. Les tickets portent un type de chiffrement (*etype*,
`aes256-cts-hmac-sha1-96`), les clés un numéro de version (**kvno**), incrémenté à chaque changement.
Kerberos est exigeant sur l'**heure** (5 minutes d'écart au plus) et sur les **noms** : le ticket de
service désigne un nom de machine, qui doit être celui du principal du service. Sans DNS fiable, on
interdit à la bibliothèque de transformer les noms (`rdns = false`, `dns_canonicalize_hostname = false`).
""")
            + info_subtitle(tr("MIT Kerberos en pratique"), tag="mit")
            + tr("""
### @@sec@@ Les fichiers

| fichier | rôle |
|---|---|
| `/etc/krb5.conf` | tous les clients : royaume par défaut, KDC et serveur d'administration de chaque royaume |
| `/etc/krb5kdc/kdc.conf` | le KDC : la base, les durées maximales des tickets, les types de chiffrement |
| `/etc/krb5kdc/kadm5.acl` | les droits d'administration de `kadmind` |
| `/var/lib/krb5kdc/principal` | la base, chiffrée par la clé maîtresse (sa copie : `/etc/krb5kdc/stash`) |

```
[libdefaults]
	default_realm = CORP.LAN
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	dns_canonicalize_hostname = false

[realms]
	CORP.LAN = {
		kdc = kdc.corp.lan
		admin_server = kdc.corp.lan
	}

[domain_realm]
	.corp.lan = CORP.LAN
```

Une ligne de `kadm5.acl` : `principal droits [cible]`, les droits étant des lettres : `a` ajouter, `d`
supprimer, `m` modifier, `c` changer un mot de passe, `i` consulter, `l` lister, `*` tout. La cible
`*@CORP.LAN` ne désigne que les principaux à un seul composant (pas `admin/admin`).
`admin/admin@CORP.LAN *` donne tous les droits ; `kadmind` relit le fichier à son redémarrage.

### @@sec@@ Administrer

Un royaume se crée sur le KDC par `kdb5_util create -s -r CORP.LAN` (la clé maîtresse est demandée,
`-s` la range dans le *stash*), puis `systemctl restart krb5-kdc krb5-admin-server`. `kadmin.local`
(sur le KDC, en root, sans authentification) et `kadmin -p admin/admin` (de n'importe où, par
`kadmind`) acceptent les mêmes commandes, en interactif ou avec `-q "commande"` :

| commande | effet |
|---|---|
| `addprinc dev1`, `addprinc -randkey host/srv.corp.lan` | créer un utilisateur (mot de passe demandé) ou un service (clé aléatoire) |
| `getprinc dev1`, `listprincs` | consulter |
| `cpw dev1`, `delprinc dev1` | changer le mot de passe, supprimer |
| `modprinc -allow_tix dev1` | interdire tout ticket (`+allow_tix` rétablit) ; `-expire` fixe une date de fin |
| `addpol -minlength 10 -minclasses 3 staff`, `getpol staff` | une politique de mots de passe (longueur, classes de caractères : minuscules, majuscules, chiffres, ponctuation, autres) |
| `addprinc -policy staff nina`, `modprinc -policy staff nina` | soumettre un compte à une politique |
| `ktadd -k FICHIER host/srv.corp.lan` | mettre la clé dans un keytab (attention : elle est **renouvelée**, le kvno augmente) |

Côté client : `kinit dev1` (obtenir le TGT ; `kinit` lit le mot de passe sur l'entrée standard quand
ce n'est pas un terminal), `klist` (`-e` : les types de chiffrement ; `-k FICHIER` : le contenu d'un
keytab), `kdestroy`, `kvno host/srv.corp.lan` (obtenir un ticket de service et afficher son kvno),
`kpasswd`. Le cache des tickets est un fichier (`/tmp/krb5cc_UID`, variable `KRB5CCNAME`).
""")
            + info_subtitle(tr("Des services kerberisés : GSSAPI et SPNEGO"), tag="gssapi")
            + tr("""
Les applications n'appellent pas Kerberos directement mais **GSSAPI**, une interface générique.
Pour un service, il faut : un principal `service/nom.complet@ROYAUME`, sa clé dans un keytab lisible
par le démon, et le nom par lequel les clients le joignent égal à celui du principal.

**ssh** : côté serveur, `GSSAPIAuthentication yes` dans `sshd_config` (ou un fichier de
`/etc/ssh/sshd_config.d/`) et la clé de `host/srv.corp.lan` dans `/etc/krb5.keytab`. Par défaut sshd
n'accepte que la clé de `host/NOM_DE_LA_MACHINE` (`GSSAPIStrictAcceptorCheck yes`) : si le nom de la
machine est court (`srv`), `GSSAPIStrictAcceptorCheck no` lui fait accepter toute clé du keytab. Côté
client, `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` avec un TGT (`GSSAPIDelegateCredentials`
transmet le TGT pour rebondir). Le compte local doit exister : le principal `dev2@CORP.LAN` devient
l'utilisateur `dev2` du royaume par défaut.

**HTTP** : le mécanisme **SPNEGO** (*Negotiate*, RFC 4559). Le serveur répond `401` avec
`WWW-Authenticate: Negotiate` ; le client revient avec `Authorization: Negotiate JETON` (un AP-REQ
pour `HTTP/srv.corp.lan`). Apache le fait avec `mod_auth_gssapi` (`a2enmod auth_gssapi`) :

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:/etc/apache2/http.keytab
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

Le keytab est lu par Apache (`www-data`) : `chown root:www-data`, `chmod 640`. Le principal de
l'utilisateur est dans `REMOTE_USER`. Côté client : `curl --negotiate -u : URL` ; Firefox ne négocie
qu'avec les sites listés dans `network.negotiate-auth.trusted-uris`.
""")
            + info_subtitle(tr("Ouvrir une session avec Kerberos : PAM"), tag="pam-krb5")
            + tr("""
Pour qu'une ouverture de session (console, `su`, `ssh` avec mot de passe) vérifie le mot de passe auprès
du KDC, on place `pam_krb5` dans PAM ; Debian fournit un profil (`/usr/share/pam-configs/krb5`) que
`pam-auth-update --enable krb5` insère dans les fichiers `common-auth`, `common-account`,
`common-password` et `common-session`. Le module fait un `kinit` avec le mot de passe tapé : en cas de
succès la session est ouverte **et** l'utilisateur a son TGT (cache `/tmp/krb5cc_UID_…`, `klist`), donc
l'accès sans mot de passe aux services kerberisés. `kpasswd` (ou `passwd`) change le mot de passe dans
le KDC.

Kerberos ne fournit que l'authentification : le compte (UID, groupe, répertoire) doit exister pour le
système, en local ou dans un annuaire (NSS + LDAP). **SSSD** réunit les deux (identités LDAP,
authentification Kerberos, cache hors ligne) ; c'est ce que fait un poste dans un domaine **Active
Directory**, qui est un annuaire LDAP doublé d'un KDC.
""")
            + info_subtitle(tr("Plusieurs royaumes : l'approbation"), tag="cross-realm")
            + tr("""
Deux royaumes peuvent se faire confiance (*cross-realm trust*). Pour que les utilisateurs de
`LAB.CORP.LAN` obtiennent des tickets pour les services de `CORP.LAN`, les deux KDC partagent la clé du
principal **`krbtgt/CORP.LAN@LAB.CORP.LAN`** : le KDC de `LAB.CORP.LAN` délivre à son utilisateur un
TGT « inter-royaumes » chiffré avec cette clé, que le KDC de `CORP.LAN` sait lire, et qu'il échange
contre un ticket de service. L'approbation est à **sens unique** : l'autre sens demande le principal
`krbtgt/LAB.CORP.LAN@CORP.LAN`.

Le principal se crée dans les deux bases avec `addprinc` et **le même mot de passe** : la clé est
dérivée du mot de passe et d'un sel tiré du nom du principal (identique des deux côtés) ; les types de
chiffrement doivent aussi être les mêmes. Le chemin entre royaumes se déduit des noms (`LAB.CORP.LAN` →
`CORP.LAN`), ou se donne dans la section `[capaths]` de `krb5.conf`. Le client doit connaître les deux
royaumes (`[realms]`). Test : `kinit researcher@LAB.CORP.LAN` puis `kvno host/kdc.corp.lan@CORP.LAN`.

Créer un royaume de zéro : `krb5.conf` et `kdc.conf` qui le nomment, `kadm5.acl`,
`kdb5_util create -s -r LAB.CORP.LAN`, les principaux, puis `systemctl restart krb5-kdc` (et
`krb5-admin-server` pour l'administration à distance).
""")
            + info_subtitle(tr("Aide-mémoire"), tag="tools")
            + tr("""
| commande | usage |
|---|---|
| `systemctl stop freeradius ; freeradius -X` | FreeRADIUS en mode debug ; `freeradius -XC` vérifie la configuration |
| `radtest USER PASS SERVEUR 0 SECRET` (`-t chap`) | tester une authentification |
| `radclient -x SERVEUR auth SECRET` | envoyer une requête écrite sur l'entrée standard |
| `tail -f /var/log/freeradius/radius.log` ; `radacct/*/detail-*` | journal, comptabilité |
| `ldapsearch -x -H ldap://ldap.corp.lan -D DN -W -b BASE FILTRE` | interroger l'annuaire |
| `oathtool --totp -b SECRET` | code TOTP du moment |
| `eapol_test -c FICHIER -a SERVEUR -s SECRET` | tester EAP contre un serveur RADIUS |
| `systemctl start hostapd@eth1` ; `hostapd_cli -i eth1 all_sta` | authentificateur 802.1X filaire |
| `hostapd_cli -B -i eth1 -a SCRIPT` | lancer un script à chaque événement |
| `systemctl start wpa_supplicant-wired@eth0` ; `wpa_cli -i eth0 status` / `logoff` / `logon` | supplicant filaire |
| `nft list ruleset` ; `nft add element bridge T S "{ MAC }"` | la table du contrôle des ports |
| `tcpdump -i eth1 -e -n ether proto 0x888e` ; `tcpdump -n udp port 1812` ; `tcpdump -n port 88` | capturer EAPOL, RADIUS, Kerberos |
| `kinit`, `klist -e`, `kdestroy`, `kvno SERVICE` | tickets |
| `kadmin.local -q "…"`, `kadmin -p admin/admin -q "…"` | administrer le royaume |
| `klist -k /etc/krb5.keytab` | lire un keytab |
| `curl --negotiate -u : URL` ; `ssh -o GSSAPIAuthentication=yes …` | clients kerberisés |
| `pam-auth-update --enable krb5` / `radius` | ajouter un module dans les fichiers `common-*` |
""")
        )

    # -- helpers of the states -----------------------------------------------------------------

    def hosts_content(self, machine: str) -> str:
        d = self.data
        # no 127.0.1.1 line: a machine's own name must give its address on the lan (Kerberos
        # service principals, hostapd's own_ip_addr)
        lines = ["127.0.0.1\tlocalhost", ""]
        lines += [f"{d.ip(m)}\t{fqdn(m)}\t{m}" for m in HOST_PARTS if m != PROBE or machine == PROBE]
        return "\n".join(lines) + "\n"

    def krb5_conf(self, default_realm: str = REALM, with_lab_realm: bool = False) -> str:
        realms = {REALM: (fqdn('kdc'), fqdn('kdc'))}
        if with_lab_realm:
            realms[LAB_REALM] = (fqdn('kdc2'), fqdn('kdc2'))
        return render_krb5_conf(default_realm, realms,
                                domain_realm=[(f".{DOMAIN}", REALM), (DOMAIN, REALM)])

    def _network(self):
        d = self.data
        for m in self.get_machine_names():
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is writable already
                self.cmd(m, "sysctl -qw net.ipv4.ip_forward=0")
            else:
                self.cmd(m, "mount -o remount,rw /proc/sys 2>/dev/null; sysctl -qw net.ipv4.ip_forward=0; true")
            self.file(m, "/etc/hosts", self.hosts_content(m))
            self.file(m, "/etc/resolv.conf", "")
        for m in LAN_MACHINES + PCS:
            if m == 'sw':
                continue
            self.cmd(m, f"ip address flush dev eth0; ip address add {getattr(d.ips, m)} dev eth0; ip link set eth0 up")
        # the switch: one bridge over the uplink and the three access ports, open at the start
        self.cmd('sw', f"ip link del {BRIDGE} 2>/dev/null; ip link add {BRIDGE} type bridge; "
                       f"for i in eth0 eth1 eth2 eth3; do ip address flush dev $i; ip link set $i master {BRIDGE}; "
                       f"ip link set $i up; done; ip link set {BRIDGE} up; ip address add {d.ips.sw} dev {BRIDGE}")

    def _sshd(self, m: str, step: int = 1) -> None:
        # pam_loginuid fails in a container (set_loginuid), which would end every ssh / login session
        self.cmd(m, r"sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' "
                    "/etc/pam.d/sshd /etc/pam.d/login; systemctl start ssh", step=step)

    def _local_account(self, m: str, login: str, password: str = None, step: int = 1) -> None:
        """A local account; without *password* it has no usable local password (``*``): only
        Kerberos or RADIUS opens it."""
        hashed = "'*'" if password is None else f"$(openssl passwd -6 {password})"
        self.cmd(m, f"id {login} >/dev/null 2>&1 || useradd -m -s /bin/bash {login}; usermod -p {hashed} {login}",
                 step=step)

    def _fresh_radius(self, m: str, step: int = 1) -> None:
        self.cmd(m, reset_cmd(), step=step)

    def _nac(self, step: int = 1) -> None:
        """The reference RADIUS server of the switch: sw as client, jdoe (PEAP), EAP-TLS for the
        certificates of the lab CA whose CN is the identity, accounting in the detail files."""
        d, m = self.data, 'nac'
        self._fresh_radius(m, step=step)
        self.file(m, f"{CERT_DIR}/nac.crt", d.nac_cert, permissions=0o644, owner="freerad:freerad", step=step)
        self.file(m, f"{CERT_DIR}/nac.key", d.nac_key, permissions=0o640, owner="freerad:freerad", step=step)
        self.file(m, f"{CERT_DIR}/corp-ca.crt", d.ca_cert, permissions=0o644, owner="freerad:freerad", step=step)
        self.file(m, f"{FREERADIUS_DIR}/mods-available/eap",
                  render_eap_module(f"{CERT_DIR}/nac.crt", f"{CERT_DIR}/nac.key", f"{CERT_DIR}/corp-ca.crt",
                                    check_cert_cn="%{User-Name}"),
                  permissions=0o640, owner="freerad:freerad", step=step)
        self.file(m, USERS_FILE, render_users_entry(NAC_DOT1X_USER, [("Cleartext-Password", ":=", d.pw(NAC_DOT1X_USER))]),
                  permissions=0o640, owner="freerad:freerad", step=step)
        self.append_to_file(m, CLIENTS_FILE, render_client('sw', d.ip('sw'), d.nac_secret), step=step)
        self.cmd(m, restart_cmd(), step=step)

    def _ldap(self, step: int = 1) -> None:
        """The reference directory of part 2: emma (wifi-staff), hugo (wifi-guests), ines (no
        group), the service account cn=radius."""
        d, m = self.data, 'ldap'
        self.cmd(m, "systemctl stop slapd 2>/dev/null; pkill -x slapd 2>/dev/null; sleep 1; "
                    "rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*; mkdir -p /etc/ldap/slapd.d /var/lib/ldap; "
                    "systemctl reset-failed slapd 2>/dev/null; true", step=step)
        self.file(m, "/root/slapd-config.ldif",
                  render_slapd_config_ldif(LDAP_SUFFIX, LDAP_ADMIN_DN, ssha_hash(d.ldap_admin_password),
                                           access=LDAP_ACCESS),
                  permissions=0o600, step=step)
        self.cmd(m, "slapadd -n 0 -F /etc/ldap/slapd.d -l /root/slapd-config.ldif && "
                    "chown -R openldap:openldap /etc/ldap/slapd.d /var/lib/ldap", step=step)
        self.file(m, "/etc/default/slapd", render_slapd_default("ldap:/// ldapi:///"), step=step)
        self.cmd(m, "systemctl start slapd; sleep 1", step=step)
        people = [("emma", "Emma", "Martin", 3001), ("hugo", "Hugo", "Bernard", 3002), ("ines", "Ines", "Dubois", 3003)]
        ldif = render_base_ldif(LDAP_SUFFIX, "Corp") + render_ou_ldif(LDAP_SUFFIX, "people") \
            + render_ou_ldif(LDAP_SUFFIX, "groups")
        for login, first, last, uid in people:
            ldif += render_person_ldif(LDAP_SUFFIX, login, first, last, uid, 3000, ssha_hash(d.pw(login)),
                                       mail=f"{login}@{DOMAIN}")
        ldif += render_posix_group_ldif(LDAP_SUFFIX, "staff", 3000, [p[0] for p in people])
        ldif += render_posix_group_ldif(LDAP_SUFFIX, STAFF_GROUP, 3010, ["emma"])
        ldif += render_posix_group_ldif(LDAP_SUFFIX, GUEST_GROUP, 3020, ["hugo"])
        ldif += render_service_account_ldif(LDAP_RADIUS_DN, ssha_hash(d.ldap_radius_password),
                                            "FreeRADIUS service account")
        self.cmd(m, ldapmodify_cmd(LDAPI_URI, ldif, binddn=LDAP_ADMIN_DN, password=d.ldap_admin_password,
                                   add=True, cont=True), step=step)

    def _kdc(self, step: int = 1) -> None:
        """The realm CORP.LAN from scratch: admin/admin, the existing users dev1 / dev2 / leaver,
        host/kdc.corp.lan (the target of the bonus' cross-realm test)."""
        d, m = self.data, 'kdc'
        self.file(m, KRB5_CONF, self.krb5_conf(), step=step)
        self.file(m, KDC_CONF, render_kdc_conf(REALM), step=step)
        self.file(m, KADM5_ACL, render_kadm5_acl([(f"*/admin@{REALM}", "*", None)]), step=step)
        for c in create_realm_cmds(REALM, d.krb_master_password):
            self.cmd(m, c, step=step)
        self.cmd(m, kadmin_local_cmd(f"addprinc -pw {d.pw('kadmin')} admin/admin"), step=step)
        for login in ("dev1", "dev2", "leaver"):
            self.cmd(m, kadmin_local_cmd(f"addprinc -pw {d.pw(login)} {login}"), step=step)
        self.cmd(m, kadmin_local_cmd(f"addprinc -randkey host/{fqdn('kdc')}"), step=step)
        self.cmd(m, start_kdc_cmd(), step=step)

    # -- states ------------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._network()
        # radius: FreeRADIUS as installed (running), the lab CA, the grader's eapol_test files
        self._fresh_radius('radius')
        self.cmd('radius', f"mkdir -p {CA_DIR} {GRADER_DIR}; chmod 700 {GRADER_DIR}")
        self.file('radius', f"{CA_DIR}/ca.crt", d.ca_cert, permissions=0o644)
        self.file('radius', f"{CA_DIR}/ca.key", d.ca_key, permissions=0o600)
        self._grader_files()
        self.cmd('radius', "systemctl start freeradius; systemctl start rsyslog; true")
        self._nac()
        self._ldap()
        self._kdc()
        # kdc2: nothing configured (the bonus)
        self.cmd('kdc2', "systemctl stop krb5-admin-server krb5-kdc 2>/dev/null; "
                         "rm -f /var/lib/krb5kdc/principal* /etc/krb5kdc/stash; true")
        # srv: dev1 / dev2 without local password, sshd, Apache with the page to protect
        for login in ("dev1", "dev2"):
            self._local_account('srv', login)
        self.cmd('srv', f"rm -f /etc/krb5.keytab {HTTP_KEYTAB} {SSHD_KERBEROS_CONF}; mkdir -p /var/www/html/private")
        self.file('srv', PRIVATE_PAGE, PRIVATE_PAGE_CONTENT)
        self._sshd('srv')
        self.cmd('srv', "systemctl start apache2")
        # ws: dev1 / dev2 without local password, sshd, the login probe
        for login in ("dev1", "dev2"):
            self._local_account('ws', login)
        self.cmd('ws', "rm -f /etc/krb5.keytab; pam-auth-update --package --remove krb5 >/dev/null 2>&1; true")
        install_login_probe(self, 'ws')
        self._sshd('ws')
        # router: two accounts for RADIUS, one local emergency account
        for login in NETADMINS + ("auditor",):
            self._local_account('router', login)
        self._local_account('router', 'rescue', d.pw('rescue'))
        self._sshd('router')
        # the pcs: the CA, pc2's certificate
        for m in ('pc1', 'pc2'):
            self.cmd(m, "mkdir -p /etc/ssl/corp")
            self.file(m, CLIENT_CA, d.ca_cert, permissions=0o644)
        self.file('pc2', PC2_CERT, d.pc2_cert, permissions=0o644)
        self.file('pc2', PC2_KEY, d.pc2_key, permissions=0o600)
        # the probe
        self.file(PROBE, KRB5_CONF, self.krb5_conf(with_lab_realm=True))
        self.cmd(PROBE, "mkdir -p /etc/ssl/corp")
        self.file(PROBE, CLIENT_CA, d.ca_cert, permissions=0o644)
        install_login_probe(self, PROBE)

    def _grader_files(self, step: int = 1) -> None:
        """radius: what the grader's eapol_test runs need (part 5)."""
        d, g = self.data, GRADER_DIR
        self.file('radius', f"{g}/ca.crt", d.ca_cert, permissions=0o600, step=step)
        self.file('radius', f"{g}/client.crt", d.probe_tls_cert, permissions=0o600, step=step)
        self.file('radius', f"{g}/client.key", d.probe_tls_key, permissions=0o600, step=step)
        self.file('radius', f"{g}/rogue.crt", d.rogue_cert, permissions=0o600, step=step)
        self.file('radius', f"{g}/rogue.key", d.rogue_key, permissions=0o600, step=step)
        self.file('radius', f"{g}/peap.conf",
                  render_network_block("PEAP", "carol", password=d.pw("carol"), ca_cert=f"{g}/ca.crt",
                                       domain_match=fqdn('radius')), permissions=0o600, step=step)
        self.file('radius', f"{g}/peap-wrong.conf",
                  render_network_block("PEAP", "carol", password=d.probe_token, ca_cert=f"{g}/ca.crt",
                                       domain_match=fqdn('radius')), permissions=0o600, step=step)
        self.file('radius', f"{g}/tls.conf",
                  render_network_block("TLS", PROBE_TLS_CN, ca_cert=f"{g}/ca.crt", domain_match=fqdn('radius'),
                                       client_cert=f"{g}/client.crt", private_key=f"{g}/client.key"),
                  permissions=0o600, step=step)
        self.file('radius', f"{g}/rogue.conf",
                  render_network_block("TLS", PROBE_TLS_CN, ca_cert=f"{g}/ca.crt", domain_match=fqdn('radius'),
                                       client_cert=f"{g}/rogue.crt", private_key=f"{g}/rogue.key"),
                  permissions=0o600, step=step)

    # -- the solution, part by part --------------------------------------------------------------

    def radius_solution(self, parts: Sequence[int], step: int = 1) -> None:
        """FreeRADIUS on radius back to its installed configuration, then the solution of the
        RADIUS *parts* (1 to 5) at once (they share clients.conf, the users file and the default
        virtual server)."""
        d, m = self.data, 'radius'
        parts = set(parts)
        self._fresh_radius(m, step=step)
        users = ""
        if 4 in parts:
            # first in the file: on the devices, only the netadmins
            users += render_users_entry("DEFAULT", [("Huntgroup-Name", "==", DEVICES_HUNTGROUP),
                                                    ("User-Name", "!~", f"^({'|'.join(NETADMINS)})$"),
                                                    ("Auth-Type", ":=", Raw("Reject"))],
                                        [("Reply-Message", ":=", "Acces reserve aux administrateurs reseau")])
        if 1 in parts:
            users += render_users_entry("alice", [("Cleartext-Password", ":=", d.pw("alice"))])
            users += render_users_entry("bob", [("Cleartext-Password", ":=", d.pw("bob"))],
                                        [("Reply-Message", ":=", d.reply_message)])
        if 3 in parts:
            users += render_users_entry("remy", [("Cleartext-Password", ":=", d.pw("remy")),
                                                 ("TOTP-Secret", ":=", d.totp_secret)])
        if 4 in parts:
            for login in NETADMINS + ("auditor",):
                users += render_users_entry(login, [("Cleartext-Password", ":=", d.pw(login))])
        if 5 in parts:
            users += render_users_entry("carol", [("Cleartext-Password", ":=", d.pw("carol"))])
        self.file(m, USERS_FILE, users, permissions=0o640, owner="freerad:freerad", step=step)
        if 1 in parts:
            self.append_to_file(m, CLIENTS_FILE, render_client('sw', d.ip('sw'), d.sw_secret), step=step)
        if 4 in parts:
            self.append_to_file(m, CLIENTS_FILE, render_client('router', d.ip('router'), d.router_secret), step=step)
            self.file(m, HUNTGROUPS_FILE, render_huntgroup(DEVICES_HUNTGROUP, [("NAS-IP-Address", "==", d.ip('router'))]),
                      permissions=0o640, owner="freerad:freerad", step=step)
        policy = ""
        if 2 in parts:
            self.file(m, f"{FREERADIUS_DIR}/mods-available/ldap",
                      render_ldap_module(fqdn('ldap'), LDAP_RADIUS_DN, d.ldap_radius_password, LDAP_SUFFIX,
                                         LDAP_PEOPLE, LDAP_GROUPS),
                      permissions=0o640, owner="freerad:freerad", step=step)
            self.cmd(m, f"ln -sf ../mods-available/ldap {FREERADIUS_DIR}/mods-enabled/ldap", step=step)
            policy = ldap_group_policy([
                (STAFF_GROUP, [("Tunnel-Type", ":=", Raw("VLAN")), ("Tunnel-Medium-Type", ":=", Raw("IEEE-802")),
                               ("Tunnel-Private-Group-Id", ":=", str(d.vlan_staff))]),
                (GUEST_GROUP, [("Tunnel-Type", ":=", Raw("VLAN")), ("Tunnel-Medium-Type", ":=", Raw("IEEE-802")),
                               ("Tunnel-Private-Group-Id", ":=", str(d.vlan_guest)),
                               ("Session-Timeout", ":=", d.guest_timeout)]),
            ])
        if 3 in parts:
            self.cmd(m, f"ln -sf ../mods-available/totp {FREERADIUS_DIR}/mods-enabled/totp", step=step)
        self.file(m, f"{FREERADIUS_DIR}/sites-available/default",
                  render_default_site(ldap=2 in parts, ldap_policy=policy, totp=3 in parts),
                  permissions=0o640, owner="freerad:freerad", step=step)
        if 5 in parts:
            self.file(m, f"{CERT_DIR}/radius.crt", d.radius_cert, permissions=0o644, owner="freerad:freerad", step=step)
            self.file(m, f"{CERT_DIR}/radius.key", d.radius_key, permissions=0o640, owner="freerad:freerad", step=step)
            self.file(m, f"{CERT_DIR}/corp-ca.crt", d.ca_cert, permissions=0o644, owner="freerad:freerad", step=step)
            self.file(m, f"{FREERADIUS_DIR}/mods-available/eap",
                      render_eap_module(f"{CERT_DIR}/radius.crt", f"{CERT_DIR}/radius.key", f"{CERT_DIR}/corp-ca.crt"),
                      permissions=0o640, owner="freerad:freerad", step=step)
        self.cmd(m, restart_cmd(), step=step)

    def router_solution(self, step: int = 1) -> None:
        """Part 4, router side: pam_radius_auth before the local passwords in sshd's PAM stack."""
        d, m = self.data, 'router'
        self.file(m, PAM_RADIUS_CONF, f"{fqdn('radius')}\t{d.router_secret}\t3\n", permissions=0o600, step=step)
        self.cmd(m, "grep -q pam_radius_auth /etc/pam.d/sshd || "
                    r"sed -i 's/^@include common-auth/auth sufficient pam_radius_auth.so\n@include common-auth/' "
                    "/etc/pam.d/sshd", step=step)

    def dot1x_solution(self, step: int = 1) -> None:
        """Part 6: hostapd on the three access ports of sw (nac for authentication and accounting),
        the nftables port control filled by the hostapd_cli action script, then (next step: the
        authenticators must listen before the supplicants send their EAPOL-Start) the supplicants of
        pc1 (PEAP) and pc2 (EAP-TLS).  The supplicant only starts the exchange about two seconds after its
        restart: the state waits (at most DOT1X_WAIT seconds) for what an evaluation reads, the ports of
        pc1 and pc2 open and the accounting Start of pc1 received by nac."""
        d, m = self.data, 'sw'
        ports = [ACCESS_PORTS[pc] for pc in PCS]
        self.cmd(m, "systemctl stop 'hostapd@*' 2>/dev/null; pkill -x hostapd_cli 2>/dev/null; "
                    f"nft delete table bridge {PORT_TABLE} 2>/dev/null; true", step=step)
        self.file(m, "/etc/nftables-dot1x.nft", render_port_control_nft(ports, PORT_TABLE, PORT_SET), step=step)
        self.cmd(m, "nft -f /etc/nftables-dot1x.nft", step=step)
        self.file(m, ACTION_SCRIPT, render_action_script(PORT_TABLE, PORT_SET), permissions=0o755, step=step)
        for port in ports:
            self.file(m, f"/etc/hostapd/{port}.conf",
                      render_hostapd_wired(port, d.ip('sw'), 'sw', d.ip('nac'), d.nac_secret, acct_server=d.ip('nac')),
                      permissions=0o600, step=step)
        self.cmd(m, "systemctl start " + " ".join(f"hostapd@{p}" for p in ports) + "; sleep 1", step=step)
        for port in ports:
            self.cmd(m, f"hostapd_cli -B -p /var/run/hostapd -i {port} -a {ACTION_SCRIPT}; {ACTION_SCRIPT} {port} SYNC",
                     step=step)
        self.file('pc1', WPA_CONF, render_wpa_supplicant_wired(
            render_network_block("PEAP", NAC_DOT1X_USER, password=d.pw(NAC_DOT1X_USER), ca_cert=CLIENT_CA,
                                 domain_match=fqdn('nac'))), permissions=0o600, step=step + 1)
        self.file('pc2', WPA_CONF, render_wpa_supplicant_wired(
            render_network_block("TLS", PC2_IDENTITY, ca_cert=CLIENT_CA, domain_match=fqdn('nac'),
                                 client_cert=PC2_CERT, private_key=PC2_KEY)), permissions=0o600, step=step + 1)
        for pc in ('pc1', 'pc2'):
            self.cmd(pc, "systemctl restart wpa_supplicant-wired@eth0", step=step + 1)
            self.cmd(pc, wait_until_cmd(port_open_condition(d.ip('radius'))), step=step + 1)
        self.cmd('nac', wait_until_cmd(accounting_start_condition(mac_text(d.macs.pc1))), step=step + 1)

    def realm_admin_solution(self, step: int = 1) -> None:
        """Part 7: the policy, the two new users, the helpdesk and its rights, the leaver disabled."""
        d, m = self.data, 'kdc'
        self.cmd(m, kadmin_local_cmd(f"addpol -minlength {POLICY_MIN_LENGTH} -minclasses {POLICY_MIN_CLASSES} "
                                     f"{STAFF_POLICY}"), step=step)
        for login in ("nina", "omar"):
            self.cmd(m, kadmin_local_cmd(f"addprinc -policy {STAFF_POLICY} -pw {d.pw(login)} {login}"), step=step)
            self.cmd(m, kadmin_local_cmd(f"modprinc -policy {STAFF_POLICY} {login}"), step=step)
        self.cmd(m, kadmin_local_cmd(f"addprinc -pw {d.pw(HELPDESK)} {HELPDESK}"), step=step)
        self.cmd(m, kadmin_local_cmd("modprinc -allow_tix leaver"), step=step)
        self.file(m, KADM5_ACL, render_kadm5_acl([(f"*/admin@{REALM}", "*", None),
                                                  (f"{HELPDESK}@{REALM}", "ci", f"*@{REALM}")]), step=step)
        self.cmd(m, "systemctl restart krb5-admin-server", step=step)

    def services_solution(self, step: int = 1) -> None:
        """Part 8: krb5.conf, the host/ and HTTP/ keys of srv extracted with the remote kadmin,
        sshd with GSSAPI, Apache with mod_auth_gssapi on /private/."""
        d, m = self.data, 'srv'
        self.file(m, KRB5_CONF, self.krb5_conf(), step=step)
        kadmin = f"kadmin -p {KRB_ADMIN} -w {d.pw('kadmin')}"
        for service, keytab in (("host", "/etc/krb5.keytab"), ("HTTP", HTTP_KEYTAB)):
            self.cmd(m, f"{kadmin} -q 'addprinc -randkey {service}/{fqdn('srv')}' >/dev/null 2>&1; "
                        f"rm -f {keytab}; {kadmin} -q 'ktadd -k {keytab} {service}/{fqdn('srv')}' 2>&1", step=step)
        self.cmd(m, f"chown root:www-data {HTTP_KEYTAB}; chmod 640 {HTTP_KEYTAB}", step=step)
        self.file(m, SSHD_KERBEROS_CONF, SSHD_KERBEROS_CONTENT, step=step)
        self.cmd(m, "systemctl restart ssh", step=step)
        self.file(m, GSSAPI_CONF, f"""<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:{HTTP_KEYTAB}
    GssapiAllowedMech krb5
    Require valid-user
</Location>
""", step=step)
        self.cmd(m, "a2enmod -q auth_gssapi; a2enconf -q private-gssapi; systemctl restart apache2", step=step)

    def workstation_solution(self, step: int = 1) -> None:
        """Part 9: krb5.conf and pam_krb5 in the common-* files."""
        self.file('ws', KRB5_CONF, self.krb5_conf(), step=step)
        self.cmd('ws', "pam-auth-update --enable krb5", step=step)

    def bonus_solution(self, step: int = 1) -> None:
        """Bonus: the realm LAB.CORP.LAN on kdc2, researcher, the trust principal on both KDCs."""
        d, m = self.data, 'kdc2'
        trust = f"krbtgt/{REALM}@{LAB_REALM}"
        trust_pw = d.krb_master_password[::-1] + "x9"
        self.file(m, KRB5_CONF, self.krb5_conf(default_realm=LAB_REALM, with_lab_realm=True), step=step)
        self.file(m, KDC_CONF, render_kdc_conf(LAB_REALM), step=step)
        self.file(m, KADM5_ACL, render_kadm5_acl([(f"*/admin@{LAB_REALM}", "*", None)]), step=step)
        for c in create_realm_cmds(LAB_REALM, d.krb_master_password + "2"):
            self.cmd(m, c, step=step)
        self.cmd(m, kadmin_local_cmd(f"addprinc -pw {d.pw(RESEARCHER)} {RESEARCHER}"), step=step)
        self.cmd(m, kadmin_local_cmd(f"addprinc -pw {trust_pw} {trust}"), step=step)
        self.cmd(m, start_kdc_cmd(), step=step)
        self.cmd('kdc', kadmin_local_cmd(f"delprinc -force {trust}"), step=step)
        self.cmd('kdc', kadmin_local_cmd(f"addprinc -pw {trust_pw} {trust}"), step=step)

    # Each RADIUS part state replaces the configuration of radius by the solution of that part
    # alone (the five parts share its files); the other states add their part.

    @sre_state(user_allowed=False, description=tr("Solution de la partie 1 seule sur radius (remplace sa configuration)",
                                                  en="Solution of part 1 alone on radius (replaces its configuration)"))
    def part1(self):
        self.radius_solution([1])

    @sre_state(user_allowed=False, description=tr("Solution de la partie 2 seule sur radius (remplace sa configuration)",
                                                  en="Solution of part 2 alone on radius (replaces its configuration)"))
    def part2(self):
        self.radius_solution([2])

    @sre_state(user_allowed=False, description=tr("Solution de la partie 3 seule sur radius (remplace sa configuration)",
                                                  en="Solution of part 3 alone on radius (replaces its configuration)"))
    def part3(self):
        self.radius_solution([3])

    @sre_state(user_allowed=False, description=tr("Solution de la partie 4 (radius, dont la configuration est "
                                                  "remplacée, et router)",
                                                  en="Solution of part 4 (radius, whose configuration is replaced, "
                                                     "and router)"))
    def part4(self):
        self.radius_solution([4])
        self.router_solution()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 5 seule sur radius (remplace sa configuration)",
                                                  en="Solution of part 5 alone on radius (replaces its configuration)"))
    def part5(self):
        self.radius_solution([5])

    @sre_state(user_allowed=False, description=tr("Solution de la partie 6 (sw, pc1, pc2)", en="Solution of part 6 (sw, pc1, pc2)"))
    def part6(self):
        self.dot1x_solution()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 7 (kdc)", en="Solution of part 7 (kdc)"))
    def part7(self):
        self.realm_admin_solution()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 8 (srv)", en="Solution of part 8 (srv)"))
    def part8(self):
        self.services_solution()

    @sre_state(user_allowed=False, description=tr("Solution de la partie 9 (ws)", en="Solution of part 9 (ws)"))
    def part9(self):
        self.workstation_solution()

    @sre_state(user_allowed=False, description=tr("Solution du bonus (kdc2, et le principal de confiance sur kdc)",
                                                  en="Solution of the bonus (kdc2, and the trust principal on kdc)"))
    def bonus(self):
        self.bonus_solution()

    @sre_state(user_allowed=False,
               description=tr("Solution de référence de tout le TP : FreeRADIUS reconfiguré à neuf sur radius "
                              "(parties 1 à 5), router, sw et les postes (802.1X), le royaume, srv, ws et le "
                              "bonus ; le travail en cours sur radius est perdu",
                              en="Reference solution of the whole lab: FreeRADIUS reconfigured from scratch on "
                                 "radius (parts 1 to 5), router, sw and the pcs (802.1X), the realm, srv, ws and "
                                 "the bonus; the work in progress on radius is lost"))
    def final(self):
        self.radius_solution([1, 2, 3, 4, 5])
        self.router_solution()
        self.dot1x_solution()             # sw at step 1, the pcs at step 2
        self.realm_admin_solution()       # restarts kadmind on kdc at step 1 ...
        self.services_solution(step=2)    # ... so srv talks to it at step 2
        self.workstation_solution()
        self.bonus_solution()


def wait_until_cmd(condition: str, seconds: int = DOT1X_WAIT) -> str:
    """Wait until the shell *condition* is true, *seconds* at most: always ends, and always with status 0."""
    loop = f"until {condition}; do sleep 0.5; done"
    return f"timeout -k 2 {seconds} sh -c {shlex.quote(loop)} >/dev/null 2>&1; true"


def port_open_condition(target_ip: str) -> str:
    """On pc1 / pc2: the supplicant authenticated, and *target_ip* answers through the port of the switch."""
    return (f"wpa_cli -p {WPA_CTRL} -i eth0 status | grep -cE '^(suppPortStatus=Authorized|EAP state=SUCCESS)$' "
            f"| grep -qx 2 && ping -c 1 -W 0.5 {target_ip}")


def accounting_start_condition(mac: str) -> str:
    """On nac: an accounting record (a paragraph of the detail files) is the ``Start`` of the station *mac*."""
    station = mac.replace(':', '-').upper()
    return (f"awk -v RS= '/Acct-Status-Type = Start/ && /Calling-Station-Id = \"{station}\"/ {{f = 1}} "
            f"END {{exit !f}}' {DETAIL_DIR}/*/detail-*")


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return " ".join(str(s or "").strip().lower().split())


def _digits(s) -> str:
    return "".join(ch for ch in str(s or "") if ch.isdigit())


def _same_int(answer, expected: int) -> bool:
    return _digits(answer) == str(expected)


def _hex(answer) -> str:
    text = _norm(answer).replace(" ", "")
    return text[2:] if text.startswith("0x") else text


def code(text: str, lang: str = "", **values) -> str:
    """A fenced code block of *text* with its ``<<name>>`` placeholders replaced by *values* (the
    braces of the configuration files never go through ``str.format``)."""
    for key, value in values.items():
        text = text.replace(f"<<{key}>>", str(value))
    return no_tr(f"\n```{lang}\n{text.strip(chr(10))}\n```\n")


def _concat(first, parts):
    """``first + part + …`` (``str.join`` refuses translated texts)."""
    text = first
    for part in parts:
        text = text + part
    return text


def logoff_cycle_cmd(target_ip: str, wait: int = 2, tries: int = 10) -> str:
    """On pc1: is the lan reachable, then after an EAPOL-Logoff, then after a new authentication
    (``logon``, which also puts the supplicant back whatever happens): three ``KEY=open|closed``
    lines.  The logon comes *wait* seconds + two pings after the logoff: when it comes too early, the
    supplicant and hostapd miss each other and the port only opens half a minute later."""
    loop = " ".join(str(i) for i in range(1, tries + 1))
    wpa = "wpa_cli -p /var/run/wpa_supplicant -i eth0"
    reach = f"ping -c 1 -W 1 {target_ip} >/dev/null 2>&1"
    return (f"{reach} && echo BEFORE=open || echo BEFORE=closed; {wpa} logoff >/dev/null 2>&1; sleep {wait}; "
            f"ping -c 2 -W 1 {target_ip} >/dev/null 2>&1 && echo LOGOFF=open || echo LOGOFF=closed; "
            f"{wpa} logon >/dev/null 2>&1; for i in {loop}; do {reach} && break; sleep 1; done; "
            f"{reach} && echo LOGON=open || echo LOGON=closed")


def totp_retry_cmd(attrs_now, attrs_previous, max_wait: int = 20) -> str:
    """On radius: the requests of remy with codes that have not been used yet.  The ``totp`` module refuses a code
    it has already accepted, so the code of the moment is refused to the grader when the student has just tried it:
    here the code of the moment again (it may have changed), that of the previous step (still accepted), then, when
    it comes within *max_wait* seconds, that of the next step.  Stops at the first Access-Accept."""
    now, previous = (radclient_cmd('127.0.0.1', LOCALHOST_SECRET, attrs) for attrs in (attrs_now, attrs_previous))
    stop = 'case "$r" in *"Received Access-Accept"*) exit 0;; esac'
    return (f'r=$({now}); echo "$r"; {stop}; r=$({previous}); echo "$r"; {stop}; '
            f's=$((30 - $(date +%s) % 30)); [ $s -le {max_wait} ] || exit 0; sleep $((s + 1)); {now}')


def parse_marks(text: str) -> Dict[str, str]:
    marks = {}
    for line in (text or "").splitlines():
        if "=" in line:
            key, value = line.strip().split("=", 1)
            marks[key] = value
    return marks


def keytab_stat_cmd() -> str:
    """srv: the keytab named by Apache's ``GssapiCredStore`` and its mode, owner, group."""
    return ("f=$(grep -rhoP 'GssapiCredStore\\s+keytab:\\K\\S+' /etc/apache2/ 2>/dev/null | head -n 1); "
            "echo \"KEYTAB=$f\"; [ -n \"$f\" ] && stat -L -c 'STAT=%a %U %G' \"$f\" 2>&1; true")


def keytab_protected(stat: str) -> bool:
    """``640 root www-data`` / ``600 www-data …``: readable by Apache, not by everyone."""
    parts = stat.split()
    if len(parts) != 3 or not parts[0].isdigit():
        return False
    mode, owner, group = parts[0].zfill(3), parts[1], parts[2]
    readable = (owner == "www-data" and int(mode[-3]) & 4) or (group == "www-data" and int(mode[-2]) & 4)
    return bool(readable) and mode[-1] == "0"


CHOICE_SCOPE = params.EXO_EVAL_SCOPE     # an answer picked from a list counts for the instructor only
GRADER_PRINC = "sreprobe"                # part 7: created, changed by the helpdesk, deleted
GRADER_NEW_PRINC = "sreprobe-new"        # part 7: the helpdesk must not be able to create it
TEMP_PREFIX = "SreTmp"                   # part 2: emma's temporary password in the directory


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        P = d.pw
        radius_host = fqdn('radius')
        local = ('radius', '127.0.0.1', LOCALHOST_SECRET)
        temp_password = TEMP_PREFIX + d.probe_token
        mac = {pc: mac_text(getattr(d.macs, pc)) for pc in PCS}

        # ---------------- diagnostics kept in the archive ------------------------------------
        for c in ("freeradius -XC 2>&1 | tail -n 4", "tail -n 25 /var/log/freeradius/radius.log"):
            self.test('radius', c, allow_error=True)
        radius_files, _ = self.test('radius', f"ls -l {FREERADIUS_DIR}/mods-enabled/ {FREERADIUS_DIR}/certs/",
                                    allow_error=True)
        for c in ("nft list ruleset", "systemctl is-active hostapd@eth1 hostapd@eth2 hostapd@eth3",
                  "pgrep -a hostapd_cli; pgrep -a hostapd", "journalctl -u 'hostapd@*' --no-pager | tail -n 20"):
            self.test('sw', c, allow_error=True)
        for pc in ('pc1', 'pc2'):
            self.test(pc, "journalctl -u wpa_supplicant-wired@eth0 --no-pager | tail -n 15", allow_error=True)
        self.test('router', "tail -n 15 /var/log/auth.log; grep -v '^#' /etc/pam.d/sshd | grep .", allow_error=True)
        self.test('kdc', f"cat {KADM5_ACL}; kadmin.local -q listprincs 2>&1 | tail -n 30", allow_error=True)
        self.test('srv', "cat /etc/krb5.conf; ls -l /etc/krb5.keytab; apache2ctl -M 2>/dev/null | grep -i gss; "
                         "tail -n 10 /var/log/apache2/error.log", allow_error=True)
        self.test('ws', "grep krb5 /etc/pam.d/common-*; cat /etc/krb5.conf", allow_error=True)

        # ---------------- part 1: from sw, with its secret --------------------------------------
        r_alice = radius_request(self, 'sw', radius_host, d.sw_secret, auth_attrs("alice", P("alice")))
        r_chap = radius_request(self, 'sw', radius_host, d.sw_secret, auth_attrs("alice", P("alice"), chap=True))
        r_bob = radius_request(self, 'sw', radius_host, d.sw_secret, auth_attrs("bob", P("bob")))
        r_alice_wrong = radius_request(self, 'sw', radius_host, d.sw_secret, auth_attrs("alice", d.probe_token))

        # ---------------- part 2: the directory (emma's password changed for the test) ----------
        emma_dn = f"uid=emma,{LDAP_PEOPLE}"
        self.test('ldap', ldappasswd_cmd(LDAPI_URI, LDAP_ADMIN_DN, d.ldap_admin_password, temp_password, emma_dn),
                  step=1, allow_error=True)
        r_emma = radius_request(self, *local, auth_attrs("emma", temp_password), step=2)
        self.test('ldap', ldappasswd_cmd(LDAPI_URI, LDAP_ADMIN_DN, d.ldap_admin_password, P("emma"), emma_dn),
                  step=3, allow_error=True)
        r_hugo = radius_request(self, *local, auth_attrs("hugo", P("hugo")))
        r_hugo_wrong = radius_request(self, *local, auth_attrs("hugo", d.probe_token))
        r_ines = radius_request(self, *local, auth_attrs("ines", P("ines")))

        # ---------------- part 3: password + TOTP code --------------------------------------------
        r_totp = radius_request(self, *local, auth_attrs("remy", (P("remy"), totp_shell(d.totp_secret))))
        r_totp_alone = radius_request(self, *local, auth_attrs("remy", P("remy")))
        r_totp_future = radius_request(self, *local, auth_attrs(
            "remy", (P("remy"), totp_shell(d.totp_secret, "now + 10 minutes"))))
        # everything is in place and the code is refused: the student may have used it just before
        if r_totp.rejected and r_totp_alone.rejected and re.search(r"(?m) totp( ->.*)?$", radius_files or ""):
            out, _ = self.test('radius', totp_retry_cmd(
                auth_attrs("remy", (P("remy"), totp_shell(d.totp_secret))),
                auth_attrs("remy", (P("remy"), totp_shell(d.totp_secret, "now - 30 seconds")))),
                step=3, timeout=45, allow_error=True)
            r_totp = parse_radclient(out)

        # ---------------- part 4: router -------------------------------------------------------------
        nas = [("NAS-IP-Address", d.ip('router'))]
        r_router_netadmin = radius_request(self, 'router', radius_host, d.router_secret,
                                           auth_attrs("netadmin", P("netadmin"), extra=nas))
        r_router_auditor = radius_request(self, 'router', radius_host, d.router_secret,
                                          auth_attrs("auditor", P("auditor"), extra=nas))
        r_local_auditor = radius_request(self, *local, auth_attrs("auditor", P("auditor")))
        ssh_netadmin = login_probe(self, PROBE, "ssh", "netadmin", P("netadmin"), host=fqdn('router'))
        ssh_auditor = login_probe(self, PROBE, "ssh", "auditor", P("auditor"), host=fqdn('router'))
        ssh_rescue = login_probe(self, PROBE, "ssh", "rescue", P("rescue"), host=fqdn('router'))

        # ---------------- part 5: EAP on radius ---------------------------------------------------------
        e_peap = eapol_test(self, 'radius', f"{GRADER_DIR}/peap.conf", '127.0.0.1', LOCALHOST_SECRET)
        e_peap_wrong = eapol_test(self, 'radius', f"{GRADER_DIR}/peap-wrong.conf", '127.0.0.1', LOCALHOST_SECRET)
        e_tls = eapol_test(self, 'radius', f"{GRADER_DIR}/tls.conf", '127.0.0.1', LOCALHOST_SECRET)
        e_rogue = eapol_test(self, 'radius', f"{GRADER_DIR}/rogue.conf", '127.0.0.1', LOCALHOST_SECRET)

        # ---------------- part 6: 802.1X --------------------------------------------------------------
        stations = {pc: get_all_sta(self, 'sw', ACCESS_PORTS[pc]) for pc in ('pc1', 'pc2')}
        wpa = {pc: get_wpa_status(self, pc) for pc in ('pc1', 'pc2')}
        pings = {}
        for pc in PCS:
            _, code_ = self.test(PROBE, f"ping -c 2 -W 1 {d.ip(pc)} >/dev/null 2>&1", allow_error=True,
                                 default_code=-2)
            pings[pc] = code_
        cycle_out, _ = self.test('pc1', logoff_cycle_cmd(d.ip('radius')), step=2, timeout=40, allow_error=True)
        accounting = get_detail_records(self, 'nac')

        # ---------------- part 7: the realm --------------------------------------------------------------
        self.test('kdc', kadmin_local_cmd(f"addprinc -randkey {GRADER_PRINC}"), step=1, allow_error=True)
        k_new = {login: kinit_test(self, PROBE, login, P(login), f"/tmp/sre_cc_{login}") for login in ("nina", "omar")}
        k_leaver = kinit_test(self, PROBE, "leaver", P("leaver"), "/tmp/sre_cc_leaver")
        principals = {login: get_principal(self, 'kdc', login) for login in ("nina", "omar")}
        policy = get_policy(self, 'kdc', STAFF_POLICY)
        hd_cpw, _ = self.test(PROBE, kadmin_cmd(HELPDESK, P(HELPDESK), f"cpw -randkey {GRADER_PRINC}"), step=2,
                              allow_error=True)
        hd_add, _ = self.test(PROBE, kadmin_cmd(HELPDESK, P(HELPDESK), f"addprinc -randkey {GRADER_NEW_PRINC}"),
                              step=2, allow_error=True)
        hd_get, _ = self.test(PROBE, kadmin_cmd(HELPDESK, P(HELPDESK), f"getprinc {KRB_ADMIN}"), step=2,
                              allow_error=True)
        self.test('kdc', kadmin_local_cmd(f"delprinc -force {GRADER_PRINC}") + "; "
                  + kadmin_local_cmd(f"delprinc -force {GRADER_NEW_PRINC}"), step=3, allow_error=True)

        # ---------------- part 8: srv --------------------------------------------------------------------
        host_keytab = get_keytab(self, 'srv', "/etc/krb5.keytab")
        k_dev2 = kinit_test(self, PROBE, "dev2", P("dev2"), "/tmp/sre_cc_dev2",
                            then=[gssapi_ssh(f"dev2@{fqdn('srv')}"), negotiate_curl(PRIVATE_URL)])
        plain_out, _ = self.test(PROBE, plain_curl(PRIVATE_URL), allow_error=True)
        stat_out, _ = self.test('srv', keytab_stat_cmd(), allow_error=True)

        # ---------------- part 9: ws ---------------------------------------------------------------------
        su_dev1 = login_probe(self, 'ws', "su", "dev1", P("dev1"), klist=True)
        ssh_dev2 = login_probe(self, PROBE, "ssh", "dev2", P("dev2"), host=fqdn('ws'))

        # ---------------- bonus: LAB.CORP.LAN and the trust ------------------------------------------------
        k_researcher = kinit_test(self, PROBE, f"{RESEARCHER}@{LAB_REALM}", P(RESEARCHER), "/tmp/sre_cc_researcher",
                                  then=[f"kvno host/{fqdn('kdc')}@{REALM}"])

        # ===================================================================================================
        # the facts
        # ===================================================================================================
        def vlan_ok(r, vlan) -> bool:
            return (r.accepted and _norm(r.attr("Tunnel-Type")) in ("vlan", "13")
                    and _norm(r.attr("Tunnel-Medium-Type")) in ("ieee-802", "6")
                    and _digits(r.attr("Tunnel-Private-Group-Id")) == str(vlan))

        sta = {pc: stations[pc].get(mac[pc]) for pc in ('pc1', 'pc2')}
        dot1x_ok = {
            'pc1': station_authorized(sta['pc1']) and supplicant_authorized(wpa['pc1'], "peap"),
            'pc2': station_authorized(sta['pc2']) and supplicant_authorized(wpa['pc2'], "tls"),
        }
        reach = {pc: pings[pc] == 0 for pc in PCS}
        cycle = parse_marks(cycle_out)
        logoff_closes = (dot1x_ok['pc1'] and cycle.get("BEFORE") == "open" and cycle.get("LOGOFF") == "closed")
        logon_reopens = logoff_closes and cycle.get("LOGON") == "open"
        if logoff_closes and cycle.get("LOGON") == "closed":
            # the logon may have come too early: a second cycle, with a longer wait
            out, _ = self.test('pc1', logoff_cycle_cmd(d.ip('radius'), wait=6, tries=5), step=3, timeout=40,
                               allow_error=True)
            retry = parse_marks(out)
            logon_reopens = retry.get("LOGOFF") == "closed" and retry.get("LOGON") == "open"
        acct_start = any(_norm(r.get("acct-status-type")) == "start"
                         and normalize_station_id(r.get("calling-station-id", "")) == mac['pc1']
                         for r in accounting)

        def kadmin_refused(out) -> bool:
            return "requires" in (out or "") and "privilege" in (out or "")

        hd_cpw_ok = "changed" in (hd_cpw or "").lower() or "randomized" in (hd_cpw or "").lower()
        policy_defined = bool(policy) and policy.get("min_length") == POLICY_MIN_LENGTH \
            and policy.get("min_classes") == POLICY_MIN_CLASSES
        policy_applied = all(p is not None and p.get("policy") == STAFF_POLICY for p in principals.values())
        then = k_dev2.get("then") or []
        ssh_sso = k_dev2["ok"] and len(then) > 0 and then[0][1] == "0" and then[0][0].strip().splitlines()[-1:] == ["dev2"]
        http_body, http_code = parse_http(then[1][0]) if len(then) > 1 else ("", None)
        http_sso = k_dev2["ok"] and http_code == 200 and f"REMOTE_USER=dev2@{REALM}" in http_body
        plain_body, plain_code = parse_http(plain_out)
        negotiate_401 = plain_code == 401 and "www-authenticate: negotiate" in plain_body.lower()
        stat_line = next((l[5:] for l in (stat_out or "").splitlines() if l.startswith("STAT=")), "")
        trust_ok = k_researcher["ok"] and bool(k_researcher["then"]) and k_researcher["then"][0][1] == "0" \
            and "kvno =" in k_researcher["then"][0][0]

        # ===================================================================================================
        # questions and grade elements
        # ===================================================================================================
        self.question_dummy(title=tr("Organisation du TP"),
                            hash="411f773d7b7aa35a",
                            description=self._organisation_text(d))

        # ---- Partie 1 -----------------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Premiers pas avec FreeRADIUS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un client et deux utilisateurs"),
            hash="369151010d6593e5",
            description=tr("""
Sur `radius`, FreeRADIUS tourne avec sa configuration d'origine (`/etc/freeradius/3.0`, section
@@ref:freeradius@@). Arrêtez le service et lancez-le en mode debug (`systemctl stop freeradius` puis
`freeradius -X`) dans un terminal pour suivre chaque requête ; testez avec `radtest` depuis `radius`
lui-même (le client `localhost`, secret `testing123`, **ne le supprimez pas** : l'évaluation s'en sert).

1. Déclarez le switch `sw` ({sw_ip}) comme client RADIUS, nom court `sw`, secret `{secret}`.
2. Créez l'utilisateur `alice` (mot de passe `{alice}`) et l'utilisateur `bob` (mot de passe `{bob}`),
   à qui le serveur répond, quand il l'accepte, le message `Reply-Message` « {msg} ».
3. Relancez FreeRADIUS et testez depuis `sw` : `radtest alice MOT_DE_PASSE radius.corp.lan 0 SECRET`,
   puis `radtest -t chap …` (CHAP) ; un mauvais mot de passe doit donner `Access-Reject`.

À la fin, laissez FreeRADIUS tourner comme service (`systemctl start freeradius`).
""").format(sw_ip=d.ip('sw'), secret=d.sw_secret, alice=P("alice"), bob=P("bob"), msg=d.reply_message)
            + hint(tr("""
**Indice 1.** Les fichiers `clients.conf` et `users`, avec un exemple de client et d'entrée, sont dans la section
@@ref:freeradius@@, comme le mode debug et les options de `radtest`. Les valeurs de votre instance
sont aussi dans la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Quand `radtest` n'obtient aucune réponse, `/var/log/freeradius/radius.log` dit pourquoi :
  `unknown client` (adresse absente de `clients.conf`, ou service pas redémarré), ou
  `Shared secret is incorrect`.
- FreeRADIUS lit ses fichiers à son démarrage : redémarrez-le après chaque modification. Arrêtez le
  service avant `freeradius -X`, qui sinon s'arrête sur `Address already in use`.
- La ligne de `Reply-Message` est sous celle de `bob`, et indentée. Sinon FreeRADIUS ne démarre
  plus : `freeradius -XC` donne le fichier, la ligne et l'erreur
  (`Parse error (check) for entry Reply-Message`).
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, à la fin de `/etc/freeradius/3.0/clients.conf` :

```
client sw {{
	ipaddr = {sw}
	secret = {secret}
	shortname = sw
}}
```

En tête de `/etc/freeradius/3.0/users` :

```
alice	Cleartext-Password := "{alice}"

bob	Cleartext-Password := "{bob}"
	Reply-Message := "{msg}"
```

Puis `systemctl restart freeradius` sur `radius`, et les essais depuis `sw` :

```
radtest alice {alice} radius.corp.lan 0 {secret}
radtest -t chap alice {alice} radius.corp.lan 0 {secret}
radtest bob {bob} radius.corp.lan 0 {secret}
```
""").format(sw=d.ip('sw'), secret=d.sw_secret, alice=P("alice"), bob=P("bob"), msg=d.reply_message), level=3)
            + instructor(tr("""
**Solution.** À la fin de `clients.conf` :
""") + code("""
client sw {
	ipaddr = <<ip>>
	secret = <<secret>>
	shortname = sw
}
""", ip=d.ip('sw'), secret=d.sw_secret) + tr("""
En tête de `mods-config/files/authorize` (le fichier `users`) :
""") + code("""
alice	Cleartext-Password := "<<alice>>"

bob	Cleartext-Password := "<<bob>>"
	Reply-Message := "<<msg>>"
""", alice=P("alice"), bob=P("bob"), msg=d.reply_message) + tr("""
puis `systemctl restart freeradius`. Évaluation (depuis `sw`, avec son secret) : `radius_pap_alice`
(3), `radius_chap_alice` (2), `radius_reply_message` (2), `radius_wrong_password` (1).
""")),
        )
        self.add_grade_element(title=no_tr("radius_pap_alice"), max_grade=3, grade_part=part1,
                               grade=3 * int(r_alice.accepted), description=tr("alice acceptée (PAP) depuis sw"))
        self.add_grade_element(title=no_tr("radius_chap_alice"), max_grade=2, grade_part=part1,
                               grade=2 * int(r_chap.accepted), description=tr("alice acceptée (CHAP) depuis sw"))
        self.add_grade_element(title=no_tr("radius_reply_message"), max_grade=2, grade_part=part1,
                               grade=2 * int(r_bob.accepted and r_bob.attr("Reply-Message") == d.reply_message),
                               description=tr("bob accepté avec son Reply-Message"))
        self.add_grade_element(title=no_tr("radius_wrong_password"), max_grade=1, grade_part=part1,
                               grade=int(r_alice.accepted and r_alice_wrong.rejected),
                               description=tr("un mauvais mot de passe est refusé"))

        q12 = self.question_form(
            section=self.section(0),
            title=tr("Observer un échange RADIUS"),
            hash="2c32cee569d4dfac",
            description=tr("""
Sur `radius`, capturez le trafic RADIUS (`tcpdump -i eth0 -n -vv udp port 1812 or udp port 1813`, ou
`tshark -i eth0 -V -f "udp port 1812"`) pendant un `radtest` lancé depuis `sw` (section @@ref:radius@@).

- Port UDP de l'authentification : @@{auth_port:[0-9]+}@@
- Port UDP de la comptabilité (*accounting*) : @@{acct_port:[0-9]+}@@
- Code numérique d'un paquet `Access-Accept` : @@{accept_code:[0-9]+}@@
- Dans la capture, l'attribut `User-Password` est : @@{password:>lisible en clair>>>clear|masqué (MD5 du secret et de l'authentificateur)>>>hidden|absent>>>absent}@@
""")
            + hint(tr("""
**Indice 1.** Les paquets de RADIUS, leurs attributs et la façon dont le mot de passe voyage sont dans la section
@@ref:radius@@ ; `man tcpdump` donne le sens de `-n` et de `-vv`.
"""))
            + hint(tr("""
**Indice 1.** Pour les champs : les deux ports sont dans `/etc/services` (`radius` et `radius-acct`) et à la fin de
la sortie de `freeradius -X` (`Listening on auth address`, `Listening on acct address`) ; le code est
le nombre entre parenthèses après le nom de la réponse, dans la capture ; pour `User-Password`,
comparez ce que `tcpdump -vv` affiche au mot de passe que vous avez tapé.
"""))
            + hint(tr("""
**Indice 2.**

- Lancez `tcpdump` avant `radtest`, avec `-vv` : c'est cette option qui détaille les attributs.
- `radtest` n'envoie que des demandes d'authentification : aucun paquet de comptabilité ne passe
  pendant ce test. Le second port se lit donc ailleurs, dans ce que FreeRADIUS écoute sur `radius`.
- Lisez la réponse d'un essai réussi : avec un mauvais mot de passe, c'est un autre paquet, qui a un
  autre code.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, la capture :

```
tcpdump -i eth0 -n -vv host {sw}
```

Pendant ce temps, depuis `sw`, un essai réussi :

```
radtest alice {alice} radius.corp.lan 0 {secret}
```

Dans la capture, la ligne qui suit les adresses donne le nom de chaque paquet et son code entre
parenthèses ; les attributs viennent dessous, chacun avec sa valeur. Pour les ports, sur `radius` :

```
grep '^radius' /etc/services
```
""").format(sw=d.ip('sw'), alice=P("alice"), secret=d.sw_secret), level=3)
            + instructor(tr("""
**Solution.** 1812, 1813, code 2 (`Access-Request` 1, `Access-Reject` 3) ; `User-Password` est masqué
(XOR avec MD5(secret + Request Authenticator)), mais pas chiffré au sens moderne : qui connaît le secret
le retrouve. Évaluation : `answer_auth_port`, `answer_acct_port`, `answer_accept_code`,
`answer_password` (1 point chacun).
""")),
            cheat_answers={"final": {"auth_port": "1812", "acct_port": "1813", "accept_code": "2",
                                     "password": "hidden"}},
        )
        for key, ok, scope in (("auth_port", _same_int(q12.get("auth_port"), 1812), params.BOTH_EVAL_SCOPE),
                               ("acct_port", _same_int(q12.get("acct_port"), 1813), params.BOTH_EVAL_SCOPE),
                               ("accept_code", _same_int(q12.get("accept_code"), 2), params.BOTH_EVAL_SCOPE),
                               ("password", _norm(q12.get("password")) == "hidden", CHOICE_SCOPE)):
            self.add_grade_element(title=no_tr(f"answer_{key}"), max_grade=1, grade_part=part1, grade=int(ok),
                                   scope=scope)

        # ---- Partie 2 -----------------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — FreeRADIUS sur l'annuaire LDAP"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Authentifier les comptes de l'annuaire"),
            hash="0379d24d01f3ea30",
            description=tr("""
Les comptes du personnel sont dans l'annuaire OpenLDAP de `ldap` (`ldap://ldap.corp.lan`, suffixe
`dc=corp,dc=lan`) : les personnes sous `ou=people` (attribut `uid`), les groupes `posixGroup` sous
`ou=groups` (membres dans `memberUid`). L'annuaire ne se lit qu'authentifié : FreeRADIUS utilise le
compte de service `{dn}` (mot de passe `{pw}`), qui ne lit pas les mots de passe. Vérifiez depuis
`radius` : `ldapsearch -x -H ldap://ldap.corp.lan -D {dn} -W -b ou=people,dc=corp,dc=lan`.

Configurez le module `ldap` de FreeRADIUS (section @@ref:rlm-ldap@@) : serveur, compte de service,
bases des personnes et des groupes, filtre d'appartenance aux groupes ; activez-le et faites
authentifier les comptes trouvés dans l'annuaire **par un bind LDAP** (`Auth-Type LDAP`). Testez :
`radtest emma MOT_DE_PASSE 127.0.0.1 0 testing123` doit répondre `Access-Accept`.
""").format(dn=LDAP_RADIUS_DN, pw=d.ldap_radius_password)
            + hint(tr("""
**Indice 1.** Les réglages du module, le lien qui l'active et les deux blocs prévus en commentaire sont dans la
section @@ref:rlm-ldap@@ ; les fichiers sont `mods-available/ldap` et `sites-available/default`, dans
`/etc/freeradius/3.0`.
"""))
            + hint(tr("""
**Indice 2.**

- `No Auth-Type found` en mode debug : cherchez plus haut. `Ignoring "ldap"`, le lien dans
  `mods-enabled` manque ; `User object found at DN`, la personne est trouvée, mais le bloc
  d'`authorize` est encore en commentaire.
- `Unknown or invalid value "ldap" for attribute Auth-Type` au démarrage : il manque l'autre bloc,
  celui d'`authenticate`. Les deux vont ensemble.
- Un mauvais mot de passe du compte de service empêche FreeRADIUS de démarrer
  (`Bind credentials incorrect`). `freeradius -XC` ne le voit pas : lancez `freeradius -X`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans `/etc/freeradius/3.0/mods-available/ldap`, ces lignes à la place de celles du même nom (trois
d'entre elles sont en commentaire), sans toucher au reste :

```
ldap {{
	server = 'ldap.corp.lan'
	identity = '{dn}'
	password = '{pw}'
	base_dn = 'dc=corp,dc=lan'
	user {{
		base_dn = "ou=people,${{..base_dn}}"
	}}
	group {{
		base_dn = "ou=groups,${{..base_dn}}"
		membership_filter = "(|(member=%{{control:${{..user_dn}}}})(memberUid=%{{%{{Stripped-User-Name}}:-%{{User-Name}}}}))"
	}}
}}
```

Dans `/etc/freeradius/3.0/sites-available/default`, enlevez les `#` de deux blocs : celui qui suit
`-ldap` dans `authorize`, et `Auth-Type LDAP` dans `authenticate`. Ils deviennent :

```
	if ((ok || updated) && User-Password && !control:Auth-Type) {{
		update control {{
			&Auth-Type := ldap
		}}
	}}

	Auth-Type LDAP {{
		ldap
	}}
```

Puis le lien, le redémarrage et l'essai :

```
ln -s ../mods-available/ldap /etc/freeradius/3.0/mods-enabled/ldap
systemctl restart freeradius
radtest emma {emma} 127.0.0.1 0 testing123
```
""").format(dn=LDAP_RADIUS_DN, pw=d.ldap_radius_password, emma=P("emma")), level=3)
            + instructor(tr("""
**Solution.** `mods-available/ldap` (puis `ln -s ../mods-available/ldap mods-enabled/ldap`) :
""") + code("""
ldap {
	server = 'ldap.corp.lan'
	identity = '<<dn>>'
	password = '<<pw>>'
	base_dn = 'dc=corp,dc=lan'
	user {
		base_dn = "ou=people,${..base_dn}"
		filter = "(uid=%{%{Stripped-User-Name}:-%{User-Name}})"
	}
	group {
		base_dn = "ou=groups,${..base_dn}"
		filter = '(objectClass=posixGroup)'
		membership_filter = "(|(member=%{control:${..user_dn}})(memberUid=%{%{Stripped-User-Name}:-%{User-Name}}))"
		membership_attribute = 'memberOf'
	}
	# (the other sections of the file as installed)
}
""", dn=LDAP_RADIUS_DN, pw=d.ldap_radius_password) + tr("""
Dans `sites-available/default` : décommenter dans `authorize`, juste après `-ldap`, le bloc qui
choisit `Auth-Type LDAP`, et dans `authenticate` le bloc `Auth-Type LDAP` :
""") + code("""
authorize {
	...
	-ldap
	if ((ok || updated) && User-Password && !control:Auth-Type) {
		update control {
			&Auth-Type := ldap
		}
	}
	...
}
authenticate {
	...
	Auth-Type LDAP {
		ldap
	}
	...
}
""") + tr("""
Sans le bloc d'`authorize`, la personne est trouvée mais rejetée (`No Auth-Type found`) : rlm_ldap ne
choisit pas lui-même la méthode. Évaluation : l'évaluation change temporairement le mot de passe
d'`emma` dans l'annuaire et vérifie qu'il est accepté (`ldap_live_auth`, 3 points), puis le remet.
""")),
        )
        self.add_grade_element(title=no_tr("ldap_live_auth"), max_grade=3, grade_part=part2,
                               grade=3 * int(r_emma.accepted),
                               description=tr("emma acceptée avec le mot de passe tout juste changé dans l'annuaire"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Autoriser selon le groupe"),
            hash="f1dba988938cc959",
            description=tr("""
L'authentification ne suffit pas : selon son groupe dans l'annuaire, la réponse du serveur donne au
poste son VLAN (section @@ref:rlm-ldap@@). Pour les comptes trouvés dans l'annuaire :

- membres de `{staff}` : `Access-Accept` avec `Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`,
  `Tunnel-Private-Group-Id = "{vlan_staff}"` ;
- membres de `{guest}` : les mêmes attributs avec le VLAN `{vlan_guest}`, et `Session-Timeout = {timeout}` ;
- les autres (par exemple `ines`) : `Access-Reject`, même avec le bon mot de passe.

`emma` est dans `{staff}`, `hugo` dans `{guest}`, `ines` dans aucun des deux. Les utilisateurs du
fichier `users` (partie 1) ne sont pas concernés.
""").format(staff=STAFF_GROUP, guest=GUEST_GROUP, vlan_staff=d.vlan_staff, vlan_guest=d.vlan_guest,
            timeout=d.guest_timeout)
            + hint(tr("""
**Indice 1.** Les attributs du VLAN, le test `LDAP-Group` et la façon de refuser sont à la fin de la section
@@ref:rlm-ldap@@ ; la syntaxe d'unlang (`if`, `elsif`, `update reply`), dans la section
@@ref:freeradius@@.
"""))
            + hint(tr("""
**Indice 2.**

- La politique se place après `-ldap` dans `authorize` : avant, `control:LDAP-UserDn` n'existe pas
  encore et rien n'est testé.
- Entourez-la d'un `if (&control:LDAP-UserDn)` : sans lui, le `reject` final refuserait aussi les
  utilisateurs du fichier `users`.
- Si `emma` est refusée, cherchez dans le mode debug `Checking for user in group objects` : sans
  cette ligne, `membership_filter` est encore en commentaire dans `mods-available/ldap`. Quand le
  groupe est reconnu, `User found in group object` la suit.
"""), level=2)
            + hint(tr("""
**Indice 3.** Dans la section `authorize` de `/etc/freeradius/3.0/sites-available/default`, juste après le bloc qui
pose `Auth-Type` (question précédente) :

```
	if (&control:LDAP-UserDn) {{
		if (LDAP-Group == "{staff}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_staff}"
			}}
		}}
		elsif (LDAP-Group == "{guest}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_guest}"
				&Session-Timeout := {timeout}
			}}
		}}
		else {{
			reject
		}}
	}}
```

Puis, sur `radius` :

```
systemctl restart freeradius
radtest hugo {hugo} 127.0.0.1 0 testing123
radtest ines {ines} 127.0.0.1 0 testing123
```
""").format(staff=STAFF_GROUP, guest=GUEST_GROUP, vlan_staff=d.vlan_staff, vlan_guest=d.vlan_guest,
                  timeout=d.guest_timeout, hugo=P("hugo"), ines=P("ines")), level=3)
            + instructor(tr("""
**Solution.** Dans `authorize`, après le bloc `Auth-Type LDAP` de la question précédente :
""") + code("""
	if (&control:LDAP-UserDn) {
		if (LDAP-Group == "<<staff>>") {
			update reply {
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "<<vlan_staff>>"
			}
		}
		elsif (LDAP-Group == "<<guest>>") {
			update reply {
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "<<vlan_guest>>"
				&Session-Timeout := <<timeout>>
			}
		}
		else {
			reject
		}
	}
""", staff=STAFF_GROUP, guest=GUEST_GROUP, vlan_staff=d.vlan_staff, vlan_guest=d.vlan_guest,
                   timeout=d.guest_timeout) + tr("""
`control:LDAP-UserDn` n'existe que pour une personne trouvée dans l'annuaire : alice, bob ou remy ne
passent pas par cette politique. Évaluation : `ldap_vlan_staff` (3), `ldap_vlan_guest` (3, avec la
durée de session), `ldap_no_group_rejected` (2), `ldap_wrong_password` (1).
""")),
        )
        self.add_grade_element(title=no_tr("ldap_vlan_staff"), max_grade=3, grade_part=part2,
                               grade=3 * int(vlan_ok(r_emma, d.vlan_staff)), description=tr("emma : VLAN du personnel"))
        self.add_grade_element(title=no_tr("ldap_vlan_guest"), max_grade=3, grade_part=part2,
                               grade=3 * int(vlan_ok(r_hugo, d.vlan_guest)
                                             and _digits(r_hugo.attr("Session-Timeout")) == str(d.guest_timeout)),
                               description=tr("hugo : VLAN des invités et durée de session"))
        self.add_grade_element(title=no_tr("ldap_no_group_rejected"), max_grade=2, grade_part=part2,
                               grade=2 * int((r_emma.accepted or r_hugo.accepted) and r_ines.rejected),
                               description=tr("ines (aucun groupe) refusée"))
        self.add_grade_element(title=no_tr("ldap_wrong_password"), max_grade=1, grade_part=part2,
                               grade=int(r_hugo.accepted and r_hugo_wrong.rejected),
                               description=tr("un mauvais mot de passe LDAP est refusé"))

        # ---- Partie 3 -----------------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Double authentification (TOTP)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Mot de passe et code à usage unique"),
            hash="ad8cc366ce75ffce",
            description=tr("""
`remy` travaille à distance : il s'authentifie avec son mot de passe (`{pw}`) **suivi** du code à six
chiffres de son application TOTP (section @@ref:totp@@), dont le secret est `{secret}` (base32).
Calculez un code avec `oathtool --totp -b {secret}`.

Ajoutez `remy` sur `radius` avec son secret TOTP, activez le module `totp` et écrivez la politique :
pour un utilisateur qui a un secret TOTP, les six derniers chiffres du mot de passe reçu sont le code,
le reste est le mot de passe ; les deux doivent être bons. Les autres utilisateurs ne changent pas.
Testez : `radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123` → `Access-Accept`,
le mot de passe seul → `Access-Reject`.
""").format(pw=P("remy"), secret=d.totp_secret)
            + hint(tr("""
**Indice 1.** Le découpage du mot de passe et les attributs que compare le module `totp` sont dans la section
@@ref:totp@@ ; le rôle d'`authorize` et d'`authenticate`, et le format du fichier `users`, dans la
section @@ref:freeradius@@.
"""))
            + hint(tr("""
**Indice 2.**

- `totp` ne va pas dans `authorize` : au démarrage, FreeRADIUS répond
  `"totp" modules aren't allowed in 'authorize' sections`. Il s'appelle dans `Auth-Type PAP`, après
  `pap`.
- Le découpage se place après `files`, qui lit le secret de `remy`, et avant `pap`, qui compare le
  mot de passe.
- `[pap] = ok` puis `[totp] = reject` en mode debug : le mot de passe est bon, pas le code. Dans ce
  mode, un code accepté une fois est refusé la fois suivante : attendez que `oathtool` en affiche un
  autre.
"""), level=2)
            + hint(tr("""
**Indice 3.** En tête de `/etc/freeradius/3.0/users` :

```
remy	Cleartext-Password := "{pw}", TOTP-Secret := "{secret}"
```

Dans `/etc/freeradius/3.0/sites-available/default`, juste avant la ligne `pap` d'`authorize` :

```
	if (&control:TOTP-Secret) {{
		if (&User-Password =~ /^(.*)([0-9]{{6}})$/) {{
			update request {{
				&User-Password := "%{{1}}"
				&TOTP-Password := "%{{2}}"
			}}
		}}
		else {{
			reject
		}}
	}}
```

Dans `authenticate`, à la place du bloc `Auth-Type PAP` :

```
	Auth-Type PAP {{
		pap
		if (&control:TOTP-Secret) {{
			totp
		}}
	}}
```

Puis, sur `radius` :

```
ln -s ../mods-available/totp /etc/freeradius/3.0/mods-enabled/totp
systemctl restart freeradius
radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123
```
""").format(pw=P("remy"), secret=d.totp_secret), level=3)
            + instructor(tr("""
**Solution.** Dans `users` :
""") + code("""
remy	Cleartext-Password := "<<pw>>", TOTP-Secret := "<<secret>>"
""", pw=P("remy"), secret=d.totp_secret) + tr("""
`ln -s ../mods-available/totp mods-enabled/totp`, puis dans `sites-available/default` (le module ne
s'emploie que dans `authenticate`) :
""") + code("""
authorize {
	...
	files
	...
	if (&control:TOTP-Secret) {
		if (&User-Password =~ /^(.*)([0-9]{6})$/) {
			update request {
				&User-Password := "%{1}"
				&TOTP-Password := "%{2}"
			}
		}
		else {
			reject
		}
	}
	...
	pap
}
authenticate {
	Auth-Type PAP {
		pap
		if (&control:TOTP-Secret) {
			totp
		}
	}
	...
}
""") + tr("""
Évaluation : `totp_accepted` (3), `totp_password_alone` (2), `totp_wrong_code` (1, le code d'une autre
heure). Quand le code du moment est refusé (le module refuse un code déjà accepté, par exemple celui que
l'étudiant vient d'essayer), l'évaluation essaie aussi le code précédent, puis le suivant.
""")),
        )
        self.add_grade_element(title=no_tr("totp_accepted"), max_grade=3, grade_part=part3,
                               grade=3 * int(r_totp.accepted), description=tr("mot de passe + code accepté"))
        self.add_grade_element(title=no_tr("totp_password_alone"), max_grade=2, grade_part=part3,
                               grade=2 * int(r_totp.accepted and r_totp_alone.rejected),
                               description=tr("le mot de passe seul est refusé"))
        self.add_grade_element(title=no_tr("totp_wrong_code"), max_grade=1, grade_part=part3,
                               grade=int(r_totp.accepted and r_totp_future.rejected),
                               description=tr("un code d'une autre heure est refusé"))
        q32 = self.question_form(
            section=self.section(0),
            title=tr("Le code TOTP"),
            hash="3675bf9566524303",
            description=tr("""
D'après la section @@ref:totp@@ et `oathtool --totp -v -b SECRET` :

- Durée de validité d'un code (pas de temps), en secondes : @@{step:[0-9]+}@@
- Nombre de chiffres d'un code : @@{digits:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** La section @@ref:totp@@ dit d'où vient un code ; `man oathtool` décrit `--totp`, `-b` et `-v`. Le
secret de `remy` est dans la question précédente, mais n'importe quel secret en base32 convient.
"""))
            + hint(tr("""
**Indice 1.** Pour les champs : ce sont les lignes `Step size (seconds)` et `Digits` de `oathtool --totp -v`.
"""))
            + hint(tr("""
**Indice 2.**

- Sans `-v`, `oathtool` n'affiche que le code du moment ; avec `-v`, les paramètres du calcul le
  précèdent.
- Ne prenez pas `Counter` pour une durée : c'est le nombre de pas écoulés depuis 1970. Deux commandes
  lancées pendant le même pas affichent le même code.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, la première commande donne les paramètres, la seconde compte les caractères d'un code :

```
oathtool --totp -v -b {secret}
oathtool --totp -b {secret} | tr -d '\\n' | wc -c
```
""").format(secret=d.totp_secret), level=3)
            + instructor(tr("""
**Solution.** 30 secondes, 6 chiffres (HMAC-SHA1 du compteur `temps // 30`, tronqué). Évaluation :
`answer_totp_step`, `answer_totp_digits` (1 point chacun).
""")),
            cheat_answers={"final": {"step": "30", "digits": "6"}},
        )
        self.add_grade_element(title=no_tr("answer_totp_step"), max_grade=1, grade_part=part3,
                               grade=int(_same_int(q32.get("step"), 30)))
        self.add_grade_element(title=no_tr("answer_totp_digits"), max_grade=1, grade_part=part3,
                               grade=int(_same_int(q32.get("digits"), 6)))

        # ---- Partie 4 -----------------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Administrer un équipement par RADIUS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Côté serveur : une politique par équipement"),
            hash="72d998f28c8a3a57",
            description=tr("""
L'équipement `router` ({ip}) est administré en ssh ; ses comptes `netadmin` et `auditor` existent
localement **sans mot de passe** : c'est RADIUS qui les authentifie (section @@ref:device-admin@@).
Sur `radius` :

1. déclarez `router` comme client, secret `{secret}` ;
2. créez `netadmin` (mot de passe `{netadmin}`) et `auditor` (mot de passe `{auditor}`) ;
3. seuls les administrateurs réseau (`netadmin`) peuvent ouvrir une session sur les équipements :
   regroupez les équipements dans un *huntgroup* `{hg}` (d'après l'adresse du NAS) et refusez sur ce
   groupe tout autre utilisateur ; `auditor` reste accepté ailleurs (par exemple depuis `localhost`).
""").format(ip=d.ip('router'), secret=d.router_secret, netadmin=P("netadmin"), auditor=P("auditor"),
            hg=DEVICES_HUNTGROUP)
            + hint(tr("""
**Indice 1.** La fin de la section @@ref:device-admin@@ décrit les *huntgroups* ; l'ordre des entrées de `users` et
le sens de `==`, `:=` et `!~` sont dans la section @@ref:freeradius@@. Le fichier des groupes est
`mods-config/preprocess/huntgroups`, dans `/etc/freeradius/3.0`.
"""))
            + hint(tr("""
**Indice 2.**

- `auditor` accepté depuis `router` : la règle `DEFAULT` n'est pas la première du fichier, et
  l'entrée d'`auditor` a terminé la recherche avant elle. En mode debug, `Matched entry … at line N`
  nomme l'entrée retenue.
- Sur une ligne de `users`, ce qui se compare s'écrit avec `==` ou `!~` (`Huntgroup-Name`,
  `User-Name`), ce qui se pose avec `:=` (`Auth-Type`).
- Essayez chaque compte de deux endroits : depuis `router` avec son secret, puis depuis `radius` avec
  le client `localhost`. `radtest` met dans `NAS-IP-Address` l'adresse de la machine où il tourne.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, à la fin de `/etc/freeradius/3.0/clients.conf` :

```
client router {{
	ipaddr = {ip}
	secret = {secret}
	shortname = router
}}
```

À la fin de `/etc/freeradius/3.0/mods-config/preprocess/huntgroups` :

```
{hg}	NAS-IP-Address == {ip}
```

Tout en haut de `/etc/freeradius/3.0/users`, avant les autres entrées :

```
DEFAULT	Huntgroup-Name == "{hg}", User-Name !~ "^(netadmin)$", Auth-Type := Reject

netadmin	Cleartext-Password := "{netadmin}"

auditor	Cleartext-Password := "{auditor}"
```

Puis `systemctl restart freeradius`, et l'essai depuis `router` (accepté, puis refusé) :

```
radtest netadmin {netadmin} radius.corp.lan 0 {secret}
radtest auditor {auditor} radius.corp.lan 0 {secret}
```
""").format(ip=d.ip('router'), secret=d.router_secret, hg=DEVICES_HUNTGROUP, netadmin=P("netadmin"),
                  auditor=P("auditor")), level=3)
            + instructor(tr("""
**Solution.** `clients.conf` : un bloc `client router` (adresse, secret, `shortname = router`) ;
`mods-config/preprocess/huntgroups` :
""") + code("""
<<hg>>	NAS-IP-Address == <<ip>>
""", hg=DEVICES_HUNTGROUP, ip=d.ip('router')) + tr("""
et **en tête** du fichier `users` (la première entrée qui correspond termine la recherche, sauf
`Fall-Through`) :
""") + code("""
DEFAULT	Huntgroup-Name == "<<hg>>", User-Name !~ "^(netadmin)$", Auth-Type := Reject
	Reply-Message := "Acces reserve aux administrateurs reseau"

netadmin	Cleartext-Password := "<<netadmin>>"

auditor	Cleartext-Password := "<<auditor>>"
""", hg=DEVICES_HUNTGROUP, netadmin=P("netadmin"), auditor=P("auditor")) + tr("""
Évaluation (requêtes envoyées depuis `router` avec son secret) : `admin_radius_netadmin` (2),
`admin_radius_auditor_refused` (3 : refusé depuis `router`, accepté depuis `localhost`).
""")),
        )
        self.add_grade_element(title=no_tr("admin_radius_netadmin"), max_grade=2, grade_part=part4,
                               grade=2 * int(r_router_netadmin.accepted),
                               description=tr("netadmin accepté depuis router"))
        self.add_grade_element(title=no_tr("admin_radius_auditor_refused"), max_grade=3, grade_part=part4,
                               grade=3 * int(r_router_netadmin.accepted and r_router_auditor.rejected
                                             and r_local_auditor.accepted),
                               description=tr("auditor refusé sur router mais accepté ailleurs"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Côté équipement : pam_radius_auth"),
            hash="089fe293020d6cc1",
            description=tr("""
Sur `router`, faites vérifier les mots de passe des connexions ssh par `radius` avec le module PAM
`pam_radius_auth` (section @@ref:device-admin@@) : le serveur et le secret dans
`/etc/pam_radius_auth.conf` (lisible par root seul), le module dans la pile `auth` de
`/etc/pam.d/sshd`, **avant** les mots de passe locaux. Le compte local de secours `rescue` (mot de passe
local `{rescue}`) doit continuer à fonctionner, même si `radius` ne répond pas.

Testez depuis une autre machine (`ssh netadmin@router.corp.lan` depuis `srv`, par exemple) : `netadmin`
entre avec son mot de passe RADIUS, `auditor` est refusé, `rescue` entre.
""").format(rescue=P("rescue"))
            + hint(tr("""
**Indice 1.** Le format de `/etc/pam_radius_auth.conf`, la ligne de `/etc/pam.d/sshd` et l'effet de `sufficient`
sont dans la section @@ref:device-admin@@. Le secret est celui de `router` sur `radius` (question
précédente).
"""))
            + hint(tr("""
**Indice 2.**

- Remplacez tout le contenu de `/etc/pam_radius_auth.conf` : avec les serveurs d'exemple du fichier
  installé, le module s'arrête sur `Failed bind to vrf-blue: No such device`.
- Après un refus, lisez `/var/log/auth.log` sur `router`. `All RADIUS servers failed to respond` : le
  secret n'est pas celui de `clients.conf`, ou `radius` ne répond pas.
- PAM relit ses fichiers à chaque connexion : rien à redémarrer sur `router`.
- Pour `rescue`, arrêtez FreeRADIUS un instant sur `radius` : la connexion prend quelques secondes de
  plus, le délai du module, puis réussit.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `router`, tout le contenu de `/etc/pam_radius_auth.conf` :

```
radius.corp.lan	{secret}	3
```

Dans `/etc/pam.d/sshd`, cette ligne juste avant `@include common-auth` :

```
auth	sufficient	pam_radius_auth.so
```

Puis, sur `router` :

```
chmod 600 /etc/pam_radius_auth.conf
```
""").format(secret=d.router_secret), level=3)
            + instructor(tr("""
**Solution.** `/etc/pam_radius_auth.conf` (mode 600) :
""") + code("""
radius.corp.lan	<<secret>>	3
""", secret=d.router_secret) + tr("""
et dans `/etc/pam.d/sshd`, juste avant `@include common-auth` :
""") + code("""
auth	sufficient	pam_radius_auth.so
""") + tr("""
(`sufficient` : un succès RADIUS suffit, un échec laisse `pam_unix` essayer le mot de passe local :
c'est ce qui sauve `rescue`). `pam-auth-update --enable radius` met le module dans `common-auth` pour
tous les services. Évaluation (connexions ssh depuis la machine cachée) : `admin_ssh_netadmin` (3),
`admin_ssh_auditor_refused` (1), `admin_ssh_rescue` (1).
""")),
        )
        netadmin_ok = bool(ssh_netadmin and ssh_netadmin.get("ok"))
        self.add_grade_element(title=no_tr("admin_ssh_netadmin"), max_grade=3, grade_part=part4,
                               grade=3 * int(netadmin_ok), description=tr("connexion ssh de netadmin sur router"))
        self.add_grade_element(title=no_tr("admin_ssh_auditor_refused"), max_grade=1, grade_part=part4,
                               grade=int(netadmin_ok and ssh_auditor is not None and not ssh_auditor.get("ok")),
                               description=tr("connexion ssh d'auditor refusée"))
        self.add_grade_element(title=no_tr("admin_ssh_rescue"), max_grade=1, grade_part=part4,
                               grade=int(netadmin_ok and bool(ssh_rescue and ssh_rescue.get("ok"))),
                               description=tr("le compte local de secours fonctionne"))

        # ---- Partie 5 -----------------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — EAP sur FreeRADIUS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("PEAP et EAP-TLS"),
            hash="117bc5cbcfb7e54f",
            description=tr("""
Le module `eap` de FreeRADIUS utilise un certificat *snakeoil* et fait confiance à toutes les autorités
du système : rien de bon pour du 802.1X (section @@ref:eap@@). La CA de l'entreprise est dans
`/root/ca` sur `radius` (`ca.crt` et sa clé `ca.key`).

1. Créez pour `radius.corp.lan` une clé et un certificat signé par cette CA (CN et `subjectAltName`
   `DNS:radius.corp.lan`), copiés dans `/etc/freeradius/3.0/certs/` lisibles par `freerad`.
2. Configurez le module `eap` : votre certificat et sa clé, la CA de l'entreprise comme seule autorité
   des certificats clients, la méthode par défaut PEAP.
3. Créez l'utilisateur `carol` (mot de passe `{carol}`) : il s'authentifie en PEAP-MSCHAPv2.
4. Testez avec `eapol_test` sur `radius` (fichiers d'exemple dans la section @@ref:eap@@) : PEAP pour
   `carol`, en vérifiant le certificat du serveur (`ca_cert`, `domain_match="radius.corp.lan"`), et
   EAP-TLS avec un certificat client signé par la CA, que vous fabriquez aussi.
""").format(carol=P("carol"))
            + hint(tr("""
**Indice 1.** Les réglages du module (`tls-config tls-common`, `default_eap_type`) et les fichiers d'`eapol_test`
sont dans la section @@ref:eap@@ ; le module se règle dans `/etc/freeradius/3.0/mods-available/eap`.
Pour le certificat : `openssl req`, puis `openssl x509 -req` avec la CA.
"""))
            + hint(tr("""
**Indice 2.**

- FreeRADIUS ne démarre plus et `freeradius -X` finit par `Instantiation failed for module "eap"` :
  la clé, créée par root en mode 600, n'est pas lisible par `freerad`.
- `default_eap_type` est plusieurs fois dans le fichier : changez le premier, directement dans
  `eap {`. Ceux de `ttls` et de `peap` choisissent la méthode à l'intérieur du tunnel.
- Dans la sortie d'`eapol_test`, `CTRL-EVENT-EAP-TLS-CERT-ERROR` donne la raison d'un refus du
  certificat : `self-signed certificate` (c'est encore l'ancien) ou `Domain mismatch` (le nom).
- `FAILURE` sans cette ligne : le tunnel est établi, c'est l'utilisateur qui est refusé. `carol`
  est-elle dans `users`, et FreeRADIUS redémarré ?
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, le certificat du serveur et celui d'un client :

```
cd /root/ca
openssl req -new -newkey rsa:2048 -nodes -keyout radius.key -subj /CN=radius.corp.lan -out radius.csr
printf 'subjectAltName=DNS:radius.corp.lan\\nextendedKeyUsage=serverAuth\\n' > server.ext
openssl x509 -req -in radius.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile server.ext -out radius.crt
openssl req -new -newkey rsa:2048 -nodes -keyout client.key -subj /CN=client.corp.lan -out client.csr
printf 'extendedKeyUsage=clientAuth\\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile client.ext -out client.crt
cp radius.crt radius.key ca.crt /etc/freeradius/3.0/certs/
chown freerad:freerad /etc/freeradius/3.0/certs/radius.key
```

Dans `/etc/freeradius/3.0/mods-available/eap`, ces lignes à la place de celles du même nom :

```
eap {{
	default_eap_type = peap
	tls-config tls-common {{
		private_key_file = ${{certdir}}/radius.key
		certificate_file = ${{certdir}}/radius.crt
		ca_file = ${{certdir}}/ca.crt
	}}
}}
```

En tête de `/etc/freeradius/3.0/users`, puis `systemctl restart freeradius` :

```
carol	Cleartext-Password := "{carol}"
```

Pour les essais, `/root/peap.conf` est celui de la section @@ref:eap@@, avec le mot de passe de
`carol` ; `/root/tls.conf` :

```
network={{
	key_mgmt=IEEE8021X
	eap=TLS
	identity="client.corp.lan"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	client_cert="/root/ca/client.crt"
	private_key="/root/ca/client.key"
}}
```

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | tail -n 1
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | tail -n 1
```
""").format(carol=P("carol")), level=3)
            + instructor(tr("""
**Solution.** Le certificat (dans `/root/ca`) :
""") + code("""
openssl req -new -newkey rsa:2048 -nodes -keyout radius.key -subj /CN=radius.corp.lan -out radius.csr
printf 'subjectAltName=DNS:radius.corp.lan\\nextendedKeyUsage=serverAuth\\n' > ext.cnf
openssl x509 -req -in radius.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile ext.cnf -out radius.crt
cp radius.crt radius.key ca.crt /etc/freeradius/3.0/certs/
chown freerad:freerad /etc/freeradius/3.0/certs/radius.* ; chmod 640 /etc/freeradius/3.0/certs/radius.key
""") + tr("""
Dans `mods-available/eap` : `default_eap_type = peap` et, dans `tls-config tls-common` :
""") + code("""
private_key_file = ${certdir}/radius.key
certificate_file = ${certdir}/radius.crt
ca_file = ${certdir}/ca.crt
""") + tr("""
(supprimer `private_key_password`, la clé n'est pas chiffrée), `carol Cleartext-Password := "…"` dans
`users` (le serveur virtuel `inner-tunnel`, qui traite la phase 2 de PEAP, lit aussi ce fichier), puis
`systemctl restart freeradius`. Évaluation (`eapol_test` vers `127.0.0.1`) : `eap_peap` (4, avec la
vérification du certificat), `eap_peap_wrong_password` (1), `eap_tls` (3, un certificat client de la CA),
`eap_tls_rogue_ca` (1, celui d'une autre CA est refusé).
""")),
        )
        self.add_grade_element(title=no_tr("eap_peap"), max_grade=4, grade_part=part5, grade=4 * int(e_peap["success"]),
                               description=tr("PEAP-MSCHAPv2 de carol, certificat du serveur vérifié"))
        self.add_grade_element(title=no_tr("eap_peap_wrong_password"), max_grade=1, grade_part=part5,
                               grade=int(e_peap["success"] and e_peap_wrong["failure"]),
                               description=tr("PEAP avec un mauvais mot de passe refusé"))
        self.add_grade_element(title=no_tr("eap_tls"), max_grade=3, grade_part=part5, grade=3 * int(e_tls["success"]),
                               description=tr("EAP-TLS avec un certificat client de la CA"))
        self.add_grade_element(title=no_tr("eap_tls_rogue_ca"), max_grade=1, grade_part=part5,
                               grade=int(e_tls["success"] and e_rogue["failure"]),
                               description=tr("EAP-TLS avec le certificat d'une autre CA refusé"))
        q52 = self.question_form(
            section=self.section(0),
            title=tr("Les méthodes EAP"),
            hash="892a1e1b94c2456a",
            description=tr("""
D'après la section @@ref:eap@@ et la sortie de `eapol_test` (lignes `CTRL-EVENT-EAP-PROPOSED-METHOD`) :

- Numéro du type EAP de PEAP : @@{peap:[0-9]+}@@
- Numéro du type EAP de EAP-TLS : @@{tls:[0-9]+}@@
- Méthode utilisée à l'intérieur du tunnel PEAP de `carol` : @@{inner:>PAP|CHAP|MSCHAPv2|GTC}@@
""")
            + hint(tr("""
**Indice 1.** Le tableau des méthodes de la section @@ref:eap@@ donne leur numéro et leur principe ; les fichiers
`peap.conf` et `tls.conf` sont ceux de la question précédente.
"""))
            + hint(tr("""
**Indice 1.** Pour les champs : un numéro est ce qui suit `method=` dans la ligne sans `-> NAK` de chaque essai ;
la méthode du tunnel est nommée au début de la ligne qui se termine par `Authentication succeeded`.
"""))
            + hint(tr("""
**Indice 2.**

- `eapol_test` écrit des centaines de lignes : filtrez avec `grep`, ou redirigez la sortie dans un
  fichier.
- Faites les deux essais, un par fichier. Avec `tls.conf`, deux méthodes sont proposées : celle qui
  finit par `-> NAK` est refusée par le client, l'autre est la bonne.
- Le tunnel a sa propre méthode, choisie après la vérification du certificat : cherchez-la dans les
  lignes qui suivent `TLS done, proceed to Phase 2`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `radius`, la méthode retenue dans chaque essai, puis celle du tunnel :

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep 'Authentication succeeded'
```
"""), level=3)
            + instructor(tr("""
**Solution.** PEAP 25, EAP-TLS 13, MSCHAPv2 (type 26) dans le tunnel. Évaluation : `answer_eap_peap`,
`answer_eap_tls`, `answer_eap_inner` (1 point chacun).
""")),
            cheat_answers={"final": {"peap": "25", "tls": "13", "inner": "MSCHAPv2"}},
        )
        self.add_grade_element(title=no_tr("answer_eap_peap"), max_grade=1, grade_part=part5,
                               grade=int(_same_int(q52.get("peap"), 25)))
        self.add_grade_element(title=no_tr("answer_eap_tls"), max_grade=1, grade_part=part5,
                               grade=int(_same_int(q52.get("tls"), 13)))
        self.add_grade_element(title=no_tr("answer_eap_inner"), max_grade=1, grade_part=part5,
                               grade=int(_norm(q52.get("inner")) == "mschapv2"), scope=CHOICE_SCOPE)

        # ---- Partie 6 -----------------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — 802.1X sur le switch"))
        self.question_dummy(
            section=self.section(0),
            title=tr("L'authentificateur : hostapd sur sw"),
            hash="d931877abbc7278e",
            description=tr("""
`sw` est un switch Linux : le pont `br0` relie `eth0` (vers le réseau) et les ports d'accès `eth1`
(`pc1`), `eth2` (`pc2`) et `eth3` (`pc3`). Pour l'instant tout passe. Faites-en un switch 802.1X
(section @@ref:dot1x@@), avec le serveur RADIUS de l'entreprise `nac` ({nac}, secret `{secret}`, déjà
prêt : il connaît `sw` et les comptes des postes) :

1. un `hostapd` par port d'accès (`/etc/hostapd/eth1.conf` … pour `systemctl start hostapd@eth1` …),
   pilote `wired`, 802.1X, authentification **et comptabilité** vers `nac`, NAS `sw`, et
   `ctrl_interface=/var/run/hostapd` (l'évaluation interroge `hostapd_cli`) ;
2. le contrôle des ports : une table nftables de la famille `bridge` ne laisse passer, depuis un port
   d'accès, que les trames des adresses MAC autorisées (un *set*), EAPOL compris vers `sw` lui-même ;
3. un script lancé par `hostapd_cli -a` sur chaque port ajoute l'adresse au *set* quand un poste est
   authentifié (`AP-STA-CONNECTED`) et l'enlève quand il ne l'est plus (`AP-STA-DISCONNECTED`) ;
   un poste authentifié avant que `hostapd_cli` ne soit lancé doit aussi être ajouté.

`pc3` n'a pas de supplicant : il doit rester sans accès au réseau.
""").format(nac=d.ip('nac'), secret=d.nac_secret)
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:dot1x@@ (« Un switch Linux authentificateur : hostapd ») : le fichier
d'un port, la table nftables, les arguments que `hostapd_cli -a` donne au script et ce que montre
`all_sta`.
"""))
            + hint(tr("""
**Indice 2.**

- Le script doit être exécutable, et donné à `-a` par son chemin complet : sinon rien ne s'affiche,
  et le *set* reste vide.
- `hostapd_cli` s'arrête quand son `hostapd` redémarre : relancez-le ensuite pour ce port
  (`pgrep -a hostapd_cli` montre ceux qui tournent). Lancé avant hostapd, il répond
  `Failed to connect to hostapd`.
- Dans la chaîne `input`, l'exception pour EAPOL est indispensable : sans elle, hostapd ne voit aucun
  poste et `all_sta` reste vide.
- Vérifiez en deux temps, quand un supplicant tourne : `hostapd_cli -i eth1 all_sta` (hostapd
  autorise le poste), puis `nft list set bridge …` (le script a ajouté l'adresse).
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw`, `/etc/hostapd/eth1.conf` (sans numéro de port, hostapd prend ceux de RADIUS) :

```
{conf}
```

`/etc/nftables-dot1x.nft` :

```
{nft}
```

`{path}`, avec un mode `SYNC` pour les postes déjà autorisés :

```
{script}
```

Puis les deux autres ports, et le lancement dans cet ordre :

```
for i in 2 3; do sed "s/^interface=.*/interface=eth$i/" /etc/hostapd/eth1.conf > /etc/hostapd/eth$i.conf; done
chmod 755 {path}
nft -f /etc/nftables-dot1x.nft
systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3
for i in 1 2 3; do
  hostapd_cli -B -p /var/run/hostapd -i eth$i -a {path}
  {path} eth$i SYNC
done
```
""").format(conf="\n".join(line for line in render_hostapd_wired('eth1', d.ip('sw'), 'sw',
                  d.ip('nac'), d.nac_secret, acct_server=d.ip('nac')).splitlines() if "_port=" not in
                  line), nft=render_port_control_nft([ACCESS_PORTS[pc] for pc in PCS], PORT_TABLE,
                  PORT_SET).rstrip(), script=render_action_script(PORT_TABLE, PORT_SET).rstrip(),
                  path=ACTION_SCRIPT), level=3)
            + instructor(tr("""
**Solution.** `/etc/hostapd/eth1.conf` (de même `eth2.conf` et `eth3.conf`) :
""") + code(render_hostapd_wired('eth1', d.ip('sw'), 'sw', d.ip('nac'), d.nac_secret, acct_server=d.ip('nac')))
                         + tr("""
La table (`nft -f /etc/nftables-dot1x.nft`) et le script `/usr/local/sbin/dot1x-port` :
""") + code(render_port_control_nft([ACCESS_PORTS[pc] for pc in PCS], PORT_TABLE, PORT_SET))
                         + code(render_action_script(PORT_TABLE, PORT_SET), "sh") + tr("""
puis `systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3` et, pour chaque port,
`hostapd_cli -B -p /var/run/hostapd -i eth1 -a /usr/local/sbin/dot1x-port` suivi de
`/usr/local/sbin/dot1x-port eth1 SYNC` (les postes autorisés avant le lancement de `hostapd_cli`). La
chaîne `input` laisse passer EAPOL : les trames 802.1X (adresse `01:80:c2:00:00:03`) traversent le
crochet `input` du pont avant d'arriver à hostapd.
""")),
        )
        self.question_dummy(
            section=self.section(0),
            title=tr("Les supplicants : pc1 et pc2"),
            hash="2561e53f2be8a89c",
            description=tr("""
Configurez `wpa_supplicant` en mode filaire (`/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf` pour
`systemctl start wpa_supplicant-wired@eth0`, avec `ctrl_interface=/var/run/wpa_supplicant`) :

- `pc1` : PEAP-MSCHAPv2 avec le compte `{user}` (mot de passe `{pw}`), en vérifiant le certificat de
  `nac` (la CA de l'entreprise est dans `{ca}`, le nom attendu `nac.corp.lan`) ;
- `pc2` : EAP-TLS avec son certificat `{cert}` et sa clé `{key}` ; `nac` exige que l'identité annoncée
  soit le CN du certificat, `{identity}`.

`wpa_cli -i eth0 status` doit montrer `suppPortStatus=Authorized`, et `pc1` / `pc2` joindre `radius`.
Après une déconnexion (`wpa_cli -i eth0 logoff`), le port doit se refermer, et se rouvrir après
`wpa_cli -i eth0 logon`. `nac` doit avoir reçu de `sw` un enregistrement de comptabilité `Start`.
Démarrez les supplicants **après** hostapd (sinon `wpa_cli -i eth0 logon` relance l'authentification).
""").format(user=NAC_DOT1X_USER, pw=P(NAC_DOT1X_USER), ca=CLIENT_CA, cert=PC2_CERT, key=PC2_KEY,
            identity=PC2_IDENTITY)
            + hint(tr("""
**Indice 1.** Le fichier de `wpa_supplicant` et les commandes de `wpa_cli` sont dans la section @@ref:dot1x@@ (« Le
supplicant : wpa_supplicant »), qui dit aussi quelles lignes changent pour EAP-TLS.
"""))
            + hint(tr("""
**Indice 2.**

- `EAP state=FAILURE` : lisez `journalctl -u wpa_supplicant-wired@eth0`. Un échec du certificat de
  `nac` y apparaît (`certificate verify failed`) ; pour `pc2`, si tout semble bon, vérifiez
  l'`identity`.
- `suppPortStatus=Authorized` mais aucun `ping` ne passe : l'adresse n'est pas dans le *set* de `sw`.
  C'est le script ou `hostapd_cli` qu'il faut revoir, pas le poste.
- `Supplicant PAE state` reste à `AUTHENTICATING` : `nac` ne répond pas à `sw`, vérifiez le secret
  des fichiers de hostapd. À `CONNECTING` : hostapd ne voit pas le poste, regardez la chaîne `input`.
- Attendez cinq secondes entre `logoff` et `logon` : trop rapprochés, le port ne se rouvre qu'une
  demi-minute plus tard.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `pc1`, `{conf}` :

```
{pc1}
```

Sur `pc2`, le même fichier :

```
{pc2}
```

Puis, sur chacun des deux, hostapd tournant déjà sur `sw` :

```
systemctl restart wpa_supplicant-wired@eth0
sleep 3
wpa_cli -i eth0 status | grep suppPortStatus
ping -c 1 radius.corp.lan
```
""").format(pc1=render_wpa_supplicant_wired(render_network_block("PEAP", NAC_DOT1X_USER,
                  password=P(NAC_DOT1X_USER), ca_cert=CLIENT_CA, domain_match=fqdn('nac'))).rstrip(),
                  pc2=render_wpa_supplicant_wired(render_network_block("TLS", PC2_IDENTITY,
                  ca_cert=CLIENT_CA, domain_match=fqdn('nac'), client_cert=PC2_CERT,
                  private_key=PC2_KEY)).rstrip(), conf=WPA_CONF), level=3)
            + instructor(tr("""
**Solution.** `pc1` :
""") + code(render_wpa_supplicant_wired(render_network_block("PEAP", NAC_DOT1X_USER, password=P(NAC_DOT1X_USER),
                                                             ca_cert=CLIENT_CA, domain_match=fqdn('nac'))))
                         + tr("""
`pc2` :
""") + code(render_wpa_supplicant_wired(render_network_block("TLS", PC2_IDENTITY, ca_cert=CLIENT_CA,
                                                             domain_match=fqdn('nac'), client_cert=PC2_CERT,
                                                             private_key=PC2_KEY)))
                         + tr("""
puis `systemctl restart wpa_supplicant-wired@eth0`. Évaluation : `dot1x_pc1_peap` (3) et `dot1x_pc2_tls`
(3) (port autorisé dans `hostapd_cli all_sta` et supplicant authentifié avec la bonne méthode),
`dot1x_pc1_reachable` et `dot1x_pc2_reachable` (1 chacun), `dot1x_pc3_blocked` (3),
`dot1x_logoff_closes` (2), `dot1x_logon_reopens` (1), `dot1x_accounting` (3, un `Start` avec
l'adresse MAC de `pc1` dans `Calling-Station-Id`).
""")),
        )
        self.add_grade_element(title=no_tr("dot1x_pc1_peap"), max_grade=3, grade_part=part6, grade=3 * int(dot1x_ok['pc1']),
                               description=tr("pc1 authentifié en PEAP, port autorisé"))
        self.add_grade_element(title=no_tr("dot1x_pc2_tls"), max_grade=3, grade_part=part6, grade=3 * int(dot1x_ok['pc2']),
                               description=tr("pc2 authentifié en EAP-TLS, port autorisé"))
        self.add_grade_element(title=no_tr("dot1x_pc1_reachable"), max_grade=1, grade_part=part6,
                               grade=int(dot1x_ok['pc1'] and reach['pc1']), description=tr("pc1 joignable"))
        self.add_grade_element(title=no_tr("dot1x_pc2_reachable"), max_grade=1, grade_part=part6,
                               grade=int(dot1x_ok['pc2'] and reach['pc2']), description=tr("pc2 joignable"))
        self.add_grade_element(title=no_tr("dot1x_pc3_blocked"), max_grade=3, grade_part=part6,
                               grade=3 * int(any(dot1x_ok[pc] and reach[pc] for pc in ('pc1', 'pc2'))
                                             and pings['pc3'] not in (0, -2)),
                               description=tr("pc3 (sans 802.1X) n'a pas accès au réseau"))
        self.add_grade_element(title=no_tr("dot1x_logoff_closes"), max_grade=2, grade_part=part6,
                               grade=2 * int(logoff_closes), description=tr("le port de pc1 se ferme après logoff"))
        self.add_grade_element(title=no_tr("dot1x_logon_reopens"), max_grade=1, grade_part=part6,
                               grade=int(logon_reopens),
                               description=tr("le port de pc1 se rouvre après logon"))
        self.add_grade_element(title=no_tr("dot1x_accounting"), max_grade=3, grade_part=part6,
                               grade=3 * int(acct_start), description=tr("comptabilité : Start de pc1 reçu par nac"))
        q63 = self.question_form(
            section=self.section(0),
            title=tr("Observer EAPOL"),
            hash="8ab543deeb952fb9",
            description=tr("""
`pc1` étant authentifié, capturez sur `sw`, sur son port (`tcpdump -i eth1 -e -n -vv ether proto 0x888e`),
pendant que vous relancez son supplicant (`systemctl restart wpa_supplicant-wired@eth0` ; section
@@ref:dot1x@@).

- EtherType des trames EAPOL (en hexadécimal) : @@{ethertype:.+}@@
- Adresse MAC de destination des trames envoyées par `pc1` : @@{dst_mac:.+}@@
- Première trame envoyée par `pc1` après ce redémarrage, pour lancer l'authentification : @@{first:>EAPOL-Start>>>start|EAP-Response/Identity>>>identity|EAPOL-Logoff>>>logoff|EAP-Success>>>success}@@
""")
            + hint(tr("""
**Indice 1.** Le déroulement d'une authentification, trame par trame, est au début de la section @@ref:dot1x@@ ;
`man tcpdump` décrit `-e` et `-Q`.
"""))
            + hint(tr("""
**Indice 1.** Pour les champs : l'EtherType est le nombre entre parenthèses après `ethertype` ; l'adresse de
destination est celle qui suit le `>` dans les trames de `pc1`, la même pour toutes ; la première
trame est le nom écrit en fin de ligne sur la première trame de `pc1` après son redémarrage.
"""))
            + hint(tr("""
**Indice 2.**

- Dans une capture sur `eth1`, les trames de `pc1` et celles du switch se mêlent : repérez l'adresse
  MAC de `pc1` (`ip link` sur `pc1`), avant le `>`, ou ne gardez que les trames reçues avec `-Q in`.
- Avant de relancer le supplicant, vérifiez que `pc1` est authentifié (`wpa_cli -i eth0 status`) : juste
  après un `logoff`, le switch peut ne répondre qu'une demi-minute plus tard.
- La capture est vide : `tcpdump` doit tourner avant le redémarrage, et l'échange ne commence que deux
  secondes environ après lui. Il ne dure ensuite qu'un instant.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `sw`, seulement les trames reçues, donc envoyées par `pc1` :

```
tcpdump -Q in -i eth1 -e -n -vv ether proto 0x888e
```

Sur `pc1`, pendant la capture, un échange complet depuis le début :

```
systemctl restart wpa_supplicant-wired@eth0
```

Chaque trame commence par une ligne : l'heure, l'adresse source, `>`, la destination, `ethertype`,
puis le nom de la trame.
"""), level=3)
            + instructor(tr("""
**Solution.** `0x888e`, `01:80:c2:00:00:03` (l'adresse de groupe PAE, jamais relayée par un pont),
`EAPOL-Start` (le switch répond par `EAP-Request/Identity`). Évaluation : `answer_ethertype`,
`answer_pae_address`, `answer_first_frame` (1 point chacun).
""")),
            cheat_answers={"final": {"ethertype": "0x888e", "dst_mac": PAE_GROUP_ADDRESS, "first": "start"}},
        )
        self.add_grade_element(title=no_tr("answer_ethertype"), max_grade=1, grade_part=part6,
                               grade=int(_hex(q63.get("ethertype")) == "888e"))
        self.add_grade_element(title=no_tr("answer_pae_address"), max_grade=1, grade_part=part6,
                               grade=int(normalize_mac(q63.get("dst_mac") or "") == PAE_GROUP_ADDRESS))
        self.add_grade_element(title=no_tr("answer_first_frame"), max_grade=1, grade_part=part6,
                               grade=int(_norm(q63.get("first")) == "start"), scope=CHOICE_SCOPE)

        # ---- Partie 7 -----------------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Administrer le royaume Kerberos"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Comptes, politique et droits"),
            hash="7dcd2a9e6cdb8f53",
            description=tr("""
Le royaume `{realm}` existe sur `kdc` (`krb5kdc` et `kadmind` tournent ; section @@ref:mit@@) avec
l'administrateur `admin/admin` et les comptes `dev1`, `dev2` et `leaver`. Sur `kdc`, avec
`kadmin.local` :

1. une politique de mots de passe `{policy}` : au moins {length} caractères de {classes} classes
   différentes ;
2. les nouveaux comptes `nina` (mot de passe `{nina}`) et `omar` (`{omar}`), soumis à cette politique ;
3. `leaver` a quitté l'entreprise : interdisez-lui tout ticket, sans supprimer son compte ;
4. le compte `{helpdesk}` (mot de passe `{hd}`) peut changer le mot de passe et consulter les comptes des
   utilisateurs (`*@{realm}`, un seul composant), rien d'autre, et aucun droit sur les administrateurs
   (`*/admin`) : `kadm5.acl`, puis `systemctl restart krb5-admin-server`.

Testez depuis `kdc` : `kinit nina`, `klist`, `kinit leaver`, `kadmin -p {helpdesk} -q "cpw dev1"`…
""").format(realm=REALM, policy=STAFF_POLICY, length=POLICY_MIN_LENGTH, classes=POLICY_MIN_CLASSES,
            nina=P("nina"), omar=P("omar"), helpdesk=HELPDESK, hd=P(HELPDESK))
            + hint(tr("""
**Indice 1.** Les commandes de `kadmin.local` (politique, comptes, interdiction des tickets) et les lettres de
droits de `kadm5.acl` sont dans la section @@ref:mit@@. Les fichiers du KDC sont dans `/etc/krb5kdc`.
"""))
            + hint(tr("""
**Indice 2.**

- Créez la politique avant les comptes : `addprinc -policy` accepte un nom de politique inconnu, avec
  un simple avertissement (`policy "staff" does not exist`). `kadmin.local -q "getprinc nina"`
  montre la politique du compte.
- `leaver` : `kinit` doit répondre `Client's credentials have been revoked`, et `getprinc leaver`
  montrer `DISALLOW_ALL_TIX`.
- `Operation requires … privilege` pour un droit que vous venez de donner : `kadmind` n'a pas relu
  `kadm5.acl`, redémarrez-le. `Communication failure with server` juste après ce redémarrage :
  attendez deux secondes, il n'écoute pas encore.
- Donnez une cible à la ligne de `helpdesk` (troisième colonne) : essayez aussi ce qui doit lui être
  refusé, `getprinc admin/admin` et `addprinc`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `kdc` :

```
kadmin.local -q "addpol -minlength {length} -minclasses {classes} {policy}"
kadmin.local -q "addprinc -policy {policy} -pw {nina} nina"
kadmin.local -q "addprinc -policy {policy} -pw {omar} omar"
kadmin.local -q "modprinc -allow_tix leaver"
kadmin.local -q "addprinc -pw {hd} {helpdesk}"
echo "{helpdesk}@{realm} ci *@{realm}" >> /etc/krb5kdc/kadm5.acl
systemctl restart krb5-admin-server
sleep 2
kadmin -p {helpdesk} -w {hd} -q "getprinc nina"
kadmin -p {helpdesk} -w {hd} -q "getprinc admin/admin"
```

L'avant-dernière commande décrit le compte, la dernière est refusée. `helpdesk` n'a pas de droit sur
les politiques : il lit `staff [does not exist]`, même quand la politique existe.
""").format(length=POLICY_MIN_LENGTH, classes=POLICY_MIN_CLASSES, policy=STAFF_POLICY,
                  nina=P("nina"), omar=P("omar"), hd=P(HELPDESK), helpdesk=HELPDESK, realm=REALM), level=3)
            + instructor(tr("""
**Solution.**
""") + code("""
kadmin.local -q "addpol -minlength <<length>> -minclasses <<classes>> <<policy>>"
kadmin.local -q "addprinc -policy <<policy>> -pw <<nina>> nina"
kadmin.local -q "addprinc -policy <<policy>> -pw <<omar>> omar"
kadmin.local -q "modprinc -allow_tix leaver"
kadmin.local -q "addprinc -pw <<hd>> <<helpdesk>>"
echo "<<helpdesk>>@<<realm>>	ci	*@<<realm>>" >> /etc/krb5kdc/kadm5.acl
systemctl restart krb5-admin-server
""", length=POLICY_MIN_LENGTH, classes=POLICY_MIN_CLASSES, policy=STAFF_POLICY, nina=P("nina"), omar=P("omar"),
                   hd=P(HELPDESK), helpdesk=HELPDESK, realm=REALM) + tr("""
`*@CORP.LAN` ne désigne que les principaux à un composant : `admin/admin` n'en fait pas partie.
Évaluation : `krb_new_users` (2, `kinit` de nina et omar), `krb_policy_defined` (1), `krb_policy_applied`
(1), `krb_leaver_disabled` (1, « credentials have been revoked »), `krb_helpdesk_cpw` (1, sur un compte
de test créé puis supprimé par l'évaluation), `krb_helpdesk_limited` (1, ni création de compte ni
lecture de `admin/admin`).
""")),
        )
        new_ok = sum(int(k["ok"]) for k in k_new.values())
        self.add_grade_element(title=no_tr("krb_new_users"), max_grade=2, grade_part=part7, grade=new_ok,
                               description=tr("kinit de nina et d'omar"))
        self.add_grade_element(title=no_tr("krb_policy_defined"), max_grade=1, grade_part=part7,
                               grade=int(policy_defined), description=tr("politique staff définie"))
        self.add_grade_element(title=no_tr("krb_policy_applied"), max_grade=1, grade_part=part7,
                               grade=int(policy_applied), description=tr("politique staff appliquée à nina et omar"))
        self.add_grade_element(title=no_tr("krb_leaver_disabled"), max_grade=1, grade_part=part7,
                               grade=int(k_leaver["error"] == "revoked"), description=tr("leaver ne reçoit plus de ticket"))
        self.add_grade_element(title=no_tr("krb_helpdesk_cpw"), max_grade=1, grade_part=part7, grade=int(hd_cpw_ok),
                               description=tr("helpdesk change un mot de passe"))
        self.add_grade_element(title=no_tr("krb_helpdesk_limited"), max_grade=1, grade_part=part7,
                               grade=int(hd_cpw_ok and kadmin_refused(hd_add) and kadmin_refused(hd_get)),
                               description=tr("helpdesk ne crée pas de compte et ne lit pas admin/admin"))
        q72 = self.question_form(
            section=self.section(0),
            title=tr("Les tickets"),
            hash="566a3e9a7cf2dd2a",
            description=tr("""
Sur `kdc`, après `kinit dev1`, lisez `klist -e` ; capturez une demande de ticket
(`tcpdump -i eth0 -n port 88` sur `kdc` pendant un `kinit` lancé depuis `srv` ou `ws` une fois leur
`krb5.conf` écrit, section @@ref:kerberos@@).

- Principal de service du premier ticket obtenu (le TGT) : @@{tgt:.+}@@
- Type de chiffrement (*etype*) de ce ticket : @@{enctype:.+}@@
- Port du KDC : @@{port:[0-9]+}@@
""")
            + hint(tr("""
**Indice 1.** Les échanges et ce que contient un ticket sont dans la section @@ref:kerberos@@ ; `kinit` et les
options de `klist`, dans la section @@ref:mit@@.
"""))
            + hint(tr("""
**Indice 1.** Pour les champs : le principal est la colonne `Service principal` de `klist` ; l'*etype*, la seconde
valeur de la ligne `Etype (skey, tkt)` de `klist -e` ; le port, le nombre qui suit l'adresse du KDC
dans la capture.
"""))
            + hint(tr("""
**Indice 2.**

- Le type de chiffrement n'est affiché qu'avec l'option `-e`.
- Un `kinit` lancé sur `kdc` même ne passe pas par `eth0` mais par `lo` : capturez sur `lo`, et vous
  n'avez besoin d'aucune autre machine.
- `klist` montre un ticket par service demandé : juste après `kinit`, il n'y en a qu'un, celui que la
  question décrit.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `kdc`, dans un premier terminal :

```
tcpdump -i lo -n port 88
```

Dans un second (`kinit` demande le mot de passe de `dev1`) :

```
kinit dev1
klist -e
```

La ligne d'un ticket donne ses dates, puis son service. La ligne `Etype (skey, tkt)` donne deux
types : celui de la clé de session, puis celui du ticket.
"""), level=3)
            + instructor(tr("""
**Solution.** `krbtgt/CORP.LAN@CORP.LAN`, `aes256-cts-hmac-sha1-96`, port 88 (UDP, ou TCP pour les
grandes réponses). Évaluation : `answer_tgt`, `answer_enctype`, `answer_kdc_port` (1 point chacun).
""")),
            cheat_answers={"final": {"tgt": f"krbtgt/{REALM}@{REALM}", "enctype": "aes256-cts-hmac-sha1-96",
                                     "port": "88"}},
        )
        self.add_grade_element(title=no_tr("answer_tgt"), max_grade=1, grade_part=part7,
                               grade=int(_norm(q72.get("tgt")) == _norm(f"krbtgt/{REALM}@{REALM}")))
        self.add_grade_element(title=no_tr("answer_enctype"), max_grade=1, grade_part=part7,
                               grade=int(_norm(q72.get("enctype")) == "aes256-cts-hmac-sha1-96"))
        self.add_grade_element(title=no_tr("answer_kdc_port"), max_grade=1, grade_part=part7,
                               grade=int(_same_int(q72.get("port"), 88)))

        # ---- Partie 8 -----------------------------------------------------------------------------------
        part8 = self.add_grade_part(no_tr("part8"), tr("Partie 8 — Des services kerberisés"))
        self.question_dummy(
            section=self.section(0),
            title=tr("ssh sans mot de passe"),
            hash="0cd4b4da682296b3",
            description=tr("""
Sur `srv` (où `dev1` et `dev2` existent sans mot de passe local ; section @@ref:gssapi@@) :

1. écrivez `/etc/krb5.conf` (royaume `{realm}`, KDC et serveur d'administration `kdc.corp.lan`, pas de
   DNS : `rdns = false`, `dns_canonicalize_hostname = false`) ;
2. créez le principal `host/srv.corp.lan` et mettez sa clé dans `/etc/krb5.keytab`, avec `kadmin`
   depuis `srv` (administrateur `admin/admin`, mot de passe `{kadmin}`) ;
3. autorisez l'authentification GSSAPI dans `sshd` (attention : le nom de la machine est `srv`, la clé
   celle de `srv.corp.lan`).

Test, depuis `kdc` : `kinit dev2` puis `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` entre sans
mot de passe.
""").format(realm=REALM, kadmin=P("kadmin"))
            + hint(tr("""
**Indice 1.** Ce qu'il faut à un service, les options de `sshd` et celles du client sont dans la section
@@ref:gssapi@@ ; le contenu de `krb5.conf`, `kadmin` et `ktadd`, dans la section @@ref:mit@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le refus de `ssh` dit d'abord où chercher : si `gssapi-with-mic` n'est pas dans la liste entre
  parenthèses de `Permission denied`, `sshd` n'a pas l'option, ou n'a pas été redémarré.
- S'il y est et que `klist` montre un ticket `host/srv.corp.lan`, la clé n'est pas acceptée : c'est
  la vérification stricte du nom, `GSSAPIStrictAcceptorCheck`.
- `Server host/srv@CORP.LAN not found in Kerberos database` (`ssh -v`) : appelez la machine par son
  nom complet, `srv.corp.lan`.
- Chaque `ktadd` renouvelle la clé : les tickets d'avant sont refusés. Refaites `kinit dev2`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

`/etc/ssh/sshd_config.d/kerberos.conf` :

```
GSSAPIAuthentication yes
GSSAPIStrictAcceptorCheck no
```

Le principal, sa clé, puis `sshd` :

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey host/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd host/srv.corp.lan"
klist -k /etc/krb5.keytab
systemctl restart ssh
```
""").format(krb5=self.net_scheme.krb5_conf().rstrip(), kadmin=P("kadmin")), level=3)
            + instructor(tr("""
**Solution.** `/etc/krb5.conf` :
""") + code(self.net_scheme.krb5_conf()) + tr("""
puis :
""") + code("""
kadmin -p admin/admin -q "addprinc -randkey host/srv.corp.lan"
kadmin -p admin/admin -q "ktadd host/srv.corp.lan"        # -> /etc/krb5.keytab
printf 'GSSAPIAuthentication yes\\nGSSAPIStrictAcceptorCheck no\\n' > /etc/ssh/sshd_config.d/kerberos.conf
systemctl restart ssh
""") + tr("""
`GSSAPIStrictAcceptorCheck no` : sshd n'exige plus la clé de `host/NOM_DE_LA_MACHINE` (`host/srv`) et
accepte toute clé du keytab. Évaluation : `krb_host_keytab` (1), `krb_ssh_sso` (4, depuis la machine
cachée : `kinit dev2` puis ssh limité à `gssapi-with-mic`).
""")),
        )
        self.add_grade_element(title=no_tr("krb_host_keytab"), max_grade=1, grade_part=part8,
                               grade=int(any(p == f"host/{fqdn('srv')}@{REALM}" for _, p in host_keytab)),
                               description=tr("clé de host/srv.corp.lan dans /etc/krb5.keytab"))
        self.add_grade_element(title=no_tr("krb_ssh_sso"), max_grade=4, grade_part=part8, grade=4 * int(ssh_sso),
                               description=tr("ssh de dev2 sur srv avec son ticket"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un site web protégé par Kerberos"),
            hash="da426ecad23b22e1",
            description=tr("""
Apache tourne sur `srv` ; la page `{url}` affiche l'utilisateur authentifié (`REMOTE_USER`). Protégez
`/private` par Kerberos (SPNEGO, module `mod_auth_gssapi`, section @@ref:gssapi@@) : principal
`HTTP/srv.corp.lan`, sa clé dans un keytab lisible par Apache mais **pas par tout le monde**.

Test, depuis `kdc` après `kinit dev2` : `curl --negotiate -u : {url}` affiche
`REMOTE_USER=dev2@{realm}` ; sans ticket, `curl -i {url}` répond `401` avec `WWW-Authenticate: Negotiate`.
""").format(url=PRIVATE_URL, realm=REALM)
            + hint(tr("""
**Indice 1.** Le bloc `<Location /private>`, les droits du keytab et le test avec `curl` sont dans la section
@@ref:gssapi@@ ; `ktadd -k`, dans la section @@ref:mit@@. Un fichier de `/etc/apache2/conf-available`
s'active avec `a2enconf`.
"""))
            + hint(tr("""
**Indice 2.**

- `Invalid command 'GssapiCredStore'` (`apachectl configtest`) : le module n'est pas activé, et
  Apache ne démarre plus.
- Un `401` malgré le ticket : `/var/log/apache2/error.log` dit `failed to get server creds` quand
  Apache ne peut pas lire le keytab. `ktadd` le crée pour root seul, en mode 600.
- Un keytab à part, qui ne contient que `HTTP/srv.corp.lan` : ne donnez pas `/etc/krb5.keytab` à Apache.
- Testez avec le nom complet : `http://srv/private/` répond `401` même avec un ticket.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv`, avec le `/etc/krb5.conf` de la question précédente, le fichier
`/etc/apache2/conf-available/private-gssapi.conf` :

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:{keytab}
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

Puis la clé, ses droits et l'activation :

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey HTTP/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd -k {keytab} HTTP/srv.corp.lan"
chown root:www-data {keytab}
chmod 640 {keytab}
a2enmod auth_gssapi
a2enconf private-gssapi
systemctl restart apache2
```
""").format(keytab=HTTP_KEYTAB, kadmin=P("kadmin")), level=3)
            + instructor(tr("""
**Solution.**
""") + code("""
kadmin -p admin/admin -q "addprinc -randkey HTTP/srv.corp.lan"
kadmin -p admin/admin -q "ktadd -k <<keytab>> HTTP/srv.corp.lan"
chown root:www-data <<keytab>> ; chmod 640 <<keytab>>
a2enmod auth_gssapi
""", keytab=HTTP_KEYTAB) + tr("""
`/etc/apache2/conf-available/private-gssapi.conf` (puis `a2enconf private-gssapi`,
`systemctl restart apache2`) :
""") + code("""
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:<<keytab>>
    GssapiAllowedMech krb5
    Require valid-user
</Location>
""", keytab=HTTP_KEYTAB) + tr("""
Évaluation : `krb_http_sso` (3), `krb_http_401` (1), `krb_http_keytab` (1 : le keytab nommé par
`GssapiCredStore` lisible par `www-data`, pas par les autres).
""")),
        )
        self.add_grade_element(title=no_tr("krb_http_sso"), max_grade=3, grade_part=part8, grade=3 * int(http_sso),
                               description=tr("page /private avec le ticket de dev2"))
        self.add_grade_element(title=no_tr("krb_http_401"), max_grade=1, grade_part=part8,
                               grade=int(http_sso and negotiate_401), description=tr("sans ticket : 401 Negotiate"))
        self.add_grade_element(title=no_tr("krb_http_keytab"), max_grade=1, grade_part=part8,
                               grade=int(http_sso and keytab_protected(stat_line)),
                               description=tr("keytab HTTP protégé"))

        # ---- Partie 9 -----------------------------------------------------------------------------------
        part9 = self.add_grade_part(no_tr("part9"), tr("Partie 9 — Ouvrir une session avec Kerberos"))
        self.question_dummy(
            section=self.section(0),
            title=tr("pam_krb5 sur le poste de travail"),
            hash="a8d047eb925548cb",
            description=tr("""
Sur `ws`, les comptes `dev1` et `dev2` existent sans mot de passe local. Faites vérifier les mots de
passe par le KDC (section @@ref:pam-krb5@@) : `/etc/krb5.conf`, puis le module `pam_krb5` dans les
fichiers `common-*` (`pam-auth-update`). Une ouverture de session (`su - dev1` lancé par `student`, ou
`ssh dev2@ws.corp.lan` depuis une autre machine) avec le mot de passe Kerberos doit réussir **et**
laisser un ticket (`klist` dans la session).
""")
            + hint(tr("""
**Indice 1.** Le module, son profil Debian et la commande qui l'insère sont dans la section @@ref:pam-krb5@@ ; le
contenu de `/etc/krb5.conf`, dans la section @@ref:mit@@.
"""))
            + hint(tr("""
**Indice 2.**

- Vérifiez d'abord `kinit dev1` sur `ws`. `Cannot find KDC for realm` : c'est `/etc/krb5.conf`, et
  `su` ne vous le dirait pas (`Authentication failure`, sans plus).
- Testez depuis le compte `student` : lancé par root, `su - dev1` ne demande aucun mot de passe et ne
  donne donc aucun ticket (`No credentials cache found`).
- `grep krb5 /etc/pam.d/common-*` montre le module dans `common-auth`, `common-account`,
  `common-password` et `common-session` quand le profil est activé. Rien à redémarrer.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ws`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

Puis :

```
pam-auth-update --enable krb5
```

L'essai, depuis le compte `student` de `ws` : `su - dev1`, puis `klist`.
""").format(krb5=self.net_scheme.krb5_conf().rstrip()), level=3)
            + instructor(tr("""
**Solution.** Le même `/etc/krb5.conf` que sur `srv`, puis `pam-auth-update --enable krb5` (le profil
« Kerberos authentication » de `libpam-krb5`). Évaluation : `pam_krb5_su` (2) et `pam_krb5_ticket` (1)
pour `su - dev1` sur `ws`, `pam_krb5_ssh` (3) pour une connexion ssh de `dev2` avec son mot de passe.
""")),
        )
        su_ok = bool(su_dev1 and su_dev1.get("ok"))
        self.add_grade_element(title=no_tr("pam_krb5_su"), max_grade=2, grade_part=part9, grade=2 * int(su_ok),
                               description=tr("su - dev1 avec le mot de passe Kerberos"))
        self.add_grade_element(title=no_tr("pam_krb5_ticket"), max_grade=1, grade_part=part9,
                               grade=int(su_ok and su_dev1.get("tgt") is True), description=tr("un ticket dans la session"))
        self.add_grade_element(title=no_tr("pam_krb5_ssh"), max_grade=3, grade_part=part9,
                               grade=3 * int(bool(ssh_dev2 and ssh_dev2.get("ok"))),
                               description=tr("ssh de dev2 sur ws avec le mot de passe Kerberos"))

        # ---- Bonus -------------------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Un second royaume et une approbation"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Le royaume LAB.CORP.LAN"),
            hash="00eb357e344c88ac",
            description=tr("""
Le laboratoire veut son propre royaume, `{lab}`, sur `kdc2` (rien n'y est configuré ; section
@@ref:cross-realm@@) :

1. créez-le de zéro : `krb5.conf`, `kdc.conf`, `kadm5.acl`, la base (`kdb5_util create -s`), `krb5kdc` ;
2. créez `{researcher}` (mot de passe `{pw}`) ;
3. établissez une approbation **à sens unique** : les utilisateurs de `{lab}` obtiennent des tickets pour
   les services de `{realm}` (le principal d'approbation dans les **deux** bases, même mot de passe).

Test, depuis une machine dont le `krb5.conf` connaît les deux royaumes : `kinit {researcher}@{lab}` puis
`kvno host/kdc.corp.lan@{realm}`.
""").format(lab=LAB_REALM, realm=REALM, researcher=RESEARCHER, pw=P(RESEARCHER))
            + hint(tr("""
**Indice 1.** Le principe de l'approbation, le nom de son principal et les étapes de la création d'un royaume sont
dans la section @@ref:cross-realm@@ ; le modèle de `krb5.conf` et de `kadm5.acl`, dans la section
@@ref:mit@@. `/etc/krb5kdc/kdc.conf` de `kdc` sert de modèle à celui de `kdc2`.
"""))
            + hint(tr("""
**Indice 2.**

- Les fichiers d'abord, puis la base, puis le service : sans base, `krb5-kdc` ne démarre pas et
  `kadmin.local` répond `Cannot open DB2 database`.
- `kvno` dit de quel côté manque l'approbation : `Server krbtgt/… not found`, son principal n'est pas
  dans la base de `kdc2` ; `Server host/kdc.corp.lan@CORP.LAN not found`, il n'est pas dans celle de
  `kdc`.
- `Decrypt integrity check failed` : il est des deux côtés, avec deux mots de passe différents.
  Supprimez-le et recréez-le : `cpw` d'un seul côté change aussi le numéro de version de la clé, et
  `kvno` répond alors `KDC returned error string: PROCESS_TGS`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `kdc2`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

`/etc/krb5kdc/kdc.conf` :

```
{kdc}
```

`/etc/krb5kdc/kadm5.acl` :

```
*/admin@{lab} *
```

Puis la base, le service et les deux principaux (`MasterKey1` et `TrustKey1` : des mots de passe de
votre choix) :

```
kdb5_util create -s -r {lab} -P MasterKey1
systemctl restart krb5-kdc krb5-admin-server
kadmin.local -q "addprinc -pw {pw} {researcher}"
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

Sur `kdc`, le même principal avec le même mot de passe :

```
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

L'essai, sur `kdc2` : `kinit {researcher}@{lab}`, puis `kvno host/kdc.corp.lan@{realm}`.
""").format(krb5=self.net_scheme.krb5_conf(default_realm=LAB_REALM, with_lab_realm=True).rstrip(),
                  kdc="\n".join(line for line in render_kdc_conf(LAB_REALM).splitlines()[3:] if not
                  any(word in line for word in ("ports", "enctypes", "master_key"))), lab=LAB_REALM,
                  realm=REALM, researcher=RESEARCHER, pw=P(RESEARCHER)), level=3)
            + instructor(tr("""
**Solution.** Sur `kdc2` : `/etc/krb5.conf` avec `default_realm = LAB.CORP.LAN` et les deux royaumes,
`/etc/krb5kdc/kdc.conf` (comme celui de `kdc`, royaume `LAB.CORP.LAN`), puis :
""") + code("""
kdb5_util create -s -r <<lab>>
kadmin.local -q "addprinc -pw <<pw>> <<researcher>>"
kadmin.local -q "addprinc krbtgt/<<realm>>@<<lab>>"      # mot de passe P
systemctl restart krb5-kdc
""", lab=LAB_REALM, pw=P(RESEARCHER), researcher=RESEARCHER, realm=REALM) + tr("""
et sur `kdc` : `kadmin.local -q "addprinc krbtgt/CORP.LAN@LAB.CORP.LAN"` avec le même mot de passe
P (mêmes clés : même principal, donc même sel, et mêmes types de chiffrement). Évaluation :
`lab_realm` (4, `kinit researcher@LAB.CORP.LAN`), `cross_realm_trust` (6, `kvno` d'un service de
CORP.LAN avec ce ticket).
""")),
        )
        self.add_grade_element(title=no_tr("lab_realm"), max_grade=4, grade_part=bonus, bonus=True,
                               grade=4 * int(k_researcher["ok"]), description=tr("kinit de researcher@LAB.CORP.LAN"))
        self.add_grade_element(title=no_tr("cross_realm_trust"), max_grade=6, grade_part=bonus, bonus=True,
                               grade=6 * int(trust_ok), description=tr("ticket de service de CORP.LAN pour researcher"))

    def _organisation_text(self, d):
        P = d.pw
        machines = _concat(tr("\n| machine | adresse | rôle |\n|---|---|---|\n"), (
            no_tr(f"| `{m}` | {d.ip(m)} | ") + role + no_tr(" |\n") for m, role in (
                ('radius', tr("votre serveur FreeRADIUS (parties 1 à 5)")),
                ('nac', tr("le serveur RADIUS du switch, déjà configuré (sans terminal)")),
                ('ldap', tr("l'annuaire LDAP de l'entreprise, déjà configuré (sans terminal)")),
                ('router', tr("un équipement réseau administré en ssh (partie 4)")),
                ('sw', tr("le switch Linux (`br0`), ports d'accès `eth1` à `eth3` (parties 1 et 6)")),
                ('pc1', tr("poste branché sur `eth1` de `sw` (partie 6)")),
                ('pc2', tr("poste branché sur `eth2` de `sw` (partie 6)")),
                ('pc3', tr("poste branché sur `eth3` de `sw`, sans 802.1X (partie 6)")),
                ('kdc', tr("le KDC du royaume CORP.LAN, déjà créé (parties 7 et 8)")),
                ('srv', tr("le serveur ssh et web à kerberiser (partie 8)")),
                ('ws', tr("le poste de travail (partie 9)")),
                ('kdc2', tr("le futur KDC du royaume LAB.CORP.LAN (bonus)")))))
        values = _concat(no_tr("\n| | |\n|---|---|\n"), (
            no_tr("| ") + label + no_tr(f" | `{value}` |\n") for label, value in (
                (tr("secret RADIUS de `sw` sur `radius` (partie 1)"), d.sw_secret),
                (tr("`Reply-Message` de `bob` (partie 1)"), d.reply_message),
                (tr("compte de service LDAP (partie 2)"), f"{LDAP_RADIUS_DN}"),
                (tr("son mot de passe"), d.ldap_radius_password),
                (tr("VLAN du personnel / des invités (partie 2)"), f"{d.vlan_staff} / {d.vlan_guest}"),
                (tr("durée de session des invités, en secondes (partie 2)"), d.guest_timeout),
                (tr("secret TOTP de `remy`, base32 (partie 3)"), d.totp_secret),
                (tr("secret RADIUS de `router` sur `radius` (partie 4)"), d.router_secret),
                (tr("secret RADIUS de `sw` sur `nac` (partie 6)"), d.nac_secret),
                (tr("administrateur Kerberos `admin/admin` (parties 7 et 8)"), P("kadmin")))))
        accounts = _concat(tr("\n| compte | mot de passe | |\n|---|---|---|\n"), (
            no_tr(f"| `{login}` | `{P(login)}` | ") + where + no_tr(" |\n") for login, where in (
                ("alice", tr("à créer sur `radius` (partie 1)")),
                ("bob", tr("à créer sur `radius` (partie 1)")),
                ("emma", tr("annuaire, groupe `wifi-staff` (partie 2)")),
                ("hugo", tr("annuaire, groupe `wifi-guests` (partie 2)")),
                ("ines", tr("annuaire, aucun de ces groupes (partie 2)")),
                ("remy", tr("à créer sur `radius`, avec son code TOTP (partie 3)")),
                ("netadmin", tr("à créer sur `radius` ; compte local sans mot de passe de `router` (partie 4)")),
                ("auditor", tr("à créer sur `radius` ; compte local sans mot de passe de `router` (partie 4)")),
                ("rescue", tr("compte local de secours de `router` (partie 4)")),
                ("carol", tr("à créer sur `radius`, PEAP (partie 5)")),
                (NAC_DOT1X_USER, tr("compte PEAP de `pc1`, déjà sur `nac` (partie 6)")),
                ("dev1", tr("principal de CORP.LAN ; compte local sans mot de passe de `srv` et `ws`")),
                ("dev2", tr("principal de CORP.LAN ; compte local sans mot de passe de `srv` et `ws`")),
                ("leaver", tr("principal de CORP.LAN, à désactiver (partie 7)")),
                ("nina", tr("principal à créer (partie 7)")),
                ("omar", tr("principal à créer (partie 7)")),
                (HELPDESK, tr("principal à créer (partie 7)")),
                (RESEARCHER, tr("principal de LAB.CORP.LAN, à créer (bonus)")))))
        return (tr("""
Lisez l'onglet **Informations** : il présente le AAA, RADIUS et FreeRADIUS, l'authentification sur un
annuaire, la double authentification, l'administration des équipements, EAP et 802.1X, puis Kerberos
et ses services. L'entreprise fictive **Corp** (domaine `corp.lan`, royaume Kerberos `CORP.LAN`)
centralise l'authentification de son réseau et de ses serveurs.

**Les machines.**
""") + machines + tr("""
Les machines se connaissent par leur nom (`/etc/hosts`, `NOM.corp.lan`) ; il n'y a ni DNS ni accès à
Internet. Tout se fait en `root` ; le compte local `student` (mot de passe `student`) sert à tester
`su`. `nac` et `ldap` n'ont pas de terminal : ce sont des services de l'entreprise, déjà prêts.

**Les valeurs de votre instance.**
""") + values + tr("""
**Les comptes.**
""") + accounts + tr("""
**Règles.** Les parties sont indépendantes : chacune a ses machines ou ses comptes, et une partie
terminée rapporte tous ses points quel que soit l'état des autres. Sur `radius`, gardez le client
`localhost` (secret `testing123`) de `clients.conf` : les parties 2 à 5 sont évaluées par lui. Ne
changez pas les mots de passe donnés. Vos services doivent tourner au moment de l'évaluation.

**Évaluation.** Elle envoie des requêtes RADIUS depuis `sw` et `router` (avec leurs secrets) et depuis
`radius` lui-même (`radclient`, `eapol_test`), interroge `hostapd_cli` et `wpa_cli`, lit la
comptabilité de `nac`, puis, depuis une machine cachée du réseau, se connecte en ssh, demande des
tickets et des pages web. Elle change **temporairement** le mot de passe d'`emma` dans l'annuaire,
crée puis supprime le principal `{grader}` sur `kdc`, et fait se déconnecter puis se reconnecter `pc1`.
""").format(grader=GRADER_PRINC) + instructor(tr("""
**Pour l'enseignant.** L'état `final` applique toute la solution (FreeRADIUS reconfiguré à neuf sur
`radius`, `router`, `sw` et les postes, le royaume, `srv`, `ws` et le bonus) et remplit les formulaires.
Les états `part1` à `part9` et `bonus` appliquent la solution d'une seule partie (ceux des parties 1 à
5 remplacent toute la configuration de `radius`). Chaque question se termine par sa solution.
""")))


_TRANSLATIONS = {
    'en': {
        """
**Solution.** À la fin de `clients.conf` :
""":
            """
**Solution.** At the end of `clients.conf`:
""",
        """
En tête de `mods-config/files/authorize` (le fichier `users`) :
""":
            """
At the top of `mods-config/files/authorize` (the `users` file):
""",
        """
puis `systemctl restart freeradius`. Évaluation (depuis `sw`, avec son secret) : `radius_pap_alice`
(3), `radius_chap_alice` (2), `radius_reply_message` (2), `radius_wrong_password` (1).
""":
            """
then `systemctl restart freeradius`. Grading (from `sw`, with its secret): `radius_pap_alice`
(3), `radius_chap_alice` (2), `radius_reply_message` (2), `radius_wrong_password` (1).
""",
        """
**Solution.** 1812, 1813, code 2 (`Access-Request` 1, `Access-Reject` 3) ; `User-Password` est masqué
(XOR avec MD5(secret + Request Authenticator)), mais pas chiffré au sens moderne : qui connaît le secret
le retrouve. Évaluation : `answer_auth_port`, `answer_acct_port`, `answer_accept_code`,
`answer_password` (1 point chacun).
""":
            """
**Solution.** 1812, 1813, code 2 (`Access-Request` 1, `Access-Reject` 3); `User-Password` is masked
(XOR with MD5(secret + Request Authenticator)), but not encrypted in the modern sense: whoever knows the
secret recovers it. Grading: `answer_auth_port`, `answer_acct_port`, `answer_accept_code`,
`answer_password` (1 point each).
""",
        """
**Solution.** `mods-available/ldap` (puis `ln -s ../mods-available/ldap mods-enabled/ldap`) :
""":
            """
**Solution.** `mods-available/ldap` (then `ln -s ../mods-available/ldap mods-enabled/ldap`):
""",
        """
Dans `sites-available/default` : décommenter dans `authorize`, juste après `-ldap`, le bloc qui
choisit `Auth-Type LDAP`, et dans `authenticate` le bloc `Auth-Type LDAP` :
""":
            """
In `sites-available/default`: uncomment in `authorize`, right after `-ldap`, the block that
chooses `Auth-Type LDAP`, and in `authenticate` the `Auth-Type LDAP` block:
""",
        """
Sans le bloc d'`authorize`, la personne est trouvée mais rejetée (`No Auth-Type found`) : rlm_ldap ne
choisit pas lui-même la méthode. Évaluation : l'évaluation change temporairement le mot de passe
d'`emma` dans l'annuaire et vérifie qu'il est accepté (`ldap_live_auth`, 3 points), puis le remet.
""":
            """
Without the `authorize` block, the person is found but rejected (`No Auth-Type found`): rlm_ldap does
not choose the method itself. Grading: the evaluation temporarily changes `emma`'s password in the
directory and checks that it is accepted (`ldap_live_auth`, 3 points), then puts it back.
""",
        """
**Solution.** Dans `authorize`, après le bloc `Auth-Type LDAP` de la question précédente :
""":
            """
**Solution.** In `authorize`, after the `Auth-Type LDAP` block of the previous question:
""",
        """
`control:LDAP-UserDn` n'existe que pour une personne trouvée dans l'annuaire : alice, bob ou remy ne
passent pas par cette politique. Évaluation : `ldap_vlan_staff` (3), `ldap_vlan_guest` (3, avec la
durée de session), `ldap_no_group_rejected` (2), `ldap_wrong_password` (1).
""":
            """
`control:LDAP-UserDn` only exists for a person found in the directory: alice, bob or remy do not go
through this policy. Grading: `ldap_vlan_staff` (3), `ldap_vlan_guest` (3, with the session
timeout), `ldap_no_group_rejected` (2), `ldap_wrong_password` (1).
""",
        """
**Solution.** Dans `users` :
""":
            """
**Solution.** In `users`:
""",
        """
`ln -s ../mods-available/totp mods-enabled/totp`, puis dans `sites-available/default` (le module ne
s'emploie que dans `authenticate`) :
""":
            """
`ln -s ../mods-available/totp mods-enabled/totp`, then in `sites-available/default` (the module can
only be used in `authenticate`):
""",
        """
Évaluation : `totp_accepted` (3), `totp_password_alone` (2), `totp_wrong_code` (1, le code d'une autre
heure). Quand le code du moment est refusé (le module refuse un code déjà accepté, par exemple celui que
l'étudiant vient d'essayer), l'évaluation essaie aussi le code précédent, puis le suivant.
""":
            """
Grading: `totp_accepted` (3), `totp_password_alone` (2), `totp_wrong_code` (1, the code of another
time). When the code of the moment is refused (the module refuses a code it has already accepted, for example
the one the student has just tried), the evaluation also tries the previous code, then the next one.
""",
        """
**Solution.** 30 secondes, 6 chiffres (HMAC-SHA1 du compteur `temps // 30`, tronqué). Évaluation :
`answer_totp_step`, `answer_totp_digits` (1 point chacun).
""":
            """
**Solution.** 30 seconds, 6 digits (HMAC-SHA1 of the counter `time // 30`, truncated). Grading:
`answer_totp_step`, `answer_totp_digits` (1 point each).
""",
        """
**Solution.** `clients.conf` : un bloc `client router` (adresse, secret, `shortname = router`) ;
`mods-config/preprocess/huntgroups` :
""":
            """
**Solution.** `clients.conf`: a `client router` block (address, secret, `shortname = router`);
`mods-config/preprocess/huntgroups`:
""",
        """
et **en tête** du fichier `users` (la première entrée qui correspond termine la recherche, sauf
`Fall-Through`) :
""":
            """
and **at the top** of the `users` file (the first matching entry ends the search, unless it has
`Fall-Through`):
""",
        """
Évaluation (requêtes envoyées depuis `router` avec son secret) : `admin_radius_netadmin` (2),
`admin_radius_auditor_refused` (3 : refusé depuis `router`, accepté depuis `localhost`).
""":
            """
Grading (requests sent from `router` with its secret): `admin_radius_netadmin` (2),
`admin_radius_auditor_refused` (3: refused from `router`, accepted from `localhost`).
""",
        """
**Solution.** `/etc/pam_radius_auth.conf` (mode 600) :
""":
            """
**Solution.** `/etc/pam_radius_auth.conf` (mode 600):
""",
        """
et dans `/etc/pam.d/sshd`, juste avant `@include common-auth` :
""":
            """
and in `/etc/pam.d/sshd`, right before `@include common-auth`:
""",
        """
(`sufficient` : un succès RADIUS suffit, un échec laisse `pam_unix` essayer le mot de passe local :
c'est ce qui sauve `rescue`). `pam-auth-update --enable radius` met le module dans `common-auth` pour
tous les services. Évaluation (connexions ssh depuis la machine cachée) : `admin_ssh_netadmin` (3),
`admin_ssh_auditor_refused` (1), `admin_ssh_rescue` (1).
""":
            """
(`sufficient`: a RADIUS success is enough, a failure lets `pam_unix` try the local password: this is
what saves `rescue`). `pam-auth-update --enable radius` puts the module in `common-auth` for every
service. Grading (ssh logins from the hidden machine): `admin_ssh_netadmin` (3),
`admin_ssh_auditor_refused` (1), `admin_ssh_rescue` (1).
""",
        """
**Solution.** Le certificat (dans `/root/ca`) :
""":
            """
**Solution.** The certificate (in `/root/ca`):
""",
        """
Dans `mods-available/eap` : `default_eap_type = peap` et, dans `tls-config tls-common` :
""":
            """
In `mods-available/eap`: `default_eap_type = peap` and, in `tls-config tls-common`:
""",
        """
(supprimer `private_key_password`, la clé n'est pas chiffrée), `carol Cleartext-Password := "…"` dans
`users` (le serveur virtuel `inner-tunnel`, qui traite la phase 2 de PEAP, lit aussi ce fichier), puis
`systemctl restart freeradius`. Évaluation (`eapol_test` vers `127.0.0.1`) : `eap_peap` (4, avec la
vérification du certificat), `eap_peap_wrong_password` (1), `eap_tls` (3, un certificat client de la CA),
`eap_tls_rogue_ca` (1, celui d'une autre CA est refusé).
""":
            """
(remove `private_key_password`, the key is not encrypted), `carol Cleartext-Password := "…"` in
`users` (the `inner-tunnel` virtual server, which handles phase 2 of PEAP, reads this file too), then
`systemctl restart freeradius`. Grading (`eapol_test` towards `127.0.0.1`): `eap_peap` (4, with the
certificate check), `eap_peap_wrong_password` (1), `eap_tls` (3, a client certificate of the CA),
`eap_tls_rogue_ca` (1, one of another CA is refused).
""",
        """
**Solution.** PEAP 25, EAP-TLS 13, MSCHAPv2 (type 26) dans le tunnel. Évaluation : `answer_eap_peap`,
`answer_eap_tls`, `answer_eap_inner` (1 point chacun).
""":
            """
**Solution.** PEAP 25, EAP-TLS 13, MSCHAPv2 (type 26) inside the tunnel. Grading: `answer_eap_peap`,
`answer_eap_tls`, `answer_eap_inner` (1 point each).
""",
        """
**Solution.** `/etc/hostapd/eth1.conf` (de même `eth2.conf` et `eth3.conf`) :
""":
            """
**Solution.** `/etc/hostapd/eth1.conf` (likewise `eth2.conf` and `eth3.conf`):
""",
        """
La table (`nft -f /etc/nftables-dot1x.nft`) et le script `/usr/local/sbin/dot1x-port` :
""":
            """
The table (`nft -f /etc/nftables-dot1x.nft`) and the script `/usr/local/sbin/dot1x-port`:
""",
        """
puis `systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3` et, pour chaque port,
`hostapd_cli -B -p /var/run/hostapd -i eth1 -a /usr/local/sbin/dot1x-port` suivi de
`/usr/local/sbin/dot1x-port eth1 SYNC` (les postes autorisés avant le lancement de `hostapd_cli`). La
chaîne `input` laisse passer EAPOL : les trames 802.1X (adresse `01:80:c2:00:00:03`) traversent le
crochet `input` du pont avant d'arriver à hostapd.
""":
            """
then `systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3` and, for each port,
`hostapd_cli -B -p /var/run/hostapd -i eth1 -a /usr/local/sbin/dot1x-port` followed by
`/usr/local/sbin/dot1x-port eth1 SYNC` (the stations authorized before `hostapd_cli` started). The
`input` chain lets EAPOL through: the 802.1X frames (address `01:80:c2:00:00:03`) go through the
bridge's `input` hook before they reach hostapd.
""",
        """
**Solution.** `pc1` :
""":
            """
**Solution.** `pc1`:
""",
        """
`pc2` :
""":
            """
`pc2`:
""",
        """
puis `systemctl restart wpa_supplicant-wired@eth0`. Évaluation : `dot1x_pc1_peap` (3) et `dot1x_pc2_tls`
(3) (port autorisé dans `hostapd_cli all_sta` et supplicant authentifié avec la bonne méthode),
`dot1x_pc1_reachable` et `dot1x_pc2_reachable` (1 chacun), `dot1x_pc3_blocked` (3),
`dot1x_logoff_closes` (2), `dot1x_logon_reopens` (1), `dot1x_accounting` (3, un `Start` avec
l'adresse MAC de `pc1` dans `Calling-Station-Id`).
""":
            """
then `systemctl restart wpa_supplicant-wired@eth0`. Grading: `dot1x_pc1_peap` (3) and `dot1x_pc2_tls`
(3) (port authorized in `hostapd_cli all_sta` and supplicant authenticated with the right method),
`dot1x_pc1_reachable` and `dot1x_pc2_reachable` (1 each), `dot1x_pc3_blocked` (3),
`dot1x_logoff_closes` (2), `dot1x_logon_reopens` (1), `dot1x_accounting` (3, a `Start` with the MAC
address of `pc1` in `Calling-Station-Id`).
""",
        """
**Solution.** `0x888e`, `01:80:c2:00:00:03` (l'adresse de groupe PAE, jamais relayée par un pont),
`EAPOL-Start` (le switch répond par `EAP-Request/Identity`). Évaluation : `answer_ethertype`,
`answer_pae_address`, `answer_first_frame` (1 point chacun).
""":
            """
**Solution.** `0x888e`, `01:80:c2:00:00:03` (the PAE group address, never forwarded by a bridge),
`EAPOL-Start` (the switch answers with `EAP-Request/Identity`). Grading: `answer_ethertype`,
`answer_pae_address`, `answer_first_frame` (1 point each).
""",
        """
**Solution.**
""":
            """
**Solution.**
""",
        """
`*@CORP.LAN` ne désigne que les principaux à un composant : `admin/admin` n'en fait pas partie.
Évaluation : `krb_new_users` (2, `kinit` de nina et omar), `krb_policy_defined` (1), `krb_policy_applied`
(1), `krb_leaver_disabled` (1, « credentials have been revoked »), `krb_helpdesk_cpw` (1, sur un compte
de test créé puis supprimé par l'évaluation), `krb_helpdesk_limited` (1, ni création de compte ni
lecture de `admin/admin`).
""":
            """
`*@CORP.LAN` only matches the one-component principals: `admin/admin` is not one of them.
Grading: `krb_new_users` (2, `kinit` of nina and omar), `krb_policy_defined` (1), `krb_policy_applied`
(1), `krb_leaver_disabled` (1, "credentials have been revoked"), `krb_helpdesk_cpw` (1, on a test
account created then deleted by the evaluation), `krb_helpdesk_limited` (1, neither creating an account
nor reading `admin/admin`).
""",
        """
**Solution.** `krbtgt/CORP.LAN@CORP.LAN`, `aes256-cts-hmac-sha1-96`, port 88 (UDP, ou TCP pour les
grandes réponses). Évaluation : `answer_tgt`, `answer_enctype`, `answer_kdc_port` (1 point chacun).
""":
            """
**Solution.** `krbtgt/CORP.LAN@CORP.LAN`, `aes256-cts-hmac-sha1-96`, port 88 (UDP, or TCP for large
answers). Grading: `answer_tgt`, `answer_enctype`, `answer_kdc_port` (1 point each).
""",
        """
**Solution.** `/etc/krb5.conf` :
""":
            """
**Solution.** `/etc/krb5.conf`:
""",
        """
puis :
""":
            """
then:
""",
        """
`GSSAPIStrictAcceptorCheck no` : sshd n'exige plus la clé de `host/NOM_DE_LA_MACHINE` (`host/srv`) et
accepte toute clé du keytab. Évaluation : `krb_host_keytab` (1), `krb_ssh_sso` (4, depuis la machine
cachée : `kinit dev2` puis ssh limité à `gssapi-with-mic`).
""":
            """
`GSSAPIStrictAcceptorCheck no`: sshd no longer requires the key of `host/MACHINE_NAME` (`host/srv`)
and accepts any key of the keytab. Grading: `krb_host_keytab` (1), `krb_ssh_sso` (4, from the hidden
machine: `kinit dev2` then ssh restricted to `gssapi-with-mic`).
""",
        """
`/etc/apache2/conf-available/private-gssapi.conf` (puis `a2enconf private-gssapi`,
`systemctl restart apache2`) :
""":
            """
`/etc/apache2/conf-available/private-gssapi.conf` (then `a2enconf private-gssapi`,
`systemctl restart apache2`):
""",
        """
Évaluation : `krb_http_sso` (3), `krb_http_401` (1), `krb_http_keytab` (1 : le keytab nommé par
`GssapiCredStore` lisible par `www-data`, pas par les autres).
""":
            """
Grading: `krb_http_sso` (3), `krb_http_401` (1), `krb_http_keytab` (1: the keytab named by
`GssapiCredStore` readable by `www-data`, not by the others).
""",
        """
**Solution.** Le même `/etc/krb5.conf` que sur `srv`, puis `pam-auth-update --enable krb5` (le profil
« Kerberos authentication » de `libpam-krb5`). Évaluation : `pam_krb5_su` (2) et `pam_krb5_ticket` (1)
pour `su - dev1` sur `ws`, `pam_krb5_ssh` (3) pour une connexion ssh de `dev2` avec son mot de passe.
""":
            """
**Solution.** The same `/etc/krb5.conf` as on `srv`, then `pam-auth-update --enable krb5` (the
"Kerberos authentication" profile of `libpam-krb5`). Grading: `pam_krb5_su` (2) and `pam_krb5_ticket` (1)
for `su - dev1` on `ws`, `pam_krb5_ssh` (3) for an ssh login of `dev2` with its password.
""",
        """
**Solution.** Sur `kdc2` : `/etc/krb5.conf` avec `default_realm = LAB.CORP.LAN` et les deux royaumes,
`/etc/krb5kdc/kdc.conf` (comme celui de `kdc`, royaume `LAB.CORP.LAN`), puis :
""":
            """
**Solution.** On `kdc2`: `/etc/krb5.conf` with `default_realm = LAB.CORP.LAN` and both realms,
`/etc/krb5kdc/kdc.conf` (like the one of `kdc`, realm `LAB.CORP.LAN`), then:
""",
        """
et sur `kdc` : `kadmin.local -q "addprinc krbtgt/CORP.LAN@LAB.CORP.LAN"` avec le même mot de passe
P (mêmes clés : même principal, donc même sel, et mêmes types de chiffrement). Évaluation :
`lab_realm` (4, `kinit researcher@LAB.CORP.LAN`), `cross_realm_trust` (6, `kvno` d'un service de
CORP.LAN avec ce ticket).
""":
            """
and on `kdc`: `kadmin.local -q "addprinc krbtgt/CORP.LAN@LAB.CORP.LAN"` with the same password P
(same keys: same principal, hence same salt, and same encryption types). Grading: `lab_realm` (4,
`kinit researcher@LAB.CORP.LAN`), `cross_realm_trust` (6, `kvno` of a CORP.LAN service with that
ticket).
""",
        """
**Pour l'enseignant.** L'état `final` applique toute la solution (FreeRADIUS reconfiguré à neuf sur
`radius`, `router`, `sw` et les postes, le royaume, `srv`, `ws` et le bonus) et remplit les formulaires.
Les états `part1` à `part9` et `bonus` appliquent la solution d'une seule partie (ceux des parties 1 à
5 remplacent toute la configuration de `radius`). Chaque question se termine par sa solution.
""":
            """
**For the instructor.** The `final` state applies the whole solution (FreeRADIUS reconfigured from
scratch on `radius`, `router`, `sw` and the pcs, the realm, `srv`, `ws` and the bonus) and fills in the
forms. The states `part1` to `part9` and `bonus` apply the solution of one part only (those of parts 1
to 5 replace the whole configuration of `radius`). Every question ends with its solution.
""",
        "AAA : RADIUS, 802.1X, double authentification et Kerberos": "AAA: RADIUS, 802.1X, two-factor authentication and Kerberos",
        """
**Sommaire**
""": """
**Contents**
""",
        "AAA : authentifier, autoriser, tracer": "AAA: authenticate, authorise, account",
        """
**AAA** désigne les trois services qu'un réseau d'entreprise rend à chaque accès (à un port de switch,
au Wi-Fi, au VPN, à la console d'un routeur, à un serveur) :

- **Authentication** (authentification) : qui êtes-vous ? Un mot de passe, un certificat, un code
  à usage unique, un ticket ;
- **Authorization** (autorisation) : qu'avez-vous le droit de faire ? Un VLAN, une durée de session,
  un niveau de privilège, l'accès refusé à certains équipements ;
- **Accounting** (comptabilité, traçabilité) : qu'avez-vous fait ? Début et fin de session, durée,
  volume, commandes passées.

Trois acteurs reviennent toujours : l'**utilisateur** (ou son poste, le *supplicant*), l'équipement
d'accès qui lui ouvre ou non la porte, le **NAS** (*Network Access Server* : switch, point d'accès,
concentrateur VPN, routeur, serveur ssh) et le **serveur d'authentification**, qui seul connaît les
comptes et la politique. Le NAS ne décide rien : il pose la question au serveur et applique la réponse.
Centraliser ainsi évite de créer les comptes sur chaque équipement, et permet de couper un accès partout
d'un seul geste.

Les protocoles : **RADIUS** (le plus répandu : accès réseau, VPN, Wi-Fi), **TACACS+** (Cisco,
administration des équipements, commande par commande), **Diameter** (successeur de RADIUS dans les
réseaux des opérateurs mobiles), **Kerberos** (authentification unique dans un parc de machines et de
services : c'est le cœur d'Active Directory). Les comptes eux-mêmes vivent souvent dans un **annuaire
LDAP**, que le serveur RADIUS ou le KDC consultent.
""": """
**AAA** refers to the three services that a company network provides for every access (to a switch
port, to the Wi-Fi, to the VPN, to the console of a router, to a server):

- **Authentication**: who are you? A password, a certificate, a one-time code,
  a ticket;
- **Authorization**: what are you allowed to do? A VLAN, a session duration,
  a privilege level, access denied to some devices;
- **Accounting** (traceability): what have you done? Start and end of the session, duration,
  volume, commands typed.

Three actors always come back: the **user** (or their host, the *supplicant*), the access device
that opens the door to them or not, the **NAS** (*Network Access Server*: switch, access point,
VPN concentrator, router, ssh server), and the **authentication server**, which alone knows the
accounts and the policy. The NAS decides nothing: it asks the server and applies the answer.
Centralising in this way avoids creating the accounts on every device, and makes it possible to cut
an access everywhere in a single step.

The protocols: **RADIUS** (the most widespread: network access, VPN, Wi-Fi), **TACACS+** (Cisco,
administration of devices, command by command), **Diameter** (the successor of RADIUS in the
networks of mobile operators), **Kerberos** (single sign-on across a fleet of machines and
services: it is the heart of Active Directory). The accounts themselves often live in an **LDAP
directory**, which the RADIUS server or the KDC consults.
""",
        "Le protocole RADIUS": "The RADIUS protocol",
        """
### @@sec@@ Requêtes et réponses

RADIUS (RFC 2865 pour l'authentification, RFC 2866 pour la comptabilité) circule sur **UDP**, port
**1812** (authentification) et **1813** (comptabilité) ; les anciens ports 1645/1646 existent encore.
Le NAS est le **client** RADIUS, le serveur ne répond qu'aux clients qu'il connaît (son adresse et un
**secret partagé**) et ignore silencieusement les autres.

| code | paquet | sens |
|---|---|---|
| 1 | `Access-Request` | NAS → serveur : un utilisateur demande l'accès |
| 2 | `Access-Accept` | serveur → NAS : accès accordé, avec les attributs d'autorisation |
| 3 | `Access-Reject` | serveur → NAS : accès refusé |
| 11 | `Access-Challenge` | serveur → NAS : il faut une information de plus (EAP, code à usage unique) |
| 4 / 5 | `Accounting-Request` / `-Response` | comptabilité : `Start`, `Interim-Update`, `Stop` |

Un paquet porte des **attributs** codés type-longueur-valeur, décrits par un dictionnaire :
`User-Name`, `User-Password`, `CHAP-Password`, `NAS-IP-Address`, `NAS-Identifier`,
`Calling-Station-Id` (l'adresse MAC du poste), `Called-Station-Id`, `Service-Type`, `Reply-Message`,
`Session-Timeout`, `Tunnel-Private-Group-Id`… Les constructeurs ajoutent les leurs (*Vendor-Specific*,
par exemple `Cisco-AVPair`).

### @@sec@@ Le secret partagé

Chaque requête porte un **Request Authenticator** de 16 octets aléatoires ; la réponse porte un
**Response Authenticator** = MD5(code, identifiant, longueur, Request Authenticator, attributs,
**secret**) : le NAS sait que la réponse vient du vrai serveur. Le mot de passe `User-Password` n'est
pas transmis en clair : il est combiné (XOR) avec MD5(secret + Request Authenticator). Ce n'est pas un
chiffrement moderne : qui capture l'échange et connaît (ou devine) le secret retrouve le mot de passe.
Avec **CHAP**, le mot de passe ne circule pas du tout : le client envoie MD5(identifiant, mot de passe,
défi). L'attribut **`Message-Authenticator`** (un HMAC-MD5 du paquet entier avec le secret) protège les
requêtes ; il est obligatoire avec EAP, et recommandé partout depuis l'attaque *BlastRADIUS* (2024).
Pour traverser un réseau non sûr on transporte RADIUS dans TLS (**RadSec**, RFC 6614).

### @@sec@@ Comptabilité et relais

Le NAS envoie un `Accounting-Request` `Start` à l'ouverture d'une session (avec `Acct-Session-Id`,
`Calling-Station-Id`…), des `Interim-Update` réguliers, puis un `Stop` avec la durée et les volumes
(`Acct-Session-Time`, `Acct-Input-Octets`). Un serveur peut aussi **relayer** (*proxy*) une requête vers
un autre selon le domaine du nom (`alice@univ.fr`) : c'est ainsi que fonctionne le réseau Wi-Fi
**eduroam** entre les universités.
""": """
### @@sec@@ Requests and responses

RADIUS (RFC 2865 for authentication, RFC 2866 for accounting) runs over **UDP**, port
**1812** (authentication) and **1813** (accounting); the old ports 1645/1646 still exist.
The NAS is the RADIUS **client**; the server only answers the clients it knows (their address and a
**shared secret**) and silently ignores the others.

| code | packet | direction |
|---|---|---|
| 1 | `Access-Request` | NAS → server: a user asks for access |
| 2 | `Access-Accept` | server → NAS: access granted, with the authorisation attributes |
| 3 | `Access-Reject` | server → NAS: access denied |
| 11 | `Access-Challenge` | server → NAS: one more piece of information is needed (EAP, one-time code) |
| 4 / 5 | `Accounting-Request` / `-Response` | accounting: `Start`, `Interim-Update`, `Stop` |

A packet carries **attributes** encoded as type-length-value, described by a dictionary:
`User-Name`, `User-Password`, `CHAP-Password`, `NAS-IP-Address`, `NAS-Identifier`,
`Calling-Station-Id` (the MAC address of the host), `Called-Station-Id`, `Service-Type`, `Reply-Message`,
`Session-Timeout`, `Tunnel-Private-Group-Id`… Vendors add their own (*Vendor-Specific*,
for example `Cisco-AVPair`).

### @@sec@@ The shared secret

Every request carries a **Request Authenticator** of 16 random bytes; the response carries a
**Response Authenticator** = MD5(code, identifier, length, Request Authenticator, attributes,
**secret**): the NAS knows that the response comes from the real server. The `User-Password` is
not sent in clear text: it is combined (XOR) with MD5(secret + Request Authenticator). This is not
modern encryption: whoever captures the exchange and knows (or guesses) the secret recovers the
password. With **CHAP**, the password does not travel at all: the client sends MD5(identifier,
password, challenge). The **`Message-Authenticator`** attribute (an HMAC-MD5 of the whole packet with
the secret) protects the requests; it is mandatory with EAP, and recommended everywhere since the
*BlastRADIUS* attack (2024). To cross an untrusted network, RADIUS is carried inside TLS (**RadSec**,
RFC 6614).

### @@sec@@ Accounting and proxying

The NAS sends an `Accounting-Request` `Start` when a session opens (with `Acct-Session-Id`,
`Calling-Station-Id`…), regular `Interim-Update`s, then a `Stop` with the duration and the volumes
(`Acct-Session-Time`, `Acct-Input-Octets`). A server can also **forward** (*proxy*) a request to
another one according to the domain of the name (`alice@univ.fr`): this is how the **eduroam** Wi-Fi
network works between universities.
""",
        "FreeRADIUS": "FreeRADIUS",
        """
### @@sec@@ L'arborescence

FreeRADIUS 3 (Debian : `/etc/freeradius/3.0`, utilisateur `freerad`) :

| fichier | rôle |
|---|---|
| `radiusd.conf` | réglages généraux, journal `/var/log/freeradius/radius.log` |
| `clients.conf` | les clients RADIUS (NAS) : adresse, secret, nom court |
| `mods-available/`, `mods-enabled/` | la configuration des modules ; un lien symbolique active un module |
| `sites-available/`, `sites-enabled/` | les serveurs virtuels : `default` (les requêtes des NAS), `inner-tunnel` (la phase 2 de PEAP / TTLS) |
| `mods-config/files/authorize` | le fichier **`users`** (lien `users`), lu par le module `files` |
| `mods-config/preprocess/huntgroups` | les groupes de NAS, lu par le module `preprocess` |
| `certs/` | les certificats d'EAP |

Un client se déclare ainsi (puis on redémarre le service) :

```
client sw {
	ipaddr = 192.0.2.2
	secret = UnSecretLong
	shortname = sw
}
```

### @@sec@@ Le traitement d'une requête

Le serveur virtuel enchaîne des **sections**, chacune appelant des **modules** dans l'ordre :
`authorize` (trouver l'utilisateur et choisir la méthode : le module `files` lit `users`, `ldap`
interroge l'annuaire, `pap` / `chap` / `eap` repèrent le type de requête), `authenticate` (vérifier
selon l'`Auth-Type` choisi : `pap`, `chap`, `mschap`, `eap`, `ldap`…), `post-auth` (ajuster la réponse),
et pour la comptabilité `preacct` puis `accounting` (le module `detail` écrit chaque enregistrement
dans `/var/log/freeradius/radacct/ADRESSE_DU_NAS/detail-DATE`). Chaque module rend un code (`ok`,
`notfound`, `noop`, `reject`, `fail`, `updated`…) qui pilote la suite.

Les attributs se rangent dans des **listes** : `request` (le paquet reçu), `reply` (la réponse),
`control` (les informations internes : le mot de passe de référence `Cleartext-Password`,
`Auth-Type`…). Le langage **unlang** les manipule dans les sections :

```
if (&User-Name == "bob") {
	update reply {
		&Reply-Message := "Bonjour"
	}
}
elsif (&control:LDAP-UserDn) {
	reject
}
```

### @@sec@@ Le fichier users

Une entrée : le nom (ou `DEFAULT`), les **attributs de contrôle** sur la même ligne, puis les
**attributs de réponse** sur les lignes suivantes, indentées et séparées par des virgules :

```
bob	Cleartext-Password := "s3cret"
	Reply-Message := "Bonjour bob",
	Session-Timeout := 3600

DEFAULT	Huntgroup-Name == "devices", Auth-Type := Reject
	Reply-Message := "Accès refusé"
```

Les opérateurs : `:=` pose (remplace), `==` compare (l'entrée ne s'applique que si c'est vrai), `=`
ajoute s'il n'existe pas, `+=` ajoute, `!=`, `=~` / `!~` comparent à une expression régulière. Les
entrées sont essayées dans l'ordre et la première qui correspond **termine** la recherche, sauf si elle
porte `Fall-Through = Yes` : une règle `DEFAULT` qui doit s'appliquer à tous se met donc en tête.

### @@sec@@ Tester et déboguer

Le mode debug montre chaque requête, chaque module et chaque décision : `systemctl stop freeradius`,
puis `freeradius -X` (Ctrl-C pour arrêter, puis `systemctl start freeradius`). `freeradius -XC` vérifie
la configuration sans démarrer. Les clients de test :

```
radtest alice MOTDEPASSE radius.corp.lan 0 SECRET        # PAP (le 0 : le numéro de port du NAS)
radtest -t chap alice MOTDEPASSE 127.0.0.1 0 testing123   # CHAP, client localhost
echo 'User-Name = "alice", User-Password = "x"' | radclient -x 127.0.0.1 auth testing123
```
""": """
### @@sec@@ The directory tree

FreeRADIUS 3 (Debian: `/etc/freeradius/3.0`, user `freerad`):

| file | role |
|---|---|
| `radiusd.conf` | general settings, log `/var/log/freeradius/radius.log` |
| `clients.conf` | the RADIUS clients (NAS): address, secret, short name |
| `mods-available/`, `mods-enabled/` | the configuration of the modules; a symbolic link enables a module |
| `sites-available/`, `sites-enabled/` | the virtual servers: `default` (the requests of the NAS), `inner-tunnel` (phase 2 of PEAP / TTLS) |
| `mods-config/files/authorize` | the **`users`** file (link `users`), read by the `files` module |
| `mods-config/preprocess/huntgroups` | the groups of NAS, read by the `preprocess` module |
| `certs/` | the EAP certificates |

A client is declared like this (then the service is restarted):

```
client sw {
	ipaddr = 192.0.2.2
	secret = ALongSecret
	shortname = sw
}
```

### @@sec@@ Processing a request

The virtual server chains **sections**, each one calling **modules** in order:
`authorize` (find the user and choose the method: the `files` module reads `users`, `ldap`
queries the directory, `pap` / `chap` / `eap` recognise the type of request), `authenticate` (check
according to the chosen `Auth-Type`: `pap`, `chap`, `mschap`, `eap`, `ldap`…), `post-auth` (adjust
the response), and for accounting `preacct` then `accounting` (the `detail` module writes each record
to `/var/log/freeradius/radacct/NAS_ADDRESS/detail-DATE`). Each module returns a code (`ok`,
`notfound`, `noop`, `reject`, `fail`, `updated`…) that drives what follows.

The attributes are kept in **lists**: `request` (the packet received), `reply` (the response),
`control` (internal information: the reference password `Cleartext-Password`,
`Auth-Type`…). The **unlang** language handles them in the sections:

```
if (&User-Name == "bob") {
	update reply {
		&Reply-Message := "Bonjour"
	}
}
elsif (&control:LDAP-UserDn) {
	reject
}
```

### @@sec@@ The users file

An entry: the name (or `DEFAULT`), the **check attributes** on the same line, then the
**reply attributes** on the following lines, indented and separated by commas:

```
bob	Cleartext-Password := "s3cret"
	Reply-Message := "Bonjour bob",
	Session-Timeout := 3600

DEFAULT	Huntgroup-Name == "devices", Auth-Type := Reject
	Reply-Message := "Accès refusé"
```

The operators: `:=` sets (replaces), `==` compares (the entry only applies if it is true), `=`
adds if it does not exist, `+=` adds, `!=`, `=~` / `!~` compare with a regular expression. The
entries are tried in order and the first one that matches **ends** the search, unless it
carries `Fall-Through = Yes`: a `DEFAULT` rule that must apply to everyone therefore goes at the top.

### @@sec@@ Testing and debugging

Debug mode shows every request, every module and every decision: `systemctl stop freeradius`,
then `freeradius -X` (Ctrl-C to stop it, then `systemctl start freeradius`). `freeradius -XC` checks
the configuration without starting. The test clients:

```
radtest alice PASSWORD radius.corp.lan 0 SECRET          # PAP (the 0: the port number of the NAS)
radtest -t chap alice PASSWORD 127.0.0.1 0 testing123     # CHAP, localhost client
echo 'User-Name = "alice", User-Password = "x"' | radclient -x 127.0.0.1 auth testing123
```
""",
        "FreeRADIUS et l'annuaire LDAP": "FreeRADIUS and the LDAP directory",
        """
### @@sec@@ Le module ldap

Le module `ldap` cherche l'utilisateur dans l'annuaire (avec un **compte de service**, qui ne doit
pouvoir que lire), puis l'authentifie de deux façons possibles : en lisant son `userPassword` (s'il a
le droit de le lire : le mot de passe haché `{SSHA}` sert alors de référence au module `pap`), ou, plus
sûr, en faisant un **bind LDAP** avec le mot de passe reçu (`Auth-Type LDAP`). Les réglages
principaux de `mods-available/ldap` :

| réglage | rôle |
|---|---|
| `server`, `identity`, `password` | l'annuaire et le compte de service |
| `base_dn` | la racine de l'annuaire |
| `user { base_dn, filter }` | où et comment chercher la personne (`(uid=%{User-Name})`) |
| `group { base_dn, filter, membership_filter }` | les groupes : `posixGroup` dont les membres sont dans `memberUid` (un `membership_filter` commenté le prévoit), ou `groupOfNames` (attribut `member`) |

On l'active par un lien (`ln -s ../mods-available/ldap mods-enabled/ldap`). Dans le serveur virtuel
`default`, la ligne `-ldap` d'`authorize` l'appelle (le `-` : ignorer le module s'il n'est pas
activé) ; comme rlm_ldap ne choisit pas lui-même la méthode, le fichier prévoit, en commentaire juste
après, le bloc qui choisit `Auth-Type LDAP` quand la personne a été trouvée, et dans `authenticate` le
bloc `Auth-Type LDAP { ldap }`. La personne trouvée laisse son DN dans `control:LDAP-UserDn`.

### @@sec@@ Autoriser selon les groupes

L'appartenance se teste en unlang par la comparaison `LDAP-Group == "nom"` (une recherche dans
l'annuaire à chaque test). La réponse porte alors les attributs d'autorisation, que le NAS applique :

| attribut | effet |
|---|---|
| `Tunnel-Type = VLAN` (13), `Tunnel-Medium-Type = IEEE-802` (6), `Tunnel-Private-Group-Id = "20"` | le switch place le port dans le VLAN 20 (**VLAN dynamique**) |
| `Session-Timeout = 3600` | la session est coupée (ou réauthentifiée) au bout d'une heure |
| `Filter-Id = "invites"` | le NAS applique un filtre configuré sous ce nom |
| `Reply-Message` | un message pour l'utilisateur |

Refuser quelqu'un dont le mot de passe est bon mais qui n'a pas sa place se fait par `reject` dans
`authorize` (ou `post-auth`) : c'est la différence entre authentification et autorisation.
""": """
### @@sec@@ The ldap module

The `ldap` module looks the user up in the directory (with a **service account**, which must only be
able to read), then authenticates them in one of two ways: by reading their `userPassword` (if it is
allowed to read it: the hashed `{SSHA}` password then serves as the reference for the `pap` module),
or, more safely, by making an **LDAP bind** with the password received (`Auth-Type LDAP`). The main
settings of `mods-available/ldap`:

| setting | role |
|---|---|
| `server`, `identity`, `password` | the directory and the service account |
| `base_dn` | the root of the directory |
| `user { base_dn, filter }` | where and how to look for the person (`(uid=%{User-Name})`) |
| `group { base_dn, filter, membership_filter }` | the groups: `posixGroup` whose members are in `memberUid` (a commented-out `membership_filter` provides for it), or `groupOfNames` (attribute `member`) |

It is enabled by a link (`ln -s ../mods-available/ldap mods-enabled/ldap`). In the virtual server
`default`, the `-ldap` line of `authorize` calls it (the `-`: ignore the module if it is not
enabled); since rlm_ldap does not choose the method itself, the file provides, commented out right
after it, the block that chooses `Auth-Type LDAP` when the person has been found, and in
`authenticate` the block `Auth-Type LDAP { ldap }`. The person found leaves their DN in
`control:LDAP-UserDn`.

### @@sec@@ Authorising according to groups

Membership is tested in unlang with the comparison `LDAP-Group == "name"` (a search in the
directory at each test). The response then carries the authorisation attributes, which the NAS
applies:

| attribute | effect |
|---|---|
| `Tunnel-Type = VLAN` (13), `Tunnel-Medium-Type = IEEE-802` (6), `Tunnel-Private-Group-Id = "20"` | the switch puts the port in VLAN 20 (**dynamic VLAN**) |
| `Session-Timeout = 3600` | the session is cut (or re-authenticated) after one hour |
| `Filter-Id = "invites"` | the NAS applies a filter configured under that name |
| `Reply-Message` | a message for the user |

Refusing someone whose password is right but who has no place here is done with `reject` in
`authorize` (or `post-auth`): this is the difference between authentication and authorisation.
""",
        "La double authentification : TOTP": "Two-factor authentication: TOTP",
        """
Un mot de passe se vole. La **double authentification** exige deux facteurs de nature différente :
ce que l'on **sait** (mot de passe), ce que l'on **possède** (téléphone, clé matérielle), ce que l'on
**est** (empreinte). Le second facteur le plus courant est un code à usage unique :

- **HOTP** (RFC 4226) : le serveur et l'application partagent un **secret** ; le code est
  HMAC-SHA1(secret, compteur), réduit à 6 chiffres par une troncature, et le compteur avance à chaque
  usage ;
- **TOTP** (RFC 6238) : le compteur est le temps, `⌊heure Unix / 30⌋` : un nouveau code toutes les
  **30 secondes**. Les horloges doivent être à l'heure ; le serveur accepte souvent le code précédent
  pour absorber un petit décalage.

Le secret est donné en **base32** (`JBSWY3DPEHPK3PXP`), souvent sous forme de QR code scanné par
l'application (Google Authenticator, FreeOTP, Aegis). En ligne de commande :
`oathtool --totp -b JBSWY3DPEHPK3PXP` affiche le code du moment, `-v` les paramètres.

Avec RADIUS et PAP, le plus simple est de taper le mot de passe **suivi** du code : le serveur sépare
les six derniers chiffres. (L'autre façon : un `Access-Challenge` qui demande le code dans un second
échange.) Le module **`totp`** de FreeRADIUS 3.2 ne s'emploie que dans `authenticate` : il compare
`&request:TOTP-Password` au code calculé à partir de `&control:TOTP-Secret` et rend `ok` ou `fail`. Le
découpage se fait en unlang dans `authorize`, avec une expression régulière dont les groupes sont
`%{1}`, `%{2}` :

```
if (&User-Password =~ /^(.*)([0-9]{6})$/) {
	update request {
		&User-Password := "%{1}"
		&TOTP-Password := "%{2}"
	}
}
```
""": """
A password can be stolen. **Two-factor authentication** requires two factors of different kinds:
something you **know** (a password), something you **have** (a phone, a hardware key), something you
**are** (a fingerprint). The most common second factor is a one-time code:

- **HOTP** (RFC 4226): the server and the application share a **secret**; the code is
  HMAC-SHA1(secret, counter), reduced to 6 digits by a truncation, and the counter moves forward at
  each use;
- **TOTP** (RFC 6238): the counter is the time, `⌊Unix time / 30⌋`: a new code every
  **30 seconds**. The clocks must be on time; the server often accepts the previous code
  to absorb a small drift.

The secret is given in **base32** (`JBSWY3DPEHPK3PXP`), often as a QR code scanned by
the application (Google Authenticator, FreeOTP, Aegis). On the command line:
`oathtool --totp -b JBSWY3DPEHPK3PXP` shows the current code, `-v` the parameters.

With RADIUS and PAP, the simplest is to type the password **followed by** the code: the server splits
off the last six digits. (The other way: an `Access-Challenge` that asks for the code in a second
exchange.) The **`totp`** module of FreeRADIUS 3.2 is only used in `authenticate`: it compares
`&request:TOTP-Password` with the code computed from `&control:TOTP-Secret` and returns `ok` or
`fail`. The splitting is done in unlang in `authorize`, with a regular expression whose groups are
`%{1}`, `%{2}`:

```
if (&User-Password =~ /^(.*)([0-9]{6})$/) {
	update request {
		&User-Password := "%{1}"
		&TOTP-Password := "%{2}"
	}
}
```
""",
        "Administrer les équipements": "Administering the devices",
        """
### @@sec@@ RADIUS ou TACACS+

Les sessions d'administration des routeurs et des switchs méritent un contrôle centralisé : un compte
par administrateur (et non un mot de passe partagé), des droits différents selon les équipements, une
trace. **TACACS+** (Cisco, TCP 49) est fait pour cela : il chiffre tout le paquet et sépare
l'authentification, l'autorisation (commande par commande) et la comptabilité (chaque commande
tapée). **RADIUS** sait aussi le faire, plus simplement : l'autorisation tient dans la réponse
(`Service-Type = Administrative-User`, un niveau de privilège dans `Cisco-AVPair = "shell:priv-lvl=15"`).
Debian n'a plus de serveur TACACS+ : nous utilisons RADIUS.

### @@sec@@ Sur l'équipement : pam_radius_auth

Sur un équipement Linux, c'est **PAM** qui vérifie les mots de passe de `sshd`. Le module
`pam_radius_auth` les envoie au serveur RADIUS (l'équipement est alors un NAS) :

- `/etc/pam_radius_auth.conf` : une ligne `serveur[:port] secret [délai]` par serveur (le fichier
  contient le secret : root seul doit pouvoir le lire) ;
- `/etc/pam.d/sshd` : `auth sufficient pam_radius_auth.so` **avant** `@include common-auth` ; avec
  `sufficient`, un succès RADIUS suffit et un échec laisse `pam_unix` essayer le mot de passe local
  (`pam-auth-update --enable radius` fait la même chose dans `common-auth`, pour tous les services).

Le compte doit exister localement (le système a besoin de son identifiant, de son répertoire), mais
sans mot de passe local : RADIUS seul l'ouvre. On garde toujours un **compte de secours** local (*break
glass*) pour le jour où le serveur RADIUS ne répond plus.

### @@sec@@ Sur le serveur : une politique par groupe de NAS

Le module `preprocess` classe chaque requête dans un **huntgroup** d'après le NAS
(`mods-config/preprocess/huntgroups`) :

```
devices		NAS-IP-Address == 192.0.2.1
devices		NAS-IP-Address == 192.0.2.254
```

La requête porte alors `Huntgroup-Name = "devices"`, que le fichier `users` ou unlang peuvent tester :
par exemple une entrée `DEFAULT` en tête du fichier qui refuse (`Auth-Type := Reject`) sur ce groupe
tout utilisateur qui n'est pas administrateur réseau. Un même compte peut ainsi entrer sur le Wi-Fi
et être refusé sur les routeurs.
""": """
### @@sec@@ RADIUS or TACACS+

Administration sessions on routers and switches deserve central control: one account per
administrator (not a shared password), different rights depending on the device, a trail.
**TACACS+** (Cisco, TCP 49) is made for this: it encrypts the whole packet and separates
authentication, authorisation (command by command) and accounting (every command typed).
**RADIUS** can do it too, more simply: the authorisation fits in the response
(`Service-Type = Administrative-User`, a privilege level in `Cisco-AVPair = "shell:priv-lvl=15"`).
Debian no longer has a TACACS+ server: we use RADIUS.

### @@sec@@ On the device: pam_radius_auth

On a Linux device, **PAM** checks the passwords for `sshd`. The `pam_radius_auth` module sends them
to the RADIUS server (the device is then a NAS):

- `/etc/pam_radius_auth.conf`: one line `server[:port] secret [timeout]` per server (the file
  contains the secret: only root must be able to read it);
- `/etc/pam.d/sshd`: `auth sufficient pam_radius_auth.so` **before** `@include common-auth`; with
  `sufficient`, a RADIUS success is enough and a failure lets `pam_unix` try the local password
  (`pam-auth-update --enable radius` does the same in `common-auth`, for every service).

The account must exist locally (the system needs its identifier, its home directory), but without
a local password: RADIUS alone opens it. Always keep a local **rescue account** (*break glass*) for
the day the RADIUS server stops answering.

### @@sec@@ On the server: a policy per group of NAS

The `preprocess` module puts each request in a **huntgroup** according to the NAS
(`mods-config/preprocess/huntgroups`):

```
devices		NAS-IP-Address == 192.0.2.1
devices		NAS-IP-Address == 192.0.2.254
```

The request then carries `Huntgroup-Name = "devices"`, which the `users` file or unlang can test:
for example a `DEFAULT` entry at the top of the file that rejects (`Auth-Type := Reject`), on this
group, any user who is not a network administrator. The same account can thus get onto the Wi-Fi
and be refused on the routers.
""",
        "EAP": "EAP",
        """
### @@sec@@ Un cadre pour des méthodes

**EAP** (*Extensible Authentication Protocol*, RFC 3748) n'est pas une méthode mais un cadre : le
serveur envoie des `EAP-Request`, le client répond par des `EAP-Response`, jusqu'à un `EAP-Success` ou
un `EAP-Failure` (codes 1 à 4). Le premier échange demande l'identité (type 1, *Identity*), puis le
serveur propose une **méthode** ; le client peut la refuser (*NAK*) et en proposer une autre.

| type | méthode | principe |
|---|---|---|
| 4 | EAP-MD5 | défi-réponse sur un mot de passe, sans authentifier le serveur : à proscrire |
| 13 | **EAP-TLS** | une session TLS où client **et** serveur présentent un certificat |
| 21 | EAP-TTLS | un tunnel TLS (certificat du serveur seul), puis une méthode quelconque dedans |
| 25 | **PEAP** | un tunnel TLS, puis une seconde méthode EAP dedans, en général MSCHAPv2 |
| 26 | EAP-MSCHAPv2 | défi-réponse Microsoft sur un mot de passe, utilisé dans PEAP |

Dans PEAP et TTLS, l'identité de l'échange extérieur peut être anonyme (`anonymous`), la vraie identité
ne circule que dans le tunnel. Tout repose sur la vérification du **certificat du serveur** par le
client : sans elle, un faux point d'accès récupère l'échange MSCHAPv2 et casse le mot de passe hors
ligne. Le client doit donc connaître la CA (`ca_cert`) et le nom attendu (`domain_match`). En EAP-TLS,
le serveur vérifie à son tour le certificat du client par la CA qu'il connaît : faire confiance à
toutes les autorités publiques du système serait accepter n'importe quel certificat acheté.

### @@sec@@ EAP dans RADIUS

Le NAS ne comprend pas EAP : il recopie les messages EAP dans l'attribut `EAP-Message` des requêtes
RADIUS (avec `Message-Authenticator`), et le serveur répond par des `Access-Challenge` (l'attribut
`State` relie les tours), jusqu'à l'`Access-Accept` final qui porte l'`EAP-Success` et les clés.
Dans FreeRADIUS, le module `eap` (`mods-available/eap`) regroupe les méthodes ; la sous-section
`tls-config tls-common` donne le certificat du serveur (`certificate_file`), sa clé
(`private_key_file`, `private_key_password` si elle est chiffrée) et la CA des certificats clients
(`ca_file`) ; `default_eap_type` est la méthode proposée en premier. La phase 2 de PEAP est traitée
par le serveur virtuel `inner-tunnel` (qui lit aussi le fichier `users`). Les fichiers doivent être
lisibles par l'utilisateur `freerad`.

### @@sec@@ Tester avec eapol_test

`eapol_test` (paquet `eapoltest`) joue à la fois le client EAP et le NAS, et parle RADIUS directement au
serveur. Fichier `peap.conf` :

```
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="carol"
	password="SON_MOT_DE_PASSE"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	phase2="auth=MSCHAPV2"
}
```

et pour EAP-TLS (`tls.conf`), `eap=TLS`, l'identité, `ca_cert`, `client_cert="client.crt"` et
`private_key="client.key"`. Puis `eapol_test -c peap.conf -a 127.0.0.1 -s testing123` : la dernière
ligne est `SUCCESS` ou `FAILURE`, les lignes `CTRL-EVENT-EAP-PEER-CERT` montrent les certificats reçus.
""": """
### @@sec@@ A framework for methods

**EAP** (*Extensible Authentication Protocol*, RFC 3748) is not a method but a framework: the
server sends `EAP-Request`s, the client answers with `EAP-Response`s, until an `EAP-Success` or an
`EAP-Failure` (codes 1 to 4). The first exchange asks for the identity (type 1, *Identity*), then the
server proposes a **method**; the client can refuse it (*NAK*) and propose another one.

| type | method | principle |
|---|---|---|
| 4 | EAP-MD5 | challenge-response on a password, without authenticating the server: to be avoided |
| 13 | **EAP-TLS** | a TLS session where client **and** server present a certificate |
| 21 | EAP-TTLS | a TLS tunnel (server certificate only), then any method inside it |
| 25 | **PEAP** | a TLS tunnel, then a second EAP method inside it, usually MSCHAPv2 |
| 26 | EAP-MSCHAPv2 | Microsoft challenge-response on a password, used in PEAP |

In PEAP and TTLS, the identity of the outer exchange can be anonymous (`anonymous`); the real
identity only travels inside the tunnel. Everything rests on the client checking the **server
certificate**: without it, a fake access point captures the MSCHAPv2 exchange and cracks the
password offline. The client must therefore know the CA (`ca_cert`) and the expected name
(`domain_match`). In EAP-TLS, the server in turn checks the client certificate against the CA it
knows: trusting all the public authorities of the system would mean accepting any purchased
certificate.

### @@sec@@ EAP in RADIUS

The NAS does not understand EAP: it copies the EAP messages into the `EAP-Message` attribute of the
RADIUS requests (with `Message-Authenticator`), and the server answers with `Access-Challenge`s (the
`State` attribute links the rounds), until the final `Access-Accept` that carries the `EAP-Success`
and the keys. In FreeRADIUS, the `eap` module (`mods-available/eap`) groups the methods; the
subsection `tls-config tls-common` gives the server certificate (`certificate_file`), its key
(`private_key_file`, `private_key_password` if it is encrypted) and the CA of the client certificates
(`ca_file`); `default_eap_type` is the method proposed first. Phase 2 of PEAP is handled by the
virtual server `inner-tunnel` (which also reads the `users` file). The files must be readable by the
user `freerad`.

### @@sec@@ Testing with eapol_test

`eapol_test` (package `eapoltest`) plays both the EAP client and the NAS, and speaks RADIUS directly
to the server. File `peap.conf`:

```
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="carol"
	password="THE_PASSWORD"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	phase2="auth=MSCHAPV2"
}
```

and for EAP-TLS (`tls.conf`), `eap=TLS`, the identity, `ca_cert`, `client_cert="client.crt"` and
`private_key="client.key"`. Then `eapol_test -c peap.conf -a 127.0.0.1 -s testing123`: the last
line is `SUCCESS` or `FAILURE`, the `CTRL-EVENT-EAP-PEER-CERT` lines show the certificates received.
""",
        "802.1X : le contrôle d'accès des ports": "802.1X: port-based access control",
        """
### @@sec@@ Trois rôles, un protocole de transport

**IEEE 802.1X** contrôle l'accès à un port de switch (ou à un point d'accès Wi-Fi) : tant que le poste
ne s'est pas authentifié, le port ne laisse passer que les trames d'authentification.

- le **supplicant** : le poste (`wpa_supplicant` sous Linux) ;
- l'**authenticator** : le switch, qui relaie l'EAP entre le poste et le serveur et ouvre le port ;
- l'**authentication server** : le serveur RADIUS.

Entre le poste et le switch, EAP voyage dans **EAPOL** (*EAP over LAN*) : des trames Ethernet
d'EtherType **`0x888e`**, adressées à l'adresse de groupe **`01:80:c2:00:00:03`** (l'adresse PAE, qu'un
pont ne relaie jamais : la trame s'arrête au switch). Les types de trames : `EAPOL-Start` (le poste
demande à s'authentifier), `EAP-Packet` (un message EAP), `EAPOL-Logoff` (le poste se déconnecte),
`EAPOL-Key`. Le déroulement :

| | poste | switch | serveur RADIUS |
|---|---|---|---|
| 1 | `EAPOL-Start` → | | |
| 2 | ← `EAP-Request/Identity` | | |
| 3 | `EAP-Response/Identity` → | `Access-Request` → | |
| 4 | ← méthode (TLS…) → | ← `Access-Challenge` / `Access-Request` → | |
| 5 | ← `EAP-Success` | ← `Access-Accept` (+ VLAN…) | |
| 6 | port **autorisé** | `Accounting-Request Start` → | |

Les switchs du commerce ajoutent le **VLAN dynamique** (le VLAN de l'`Access-Accept`), un VLAN invité
pour les échecs, le **MAB** (*MAC Authentication Bypass* : l'adresse MAC sert d'identifiant pour les
imprimantes sans supplicant, protection faible), plusieurs postes par port, et la réauthentification
périodique. Un port 802.1X ne protège pas d'un poste qui partage son accès (un hub derrière lui) :
**MACsec** (802.1AE) chiffre et authentifie ensuite chaque trame.

### @@sec@@ Un switch Linux authentificateur : hostapd

`hostapd`, connu comme point d'accès Wi-Fi, est aussi un authentificateur filaire (pilote `wired`). Un
fichier par port (`/etc/hostapd/eth1.conf`, démarré par `systemctl start hostapd@eth1`) :

```
interface=eth1
driver=wired
ctrl_interface=/var/run/hostapd
ieee8021x=1
eapol_version=2
use_pae_group_addr=1
own_ip_addr=192.0.2.2
nas_identifier=sw
auth_server_addr=192.0.2.11
auth_server_port=1812
auth_server_shared_secret=SECRET
acct_server_addr=192.0.2.11
acct_server_port=1813
acct_server_shared_secret=SECRET
```

Le pilote `wired` mène l'authentification mais **ne ferme pas le port** : c'est à nous de filtrer. Sur
un pont Linux, une table nftables de la famille `bridge` jette les trames venant d'un port d'accès dont
l'adresse source n'est pas dans un *set* d'adresses autorisées :

```
table bridge dot1x {
	set authorized {
		type ether_addr
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether saddr != @authorized drop
	}
	chain input {
		type filter hook input priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether type != 0x888e ether saddr != @authorized drop
	}
}
```

La chaîne `input` protège `sw` lui-même ; elle doit laisser passer EAPOL, car les trames de l'adresse
`01:80:c2:00:00:03` traversent le crochet `input` du pont avant d'arriver à hostapd. Le *set* est tenu à
jour par `hostapd_cli` en mode action : `hostapd_cli -B -p /var/run/hostapd -i eth1 -a SCRIPT` lance
`SCRIPT interface événement adresse` à chaque événement, en particulier `AP-STA-CONNECTED` (poste
autorisé) et `AP-STA-DISCONNECTED` (plus autorisé : `EAPOL-Logoff`, échec, réauthentification ratée).
Le script ajoute ou retire l'adresse (`nft add element bridge dot1x authorized "{ $3 }"`).
`hostapd_cli -i eth1 all_sta` liste les postes vus par un port : `flags=[AUTHORIZED]`,
`dot1xAuthSessionUserName`, `last_eap_type_sta`. Attention : un événement survenu avant le lancement
de `hostapd_cli` est perdu (un poste qui s'authentifie juste après le démarrage de hostapd), et un
poste déjà autorisé qui se réauthentifie n'en produit pas de nouveau : après avoir lancé
`hostapd_cli`, ajoutez au *set* les postes que `all_sta` montre autorisés.

### @@sec@@ Le supplicant : wpa_supplicant

En filaire, `wpa_supplicant` prend le pilote `wired` et ne cherche pas de réseau (`ap_scan=0`) ;
`/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf`, démarré par
`systemctl start wpa_supplicant-wired@eth0` :

```
ctrl_interface=/var/run/wpa_supplicant
ap_scan=0
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="jdoe"
	password="SON_MOT_DE_PASSE"
	ca_cert="/etc/ssl/corp/ca.crt"
	domain_match="nac.corp.lan"
	phase2="auth=MSCHAPV2"
	eapol_flags=0
}
```

(pour EAP-TLS : `eap=TLS`, `client_cert=` et `private_key=` à la place du mot de passe). `wpa_cli -i
eth0 status` donne l'état (`suppPortStatus=Authorized`, `EAP state=SUCCESS`, `selectedMethod`) ;
`wpa_cli -i eth0 logoff` envoie un `EAPOL-Logoff`, `logon` relance l'authentification. Le supplicant
envoie quelques `EAPOL-Start` à son démarrage : s'il démarre avant hostapd, `logon` relance l'échange.
""": """
### @@sec@@ Three roles, one transport protocol

**IEEE 802.1X** controls access to a switch port (or to a Wi-Fi access point): as long as the host
has not authenticated, the port only lets authentication frames through.

- the **supplicant**: the host (`wpa_supplicant` on Linux);
- the **authenticator**: the switch, which relays EAP between the host and the server and opens the port;
- the **authentication server**: the RADIUS server.

Between the host and the switch, EAP travels in **EAPOL** (*EAP over LAN*): Ethernet frames of
EtherType **`0x888e`**, sent to the group address **`01:80:c2:00:00:03`** (the PAE address, which a
bridge never forwards: the frame stops at the switch). The frame types: `EAPOL-Start` (the host asks
to authenticate), `EAP-Packet` (an EAP message), `EAPOL-Logoff` (the host disconnects),
`EAPOL-Key`. The sequence:

| | host | switch | RADIUS server |
|---|---|---|---|
| 1 | `EAPOL-Start` → | | |
| 2 | ← `EAP-Request/Identity` | | |
| 3 | `EAP-Response/Identity` → | `Access-Request` → | |
| 4 | ← method (TLS…) → | ← `Access-Challenge` / `Access-Request` → | |
| 5 | ← `EAP-Success` | ← `Access-Accept` (+ VLAN…) | |
| 6 | port **authorised** | `Accounting-Request Start` → | |

Commercial switches add the **dynamic VLAN** (the VLAN of the `Access-Accept`), a guest VLAN for
failures, **MAB** (*MAC Authentication Bypass*: the MAC address serves as the identifier for printers
without a supplicant, a weak protection), several hosts per port, and periodic re-authentication. An
802.1X port does not protect against a host that shares its access (a hub behind it): **MACsec**
(802.1AE) then encrypts and authenticates every frame.

### @@sec@@ A Linux switch as authenticator: hostapd

`hostapd`, known as a Wi-Fi access point, is also a wired authenticator (driver `wired`). One file
per port (`/etc/hostapd/eth1.conf`, started by `systemctl start hostapd@eth1`):

```
interface=eth1
driver=wired
ctrl_interface=/var/run/hostapd
ieee8021x=1
eapol_version=2
use_pae_group_addr=1
own_ip_addr=192.0.2.2
nas_identifier=sw
auth_server_addr=192.0.2.11
auth_server_port=1812
auth_server_shared_secret=SECRET
acct_server_addr=192.0.2.11
acct_server_port=1813
acct_server_shared_secret=SECRET
```

The `wired` driver carries out the authentication but **does not close the port**: the filtering is
up to us. On a Linux bridge, an nftables table of the `bridge` family drops the frames coming from an
access port whose source address is not in a *set* of authorised addresses:

```
table bridge dot1x {
	set authorized {
		type ether_addr
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether saddr != @authorized drop
	}
	chain input {
		type filter hook input priority 0; policy accept;
		iifname { "eth1", "eth2", "eth3" } ether type != 0x888e ether saddr != @authorized drop
	}
}
```

The `input` chain protects `sw` itself; it must let EAPOL through, because the frames to the address
`01:80:c2:00:00:03` cross the `input` hook of the bridge before reaching hostapd. The *set* is kept up
to date by `hostapd_cli` in action mode: `hostapd_cli -B -p /var/run/hostapd -i eth1 -a SCRIPT` runs
`SCRIPT interface event address` at every event, in particular `AP-STA-CONNECTED` (host
authorised) and `AP-STA-DISCONNECTED` (no longer authorised: `EAPOL-Logoff`, failure, failed
re-authentication). The script adds or removes the address
(`nft add element bridge dot1x authorized "{ $3 }"`).
`hostapd_cli -i eth1 all_sta` lists the hosts seen by a port: `flags=[AUTHORIZED]`,
`dot1xAuthSessionUserName`, `last_eap_type_sta`. Beware: an event that happens before `hostapd_cli`
is started is lost (a host that authenticates just after hostapd starts), and a host already
authorised that re-authenticates does not produce a new one: after starting `hostapd_cli`, add to the
*set* the hosts that `all_sta` shows as authorised.

### @@sec@@ The supplicant: wpa_supplicant

On a wired network, `wpa_supplicant` takes the `wired` driver and does not look for a network
(`ap_scan=0`); `/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf`, started by
`systemctl start wpa_supplicant-wired@eth0`:

```
ctrl_interface=/var/run/wpa_supplicant
ap_scan=0
network={
	key_mgmt=IEEE8021X
	eap=PEAP
	identity="jdoe"
	password="THE_PASSWORD"
	ca_cert="/etc/ssl/corp/ca.crt"
	domain_match="nac.corp.lan"
	phase2="auth=MSCHAPV2"
	eapol_flags=0
}
```

(for EAP-TLS: `eap=TLS`, `client_cert=` and `private_key=` instead of the password). `wpa_cli -i
eth0 status` gives the state (`suppPortStatus=Authorized`, `EAP state=SUCCESS`, `selectedMethod`);
`wpa_cli -i eth0 logoff` sends an `EAPOL-Logoff`, `logon` restarts the authentication. The supplicant
sends a few `EAPOL-Start`s when it starts: if it starts before hostapd, `logon` restarts the exchange.
""",
        "Kerberos": "Kerberos",
        """
### @@sec@@ Une tierce partie de confiance

**Kerberos** (MIT, RFC 4120) authentifie les utilisateurs auprès des services d'un réseau **sans que le
mot de passe ne circule**, et une seule fois par journée (*single sign-on*). Le vocabulaire :

- le **royaume** (*realm*) : le domaine d'administration, en majuscules par convention (`CORP.LAN`) ;
- le **principal** : une identité du royaume, utilisateur (`dev1@CORP.LAN`, `admin/admin@CORP.LAN`) ou
  service (`host/srv.corp.lan@CORP.LAN` pour ssh, `HTTP/srv.corp.lan@CORP.LAN` pour le web) ;
- le **KDC** (*Key Distribution Center*) : le serveur qui connaît la clé secrète de chaque principal
  (dérivée du mot de passe pour un utilisateur, aléatoire pour un service). Il regroupe l'**AS**
  (*Authentication Service*) et le **TGS** (*Ticket Granting Service*) ;
- le **ticket** : une preuve d'identité chiffrée avec la clé du service visé, valable quelques heures,
  qui contient une **clé de session**.

### @@sec@@ Les échanges

1. **AS-REQ / AS-REP** (`kinit`) : le client demande un ticket pour le TGS ; le KDC répond par le
   **TGT** (*Ticket Granting Ticket*, principal de service `krbtgt/CORP.LAN@CORP.LAN`, chiffré avec la
   clé de `krbtgt`, illisible pour le client) et une clé de session chiffrée avec la clé de
   l'utilisateur : seul celui qui connaît le mot de passe peut l'utiliser. La **pré-authentification**
   (un horodatage chiffré dans la demande) empêche de récupérer de quoi attaquer le mot de passe sans
   le connaître.
2. **TGS-REQ / TGS-REP** : avec son TGT, le client demande un ticket de service (pour
   `host/srv.corp.lan`), chiffré avec la clé du service.
3. **AP-REQ** : le client présente ce ticket au service, qui le déchiffre avec sa propre clé, rangée
   dans un **keytab** (`/etc/krb5.keytab`) : le service n'a jamais besoin de parler au KDC.

Le KDC écoute sur le port **88** (UDP et TCP), `kadmind` (administration à distance) sur 749, le
changement de mot de passe sur 464. Les tickets portent un type de chiffrement (*etype*,
`aes256-cts-hmac-sha1-96`), les clés un numéro de version (**kvno**), incrémenté à chaque changement.
Kerberos est exigeant sur l'**heure** (5 minutes d'écart au plus) et sur les **noms** : le ticket de
service désigne un nom de machine, qui doit être celui du principal du service. Sans DNS fiable, on
interdit à la bibliothèque de transformer les noms (`rdns = false`, `dns_canonicalize_hostname = false`).
""": """
### @@sec@@ A trusted third party

**Kerberos** (MIT, RFC 4120) authenticates users to the services of a network **without the
password ever travelling**, and only once a day (*single sign-on*). The vocabulary:

- the **realm**: the administrative domain, in upper case by convention (`CORP.LAN`);
- the **principal**: an identity of the realm, a user (`dev1@CORP.LAN`, `admin/admin@CORP.LAN`) or a
  service (`host/srv.corp.lan@CORP.LAN` for ssh, `HTTP/srv.corp.lan@CORP.LAN` for the web);
- the **KDC** (*Key Distribution Center*): the server that knows the secret key of each principal
  (derived from the password for a user, random for a service). It groups the **AS**
  (*Authentication Service*) and the **TGS** (*Ticket Granting Service*);
- the **ticket**: a proof of identity encrypted with the key of the target service, valid for a few
  hours, that contains a **session key**.

### @@sec@@ The exchanges

1. **AS-REQ / AS-REP** (`kinit`): the client asks for a ticket for the TGS; the KDC answers with the
   **TGT** (*Ticket Granting Ticket*, service principal `krbtgt/CORP.LAN@CORP.LAN`, encrypted with the
   key of `krbtgt`, unreadable for the client) and a session key encrypted with the key of the
   user: only someone who knows the password can use it. **Pre-authentication** (an encrypted
   timestamp in the request) prevents anyone from obtaining material to attack the password without
   knowing it.
2. **TGS-REQ / TGS-REP**: with its TGT, the client asks for a service ticket (for
   `host/srv.corp.lan`), encrypted with the key of the service.
3. **AP-REQ**: the client presents this ticket to the service, which decrypts it with its own key,
   stored in a **keytab** (`/etc/krb5.keytab`): the service never needs to talk to the KDC.

The KDC listens on port **88** (UDP and TCP), `kadmind` (remote administration) on 749, the password
change service on 464. Tickets carry an encryption type (*etype*, `aes256-cts-hmac-sha1-96`), keys a
version number (**kvno**), incremented at each change. Kerberos is demanding about the **time**
(5 minutes of skew at most) and about **names**: the service ticket names a host, whose name must be
the one of the service principal. Without a reliable DNS, the library is forbidden to transform the
names (`rdns = false`, `dns_canonicalize_hostname = false`).
""",
        "MIT Kerberos en pratique": "MIT Kerberos in practice",
        """
### @@sec@@ Les fichiers

| fichier | rôle |
|---|---|
| `/etc/krb5.conf` | tous les clients : royaume par défaut, KDC et serveur d'administration de chaque royaume |
| `/etc/krb5kdc/kdc.conf` | le KDC : la base, les durées maximales des tickets, les types de chiffrement |
| `/etc/krb5kdc/kadm5.acl` | les droits d'administration de `kadmind` |
| `/var/lib/krb5kdc/principal` | la base, chiffrée par la clé maîtresse (sa copie : `/etc/krb5kdc/stash`) |

```
[libdefaults]
	default_realm = CORP.LAN
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	dns_canonicalize_hostname = false

[realms]
	CORP.LAN = {
		kdc = kdc.corp.lan
		admin_server = kdc.corp.lan
	}

[domain_realm]
	.corp.lan = CORP.LAN
```

Une ligne de `kadm5.acl` : `principal droits [cible]`, les droits étant des lettres : `a` ajouter, `d`
supprimer, `m` modifier, `c` changer un mot de passe, `i` consulter, `l` lister, `*` tout. La cible
`*@CORP.LAN` ne désigne que les principaux à un seul composant (pas `admin/admin`).
`admin/admin@CORP.LAN *` donne tous les droits ; `kadmind` relit le fichier à son redémarrage.

### @@sec@@ Administrer

Un royaume se crée sur le KDC par `kdb5_util create -s -r CORP.LAN` (la clé maîtresse est demandée,
`-s` la range dans le *stash*), puis `systemctl restart krb5-kdc krb5-admin-server`. `kadmin.local`
(sur le KDC, en root, sans authentification) et `kadmin -p admin/admin` (de n'importe où, par
`kadmind`) acceptent les mêmes commandes, en interactif ou avec `-q "commande"` :

| commande | effet |
|---|---|
| `addprinc dev1`, `addprinc -randkey host/srv.corp.lan` | créer un utilisateur (mot de passe demandé) ou un service (clé aléatoire) |
| `getprinc dev1`, `listprincs` | consulter |
| `cpw dev1`, `delprinc dev1` | changer le mot de passe, supprimer |
| `modprinc -allow_tix dev1` | interdire tout ticket (`+allow_tix` rétablit) ; `-expire` fixe une date de fin |
| `addpol -minlength 10 -minclasses 3 staff`, `getpol staff` | une politique de mots de passe (longueur, classes de caractères : minuscules, majuscules, chiffres, ponctuation, autres) |
| `addprinc -policy staff nina`, `modprinc -policy staff nina` | soumettre un compte à une politique |
| `ktadd -k FICHIER host/srv.corp.lan` | mettre la clé dans un keytab (attention : elle est **renouvelée**, le kvno augmente) |

Côté client : `kinit dev1` (obtenir le TGT ; `kinit` lit le mot de passe sur l'entrée standard quand
ce n'est pas un terminal), `klist` (`-e` : les types de chiffrement ; `-k FICHIER` : le contenu d'un
keytab), `kdestroy`, `kvno host/srv.corp.lan` (obtenir un ticket de service et afficher son kvno),
`kpasswd`. Le cache des tickets est un fichier (`/tmp/krb5cc_UID`, variable `KRB5CCNAME`).
""": """
### @@sec@@ The files

| file | role |
|---|---|
| `/etc/krb5.conf` | every client: default realm, KDC and administration server of each realm |
| `/etc/krb5kdc/kdc.conf` | the KDC: the database, the maximum lifetimes of the tickets, the encryption types |
| `/etc/krb5kdc/kadm5.acl` | the administration rights of `kadmind` |
| `/var/lib/krb5kdc/principal` | the database, encrypted with the master key (its copy: `/etc/krb5kdc/stash`) |

```
[libdefaults]
	default_realm = CORP.LAN
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	dns_canonicalize_hostname = false

[realms]
	CORP.LAN = {
		kdc = kdc.corp.lan
		admin_server = kdc.corp.lan
	}

[domain_realm]
	.corp.lan = CORP.LAN
```

A line of `kadm5.acl`: `principal rights [target]`, the rights being letters: `a` add, `d` delete,
`m` modify, `c` change a password, `i` inquire, `l` list, `*` everything. The target `*@CORP.LAN`
only covers the principals with a single component (not `admin/admin`).
`admin/admin@CORP.LAN *` gives every right; `kadmind` reads the file again when it restarts.

### @@sec@@ Administering

A realm is created on the KDC with `kdb5_util create -s -r CORP.LAN` (the master key is asked for,
`-s` stores it in the *stash*), then `systemctl restart krb5-kdc krb5-admin-server`. `kadmin.local`
(on the KDC, as root, without authentication) and `kadmin -p admin/admin` (from anywhere, through
`kadmind`) accept the same commands, interactively or with `-q "command"`:

| command | effect |
|---|---|
| `addprinc dev1`, `addprinc -randkey host/srv.corp.lan` | create a user (the password is asked for) or a service (random key) |
| `getprinc dev1`, `listprincs` | inspect |
| `cpw dev1`, `delprinc dev1` | change the password, delete |
| `modprinc -allow_tix dev1` | forbid any ticket (`+allow_tix` restores them); `-expire` sets an end date |
| `addpol -minlength 10 -minclasses 3 staff`, `getpol staff` | a password policy (length, character classes: lower case, upper case, digits, punctuation, others) |
| `addprinc -policy staff nina`, `modprinc -policy staff nina` | put an account under a policy |
| `ktadd -k FILE host/srv.corp.lan` | put the key in a keytab (beware: it is **renewed**, the kvno increases) |

On the client side: `kinit dev1` (get the TGT; `kinit` reads the password from standard input when
it is not a terminal), `klist` (`-e`: the encryption types; `-k FILE`: the content of a keytab),
`kdestroy`, `kvno host/srv.corp.lan` (get a service ticket and show its kvno), `kpasswd`. The ticket
cache is a file (`/tmp/krb5cc_UID`, variable `KRB5CCNAME`).
""",
        "Des services kerberisés : GSSAPI et SPNEGO": "Kerberized services: GSSAPI and SPNEGO",
        """
Les applications n'appellent pas Kerberos directement mais **GSSAPI**, une interface générique.
Pour un service, il faut : un principal `service/nom.complet@ROYAUME`, sa clé dans un keytab lisible
par le démon, et le nom par lequel les clients le joignent égal à celui du principal.

**ssh** : côté serveur, `GSSAPIAuthentication yes` dans `sshd_config` (ou un fichier de
`/etc/ssh/sshd_config.d/`) et la clé de `host/srv.corp.lan` dans `/etc/krb5.keytab`. Par défaut sshd
n'accepte que la clé de `host/NOM_DE_LA_MACHINE` (`GSSAPIStrictAcceptorCheck yes`) : si le nom de la
machine est court (`srv`), `GSSAPIStrictAcceptorCheck no` lui fait accepter toute clé du keytab. Côté
client, `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` avec un TGT (`GSSAPIDelegateCredentials`
transmet le TGT pour rebondir). Le compte local doit exister : le principal `dev2@CORP.LAN` devient
l'utilisateur `dev2` du royaume par défaut.

**HTTP** : le mécanisme **SPNEGO** (*Negotiate*, RFC 4559). Le serveur répond `401` avec
`WWW-Authenticate: Negotiate` ; le client revient avec `Authorization: Negotiate JETON` (un AP-REQ
pour `HTTP/srv.corp.lan`). Apache le fait avec `mod_auth_gssapi` (`a2enmod auth_gssapi`) :

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:/etc/apache2/http.keytab
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

Le keytab est lu par Apache (`www-data`) : `chown root:www-data`, `chmod 640`. Le principal de
l'utilisateur est dans `REMOTE_USER`. Côté client : `curl --negotiate -u : URL` ; Firefox ne négocie
qu'avec les sites listés dans `network.negotiate-auth.trusted-uris`.
""": """
Applications do not call Kerberos directly but **GSSAPI**, a generic interface. A service needs: a
principal `service/full.name@REALM`, its key in a keytab readable by the daemon, and the name by
which the clients reach it equal to the one of the principal.

**ssh**: on the server side, `GSSAPIAuthentication yes` in `sshd_config` (or a file of
`/etc/ssh/sshd_config.d/`) and the key of `host/srv.corp.lan` in `/etc/krb5.keytab`. By default sshd
only accepts the key of `host/MACHINE_NAME` (`GSSAPIStrictAcceptorCheck yes`): if the name of the
machine is short (`srv`), `GSSAPIStrictAcceptorCheck no` makes it accept any key of the keytab. On
the client side, `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` with a TGT
(`GSSAPIDelegateCredentials` forwards the TGT to hop further). The local account must exist: the
principal `dev2@CORP.LAN` of the default realm becomes the user `dev2`.

**HTTP**: the **SPNEGO** mechanism (*Negotiate*, RFC 4559). The server answers `401` with
`WWW-Authenticate: Negotiate`; the client comes back with `Authorization: Negotiate TOKEN` (an AP-REQ
for `HTTP/srv.corp.lan`). Apache does it with `mod_auth_gssapi` (`a2enmod auth_gssapi`):

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:/etc/apache2/http.keytab
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

The keytab is read by Apache (`www-data`): `chown root:www-data`, `chmod 640`. The principal of the
user is in `REMOTE_USER`. On the client side: `curl --negotiate -u : URL`; Firefox only negotiates
with the sites listed in `network.negotiate-auth.trusted-uris`.
""",
        "Ouvrir une session avec Kerberos : PAM": "Logging in with Kerberos: PAM",
        """
Pour qu'une ouverture de session (console, `su`, `ssh` avec mot de passe) vérifie le mot de passe auprès
du KDC, on place `pam_krb5` dans PAM ; Debian fournit un profil (`/usr/share/pam-configs/krb5`) que
`pam-auth-update --enable krb5` insère dans les fichiers `common-auth`, `common-account`,
`common-password` et `common-session`. Le module fait un `kinit` avec le mot de passe tapé : en cas de
succès la session est ouverte **et** l'utilisateur a son TGT (cache `/tmp/krb5cc_UID_…`, `klist`), donc
l'accès sans mot de passe aux services kerberisés. `kpasswd` (ou `passwd`) change le mot de passe dans
le KDC.

Kerberos ne fournit que l'authentification : le compte (UID, groupe, répertoire) doit exister pour le
système, en local ou dans un annuaire (NSS + LDAP). **SSSD** réunit les deux (identités LDAP,
authentification Kerberos, cache hors ligne) ; c'est ce que fait un poste dans un domaine **Active
Directory**, qui est un annuaire LDAP doublé d'un KDC.
""": """
For a login (console, `su`, `ssh` with a password) to check the password against the KDC,
`pam_krb5` is placed in PAM; Debian provides a profile (`/usr/share/pam-configs/krb5`) that
`pam-auth-update --enable krb5` inserts into the files `common-auth`, `common-account`,
`common-password` and `common-session`. The module performs a `kinit` with the password typed: on
success the session is opened **and** the user has their TGT (cache `/tmp/krb5cc_UID_…`, `klist`),
hence password-less access to the kerberized services. `kpasswd` (or `passwd`) changes the password
in the KDC.

Kerberos only provides authentication: the account (UID, group, home directory) must exist for the
system, locally or in a directory (NSS + LDAP). **SSSD** brings the two together (LDAP identities,
Kerberos authentication, offline cache); this is what a host in an **Active Directory** domain does,
Active Directory being an LDAP directory coupled with a KDC.
""",
        "Plusieurs royaumes : l'approbation": "Several realms: trust",
        """
Deux royaumes peuvent se faire confiance (*cross-realm trust*). Pour que les utilisateurs de
`LAB.CORP.LAN` obtiennent des tickets pour les services de `CORP.LAN`, les deux KDC partagent la clé du
principal **`krbtgt/CORP.LAN@LAB.CORP.LAN`** : le KDC de `LAB.CORP.LAN` délivre à son utilisateur un
TGT « inter-royaumes » chiffré avec cette clé, que le KDC de `CORP.LAN` sait lire, et qu'il échange
contre un ticket de service. L'approbation est à **sens unique** : l'autre sens demande le principal
`krbtgt/LAB.CORP.LAN@CORP.LAN`.

Le principal se crée dans les deux bases avec `addprinc` et **le même mot de passe** : la clé est
dérivée du mot de passe et d'un sel tiré du nom du principal (identique des deux côtés) ; les types de
chiffrement doivent aussi être les mêmes. Le chemin entre royaumes se déduit des noms (`LAB.CORP.LAN` →
`CORP.LAN`), ou se donne dans la section `[capaths]` de `krb5.conf`. Le client doit connaître les deux
royaumes (`[realms]`). Test : `kinit researcher@LAB.CORP.LAN` puis `kvno host/kdc.corp.lan@CORP.LAN`.

Créer un royaume de zéro : `krb5.conf` et `kdc.conf` qui le nomment, `kadm5.acl`,
`kdb5_util create -s -r LAB.CORP.LAN`, les principaux, puis `systemctl restart krb5-kdc` (et
`krb5-admin-server` pour l'administration à distance).
""": """
Two realms can trust each other (*cross-realm trust*). For the users of `LAB.CORP.LAN` to get
tickets for the services of `CORP.LAN`, the two KDCs share the key of the principal
**`krbtgt/CORP.LAN@LAB.CORP.LAN`**: the KDC of `LAB.CORP.LAN` issues its user a "cross-realm" TGT
encrypted with this key, which the KDC of `CORP.LAN` can read and exchanges for a service ticket.
The trust is **one-way**: the other direction requires the principal `krbtgt/LAB.CORP.LAN@CORP.LAN`.

The principal is created in both databases with `addprinc` and **the same password**: the key is
derived from the password and from a salt taken from the name of the principal (identical on both
sides); the encryption types must also be the same. The path between realms is deduced from the
names (`LAB.CORP.LAN` → `CORP.LAN`), or given in the `[capaths]` section of `krb5.conf`. The client
must know both realms (`[realms]`). Test: `kinit researcher@LAB.CORP.LAN` then
`kvno host/kdc.corp.lan@CORP.LAN`.

Creating a realm from scratch: `krb5.conf` and `kdc.conf` naming it, `kadm5.acl`,
`kdb5_util create -s -r LAB.CORP.LAN`, the principals, then `systemctl restart krb5-kdc` (and
`krb5-admin-server` for remote administration).
""",
        "Aide-mémoire": "Cheat sheet",
        """
| commande | usage |
|---|---|
| `systemctl stop freeradius ; freeradius -X` | FreeRADIUS en mode debug ; `freeradius -XC` vérifie la configuration |
| `radtest USER PASS SERVEUR 0 SECRET` (`-t chap`) | tester une authentification |
| `radclient -x SERVEUR auth SECRET` | envoyer une requête écrite sur l'entrée standard |
| `tail -f /var/log/freeradius/radius.log` ; `radacct/*/detail-*` | journal, comptabilité |
| `ldapsearch -x -H ldap://ldap.corp.lan -D DN -W -b BASE FILTRE` | interroger l'annuaire |
| `oathtool --totp -b SECRET` | code TOTP du moment |
| `eapol_test -c FICHIER -a SERVEUR -s SECRET` | tester EAP contre un serveur RADIUS |
| `systemctl start hostapd@eth1` ; `hostapd_cli -i eth1 all_sta` | authentificateur 802.1X filaire |
| `hostapd_cli -B -i eth1 -a SCRIPT` | lancer un script à chaque événement |
| `systemctl start wpa_supplicant-wired@eth0` ; `wpa_cli -i eth0 status` / `logoff` / `logon` | supplicant filaire |
| `nft list ruleset` ; `nft add element bridge T S "{ MAC }"` | la table du contrôle des ports |
| `tcpdump -i eth1 -e -n ether proto 0x888e` ; `tcpdump -n udp port 1812` ; `tcpdump -n port 88` | capturer EAPOL, RADIUS, Kerberos |
| `kinit`, `klist -e`, `kdestroy`, `kvno SERVICE` | tickets |
| `kadmin.local -q "…"`, `kadmin -p admin/admin -q "…"` | administrer le royaume |
| `klist -k /etc/krb5.keytab` | lire un keytab |
| `curl --negotiate -u : URL` ; `ssh -o GSSAPIAuthentication=yes …` | clients kerberisés |
| `pam-auth-update --enable krb5` / `radius` | ajouter un module dans les fichiers `common-*` |
""": """
| command | use |
|---|---|
| `systemctl stop freeradius ; freeradius -X` | FreeRADIUS in debug mode; `freeradius -XC` checks the configuration |
| `radtest USER PASS SERVER 0 SECRET` (`-t chap`) | test an authentication |
| `radclient -x SERVER auth SECRET` | send a request written on standard input |
| `tail -f /var/log/freeradius/radius.log`; `radacct/*/detail-*` | log, accounting |
| `ldapsearch -x -H ldap://ldap.corp.lan -D DN -W -b BASE FILTER` | query the directory |
| `oathtool --totp -b SECRET` | current TOTP code |
| `eapol_test -c FILE -a SERVER -s SECRET` | test EAP against a RADIUS server |
| `systemctl start hostapd@eth1`; `hostapd_cli -i eth1 all_sta` | wired 802.1X authenticator |
| `hostapd_cli -B -i eth1 -a SCRIPT` | run a script at every event |
| `systemctl start wpa_supplicant-wired@eth0`; `wpa_cli -i eth0 status` / `logoff` / `logon` | wired supplicant |
| `nft list ruleset`; `nft add element bridge T S "{ MAC }"` | the port control table |
| `tcpdump -i eth1 -e -n ether proto 0x888e`; `tcpdump -n udp port 1812`; `tcpdump -n port 88` | capture EAPOL, RADIUS, Kerberos |
| `kinit`, `klist -e`, `kdestroy`, `kvno SERVICE` | tickets |
| `kadmin.local -q "…"`, `kadmin -p admin/admin -q "…"` | administer the realm |
| `klist -k /etc/krb5.keytab` | read a keytab |
| `curl --negotiate -u : URL`; `ssh -o GSSAPIAuthentication=yes …` | kerberized clients |
| `pam-auth-update --enable krb5` / `radius` | add a module to the `common-*` files |
""",
        "Solution de la partie 1 seule sur radius (remplace sa configuration)": "Solution of part 1 alone on radius (replaces its configuration)",
        "Solution de la partie 2 seule sur radius (remplace sa configuration)": "Solution of part 2 alone on radius (replaces its configuration)",
        "Solution de la partie 3 seule sur radius (remplace sa configuration)": "Solution of part 3 alone on radius (replaces its configuration)",
        "Solution de la partie 4 (radius, dont la configuration est remplacée, et router)": "Solution of part 4 (radius, whose configuration is replaced, and router)",
        "Solution de la partie 5 seule sur radius (remplace sa configuration)": "Solution of part 5 alone on radius (replaces its configuration)",
        "Solution de la partie 6 (sw, pc1, pc2)": "Solution of part 6 (sw, pc1, pc2)",
        "Solution de la partie 7 (kdc)": "Solution of part 7 (kdc)",
        "Solution de la partie 8 (srv)": "Solution of part 8 (srv)",
        "Solution de la partie 9 (ws)": "Solution of part 9 (ws)",
        "Solution du bonus (kdc2, et le principal de confiance sur kdc)": "Solution of the bonus (kdc2, and the trust principal on kdc)",
        "Solution de référence de tout le TP : FreeRADIUS reconfiguré à neuf sur radius (parties 1 à 5), router, sw et les postes (802.1X), le royaume, srv, ws et le bonus ; le travail en cours sur radius est perdu": "Reference solution of the whole lab: FreeRADIUS reconfigured from scratch on radius (parts 1 to 5), router, sw and the pcs (802.1X), the realm, srv, ws and the bonus; the work in progress on radius is lost",
        "Organisation du TP": "Organisation of the lab",
        "Partie 1 — Premiers pas avec FreeRADIUS": "Part 1 — First steps with FreeRADIUS",
        "Un client et deux utilisateurs": "One client and two users",
        """
Sur `radius`, FreeRADIUS tourne avec sa configuration d'origine (`/etc/freeradius/3.0`, section
@@ref:freeradius@@). Arrêtez le service et lancez-le en mode debug (`systemctl stop freeradius` puis
`freeradius -X`) dans un terminal pour suivre chaque requête ; testez avec `radtest` depuis `radius`
lui-même (le client `localhost`, secret `testing123`, **ne le supprimez pas** : l'évaluation s'en sert).

1. Déclarez le switch `sw` ({sw_ip}) comme client RADIUS, nom court `sw`, secret `{secret}`.
2. Créez l'utilisateur `alice` (mot de passe `{alice}`) et l'utilisateur `bob` (mot de passe `{bob}`),
   à qui le serveur répond, quand il l'accepte, le message `Reply-Message` « {msg} ».
3. Relancez FreeRADIUS et testez depuis `sw` : `radtest alice MOT_DE_PASSE radius.corp.lan 0 SECRET`,
   puis `radtest -t chap …` (CHAP) ; un mauvais mot de passe doit donner `Access-Reject`.

À la fin, laissez FreeRADIUS tourner comme service (`systemctl start freeradius`).
""": """
On `radius`, FreeRADIUS runs with its original configuration (`/etc/freeradius/3.0`, section
@@ref:freeradius@@). Stop the service and start it in debug mode (`systemctl stop freeradius` then
`freeradius -X`) in a terminal to follow every request; test with `radtest` from `radius` itself
(the `localhost` client, secret `testing123`; **do not delete it**: the evaluation uses it).

1. Declare the switch `sw` ({sw_ip}) as a RADIUS client, short name `sw`, secret `{secret}`.
2. Create the user `alice` (password `{alice}`) and the user `bob` (password `{bob}`), to whom
   the server sends, when it accepts him, the `Reply-Message` "{msg}".
3. Restart FreeRADIUS and test from `sw`: `radtest alice PASSWORD radius.corp.lan 0 SECRET`,
   then `radtest -t chap …` (CHAP); a wrong password must give `Access-Reject`.

At the end, leave FreeRADIUS running as a service (`systemctl start freeradius`).
""",
        """
**Indice 1.** Les fichiers `clients.conf` et `users`, avec un exemple de client et d'entrée, sont dans la section
@@ref:freeradius@@, comme le mode debug et les options de `radtest`. Les valeurs de votre instance
sont aussi dans la question « Organisation du TP ».
""": """
**Hint 1.** The files `clients.conf` and `users`, with an example of a client and of an entry, are in section
@@ref:freeradius@@, like the debug mode and the options of `radtest`. The values of your instance are
also in the question "Organisation of the lab".
""",
        """
**Indice 2.**

- Quand `radtest` n'obtient aucune réponse, `/var/log/freeradius/radius.log` dit pourquoi :
  `unknown client` (adresse absente de `clients.conf`, ou service pas redémarré), ou
  `Shared secret is incorrect`.
- FreeRADIUS lit ses fichiers à son démarrage : redémarrez-le après chaque modification. Arrêtez le
  service avant `freeradius -X`, qui sinon s'arrête sur `Address already in use`.
- La ligne de `Reply-Message` est sous celle de `bob`, et indentée. Sinon FreeRADIUS ne démarre
  plus : `freeradius -XC` donne le fichier, la ligne et l'erreur
  (`Parse error (check) for entry Reply-Message`).
""": """
**Hint 2.**

- When `radtest` gets no answer, `/var/log/freeradius/radius.log` tells why: `unknown client` (an
  address missing from `clients.conf`, or the service not restarted), or
  `Shared secret is incorrect`.
- FreeRADIUS reads its files when it starts: restart it after each change. Stop the service before
  `freeradius -X`, which otherwise stops on `Address already in use`.
- The line of `Reply-Message` is under the one of `bob`, and indented. Otherwise FreeRADIUS no longer
  starts: `freeradius -XC` gives the file, the line and the error
  (`Parse error (check) for entry Reply-Message`).
""",
        """
**Indice 3.** Sur `radius`, à la fin de `/etc/freeradius/3.0/clients.conf` :

```
client sw {{
	ipaddr = {sw}
	secret = {secret}
	shortname = sw
}}
```

En tête de `/etc/freeradius/3.0/users` :

```
alice	Cleartext-Password := "{alice}"

bob	Cleartext-Password := "{bob}"
	Reply-Message := "{msg}"
```

Puis `systemctl restart freeradius` sur `radius`, et les essais depuis `sw` :

```
radtest alice {alice} radius.corp.lan 0 {secret}
radtest -t chap alice {alice} radius.corp.lan 0 {secret}
radtest bob {bob} radius.corp.lan 0 {secret}
```
""": """
**Hint 3.** On `radius`, at the end of `/etc/freeradius/3.0/clients.conf`:

```
client sw {{
	ipaddr = {sw}
	secret = {secret}
	shortname = sw
}}
```

At the top of `/etc/freeradius/3.0/users`:

```
alice	Cleartext-Password := "{alice}"

bob	Cleartext-Password := "{bob}"
	Reply-Message := "{msg}"
```

Then `systemctl restart freeradius` on `radius`, and the tests from `sw`:

```
radtest alice {alice} radius.corp.lan 0 {secret}
radtest -t chap alice {alice} radius.corp.lan 0 {secret}
radtest bob {bob} radius.corp.lan 0 {secret}
```
""",
        "alice acceptée (PAP) depuis sw": "alice accepted (PAP) from sw",
        "alice acceptée (CHAP) depuis sw": "alice accepted (CHAP) from sw",
        "bob accepté avec son Reply-Message": "bob accepted with his Reply-Message",
        "un mauvais mot de passe est refusé": "a wrong password is rejected",
        "Observer un échange RADIUS": "Observing a RADIUS exchange",
        """
Sur `radius`, capturez le trafic RADIUS (`tcpdump -i eth0 -n -vv udp port 1812 or udp port 1813`, ou
`tshark -i eth0 -V -f "udp port 1812"`) pendant un `radtest` lancé depuis `sw` (section @@ref:radius@@).

- Port UDP de l'authentification : @@{auth_port:[0-9]+}@@
- Port UDP de la comptabilité (*accounting*) : @@{acct_port:[0-9]+}@@
- Code numérique d'un paquet `Access-Accept` : @@{accept_code:[0-9]+}@@
- Dans la capture, l'attribut `User-Password` est : @@{password:>lisible en clair>>>clear|masqué (MD5 du secret et de l'authentificateur)>>>hidden|absent>>>absent}@@
""": """
On `radius`, capture the RADIUS traffic (`tcpdump -i eth0 -n -vv udp port 1812 or udp port 1813`, or
`tshark -i eth0 -V -f "udp port 1812"`) during a `radtest` run from `sw` (section @@ref:radius@@).

- UDP port of authentication: @@{auth_port:[0-9]+}@@
- UDP port of accounting: @@{acct_port:[0-9]+}@@
- Numeric code of an `Access-Accept` packet: @@{accept_code:[0-9]+}@@
- In the capture, the `User-Password` attribute is: @@{password:>readable in clear text>>>clear|masked (MD5 of the secret and of the authenticator)>>>hidden|absent>>>absent}@@
""",
        """
**Indice 1.** Les paquets de RADIUS, leurs attributs et la façon dont le mot de passe voyage sont dans la section
@@ref:radius@@ ; `man tcpdump` donne le sens de `-n` et de `-vv`.
""": """
**Hint 1.** The packets of RADIUS, their attributes and the way the password travels are in section
@@ref:radius@@; `man tcpdump` tells what `-n` and `-vv` mean.
""",
        """
**Indice 1.** Pour les champs : les deux ports sont dans `/etc/services` (`radius` et `radius-acct`) et à la fin de
la sortie de `freeradius -X` (`Listening on auth address`, `Listening on acct address`) ; le code est
le nombre entre parenthèses après le nom de la réponse, dans la capture ; pour `User-Password`,
comparez ce que `tcpdump -vv` affiche au mot de passe que vous avez tapé.
""": """
**Hint 1.** For the fields: the two ports are in `/etc/services` (`radius` and `radius-acct`) and at the end of
the output of `freeradius -X` (`Listening on auth address`, `Listening on acct address`); the code is
the number in parentheses after the name of the answer, in the capture; for `User-Password`, compare
what `tcpdump -vv` shows with the password you typed.
""",
        """
**Indice 2.**

- Lancez `tcpdump` avant `radtest`, avec `-vv` : c'est cette option qui détaille les attributs.
- `radtest` n'envoie que des demandes d'authentification : aucun paquet de comptabilité ne passe
  pendant ce test. Le second port se lit donc ailleurs, dans ce que FreeRADIUS écoute sur `radius`.
- Lisez la réponse d'un essai réussi : avec un mauvais mot de passe, c'est un autre paquet, qui a un
  autre code.
""": """
**Hint 2.**

- Start `tcpdump` before `radtest`, with `-vv`: this option is the one that details the attributes.
- `radtest` only sends authentication requests: no accounting packet passes during this test. So the
  second port is read elsewhere, in what FreeRADIUS listens to on `radius`.
- Read the answer of a successful test: with a wrong password it is another packet, which has another
  code.
""",
        """
**Indice 3.** Sur `radius`, la capture :

```
tcpdump -i eth0 -n -vv host {sw}
```

Pendant ce temps, depuis `sw`, un essai réussi :

```
radtest alice {alice} radius.corp.lan 0 {secret}
```

Dans la capture, la ligne qui suit les adresses donne le nom de chaque paquet et son code entre
parenthèses ; les attributs viennent dessous, chacun avec sa valeur. Pour les ports, sur `radius` :

```
grep '^radius' /etc/services
```
""": """
**Hint 3.** On `radius`, the capture:

```
tcpdump -i eth0 -n -vv host {sw}
```

Meanwhile, from `sw`, a successful test:

```
radtest alice {alice} radius.corp.lan 0 {secret}
```

In the capture, the line after the addresses gives the name of each packet and its code in
parentheses; the attributes come below, each with its value. For the ports, on `radius`:

```
grep '^radius' /etc/services
```
""",
        "Partie 2 — FreeRADIUS sur l'annuaire LDAP": "Part 2 — FreeRADIUS on the LDAP directory",
        "Authentifier les comptes de l'annuaire": "Authenticating the accounts of the directory",
        """
Les comptes du personnel sont dans l'annuaire OpenLDAP de `ldap` (`ldap://ldap.corp.lan`, suffixe
`dc=corp,dc=lan`) : les personnes sous `ou=people` (attribut `uid`), les groupes `posixGroup` sous
`ou=groups` (membres dans `memberUid`). L'annuaire ne se lit qu'authentifié : FreeRADIUS utilise le
compte de service `{dn}` (mot de passe `{pw}`), qui ne lit pas les mots de passe. Vérifiez depuis
`radius` : `ldapsearch -x -H ldap://ldap.corp.lan -D {dn} -W -b ou=people,dc=corp,dc=lan`.

Configurez le module `ldap` de FreeRADIUS (section @@ref:rlm-ldap@@) : serveur, compte de service,
bases des personnes et des groupes, filtre d'appartenance aux groupes ; activez-le et faites
authentifier les comptes trouvés dans l'annuaire **par un bind LDAP** (`Auth-Type LDAP`). Testez :
`radtest emma MOT_DE_PASSE 127.0.0.1 0 testing123` doit répondre `Access-Accept`.
""": """
The staff accounts are in the OpenLDAP directory of `ldap` (`ldap://ldap.corp.lan`, suffix
`dc=corp,dc=lan`): the people under `ou=people` (attribute `uid`), the `posixGroup` groups under
`ou=groups` (members in `memberUid`). The directory can only be read once authenticated: FreeRADIUS
uses the service account `{dn}` (password `{pw}`), which cannot read the passwords. Check from
`radius`: `ldapsearch -x -H ldap://ldap.corp.lan -D {dn} -W -b ou=people,dc=corp,dc=lan`.

Configure the `ldap` module of FreeRADIUS (section @@ref:rlm-ldap@@): server, service account,
bases of the people and of the groups, group membership filter; enable it and have the accounts
found in the directory authenticated **by an LDAP bind** (`Auth-Type LDAP`). Test:
`radtest emma PASSWORD 127.0.0.1 0 testing123` must answer `Access-Accept`.
""",
        """
**Indice 1.** Les réglages du module, le lien qui l'active et les deux blocs prévus en commentaire sont dans la
section @@ref:rlm-ldap@@ ; les fichiers sont `mods-available/ldap` et `sites-available/default`, dans
`/etc/freeradius/3.0`.
""": """
**Hint 1.** The settings of the module, the link that enables it and the two blocks provided as comments are in
section @@ref:rlm-ldap@@; the files are `mods-available/ldap` and `sites-available/default`, in
`/etc/freeradius/3.0`.
""",
        """
**Indice 2.**

- `No Auth-Type found` en mode debug : cherchez plus haut. `Ignoring "ldap"`, le lien dans
  `mods-enabled` manque ; `User object found at DN`, la personne est trouvée, mais le bloc
  d'`authorize` est encore en commentaire.
- `Unknown or invalid value "ldap" for attribute Auth-Type` au démarrage : il manque l'autre bloc,
  celui d'`authenticate`. Les deux vont ensemble.
- Un mauvais mot de passe du compte de service empêche FreeRADIUS de démarrer
  (`Bind credentials incorrect`). `freeradius -XC` ne le voit pas : lancez `freeradius -X`.
""": """
**Hint 2.**

- `No Auth-Type found` in debug mode: look further up. `Ignoring "ldap"`, the link in `mods-enabled`
  is missing; `User object found at DN`, the person is found, but the block of `authorize` is still a
  comment.
- `Unknown or invalid value "ldap" for attribute Auth-Type` at the start: the other block is missing,
  the one of `authenticate`. The two go together.
- A wrong password of the service account keeps FreeRADIUS from starting
  (`Bind credentials incorrect`). `freeradius -XC` does not see it: run `freeradius -X`.
""",
        """
**Indice 3.** Dans `/etc/freeradius/3.0/mods-available/ldap`, ces lignes à la place de celles du même nom (trois
d'entre elles sont en commentaire), sans toucher au reste :

```
ldap {{
	server = 'ldap.corp.lan'
	identity = '{dn}'
	password = '{pw}'
	base_dn = 'dc=corp,dc=lan'
	user {{
		base_dn = "ou=people,${{..base_dn}}"
	}}
	group {{
		base_dn = "ou=groups,${{..base_dn}}"
		membership_filter = "(|(member=%{{control:${{..user_dn}}}})(memberUid=%{{%{{Stripped-User-Name}}:-%{{User-Name}}}}))"
	}}
}}
```

Dans `/etc/freeradius/3.0/sites-available/default`, enlevez les `#` de deux blocs : celui qui suit
`-ldap` dans `authorize`, et `Auth-Type LDAP` dans `authenticate`. Ils deviennent :

```
	if ((ok || updated) && User-Password && !control:Auth-Type) {{
		update control {{
			&Auth-Type := ldap
		}}
	}}

	Auth-Type LDAP {{
		ldap
	}}
```

Puis le lien, le redémarrage et l'essai :

```
ln -s ../mods-available/ldap /etc/freeradius/3.0/mods-enabled/ldap
systemctl restart freeradius
radtest emma {emma} 127.0.0.1 0 testing123
```
""": """
**Hint 3.** In `/etc/freeradius/3.0/mods-available/ldap`, these lines in place of those of the same name (three
of them are comments), without touching the rest:

```
ldap {{
	server = 'ldap.corp.lan'
	identity = '{dn}'
	password = '{pw}'
	base_dn = 'dc=corp,dc=lan'
	user {{
		base_dn = "ou=people,${{..base_dn}}"
	}}
	group {{
		base_dn = "ou=groups,${{..base_dn}}"
		membership_filter = "(|(member=%{{control:${{..user_dn}}}})(memberUid=%{{%{{Stripped-User-Name}}:-%{{User-Name}}}}))"
	}}
}}
```

In `/etc/freeradius/3.0/sites-available/default`, take the `#` off two blocks: the one after `-ldap`
in `authorize`, and `Auth-Type LDAP` in `authenticate`. They become:

```
	if ((ok || updated) && User-Password && !control:Auth-Type) {{
		update control {{
			&Auth-Type := ldap
		}}
	}}

	Auth-Type LDAP {{
		ldap
	}}
```

Then the link, the restart and the test:

```
ln -s ../mods-available/ldap /etc/freeradius/3.0/mods-enabled/ldap
systemctl restart freeradius
radtest emma {emma} 127.0.0.1 0 testing123
```
""",
        "emma acceptée avec le mot de passe tout juste changé dans l'annuaire": "emma accepted with the password just changed in the directory",
        "Autoriser selon le groupe": "Authorising according to the group",
        """
L'authentification ne suffit pas : selon son groupe dans l'annuaire, la réponse du serveur donne au
poste son VLAN (section @@ref:rlm-ldap@@). Pour les comptes trouvés dans l'annuaire :

- membres de `{staff}` : `Access-Accept` avec `Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`,
  `Tunnel-Private-Group-Id = "{vlan_staff}"` ;
- membres de `{guest}` : les mêmes attributs avec le VLAN `{vlan_guest}`, et `Session-Timeout = {timeout}` ;
- les autres (par exemple `ines`) : `Access-Reject`, même avec le bon mot de passe.

`emma` est dans `{staff}`, `hugo` dans `{guest}`, `ines` dans aucun des deux. Les utilisateurs du
fichier `users` (partie 1) ne sont pas concernés.
""": """
Authentication is not enough: according to the group in the directory, the response of the server
gives the host its VLAN (section @@ref:rlm-ldap@@). For the accounts found in the directory:

- members of `{staff}`: `Access-Accept` with `Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`,
  `Tunnel-Private-Group-Id = "{vlan_staff}"`;
- members of `{guest}`: the same attributes with VLAN `{vlan_guest}`, and `Session-Timeout = {timeout}`;
- the others (for example `ines`): `Access-Reject`, even with the right password.

`emma` is in `{staff}`, `hugo` in `{guest}`, `ines` in neither. The users of the `users` file
(part 1) are not affected.
""",
        """
**Indice 1.** Les attributs du VLAN, le test `LDAP-Group` et la façon de refuser sont à la fin de la section
@@ref:rlm-ldap@@ ; la syntaxe d'unlang (`if`, `elsif`, `update reply`), dans la section
@@ref:freeradius@@.
""": """
**Hint 1.** The attributes of the VLAN, the `LDAP-Group` test and the way to refuse are at the end of section
@@ref:rlm-ldap@@; the syntax of unlang (`if`, `elsif`, `update reply`) is in section
@@ref:freeradius@@.
""",
        """
**Indice 2.**

- La politique se place après `-ldap` dans `authorize` : avant, `control:LDAP-UserDn` n'existe pas
  encore et rien n'est testé.
- Entourez-la d'un `if (&control:LDAP-UserDn)` : sans lui, le `reject` final refuserait aussi les
  utilisateurs du fichier `users`.
- Si `emma` est refusée, cherchez dans le mode debug `Checking for user in group objects` : sans
  cette ligne, `membership_filter` est encore en commentaire dans `mods-available/ldap`. Quand le
  groupe est reconnu, `User found in group object` la suit.
""": """
**Hint 2.**

- The policy goes after `-ldap` in `authorize`: before it, `control:LDAP-UserDn` does not exist yet
  and nothing is tested.
- Put it inside an `if (&control:LDAP-UserDn)`: without it, the final `reject` would also refuse the
  users of the file `users`.
- If `emma` is refused, look in the debug mode for `Checking for user in group objects`: without this
  line, `membership_filter` is still a comment in `mods-available/ldap`. When the group is
  recognised, `User found in group object` follows it.
""",
        """
**Indice 3.** Dans la section `authorize` de `/etc/freeradius/3.0/sites-available/default`, juste après le bloc qui
pose `Auth-Type` (question précédente) :

```
	if (&control:LDAP-UserDn) {{
		if (LDAP-Group == "{staff}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_staff}"
			}}
		}}
		elsif (LDAP-Group == "{guest}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_guest}"
				&Session-Timeout := {timeout}
			}}
		}}
		else {{
			reject
		}}
	}}
```

Puis, sur `radius` :

```
systemctl restart freeradius
radtest hugo {hugo} 127.0.0.1 0 testing123
radtest ines {ines} 127.0.0.1 0 testing123
```
""": """
**Hint 3.** In the section `authorize` of `/etc/freeradius/3.0/sites-available/default`, right after the block
that sets `Auth-Type` (previous question):

```
	if (&control:LDAP-UserDn) {{
		if (LDAP-Group == "{staff}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_staff}"
			}}
		}}
		elsif (LDAP-Group == "{guest}") {{
			update reply {{
				&Tunnel-Type := VLAN
				&Tunnel-Medium-Type := IEEE-802
				&Tunnel-Private-Group-Id := "{vlan_guest}"
				&Session-Timeout := {timeout}
			}}
		}}
		else {{
			reject
		}}
	}}
```

Then, on `radius`:

```
systemctl restart freeradius
radtest hugo {hugo} 127.0.0.1 0 testing123
radtest ines {ines} 127.0.0.1 0 testing123
```
""",
        "emma : VLAN du personnel": "emma: staff VLAN",
        "hugo : VLAN des invités et durée de session": "hugo: guest VLAN and session duration",
        "ines (aucun groupe) refusée": "ines (no group) rejected",
        "un mauvais mot de passe LDAP est refusé": "a wrong LDAP password is rejected",
        "Partie 3 — Double authentification (TOTP)": "Part 3 — Two-factor authentication (TOTP)",
        "Mot de passe et code à usage unique": "Password and one-time code",
        """
`remy` travaille à distance : il s'authentifie avec son mot de passe (`{pw}`) **suivi** du code à six
chiffres de son application TOTP (section @@ref:totp@@), dont le secret est `{secret}` (base32).
Calculez un code avec `oathtool --totp -b {secret}`.

Ajoutez `remy` sur `radius` avec son secret TOTP, activez le module `totp` et écrivez la politique :
pour un utilisateur qui a un secret TOTP, les six derniers chiffres du mot de passe reçu sont le code,
le reste est le mot de passe ; les deux doivent être bons. Les autres utilisateurs ne changent pas.
Testez : `radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123` → `Access-Accept`,
le mot de passe seul → `Access-Reject`.
""": """
`remy` works remotely: he authenticates with his password (`{pw}`) **followed by** the six-digit
code of his TOTP application (section @@ref:totp@@), whose secret is `{secret}` (base32).
Compute a code with `oathtool --totp -b {secret}`.

Add `remy` on `radius` with his TOTP secret, enable the `totp` module and write the policy: for a
user who has a TOTP secret, the last six digits of the password received are the code, the rest is
the password; both must be right. The other users do not change.
Test: `radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123` → `Access-Accept`,
the password alone → `Access-Reject`.
""",
        """
**Indice 1.** Le découpage du mot de passe et les attributs que compare le module `totp` sont dans la section
@@ref:totp@@ ; le rôle d'`authorize` et d'`authenticate`, et le format du fichier `users`, dans la
section @@ref:freeradius@@.
""": """
**Hint 1.** The splitting of the password and the attributes that the module `totp` compares are in section
@@ref:totp@@; the roles of `authorize` and `authenticate`, and the format of the file `users`, in
section @@ref:freeradius@@.
""",
        """
**Indice 2.**

- `totp` ne va pas dans `authorize` : au démarrage, FreeRADIUS répond
  `"totp" modules aren't allowed in 'authorize' sections`. Il s'appelle dans `Auth-Type PAP`, après
  `pap`.
- Le découpage se place après `files`, qui lit le secret de `remy`, et avant `pap`, qui compare le
  mot de passe.
- `[pap] = ok` puis `[totp] = reject` en mode debug : le mot de passe est bon, pas le code. Dans ce
  mode, un code accepté une fois est refusé la fois suivante : attendez que `oathtool` en affiche un
  autre.
""": """
**Hint 2.**

- `totp` does not go in `authorize`: when it starts, FreeRADIUS answers
  `"totp" modules aren't allowed in 'authorize' sections`. It is called in `Auth-Type PAP`, after
  `pap`.
- The splitting goes after `files`, which reads the secret of `remy`, and before `pap`, which
  compares the password.
- `[pap] = ok` then `[totp] = reject` in debug mode: the password is right, the code is not. In this
  mode, a code accepted once is refused the next time: wait until `oathtool` shows another one.
""",
        """
**Indice 3.** En tête de `/etc/freeradius/3.0/users` :

```
remy	Cleartext-Password := "{pw}", TOTP-Secret := "{secret}"
```

Dans `/etc/freeradius/3.0/sites-available/default`, juste avant la ligne `pap` d'`authorize` :

```
	if (&control:TOTP-Secret) {{
		if (&User-Password =~ /^(.*)([0-9]{{6}})$/) {{
			update request {{
				&User-Password := "%{{1}}"
				&TOTP-Password := "%{{2}}"
			}}
		}}
		else {{
			reject
		}}
	}}
```

Dans `authenticate`, à la place du bloc `Auth-Type PAP` :

```
	Auth-Type PAP {{
		pap
		if (&control:TOTP-Secret) {{
			totp
		}}
	}}
```

Puis, sur `radius` :

```
ln -s ../mods-available/totp /etc/freeradius/3.0/mods-enabled/totp
systemctl restart freeradius
radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123
```
""": """
**Hint 3.** At the top of `/etc/freeradius/3.0/users`:

```
remy	Cleartext-Password := "{pw}", TOTP-Secret := "{secret}"
```

In `/etc/freeradius/3.0/sites-available/default`, right before the line `pap` of `authorize`:

```
	if (&control:TOTP-Secret) {{
		if (&User-Password =~ /^(.*)([0-9]{{6}})$/) {{
			update request {{
				&User-Password := "%{{1}}"
				&TOTP-Password := "%{{2}}"
			}}
		}}
		else {{
			reject
		}}
	}}
```

In `authenticate`, in place of the block `Auth-Type PAP`:

```
	Auth-Type PAP {{
		pap
		if (&control:TOTP-Secret) {{
			totp
		}}
	}}
```

Then, on `radius`:

```
ln -s ../mods-available/totp /etc/freeradius/3.0/mods-enabled/totp
systemctl restart freeradius
radtest remy "{pw}$(oathtool --totp -b {secret})" 127.0.0.1 0 testing123
```
""",
        "mot de passe + code accepté": "password + code accepted",
        "le mot de passe seul est refusé": "the password alone is rejected",
        "un code d'une autre heure est refusé": "a code from another time is rejected",
        "Le code TOTP": "The TOTP code",
        """
D'après la section @@ref:totp@@ et `oathtool --totp -v -b SECRET` :

- Durée de validité d'un code (pas de temps), en secondes : @@{step:[0-9]+}@@
- Nombre de chiffres d'un code : @@{digits:[0-9]+}@@
""": """
According to section @@ref:totp@@ and `oathtool --totp -v -b SECRET`:

- Validity of a code (time step), in seconds: @@{step:[0-9]+}@@
- Number of digits of a code: @@{digits:[0-9]+}@@
""",
        """
**Indice 1.** La section @@ref:totp@@ dit d'où vient un code ; `man oathtool` décrit `--totp`, `-b` et `-v`. Le
secret de `remy` est dans la question précédente, mais n'importe quel secret en base32 convient.
""": """
**Hint 1.** Section @@ref:totp@@ tells where a code comes from; `man oathtool` describes `--totp`, `-b` and `-v`.
The secret of `remy` is in the previous question, but any base32 secret will do.
""",
        """
**Indice 1.** Pour les champs : ce sont les lignes `Step size (seconds)` et `Digits` de `oathtool --totp -v`.
""": """
**Hint 1.** For the fields: they are the lines `Step size (seconds)` and `Digits` of `oathtool --totp -v`.
""",
        """
**Indice 2.**

- Sans `-v`, `oathtool` n'affiche que le code du moment ; avec `-v`, les paramètres du calcul le
  précèdent.
- Ne prenez pas `Counter` pour une durée : c'est le nombre de pas écoulés depuis 1970. Deux commandes
  lancées pendant le même pas affichent le même code.
""": """
**Hint 2.**

- Without `-v`, `oathtool` only shows the code of the moment; with `-v`, the parameters of the
  computation come before it.
- Do not take `Counter` for a duration: it is the number of steps gone by since 1970. Two commands
  run during the same step show the same code.
""",
        """
**Indice 3.** Sur `radius`, la première commande donne les paramètres, la seconde compte les caractères d'un code :

```
oathtool --totp -v -b {secret}
oathtool --totp -b {secret} | tr -d '\\n' | wc -c
```
""": """
**Hint 3.** On `radius`, the first command gives the parameters, the second one counts the characters of a code:

```
oathtool --totp -v -b {secret}
oathtool --totp -b {secret} | tr -d '\\n' | wc -c
```
""",
        "Partie 4 — Administrer un équipement par RADIUS": "Part 4 — Administering a device through RADIUS",
        "Côté serveur : une politique par équipement": "Server side: a policy per device",
        """
L'équipement `router` ({ip}) est administré en ssh ; ses comptes `netadmin` et `auditor` existent
localement **sans mot de passe** : c'est RADIUS qui les authentifie (section @@ref:device-admin@@).
Sur `radius` :

1. déclarez `router` comme client, secret `{secret}` ;
2. créez `netadmin` (mot de passe `{netadmin}`) et `auditor` (mot de passe `{auditor}`) ;
3. seuls les administrateurs réseau (`netadmin`) peuvent ouvrir une session sur les équipements :
   regroupez les équipements dans un *huntgroup* `{hg}` (d'après l'adresse du NAS) et refusez sur ce
   groupe tout autre utilisateur ; `auditor` reste accepté ailleurs (par exemple depuis `localhost`).
""": """
The device `router` ({ip}) is administered over ssh; its accounts `netadmin` and `auditor` exist
locally **without a password**: RADIUS authenticates them (section @@ref:device-admin@@).
On `radius`:

1. declare `router` as a client, secret `{secret}`;
2. create `netadmin` (password `{netadmin}`) and `auditor` (password `{auditor}`);
3. only the network administrators (`netadmin`) may log in on the devices: group the devices in a
   *huntgroup* `{hg}` (by the address of the NAS) and reject any other user on this group;
   `auditor` is still accepted elsewhere (for example from `localhost`).
""",
        """
**Indice 1.** La fin de la section @@ref:device-admin@@ décrit les *huntgroups* ; l'ordre des entrées de `users` et
le sens de `==`, `:=` et `!~` sont dans la section @@ref:freeradius@@. Le fichier des groupes est
`mods-config/preprocess/huntgroups`, dans `/etc/freeradius/3.0`.
""": """
**Hint 1.** The end of section @@ref:device-admin@@ describes the huntgroups; the order of the entries of `users`
and what `==`, `:=` and `!~` mean are in section @@ref:freeradius@@. The file of the groups is
`mods-config/preprocess/huntgroups`, in `/etc/freeradius/3.0`.
""",
        """
**Indice 2.**

- `auditor` accepté depuis `router` : la règle `DEFAULT` n'est pas la première du fichier, et
  l'entrée d'`auditor` a terminé la recherche avant elle. En mode debug, `Matched entry … at line N`
  nomme l'entrée retenue.
- Sur une ligne de `users`, ce qui se compare s'écrit avec `==` ou `!~` (`Huntgroup-Name`,
  `User-Name`), ce qui se pose avec `:=` (`Auth-Type`).
- Essayez chaque compte de deux endroits : depuis `router` avec son secret, puis depuis `radius` avec
  le client `localhost`. `radtest` met dans `NAS-IP-Address` l'adresse de la machine où il tourne.
""": """
**Hint 2.**

- `auditor` accepted from `router`: the `DEFAULT` rule is not the first one of the file, and the
  entry of `auditor` ended the search before it. In debug mode, `Matched entry … at line N` names the
  entry that was kept.
- On a line of `users`, what is compared is written with `==` or `!~` (`Huntgroup-Name`,
  `User-Name`), what is set with `:=` (`Auth-Type`).
- Try each account from two places: from `router` with its secret, then from `radius` with the client
  `localhost`. `radtest` puts in `NAS-IP-Address` the address of the machine it runs on.
""",
        """
**Indice 3.** Sur `radius`, à la fin de `/etc/freeradius/3.0/clients.conf` :

```
client router {{
	ipaddr = {ip}
	secret = {secret}
	shortname = router
}}
```

À la fin de `/etc/freeradius/3.0/mods-config/preprocess/huntgroups` :

```
{hg}	NAS-IP-Address == {ip}
```

Tout en haut de `/etc/freeradius/3.0/users`, avant les autres entrées :

```
DEFAULT	Huntgroup-Name == "{hg}", User-Name !~ "^(netadmin)$", Auth-Type := Reject

netadmin	Cleartext-Password := "{netadmin}"

auditor	Cleartext-Password := "{auditor}"
```

Puis `systemctl restart freeradius`, et l'essai depuis `router` (accepté, puis refusé) :

```
radtest netadmin {netadmin} radius.corp.lan 0 {secret}
radtest auditor {auditor} radius.corp.lan 0 {secret}
```
""": """
**Hint 3.** On `radius`, at the end of `/etc/freeradius/3.0/clients.conf`:

```
client router {{
	ipaddr = {ip}
	secret = {secret}
	shortname = router
}}
```

At the end of `/etc/freeradius/3.0/mods-config/preprocess/huntgroups`:

```
{hg}	NAS-IP-Address == {ip}
```

At the very top of `/etc/freeradius/3.0/users`, before the other entries:

```
DEFAULT	Huntgroup-Name == "{hg}", User-Name !~ "^(netadmin)$", Auth-Type := Reject

netadmin	Cleartext-Password := "{netadmin}"

auditor	Cleartext-Password := "{auditor}"
```

Then `systemctl restart freeradius`, and the test from `router` (accepted, then refused):

```
radtest netadmin {netadmin} radius.corp.lan 0 {secret}
radtest auditor {auditor} radius.corp.lan 0 {secret}
```
""",
        "netadmin accepté depuis router": "netadmin accepted from router",
        "auditor refusé sur router mais accepté ailleurs": "auditor rejected on router but accepted elsewhere",
        "Côté équipement : pam_radius_auth": "Device side: pam_radius_auth",
        """
Sur `router`, faites vérifier les mots de passe des connexions ssh par `radius` avec le module PAM
`pam_radius_auth` (section @@ref:device-admin@@) : le serveur et le secret dans
`/etc/pam_radius_auth.conf` (lisible par root seul), le module dans la pile `auth` de
`/etc/pam.d/sshd`, **avant** les mots de passe locaux. Le compte local de secours `rescue` (mot de passe
local `{rescue}`) doit continuer à fonctionner, même si `radius` ne répond pas.

Testez depuis une autre machine (`ssh netadmin@router.corp.lan` depuis `srv`, par exemple) : `netadmin`
entre avec son mot de passe RADIUS, `auditor` est refusé, `rescue` entre.
""": """
On `router`, have the passwords of the ssh logins checked by `radius` with the PAM module
`pam_radius_auth` (section @@ref:device-admin@@): the server and the secret in
`/etc/pam_radius_auth.conf` (readable by root only), the module in the `auth` stack of
`/etc/pam.d/sshd`, **before** the local passwords. The local rescue account `rescue` (local password
`{rescue}`) must keep working, even if `radius` does not answer.

Test from another machine (`ssh netadmin@router.corp.lan` from `srv`, for example): `netadmin` gets
in with his RADIUS password, `auditor` is rejected, `rescue` gets in.
""",
        """
**Indice 1.** Le format de `/etc/pam_radius_auth.conf`, la ligne de `/etc/pam.d/sshd` et l'effet de `sufficient`
sont dans la section @@ref:device-admin@@. Le secret est celui de `router` sur `radius` (question
précédente).
""": """
**Hint 1.** The format of `/etc/pam_radius_auth.conf`, the line of `/etc/pam.d/sshd` and the effect of
`sufficient` are in section @@ref:device-admin@@. The secret is the one of `router` on `radius`
(previous question).
""",
        """
**Indice 2.**

- Remplacez tout le contenu de `/etc/pam_radius_auth.conf` : avec les serveurs d'exemple du fichier
  installé, le module s'arrête sur `Failed bind to vrf-blue: No such device`.
- Après un refus, lisez `/var/log/auth.log` sur `router`. `All RADIUS servers failed to respond` : le
  secret n'est pas celui de `clients.conf`, ou `radius` ne répond pas.
- PAM relit ses fichiers à chaque connexion : rien à redémarrer sur `router`.
- Pour `rescue`, arrêtez FreeRADIUS un instant sur `radius` : la connexion prend quelques secondes de
  plus, le délai du module, puis réussit.
""": """
**Hint 2.**

- Replace the whole content of `/etc/pam_radius_auth.conf`: with the example servers of the installed
  file, the module stops on `Failed bind to vrf-blue: No such device`.
- After a refusal, read `/var/log/auth.log` on `router`. `All RADIUS servers failed to respond`: the
  secret is not the one of `clients.conf`, or `radius` does not answer.
- PAM reads its files again at each login: nothing to restart on `router`.
- For `rescue`, stop FreeRADIUS for a moment on `radius`: the login takes a few seconds more, the
  timeout of the module, then succeeds.
""",
        """
**Indice 3.** Sur `router`, tout le contenu de `/etc/pam_radius_auth.conf` :

```
radius.corp.lan	{secret}	3
```

Dans `/etc/pam.d/sshd`, cette ligne juste avant `@include common-auth` :

```
auth	sufficient	pam_radius_auth.so
```

Puis, sur `router` :

```
chmod 600 /etc/pam_radius_auth.conf
```
""": """
**Hint 3.** On `router`, the whole content of `/etc/pam_radius_auth.conf`:

```
radius.corp.lan	{secret}	3
```

In `/etc/pam.d/sshd`, this line right before `@include common-auth`:

```
auth	sufficient	pam_radius_auth.so
```

Then, on `router`:

```
chmod 600 /etc/pam_radius_auth.conf
```
""",
        "connexion ssh de netadmin sur router": "ssh login of netadmin on router",
        "connexion ssh d'auditor refusée": "ssh login of auditor rejected",
        "le compte local de secours fonctionne": "the local rescue account works",
        "Partie 5 — EAP sur FreeRADIUS": "Part 5 — EAP on FreeRADIUS",
        "PEAP et EAP-TLS": "PEAP and EAP-TLS",
        """
Le module `eap` de FreeRADIUS utilise un certificat *snakeoil* et fait confiance à toutes les autorités
du système : rien de bon pour du 802.1X (section @@ref:eap@@). La CA de l'entreprise est dans
`/root/ca` sur `radius` (`ca.crt` et sa clé `ca.key`).

1. Créez pour `radius.corp.lan` une clé et un certificat signé par cette CA (CN et `subjectAltName`
   `DNS:radius.corp.lan`), copiés dans `/etc/freeradius/3.0/certs/` lisibles par `freerad`.
2. Configurez le module `eap` : votre certificat et sa clé, la CA de l'entreprise comme seule autorité
   des certificats clients, la méthode par défaut PEAP.
3. Créez l'utilisateur `carol` (mot de passe `{carol}`) : il s'authentifie en PEAP-MSCHAPv2.
4. Testez avec `eapol_test` sur `radius` (fichiers d'exemple dans la section @@ref:eap@@) : PEAP pour
   `carol`, en vérifiant le certificat du serveur (`ca_cert`, `domain_match="radius.corp.lan"`), et
   EAP-TLS avec un certificat client signé par la CA, que vous fabriquez aussi.
""": """
The `eap` module of FreeRADIUS uses a *snakeoil* certificate and trusts all the authorities of the
system: nothing good for 802.1X (section @@ref:eap@@). The company CA is in `/root/ca` on `radius`
(`ca.crt` and its key `ca.key`).

1. Create for `radius.corp.lan` a key and a certificate signed by this CA (CN and `subjectAltName`
   `DNS:radius.corp.lan`), copied into `/etc/freeradius/3.0/certs/` and readable by `freerad`.
2. Configure the `eap` module: your certificate and its key, the company CA as the only authority
   of the client certificates, PEAP as the default method.
3. Create the user `carol` (password `{carol}`): carol authenticates with PEAP-MSCHAPv2.
4. Test with `eapol_test` on `radius` (example files in section @@ref:eap@@): PEAP for `carol`,
   checking the server certificate (`ca_cert`, `domain_match="radius.corp.lan"`), and EAP-TLS with a
   client certificate signed by the CA, which you make as well.
""",
        """
**Indice 1.** Les réglages du module (`tls-config tls-common`, `default_eap_type`) et les fichiers d'`eapol_test`
sont dans la section @@ref:eap@@ ; le module se règle dans `/etc/freeradius/3.0/mods-available/eap`.
Pour le certificat : `openssl req`, puis `openssl x509 -req` avec la CA.
""": """
**Hint 1.** The settings of the module (`tls-config tls-common`, `default_eap_type`) and the files of
`eapol_test` are in section @@ref:eap@@; the module is set in
`/etc/freeradius/3.0/mods-available/eap`. For the certificate: `openssl req`, then
`openssl x509 -req` with the CA.
""",
        """
**Indice 2.**

- FreeRADIUS ne démarre plus et `freeradius -X` finit par `Instantiation failed for module "eap"` :
  la clé, créée par root en mode 600, n'est pas lisible par `freerad`.
- `default_eap_type` est plusieurs fois dans le fichier : changez le premier, directement dans
  `eap {`. Ceux de `ttls` et de `peap` choisissent la méthode à l'intérieur du tunnel.
- Dans la sortie d'`eapol_test`, `CTRL-EVENT-EAP-TLS-CERT-ERROR` donne la raison d'un refus du
  certificat : `self-signed certificate` (c'est encore l'ancien) ou `Domain mismatch` (le nom).
- `FAILURE` sans cette ligne : le tunnel est établi, c'est l'utilisateur qui est refusé. `carol`
  est-elle dans `users`, et FreeRADIUS redémarré ?
""": """
**Hint 2.**

- FreeRADIUS no longer starts and `freeradius -X` ends with `Instantiation failed for module "eap"`:
  the key, created by root with mode 600, is not readable by `freerad`.
- `default_eap_type` is several times in the file: change the first one, directly in `eap {`. Those
  of `ttls` and `peap` choose the method inside the tunnel.
- In the output of `eapol_test`, `CTRL-EVENT-EAP-TLS-CERT-ERROR` gives the reason why the certificate
  is refused: `self-signed certificate` (it is still the old one) or `Domain mismatch` (the name).
- `FAILURE` without this line: the tunnel is up, the user is the one refused. Is `carol` in `users`,
  and FreeRADIUS restarted?
""",
        """
**Indice 3.** Sur `radius`, le certificat du serveur et celui d'un client :

```
cd /root/ca
openssl req -new -newkey rsa:2048 -nodes -keyout radius.key -subj /CN=radius.corp.lan -out radius.csr
printf 'subjectAltName=DNS:radius.corp.lan\\nextendedKeyUsage=serverAuth\\n' > server.ext
openssl x509 -req -in radius.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile server.ext -out radius.crt
openssl req -new -newkey rsa:2048 -nodes -keyout client.key -subj /CN=client.corp.lan -out client.csr
printf 'extendedKeyUsage=clientAuth\\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile client.ext -out client.crt
cp radius.crt radius.key ca.crt /etc/freeradius/3.0/certs/
chown freerad:freerad /etc/freeradius/3.0/certs/radius.key
```

Dans `/etc/freeradius/3.0/mods-available/eap`, ces lignes à la place de celles du même nom :

```
eap {{
	default_eap_type = peap
	tls-config tls-common {{
		private_key_file = ${{certdir}}/radius.key
		certificate_file = ${{certdir}}/radius.crt
		ca_file = ${{certdir}}/ca.crt
	}}
}}
```

En tête de `/etc/freeradius/3.0/users`, puis `systemctl restart freeradius` :

```
carol	Cleartext-Password := "{carol}"
```

Pour les essais, `/root/peap.conf` est celui de la section @@ref:eap@@, avec le mot de passe de
`carol` ; `/root/tls.conf` :

```
network={{
	key_mgmt=IEEE8021X
	eap=TLS
	identity="client.corp.lan"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	client_cert="/root/ca/client.crt"
	private_key="/root/ca/client.key"
}}
```

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | tail -n 1
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | tail -n 1
```
""": """
**Hint 3.** On `radius`, the certificate of the server and the one of a client:

```
cd /root/ca
openssl req -new -newkey rsa:2048 -nodes -keyout radius.key -subj /CN=radius.corp.lan -out radius.csr
printf 'subjectAltName=DNS:radius.corp.lan\\nextendedKeyUsage=serverAuth\\n' > server.ext
openssl x509 -req -in radius.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile server.ext -out radius.crt
openssl req -new -newkey rsa:2048 -nodes -keyout client.key -subj /CN=client.corp.lan -out client.csr
printf 'extendedKeyUsage=clientAuth\\n' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile client.ext -out client.crt
cp radius.crt radius.key ca.crt /etc/freeradius/3.0/certs/
chown freerad:freerad /etc/freeradius/3.0/certs/radius.key
```

In `/etc/freeradius/3.0/mods-available/eap`, these lines in place of those of the same name:

```
eap {{
	default_eap_type = peap
	tls-config tls-common {{
		private_key_file = ${{certdir}}/radius.key
		certificate_file = ${{certdir}}/radius.crt
		ca_file = ${{certdir}}/ca.crt
	}}
}}
```

At the top of `/etc/freeradius/3.0/users`, then `systemctl restart freeradius`:

```
carol	Cleartext-Password := "{carol}"
```

For the tests, `/root/peap.conf` is the one of section @@ref:eap@@, with the password of `carol`;
`/root/tls.conf`:

```
network={{
	key_mgmt=IEEE8021X
	eap=TLS
	identity="client.corp.lan"
	ca_cert="/root/ca/ca.crt"
	domain_match="radius.corp.lan"
	client_cert="/root/ca/client.crt"
	private_key="/root/ca/client.key"
}}
```

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | tail -n 1
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | tail -n 1
```
""",
        "PEAP-MSCHAPv2 de carol, certificat du serveur vérifié": "PEAP-MSCHAPv2 of carol, server certificate checked",
        "PEAP avec un mauvais mot de passe refusé": "PEAP with a wrong password rejected",
        "EAP-TLS avec un certificat client de la CA": "EAP-TLS with a client certificate of the CA",
        "EAP-TLS avec le certificat d'une autre CA refusé": "EAP-TLS with the certificate of another CA rejected",
        "Les méthodes EAP": "The EAP methods",
        """
D'après la section @@ref:eap@@ et la sortie de `eapol_test` (lignes `CTRL-EVENT-EAP-PROPOSED-METHOD`) :

- Numéro du type EAP de PEAP : @@{peap:[0-9]+}@@
- Numéro du type EAP de EAP-TLS : @@{tls:[0-9]+}@@
- Méthode utilisée à l'intérieur du tunnel PEAP de `carol` : @@{inner:>PAP|CHAP|MSCHAPv2|GTC}@@
""": """
According to section @@ref:eap@@ and the output of `eapol_test` (lines `CTRL-EVENT-EAP-PROPOSED-METHOD`):

- EAP type number of PEAP: @@{peap:[0-9]+}@@
- EAP type number of EAP-TLS: @@{tls:[0-9]+}@@
- Method used inside the PEAP tunnel of `carol`: @@{inner:>PAP|CHAP|MSCHAPv2|GTC}@@
""",
        """
**Indice 1.** Le tableau des méthodes de la section @@ref:eap@@ donne leur numéro et leur principe ; les fichiers
`peap.conf` et `tls.conf` sont ceux de la question précédente.
""": """
**Hint 1.** The table of the methods in section @@ref:eap@@ gives their number and how they work; the files
`peap.conf` and `tls.conf` are those of the previous question.
""",
        """
**Indice 1.** Pour les champs : un numéro est ce qui suit `method=` dans la ligne sans `-> NAK` de chaque essai ;
la méthode du tunnel est nommée au début de la ligne qui se termine par `Authentication succeeded`.
""": """
**Hint 1.** For the fields: a number is what follows `method=` in the line without `-> NAK` of each test; the
method of the tunnel is named at the beginning of the line that ends with `Authentication succeeded`.
""",
        """
**Indice 2.**

- `eapol_test` écrit des centaines de lignes : filtrez avec `grep`, ou redirigez la sortie dans un
  fichier.
- Faites les deux essais, un par fichier. Avec `tls.conf`, deux méthodes sont proposées : celle qui
  finit par `-> NAK` est refusée par le client, l'autre est la bonne.
- Le tunnel a sa propre méthode, choisie après la vérification du certificat : cherchez-la dans les
  lignes qui suivent `TLS done, proceed to Phase 2`.
""": """
**Hint 2.**

- `eapol_test` writes hundreds of lines: filter them with `grep`, or send the output to a file.
- Make both tests, one per file. With `tls.conf`, two methods are proposed: the one that ends with
  `-> NAK` is refused by the client, the other one is the right one.
- The tunnel has a method of its own, chosen after the certificate is verified: look for it in the
  lines after `TLS done, proceed to Phase 2`.
""",
        """
**Indice 3.** Sur `radius`, la méthode retenue dans chaque essai, puis celle du tunnel :

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep 'Authentication succeeded'
```
""": """
**Hint 3.** On `radius`, the method kept in each test, then the one of the tunnel:

```
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/tls.conf -a 127.0.0.1 -s testing123 | grep PROPOSED-METHOD
eapol_test -c /root/peap.conf -a 127.0.0.1 -s testing123 | grep 'Authentication succeeded'
```
""",
        "Partie 6 — 802.1X sur le switch": "Part 6 — 802.1X on the switch",
        "L'authentificateur : hostapd sur sw": "The authenticator: hostapd on sw",
        """
`sw` est un switch Linux : le pont `br0` relie `eth0` (vers le réseau) et les ports d'accès `eth1`
(`pc1`), `eth2` (`pc2`) et `eth3` (`pc3`). Pour l'instant tout passe. Faites-en un switch 802.1X
(section @@ref:dot1x@@), avec le serveur RADIUS de l'entreprise `nac` ({nac}, secret `{secret}`, déjà
prêt : il connaît `sw` et les comptes des postes) :

1. un `hostapd` par port d'accès (`/etc/hostapd/eth1.conf` … pour `systemctl start hostapd@eth1` …),
   pilote `wired`, 802.1X, authentification **et comptabilité** vers `nac`, NAS `sw`, et
   `ctrl_interface=/var/run/hostapd` (l'évaluation interroge `hostapd_cli`) ;
2. le contrôle des ports : une table nftables de la famille `bridge` ne laisse passer, depuis un port
   d'accès, que les trames des adresses MAC autorisées (un *set*), EAPOL compris vers `sw` lui-même ;
3. un script lancé par `hostapd_cli -a` sur chaque port ajoute l'adresse au *set* quand un poste est
   authentifié (`AP-STA-CONNECTED`) et l'enlève quand il ne l'est plus (`AP-STA-DISCONNECTED`) ;
   un poste authentifié avant que `hostapd_cli` ne soit lancé doit aussi être ajouté.

`pc3` n'a pas de supplicant : il doit rester sans accès au réseau.
""": """
`sw` is a Linux switch: the bridge `br0` links `eth0` (towards the network) and the access ports
`eth1` (`pc1`), `eth2` (`pc2`) and `eth3` (`pc3`). For now everything goes through. Turn it into an
802.1X switch (section @@ref:dot1x@@), with the company RADIUS server `nac` ({nac}, secret
`{secret}`, already set up: it knows `sw` and the accounts of the hosts):

1. one `hostapd` per access port (`/etc/hostapd/eth1.conf` … for `systemctl start hostapd@eth1` …),
   driver `wired`, 802.1X, authentication **and accounting** towards `nac`, NAS `sw`, and
   `ctrl_interface=/var/run/hostapd` (the evaluation queries `hostapd_cli`);
2. the port control: an nftables table of the `bridge` family only lets through, from an access
   port, the frames of the authorised MAC addresses (a *set*), EAPOL included towards `sw` itself;
3. a script run by `hostapd_cli -a` on each port adds the address to the *set* when a host is
   authenticated (`AP-STA-CONNECTED`) and removes it when it no longer is (`AP-STA-DISCONNECTED`);
   a host authenticated before `hostapd_cli` was started must be added as well.

`pc3` has no supplicant: it must stay without access to the network.
""",
        """
**Indice 1.** Tout est dans la section @@ref:dot1x@@ (« Un switch Linux authentificateur : hostapd ») : le fichier
d'un port, la table nftables, les arguments que `hostapd_cli -a` donne au script et ce que montre
`all_sta`.
""": """
**Hint 1.** Everything is in section @@ref:dot1x@@ ("A Linux switch as authenticator: hostapd"): the file of a
port, the nftables table, the arguments that `hostapd_cli -a` gives to the script and what `all_sta`
shows.
""",
        """
**Indice 2.**

- Le script doit être exécutable, et donné à `-a` par son chemin complet : sinon rien ne s'affiche,
  et le *set* reste vide.
- `hostapd_cli` s'arrête quand son `hostapd` redémarre : relancez-le ensuite pour ce port
  (`pgrep -a hostapd_cli` montre ceux qui tournent). Lancé avant hostapd, il répond
  `Failed to connect to hostapd`.
- Dans la chaîne `input`, l'exception pour EAPOL est indispensable : sans elle, hostapd ne voit aucun
  poste et `all_sta` reste vide.
- Vérifiez en deux temps, quand un supplicant tourne : `hostapd_cli -i eth1 all_sta` (hostapd
  autorise le poste), puis `nft list set bridge …` (le script a ajouté l'adresse).
""": """
**Hint 2.**

- The script must be executable, and given to `-a` with its full path: otherwise nothing is
  displayed, and the set stays empty.
- `hostapd_cli` stops when its `hostapd` restarts: start it again afterwards for that port
  (`pgrep -a hostapd_cli` shows those that run). Started before hostapd, it answers
  `Failed to connect to hostapd`.
- In the `input` chain, the exception for EAPOL is essential: without it, hostapd sees no station and
  `all_sta` stays empty.
- Check in two steps, once a supplicant runs: `hostapd_cli -i eth1 all_sta` (hostapd authorises the
  station), then `nft list set bridge …` (the script added the address).
""",
        """
**Indice 3.** Sur `sw`, `/etc/hostapd/eth1.conf` (sans numéro de port, hostapd prend ceux de RADIUS) :

```
{conf}
```

`/etc/nftables-dot1x.nft` :

```
{nft}
```

`{path}`, avec un mode `SYNC` pour les postes déjà autorisés :

```
{script}
```

Puis les deux autres ports, et le lancement dans cet ordre :

```
for i in 2 3; do sed "s/^interface=.*/interface=eth$i/" /etc/hostapd/eth1.conf > /etc/hostapd/eth$i.conf; done
chmod 755 {path}
nft -f /etc/nftables-dot1x.nft
systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3
for i in 1 2 3; do
  hostapd_cli -B -p /var/run/hostapd -i eth$i -a {path}
  {path} eth$i SYNC
done
```
""": """
**Hint 3.** On `sw`, `/etc/hostapd/eth1.conf` (without a port number, hostapd takes those of RADIUS):

```
{conf}
```

`/etc/nftables-dot1x.nft`:

```
{nft}
```

`{path}`, with a `SYNC` mode for the stations already authorised:

```
{script}
```

Then the two other ports, and the start in this order:

```
for i in 2 3; do sed "s/^interface=.*/interface=eth$i/" /etc/hostapd/eth1.conf > /etc/hostapd/eth$i.conf; done
chmod 755 {path}
nft -f /etc/nftables-dot1x.nft
systemctl start hostapd@eth1 hostapd@eth2 hostapd@eth3
for i in 1 2 3; do
  hostapd_cli -B -p /var/run/hostapd -i eth$i -a {path}
  {path} eth$i SYNC
done
```
""",
        "Les supplicants : pc1 et pc2": "The supplicants: pc1 and pc2",
        """
Configurez `wpa_supplicant` en mode filaire (`/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf` pour
`systemctl start wpa_supplicant-wired@eth0`, avec `ctrl_interface=/var/run/wpa_supplicant`) :

- `pc1` : PEAP-MSCHAPv2 avec le compte `{user}` (mot de passe `{pw}`), en vérifiant le certificat de
  `nac` (la CA de l'entreprise est dans `{ca}`, le nom attendu `nac.corp.lan`) ;
- `pc2` : EAP-TLS avec son certificat `{cert}` et sa clé `{key}` ; `nac` exige que l'identité annoncée
  soit le CN du certificat, `{identity}`.

`wpa_cli -i eth0 status` doit montrer `suppPortStatus=Authorized`, et `pc1` / `pc2` joindre `radius`.
Après une déconnexion (`wpa_cli -i eth0 logoff`), le port doit se refermer, et se rouvrir après
`wpa_cli -i eth0 logon`. `nac` doit avoir reçu de `sw` un enregistrement de comptabilité `Start`.
Démarrez les supplicants **après** hostapd (sinon `wpa_cli -i eth0 logon` relance l'authentification).
""": """
Configure `wpa_supplicant` in wired mode (`/etc/wpa_supplicant/wpa_supplicant-wired-eth0.conf` for
`systemctl start wpa_supplicant-wired@eth0`, with `ctrl_interface=/var/run/wpa_supplicant`):

- `pc1`: PEAP-MSCHAPv2 with the account `{user}` (password `{pw}`), checking the certificate of
  `nac` (the company CA is in `{ca}`, the expected name is `nac.corp.lan`);
- `pc2`: EAP-TLS with its certificate `{cert}` and its key `{key}`; `nac` requires the announced
  identity to be the CN of the certificate, `{identity}`.

`wpa_cli -i eth0 status` must show `suppPortStatus=Authorized`, and `pc1` / `pc2` must reach `radius`.
After a disconnection (`wpa_cli -i eth0 logoff`), the port must close again, and reopen after
`wpa_cli -i eth0 logon`. `nac` must have received from `sw` an accounting `Start` record.
Start the supplicants **after** hostapd (otherwise `wpa_cli -i eth0 logon` restarts the authentication).
""",
        """
**Indice 1.** Le fichier de `wpa_supplicant` et les commandes de `wpa_cli` sont dans la section @@ref:dot1x@@ (« Le
supplicant : wpa_supplicant »), qui dit aussi quelles lignes changent pour EAP-TLS.
""": """
**Hint 1.** The file of `wpa_supplicant` and the commands of `wpa_cli` are in section @@ref:dot1x@@ ("The
supplicant: wpa_supplicant"), which also tells which lines change for EAP-TLS.
""",
        """
**Indice 2.**

- `EAP state=FAILURE` : lisez `journalctl -u wpa_supplicant-wired@eth0`. Un échec du certificat de
  `nac` y apparaît (`certificate verify failed`) ; pour `pc2`, si tout semble bon, vérifiez
  l'`identity`.
- `suppPortStatus=Authorized` mais aucun `ping` ne passe : l'adresse n'est pas dans le *set* de `sw`.
  C'est le script ou `hostapd_cli` qu'il faut revoir, pas le poste.
- `Supplicant PAE state` reste à `AUTHENTICATING` : `nac` ne répond pas à `sw`, vérifiez le secret
  des fichiers de hostapd. À `CONNECTING` : hostapd ne voit pas le poste, regardez la chaîne `input`.
- Attendez cinq secondes entre `logoff` et `logon` : trop rapprochés, le port ne se rouvre qu'une
  demi-minute plus tard.
""": """
**Hint 2.**

- `EAP state=FAILURE`: read `journalctl -u wpa_supplicant-wired@eth0`. A failure of the certificate
  of `nac` shows there (`certificate verify failed`); for `pc2`, if all seems right, check the
  `identity`.
- `suppPortStatus=Authorized` but no `ping` passes: the address is not in the set of `sw`. The script
  or `hostapd_cli` is what to look at again, not the station.
- `Supplicant PAE state` stays at `AUTHENTICATING`: `nac` does not answer `sw`, check the secret of
  the hostapd files. At `CONNECTING`: hostapd does not see the station, look at the `input` chain.
- Wait five seconds between `logoff` and `logon`: too close together, the port only reopens half a
  minute later.
""",
        """
**Indice 3.** Sur `pc1`, `{conf}` :

```
{pc1}
```

Sur `pc2`, le même fichier :

```
{pc2}
```

Puis, sur chacun des deux, hostapd tournant déjà sur `sw` :

```
systemctl restart wpa_supplicant-wired@eth0
sleep 3
wpa_cli -i eth0 status | grep suppPortStatus
ping -c 1 radius.corp.lan
```
""": """
**Hint 3.** On `pc1`, `{conf}`:

```
{pc1}
```

On `pc2`, the same file:

```
{pc2}
```

Then, on each of the two, with hostapd already running on `sw`:

```
systemctl restart wpa_supplicant-wired@eth0
sleep 3
wpa_cli -i eth0 status | grep suppPortStatus
ping -c 1 radius.corp.lan
```
""",
        "pc1 authentifié en PEAP, port autorisé": "pc1 authenticated with PEAP, port authorised",
        "pc2 authentifié en EAP-TLS, port autorisé": "pc2 authenticated with EAP-TLS, port authorised",
        "pc1 joignable": "pc1 reachable",
        "pc2 joignable": "pc2 reachable",
        "pc3 (sans 802.1X) n'a pas accès au réseau": "pc3 (without 802.1X) has no access to the network",
        "le port de pc1 se ferme après logoff": "the port of pc1 closes after logoff",
        "le port de pc1 se rouvre après logon": "the port of pc1 reopens after logon",
        "comptabilité : Start de pc1 reçu par nac": "accounting: Start of pc1 received by nac",
        "Observer EAPOL": "Observing EAPOL",
        """
`pc1` étant authentifié, capturez sur `sw`, sur son port (`tcpdump -i eth1 -e -n -vv ether proto 0x888e`),
pendant que vous relancez son supplicant (`systemctl restart wpa_supplicant-wired@eth0` ; section
@@ref:dot1x@@).

- EtherType des trames EAPOL (en hexadécimal) : @@{ethertype:.+}@@
- Adresse MAC de destination des trames envoyées par `pc1` : @@{dst_mac:.+}@@
- Première trame envoyée par `pc1` après ce redémarrage, pour lancer l'authentification : @@{first:>EAPOL-Start>>>start|EAP-Response/Identity>>>identity|EAPOL-Logoff>>>logoff|EAP-Success>>>success}@@
""": """
`pc1` being authenticated, capture on `sw`, on its port (`tcpdump -i eth1 -e -n -vv ether proto 0x888e`),
while you restart its supplicant (`systemctl restart wpa_supplicant-wired@eth0`; section @@ref:dot1x@@).

- EtherType of the EAPOL frames (in hexadecimal): @@{ethertype:.+}@@
- Destination MAC address of the frames sent by `pc1`: @@{dst_mac:.+}@@
- First frame sent by `pc1` after this restart, to start the authentication: @@{first:>EAPOL-Start>>>start|EAP-Response/Identity>>>identity|EAPOL-Logoff>>>logoff|EAP-Success>>>success}@@
""",
        """
**Indice 1.** Le déroulement d'une authentification, trame par trame, est au début de la section @@ref:dot1x@@ ;
`man tcpdump` décrit `-e` et `-Q`.
""": """
**Hint 1.** The course of an authentication, frame by frame, is at the beginning of section @@ref:dot1x@@;
`man tcpdump` describes `-e` and `-Q`.
""",
        """
**Indice 1.** Pour les champs : l'EtherType est le nombre entre parenthèses après `ethertype` ; l'adresse de
destination est celle qui suit le `>` dans les trames de `pc1`, la même pour toutes ; la première
trame est le nom écrit en fin de ligne sur la première trame de `pc1` après son redémarrage.
""": """
**Hint 1.** For the fields: the EtherType is the number in parentheses after `ethertype`; the destination address
is the one after the `>` in the frames of `pc1`, the same for all of them; the first frame is the
name written at the end of the line of the first frame of `pc1` after its restart.
""",
        """
**Indice 2.**

- Dans une capture sur `eth1`, les trames de `pc1` et celles du switch se mêlent : repérez l'adresse
  MAC de `pc1` (`ip link` sur `pc1`), avant le `>`, ou ne gardez que les trames reçues avec `-Q in`.
- Avant de relancer le supplicant, vérifiez que `pc1` est authentifié (`wpa_cli -i eth0 status`) : juste
  après un `logoff`, le switch peut ne répondre qu'une demi-minute plus tard.
- La capture est vide : `tcpdump` doit tourner avant le redémarrage, et l'échange ne commence que deux
  secondes environ après lui. Il ne dure ensuite qu'un instant.
""": """
**Hint 2.**

- In a capture on `eth1`, the frames of `pc1` and those of the switch are mixed: look for the MAC
  address of `pc1` (`ip link` on `pc1`), before the `>`, or only keep the frames received, with
  `-Q in`.
- Before you restart the supplicant, check that `pc1` is authenticated (`wpa_cli -i eth0 status`): just
  after a `logoff`, the switch may only answer half a minute later.
- The capture is empty: `tcpdump` must be running before the restart, and the exchange only starts about
  two seconds after it. It then takes an instant.
""",
        """
**Indice 3.** Sur `sw`, seulement les trames reçues, donc envoyées par `pc1` :

```
tcpdump -Q in -i eth1 -e -n -vv ether proto 0x888e
```

Sur `pc1`, pendant la capture, un échange complet depuis le début :

```
systemctl restart wpa_supplicant-wired@eth0
```

Chaque trame commence par une ligne : l'heure, l'adresse source, `>`, la destination, `ethertype`,
puis le nom de la trame.
""": """
**Hint 3.** On `sw`, only the frames received, so sent by `pc1`:

```
tcpdump -Q in -i eth1 -e -n -vv ether proto 0x888e
```

On `pc1`, during the capture, a whole exchange from its beginning:

```
systemctl restart wpa_supplicant-wired@eth0
```

Each frame begins with one line: the time, the source address, `>`, the destination, `ethertype`,
then the name of the frame.
""",
        "Partie 7 — Administrer le royaume Kerberos": "Part 7 — Administering the Kerberos realm",
        "Comptes, politique et droits": "Accounts, policy and rights",
        """
Le royaume `{realm}` existe sur `kdc` (`krb5kdc` et `kadmind` tournent ; section @@ref:mit@@) avec
l'administrateur `admin/admin` et les comptes `dev1`, `dev2` et `leaver`. Sur `kdc`, avec
`kadmin.local` :

1. une politique de mots de passe `{policy}` : au moins {length} caractères de {classes} classes
   différentes ;
2. les nouveaux comptes `nina` (mot de passe `{nina}`) et `omar` (`{omar}`), soumis à cette politique ;
3. `leaver` a quitté l'entreprise : interdisez-lui tout ticket, sans supprimer son compte ;
4. le compte `{helpdesk}` (mot de passe `{hd}`) peut changer le mot de passe et consulter les comptes des
   utilisateurs (`*@{realm}`, un seul composant), rien d'autre, et aucun droit sur les administrateurs
   (`*/admin`) : `kadm5.acl`, puis `systemctl restart krb5-admin-server`.

Testez depuis `kdc` : `kinit nina`, `klist`, `kinit leaver`, `kadmin -p {helpdesk} -q "cpw dev1"`…
""": """
The realm `{realm}` exists on `kdc` (`krb5kdc` and `kadmind` are running; section @@ref:mit@@) with
the administrator `admin/admin` and the accounts `dev1`, `dev2` and `leaver`. On `kdc`, with
`kadmin.local`:

1. a password policy `{policy}`: at least {length} characters from {classes} different
   classes;
2. the new accounts `nina` (password `{nina}`) and `omar` (`{omar}`), subject to this policy;
3. `leaver` has left the company: forbid this account any ticket, without deleting it;
4. the account `{helpdesk}` (password `{hd}`) can change the password of the user accounts and
   inquire about them (`*@{realm}`, a single component), nothing else, and has no right on the
   administrators (`*/admin`): `kadm5.acl`, then `systemctl restart krb5-admin-server`.

Test from `kdc`: `kinit nina`, `klist`, `kinit leaver`, `kadmin -p {helpdesk} -q "cpw dev1"`…
""",
        """
**Indice 1.** Les commandes de `kadmin.local` (politique, comptes, interdiction des tickets) et les lettres de
droits de `kadm5.acl` sont dans la section @@ref:mit@@. Les fichiers du KDC sont dans `/etc/krb5kdc`.
""": """
**Hint 1.** The commands of `kadmin.local` (policy, accounts, forbidding the tickets) and the letters of the
rights of `kadm5.acl` are in section @@ref:mit@@. The files of the KDC are in `/etc/krb5kdc`.
""",
        """
**Indice 2.**

- Créez la politique avant les comptes : `addprinc -policy` accepte un nom de politique inconnu, avec
  un simple avertissement (`policy "staff" does not exist`). `kadmin.local -q "getprinc nina"`
  montre la politique du compte.
- `leaver` : `kinit` doit répondre `Client's credentials have been revoked`, et `getprinc leaver`
  montrer `DISALLOW_ALL_TIX`.
- `Operation requires … privilege` pour un droit que vous venez de donner : `kadmind` n'a pas relu
  `kadm5.acl`, redémarrez-le. `Communication failure with server` juste après ce redémarrage :
  attendez deux secondes, il n'écoute pas encore.
- Donnez une cible à la ligne de `helpdesk` (troisième colonne) : essayez aussi ce qui doit lui être
  refusé, `getprinc admin/admin` et `addprinc`.
""": """
**Hint 2.**

- Create the policy before the accounts: `addprinc -policy` accepts an unknown policy name, with a
  mere warning (`policy "staff" does not exist`). `kadmin.local -q "getprinc nina"`
  shows the policy of the account.
- `leaver`: `kinit` must answer `Client's credentials have been revoked`, and `getprinc leaver` show
  `DISALLOW_ALL_TIX`.
- `Operation requires … privilege` for a right you have just given: `kadmind` has not read
  `kadm5.acl` again, restart it. `Communication failure with server` right after this restart: wait
  two seconds, it does not listen yet.
- Give a target to the line of `helpdesk` (third column): also try what it must be refused,
  `getprinc admin/admin` and `addprinc`.
""",
        """
**Indice 3.** Sur `kdc` :

```
kadmin.local -q "addpol -minlength {length} -minclasses {classes} {policy}"
kadmin.local -q "addprinc -policy {policy} -pw {nina} nina"
kadmin.local -q "addprinc -policy {policy} -pw {omar} omar"
kadmin.local -q "modprinc -allow_tix leaver"
kadmin.local -q "addprinc -pw {hd} {helpdesk}"
echo "{helpdesk}@{realm} ci *@{realm}" >> /etc/krb5kdc/kadm5.acl
systemctl restart krb5-admin-server
sleep 2
kadmin -p {helpdesk} -w {hd} -q "getprinc nina"
kadmin -p {helpdesk} -w {hd} -q "getprinc admin/admin"
```

L'avant-dernière commande décrit le compte, la dernière est refusée. `helpdesk` n'a pas de droit sur
les politiques : il lit `staff [does not exist]`, même quand la politique existe.
""": """
**Hint 3.** On `kdc`:

```
kadmin.local -q "addpol -minlength {length} -minclasses {classes} {policy}"
kadmin.local -q "addprinc -policy {policy} -pw {nina} nina"
kadmin.local -q "addprinc -policy {policy} -pw {omar} omar"
kadmin.local -q "modprinc -allow_tix leaver"
kadmin.local -q "addprinc -pw {hd} {helpdesk}"
echo "{helpdesk}@{realm} ci *@{realm}" >> /etc/krb5kdc/kadm5.acl
systemctl restart krb5-admin-server
sleep 2
kadmin -p {helpdesk} -w {hd} -q "getprinc nina"
kadmin -p {helpdesk} -w {hd} -q "getprinc admin/admin"
```

The last but one command describes the account, the last one is refused. `helpdesk` has no right on
the policies: it reads `staff [does not exist]`, even when the policy exists.
""",
        "kinit de nina et d'omar": "kinit of nina and omar",
        "politique staff définie": "staff policy defined",
        "politique staff appliquée à nina et omar": "staff policy applied to nina and omar",
        "leaver ne reçoit plus de ticket": "leaver no longer gets a ticket",
        "helpdesk change un mot de passe": "helpdesk changes a password",
        "helpdesk ne crée pas de compte et ne lit pas admin/admin": "helpdesk does not create an account and does not read admin/admin",
        "Les tickets": "The tickets",
        """
Sur `kdc`, après `kinit dev1`, lisez `klist -e` ; capturez une demande de ticket
(`tcpdump -i eth0 -n port 88` sur `kdc` pendant un `kinit` lancé depuis `srv` ou `ws` une fois leur
`krb5.conf` écrit, section @@ref:kerberos@@).

- Principal de service du premier ticket obtenu (le TGT) : @@{tgt:.+}@@
- Type de chiffrement (*etype*) de ce ticket : @@{enctype:.+}@@
- Port du KDC : @@{port:[0-9]+}@@
""": """
On `kdc`, after `kinit dev1`, read `klist -e`; capture a ticket request
(`tcpdump -i eth0 -n port 88` on `kdc` during a `kinit` run from `srv` or `ws` once their
`krb5.conf` is written, section @@ref:kerberos@@).

- Service principal of the first ticket obtained (the TGT): @@{tgt:.+}@@
- Encryption type (*etype*) of this ticket: @@{enctype:.+}@@
- Port of the KDC: @@{port:[0-9]+}@@
""",
        """
**Indice 1.** Les échanges et ce que contient un ticket sont dans la section @@ref:kerberos@@ ; `kinit` et les
options de `klist`, dans la section @@ref:mit@@.
""": """
**Hint 1.** The exchanges and what a ticket contains are in section @@ref:kerberos@@; `kinit` and the options of
`klist` are in section @@ref:mit@@.
""",
        """
**Indice 1.** Pour les champs : le principal est la colonne `Service principal` de `klist` ; l'*etype*, la seconde
valeur de la ligne `Etype (skey, tkt)` de `klist -e` ; le port, le nombre qui suit l'adresse du KDC
dans la capture.
""": """
**Hint 1.** For the fields: the principal is the column `Service principal` of `klist`; the etype, the second
value of the line `Etype (skey, tkt)` of `klist -e`; the port, the number after the address of the
KDC in the capture.
""",
        """
**Indice 2.**

- Le type de chiffrement n'est affiché qu'avec l'option `-e`.
- Un `kinit` lancé sur `kdc` même ne passe pas par `eth0` mais par `lo` : capturez sur `lo`, et vous
  n'avez besoin d'aucune autre machine.
- `klist` montre un ticket par service demandé : juste après `kinit`, il n'y en a qu'un, celui que la
  question décrit.
""": """
**Hint 2.**

- The encryption type is only shown with the option `-e`.
- A `kinit` run on `kdc` itself does not pass through `eth0` but through `lo`: capture on `lo`, and
  you need no other machine.
- `klist` shows one ticket per service asked: right after `kinit` there is only one, the one the
  question describes.
""",
        """
**Indice 3.** Sur `kdc`, dans un premier terminal :

```
tcpdump -i lo -n port 88
```

Dans un second (`kinit` demande le mot de passe de `dev1`) :

```
kinit dev1
klist -e
```

La ligne d'un ticket donne ses dates, puis son service. La ligne `Etype (skey, tkt)` donne deux
types : celui de la clé de session, puis celui du ticket.
""": """
**Hint 3.** On `kdc`, in a first terminal:

```
tcpdump -i lo -n port 88
```

In a second one (`kinit` asks for the password of `dev1`):

```
kinit dev1
klist -e
```

The line of a ticket gives its dates, then its service. The line `Etype (skey, tkt)` gives two types:
the one of the session key, then the one of the ticket.
""",
        "Partie 8 — Des services kerberisés": "Part 8 — Kerberized services",
        "ssh sans mot de passe": "ssh without a password",
        """
Sur `srv` (où `dev1` et `dev2` existent sans mot de passe local ; section @@ref:gssapi@@) :

1. écrivez `/etc/krb5.conf` (royaume `{realm}`, KDC et serveur d'administration `kdc.corp.lan`, pas de
   DNS : `rdns = false`, `dns_canonicalize_hostname = false`) ;
2. créez le principal `host/srv.corp.lan` et mettez sa clé dans `/etc/krb5.keytab`, avec `kadmin`
   depuis `srv` (administrateur `admin/admin`, mot de passe `{kadmin}`) ;
3. autorisez l'authentification GSSAPI dans `sshd` (attention : le nom de la machine est `srv`, la clé
   celle de `srv.corp.lan`).

Test, depuis `kdc` : `kinit dev2` puis `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` entre sans
mot de passe.
""": """
On `srv` (where `dev1` and `dev2` exist without a local password; section @@ref:gssapi@@):

1. write `/etc/krb5.conf` (realm `{realm}`, KDC and administration server `kdc.corp.lan`, no
   DNS: `rdns = false`, `dns_canonicalize_hostname = false`);
2. create the principal `host/srv.corp.lan` and put its key in `/etc/krb5.keytab`, with `kadmin`
   from `srv` (administrator `admin/admin`, password `{kadmin}`);
3. allow GSSAPI authentication in `sshd` (beware: the name of the machine is `srv`, the key is the
   one of `srv.corp.lan`).

Test, from `kdc`: `kinit dev2` then `ssh -o GSSAPIAuthentication=yes dev2@srv.corp.lan` gets in
without a password.
""",
        """
**Indice 1.** Ce qu'il faut à un service, les options de `sshd` et celles du client sont dans la section
@@ref:gssapi@@ ; le contenu de `krb5.conf`, `kadmin` et `ktadd`, dans la section @@ref:mit@@.
""": """
**Hint 1.** What a service needs, the options of `sshd` and those of the client are in section @@ref:gssapi@@;
the content of `krb5.conf`, `kadmin` and `ktadd` are in section @@ref:mit@@.
""",
        """
**Indice 2.**

- Le refus de `ssh` dit d'abord où chercher : si `gssapi-with-mic` n'est pas dans la liste entre
  parenthèses de `Permission denied`, `sshd` n'a pas l'option, ou n'a pas été redémarré.
- S'il y est et que `klist` montre un ticket `host/srv.corp.lan`, la clé n'est pas acceptée : c'est
  la vérification stricte du nom, `GSSAPIStrictAcceptorCheck`.
- `Server host/srv@CORP.LAN not found in Kerberos database` (`ssh -v`) : appelez la machine par son
  nom complet, `srv.corp.lan`.
- Chaque `ktadd` renouvelle la clé : les tickets d'avant sont refusés. Refaites `kinit dev2`.
""": """
**Hint 2.**

- The refusal of `ssh` first tells where to look: if `gssapi-with-mic` is not in the list in
  parentheses of `Permission denied`, `sshd` does not have the option, or was not restarted.
- If it is there and `klist` shows a ticket `host/srv.corp.lan`, the key is not accepted: it is the
  strict check of the name, `GSSAPIStrictAcceptorCheck`.
- `Server host/srv@CORP.LAN not found in Kerberos database` (`ssh -v`): call the machine by its full
  name, `srv.corp.lan`.
- Each `ktadd` renews the key: the tickets of before are refused. Run `kinit dev2` again.
""",
        """
**Indice 3.** Sur `srv`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

`/etc/ssh/sshd_config.d/kerberos.conf` :

```
GSSAPIAuthentication yes
GSSAPIStrictAcceptorCheck no
```

Le principal, sa clé, puis `sshd` :

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey host/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd host/srv.corp.lan"
klist -k /etc/krb5.keytab
systemctl restart ssh
```
""": """
**Hint 3.** On `srv`, the whole content of `/etc/krb5.conf`:

```
{krb5}
```

`/etc/ssh/sshd_config.d/kerberos.conf`:

```
GSSAPIAuthentication yes
GSSAPIStrictAcceptorCheck no
```

The principal, its key, then `sshd`:

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey host/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd host/srv.corp.lan"
klist -k /etc/krb5.keytab
systemctl restart ssh
```
""",
        "clé de host/srv.corp.lan dans /etc/krb5.keytab": "key of host/srv.corp.lan in /etc/krb5.keytab",
        "ssh de dev2 sur srv avec son ticket": "ssh of dev2 on srv with their ticket",
        "Un site web protégé par Kerberos": "A website protected by Kerberos",
        """
Apache tourne sur `srv` ; la page `{url}` affiche l'utilisateur authentifié (`REMOTE_USER`). Protégez
`/private` par Kerberos (SPNEGO, module `mod_auth_gssapi`, section @@ref:gssapi@@) : principal
`HTTP/srv.corp.lan`, sa clé dans un keytab lisible par Apache mais **pas par tout le monde**.

Test, depuis `kdc` après `kinit dev2` : `curl --negotiate -u : {url}` affiche
`REMOTE_USER=dev2@{realm}` ; sans ticket, `curl -i {url}` répond `401` avec `WWW-Authenticate: Negotiate`.
""": """
Apache runs on `srv`; the page `{url}` shows the authenticated user (`REMOTE_USER`). Protect
`/private` with Kerberos (SPNEGO, module `mod_auth_gssapi`, section @@ref:gssapi@@): principal
`HTTP/srv.corp.lan`, its key in a keytab readable by Apache but **not by everyone**.

Test, from `kdc` after `kinit dev2`: `curl --negotiate -u : {url}` shows
`REMOTE_USER=dev2@{realm}`; without a ticket, `curl -i {url}` answers `401` with `WWW-Authenticate: Negotiate`.
""",
        """
**Indice 1.** Le bloc `<Location /private>`, les droits du keytab et le test avec `curl` sont dans la section
@@ref:gssapi@@ ; `ktadd -k`, dans la section @@ref:mit@@. Un fichier de `/etc/apache2/conf-available`
s'active avec `a2enconf`.
""": """
**Hint 1.** The block `<Location /private>`, the permissions of the keytab and the test with `curl` are in
section @@ref:gssapi@@; `ktadd -k` is in section @@ref:mit@@. A file of `/etc/apache2/conf-available`
is enabled with `a2enconf`.
""",
        """
**Indice 2.**

- `Invalid command 'GssapiCredStore'` (`apachectl configtest`) : le module n'est pas activé, et
  Apache ne démarre plus.
- Un `401` malgré le ticket : `/var/log/apache2/error.log` dit `failed to get server creds` quand
  Apache ne peut pas lire le keytab. `ktadd` le crée pour root seul, en mode 600.
- Un keytab à part, qui ne contient que `HTTP/srv.corp.lan` : ne donnez pas `/etc/krb5.keytab` à Apache.
- Testez avec le nom complet : `http://srv/private/` répond `401` même avec un ticket.
""": """
**Hint 2.**

- `Invalid command 'GssapiCredStore'` (`apachectl configtest`): the module is not enabled, and Apache
  no longer starts.
- A `401` in spite of the ticket: `/var/log/apache2/error.log` says `failed to get server creds` when
  Apache cannot read the keytab. `ktadd` creates it for root only, with mode 600.
- A keytab of its own, which only contains `HTTP/srv.corp.lan`: do not give `/etc/krb5.keytab` to
  Apache.
- Test with the full name: `http://srv/private/` answers `401` even with a ticket.
""",
        """
**Indice 3.** Sur `srv`, avec le `/etc/krb5.conf` de la question précédente, le fichier
`/etc/apache2/conf-available/private-gssapi.conf` :

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:{keytab}
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

Puis la clé, ses droits et l'activation :

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey HTTP/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd -k {keytab} HTTP/srv.corp.lan"
chown root:www-data {keytab}
chmod 640 {keytab}
a2enmod auth_gssapi
a2enconf private-gssapi
systemctl restart apache2
```
""": """
**Hint 3.** On `srv`, with the `/etc/krb5.conf` of the previous question, the file
`/etc/apache2/conf-available/private-gssapi.conf`:

```
<Location /private>
    AuthType GSSAPI
    AuthName "Corp"
    GssapiCredStore keytab:{keytab}
    GssapiAllowedMech krb5
    Require valid-user
</Location>
```

Then the key, its permissions and the activation:

```
kadmin -p admin/admin -w {kadmin} -q "addprinc -randkey HTTP/srv.corp.lan"
kadmin -p admin/admin -w {kadmin} -q "ktadd -k {keytab} HTTP/srv.corp.lan"
chown root:www-data {keytab}
chmod 640 {keytab}
a2enmod auth_gssapi
a2enconf private-gssapi
systemctl restart apache2
```
""",
        "page /private avec le ticket de dev2": "page /private with the ticket of dev2",
        "sans ticket : 401 Negotiate": "without a ticket: 401 Negotiate",
        "keytab HTTP protégé": "HTTP keytab protected",
        "Partie 9 — Ouvrir une session avec Kerberos": "Part 9 — Logging in with Kerberos",
        "pam_krb5 sur le poste de travail": "pam_krb5 on the workstation",
        """
Sur `ws`, les comptes `dev1` et `dev2` existent sans mot de passe local. Faites vérifier les mots de
passe par le KDC (section @@ref:pam-krb5@@) : `/etc/krb5.conf`, puis le module `pam_krb5` dans les
fichiers `common-*` (`pam-auth-update`). Une ouverture de session (`su - dev1` lancé par `student`, ou
`ssh dev2@ws.corp.lan` depuis une autre machine) avec le mot de passe Kerberos doit réussir **et**
laisser un ticket (`klist` dans la session).
""": """
On `ws`, the accounts `dev1` and `dev2` exist without a local password. Have the passwords checked
by the KDC (section @@ref:pam-krb5@@): `/etc/krb5.conf`, then the `pam_krb5` module in the
`common-*` files (`pam-auth-update`). A login (`su - dev1` run by `student`, or
`ssh dev2@ws.corp.lan` from another machine) with the Kerberos password must succeed **and** leave
a ticket (`klist` in the session).
""",
        """
**Indice 1.** Le module, son profil Debian et la commande qui l'insère sont dans la section @@ref:pam-krb5@@ ; le
contenu de `/etc/krb5.conf`, dans la section @@ref:mit@@.
""": """
**Hint 1.** The module, its Debian profile and the command that inserts it are in section @@ref:pam-krb5@@; the
content of `/etc/krb5.conf` is in section @@ref:mit@@.
""",
        """
**Indice 2.**

- Vérifiez d'abord `kinit dev1` sur `ws`. `Cannot find KDC for realm` : c'est `/etc/krb5.conf`, et
  `su` ne vous le dirait pas (`Authentication failure`, sans plus).
- Testez depuis le compte `student` : lancé par root, `su - dev1` ne demande aucun mot de passe et ne
  donne donc aucun ticket (`No credentials cache found`).
- `grep krb5 /etc/pam.d/common-*` montre le module dans `common-auth`, `common-account`,
  `common-password` et `common-session` quand le profil est activé. Rien à redémarrer.
""": """
**Hint 2.**

- First check `kinit dev1` on `ws`. `Cannot find KDC for realm`: it is `/etc/krb5.conf`, and `su`
  would not tell you (`Authentication failure`, no more).
- Test from the account `student`: run by root, `su - dev1` asks for no password and so gives no
  ticket (`No credentials cache found`).
- `grep krb5 /etc/pam.d/common-*` shows the module in `common-auth`, `common-account`,
  `common-password` and `common-session` once the profile is enabled. Nothing to restart.
""",
        """
**Indice 3.** Sur `ws`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

Puis :

```
pam-auth-update --enable krb5
```

L'essai, depuis le compte `student` de `ws` : `su - dev1`, puis `klist`.
""": """
**Hint 3.** On `ws`, the whole content of `/etc/krb5.conf`:

```
{krb5}
```

Then:

```
pam-auth-update --enable krb5
```

The test, from the account `student` of `ws`: `su - dev1`, then `klist`.
""",
        "su - dev1 avec le mot de passe Kerberos": "su - dev1 with the Kerberos password",
        "un ticket dans la session": "a ticket in the session",
        "ssh de dev2 sur ws avec le mot de passe Kerberos": "ssh of dev2 on ws with the Kerberos password",
        "Bonus — Un second royaume et une approbation": "Bonus — A second realm and a trust",
        "Le royaume LAB.CORP.LAN": "The realm LAB.CORP.LAN",
        """
Le laboratoire veut son propre royaume, `{lab}`, sur `kdc2` (rien n'y est configuré ; section
@@ref:cross-realm@@) :

1. créez-le de zéro : `krb5.conf`, `kdc.conf`, `kadm5.acl`, la base (`kdb5_util create -s`), `krb5kdc` ;
2. créez `{researcher}` (mot de passe `{pw}`) ;
3. établissez une approbation **à sens unique** : les utilisateurs de `{lab}` obtiennent des tickets pour
   les services de `{realm}` (le principal d'approbation dans les **deux** bases, même mot de passe).

Test, depuis une machine dont le `krb5.conf` connaît les deux royaumes : `kinit {researcher}@{lab}` puis
`kvno host/kdc.corp.lan@{realm}`.
""": """
The research laboratory wants its own realm, `{lab}`, on `kdc2` (nothing is configured there;
section @@ref:cross-realm@@):

1. create it from scratch: `krb5.conf`, `kdc.conf`, `kadm5.acl`, the database (`kdb5_util create -s`), `krb5kdc`;
2. create `{researcher}` (password `{pw}`);
3. establish a **one-way** trust: the users of `{lab}` get tickets for the services of `{realm}`
   (the trust principal in **both** databases, with the same password).

Test, from a machine whose `krb5.conf` knows both realms: `kinit {researcher}@{lab}` then
`kvno host/kdc.corp.lan@{realm}`.
""",
        """
**Indice 1.** Le principe de l'approbation, le nom de son principal et les étapes de la création d'un royaume sont
dans la section @@ref:cross-realm@@ ; le modèle de `krb5.conf` et de `kadm5.acl`, dans la section
@@ref:mit@@. `/etc/krb5kdc/kdc.conf` de `kdc` sert de modèle à celui de `kdc2`.
""": """
**Hint 1.** How the trust works, the name of its principal and the steps to create a realm are in section
@@ref:cross-realm@@; the model of `krb5.conf` and of `kadm5.acl` is in section @@ref:mit@@.
`/etc/krb5kdc/kdc.conf` of `kdc` is a model for the one of `kdc2`.
""",
        """
**Indice 2.**

- Les fichiers d'abord, puis la base, puis le service : sans base, `krb5-kdc` ne démarre pas et
  `kadmin.local` répond `Cannot open DB2 database`.
- `kvno` dit de quel côté manque l'approbation : `Server krbtgt/… not found`, son principal n'est pas
  dans la base de `kdc2` ; `Server host/kdc.corp.lan@CORP.LAN not found`, il n'est pas dans celle de
  `kdc`.
- `Decrypt integrity check failed` : il est des deux côtés, avec deux mots de passe différents.
  Supprimez-le et recréez-le : `cpw` d'un seul côté change aussi le numéro de version de la clé, et
  `kvno` répond alors `KDC returned error string: PROCESS_TGS`.
""": """
**Hint 2.**

- The files first, then the database, then the service: without a database, `krb5-kdc` does not start
  and `kadmin.local` answers `Cannot open DB2 database`.
- `kvno` tells on which side the trust is missing: `Server krbtgt/… not found`, its principal is not
  in the database of `kdc2`; `Server host/kdc.corp.lan@CORP.LAN not found`, it is not in the one of
  `kdc`.
- `Decrypt integrity check failed`: it is on both sides, with two different passwords. Delete it and
  create it again: `cpw` on one side only also changes the version number of the key, and `kvno` then
  answers `KDC returned error string: PROCESS_TGS`.
""",
        """
**Indice 3.** Sur `kdc2`, tout le contenu de `/etc/krb5.conf` :

```
{krb5}
```

`/etc/krb5kdc/kdc.conf` :

```
{kdc}
```

`/etc/krb5kdc/kadm5.acl` :

```
*/admin@{lab} *
```

Puis la base, le service et les deux principaux (`MasterKey1` et `TrustKey1` : des mots de passe de
votre choix) :

```
kdb5_util create -s -r {lab} -P MasterKey1
systemctl restart krb5-kdc krb5-admin-server
kadmin.local -q "addprinc -pw {pw} {researcher}"
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

Sur `kdc`, le même principal avec le même mot de passe :

```
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

L'essai, sur `kdc2` : `kinit {researcher}@{lab}`, puis `kvno host/kdc.corp.lan@{realm}`.
""": """
**Hint 3.** On `kdc2`, the whole content of `/etc/krb5.conf`:

```
{krb5}
```

`/etc/krb5kdc/kdc.conf`:

```
{kdc}
```

`/etc/krb5kdc/kadm5.acl`:

```
*/admin@{lab} *
```

Then the database, the service and the two principals (`MasterKey1` and `TrustKey1`: passwords of
your choice):

```
kdb5_util create -s -r {lab} -P MasterKey1
systemctl restart krb5-kdc krb5-admin-server
kadmin.local -q "addprinc -pw {pw} {researcher}"
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

On `kdc`, the same principal with the same password:

```
kadmin.local -q "addprinc -pw TrustKey1 krbtgt/{realm}@{lab}"
```

The test, on `kdc2`: `kinit {researcher}@{lab}`, then `kvno host/kdc.corp.lan@{realm}`.
""",
        "kinit de researcher@LAB.CORP.LAN": "kinit of researcher@LAB.CORP.LAN",
        "ticket de service de CORP.LAN pour researcher": "CORP.LAN service ticket for researcher",
        """
| machine | adresse | rôle |
|---|---|---|
""": """
| machine | address | role |
|---|---|---|
""",
        "votre serveur FreeRADIUS (parties 1 à 5)": "your FreeRADIUS server (parts 1 to 5)",
        "le serveur RADIUS du switch, déjà configuré (sans terminal)": "the RADIUS server of the switch, already configured (no terminal)",
        "l'annuaire LDAP de l'entreprise, déjà configuré (sans terminal)": "the company LDAP directory, already configured (no terminal)",
        "un équipement réseau administré en ssh (partie 4)": "a network device administered over ssh (part 4)",
        "le switch Linux (`br0`), ports d'accès `eth1` à `eth3` (parties 1 et 6)": "the Linux switch (`br0`), access ports `eth1` to `eth3` (parts 1 and 6)",
        "poste branché sur `eth1` de `sw` (partie 6)": "host plugged into `eth1` of `sw` (part 6)",
        "poste branché sur `eth2` de `sw` (partie 6)": "host plugged into `eth2` of `sw` (part 6)",
        "poste branché sur `eth3` de `sw`, sans 802.1X (partie 6)": "host plugged into `eth3` of `sw`, without 802.1X (part 6)",
        "le KDC du royaume CORP.LAN, déjà créé (parties 7 et 8)": "the KDC of the realm CORP.LAN, already created (parts 7 and 8)",
        "le serveur ssh et web à kerberiser (partie 8)": "the ssh and web server to kerberize (part 8)",
        "le poste de travail (partie 9)": "the workstation (part 9)",
        "le futur KDC du royaume LAB.CORP.LAN (bonus)": "the future KDC of the realm LAB.CORP.LAN (bonus)",
        "secret RADIUS de `sw` sur `radius` (partie 1)": "RADIUS secret of `sw` on `radius` (part 1)",
        "`Reply-Message` de `bob` (partie 1)": "`Reply-Message` of `bob` (part 1)",
        "compte de service LDAP (partie 2)": "LDAP service account (part 2)",
        "son mot de passe": "its password",
        "VLAN du personnel / des invités (partie 2)": "staff / guest VLAN (part 2)",
        "durée de session des invités, en secondes (partie 2)": "session duration of the guests, in seconds (part 2)",
        "secret TOTP de `remy`, base32 (partie 3)": "TOTP secret of `remy`, base32 (part 3)",
        "secret RADIUS de `router` sur `radius` (partie 4)": "RADIUS secret of `router` on `radius` (part 4)",
        "secret RADIUS de `sw` sur `nac` (partie 6)": "RADIUS secret of `sw` on `nac` (part 6)",
        "administrateur Kerberos `admin/admin` (parties 7 et 8)": "Kerberos administrator `admin/admin` (parts 7 and 8)",
        """
| compte | mot de passe | |
|---|---|---|
""": """
| account | password | |
|---|---|---|
""",
        "à créer sur `radius` (partie 1)": "to create on `radius` (part 1)",
        "annuaire, groupe `wifi-staff` (partie 2)": "directory, group `wifi-staff` (part 2)",
        "annuaire, groupe `wifi-guests` (partie 2)": "directory, group `wifi-guests` (part 2)",
        "annuaire, aucun de ces groupes (partie 2)": "directory, none of these groups (part 2)",
        "à créer sur `radius`, avec son code TOTP (partie 3)": "to create on `radius`, with his TOTP code (part 3)",
        "à créer sur `radius` ; compte local sans mot de passe de `router` (partie 4)": "to create on `radius`; local account without a password on `router` (part 4)",
        "compte local de secours de `router` (partie 4)": "local rescue account of `router` (part 4)",
        "à créer sur `radius`, PEAP (partie 5)": "to create on `radius`, PEAP (part 5)",
        "compte PEAP de `pc1`, déjà sur `nac` (partie 6)": "PEAP account of `pc1`, already on `nac` (part 6)",
        "principal de CORP.LAN ; compte local sans mot de passe de `srv` et `ws`": "principal of CORP.LAN; local account without a password on `srv` and `ws`",
        "principal de CORP.LAN, à désactiver (partie 7)": "principal of CORP.LAN, to disable (part 7)",
        "principal à créer (partie 7)": "principal to create (part 7)",
        "principal de LAB.CORP.LAN, à créer (bonus)": "principal of LAB.CORP.LAN, to create (bonus)",
        """
Lisez l'onglet **Informations** : il présente le AAA, RADIUS et FreeRADIUS, l'authentification sur un
annuaire, la double authentification, l'administration des équipements, EAP et 802.1X, puis Kerberos
et ses services. L'entreprise fictive **Corp** (domaine `corp.lan`, royaume Kerberos `CORP.LAN`)
centralise l'authentification de son réseau et de ses serveurs.

**Les machines.**
""": """
Read the **Informations** tab: it presents AAA, RADIUS and FreeRADIUS, authentication against a
directory, two-factor authentication, the administration of devices, EAP and 802.1X, then Kerberos
and its services. The fictitious company **Corp** (domain `corp.lan`, Kerberos realm `CORP.LAN`)
centralises the authentication of its network and of its servers.

**The machines.**
""",
        """
Les machines se connaissent par leur nom (`/etc/hosts`, `NOM.corp.lan`) ; il n'y a ni DNS ni accès à
Internet. Tout se fait en `root` ; le compte local `student` (mot de passe `student`) sert à tester
`su`. `nac` et `ldap` n'ont pas de terminal : ce sont des services de l'entreprise, déjà prêts.

**Les valeurs de votre instance.**
""": """
The machines know each other by name (`/etc/hosts`, `NAME.corp.lan`); there is neither DNS nor
Internet access. Everything is done as `root`; the local account `student` (password `student`) is
used to test `su`. `nac` and `ldap` have no terminal: they are company services, already set up.

**The values of your instance.**
""",
        """
**Les comptes.**
""": """
**The accounts.**
""",
        """
**Règles.** Les parties sont indépendantes : chacune a ses machines ou ses comptes, et une partie
terminée rapporte tous ses points quel que soit l'état des autres. Sur `radius`, gardez le client
`localhost` (secret `testing123`) de `clients.conf` : les parties 2 à 5 sont évaluées par lui. Ne
changez pas les mots de passe donnés. Vos services doivent tourner au moment de l'évaluation.

**Évaluation.** Elle envoie des requêtes RADIUS depuis `sw` et `router` (avec leurs secrets) et depuis
`radius` lui-même (`radclient`, `eapol_test`), interroge `hostapd_cli` et `wpa_cli`, lit la
comptabilité de `nac`, puis, depuis une machine cachée du réseau, se connecte en ssh, demande des
tickets et des pages web. Elle change **temporairement** le mot de passe d'`emma` dans l'annuaire,
crée puis supprime le principal `{grader}` sur `kdc`, et fait se déconnecter puis se reconnecter `pc1`.
""": """
**Rules.** The parts are independent: each one has its own machines or its own accounts, and a
completed part gives all its points whatever the state of the others. On `radius`, keep the
`localhost` client (secret `testing123`) of `clients.conf`: parts 2 to 5 are graded through it. Do
not change the passwords given. Your services must be running at the time of the evaluation.

**Evaluation.** It sends RADIUS requests from `sw` and `router` (with their secrets) and from
`radius` itself (`radclient`, `eapol_test`), queries `hostapd_cli` and `wpa_cli`, reads the
accounting of `nac`, then, from a hidden machine of the network, connects over ssh, asks for tickets
and web pages. It **temporarily** changes the password of `emma` in the directory, creates then
deletes the principal `{grader}` on `kdc`, and makes `pc1` log off then log on again.
""",
    },
}
