"""TP OpenVPN : tunnel point à point avec empreintes, PKI easy-rsa, serveur d'accès distant,
accès au LAN, site à site (iroute), tunnel complet + NAT, révocation (CRL).

Un réseau « Internet » `wan` relie le serveur VPN `srv` (passerelle du site A), la passerelle du
site B `gwb`, le poste nomade `nomade`, le serveur `inet` (routeur du fournisseur d'accès et
serveur web) et la sonde cachée `sonde`.  Derrière `srv` : `lana` avec l'autorité de certification
`ca` et le serveur interne `m1` ; derrière `gwb` : `lanb` avec `m2`.  `srv`, `gwb` et `nomade`
tournent avec systemd (image `init13`) pour les unités `openvpn-server@` / `openvpn-client@`.

La sonde observe le trafic du `wan` pendant l'évaluation (``tcpdump``) et se connecte au serveur
avec un certificat signé au vol par la CA de l'étudiant, puis avec le certificat révoqué.
L'état ``final`` applique la solution de référence.  Chaque question se termine par sa solution
dans un bloc ``instructor()`` (mode enseignant).  Les textes sont en français (``tr()``), leur
anglais dans ``_TRANSLATIONS`` ; les listes déroulantes anglaises affichent un libellé anglais et
enregistrent l'option française.

Les images Docker doivent contenir les paquets ``openvpn`` et ``easy-rsa`` (images ≥ 1.29).
"""
import random
import re
import string
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from firewall import get_ruleset, ruleset_mentions
from grade_helpers import transplant_files
from ips import random_ipv4networks, random_ipv4s
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward, get_ip_forward, get_routes
from openvpn import (
    SERVER_STATUS_FILE, config_args, config_has, easyrsa_client_files_cmd, file_mode, file_sha256,
    frames_matching, get_certificate_eku, get_certificate_fingerprint, get_easyrsa_index,
    get_ip_addresses_json, get_openvpn_config, get_openvpn_status, get_udp_listeners, index_entries,
    interface_of_address, is_openvpn_static_key, openvpn_probe_cmd, parse_b64_files,
    parse_openvpn_log, parse_tcpdump, peer_fingerprints, pushes, status_route_owner, tcpdump_capture_cmd,
    tcpdump_read_cmd, tun_interfaces,
)
from ping import eval_ping
from state_helpers import create_hosts_file
from tls import (
    eval_certificate, eval_certificate_validity, eval_crl, eval_self_signed_certificate,
    get_crl_revoked_serials, normalize_serial,
)
from utils import random_sentence

default_language = 'fr'
tr = make_tr(default_language)

title = tr("OpenVPN : tunnels, PKI, accès distant, site à site",
           en="OpenVPN: tunnels, PKI, remote access, site to site")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the hidden probe.
export_kathara_project = False
# Every evaluation connects the probe to the student's server (visible in its journal).
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

DOMAIN = "tp"
CA_CN = "ca-vpn.tp"
VPN_PORT = 1194
P2P_PORT = 1195
EASYRSA_DIR = "/root/easy-rsa"
PKI = f"{EASYRSA_DIR}/pki"
SRV_DIR = "/etc/openvpn/server"
CLI_DIR = "/etc/openvpn/client"
CCD_DIR = f"{SRV_DIR}/ccd"
CLIENTS = ("nomade", "siteb", "ancien")   # certificates issued by the student's CA
REVOKED = "ancien"
SYSTEMD_MACHINES = ("srv", "gwb", "nomade")
INIT_MACHINE = {'image': sre_docker_image("init13"), 'privileged': True, 'entrypoint': "/sbin/init"}
#: the "Internet": one of the documentation ranges (TEST-NET-1/2/3)
WAN_NETWORKS = [IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"), IPv4Network("203.0.113.0/24")]
PROBE_DIR = "/tmp/sre_vpn"            # files of the evaluation on the probe
PROBE_SRV_DIR = "/tmp/sre_vpn_srv"    # the server's ta.key on the probe
PROBE_CERT = "/tmp/.sre_sonde.crt"    # grader's client certificate, issued on ca at each evaluation
PROBE_KEY = "/tmp/.sre_sonde.key"
PROBE_SERIAL = "0x53524553" + "4F4E4445"  # "SRESONDE": never issued by easy-rsa
PCAP = "/tmp/sre_wan.pcap"
EKU_SERVER = "TLS Web Server Authentication"
EKU_CLIENT = "TLS Web Client Authentication"

PHP_PAGE = ('<?php header("Content-Type: text/plain"); '
            'echo "client=" . $_SERVER["REMOTE_ADDR"] . "\\nserver=" . $_SERVER["SERVER_ADDR"] . "\\n";\n')
#: the comments of server.conf by part, per language (the `final` state writes the French ones)
_SERVER_CONF_COMMENTS = {
    'fr': {4: "partie 4 : le LAN du site A", 5: "partie 5 : site à site", 7: "partie 7 : révocation"},
    'en': {4: "part 4: the LAN of site A", 5: "part 5: site to site", 7: "part 7: revocation"},
}
#: the placeholder of the peer's fingerprint in the p2p.conf of the instructor texts, per language
_P2P_FINGERPRINT_PLACEHOLDERS = {
    'fr': ("EMPREINTE_DU_CERTIFICAT_DE_GWB", "EMPREINTE_DU_CERTIFICAT_DE_SRV"),
    'en': ("GWB_CERTIFICATE_FINGERPRINT", "SRV_CERTIFICATE_FINGERPRINT"),
}

_TOPOLOGY = {
    'wan': {'srv': 0, 'gwb': 0, 'nomade': 0, 'inet': 0, 'sonde': 0},
    # "the rest of the Internet", behind the ISP router: a web server that is not on the
    # nomade's own subnet (a connected route would beat the /1 routes of redirect-gateway)
    'internet': {'inet': 1, 'web': 0},
    'lana': {'srv': 1, 'ca': 0, 'm1': 0},
    'lanb': {'gwb': 1, 'm2': 0},
}


def _token(n: int) -> str:
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _mask(net: IPv4Network) -> str:
    return str(net.netmask)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    ca_passphrase: str = ""   # partie 2 : mot de passe de la clé privée de la CA
    secret_m1: str = ""       # partie 4 : phrase servie par http://m1/secret.txt
    secret_m2: str = ""       # partie 5 : phrase servie par http://m2/secret.txt

    @classmethod
    def generate(cls):
        data = cls()
        data.ca_passphrase = _token(8)
        # plain words only: the students retype one of these sentences
        data.secret_m1, data.secret_m2 = (random_sentence(4).replace(',', '') for _ in range(2))
        data.nets.wan, data.nets.internet = random.sample(WAN_NETWORKS, 2)
        exclude = [IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")]
        data.nets.lana, data.nets.lanb, data.nets.vpn = random_ipv4networks(
            masks=[24, 24, 24], from_private_network=True, exclude=exclude)
        data.nets.p2p = random_ipv4networks(
            masks=[30], from_private_network=True,
            exclude=exclude + [data.nets.lana, data.nets.lanb, data.nets.vpn])[0]
        (data.ips.srv_wan, data.ips.gwb_wan, data.ips.nomade, data.ips.inet_wan,
         data.ips.sonde) = random_ipv4s(data.nets.wan, 5)
        data.ips.inet_internet, data.ips.web = random_ipv4s(data.nets.internet, 2)
        data.ips.srv_lana, data.ips.ca, data.ips.m1 = random_ipv4s(data.nets.lana, 3)
        data.ips.gwb_lanb, data.ips.m2 = random_ipv4s(data.nets.lanb, 2)
        p2p_hosts = list(data.nets.p2p.hosts())
        data.ips.p2p_srv = IPv4Interface(f"{p2p_hosts[0]}/30")
        data.ips.p2p_gwb = IPv4Interface(f"{p2p_hosts[1]}/30")
        # `server` + `topology subnet`: the server takes the first address of the pool network
        data.ips.vpn_srv = IPv4Interface(f"{next(data.nets.vpn.hosts())}/24")
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        'srv': {**INIT_MACHINE, 'color': 'lightblue'},
        'gwb': {**INIT_MACHINE, 'color': 'lightblue'},
        'nomade': {**INIT_MACHINE, 'color': 'lightyellow'},
        'ca': {'color': 'lightgreen'},
        'm1': {'color': 'lightgrey'},
        'm2': {'color': 'lightgrey'},
        # Pre-configured: the ISP router and a web server of "the Internet".
        'inet': {'color': 'lightgrey'},
        'web': {'color': 'lightgrey'},
        # Hidden helper used only by the auto-grader: it captures the wan traffic and connects
        # to the student's server with certificates of the student's CA.
        'sonde': {'hidden': True, 'allow_connection': False},
    }
    _network_specs = {
        'wan': {'color': 'lightyellow'},
        'internet': {'mode': 'cable', 'color': 'lightyellow'},
        'lana': {'color': 'lightgreen'},
        'lanb': {'mode': 'cable', 'color': 'lightcyan'},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")
        self.net_config: Dict[str, NetConfigEntry] = {
            'srv': [([d.ips.srv_wan], [(default, d.ips.inet_wan.ip)]), ([d.ips.srv_lana], [])],
            'gwb': [([d.ips.gwb_wan], [(default, d.ips.inet_wan.ip)]), ([d.ips.gwb_lanb], [])],
            'nomade': [([d.ips.nomade], [(default, d.ips.inet_wan.ip)])],
            'inet': [([d.ips.inet_wan], []), ([d.ips.inet_internet], [])],
            'web': [([d.ips.web], [(default, d.ips.inet_internet.ip)])],
            'sonde': [([d.ips.sonde], [])],
            'ca': [([d.ips.ca], [(default, d.ips.srv_lana.ip)])],
            'm1': [([d.ips.m1], [(default, d.ips.srv_lana.ip)])],
            'm2': [([d.ips.m2], [(default, d.ips.gwb_lanb.ip)])],
        }

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi un VPN ?"), tag="why")
            + tr("""

Un **réseau privé virtuel** (VPN, *Virtual Private Network*) relie des machines ou des réseaux
à travers un réseau que l'on ne contrôle pas — Internet — comme s'ils étaient sur un même réseau
privé. Les paquets IP du réseau privé sont **encapsulés** dans d'autres paquets qui traversent
Internet, et le contenu est **chiffré** : un observateur sur le chemin voit qu'un tunnel existe
entre deux adresses publiques, pas ce qui y circule.

Un VPN apporte trois garanties :

- **confidentialité** : les données sont chiffrées ;
- **intégrité** : un paquet modifié en route est rejeté ;
- **authentification** : chaque extrémité prouve son identité (certificat, clé, mot de passe).

Deux usages dominent :

| usage | exemple |
|-------|---------|
| **accès distant** (*road warrior*) | un portable en déplacement rejoint le réseau de l'entreprise |
| **site à site** | deux agences relient leurs réseaux locaux par leurs passerelles |

On distingue aussi les VPN de **niveau 2** (le tunnel transporte des trames Ethernet : les deux
côtés sont dans le même domaine de diffusion) et de **niveau 3** (le tunnel transporte des paquets
IP et se comporte comme un lien routé). Les principales technologies : **IPsec** (dans le noyau,
IKEv2 pour l'authentification et les clés, ESP pour les données ; complexe à configurer),
**WireGuard** (dans le noyau, clés statiques Curve25519, très simple, UDP seulement),
**OpenVPN** (en espace utilisateur, TLS, UDP ou TCP), les tunnels **SSH** (`ssh -w`, `-L`, `-D`)
et les VPN d'opérateur (MPLS).

**OpenVPN** (2001, James Yonan ; licence GPL) s'appuie sur la bibliothèque OpenSSL : il réutilise
**TLS** et les certificats **X.509** pour authentifier les pairs et négocier les clés, puis chiffre
chaque paquet. Il n'a besoin que d'un **seul port** (UDP 1194 par défaut, TCP possible, par exemple
TCP 443 pour passer un pare-feu), traverse le NAT, tourne sur tous les systèmes et fonctionne aussi
bien en point à point qu'en serveur pour des centaines de clients. Debian fournit la version 2.6.
""")
            + info_subtitle(tr("Le tunnel : encapsulation, `tun` et `tap`"), tag="tunnel")
            + tr("""

OpenVPN crée une **interface réseau virtuelle** : `tun0` (niveau 3, transporte des paquets IP) ou
`tap0` (niveau 2, transporte des trames Ethernet). Pour le système, c'est une interface comme une
autre : elle a une adresse, des routes y pointent. Ce que le noyau y envoie est lu par le processus
`openvpn` (par le périphérique `/dev/net/tun`), chiffré, puis émis dans un datagramme UDP vers le
pair ; ce qui arrive du pair est déchiffré et réinjecté dans `tun0` comme s'il venait du réseau.

```
 paquet émis par une application de nomade vers m1 :
 ┌────────────┬───────────────┬──────────────────────────────┐
 │ IP interne │ TCP/UDP/ICMP  │ données                      │  → routé vers tun0
 └────────────┴───────────────┴──────────────────────────────┘
                 chiffrement + authentification par openvpn
 ┌────────────┬─────┬───────────┬────────────────────────────┐
 │ IP externe │ UDP │ en-tête   │ paquet interne chiffré     │  → émis sur eth0
 │ nomade→srv │1194 │ OpenVPN   │ (illisible sur le wan)     │
 └────────────┴─────┴───────────┴────────────────────────────┘
```

L'encapsulation ajoute une quarantaine d'octets : un paquet interne de 1500 octets ne tient plus
dans une trame Ethernet. OpenVPN limite la taille des segments TCP avec `mssfix` (par défaut) et
peut fragmenter lui-même (`fragment`) ; l'interface `tun0` a un MTU de 1500 par défaut, que l'on
peut réduire (`tun-mtu`).

Dans ce TP tous les tunnels sont de niveau 3 (`dev tun`). Un tunnel `tap` sert lorsqu'il faut
transporter autre chose qu'IP ou étendre un domaine de diffusion (jeux en réseau, protocoles
non routables) : il coûte plus cher (diffusions, ARP dans le tunnel).
""")
            + info_subtitle(tr("OpenVPN : canal de contrôle et canal de données"), tag="channels")
            + tr("""

OpenVPN multiplexe deux flux sur le même port UDP :

- le **canal de contrôle** : une session **TLS** entre les deux pairs (poignée de main, certificats,
  échange des clés, renégociation périodique — `reneg-sec`, 3600 s par défaut). C'est là que
  chaque côté **prouve son identité** et que les clés de session sont établies ;
- le **canal de données** : les paquets du tunnel, chiffrés et authentifiés avec les clés de
  session par un algorithme négocié dans la liste `data-ciphers` (par défaut
  `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`). Un paquet altéré ou rejoué est jeté.

Trois façons d'authentifier les pairs sur le canal de contrôle :

| méthode | directives | usage |
|---------|------------|-------|
| **PKI** : chaque pair a un certificat signé par une autorité (CA) commune | `ca`, `cert`, `key` | le cas général, obligatoire au-delà de deux pairs |
| **empreintes** : chaque pair connaît l'empreinte SHA-256 du certificat (auto-signé) de l'autre | `peer-fingerprint` | deux ou trois machines, sans CA (OpenVPN ≥ 2.6) |
| **clé statique** partagée (`secret`) : pas de TLS | `secret` | obsolète (dépréciée, supprimée dans 2.7) |

Deux protections supplémentaires du canal de contrôle utilisent une **clé partagée** en plus de TLS
(`openvpn --genkey tls-crypt ta.key`) :

- `tls-auth ta.key` : chaque paquet de contrôle porte un HMAC calculé avec la clé ; un paquet sans
  HMAC valide est ignoré avant même d'atteindre la pile TLS. Protège le serveur des scans de port,
  des attaques par déni de service et des failles de la bibliothèque TLS ;
- `tls-crypt ta.key` : en plus, le canal de contrôle est **chiffré** : la poignée de main TLS et les
  certificats ne sont plus lisibles sur le réseau. À préférer aujourd'hui (`tls-crypt-v2` donne
  une clé par client).

Avec une PKI, `remote-cert-tls server` sur le client exige que le certificat présenté par le serveur
ait bien été émis **pour un serveur** (extension *extendedKeyUsage* = *TLS Web Server
Authentication*) : sans cela, n'importe quel client de la même CA pourrait se faire passer pour le
serveur. L'option symétrique `remote-cert-tls client` existe côté serveur.

`dh none` : les échanges de clés utilisent les courbes elliptiques (ECDH) et aucun fichier de
paramètres Diffie-Hellman (`dh2048.pem`, long à produire) n'est nécessaire.
""")
            + info_subtitle(tr("Deux modes : point à point et serveur multi-clients"), tag="modes")
            + tr("""

**Point à point** : deux pairs, une interface `tun` de chaque côté, adressée par
`ifconfig ADRESSE_LOCALE ADRESSE_DISTANTE`. Un côté est `tls-server` (il écoute, `port 1195`),
l'autre `tls-client` (il appelle : `remote ADRESSE PORT`, `nobind`). Le tunnel ne transporte que
ce que les routes y envoient ; sans directive `route`, seules les deux adresses du tunnel sont
joignables.

**Serveur** : la directive `server RÉSEAU MASQUE` transforme OpenVPN en serveur multi-clients. Elle
prend la première adresse du réseau pour `tun0`, attribue une adresse à chaque client qui se
connecte et lui **pousse** sa configuration (`push`). Les clients se déclarent avec `client`
(= `tls-client` + `pull` : accepter ce que le serveur pousse).

| directive serveur | effet |
|-------------------|-------|
| `server 10.8.0.0 255.255.255.0` | réseau du VPN ; le serveur prend `.1` |
| `topology subnet` | une adresse par client dans un seul /24 (le mode historique `net30` consommait un /30 par client ; `subnet` deviendra la valeur par défaut dans la version 2.7) |
| `push "route RÉSEAU MASQUE"` | route ajoutée chez chaque client (vers un réseau derrière le serveur) |
| `push "redirect-gateway def1"` | tout le trafic du client passe par le VPN (§ @@ref:routing@@) |
| `push "dhcp-option DNS ADRESSE"` | serveur DNS à utiliser (appliqué automatiquement sous Windows, par un script sous Linux) |
| `client-config-dir ccd` | un fichier par client, nommé d'après le **Common Name** de son certificat, lu à sa connexion |
| `iroute RÉSEAU MASQUE` (dans `ccd/NOM`) | « ce réseau est derrière ce client » : routage interne d'OpenVPN vers un client passerelle |
| `route RÉSEAU MASQUE` | route ajoutée dans la **table du noyau** du serveur vers `tun0` (à combiner avec `iroute`) |
| `client-to-client` | les clients se voient directement sans passer par le noyau du serveur (sinon : forwarding + pare-feu du serveur) |
| `keepalive 10 120` | `ping 10` + `ping-restart 120`, poussés aux clients : détection d'un pair muet |
| `persist-key`, `persist-tun` | garder clés et interface lors d'un redémarrage interne (nécessaire avec `user nobody`) |
| `user nobody`, `group nogroup` | abandonner les privilèges une fois le tunnel monté |
| `status FICHIER [n]` | état des clients connectés, réécrit toutes les *n* secondes |
| `verb 3` | verbosité du journal (0 silencieux … 4 détaillé, 6 et plus : débogage) |
| `explicit-exit-notify 1` | en UDP, prévenir le pair quand on s'arrête |

| directive client | effet |
|------------------|-------|
| `client` | mode client : accepter la configuration poussée |
| `remote ADRESSE PORT` | le serveur (plusieurs lignes `remote` = repli) |
| `proto udp`, `dev tun` | mêmes valeurs que le serveur |
| `nobind` | ne pas réserver de port source |
| `resolv-retry infinite` | réessayer la résolution du nom du serveur sans fin |
| `ca`, `cert`, `key`, `tls-crypt` | la PKI et la clé partagée |
| `remote-cert-tls server` | n'accepter qu'un certificat de serveur (§ @@ref:channels@@) |
| `route-nopull` | ignorer les routes poussées (tests) |

Un fichier de configuration peut **inclure** les clés et certificats entre balises
(`<ca> … </ca>`, `<cert>`, `<key>`, `<tls-crypt>`) : c'est le format « tout en un » des fichiers
`.ovpn` distribués aux utilisateurs.
""")
            + info_subtitle(tr("La PKI avec easy-rsa"), tag="pki")
            + tr("""

**easy-rsa** (paquet `easy-rsa`) est le jeu de scripts d'OpenVPN autour d'`openssl` pour tenir une
petite autorité de certification. On travaille dans un répertoire de travail créé par
`make-cadir`, qui contient le script `easyrsa`, la configuration `openssl-easyrsa.cnf`, le fichier
`vars` (paramètres : `EASYRSA_REQ_CN`, `EASYRSA_CA_EXPIRE`, `EASYRSA_CERT_EXPIRE` — 825 jours par
défaut —, `EASYRSA_ALGO rsa|ec`, `EASYRSA_KEY_SIZE`…) et, après `init-pki`, le répertoire `pki/` :

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki                    # crée pki/ (vide)
./easyrsa build-ca                    # pki/ca.crt + pki/private/ca.key (mot de passe demandé ; `nopass` pour l'omettre)
./easyrsa gen-req srv nopass          # clé pki/private/srv.key + demande pki/reqs/srv.req
./easyrsa sign-req server srv         # certificat pki/issued/srv.crt, type « server »
./easyrsa gen-req nomade nopass
./easyrsa sign-req client nomade      # type « client »
./easyrsa build-server-full srv nopass    # raccourci : gen-req + sign-req server
./easyrsa build-client-full nomade nopass
./easyrsa revoke ancien               # marque le certificat révoqué (R dans pki/index.txt)
./easyrsa gen-crl                     # pki/crl.pem : liste de révocation signée par la CA
./easyrsa show-cert nomade            # lire un certificat émis
openvpn --genkey tls-crypt ta.key     # clé partagée pour tls-crypt (ou tls-auth)
```

- La **clé privée de la CA** (`pki/private/ca.key`) ne quitte jamais la machine de la CA ; son
  mot de passe est demandé à chaque signature. Les clés privées des serveurs et des clients
  (`pki/private/*.key`) sont créées sans mot de passe (`nopass`) pour que les services démarrent
  seuls ; le fichier doit être en mode `600`.
- Une **demande de signature** (CSR, `pki/reqs/NOM.req`) contient la clé publique et l'identité
  (le *Common Name*, CN) ; jamais la clé privée. La CA la signe et produit le certificat.
- Le **type** donné à `sign-req` (`server`, `client`, défini dans `x509-types/`) fixe les
  extensions : *extendedKeyUsage* `serverAuth` ou `clientAuth`, *keyUsage*. C'est ce que
  `remote-cert-tls server` vérifie.
- Le **Common Name** d'un client est son identité pour OpenVPN : nom du fichier `ccd/`, colonne du
  fichier d'état, journal. Chaque client doit avoir son propre certificat (sinon
  `duplicate-cn`, à éviter).
- La **révocation** : `revoke` puis `gen-crl` ; le serveur charge la liste avec
  `crl-verify crl.pem` et refuse les certificats qui y figurent. Le fichier est relu à chaque
  connexion si son horodatage a changé : il faut **recopier** la nouvelle CRL sur le serveur à
  chaque révocation, sans redémarrer OpenVPN. Avec `user nobody`, le fichier doit rester lisible
  par cet utilisateur (mode `644`). Une session déjà ouverte n'est coupée qu'à la prochaine
  renégociation TLS (`reneg-sec`, 1 h) ou au redémarrage du serveur.

Fichiers à transférer : vers le **serveur** `ca.crt`, `srv.crt`, `srv.key`, `ta.key` (et plus tard
`crl.pem`) ; vers chaque **client** `ca.crt`, `NOM.crt`, `NOM.key`, `ta.key`. En vrai, ces fichiers
voyagent par un canal sûr (`scp`, clé USB) ; dans ce TP, le répertoire `/shared` est monté dans
toutes les machines et sert de boîte aux lettres (`cp pki/ca.crt /shared/`, puis `cp /shared/ca.crt
/etc/openvpn/server/` sur l'autre machine).
""")
            + info_subtitle(tr("Fichiers de configuration et systemd"), tag="config")
            + tr("""

Le paquet Debian `openvpn` fournit des **unités modèles** systemd : le nom après `@` désigne le
fichier de configuration.

| fichier | unité | répertoire de travail |
|---------|-------|-----------------------|
| `/etc/openvpn/server/NOM.conf` | `openvpn-server@NOM` | `/etc/openvpn/server` |
| `/etc/openvpn/client/NOM.conf` | `openvpn-client@NOM` | `/etc/openvpn/client` |
| `/etc/openvpn/NOM.conf` (ancien) | `openvpn@NOM` | `/etc/openvpn` |

Les chemins relatifs d'une configuration (`ca ca.crt`, `cert srv.crt`) sont donc lus dans le
répertoire de l'unité. L'unité `openvpn-server@` ajoute
`--status /run/openvpn-server/status-NOM.log --status-version 2` : le **fichier d'état** du
serveur, réécrit chaque minute (ou toutes les *n* secondes avec une directive `status … n`), liste
les clients connectés (`CLIENT_LIST`, CN, adresse réelle, adresse VPN, octets) et la table de
routage interne (`ROUTING_TABLE`, adresse ou réseau → client).

```
systemctl start openvpn-server@server      # démarre /etc/openvpn/server/server.conf
systemctl enable --now openvpn-client@nomade   # démarre et active au démarrage
systemctl status openvpn-server@server
journalctl -u openvpn-server@server -f     # le journal (verb 3 : connexions, erreurs)
systemctl restart openvpn-server@server    # après toute modification de la configuration
cat /run/openvpn-server/status-server.log  # clients connectés
openvpn --config server.conf               # à la main, au premier plan, pour voir les erreurs
```

Les unités tournent sous `root` puis passent à `user nobody` / `group nogroup` si la configuration
le demande ; les options `persist-key` et `persist-tun` évitent qu'OpenVPN ait besoin de
privilèges lors d'une renégociation ou d'un redémarrage interne (`SIGUSR1`). Une **interface de
gestion** (`management 127.0.0.1 7505`) permet d'interroger le processus (`status`, `kill NOM`)
avec `telnet` ou `nc`.
""")
            + info_subtitle(tr("Routage : atteindre les réseaux derrière le tunnel"), tag="routing")
            + tr("""

Un tunnel monté ne transporte que ce que les **routes** y envoient, dans les deux sens.

**Du client vers un réseau derrière le serveur** (`lana`) : le serveur pousse la route
(`push "route RÉSEAU MASQUE"`) ; le client l'installe vers `tun0`. Le serveur doit **router** entre
`tun0` et son LAN : `sysctl -w net.ipv4.ip_forward=1` (persistant dans `/etc/sysctl.d/`). Puis le
**chemin du retour** : les machines du LAN doivent savoir joindre le réseau du VPN — soit parce que
le serveur VPN est leur routeur par défaut, soit par une route statique (`ip route add VPN via
SERVEUR`), soit parce que le serveur fait du **NAT** (les machines du LAN voient alors l'adresse
LAN du serveur et non celle du client).

**Site à site** : la passerelle du site B est un client comme un autre, mais un réseau entier
(`lanb`) se trouve derrière elle. Le serveur doit l'apprendre deux fois :

- `iroute lanb MASQUE` dans `ccd/siteb` : OpenVPN sait que les paquets pour `lanb` partent vers
  **ce** client (routage interne, entre les clients) ;
- `route lanb MASQUE` dans `server.conf` : le **noyau** du serveur envoie les paquets pour `lanb`
  dans `tun0` (sinon ils suivent la route par défaut).

Pour que les autres clients joignent `lanb`, on leur pousse la route (`push "route lanb …"`) ;
pousser cette route **à la passerelle de B elle-même** lui donnerait une route vers son propre
LAN par le tunnel : on la pousse donc par client, dans `ccd/nomade`. La passerelle B route
(`ip_forward`) et les machines de `lanb` l'ont pour routeur par défaut ; le serveur route entre
ses clients grâce à `ip_forward` (ou `client-to-client`).

**Tunnel complet** (*full tunnel*) : `push "redirect-gateway def1"` fait passer **tout** le
trafic du client par le VPN. Le client ajoute une route hôte vers l'adresse publique du serveur
par son ancienne passerelle (le tunnel lui-même doit rester joignable), puis deux routes
`0.0.0.0/1` et `128.0.0.0/1` vers le VPN : elles sont plus précises que la route par défaut
`0.0.0.0/0`, qui reste en place (`def1`) et sera retrouvée intacte à la fermeture du tunnel. Pour
sortir sur Internet, le serveur doit faire du **NAT** : la source des paquets venant du VPN devient
son adresse publique (`nft add rule ip nat postrouting ip saddr VPN oifname eth0 masquerade`),
sinon les réponses d'Internet, adressées à `10.8.0.x`, ne reviendraient jamais. L'inverse,
*split tunnel*, ne fait passer par le VPN que les réseaux poussés.

Le DNS suit la même logique : `push "dhcp-option DNS ADRESSE"` ; sous Linux un script
(`update-resolv-conf` fourni dans `/etc/openvpn/`, ou `update-systemd-resolved`) l'applique avec
`script-security 2`.
""")
            + info_subtitle(tr("Observation et diagnostic"), tag="diagnostic")
            + tr("""

- **Sur le réseau public** : `tcpdump -ni eth0 udp port 1194` ne montre que des datagrammes UDP
  entre les deux adresses publiques ; ni les adresses internes ni les protocoles transportés ne sont
  visibles. Wireshark décode l'en-tête OpenVPN (type de paquet : `P_CONTROL`, `P_DATA_V2`…) mais pas
  le contenu.
- **Sur une extrémité** : `ip a show tun0` (adresse du tunnel ; un second tunnel sur la même machine
  s'appelle `tun1`, `ip -br -4 a` les montre tous), `ip route` (routes vers `tun0`,
  routes `0.0.0.0/1` et `128.0.0.0/1` d'un tunnel complet), `ss -ulnp` (le serveur écoute sur
  1194), `tcpdump -ni tun0` (le trafic **en clair** dans le tunnel).
- **Le journal** (`journalctl -u openvpn-server@server`, ou la sortie d'`openvpn` lancé à la main) :

| message | sens |
|---------|------|
| `Initialization Sequence Completed` | le tunnel est monté |
| `Peer Connection Initiated with [AF_INET]A.B.C.D:port` | poignée de main TLS réussie avec ce pair |
| `TLS Error: TLS key negotiation failed to occur within 60 seconds` | le pair ne répond pas : adresse, port, pare-feu, `ta.key` différente (`tls-crypt unwrap error`) |
| `VERIFY ERROR: depth=0, error=unable to get local issuer certificate` | certificat signé par une autre CA |
| `VERIFY ERROR: … error=certificate revoked` | certificat dans la CRL |
| `VERIFY ERROR: … remote-cert-tls` / `Certificate does not have key usage extension` | le pair n'a pas un certificat de serveur |
| `Options error: …` | erreur de syntaxe ou fichier introuvable dans la configuration |
| `Cannot ioctl TUNSETIFF tun: Operation not permitted` | pas de droit sur `/dev/net/tun` |
| `AUTH_FAILED` | mot de passe refusé (`auth-user-pass`) |

Causes classiques d'échec : horloge d'une machine fausse (certificat « pas encore valide »),
fichiers de clés illisibles après le passage à `user nobody` (CRL, scripts), pare-feu bloquant
UDP 1194, routage asymétrique (chemin du retour oublié), MTU (grands paquets perdus : `ping -s 1400
-M do`, baisser `tun-mtu` ou utiliser `mssfix`).
""")
            + info_subtitle(tr("Sécurité"), tag="security")
            + tr("""

- **Authentification forte** : certificats par machine ou par utilisateur, jamais partagés ;
  `remote-cert-tls server` côté client ; `verify-x509-name` pour épingler le nom du serveur ;
  éventuellement `auth-user-pass` (mot de passe vérifié par un greffon PAM/LDAP) ou un second
  facteur (`static-challenge`), en plus du certificat.
- **Canal de contrôle protégé** : `tls-crypt` (ou `tls-auth`), `tls-version-min 1.2`,
  renégociation périodique (`reneg-sec`), `tls-cert-profile preferred`.
- **Données** : laisser OpenVPN négocier `data-ciphers` (AES-GCM, ChaCha20-Poly1305) ; ne jamais
  activer la **compression** (`comp-lzo`, `compress` : attaque VORACLE, retirée par défaut).
- **Moindre privilège** : `user nobody`, `group nogroup`, `persist-key`, `persist-tun`, voire
  `chroot` ; clés privées en mode `600` ; la clé de la CA hors ligne et protégée par mot de passe.
- **Révocation** opérationnelle : CRL tenue à jour et distribuée (`crl-verify`), certificats de
  durée limitée (`EASYRSA_CERT_EXPIRE`), ou renouvellement automatique.
- **Périmètre** : le serveur VPN est une porte d'entrée dans le réseau : pare-feu sur `tun0`
  (quels clients atteignent quels services), journalisation (`status`, `verb`), pas de
  `client-to-client` sans raison, `duplicate-cn` interdit.
- **Comparaison** : WireGuard est plus simple et plus rapide (noyau) mais sans PKI ni TCP ni
  authentification par mot de passe ; IPsec est le standard des équipements réseau ; OpenVPN reste
  le plus souple (TCP 443, proxy HTTP, authentifications variées, un seul port).
""")
        )

    # -- configuration files of the reference solution ------------------------------------
    # (used by the `final` state and shown in the instructor texts)

    def p2p_conf_srv(self, fingerprint: str = "EMPREINTE_DU_CERTIFICAT_DE_GWB") -> str:
        d = self.data
        return (f"dev tun\nport {P2P_PORT}\nproto udp\nifconfig {d.ips.p2p_srv.ip} {d.ips.p2p_gwb.ip}\n"
                f"tls-server\ndh none\ncert p2p.crt\nkey p2p.key\npeer-fingerprint {fingerprint}\n"
                f"keepalive 10 60\nverb 3\n")

    def p2p_conf_gwb(self, fingerprint: str = "EMPREINTE_DU_CERTIFICAT_DE_SRV") -> str:
        d = self.data
        return (f"dev tun\nproto udp\nremote {d.ips.srv_wan.ip} {P2P_PORT}\nnobind\n"
                f"ifconfig {d.ips.p2p_gwb.ip} {d.ips.p2p_srv.ip}\ntls-client\ncert p2p.crt\nkey p2p.key\n"
                f"peer-fingerprint {fingerprint}\nkeepalive 10 60\nverb 3\n")

    def server_conf(self, part: int = 7, lang: str = 'fr') -> str:
        """server.conf after *part* (3: remote access, 4: + push route, 5: + site to site,
        6: unchanged (ccd/nomade + NAT), 7: + crl-verify), its comments in *lang*."""
        d = self.data
        comments = _SERVER_CONF_COMMENTS[lang]
        text = (f"port {VPN_PORT}\nproto udp\ndev tun\ntopology subnet\n"
                f"server {d.nets.vpn.network_address} {_mask(d.nets.vpn)}\n"
                f"ca ca.crt\ncert srv.crt\nkey srv.key\ndh none\ntls-crypt ta.key\n"
                f"keepalive 10 120\npersist-key\npersist-tun\nuser nobody\ngroup nogroup\n"
                f"status {SERVER_STATUS_FILE} 10\nverb 3\nexplicit-exit-notify 1\n")
        if part >= 4:
            text += f"\n# {comments[4]}\npush \"route {d.nets.lana.network_address} {_mask(d.nets.lana)}\"\n"
        if part >= 5:
            text += (f"\n# {comments[5]}\nclient-config-dir ccd\n"
                     f"route {d.nets.lanb.network_address} {_mask(d.nets.lanb)}\n")
        if part >= 7:
            text += f"\n# {comments[7]}\ncrl-verify crl.pem\n"
        return text

    def ccd_siteb(self) -> str:
        d = self.data
        return f"iroute {d.nets.lanb.network_address} {_mask(d.nets.lanb)}\n"

    def ccd_nomade(self, part: int = 7) -> str:
        d = self.data
        text = f"push \"route {d.nets.lanb.network_address} {_mask(d.nets.lanb)}\"\n"
        if part >= 6:
            text += "push \"redirect-gateway def1\"\n"
        return text

    def client_conf(self, name: str) -> str:
        d = self.data
        return (f"client\ndev tun\nproto udp\nremote {d.ips.srv_wan.ip} {VPN_PORT}\nresolv-retry infinite\n"
                f"nobind\npersist-key\npersist-tun\nremote-cert-tls server\n"
                f"ca ca.crt\ncert {name}.crt\nkey {name}.key\ntls-crypt ta.key\nverb 3\n")

    def nft_nat(self) -> str:
        d = self.data
        return ("#!/usr/sbin/nft -f\nflush ruleset\ntable ip nat {\n"
                "    chain postrouting {\n        type nat hook postrouting priority 100;\n"
                f"        ip saddr {d.nets.vpn} oifname \"eth0\" masquerade\n    }}\n}}\n").replace("}}", "}")

    # -- states -----------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: only the ISP router forwards
            # at the start (srv and gwb are configured by the students).
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == 'inet'))
            # no DNS in the lab: an empty resolver fails fast instead of timing out
            self.file(m, "/etc/resolv.conf", "")
        create_hosts_file(net_scheme=self, domain_extension=DOMAIN, machine_list=self.get_machine_names())

        # Web servers printing the address they see: m1 (site A), m2 (site B), web (Internet).
        for m, secret in (('m1', d.secret_m1), ('m2', d.secret_m2), ('web', "internet\n")):
            self.file(m, "/var/www/html/index.php", PHP_PAGE)
            self.file(m, "/var/www/html/secret.txt", secret.rstrip("\n") + "\n")
            self.cmd(m, "service apache2 start >/dev/null 2>&1")

        # The probe runs OpenVPN as a client: it needs the tun device of a non-privileged container.
        self.cmd('sonde', "mkdir -p /dev/net && ([ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200)")

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of the seven parts.

        Step 1: the PKI on `ca` (easy-rsa in batch mode, CRL, ta.key) and the self-signed p2p
        certificates on `srv` / `gwb`, copied to the host; the OpenVPN directories are wiped so
        that the state can be re-applied.  Step 2: every configuration file, the copies from
        the host, forwarding, NAT, the units.  Step 3: wait for the two clients in the status
        file.  Forms are filled through cheat_answers.
        """
        d = self.data
        # EASYRSA_REQ_CN and EASYRSA_PASSOUT are for build-ca only.  Exported for build-*-full, the
        # first makes them fail, and the second makes easy-rsa 3.2 (Debian 13) encrypt the key of
        # the server and of the clients in spite of `nopass` (easy-rsa 3.1 of Debian 12 did not).
        env = f"EASYRSA_BATCH=1 EASYRSA_PASSIN=pass:{d.ca_passphrase}"
        easyrsa = f"cd {EASYRSA_DIR} && env {env} ./easyrsa"

        # ---- step 1, ca: parts 2 and 7 (PKI, revocation) ------------------------------------
        self.cmd('ca', f"rm -rf {EASYRSA_DIR} && make-cadir {EASYRSA_DIR}")
        self.cmd('ca', f"{easyrsa} init-pki >/dev/null 2>&1")
        self.cmd('ca', f"cd {EASYRSA_DIR} && env {env} EASYRSA_PASSOUT=pass:{d.ca_passphrase} EASYRSA_REQ_CN={CA_CN} "
                       "./easyrsa build-ca >/dev/null 2>&1")
        self.cmd('ca', f"{easyrsa} build-server-full srv nopass >/dev/null 2>&1")
        for name in CLIENTS:
            self.cmd('ca', f"{easyrsa} build-client-full {name} nopass >/dev/null 2>&1")
        self.cmd('ca', f"{easyrsa} revoke {REVOKED} >/dev/null 2>&1")
        self.cmd('ca', f"{easyrsa} gen-crl >/dev/null 2>&1")
        self.cmd('ca', f"cd {EASYRSA_DIR} && openvpn --genkey tls-crypt ta.key")
        for src, dest in ((f"{PKI}/ca.crt", "ca.crt"), (f"{PKI}/issued/srv.crt", "srv.crt"),
                          (f"{PKI}/private/srv.key", "srv.key"), (f"{PKI}/crl.pem", "crl.pem"),
                          (f"{EASYRSA_DIR}/ta.key", "ta.key")):
            self.cp_to_host('ca', src, f"vpn/{dest}", step=1)
        for name in ('nomade', 'siteb'):
            self.cp_to_host('ca', f"{PKI}/issued/{name}.crt", f"vpn/{name}.crt", step=1)
            self.cp_to_host('ca', f"{PKI}/private/{name}.key", f"vpn/{name}.key", step=1)

        # ---- step 1, srv / gwb / nomade: clean start, p2p certificates (part 1) ------------
        ec_cert = ("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 "
                   "-subj /CN={cn} -keyout {dir}/p2p.key -out {dir}/p2p.crt 2>/dev/null")
        self.cmd('srv', "systemctl disable --now openvpn-server@server openvpn-server@p2p >/dev/null 2>&1; "
                        f"rm -rf {SRV_DIR}/* /etc/sysctl.d/99-vpn.conf; nft flush ruleset; true")
        self.cmd('srv', ec_cert.format(cn='srv', dir=SRV_DIR))
        self.cp_to_host('srv', f"{SRV_DIR}/p2p.crt", "vpn/p2p_srv.crt", step=1)
        self.cmd('gwb', "systemctl disable --now openvpn-client@p2p openvpn-client@siteb >/dev/null 2>&1; "
                        f"rm -rf {CLI_DIR}/* /etc/sysctl.d/99-vpn.conf; true")
        self.cmd('gwb', ec_cert.format(cn='gwb', dir=CLI_DIR))
        self.cp_to_host('gwb', f"{CLI_DIR}/p2p.crt", "vpn/p2p_gwb.crt", step=1)
        self.cmd('nomade', f"systemctl disable --now openvpn-client@nomade >/dev/null 2>&1; rm -rf {CLI_DIR}/*; true")

        # ---- step 2, srv: parts 1, 3, 4, 5, 6, 7 -------------------------------------------
        for f, mode in (('ca.crt', 0o644), ('srv.crt', 0o644), ('srv.key', 0o600), ('ta.key', 0o600),
                        ('crl.pem', 0o644)):
            self.cp_from_host(f"vpn/{f}", 'srv', f"{SRV_DIR}/{f}", permissions=mode, step=2)
        self.cp_from_host("vpn/p2p_gwb.crt", 'srv', f"{SRV_DIR}/peer_gwb.crt", step=2)
        self.file('srv', f"{SRV_DIR}/p2p.conf", self.p2p_conf_srv().replace(
            "peer-fingerprint EMPREINTE_DU_CERTIFICAT_DE_GWB\n", ""), step=2)
        # final() is not multi-pass: the fingerprint of the peer is read by the shell
        self.cmd('srv', f"cd {SRV_DIR} && printf 'peer-fingerprint %s\\n' "
                        "\"$(openssl x509 -in peer_gwb.crt -noout -fingerprint -sha256 | cut -d= -f2)\" >> p2p.conf", step=2)
        self.file('srv', f"{SRV_DIR}/server.conf", self.server_conf(), step=2)
        self.file('srv', f"{CCD_DIR}/siteb", self.ccd_siteb(), step=2)
        self.file('srv', f"{CCD_DIR}/nomade", self.ccd_nomade(), step=2)
        self.cmd('srv', "sysctl -w net.ipv4.ip_forward=1 >/dev/null && "
                        "echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf", step=2)
        self.file('srv', "/etc/nftables.conf", self.nft_nat(), permissions=0o755, step=2)
        self.cmd('srv', "nft -f /etc/nftables.conf", step=2)
        self.cmd('srv', "systemctl enable openvpn-server@p2p openvpn-server@server >/dev/null 2>&1; "
                        "systemctl restart openvpn-server@p2p openvpn-server@server", step=2)

        # ---- step 2, gwb: parts 1 and 5 -------------------------------------------------------
        for f, mode in (('ca.crt', 0o644), ('siteb.crt', 0o644), ('siteb.key', 0o600), ('ta.key', 0o600)):
            self.cp_from_host(f"vpn/{f}", 'gwb', f"{CLI_DIR}/{f}", permissions=mode, step=2)
        self.cp_from_host("vpn/p2p_srv.crt", 'gwb', f"{CLI_DIR}/peer_srv.crt", step=2)
        self.file('gwb', f"{CLI_DIR}/p2p.conf", self.p2p_conf_gwb().replace(
            "peer-fingerprint EMPREINTE_DU_CERTIFICAT_DE_SRV\n", ""), step=2)
        self.cmd('gwb', f"cd {CLI_DIR} && printf 'peer-fingerprint %s\\n' "
                        "\"$(openssl x509 -in peer_srv.crt -noout -fingerprint -sha256 | cut -d= -f2)\" >> p2p.conf", step=2)
        self.file('gwb', f"{CLI_DIR}/siteb.conf", self.client_conf('siteb'), step=2)
        self.cmd('gwb', "sysctl -w net.ipv4.ip_forward=1 >/dev/null && "
                        "echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf", step=2)
        self.cmd('gwb', "systemctl enable openvpn-client@p2p openvpn-client@siteb >/dev/null 2>&1; "
                        "systemctl restart openvpn-client@p2p openvpn-client@siteb", step=2)

        # ---- step 2, nomade: part 3 -----------------------------------------------------------
        for f, mode in (('ca.crt', 0o644), ('nomade.crt', 0o644), ('nomade.key', 0o600), ('ta.key', 0o600)):
            self.cp_from_host(f"vpn/{f}", 'nomade', f"{CLI_DIR}/{f}", permissions=mode, step=2)
        self.file('nomade', f"{CLI_DIR}/nomade.conf", self.client_conf('nomade'), step=2)
        self.cmd('nomade', "systemctl enable openvpn-client@nomade >/dev/null 2>&1; "
                           "systemctl restart openvpn-client@nomade", step=2)

        # ---- step 3: wait for the two clients ---------------------------------------------------
        self.cmd('srv', f"for i in $(seq 1 60); do grep -q '^CLIENT_LIST,nomade,' {SERVER_STATUS_FILE} 2>/dev/null "
                        f"&& grep -q '^CLIENT_LIST,siteb,' {SERVER_STATUS_FILE} && exit 0; sleep 1; done; "
                        "echo 'clients not connected'; exit 1", step=3, allow_error=True)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(s) -> str:
    return (s or "").strip().lower().rstrip(".")


def _digits(s) -> str:
    return ''.join(ch for ch in (s or '') if ch.isdigit())


def _same_ip(answer, expected) -> bool:
    return _norm(answer) == str(expected).split('/')[0]


def _has_tun_address(addresses: dict, ip) -> bool:
    iface = interface_of_address(addresses, ip)
    return iface is not None and iface.startswith(('tun', 'tap'))


def _openvpn_bound(listeners: dict, port: int) -> bool:
    """UDP *port* is bound by openvpn — or by a process `ss -p` could not name: after `user
    nobody` the process is no longer dumpable, which hides it from an unprivileged root."""
    entry = listeners.get(port)
    return entry is not None and (not entry['processes'] or 'openvpn' in entry['processes'])


def _route_dev(routes: dict, net: IPv4Network) -> str:
    """Device of the kernel route to *net* ('' when absent)."""
    entry = routes.get((str(net.network_address), net.prefixlen))
    return entry[1] if entry else ''


def _route_via(routes: dict, net: IPv4Network) -> str:
    entry = routes.get((str(net.network_address), net.prefixlen))
    return entry[0] if entry else ''


_DROPDOWN_RE = re.compile(r"@@\{\w+(?:~\d*)?:>([^}]*)\}@@")


def _option_labels(lang: str) -> Dict[str, str]:
    """{option: label} of the dropdowns of the *lang* texts (`label>>>option`: the forms show the label and
    store the option, a French text); the French texts are the keys of _TRANSLATIONS['en']."""
    labels = {}
    for text in _TRANSLATIONS['en'] if lang == default_language else _TRANSLATIONS.get(lang, {}).values():
        for options in _DROPDOWN_RE.findall(text):
            for option in options.split('|'):
                label, sep, value = option.rpartition('>>>')
                if sep:
                    labels[value] = label
    return labels


def _with_answers(text: TranslatedText, answers: Dict[str, str], **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values* and the right *answers* of a form (the French options),
    in the language of each version: an option is printed with its label in that language; a dict
    value gives one value per language (the comments of a configuration file)."""
    result = {}
    for lang, version in text.items():
        labels = _option_labels(lang)
        result[lang] = version.format(**{k: v[lang] if isinstance(v, dict) else v for k, v in values.items()},
                                      **{k: labels.get(v, v) for k, v in answers.items()})
    return TranslatedText(result)


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        P = f"pass:{d.ca_passphrase}"
        vpn_net, lana, lanb, wan = d.nets.vpn, d.nets.lana, d.nets.lanb, d.nets.wan

        # ---------------- diagnostics kept in the archive ---------------------------------
        for c in (f"ls -l {SRV_DIR} {CCD_DIR}", f"cat {SRV_DIR}/server.conf", f"cat {SRV_DIR}/p2p.conf",
                  f"cat {CCD_DIR}/siteb {CCD_DIR}/nomade", f"cat {SERVER_STATUS_FILE}",
                  "systemctl --no-pager --no-legend list-units 'openvpn*'",
                  "journalctl -u openvpn-server@server --no-pager -n 40",
                  "journalctl -u openvpn-server@p2p --no-pager -n 15",
                  "ip -4 addr", "ip route", "nft list ruleset", "iptables-save -t nat"):
            self.test('srv', c, allow_error=True)
        for m, units in (('gwb', ('p2p', 'siteb')), ('nomade', ('nomade',))):
            self.test(m, f"ls -l {CLI_DIR}", allow_error=True)
            self.test(m, f"cat {CLI_DIR}/*.conf", allow_error=True)
            for u in units:
                self.test(m, f"journalctl -u openvpn-client@{u} --no-pager -n 25", allow_error=True)
            self.test(m, "ip -4 addr", allow_error=True)
            self.test(m, "ip route", allow_error=True)
        for c in (f"ls -l {PKI} {PKI}/issued {PKI}/private", f"cat {PKI}/index.txt", f"cat {EASYRSA_DIR}/vars 2>/dev/null | grep -v '^#'"):
            self.test('ca', c, allow_error=True)

        # ---------------- step 1: probe files -----------------------------------------------
        # A client certificate signed by the student's CA at evaluation time, outside easy-rsa's
        # database: the server must accept it (part 3) and still refuse the revoked one (part 7).
        self.test('ca', f"rm -f {PROBE_CERT} {PROBE_KEY}; printf 'extendedKeyUsage=clientAuth\\n' > /tmp/.sre_sonde.ext; "
                        f"openssl req -new -newkey rsa:2048 -nodes -subj /CN=sre-sonde -keyout {PROBE_KEY} "
                        f"-out /tmp/.sre_sonde.csr >/dev/null 2>&1 && "
                        f"openssl x509 -req -in /tmp/.sre_sonde.csr -CA {PKI}/ca.crt -CAkey {PKI}/private/ca.key "
                        f"-passin '{P}' -set_serial {PROBE_SERIAL} -days 2 -sha256 -extfile /tmp/.sre_sonde.ext "
                        f"-out {PROBE_CERT} >/dev/null 2>&1; rm -f /tmp/.sre_sonde.csr /tmp/.sre_sonde.ext", allow_error=True)
        ca_files = transplant_files(self, 'ca', 'sonde', {
            f"{PKI}/ca.crt": f"{PROBE_DIR}/ca.crt",
            PROBE_CERT: f"{PROBE_DIR}/sonde.crt",
            PROBE_KEY: f"{PROBE_DIR}/sonde.key",
        }, download_step=1, apply_step=2, workdir=PROBE_DIR)
        srv_files = transplant_files(self, 'srv', 'sonde', {f"{SRV_DIR}/ta.key": f"{PROBE_SRV_DIR}/ta.key"},
                                     download_step=1, apply_step=2, workdir=PROBE_SRV_DIR)
        have_probe = all(ca_files[k].strip() for k in (f"{PKI}/ca.crt", PROBE_CERT, PROBE_KEY)) \
            and bool(srv_files[f"{SRV_DIR}/ta.key"].strip())
        # The revoked client's files: `revoke` moves the certificate to pki/revoked/certs_by_serial
        # (and, with easy-rsa 3.1, the key to pki/revoked/private_by_serial).
        revoked_out, _ = self.test('ca', easyrsa_client_files_cmd(PKI, REVOKED), allow_error=True)
        revoked_b64 = parse_b64_files(revoked_out)
        have_revoked = have_probe and bool(revoked_b64["CERT"]) and bool(revoked_b64["KEY"])
        if have_revoked:
            # same guard as transplant_files: nothing registered on the probe before the files are known
            self.test('sonde', f"mkdir -p {PROBE_DIR} && echo {revoked_b64['CERT']} | base64 -d > {PROBE_DIR}/{REVOKED}.crt"
                               f" && echo {revoked_b64['KEY']} | base64 -d > {PROBE_DIR}/{REVOKED}.key"
                               f" && chmod 600 {PROBE_DIR}/{REVOKED}.key", step=2, allow_error=True)

        # ---------------- step 2: traffic through the tunnels, captured on the wan ---------
        # The probe captures for 8 s while the other machines generate the traffic (the steps
        # of every machine run concurrently): the nomade waits 1 s so that tcpdump is listening.
        self.test('sonde', tcpdump_capture_cmd(PCAP, seconds=8), step=2, timeout=20, allow_error=True)
        self.test('nomade', "sleep 1", step=2, allow_error=True)
        ping_nomade_vpn = eval_ping(self, 'nomade', d.ips.vpn_srv.ip, step=2, count=2, deadline=3, allow_error=True)
        ping_nomade_m1 = eval_ping(self, 'nomade', d.ips.m1.ip, step=2, count=2, deadline=3, allow_error=True)
        ping_nomade_m2 = eval_ping(self, 'nomade', d.ips.m2.ip, step=2, count=2, deadline=3, allow_error=True)
        curl_m1, _ = self.test('nomade', f"curl -s --max-time 5 http://{d.ips.m1.ip}/", step=2, allow_error=True)
        curl_web, _ = self.test('nomade', f"curl -s --max-time 5 http://{d.ips.web.ip}/", step=2, allow_error=True)
        ping_m2_m1 = eval_ping(self, 'm2', d.ips.m1.ip, step=2, count=2, deadline=3, allow_error=True)
        ping_m1_m2 = eval_ping(self, 'm1', d.ips.m2.ip, step=2, count=2, deadline=3, allow_error=True)
        ping_p2p_srv = eval_ping(self, 'srv', d.ips.p2p_gwb.ip, step=2, count=2, deadline=3, allow_error=True)
        ping_p2p_gwb = eval_ping(self, 'gwb', d.ips.p2p_srv.ip, step=2, count=2, deadline=3, allow_error=True)

        # ---------------- step 3: capture read, probe connections --------------------------
        cap_text, _ = self.test('sonde', tcpdump_read_cmd(PCAP), step=3, allow_error=True)
        frames = parse_tcpdump(cap_text)
        probe_fresh = {"initialized": False}
        probe_revoked = {"initialized": True}
        if have_probe:
            out, _ = self.test('sonde', openvpn_probe_cmd(
                d.ips.srv_wan.ip, VPN_PORT, f"{PROBE_DIR}/ca.crt", f"{PROBE_DIR}/sonde.crt", f"{PROBE_DIR}/sonde.key",
                tls_crypt=f"{PROBE_SRV_DIR}/ta.key"), step=3, timeout=30, allow_error=True)
            probe_fresh = parse_openvpn_log(out)
        if have_revoked:
            out, _ = self.test('sonde', openvpn_probe_cmd(
                d.ips.srv_wan.ip, VPN_PORT, f"{PROBE_DIR}/ca.crt", f"{PROBE_DIR}/{REVOKED}.crt",
                f"{PROBE_DIR}/{REVOKED}.key", tls_crypt=f"{PROBE_SRV_DIR}/ta.key"), step=3, timeout=30, allow_error=True)
            probe_revoked = parse_openvpn_log(out)

        # ---------------- step 1: configurations, interfaces, routes -----------------------
        srv_conf = get_openvpn_config(self, 'srv', f"{SRV_DIR}/server.conf")
        p2p_srv = get_openvpn_config(self, 'srv', f"{SRV_DIR}/p2p.conf")
        p2p_gwb = get_openvpn_config(self, 'gwb', f"{CLI_DIR}/p2p.conf")
        nomade_conf = get_openvpn_config(self, 'nomade', f"{CLI_DIR}/nomade.conf")
        siteb_conf = get_openvpn_config(self, 'gwb', f"{CLI_DIR}/siteb.conf")
        ccd_siteb = get_openvpn_config(self, 'srv', f"{CCD_DIR}/siteb")
        ccd_nomade = get_openvpn_config(self, 'srv', f"{CCD_DIR}/nomade")
        status = get_openvpn_status(self, 'srv')
        index = get_easyrsa_index(self, 'ca', PKI)
        udp_srv = get_udp_listeners(self, 'srv')
        addrs = {m: get_ip_addresses_json(self, m) for m in ('srv', 'gwb', 'nomade')}
        routes = {m: get_routes(self, m) for m in ('srv', 'gwb', 'nomade')}
        forward = {m: get_ip_forward(self, m) for m in ('srv', 'gwb')}
        ruleset = get_ruleset(self, 'srv')
        iptables_nat, _ = self.test('srv', "iptables-save -t nat 2>/dev/null", allow_error=True)

        # The texts of a question are not indented: the first one starts at the margin, so an
        # indented one would be drawn as a code block.
        addressing = tr(f"""
| réseau | préfixe | machines |
|--------|---------|----------|
| `wan` (« Internet ») | `{wan}` | `srv` eth0 (`{d.ips.srv_wan.ip}`), `gwb` eth0 (`{d.ips.gwb_wan.ip}`), `nomade` (`{d.ips.nomade.ip}`), `inet` eth0 (`{d.ips.inet_wan.ip}`, routeur par défaut du wan) |
| `internet` (« le reste d'Internet ») | `{d.nets.internet}` | `inet` eth1 (`{d.ips.inet_internet.ip}`), `web` (`{d.ips.web.ip}`, serveur web) |
| `lana` (site A) | `{lana}` | `srv` eth1 (`{d.ips.srv_lana.ip}`, routeur par défaut), `ca` (`{d.ips.ca.ip}`), `m1` (`{d.ips.m1.ip}`, serveur web) |
| `lanb` (site B) | `{lanb}` | `gwb` eth1 (`{d.ips.gwb_lanb.ip}`, routeur par défaut), `m2` (`{d.ips.m2.ip}`, serveur web) |
""", en=f"""
| network | prefix | machines |
|---------|--------|----------|
| `wan` ("Internet") | `{wan}` | `srv` eth0 (`{d.ips.srv_wan.ip}`), `gwb` eth0 (`{d.ips.gwb_wan.ip}`), `nomade` (`{d.ips.nomade.ip}`), `inet` eth0 (`{d.ips.inet_wan.ip}`, default router of the wan) |
| `internet` ("the rest of the Internet") | `{d.nets.internet}` | `inet` eth1 (`{d.ips.inet_internet.ip}`), `web` (`{d.ips.web.ip}`, web server) |
| `lana` (site A) | `{lana}` | `srv` eth1 (`{d.ips.srv_lana.ip}`, default router), `ca` (`{d.ips.ca.ip}`), `m1` (`{d.ips.m1.ip}`, web server) |
| `lanb` (site B) | `{lanb}` | `gwb` eth1 (`{d.ips.gwb_lanb.ip}`, default router), `m2` (`{d.ips.m2.ip}`, web server) |
""")
        values = tr(f"""
| paramètre | valeur pour **votre** instance |
|-----------|--------------------------------|
| tunnel point à point (partie 1) : adresses `srv` / `gwb`, port | **`{d.ips.p2p_srv.ip}`** / **`{d.ips.p2p_gwb.ip}`**, UDP **`{P2P_PORT}`** |
| Common Name de l'autorité (partie 2) | **`{CA_CN}`** |
| mot de passe de la clé privée de la CA | **`{d.ca_passphrase}`** |
| certificats à émettre | serveur **`srv`** ; clients **`nomade`**, **`siteb`**, **`ancien`** |
| réseau du VPN (partie 3) | **`{vpn_net}`** (le serveur prendra `{d.ips.vpn_srv.ip}`), UDP **`{VPN_PORT}`** |
| phrase servie par `http://m1/secret.txt` (partie 4) | à lire depuis `nomade` |
| phrase servie par `http://m2/secret.txt` (partie 5) | à lire depuis `nomade` |
""", en=f"""
| parameter | value for **your** instance |
|-----------|-----------------------------|
| point-to-point tunnel (part 1): addresses of `srv` / `gwb`, port | **`{d.ips.p2p_srv.ip}`** / **`{d.ips.p2p_gwb.ip}`**, UDP **`{P2P_PORT}`** |
| Common Name of the authority (part 2) | **`{CA_CN}`** |
| password of the private key of the CA | **`{d.ca_passphrase}`** |
| certificates to issue | server **`srv`**; clients **`nomade`**, **`siteb`**, **`ancien`** |
| network of the VPN (part 3) | **`{vpn_net}`** (the server will take `{d.ips.vpn_srv.ip}`), UDP **`{VPN_PORT}`** |
| sentence served by `http://m1/secret.txt` (part 4) | to be read from `nomade` |
| sentence served by `http://m2/secret.txt` (part 5) | to be read from `nomade` |
""")

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="2a3dacc0bb762600",
            description=tr("""
Lisez l'onglet **Informations** : il présente les VPN, OpenVPN (tunnel, canaux, modes), la PKI
easy-rsa, les unités systemd, le routage et le diagnostic.

Ce TP met en place des tunnels **OpenVPN** 2.6 entre trois sites reliés par un réseau `wan` qui
joue le rôle d'Internet : le **site A** (serveur VPN `srv`, autorité de certification `ca`,
serveur interne `m1`), le **site B** (passerelle `gwb`, machine `m2`) et un poste **nomade**.
Le routeur `inet` (le fournisseur d'accès) est le routeur par défaut du `wan` ; derrière lui, le
réseau `internet` représente le reste d'Internet avec le serveur web `web`.
""")
            + addressing
            + tr("""
Déjà en place (ne pas modifier) : adresses, routes par défaut, `/etc/hosts` (les noms `srv_wan`,
`srv_lana`, `gwb_wan`, `gwb_lanb`, `nomade`, `inet_wan`, `inet_internet`, `web`, `ca`, `m1`, `m2`),
les serveurs web de `m1`, `m2` et `web` (la page `/` affiche l'adresse du client telle que le
serveur la voit, `/secret.txt` une phrase). Il n'y a **pas de DNS**. `srv`, `gwb` et `nomade` tournent avec systemd (`systemctl`,
`journalctl`) ; `/shared` est un répertoire commun à toutes les machines pour échanger des fichiers.

**Plan du TP.**

1. **Premier tunnel** point à point entre `srv` et `gwb`, authentifié par empreintes
   (`peer-fingerprint`), sans CA ;
2. **PKI** avec easy-rsa sur `ca` : autorité, certificat de serveur, certificats de clients,
   clé `tls-crypt` ;
3. **Serveur d'accès distant** sur `srv` et client `nomade` ;
4. **Accès au LAN** du site A depuis le nomade (`push route`, forwarding) ;
5. **Site à site** : `gwb` client du serveur, `iroute`, `lanb` ↔ `lana` ;
6. **Tunnel complet** pour le nomade (`redirect-gateway def1`) et NAT sur `srv` ;
7. **Révocation** d'un certificat (CRL).

Règles valables pour tout le TP :

- les parties sont à faire **dans l'ordre** ;
- les fichiers sont attendus aux emplacements indiqués (`/root/easy-rsa` sur `ca`,
  `/etc/openvpn/server/` sur `srv`, `/etc/openvpn/client/` sur `gwb` et `nomade`) et les tunnels
  sont lancés par les unités systemd `openvpn-server@NOM` / `openvpn-client@NOM` ;
- la configuration d'une partie terminée **reste en place** : à la fin, les trois tunnels sont
  montés en même temps ;
- l'évaluation observe les tunnels tels qu'ils tournent au moment où elle est lancée (fichiers
  d'état, `ping` à travers les tunnels, trafic sur le `wan`) : relancez un service arrêté pour un
  essai. Les valeurs ci-dessous sont propres à votre instance et doivent être utilisées telles
  quelles.
""")
            + values
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet ; les fichiers de configuration complets y figurent.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit les
  formulaires : PKI easy-rsa en mode batch sur `ca`, certificats auto-signés du tunnel point à
  point, tous les fichiers de configuration, forwarding, NAT, unités systemd ; il attend ensuite
  (jusqu'à une minute) que `nomade` et `siteb` apparaissent dans le fichier d'état du serveur.
- L'évaluation lit les fichiers de configuration (directives, pas la forme), le fichier d'état
  `/run/openvpn-server/status-server.log`, les interfaces et routes de `srv`, `gwb` et `nomade`,
  puis fait des `ping` et des `curl` **à travers les tunnels** (de `nomade`, `m1`, `m2`) pendant
  que la machine cachée `sonde`, sur le `wan`, capture le trafic : on vérifie que le trafic du
  nomade n'apparaît qu'en UDP 1194 et que ses requêtes web sortent avec l'adresse publique de `srv`.
- La sonde se connecte ensuite au serveur comme un client, avec un certificat signé **au vol** par la
  CA de l'étudiant (hors base easy-rsa, série fixe) et la `ta.key` du serveur, puis avec le
  certificat révoqué `ancien` : la première connexion doit réussir, la seconde échouer. Ces tentatives
  apparaissent dans le journal du serveur de l'étudiant (CN `sre-sonde` et `ancien`).
- Une évaluation dure environ une minute (captures, deux connexions de sonde de 15 s).
""")),
        )

        # =====================================================================
        # Partie 1 — Tunnel point à point par empreintes
        # =====================================================================
        part1 = self.add_grade_part(no_tr("partie1"), tr("Partie 1 — Premier tunnel point à point (peer-fingerprint)"))
        q1_answers = {"proto": "UDP", "port": str(P2P_PORT), "icmp_wan": "non, il est chiffré dans les datagrammes UDP",
                      "auth": "l'empreinte SHA-256 de son certificat", "tun": "des paquets IP (niveau 3)"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Tunnel point à point entre srv et gwb"),
            hash="db1db71d61e4a32d",
            description=tr("""
Premier tunnel, sans autorité de certification : chaque pair a un certificat **auto-signé** et
connaît l'**empreinte** de celui de l'autre (`peer-fingerprint`, OpenVPN ≥ 2.6).

**1.** Sur `srv`, dans `/etc/openvpn/server/`, créez une clé et un certificat auto-signé (courbe
elliptique, 10 ans) :

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256
```

Faites de même sur `gwb` dans `/etc/openvpn/client/` (CN `gwb`). Échangez les **empreintes**
(pas les clés !), par exemple par `/shared`.

**2.** Sur `srv`, écrivez `/etc/openvpn/server/p2p.conf` : `dev tun`, `port {p2p_port}`, `proto udp`,
`ifconfig {p2p_srv} {p2p_gwb}`, `tls-server`, `dh none`, `cert p2p.crt`, `key p2p.key`,
`peer-fingerprint EMPREINTE_DE_GWB`, `keepalive 10 60`, `verb 3` ; démarrez-le avec
`systemctl start openvpn-server@p2p` et lisez `journalctl -u openvpn-server@p2p`.

**3.** Sur `gwb`, écrivez `/etc/openvpn/client/p2p.conf` : `dev tun`, `proto udp`,
`remote {srv_wan} {p2p_port}`, `nobind`, `ifconfig {p2p_gwb} {p2p_srv}`, `tls-client`,
`cert p2p.crt`, `key p2p.key`, `peer-fingerprint EMPREINTE_DE_SRV`, `keepalive 10 60`,
`verb 3` ; démarrez `openvpn-client@p2p`.

**4.** Vérifiez : `ip a show tun0` des deux côtés, `ping {p2p_srv}` depuis `gwb`. Lancez
`tcpdump -ni eth0 udp` sur `gwb` pendant un `ping` et observez.
""").format(p2p_port=P2P_PORT, p2p_srv=d.ips.p2p_srv.ip, p2p_gwb=d.ips.p2p_gwb.ip, srv_wan=d.ips.srv_wan.ip)
            + hint(tr("""
**Indice 1.** Les directives d'un tunnel entre deux pairs sont dans le premier paragraphe de la section
@@ref:modes@@, les trois façons d'authentifier un pair dans la section @@ref:channels@@. Les noms des
unités systemd et la commande qui affiche leur journal sont dans la section @@ref:config@@.
"""))
            + hint(tr("""
**Indice 2.**

- Chaque fichier porte l'empreinte **de l'autre**. Si vous vous êtes trompé, le journal de la machine
  qui refuse son pair affiche `certificate hash verification failed. (got certificate fingerprint: …)` :
  la valeur entre parenthèses est celle du certificat reçu, donc celle à écrire.
- `Unrecognized option or missing or extra parameter(s) in p2p.conf` … `peer-fingerprint` : le texte
  `sha256 Fingerprint=` a été recopié avec l'empreinte ; gardez seulement ce qui suit le `=`.
- `You must define DH file (--dh)` : la ligne `dh none` manque sur `srv`.
- `tun0` existe dès que le service démarre, même sans pair : seul le `ping` prouve que le tunnel
  fonctionne. Dans `ifconfig`, l'adresse **locale** est la première : les deux fichiers les donnent en
  ordre inverse.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv` :

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/srv.fp
```

Sur `gwb` :

```
cd /etc/openvpn/client
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=gwb -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/gwb.fp
```

Sur `srv`, dans `/etc/openvpn/server/p2p.conf` :

```
dev tun
port {p2p_port}
proto udp
ifconfig {p2p_srv} {p2p_gwb}
tls-server
dh none
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

puis la ligne qui manque, et le démarrage :

```
cd /etc/openvpn/server
echo "peer-fingerprint $(cat /shared/gwb.fp)" >> p2p.conf
systemctl enable --now openvpn-server@p2p
```

Sur `gwb`, dans `/etc/openvpn/client/p2p.conf` :

```
dev tun
proto udp
remote {srv_wan} {p2p_port}
nobind
ifconfig {p2p_gwb} {p2p_srv}
tls-client
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

puis de même :

```
cd /etc/openvpn/client
echo "peer-fingerprint $(cat /shared/srv.fp)" >> p2p.conf
systemctl enable --now openvpn-client@p2p
sleep 5
ping -c 3 {p2p_srv}
```
""").format(p2p_port=P2P_PORT, p2p_srv=d.ips.p2p_srv.ip, p2p_gwb=d.ips.p2p_gwb.ip,
                  srv_wan=d.ips.srv_wan.ip), level=3)
            + tr("""
- protocole et port vus sur le `wan` pendant le `ping` : @@{proto:>UDP|TCP|ICMP|GRE}@@ @@{port:[0-9]+}@@
- le `ping` (ICMP) est-il visible en clair sur le `wan` ? @@{icmp_wan:>non, il est chiffré dans les datagrammes UDP|oui, entre les deux adresses du tunnel|oui, entre les deux adresses publiques}@@
- ce qui authentifie le pair ici : @@{auth:>l'empreinte SHA-256 de son certificat|une autorité de certification commune|une clé statique partagée|son adresse IP}@@
- une interface `tun` transporte : @@{tun:>des paquets IP (niveau 3)|des trames Ethernet (niveau 2)|des datagrammes UDP}@@
""")
            + hint(tr("""
**Indice 1.** Pour les deux premières réponses, lancez `tcpdump` sur `eth0` pendant un `ping`, puis
recommencez **sans** le filtre `udp`, qui cacherait les autres protocoles, et comparez avec
`tcpdump -ni tun0`. Pour la troisième, cherchez la directive de `p2p.conf` qui diffère d'une machine à
l'autre selon le certificat, puis le tableau de la section @@ref:channels@@ ; pour la dernière, lisez la
section @@ref:tunnel@@.
"""))
            + instructor(_with_answers(tr("""
**Solution.** `/etc/openvpn/server/p2p.conf` sur `srv` :

```
{conf_srv}```

`/etc/openvpn/client/p2p.conf` sur `gwb` :

```
{conf_gwb}```

- L'empreinte se lit avec `openssl x509 -in p2p.crt -noout -fingerprint -sha256` (après le `=`) ;
  OpenVPN l'accepte avec ou sans les deux-points.
- Sur le `wan`, on ne voit que des datagrammes **UDP {p2p_port}** entre `{srv_wan}` et `{gwb_wan}` : le
  `ping` ({p2p_gwb} → {p2p_srv}) est chiffré dedans. `tcpdump -ni tun0` sur une extrémité montre l'ICMP en clair.
- L'évaluation lit les deux fichiers (`peer-fingerprint` = empreinte du certificat de l'autre), vérifie
  que `srv` écoute en UDP {p2p_port}, les adresses des interfaces `tun` et un `ping` dans chaque sens.
- Réponses : {proto} {port} ; {icmp_wan} ; {auth} ; {tun}.
"""), q1_answers,
            conf_srv={lang: self.net_scheme.p2p_conf_srv(gwb) for lang, (gwb, _) in _P2P_FINGERPRINT_PLACEHOLDERS.items()},
            conf_gwb={lang: self.net_scheme.p2p_conf_gwb(srv) for lang, (_, srv) in _P2P_FINGERPRINT_PLACEHOLDERS.items()},
            p2p_port=P2P_PORT, srv_wan=d.ips.srv_wan.ip, gwb_wan=d.ips.gwb_wan.ip, p2p_srv=d.ips.p2p_srv.ip,
            p2p_gwb=d.ips.p2p_gwb.ip)),
            cheat_answers={"final": q1_answers},
        )

        p2p_cert_srv = eval_certificate(self, 'srv', f"{SRV_DIR}/p2p.key", f"{SRV_DIR}/p2p.crt")
        p2p_cert_gwb = eval_certificate(self, 'gwb', f"{CLI_DIR}/p2p.key", f"{CLI_DIR}/p2p.crt")
        fp_srv = get_certificate_fingerprint(self, 'srv', f"{SRV_DIR}/p2p.crt")
        fp_gwb = get_certificate_fingerprint(self, 'gwb', f"{CLI_DIR}/p2p.crt")
        self.add_grade_element(
            title=no_tr("p2p_certificats"), max_grade=2, grade_part=part1,
            grade=int(p2p_cert_srv is not None) + int(p2p_cert_gwb is not None),
            description=tr("certificat auto-signé et clé p2p.crt / p2p.key sur srv et sur gwb"),
        )
        self.add_grade_element(
            title=no_tr("p2p_empreintes"), max_grade=2, grade_part=part1,
            grade=int(bool(fp_gwb) and fp_gwb in peer_fingerprints(p2p_srv))
                  + int(bool(fp_srv) and fp_srv in peer_fingerprints(p2p_gwb)),
            description=tr("chaque p2p.conf porte l'empreinte SHA-256 du certificat de l'autre pair"),
        )
        self.add_grade_element(
            title=no_tr("p2p_ecoute"), max_grade=1, grade_part=part1,
            grade=int(_openvpn_bound(udp_srv, P2P_PORT)),
            description=tr("openvpn écoute en UDP {port} sur srv (openvpn-server@p2p)").format(port=P2P_PORT),
        )
        self.add_grade_element(
            title=no_tr("p2p_interfaces"), max_grade=1, grade_part=part1,
            grade=int(_has_tun_address(addrs['srv'], d.ips.p2p_srv.ip) and _has_tun_address(addrs['gwb'], d.ips.p2p_gwb.ip)),
            description=tr("une interface tun porte l'adresse du tunnel sur srv et sur gwb"),
        )
        self.add_grade_element(
            title=no_tr("p2p_ping"), max_grade=2, grade_part=part1,
            grade=int(ping_p2p_srv) + int(ping_p2p_gwb),
            description=tr("ping à travers le tunnel point à point dans les deux sens"),
        )
        self.add_grade_element(
            title=no_tr("q_p2p"), max_grade=2, grade_part=part1,
            grade=int(_norm(q1.get("proto")) == "udp" and _digits(q1.get("port")) == str(P2P_PORT)
                      and _norm(q1.get("icmp_wan")).startswith("non"))
                  + int(_norm(q1.get("auth")).startswith("l'empreinte") and "niveau 3" in _norm(q1.get("tun"))),
            description=tr("observation du tunnel sur le wan, empreintes, interface tun"),
        )

        # =====================================================================
        # Partie 2 — PKI easy-rsa
        # =====================================================================
        part2 = self.add_grade_part(no_tr("partie2"), tr("Partie 2 — Autorité de certification avec easy-rsa"))
        q2_answers = {"stays": "pki/private/ca.key", "type": "l'extension extendedKeyUsage = TLS Web Server Authentication",
                      "csr": "la clé publique et l'identité (CN) du demandeur", "pass": "la clé privée de la CA, demandée à chaque signature"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Création de la PKI sur ca"),
            hash="d611f7349ec1e994",
            description=tr("""
Les empreintes ne passent pas à l'échelle : au-delà de deux pairs, une **autorité de
certification** signe les certificats de tous. Sur la machine **`ca`**, en `root` :

1. `make-cadir /root/easy-rsa` puis `cd /root/easy-rsa` ; regardez le contenu (`ls -l`,
   `less vars`) et initialisez la PKI : `./easyrsa init-pki`.
2. Créez l'autorité : `./easyrsa build-ca` — mot de passe de la clé privée **`{passphrase}`**,
   Common Name **`{ca_cn}`**. Lisez `pki/ca.crt` avec `openssl x509 -in pki/ca.crt -noout -text`
   (émetteur, sujet, `CA:TRUE`, validité).
3. Créez la clé et le certificat du **serveur** `srv` (sans mot de passe) : `./easyrsa gen-req srv
   nopass` puis `./easyrsa sign-req server srv` (ou le raccourci `./easyrsa build-server-full srv
   nopass`). Comparez les extensions de `pki/issued/srv.crt` et de `pki/ca.crt`
   (`openssl x509 -in … -noout -ext extendedKeyUsage,basicConstraints`).
4. Créez les certificats des **clients** `nomade`, `siteb` et `ancien` (`gen-req … nopass` +
   `sign-req client …`, ou `build-client-full … nopass`). Lisez `pki/index.txt`.
5. Créez la clé partagée du canal de contrôle : `openvpn --genkey tls-crypt /root/easy-rsa/ta.key`.
6. Transférez sur `srv`, dans `/etc/openvpn/server/` : `ca.crt`, `srv.crt`, `srv.key` et `ta.key`
   (par `/shared` ; les clés en mode `600`).
""").format(passphrase=d.ca_passphrase, ca_cn=CA_CN)
            + hint(tr("""
**Indice 1.** Les commandes d'easy-rsa, dans l'ordre, sont dans la section @@ref:pki@@, avec la liste
des fichiers que chaque machine doit recevoir et la façon de les transférer par `/shared`.
"""))
            + hint(tr("""
**Indice 2.**

- À `build-ca`, la touche Entrée seule garde le nom proposé (`Easy-RSA CA`). Contrôlez :
  `openssl x509 -in pki/ca.crt -noout -subject` doit afficher `CN={ca_cn}`. Pour recommencer,
  `./easyrsa init-pki` efface toute la PKI.
- `bad decrypt` et `maybe wrong password` à la signature : le mot de passe est mal tapé.
  `build-client-full` retire alors ce qu'il avait créé : relancez la même commande.
- `head -1 pki/private/srv.key` doit afficher `BEGIN PRIVATE KEY`. Avec `BEGIN ENCRYPTED PRIVATE KEY`,
  `nopass` a été oublié et le service ne démarrera pas : `./easyrsa set-pass srv nopass` retire le mot
  de passe.
- `Request file already exists` : la demande est déjà faite, il ne reste qu'à la signer avec `sign-req`.
  Avant de répondre `yes`, relisez `Requested type` : `server` pour `srv`, `client` pour les trois
  autres.
""").format(ca_cn=CA_CN), level=2)
            + hint(tr("""
**Indice 3.** Sur `ca`, en répondant `{passphrase}` à chaque *passphrase* (deux fois à `build-ca`),
`{ca_cn}` à *Common Name* et `yes` à *Confirm requested details* :

```
make-cadir /root/easy-rsa
cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca
./easyrsa build-server-full srv nopass
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt /root/easy-rsa/ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

Sur `srv` :

```
cd /shared
cp ca.crt srv.crt srv.key ta.key /etc/openvpn/server/
chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key
```
""").format(passphrase=d.ca_passphrase, ca_cn=CA_CN), level=3)
            + tr("""
- le fichier qui ne doit **jamais** quitter `ca` : @@{stays:>pki/private/ca.key|pki/ca.crt|pki/issued/srv.crt|ta.key}@@
- ce que `sign-req server` ajoute au certificat par rapport à `sign-req client` :
  @@{type:>l'extension extendedKeyUsage = TLS Web Server Authentication|une durée de validité plus longue|une clé RSA plus grande|le mot de passe du serveur}@@
- une demande de signature (`pki/reqs/srv.req`) contient : @@{csr:>la clé publique et l'identité (CN) du demandeur|la clé privée et la clé publique du demandeur|le certificat de la CA}@@
- le mot de passe saisi à `build-ca` protège : @@{pass:>la clé privée de la CA, demandée à chaque signature|le fichier ca.crt|les connexions des clients au serveur}@@
""")
            + hint(tr("""
**Indice 1.** La première réponse est dans les remarques à la fin de la section @@ref:pki@@. Pour la
deuxième, lancez la commande de l'étape 3 (`-ext …`) sur `pki/issued/srv.crt`, puis sur
`pki/issued/nomade.crt`, et comparez ; pour la troisième, lisez la demande avec
`openssl req -in pki/reqs/srv.req -noout -text`. Pour la dernière, notez quelles commandes redemandent
ce mot de passe, et quel fichier elles nomment à ce moment-là.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Sur `ca` (les mêmes commandes, sans interaction, sont celles de l'état `final`) :

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca                         # mot de passe {passphrase}, CN {ca_cn}
./easyrsa build-server-full srv nopass     # = gen-req srv nopass + sign-req server srv
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

puis sur `srv` : `cp /shared/ca.crt /shared/srv.crt /shared/srv.key /shared/ta.key /etc/openvpn/server/`
et `chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key`.

- Évalué : `pki/ca.crt` auto-signé, `CA:TRUE`, CN `{ca_cn}`, clé `pki/private/ca.key` chiffrée et
  déchiffrable avec `{passphrase}` ; `pki/issued/srv.crt` signé par la CA, CN `srv`, *TLS Web Server
  Authentication* ; `nomade`, `siteb`, `ancien` signés, *TLS Web Client Authentication* ; sur `srv`,
  `ca.crt` identique à celui de la CA, `srv.key` correspond à `srv.crt`, `ta.key` est une clé OpenVPN
  (`-----BEGIN OpenVPN Static key V1-----`), clés en mode `600`.
- Réponses : {stays} ; {type} ; {csr} ; {pass}.
"""), q2_answers, passphrase=d.ca_passphrase, ca_cn=CA_CN)),
            cheat_answers={"final": q2_answers},
        )

        ca_cert = eval_self_signed_certificate(self, 'ca', f"{PKI}/private/ca.key", f"{PKI}/ca.crt", password=d.ca_passphrase)
        ca_bc, _ = self.test('ca', f"openssl x509 -in {PKI}/ca.crt -noout -ext basicConstraints 2>/dev/null", allow_error=True)
        ca_key_head, _ = self.test('ca', f"grep -c 'ENCRYPTED\\|DEK-Info' {PKI}/private/ca.key 2>/dev/null", allow_error=True)
        srv_cert = eval_certificate(self, 'ca', f"{PKI}/private/srv.key", f"{PKI}/issued/srv.crt")
        srv_valid = eval_certificate_validity(self, 'ca', f"{PKI}/issued/srv.crt", f"{PKI}/ca.crt")
        srv_eku = get_certificate_eku(self, 'ca', f"{PKI}/issued/srv.crt")
        client_ok = {}
        for name in CLIENTS:
            cert = eval_certificate(self, 'ca', f"{PKI}/private/{name}.key", f"{PKI}/issued/{name}.crt")
            valid = eval_certificate_validity(self, 'ca', f"{PKI}/issued/{name}.crt", f"{PKI}/ca.crt")
            eku = get_certificate_eku(self, 'ca', f"{PKI}/issued/{name}.crt")
            client_ok[name] = cert is not None and cert.get('common_name') == name and valid and EKU_CLIENT in eku
        # once revoked (part 7), ancien's files have left pki/issued: the database remembers it
        client_ok[REVOKED] = client_ok[REVOKED] or bool(index_entries(index, REVOKED))
        ca_hash = file_sha256(self, 'ca', f"{PKI}/ca.crt")
        srv_ca_hash = file_sha256(self, 'srv', f"{SRV_DIR}/ca.crt")
        srv_cert_on_srv = eval_certificate(self, 'srv', f"{SRV_DIR}/srv.key", f"{SRV_DIR}/srv.crt")
        srv_key_mode = file_mode(self, 'srv', f"{SRV_DIR}/srv.key")
        ta_text, _ = self.test('srv', f"cat {SRV_DIR}/ta.key 2>/dev/null", allow_error=True)
        ta_mode = file_mode(self, 'srv', f"{SRV_DIR}/ta.key")

        ca_ok = ca_cert is not None
        self.add_grade_element(
            title=no_tr("ca_certificat"), max_grade=3, grade_part=part2,
            grade=int(ca_ok) + int(ca_ok and 'CA:TRUE' in (ca_bc or '') and ca_cert.get('common_name') == CA_CN)
                  + int(ca_ok and _digits(ca_key_head) not in ('', '0')),
            description=tr("autorité : certificat auto-signé correspondant à la clé, CA:TRUE et CN {cn}, clé privée chiffrée avec le mot de passe demandé").format(cn=CA_CN),
        )
        srv_ok = srv_cert is not None
        self.add_grade_element(
            title=no_tr("srv_certificat"), max_grade=3, grade_part=part2,
            grade=int(srv_ok and srv_cert.get('common_name') == 'srv') + int(srv_ok and srv_valid)
                  + int(srv_ok and EKU_SERVER in srv_eku),
            description=tr("certificat du serveur : CN srv, signé par la CA, type server (TLS Web Server Authentication)"),
        )
        self.add_grade_element(
            title=no_tr("clients_certificats"), max_grade=3, grade_part=part2,
            grade=sum(int(ok) for ok in client_ok.values()),
            description=tr("certificats des clients nomade, siteb et ancien : signés par la CA, type client"),
        )
        self.add_grade_element(
            title=no_tr("ta_key"), max_grade=1, grade_part=part2,
            grade=int(is_openvpn_static_key(ta_text) and ta_mode is not None and ta_mode & 0o077 == 0),
            description=tr("clé tls-crypt ta.key (openvpn --genkey) dans /etc/openvpn/server, mode 600"),
        )
        self.add_grade_element(
            title=no_tr("srv_fichiers"), max_grade=2, grade_part=part2,
            grade=int(bool(ca_hash) and ca_hash == srv_ca_hash)
                  + int(srv_cert_on_srv is not None and srv_key_mode is not None and srv_key_mode & 0o077 == 0),
            description=tr("sur srv : ca.crt identique à celui de la CA, srv.crt et srv.key correspondants, clé en mode 600"),
        )
        self.add_grade_element(
            title=no_tr("q_pki"), max_grade=2, grade_part=part2,
            grade=int(_norm(q2.get("stays")) == "pki/private/ca.key" and "extendedkeyusage" in _norm(q2.get("type")))
                  + int(_norm(q2.get("csr")).startswith("la clé publique") and _norm(q2.get("pass")).startswith("la clé privée de la ca")),
            description=tr("rôle des fichiers de la PKI"),
        )

        # =====================================================================
        # Partie 3 — Serveur d'accès distant et client nomade
        # =====================================================================
        part3 = self.add_grade_part(no_tr("partie3"), tr("Partie 3 — Serveur d'accès distant et client nomade"))
        q3_answers = {"log_ok": "Initialization Sequence Completed", "wan_seen": "des datagrammes UDP 1194 entre les adresses publiques",
                      "tls_crypt": "chiffre et authentifie le canal de contrôle TLS avec une clé partagée",
                      "rct": "un client de la même CA ne peut pas se faire passer pour le serveur",
                      "tun_addr": "une adresse du réseau du VPN"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Serveur OpenVPN sur srv et client nomade"),
            hash="71c027f970719633",
            description=tr("""
**1.** Sur `srv`, écrivez `/etc/openvpn/server/server.conf` :

```
port {vpn_port}
proto udp
dev tun
topology subnet
server {vpn_addr} {vpn_mask}
ca ca.crt
cert srv.crt
key srv.key
dh none
tls-crypt ta.key
keepalive 10 120
persist-key
persist-tun
user nobody
group nogroup
status /run/openvpn-server/status-server.log 10
verb 3
explicit-exit-notify 1
```

Démarrez-le : `systemctl enable --now openvpn-server@server`, puis `journalctl -u
openvpn-server@server`, `ss -ulnp` et `ip -br -4 a` (le serveur prend la première interface `tun` libre :
`tun1` si le tunnel de la partie 1 tient déjà `tun0`).

**2.** Depuis `ca`, transférez sur `nomade` (dans `/etc/openvpn/client/`) les fichiers `ca.crt`,
`nomade.crt`, `nomade.key` et `ta.key`.

**3.** Sur `nomade`, écrivez `/etc/openvpn/client/nomade.conf` :

```
client
dev tun
proto udp
remote {srv_wan} {vpn_port}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
ca ca.crt
cert nomade.crt
key nomade.key
tls-crypt ta.key
verb 3
```

Démarrez `openvpn-client@nomade`, lisez son journal, puis `ip a show tun0`, `ip route`,
`ping {vpn_srv}`. Sur `srv`, lisez `/run/openvpn-server/status-server.log`.

**4.** Sur `nomade`, lancez `tcpdump -ni eth0` pendant un `ping {vpn_srv}` : que voit-on ?
Essayez aussi `tcpdump -ni tun0`.
""").format(vpn_port=VPN_PORT, vpn_addr=vpn_net.network_address, vpn_mask=_mask(vpn_net),
            srv_wan=d.ips.srv_wan.ip, vpn_srv=d.ips.vpn_srv.ip)
            + hint(tr("""
**Indice 1.** Chaque directive des deux fichiers est expliquée dans les tableaux de la section
@@ref:modes@@. Le démarrage, le journal et le fichier d'état sont dans la section @@ref:config@@, les
messages d'erreur et leur cause dans la section @@ref:diagnostic@@.
"""))
            + hint(tr("""
**Indice 2.**

- Sur `srv`, le tunnel de la partie 1 occupe déjà une interface `tun` : le serveur en prend une autre
  (`tun1`, par exemple). `ip -br -4 a` les montre toutes ; l'une doit porter `{vpn_srv}`.
- `Cannot pre-load keyfile (ta.key)` : le fichier manque dans le répertoire de la configuration.
- Le journal de `nomade` s'arrête à `UDPv4 link remote` et celui de `srv` répète
  `tls-crypt unwrap error: packet authentication failed` : les deux `ta.key` sont différentes. Recopiez
  celle de `ca` sur les deux machines.
- `Connection refused` dans le journal de `nomade` : rien n'écoute sur `srv`, le serveur est arrêté ;
  lisez son journal.
- Le fichier d'état n'est réécrit que toutes les 10 secondes : attendez avant de conclure.
""").format(vpn_srv=d.ips.vpn_srv.ip), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv`, recopiez tel quel le fichier de l'étape 1 dans
`/etc/openvpn/server/server.conf`, puis :

```
systemctl enable --now openvpn-server@server
```

Sur `ca` :

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/nomade.crt pki/private/nomade.key ta.key /shared/
```

Sur `nomade`, recopiez tel quel le fichier de l'étape 3 dans `/etc/openvpn/client/nomade.conf`, puis :

```
cd /shared
cp ca.crt nomade.crt nomade.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/nomade.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@nomade
sleep 5
ip -br -4 a
ping -c 3 {vpn_srv}
```
""").format(vpn_srv=d.ips.vpn_srv.ip), level=3)
            + tr("""
- la ligne du journal qui annonce que le tunnel est monté : @@{log_ok:>Initialization Sequence Completed|Peer Connection Initiated|TLS Error|UDPv4 link local}@@
- sur `eth0` du nomade pendant le `ping` on voit : @@{wan_seen:>des datagrammes UDP 1194 entre les adresses publiques|des paquets ICMP entre les adresses du VPN|des segments TCP 443}@@
- `tls-crypt ta.key` : @@{tls_crypt:>chiffre et authentifie le canal de contrôle TLS avec une clé partagée|remplace le certificat du serveur|chiffre les données du tunnel à la place d'AES}@@
- `remote-cert-tls server` sur le client garantit que : @@{rct:>un client de la même CA ne peut pas se faire passer pour le serveur|le serveur a bien été démarré par root|le certificat du serveur n'est pas expiré}@@
- `ip a show tun0` sur `nomade` montre : @@{tun_addr:>une adresse du réseau du VPN|l'adresse publique du serveur|aucune adresse}@@
""")
            + hint(tr("""
**Indice 1.** Pour la première réponse, comparez le journal de `nomade` au premier tableau de la section
@@ref:diagnostic@@. La deuxième se lit dans le `tcpdump` de l'étape 4, sans filtre : regardez les
adresses, le protocole et le port. Les deux options `tls-crypt` et `remote-cert-tls` sont expliquées
dans la section @@ref:channels@@. Pour la dernière, comparez l'adresse affichée à celles des deux
tableaux du début du TP (réseaux et valeurs de votre instance).
"""))
            + instructor(_with_answers(tr("""
**Solution.** `/etc/openvpn/server/server.conf` sur `srv` (tel qu'il sera à la fin du TP, les
parties 4, 5 et 7 y ajoutent leurs directives) :

```
{server_conf}```

`/etc/openvpn/client/nomade.conf` sur `nomade` :

```
{client_conf}```

- `server` donne `{vpn_srv}` à l'interface `tun` du serveur (`tun1` quand le tunnel de la partie 1 tient
  `tun0`) ; le nomade reçoit une adresse de `{vpn}` et une route
  vers ce réseau par `tun0`. La ligne `status … 10` remplace celle de l'unité (toutes les 60 s) :
  le fichier d'état est à jour pour l'évaluation.
- Évalué : `openvpn` écoute en UDP {vpn_port} ; les directives (`server`, `topology subnet`, `dh none`,
  `tls-crypt`, `user`/`group`, `persist-*`, `keepalive`, `explicit-exit-notify`) ; `{vpn_srv}` sur
  une interface `tun` de `srv` ;
  `nomade` dans le fichier d'état et une adresse de `{vpn}` sur son `tun0` ; `ping` du nomade vers
  `{vpn_srv}` ; la sonde (certificat `sre-sonde` signé par la CA + `ta.key` du serveur) obtient
  `Initialization Sequence Completed` ; sur le `wan`, du trafic UDP {vpn_port} du nomade vers `{srv_wan}`
  et aucun ICMP en clair du nomade vers le VPN ou `lana`.
- Réponses : {log_ok} ; {wan_seen} ; {tls_crypt} ; {rct} ; {tun_addr}.
"""), q3_answers,
            server_conf={lang: self.net_scheme.server_conf(lang=lang) for lang in _SERVER_CONF_COMMENTS},
            client_conf=self.net_scheme.client_conf('nomade'), vpn_srv=d.ips.vpn_srv.ip,
            vpn=vpn_net, vpn_port=VPN_PORT, srv_wan=d.ips.srv_wan.ip)),
            cheat_answers={"final": q3_answers},
        )

        srv_tls_crypt = config_args(srv_conf, 'tls-crypt') or []
        nomade_remote = config_args(nomade_conf, 'remote') or []
        nomade_tun_in_vpn = any(IPv4Interface(f"{a['local']}/32").ip in vpn_net
                                for entries in tun_interfaces(addrs['nomade']).values() for a in entries)
        udp_1194 = frames_matching(frames, src=d.ips.nomade.ip, dst=d.ips.srv_wan.ip, proto='UDP', dport=VPN_PORT)
        clear_icmp = [f for f in frames_matching(frames, src=d.ips.nomade.ip, proto='ICMP')
                      if IPv4Interface(f"{f.dst}/32").ip in vpn_net or IPv4Interface(f"{f.dst}/32").ip in lana
                      or IPv4Interface(f"{f.dst}/32").ip in lanb]

        self.add_grade_element(
            title=no_tr("srv_ecoute"), max_grade=2, grade_part=part3,
            grade=2 * int(_openvpn_bound(udp_srv, VPN_PORT)),
            description=tr("openvpn écoute en UDP {port} sur srv (openvpn-server@server)").format(port=VPN_PORT),
        )
        self.add_grade_element(
            title=no_tr("srv_directives"), max_grade=4, grade_part=part3,
            grade=int(config_has(srv_conf, 'server', str(vpn_net.network_address), _mask(vpn_net)) and config_has(srv_conf, 'topology', 'subnet'))
                  + int(config_has(srv_conf, 'dh', 'none') and bool(srv_tls_crypt) and srv_tls_crypt[0].endswith('ta.key'))
                  + int(config_has(srv_conf, 'user', 'nobody') and config_has(srv_conf, 'group', 'nogroup')
                        and 'persist-key' in srv_conf and 'persist-tun' in srv_conf)
                  + int('keepalive' in srv_conf and 'explicit-exit-notify' in srv_conf),
            description=tr("server.conf : server + topology subnet ; dh none + tls-crypt ; user/group + persist ; keepalive + explicit-exit-notify"),
        )
        self.add_grade_element(
            title=no_tr("srv_tun0"), max_grade=1, grade_part=part3,
            grade=int(_has_tun_address(addrs['srv'], d.ips.vpn_srv.ip)),
            description=tr("une interface tun du serveur porte {ip}").format(ip=d.ips.vpn_srv.ip),
        )
        self.add_grade_element(
            title=no_tr("nomade_directives"), max_grade=2, grade_part=part3,
            grade=int('client' in nomade_conf and len(nomade_remote) >= 2 and _same_ip(nomade_remote[0], d.ips.srv_wan)
                      and nomade_remote[1] == str(VPN_PORT))
                  + int(config_has(nomade_conf, 'remote-cert-tls', 'server') and 'tls-crypt' in nomade_conf and 'nobind' in nomade_conf),
            description=tr("nomade.conf : client + remote ; remote-cert-tls server + tls-crypt + nobind"),
        )
        self.add_grade_element(
            title=no_tr("nomade_connecte"), max_grade=3, grade_part=part3,
            grade=2 * int('nomade' in status['clients']) + int(nomade_tun_in_vpn),
            description=tr("nomade dans le fichier d'état du serveur ; son tun0 a une adresse du réseau du VPN"),
        )
        self.add_grade_element(
            title=no_tr("nomade_ping_srv"), max_grade=2, grade_part=part3,
            grade=2 * int(ping_nomade_vpn),
            description=tr("ping de nomade vers l'adresse VPN du serveur"),
        )
        self.add_grade_element(
            title=no_tr("sonde_connexion"), max_grade=3, grade_part=part3,
            grade=3 * int(probe_fresh.get('initialized', False)),
            description=tr("un client muni d'un certificat signé par la CA et de ta.key se connecte au serveur"),
        )
        self.add_grade_element(
            title=no_tr("wan_chiffre"), max_grade=2, grade_part=part3,
            grade=int(bool(udp_1194)) + int(bool(udp_1194) and not clear_icmp),
            description=tr("sur le wan : trafic UDP {port} du nomade vers srv, aucun ICMP en clair du nomade vers le VPN ou les LAN").format(port=VPN_PORT),
        )
        self.add_grade_element(
            title=no_tr("q_serveur"), max_grade=3, grade_part=part3,
            grade=int(_norm(q3.get("log_ok")) == "initialization sequence completed" and _norm(q3.get("wan_seen")).startswith("des datagrammes udp"))
                  + int(_norm(q3.get("tls_crypt")).startswith("chiffre et authentifie"))
                  + int("se faire passer" in _norm(q3.get("rct")) and _norm(q3.get("tun_addr")).startswith("une adresse du réseau")),
            description=tr("journal, trafic observé, tls-crypt, remote-cert-tls, adresse du tunnel"),
        )

        # =====================================================================
        # Partie 4 — Accès au LAN du site A
        # =====================================================================
        part4 = self.add_grade_part(no_tr("partie4"), tr("Partie 4 — Accès au réseau du site A depuis le nomade"))
        q4_answers = {"secret": d.secret_m1, "src_seen": "l'adresse VPN du nomade",
                      "return": "m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par tun0"}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("push route et forwarding"),
            hash="319937fddbfa2b60",
            description=tr("""
Le nomade doit atteindre les machines du site A (`ca`, `m1`, réseau `{lana}`).

1. Sur `srv`, ajoutez à `server.conf` : `push "route {lana_addr} {lana_mask}"` et relancez le
   serveur (`systemctl restart openvpn-server@server`). Sur `nomade`, attendez la reconnexion
   (journal) et regardez `ip route`.
2. `ping {m1}` depuis `nomade` : pourquoi cela ne marche-t-il pas encore ? Activez le routage sur
   `srv` : `sysctl -w net.ipv4.ip_forward=1` (et rendez-le persistant dans `/etc/sysctl.d/`).
3. Depuis `nomade` : `curl http://{m1}/secret.txt` et `curl http://{m1}/` (la page affiche
   l'adresse du client telle que `m1` la voit). Vérifiez aussi `ping ca`.
""").format(lana=lana, lana_addr=lana.network_address, lana_mask=_mask(lana), m1=d.ips.m1.ip)
            + hint(tr("""
**Indice 1.** Le premier cas de la section @@ref:routing@@ (« Du client vers un réseau derrière le
serveur ») donne les trois conditions à réunir. L'effet de `push "route …"` est dans le tableau du
serveur de la section @@ref:modes@@.
"""))
            + hint(tr("""
**Indice 2.**

- `Unrecognized option or missing or extra parameter(s) in server.conf` … `push` : les guillemets autour
  de `route …` manquent. Un `echo push "route …"` les enlève : utilisez un éditeur, ou mettez toute la
  ligne entre apostrophes.
- La route vers `{lana}` n'apparaît chez `nomade` qu'à sa **reconnexion**, quelques secondes après le
  redémarrage du serveur.
- La route est là mais `ping {m1}` ne répond pas : laissez-le tourner et lancez `tcpdump -ni eth1 icmp`
  sur `srv`. Aucun paquet n'en sort : `srv` les reçoit par le tunnel et ne les transmet pas.
- `sysctl net.ipv4.ip_forward` sur `srv` doit afficher `1`.
""").format(lana=lana, m1=d.ips.m1.ip), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
push "route {lana_addr} {lana_mask}"
```

puis :

```
systemctl restart openvpn-server@server
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ip route
ping -c 3 {m1}
curl http://{m1}/secret.txt
curl http://{m1}/
```
""").format(lana_addr=lana.network_address, lana_mask=_mask(lana), m1=d.ips.m1.ip), level=3)
            + tr("""
- phrase lue dans `http://m1/secret.txt` : @@{secret:.+}@@
- l'adresse « client » affichée par `http://m1/` est : @@{src_seen:>l'adresse VPN du nomade|l'adresse publique du nomade|l'adresse de srv sur lana}@@
- pourquoi la réponse de `m1` retrouve-t-elle le nomade sans route ajoutée sur `m1` ?
  @@{return:>m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par son interface tun>>>m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par tun0|srv fait du NAT vers lana|le nomade est directement sur lana}@@
""")
            + hint(tr("""
**Indice 1.** La phrase est le texte que renvoie le premier `curl`, à recopier en entier. Pour la
deuxième réponse, cherchez l'adresse de la ligne `client=` parmi celles qu'affiche `ip -br -4 a` sur
`nomade`, puis sur `srv`. Pour la troisième, suivez la réponse de `m1` pas à pas : lancez `ip route` sur
`m1`, puis sur la machine suivante.
"""))
            + instructor(tr("""
**Solution.** Dans `server.conf` : `push "route {lana_addr} {lana_mask}"`, puis sur `srv`
`sysctl -w net.ipv4.ip_forward=1` et `echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf`.

- Sans forwarding, `srv` reçoit les paquets du nomade pour `m1` par le tunnel (`ip route` dit laquelle de
  ses interfaces `tun` porte `{vpn}` : `tun1` si celui de la partie 1 tourne) mais ne les transmet pas sur
  `eth1`. Le retour marche parce que `m1` envoie sa réponse à son routeur par défaut `srv`
  ({srv_lana}), qui a une route vers `{vpn}` par cette même interface (ajoutée par `server`).
- `m1` voit l'adresse **VPN** du nomade (une adresse de `{vpn}`) : pas de NAT à cette étape.
- Évalué : la directive `push route`, la route vers `{lana}` par `tun0` sur `nomade`, `ip_forward` sur
  `srv`, un `ping` de `nomade` vers `m1`, et la page `http://{m1}/` vue du nomade (adresse client dans `{vpn}`).
- Phrase secrète : « {secret} ».
""").format(lana_addr=lana.network_address, lana_mask=_mask(lana), srv_lana=d.ips.srv_lana.ip, vpn=vpn_net,
            lana=lana, m1=d.ips.m1.ip, secret=d.secret_m1)),
            cheat_answers={"final": q4_answers},
        )

        m1_client = re.search(r"client=(\S+)", curl_m1 or "")
        m1_sees_vpn = m1_client is not None and IPv4Interface(f"{m1_client.group(1)}/32").ip in vpn_net
        self.add_grade_element(
            title=no_tr("push_route_lana"), max_grade=2, grade_part=part4,
            grade=2 * int(pushes(srv_conf, 'route', str(lana.network_address), _mask(lana))),
            description=tr("server.conf pousse la route vers {lana}").format(lana=lana),
        )
        self.add_grade_element(
            title=no_tr("nomade_route_lana"), max_grade=1, grade_part=part4,
            grade=int(_route_dev(routes['nomade'], lana).startswith('tun')),
            description=tr("nomade a une route vers {lana} par tun0").format(lana=lana),
        )
        self.add_grade_element(
            title=no_tr("srv_forward"), max_grade=1, grade_part=part4,
            grade=int(forward['srv']),
            description=tr("routage des paquets (ip_forward) activé sur srv"),
        )
        self.add_grade_element(
            title=no_tr("nomade_ping_m1"), max_grade=2, grade_part=part4,
            grade=2 * int(ping_nomade_m1),
            description=tr("ping de nomade vers m1 à travers le tunnel"),
        )
        self.add_grade_element(
            title=no_tr("m1_voit_adresse_vpn"), max_grade=1, grade_part=part4,
            grade=int(m1_sees_vpn),
            description=tr("http://m1/ vu du nomade affiche son adresse VPN (pas de NAT vers lana)"),
        )
        self.add_grade_element(
            title=no_tr("q_lan"), max_grade=3, grade_part=part4,
            grade=2 * int(_norm(q4.get("secret")) == _norm(d.secret_m1))
                  + int(_norm(q4.get("src_seen")).startswith("l'adresse vpn") and _norm(q4.get("return")).startswith("m1 a srv")),
            description=tr("phrase secrète de m1, adresse vue par m1, chemin du retour"),
        )

        # =====================================================================
        # Partie 5 — Site à site
        # =====================================================================
        part5 = self.add_grade_part(no_tr("partie5"), tr("Partie 5 — Site à site : le réseau du site B"))
        q5_answers = {"secret": d.secret_m2, "iroute": "OpenVPN : quel client est la passerelle de ce réseau",
                      "route": "le noyau du serveur : envoyer ces paquets dans tun0",
                      "ccd_push": "gwb aurait une route vers son propre LAN par le tunnel"}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("gwb client du serveur, iroute"),
            hash="60c7479321de0689",
            description=tr("""
La passerelle `gwb` du site B devient un client du serveur, et tout `lanb` (`{lanb}`) doit
dialoguer avec `lana`.

1. Transférez sur `gwb`, dans `/etc/openvpn/client/`, les fichiers `ca.crt`, `siteb.crt`,
   `siteb.key`, `ta.key` ; écrivez `/etc/openvpn/client/siteb.conf` sur le modèle de
   `nomade.conf` et démarrez `openvpn-client@siteb`. Vérifiez dans le fichier d'état de `srv`
   que `siteb` est connecté et que `gwb` a reçu la route vers `lana`.
2. Sur `srv`, déclarez que `lanb` est derrière ce client : dans `server.conf`,
   `client-config-dir ccd` et `route {lanb_addr} {lanb_mask}` ; créez
   `/etc/openvpn/server/ccd/siteb` contenant `iroute {lanb_addr} {lanb_mask}` ; relancez le
   serveur et regardez `ip route` sur `srv` et le fichier d'état (`ROUTING_TABLE`).
3. Activez le routage sur `gwb` (`ip_forward`, persistant). Testez `ping {m1}` depuis `m2`,
   `ping {m2}` depuis `m1`.
4. Le nomade doit aussi joindre `lanb`, mais la route ne doit être poussée qu'à lui (pas à
   `gwb`) : créez `/etc/openvpn/server/ccd/nomade` contenant
   `push "route {lanb_addr} {lanb_mask}"`, relancez, puis depuis `nomade` : `ping {m2}` et
   `curl http://{m2}/secret.txt`.
""").format(lanb=lanb, lanb_addr=lanb.network_address, lanb_mask=_mask(lanb), m1=d.ips.m1.ip, m2=d.ips.m2.ip)
            + hint(tr("""
**Indice 1.** Le cas « Site à site » de la section @@ref:routing@@ dit ce que le serveur doit apprendre
et pourquoi le nomade reçoit sa route à part. Les fichiers par client (`client-config-dir`) sont dans le
tableau du serveur de la section @@ref:modes@@, le contenu du fichier d'état dans la section
@@ref:config@@.
"""))
            + hint(tr("""
**Indice 2.**

- `--client-config-dir fails with 'ccd': No such file or directory` : créez le répertoire avant de
  relancer le serveur.
- Un fichier de `ccd` porte exactement le nom du certificat (`siteb`, `nomade`), sans extension.
  `Could not access file 'ccd/siteb': Permission denied` : le serveur tourne sous `nobody`, le fichier
  doit être lisible par tous (mode `644`).
- `ping` entre `m1` et `m2` : il échoue tant que les étapes 2 **et** 3 ne sont pas terminées. Contrôlez
  les trois maillons : la ligne `ROUTING_TABLE,{lanb},siteb` du fichier d'état, la route vers `{lanb}`
  dans `ip route` sur `srv`, et `sysctl net.ipv4.ip_forward` sur `gwb`.
- Chaque client lit ses routes à la connexion : après une modification dans `ccd`, relancez le serveur
  et attendez une dizaine de secondes.
- `Redirect Host` dans le `ping` de `nomade` vers `m2` n'est pas une panne : `srv` signale qu'il renvoie
  le paquet par l'interface où il l'a reçu. `ping` compte ce message comme une erreur ; une ligne
  `bytes from` suffit.
""").format(lanb=lanb), level=2)
            + hint(tr("""
**Indice 3.** Sur `ca` :

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/siteb.crt pki/private/siteb.key ta.key /shared/
```

Sur `gwb`, dans `/etc/openvpn/client/siteb.conf` :

```
{client_conf}```

puis :

```
cd /shared
cp ca.crt siteb.crt siteb.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/siteb.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@siteb
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
client-config-dir ccd
route {lanb_addr} {lanb_mask}
```

puis :

```
cd /etc/openvpn/server
mkdir -p ccd
echo 'iroute {lanb_addr} {lanb_mask}' > ccd/siteb
echo 'push "route {lanb_addr} {lanb_mask}"' > ccd/nomade
chmod 644 ccd/siteb ccd/nomade
systemctl restart openvpn-server@server
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ping -c 3 {m2}
curl http://{m2}/secret.txt
```
""").format(client_conf=self.net_scheme.client_conf('siteb'), lanb_addr=lanb.network_address,
                  lanb_mask=_mask(lanb), m2=d.ips.m2.ip), level=3)
            + tr("""
- phrase lue dans `http://m2/secret.txt` depuis `nomade` : @@{secret:.+}@@
- `iroute` dans `ccd/siteb` renseigne : @@{iroute:>OpenVPN : quel client est la passerelle de ce réseau|le noyau du serveur : envoyer ces paquets dans le tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|le client : la route à installer chez lui}@@
- `route` dans `server.conf` renseigne : @@{route:>le noyau du serveur : envoyer ces paquets dans le tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|OpenVPN : quel client est la passerelle de ce réseau|le client : la route à installer chez lui}@@
- si la ligne `push "route …"` vers `lanb` était dans `server.conf` plutôt que dans `ccd/nomade` :
  @@{ccd_push:>gwb aurait une route vers son propre LAN par le tunnel|rien ne changerait|le nomade perdrait sa route vers lana}@@
""")
            + hint(tr("""
**Indice 1.** La phrase est le texte que renvoie `curl` depuis `nomade`. `iroute` et `route` sont
expliquées côte à côte dans le cas « Site à site » de la section @@ref:routing@@. Pour la dernière
réponse, demandez-vous quels clients reçoivent un `push` écrit dans `server.conf`, puis regardez dans
`ip route`, sur `gwb`, comment cette machine joint déjà `lanb`.
"""))
            + instructor(tr("""
**Solution.** `/etc/openvpn/client/siteb.conf` sur `gwb` :

```
{client_conf}```

Sur `srv`, dans `server.conf` : `client-config-dir ccd` et `route {lanb_addr} {lanb_mask}` ;
`/etc/openvpn/server/ccd/siteb` : `{ccd_siteb}` ; `/etc/openvpn/server/ccd/nomade` :
`{ccd_nomade}` ; `sysctl -w net.ipv4.ip_forward=1` sur `gwb`.

- `iroute` est le routage **interne** d'OpenVPN (vers quel client envoyer un paquet que le noyau lui confie),
  `route` celui du **noyau** (envoyer dans l'interface `tun` du serveur les paquets pour `lanb`). Les deux
  sont nécessaires.
  Le fichier d'état montre alors `ROUTING_TABLE,{lanb},siteb,…`.
- `m2` → `m1` : `gwb` (routeur par défaut de `m2`) a reçu la route vers `lana` par le tunnel (`push route`
  de la partie 4), `srv` route vers `eth1`. `m1` → `m2` : `srv` (routeur par défaut de `m1`) envoie dans
  le tunnel (`route`), OpenVPN choisit le client `siteb` (`iroute`), `gwb` route vers `eth1`.
- Sur `srv` comme sur `gwb`, le tunnel de la partie 1 tient `tun0` : celui-ci est `tun1`.
- `nomade` → `m2` : route poussée par `ccd/nomade`, puis `srv` route entre ses deux clients grâce à
  `ip_forward` (sans `client-to-client`).
- Évalué : `siteb` dans le fichier d'état, `client-config-dir` + `iroute`, `route` + la route du noyau de
  `srv` vers `{lanb}` par une interface `tun`, `ROUTING_TABLE`, `ip_forward` sur `gwb`, la route de `gwb`
  vers `lana` par une interface `tun`, les trois `ping` (`m2`→`m1`, `m1`→`m2`, `nomade`→`m2`).
- Phrase secrète de `m2` : « {secret} ».
""").format(client_conf=self.net_scheme.client_conf('siteb'), lanb_addr=lanb.network_address, lanb_mask=_mask(lanb),
            ccd_siteb=self.net_scheme.ccd_siteb().strip(), ccd_nomade=self.net_scheme.ccd_nomade(part=5).strip(), lanb=lanb,
            secret=d.secret_m2)),
            cheat_answers={"final": q5_answers},
        )

        siteb_remote = config_args(siteb_conf, 'remote') or []
        self.add_grade_element(
            title=no_tr("siteb_connecte"), max_grade=2, grade_part=part5,
            grade=int('siteb' in status['clients'])
                  + int('client' in siteb_conf and len(siteb_remote) >= 2 and _same_ip(siteb_remote[0], d.ips.srv_wan)
                        and config_has(siteb_conf, 'remote-cert-tls', 'server') and 'tls-crypt' in siteb_conf),
            description=tr("siteb connecté (fichier d'état) ; siteb.conf : client, remote, remote-cert-tls server, tls-crypt"),
        )
        self.add_grade_element(
            title=no_tr("ccd_iroute"), max_grade=2, grade_part=part5,
            grade=int('client-config-dir' in srv_conf) + int(config_has(ccd_siteb, 'iroute', str(lanb.network_address), _mask(lanb))),
            description=tr("client-config-dir dans server.conf ; iroute {lanb} dans ccd/siteb").format(lanb=lanb),
        )
        self.add_grade_element(
            title=no_tr("srv_route_lanb"), max_grade=2, grade_part=part5,
            grade=int(config_has(srv_conf, 'route', str(lanb.network_address), _mask(lanb)))
                  + int(_route_dev(routes['srv'], lanb).startswith('tun')),
            description=tr("route {lanb} dans server.conf et dans la table de routage de srv (par son interface tun)").format(lanb=lanb),
        )
        self.add_grade_element(
            title=no_tr("status_routing_table"), max_grade=1, grade_part=part5,
            grade=int(status_route_owner(status, str(lanb)) == 'siteb'),
            description=tr("la table de routage interne du serveur (fichier d'état) associe {lanb} à siteb").format(lanb=lanb),
        )
        self.add_grade_element(
            title=no_tr("gwb_forward_route"), max_grade=2, grade_part=part5,
            grade=int(forward['gwb']) + int(_route_dev(routes['gwb'], lana).startswith('tun')),
            description=tr("ip_forward sur gwb ; route de gwb vers lana par le tunnel (poussée par le serveur)"),
        )
        self.add_grade_element(
            title=no_tr("ping_site_a_site"), max_grade=6, grade_part=part5,
            grade=2 * int(ping_m2_m1) + 2 * int(ping_m1_m2) + 2 * int(ping_nomade_m2),
            description=tr("ping m2 → m1, m1 → m2 et nomade → m2 à travers les tunnels"),
        )
        self.add_grade_element(
            title=no_tr("q_site"), max_grade=2, grade_part=part5,
            grade=int(_norm(q5.get("secret")) == _norm(d.secret_m2))
                  + int(_norm(q5.get("iroute")).startswith("openvpn") and _norm(q5.get("route")).startswith("le noyau")
                        and _norm(q5.get("ccd_push")).startswith("gwb aurait")),
            description=tr("phrase secrète de m2 ; iroute, route et push par client"),
        )

        # =====================================================================
        # Partie 6 — Tunnel complet et NAT
        # =====================================================================
        part6 = self.add_grade_part(no_tr("partie6"), tr("Partie 6 — Tunnel complet pour le nomade et NAT"))
        q6_answers = {"def1": "deux routes 0.0.0.0/1 et 128.0.0.0/1, plus précises que la route par défaut qui reste en place",
                      "inet_sees": str(d.ips.srv_wan.ip), "nat": "Internet n'a pas de route vers le réseau du VPN : les réponses ne reviendraient pas",
                      "gwb_default": str(d.ips.inet_wan.ip)}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("redirect-gateway def1 et NAT sur srv"),
            hash="628e667544892d6d",
            description=tr("""
Depuis son hôtel, le nomade veut que **tout** son trafic, y compris vers Internet, passe par le
VPN de l'entreprise (`web`, `{web}`, est un serveur web « sur Internet », derrière le routeur
`inet` du fournisseur d'accès).

**1.** Depuis `nomade`, `curl http://{web}/` : quelle adresse client `web` voit-il ? Notez `ip route`.

**2.** Sur `srv`, ajoutez à `/etc/openvpn/server/ccd/nomade` la ligne `push "redirect-gateway def1"`
(au nomade seulement : la passerelle `gwb` doit garder sa route par défaut) et relancez le
serveur. Sur `nomade`, après reconnexion, lisez `ip route` et refaites le `curl` : pourquoi
échoue-t-il ?

**3.** Sur `srv`, faites du **NAT** pour le trafic venant du VPN vers le `wan` :

```
nft add table ip nat
nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}'
nft add rule ip nat postrouting ip saddr {vpn} oifname eth0 masquerade
```

(ou écrivez ces règles dans `/etc/nftables.conf` et chargez-le avec `nft -f`). Refaites le
`curl` depuis `nomade` et vérifiez que `gwb` a toujours sa route par défaut.
""").format(web=d.ips.web.ip, vpn=vpn_net)
            + hint(tr("""
**Indice 1.** Le cas « Tunnel complet » de la section @@ref:routing@@ explique les routes que le client
ajoute, et la règle que le serveur doit appliquer aux paquets qui sortent vers Internet.
"""))
            + hint(tr("""
**Indice 2.**

- `ip route` sur `nomade` n'a pas changé une dizaine de secondes après le redémarrage du serveur :
  `ccd/nomade` n'a pas été lu (nom du fichier, mode `644`), ou la ligne n'y est pas.
- Pendant le `curl` qui échoue, lancez `tcpdump -ni eth0 host {web}` sur `srv` : des demandes partent,
  rien ne revient. Regardez leur adresse source.
- `syntax error near unexpected token` à `nft add chain` : les apostrophes autour de la commande
  manquent, le shell lit lui-même les accolades et le `;`.
- `nft list ruleset` sur `srv` doit montrer la règle une seule fois ; tapée deux fois, elle y est en
  double.
- `gwb` reçoit lui aussi de nouvelles routes : la directive est dans `server.conf` ; sa place est dans
  `ccd/nomade`.
""").format(web=d.ips.web.ip), level=2)
            + hint(tr("""
**Indice 3.** Sur `srv`, le fichier `/etc/openvpn/server/ccd/nomade` devient :

```
{ccd_nomade}```

et `/etc/nftables.conf` contient :

```
{nft}```

puis :

```
chmod 644 /etc/openvpn/server/ccd/nomade
nft -f /etc/nftables.conf
systemctl restart openvpn-server@server
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ip route
curl http://{web}/
```
""").format(ccd_nomade=self.net_scheme.ccd_nomade(), nft=self.net_scheme.nft_nat(), web=d.ips.web.ip), level=3)
            + tr("""
- `redirect-gateway def1` installe chez le client : @@{def1:>deux routes 0.0.0.0/1 et 128.0.0.0/1, plus précises que la route par défaut qui reste en place|une nouvelle route par défaut à la place de l'ancienne|une route vers le réseau du serveur seulement}@@
- adresse client affichée par `http://web/` depuis `nomade` une fois le tunnel complet et le NAT en place : @@{inet_sees:[0-9.]+}@@
- pourquoi le NAT est-il nécessaire ? @@{nat:>Internet n'a pas de route vers le réseau du VPN : les réponses ne reviendraient pas|OpenVPN ne peut pas chiffrer les paquets vers Internet|le nomade n'a pas de route par défaut}@@
- routeur par défaut de `gwb` après cette partie : @@{gwb_default:[0-9.]+}@@
""")
            + hint(tr("""
**Indice 1.** Pour la première réponse, comparez `ip route` sur `nomade` avant et après l'étape 2 :
quelles lignes sont nouvelles, l'ancienne route par défaut est-elle encore là ? La deuxième est la
valeur de `client=` dans le dernier `curl`. Pour le NAT, pensez au chemin du **retour** : à quelle
adresse `web` répond-il, et qui connaît ce réseau ? La dernière est dans la ligne `default` de
`ip route`, sur `gwb`.
"""))
            + instructor(_with_answers(tr("""
**Solution.** `/etc/openvpn/server/ccd/nomade` :

```
{ccd_nomade}```

et sur `srv` (fichier `/etc/nftables.conf`, chargé par `nft -f /etc/nftables.conf`) :

```
{nft}```

- Avant : `web` voit `{nomade}` (le nomade sort par `inet` directement). Après `def1` : `ip route` sur
  `nomade` montre `0.0.0.0/1` et `128.0.0.0/1` via `{vpn_srv}` (`tun0`) et une route hôte `{srv_wan}` via
  `{inet}` (l'ancienne passerelle) pour que le tunnel lui-même reste joignable ; la route par défaut
  d'origine est conservée. Sans NAT, `web` reçoit des paquets de source `{vpn}` et ni lui ni `inet` n'ont de
  route de retour vers ce réseau. Avec le `masquerade`, `web` voit `{srv_wan}`.
- `gwb` garde `default via {inet}` : la redirection n'est poussée qu'au nomade (`ccd/nomade`).
- Évalué : la directive dans `ccd/nomade`, les deux routes `/1` par `tun0` sur `nomade`, la route par défaut
  intacte sur `gwb`, une règle `masquerade` (ou `snat` vers une adresse) dans le jeu de règles de `srv`,
  `curl http://{web}/` depuis `nomade` affichant `client={srv_wan}`, et sur le `wan` aucune requête TCP 80
  vers `web` partant de `{nomade}` mais des requêtes TCP 80 de `{srv_wan}`.
- Réponses : {def1} ; {inet_sees} ; {nat} ; {gwb_default}.
"""), q6_answers, ccd_nomade=self.net_scheme.ccd_nomade(), nft=self.net_scheme.nft_nat(), nomade=d.ips.nomade.ip,
            vpn_srv=d.ips.vpn_srv.ip, srv_wan=d.ips.srv_wan.ip, inet=d.ips.inet_wan.ip, web=d.ips.web.ip, vpn=vpn_net)),
            cheat_answers={"final": q6_answers},
        )

        web_client = re.search(r"client=(\S+)", curl_web or "")
        half1 = routes['nomade'].get(('0.0.0.0', 1), ('', '', 0))
        half2 = routes['nomade'].get(('128.0.0.0', 1), ('', '', 0))
        gwb_default = routes['gwb'].get(('0.0.0.0', 0), ('', '', 0))
        # Docker's embedded DNS installs `snat to :53` rules in every container: only a masquerade
        # or a source NAT to an address counts.
        nat_ok = (ruleset_mentions(ruleset, 'masquerade') or 'MASQUERADE' in (iptables_nat or '')
                  or re.search(r'\bsnat to \d+\.\d+\.\d+\.\d+', ruleset or '') is not None
                  or re.search(r'-j SNAT --to-source \d', iptables_nat or '') is not None)
        http_from_nomade = frames_matching(frames, src=d.ips.nomade.ip, dst=d.ips.web.ip, proto='TCP', dport=80)
        http_from_srv = frames_matching(frames, src=d.ips.srv_wan.ip, dst=d.ips.web.ip, proto='TCP', dport=80)
        self.add_grade_element(
            title=no_tr("ccd_redirect_gateway"), max_grade=2, grade_part=part6,
            grade=2 * int(pushes(ccd_nomade, 'redirect-gateway', 'def1')),
            description=tr("ccd/nomade pousse redirect-gateway def1 (au nomade seulement)"),
        )
        self.add_grade_element(
            title=no_tr("nomade_routes_def1"), max_grade=2, grade_part=part6,
            grade=int(half1[1].startswith('tun')) + int(half2[1].startswith('tun')),
            description=tr("routes 0.0.0.0/1 et 128.0.0.0/1 par tun0 sur nomade"),
        )
        # gwb has its default route via inet from the start: it counts once the nomad's full tunnel is pushed
        self.add_grade_element(
            title=no_tr("gwb_route_defaut"), max_grade=1, grade_part=part6,
            grade=int(pushes(ccd_nomade, 'redirect-gateway', 'def1') and gwb_default[0] == str(d.ips.inet_wan.ip)),
            description=tr("ccd/nomade pousse redirect-gateway, et gwb a gardé sa route par défaut vers inet (pas de tunnel complet pour le site B)"),
        )
        self.add_grade_element(
            title=no_tr("srv_nat"), max_grade=2, grade_part=part6,
            grade=2 * int(nat_ok),
            description=tr("règle masquerade (nftables ou iptables) sur srv"),
        )
        self.add_grade_element(
            title=no_tr("nomade_internet_via_vpn"), max_grade=3, grade_part=part6,
            grade=3 * int(web_client is not None and _same_ip(web_client.group(1), d.ips.srv_wan)),
            description=tr("http://web/ vu du nomade affiche l'adresse publique de srv : tout le trafic passe par le VPN"),
        )
        self.add_grade_element(
            title=no_tr("wan_http_tunnel"), max_grade=2, grade_part=part6,
            grade=int(bool(http_from_srv)) + int(bool(http_from_srv) and not http_from_nomade),
            description=tr("sur le wan : requêtes TCP 80 vers web depuis srv, aucune depuis l'adresse publique du nomade"),
        )
        self.add_grade_element(
            title=no_tr("q_full"), max_grade=2, grade_part=part6,
            grade=int(_norm(q6.get("def1")).startswith("deux routes") and _same_ip(q6.get("inet_sees"), d.ips.srv_wan))
                  + int(_norm(q6.get("nat")).startswith("internet n'a pas") and _same_ip(q6.get("gwb_default"), d.ips.inet_wan)),
            description=tr("def1, adresse vue par web, rôle du NAT, route par défaut de gwb"),
        )

        # =====================================================================
        # Partie 7 — Révocation
        # =====================================================================
        part7 = self.add_grade_part(no_tr("partie7"), tr("Partie 7 — Révocation d'un certificat (CRL)"))
        q7_answers = {"letter": "R", "log": "VERIFY ERROR … certificate revoked / CRL CHECK FAILED",
                      "restart": "non : la CRL est relue à chaque connexion si le fichier a changé",
                      "session": "non, à la prochaine renégociation TLS (reneg-sec) ou au redémarrage du serveur"}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Révocation du certificat ancien"),
            hash="1d1a008a039559a3",
            description=tr("""
Le portable de l'utilisateur `ancien` a été volé : son certificat doit être refusé.

1. Sur `ca` : `./easyrsa revoke ancien` puis `./easyrsa gen-crl`. Lisez `pki/index.txt` et
   `openssl crl -in pki/crl.pem -noout -text`.
2. Transférez `pki/crl.pem` sur `srv` dans `/etc/openvpn/server/crl.pem` — en mode **644** : le
   serveur tourne sous `nobody` et relit ce fichier — et ajoutez `crl-verify crl.pem` à
   `server.conf` ; relancez le serveur.
3. Vérifiez que `nomade` et `siteb` se reconnectent, puis testez le certificat révoqué, par
   exemple depuis `nomade`, avec le certificat et la clé de `ancien` copiés dans `/root` sous les noms
   `ancien.crt` et `ancien.key`. `revoke` a déplacé le certificat dans `pki/revoked/certs_by_serial/`,
   sous son numéro de série ; la clé est restée dans `pki/private/`. Lancez :
   `openvpn --client --dev tun --proto udp --remote {srv_wan} {vpn_port} --nobind --ca
   /etc/openvpn/client/ca.crt --cert /root/ancien.crt --key /root/ancien.key --tls-crypt
   /etc/openvpn/client/ta.key --remote-cert-tls server --route-nopull --verb 3` (arrêt par
   Ctrl-C), en regardant le journal du serveur.
""").format(srv_wan=d.ips.srv_wan.ip, vpn_port=VPN_PORT)
            + hint(tr("""
**Indice 1.** Les deux commandes d'easy-rsa et la directive du serveur sont dans la section @@ref:pki@@
(le point sur la révocation), avec le mode que doit avoir le fichier. Les messages d'un certificat
refusé sont dans la section @@ref:diagnostic@@.
"""))
            + hint(tr("""
**Indice 2.**

- L'ordre compte : une CRL créée **avant** la révocation ne contient pas le certificat. Le
  `Serial Number` qu'affiche `openssl crl` doit être celui de la ligne `ancien` de `pki/index.txt`.
- `cp: cannot stat 'pki/issued/ancien.crt'` : `revoke` l'a retiré de ce répertoire. Si
  `pki/revoked/certs_by_serial/` contient plusieurs fichiers, le bon porte le numéro de série de la ligne
  `ancien` de `pki/index.txt`.
- `--crl-verify fails with 'crl.pem': No such file or directory` : copiez le fichier avant de relancer
  le serveur.
- Plus aucun client ne se connecte et le journal du serveur dit `CRL: cannot read: crl.pem` : le fichier
  n'est pas lisible par `nobody`. `gen-crl` le crée en mode `600`, et `cp` garde ce mode.
- La sortie du client révoqué s'arrête après `VERIFY OK: depth=0, CN=srv`, sans dire pourquoi : la
  raison est dans le journal de `srv`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ca` (mot de passe `{passphrase}`, et `yes` pour confirmer) :

```
cd /root/easy-rsa
./easyrsa revoke ancien
./easyrsa gen-crl
cp pki/crl.pem /shared/
cp pki/revoked/certs_by_serial/*.crt /shared/ancien.crt
cp pki/private/ancien.key /shared/
```

Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
crl-verify crl.pem
```

puis :

```
cp /shared/crl.pem /etc/openvpn/server/
chmod 644 /etc/openvpn/server/crl.pem
systemctl restart openvpn-server@server
```

Sur `nomade`, copiez les deux fichiers, puis lancez la commande de l'étape 3 :

```
cp /shared/ancien.crt /shared/ancien.key /root/
```

et lisez la raison du refus sur `srv` :

```
journalctl -u openvpn-server@server | grep ancien
```
""").format(passphrase=d.ca_passphrase), level=3)
            + tr("""
- lettre qui marque un certificat révoqué dans `pki/index.txt` : @@{letter:>V|R|E}@@
- ce que le journal du **serveur** affiche pour le client révoqué : @@{log:>VERIFY ERROR … certificate revoked>>>VERIFY ERROR … certificate revoked / CRL CHECK FAILED|AUTH_FAILED|Initialization Sequence Completed|Options error}@@
- faut-il redémarrer le serveur après avoir recopié une nouvelle CRL ? @@{restart:>non : la CRL est relue à chaque connexion si le fichier a changé|oui, toujours|oui, et redémarrer aussi les clients}@@
- la révocation coupe-t-elle une session de `ancien` déjà ouverte ? @@{session:>non, à la prochaine renégociation TLS (reneg-sec) ou au redémarrage du serveur|oui, immédiatement|oui, au prochain paquet de données}@@
""")
            + hint(tr("""
**Indice 1.** La lettre est la première de la ligne `ancien` de `pki/index.txt`. La deuxième réponse se
lit dans le journal de `srv` pendant l'essai de l'étape 3. Les deux dernières sont dans la section
@@ref:pki@@, au point sur la révocation : quand le serveur relit-il le fichier, et quand vérifie-t-il de
nouveau un client déjà connecté ?
"""))
            + instructor(_with_answers(tr("""
**Solution.** Sur `ca` : `./easyrsa revoke ancien && ./easyrsa gen-crl && cp pki/crl.pem /shared/` ;
sur `srv` : `cp /shared/crl.pem /etc/openvpn/server/ && chmod 644 /etc/openvpn/server/crl.pem`, puis
`crl-verify crl.pem` dans `server.conf` et `systemctl restart openvpn-server@server`.

- `pki/index.txt` : la ligne de `ancien` commence par `R` (révoqué, avec la date) ; `openssl crl … -text`
  liste son numéro de série. Côté serveur : `VERIFY ERROR: depth=0, error=certificate revoked` puis
  `TLS Error`, et côté client la poignée de main échoue.
- Le fichier `crl.pem` est relu à chaque nouvelle connexion quand son horodatage change : pas de
  redémarrage, mais il faut recopier la CRL à chaque révocation. Elle doit être lisible par `nobody`
  (mode 644) : au démarrage, le serveur la lit encore en `root` ; mais dès que le fichier change pendant
  qu'il tourne, il la relit sous `nobody` et, s'il ne peut pas, refuse **tous** les clients.
- Évalué : `R` pour `ancien` dans `index.txt`, `crl.pem` signé par la CA contenant la série de `ancien`
  (sur `ca` et sur `srv`), `crl-verify` dans `server.conf`, et la sonde : refusée avec le certificat
  `ancien`, acceptée avec le sien.
- Réponses : {letter} ; {log} ; {restart} ; {session}.
"""), q7_answers)),
            cheat_answers={"final": q7_answers},
        )

        # the serial comes from the database: `revoke` moves the certificate out of pki/issued
        ancien_entries = index_entries(index, REVOKED)
        ancien_serial = normalize_serial(ancien_entries[-1]['serial']) if ancien_entries else ''
        crl_ok = eval_crl(self, 'ca', f"{PKI}/crl.pem", f"{PKI}/ca.crt")
        crl_serials = get_crl_revoked_serials(self, 'ca', f"{PKI}/crl.pem")
        srv_crl_serials = get_crl_revoked_serials(self, 'srv', f"{SRV_DIR}/crl.pem")
        srv_crl_mode = file_mode(self, 'srv', f"{SRV_DIR}/crl.pem")
        crl_arg = config_args(srv_conf, 'crl-verify') or []

        self.add_grade_element(
            title=no_tr("ancien_revoque"), max_grade=1, grade_part=part7,
            grade=int(any(e['status'] == 'R' for e in index_entries(index, REVOKED))),
            description=tr("le certificat ancien est marqué révoqué (R) dans pki/index.txt"),
        )
        self.add_grade_element(
            title=no_tr("crl_ca"), max_grade=2, grade_part=part7,
            grade=int(crl_ok) + int(bool(ancien_serial) and ancien_serial in crl_serials),
            description=tr("pki/crl.pem signé par la CA et contenant le numéro de série de ancien"),
        )
        self.add_grade_element(
            title=no_tr("crl_srv"), max_grade=2, grade_part=part7,
            grade=int(bool(crl_arg) and crl_arg[0].endswith('crl.pem'))
                  + int(bool(ancien_serial) and ancien_serial in srv_crl_serials and srv_crl_mode is not None
                        and bool(srv_crl_mode & 0o004)),
            description=tr("crl-verify dans server.conf ; crl.pem sur srv contient la série de ancien et reste lisible par nobody"),
        )
        self.add_grade_element(
            title=no_tr("sonde_revoque_refuse"), max_grade=3, grade_part=part7,
            grade=3 * int(probe_fresh.get('initialized', False) and not probe_revoked.get('initialized', True)),
            description=tr("le serveur refuse le certificat révoqué ancien (et accepte toujours un certificat valide)"),
        )
        self.add_grade_element(
            title=no_tr("q_crl"), max_grade=2, grade_part=part7,
            grade=int(_norm(q7.get("letter")) == "r" and "revoked" in _norm(q7.get("log")))
                  + int(_norm(q7.get("restart")).startswith("non") and _norm(q7.get("session")).startswith("non")),
            description=tr("index.txt, journal du serveur, relecture de la CRL, sessions ouvertes"),
        )


_TRANSLATIONS = {'en': {
    "OpenVPN : tunnels, PKI, accès distant, site à site": "OpenVPN: tunnels, PKI, remote access, site to site",
    """**Sommaire**
""": """**Contents**
""",
    "Pourquoi un VPN ?": "Why a VPN?",
    """

Un **réseau privé virtuel** (VPN, *Virtual Private Network*) relie des machines ou des réseaux
à travers un réseau que l'on ne contrôle pas — Internet — comme s'ils étaient sur un même réseau
privé. Les paquets IP du réseau privé sont **encapsulés** dans d'autres paquets qui traversent
Internet, et le contenu est **chiffré** : un observateur sur le chemin voit qu'un tunnel existe
entre deux adresses publiques, pas ce qui y circule.

Un VPN apporte trois garanties :

- **confidentialité** : les données sont chiffrées ;
- **intégrité** : un paquet modifié en route est rejeté ;
- **authentification** : chaque extrémité prouve son identité (certificat, clé, mot de passe).

Deux usages dominent :

| usage | exemple |
|-------|---------|
| **accès distant** (*road warrior*) | un portable en déplacement rejoint le réseau de l'entreprise |
| **site à site** | deux agences relient leurs réseaux locaux par leurs passerelles |

On distingue aussi les VPN de **niveau 2** (le tunnel transporte des trames Ethernet : les deux
côtés sont dans le même domaine de diffusion) et de **niveau 3** (le tunnel transporte des paquets
IP et se comporte comme un lien routé). Les principales technologies : **IPsec** (dans le noyau,
IKEv2 pour l'authentification et les clés, ESP pour les données ; complexe à configurer),
**WireGuard** (dans le noyau, clés statiques Curve25519, très simple, UDP seulement),
**OpenVPN** (en espace utilisateur, TLS, UDP ou TCP), les tunnels **SSH** (`ssh -w`, `-L`, `-D`)
et les VPN d'opérateur (MPLS).

**OpenVPN** (2001, James Yonan ; licence GPL) s'appuie sur la bibliothèque OpenSSL : il réutilise
**TLS** et les certificats **X.509** pour authentifier les pairs et négocier les clés, puis chiffre
chaque paquet. Il n'a besoin que d'un **seul port** (UDP 1194 par défaut, TCP possible, par exemple
TCP 443 pour passer un pare-feu), traverse le NAT, tourne sur tous les systèmes et fonctionne aussi
bien en point à point qu'en serveur pour des centaines de clients. Debian fournit la version 2.6.
""": """

A **virtual private network** (VPN) links machines or networks across a network one does not
control — the Internet — as if they were on one private network. The IP packets of the private
network are **encapsulated** in other packets that cross the Internet, and the content is
**encrypted**: an observer on the path sees that a tunnel exists between two public addresses, not
what flows through it.

A VPN provides three guarantees:

- **confidentiality**: the data is encrypted;
- **integrity**: a packet modified on the way is rejected;
- **authentication**: each end proves its identity (certificate, key, password).

Two uses dominate:

| use | example |
|-----|---------|
| **remote access** (*road warrior*) | a laptop on the move joins the company network |
| **site to site** | two branches link their local networks through their gateways |

VPNs are also divided into **layer 2** VPNs (the tunnel carries Ethernet frames: both sides are in
the same broadcast domain) and **layer 3** VPNs (the tunnel carries IP packets and behaves like a
routed link). The main technologies: **IPsec** (in the kernel, IKEv2 for authentication and keys,
ESP for the data; complex to configure), **WireGuard** (in the kernel, static Curve25519 keys, very
simple, UDP only), **OpenVPN** (in user space, TLS, UDP or TCP), **SSH** tunnels (`ssh -w`, `-L`,
`-D`) and carrier VPNs (MPLS).

**OpenVPN** (2001, James Yonan; GPL licence) builds on the OpenSSL library: it reuses **TLS** and
**X.509** certificates to authenticate the peers and negotiate the keys, then encrypts each packet.
It needs only **one port** (UDP 1194 by default, TCP possible, for example TCP 443 to get through
a firewall), traverses NAT, runs on every system and works equally well point to point and as a
server for hundreds of clients. Debian ships version 2.6.
""",
    "Le tunnel : encapsulation, `tun` et `tap`": "The tunnel: encapsulation, `tun` and `tap`",
    """

OpenVPN crée une **interface réseau virtuelle** : `tun0` (niveau 3, transporte des paquets IP) ou
`tap0` (niveau 2, transporte des trames Ethernet). Pour le système, c'est une interface comme une
autre : elle a une adresse, des routes y pointent. Ce que le noyau y envoie est lu par le processus
`openvpn` (par le périphérique `/dev/net/tun`), chiffré, puis émis dans un datagramme UDP vers le
pair ; ce qui arrive du pair est déchiffré et réinjecté dans `tun0` comme s'il venait du réseau.

```
 paquet émis par une application de nomade vers m1 :
 ┌────────────┬───────────────┬──────────────────────────────┐
 │ IP interne │ TCP/UDP/ICMP  │ données                      │  → routé vers tun0
 └────────────┴───────────────┴──────────────────────────────┘
                 chiffrement + authentification par openvpn
 ┌────────────┬─────┬───────────┬────────────────────────────┐
 │ IP externe │ UDP │ en-tête   │ paquet interne chiffré     │  → émis sur eth0
 │ nomade→srv │1194 │ OpenVPN   │ (illisible sur le wan)     │
 └────────────┴─────┴───────────┴────────────────────────────┘
```

L'encapsulation ajoute une quarantaine d'octets : un paquet interne de 1500 octets ne tient plus
dans une trame Ethernet. OpenVPN limite la taille des segments TCP avec `mssfix` (par défaut) et
peut fragmenter lui-même (`fragment`) ; l'interface `tun0` a un MTU de 1500 par défaut, que l'on
peut réduire (`tun-mtu`).

Dans ce TP tous les tunnels sont de niveau 3 (`dev tun`). Un tunnel `tap` sert lorsqu'il faut
transporter autre chose qu'IP ou étendre un domaine de diffusion (jeux en réseau, protocoles
non routables) : il coûte plus cher (diffusions, ARP dans le tunnel).
""": """

OpenVPN creates a **virtual network interface**: `tun0` (layer 3, carries IP packets) or `tap0`
(layer 2, carries Ethernet frames). For the system it is an interface like any other: it has an
address, routes point to it. What the kernel sends into it is read by the `openvpn` process
(through the `/dev/net/tun` device), encrypted, then sent in a UDP datagram to the peer; what
arrives from the peer is decrypted and injected back into `tun0` as if it came from the network.

```
 packet sent by an application of nomade to m1:
 ┌────────────┬───────────────┬──────────────────────────────┐
 │ inner IP   │ TCP/UDP/ICMP  │ data                         │  → routed to tun0
 └────────────┴───────────────┴──────────────────────────────┘
                 encryption + authentication by openvpn
 ┌────────────┬─────┬───────────┬────────────────────────────┐
 │ outer IP   │ UDP │ OpenVPN   │ encrypted inner packet     │  → sent on eth0
 │ nomade→srv │1194 │ header    │ (unreadable on the wan)    │
 └────────────┴─────┴───────────┴────────────────────────────┘
```

Encapsulation adds about forty bytes: an inner packet of 1500 bytes no longer fits in an Ethernet
frame. OpenVPN limits the size of TCP segments with `mssfix` (on by default) and can fragment by
itself (`fragment`); the `tun0` interface has an MTU of 1500 by default, which can be reduced
(`tun-mtu`).

In this lab every tunnel is a layer 3 tunnel (`dev tun`). A `tap` tunnel is used when something
other than IP must be carried or a broadcast domain extended (network games, non-routable
protocols): it costs more (broadcasts, ARP inside the tunnel).
""",
    "OpenVPN : canal de contrôle et canal de données": "OpenVPN: control channel and data channel",
    """

OpenVPN multiplexe deux flux sur le même port UDP :

- le **canal de contrôle** : une session **TLS** entre les deux pairs (poignée de main, certificats,
  échange des clés, renégociation périodique — `reneg-sec`, 3600 s par défaut). C'est là que
  chaque côté **prouve son identité** et que les clés de session sont établies ;
- le **canal de données** : les paquets du tunnel, chiffrés et authentifiés avec les clés de
  session par un algorithme négocié dans la liste `data-ciphers` (par défaut
  `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`). Un paquet altéré ou rejoué est jeté.

Trois façons d'authentifier les pairs sur le canal de contrôle :

| méthode | directives | usage |
|---------|------------|-------|
| **PKI** : chaque pair a un certificat signé par une autorité (CA) commune | `ca`, `cert`, `key` | le cas général, obligatoire au-delà de deux pairs |
| **empreintes** : chaque pair connaît l'empreinte SHA-256 du certificat (auto-signé) de l'autre | `peer-fingerprint` | deux ou trois machines, sans CA (OpenVPN ≥ 2.6) |
| **clé statique** partagée (`secret`) : pas de TLS | `secret` | obsolète (dépréciée, supprimée dans 2.7) |

Deux protections supplémentaires du canal de contrôle utilisent une **clé partagée** en plus de TLS
(`openvpn --genkey tls-crypt ta.key`) :

- `tls-auth ta.key` : chaque paquet de contrôle porte un HMAC calculé avec la clé ; un paquet sans
  HMAC valide est ignoré avant même d'atteindre la pile TLS. Protège le serveur des scans de port,
  des attaques par déni de service et des failles de la bibliothèque TLS ;
- `tls-crypt ta.key` : en plus, le canal de contrôle est **chiffré** : la poignée de main TLS et les
  certificats ne sont plus lisibles sur le réseau. À préférer aujourd'hui (`tls-crypt-v2` donne
  une clé par client).

Avec une PKI, `remote-cert-tls server` sur le client exige que le certificat présenté par le serveur
ait bien été émis **pour un serveur** (extension *extendedKeyUsage* = *TLS Web Server
Authentication*) : sans cela, n'importe quel client de la même CA pourrait se faire passer pour le
serveur. L'option symétrique `remote-cert-tls client` existe côté serveur.

`dh none` : les échanges de clés utilisent les courbes elliptiques (ECDH) et aucun fichier de
paramètres Diffie-Hellman (`dh2048.pem`, long à produire) n'est nécessaire.
""": """

OpenVPN multiplexes two streams on the same UDP port:

- the **control channel**: a **TLS** session between the two peers (handshake, certificates,
  key exchange, periodic renegotiation — `reneg-sec`, 3600 s by default). This is where each
  side **proves its identity** and where the session keys are established;
- the **data channel**: the packets of the tunnel, encrypted and authenticated with the session
  keys by an algorithm negotiated from the `data-ciphers` list (by default
  `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`). An altered or replayed packet is dropped.

Three ways to authenticate the peers on the control channel:

| method | directives | use |
|--------|------------|-----|
| **PKI**: each peer has a certificate signed by a common authority (CA) | `ca`, `cert`, `key` | the general case, mandatory beyond two peers |
| **fingerprints**: each peer knows the SHA-256 fingerprint of the other's (self-signed) certificate | `peer-fingerprint` | two or three machines, without a CA (OpenVPN ≥ 2.6) |
| shared **static key** (`secret`): no TLS | `secret` | obsolete (deprecated, removed in 2.7) |

Two additional protections of the control channel use a **shared key** on top of TLS
(`openvpn --genkey tls-crypt ta.key`):

- `tls-auth ta.key`: every control packet carries an HMAC computed with the key; a packet without
  a valid HMAC is ignored before it even reaches the TLS stack. It protects the server from port
  scans, denial-of-service attacks and flaws of the TLS library;
- `tls-crypt ta.key`: in addition, the control channel is **encrypted**: the TLS handshake and the
  certificates can no longer be read on the network. The one to prefer today (`tls-crypt-v2` gives
  one key per client).

With a PKI, `remote-cert-tls server` on the client requires the certificate presented by the
server to have been issued **for a server** (extension *extendedKeyUsage* = *TLS Web Server
Authentication*): without it, any client of the same CA could impersonate the server. The
symmetric option `remote-cert-tls client` exists on the server side.

`dh none`: the key exchanges use elliptic curves (ECDH) and no Diffie-Hellman parameter file
(`dh2048.pem`, slow to generate) is needed.
""",
    "Deux modes : point à point et serveur multi-clients": "Two modes: point to point and multi-client server",
    """

**Point à point** : deux pairs, une interface `tun` de chaque côté, adressée par
`ifconfig ADRESSE_LOCALE ADRESSE_DISTANTE`. Un côté est `tls-server` (il écoute, `port 1195`),
l'autre `tls-client` (il appelle : `remote ADRESSE PORT`, `nobind`). Le tunnel ne transporte que
ce que les routes y envoient ; sans directive `route`, seules les deux adresses du tunnel sont
joignables.

**Serveur** : la directive `server RÉSEAU MASQUE` transforme OpenVPN en serveur multi-clients. Elle
prend la première adresse du réseau pour `tun0`, attribue une adresse à chaque client qui se
connecte et lui **pousse** sa configuration (`push`). Les clients se déclarent avec `client`
(= `tls-client` + `pull` : accepter ce que le serveur pousse).

| directive serveur | effet |
|-------------------|-------|
| `server 10.8.0.0 255.255.255.0` | réseau du VPN ; le serveur prend `.1` |
| `topology subnet` | une adresse par client dans un seul /24 (le mode historique `net30` consommait un /30 par client ; `subnet` deviendra la valeur par défaut dans la version 2.7) |
| `push "route RÉSEAU MASQUE"` | route ajoutée chez chaque client (vers un réseau derrière le serveur) |
| `push "redirect-gateway def1"` | tout le trafic du client passe par le VPN (§ @@ref:routing@@) |
| `push "dhcp-option DNS ADRESSE"` | serveur DNS à utiliser (appliqué automatiquement sous Windows, par un script sous Linux) |
| `client-config-dir ccd` | un fichier par client, nommé d'après le **Common Name** de son certificat, lu à sa connexion |
| `iroute RÉSEAU MASQUE` (dans `ccd/NOM`) | « ce réseau est derrière ce client » : routage interne d'OpenVPN vers un client passerelle |
| `route RÉSEAU MASQUE` | route ajoutée dans la **table du noyau** du serveur vers `tun0` (à combiner avec `iroute`) |
| `client-to-client` | les clients se voient directement sans passer par le noyau du serveur (sinon : forwarding + pare-feu du serveur) |
| `keepalive 10 120` | `ping 10` + `ping-restart 120`, poussés aux clients : détection d'un pair muet |
| `persist-key`, `persist-tun` | garder clés et interface lors d'un redémarrage interne (nécessaire avec `user nobody`) |
| `user nobody`, `group nogroup` | abandonner les privilèges une fois le tunnel monté |
| `status FICHIER [n]` | état des clients connectés, réécrit toutes les *n* secondes |
| `verb 3` | verbosité du journal (0 silencieux … 4 détaillé, 6 et plus : débogage) |
| `explicit-exit-notify 1` | en UDP, prévenir le pair quand on s'arrête |

| directive client | effet |
|------------------|-------|
| `client` | mode client : accepter la configuration poussée |
| `remote ADRESSE PORT` | le serveur (plusieurs lignes `remote` = repli) |
| `proto udp`, `dev tun` | mêmes valeurs que le serveur |
| `nobind` | ne pas réserver de port source |
| `resolv-retry infinite` | réessayer la résolution du nom du serveur sans fin |
| `ca`, `cert`, `key`, `tls-crypt` | la PKI et la clé partagée |
| `remote-cert-tls server` | n'accepter qu'un certificat de serveur (§ @@ref:channels@@) |
| `route-nopull` | ignorer les routes poussées (tests) |

Un fichier de configuration peut **inclure** les clés et certificats entre balises
(`<ca> … </ca>`, `<cert>`, `<key>`, `<tls-crypt>`) : c'est le format « tout en un » des fichiers
`.ovpn` distribués aux utilisateurs.
""": """

**Point to point**: two peers, one `tun` interface on each side, addressed with
`ifconfig LOCAL_ADDRESS REMOTE_ADDRESS`. One side is `tls-server` (it listens, `port 1195`), the
other `tls-client` (it calls: `remote ADDRESS PORT`, `nobind`). The tunnel only carries what the
routes send into it; without a `route` directive, only the two addresses of the tunnel are
reachable.

**Server**: the `server NETWORK MASK` directive turns OpenVPN into a multi-client server. It takes
the first address of the network for `tun0`, assigns an address to each client that connects and
**pushes** its configuration to it (`push`). The clients declare themselves with `client`
(= `tls-client` + `pull`: accept what the server pushes).

| server directive | effect |
|------------------|--------|
| `server 10.8.0.0 255.255.255.0` | network of the VPN; the server takes `.1` |
| `topology subnet` | one address per client in a single /24 (the historical `net30` mode used up a /30 per client; `subnet` becomes the default in version 2.7) |
| `push "route NETWORK MASK"` | route added on every client (to a network behind the server) |
| `push "redirect-gateway def1"` | all the client's traffic goes through the VPN (§ @@ref:routing@@) |
| `push "dhcp-option DNS ADDRESS"` | DNS server to use (applied automatically on Windows, by a script on Linux) |
| `client-config-dir ccd` | one file per client, named after the **Common Name** of its certificate, read when it connects |
| `iroute NETWORK MASK` (in `ccd/NAME`) | "this network is behind this client": OpenVPN's internal routing to a gateway client |
| `route NETWORK MASK` | route added to the server's **kernel table**, through `tun0` (to be combined with `iroute`) |
| `client-to-client` | the clients reach each other directly without going through the server's kernel (otherwise: forwarding + the server's firewall) |
| `keepalive 10 120` | `ping 10` + `ping-restart 120`, pushed to the clients: detection of a silent peer |
| `persist-key`, `persist-tun` | keep the keys and the interface across an internal restart (needed with `user nobody`) |
| `user nobody`, `group nogroup` | drop the privileges once the tunnel is up |
| `status FILE [n]` | status of the connected clients, rewritten every *n* seconds |
| `verb 3` | verbosity of the log (0 silent … 4 detailed, 6 and above: debugging) |
| `explicit-exit-notify 1` | over UDP, notify the peer when stopping |

| client directive | effect |
|------------------|--------|
| `client` | client mode: accept the pushed configuration |
| `remote ADDRESS PORT` | the server (several `remote` lines = fallback) |
| `proto udp`, `dev tun` | same values as the server |
| `nobind` | do not bind a source port |
| `resolv-retry infinite` | retry resolving the server's name forever |
| `ca`, `cert`, `key`, `tls-crypt` | the PKI and the shared key |
| `remote-cert-tls server` | accept only a server certificate (§ @@ref:channels@@) |
| `route-nopull` | ignore the pushed routes (tests) |

A configuration file can **embed** the keys and certificates between tags (`<ca> … </ca>`,
`<cert>`, `<key>`, `<tls-crypt>`): this is the "all in one" format of the `.ovpn` files handed out
to users.
""",
    "La PKI avec easy-rsa": "The PKI with easy-rsa",
    """

**easy-rsa** (paquet `easy-rsa`) est le jeu de scripts d'OpenVPN autour d'`openssl` pour tenir une
petite autorité de certification. On travaille dans un répertoire de travail créé par
`make-cadir`, qui contient le script `easyrsa`, la configuration `openssl-easyrsa.cnf`, le fichier
`vars` (paramètres : `EASYRSA_REQ_CN`, `EASYRSA_CA_EXPIRE`, `EASYRSA_CERT_EXPIRE` — 825 jours par
défaut —, `EASYRSA_ALGO rsa|ec`, `EASYRSA_KEY_SIZE`…) et, après `init-pki`, le répertoire `pki/` :

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki                    # crée pki/ (vide)
./easyrsa build-ca                    # pki/ca.crt + pki/private/ca.key (mot de passe demandé ; `nopass` pour l'omettre)
./easyrsa gen-req srv nopass          # clé pki/private/srv.key + demande pki/reqs/srv.req
./easyrsa sign-req server srv         # certificat pki/issued/srv.crt, type « server »
./easyrsa gen-req nomade nopass
./easyrsa sign-req client nomade      # type « client »
./easyrsa build-server-full srv nopass    # raccourci : gen-req + sign-req server
./easyrsa build-client-full nomade nopass
./easyrsa revoke ancien               # marque le certificat révoqué (R dans pki/index.txt)
./easyrsa gen-crl                     # pki/crl.pem : liste de révocation signée par la CA
./easyrsa show-cert nomade            # lire un certificat émis
openvpn --genkey tls-crypt ta.key     # clé partagée pour tls-crypt (ou tls-auth)
```

- La **clé privée de la CA** (`pki/private/ca.key`) ne quitte jamais la machine de la CA ; son
  mot de passe est demandé à chaque signature. Les clés privées des serveurs et des clients
  (`pki/private/*.key`) sont créées sans mot de passe (`nopass`) pour que les services démarrent
  seuls ; le fichier doit être en mode `600`.
- Une **demande de signature** (CSR, `pki/reqs/NOM.req`) contient la clé publique et l'identité
  (le *Common Name*, CN) ; jamais la clé privée. La CA la signe et produit le certificat.
- Le **type** donné à `sign-req` (`server`, `client`, défini dans `x509-types/`) fixe les
  extensions : *extendedKeyUsage* `serverAuth` ou `clientAuth`, *keyUsage*. C'est ce que
  `remote-cert-tls server` vérifie.
- Le **Common Name** d'un client est son identité pour OpenVPN : nom du fichier `ccd/`, colonne du
  fichier d'état, journal. Chaque client doit avoir son propre certificat (sinon
  `duplicate-cn`, à éviter).
- La **révocation** : `revoke` puis `gen-crl` ; le serveur charge la liste avec
  `crl-verify crl.pem` et refuse les certificats qui y figurent. Le fichier est relu à chaque
  connexion si son horodatage a changé : il faut **recopier** la nouvelle CRL sur le serveur à
  chaque révocation, sans redémarrer OpenVPN. Avec `user nobody`, le fichier doit rester lisible
  par cet utilisateur (mode `644`). Une session déjà ouverte n'est coupée qu'à la prochaine
  renégociation TLS (`reneg-sec`, 1 h) ou au redémarrage du serveur.

Fichiers à transférer : vers le **serveur** `ca.crt`, `srv.crt`, `srv.key`, `ta.key` (et plus tard
`crl.pem`) ; vers chaque **client** `ca.crt`, `NOM.crt`, `NOM.key`, `ta.key`. En vrai, ces fichiers
voyagent par un canal sûr (`scp`, clé USB) ; dans ce TP, le répertoire `/shared` est monté dans
toutes les machines et sert de boîte aux lettres (`cp pki/ca.crt /shared/`, puis `cp /shared/ca.crt
/etc/openvpn/server/` sur l'autre machine).
""": """

**easy-rsa** (package `easy-rsa`) is OpenVPN's set of scripts around `openssl` for running a small
certificate authority. One works in a working directory created by `make-cadir`, which holds the
`easyrsa` script, the configuration `openssl-easyrsa.cnf`, the `vars` file (parameters:
`EASYRSA_REQ_CN`, `EASYRSA_CA_EXPIRE`, `EASYRSA_CERT_EXPIRE` — 825 days by default —,
`EASYRSA_ALGO rsa|ec`, `EASYRSA_KEY_SIZE`…) and, after `init-pki`, the `pki/` directory:

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki                    # creates pki/ (empty)
./easyrsa build-ca                    # pki/ca.crt + pki/private/ca.key (password asked; `nopass` to omit it)
./easyrsa gen-req srv nopass          # key pki/private/srv.key + request pki/reqs/srv.req
./easyrsa sign-req server srv         # certificate pki/issued/srv.crt, type "server"
./easyrsa gen-req nomade nopass
./easyrsa sign-req client nomade      # type "client"
./easyrsa build-server-full srv nopass    # shortcut: gen-req + sign-req server
./easyrsa build-client-full nomade nopass
./easyrsa revoke ancien               # marks the certificate revoked (R in pki/index.txt)
./easyrsa gen-crl                     # pki/crl.pem: revocation list signed by the CA
./easyrsa show-cert nomade            # read an issued certificate
openvpn --genkey tls-crypt ta.key     # shared key for tls-crypt (or tls-auth)
```

- The **private key of the CA** (`pki/private/ca.key`) never leaves the CA machine; its password
  is asked at every signature. The private keys of the servers and of the clients
  (`pki/private/*.key`) are created without a password (`nopass`) so that the services start on
  their own; the file must be in mode `600`.
- A **certificate signing request** (CSR, `pki/reqs/NAME.req`) holds the public key and the
  identity (the *Common Name*, CN); never the private key. The CA signs it and produces the
  certificate.
- The **type** given to `sign-req` (`server`, `client`, defined in `x509-types/`) sets the
  extensions: *extendedKeyUsage* `serverAuth` or `clientAuth`, *keyUsage*. This is what
  `remote-cert-tls server` checks.
- The **Common Name** of a client is its identity for OpenVPN: name of the `ccd/` file, column of
  the status file, log. Each client must have its own certificate (otherwise `duplicate-cn`, to be
  avoided).
- **Revocation**: `revoke` then `gen-crl`; the server loads the list with `crl-verify crl.pem` and
  refuses the certificates listed in it. The file is read again at every connection if its
  timestamp has changed: the new CRL must be **copied** to the server at every revocation, without
  restarting OpenVPN. With `user nobody`, the file must stay readable by that user (mode `644`). A
  session already open is only cut at the next TLS renegotiation (`reneg-sec`, 1 h) or when the
  server restarts.

Files to transfer: to the **server** `ca.crt`, `srv.crt`, `srv.key`, `ta.key` (and later
`crl.pem`); to each **client** `ca.crt`, `NAME.crt`, `NAME.key`, `ta.key`. In real life these files
travel over a safe channel (`scp`, USB stick); in this lab, the `/shared` directory is mounted in
every machine and serves as a mailbox (`cp pki/ca.crt /shared/`, then `cp /shared/ca.crt
/etc/openvpn/server/` on the other machine).
""",
    "Fichiers de configuration et systemd": "Configuration files and systemd",
    """

Le paquet Debian `openvpn` fournit des **unités modèles** systemd : le nom après `@` désigne le
fichier de configuration.

| fichier | unité | répertoire de travail |
|---------|-------|-----------------------|
| `/etc/openvpn/server/NOM.conf` | `openvpn-server@NOM` | `/etc/openvpn/server` |
| `/etc/openvpn/client/NOM.conf` | `openvpn-client@NOM` | `/etc/openvpn/client` |
| `/etc/openvpn/NOM.conf` (ancien) | `openvpn@NOM` | `/etc/openvpn` |

Les chemins relatifs d'une configuration (`ca ca.crt`, `cert srv.crt`) sont donc lus dans le
répertoire de l'unité. L'unité `openvpn-server@` ajoute
`--status /run/openvpn-server/status-NOM.log --status-version 2` : le **fichier d'état** du
serveur, réécrit chaque minute (ou toutes les *n* secondes avec une directive `status … n`), liste
les clients connectés (`CLIENT_LIST`, CN, adresse réelle, adresse VPN, octets) et la table de
routage interne (`ROUTING_TABLE`, adresse ou réseau → client).

```
systemctl start openvpn-server@server      # démarre /etc/openvpn/server/server.conf
systemctl enable --now openvpn-client@nomade   # démarre et active au démarrage
systemctl status openvpn-server@server
journalctl -u openvpn-server@server -f     # le journal (verb 3 : connexions, erreurs)
systemctl restart openvpn-server@server    # après toute modification de la configuration
cat /run/openvpn-server/status-server.log  # clients connectés
openvpn --config server.conf               # à la main, au premier plan, pour voir les erreurs
```

Les unités tournent sous `root` puis passent à `user nobody` / `group nogroup` si la configuration
le demande ; les options `persist-key` et `persist-tun` évitent qu'OpenVPN ait besoin de
privilèges lors d'une renégociation ou d'un redémarrage interne (`SIGUSR1`). Une **interface de
gestion** (`management 127.0.0.1 7505`) permet d'interroger le processus (`status`, `kill NOM`)
avec `telnet` ou `nc`.
""": """

The Debian `openvpn` package ships systemd **template units**: the name after `@` designates the
configuration file.

| file | unit | working directory |
|------|------|-------------------|
| `/etc/openvpn/server/NAME.conf` | `openvpn-server@NAME` | `/etc/openvpn/server` |
| `/etc/openvpn/client/NAME.conf` | `openvpn-client@NAME` | `/etc/openvpn/client` |
| `/etc/openvpn/NAME.conf` (old) | `openvpn@NAME` | `/etc/openvpn` |

The relative paths of a configuration (`ca ca.crt`, `cert srv.crt`) are therefore read in the
directory of the unit. The `openvpn-server@` unit adds
`--status /run/openvpn-server/status-NAME.log --status-version 2`: the **status file** of the
server, rewritten every minute (or every *n* seconds with a `status … n` directive), lists the
connected clients (`CLIENT_LIST`, CN, real address, VPN address, bytes) and the internal routing
table (`ROUTING_TABLE`, address or network → client).

```
systemctl start openvpn-server@server      # starts /etc/openvpn/server/server.conf
systemctl enable --now openvpn-client@nomade   # starts it and enables it at boot
systemctl status openvpn-server@server
journalctl -u openvpn-server@server -f     # the log (verb 3: connections, errors)
systemctl restart openvpn-server@server    # after any change of the configuration
cat /run/openvpn-server/status-server.log  # connected clients
openvpn --config server.conf               # by hand, in the foreground, to see the errors
```

The units run as `root`, then switch to `user nobody` / `group nogroup` if the configuration asks
for it; the `persist-key` and `persist-tun` options spare OpenVPN the need for privileges during a
renegotiation or an internal restart (`SIGUSR1`). A **management interface**
(`management 127.0.0.1 7505`) lets one query the process (`status`, `kill NAME`) with `telnet` or
`nc`.
""",
    "Routage : atteindre les réseaux derrière le tunnel": "Routing: reaching the networks behind the tunnel",
    """

Un tunnel monté ne transporte que ce que les **routes** y envoient, dans les deux sens.

**Du client vers un réseau derrière le serveur** (`lana`) : le serveur pousse la route
(`push "route RÉSEAU MASQUE"`) ; le client l'installe vers `tun0`. Le serveur doit **router** entre
`tun0` et son LAN : `sysctl -w net.ipv4.ip_forward=1` (persistant dans `/etc/sysctl.d/`). Puis le
**chemin du retour** : les machines du LAN doivent savoir joindre le réseau du VPN — soit parce que
le serveur VPN est leur routeur par défaut, soit par une route statique (`ip route add VPN via
SERVEUR`), soit parce que le serveur fait du **NAT** (les machines du LAN voient alors l'adresse
LAN du serveur et non celle du client).

**Site à site** : la passerelle du site B est un client comme un autre, mais un réseau entier
(`lanb`) se trouve derrière elle. Le serveur doit l'apprendre deux fois :

- `iroute lanb MASQUE` dans `ccd/siteb` : OpenVPN sait que les paquets pour `lanb` partent vers
  **ce** client (routage interne, entre les clients) ;
- `route lanb MASQUE` dans `server.conf` : le **noyau** du serveur envoie les paquets pour `lanb`
  dans `tun0` (sinon ils suivent la route par défaut).

Pour que les autres clients joignent `lanb`, on leur pousse la route (`push "route lanb …"`) ;
pousser cette route **à la passerelle de B elle-même** lui donnerait une route vers son propre
LAN par le tunnel : on la pousse donc par client, dans `ccd/nomade`. La passerelle B route
(`ip_forward`) et les machines de `lanb` l'ont pour routeur par défaut ; le serveur route entre
ses clients grâce à `ip_forward` (ou `client-to-client`).

**Tunnel complet** (*full tunnel*) : `push "redirect-gateway def1"` fait passer **tout** le
trafic du client par le VPN. Le client ajoute une route hôte vers l'adresse publique du serveur
par son ancienne passerelle (le tunnel lui-même doit rester joignable), puis deux routes
`0.0.0.0/1` et `128.0.0.0/1` vers le VPN : elles sont plus précises que la route par défaut
`0.0.0.0/0`, qui reste en place (`def1`) et sera retrouvée intacte à la fermeture du tunnel. Pour
sortir sur Internet, le serveur doit faire du **NAT** : la source des paquets venant du VPN devient
son adresse publique (`nft add rule ip nat postrouting ip saddr VPN oifname eth0 masquerade`),
sinon les réponses d'Internet, adressées à `10.8.0.x`, ne reviendraient jamais. L'inverse,
*split tunnel*, ne fait passer par le VPN que les réseaux poussés.

Le DNS suit la même logique : `push "dhcp-option DNS ADRESSE"` ; sous Linux un script
(`update-resolv-conf` fourni dans `/etc/openvpn/`, ou `update-systemd-resolved`) l'applique avec
`script-security 2`.
""": """

A tunnel that is up only carries what the **routes** send into it, in both directions.

**From the client to a network behind the server** (`lana`): the server pushes the route
(`push "route NETWORK MASK"`); the client installs it through `tun0`. The server must **route**
between `tun0` and its LAN: `sysctl -w net.ipv4.ip_forward=1` (persistent in `/etc/sysctl.d/`).
Then the **return path**: the machines of the LAN must know how to reach the network of the VPN —
either because the VPN server is their default router, or through a static route (`ip route add VPN
via SERVER`), or because the server does **NAT** (the machines of the LAN then see the LAN address
of the server and not that of the client).

**Site to site**: the site B gateway is a client like any other, but a whole network (`lanb`) lies
behind it. The server must learn it twice:

- `iroute lanb MASK` in `ccd/siteb`: OpenVPN knows that the packets for `lanb` go to **this**
  client (internal routing, between the clients);
- `route lanb MASK` in `server.conf`: the **kernel** of the server sends the packets for `lanb`
  into `tun0` (otherwise they follow the default route).

For the other clients to reach `lanb`, the route is pushed to them (`push "route lanb …"`);
pushing that route **to the B gateway itself** would give it a route to its own LAN through the
tunnel: it is therefore pushed per client, in `ccd/nomade`. The B gateway routes (`ip_forward`)
and the machines of `lanb` have it as their default router; the server routes between its clients
thanks to `ip_forward` (or `client-to-client`).

**Full tunnel**: `push "redirect-gateway def1"` sends **all** the traffic of the client through the
VPN. The client adds a host route to the public address of the server through its old gateway (the
tunnel itself must stay reachable), then two routes `0.0.0.0/1` and `128.0.0.0/1` to the VPN: they
are more specific than the default route `0.0.0.0/0`, which stays in place (`def1`) and is found
intact when the tunnel closes. To go out to the Internet, the server must do **NAT**: the source of
the packets coming from the VPN becomes its public address
(`nft add rule ip nat postrouting ip saddr VPN oifname eth0 masquerade`), otherwise the replies from
the Internet, addressed to `10.8.0.x`, would never come back. The opposite, the *split tunnel*,
sends only the pushed networks through the VPN.

DNS follows the same logic: `push "dhcp-option DNS ADDRESS"`; on Linux a script
(`update-resolv-conf` shipped in `/etc/openvpn/`, or `update-systemd-resolved`) applies it with
`script-security 2`.
""",
    "Observation et diagnostic": "Observation and troubleshooting",
    """

- **Sur le réseau public** : `tcpdump -ni eth0 udp port 1194` ne montre que des datagrammes UDP
  entre les deux adresses publiques ; ni les adresses internes ni les protocoles transportés ne sont
  visibles. Wireshark décode l'en-tête OpenVPN (type de paquet : `P_CONTROL`, `P_DATA_V2`…) mais pas
  le contenu.
- **Sur une extrémité** : `ip a show tun0` (adresse du tunnel ; un second tunnel sur la même machine
  s'appelle `tun1`, `ip -br -4 a` les montre tous), `ip route` (routes vers `tun0`,
  routes `0.0.0.0/1` et `128.0.0.0/1` d'un tunnel complet), `ss -ulnp` (le serveur écoute sur
  1194), `tcpdump -ni tun0` (le trafic **en clair** dans le tunnel).
- **Le journal** (`journalctl -u openvpn-server@server`, ou la sortie d'`openvpn` lancé à la main) :

| message | sens |
|---------|------|
| `Initialization Sequence Completed` | le tunnel est monté |
| `Peer Connection Initiated with [AF_INET]A.B.C.D:port` | poignée de main TLS réussie avec ce pair |
| `TLS Error: TLS key negotiation failed to occur within 60 seconds` | le pair ne répond pas : adresse, port, pare-feu, `ta.key` différente (`tls-crypt unwrap error`) |
| `VERIFY ERROR: depth=0, error=unable to get local issuer certificate` | certificat signé par une autre CA |
| `VERIFY ERROR: … error=certificate revoked` | certificat dans la CRL |
| `VERIFY ERROR: … remote-cert-tls` / `Certificate does not have key usage extension` | le pair n'a pas un certificat de serveur |
| `Options error: …` | erreur de syntaxe ou fichier introuvable dans la configuration |
| `Cannot ioctl TUNSETIFF tun: Operation not permitted` | pas de droit sur `/dev/net/tun` |
| `AUTH_FAILED` | mot de passe refusé (`auth-user-pass`) |

Causes classiques d'échec : horloge d'une machine fausse (certificat « pas encore valide »),
fichiers de clés illisibles après le passage à `user nobody` (CRL, scripts), pare-feu bloquant
UDP 1194, routage asymétrique (chemin du retour oublié), MTU (grands paquets perdus : `ping -s 1400
-M do`, baisser `tun-mtu` ou utiliser `mssfix`).
""": """

- **On the public network**: `tcpdump -ni eth0 udp port 1194` shows only UDP datagrams between the
  two public addresses; neither the inner addresses nor the carried protocols are visible.
  Wireshark decodes the OpenVPN header (packet type: `P_CONTROL`, `P_DATA_V2`…) but not the
  content.
- **On an end point**: `ip a show tun0` (address of the tunnel; a second tunnel on the same machine is
  called `tun1`, `ip -br -4 a` shows them all), `ip route` (routes through `tun0`,
  routes `0.0.0.0/1` and `128.0.0.0/1` of a full tunnel), `ss -ulnp` (the server listens on 1194),
  `tcpdump -ni tun0` (the traffic **in the clear** inside the tunnel).
- **The log** (`journalctl -u openvpn-server@server`, or the output of `openvpn` started by hand):

| message | meaning |
|---------|---------|
| `Initialization Sequence Completed` | the tunnel is up |
| `Peer Connection Initiated with [AF_INET]A.B.C.D:port` | TLS handshake successful with this peer |
| `TLS Error: TLS key negotiation failed to occur within 60 seconds` | the peer does not answer: address, port, firewall, different `ta.key` (`tls-crypt unwrap error`) |
| `VERIFY ERROR: depth=0, error=unable to get local issuer certificate` | certificate signed by another CA |
| `VERIFY ERROR: … error=certificate revoked` | certificate in the CRL |
| `VERIFY ERROR: … remote-cert-tls` / `Certificate does not have key usage extension` | the peer does not have a server certificate |
| `Options error: …` | syntax error or file not found in the configuration |
| `Cannot ioctl TUNSETIFF tun: Operation not permitted` | no permission on `/dev/net/tun` |
| `AUTH_FAILED` | password refused (`auth-user-pass`) |

Classic causes of failure: the wrong clock on a machine (certificate "not yet valid"), key files
unreadable after the switch to `user nobody` (CRL, scripts), a firewall blocking UDP 1194,
asymmetric routing (return path forgotten), MTU (large packets lost: `ping -s 1400 -M do`, lower
`tun-mtu` or use `mssfix`).
""",
    "Sécurité": "Security",
    """

- **Authentification forte** : certificats par machine ou par utilisateur, jamais partagés ;
  `remote-cert-tls server` côté client ; `verify-x509-name` pour épingler le nom du serveur ;
  éventuellement `auth-user-pass` (mot de passe vérifié par un greffon PAM/LDAP) ou un second
  facteur (`static-challenge`), en plus du certificat.
- **Canal de contrôle protégé** : `tls-crypt` (ou `tls-auth`), `tls-version-min 1.2`,
  renégociation périodique (`reneg-sec`), `tls-cert-profile preferred`.
- **Données** : laisser OpenVPN négocier `data-ciphers` (AES-GCM, ChaCha20-Poly1305) ; ne jamais
  activer la **compression** (`comp-lzo`, `compress` : attaque VORACLE, retirée par défaut).
- **Moindre privilège** : `user nobody`, `group nogroup`, `persist-key`, `persist-tun`, voire
  `chroot` ; clés privées en mode `600` ; la clé de la CA hors ligne et protégée par mot de passe.
- **Révocation** opérationnelle : CRL tenue à jour et distribuée (`crl-verify`), certificats de
  durée limitée (`EASYRSA_CERT_EXPIRE`), ou renouvellement automatique.
- **Périmètre** : le serveur VPN est une porte d'entrée dans le réseau : pare-feu sur `tun0`
  (quels clients atteignent quels services), journalisation (`status`, `verb`), pas de
  `client-to-client` sans raison, `duplicate-cn` interdit.
- **Comparaison** : WireGuard est plus simple et plus rapide (noyau) mais sans PKI ni TCP ni
  authentification par mot de passe ; IPsec est le standard des équipements réseau ; OpenVPN reste
  le plus souple (TCP 443, proxy HTTP, authentifications variées, un seul port).
""": """

- **Strong authentication**: certificates per machine or per user, never shared;
  `remote-cert-tls server` on the client side; `verify-x509-name` to pin the name of the server;
  possibly `auth-user-pass` (password checked by a PAM/LDAP plugin) or a second factor
  (`static-challenge`), on top of the certificate.
- **Protected control channel**: `tls-crypt` (or `tls-auth`), `tls-version-min 1.2`, periodic
  renegotiation (`reneg-sec`), `tls-cert-profile preferred`.
- **Data**: let OpenVPN negotiate `data-ciphers` (AES-GCM, ChaCha20-Poly1305); never enable
  **compression** (`comp-lzo`, `compress`: VORACLE attack, removed by default).
- **Least privilege**: `user nobody`, `group nogroup`, `persist-key`, `persist-tun`, even `chroot`;
  private keys in mode `600`; the key of the CA offline and protected by a password.
- Operational **revocation**: a CRL kept up to date and distributed (`crl-verify`), certificates of
  limited lifetime (`EASYRSA_CERT_EXPIRE`), or automatic renewal.
- **Perimeter**: the VPN server is a way into the network: a firewall on `tun0` (which clients
  reach which services), logging (`status`, `verb`), no `client-to-client` without a reason,
  `duplicate-cn` forbidden.
- **Comparison**: WireGuard is simpler and faster (kernel) but has no PKI, no TCP and no password
  authentication; IPsec is the standard of network equipment; OpenVPN remains the most flexible
  (TCP 443, HTTP proxy, varied authentication methods, a single port).
""",
    "Organisation du TP": "Lab organisation",
    """
Lisez l'onglet **Informations** : il présente les VPN, OpenVPN (tunnel, canaux, modes), la PKI
easy-rsa, les unités systemd, le routage et le diagnostic.

Ce TP met en place des tunnels **OpenVPN** 2.6 entre trois sites reliés par un réseau `wan` qui
joue le rôle d'Internet : le **site A** (serveur VPN `srv`, autorité de certification `ca`,
serveur interne `m1`), le **site B** (passerelle `gwb`, machine `m2`) et un poste **nomade**.
Le routeur `inet` (le fournisseur d'accès) est le routeur par défaut du `wan` ; derrière lui, le
réseau `internet` représente le reste d'Internet avec le serveur web `web`.
""": """
Read the **Informations** tab: it presents VPNs, OpenVPN (tunnel, channels, modes), the easy-rsa
PKI, the systemd units, routing and troubleshooting.

This lab sets up **OpenVPN** 2.6 tunnels between three sites linked by a `wan` network that plays
the role of the Internet: **site A** (VPN server `srv`, certificate authority `ca`, internal server
`m1`), **site B** (gateway `gwb`, machine `m2`) and a **roaming** host, `nomade`. The router `inet`
(the Internet service provider) is the default router of the `wan`; behind it, the `internet`
network stands for the rest of the Internet, with the web server `web`.
""",
    """
Déjà en place (ne pas modifier) : adresses, routes par défaut, `/etc/hosts` (les noms `srv_wan`,
`srv_lana`, `gwb_wan`, `gwb_lanb`, `nomade`, `inet_wan`, `inet_internet`, `web`, `ca`, `m1`, `m2`),
les serveurs web de `m1`, `m2` et `web` (la page `/` affiche l'adresse du client telle que le
serveur la voit, `/secret.txt` une phrase). Il n'y a **pas de DNS**. `srv`, `gwb` et `nomade` tournent avec systemd (`systemctl`,
`journalctl`) ; `/shared` est un répertoire commun à toutes les machines pour échanger des fichiers.

**Plan du TP.**

1. **Premier tunnel** point à point entre `srv` et `gwb`, authentifié par empreintes
   (`peer-fingerprint`), sans CA ;
2. **PKI** avec easy-rsa sur `ca` : autorité, certificat de serveur, certificats de clients,
   clé `tls-crypt` ;
3. **Serveur d'accès distant** sur `srv` et client `nomade` ;
4. **Accès au LAN** du site A depuis le nomade (`push route`, forwarding) ;
5. **Site à site** : `gwb` client du serveur, `iroute`, `lanb` ↔ `lana` ;
6. **Tunnel complet** pour le nomade (`redirect-gateway def1`) et NAT sur `srv` ;
7. **Révocation** d'un certificat (CRL).

Règles valables pour tout le TP :

- les parties sont à faire **dans l'ordre** ;
- les fichiers sont attendus aux emplacements indiqués (`/root/easy-rsa` sur `ca`,
  `/etc/openvpn/server/` sur `srv`, `/etc/openvpn/client/` sur `gwb` et `nomade`) et les tunnels
  sont lancés par les unités systemd `openvpn-server@NOM` / `openvpn-client@NOM` ;
- la configuration d'une partie terminée **reste en place** : à la fin, les trois tunnels sont
  montés en même temps ;
- l'évaluation observe les tunnels tels qu'ils tournent au moment où elle est lancée (fichiers
  d'état, `ping` à travers les tunnels, trafic sur le `wan`) : relancez un service arrêté pour un
  essai. Les valeurs ci-dessous sont propres à votre instance et doivent être utilisées telles
  quelles.
""": """
Already in place (do not modify): addresses, default routes, `/etc/hosts` (the names `srv_wan`,
`srv_lana`, `gwb_wan`, `gwb_lanb`, `nomade`, `inet_wan`, `inet_internet`, `web`, `ca`, `m1`, `m2`),
the web servers of `m1`, `m2` and `web` (the page `/` shows the address of the client as the
server sees it, `/secret.txt` a sentence). There is **no DNS**. `srv`, `gwb` and `nomade` run systemd (`systemctl`,
`journalctl`); `/shared` is a directory common to every machine, for exchanging files.

**Lab plan.**

1. **First tunnel**, point to point between `srv` and `gwb`, authenticated by fingerprints
   (`peer-fingerprint`), without a CA;
2. **PKI** with easy-rsa on `ca`: authority, server certificate, client certificates, `tls-crypt`
   key;
3. **Remote access server** on `srv` and client `nomade`;
4. **Access to the LAN** of site A from `nomade` (`push route`, forwarding);
5. **Site to site**: `gwb` client of the server, `iroute`, `lanb` ↔ `lana`;
6. **Full tunnel** for `nomade` (`redirect-gateway def1`) and NAT on `srv`;
7. **Revocation** of a certificate (CRL).

Rules for the whole lab:

- the parts are to be done **in order**;
- the files are expected at the given locations (`/root/easy-rsa` on `ca`,
  `/etc/openvpn/server/` on `srv`, `/etc/openvpn/client/` on `gwb` and `nomade`) and the tunnels
  are started by the systemd units `openvpn-server@NAME` / `openvpn-client@NAME`;
- the configuration of a finished part **stays in place**: at the end, the three tunnels are up
  at the same time;
- the evaluation observes the tunnels as they run when it is started (status files, `ping`
  through the tunnels, traffic on the `wan`): restart a service you stopped for a test. The values
  below are specific to your instance and must be used as they are.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les adresses de ce
projet ; les fichiers de configuration complets y figurent.

- L'état `final` (onglet *Appliquer une configuration*) applique toute la solution et remplit les
  formulaires : PKI easy-rsa en mode batch sur `ca`, certificats auto-signés du tunnel point à
  point, tous les fichiers de configuration, forwarding, NAT, unités systemd ; il attend ensuite
  (jusqu'à une minute) que `nomade` et `siteb` apparaissent dans le fichier d'état du serveur.
- L'évaluation lit les fichiers de configuration (directives, pas la forme), le fichier d'état
  `/run/openvpn-server/status-server.log`, les interfaces et routes de `srv`, `gwb` et `nomade`,
  puis fait des `ping` et des `curl` **à travers les tunnels** (de `nomade`, `m1`, `m2`) pendant
  que la machine cachée `sonde`, sur le `wan`, capture le trafic : on vérifie que le trafic du
  nomade n'apparaît qu'en UDP 1194 et que ses requêtes web sortent avec l'adresse publique de `srv`.
- La sonde se connecte ensuite au serveur comme un client, avec un certificat signé **au vol** par la
  CA de l'étudiant (hors base easy-rsa, série fixe) et la `ta.key` du serveur, puis avec le
  certificat révoqué `ancien` : la première connexion doit réussir, la seconde échouer. Ces tentatives
  apparaissent dans le journal du serveur de l'étudiant (CN `sre-sonde` et `ancien`).
- Une évaluation dure environ une minute (captures, deux connexions de sonde de 15 s).
""": """
**For the instructor.** Each question ends with its solution, computed for the addresses of this
project; the complete configuration files are included.

- The `final` state (*Apply Configuration* tab) applies the whole solution and fills in the forms:
  easy-rsa PKI in batch mode on `ca`, self-signed certificates of the point-to-point tunnel, every
  configuration file, forwarding, NAT, systemd units; it then waits (up to a minute) for `nomade`
  and `siteb` to appear in the status file of the server.
- The evaluation reads the configuration files (the directives, not their layout), the status file
  `/run/openvpn-server/status-server.log`, the interfaces and routes of `srv`, `gwb` and `nomade`,
  then runs `ping` and `curl` **through the tunnels** (from `nomade`, `m1`, `m2`) while the hidden
  machine `sonde`, on the `wan`, captures the traffic: it checks that the traffic of `nomade`
  appears only as UDP 1194 and that its web requests leave with the public address of `srv`.
- The probe then connects to the server as a client, with a certificate signed **on the fly** by
  the student's CA (outside the easy-rsa database, fixed serial) and the server's `ta.key`, then
  with the revoked certificate `ancien`: the first connection must succeed, the second fail. These
  attempts appear in the log of the student's server (CN `sre-sonde` and `ancien`).
- An evaluation lasts about a minute (captures, two probe connections of 15 s).
""",
    "Partie 1 — Premier tunnel point à point (peer-fingerprint)": "Part 1 — First point-to-point tunnel (peer-fingerprint)",
    "Tunnel point à point entre srv et gwb": "Point-to-point tunnel between srv and gwb",
    """
Premier tunnel, sans autorité de certification : chaque pair a un certificat **auto-signé** et
connaît l'**empreinte** de celui de l'autre (`peer-fingerprint`, OpenVPN ≥ 2.6).

**1.** Sur `srv`, dans `/etc/openvpn/server/`, créez une clé et un certificat auto-signé (courbe
elliptique, 10 ans) :

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256
```

Faites de même sur `gwb` dans `/etc/openvpn/client/` (CN `gwb`). Échangez les **empreintes**
(pas les clés !), par exemple par `/shared`.

**2.** Sur `srv`, écrivez `/etc/openvpn/server/p2p.conf` : `dev tun`, `port {p2p_port}`, `proto udp`,
`ifconfig {p2p_srv} {p2p_gwb}`, `tls-server`, `dh none`, `cert p2p.crt`, `key p2p.key`,
`peer-fingerprint EMPREINTE_DE_GWB`, `keepalive 10 60`, `verb 3` ; démarrez-le avec
`systemctl start openvpn-server@p2p` et lisez `journalctl -u openvpn-server@p2p`.

**3.** Sur `gwb`, écrivez `/etc/openvpn/client/p2p.conf` : `dev tun`, `proto udp`,
`remote {srv_wan} {p2p_port}`, `nobind`, `ifconfig {p2p_gwb} {p2p_srv}`, `tls-client`,
`cert p2p.crt`, `key p2p.key`, `peer-fingerprint EMPREINTE_DE_SRV`, `keepalive 10 60`,
`verb 3` ; démarrez `openvpn-client@p2p`.

**4.** Vérifiez : `ip a show tun0` des deux côtés, `ping {p2p_srv}` depuis `gwb`. Lancez
`tcpdump -ni eth0 udp` sur `gwb` pendant un `ping` et observez.
""": """
First tunnel, without a certificate authority: each peer has a **self-signed** certificate and
knows the **fingerprint** of the other's (`peer-fingerprint`, OpenVPN ≥ 2.6).

**1.** On `srv`, in `/etc/openvpn/server/`, create a key and a self-signed certificate (elliptic
curve, 10 years):

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256
```

Do the same on `gwb` in `/etc/openvpn/client/` (CN `gwb`). Exchange the **fingerprints** (not the
keys!), for example through `/shared`.

**2.** On `srv`, write `/etc/openvpn/server/p2p.conf`: `dev tun`, `port {p2p_port}`, `proto udp`,
`ifconfig {p2p_srv} {p2p_gwb}`, `tls-server`, `dh none`, `cert p2p.crt`, `key p2p.key`,
`peer-fingerprint GWB_FINGERPRINT`, `keepalive 10 60`, `verb 3`; start it with
`systemctl start openvpn-server@p2p` and read `journalctl -u openvpn-server@p2p`.

**3.** On `gwb`, write `/etc/openvpn/client/p2p.conf`: `dev tun`, `proto udp`,
`remote {srv_wan} {p2p_port}`, `nobind`, `ifconfig {p2p_gwb} {p2p_srv}`, `tls-client`,
`cert p2p.crt`, `key p2p.key`, `peer-fingerprint SRV_FINGERPRINT`, `keepalive 10 60`,
`verb 3`; start `openvpn-client@p2p`.

**4.** Check: `ip a show tun0` on both sides, `ping {p2p_srv}` from `gwb`. Run
`tcpdump -ni eth0 udp` on `gwb` during a `ping` and observe.
""",
    """
**Indice 1.** Les directives d'un tunnel entre deux pairs sont dans le premier paragraphe de la section
@@ref:modes@@, les trois façons d'authentifier un pair dans la section @@ref:channels@@. Les noms des
unités systemd et la commande qui affiche leur journal sont dans la section @@ref:config@@.
""": """
**Hint 1.** The directives of a tunnel between two peers are in the first paragraph of section
@@ref:modes@@, the three ways to authenticate a peer in section @@ref:channels@@. The names of the
systemd units and the command that shows their log are in section @@ref:config@@.
""",
    """
**Indice 2.**

- Chaque fichier porte l'empreinte **de l'autre**. Si vous vous êtes trompé, le journal de la machine
  qui refuse son pair affiche `certificate hash verification failed. (got certificate fingerprint: …)` :
  la valeur entre parenthèses est celle du certificat reçu, donc celle à écrire.
- `Unrecognized option or missing or extra parameter(s) in p2p.conf` … `peer-fingerprint` : le texte
  `sha256 Fingerprint=` a été recopié avec l'empreinte ; gardez seulement ce qui suit le `=`.
- `You must define DH file (--dh)` : la ligne `dh none` manque sur `srv`.
- `tun0` existe dès que le service démarre, même sans pair : seul le `ping` prouve que le tunnel
  fonctionne. Dans `ifconfig`, l'adresse **locale** est la première : les deux fichiers les donnent en
  ordre inverse.
""": """
**Hint 2.**

- Each file holds the fingerprint of **the other one**. If you made a mistake, the log of the machine
  that refuses its peer prints `certificate hash verification failed. (got certificate fingerprint: …)`:
  the value in parentheses is the one of the certificate received, so the one to write.
- `Unrecognized option or missing or extra parameter(s) in p2p.conf` … `peer-fingerprint`: the text
  `sha256 Fingerprint=` was copied with the fingerprint; keep only what follows the `=`.
- `You must define DH file (--dh)`: the line `dh none` is missing on `srv`.
- `tun0` exists as soon as the service starts, even without a peer: only the `ping` proves that the
  tunnel works. In `ifconfig`, the **local** address comes first: the two files give them in opposite
  orders.
""",
    """
**Indice 3.** Sur `srv` :

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/srv.fp
```

Sur `gwb` :

```
cd /etc/openvpn/client
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=gwb -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/gwb.fp
```

Sur `srv`, dans `/etc/openvpn/server/p2p.conf` :

```
dev tun
port {p2p_port}
proto udp
ifconfig {p2p_srv} {p2p_gwb}
tls-server
dh none
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

puis la ligne qui manque, et le démarrage :

```
cd /etc/openvpn/server
echo "peer-fingerprint $(cat /shared/gwb.fp)" >> p2p.conf
systemctl enable --now openvpn-server@p2p
```

Sur `gwb`, dans `/etc/openvpn/client/p2p.conf` :

```
dev tun
proto udp
remote {srv_wan} {p2p_port}
nobind
ifconfig {p2p_gwb} {p2p_srv}
tls-client
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

puis de même :

```
cd /etc/openvpn/client
echo "peer-fingerprint $(cat /shared/srv.fp)" >> p2p.conf
systemctl enable --now openvpn-client@p2p
sleep 5
ping -c 3 {p2p_srv}
```
""": """
**Hint 3.** On `srv`:

```
cd /etc/openvpn/server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=srv -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/srv.fp
```

On `gwb`:

```
cd /etc/openvpn/client
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha256 -days 3650 \\
        -subj /CN=gwb -keyout p2p.key -out p2p.crt
openssl x509 -in p2p.crt -noout -fingerprint -sha256 | cut -d= -f2 > /shared/gwb.fp
```

On `srv`, in `/etc/openvpn/server/p2p.conf`:

```
dev tun
port {p2p_port}
proto udp
ifconfig {p2p_srv} {p2p_gwb}
tls-server
dh none
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

then the line that is missing, and the start:

```
cd /etc/openvpn/server
echo "peer-fingerprint $(cat /shared/gwb.fp)" >> p2p.conf
systemctl enable --now openvpn-server@p2p
```

On `gwb`, in `/etc/openvpn/client/p2p.conf`:

```
dev tun
proto udp
remote {srv_wan} {p2p_port}
nobind
ifconfig {p2p_gwb} {p2p_srv}
tls-client
cert p2p.crt
key p2p.key
keepalive 10 60
verb 3
```

then likewise:

```
cd /etc/openvpn/client
echo "peer-fingerprint $(cat /shared/srv.fp)" >> p2p.conf
systemctl enable --now openvpn-client@p2p
sleep 5
ping -c 3 {p2p_srv}
```
""",
    """
- protocole et port vus sur le `wan` pendant le `ping` : @@{proto:>UDP|TCP|ICMP|GRE}@@ @@{port:[0-9]+}@@
- le `ping` (ICMP) est-il visible en clair sur le `wan` ? @@{icmp_wan:>non, il est chiffré dans les datagrammes UDP|oui, entre les deux adresses du tunnel|oui, entre les deux adresses publiques}@@
- ce qui authentifie le pair ici : @@{auth:>l'empreinte SHA-256 de son certificat|une autorité de certification commune|une clé statique partagée|son adresse IP}@@
- une interface `tun` transporte : @@{tun:>des paquets IP (niveau 3)|des trames Ethernet (niveau 2)|des datagrammes UDP}@@
""": """
- protocol and port seen on the `wan` during the `ping`: @@{proto:>UDP|TCP|ICMP|GRE}@@ @@{port:[0-9]+}@@
- is the `ping` (ICMP) visible in the clear on the `wan`? @@{icmp_wan:>no, it is encrypted inside the UDP datagrams>>>non, il est chiffré dans les datagrammes UDP|yes, between the two addresses of the tunnel>>>oui, entre les deux adresses du tunnel|yes, between the two public addresses>>>oui, entre les deux adresses publiques}@@
- what authenticates the peer here: @@{auth:>the SHA-256 fingerprint of its certificate>>>l'empreinte SHA-256 de son certificat|a common certificate authority>>>une autorité de certification commune|a shared static key>>>une clé statique partagée|its IP address>>>son adresse IP}@@
- a `tun` interface carries: @@{tun:>IP packets (layer 3)>>>des paquets IP (niveau 3)|Ethernet frames (layer 2)>>>des trames Ethernet (niveau 2)|UDP datagrams>>>des datagrammes UDP}@@
""",
    """
**Indice 1.** Pour les deux premières réponses, lancez `tcpdump` sur `eth0` pendant un `ping`, puis
recommencez **sans** le filtre `udp`, qui cacherait les autres protocoles, et comparez avec
`tcpdump -ni tun0`. Pour la troisième, cherchez la directive de `p2p.conf` qui diffère d'une machine à
l'autre selon le certificat, puis le tableau de la section @@ref:channels@@ ; pour la dernière, lisez la
section @@ref:tunnel@@.
""": """
**Hint 1.** For the first two answers, run `tcpdump` on `eth0` during a `ping`, then again **without**
the `udp` filter, which would hide the other protocols, and compare with `tcpdump -ni tun0`. For the
third one, look for the directive of `p2p.conf` that depends on the certificate of the other machine,
then for the table of section @@ref:channels@@; for the last one, read section @@ref:tunnel@@.
""",
    """
**Solution.** `/etc/openvpn/server/p2p.conf` sur `srv` :

```
{conf_srv}```

`/etc/openvpn/client/p2p.conf` sur `gwb` :

```
{conf_gwb}```

- L'empreinte se lit avec `openssl x509 -in p2p.crt -noout -fingerprint -sha256` (après le `=`) ;
  OpenVPN l'accepte avec ou sans les deux-points.
- Sur le `wan`, on ne voit que des datagrammes **UDP {p2p_port}** entre `{srv_wan}` et `{gwb_wan}` : le
  `ping` ({p2p_gwb} → {p2p_srv}) est chiffré dedans. `tcpdump -ni tun0` sur une extrémité montre l'ICMP en clair.
- L'évaluation lit les deux fichiers (`peer-fingerprint` = empreinte du certificat de l'autre), vérifie
  que `srv` écoute en UDP {p2p_port}, les adresses des interfaces `tun` et un `ping` dans chaque sens.
- Réponses : {proto} {port} ; {icmp_wan} ; {auth} ; {tun}.
""": """
**Solution.** `/etc/openvpn/server/p2p.conf` on `srv`:

```
{conf_srv}```

`/etc/openvpn/client/p2p.conf` on `gwb`:

```
{conf_gwb}```

- The fingerprint is read with `openssl x509 -in p2p.crt -noout -fingerprint -sha256` (after the
  `=`); OpenVPN accepts it with or without the colons.
- On the `wan`, only **UDP {p2p_port}** datagrams between `{srv_wan}` and `{gwb_wan}` are seen: the
  `ping` ({p2p_gwb} → {p2p_srv}) is encrypted inside them. `tcpdump -ni tun0` on one end shows the ICMP in the clear.
- The evaluation reads both files (`peer-fingerprint` = fingerprint of the other's certificate),
  checks that `srv` listens on UDP {p2p_port}, the addresses of the `tun` interfaces and a `ping` in each direction.
- Answers: {proto} {port}; {icmp_wan}; {auth}; {tun}.
""",
    "certificat auto-signé et clé p2p.crt / p2p.key sur srv et sur gwb": "self-signed certificate and key p2p.crt / p2p.key on srv and on gwb",
    "chaque p2p.conf porte l'empreinte SHA-256 du certificat de l'autre pair": "each p2p.conf holds the SHA-256 fingerprint of the other peer's certificate",
    "openvpn écoute en UDP {port} sur srv (openvpn-server@p2p)": "openvpn listens on UDP {port} on srv (openvpn-server@p2p)",
    "une interface tun porte l'adresse du tunnel sur srv et sur gwb": "a tun interface holds the address of the tunnel on srv and on gwb",
    "ping à travers le tunnel point à point dans les deux sens": "ping through the point-to-point tunnel in both directions",
    "observation du tunnel sur le wan, empreintes, interface tun": "observation of the tunnel on the wan, fingerprints, tun interface",
    "Partie 2 — Autorité de certification avec easy-rsa": "Part 2 — Certificate authority with easy-rsa",
    "Création de la PKI sur ca": "Creating the PKI on ca",
    """
Les empreintes ne passent pas à l'échelle : au-delà de deux pairs, une **autorité de
certification** signe les certificats de tous. Sur la machine **`ca`**, en `root` :

1. `make-cadir /root/easy-rsa` puis `cd /root/easy-rsa` ; regardez le contenu (`ls -l`,
   `less vars`) et initialisez la PKI : `./easyrsa init-pki`.
2. Créez l'autorité : `./easyrsa build-ca` — mot de passe de la clé privée **`{passphrase}`**,
   Common Name **`{ca_cn}`**. Lisez `pki/ca.crt` avec `openssl x509 -in pki/ca.crt -noout -text`
   (émetteur, sujet, `CA:TRUE`, validité).
3. Créez la clé et le certificat du **serveur** `srv` (sans mot de passe) : `./easyrsa gen-req srv
   nopass` puis `./easyrsa sign-req server srv` (ou le raccourci `./easyrsa build-server-full srv
   nopass`). Comparez les extensions de `pki/issued/srv.crt` et de `pki/ca.crt`
   (`openssl x509 -in … -noout -ext extendedKeyUsage,basicConstraints`).
4. Créez les certificats des **clients** `nomade`, `siteb` et `ancien` (`gen-req … nopass` +
   `sign-req client …`, ou `build-client-full … nopass`). Lisez `pki/index.txt`.
5. Créez la clé partagée du canal de contrôle : `openvpn --genkey tls-crypt /root/easy-rsa/ta.key`.
6. Transférez sur `srv`, dans `/etc/openvpn/server/` : `ca.crt`, `srv.crt`, `srv.key` et `ta.key`
   (par `/shared` ; les clés en mode `600`).
""": """
Fingerprints do not scale: beyond two peers, a **certificate authority** signs everyone's
certificates. On the **`ca`** machine, as `root`:

1. `make-cadir /root/easy-rsa` then `cd /root/easy-rsa`; look at the contents (`ls -l`,
   `less vars`) and initialise the PKI: `./easyrsa init-pki`.
2. Create the authority: `./easyrsa build-ca` — password of the private key **`{passphrase}`**,
   Common Name **`{ca_cn}`**. Read `pki/ca.crt` with `openssl x509 -in pki/ca.crt -noout -text`
   (issuer, subject, `CA:TRUE`, validity).
3. Create the key and the certificate of the **server** `srv` (without a password): `./easyrsa gen-req srv
   nopass` then `./easyrsa sign-req server srv` (or the shortcut `./easyrsa build-server-full srv
   nopass`). Compare the extensions of `pki/issued/srv.crt` and of `pki/ca.crt`
   (`openssl x509 -in … -noout -ext extendedKeyUsage,basicConstraints`).
4. Create the certificates of the **clients** `nomade`, `siteb` and `ancien` (`gen-req … nopass` +
   `sign-req client …`, or `build-client-full … nopass`). Read `pki/index.txt`.
5. Create the shared key of the control channel: `openvpn --genkey tls-crypt /root/easy-rsa/ta.key`.
6. Transfer to `srv`, into `/etc/openvpn/server/`: `ca.crt`, `srv.crt`, `srv.key` and `ta.key`
   (through `/shared`; the keys in mode `600`).
""",
    """
**Indice 1.** Les commandes d'easy-rsa, dans l'ordre, sont dans la section @@ref:pki@@, avec la liste
des fichiers que chaque machine doit recevoir et la façon de les transférer par `/shared`.
""": """
**Hint 1.** The commands of easy-rsa, in order, are in section @@ref:pki@@, with the list of the files
each machine must receive and the way to transfer them through `/shared`.
""",
    """
**Indice 2.**

- À `build-ca`, la touche Entrée seule garde le nom proposé (`Easy-RSA CA`). Contrôlez :
  `openssl x509 -in pki/ca.crt -noout -subject` doit afficher `CN={ca_cn}`. Pour recommencer,
  `./easyrsa init-pki` efface toute la PKI.
- `bad decrypt` et `maybe wrong password` à la signature : le mot de passe est mal tapé.
  `build-client-full` retire alors ce qu'il avait créé : relancez la même commande.
- `head -1 pki/private/srv.key` doit afficher `BEGIN PRIVATE KEY`. Avec `BEGIN ENCRYPTED PRIVATE KEY`,
  `nopass` a été oublié et le service ne démarrera pas : `./easyrsa set-pass srv nopass` retire le mot
  de passe.
- `Request file already exists` : la demande est déjà faite, il ne reste qu'à la signer avec `sign-req`.
  Avant de répondre `yes`, relisez `Requested type` : `server` pour `srv`, `client` pour les trois
  autres.
""": """
**Hint 2.**

- At `build-ca`, the Enter key alone keeps the name offered (`Easy-RSA CA`). Check:
  `openssl x509 -in pki/ca.crt -noout -subject` must print `CN={ca_cn}`. To start again,
  `./easyrsa init-pki` erases the whole PKI.
- `bad decrypt` and `maybe wrong password` when signing: the password was mistyped. `build-client-full`
  then removes what it had created: run the same command again.
- `head -1 pki/private/srv.key` must print `BEGIN PRIVATE KEY`. With `BEGIN ENCRYPTED PRIVATE KEY`,
  `nopass` was forgotten and the service will not start: `./easyrsa set-pass srv nopass` removes the
  password.
- `Request file already exists`: the request is already made, all that is left is to sign it with
  `sign-req`. Before you answer `yes`, read `Requested type` again: `server` for `srv`, `client` for the
  other three.
""",
    """
**Indice 3.** Sur `ca`, en répondant `{passphrase}` à chaque *passphrase* (deux fois à `build-ca`),
`{ca_cn}` à *Common Name* et `yes` à *Confirm requested details* :

```
make-cadir /root/easy-rsa
cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca
./easyrsa build-server-full srv nopass
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt /root/easy-rsa/ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

Sur `srv` :

```
cd /shared
cp ca.crt srv.crt srv.key ta.key /etc/openvpn/server/
chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key
```
""": """
**Hint 3.** On `ca`, answering `{passphrase}` to each *passphrase* (twice at `build-ca`), `{ca_cn}` to
*Common Name* and `yes` to *Confirm requested details*:

```
make-cadir /root/easy-rsa
cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca
./easyrsa build-server-full srv nopass
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt /root/easy-rsa/ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

On `srv`:

```
cd /shared
cp ca.crt srv.crt srv.key ta.key /etc/openvpn/server/
chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key
```
""",
    """
- le fichier qui ne doit **jamais** quitter `ca` : @@{stays:>pki/private/ca.key|pki/ca.crt|pki/issued/srv.crt|ta.key}@@
- ce que `sign-req server` ajoute au certificat par rapport à `sign-req client` :
  @@{type:>l'extension extendedKeyUsage = TLS Web Server Authentication|une durée de validité plus longue|une clé RSA plus grande|le mot de passe du serveur}@@
- une demande de signature (`pki/reqs/srv.req`) contient : @@{csr:>la clé publique et l'identité (CN) du demandeur|la clé privée et la clé publique du demandeur|le certificat de la CA}@@
- le mot de passe saisi à `build-ca` protège : @@{pass:>la clé privée de la CA, demandée à chaque signature|le fichier ca.crt|les connexions des clients au serveur}@@
""": """
- the file that must **never** leave `ca`: @@{stays:>pki/private/ca.key|pki/ca.crt|pki/issued/srv.crt|ta.key}@@
- what `sign-req server` adds to the certificate compared with `sign-req client`:
  @@{type:>the extendedKeyUsage = TLS Web Server Authentication extension>>>l'extension extendedKeyUsage = TLS Web Server Authentication|a longer validity period>>>une durée de validité plus longue|a larger RSA key>>>une clé RSA plus grande|the password of the server>>>le mot de passe du serveur}@@
- a signing request (`pki/reqs/srv.req`) contains: @@{csr:>the public key and the identity (CN) of the requester>>>la clé publique et l'identité (CN) du demandeur|the private key and the public key of the requester>>>la clé privée et la clé publique du demandeur|the certificate of the CA>>>le certificat de la CA}@@
- the password typed at `build-ca` protects: @@{pass:>the private key of the CA, asked at every signature>>>la clé privée de la CA, demandée à chaque signature|the ca.crt file>>>le fichier ca.crt|the connections of the clients to the server>>>les connexions des clients au serveur}@@
""",
    """
**Indice 1.** La première réponse est dans les remarques à la fin de la section @@ref:pki@@. Pour la
deuxième, lancez la commande de l'étape 3 (`-ext …`) sur `pki/issued/srv.crt`, puis sur
`pki/issued/nomade.crt`, et comparez ; pour la troisième, lisez la demande avec
`openssl req -in pki/reqs/srv.req -noout -text`. Pour la dernière, notez quelles commandes redemandent
ce mot de passe, et quel fichier elles nomment à ce moment-là.
""": """
**Hint 1.** The first answer is in the remarks at the end of section @@ref:pki@@. For the second one,
run the command of step 3 (`-ext …`) on `pki/issued/srv.crt`, then on `pki/issued/nomade.crt`, and
compare; for the third one, read the request with `openssl req -in pki/reqs/srv.req -noout -text`. For
the last one, note which commands ask for this password again, and which file they name at that moment.
""",
    """
**Solution.** Sur `ca` (les mêmes commandes, sans interaction, sont celles de l'état `final`) :

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca                         # mot de passe {passphrase}, CN {ca_cn}
./easyrsa build-server-full srv nopass     # = gen-req srv nopass + sign-req server srv
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

puis sur `srv` : `cp /shared/ca.crt /shared/srv.crt /shared/srv.key /shared/ta.key /etc/openvpn/server/`
et `chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key`.

- Évalué : `pki/ca.crt` auto-signé, `CA:TRUE`, CN `{ca_cn}`, clé `pki/private/ca.key` chiffrée et
  déchiffrable avec `{passphrase}` ; `pki/issued/srv.crt` signé par la CA, CN `srv`, *TLS Web Server
  Authentication* ; `nomade`, `siteb`, `ancien` signés, *TLS Web Client Authentication* ; sur `srv`,
  `ca.crt` identique à celui de la CA, `srv.key` correspond à `srv.crt`, `ta.key` est une clé OpenVPN
  (`-----BEGIN OpenVPN Static key V1-----`), clés en mode `600`.
- Réponses : {stays} ; {type} ; {csr} ; {pass}.
""": """
**Solution.** On `ca` (the same commands, without interaction, are those of the `final` state):

```
make-cadir /root/easy-rsa && cd /root/easy-rsa
./easyrsa init-pki
./easyrsa build-ca                         # password {passphrase}, CN {ca_cn}
./easyrsa build-server-full srv nopass     # = gen-req srv nopass + sign-req server srv
./easyrsa build-client-full nomade nopass
./easyrsa build-client-full siteb nopass
./easyrsa build-client-full ancien nopass
openvpn --genkey tls-crypt ta.key
cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key ta.key /shared/
```

then on `srv`: `cp /shared/ca.crt /shared/srv.crt /shared/srv.key /shared/ta.key /etc/openvpn/server/`
and `chmod 600 /etc/openvpn/server/srv.key /etc/openvpn/server/ta.key`.

- Evaluated: `pki/ca.crt` self-signed, `CA:TRUE`, CN `{ca_cn}`, key `pki/private/ca.key` encrypted
  and decryptable with `{passphrase}`; `pki/issued/srv.crt` signed by the CA, CN `srv`, *TLS Web
  Server Authentication*; `nomade`, `siteb`, `ancien` signed, *TLS Web Client Authentication*; on
  `srv`, `ca.crt` identical to that of the CA, `srv.key` matches `srv.crt`, `ta.key` is an OpenVPN
  key (`-----BEGIN OpenVPN Static key V1-----`), keys in mode `600`.
- Answers: {stays}; {type}; {csr}; {pass}.
""",
    "autorité : certificat auto-signé correspondant à la clé, CA:TRUE et CN {cn}, clé privée chiffrée avec le mot de passe demandé": "authority: self-signed certificate matching the key, CA:TRUE and CN {cn}, private key encrypted with the given password",
    "certificat du serveur : CN srv, signé par la CA, type server (TLS Web Server Authentication)": "server certificate: CN srv, signed by the CA, server type (TLS Web Server Authentication)",
    "certificats des clients nomade, siteb et ancien : signés par la CA, type client": "certificates of the clients nomade, siteb and ancien: signed by the CA, client type",
    "clé tls-crypt ta.key (openvpn --genkey) dans /etc/openvpn/server, mode 600": "tls-crypt key ta.key (openvpn --genkey) in /etc/openvpn/server, mode 600",
    "sur srv : ca.crt identique à celui de la CA, srv.crt et srv.key correspondants, clé en mode 600": "on srv: ca.crt identical to that of the CA, matching srv.crt and srv.key, key in mode 600",
    "rôle des fichiers de la PKI": "role of the PKI files",
    "Partie 3 — Serveur d'accès distant et client nomade": "Part 3 — Remote access server and roaming client",
    "Serveur OpenVPN sur srv et client nomade": "OpenVPN server on srv and client nomade",
    """
**1.** Sur `srv`, écrivez `/etc/openvpn/server/server.conf` :

```
port {vpn_port}
proto udp
dev tun
topology subnet
server {vpn_addr} {vpn_mask}
ca ca.crt
cert srv.crt
key srv.key
dh none
tls-crypt ta.key
keepalive 10 120
persist-key
persist-tun
user nobody
group nogroup
status /run/openvpn-server/status-server.log 10
verb 3
explicit-exit-notify 1
```

Démarrez-le : `systemctl enable --now openvpn-server@server`, puis `journalctl -u
openvpn-server@server`, `ss -ulnp` et `ip -br -4 a` (le serveur prend la première interface `tun` libre :
`tun1` si le tunnel de la partie 1 tient déjà `tun0`).

**2.** Depuis `ca`, transférez sur `nomade` (dans `/etc/openvpn/client/`) les fichiers `ca.crt`,
`nomade.crt`, `nomade.key` et `ta.key`.

**3.** Sur `nomade`, écrivez `/etc/openvpn/client/nomade.conf` :

```
client
dev tun
proto udp
remote {srv_wan} {vpn_port}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
ca ca.crt
cert nomade.crt
key nomade.key
tls-crypt ta.key
verb 3
```

Démarrez `openvpn-client@nomade`, lisez son journal, puis `ip a show tun0`, `ip route`,
`ping {vpn_srv}`. Sur `srv`, lisez `/run/openvpn-server/status-server.log`.

**4.** Sur `nomade`, lancez `tcpdump -ni eth0` pendant un `ping {vpn_srv}` : que voit-on ?
Essayez aussi `tcpdump -ni tun0`.
""": """
**1.** On `srv`, write `/etc/openvpn/server/server.conf`:

```
port {vpn_port}
proto udp
dev tun
topology subnet
server {vpn_addr} {vpn_mask}
ca ca.crt
cert srv.crt
key srv.key
dh none
tls-crypt ta.key
keepalive 10 120
persist-key
persist-tun
user nobody
group nogroup
status /run/openvpn-server/status-server.log 10
verb 3
explicit-exit-notify 1
```

Start it: `systemctl enable --now openvpn-server@server`, then `journalctl -u
openvpn-server@server`, `ss -ulnp` and `ip -br -4 a` (the server takes the first free `tun` interface:
`tun1` if the tunnel of part 1 already holds `tun0`).

**2.** From `ca`, transfer to `nomade` (into `/etc/openvpn/client/`) the files `ca.crt`,
`nomade.crt`, `nomade.key` and `ta.key`.

**3.** On `nomade`, write `/etc/openvpn/client/nomade.conf`:

```
client
dev tun
proto udp
remote {srv_wan} {vpn_port}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
ca ca.crt
cert nomade.crt
key nomade.key
tls-crypt ta.key
verb 3
```

Start `openvpn-client@nomade`, read its log, then `ip a show tun0`, `ip route`,
`ping {vpn_srv}`. On `srv`, read `/run/openvpn-server/status-server.log`.

**4.** On `nomade`, run `tcpdump -ni eth0` during a `ping {vpn_srv}`: what do you see?
Also try `tcpdump -ni tun0`.
""",
    """
**Indice 1.** Chaque directive des deux fichiers est expliquée dans les tableaux de la section
@@ref:modes@@. Le démarrage, le journal et le fichier d'état sont dans la section @@ref:config@@, les
messages d'erreur et leur cause dans la section @@ref:diagnostic@@.
""": """
**Hint 1.** Each directive of the two files is explained in the tables of section @@ref:modes@@. The
start, the log and the status file are in section @@ref:config@@, the error messages and their cause in
section @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- Sur `srv`, le tunnel de la partie 1 occupe déjà une interface `tun` : le serveur en prend une autre
  (`tun1`, par exemple). `ip -br -4 a` les montre toutes ; l'une doit porter `{vpn_srv}`.
- `Cannot pre-load keyfile (ta.key)` : le fichier manque dans le répertoire de la configuration.
- Le journal de `nomade` s'arrête à `UDPv4 link remote` et celui de `srv` répète
  `tls-crypt unwrap error: packet authentication failed` : les deux `ta.key` sont différentes. Recopiez
  celle de `ca` sur les deux machines.
- `Connection refused` dans le journal de `nomade` : rien n'écoute sur `srv`, le serveur est arrêté ;
  lisez son journal.
- Le fichier d'état n'est réécrit que toutes les 10 secondes : attendez avant de conclure.
""": """
**Hint 2.**

- On `srv`, the tunnel of part 1 already holds a `tun` interface: the server takes another one (`tun1`,
  for instance). `ip -br -4 a` shows them all; one of them must have `{vpn_srv}`.
- `Cannot pre-load keyfile (ta.key)`: the file is missing in the directory of the configuration.
- The log of `nomade` stops at `UDPv4 link remote` and the one of `srv` repeats
  `tls-crypt unwrap error: packet authentication failed`: the two `ta.key` are different. Copy the one
  of `ca` to both machines.
- `Connection refused` in the log of `nomade`: nothing listens on `srv`, the server is stopped; read its
  log.
- The status file is written again only every 10 seconds: wait before you conclude.
""",
    """
**Indice 3.** Sur `srv`, recopiez tel quel le fichier de l'étape 1 dans
`/etc/openvpn/server/server.conf`, puis :

```
systemctl enable --now openvpn-server@server
```

Sur `ca` :

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/nomade.crt pki/private/nomade.key ta.key /shared/
```

Sur `nomade`, recopiez tel quel le fichier de l'étape 3 dans `/etc/openvpn/client/nomade.conf`, puis :

```
cd /shared
cp ca.crt nomade.crt nomade.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/nomade.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@nomade
sleep 5
ip -br -4 a
ping -c 3 {vpn_srv}
```
""": """
**Hint 3.** On `srv`, copy the file of step 1 as it is into `/etc/openvpn/server/server.conf`, then:

```
systemctl enable --now openvpn-server@server
```

On `ca`:

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/nomade.crt pki/private/nomade.key ta.key /shared/
```

On `nomade`, copy the file of step 3 as it is into `/etc/openvpn/client/nomade.conf`, then:

```
cd /shared
cp ca.crt nomade.crt nomade.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/nomade.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@nomade
sleep 5
ip -br -4 a
ping -c 3 {vpn_srv}
```
""",
    """
- la ligne du journal qui annonce que le tunnel est monté : @@{log_ok:>Initialization Sequence Completed|Peer Connection Initiated|TLS Error|UDPv4 link local}@@
- sur `eth0` du nomade pendant le `ping` on voit : @@{wan_seen:>des datagrammes UDP 1194 entre les adresses publiques|des paquets ICMP entre les adresses du VPN|des segments TCP 443}@@
- `tls-crypt ta.key` : @@{tls_crypt:>chiffre et authentifie le canal de contrôle TLS avec une clé partagée|remplace le certificat du serveur|chiffre les données du tunnel à la place d'AES}@@
- `remote-cert-tls server` sur le client garantit que : @@{rct:>un client de la même CA ne peut pas se faire passer pour le serveur|le serveur a bien été démarré par root|le certificat du serveur n'est pas expiré}@@
- `ip a show tun0` sur `nomade` montre : @@{tun_addr:>une adresse du réseau du VPN|l'adresse publique du serveur|aucune adresse}@@
""": """
- the log line announcing that the tunnel is up: @@{log_ok:>Initialization Sequence Completed|Peer Connection Initiated|TLS Error|UDPv4 link local}@@
- on `eth0` of `nomade` during the `ping` one sees: @@{wan_seen:>UDP 1194 datagrams between the public addresses>>>des datagrammes UDP 1194 entre les adresses publiques|ICMP packets between the VPN addresses>>>des paquets ICMP entre les adresses du VPN|TCP 443 segments>>>des segments TCP 443}@@
- `tls-crypt ta.key`: @@{tls_crypt:>encrypts and authenticates the TLS control channel with a shared key>>>chiffre et authentifie le canal de contrôle TLS avec une clé partagée|replaces the certificate of the server>>>remplace le certificat du serveur|encrypts the data of the tunnel instead of AES>>>chiffre les données du tunnel à la place d'AES}@@
- `remote-cert-tls server` on the client guarantees that: @@{rct:>a client of the same CA cannot impersonate the server>>>un client de la même CA ne peut pas se faire passer pour le serveur|the server was indeed started by root>>>le serveur a bien été démarré par root|the certificate of the server has not expired>>>le certificat du serveur n'est pas expiré}@@
- `ip a show tun0` on `nomade` shows: @@{tun_addr:>an address of the VPN network>>>une adresse du réseau du VPN|the public address of the server>>>l'adresse publique du serveur|no address>>>aucune adresse}@@
""",
    """
**Indice 1.** Pour la première réponse, comparez le journal de `nomade` au premier tableau de la section
@@ref:diagnostic@@. La deuxième se lit dans le `tcpdump` de l'étape 4, sans filtre : regardez les
adresses, le protocole et le port. Les deux options `tls-crypt` et `remote-cert-tls` sont expliquées
dans la section @@ref:channels@@. Pour la dernière, comparez l'adresse affichée à celles des deux
tableaux du début du TP (réseaux et valeurs de votre instance).
""": """
**Hint 1.** For the first answer, compare the log of `nomade` with the first table of section
@@ref:diagnostic@@. The second one is read in the `tcpdump` of step 4, without a filter: look at the
addresses, the protocol and the port. The two options `tls-crypt` and `remote-cert-tls` are explained in
section @@ref:channels@@. For the last one, compare the address shown with those of the two tables at
the beginning of the lab (networks and values of your instance).
""",
    """
**Solution.** `/etc/openvpn/server/server.conf` sur `srv` (tel qu'il sera à la fin du TP, les
parties 4, 5 et 7 y ajoutent leurs directives) :

```
{server_conf}```

`/etc/openvpn/client/nomade.conf` sur `nomade` :

```
{client_conf}```

- `server` donne `{vpn_srv}` à l'interface `tun` du serveur (`tun1` quand le tunnel de la partie 1 tient
  `tun0`) ; le nomade reçoit une adresse de `{vpn}` et une route
  vers ce réseau par `tun0`. La ligne `status … 10` remplace celle de l'unité (toutes les 60 s) :
  le fichier d'état est à jour pour l'évaluation.
- Évalué : `openvpn` écoute en UDP {vpn_port} ; les directives (`server`, `topology subnet`, `dh none`,
  `tls-crypt`, `user`/`group`, `persist-*`, `keepalive`, `explicit-exit-notify`) ; `{vpn_srv}` sur
  une interface `tun` de `srv` ;
  `nomade` dans le fichier d'état et une adresse de `{vpn}` sur son `tun0` ; `ping` du nomade vers
  `{vpn_srv}` ; la sonde (certificat `sre-sonde` signé par la CA + `ta.key` du serveur) obtient
  `Initialization Sequence Completed` ; sur le `wan`, du trafic UDP {vpn_port} du nomade vers `{srv_wan}`
  et aucun ICMP en clair du nomade vers le VPN ou `lana`.
- Réponses : {log_ok} ; {wan_seen} ; {tls_crypt} ; {rct} ; {tun_addr}.
""": """
**Solution.** `/etc/openvpn/server/server.conf` on `srv` (as it will be at the end of the lab;
parts 4, 5 and 7 add their directives to it):

```
{server_conf}```

`/etc/openvpn/client/nomade.conf` on `nomade`:

```
{client_conf}```

- `server` gives `{vpn_srv}` to the `tun` interface of the server (`tun1` when the tunnel of part 1 holds
  `tun0`); `nomade` receives an address of `{vpn}`
  and a route to that network through `tun0`. The `status … 10` line replaces that of the unit
  (every 60 s): the status file is up to date for the evaluation.
- Evaluated: `openvpn` listens on UDP {vpn_port}; the directives (`server`, `topology subnet`, `dh none`,
  `tls-crypt`, `user`/`group`, `persist-*`, `keepalive`, `explicit-exit-notify`); `{vpn_srv}` on a
  `tun` interface of `srv`;
  `nomade` in the status file and an address of `{vpn}` on its `tun0`; `ping` from `nomade` to
  `{vpn_srv}`; the probe (certificate `sre-sonde` signed by the CA + the server's `ta.key`) gets
  `Initialization Sequence Completed`; on the `wan`, UDP {vpn_port} traffic from `nomade` to `{srv_wan}`
  and no ICMP in the clear from `nomade` to the VPN or `lana`.
- Answers: {log_ok}; {wan_seen}; {tls_crypt}; {rct}; {tun_addr}.
""",
    "openvpn écoute en UDP {port} sur srv (openvpn-server@server)": "openvpn listens on UDP {port} on srv (openvpn-server@server)",
    "server.conf : server + topology subnet ; dh none + tls-crypt ; user/group + persist ; keepalive + explicit-exit-notify": "server.conf: server + topology subnet; dh none + tls-crypt; user/group + persist; keepalive + explicit-exit-notify",
    "une interface tun du serveur porte {ip}": "a tun interface of the server holds {ip}",
    "nomade.conf : client + remote ; remote-cert-tls server + tls-crypt + nobind": "nomade.conf: client + remote; remote-cert-tls server + tls-crypt + nobind",
    "nomade dans le fichier d'état du serveur ; son tun0 a une adresse du réseau du VPN": "nomade in the status file of the server; its tun0 has an address of the VPN network",
    "ping de nomade vers l'adresse VPN du serveur": "ping from nomade to the VPN address of the server",
    "un client muni d'un certificat signé par la CA et de ta.key se connecte au serveur": "a client holding a certificate signed by the CA and ta.key connects to the server",
    "sur le wan : trafic UDP {port} du nomade vers srv, aucun ICMP en clair du nomade vers le VPN ou les LAN": "on the wan: UDP {port} traffic from nomade to srv, no ICMP in the clear from nomade to the VPN or the LANs",
    "journal, trafic observé, tls-crypt, remote-cert-tls, adresse du tunnel": "log, observed traffic, tls-crypt, remote-cert-tls, address of the tunnel",
    "Partie 4 — Accès au réseau du site A depuis le nomade": "Part 4 — Access to the site A network from the roaming host",
    "push route et forwarding": "push route and forwarding",
    """
Le nomade doit atteindre les machines du site A (`ca`, `m1`, réseau `{lana}`).

1. Sur `srv`, ajoutez à `server.conf` : `push "route {lana_addr} {lana_mask}"` et relancez le
   serveur (`systemctl restart openvpn-server@server`). Sur `nomade`, attendez la reconnexion
   (journal) et regardez `ip route`.
2. `ping {m1}` depuis `nomade` : pourquoi cela ne marche-t-il pas encore ? Activez le routage sur
   `srv` : `sysctl -w net.ipv4.ip_forward=1` (et rendez-le persistant dans `/etc/sysctl.d/`).
3. Depuis `nomade` : `curl http://{m1}/secret.txt` et `curl http://{m1}/` (la page affiche
   l'adresse du client telle que `m1` la voit). Vérifiez aussi `ping ca`.
""": """
The roaming host `nomade` must reach the machines of site A (`ca`, `m1`, network `{lana}`).

1. On `srv`, add to `server.conf`: `push "route {lana_addr} {lana_mask}"` and restart the
   server (`systemctl restart openvpn-server@server`). On `nomade`, wait for the reconnection
   (log) and look at `ip route`.
2. `ping {m1}` from `nomade`: why does it not work yet? Enable routing on `srv`:
   `sysctl -w net.ipv4.ip_forward=1` (and make it persistent in `/etc/sysctl.d/`).
3. From `nomade`: `curl http://{m1}/secret.txt` and `curl http://{m1}/` (the page shows the
   address of the client as `m1` sees it). Also check `ping ca`.
""",
    """
**Indice 1.** Le premier cas de la section @@ref:routing@@ (« Du client vers un réseau derrière le
serveur ») donne les trois conditions à réunir. L'effet de `push "route …"` est dans le tableau du
serveur de la section @@ref:modes@@.
""": """
**Hint 1.** The first case of section @@ref:routing@@ ("From the client to a network behind the
server") gives the three conditions to meet. The effect of `push "route …"` is in the table of the
server in section @@ref:modes@@.
""",
    """
**Indice 2.**

- `Unrecognized option or missing or extra parameter(s) in server.conf` … `push` : les guillemets autour
  de `route …` manquent. Un `echo push "route …"` les enlève : utilisez un éditeur, ou mettez toute la
  ligne entre apostrophes.
- La route vers `{lana}` n'apparaît chez `nomade` qu'à sa **reconnexion**, quelques secondes après le
  redémarrage du serveur.
- La route est là mais `ping {m1}` ne répond pas : laissez-le tourner et lancez `tcpdump -ni eth1 icmp`
  sur `srv`. Aucun paquet n'en sort : `srv` les reçoit par le tunnel et ne les transmet pas.
- `sysctl net.ipv4.ip_forward` sur `srv` doit afficher `1`.
""": """
**Hint 2.**

- `Unrecognized option or missing or extra parameter(s) in server.conf` … `push`: the quotes around
  `route …` are missing. An `echo push "route …"` removes them: use an editor, or put the whole line
  between single quotes.
- The route to `{lana}` appears on `nomade` only when it **reconnects**, a few seconds after the restart
  of the server.
- The route is there but `ping {m1}` gets no reply: leave it running and start `tcpdump -ni eth1 icmp`
  on `srv`. No packet leaves: `srv` receives them through the tunnel and does not forward them.
- `sysctl net.ipv4.ip_forward` on `srv` must print `1`.
""",
    """
**Indice 3.** Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
push "route {lana_addr} {lana_mask}"
```

puis :

```
systemctl restart openvpn-server@server
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ip route
ping -c 3 {m1}
curl http://{m1}/secret.txt
curl http://{m1}/
```
""": """
**Hint 3.** On `srv`, at the end of `/etc/openvpn/server/server.conf`:

```
push "route {lana_addr} {lana_mask}"
```

then:

```
systemctl restart openvpn-server@server
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

On `nomade`, about ten seconds later:

```
ip route
ping -c 3 {m1}
curl http://{m1}/secret.txt
curl http://{m1}/
```
""",
    """
- phrase lue dans `http://m1/secret.txt` : @@{secret:.+}@@
- l'adresse « client » affichée par `http://m1/` est : @@{src_seen:>l'adresse VPN du nomade|l'adresse publique du nomade|l'adresse de srv sur lana}@@
- pourquoi la réponse de `m1` retrouve-t-elle le nomade sans route ajoutée sur `m1` ?
  @@{return:>m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par son interface tun>>>m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par tun0|srv fait du NAT vers lana|le nomade est directement sur lana}@@
""": """
- sentence read in `http://m1/secret.txt`: @@{secret:.+}@@
- the "client" address shown by `http://m1/` is: @@{src_seen:>the VPN address of nomade>>>l'adresse VPN du nomade|the public address of nomade>>>l'adresse publique du nomade|the address of srv on lana>>>l'adresse de srv sur lana}@@
- why does the reply of `m1` find its way back to `nomade` without any route added on `m1`?
  @@{return:>m1 has srv as its default router, which knows the VPN network through its tun interface>>>m1 a srv pour routeur par défaut, qui connaît le réseau du VPN par tun0|srv does NAT towards lana>>>srv fait du NAT vers lana|nomade is directly on lana>>>le nomade est directement sur lana}@@
""",
    """
**Indice 1.** La phrase est le texte que renvoie le premier `curl`, à recopier en entier. Pour la
deuxième réponse, cherchez l'adresse de la ligne `client=` parmi celles qu'affiche `ip -br -4 a` sur
`nomade`, puis sur `srv`. Pour la troisième, suivez la réponse de `m1` pas à pas : lancez `ip route` sur
`m1`, puis sur la machine suivante.
""": """
**Hint 1.** The sentence is the text the first `curl` returns, to be copied in full. For the second
answer, look for the address of the `client=` line among those that `ip -br -4 a` prints on `nomade`,
then on `srv`. For the third one, follow the reply of `m1` step by step: run `ip route` on `m1`, then on
the next machine.
""",
    """
**Solution.** Dans `server.conf` : `push "route {lana_addr} {lana_mask}"`, puis sur `srv`
`sysctl -w net.ipv4.ip_forward=1` et `echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf`.

- Sans forwarding, `srv` reçoit les paquets du nomade pour `m1` par le tunnel (`ip route` dit laquelle de
  ses interfaces `tun` porte `{vpn}` : `tun1` si celui de la partie 1 tourne) mais ne les transmet pas sur
  `eth1`. Le retour marche parce que `m1` envoie sa réponse à son routeur par défaut `srv`
  ({srv_lana}), qui a une route vers `{vpn}` par cette même interface (ajoutée par `server`).
- `m1` voit l'adresse **VPN** du nomade (une adresse de `{vpn}`) : pas de NAT à cette étape.
- Évalué : la directive `push route`, la route vers `{lana}` par `tun0` sur `nomade`, `ip_forward` sur
  `srv`, un `ping` de `nomade` vers `m1`, et la page `http://{m1}/` vue du nomade (adresse client dans `{vpn}`).
- Phrase secrète : « {secret} ».
""": """
**Solution.** In `server.conf`: `push "route {lana_addr} {lana_mask}"`, then on `srv`
`sysctl -w net.ipv4.ip_forward=1` and `echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf`.

- Without forwarding, `srv` receives the packets of `nomade` for `m1` through the tunnel (`ip route` tells
  which of its `tun` interfaces holds `{vpn}`: `tun1` if that of part 1 is running) but does not pass
  them on to `eth1`. The return works because `m1` sends its reply to its default router `srv`
  ({srv_lana}), which has a route to `{vpn}` through that same interface (added by `server`).
- `m1` sees the **VPN** address of `nomade` (an address of `{vpn}`): no NAT at this stage.
- Evaluated: the `push route` directive, the route to `{lana}` through `tun0` on `nomade`, `ip_forward` on
  `srv`, a `ping` from `nomade` to `m1`, and the page `http://{m1}/` seen from `nomade` (client address in `{vpn}`).
- Secret sentence: "{secret}".
""",
    "server.conf pousse la route vers {lana}": "server.conf pushes the route to {lana}",
    "nomade a une route vers {lana} par tun0": "nomade has a route to {lana} through tun0",
    "routage des paquets (ip_forward) activé sur srv": "packet routing (ip_forward) enabled on srv",
    "ping de nomade vers m1 à travers le tunnel": "ping from nomade to m1 through the tunnel",
    "http://m1/ vu du nomade affiche son adresse VPN (pas de NAT vers lana)": "http://m1/ seen from nomade shows its VPN address (no NAT towards lana)",
    "phrase secrète de m1, adresse vue par m1, chemin du retour": "secret sentence of m1, address seen by m1, return path",
    "Partie 5 — Site à site : le réseau du site B": "Part 5 — Site to site: the site B network",
    "gwb client du serveur, iroute": "gwb client of the server, iroute",
    """
La passerelle `gwb` du site B devient un client du serveur, et tout `lanb` (`{lanb}`) doit
dialoguer avec `lana`.

1. Transférez sur `gwb`, dans `/etc/openvpn/client/`, les fichiers `ca.crt`, `siteb.crt`,
   `siteb.key`, `ta.key` ; écrivez `/etc/openvpn/client/siteb.conf` sur le modèle de
   `nomade.conf` et démarrez `openvpn-client@siteb`. Vérifiez dans le fichier d'état de `srv`
   que `siteb` est connecté et que `gwb` a reçu la route vers `lana`.
2. Sur `srv`, déclarez que `lanb` est derrière ce client : dans `server.conf`,
   `client-config-dir ccd` et `route {lanb_addr} {lanb_mask}` ; créez
   `/etc/openvpn/server/ccd/siteb` contenant `iroute {lanb_addr} {lanb_mask}` ; relancez le
   serveur et regardez `ip route` sur `srv` et le fichier d'état (`ROUTING_TABLE`).
3. Activez le routage sur `gwb` (`ip_forward`, persistant). Testez `ping {m1}` depuis `m2`,
   `ping {m2}` depuis `m1`.
4. Le nomade doit aussi joindre `lanb`, mais la route ne doit être poussée qu'à lui (pas à
   `gwb`) : créez `/etc/openvpn/server/ccd/nomade` contenant
   `push "route {lanb_addr} {lanb_mask}"`, relancez, puis depuis `nomade` : `ping {m2}` et
   `curl http://{m2}/secret.txt`.
""": """
The site B gateway `gwb` becomes a client of the server, and the whole of `lanb` (`{lanb}`) must
communicate with `lana`.

1. Transfer to `gwb`, into `/etc/openvpn/client/`, the files `ca.crt`, `siteb.crt`,
   `siteb.key`, `ta.key`; write `/etc/openvpn/client/siteb.conf` modelled on `nomade.conf` and
   start `openvpn-client@siteb`. Check in the status file of `srv` that `siteb` is connected, and
   that `gwb` received the route to `lana`.
2. On `srv`, declare that `lanb` is behind this client: in `server.conf`,
   `client-config-dir ccd` and `route {lanb_addr} {lanb_mask}`; create
   `/etc/openvpn/server/ccd/siteb` containing `iroute {lanb_addr} {lanb_mask}`; restart the
   server and look at `ip route` on `srv` and at the status file (`ROUTING_TABLE`).
3. Enable routing on `gwb` (`ip_forward`, persistent). Test `ping {m1}` from `m2`,
   `ping {m2}` from `m1`.
4. `nomade` must also reach `lanb`, but the route must be pushed to it alone (not to `gwb`):
   create `/etc/openvpn/server/ccd/nomade` containing
   `push "route {lanb_addr} {lanb_mask}"`, restart, then from `nomade`: `ping {m2}` and
   `curl http://{m2}/secret.txt`.
""",
    """
**Indice 1.** Le cas « Site à site » de la section @@ref:routing@@ dit ce que le serveur doit apprendre
et pourquoi le nomade reçoit sa route à part. Les fichiers par client (`client-config-dir`) sont dans le
tableau du serveur de la section @@ref:modes@@, le contenu du fichier d'état dans la section
@@ref:config@@.
""": """
**Hint 1.** The "Site to site" case of section @@ref:routing@@ says what the server must learn and why
the nomad gets its route separately. The files per client (`client-config-dir`) are in the table of the
server in section @@ref:modes@@, the content of the status file in section @@ref:config@@.
""",
    """
**Indice 2.**

- `--client-config-dir fails with 'ccd': No such file or directory` : créez le répertoire avant de
  relancer le serveur.
- Un fichier de `ccd` porte exactement le nom du certificat (`siteb`, `nomade`), sans extension.
  `Could not access file 'ccd/siteb': Permission denied` : le serveur tourne sous `nobody`, le fichier
  doit être lisible par tous (mode `644`).
- `ping` entre `m1` et `m2` : il échoue tant que les étapes 2 **et** 3 ne sont pas terminées. Contrôlez
  les trois maillons : la ligne `ROUTING_TABLE,{lanb},siteb` du fichier d'état, la route vers `{lanb}`
  dans `ip route` sur `srv`, et `sysctl net.ipv4.ip_forward` sur `gwb`.
- Chaque client lit ses routes à la connexion : après une modification dans `ccd`, relancez le serveur
  et attendez une dizaine de secondes.
- `Redirect Host` dans le `ping` de `nomade` vers `m2` n'est pas une panne : `srv` signale qu'il renvoie
  le paquet par l'interface où il l'a reçu. `ping` compte ce message comme une erreur ; une ligne
  `bytes from` suffit.
""": """
**Hint 2.**

- `--client-config-dir fails with 'ccd': No such file or directory`: create the directory before you
  restart the server.
- A file of `ccd` has exactly the name of the certificate (`siteb`, `nomade`), without an extension.
  `Could not access file 'ccd/siteb': Permission denied`: the server runs as `nobody`, the file must be
  readable by all (mode `644`).
- `ping` between `m1` and `m2`: it fails as long as steps 2 **and** 3 are not both done. Check the three
  links: the line `ROUTING_TABLE,{lanb},siteb` of the status file, the route to `{lanb}` in `ip route`
  on `srv`, and `sysctl net.ipv4.ip_forward` on `gwb`.
- Each client reads its routes when it connects: after a change in `ccd`, restart the server and wait
  about ten seconds.
- `Redirect Host` in the `ping` from `nomade` to `m2` is not a failure: `srv` reports that it sends the
  packet back through the interface it came from. `ping` counts this message as an error; one
  `bytes from` line is enough.
""",
    """
**Indice 3.** Sur `ca` :

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/siteb.crt pki/private/siteb.key ta.key /shared/
```

Sur `gwb`, dans `/etc/openvpn/client/siteb.conf` :

```
{client_conf}```

puis :

```
cd /shared
cp ca.crt siteb.crt siteb.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/siteb.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@siteb
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
client-config-dir ccd
route {lanb_addr} {lanb_mask}
```

puis :

```
cd /etc/openvpn/server
mkdir -p ccd
echo 'iroute {lanb_addr} {lanb_mask}' > ccd/siteb
echo 'push "route {lanb_addr} {lanb_mask}"' > ccd/nomade
chmod 644 ccd/siteb ccd/nomade
systemctl restart openvpn-server@server
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ping -c 3 {m2}
curl http://{m2}/secret.txt
```
""": """
**Hint 3.** On `ca`:

```
cd /root/easy-rsa
cp pki/ca.crt pki/issued/siteb.crt pki/private/siteb.key ta.key /shared/
```

On `gwb`, in `/etc/openvpn/client/siteb.conf`:

```
{client_conf}```

then:

```
cd /shared
cp ca.crt siteb.crt siteb.key ta.key /etc/openvpn/client/
chmod 600 /etc/openvpn/client/siteb.key /etc/openvpn/client/ta.key
systemctl enable --now openvpn-client@siteb
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vpn.conf
```

On `srv`, at the end of `/etc/openvpn/server/server.conf`:

```
client-config-dir ccd
route {lanb_addr} {lanb_mask}
```

then:

```
cd /etc/openvpn/server
mkdir -p ccd
echo 'iroute {lanb_addr} {lanb_mask}' > ccd/siteb
echo 'push "route {lanb_addr} {lanb_mask}"' > ccd/nomade
chmod 644 ccd/siteb ccd/nomade
systemctl restart openvpn-server@server
```

On `nomade`, about ten seconds later:

```
ping -c 3 {m2}
curl http://{m2}/secret.txt
```
""",
    """
- phrase lue dans `http://m2/secret.txt` depuis `nomade` : @@{secret:.+}@@
- `iroute` dans `ccd/siteb` renseigne : @@{iroute:>OpenVPN : quel client est la passerelle de ce réseau|le noyau du serveur : envoyer ces paquets dans le tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|le client : la route à installer chez lui}@@
- `route` dans `server.conf` renseigne : @@{route:>le noyau du serveur : envoyer ces paquets dans le tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|OpenVPN : quel client est la passerelle de ce réseau|le client : la route à installer chez lui}@@
- si la ligne `push "route …"` vers `lanb` était dans `server.conf` plutôt que dans `ccd/nomade` :
  @@{ccd_push:>gwb aurait une route vers son propre LAN par le tunnel|rien ne changerait|le nomade perdrait sa route vers lana}@@
""": """
- sentence read in `http://m2/secret.txt` from `nomade`: @@{secret:.+}@@
- `iroute` in `ccd/siteb` tells: @@{iroute:>OpenVPN: which client is the gateway of this network>>>OpenVPN : quel client est la passerelle de ce réseau|the kernel of the server: send these packets into the tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|the client: the route to install on its side>>>le client : la route à installer chez lui}@@
- `route` in `server.conf` tells: @@{route:>the kernel of the server: send these packets into the tunnel>>>le noyau du serveur : envoyer ces paquets dans tun0|OpenVPN: which client is the gateway of this network>>>OpenVPN : quel client est la passerelle de ce réseau|the client: the route to install on its side>>>le client : la route à installer chez lui}@@
- if the `push "route …"` line to `lanb` were in `server.conf` rather than in `ccd/nomade`:
  @@{ccd_push:>gwb would have a route to its own LAN through the tunnel>>>gwb aurait une route vers son propre LAN par le tunnel|nothing would change>>>rien ne changerait|nomade would lose its route to lana>>>le nomade perdrait sa route vers lana}@@
""",
    """
**Indice 1.** La phrase est le texte que renvoie `curl` depuis `nomade`. `iroute` et `route` sont
expliquées côte à côte dans le cas « Site à site » de la section @@ref:routing@@. Pour la dernière
réponse, demandez-vous quels clients reçoivent un `push` écrit dans `server.conf`, puis regardez dans
`ip route`, sur `gwb`, comment cette machine joint déjà `lanb`.
""": """
**Hint 1.** The sentence is the text that `curl` returns from `nomade`. `iroute` and `route` are
explained side by side in the "Site to site" case of section @@ref:routing@@. For the last answer, ask
yourself which clients receive a `push` written in `server.conf`, then look in `ip route`, on `gwb`, how
this machine already reaches `lanb`.
""",
    """
**Solution.** `/etc/openvpn/client/siteb.conf` sur `gwb` :

```
{client_conf}```

Sur `srv`, dans `server.conf` : `client-config-dir ccd` et `route {lanb_addr} {lanb_mask}` ;
`/etc/openvpn/server/ccd/siteb` : `{ccd_siteb}` ; `/etc/openvpn/server/ccd/nomade` :
`{ccd_nomade}` ; `sysctl -w net.ipv4.ip_forward=1` sur `gwb`.

- `iroute` est le routage **interne** d'OpenVPN (vers quel client envoyer un paquet que le noyau lui confie),
  `route` celui du **noyau** (envoyer dans l'interface `tun` du serveur les paquets pour `lanb`). Les deux
  sont nécessaires.
  Le fichier d'état montre alors `ROUTING_TABLE,{lanb},siteb,…`.
- `m2` → `m1` : `gwb` (routeur par défaut de `m2`) a reçu la route vers `lana` par le tunnel (`push route`
  de la partie 4), `srv` route vers `eth1`. `m1` → `m2` : `srv` (routeur par défaut de `m1`) envoie dans
  le tunnel (`route`), OpenVPN choisit le client `siteb` (`iroute`), `gwb` route vers `eth1`.
- Sur `srv` comme sur `gwb`, le tunnel de la partie 1 tient `tun0` : celui-ci est `tun1`.
- `nomade` → `m2` : route poussée par `ccd/nomade`, puis `srv` route entre ses deux clients grâce à
  `ip_forward` (sans `client-to-client`).
- Évalué : `siteb` dans le fichier d'état, `client-config-dir` + `iroute`, `route` + la route du noyau de
  `srv` vers `{lanb}` par une interface `tun`, `ROUTING_TABLE`, `ip_forward` sur `gwb`, la route de `gwb`
  vers `lana` par une interface `tun`, les trois `ping` (`m2`→`m1`, `m1`→`m2`, `nomade`→`m2`).
- Phrase secrète de `m2` : « {secret} ».
""": """
**Solution.** `/etc/openvpn/client/siteb.conf` on `gwb`:

```
{client_conf}```

On `srv`, in `server.conf`: `client-config-dir ccd` and `route {lanb_addr} {lanb_mask}`;
`/etc/openvpn/server/ccd/siteb`: `{ccd_siteb}`; `/etc/openvpn/server/ccd/nomade`:
`{ccd_nomade}`; `sysctl -w net.ipv4.ip_forward=1` on `gwb`.

- `iroute` is the **internal** routing of OpenVPN (to which client to send a packet the kernel
  hands over), `route` that of the **kernel** (send the packets for `lanb` into the `tun` interface of the
  server). Both are needed. The status file then shows `ROUTING_TABLE,{lanb},siteb,…`.
- `m2` → `m1`: `gwb` (default router of `m2`) received the route to `lana` through the tunnel (`push route`
  of part 4), `srv` routes to `eth1`. `m1` → `m2`: `srv` (default router of `m1`) sends into
  the tunnel (`route`), OpenVPN picks the client `siteb` (`iroute`), `gwb` routes to `eth1`.
- On `srv` as on `gwb`, the tunnel of part 1 holds `tun0`: this one is `tun1`.
- `nomade` → `m2`: route pushed by `ccd/nomade`, then `srv` routes between its two clients thanks
  to `ip_forward` (without `client-to-client`).
- Evaluated: `siteb` in the status file, `client-config-dir` + `iroute`, `route` + the kernel route of
  `srv` to `{lanb}` through a `tun` interface, `ROUTING_TABLE`, `ip_forward` on `gwb`, the route of `gwb`
  to `lana` through a `tun` interface, the three `ping`s (`m2`→`m1`, `m1`→`m2`, `nomade`→`m2`).
- Secret sentence of `m2`: "{secret}".
""",
    "siteb connecté (fichier d'état) ; siteb.conf : client, remote, remote-cert-tls server, tls-crypt": "siteb connected (status file); siteb.conf: client, remote, remote-cert-tls server, tls-crypt",
    "client-config-dir dans server.conf ; iroute {lanb} dans ccd/siteb": "client-config-dir in server.conf; iroute {lanb} in ccd/siteb",
    "route {lanb} dans server.conf et dans la table de routage de srv (par son interface tun)": "route {lanb} in server.conf and in the routing table of srv (through its tun interface)",
    "la table de routage interne du serveur (fichier d'état) associe {lanb} à siteb": "the internal routing table of the server (status file) maps {lanb} to siteb",
    "ip_forward sur gwb ; route de gwb vers lana par le tunnel (poussée par le serveur)": "ip_forward on gwb; route of gwb to lana through the tunnel (pushed by the server)",
    "ping m2 → m1, m1 → m2 et nomade → m2 à travers les tunnels": "ping m2 → m1, m1 → m2 and nomade → m2 through the tunnels",
    "phrase secrète de m2 ; iroute, route et push par client": "secret sentence of m2; iroute, route and per-client push",
    "Partie 6 — Tunnel complet pour le nomade et NAT": "Part 6 — Full tunnel for the roaming host and NAT",
    "redirect-gateway def1 et NAT sur srv": "redirect-gateway def1 and NAT on srv",
    """
Depuis son hôtel, le nomade veut que **tout** son trafic, y compris vers Internet, passe par le
VPN de l'entreprise (`web`, `{web}`, est un serveur web « sur Internet », derrière le routeur
`inet` du fournisseur d'accès).

**1.** Depuis `nomade`, `curl http://{web}/` : quelle adresse client `web` voit-il ? Notez `ip route`.

**2.** Sur `srv`, ajoutez à `/etc/openvpn/server/ccd/nomade` la ligne `push "redirect-gateway def1"`
(au nomade seulement : la passerelle `gwb` doit garder sa route par défaut) et relancez le
serveur. Sur `nomade`, après reconnexion, lisez `ip route` et refaites le `curl` : pourquoi
échoue-t-il ?

**3.** Sur `srv`, faites du **NAT** pour le trafic venant du VPN vers le `wan` :

```
nft add table ip nat
nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}'
nft add rule ip nat postrouting ip saddr {vpn} oifname eth0 masquerade
```

(ou écrivez ces règles dans `/etc/nftables.conf` et chargez-le avec `nft -f`). Refaites le
`curl` depuis `nomade` et vérifiez que `gwb` a toujours sa route par défaut.
""": """
From the hotel, the roaming user wants **all** the traffic of `nomade`, including to the Internet,
to go through the company VPN (`web`, `{web}`, is a web server "on the Internet", behind the
router `inet` of the Internet service provider).

**1.** From `nomade`, `curl http://{web}/`: which client address does `web` see? Note down `ip route`.

**2.** On `srv`, add to `/etc/openvpn/server/ccd/nomade` the line `push "redirect-gateway def1"`
(to `nomade` only: the gateway `gwb` must keep its default route) and restart the server. On
`nomade`, after the reconnection, read `ip route` and run the `curl` again: why does it fail?

**3.** On `srv`, do **NAT** for the traffic coming from the VPN towards the `wan`:

```
nft add table ip nat
nft 'add chain ip nat postrouting {{ type nat hook postrouting priority 100; }}'
nft add rule ip nat postrouting ip saddr {vpn} oifname eth0 masquerade
```

(or write these rules in `/etc/nftables.conf` and load it with `nft -f`). Run the `curl` again
from `nomade` and check that `gwb` still has its default route.
""",
    """
**Indice 1.** Le cas « Tunnel complet » de la section @@ref:routing@@ explique les routes que le client
ajoute, et la règle que le serveur doit appliquer aux paquets qui sortent vers Internet.
""": """
**Hint 1.** The "Full tunnel" case of section @@ref:routing@@ explains the routes the client adds, and
the rule the server must apply to the packets that leave for the Internet.
""",
    """
**Indice 2.**

- `ip route` sur `nomade` n'a pas changé une dizaine de secondes après le redémarrage du serveur :
  `ccd/nomade` n'a pas été lu (nom du fichier, mode `644`), ou la ligne n'y est pas.
- Pendant le `curl` qui échoue, lancez `tcpdump -ni eth0 host {web}` sur `srv` : des demandes partent,
  rien ne revient. Regardez leur adresse source.
- `syntax error near unexpected token` à `nft add chain` : les apostrophes autour de la commande
  manquent, le shell lit lui-même les accolades et le `;`.
- `nft list ruleset` sur `srv` doit montrer la règle une seule fois ; tapée deux fois, elle y est en
  double.
- `gwb` reçoit lui aussi de nouvelles routes : la directive est dans `server.conf` ; sa place est dans
  `ccd/nomade`.
""": """
**Hint 2.**

- `ip route` on `nomade` has not changed about ten seconds after the restart of the server: `ccd/nomade`
  was not read (name of the file, mode `644`), or the line is not in it.
- During the `curl` that fails, run `tcpdump -ni eth0 host {web}` on `srv`: requests leave, nothing
  comes back. Look at their source address.
- `syntax error near unexpected token` at `nft add chain`: the single quotes around the command are
  missing, the shell reads the braces and the `;` itself.
- `nft list ruleset` on `srv` must show the rule only once; typed twice, it is there twice.
- `gwb` gets new routes too: the directive is in `server.conf`; its place is in `ccd/nomade`.
""",
    """
**Indice 3.** Sur `srv`, le fichier `/etc/openvpn/server/ccd/nomade` devient :

```
{ccd_nomade}```

et `/etc/nftables.conf` contient :

```
{nft}```

puis :

```
chmod 644 /etc/openvpn/server/ccd/nomade
nft -f /etc/nftables.conf
systemctl restart openvpn-server@server
```

Sur `nomade`, une dizaine de secondes plus tard :

```
ip route
curl http://{web}/
```
""": """
**Hint 3.** On `srv`, the file `/etc/openvpn/server/ccd/nomade` becomes:

```
{ccd_nomade}```

and `/etc/nftables.conf` holds:

```
{nft}```

then:

```
chmod 644 /etc/openvpn/server/ccd/nomade
nft -f /etc/nftables.conf
systemctl restart openvpn-server@server
```

On `nomade`, about ten seconds later:

```
ip route
curl http://{web}/
```
""",
    """
- `redirect-gateway def1` installe chez le client : @@{def1:>deux routes 0.0.0.0/1 et 128.0.0.0/1, plus précises que la route par défaut qui reste en place|une nouvelle route par défaut à la place de l'ancienne|une route vers le réseau du serveur seulement}@@
- adresse client affichée par `http://web/` depuis `nomade` une fois le tunnel complet et le NAT en place : @@{inet_sees:[0-9.]+}@@
- pourquoi le NAT est-il nécessaire ? @@{nat:>Internet n'a pas de route vers le réseau du VPN : les réponses ne reviendraient pas|OpenVPN ne peut pas chiffrer les paquets vers Internet|le nomade n'a pas de route par défaut}@@
- routeur par défaut de `gwb` après cette partie : @@{gwb_default:[0-9.]+}@@
""": """
- `redirect-gateway def1` installs on the client: @@{def1:>two routes 0.0.0.0/1 and 128.0.0.0/1, more specific than the default route, which stays in place>>>deux routes 0.0.0.0/1 et 128.0.0.0/1, plus précises que la route par défaut qui reste en place|a new default route replacing the old one>>>une nouvelle route par défaut à la place de l'ancienne|a route to the network of the server only>>>une route vers le réseau du serveur seulement}@@
- client address shown by `http://web/` from `nomade` once the full tunnel and the NAT are in place: @@{inet_sees:[0-9.]+}@@
- why is NAT needed? @@{nat:>the Internet has no route to the VPN network: the replies would not come back>>>Internet n'a pas de route vers le réseau du VPN : les réponses ne reviendraient pas|OpenVPN cannot encrypt the packets to the Internet>>>OpenVPN ne peut pas chiffrer les paquets vers Internet|nomade has no default route>>>le nomade n'a pas de route par défaut}@@
- default router of `gwb` after this part: @@{gwb_default:[0-9.]+}@@
""",
    """
**Indice 1.** Pour la première réponse, comparez `ip route` sur `nomade` avant et après l'étape 2 :
quelles lignes sont nouvelles, l'ancienne route par défaut est-elle encore là ? La deuxième est la
valeur de `client=` dans le dernier `curl`. Pour le NAT, pensez au chemin du **retour** : à quelle
adresse `web` répond-il, et qui connaît ce réseau ? La dernière est dans la ligne `default` de
`ip route`, sur `gwb`.
""": """
**Hint 1.** For the first answer, compare `ip route` on `nomade` before and after step 2: which lines
are new, is the old default route still there? The second one is the value of `client=` in the last
`curl`. For the NAT, think of the way **back**: which address does `web` reply to, and who knows that
network? The last one is in the `default` line of `ip route`, on `gwb`.
""",
    """
**Solution.** `/etc/openvpn/server/ccd/nomade` :

```
{ccd_nomade}```

et sur `srv` (fichier `/etc/nftables.conf`, chargé par `nft -f /etc/nftables.conf`) :

```
{nft}```

- Avant : `web` voit `{nomade}` (le nomade sort par `inet` directement). Après `def1` : `ip route` sur
  `nomade` montre `0.0.0.0/1` et `128.0.0.0/1` via `{vpn_srv}` (`tun0`) et une route hôte `{srv_wan}` via
  `{inet}` (l'ancienne passerelle) pour que le tunnel lui-même reste joignable ; la route par défaut
  d'origine est conservée. Sans NAT, `web` reçoit des paquets de source `{vpn}` et ni lui ni `inet` n'ont de
  route de retour vers ce réseau. Avec le `masquerade`, `web` voit `{srv_wan}`.
- `gwb` garde `default via {inet}` : la redirection n'est poussée qu'au nomade (`ccd/nomade`).
- Évalué : la directive dans `ccd/nomade`, les deux routes `/1` par `tun0` sur `nomade`, la route par défaut
  intacte sur `gwb`, une règle `masquerade` (ou `snat` vers une adresse) dans le jeu de règles de `srv`,
  `curl http://{web}/` depuis `nomade` affichant `client={srv_wan}`, et sur le `wan` aucune requête TCP 80
  vers `web` partant de `{nomade}` mais des requêtes TCP 80 de `{srv_wan}`.
- Réponses : {def1} ; {inet_sees} ; {nat} ; {gwb_default}.
""": """
**Solution.** `/etc/openvpn/server/ccd/nomade`:

```
{ccd_nomade}```

and on `srv` (file `/etc/nftables.conf`, loaded by `nft -f /etc/nftables.conf`):

```
{nft}```

- Before: `web` sees `{nomade}` (`nomade` goes out through `inet` directly). After `def1`: `ip route` on
  `nomade` shows `0.0.0.0/1` and `128.0.0.0/1` via `{vpn_srv}` (`tun0`) and a host route `{srv_wan}` via
  `{inet}` (the old gateway) so that the tunnel itself stays reachable; the original default route
  is kept. Without NAT, `web` receives packets with source `{vpn}` and neither it nor `inet` has a
  return route to that network. With the `masquerade`, `web` sees `{srv_wan}`.
- `gwb` keeps `default via {inet}`: the redirection is pushed to `nomade` only (`ccd/nomade`).
- Evaluated: the directive in `ccd/nomade`, the two `/1` routes through `tun0` on `nomade`, the default route
  intact on `gwb`, a `masquerade` rule (or a `snat` to an address) in the ruleset of `srv`,
  `curl http://{web}/` from `nomade` showing `client={srv_wan}`, and on the `wan` no TCP 80 request
  to `web` leaving from `{nomade}` but TCP 80 requests from `{srv_wan}`.
- Answers: {def1}; {inet_sees}; {nat}; {gwb_default}.
""",
    "ccd/nomade pousse redirect-gateway def1 (au nomade seulement)": "ccd/nomade pushes redirect-gateway def1 (to nomade only)",
    "routes 0.0.0.0/1 et 128.0.0.0/1 par tun0 sur nomade": "routes 0.0.0.0/1 and 128.0.0.0/1 through tun0 on nomade",
    "ccd/nomade pousse redirect-gateway, et gwb a gardé sa route par défaut vers inet (pas de tunnel complet pour le site B)": "ccd/nomade pushes redirect-gateway, and gwb kept its default route to inet (no full tunnel for site B)",
    "règle masquerade (nftables ou iptables) sur srv": "masquerade rule (nftables or iptables) on srv",
    "http://web/ vu du nomade affiche l'adresse publique de srv : tout le trafic passe par le VPN": "http://web/ seen from nomade shows the public address of srv: all the traffic goes through the VPN",
    "sur le wan : requêtes TCP 80 vers web depuis srv, aucune depuis l'adresse publique du nomade": "on the wan: TCP 80 requests to web from srv, none from the public address of nomade",
    "def1, adresse vue par web, rôle du NAT, route par défaut de gwb": "def1, address seen by web, role of the NAT, default route of gwb",
    "Partie 7 — Révocation d'un certificat (CRL)": "Part 7 — Revocation of a certificate (CRL)",
    "Révocation du certificat ancien": "Revocation of the ancien certificate",
    """
Le portable de l'utilisateur `ancien` a été volé : son certificat doit être refusé.

1. Sur `ca` : `./easyrsa revoke ancien` puis `./easyrsa gen-crl`. Lisez `pki/index.txt` et
   `openssl crl -in pki/crl.pem -noout -text`.
2. Transférez `pki/crl.pem` sur `srv` dans `/etc/openvpn/server/crl.pem` — en mode **644** : le
   serveur tourne sous `nobody` et relit ce fichier — et ajoutez `crl-verify crl.pem` à
   `server.conf` ; relancez le serveur.
3. Vérifiez que `nomade` et `siteb` se reconnectent, puis testez le certificat révoqué, par
   exemple depuis `nomade`, avec le certificat et la clé de `ancien` copiés dans `/root` sous les noms
   `ancien.crt` et `ancien.key`. `revoke` a déplacé le certificat dans `pki/revoked/certs_by_serial/`,
   sous son numéro de série ; la clé est restée dans `pki/private/`. Lancez :
   `openvpn --client --dev tun --proto udp --remote {srv_wan} {vpn_port} --nobind --ca
   /etc/openvpn/client/ca.crt --cert /root/ancien.crt --key /root/ancien.key --tls-crypt
   /etc/openvpn/client/ta.key --remote-cert-tls server --route-nopull --verb 3` (arrêt par
   Ctrl-C), en regardant le journal du serveur.
""": """
The laptop of the user `ancien` has been stolen: their certificate must be refused.

1. On `ca`: `./easyrsa revoke ancien` then `./easyrsa gen-crl`. Read `pki/index.txt` and
   `openssl crl -in pki/crl.pem -noout -text`.
2. Transfer `pki/crl.pem` to `srv` as `/etc/openvpn/server/crl.pem` — in mode **644**: the
   server runs as `nobody` and reads this file again — and add `crl-verify crl.pem` to
   `server.conf`; restart the server.
3. Check that `nomade` and `siteb` reconnect, then test the revoked certificate, for example from
   `nomade`, with the certificate and the key of `ancien` copied into `/root` under the names
   `ancien.crt` and `ancien.key`. `revoke` moved the certificate to `pki/revoked/certs_by_serial/`, under
   its serial number; the key stayed in `pki/private/`. Run:
   `openvpn --client --dev tun --proto udp --remote {srv_wan} {vpn_port} --nobind --ca
   /etc/openvpn/client/ca.crt --cert /root/ancien.crt --key /root/ancien.key --tls-crypt
   /etc/openvpn/client/ta.key --remote-cert-tls server --route-nopull --verb 3` (stop it with
   Ctrl-C), while watching the log of the server.
""",
    """
**Indice 1.** Les deux commandes d'easy-rsa et la directive du serveur sont dans la section @@ref:pki@@
(le point sur la révocation), avec le mode que doit avoir le fichier. Les messages d'un certificat
refusé sont dans la section @@ref:diagnostic@@.
""": """
**Hint 1.** The two easy-rsa commands and the directive of the server are in section @@ref:pki@@ (the
point about the revocation), with the mode the file must have. The messages of a refused certificate are
in section @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- L'ordre compte : une CRL créée **avant** la révocation ne contient pas le certificat. Le
  `Serial Number` qu'affiche `openssl crl` doit être celui de la ligne `ancien` de `pki/index.txt`.
- `cp: cannot stat 'pki/issued/ancien.crt'` : `revoke` l'a retiré de ce répertoire. Si
  `pki/revoked/certs_by_serial/` contient plusieurs fichiers, le bon porte le numéro de série de la ligne
  `ancien` de `pki/index.txt`.
- `--crl-verify fails with 'crl.pem': No such file or directory` : copiez le fichier avant de relancer
  le serveur.
- Plus aucun client ne se connecte et le journal du serveur dit `CRL: cannot read: crl.pem` : le fichier
  n'est pas lisible par `nobody`. `gen-crl` le crée en mode `600`, et `cp` garde ce mode.
- La sortie du client révoqué s'arrête après `VERIFY OK: depth=0, CN=srv`, sans dire pourquoi : la
  raison est dans le journal de `srv`.
""": """
**Hint 2.**

- The order matters: a CRL created **before** the revocation does not contain the certificate. The
  `Serial Number` printed by `openssl crl` must be the one of the `ancien` line of `pki/index.txt`.
- `cp: cannot stat 'pki/issued/ancien.crt'`: `revoke` removed it from that directory. If
  `pki/revoked/certs_by_serial/` holds several files, the right one has the serial number of the `ancien`
  line of `pki/index.txt`.
- `--crl-verify fails with 'crl.pem': No such file or directory`: copy the file before you restart the
  server.
- No client connects any more and the log of the server says `CRL: cannot read: crl.pem`: the file is
  not readable by `nobody`. `gen-crl` creates it with mode `600`, and `cp` keeps this mode.
- The output of the revoked client stops after `VERIFY OK: depth=0, CN=srv`, without saying why: the
  reason is in the log of `srv`.
""",
    """
**Indice 3.** Sur `ca` (mot de passe `{passphrase}`, et `yes` pour confirmer) :

```
cd /root/easy-rsa
./easyrsa revoke ancien
./easyrsa gen-crl
cp pki/crl.pem /shared/
cp pki/revoked/certs_by_serial/*.crt /shared/ancien.crt
cp pki/private/ancien.key /shared/
```

Sur `srv`, à la fin de `/etc/openvpn/server/server.conf` :

```
crl-verify crl.pem
```

puis :

```
cp /shared/crl.pem /etc/openvpn/server/
chmod 644 /etc/openvpn/server/crl.pem
systemctl restart openvpn-server@server
```

Sur `nomade`, copiez les deux fichiers, puis lancez la commande de l'étape 3 :

```
cp /shared/ancien.crt /shared/ancien.key /root/
```

et lisez la raison du refus sur `srv` :

```
journalctl -u openvpn-server@server | grep ancien
```
""": """
**Hint 3.** On `ca` (password `{passphrase}`, and `yes` to confirm):

```
cd /root/easy-rsa
./easyrsa revoke ancien
./easyrsa gen-crl
cp pki/crl.pem /shared/
cp pki/revoked/certs_by_serial/*.crt /shared/ancien.crt
cp pki/private/ancien.key /shared/
```

On `srv`, at the end of `/etc/openvpn/server/server.conf`:

```
crl-verify crl.pem
```

then:

```
cp /shared/crl.pem /etc/openvpn/server/
chmod 644 /etc/openvpn/server/crl.pem
systemctl restart openvpn-server@server
```

On `nomade`, copy the two files, then run the command of step 3:

```
cp /shared/ancien.crt /shared/ancien.key /root/
```

and read the reason of the refusal on `srv`:

```
journalctl -u openvpn-server@server | grep ancien
```
""",
    """
- lettre qui marque un certificat révoqué dans `pki/index.txt` : @@{letter:>V|R|E}@@
- ce que le journal du **serveur** affiche pour le client révoqué : @@{log:>VERIFY ERROR … certificate revoked>>>VERIFY ERROR … certificate revoked / CRL CHECK FAILED|AUTH_FAILED|Initialization Sequence Completed|Options error}@@
- faut-il redémarrer le serveur après avoir recopié une nouvelle CRL ? @@{restart:>non : la CRL est relue à chaque connexion si le fichier a changé|oui, toujours|oui, et redémarrer aussi les clients}@@
- la révocation coupe-t-elle une session de `ancien` déjà ouverte ? @@{session:>non, à la prochaine renégociation TLS (reneg-sec) ou au redémarrage du serveur|oui, immédiatement|oui, au prochain paquet de données}@@
""": """
- letter that marks a revoked certificate in `pki/index.txt`: @@{letter:>V|R|E}@@
- what the log of the **server** shows for the revoked client: @@{log:>VERIFY ERROR … certificate revoked>>>VERIFY ERROR … certificate revoked / CRL CHECK FAILED|AUTH_FAILED|Initialization Sequence Completed|Options error}@@
- must the server be restarted after copying a new CRL? @@{restart:>no: the CRL is read again at every connection if the file has changed>>>non : la CRL est relue à chaque connexion si le fichier a changé|yes, always>>>oui, toujours|yes, and the clients must be restarted too>>>oui, et redémarrer aussi les clients}@@
- does the revocation cut a session of `ancien` that is already open? @@{session:>no, only at the next TLS renegotiation (reneg-sec) or when the server restarts>>>non, à la prochaine renégociation TLS (reneg-sec) ou au redémarrage du serveur|yes, immediately>>>oui, immédiatement|yes, at the next data packet>>>oui, au prochain paquet de données}@@
""",
    """
**Indice 1.** La lettre est la première de la ligne `ancien` de `pki/index.txt`. La deuxième réponse se
lit dans le journal de `srv` pendant l'essai de l'étape 3. Les deux dernières sont dans la section
@@ref:pki@@, au point sur la révocation : quand le serveur relit-il le fichier, et quand vérifie-t-il de
nouveau un client déjà connecté ?
""": """
**Hint 1.** The letter is the first one of the `ancien` line of `pki/index.txt`. The second answer is
read in the log of `srv` during the test of step 3. The last two are in section @@ref:pki@@, at the
point about the revocation: when does the server read the file again, and when does it check again a
client that is already connected?
""",
    """
**Solution.** Sur `ca` : `./easyrsa revoke ancien && ./easyrsa gen-crl && cp pki/crl.pem /shared/` ;
sur `srv` : `cp /shared/crl.pem /etc/openvpn/server/ && chmod 644 /etc/openvpn/server/crl.pem`, puis
`crl-verify crl.pem` dans `server.conf` et `systemctl restart openvpn-server@server`.

- `pki/index.txt` : la ligne de `ancien` commence par `R` (révoqué, avec la date) ; `openssl crl … -text`
  liste son numéro de série. Côté serveur : `VERIFY ERROR: depth=0, error=certificate revoked` puis
  `TLS Error`, et côté client la poignée de main échoue.
- Le fichier `crl.pem` est relu à chaque nouvelle connexion quand son horodatage change : pas de
  redémarrage, mais il faut recopier la CRL à chaque révocation. Elle doit être lisible par `nobody`
  (mode 644) : au démarrage, le serveur la lit encore en `root` ; mais dès que le fichier change pendant
  qu'il tourne, il la relit sous `nobody` et, s'il ne peut pas, refuse **tous** les clients.
- Évalué : `R` pour `ancien` dans `index.txt`, `crl.pem` signé par la CA contenant la série de `ancien`
  (sur `ca` et sur `srv`), `crl-verify` dans `server.conf`, et la sonde : refusée avec le certificat
  `ancien`, acceptée avec le sien.
- Réponses : {letter} ; {log} ; {restart} ; {session}.
""": """
**Solution.** On `ca`: `./easyrsa revoke ancien && ./easyrsa gen-crl && cp pki/crl.pem /shared/`;
on `srv`: `cp /shared/crl.pem /etc/openvpn/server/ && chmod 644 /etc/openvpn/server/crl.pem`, then
`crl-verify crl.pem` in `server.conf` and `systemctl restart openvpn-server@server`.

- `pki/index.txt`: the line of `ancien` starts with `R` (revoked, with the date); `openssl crl … -text`
  lists its serial number. On the server side: `VERIFY ERROR: depth=0, error=certificate revoked`
  then `TLS Error`, and on the client side the handshake fails.
- The `crl.pem` file is read again at every new connection when its timestamp changes: no restart,
  but the CRL must be copied again at every revocation. It must be readable by `nobody` (mode 644): when
  it starts, the server still reads it as `root`; but as soon as the file changes while it runs, it reads
  it again as `nobody` and, if it cannot, refuses **every** client.
- Evaluated: `R` for `ancien` in `index.txt`, `crl.pem` signed by the CA containing the serial of
  `ancien` (on `ca` and on `srv`), `crl-verify` in `server.conf`, and the probe: refused with the
  certificate `ancien`, accepted with its own.
- Answers: {letter}; {log}; {restart}; {session}.
""",
    "le certificat ancien est marqué révoqué (R) dans pki/index.txt": "the ancien certificate is marked revoked (R) in pki/index.txt",
    "pki/crl.pem signé par la CA et contenant le numéro de série de ancien": "pki/crl.pem signed by the CA and containing the serial number of ancien",
    "crl-verify dans server.conf ; crl.pem sur srv contient la série de ancien et reste lisible par nobody": "crl-verify in server.conf; crl.pem on srv contains the serial of ancien and stays readable by nobody",
    "le serveur refuse le certificat révoqué ancien (et accepte toujours un certificat valide)": "the server refuses the revoked certificate ancien (and still accepts a valid certificate)",
    "index.txt, journal du serveur, relecture de la CRL, sessions ouvertes": "index.txt, server log, re-reading of the CRL, open sessions",
}}
