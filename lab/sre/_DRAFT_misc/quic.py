"""QUIC lab: first contact with HTTP/3, decrypting a QUIC capture, HTTP/3 with nginx, the DNS HTTPS
record, a corporate firewall and the fallback to TCP, connection migration, Retry and address
validation, 0-RTT; Caddy and version negotiation as bonus.

The network `wan` links the student's `client`, the pre-configured "site of the Internet" `ref`
(``www.news.tp``, HTTP/3 already served, no login), the company's web server `web`
(``www.quic.tp``, configured by the student), the company's second server `edge`
(``cdn.quic.tp``, HTTP/3 with default settings, tuned by the student), the DNS server `ns`, the
corporate firewall `fw` (NAT + filter in front of the office network `corp` and its workstation
`pc`) and the hidden `probe`.  Every machine runs Debian 13: images ``base13`` / ``init13``
(nginx 1.30 from nginx.org built against OpenSSL 3.5's QUIC API, curl 8.14 with HTTP/3,
python3-aioquic, tshark 4.4, BIND 9.20, Caddy 2.6); ``quic-client`` (``lib/quic_probe.py``) is
copied into client, pc and probe.

Grading: the probe talks HTTP/3 to web, edge and ref (``curl --http3-only`` and ``quic-client``:
Retry seen, connections surviving a migration, 0-RTT accepted), pc goes through fw, the student's
capture and key log in ``/shared`` are read with tshark, the forms check what can only be
observed.  Every part is graded on its own device.  The ``final`` state applies the reference
solution.  The texts are French (``tr()``) and translated into English
(``_TRANSLATIONS``), the identifiers English.
"""
import random
import re
from dataclasses import dataclass
from ipaddress import IPv4Network

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dns import dig_query, render_zone_file
from http_proxy import http_request
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from openvpn import get_udp_listeners, listener_process
from quic import (
    alt_svc_offers, capture_summary, file_status_cmd, install_quic_client, nginx_directive_values,
    nginx_files_status_cmd, parse_access_log, parse_file_status, parse_https_rr, parse_tshark_rows,
    render_caddyfile, render_fw_ruleset, render_nginx_h3_server, requests_from, response_header, response_of,
    run_quic_client, strip_comments, tshark_quic_cmd,
)
from tls import generate_ca_pem, generate_server_cert_pem
from utils import random_sentence
from wireguard import get_unit_state

default_language = 'fr'
tr = make_tr(default_language)

title = tr("QUIC et HTTP/3 : poignée de main, chiffrement, migration, 0-RTT",
           en="QUIC and HTTP/3: handshake, encryption, migration, 0-RTT")
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the hidden probe.
export_kathara_project = False
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False
# nginx loads an eBPF program for QUIC (quic_bpf), which a rootless Podman machine may not do.
container_engines = ("kathara", "kathara-kvm")

NEWS = "www.news.tp"
WWW = "www.quic.tp"
CDN = "cdn.quic.tp"
SSL_DIR = "/etc/nginx/ssl"
CA_FILE = "/usr/local/share/ca-certificates/quic-lab-ca.crt"
NEWS_ROOT = "/var/www/news"
WEB_ROOT = "/var/www/quic"
CDN_ROOT = "/var/www/cdn"
NEWS_LOG = "/var/log/nginx/news.access.log"
NEWS_CONF = "/etc/nginx/conf.d/news.conf"
WEB_CONF = "/etc/nginx/conf.d/quic.conf"
CDN_CONF = "/etc/nginx/conf.d/cdn.conf"
HOST_KEY = "/etc/nginx/quic_host.key"
ZONE_QUIC = "/etc/bind/db.quic.tp"
ZONE_NEWS = "/etc/bind/db.news.tp"
FW_CONF = "/etc/nftables.conf"
PCAP = "/shared/quic.pcapng"
KEYLOG = "/shared/quic.keys"
CADDY_PORT = 8444
NEWS_QUIC_ONLY_PORT = 8443
EDGE_WORKERS = 4
MIGRATIONS = 5
INIT13 = {'image': sre_docker_image("init13"), 'privileged': True, 'entrypoint': "/sbin/init"}
BASE13 = {'image': sre_docker_image("base13")}
#: the "Internet": one of the documentation ranges (TEST-NET-1/2/3)
WAN_NETWORKS = [IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"), IPv4Network("203.0.113.0/24")]

_TOPOLOGY = {
    'wan': {'client': 0, 'ref': 0, 'web': 0, 'edge': 0, 'ns': 0, 'fw': 0, 'probe': 0},
    'corp': {'fw': 1, 'pc': 0},
}

# Dropdowns of the forms: {field: ([options], index of the right one)}.  The question texts and the
# grading are built from this one table (_dd() / _ok()).
CHOICES = {
    # part 1
    'transport': (["TCP 443", "UDP 443", "UDP 4433", "TCP 853"], 1),
    'alpn': (["h2", "http/1.1", "h3", "quic"], 2),
    'initial_size': (["64 octets", "576 octets", "au moins 1200 octets", "exactement 1500 octets"], 2),
    'sni': (["non : tout est chiffré dès le premier paquet",
             "oui : les clés des paquets Initial dérivent du DCID choisi par le client, que tout le monde voit",
             "oui : QUIC ne chiffre jamais la poignée de main"], 1),
    'rtt': (["0", "1", "2", "3"], 1),
    'order': (["Handshake, puis Initial, puis 0-RTT",
               "SYN, SYN-ACK, ACK, puis ClientHello",
               "Initial, puis Handshake, puis des paquets à en-tête court (1-RTT)",
               "Initial, puis Retry, puis 1-RTT"], 2),
    # part 2
    'req_stream': (["1", "0 : le premier flux bidirectionnel ouvert par le client", "2", "3"], 1),
    'ctrl_stream': (["la réponse à la première requête",
                     "le flux de contrôle (type 0x00), qui porte la trame SETTINGS",
                     "le flux de l'encodeur QPACK (type 0x02)",
                     "un flux de push (type 0x01)"], 1),
    # part 3
    'keep_tcp': (["QUIC a besoin de TCP pour échanger les certificats",
                  "les clients découvrent HTTP/3 par l'en-tête Alt-Svc d'une première connexion TCP, "
                  "et ceux dont l'UDP est bloqué restent en TCP",
                  "nginx refuse une écoute quic sans écoute ssl sur le même port"], 1),
    'ma': (["la taille maximale d'un datagramme",
            "le nombre maximal de flux",
            "la durée, en secondes, pendant laquelle le client peut mémoriser cette alternative",
            "la version de QUIC proposée"], 2),
    'tls_version': (["TLS 1.2 ou 1.3, au choix du serveur", "TLS 1.3 uniquement", "DTLS 1.2",
                     "aucune : QUIC a son propre chiffrement"], 1),
    # part 4
    'alias': (["le service est désactivé",
               "la plus haute priorité, à essayer en premier",
               "le mode alias : le client doit suivre le nom cible et demander l'enregistrement HTTPS de ce nom"], 2),
    'https_gain': (["le client sait dès la résolution DNS que HTTP/3 est disponible : "
                    "sa première connexion peut se faire directement en QUIC",
                    "il chiffre les requêtes DNS",
                    "il remplace le certificat du serveur"], 0),
    # part 5
    'fallback': (["il échoue après un délai d'attente",
                  "il se replie sur HTTP/2 en TCP, sans erreur",
                  "il passe en HTTP/3 dans un tunnel TCP"], 1),
    'fw_sees': (["les en-têtes HTTP/3 de chaque requête",
                 "les numéros de séquence et les drapeaux, comme en TCP",
                 "les adresses et ports UDP et, dans les en-têtes courts, seulement l'identifiant de "
                 "connexion de destination"], 2),
    'ct_track': (["par les trames CONNECTION_CLOSE de QUIC",
                  "par des délais : l'entrée disparaît après un temps sans trafic",
                  "par le numéro de version de QUIC"], 1),
    'reject': (["aucune différence",
                "le client reçoit aussitôt une erreur ICMP et abandonne QUIC sans attendre",
                "le reject envoie un RST TCP"], 1),
    # part 6
    'mig_cid': (["l'adresse IP source", "le numéro de séquence TCP",
                 "l'identifiant de connexion de destination (DCID) des paquets QUIC",
                 "le ticket de session TLS"], 2),
    'mig_frame': (["NEW_TOKEN", "PATH_CHALLENGE, à laquelle le client répond par PATH_RESPONSE",
                   "HANDSHAKE_DONE", "RETIRE_CONNECTION_ID"], 1),
    'mig_tcp': (["il continue sans interruption",
                 "il ralentit puis reprend",
                 # the label says what is seen; the answer stored is the one of the first projects (_stored())
                 "il se fige puis échoue : les segments venus d'un nouveau port n'appartiennent à aucune connexion "
                 "TCP, le serveur y répond par un RST"
                 ">>>il échoue : le serveur reçoit des segments d'un port inconnu et répond par un RST"], 2),
    'mig_workers': (["chaque worker a sa propre socket UDP (reuseport) et le noyau répartit les datagrammes "
                     "selon les adresses et les ports : ceux du nouveau port arrivent chez un worker qui ne "
                     "connaît pas la connexion",
                     "nginx ne sait pas faire de migration",
                     "le pare-feu bloque les datagrammes du nouveau port"], 0),
    # part 7
    'retry_why': (["négocier la version de QUIC",
                   "vérifier que le client reçoit bien ce qui est envoyé à son adresse avant d'y consacrer "
                   "des ressources : contre l'usurpation d'adresse et l'amplification",
                   "renouveler les clés de chiffrement"], 1),
    'amplification': (["sans limite", "1200 octets en tout", "trois fois les octets reçus du client",
                       "dix paquets"], 2),
    'retry_cost': (["aucun", "un aller-retour de plus", "deux allers-retours de plus"], 1),
    'second_initial': (["un paquet Version Negotiation",
                        "le même ClientHello, sans jeton",
                        "le jeton du Retry, et pour DCID l'identifiant choisi par le serveur dans le Retry"], 2),
    'new_token': (["donner au client un jeton pour une connexion future, qui n'aura pas de Retry",
                   "changer l'identifiant de connexion",
                   "annoncer une nouvelle version de QUIC"], 0),
    # part 8
    'replay': (["elles circulent en clair",
                "un attaquant peut les rejouer : le serveur ne distingue pas une copie de l'original",
                "elles ne peuvent pas porter de requête HTTP"], 1),
    'zr_safe': (["toutes", "aucune", "uniquement les POST",
                 "les requêtes idempotentes, sans effet de bord (le GET d'une page)"], 3),
    'code_425': (["Upgrade Required", "Too Early : renvoyez la requête après la poignée de main",
                  "Payload Too Large"], 1),
    'zr_need': (["aucune",
                 "un certificat client",
                 "un ticket de session d'une connexion précédente avec ce serveur, qui autorise les données précoces"],
                2),
    # bonus
    'vn_versions': (["v1 et v2 (0x00000001 et 0x6b3343cf)", "0x00000001 (QUIC v1) seulement", "aucune"], 1),
    'vn_grease': (["c'est QUIC v2",
                   "c'est une version réservée (motif 0x?a?a?a?a) qu'aucun serveur ne prend en charge : "
                   "elle provoque la négociation",
                   "c'est la version de Google"], 1),
}


# The English labels of the dropdowns, in the order of CHOICES. The English texts show them with the French
# option as the value (`label>>>option`): the answer stored, the grading, the cheat answers and the archives
# do not depend on the language of the student.
CHOICES_EN = {
    # part 1
    'transport': ["TCP 443", "UDP 443", "UDP 4433", "TCP 853"],
    'alpn': ["h2", "http/1.1", "h3", "quic"],
    'initial_size': ["64 bytes", "576 bytes", "at least 1200 bytes", "exactly 1500 bytes"],
    'sni': ["no: everything is encrypted from the first packet",
            "yes: the keys of the Initial packets are derived from the DCID chosen by the client, which anyone sees",
            "yes: QUIC never encrypts the handshake"],
    'rtt': ["0", "1", "2", "3"],
    'order': ["Handshake, then Initial, then 0-RTT",
              "SYN, SYN-ACK, ACK, then ClientHello",
              "Initial, then Handshake, then short-header packets (1-RTT)",
              "Initial, then Retry, then 1-RTT"],
    # part 2
    'req_stream': ["1", "0: the first bidirectional stream opened by the client", "2", "3"],
    'ctrl_stream': ["the response to the first request",
                    "the control stream (type 0x00), which carries the SETTINGS frame",
                    "the stream of the QPACK encoder (type 0x02)",
                    "a push stream (type 0x01)"],
    # part 3
    'keep_tcp': ["QUIC needs TCP to exchange the certificates",
                 "clients discover HTTP/3 through the Alt-Svc header of a first TCP connection, "
                 "and those whose UDP is blocked stay on TCP",
                 "nginx refuses a quic listener without an ssl listener on the same port"],
    'ma': ["the maximum size of a datagram",
           "the maximum number of streams",
           "the time, in seconds, during which the client may remember this alternative",
           "the version of QUIC offered"],
    'tls_version': ["TLS 1.2 or 1.3, as the server chooses", "TLS 1.3 only", "DTLS 1.2",
                    "none: QUIC has its own encryption"],
    # part 4
    'alias': ["the service is disabled",
              "the highest priority, to try first",
              "the alias mode: the client must follow the target name and ask for the HTTPS record of that name"],
    'https_gain': ["the client knows from the DNS resolution that HTTP/3 is available: "
                   "its first connection can be over QUIC straight away",
                   "it encrypts the DNS queries",
                   "it replaces the certificate of the server"],
    # part 5
    'fallback': ["it fails after a timeout",
                 "it falls back to HTTP/2 over TCP, without an error",
                 "it switches to HTTP/3 inside a TCP tunnel"],
    'fw_sees': ["the HTTP/3 headers of each request",
                "the sequence numbers and the flags, as with TCP",
                "the UDP addresses and ports and, in the short headers, only the destination connection ID"],
    'ct_track': ["through the CONNECTION_CLOSE frames of QUIC",
                 "through timeouts: the entry disappears after a time without traffic",
                 "through the version number of QUIC"],
    'reject': ["no difference",
               "the client immediately receives an ICMP error and gives up QUIC without waiting",
               "the reject sends a TCP RST"],
    # part 6
    'mig_cid': ["the source IP address", "the TCP sequence number",
                "the destination connection ID (DCID) of the QUIC packets",
                "the TLS session ticket"],
    'mig_frame': ["NEW_TOKEN", "PATH_CHALLENGE, which the client answers with PATH_RESPONSE",
                  "HANDSHAKE_DONE", "RETIRE_CONNECTION_ID"],
    'mig_tcp': ["it goes on without interruption",
                "it slows down then resumes",
                "it freezes then fails: the segments from a new port belong to no TCP connection, the server "
                "answers them with an RST"],
    'mig_workers': ["each worker has its own UDP socket (reuseport) and the kernel spreads the datagrams by "
                    "addresses and ports: those of the new port reach a worker that does not know the connection",
                    "nginx cannot do migration",
                    "the firewall blocks the datagrams of the new port"],
    # part 7
    'retry_why': ["negotiating the version of QUIC",
                  "checking that the client does receive what is sent to its address before spending resources "
                  "on it: against address spoofing and amplification",
                  "renewing the encryption keys"],
    'amplification': ["no limit", "1200 bytes in all", "three times the bytes received from the client",
                      "ten packets"],
    'retry_cost': ["none", "one more round trip", "two more round trips"],
    'second_initial': ["a Version Negotiation packet",
                       "the same ClientHello, without a token",
                       "the token of the Retry, and as its DCID the ID chosen by the server in the Retry"],
    'new_token': ["giving the client a token for a future connection, which will have no Retry",
                  "changing the connection ID",
                  "announcing a new version of QUIC"],
    # part 8
    'replay': ["it travels in clear text",
               "an attacker can replay it: the server cannot tell a copy from the original",
               "it cannot carry an HTTP request"],
    'zr_safe': ["all of them", "none", "only the POSTs",
                "the idempotent requests, without side effects (the GET of a page)"],
    'code_425': ["Upgrade Required", "Too Early: send the request again after the handshake",
                 "Payload Too Large"],
    'zr_need': ["none",
                "a client certificate",
                "a session ticket from a previous connection with this server, which allows early data"],
    # bonus
    'vn_versions': ["v1 and v2 (0x00000001 and 0x6b3343cf)", "0x00000001 (QUIC v1) only", "none"],
    'vn_grease': ["it is QUIC v2",
                  "it is a reserved version (pattern 0x?a?a?a?a) that no server supports: "
                  "it triggers the negotiation",
                  "it is Google's version"],
}


def _stored(option: str) -> str:
    """The answer stored for an option of CHOICES: its text, or what follows '>>>' when its label was reworded."""
    return option.rpartition('>>>')[2]


def _dd(name: str, lang: str = 'fr') -> str:
    """The dropdown marker of field *name*; in English, the English labels with the French options as
    values."""
    options, _ = CHOICES[name]
    if lang == 'en':
        options = [label if label == _stored(option) else f"{label}>>>{_stored(option)}"
                   for label, option in zip(CHOICES_EN[name], options, strict=True)]
    return f"@@{{{name}:>{'|'.join(options)}}}@@"


def _ok(name: str, lang: str | None = None) -> str:
    """The right option of field *name*: the answer stored, or its label in *lang* ('fr' or 'en')."""
    options, index = CHOICES[name]
    if lang is None:
        return _stored(options[index])
    return CHOICES_EN[name][index] if lang == 'en' else options[index].partition('>>>')[0]


def _with_answers(text: TranslatedText, fields, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values* and the right option of each dropdown of *fields*, in
    the language of each version."""
    return TranslatedText({lang: version.format(**values, **{f: _ok(f, lang) for f in fields})
                           for lang, version in text.items()})


def _norm(value) -> str:
    return " ".join(str(value or "").lower().split())


def _is(answers: dict, name: str) -> bool:
    return _norm(answers.get(name)) == _norm(_ok(name))


def _digits(value) -> str:
    return re.sub(r"\D", "", str(value or ""))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    ca_cert: str = ""
    ca_key: str = ""
    news_cert: str = ""
    news_key: str = ""
    www_cert: str = ""
    www_key: str = ""
    cdn_cert: str = ""
    cdn_key: str = ""
    h3_secret: str = ""     # part 1: served by www.news.tp/h3-secret.txt over HTTP/3 only
    max_streams: int = 0    # part 2: http3_max_concurrent_streams of ref = initial_max_streams_bidi
    idle_timeout: int = 0   # part 2: keepalive_timeout of ref (s) = max_idle_timeout (ms / 1000)
    web_token: str = ""     # part 3: written in the page of www.quic.tp

    @classmethod
    def generate(cls):
        data = cls()
        data.ca_cert, data.ca_key = generate_ca_pem("QUIC lab CA")
        data.news_cert, data.news_key = generate_server_cert_pem(data.ca_cert, data.ca_key, NEWS)
        data.www_cert, data.www_key = generate_server_cert_pem(data.ca_cert, data.ca_key, WWW)
        data.cdn_cert, data.cdn_key = generate_server_cert_pem(data.ca_cert, data.ca_key, CDN)
        # plain words only: the students retype this sentence
        data.h3_secret = random_sentence(4).replace(',', '')
        # not the defaults of nginx (128 streams, keepalive 65 s / 75 s)
        data.max_streams = random.choice([n for n in range(40, 251) if n not in (100, 128)])
        data.idle_timeout = random.choice([n for n in range(20, 91) if n not in (60, 65, 75)])
        data.web_token = f"quic-{random.randrange(16 ** 8):08x}"
        data.nets.wan = random.choice(WAN_NETWORKS)
        data.nets.corp = random_ipv4networks(
            masks=[24], from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.16.0.0/12")])[0]
        (data.ips.client, data.ips.ref, data.ips.web, data.ips.edge, data.ips.ns, data.ips.fw_wan,
         data.ips.probe) = random_ipv4s(data.nets.wan, 7)
        data.ips.fw_corp, data.ips.pc = random_ipv4s(data.nets.corp, 2)
        return data


# ---------------------------------------------------------------------------
# configurations (pre-configured servers and reference solution)
# ---------------------------------------------------------------------------


def _cert(name: str) -> str:
    return f"{SSL_DIR}/{name}.crt"


def _key(name: str) -> str:
    return f"{SSL_DIR}/{name}.key"


def news_conf(d) -> str:
    """ref: www.news.tp, HTTP/3 on 443 and 8443 (QUIC only), the secret served over HTTP/3 only."""
    return render_nginx_h3_server(
        NEWS, _cert(NEWS), _key(NEWS), NEWS_ROOT, quic_ports=[NEWS_QUIC_ONLY_PORT], max_streams=d.max_streams,
        keepalive_timeout=d.idle_timeout, access_log=NEWS_LOG, log_format=True,
        locations=[("= /h3-secret.txt", ["default_type text/plain;",
                                         'if ($server_protocol != "HTTP/3.0") { return 426 "HTTP/3 only\\n"; }'])])


def web_conf() -> str:
    """web: the reference solution of part 3."""
    return render_nginx_h3_server(WWW, _cert(WWW), _key(WWW), WEB_ROOT)


def cdn_conf(tuned: bool) -> str:
    """edge: cdn.quic.tp as given (default settings) or tuned (parts 7 and 8)."""
    order = ["default_type text/plain;"]
    if tuned:
        order.append("if ($ssl_early_data) { return 425; }")
    order.append('return 200 "order accepted\\n";')
    return render_nginx_h3_server(
        CDN, _cert(CDN), _key(CDN), CDN_ROOT, quic_retry=tuned, quic_host_key=HOST_KEY if tuned else None,
        early_data=tuned, early_data_header=tuned,
        locations=[("= /big.bin", ["limit_rate 1m;"]), ("= /order", order)])


def caddy_dir() -> str:
    return "/etc/caddy"


def caddyfile() -> str:
    return render_caddyfile(f"https://{WWW}:{CADDY_PORT}", f"{caddy_dir()}/{WWW}.crt", f"{caddy_dir()}/{WWW}.key",
                            WEB_ROOT)


def zone_news(d) -> str:
    records = [("@", "NS", "ns.news.tp."), ("ns", "A", d.ips.ns.ip), ("www", "A", d.ips.ref.ip),
               ("www", "HTTPS", '1 . alpn="h3,h2" port=443'), ("@", "HTTPS", f"0 {NEWS}.")]
    return render_zone_file("news.tp", "ns.news.tp", "hostmaster.news.tp", 2026111801, records, ttl=300)


def zone_quic(d, https: bool, serial: int = 2026111801) -> str:
    records = [("@", "NS", "ns.quic.tp."), ("ns", "A", d.ips.ns.ip), ("www", "A", d.ips.web.ip),
               ("cdn", "A", d.ips.edge.ip)]
    if https:
        records.append(("www", "HTTPS", '1 . alpn="h3,h2"'))
    return render_zone_file("quic.tp", "ns.quic.tp", "hostmaster.quic.tp", serial, records, ttl=300)


NAMED_LOCAL = """zone "news.tp" { type primary; file "/etc/bind/db.news.tp"; };
zone "quic.tp" { type primary; file "/etc/bind/db.quic.tp"; };
"""


def hosts_file(d, machine: str) -> str:
    lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}",
             f"{d.ips.client.ip}\tclient", f"{d.ips.ref.ip}\tref {NEWS}", f"{d.ips.web.ip}\tweb {WWW}",
             f"{d.ips.edge.ip}\tedge {CDN}", f"{d.ips.ns.ip}\tns ns.quic.tp ns.news.tp",
             f"{d.ips.fw_wan.ip}\tfw", f"{d.ips.fw_corp.ip}\tfw_corp", f"{d.ips.pc.ip}\tpc"]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _topology = _TOPOLOGY
    _machine_specs = {
        'client': {**BASE13, 'bridged': True, 'x11_host': True, 'color': 'lightyellow'},
        'ref': {**INIT13, 'allow_connection': False, 'color': 'lightgrey'},
        'web': {**INIT13, 'color': 'lightblue'},
        'edge': {**INIT13, 'color': 'lightblue'},
        'ns': {**INIT13, 'color': 'lightblue'},
        'fw': {**BASE13, 'color': 'lightsalmon'},
        'pc': {**BASE13, 'color': 'lightyellow'},
        # Hidden helper used only by the auto-grader (curl HTTP/3 and quic-client).
        'probe': {**BASE13, 'hidden': True, 'allow_connection': False},
    }
    _network_specs = {
        'wan': {'color': 'lightyellow'},
        'corp': {'mode': 'cable', 'color': 'lightgreen'},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        default = IPv4Network("0.0.0.0/0")
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in ('client', 'ref', 'web', 'edge', 'ns', 'probe')}
        self.net_config['fw'] = [([d.ips.fw_wan], []), ([d.ips.fw_corp], [])]
        self.net_config['pc'] = [([d.ips.pc], [(default, d.ips.fw_corp.ip)])]
        self.informations = self._course()

    # -- the course ---------------------------------------------------------------------------

    def _course(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi QUIC ?"), tag="why")
            + tr("""

Le Web a longtemps reposé sur **TCP + TLS** : TCP fournit un flux d'octets fiable et ordonné, TLS le
chiffre et authentifie le serveur. Cet empilement a trois défauts que QUIC corrige.

- **La latence d'établissement.** Il faut une poignée de main TCP (1 aller-retour, *RTT*), puis une
  poignée de main TLS (1 RTT en TLS 1.3, 2 en TLS 1.2) avant d'envoyer la première requête :
  2 à 3 RTT, soit plusieurs centaines de millisecondes sur un lien lointain ou mobile.
- **Le blocage en tête de ligne** (*head-of-line blocking*). HTTP/2 multiplexe des dizaines de
  requêtes dans **une** connexion TCP ; un seul segment perdu bloque la livraison de tout ce qui
  suit, toutes requêtes confondues, jusqu'à sa retransmission.
- **L'ossification.** TCP est dans le noyau des systèmes et ses en-têtes sont lus — et parfois
  modifiés — par des milliers d'équipements intermédiaires (pare-feu, NAT, accélérateurs) : toute
  évolution du protocole (nouvelle option, nouveau comportement) se heurte à des équipements qui la
  cassent. Faire évoluer TCP prend une décennie.

**QUIC** (initialement *Quick UDP Internet Connections*, aujourd'hui un nom propre) est né chez
Google en 2012 (« gQUIC »), puis a été normalisé par l'IETF de 2016 à 2021 sous une forme assez
différente. C'est un protocole de transport **fiable, multiplexé et chiffré**, construit au-dessus
d'**UDP** et implémenté **en espace utilisateur** (dans les navigateurs, les serveurs, les
bibliothèques) : il évolue au rythme des applications, et presque tout son en-tête est chiffré, ce
qui empêche les équipements intermédiaires de s'y attacher. HTTP/3 est la correspondance de HTTP sur
QUIC ; en 2026 il porte une part importante du trafic Web (Google, Meta, Cloudflare, Akamai...).
""")
            + info_subtitle(tr("QUIC dans la pile réseau"), tag="layers")
            + tr("""

```
   HTTP/1.1, HTTP/2           HTTP/3 (RFC 9114) + QPACK (RFC 9204)
   TLS 1.2 / 1.3              QUIC (RFC 9000) avec TLS 1.3 intégré (RFC 9001)
   TCP                        UDP
   IP                         IP
```

QUIC reprend ce que faisaient TCP (fiabilité, contrôle de flux, contrôle de congestion), TLS
(chiffrement, authentification) et une partie de HTTP/2 (multiplexage de flux). Les principaux
documents :

| RFC | contenu |
|-----|---------|
| 8999 | propriétés de QUIC indépendantes de la version (ce qui restera vrai dans toutes les versions) |
| 9000 | le transport : paquets, trames, flux, identifiants de connexion, migration |
| 9001 | l'utilisation de TLS 1.3 pour protéger QUIC |
| 9002 | détection des pertes et contrôle de congestion |
| 9114 | HTTP/3 ; 9204 : QPACK, la compression des en-têtes |
| 9369 | QUIC version 2 (identique à la v1 aux constantes près, pour éviter l'ossification) |
| 9221 | datagrammes non fiables ; 9297 / 9298 : datagrammes HTTP et `CONNECT-UDP` (MASQUE) |
| 9250 | DNS sur QUIC (DoQ) ; 9460 : enregistrements DNS SVCB / HTTPS ; 7838 : `Alt-Svc` |
| 9312 | ce que les opérateurs réseau peuvent encore observer et gérer |

Le port d'usage est **UDP 443** (le même numéro que HTTPS sur TCP). QUIC ne se limite pas au Web :
DNS sur QUIC, SMB sur QUIC, tunnels MASQUE, WebTransport (@@ref:beyond@@).
""")
            + info_subtitle(tr("Paquets, en-têtes et trames"), tag="packets")
            + tr("""

Un **datagramme UDP** contient un ou plusieurs **paquets QUIC** (on dit qu'ils sont *coalescés*), et
chaque paquet contient une suite de **trames**.

### @@sec@@ Deux formes d'en-tête

- **En-tête long** (premier bit à 1), pendant l'établissement : version (32 bits), longueur et
  valeur de l'identifiant de connexion de destination (**DCID**), puis de source (**SCID**). Types
  de paquets longs (QUIC v1) : **Initial** (0), **0-RTT** (1), **Handshake** (2), **Retry** (3). Un
  paquet **Version Negotiation** a le champ version à 0 : le serveur y donne la liste de ses versions, en
  réponse à une version qu'il ne prend pas en charge. Celles de la forme `0x?a?a?a?a` (`?` : un chiffre
  hexadécimal quelconque) sont réservées (RFC 9000, section 15) : aucun serveur ne les accepte, et un
  client en propose une pour provoquer cette réponse.
- **En-tête court** (premier bit à 0), une fois la connexion établie (paquets dits **1-RTT**) :
  seulement quelques bits (dont le *spin bit* et le *key phase*), le DCID (sans longueur : chaque
  extrémité connaît la longueur de ses propres identifiants) et le numéro de paquet.

Le **numéro de paquet** et les bits de poids faible du premier octet sont masqués par une
**protection d'en-tête** : un observateur ne voit ni les numéros de paquet ni les acquittements.

### @@sec@@ Espaces de numérotation

Il y a trois espaces de numéros de paquet indépendants : Initial, Handshake et données
applicatives (0-RTT et 1-RTT). Chacun a ses propres clés et ses propres acquittements. Un numéro de
paquet n'est **jamais réutilisé** : une donnée retransmise part dans un nouveau paquet, avec un
nouveau numéro, ce qui supprime l'ambiguïté de TCP (« l'acquittement reçu concerne-t-il l'original
ou la retransmission ? »).

### @@sec@@ Les trames

| type | trame | rôle |
|------|-------|------|
| 0x00 / 0x01 | PADDING / PING | bourrage / provoquer un acquittement (maintien en vie) |
| 0x02, 0x03 | ACK | acquittements par plages, avec le délai d'acquittement |
| 0x06 | CRYPTO | les messages de la poignée de main TLS |
| 0x07 | NEW_TOKEN | un jeton pour une future connexion (@@ref:validation@@) |
| 0x08 à 0x0f | STREAM | des données d'un flux (bits : décalage, longueur, fin du flux) |
| 0x04 / 0x05 | RESET_STREAM / STOP_SENDING | abandon d'un flux |
| 0x10 à 0x17 | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, *_BLOCKED | contrôle de flux |
| 0x18 / 0x19 | NEW_CONNECTION_ID / RETIRE_CONNECTION_ID | gestion des identifiants (@@ref:cid@@) |
| 0x1a / 0x1b | PATH_CHALLENGE / PATH_RESPONSE | validation d'un chemin |
| 0x1c, 0x1d | CONNECTION_CLOSE | fermeture (erreur de transport ou d'application) |
| 0x1e | HANDSHAKE_DONE | le serveur confirme la fin de la poignée de main |
""")
            + info_subtitle(tr("La poignée de main : TLS 1.3 dans QUIC"), tag="handshake")
            + tr("""

QUIC n'utilise pas les enregistrements TLS : il transporte les **messages de la poignée de main
TLS 1.3** dans des trames CRYPTO et en dérive ses propres clés de paquets. Seul **TLS 1.3** est
possible. L'**ALPN** (négociation du protocole applicatif) est obligatoire : `h3` pour HTTP/3.

```
client                                               serveur
Initial [CRYPTO: ClientHello + paramètres de transport]   ------>   (datagramme d'au moins 1200 octets)
          <------   Initial [CRYPTO: ServerHello, ACK]
                    Handshake [CRYPTO: EncryptedExtensions, Certificate,
                               CertificateVerify, Finished]
                    1-RTT [données éventuelles du serveur]
Handshake [CRYPTO: Finished, ACK]
1-RTT [STREAM 0 : la requête HTTP/3]       ------>
          <------   1-RTT [HANDSHAKE_DONE, STREAM 0 : la réponse]
```

La requête part donc après **un seul aller-retour**, contre deux avec TCP + TLS 1.3.

Les **clés des paquets Initial** dérivent du DCID choisi par le client et d'un sel publié dans la
RFC : elles protègent contre les modifications accidentelles, **pas** contre un observateur, qui
peut les recalculer. Wireshark déchiffre donc les paquets Initial sans aucune clé et y lit le
ClientHello : **nom du serveur (SNI)**, ALPN, paramètres de transport du client (seule l'extension
ECH, *Encrypted Client Hello*, masquerait le SNI). Les paquets Handshake et 1-RTT sont protégés par
des clés issues de l'échange Diffie-Hellman de TLS : il faut les secrets de TLS pour les lire
(@@ref:decrypt@@).

Les **paramètres de transport** (une extension TLS) fixent les limites de chaque extrémité :
`initial_max_data`, `initial_max_stream_data_*`, `initial_max_streams_bidi` / `_uni` (nombre de
flux que le pair peut ouvrir), `max_idle_timeout` (fermeture après inactivité, en millisecondes),
`max_udp_payload_size`, `active_connection_id_limit`, `disable_active_migration`,
`stateless_reset_token`... Ceux du serveur voyagent dans l'**EncryptedExtensions**, donc chiffrés.
""")
            + info_subtitle(tr("Flux, contrôle de flux et HTTP/3"), tag="streams")
            + tr("""

Une connexion QUIC porte des **flux** (*streams*) indépendants, bidirectionnels ou
unidirectionnels, ouverts par l'une ou l'autre extrémité sans échange préalable. Les deux bits de
poids faible de l'identifiant de flux disent qui l'a ouvert et dans quel sens :

| identifiants | flux |
|--------------|------|
| 0, 4, 8... | bidirectionnels ouverts par le client |
| 1, 5, 9... | bidirectionnels ouverts par le serveur |
| 2, 6, 10... | unidirectionnels ouverts par le client |
| 3, 7, 11... | unidirectionnels ouverts par le serveur |

Une perte ne retarde **que le flux** dont les données ont été perdues : les autres continuent d'être
livrés. C'est la fin du blocage en tête de ligne entre requêtes.

Le **contrôle de flux** limite ce que l'émetteur peut envoyer, par flux (MAX_STREAM_DATA) et pour
toute la connexion (MAX_DATA), et le nombre de flux ouverts (MAX_STREAMS).

**HTTP/3** place chaque requête et sa réponse sur un flux bidirectionnel ouvert par le client, sous
forme de trames HTTP/3 (HEADERS, DATA). Chaque extrémité ouvre aussi des flux unidirectionnels,
dont le premier octet donne le type : le flux de **contrôle** (type 0x00, obligatoire : trames
SETTINGS, GOAWAY) et, selon ses besoins, les flux de l'**encodeur** (0x02) et du **décodeur** (0x03)
**QPACK**, qui maintiennent la table dynamique de compression des en-têtes (QPACK remplace HPACK de
HTTP/2 parce que les flux QUIC n'arrivent pas dans l'ordre). curl ouvre les trois ; nginx, qui
n'insère rien dans la table dynamique, n'ouvre que le contrôle et le décodeur. Les pseudo-en-têtes
`:method`, `:scheme`, `:authority`, `:path`, `:status` sont ceux de HTTP/2.
""")
            + info_subtitle(tr("Pertes et congestion"), tag="recovery")
            + tr("""

Le destinataire acquitte par **plages** de numéros de paquets (jusqu'à des centaines de trous
décrits dans une trame ACK), en indiquant le délai écoulé avant l'acquittement : l'émetteur mesure
le RTT sans erreur. Un paquet est déclaré perdu quand des paquets plus récents ont été acquittés
(seuil de 3 paquets ou délai de 9/8 RTT) ; si plus rien n'est acquitté, la **PTO** (*probe
timeout*) envoie un paquet de sonde. Les trames perdues sont renvoyées dans de nouveaux paquets
(sauf ce qui est devenu inutile, un flux abandonné par exemple).

Le contrôle de congestion est celui de TCP : la RFC 9002 décrit NewReno ; les implémentations
utilisent souvent CUBIC ou BBR, choisis par l'application et non par le noyau. ECN est pris en
charge. Côté serveur, des optimisations comme **GSO** (envoyer plusieurs datagrammes en un appel
système, `quic_gso on` dans nginx) comptent beaucoup : en espace utilisateur, QUIC coûte plus de
processeur que TCP par octet transmis.
""")
            + info_subtitle(tr("Validation d'adresse : anti-amplification et Retry"), tag="validation")
            + tr("""

UDP ne vérifie pas l'adresse source : un attaquant peut envoyer un Initial avec l'adresse d'une
victime, et si le serveur répondait par plusieurs kilo-octets (certificats !), il servirait
d'**amplificateur**. Deux mécanismes l'empêchent :

- le client doit **bourrer** ses datagrammes Initial à **au moins 1200 octets** (c'est aussi la
  taille minimale que tout chemin doit transporter) ;
- tant que l'adresse du client n'est pas **validée** (en recevant un paquet Handshake qu'il n'a pu
  écrire qu'en ayant reçu la réponse), le serveur n'envoie **pas plus de 3 fois** les octets reçus.

Un serveur peut exiger une validation explicite avant tout calcul coûteux : il répond au premier
Initial par un paquet **Retry** contenant un **jeton** (chiffré par le serveur : adresse du client,
date, DCID d'origine) et un nouvel identifiant de source. Le client recommence son Initial en y
mettant le jeton, avec pour DCID l'identifiant donné par le Retry ; le serveur vérifie le jeton sans
garder aucun état entre les deux. Coût : **un aller-retour de plus**. En fin de connexion, le
serveur peut donner par une trame **NEW_TOKEN** un jeton pour la **prochaine** connexion, qui
évitera le Retry. Le paquet Retry porte une étiquette d'intégrité (calculée avec une clé publiée)
que le client vérifie.

Avec plusieurs processus ou plusieurs serveurs derrière une même adresse, tous doivent déchiffrer
les jetons des autres : nginx les chiffre avec la clé de **`quic_host_key`** (une clé aléatoire par
défaut, refaite à chaque rechargement, qui rend invalides les jetons déjà donnés), qui sert aussi aux
*stateless resets* (@@ref:cid@@).
""")
            + info_subtitle(tr("Identifiants de connexion et migration"), tag="cid")
            + tr("""

Une connexion TCP est identifiée par le quadruplet (adresses, ports) : si l'un change, elle est
perdue. Une connexion QUIC est identifiée par ses **identifiants de connexion** (*Connection IDs*),
choisis par chaque extrémité pour les paquets qu'elle **reçoit** : le serveur reconnaît une
connexion au DCID des paquets du client, quels que soient l'adresse et le port d'où ils viennent.

- **Rebinding NAT.** Un NAT oublie une correspondance (délai expiré, redémarrage) et en recrée une
  avec un autre port, au premier paquet que le client envoie ensuite. En TCP, le serveur reçoit alors
  des segments d'un quadruplet inconnu et répond par un RST ; d'ici là, ce qu'il envoie à l'ancien port
  n'arrive plus, et un client qui ne fait que recevoir attend sans erreur. En QUIC, le serveur voit le
  même DCID depuis une nouvelle adresse.
- **Migration active.** Le client change de réseau (Wi-Fi vers 4G) et continue sa connexion depuis
  sa nouvelle adresse.

Dans les deux cas, le serveur **valide le nouveau chemin** : il envoie une trame **PATH_CHALLENGE**
(8 octets aléatoires) que le client doit renvoyer dans une **PATH_RESPONSE** ; d'ici là, la limite
d'amplification s'applique au nouveau chemin. Pour qu'un observateur ne puisse pas relier l'ancien
chemin au nouveau, chaque extrémité utilise un **nouvel identifiant** sur un nouveau chemin : elles
s'en donnent d'avance par des trames NEW_CONNECTION_ID (`active_connection_id_limit` en fixe le
nombre). Un serveur peut refuser la migration active (`disable_active_migration`).

Le revers : tout ce qui répartit les datagrammes **par adresses et ports** envoie les paquets d'un
client migré ailleurs. C'est le cas des répartiteurs de charge, mais aussi du noyau : avec
`reuseport`, chaque worker nginx a sa propre socket UDP et le noyau choisit la socket par un hachage
des adresses et ports. Les paquets d'un nouveau port arrivent chez un worker qui ne connaît pas la
connexion. **`quic_bpf on`** (contexte principal de `nginx.conf`) charge un programme eBPF qui
aiguille les datagrammes selon le DCID (les identifiants de nginx encodent le worker) ; avec un seul
worker le problème n'existe pas. Les répartiteurs de charge font de même (QUIC-LB : un identifiant
qui encode le serveur).

Un serveur qui a perdu l'état d'une connexion (redémarrage) répond aux paquets inconnus par un
**stateless reset** : un paquet qui ressemble à un paquet ordinaire mais se termine par un jeton
annoncé pour cet identifiant ; le client ferme alors la connexion sans attendre le délai
d'inactivité.
""")
            + info_subtitle(tr("Reprise de session et 0-RTT"), tag="zerortt")
            + tr("""

Après une poignée de main, le serveur envoie un **ticket de session** (message TLS NewSessionTicket).
À la connexion suivante, le client présente ce ticket : la poignée de main est **reprise** (pas de
certificat à vérifier), et si le ticket l'autorise (`max_early_data_size`), le client peut envoyer
des données **dès le premier datagramme**, dans des paquets **0-RTT** chiffrés avec une clé issue du
ticket : la requête part sans attendre aucun aller-retour.

Le 0-RTT a deux faiblesses :

- **le rejeu** : un attaquant qui a capturé les paquets 0-RTT peut les renvoyer, et le serveur ne
  distingue pas la copie de l'original ; une requête « commander », « payer », « supprimer » serait
  exécutée deux fois ;
- pas de confidentialité persistante (*forward secrecy*) pour ces données : elles ne dépendent que
  de la clé du ticket.

On réserve donc le 0-RTT aux requêtes **idempotentes** (le GET d'une page). Le serveur sait qu'une
requête est arrivée en 0-RTT : nginx met `$ssl_early_data` à `1` (on le transmet à l'application par
l'en-tête `Early-Data: 1`), et la réponse **425 Too Early** (RFC 8470) demande au client de renvoyer la
requête après la fin de la poignée de main. Le serveur peut aussi refuser tout le 0-RTT : le client
renvoie alors ses requêtes normalement, en 1-RTT.

```
ssl_early_data on;                            # nginx : accepter le 0-RTT
add_header Early-Data $ssl_early_data always;
location = /order {
    if ($ssl_early_data) { return 425; }     # pas de commande en 0-RTT
}
```
""")
            + info_subtitle(tr("Découverte de HTTP/3 : Alt-Svc, enregistrement HTTPS, repli sur TCP"), tag="discovery")
            + tr("""

Une URL `https://` ne dit pas si le serveur parle HTTP/3. Trois mécanismes :

- **`Alt-Svc`** (RFC 7838) : un serveur joint en HTTP/1.1 ou HTTP/2 (TCP) annonce
  `Alt-Svc: h3=":443"; ma=86400`, « le même service est disponible en HTTP/3 sur le port UDP 443,
  information valable 86 400 s ». Le client le mémorise et passe en QUIC aux connexions suivantes.
  La toute première connexion est donc en TCP.
- **L'enregistrement DNS HTTPS** (type 65, RFC 9460, cas particulier de SVCB) : la réponse DNS dit
  d'avance quels protocoles sont disponibles, et la première connexion peut être directement en QUIC :

  ```
  www   IN HTTPS 1 . alpn="h3,h2" port=443 ipv4hint=192.0.2.10
  @     IN HTTPS 0 www.example.tp.
  ```

  La priorité (*SvcPriority*) **0** est le **mode alias** (comme un CNAME, mais permis à l'apex de la
  zone : le client demande l'enregistrement HTTPS du nom cible) ; **1 et plus**, le **mode service**,
  avec la cible (`.` = le nom lui-même) et des paramètres : `alpn`, `port`, `ipv4hint`, `ipv6hint`,
  `ech` (la clé de l'Encrypted Client Hello). Chrome, Safari et Firefox l'utilisent (selon les
  versions et les systèmes) ; curl 8.14 de Debian ne le lit pas.
- **Le repli** : l'UDP est bloqué sur une partie des réseaux. Un navigateur lance QUIC et, si rien ne
  répond très vite, TCP en parallèle (*Happy Eyeballs*), et garde ce qui marche. curl : `--http3`
  tente QUIC et se replie sur TCP, `--http3-only` n'essaie que QUIC.

Le serveur doit donc **garder son écoute TCP 443** : c'est elle qui fait découvrir HTTP/3 et qui
sert les clients dont l'UDP est filtré.
""")
            + info_subtitle(tr("QUIC, pare-feu et NAT"), tag="middleboxes")
            + tr("""

Ce qu'un équipement intermédiaire voit d'une connexion QUIC :

- les **adresses et ports UDP**, la taille et l'horodatage des datagrammes ;
- pendant l'établissement, les en-têtes longs : version, DCID et SCID ; le contenu des paquets
  Initial (déchiffrable par tous : le ClientHello, son SNI) ;
- ensuite, en-tête court : le **DCID** seulement, et éventuellement le *spin bit* (un bit qui
  bascule une fois par aller-retour, que le client peut laisser activer pour permettre aux
  opérateurs de mesurer le RTT) ;
- **rien** des numéros de paquet, des acquittements, des flux, des fermetures (chiffrés).

Un pare-feu à états suit donc QUIC comme tout flux UDP : **par des délais**. Avec Netfilter,
`conntrack` crée l'entrée au premier datagramme (état `NEW`), la marque `ASSURED` quand la réponse
revient, et la supprime après un délai sans trafic (sur Linux, 30 s sans réponse, 120 s ensuite) ;
il n'y a pas de FIN ou de RST à observer. Un NAT fait de même pour ses correspondances : une
connexion QUIC inactive plus longtemps que ce délai perd sa correspondance et doit être maintenue
par des PING (ou supporter le rebinding, @@ref:cid@@).

Beaucoup de réseaux d'entreprise n'ouvrent que TCP 80/443 vers l'extérieur ; QUIC échoue alors et
les clients se replient sur TCP (@@ref:discovery@@). Bloquer l'UDP 443 est d'ailleurs un moyen
volontaire de forcer TCP (pour une inspection TLS, par exemple). Un **`reject`** (réponse ICMP
*port unreachable*) fait échouer la tentative QUIC aussitôt ; un **`drop`** oblige le client à
attendre son délai avant de se replier.

```
# nftables : laisser sortir QUIC depuis le réseau interne
iifname "eth1" oifname "eth0" udp dport 443 accept
```
""")
            + info_subtitle(tr("Observer QUIC : captures et journal des clés"), tag="decrypt")
            + tr("""

Sans clé, une capture montre les datagrammes, les en-têtes longs et le contenu des paquets Initial.
Pour voir le reste, il faut les **secrets TLS** de la connexion. Les clients et serveurs fondés sur
OpenSSL, GnuTLS, NSS ou aioquic savent les écrire dans un **journal des clés** au format
`SSLKEYLOGFILE` quand la variable d'environnement du même nom est définie :

```
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.example.tp/
```

Le fichier contient une ligne par secret : `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET` (paquets Handshake), `CLIENT_TRAFFIC_SECRET_0`,
`SERVER_TRAFFIC_SECRET_0` (paquets 1-RTT), et `CLIENT_EARLY_TRAFFIC_SECRET` en cas de 0-RTT. Wireshark
le lit dans *Édition > Préférences > Protocols > TLS > (Pre)-Master-Secret log filename* ; tshark avec
`-o tls.keylog_file:FICHIER`.

| filtre d'affichage | ce qu'il garde |
|--------------------|----------------|
| `quic` | tout QUIC |
| `quic.long.packet_type == 0` (1, 2, 3) | les paquets Initial (0-RTT, Handshake, Retry) |
| `quic.header_form == 0` | les paquets à en-tête court (1-RTT) |
| `quic.frame_type == 0x1a` | les PATH_CHALLENGE |
| `quic.stream.stream_id == 0` | les trames STREAM du flux 0 |
| `tls.handshake.type == 1` / `== 8` | ClientHello / EncryptedExtensions (paramètres de transport) |
| `http3` | les trames HTTP/3 (HEADERS, DATA, SETTINGS...) |

```
tshark -r f.pcapng -Y quic -T fields -e frame.number -e udp.length -e quic.long.packet_type
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y http3 -T fields -e http3.headers.method -e http3.headers.path
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Wireshark reconnaît QUIC sur le port 443 ; si le port éphémère du client est celui d'un autre
protocole (37008 : TZSP), forcez le décodage : *Analyser > Décoder comme...* ou `tshark -d
udp.port==443,quic`.

Les implémentations savent aussi écrire des journaux **qlog** (JSON des événements QUIC), qu'on
visualise avec qvis (`quic-client --qlog DIR`).
""")
            + info_subtitle(tr("Configurer HTTP/3 : nginx et Caddy"), tag="nginx")
            + tr("""

nginx parle HTTP/3 depuis la version 1.25 ; le 0-RTT demande une bibliothèque TLS qui offre une
interface QUIC (OpenSSL 3.5 et nginx 1.29 ou plus, BoringSSL, QuicTLS). Un serveur HTTP/3 typique
(fichier de `/etc/nginx/conf.d/`) :

```
server {
    listen 443 quic reuseport;      # UDP : QUIC / HTTP/3
    listen 443 ssl;                 # TCP : HTTP/1.1 et HTTP/2
    http2 on;
    http3 on;
    server_name www.example.tp;
    ssl_certificate     /etc/nginx/ssl/www.example.tp.crt;
    ssl_certificate_key /etc/nginx/ssl/www.example.tp.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
    root /var/www/example;
}
```

| directive | contexte | effet |
|-----------|----------|-------|
| `listen ... quic` | server | écoute UDP ; `reuseport` (une seule fois par port) donne une socket par worker |
| `http3 on` | http, server | HTTP/3 sur les écoutes quic |
| `quic_retry on` | http, server | Retry : validation d'adresse avant la poignée de main |
| `quic_host_key fichier` | http, server | clé des jetons et des stateless resets (commune aux workers et aux rechargements) |
| `quic_bpf on` | principal | aiguillage des datagrammes par eBPF selon le DCID : migration avec plusieurs workers |
| `quic_gso on` | http, server | envoi groupé de datagrammes (GSO) |
| `ssl_early_data on` | http, server | 0-RTT ; variable `$ssl_early_data` |
| `http3_max_concurrent_streams N` | http, server | flux de requêtes simultanés : paramètre `initial_max_streams_bidi` |
| `keepalive_timeout` | http, server | pour HTTP/3, le délai d'inactivité : paramètre `max_idle_timeout` |

Commandes utiles : `nginx -t` (vérifier), `nginx -T` (afficher toute la configuration),
`systemctl reload nginx`, `systemctl enable --now nginx`, `ss -ulnp` (les sockets UDP) et le journal
`/var/log/nginx/error.log`.

**Caddy** active HTTP/3 tout seul et ajoute l'en-tête `Alt-Svc`. Avec un certificat fourni et sans
obtention automatique de certificat :

```
{
	auto_https off
}
https://www.example.tp:8444 {
	tls /etc/caddy/www.crt /etc/caddy/www.key
	root * /var/www/example
	file_server
}
```

(Caddy tourne sous l'utilisateur `caddy`, qui doit pouvoir lire la clé.)
""")
            + info_subtitle(tr("Outils du TP"), tag="tools")
            + tr("""

**curl** (8.14, HTTP/3 par l'interface QUIC d'OpenSSL 3.5 ; donnez-lui **une URL par commande** en
HTTP/3 : la seconde requête d'une même connexion reste parfois sans réponse) :

```
curl -v --http3-only https://www.example.tp/          # QUIC seulement
curl -v --http3 https://www.example.tp/               # QUIC, repli sur TCP
curl --alt-svc /tmp/altsvc https://www.example.tp/    # mémorise les Alt-Svc et les suit
curl -sS -o /dev/null -w '%{http_version} %{http_code}\\n' --http3-only https://www.example.tp/
curl --connect-to ::192.0.2.10:443 https://www.example.tp/   # imposer l'adresse du serveur
```

**quic-client** (installé sur `client` et `pc`, fondé sur aioquic) montre ce que curl ne montre pas :
version, identifiants de connexion, Retry, reprise et 0-RTT, migration.

```
quic-client get -i https://www.example.tp/ https://www.example.tp/autre   # -i : en-têtes
quic-client get --keylog /shared/q.keys --qlog /tmp/qlog https://www.example.tp/
quic-client resume -i https://www.example.tp/ https://www.example.tp/order  # 2 connexions : 0-RTT
quic-client migrate --connections 5 https://www.example.tp/   # migrer 5 connexions
quic-client get --progress --timeout 60 -o /dev/null https://www.example.tp/gros.bin
quic-client vn www.example.tp                                 # négociation de version
```

**tshark** / **Wireshark** (@@ref:decrypt@@) ; **dig** / **kdig** (`dig www.example.tp HTTPS`) ;
**conntrack** (`conntrack -L`, `conntrack -E` pour suivre les événements, `conntrack -F` pour vider la
table) ; **nft** (`nft list ruleset`, `nft -f /etc/nftables.conf`).
""")
            + info_subtitle(tr("Au-delà du Web"), tag="beyond")
            + tr("""

- **DNS sur QUIC** (DoQ, RFC 9250, port UDP 853) : une requête DNS par flux, sans le blocage en tête
  de ligne de DNS sur TLS (`kdig +quic @serveur nom`).
- **MASQUE** (RFC 9298, 9484) : des tunnels UDP ou IP dans HTTP/3 (`CONNECT-UDP`) ; c'est la
  technique des relais de confidentialité (iCloud Private Relay, par exemple).
- **WebTransport** : flux et datagrammes entre un navigateur et un serveur sur HTTP/3 (jeux,
  visioconférence), successeur possible de WebSocket.
- **Datagrammes non fiables** (RFC 9221) : des données sans retransmission dans une connexion
  chiffrée et contrôlée en congestion (médias temps réel, tunnels).
- **SMB sur QUIC** (partages Windows sans VPN), **QUIC v2** (RFC 9369, mêmes mécanismes, autres
  constantes : la diversité des versions empêche les équipements de s'attacher à la v1).
""")
        )

    # -- states -------------------------------------------------------------------------------

    def _common_setup(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            self.file(m, "/etc/hosts", hosts_file(d, m))
            # every machine, the bridged client included (its resolv.conf has no server), asks ns
            self.file(m, "/etc/resolv.conf", f"nameserver {d.ips.ns.ip}\n")
            self.file(m, CA_FILE, d.ca_cert)
            self.cmd(m, "update-ca-certificates >/dev/null 2>&1; true")
        set_ip_forward(net_scheme=self, machine_name='fw', ip_forward=True)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._common_setup()
        for m in ('client', 'pc', 'probe'):
            install_quic_client(self, m)

        # ref: www.news.tp, already serving HTTP/3 (the students cannot log in)
        self.file('ref', _cert(NEWS), d.news_cert)
        self.file('ref', _key(NEWS), d.news_key, permissions=0o600)
        self.file('ref', f"{NEWS_ROOT}/index.html",
                  "<html><body><h1>www.news.tp</h1><p>Nouvelles du jour, servies en HTTP/3.</p></body></html>\n")
        self.file('ref', f"{NEWS_ROOT}/h3-secret.txt", d.h3_secret + "\n")
        self.file('ref', NEWS_CONF, news_conf(d))
        self.cmd('ref', "nginx -t >/dev/null 2>&1 && systemctl enable nginx >/dev/null 2>&1; systemctl restart nginx")

        # web: www.quic.tp, certificate and site given, nginx left to the students
        self.file('web', _cert(WWW), d.www_cert)
        self.file('web', _key(WWW), d.www_key, permissions=0o600)
        self.file('web', f"{WEB_ROOT}/index.html",
                  f"<html><body><h1>www.quic.tp</h1><p>{d.web_token}</p></body></html>\n")

        # edge: cdn.quic.tp, HTTP/3 with default settings (several workers, no Retry, no 0-RTT)
        self.file('edge', _cert(CDN), d.cdn_cert)
        self.file('edge', _key(CDN), d.cdn_key, permissions=0o600)
        self.file('edge', f"{CDN_ROOT}/index.html", "<html><body><h1>cdn.quic.tp</h1></body></html>\n")
        self.cmd('edge', f"head -c 20000000 /dev/urandom > {CDN_ROOT}/big.bin")
        self.cmd('edge', f"sed -i -E 's/^worker_processes .*/worker_processes {EDGE_WORKERS};/' /etc/nginx/nginx.conf; "
                         "sed -i '/^quic_bpf/d' /etc/nginx/nginx.conf")
        self.file('edge', CDN_CONF, cdn_conf(tuned=False))
        self.cmd('edge', "nginx -t >/dev/null 2>&1 && systemctl enable nginx >/dev/null 2>&1; systemctl restart nginx")

        # ns: the two zones, without HTTPS record for www.quic.tp
        self.file('ns', ZONE_NEWS, zone_news(d))
        self.file('ns', ZONE_QUIC, zone_quic(d, https=False))
        self.file('ns', "/etc/bind/named.conf.local", NAMED_LOCAL)
        self.cmd('ns', "systemctl enable named >/dev/null 2>&1; systemctl restart named")

        # fw: forwarding from corp limited to TCP 80/443, DNS and ping; NAT with random ports
        self.file('fw', FW_CONF, render_fw_ruleset(quic=False), permissions=0o755)
        self.cmd('fw', f"nft -f {FW_CONF}")

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : nginx et Caddy sur web, zone DNS, pare-feu, réglages de edge, "
                              "capture déchiffrable dans /shared, formulaires remplis.",
                              en="Reference solution: nginx and Caddy on web, DNS zone, firewall, edge settings, "
                                 "a decryptable capture in /shared, forms filled."))
    def final(self):
        """Reference solution: every grade element (bonus included) reaches its maximum; idempotent.

        Step 1 writes the configurations and restarts the daemons, and on client captures an HTTP/3
        exchange with ref while curl writes its key log.  The forms are filled through
        cheat_answers.
        """
        d = self.data
        # part 3 (web) and bonus (Caddy)
        self.file('web', WEB_CONF, web_conf())
        self.cmd('web', "nginx -t && systemctl enable nginx >/dev/null 2>&1 && systemctl restart nginx")
        self.file('web', f"{caddy_dir()}/{WWW}.crt", d.www_cert, owner="caddy:caddy")
        self.file('web', f"{caddy_dir()}/{WWW}.key", d.www_key, permissions=0o600, owner="caddy:caddy")
        self.file('web', f"{caddy_dir()}/Caddyfile", caddyfile())
        self.cmd('web', "systemctl enable caddy >/dev/null 2>&1; systemctl restart caddy")
        # part 4 (ns)
        self.file('ns', ZONE_QUIC, zone_quic(d, https=True, serial=2026111802))
        self.cmd('ns', "rndc reload quic.tp >/dev/null 2>&1 || systemctl restart named")
        # part 5 (fw)
        self.file('fw', FW_CONF, render_fw_ruleset(quic=True), permissions=0o755)
        self.cmd('fw', f"nft -f {FW_CONF}")
        # parts 6, 7, 8 (edge)
        self.cmd('edge', f"test -s {HOST_KEY} || openssl rand -out {HOST_KEY} 80; chmod 600 {HOST_KEY}")
        self.cmd('edge', "sed -i '/^quic_bpf/d' /etc/nginx/nginx.conf; sed -i '1i quic_bpf on;' /etc/nginx/nginx.conf")
        self.file('edge', CDN_CONF, cdn_conf(tuned=True))
        self.cmd('edge', "nginx -t && systemctl restart nginx")
        # parts 1 and 2 (client): an HTTP/3 exchange with ref, captured with its key log
        # (curl runs once the capture file exists; the capture is stopped by SIGINT once curl
        # is done: a capture left running in the background does not outlive the command)
        self.cmd('client',
                 f"rm -f {PCAP} {KEYLOG}; "
                 f"tshark -q -i eth0 -w {PCAP} -a duration:15 -f 'udp port 443 and host {d.ips.ref.ip}' >/dev/null 2>&1 & "
                 f"TP=$!; for i in $(seq 40); do [ -s {PCAP} ] && break; sleep 0.25; done; sleep 0.5; "
                 f"for u in / /h3-secret.txt; do SSLKEYLOGFILE={KEYLOG} curl -sS --http3-only --max-time 5 -o /dev/null "
                 f"https://{NEWS}$u; done; sleep 1; kill -INT $TP 2>/dev/null; wait $TP; chmod a+r {PCAP} {KEYLOG}; true",
                 timeout=30)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _rule_allows_udp443(conf: str) -> bool:
    """A line of the ruleset file accepts UDP 443 (``udp dport 443 accept``, a set, ``th dport``...)."""
    for line in strip_comments(conf).splitlines():
        if 'udp' in line and re.search(r'\b443\b', line) and 'accept' in line:
            return True
    return False


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme

        # ---------------- diagnostics kept in the archive ---------------------------------
        for m in ('web', 'edge'):
            for c in ("nginx -t", "systemctl status nginx --no-pager -n 5", "tail -n 20 /var/log/nginx/error.log"):
                self.test(m, c, allow_error=True)
        self.test('web', "systemctl status caddy --no-pager -n 5", allow_error=True)
        self.test('ns', f"named-checkzone quic.tp {ZONE_QUIC}", allow_error=True)
        self.test('fw', "nft list ruleset", allow_error=True)

        # ---------------- step 1: configurations, logs, files ------------------------------
        log_text, _ = self.test('ref', f"tail -n 3000 {NEWS_LOG}", allow_error=True)
        news_log = parse_access_log(log_text)
        web_udp = get_udp_listeners(self, 'web')
        web_unit = get_unit_state(self, 'web', 'nginx')
        edge_dump, _ = self.test('edge', "nginx -T 2>&1", allow_error=True)
        fw_conf, _ = self.test('fw', f"cat {FW_CONF}", allow_error=True)
        files = parse_file_status(self.test('probe', file_status_cmd(PCAP, KEYLOG), allow_error=True)[0])
        plain_rows = parse_tshark_rows(self.test('probe', tshark_quic_cmd(PCAP), timeout=30, allow_error=True)[0])
        clear_rows = parse_tshark_rows(self.test('probe', tshark_quic_cmd(PCAP, KEYLOG), timeout=30,
                                                 allow_error=True)[0])
        dns = dig_query(self, 'probe', d.ips.ns.ip, f"{WWW} HTTPS")

        # ---------------- step 2: behaviour ------------------------------------------------
        web_h3 = http_request(self, 'probe', f"https://{WWW}/", d.ips.web, 443, step=2, http3=True)
        web_h2 = http_request(self, 'probe', f"https://{WWW}/", d.ips.web, 443, step=2, http2=True)
        caddy_h3 = http_request(self, 'probe', f"https://{WWW}:{CADDY_PORT}/", d.ips.web, CADDY_PORT, step=2,
                                http3=True)
        pc_h3 = http_request(self, 'pc', f"https://{NEWS}/", d.ips.ref, 443, step=2, http3=True, max_time=5)
        pc_8443 = http_request(self, 'pc', f"https://{NEWS}:{NEWS_QUIC_ONLY_PORT}/", d.ips.ref, NEWS_QUIC_ONLY_PORT,
                               step=2, http3=True, max_time=3)
        pc_h2 = http_request(self, 'pc', f"https://{NEWS}/", d.ips.ref, 443, step=2, http2=True, max_time=5)
        cdn_url = f"https://{CDN}/"
        migrate = run_quic_client(self, 'probe', 'migrate', [cdn_url], d.ips.edge, 443, step=2,
                                  connections=MIGRATIONS, step_timeout=2)
        retry = run_quic_client(self, 'probe', 'get', [cdn_url], d.ips.edge, 443, step=2)
        resume = run_quic_client(self, 'probe', 'resume', [cdn_url, f"https://{CDN}/order"], d.ips.edge, 443,
                                 step=2)
        key_files = parse_file_status(self.test('edge', nginx_files_status_cmd('quic_host_key', HOST_KEY),
                                                allow_error=True)[0])

        # ---------------- facts --------------------------------------------------------------
        h3_logged = bool(requests_from(news_log, d.ips.client, protocol="HTTP/3.0", path="/h3-secret.txt",
                                       status=200))
        plain = capture_summary(plain_rows, d.ips.client, d.ips.ref)
        clear = capture_summary(clear_rows, d.ips.client, d.ips.ref)
        capture_ok = bool(files.get(PCAP)) and plain.packets > 0 and plain.long_types.get('initial', 0) > 0
        decrypted = capture_ok and bool(files.get(KEYLOG)) and any(path for _, path in clear.requests)
        https_rrs = [parse_https_rr(r) for r in dns.rdata('HTTPS')] if dns else []
        https_ok = dns is not None and dns.has_flag('aa') and any(
            rr and rr['priority'] >= 1 and 'h3' in rr['alpn'] for rr in https_rrs)
        web_udp_nginx = listener_process(web_udp, 443) == 'nginx'
        web_h3_ok = web_h3.ok and web_h3.http_version == '3' and d.web_token in web_h3.body
        web_h2_ok = web_h2.ok and web_h2.http_version == '2' and d.web_token in web_h2.body
        alt_svc_ok = web_h2.ok and alt_svc_offers(web_h2.header('alt-svc'), 'h3', 443)
        caddy_ok = caddy_h3.ok and caddy_h3.http_version == '3' and d.web_token in caddy_h3.body
        pc_h3_ok = pc_h3.ok and pc_h3.http_version == '3'
        migrated = int(migrate.get('migrated') or 0)
        retry_ok = bool(retry.get('retry')) and response_of(retry, '/').get('status') == 200
        first, second = resume.get('first') or {}, resume.get('second') or {}
        early_root = response_of(second, '/')
        early_ok = (bool(second.get('early_data_accepted')) and early_root.get('status') == 200
                    and response_header(early_root, 'early-data') == '1')
        order_ok = (bool(second.get('early_data_accepted')) and response_of(second, '/order').get('status') == 425
                    and response_of(first, '/order').get('status') == 200)
        # a file named by quic_host_key, not empty, readable by its owner only
        host_key_ok = any(
            key_files.get(v[0]) is not None and key_files[v[0]][0] > 0 and not key_files[v[0]][1] & 0o077
            for v in nginx_directive_values(edge_dump, 'quic_host_key') if v)

        self._organisation(d)
        self._part1(d, h3_logged)
        self._part2(d, capture_ok, decrypted)
        self._part3(d, web_udp_nginx, web_h3_ok, web_h2_ok, alt_svc_ok, web_unit)
        self._part4(d, https_ok)
        self._part5(d, pc_h3_ok, pc_8443.code is None, pc_h2.ok and pc_h2.http_version == '2',
                    _rule_allows_udp443(fw_conf))
        self._part6(d, migrated)
        self._part7(d, retry_ok, host_key_ok)
        self._part8(d, early_ok, order_ok)
        self._bonus(d, caddy_ok)

    # -- the dummy question -----------------------------------------------------------------

    def _organisation(self, d):
        addressing = tr("""
| machine | adresse | rôle |
|---------|---------|------|
| `client` | `{client}` | votre poste : curl (HTTP/3), `quic-client`, tshark / Wireshark, Firefox |
| `ref` = `www.news.tp` | `{ref}` | un site « d'Internet » qui sert déjà HTTP/3 (UDP 443 et 8443) ; pas d'accès |
| `web` = `www.quic.tp` | `{web}` | le serveur web de l'entreprise, à configurer (partie 3, bonus) |
| `edge` = `cdn.quic.tp` | `{edge}` | le second serveur, en HTTP/3 avec les réglages par défaut (parties 6 à 8) |
| `ns` | `{ns}` | le serveur DNS de `news.tp` et `quic.tp`, résolveur des machines (partie 4) |
| `fw` | `{fw_wan}` / `{fw_corp}` | le pare-feu et NAT de l'entreprise (partie 5) |
| `pc` | `{pc}` | un poste du réseau interne `corp` ({corp}), derrière `fw` |
""").format(client=d.ips.client.ip, ref=d.ips.ref.ip, web=d.ips.web.ip, edge=d.ips.edge.ip, ns=d.ips.ns.ip,
            fw_wan=d.ips.fw_wan.ip, fw_corp=d.ips.fw_corp.ip, pc=d.ips.pc.ip, corp=d.nets.corp)
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="c3df0a2457a7acff",
            description=tr("""
Lisez l'onglet **Informations** : il présente QUIC (paquets, poignée de main, flux, validation
d'adresse, migration, 0-RTT), HTTP/3, sa découverte, son passage dans les pare-feu, et les outils.

Le réseau `wan` ({wan}) joue le rôle d'Internet. Toutes les machines sont des Debian 13 ; les noms
sont dans `/etc/hosts` (et dans le DNS de `ns`).
""").format(wan=d.nets.wan)
            + addressing
            + tr("""
Déjà en place : les adresses, une autorité de certification du TP en qui toutes les machines ont
confiance (`{ca}`), les certificats et les clés des sites dans `/etc/nginx/ssl/` de `web` et
`edge`, le contenu des sites (`/var/www/quic`, `/var/www/cdn`), le serveur `ref`, le DNS, le pare-feu.
`/shared` est un répertoire commun à toutes les machines. `web`, `edge` et `ns` tournent avec systemd
(`systemctl`, `journalctl`).

**Plan du TP.**

1. **Premier contact avec HTTP/3** : curl et une capture face au serveur `ref` ;
2. **Déchiffrer QUIC** : journal des clés TLS et Wireshark / tshark ;
3. **HTTP/3 avec nginx** sur `web` ;
4. **Enregistrement DNS HTTPS** sur `ns` ;
5. **Pare-feu et repli sur TCP** : `fw` et `pc` ;
6. **Migration de connexion** : `edge` derrière un NAT qui change de port ;
7. **Retry et validation d'adresse** sur `edge` ;
8. **0-RTT** sur `edge` ;
9. **Bonus** : Caddy, négociation de version.

Règles valables pour tout le TP :

- chaque partie est notée indépendamment des autres ; la configuration d'une partie terminée **reste
  en place** ;
- l'évaluation observe les services tels qu'ils tournent quand elle est lancée (requêtes HTTP/3 de la
  machine cachée de l'évaluation vers `web`, `edge` et `ref`, de `pc` vers `ref`), lit vos fichiers
  dans `/shared` et vos réponses aux formulaires ;
- la configuration doit survivre à un redémarrage du service : écrivez-la dans les fichiers.
""").format(ca=CA_FILE)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) écrit toute la solution : nginx et Caddy sur
  `web`, l'enregistrement HTTPS sur `ns`, la règle UDP 443 de `fw`, `quic_bpf`, Retry, `quic_host_key`
  et 0-RTT sur `edge`, une capture déchiffrable dans `/shared` (curl vers `ref` depuis `client`), et
  remplit les formulaires.
- L'évaluation : la machine cachée `probe` ({probe}) interroge `web` en HTTP/3 et HTTP/2 (curl), et
  `edge` avec `quic-client` ({migrations} connexions migrées une fois chacune, une connexion avec
  Retry attendu, deux connexions pour le 0-RTT) ; `pc` interroge `ref` à travers `fw` (UDP 443 doit
  passer, UDP {alt} non) ; tshark lit `{pcap}` et `{keylog}` ; `dig` interroge `ns`.
- Les valeurs propres au projet : secret de `ref` « {secret} », `http3_max_concurrent_streams` {streams},
  `keepalive_timeout` {idle} s (`max_idle_timeout` {idle_ms} ms), jeton de la page de `web` `{token}`.
- Une évaluation dure environ 20 s, davantage tant que `edge` ne sait pas migrer (attente de 2 s par
  connexion perdue).
""").format(probe=d.ips.probe.ip, migrations=MIGRATIONS, alt=NEWS_QUIC_ONLY_PORT, pcap=PCAP, keylog=KEYLOG,
            secret=d.h3_secret, streams=d.max_streams, idle=d.idle_timeout, idle_ms=d.idle_timeout * 1000,
            token=d.web_token)),
        )

    # -- part 1 -------------------------------------------------------------------------------

    def _part1(self, d, h3_logged):
        part = self.add_grade_part(no_tr("part1"), tr("Partie 1 — Premier contact avec HTTP/3"))
        fields = ('transport', 'alpn', 'initial_size', 'sni', 'rtt', 'order')
        answers = {f: _ok(f) for f in fields}
        answers['secret'] = d.h3_secret
        q = self.question_form(
            section=self.section(0),
            title=tr("Premier contact avec HTTP/3"),
            hash="e735345dc483031a",
            description=tr("""
Le serveur `ref` (`www.news.tp`) sert déjà HTTP/3. Tout se passe sur `client`.

**1.** Demandez la page d'accueil en TCP, puis en QUIC, et comparez les traces de curl :

```
curl -v https://www.news.tp/ -o /dev/null
curl -v --http3-only https://www.news.tp/ -o /dev/null
```

Repérez l'en-tête `alt-svc` de la réponse en HTTP/2, la ligne `using HTTP/3`, l'identifiant du flux
de la requête.

**2.** La page `/h3-secret.txt` n'est servie qu'en HTTP/3 (essayez aussi avec `--http2`) :

```
curl --http3-only https://www.news.tp/h3-secret.txt
```

**3.** Capturez une connexion QUIC et regardez-la sans aucune clé :

```
tshark -i eth0 -f "udp port 443" -w /tmp/h3.pcapng      # dans un premier terminal, Ctrl-C ensuite
curl --http3-only -o /dev/null https://www.news.tp/      # dans un second terminal
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

(`quic.header_form` vaut 1 pour un en-tête long, 0 pour un en-tête court ; `quic.long.packet_type` :
0 Initial, 1 0-RTT, 2 Handshake, 3 Retry.) Wireshark (`wireshark &` sur `client`) montre la même
chose avec le filtre `quic`.
""")
            + hint(tr("""
**Indice 1.** Les options de curl sont dans la section @@ref:tools@@, les types de paquets et les deux formes d'en-tête
dans la section @@ref:packets@@, l'échange complet dans le schéma de la section @@ref:handshake@@.
"""))
            + hint(tr("""
**Indice 2.**

- En HTTP/2, `/h3-secret.txt` répond `HTTP/3 only` (code 426) : c'est voulu, seule la commande avec
  `--http3-only` donne la phrase.
- Lancez `tshark` **avant** curl et arrêtez-le après : une capture commencée trop tard n'a plus les
  premiers paquets, ceux qu'on vous demande de lire.
- Une ligne de `tshark -T fields` est un **datagramme** : deux valeurs séparées par une virgule dans la
  dernière colonne sont deux paquets QUIC mis dans le même datagramme. Une dernière colonne vide : un
  en-tête court, qui n'a pas de type.
"""), level=2)
            + hint(tr("""
**Indice 3.** Tout sur `client`, dans un seul terminal (`tshark` tourne dix secondes en arrière-plan) :

```
curl -sS --http3-only https://www.news.tp/h3-secret.txt
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/h3.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://www.news.tp/
wait
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

La première commande affiche la phrase. Dans la liste des paquets, les lignes de votre machine portent
l'adresse `{client}` ; lisez les deux dernières colonnes de haut en bas.
""").format(client=d.ips.client.ip), level=3)
            + tr(f"""
- la phrase servie par `/h3-secret.txt` : @@{{secret:.+}}@@
- protocole et port de transport de HTTP/3 : {_dd('transport')}
- protocole applicatif annoncé dans l'ALPN : {_dd('alpn')}
- taille (charge UDP) des datagrammes Initial du client : {_dd('initial_size')}
- le nom du serveur (SNI) est-il lisible dans la capture sans clé ? {_dd('sni')}
- allers-retours avant que la requête parte, pour une nouvelle connexion : {_dd('rtt')}
- les paquets de l'établissement, dans l'ordre : {_dd('order')}
""", en=f"""
- the sentence served by `/h3-secret.txt`: @@{{secret:.+}}@@
- transport protocol and port of HTTP/3: {_dd('transport', 'en')}
- application protocol announced in the ALPN: {_dd('alpn', 'en')}
- size (UDP payload) of the client's Initial datagrams: {_dd('initial_size', 'en')}
- is the server name (SNI) readable in the capture without a key? {_dd('sni', 'en')}
- round trips before the request leaves, for a new connection: {_dd('rtt', 'en')}
- the packets of the connection set-up, in order: {_dd('order', 'en')}
""")
            + hint(tr("""
**Indice 1.**

- La phrase : la réponse de `curl --http3-only` à `/h3-secret.txt`, recopiée entière.
- Le transport : section @@ref:layers@@ ; l'ALPN : la ligne `ALPN Next Protocol` du ClientHello.
- La taille : `udp.length` des premières lignes de `client`, moins les 8 octets de l'en-tête UDP ; la
  règle est dans la section @@ref:validation@@.
- Le SNI : ce qu'affiche la dernière commande, lancée sans aucune clé, et l'explication dans la section
  @@ref:handshake@@.
- Les allers-retours : comptez, dans le schéma de cette même section, les flèches qui précèdent la
  requête ; l'ordre des paquets : ce schéma, ou la dernière colonne de votre capture.
"""))
            + instructor(_with_answers(tr("""
**Solution.** `curl -v` en TCP montre `alt-svc: h3=":443"; ma=86400` ; en QUIC, `using HTTP/3` et
`[HTTP/3] [0] OPENED stream` (flux 0). La phrase est « {secret} » ; en HTTP/2, `ref` répond 426.

Dans la capture, le client envoie des datagrammes UDP de 1208 octets (1200 de charge : bourrage
anti-amplification) avec des paquets Initial (en-tête long, type 0) ; le serveur répond par des
Initial et des Handshake (type 2), souvent coalescés dans un même datagramme ; ensuite tout est en
en-tête court. Le ClientHello du premier Initial se lit sans clé : `server_name` = `www.news.tp`,
ALPN `h3` (les clés Initial dérivent du DCID du client et d'un sel public). La requête part après un
aller-retour.

Réponses : {transport} ; {alpn} ; {initial_size} ; {sni} ; {rtt} ; {order}.

L'évaluation cherche dans le journal de `ref` une requête HTTP/3 réussie de `client` vers
`/h3-secret.txt`.
"""), fields, secret=d.h3_secret)),
            cheat_answers={"final": answers},
        )
        self.add_grade_element(
            title=no_tr("h3_request_logged"), max_grade=3, grade_part=part, grade=3 * int(h3_logged),
            description=tr("ref a servi /h3-secret.txt en HTTP/3 à client"))
        self.add_grade_element(
            title=no_tr("h3_secret"), max_grade=3, grade_part=part,
            grade=3 * int(bool(q.get('secret')) and _norm(q.get('secret')) == _norm(d.h3_secret)),
            description=tr("la phrase servie en HTTP/3 seulement"))
        self.add_grade_element(
            title=no_tr("q_first_contact"), max_grade=6, grade_part=part,
            grade=sum(int(_is(q, f)) for f in fields),
            description=tr("UDP 443, ALPN h3, Initial de 1200 octets, SNI lisible, 1 RTT, ordre des paquets"))

    # -- part 2 -------------------------------------------------------------------------------

    def _part2(self, d, capture_ok, decrypted):
        part = self.add_grade_part(no_tr("part2"), tr("Partie 2 — Déchiffrer QUIC"))
        answers = {'max_streams': str(d.max_streams), 'idle': str(d.idle_timeout * 1000),
                   'req_stream': _ok('req_stream'), 'ctrl_stream': _ok('ctrl_stream')}
        q = self.question_form(
            section=self.section(0),
            title=tr("Déchiffrer une capture QUIC"),
            hash="b559e1baead65e86",
            description=tr("""
Sans clé, une capture ne montre que les paquets Initial. curl écrit les secrets TLS de ses
connexions dans le fichier nommé par la variable `SSLKEYLOGFILE` (@@ref:decrypt@@).

**1.** Sur `client`, capturez dans `/shared/quic.pcapng` une connexion vers `ref` dont curl écrit le
journal des clés dans `/shared/quic.keys` :

```
tshark -i eth0 -f "udp port 443 and host {ref}" -w /shared/quic.pcapng   # Ctrl-C après le curl
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.news.tp/h3-secret.txt
cat /shared/quic.keys
```

**2.** Relisez la capture sans clé, puis avec :

```
tshark -r /shared/quic.pcapng -Y quic
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3 -T fields \\
       -e quic.stream.stream_id -e http3.stream_uni_type -e http3.headers.method -e http3.headers.path
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Ou dans Wireshark : *Édition > Préférences > Protocols > TLS > (Pre)-Master-Secret log filename*.
Laissez les deux fichiers dans `/shared` : l'évaluation vérifie qu'ils se déchiffrent l'un par l'autre.
""").format(ref=d.ips.ref.ip)
            + hint(tr("""
**Indice 1.** Le journal des clés, les filtres d'affichage et les options de tshark sont dans la section
@@ref:decrypt@@ ; les flux d'une connexion HTTP/3, dans la section @@ref:streams@@.
"""))
            + hint(tr("""
**Indice 2.**

- `tshark` doit déjà tourner quand curl part, sinon les paquets Initial manquent : l'évaluation les
  cherche dans la capture.
- La variable se place devant `curl`, dans la **même** commande. `cut -d' ' -f1 /shared/quic.keys` doit
  montrer, entre autres, `CLIENT_TRAFFIC_SECRET_0`.
- `-Y http3` n'affiche rien alors que `-Y quic` montre des paquets : les clés sont celles d'une autre
  connexion. curl **ajoute** ses secrets au fichier à chaque lancement : refaites la capture et le curl
  ensemble, sans effacer le journal entre les deux.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443 and host {ref}" -a duration:10 -w /shared/quic.pcapng &
sleep 2
SSLKEYLOGFILE=/shared/quic.keys curl -sS --http3-only https://www.news.tp/h3-secret.txt
wait
```

Une fois `tshark` terminé, relisez la capture avec les clés :

```
K="-o tls.keylog_file:/shared/quic.keys"
tshark -r /shared/quic.pcapng $K -Y http3
tshark -r /shared/quic.pcapng $K -Y 'tls.handshake.type == 8' -V | grep -E 'max_streams_bidi|max_idle_timeout'
```
""").format(ref=d.ips.ref.ip), level=3)
            + tr(f"""
Les paramètres de transport du serveur (dans son EncryptedExtensions, lisible seulement avec les clés) :

- `initial_max_streams_bidi` : @@{{max_streams:[0-9]+}}@@
- `max_idle_timeout` (en millisecondes) : @@{{idle:[0-9]+}}@@

Dans le trafic déchiffré :

- le flux de la première requête : {_dd('req_stream')}
- le flux 3, le premier flux unidirectionnel ouvert par le serveur : {_dd('ctrl_stream')}
""", en=f"""
The transport parameters of the server (in its EncryptedExtensions, readable only with the keys):

- `initial_max_streams_bidi`: @@{{max_streams:[0-9]+}}@@
- `max_idle_timeout` (in milliseconds): @@{{idle:[0-9]+}}@@

In the decrypted traffic:

- the stream of the first request: {_dd('req_stream', 'en')}
- stream 3, the first unidirectional stream opened by the server: {_dd('ctrl_stream', 'en')}
""")
            + hint(tr("""
**Indice 1.**

- Les deux paramètres : les lignes `Parameter:` du message de type 8 (la dernière commande) ; la valeur
  est le nombre **après** la parenthèse, `(len=…)` n'étant que sa longueur.
- Le flux de la requête : le numéro entre parenthèses dans `STREAM(…)`, sur la ligne qui porte
  `HEADERS: GET`, puis le tableau des identifiants de la section @@ref:streams@@.
- Le flux 3 : ce qui suit `STREAM(3)` sur la ligne de `ref`, et le sens des types de flux unidirectionnels
  à la fin de la même section.
"""))
            + instructor(tr("""
**Solution.** Le journal des clés contient `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`. Avec lui,
tshark montre les trames HTTP/3 : HEADERS `GET /h3-secret.txt` sur le flux 0 (le premier flux
bidirectionnel du client), la réponse 200, et les flux unidirectionnels : ceux du client 2 (contrôle, type 0x00), 6 (encodeur
QPACK, 0x02), 10 (décodeur QPACK, 0x03), ceux du serveur 3 (contrôle, avec la trame SETTINGS) et 7
(décodeur QPACK).

Paramètres de transport de `ref` : `initial_max_streams_bidi` = **{streams}** (`http3_max_concurrent_streams`),
`max_idle_timeout` = **{idle_ms}** ms (`keepalive_timeout {idle}s`).

L'évaluation relit `{pcap}` sans clé (des paquets QUIC entre `client` et `ref`, dont un Initial),
puis avec `{keylog}` (au moins une requête HTTP/3 déchiffrée).
""").format(streams=d.max_streams, idle=d.idle_timeout, idle_ms=d.idle_timeout * 1000, pcap=PCAP, keylog=KEYLOG)),
            cheat_answers={"final": answers},
        )
        self.add_grade_element(
            title=no_tr("capture_present"), max_grade=2, grade_part=part, grade=2 * int(capture_ok),
            description=tr("/shared/quic.pcapng : une connexion QUIC entre client et ref"))
        self.add_grade_element(
            title=no_tr("capture_decrypts"), max_grade=4, grade_part=part, grade=4 * int(decrypted),
            description=tr("/shared/quic.keys déchiffre la capture : requêtes HTTP/3 lisibles"))
        self.add_grade_element(
            title=no_tr("q_max_streams"), max_grade=2, grade_part=part,
            grade=2 * int(_digits(q.get('max_streams')) == str(d.max_streams)),
            description=tr("initial_max_streams_bidi du serveur"))
        self.add_grade_element(
            title=no_tr("q_idle_timeout"), max_grade=2, grade_part=part,
            grade=2 * int(_digits(q.get('idle')) == str(d.idle_timeout * 1000)),
            description=tr("max_idle_timeout du serveur, en millisecondes"))
        self.add_grade_element(
            title=no_tr("q_streams"), max_grade=2, grade_part=part,
            grade=int(_is(q, 'req_stream')) + int(_is(q, 'ctrl_stream')),
            description=tr("flux de la requête, flux de contrôle de HTTP/3"))

    # -- part 3 -------------------------------------------------------------------------------

    def _part3(self, d, udp_nginx, h3_ok, h2_ok, alt_svc_ok, unit):
        part = self.add_grade_part(no_tr("part3"), tr("Partie 3 — HTTP/3 avec nginx"))
        fields = ('keep_tcp', 'ma', 'tls_version')
        q = self.question_form(
            section=self.section(0),
            title=tr("Servir www.quic.tp en HTTP/3 avec nginx"),
            hash="39486a4d204ec44b",
            description=tr("""
Sur `web`, nginx 1.30 est installé mais ne sert pas encore `www.quic.tp`. Le certificat et la clé
sont dans `{cert}` et `{key}`, le site dans `{root}`.

**1.** Écrivez `{conf}` : un bloc `server` pour `www.quic.tp` qui écoute en QUIC sur l'UDP 443
(`reuseport`) et en TLS sur le TCP 443, active HTTP/2 et HTTP/3, et annonce HTTP/3 par l'en-tête
`Alt-Svc` (@@ref:nginx@@).

**2.** Vérifiez, démarrez nginx et faites-le démarrer avec la machine :

```
nginx -t
systemctl enable --now nginx      # ensuite : systemctl reload nginx
ss -ulnp ; ss -tlnp
```

**3.** Depuis `client` :

```
curl -sS --http3-only -w '%{{http_version}}\\n' https://www.quic.tp/
curl -sSI --http2 https://www.quic.tp/
rm -f /tmp/as; for i in 1 2; do curl -sS --alt-svc /tmp/as -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp/; done
```

(la seconde boucle montre curl qui passe de HTTP/2 à HTTP/3 grâce à l'Alt-Svc mémorisé.)
""").format(cert=_cert(WWW), key=_key(WWW), root=WEB_ROOT, conf=WEB_CONF)
            + hint(tr("""
**Indice 1.** La section @@ref:nginx@@ donne un bloc `server` complet, le rôle de chaque directive et les commandes de
vérification ; les chemins du certificat, de la clé et du site sont dans l'énoncé.
"""))
            + hint(tr("""
**Indice 2.**

- `unknown directive "ma=86400"` : la valeur de l'en-tête Alt-Svc contient un point-virgule et des
  guillemets, il faut l'entourer d'apostrophes.
- `duplicate listen options for 0.0.0.0:443` : `reuseport` ne s'écrit qu'une fois par port ; cherchez un
  second fichier ou un second bloc qui le répète.
- `Connection refused` avec `--http3-only` : rien n'écoute sur l'UDP 443 (`ss -ulnp`). Il faut **deux**
  lignes `listen`, l'une en `quic`, l'autre en `ssl`.
- `curl --http2` qui répond `HTTP/1.1` : il manque la ligne qui active HTTP/2, l'évaluation la demande.
- Après une correction, `systemctl reload nginx` ; `nginx.service is not active, cannot reload` veut dire
  que nginx n'a pas encore été démarré.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `web`, dans `{conf}` :

```
{block}```

puis :

```
nginx -t && systemctl enable --now nginx && systemctl reload nginx
```
""").format(conf=WEB_CONF, block=web_conf()), level=3)
            + tr(f"""
- pourquoi garder l'écoute TCP 443 ? {_dd('keep_tcp')}
- que signifie `ma=86400` dans l'en-tête Alt-Svc ? {_dd('ma')}
- version de TLS utilisée par QUIC : {_dd('tls_version')}
""", en=f"""
- why keep the TCP 443 listener? {_dd('keep_tcp', 'en')}
- what does `ma=86400` mean in the Alt-Svc header? {_dd('ma', 'en')}
- version of TLS used by QUIC: {_dd('tls_version', 'en')}
""")
            + hint(tr("""
**Indice 1.** L'écoute TCP : la fin de la section @@ref:discovery@@ ; `ma` : la première puce de la même section ; la
version de TLS : le début de la section @@ref:handshake@@.
"""))
            + instructor(_with_answers(tr("""
**Solution.** `{conf}` :

```
{solution}```

puis `nginx -t && systemctl enable --now nginx`. `ss -ulnp` montre une socket UDP 443 par worker
(`reuseport`). curl répond `3` en `--http3-only` ; en HTTP/2 la réponse porte
`alt-svc: h3=":443"; ma=86400` ; avec `--alt-svc`, la première requête est en HTTP/2 et la seconde en
HTTP/3.

Réponses : {keep_tcp} ; {ma} ; {tls_version}.
"""), fields, conf=WEB_CONF, solution=web_conf())),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("udp443_nginx"), max_grade=2, grade_part=part, grade=2 * int(udp_nginx),
            description=tr("nginx écoute sur l'UDP 443 de web"))
        self.add_grade_element(
            title=no_tr("h3_get"), max_grade=5, grade_part=part, grade=5 * int(h3_ok),
            description=tr("https://www.quic.tp/ en HTTP/3 seulement, certificat vérifié, page du site"))
        self.add_grade_element(
            title=no_tr("h2_get"), max_grade=2, grade_part=part, grade=2 * int(h2_ok),
            description=tr("https://www.quic.tp/ toujours servi en HTTP/2 sur TCP"))
        self.add_grade_element(
            title=no_tr("alt_svc"), max_grade=3, grade_part=part, grade=3 * int(alt_svc_ok),
            description=tr("la réponse en TCP annonce Alt-Svc: h3=\":443\""))
        self.add_grade_element(
            title=no_tr("nginx_enabled"), max_grade=1, grade_part=part,
            grade=int(unit.get('enabled') == 'enabled' and unit.get('active') == 'active'),
            description=tr("nginx actif et démarré avec la machine"))
        self.add_grade_element(
            title=no_tr("q_nginx"), max_grade=3, grade_part=part, grade=sum(int(_is(q, f)) for f in fields),
            description=tr("écoute TCP gardée, ma d'Alt-Svc, TLS 1.3"))

    # -- part 4 -------------------------------------------------------------------------------

    def _part4(self, d, https_ok):
        part = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Enregistrement DNS HTTPS"))
        answers = {'alias': _ok('alias'), 'https_gain': _ok('https_gain'), 'rrtype': '65'}
        q = self.question_form(
            section=self.section(0),
            title=tr("Annoncer HTTP/3 dans le DNS"),
            hash="ff037281bccab433",
            description=tr("""
`ns` (BIND 9.20) sert les zones `news.tp` et `quic.tp`. La zone `news.tp` contient déjà des
enregistrements HTTPS ; regardez-les depuis `client` :

```
dig www.news.tp HTTPS
dig news.tp HTTPS
```

Sur `ns`, ajoutez à la zone `quic.tp` (`{zone}`) un enregistrement HTTPS qui annonce HTTP/3 et HTTP/2
pour `www.quic.tp` (mode service, cible : le nom lui-même), augmentez le numéro de série, vérifiez et
rechargez la zone (@@ref:discovery@@) :

```
named-checkzone quic.tp {zone}
rndc reload quic.tp
dig @{ns} www.quic.tp HTTPS
```
""").format(zone=ZONE_QUIC, ns=d.ips.ns.ip)
            + hint(tr("""
**Indice 1.** La forme de l'enregistrement est dans la section @@ref:discovery@@ ; `/etc/bind/db.news.tp` de `ns` en
contient un que `dig www.news.tp HTTPS` vous a montré. Les autres noms de `{zone}` indiquent comment écrire
le vôtre.
""").format(zone=ZONE_QUIC))
            + hint(tr("""
**Indice 2.**

- Écrivez `www`, comme pour l'enregistrement `A`. `www.quic.tp` sans point final devient
  `www.quic.tp.quic.tp` : `named-checkzone` répond `OK`, mais `dig` ne trouve rien.
- L'ordre est : priorité, cible, paramètres. La cible oubliée donne `unexpected token` et `not loaded due
  to errors`.
- `rndc reload` répond `zone reload queued` même si la zone est refusée ; le résultat est dans
  `journalctl -u named -n 5`, où `zone serial (…) unchanged` rappelle un numéro de série oublié (le premier
  nombre de la parenthèse du `SOA`).
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `ns`, dans `{zone}` : sur la ligne `SOA`, remplacez `2026111801` par `2026111802`, et ajoutez à la fin
du fichier :

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

puis :

```
named-checkzone quic.tp {zone} && rndc reload quic.tp
sleep 1; dig @{ns} www.quic.tp HTTPS +short
```
""").format(zone=ZONE_QUIC, ns=d.ips.ns.ip), level=3)
            + tr(f"""
- que signifie la priorité 0 de l'enregistrement HTTPS de `news.tp` ? {_dd('alias')}
- ce que l'enregistrement HTTPS apporte par rapport à Alt-Svc : {_dd('https_gain')}
- numéro du type d'enregistrement HTTPS : @@{{rrtype:[0-9]+}}@@
""", en=f"""
- what does priority 0 of the HTTPS record of `news.tp` mean? {_dd('alias', 'en')}
- what the HTTPS record brings compared with Alt-Svc: {_dd('https_gain', 'en')}
- number of the HTTPS record type: @@{{rrtype:[0-9]+}}@@
""")
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:discovery@@ : le numéro du type est au début de la puce sur
l'enregistrement HTTPS, son intérêt dans la phrase suivante (comparez avec la première puce, sur Alt-Svc),
le sens des priorités après l'exemple.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Dans `{zone}`, augmenter le numéro de série et ajouter :

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

puis `named-checkzone quic.tp {zone} && rndc reload quic.tp`. `dig www.quic.tp HTTPS` répond
`1 . alpn="h3,h2"`. Dans `news.tp`, `news.tp. IN HTTPS 0 www.news.tp.` est un alias, `www.news.tp. IN
HTTPS 1 . alpn="h3,h2" port=443` décrit le service.

Réponses : {alias} ; {https_gain} ; 65.

L'évaluation interroge `ns` (réponse faisant autorité, priorité au moins 1, `h3` dans `alpn`).
"""), ('alias', 'https_gain'), zone=ZONE_QUIC)),
            cheat_answers={"final": answers},
        )
        self.add_grade_element(
            title=no_tr("https_rr"), max_grade=4, grade_part=part, grade=4 * int(https_ok),
            description=tr("ns répond pour www.quic.tp un enregistrement HTTPS en mode service avec h3"))
        self.add_grade_element(
            title=no_tr("q_dns"), max_grade=4, grade_part=part,
            grade=int(_is(q, 'alias')) + 2 * int(_is(q, 'https_gain')) + int(_digits(q.get('rrtype')) == '65'),
            description=tr("mode alias, apport par rapport à Alt-Svc, type 65"))

    # -- part 5 -------------------------------------------------------------------------------

    def _part5(self, d, h3_ok, alt_blocked, h2_ok, persistent):
        part = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Pare-feu et repli sur TCP"))
        fields = ('fallback', 'fw_sees', 'ct_track', 'reject')
        q = self.question_form(
            section=self.section(0),
            title=tr("Laisser passer QUIC à travers le pare-feu"),
            hash="f3ec7de088c842cd",
            description=tr("""
`fw` relie le réseau interne `corp` (`eth1`) à l'extérieur (`eth0`) : il traduit les adresses
(`masquerade random`) et ne laisse sortir que le TCP 80/443, le DNS et le ping. Sa configuration est
dans `{conf}`.

**1.** Sur `pc` :

```
curl -v --http3 -o /dev/null https://www.news.tp/ 2>&1 | grep -E 'Trying|using|HTTP/'
curl -sS --http3-only --max-time 5 https://www.news.tp/
```

Sur `fw`, regardez les règles et la table de suivi des connexions pendant ces essais :

```
nft list ruleset
conntrack -L ; conntrack -E      # Ctrl-C pour arrêter -E
```

**2.** Sur `fw`, ajoutez à `{conf}` la règle qui laisse sortir **QUIC vers l'UDP 443 seulement**
depuis `corp`, rechargez (`nft -f {conf}`) et vérifiez depuis `pc` que HTTP/3 passe, et que
l'UDP {alt} (où `ref` écoute aussi en QUIC) reste fermé :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
conntrack -L -p udp          # sur fw
```
""").format(conf=FW_CONF, alt=NEWS_QUIC_ONLY_PORT)
            + hint(tr("""
**Indice 1.** Une règle presque prête est à la fin de la section @@ref:middleboxes@@ ; les règles de la chaîne `forward`
de `{conf}` montrent le sens à respecter. `--http3` et `--http3-only` sont comparés dans la section
@@ref:discovery@@.
""").format(conf=FW_CONF))
            + hint(tr("""
**Indice 2.**

- La règle va dans la chaîne `forward`, dans le sens de la règle TCP (entrée `eth1`, sortie `eth0`) : les
  réponses passent déjà par `ct state established,related`. Avec le sens inverse, `--http3-only` finit
  toujours par `Connection timed out`.
- N'ouvrez qu'un port : une règle sans numéro de port, ou avec {alt}, laisserait passer ce qui doit rester
  fermé.
- Une règle ajoutée par `nft add rule` marche tout de suite, mais disparaît au prochain
  `nft -f {conf}`, qui commence par `flush ruleset` : c'est le fichier qui est noté.
""").format(conf=FW_CONF, alt=NEWS_QUIC_ONLY_PORT), level=2)
            + hint(tr("""
**Indice 3.** Sur `fw`, dans `{conf}`, juste après la règle `tcp dport` de la chaîne `forward`, ajoutez :

```
		iifname "eth1" oifname "eth0" udp dport 443 accept
```

puis `nft -f {conf}`. Sur `pc`, la première commande doit afficher `3`, la seconde échouer après trois
secondes :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
```
""").format(conf=FW_CONF, alt=NEWS_QUIC_ONLY_PORT), level=3)
            + tr(f"""
- avec la règle initiale, `curl --http3` : {_dd('fallback')}
- ce que le pare-feu voit d'une connexion QUIC établie : {_dd('fw_sees')}
- comment `conntrack` suit-il ce flux UDP ? {_dd('ct_track')}
- pourquoi un `reject` plutôt qu'un `drop` de l'UDP 443 accélère le repli : {_dd('reject')}
""", en=f"""
- with the initial rule, `curl --http3`: {_dd('fallback', 'en')}
- what the firewall sees of an established QUIC connection: {_dd('fw_sees', 'en')}
- how does `conntrack` track this UDP flow? {_dd('ct_track', 'en')}
- why a `reject` rather than a `drop` of UDP 443 speeds up the fallback: {_dd('reject', 'en')}
""")
            + hint(tr("""
**Indice 1.**

- Le premier curl : la ligne `using …` et la dernière ligne de sa trace, avant toute modification de `fw`.
- Ce que voit le pare-feu : la liste au début de la section @@ref:middleboxes@@, pour l'en-tête court.
- Le suivi : le paragraphe suivant de cette section ; dans `conntrack -L -p udp`, comparez la troisième
  colonne de deux lancements successifs.
- `reject` et `drop` : le dernier paragraphe de la section.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Avant la règle, `curl --http3` se replie sur HTTP/2 (TCP) et `--http3-only` échoue au
bout du délai ; `conntrack -L` ne montre que la connexion TCP du repli : les datagrammes UDP jetés par
la chaîne `forward` n'y entrent pas (une entrée n'est confirmée que si le paquet sort du pare-feu).
Le fichier `{conf}` corrigé :

```
{solution}```

puis `nft -f {conf}`. `curl --http3-only` répond `3` ; l'UDP {alt} reste bloqué ; `conntrack -L -p udp`
montre l'entrée UDP vers le port 443 (`[ASSURED]` une fois le trafic établi dans les deux sens) et son
délai d'expiration.

Réponses : {fallback} ; {fw_sees} ; {ct_track} ; {reject}.

L'évaluation, depuis `pc` : HTTP/3 vers `ref:443` ; puis, seulement si cela marche, l'UDP {alt} doit
rester bloqué et HTTP/2 doit toujours passer ; la règle doit être dans `{conf}`.
"""), fields, conf=FW_CONF, solution=render_fw_ruleset(quic=True), alt=NEWS_QUIC_ONLY_PORT)),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("h3_through_fw"), max_grade=5, grade_part=part, grade=5 * int(h3_ok),
            description=tr("pc joint www.news.tp en HTTP/3 à travers fw"))
        self.add_grade_element(
            title=no_tr("udp_alt_blocked"), max_grade=2, grade_part=part, grade=2 * int(h3_ok and alt_blocked),
            description=tr("l'UDP {alt} reste bloqué (seul l'UDP 443 est ouvert)").format(alt=NEWS_QUIC_ONLY_PORT))
        self.add_grade_element(
            title=no_tr("tcp_still"), max_grade=1, grade_part=part, grade=int(h3_ok and h2_ok),
            description=tr("HTTP/2 sur TCP passe toujours"))
        self.add_grade_element(
            title=no_tr("fw_persistent"), max_grade=2, grade_part=part, grade=2 * int(h3_ok and persistent),
            description=tr("la règle UDP 443 est dans /etc/nftables.conf"))
        self.add_grade_element(
            title=no_tr("q_firewall"), max_grade=4, grade_part=part, grade=sum(int(_is(q, f)) for f in fields),
            description=tr("repli de curl, ce que voit le pare-feu, suivi par délais, reject"))

    # -- part 6 -------------------------------------------------------------------------------

    def _part6(self, d, migrated):
        part = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Migration de connexion"))
        fields = ('mig_cid', 'mig_frame', 'mig_tcp', 'mig_workers')
        q = self.question_form(
            section=self.section(0),
            title=tr("Survivre à un changement d'adresse"),
            hash="f9e83bc5d0ed9a1b",
            description=tr("""
`edge` sert `cdn.quic.tp` en HTTP/3 avec {workers} workers nginx, sans autre réglage ; `/big.bin`
(20 Mo) y est servi à 1 Mo/s (@@ref:cid@@).

**1.** Depuis `client`, faites changer de port (et d'identifiant de connexion) cinq connexions, une
fois chacune, et comptez celles qui survivent ; regardez les sockets UDP de nginx sur `edge` :

```
quic-client migrate --connections 5 https://cdn.quic.tp/
ss -ulnp | grep nginx            # sur edge
```

**2.** L'expérience du NAT (la partie 5 doit être faite : l'UDP 443 doit sortir de `corp`). Sur `pc`,
lancez un téléchargement en HTTP/2 puis, dans un second terminal, en HTTP/3 ; pendant chacun, videz
la table de suivi de `fw` : le NAT oublie ses correspondances et en refait avec d'autres ports
(`masquerade random`).

```
curl --http2 -o /dev/null https://cdn.quic.tp/big.bin                     # sur pc
quic-client get --progress --timeout 60 -o /dev/null https://cdn.quic.tp/big.bin   # sur pc
conntrack -F                                                              # sur fw, pendant le téléchargement
```

**3.** Corrigez `edge` pour que les connexions migrées survivent (`quic_bpf on;` dans le contexte
principal de `/etc/nginx/nginx.conf`, ou un seul worker), redémarrez nginx et refaites 1 et 2.

(curl ne sert pas ici : son client QUIC ne donne au serveur aucun identifiant de rechange, et nginx
refuse alors tout nouveau chemin.)
""").format(workers=EDGE_WORKERS)
            + hint(tr("""
**Indice 1.** La fin de la section @@ref:cid@@ explique ce qui se passe entre plusieurs workers et donne les deux
remèdes ; le contexte de la directive est dans le tableau de la section @@ref:nginx@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le contexte principal est **hors** de toute accolade, avant `events {`. Dans `http` ou dans un fichier de
  `conf.d`, `nginx -t` répond `"quic_bpf" directive is not allowed here`.
- Une connexion perdue se termine par `TimeoutError` après `after rebinding #1`. Avant la correction, le
  total change d'un lancement à l'autre ; après, la dernière ligne doit donner 5/5 à chaque fois.
- Le téléchargement dure une vingtaine de secondes : videz la table de `fw` après quatre ou cinq secondes,
  puis laissez chaque commande se terminer seule : curl peut mettre un peu plus d'une minute. `--progress`
  affiche les octets reçus à chaque seconde et signale le moment où le serveur vérifie la nouvelle adresse.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `edge`, ajoutez la directive en première ligne du fichier principal, puis redémarrez nginx :

```
sed -i '1i quic_bpf on;' /etc/nginx/nginx.conf
nginx -t && systemctl restart nginx
```

Sur `client`, lisez la dernière ligne :

```
quic-client migrate --connections 5 https://cdn.quic.tp/
```
"""), level=3)
            + tr(f"""
- ce qui permet au serveur de rattacher à la connexion les paquets venant du nouveau port : {_dd('mig_cid')}
- la trame envoyée par le serveur pour vérifier la nouvelle adresse : {_dd('mig_frame')}
- le téléchargement en HTTP/2 après `conntrack -F` : {_dd('mig_tcp')}
- pourquoi la migration échouait avec {EDGE_WORKERS} workers : {_dd('mig_workers')}
""", en=f"""
- what lets the server attach the packets coming from the new port to the connection: {_dd('mig_cid', 'en')}
- the frame sent by the server to check the new address: {_dd('mig_frame', 'en')}
- the HTTP/2 download after `conntrack -F`: {_dd('mig_tcp', 'en')}
- why migration failed with {EDGE_WORKERS} workers: {_dd('mig_workers', 'en')}
""")
            + hint(tr("""
**Indice 1.**

- Le rattachement à la connexion : le premier paragraphe de la section @@ref:cid@@.
- La trame de vérification : `quic-client migrate` la nomme à chaque connexion ; son échange est décrit
  dans la même section.
- Le téléchargement en HTTP/2 : le nombre d'octets reçus par curl après `conntrack -F`, puis son dernier
  message ; l'explication est dans la puce « Rebinding NAT ».
- Les workers : comptez les lignes de `ss -ulnp | grep nginx` sur `edge`, puis relisez le paragraphe de la
  section @@ref:cid@@ sur ce qui répartit les datagrammes.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Avant correction, `quic-client migrate` donne 0 ou 1 connexion survivante sur 5 : `ss
-ulnp` montre {workers} sockets UDP 443 (une par worker, `reuseport`). Ajouter en tête de
`/etc/nginx/nginx.conf` :

```
quic_bpf on;
```

(ou `worker_processes 1;`) puis `systemctl restart nginx` : 5 sur 5. Pendant le téléchargement depuis
`pc`, `conntrack -F` sur `fw` : curl en HTTP/2 se fige aussitôt, sans erreur (la suite part vers
l'ancien port, que `fw` ne connaît plus : c'est `fw` qui répond à `edge` par un RST) ; une minute plus
tard, curl vérifie sa connexion par un segment, qui sort d'un nouveau port, et le RST de `edge` y met fin :
`curl: (56) Recv failure: Connection reset by peer` (avec `--max-time 10`, on ne voit que le blocage).
`quic-client` affiche `2 PATH_CHALLENGE received` et continue jusqu'au bout (sans `quic_bpf`, le plus
souvent, il se bloque puis expire). Le journal de nginx (`error_log ... info`) montre `quic migrated to path`.

Réponses : {mig_cid} ; {mig_frame} ; {mig_tcp} ; {mig_workers}.

L'évaluation : {migrations} connexions de la sonde vers `edge`, chacune migrée une fois (nouvelle
socket et nouvel identifiant), doivent toutes recevoir la réponse à la requête suivante.
"""), fields, workers=EDGE_WORKERS, migrations=MIGRATIONS)),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("migration"), max_grade=8, grade_part=part, grade=8 * int(migrated >= MIGRATIONS),
            description=tr("{n} connexions vers edge survivent chacune à une migration").format(n=MIGRATIONS))
        self.add_grade_element(
            title=no_tr("q_migration"), max_grade=6, grade_part=part,
            grade=2 * int(_is(q, 'mig_cid')) + int(_is(q, 'mig_frame')) + int(_is(q, 'mig_tcp'))
                  + 2 * int(_is(q, 'mig_workers')),
            description=tr("DCID, PATH_CHALLENGE, échec de TCP, sockets par worker"))

    # -- part 7 -------------------------------------------------------------------------------

    def _part7(self, d, retry_ok, host_key_ok):
        part = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Retry et validation d'adresse"))
        fields = ('retry_why', 'amplification', 'retry_cost', 'second_initial', 'new_token')
        q = self.question_form(
            section=self.section(0),
            title=tr("Valider l'adresse du client avec Retry"),
            hash="e1a46352700377ca",
            description=tr("""
**1.** Depuis `client` : `quic-client get https://cdn.quic.tp/` affiche `Retry received: no`.

**2.** Sur `edge`, dans le bloc `server` de `{conf}`, activez Retry et donnez à nginx une clé fixe
pour ses jetons (@@ref:validation@@) :

```
openssl rand -out {key} 80
chmod 600 {key}
```

puis les directives `quic_retry on;` et `quic_host_key {key};`, `nginx -t` et
`systemctl reload nginx`.

**3.** Depuis `client`, relancez `quic-client get` et capturez l'établissement :

```
tshark -i eth0 -f "udp port 443 and host {edge}" -w /tmp/retry.pcapng     # Ctrl-C après le curl
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type -e quic.token_length -e quic.dcid -e quic.scid
```
""").format(conf=CDN_CONF, key=HOST_KEY, edge=d.ips.edge.ip)
            + hint(tr("""
**Indice 1.** Le Retry, son jeton et la raison d'une clé fixe sont dans la section @@ref:validation@@ ; les deux
directives et leur contexte, dans le tableau de la section @@ref:nginx@@.
"""))
            + hint(tr("""
**Indice 2.**

- Créez la clé avant d'écrire les directives, sinon `nginx -t` répond
  `open() "{key}" failed (2: No such file or directory)`.
- `systemctl reload nginx` ne dit rien quand la configuration est fausse : nginx garde l'ancienne, et
  `quic-client get` continue d'afficher `Retry received: no`. Lancez toujours `nginx -t` avant.
- `openssl rand` crée un fichier que tout le monde peut lire : vérifiez avec `ls -l {key}` que vous avez
  bien fait le `chmod`.
""").format(key=HOST_KEY), level=2)
            + hint(tr("""
**Indice 3.** Sur `edge` :

```
openssl rand -out {key} 80
chmod 600 {key}
```

Dans `{conf}`, sous la ligne `http3 on;` du bloc `server` :

```
    quic_retry on;
    quic_host_key {key};
```

puis `nginx -t && systemctl reload nginx`. Sur `client`, dans un seul terminal :

```
quic-client get https://cdn.quic.tp/
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/retry.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
wait
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type \\
       -e quic.token_length -e quic.dcid -e quic.scid
```
""").format(conf=CDN_CONF, key=HOST_KEY), level=3)
            + tr(f"""
- à quoi sert le Retry ? {_dd('retry_why')}
- avant la validation de l'adresse, le serveur peut envoyer au plus : {_dd('amplification')}
- coût du Retry pour une nouvelle connexion : {_dd('retry_cost')}
- ce que contient le second Initial du client : {_dd('second_initial')}
- à quoi sert la trame NEW_TOKEN ? {_dd('new_token')}
""", en=f"""
- what is the Retry for? {_dd('retry_why', 'en')}
- before the address is validated, the server may send at most: {_dd('amplification', 'en')}
- cost of the Retry for a new connection: {_dd('retry_cost', 'en')}
- what the second Initial of the client holds: {_dd('second_initial', 'en')}
- what is the NEW_TOKEN frame for? {_dd('new_token', 'en')}
""")
            + hint(tr("""
**Indice 1.**

- Le rôle, la limite avant validation, le coût et NEW_TOKEN : la section @@ref:validation@@, dans l'ordre du
  texte.
- Le second Initial : dans votre capture, comparez les lignes de `{client}` qui précèdent la ligne de type 3
  de `edge` avec la première qui la suit : la colonne `quic.token_length`, puis la colonne `quic.dcid`, à
  rapprocher de la dernière colonne de la ligne de type 3.
""").format(client=d.ips.client.ip))
            + instructor(_with_answers(tr("""
**Solution.** Dans `{conf}` (bloc `server`) :

```
quic_retry on;
quic_host_key {key};
```

avec `openssl rand -out {key} 80; chmod 600 {key}`, puis `systemctl reload nginx`. `quic-client get`
affiche `Retry received: yes`. Dans la capture : Initial du client (type 0, jeton de longueur 0), Retry
du serveur (type 3, avec un nouveau SCID), nouvel Initial du client avec un jeton (66 octets avec
curl) et pour DCID le SCID du Retry, puis la poignée de main habituelle.

Réponses : {retry_why} ; {amplification} ; {retry_cost} ; {second_initial} ; {new_token}.

L'évaluation : une connexion de la sonde doit recevoir un Retry et aboutir ; `quic_host_key` doit
désigner un fichier non vide lisible par root seul.
"""), fields, conf=CDN_CONF, key=HOST_KEY)),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("retry"), max_grade=5, grade_part=part, grade=5 * int(retry_ok),
            description=tr("edge répond par un Retry, puis la connexion aboutit"))
        self.add_grade_element(
            title=no_tr("host_key"), max_grade=2, grade_part=part, grade=2 * int(host_key_ok),
            description=tr("quic_host_key : un fichier de clé non vide, lisible par root seul"))
        self.add_grade_element(
            title=no_tr("q_retry"), max_grade=5, grade_part=part, grade=sum(int(_is(q, f)) for f in fields),
            description=tr("rôle du Retry, limite d'amplification, coût, jeton, NEW_TOKEN"))

    # -- part 8 -------------------------------------------------------------------------------

    def _part8(self, d, early_ok, order_ok):
        part = self.add_grade_part(no_tr("part8"), tr("Partie 8 — 0-RTT"))
        fields = ('replay', 'zr_safe', 'code_425', 'zr_need')
        q = self.question_form(
            section=self.section(0),
            title=tr("Envoyer la requête dès le premier paquet"),
            hash="3f518866b1630168",
            description=tr("""
**1.** Depuis `client`, `quic-client resume` ouvre une première connexion (il y reçoit un ticket de
session), puis une seconde où il envoie ses requêtes en 0-RTT (@@ref:zerortt@@) :

```
quic-client resume -i https://cdn.quic.tp/ https://cdn.quic.tp/order
```

**2.** Sur `edge`, dans le bloc `server` de `{conf}` : acceptez le 0-RTT (`ssl_early_data on;`),
ajoutez à chaque réponse l'en-tête `Early-Data` qui vaut `$ssl_early_data`, et faites répondre
**425** à la page `/order` quand la requête est arrivée en 0-RTT (une commande ne doit pas pouvoir
être rejouée). Rechargez nginx et relancez `quic-client resume`.

**3.** Avec `quic-client resume --keylog /tmp/0rtt.keys` et une capture, retrouvez les paquets 0-RTT
(`quic.long.packet_type == 1`) dans tshark.
""").format(conf=CDN_CONF)
            + hint(tr("""
**Indice 1.** Le bloc nginx à la fin de la section @@ref:zerortt@@ contient les trois changements demandés ; la page
`/order` a déjà son bloc `location` dans la configuration de `edge`.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez le **second** bloc de `quic-client resume` : `session resumed: yes; 0-RTT: rejected` veut dire que
  le ticket marche mais que nginx refuse les données précoces.
- Dans `location = /order`, le test se place **avant** `return 200` : après, il n'est jamais atteint, et
  `/order` répond 200 même en 0-RTT. Un `return 425` sans condition ferait échouer aussi la première
  connexion, où la page doit répondre 200.
- Écrivez `add_header` dans le bloc `server`, à côté de celui d'Alt-Svc : dans une `location`, il ne vaut
  que pour elle, et lui fait perdre ceux du `server`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `edge`, dans `{conf}`, sous la ligne `http3 on;` du bloc `server` :

```
    ssl_early_data on;
    add_header Early-Data $ssl_early_data always;
```

et en première ligne du bloc `location = /order` :

```
        if ($ssl_early_data) {{ return 425; }}
```

puis `nginx -t && systemctl reload nginx`. Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/0rtt.pcapng &
sleep 2
quic-client resume -i --keylog /tmp/0rtt.keys https://cdn.quic.tp/ https://cdn.quic.tp/order
wait
tshark -r /tmp/0rtt.pcapng -o tls.keylog_file:/tmp/0rtt.keys -Y 'quic.long.packet_type == 1'
```
""").format(conf=CDN_CONF), level=3)
            + tr(f"""
- risque propre aux données 0-RTT : {_dd('replay')}
- requêtes acceptables en 0-RTT : {_dd('zr_safe')}
- sens de la réponse 425 : {_dd('code_425')}
- condition pour envoyer du 0-RTT : {_dd('zr_need')}
""", en=f"""
- risk specific to 0-RTT data: {_dd('replay', 'en')}
- requests acceptable in 0-RTT: {_dd('zr_safe', 'en')}
- meaning of the 425 response: {_dd('code_425', 'en')}
- condition for sending 0-RTT: {_dd('zr_need', 'en')}
""")
            + hint(tr("""
**Indice 1.** Les quatre réponses sont dans la section @@ref:zerortt@@ : ce que le client doit avoir obtenu auparavant
au premier paragraphe, le risque dans la première puce, les requêtes acceptables et le code 425 dans le
paragraphe qui suit les puces.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Le bloc `server` de `{conf}` après les parties 7 et 8 :

```
{solution}```

Avant : la seconde connexion est reprise (`session resumed: yes`) mais `0-RTT: rejected`, les requêtes
repartent en 1-RTT. Après : `0-RTT: accepted`, `GET / (stream 0, 0-RTT) -> 200` avec `early-data: 1`,
`GET /order (stream 4, 0-RTT) -> 425` ; dans la première connexion `/order` répond 200.

Réponses : {replay} ; {zr_safe} ; {code_425} ; {zr_need}.

L'évaluation : deux connexions de la sonde ; dans la seconde, le 0-RTT doit être accepté, `/` servi
avec `Early-Data: 1` et `/order` refusé par 425, alors que `/order` répond 200 dans la première.
"""), fields, conf=CDN_CONF, solution=cdn_conf(tuned=True))),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("early_data"), max_grade=5, grade_part=part, grade=5 * int(early_ok),
            description=tr("edge accepte le 0-RTT et le signale par Early-Data: 1"))
        self.add_grade_element(
            title=no_tr("order_425"), max_grade=3, grade_part=part, grade=3 * int(order_ok),
            description=tr("/order : 425 en 0-RTT, 200 après la poignée de main"))
        self.add_grade_element(
            title=no_tr("q_0rtt"), max_grade=4, grade_part=part, grade=sum(int(_is(q, f)) for f in fields),
            description=tr("rejeu, requêtes idempotentes, 425 Too Early, ticket de session"))

    # -- bonus --------------------------------------------------------------------------------

    def _bonus(self, d, caddy_ok):
        part = self.add_grade_part(no_tr("bonus"), tr("Bonus — Caddy et négociation de version"))
        fields = ('vn_versions', 'vn_grease')
        q = self.question_form(
            section=self.section(0),
            title=tr("Pour aller plus loin (bonus)"),
            hash="b4d8578aeba21d32",
            description=tr("""
**1. Caddy.** Sur `web`, servez aussi `www.quic.tp` avec Caddy sur le port **{port}** (TCP et UDP),
avec le même certificat et le même site (@@ref:nginx@@). Caddy tourne sous l'utilisateur `caddy` :
copiez le certificat et la clé dans `/etc/caddy/` et donnez-les-lui. Écrivez `/etc/caddy/Caddyfile`,
puis `systemctl enable --now caddy` (ou `systemctl restart caddy`). Depuis `client` :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp:{port}/
curl -sSI https://www.quic.tp:{port}/ | grep -i alt-svc
```

**2. Négociation de version.** Depuis `client` : `quic-client vn www.news.tp`, et capturez l'échange.
""").format(port=CADDY_PORT)
            + hint(tr("""
**Indice 1.** Un `Caddyfile` complet est à la fin de la section @@ref:nginx@@, avec l'utilisateur qui doit lire la clé ;
le paquet Version Negotiation est décrit avec les en-têtes longs dans la section @@ref:packets@@.
"""))
            + hint(tr("""
**Indice 2.**

- `systemctl` dit seulement que le service a échoué : la raison est dans `journalctl -u caddy -n 5`.
- `open /etc/caddy/www.quic.tp.key: permission denied` : la copie appartient à root. `caddy validate` lancé
  par root répond pourtant `Valid configuration`.
- `listen tcp :80: bind: address already in use` : Caddy veut aussi le port 80, que nginx occupe. Il
  manque le bloc global `auto_https off`, ou le site `:80` du fichier d'origine est resté : remplacez tout
  le contenu de `/etc/caddy/Caddyfile`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `web` :

```
cp {cert} {key} /etc/caddy/
chown caddy:caddy /etc/caddy/www.quic.tp.*
```

Tout le contenu de `/etc/caddy/Caddyfile` :

```
{caddyfile}```

puis `systemctl enable caddy && systemctl restart caddy`. Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443" -a duration:6 -w /tmp/vn.pcapng &
sleep 2
quic-client vn www.news.tp
wait
tshark -r /tmp/vn.pcapng
```
""").format(cert=_cert(WWW), key=_key(WWW), caddyfile=caddyfile()), level=3)
            + tr(f"""
- les versions annoncées par `www.news.tp` : {_dd('vn_versions')}
- pourquoi `quic-client vn` envoie-t-il la version `0x1a2a3a4a` ? {_dd('vn_grease')}
""", en=f"""
- the versions announced by `www.news.tp`: {_dd('vn_versions', 'en')}
- why does `quic-client vn` send the version `0x1a2a3a4a`? {_dd('vn_grease', 'en')}
""")
            + hint(tr("""
**Indice 1.** Les versions annoncées sont les lignes qui commencent par `0x` dans la réponse affichée par
`quic-client vn`. Pour la version envoyée, comparez-la à cette liste, regardez la forme de ses huit chiffres
hexadécimaux, et cherchez cette forme dans la section @@ref:packets@@.
"""))
            + instructor(_with_answers(tr("""
**Solution.** Sur `web` :

```
cp {cert} {key} /etc/caddy/ && chown caddy:caddy /etc/caddy/www.quic.tp.*
```

`/etc/caddy/Caddyfile` :

```
{caddyfile}```

puis `systemctl enable caddy && systemctl restart caddy`. Caddy annonce lui-même
`alt-svc: h3=":{port}"; ma=2592000`.

`quic-client vn www.news.tp` reçoit un paquet Version Negotiation qui ne liste que `0x00000001` (nginx
ne parle que QUIC v1) ; les identifiants de connexion y sont renvoyés inversés.

Réponses : {vn_versions} ; {vn_grease}.
"""), fields, cert=_cert(WWW), key=_key(WWW), caddyfile=caddyfile(), port=CADDY_PORT)),
            cheat_answers={"final": {f: _ok(f) for f in fields}},
        )
        self.add_grade_element(
            title=no_tr("caddy_h3"), max_grade=5, grade_part=part, grade=5 * int(caddy_ok), bonus=True,
            description=tr("Caddy sert www.quic.tp en HTTP/3 sur le port {port}").format(port=CADDY_PORT))
        self.add_grade_element(
            title=no_tr("q_version_negotiation"), max_grade=2, grade_part=part, bonus=True,
            grade=sum(int(_is(q, f)) for f in fields),
            description=tr("versions de ref, version réservée"))


# English translations of every tr() text (the course, the questions, the grade elements, the instructor texts)
_TRANSLATIONS = {
    "en": {
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) écrit toute la solution : nginx et Caddy sur
  `web`, l'enregistrement HTTPS sur `ns`, la règle UDP 443 de `fw`, `quic_bpf`, Retry, `quic_host_key`
  et 0-RTT sur `edge`, une capture déchiffrable dans `/shared` (curl vers `ref` depuis `client`), et
  remplit les formulaires.
- L'évaluation : la machine cachée `probe` ({probe}) interroge `web` en HTTP/3 et HTTP/2 (curl), et
  `edge` avec `quic-client` ({migrations} connexions migrées une fois chacune, une connexion avec
  Retry attendu, deux connexions pour le 0-RTT) ; `pc` interroge `ref` à travers `fw` (UDP 443 doit
  passer, UDP {alt} non) ; tshark lit `{pcap}` et `{keylog}` ; `dig` interroge `ns`.
- Les valeurs propres au projet : secret de `ref` « {secret} », `http3_max_concurrent_streams` {streams},
  `keepalive_timeout` {idle} s (`max_idle_timeout` {idle_ms} ms), jeton de la page de `web` `{token}`.
- Une évaluation dure environ 20 s, davantage tant que `edge` ne sait pas migrer (attente de 2 s par
  connexion perdue).
""": """
**For the instructor.** Each question ends with its solution, computed for this project.

- The `final` state (*Apply Configuration* tab) writes the whole solution: nginx and Caddy on
  `web`, the HTTPS record on `ns`, the UDP 443 rule of `fw`, `quic_bpf`, Retry, `quic_host_key` and
  0-RTT on `edge`, a decryptable capture in `/shared` (curl to `ref` from `client`), and fills the
  forms.
- The evaluation: the hidden machine `probe` ({probe}) queries `web` over HTTP/3 and HTTP/2 (curl),
  and `edge` with `quic-client` ({migrations} connections migrated once each, one connection that
  must get a Retry, two connections for 0-RTT); `pc` queries `ref` through `fw` (UDP 443 must pass,
  UDP {alt} must not); tshark reads `{pcap}` and `{keylog}`; `dig` queries `ns`.
- The values of this project: secret of `ref` "{secret}", `http3_max_concurrent_streams` {streams},
  `keepalive_timeout` {idle} s (`max_idle_timeout` {idle_ms} ms), token of the page of `web` `{token}`.
- An evaluation takes about 20 s, longer while `edge` cannot migrate (2 s of waiting per lost
  connection).
""",
        """
**Solution.** `curl -v` en TCP montre `alt-svc: h3=":443"; ma=86400` ; en QUIC, `using HTTP/3` et
`[HTTP/3] [0] OPENED stream` (flux 0). La phrase est « {secret} » ; en HTTP/2, `ref` répond 426.

Dans la capture, le client envoie des datagrammes UDP de 1208 octets (1200 de charge : bourrage
anti-amplification) avec des paquets Initial (en-tête long, type 0) ; le serveur répond par des
Initial et des Handshake (type 2), souvent coalescés dans un même datagramme ; ensuite tout est en
en-tête court. Le ClientHello du premier Initial se lit sans clé : `server_name` = `www.news.tp`,
ALPN `h3` (les clés Initial dérivent du DCID du client et d'un sel public). La requête part après un
aller-retour.

Réponses : {transport} ; {alpn} ; {initial_size} ; {sni} ; {rtt} ; {order}.

L'évaluation cherche dans le journal de `ref` une requête HTTP/3 réussie de `client` vers
`/h3-secret.txt`.
""": """
**Solution.** `curl -v` over TCP shows `alt-svc: h3=":443"; ma=86400`; over QUIC, `using HTTP/3` and
`[HTTP/3] [0] OPENED stream` (stream 0). The sentence is "{secret}"; over HTTP/2, `ref` answers 426.

In the capture, the client sends UDP datagrams of 1208 bytes (1200 of payload: anti-amplification
padding) holding Initial packets (long header, type 0); the server answers with Initial and
Handshake packets (type 2), often coalesced in one datagram; then everything uses the short header.
The ClientHello of the first Initial is readable without any key: `server_name` = `www.news.tp`,
ALPN `h3` (the Initial keys derive from the client's DCID and a public salt). The request leaves
after one round trip.

Answers: {transport}; {alpn}; {initial_size}; {sni}; {rtt}; {order}.

The evaluation looks in the log of `ref` for a successful HTTP/3 request of `client` for
`/h3-secret.txt`.
""",
        """
**Solution.** Le journal des clés contient `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`. Avec lui,
tshark montre les trames HTTP/3 : HEADERS `GET /h3-secret.txt` sur le flux 0 (le premier flux
bidirectionnel du client), la réponse 200, et les flux unidirectionnels : ceux du client 2 (contrôle, type 0x00), 6 (encodeur
QPACK, 0x02), 10 (décodeur QPACK, 0x03), ceux du serveur 3 (contrôle, avec la trame SETTINGS) et 7
(décodeur QPACK).

Paramètres de transport de `ref` : `initial_max_streams_bidi` = **{streams}** (`http3_max_concurrent_streams`),
`max_idle_timeout` = **{idle_ms}** ms (`keepalive_timeout {idle}s`).

L'évaluation relit `{pcap}` sans clé (des paquets QUIC entre `client` et `ref`, dont un Initial),
puis avec `{keylog}` (au moins une requête HTTP/3 déchiffrée).
""": """
**Solution.** The key log holds `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`,
`CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`. With it, tshark shows the HTTP/3 frames:
HEADERS `GET /h3-secret.txt` on stream 0 (the first bidirectional stream of the client), the 200
response, and the unidirectional streams: those of the client 2 (control, type 0x00), 6 (QPACK encoder, 0x02), 10
(QPACK decoder, 0x03), those of the server 3 (control, with the SETTINGS frame) and 7 (QPACK
decoder).

Transport parameters of `ref`: `initial_max_streams_bidi` = **{streams}** (`http3_max_concurrent_streams`),
`max_idle_timeout` = **{idle_ms}** ms (`keepalive_timeout {idle}s`).

The evaluation reads `{pcap}` without key (QUIC packets between `client` and `ref`, an Initial among
them), then with `{keylog}` (at least one decrypted HTTP/3 request).
""",
        """
**Solution.** `{conf}` :

```
{solution}```

puis `nginx -t && systemctl enable --now nginx`. `ss -ulnp` montre une socket UDP 443 par worker
(`reuseport`). curl répond `3` en `--http3-only` ; en HTTP/2 la réponse porte
`alt-svc: h3=":443"; ma=86400` ; avec `--alt-svc`, la première requête est en HTTP/2 et la seconde en
HTTP/3.

Réponses : {keep_tcp} ; {ma} ; {tls_version}.
""": """
**Solution.** `{conf}`:

```
{solution}```

then `nginx -t && systemctl enable --now nginx`. `ss -ulnp` shows one UDP 443 socket per worker
(`reuseport`). curl answers `3` with `--http3-only`; over HTTP/2 the response carries
`alt-svc: h3=":443"; ma=86400`; with `--alt-svc`, the first request is HTTP/2 and the second HTTP/3.

Answers: {keep_tcp}; {ma}; {tls_version}.
""",
        """
**Solution.** Dans `{zone}`, augmenter le numéro de série et ajouter :

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

puis `named-checkzone quic.tp {zone} && rndc reload quic.tp`. `dig www.quic.tp HTTPS` répond
`1 . alpn="h3,h2"`. Dans `news.tp`, `news.tp. IN HTTPS 0 www.news.tp.` est un alias, `www.news.tp. IN
HTTPS 1 . alpn="h3,h2" port=443` décrit le service.

Réponses : {alias} ; {https_gain} ; 65.

L'évaluation interroge `ns` (réponse faisant autorité, priorité au moins 1, `h3` dans `alpn`).
""": """
**Solution.** In `{zone}`, increase the serial number and add:

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

then `named-checkzone quic.tp {zone} && rndc reload quic.tp`. `dig www.quic.tp HTTPS` answers
`1 . alpn="h3,h2"`. In `news.tp`, `news.tp. IN HTTPS 0 www.news.tp.` is an alias, `www.news.tp. IN
HTTPS 1 . alpn="h3,h2" port=443` describes the service.

Answers: {alias}; {https_gain}; 65.

The evaluation queries `ns` (authoritative answer, priority at least 1, `h3` in `alpn`).
""",
        """
**Solution.** Avant la règle, `curl --http3` se replie sur HTTP/2 (TCP) et `--http3-only` échoue au
bout du délai ; `conntrack -L` ne montre que la connexion TCP du repli : les datagrammes UDP jetés par
la chaîne `forward` n'y entrent pas (une entrée n'est confirmée que si le paquet sort du pare-feu).
Le fichier `{conf}` corrigé :

```
{solution}```

puis `nft -f {conf}`. `curl --http3-only` répond `3` ; l'UDP {alt} reste bloqué ; `conntrack -L -p udp`
montre l'entrée UDP vers le port 443 (`[ASSURED]` une fois le trafic établi dans les deux sens) et son
délai d'expiration.

Réponses : {fallback} ; {fw_sees} ; {ct_track} ; {reject}.

L'évaluation, depuis `pc` : HTTP/3 vers `ref:443` ; puis, seulement si cela marche, l'UDP {alt} doit
rester bloqué et HTTP/2 doit toujours passer ; la règle doit être dans `{conf}`.
""": """
**Solution.** Before the rule, `curl --http3` falls back to HTTP/2 (TCP) and `--http3-only` fails
after its timeout; `conntrack -L` shows only the TCP connection of the fallback: the UDP datagrams
dropped by the `forward` chain never get an entry (an entry is confirmed only when its packet leaves
the firewall). The corrected `{conf}`:

```
{solution}```

then `nft -f {conf}`. `curl --http3-only` answers `3`; UDP {alt} stays blocked; `conntrack -L -p udp`
shows the UDP entry to port 443 (`[ASSURED]` once the traffic flows both ways) and its expiry delay.

Answers: {fallback}; {fw_sees}; {ct_track}; {reject}.

The evaluation, from `pc`: HTTP/3 to `ref:443`; then, only when that works, UDP {alt} must stay
blocked and HTTP/2 must still pass; the rule must be in `{conf}`.
""",
        """
**Solution.** Avant correction, `quic-client migrate` donne 0 ou 1 connexion survivante sur 5 : `ss
-ulnp` montre {workers} sockets UDP 443 (une par worker, `reuseport`). Ajouter en tête de
`/etc/nginx/nginx.conf` :

```
quic_bpf on;
```

(ou `worker_processes 1;`) puis `systemctl restart nginx` : 5 sur 5. Pendant le téléchargement depuis
`pc`, `conntrack -F` sur `fw` : curl en HTTP/2 se fige aussitôt, sans erreur (la suite part vers
l'ancien port, que `fw` ne connaît plus : c'est `fw` qui répond à `edge` par un RST) ; une minute plus
tard, curl vérifie sa connexion par un segment, qui sort d'un nouveau port, et le RST de `edge` y met fin :
`curl: (56) Recv failure: Connection reset by peer` (avec `--max-time 10`, on ne voit que le blocage).
`quic-client` affiche `2 PATH_CHALLENGE received` et continue jusqu'au bout (sans `quic_bpf`, le plus
souvent, il se bloque puis expire). Le journal de nginx (`error_log ... info`) montre `quic migrated to path`.

Réponses : {mig_cid} ; {mig_frame} ; {mig_tcp} ; {mig_workers}.

L'évaluation : {migrations} connexions de la sonde vers `edge`, chacune migrée une fois (nouvelle
socket et nouvel identifiant), doivent toutes recevoir la réponse à la requête suivante.
""": """
**Solution.** Before the fix, `quic-client migrate` gives 0 or 1 surviving connection out of 5: `ss
-ulnp` shows {workers} UDP 443 sockets (one per worker, `reuseport`). Add at the top of
`/etc/nginx/nginx.conf`:

```
quic_bpf on;
```

(or `worker_processes 1;`) then `systemctl restart nginx`: 5 out of 5. During the download from `pc`,
`conntrack -F` on `fw`: curl over HTTP/2 freezes at once, without an error (what follows goes to the old
port, which `fw` no longer knows: it is `fw` that answers `edge` with an RST); one minute later, curl
checks its connection with a segment, which leaves from a new port, and the RST of `edge` ends it:
`curl: (56) Recv failure: Connection reset by peer` (with `--max-time 10`, only the freeze is seen).
`quic-client` prints `2 PATH_CHALLENGE received` and goes on to the end (without `quic_bpf`, it usually
stalls then times out). The nginx log (`error_log ... info`) shows `quic migrated to path`.

Answers: {mig_cid}; {mig_frame}; {mig_tcp}; {mig_workers}.

The evaluation: {migrations} connections of the probe to `edge`, each migrated once (new socket and
new connection ID), must all get the answer to their next request.
""",
        """
**Solution.** Dans `{conf}` (bloc `server`) :

```
quic_retry on;
quic_host_key {key};
```

avec `openssl rand -out {key} 80; chmod 600 {key}`, puis `systemctl reload nginx`. `quic-client get`
affiche `Retry received: yes`. Dans la capture : Initial du client (type 0, jeton de longueur 0), Retry
du serveur (type 3, avec un nouveau SCID), nouvel Initial du client avec un jeton (66 octets avec
curl) et pour DCID le SCID du Retry, puis la poignée de main habituelle.

Réponses : {retry_why} ; {amplification} ; {retry_cost} ; {second_initial} ; {new_token}.

L'évaluation : une connexion de la sonde doit recevoir un Retry et aboutir ; `quic_host_key` doit
désigner un fichier non vide lisible par root seul.
""": """
**Solution.** In `{conf}` (`server` block):

```
quic_retry on;
quic_host_key {key};
```

with `openssl rand -out {key} 80; chmod 600 {key}`, then `systemctl reload nginx`. `quic-client get`
prints `Retry received: yes`. In the capture: Initial of the client (type 0, token length 0), Retry of
the server (type 3, with a new SCID), new Initial of the client with a token (66 bytes with curl)
and the SCID of the Retry as DCID, then the usual handshake.

Answers: {retry_why}; {amplification}; {retry_cost}; {second_initial}; {new_token}.

The evaluation: a connection of the probe must get a Retry and succeed; `quic_host_key` must name a
non-empty file readable by root only.
""",
        """
**Solution.** Le bloc `server` de `{conf}` après les parties 7 et 8 :

```
{solution}```

Avant : la seconde connexion est reprise (`session resumed: yes`) mais `0-RTT: rejected`, les requêtes
repartent en 1-RTT. Après : `0-RTT: accepted`, `GET / (stream 0, 0-RTT) -> 200` avec `early-data: 1`,
`GET /order (stream 4, 0-RTT) -> 425` ; dans la première connexion `/order` répond 200.

Réponses : {replay} ; {zr_safe} ; {code_425} ; {zr_need}.

L'évaluation : deux connexions de la sonde ; dans la seconde, le 0-RTT doit être accepté, `/` servi
avec `Early-Data: 1` et `/order` refusé par 425, alors que `/order` répond 200 dans la première.
""": """
**Solution.** The `server` block of `{conf}` after parts 7 and 8:

```
{solution}```

Before: the second connection is resumed (`session resumed: yes`) but `0-RTT: rejected`, the requests
are sent again in 1-RTT. After: `0-RTT: accepted`, `GET / (stream 0, 0-RTT) -> 200` with
`early-data: 1`, `GET /order (stream 4, 0-RTT) -> 425`; in the first connection `/order` answers 200.

Answers: {replay}; {zr_safe}; {code_425}; {zr_need}.

The evaluation: two connections of the probe; in the second one, 0-RTT must be accepted, `/` served
with `Early-Data: 1` and `/order` refused with 425, while `/order` answers 200 in the first one.
""",
        """
**Solution.** Sur `web` :

```
cp {cert} {key} /etc/caddy/ && chown caddy:caddy /etc/caddy/www.quic.tp.*
```

`/etc/caddy/Caddyfile` :

```
{caddyfile}```

puis `systemctl enable caddy && systemctl restart caddy`. Caddy annonce lui-même
`alt-svc: h3=":{port}"; ma=2592000`.

`quic-client vn www.news.tp` reçoit un paquet Version Negotiation qui ne liste que `0x00000001` (nginx
ne parle que QUIC v1) ; les identifiants de connexion y sont renvoyés inversés.

Réponses : {vn_versions} ; {vn_grease}.
""": """
**Solution.** On `web`:

```
cp {cert} {key} /etc/caddy/ && chown caddy:caddy /etc/caddy/www.quic.tp.*
```

`/etc/caddy/Caddyfile`:

```
{caddyfile}```

then `systemctl enable caddy && systemctl restart caddy`. Caddy announces
`alt-svc: h3=":{port}"; ma=2592000` by itself.

`quic-client vn www.news.tp` gets a Version Negotiation packet listing `0x00000001` only (nginx speaks
QUIC v1 only); the connection IDs are sent back swapped.

Answers: {vn_versions}; {vn_grease}.
""",
        "QUIC et HTTP/3 : poignée de main, chiffrement, migration, 0-RTT": "QUIC and HTTP/3: handshake, encryption, migration, 0-RTT",
        """**Sommaire**
""": """**Contents**
""",
        "Pourquoi QUIC ?": "Why QUIC?",
        """

Le Web a longtemps reposé sur **TCP + TLS** : TCP fournit un flux d'octets fiable et ordonné, TLS le
chiffre et authentifie le serveur. Cet empilement a trois défauts que QUIC corrige.

- **La latence d'établissement.** Il faut une poignée de main TCP (1 aller-retour, *RTT*), puis une
  poignée de main TLS (1 RTT en TLS 1.3, 2 en TLS 1.2) avant d'envoyer la première requête :
  2 à 3 RTT, soit plusieurs centaines de millisecondes sur un lien lointain ou mobile.
- **Le blocage en tête de ligne** (*head-of-line blocking*). HTTP/2 multiplexe des dizaines de
  requêtes dans **une** connexion TCP ; un seul segment perdu bloque la livraison de tout ce qui
  suit, toutes requêtes confondues, jusqu'à sa retransmission.
- **L'ossification.** TCP est dans le noyau des systèmes et ses en-têtes sont lus — et parfois
  modifiés — par des milliers d'équipements intermédiaires (pare-feu, NAT, accélérateurs) : toute
  évolution du protocole (nouvelle option, nouveau comportement) se heurte à des équipements qui la
  cassent. Faire évoluer TCP prend une décennie.

**QUIC** (initialement *Quick UDP Internet Connections*, aujourd'hui un nom propre) est né chez
Google en 2012 (« gQUIC »), puis a été normalisé par l'IETF de 2016 à 2021 sous une forme assez
différente. C'est un protocole de transport **fiable, multiplexé et chiffré**, construit au-dessus
d'**UDP** et implémenté **en espace utilisateur** (dans les navigateurs, les serveurs, les
bibliothèques) : il évolue au rythme des applications, et presque tout son en-tête est chiffré, ce
qui empêche les équipements intermédiaires de s'y attacher. HTTP/3 est la correspondance de HTTP sur
QUIC ; en 2026 il porte une part importante du trafic Web (Google, Meta, Cloudflare, Akamai...).
""": """

The Web long relied on **TCP + TLS**: TCP provides a reliable, ordered byte stream, TLS encrypts it
and authenticates the server. This stack has three flaws that QUIC fixes.

- **Connection set-up latency.** A TCP handshake (1 round trip, *RTT*) is needed, then a TLS
  handshake (1 RTT with TLS 1.3, 2 with TLS 1.2) before the first request can be sent: 2 to 3 RTT,
  that is several hundred milliseconds over a distant or mobile link.
- **Head-of-line blocking.** HTTP/2 multiplexes dozens of requests in **one** TCP connection; a
  single lost segment blocks the delivery of everything that follows, all requests together, until
  it is retransmitted.
- **Ossification.** TCP lives in the kernel of the operating systems and its headers are read — and
  sometimes changed — by thousands of middleboxes (firewalls, NATs, accelerators): any change to the
  protocol (a new option, a new behaviour) runs into equipment that breaks it. Evolving TCP takes a
  decade.

**QUIC** (originally *Quick UDP Internet Connections*, now a proper name) was born at Google in 2012
("gQUIC"), then standardised by the IETF from 2016 to 2021 in a rather different form. It is a
**reliable, multiplexed and encrypted** transport protocol, built on top of **UDP** and implemented
**in user space** (in browsers, servers, libraries): it evolves at the pace of the applications, and
almost all of its header is encrypted, which prevents middleboxes from depending on it. HTTP/3 is
the mapping of HTTP onto QUIC; in 2026 it carries a large share of Web traffic (Google, Meta,
Cloudflare, Akamai...).
""",
        "QUIC dans la pile réseau": "QUIC in the network stack",
        """

```
   HTTP/1.1, HTTP/2           HTTP/3 (RFC 9114) + QPACK (RFC 9204)
   TLS 1.2 / 1.3              QUIC (RFC 9000) avec TLS 1.3 intégré (RFC 9001)
   TCP                        UDP
   IP                         IP
```

QUIC reprend ce que faisaient TCP (fiabilité, contrôle de flux, contrôle de congestion), TLS
(chiffrement, authentification) et une partie de HTTP/2 (multiplexage de flux). Les principaux
documents :

| RFC | contenu |
|-----|---------|
| 8999 | propriétés de QUIC indépendantes de la version (ce qui restera vrai dans toutes les versions) |
| 9000 | le transport : paquets, trames, flux, identifiants de connexion, migration |
| 9001 | l'utilisation de TLS 1.3 pour protéger QUIC |
| 9002 | détection des pertes et contrôle de congestion |
| 9114 | HTTP/3 ; 9204 : QPACK, la compression des en-têtes |
| 9369 | QUIC version 2 (identique à la v1 aux constantes près, pour éviter l'ossification) |
| 9221 | datagrammes non fiables ; 9297 / 9298 : datagrammes HTTP et `CONNECT-UDP` (MASQUE) |
| 9250 | DNS sur QUIC (DoQ) ; 9460 : enregistrements DNS SVCB / HTTPS ; 7838 : `Alt-Svc` |
| 9312 | ce que les opérateurs réseau peuvent encore observer et gérer |

Le port d'usage est **UDP 443** (le même numéro que HTTPS sur TCP). QUIC ne se limite pas au Web :
DNS sur QUIC, SMB sur QUIC, tunnels MASQUE, WebTransport (@@ref:beyond@@).
""": """

```
   HTTP/1.1, HTTP/2           HTTP/3 (RFC 9114) + QPACK (RFC 9204)
   TLS 1.2 / 1.3              QUIC (RFC 9000) with TLS 1.3 built in (RFC 9001)
   TCP                        UDP
   IP                         IP
```

QUIC takes over what TCP did (reliability, flow control, congestion control), what TLS did
(encryption, authentication) and part of HTTP/2 (stream multiplexing). The main documents:

| RFC | content |
|-----|---------|
| 8999 | version-independent properties of QUIC (what will remain true in every version) |
| 9000 | the transport: packets, frames, streams, connection IDs, migration |
| 9001 | using TLS 1.3 to protect QUIC |
| 9002 | loss detection and congestion control |
| 9114 | HTTP/3; 9204: QPACK, header compression |
| 9369 | QUIC version 2 (identical to v1 except for constants, to avoid ossification) |
| 9221 | unreliable datagrams; 9297 / 9298: HTTP datagrams and `CONNECT-UDP` (MASQUE) |
| 9250 | DNS over QUIC (DoQ); 9460: SVCB / HTTPS DNS records; 7838: `Alt-Svc` |
| 9312 | what network operators can still observe and manage |

The usual port is **UDP 443** (the same number as HTTPS over TCP). QUIC is not limited to the Web:
DNS over QUIC, SMB over QUIC, MASQUE tunnels, WebTransport (@@ref:beyond@@).
""",
        "Paquets, en-têtes et trames": "Packets, headers and frames",
        """

Un **datagramme UDP** contient un ou plusieurs **paquets QUIC** (on dit qu'ils sont *coalescés*), et
chaque paquet contient une suite de **trames**.

### @@sec@@ Deux formes d'en-tête

- **En-tête long** (premier bit à 1), pendant l'établissement : version (32 bits), longueur et
  valeur de l'identifiant de connexion de destination (**DCID**), puis de source (**SCID**). Types
  de paquets longs (QUIC v1) : **Initial** (0), **0-RTT** (1), **Handshake** (2), **Retry** (3). Un
  paquet **Version Negotiation** a le champ version à 0 : le serveur y donne la liste de ses versions, en
  réponse à une version qu'il ne prend pas en charge. Celles de la forme `0x?a?a?a?a` (`?` : un chiffre
  hexadécimal quelconque) sont réservées (RFC 9000, section 15) : aucun serveur ne les accepte, et un
  client en propose une pour provoquer cette réponse.
- **En-tête court** (premier bit à 0), une fois la connexion établie (paquets dits **1-RTT**) :
  seulement quelques bits (dont le *spin bit* et le *key phase*), le DCID (sans longueur : chaque
  extrémité connaît la longueur de ses propres identifiants) et le numéro de paquet.

Le **numéro de paquet** et les bits de poids faible du premier octet sont masqués par une
**protection d'en-tête** : un observateur ne voit ni les numéros de paquet ni les acquittements.

### @@sec@@ Espaces de numérotation

Il y a trois espaces de numéros de paquet indépendants : Initial, Handshake et données
applicatives (0-RTT et 1-RTT). Chacun a ses propres clés et ses propres acquittements. Un numéro de
paquet n'est **jamais réutilisé** : une donnée retransmise part dans un nouveau paquet, avec un
nouveau numéro, ce qui supprime l'ambiguïté de TCP (« l'acquittement reçu concerne-t-il l'original
ou la retransmission ? »).

### @@sec@@ Les trames

| type | trame | rôle |
|------|-------|------|
| 0x00 / 0x01 | PADDING / PING | bourrage / provoquer un acquittement (maintien en vie) |
| 0x02, 0x03 | ACK | acquittements par plages, avec le délai d'acquittement |
| 0x06 | CRYPTO | les messages de la poignée de main TLS |
| 0x07 | NEW_TOKEN | un jeton pour une future connexion (@@ref:validation@@) |
| 0x08 à 0x0f | STREAM | des données d'un flux (bits : décalage, longueur, fin du flux) |
| 0x04 / 0x05 | RESET_STREAM / STOP_SENDING | abandon d'un flux |
| 0x10 à 0x17 | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, *_BLOCKED | contrôle de flux |
| 0x18 / 0x19 | NEW_CONNECTION_ID / RETIRE_CONNECTION_ID | gestion des identifiants (@@ref:cid@@) |
| 0x1a / 0x1b | PATH_CHALLENGE / PATH_RESPONSE | validation d'un chemin |
| 0x1c, 0x1d | CONNECTION_CLOSE | fermeture (erreur de transport ou d'application) |
| 0x1e | HANDSHAKE_DONE | le serveur confirme la fin de la poignée de main |
""": """

A **UDP datagram** holds one or more **QUIC packets** (they are said to be *coalesced*), and each
packet holds a sequence of **frames**.

### @@sec@@ Two header forms

- **Long header** (first bit set to 1), during connection set-up: version (32 bits), length and
  value of the destination connection ID (**DCID**), then of the source one (**SCID**). Long packet
  types (QUIC v1): **Initial** (0), **0-RTT** (1), **Handshake** (2), **Retry** (3). A **Version
  Negotiation** packet has its version field set to 0: the server lists its versions in it, in answer to
  a version it does not support. Those of the form `0x?a?a?a?a` (`?`: any hexadecimal digit) are
  reserved (RFC 9000, section 15): no server accepts them, and a client offers one to trigger this
  answer.
- **Short header** (first bit set to 0), once the connection is established (so-called **1-RTT**
  packets): only a few bits (among them the *spin bit* and the *key phase*), the DCID (without a
  length: each end knows the length of its own IDs) and the packet number.

The **packet number** and the low-order bits of the first byte are masked by a **header
protection**: an observer sees neither the packet numbers nor the acknowledgements.

### @@sec@@ Number spaces

There are three independent packet number spaces: Initial, Handshake and application data (0-RTT
and 1-RTT). Each has its own keys and its own acknowledgements. A packet number is **never
reused**: retransmitted data leaves in a new packet, with a new number, which removes the ambiguity
of TCP ("does the acknowledgement received concern the original or the retransmission?").

### @@sec@@ Frames

| type | frame | role |
|------|-------|------|
| 0x00 / 0x01 | PADDING / PING | padding / trigger an acknowledgement (keep-alive) |
| 0x02, 0x03 | ACK | acknowledgements by ranges, with the acknowledgement delay |
| 0x06 | CRYPTO | the messages of the TLS handshake |
| 0x07 | NEW_TOKEN | a token for a future connection (@@ref:validation@@) |
| 0x08 to 0x0f | STREAM | data of a stream (bits: offset, length, end of stream) |
| 0x04 / 0x05 | RESET_STREAM / STOP_SENDING | abandoning a stream |
| 0x10 to 0x17 | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, *_BLOCKED | flow control |
| 0x18 / 0x19 | NEW_CONNECTION_ID / RETIRE_CONNECTION_ID | management of the IDs (@@ref:cid@@) |
| 0x1a / 0x1b | PATH_CHALLENGE / PATH_RESPONSE | validation of a path |
| 0x1c, 0x1d | CONNECTION_CLOSE | closing (transport or application error) |
| 0x1e | HANDSHAKE_DONE | the server confirms the end of the handshake |
""",
        "La poignée de main : TLS 1.3 dans QUIC": "The handshake: TLS 1.3 inside QUIC",
        """

QUIC n'utilise pas les enregistrements TLS : il transporte les **messages de la poignée de main
TLS 1.3** dans des trames CRYPTO et en dérive ses propres clés de paquets. Seul **TLS 1.3** est
possible. L'**ALPN** (négociation du protocole applicatif) est obligatoire : `h3` pour HTTP/3.

```
client                                               serveur
Initial [CRYPTO: ClientHello + paramètres de transport]   ------>   (datagramme d'au moins 1200 octets)
          <------   Initial [CRYPTO: ServerHello, ACK]
                    Handshake [CRYPTO: EncryptedExtensions, Certificate,
                               CertificateVerify, Finished]
                    1-RTT [données éventuelles du serveur]
Handshake [CRYPTO: Finished, ACK]
1-RTT [STREAM 0 : la requête HTTP/3]       ------>
          <------   1-RTT [HANDSHAKE_DONE, STREAM 0 : la réponse]
```

La requête part donc après **un seul aller-retour**, contre deux avec TCP + TLS 1.3.

Les **clés des paquets Initial** dérivent du DCID choisi par le client et d'un sel publié dans la
RFC : elles protègent contre les modifications accidentelles, **pas** contre un observateur, qui
peut les recalculer. Wireshark déchiffre donc les paquets Initial sans aucune clé et y lit le
ClientHello : **nom du serveur (SNI)**, ALPN, paramètres de transport du client (seule l'extension
ECH, *Encrypted Client Hello*, masquerait le SNI). Les paquets Handshake et 1-RTT sont protégés par
des clés issues de l'échange Diffie-Hellman de TLS : il faut les secrets de TLS pour les lire
(@@ref:decrypt@@).

Les **paramètres de transport** (une extension TLS) fixent les limites de chaque extrémité :
`initial_max_data`, `initial_max_stream_data_*`, `initial_max_streams_bidi` / `_uni` (nombre de
flux que le pair peut ouvrir), `max_idle_timeout` (fermeture après inactivité, en millisecondes),
`max_udp_payload_size`, `active_connection_id_limit`, `disable_active_migration`,
`stateless_reset_token`... Ceux du serveur voyagent dans l'**EncryptedExtensions**, donc chiffrés.
""": """

QUIC does not use TLS records: it carries the **messages of the TLS 1.3 handshake** in CRYPTO frames
and derives its own packet keys from them. Only **TLS 1.3** is possible. **ALPN** (application
protocol negotiation) is mandatory: `h3` for HTTP/3.

```
client                                               server
Initial [CRYPTO: ClientHello + transport parameters]   ------>   (datagram of at least 1200 bytes)
          <------   Initial [CRYPTO: ServerHello, ACK]
                    Handshake [CRYPTO: EncryptedExtensions, Certificate,
                               CertificateVerify, Finished]
                    1-RTT [possible data from the server]
Handshake [CRYPTO: Finished, ACK]
1-RTT [STREAM 0: the HTTP/3 request]       ------>
          <------   1-RTT [HANDSHAKE_DONE, STREAM 0: the response]
```

The request therefore leaves after **a single round trip**, against two with TCP + TLS 1.3.

The **keys of the Initial packets** are derived from the DCID chosen by the client and from a salt
published in the RFC: they protect against accidental changes, **not** against an observer, who can
compute them again. Wireshark therefore decrypts the Initial packets without any key and reads the
ClientHello in them: **server name (SNI)**, ALPN, transport parameters of the client (only the ECH
extension, *Encrypted Client Hello*, would hide the SNI). The Handshake and 1-RTT packets are
protected by keys derived from the Diffie-Hellman exchange of TLS: the TLS secrets are needed to
read them (@@ref:decrypt@@).

The **transport parameters** (a TLS extension) set the limits of each end: `initial_max_data`,
`initial_max_stream_data_*`, `initial_max_streams_bidi` / `_uni` (number of streams the peer may
open), `max_idle_timeout` (closing after inactivity, in milliseconds), `max_udp_payload_size`,
`active_connection_id_limit`, `disable_active_migration`, `stateless_reset_token`... Those of the
server travel in the **EncryptedExtensions**, hence encrypted.
""",
        "Flux, contrôle de flux et HTTP/3": "Streams, flow control and HTTP/3",
        """

Une connexion QUIC porte des **flux** (*streams*) indépendants, bidirectionnels ou
unidirectionnels, ouverts par l'une ou l'autre extrémité sans échange préalable. Les deux bits de
poids faible de l'identifiant de flux disent qui l'a ouvert et dans quel sens :

| identifiants | flux |
|--------------|------|
| 0, 4, 8... | bidirectionnels ouverts par le client |
| 1, 5, 9... | bidirectionnels ouverts par le serveur |
| 2, 6, 10... | unidirectionnels ouverts par le client |
| 3, 7, 11... | unidirectionnels ouverts par le serveur |

Une perte ne retarde **que le flux** dont les données ont été perdues : les autres continuent d'être
livrés. C'est la fin du blocage en tête de ligne entre requêtes.

Le **contrôle de flux** limite ce que l'émetteur peut envoyer, par flux (MAX_STREAM_DATA) et pour
toute la connexion (MAX_DATA), et le nombre de flux ouverts (MAX_STREAMS).

**HTTP/3** place chaque requête et sa réponse sur un flux bidirectionnel ouvert par le client, sous
forme de trames HTTP/3 (HEADERS, DATA). Chaque extrémité ouvre aussi des flux unidirectionnels,
dont le premier octet donne le type : le flux de **contrôle** (type 0x00, obligatoire : trames
SETTINGS, GOAWAY) et, selon ses besoins, les flux de l'**encodeur** (0x02) et du **décodeur** (0x03)
**QPACK**, qui maintiennent la table dynamique de compression des en-têtes (QPACK remplace HPACK de
HTTP/2 parce que les flux QUIC n'arrivent pas dans l'ordre). curl ouvre les trois ; nginx, qui
n'insère rien dans la table dynamique, n'ouvre que le contrôle et le décodeur. Les pseudo-en-têtes
`:method`, `:scheme`, `:authority`, `:path`, `:status` sont ceux de HTTP/2.
""": """

A QUIC connection carries independent **streams**, bidirectional or unidirectional, opened by
either end without any prior exchange. The two low-order bits of the stream ID say who opened it and
in which direction:

| IDs | streams |
|-----|---------|
| 0, 4, 8... | bidirectional, opened by the client |
| 1, 5, 9... | bidirectional, opened by the server |
| 2, 6, 10... | unidirectional, opened by the client |
| 3, 7, 11... | unidirectional, opened by the server |

A loss **only delays the stream** whose data was lost: the others keep being delivered. That is the
end of head-of-line blocking between requests.

**Flow control** limits what the sender may send, per stream (MAX_STREAM_DATA) and for the whole
connection (MAX_DATA), and the number of open streams (MAX_STREAMS).

**HTTP/3** puts each request and its response on a bidirectional stream opened by the client, as
HTTP/3 frames (HEADERS, DATA). Each end also opens unidirectional streams, whose first byte gives
the type: the **control** stream (type 0x00, mandatory: SETTINGS, GOAWAY frames) and, as needed, the
streams of the **QPACK encoder** (0x02) and **decoder** (0x03), which maintain the dynamic header
compression table (QPACK replaces the HPACK of HTTP/2 because QUIC streams do not arrive in order).
curl opens all three; nginx, which inserts nothing in the dynamic table, only opens the control and
decoder streams. The pseudo-headers `:method`, `:scheme`, `:authority`, `:path`, `:status` are those
of HTTP/2.
""",
        "Pertes et congestion": "Losses and congestion",
        """

Le destinataire acquitte par **plages** de numéros de paquets (jusqu'à des centaines de trous
décrits dans une trame ACK), en indiquant le délai écoulé avant l'acquittement : l'émetteur mesure
le RTT sans erreur. Un paquet est déclaré perdu quand des paquets plus récents ont été acquittés
(seuil de 3 paquets ou délai de 9/8 RTT) ; si plus rien n'est acquitté, la **PTO** (*probe
timeout*) envoie un paquet de sonde. Les trames perdues sont renvoyées dans de nouveaux paquets
(sauf ce qui est devenu inutile, un flux abandonné par exemple).

Le contrôle de congestion est celui de TCP : la RFC 9002 décrit NewReno ; les implémentations
utilisent souvent CUBIC ou BBR, choisis par l'application et non par le noyau. ECN est pris en
charge. Côté serveur, des optimisations comme **GSO** (envoyer plusieurs datagrammes en un appel
système, `quic_gso on` dans nginx) comptent beaucoup : en espace utilisateur, QUIC coûte plus de
processeur que TCP par octet transmis.
""": """

The receiver acknowledges by **ranges** of packet numbers (up to hundreds of gaps described in one
ACK frame), stating the delay before the acknowledgement: the sender measures the RTT without error.
A packet is declared lost when more recent packets have been acknowledged (threshold of 3 packets
or a delay of 9/8 RTT); if nothing more is acknowledged, the **PTO** (*probe timeout*) sends a probe
packet. Lost frames are sent again in new packets (except what has become useless, an abandoned
stream for example).

Congestion control is that of TCP: RFC 9002 describes NewReno; the implementations often use CUBIC
or BBR, chosen by the application and not by the kernel. ECN is supported. On the server side,
optimisations such as **GSO** (sending several datagrams in one system call, `quic_gso on` in nginx)
matter a lot: in user space, QUIC costs more CPU than TCP per byte transmitted.
""",
        "Validation d'adresse : anti-amplification et Retry": "Address validation: anti-amplification and Retry",
        """

UDP ne vérifie pas l'adresse source : un attaquant peut envoyer un Initial avec l'adresse d'une
victime, et si le serveur répondait par plusieurs kilo-octets (certificats !), il servirait
d'**amplificateur**. Deux mécanismes l'empêchent :

- le client doit **bourrer** ses datagrammes Initial à **au moins 1200 octets** (c'est aussi la
  taille minimale que tout chemin doit transporter) ;
- tant que l'adresse du client n'est pas **validée** (en recevant un paquet Handshake qu'il n'a pu
  écrire qu'en ayant reçu la réponse), le serveur n'envoie **pas plus de 3 fois** les octets reçus.

Un serveur peut exiger une validation explicite avant tout calcul coûteux : il répond au premier
Initial par un paquet **Retry** contenant un **jeton** (chiffré par le serveur : adresse du client,
date, DCID d'origine) et un nouvel identifiant de source. Le client recommence son Initial en y
mettant le jeton, avec pour DCID l'identifiant donné par le Retry ; le serveur vérifie le jeton sans
garder aucun état entre les deux. Coût : **un aller-retour de plus**. En fin de connexion, le
serveur peut donner par une trame **NEW_TOKEN** un jeton pour la **prochaine** connexion, qui
évitera le Retry. Le paquet Retry porte une étiquette d'intégrité (calculée avec une clé publiée)
que le client vérifie.

Avec plusieurs processus ou plusieurs serveurs derrière une même adresse, tous doivent déchiffrer
les jetons des autres : nginx les chiffre avec la clé de **`quic_host_key`** (une clé aléatoire par
défaut, refaite à chaque rechargement, qui rend invalides les jetons déjà donnés), qui sert aussi aux
*stateless resets* (@@ref:cid@@).
""": """

UDP does not check the source address: an attacker can send an Initial with the address of a victim,
and if the server answered with several kilobytes (certificates!), it would act as an
**amplifier**. Two mechanisms prevent it:

- the client must **pad** its Initial datagrams to **at least 1200 bytes** (this is also the minimum
  size every path must carry);
- as long as the client's address is not **validated** (by receiving a Handshake packet it could
  only have written after receiving the reply), the server sends **no more than 3 times** the bytes
  received.

A server can require an explicit validation before any costly computation: it answers the first
Initial with a **Retry** packet holding a **token** (encrypted by the server: client address, date,
original DCID) and a new source ID. The client starts its Initial again with the token in it, and
with the ID given by the Retry as its DCID; the server checks the token without keeping any state
between the two. Cost: **one more round trip**. At the end of a connection, the server can give, in
a **NEW_TOKEN** frame, a token for the **next** connection, which will avoid the Retry. The Retry
packet carries an integrity tag (computed with a published key) that the client checks.

With several processes or several servers behind one address, all of them must decrypt the tokens
of the others: nginx encrypts them with the key of **`quic_host_key`** (a random key by default,
created again at each reload, which invalidates the tokens already given), which is also used for
*stateless resets* (@@ref:cid@@).
""",
        "Identifiants de connexion et migration": "Connection IDs and migration",
        """

Une connexion TCP est identifiée par le quadruplet (adresses, ports) : si l'un change, elle est
perdue. Une connexion QUIC est identifiée par ses **identifiants de connexion** (*Connection IDs*),
choisis par chaque extrémité pour les paquets qu'elle **reçoit** : le serveur reconnaît une
connexion au DCID des paquets du client, quels que soient l'adresse et le port d'où ils viennent.

- **Rebinding NAT.** Un NAT oublie une correspondance (délai expiré, redémarrage) et en recrée une
  avec un autre port, au premier paquet que le client envoie ensuite. En TCP, le serveur reçoit alors
  des segments d'un quadruplet inconnu et répond par un RST ; d'ici là, ce qu'il envoie à l'ancien port
  n'arrive plus, et un client qui ne fait que recevoir attend sans erreur. En QUIC, le serveur voit le
  même DCID depuis une nouvelle adresse.
- **Migration active.** Le client change de réseau (Wi-Fi vers 4G) et continue sa connexion depuis
  sa nouvelle adresse.

Dans les deux cas, le serveur **valide le nouveau chemin** : il envoie une trame **PATH_CHALLENGE**
(8 octets aléatoires) que le client doit renvoyer dans une **PATH_RESPONSE** ; d'ici là, la limite
d'amplification s'applique au nouveau chemin. Pour qu'un observateur ne puisse pas relier l'ancien
chemin au nouveau, chaque extrémité utilise un **nouvel identifiant** sur un nouveau chemin : elles
s'en donnent d'avance par des trames NEW_CONNECTION_ID (`active_connection_id_limit` en fixe le
nombre). Un serveur peut refuser la migration active (`disable_active_migration`).

Le revers : tout ce qui répartit les datagrammes **par adresses et ports** envoie les paquets d'un
client migré ailleurs. C'est le cas des répartiteurs de charge, mais aussi du noyau : avec
`reuseport`, chaque worker nginx a sa propre socket UDP et le noyau choisit la socket par un hachage
des adresses et ports. Les paquets d'un nouveau port arrivent chez un worker qui ne connaît pas la
connexion. **`quic_bpf on`** (contexte principal de `nginx.conf`) charge un programme eBPF qui
aiguille les datagrammes selon le DCID (les identifiants de nginx encodent le worker) ; avec un seul
worker le problème n'existe pas. Les répartiteurs de charge font de même (QUIC-LB : un identifiant
qui encode le serveur).

Un serveur qui a perdu l'état d'une connexion (redémarrage) répond aux paquets inconnus par un
**stateless reset** : un paquet qui ressemble à un paquet ordinaire mais se termine par un jeton
annoncé pour cet identifiant ; le client ferme alors la connexion sans attendre le délai
d'inactivité.
""": """

A TCP connection is identified by its 4-tuple (addresses, ports): if one of them changes, it is
lost. A QUIC connection is identified by its **connection IDs**, chosen by each end for the packets
it **receives**: the server recognises a connection by the DCID of the client's packets, whatever
the address and port they come from.

- **NAT rebinding.** A NAT forgets a mapping (timeout, reboot) and creates a new one with another
  port, at the next packet the client sends. With TCP, the server then receives segments from an
  unknown 4-tuple and answers with an RST; until then, what it sends to the old port no longer
  arrives, and a client that only receives waits without an error. With QUIC, the server sees the
  same DCID from a new address.
- **Active migration.** The client changes network (Wi-Fi to 4G) and goes on with its connection
  from its new address.

In both cases, the server **validates the new path**: it sends a **PATH_CHALLENGE** frame (8 random
bytes) that the client must send back in a **PATH_RESPONSE**; until then, the amplification limit
applies to the new path. So that an observer cannot link the old path to the new one, each end uses
a **new ID** on a new path: they give each other some in advance with NEW_CONNECTION_ID frames
(`active_connection_id_limit` sets how many). A server can refuse active migration
(`disable_active_migration`).

The downside: anything that spreads the datagrams **by addresses and ports** sends the packets of a
migrated client elsewhere. That is the case of load balancers, but also of the kernel: with
`reuseport`, each nginx worker has its own UDP socket and the kernel chooses the socket by a hash of
the addresses and ports. The packets from a new port reach a worker that does not know the
connection. **`quic_bpf on`** (main context of `nginx.conf`) loads an eBPF program that steers the
datagrams by DCID (the IDs of nginx encode the worker); with a single worker the problem does not
exist. Load balancers do the same (QUIC-LB: an ID that encodes the server).

A server that has lost the state of a connection (restart) answers unknown packets with a
**stateless reset**: a packet that looks like an ordinary one but ends with a token announced for
that ID; the client then closes the connection without waiting for the idle timeout.
""",
        "Reprise de session et 0-RTT": "Session resumption and 0-RTT",
        """

Après une poignée de main, le serveur envoie un **ticket de session** (message TLS NewSessionTicket).
À la connexion suivante, le client présente ce ticket : la poignée de main est **reprise** (pas de
certificat à vérifier), et si le ticket l'autorise (`max_early_data_size`), le client peut envoyer
des données **dès le premier datagramme**, dans des paquets **0-RTT** chiffrés avec une clé issue du
ticket : la requête part sans attendre aucun aller-retour.

Le 0-RTT a deux faiblesses :

- **le rejeu** : un attaquant qui a capturé les paquets 0-RTT peut les renvoyer, et le serveur ne
  distingue pas la copie de l'original ; une requête « commander », « payer », « supprimer » serait
  exécutée deux fois ;
- pas de confidentialité persistante (*forward secrecy*) pour ces données : elles ne dépendent que
  de la clé du ticket.

On réserve donc le 0-RTT aux requêtes **idempotentes** (le GET d'une page). Le serveur sait qu'une
requête est arrivée en 0-RTT : nginx met `$ssl_early_data` à `1` (on le transmet à l'application par
l'en-tête `Early-Data: 1`), et la réponse **425 Too Early** (RFC 8470) demande au client de renvoyer la
requête après la fin de la poignée de main. Le serveur peut aussi refuser tout le 0-RTT : le client
renvoie alors ses requêtes normalement, en 1-RTT.

```
ssl_early_data on;                            # nginx : accepter le 0-RTT
add_header Early-Data $ssl_early_data always;
location = /order {
    if ($ssl_early_data) { return 425; }     # pas de commande en 0-RTT
}
```
""": """

After a handshake, the server sends a **session ticket** (TLS NewSessionTicket message). At the next
connection, the client presents this ticket: the handshake is **resumed** (no certificate to
check), and if the ticket allows it (`max_early_data_size`), the client can send data **in its very
first datagram**, in **0-RTT** packets encrypted with a key derived from the ticket: the request
leaves without waiting for any round trip.

0-RTT has two weaknesses:

- **replay**: an attacker who captured the 0-RTT packets can send them again, and the server cannot
  tell the copy from the original; an "order", "pay" or "delete" request would be executed twice;
- no forward secrecy for this data: it only depends on the key of the ticket.

0-RTT is therefore kept for **idempotent** requests (the GET of a page). The server knows that a
request arrived in 0-RTT: nginx sets `$ssl_early_data` to `1` (it is passed on to the application
in the header `Early-Data: 1`), and the response **425 Too Early** (RFC 8470) asks the client to
send the request again after the end of the handshake. The server can also refuse all 0-RTT: the
client then sends its requests again normally, in 1-RTT.

```
ssl_early_data on;                            # nginx: accept 0-RTT
add_header Early-Data $ssl_early_data always;
location = /order {
    if ($ssl_early_data) { return 425; }     # no order in 0-RTT
}
```
""",
        "Découverte de HTTP/3 : Alt-Svc, enregistrement HTTPS, repli sur TCP": "Discovering HTTP/3: Alt-Svc, HTTPS record, fallback to TCP",
        """

Une URL `https://` ne dit pas si le serveur parle HTTP/3. Trois mécanismes :

- **`Alt-Svc`** (RFC 7838) : un serveur joint en HTTP/1.1 ou HTTP/2 (TCP) annonce
  `Alt-Svc: h3=":443"; ma=86400`, « le même service est disponible en HTTP/3 sur le port UDP 443,
  information valable 86 400 s ». Le client le mémorise et passe en QUIC aux connexions suivantes.
  La toute première connexion est donc en TCP.
- **L'enregistrement DNS HTTPS** (type 65, RFC 9460, cas particulier de SVCB) : la réponse DNS dit
  d'avance quels protocoles sont disponibles, et la première connexion peut être directement en QUIC :

  ```
  www   IN HTTPS 1 . alpn="h3,h2" port=443 ipv4hint=192.0.2.10
  @     IN HTTPS 0 www.example.tp.
  ```

  La priorité (*SvcPriority*) **0** est le **mode alias** (comme un CNAME, mais permis à l'apex de la
  zone : le client demande l'enregistrement HTTPS du nom cible) ; **1 et plus**, le **mode service**,
  avec la cible (`.` = le nom lui-même) et des paramètres : `alpn`, `port`, `ipv4hint`, `ipv6hint`,
  `ech` (la clé de l'Encrypted Client Hello). Chrome, Safari et Firefox l'utilisent (selon les
  versions et les systèmes) ; curl 8.14 de Debian ne le lit pas.
- **Le repli** : l'UDP est bloqué sur une partie des réseaux. Un navigateur lance QUIC et, si rien ne
  répond très vite, TCP en parallèle (*Happy Eyeballs*), et garde ce qui marche. curl : `--http3`
  tente QUIC et se replie sur TCP, `--http3-only` n'essaie que QUIC.

Le serveur doit donc **garder son écoute TCP 443** : c'est elle qui fait découvrir HTTP/3 et qui
sert les clients dont l'UDP est filtré.
""": """

An `https://` URL does not say whether the server speaks HTTP/3. Three mechanisms:

- **`Alt-Svc`** (RFC 7838): a server reached over HTTP/1.1 or HTTP/2 (TCP) announces
  `Alt-Svc: h3=":443"; ma=86400`, "the same service is available over HTTP/3 on UDP port 443,
  information valid for 86,400 s". The client remembers it and switches to QUIC for the following
  connections. The very first connection is therefore over TCP.
- **The HTTPS DNS record** (type 65, RFC 9460, a special case of SVCB): the DNS answer says in
  advance which protocols are available, and the first connection can be over QUIC straight away:

  ```
  www   IN HTTPS 1 . alpn="h3,h2" port=443 ipv4hint=192.0.2.10
  @     IN HTTPS 0 www.example.tp.
  ```

  Priority (*SvcPriority*) **0** is the **alias mode** (like a CNAME, but allowed at the apex of the
  zone: the client asks for the HTTPS record of the target name); **1 and above**, the **service
  mode**, with the target (`.` = the name itself) and parameters: `alpn`, `port`, `ipv4hint`,
  `ipv6hint`, `ech` (the key of the Encrypted Client Hello). Chrome, Safari and Firefox use it
  (depending on versions and systems); the curl 8.14 of Debian does not read it.
- **Fallback**: UDP is blocked on part of the networks. A browser starts QUIC and, if nothing answers
  very quickly, TCP in parallel (*Happy Eyeballs*), and keeps what works. curl: `--http3` tries QUIC
  and falls back to TCP, `--http3-only` only tries QUIC.

The server must therefore **keep listening on TCP 443**: that is what makes clients discover HTTP/3
and what serves the clients whose UDP is filtered.
""",
        "QUIC, pare-feu et NAT": "QUIC, firewalls and NAT",
        """

Ce qu'un équipement intermédiaire voit d'une connexion QUIC :

- les **adresses et ports UDP**, la taille et l'horodatage des datagrammes ;
- pendant l'établissement, les en-têtes longs : version, DCID et SCID ; le contenu des paquets
  Initial (déchiffrable par tous : le ClientHello, son SNI) ;
- ensuite, en-tête court : le **DCID** seulement, et éventuellement le *spin bit* (un bit qui
  bascule une fois par aller-retour, que le client peut laisser activer pour permettre aux
  opérateurs de mesurer le RTT) ;
- **rien** des numéros de paquet, des acquittements, des flux, des fermetures (chiffrés).

Un pare-feu à états suit donc QUIC comme tout flux UDP : **par des délais**. Avec Netfilter,
`conntrack` crée l'entrée au premier datagramme (état `NEW`), la marque `ASSURED` quand la réponse
revient, et la supprime après un délai sans trafic (sur Linux, 30 s sans réponse, 120 s ensuite) ;
il n'y a pas de FIN ou de RST à observer. Un NAT fait de même pour ses correspondances : une
connexion QUIC inactive plus longtemps que ce délai perd sa correspondance et doit être maintenue
par des PING (ou supporter le rebinding, @@ref:cid@@).

Beaucoup de réseaux d'entreprise n'ouvrent que TCP 80/443 vers l'extérieur ; QUIC échoue alors et
les clients se replient sur TCP (@@ref:discovery@@). Bloquer l'UDP 443 est d'ailleurs un moyen
volontaire de forcer TCP (pour une inspection TLS, par exemple). Un **`reject`** (réponse ICMP
*port unreachable*) fait échouer la tentative QUIC aussitôt ; un **`drop`** oblige le client à
attendre son délai avant de se replier.

```
# nftables : laisser sortir QUIC depuis le réseau interne
iifname "eth1" oifname "eth0" udp dport 443 accept
```
""": """

What a middlebox sees of a QUIC connection:

- the **UDP addresses and ports**, the size and timing of the datagrams;
- during set-up, the long headers: version, DCID and SCID; the content of the Initial packets
  (decryptable by anyone: the ClientHello, its SNI);
- afterwards, short header: the **DCID** only, and possibly the *spin bit* (a bit that flips once
  per round trip, which the client may let be enabled so that operators can measure the RTT);
- **nothing** of the packet numbers, acknowledgements, streams, closings (encrypted).

A stateful firewall therefore tracks QUIC like any UDP flow: **with timeouts**. With Netfilter,
`conntrack` creates the entry with the first datagram (state `NEW`), marks it `ASSURED` when the
reply comes back, and deletes it after a time without traffic (on Linux, 30 s without a reply, 120 s
afterwards); there is no FIN or RST to observe. A NAT does the same for its mappings: a QUIC
connection idle for longer than this timeout loses its mapping and must be kept alive with PINGs
(or survive the rebinding, @@ref:cid@@).

Many corporate networks only open TCP 80/443 to the outside; QUIC then fails and the clients fall
back to TCP (@@ref:discovery@@). Blocking UDP 443 is in fact a deliberate way of forcing TCP (for TLS
inspection, for example). A **`reject`** (ICMP *port unreachable* reply) makes the QUIC attempt fail
at once; a **`drop`** forces the client to wait for its timeout before falling back.

```
# nftables: let QUIC out from the internal network
iifname "eth1" oifname "eth0" udp dport 443 accept
```
""",
        "Observer QUIC : captures et journal des clés": "Observing QUIC: captures and key log",
        """

Sans clé, une capture montre les datagrammes, les en-têtes longs et le contenu des paquets Initial.
Pour voir le reste, il faut les **secrets TLS** de la connexion. Les clients et serveurs fondés sur
OpenSSL, GnuTLS, NSS ou aioquic savent les écrire dans un **journal des clés** au format
`SSLKEYLOGFILE` quand la variable d'environnement du même nom est définie :

```
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.example.tp/
```

Le fichier contient une ligne par secret : `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET` (paquets Handshake), `CLIENT_TRAFFIC_SECRET_0`,
`SERVER_TRAFFIC_SECRET_0` (paquets 1-RTT), et `CLIENT_EARLY_TRAFFIC_SECRET` en cas de 0-RTT. Wireshark
le lit dans *Édition > Préférences > Protocols > TLS > (Pre)-Master-Secret log filename* ; tshark avec
`-o tls.keylog_file:FICHIER`.

| filtre d'affichage | ce qu'il garde |
|--------------------|----------------|
| `quic` | tout QUIC |
| `quic.long.packet_type == 0` (1, 2, 3) | les paquets Initial (0-RTT, Handshake, Retry) |
| `quic.header_form == 0` | les paquets à en-tête court (1-RTT) |
| `quic.frame_type == 0x1a` | les PATH_CHALLENGE |
| `quic.stream.stream_id == 0` | les trames STREAM du flux 0 |
| `tls.handshake.type == 1` / `== 8` | ClientHello / EncryptedExtensions (paramètres de transport) |
| `http3` | les trames HTTP/3 (HEADERS, DATA, SETTINGS...) |

```
tshark -r f.pcapng -Y quic -T fields -e frame.number -e udp.length -e quic.long.packet_type
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y http3 -T fields -e http3.headers.method -e http3.headers.path
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Wireshark reconnaît QUIC sur le port 443 ; si le port éphémère du client est celui d'un autre
protocole (37008 : TZSP), forcez le décodage : *Analyser > Décoder comme...* ou `tshark -d
udp.port==443,quic`.

Les implémentations savent aussi écrire des journaux **qlog** (JSON des événements QUIC), qu'on
visualise avec qvis (`quic-client --qlog DIR`).
""": """

Without a key, a capture shows the datagrams, the long headers and the content of the Initial
packets. To see the rest, the **TLS secrets** of the connection are needed. The clients and servers
based on OpenSSL, GnuTLS, NSS or aioquic can write them in a **key log** in the `SSLKEYLOGFILE`
format when the environment variable of the same name is set:

```
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.example.tp/
```

The file holds one line per secret: `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET` (Handshake packets), `CLIENT_TRAFFIC_SECRET_0`,
`SERVER_TRAFFIC_SECRET_0` (1-RTT packets), and `CLIENT_EARLY_TRAFFIC_SECRET` with 0-RTT. Wireshark
reads it in *Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename*; tshark with
`-o tls.keylog_file:FILE`.

| display filter | what it keeps |
|----------------|---------------|
| `quic` | all of QUIC |
| `quic.long.packet_type == 0` (1, 2, 3) | the Initial packets (0-RTT, Handshake, Retry) |
| `quic.header_form == 0` | the short-header packets (1-RTT) |
| `quic.frame_type == 0x1a` | the PATH_CHALLENGEs |
| `quic.stream.stream_id == 0` | the STREAM frames of stream 0 |
| `tls.handshake.type == 1` / `== 8` | ClientHello / EncryptedExtensions (transport parameters) |
| `http3` | the HTTP/3 frames (HEADERS, DATA, SETTINGS...) |

```
tshark -r f.pcapng -Y quic -T fields -e frame.number -e udp.length -e quic.long.packet_type
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y http3 -T fields -e http3.headers.method -e http3.headers.path
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Wireshark recognises QUIC on port 443; if the ephemeral port of the client is that of another
protocol (37008: TZSP), force the decoding: *Analyze > Decode As...* or `tshark -d
udp.port==443,quic`.

The implementations can also write **qlog** logs (JSON of the QUIC events), which are visualised
with qvis (`quic-client --qlog DIR`).
""",
        "Configurer HTTP/3 : nginx et Caddy": "Configuring HTTP/3: nginx and Caddy",
        """

nginx parle HTTP/3 depuis la version 1.25 ; le 0-RTT demande une bibliothèque TLS qui offre une
interface QUIC (OpenSSL 3.5 et nginx 1.29 ou plus, BoringSSL, QuicTLS). Un serveur HTTP/3 typique
(fichier de `/etc/nginx/conf.d/`) :

```
server {
    listen 443 quic reuseport;      # UDP : QUIC / HTTP/3
    listen 443 ssl;                 # TCP : HTTP/1.1 et HTTP/2
    http2 on;
    http3 on;
    server_name www.example.tp;
    ssl_certificate     /etc/nginx/ssl/www.example.tp.crt;
    ssl_certificate_key /etc/nginx/ssl/www.example.tp.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
    root /var/www/example;
}
```

| directive | contexte | effet |
|-----------|----------|-------|
| `listen ... quic` | server | écoute UDP ; `reuseport` (une seule fois par port) donne une socket par worker |
| `http3 on` | http, server | HTTP/3 sur les écoutes quic |
| `quic_retry on` | http, server | Retry : validation d'adresse avant la poignée de main |
| `quic_host_key fichier` | http, server | clé des jetons et des stateless resets (commune aux workers et aux rechargements) |
| `quic_bpf on` | principal | aiguillage des datagrammes par eBPF selon le DCID : migration avec plusieurs workers |
| `quic_gso on` | http, server | envoi groupé de datagrammes (GSO) |
| `ssl_early_data on` | http, server | 0-RTT ; variable `$ssl_early_data` |
| `http3_max_concurrent_streams N` | http, server | flux de requêtes simultanés : paramètre `initial_max_streams_bidi` |
| `keepalive_timeout` | http, server | pour HTTP/3, le délai d'inactivité : paramètre `max_idle_timeout` |

Commandes utiles : `nginx -t` (vérifier), `nginx -T` (afficher toute la configuration),
`systemctl reload nginx`, `systemctl enable --now nginx`, `ss -ulnp` (les sockets UDP) et le journal
`/var/log/nginx/error.log`.

**Caddy** active HTTP/3 tout seul et ajoute l'en-tête `Alt-Svc`. Avec un certificat fourni et sans
obtention automatique de certificat :

```
{
	auto_https off
}
https://www.example.tp:8444 {
	tls /etc/caddy/www.crt /etc/caddy/www.key
	root * /var/www/example
	file_server
}
```

(Caddy tourne sous l'utilisateur `caddy`, qui doit pouvoir lire la clé.)
""": """

nginx has spoken HTTP/3 since version 1.25; 0-RTT requires a TLS library with a QUIC interface
(OpenSSL 3.5 and nginx 1.29 or later, BoringSSL, QuicTLS). A typical HTTP/3 server (a file of
`/etc/nginx/conf.d/`):

```
server {
    listen 443 quic reuseport;      # UDP: QUIC / HTTP/3
    listen 443 ssl;                 # TCP: HTTP/1.1 and HTTP/2
    http2 on;
    http3 on;
    server_name www.example.tp;
    ssl_certificate     /etc/nginx/ssl/www.example.tp.crt;
    ssl_certificate_key /etc/nginx/ssl/www.example.tp.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
    root /var/www/example;
}
```

| directive | context | effect |
|-----------|---------|--------|
| `listen ... quic` | server | UDP listening; `reuseport` (only once per port) gives one socket per worker |
| `http3 on` | http, server | HTTP/3 on the quic listeners |
| `quic_retry on` | http, server | Retry: address validation before the handshake |
| `quic_host_key file` | http, server | key of the tokens and of the stateless resets (shared by the workers and across reloads) |
| `quic_bpf on` | main | steering of the datagrams by eBPF according to the DCID: migration with several workers |
| `quic_gso on` | http, server | grouped sending of datagrams (GSO) |
| `ssl_early_data on` | http, server | 0-RTT; variable `$ssl_early_data` |
| `http3_max_concurrent_streams N` | http, server | concurrent request streams: parameter `initial_max_streams_bidi` |
| `keepalive_timeout` | http, server | for HTTP/3, the idle timeout: parameter `max_idle_timeout` |

Useful commands: `nginx -t` (check), `nginx -T` (show the whole configuration),
`systemctl reload nginx`, `systemctl enable --now nginx`, `ss -ulnp` (the UDP sockets) and the log
`/var/log/nginx/error.log`.

**Caddy** enables HTTP/3 on its own and adds the `Alt-Svc` header. With a certificate provided and
no automatic certificate retrieval:

```
{
	auto_https off
}
https://www.example.tp:8444 {
	tls /etc/caddy/www.crt /etc/caddy/www.key
	root * /var/www/example
	file_server
}
```

(Caddy runs as the user `caddy`, which must be able to read the key.)
""",
        "Outils du TP": "Tools of the lab",
        """

**curl** (8.14, HTTP/3 par l'interface QUIC d'OpenSSL 3.5 ; donnez-lui **une URL par commande** en
HTTP/3 : la seconde requête d'une même connexion reste parfois sans réponse) :

```
curl -v --http3-only https://www.example.tp/          # QUIC seulement
curl -v --http3 https://www.example.tp/               # QUIC, repli sur TCP
curl --alt-svc /tmp/altsvc https://www.example.tp/    # mémorise les Alt-Svc et les suit
curl -sS -o /dev/null -w '%{http_version} %{http_code}\\n' --http3-only https://www.example.tp/
curl --connect-to ::192.0.2.10:443 https://www.example.tp/   # imposer l'adresse du serveur
```

**quic-client** (installé sur `client` et `pc`, fondé sur aioquic) montre ce que curl ne montre pas :
version, identifiants de connexion, Retry, reprise et 0-RTT, migration.

```
quic-client get -i https://www.example.tp/ https://www.example.tp/autre   # -i : en-têtes
quic-client get --keylog /shared/q.keys --qlog /tmp/qlog https://www.example.tp/
quic-client resume -i https://www.example.tp/ https://www.example.tp/order  # 2 connexions : 0-RTT
quic-client migrate --connections 5 https://www.example.tp/   # migrer 5 connexions
quic-client get --progress --timeout 60 -o /dev/null https://www.example.tp/gros.bin
quic-client vn www.example.tp                                 # négociation de version
```

**tshark** / **Wireshark** (@@ref:decrypt@@) ; **dig** / **kdig** (`dig www.example.tp HTTPS`) ;
**conntrack** (`conntrack -L`, `conntrack -E` pour suivre les événements, `conntrack -F` pour vider la
table) ; **nft** (`nft list ruleset`, `nft -f /etc/nftables.conf`).
""": """

**curl** (8.14, HTTP/3 through the QUIC interface of OpenSSL 3.5; give it **one URL per command**
over HTTP/3: the second request of a connection sometimes gets no answer):

```
curl -v --http3-only https://www.example.tp/          # QUIC only
curl -v --http3 https://www.example.tp/               # QUIC, fallback to TCP
curl --alt-svc /tmp/altsvc https://www.example.tp/    # remembers the Alt-Svc and follows them
curl -sS -o /dev/null -w '%{http_version} %{http_code}\\n' --http3-only https://www.example.tp/
curl --connect-to ::192.0.2.10:443 https://www.example.tp/   # force the address of the server
```

**quic-client** (installed on `client` and `pc`, based on aioquic) shows what curl does not:
version, connection IDs, Retry, resumption and 0-RTT, migration.

```
quic-client get -i https://www.example.tp/ https://www.example.tp/other   # -i: headers
quic-client get --keylog /shared/q.keys --qlog /tmp/qlog https://www.example.tp/
quic-client resume -i https://www.example.tp/ https://www.example.tp/order  # 2 connections: 0-RTT
quic-client migrate --connections 5 https://www.example.tp/   # migrate 5 connections
quic-client get --progress --timeout 60 -o /dev/null https://www.example.tp/big.bin
quic-client vn www.example.tp                                 # version negotiation
```

**tshark** / **Wireshark** (@@ref:decrypt@@); **dig** / **kdig** (`dig www.example.tp HTTPS`);
**conntrack** (`conntrack -L`, `conntrack -E` to follow the events, `conntrack -F` to flush the
table); **nft** (`nft list ruleset`, `nft -f /etc/nftables.conf`).
""",
        "Au-delà du Web": "Beyond the Web",
        """

- **DNS sur QUIC** (DoQ, RFC 9250, port UDP 853) : une requête DNS par flux, sans le blocage en tête
  de ligne de DNS sur TLS (`kdig +quic @serveur nom`).
- **MASQUE** (RFC 9298, 9484) : des tunnels UDP ou IP dans HTTP/3 (`CONNECT-UDP`) ; c'est la
  technique des relais de confidentialité (iCloud Private Relay, par exemple).
- **WebTransport** : flux et datagrammes entre un navigateur et un serveur sur HTTP/3 (jeux,
  visioconférence), successeur possible de WebSocket.
- **Datagrammes non fiables** (RFC 9221) : des données sans retransmission dans une connexion
  chiffrée et contrôlée en congestion (médias temps réel, tunnels).
- **SMB sur QUIC** (partages Windows sans VPN), **QUIC v2** (RFC 9369, mêmes mécanismes, autres
  constantes : la diversité des versions empêche les équipements de s'attacher à la v1).
""": """

- **DNS over QUIC** (DoQ, RFC 9250, UDP port 853): one DNS query per stream, without the
  head-of-line blocking of DNS over TLS (`kdig +quic @server name`).
- **MASQUE** (RFC 9298, 9484): UDP or IP tunnels inside HTTP/3 (`CONNECT-UDP`); this is the
  technique of privacy relays (iCloud Private Relay, for example).
- **WebTransport**: streams and datagrams between a browser and a server over HTTP/3 (games,
  video conferencing), a possible successor of WebSocket.
- **Unreliable datagrams** (RFC 9221): data without retransmission inside an encrypted,
  congestion-controlled connection (real-time media, tunnels).
- **SMB over QUIC** (Windows shares without a VPN), **QUIC v2** (RFC 9369, same mechanisms, other
  constants: the diversity of versions keeps middleboxes from depending on v1).
""",
        "Solution de référence : nginx et Caddy sur web, zone DNS, pare-feu, réglages de edge, capture déchiffrable dans /shared, formulaires remplis.": "Reference solution: nginx and Caddy on web, DNS zone, firewall, edge settings, a decryptable capture in /shared, forms filled.",
        """
| machine | adresse | rôle |
|---------|---------|------|
| `client` | `{client}` | votre poste : curl (HTTP/3), `quic-client`, tshark / Wireshark, Firefox |
| `ref` = `www.news.tp` | `{ref}` | un site « d'Internet » qui sert déjà HTTP/3 (UDP 443 et 8443) ; pas d'accès |
| `web` = `www.quic.tp` | `{web}` | le serveur web de l'entreprise, à configurer (partie 3, bonus) |
| `edge` = `cdn.quic.tp` | `{edge}` | le second serveur, en HTTP/3 avec les réglages par défaut (parties 6 à 8) |
| `ns` | `{ns}` | le serveur DNS de `news.tp` et `quic.tp`, résolveur des machines (partie 4) |
| `fw` | `{fw_wan}` / `{fw_corp}` | le pare-feu et NAT de l'entreprise (partie 5) |
| `pc` | `{pc}` | un poste du réseau interne `corp` ({corp}), derrière `fw` |
""": """
| machine | address | role |
|---------|---------|------|
| `client` | `{client}` | your host: curl (HTTP/3), `quic-client`, tshark / Wireshark, Firefox |
| `ref` = `www.news.tp` | `{ref}` | a site "on the Internet" that already serves HTTP/3 (UDP 443 and 8443); no access |
| `web` = `www.quic.tp` | `{web}` | the company's web server, to configure (part 3, bonus) |
| `edge` = `cdn.quic.tp` | `{edge}` | the second server, over HTTP/3 with the default settings (parts 6 to 8) |
| `ns` | `{ns}` | the DNS server of `news.tp` and `quic.tp`, resolver of the machines (part 4) |
| `fw` | `{fw_wan}` / `{fw_corp}` | the company's firewall and NAT (part 5) |
| `pc` | `{pc}` | a host of the internal network `corp` ({corp}), behind `fw` |
""",
        "Organisation du TP": "Organisation of the lab",
        """
Lisez l'onglet **Informations** : il présente QUIC (paquets, poignée de main, flux, validation
d'adresse, migration, 0-RTT), HTTP/3, sa découverte, son passage dans les pare-feu, et les outils.

Le réseau `wan` ({wan}) joue le rôle d'Internet. Toutes les machines sont des Debian 13 ; les noms
sont dans `/etc/hosts` (et dans le DNS de `ns`).
""": """
Read the **Informations** tab: it presents QUIC (packets, handshake, streams, address validation,
migration, 0-RTT), HTTP/3, how it is discovered, how it crosses firewalls, and the tools.

The network `wan` ({wan}) plays the part of the Internet. All the machines run Debian 13; the names
are in `/etc/hosts` (and in the DNS of `ns`).
""",
        """
Déjà en place : les adresses, une autorité de certification du TP en qui toutes les machines ont
confiance (`{ca}`), les certificats et les clés des sites dans `/etc/nginx/ssl/` de `web` et
`edge`, le contenu des sites (`/var/www/quic`, `/var/www/cdn`), le serveur `ref`, le DNS, le pare-feu.
`/shared` est un répertoire commun à toutes les machines. `web`, `edge` et `ns` tournent avec systemd
(`systemctl`, `journalctl`).

**Plan du TP.**

1. **Premier contact avec HTTP/3** : curl et une capture face au serveur `ref` ;
2. **Déchiffrer QUIC** : journal des clés TLS et Wireshark / tshark ;
3. **HTTP/3 avec nginx** sur `web` ;
4. **Enregistrement DNS HTTPS** sur `ns` ;
5. **Pare-feu et repli sur TCP** : `fw` et `pc` ;
6. **Migration de connexion** : `edge` derrière un NAT qui change de port ;
7. **Retry et validation d'adresse** sur `edge` ;
8. **0-RTT** sur `edge` ;
9. **Bonus** : Caddy, négociation de version.

Règles valables pour tout le TP :

- chaque partie est notée indépendamment des autres ; la configuration d'une partie terminée **reste
  en place** ;
- l'évaluation observe les services tels qu'ils tournent quand elle est lancée (requêtes HTTP/3 de la
  machine cachée de l'évaluation vers `web`, `edge` et `ref`, de `pc` vers `ref`), lit vos fichiers
  dans `/shared` et vos réponses aux formulaires ;
- la configuration doit survivre à un redémarrage du service : écrivez-la dans les fichiers.
""": """
Already in place: the addresses, a certification authority of the lab that every machine trusts
(`{ca}`), the certificates and keys of the sites in `/etc/nginx/ssl/` of `web` and `edge`, the
content of the sites (`/var/www/quic`, `/var/www/cdn`), the server `ref`, the DNS, the firewall.
`/shared` is a directory shared by all the machines. `web`, `edge` and `ns` run systemd
(`systemctl`, `journalctl`).

**Plan of the lab.**

1. **First contact with HTTP/3**: curl and a capture against the server `ref`;
2. **Decrypting QUIC**: TLS key log and Wireshark / tshark;
3. **HTTP/3 with nginx** on `web`;
4. **HTTPS DNS record** on `ns`;
5. **Firewall and fallback to TCP**: `fw` and `pc`;
6. **Connection migration**: `edge` behind a NAT that changes port;
7. **Retry and address validation** on `edge`;
8. **0-RTT** on `edge`;
9. **Bonus**: Caddy, version negotiation.

Rules valid for the whole lab:

- each part is graded independently of the others; the configuration of a finished part **stays in
  place**;
- the evaluation observes the services as they run when it is started (HTTP/3 requests from the
  hidden machine of the evaluation to `web`, `edge` and `ref`, from `pc` to `ref`), reads your files
  in `/shared` and your answers to the forms;
- the configuration must survive a restart of the service: write it in the files.
""",
        "Partie 1 — Premier contact avec HTTP/3": "Part 1 — First contact with HTTP/3",
        "Premier contact avec HTTP/3": "First contact with HTTP/3",
        """
Le serveur `ref` (`www.news.tp`) sert déjà HTTP/3. Tout se passe sur `client`.

**1.** Demandez la page d'accueil en TCP, puis en QUIC, et comparez les traces de curl :

```
curl -v https://www.news.tp/ -o /dev/null
curl -v --http3-only https://www.news.tp/ -o /dev/null
```

Repérez l'en-tête `alt-svc` de la réponse en HTTP/2, la ligne `using HTTP/3`, l'identifiant du flux
de la requête.

**2.** La page `/h3-secret.txt` n'est servie qu'en HTTP/3 (essayez aussi avec `--http2`) :

```
curl --http3-only https://www.news.tp/h3-secret.txt
```

**3.** Capturez une connexion QUIC et regardez-la sans aucune clé :

```
tshark -i eth0 -f "udp port 443" -w /tmp/h3.pcapng      # dans un premier terminal, Ctrl-C ensuite
curl --http3-only -o /dev/null https://www.news.tp/      # dans un second terminal
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

(`quic.header_form` vaut 1 pour un en-tête long, 0 pour un en-tête court ; `quic.long.packet_type` :
0 Initial, 1 0-RTT, 2 Handshake, 3 Retry.) Wireshark (`wireshark &` sur `client`) montre la même
chose avec le filtre `quic`.
""": """
The server `ref` (`www.news.tp`) already serves HTTP/3. Everything happens on `client`.

**1.** Request the home page over TCP, then over QUIC, and compare the traces of curl:

```
curl -v https://www.news.tp/ -o /dev/null
curl -v --http3-only https://www.news.tp/ -o /dev/null
```

Spot the `alt-svc` header of the HTTP/2 response, the line `using HTTP/3`, the stream ID of the
request.

**2.** The page `/h3-secret.txt` is only served over HTTP/3 (try with `--http2` too):

```
curl --http3-only https://www.news.tp/h3-secret.txt
```

**3.** Capture a QUIC connection and look at it without any key:

```
tshark -i eth0 -f "udp port 443" -w /tmp/h3.pcapng      # in a first terminal, Ctrl-C afterwards
curl --http3-only -o /dev/null https://www.news.tp/      # in a second terminal
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

(`quic.header_form` is 1 for a long header, 0 for a short header; `quic.long.packet_type`:
0 Initial, 1 0-RTT, 2 Handshake, 3 Retry.) Wireshark (`wireshark &` on `client`) shows the same
thing with the filter `quic`.
""",
        """
**Indice 1.** Les options de curl sont dans la section @@ref:tools@@, les types de paquets et les deux formes d'en-tête
dans la section @@ref:packets@@, l'échange complet dans le schéma de la section @@ref:handshake@@.
""": """
**Hint 1.** The options of curl are in section @@ref:tools@@, the packet types and the two forms of header in section
@@ref:packets@@, the whole exchange in the diagram of section @@ref:handshake@@.
""",
        """
**Indice 2.**

- En HTTP/2, `/h3-secret.txt` répond `HTTP/3 only` (code 426) : c'est voulu, seule la commande avec
  `--http3-only` donne la phrase.
- Lancez `tshark` **avant** curl et arrêtez-le après : une capture commencée trop tard n'a plus les
  premiers paquets, ceux qu'on vous demande de lire.
- Une ligne de `tshark -T fields` est un **datagramme** : deux valeurs séparées par une virgule dans la
  dernière colonne sont deux paquets QUIC mis dans le même datagramme. Une dernière colonne vide : un
  en-tête court, qui n'a pas de type.
""": """
**Hint 2.**

- Over HTTP/2, `/h3-secret.txt` answers `HTTP/3 only` (code 426): this is on purpose, only the command
  with `--http3-only` gives the sentence.
- Start `tshark` **before** curl and stop it after: a capture started too late no longer has the first
  packets, the ones you are asked to read.
- One line of `tshark -T fields` is one **datagram**: two values separated by a comma in the last column
  are two QUIC packets put in the same datagram. An empty last column: a short header, which has no type.
""",
        """
**Indice 3.** Tout sur `client`, dans un seul terminal (`tshark` tourne dix secondes en arrière-plan) :

```
curl -sS --http3-only https://www.news.tp/h3-secret.txt
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/h3.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://www.news.tp/
wait
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

La première commande affiche la phrase. Dans la liste des paquets, les lignes de votre machine portent
l'adresse `{client}` ; lisez les deux dernières colonnes de haut en bas.
""": """
**Hint 3.** All of it on `client`, in a single terminal (`tshark` runs ten seconds in the background):

```
curl -sS --http3-only https://www.news.tp/h3-secret.txt
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/h3.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://www.news.tp/
wait
tshark -r /tmp/h3.pcapng -T fields -e frame.number -e ip.src -e udp.length -e quic.header_form -e quic.long.packet_type
tshark -r /tmp/h3.pcapng -Y 'tls.handshake.type == 1' -V | grep -E 'server_name|ALPN Next'
```

The first command prints the sentence. In the list of packets, the lines of your machine carry the address
`{client}`; read the last two columns from top to bottom.
""",
        """
**Indice 1.**

- La phrase : la réponse de `curl --http3-only` à `/h3-secret.txt`, recopiée entière.
- Le transport : section @@ref:layers@@ ; l'ALPN : la ligne `ALPN Next Protocol` du ClientHello.
- La taille : `udp.length` des premières lignes de `client`, moins les 8 octets de l'en-tête UDP ; la
  règle est dans la section @@ref:validation@@.
- Le SNI : ce qu'affiche la dernière commande, lancée sans aucune clé, et l'explication dans la section
  @@ref:handshake@@.
- Les allers-retours : comptez, dans le schéma de cette même section, les flèches qui précèdent la
  requête ; l'ordre des paquets : ce schéma, ou la dernière colonne de votre capture.
""": """
**Hint 1.**

- The sentence: the answer of `curl --http3-only` for `/h3-secret.txt`, copied whole.
- The transport: section @@ref:layers@@; the ALPN: the line `ALPN Next Protocol` of the ClientHello.
- The size: `udp.length` in the first lines of `client`, minus the 8 bytes of the UDP header; the rule is
  in section @@ref:validation@@.
- The SNI: what the last command prints, run without any key, and the explanation in section
  @@ref:handshake@@.
- The round trips: count, in the diagram of that same section, the arrows that come before the request;
  the order of the packets: this diagram, or the last column of your capture.
""",
        "ref a servi /h3-secret.txt en HTTP/3 à client": "ref served /h3-secret.txt over HTTP/3 to client",
        "la phrase servie en HTTP/3 seulement": "the sentence served over HTTP/3 only",
        "UDP 443, ALPN h3, Initial de 1200 octets, SNI lisible, 1 RTT, ordre des paquets": "UDP 443, ALPN h3, 1200-byte Initial, readable SNI, 1 RTT, order of the packets",
        "Partie 2 — Déchiffrer QUIC": "Part 2 — Decrypting QUIC",
        "Déchiffrer une capture QUIC": "Decrypting a QUIC capture",
        """
Sans clé, une capture ne montre que les paquets Initial. curl écrit les secrets TLS de ses
connexions dans le fichier nommé par la variable `SSLKEYLOGFILE` (@@ref:decrypt@@).

**1.** Sur `client`, capturez dans `/shared/quic.pcapng` une connexion vers `ref` dont curl écrit le
journal des clés dans `/shared/quic.keys` :

```
tshark -i eth0 -f "udp port 443 and host {ref}" -w /shared/quic.pcapng   # Ctrl-C après le curl
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.news.tp/h3-secret.txt
cat /shared/quic.keys
```

**2.** Relisez la capture sans clé, puis avec :

```
tshark -r /shared/quic.pcapng -Y quic
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3 -T fields \\
       -e quic.stream.stream_id -e http3.stream_uni_type -e http3.headers.method -e http3.headers.path
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Ou dans Wireshark : *Édition > Préférences > Protocols > TLS > (Pre)-Master-Secret log filename*.
Laissez les deux fichiers dans `/shared` : l'évaluation vérifie qu'ils se déchiffrent l'un par l'autre.
""": """
Without a key, a capture only shows the Initial packets. curl writes the TLS secrets of its
connections in the file named by the variable `SSLKEYLOGFILE` (@@ref:decrypt@@).

**1.** On `client`, capture into `/shared/quic.pcapng` a connection to `ref` whose key log curl
writes into `/shared/quic.keys`:

```
tshark -i eth0 -f "udp port 443 and host {ref}" -w /shared/quic.pcapng   # Ctrl-C after the curl
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.news.tp/h3-secret.txt
cat /shared/quic.keys
```

**2.** Read the capture again without the key, then with it:

```
tshark -r /shared/quic.pcapng -Y quic
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y http3 -T fields \\
       -e quic.stream.stream_id -e http3.stream_uni_type -e http3.headers.method -e http3.headers.path
tshark -r /shared/quic.pcapng -o tls.keylog_file:/shared/quic.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Or in Wireshark: *Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename*.
Leave both files in `/shared`: the evaluation checks that one decrypts the other.
""",
        """
**Indice 1.** Le journal des clés, les filtres d'affichage et les options de tshark sont dans la section
@@ref:decrypt@@ ; les flux d'une connexion HTTP/3, dans la section @@ref:streams@@.
""": """
**Hint 1.** The key log, the display filters and the options of tshark are in section @@ref:decrypt@@; the streams of
an HTTP/3 connection, in section @@ref:streams@@.
""",
        """
**Indice 2.**

- `tshark` doit déjà tourner quand curl part, sinon les paquets Initial manquent : l'évaluation les
  cherche dans la capture.
- La variable se place devant `curl`, dans la **même** commande. `cut -d' ' -f1 /shared/quic.keys` doit
  montrer, entre autres, `CLIENT_TRAFFIC_SECRET_0`.
- `-Y http3` n'affiche rien alors que `-Y quic` montre des paquets : les clés sont celles d'une autre
  connexion. curl **ajoute** ses secrets au fichier à chaque lancement : refaites la capture et le curl
  ensemble, sans effacer le journal entre les deux.
""": """
**Hint 2.**

- `tshark` must already be running when curl starts, otherwise the Initial packets are missing: the
  evaluation looks for them in the capture.
- The variable goes in front of `curl`, in the **same** command. `cut -d' ' -f1 /shared/quic.keys` must
  show, among others, `CLIENT_TRAFFIC_SECRET_0`.
- `-Y http3` prints nothing although `-Y quic` shows packets: the keys are those of another connection.
  curl **appends** its secrets to the file each time it runs: do the capture and the curl again together,
  without erasing the log between the two.
""",
        """
**Indice 3.** Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443 and host {ref}" -a duration:10 -w /shared/quic.pcapng &
sleep 2
SSLKEYLOGFILE=/shared/quic.keys curl -sS --http3-only https://www.news.tp/h3-secret.txt
wait
```

Une fois `tshark` terminé, relisez la capture avec les clés :

```
K="-o tls.keylog_file:/shared/quic.keys"
tshark -r /shared/quic.pcapng $K -Y http3
tshark -r /shared/quic.pcapng $K -Y 'tls.handshake.type == 8' -V | grep -E 'max_streams_bidi|max_idle_timeout'
```
""": """
**Hint 3.** On `client`, in a single terminal:

```
tshark -q -i eth0 -f "udp port 443 and host {ref}" -a duration:10 -w /shared/quic.pcapng &
sleep 2
SSLKEYLOGFILE=/shared/quic.keys curl -sS --http3-only https://www.news.tp/h3-secret.txt
wait
```

Once `tshark` has ended, read the capture again with the keys:

```
K="-o tls.keylog_file:/shared/quic.keys"
tshark -r /shared/quic.pcapng $K -Y http3
tshark -r /shared/quic.pcapng $K -Y 'tls.handshake.type == 8' -V | grep -E 'max_streams_bidi|max_idle_timeout'
```
""",
        """
**Indice 1.**

- Les deux paramètres : les lignes `Parameter:` du message de type 8 (la dernière commande) ; la valeur
  est le nombre **après** la parenthèse, `(len=…)` n'étant que sa longueur.
- Le flux de la requête : le numéro entre parenthèses dans `STREAM(…)`, sur la ligne qui porte
  `HEADERS: GET`, puis le tableau des identifiants de la section @@ref:streams@@.
- Le flux 3 : ce qui suit `STREAM(3)` sur la ligne de `ref`, et le sens des types de flux unidirectionnels
  à la fin de la même section.
""": """
**Hint 1.**

- The two parameters: the `Parameter:` lines of the message of type 8 (the last command); the value is the
  number **after** the parenthesis, `(len=…)` being only its length.
- The stream of the request: the number in parentheses in `STREAM(…)`, on the line that carries
  `HEADERS: GET`, then the table of the identifiers in section @@ref:streams@@.
- Stream 3: what follows `STREAM(3)` on the line of `ref`, and the meaning of the types of unidirectional
  streams at the end of the same section.
""",
        "/shared/quic.pcapng : une connexion QUIC entre client et ref": "/shared/quic.pcapng: a QUIC connection between client and ref",
        "/shared/quic.keys déchiffre la capture : requêtes HTTP/3 lisibles": "/shared/quic.keys decrypts the capture: HTTP/3 requests readable",
        "initial_max_streams_bidi du serveur": "initial_max_streams_bidi of the server",
        "max_idle_timeout du serveur, en millisecondes": "max_idle_timeout of the server, in milliseconds",
        "flux de la requête, flux de contrôle de HTTP/3": "stream of the request, control stream of HTTP/3",
        "Partie 3 — HTTP/3 avec nginx": "Part 3 — HTTP/3 with nginx",
        "Servir www.quic.tp en HTTP/3 avec nginx": "Serving www.quic.tp over HTTP/3 with nginx",
        """
Sur `web`, nginx 1.30 est installé mais ne sert pas encore `www.quic.tp`. Le certificat et la clé
sont dans `{cert}` et `{key}`, le site dans `{root}`.

**1.** Écrivez `{conf}` : un bloc `server` pour `www.quic.tp` qui écoute en QUIC sur l'UDP 443
(`reuseport`) et en TLS sur le TCP 443, active HTTP/2 et HTTP/3, et annonce HTTP/3 par l'en-tête
`Alt-Svc` (@@ref:nginx@@).

**2.** Vérifiez, démarrez nginx et faites-le démarrer avec la machine :

```
nginx -t
systemctl enable --now nginx      # ensuite : systemctl reload nginx
ss -ulnp ; ss -tlnp
```

**3.** Depuis `client` :

```
curl -sS --http3-only -w '%{{http_version}}\\n' https://www.quic.tp/
curl -sSI --http2 https://www.quic.tp/
rm -f /tmp/as; for i in 1 2; do curl -sS --alt-svc /tmp/as -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp/; done
```

(la seconde boucle montre curl qui passe de HTTP/2 à HTTP/3 grâce à l'Alt-Svc mémorisé.)
""": """
On `web`, nginx 1.30 is installed but does not serve `www.quic.tp` yet. The certificate and the key
are in `{cert}` and `{key}`, the site in `{root}`.

**1.** Write `{conf}`: a `server` block for `www.quic.tp` that listens with QUIC on UDP 443
(`reuseport`) and with TLS on TCP 443, enables HTTP/2 and HTTP/3, and announces HTTP/3 with the
`Alt-Svc` header (@@ref:nginx@@).

**2.** Check, start nginx and make it start with the machine:

```
nginx -t
systemctl enable --now nginx      # afterwards: systemctl reload nginx
ss -ulnp ; ss -tlnp
```

**3.** From `client`:

```
curl -sS --http3-only -w '%{{http_version}}\\n' https://www.quic.tp/
curl -sSI --http2 https://www.quic.tp/
rm -f /tmp/as; for i in 1 2; do curl -sS --alt-svc /tmp/as -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp/; done
```

(the second loop shows curl switching from HTTP/2 to HTTP/3 thanks to the remembered Alt-Svc.)
""",
        """
**Indice 1.** La section @@ref:nginx@@ donne un bloc `server` complet, le rôle de chaque directive et les commandes de
vérification ; les chemins du certificat, de la clé et du site sont dans l'énoncé.
""": """
**Hint 1.** Section @@ref:nginx@@ gives a complete `server` block, the role of each directive and the commands to check
it; the paths of the certificate, the key and the site are in the task.
""",
        """
**Indice 2.**

- `unknown directive "ma=86400"` : la valeur de l'en-tête Alt-Svc contient un point-virgule et des
  guillemets, il faut l'entourer d'apostrophes.
- `duplicate listen options for 0.0.0.0:443` : `reuseport` ne s'écrit qu'une fois par port ; cherchez un
  second fichier ou un second bloc qui le répète.
- `Connection refused` avec `--http3-only` : rien n'écoute sur l'UDP 443 (`ss -ulnp`). Il faut **deux**
  lignes `listen`, l'une en `quic`, l'autre en `ssl`.
- `curl --http2` qui répond `HTTP/1.1` : il manque la ligne qui active HTTP/2, l'évaluation la demande.
- Après une correction, `systemctl reload nginx` ; `nginx.service is not active, cannot reload` veut dire
  que nginx n'a pas encore été démarré.
""": """
**Hint 2.**

- `unknown directive "ma=86400"`: the value of the Alt-Svc header holds a semicolon and double quotes, it
  must be put between single quotes.
- `duplicate listen options for 0.0.0.0:443`: `reuseport` is written once per port only; look for a second
  file or a second block that repeats it.
- `Connection refused` with `--http3-only`: nothing listens on UDP 443 (`ss -ulnp`). **Two** `listen` lines
  are needed, one with `quic`, the other with `ssl`.
- `curl --http2` that answers `HTTP/1.1`: the line that enables HTTP/2 is missing, the evaluation asks for
  it.
- After a correction, `systemctl reload nginx`; `nginx.service is not active, cannot reload` means that
  nginx has not been started yet.
""",
        """
**Indice 3.** Sur `web`, dans `{conf}` :

```
{block}```

puis :

```
nginx -t && systemctl enable --now nginx && systemctl reload nginx
```
""": """
**Hint 3.** On `web`, in `{conf}`:

```
{block}```

then:

```
nginx -t && systemctl enable --now nginx && systemctl reload nginx
```
""",
        """
**Indice 1.** L'écoute TCP : la fin de la section @@ref:discovery@@ ; `ma` : la première puce de la même section ; la
version de TLS : le début de la section @@ref:handshake@@.
""": """
**Hint 1.** The TCP listener: the end of section @@ref:discovery@@; `ma`: the first item of the same section; the
version of TLS: the beginning of section @@ref:handshake@@.
""",
        "nginx écoute sur l'UDP 443 de web": "nginx listens on UDP 443 of web",
        "https://www.quic.tp/ en HTTP/3 seulement, certificat vérifié, page du site": "https://www.quic.tp/ over HTTP/3 only, certificate verified, page of the site",
        "https://www.quic.tp/ toujours servi en HTTP/2 sur TCP": "https://www.quic.tp/ still served over HTTP/2 on TCP",
        "la réponse en TCP annonce Alt-Svc: h3=\":443\"": "the TCP response announces Alt-Svc: h3=\":443\"",
        "nginx actif et démarré avec la machine": "nginx active and started with the machine",
        "écoute TCP gardée, ma d'Alt-Svc, TLS 1.3": "TCP listener kept, ma of Alt-Svc, TLS 1.3",
        "Partie 4 — Enregistrement DNS HTTPS": "Part 4 — HTTPS DNS record",
        "Annoncer HTTP/3 dans le DNS": "Announcing HTTP/3 in the DNS",
        """
`ns` (BIND 9.20) sert les zones `news.tp` et `quic.tp`. La zone `news.tp` contient déjà des
enregistrements HTTPS ; regardez-les depuis `client` :

```
dig www.news.tp HTTPS
dig news.tp HTTPS
```

Sur `ns`, ajoutez à la zone `quic.tp` (`{zone}`) un enregistrement HTTPS qui annonce HTTP/3 et HTTP/2
pour `www.quic.tp` (mode service, cible : le nom lui-même), augmentez le numéro de série, vérifiez et
rechargez la zone (@@ref:discovery@@) :

```
named-checkzone quic.tp {zone}
rndc reload quic.tp
dig @{ns} www.quic.tp HTTPS
```
""": """
`ns` (BIND 9.20) serves the zones `news.tp` and `quic.tp`. The zone `news.tp` already holds HTTPS
records; look at them from `client`:

```
dig www.news.tp HTTPS
dig news.tp HTTPS
```

On `ns`, add to the zone `quic.tp` (`{zone}`) an HTTPS record that announces HTTP/3 and HTTP/2 for
`www.quic.tp` (service mode, target: the name itself), increase the serial number, check and reload
the zone (@@ref:discovery@@):

```
named-checkzone quic.tp {zone}
rndc reload quic.tp
dig @{ns} www.quic.tp HTTPS
```
""",
        """
**Indice 1.** La forme de l'enregistrement est dans la section @@ref:discovery@@ ; `/etc/bind/db.news.tp` de `ns` en
contient un que `dig www.news.tp HTTPS` vous a montré. Les autres noms de `{zone}` indiquent comment écrire
le vôtre.
""": """
**Hint 1.** The form of the record is in section @@ref:discovery@@; `/etc/bind/db.news.tp` on `ns` holds one, which
`dig www.news.tp HTTPS` has shown you. The other names of `{zone}` show how to write yours.
""",
        """
**Indice 2.**

- Écrivez `www`, comme pour l'enregistrement `A`. `www.quic.tp` sans point final devient
  `www.quic.tp.quic.tp` : `named-checkzone` répond `OK`, mais `dig` ne trouve rien.
- L'ordre est : priorité, cible, paramètres. La cible oubliée donne `unexpected token` et `not loaded due
  to errors`.
- `rndc reload` répond `zone reload queued` même si la zone est refusée ; le résultat est dans
  `journalctl -u named -n 5`, où `zone serial (…) unchanged` rappelle un numéro de série oublié (le premier
  nombre de la parenthèse du `SOA`).
""": """
**Hint 2.**

- Write `www`, as for the `A` record. `www.quic.tp` without a final dot becomes `www.quic.tp.quic.tp`:
  `named-checkzone` answers `OK`, but `dig` finds nothing.
- The order is: priority, target, parameters. A forgotten target gives `unexpected token` and `not loaded
  due to errors`.
- `rndc reload` answers `zone reload queued` even if the zone is refused; the result is in
  `journalctl -u named -n 5`, where `zone serial (…) unchanged` recalls a forgotten serial number (the first
  number in the parenthesis of the `SOA`).
""",
        """
**Indice 3.** Sur `ns`, dans `{zone}` : sur la ligne `SOA`, remplacez `2026111801` par `2026111802`, et ajoutez à la fin
du fichier :

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

puis :

```
named-checkzone quic.tp {zone} && rndc reload quic.tp
sleep 1; dig @{ns} www.quic.tp HTTPS +short
```
""": """
**Hint 3.** On `ns`, in `{zone}`: on the `SOA` line, replace `2026111801` with `2026111802`, and add at the end of the
file:

```
www	IN	HTTPS	1 . alpn="h3,h2"
```

then:

```
named-checkzone quic.tp {zone} && rndc reload quic.tp
sleep 1; dig @{ns} www.quic.tp HTTPS +short
```
""",
        """
**Indice 1.** Tout est dans la section @@ref:discovery@@ : le numéro du type est au début de la puce sur
l'enregistrement HTTPS, son intérêt dans la phrase suivante (comparez avec la première puce, sur Alt-Svc),
le sens des priorités après l'exemple.
""": """
**Hint 1.** Everything is in section @@ref:discovery@@: the number of the type is at the beginning of the item on the
HTTPS record, its benefit in the next sentence (compare with the first item, on Alt-Svc), the meaning of
the priorities after the example.
""",
        "ns répond pour www.quic.tp un enregistrement HTTPS en mode service avec h3": "ns answers for www.quic.tp an HTTPS record in service mode with h3",
        "mode alias, apport par rapport à Alt-Svc, type 65": "alias mode, gain over Alt-Svc, type 65",
        "Partie 5 — Pare-feu et repli sur TCP": "Part 5 — Firewall and fallback to TCP",
        "Laisser passer QUIC à travers le pare-feu": "Letting QUIC through the firewall",
        """
`fw` relie le réseau interne `corp` (`eth1`) à l'extérieur (`eth0`) : il traduit les adresses
(`masquerade random`) et ne laisse sortir que le TCP 80/443, le DNS et le ping. Sa configuration est
dans `{conf}`.

**1.** Sur `pc` :

```
curl -v --http3 -o /dev/null https://www.news.tp/ 2>&1 | grep -E 'Trying|using|HTTP/'
curl -sS --http3-only --max-time 5 https://www.news.tp/
```

Sur `fw`, regardez les règles et la table de suivi des connexions pendant ces essais :

```
nft list ruleset
conntrack -L ; conntrack -E      # Ctrl-C pour arrêter -E
```

**2.** Sur `fw`, ajoutez à `{conf}` la règle qui laisse sortir **QUIC vers l'UDP 443 seulement**
depuis `corp`, rechargez (`nft -f {conf}`) et vérifiez depuis `pc` que HTTP/3 passe, et que
l'UDP {alt} (où `ref` écoute aussi en QUIC) reste fermé :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
conntrack -L -p udp          # sur fw
```
""": """
`fw` connects the internal network `corp` (`eth1`) to the outside (`eth0`): it translates the
addresses (`masquerade random`) and only lets out TCP 80/443, DNS and ping. Its configuration is in
`{conf}`.

**1.** On `pc`:

```
curl -v --http3 -o /dev/null https://www.news.tp/ 2>&1 | grep -E 'Trying|using|HTTP/'
curl -sS --http3-only --max-time 5 https://www.news.tp/
```

On `fw`, look at the rules and at the connection tracking table during these attempts:

```
nft list ruleset
conntrack -L ; conntrack -E      # Ctrl-C to stop -E
```

**2.** On `fw`, add to `{conf}` the rule that lets out **QUIC to UDP 443 only** from `corp`, reload
(`nft -f {conf}`) and check from `pc` that HTTP/3 goes through, and that UDP {alt} (where `ref`
also listens with QUIC) stays closed:

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
conntrack -L -p udp          # on fw
```
""",
        """
**Indice 1.** Une règle presque prête est à la fin de la section @@ref:middleboxes@@ ; les règles de la chaîne `forward`
de `{conf}` montrent le sens à respecter. `--http3` et `--http3-only` sont comparés dans la section
@@ref:discovery@@.
""": """
**Hint 1.** A rule almost ready to use is at the end of section @@ref:middleboxes@@; the rules of the `forward` chain in
`{conf}` show the direction to follow. `--http3` and `--http3-only` are compared in section
@@ref:discovery@@.
""",
        """
**Indice 2.**

- La règle va dans la chaîne `forward`, dans le sens de la règle TCP (entrée `eth1`, sortie `eth0`) : les
  réponses passent déjà par `ct state established,related`. Avec le sens inverse, `--http3-only` finit
  toujours par `Connection timed out`.
- N'ouvrez qu'un port : une règle sans numéro de port, ou avec {alt}, laisserait passer ce qui doit rester
  fermé.
- Une règle ajoutée par `nft add rule` marche tout de suite, mais disparaît au prochain
  `nft -f {conf}`, qui commence par `flush ruleset` : c'est le fichier qui est noté.
""": """
**Hint 2.**

- The rule goes in the `forward` chain, in the direction of the TCP rule (in by `eth1`, out by `eth0`): the
  replies already pass thanks to `ct state established,related`. With the opposite direction,
  `--http3-only` still ends with `Connection timed out`.
- Open one port only: a rule without a port number, or with {alt}, would let through what must stay
  closed.
- A rule added by `nft add rule` works at once, but disappears at the next `nft -f {conf}`, which starts
  with `flush ruleset`: the file is what is graded.
""",
        """
**Indice 3.** Sur `fw`, dans `{conf}`, juste après la règle `tcp dport` de la chaîne `forward`, ajoutez :

```
		iifname "eth1" oifname "eth0" udp dport 443 accept
```

puis `nft -f {conf}`. Sur `pc`, la première commande doit afficher `3`, la seconde échouer après trois
secondes :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
```
""": """
**Hint 3.** On `fw`, in `{conf}`, just after the `tcp dport` rule of the `forward` chain, add:

```
		iifname "eth1" oifname "eth0" udp dport 443 accept
```

then `nft -f {conf}`. On `pc`, the first command must print `3`, the second one fail after three seconds:

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.news.tp/
curl -sS --http3-only --max-time 3 https://www.news.tp:{alt}/
```
""",
        """
**Indice 1.**

- Le premier curl : la ligne `using …` et la dernière ligne de sa trace, avant toute modification de `fw`.
- Ce que voit le pare-feu : la liste au début de la section @@ref:middleboxes@@, pour l'en-tête court.
- Le suivi : le paragraphe suivant de cette section ; dans `conntrack -L -p udp`, comparez la troisième
  colonne de deux lancements successifs.
- `reject` et `drop` : le dernier paragraphe de la section.
""": """
**Hint 1.**

- The first curl: the line `using …` and the last line of its trace, before any change on `fw`.
- What the firewall sees: the list at the beginning of section @@ref:middleboxes@@, for the short header.
- The tracking: the next paragraph of that section; in `conntrack -L -p udp`, compare the third column
  between two runs, one after the other.
- `reject` and `drop`: the last paragraph of the section.
""",
        "pc joint www.news.tp en HTTP/3 à travers fw": "pc reaches www.news.tp over HTTP/3 through fw",
        "l'UDP {alt} reste bloqué (seul l'UDP 443 est ouvert)": "UDP {alt} stays blocked (only UDP 443 is open)",
        "HTTP/2 sur TCP passe toujours": "HTTP/2 over TCP still goes through",
        "la règle UDP 443 est dans /etc/nftables.conf": "the UDP 443 rule is in /etc/nftables.conf",
        "repli de curl, ce que voit le pare-feu, suivi par délais, reject": "fallback of curl, what the firewall sees, tracking by timeouts, reject",
        "Partie 6 — Migration de connexion": "Part 6 — Connection migration",
        "Survivre à un changement d'adresse": "Surviving a change of address",
        """
`edge` sert `cdn.quic.tp` en HTTP/3 avec {workers} workers nginx, sans autre réglage ; `/big.bin`
(20 Mo) y est servi à 1 Mo/s (@@ref:cid@@).

**1.** Depuis `client`, faites changer de port (et d'identifiant de connexion) cinq connexions, une
fois chacune, et comptez celles qui survivent ; regardez les sockets UDP de nginx sur `edge` :

```
quic-client migrate --connections 5 https://cdn.quic.tp/
ss -ulnp | grep nginx            # sur edge
```

**2.** L'expérience du NAT (la partie 5 doit être faite : l'UDP 443 doit sortir de `corp`). Sur `pc`,
lancez un téléchargement en HTTP/2 puis, dans un second terminal, en HTTP/3 ; pendant chacun, videz
la table de suivi de `fw` : le NAT oublie ses correspondances et en refait avec d'autres ports
(`masquerade random`).

```
curl --http2 -o /dev/null https://cdn.quic.tp/big.bin                     # sur pc
quic-client get --progress --timeout 60 -o /dev/null https://cdn.quic.tp/big.bin   # sur pc
conntrack -F                                                              # sur fw, pendant le téléchargement
```

**3.** Corrigez `edge` pour que les connexions migrées survivent (`quic_bpf on;` dans le contexte
principal de `/etc/nginx/nginx.conf`, ou un seul worker), redémarrez nginx et refaites 1 et 2.

(curl ne sert pas ici : son client QUIC ne donne au serveur aucun identifiant de rechange, et nginx
refuse alors tout nouveau chemin.)
""": """
`edge` serves `cdn.quic.tp` over HTTP/3 with {workers} nginx workers, with no other setting;
`/big.bin` (20 MB) is served there at 1 MB/s (@@ref:cid@@).

**1.** From `client`, make five connections change port (and connection ID), once each, and count
those that survive; look at the UDP sockets of nginx on `edge`:

```
quic-client migrate --connections 5 https://cdn.quic.tp/
ss -ulnp | grep nginx            # on edge
```

**2.** The NAT experiment (part 5 must be done: UDP 443 must be able to leave `corp`). On `pc`,
start a download over HTTP/2 then, in a second terminal, over HTTP/3; during each one, flush the
tracking table of `fw`: the NAT forgets its mappings and makes new ones with other ports
(`masquerade random`).

```
curl --http2 -o /dev/null https://cdn.quic.tp/big.bin                     # on pc
quic-client get --progress --timeout 60 -o /dev/null https://cdn.quic.tp/big.bin   # on pc
conntrack -F                                                              # on fw, during the download
```

**3.** Fix `edge` so that the migrated connections survive (`quic_bpf on;` in the main context of
`/etc/nginx/nginx.conf`, or a single worker), restart nginx and do 1 and 2 again.

(curl is no use here: its QUIC client gives the server no spare ID, and nginx then refuses any new
path.)
""",
        """
**Indice 1.** La fin de la section @@ref:cid@@ explique ce qui se passe entre plusieurs workers et donne les deux
remèdes ; le contexte de la directive est dans le tableau de la section @@ref:nginx@@.
""": """
**Hint 1.** The end of section @@ref:cid@@ explains what happens between several workers and gives the two remedies; the
context of the directive is in the table of section @@ref:nginx@@.
""",
        """
**Indice 2.**

- Le contexte principal est **hors** de toute accolade, avant `events {`. Dans `http` ou dans un fichier de
  `conf.d`, `nginx -t` répond `"quic_bpf" directive is not allowed here`.
- Une connexion perdue se termine par `TimeoutError` après `after rebinding #1`. Avant la correction, le
  total change d'un lancement à l'autre ; après, la dernière ligne doit donner 5/5 à chaque fois.
- Le téléchargement dure une vingtaine de secondes : videz la table de `fw` après quatre ou cinq secondes,
  puis laissez chaque commande se terminer seule : curl peut mettre un peu plus d'une minute. `--progress`
  affiche les octets reçus à chaque seconde et signale le moment où le serveur vérifie la nouvelle adresse.
""": """
**Hint 2.**

- The main context is **outside** any braces, before `events {`. In `http` or in a file of `conf.d`,
  `nginx -t` answers `"quic_bpf" directive is not allowed here`.
- A lost connection ends with `TimeoutError` after `after rebinding #1`. Before the correction, the total
  changes from one run to the next; after it, the last line must give 5/5 every time.
- The download lasts about twenty seconds: empty the table of `fw` after four or five seconds, then let each
  command end by itself: curl may take a little more than a minute. `--progress` prints the bytes received
  every second and tells when the server checks the new address.
""",
        """
**Indice 3.** Sur `edge`, ajoutez la directive en première ligne du fichier principal, puis redémarrez nginx :

```
sed -i '1i quic_bpf on;' /etc/nginx/nginx.conf
nginx -t && systemctl restart nginx
```

Sur `client`, lisez la dernière ligne :

```
quic-client migrate --connections 5 https://cdn.quic.tp/
```
""": """
**Hint 3.** On `edge`, add the directive as the first line of the main file, then restart nginx:

```
sed -i '1i quic_bpf on;' /etc/nginx/nginx.conf
nginx -t && systemctl restart nginx
```

On `client`, read the last line:

```
quic-client migrate --connections 5 https://cdn.quic.tp/
```
""",
        """
**Indice 1.**

- Le rattachement à la connexion : le premier paragraphe de la section @@ref:cid@@.
- La trame de vérification : `quic-client migrate` la nomme à chaque connexion ; son échange est décrit
  dans la même section.
- Le téléchargement en HTTP/2 : le nombre d'octets reçus par curl après `conntrack -F`, puis son dernier
  message ; l'explication est dans la puce « Rebinding NAT ».
- Les workers : comptez les lignes de `ss -ulnp | grep nginx` sur `edge`, puis relisez le paragraphe de la
  section @@ref:cid@@ sur ce qui répartit les datagrammes.
""": """
**Hint 1.**

- The link with the connection: the first paragraph of section @@ref:cid@@.
- The frame that checks the address: `quic-client migrate` names it for each connection; its exchange is
  described in the same section.
- The HTTP/2 download: the number of bytes received by curl after `conntrack -F`, then its last message; the
  explanation is in the item about the NAT rebinding.
- The workers: count the lines of `ss -ulnp | grep nginx` on `edge`, then read again the paragraph of
  section @@ref:cid@@ on what spreads the datagrams.
""",
        "{n} connexions vers edge survivent chacune à une migration": "{n} connections to edge each survive a migration",
        "DCID, PATH_CHALLENGE, échec de TCP, sockets par worker": "DCID, PATH_CHALLENGE, failure of TCP, sockets per worker",
        "Partie 7 — Retry et validation d'adresse": "Part 7 — Retry and address validation",
        "Valider l'adresse du client avec Retry": "Validating the client's address with Retry",
        """
**1.** Depuis `client` : `quic-client get https://cdn.quic.tp/` affiche `Retry received: no`.

**2.** Sur `edge`, dans le bloc `server` de `{conf}`, activez Retry et donnez à nginx une clé fixe
pour ses jetons (@@ref:validation@@) :

```
openssl rand -out {key} 80
chmod 600 {key}
```

puis les directives `quic_retry on;` et `quic_host_key {key};`, `nginx -t` et
`systemctl reload nginx`.

**3.** Depuis `client`, relancez `quic-client get` et capturez l'établissement :

```
tshark -i eth0 -f "udp port 443 and host {edge}" -w /tmp/retry.pcapng     # Ctrl-C après le curl
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type -e quic.token_length -e quic.dcid -e quic.scid
```
""": """
**1.** From `client`: `quic-client get https://cdn.quic.tp/` shows `Retry received: no`.

**2.** On `edge`, in the `server` block of `{conf}`, enable Retry and give nginx a fixed key for its
tokens (@@ref:validation@@):

```
openssl rand -out {key} 80
chmod 600 {key}
```

then the directives `quic_retry on;` and `quic_host_key {key};`, `nginx -t` and
`systemctl reload nginx`.

**3.** From `client`, run `quic-client get` again and capture the connection set-up:

```
tshark -i eth0 -f "udp port 443 and host {edge}" -w /tmp/retry.pcapng     # Ctrl-C after the curl
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type -e quic.token_length -e quic.dcid -e quic.scid
```
""",
        """
**Indice 1.** Le Retry, son jeton et la raison d'une clé fixe sont dans la section @@ref:validation@@ ; les deux
directives et leur contexte, dans le tableau de la section @@ref:nginx@@.
""": """
**Hint 1.** The Retry, its token and the reason for a fixed key are in section @@ref:validation@@; the two directives
and their context, in the table of section @@ref:nginx@@.
""",
        """
**Indice 2.**

- Créez la clé avant d'écrire les directives, sinon `nginx -t` répond
  `open() "{key}" failed (2: No such file or directory)`.
- `systemctl reload nginx` ne dit rien quand la configuration est fausse : nginx garde l'ancienne, et
  `quic-client get` continue d'afficher `Retry received: no`. Lancez toujours `nginx -t` avant.
- `openssl rand` crée un fichier que tout le monde peut lire : vérifiez avec `ls -l {key}` que vous avez
  bien fait le `chmod`.
""": """
**Hint 2.**

- Create the key before you write the directives, otherwise `nginx -t` answers
  `open() "{key}" failed (2: No such file or directory)`.
- `systemctl reload nginx` says nothing when the configuration is wrong: nginx keeps the old one, and
  `quic-client get` goes on printing `Retry received: no`. Always run `nginx -t` first.
- `openssl rand` creates a file that everyone can read: check with `ls -l {key}` that the `chmod` has been
  done.
""",
        """
**Indice 3.** Sur `edge` :

```
openssl rand -out {key} 80
chmod 600 {key}
```

Dans `{conf}`, sous la ligne `http3 on;` du bloc `server` :

```
    quic_retry on;
    quic_host_key {key};
```

puis `nginx -t && systemctl reload nginx`. Sur `client`, dans un seul terminal :

```
quic-client get https://cdn.quic.tp/
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/retry.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
wait
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type \\
       -e quic.token_length -e quic.dcid -e quic.scid
```
""": """
**Hint 3.** On `edge`:

```
openssl rand -out {key} 80
chmod 600 {key}
```

In `{conf}`, under the line `http3 on;` of the `server` block:

```
    quic_retry on;
    quic_host_key {key};
```

then `nginx -t && systemctl reload nginx`. On `client`, in a single terminal:

```
quic-client get https://cdn.quic.tp/
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/retry.pcapng &
sleep 2
curl -sS --http3-only -o /dev/null https://cdn.quic.tp/
wait
tshark -r /tmp/retry.pcapng -T fields -e frame.number -e ip.src -e quic.long.packet_type \\
       -e quic.token_length -e quic.dcid -e quic.scid
```
""",
        """
**Indice 1.**

- Le rôle, la limite avant validation, le coût et NEW_TOKEN : la section @@ref:validation@@, dans l'ordre du
  texte.
- Le second Initial : dans votre capture, comparez les lignes de `{client}` qui précèdent la ligne de type 3
  de `edge` avec la première qui la suit : la colonne `quic.token_length`, puis la colonne `quic.dcid`, à
  rapprocher de la dernière colonne de la ligne de type 3.
""": """
**Hint 1.**

- The role, the limit before the validation, the cost and NEW_TOKEN: section @@ref:validation@@, in the order
  of the text.
- The second Initial: in your capture, compare the lines of `{client}` that come before the line of type 3
  sent by `edge` with the first one that comes after it: the column `quic.token_length`, then the column
  `quic.dcid`, to be set against the last column of the line of type 3.
""",
        "edge répond par un Retry, puis la connexion aboutit": "edge answers with a Retry, then the connection completes",
        "quic_host_key : un fichier de clé non vide, lisible par root seul": "quic_host_key: a non-empty key file, readable by root only",
        "rôle du Retry, limite d'amplification, coût, jeton, NEW_TOKEN": "role of Retry, amplification limit, cost, token, NEW_TOKEN",
        "Partie 8 — 0-RTT": "Part 8 — 0-RTT",
        "Envoyer la requête dès le premier paquet": "Sending the request in the first packet",
        """
**1.** Depuis `client`, `quic-client resume` ouvre une première connexion (il y reçoit un ticket de
session), puis une seconde où il envoie ses requêtes en 0-RTT (@@ref:zerortt@@) :

```
quic-client resume -i https://cdn.quic.tp/ https://cdn.quic.tp/order
```

**2.** Sur `edge`, dans le bloc `server` de `{conf}` : acceptez le 0-RTT (`ssl_early_data on;`),
ajoutez à chaque réponse l'en-tête `Early-Data` qui vaut `$ssl_early_data`, et faites répondre
**425** à la page `/order` quand la requête est arrivée en 0-RTT (une commande ne doit pas pouvoir
être rejouée). Rechargez nginx et relancez `quic-client resume`.

**3.** Avec `quic-client resume --keylog /tmp/0rtt.keys` et une capture, retrouvez les paquets 0-RTT
(`quic.long.packet_type == 1`) dans tshark.
""": """
**1.** From `client`, `quic-client resume` opens a first connection (where it receives a session
ticket), then a second one where it sends its requests in 0-RTT (@@ref:zerortt@@):

```
quic-client resume -i https://cdn.quic.tp/ https://cdn.quic.tp/order
```

**2.** On `edge`, in the `server` block of `{conf}`: accept 0-RTT (`ssl_early_data on;`), add to
every response the header `Early-Data` set to `$ssl_early_data`, and make the page `/order` answer
**425** when the request arrived in 0-RTT (an order must not be replayable). Reload nginx and run
`quic-client resume` again.

**3.** With `quic-client resume --keylog /tmp/0rtt.keys` and a capture, find the 0-RTT packets
(`quic.long.packet_type == 1`) in tshark.
""",
        """
**Indice 1.** Le bloc nginx à la fin de la section @@ref:zerortt@@ contient les trois changements demandés ; la page
`/order` a déjà son bloc `location` dans la configuration de `edge`.
""": """
**Hint 1.** The nginx block at the end of section @@ref:zerortt@@ holds the three changes asked for; the page `/order`
already has its `location` block in the configuration of `edge`.
""",
        """
**Indice 2.**

- Lisez le **second** bloc de `quic-client resume` : `session resumed: yes; 0-RTT: rejected` veut dire que
  le ticket marche mais que nginx refuse les données précoces.
- Dans `location = /order`, le test se place **avant** `return 200` : après, il n'est jamais atteint, et
  `/order` répond 200 même en 0-RTT. Un `return 425` sans condition ferait échouer aussi la première
  connexion, où la page doit répondre 200.
- Écrivez `add_header` dans le bloc `server`, à côté de celui d'Alt-Svc : dans une `location`, il ne vaut
  que pour elle, et lui fait perdre ceux du `server`.
""": """
**Hint 2.**

- Read the **second** block of `quic-client resume`: `session resumed: yes; 0-RTT: rejected` means that the
  ticket works but that nginx refuses the early data.
- In `location = /order`, the test goes **before** `return 200`: after it, it is never reached, and `/order`
  answers 200 even in 0-RTT. A `return 425` without a condition would also make the first connection fail,
  where the page must answer 200.
- Write `add_header` in the `server` block, beside the one of Alt-Svc: in a `location` it holds for that
  location only, which then loses those of the `server` block.
""",
        """
**Indice 3.** Sur `edge`, dans `{conf}`, sous la ligne `http3 on;` du bloc `server` :

```
    ssl_early_data on;
    add_header Early-Data $ssl_early_data always;
```

et en première ligne du bloc `location = /order` :

```
        if ($ssl_early_data) {{ return 425; }}
```

puis `nginx -t && systemctl reload nginx`. Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/0rtt.pcapng &
sleep 2
quic-client resume -i --keylog /tmp/0rtt.keys https://cdn.quic.tp/ https://cdn.quic.tp/order
wait
tshark -r /tmp/0rtt.pcapng -o tls.keylog_file:/tmp/0rtt.keys -Y 'quic.long.packet_type == 1'
```
""": """
**Hint 3.** On `edge`, in `{conf}`, under the line `http3 on;` of the `server` block:

```
    ssl_early_data on;
    add_header Early-Data $ssl_early_data always;
```

and as the first line of the block `location = /order`:

```
        if ($ssl_early_data) {{ return 425; }}
```

then `nginx -t && systemctl reload nginx`. On `client`, in a single terminal:

```
tshark -q -i eth0 -f "udp port 443" -a duration:10 -w /tmp/0rtt.pcapng &
sleep 2
quic-client resume -i --keylog /tmp/0rtt.keys https://cdn.quic.tp/ https://cdn.quic.tp/order
wait
tshark -r /tmp/0rtt.pcapng -o tls.keylog_file:/tmp/0rtt.keys -Y 'quic.long.packet_type == 1'
```
""",
        """
**Indice 1.** Les quatre réponses sont dans la section @@ref:zerortt@@ : ce que le client doit avoir obtenu auparavant
au premier paragraphe, le risque dans la première puce, les requêtes acceptables et le code 425 dans le
paragraphe qui suit les puces.
""": """
**Hint 1.** The four answers are in section @@ref:zerortt@@: what the client must have obtained beforehand in the first
paragraph, the risk in the first item, the acceptable requests and code 425 in the paragraph that follows
the items.
""",
        "edge accepte le 0-RTT et le signale par Early-Data: 1": "edge accepts 0-RTT and flags it with Early-Data: 1",
        "/order : 425 en 0-RTT, 200 après la poignée de main": "/order: 425 in 0-RTT, 200 after the handshake",
        "rejeu, requêtes idempotentes, 425 Too Early, ticket de session": "replay, idempotent requests, 425 Too Early, session ticket",
        "Bonus — Caddy et négociation de version": "Bonus — Caddy and version negotiation",
        "Pour aller plus loin (bonus)": "Going further (bonus)",
        """
**1. Caddy.** Sur `web`, servez aussi `www.quic.tp` avec Caddy sur le port **{port}** (TCP et UDP),
avec le même certificat et le même site (@@ref:nginx@@). Caddy tourne sous l'utilisateur `caddy` :
copiez le certificat et la clé dans `/etc/caddy/` et donnez-les-lui. Écrivez `/etc/caddy/Caddyfile`,
puis `systemctl enable --now caddy` (ou `systemctl restart caddy`). Depuis `client` :

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp:{port}/
curl -sSI https://www.quic.tp:{port}/ | grep -i alt-svc
```

**2. Négociation de version.** Depuis `client` : `quic-client vn www.news.tp`, et capturez l'échange.
""": """
**1. Caddy.** On `web`, also serve `www.quic.tp` with Caddy on port **{port}** (TCP and UDP), with
the same certificate and the same site (@@ref:nginx@@). Caddy runs as the user `caddy`: copy the
certificate and the key into `/etc/caddy/` and give them to it. Write `/etc/caddy/Caddyfile`, then
`systemctl enable --now caddy` (or `systemctl restart caddy`). From `client`:

```
curl -sS --http3-only -o /dev/null -w '%{{http_version}}\\n' https://www.quic.tp:{port}/
curl -sSI https://www.quic.tp:{port}/ | grep -i alt-svc
```

**2. Version negotiation.** From `client`: `quic-client vn www.news.tp`, and capture the exchange.
""",
        """
**Indice 1.** Un `Caddyfile` complet est à la fin de la section @@ref:nginx@@, avec l'utilisateur qui doit lire la clé ;
le paquet Version Negotiation est décrit avec les en-têtes longs dans la section @@ref:packets@@.
""": """
**Hint 1.** A complete `Caddyfile` is at the end of section @@ref:nginx@@, with the user who must be able to read
the key; the Version Negotiation packet is described with the long headers in section @@ref:packets@@.
""",
        """
**Indice 2.**

- `systemctl` dit seulement que le service a échoué : la raison est dans `journalctl -u caddy -n 5`.
- `open /etc/caddy/www.quic.tp.key: permission denied` : la copie appartient à root. `caddy validate` lancé
  par root répond pourtant `Valid configuration`.
- `listen tcp :80: bind: address already in use` : Caddy veut aussi le port 80, que nginx occupe. Il
  manque le bloc global `auto_https off`, ou le site `:80` du fichier d'origine est resté : remplacez tout
  le contenu de `/etc/caddy/Caddyfile`.
""": """
**Hint 2.**

- `systemctl` only says that the service has failed: the reason is in `journalctl -u caddy -n 5`.
- `open /etc/caddy/www.quic.tp.key: permission denied`: the copy belongs to root. Yet `caddy validate` run
  by root answers `Valid configuration`.
- `listen tcp :80: bind: address already in use`: Caddy also wants port 80, which nginx holds. The global
  block `auto_https off` is missing, or the site `:80` of the original file is still there: replace the
  whole content of `/etc/caddy/Caddyfile`.
""",
        """
**Indice 3.** Sur `web` :

```
cp {cert} {key} /etc/caddy/
chown caddy:caddy /etc/caddy/www.quic.tp.*
```

Tout le contenu de `/etc/caddy/Caddyfile` :

```
{caddyfile}```

puis `systemctl enable caddy && systemctl restart caddy`. Sur `client`, dans un seul terminal :

```
tshark -q -i eth0 -f "udp port 443" -a duration:6 -w /tmp/vn.pcapng &
sleep 2
quic-client vn www.news.tp
wait
tshark -r /tmp/vn.pcapng
```
""": """
**Hint 3.** On `web`:

```
cp {cert} {key} /etc/caddy/
chown caddy:caddy /etc/caddy/www.quic.tp.*
```

The whole content of `/etc/caddy/Caddyfile`:

```
{caddyfile}```

then `systemctl enable caddy && systemctl restart caddy`. On `client`, in a single terminal:

```
tshark -q -i eth0 -f "udp port 443" -a duration:6 -w /tmp/vn.pcapng &
sleep 2
quic-client vn www.news.tp
wait
tshark -r /tmp/vn.pcapng
```
""",
        """
**Indice 1.** Les versions annoncées sont les lignes qui commencent par `0x` dans la réponse affichée par
`quic-client vn`. Pour la version envoyée, comparez-la à cette liste, regardez la forme de ses huit chiffres
hexadécimaux, et cherchez cette forme dans la section @@ref:packets@@.
""": """
**Hint 1.** The versions announced are the lines that start with `0x` in the answer printed by `quic-client vn`. For the
version sent, compare it with this list, look at the pattern of its eight hexadecimal digits, and look for
this pattern in section @@ref:packets@@.
""",
        "Caddy sert www.quic.tp en HTTP/3 sur le port {port}": "Caddy serves www.quic.tp over HTTP/3 on port {port}",
        "versions de ref, version réservée": "versions of ref, reserved version",
    }
}
