"""HTTP lab: reverse proxy, cache, load balancing and high availability in front of a web application.

The company ``shop.tp`` runs its web application on four application servers ``web1`` .. ``web4``
of the private network ``lan`` (``lib/http_backend.py``: the shop on port 8080, its API on 8081,
a TCP banner on 2000; no shell for the students there, ``web4`` reports itself sick).  The
students build what stands between the clients of ``wan`` and those servers:

* on ``proxy``: **nginx** as a reverse proxy (headers, routing by name and path, load balancing,
  TLS termination, access control, rate limiting) and **Varnish** as a cache; Apache
  ``mod_proxy_balancer`` and Caddy as bonus;
* on ``lb1`` / ``lb2``: **HAProxy** (round robin, HTTP health checks, cookie persistence, ACL
  routing, TCP mode, statistics) and **keepalived** (a VRRP virtual address, ``app.shop.tp``).

``client`` is the students' workstation on ``wan``.  The hidden ``probe`` (wan, seven source
addresses) sends the requests of every evaluation: the grading is behavioural, the pages of the
backends telling what each proxy did to a request.  Configuration is only read where behaviour
cannot show it (``backup`` in nginx, the health of the servers in HAProxy and Varnish, what
keepalived tracks).  The state ``final`` applies the reference solution; every question ends
with its solution in an instructor block.

Image: ``sysreseval/proxy13`` (``images/proxy13/Dockerfile``: HAProxy, keepalived, Varnish, socat,
hatop, apache2-utils on the init13 image) for ``proxy``, ``lb1``, ``lb2`` (systemd) and ``client``
(no init); the base13 image for the backends and the probe.
"""

import random
import re
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Dict

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from http_proxy import (
    BACKEND_SICK_FILE,
    backend_config,
    backend_log_cmd,
    banner_cmd,
    distribution,
    field,
    forwarded_for,
    haproxy_pool,
    haproxy_servers,
    haproxy_show_cmd,
    health_checks,
    http_burst,
    http_request,
    install_backend,
    keepalived_tracks,
    parse_backend_log,
    parse_haproxy_stat,
    parse_keepalived_conf,
    parse_nginx_upstreams,
    parse_reply,
    parse_sequence,
    parse_status_burst,
    parse_tcpdump_vrrp,
    parse_varnish_backends,
    request_cmd,
    request_header,
    sequence_cmd,
    servers,
    status_burst_cmd,
    vrrp_capture_cmd,
)
from ips import random_ipv4networks, random_ipv4s
from net_config import NetConfigEntry, set_net_config_entry, set_ip_forward
from openvpn import interface_of_address, parse_ip_addr_json
from state_helpers import setup_simple_tcp_server
from tls import cert_sha256_hex, generate_ca_pem, generate_server_cert_pem, get_tls_server_certificate
from utils import random_password, random_sentence

default_language = "fr"
tr = make_tr(default_language)

title = tr("HTTP : reverse proxy, cache, répartition de charge et haute disponibilité",
           en="HTTP: reverse proxy, cache, load balancing and high availability")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
# The Kathara export would reveal the grader's probe.
export_kathara_project = False
# Every evaluation sends a few hundred requests that show up in the students' logs.
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

DOMAIN = "shop.tp"
SITE = f"www.{DOMAIN}"  # the shop, behind nginx on proxy
API_SITE = f"api.{DOMAIN}"  # its API, behind nginx on proxy
OLD_SITE = f"old.{DOMAIN}"  # the former name of the site: redirected
APP_SITE = f"app.{DOMAIN}"  # the virtual address of the HAProxy pair
INTRANET_SITE = f"intranet.{DOMAIN}"  # a virtual host of the backends, found by hand in part 1
UNKNOWN_SITE = f"nothing.{DOMAIN}"  # a name the proxy must not serve
CA_NAME = "Shop Internal CA"
# The proxy image (images/proxy13: init13 + haproxy, keepalived, varnish), written in full so that
# `sre preload-images` finds it.
PROXY_MACHINE = {
    "image": sre_docker_image("proxy13"),
    "privileged": True,
    "entrypoint": "/sbin/init",
}
SYSTEMD_MACHINES = ["proxy", "lb1", "lb2"]  # real systemd (init13 image): systemctl, journalctl
LOAD_BALANCERS = ["lb1", "lb2"]
BACKENDS = ["web1", "web2", "web3", "web4"]
SICK_BACKEND = "web4"  # its /health page answers 503 from the start
PROBE = "probe"
PROBE_SOURCES = 6  # extra source addresses of the probe (source-hash balancing)
SHOP_PORT = 8080  # the applications of the backends
API_PORT = 8081
BANNER_PORT = 2000  # a plain TCP service of the backends, balanced in TCP mode
VARNISH_PORT = 6081
STATS_PORT = 8404
APACHE_PORT = 8088  # bonus: Apache and Caddy on proxy, next to nginx
CADDY_PORT = 8089
ADMIN_USER = "manager"  # basic authentication of /admin/ (nginx)
STATS_USER = "stats"  # HAProxy statistics page
STICKY_COOKIE = "SRV"
CERT_DIR = "/etc/ssl/shop"  # the certificate of the site, given on proxy, lb1 and lb2
CERT_FILE = f"{CERT_DIR}/{SITE}.crt"
KEY_FILE = f"{CERT_DIR}/{SITE}.key"
CA_TRUST_FILE = "/usr/local/share/ca-certificates/shop-ca.crt"  # trusted by client, probe and the proxies
HAPROXY_PEM = "/etc/haproxy/certs/shop.pem"  # certificate + key in one file, built by the students
WEB_ROOT = "/var/www/shop"  # on proxy: static/ (given) and maintenance.html (to write)
STATIC_FILE = "style.css"
MAINTENANCE_PAGE = "maintenance.html"
HTPASSWD_FILE = "/etc/nginx/htpasswd"
NGINX_HTTP_FILE = "/etc/nginx/conf.d/shop.conf"
NGINX_SNIPPET_FILE = "/etc/nginx/snippets/shop-proxy.conf"
NGINX_SITE_FILE = "/etc/nginx/sites-available/shop"
VCL_FILE = "/etc/varnish/default.vcl"
HAPROXY_FILE = "/etc/haproxy/haproxy.cfg"
KEEPALIVED_FILE = "/etc/keepalived/keepalived.conf"
APACHE_SITE_FILE = "/etc/apache2/sites-available/shop-balancer.conf"
CADDY_FILE = "/etc/caddy/Caddyfile"
OLD_SLUGS = ["summer-sale", "black-friday", "new-arrivals", "clearance", "gift-cards", "winter-deals"]
INTRANET_WORDS = ["heron", "walnut", "copper", "harbor", "meadow", "lantern", "saffron", "glacier", "juniper", "pebble"]
SPOOFED_ADDRESS = "203.0.113.99"  # what the probe pretends to be in forged X-Forwarded-For / X-Real-IP headers
LB_BURST = 24  # requests of a distribution burst through nginx
HA_BURST = 12  # requests of a distribution burst through HAProxy
RATE_BURST = 30  # rapid requests of the rate-limit test
REPORTS_PORT = 8090  # the retired reporting application of web3: nothing listens there (502)
HEALTH_WINDOW = 20  # seconds within which a health check of HAProxy must be found in a backend's log
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

# The sections of Debian's haproxy.cfg the students keep above their own.
HAPROXY_DEBIAN_HEAD = """global
	log /dev/log	local0
	log /dev/log	local1 notice
	chroot /var/lib/haproxy
	stats socket /run/haproxy/admin.sock mode 660 level admin
	stats timeout 30s
	user haproxy
	group haproxy
	daemon
	ca-base /etc/ssl/certs
	crt-base /etc/ssl/private
	ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets

defaults
	log	global
	mode	http
	option	httplog
	option	dontlognull
	timeout connect 5000
	timeout client  50000
	timeout server  50000
	errorfile 400 /etc/haproxy/errors/400.http
	errorfile 403 /etc/haproxy/errors/403.http
	errorfile 408 /etc/haproxy/errors/408.http
	errorfile 500 /etc/haproxy/errors/500.http
	errorfile 502 /etc/haproxy/errors/502.http
	errorfile 503 /etc/haproxy/errors/503.http
	errorfile 504 /etc/haproxy/errors/504.http
"""


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    app_version: str = ""  # part 1: version announced by the X-Powered-By header of the backends
    intranet_secret: str = ""  # part 1: word shown by the virtual host intranet.shop.tp
    old_slug: str = ""  # part 1: /old-page redirects to /catalog/<old_slug>
    form_code: str = ""  # part 1: code to POST to /form
    form_token: str = ""  # part 1: token answered by that POST
    static_token: str = ""  # part 3: content of the static file served by nginx itself
    admin_password: str = ""  # part 6: basic authentication of /admin/
    maintenance_sentence: str = ""  # part 6: sentence of the custom error page
    stats_password: str = ""  # part 8: HAProxy statistics page
    vrrp_id: int = 0  # part 10: virtual router identifier
    vrrp_password: str = ""  # part 10: VRRP authentication
    ca_cert: str = ""  # PEM of the company's internal certification authority
    ca_key: str = ""
    site_cert: str = ""  # PEM of the certificate of www.shop.tp (SAN: api, app)
    site_key: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        data.app_version = f"{random.randint(2, 9)}.{random.randint(0, 19)}.{random.randint(1, 29)}"
        data.intranet_secret = random.choice(INTRANET_WORDS)
        data.old_slug = random.choice(OLD_SLUGS)
        data.form_code = f"{random.randint(1000, 9999)}"
        data.form_token = secrets.token_hex(4)
        data.static_token = secrets.token_hex(6)
        data.admin_password = random_password(10)
        data.maintenance_sentence = " ".join(w.rstrip(",.") for w in random_sentence(4).split())
        data.stats_password = random_password(10)
        data.vrrp_id = random.randint(11, 250)
        data.vrrp_password = random_password(8)
        data.ca_cert, data.ca_key = generate_ca_pem(CA_NAME)
        data.site_cert, data.site_key = generate_server_cert_pem(
            data.ca_cert, data.ca_key, SITE, extra_names=(API_SITE, APP_SITE))
        data.nets.wan, data.nets.lan = random_ipv4networks(
            masks=[24, 24],
            from_private_network=True,
            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")],
        )
        wan = random_ipv4s(data.nets.wan, 6 + PROBE_SOURCES)
        (data.ips.client, data.ips.probe, data.ips.proxy_wan, data.ips.lb1_wan, data.ips.lb2_wan,
         data.ips.vip) = wan[:6]
        for i, address in enumerate(wan[6:], start=1):
            setattr(data.ips, f"probe_s{i}", address)
        (data.ips.proxy_lan, data.ips.lb1_lan, data.ips.lb2_lan, data.ips.web1, data.ips.web2, data.ips.web3,
         data.ips.web4) = random_ipv4s(data.nets.lan, 7)
        return data


def probe_sources(data) -> list:
    """The extra source addresses of the probe (strings)."""
    return [str(getattr(data.ips, f"probe_s{i}").ip) for i in range(1, PROBE_SOURCES + 1)]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        # ab, hatop, curl, Firefox on the students' screen; no init
        "client": {"image": sre_docker_image("proxy13"), "bridged": True, "x11_host": True, "color": "lightyellow"},
        "proxy": {**PROXY_MACHINE, "color": "lightgreen"},
        "lb1": {**PROXY_MACHINE, "color": "lightblue"},
        "lb2": {**PROXY_MACHINE, "color": "lightblue"},
        # The developers' application servers: visible, no shell for the students.
        "web1": {"allow_connection": False, "color": "lightgrey"},
        "web2": {"allow_connection": False, "color": "lightgrey"},
        "web3": {"allow_connection": False, "color": "lightgrey"},
        "web4": {"allow_connection": False, "color": "lightgrey"},
        # Hidden client of the auto-grader.
        "probe": {"hidden": True, "allow_connection": False},
    }
    _network_specs = {"wan": {"color": "lightblue"}, "lan": {"color": "lightgreen"}}
    _topology = {
        "wan": {"client": 0, "probe": 0, "proxy": 0, "lb1": 0, "lb2": 0},
        "lan": {"proxy": 1, "lb1": 1, "lb2": 1, "web1": 0, "web2": 0, "web3": 0, "web4": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config: Dict[str, NetConfigEntry] = {
            "client": [([d.ips.client], [])],
            "probe": [([d.ips.probe] + [getattr(d.ips, f"probe_s{i}") for i in range(1, PROBE_SOURCES + 1)], [])],
            **{m: [([getattr(d.ips, f"{m}_wan")], []), ([getattr(d.ips, f"{m}_lan")], [])] for m in SYSTEMD_MACHINES},
            **{m: [([getattr(d.ips, m)], [])] for m in BACKENDS},
        }

        # The course: one tr() text per section (the lab itself is presented by the first question).
        self.informations = (
            no_tr("## ")
            + title
            + no_tr("\n")
            + tr("**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Le protocole HTTP"), tag="http")
            + tr("""

HTTP est un protocole **requête / réponse** en texte, au-dessus de TCP (port 80) ou de TLS (HTTPS,
port 443). Le client envoie une **ligne de requête** (méthode, cible, version), des **en-têtes**, une
ligne vide et éventuellement un corps ; le serveur répond par une **ligne d'état** (version, code,
raison), des en-têtes, une ligne vide et le corps :

```
GET /catalog/shoes?color=red HTTP/1.1        HTTP/1.1 200 OK
Host: www.example.org                        Content-Type: text/html; charset=utf-8
User-Agent: curl/7.88.1                      Content-Length: 1234
Accept: */*                                  Cache-Control: max-age=60
                                             Set-Cookie: SESSIONID=3f9a; Path=/; HttpOnly
```

| méthode | usage |
|---------|-------|
| `GET`, `HEAD` | lire une ressource (`HEAD` : les en-têtes seuls) ; sans effet de bord, on peut les rejouer |
| `POST` | envoyer des données (formulaire, création) ; non rejouable sans risque |
| `PUT`, `DELETE`, `PATCH` | remplacer, supprimer, modifier (API REST) |
| `OPTIONS` | demander ce que le serveur accepte |

| code | sens | exemples |
|------|------|----------|
| 2xx | succès | `200 OK`, `204 No Content` |
| 3xx | redirection | `301` / `308` (définitive), `302` / `307` (temporaire), avec l'en-tête `Location` ; `304 Not Modified` |
| 4xx | erreur du client | `400`, `401` (authentification demandée), `403` (interdit), `404`, `405` (méthode refusée, en-tête `Allow`), `429` (trop de requêtes) |
| 5xx | erreur du serveur | `500` ; et celles que **produit un mandataire** : `502 Bad Gateway` (le serveur d'application a répondu n'importe quoi ou a refusé la connexion), `503 Service Unavailable` (aucun serveur disponible), `504 Gateway Timeout` (pas de réponse à temps) |

### @@sec:vhost@@ Hôtes virtuels

Une même adresse IP héberge souvent plusieurs sites : le serveur choisit le site d'après l'en-tête
**`Host`** de la requête (obligatoire en HTTP/1.1), et en HTTPS d'après le nom annoncé dans la
poignée de main TLS (**SNI**). Demander `http://192.0.2.10/` et demander `http://www.example.org/`
à la même adresse peuvent donc donner deux pages différentes.

### @@sec:versions@@ Connexions et versions

- **HTTP/1.0** : une connexion TCP par requête.
- **HTTP/1.1** : connexions **persistantes** (*keep-alive*) : plusieurs requêtes se suivent sur la même
  connexion ; `Connection: close` la ferme.
- **HTTP/2** : binaire, plusieurs requêtes **multiplexées** sur une connexion, en pratique seulement
  au-dessus de TLS (négocié par l'extension ALPN, protocole `h2`).
- **HTTP/3** : la même sémantique au-dessus de QUIC (UDP).

Les méthodes, les codes et les en-têtes sont les mêmes dans toutes les versions.

### @@sec:curl@@ curl

`curl` est le client HTTP en ligne de commande ; il affiche le corps de la réponse.

| option | effet |
|--------|-------|
| `-v` | montre la requête envoyée (`>`) et la réponse reçue (`<`), poignée de main TLS comprise |
| `-i` / `-I` | affiche aussi les en-têtes de la réponse / envoie un `HEAD` et n'affiche que les en-têtes |
| `-s -o /dev/null -w '%{http_code}\\n'` | n'affiche que le code de la réponse |
| `-H 'Nom: valeur'` | ajoute ou remplace un en-tête (`-H 'Host: autre.example.org'`) |
| `-X MÉTHODE`, `-d 'a=1&b=2'` | choisit la méthode ; envoie un corps (et passe en `POST`) |
| `-L` | suit les redirections |
| `-b 'nom=valeur'`, `-c fichier` / `-b fichier` | envoie un cookie ; garde et renvoie les cookies reçus |
| `-u login:mot_de_passe` | authentification *Basic* |
| `--resolve nom:port:adresse` | utilise cette adresse pour ce nom, sans DNS (le `Host` et le SNI restent le nom) |
| `-k`, `--cacert fichier` | ne vérifie pas le certificat ; le vérifie avec cette autorité |
| `--http2`, `--compressed` | demande HTTP/2 ; accepte une réponse compressée |
""")
            + info_subtitle(tr("Mandataires : proxy et reverse proxy"), tag="proxies")
            + tr("""

Un **mandataire** (*proxy*) reçoit une requête HTTP et la refait pour le compte d'un autre.

- Le **proxy** tout court (*forward proxy* : squid, tinyproxy) est du côté des **clients** : les postes
  d'une entreprise lui confient leurs requêtes vers l'Internet (filtrage, journalisation, cache).
- Le **reverse proxy** (*mandataire inverse* : nginx, HAProxy, Varnish, Apache, Caddy, Traefik) est du côté
  des **serveurs** : les clients croient parler au site, le reverse proxy transmet aux **serveurs
  d'application** (*backends*, *upstreams*), qui ne sont pas joignables directement.

```
client ──HTTP(S)──▶ reverse proxy ──HTTP──▶ serveur d'application 1
                    (adresse publique)  ╲──▶ serveur d'application 2
```

Ce qu'on confie à un reverse proxy : un **point d'entrée unique** pour plusieurs sites et
applications (aiguillage par nom et par chemin), la **terminaison TLS**, le **cache**, la
compression, la **répartition de charge** et la tolérance aux pannes, le contrôle d'accès et la
limitation de débit, le masquage de l'architecture interne.

Un mandataire travaille à l'une de ces deux couches :

- **couche 7** (HTTP) : il lit la requête, peut choisir le serveur d'après le nom, le chemin ou un cookie,
  ajouter des en-têtes, mettre en cache ;
- **couche 4** (TCP) : il relaie des connexions sans les comprendre (n'importe quel protocole, TLS
  non déchiffré), et ne choisit que d'après les adresses et les ports.

### @@sec:forwarded@@ Ce que voit le serveur d'application

Derrière un reverse proxy, la connexion TCP que reçoit le serveur d'application **vient du
mandataire** : son journal ne contient plus que l'adresse du proxy. Le mandataire transmet donc ce
qu'il sait dans des en-têtes :

| en-tête | contenu |
|---------|---------|
| `X-Forwarded-For` | l'adresse du client ; chaque mandataire traversé **ajoute** celle de son interlocuteur : `client, proxy1` |
| `X-Real-IP` | l'adresse du client vue par le premier mandataire (une seule valeur) |
| `X-Forwarded-Proto` | `http` ou `https` : le protocole utilisé par le client (le backend, lui, ne voit que du HTTP) |
| `X-Forwarded-Host`, `Host` | le nom demandé par le client ; `Host` doit être **transmis tel quel** si l'application distingue ses sites |
| `Forwarded` | la forme normalisée (RFC 7239) : `Forwarded: for=192.0.2.7;proto=https` |
| `Via` | la liste des mandataires traversés |

Ces en-têtes sont de simples lignes de texte : **un client peut les envoyer lui-même**. Une
application ne doit croire que ce qu'a écrit son propre mandataire : le **dernier** élément de
`X-Forwarded-For`, ou un `X-Real-IP` que le mandataire **remplace** toujours.
""")
            + info_subtitle(tr("nginx en reverse proxy"), tag="nginx")
            + tr("""

La configuration de nginx est faite de **directives** (`nom valeur;`) rangées dans des **contextes**
emboîtés : `http { ... }` contient des `server { ... }` (un site), qui contiennent des
`location { ... }` (une partie du site). Sur les machines du TP (le paquet de nginx.org, rangé
comme celui de Debian) :

| fichier | rôle |
|---------|------|
| `/etc/nginx/nginx.conf` | fichier principal ; inclut les suivants **dans** le contexte `http` |
| `/etc/nginx/conf.d/*.conf` | ce qui se déclare au niveau `http` (`upstream`, zones...) |
| `/etc/nginx/sites-available/` | un fichier par site ; il est actif s'il a un lien dans `sites-enabled/` (`ln -s`) |
| `/etc/nginx/snippets/` | morceaux à inclure (`include snippets/x.conf;`) |
| `/var/log/nginx/access.log`, `error.log` | journaux |

`nginx -t` vérifie la configuration, `systemctl reload nginx` l'applique sans couper les connexions,
`nginx -T` affiche la configuration complète telle que nginx la lit. Le site `default` livré dans
`sites-enabled/` est à retirer quand on installe les siens.

### @@sec:nginx-select@@ Quel `server`, quel `location` ?

Pour une requête, nginx choisit d'abord le **`server`** : parmi ceux qui écoutent sur l'adresse et le
port de la connexion (`listen`), celui dont `server_name` correspond à l'en-tête `Host` ; si aucun ne
correspond, le **serveur par défaut** de ce port (`listen 80 default_server;`, sinon le premier
déclaré). Un serveur par défaut qui ne sert rien évite de répondre à n'importe quel nom :

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;              # 444 : nginx ferme la connexion sans répondre
}
```

Puis il choisit le **`location`** : une correspondance exacte (`location = /x`) l'emporte ; sinon le
plus long **préfixe** (`location /images/`), sauf si une expression régulière (`location ~ \\.php$`)
correspond (un préfixe marqué `^~` empêche ce test).

### @@sec:proxy-pass@@ `proxy_pass` et les en-têtes

```nginx
server {
    listen 80;
    server_name www.example.org;

    location / {
        proxy_pass http://192.0.2.21:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

- Par défaut nginx envoie au backend `Host: <ce qui suit proxy_pass>`, en HTTP/1.1 (en HTTP/1.0, avec
  `Connection: close`, avant nginx 1.29.7) : `proxy_set_header Host $host;` transmet le nom demandé par
  le client.
- `$remote_addr` est l'adresse du client ; `$proxy_add_x_forwarded_for` vaut l'en-tête
  `X-Forwarded-For` reçu suivi de `$remote_addr` ; `$scheme` vaut `http` ou `https` ; `$request_uri`
  est le chemin demandé avec ses paramètres.
- Les `proxy_set_header` écrits dans un `server` valent pour ses `location`, **sauf** ceux qui en
  déclarent eux-mêmes : mieux vaut les regrouper dans un fichier inclus.
- `proxy_hide_header X-Powered-By;` retire un en-tête de la réponse du backend ; `server_tokens off;`
  (contexte `http`) retire la version de nginx de l'en-tête `Server` et des pages d'erreur.

**Avec ou sans chemin après `proxy_pass`.** Sans chemin (`proxy_pass http://backend;`) la requête est
transmise telle quelle. Avec un chemin, même réduit à `/`, la partie du chemin qui correspond au
`location` est **remplacée** :

```nginx
location /blog/ { proxy_pass http://192.0.2.22:8080; }    # /blog/a  ->  /blog/a
location /blog/ { proxy_pass http://192.0.2.22:8080/; }   # /blog/a  ->  /a
```

**Sans mandater.** `return 301 https://www.example.org$request_uri;` redirige ; `root /var/www/site;`
sert des fichiers du disque (`/static/a.css` → `/var/www/site/static/a.css`), et `expires 1h;` leur
ajoute les en-têtes `Expires` et `Cache-Control: max-age=3600`.
""")
            + info_subtitle(tr("Répartition de charge"), tag="lb")
            + tr("""

Plusieurs serveurs d'application identiques derrière un **répartiteur** (*load balancer*) : on
ajoute de la capacité en ajoutant des serveurs, et la panne de l'un d'eux ne coupe pas le service.

### @@sec:lb-algo@@ Algorithmes

| algorithme | principe | nginx | HAProxy |
|------------|----------|-------|---------|
| tourniquet (*round robin*) | chacun son tour | par défaut | `balance roundrobin` |
| pondéré | proportionnel à un poids (serveurs inégaux) | `weight=3` | `weight 3` |
| moins de connexions | le serveur le moins occupé (requêtes de durées inégales) | `least_conn;` | `balance leastconn` |
| hachage de la source | une adresse cliente va toujours au même serveur | `ip_hash;` | `balance source` |
| hachage de l'URL | une URL va toujours au même serveur (caches) | `hash $request_uri consistent;` | `balance uri` |

### @@sec:health@@ Tests de vie

- **Passifs** : le répartiteur constate les échecs des vraies requêtes (connexion refusée, délai
  dépassé), écarte le serveur un moment et rejoue la requête ailleurs. Un client a quand même attendu.
- **Actifs** : le répartiteur interroge lui-même chaque serveur à intervalle régulier, au niveau
  TCP (le port répond-il ?) ou HTTP (une page de santé, `GET /health`, répond-elle `200` ?). Un serveur
  est retiré après *n* échecs (`fall`) et remis après *m* succès (`rise`). Le test HTTP détecte une
  application en panne **dont le port répond encore**.

### @@sec:sticky@@ Persistance de session

Si l'application garde la session d'un utilisateur **dans la mémoire d'un serveur**, les requêtes
suivantes de cet utilisateur doivent revenir au même serveur, sinon il est « déconnecté » une fois
sur deux. Solutions : le hachage de la source (fragile : tout un site derrière un NAT va au même
serveur), un **cookie** que le répartiteur pose pour désigner le serveur, ou mieux, des sessions
partagées (base de données, Redis) qui rendent les serveurs interchangeables.

### @@sec:nginx-lb@@ Avec nginx : `upstream`

```nginx
upstream app {                      # contexte http (conf.d/)
    server 192.0.2.21:8080 weight=2;
    server 192.0.2.22:8080;
    server 192.0.2.23:8080 backup;  # ne sert que si les autres sont en panne
    keepalive 16;                   # connexions gardées ouvertes vers les serveurs
}
server {
    location / {
        proxy_pass http://app;
        proxy_http_version 1.1;          # avec keepalive ; par défaut depuis nginx 1.29.7
        proxy_set_header Connection "";
    }
}
```

Les tests de vie de nginx (version libre) sont **passifs** : après un échec (connexion refusée,
**délai dépassé**) le serveur est écarté 10 s (`max_fails=1 fail_timeout=10s`, valeurs par défaut) et
la requête est rejouée sur le serveur suivant (`proxy_next_upstream`). Quand tous les serveurs sont
écartés, nginx répond `502` et note `no live upstreams` dans `error.log`. Les tests actifs sont
réservés à la version commerciale : c'est une des raisons de préférer HAProxy pour ce rôle.
""")
            + info_subtitle(tr("Terminaison TLS"), tag="tls")
            + tr("""

Le reverse proxy porte le **certificat** du site et déchiffre : c'est la **terminaison TLS**. Les
serveurs d'application reçoivent du HTTP en clair sur le réseau interne, et un seul endroit gère
les certificats. (Autres choix : rechiffrer vers les backends ; ou relayer le TLS sans le
déchiffrer, en couche 4, quand le backend doit garder sa clé.)

```nginx
server {
    listen 443 ssl http2;
    server_name www.example.org;
    ssl_certificate     /etc/ssl/site/www.example.org.crt;   # certificat (+ intermédiaires)
    ssl_certificate_key /etc/ssl/site/www.example.org.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
    ...
}
server {
    listen 80;
    server_name www.example.org;
    return 301 https://$host$request_uri;
}
```

- La redirection `80 → 443` garde le chemin et les paramètres.
- **HSTS** (`Strict-Transport-Security`) demande au navigateur de ne plus jamais utiliser HTTP pour
  ce nom pendant la durée indiquée ; `always` l'ajoute aussi aux réponses d'erreur.
- `X-Forwarded-Proto: https` dit à l'application que le client est en HTTPS, pour qu'elle ne
  fabrique pas de liens ou de redirections en `http://`.
- `http2` sur la ligne `listen` active HTTP/2.
- Vérifier : `curl -v --cacert ca.crt https://www.example.org/`,
  `openssl s_client -connect adresse:443 -servername www.example.org`.
""")
            + info_subtitle(tr("Protéger et fiabiliser"), tag="protect")
            + tr("""

**Authentification *Basic*.** Le serveur répond `401` avec `WWW-Authenticate: Basic` ; le client
renvoie `Authorization: Basic <login:mot de passe en base64>` : à n'utiliser que sur HTTPS.

```nginx
location /admin/ {
    auth_basic "Administration";
    auth_basic_user_file /etc/nginx/htpasswd;     # htpasswd -c /etc/nginx/htpasswd alice
    proxy_pass http://app;
}
```

**Filtrage par adresse.** `allow 192.0.2.7; deny all;` (dans l'ordre, la première règle qui
correspond l'emporte ; refus : `403`). Exemple : la page d'état de nginx, `stub_status;`.

**Limitation de débit.** Une zone de mémoire partagée compte les requêtes par clé (ici l'adresse du
client) :

```nginx
limit_req_zone $binary_remote_addr zone=perip:10m rate=5r/s;    # contexte http
location /api/ {
    limit_req zone=perip burst=5 nodelay;     # 5 requêtes d'avance tolérées, servies sans attente
    limit_req_status 429;                     # 503 par défaut
    proxy_pass http://api;
}
```

**Délais et pages d'erreur.** `proxy_connect_timeout` et `proxy_read_timeout` (60 s par défaut)
bornent l'attente du backend : au-delà, nginx répond `504` (après avoir essayé les autres serveurs de
l'`upstream`). Un backend qui refuse la connexion donne `502`. `error_page` remplace les pages
d'erreur brutes :

```nginx
proxy_read_timeout 3s;
error_page 502 503 504 /maintenance.html;
location = /maintenance.html { root /var/www/site; internal; }   # internal : pas accessible directement
```

**Compression.** `gzip on;` (en commentaire dans le `nginx.conf` du paquet : à écrire au niveau
`http`, `server` ou `location`) ne compresse que `text/html` :
`gzip_types text/plain application/json text/css;` étend la liste. Le client doit avoir envoyé
`Accept-Encoding: gzip` ; la réponse porte alors `Content-Encoding: gzip`.
""")
            + info_subtitle(tr("Cache HTTP et Varnish"), tag="cache")
            + tr("""

Un **cache partagé**, placé devant l'application, garde les réponses et les ressert sans la
déranger. Ce sont les en-têtes de la réponse qui disent ce qui est permis :

| en-tête | sens |
|---------|------|
| `Cache-Control: max-age=60` | réponse réutilisable pendant 60 s (`s-maxage` : valeur pour les caches partagés) |
| `Cache-Control: private` | propre à un utilisateur : interdite aux caches partagés |
| `Cache-Control: no-store` | ne jamais garder |
| `Expires` | l'ancienne forme, une date |
| `ETag`, `Last-Modified` | permettent de **revalider** (`If-None-Match` → `304 Not Modified`) |
| `Vary: Accept-Encoding` | la réponse dépend de cet en-tête de la requête |
| `Age` | ajouté par le cache : âge de la réponse servie, en secondes |

Un cache partagé ne doit **jamais** servir à un utilisateur la page d'un autre : par prudence, une
requête portant `Cookie` ou `Authorization`, ou une réponse portant `Set-Cookie`, n'est pas mise
en cache. C'est aussi ce qui rend un cache inefficace quand l'application pose un cookie sur toutes
ses pages.

### @@sec:varnish@@ Varnish

Varnish est un reverse proxy **spécialisé dans le cache**, en mémoire. Sous Debian il écoute sur le
port **6081** (unité `varnish.service`) et lit `/etc/varnish/default.vcl`. Il ne fait pas de TLS :
on place un terminateur TLS (nginx, HAProxy) devant lui. Sa configuration est un programme, en
**VCL** : des déclarations, puis des sous-routines appelées aux étapes du traitement d'une requête.

```vcl
vcl 4.1;
import directors;

probe health { .url = "/health"; .interval = 2s; .timeout = 1s; .window = 3; .threshold = 2; }
backend app1 { .host = "192.0.2.21"; .port = "8080"; .probe = health; }
backend app2 { .host = "192.0.2.22"; .port = "8080"; .probe = health; }
acl purgers { "localhost"; "192.0.2.7"; }

sub vcl_init {                                # au chargement : un répartiteur
    new pool = directors.round_robin();
    pool.add_backend(app1);
    pool.add_backend(app2);
}
sub vcl_recv {                                # à l'arrivée de la requête
    set req.backend_hint = pool.backend();
    if (req.method == "PURGE") {
        if (!client.ip ~ purgers) { return (synth(405, "Not allowed")); }
        return (purge);                       # retire la page du cache
    }
    if (req.url ~ "^/images/") { unset req.http.Cookie; }
}
sub vcl_backend_response {                    # à la réponse du backend
    if (bereq.url ~ "^/images/") { unset beresp.http.Set-Cookie; set beresp.ttl = 1h; }
}
sub vcl_deliver {                             # avant d'envoyer au client
    if (obj.hits > 0) { set resp.http.X-Cache = "HIT"; } else { set resp.http.X-Cache = "MISS"; }
}
```

Après vos sous-routines s'exécute le **VCL intégré**, qui applique les règles de prudence : dans
`vcl_recv`, une requête qui n'est pas un `GET` / `HEAD` ou qui porte `Cookie` / `Authorization` va
directement au backend (*pass*) ; dans `vcl_backend_response`, une réponse avec `Set-Cookie`, ou avec
`Cache-Control: private`, `no-cache` ou `no-store`, n'est pas gardée. La durée de vie vient de
`s-maxage`, `max-age` ou `Expires`, sinon **120 s** par défaut. Pour mettre en cache des pages
publiques qu'un cookie inutile « empoisonne », on retire le cookie de la requête et le `Set-Cookie`
de la réponse, **pour ces pages seulement**.

- Une réponse servie du cache porte `Age:` > 0 et deux numéros dans `X-Varnish:` (la requête, et
  celle qui avait rempli le cache).
- `systemctl reload varnish` recharge le VCL sans vider le cache (`restart` le vide) ;
  `varnishadm backend.list` montre l'état des backends ; `varnishlog -g request` suit une requête
  pas à pas ; `varnishstat` donne les compteurs (`cache_hit`, `cache_miss`).
- nginx sait aussi faire du cache (`proxy_cache_path`, `proxy_cache`, variable
  `$upstream_cache_status`), plus simplement et sur disque.
""")
            + info_subtitle(tr("HAProxy"), tag="haproxy")
            + tr("""

HAProxy est un répartiteur de charge (couches 4 et 7). Son fichier `/etc/haproxy/haproxy.cfg` est
fait de sections : `global` (le processus), `defaults` (valeurs communes), puis des **`frontend`**
(ce qui écoute), des **`backend`** (des groupes de serveurs) ou des **`listen`** (les deux en un).
On garde les sections `global` et `defaults` de Debian. `haproxy -c -f /etc/haproxy/haproxy.cfg`
vérifie le fichier, `systemctl reload haproxy` l'applique ; journal : `/var/log/haproxy.log`.

### @@sec:haproxy-lb@@ Répartition et tests de vie

```haproxy
frontend www
    bind *:80
    option forwardfor                  # ajoute X-Forwarded-For
    default_backend app

backend app
    balance roundrobin
    option httpchk GET /health         # test de vie HTTP...
    http-check expect status 200       # ...réussi si la réponse est 200
    default-server check inter 2s fall 2 rise 2
    server app1 192.0.2.21:8080 weight 2
    server app2 192.0.2.22:8080
    server app3 192.0.2.23:8080 backup
```

`check` active le test de vie du serveur : sans `option httpchk`, une simple connexion TCP ;
`option httpchk` seul envoie `OPTIONS /`. `inter` est l'intervalle, `fall` / `rise` les nombres
d'échecs et de succès qui font retirer ou remettre le serveur.

### @@sec:haproxy-l7@@ Persistance et aiguillage

```haproxy
backend app
    cookie SRV insert indirect nocache     # HAProxy pose le cookie SRV=<valeur du serveur>
    server app1 192.0.2.21:8080 check cookie app1
    server app2 192.0.2.22:8080 check cookie app2

frontend www
    acl is_api path_beg /api/              # ACL : une condition nommée
    acl is_static hdr(host) -i static.example.org
    use_backend api if is_api
    default_backend app
```

Avec `insert`, HAProxy ajoute un `Set-Cookie` à la première réponse ; les requêtes qui reviennent
avec ce cookie vont au serveur désigné tant qu'il est en vie. `indirect` retire le cookie de la
requête transmise au serveur, `nocache` empêche un cache de garder la réponse qui le pose.
D'autres critères d'ACL : `hdr(host)`, `path_end`, `src`, `method`, `ssl_fc` (la connexion du client
est en TLS).

### @@sec:haproxy-tcp@@ Mode TCP et TLS

```haproxy
listen ldap
    bind *:389
    mode tcp                               # couche 4 : n'importe quel protocole
    balance source
    server s1 192.0.2.31:389 check
    server s2 192.0.2.32:389 check

frontend www
    bind *:443 ssl crt /etc/haproxy/certs/site.pem
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
```

Pour la terminaison TLS, HAProxy veut **un seul fichier PEM** contenant le certificat (et ses
intermédiaires) **puis la clé privée** : `cat site.crt site.key > site.pem` (droits `600`).

### @@sec:haproxy-stats@@ Statistiques et pilotage

```haproxy
listen stats
    bind *:8404
    stats enable
    stats uri /stats
    stats refresh 5s
    stats auth admin:motdepasse
```

La page montre l'état de chaque serveur (vert : `UP`, rouge : `DOWN`), le résultat de son dernier
test (`L7OK/200`, `L7STS/503`, `L4CON`...) et ses compteurs ; `/stats;csv` en donne la forme CSV.
La **socket d'administration** (`stats socket` de la section `global`) pilote HAProxy sans le
recharger :

```
echo "show stat" | socat stdio /run/haproxy/admin.sock
echo "set server app/app2 state drain" | socat stdio /run/haproxy/admin.sock    # drain, maint, ready
hatop -s /run/haproxy/admin.sock
```

`drain` laisse finir les sessions en cours sans en accepter de nouvelles : c'est ainsi qu'on sort un
serveur pour une mise à jour.
""")
            + info_subtitle(tr("Haute disponibilité : VRRP et keepalived"), tag="vrrp")
            + tr("""

Le répartiteur est devenu le **point de défaillance unique**. On en installe deux, identiques, qui
se partagent une **adresse IP virtuelle** : c'est elle que les clients (le DNS) connaissent.

**VRRP** : les routeurs d'un même groupe (`virtual_router_id`, de 1 à 255) ont chacun une
**priorité**. Le **maître** porte l'adresse virtuelle et envoie une annonce toutes les `advert_int`
secondes (IP protocole 112, multidiffusion `224.0.0.18`). Si les annonces cessent (environ trois
intervalles), le secours de plus haute priorité devient maître : il configure l'adresse sur son
interface et envoie des **ARP gratuits** pour que les voisins apprennent sa nouvelle adresse MAC.
Quand l'ancien maître revient, il reprend l'adresse (*préemption*).

```
vrrp_script chk_service {                 # un test local : code de retour 0 = sain
    script "/usr/bin/pgrep -x nginx"
    interval 2
    fall 2
    rise 2
}
vrrp_instance VI_1 {
    state MASTER                          # BACKUP sur l'autre machine
    interface eth0
    virtual_router_id 51                  # le même sur les deux
    priority 150                          # plus bas sur l'autre (100)
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass secret                  # 8 caractères au plus, le même sur les deux
    }
    virtual_ipaddress {
        192.0.2.100/24
    }
    track_script {
        chk_service                       # test en échec : la machine cède l'adresse
    }
}
```

`/etc/keepalived/keepalived.conf` n'existe pas à l'installation. Sans `track_script`, keepalived
ne surveille que lui-même : le service peut être arrêté et l'adresse rester sur la machine.
Vérifier : `ip addr show eth0` (qui porte l'adresse ?), `tcpdump -n -i eth0 vrrp` (qui annonce, avec
quelle priorité ?), `journalctl -u keepalived` (`Entering MASTER STATE`, `Entering BACKUP STATE`,
`Entering FAULT STATE`). Un service qui écoute sur `*:80` reçoit les connexions destinées à l'adresse
virtuelle dès qu'elle arrive sur la machine.
""")
            + info_subtitle(tr("Autres outils, mesures"), tag="others")
            + tr("""

**Apache** fait aussi reverse proxy et répartiteur, avec les modules `proxy`, `proxy_http`,
`proxy_balancer` et `lbmethod_byrequests` (`a2enmod`) ; le port d'écoute se règle dans
`/etc/apache2/ports.conf` :

```apache
<VirtualHost *:8088>
    ProxyPreserveHost On                  # transmet le Host du client
    <Proxy "balancer://app">
        BalancerMember "http://192.0.2.21:8080"
        BalancerMember "http://192.0.2.22:8080"
    </Proxy>
    ProxyPass        "/" "balancer://app/"
    ProxyPassReverse "/" "balancer://app/"
</VirtualHost>
```

**Caddy** vise la simplicité (et obtient seul ses certificats sur l'Internet) ; tout tient dans
`/etc/caddy/Caddyfile` :

```
:8089 {
    reverse_proxy 192.0.2.21:8080 192.0.2.22:8080 {
        lb_policy round_robin
    }
}
```

Apache et Caddy ajoutent `X-Forwarded-For` d'eux-mêmes. **Traefik** et **Envoy** se configurent
dynamiquement à partir d'un orchestrateur de conteneurs ; **squid** et **tinyproxy** sont des proxys
côté clients.

### @@sec:measure@@ Mesurer et observer

- `ab -n 1000 -c 20 http://site/` (Apache Bench) envoie 1000 requêtes, 20 à la fois, et donne le
  débit et les temps de réponse ; à comparer avec et sans cache.
- `curl -s -o /dev/null -w '%{http_code} %{time_total}s\\n' URL` : le code et la durée d'une requête.
- Les journaux : `/var/log/nginx/access.log` et `error.log` (les erreurs `upstream`),
  `/var/log/haproxy.log`, `varnishlog`, et le journal des serveurs d'application, où l'on vérifie
  l'adresse du client transmise par le mandataire.
""")
        )

    # -- names, addresses, files given at the start ---------------------------

    def _ip(self, name: str) -> str:
        return str(getattr(self.data.ips, name).ip)

    def _hosts(self, machine: str) -> str:
        """/etc/hosts of *machine*: the public names on the machines of wan, the backends on those of lan."""
        lines = ["127.0.0.1\tlocalhost", f"127.0.1.1\t{machine}"]
        if machine not in BACKENDS:
            lines += [
                f"{self._ip('proxy_wan')}\t{SITE} {API_SITE} {OLD_SITE} proxy",
                f"{self._ip('vip')}\t{APP_SITE}",
                f"{self._ip('lb1_wan')}\tlb1",
                f"{self._ip('lb2_wan')}\tlb2",
                f"{self._ip('client')}\tclient",
            ]
        if machine in SYSTEMD_MACHINES or machine in BACKENDS:
            lines += [f"{self._ip(m)}\t{m}" for m in BACKENDS]
        return "\n".join(lines) + "\n"

    def _backend_config(self, machine: str) -> dict:
        d = self.data
        return backend_config(
            machine, {SHOP_PORT: "shop", API_PORT: "api"}, version=d.app_version,
            vhosts={INTRANET_SITE: d.intranet_secret}, old_slug=d.old_slug,
            form_code=d.form_code, form_token=d.form_token)

    def _static_file(self) -> str:
        return (f"/* {SITE}: a static file served by the reverse proxy itself */\n"
                "body { font-family: sans-serif; }\n"
                f"/* STATIC_TOKEN={self.data.static_token} */\n")

    # -- reference solution: nginx (proxy) --------------------------------------

    def _solution_nginx_snippet(self, part: int = 6) -> str:
        """snippets/shop-proxy.conf: what every proxied location sends to the backends (part 2;
        the two keep-alive lines come with the upstream of part 4)."""
        lines = [
            "proxy_set_header Host $host;",
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
            "proxy_hide_header X-Powered-By;",
        ]
        if part >= 4:
            lines += ["proxy_http_version 1.1;", 'proxy_set_header Connection "";']
        return "\n".join(lines) + "\n"

    def _solution_nginx_http(self, part: int = 6) -> str:
        """conf.d/shop.conf (http context) as it stands after *part*."""
        text = "server_tokens off;\n"
        if part >= 4:
            text += f"""
upstream shop_app {{
    server web1:{SHOP_PORT} weight=2;
    server web2:{SHOP_PORT};
    server web3:{SHOP_PORT} backup;
    keepalive 16;
}}

upstream shop_api {{
    server web2:{API_PORT};
    server web3:{API_PORT};
}}
"""
        if part >= 6:
            text += "\nlimit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;\n"
        return text

    def _solution_nginx_site(self, part: int = 7) -> str:
        """sites-available/shop as it stands after *part* (2 to 6; 7 adds the bonus location that
        sends the catalog through Varnish)."""
        app = "http://shop_app" if part >= 4 else f"http://web1:{SHOP_PORT}"
        api = "http://shop_api" if part >= 4 else f"http://web2:{API_PORT}"
        tls = part >= 5
        scheme = "https" if tls else "http"
        limit = "        limit_req zone=api burst=5 nodelay;\n        limit_req_status 429;\n" if part >= 6 else ""
        include = f"    include {NGINX_SNIPPET_FILE};\n"
        blocks = ["# unknown names: nothing is served\nserver {\n    listen 80 default_server;\n"
                  + ("    listen 443 ssl default_server;\n    ssl_reject_handshake on;\n" if tls else "")
                  + "    server_name _;\n    return 444;\n}\n"]
        if tls:
            blocks.append(f"# {SITE} in clear: everything goes to HTTPS\nserver {{\n    listen 80;\n"
                          f"    server_name {SITE};\n    return 301 https://$host$request_uri;\n}}\n")
        if part >= 3:
            blocks.append(f"# the former name of the site\nserver {{\n    listen 80;\n    server_name {OLD_SITE};\n"
                          f"    return 301 {scheme}://{SITE}$request_uri;\n}}\n")
            blocks.append(f"# the API under its own name\nserver {{\n    listen 80;\n    server_name {API_SITE};\n"
                          + include
                          + f"    location / {{\n{limit}        proxy_pass {api};\n    }}\n}}\n")
        www = f"# the shop\nserver {{\n"
        if tls:
            www += (f"    listen 443 ssl http2;\n    server_name {SITE};\n"
                    f"    ssl_certificate     {CERT_FILE};\n    ssl_certificate_key {KEY_FILE};\n"
                    '    add_header Strict-Transport-Security "max-age=31536000" always;\n')
        else:
            www += f"    listen 80;\n    server_name {SITE};\n"
        www += include
        if part >= 6:
            www += ("    gzip on;\n"
                    "    gzip_types text/plain application/json;\n"
                    "    proxy_read_timeout 3s;\n"
                    f"    error_page 502 503 504 /{MAINTENANCE_PAGE};\n")
        www += f"\n    location / {{\n        proxy_pass {app};\n    }}\n"
        if part >= 3:
            www += (f"    location /api/ {{\n{limit}        proxy_pass {api};\n    }}\n"
                    f"    location /static/ {{\n        root {WEB_ROOT};\n        expires 1h;\n    }}\n"
                    f"    location /legacy/ {{\n        proxy_pass {app}/;\n    }}\n")
        if part >= 6:
            www += (f'    location /admin/ {{\n        auth_basic "Shop administration";\n'
                    f"        auth_basic_user_file {HTPASSWD_FILE};\n        proxy_pass {app};\n    }}\n"
                    f"    location = /nginx_status {{\n        stub_status;\n        allow {self._ip('client')};\n"
                    "        deny all;\n    }\n"
                    f"    location /reports/ {{\n        proxy_pass http://web3:{REPORTS_PORT};\n    }}\n"
                    f"    location = /{MAINTENANCE_PAGE} {{\n        root {WEB_ROOT};\n        internal;\n    }}\n")
        if part >= 7:
            www += f"    location /catalog/ {{\n        proxy_pass http://127.0.0.1:{VARNISH_PORT};\n    }}\n"
        www += "}\n"
        blocks.append(www)
        return "\n".join(blocks)

    def _solution_maintenance_page(self) -> str:
        return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Maintenance</title></head>\n"
                f"<body><h1>{self.data.maintenance_sentence}</h1></body></html>\n")

    def _solution_nginx_commands(self) -> list:
        return [
            "rm -f /etc/nginx/sites-enabled/default",
            f"ln -sf {NGINX_SITE_FILE} /etc/nginx/sites-enabled/shop",
            f"htpasswd -bc {HTPASSWD_FILE} {ADMIN_USER} '{self.data.admin_password}' 2>&1",
            "nginx -t 2>&1 && systemctl restart nginx 2>&1",
        ]

    # -- reference solution: Varnish (proxy) ----------------------------------

    def _solution_vcl(self) -> str:
        return f"""vcl 4.1;

import directors;

probe health {{
    .url = "/health";
    .interval = 2s;
    .timeout = 1s;
    .window = 3;
    .threshold = 2;
}}

backend web1 {{ .host = "web1"; .port = "{SHOP_PORT}"; .probe = health; }}
backend web2 {{ .host = "web2"; .port = "{SHOP_PORT}"; .probe = health; }}

acl purgers {{
    "localhost";
}}

sub vcl_init {{
    new shop = directors.round_robin();
    shop.add_backend(web1);
    shop.add_backend(web2);
}}

sub vcl_recv {{
    set req.backend_hint = shop.backend();
    if (req.method == "PURGE") {{
        if (!client.ip ~ purgers) {{
            return (synth(405, "Purge not allowed"));
        }}
        return (purge);
    }}
    if (req.url ~ "^/catalog/") {{
        unset req.http.Cookie;
    }}
}}

sub vcl_backend_response {{
    if (bereq.url ~ "^/catalog/") {{
        unset beresp.http.Set-Cookie;
        set beresp.ttl = 1m;
    }}
}}

sub vcl_deliver {{
    if (obj.hits > 0) {{
        set resp.http.X-Cache = "HIT";
    }} else {{
        set resp.http.X-Cache = "MISS";
    }}
}}
"""

    # -- reference solution: HAProxy and keepalived (lb1, lb2) -----------------

    def _solution_haproxy_sections(self, part: int = 9) -> str:
        """The students' sections of haproxy.cfg as they stand after *part* (8 or 9)."""
        d = self.data
        advanced = part >= 9
        frontend = "frontend shop\n    bind *:80\n"
        if advanced:
            frontend += f"    bind *:443 ssl crt {HAPROXY_PEM}\n"
        frontend += "    option forwardfor\n"
        if advanced:
            frontend += ("    http-request set-header X-Forwarded-Proto https if { ssl_fc }\n"
                         "    http-request set-header X-Forwarded-Proto http if !{ ssl_fc }\n"
                         "    acl is_api path_beg /api/\n"
                         "    use_backend api if is_api\n")
        frontend += "    default_backend app\n"
        app = ("backend app\n    balance roundrobin\n    option httpchk GET /health\n"
               "    http-check expect status 200\n")
        if advanced:
            app += f"    cookie {STICKY_COOKIE} insert indirect nocache\n"
        app += "    default-server check inter 2s fall 2 rise 2\n"
        for m in BACKENDS:
            app += f"    server {m} {m}:{SHOP_PORT}" + (f" cookie {m}\n" if advanced else "\n")
        sections = [frontend, app]
        if advanced:
            sections.append("backend api\n    balance roundrobin\n    option httpchk GET /health\n"
                            "    http-check expect status 200\n"
                            "    default-server check inter 2s fall 2 rise 2\n"
                            f"    server web2 web2:{API_PORT}\n    server web3 web3:{API_PORT}\n")
            sections.append(f"listen banner\n    bind *:{BANNER_PORT}\n    mode tcp\n    option tcplog\n"
                            "    balance source\n    default-server check inter 2s fall 2 rise 2\n"
                            + "".join(f"    server {m} {m}:{BANNER_PORT}\n" for m in BACKENDS[:3]))
        sections.append(f"listen stats\n    bind *:{STATS_PORT}\n    stats enable\n    stats uri /stats\n"
                        f"    stats refresh 5s\n    stats auth {STATS_USER}:{d.stats_password}\n")
        return "\n".join(sections)

    def _solution_haproxy(self, part: int = 9) -> str:
        return HAPROXY_DEBIAN_HEAD + "\n" + self._solution_haproxy_sections(part)

    def _solution_haproxy_pem_command(self) -> str:
        return (f"mkdir -p /etc/haproxy/certs && cat {CERT_FILE} {KEY_FILE} > {HAPROXY_PEM}"
                f" && chmod 600 {HAPROXY_PEM}")

    def _solution_keepalived(self, machine: str) -> str:
        d = self.data
        master = machine == "lb1"
        return f"""global_defs {{
    router_id {machine}
    script_user root
}}

vrrp_script chk_haproxy {{
    script "/usr/bin/pgrep -x haproxy"
    interval 2
    fall 2
    rise 2
}}

vrrp_instance SHOP {{
    state {"MASTER" if master else "BACKUP"}
    interface eth0
    virtual_router_id {d.vrrp_id}
    priority {150 if master else 100}
    advert_int 1
    authentication {{
        auth_type PASS
        auth_pass {d.vrrp_password}
    }}
    virtual_ipaddress {{
        {d.ips.vip.ip}/{d.nets.wan.prefixlen}
    }}
    track_script {{
        chk_haproxy
    }}
}}
"""

    # -- reference solution: Apache and Caddy (bonus, proxy) ---------------------

    def _solution_apache_site(self) -> str:
        return f"""<VirtualHost *:{APACHE_PORT}>
    ServerName {SITE}
    ProxyPreserveHost On
    <Proxy "balancer://shop">
        BalancerMember "http://web1:{SHOP_PORT}"
        BalancerMember "http://web2:{SHOP_PORT}"
    </Proxy>
    ProxyPass        "/" "balancer://shop/"
    ProxyPassReverse "/" "balancer://shop/"
</VirtualHost>
"""

    def _solution_apache_commands(self) -> list:
        return [
            "a2enmod -q proxy proxy_http proxy_balancer lbmethod_byrequests 2>&1",
            f"sed -i 's/^Listen 80$/Listen {APACHE_PORT}/' /etc/apache2/ports.conf",
            "a2dissite -q 000-default 2>&1; a2ensite -q shop-balancer 2>&1",
            "systemctl restart apache2 2>&1",
        ]

    def _solution_caddyfile(self) -> str:
        return f""":{CADDY_PORT} {{
    reverse_proxy web1:{SHOP_PORT} web2:{SHOP_PORT} {{
        lb_policy round_robin
    }}
}}
"""

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: nobody routes here, the proxies relay.
            if m in SYSTEMD_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", self._hosts(m))
            if m != "client":  # client is bridged: it keeps Docker's resolver
                self.file(m, "/etc/resolv.conf", "")

        # The internal CA is trusted by the machines of wan; the certificate of the site is given
        # on the three machines that may terminate TLS.
        for m in ("client", PROBE, *SYSTEMD_MACHINES):
            self.file(m, CA_TRUST_FILE, d.ca_cert)
            self.cmd(m, "update-ca-certificates >/dev/null 2>&1")
        self.file("client", "/usr/lib/firefox-esr/distribution/policies.json",
                  '{"policies": {"Certificates": {"Install": ["%s"]}}}\n' % CA_TRUST_FILE)
        for m in SYSTEMD_MACHINES:
            self.cmd(m, f"mkdir -p {CERT_DIR}")
            self.file(m, CERT_FILE, d.site_cert)
            self.file(m, KEY_FILE, d.site_key, permissions=0o600)
            self.file(m, f"{CERT_DIR}/ca.crt", d.ca_cert)

        # The application servers: the web application (shop and API) and a plain TCP service.
        for m in BACKENDS:
            install_backend(net_scheme=self, machine=m, config=self._backend_config(m), sick=(m == SICK_BACKEND))
            setup_simple_tcp_server(net_scheme=self, machine=m, port=BANNER_PORT, answer=f"BANNER {m}\n")

        # proxy: the static files nginx serves itself
        self.cmd("proxy", f"mkdir -p {WEB_ROOT}/static")
        self.file("proxy", f"{WEB_ROOT}/static/{STATIC_FILE}", self._static_file())

    @sre_state(user_allowed=False,
               description=tr("Solution de référence : nginx, Varnish (et Apache, Caddy) sur proxy, HAProxy et "
                              "keepalived sur lb1 et lb2 ; web4 est remis en panne ; le formulaire est rempli.",
                              en="Reference solution: nginx, Varnish (and Apache, Caddy) on proxy, HAProxy and "
                                 "keepalived on lb1 and lb2; web4 is made sick again; the form is filled."))
    def final(self):
        """Reference solution: every grade element reaches its maximum (idempotent).

        Step 1 writes the configurations and restarts the daemons; step 2 waits for the health
        checks and the VRRP election to settle.  The form of part 1 is filled through cheat_answers.
        """
        # proxy: nginx
        self.cmd("proxy", f"mkdir -p {WEB_ROOT} /etc/nginx/snippets")
        self.file("proxy", NGINX_SNIPPET_FILE, self._solution_nginx_snippet())
        self.file("proxy", NGINX_HTTP_FILE, self._solution_nginx_http())
        self.file("proxy", NGINX_SITE_FILE, self._solution_nginx_site())
        self.file("proxy", f"{WEB_ROOT}/{MAINTENANCE_PAGE}", self._solution_maintenance_page())
        for command in self._solution_nginx_commands():
            self.cmd("proxy", command)
        # proxy: Varnish
        self.file("proxy", VCL_FILE, self._solution_vcl())
        self.cmd("proxy", "systemctl restart varnish 2>&1")
        # proxy: Apache and Caddy (bonus)
        self.file("proxy", APACHE_SITE_FILE, self._solution_apache_site())
        for command in self._solution_apache_commands():
            self.cmd("proxy", command)
        self.file("proxy", CADDY_FILE, self._solution_caddyfile())
        self.cmd("proxy", "systemctl restart caddy 2>&1")
        # lb1, lb2: HAProxy then keepalived
        for m in LOAD_BALANCERS:
            self.cmd(m, self._solution_haproxy_pem_command())
            self.file(m, HAPROXY_FILE, self._solution_haproxy())
            self.cmd(m, f"haproxy -c -q -f {HAPROXY_FILE} 2>&1 && systemctl restart haproxy 2>&1")
            self.cmd(m, "mkdir -p /etc/keepalived")
            self.file(m, KEEPALIVED_FILE, self._solution_keepalived(m))
            self.cmd(m, "systemctl restart keepalived 2>&1")
        # the sick backend of the statement
        self.cmd(SICK_BACKEND, f"touch {BACKEND_SICK_FILE}")
        # health checks (2 x 2 s) and the VRRP election (about 4 s)
        self.cmd("lb1", "sleep 8", step=2)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(text) -> str:
    return (text or "").strip().lower()


def _hex(text) -> str:
    """The hexadecimal digits of a fingerprint, lower case."""
    return re.sub(r"[^0-9a-f]", "", (text or "").lower())


def _int(text, default: int = 0) -> int:
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return default


def _to_https(reply) -> bool:
    """True when *reply* redirects to an https:// URL."""
    return reply.redirect and reply.header("location").lower().startswith("https://")


def _is_page(reply, app: str = "shop") -> bool:
    """True when *reply* is a page of the application *app* served by one of the backends."""
    return reply.ok and reply.field("APP") == app and reply.server in BACKENDS


def _upstream_member(members: list, names: tuple, port: int):
    """The server of an nginx upstream designating one of *names* (a name or an address) on *port*."""
    for member in members:
        host, _, member_port = member["address"].partition(":")
        if host in names and member_port in (str(port), ""):
            return member
    return None


def _pid_line() -> str:
    """One line telling whether HAProxy and keepalived run on a load balancer."""
    return "echo HAPROXY=$(pgrep -x haproxy | head -n 1) KEEPALIVED=$(pgrep -x keepalived | head -n 1)"


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        proxy, lb1, lb2, vip = ns._ip("proxy_wan"), ns._ip("lb1_wan"), ns._ip("lb2_wan"), ns._ip("vip")
        probe_ip, client_ip = ns._ip("probe"), ns._ip("client")
        web = {m: ns._ip(m) for m in BACKENDS}
        lb_lan = {m: ns._ip(f"{m}_lan") for m in LOAD_BALANCERS}
        lb_wan = {"lb1": lb1, "lb2": lb2}
        sources = [probe_ip] + probe_sources(d)
        spoof = {"X-Forwarded-For": SPOOFED_ADDRESS, "X-Real-IP": SPOOFED_ADDRESS}
        site_fingerprint = cert_sha256_hex(d.site_cert)

        def get(url, address, port, step=1, src=PROBE, **options):
            return http_request(self, src, url, address, port, step=step, **options)

        def www(path, step=1, src=PROBE, **options):
            """The same request to www.shop.tp over HTTP and over HTTPS (certificate not checked):
            the site moves from one to the other at part 5."""
            return (get(f"http://{SITE}{path}", proxy, 80, step=step, src=src, **options),
                    get(f"https://{SITE}{path}", proxy, 443, step=step, src=src, insecure=True, **options))

        def run(machine, command, step=1, timeout=20):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        # ---------------- diagnostics kept in the archive -------------------------
        run("proxy", "systemctl is-active nginx varnish apache2 caddy 2>&1; ss -tlnH 2>&1")
        run("proxy", "tail -n 15 /var/log/nginx/error.log 2>&1")
        for m in LOAD_BALANCERS:
            run(m, "systemctl is-active haproxy keepalived 2>&1; ss -tlnH 2>&1")

        # ---------------- step 1: single requests and static reads (every call unconditional) ----
        # proxy: nginx
        home_pair = www("/hello?a=1", headers=spoof)
        unknown = get(f"http://{UNKNOWN_SITE}/", proxy, 80)
        api_vhost = get(f"http://{API_SITE}/v1/items", proxy, 80)
        api_path_pair = www("/api/v1/items")
        static_pair = www(f"/static/{STATIC_FILE}")
        legacy_pair = www("/legacy/orders/42?x=1")
        old = get(f"http://{OLD_SITE}/sale/today?x=1", proxy, 80)
        redirect = get(f"http://{SITE}/account/x?y=1", proxy, 80)
        served = get_tls_server_certificate(self, PROBE, proxy, 443, servername=SITE)
        secure = get(f"https://{SITE}/", proxy, 443, cacert=CA_TRUST_FILE, http2=True)
        admin_none_pair = www("/admin/panel")
        admin_good_pair = www("/admin/panel", user=(ADMIN_USER, d.admin_password))
        admin_bad_pair = www("/admin/panel", user=(ADMIN_USER, "x" + d.admin_password))
        status_probe_pair = www("/nginx_status")
        status_client_pair = www("/nginx_status", src="client")
        big_pair = www("/big", compressed=True, no_body=True)
        reports_pair = www("/reports/monthly")
        nginx_conf = run("proxy", "nginx -T 2>/dev/null")
        # proxy: Varnish
        v_home = get(f"http://{SITE}/", proxy, VARNISH_PORT)
        catalog_url = f"http://{SITE}$u"
        v_catalog = parse_sequence_of(self, PROBE, [
            request_cmd(catalog_url, proxy, VARNISH_PORT, shell_url=True, cookies={"tracking": "probe"})] * 2,
            prelude="u=/catalog/sre-$(date +%s%N)")
        v_cart_a = get(f"http://{SITE}/cart", proxy, VARNISH_PORT, cookies={"cart": "alpha"})
        v_cart_b = get(f"http://{SITE}/cart", proxy, VARNISH_PORT, cookies={"cart": "beta"})
        v_purge_probe = get(f"http://{SITE}/catalog/sre-purge", proxy, VARNISH_PORT, method="PURGE")
        local = dict(headers={"Host": SITE})
        v_purge_local = parse_sequence_of(self, "proxy", [
            request_cmd("http://127.0.0.1$u", "127.0.0.1", VARNISH_PORT, shell_url=True, **local),
            request_cmd("http://127.0.0.1$u", "127.0.0.1", VARNISH_PORT, shell_url=True, **local),
            request_cmd("http://127.0.0.1$u", "127.0.0.1", VARNISH_PORT, shell_url=True, method="PURGE", **local),
            request_cmd("http://127.0.0.1$u", "127.0.0.1", VARNISH_PORT, shell_url=True, **local)],
            prelude="u=/catalog/sre-purge-$(date +%s%N)")
        varnish_backends = parse_varnish_backends(run("proxy", "varnishadm backend.list 2>&1"))
        chain = parse_sequence_of(self, PROBE, [
            request_cmd(f"https://{SITE}$u", proxy, 443, shell_url=True, insecure=True)] * 2,
            prelude="u=/catalog/sre-chain-$(date +%s%N)")
        # proxy: Apache and Caddy (bonus)
        apache_home = get(f"http://{SITE}/", proxy, APACHE_PORT, headers=spoof)
        caddy_home = get(f"http://{SITE}/", proxy, CADDY_PORT, headers=spoof)
        # lb1, lb2: HAProxy and keepalived
        h_home = get(f"http://{APP_SITE}/", lb1, 80, headers={"X-Forwarded-For": SPOOFED_ADDRESS})
        h_api = get(f"http://{APP_SITE}/api/v1/items", lb1, 80)
        h_served = get_tls_server_certificate(self, PROBE, lb1, 443, servername=APP_SITE)
        h_secure = get(f"https://{APP_SITE}/", lb1, 443, cacert=CA_TRUST_FILE)
        stats_url = f"http://{APP_SITE}:{STATS_PORT}/stats"
        stats_none = get(stats_url, lb1, STATS_PORT)
        stats_good = get(stats_url, lb1, STATS_PORT, user=(STATS_USER, d.stats_password), no_body=True)
        stats_csv = get(stats_url + ";csv", lb1, STATS_PORT, user=(STATS_USER, d.stats_password))
        banners = {s: run(PROBE, f"{banner_cmd(lb1, BANNER_PORT, source=s)}; echo; "
                                 f"{banner_cmd(lb1, BANNER_PORT, source=s)}").split() for s in sources}
        lb2_home = get(f"http://{APP_SITE}/", lb2, 80)
        vip_home = get(f"http://{APP_SITE}/", vip, 80)
        adverts = parse_tcpdump_vrrp(run(PROBE, vrrp_capture_cmd("eth0", count=2, seconds=5), timeout=15))
        stat = {m: haproxy_servers(parse_haproxy_stat(run(m, haproxy_show_cmd("show stat")))) for m in LOAD_BALANCERS}
        addresses = {m: parse_ip_addr_json(run(m, "ip -j -4 addr show")) for m in LOAD_BALANCERS}
        pids = {m: run(m, _pid_line()) for m in LOAD_BALANCERS}
        keepalived = {m: parse_keepalived_conf(run(m, f"cat {KEEPALIVED_FILE} 2>/dev/null")) for m in LOAD_BALANCERS}
        # backends: their health and the health checks they receive
        sick_out = {m: run(m, f"test -e {BACKEND_SICK_FILE} && echo SICK || echo HEALTHY") for m in BACKENDS}
        logs = {m: parse_backend_log(run(m, backend_log_cmd())) for m in BACKENDS}

        # ---------------- step 2: bursts, from the probe alone ------------------------------------
        burst_pair = (http_burst(self, PROBE, f"http://{SITE}/", LB_BURST, proxy, 80, step=2),
                      http_burst(self, PROBE, f"https://{SITE}/", LB_BURST, proxy, 443, step=2, insecure=True))
        rate_codes, rate_after = parse_status_burst(run(
            PROBE, status_burst_cmd(f"http://{API_SITE}/api/ping", RATE_BURST, proxy, 80, pause_before=1.5,
                                    pause_after=2), step=2, timeout=40))
        v_burst = http_burst(self, PROBE, f"http://{SITE}/", 6, proxy, VARNISH_PORT, step=2)
        apache_burst = http_burst(self, PROBE, f"http://{SITE}/", 6, proxy, APACHE_PORT, step=2)
        caddy_burst = http_burst(self, PROBE, f"http://{SITE}/", 8, proxy, CADDY_PORT, step=2)
        h_burst = http_burst(self, PROBE, f"http://{APP_SITE}/", HA_BURST, lb1, 80, step=2)
        lb2_burst = http_burst(self, PROBE, f"http://{APP_SITE}/", 6, lb2, 80, step=2)
        jar = "/tmp/.sre_probe_jar"
        sticky = parse_sequence_of(self, PROBE, [
            request_cmd(f"http://{APP_SITE}/login?user=sre", lb1, 80, jar=jar)]
            + [request_cmd(f"http://{APP_SITE}/account", lb1, 80, jar=jar)] * 4,
            prelude=f"rm -f {jar}", step=2)
        forced = {m: servers(http_burst(self, PROBE, f"http://{APP_SITE}/", 3, lb1, 80, step=2,
                                        cookies={STICKY_COOKIE: m})) for m in ("web2", "web3")}

        # ---------------- what the answers say ---------------------------------------------------
        # nginx: the site answers over HTTP until part 5, over HTTPS after
        https_mode = _to_https(home_pair[0]) or (home_pair[0].code is None and home_pair[1].code is not None)

        def pick(pair):
            return pair[1] if https_mode else pair[0]

        home = pick(home_pair)
        site_ok = _is_page(home)
        home_xff = forwarded_for(home.body)
        api_path, static, legacy = pick(api_path_pair), pick(static_pair), pick(legacy_pair)
        static_ok = static.ok and d.static_token in static.body and static.server == ""
        burst_bodies = pick(burst_pair)
        burst = distribution(burst_bodies)
        lb_ok = site_ok and sum(burst.values()) >= LB_BURST - 2 and burst["web1"] >= 1 and burst["web2"] >= 1
        members = next((servers_ for servers_ in parse_nginx_upstreams(nginx_conf).values()
                        if _upstream_member(servers_, ("web1", web["web1"]), SHOP_PORT)
                        and _upstream_member(servers_, ("web2", web["web2"]), SHOP_PORT)), [])
        member = {m: _upstream_member(members, (m, web[m]), SHOP_PORT) for m in BACKENDS}
        weights_declared = bool(member["web1"] and member["web2"]
                                and member["web1"]["weight"] == 2 * member["web2"]["weight"])
        backup_declared = bool(member["web3"] and member["web3"]["backup"])
        keepalive_seen = any(field(body, "HTTP_VERSION") == "HTTP/1.1" and _int(field(body, "CONN_REQUESTS")) >= 2
                             for body in burst_bodies)
        secure_ok = _is_page(secure)
        admin_none, admin_good, admin_bad = pick(admin_none_pair), pick(admin_good_pair), pick(admin_bad_pair)
        auth_asked = site_ok and admin_none.code == 401 and "basic" in _norm(admin_none.header("www-authenticate"))
        auth_good = admin_good.ok and admin_good.field("AREA") == "admin"
        status_client, status_probe = pick(status_client_pair), pick(status_probe_pair)
        status_ok = status_client.ok and "Active connections" in status_client.body
        limited = rate_codes[:1] == [200] and rate_codes.count(429) >= 10
        reports, big = pick(reports_pair), pick(big_pair)

        # Varnish
        v_ok = _is_page(v_home) and ("varnish" in _norm(v_home.header("via")) or bool(v_home.header("x-varnish")))
        v_dist = distribution(v_burst)
        probed = [name for name, row in varnish_backends.items()
                  if row["health"] == "healthy" and _int(row["probe"].partition("/")[2]) > 0]
        cached = (len(v_catalog) == 2 and v_catalog[0].ok and v_catalog[1].ok
                  and v_catalog[0].field("REQUEST_ID") != ""
                  and v_catalog[0].field("REQUEST_ID") == v_catalog[1].field("REQUEST_ID"))
        purged = (len(v_purge_local) == 4 and v_purge_local[0].field("REQUEST_ID") != ""
                  and v_purge_local[0].field("REQUEST_ID") == v_purge_local[1].field("REQUEST_ID")
                  and v_purge_local[2].code == 200
                  and v_purge_local[3].field("REQUEST_ID") not in ("", v_purge_local[0].field("REQUEST_ID")))
        chained = (len(chain) == 2 and chain[0].ok and chain[0].field("REQUEST_ID") != ""
                   and chain[0].field("REQUEST_ID") == chain[1].field("REQUEST_ID"))

        # HAProxy
        h_ok = _is_page(h_home)
        h_dist = distribution(h_burst)
        h_xff = forwarded_for(h_home.body)
        _pool_name, pool = haproxy_pool(stat["lb1"], [web[m] for m in BACKENDS], port=SHOP_PORT)
        sick = [m for m in BACKENDS if "SICK" in sick_out[m]]
        checked = [m for m in BACKENDS if len(health_checks(logs[m][1], logs[m][0], lb_lan["lb1"],
                                                            window=HEALTH_WINDOW)) >= 2]
        declared = h_ok and len(pool) >= 3 and all(web[m] in pool for m in sick)
        states_ok = (declared and all(row["check_status"].startswith("L7") for row in pool.values())
                     and all(not pool[web[m]]["up"] for m in sick)
                     and all(row["up"] for address, row in pool.items() if address not in [web[m] for m in sick]))
        csv_servers = sum(len(rows) for rows in haproxy_servers(parse_haproxy_stat(stats_csv.body)).values())
        sticky_login, sticky_accounts = (sticky[0], sticky[1:]) if len(sticky) == 5 else (parse_reply(""), [])
        works = [s for s in sources if len(banners[s]) >= 2 and banners[s][0] == "BANNER" and banners[s][1] in BACKENDS]
        steady = [s for s in sources if len(banners[s]) == 4 and banners[s][:2] == banners[s][2:]
                  and banners[s][0] == "BANNER" and banners[s][1] in BACKENDS]

        # keepalived
        holders = [m for m in LOAD_BALANCERS if interface_of_address(addresses[m], vip)]
        lb1_fit = bool(re.search(r"HAPROXY=\d+ KEEPALIVED=\d+", pids["lb1"]))
        expected_holder = "lb1" if lb1_fit else "lb2"
        vip_ok = _is_page(vip_home)
        vrid_seen = any(a["vrid"] == d.vrrp_id for a in adverts)

        # =====================================================================
        # The session: who is who, what is given
        # =====================================================================
        addressing = tr(f"""
| réseau | adresse | machines |
|--------|---------|----------|
| `wan` | `{d.nets.wan}` | `client` (`{client_ip}`), `proxy` eth0 (`{proxy}`), `lb1` eth0 (`{lb1}`), `lb2` eth0 (`{lb2}`), adresse virtuelle (`{vip}`) |
| `lan` | `{d.nets.lan}` | `proxy` eth1 (`{ns._ip('proxy_lan')}`), `lb1` eth1 (`{lb_lan['lb1']}`), `lb2` eth1 (`{lb_lan['lb2']}`), `web1` (`{web['web1']}`), `web2` (`{web['web2']}`), `web3` (`{web['web3']}`), `web4` (`{web['web4']}`) |
""", en=f"""
| network | address | machines |
|--------|---------|----------|
| `wan` | `{d.nets.wan}` | `client` (`{client_ip}`), `proxy` eth0 (`{proxy}`), `lb1` eth0 (`{lb1}`), `lb2` eth0 (`{lb2}`), virtual address (`{vip}`) |
| `lan` | `{d.nets.lan}` | `proxy` eth1 (`{ns._ip('proxy_lan')}`), `lb1` eth1 (`{lb_lan['lb1']}`), `lb2` eth1 (`{lb_lan['lb2']}`), `web1` (`{web['web1']}`), `web2` (`{web['web2']}`), `web3` (`{web['web3']}`), `web4` (`{web['web4']}`) |
""")
        names = tr(f"""
| nom | adresse | servi par |
|-----|---------|-----------|
| `{SITE}`, `{API_SITE}`, `{OLD_SITE}` | `{proxy}` | nginx sur `proxy` (parties 2 à 6) |
| `{APP_SITE}` | `{vip}` | HAProxy sur `lb1` / `lb2`, derrière l'adresse virtuelle (parties 8 à 10) |
""", en=f"""
| name | address | served by |
|-----|---------|-----------|
| `{SITE}`, `{API_SITE}`, `{OLD_SITE}` | `{proxy}` | nginx on `proxy` (parts 2 to 6) |
| `{APP_SITE}` | `{vip}` | HAProxy on `lb1` / `lb2`, behind the virtual address (parts 8 to 10) |
""")
        values = tr(f"""
| partie | donnée | valeur |
|--------|--------|--------|
| 1 | code à envoyer au formulaire `/form` | `{d.form_code}` |
| 6 | compte de `/admin/` | `{ADMIN_USER}` / `{d.admin_password}` |
| 6 | phrase de la page de maintenance | `{d.maintenance_sentence}` |
| 8 | compte de la page de statistiques | `{STATS_USER}` / `{d.stats_password}` |
| 10 | identifiant du routeur virtuel / mot de passe VRRP | `{d.vrrp_id}` / `{d.vrrp_password}` |
""", en=f"""
| part | item | value |
|--------|--------|--------|
| 1 | code to send to the form `/form` | `{d.form_code}` |
| 6 | account of `/admin/` | `{ADMIN_USER}` / `{d.admin_password}` |
| 6 | sentence of the maintenance page | `{d.maintenance_sentence}` |
| 8 | account of the statistics page | `{STATS_USER}` / `{d.stats_password}` |
| 10 | virtual router identifier / VRRP password | `{d.vrrp_id}` / `{d.vrrp_password}` |
""")

        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="a5d4e9083b1a0d25",
            description=tr("""
Lisez l'onglet **Informations** : il présente HTTP, les mandataires, nginx, la répartition de
charge, la terminaison TLS, le cache (Varnish), HAProxy et VRRP. Vous êtes l'administrateur de la
boutique en ligne **`shop.tp`**. Les développeurs ont déployé l'application sur quatre **serveurs
d'application** `web1` à `web4`, sur le réseau privé `lan` ; vous n'avez **pas de terminal** sur ces
machines. À vous de construire ce qui se trouve entre les clients (réseau `wan`) et ces serveurs :

- sur **`proxy`** : **nginx** en reverse proxy (parties 2 à 6) et **Varnish** en cache (partie 7) ;
- sur **`lb1`** et **`lb2`** : **HAProxy** en répartiteur de charge (parties 8 et 9) et **keepalived**
  pour une adresse virtuelle (partie 10) ;
- **`client`** est votre poste de test sur `wan` (`curl`, `ab`, Firefox, `hatop`).

Il n'y a **pas de routage** entre `wan` et `lan` : `client` ne peut pas joindre `web1` directement,
et les serveurs d'application ne voient que l'adresse du mandataire qui leur parle.
""")
            + addressing
            + tr("""
Les noms sont dans `/etc/hosts` (pas de DNS) ; `web1` à `web4` sont connus de `proxy`, `lb1` et `lb2` :
""")
            + names
            + tr("""
**Ce qui est fourni.**

- Sur `proxy`, `lb1` et `lb2` : nginx, Varnish, HAProxy, keepalived, Apache et Caddy sont installés,
  **arrêtés et non configurés** (`systemctl start|reload|status`, `journalctl -u`).
- Le certificat de `www.shop.tp` (valable aussi pour `api.shop.tp` et `app.shop.tp`), signé par
  l'autorité interne de l'entreprise : `/etc/ssl/shop/www.shop.tp.crt`, `/etc/ssl/shop/www.shop.tp.key`
  et `/etc/ssl/shop/ca.crt` sur `proxy`, `lb1` et `lb2`. `client` fait déjà confiance à cette autorité
  (`curl` sans `-k`, Firefox).
- Sur `proxy` : les fichiers statiques du site dans `/var/www/shop/static/`.
- Le dossier `/shared` est commun à toutes vos machines (pour copier un fichier de `lb1` vers `lb2`).

Les valeurs propres à votre instance du TP :
""")
            + values
            + tr("""
**L'application des développeurs.** Chaque serveur `web1` .. `web4` sert la boutique sur le port
**8080** et son API sur le port **8081** (et un petit service TCP sur le port 2000). Toute page
répond en texte par des lignes `CLÉ=valeur` qui disent **quel serveur a répondu et ce qu'il a reçu** :

| ligne | sens |
|-------|------|
| `SERVER=`, `APP=` | le serveur qui a répondu (`web1`...), l'application (`shop` ou `api`) |
| `CLIENT_IP=` | l'adresse de celui qui s'est connecté au serveur : le mandataire |
| `PATH=`, `HOST=`, `HTTP_VERSION=` | le chemin, l'en-tête `Host` et la version reçus |
| `HEADER_X_FORWARDED_FOR=`... | chaque en-tête reçu (`HEADER_` + son nom) |
| `CONN_REQUESTS=` | le nombre de requêtes reçues sur cette connexion TCP |
| `REQUEST_ID=` | un compteur : deux fois le même numéro, c'est une réponse sortie d'un cache |

| page | réponse |
|------|---------|
| `/health` | page de santé : `200` si le serveur va bien, `503` sinon |
| `/catalog/<article>` | une page du catalogue, lente à calculer, la même pour tous les visiteurs |
| `/cart` | le panier du visiteur (son cookie `cart`) : une page privée |
| `/login?user=NOM`, `/account` | ouvre une session, gardée **dans la mémoire de ce serveur** ; le compte : `200` si le serveur connaît la session, `401` sinon |
| `/slow?ms=N`, `/big` | répond après N millisecondes ; 20 ko de texte |
| `/_log?n=20` | les dernières lignes du journal d'accès du serveur |
| `/_admin/health?state=down` (ou `up`) | met le serveur « en panne » (sa page de santé répond `503`) ou le répare |
| `/_admin/down?seconds=30` | le serveur refuse les nouvelles connexions pendant 30 s ; celles déjà ouvertes servent encore |

**`web4` est en panne** depuis le début : sa page de santé répond `503` (ses pages répondent encore).
Laissez-le ainsi, sauf pour vos essais.

## Plan du TP

1. HTTP à la main avec `curl` ;
2. nginx : un reverse proxy devant la boutique ;
3. aiguiller par nom et par chemin ;
4. répartir la charge avec nginx ;
5. terminaison TLS ;
6. protéger et fiabiliser ;
7. un cache : Varnish ;
8. HAProxy : répartition de charge et tests de vie ;
9. HAProxy : persistance, aiguillage, mode TCP, TLS ;
10. haute disponibilité : keepalived ;
11. en bonus : Apache et Caddy.

Les parties 2 à 6 se suivent ; les parties 7, 8 à 10 et 11 peuvent se faire dans l'ordre que vous
voulez une fois la partie 2 comprise. L'évaluation (bouton d'évaluation) est **automatique** : un
client caché de `wan` envoie quelques centaines de requêtes à vos mandataires et lit les réponses
des serveurs d'application ; elles apparaissent dans vos journaux, c'est normal. Après chaque
modification, **vérifiez la configuration** (`nginx -t`, `haproxy -c -f ...`) puis rechargez le
service, et testez depuis `client`.
""")
            + instructor(
                tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) écrit toute la solution sur `proxy`, `lb1` et
  `lb2`, relance les services, remet `web4` en panne et remplit le formulaire de la partie 1.
- L'évaluation est comportementale : la machine cachée `probe` (sur `wan`, sept adresses source)
  interroge `proxy` (ports 80, 443, 6081, 8088, 8089), `lb1`, `lb2` et l'adresse virtuelle, et lit dans
  les pages des serveurs d'application ce que chaque mandataire a fait de la requête. Ne sont lus dans
  les configurations que ce que le comportement ne montre pas : les poids et le serveur `backup` de
  l'`upstream` nginx (`nginx -T`), l'état des serveurs dans HAProxy (`show stat`) et dans Varnish
  (`varnishadm backend.list`), ce que surveille keepalived, et le journal des serveurs d'application
  (les tests de vie reçus).
- `www.shop.tp` est testé en HTTP **et** en HTTPS : tant que le port 80 ne redirige pas vers HTTPS,
  les parties 2 à 4 sont évaluées en HTTP, ensuite en HTTPS.
- Aucune évaluation ne perturbe les services : le serveur en panne est `web4` (si l'étudiant l'a
  réparé, l'évaluation attend qu'il soit servi) et l'adresse virtuelle est attendue sur `lb1` tant que
  son HAProxy et son keepalived tournent, sur `lb2` sinon.
- Barème : 100 points (8, 10, 10, 8, 10, 10, 12, 12, 10, 10) et 10 points de bonus.
""")
            ),
        )

        # =====================================================================
        # Partie 1 — HTTP à la main
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Partie 1 — HTTP à la main"))
        q1_answers = {
            "old_status": "301",
            "old_location": f"/catalog/{d.old_slug}",
            "version": d.app_version,
            "secret": d.intranet_secret,
            "form_get": "405",
            "form_token": d.form_token,
            "health_web4": "503",
        }
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Interroger un serveur d'application avec curl"),
            hash="0209957eb546f483",
            description=tr("""
Avant de placer un mandataire devant les serveurs d'application, parlez-leur directement. Depuis
**`proxy`** (qui est sur `lan`), interrogez `web1` avec `curl` (sections @@ref:http@@ et @@ref:curl@@ de
l'onglet Informations) :

1. `curl -i http://web1:8080/` : repérez la ligne d'état, les en-têtes de la réponse, puis le corps ;
   `curl -v` montre aussi la requête envoyée ;
2. demandez `/old-page` : notez le code et l'en-tête qui l'accompagne ;
3. les développeurs ont laissé l'application annoncer sa version dans un en-tête de réponse ;
4. le même serveur héberge un second site, `intranet.shop.tp`, qui n'a aucune entrée dans
   `/etc/hosts` : demandez sa page d'accueil à `web1` (section @@ref:vhost@@) ;
5. la page `/form` attend le code de votre instance (première question) dans un champ `code`, envoyé
   par `POST` ;
6. comparez la page de santé `/health` de `web1` et celle de `web4`.
""")
            + hint(tr("""
**Indice 1.** Les méthodes, les codes et les options de `curl` sont dans la section @@ref:http@@, ainsi que les hôtes
virtuels ; le code à envoyer au formulaire est dans la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- `curl` seul n'affiche que le corps de la réponse : `-i` ajoute la ligne d'état et les en-têtes, où se
  trouvent presque toutes les réponses.
- `curl http://intranet.shop.tp/` répond `Could not resolve host` : adressez-vous à `web1` et donnez le nom
  du site dans l'en-tête `Host` (`-H`).
- `-d` envoie un `POST`. `ERROR=bad code` : le champ doit s'appeler `code`, sous la forme `nom=valeur`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy` :

```
curl -i http://web1:8080/old-page
curl -sI http://web1:8080/ | grep -i x-powered-by
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -i http://web1:8080/form
curl -s -d 'code={code}' http://web1:8080/form | grep TOKEN
curl -i http://web4:8080/health
```
""").format(code=d.form_code), level=3)
            + tr("""
**Questions.**

- code de la réponse à `GET /old-page` : @@{old_status:>200|301|302|404|405}@@
- valeur de son en-tête `Location` : @@{old_location:[A-Za-z0-9/_.:-]+}@@
- version de l'application annoncée par `web1` : @@{version:[0-9.]+}@@
- mot affiché (`SECRET=`) par le site `intranet.shop.tp` : @@{secret:[A-Za-z]+}@@
- code de la réponse à `GET /form` : @@{form_get:>200|301|400|404|405}@@
- jeton (`TOKEN=`) renvoyé quand le code est envoyé par `POST` : @@{form_token:[0-9a-f]+}@@
- code de la page de santé de `web4` : @@{health_web4:>200|404|500|502|503}@@
""")
            + hint(tr("""
**Indice 1.**

- Les trois codes : le nombre de la première ligne de la réponse (`HTTP/1.1 …`), affichée par `curl -i`.
- `Location` : la valeur entière de cet en-tête, telle que `web1` l'envoie.
- La version : dans l'en-tête `X-Powered-By`, ce qui suit la barre oblique.
- Le mot et le jeton : les lignes `SECRET=` et `TOKEN=` du corps de la réponse.
"""))
            + instructor(
                tr("""
**Solution.** Sur `proxy` :

```
curl -i http://web1:8080/old-page                               # 301, Location: {old_location}
curl -sI http://web1:8080/ | grep -i x-powered-by               # X-Powered-By: ShopApp/{version}
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web1:8080/form   # 405 (en-tête Allow: POST)
curl -s -d 'code={form_code}' http://web1:8080/form             # TOKEN={form_token}
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web4:8080/health # 503
```

**Réponses.** `{old_status}` ; `{old_location}` ; `{version}` ; `{secret}` ; `{form_get}` ; `{form_token}` ;
`{health_web4}`. Les codes choisis dans une liste ne comptent que dans l'évaluation de l'enseignant, les
réponses saisies comptent aussi dans l'auto-évaluation.
""").format(form_code=d.form_code, **q1_answers)
            ),
            cheat_answers={"final": q1_answers},
        )
        self.add_grade_element(
            title=no_tr("http_redirect_typed"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get("old_location")).endswith(f"/catalog/{d.old_slug}")),
            description=tr("la redirection de /old-page : en-tête Location"),
        )
        self.add_grade_element(
            title=no_tr("http_redirect"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get("old_status")) == "301"),
            description=tr("la redirection de /old-page : code"),
        )
        self.add_grade_element(
            title=no_tr("http_headers_typed"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get("version")) == d.app_version),
            description=tr("la version de l'application annoncée par web1"),
        )
        self.add_grade_element(
            title=no_tr("http_headers"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get("health_web4")) == "503"),
            description=tr("le code de la page de santé de web4"),
        )
        self.add_grade_element(
            title=no_tr("http_vhost"), max_grade=2, grade_part=part1,
            grade=2 * int(_norm(q1.get("secret")) == d.intranet_secret),
            description=tr("le mot affiché par le site intranet.shop.tp"),
        )
        self.add_grade_element(
            title=no_tr("http_methods_typed"), max_grade=1, grade_part=part1,
            grade=int(_norm(q1.get("form_token")) == d.form_token),
            description=tr("le formulaire : le jeton pour le POST du code"),
        )
        self.add_grade_element(
            title=no_tr("http_methods"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
            grade=int(_norm(q1.get("form_get")) == "405"),
            description=tr("le formulaire : 405 pour un GET"),
        )

        # =====================================================================
        # Partie 2 — nginx en reverse proxy
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Partie 2 — nginx : un reverse proxy devant la boutique"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Publier la boutique derrière nginx"),
            hash="ee9609204a5cae6d",
            description=tr("""
Sur `proxy`, faites de nginx le reverse proxy du site **`www.shop.tp`** (sections @@ref:proxies@@,
@@ref:nginx@@ et @@ref:proxy-pass@@) :

1. créez `/etc/nginx/sites-available/shop`, activez-le (lien dans `sites-enabled/`) et retirez le site
   `default` ; un `server` pour `www.shop.tp`, port 80, transmet toutes les requêtes à
   `http://web1:8080` ;
2. depuis `client`, `curl http://www.shop.tp/` : lisez `SERVER=`, `CLIENT_IP=` et `HOST=`. Le serveur
   d'application ne voit ni le nom demandé ni votre adresse : transmettez l'en-tête `Host` du client,
   `X-Real-IP`, `X-Forwarded-For` et `X-Forwarded-Proto` (un fichier dans `/etc/nginx/snippets/`,
   inclus dans chaque `server`, vous servira dans toute la suite) ;
3. un client peut envoyer lui-même ces en-têtes : essayez
   `curl -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Real-IP: 1.2.3.4' http://www.shop.tp/`. L'adresse réelle
   du client doit rester le **dernier** élément de `X-Forwarded-For`, et `X-Real-IP` ne doit jamais
   contenir ce qu'a envoyé le client (section @@ref:forwarded@@) ;
4. `curl -H 'Host: nimporte.quoi' http://www.shop.tp/` : nginx sert votre site sous n'importe quel
   nom. Ajoutez un **serveur par défaut** qui ne sert rien (section @@ref:nginx-select@@) ;
5. `curl -I http://www.shop.tp/` : ni la version de nginx (`Server:`) ni celle de l'application
   (`X-Powered-By:`) ne doivent apparaître ;
6. regardez le journal du serveur d'application : `curl http://web1:8080/_log` depuis `proxy`.
""")
            + hint(tr("""
**Indice 1.** La place des fichiers, le serveur par défaut et les directives à écrire sont dans la section
@@ref:nginx@@ ; le contenu des en-têtes `X-Forwarded-*` et `X-Real-IP`, à la fin de la section
@@ref:proxies@@.
"""))
            + hint(tr("""
**Indice 2.**

- Donnez à `ln -s` le chemin **complet** du fichier : avec un chemin relatif, `nginx -t` répond
  `open() "/etc/nginx/sites-enabled/shop" failed`.
- `a duplicate default server for 0.0.0.0:80` : le site `default` est toujours dans `sites-enabled/`.
- nginx est arrêté au départ (`nginx.service is not active, cannot reload`) : `systemctl start nginx` la
  première fois, `systemctl reload nginx` ensuite.
- Si `HOST=web1:8080` revient pour une partie du site, son `location` contient un `proxy_set_header` à lui :
  il perd alors tous ceux du `server`.
- `Empty reply from server` pour un nom inconnu : c'est ce qu'on attend du serveur par défaut.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, dans `/etc/nginx/snippets/shop-proxy.conf` :

```
{snippet}```

dans `/etc/nginx/conf.d/shop.conf` :

```
{http}```

et dans `/etc/nginx/sites-available/shop` :

```
{site}```

puis :

```
rm -f /etc/nginx/sites-enabled/default
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
nginx -t && systemctl restart nginx
```
""").format(snippet=ns._solution_nginx_snippet(2), http=ns._solution_nginx_http(2),
                  site=ns._solution_nginx_site(2)), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/nginx/snippets/shop-proxy.conf` :

```nginx
{snippet}
```

`/etc/nginx/conf.d/shop.conf` (contexte `http`) :

```nginx
{http}
```

`/etc/nginx/sites-available/shop` :

```nginx
{site}
```

puis `rm /etc/nginx/sites-enabled/default ; ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/ ;
nginx -t && systemctl restart nginx`.

- Sans `proxy_set_header Host $host;` le backend reçoit `Host: web1:8080`.
- `$proxy_add_x_forwarded_for` ajoute l'adresse du client à la suite de ce qu'il a envoyé ;
  `X-Real-IP $remote_addr` remplace ce qu'il a envoyé.
- Évaluation : la page de `www.shop.tp` vient d'un serveur d'application, avec `HOST=www.shop.tp`,
  `{probe}` en dernier élément de `X-Forwarded-For` et dans `X-Real-IP` alors que le client envoie
  `{spoofed}` dans les deux, `X-Forwarded-Proto` égal au protocole utilisé ; `nothing.shop.tp` n'est pas
  servi ; l'en-tête `Server` est sans chiffre et `X-Powered-By` absent.
""").format(snippet=ns._solution_nginx_snippet(2).rstrip(), http=ns._solution_nginx_http(2).rstrip(),
            site=ns._solution_nginx_site(2).rstrip(), probe=probe_ip, spoofed=SPOOFED_ADDRESS)
            ),
        )
        self.add_grade_element(
            title=no_tr("rp_proxy_pass"), max_grade=2, grade_part=part2, grade=2 * int(site_ok),
            description=tr("www.shop.tp, sur proxy, renvoie une page de la boutique venue d'un serveur d'application"),
        )
        self.add_grade_element(
            title=no_tr("rp_host_header"), max_grade=2, grade_part=part2,
            grade=2 * int(site_ok and home.field("HOST") == SITE),
            description=tr("le serveur d'application reçoit l'en-tête Host du client"),
        )
        self.add_grade_element(
            title=no_tr("rp_forwarded_for"), max_grade=2, grade_part=part2,
            grade=int(site_ok and home_xff[-1:] == [probe_ip])
                  + int(site_ok and request_header(home.body, "X-Real-IP") == probe_ip),
            description=tr("l'adresse du client est le dernier élément de X-Forwarded-For ; X-Real-IP ne peut pas "
                           "être falsifié"),
        )
        self.add_grade_element(
            title=no_tr("rp_forwarded_proto"), max_grade=1, grade_part=part2,
            grade=int(site_ok and request_header(home.body, "X-Forwarded-Proto") == ("https" if https_mode else "http")),
            description=tr("X-Forwarded-Proto indique le protocole utilisé par le client"),
        )
        self.add_grade_element(
            title=no_tr("rp_default_server"), max_grade=2, grade_part=part2,
            grade=2 * int(site_ok and not unknown.ok and unknown.server == ""),
            description=tr("un nom inconnu (nothing.shop.tp) n'est pas servi"),
        )
        self.add_grade_element(
            title=no_tr("rp_hide_versions"), max_grade=1, grade_part=part2,
            grade=int(site_ok and not re.search(r"\d", home.header("server")) and not home.header("x-powered-by")),
            description=tr("ni la version de nginx ni X-Powered-By dans les réponses"),
        )

        # =====================================================================
        # Partie 3 — Aiguiller par nom et par chemin
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Partie 3 — Aiguiller par nom et par chemin"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Plusieurs noms, plusieurs chemins"),
            hash="cb676bc566b26bb3",
            description=tr("""
Le reverse proxy est le point d'entrée de tout ce que publie l'entreprise (sections
@@ref:nginx-select@@ et @@ref:proxy-pass@@) :

1. **`api.shop.tp`** (port 80) publie l'API : l'application du port **8081** de `web2` ; le chemin
   est transmis tel quel (`http://api.shop.tp/v1/items` → `/v1/items`) ;
2. l'API est aussi publiée sous **`www.shop.tp/api/`**, chemin transmis tel quel
   (`/api/v1/items` → `/api/v1/items`) ;
3. **`/static/`** n'est pas transmis aux serveurs d'application : nginx sert lui-même les fichiers de
   `/var/www/shop/static/` (essayez `/static/style.css`), en indiquant aux navigateurs qu'ils peuvent
   les garder **une heure** ;
4. l'ancienne application était publiée sous `/legacy/` : `www.shop.tp/legacy/orders/42` doit arriver
   à la boutique comme `/orders/42` (le préfixe est retiré) ;
5. **`old.shop.tp`** est l'ancien nom du site : toute requête y est redirigée (`301`) vers la même
   page de `www.shop.tp`, chemin et paramètres compris.
""")
            + hint(tr("""
**Indice 1.** Tout est dans la section @@ref:nginx@@ : un `server` par nom, le choix du `location`, l'effet d'une barre
oblique après `proxy_pass`, puis `return`, `root` et `expires` au paragraphe « Sans mandater ».
"""))
            + hint(tr("""
**Indice 2.**

- Deux nouveaux noms, donc deux nouveaux `server` ; les trois chemins sont des `location` du `server` de
  `www.shop.tp`. `Empty reply from server` sur `api.shop.tp` : aucun `server` ne porte ce nom, c'est le
  serveur par défaut qui a répondu.
- Lisez `PATH=` dans la page : `/legacy/orders/42` au lieu de `/orders/42` veut dire qu'il manque la barre
  oblique après `proxy_pass http://web1:8080`. Pour l'API au contraire, n'en mettez pas.
- `404` sur `/static/style.css` : `/var/log/nginx/error.log` montre le fichier cherché. S'il contient
  `static/static`, le `root` va un niveau trop loin : nginx lui ajoute le chemin de la requête.
- `$request_uri` contient le chemin **et** les paramètres : c'est lui qu'il faut dans la redirection.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, dans `/etc/nginx/sites-available/shop`, sous la ligne `include` du `server` de
`www.shop.tp` :

```
    location /api/ {
        proxy_pass http://web2:8081;
    }
    location /static/ {
        root /var/www/shop;
        expires 1h;
    }
    location /legacy/ {
        proxy_pass http://web1:8080/;
    }
```

et à la fin du fichier :

```
server {
    listen 80;
    server_name old.shop.tp;
    return 301 http://www.shop.tp$request_uri;
}
server {
    listen 80;
    server_name api.shop.tp;
    include /etc/nginx/snippets/shop-proxy.conf;
    location / {
        proxy_pass http://web2:8081;
    }
}
```

puis `nginx -t && systemctl reload nginx`.
"""), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- `proxy_pass http://web1:8080/;` (avec la barre finale) remplace `/legacy/` par `/` ; sans chemin, la
  requête est transmise telle quelle.
- `root /var/www/shop;` et non `.../static` : le chemin de la requête est ajouté à `root`.
- Évaluation : `http://api.shop.tp/v1/items` et `www.shop.tp/api/v1/items` répondent `APP=api` avec le
  bon `PATH=` ; `/static/style.css` contient le jeton du fichier fourni (1 point) et porte `Expires` ou
  `Cache-Control: max-age` (1 point) ; `/legacy/orders/42?x=1` arrive comme `/orders/42?x=1` ;
  `http://old.shop.tp/sale/today?x=1` redirige vers `http(s)://www.shop.tp/sale/today?x=1`.
""").format(site=ns._solution_nginx_site(3).rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("route_api_name"), max_grade=2, grade_part=part3,
            grade=2 * int(_is_page(api_vhost, "api") and api_vhost.field("PATH") == "/v1/items"),
            description=tr("api.shop.tp publie l'API, chemin transmis tel quel"),
        )
        self.add_grade_element(
            title=no_tr("route_api_path"), max_grade=2, grade_part=part3,
            grade=2 * int(_is_page(api_path, "api") and api_path.field("PATH") == "/api/v1/items"),
            description=tr("www.shop.tp/api/ publie l'API, chemin transmis tel quel"),
        )
        self.add_grade_element(
            title=no_tr("route_static"), max_grade=2, grade_part=part3,
            grade=int(static_ok) + int(static_ok and ("max-age" in _norm(static.header("cache-control"))
                                                      or bool(static.header("expires")))),
            description=tr("/static/ est servi par nginx depuis /var/www/shop/static/, avec une durée de validité"),
        )
        self.add_grade_element(
            title=no_tr("route_prefix"), max_grade=2, grade_part=part3,
            grade=2 * int(_is_page(legacy) and legacy.field("PATH") == "/orders/42?x=1"),
            description=tr("/legacy/ est transmis à la boutique sans son préfixe"),
        )
        self.add_grade_element(
            title=no_tr("route_old_name"), max_grade=2, grade_part=part3,
            grade=2 * int(old.redirect and bool(re.fullmatch(rf"https?://{re.escape(SITE)}/sale/today\?x=1",
                                                              old.header("location")))),
            description=tr("old.shop.tp redirige vers la même page de www.shop.tp"),
        )

        # =====================================================================
        # Partie 4 — Répartir la charge avec nginx
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Partie 4 — Répartir la charge avec nginx"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un groupe de serveurs : upstream"),
            hash="08c777d644fcfc0e",
            description=tr("""
Un seul serveur d'application ne suffit plus (sections @@ref:lb@@ et @@ref:nginx-lb@@). Dans
`/etc/nginx/conf.d/` :

1. déclarez un `upstream` pour la boutique (port 8080) et utilisez-le dans tous les `proxy_pass` de la
   boutique : **`web1`**, deux fois plus puissant, a un **poids double** de celui de **`web2`** ;
   **`web3`** est un serveur de **secours** (`backup`) qui ne sert que si les deux autres sont
   indisponibles ; `web4`, en panne, n'en fait pas partie ;
2. déclarez un second `upstream` pour l'API (port 8081 de `web2` et `web3`) ;
3. depuis `client` : `for i in $(seq 12); do curl -s http://www.shop.tp/ | grep SERVER; done` ;
4. avec `proxy_pass http://web1:8080`, nginx ouvrait une connexion TCP vers le serveur d'application pour
   chaque requête (`HTTP_VERSION=HTTP/1.1`, `CONN_REQUESTS=1`) ; vers un `upstream`, il garde des connexions
   ouvertes et les réutilise. Écrivez ce réglage (`keepalive`), puis regardez `CONN_REQUESTS` augmenter sur
   une boucle de 40 requêtes ;
5. simulez une panne : sur `proxy`, `curl 'http://web1:8080/_admin/down?seconds=30'`, puis
   `systemctl restart nginx`, qui ferme les connexions gardées ouvertes (`web1` ne refuse que les
   nouvelles). Relancez la boucle : nginx constate l'échec et se rabat sur les autres serveurs (tests de vie
   **passifs**, section @@ref:health@@) ; lisez `/var/log/nginx/error.log`. Recommencez avec `web1` **et**
   `web2`.
""")
            + hint(tr("""
**Indice 1.** Le bloc `upstream`, ses poids, le serveur de secours et les connexions gardées ouvertes sont à la fin de
la section @@ref:lb@@ ; les tests de vie passifs, juste avant.
"""))
            + hint(tr("""
**Indice 2.**

- `host not found in upstream` : le nom écrit dans `proxy_pass` n'est pas celui de l'`upstream`, ou son
  fichier de `/etc/nginx/conf.d/` ne finit pas par `.conf`.
- Changez **tous** les `proxy_pass` de la boutique et de l'API, sans oublier `/legacy/`, qui garde sa barre
  oblique finale.
- Chaque processus de nginx a son propre tourniquet et ses propres connexions : une dizaine de requêtes
  peuvent toutes aller à `web1` avec `CONN_REQUESTS=1`. Lancez la boucle sur `$(seq 40)` avant de conclure,
  et affichez aussi `CONN_REQUESTS`.
- Les deux lignes qui accompagnent `keepalive` sont des directives de mandataire : leur place est dans le
  fichier de `snippets/`, pas dans l'`upstream`.
- Si `web1` et `web2` répondent encore pendant la panne, nginx se sert des connexions qu'il gardait :
  redémarrez-le après le dernier `/_admin/down`, et lancez la boucle dans les 30 secondes.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, tout le contenu de `/etc/nginx/conf.d/shop.conf` :

```
{http}```

à la fin de `/etc/nginx/snippets/shop-proxy.conf` :

```
proxy_http_version 1.1;
proxy_set_header Connection "";
```

puis les `proxy_pass` du site, tous d'un coup :

```
sed -i 's|http://web1:8080|http://shop_app|; s|http://web2:8081|http://shop_api|' /etc/nginx/sites-available/shop
grep -n proxy_pass /etc/nginx/sites-available/shop
nginx -t && systemctl reload nginx
```
""").format(http=ns._solution_nginx_http(4)), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/nginx/conf.d/shop.conf` :

```nginx
{http}
```

Dans `/etc/nginx/snippets/shop-proxy.conf`, pour `keepalive` :

```nginx
proxy_http_version 1.1;
proxy_set_header Connection "";
```

et dans `/etc/nginx/sites-available/shop`, `proxy_pass http://shop_app;` (`http://shop_app/;` pour
`/legacy/`) et `proxy_pass http://shop_api;`.

- Chaque processus de travail de nginx (`worker_processes auto`) a son propre tourniquet : sur une
  rafale de requêtes la proportion observée n'est pas exactement 2 pour 1 (18 / 6 sur 24 requêtes,
  par exemple).
- Évaluation, sur 24 requêtes : `web1` et `web2` répondent tous les deux (2 points) ; `web1` a un poids
  double de celui de `web2` dans `nginx -T` et répond plus souvent (2 points) ; `web3` est déclaré
  `backup` et ne répond jamais (2 points) ; une réponse au moins porte `HTTP_VERSION=HTTP/1.1` et
  `CONN_REQUESTS` supérieur à 1 (2 points : un `upstream` suffit, nginx l'active par défaut depuis la
  version 1.29.7).
""").format(http=ns._solution_nginx_http(4).rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("lb_pool"), max_grade=2, grade_part=part4,
            grade=2 * int(lb_ok and burst[SICK_BACKEND] == 0),
            description=tr("web1 et web2 servent tous les deux la boutique (et jamais web4)"),
        )
        self.add_grade_element(
            title=no_tr("lb_weights"), max_grade=2, grade_part=part4,
            grade=2 * int(lb_ok and weights_declared and burst["web1"] > burst["web2"]),
            description=tr("web1 a un poids double de celui de web2 et répond plus souvent"),
        )
        self.add_grade_element(
            title=no_tr("lb_backup"), max_grade=2, grade_part=part4,
            grade=2 * int(lb_ok and backup_declared and burst["web3"] == 0),
            description=tr("web3 est un serveur de secours : déclaré backup, il ne répond pas"),
        )
        self.add_grade_element(
            title=no_tr("lb_keepalive"), max_grade=2, grade_part=part4, grade=2 * int(lb_ok and keepalive_seen),
            description=tr("nginx réutilise ses connexions vers les serveurs d'application (HTTP/1.1, keepalive)"),
        )

        # =====================================================================
        # Partie 5 — Terminaison TLS
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Partie 5 — Terminaison TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("HTTPS sur le reverse proxy"),
            hash="14f01ae5b2aa55dd",
            description=tr("""
Le site doit être servi en HTTPS, les serveurs d'application restant en HTTP (section @@ref:tls@@) :

1. le `server` de `www.shop.tp` écoute sur le port **443** avec le certificat et la clé fournis dans
   `/etc/ssl/shop/` ; depuis `client`, `curl -v https://www.shop.tp/` doit réussir **sans `-k`** ;
2. sur le port 80, `www.shop.tp` ne sert plus rien : toute requête est **redirigée** (`301`) vers la
   même adresse en `https://` (chemin et paramètres compris) ;
3. les réponses HTTPS portent l'en-tête **HSTS** ;
4. vérifiez dans la page ce que reçoit le serveur d'application : `HEADER_X_FORWARDED_PROTO=https` ;
5. activez **HTTP/2** (`curl -sI --http2 https://www.shop.tp/` répond `HTTP/2 200`) ;
6. le serveur par défaut de la partie 2 doit aussi couvrir le port 443, sans présenter de
   certificat à un nom inconnu (`ssl_reject_handshake on;`) ; `old.shop.tp` redirige maintenant vers
   `https://www.shop.tp`.

`api.shop.tp` reste en HTTP dans ce TP.
""")
            + hint(tr("""
**Indice 1.** La section @@ref:tls@@ donne les deux `server` à écrire (443, et 80 qui redirige) et la ligne de l'en-tête
HSTS ; le serveur par défaut est celui de la section @@ref:nginx@@.
"""))
            + hint(tr("""
**Indice 2.**

- `conflicting server name "www.shop.tp"` : deux `server` portent ce nom sur le même port. Celui de la
  boutique doit quitter le port 80, où il ne reste que la redirection.
- `no "ssl_certificate" is defined for the "listen ... ssl" directive` : le serveur par défaut du port 443
  n'a pas `ssl_reject_handshake on;`.
- `the "listen ... http2" directive is deprecated` n'est qu'un avertissement : la configuration marche. La
  forme récente est une ligne `http2 on;`.
- `tlsv1 unrecognized name` pour un nom inconnu en HTTPS : c'est le refus attendu.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, dans `/etc/nginx/sites-available/shop` : dans le `server` de `www.shop.tp`, remplacez
`listen 80;` par

```
    listen 443 ssl http2;
    ssl_certificate     {cert};
    ssl_certificate_key {key};
    add_header Strict-Transport-Security "max-age=31536000" always;
```

sous `listen 80 default_server;`, ajoutez

```
    listen 443 ssl default_server;
    ssl_reject_handshake on;
```

à la fin du fichier

```
server {{
    listen 80;
    server_name www.shop.tp;
    return 301 https://$host$request_uri;
}}
```

et dans le `server` de `old.shop.tp`, écrivez `https://` au lieu de `http://`. Puis
`nginx -t && systemctl reload nginx`.
""").format(cert=CERT_FILE, key=KEY_FILE), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- Évaluation : le certificat présenté sur le port 443 pour `www.shop.tp` est celui de `/etc/ssl/shop/`
  (2 points) ; `https://www.shop.tp/` vérifié avec l'autorité interne renvoie une page de la boutique
  (2 points) ; `http://www.shop.tp/account/x?y=1` redirige vers `https://www.shop.tp/account/x?y=1`
  (2 points) ; en-tête `Strict-Transport-Security` (1 point) ; `X-Forwarded-Proto: https` reçu par le
  serveur d'application (1 point) ; réponse en HTTP/2 (2 points).
""").format(site=ns._solution_nginx_site(5).rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("tls_certificate"), max_grade=2, grade_part=part5,
            grade=2 * int(served is not None and bool(site_fingerprint) and _hex(served["fingerprint"]) == site_fingerprint),
            description=tr("le port 443 de proxy présente le certificat fourni de www.shop.tp"),
        )
        self.add_grade_element(
            title=no_tr("tls_verified_page"), max_grade=2, grade_part=part5, grade=2 * int(secure_ok),
            description=tr("https://www.shop.tp/, certificat vérifié, renvoie une page de la boutique"),
        )
        self.add_grade_element(
            title=no_tr("tls_redirect"), max_grade=2, grade_part=part5,
            grade=2 * int(redirect.redirect and redirect.header("location") == f"https://{SITE}/account/x?y=1"),
            description=tr("le port 80 redirige vers la même adresse en https"),
        )
        self.add_grade_element(
            title=no_tr("tls_hsts"), max_grade=1, grade_part=part5,
            grade=int(secure_ok and "max-age=" in _norm(secure.header("strict-transport-security"))),
            description=tr("les réponses HTTPS portent l'en-tête Strict-Transport-Security"),
        )
        self.add_grade_element(
            title=no_tr("tls_forwarded_proto"), max_grade=1, grade_part=part5,
            grade=int(secure_ok and request_header(secure.body, "X-Forwarded-Proto") == "https"),
            description=tr("le serveur d'application sait que le client est en HTTPS"),
        )
        self.add_grade_element(
            title=no_tr("tls_http2"), max_grade=2, grade_part=part5,
            grade=2 * int(secure_ok and secure.http_version == "2"),
            description=tr("le site répond en HTTP/2"),
        )

        # =====================================================================
        # Partie 6 — Protéger et fiabiliser
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Partie 6 — Protéger et fiabiliser"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Contrôle d'accès, limitation de débit, délais, compression"),
            hash="a197c9f88483a456",
            description=tr("""
Le reverse proxy protège les serveurs d'application (section @@ref:protect@@). Les valeurs
(compte, phrase) sont dans la première question.

1. **`/admin/`** (sur `www.shop.tp`) demande une authentification *Basic* : créez le compte avec
   `htpasswd` dans `/etc/nginx/htpasswd` ;
2. **`/nginx_status`** (sur `www.shop.tp`) affiche l'état de nginx (`stub_status`) pour l'adresse de
   **`client` seulement** ; les autres reçoivent `403` ;
3. l'API (`api.shop.tp`, et `/api/` sur `www.shop.tp`) est limitée à **5 requêtes par seconde et par
   adresse cliente**, avec une avance tolérée de 5 requêtes servies sans attente ; les requêtes en trop
   reçoivent **`429`**. Essayez depuis `client` :
   `curl -s -o /dev/null -w '%{http_code} ' 'http://api.shop.tp/api/ping?i=[1-30]'` ;
4. **`/reports/`** (sur `www.shop.tp`) était servi par une ancienne application, sur le port **8090**
   de `web3`, aujourd'hui **arrêtée** : transmettez-lui ce chemin et constatez le `502` de
   `https://www.shop.tp/reports/monthly`. Les erreurs `502`, `503` et `504` doivent afficher une **page
   de maintenance** `/var/www/shop/maintenance.html`, à écrire, qui contient la phrase de votre instance ;
5. les réponses `text/plain` sont **compressées** (essayez `/big` :
   `curl -s -o /dev/null -D - --compressed https://www.shop.tp/big`) ;
6. **à observer** (non évalué) : `time curl -s https://www.shop.tp/slow?ms=8000` attend 8 s. Bornez
   l'attente à 3 s (`proxy_read_timeout`), recommencez, puis demandez aussitôt la page d'accueil :
   que répond le site pendant les dix secondes qui suivent, et pourquoi ? (`error.log`,
   section @@ref:nginx-lb@@)
""")
            + hint(tr("""
**Indice 1.** La section @@ref:protect@@ traite les points dans l'ordre de la question, avec un bloc à adapter pour
chacun ; ce qui suit un délai dépassé est à la fin de la section @@ref:lb@@.
"""))
            + hint(tr("""
**Indice 2.**

- `/admin/` : `403` même avec le bon compte, le fichier `/etc/nginx/htpasswd` n'existe pas. L'option `-c`
  de `htpasswd` le crée, et l'efface s'il existait.
- `/nginx_status` : `403` aussi depuis `client`, `deny all;` est écrit avant `allow`.
- API : des `503` au lieu des `429`, il manque `limit_req_status`. La zone se déclare une fois, au niveau
  `http` (`conf.d/`) ; `limit_req` se met aux **deux** endroits qui publient l'API.
- `/reports/monthly` affiche une page `404` de nginx : la page de maintenance n'est pas à l'endroit que
  désignent `root` et son nom (`error.log`).
- `/big` sans `Content-Encoding` : `gzip on;` seul ne compresse que le HTML.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy` :

```
htpasswd -bc /etc/nginx/htpasswd {user} '{password}'
echo '<h1>{sentence}</h1>' > /var/www/shop/maintenance.html
```

À la fin de `/etc/nginx/conf.d/shop.conf` :

```
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

Dans `/etc/nginx/sites-available/shop`, sous `server_name api.shop.tp;` et sous `location /api/ {{` :

```
        limit_req zone=api burst=5 nodelay;
        limit_req_status 429;
```

et sous la ligne `include` du `server` de `www.shop.tp` (sans la partie 4, `http://web1:8080` remplace
`http://shop_app`) :

```
    gzip on;
    gzip_types text/plain application/json;
    proxy_read_timeout 3s;
    error_page 502 503 504 /maintenance.html;
    location = /maintenance.html {{
        root /var/www/shop;
        internal;
    }}
    location /admin/ {{
        auth_basic "Shop administration";
        auth_basic_user_file /etc/nginx/htpasswd;
        proxy_pass http://shop_app;
    }}
    location = /nginx_status {{
        stub_status;
        allow {client};
        deny all;
    }}
    location /reports/ {{
        proxy_pass http://web3:8090;
    }}
```

puis `nginx -t && systemctl reload nginx`.
""").format(user=ADMIN_USER, password=d.admin_password, sentence=d.maintenance_sentence,
                  client=client_ip), level=3)
            + instructor(
                tr("""
**Solution.** `htpasswd -bc /etc/nginx/htpasswd {user} '{password}'`, la page
`/var/www/shop/maintenance.html` contenant « {sentence} », dans `/etc/nginx/conf.d/shop.conf` :

```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

et `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- `gzip on;` est en commentaire dans le `nginx.conf` du paquet : il faut l'écrire, avec `gzip_types`
  (sans lui, seul `text/html` est compressé).
- Point 6 : après 3 s sans réponse nginx essaie le serveur suivant de l'`upstream`, puis le serveur de
  secours : le `504` arrive au bout de 9 s environ. Chaque délai dépassé compte comme un échec
  (`max_fails=1 fail_timeout=10s` par défaut) : les trois serveurs sont écartés pendant 10 s et tout le
  site répond `502` (`no live upstreams`), par la page de maintenance. Une seule page lente a coupé
  le site : c'est pourquoi l'évaluation ne provoque jamais de délai dépassé.
- Évaluation : `/admin/panel` sans compte : `401` et `WWW-Authenticate: Basic` (1 point), avec le compte :
  la page (1 point), avec un mauvais mot de passe : `401` (1 point) ; `/nginx_status` : la page d'état
  depuis `client` (1 point), `403` depuis une autre adresse (1 point) ; 30 requêtes d'affilée sur
  `api.shop.tp` : la première réussit et dix au moins reçoivent `429` (1 point), une requête 2 s plus
  tard réussit (1 point) ; `/reports/monthly` : `502` (1 point) avec la phrase (1 point) ; `/big`
  demandé avec `Accept-Encoding: gzip` : `Content-Encoding: gzip` (1 point).
""").format(user=ADMIN_USER, password=d.admin_password, sentence=d.maintenance_sentence,
            site=ns._solution_nginx_site(6).rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("protect_basic_auth"), max_grade=3, grade_part=part6,
            grade=int(auth_asked) + int(auth_asked and auth_good)
                  + int(auth_asked and auth_good and admin_bad.code == 401),
            description=tr("/admin/ demande une authentification Basic et accepte le compte donné"),
        )
        self.add_grade_element(
            title=no_tr("protect_status_page"), max_grade=2, grade_part=part6,
            grade=int(status_ok) + int(status_ok and status_probe.code == 403),
            description=tr("/nginx_status : la page d'état pour client seulement"),
        )
        self.add_grade_element(
            title=no_tr("protect_rate_limit"), max_grade=2, grade_part=part6,
            grade=int(limited) + int(limited and rate_after == 200),
            description=tr("l'API est limitée à 5 requêtes par seconde et par client (code 429)"),
        )
        self.add_grade_element(
            title=no_tr("protect_error_page"), max_grade=2, grade_part=part6,
            grade=int(site_ok and reports.code == 502)
                  + int(site_ok and reports.code == 502 and d.maintenance_sentence in reports.body),
            description=tr("/reports/, dont le serveur est arrêté, donne 502 et la page de maintenance"),
        )
        self.add_grade_element(
            title=no_tr("protect_gzip"), max_grade=1, grade_part=part6,
            grade=int(big.ok and "gzip" in _norm(big.header("content-encoding"))),
            description=tr("les réponses text/plain sont compressées"),
        )

        # =====================================================================
        # Partie 7 — Un cache : Varnish
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Partie 7 — Un cache : Varnish"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Mettre le catalogue en cache"),
            hash="b7e902600abfe13f",
            description=tr("""
Les pages du catalogue sont lentes à calculer et identiques pour tous les visiteurs : un cache
soulagerait les serveurs d'application (sections @@ref:cache@@ et @@ref:varnish@@). Sur `proxy`,
configurez **Varnish** (`/etc/varnish/default.vcl`, port **6081**, à côté de nginx). Testez depuis
`client` avec `curl -i --resolve www.shop.tp:6081:<adresse de proxy> http://www.shop.tp:6081/...` ou
plus simplement `curl -i -H 'Host: www.shop.tp' http://proxy:6081/...`.

1. déclarez les backends **`web1`** et **`web2`** (port 8080), chacun avec une **sonde** sur `/health`,
   et répartissez les requêtes entre eux en tourniquet (`directors`) ; démarrez Varnish ;
   `varnishadm backend.list` montre leur état ;
2. demandez deux fois `/catalog/shoes` : observez `REQUEST_ID=`, `Age:` et `X-Varnish:`. La page
   n'est **pas** mise en cache : l'application pose un cookie de pistage (`Set-Cookie: tracking=...`)
   sur chaque page du catalogue, et un navigateur le renvoie ensuite. Faites en sorte que les pages
   **`/catalog/`** soient gardées **une minute**, que le client envoie un cookie ou non, et que le
   `Set-Cookie` de ces pages ne parvienne plus au client ;
3. ajoutez à chaque réponse un en-tête **`X-Cache`** valant `HIT` ou `MISS` ;
4. **rien d'autre ne change** : `/cart` (le panier, page privée) et les pages portant une session ne
   doivent jamais être servies depuis le cache. Vérifiez avec
   `curl -H 'Cookie: cart=alpha' ...` puis `curl -H 'Cookie: cart=beta' ...` ;
5. la méthode **`PURGE`** retire une page du cache ; elle n'est permise que depuis `proxy` lui-même
   (`localhost`), les autres reçoivent `405` :
   `curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes` ;
6. mesurez : `ab -n 200 -c 10 -H 'Host: www.shop.tp' http://proxy:6081/catalog/shoes` depuis `client`,
   puis la même page directement sur `web1` depuis `proxy`.
""")
            + hint(tr("""
**Indice 1.** Un `default.vcl` complet est dans la section @@ref:cache@@, avec le rôle de chaque sous-routine ; le
paragraphe qui le suit dit ce que fait le VCL intégré d'une requête ou d'une réponse qui porte un cookie.
"""))
            + hint(tr("""
**Indice 2.**

- `503 Backend fetch failed` : Varnish utilise encore le fichier livré, dont le backend n'existe pas ;
  `varnishadm backend.list` doit montrer `web1` et `web2`, `healthy`.
- `systemctl reload varnish` échoue : l'ancien VCL continue de servir. La ligne fautive (souvent un `;`
  oublié) est montrée par `varnishd -C -f /etc/varnish/default.vcl > /dev/null`.
- `REQUEST_ID` qui change et un seul numéro dans `X-Varnish` : il faut retirer **les deux** cookies, celui
  de la requête (`vcl_recv`) et le `Set-Cookie` de la réponse (`vcl_backend_response`), sur `/catalog/`
  seulement.
- Un `405` à `PURGE` ne prouve rien tant que `Server: ShopApp` est dans la réponse : c'est l'application qui
  refuse, votre VCL n'a pas traité la méthode.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, tout le contenu de `/etc/varnish/default.vcl` :

```
{vcl}```

puis `systemctl restart varnish`, et une fois les sondes passées :

```
sleep 5; varnishadm backend.list
for i in 1 2; do curl -s -i -H 'Host: www.shop.tp' -b tracking=1 http://localhost:6081/catalog/shoes; done
curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes
```
""").format(vcl=ns._solution_vcl()), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/varnish/default.vcl`, puis `systemctl restart varnish` (`reload` ensuite) :

```vcl
{vcl}
```

- Le cookie n'est retiré que pour `/catalog/` : le retirer partout mettrait en cache des pages privées.
- Évaluation, depuis le client caché, sur le port 6081 avec `Host: www.shop.tp` : une page de la
  boutique avec `Via: ... varnish` (2 points) ; `web1` et `web2` répondent tous les deux (1 point) et
  deux backends au moins ont une sonde et sont `healthy` dans `varnishadm backend.list` (1 point) ; une
  page `/catalog/` nouvelle demandée deux fois avec un cookie : même `REQUEST_ID` (2 points), sans
  `Set-Cookie` (1 point) ; `X-Cache: MISS` puis `HIT` (1 point) ; `/cart` demandé avec deux cookies
  différents donne deux réponses différentes (2 points, si le catalogue est en cache) ; depuis `proxy`,
  `PURGE` vide la page (1 point) et il est refusé au client caché (1 point).
""").format(vcl=ns._solution_vcl().rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("cache_varnish"), max_grade=2, grade_part=part7, grade=2 * int(v_ok),
            description=tr("Varnish, sur le port 6081 de proxy, renvoie les pages de la boutique"),
        )
        self.add_grade_element(
            title=no_tr("cache_backends"), max_grade=2, grade_part=part7,
            grade=int(v_ok and v_dist["web1"] >= 1 and v_dist["web2"] >= 1) + int(v_ok and len(probed) >= 2),
            description=tr("web1 et web2 en tourniquet, surveillés par une sonde"),
        )
        self.add_grade_element(
            title=no_tr("cache_catalog"), max_grade=3, grade_part=part7,
            grade=2 * int(v_ok and cached) + int(v_ok and cached and not v_catalog[1].header_values("set-cookie")),
            description=tr("les pages /catalog/ sont mises en cache malgré les cookies, sans Set-Cookie"),
        )
        self.add_grade_element(
            title=no_tr("cache_header"), max_grade=1, grade_part=part7,
            grade=int(v_ok and cached and _norm(v_catalog[0].header("x-cache")) == "miss"
                      and _norm(v_catalog[1].header("x-cache")) == "hit"),
            description=tr("l'en-tête X-Cache vaut MISS puis HIT"),
        )
        self.add_grade_element(
            title=no_tr("cache_private"), max_grade=2, grade_part=part7,
            grade=2 * int(v_ok and cached and v_cart_a.field("CART") == "alpha" and v_cart_b.field("CART") == "beta"
                          and v_cart_a.field("REQUEST_ID") != v_cart_b.field("REQUEST_ID")),
            description=tr("une page privée (/cart) n'est jamais servie depuis le cache"),
        )
        self.add_grade_element(
            title=no_tr("cache_purge"), max_grade=2, grade_part=part7,
            grade=int(purged) + int(purged and v_purge_probe.code is not None and 400 <= v_purge_probe.code < 500),
            description=tr("PURGE retire une page du cache, depuis proxy seulement"),
        )

        # =====================================================================
        # Partie 8 — HAProxy : répartition de charge et tests de vie
        # =====================================================================
        part8 = self.add_grade_part(no_tr("part8"), tr("Partie 8 — HAProxy : répartition de charge et tests de vie"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Un répartiteur de charge sur lb1"),
            hash="bd2f7ed52667f369",
            description=tr("""
L'application est aussi publiée sous le nom **`app.shop.tp`** par une paire de répartiteurs, `lb1` et
`lb2`. Commencez par **`lb1`** (sections @@ref:haproxy@@, @@ref:haproxy-lb@@ et
@@ref:haproxy-stats@@) ; tant que l'adresse virtuelle de la partie 10 n'existe pas, testez avec
`curl -H 'Host: app.shop.tp' http://lb1/`. Gardez les sections `global` et `defaults` de
`/etc/haproxy/haproxy.cfg` et ajoutez les vôtres :

1. un `frontend` écoute sur le port **80** ; un `backend` répartit en **tourniquet** entre **`web1`,
   `web2`, `web3` et `web4`** (port 8080) ; HAProxy ajoute `X-Forwarded-For` ;
2. `for i in $(seq 8); do curl -s -H 'Host: app.shop.tp' http://lb1/ | grep SERVER; done` : `web4`, en
   panne, reçoit des clients. Activez un **test de vie HTTP** sur la page **`/health`** de chaque
   serveur, réussi si elle répond `200`, de sorte qu'un serveur en panne soit retiré **en moins de
   5 s** : `web4` doit rester déclaré, et ne plus rien recevoir ;
3. publiez la **page de statistiques** sur le port **8404**, adresse `/stats`, protégée par le compte
   de la première question : ouvrez-la dans Firefox depuis `client` (`http://lb1:8404/stats`) ;
4. observez un serveur tomber puis revenir : `curl 'http://web2:8080/_admin/health?state=down'`
   depuis `lb1`, la page de statistiques, puis `state=up` ; les tests de vie reçus se lisent dans
   `curl http://web2:8080/_log` ;
5. sortez `web3` du service **sans recharger HAProxy**, puis remettez-le :
   `echo "set server <backend>/web3 state drain" | socat stdio /run/haproxy/admin.sock`
   (puis `state ready`) ; `hatop -s /run/haproxy/admin.sock` montre la même chose en continu.
""")
            + hint(tr("""
**Indice 1.** La section @@ref:haproxy@@ donne un `frontend`, un `backend` avec son test de vie et la section de la page
de statistiques ; ce que mesure un test de vie est expliqué dans la section @@ref:lb@@.
"""))
            + hint(tr("""
**Indice 2.**

- L'état des serveurs sans navigateur, cinq secondes après chaque `systemctl restart haproxy` :
  `echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37`.
- `no check` : le mot `check` manque sur les serveurs (ou sur `default-server`), les autres lignes du test
  ne servent alors à rien.
- `web4` reste `UP` avec `check` seul, et aussi avec `option httpchk` seul : son port et sa page d'accueil
  répondent. Il faut nommer la page de santé.
- Ne retirez pas `web4` de la liste : HAProxy doit le déclarer `DOWN` lui-même (`L7STS`).
- `haproxy -c -f …` n'affiche rien quand le fichier est bon.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lb1`, à la fin de `/etc/haproxy/haproxy.cfg`, après la section `defaults` :

```
{sections}```

puis :

```
haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy
sleep 5; echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37
```
""").format(sections=ns._solution_haproxy_sections(8)), level=3)
            + instructor(
                tr("""
**Solution.** À la suite des sections `global` et `defaults` de `/etc/haproxy/haproxy.cfg` :

```haproxy
{sections}
```

puis `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.

- `check` seul teste la connexion TCP et `option httpchk` seul envoie `OPTIONS /` : `web4`, dont le port
  et les pages répondent, resterait en service ; il faut `option httpchk GET /health`.
- `inter 2s fall 2` : un serveur est retiré après deux échecs espacés de 2 s.
- Évaluation : `lb1`, port 80, renvoie une page de la boutique (2 points) ; sur 12 requêtes, trois
  serveurs au moins se partagent les réponses à une requête près (2 points) ; `web1`, `web2` et `web3`
  ont reçu des `GET /health` de `lb1` dans les 20 dernières secondes (1 point), les serveurs de la
  boutique, `web4` compris, sont déclarés avec un test de niveau 7 et seul `web4` est `DOWN` dans
  `show stat` (1 point), `web4` ne répond à aucune des 12 requêtes (1 point) ; l'adresse du client est
  le dernier élément de `X-Forwarded-For` (2 points) ; `http://lb1:8404/stats` : `401` sans compte
  (1 point), la page avec le compte (1 point), et `/stats;csv` liste les serveurs (1 point).
""").format(sections=ns._solution_haproxy_sections(8).rstrip())
            ),
        )
        spread = [h_dist[m] for m in BACKENDS if h_dist[m]]
        self.add_grade_element(
            title=no_tr("haproxy_frontend"), max_grade=2, grade_part=part8, grade=2 * int(h_ok),
            description=tr("HAProxy, sur le port 80 de lb1, renvoie les pages de la boutique"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_roundrobin"), max_grade=2, grade_part=part8,
            grade=2 * int(h_ok and sum(spread) == HA_BURST and len(spread) >= 3 and max(spread) - min(spread) <= 1),
            description=tr("les serveurs se partagent les requêtes en tourniquet"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_health_checks"), max_grade=3, grade_part=part8,
            grade=int(h_ok and all(m in checked for m in BACKENDS[:3])) + int(states_ok)
                  + int(declared and sum(spread) == HA_BURST and all(h_dist[m] == 0 for m in sick)
                        and (bool(sick) or states_ok)),
            description=tr("test de vie HTTP sur /health : web4, en panne, reste déclaré et ne reçoit plus rien"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_forwardfor"), max_grade=2, grade_part=part8,
            grade=2 * int(h_ok and h_xff[-1:] == [probe_ip]),
            description=tr("HAProxy transmet l'adresse du client dans X-Forwarded-For"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_stats"), max_grade=3, grade_part=part8,
            grade=int(stats_none.code == 401) + int(stats_none.code == 401 and stats_good.ok)
                  + int(stats_none.code == 401 and stats_csv.ok and csv_servers >= 3),
            description=tr("la page de statistiques, port 8404, protégée par le compte donné"),
        )

        # =====================================================================
        # Partie 9 — HAProxy : persistance, aiguillage, mode TCP, TLS
        # =====================================================================
        part9 = self.add_grade_part(no_tr("part9"), tr("Partie 9 — HAProxy : persistance, aiguillage, mode TCP, TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Sessions, API, service TCP et HTTPS"),
            hash="2aafa588d8e43241",
            description=tr("""
Toujours sur `lb1` (sections @@ref:sticky@@, @@ref:haproxy-l7@@ et @@ref:haproxy-tcp@@) :

1. **le problème** : depuis `client`,
   `curl -s -c /tmp/jar -H 'Host: app.shop.tp' 'http://lb1/login?user=moi'` ouvre une session, puis
   répétez `curl -s -b /tmp/jar -o /dev/null -w '%{http_code}\\n' -H 'Host: app.shop.tp' http://lb1/account` :
   deux fois sur trois, `401`. La session est dans la mémoire du serveur qui a traité `/login` ;
2. **persistance par cookie** : HAProxy pose un cookie nommé **`SRV`** dont la valeur est le **nom du
   serveur** (`web1`, `web2`...) et renvoie au même serveur les requêtes qui le portent. Refaites
   l'essai : `/account` répond toujours `200` ;
3. **aiguillage** : les requêtes dont le chemin commence par **`/api/`** vont à un second `backend`,
   l'API (port **8081** de `web2` et `web3`, avec test de vie) ;
4. **mode TCP** : les serveurs `web1`, `web2` et `web3` offrent aussi un service qui n'est pas du HTTP,
   sur le port **2000** (`nc web1 2000` depuis `lb1`). Publiez-le sur le port 2000 de `lb1` en
   **`mode tcp`**, réparti par **hachage de l'adresse source** : un client retrouve toujours le même
   serveur (`nc lb1 2000` depuis `client`) ;
5. **HTTPS** : le `frontend` écoute aussi sur le port **443** avec le certificat fourni (HAProxy veut
   certificat et clé dans un seul fichier, à construire dans `/etc/haproxy/certs/`), et indique au
   serveur d'application le protocole du client dans `X-Forwarded-Proto` (`https` ou `http`).
""")
            + hint(tr("""
**Indice 1.** Les lignes du cookie, de l'ACL, du mode TCP et du HTTPS sont dans la section @@ref:haproxy@@
(« Persistance et aiguillage », puis « Mode TCP et TLS ») ; les algorithmes de répartition, dans le tableau
de la section @@ref:lb@@.
"""))
            + hint(tr("""
**Indice 2.**

- Le cookie demande **deux** choses : la ligne `cookie SRV …` du `backend`, et une valeur `cookie web1` sur
  chaque ligne `server`. Sans la seconde, HAProxy envoie un cookie vide, et `/account` répond encore `401`.
- `No Private Key found` : le fichier donné à `crt` ne contient que le certificat ; mettez certificat et clé
  dans un même fichier. `unable to stat SSL certificate` : ce fichier n'est pas à l'endroit écrit.
- `'option httplog' not usable with proxy …` : simple avertissement, hérité de `defaults` ; `option tcplog`
  dans la section TCP le fait disparaître.
- `X-Forwarded-Proto` doit valoir `http` sur le port 80 aussi : deux lignes, avec des conditions contraires.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lb1` :

```
mkdir -p /etc/haproxy/certs
cat {cert} {key} > /etc/haproxy/certs/shop.pem
chmod 600 /etc/haproxy/certs/shop.pem
```

Dans `/etc/haproxy/haproxy.cfg`, ce qui suit la section `defaults` devient :

```
{sections}```

puis `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.
""").format(cert=CERT_FILE, key=KEY_FILE, sections=ns._solution_haproxy_sections(9)), level=3)
            + instructor(
                tr("""
**Solution.** `{pem}`, et les sections deviennent :

```haproxy
{sections}
```

- `indirect` : le cookie `SRV` n'est pas transmis au serveur d'application ; `nocache` : la réponse
  qui le pose ne doit pas être gardée par un cache.
- `option tcplog` évite l'avertissement dû à `option httplog` hérité de `defaults`.
- Évaluation : la première réponse pose `Set-Cookie: SRV=...` (1 point) ; `/login` puis quatre
  `/account` avec les cookies reçus : quatre `200` (1 point) ; trois requêtes portant `SRV=web2`
  arrivent sur `web2`, trois portant `SRV=web3` sur `web3` (1 point) ; `/api/v1/items` répond `APP=api`
  (2 points) ; le port 2000 de `lb1` renvoie la bannière d'un serveur (1 point), deux connexions depuis
  la même adresse source arrivent sur le même serveur, pour sept adresses (1 point), et ces adresses
  n'arrivent pas toutes sur le même (1 point) ; le port 443 présente le certificat fourni (1 point) et
  `https://app.shop.tp/` vérifié donne une page avec `X-Forwarded-Proto: https` (1 point).
""").format(pem=ns._solution_haproxy_pem_command(), sections=ns._solution_haproxy_sections(9).rstrip())
            ),
        )
        self.add_grade_element(
            title=no_tr("haproxy_sticky_cookie"), max_grade=3, grade_part=part9,
            grade=int(h_ok and STICKY_COOKIE in h_home.set_cookies())
                  + int(sticky_login.ok and len(sticky_accounts) == 4
                        and all(a.code == 200 and a.field("USER") == "sre" for a in sticky_accounts))
                  + int(h_ok and forced["web2"] == ["web2"] * 3 and forced["web3"] == ["web3"] * 3),
            description=tr("persistance par le cookie SRV : la session ouverte par /login reste utilisable"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_api_acl"), max_grade=2, grade_part=part9,
            grade=2 * int(h_ok and _is_page(h_api, "api") and h_api.field("PATH") == "/api/v1/items"),
            description=tr("les chemins /api/ sont envoyés au backend de l'API"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_tcp_source"), max_grade=3, grade_part=part9,
            grade=int(bool(works)) + int(len(steady) == len(sources))
                  + int(len(steady) == len(sources) and len({banners[s][1] for s in steady}) >= 2),
            description=tr("le service du port 2000 en mode TCP, réparti par hachage de l'adresse source"),
        )
        self.add_grade_element(
            title=no_tr("haproxy_https"), max_grade=2, grade_part=part9,
            grade=int(h_served is not None and bool(site_fingerprint) and _hex(h_served["fingerprint"]) == site_fingerprint)
                  + int(_is_page(h_secure) and request_header(h_secure.body, "X-Forwarded-Proto") == "https"),
            description=tr("HAProxy termine TLS sur le port 443 et l'indique au serveur d'application"),
        )

        # =====================================================================
        # Partie 10 — Haute disponibilité : keepalived
        # =====================================================================
        part10 = self.add_grade_part(no_tr("part10"), tr("Partie 10 — Haute disponibilité : keepalived"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Une adresse virtuelle pour deux répartiteurs"),
            hash="1e39ab022029ea26",
            description=tr("""
`lb1` est maintenant le point de défaillance unique (section @@ref:vrrp@@). L'adresse virtuelle, le
numéro de routeur virtuel et le mot de passe sont dans la première question ; `app.shop.tp` désigne
déjà l'adresse virtuelle dans `/etc/hosts`.

1. **`lb2`** devient le jumeau de `lb1` : même `haproxy.cfg` (copiez-le par `/shared`), même fichier
   de certificat ; vérifiez avec `curl -H 'Host: app.shop.tp' http://lb2/` ;
2. sur `lb1` et `lb2`, écrivez `/etc/keepalived/keepalived.conf` : une instance VRRP sur l'interface de
   `wan` (`eth0`) porte l'**adresse virtuelle** ; **`lb1` est le maître** (priorité la plus haute),
   `lb2` le secours ; annonces chaque seconde, authentification par le mot de passe donné ;
3. démarrez keepalived sur les deux machines : `ip addr show eth0` (qui porte l'adresse ?),
   `tcpdump -n -i eth0 vrrp` (qui annonce ?), `journalctl -u keepalived` ; depuis `client`,
   `curl http://app.shop.tp/` ;
4. arrêtez HAProxy sur `lb1` (`systemctl stop haproxy`) : l'adresse reste sur `lb1`, le service est
   coupé. Faites **surveiller HAProxy** par keepalived (`vrrp_script` et `track_script`) sur les deux
   machines : l'adresse doit passer sur `lb2` en quelques secondes, puis revenir quand HAProxy est
   relancé sur `lb1`. Pendant l'essai, laissez tourner sur `client` :
   `while sleep 1; do curl -s -m 1 http://app.shop.tp/ | grep SERVER || echo PANNE; done` ;
5. recommencez en arrêtant keepalived sur `lb1`, puis remettez tout en service.
""")
            + hint(tr("""
**Indice 1.** Un `keepalived.conf` complet est dans la section @@ref:vrrp@@, avec les commandes de vérification ;
l'adresse, le numéro et le mot de passe sont dans la question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- L'adresse arrive trois ou quatre secondes après le démarrage : `Entering MASTER STATE` dans
  `journalctl -u keepalived`, puis `ip addr show eth0`.
- L'adresse sur les **deux** machines et `received an invalid passwd from …` : les mots de passe diffèrent.
- `script chk_… is not used` : le `vrrp_script` est défini, mais l'instance ne le cite pas dans
  `track_script`. L'adresse reste alors sur `lb1` quand HAProxy est arrêté.
- `Script user 'keepalived_script' does not exist` et `SECURITY VIOLATION` sont des avertissements : le
  script tourne quand même ; `script_user root` dans `global_defs` le dit explicitement.
- Relancez HAProxy sur `lb1` après vos essais : l'évaluation y attend l'adresse.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `lb1`, dans `/etc/keepalived/keepalived.conf` :

```
{lb1}```

puis (`certs` n'existe qu'après la partie 9) :

```
cp -r /etc/haproxy/haproxy.cfg /etc/keepalived/keepalived.conf /etc/haproxy/certs /shared/
systemctl restart keepalived
```

Sur `lb2` :

```
cp -r /shared/haproxy.cfg /shared/certs /etc/haproxy/
cp /shared/keepalived.conf /etc/keepalived/
rm -r /shared/certs
cd /etc/keepalived
sed -i 's/router_id lb1/router_id lb2/; s/MASTER/BACKUP/; s/priority 150/priority 100/' keepalived.conf
systemctl restart haproxy keepalived
```
""").format(lb1=ns._solution_keepalived("lb1")), level=3)
            + instructor(
                tr("""
**Solution.** `/etc/keepalived/keepalived.conf` sur `lb1` :

```
{lb1}
```

Sur `lb2` : `router_id lb2`, `state BACKUP` et `priority 100`, le reste identique. Puis
`systemctl restart keepalived` sur les deux.

- Sans `track_script`, l'adresse reste sur une machine dont HAProxy est arrêté. Un script en échec met
  l'instance dans l'état `FAULT` : elle n'annonce plus, le secours prend l'adresse en 3 à 4 s.
- HAProxy écoute sur `*:80` : il sert l'adresse virtuelle dès qu'elle arrive sur la machine.
- Évaluation : `lb2`, port 80, renvoie des pages de la boutique venant d'au moins deux serveurs
  (2 points) ; une seule machine porte l'adresse virtuelle (1 point) et c'est la bonne (2 points) :
  `lb1` si son HAProxy et son keepalived tournent, `lb2` sinon ; `http://app.shop.tp/` sur l'adresse
  virtuelle renvoie une page de la boutique (2 points) ; des annonces VRRP portant le numéro `{vrid}`
  circulent sur `wan` (1 point) et viennent de la machine qui porte l'adresse (1 point) ; sur les deux
  machines, l'instance suit un `vrrp_script` (ou `track_process`) qui nomme `haproxy` (1 point).
""").format(lb1=ns._solution_keepalived("lb1").rstrip(), vrid=d.vrrp_id)
            ),
        )
        self.add_grade_element(
            title=no_tr("ha_second_balancer"), max_grade=2, grade_part=part10,
            grade=2 * int(_is_page(lb2_home) and len(distribution(lb2_burst)) >= 2),
            description=tr("lb2 répartit la boutique comme lb1"),
        )
        self.add_grade_element(
            title=no_tr("ha_virtual_address"), max_grade=3, grade_part=part10,
            grade=int(len(holders) == 1) + 2 * int(holders == [expected_holder]),
            description=tr("l'adresse virtuelle est portée par une seule machine : lb1 tant que son HAProxy "
                           "fonctionne, lb2 sinon"),
        )
        self.add_grade_element(
            title=no_tr("ha_virtual_service"), max_grade=2, grade_part=part10,
            grade=2 * int(len(holders) == 1 and vip_ok),
            description=tr("app.shop.tp, sur l'adresse virtuelle, renvoie les pages de la boutique"),
        )
        self.add_grade_element(
            title=no_tr("ha_vrrp_adverts"), max_grade=2, grade_part=part10,
            grade=int(vrid_seen) + int(len(holders) == 1 and any(
                a["vrid"] == d.vrrp_id and a["src"] == lb_wan[holders[0]] for a in adverts)),
            description=tr("la machine qui porte l'adresse envoie les annonces VRRP du routeur virtuel demandé"),
        )
        self.add_grade_element(
            title=no_tr("ha_track_haproxy"), max_grade=1, grade_part=part10,
            grade=int(len(holders) == 1 and all(keepalived_tracks(keepalived[m], "haproxy") for m in LOAD_BALANCERS)),
            description=tr("keepalived surveille HAProxy sur lb1 et sur lb2"),
        )

        # =====================================================================
        # Bonus — Autres outils
        # =====================================================================
        part11 = self.add_grade_part(no_tr("part11"), tr("Bonus — Apache, Caddy, nginx devant Varnish"))
        self.question_dummy(
            section=self.section(0),
            title=tr("D'autres reverse proxys"),
            hash="65f7b5263a02844f",
            description=tr("""
Trois exercices facultatifs sur `proxy` (section @@ref:others@@), sans rien retirer de ce qui précède :

1. **Apache** (`mod_proxy_balancer`) écoute sur le port **8088** et répartit la boutique entre `web1`
   et `web2` (port 8080), en transmettant l'en-tête `Host` du client. Le port 80 est pris par nginx :
   voyez `/etc/apache2/ports.conf` ;
2. **Caddy** fait la même chose sur le port **8089** (`/etc/caddy/Caddyfile`, quelques lignes) ;
3. **nginx devant Varnish** : sur `www.shop.tp`, les pages `/catalog/` passent par le cache Varnish du
   port 6081 (HTTPS chez nginx, cache chez Varnish, application derrière).

Testez depuis `client` : `curl -H 'Host: www.shop.tp' http://proxy:8088/`.
""")
            + hint(tr("""
**Indice 1.** Les configurations d'Apache et de Caddy, à adapter, et la liste des modules sont dans la section
@@ref:others@@ ; le troisième exercice n'est qu'un `location` de plus (section @@ref:nginx@@), devant le
Varnish de la partie 7.
"""))
            + hint(tr("""
**Indice 2.**

- `Invalid command 'ProxyPreserveHost'` : le module `proxy` n'est pas activé (`a2enmod`).
- `could not bind to address 0.0.0.0:80` : Apache veut encore le port de nginx, la ligne est dans
  `ports.conf`.
- `systemctl restart apache2` qui reste bloqué une minute et demie : `/var/log/apache2/error.log` contient
  `Cannot find LB Method: byrequests`, il manque un module.
- Le `location /catalog/` va dans le `server` **du port 443** ; `X-Cache` doit passer de `MISS` à `HIT` sur
  `https://www.shop.tp/catalog/shoes`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `proxy`, dans `/etc/apache2/sites-available/shop-balancer.conf` :

```
{apache}```

puis :

```
a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests
sed -i 's/^Listen 80$/Listen 8088/' /etc/apache2/ports.conf
a2dissite 000-default
a2ensite shop-balancer
systemctl restart apache2
```

Tout le contenu de `/etc/caddy/Caddyfile`, puis `systemctl restart caddy` :

```
{caddy}```

Dans `/etc/nginx/sites-available/shop`, sous la ligne `include` du `server` de `www.shop.tp`, puis
`nginx -t && systemctl reload nginx` :

```
    location /catalog/ {{
        proxy_pass http://127.0.0.1:6081;
    }}
```
""").format(apache=ns._solution_apache_site(), caddy=ns._solution_caddyfile()), level=3)
            + instructor(
                tr("""
**Solution.** Apache : `/etc/apache2/sites-available/shop-balancer.conf`

```apache
{apache}
```

puis `a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests`, `Listen 8088` à la place de
`Listen 80` dans `/etc/apache2/ports.conf`, `a2dissite 000-default`, `a2ensite shop-balancer`,
`systemctl restart apache2`. Caddy : `/etc/caddy/Caddyfile`

```
{caddy}
```

puis `systemctl restart caddy`. nginx, dans le `server` de `www.shop.tp` :

```nginx
location /catalog/ {{
    proxy_pass http://127.0.0.1:6081;
}}
```

- Évaluation : sur le port 8088, `web1` et `web2` répondent tous les deux (2 points), `HOST=www.shop.tp`
  (1 point), l'adresse du client en dernier dans `X-Forwarded-For` (1 point) ; sur le port 8089, `web1`
  et `web2` répondent (2 points), `X-Forwarded-For` (1 point) ; une page `/catalog/` nouvelle demandée
  deux fois à `https://www.shop.tp` porte le même `REQUEST_ID` (2 points) et `X-Cache: HIT` (1 point).
""").format(apache=ns._solution_apache_site().rstrip(), caddy=ns._solution_caddyfile().rstrip())
            ),
        )
        apache_dist, caddy_dist = distribution(apache_burst), distribution(caddy_burst)
        apache_ok = _is_page(apache_home)
        caddy_ok = _is_page(caddy_home)
        self.add_grade_element(
            title=no_tr("other_apache"), max_grade=4, grade_part=part11, bonus=True,
            grade=2 * int(apache_ok and apache_dist["web1"] >= 1 and apache_dist["web2"] >= 1)
                  + int(apache_ok and apache_home.field("HOST") == SITE)
                  + int(apache_ok and forwarded_for(apache_home.body)[-1:] == [probe_ip]),
            description=tr("Apache, port 8088 : répartition entre web1 et web2, Host et X-Forwarded-For"),
        )
        self.add_grade_element(
            title=no_tr("other_caddy"), max_grade=3, grade_part=part11, bonus=True,
            grade=2 * int(caddy_ok and caddy_dist["web1"] >= 1 and caddy_dist["web2"] >= 1)
                  + int(caddy_ok and forwarded_for(caddy_home.body)[-1:] == [probe_ip]),
            description=tr("Caddy, port 8089 : répartition entre web1 et web2, X-Forwarded-For"),
        )
        self.add_grade_element(
            title=no_tr("other_nginx_varnish"), max_grade=3, grade_part=part11, bonus=True,
            grade=2 * int(https_mode and chained) + int(https_mode and chained
                                                         and _norm(chain[1].header("x-cache")) == "hit"),
            description=tr("https://www.shop.tp/catalog/ passe par le cache Varnish"),
        )


def parse_sequence_of(grade, machine: str, commands: list, prelude: str = "", step: int = 1) -> list:
    """Run several requests in a row on *machine* (one shell command) and parse their answers."""
    out, _ = grade.test(machine, sequence_cmd(commands, prelude=prelude), step=step,
                        timeout=8 * len(commands) + 10, allow_error=True)
    return parse_sequence(out)


# English translations: texts are French (``tr()``) with their English here, identifiers English
_TRANSLATIONS = {
    "en": {
        """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour ce projet.

- L'état `final` (onglet *Appliquer une configuration*) écrit toute la solution sur `proxy`, `lb1` et
  `lb2`, relance les services, remet `web4` en panne et remplit le formulaire de la partie 1.
- L'évaluation est comportementale : la machine cachée `probe` (sur `wan`, sept adresses source)
  interroge `proxy` (ports 80, 443, 6081, 8088, 8089), `lb1`, `lb2` et l'adresse virtuelle, et lit dans
  les pages des serveurs d'application ce que chaque mandataire a fait de la requête. Ne sont lus dans
  les configurations que ce que le comportement ne montre pas : les poids et le serveur `backup` de
  l'`upstream` nginx (`nginx -T`), l'état des serveurs dans HAProxy (`show stat`) et dans Varnish
  (`varnishadm backend.list`), ce que surveille keepalived, et le journal des serveurs d'application
  (les tests de vie reçus).
- `www.shop.tp` est testé en HTTP **et** en HTTPS : tant que le port 80 ne redirige pas vers HTTPS,
  les parties 2 à 4 sont évaluées en HTTP, ensuite en HTTPS.
- Aucune évaluation ne perturbe les services : le serveur en panne est `web4` (si l'étudiant l'a
  réparé, l'évaluation attend qu'il soit servi) et l'adresse virtuelle est attendue sur `lb1` tant que
  son HAProxy et son keepalived tournent, sur `lb2` sinon.
- Barème : 100 points (8, 10, 10, 8, 10, 10, 12, 12, 10, 10) et 10 points de bonus.
""": """
**For the instructor.** Every question ends with its solution, computed for this project.

- The state `final` (*Apply Configuration* tab) writes the whole solution on `proxy`, `lb1` and
  `lb2`, restarts the services, makes `web4` sick again and fills the form of part 1.
- The evaluation is behavioural: the hidden machine `probe` (on `wan`, seven source addresses)
  queries `proxy` (ports 80, 443, 6081, 8088, 8089), `lb1`, `lb2` and the virtual address, and reads in
  the pages of the application servers what each proxy did to the request. Configurations are only
  read for what behaviour does not show: the weights and the `backup` server of the nginx `upstream`
  (`nginx -T`), the state of the servers in HAProxy (`show stat`) and in Varnish
  (`varnishadm backend.list`), what keepalived tracks, and the log of the application servers
  (the health checks they receive).
- `www.shop.tp` is tested over HTTP **and** over HTTPS: as long as port 80 does not redirect to HTTPS,
  parts 2 to 4 are graded over HTTP, afterwards over HTTPS.
- No evaluation disturbs the services: the sick server is `web4` (if the student repaired it, the
  evaluation expects it to be served) and the virtual address is expected on `lb1` as long as its
  HAProxy and its keepalived run, on `lb2` otherwise.
- Marking: 100 points (8, 10, 10, 8, 10, 10, 12, 12, 10, 10) and 10 bonus points.
""",
        """
**Solution.** Sur `proxy` :

```
curl -i http://web1:8080/old-page                               # 301, Location: {old_location}
curl -sI http://web1:8080/ | grep -i x-powered-by               # X-Powered-By: ShopApp/{version}
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web1:8080/form   # 405 (en-tête Allow: POST)
curl -s -d 'code={form_code}' http://web1:8080/form             # TOKEN={form_token}
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web4:8080/health # 503
```

**Réponses.** `{old_status}` ; `{old_location}` ; `{version}` ; `{secret}` ; `{form_get}` ; `{form_token}` ;
`{health_web4}`. Les codes choisis dans une liste ne comptent que dans l'évaluation de l'enseignant, les
réponses saisies comptent aussi dans l'auto-évaluation.
""": """
**Solution.** On `proxy`:

```
curl -i http://web1:8080/old-page                               # 301, Location: {old_location}
curl -sI http://web1:8080/ | grep -i x-powered-by               # X-Powered-By: ShopApp/{version}
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web1:8080/form   # 405 (header Allow: POST)
curl -s -d 'code={form_code}' http://web1:8080/form             # TOKEN={form_token}
curl -s -o /dev/null -w '%{{http_code}}\\n' http://web4:8080/health # 503
```

**Answers.** `{old_status}`; `{old_location}`; `{version}`; `{secret}`; `{form_get}`; `{form_token}`;
`{health_web4}`. The codes picked from a list only count in the instructor's evaluation, the typed
answers also count in the self-evaluation.
""",
        """
**Solution.** `/etc/nginx/snippets/shop-proxy.conf` :

```nginx
{snippet}
```

`/etc/nginx/conf.d/shop.conf` (contexte `http`) :

```nginx
{http}
```

`/etc/nginx/sites-available/shop` :

```nginx
{site}
```

puis `rm /etc/nginx/sites-enabled/default ; ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/ ;
nginx -t && systemctl restart nginx`.

- Sans `proxy_set_header Host $host;` le backend reçoit `Host: web1:8080`.
- `$proxy_add_x_forwarded_for` ajoute l'adresse du client à la suite de ce qu'il a envoyé ;
  `X-Real-IP $remote_addr` remplace ce qu'il a envoyé.
- Évaluation : la page de `www.shop.tp` vient d'un serveur d'application, avec `HOST=www.shop.tp`,
  `{probe}` en dernier élément de `X-Forwarded-For` et dans `X-Real-IP` alors que le client envoie
  `{spoofed}` dans les deux, `X-Forwarded-Proto` égal au protocole utilisé ; `nothing.shop.tp` n'est pas
  servi ; l'en-tête `Server` est sans chiffre et `X-Powered-By` absent.
""": """
**Solution.** `/etc/nginx/snippets/shop-proxy.conf`:

```nginx
{snippet}
```

`/etc/nginx/conf.d/shop.conf` (`http` context):

```nginx
{http}
```

`/etc/nginx/sites-available/shop`:

```nginx
{site}
```

then `rm /etc/nginx/sites-enabled/default ; ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/ ;
nginx -t && systemctl restart nginx`.

- Without `proxy_set_header Host $host;` the backend receives `Host: web1:8080`.
- `$proxy_add_x_forwarded_for` appends the client's address to what the client sent;
  `X-Real-IP $remote_addr` replaces what it sent.
- Evaluation: the page of `www.shop.tp` comes from an application server, with `HOST=www.shop.tp`,
  `{probe}` as the last item of `X-Forwarded-For` and in `X-Real-IP` while the client sends
  `{spoofed}` in both, `X-Forwarded-Proto` equal to the protocol used; `nothing.shop.tp` is not
  served; the `Server` header holds no digit and `X-Powered-By` is absent.
""",
        """
**Solution.** `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- `proxy_pass http://web1:8080/;` (avec la barre finale) remplace `/legacy/` par `/` ; sans chemin, la
  requête est transmise telle quelle.
- `root /var/www/shop;` et non `.../static` : le chemin de la requête est ajouté à `root`.
- Évaluation : `http://api.shop.tp/v1/items` et `www.shop.tp/api/v1/items` répondent `APP=api` avec le
  bon `PATH=` ; `/static/style.css` contient le jeton du fichier fourni (1 point) et porte `Expires` ou
  `Cache-Control: max-age` (1 point) ; `/legacy/orders/42?x=1` arrive comme `/orders/42?x=1` ;
  `http://old.shop.tp/sale/today?x=1` redirige vers `http(s)://www.shop.tp/sale/today?x=1`.
""": """
**Solution.** `/etc/nginx/sites-available/shop` becomes:

```nginx
{site}
```

- `proxy_pass http://web1:8080/;` (with the trailing slash) replaces `/legacy/` by `/`; without a
  path, the request is passed unchanged.
- `root /var/www/shop;` and not `.../static`: the path of the request is appended to `root`.
- Evaluation: `http://api.shop.tp/v1/items` and `www.shop.tp/api/v1/items` answer `APP=api` with the
  right `PATH=`; `/static/style.css` holds the token of the given file (1 point) and carries `Expires` or
  `Cache-Control: max-age` (1 point); `/legacy/orders/42?x=1` arrives as `/orders/42?x=1`;
  `http://old.shop.tp/sale/today?x=1` redirects to `http(s)://www.shop.tp/sale/today?x=1`.
""",
        """
**Solution.** `/etc/nginx/conf.d/shop.conf` :

```nginx
{http}
```

Dans `/etc/nginx/snippets/shop-proxy.conf`, pour `keepalive` :

```nginx
proxy_http_version 1.1;
proxy_set_header Connection "";
```

et dans `/etc/nginx/sites-available/shop`, `proxy_pass http://shop_app;` (`http://shop_app/;` pour
`/legacy/`) et `proxy_pass http://shop_api;`.

- Chaque processus de travail de nginx (`worker_processes auto`) a son propre tourniquet : sur une
  rafale de requêtes la proportion observée n'est pas exactement 2 pour 1 (18 / 6 sur 24 requêtes,
  par exemple).
- Évaluation, sur 24 requêtes : `web1` et `web2` répondent tous les deux (2 points) ; `web1` a un poids
  double de celui de `web2` dans `nginx -T` et répond plus souvent (2 points) ; `web3` est déclaré
  `backup` et ne répond jamais (2 points) ; une réponse au moins porte `HTTP_VERSION=HTTP/1.1` et
  `CONN_REQUESTS` supérieur à 1 (2 points : un `upstream` suffit, nginx l'active par défaut depuis la
  version 1.29.7).
""": """
**Solution.** `/etc/nginx/conf.d/shop.conf`:

```nginx
{http}
```

In `/etc/nginx/snippets/shop-proxy.conf`, for `keepalive`:

```nginx
proxy_http_version 1.1;
proxy_set_header Connection "";
```

and in `/etc/nginx/sites-available/shop`, `proxy_pass http://shop_app;` (`http://shop_app/;` for
`/legacy/`) and `proxy_pass http://shop_api;`.

- Each worker process of nginx (`worker_processes auto`) has its own round robin: over a burst of
  requests the observed share is not exactly 2 to 1 (18 / 6 out of 24 requests, for
  instance).
- Evaluation, over 24 requests: `web1` and `web2` both answer (2 points); `web1` has twice the weight
  of `web2` in `nginx -T` and answers more often (2 points); `web3` is declared
  `backup` and never answers (2 points); at least one answer carries `HTTP_VERSION=HTTP/1.1` and
  `CONN_REQUESTS` above 1 (2 points: an `upstream` is enough, nginx does it by default since version 1.29.7).
""",
        """
**Solution.** `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- Évaluation : le certificat présenté sur le port 443 pour `www.shop.tp` est celui de `/etc/ssl/shop/`
  (2 points) ; `https://www.shop.tp/` vérifié avec l'autorité interne renvoie une page de la boutique
  (2 points) ; `http://www.shop.tp/account/x?y=1` redirige vers `https://www.shop.tp/account/x?y=1`
  (2 points) ; en-tête `Strict-Transport-Security` (1 point) ; `X-Forwarded-Proto: https` reçu par le
  serveur d'application (1 point) ; réponse en HTTP/2 (2 points).
""": """
**Solution.** `/etc/nginx/sites-available/shop` becomes:

```nginx
{site}
```

- Evaluation: the certificate presented on port 443 for `www.shop.tp` is the one of `/etc/ssl/shop/`
  (2 points); `https://www.shop.tp/` verified with the internal authority returns a page of the shop
  (2 points); `http://www.shop.tp/account/x?y=1` redirects to `https://www.shop.tp/account/x?y=1`
  (2 points); `Strict-Transport-Security` header (1 point); `X-Forwarded-Proto: https` received by the
  application server (1 point); answer over HTTP/2 (2 points).
""",
        """
**Solution.** `htpasswd -bc /etc/nginx/htpasswd {user} '{password}'`, la page
`/var/www/shop/maintenance.html` contenant « {sentence} », dans `/etc/nginx/conf.d/shop.conf` :

```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

et `/etc/nginx/sites-available/shop` devient :

```nginx
{site}
```

- `gzip on;` est en commentaire dans le `nginx.conf` du paquet : il faut l'écrire, avec `gzip_types`
  (sans lui, seul `text/html` est compressé).
- Point 6 : après 3 s sans réponse nginx essaie le serveur suivant de l'`upstream`, puis le serveur de
  secours : le `504` arrive au bout de 9 s environ. Chaque délai dépassé compte comme un échec
  (`max_fails=1 fail_timeout=10s` par défaut) : les trois serveurs sont écartés pendant 10 s et tout le
  site répond `502` (`no live upstreams`), par la page de maintenance. Une seule page lente a coupé
  le site : c'est pourquoi l'évaluation ne provoque jamais de délai dépassé.
- Évaluation : `/admin/panel` sans compte : `401` et `WWW-Authenticate: Basic` (1 point), avec le compte :
  la page (1 point), avec un mauvais mot de passe : `401` (1 point) ; `/nginx_status` : la page d'état
  depuis `client` (1 point), `403` depuis une autre adresse (1 point) ; 30 requêtes d'affilée sur
  `api.shop.tp` : la première réussit et dix au moins reçoivent `429` (1 point), une requête 2 s plus
  tard réussit (1 point) ; `/reports/monthly` : `502` (1 point) avec la phrase (1 point) ; `/big`
  demandé avec `Accept-Encoding: gzip` : `Content-Encoding: gzip` (1 point).
""": """
**Solution.** `htpasswd -bc /etc/nginx/htpasswd {user} '{password}'`, the page
`/var/www/shop/maintenance.html` holding "{sentence}", in `/etc/nginx/conf.d/shop.conf`:

```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

and `/etc/nginx/sites-available/shop` becomes:

```nginx
{site}
```

- `gzip on;` is commented out in the `nginx.conf` of the package: it must be written, with
  `gzip_types` (without it, only `text/html` is compressed).
- Item 6: after 3 s without an answer nginx tries the next server of the `upstream`, then the backup
  server: the `504` comes after about 9 s. Each timeout counts as a failure
  (`max_fails=1 fail_timeout=10s` by default): the three servers are set aside for 10 s and the whole
  site answers `502` (`no live upstreams`), through the maintenance page. One slow page took the
  site down: this is why the evaluation never causes a timeout.
- Evaluation: `/admin/panel` without an account: `401` and `WWW-Authenticate: Basic` (1 point), with the
  account: the page (1 point), with a wrong password: `401` (1 point); `/nginx_status`: the status page
  from `client` (1 point), `403` from another address (1 point); 30 requests in a row on
  `api.shop.tp`: the first one succeeds and at least ten get `429` (1 point), a request 2 s
  later succeeds (1 point); `/reports/monthly`: `502` (1 point) with the sentence (1 point); `/big`
  requested with `Accept-Encoding: gzip`: `Content-Encoding: gzip` (1 point).
""",
        """
**Solution.** `/etc/varnish/default.vcl`, puis `systemctl restart varnish` (`reload` ensuite) :

```vcl
{vcl}
```

- Le cookie n'est retiré que pour `/catalog/` : le retirer partout mettrait en cache des pages privées.
- Évaluation, depuis le client caché, sur le port 6081 avec `Host: www.shop.tp` : une page de la
  boutique avec `Via: ... varnish` (2 points) ; `web1` et `web2` répondent tous les deux (1 point) et
  deux backends au moins ont une sonde et sont `healthy` dans `varnishadm backend.list` (1 point) ; une
  page `/catalog/` nouvelle demandée deux fois avec un cookie : même `REQUEST_ID` (2 points), sans
  `Set-Cookie` (1 point) ; `X-Cache: MISS` puis `HIT` (1 point) ; `/cart` demandé avec deux cookies
  différents donne deux réponses différentes (2 points, si le catalogue est en cache) ; depuis `proxy`,
  `PURGE` vide la page (1 point) et il est refusé au client caché (1 point).
""": """
**Solution.** `/etc/varnish/default.vcl`, then `systemctl restart varnish` (`reload` afterwards):

```vcl
{vcl}
```

- The cookie is only removed for `/catalog/`: removing it everywhere would cache private pages.
- Evaluation, from the hidden client, on port 6081 with `Host: www.shop.tp`: a page of the
  shop with `Via: ... varnish` (2 points); `web1` and `web2` both answer (1 point) and
  at least two backends have a probe and are `healthy` in `varnishadm backend.list` (1 point); a
  new `/catalog/` page requested twice with a cookie: same `REQUEST_ID` (2 points), without
  `Set-Cookie` (1 point); `X-Cache: MISS` then `HIT` (1 point); `/cart` requested with two different
  cookies gives two different answers (2 points, if the catalog is cached); from `proxy`,
  `PURGE` empties the page (1 point) and it is refused to the hidden client (1 point).
""",
        """
**Solution.** À la suite des sections `global` et `defaults` de `/etc/haproxy/haproxy.cfg` :

```haproxy
{sections}
```

puis `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.

- `check` seul teste la connexion TCP et `option httpchk` seul envoie `OPTIONS /` : `web4`, dont le port
  et les pages répondent, resterait en service ; il faut `option httpchk GET /health`.
- `inter 2s fall 2` : un serveur est retiré après deux échecs espacés de 2 s.
- Évaluation : `lb1`, port 80, renvoie une page de la boutique (2 points) ; sur 12 requêtes, trois
  serveurs au moins se partagent les réponses à une requête près (2 points) ; `web1`, `web2` et `web3`
  ont reçu des `GET /health` de `lb1` dans les 20 dernières secondes (1 point), les serveurs de la
  boutique, `web4` compris, sont déclarés avec un test de niveau 7 et seul `web4` est `DOWN` dans
  `show stat` (1 point), `web4` ne répond à aucune des 12 requêtes (1 point) ; l'adresse du client est
  le dernier élément de `X-Forwarded-For` (2 points) ; `http://lb1:8404/stats` : `401` sans compte
  (1 point), la page avec le compte (1 point), et `/stats;csv` liste les serveurs (1 point).
""": """
**Solution.** After the `global` and `defaults` sections of `/etc/haproxy/haproxy.cfg`:

```haproxy
{sections}
```

then `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.

- `check` alone tests the TCP connection and `option httpchk` alone sends `OPTIONS /`: `web4`, whose port
  and pages answer, would stay in service; `option httpchk GET /health` is needed.
- `inter 2s fall 2`: a server is removed after two failures 2 s apart.
- Evaluation: `lb1`, port 80, returns a page of the shop (2 points); over 12 requests, at least three
  servers share the answers within one request (2 points); `web1`, `web2` and `web3`
  received `GET /health` requests from `lb1` during the last 20 seconds (1 point), the servers of the
  shop, `web4` included, are declared with a layer 7 check and only `web4` is `DOWN` in
  `show stat` (1 point), `web4` answers none of the 12 requests (1 point); the client's address is
  the last item of `X-Forwarded-For` (2 points); `http://lb1:8404/stats`: `401` without an account
  (1 point), the page with the account (1 point), and `/stats;csv` lists the servers (1 point).
""",
        """
**Solution.** `{pem}`, et les sections deviennent :

```haproxy
{sections}
```

- `indirect` : le cookie `SRV` n'est pas transmis au serveur d'application ; `nocache` : la réponse
  qui le pose ne doit pas être gardée par un cache.
- `option tcplog` évite l'avertissement dû à `option httplog` hérité de `defaults`.
- Évaluation : la première réponse pose `Set-Cookie: SRV=...` (1 point) ; `/login` puis quatre
  `/account` avec les cookies reçus : quatre `200` (1 point) ; trois requêtes portant `SRV=web2`
  arrivent sur `web2`, trois portant `SRV=web3` sur `web3` (1 point) ; `/api/v1/items` répond `APP=api`
  (2 points) ; le port 2000 de `lb1` renvoie la bannière d'un serveur (1 point), deux connexions depuis
  la même adresse source arrivent sur le même serveur, pour sept adresses (1 point), et ces adresses
  n'arrivent pas toutes sur le même (1 point) ; le port 443 présente le certificat fourni (1 point) et
  `https://app.shop.tp/` vérifié donne une page avec `X-Forwarded-Proto: https` (1 point).
""": """
**Solution.** `{pem}`, and the sections become:

```haproxy
{sections}
```

- `indirect`: the `SRV` cookie is not passed to the application server; `nocache`: the answer
  that sets it must not be kept by a cache.
- `option tcplog` avoids the warning caused by `option httplog` inherited from `defaults`.
- Evaluation: the first answer sets `Set-Cookie: SRV=...` (1 point); `/login` then four
  `/account` with the cookies received: four `200` (1 point); three requests carrying `SRV=web2`
  reach `web2`, three carrying `SRV=web3` reach `web3` (1 point); `/api/v1/items` answers `APP=api`
  (2 points); port 2000 of `lb1` returns the banner of a server (1 point), two connections from
  the same source address reach the same server, for seven addresses (1 point), and these addresses
  do not all reach the same one (1 point); port 443 presents the given certificate (1 point) and
  `https://app.shop.tp/` verified gives a page with `X-Forwarded-Proto: https` (1 point).
""",
        """
**Solution.** `/etc/keepalived/keepalived.conf` sur `lb1` :

```
{lb1}
```

Sur `lb2` : `router_id lb2`, `state BACKUP` et `priority 100`, le reste identique. Puis
`systemctl restart keepalived` sur les deux.

- Sans `track_script`, l'adresse reste sur une machine dont HAProxy est arrêté. Un script en échec met
  l'instance dans l'état `FAULT` : elle n'annonce plus, le secours prend l'adresse en 3 à 4 s.
- HAProxy écoute sur `*:80` : il sert l'adresse virtuelle dès qu'elle arrive sur la machine.
- Évaluation : `lb2`, port 80, renvoie des pages de la boutique venant d'au moins deux serveurs
  (2 points) ; une seule machine porte l'adresse virtuelle (1 point) et c'est la bonne (2 points) :
  `lb1` si son HAProxy et son keepalived tournent, `lb2` sinon ; `http://app.shop.tp/` sur l'adresse
  virtuelle renvoie une page de la boutique (2 points) ; des annonces VRRP portant le numéro `{vrid}`
  circulent sur `wan` (1 point) et viennent de la machine qui porte l'adresse (1 point) ; sur les deux
  machines, l'instance suit un `vrrp_script` (ou `track_process`) qui nomme `haproxy` (1 point).
""": """
**Solution.** `/etc/keepalived/keepalived.conf` on `lb1`:

```
{lb1}
```

On `lb2`: `router_id lb2`, `state BACKUP` and `priority 100`, the rest identical. Then
`systemctl restart keepalived` on both.

- Without `track_script`, the address stays on a machine whose HAProxy is stopped. A failing script
  puts the instance in the `FAULT` state: it stops advertising, the backup takes the address in 3 to 4 s.
- HAProxy listens on `*:80`: it serves the virtual address as soon as it arrives on the machine.
- Evaluation: `lb2`, port 80, returns pages of the shop coming from at least two servers
  (2 points); a single machine holds the virtual address (1 point) and it is the right one (2 points):
  `lb1` if its HAProxy and its keepalived run, `lb2` otherwise; `http://app.shop.tp/` on the virtual
  address returns a page of the shop (2 points); VRRP adverts carrying the number `{vrid}`
  are seen on `wan` (1 point) and come from the machine holding the address (1 point); on both
  machines, the instance follows a `vrrp_script` (or `track_process`) that names `haproxy` (1 point).
""",
        """
**Solution.** Apache : `/etc/apache2/sites-available/shop-balancer.conf`

```apache
{apache}
```

puis `a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests`, `Listen 8088` à la place de
`Listen 80` dans `/etc/apache2/ports.conf`, `a2dissite 000-default`, `a2ensite shop-balancer`,
`systemctl restart apache2`. Caddy : `/etc/caddy/Caddyfile`

```
{caddy}
```

puis `systemctl restart caddy`. nginx, dans le `server` de `www.shop.tp` :

```nginx
location /catalog/ {{
    proxy_pass http://127.0.0.1:6081;
}}
```

- Évaluation : sur le port 8088, `web1` et `web2` répondent tous les deux (2 points), `HOST=www.shop.tp`
  (1 point), l'adresse du client en dernier dans `X-Forwarded-For` (1 point) ; sur le port 8089, `web1`
  et `web2` répondent (2 points), `X-Forwarded-For` (1 point) ; une page `/catalog/` nouvelle demandée
  deux fois à `https://www.shop.tp` porte le même `REQUEST_ID` (2 points) et `X-Cache: HIT` (1 point).
""": """
**Solution.** Apache: `/etc/apache2/sites-available/shop-balancer.conf`

```apache
{apache}
```

then `a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests`, `Listen 8088` instead of
`Listen 80` in `/etc/apache2/ports.conf`, `a2dissite 000-default`, `a2ensite shop-balancer`,
`systemctl restart apache2`. Caddy: `/etc/caddy/Caddyfile`

```
{caddy}
```

then `systemctl restart caddy`. nginx, in the `server` of `www.shop.tp`:

```nginx
location /catalog/ {{
    proxy_pass http://127.0.0.1:6081;
}}
```

- Evaluation: on port 8088, `web1` and `web2` both answer (2 points), `HOST=www.shop.tp`
  (1 point), the client's address last in `X-Forwarded-For` (1 point); on port 8089, `web1`
  and `web2` answer (2 points), `X-Forwarded-For` (1 point); a new `/catalog/` page requested
  twice from `https://www.shop.tp` carries the same `REQUEST_ID` (2 points) and `X-Cache: HIT` (1 point).
""",
        "HTTP : reverse proxy, cache, répartition de charge et haute disponibilité": "HTTP: reverse proxy, cache, load balancing and high availability",
        """**Sommaire**
""": """**Contents**
""",
        "Le protocole HTTP": "The HTTP protocol",
        """

HTTP est un protocole **requête / réponse** en texte, au-dessus de TCP (port 80) ou de TLS (HTTPS,
port 443). Le client envoie une **ligne de requête** (méthode, cible, version), des **en-têtes**, une
ligne vide et éventuellement un corps ; le serveur répond par une **ligne d'état** (version, code,
raison), des en-têtes, une ligne vide et le corps :

```
GET /catalog/shoes?color=red HTTP/1.1        HTTP/1.1 200 OK
Host: www.example.org                        Content-Type: text/html; charset=utf-8
User-Agent: curl/7.88.1                      Content-Length: 1234
Accept: */*                                  Cache-Control: max-age=60
                                             Set-Cookie: SESSIONID=3f9a; Path=/; HttpOnly
```

| méthode | usage |
|---------|-------|
| `GET`, `HEAD` | lire une ressource (`HEAD` : les en-têtes seuls) ; sans effet de bord, on peut les rejouer |
| `POST` | envoyer des données (formulaire, création) ; non rejouable sans risque |
| `PUT`, `DELETE`, `PATCH` | remplacer, supprimer, modifier (API REST) |
| `OPTIONS` | demander ce que le serveur accepte |

| code | sens | exemples |
|------|------|----------|
| 2xx | succès | `200 OK`, `204 No Content` |
| 3xx | redirection | `301` / `308` (définitive), `302` / `307` (temporaire), avec l'en-tête `Location` ; `304 Not Modified` |
| 4xx | erreur du client | `400`, `401` (authentification demandée), `403` (interdit), `404`, `405` (méthode refusée, en-tête `Allow`), `429` (trop de requêtes) |
| 5xx | erreur du serveur | `500` ; et celles que **produit un mandataire** : `502 Bad Gateway` (le serveur d'application a répondu n'importe quoi ou a refusé la connexion), `503 Service Unavailable` (aucun serveur disponible), `504 Gateway Timeout` (pas de réponse à temps) |

### @@sec:vhost@@ Hôtes virtuels

Une même adresse IP héberge souvent plusieurs sites : le serveur choisit le site d'après l'en-tête
**`Host`** de la requête (obligatoire en HTTP/1.1), et en HTTPS d'après le nom annoncé dans la
poignée de main TLS (**SNI**). Demander `http://192.0.2.10/` et demander `http://www.example.org/`
à la même adresse peuvent donc donner deux pages différentes.

### @@sec:versions@@ Connexions et versions

- **HTTP/1.0** : une connexion TCP par requête.
- **HTTP/1.1** : connexions **persistantes** (*keep-alive*) : plusieurs requêtes se suivent sur la même
  connexion ; `Connection: close` la ferme.
- **HTTP/2** : binaire, plusieurs requêtes **multiplexées** sur une connexion, en pratique seulement
  au-dessus de TLS (négocié par l'extension ALPN, protocole `h2`).
- **HTTP/3** : la même sémantique au-dessus de QUIC (UDP).

Les méthodes, les codes et les en-têtes sont les mêmes dans toutes les versions.

### @@sec:curl@@ curl

`curl` est le client HTTP en ligne de commande ; il affiche le corps de la réponse.

| option | effet |
|--------|-------|
| `-v` | montre la requête envoyée (`>`) et la réponse reçue (`<`), poignée de main TLS comprise |
| `-i` / `-I` | affiche aussi les en-têtes de la réponse / envoie un `HEAD` et n'affiche que les en-têtes |
| `-s -o /dev/null -w '%{http_code}\\n'` | n'affiche que le code de la réponse |
| `-H 'Nom: valeur'` | ajoute ou remplace un en-tête (`-H 'Host: autre.example.org'`) |
| `-X MÉTHODE`, `-d 'a=1&b=2'` | choisit la méthode ; envoie un corps (et passe en `POST`) |
| `-L` | suit les redirections |
| `-b 'nom=valeur'`, `-c fichier` / `-b fichier` | envoie un cookie ; garde et renvoie les cookies reçus |
| `-u login:mot_de_passe` | authentification *Basic* |
| `--resolve nom:port:adresse` | utilise cette adresse pour ce nom, sans DNS (le `Host` et le SNI restent le nom) |
| `-k`, `--cacert fichier` | ne vérifie pas le certificat ; le vérifie avec cette autorité |
| `--http2`, `--compressed` | demande HTTP/2 ; accepte une réponse compressée |
""": """

HTTP is a text-based **request / response** protocol, over TCP (port 80) or over TLS (HTTPS,
port 443). The client sends a **request line** (method, target, version), **headers**, an
empty line and possibly a body; the server answers with a **status line** (version, code,
reason), headers, an empty line and the body:

```
GET /catalog/shoes?color=red HTTP/1.1        HTTP/1.1 200 OK
Host: www.example.org                        Content-Type: text/html; charset=utf-8
User-Agent: curl/7.88.1                      Content-Length: 1234
Accept: */*                                  Cache-Control: max-age=60
                                             Set-Cookie: SESSIONID=3f9a; Path=/; HttpOnly
```

| method | use |
|---------|-------|
| `GET`, `HEAD` | read a resource (`HEAD`: the headers only); no side effects, they can be replayed |
| `POST` | send data (form, creation); cannot be replayed safely |
| `PUT`, `DELETE`, `PATCH` | replace, delete, modify (REST API) |
| `OPTIONS` | ask what the server accepts |

| code | meaning | examples |
|------|------|----------|
| 2xx | success | `200 OK`, `204 No Content` |
| 3xx | redirection | `301` / `308` (permanent), `302` / `307` (temporary), with the `Location` header; `304 Not Modified` |
| 4xx | client error | `400`, `401` (authentication required), `403` (forbidden), `404`, `405` (method not allowed, `Allow` header), `429` (too many requests) |
| 5xx | server error | `500`; and those that **a proxy produces**: `502 Bad Gateway` (the application server answered garbage or refused the connection), `503 Service Unavailable` (no server available), `504 Gateway Timeout` (no answer in time) |

### @@sec:vhost@@ Virtual hosts

One IP address often hosts several sites: the server chooses the site from the **`Host`** header
of the request (mandatory in HTTP/1.1), and over HTTPS from the name announced in the TLS
handshake (**SNI**). Requesting `http://192.0.2.10/` and requesting `http://www.example.org/`
from the same address can therefore give two different pages.

### @@sec:versions@@ Connections and versions

- **HTTP/1.0**: one TCP connection per request.
- **HTTP/1.1**: **persistent** connections (*keep-alive*): several requests follow one another on the same
  connection; `Connection: close` closes it.
- **HTTP/2**: binary, several requests **multiplexed** over one connection, in practice only
  over TLS (negotiated by the ALPN extension, protocol `h2`).
- **HTTP/3**: the same semantics over QUIC (UDP).

The methods, the codes and the headers are the same in every version.

### @@sec:curl@@ curl

`curl` is the command-line HTTP client; it prints the body of the response.

| option | effect |
|--------|-------|
| `-v` | shows the request sent (`>`) and the response received (`<`), TLS handshake included |
| `-i` / `-I` | also prints the response headers / sends a `HEAD` and prints only the headers |
| `-s -o /dev/null -w '%{http_code}\\n'` | prints only the response code |
| `-H 'Name: value'` | adds or replaces a header (`-H 'Host: other.example.org'`) |
| `-X METHOD`, `-d 'a=1&b=2'` | chooses the method; sends a body (and switches to `POST`) |
| `-L` | follows redirections |
| `-b 'name=value'`, `-c file` / `-b file` | sends a cookie; keeps and sends back the cookies received |
| `-u login:password` | *Basic* authentication |
| `--resolve name:port:address` | uses this address for this name, without DNS (the `Host` and the SNI remain the name) |
| `-k`, `--cacert file` | does not check the certificate; checks it with this authority |
| `--http2`, `--compressed` | asks for HTTP/2; accepts a compressed response |
""",
        "Mandataires : proxy et reverse proxy": "Proxies: forward proxy and reverse proxy",
        """

Un **mandataire** (*proxy*) reçoit une requête HTTP et la refait pour le compte d'un autre.

- Le **proxy** tout court (*forward proxy* : squid, tinyproxy) est du côté des **clients** : les postes
  d'une entreprise lui confient leurs requêtes vers l'Internet (filtrage, journalisation, cache).
- Le **reverse proxy** (*mandataire inverse* : nginx, HAProxy, Varnish, Apache, Caddy, Traefik) est du côté
  des **serveurs** : les clients croient parler au site, le reverse proxy transmet aux **serveurs
  d'application** (*backends*, *upstreams*), qui ne sont pas joignables directement.

```
client ──HTTP(S)──▶ reverse proxy ──HTTP──▶ serveur d'application 1
                    (adresse publique)  ╲──▶ serveur d'application 2
```

Ce qu'on confie à un reverse proxy : un **point d'entrée unique** pour plusieurs sites et
applications (aiguillage par nom et par chemin), la **terminaison TLS**, le **cache**, la
compression, la **répartition de charge** et la tolérance aux pannes, le contrôle d'accès et la
limitation de débit, le masquage de l'architecture interne.

Un mandataire travaille à l'une de ces deux couches :

- **couche 7** (HTTP) : il lit la requête, peut choisir le serveur d'après le nom, le chemin ou un cookie,
  ajouter des en-têtes, mettre en cache ;
- **couche 4** (TCP) : il relaie des connexions sans les comprendre (n'importe quel protocole, TLS
  non déchiffré), et ne choisit que d'après les adresses et les ports.

### @@sec:forwarded@@ Ce que voit le serveur d'application

Derrière un reverse proxy, la connexion TCP que reçoit le serveur d'application **vient du
mandataire** : son journal ne contient plus que l'adresse du proxy. Le mandataire transmet donc ce
qu'il sait dans des en-têtes :

| en-tête | contenu |
|---------|---------|
| `X-Forwarded-For` | l'adresse du client ; chaque mandataire traversé **ajoute** celle de son interlocuteur : `client, proxy1` |
| `X-Real-IP` | l'adresse du client vue par le premier mandataire (une seule valeur) |
| `X-Forwarded-Proto` | `http` ou `https` : le protocole utilisé par le client (le backend, lui, ne voit que du HTTP) |
| `X-Forwarded-Host`, `Host` | le nom demandé par le client ; `Host` doit être **transmis tel quel** si l'application distingue ses sites |
| `Forwarded` | la forme normalisée (RFC 7239) : `Forwarded: for=192.0.2.7;proto=https` |
| `Via` | la liste des mandataires traversés |

Ces en-têtes sont de simples lignes de texte : **un client peut les envoyer lui-même**. Une
application ne doit croire que ce qu'a écrit son propre mandataire : le **dernier** élément de
`X-Forwarded-For`, ou un `X-Real-IP` que le mandataire **remplace** toujours.
""": """

A **proxy** receives an HTTP request and makes it again on behalf of someone else.

- The plain **proxy** (*forward proxy*: squid, tinyproxy) is on the side of the **clients**: the hosts
  of a company hand it their requests to the Internet (filtering, logging, cache).
- The **reverse proxy** (nginx, HAProxy, Varnish, Apache, Caddy, Traefik) is on the side
  of the **servers**: the clients believe they are talking to the site, the reverse proxy passes the requests on to the
  **application servers** (*backends*, *upstreams*), which cannot be reached directly.

```
client ──HTTP(S)──▶ reverse proxy ──HTTP──▶ application server 1
                    (public address)    ╲──▶ application server 2
```

What a reverse proxy is entrusted with: a **single entry point** for several sites and
applications (routing by name and by path), **TLS termination**, **caching**,
compression, **load balancing** and fault tolerance, access control and
rate limiting, hiding the internal architecture.

A proxy works at one of these two layers:

- **layer 7** (HTTP): it reads the request, can choose the server from the name, the path or a cookie,
  add headers, cache;
- **layer 4** (TCP): it relays connections without understanding them (any protocol, TLS
  not decrypted), and chooses only from the addresses and the ports.

### @@sec:forwarded@@ What the application server sees

Behind a reverse proxy, the TCP connection the application server receives **comes from the
proxy**: its log only holds the address of the proxy. The proxy therefore passes on what
it knows in headers:

| header | content |
|---------|---------|
| `X-Forwarded-For` | the client's address; every proxy crossed **appends** the address of its peer: `client, proxy1` |
| `X-Real-IP` | the client's address as seen by the first proxy (a single value) |
| `X-Forwarded-Proto` | `http` or `https`: the protocol used by the client (the backend itself only sees HTTP) |
| `X-Forwarded-Host`, `Host` | the name requested by the client; `Host` must be **passed unchanged** if the application tells its sites apart |
| `Forwarded` | the standardised form (RFC 7239): `Forwarded: for=192.0.2.7;proto=https` |
| `Via` | the list of the proxies crossed |

These headers are plain lines of text: **a client can send them itself**. An
application must only trust what its own proxy wrote: the **last** item of
`X-Forwarded-For`, or an `X-Real-IP` that the proxy always **replaces**.
""",
        "nginx en reverse proxy": "nginx as a reverse proxy",
        """

La configuration de nginx est faite de **directives** (`nom valeur;`) rangées dans des **contextes**
emboîtés : `http { ... }` contient des `server { ... }` (un site), qui contiennent des
`location { ... }` (une partie du site). Sur les machines du TP (le paquet de nginx.org, rangé
comme celui de Debian) :

| fichier | rôle |
|---------|------|
| `/etc/nginx/nginx.conf` | fichier principal ; inclut les suivants **dans** le contexte `http` |
| `/etc/nginx/conf.d/*.conf` | ce qui se déclare au niveau `http` (`upstream`, zones...) |
| `/etc/nginx/sites-available/` | un fichier par site ; il est actif s'il a un lien dans `sites-enabled/` (`ln -s`) |
| `/etc/nginx/snippets/` | morceaux à inclure (`include snippets/x.conf;`) |
| `/var/log/nginx/access.log`, `error.log` | journaux |

`nginx -t` vérifie la configuration, `systemctl reload nginx` l'applique sans couper les connexions,
`nginx -T` affiche la configuration complète telle que nginx la lit. Le site `default` livré dans
`sites-enabled/` est à retirer quand on installe les siens.

### @@sec:nginx-select@@ Quel `server`, quel `location` ?

Pour une requête, nginx choisit d'abord le **`server`** : parmi ceux qui écoutent sur l'adresse et le
port de la connexion (`listen`), celui dont `server_name` correspond à l'en-tête `Host` ; si aucun ne
correspond, le **serveur par défaut** de ce port (`listen 80 default_server;`, sinon le premier
déclaré). Un serveur par défaut qui ne sert rien évite de répondre à n'importe quel nom :

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;              # 444 : nginx ferme la connexion sans répondre
}
```

Puis il choisit le **`location`** : une correspondance exacte (`location = /x`) l'emporte ; sinon le
plus long **préfixe** (`location /images/`), sauf si une expression régulière (`location ~ \\.php$`)
correspond (un préfixe marqué `^~` empêche ce test).

### @@sec:proxy-pass@@ `proxy_pass` et les en-têtes

```nginx
server {
    listen 80;
    server_name www.example.org;

    location / {
        proxy_pass http://192.0.2.21:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

- Par défaut nginx envoie au backend `Host: <ce qui suit proxy_pass>`, en HTTP/1.1 (en HTTP/1.0, avec
  `Connection: close`, avant nginx 1.29.7) : `proxy_set_header Host $host;` transmet le nom demandé par
  le client.
- `$remote_addr` est l'adresse du client ; `$proxy_add_x_forwarded_for` vaut l'en-tête
  `X-Forwarded-For` reçu suivi de `$remote_addr` ; `$scheme` vaut `http` ou `https` ; `$request_uri`
  est le chemin demandé avec ses paramètres.
- Les `proxy_set_header` écrits dans un `server` valent pour ses `location`, **sauf** ceux qui en
  déclarent eux-mêmes : mieux vaut les regrouper dans un fichier inclus.
- `proxy_hide_header X-Powered-By;` retire un en-tête de la réponse du backend ; `server_tokens off;`
  (contexte `http`) retire la version de nginx de l'en-tête `Server` et des pages d'erreur.

**Avec ou sans chemin après `proxy_pass`.** Sans chemin (`proxy_pass http://backend;`) la requête est
transmise telle quelle. Avec un chemin, même réduit à `/`, la partie du chemin qui correspond au
`location` est **remplacée** :

```nginx
location /blog/ { proxy_pass http://192.0.2.22:8080; }    # /blog/a  ->  /blog/a
location /blog/ { proxy_pass http://192.0.2.22:8080/; }   # /blog/a  ->  /a
```

**Sans mandater.** `return 301 https://www.example.org$request_uri;` redirige ; `root /var/www/site;`
sert des fichiers du disque (`/static/a.css` → `/var/www/site/static/a.css`), et `expires 1h;` leur
ajoute les en-têtes `Expires` et `Cache-Control: max-age=3600`.
""": """

The configuration of nginx is made of **directives** (`name value;`) placed in nested
**contexts**: `http { ... }` holds `server { ... }` blocks (a site), which hold
`location { ... }` blocks (a part of the site). On the machines of the lab (the nginx.org package, laid out
like Debian's):

| file | role |
|---------|------|
| `/etc/nginx/nginx.conf` | main file; includes the following ones **inside** the `http` context |
| `/etc/nginx/conf.d/*.conf` | what is declared at the `http` level (`upstream`, zones...) |
| `/etc/nginx/sites-available/` | one file per site; it is active if it has a link in `sites-enabled/` (`ln -s`) |
| `/etc/nginx/snippets/` | pieces to include (`include snippets/x.conf;`) |
| `/var/log/nginx/access.log`, `error.log` | logs |

`nginx -t` checks the configuration, `systemctl reload nginx` applies it without cutting the connections,
`nginx -T` prints the complete configuration as nginx reads it. The `default` site shipped in
`sites-enabled/` must be removed when you install your own.

### @@sec:nginx-select@@ Which `server`, which `location`?

For a request, nginx first chooses the **`server`**: among those listening on the address and the
port of the connection (`listen`), the one whose `server_name` matches the `Host` header; if none
matches, the **default server** of that port (`listen 80 default_server;`, otherwise the first one
declared). A default server that serves nothing avoids answering to any name:

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;              # 444: nginx closes the connection without answering
}
```

Then it chooses the **`location`**: an exact match (`location = /x`) wins; otherwise the
longest **prefix** (`location /images/`), unless a regular expression (`location ~ \\.php$`)
matches (a prefix marked `^~` prevents that test).

### @@sec:proxy-pass@@ `proxy_pass` and the headers

```nginx
server {
    listen 80;
    server_name www.example.org;

    location / {
        proxy_pass http://192.0.2.21:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

- By default nginx sends the backend `Host: <what follows proxy_pass>`, over HTTP/1.1 (over HTTP/1.0, with
  `Connection: close`, before nginx 1.29.7): `proxy_set_header Host $host;` passes on the name requested by
  the client.
- `$remote_addr` is the client's address; `$proxy_add_x_forwarded_for` is the
  `X-Forwarded-For` header received followed by `$remote_addr`; `$scheme` is `http` or `https`; `$request_uri`
  is the requested path with its parameters.
- The `proxy_set_header` directives written in a `server` apply to its `location` blocks, **except** those
  that declare some themselves: better group them in an included file.
- `proxy_hide_header X-Powered-By;` removes a header from the backend's response; `server_tokens off;`
  (`http` context) removes the version of nginx from the `Server` header and from the error pages.

**With or without a path after `proxy_pass`.** Without a path (`proxy_pass http://backend;`) the request is
passed unchanged. With a path, even reduced to `/`, the part of the path that matches the
`location` is **replaced**:

```nginx
location /blog/ { proxy_pass http://192.0.2.22:8080; }    # /blog/a  ->  /blog/a
location /blog/ { proxy_pass http://192.0.2.22:8080/; }   # /blog/a  ->  /a
```

**Without proxying.** `return 301 https://www.example.org$request_uri;` redirects; `root /var/www/site;`
serves files from the disk (`/static/a.css` → `/var/www/site/static/a.css`), and `expires 1h;` adds
the headers `Expires` and `Cache-Control: max-age=3600` to them.
""",
        "Répartition de charge": "Load balancing",
        """

Plusieurs serveurs d'application identiques derrière un **répartiteur** (*load balancer*) : on
ajoute de la capacité en ajoutant des serveurs, et la panne de l'un d'eux ne coupe pas le service.

### @@sec:lb-algo@@ Algorithmes

| algorithme | principe | nginx | HAProxy |
|------------|----------|-------|---------|
| tourniquet (*round robin*) | chacun son tour | par défaut | `balance roundrobin` |
| pondéré | proportionnel à un poids (serveurs inégaux) | `weight=3` | `weight 3` |
| moins de connexions | le serveur le moins occupé (requêtes de durées inégales) | `least_conn;` | `balance leastconn` |
| hachage de la source | une adresse cliente va toujours au même serveur | `ip_hash;` | `balance source` |
| hachage de l'URL | une URL va toujours au même serveur (caches) | `hash $request_uri consistent;` | `balance uri` |

### @@sec:health@@ Tests de vie

- **Passifs** : le répartiteur constate les échecs des vraies requêtes (connexion refusée, délai
  dépassé), écarte le serveur un moment et rejoue la requête ailleurs. Un client a quand même attendu.
- **Actifs** : le répartiteur interroge lui-même chaque serveur à intervalle régulier, au niveau
  TCP (le port répond-il ?) ou HTTP (une page de santé, `GET /health`, répond-elle `200` ?). Un serveur
  est retiré après *n* échecs (`fall`) et remis après *m* succès (`rise`). Le test HTTP détecte une
  application en panne **dont le port répond encore**.

### @@sec:sticky@@ Persistance de session

Si l'application garde la session d'un utilisateur **dans la mémoire d'un serveur**, les requêtes
suivantes de cet utilisateur doivent revenir au même serveur, sinon il est « déconnecté » une fois
sur deux. Solutions : le hachage de la source (fragile : tout un site derrière un NAT va au même
serveur), un **cookie** que le répartiteur pose pour désigner le serveur, ou mieux, des sessions
partagées (base de données, Redis) qui rendent les serveurs interchangeables.

### @@sec:nginx-lb@@ Avec nginx : `upstream`

```nginx
upstream app {                      # contexte http (conf.d/)
    server 192.0.2.21:8080 weight=2;
    server 192.0.2.22:8080;
    server 192.0.2.23:8080 backup;  # ne sert que si les autres sont en panne
    keepalive 16;                   # connexions gardées ouvertes vers les serveurs
}
server {
    location / {
        proxy_pass http://app;
        proxy_http_version 1.1;          # avec keepalive ; par défaut depuis nginx 1.29.7
        proxy_set_header Connection "";
    }
}
```

Les tests de vie de nginx (version libre) sont **passifs** : après un échec (connexion refusée,
**délai dépassé**) le serveur est écarté 10 s (`max_fails=1 fail_timeout=10s`, valeurs par défaut) et
la requête est rejouée sur le serveur suivant (`proxy_next_upstream`). Quand tous les serveurs sont
écartés, nginx répond `502` et note `no live upstreams` dans `error.log`. Les tests actifs sont
réservés à la version commerciale : c'est une des raisons de préférer HAProxy pour ce rôle.
""": """

Several identical application servers behind a **load balancer**: capacity is added by
adding servers, and the failure of one of them does not interrupt the service.

### @@sec:lb-algo@@ Algorithms

| algorithm | principle | nginx | HAProxy |
|------------|----------|-------|---------|
| round robin | each in turn | default | `balance roundrobin` |
| weighted | proportional to a weight (unequal servers) | `weight=3` | `weight 3` |
| least connections | the least busy server (requests of unequal durations) | `least_conn;` | `balance leastconn` |
| source hash | a client address always goes to the same server | `ip_hash;` | `balance source` |
| URL hash | a URL always goes to the same server (caches) | `hash $request_uri consistent;` | `balance uri` |

### @@sec:health@@ Health checks

- **Passive**: the load balancer notices the failures of real requests (connection refused, timeout
  exceeded), sets the server aside for a while and replays the request elsewhere. A client has waited all the same.
- **Active**: the load balancer itself queries each server at regular intervals, at the
  TCP level (does the port answer?) or at the HTTP level (does a health page, `GET /health`, answer `200`?). A server
  is removed after *n* failures (`fall`) and put back after *m* successes (`rise`). The HTTP check detects an
  application that has failed **while its port still answers**.

### @@sec:sticky@@ Session persistence

If the application keeps a user's session **in the memory of one server**, the following requests
of that user must come back to the same server, otherwise they are "logged out" every other
time. Solutions: source hashing (fragile: a whole site behind a NAT goes to the same
server), a **cookie** that the load balancer sets to designate the server, or better, shared
sessions (database, Redis) that make the servers interchangeable.

### @@sec:nginx-lb@@ With nginx: `upstream`

```nginx
upstream app {                      # http context (conf.d/)
    server 192.0.2.21:8080 weight=2;
    server 192.0.2.22:8080;
    server 192.0.2.23:8080 backup;  # serves only if the others are down
    keepalive 16;                   # connections kept open to the servers
}
server {
    location / {
        proxy_pass http://app;
        proxy_http_version 1.1;          # goes with keepalive; the default since nginx 1.29.7
        proxy_set_header Connection "";
    }
}
```

The health checks of nginx (free version) are **passive**: after a failure (connection refused,
**timeout exceeded**) the server is set aside for 10 s (`max_fails=1 fail_timeout=10s`, the default values) and
the request is replayed on the next server (`proxy_next_upstream`). When every server is
set aside, nginx answers `502` and writes `no live upstreams` in `error.log`. Active checks are
reserved for the commercial version: that is one of the reasons for preferring HAProxy in this role.
""",
        "Terminaison TLS": "TLS termination",
        """

Le reverse proxy porte le **certificat** du site et déchiffre : c'est la **terminaison TLS**. Les
serveurs d'application reçoivent du HTTP en clair sur le réseau interne, et un seul endroit gère
les certificats. (Autres choix : rechiffrer vers les backends ; ou relayer le TLS sans le
déchiffrer, en couche 4, quand le backend doit garder sa clé.)

```nginx
server {
    listen 443 ssl http2;
    server_name www.example.org;
    ssl_certificate     /etc/ssl/site/www.example.org.crt;   # certificat (+ intermédiaires)
    ssl_certificate_key /etc/ssl/site/www.example.org.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
    ...
}
server {
    listen 80;
    server_name www.example.org;
    return 301 https://$host$request_uri;
}
```

- La redirection `80 → 443` garde le chemin et les paramètres.
- **HSTS** (`Strict-Transport-Security`) demande au navigateur de ne plus jamais utiliser HTTP pour
  ce nom pendant la durée indiquée ; `always` l'ajoute aussi aux réponses d'erreur.
- `X-Forwarded-Proto: https` dit à l'application que le client est en HTTPS, pour qu'elle ne
  fabrique pas de liens ou de redirections en `http://`.
- `http2` sur la ligne `listen` active HTTP/2.
- Vérifier : `curl -v --cacert ca.crt https://www.example.org/`,
  `openssl s_client -connect adresse:443 -servername www.example.org`.
""": """

The reverse proxy holds the **certificate** of the site and decrypts: this is **TLS termination**. The
application servers receive plain HTTP on the internal network, and a single place manages
the certificates. (Other choices: re-encrypt towards the backends; or relay TLS without
decrypting it, at layer 4, when the backend must keep its key.)

```nginx
server {
    listen 443 ssl http2;
    server_name www.example.org;
    ssl_certificate     /etc/ssl/site/www.example.org.crt;   # certificate (+ intermediates)
    ssl_certificate_key /etc/ssl/site/www.example.org.key;
    add_header Strict-Transport-Security "max-age=31536000" always;
    ...
}
server {
    listen 80;
    server_name www.example.org;
    return 301 https://$host$request_uri;
}
```

- The `80 → 443` redirection keeps the path and the parameters.
- **HSTS** (`Strict-Transport-Security`) asks the browser never to use HTTP again for
  this name for the duration given; `always` also adds it to the error responses.
- `X-Forwarded-Proto: https` tells the application that the client is on HTTPS, so that it does not
  build `http://` links or redirections.
- `http2` on the `listen` line enables HTTP/2.
- Check: `curl -v --cacert ca.crt https://www.example.org/`,
  `openssl s_client -connect address:443 -servername www.example.org`.
""",
        "Protéger et fiabiliser": "Protection and reliability",
        """

**Authentification *Basic*.** Le serveur répond `401` avec `WWW-Authenticate: Basic` ; le client
renvoie `Authorization: Basic <login:mot de passe en base64>` : à n'utiliser que sur HTTPS.

```nginx
location /admin/ {
    auth_basic "Administration";
    auth_basic_user_file /etc/nginx/htpasswd;     # htpasswd -c /etc/nginx/htpasswd alice
    proxy_pass http://app;
}
```

**Filtrage par adresse.** `allow 192.0.2.7; deny all;` (dans l'ordre, la première règle qui
correspond l'emporte ; refus : `403`). Exemple : la page d'état de nginx, `stub_status;`.

**Limitation de débit.** Une zone de mémoire partagée compte les requêtes par clé (ici l'adresse du
client) :

```nginx
limit_req_zone $binary_remote_addr zone=perip:10m rate=5r/s;    # contexte http
location /api/ {
    limit_req zone=perip burst=5 nodelay;     # 5 requêtes d'avance tolérées, servies sans attente
    limit_req_status 429;                     # 503 par défaut
    proxy_pass http://api;
}
```

**Délais et pages d'erreur.** `proxy_connect_timeout` et `proxy_read_timeout` (60 s par défaut)
bornent l'attente du backend : au-delà, nginx répond `504` (après avoir essayé les autres serveurs de
l'`upstream`). Un backend qui refuse la connexion donne `502`. `error_page` remplace les pages
d'erreur brutes :

```nginx
proxy_read_timeout 3s;
error_page 502 503 504 /maintenance.html;
location = /maintenance.html { root /var/www/site; internal; }   # internal : pas accessible directement
```

**Compression.** `gzip on;` (en commentaire dans le `nginx.conf` du paquet : à écrire au niveau
`http`, `server` ou `location`) ne compresse que `text/html` :
`gzip_types text/plain application/json text/css;` étend la liste. Le client doit avoir envoyé
`Accept-Encoding: gzip` ; la réponse porte alors `Content-Encoding: gzip`.
""": """

**HTTP *Basic* authentication.** The server answers `401` with `WWW-Authenticate: Basic`; the client
sends back `Authorization: Basic <login:password in base64>`: to be used over HTTPS only.

```nginx
location /admin/ {
    auth_basic "Administration";
    auth_basic_user_file /etc/nginx/htpasswd;     # htpasswd -c /etc/nginx/htpasswd alice
    proxy_pass http://app;
}
```

**Filtering by address.** `allow 192.0.2.7; deny all;` (in order, the first rule that
matches wins; refusal: `403`). Example: the status page of nginx, `stub_status;`.

**Rate limiting.** A shared memory zone counts the requests per key (here the client's
address):

```nginx
limit_req_zone $binary_remote_addr zone=perip:10m rate=5r/s;    # http context
location /api/ {
    limit_req zone=perip burst=5 nodelay;     # 5 requests ahead tolerated, served without waiting
    limit_req_status 429;                     # 503 by default
    proxy_pass http://api;
}
```

**Timeouts and error pages.** `proxy_connect_timeout` and `proxy_read_timeout` (60 s by default)
bound the wait for the backend: beyond that, nginx answers `504` (after trying the other servers of
the `upstream`). A backend that refuses the connection gives `502`. `error_page` replaces the raw error
pages:

```nginx
proxy_read_timeout 3s;
error_page 502 503 504 /maintenance.html;
location = /maintenance.html { root /var/www/site; internal; }   # internal: not reachable directly
```

**Compression.** `gzip on;` (commented out in the `nginx.conf` of the package: to be written at the
`http`, `server` or `location` level) only compresses `text/html`:
`gzip_types text/plain application/json text/css;` extends the list. The client must have sent
`Accept-Encoding: gzip`; the response then carries `Content-Encoding: gzip`.
""",
        "Cache HTTP et Varnish": "HTTP caching and Varnish",
        """

Un **cache partagé**, placé devant l'application, garde les réponses et les ressert sans la
déranger. Ce sont les en-têtes de la réponse qui disent ce qui est permis :

| en-tête | sens |
|---------|------|
| `Cache-Control: max-age=60` | réponse réutilisable pendant 60 s (`s-maxage` : valeur pour les caches partagés) |
| `Cache-Control: private` | propre à un utilisateur : interdite aux caches partagés |
| `Cache-Control: no-store` | ne jamais garder |
| `Expires` | l'ancienne forme, une date |
| `ETag`, `Last-Modified` | permettent de **revalider** (`If-None-Match` → `304 Not Modified`) |
| `Vary: Accept-Encoding` | la réponse dépend de cet en-tête de la requête |
| `Age` | ajouté par le cache : âge de la réponse servie, en secondes |

Un cache partagé ne doit **jamais** servir à un utilisateur la page d'un autre : par prudence, une
requête portant `Cookie` ou `Authorization`, ou une réponse portant `Set-Cookie`, n'est pas mise
en cache. C'est aussi ce qui rend un cache inefficace quand l'application pose un cookie sur toutes
ses pages.

### @@sec:varnish@@ Varnish

Varnish est un reverse proxy **spécialisé dans le cache**, en mémoire. Sous Debian il écoute sur le
port **6081** (unité `varnish.service`) et lit `/etc/varnish/default.vcl`. Il ne fait pas de TLS :
on place un terminateur TLS (nginx, HAProxy) devant lui. Sa configuration est un programme, en
**VCL** : des déclarations, puis des sous-routines appelées aux étapes du traitement d'une requête.

```vcl
vcl 4.1;
import directors;

probe health { .url = "/health"; .interval = 2s; .timeout = 1s; .window = 3; .threshold = 2; }
backend app1 { .host = "192.0.2.21"; .port = "8080"; .probe = health; }
backend app2 { .host = "192.0.2.22"; .port = "8080"; .probe = health; }
acl purgers { "localhost"; "192.0.2.7"; }

sub vcl_init {                                # au chargement : un répartiteur
    new pool = directors.round_robin();
    pool.add_backend(app1);
    pool.add_backend(app2);
}
sub vcl_recv {                                # à l'arrivée de la requête
    set req.backend_hint = pool.backend();
    if (req.method == "PURGE") {
        if (!client.ip ~ purgers) { return (synth(405, "Not allowed")); }
        return (purge);                       # retire la page du cache
    }
    if (req.url ~ "^/images/") { unset req.http.Cookie; }
}
sub vcl_backend_response {                    # à la réponse du backend
    if (bereq.url ~ "^/images/") { unset beresp.http.Set-Cookie; set beresp.ttl = 1h; }
}
sub vcl_deliver {                             # avant d'envoyer au client
    if (obj.hits > 0) { set resp.http.X-Cache = "HIT"; } else { set resp.http.X-Cache = "MISS"; }
}
```

Après vos sous-routines s'exécute le **VCL intégré**, qui applique les règles de prudence : dans
`vcl_recv`, une requête qui n'est pas un `GET` / `HEAD` ou qui porte `Cookie` / `Authorization` va
directement au backend (*pass*) ; dans `vcl_backend_response`, une réponse avec `Set-Cookie`, ou avec
`Cache-Control: private`, `no-cache` ou `no-store`, n'est pas gardée. La durée de vie vient de
`s-maxage`, `max-age` ou `Expires`, sinon **120 s** par défaut. Pour mettre en cache des pages
publiques qu'un cookie inutile « empoisonne », on retire le cookie de la requête et le `Set-Cookie`
de la réponse, **pour ces pages seulement**.

- Une réponse servie du cache porte `Age:` > 0 et deux numéros dans `X-Varnish:` (la requête, et
  celle qui avait rempli le cache).
- `systemctl reload varnish` recharge le VCL sans vider le cache (`restart` le vide) ;
  `varnishadm backend.list` montre l'état des backends ; `varnishlog -g request` suit une requête
  pas à pas ; `varnishstat` donne les compteurs (`cache_hit`, `cache_miss`).
- nginx sait aussi faire du cache (`proxy_cache_path`, `proxy_cache`, variable
  `$upstream_cache_status`), plus simplement et sur disque.
""": """

A **shared cache**, placed in front of the application, keeps the responses and serves them again without
disturbing it. The headers of the response say what is allowed:

| header | meaning |
|---------|------|
| `Cache-Control: max-age=60` | response reusable for 60 s (`s-maxage`: value for the shared caches) |
| `Cache-Control: private` | specific to one user: forbidden to shared caches |
| `Cache-Control: no-store` | never keep |
| `Expires` | the older form, a date |
| `ETag`, `Last-Modified` | allow **revalidation** (`If-None-Match` → `304 Not Modified`) |
| `Vary: Accept-Encoding` | the response depends on this request header |
| `Age` | added by the cache: age of the response served, in seconds |

A shared cache must **never** serve one user the page of another: as a precaution, a
request carrying `Cookie` or `Authorization`, or a response carrying `Set-Cookie`, is not
cached. That is also what makes a cache ineffective when the application sets a cookie on all
its pages.

### @@sec:varnish@@ Varnish

Varnish is a reverse proxy **specialised in caching**, in memory. On Debian it listens on
port **6081** (unit `varnish.service`) and reads `/etc/varnish/default.vcl`. It does not do TLS:
a TLS terminator (nginx, HAProxy) is placed in front of it. Its configuration is a program, in
**VCL**: declarations, then subroutines called at the steps of the processing of a request.

```vcl
vcl 4.1;
import directors;

probe health { .url = "/health"; .interval = 2s; .timeout = 1s; .window = 3; .threshold = 2; }
backend app1 { .host = "192.0.2.21"; .port = "8080"; .probe = health; }
backend app2 { .host = "192.0.2.22"; .port = "8080"; .probe = health; }
acl purgers { "localhost"; "192.0.2.7"; }

sub vcl_init {                                # at load time: a load balancer
    new pool = directors.round_robin();
    pool.add_backend(app1);
    pool.add_backend(app2);
}
sub vcl_recv {                                # when the request arrives
    set req.backend_hint = pool.backend();
    if (req.method == "PURGE") {
        if (!client.ip ~ purgers) { return (synth(405, "Not allowed")); }
        return (purge);                       # removes the page from the cache
    }
    if (req.url ~ "^/images/") { unset req.http.Cookie; }
}
sub vcl_backend_response {                    # on the response of the backend
    if (bereq.url ~ "^/images/") { unset beresp.http.Set-Cookie; set beresp.ttl = 1h; }
}
sub vcl_deliver {                             # before sending to the client
    if (obj.hits > 0) { set resp.http.X-Cache = "HIT"; } else { set resp.http.X-Cache = "MISS"; }
}
```

After your subroutines the **built-in VCL** runs, which applies the precaution rules: in
`vcl_recv`, a request that is not a `GET` / `HEAD` or that carries `Cookie` / `Authorization` goes
straight to the backend (*pass*); in `vcl_backend_response`, a response with `Set-Cookie`, or with
`Cache-Control: private`, `no-cache` or `no-store`, is not kept. The lifetime comes from
`s-maxage`, `max-age` or `Expires`, otherwise **120 s** by default. To cache public
pages that a useless cookie "poisons", the cookie is removed from the request and the `Set-Cookie`
from the response, **for those pages only**.

- A response served from the cache carries `Age:` > 0 and two numbers in `X-Varnish:` (the request, and
  the one that had filled the cache).
- `systemctl reload varnish` reloads the VCL without emptying the cache (`restart` empties it);
  `varnishadm backend.list` shows the state of the backends; `varnishlog -g request` follows a request
  step by step; `varnishstat` gives the counters (`cache_hit`, `cache_miss`).
- nginx can cache too (`proxy_cache_path`, `proxy_cache`, variable
  `$upstream_cache_status`), more simply and on disk.
""",
        "HAProxy": "HAProxy",
        """

HAProxy est un répartiteur de charge (couches 4 et 7). Son fichier `/etc/haproxy/haproxy.cfg` est
fait de sections : `global` (le processus), `defaults` (valeurs communes), puis des **`frontend`**
(ce qui écoute), des **`backend`** (des groupes de serveurs) ou des **`listen`** (les deux en un).
On garde les sections `global` et `defaults` de Debian. `haproxy -c -f /etc/haproxy/haproxy.cfg`
vérifie le fichier, `systemctl reload haproxy` l'applique ; journal : `/var/log/haproxy.log`.

### @@sec:haproxy-lb@@ Répartition et tests de vie

```haproxy
frontend www
    bind *:80
    option forwardfor                  # ajoute X-Forwarded-For
    default_backend app

backend app
    balance roundrobin
    option httpchk GET /health         # test de vie HTTP...
    http-check expect status 200       # ...réussi si la réponse est 200
    default-server check inter 2s fall 2 rise 2
    server app1 192.0.2.21:8080 weight 2
    server app2 192.0.2.22:8080
    server app3 192.0.2.23:8080 backup
```

`check` active le test de vie du serveur : sans `option httpchk`, une simple connexion TCP ;
`option httpchk` seul envoie `OPTIONS /`. `inter` est l'intervalle, `fall` / `rise` les nombres
d'échecs et de succès qui font retirer ou remettre le serveur.

### @@sec:haproxy-l7@@ Persistance et aiguillage

```haproxy
backend app
    cookie SRV insert indirect nocache     # HAProxy pose le cookie SRV=<valeur du serveur>
    server app1 192.0.2.21:8080 check cookie app1
    server app2 192.0.2.22:8080 check cookie app2

frontend www
    acl is_api path_beg /api/              # ACL : une condition nommée
    acl is_static hdr(host) -i static.example.org
    use_backend api if is_api
    default_backend app
```

Avec `insert`, HAProxy ajoute un `Set-Cookie` à la première réponse ; les requêtes qui reviennent
avec ce cookie vont au serveur désigné tant qu'il est en vie. `indirect` retire le cookie de la
requête transmise au serveur, `nocache` empêche un cache de garder la réponse qui le pose.
D'autres critères d'ACL : `hdr(host)`, `path_end`, `src`, `method`, `ssl_fc` (la connexion du client
est en TLS).

### @@sec:haproxy-tcp@@ Mode TCP et TLS

```haproxy
listen ldap
    bind *:389
    mode tcp                               # couche 4 : n'importe quel protocole
    balance source
    server s1 192.0.2.31:389 check
    server s2 192.0.2.32:389 check

frontend www
    bind *:443 ssl crt /etc/haproxy/certs/site.pem
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
```

Pour la terminaison TLS, HAProxy veut **un seul fichier PEM** contenant le certificat (et ses
intermédiaires) **puis la clé privée** : `cat site.crt site.key > site.pem` (droits `600`).

### @@sec:haproxy-stats@@ Statistiques et pilotage

```haproxy
listen stats
    bind *:8404
    stats enable
    stats uri /stats
    stats refresh 5s
    stats auth admin:motdepasse
```

La page montre l'état de chaque serveur (vert : `UP`, rouge : `DOWN`), le résultat de son dernier
test (`L7OK/200`, `L7STS/503`, `L4CON`...) et ses compteurs ; `/stats;csv` en donne la forme CSV.
La **socket d'administration** (`stats socket` de la section `global`) pilote HAProxy sans le
recharger :

```
echo "show stat" | socat stdio /run/haproxy/admin.sock
echo "set server app/app2 state drain" | socat stdio /run/haproxy/admin.sock    # drain, maint, ready
hatop -s /run/haproxy/admin.sock
```

`drain` laisse finir les sessions en cours sans en accepter de nouvelles : c'est ainsi qu'on sort un
serveur pour une mise à jour.
""": """

HAProxy is a load balancer (layers 4 and 7). Its file `/etc/haproxy/haproxy.cfg` is
made of sections: `global` (the process), `defaults` (common values), then **`frontend`** sections
(what listens), **`backend`** sections (groups of servers) or **`listen`** sections (both in one).
The `global` and `defaults` sections of Debian are kept. `haproxy -c -f /etc/haproxy/haproxy.cfg`
checks the file, `systemctl reload haproxy` applies it; log: `/var/log/haproxy.log`.

### @@sec:haproxy-lb@@ Balancing and health checks

```haproxy
frontend www
    bind *:80
    option forwardfor                  # adds X-Forwarded-For
    default_backend app

backend app
    balance roundrobin
    option httpchk GET /health         # HTTP health check...
    http-check expect status 200       # ...successful if the response is 200
    default-server check inter 2s fall 2 rise 2
    server app1 192.0.2.21:8080 weight 2
    server app2 192.0.2.22:8080
    server app3 192.0.2.23:8080 backup
```

`check` enables the health check of the server: without `option httpchk`, a mere TCP connection;
`option httpchk` alone sends `OPTIONS /`. `inter` is the interval, `fall` / `rise` the numbers
of failures and of successes that have the server removed or put back.

### @@sec:haproxy-l7@@ Persistence and routing

```haproxy
backend app
    cookie SRV insert indirect nocache     # HAProxy sets the cookie SRV=<value of the server>
    server app1 192.0.2.21:8080 check cookie app1
    server app2 192.0.2.22:8080 check cookie app2

frontend www
    acl is_api path_beg /api/              # ACL: a named condition
    acl is_static hdr(host) -i static.example.org
    use_backend api if is_api
    default_backend app
```

With `insert`, HAProxy adds a `Set-Cookie` to the first response; the requests that come back
with this cookie go to the designated server as long as it is alive. `indirect` removes the cookie from the
request passed on to the server, `nocache` prevents a cache from keeping the response that sets it.
Other ACL criteria: `hdr(host)`, `path_end`, `src`, `method`, `ssl_fc` (the client's connection
is over TLS).

### @@sec:haproxy-tcp@@ TCP mode and TLS

```haproxy
listen ldap
    bind *:389
    mode tcp                               # layer 4: any protocol
    balance source
    server s1 192.0.2.31:389 check
    server s2 192.0.2.32:389 check

frontend www
    bind *:443 ssl crt /etc/haproxy/certs/site.pem
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
```

For TLS termination, HAProxy wants **a single PEM file** holding the certificate (and its
intermediates) **then the private key**: `cat site.crt site.key > site.pem` (mode `600`).

### @@sec:haproxy-stats@@ Statistics and control

```haproxy
listen stats
    bind *:8404
    stats enable
    stats uri /stats
    stats refresh 5s
    stats auth admin:password
```

The page shows the state of each server (green: `UP`, red: `DOWN`), the result of its last
check (`L7OK/200`, `L7STS/503`, `L4CON`...) and its counters; `/stats;csv` gives it in CSV form.
The **administration socket** (`stats socket` of the `global` section) controls HAProxy without
reloading it:

```
echo "show stat" | socat stdio /run/haproxy/admin.sock
echo "set server app/app2 state drain" | socat stdio /run/haproxy/admin.sock    # drain, maint, ready
hatop -s /run/haproxy/admin.sock
```

`drain` lets the current sessions finish without accepting new ones: this is how a
server is taken out for an update.
""",
        "Haute disponibilité : VRRP et keepalived": "High availability: VRRP and keepalived",
        """

Le répartiteur est devenu le **point de défaillance unique**. On en installe deux, identiques, qui
se partagent une **adresse IP virtuelle** : c'est elle que les clients (le DNS) connaissent.

**VRRP** : les routeurs d'un même groupe (`virtual_router_id`, de 1 à 255) ont chacun une
**priorité**. Le **maître** porte l'adresse virtuelle et envoie une annonce toutes les `advert_int`
secondes (IP protocole 112, multidiffusion `224.0.0.18`). Si les annonces cessent (environ trois
intervalles), le secours de plus haute priorité devient maître : il configure l'adresse sur son
interface et envoie des **ARP gratuits** pour que les voisins apprennent sa nouvelle adresse MAC.
Quand l'ancien maître revient, il reprend l'adresse (*préemption*).

```
vrrp_script chk_service {                 # un test local : code de retour 0 = sain
    script "/usr/bin/pgrep -x nginx"
    interval 2
    fall 2
    rise 2
}
vrrp_instance VI_1 {
    state MASTER                          # BACKUP sur l'autre machine
    interface eth0
    virtual_router_id 51                  # le même sur les deux
    priority 150                          # plus bas sur l'autre (100)
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass secret                  # 8 caractères au plus, le même sur les deux
    }
    virtual_ipaddress {
        192.0.2.100/24
    }
    track_script {
        chk_service                       # test en échec : la machine cède l'adresse
    }
}
```

`/etc/keepalived/keepalived.conf` n'existe pas à l'installation. Sans `track_script`, keepalived
ne surveille que lui-même : le service peut être arrêté et l'adresse rester sur la machine.
Vérifier : `ip addr show eth0` (qui porte l'adresse ?), `tcpdump -n -i eth0 vrrp` (qui annonce, avec
quelle priorité ?), `journalctl -u keepalived` (`Entering MASTER STATE`, `Entering BACKUP STATE`,
`Entering FAULT STATE`). Un service qui écoute sur `*:80` reçoit les connexions destinées à l'adresse
virtuelle dès qu'elle arrive sur la machine.
""": """

The load balancer has become the **single point of failure**. Two identical ones are installed, which
share a **virtual IP address**: that is the address the clients (the DNS) know.

**VRRP**: the routers of one group (`virtual_router_id`, from 1 to 255) each have a
**priority**. The **master** holds the virtual address and sends an advertisement every `advert_int`
seconds (IP protocol 112, multicast `224.0.0.18`). If the advertisements stop (about three
intervals), the backup with the highest priority becomes master: it configures the address on its
interface and sends **gratuitous ARPs** so that the neighbours learn the new MAC address behind it.
When the former master comes back, it takes the address back (*preemption*).

```
vrrp_script chk_service {                 # a local check: exit code 0 = healthy
    script "/usr/bin/pgrep -x nginx"
    interval 2
    fall 2
    rise 2
}
vrrp_instance VI_1 {
    state MASTER                          # BACKUP on the other machine
    interface eth0
    virtual_router_id 51                  # the same on both
    priority 150                          # lower on the other one (100)
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass secret                  # 8 characters at most, the same on both
    }
    virtual_ipaddress {
        192.0.2.100/24
    }
    track_script {
        chk_service                       # failed check: the machine gives up the address
    }
}
```

`/etc/keepalived/keepalived.conf` does not exist after installation. Without `track_script`, keepalived
only watches itself: the service can be stopped while the address stays on the machine.
Check: `ip addr show eth0` (who holds the address?), `tcpdump -n -i eth0 vrrp` (who advertises, with
which priority?), `journalctl -u keepalived` (`Entering MASTER STATE`, `Entering BACKUP STATE`,
`Entering FAULT STATE`). A service listening on `*:80` receives the connections meant for the virtual
address as soon as it arrives on the machine.
""",
        "Autres outils, mesures": "Other tools, measurements",
        """

**Apache** fait aussi reverse proxy et répartiteur, avec les modules `proxy`, `proxy_http`,
`proxy_balancer` et `lbmethod_byrequests` (`a2enmod`) ; le port d'écoute se règle dans
`/etc/apache2/ports.conf` :

```apache
<VirtualHost *:8088>
    ProxyPreserveHost On                  # transmet le Host du client
    <Proxy "balancer://app">
        BalancerMember "http://192.0.2.21:8080"
        BalancerMember "http://192.0.2.22:8080"
    </Proxy>
    ProxyPass        "/" "balancer://app/"
    ProxyPassReverse "/" "balancer://app/"
</VirtualHost>
```

**Caddy** vise la simplicité (et obtient seul ses certificats sur l'Internet) ; tout tient dans
`/etc/caddy/Caddyfile` :

```
:8089 {
    reverse_proxy 192.0.2.21:8080 192.0.2.22:8080 {
        lb_policy round_robin
    }
}
```

Apache et Caddy ajoutent `X-Forwarded-For` d'eux-mêmes. **Traefik** et **Envoy** se configurent
dynamiquement à partir d'un orchestrateur de conteneurs ; **squid** et **tinyproxy** sont des proxys
côté clients.

### @@sec:measure@@ Mesurer et observer

- `ab -n 1000 -c 20 http://site/` (Apache Bench) envoie 1000 requêtes, 20 à la fois, et donne le
  débit et les temps de réponse ; à comparer avec et sans cache.
- `curl -s -o /dev/null -w '%{http_code} %{time_total}s\\n' URL` : le code et la durée d'une requête.
- Les journaux : `/var/log/nginx/access.log` et `error.log` (les erreurs `upstream`),
  `/var/log/haproxy.log`, `varnishlog`, et le journal des serveurs d'application, où l'on vérifie
  l'adresse du client transmise par le mandataire.
""": """

**Apache** also works as a reverse proxy and load balancer, with the modules `proxy`, `proxy_http`,
`proxy_balancer` and `lbmethod_byrequests` (`a2enmod`); the listening port is set in
`/etc/apache2/ports.conf`:

```apache
<VirtualHost *:8088>
    ProxyPreserveHost On                  # passes on the client's Host
    <Proxy "balancer://app">
        BalancerMember "http://192.0.2.21:8080"
        BalancerMember "http://192.0.2.22:8080"
    </Proxy>
    ProxyPass        "/" "balancer://app/"
    ProxyPassReverse "/" "balancer://app/"
</VirtualHost>
```

**Caddy** aims at simplicity (and obtains its certificates on the Internet by itself); everything fits in
`/etc/caddy/Caddyfile`:

```
:8089 {
    reverse_proxy 192.0.2.21:8080 192.0.2.22:8080 {
        lb_policy round_robin
    }
}
```

Apache and Caddy add `X-Forwarded-For` by themselves. **Traefik** and **Envoy** are configured
dynamically from a container orchestrator; **squid** and **tinyproxy** are client-side
proxies.

### @@sec:measure@@ Measuring and observing

- `ab -n 1000 -c 20 http://site/` (Apache Bench) sends 1000 requests, 20 at a time, and gives the
  throughput and the response times; compare with and without a cache.
- `curl -s -o /dev/null -w '%{http_code} %{time_total}s\\n' URL`: the code and the duration of a request.
- The logs: `/var/log/nginx/access.log` and `error.log` (the `upstream` errors),
  `/var/log/haproxy.log`, `varnishlog`, and the log of the application servers, where you check
  the client's address passed on by the proxy.
""",
        "Solution de référence : nginx, Varnish (et Apache, Caddy) sur proxy, HAProxy et keepalived sur lb1 et lb2 ; web4 est remis en panne ; le formulaire est rempli.": "Reference solution: nginx, Varnish (and Apache, Caddy) on proxy, HAProxy and keepalived on lb1 and lb2; web4 is made sick again; the form is filled.",
        "Organisation du TP": "Organisation of the lab",
        """
Lisez l'onglet **Informations** : il présente HTTP, les mandataires, nginx, la répartition de
charge, la terminaison TLS, le cache (Varnish), HAProxy et VRRP. Vous êtes l'administrateur de la
boutique en ligne **`shop.tp`**. Les développeurs ont déployé l'application sur quatre **serveurs
d'application** `web1` à `web4`, sur le réseau privé `lan` ; vous n'avez **pas de terminal** sur ces
machines. À vous de construire ce qui se trouve entre les clients (réseau `wan`) et ces serveurs :

- sur **`proxy`** : **nginx** en reverse proxy (parties 2 à 6) et **Varnish** en cache (partie 7) ;
- sur **`lb1`** et **`lb2`** : **HAProxy** en répartiteur de charge (parties 8 et 9) et **keepalived**
  pour une adresse virtuelle (partie 10) ;
- **`client`** est votre poste de test sur `wan` (`curl`, `ab`, Firefox, `hatop`).

Il n'y a **pas de routage** entre `wan` et `lan` : `client` ne peut pas joindre `web1` directement,
et les serveurs d'application ne voient que l'adresse du mandataire qui leur parle.
""": """
Read the **Informations** tab: it presents HTTP, proxies, nginx, load
balancing, TLS termination, caching (Varnish), HAProxy and VRRP. You are the administrator of the
online shop **`shop.tp`**. The developers have deployed the application on four **application
servers** `web1` to `web4`, on the private network `lan`; you have **no terminal** on these
machines. It is up to you to build what stands between the clients (network `wan`) and these servers:

- on **`proxy`**: **nginx** as a reverse proxy (parts 2 to 6) and **Varnish** as a cache (part 7);
- on **`lb1`** and **`lb2`**: **HAProxy** as a load balancer (parts 8 and 9) and **keepalived**
  for a virtual address (part 10);
- **`client`** is your test host on `wan` (`curl`, `ab`, Firefox, `hatop`).

There is **no routing** between `wan` and `lan`: `client` cannot reach `web1` directly,
and the application servers only see the address of the proxy that talks to them.
""",
        """
Les noms sont dans `/etc/hosts` (pas de DNS) ; `web1` à `web4` sont connus de `proxy`, `lb1` et `lb2` :
""": """
The names are in `/etc/hosts` (no DNS); `web1` to `web4` are known to `proxy`, `lb1` and `lb2`:
""",
        """
**Ce qui est fourni.**

- Sur `proxy`, `lb1` et `lb2` : nginx, Varnish, HAProxy, keepalived, Apache et Caddy sont installés,
  **arrêtés et non configurés** (`systemctl start|reload|status`, `journalctl -u`).
- Le certificat de `www.shop.tp` (valable aussi pour `api.shop.tp` et `app.shop.tp`), signé par
  l'autorité interne de l'entreprise : `/etc/ssl/shop/www.shop.tp.crt`, `/etc/ssl/shop/www.shop.tp.key`
  et `/etc/ssl/shop/ca.crt` sur `proxy`, `lb1` et `lb2`. `client` fait déjà confiance à cette autorité
  (`curl` sans `-k`, Firefox).
- Sur `proxy` : les fichiers statiques du site dans `/var/www/shop/static/`.
- Le dossier `/shared` est commun à toutes vos machines (pour copier un fichier de `lb1` vers `lb2`).

Les valeurs propres à votre instance du TP :
""": """
**What is provided.**

- On `proxy`, `lb1` and `lb2`: nginx, Varnish, HAProxy, keepalived, Apache and Caddy are installed,
  **stopped and not configured** (`systemctl start|reload|status`, `journalctl -u`).
- The certificate of `www.shop.tp` (also valid for `api.shop.tp` and `app.shop.tp`), signed by
  the internal authority of the company: `/etc/ssl/shop/www.shop.tp.crt`, `/etc/ssl/shop/www.shop.tp.key`
  and `/etc/ssl/shop/ca.crt` on `proxy`, `lb1` and `lb2`. `client` already trusts this authority
  (`curl` without `-k`, Firefox).
- On `proxy`: the static files of the site in `/var/www/shop/static/`.
- The directory `/shared` is common to all your machines (to copy a file from `lb1` to `lb2`).

The values specific to your instance of the lab:
""",
        """
**L'application des développeurs.** Chaque serveur `web1` .. `web4` sert la boutique sur le port
**8080** et son API sur le port **8081** (et un petit service TCP sur le port 2000). Toute page
répond en texte par des lignes `CLÉ=valeur` qui disent **quel serveur a répondu et ce qu'il a reçu** :

| ligne | sens |
|-------|------|
| `SERVER=`, `APP=` | le serveur qui a répondu (`web1`...), l'application (`shop` ou `api`) |
| `CLIENT_IP=` | l'adresse de celui qui s'est connecté au serveur : le mandataire |
| `PATH=`, `HOST=`, `HTTP_VERSION=` | le chemin, l'en-tête `Host` et la version reçus |
| `HEADER_X_FORWARDED_FOR=`... | chaque en-tête reçu (`HEADER_` + son nom) |
| `CONN_REQUESTS=` | le nombre de requêtes reçues sur cette connexion TCP |
| `REQUEST_ID=` | un compteur : deux fois le même numéro, c'est une réponse sortie d'un cache |

| page | réponse |
|------|---------|
| `/health` | page de santé : `200` si le serveur va bien, `503` sinon |
| `/catalog/<article>` | une page du catalogue, lente à calculer, la même pour tous les visiteurs |
| `/cart` | le panier du visiteur (son cookie `cart`) : une page privée |
| `/login?user=NOM`, `/account` | ouvre une session, gardée **dans la mémoire de ce serveur** ; le compte : `200` si le serveur connaît la session, `401` sinon |
| `/slow?ms=N`, `/big` | répond après N millisecondes ; 20 ko de texte |
| `/_log?n=20` | les dernières lignes du journal d'accès du serveur |
| `/_admin/health?state=down` (ou `up`) | met le serveur « en panne » (sa page de santé répond `503`) ou le répare |
| `/_admin/down?seconds=30` | le serveur refuse les nouvelles connexions pendant 30 s ; celles déjà ouvertes servent encore |

**`web4` est en panne** depuis le début : sa page de santé répond `503` (ses pages répondent encore).
Laissez-le ainsi, sauf pour vos essais.

## Plan du TP

1. HTTP à la main avec `curl` ;
2. nginx : un reverse proxy devant la boutique ;
3. aiguiller par nom et par chemin ;
4. répartir la charge avec nginx ;
5. terminaison TLS ;
6. protéger et fiabiliser ;
7. un cache : Varnish ;
8. HAProxy : répartition de charge et tests de vie ;
9. HAProxy : persistance, aiguillage, mode TCP, TLS ;
10. haute disponibilité : keepalived ;
11. en bonus : Apache et Caddy.

Les parties 2 à 6 se suivent ; les parties 7, 8 à 10 et 11 peuvent se faire dans l'ordre que vous
voulez une fois la partie 2 comprise. L'évaluation (bouton d'évaluation) est **automatique** : un
client caché de `wan` envoie quelques centaines de requêtes à vos mandataires et lit les réponses
des serveurs d'application ; elles apparaissent dans vos journaux, c'est normal. Après chaque
modification, **vérifiez la configuration** (`nginx -t`, `haproxy -c -f ...`) puis rechargez le
service, et testez depuis `client`.
""": """
**The developers' application.** Each server `web1` .. `web4` serves the shop on port
**8080** and its API on port **8081** (and a small TCP service on port 2000). Every page
answers in text with `KEY=value` lines that tell **which server answered and what it received**:

| line | meaning |
|-------|------|
| `SERVER=`, `APP=` | the server that answered (`web1`...), the application (`shop` or `api`) |
| `CLIENT_IP=` | the address of whoever connected to the server: the proxy |
| `PATH=`, `HOST=`, `HTTP_VERSION=` | the path, the `Host` header and the version received |
| `HEADER_X_FORWARDED_FOR=`... | every header received (`HEADER_` + its name) |
| `CONN_REQUESTS=` | the number of requests received on this TCP connection |
| `REQUEST_ID=` | a counter: the same number twice means a response that came out of a cache |

| page | response |
|------|---------|
| `/health` | health page: `200` if the server is well, `503` otherwise |
| `/catalog/<item>` | a page of the catalogue, slow to compute, the same for every visitor |
| `/cart` | the visitor's cart (their `cart` cookie): a private page |
| `/login?user=NAME`, `/account` | opens a session, kept **in the memory of this server**; the account: `200` if the server knows the session, `401` otherwise |
| `/slow?ms=N`, `/big` | answers after N milliseconds; 20 kB of text |
| `/_log?n=20` | the last lines of the server's access log |
| `/_admin/health?state=down` (or `up`) | makes the server "sick" (its health page answers `503`) or repairs it |
| `/_admin/down?seconds=30` | the server refuses the new connections for 30 s; the ones already open still work |

**`web4` is sick** from the start: its health page answers `503` (its pages still answer).
Leave it that way, except for your own tests.

## Plan of the lab

1. HTTP by hand with `curl`;
2. nginx: a reverse proxy in front of the shop;
3. routing by name and by path;
4. load balancing with nginx;
5. TLS termination;
6. protection and reliability;
7. a cache: Varnish;
8. HAProxy: load balancing and health checks;
9. HAProxy: persistence, routing, TCP mode, TLS;
10. high availability: keepalived;
11. as a bonus: Apache and Caddy.

Parts 2 to 6 follow one another; parts 7, 8 to 10 and 11 can be done in the order you
like once part 2 is understood. The evaluation (evaluation button) is **automatic**: a
hidden client of `wan` sends a few hundred requests to your proxies and reads the responses
of the application servers; they appear in your logs, that is normal. After each
change, **check the configuration** (`nginx -t`, `haproxy -c -f ...`), then reload the
service, and test from `client`.
""",
        "Partie 1 — HTTP à la main": "Part 1 — HTTP by hand",
        "Interroger un serveur d'application avec curl": "Querying an application server with curl",
        """
Avant de placer un mandataire devant les serveurs d'application, parlez-leur directement. Depuis
**`proxy`** (qui est sur `lan`), interrogez `web1` avec `curl` (sections @@ref:http@@ et @@ref:curl@@ de
l'onglet Informations) :

1. `curl -i http://web1:8080/` : repérez la ligne d'état, les en-têtes de la réponse, puis le corps ;
   `curl -v` montre aussi la requête envoyée ;
2. demandez `/old-page` : notez le code et l'en-tête qui l'accompagne ;
3. les développeurs ont laissé l'application annoncer sa version dans un en-tête de réponse ;
4. le même serveur héberge un second site, `intranet.shop.tp`, qui n'a aucune entrée dans
   `/etc/hosts` : demandez sa page d'accueil à `web1` (section @@ref:vhost@@) ;
5. la page `/form` attend le code de votre instance (première question) dans un champ `code`, envoyé
   par `POST` ;
6. comparez la page de santé `/health` de `web1` et celle de `web4`.
""": """
Before placing a proxy in front of the application servers, talk to them directly. From
**`proxy`** (which is on `lan`), query `web1` with `curl` (sections @@ref:http@@ and @@ref:curl@@ of
the Informations tab):

1. `curl -i http://web1:8080/`: find the status line, the response headers, then the body;
   `curl -v` also shows the request sent;
2. request `/old-page`: note the code and the header that comes with it;
3. the developers have left the application announcing its version in a response header;
4. the same server hosts a second site, `intranet.shop.tp`, which has no entry in
   `/etc/hosts`: ask `web1` for its home page (section @@ref:vhost@@);
5. the page `/form` expects the code of your instance (first question) in a field `code`, sent
   by `POST`;
6. compare the health page `/health` of `web1` with that of `web4`.
""",
        """
**Indice 1.** Les méthodes, les codes et les options de `curl` sont dans la section @@ref:http@@, ainsi que les hôtes
virtuels ; le code à envoyer au formulaire est dans la question « Organisation du TP ».
""": """
**Hint 1.** The methods, the codes and the options of `curl` are in section @@ref:http@@, with the virtual hosts; the
code to send to the form is in the question about the organisation of the lab.
""",
        """
**Indice 2.**

- `curl` seul n'affiche que le corps de la réponse : `-i` ajoute la ligne d'état et les en-têtes, où se
  trouvent presque toutes les réponses.
- `curl http://intranet.shop.tp/` répond `Could not resolve host` : adressez-vous à `web1` et donnez le nom
  du site dans l'en-tête `Host` (`-H`).
- `-d` envoie un `POST`. `ERROR=bad code` : le champ doit s'appeler `code`, sous la forme `nom=valeur`.
""": """
**Hint 2.**

- `curl` alone prints only the body of the answer: `-i` adds the status line and the headers, where nearly
  all the answers are.
- `curl http://intranet.shop.tp/` answers `Could not resolve host`: talk to `web1` and give the name of the
  site in the `Host` header (`-H`).
- `-d` sends a `POST`. `ERROR=bad code`: the field must be called `code`, written `name=value`.
""",
        """
**Indice 3.** Sur `proxy` :

```
curl -i http://web1:8080/old-page
curl -sI http://web1:8080/ | grep -i x-powered-by
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -i http://web1:8080/form
curl -s -d 'code={code}' http://web1:8080/form | grep TOKEN
curl -i http://web4:8080/health
```
""": """
**Hint 3.** On `proxy`:

```
curl -i http://web1:8080/old-page
curl -sI http://web1:8080/ | grep -i x-powered-by
curl -s -H 'Host: intranet.shop.tp' http://web1:8080/ | grep SECRET
curl -i http://web1:8080/form
curl -s -d 'code={code}' http://web1:8080/form | grep TOKEN
curl -i http://web4:8080/health
```
""",
        """
**Questions.**

- code de la réponse à `GET /old-page` : @@{old_status:>200|301|302|404|405}@@
- valeur de son en-tête `Location` : @@{old_location:[A-Za-z0-9/_.:-]+}@@
- version de l'application annoncée par `web1` : @@{version:[0-9.]+}@@
- mot affiché (`SECRET=`) par le site `intranet.shop.tp` : @@{secret:[A-Za-z]+}@@
- code de la réponse à `GET /form` : @@{form_get:>200|301|400|404|405}@@
- jeton (`TOKEN=`) renvoyé quand le code est envoyé par `POST` : @@{form_token:[0-9a-f]+}@@
- code de la page de santé de `web4` : @@{health_web4:>200|404|500|502|503}@@
""": """
**Questions.**

- code of the response to `GET /old-page`: @@{old_status:>200|301|302|404|405}@@
- value of its `Location` header: @@{old_location:[A-Za-z0-9/_.:-]+}@@
- version of the application announced by `web1`: @@{version:[0-9.]+}@@
- word displayed (`SECRET=`) by the site `intranet.shop.tp`: @@{secret:[A-Za-z]+}@@
- code of the response to `GET /form`: @@{form_get:>200|301|400|404|405}@@
- token (`TOKEN=`) returned when the code is sent by `POST`: @@{form_token:[0-9a-f]+}@@
- code of the health page of `web4`: @@{health_web4:>200|404|500|502|503}@@
""",
        """
**Indice 1.**

- Les trois codes : le nombre de la première ligne de la réponse (`HTTP/1.1 …`), affichée par `curl -i`.
- `Location` : la valeur entière de cet en-tête, telle que `web1` l'envoie.
- La version : dans l'en-tête `X-Powered-By`, ce qui suit la barre oblique.
- Le mot et le jeton : les lignes `SECRET=` et `TOKEN=` du corps de la réponse.
""": """
**Hint 1.**

- The three codes: the number in the first line of the answer (`HTTP/1.1 …`), printed by `curl -i`.
- `Location`: the whole value of that header, as `web1` sends it.
- The version: in the `X-Powered-By` header, what follows the slash.
- The word and the token: the lines `SECRET=` and `TOKEN=` of the body of the answer.
""",
        "la redirection de /old-page : en-tête Location": "the redirection of /old-page: Location header",
        "la redirection de /old-page : code": "the redirection of /old-page: code",
        "la version de l'application annoncée par web1": "the version of the application announced by web1",
        "le code de la page de santé de web4": "the code of the health page of web4",
        "le mot affiché par le site intranet.shop.tp": "the word displayed by the site intranet.shop.tp",
        "le formulaire : le jeton pour le POST du code": "the form: the token for the POST of the code",
        "le formulaire : 405 pour un GET": "the form: 405 for a GET",
        "Partie 2 — nginx : un reverse proxy devant la boutique": "Part 2 — nginx: a reverse proxy in front of the shop",
        "Publier la boutique derrière nginx": "Publishing the shop behind nginx",
        """
Sur `proxy`, faites de nginx le reverse proxy du site **`www.shop.tp`** (sections @@ref:proxies@@,
@@ref:nginx@@ et @@ref:proxy-pass@@) :

1. créez `/etc/nginx/sites-available/shop`, activez-le (lien dans `sites-enabled/`) et retirez le site
   `default` ; un `server` pour `www.shop.tp`, port 80, transmet toutes les requêtes à
   `http://web1:8080` ;
2. depuis `client`, `curl http://www.shop.tp/` : lisez `SERVER=`, `CLIENT_IP=` et `HOST=`. Le serveur
   d'application ne voit ni le nom demandé ni votre adresse : transmettez l'en-tête `Host` du client,
   `X-Real-IP`, `X-Forwarded-For` et `X-Forwarded-Proto` (un fichier dans `/etc/nginx/snippets/`,
   inclus dans chaque `server`, vous servira dans toute la suite) ;
3. un client peut envoyer lui-même ces en-têtes : essayez
   `curl -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Real-IP: 1.2.3.4' http://www.shop.tp/`. L'adresse réelle
   du client doit rester le **dernier** élément de `X-Forwarded-For`, et `X-Real-IP` ne doit jamais
   contenir ce qu'a envoyé le client (section @@ref:forwarded@@) ;
4. `curl -H 'Host: nimporte.quoi' http://www.shop.tp/` : nginx sert votre site sous n'importe quel
   nom. Ajoutez un **serveur par défaut** qui ne sert rien (section @@ref:nginx-select@@) ;
5. `curl -I http://www.shop.tp/` : ni la version de nginx (`Server:`) ni celle de l'application
   (`X-Powered-By:`) ne doivent apparaître ;
6. regardez le journal du serveur d'application : `curl http://web1:8080/_log` depuis `proxy`.
""": """
On `proxy`, make nginx the reverse proxy of the site **`www.shop.tp`** (sections @@ref:proxies@@,
@@ref:nginx@@ and @@ref:proxy-pass@@):

1. create `/etc/nginx/sites-available/shop`, enable it (a link in `sites-enabled/`) and remove the
   `default` site; a `server` for `www.shop.tp`, port 80, passes every request on to
   `http://web1:8080`;
2. from `client`, `curl http://www.shop.tp/`: read `SERVER=`, `CLIENT_IP=` and `HOST=`. The application
   server sees neither the requested name nor your address: pass on the client's `Host` header,
   `X-Real-IP`, `X-Forwarded-For` and `X-Forwarded-Proto` (a file in `/etc/nginx/snippets/`,
   included in each `server`, will serve you for the rest of the lab);
3. a client can send these headers itself: try
   `curl -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Real-IP: 1.2.3.4' http://www.shop.tp/`. The real address
   of the client must remain the **last** item of `X-Forwarded-For`, and `X-Real-IP` must never
   hold what the client sent (section @@ref:forwarded@@);
4. `curl -H 'Host: any.thing' http://www.shop.tp/`: nginx serves your site under any
   name. Add a **default server** that serves nothing (section @@ref:nginx-select@@);
5. `curl -I http://www.shop.tp/`: neither the version of nginx (`Server:`) nor that of the application
   (`X-Powered-By:`) may appear;
6. look at the log of the application server: `curl http://web1:8080/_log` from `proxy`.
""",
        """
**Indice 1.** La place des fichiers, le serveur par défaut et les directives à écrire sont dans la section
@@ref:nginx@@ ; le contenu des en-têtes `X-Forwarded-*` et `X-Real-IP`, à la fin de la section
@@ref:proxies@@.
""": """
**Hint 1.** Where the files go, the default server and the directives to write are in section @@ref:nginx@@; the
content of the `X-Forwarded-*` and `X-Real-IP` headers is at the end of section @@ref:proxies@@.
""",
        """
**Indice 2.**

- Donnez à `ln -s` le chemin **complet** du fichier : avec un chemin relatif, `nginx -t` répond
  `open() "/etc/nginx/sites-enabled/shop" failed`.
- `a duplicate default server for 0.0.0.0:80` : le site `default` est toujours dans `sites-enabled/`.
- nginx est arrêté au départ (`nginx.service is not active, cannot reload`) : `systemctl start nginx` la
  première fois, `systemctl reload nginx` ensuite.
- Si `HOST=web1:8080` revient pour une partie du site, son `location` contient un `proxy_set_header` à lui :
  il perd alors tous ceux du `server`.
- `Empty reply from server` pour un nom inconnu : c'est ce qu'on attend du serveur par défaut.
""": """
**Hint 2.**

- Give `ln -s` the **full** path of the file: with a relative path, `nginx -t` answers
  `open() "/etc/nginx/sites-enabled/shop" failed`.
- `a duplicate default server for 0.0.0.0:80`: the site `default` is still in `sites-enabled/`.
- nginx is stopped at the start (`nginx.service is not active, cannot reload`): `systemctl start nginx` the
  first time, `systemctl reload nginx` after that.
- If `HOST=web1:8080` comes back for one part of the site, its `location` holds a `proxy_set_header` of its
  own: it then loses all those of the `server`.
- `Empty reply from server` for an unknown name: this is what the default server is for.
""",
        """
**Indice 3.** Sur `proxy`, dans `/etc/nginx/snippets/shop-proxy.conf` :

```
{snippet}```

dans `/etc/nginx/conf.d/shop.conf` :

```
{http}```

et dans `/etc/nginx/sites-available/shop` :

```
{site}```

puis :

```
rm -f /etc/nginx/sites-enabled/default
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
nginx -t && systemctl restart nginx
```
""": """
**Hint 3.** On `proxy`, in `/etc/nginx/snippets/shop-proxy.conf`:

```
{snippet}```

in `/etc/nginx/conf.d/shop.conf`:

```
{http}```

and in `/etc/nginx/sites-available/shop`:

```
{site}```

then:

```
rm -f /etc/nginx/sites-enabled/default
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
nginx -t && systemctl restart nginx
```
""",
        "www.shop.tp, sur proxy, renvoie une page de la boutique venue d'un serveur d'application": "www.shop.tp, on proxy, returns a page of the shop coming from an application server",
        "le serveur d'application reçoit l'en-tête Host du client": "the application server receives the client's Host header",
        "l'adresse du client est le dernier élément de X-Forwarded-For ; X-Real-IP ne peut pas être falsifié": "the client's address is the last item of X-Forwarded-For; X-Real-IP cannot be forged",
        "X-Forwarded-Proto indique le protocole utilisé par le client": "X-Forwarded-Proto gives the protocol used by the client",
        "un nom inconnu (nothing.shop.tp) n'est pas servi": "an unknown name (nothing.shop.tp) is not served",
        "ni la version de nginx ni X-Powered-By dans les réponses": "neither the version of nginx nor X-Powered-By in the responses",
        "Partie 3 — Aiguiller par nom et par chemin": "Part 3 — Routing by name and by path",
        "Plusieurs noms, plusieurs chemins": "Several names, several paths",
        """
Le reverse proxy est le point d'entrée de tout ce que publie l'entreprise (sections
@@ref:nginx-select@@ et @@ref:proxy-pass@@) :

1. **`api.shop.tp`** (port 80) publie l'API : l'application du port **8081** de `web2` ; le chemin
   est transmis tel quel (`http://api.shop.tp/v1/items` → `/v1/items`) ;
2. l'API est aussi publiée sous **`www.shop.tp/api/`**, chemin transmis tel quel
   (`/api/v1/items` → `/api/v1/items`) ;
3. **`/static/`** n'est pas transmis aux serveurs d'application : nginx sert lui-même les fichiers de
   `/var/www/shop/static/` (essayez `/static/style.css`), en indiquant aux navigateurs qu'ils peuvent
   les garder **une heure** ;
4. l'ancienne application était publiée sous `/legacy/` : `www.shop.tp/legacy/orders/42` doit arriver
   à la boutique comme `/orders/42` (le préfixe est retiré) ;
5. **`old.shop.tp`** est l'ancien nom du site : toute requête y est redirigée (`301`) vers la même
   page de `www.shop.tp`, chemin et paramètres compris.
""": """
The reverse proxy is the entry point of everything the company publishes (sections
@@ref:nginx-select@@ and @@ref:proxy-pass@@):

1. **`api.shop.tp`** (port 80) publishes the API: the application on port **8081** of `web2`; the path
   is passed unchanged (`http://api.shop.tp/v1/items` → `/v1/items`);
2. the API is also published under **`www.shop.tp/api/`**, path passed unchanged
   (`/api/v1/items` → `/api/v1/items`);
3. **`/static/`** is not passed on to the application servers: nginx itself serves the files of
   `/var/www/shop/static/` (try `/static/style.css`), telling the browsers that they may
   keep them for **one hour**;
4. the old application was published under `/legacy/`: `www.shop.tp/legacy/orders/42` must reach
   the shop as `/orders/42` (the prefix is removed);
5. **`old.shop.tp`** is the former name of the site: every request to it is redirected (`301`) to the same
   page of `www.shop.tp`, path and parameters included.
""",
        """
**Indice 1.** Tout est dans la section @@ref:nginx@@ : un `server` par nom, le choix du `location`, l'effet d'une barre
oblique après `proxy_pass`, puis `return`, `root` et `expires` au paragraphe « Sans mandater ».
""": """
**Hint 1.** Everything is in section @@ref:nginx@@: one `server` per name, the choice of the `location`, the effect of a
slash after `proxy_pass`, then `return`, `root` and `expires` in the paragraph about what nginx does without
proxying.
""",
        """
**Indice 2.**

- Deux nouveaux noms, donc deux nouveaux `server` ; les trois chemins sont des `location` du `server` de
  `www.shop.tp`. `Empty reply from server` sur `api.shop.tp` : aucun `server` ne porte ce nom, c'est le
  serveur par défaut qui a répondu.
- Lisez `PATH=` dans la page : `/legacy/orders/42` au lieu de `/orders/42` veut dire qu'il manque la barre
  oblique après `proxy_pass http://web1:8080`. Pour l'API au contraire, n'en mettez pas.
- `404` sur `/static/style.css` : `/var/log/nginx/error.log` montre le fichier cherché. S'il contient
  `static/static`, le `root` va un niveau trop loin : nginx lui ajoute le chemin de la requête.
- `$request_uri` contient le chemin **et** les paramètres : c'est lui qu'il faut dans la redirection.
""": """
**Hint 2.**

- Two new names, hence two new `server` blocks; the three paths are `location` blocks of the `server` of
  `www.shop.tp`. `Empty reply from server` on `api.shop.tp`: no `server` has that name, the default server
  has answered.
- Read `PATH=` in the page: `/legacy/orders/42` instead of `/orders/42` means that the slash after
  `proxy_pass http://web1:8080` is missing. For the API, on the contrary, do not put one.
- `404` on `/static/style.css`: `/var/log/nginx/error.log` shows the file nginx looked for. If it holds
  `static/static`, the `root` goes one level too far: nginx appends the path of the request to it.
- `$request_uri` holds the path **and** the parameters: it is the one to use in the redirection.
""",
        """
**Indice 3.** Sur `proxy`, dans `/etc/nginx/sites-available/shop`, sous la ligne `include` du `server` de
`www.shop.tp` :

```
    location /api/ {
        proxy_pass http://web2:8081;
    }
    location /static/ {
        root /var/www/shop;
        expires 1h;
    }
    location /legacy/ {
        proxy_pass http://web1:8080/;
    }
```

et à la fin du fichier :

```
server {
    listen 80;
    server_name old.shop.tp;
    return 301 http://www.shop.tp$request_uri;
}
server {
    listen 80;
    server_name api.shop.tp;
    include /etc/nginx/snippets/shop-proxy.conf;
    location / {
        proxy_pass http://web2:8081;
    }
}
```

puis `nginx -t && systemctl reload nginx`.
""": """
**Hint 3.** On `proxy`, in `/etc/nginx/sites-available/shop`, under the `include` line of the `server` of
`www.shop.tp`:

```
    location /api/ {
        proxy_pass http://web2:8081;
    }
    location /static/ {
        root /var/www/shop;
        expires 1h;
    }
    location /legacy/ {
        proxy_pass http://web1:8080/;
    }
```

and at the end of the file:

```
server {
    listen 80;
    server_name old.shop.tp;
    return 301 http://www.shop.tp$request_uri;
}
server {
    listen 80;
    server_name api.shop.tp;
    include /etc/nginx/snippets/shop-proxy.conf;
    location / {
        proxy_pass http://web2:8081;
    }
}
```

then `nginx -t && systemctl reload nginx`.
""",
        "api.shop.tp publie l'API, chemin transmis tel quel": "api.shop.tp publishes the API, path passed unchanged",
        "www.shop.tp/api/ publie l'API, chemin transmis tel quel": "www.shop.tp/api/ publishes the API, path passed unchanged",
        "/static/ est servi par nginx depuis /var/www/shop/static/, avec une durée de validité": "/static/ is served by nginx from /var/www/shop/static/, with an expiry time",
        "/legacy/ est transmis à la boutique sans son préfixe": "/legacy/ is passed on to the shop without its prefix",
        "old.shop.tp redirige vers la même page de www.shop.tp": "old.shop.tp redirects to the same page of www.shop.tp",
        "Partie 4 — Répartir la charge avec nginx": "Part 4 — Load balancing with nginx",
        "Un groupe de serveurs : upstream": "A group of servers: upstream",
        """
Un seul serveur d'application ne suffit plus (sections @@ref:lb@@ et @@ref:nginx-lb@@). Dans
`/etc/nginx/conf.d/` :

1. déclarez un `upstream` pour la boutique (port 8080) et utilisez-le dans tous les `proxy_pass` de la
   boutique : **`web1`**, deux fois plus puissant, a un **poids double** de celui de **`web2`** ;
   **`web3`** est un serveur de **secours** (`backup`) qui ne sert que si les deux autres sont
   indisponibles ; `web4`, en panne, n'en fait pas partie ;
2. déclarez un second `upstream` pour l'API (port 8081 de `web2` et `web3`) ;
3. depuis `client` : `for i in $(seq 12); do curl -s http://www.shop.tp/ | grep SERVER; done` ;
4. avec `proxy_pass http://web1:8080`, nginx ouvrait une connexion TCP vers le serveur d'application pour
   chaque requête (`HTTP_VERSION=HTTP/1.1`, `CONN_REQUESTS=1`) ; vers un `upstream`, il garde des connexions
   ouvertes et les réutilise. Écrivez ce réglage (`keepalive`), puis regardez `CONN_REQUESTS` augmenter sur
   une boucle de 40 requêtes ;
5. simulez une panne : sur `proxy`, `curl 'http://web1:8080/_admin/down?seconds=30'`, puis
   `systemctl restart nginx`, qui ferme les connexions gardées ouvertes (`web1` ne refuse que les
   nouvelles). Relancez la boucle : nginx constate l'échec et se rabat sur les autres serveurs (tests de vie
   **passifs**, section @@ref:health@@) ; lisez `/var/log/nginx/error.log`. Recommencez avec `web1` **et**
   `web2`.
""": """
A single application server is no longer enough (sections @@ref:lb@@ and @@ref:nginx-lb@@). In
`/etc/nginx/conf.d/`:

1. declare an `upstream` for the shop (port 8080) and use it in every `proxy_pass` of the
   shop: **`web1`**, twice as powerful, has **twice the weight** of **`web2`**;
   **`web3`** is a **backup** server (`backup`) that only serves if the other two are
   unavailable; `web4`, which is sick, is not part of it;
2. declare a second `upstream` for the API (port 8081 of `web2` and `web3`);
3. from `client`: `for i in $(seq 12); do curl -s http://www.shop.tp/ | grep SERVER; done`;
4. with `proxy_pass http://web1:8080`, nginx opened a TCP connection to the application server for each
   request (`HTTP_VERSION=HTTP/1.1`, `CONN_REQUESTS=1`); towards an `upstream`, it keeps connections open and
   uses them again. Write this setting (`keepalive`), then watch `CONN_REQUESTS` rise over a loop of
   40 requests;
5. simulate a failure: on `proxy`, `curl 'http://web1:8080/_admin/down?seconds=30'`, then
   `systemctl restart nginx`, which closes the connections kept open (`web1` only refuses the new ones).
   Run the loop again: nginx notices the failure and falls back on the other servers (**passive** health
   checks, section @@ref:health@@); read `/var/log/nginx/error.log`. Do it again with `web1` **and** `web2`.
""",
        """
**Indice 1.** Le bloc `upstream`, ses poids, le serveur de secours et les connexions gardées ouvertes sont à la fin de
la section @@ref:lb@@ ; les tests de vie passifs, juste avant.
""": """
**Hint 1.** The `upstream` block, its weights, the backup server and the connections kept open are at the end of section
@@ref:lb@@; the passive health checks, just before.
""",
        """
**Indice 2.**

- `host not found in upstream` : le nom écrit dans `proxy_pass` n'est pas celui de l'`upstream`, ou son
  fichier de `/etc/nginx/conf.d/` ne finit pas par `.conf`.
- Changez **tous** les `proxy_pass` de la boutique et de l'API, sans oublier `/legacy/`, qui garde sa barre
  oblique finale.
- Chaque processus de nginx a son propre tourniquet et ses propres connexions : une dizaine de requêtes
  peuvent toutes aller à `web1` avec `CONN_REQUESTS=1`. Lancez la boucle sur `$(seq 40)` avant de conclure,
  et affichez aussi `CONN_REQUESTS`.
- Les deux lignes qui accompagnent `keepalive` sont des directives de mandataire : leur place est dans le
  fichier de `snippets/`, pas dans l'`upstream`.
- Si `web1` et `web2` répondent encore pendant la panne, nginx se sert des connexions qu'il gardait :
  redémarrez-le après le dernier `/_admin/down`, et lancez la boucle dans les 30 secondes.
""": """
**Hint 2.**

- `host not found in upstream`: the name written in `proxy_pass` is not the one of the `upstream`, or its
  file in `/etc/nginx/conf.d/` does not end with `.conf`.
- Change **every** `proxy_pass` of the shop and of the API, and do not forget `/legacy/`, which keeps its
  final slash.
- Each process of nginx has its own round robin and its own connections: about ten requests may all go to
  `web1` with `CONN_REQUESTS=1`. Run the loop over `$(seq 40)` before you conclude, and print
  `CONN_REQUESTS` too.
- The two lines that go with `keepalive` are proxy directives: their place is in the file of `snippets/`,
  not in the `upstream`.
- If `web1` and `web2` still answer during the outage, nginx is using the connections it kept: restart it
  after the last `/_admin/down`, and run the loop within the 30 seconds.
""",
        """
**Indice 3.** Sur `proxy`, tout le contenu de `/etc/nginx/conf.d/shop.conf` :

```
{http}```

à la fin de `/etc/nginx/snippets/shop-proxy.conf` :

```
proxy_http_version 1.1;
proxy_set_header Connection "";
```

puis les `proxy_pass` du site, tous d'un coup :

```
sed -i 's|http://web1:8080|http://shop_app|; s|http://web2:8081|http://shop_api|' /etc/nginx/sites-available/shop
grep -n proxy_pass /etc/nginx/sites-available/shop
nginx -t && systemctl reload nginx
```
""": """
**Hint 3.** On `proxy`, the whole content of `/etc/nginx/conf.d/shop.conf`:

```
{http}```

at the end of `/etc/nginx/snippets/shop-proxy.conf`:

```
proxy_http_version 1.1;
proxy_set_header Connection "";
```

then the `proxy_pass` lines of the site, all at once:

```
sed -i 's|http://web1:8080|http://shop_app|; s|http://web2:8081|http://shop_api|' /etc/nginx/sites-available/shop
grep -n proxy_pass /etc/nginx/sites-available/shop
nginx -t && systemctl reload nginx
```
""",
        "web1 et web2 servent tous les deux la boutique (et jamais web4)": "web1 and web2 both serve the shop (and never web4)",
        "web1 a un poids double de celui de web2 et répond plus souvent": "web1 has twice the weight of web2 and answers more often",
        "web3 est un serveur de secours : déclaré backup, il ne répond pas": "web3 is a backup server: declared backup, it does not answer",
        "nginx réutilise ses connexions vers les serveurs d'application (HTTP/1.1, keepalive)": "nginx reuses its connections to the application servers (HTTP/1.1, keepalive)",
        "Partie 5 — Terminaison TLS": "Part 5 — TLS termination",
        "HTTPS sur le reverse proxy": "HTTPS on the reverse proxy",
        """
Le site doit être servi en HTTPS, les serveurs d'application restant en HTTP (section @@ref:tls@@) :

1. le `server` de `www.shop.tp` écoute sur le port **443** avec le certificat et la clé fournis dans
   `/etc/ssl/shop/` ; depuis `client`, `curl -v https://www.shop.tp/` doit réussir **sans `-k`** ;
2. sur le port 80, `www.shop.tp` ne sert plus rien : toute requête est **redirigée** (`301`) vers la
   même adresse en `https://` (chemin et paramètres compris) ;
3. les réponses HTTPS portent l'en-tête **HSTS** ;
4. vérifiez dans la page ce que reçoit le serveur d'application : `HEADER_X_FORWARDED_PROTO=https` ;
5. activez **HTTP/2** (`curl -sI --http2 https://www.shop.tp/` répond `HTTP/2 200`) ;
6. le serveur par défaut de la partie 2 doit aussi couvrir le port 443, sans présenter de
   certificat à un nom inconnu (`ssl_reject_handshake on;`) ; `old.shop.tp` redirige maintenant vers
   `https://www.shop.tp`.

`api.shop.tp` reste en HTTP dans ce TP.
""": """
The site must be served over HTTPS, the application servers remaining on HTTP (section @@ref:tls@@):

1. the `server` of `www.shop.tp` listens on port **443** with the certificate and the key provided in
   `/etc/ssl/shop/`; from `client`, `curl -v https://www.shop.tp/` must succeed **without `-k`**;
2. on port 80, `www.shop.tp` no longer serves anything: every request is **redirected** (`301`) to the
   same address in `https://` (path and parameters included);
3. the HTTPS responses carry the **HSTS** header;
4. check in the page what the application server receives: `HEADER_X_FORWARDED_PROTO=https`;
5. enable **HTTP/2** (`curl -sI --http2 https://www.shop.tp/` answers `HTTP/2 200`);
6. the default server of part 2 must also cover port 443, without presenting a
   certificate to an unknown name (`ssl_reject_handshake on;`); `old.shop.tp` now redirects to
   `https://www.shop.tp`.

`api.shop.tp` stays on HTTP in this lab.
""",
        """
**Indice 1.** La section @@ref:tls@@ donne les deux `server` à écrire (443, et 80 qui redirige) et la ligne de l'en-tête
HSTS ; le serveur par défaut est celui de la section @@ref:nginx@@.
""": """
**Hint 1.** Section @@ref:tls@@ gives the two `server` blocks to write (443, and 80 which redirects) and the line of the
HSTS header; the default server is the one of section @@ref:nginx@@.
""",
        """
**Indice 2.**

- `conflicting server name "www.shop.tp"` : deux `server` portent ce nom sur le même port. Celui de la
  boutique doit quitter le port 80, où il ne reste que la redirection.
- `no "ssl_certificate" is defined for the "listen ... ssl" directive` : le serveur par défaut du port 443
  n'a pas `ssl_reject_handshake on;`.
- `the "listen ... http2" directive is deprecated` n'est qu'un avertissement : la configuration marche. La
  forme récente est une ligne `http2 on;`.
- `tlsv1 unrecognized name` pour un nom inconnu en HTTPS : c'est le refus attendu.
""": """
**Hint 2.**

- `conflicting server name "www.shop.tp"`: two `server` blocks have that name on the same port. The one of
  the shop must leave port 80, where only the redirection stays.
- `no "ssl_certificate" is defined for the "listen ... ssl" directive`: the default server of port 443 has no
  `ssl_reject_handshake on;`.
- `the "listen ... http2" directive is deprecated` is only a warning: the configuration works. The recent
  form is a line `http2 on;`.
- `tlsv1 unrecognized name` for an unknown name over HTTPS: this is the refusal you want.
""",
        """
**Indice 3.** Sur `proxy`, dans `/etc/nginx/sites-available/shop` : dans le `server` de `www.shop.tp`, remplacez
`listen 80;` par

```
    listen 443 ssl http2;
    ssl_certificate     {cert};
    ssl_certificate_key {key};
    add_header Strict-Transport-Security "max-age=31536000" always;
```

sous `listen 80 default_server;`, ajoutez

```
    listen 443 ssl default_server;
    ssl_reject_handshake on;
```

à la fin du fichier

```
server {{
    listen 80;
    server_name www.shop.tp;
    return 301 https://$host$request_uri;
}}
```

et dans le `server` de `old.shop.tp`, écrivez `https://` au lieu de `http://`. Puis
`nginx -t && systemctl reload nginx`.
""": """
**Hint 3.** On `proxy`, in `/etc/nginx/sites-available/shop`: in the `server` of `www.shop.tp`, replace `listen 80;`
with

```
    listen 443 ssl http2;
    ssl_certificate     {cert};
    ssl_certificate_key {key};
    add_header Strict-Transport-Security "max-age=31536000" always;
```

under `listen 80 default_server;`, add

```
    listen 443 ssl default_server;
    ssl_reject_handshake on;
```

at the end of the file

```
server {{
    listen 80;
    server_name www.shop.tp;
    return 301 https://$host$request_uri;
}}
```

and in the `server` of `old.shop.tp`, write `https://` instead of `http://`. Then
`nginx -t && systemctl reload nginx`.
""",
        "le port 443 de proxy présente le certificat fourni de www.shop.tp": "port 443 of proxy presents the provided certificate of www.shop.tp",
        "https://www.shop.tp/, certificat vérifié, renvoie une page de la boutique": "https://www.shop.tp/, certificate verified, returns a page of the shop",
        "le port 80 redirige vers la même adresse en https": "port 80 redirects to the same address in https",
        "les réponses HTTPS portent l'en-tête Strict-Transport-Security": "the HTTPS responses carry the Strict-Transport-Security header",
        "le serveur d'application sait que le client est en HTTPS": "the application server knows that the client is on HTTPS",
        "le site répond en HTTP/2": "the site answers over HTTP/2",
        "Partie 6 — Protéger et fiabiliser": "Part 6 — Protection and reliability",
        "Contrôle d'accès, limitation de débit, délais, compression": "Access control, rate limiting, timeouts, compression",
        """
Le reverse proxy protège les serveurs d'application (section @@ref:protect@@). Les valeurs
(compte, phrase) sont dans la première question.

1. **`/admin/`** (sur `www.shop.tp`) demande une authentification *Basic* : créez le compte avec
   `htpasswd` dans `/etc/nginx/htpasswd` ;
2. **`/nginx_status`** (sur `www.shop.tp`) affiche l'état de nginx (`stub_status`) pour l'adresse de
   **`client` seulement** ; les autres reçoivent `403` ;
3. l'API (`api.shop.tp`, et `/api/` sur `www.shop.tp`) est limitée à **5 requêtes par seconde et par
   adresse cliente**, avec une avance tolérée de 5 requêtes servies sans attente ; les requêtes en trop
   reçoivent **`429`**. Essayez depuis `client` :
   `curl -s -o /dev/null -w '%{http_code} ' 'http://api.shop.tp/api/ping?i=[1-30]'` ;
4. **`/reports/`** (sur `www.shop.tp`) était servi par une ancienne application, sur le port **8090**
   de `web3`, aujourd'hui **arrêtée** : transmettez-lui ce chemin et constatez le `502` de
   `https://www.shop.tp/reports/monthly`. Les erreurs `502`, `503` et `504` doivent afficher une **page
   de maintenance** `/var/www/shop/maintenance.html`, à écrire, qui contient la phrase de votre instance ;
5. les réponses `text/plain` sont **compressées** (essayez `/big` :
   `curl -s -o /dev/null -D - --compressed https://www.shop.tp/big`) ;
6. **à observer** (non évalué) : `time curl -s https://www.shop.tp/slow?ms=8000` attend 8 s. Bornez
   l'attente à 3 s (`proxy_read_timeout`), recommencez, puis demandez aussitôt la page d'accueil :
   que répond le site pendant les dix secondes qui suivent, et pourquoi ? (`error.log`,
   section @@ref:nginx-lb@@)
""": """
The reverse proxy protects the application servers (section @@ref:protect@@). The values
(account, sentence) are in the first question.

1. **`/admin/`** (on `www.shop.tp`) asks for *Basic* authentication: create the account with
   `htpasswd` in `/etc/nginx/htpasswd`;
2. **`/nginx_status`** (on `www.shop.tp`) shows the state of nginx (`stub_status`) to the address of
   **`client` only**; the others receive `403`;
3. the API (`api.shop.tp`, and `/api/` on `www.shop.tp`) is limited to **5 requests per second per
   client address**, with a tolerated advance of 5 requests served without waiting; the excess requests
   receive **`429`**. Try from `client`:
   `curl -s -o /dev/null -w '%{http_code} ' 'http://api.shop.tp/api/ping?i=[1-30]'`;
4. **`/reports/`** (on `www.shop.tp`) was served by an old application, on port **8090**
   of `web3`, now **stopped**: pass this path on to it and observe the `502` of
   `https://www.shop.tp/reports/monthly`. The errors `502`, `503` and `504` must display a **maintenance
   page** `/var/www/shop/maintenance.html`, to be written, that holds the sentence of your instance;
5. the `text/plain` responses are **compressed** (try `/big`:
   `curl -s -o /dev/null -D - --compressed https://www.shop.tp/big`);
6. **to observe** (not graded): `time curl -s https://www.shop.tp/slow?ms=8000` waits 8 s. Limit
   the wait to 3 s (`proxy_read_timeout`), try again, then immediately request the home page:
   what does the site answer during the next ten seconds, and why? (`error.log`,
   section @@ref:nginx-lb@@)
""",
        """
**Indice 1.** La section @@ref:protect@@ traite les points dans l'ordre de la question, avec un bloc à adapter pour
chacun ; ce qui suit un délai dépassé est à la fin de la section @@ref:lb@@.
""": """
**Hint 1.** Section @@ref:protect@@ deals with the points in the order of the question, with a block to adapt for each
one; what follows a timeout is at the end of section @@ref:lb@@.
""",
        """
**Indice 2.**

- `/admin/` : `403` même avec le bon compte, le fichier `/etc/nginx/htpasswd` n'existe pas. L'option `-c`
  de `htpasswd` le crée, et l'efface s'il existait.
- `/nginx_status` : `403` aussi depuis `client`, `deny all;` est écrit avant `allow`.
- API : des `503` au lieu des `429`, il manque `limit_req_status`. La zone se déclare une fois, au niveau
  `http` (`conf.d/`) ; `limit_req` se met aux **deux** endroits qui publient l'API.
- `/reports/monthly` affiche une page `404` de nginx : la page de maintenance n'est pas à l'endroit que
  désignent `root` et son nom (`error.log`).
- `/big` sans `Content-Encoding` : `gzip on;` seul ne compresse que le HTML.
""": """
**Hint 2.**

- `/admin/`: `403` even with the right account, the file `/etc/nginx/htpasswd` does not exist. The option
  `-c` of `htpasswd` creates it, and erases it if it was there.
- `/nginx_status`: `403` from `client` too, `deny all;` is written before `allow`.
- API: `503` instead of `429`, `limit_req_status` is missing. The zone is declared once, at the `http` level
  (`conf.d/`); `limit_req` goes in the **two** places that publish the API.
- `/reports/monthly` shows a `404` page of nginx: the maintenance page is not in the place given by `root`
  and its name (`error.log`).
- `/big` without `Content-Encoding`: `gzip on;` alone compresses only HTML.
""",
        """
**Indice 3.** Sur `proxy` :

```
htpasswd -bc /etc/nginx/htpasswd {user} '{password}'
echo '<h1>{sentence}</h1>' > /var/www/shop/maintenance.html
```

À la fin de `/etc/nginx/conf.d/shop.conf` :

```
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

Dans `/etc/nginx/sites-available/shop`, sous `server_name api.shop.tp;` et sous `location /api/ {{` :

```
        limit_req zone=api burst=5 nodelay;
        limit_req_status 429;
```

et sous la ligne `include` du `server` de `www.shop.tp` (sans la partie 4, `http://web1:8080` remplace
`http://shop_app`) :

```
    gzip on;
    gzip_types text/plain application/json;
    proxy_read_timeout 3s;
    error_page 502 503 504 /maintenance.html;
    location = /maintenance.html {{
        root /var/www/shop;
        internal;
    }}
    location /admin/ {{
        auth_basic "Shop administration";
        auth_basic_user_file /etc/nginx/htpasswd;
        proxy_pass http://shop_app;
    }}
    location = /nginx_status {{
        stub_status;
        allow {client};
        deny all;
    }}
    location /reports/ {{
        proxy_pass http://web3:8090;
    }}
```

puis `nginx -t && systemctl reload nginx`.
""": """
**Hint 3.** On `proxy`:

```
htpasswd -bc /etc/nginx/htpasswd {user} '{password}'
echo '<h1>{sentence}</h1>' > /var/www/shop/maintenance.html
```

At the end of `/etc/nginx/conf.d/shop.conf`:

```
limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
```

In `/etc/nginx/sites-available/shop`, under `server_name api.shop.tp;` and under `location /api/ {{`:

```
        limit_req zone=api burst=5 nodelay;
        limit_req_status 429;
```

and under the `include` line of the `server` of `www.shop.tp` (without part 4, `http://web1:8080` replaces
`http://shop_app`):

```
    gzip on;
    gzip_types text/plain application/json;
    proxy_read_timeout 3s;
    error_page 502 503 504 /maintenance.html;
    location = /maintenance.html {{
        root /var/www/shop;
        internal;
    }}
    location /admin/ {{
        auth_basic "Shop administration";
        auth_basic_user_file /etc/nginx/htpasswd;
        proxy_pass http://shop_app;
    }}
    location = /nginx_status {{
        stub_status;
        allow {client};
        deny all;
    }}
    location /reports/ {{
        proxy_pass http://web3:8090;
    }}
```

then `nginx -t && systemctl reload nginx`.
""",
        "/admin/ demande une authentification Basic et accepte le compte donné": "/admin/ asks for Basic authentication and accepts the given account",
        "/nginx_status : la page d'état pour client seulement": "/nginx_status: the status page for client only",
        "l'API est limitée à 5 requêtes par seconde et par client (code 429)": "the API is limited to 5 requests per second per client (code 429)",
        "/reports/, dont le serveur est arrêté, donne 502 et la page de maintenance": "/reports/, whose server is stopped, gives 502 and the maintenance page",
        "les réponses text/plain sont compressées": "the text/plain responses are compressed",
        "Partie 7 — Un cache : Varnish": "Part 7 — A cache: Varnish",
        "Mettre le catalogue en cache": "Caching the catalogue",
        """
Les pages du catalogue sont lentes à calculer et identiques pour tous les visiteurs : un cache
soulagerait les serveurs d'application (sections @@ref:cache@@ et @@ref:varnish@@). Sur `proxy`,
configurez **Varnish** (`/etc/varnish/default.vcl`, port **6081**, à côté de nginx). Testez depuis
`client` avec `curl -i --resolve www.shop.tp:6081:<adresse de proxy> http://www.shop.tp:6081/...` ou
plus simplement `curl -i -H 'Host: www.shop.tp' http://proxy:6081/...`.

1. déclarez les backends **`web1`** et **`web2`** (port 8080), chacun avec une **sonde** sur `/health`,
   et répartissez les requêtes entre eux en tourniquet (`directors`) ; démarrez Varnish ;
   `varnishadm backend.list` montre leur état ;
2. demandez deux fois `/catalog/shoes` : observez `REQUEST_ID=`, `Age:` et `X-Varnish:`. La page
   n'est **pas** mise en cache : l'application pose un cookie de pistage (`Set-Cookie: tracking=...`)
   sur chaque page du catalogue, et un navigateur le renvoie ensuite. Faites en sorte que les pages
   **`/catalog/`** soient gardées **une minute**, que le client envoie un cookie ou non, et que le
   `Set-Cookie` de ces pages ne parvienne plus au client ;
3. ajoutez à chaque réponse un en-tête **`X-Cache`** valant `HIT` ou `MISS` ;
4. **rien d'autre ne change** : `/cart` (le panier, page privée) et les pages portant une session ne
   doivent jamais être servies depuis le cache. Vérifiez avec
   `curl -H 'Cookie: cart=alpha' ...` puis `curl -H 'Cookie: cart=beta' ...` ;
5. la méthode **`PURGE`** retire une page du cache ; elle n'est permise que depuis `proxy` lui-même
   (`localhost`), les autres reçoivent `405` :
   `curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes` ;
6. mesurez : `ab -n 200 -c 10 -H 'Host: www.shop.tp' http://proxy:6081/catalog/shoes` depuis `client`,
   puis la même page directement sur `web1` depuis `proxy`.
""": """
The pages of the catalogue are slow to compute and identical for every visitor: a cache
would relieve the application servers (sections @@ref:cache@@ and @@ref:varnish@@). On `proxy`,
configure **Varnish** (`/etc/varnish/default.vcl`, port **6081**, next to nginx). Test from
`client` with `curl -i --resolve www.shop.tp:6081:<address of proxy> http://www.shop.tp:6081/...` or
more simply `curl -i -H 'Host: www.shop.tp' http://proxy:6081/...`.

1. declare the backends **`web1`** and **`web2`** (port 8080), each with a **probe** on `/health`,
   and distribute the requests between them in round robin (`directors`); start Varnish;
   `varnishadm backend.list` shows their state;
2. request `/catalog/shoes` twice: observe `REQUEST_ID=`, `Age:` and `X-Varnish:`. The page
   is **not** cached: the application sets a tracking cookie (`Set-Cookie: tracking=...`)
   on every page of the catalogue, and a browser then sends it back. Make sure that the
   **`/catalog/`** pages are kept for **one minute**, whether the client sends a cookie or not, and that the
   `Set-Cookie` of these pages no longer reaches the client;
3. add to each response an **`X-Cache`** header equal to `HIT` or `MISS`;
4. **nothing else changes**: `/cart` (the cart, a private page) and the pages carrying a session must
   never be served from the cache. Check with
   `curl -H 'Cookie: cart=alpha' ...` then `curl -H 'Cookie: cart=beta' ...`;
5. the **`PURGE`** method removes a page from the cache; it is only allowed from `proxy` itself
   (`localhost`), the others receive `405`:
   `curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes`;
6. measure: `ab -n 200 -c 10 -H 'Host: www.shop.tp' http://proxy:6081/catalog/shoes` from `client`,
   then the same page directly on `web1` from `proxy`.
""",
        """
**Indice 1.** Un `default.vcl` complet est dans la section @@ref:cache@@, avec le rôle de chaque sous-routine ; le
paragraphe qui le suit dit ce que fait le VCL intégré d'une requête ou d'une réponse qui porte un cookie.
""": """
**Hint 1.** A complete `default.vcl` is in section @@ref:cache@@, with the role of each subroutine; the paragraph after
it says what the built-in VCL does with a request or an answer that carries a cookie.
""",
        """
**Indice 2.**

- `503 Backend fetch failed` : Varnish utilise encore le fichier livré, dont le backend n'existe pas ;
  `varnishadm backend.list` doit montrer `web1` et `web2`, `healthy`.
- `systemctl reload varnish` échoue : l'ancien VCL continue de servir. La ligne fautive (souvent un `;`
  oublié) est montrée par `varnishd -C -f /etc/varnish/default.vcl > /dev/null`.
- `REQUEST_ID` qui change et un seul numéro dans `X-Varnish` : il faut retirer **les deux** cookies, celui
  de la requête (`vcl_recv`) et le `Set-Cookie` de la réponse (`vcl_backend_response`), sur `/catalog/`
  seulement.
- Un `405` à `PURGE` ne prouve rien tant que `Server: ShopApp` est dans la réponse : c'est l'application qui
  refuse, votre VCL n'a pas traité la méthode.
""": """
**Hint 2.**

- `503 Backend fetch failed`: Varnish still uses the file it came with, whose backend does not exist;
  `varnishadm backend.list` must show `web1` and `web2`, `healthy`.
- `systemctl reload varnish` fails: the former VCL goes on serving. The faulty line (often a forgotten `;`)
  is shown by `varnishd -C -f /etc/varnish/default.vcl > /dev/null`.
- `REQUEST_ID` that changes and a single number in `X-Varnish`: **both** cookies must be removed, the one of
  the request (`vcl_recv`) and the `Set-Cookie` of the answer (`vcl_backend_response`), for `/catalog/`
  only.
- A `405` to `PURGE` proves nothing as long as `Server: ShopApp` is in the answer: the application refuses
  it, your VCL has not handled the method.
""",
        """
**Indice 3.** Sur `proxy`, tout le contenu de `/etc/varnish/default.vcl` :

```
{vcl}```

puis `systemctl restart varnish`, et une fois les sondes passées :

```
sleep 5; varnishadm backend.list
for i in 1 2; do curl -s -i -H 'Host: www.shop.tp' -b tracking=1 http://localhost:6081/catalog/shoes; done
curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes
```
""": """
**Hint 3.** On `proxy`, the whole content of `/etc/varnish/default.vcl`:

```
{vcl}```

then `systemctl restart varnish`, and once the probes have passed:

```
sleep 5; varnishadm backend.list
for i in 1 2; do curl -s -i -H 'Host: www.shop.tp' -b tracking=1 http://localhost:6081/catalog/shoes; done
curl -X PURGE -H 'Host: www.shop.tp' http://localhost:6081/catalog/shoes
```
""",
        "Varnish, sur le port 6081 de proxy, renvoie les pages de la boutique": "Varnish, on port 6081 of proxy, returns the pages of the shop",
        "web1 et web2 en tourniquet, surveillés par une sonde": "web1 and web2 in round robin, watched by a probe",
        "les pages /catalog/ sont mises en cache malgré les cookies, sans Set-Cookie": "the /catalog/ pages are cached despite the cookies, without Set-Cookie",
        "l'en-tête X-Cache vaut MISS puis HIT": "the X-Cache header is MISS then HIT",
        "une page privée (/cart) n'est jamais servie depuis le cache": "a private page (/cart) is never served from the cache",
        "PURGE retire une page du cache, depuis proxy seulement": "PURGE removes a page from the cache, from proxy only",
        "Partie 8 — HAProxy : répartition de charge et tests de vie": "Part 8 — HAProxy: load balancing and health checks",
        "Un répartiteur de charge sur lb1": "A load balancer on lb1",
        """
L'application est aussi publiée sous le nom **`app.shop.tp`** par une paire de répartiteurs, `lb1` et
`lb2`. Commencez par **`lb1`** (sections @@ref:haproxy@@, @@ref:haproxy-lb@@ et
@@ref:haproxy-stats@@) ; tant que l'adresse virtuelle de la partie 10 n'existe pas, testez avec
`curl -H 'Host: app.shop.tp' http://lb1/`. Gardez les sections `global` et `defaults` de
`/etc/haproxy/haproxy.cfg` et ajoutez les vôtres :

1. un `frontend` écoute sur le port **80** ; un `backend` répartit en **tourniquet** entre **`web1`,
   `web2`, `web3` et `web4`** (port 8080) ; HAProxy ajoute `X-Forwarded-For` ;
2. `for i in $(seq 8); do curl -s -H 'Host: app.shop.tp' http://lb1/ | grep SERVER; done` : `web4`, en
   panne, reçoit des clients. Activez un **test de vie HTTP** sur la page **`/health`** de chaque
   serveur, réussi si elle répond `200`, de sorte qu'un serveur en panne soit retiré **en moins de
   5 s** : `web4` doit rester déclaré, et ne plus rien recevoir ;
3. publiez la **page de statistiques** sur le port **8404**, adresse `/stats`, protégée par le compte
   de la première question : ouvrez-la dans Firefox depuis `client` (`http://lb1:8404/stats`) ;
4. observez un serveur tomber puis revenir : `curl 'http://web2:8080/_admin/health?state=down'`
   depuis `lb1`, la page de statistiques, puis `state=up` ; les tests de vie reçus se lisent dans
   `curl http://web2:8080/_log` ;
5. sortez `web3` du service **sans recharger HAProxy**, puis remettez-le :
   `echo "set server <backend>/web3 state drain" | socat stdio /run/haproxy/admin.sock`
   (puis `state ready`) ; `hatop -s /run/haproxy/admin.sock` montre la même chose en continu.
""": """
The application is also published under the name **`app.shop.tp`** by a pair of load balancers, `lb1` and
`lb2`. Start with **`lb1`** (sections @@ref:haproxy@@, @@ref:haproxy-lb@@ and
@@ref:haproxy-stats@@); as long as the virtual address of part 10 does not exist, test with
`curl -H 'Host: app.shop.tp' http://lb1/`. Keep the `global` and `defaults` sections of
`/etc/haproxy/haproxy.cfg` and add your own:

1. a `frontend` listens on port **80**; a `backend` balances in **round robin** between **`web1`,
   `web2`, `web3` and `web4`** (port 8080); HAProxy adds `X-Forwarded-For`;
2. `for i in $(seq 8); do curl -s -H 'Host: app.shop.tp' http://lb1/ | grep SERVER; done`: `web4`, although
   sick, receives clients. Enable an **HTTP health check** on the **`/health`** page of each
   server, successful if it answers `200`, so that a sick server is removed **in less than
   5 s**: `web4` must remain declared, and no longer receive anything;
3. publish the **statistics page** on port **8404**, path `/stats`, protected by the account
   of the first question: open it in Firefox from `client` (`http://lb1:8404/stats`);
4. watch a server go down then come back: `curl 'http://web2:8080/_admin/health?state=down'`
   from `lb1`, the statistics page, then `state=up`; the health checks received can be read in
   `curl http://web2:8080/_log`;
5. take `web3` out of service **without reloading HAProxy**, then put it back:
   `echo "set server <backend>/web3 state drain" | socat stdio /run/haproxy/admin.sock`
   (then `state ready`); `hatop -s /run/haproxy/admin.sock` shows the same thing continuously.
""",
        """
**Indice 1.** La section @@ref:haproxy@@ donne un `frontend`, un `backend` avec son test de vie et la section de la page
de statistiques ; ce que mesure un test de vie est expliqué dans la section @@ref:lb@@.
""": """
**Hint 1.** Section @@ref:haproxy@@ gives a `frontend`, a `backend` with its health check and the section of the
statistics page; what a health check measures is explained in section @@ref:lb@@.
""",
        """
**Indice 2.**

- L'état des serveurs sans navigateur, cinq secondes après chaque `systemctl restart haproxy` :
  `echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37`.
- `no check` : le mot `check` manque sur les serveurs (ou sur `default-server`), les autres lignes du test
  ne servent alors à rien.
- `web4` reste `UP` avec `check` seul, et aussi avec `option httpchk` seul : son port et sa page d'accueil
  répondent. Il faut nommer la page de santé.
- Ne retirez pas `web4` de la liste : HAProxy doit le déclarer `DOWN` lui-même (`L7STS`).
- `haproxy -c -f …` n'affiche rien quand le fichier est bon.
""": """
**Hint 2.**

- The state of the servers without a browser, five seconds after each `systemctl restart haproxy`:
  `echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37`.
- `no check`: the word `check` is missing on the servers (or on `default-server`), the other lines of the
  check are then of no use.
- `web4` stays `UP` with `check` alone, and also with `option httpchk` alone: its port and its home page
  answer. The health page must be named.
- Do not remove `web4` from the list: HAProxy must declare it `DOWN` itself (`L7STS`).
- `haproxy -c -f …` prints nothing when the file is right.
""",
        """
**Indice 3.** Sur `lb1`, à la fin de `/etc/haproxy/haproxy.cfg`, après la section `defaults` :

```
{sections}```

puis :

```
haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy
sleep 5; echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37
```
""": """
**Hint 3.** On `lb1`, at the end of `/etc/haproxy/haproxy.cfg`, after the `defaults` section:

```
{sections}```

then:

```
haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy
sleep 5; echo "show stat" | socat stdio /run/haproxy/admin.sock | cut -d, -f1,2,18,37
```
""",
        "HAProxy, sur le port 80 de lb1, renvoie les pages de la boutique": "HAProxy, on port 80 of lb1, returns the pages of the shop",
        "les serveurs se partagent les requêtes en tourniquet": "the servers share the requests in round robin",
        "test de vie HTTP sur /health : web4, en panne, reste déclaré et ne reçoit plus rien": "HTTP health check on /health: web4, which is sick, remains declared and no longer receives anything",
        "HAProxy transmet l'adresse du client dans X-Forwarded-For": "HAProxy passes on the client's address in X-Forwarded-For",
        "la page de statistiques, port 8404, protégée par le compte donné": "the statistics page, port 8404, protected by the given account",
        "Partie 9 — HAProxy : persistance, aiguillage, mode TCP, TLS": "Part 9 — HAProxy: persistence, routing, TCP mode, TLS",
        "Sessions, API, service TCP et HTTPS": "Sessions, API, TCP service and HTTPS",
        """
Toujours sur `lb1` (sections @@ref:sticky@@, @@ref:haproxy-l7@@ et @@ref:haproxy-tcp@@) :

1. **le problème** : depuis `client`,
   `curl -s -c /tmp/jar -H 'Host: app.shop.tp' 'http://lb1/login?user=moi'` ouvre une session, puis
   répétez `curl -s -b /tmp/jar -o /dev/null -w '%{http_code}\\n' -H 'Host: app.shop.tp' http://lb1/account` :
   deux fois sur trois, `401`. La session est dans la mémoire du serveur qui a traité `/login` ;
2. **persistance par cookie** : HAProxy pose un cookie nommé **`SRV`** dont la valeur est le **nom du
   serveur** (`web1`, `web2`...) et renvoie au même serveur les requêtes qui le portent. Refaites
   l'essai : `/account` répond toujours `200` ;
3. **aiguillage** : les requêtes dont le chemin commence par **`/api/`** vont à un second `backend`,
   l'API (port **8081** de `web2` et `web3`, avec test de vie) ;
4. **mode TCP** : les serveurs `web1`, `web2` et `web3` offrent aussi un service qui n'est pas du HTTP,
   sur le port **2000** (`nc web1 2000` depuis `lb1`). Publiez-le sur le port 2000 de `lb1` en
   **`mode tcp`**, réparti par **hachage de l'adresse source** : un client retrouve toujours le même
   serveur (`nc lb1 2000` depuis `client`) ;
5. **HTTPS** : le `frontend` écoute aussi sur le port **443** avec le certificat fourni (HAProxy veut
   certificat et clé dans un seul fichier, à construire dans `/etc/haproxy/certs/`), et indique au
   serveur d'application le protocole du client dans `X-Forwarded-Proto` (`https` ou `http`).
""": """
Still on `lb1` (sections @@ref:sticky@@, @@ref:haproxy-l7@@ and @@ref:haproxy-tcp@@):

1. **the problem**: from `client`,
   `curl -s -c /tmp/jar -H 'Host: app.shop.tp' 'http://lb1/login?user=me'` opens a session, then
   repeat `curl -s -b /tmp/jar -o /dev/null -w '%{http_code}\\n' -H 'Host: app.shop.tp' http://lb1/account`:
   two times out of three, `401`. The session is in the memory of the server that handled `/login`;
2. **cookie persistence**: HAProxy sets a cookie named **`SRV`** whose value is the **name of the
   server** (`web1`, `web2`...) and sends the requests carrying it back to the same server. Try
   again: `/account` always answers `200`;
3. **routing**: the requests whose path starts with **`/api/`** go to a second `backend`,
   the API (port **8081** of `web2` and `web3`, with a health check);
4. **TCP mode**: the servers `web1`, `web2` and `web3` also offer a service that is not HTTP,
   on port **2000** (`nc web1 2000` from `lb1`). Publish it on port 2000 of `lb1` in
   **`mode tcp`**, balanced by **source address hashing**: a client always gets the same
   server again (`nc lb1 2000` from `client`);
5. **HTTPS**: the `frontend` also listens on port **443** with the provided certificate (HAProxy wants
   certificate and key in a single file, to be built in `/etc/haproxy/certs/`), and tells the
   application server the client's protocol in `X-Forwarded-Proto` (`https` or `http`).
""",
        """
**Indice 1.** Les lignes du cookie, de l'ACL, du mode TCP et du HTTPS sont dans la section @@ref:haproxy@@
(« Persistance et aiguillage », puis « Mode TCP et TLS ») ; les algorithmes de répartition, dans le tableau
de la section @@ref:lb@@.
""": """
**Hint 1.** The lines of the cookie, of the ACL, of the TCP mode and of HTTPS are in section @@ref:haproxy@@
("Persistence and routing", then "TCP mode and TLS"); the balancing algorithms, in the table of section
@@ref:lb@@.
""",
        """
**Indice 2.**

- Le cookie demande **deux** choses : la ligne `cookie SRV …` du `backend`, et une valeur `cookie web1` sur
  chaque ligne `server`. Sans la seconde, HAProxy envoie un cookie vide, et `/account` répond encore `401`.
- `No Private Key found` : le fichier donné à `crt` ne contient que le certificat ; mettez certificat et clé
  dans un même fichier. `unable to stat SSL certificate` : ce fichier n'est pas à l'endroit écrit.
- `'option httplog' not usable with proxy …` : simple avertissement, hérité de `defaults` ; `option tcplog`
  dans la section TCP le fait disparaître.
- `X-Forwarded-Proto` doit valoir `http` sur le port 80 aussi : deux lignes, avec des conditions contraires.
""": """
**Hint 2.**

- The cookie takes **two** things: the line `cookie SRV …` of the `backend`, and a value `cookie web1` on
  each `server` line. Without the second one, HAProxy sends an empty cookie, and `/account` still answers
  `401`.
- `No Private Key found`: the file given to `crt` holds the certificate only; put the certificate and the key
  in one file. `unable to stat SSL certificate`: this file is not where the line says.
- `'option httplog' not usable with proxy …`: only a warning, inherited from `defaults`; `option tcplog` in
  the TCP section makes it go away.
- `X-Forwarded-Proto` must be `http` on port 80 too: two lines, with opposite conditions.
""",
        """
**Indice 3.** Sur `lb1` :

```
mkdir -p /etc/haproxy/certs
cat {cert} {key} > /etc/haproxy/certs/shop.pem
chmod 600 /etc/haproxy/certs/shop.pem
```

Dans `/etc/haproxy/haproxy.cfg`, ce qui suit la section `defaults` devient :

```
{sections}```

puis `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.
""": """
**Hint 3.** On `lb1`:

```
mkdir -p /etc/haproxy/certs
cat {cert} {key} > /etc/haproxy/certs/shop.pem
chmod 600 /etc/haproxy/certs/shop.pem
```

In `/etc/haproxy/haproxy.cfg`, what follows the `defaults` section becomes:

```
{sections}```

then `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl restart haproxy`.
""",
        "persistance par le cookie SRV : la session ouverte par /login reste utilisable": "persistence through the SRV cookie: the session opened by /login remains usable",
        "les chemins /api/ sont envoyés au backend de l'API": "the /api/ paths are sent to the backend of the API",
        "le service du port 2000 en mode TCP, réparti par hachage de l'adresse source": "the service of port 2000 in TCP mode, balanced by source address hashing",
        "HAProxy termine TLS sur le port 443 et l'indique au serveur d'application": "HAProxy terminates TLS on port 443 and tells the application server so",
        "Partie 10 — Haute disponibilité : keepalived": "Part 10 — High availability: keepalived",
        "Une adresse virtuelle pour deux répartiteurs": "A virtual address for two load balancers",
        """
`lb1` est maintenant le point de défaillance unique (section @@ref:vrrp@@). L'adresse virtuelle, le
numéro de routeur virtuel et le mot de passe sont dans la première question ; `app.shop.tp` désigne
déjà l'adresse virtuelle dans `/etc/hosts`.

1. **`lb2`** devient le jumeau de `lb1` : même `haproxy.cfg` (copiez-le par `/shared`), même fichier
   de certificat ; vérifiez avec `curl -H 'Host: app.shop.tp' http://lb2/` ;
2. sur `lb1` et `lb2`, écrivez `/etc/keepalived/keepalived.conf` : une instance VRRP sur l'interface de
   `wan` (`eth0`) porte l'**adresse virtuelle** ; **`lb1` est le maître** (priorité la plus haute),
   `lb2` le secours ; annonces chaque seconde, authentification par le mot de passe donné ;
3. démarrez keepalived sur les deux machines : `ip addr show eth0` (qui porte l'adresse ?),
   `tcpdump -n -i eth0 vrrp` (qui annonce ?), `journalctl -u keepalived` ; depuis `client`,
   `curl http://app.shop.tp/` ;
4. arrêtez HAProxy sur `lb1` (`systemctl stop haproxy`) : l'adresse reste sur `lb1`, le service est
   coupé. Faites **surveiller HAProxy** par keepalived (`vrrp_script` et `track_script`) sur les deux
   machines : l'adresse doit passer sur `lb2` en quelques secondes, puis revenir quand HAProxy est
   relancé sur `lb1`. Pendant l'essai, laissez tourner sur `client` :
   `while sleep 1; do curl -s -m 1 http://app.shop.tp/ | grep SERVER || echo PANNE; done` ;
5. recommencez en arrêtant keepalived sur `lb1`, puis remettez tout en service.
""": """
`lb1` is now the single point of failure (section @@ref:vrrp@@). The virtual address, the
virtual router number and the password are in the first question; `app.shop.tp` already
points to the virtual address in `/etc/hosts`.

1. **`lb2`** becomes the twin of `lb1`: the same `haproxy.cfg` (copy it through `/shared`), the same
   certificate file; check with `curl -H 'Host: app.shop.tp' http://lb2/`;
2. on `lb1` and `lb2`, write `/etc/keepalived/keepalived.conf`: a VRRP instance on the interface of
   `wan` (`eth0`) holds the **virtual address**; **`lb1` is the master** (highest priority),
   `lb2` the backup; advertisements every second, authentication with the given password;
3. start keepalived on both machines: `ip addr show eth0` (who holds the address?),
   `tcpdump -n -i eth0 vrrp` (who advertises?), `journalctl -u keepalived`; from `client`,
   `curl http://app.shop.tp/`;
4. stop HAProxy on `lb1` (`systemctl stop haproxy`): the address stays on `lb1`, the service is
   down. Have keepalived **track HAProxy** (`vrrp_script` and `track_script`) on both
   machines: the address must move to `lb2` within a few seconds, then come back when HAProxy is
   restarted on `lb1`. During the test, leave this running on `client`:
   `while sleep 1; do curl -s -m 1 http://app.shop.tp/ | grep SERVER || echo DOWN; done`;
5. do it again by stopping keepalived on `lb1`, then put everything back in service.
""",
        """
**Indice 1.** Un `keepalived.conf` complet est dans la section @@ref:vrrp@@, avec les commandes de vérification ;
l'adresse, le numéro et le mot de passe sont dans la question « Organisation du TP ».
""": """
**Hint 1.** A complete `keepalived.conf` is in section @@ref:vrrp@@, with the commands to check it; the address, the
number and the password are in the question about the organisation of the lab.
""",
        """
**Indice 2.**

- L'adresse arrive trois ou quatre secondes après le démarrage : `Entering MASTER STATE` dans
  `journalctl -u keepalived`, puis `ip addr show eth0`.
- L'adresse sur les **deux** machines et `received an invalid passwd from …` : les mots de passe diffèrent.
- `script chk_… is not used` : le `vrrp_script` est défini, mais l'instance ne le cite pas dans
  `track_script`. L'adresse reste alors sur `lb1` quand HAProxy est arrêté.
- `Script user 'keepalived_script' does not exist` et `SECURITY VIOLATION` sont des avertissements : le
  script tourne quand même ; `script_user root` dans `global_defs` le dit explicitement.
- Relancez HAProxy sur `lb1` après vos essais : l'évaluation y attend l'adresse.
""": """
**Hint 2.**

- The address arrives three or four seconds after the start: `Entering MASTER STATE` in
  `journalctl -u keepalived`, then `ip addr show eth0`.
- The address on **both** machines and `received an invalid passwd from …`: the passwords are different.
- `script chk_… is not used`: the `vrrp_script` is defined, but the instance does not name it in
  `track_script`. The address then stays on `lb1` when HAProxy is stopped.
- `Script user 'keepalived_script' does not exist` and `SECURITY VIOLATION` are warnings: the script runs all
  the same; `script_user root` in `global_defs` says so explicitly.
- Start HAProxy again on `lb1` after your trials: the evaluation expects the address there.
""",
        """
**Indice 3.** Sur `lb1`, dans `/etc/keepalived/keepalived.conf` :

```
{lb1}```

puis (`certs` n'existe qu'après la partie 9) :

```
cp -r /etc/haproxy/haproxy.cfg /etc/keepalived/keepalived.conf /etc/haproxy/certs /shared/
systemctl restart keepalived
```

Sur `lb2` :

```
cp -r /shared/haproxy.cfg /shared/certs /etc/haproxy/
cp /shared/keepalived.conf /etc/keepalived/
rm -r /shared/certs
cd /etc/keepalived
sed -i 's/router_id lb1/router_id lb2/; s/MASTER/BACKUP/; s/priority 150/priority 100/' keepalived.conf
systemctl restart haproxy keepalived
```
""": """
**Hint 3.** On `lb1`, in `/etc/keepalived/keepalived.conf`:

```
{lb1}```

then (`certs` exists only after part 9):

```
cp -r /etc/haproxy/haproxy.cfg /etc/keepalived/keepalived.conf /etc/haproxy/certs /shared/
systemctl restart keepalived
```

On `lb2`:

```
cp -r /shared/haproxy.cfg /shared/certs /etc/haproxy/
cp /shared/keepalived.conf /etc/keepalived/
rm -r /shared/certs
cd /etc/keepalived
sed -i 's/router_id lb1/router_id lb2/; s/MASTER/BACKUP/; s/priority 150/priority 100/' keepalived.conf
systemctl restart haproxy keepalived
```
""",
        "lb2 répartit la boutique comme lb1": "lb2 balances the shop like lb1",
        "l'adresse virtuelle est portée par une seule machine : lb1 tant que son HAProxy fonctionne, lb2 sinon": "the virtual address is held by a single machine: lb1 as long as its HAProxy works, lb2 otherwise",
        "app.shop.tp, sur l'adresse virtuelle, renvoie les pages de la boutique": "app.shop.tp, on the virtual address, returns the pages of the shop",
        "la machine qui porte l'adresse envoie les annonces VRRP du routeur virtuel demandé": "the machine holding the address sends the VRRP advertisements of the requested virtual router",
        "keepalived surveille HAProxy sur lb1 et sur lb2": "keepalived tracks HAProxy on lb1 and on lb2",
        "Bonus — Apache, Caddy, nginx devant Varnish": "Bonus — Apache, Caddy, nginx in front of Varnish",
        "D'autres reverse proxys": "Other reverse proxies",
        """
Trois exercices facultatifs sur `proxy` (section @@ref:others@@), sans rien retirer de ce qui précède :

1. **Apache** (`mod_proxy_balancer`) écoute sur le port **8088** et répartit la boutique entre `web1`
   et `web2` (port 8080), en transmettant l'en-tête `Host` du client. Le port 80 est pris par nginx :
   voyez `/etc/apache2/ports.conf` ;
2. **Caddy** fait la même chose sur le port **8089** (`/etc/caddy/Caddyfile`, quelques lignes) ;
3. **nginx devant Varnish** : sur `www.shop.tp`, les pages `/catalog/` passent par le cache Varnish du
   port 6081 (HTTPS chez nginx, cache chez Varnish, application derrière).

Testez depuis `client` : `curl -H 'Host: www.shop.tp' http://proxy:8088/`.
""": """
Three optional exercises on `proxy` (section @@ref:others@@), without removing anything of what precedes:

1. **Apache** (`mod_proxy_balancer`) listens on port **8088** and balances the shop between `web1`
   and `web2` (port 8080), passing on the client's `Host` header. Port 80 is taken by nginx:
   see `/etc/apache2/ports.conf`;
2. **Caddy** does the same on port **8089** (`/etc/caddy/Caddyfile`, a few lines);
3. **nginx in front of Varnish**: on `www.shop.tp`, the `/catalog/` pages go through the Varnish cache of
   port 6081 (HTTPS at nginx, cache at Varnish, application behind).

Test from `client`: `curl -H 'Host: www.shop.tp' http://proxy:8088/`.
""",
        """
**Indice 1.** Les configurations d'Apache et de Caddy, à adapter, et la liste des modules sont dans la section
@@ref:others@@ ; le troisième exercice n'est qu'un `location` de plus (section @@ref:nginx@@), devant le
Varnish de la partie 7.
""": """
**Hint 1.** The configurations of Apache and of Caddy, to adapt, and the list of the modules are in section
@@ref:others@@; the third exercise is only one more `location` (section @@ref:nginx@@), in front of the
Varnish of part 7.
""",
        """
**Indice 2.**

- `Invalid command 'ProxyPreserveHost'` : le module `proxy` n'est pas activé (`a2enmod`).
- `could not bind to address 0.0.0.0:80` : Apache veut encore le port de nginx, la ligne est dans
  `ports.conf`.
- `systemctl restart apache2` qui reste bloqué une minute et demie : `/var/log/apache2/error.log` contient
  `Cannot find LB Method: byrequests`, il manque un module.
- Le `location /catalog/` va dans le `server` **du port 443** ; `X-Cache` doit passer de `MISS` à `HIT` sur
  `https://www.shop.tp/catalog/shoes`.
""": """
**Hint 2.**

- `Invalid command 'ProxyPreserveHost'`: the module `proxy` is not enabled (`a2enmod`).
- `could not bind to address 0.0.0.0:80`: Apache still wants the port of nginx, the line is in `ports.conf`.
- `systemctl restart apache2` that stays blocked for a minute and a half: `/var/log/apache2/error.log` holds
  `Cannot find LB Method: byrequests`, a module is missing.
- The `location /catalog/` goes in the `server` **of port 443**; `X-Cache` must go from `MISS` to `HIT` on
  `https://www.shop.tp/catalog/shoes`.
""",
        """
**Indice 3.** Sur `proxy`, dans `/etc/apache2/sites-available/shop-balancer.conf` :

```
{apache}```

puis :

```
a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests
sed -i 's/^Listen 80$/Listen 8088/' /etc/apache2/ports.conf
a2dissite 000-default
a2ensite shop-balancer
systemctl restart apache2
```

Tout le contenu de `/etc/caddy/Caddyfile`, puis `systemctl restart caddy` :

```
{caddy}```

Dans `/etc/nginx/sites-available/shop`, sous la ligne `include` du `server` de `www.shop.tp`, puis
`nginx -t && systemctl reload nginx` :

```
    location /catalog/ {{
        proxy_pass http://127.0.0.1:6081;
    }}
```
""": """
**Hint 3.** On `proxy`, in `/etc/apache2/sites-available/shop-balancer.conf`:

```
{apache}```

then:

```
a2enmod proxy proxy_http proxy_balancer lbmethod_byrequests
sed -i 's/^Listen 80$/Listen 8088/' /etc/apache2/ports.conf
a2dissite 000-default
a2ensite shop-balancer
systemctl restart apache2
```

The whole content of `/etc/caddy/Caddyfile`, then `systemctl restart caddy`:

```
{caddy}```

In `/etc/nginx/sites-available/shop`, under the `include` line of the `server` of `www.shop.tp`, then
`nginx -t && systemctl reload nginx`:

```
    location /catalog/ {{
        proxy_pass http://127.0.0.1:6081;
    }}
```
""",
        "Apache, port 8088 : répartition entre web1 et web2, Host et X-Forwarded-For": "Apache, port 8088: balancing between web1 and web2, Host and X-Forwarded-For",
        "Caddy, port 8089 : répartition entre web1 et web2, X-Forwarded-For": "Caddy, port 8089: balancing between web1 and web2, X-Forwarded-For",
        "https://www.shop.tp/catalog/ passe par le cache Varnish": "https://www.shop.tp/catalog/ goes through the Varnish cache",
    },
}
