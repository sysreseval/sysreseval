"""Web hosting basics: Apache, nginx, PHP-FPM and WordPress on MariaDB.

The students are the new administrator of WebNest, a small hosting company (domain ``webnest.test``).
One network ``lan``:

- ``client``: their workstation (base13, bridged + X11: curl, firefox), every site name in /etc/hosts;
- ``apache``: Apache 2.4 (parts 1-4, bonus HTTPS);
- ``nginx``: nginx 1.30 from nginx.org (parts 5-6), also the application server allowed by the database;
- ``db``: MariaDB 11.8, installed and left running "carelessly" by a previous administrator (part 7);
- ``cms``: WordPress 6.8 (Debian package) on a local MariaDB, any web server (part 8, bonus hardening);
- ``probe`` (hidden): the grader's HTTP and SQL client.

The four servers are privileged ``/sbin/init`` machines of the image ``sysreseval/web13`` (init13 + PHP-FPM
8.4, MariaDB, WordPress; Apache with mod_php and nginx come from base13); nothing starts by itself.  Eight
customer sites are drawn per instance from a pool of short names (``www.<name>.test``); their files are
already in ``/var/www/<name>/``, each page carrying a token of the instance.

Parts (100 + 8 bonus), each on its own site or machine so that it is graded independently:
1 Apache service and global settings (8) · 2 name-based virtual hosts (12) · 3 directories, Basic
authentication, .htaccess (12) · 4 PHP through PHP-FPM on Apache (12) · 5 nginx server blocks (12) ·
6 nginx + a PHP-FPM pool of its own (14) · 7 MariaDB server (14) · 8 WordPress on MariaDB (16) ·
bonus HTTPS + HSTS + HTTP/2 on Apache (4) · bonus WordPress hardening (4).

The evaluation sends HTTP requests from ``probe`` (``--connect-to``: any name to any server), runs
``systemctl``, ``apache2ctl -S/-M``, ``nginx -T`` and SQL queries (root through the unix socket) on the
servers, logs in to WordPress, and drops ``wp-content/uploads/sre-probe.php`` on cms for the bonus
(removed at the next step).  Helpers: ``lib/web_hosting.py``, ``lib/http_proxy.py``.

Written in English first (`default_language = "en"`); the French is in `_TRANSLATIONS['fr']`, keyed by the
English texts (the texts written on the machines stay English).
"""
import random
import secrets
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from http_proxy import http_request, parse_nginx_upstreams
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from quic import nginx_directive_values
from ssh import parse_ss_listeners, ssh_listener_cmd
from tls import generate_ca_pem, generate_server_cert_pem
from utils import random_password
from web_hosting import (
    APACHE_CONFIGTEST_CMD,
    APACHE_MODULES_CMD,
    APACHE_SITES_CMD,
    configtest_ok,
    directive_paths_cmd,
    file_mode_cmd,
    find_vhost,
    ini_bytes,
    log_tail_cmd,
    nonce_logged,
    nonce_request_cmd,
    parse_apache_modules,
    parse_apache_vhosts,
    parse_directive_paths,
    parse_enabled_sites,
    parse_file_mode,
    parse_nonce,
    parse_privileges,
    parse_sections,
    parse_sql,
    parse_wp_login,
    path_set,
    php_probe_page,
    privileges_sql,
    sections_sql,
    servername_warning,
    sha256_hex,
    sql_cmd,
    sql_str,
    unit_state,
    units_cmd,
    upload_probe_cmd,
    upload_probe_remove_cmd,
    upload_probe_value,
    wp_login_cmd,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Web hosting: Apache, nginx, PHP-FPM and WordPress on MariaDB",
           fr="Hébergement web : Apache, nginx, PHP-FPM et WordPress sur MariaDB")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

COMPANY = "WebNest"
DOMAIN = "webnest.test"
IMAGE = sre_docker_image("web13")
# The servers: Apache / nginx / PHP-FPM / MariaDB under a genuine systemd (weights measured on s12).
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
INIT_MACHINES = ("apache", "nginx", "db", "cms")
WEB_WEIGHT = 15
DB_WEIGHT = 40
CMS_WEIGHT = 60

# short names of the customer sites (www.<name>.test); one of the nginx ones becomes a system user,
# so none is the name of an account of the image
SITE_POOL = ("bakery", "florist", "garage", "bookshop", "dentist", "plumber", "cafe", "gym", "vet", "tailor",
             "optician", "pharmacy", "brewery", "cinema", "bistro", "hotel", "camping", "winery", "jeweller",
             "barber", "cobbler", "toyshop", "farm", "pottery")
SITE_ROLES = ("a1", "a2", "a3", "a4", "n1", "n2", "n3", "blog")

FPM_UNIT = "php8.4-fpm"
FPM_CONF = "/etc/php/8.4/fpm"
DEFAULT_ROOT = "/srv/www/default"
SSL_DIR = "/etc/ssl/webnest"
CA_FILE = f"{SSL_DIR}/ca.crt"
BLOG_ROOT = "/var/www/blog"
UPLOADS = f"{BLOG_ROOT}/wp-content/uploads"
UPLOAD_PROBE = "sre-probe.php"
WP_DB = "wordpress"
WP_USER = "wpuser"
SHOP_DB = "shop"
SHOP_USER = "shop"
SHOP_PRIVILEGES = {"SELECT", "INSERT", "UPDATE", "DELETE"}
EDITOR = "editor"
FILES_ITEM = "menu.pdf"
P1_CHOICES = ("200", "301", "403", "404", "500")
P6_CHOICES = ("200", "403", "404", "502", "504")
PRODUCTS = (("Sourdough loaf", "4.20"), ("Tea towel", "6.50"), ("Espresso cup", "8.90"), ("Honey jar", "7.30"),
            ("Linen apron", "24.00"), ("Olive oil", "12.40"), ("Notebook", "3.80"), ("Candle", "9.90"),
            ("Ceramic bowl", "15.00"), ("Wool scarf", "29.00"), ("Jam trio", "11.50"), ("Coffee beans", "10.20"),
            ("Herb pot", "5.60"), ("Postcard set", "4.00"), ("Tote bag", "8.00"), ("Chocolate bar", "2.90"))


def _token(n: int = 10) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    sites: Dict[str, str] = field(default_factory=dict)      # role (a1..a4, n1..n3, blog) -> short name
    tokens: Dict[str, str] = field(default_factory=dict)     # page tokens
    salts: Dict[str, str] = field(default_factory=dict)      # PHP pages: a4, n3, shell, upload
    editor_password: str = ""
    shop_password: str = ""
    shop_token_id: int = 0
    products: List[list] = field(default_factory=list)       # [id, name, price] of the dump
    wp_password: str = ""
    wp_admin: str = ""
    wp_admin_password: str = ""
    wp_title: str = ""
    post_title: str = ""
    post_slug: str = ""
    wp_keys: List[str] = field(default_factory=list)         # the eight keys and salts of wp-config.php
    ca_cert: str = ""
    ca_key: str = ""
    site_cert: str = ""
    site_key: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        names = random.sample(SITE_POOL, len(SITE_ROLES))
        data.sites = dict(zip(SITE_ROLES, names))
        data.tokens = {key: _token() for key in (
            "default", "missing", "unknown", "a1", "a2", "a3", "private", "notfound", "prices", "customer",
            "n1", "n1_about", "n2", "git", "post")}
        data.salts = {key: _token(16) for key in ("a4", "n3", "shell", "upload")}
        data.editor_password = random_password(10)
        data.shop_password = random_password(12)
        rows = random.sample(PRODUCTS, random.randint(10, 14))
        data.products = [[i + 1, name, price] for i, (name, price) in enumerate(rows)]
        data.shop_token_id = len(data.products) + 1
        data.products.append([data.shop_token_id, f"Gift card {data.tokens['customer']}", "25.00"])
        blog = data.sites["blog"]
        data.wp_password = random_password(12)
        data.wp_admin = f"{blog}-admin"
        data.wp_admin_password = random_password(12)
        data.wp_title = f"The {blog} journal {_token(5)}"
        post = _token(5)
        data.post_title = f"Opening hours {post}"
        data.post_slug = f"opening-hours-{post}"
        data.wp_keys = [secrets.token_hex(24) for _ in range(8)]
        data.ca_cert, data.ca_key = generate_ca_pem(f"{COMPANY} CA")
        data.site_cert, data.site_key = generate_server_cert_pem(
            data.ca_cert, data.ca_key, f"www.{data.sites['a1']}.test")
        data.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        (data.ips.client, data.ips.apache, data.ips.nginx, data.ips.db, data.ips.cms,
         data.ips.probe) = random_ipv4s(data.nets.lan, 6)
        return data

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def site(self, role: str) -> str:
        return self.sites[role]

    def www(self, role: str) -> str:
        return f"www.{self.sites[role]}.test"

    def blog_host(self) -> str:
        return f"blog.{self.sites['blog']}.test"

    def token_product(self) -> str:
        return f"Gift card {self.tokens['customer']}"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _page(heading: str, text: str, token: str) -> str:
    return (f"<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>{heading}</title></head>\n"
            f"<body>\n<h1>{heading}</h1>\n<p>{text}</p>\n<p class=\"ref\">ref {token}</p>\n</body>\n</html>\n")


class NetScheme(NetScheme0):
    _machine_specs = {
        "client": {"bridged": True, "x11_host": True, "color": "lightgreen"},
        "apache": {**INIT, "weight": WEB_WEIGHT, "color": "lightyellow"},
        "nginx": {**INIT, "weight": WEB_WEIGHT, "color": "lightyellow"},
        "db": {**INIT, "weight": DB_WEIGHT, "color": "lightpink"},
        "cms": {**INIT, "weight": CMS_WEIGHT, "color": "lightblue"},
        # Hidden helper of the auto-grader: curl and the MariaDB client (web13 without systemd).
        "probe": {"image": IMAGE, "hidden": True, "allow_connection": False, "weight": 1},
    }
    _network_specs = {"lan": {"color": "lightblue"}}
    _topology = {"lan": {"client": 0, "apache": 0, "nginx": 0, "db": 0, "cms": 0, "probe": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in self._topology["lan"]}
        self._pending: Dict[str, List[str]] = {}
        self.informations = self.course()

    # -- the course -----------------------------------------------------------

    def course(self):
        return (
            no_tr("## ")
            + title
            + no_tr("\n\n")
            + tr("""**Contents**
""")
            + info_toc()
            + info_subtitle(tr("Web hosting in a nutshell"), tag="intro")
            + tr("""
A **hosting company** runs the web sites of its customers on shared servers. One server holds dozens of
sites: the web server tells them apart by the **name** the browser asks for, and each site gets its own
directory, its own logs and, when it runs code, its own processes and database account.

The classic stack is **LAMP** (Linux, Apache, MariaDB/MySQL, PHP) or **LEMP** (the same with nginx,
pronounced *engine-x*). The path of a request:

1. the browser resolves the name (`www.example.test`) into an address (DNS, or `/etc/hosts` in this lab);
2. it opens a TCP connection to port 80 (HTTP) or 443 (HTTPS) and sends the request with a `Host` header;
3. the web server picks the **virtual host** whose name matches `Host`, then maps the URL to a file of its
   document root;
4. a static file (HTML, CSS, image) is sent as is; a script (`.php`) is handed to the PHP engine, which may
   query a database and builds the page;
5. the answer goes back with a **status code** and headers; the request is written to the access log.

The administrator's job: install and start the services (and make them start at boot), write one
configuration per site, keep the sites isolated from one another, hide what an attacker could use, and
read the logs when something fails.
""")
            + info_subtitle(tr("HTTP for hosters"), tag="http")
            + tr("""
An HTTP/1.1 request is a few lines of text:

```
GET /about.html HTTP/1.1
Host: www.example.test
User-Agent: curl/8.14.1
```

The `Host` header is what makes **name-based** hosting possible: one address, many sites. The status codes
met in this lab:

| code | meaning | typical cause |
|---|---|---|
| 200 | OK | |
| 301 / 302 | moved permanently / temporarily (`Location:` gives the new URL) | `www` redirect, old page |
| 401 | authentication required (`WWW-Authenticate:`) | Basic authentication |
| 403 | forbidden | directory not allowed, listing disabled, `deny` rule |
| 404 | not found | wrong document root, missing file |
| 444 | (nginx only) connection closed without an answer | unknown name |
| 500 | internal server error | bad `.htaccess`, PHP fatal error |
| 502 / 504 | bad gateway / gateway timeout | the PHP-FPM socket refuses or does not answer |

`curl` is the tool of choice to test a site:

| command | what it shows |
|---|---|
| `curl -i http://www.example.test/` | status line, headers, then the page |
| `curl -I http://www.example.test/` | headers only (a `HEAD` request) |
| `curl -v ...` | the request sent too, and the TLS handshake |
| `curl -u login:password ...` | Basic authentication |
| `curl --resolve www.example.test:80:192.0.2.10 http://www.example.test/` | that name sent to that address, without DNS |
| `curl --connect-to ::192.0.2.10: http://anything.test/` | any URL sent to that server (the `Host` stays the URL's) |
| `curl -H 'Host: other.test' http://192.0.2.10/` | a raw `Host` header |

`--connect-to` is handy to try a site before the DNS points to the server, or to send an unknown name.
""")
            + info_subtitle(tr("Apache on Debian"), tag="apache")
            + tr("""
Debian splits Apache's configuration into small files under `/etc/apache2/`:

| file / directory | role |
|---|---|
| `apache2.conf` | main file: global settings, the default `<Directory>` rules, the includes below |
| `ports.conf` | `Listen 80` (and 443 when `mod_ssl` is enabled) |
| `envvars` | user (`www-data`), log directory (`APACHE_LOG_DIR` = `/var/log/apache2`) |
| `mods-available/`, `mods-enabled/` | modules (`.load`) and their settings (`.conf`) |
| `conf-available/`, `conf-enabled/` | extra global configuration (`security.conf`, `charset.conf`, PHP-FPM...) |
| `sites-available/`, `sites-enabled/` | one file per site (virtual host) |

The `*-enabled/` directories only hold **symbolic links** to the `*-available/` files, made by:

| command | effect |
|---|---|
| `a2ensite example` / `a2dissite example` | enable / disable `sites-available/example.conf` |
| `a2enmod rewrite` / `a2dismod rewrite` | enable / disable a module (and the modules it needs) |
| `a2enconf name` / `a2disconf name` | the same for `conf-available/name.conf` |
| `a2query -m` / `a2query -s` | the enabled modules / sites |

Checking and applying a change:

| command | role |
|---|---|
| `apache2ctl configtest` (or `-t`) | syntax check: `Syntax OK` |
| `apache2ctl -S` | the virtual hosts as Apache understood them (name, file, line) |
| `apache2ctl -M` | the loaded modules |
| `systemctl reload apache2` | re-read the configuration without cutting the connections |
| `systemctl restart apache2` | needed after a change of MPM or of loaded modules |
| `systemctl enable --now apache2` | start now and at every boot |

Logs: `/var/log/apache2/error.log` (and `journalctl -u apache2` for start failures), `access.log` for
the requests of the sites without a log of their own, `other_vhosts_access.log` for the virtual hosts
without a `CustomLog`.
""")
            + info_subtitle(tr("Global settings and access control"), tag="apache-global")
            + tr("""
**ServerName.** Apache needs a name for itself (redirects, error pages). Without a global `ServerName`
it guesses one from the address and complains at every start:
`AH00558: apache2: Could not reliably determine the server's fully qualified domain name`. One line in a
file of `conf-available/` (enabled with `a2enconf`) fixes it:

```apache
ServerName apache.example.test
```

**Hiding the version.** By default Debian's `conf-available/security.conf` sends
`Server: Apache/2.4.x (Debian)` and signs the error pages (`Apache/2.4.x (Debian) Server at ... Port 80`).
An attacker uses the version to pick an exploit:

```apache
ServerTokens Prod        # Server: Apache
ServerSignature Off      # no signature at the bottom of the error pages
```

When the same directive appears twice, the last one read wins: change `security.conf` itself, or put
your own file after it (the files of `conf-enabled/` are read in alphabetical order).

**Access control.** `apache2.conf` refuses the whole file system and opens only `/usr/share` and
`/var/www`:

```apache
<Directory />
    Options FollowSymLinks
    AllowOverride None
    Require all denied
</Directory>
<Directory /var/www/>
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
```

A `DocumentRoot` elsewhere (`/srv/www/...`) answers **403 Forbidden** (`AH01630: client denied by server
configuration` in `error.log`) until a `<Directory>` block grants it. `Require` takes `all granted`,
`all denied`, `ip 192.0.2.0/24`, `local`, `valid-user` (after an authentication)...
""")
            + info_subtitle(tr("Name-based virtual hosts"), tag="vhosts")
            + tr("""
A **virtual host** is a site served by the same Apache. Name-based virtual hosts share the address and
the port and are told apart by `Host`:

```apache
<VirtualHost *:80>
    ServerName www.example.test
    ServerAlias example.test
    DocumentRoot /var/www/example
    ErrorLog ${APACHE_LOG_DIR}/example-error.log
    CustomLog ${APACHE_LOG_DIR}/example-access.log combined
</VirtualHost>
```

- `ServerName` is the main name, `ServerAlias` the other names (wildcards allowed: `*.example.test`).
- For a request whose name matches no virtual host, Apache uses the **first** virtual host of that
  address and port: on Debian `000-default.conf`, which is why its name starts with `000`. Remove it
  and the first customer in alphabetical order receives every unknown name.
- `CustomLog file format` gives the site its own access log (`combined` adds the referrer and the user
  agent); `ErrorLog` its own error log.

A **permanent redirect** of the bare name to `www` is a second virtual host:

```apache
<VirtualHost *:80>
    ServerName example.test
    Redirect permanent / http://www.example.test/
</VirtualHost>
```

`Redirect` keeps the rest of the path: `/a/b.html` goes to `http://www.example.test/a/b.html`.

One file per site in `sites-available/`, named after the site, enabled with `a2ensite`, then
`systemctl reload apache2`; `apache2ctl -S` lists the result:

```
*:80                   is a NameVirtualHost
         default server apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost www.example.test (/etc/apache2/sites-enabled/example.conf:1)
                 alias example.test
```
""")
            + info_subtitle(tr("Directories, .htaccess and authentication"), tag="directories")
            + tr("""
**Containers.** Settings can apply to part of a site only:

| container | applies to |
|---|---|
| `<Directory /var/www/example/files>` | a directory of the file system and below |
| `<Files "secret.txt">`, `<FilesMatch "\\.php$">` | file names, in any directory |
| `<Location /status>` | a URL path, whatever the file behind |

**Options.** `Options Indexes` makes Apache list a directory that has no index file; `Options -Indexes`
turns it off, and the directory answers 403. `FollowSymLinks` lets Apache follow symbolic links.

**.htaccess.** A file named `.htaccess` in a directory of a site holds configuration for that directory,
read at every request: the customers can change some settings without touching the server's files. Apache
reads it only where `AllowOverride` allows it, and only the directive classes listed:

| `AllowOverride` | allows |
|---|---|
| `None` | nothing: the files are ignored (the default of `apache2.conf`) |
| `FileInfo` | `ErrorDocument`, `Header`, `RewriteEngine` / `RewriteRule`, `Redirect`... |
| `AuthConfig` | `AuthType`, `AuthUserFile`, `Require`... |
| `Indexes`, `Limit`, `Options[=...]` | directory listings, access by address, options |
| `All` | everything above |

A directive that is not allowed, or whose module is not loaded, makes **every** request of the directory
fail with 500 (`Invalid command 'Header', perhaps misspelled or defined by a module not included in the
server configuration` in `error.log`): enable the modules first (`a2enmod rewrite headers`).

**mod_rewrite** rewrites or redirects URLs with regular expressions:

```apache
RewriteEngine On
RewriteRule ^old-page$ /new-page.html [R=301,L]
```

`ErrorDocument 404 /notfound.html` replaces Apache's error page; `Header always set X-Name "value"` adds a
header to every answer (`always`: the error answers too).

**Basic authentication** (`mod_auth_basic`, enabled by default):

```apache
<Directory /var/www/example/private>
    AuthType Basic
    AuthName "Staff only"
    AuthUserFile /etc/apache2/htpasswd-example
    Require valid-user
</Directory>
```

`htpasswd -c /etc/apache2/htpasswd-example alice` creates the file and its first account (`-c` only the
first time: it overwrites the file), `htpasswd -B` hashes with bcrypt. The password file must never be in
the document root, where anyone could download it. The browser sends the password at every request,
base64-encoded but **not encrypted**: Basic authentication belongs on HTTPS.
""")
            + info_subtitle(tr("Running PHP"), tag="php")
            + tr("""
The web server does not run PHP itself; three designs exist:

| design | how | MPM of Apache |
|---|---|---|
| CGI | one new process per request | any (slow) |
| **mod_php** | the PHP engine loaded in every Apache process (`libapache2-mod-php`) | `prefork` only (one process per connection: PHP is not thread-safe) |
| **PHP-FPM** | a separate daemon (FastCGI Process Manager) with pools of PHP processes; Apache or nginx forwards the scripts through a socket | `event` (threads: far less memory) |

PHP-FPM is the norm for hosting: the web server stays light, and each pool runs as a user of its own, so
one customer's code cannot read another customer's files.

**MPM** (multi-processing module): Apache loads exactly one of `mpm_prefork`, `mpm_worker`, `mpm_event`.
Debian switches to `prefork` when mod_php is installed. Moving to PHP-FPM:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf php8.4-fpm
systemctl enable --now php8.4-fpm
systemctl restart apache2
```

`conf-available/php8.4-fpm.conf` sends every `.php` file to the default pool:

```apache
<FilesMatch ".+\\.ph(?:ar|p|tml)$">
    SetHandler "proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost"
</FilesMatch>
```

Without mod_php and without this handler, Apache sends the **source** of the scripts as plain files: a
classic leak of database passwords.

**Configuration files of PHP** (Debian): one `php.ini` per SAPI (*server API*: the way PHP is run), plus
the files of its `conf.d/`, read in alphabetical order:

| SAPI (`php_sapi_name()`) | files |
|---|---|
| `cli` (the `php` command) | `/etc/php/8.4/cli/php.ini`, `cli/conf.d/` |
| `apache2handler` (mod_php) | `/etc/php/8.4/apache2/php.ini`, `apache2/conf.d/` |
| `fpm-fcgi` (PHP-FPM) | `/etc/php/8.4/fpm/php.ini`, `fpm/conf.d/`, the pools in `fpm/pool.d/` |

A change in the `cli` files does not change what the sites see. Common settings: `memory_limit`,
`upload_max_filesize` and `post_max_size` (the request that carries the upload: at least as large),
`max_execution_time`, `date.timezone`. `phpinfo()` shows the files loaded and every value; restart
PHP-FPM after a change (`systemctl restart php8.4-fpm`).

**Pools** (`/etc/php/8.4/fpm/pool.d/*.conf`, one section per pool):

```ini
[example]
user = example
group = example
listen = /run/php/php8.4-fpm-example.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 5
pm.process_idle_timeout = 30s
php_admin_value[open_basedir] = /var/www/example/:/tmp/
php_admin_value[memory_limit] = 128M
```

| setting | role |
|---|---|
| `user`, `group` | the account the PHP code runs as |
| `listen` | the socket (unix path, or `127.0.0.1:9000`) the web server connects to |
| `listen.owner/group/mode` | who may connect: **the user of the web server** must be able to |
| `pm` | `static` (fixed number of processes), `dynamic` (between a minimum and `pm.max_children`), `ondemand` (started on the first request, stopped when idle: many small sites) |
| `php_admin_value[...]` | a php.ini value for this pool only, that the scripts cannot change (`php_value`: they can) |
| `open_basedir` | the only directories PHP may open files in |
""")
            + info_subtitle(tr("nginx"), tag="nginx")
            + tr("""
nginx is an event-driven server: a few worker processes serve thousands of connections. It has no
`.htaccess` and no module to enable at run time: everything is in its configuration, read at start and
at `reload`.

**Layout.** This lab's servers have nginx.org's package (version 1.30): main file `/etc/nginx/nginx.conf`,
which includes `conf.d/*.conf`; the image adds Debian's `sites-enabled/*` include and its default site
`sites-enabled/default` (a link to `sites-available/default`). The workers run as the user **`nginx`**
(Debian's own package uses `www-data`).

| command | role |
|---|---|
| `nginx -t` | syntax check |
| `nginx -T` | check and print the whole configuration, every included file |
| `systemctl reload nginx` | apply a new configuration without dropping connections |
| `systemctl enable --now nginx` | start now and at boot |

**Server blocks** are nginx's virtual hosts:

```nginx
server {
    listen 80;
    server_name www.example.test;
    root /var/www/example;
    index index.html;
    access_log /var/log/nginx/example.access.log;
    error_log /var/log/nginx/example.error.log;

    location / {
        try_files $uri $uri/ =404;
    }
}

server {
    listen 80;
    server_name example.test;
    return 301 http://www.example.test$request_uri;
}
```

- `try_files` tries the file, then the directory, then the last argument: `=404` (an error code) or a URI
  (an internal redirect, used by front controllers: section @@ref:nginx-php@@).
- `return 301 URL` answers a redirect; `$request_uri` is the original path with its query string.
- `server_tokens off;` (in the `http` context: a file of `conf.d/` is included there) removes the version
  from the `Server` header and the error pages.

**The default server.** A request whose `Host` matches no `server_name` goes to the server marked
`default_server` on that port, or else to the first one read. To refuse unknown names:

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
```

444 is not a real status: nginx closes the connection without answering (`curl: (52) Empty reply from
server`). Only one `default_server` per port: remove the default site of `sites-enabled/` first.

**Locations.** nginx picks the location of a request in this order:

1. an exact match `location = /path`;
2. the longest prefix match; if it is marked `^~`, it wins at once;
3. the regular expressions `location ~ regex` (`~*`: case-insensitive), **in the order of the file**: the
   first that matches wins;
4. otherwise the longest prefix match of step 2.

`deny all;` answers 403; `return 404;` hides that the file exists.
""")
            + info_subtitle(tr("nginx and PHP-FPM"), tag="nginx-php")
            + tr("""
nginx forwards PHP scripts to PHP-FPM over FastCGI:

```nginx
location ~ \\.php$ {
    try_files $uri =404;
    fastcgi_pass unix:/run/php/php8.4-fpm-example.sock;
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}
```

- `fastcgi_params` (in `/etc/nginx/`) passes the request (`REQUEST_URI`, `QUERY_STRING`, `HTTP_HOST`...);
  `SCRIPT_FILENAME` tells PHP-FPM which file to run.
- `try_files $uri =404` refuses a script that does not exist: without it, `/uploads/image.jpg/x.php` could
  get an uploaded file run as PHP (`cgi.fix_pathinfo`).

**Front controller.** Modern PHP applications route every URL through one `index.php`:

```nginx
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

`/products/42` is not a file: nginx runs `index.php`, which reads the original path in
`$_SERVER['REQUEST_URI']`.

**Directories that must never run code.** An application lets users upload files: if `uploads/` runs
PHP, an attacker uploads a script and runs it. And the developer's `.git/` (history, passwords) or `.env`
must never be served:

```nginx
location ^~ /uploads/ {
    location ~ \\.php$ { return 403; }
}
location ~ /\\. {
    deny all;
}
```

`^~` keeps the regular expression `\\.php$` of the server from catching `/uploads/x.php`; the nested
location refuses it. The rule for the hidden files must come **before** the PHP location (the first
matching regular expression wins).

**502 Bad Gateway.** nginx could not talk to PHP-FPM. `error.log` says why:

- `connect() to unix:/run/php/... failed (2: No such file or directory)`: the pool is not running, or
  the path differs between the pool's `listen` and `fastcgi_pass`;
- `(13: Permission denied)`: the socket belongs to another user. nginx.org's nginx runs as `nginx`,
  Debian's pools give their socket to `www-data`: set `listen.owner` / `listen.group` to `nginx` (or add
  `nginx` to the group).

A pool per site, each with its system user (`useradd --system --no-create-home --shell /usr/sbin/nologin
example`), isolates the customers: one compromised site cannot read the others (with `open_basedir` and
file permissions).
""")
            + info_subtitle(tr("MariaDB"), tag="mariadb")
            + tr("""
MariaDB (a fork of MySQL, the same protocol and commands) is the database of most PHP applications.
Debian 13 ships MariaDB 11.8: server `mariadbd` (unit `mariadb`), client `mariadb` (also `mysql`).

**Files.** `/etc/mysql/mariadb.conf.d/50-server.cnf` holds the server settings, among them:

```ini
[mysqld]
bind-address = 127.0.0.1
```

By default the server listens on the loopback only. To serve other machines, set `bind-address = 0.0.0.0`
(or the address of the server) in a file read **after** it (`60-network.cnf`) or in the file itself, then
restart. The data is in `/var/lib/mysql`, the log in `journalctl -u mariadb`.

**Accounts are `user@host`.** `'shop'@'192.0.2.20'` and `'shop'@'%'` are two different accounts, with
their own passwords and rights. The host part may be an address, a name (resolved by a reverse lookup,
unless `skip-name-resolve`), a pattern (`'192.0.2.%'`), `localhost` (the unix socket) or `%` (anywhere).
An empty user name `''` is an **anonymous** account: anyone matching the host gets in.

On Debian, `root@localhost` logs in through the **unix socket** (`unix_socket` plugin): the system user
root runs `mariadb` without a password, and no one can log in as root over the network.

```sql
SELECT user, host FROM mysql.user;
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'secret';
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
DROP USER ''@'localhost';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'new-secret';
```

**Least privilege.** An application account gets the rights it needs on its own database only: never
`ALL ON *.*`, never `WITH GRANT OPTION`, never from `%` when the application runs on a known host.

**Securing a server.** `mariadb-secure-installation` asks a few questions; by hand, it amounts to: no
anonymous account, no root reachable from the network, no `test` database (open to everyone on old
installations), then checking `SELECT user, host FROM mysql.user` and `SHOW DATABASES`.

**Databases, character sets, import and export.**

```sql
CREATE DATABASE shop CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
```

`utf8mb4` is real UTF-8 (`utf8`, alias `utf8mb3`, cannot store emoji and some characters).

| command | role |
|---|---|
| `mariadb shop < dump.sql` | run an SQL file in the database `shop` (import) |
| `mariadb-dump shop > dump.sql` | export a database (`--single-transaction` for InnoDB, `--all-databases`) |
| `mariadb -h 192.0.2.30 -u shop -p shop` | connect over the network to the database `shop` (`-p`: asks the password) |
| `mariadb -e 'SHOW DATABASES'` | one query from the shell (`-N -B`: raw output for scripts) |

**Client errors.**

| error | meaning |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | the server is not running (local connection) |
| `ERROR 2002 (HY000): Can't connect to server on '...'` (2003 on older clients) | nothing listens there (`bind-address`, stopped server, firewall) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | no account at all for this client's host |
| `ERROR 1045 (28000): Access denied for user` | wrong password, or an account of this host without this user |
| `ERROR 1698 (28000): Access denied for user` | an account without a password to check (`root@localhost`: unix socket), or an account of this host without this user |
| `ERROR 1044 / 1142` | connected, but no right on that database / table |

Since MariaDB 11.4 the connections are encrypted by default: the server makes itself a certificate and the
client checks it with the password. A server that refuses a client before the end of the TLS handshake
makes the client say `ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The
authenticity of the following error cannot be verified: 1130 - Host '...' is not allowed to connect`: the
real error is the one after *cannot be verified*.
""")
            + info_subtitle(tr("WordPress"), tag="wordpress")
            + tr("""
WordPress is the most used CMS (*content management system*): PHP code, a MariaDB/MySQL database for the
content and the settings, and a directory `wp-content/` for the themes, plugins and uploaded files.

**Installing it** on a hosting account:

1. a database and an account with all rights on it, and nothing else (the SQL below);
2. the files in the document root of the site (usually the archive of wordpress.org; in this lab, the
   Debian package in `/usr/share/wordpress`, to copy with `cp -a` to keep its links);
3. `wp-config.php`, made from `wp-config-sample.php`: `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`
   (`localhost`: the unix socket), the eight keys and salts (random strings that sign the cookies:
   <https://api.wordpress.org/secret-key/1.1/salt/> prints a set, or any long random string) and
   `$table_prefix` (`wp_`);
4. a web server serving the directory with PHP, `index.php` as index;
5. the installer: open the site in a browser (`/wp-admin/install.php`), give the title, the administrator
   account and its e-mail; WordPress creates its tables.

```sql
CREATE DATABASE wordpress CHARACTER SET utf8mb4;
CREATE USER 'wpuser'@'localhost' IDENTIFIED BY 'secret';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wpuser'@'localhost';
```

Debian's package adds its own `wp-config.php`, which reads `/etc/wordpress/config-<host name>.php`
(one file per blog when `/usr/share/wordpress` is served directly); a copy with a classic
`wp-config.php` works like any other hosting.

**Addresses.** The options `siteurl` (where the files are) and `home` (the address of the site) are set
by the installer from the URL used: install from the real name of the site, not from the server's
address, or every link points to the address. Both are in **Settings → General**, or in the table
`wp_options`.

**Permalinks** (**Settings → Permalinks**): *Plain* gives `/?p=123`; *Post name* gives
`/opening-hours/` (option `permalink_structure` = `/%postname%/`). Those URLs are not files: the web
server must send them to `index.php`.

- Apache: `AllowOverride All` (or `FileInfo`) on the directory, `a2enmod rewrite`, and WordPress's
  `.htaccess` below (written by WordPress when it can, or by hand);
- nginx: `try_files $uri $uri/ /index.php?$args;` in `location /` (section @@ref:nginx-php@@).

```apache
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
```

Saving the permalink settings once in the administration also flushes WordPress's own rewrite rules
(stored in the database).

**Permissions.** The PHP processes must read every file and write only `wp-content/uploads` (and
`wp-content` for updates from the administration, which many hosts refuse: updates then go through the
system's packages or by hand).
""")
            + info_subtitle(tr("HTTPS on Apache"), tag="https")
            + tr("""
`mod_ssl` (`a2enmod ssl`) adds `Listen 443` through `ports.conf`. A virtual host on port 443:

```apache
<VirtualHost *:443>
    ServerName www.example.test
    DocumentRoot /var/www/example
    SSLEngine on
    SSLCertificateFile /etc/ssl/example/www.example.test.crt
    SSLCertificateKeyFile /etc/ssl/example/www.example.test.key
    Protocols h2 http/1.1
    Header always set Strict-Transport-Security "max-age=31536000"
</VirtualHost>
```

- The certificate must name the site (subject alternative name) and be signed by an authority the
  clients trust (`curl --cacert ca.crt` for a private one; Let's Encrypt with `certbot` on the Internet).
  The key belongs to root only (mode 600).
- **HSTS** (`Strict-Transport-Security`, `mod_headers`): the browser remembers to use HTTPS only for this
  name during `max-age` seconds (one year = 31536000); it is only honoured on HTTPS answers.
- **HTTP/2** (`mod_http2`, `Protocols h2 http/1.1`): several requests multiplexed on one connection,
  negotiated in the TLS handshake (ALPN). mod_http2 refuses the MPM `prefork`: move PHP to PHP-FPM
  first (section @@ref:php@@). `curl -sv --http2 https://...` prints `using HTTP/2`.
- A redirect of HTTP to HTTPS (`Redirect permanent / https://...` in the port 80 virtual host) is the
  usual last step; this lab keeps HTTP answering.
""")
            + info_subtitle(tr("Hardening a hosted site"), tag="hardening")
            + tr("""
| risk | measure |
|---|---|
| version disclosure | `ServerTokens Prod` / `ServerSignature Off`, `server_tokens off`, `expose_php = Off` |
| one site reading another | one PHP-FPM pool and one system user per site, `open_basedir`, files not readable by others |
| database account too powerful | rights on its own database only, from its own host only |
| code uploaded and run | no PHP in upload directories (`Require all denied` / `return 403` on `.php` there) |
| secrets served | password files and `.git/`, `.env` out of the document root or refused |
| configuration readable | `wp-config.php` mode 640, group of the PHP processes (`chown root:www-data`) |
| admin interface abused | `DISALLOW_FILE_EDIT` (no editor of PHP files in WordPress), strong passwords, HTTPS |
| old protocols | `xmlrpc.php` of WordPress (brute force amplification, pingback abuse) refused when unused |

For WordPress:

```php
define( 'DISALLOW_FILE_EDIT', true );   // in wp-config.php, before "That's all, stop editing!"
```

```apache
<Directory /var/www/blog>
    <Files xmlrpc.php>
        Require all denied
    </Files>
</Directory>
<Directory /var/www/blog/wp-content/uploads>
    <FilesMatch "\\.php$">
        Require all denied
    </FilesMatch>
</Directory>
```

The nginx forms: `location = /xmlrpc.php { deny all; }` and the `uploads` location of section
@@ref:nginx-php@@.
""")
            + info_subtitle(tr("Troubleshooting and cheat sheet"), tag="cheatsheet")
            + tr("""
**Method.** Follow the request: is the daemon running (`systemctl status`), is it listening
(`ss -ltnp`), which site answers (`apache2ctl -S`, `nginx -T`), what does the log say (`error.log`,
`journalctl -u <unit>`), which file is served (`curl -i`), does PHP run (`php_sapi_name()`), can PHP reach
the database (`mariadb -u ... -h ...` from the web server).

| symptom | first suspect |
|---|---|
| connection refused | daemon stopped, wrong port, `bind-address` |
| the wrong site answers | `ServerName` / `server_name` typo, default site removed, name not in DNS / hosts |
| 403 | directory not granted, listing disabled, file permissions (`namei -l /path`) |
| 404 | wrong `DocumentRoot` / `root`, permalinks without rewriting |
| 500 | `.htaccess` directive not allowed or module missing, PHP fatal error (`error.log`) |
| 502 | PHP-FPM stopped, socket path or permissions |
| PHP source shown | no handler: mod_php disabled and PHP-FPM not configured |
| *Error establishing a database connection* | `wp-config.php` values, account or host, server stopped |

| task | command |
|---|---|
| start now and at boot | `systemctl enable --now <unit>` |
| apply a configuration | `apache2ctl configtest && systemctl reload apache2`, `nginx -t && systemctl reload nginx` |
| enable a site / module / conf | `a2ensite`, `a2enmod`, `a2enconf` (and `a2dis*`) |
| list the sites | `apache2ctl -S`, `nginx -T | grep server_name` |
| test a site | `curl -i http://www.example.test/`, `curl --connect-to ::192.0.2.10: ...` |
| follow a log | `tail -f /var/log/apache2/error.log`, `journalctl -fu php8.4-fpm` |
| PHP-FPM configuration test | `php-fpm8.4 -t` |
| MariaDB as root | `mariadb` (unix socket) |
| accounts and rights | `SELECT user, host FROM mysql.user; SHOW GRANTS FOR 'u'@'h';` |
| password file | `htpasswd -c -B /etc/apache2/htpasswd-example alice` |
""")
        )

    # -- the files of the instance ---------------------------------------------

    def hosts_content(self, machine: str = "") -> str:
        """The /etc/hosts of *machine*.  On `apache` its own name comes first on a line without any
        dotted name: Apache finds no fully qualified name for itself and prints AH00558 until a global
        ServerName is set (part 1); the other names of the address are on a second line."""
        d = self.data
        lines = ["127.0.0.1\tlocalhost", f"{d.ip('client')}\tclient.{DOMAIN} client"]
        apache_names = " ".join(f"www.{d.site(r)}.test" + (f" {d.site(r)}.test" if r in ("a1", "a2") else "")
                                for r in ("a1", "a2", "a3", "a4"))
        nginx_names = " ".join(f"www.{d.site(r)}.test" + (f" {d.site(r)}.test" if r == "n1" else "")
                               for r in ("n1", "n2", "n3"))
        if machine == "apache":
            lines.append(f"{d.ip('apache')}\tapache")
            lines.append(f"{d.ip('apache')}\tapache.{DOMAIN} {apache_names}")
        else:
            lines.append(f"{d.ip('apache')}\tapache.{DOMAIN} apache {apache_names}")
        lines.append(f"{d.ip('nginx')}\tnginx.{DOMAIN} nginx {nginx_names}")
        lines.append(f"{d.ip('db')}\tdb.{DOMAIN} db")
        lines.append(f"{d.ip('cms')}\tcms.{DOMAIN} cms {d.blog_host()}")
        return "\n".join(lines) + "\n"

    def shop_dump(self) -> str:
        d = self.data
        values = ",".join(f"({i},{sql_str(name)},{price})" for i, name, price in d.products)
        return (f"-- MariaDB dump of the database `{SHOP_DB}` (the old server of the shop)\n"
                f"-- Import into an existing database: mariadb {SHOP_DB} < shop.sql\n"
                "DROP TABLE IF EXISTS `products`;\n"
                "CREATE TABLE `products` (\n"
                "  `id` int(11) NOT NULL,\n"
                "  `name` varchar(100) NOT NULL,\n"
                "  `price` decimal(8,2) NOT NULL,\n"
                "  PRIMARY KEY (`id`)\n"
                ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;\n"
                f"INSERT INTO `products` VALUES {values};\n")

    def careless_sql(self) -> str:
        """What the previous administrator left on db."""
        return ("CREATE USER IF NOT EXISTS ''@'localhost'; CREATE USER IF NOT EXISTS ''@'db'; "
                "CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'root'; "
                "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION; "
                "CREATE DATABASE IF NOT EXISTS test; GRANT ALL PRIVILEGES ON test.* TO ''@'localhost'; "
                "FLUSH PRIVILEGES")

    def htaccess_a3(self) -> str:
        d = self.data
        return (f"# Written by the customer of www.{d.site('a3')}.test: please do not change it.\n"
                "ErrorDocument 404 /notfound.html\n"
                "RewriteEngine On\n"
                "RewriteRule ^old-prices$ /prices.html [R=301,L]\n"
                f"Header always set X-Customer \"{d.tokens['customer']}\"\n")

    def shell_php(self) -> str:
        return f'<?php echo "EXECUTED=" . hash("sha256", "{self.data.salts["shell"]}") . "\\n";\n'

    def _customer_files(self):
        """The files the customers uploaded, already in place."""
        d = self.data
        t = d.tokens
        self.file("apache", f"{DEFAULT_ROOT}/index.html",
                  _page(f"{COMPANY}: nothing here yet", "This address is hosted by WebNest. The site you asked for "
                        "does not exist (yet).", t["default"]))
        for role in ("a1", "a2"):
            name = d.site(role)
            self.file("apache", f"/var/www/{name}/index.html",
                      _page(f"Welcome to the {name}", f"The site of the {name}, hosted by {COMPANY}.", t[role]))
            self.file("apache", f"/var/www/{name}/about.html",
                      _page(f"About the {name}", "Opening hours and address.", t[role]))
        a3 = d.site("a3")
        self.file("apache", f"/var/www/{a3}/index.html",
                  _page(f"The {a3}", "Prices, documents and the staff corner.", t["a3"]))
        self.file("apache", f"/var/www/{a3}/private/index.html",
                  _page("Staff corner", "Schedules and procedures (staff only).", t["private"]))
        self.file("apache", f"/var/www/{a3}/prices.html", _page("Prices", "Our prices for this year.", t["prices"]))
        self.file("apache", f"/var/www/{a3}/notfound.html",
                  _page("Page not found", f"This page does not exist on the site of the {a3}.", t["notfound"]))
        self.file("apache", f"/var/www/{a3}/files/{FILES_ITEM}", f"%PDF-1.4 (menu of the {a3})\n")
        self.file("apache", f"/var/www/{a3}/files/leaflet.pdf", f"%PDF-1.4 (leaflet of the {a3})\n")
        self.file("apache", f"/var/www/{a3}/.htaccess", self.htaccess_a3())
        a4 = d.site("a4")
        self.file("apache", f"/var/www/{a4}/index.php", php_probe_page(f"www.{a4}.test", d.salts["a4"]))
        self.file("apache", CA_FILE, d.ca_cert)
        self.file("apache", f"{SSL_DIR}/www.{d.site('a1')}.test.crt", d.site_cert)
        self.file("apache", f"{SSL_DIR}/www.{d.site('a1')}.test.key", d.site_key, permissions=0o600)
        n1, n2, n3 = d.site("n1"), d.site("n2"), d.site("n3")
        self.file("nginx", f"/var/www/{n1}/index.html",
                  _page(f"Welcome to the {n1}", f"The site of the {n1}, hosted by {COMPANY}.", t["n1"]))
        self.file("nginx", f"/var/www/{n1}/about.html", _page(f"About the {n1}", "Where to find us.", t["n1_about"]))
        self.file("nginx", f"/var/www/{n1}/style.css", "body { font-family: sans-serif; }\n")
        self.file("nginx", f"/var/www/{n2}/index.html",
                  _page(f"Welcome to the {n2}", f"The site of the {n2}, hosted by {COMPANY}.", t["n2"]))
        self.file("nginx", f"/var/www/{n3}/index.php", php_probe_page(f"www.{n3}.test", d.salts["n3"]))
        self.file("nginx", f"/var/www/{n3}/uploads/shell.php", self.shell_php())
        self.file("nginx", f"/var/www/{n3}/uploads/logo.txt", f"(the logo of the {n3})\n")
        self.file("nginx", f"/var/www/{n3}/.git/config",
                  f"[remote \"origin\"]\n\turl = https://deploy:{t['git']}@git.example.test/{n3}.git\n")
        self.file("nginx", f"/var/www/{n3}/.git/HEAD", "ref: refs/heads/main\n")

    # -- reference configuration (solutions, quoted by the instructor texts) ---

    def sol_apache_global(self) -> str:
        return (f"# /etc/apache2/conf-available/webnest.conf (a2enconf webnest): read after security.conf\n"
                f"ServerName apache.{DOMAIN}\n"
                "ServerTokens Prod\n"
                "ServerSignature Off\n\n"
                "<Directory /srv/www/>\n"
                "    Options FollowSymLinks\n"
                "    AllowOverride None\n"
                "    Require all granted\n"
                "</Directory>\n")

    def sol_apache_default_site(self) -> str:
        return ("# /etc/apache2/sites-available/000-default.conf\n"
                "<VirtualHost *:80>\n"
                "    ServerAdmin webmaster@localhost\n"
                f"    DocumentRoot {DEFAULT_ROOT}\n"
                "    ErrorLog ${APACHE_LOG_DIR}/error.log\n"
                "    CustomLog ${APACHE_LOG_DIR}/access.log combined\n"
                "</VirtualHost>\n")

    def sol_apache_a1(self) -> str:
        n = self.data.site("a1")
        return (f"# /etc/apache2/sites-available/{n}.conf\n"
                "<VirtualHost *:80>\n"
                f"    ServerName www.{n}.test\n"
                f"    ServerAlias {n}.test\n"
                f"    DocumentRoot /var/www/{n}\n"
                f"    ErrorLog ${{APACHE_LOG_DIR}}/{n}-error.log\n"
                f"    CustomLog ${{APACHE_LOG_DIR}}/{n}-access.log combined\n"
                "</VirtualHost>\n")

    def sol_apache_a2(self) -> str:
        n = self.data.site("a2")
        return (f"# /etc/apache2/sites-available/{n}.conf\n"
                "<VirtualHost *:80>\n"
                f"    ServerName www.{n}.test\n"
                f"    DocumentRoot /var/www/{n}\n"
                f"    CustomLog ${{APACHE_LOG_DIR}}/{n}-access.log combined\n"
                "</VirtualHost>\n\n"
                "<VirtualHost *:80>\n"
                f"    ServerName {n}.test\n"
                f"    Redirect permanent / http://www.{n}.test/\n"
                "</VirtualHost>\n")

    def sol_apache_a3(self) -> str:
        n = self.data.site("a3")
        return (f"# /etc/apache2/sites-available/{n}.conf (a2enmod rewrite headers)\n"
                "<VirtualHost *:80>\n"
                f"    ServerName www.{n}.test\n"
                f"    DocumentRoot /var/www/{n}\n"
                f"    CustomLog ${{APACHE_LOG_DIR}}/{n}-access.log combined\n\n"
                f"    <Directory /var/www/{n}>\n"
                "        AllowOverride FileInfo\n"
                "    </Directory>\n"
                f"    <Directory /var/www/{n}/files>\n"
                "        Options -Indexes\n"
                "    </Directory>\n"
                f"    <Directory /var/www/{n}/private>\n"
                "        AuthType Basic\n"
                "        AuthName \"Staff only\"\n"
                f"        AuthUserFile /etc/apache2/htpasswd-{n}\n"
                "        Require valid-user\n"
                "    </Directory>\n"
                "</VirtualHost>\n")

    def sol_apache_a4(self) -> str:
        n = self.data.site("a4")
        return (f"# /etc/apache2/sites-available/{n}.conf\n"
                "<VirtualHost *:80>\n"
                f"    ServerName www.{n}.test\n"
                f"    DocumentRoot /var/www/{n}\n"
                f"    CustomLog ${{APACHE_LOG_DIR}}/{n}-access.log combined\n"
                "</VirtualHost>\n")

    def sol_fpm_ini(self) -> str:
        return (f"; {FPM_CONF}/conf.d/99-webnest.ini (PHP-FPM only; systemctl restart {FPM_UNIT})\n"
                "memory_limit = 256M\n"
                "upload_max_filesize = 32M\n"
                "post_max_size = 32M\n"
                "date.timezone = Europe/Paris\n")

    def sol_apache_a1_ssl(self) -> str:
        n = self.data.site("a1")
        return (f"# /etc/apache2/sites-available/{n}-ssl.conf (a2enmod ssl http2 headers; MPM event)\n"
                "<VirtualHost *:443>\n"
                f"    ServerName www.{n}.test\n"
                f"    DocumentRoot /var/www/{n}\n"
                "    SSLEngine on\n"
                f"    SSLCertificateFile {SSL_DIR}/www.{n}.test.crt\n"
                f"    SSLCertificateKeyFile {SSL_DIR}/www.{n}.test.key\n"
                "    Protocols h2 http/1.1\n"
                "    Header always set Strict-Transport-Security \"max-age=31536000\"\n"
                f"    CustomLog ${{APACHE_LOG_DIR}}/{n}-ssl-access.log combined\n"
                "</VirtualHost>\n")

    def sol_nginx_default(self) -> str:
        return ("# /etc/nginx/conf.d/00-default.conf (and rm /etc/nginx/sites-enabled/default)\n"
                "server_tokens off;\n\n"
                "server {\n"
                "    listen 80 default_server;\n"
                "    server_name _;\n"
                "    return 444;\n"
                "}\n")

    def sol_nginx_static(self, role: str) -> str:
        n = self.data.site(role)
        text = (f"# /etc/nginx/conf.d/{n}.conf\n"
                "server {\n"
                "    listen 80;\n"
                f"    server_name www.{n}.test;\n"
                f"    root /var/www/{n};\n"
                "    index index.html;\n"
                f"    access_log /var/log/nginx/{n}.access.log;\n\n"
                "    location / {\n"
                "        try_files $uri $uri/ =404;\n"
                "    }\n"
                "}\n")
        if role == "n1":
            text += ("\nserver {\n"
                     "    listen 80;\n"
                     f"    server_name {n}.test;\n"
                     f"    return 301 http://www.{n}.test$request_uri;\n"
                     "}\n")
        return text

    def fpm_socket(self) -> str:
        return f"/run/php/php8.4-fpm-{self.data.site('n3')}.sock"

    def sol_nginx_n3(self) -> str:
        n = self.data.site("n3")
        return (f"# /etc/nginx/conf.d/{n}.conf\n"
                "server {\n"
                "    listen 80;\n"
                f"    server_name www.{n}.test;\n"
                f"    root /var/www/{n};\n"
                "    index index.php;\n"
                f"    access_log /var/log/nginx/{n}.access.log;\n\n"
                "    location / {\n"
                "        try_files $uri $uri/ /index.php?$query_string;\n"
                "    }\n"
                "    location ^~ /uploads/ {\n"
                "        location ~ \\.php$ { return 403; }\n"
                "    }\n"
                "    location ~ /\\. {\n"
                "        deny all;\n"
                "    }\n"
                "    location ~ \\.php$ {\n"
                "        try_files $uri =404;\n"
                f"        fastcgi_pass unix:{self.fpm_socket()};\n"
                "        fastcgi_index index.php;\n"
                "        include fastcgi_params;\n"
                "        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n"
                "    }\n"
                "}\n")

    def sol_fpm_pool(self) -> str:
        n = self.data.site("n3")
        return (f"; {FPM_CONF}/pool.d/{n}.conf\n"
                f"[{n}]\n"
                f"user = {n}\n"
                f"group = {n}\n"
                f"listen = {self.fpm_socket()}\n"
                "listen.owner = nginx\n"
                "listen.group = nginx\n"
                "listen.mode = 0660\n"
                "pm = ondemand\n"
                "pm.max_children = 5\n"
                "pm.process_idle_timeout = 30s\n"
                f"php_admin_value[open_basedir] = /var/www/{n}/:/tmp/\n")

    def sol_db_cnf(self) -> str:
        return ("# /etc/mysql/mariadb.conf.d/60-network.cnf (read after 50-server.cnf)\n"
                "[mysqld]\n"
                "bind-address = 0.0.0.0\n")

    def sol_db_sql(self) -> str:
        d = self.data
        nginx = d.ip("nginx")
        return ("DROP USER IF EXISTS ''@'localhost', ''@'db', 'root'@'%';\n"
                "DROP DATABASE IF EXISTS test;\n"
                f"CREATE DATABASE IF NOT EXISTS {SHOP_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\n"
                f"CREATE USER IF NOT EXISTS '{SHOP_USER}'@'{nginx}' IDENTIFIED BY '{d.shop_password}';\n"
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SHOP_DB}.* TO '{SHOP_USER}'@'{nginx}';\n")

    def sol_nginx_blog(self) -> str:
        return ("# /etc/nginx/conf.d/blog.conf\n"
                "server {\n"
                "    listen 80;\n"
                f"    server_name {self.data.blog_host()};\n"
                f"    root {BLOG_ROOT};\n"
                "    index index.php;\n\n"
                "    location / {\n"
                "        try_files $uri $uri/ /index.php?$args;\n"
                "    }\n"
                "    location ~ \\.php$ {\n"
                "        try_files $uri =404;\n"
                f"        fastcgi_pass unix:/run/php/{FPM_UNIT}.sock;\n"
                "        fastcgi_index index.php;\n"
                "        include fastcgi_params;\n"
                "        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n"
                "    }\n"
                "}\n")

    def sol_wp_sql(self) -> str:
        d = self.data
        return (f"CREATE DATABASE IF NOT EXISTS {WP_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\n"
                f"CREATE USER IF NOT EXISTS '{WP_USER}'@'localhost' IDENTIFIED BY '{d.wp_password}';\n"
                f"GRANT ALL PRIVILEGES ON {WP_DB}.* TO '{WP_USER}'@'localhost';\n")

    def sol_wp_config(self, hardened: bool = False) -> str:
        d = self.data
        names = ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT",
                 "LOGGED_IN_SALT", "NONCE_SALT")
        keys = "".join(f"define( '{name}', '{value}' );\n" for name, value in zip(names, d.wp_keys))
        extra = "define( 'DISALLOW_FILE_EDIT', true );\n" if hardened else ""
        return ("<?php\n"
                f"// {BLOG_ROOT}/wp-config.php, made from wp-config-sample.php\n"
                f"define( 'DB_NAME', '{WP_DB}' );\n"
                f"define( 'DB_USER', '{WP_USER}' );\n"
                f"define( 'DB_PASSWORD', '{d.wp_password}' );\n"
                "define( 'DB_HOST', 'localhost' );\n"
                "define( 'DB_CHARSET', 'utf8mb4' );\n"
                "define( 'DB_COLLATE', '' );\n\n"
                + keys
                + "\n$table_prefix = 'wp_';\n\n"
                "define( 'WP_DEBUG', false );\n"
                + extra
                + "\n/* That's all, stop editing! Happy publishing. */\n\n"
                "if ( ! defined( 'ABSPATH' ) ) {\n"
                "\tdefine( 'ABSPATH', __DIR__ . '/' );\n"
                "}\n\n"
                "require_once ABSPATH . 'wp-settings.php';\n")

    @staticmethod
    def sol_wp_htaccess() -> str:
        return ("# BEGIN WordPress\n"
                "<IfModule mod_rewrite.c>\n"
                "RewriteEngine On\n"
                "RewriteBase /\n"
                "RewriteRule ^index\\.php$ - [L]\n"
                "RewriteCond %{REQUEST_FILENAME} !-f\n"
                "RewriteCond %{REQUEST_FILENAME} !-d\n"
                "RewriteRule . /index.php [L]\n"
                "</IfModule>\n"
                "# END WordPress\n")

    def sol_apache_blog(self) -> str:
        host = self.data.blog_host()
        return ("# /etc/apache2/sites-available/blog.conf (on cms: a2dismod php8.4 mpm_prefork;\n"
                "# a2enmod mpm_event proxy_fcgi setenvif rewrite; a2enconf php8.4-fpm; a2ensite blog)\n"
                "<VirtualHost *:80>\n"
                f"    ServerName {host}\n"
                f"    DocumentRoot {BLOG_ROOT}\n"
                f"    <Directory {BLOG_ROOT}>\n"
                "        AllowOverride All\n"
                "    </Directory>\n"
                "    CustomLog ${APACHE_LOG_DIR}/blog-access.log combined\n"
                "</VirtualHost>\n")

    @staticmethod
    def sol_apache_blog_hardening() -> str:
        return ("# /etc/apache2/conf-available/blog-hardening.conf (a2enconf blog-hardening)\n"
                f"<Directory {BLOG_ROOT}>\n"
                "    <Files xmlrpc.php>\n"
                "        Require all denied\n"
                "    </Files>\n"
                "</Directory>\n"
                f"<Directory {UPLOADS}>\n"
                "    <FilesMatch \"\\.php$\">\n"
                "        Require all denied\n"
                "    </FilesMatch>\n"
                "</Directory>\n")

    def wp_install_script(self) -> str:
        """The installer run from the command line (the solution states; the students use the browser)."""
        d = self.data

        def q(text: str) -> str:
            return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"

        url = f"http://{d.blog_host()}"
        content = (f"<!-- wp:paragraph --><p>Open every day from 9 to 18. Reference {d.tokens['post']}.</p>"
                   "<!-- /wp:paragraph -->")
        return ("<?php\n"
                "// the WordPress installer without a browser (solution state of the web hosting lab)\n"
                "define('WP_INSTALLING', true);\n"
                f"$_SERVER['HTTP_HOST'] = {q(d.blog_host())};\n"
                "$_SERVER['REQUEST_URI'] = '/';\n"
                "$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';\n"
                f"require {q(BLOG_ROOT + '/wp-load.php')};\n"
                "require_once ABSPATH . 'wp-admin/includes/upgrade.php';\n"
                "if (!is_blog_installed()) {\n"
                f"    wp_install({q(d.wp_title)}, {q(d.wp_admin)}, {q(d.wp_admin + '@' + DOMAIN)}, false, '', "
                f"wp_slash({q(d.wp_admin_password)}));\n"
                "}\n"
                f"update_option('siteurl', {q(url)});\n"
                f"update_option('home', {q(url)});\n"
                f"update_option('blogname', {q(d.wp_title)});\n"
                "global $wp_rewrite;\n"
                "$wp_rewrite->set_permalink_structure('/%postname%/');\n"
                "$wp_rewrite->flush_rules(false);\n"
                f"if (!get_page_by_path({q(d.post_slug)}, OBJECT, 'post')) {{\n"
                f"    wp_insert_post(['post_title' => {q(d.post_title)}, 'post_name' => {q(d.post_slug)}, "
                f"'post_content' => {q(content)}, 'post_status' => 'publish', 'post_author' => 1]);\n"
                "}\n"
                "echo \"WP-INSTALLED\\n\";\n")

    # -- states ----------------------------------------------------------------

    def _restart(self, machine: str, *units: str):
        """Units to restart at the end of the state, once each, in this order."""
        pending = self._pending.setdefault(machine, [])
        for unit in units:
            if unit not in pending:
                pending.append(unit)

    def _flush_restarts(self, step: int = 2):
        for machine, units in self._pending.items():
            ordered = [u for u in ("mariadb", FPM_UNIT, "apache2", "nginx") if u in units]
            for unit in ordered:
                check = {"apache2": "apache2ctl configtest 2>&1 | tail -1; ", "nginx": "nginx -t 2>&1 | tail -1; ",
                         FPM_UNIT: "php-fpm8.4 -t 2>&1 | tail -1; "}.get(unit, "")
                self.cmd(machine, f"{check}systemctl restart {unit} 2>&1; systemctl is-active {unit}", step=step,
                         allow_error=True)
        self._pending = {}

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            if m in INIT_MACHINES:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", self.hosts_content(m))
            if m != "client":
                self.file(m, "/etc/resolv.conf", "")
        self._customer_files()
        self.file("client", CA_FILE, d.ca_cert)
        self.file("probe", CA_FILE, d.ca_cert)
        # the database server as the previous administrator left it: running, not enabled, careless
        self.file("db", "/root/shop.sql", self.shop_dump(), permissions=0o600)
        self.cmd("db", "systemctl start mariadb && " + sql_cmd(self.careless_sql()), timeout=90, allow_error=True)

    def _solve_part1(self):
        self.file("apache", "/etc/apache2/conf-available/webnest.conf", self.sol_apache_global())
        self.file("apache", "/etc/apache2/sites-available/000-default.conf", self.sol_apache_default_site())
        self.cmd("apache", "a2enconf -q webnest && systemctl enable apache2 2>&1 | tail -1", allow_error=True)
        self._restart("apache", "apache2")

    def _solve_part2(self):
        d = self.data
        for role, text in (("a1", self.sol_apache_a1()), ("a2", self.sol_apache_a2())):
            self.file("apache", f"/etc/apache2/sites-available/{d.site(role)}.conf", text)
        self.cmd("apache", f"a2ensite -q {d.site('a1')} {d.site('a2')}", allow_error=True)
        self._restart("apache", "apache2")

    def _solve_part3(self):
        d = self.data
        n = d.site("a3")
        self.file("apache", f"/etc/apache2/sites-available/{n}.conf", self.sol_apache_a3())
        self.cmd("apache", f"htpasswd -c -b -B /etc/apache2/htpasswd-{n} {EDITOR} '{d.editor_password}' 2>&1; "
                           f"a2enmod -q rewrite headers; a2ensite -q {n}", allow_error=True)
        self._restart("apache", "apache2")

    def _switch_apache_to_event(self, machine: str):
        self.cmd(machine, "a2dismod -q php8.4 mpm_prefork 2>/dev/null; a2enmod -q mpm_event", allow_error=True)

    def _solve_part4(self):
        n = self.data.site("a4")
        self.file("apache", f"/etc/apache2/sites-available/{n}.conf", self.sol_apache_a4())
        self.file("apache", f"{FPM_CONF}/conf.d/99-webnest.ini", self.sol_fpm_ini())
        self._switch_apache_to_event("apache")
        self.cmd("apache", f"a2enmod -q proxy_fcgi setenvif; a2enconf -q {FPM_UNIT}; a2ensite -q {n}; "
                           f"systemctl enable {FPM_UNIT} 2>&1 | tail -1", allow_error=True)
        self._restart("apache", FPM_UNIT, "apache2")

    def _solve_bonus_https(self):
        n = self.data.site("a1")
        self.file("apache", f"/etc/apache2/sites-available/{n}-ssl.conf", self.sol_apache_a1_ssl())
        self._switch_apache_to_event("apache")
        self.cmd("apache", f"a2enmod -q ssl http2 headers; a2ensite -q {n}-ssl", allow_error=True)
        self._restart("apache", "apache2")

    def _solve_part5(self):
        d = self.data
        self.cmd("nginx", "rm -f /etc/nginx/sites-enabled/default")
        self.file("nginx", "/etc/nginx/conf.d/00-default.conf", self.sol_nginx_default())
        for role in ("n1", "n2"):
            self.file("nginx", f"/etc/nginx/conf.d/{d.site(role)}.conf", self.sol_nginx_static(role))
        self.cmd("nginx", "systemctl enable nginx 2>&1 | tail -1", allow_error=True)
        self._restart("nginx", "nginx")

    def _solve_part6(self):
        n = self.data.site("n3")
        self.cmd("nginx", f"id -u {n} >/dev/null 2>&1 || useradd --system --no-create-home "
                          f"--shell /usr/sbin/nologin {n}", allow_error=True)
        self.file("nginx", f"{FPM_CONF}/pool.d/{n}.conf", self.sol_fpm_pool())
        self.file("nginx", f"/etc/nginx/conf.d/{n}.conf", self.sol_nginx_n3())
        self.cmd("nginx", f"systemctl enable {FPM_UNIT} 2>&1 | tail -1", allow_error=True)
        self._restart("nginx", FPM_UNIT, "nginx")

    def _solve_part7(self):
        self.file("db", "/etc/mysql/mariadb.conf.d/60-network.cnf", self.sol_db_cnf())
        self.cmd("db", "systemctl start mariadb; " + sql_cmd(self.sol_db_sql().splitlines())
                 + f"; mariadb {SHOP_DB} < /root/shop.sql; "
                       "systemctl enable mariadb 2>&1 | tail -1", timeout=90, allow_error=True)
        self._restart("db", "mariadb")

    def _solve_part8(self, hardened: bool = False):
        self.cmd("cms", "systemctl enable --now mariadb 2>&1 | tail -1; "
                        + sql_cmd(self.sol_wp_sql().splitlines()), timeout=90, allow_error=True)
        self.cmd("cms", f"rm -rf {BLOG_ROOT} && cp -a /usr/share/wordpress {BLOG_ROOT} && "
                        f"rm -f {BLOG_ROOT}/wp-config.php {BLOG_ROOT}/.htaccess && mkdir -p {UPLOADS} && "
                        f"chown www-data:www-data {UPLOADS}", allow_error=True)
        self.file("cms", f"{BLOG_ROOT}/wp-config.php", self.sol_wp_config(hardened))
        self.file("cms", f"{BLOG_ROOT}/.htaccess", self.sol_wp_htaccess())
        self.file("cms", "/etc/apache2/sites-available/blog.conf", self.sol_apache_blog())
        self.file("cms", "/root/wp-install.php", self.wp_install_script(), permissions=0o600)
        self._switch_apache_to_event("cms")
        self.cmd("cms", f"a2enmod -q proxy_fcgi setenvif rewrite; a2enconf -q {FPM_UNIT}; a2ensite -q blog; "
                        f"systemctl enable {FPM_UNIT} apache2 2>&1 | tail -1", allow_error=True)
        self.cmd("cms", "php /root/wp-install.php 2>&1 | tail -3", step=2, timeout=120, allow_error=True)
        self._restart("cms", FPM_UNIT, "apache2")

    def _solve_bonus_hardening(self):
        self.file("cms", f"{BLOG_ROOT}/wp-config.php", self.sol_wp_config(hardened=True))
        self.file("cms", "/etc/apache2/conf-available/blog-hardening.conf", self.sol_apache_blog_hardening())
        self.cmd("cms", f"chown root:www-data {BLOG_ROOT}/wp-config.php && chmod 640 {BLOG_ROOT}/wp-config.php; "
                        "a2enconf -q blog-hardening", allow_error=True)
        self._restart("cms", "apache2")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (Apache service and global settings)",
                                                  fr="Partie 1 : solution (service Apache et réglages globaux)"))
    def solve_part1(self):
        self._solve_part1()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (Apache name-based virtual hosts)",
                                                  fr="Partie 2 : solution (hôtes virtuels Apache par nom)"))
    def solve_part2(self):
        self._solve_part2()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (directories, authentication, .htaccess)",
                                                  fr="Partie 3 : solution (répertoires, authentification, .htaccess)"))
    def solve_part3(self):
        self._solve_part3()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (PHP-FPM behind Apache)",
                                                  fr="Partie 4 : solution (PHP-FPM derrière Apache)"))
    def solve_part4(self):
        self._solve_part4()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (nginx server blocks)",
                                                  fr="Partie 5 : solution (blocs server de nginx)"))
    def solve_part5(self):
        self._solve_part5()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (nginx and a PHP-FPM pool)",
                                                  fr="Partie 6 : solution (nginx et un pool PHP-FPM)"))
    def solve_part6(self):
        self._solve_part6()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (MariaDB server)",
                                                  fr="Partie 7 : solution (serveur MariaDB)"))
    def solve_part7(self):
        self._solve_part7()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 8: solution (WordPress on MariaDB)",
                                                  fr="Partie 8 : solution (WordPress sur MariaDB)"))
    def solve_part8(self):
        self._solve_part8()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (HTTPS, HSTS and HTTP/2 on Apache)",
                                                  fr="Bonus : solution (HTTPS, HSTS et HTTP/2 sur Apache)"))
    def solve_bonus_https(self):
        self._solve_bonus_https()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (WordPress hardening, after part 8)",
                                                  fr="Bonus : solution (durcissement de WordPress, après la partie 8)"))
    def solve_bonus_hardening(self):
        self._solve_bonus_hardening()
        self._flush_restarts()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and both bonuses, forms filled.",
                              fr="Solution de référence : toutes les parties et les deux bonus, formulaires remplis."))
    def final(self):
        """Reference solution of every part, bonuses included: every grade element is at its maximum
        once the state has run (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_bonus_https()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_part8(hardened=True)
        self._solve_bonus_hardening()
        self._flush_restarts()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _choices(values) -> str:
    return "|".join(values)


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def grade(self):
        d = self.get_data()
        ns = self.net_scheme
        t = d.tokens
        A, N, D, C = d.ip("apache"), d.ip("nginx"), d.ip("db"), d.ip("cms")
        a1, a2, a3, a4 = d.site("a1"), d.site("a2"), d.site("a3"), d.site("a4")
        n1, n2, n3 = d.site("n1"), d.site("n2"), d.site("n3")
        blog = d.blog_host()

        def get(url, ip, port=80, step=1, **options):
            return http_request(self, "probe", url, ip, port, step=step, max_time=8, **options)

        def run(machine, command, step=1, timeout=20):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # apache: parts 1-4, bonus HTTPS
        a_units = run("apache", units_cmd(["apache2", FPM_UNIT]))
        a_configtest = run("apache", APACHE_CONFIGTEST_CMD)
        a_sites = run("apache", APACHE_SITES_CMD)
        a_modules = parse_apache_modules(run("apache", APACHE_MODULES_CMD))
        p1_home = get(f"http://{A}/", A)
        p1_missing = get(f"http://{A}/sre-missing-{t['missing']}.html", A)
        r_a1 = get(f"http://www.{a1}.test/", A)
        r_a1_alias = get(f"http://{a1}.test/", A)
        r_a2 = get(f"http://www.{a2}.test/", A)
        r_a2_bare = get(f"http://{a2}.test/about.html", A)
        r_a_unknown = get(f"http://www.unknown-{t['unknown']}.test/", A)
        a1_nonce = parse_nonce(run("probe", nonce_request_cmd(f"http://www.{a1}.test/", A)))
        a1_log = run("apache", log_tail_cmd(f"/var/log/apache2/{a1}-access.log"), step=2)
        r_a3 = get(f"http://www.{a3}.test/", A)
        r_private = get(f"http://www.{a3}.test/private/", A)
        r_private_ok = get(f"http://www.{a3}.test/private/", A, user=(EDITOR, d.editor_password))
        r_private_bad = get(f"http://www.{a3}.test/private/", A, user=(EDITOR, d.editor_password + "x"))
        auth_files = parse_directive_paths(run("apache", directive_paths_cmd("AuthUserFile", "/etc/apache2",
                                                                             f"/var/www/{a3}")))
        r_files = get(f"http://www.{a3}.test/files/", A)
        r_files_item = get(f"http://www.{a3}.test/files/{FILES_ITEM}", A)
        r_old = get(f"http://www.{a3}.test/old-prices", A)
        r_a3_404 = get(f"http://www.{a3}.test/no-such-page-{t['missing']}", A)
        r_a4 = get(f"http://www.{a4}.test/", A)
        r_tls = get(f"https://www.{a1}.test/", A, 443, cacert=CA_FILE, http2=True)
        # nginx: parts 5-6
        n_units = run("nginx", units_cmd(["nginx", FPM_UNIT]))
        n_conf = run("nginx", "nginx -T 2>&1")
        r_n1 = get(f"http://www.{n1}.test/", N)
        r_n2 = get(f"http://www.{n2}.test/", N)
        r_n1_bare = get(f"http://{n1}.test/about.html", N)
        r_n_unknown = get(f"http://www.unknown-{t['unknown']}.test/", N)
        r_n_ip = get(f"http://{N}/", N)
        n1_nonce = parse_nonce(run("probe", nonce_request_cmd(f"http://www.{n1}.test/", N)))
        n1_log = run("nginx", log_tail_cmd(f"/var/log/nginx/{n1}.access.log"), step=2)
        r_n3 = get(f"http://www.{n3}.test/", N)
        r_n3_route = get(f"http://www.{n3}.test/products/42", N)
        r_n3_shell = get(f"http://www.{n3}.test/uploads/shell.php", N)
        r_n3_git = get(f"http://www.{n3}.test/.git/config", N)
        # db: part 7
        db_units = run("db", units_cmd(["mariadb"]))
        db_listeners = parse_ss_listeners(run("db", ssh_listener_cmd()))
        db_sections = parse_sections(run("db", sql_cmd(sections_sql({
            "users": "SELECT user, host FROM mysql.user",
            "databases": "SHOW DATABASES",
            "charset": ("SELECT DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA "
                        f"WHERE SCHEMA_NAME = {sql_str(SHOP_DB)}"),
            "count": f"SELECT COUNT(*) FROM {SHOP_DB}.products",
            "token": f"SELECT name FROM {SHOP_DB}.products WHERE id = {d.shop_token_id}",
            **privileges_sql(SHOP_USER),
        }), force=True)))
        shop_query = sql_cmd(f"SELECT name FROM products WHERE id = {d.shop_token_id}", user=SHOP_USER,
                             password=d.shop_password, host=D, database=SHOP_DB)
        app_sql = parse_sql(run("nginx", shop_query))
        far_sql = parse_sql(run("probe", shop_query))
        # cms: part 8, bonus hardening
        cms_units = run("cms", units_cmd(["mariadb"]))
        wp_conn = parse_sql(run("cms", sql_cmd("SELECT 1", user=WP_USER, password=d.wp_password, host="localhost",
                                               database=WP_DB)))
        wp_sections = parse_sections(run("cms", sql_cmd(sections_sql({
            "options": (f"SELECT option_name, option_value FROM {WP_DB}.wp_options WHERE option_name IN "
                        "('siteurl', 'home', 'blogname', 'permalink_structure')"),
            "admin": (f"SELECT m.meta_value FROM {WP_DB}.wp_users u JOIN {WP_DB}.wp_usermeta m ON m.user_id = u.ID "
                      f"AND m.meta_key = 'wp_capabilities' WHERE u.user_login = {sql_str(d.wp_admin)}"),
            "post": (f"SELECT post_name FROM {WP_DB}.wp_posts WHERE post_type = 'post' AND post_status = 'publish' "
                     f"AND post_title = {sql_str(d.post_title)} AND post_content LIKE {sql_str('%' + t['post'] + '%')}"),
            **privileges_sql(WP_USER),
        }), force=True)))
        r_blog = get(f"http://{blog}/", C)
        r_post = get(f"http://{blog}/{d.post_slug}/", C)
        login = parse_wp_login(run("probe", wp_login_cmd(f"http://{blog}", C, d.wp_admin, d.wp_admin_password),
                                   timeout=45))
        r_xmlrpc = get(f"http://{blog}/xmlrpc.php", C, method="POST", data="")
        wp_config_mode = parse_file_mode(run("cms", file_mode_cmd(f"{BLOG_ROOT}/wp-config.php")))
        upload_created = "CREATED" in run("cms", upload_probe_cmd(UPLOADS, UPLOAD_PROBE, d.salts["upload"]))
        r_upload = get(f"http://{blog}/wp-content/uploads/{UPLOAD_PROBE}", C, step=2)
        run("cms", upload_probe_remove_cmd(UPLOADS, UPLOAD_PROBE), step=3)

        # -- the session ---------------------------------------------------------
        self.question_dummy(
            title=tr("WebNest: this session"),
            hash="8cbe3d2e9f9e0605",
            description=tr("""
You are the new administrator of **WebNest**, a small hosting company. Its servers are on the network
`{net}`, all reachable from your workstation `client`:

| machine | address | role |
|---|---|---|
| `client` | {client} | your workstation: `curl`, `firefox`; every site name is in its `/etc/hosts` |
| `apache` | {apache} | Apache 2.4 (parts 1 to 4, bonus HTTPS) |
| `nginx` | {nginx} | nginx 1.30 (parts 5 and 6); also the application server of the shop (part 7) |
| `db` | {db} | MariaDB 11.8, the database server of the shop (part 7) |
| `cms` | {cms} | WordPress 6.8 and MariaDB for the blog of a customer (part 8, bonus hardening) |

The sites of the customers (their files are already in `/var/www/<name>/` of their server):

| site | server | part |
|---|---|---|
| `www.{a1}.test` and `{a1}.test` | apache | 2 (and the bonus HTTPS) |
| `www.{a2}.test` and `{a2}.test` | apache | 2 |
| `www.{a3}.test` | apache | 3 |
| `www.{a4}.test` | apache | 4 |
| `www.{n1}.test` and `{n1}.test` | nginx | 5 |
| `www.{n2}.test` | nginx | 5 |
| `www.{n3}.test` | nginx | 6 |
| `{blog}` | cms | 8 (and the bonus hardening) |

Accounts given to you:

| where | account | password |
|---|---|---|
| part 3, `/private/` of `www.{a3}.test` | `{editor}` | `{editor_pw}` |
| part 7, MariaDB on `db` | `{shop_user}` | `{shop_pw}` |
| part 8, MariaDB on `cms` | `{wp_user}` | `{wp_pw}` |
| part 8, administrator of WordPress | `{admin}` | `{admin_pw}` |

**How to work.**

- Every part has its own sites or its own machine: do them in any order; a part done gives all its points,
  whatever the state of the others.
- On every server the daemons are installed but **stopped and not enabled**: starting them, and making them
  start at boot (`systemctl enable --now ...`), is part of the work.
- From `client`, `curl -i http://www.{a1}.test/` shows the status, the headers and the page;
  `curl --connect-to ::<address>: http://<any name>/` sends any name to any server (section @@ref:http@@).
  `firefox` opens the sites too (the WordPress installer).
- After a change: test the configuration (`apache2ctl configtest`, `nginx -t`), then `systemctl reload`.

**What the evaluation does.** It sends requests from a hidden machine of the network, reads the state of
the servers (`systemctl`, `apache2ctl -S` and `-M`, `nginx -T`, SQL queries as root through the unix
socket), logs in to WordPress with the administrator account, and, for the bonus of part 8, drops
`wp-content/uploads/sre-probe.php` in the blog for a few seconds.
""").format(net=d.nets.lan, client=d.ip("client"), apache=A, nginx=N, db=D, cms=C, a1=a1, a2=a2, a3=a3, a4=a4,
            n1=n1, n2=n2, n3=n3, blog=blog, editor=EDITOR, editor_pw=d.editor_password, shop_user=SHOP_USER,
            shop_pw=d.shop_password, wp_user=WP_USER, wp_pw=d.wp_password, admin=d.wp_admin,
            admin_pw=d.wp_admin_password)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution. The state `final` applies every part and
both bonuses (100 + 8, the forms through the cheat answers); `solve_part1` to `solve_part8`,
`solve_bonus_https` and `solve_bonus_hardening` (after part 8) apply one part each. The parts are graded
independently: one site or one machine each. The servers can take a minute to settle after `final`
(PHP's opcache revalidates `wp-config.php` after 2 s, WordPress is installed at step 2).
""")),
        )

        # -- part 1 ---------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Apache: the service and the global settings"))
        q1_answers = {"p1_status": "403"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Apache: the service and the global settings"),
            hash="b0964a755df8e7bd",
            description=tr("""
Sections @@ref:apache@@ and @@ref:apache-global@@. On `apache`:

1. Start Apache and make it start at boot.
2. Give Apache a global name, `ServerName apache.webnest.test`: `apache2ctl configtest` must no longer print
   the warning AH00558.
3. Hide the version: the `Server` header must be just `Apache`, and the error pages must not show the
   signature of the server.
4. WebNest's placeholder page is in `{root}/` (`index.html`). Make this directory the `DocumentRoot` of
   the default site (`000-default.conf`): `http://{apache}/` must show it.
""").format(root=DEFAULT_ROOT, apache=A)
            + hint(tr("""
**Hint 1.** The commands and the files of Apache are in section @@ref:apache@@. Section
@@ref:apache-global@@ has one paragraph per step: the global name, the two directives that hide the
version, and the block that opens a directory outside `/var/www`.
"""))
            + hint(tr("""
**Hint 2.**

- A file of `conf-available/` does nothing until `a2enconf`, and the last value read wins: the version
  stays in the header when your file is read before `security.conf`. A name that comes after it in
  alphabetical order avoids this.
- Two places to look at for the version: the header (`curl -I`) and the bottom of an error page (`curl`
  of a page that does not exist). One directive for each.
- Change `DocumentRoot` first and reload: look at the answer and at the end of
  `/var/log/apache2/error.log` before you open the directory, the question under the text is about this
  moment.
- A `ServerName` written in the default site is not the global one: `apache2ctl configtest` goes on
  printing AH00558.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `apache`, `systemctl enable --now apache2`, then the file
`/etc/apache2/sites-available/000-default.conf`:

```apache
{site}```

`systemctl reload apache2` (answer the question now), then the file
`/etc/apache2/conf-available/webnest.conf`:

```apache
{conf}```

and:

```
a2enconf webnest
systemctl reload apache2
```
""").format(conf=ns.sol_apache_global(), site=ns.sol_apache_default_site()), level=3)
            + instructor(tr("""
**Solution.** `systemctl enable --now apache2`, then a configuration file of our own, read after
`security.conf` (alphabetical order), with the global name, the two directives that hide the version and
the access to `/srv/www/`:

```apache
{global_conf}
```

`a2enconf webnest`; in `000-default.conf`, `DocumentRoot {root}`; `apache2ctl configtest`
(`Syntax OK`, no AH00558), `systemctl reload apache2`. Before the `<Directory /srv/www/>` block, the page
answers **403** (`AH01630: client denied by server configuration` in `error.log`): `apache2.conf` only
grants `/var/www` and `/usr/share`. `curl -I http://{apache}/` shows `Server: Apache`.
""").format(global_conf=ns.sol_apache_global().rstrip(), root=DEFAULT_ROOT, apache=A))
            + tr("""
**Question.** Change the `DocumentRoot` first and reload Apache *before* allowing the directory: which status
does `http://{apache}/` get? @@{{p1_status:>{choices}}}@@
""").format(apache=A, choices=_choices(P1_CHOICES))
            + hint(tr("""
**Hint 1.** The number on the first line of `curl -i http://{apache}/`, from `client`. Directory already
open? Comment out its `<Directory>` block, reload, read the number, and put the block back. The table of
section @@ref:http@@ gives the meaning of the codes.
""").format(apache=A)),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        apache = unit_state(a_units, "apache2")
        apache_answers = p1_home.code is not None
        self.add_grade_element(title=no_tr("apache_service"), max_grade=2, grade_part=part1,
                               grade=2 * int(apache.active and apache.enabled and apache_answers),
                               description=tr("Apache is running and enabled at boot"))
        self.add_grade_element(title=no_tr("apache_servername"), max_grade=1, grade_part=part1,
                               grade=int(apache_answers and configtest_ok(a_configtest)
                                         and not servername_warning(a_configtest)),
                               description=tr("a global ServerName: no AH00558 warning"))
        self.add_grade_element(title=no_tr("apache_server_tokens"), max_grade=1, grade_part=part1,
                               grade=int(p1_home.header("server") == "Apache"),
                               description=tr("the Server header is just Apache (ServerTokens Prod)"))
        self.add_grade_element(title=no_tr("apache_signature"), max_grade=1, grade_part=part1,
                               grade=int(p1_missing.code == 404 and "Server at" not in p1_missing.body),
                               description=tr("no signature on the error pages (ServerSignature Off)"))
        self.add_grade_element(title=no_tr("apache_docroot"), max_grade=2, grade_part=part1,
                               grade=2 * int(p1_home.code == 200 and t["default"] in p1_home.body),
                               description=tr("the default site serves /srv/www/default"))
        self.add_grade_element(title=no_tr("answer_p1_status"), max_grade=1, grade_part=part1,
                               grade=int((q1.get("p1_status") or "").strip() == "403"),
                               description=tr("the status of a DocumentRoot not granted"))

        # -- part 2 ---------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Apache: name-based virtual hosts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Apache: name-based virtual hosts"),
            hash="6ad94471fad7f437",
            description=tr("""
Section @@ref:vhosts@@. Two customers move to `apache`; their files are in `/var/www/{a1}/` and
`/var/www/{a2}/`.

1. `www.{a1}.test` serves `/var/www/{a1}/`; the bare name `{a1}.test` gives the same site (an alias).
2. `www.{a2}.test` serves `/var/www/{a2}/`; the bare name `{a2}.test` answers a permanent redirect (301) to
   `http://www.{a2}.test/`, the rest of the path kept (`/about.html` → `http://www.{a2}.test/about.html`).
3. Each site has its own file in `/etc/apache2/sites-available/`, `{a1}.conf` and `{a2}.conf`, enabled with
   `a2ensite`.
4. The requests to `www.{a1}.test` are logged in `/var/log/apache2/{a1}-access.log`.
5. A request with a name that Apache does not know must not land on a customer's site: it still gets the
   default site (keep `000-default.conf` first).
""").format(a1=a1, a2=a2)
            + hint(tr("""
**Hint 1.** Section @@ref:vhosts@@ has the two models you need: a site with an alias and its own log,
and the redirect of a bare name in a second `<VirtualHost>`. It also says which site receives an unknown
name.
"""))
            + hint(tr("""
**Hint 2.**

- `apache2ctl -S` shows what Apache understood: each name, with the file and the line it comes from. A
  name missing there has a file that is not enabled, or a typing mistake in `ServerName`.
- The page of WebNest instead of a customer's: no virtual host has this name, or Apache was not
  reloaded.
- `{a1}.test` is another name of the same site, `{a2}.test` a site of its own that only redirects: an
  alias in both would answer 200 for the second one too.
- `curl -I http://{a2}.test/about.html` must show 301 and the whole path in `Location:`; end the URL of
  `Redirect` with `/`. For the unknown name:
  `curl -i --connect-to ::{apache}: http://www.nosuchsite.test/`.
""").format(a1=a1, a2=a2, apache=A), level=2)
            + hint(tr("""
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a1}.conf`:

```apache
{conf_a1}```

the file `/etc/apache2/sites-available/{a2}.conf`:

```apache
{conf_a2}```

then:

```
systemctl enable --now apache2
a2ensite {a1} {a2}
systemctl reload apache2
```
""").format(a1=a1, a2=a2, conf_a1=ns.sol_apache_a1(), conf_a2=ns.sol_apache_a2()), level=3)
            + instructor(tr("""
**Solution.**

```apache
{conf_a1}
```

```apache
{conf_a2}
```

`systemctl enable --now apache2` (if part 1 is not done), `a2ensite {a1} {a2}`, `apache2ctl configtest`,
`systemctl reload apache2`; `apache2ctl -S` lists both names with their files. Test:
`curl -i http://{a2}.test/about.html` (301 and `Location:`),
`curl -i --connect-to ::{apache}: http://www.nosuchsite.test/` (the default site).
""").format(conf_a1=ns.sol_apache_a1().rstrip(), conf_a2=ns.sol_apache_a2().rstrip(), a1=a1, a2=a2, apache=A)),
        )
        vhosts = parse_apache_vhosts(a_sites)
        enabled = parse_enabled_sites(a_sites)
        a1_ok = r_a1.code == 200 and t["a1"] in r_a1.body
        # what any customer site of apache shows (a4: its PHP page run, or its source)
        customer_marks = (t["a1"], t["a2"], t["a3"], d.salts["a4"], sha256_hex(d.salts["a4"]))
        a2_ok = r_a2.code == 200 and t["a2"] in r_a2.body

        def site_file_ok(name):
            vhost = find_vhost(vhosts, f"www.{name}.test")
            path = f"/etc/apache2/sites-enabled/{name}.conf"
            return (vhost is not None and vhost.file == path
                    and enabled.get(path) == f"/etc/apache2/sites-available/{name}.conf")

        self.add_grade_element(title=no_tr("vhost_a1"), max_grade=2, grade_part=part2, grade=2 * int(a1_ok),
                               description=tr("www.{a1}.test serves its site").format(a1=a1))
        self.add_grade_element(title=no_tr("vhost_a1_alias"), max_grade=1, grade_part=part2,
                               grade=int(r_a1_alias.code == 200 and t["a1"] in r_a1_alias.body),
                               description=tr("{a1}.test gives the same site").format(a1=a1))
        self.add_grade_element(title=no_tr("vhost_a2"), max_grade=2, grade_part=part2, grade=2 * int(a2_ok),
                               description=tr("www.{a2}.test serves its site").format(a2=a2))
        self.add_grade_element(title=no_tr("vhost_a2_redirect"), max_grade=2, grade_part=part2,
                               grade=2 * int(r_a2_bare.code == 301 and r_a2_bare.header("location")
                                             == f"http://www.{a2}.test/about.html"),
                               description=tr("{a2}.test redirects permanently to www, path kept").format(a2=a2))
        self.add_grade_element(title=no_tr("vhost_site_files"), max_grade=2, grade_part=part2,
                               grade=int(site_file_ok(a1)) + int(site_file_ok(a2)),
                               description=tr("one file per site in sites-available, enabled with a2ensite"))
        self.add_grade_element(title=no_tr("vhost_a1_log"), max_grade=2, grade_part=part2,
                               grade=2 * int(a1_ok and nonce_logged(a1_log, a1_nonce)),
                               description=tr("the requests to www.{a1}.test in their own access log").format(a1=a1))
        self.add_grade_element(title=no_tr("vhost_unknown_name"), max_grade=1, grade_part=part2,
                               grade=int(a1_ok and a2_ok and r_a_unknown.code in (200, 403)
                                         and not any(mark in r_a_unknown.body for mark in customer_marks)),
                               description=tr("an unknown name gets the default site, not a customer's"))

        # -- part 3 ---------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Apache: directories, authentication and .htaccess"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Apache: directories, authentication and .htaccess"),
            hash="3bd3d5598158f261",
            description=tr("""
Section @@ref:directories@@. The customer `www.{a3}.test` (files in `/var/www/{a3}/`) needs more than a plain
site. Create its virtual host, then:

1. `/private/` is for the staff: HTTP Basic authentication, a realm of your choice, one account `{editor}`
   with the password `{editor_pw}`. The password file must not be under `/var/www` (it must never be
   downloadable).
2. `/files/` holds documents to download, but its list must not be shown: the directory itself answers
   403, its files stay available (`/files/{item}`).
3. The customer manages a few rules in their own `.htaccess` (already in `/var/www/{a3}/`: do not change
   it): an error page for 404, a redirect of `/old-prices`, a header `X-Customer`. Make Apache honour it:
   the directives it uses must be allowed in this directory and their modules enabled (otherwise the whole
   site answers 500).
""").format(a3=a3, editor=EDITOR, editor_pw=d.editor_password, item=FILES_ITEM)
            + hint(tr("""
**Hint 1.** Section @@ref:directories@@: the block of the Basic authentication and `htpasswd`, `Options`
for the listing, the table of `AllowOverride`. Read the `.htaccess` of the customer first: its
directives tell you the class to allow and the modules to enable.
"""))
            + hint(tr("""
**Hint 2.**

- A 500 on the whole site: the last line of `/var/log/apache2/error.log` names the directive.
  `Invalid command` means that its module is missing (there are two to enable), `not allowed here` that
  `AllowOverride` does not list its class.
- No error, but `/old-prices` answers 404: the `.htaccess` is not read at all, `AllowOverride` is still
  `None` for this directory.
- 401 without a password is right; a 500 with the password is a wrong path in `AuthUserFile`
  (`Could not open password file`).
- The three rules go into three `<Directory>` blocks, one per directory, with their full path.
  `htpasswd -c` creates the file, and overwrites it the second time.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `apache` (password `{editor_pw}`, asked twice):

```
htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}
```

the file `/etc/apache2/sites-available/{a3}.conf`:

```apache
{conf}```

then:

```
a2enmod rewrite headers
a2ensite {a3}
systemctl enable apache2
systemctl restart apache2
```
""").format(a3=a3, editor=EDITOR, editor_pw=d.editor_password, conf=ns.sol_apache_a3()), level=3)
            + instructor(tr("""
**Solution.** `htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}` (password `{editor_pw}`),
`a2enmod rewrite headers`, then:

```apache
{conf}
```

`AllowOverride FileInfo` covers `ErrorDocument`, `RewriteEngine` / `RewriteRule` and `Header` (`All` works
too). `a2ensite {a3}`, `systemctl restart apache2` (new modules). Tests: `curl -i
http://www.{a3}.test/private/` (401), `curl -u {editor}:{editor_pw} ...` (200), `curl -i
http://www.{a3}.test/files/` (403), `curl -i http://www.{a3}.test/old-prices` (301 to `/prices.html`).
""").format(a3=a3, editor=EDITOR, editor_pw=d.editor_password, conf=ns.sol_apache_a3().rstrip())),
        )
        a3_ok = r_a3.code == 200 and t["a3"] in r_a3.body
        private_ok = (r_private_ok.code == 200 and t["private"] in r_private_ok.body and r_private_bad.code == 401)
        self.add_grade_element(title=no_tr("dir_vhost"), max_grade=2, grade_part=part3, grade=2 * int(a3_ok),
                               description=tr("www.{a3}.test serves its site").format(a3=a3))
        self.add_grade_element(title=no_tr("dir_auth_required"), max_grade=2, grade_part=part3,
                               grade=2 * int(r_private.code == 401
                                             and "basic" in r_private.header("www-authenticate").lower()),
                               description=tr("/private/ asks for a Basic authentication"))
        self.add_grade_element(title=no_tr("dir_auth_account"), max_grade=2, grade_part=part3,
                               grade=2 * int(private_ok),
                               description=tr("the account {editor} gets in, a wrong password does not")
                               .format(editor=EDITOR))
        self.add_grade_element(title=no_tr("dir_password_file"), max_grade=1, grade_part=part3,
                               grade=int(private_ok and bool(auth_files)
                                         and not any(p.startswith("/var/www") for p in auth_files)),
                               description=tr("the password file is outside /var/www"))
        self.add_grade_element(title=no_tr("dir_no_listing"), max_grade=2, grade_part=part3,
                               grade=2 * int(a3_ok and r_files.code == 403 and r_files_item.code == 200),
                               description=tr("/files/ is not listed, its files are served"))
        self.add_grade_element(title=no_tr("htaccess_rewrite"), max_grade=1, grade_part=part3,
                               grade=int(r_old.code == 301 and r_old.header("location").endswith("/prices.html")),
                               description=tr("the RewriteRule of the .htaccess works"))
        self.add_grade_element(title=no_tr("htaccess_header"), max_grade=1, grade_part=part3,
                               grade=int(a3_ok and r_a3.header("x-customer") == t["customer"]),
                               description=tr("the Header of the .htaccess works"))
        self.add_grade_element(title=no_tr("htaccess_error_page"), max_grade=1, grade_part=part3,
                               grade=int(r_a3_404.code == 404 and t["notfound"] in r_a3_404.body),
                               description=tr("the ErrorDocument of the .htaccess works"))

        # -- part 4 ---------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — PHP through PHP-FPM on Apache"))
        self.question_dummy(
            section=self.section(0),
            title=tr("PHP through PHP-FPM on Apache"),
            hash="9f507b01a85e747d",
            description=tr("""
Section @@ref:php@@. The customer `www.{a4}.test` runs PHP (`/var/www/{a4}/index.php`: a test page printing
how PHP runs). Today Apache runs PHP inside its own processes (mod_php, MPM `prefork`). Move to PHP-FPM:

1. Create the virtual host of `www.{a4}.test` (`DocumentRoot /var/www/{a4}`).
2. Start PHP-FPM (`{fpm}`) and make it start at boot.
3. Apache hands the PHP scripts to PHP-FPM (`mod_proxy_fcgi`): the test page must say `SAPI=fpm-fcgi`.
4. mod_php disabled, Apache on the MPM `event`.
5. The customer needs, in PHP-FPM: `memory_limit` = `256M`, `upload_max_filesize` = `32M` (with a
   `post_max_size` at least as large), `date.timezone` = `Europe/Paris`. The test page shows the values
   PHP-FPM uses.
""").format(a4=a4, fpm=FPM_UNIT)
            + hint(tr("""
**Hint 1.** Section @@ref:php@@: the five commands that move Apache to PHP-FPM are under the paragraph
about the MPM; the table of the configuration files says which directory PHP-FPM reads. The virtual host
is a plain one (section @@ref:vhosts@@).
"""))
            + hint(tr("""
**Hint 2.**

- Disable first, enable next: `a2enmod mpm_event` refuses as long as `mpm_prefork` is there, and
  `mpm_prefork` stays as long as mod_php needs it (`proceed due to conflicts`,
  `need to be disabled first`).
- After a change of MPM, **restart**: a `reload` stops Apache for good
  (`The MPM cannot be changed during restart` in `error.log`), `systemctl restart apache2` starts it
  again.
- The page shows its PHP source: mod_php is gone, but no handler replaces it (`a2enconf`). A 503 with
  `failed to make connection to backend`: PHP-FPM is not running.
- The test page prints the values that count. Still 128M or 2M: the setting is in the files of `cli` or
  `apache2`, or PHP-FPM was not restarted.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a4}.conf`:

```apache
{conf}```

the file `{dir}/conf.d/99-webnest.ini`:

```ini
{ini}```

then:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
a2ensite {a4}
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```
""").format(a4=a4, fpm=FPM_UNIT, conf=ns.sol_apache_a4(), ini=ns.sol_fpm_ini(), dir=FPM_CONF), level=3)
            + instructor(tr("""
**Solution.**

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
systemctl enable --now {fpm}
```

```apache
{conf}
```

```ini
{ini}
```

`a2ensite {a4}`, `systemctl restart {fpm} apache2`. `curl http://www.{a4}.test/` shows `SAPI=fpm-fcgi` and
the values; `apache2ctl -M | grep mpm` shows `mpm_event_module`. The settings written in
`/etc/php/8.4/cli/` or `apache2/` do not reach PHP-FPM.
""").format(fpm=FPM_UNIT, conf=ns.sol_apache_a4().rstrip(), ini=ns.sol_fpm_ini().rstrip(), a4=a4)),
        )
        php_a4 = r_a4.code == 200 and r_a4.field("HASH") == sha256_hex(d.salts["a4"])
        fpm_a4 = php_a4 and r_a4.field("SAPI") == "fpm-fcgi"
        fpm_apache = unit_state(a_units, FPM_UNIT)
        upload = ini_bytes(r_a4.field("UPLOAD_MAX"))
        post = ini_bytes(r_a4.field("POST_MAX"))
        self.add_grade_element(title=no_tr("php_runs"), max_grade=2, grade_part=part4, grade=2 * int(php_a4),
                               description=tr("www.{a4}.test runs its PHP page").format(a4=a4))
        self.add_grade_element(title=no_tr("fpm_running"), max_grade=1, grade_part=part4,
                               grade=int(fpm_apache.active), description=tr("PHP-FPM is running"))
        self.add_grade_element(title=no_tr("fpm_enabled"), max_grade=1, grade_part=part4,
                               grade=int(fpm_apache.enabled), description=tr("PHP-FPM is enabled at boot"))
        self.add_grade_element(title=no_tr("fpm_used"), max_grade=3, grade_part=part4, grade=3 * int(fpm_a4),
                               description=tr("the page is run by PHP-FPM (SAPI fpm-fcgi)"))
        self.add_grade_element(title=no_tr("apache_mpm_event"), max_grade=2, grade_part=part4,
                               grade=2 * int(php_a4 and "mpm_event_module" in a_modules
                                             and "php_module" not in a_modules),
                               description=tr("mod_php disabled, MPM event"))
        self.add_grade_element(title=no_tr("fpm_memory_limit"), max_grade=1, grade_part=part4,
                               grade=int(fpm_a4 and r_a4.field("MEMORY_LIMIT") == "256M"),
                               description=tr("memory_limit = 256M in PHP-FPM"))
        self.add_grade_element(title=no_tr("fpm_upload_size"), max_grade=1, grade_part=part4,
                               grade=int(fpm_a4 and upload == 32 * 1024 ** 2 and post is not None
                                         and (post >= upload or post == 0)),
                               description=tr("upload_max_filesize = 32M, post_max_size large enough"))
        self.add_grade_element(title=no_tr("fpm_timezone"), max_grade=1, grade_part=part4,
                               grade=int(fpm_a4 and r_a4.field("TZ") == "Europe/Paris"),
                               description=tr("date.timezone = Europe/Paris in PHP-FPM"))

        # -- part 5 ---------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — nginx: server blocks"))
        self.question_dummy(
            section=self.section(0),
            title=tr("nginx: server blocks"),
            hash="9d8a1190aaefc9fc",
            description=tr("""
Section @@ref:nginx@@. On `nginx`:

1. Start nginx and make it start at boot.
2. `www.{n1}.test` serves `/var/www/{n1}/`, `www.{n2}.test` serves `/var/www/{n2}/` (`try_files`: a missing
   file gives 404).
3. `{n1}.test` answers a permanent redirect to `www.{n1}.test`, path kept:
   `http://{n1}.test/about.html` → `http://www.{n1}.test/about.html`.
4. A request with an unknown name, or with the address of the server as name, gets no answer at all: the
   connection is closed (nginx's 444; `curl` says *Empty reply from server*).
5. The requests to `www.{n1}.test` are logged in `/var/log/nginx/{n1}.access.log`.
6. The `Server` header is just `nginx`, without the version.
""").format(n1=n1, n2=n2)
            + hint(tr("""
**Hint 1.** Section @@ref:nginx@@: the first example has the site with its log and the redirect of a
bare name, the paragraph about the default server has the block that answers nobody, and the list
between them has the directive that hides the version.
"""))
            + hint(tr("""
**Hint 2.**

- `nginx -t` before each reload. `a duplicate default server for 0.0.0.0:80`: the site delivered with
  the image is still in `/etc/nginx/sites-enabled/`; remove its link.
- Every request with an unknown name must end with `Empty reply from server`, and so must
  `curl http://{nginx}/`: this address is a name nobody declared.
- `curl -I http://{n1}.test/about.html`: `Location:` must keep `/about.html`. Without `$request_uri` it
  leads to the home page.
- `server_tokens` belongs to the `http` context: at the top of a file of `conf.d/`, outside every
  `server` block, it is good for all the sites.
""").format(n1=n1, nginx=N), level=2)
            + hint(tr("""
**Hint 3.** On `nginx`, three files in `/etc/nginx/conf.d/`; `00-default.conf`:

```nginx
{conf_default}```

`{n1}.conf`:

```nginx
{conf_n1}```

`{n2}.conf`:

```nginx
{conf_n2}```

then:

```
rm /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx
```
""").format(n1=n1, n2=n2, conf_default=ns.sol_nginx_default(), conf_n1=ns.sol_nginx_static("n1"),
                  conf_n2=ns.sol_nginx_static("n2")), level=3)
            + instructor(tr("""
**Solution.** `systemctl enable --now nginx`, `rm /etc/nginx/sites-enabled/default` (a second
`default_server` would be refused), then:

```nginx
{conf_default}
```

```nginx
{conf_n1}
```

```nginx
{conf_n2}
```

`nginx -t && systemctl reload nginx`. Test: `curl -i --connect-to ::{nginx}: http://www.nosuchsite.test/`
(`Empty reply from server`), `curl -i http://{n1}.test/about.html` (301).
""").format(conf_default=ns.sol_nginx_default().rstrip(), conf_n1=ns.sol_nginx_static("n1").rstrip(),
            conf_n2=ns.sol_nginx_static("n2").rstrip(), nginx=N, n1=n1)),
        )
        nginx = unit_state(n_units, "nginx")
        n1_ok = r_n1.code == 200 and t["n1"] in r_n1.body
        n2_ok = r_n2.code == 200 and t["n2"] in r_n2.body

        def closed(reply):
            return reply.code is None and reply.exit_code == 52

        self.add_grade_element(title=no_tr("nginx_service"), max_grade=1, grade_part=part5,
                               grade=int(nginx.active and nginx.enabled and r_n1.code is not None),
                               description=tr("nginx is running and enabled at boot"))
        self.add_grade_element(title=no_tr("server_n1"), max_grade=2, grade_part=part5, grade=2 * int(n1_ok),
                               description=tr("www.{n1}.test serves its site").format(n1=n1))
        self.add_grade_element(title=no_tr("server_n2"), max_grade=2, grade_part=part5, grade=2 * int(n2_ok),
                               description=tr("www.{n2}.test serves its site").format(n2=n2))
        self.add_grade_element(title=no_tr("server_n1_redirect"), max_grade=2, grade_part=part5,
                               grade=2 * int(r_n1_bare.code == 301 and r_n1_bare.header("location")
                                             == f"http://www.{n1}.test/about.html"),
                               description=tr("{n1}.test redirects permanently to www, path kept").format(n1=n1))
        self.add_grade_element(title=no_tr("server_default_444"), max_grade=2, grade_part=part5,
                               grade=2 * int(n1_ok and n2_ok and closed(r_n_unknown) and closed(r_n_ip)),
                               description=tr("unknown names and the bare address get no answer (444)"))
        self.add_grade_element(title=no_tr("server_n1_log"), max_grade=2, grade_part=part5,
                               grade=2 * int(n1_ok and nonce_logged(n1_log, n1_nonce)),
                               description=tr("the requests to www.{n1}.test in their own access log").format(n1=n1))
        self.add_grade_element(title=no_tr("nginx_server_tokens"), max_grade=1, grade_part=part5,
                               grade=int(n1_ok and r_n1.header("server") == "nginx"),
                               description=tr("the Server header is just nginx (server_tokens off)"))

        # -- part 6 ---------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — nginx and a PHP-FPM pool of its own"))
        q6_answers = {"p6_status": "502"}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("nginx and a PHP-FPM pool of its own"),
            hash="7ea9549c9f08b961",
            description=tr("""
Section @@ref:nginx-php@@. `www.{n3}.test` is a PHP application (`/var/www/{n3}/`: a front controller
`index.php` that prints how PHP runs, a directory `uploads/`, and the `.git/` the developer forgot). On
`nginx`:

1. A PHP-FPM pool of its own, `[{n3}]`, running as the system user `{n3}` (create it, without a login
   shell), listening on `{socket}`, with `open_basedir` limited to `/var/www/{n3}/` and `/tmp/`.
2. The server block of `www.{n3}.test` hands the PHP scripts to that socket, and every URL that is not a
   file to the front controller: `/products/42` shows `ROUTE=/products/42`.
3. Nothing under `/uploads/` is ever run as PHP (403 or 404), and `/.git/config` is never served.
""").format(n3=n3, socket=ns.fpm_socket())
            + hint(tr("""
**Hint 1.** The settings of a pool are at the end of section @@ref:php@@; the PHP location, the front
controller, the directories that must never run code and the creation of the system user are in section
@@ref:nginx-php@@.
"""))
            + hint(tr("""
**Hint 2.**

- The user first: `php-fpm8.4 -t` says `cannot get uid for user` as long as `{n3}` does not exist, and
  PHP-FPM does not start.
- `/var/log/nginx/error.log` tells two mistakes apart: `Permission denied`, the owner of the socket
  (`ls -l /run/php`); `No such file or directory`, a path that differs between the pool and nginx, or
  PHP-FPM not restarted.
- `File not found.` instead of the page: `SCRIPT_FILENAME` is missing, the file `fastcgi_params` does
  not set it.
- `location /uploads/` alone does not stop a script: the regular expression of PHP still wins over a
  plain prefix. `^~` and the nested location of the course do it. Try `/uploads/shell.php` (no line
  `EXECUTED=`) and `/.git/config`.
""").format(n3=n3), level=2)
            + hint(tr("""
**Hint 3.** On `nginx`:

```
useradd --system --no-create-home --shell /usr/sbin/nologin {n3}
```

the file `{dir}/pool.d/{n3}.conf`:

```ini
{pool}```

the file `/etc/nginx/conf.d/{n3}.conf`:

```nginx
{conf}```

then:

```
systemctl enable {fpm} nginx
systemctl restart {fpm} nginx
```
""").format(n3=n3, pool=ns.sol_fpm_pool(), conf=ns.sol_nginx_n3(), fpm=FPM_UNIT, dir=FPM_CONF), level=3)
            + instructor(tr("""
**Solution.** `useradd --system --no-create-home --shell /usr/sbin/nologin {n3}`, the pool:

```ini
{pool}
```

and the server block:

```nginx
{conf}
```

`systemctl restart {fpm}`, `nginx -t && systemctl reload nginx`. `curl http://www.{n3}.test/products/42`
shows `USER={n3}`, `SAPI=fpm-fcgi`, `ROUTE=/products/42`. Without `listen.owner` / `listen.group` the
socket belongs to root (or `www-data` when copied from `www.conf`) with mode 0660: nginx, which runs as
`nginx`, gets `Permission denied` and answers **502 Bad Gateway**.
""").format(n3=n3, pool=ns.sol_fpm_pool().rstrip(), conf=ns.sol_nginx_n3().rstrip(), fpm=FPM_UNIT))
            + tr("""
**Question.** nginx runs as the user `nginx`. While the socket of the pool belongs to `www-data` (or root)
with mode 0660, which status does nginx answer for a PHP page? @@{{p6_status:>{choices}}}@@
""").format(choices=_choices(P6_CHOICES))
            + hint(tr("""
**Hint 1.** Remove the two lines `listen.owner` and `listen.group` of your pool for a moment, restart
PHP-FPM and read the first line of `curl -i` on the page. The end of section @@ref:nginx-php@@ explains
this case too.
""")),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        php_n3 = r_n3.code == 200 and r_n3.field("HASH") == sha256_hex(d.salts["n3"])
        # fastcgi_pass to the socket itself, or to an upstream whose only server it is
        pool_socket = [f"unix:{ns.fpm_socket()}"]
        upstreams = {name: [member["address"] for member in members]
                     for name, members in parse_nginx_upstreams(n_conf).items()}
        socket_ok = any(pool_socket in (values, upstreams.get(" ".join(values)))
                        for values in nginx_directive_values(n_conf, "fastcgi_pass"))
        executed = sha256_hex(d.salts["shell"])
        self.add_grade_element(title=no_tr("app_php"), max_grade=2, grade_part=part6, grade=2 * int(php_n3),
                               description=tr("www.{n3}.test runs its PHP page").format(n3=n3))
        self.add_grade_element(title=no_tr("app_pool_user"), max_grade=3, grade_part=part6,
                               grade=3 * int(php_n3 and r_n3.field("USER") == n3),
                               description=tr("the pool runs as the user {n3}").format(n3=n3))
        self.add_grade_element(title=no_tr("app_pool_socket"), max_grade=1, grade_part=part6,
                               grade=int(php_n3 and socket_ok),
                               description=tr("fastcgi_pass to the socket of the pool"))
        self.add_grade_element(title=no_tr("app_open_basedir"), max_grade=2, grade_part=part6,
                               grade=2 * int(php_n3 and path_set(r_n3.field("OPEN_BASEDIR"))
                                             == {f"/var/www/{n3}", "/tmp"}),
                               description=tr("open_basedir limited to the site and /tmp"))
        self.add_grade_element(title=no_tr("app_front_controller"), max_grade=2, grade_part=part6,
                               grade=2 * int(r_n3_route.code == 200
                                             and r_n3_route.field("HASH") == sha256_hex(d.salts["n3"])
                                             and r_n3_route.field("ROUTE") == "/products/42"),
                               description=tr("the URLs that are not files go to index.php"))
        self.add_grade_element(title=no_tr("app_uploads_no_php"), max_grade=2, grade_part=part6,
                               grade=2 * int(php_n3 and r_n3_shell.code in (403, 404)
                                             and executed not in r_n3_shell.body),
                               description=tr("no PHP run under /uploads/"))
        self.add_grade_element(title=no_tr("app_git_hidden"), max_grade=1, grade_part=part6,
                               grade=int(php_n3 and r_n3_git.code in (403, 404) and t["git"] not in r_n3_git.body),
                               description=tr("/.git/config is not served"))
        self.add_grade_element(title=no_tr("answer_p6_status"), max_grade=1, grade_part=part6,
                               grade=int((q6.get("p6_status") or "").strip() == "502"),
                               description=tr("the status when nginx may not use the socket"))

        # -- part 7 ---------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — MariaDB: the database server"))
        self.question_dummy(
            section=self.section(0),
            title=tr("MariaDB: the database server"),
            hash="1d75e51072371da7",
            description=tr("""
Section @@ref:mariadb@@. The shop moves its database to `db`. The previous administrator installed MariaDB
there and left it running, carelessly.

1. MariaDB starts at boot.
2. Audit and clean the accounts and the databases: no anonymous account, no `root` account usable from the
   network (only `root@localhost` through the unix socket), no `test` database.
3. MariaDB listens on the network (on 127.0.0.1 only today).
4. Create the database `{db_name}` (character set `utf8mb4`) and import the export of the old server,
   `/root/shop.sql`.
5. The application of the shop runs on `nginx` ({nginx}): create the account `{user}` usable from that machine
   only, password `{pw}`, with the rights to read and write the data of `{db_name}` (`SELECT`, `INSERT`,
   `UPDATE`, `DELETE`) and nothing else.

Test from `nginx`: `mariadb -h db -u {user} -p {db_name}`. From any other machine the same command must be
refused.
""").format(db_name=SHOP_DB, user=SHOP_USER, pw=d.shop_password, nginx=N)
            + hint(tr("""
**Hint 1.** Section @@ref:mariadb@@: the paragraph about the files for the network, the block of SQL for
the accounts and their rights, the paragraph about securing a server for the audit, and the table of the
errors of the client.
"""))
            + hint(tr("""
**Hint 2.**

- Running is not enabled: `systemctl is-enabled mariadb`.
- An account is a name **and** a host: the two anonymous ones are written `''@'<host>'`, and only one of
  the `root` accounts must go.
- `ss -ltn` still shows `127.0.0.1:3306` after the restart: your file is read before `50-server.cnf`,
  the last value read wins.
- `No database selected` during the import: the export creates no database, create it and name it on the
  command line. Then `Can't connect to server on 'db' (115)` from `nginx` means the network,
  `Access denied` the password or the host of the account.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db`, in `mariadb`:

```sql
{sql}```

the file `/etc/mysql/mariadb.conf.d/60-network.cnf`:

```ini
{cnf}```

then:

```
mariadb {db_name} < /root/shop.sql
systemctl enable mariadb
systemctl restart mariadb
```
""").format(sql=ns.sol_db_sql(), cnf=ns.sol_db_cnf(), db_name=SHOP_DB), level=3)
            + instructor(tr("""
**Solution.** `systemctl enable mariadb`, then as root (`mariadb`, through the unix socket):

```sql
SELECT user, host FROM mysql.user;
{sql}
```

`mariadb {db_name} < /root/shop.sql`, and the network:

```ini
{cnf}
```

`systemctl restart mariadb`; `ss -ltn` shows `0.0.0.0:3306`. From `nginx` the account works; from `cms`
(another address) the client gets `1130 - Host '...' is not allowed to connect` once the leftovers are gone,
inside an `ERROR 2002 ... before completion of TLS handshake` of the 11.8 client (`ERROR 1045` or `1698` while
`root@'%'` exists: an account matches the host).
""").format(sql=ns.sol_db_sql().rstrip(), cnf=ns.sol_db_cnf().rstrip(), db_name=SHOP_DB)),
        )
        mariadb = unit_state(db_units, "mariadb")
        users = db_sections.get("users")
        users_ok = users is not None and not users.errors and bool(users.rows)
        accounts = [(row[0], row[1]) for row in (users.rows if users_ok else []) if len(row) >= 2]
        databases = db_sections.get("databases")
        databases_ok = databases is not None and not databases.errors and bool(databases.rows)
        charset = db_sections.get("charset")
        count = db_sections.get("count")
        token_row = db_sections.get("token")
        app_ok = app_sql.ok and app_sql.first() == d.token_product()
        shop_privileges = parse_privileges(db_sections, SHOP_USER)
        allowed_hosts = {N, "nginx", f"nginx.{DOMAIN}"}
        self.add_grade_element(title=no_tr("db_service"), max_grade=1, grade_part=part7,
                               grade=int(mariadb.active and mariadb.enabled),
                               description=tr("MariaDB is running and enabled at boot"))
        self.add_grade_element(title=no_tr("db_listens"), max_grade=2, grade_part=part7,
                               grade=2 * int(any(lst.port == 3306 and lst.address not in ("127.0.0.1", "::1")
                                                 for lst in db_listeners)),
                               description=tr("MariaDB listens on the network"))
        self.add_grade_element(title=no_tr("db_no_anonymous"), max_grade=1, grade_part=part7,
                               grade=int(users_ok and not any(user == "" for user, _ in accounts)),
                               description=tr("no anonymous account"))
        self.add_grade_element(title=no_tr("db_no_remote_root"), max_grade=1, grade_part=part7,
                               grade=int(users_ok and not any(user == "root" and host not in
                                                              ("localhost", "127.0.0.1", "::1")
                                                              for user, host in accounts)),
                               description=tr("no root account usable from the network"))
        self.add_grade_element(title=no_tr("db_no_test"), max_grade=1, grade_part=part7,
                               grade=int(databases_ok and "test" not in databases.column(0)),
                               description=tr("no test database"))
        self.add_grade_element(title=no_tr("db_import"), max_grade=2, grade_part=part7,
                               grade=2 * int(charset is not None and charset.first() == "utf8mb4"
                                             and count is not None and count.first() == str(len(d.products))
                                             and token_row is not None and token_row.first() == d.token_product()),
                               description=tr("the database {db_name} in utf8mb4, the dump imported")
                               .format(db_name=SHOP_DB))
        self.add_grade_element(title=no_tr("db_account_from_app"), max_grade=2, grade_part=part7,
                               grade=2 * int(app_ok),
                               description=tr("the account {user} works from nginx").format(user=SHOP_USER))
        self.add_grade_element(title=no_tr("db_account_refused_elsewhere"), max_grade=2, grade_part=part7,
                               grade=2 * int(app_ok and far_sql.refused),
                               description=tr("the account {user} is refused from another machine")
                               .format(user=SHOP_USER))
        self.add_grade_element(title=no_tr("db_least_privilege"), max_grade=2, grade_part=part7,
                               grade=2 * int(app_ok and shop_privileges.only_on(SHOP_DB, SHOP_PRIVILEGES)
                                             and set(shop_privileges.hosts) <= allowed_hosts),
                               description=tr("{user}: SELECT, INSERT, UPDATE, DELETE on {db_name} only, from nginx "
                                              "only").format(user=SHOP_USER, db_name=SHOP_DB))

        # -- part 8 ---------------------------------------------------------------
        part8 = self.add_grade_part(no_tr("part8"), tr("Part 8 — WordPress on MariaDB"))
        self.question_dummy(
            section=self.section(0),
            title=tr("WordPress on MariaDB"),
            hash="ac0cc6b290d149f9",
            description=tr("""
Section @@ref:wordpress@@. The customer `{name}` wants a blog at `http://{blog}/`, on `cms`. WordPress 6.8 is
installed from the Debian package in `/usr/share/wordpress`, MariaDB is installed (stopped). The web server
is your choice: Apache or nginx, with PHP-FPM or mod_php.

1. MariaDB starts at boot. Database `{wp_db}`, account `{wp_user}`@`localhost` with the password `{wp_pw}` and
   every right on `{wp_db}`, nothing else.
2. The site lives in `{root}`: a copy of `/usr/share/wordpress` (`cp -a`) whose `wp-config.php` you write from
   `wp-config-sample.php` (Debian's own `wp-config.php` reads `/etc/wordpress/`: replace it). Table prefix
   `wp_`.
3. Install WordPress from the installer at `http://{blog}/` (`firefox` on `client`): title **{title}**,
   administrator `{admin}` with the password `{admin_pw}` (any e-mail address).
4. Publish a post titled **{post_title}** whose text contains `{post_token}`.
5. Permalinks *Post name* (`/%postname%/`): the post is at `http://{blog}/{slug}/`.
""").format(name=d.site("blog"), blog=blog, wp_db=WP_DB, wp_user=WP_USER, wp_pw=d.wp_password, root=BLOG_ROOT,
            title=d.wp_title, admin=d.wp_admin, admin_pw=d.wp_admin_password, post_title=d.post_title,
            post_token=t["post"], slug=d.post_slug)
            + hint(tr("""
**Hint 1.** Section @@ref:wordpress@@: the five steps of the installation with the SQL of the account,
then the paragraph about the permalinks, with the rules of the `.htaccess`. The web server is configured
as for the other sites (sections @@ref:vhosts@@ and @@ref:php@@, or @@ref:nginx-php@@).
"""))
            + hint(tr("""
**Hint 2.**

- The browser tells you what is wrong: `Neither /etc/wordpress/config-... could be found`, it is still
  the `wp-config.php` of Debian; `Error establishing a database connection`, one of the four `DB_`
  values, or MariaDB stopped.
- Open the installer as `http://{blog}/`, never by the address of `cms`: WordPress keeps the name used
  at that moment for all its links.
- After *Post name*, the home page works but the post answers 404: its address is not a file, the web
  server must send it to `index.php`. With Apache it takes three things: `mod_rewrite`, `AllowOverride`,
  and the rules in `.htaccess`, which WordPress shows you but cannot write itself here.
- A change of `wp-config.php` takes about two seconds to be seen: PHP keeps the compiled file.
""").format(blog=blog), level=2)
            + hint(tr("""
**Hint 3.** On `cms`, `systemctl enable --now mariadb`, then in `mariadb`:

```sql
{sql}```

the files:

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php
mkdir -p {root}/wp-content/uploads
chown www-data:www-data {root}/wp-content/uploads
```

in `{root}/wp-config.php`, these three lines, and a long random text of your own in each of the eight
keys:

```php
define( 'DB_NAME', '{wp_db}' );
define( 'DB_USER', '{wp_user}' );
define( 'DB_PASSWORD', '{wp_pw}' );
```

the file `/etc/apache2/sites-available/blog.conf`:

```apache
{conf}```

the file `{root}/.htaccess`:

```apache
{htaccess}```

then:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif rewrite
a2enconf {fpm}
a2ensite blog
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```

On `client`, `firefox http://{blog}/`: the installer, then the post, then **Settings → Permalinks → Post
name → Save**.
""").format(sql=ns.sol_wp_sql(), root=BLOG_ROOT, wp_db=WP_DB, wp_user=WP_USER, wp_pw=d.wp_password,
                  conf=ns.sol_apache_blog(), fpm=FPM_UNIT, blog=blog, htaccess=ns.sol_wp_htaccess()), level=3)
            + instructor(tr("""
**Solution** (Apache and PHP-FPM). `systemctl enable --now mariadb`, then in `mariadb`:

```sql
{sql}
```

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php    # DB_NAME, DB_USER, DB_PASSWORD, the keys
mkdir -p {root}/wp-content/uploads && chown www-data:www-data {root}/wp-content/uploads
```

```apache
{conf}
```

`systemctl enable --now {fpm}`, `systemctl restart apache2`, then the installer in `firefox`
(`http://{blog}/`), a new post, and **Settings → Permalinks → Post name → Save** (which flushes the rewrite
rules). WordPress cannot write `.htaccess` in a directory owned by root: it prints the rules to copy,

```apache
{htaccess}
```

With nginx (Apache stopped, no `.htaccess`):

```nginx
{nginx}
```

nginx runs as `nginx`, and the socket of Debian's pool belongs to `www-data`: the blog would answer **502**
(section @@ref:nginx-php@@). In `{fpm_conf}/pool.d/www.conf`, set `listen.owner = nginx` and
`listen.group = nginx`, then `systemctl enable {fpm} nginx`, `systemctl restart {fpm} nginx`.
""").format(sql=ns.sol_wp_sql().rstrip(), root=BLOG_ROOT, conf=ns.sol_apache_blog().rstrip(), fpm=FPM_UNIT,
            blog=blog, htaccess=ns.sol_wp_htaccess().rstrip(), nginx=ns.sol_nginx_blog().rstrip(),
            fpm_conf=FPM_CONF)),
        )
        cms_mariadb = unit_state(cms_units, "mariadb")
        wp_privileges = parse_privileges(wp_sections, WP_USER)
        options_res = wp_sections.get("options")
        options = {row[0]: row[1] for row in (options_res.rows if options_res else []) if len(row) >= 2}
        admin_res = wp_sections.get("admin")
        post_res = wp_sections.get("post")
        blog_url = f"http://{blog}"
        blog_ok = r_blog.code == 200 and d.wp_title in r_blog.body
        db_ok = wp_conn.ok and wp_conn.first() == "1"
        self.add_grade_element(title=no_tr("wp_database"), max_grade=2, grade_part=part8, grade=2 * int(db_ok),
                               description=tr("{wp_user}@localhost reaches the database {wp_db}")
                               .format(wp_user=WP_USER, wp_db=WP_DB))
        self.add_grade_element(title=no_tr("wp_database_rights"), max_grade=1, grade_part=part8,
                               grade=int(db_ok and wp_privileges.no_global() and not wp_privileges.grantable
                                         and all(set(wp_privileges.schema_privileges.get(h, {})) == {WP_DB}
                                                 for h in wp_privileges.hosts)),
                               description=tr("{wp_user} has rights on {wp_db} only").format(wp_user=WP_USER,
                                                                                            wp_db=WP_DB))
        self.add_grade_element(title=no_tr("wp_site_url"), max_grade=1, grade_part=part8,
                               grade=int(options.get("siteurl", "").rstrip("/") == blog_url
                                         and options.get("home", "").rstrip("/") == blog_url),
                               description=tr("siteurl and home are http://{blog}").format(blog=blog))
        self.add_grade_element(title=no_tr("wp_title"), max_grade=1, grade_part=part8,
                               grade=int(options.get("blogname") == d.wp_title),
                               description=tr("the title of the blog"))
        self.add_grade_element(title=no_tr("wp_home_page"), max_grade=2, grade_part=part8, grade=2 * int(blog_ok),
                               description=tr("http://{blog}/ shows the blog").format(blog=blog))
        self.add_grade_element(title=no_tr("wp_admin_login"), max_grade=2, grade_part=part8,
                               grade=2 * int(login.ok),
                               description=tr("the administrator {admin} logs in").format(admin=d.wp_admin))
        self.add_grade_element(title=no_tr("wp_admin_role"), max_grade=1, grade_part=part8,
                               grade=int(admin_res is not None and any('"administrator"' in v
                                                                       for v in admin_res.column(0))),
                               description=tr("{admin} is an administrator").format(admin=d.wp_admin))
        self.add_grade_element(title=no_tr("wp_post_published"), max_grade=1, grade_part=part8,
                               grade=int(post_res is not None and bool(post_res.rows)),
                               description=tr("the post is published"))
        self.add_grade_element(title=no_tr("wp_post_on_home"), max_grade=1, grade_part=part8,
                               grade=int(blog_ok and d.post_title in r_blog.body),
                               description=tr("the post is on the home page"))
        self.add_grade_element(title=no_tr("wp_permalinks"), max_grade=1, grade_part=part8,
                               grade=int(options.get("permalink_structure") == "/%postname%/"),
                               description=tr("permalinks Post name"))
        self.add_grade_element(title=no_tr("wp_pretty_url"), max_grade=2, grade_part=part8,
                               grade=2 * int(r_post.code == 200 and t["post"] in r_post.body),
                               description=tr("the post answers at /{slug}/").format(slug=d.post_slug))
        self.add_grade_element(title=no_tr("wp_mariadb_enabled"), max_grade=1, grade_part=part8,
                               grade=int(cms_mariadb.active and cms_mariadb.enabled),
                               description=tr("MariaDB of cms is running and enabled at boot"))

        # -- bonus: HTTPS --------------------------------------------------------
        bonus_https = self.add_grade_part(no_tr("bonus_https"), tr("Bonus — HTTPS on Apache"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: HTTPS on Apache"),
            hash="f974a4ed419bd3a7",
            description=tr("""
Section @@ref:https@@. `www.{a1}.test` on HTTPS, on `apache`. The certificate and its key, signed by
WebNest's authority, are in `{ssl}/` (`www.{a1}.test.crt`, `www.{a1}.test.key`; the authority: `ca.crt`,
also on `client`).

1. A virtual host on port 443 serves `/var/www/{a1}/` with this certificate.
2. It sends `Strict-Transport-Security` with a `max-age` of at least one year (31536000 s).
3. It speaks HTTP/2.

Keep the HTTP site of part 2 as it is: no redirect to HTTPS.
""").format(a1=a1, ssl=SSL_DIR)
            + hint(tr("""
**Hint 1.** Section @@ref:https@@: the whole virtual host is there, and the list under it says which
module each line needs, and which MPM HTTP/2 refuses. Changing the MPM is in section @@ref:php@@.
"""))
            + hint(tr("""
**Hint 2.**

- A new file for this site: do not touch the one of port 80, which must go on answering without a
  redirect.
- `Invalid command 'SSLEngine'` or `'Header'` in `apache2ctl configtest`: the module of this directive
  is not enabled.
- `curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` from `client` must say
  `using HTTP/2`. If not, `error.log` says `The mpm module (prefork.c) is not supported by mod_http2`.
- `unable to get local issuer certificate` is not a fault of the server: `--cacert` was forgotten.
""").format(a1=a1, ssl=SSL_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a1}-ssl.conf`:

```apache
{conf}```

then (the first command and `mpm_event` change nothing if part 4 is done):

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event ssl http2 headers
a2ensite {a1}-ssl
systemctl enable apache2
systemctl restart apache2
```
""").format(a1=a1, conf=ns.sol_apache_a1_ssl()), level=3)
            + instructor(tr("""
**Solution.** HTTP/2 needs the MPM `event` (part 4: mod_php disabled): `a2enmod ssl http2 headers`, then

```apache
{conf}
```

`a2ensite {a1}-ssl`, `systemctl restart apache2`. Test from `client`:
`curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` (`using HTTP/2`, the
`strict-transport-security` header).
""").format(conf=ns.sol_apache_a1_ssl().rstrip(), a1=a1, ssl=SSL_DIR)),
        )
        tls_ok = r_tls.code == 200 and t["a1"] in r_tls.body
        hsts = r_tls.header("strict-transport-security")
        max_age = next((int(part.split("=", 1)[1]) for part in hsts.replace(" ", "").split(";")
                        if part.lower().startswith("max-age=") and part.split("=", 1)[1].isdigit()), 0)
        self.add_grade_element(title=no_tr("https_site"), max_grade=2, grade_part=bonus_https, bonus=True,
                               grade=2 * int(tls_ok),
                               description=tr("https://www.{a1}.test/ with the certificate of the CA").format(a1=a1))
        self.add_grade_element(title=no_tr("https_hsts"), max_grade=1, grade_part=bonus_https, bonus=True,
                               grade=int(tls_ok and max_age >= 31536000),
                               description=tr("HSTS for at least one year"))
        self.add_grade_element(title=no_tr("https_http2"), max_grade=1, grade_part=bonus_https, bonus=True,
                               grade=int(tls_ok and r_tls.http_version == "2"),
                               description=tr("HTTP/2"))

        # -- bonus: hardening ----------------------------------------------------
        bonus_hard = self.add_grade_part(no_tr("bonus_hardening"), tr("Bonus — WordPress hardening"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: WordPress hardening"),
            hash="3417e98361d456ca",
            description=tr("""
Section @@ref:hardening@@. On `cms`, once the blog of part 8 works:

1. `/xmlrpc.php` is refused (403 or 404).
2. No editing of PHP files from the administration: the plugin editor must answer 403 to the administrator.
3. `wp-config.php` (passwords, keys) is not readable by the other users of the machine; the site keeps
   working.
4. Nothing under `wp-content/uploads/` is ever run as PHP (the evaluation drops a test script there).
""")
            + hint(tr("""
**Hint 1.** Section @@ref:hardening@@: the line for `wp-config.php` and the two blocks of Apache are
under the table, the forms for nginx after them; the table gives the mode and the group of
`wp-config.php`.
"""))
            + hint(tr("""
**Hint 2.**

- Look at the blog again after each step: with mode 600 and root as owner, PHP cannot read
  `wp-config.php` any more and the whole site answers 500 (`Failed opening required` in the log). The
  group is what lets it in.
- `curl -i -X POST http://{blog}/xmlrpc.php` answers 200 before, 403 after.
- For the uploads, make the test yourself: a small `.php` file in `{root}/wp-content/uploads/`, asked
  with `curl`, must be refused, not run. Remove it afterwards.
- Put these rules in the configuration of the server, not in a `.htaccess` of `uploads/`: PHP can write
  in this directory, so an attacker could change them.
""").format(root=BLOG_ROOT, blog=blog), level=2)
            + hint(tr("""
**Hint 3.** On `cms`, in `{root}/wp-config.php`, before the comment `That's all, stop editing!`:

```php
define( 'DISALLOW_FILE_EDIT', true );
```

with Apache, the file `/etc/apache2/conf-available/blog-hardening.conf`:

```apache
{conf}```

then:

```
chown root:www-data {root}/wp-config.php
chmod 640 {root}/wp-config.php
a2enconf blog-hardening
systemctl reload apache2
```
""").format(root=BLOG_ROOT, conf=ns.sol_apache_blog_hardening()), level=3)
            + instructor(tr("""
**Solution.** In `wp-config.php`, before *That's all, stop editing!*:
`define( 'DISALLOW_FILE_EDIT', true );` (PHP's opcache sees the change after 2 s). Then
`chown root:www-data {root}/wp-config.php; chmod 640 {root}/wp-config.php` (the PHP processes run as
`www-data`), and with Apache:

```apache
{conf}
```

`a2enconf blog-hardening`, `systemctl reload apache2`. With nginx: `location = /xmlrpc.php {{ deny all; }}`
and `location ^~ /wp-content/uploads/ {{ location ~ \\.php$ {{ deny all; }} }}`.
""").format(root=BLOG_ROOT, conf=ns.sol_apache_blog_hardening().rstrip())),
        )
        upload_value = upload_probe_value(d.salts["upload"])
        self.add_grade_element(title=no_tr("hardening_xmlrpc"), max_grade=1, grade_part=bonus_hard, bonus=True,
                               grade=int(blog_ok and r_xmlrpc.code in (403, 404)),
                               description=tr("xmlrpc.php refused"))
        self.add_grade_element(title=no_tr("hardening_file_edit"), max_grade=1, grade_part=bonus_hard, bonus=True,
                               grade=int(login.ok and login.admin_code == 403),
                               description=tr("no file editor in the administration"))
        self.add_grade_element(title=no_tr("hardening_wp_config"), max_grade=1, grade_part=bonus_hard, bonus=True,
                               grade=int(blog_ok and wp_config_mode is not None and not wp_config_mode[0] & 0o004),
                               description=tr("wp-config.php not readable by the others"))
        self.add_grade_element(title=no_tr("hardening_uploads"), max_grade=1, grade_part=bonus_hard, bonus=True,
                               grade=int(blog_ok and upload_created and r_upload.code is not None
                                         and upload_value not in r_upload.body),
                               description=tr("no PHP run under wp-content/uploads"))


_TRANSLATIONS = {'fr': {
    "Web hosting: Apache, nginx, PHP-FPM and WordPress on MariaDB": "Hébergement web : Apache, nginx, PHP-FPM et WordPress sur MariaDB",
    """**Contents**
""": """**Sommaire**
""",
    "Web hosting in a nutshell": "L'hébergement web en bref",
    """
A **hosting company** runs the web sites of its customers on shared servers. One server holds dozens of
sites: the web server tells them apart by the **name** the browser asks for, and each site gets its own
directory, its own logs and, when it runs code, its own processes and database account.

The classic stack is **LAMP** (Linux, Apache, MariaDB/MySQL, PHP) or **LEMP** (the same with nginx,
pronounced *engine-x*). The path of a request:

1. the browser resolves the name (`www.example.test`) into an address (DNS, or `/etc/hosts` in this lab);
2. it opens a TCP connection to port 80 (HTTP) or 443 (HTTPS) and sends the request with a `Host` header;
3. the web server picks the **virtual host** whose name matches `Host`, then maps the URL to a file of its
   document root;
4. a static file (HTML, CSS, image) is sent as is; a script (`.php`) is handed to the PHP engine, which may
   query a database and builds the page;
5. the answer goes back with a **status code** and headers; the request is written to the access log.

The administrator's job: install and start the services (and make them start at boot), write one
configuration per site, keep the sites isolated from one another, hide what an attacker could use, and
read the logs when something fails.
""": """
Un **hébergeur** fait tourner les sites web de ses clients sur des serveurs partagés. Un même serveur porte
des dizaines de sites : le serveur web les distingue par le **nom** que demande le navigateur, et chaque site a
son répertoire, ses journaux et, quand il exécute du code, ses processus et son compte de base de données.

La pile classique est **LAMP** (Linux, Apache, MariaDB/MySQL, PHP), ou **LEMP** (la même avec nginx, prononcé
*engine-x*). Le trajet d'une requête :

1. le navigateur résout le nom (`www.example.test`) en adresse (DNS, ou `/etc/hosts` dans ce TP) ;
2. il ouvre une connexion TCP vers le port 80 (HTTP) ou 443 (HTTPS) et envoie la requête avec un en-tête
   `Host` ;
3. le serveur web choisit l'**hôte virtuel** dont le nom correspond à `Host`, puis fait correspondre l'URL à un
   fichier de sa racine de documents ;
4. un fichier statique (HTML, CSS, image) est envoyé tel quel ; un script (`.php`) est confié au moteur PHP, qui
   peut interroger une base de données et construit la page ;
5. la réponse repart avec un **code d'état** et des en-têtes ; la requête est écrite dans le journal d'accès.

Le travail de l'administrateur : installer et démarrer les services (et les faire démarrer au boot), écrire
une configuration par site, isoler les sites les uns des autres, cacher ce qui servirait à un attaquant, et
lire les journaux quand quelque chose échoue.
""",
    "HTTP for hosters": "HTTP pour les hébergeurs",
    """
An HTTP/1.1 request is a few lines of text:

```
GET /about.html HTTP/1.1
Host: www.example.test
User-Agent: curl/8.14.1
```

The `Host` header is what makes **name-based** hosting possible: one address, many sites. The status codes
met in this lab:

| code | meaning | typical cause |
|---|---|---|
| 200 | OK | |
| 301 / 302 | moved permanently / temporarily (`Location:` gives the new URL) | `www` redirect, old page |
| 401 | authentication required (`WWW-Authenticate:`) | Basic authentication |
| 403 | forbidden | directory not allowed, listing disabled, `deny` rule |
| 404 | not found | wrong document root, missing file |
| 444 | (nginx only) connection closed without an answer | unknown name |
| 500 | internal server error | bad `.htaccess`, PHP fatal error |
| 502 / 504 | bad gateway / gateway timeout | the PHP-FPM socket refuses or does not answer |

`curl` is the tool of choice to test a site:

| command | what it shows |
|---|---|
| `curl -i http://www.example.test/` | status line, headers, then the page |
| `curl -I http://www.example.test/` | headers only (a `HEAD` request) |
| `curl -v ...` | the request sent too, and the TLS handshake |
| `curl -u login:password ...` | Basic authentication |
| `curl --resolve www.example.test:80:192.0.2.10 http://www.example.test/` | that name sent to that address, without DNS |
| `curl --connect-to ::192.0.2.10: http://anything.test/` | any URL sent to that server (the `Host` stays the URL's) |
| `curl -H 'Host: other.test' http://192.0.2.10/` | a raw `Host` header |

`--connect-to` is handy to try a site before the DNS points to the server, or to send an unknown name.
""": """
Une requête HTTP/1.1 tient en quelques lignes de texte :

```
GET /about.html HTTP/1.1
Host: www.example.test
User-Agent: curl/8.14.1
```

C'est l'en-tête `Host` qui permet l'hébergement **par nom** : une adresse, beaucoup de sites. Les codes d'état
rencontrés dans ce TP :

| code | signification | cause typique |
|---|---|---|
| 200 | OK | |
| 301 / 302 | déplacé définitivement / temporairement (`Location:` donne la nouvelle URL) | redirection vers `www`, ancienne page |
| 401 | authentification demandée (`WWW-Authenticate:`) | authentification Basic |
| 403 | interdit | répertoire non autorisé, listage désactivé, règle `deny` |
| 404 | introuvable | mauvaise racine de documents, fichier absent |
| 444 | (nginx seulement) connexion fermée sans réponse | nom inconnu |
| 500 | erreur interne du serveur | `.htaccess` incorrect, erreur fatale PHP |
| 502 / 504 | mauvaise passerelle / délai de la passerelle dépassé | la socket de PHP-FPM refuse ou ne répond pas |

`curl` est l'outil de choix pour tester un site :

| commande | ce qu'elle montre |
|---|---|
| `curl -i http://www.example.test/` | la ligne d'état, les en-têtes, puis la page |
| `curl -I http://www.example.test/` | les en-têtes seuls (une requête `HEAD`) |
| `curl -v ...` | aussi la requête envoyée, et la négociation TLS |
| `curl -u login:password ...` | l'authentification Basic |
| `curl --resolve www.example.test:80:192.0.2.10 http://www.example.test/` | ce nom envoyé à cette adresse, sans DNS |
| `curl --connect-to ::192.0.2.10: http://anything.test/` | n'importe quelle URL envoyée à ce serveur (le `Host` reste celui de l'URL) |
| `curl -H 'Host: other.test' http://192.0.2.10/` | un en-tête `Host` brut |

`--connect-to` sert à essayer un site avant que le DNS ne pointe vers le serveur, ou à envoyer un nom inconnu.
""",
    "Apache on Debian": "Apache sous Debian",
    """
Debian splits Apache's configuration into small files under `/etc/apache2/`:

| file / directory | role |
|---|---|
| `apache2.conf` | main file: global settings, the default `<Directory>` rules, the includes below |
| `ports.conf` | `Listen 80` (and 443 when `mod_ssl` is enabled) |
| `envvars` | user (`www-data`), log directory (`APACHE_LOG_DIR` = `/var/log/apache2`) |
| `mods-available/`, `mods-enabled/` | modules (`.load`) and their settings (`.conf`) |
| `conf-available/`, `conf-enabled/` | extra global configuration (`security.conf`, `charset.conf`, PHP-FPM...) |
| `sites-available/`, `sites-enabled/` | one file per site (virtual host) |

The `*-enabled/` directories only hold **symbolic links** to the `*-available/` files, made by:

| command | effect |
|---|---|
| `a2ensite example` / `a2dissite example` | enable / disable `sites-available/example.conf` |
| `a2enmod rewrite` / `a2dismod rewrite` | enable / disable a module (and the modules it needs) |
| `a2enconf name` / `a2disconf name` | the same for `conf-available/name.conf` |
| `a2query -m` / `a2query -s` | the enabled modules / sites |

Checking and applying a change:

| command | role |
|---|---|
| `apache2ctl configtest` (or `-t`) | syntax check: `Syntax OK` |
| `apache2ctl -S` | the virtual hosts as Apache understood them (name, file, line) |
| `apache2ctl -M` | the loaded modules |
| `systemctl reload apache2` | re-read the configuration without cutting the connections |
| `systemctl restart apache2` | needed after a change of MPM or of loaded modules |
| `systemctl enable --now apache2` | start now and at every boot |

Logs: `/var/log/apache2/error.log` (and `journalctl -u apache2` for start failures), `access.log` for
the requests of the sites without a log of their own, `other_vhosts_access.log` for the virtual hosts
without a `CustomLog`.
""": """
Debian découpe la configuration d'Apache en petits fichiers sous `/etc/apache2/` :

| fichier / répertoire | rôle |
|---|---|
| `apache2.conf` | fichier principal : réglages globaux, les règles `<Directory>` par défaut, les inclusions ci-dessous |
| `ports.conf` | `Listen 80` (et 443 quand `mod_ssl` est activé) |
| `envvars` | utilisateur (`www-data`), répertoire des journaux (`APACHE_LOG_DIR` = `/var/log/apache2`) |
| `mods-available/`, `mods-enabled/` | les modules (`.load`) et leurs réglages (`.conf`) |
| `conf-available/`, `conf-enabled/` | la configuration globale en plus (`security.conf`, `charset.conf`, PHP-FPM...) |
| `sites-available/`, `sites-enabled/` | un fichier par site (hôte virtuel) |

Les répertoires `*-enabled/` ne contiennent que des **liens symboliques** vers les fichiers de `*-available/`,
faits par :

| commande | effet |
|---|---|
| `a2ensite example` / `a2dissite example` | activer / désactiver `sites-available/example.conf` |
| `a2enmod rewrite` / `a2dismod rewrite` | activer / désactiver un module (et les modules dont il a besoin) |
| `a2enconf name` / `a2disconf name` | la même chose pour `conf-available/name.conf` |
| `a2query -m` / `a2query -s` | les modules / sites activés |

Vérifier et appliquer une modification :

| commande | rôle |
|---|---|
| `apache2ctl configtest` (ou `-t`) | vérification de la syntaxe : `Syntax OK` |
| `apache2ctl -S` | les hôtes virtuels tels qu'Apache les a compris (nom, fichier, ligne) |
| `apache2ctl -M` | les modules chargés |
| `systemctl reload apache2` | relire la configuration sans couper les connexions |
| `systemctl restart apache2` | nécessaire après un changement de MPM ou des modules chargés |
| `systemctl enable --now apache2` | démarrer tout de suite et à chaque boot |

Journaux : `/var/log/apache2/error.log` (et `journalctl -u apache2` pour les échecs au démarrage), `access.log`
pour les requêtes des sites sans journal à eux, `other_vhosts_access.log` pour les hôtes virtuels sans
`CustomLog`.
""",
    "Global settings and access control": "Réglages globaux et contrôle d'accès",
    """
**ServerName.** Apache needs a name for itself (redirects, error pages). Without a global `ServerName`
it guesses one from the address and complains at every start:
`AH00558: apache2: Could not reliably determine the server's fully qualified domain name`. One line in a
file of `conf-available/` (enabled with `a2enconf`) fixes it:

```apache
ServerName apache.example.test
```

**Hiding the version.** By default Debian's `conf-available/security.conf` sends
`Server: Apache/2.4.x (Debian)` and signs the error pages (`Apache/2.4.x (Debian) Server at ... Port 80`).
An attacker uses the version to pick an exploit:

```apache
ServerTokens Prod        # Server: Apache
ServerSignature Off      # no signature at the bottom of the error pages
```

When the same directive appears twice, the last one read wins: change `security.conf` itself, or put
your own file after it (the files of `conf-enabled/` are read in alphabetical order).

**Access control.** `apache2.conf` refuses the whole file system and opens only `/usr/share` and
`/var/www`:

```apache
<Directory />
    Options FollowSymLinks
    AllowOverride None
    Require all denied
</Directory>
<Directory /var/www/>
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
```

A `DocumentRoot` elsewhere (`/srv/www/...`) answers **403 Forbidden** (`AH01630: client denied by server
configuration` in `error.log`) until a `<Directory>` block grants it. `Require` takes `all granted`,
`all denied`, `ip 192.0.2.0/24`, `local`, `valid-user` (after an authentication)...
""": """
**ServerName.** Apache a besoin d'un nom pour lui-même (redirections, pages d'erreur). Sans `ServerName` global,
il en devine un à partir de l'adresse et s'en plaint à chaque démarrage :
`AH00558: apache2: Could not reliably determine the server's fully qualified domain name`. Une ligne dans un
fichier de `conf-available/` (activé par `a2enconf`) règle le problème :

```apache
ServerName apache.example.test
```

**Cacher la version.** Par défaut, le `conf-available/security.conf` de Debian envoie
`Server: Apache/2.4.x (Debian)` et signe les pages d'erreur (`Apache/2.4.x (Debian) Server at ... Port 80`).
Un attaquant se sert de la version pour choisir un exploit :

```apache
ServerTokens Prod        # Server: Apache
ServerSignature Off      # no signature at the bottom of the error pages
```

Quand une même directive apparaît deux fois, c'est la dernière lue qui gagne : modifiez `security.conf` lui-même,
ou placez votre propre fichier après lui (les fichiers de `conf-enabled/` sont lus par ordre alphabétique).

**Contrôle d'accès.** `apache2.conf` refuse tout le système de fichiers et n'ouvre que `/usr/share` et
`/var/www` :

```apache
<Directory />
    Options FollowSymLinks
    AllowOverride None
    Require all denied
</Directory>
<Directory /var/www/>
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
```

Un `DocumentRoot` ailleurs (`/srv/www/...`) répond **403 Forbidden** (`AH01630: client denied by server
configuration` dans `error.log`) tant qu'un bloc `<Directory>` ne l'autorise pas. `Require` prend `all granted`,
`all denied`, `ip 192.0.2.0/24`, `local`, `valid-user` (après une authentification)...
""",
    "Name-based virtual hosts": "Hôtes virtuels par nom",
    """
A **virtual host** is a site served by the same Apache. Name-based virtual hosts share the address and
the port and are told apart by `Host`:

```apache
<VirtualHost *:80>
    ServerName www.example.test
    ServerAlias example.test
    DocumentRoot /var/www/example
    ErrorLog ${APACHE_LOG_DIR}/example-error.log
    CustomLog ${APACHE_LOG_DIR}/example-access.log combined
</VirtualHost>
```

- `ServerName` is the main name, `ServerAlias` the other names (wildcards allowed: `*.example.test`).
- For a request whose name matches no virtual host, Apache uses the **first** virtual host of that
  address and port: on Debian `000-default.conf`, which is why its name starts with `000`. Remove it
  and the first customer in alphabetical order receives every unknown name.
- `CustomLog file format` gives the site its own access log (`combined` adds the referrer and the user
  agent); `ErrorLog` its own error log.

A **permanent redirect** of the bare name to `www` is a second virtual host:

```apache
<VirtualHost *:80>
    ServerName example.test
    Redirect permanent / http://www.example.test/
</VirtualHost>
```

`Redirect` keeps the rest of the path: `/a/b.html` goes to `http://www.example.test/a/b.html`.

One file per site in `sites-available/`, named after the site, enabled with `a2ensite`, then
`systemctl reload apache2`; `apache2ctl -S` lists the result:

```
*:80                   is a NameVirtualHost
         default server apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost www.example.test (/etc/apache2/sites-enabled/example.conf:1)
                 alias example.test
```
""": """
Un **hôte virtuel** est un site servi par le même Apache. Les hôtes virtuels par nom partagent l'adresse et le
port et se distinguent par `Host` :

```apache
<VirtualHost *:80>
    ServerName www.example.test
    ServerAlias example.test
    DocumentRoot /var/www/example
    ErrorLog ${APACHE_LOG_DIR}/example-error.log
    CustomLog ${APACHE_LOG_DIR}/example-access.log combined
</VirtualHost>
```

- `ServerName` est le nom principal, `ServerAlias` les autres noms (jokers permis : `*.example.test`).
- Pour une requête dont le nom ne correspond à aucun hôte virtuel, Apache prend le **premier** hôte virtuel de
  cette adresse et de ce port : sous Debian `000-default.conf`, d'où son nom qui commence par `000`. Supprimez-le
  et le premier client par ordre alphabétique reçoit tous les noms inconnus.
- `CustomLog fichier format` donne au site son propre journal d'accès (`combined` ajoute le référent et l'agent
  utilisateur) ; `ErrorLog` son propre journal d'erreurs.

Une **redirection permanente** du nom nu vers `www` est un second hôte virtuel :

```apache
<VirtualHost *:80>
    ServerName example.test
    Redirect permanent / http://www.example.test/
</VirtualHost>
```

`Redirect` garde la suite du chemin : `/a/b.html` part vers `http://www.example.test/a/b.html`.

Un fichier par site dans `sites-available/`, nommé d'après le site, activé par `a2ensite`, puis
`systemctl reload apache2` ; `apache2ctl -S` montre le résultat :

```
*:80                   is a NameVirtualHost
         default server apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost apache.example.test (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost www.example.test (/etc/apache2/sites-enabled/example.conf:1)
                 alias example.test
```
""",
    "Directories, .htaccess and authentication": "Répertoires, .htaccess et authentification",
    """
**Containers.** Settings can apply to part of a site only:

| container | applies to |
|---|---|
| `<Directory /var/www/example/files>` | a directory of the file system and below |
| `<Files "secret.txt">`, `<FilesMatch "\\.php$">` | file names, in any directory |
| `<Location /status>` | a URL path, whatever the file behind |

**Options.** `Options Indexes` makes Apache list a directory that has no index file; `Options -Indexes`
turns it off, and the directory answers 403. `FollowSymLinks` lets Apache follow symbolic links.

**.htaccess.** A file named `.htaccess` in a directory of a site holds configuration for that directory,
read at every request: the customers can change some settings without touching the server's files. Apache
reads it only where `AllowOverride` allows it, and only the directive classes listed:

| `AllowOverride` | allows |
|---|---|
| `None` | nothing: the files are ignored (the default of `apache2.conf`) |
| `FileInfo` | `ErrorDocument`, `Header`, `RewriteEngine` / `RewriteRule`, `Redirect`... |
| `AuthConfig` | `AuthType`, `AuthUserFile`, `Require`... |
| `Indexes`, `Limit`, `Options[=...]` | directory listings, access by address, options |
| `All` | everything above |

A directive that is not allowed, or whose module is not loaded, makes **every** request of the directory
fail with 500 (`Invalid command 'Header', perhaps misspelled or defined by a module not included in the
server configuration` in `error.log`): enable the modules first (`a2enmod rewrite headers`).

**mod_rewrite** rewrites or redirects URLs with regular expressions:

```apache
RewriteEngine On
RewriteRule ^old-page$ /new-page.html [R=301,L]
```

`ErrorDocument 404 /notfound.html` replaces Apache's error page; `Header always set X-Name "value"` adds a
header to every answer (`always`: the error answers too).

**Basic authentication** (`mod_auth_basic`, enabled by default):

```apache
<Directory /var/www/example/private>
    AuthType Basic
    AuthName "Staff only"
    AuthUserFile /etc/apache2/htpasswd-example
    Require valid-user
</Directory>
```

`htpasswd -c /etc/apache2/htpasswd-example alice` creates the file and its first account (`-c` only the
first time: it overwrites the file), `htpasswd -B` hashes with bcrypt. The password file must never be in
the document root, where anyone could download it. The browser sends the password at every request,
base64-encoded but **not encrypted**: Basic authentication belongs on HTTPS.
""": """
**Conteneurs.** Des réglages peuvent ne s'appliquer qu'à une partie d'un site :

| conteneur | s'applique à |
|---|---|
| `<Directory /var/www/example/files>` | un répertoire du système de fichiers et ce qu'il contient |
| `<Files "secret.txt">`, `<FilesMatch "\\.php$">` | des noms de fichiers, dans n'importe quel répertoire |
| `<Location /status>` | un chemin d'URL, quel que soit le fichier derrière |

**Options.** `Options Indexes` fait lister par Apache un répertoire sans fichier d'index ; `Options -Indexes`
le désactive, et le répertoire répond 403. `FollowSymLinks` laisse Apache suivre les liens symboliques.

**.htaccess.** Un fichier nommé `.htaccess` dans un répertoire d'un site contient de la configuration pour ce
répertoire, lue à chaque requête : les clients changent certains réglages sans toucher aux fichiers du serveur.
Apache ne le lit que là où `AllowOverride` le permet, et seulement les classes de directives indiquées :

| `AllowOverride` | permet |
|---|---|
| `None` | rien : les fichiers sont ignorés (la valeur par défaut d'`apache2.conf`) |
| `FileInfo` | `ErrorDocument`, `Header`, `RewriteEngine` / `RewriteRule`, `Redirect`... |
| `AuthConfig` | `AuthType`, `AuthUserFile`, `Require`... |
| `Indexes`, `Limit`, `Options[=...]` | les listages de répertoires, l'accès par adresse, les options |
| `All` | tout ce qui précède |

Une directive non autorisée, ou dont le module n'est pas chargé, fait échouer **toutes** les requêtes du
répertoire en 500 (`Invalid command 'Header', perhaps misspelled or defined by a module not included in the
server configuration` dans `error.log`) : activez d'abord les modules (`a2enmod rewrite headers`).

**mod_rewrite** réécrit ou redirige les URL avec des expressions régulières :

```apache
RewriteEngine On
RewriteRule ^old-page$ /new-page.html [R=301,L]
```

`ErrorDocument 404 /notfound.html` remplace la page d'erreur d'Apache ; `Header always set X-Name "value"` ajoute
un en-tête à toutes les réponses (`always` : aux réponses d'erreur aussi).

**Authentification Basic** (`mod_auth_basic`, activé par défaut) :

```apache
<Directory /var/www/example/private>
    AuthType Basic
    AuthName "Staff only"
    AuthUserFile /etc/apache2/htpasswd-example
    Require valid-user
</Directory>
```

`htpasswd -c /etc/apache2/htpasswd-example alice` crée le fichier et son premier compte (`-c` seulement la
première fois : il écrase le fichier), `htpasswd -B` hache avec bcrypt. Le fichier de mots de passe ne doit
jamais être dans la racine des documents, où n'importe qui pourrait le télécharger. Le navigateur envoie le mot
de passe à chaque requête, encodé en base64 mais **pas chiffré** : l'authentification Basic va avec HTTPS.
""",
    "Running PHP": "Exécuter du PHP",
    """
The web server does not run PHP itself; three designs exist:

| design | how | MPM of Apache |
|---|---|---|
| CGI | one new process per request | any (slow) |
| **mod_php** | the PHP engine loaded in every Apache process (`libapache2-mod-php`) | `prefork` only (one process per connection: PHP is not thread-safe) |
| **PHP-FPM** | a separate daemon (FastCGI Process Manager) with pools of PHP processes; Apache or nginx forwards the scripts through a socket | `event` (threads: far less memory) |

PHP-FPM is the norm for hosting: the web server stays light, and each pool runs as a user of its own, so
one customer's code cannot read another customer's files.

**MPM** (multi-processing module): Apache loads exactly one of `mpm_prefork`, `mpm_worker`, `mpm_event`.
Debian switches to `prefork` when mod_php is installed. Moving to PHP-FPM:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf php8.4-fpm
systemctl enable --now php8.4-fpm
systemctl restart apache2
```

`conf-available/php8.4-fpm.conf` sends every `.php` file to the default pool:

```apache
<FilesMatch ".+\\.ph(?:ar|p|tml)$">
    SetHandler "proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost"
</FilesMatch>
```

Without mod_php and without this handler, Apache sends the **source** of the scripts as plain files: a
classic leak of database passwords.

**Configuration files of PHP** (Debian): one `php.ini` per SAPI (*server API*: the way PHP is run), plus
the files of its `conf.d/`, read in alphabetical order:

| SAPI (`php_sapi_name()`) | files |
|---|---|
| `cli` (the `php` command) | `/etc/php/8.4/cli/php.ini`, `cli/conf.d/` |
| `apache2handler` (mod_php) | `/etc/php/8.4/apache2/php.ini`, `apache2/conf.d/` |
| `fpm-fcgi` (PHP-FPM) | `/etc/php/8.4/fpm/php.ini`, `fpm/conf.d/`, the pools in `fpm/pool.d/` |

A change in the `cli` files does not change what the sites see. Common settings: `memory_limit`,
`upload_max_filesize` and `post_max_size` (the request that carries the upload: at least as large),
`max_execution_time`, `date.timezone`. `phpinfo()` shows the files loaded and every value; restart
PHP-FPM after a change (`systemctl restart php8.4-fpm`).

**Pools** (`/etc/php/8.4/fpm/pool.d/*.conf`, one section per pool):

```ini
[example]
user = example
group = example
listen = /run/php/php8.4-fpm-example.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 5
pm.process_idle_timeout = 30s
php_admin_value[open_basedir] = /var/www/example/:/tmp/
php_admin_value[memory_limit] = 128M
```

| setting | role |
|---|---|
| `user`, `group` | the account the PHP code runs as |
| `listen` | the socket (unix path, or `127.0.0.1:9000`) the web server connects to |
| `listen.owner/group/mode` | who may connect: **the user of the web server** must be able to |
| `pm` | `static` (fixed number of processes), `dynamic` (between a minimum and `pm.max_children`), `ondemand` (started on the first request, stopped when idle: many small sites) |
| `php_admin_value[...]` | a php.ini value for this pool only, that the scripts cannot change (`php_value`: they can) |
| `open_basedir` | the only directories PHP may open files in |
""": """
Le serveur web n'exécute pas PHP lui-même ; il existe trois architectures :

| architecture | comment | MPM d'Apache |
|---|---|---|
| CGI | un nouveau processus par requête | n'importe lequel (lent) |
| **mod_php** | le moteur PHP chargé dans chaque processus d'Apache (`libapache2-mod-php`) | `prefork` seulement (un processus par connexion : PHP n'est pas thread-safe) |
| **PHP-FPM** | un démon séparé (FastCGI Process Manager) avec des pools de processus PHP ; Apache ou nginx lui transmet les scripts par une socket | `event` (des threads : bien moins de mémoire) |

PHP-FPM est la norme chez les hébergeurs : le serveur web reste léger, et chaque pool tourne sous un utilisateur
à lui, si bien que le code d'un client ne peut pas lire les fichiers d'un autre client.

**MPM** (*multi-processing module*) : Apache charge exactement un module parmi `mpm_prefork`, `mpm_worker`,
`mpm_event`. Debian passe à `prefork` quand mod_php est installé. Passer à PHP-FPM :

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf php8.4-fpm
systemctl enable --now php8.4-fpm
systemctl restart apache2
```

`conf-available/php8.4-fpm.conf` envoie chaque fichier `.php` au pool par défaut :

```apache
<FilesMatch ".+\\.ph(?:ar|p|tml)$">
    SetHandler "proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost"
</FilesMatch>
```

Sans mod_php et sans ce gestionnaire, Apache envoie le **source** des scripts comme de simples fichiers : une
fuite classique de mots de passe de bases de données.

**Fichiers de configuration de PHP** (Debian) : un `php.ini` par SAPI (*server API* : la façon dont PHP est
lancé), plus les fichiers de son `conf.d/`, lus par ordre alphabétique :

| SAPI (`php_sapi_name()`) | fichiers |
|---|---|
| `cli` (la commande `php`) | `/etc/php/8.4/cli/php.ini`, `cli/conf.d/` |
| `apache2handler` (mod_php) | `/etc/php/8.4/apache2/php.ini`, `apache2/conf.d/` |
| `fpm-fcgi` (PHP-FPM) | `/etc/php/8.4/fpm/php.ini`, `fpm/conf.d/`, les pools dans `fpm/pool.d/` |

Une modification des fichiers de `cli` ne change pas ce que voient les sites. Réglages courants : `memory_limit`,
`upload_max_filesize` et `post_max_size` (la requête qui porte le téléversement : au moins aussi grand),
`max_execution_time`, `date.timezone`. `phpinfo()` montre les fichiers chargés et toutes les valeurs ; redémarrez
PHP-FPM après une modification (`systemctl restart php8.4-fpm`).

**Pools** (`/etc/php/8.4/fpm/pool.d/*.conf`, une section par pool) :

```ini
[example]
user = example
group = example
listen = /run/php/php8.4-fpm-example.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 5
pm.process_idle_timeout = 30s
php_admin_value[open_basedir] = /var/www/example/:/tmp/
php_admin_value[memory_limit] = 128M
```

| réglage | rôle |
|---|---|
| `user`, `group` | le compte sous lequel tourne le code PHP |
| `listen` | la socket (chemin unix, ou `127.0.0.1:9000`) à laquelle se connecte le serveur web |
| `listen.owner/group/mode` | qui peut s'y connecter : **l'utilisateur du serveur web** doit le pouvoir |
| `pm` | `static` (nombre fixe de processus), `dynamic` (entre un minimum et `pm.max_children`), `ondemand` (lancés à la première requête, arrêtés quand ils sont inactifs : beaucoup de petits sites) |
| `php_admin_value[...]` | une valeur de php.ini pour ce pool seulement, que les scripts ne peuvent pas changer (`php_value` : ils le peuvent) |
| `open_basedir` | les seuls répertoires où PHP peut ouvrir des fichiers |
""",
    "nginx": "nginx",
    """
nginx is an event-driven server: a few worker processes serve thousands of connections. It has no
`.htaccess` and no module to enable at run time: everything is in its configuration, read at start and
at `reload`.

**Layout.** This lab's servers have nginx.org's package (version 1.30): main file `/etc/nginx/nginx.conf`,
which includes `conf.d/*.conf`; the image adds Debian's `sites-enabled/*` include and its default site
`sites-enabled/default` (a link to `sites-available/default`). The workers run as the user **`nginx`**
(Debian's own package uses `www-data`).

| command | role |
|---|---|
| `nginx -t` | syntax check |
| `nginx -T` | check and print the whole configuration, every included file |
| `systemctl reload nginx` | apply a new configuration without dropping connections |
| `systemctl enable --now nginx` | start now and at boot |

**Server blocks** are nginx's virtual hosts:

```nginx
server {
    listen 80;
    server_name www.example.test;
    root /var/www/example;
    index index.html;
    access_log /var/log/nginx/example.access.log;
    error_log /var/log/nginx/example.error.log;

    location / {
        try_files $uri $uri/ =404;
    }
}

server {
    listen 80;
    server_name example.test;
    return 301 http://www.example.test$request_uri;
}
```

- `try_files` tries the file, then the directory, then the last argument: `=404` (an error code) or a URI
  (an internal redirect, used by front controllers: section @@ref:nginx-php@@).
- `return 301 URL` answers a redirect; `$request_uri` is the original path with its query string.
- `server_tokens off;` (in the `http` context: a file of `conf.d/` is included there) removes the version
  from the `Server` header and the error pages.

**The default server.** A request whose `Host` matches no `server_name` goes to the server marked
`default_server` on that port, or else to the first one read. To refuse unknown names:

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
```

444 is not a real status: nginx closes the connection without answering (`curl: (52) Empty reply from
server`). Only one `default_server` per port: remove the default site of `sites-enabled/` first.

**Locations.** nginx picks the location of a request in this order:

1. an exact match `location = /path`;
2. the longest prefix match; if it is marked `^~`, it wins at once;
3. the regular expressions `location ~ regex` (`~*`: case-insensitive), **in the order of the file**: the
   first that matches wins;
4. otherwise the longest prefix match of step 2.

`deny all;` answers 403; `return 404;` hides that the file exists.
""": """
nginx est un serveur événementiel : quelques processus de travail servent des milliers de connexions. Il n'a ni
`.htaccess` ni module à activer à chaud : tout est dans sa configuration, lue au démarrage et au `reload`.

**Organisation.** Les serveurs de ce TP ont le paquet de nginx.org (version 1.30) : fichier principal
`/etc/nginx/nginx.conf`, qui inclut `conf.d/*.conf` ; l'image ajoute l'inclusion `sites-enabled/*` de Debian et
son site par défaut `sites-enabled/default` (un lien vers `sites-available/default`). Les processus de travail
tournent sous l'utilisateur **`nginx`** (le paquet de Debian utilise `www-data`).

| commande | rôle |
|---|---|
| `nginx -t` | vérification de la syntaxe |
| `nginx -T` | vérifier et afficher toute la configuration, chaque fichier inclus |
| `systemctl reload nginx` | appliquer une nouvelle configuration sans couper les connexions |
| `systemctl enable --now nginx` | démarrer tout de suite et au boot |

Les **blocs server** sont les hôtes virtuels de nginx :

```nginx
server {
    listen 80;
    server_name www.example.test;
    root /var/www/example;
    index index.html;
    access_log /var/log/nginx/example.access.log;
    error_log /var/log/nginx/example.error.log;

    location / {
        try_files $uri $uri/ =404;
    }
}

server {
    listen 80;
    server_name example.test;
    return 301 http://www.example.test$request_uri;
}
```

- `try_files` essaie le fichier, puis le répertoire, puis le dernier argument : `=404` (un code d'erreur) ou une
  URI (une redirection interne, celle des contrôleurs frontaux : section @@ref:nginx-php@@).
- `return 301 URL` répond par une redirection ; `$request_uri` est le chemin d'origine avec sa chaîne de requête.
- `server_tokens off;` (dans le contexte `http` : un fichier de `conf.d/` y est inclus) retire la version de
  l'en-tête `Server` et des pages d'erreur.

**Le serveur par défaut.** Une requête dont le `Host` ne correspond à aucun `server_name` va au serveur marqué
`default_server` sur ce port, sinon au premier lu. Pour refuser les noms inconnus :

```nginx
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
```

444 n'est pas un vrai code : nginx ferme la connexion sans répondre (`curl: (52) Empty reply from server`). Un
seul `default_server` par port : retirez d'abord le site par défaut de `sites-enabled/`.

**Les locations.** nginx choisit la location d'une requête dans cet ordre :

1. une correspondance exacte `location = /chemin` ;
2. le plus long préfixe correspondant ; s'il est marqué `^~`, il l'emporte aussitôt ;
3. les expressions régulières `location ~ regex` (`~*` : sans tenir compte de la casse), **dans l'ordre du
   fichier** : la première qui correspond l'emporte ;
4. sinon le plus long préfixe de l'étape 2.

`deny all;` répond 403 ; `return 404;` cache que le fichier existe.
""",
    "nginx and PHP-FPM": "nginx et PHP-FPM",
    """
nginx forwards PHP scripts to PHP-FPM over FastCGI:

```nginx
location ~ \\.php$ {
    try_files $uri =404;
    fastcgi_pass unix:/run/php/php8.4-fpm-example.sock;
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}
```

- `fastcgi_params` (in `/etc/nginx/`) passes the request (`REQUEST_URI`, `QUERY_STRING`, `HTTP_HOST`...);
  `SCRIPT_FILENAME` tells PHP-FPM which file to run.
- `try_files $uri =404` refuses a script that does not exist: without it, `/uploads/image.jpg/x.php` could
  get an uploaded file run as PHP (`cgi.fix_pathinfo`).

**Front controller.** Modern PHP applications route every URL through one `index.php`:

```nginx
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

`/products/42` is not a file: nginx runs `index.php`, which reads the original path in
`$_SERVER['REQUEST_URI']`.

**Directories that must never run code.** An application lets users upload files: if `uploads/` runs
PHP, an attacker uploads a script and runs it. And the developer's `.git/` (history, passwords) or `.env`
must never be served:

```nginx
location ^~ /uploads/ {
    location ~ \\.php$ { return 403; }
}
location ~ /\\. {
    deny all;
}
```

`^~` keeps the regular expression `\\.php$` of the server from catching `/uploads/x.php`; the nested
location refuses it. The rule for the hidden files must come **before** the PHP location (the first
matching regular expression wins).

**502 Bad Gateway.** nginx could not talk to PHP-FPM. `error.log` says why:

- `connect() to unix:/run/php/... failed (2: No such file or directory)`: the pool is not running, or
  the path differs between the pool's `listen` and `fastcgi_pass`;
- `(13: Permission denied)`: the socket belongs to another user. nginx.org's nginx runs as `nginx`,
  Debian's pools give their socket to `www-data`: set `listen.owner` / `listen.group` to `nginx` (or add
  `nginx` to the group).

A pool per site, each with its system user (`useradd --system --no-create-home --shell /usr/sbin/nologin
example`), isolates the customers: one compromised site cannot read the others (with `open_basedir` and
file permissions).
""": """
nginx transmet les scripts PHP à PHP-FPM en FastCGI :

```nginx
location ~ \\.php$ {
    try_files $uri =404;
    fastcgi_pass unix:/run/php/php8.4-fpm-example.sock;
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}
```

- `fastcgi_params` (dans `/etc/nginx/`) transmet la requête (`REQUEST_URI`, `QUERY_STRING`, `HTTP_HOST`...) ;
  `SCRIPT_FILENAME` indique à PHP-FPM quel fichier exécuter.
- `try_files $uri =404` refuse un script qui n'existe pas : sans lui, `/uploads/image.jpg/x.php` pourrait faire
  exécuter un fichier téléversé comme du PHP (`cgi.fix_pathinfo`).

**Contrôleur frontal.** Les applications PHP modernes font passer chaque URL par un seul `index.php` :

```nginx
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

`/products/42` n'est pas un fichier : nginx exécute `index.php`, qui lit le chemin d'origine dans
`$_SERVER['REQUEST_URI']`.

**Des répertoires qui ne doivent jamais exécuter de code.** Une application laisse les utilisateurs téléverser
des fichiers : si `uploads/` exécute du PHP, un attaquant téléverse un script et le lance. Et le `.git/` du
développeur (l'historique, des mots de passe) ou un `.env` ne doivent jamais être servis :

```nginx
location ^~ /uploads/ {
    location ~ \\.php$ { return 403; }
}
location ~ /\\. {
    deny all;
}
```

`^~` empêche l'expression régulière `\\.php$` du serveur d'attraper `/uploads/x.php` ; la location imbriquée le
refuse. La règle des fichiers cachés doit venir **avant** la location PHP (la première expression régulière qui
correspond l'emporte).

**502 Bad Gateway.** nginx n'a pas pu parler à PHP-FPM. `error.log` dit pourquoi :

- `connect() to unix:/run/php/... failed (2: No such file or directory)` : le pool ne tourne pas, ou le chemin
  diffère entre le `listen` du pool et `fastcgi_pass` ;
- `(13: Permission denied)` : la socket appartient à un autre utilisateur. Le nginx de nginx.org tourne sous
  `nginx`, les pools de Debian donnent leur socket à `www-data` : mettez `listen.owner` / `listen.group` à
  `nginx` (ou ajoutez `nginx` au groupe).

Un pool par site, chacun avec son utilisateur système (`useradd --system --no-create-home --shell /usr/sbin/nologin
example`), isole les clients : un site compromis ne peut pas lire les autres (avec `open_basedir` et les droits
des fichiers).
""",
    "MariaDB": "MariaDB",
    """
MariaDB (a fork of MySQL, the same protocol and commands) is the database of most PHP applications.
Debian 13 ships MariaDB 11.8: server `mariadbd` (unit `mariadb`), client `mariadb` (also `mysql`).

**Files.** `/etc/mysql/mariadb.conf.d/50-server.cnf` holds the server settings, among them:

```ini
[mysqld]
bind-address = 127.0.0.1
```

By default the server listens on the loopback only. To serve other machines, set `bind-address = 0.0.0.0`
(or the address of the server) in a file read **after** it (`60-network.cnf`) or in the file itself, then
restart. The data is in `/var/lib/mysql`, the log in `journalctl -u mariadb`.

**Accounts are `user@host`.** `'shop'@'192.0.2.20'` and `'shop'@'%'` are two different accounts, with
their own passwords and rights. The host part may be an address, a name (resolved by a reverse lookup,
unless `skip-name-resolve`), a pattern (`'192.0.2.%'`), `localhost` (the unix socket) or `%` (anywhere).
An empty user name `''` is an **anonymous** account: anyone matching the host gets in.

On Debian, `root@localhost` logs in through the **unix socket** (`unix_socket` plugin): the system user
root runs `mariadb` without a password, and no one can log in as root over the network.

```sql
SELECT user, host FROM mysql.user;
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'secret';
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
DROP USER ''@'localhost';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'new-secret';
```

**Least privilege.** An application account gets the rights it needs on its own database only: never
`ALL ON *.*`, never `WITH GRANT OPTION`, never from `%` when the application runs on a known host.

**Securing a server.** `mariadb-secure-installation` asks a few questions; by hand, it amounts to: no
anonymous account, no root reachable from the network, no `test` database (open to everyone on old
installations), then checking `SELECT user, host FROM mysql.user` and `SHOW DATABASES`.

**Databases, character sets, import and export.**

```sql
CREATE DATABASE shop CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
```

`utf8mb4` is real UTF-8 (`utf8`, alias `utf8mb3`, cannot store emoji and some characters).

| command | role |
|---|---|
| `mariadb shop < dump.sql` | run an SQL file in the database `shop` (import) |
| `mariadb-dump shop > dump.sql` | export a database (`--single-transaction` for InnoDB, `--all-databases`) |
| `mariadb -h 192.0.2.30 -u shop -p shop` | connect over the network to the database `shop` (`-p`: asks the password) |
| `mariadb -e 'SHOW DATABASES'` | one query from the shell (`-N -B`: raw output for scripts) |

**Client errors.**

| error | meaning |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | the server is not running (local connection) |
| `ERROR 2002 (HY000): Can't connect to server on '...'` (2003 on older clients) | nothing listens there (`bind-address`, stopped server, firewall) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | no account at all for this client's host |
| `ERROR 1045 (28000): Access denied for user` | wrong password, or an account of this host without this user |
| `ERROR 1698 (28000): Access denied for user` | an account without a password to check (`root@localhost`: unix socket), or an account of this host without this user |
| `ERROR 1044 / 1142` | connected, but no right on that database / table |

Since MariaDB 11.4 the connections are encrypted by default: the server makes itself a certificate and the
client checks it with the password. A server that refuses a client before the end of the TLS handshake
makes the client say `ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The
authenticity of the following error cannot be verified: 1130 - Host '...' is not allowed to connect`: the
real error is the one after *cannot be verified*.
""": """
MariaDB (un fork de MySQL : même protocole et mêmes commandes) est la base de données de la plupart des
applications PHP. Debian 13 fournit MariaDB 11.8 : le serveur `mariadbd` (unité `mariadb`), le client `mariadb`
(aussi `mysql`).

**Fichiers.** `/etc/mysql/mariadb.conf.d/50-server.cnf` contient les réglages du serveur, dont :

```ini
[mysqld]
bind-address = 127.0.0.1
```

Par défaut le serveur n'écoute que sur la boucle locale. Pour servir d'autres machines, mettez
`bind-address = 0.0.0.0` (ou l'adresse du serveur) dans un fichier lu **après** lui (`60-network.cnf`) ou dans
ce fichier même, puis redémarrez. Les données sont dans `/var/lib/mysql`, le journal dans
`journalctl -u mariadb`.

**Les comptes sont `utilisateur@hôte`.** `'shop'@'192.0.2.20'` et `'shop'@'%'` sont deux comptes différents,
avec leurs mots de passe et leurs droits. La partie hôte peut être une adresse, un nom (résolu par une recherche
inverse, sauf avec `skip-name-resolve`), un motif (`'192.0.2.%'`), `localhost` (la socket unix) ou `%`
(n'importe où). Un nom d'utilisateur vide `''` est un compte **anonyme** : quiconque correspond à l'hôte entre.

Sous Debian, `root@localhost` se connecte par la **socket unix** (greffon `unix_socket`) : l'utilisateur
système root lance `mariadb` sans mot de passe, et personne ne peut se connecter en root par le réseau.

```sql
SELECT user, host FROM mysql.user;
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'secret';
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
DROP USER ''@'localhost';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'new-secret';
```

**Moindre privilège.** Un compte d'application reçoit les droits dont il a besoin sur sa propre base seulement :
jamais `ALL ON *.*`, jamais `WITH GRANT OPTION`, jamais depuis `%` quand l'application tourne sur un hôte connu.

**Sécuriser un serveur.** `mariadb-secure-installation` pose quelques questions ; à la main, cela revient à :
pas de compte anonyme, pas de root joignable par le réseau, pas de base `test` (ouverte à tous sur les
anciennes installations), puis vérifier `SELECT user, host FROM mysql.user` et `SHOW DATABASES`.

**Bases, jeux de caractères, import et export.**

```sql
CREATE DATABASE shop CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
```

`utf8mb4` est le vrai UTF-8 (`utf8`, alias `utf8mb3`, ne peut pas stocker les emoji et certains caractères).

| commande | rôle |
|---|---|
| `mariadb shop < dump.sql` | exécuter un fichier SQL dans la base `shop` (import) |
| `mariadb-dump shop > dump.sql` | exporter une base (`--single-transaction` pour InnoDB, `--all-databases`) |
| `mariadb -h 192.0.2.30 -u shop -p shop` | se connecter par le réseau à la base `shop` (`-p` : demande le mot de passe) |
| `mariadb -e 'SHOW DATABASES'` | une requête depuis le shell (`-N -B` : sortie brute pour les scripts) |

**Erreurs du client.**

| erreur | signification |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | le serveur ne tourne pas (connexion locale) |
| `ERROR 2002 (HY000): Can't connect to server on '...'` (2003 avec les anciens clients) | rien n'écoute là (`bind-address`, serveur arrêté, pare-feu) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | aucun compte pour l'hôte de ce client |
| `ERROR 1045 (28000): Access denied for user` | mauvais mot de passe, ou un compte de cet hôte sans cet utilisateur |
| `ERROR 1698 (28000): Access denied for user` | un compte sans mot de passe à vérifier (`root@localhost` : socket unix), ou un compte de cet hôte sans cet utilisateur |
| `ERROR 1044 / 1142` | connecté, mais sans droit sur cette base / table |

Depuis MariaDB 11.4 les connexions sont chiffrées par défaut : le serveur se fait un certificat et le client le
vérifie grâce au mot de passe. Un serveur qui refuse un client avant la fin de la négociation TLS fait dire au
client `ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the
following error cannot be verified: 1130 - Host '...' is not allowed to connect` : la vraie erreur est celle qui
suit *cannot be verified*.
""",
    "WordPress": "WordPress",
    """
WordPress is the most used CMS (*content management system*): PHP code, a MariaDB/MySQL database for the
content and the settings, and a directory `wp-content/` for the themes, plugins and uploaded files.

**Installing it** on a hosting account:

1. a database and an account with all rights on it, and nothing else (the SQL below);
2. the files in the document root of the site (usually the archive of wordpress.org; in this lab, the
   Debian package in `/usr/share/wordpress`, to copy with `cp -a` to keep its links);
3. `wp-config.php`, made from `wp-config-sample.php`: `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`
   (`localhost`: the unix socket), the eight keys and salts (random strings that sign the cookies:
   <https://api.wordpress.org/secret-key/1.1/salt/> prints a set, or any long random string) and
   `$table_prefix` (`wp_`);
4. a web server serving the directory with PHP, `index.php` as index;
5. the installer: open the site in a browser (`/wp-admin/install.php`), give the title, the administrator
   account and its e-mail; WordPress creates its tables.

```sql
CREATE DATABASE wordpress CHARACTER SET utf8mb4;
CREATE USER 'wpuser'@'localhost' IDENTIFIED BY 'secret';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wpuser'@'localhost';
```

Debian's package adds its own `wp-config.php`, which reads `/etc/wordpress/config-<host name>.php`
(one file per blog when `/usr/share/wordpress` is served directly); a copy with a classic
`wp-config.php` works like any other hosting.

**Addresses.** The options `siteurl` (where the files are) and `home` (the address of the site) are set
by the installer from the URL used: install from the real name of the site, not from the server's
address, or every link points to the address. Both are in **Settings → General**, or in the table
`wp_options`.

**Permalinks** (**Settings → Permalinks**): *Plain* gives `/?p=123`; *Post name* gives
`/opening-hours/` (option `permalink_structure` = `/%postname%/`). Those URLs are not files: the web
server must send them to `index.php`.

- Apache: `AllowOverride All` (or `FileInfo`) on the directory, `a2enmod rewrite`, and WordPress's
  `.htaccess` below (written by WordPress when it can, or by hand);
- nginx: `try_files $uri $uri/ /index.php?$args;` in `location /` (section @@ref:nginx-php@@).

```apache
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
```

Saving the permalink settings once in the administration also flushes WordPress's own rewrite rules
(stored in the database).

**Permissions.** The PHP processes must read every file and write only `wp-content/uploads` (and
`wp-content` for updates from the administration, which many hosts refuse: updates then go through the
system's packages or by hand).
""": """
WordPress est le CMS (*content management system*, système de gestion de contenu) le plus utilisé : du code PHP,
une base MariaDB/MySQL pour le contenu et les réglages, et un répertoire `wp-content/` pour les thèmes, les
extensions et les fichiers téléversés.

**L'installer** sur un compte d'hébergement :

1. une base de données et un compte qui a tous les droits dessus, et rien d'autre (le SQL ci-dessous) ;
2. les fichiers dans la racine des documents du site (d'habitude l'archive de wordpress.org ; dans ce TP, le
   paquet Debian dans `/usr/share/wordpress`, à copier avec `cp -a` pour garder ses liens) ;
3. `wp-config.php`, fait à partir de `wp-config-sample.php` : `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`
   (`localhost` : la socket unix), les huit clés et sels (des chaînes aléatoires qui signent les cookies :
   <https://api.wordpress.org/secret-key/1.1/salt/> en affiche un jeu, ou n'importe quelle longue chaîne
   aléatoire) et `$table_prefix` (`wp_`) ;
4. un serveur web qui sert le répertoire avec PHP, `index.php` comme index ;
5. l'installeur : ouvrir le site dans un navigateur (`/wp-admin/install.php`), donner le titre, le compte
   administrateur et son adresse électronique ; WordPress crée ses tables.

```sql
CREATE DATABASE wordpress CHARACTER SET utf8mb4;
CREATE USER 'wpuser'@'localhost' IDENTIFIED BY 'secret';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wpuser'@'localhost';
```

Le paquet de Debian ajoute son propre `wp-config.php`, qui lit `/etc/wordpress/config-<nom d'hôte>.php` (un
fichier par blog quand `/usr/share/wordpress` est servi directement) ; une copie avec un `wp-config.php`
classique fonctionne comme n'importe quel hébergement.

**Adresses.** Les options `siteurl` (où sont les fichiers) et `home` (l'adresse du site) sont fixées par
l'installeur d'après l'URL utilisée : installez depuis le vrai nom du site, pas depuis l'adresse du serveur,
sinon tous les liens pointent vers l'adresse. Les deux sont dans **Réglages → Général**, ou dans la table
`wp_options`.

**Permaliens** (**Réglages → Permaliens**) : *Simple* donne `/?p=123` ; *Titre de la publication* donne
`/opening-hours/` (option `permalink_structure` = `/%postname%/`). Ces URL ne sont pas des fichiers : le serveur
web doit les envoyer à `index.php`.

- Apache : `AllowOverride All` (ou `FileInfo`) sur le répertoire, `a2enmod rewrite`, et le `.htaccess` de
  WordPress ci-dessous (écrit par WordPress quand il le peut, sinon à la main) ;
- nginx : `try_files $uri $uri/ /index.php?$args;` dans `location /` (section @@ref:nginx-php@@).

```apache
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
```

Enregistrer une fois les réglages des permaliens dans l'administration vide aussi les règles de réécriture de
WordPress lui-même (rangées dans la base).

**Droits.** Les processus PHP doivent lire tous les fichiers et n'écrire que dans `wp-content/uploads` (et
`wp-content` pour les mises à jour depuis l'administration, que beaucoup d'hébergeurs refusent : les mises à
jour passent alors par les paquets du système ou se font à la main).
""",
    "HTTPS on Apache": "HTTPS sur Apache",
    """
`mod_ssl` (`a2enmod ssl`) adds `Listen 443` through `ports.conf`. A virtual host on port 443:

```apache
<VirtualHost *:443>
    ServerName www.example.test
    DocumentRoot /var/www/example
    SSLEngine on
    SSLCertificateFile /etc/ssl/example/www.example.test.crt
    SSLCertificateKeyFile /etc/ssl/example/www.example.test.key
    Protocols h2 http/1.1
    Header always set Strict-Transport-Security "max-age=31536000"
</VirtualHost>
```

- The certificate must name the site (subject alternative name) and be signed by an authority the
  clients trust (`curl --cacert ca.crt` for a private one; Let's Encrypt with `certbot` on the Internet).
  The key belongs to root only (mode 600).
- **HSTS** (`Strict-Transport-Security`, `mod_headers`): the browser remembers to use HTTPS only for this
  name during `max-age` seconds (one year = 31536000); it is only honoured on HTTPS answers.
- **HTTP/2** (`mod_http2`, `Protocols h2 http/1.1`): several requests multiplexed on one connection,
  negotiated in the TLS handshake (ALPN). mod_http2 refuses the MPM `prefork`: move PHP to PHP-FPM
  first (section @@ref:php@@). `curl -sv --http2 https://...` prints `using HTTP/2`.
- A redirect of HTTP to HTTPS (`Redirect permanent / https://...` in the port 80 virtual host) is the
  usual last step; this lab keeps HTTP answering.
""": """
`mod_ssl` (`a2enmod ssl`) ajoute `Listen 443` par `ports.conf`. Un hôte virtuel sur le port 443 :

```apache
<VirtualHost *:443>
    ServerName www.example.test
    DocumentRoot /var/www/example
    SSLEngine on
    SSLCertificateFile /etc/ssl/example/www.example.test.crt
    SSLCertificateKeyFile /etc/ssl/example/www.example.test.key
    Protocols h2 http/1.1
    Header always set Strict-Transport-Security "max-age=31536000"
</VirtualHost>
```

- Le certificat doit nommer le site (*subject alternative name*) et être signé par une autorité à laquelle les
  clients font confiance (`curl --cacert ca.crt` pour une autorité privée ; Let's Encrypt avec `certbot` sur
  Internet). La clé n'appartient qu'à root (mode 600).
- **HSTS** (`Strict-Transport-Security`, `mod_headers`) : le navigateur retient de n'utiliser que HTTPS pour ce
  nom pendant `max-age` secondes (un an = 31536000) ; il n'est pris en compte que sur les réponses HTTPS.
- **HTTP/2** (`mod_http2`, `Protocols h2 http/1.1`) : plusieurs requêtes multiplexées sur une connexion,
  négocié pendant la négociation TLS (ALPN). mod_http2 refuse le MPM `prefork` : passez d'abord PHP à PHP-FPM
  (section @@ref:php@@). `curl -sv --http2 https://...` affiche `using HTTP/2`.
- Une redirection de HTTP vers HTTPS (`Redirect permanent / https://...` dans l'hôte virtuel du port 80) est la
  dernière étape habituelle ; ce TP garde HTTP qui répond.
""",
    "Hardening a hosted site": "Durcir un site hébergé",
    """
| risk | measure |
|---|---|
| version disclosure | `ServerTokens Prod` / `ServerSignature Off`, `server_tokens off`, `expose_php = Off` |
| one site reading another | one PHP-FPM pool and one system user per site, `open_basedir`, files not readable by others |
| database account too powerful | rights on its own database only, from its own host only |
| code uploaded and run | no PHP in upload directories (`Require all denied` / `return 403` on `.php` there) |
| secrets served | password files and `.git/`, `.env` out of the document root or refused |
| configuration readable | `wp-config.php` mode 640, group of the PHP processes (`chown root:www-data`) |
| admin interface abused | `DISALLOW_FILE_EDIT` (no editor of PHP files in WordPress), strong passwords, HTTPS |
| old protocols | `xmlrpc.php` of WordPress (brute force amplification, pingback abuse) refused when unused |

For WordPress:

```php
define( 'DISALLOW_FILE_EDIT', true );   // in wp-config.php, before "That's all, stop editing!"
```

```apache
<Directory /var/www/blog>
    <Files xmlrpc.php>
        Require all denied
    </Files>
</Directory>
<Directory /var/www/blog/wp-content/uploads>
    <FilesMatch "\\.php$">
        Require all denied
    </FilesMatch>
</Directory>
```

The nginx forms: `location = /xmlrpc.php { deny all; }` and the `uploads` location of section
@@ref:nginx-php@@.
""": """
| risque | mesure |
|---|---|
| divulgation de la version | `ServerTokens Prod` / `ServerSignature Off`, `server_tokens off`, `expose_php = Off` |
| un site qui lit un autre site | un pool PHP-FPM et un utilisateur système par site, `open_basedir`, des fichiers illisibles par les autres |
| un compte de base trop puissant | des droits sur sa propre base seulement, depuis son propre hôte seulement |
| du code téléversé puis exécuté | pas de PHP dans les répertoires de téléversement (`Require all denied` / `return 403` sur les `.php` qui s'y trouvent) |
| des secrets servis | les fichiers de mots de passe et `.git/`, `.env` hors de la racine des documents ou refusés |
| une configuration lisible | `wp-config.php` en mode 640, groupe des processus PHP (`chown root:www-data`) |
| une interface d'administration détournée | `DISALLOW_FILE_EDIT` (pas d'éditeur de fichiers PHP dans WordPress), mots de passe solides, HTTPS |
| de vieux protocoles | le `xmlrpc.php` de WordPress (amplification de force brute, abus des pingbacks) refusé s'il ne sert pas |

Pour WordPress :

```php
define( 'DISALLOW_FILE_EDIT', true );   // in wp-config.php, before "That's all, stop editing!"
```

```apache
<Directory /var/www/blog>
    <Files xmlrpc.php>
        Require all denied
    </Files>
</Directory>
<Directory /var/www/blog/wp-content/uploads>
    <FilesMatch "\\.php$">
        Require all denied
    </FilesMatch>
</Directory>
```

Les formes nginx : `location = /xmlrpc.php { deny all; }` et la location `uploads` de la section
@@ref:nginx-php@@.
""",
    "Troubleshooting and cheat sheet": "Dépannage et aide-mémoire",
    """
**Method.** Follow the request: is the daemon running (`systemctl status`), is it listening
(`ss -ltnp`), which site answers (`apache2ctl -S`, `nginx -T`), what does the log say (`error.log`,
`journalctl -u <unit>`), which file is served (`curl -i`), does PHP run (`php_sapi_name()`), can PHP reach
the database (`mariadb -u ... -h ...` from the web server).

| symptom | first suspect |
|---|---|
| connection refused | daemon stopped, wrong port, `bind-address` |
| the wrong site answers | `ServerName` / `server_name` typo, default site removed, name not in DNS / hosts |
| 403 | directory not granted, listing disabled, file permissions (`namei -l /path`) |
| 404 | wrong `DocumentRoot` / `root`, permalinks without rewriting |
| 500 | `.htaccess` directive not allowed or module missing, PHP fatal error (`error.log`) |
| 502 | PHP-FPM stopped, socket path or permissions |
| PHP source shown | no handler: mod_php disabled and PHP-FPM not configured |
| *Error establishing a database connection* | `wp-config.php` values, account or host, server stopped |

| task | command |
|---|---|
| start now and at boot | `systemctl enable --now <unit>` |
| apply a configuration | `apache2ctl configtest && systemctl reload apache2`, `nginx -t && systemctl reload nginx` |
| enable a site / module / conf | `a2ensite`, `a2enmod`, `a2enconf` (and `a2dis*`) |
| list the sites | `apache2ctl -S`, `nginx -T | grep server_name` |
| test a site | `curl -i http://www.example.test/`, `curl --connect-to ::192.0.2.10: ...` |
| follow a log | `tail -f /var/log/apache2/error.log`, `journalctl -fu php8.4-fpm` |
| PHP-FPM configuration test | `php-fpm8.4 -t` |
| MariaDB as root | `mariadb` (unix socket) |
| accounts and rights | `SELECT user, host FROM mysql.user; SHOW GRANTS FOR 'u'@'h';` |
| password file | `htpasswd -c -B /etc/apache2/htpasswd-example alice` |
""": """
**Méthode.** Suivre la requête : le démon tourne-t-il (`systemctl status`), écoute-t-il (`ss -ltnp`), quel site
répond (`apache2ctl -S`, `nginx -T`), que dit le journal (`error.log`, `journalctl -u <unité>`), quel fichier est
servi (`curl -i`), PHP s'exécute-t-il (`php_sapi_name()`), PHP joint-il la base (`mariadb -u ... -h ...` depuis
le serveur web).

| symptôme | premier suspect |
|---|---|
| connexion refusée | démon arrêté, mauvais port, `bind-address` |
| le mauvais site répond | faute dans `ServerName` / `server_name`, site par défaut supprimé, nom absent du DNS / de hosts |
| 403 | répertoire non autorisé, listage désactivé, droits des fichiers (`namei -l /chemin`) |
| 404 | mauvais `DocumentRoot` / `root`, permaliens sans réécriture |
| 500 | directive de `.htaccess` non autorisée ou module absent, erreur fatale PHP (`error.log`) |
| 502 | PHP-FPM arrêté, chemin ou droits de la socket |
| source PHP affiché | pas de gestionnaire : mod_php désactivé et PHP-FPM non configuré |
| *Error establishing a database connection* | valeurs de `wp-config.php`, compte ou hôte, serveur arrêté |

| tâche | commande |
|---|---|
| démarrer tout de suite et au boot | `systemctl enable --now <unité>` |
| appliquer une configuration | `apache2ctl configtest && systemctl reload apache2`, `nginx -t && systemctl reload nginx` |
| activer un site / module / conf | `a2ensite`, `a2enmod`, `a2enconf` (et `a2dis*`) |
| lister les sites | `apache2ctl -S`, `nginx -T | grep server_name` |
| tester un site | `curl -i http://www.example.test/`, `curl --connect-to ::192.0.2.10: ...` |
| suivre un journal | `tail -f /var/log/apache2/error.log`, `journalctl -fu php8.4-fpm` |
| tester la configuration de PHP-FPM | `php-fpm8.4 -t` |
| MariaDB en root | `mariadb` (socket unix) |
| comptes et droits | `SELECT user, host FROM mysql.user; SHOW GRANTS FOR 'u'@'h';` |
| fichier de mots de passe | `htpasswd -c -B /etc/apache2/htpasswd-example alice` |
""",
    "Part 1: solution (Apache service and global settings)": "Partie 1 : solution (service Apache et réglages globaux)",
    "Part 2: solution (Apache name-based virtual hosts)": "Partie 2 : solution (hôtes virtuels Apache par nom)",
    "Part 3: solution (directories, authentication, .htaccess)": "Partie 3 : solution (répertoires, authentification, .htaccess)",
    "Part 4: solution (PHP-FPM behind Apache)": "Partie 4 : solution (PHP-FPM derrière Apache)",
    "Part 5: solution (nginx server blocks)": "Partie 5 : solution (blocs server de nginx)",
    "Part 6: solution (nginx and a PHP-FPM pool)": "Partie 6 : solution (nginx et un pool PHP-FPM)",
    "Part 7: solution (MariaDB server)": "Partie 7 : solution (serveur MariaDB)",
    "Part 8: solution (WordPress on MariaDB)": "Partie 8 : solution (WordPress sur MariaDB)",
    "Bonus: solution (HTTPS, HSTS and HTTP/2 on Apache)": "Bonus : solution (HTTPS, HSTS et HTTP/2 sur Apache)",
    "Bonus: solution (WordPress hardening, after part 8)": "Bonus : solution (durcissement de WordPress, après la partie 8)",
    "Reference solution: every part and both bonuses, forms filled.": "Solution de référence : toutes les parties et les deux bonus, formulaires remplis.",
    "WebNest: this session": "WebNest : cette séance",
    """
You are the new administrator of **WebNest**, a small hosting company. Its servers are on the network
`{net}`, all reachable from your workstation `client`:

| machine | address | role |
|---|---|---|
| `client` | {client} | your workstation: `curl`, `firefox`; every site name is in its `/etc/hosts` |
| `apache` | {apache} | Apache 2.4 (parts 1 to 4, bonus HTTPS) |
| `nginx` | {nginx} | nginx 1.30 (parts 5 and 6); also the application server of the shop (part 7) |
| `db` | {db} | MariaDB 11.8, the database server of the shop (part 7) |
| `cms` | {cms} | WordPress 6.8 and MariaDB for the blog of a customer (part 8, bonus hardening) |

The sites of the customers (their files are already in `/var/www/<name>/` of their server):

| site | server | part |
|---|---|---|
| `www.{a1}.test` and `{a1}.test` | apache | 2 (and the bonus HTTPS) |
| `www.{a2}.test` and `{a2}.test` | apache | 2 |
| `www.{a3}.test` | apache | 3 |
| `www.{a4}.test` | apache | 4 |
| `www.{n1}.test` and `{n1}.test` | nginx | 5 |
| `www.{n2}.test` | nginx | 5 |
| `www.{n3}.test` | nginx | 6 |
| `{blog}` | cms | 8 (and the bonus hardening) |

Accounts given to you:

| where | account | password |
|---|---|---|
| part 3, `/private/` of `www.{a3}.test` | `{editor}` | `{editor_pw}` |
| part 7, MariaDB on `db` | `{shop_user}` | `{shop_pw}` |
| part 8, MariaDB on `cms` | `{wp_user}` | `{wp_pw}` |
| part 8, administrator of WordPress | `{admin}` | `{admin_pw}` |

**How to work.**

- Every part has its own sites or its own machine: do them in any order; a part done gives all its points,
  whatever the state of the others.
- On every server the daemons are installed but **stopped and not enabled**: starting them, and making them
  start at boot (`systemctl enable --now ...`), is part of the work.
- From `client`, `curl -i http://www.{a1}.test/` shows the status, the headers and the page;
  `curl --connect-to ::<address>: http://<any name>/` sends any name to any server (section @@ref:http@@).
  `firefox` opens the sites too (the WordPress installer).
- After a change: test the configuration (`apache2ctl configtest`, `nginx -t`), then `systemctl reload`.

**What the evaluation does.** It sends requests from a hidden machine of the network, reads the state of
the servers (`systemctl`, `apache2ctl -S` and `-M`, `nginx -T`, SQL queries as root through the unix
socket), logs in to WordPress with the administrator account, and, for the bonus of part 8, drops
`wp-content/uploads/sre-probe.php` in the blog for a few seconds.
""": """
Vous êtes le nouvel administrateur de **WebNest**, un petit hébergeur. Ses serveurs sont sur le réseau
`{net}`, tous joignables depuis votre poste `client` :

| machine | adresse | rôle |
|---|---|---|
| `client` | {client} | votre poste : `curl`, `firefox` ; tous les noms des sites sont dans son `/etc/hosts` |
| `apache` | {apache} | Apache 2.4 (parties 1 à 4, bonus HTTPS) |
| `nginx` | {nginx} | nginx 1.30 (parties 5 et 6) ; aussi le serveur d'application de la boutique (partie 7) |
| `db` | {db} | MariaDB 11.8, le serveur de base de données de la boutique (partie 7) |
| `cms` | {cms} | WordPress 6.8 et MariaDB pour le blog d'un client (partie 8, bonus durcissement) |

Les sites des clients (leurs fichiers sont déjà dans `/var/www/<nom>/` de leur serveur) :

| site | serveur | partie |
|---|---|---|
| `www.{a1}.test` et `{a1}.test` | apache | 2 (et le bonus HTTPS) |
| `www.{a2}.test` et `{a2}.test` | apache | 2 |
| `www.{a3}.test` | apache | 3 |
| `www.{a4}.test` | apache | 4 |
| `www.{n1}.test` et `{n1}.test` | nginx | 5 |
| `www.{n2}.test` | nginx | 5 |
| `www.{n3}.test` | nginx | 6 |
| `{blog}` | cms | 8 (et le bonus durcissement) |

Les comptes qui vous sont donnés :

| où | compte | mot de passe |
|---|---|---|
| partie 3, `/private/` de `www.{a3}.test` | `{editor}` | `{editor_pw}` |
| partie 7, MariaDB sur `db` | `{shop_user}` | `{shop_pw}` |
| partie 8, MariaDB sur `cms` | `{wp_user}` | `{wp_pw}` |
| partie 8, administrateur de WordPress | `{admin}` | `{admin_pw}` |

**Comment travailler.**

- Chaque partie a ses propres sites ou sa propre machine : faites-les dans l'ordre que vous voulez ; une
  partie faite donne tous ses points, quel que soit l'état des autres.
- Sur chaque serveur, les démons sont installés mais **arrêtés et non activés** : les démarrer, et les faire
  démarrer au boot (`systemctl enable --now ...`), fait partie du travail.
- Depuis `client`, `curl -i http://www.{a1}.test/` montre le code d'état, les en-têtes et la page ;
  `curl --connect-to ::<adresse>: http://<n'importe quel nom>/` envoie n'importe quel nom à n'importe quel
  serveur (section @@ref:http@@). `firefox` ouvre aussi les sites (l'installeur de WordPress).
- Après une modification : testez la configuration (`apache2ctl configtest`, `nginx -t`), puis
  `systemctl reload`.

**Ce que fait l'évaluation.** Elle envoie des requêtes depuis une machine cachée du réseau, lit l'état des
serveurs (`systemctl`, `apache2ctl -S` et `-M`, `nginx -T`, des requêtes SQL en root par la socket unix), se
connecte à WordPress avec le compte administrateur et, pour le bonus de la partie 8, dépose
`wp-content/uploads/sre-probe.php` dans le blog pendant quelques secondes.
""",
    """
**For the instructor.** Every question ends with its solution. The state `final` applies every part and
both bonuses (100 + 8, the forms through the cheat answers); `solve_part1` to `solve_part8`,
`solve_bonus_https` and `solve_bonus_hardening` (after part 8) apply one part each. The parts are graded
independently: one site or one machine each. The servers can take a minute to settle after `final`
(PHP's opcache revalidates `wp-config.php` after 2 s, WordPress is installed at step 2).
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution. L'état `final` applique toutes les parties et
les deux bonus (100 + 8, les formulaires par les réponses de triche) ; `solve_part1` à `solve_part8`,
`solve_bonus_https` et `solve_bonus_hardening` (après la partie 8) appliquent chacun une partie. Les parties
sont notées indépendamment : un site ou une machine chacune. Les serveurs peuvent mettre une minute à se
stabiliser après `final` (l'opcache de PHP revalide `wp-config.php` au bout de 2 s, WordPress est installé à
l'étape 2).
""",
    "Part 1 — Apache: the service and the global settings": "Partie 1 — Apache : le service et les réglages globaux",
    "Apache: the service and the global settings": "Apache : le service et les réglages globaux",
    """
Sections @@ref:apache@@ and @@ref:apache-global@@. On `apache`:

1. Start Apache and make it start at boot.
2. Give Apache a global name, `ServerName apache.webnest.test`: `apache2ctl configtest` must no longer print
   the warning AH00558.
3. Hide the version: the `Server` header must be just `Apache`, and the error pages must not show the
   signature of the server.
4. WebNest's placeholder page is in `{root}/` (`index.html`). Make this directory the `DocumentRoot` of
   the default site (`000-default.conf`): `http://{apache}/` must show it.
""": """
Sections @@ref:apache@@ et @@ref:apache-global@@. Sur `apache` :

1. Démarrez Apache et faites-le démarrer au boot.
2. Donnez à Apache un nom global, `ServerName apache.webnest.test` : `apache2ctl configtest` ne doit plus
   afficher l'avertissement AH00558.
3. Cachez la version : l'en-tête `Server` doit être simplement `Apache`, et les pages d'erreur ne doivent pas
   montrer la signature du serveur.
4. La page d'attente de WebNest est dans `{root}/` (`index.html`). Faites de ce répertoire le `DocumentRoot`
   du site par défaut (`000-default.conf`) : `http://{apache}/` doit l'afficher.
""",
    """
**Hint 1.** The commands and the files of Apache are in section @@ref:apache@@. Section
@@ref:apache-global@@ has one paragraph per step: the global name, the two directives that hide the
version, and the block that opens a directory outside `/var/www`.
""": """
**Indice 1.** Les commandes et les fichiers d'Apache sont dans la section @@ref:apache@@. La section
@@ref:apache-global@@ a un paragraphe par étape : le nom global, les deux directives qui cachent la
version, et le bloc qui ouvre un répertoire hors de `/var/www`.
""",
    """
**Hint 2.**

- A file of `conf-available/` does nothing until `a2enconf`, and the last value read wins: the version
  stays in the header when your file is read before `security.conf`. A name that comes after it in
  alphabetical order avoids this.
- Two places to look at for the version: the header (`curl -I`) and the bottom of an error page (`curl`
  of a page that does not exist). One directive for each.
- Change `DocumentRoot` first and reload: look at the answer and at the end of
  `/var/log/apache2/error.log` before you open the directory, the question under the text is about this
  moment.
- A `ServerName` written in the default site is not the global one: `apache2ctl configtest` goes on
  printing AH00558.
""": """
**Indice 2.**

- Un fichier de `conf-available/` ne fait rien avant `a2enconf`, et la dernière valeur lue l'emporte :
  la version reste dans l'en-tête quand votre fichier est lu avant `security.conf`. Un nom qui vient
  après lui dans l'ordre alphabétique l'évite.
- Deux endroits à regarder pour la version : l'en-tête (`curl -I`) et le bas d'une page d'erreur (`curl`
  d'une page qui n'existe pas). Une directive pour chacun.
- Changez d'abord `DocumentRoot` et rechargez : regardez la réponse et la fin de
  `/var/log/apache2/error.log` avant d'ouvrir le répertoire, la question sous le texte porte sur ce
  moment.
- Un `ServerName` écrit dans le site par défaut n'est pas le nom global : `apache2ctl configtest`
  continue d'afficher AH00558.
""",
    """
**Hint 3.** On `apache`, `systemctl enable --now apache2`, then the file
`/etc/apache2/sites-available/000-default.conf`:

```apache
{site}```

`systemctl reload apache2` (answer the question now), then the file
`/etc/apache2/conf-available/webnest.conf`:

```apache
{conf}```

and:

```
a2enconf webnest
systemctl reload apache2
```
""": """
**Indice 3.** Sur `apache`, `systemctl enable --now apache2`, puis le fichier
`/etc/apache2/sites-available/000-default.conf` :

```apache
{site}```

`systemctl reload apache2` (répondez à la question maintenant), puis le fichier
`/etc/apache2/conf-available/webnest.conf` :

```apache
{conf}```

et :

```
a2enconf webnest
systemctl reload apache2
```
""",
    """
**Solution.** `systemctl enable --now apache2`, then a configuration file of our own, read after
`security.conf` (alphabetical order), with the global name, the two directives that hide the version and
the access to `/srv/www/`:

```apache
{global_conf}
```

`a2enconf webnest`; in `000-default.conf`, `DocumentRoot {root}`; `apache2ctl configtest`
(`Syntax OK`, no AH00558), `systemctl reload apache2`. Before the `<Directory /srv/www/>` block, the page
answers **403** (`AH01630: client denied by server configuration` in `error.log`): `apache2.conf` only
grants `/var/www` and `/usr/share`. `curl -I http://{apache}/` shows `Server: Apache`.
""": """
**Solution.** `systemctl enable --now apache2`, puis un fichier de configuration à nous, lu après
`security.conf` (ordre alphabétique), avec le nom global, les deux directives qui cachent la version et
l'accès à `/srv/www/` :

```apache
{global_conf}
```

`a2enconf webnest` ; dans `000-default.conf`, `DocumentRoot {root}` ; `apache2ctl configtest`
(`Syntax OK`, plus d'AH00558), `systemctl reload apache2`. Avant le bloc `<Directory /srv/www/>`, la page
répond **403** (`AH01630: client denied by server configuration` dans `error.log`) : `apache2.conf`
n'autorise que `/var/www` et `/usr/share`. `curl -I http://{apache}/` montre `Server: Apache`.
""",
    """
**Question.** Change the `DocumentRoot` first and reload Apache *before* allowing the directory: which status
does `http://{apache}/` get? @@{{p1_status:>{choices}}}@@
""": """
**Question.** Changez d'abord le `DocumentRoot` et rechargez Apache *avant* d'autoriser le répertoire : quel
code d'état obtient `http://{apache}/` ? @@{{p1_status:>{choices}}}@@
""",
    """
**Hint 1.** The number on the first line of `curl -i http://{apache}/`, from `client`. Directory already
open? Comment out its `<Directory>` block, reload, read the number, and put the block back. The table of
section @@ref:http@@ gives the meaning of the codes.
""": """
**Indice 1.** Le nombre de la première ligne de `curl -i http://{apache}/`, depuis `client`. Répertoire
déjà ouvert ? Mettez son bloc `<Directory>` en commentaire, rechargez, lisez le nombre, et remettez le
bloc. Le tableau de la section @@ref:http@@ donne le sens des codes.
""",
    "Apache is running and enabled at boot": "Apache tourne et est activé au boot",
    "a global ServerName: no AH00558 warning": "un ServerName global : pas d'avertissement AH00558",
    "the Server header is just Apache (ServerTokens Prod)": "l'en-tête Server est simplement Apache (ServerTokens Prod)",
    "no signature on the error pages (ServerSignature Off)": "pas de signature sur les pages d'erreur (ServerSignature Off)",
    "the default site serves /srv/www/default": "le site par défaut sert /srv/www/default",
    "the status of a DocumentRoot not granted": "le code d'état d'un DocumentRoot non autorisé",
    "Part 2 — Apache: name-based virtual hosts": "Partie 2 — Apache : hôtes virtuels par nom",
    "Apache: name-based virtual hosts": "Apache : hôtes virtuels par nom",
    """
Section @@ref:vhosts@@. Two customers move to `apache`; their files are in `/var/www/{a1}/` and
`/var/www/{a2}/`.

1. `www.{a1}.test` serves `/var/www/{a1}/`; the bare name `{a1}.test` gives the same site (an alias).
2. `www.{a2}.test` serves `/var/www/{a2}/`; the bare name `{a2}.test` answers a permanent redirect (301) to
   `http://www.{a2}.test/`, the rest of the path kept (`/about.html` → `http://www.{a2}.test/about.html`).
3. Each site has its own file in `/etc/apache2/sites-available/`, `{a1}.conf` and `{a2}.conf`, enabled with
   `a2ensite`.
4. The requests to `www.{a1}.test` are logged in `/var/log/apache2/{a1}-access.log`.
5. A request with a name that Apache does not know must not land on a customer's site: it still gets the
   default site (keep `000-default.conf` first).
""": """
Section @@ref:vhosts@@. Deux clients arrivent sur `apache` ; leurs fichiers sont dans `/var/www/{a1}/` et
`/var/www/{a2}/`.

1. `www.{a1}.test` sert `/var/www/{a1}/` ; le nom nu `{a1}.test` donne le même site (un alias).
2. `www.{a2}.test` sert `/var/www/{a2}/` ; le nom nu `{a2}.test` répond par une redirection permanente (301)
   vers `http://www.{a2}.test/`, en gardant la suite du chemin (`/about.html` →
   `http://www.{a2}.test/about.html`).
3. Chaque site a son propre fichier dans `/etc/apache2/sites-available/`, `{a1}.conf` et `{a2}.conf`, activé
   par `a2ensite`.
4. Les requêtes vers `www.{a1}.test` sont journalisées dans `/var/log/apache2/{a1}-access.log`.
5. Une requête avec un nom qu'Apache ne connaît pas ne doit pas tomber sur le site d'un client : elle obtient
   toujours le site par défaut (gardez `000-default.conf` en premier).
""",
    """
**Hint 1.** Section @@ref:vhosts@@ has the two models you need: a site with an alias and its own log,
and the redirect of a bare name in a second `<VirtualHost>`. It also says which site receives an unknown
name.
""": """
**Indice 1.** La section @@ref:vhosts@@ contient les deux modèles qu'il vous faut : un site avec un
alias et son propre journal, et la redirection d'un nom nu dans un deuxième `<VirtualHost>`. Elle dit
aussi quel site reçoit un nom inconnu.
""",
    """
**Hint 2.**

- `apache2ctl -S` shows what Apache understood: each name, with the file and the line it comes from. A
  name missing there has a file that is not enabled, or a typing mistake in `ServerName`.
- The page of WebNest instead of a customer's: no virtual host has this name, or Apache was not
  reloaded.
- `{a1}.test` is another name of the same site, `{a2}.test` a site of its own that only redirects: an
  alias in both would answer 200 for the second one too.
- `curl -I http://{a2}.test/about.html` must show 301 and the whole path in `Location:`; end the URL of
  `Redirect` with `/`. For the unknown name:
  `curl -i --connect-to ::{apache}: http://www.nosuchsite.test/`.
""": """
**Indice 2.**

- `apache2ctl -S` montre ce qu'Apache a compris : chaque nom, avec le fichier et la ligne d'où il vient.
  Un nom absent a un fichier non activé, ou une faute de frappe dans `ServerName`.
- La page de WebNest à la place de celle d'un client : aucun hôte virtuel n'a ce nom, ou Apache n'a pas
  été rechargé.
- `{a1}.test` est un autre nom du même site, `{a2}.test` un site à part qui ne fait que rediriger : un
  alias dans les deux cas répondrait 200 pour le second aussi.
- `curl -I http://{a2}.test/about.html` doit montrer 301 et le chemin entier dans `Location:` ; terminez
  l'URL de `Redirect` par `/`. Pour le nom inconnu :
  `curl -i --connect-to ::{apache}: http://www.nosuchsite.test/`.
""",
    """
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a1}.conf`:

```apache
{conf_a1}```

the file `/etc/apache2/sites-available/{a2}.conf`:

```apache
{conf_a2}```

then:

```
systemctl enable --now apache2
a2ensite {a1} {a2}
systemctl reload apache2
```
""": """
**Indice 3.** Sur `apache`, le fichier `/etc/apache2/sites-available/{a1}.conf` :

```apache
{conf_a1}```

le fichier `/etc/apache2/sites-available/{a2}.conf` :

```apache
{conf_a2}```

puis :

```
systemctl enable --now apache2
a2ensite {a1} {a2}
systemctl reload apache2
```
""",
    """
**Solution.**

```apache
{conf_a1}
```

```apache
{conf_a2}
```

`systemctl enable --now apache2` (if part 1 is not done), `a2ensite {a1} {a2}`, `apache2ctl configtest`,
`systemctl reload apache2`; `apache2ctl -S` lists both names with their files. Test:
`curl -i http://{a2}.test/about.html` (301 and `Location:`),
`curl -i --connect-to ::{apache}: http://www.nosuchsite.test/` (the default site).
""": """
**Solution.**

```apache
{conf_a1}
```

```apache
{conf_a2}
```

`systemctl enable --now apache2` (si la partie 1 n'est pas faite), `a2ensite {a1} {a2}`, `apache2ctl configtest`,
`systemctl reload apache2` ; `apache2ctl -S` liste les deux noms avec leurs fichiers. Test :
`curl -i http://{a2}.test/about.html` (301 et `Location:`),
`curl -i --connect-to ::{apache}: http://www.nosuchsite.test/` (le site par défaut).
""",
    "www.{a1}.test serves its site": "www.{a1}.test sert son site",
    "{a1}.test gives the same site": "{a1}.test donne le même site",
    "www.{a2}.test serves its site": "www.{a2}.test sert son site",
    "{a2}.test redirects permanently to www, path kept": "{a2}.test redirige définitivement vers www, chemin gardé",
    "one file per site in sites-available, enabled with a2ensite": "un fichier par site dans sites-available, activé par a2ensite",
    "the requests to www.{a1}.test in their own access log": "les requêtes vers www.{a1}.test dans leur propre journal d'accès",
    "an unknown name gets the default site, not a customer's": "un nom inconnu obtient le site par défaut, pas celui d'un client",
    "Part 3 — Apache: directories, authentication and .htaccess": "Partie 3 — Apache : répertoires, authentification et .htaccess",
    "Apache: directories, authentication and .htaccess": "Apache : répertoires, authentification et .htaccess",
    """
Section @@ref:directories@@. The customer `www.{a3}.test` (files in `/var/www/{a3}/`) needs more than a plain
site. Create its virtual host, then:

1. `/private/` is for the staff: HTTP Basic authentication, a realm of your choice, one account `{editor}`
   with the password `{editor_pw}`. The password file must not be under `/var/www` (it must never be
   downloadable).
2. `/files/` holds documents to download, but its list must not be shown: the directory itself answers
   403, its files stay available (`/files/{item}`).
3. The customer manages a few rules in their own `.htaccess` (already in `/var/www/{a3}/`: do not change
   it): an error page for 404, a redirect of `/old-prices`, a header `X-Customer`. Make Apache honour it:
   the directives it uses must be allowed in this directory and their modules enabled (otherwise the whole
   site answers 500).
""": """
Section @@ref:directories@@. Le client `www.{a3}.test` (fichiers dans `/var/www/{a3}/`) a besoin de plus qu'un
simple site. Créez son hôte virtuel, puis :

1. `/private/` est réservé au personnel : authentification HTTP Basic, un domaine (*realm*) de votre choix, un
   compte `{editor}` avec le mot de passe `{editor_pw}`. Le fichier de mots de passe ne doit pas être sous
   `/var/www` (il ne doit jamais pouvoir être téléchargé).
2. `/files/` contient des documents à télécharger, mais leur liste ne doit pas être montrée : le répertoire
   lui-même répond 403, ses fichiers restent accessibles (`/files/{item}`).
3. Le client gère quelques règles dans son propre `.htaccess` (déjà dans `/var/www/{a3}/` : ne le modifiez
   pas) : une page d'erreur pour 404, une redirection de `/old-prices`, un en-tête `X-Customer`. Faites en
   sorte qu'Apache le respecte : les directives qu'il utilise doivent être autorisées dans ce répertoire et
   leurs modules activés (sinon tout le site répond 500).
""",
    """
**Hint 1.** Section @@ref:directories@@: the block of the Basic authentication and `htpasswd`, `Options`
for the listing, the table of `AllowOverride`. Read the `.htaccess` of the customer first: its
directives tell you the class to allow and the modules to enable.
""": """
**Indice 1.** Section @@ref:directories@@ : le bloc de l'authentification Basic et `htpasswd`, `Options`
pour la liste, le tableau d'`AllowOverride`. Lisez d'abord le `.htaccess` du client : ses directives
vous disent quelle classe autoriser et quels modules activer.
""",
    """
**Hint 2.**

- A 500 on the whole site: the last line of `/var/log/apache2/error.log` names the directive.
  `Invalid command` means that its module is missing (there are two to enable), `not allowed here` that
  `AllowOverride` does not list its class.
- No error, but `/old-prices` answers 404: the `.htaccess` is not read at all, `AllowOverride` is still
  `None` for this directory.
- 401 without a password is right; a 500 with the password is a wrong path in `AuthUserFile`
  (`Could not open password file`).
- The three rules go into three `<Directory>` blocks, one per directory, with their full path.
  `htpasswd -c` creates the file, and overwrites it the second time.
""": """
**Indice 2.**

- Un 500 sur tout le site : la dernière ligne de `/var/log/apache2/error.log` nomme la directive.
  `Invalid command` veut dire que son module manque (il y en a deux à activer), `not allowed here`
  qu'`AllowOverride` ne cite pas sa classe.
- Aucune erreur, mais `/old-prices` répond 404 : le `.htaccess` n'est pas lu du tout, `AllowOverride`
  est encore à `None` pour ce répertoire.
- Un 401 sans mot de passe est normal ; un 500 avec le mot de passe est un mauvais chemin dans
  `AuthUserFile` (`Could not open password file`).
- Les trois règles vont dans trois blocs `<Directory>`, un par répertoire, avec leur chemin complet.
  `htpasswd -c` crée le fichier, et l'écrase la deuxième fois.
""",
    """
**Hint 3.** On `apache` (password `{editor_pw}`, asked twice):

```
htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}
```

the file `/etc/apache2/sites-available/{a3}.conf`:

```apache
{conf}```

then:

```
a2enmod rewrite headers
a2ensite {a3}
systemctl enable apache2
systemctl restart apache2
```
""": """
**Indice 3.** Sur `apache` (mot de passe `{editor_pw}`, demandé deux fois) :

```
htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}
```

le fichier `/etc/apache2/sites-available/{a3}.conf` :

```apache
{conf}```

puis :

```
a2enmod rewrite headers
a2ensite {a3}
systemctl enable apache2
systemctl restart apache2
```
""",
    """
**Solution.** `htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}` (password `{editor_pw}`),
`a2enmod rewrite headers`, then:

```apache
{conf}
```

`AllowOverride FileInfo` covers `ErrorDocument`, `RewriteEngine` / `RewriteRule` and `Header` (`All` works
too). `a2ensite {a3}`, `systemctl restart apache2` (new modules). Tests: `curl -i
http://www.{a3}.test/private/` (401), `curl -u {editor}:{editor_pw} ...` (200), `curl -i
http://www.{a3}.test/files/` (403), `curl -i http://www.{a3}.test/old-prices` (301 to `/prices.html`).
""": """
**Solution.** `htpasswd -c -B /etc/apache2/htpasswd-{a3} {editor}` (mot de passe `{editor_pw}`),
`a2enmod rewrite headers`, puis :

```apache
{conf}
```

`AllowOverride FileInfo` couvre `ErrorDocument`, `RewriteEngine` / `RewriteRule` et `Header` (`All` marche
aussi). `a2ensite {a3}`, `systemctl restart apache2` (nouveaux modules). Tests : `curl -i
http://www.{a3}.test/private/` (401), `curl -u {editor}:{editor_pw} ...` (200), `curl -i
http://www.{a3}.test/files/` (403), `curl -i http://www.{a3}.test/old-prices` (301 vers `/prices.html`).
""",
    "www.{a3}.test serves its site": "www.{a3}.test sert son site",
    "/private/ asks for a Basic authentication": "/private/ demande une authentification Basic",
    "the account {editor} gets in, a wrong password does not": "le compte {editor} entre, un mauvais mot de passe non",
    "the password file is outside /var/www": "le fichier de mots de passe est hors de /var/www",
    "/files/ is not listed, its files are served": "/files/ n'est pas listé, ses fichiers sont servis",
    "the RewriteRule of the .htaccess works": "la RewriteRule du .htaccess fonctionne",
    "the Header of the .htaccess works": "le Header du .htaccess fonctionne",
    "the ErrorDocument of the .htaccess works": "l'ErrorDocument du .htaccess fonctionne",
    "Part 4 — PHP through PHP-FPM on Apache": "Partie 4 — PHP par PHP-FPM sur Apache",
    "PHP through PHP-FPM on Apache": "PHP par PHP-FPM sur Apache",
    """
Section @@ref:php@@. The customer `www.{a4}.test` runs PHP (`/var/www/{a4}/index.php`: a test page printing
how PHP runs). Today Apache runs PHP inside its own processes (mod_php, MPM `prefork`). Move to PHP-FPM:

1. Create the virtual host of `www.{a4}.test` (`DocumentRoot /var/www/{a4}`).
2. Start PHP-FPM (`{fpm}`) and make it start at boot.
3. Apache hands the PHP scripts to PHP-FPM (`mod_proxy_fcgi`): the test page must say `SAPI=fpm-fcgi`.
4. mod_php disabled, Apache on the MPM `event`.
5. The customer needs, in PHP-FPM: `memory_limit` = `256M`, `upload_max_filesize` = `32M` (with a
   `post_max_size` at least as large), `date.timezone` = `Europe/Paris`. The test page shows the values
   PHP-FPM uses.
""": """
Section @@ref:php@@. Le client `www.{a4}.test` utilise PHP (`/var/www/{a4}/index.php` : une page de test qui
affiche comment PHP s'exécute). Aujourd'hui Apache exécute PHP dans ses propres processus (mod_php, MPM
`prefork`). Passez à PHP-FPM :

1. Créez l'hôte virtuel de `www.{a4}.test` (`DocumentRoot /var/www/{a4}`).
2. Démarrez PHP-FPM (`{fpm}`) et faites-le démarrer au boot.
3. Apache confie les scripts PHP à PHP-FPM (`mod_proxy_fcgi`) : la page de test doit afficher
   `SAPI=fpm-fcgi`.
4. mod_php désactivé, Apache sur le MPM `event`.
5. Le client a besoin, dans PHP-FPM, de : `memory_limit` = `256M`, `upload_max_filesize` = `32M` (avec un
   `post_max_size` au moins aussi grand), `date.timezone` = `Europe/Paris`. La page de test montre les valeurs
   qu'utilise PHP-FPM.
""",
    """
**Hint 1.** Section @@ref:php@@: the five commands that move Apache to PHP-FPM are under the paragraph
about the MPM; the table of the configuration files says which directory PHP-FPM reads. The virtual host
is a plain one (section @@ref:vhosts@@).
""": """
**Indice 1.** Section @@ref:php@@ : les cinq commandes qui font passer Apache à PHP-FPM sont sous le
paragraphe sur le MPM ; le tableau des fichiers de configuration dit quel répertoire PHP-FPM lit. L'hôte
virtuel est un hôte simple (section @@ref:vhosts@@).
""",
    """
**Hint 2.**

- Disable first, enable next: `a2enmod mpm_event` refuses as long as `mpm_prefork` is there, and
  `mpm_prefork` stays as long as mod_php needs it (`proceed due to conflicts`,
  `need to be disabled first`).
- After a change of MPM, **restart**: a `reload` stops Apache for good
  (`The MPM cannot be changed during restart` in `error.log`), `systemctl restart apache2` starts it
  again.
- The page shows its PHP source: mod_php is gone, but no handler replaces it (`a2enconf`). A 503 with
  `failed to make connection to backend`: PHP-FPM is not running.
- The test page prints the values that count. Still 128M or 2M: the setting is in the files of `cli` or
  `apache2`, or PHP-FPM was not restarted.
""": """
**Indice 2.**

- Désactivez d'abord, activez ensuite : `a2enmod mpm_event` refuse tant que `mpm_prefork` est là, et
  `mpm_prefork` reste tant que mod_php en a besoin (`proceed due to conflicts`,
  `need to be disabled first`).
- Après un changement de MPM, **redémarrez** : un `reload` arrête Apache pour de bon
  (`The MPM cannot be changed during restart` dans `error.log`), `systemctl restart apache2` le relance.
- La page montre son code PHP : mod_php est parti, mais aucun gestionnaire ne le remplace (`a2enconf`).
  Un 503 avec `failed to make connection to backend` : PHP-FPM ne tourne pas.
- La page de test affiche les valeurs qui comptent. Encore 128M ou 2M : le réglage est dans les fichiers
  de `cli` ou d'`apache2`, ou PHP-FPM n'a pas été redémarré.
""",
    """
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a4}.conf`:

```apache
{conf}```

the file `{dir}/conf.d/99-webnest.ini`:

```ini
{ini}```

then:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
a2ensite {a4}
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```
""": """
**Indice 3.** Sur `apache`, le fichier `/etc/apache2/sites-available/{a4}.conf` :

```apache
{conf}```

le fichier `{dir}/conf.d/99-webnest.ini` :

```ini
{ini}```

puis :

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
a2ensite {a4}
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```
""",
    """
**Solution.**

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
systemctl enable --now {fpm}
```

```apache
{conf}
```

```ini
{ini}
```

`a2ensite {a4}`, `systemctl restart {fpm} apache2`. `curl http://www.{a4}.test/` shows `SAPI=fpm-fcgi` and
the values; `apache2ctl -M | grep mpm` shows `mpm_event_module`. The settings written in
`/etc/php/8.4/cli/` or `apache2/` do not reach PHP-FPM.
""": """
**Solution.**

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif
a2enconf {fpm}
systemctl enable --now {fpm}
```

```apache
{conf}
```

```ini
{ini}
```

`a2ensite {a4}`, `systemctl restart {fpm} apache2`. `curl http://www.{a4}.test/` affiche `SAPI=fpm-fcgi` et
les valeurs ; `apache2ctl -M | grep mpm` montre `mpm_event_module`. Les réglages écrits dans
`/etc/php/8.4/cli/` ou `apache2/` n'atteignent pas PHP-FPM.
""",
    "www.{a4}.test runs its PHP page": "www.{a4}.test exécute sa page PHP",
    "PHP-FPM is running": "PHP-FPM tourne",
    "PHP-FPM is enabled at boot": "PHP-FPM est activé au boot",
    "the page is run by PHP-FPM (SAPI fpm-fcgi)": "la page est exécutée par PHP-FPM (SAPI fpm-fcgi)",
    "mod_php disabled, MPM event": "mod_php désactivé, MPM event",
    "memory_limit = 256M in PHP-FPM": "memory_limit = 256M dans PHP-FPM",
    "upload_max_filesize = 32M, post_max_size large enough": "upload_max_filesize = 32M, post_max_size assez grand",
    "date.timezone = Europe/Paris in PHP-FPM": "date.timezone = Europe/Paris dans PHP-FPM",
    "Part 5 — nginx: server blocks": "Partie 5 — nginx : blocs server",
    "nginx: server blocks": "nginx : blocs server",
    """
Section @@ref:nginx@@. On `nginx`:

1. Start nginx and make it start at boot.
2. `www.{n1}.test` serves `/var/www/{n1}/`, `www.{n2}.test` serves `/var/www/{n2}/` (`try_files`: a missing
   file gives 404).
3. `{n1}.test` answers a permanent redirect to `www.{n1}.test`, path kept:
   `http://{n1}.test/about.html` → `http://www.{n1}.test/about.html`.
4. A request with an unknown name, or with the address of the server as name, gets no answer at all: the
   connection is closed (nginx's 444; `curl` says *Empty reply from server*).
5. The requests to `www.{n1}.test` are logged in `/var/log/nginx/{n1}.access.log`.
6. The `Server` header is just `nginx`, without the version.
""": """
Section @@ref:nginx@@. Sur `nginx` :

1. Démarrez nginx et faites-le démarrer au boot.
2. `www.{n1}.test` sert `/var/www/{n1}/`, `www.{n2}.test` sert `/var/www/{n2}/` (`try_files` : un fichier
   absent donne 404).
3. `{n1}.test` répond par une redirection permanente vers `www.{n1}.test`, chemin gardé :
   `http://{n1}.test/about.html` → `http://www.{n1}.test/about.html`.
4. Une requête avec un nom inconnu, ou avec l'adresse du serveur comme nom, n'obtient aucune réponse : la
   connexion est fermée (le 444 de nginx ; `curl` dit *Empty reply from server*).
5. Les requêtes vers `www.{n1}.test` sont journalisées dans `/var/log/nginx/{n1}.access.log`.
6. L'en-tête `Server` est simplement `nginx`, sans la version.
""",
    """
**Hint 1.** Section @@ref:nginx@@: the first example has the site with its log and the redirect of a
bare name, the paragraph about the default server has the block that answers nobody, and the list
between them has the directive that hides the version.
""": """
**Indice 1.** Section @@ref:nginx@@ : le premier exemple contient le site avec son journal et la
redirection d'un nom nu, le paragraphe sur le serveur par défaut contient le bloc qui ne répond à
personne, et la liste placée entre les deux la directive qui cache la version.
""",
    """
**Hint 2.**

- `nginx -t` before each reload. `a duplicate default server for 0.0.0.0:80`: the site delivered with
  the image is still in `/etc/nginx/sites-enabled/`; remove its link.
- Every request with an unknown name must end with `Empty reply from server`, and so must
  `curl http://{nginx}/`: this address is a name nobody declared.
- `curl -I http://{n1}.test/about.html`: `Location:` must keep `/about.html`. Without `$request_uri` it
  leads to the home page.
- `server_tokens` belongs to the `http` context: at the top of a file of `conf.d/`, outside every
  `server` block, it is good for all the sites.
""": """
**Indice 2.**

- `nginx -t` avant chaque rechargement. `a duplicate default server for 0.0.0.0:80` : le site livré avec
  l'image est encore dans `/etc/nginx/sites-enabled/` ; supprimez son lien.
- Toute requête avec un nom inconnu doit finir par `Empty reply from server`, et `curl http://{nginx}/`
  aussi : cette adresse est un nom que personne n'a déclaré.
- `curl -I http://{n1}.test/about.html` : `Location:` doit garder `/about.html`. Sans `$request_uri`, il
  mène à la page d'accueil.
- `server_tokens` appartient au contexte `http` : en haut d'un fichier de `conf.d/`, hors de tout bloc
  `server`, elle vaut pour tous les sites.
""",
    """
**Hint 3.** On `nginx`, three files in `/etc/nginx/conf.d/`; `00-default.conf`:

```nginx
{conf_default}```

`{n1}.conf`:

```nginx
{conf_n1}```

`{n2}.conf`:

```nginx
{conf_n2}```

then:

```
rm /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx
```
""": """
**Indice 3.** Sur `nginx`, trois fichiers dans `/etc/nginx/conf.d/` ; `00-default.conf` :

```nginx
{conf_default}```

`{n1}.conf` :

```nginx
{conf_n1}```

`{n2}.conf` :

```nginx
{conf_n2}```

puis :

```
rm /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx
```
""",
    """
**Solution.** `systemctl enable --now nginx`, `rm /etc/nginx/sites-enabled/default` (a second
`default_server` would be refused), then:

```nginx
{conf_default}
```

```nginx
{conf_n1}
```

```nginx
{conf_n2}
```

`nginx -t && systemctl reload nginx`. Test: `curl -i --connect-to ::{nginx}: http://www.nosuchsite.test/`
(`Empty reply from server`), `curl -i http://{n1}.test/about.html` (301).
""": """
**Solution.** `systemctl enable --now nginx`, `rm /etc/nginx/sites-enabled/default` (un second
`default_server` serait refusé), puis :

```nginx
{conf_default}
```

```nginx
{conf_n1}
```

```nginx
{conf_n2}
```

`nginx -t && systemctl reload nginx`. Test : `curl -i --connect-to ::{nginx}: http://www.nosuchsite.test/`
(`Empty reply from server`), `curl -i http://{n1}.test/about.html` (301).
""",
    "nginx is running and enabled at boot": "nginx tourne et est activé au boot",
    "www.{n1}.test serves its site": "www.{n1}.test sert son site",
    "www.{n2}.test serves its site": "www.{n2}.test sert son site",
    "{n1}.test redirects permanently to www, path kept": "{n1}.test redirige définitivement vers www, chemin gardé",
    "unknown names and the bare address get no answer (444)": "les noms inconnus et l'adresse nue n'obtiennent aucune réponse (444)",
    "the requests to www.{n1}.test in their own access log": "les requêtes vers www.{n1}.test dans leur propre journal d'accès",
    "the Server header is just nginx (server_tokens off)": "l'en-tête Server est simplement nginx (server_tokens off)",
    "Part 6 — nginx and a PHP-FPM pool of its own": "Partie 6 — nginx et un pool PHP-FPM à lui",
    "nginx and a PHP-FPM pool of its own": "nginx et un pool PHP-FPM à lui",
    """
Section @@ref:nginx-php@@. `www.{n3}.test` is a PHP application (`/var/www/{n3}/`: a front controller
`index.php` that prints how PHP runs, a directory `uploads/`, and the `.git/` the developer forgot). On
`nginx`:

1. A PHP-FPM pool of its own, `[{n3}]`, running as the system user `{n3}` (create it, without a login
   shell), listening on `{socket}`, with `open_basedir` limited to `/var/www/{n3}/` and `/tmp/`.
2. The server block of `www.{n3}.test` hands the PHP scripts to that socket, and every URL that is not a
   file to the front controller: `/products/42` shows `ROUTE=/products/42`.
3. Nothing under `/uploads/` is ever run as PHP (403 or 404), and `/.git/config` is never served.
""": """
Section @@ref:nginx-php@@. `www.{n3}.test` est une application PHP (`/var/www/{n3}/` : un contrôleur frontal
`index.php` qui affiche comment PHP s'exécute, un répertoire `uploads/`, et le `.git/` que le développeur a
oublié). Sur `nginx` :

1. Un pool PHP-FPM à lui, `[{n3}]`, qui tourne sous l'utilisateur système `{n3}` (créez-le, sans shell de
   connexion), écoute sur `{socket}`, avec un `open_basedir` limité à `/var/www/{n3}/` et `/tmp/`.
2. Le bloc server de `www.{n3}.test` confie les scripts PHP à cette socket, et toute URL qui n'est pas un
   fichier au contrôleur frontal : `/products/42` affiche `ROUTE=/products/42`.
3. Rien sous `/uploads/` n'est jamais exécuté comme du PHP (403 ou 404), et `/.git/config` n'est jamais servi.
""",
    """
**Hint 1.** The settings of a pool are at the end of section @@ref:php@@; the PHP location, the front
controller, the directories that must never run code and the creation of the system user are in section
@@ref:nginx-php@@.
""": """
**Indice 1.** Les réglages d'un pool sont à la fin de la section @@ref:php@@ ; la location PHP, le
contrôleur frontal, les répertoires qui ne doivent jamais exécuter de code et la création de
l'utilisateur système sont dans la section @@ref:nginx-php@@.
""",
    """
**Hint 2.**

- The user first: `php-fpm8.4 -t` says `cannot get uid for user` as long as `{n3}` does not exist, and
  PHP-FPM does not start.
- `/var/log/nginx/error.log` tells two mistakes apart: `Permission denied`, the owner of the socket
  (`ls -l /run/php`); `No such file or directory`, a path that differs between the pool and nginx, or
  PHP-FPM not restarted.
- `File not found.` instead of the page: `SCRIPT_FILENAME` is missing, the file `fastcgi_params` does
  not set it.
- `location /uploads/` alone does not stop a script: the regular expression of PHP still wins over a
  plain prefix. `^~` and the nested location of the course do it. Try `/uploads/shell.php` (no line
  `EXECUTED=`) and `/.git/config`.
""": """
**Indice 2.**

- L'utilisateur d'abord : `php-fpm8.4 -t` dit `cannot get uid for user` tant que `{n3}` n'existe pas, et
  PHP-FPM ne démarre pas.
- `/var/log/nginx/error.log` distingue deux erreurs : `Permission denied`, le propriétaire de la socket
  (`ls -l /run/php`) ; `No such file or directory`, un chemin différent entre le pool et nginx, ou
  PHP-FPM pas redémarré.
- `File not found.` à la place de la page : il manque `SCRIPT_FILENAME`, le fichier `fastcgi_params` ne
  le définit pas.
- `location /uploads/` seule n'arrête pas un script : l'expression régulière de PHP l'emporte encore sur
  un simple préfixe. `^~` et la location imbriquée du cours le font. Essayez `/uploads/shell.php` (pas
  de ligne `EXECUTED=`) et `/.git/config`.
""",
    """
**Hint 3.** On `nginx`:

```
useradd --system --no-create-home --shell /usr/sbin/nologin {n3}
```

the file `{dir}/pool.d/{n3}.conf`:

```ini
{pool}```

the file `/etc/nginx/conf.d/{n3}.conf`:

```nginx
{conf}```

then:

```
systemctl enable {fpm} nginx
systemctl restart {fpm} nginx
```
""": """
**Indice 3.** Sur `nginx` :

```
useradd --system --no-create-home --shell /usr/sbin/nologin {n3}
```

le fichier `{dir}/pool.d/{n3}.conf` :

```ini
{pool}```

le fichier `/etc/nginx/conf.d/{n3}.conf` :

```nginx
{conf}```

puis :

```
systemctl enable {fpm} nginx
systemctl restart {fpm} nginx
```
""",
    """
**Solution.** `useradd --system --no-create-home --shell /usr/sbin/nologin {n3}`, the pool:

```ini
{pool}
```

and the server block:

```nginx
{conf}
```

`systemctl restart {fpm}`, `nginx -t && systemctl reload nginx`. `curl http://www.{n3}.test/products/42`
shows `USER={n3}`, `SAPI=fpm-fcgi`, `ROUTE=/products/42`. Without `listen.owner` / `listen.group` the
socket belongs to root (or `www-data` when copied from `www.conf`) with mode 0660: nginx, which runs as
`nginx`, gets `Permission denied` and answers **502 Bad Gateway**.
""": """
**Solution.** `useradd --system --no-create-home --shell /usr/sbin/nologin {n3}`, le pool :

```ini
{pool}
```

et le bloc server :

```nginx
{conf}
```

`systemctl restart {fpm}`, `nginx -t && systemctl reload nginx`. `curl http://www.{n3}.test/products/42`
affiche `USER={n3}`, `SAPI=fpm-fcgi`, `ROUTE=/products/42`. Sans `listen.owner` / `listen.group`, la socket
appartient à root (ou à `www-data` quand elle est copiée de `www.conf`) avec le mode 0660 : nginx, qui tourne
sous `nginx`, obtient `Permission denied` et répond **502 Bad Gateway**.
""",
    """
**Question.** nginx runs as the user `nginx`. While the socket of the pool belongs to `www-data` (or root)
with mode 0660, which status does nginx answer for a PHP page? @@{{p6_status:>{choices}}}@@
""": """
**Question.** nginx tourne sous l'utilisateur `nginx`. Tant que la socket du pool appartient à `www-data` (ou à
root) avec le mode 0660, quel code d'état nginx répond-il pour une page PHP ? @@{{p6_status:>{choices}}}@@
""",
    """
**Hint 1.** Remove the two lines `listen.owner` and `listen.group` of your pool for a moment, restart
PHP-FPM and read the first line of `curl -i` on the page. The end of section @@ref:nginx-php@@ explains
this case too.
""": """
**Indice 1.** Retirez un instant les deux lignes `listen.owner` et `listen.group` de votre pool,
redémarrez PHP-FPM et lisez la première ligne de `curl -i` sur la page. La fin de la section
@@ref:nginx-php@@ explique aussi ce cas.
""",
    "www.{n3}.test runs its PHP page": "www.{n3}.test exécute sa page PHP",
    "the pool runs as the user {n3}": "le pool tourne sous l'utilisateur {n3}",
    "fastcgi_pass to the socket of the pool": "fastcgi_pass vers la socket du pool",
    "open_basedir limited to the site and /tmp": "open_basedir limité au site et à /tmp",
    "the URLs that are not files go to index.php": "les URL qui ne sont pas des fichiers vont à index.php",
    "no PHP run under /uploads/": "pas de PHP exécuté sous /uploads/",
    "/.git/config is not served": "/.git/config n'est pas servi",
    "the status when nginx may not use the socket": "le code d'état quand nginx ne peut pas utiliser la socket",
    "Part 7 — MariaDB: the database server": "Partie 7 — MariaDB : le serveur de base de données",
    "MariaDB: the database server": "MariaDB : le serveur de base de données",
    """
Section @@ref:mariadb@@. The shop moves its database to `db`. The previous administrator installed MariaDB
there and left it running, carelessly.

1. MariaDB starts at boot.
2. Audit and clean the accounts and the databases: no anonymous account, no `root` account usable from the
   network (only `root@localhost` through the unix socket), no `test` database.
3. MariaDB listens on the network (on 127.0.0.1 only today).
4. Create the database `{db_name}` (character set `utf8mb4`) and import the export of the old server,
   `/root/shop.sql`.
5. The application of the shop runs on `nginx` ({nginx}): create the account `{user}` usable from that machine
   only, password `{pw}`, with the rights to read and write the data of `{db_name}` (`SELECT`, `INSERT`,
   `UPDATE`, `DELETE`) and nothing else.

Test from `nginx`: `mariadb -h db -u {user} -p {db_name}`. From any other machine the same command must be
refused.
""": """
Section @@ref:mariadb@@. La boutique déplace sa base de données sur `db`. L'administrateur précédent y a
installé MariaDB et l'a laissé tourner, sans grand soin.

1. MariaDB démarre au boot.
2. Auditez et nettoyez les comptes et les bases : pas de compte anonyme, pas de compte `root` utilisable depuis
   le réseau (seulement `root@localhost` par la socket unix), pas de base `test`.
3. MariaDB écoute sur le réseau (seulement sur 127.0.0.1 aujourd'hui).
4. Créez la base `{db_name}` (jeu de caractères `utf8mb4`) et importez l'export de l'ancien serveur,
   `/root/shop.sql`.
5. L'application de la boutique tourne sur `nginx` ({nginx}) : créez le compte `{user}` utilisable depuis cette
   machine seulement, mot de passe `{pw}`, avec les droits de lire et d'écrire les données de `{db_name}`
   (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) et rien d'autre.

Test depuis `nginx` : `mariadb -h db -u {user} -p {db_name}`. Depuis toute autre machine, la même commande doit
être refusée.
""",
    """
**Hint 1.** Section @@ref:mariadb@@: the paragraph about the files for the network, the block of SQL for
the accounts and their rights, the paragraph about securing a server for the audit, and the table of the
errors of the client.
""": """
**Indice 1.** Section @@ref:mariadb@@ : le paragraphe sur les fichiers pour le réseau, le bloc de SQL
pour les comptes et leurs droits, le paragraphe sur la sécurisation d'un serveur pour l'audit, et le
tableau des erreurs du client.
""",
    """
**Hint 2.**

- Running is not enabled: `systemctl is-enabled mariadb`.
- An account is a name **and** a host: the two anonymous ones are written `''@'<host>'`, and only one of
  the `root` accounts must go.
- `ss -ltn` still shows `127.0.0.1:3306` after the restart: your file is read before `50-server.cnf`,
  the last value read wins.
- `No database selected` during the import: the export creates no database, create it and name it on the
  command line. Then `Can't connect to server on 'db' (115)` from `nginx` means the network,
  `Access denied` the password or the host of the account.
""": """
**Indice 2.**

- Tourner n'est pas être activé : `systemctl is-enabled mariadb`.
- Un compte est un nom **et** un hôte : les deux comptes anonymes s'écrivent `''@'<hôte>'`, et un seul
  des comptes `root` doit partir.
- `ss -ltn` montre encore `127.0.0.1:3306` après le redémarrage : votre fichier est lu avant
  `50-server.cnf`, la dernière valeur lue l'emporte.
- `No database selected` pendant l'import : l'export ne crée pas de base, créez-la et nommez-la sur la
  ligne de commande. Ensuite, `Can't connect to server on 'db' (115)` depuis `nginx` veut dire le
  réseau, `Access denied` le mot de passe ou l'hôte du compte.
""",
    """
**Hint 3.** On `db`, in `mariadb`:

```sql
{sql}```

the file `/etc/mysql/mariadb.conf.d/60-network.cnf`:

```ini
{cnf}```

then:

```
mariadb {db_name} < /root/shop.sql
systemctl enable mariadb
systemctl restart mariadb
```
""": """
**Indice 3.** Sur `db`, dans `mariadb` :

```sql
{sql}```

le fichier `/etc/mysql/mariadb.conf.d/60-network.cnf` :

```ini
{cnf}```

puis :

```
mariadb {db_name} < /root/shop.sql
systemctl enable mariadb
systemctl restart mariadb
```
""",
    """
**Solution.** `systemctl enable mariadb`, then as root (`mariadb`, through the unix socket):

```sql
SELECT user, host FROM mysql.user;
{sql}
```

`mariadb {db_name} < /root/shop.sql`, and the network:

```ini
{cnf}
```

`systemctl restart mariadb`; `ss -ltn` shows `0.0.0.0:3306`. From `nginx` the account works; from `cms`
(another address) the client gets `1130 - Host '...' is not allowed to connect` once the leftovers are gone,
inside an `ERROR 2002 ... before completion of TLS handshake` of the 11.8 client (`ERROR 1045` or `1698` while
`root@'%'` exists: an account matches the host).
""": """
**Solution.** `systemctl enable mariadb`, puis en root (`mariadb`, par la socket unix) :

```sql
SELECT user, host FROM mysql.user;
{sql}
```

`mariadb {db_name} < /root/shop.sql`, et le réseau :

```ini
{cnf}
```

`systemctl restart mariadb` ; `ss -ltn` montre `0.0.0.0:3306`. Depuis `nginx` le compte fonctionne ; depuis
`cms` (une autre adresse) le client obtient `1130 - Host '...' is not allowed to connect` une fois les restes
nettoyés, à l'intérieur d'un `ERROR 2002 ... before completion of TLS handshake` du client 11.8 (`ERROR 1045`
ou `1698` tant que `root@'%'` existe : un compte correspond à l'hôte).
""",
    "MariaDB is running and enabled at boot": "MariaDB tourne et est activé au boot",
    "MariaDB listens on the network": "MariaDB écoute sur le réseau",
    "no anonymous account": "pas de compte anonyme",
    "no root account usable from the network": "pas de compte root utilisable depuis le réseau",
    "no test database": "pas de base test",
    "the database {db_name} in utf8mb4, the dump imported": "la base {db_name} en utf8mb4, le dump importé",
    "the account {user} works from nginx": "le compte {user} fonctionne depuis nginx",
    "the account {user} is refused from another machine": "le compte {user} est refusé depuis une autre machine",
    "{user}: SELECT, INSERT, UPDATE, DELETE on {db_name} only, from nginx only": "{user} : SELECT, INSERT, UPDATE, DELETE sur {db_name} seulement, depuis nginx seulement",
    "Part 8 — WordPress on MariaDB": "Partie 8 — WordPress sur MariaDB",
    "WordPress on MariaDB": "WordPress sur MariaDB",
    """
Section @@ref:wordpress@@. The customer `{name}` wants a blog at `http://{blog}/`, on `cms`. WordPress 6.8 is
installed from the Debian package in `/usr/share/wordpress`, MariaDB is installed (stopped). The web server
is your choice: Apache or nginx, with PHP-FPM or mod_php.

1. MariaDB starts at boot. Database `{wp_db}`, account `{wp_user}`@`localhost` with the password `{wp_pw}` and
   every right on `{wp_db}`, nothing else.
2. The site lives in `{root}`: a copy of `/usr/share/wordpress` (`cp -a`) whose `wp-config.php` you write from
   `wp-config-sample.php` (Debian's own `wp-config.php` reads `/etc/wordpress/`: replace it). Table prefix
   `wp_`.
3. Install WordPress from the installer at `http://{blog}/` (`firefox` on `client`): title **{title}**,
   administrator `{admin}` with the password `{admin_pw}` (any e-mail address).
4. Publish a post titled **{post_title}** whose text contains `{post_token}`.
5. Permalinks *Post name* (`/%postname%/`): the post is at `http://{blog}/{slug}/`.
""": """
Section @@ref:wordpress@@. Le client `{name}` veut un blog à l'adresse `http://{blog}/`, sur `cms`. WordPress
6.8 est installé depuis le paquet Debian dans `/usr/share/wordpress`, MariaDB est installé (arrêté). Le serveur
web est à votre choix : Apache ou nginx, avec PHP-FPM ou mod_php.

1. MariaDB démarre au boot. Base `{wp_db}`, compte `{wp_user}`@`localhost` avec le mot de passe `{wp_pw}` et
   tous les droits sur `{wp_db}`, rien d'autre.
2. Le site est dans `{root}` : une copie de `/usr/share/wordpress` (`cp -a`) dont vous écrivez le
   `wp-config.php` à partir de `wp-config-sample.php` (le `wp-config.php` propre à Debian lit
   `/etc/wordpress/` : remplacez-le). Préfixe des tables `wp_`.
3. Installez WordPress avec l'installeur à l'adresse `http://{blog}/` (`firefox` sur `client`) : titre
   **{title}**, administrateur `{admin}` avec le mot de passe `{admin_pw}` (n'importe quelle adresse
   électronique).
4. Publiez un article intitulé **{post_title}** dont le texte contient `{post_token}`.
5. Permaliens *Titre de la publication* (`/%postname%/`) : l'article est à l'adresse `http://{blog}/{slug}/`.
""",
    """
**Hint 1.** Section @@ref:wordpress@@: the five steps of the installation with the SQL of the account,
then the paragraph about the permalinks, with the rules of the `.htaccess`. The web server is configured
as for the other sites (sections @@ref:vhosts@@ and @@ref:php@@, or @@ref:nginx-php@@).
""": """
**Indice 1.** Section @@ref:wordpress@@ : les cinq étapes de l'installation avec le SQL du compte, puis
le paragraphe sur les permaliens, avec les règles du `.htaccess`. Le serveur web se configure comme pour
les autres sites (sections @@ref:vhosts@@ et @@ref:php@@, ou @@ref:nginx-php@@).
""",
    """
**Hint 2.**

- The browser tells you what is wrong: `Neither /etc/wordpress/config-... could be found`, it is still
  the `wp-config.php` of Debian; `Error establishing a database connection`, one of the four `DB_`
  values, or MariaDB stopped.
- Open the installer as `http://{blog}/`, never by the address of `cms`: WordPress keeps the name used
  at that moment for all its links.
- After *Post name*, the home page works but the post answers 404: its address is not a file, the web
  server must send it to `index.php`. With Apache it takes three things: `mod_rewrite`, `AllowOverride`,
  and the rules in `.htaccess`, which WordPress shows you but cannot write itself here.
- A change of `wp-config.php` takes about two seconds to be seen: PHP keeps the compiled file.
""": """
**Indice 2.**

- Le navigateur vous dit ce qui ne va pas : `Neither /etc/wordpress/config-... could be found`, c'est
  encore le `wp-config.php` de Debian ; `Error establishing a database connection`, l'une des quatre
  valeurs `DB_`, ou MariaDB arrêté.
- Ouvrez l'installateur par `http://{blog}/`, jamais par l'adresse de `cms` : WordPress garde le nom
  utilisé à ce moment-là pour tous ses liens.
- Après *Post name*, la page d'accueil marche mais l'article répond 404 : son adresse n'est pas un
  fichier, le serveur web doit l'envoyer à `index.php`. Avec Apache, il faut trois choses :
  `mod_rewrite`, `AllowOverride`, et les règles dans le `.htaccess`, que WordPress vous montre mais ne
  peut pas écrire lui-même ici.
- Un changement de `wp-config.php` met environ deux secondes à se voir : PHP garde le fichier compilé.
""",
    """
**Hint 3.** On `cms`, `systemctl enable --now mariadb`, then in `mariadb`:

```sql
{sql}```

the files:

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php
mkdir -p {root}/wp-content/uploads
chown www-data:www-data {root}/wp-content/uploads
```

in `{root}/wp-config.php`, these three lines, and a long random text of your own in each of the eight
keys:

```php
define( 'DB_NAME', '{wp_db}' );
define( 'DB_USER', '{wp_user}' );
define( 'DB_PASSWORD', '{wp_pw}' );
```

the file `/etc/apache2/sites-available/blog.conf`:

```apache
{conf}```

the file `{root}/.htaccess`:

```apache
{htaccess}```

then:

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif rewrite
a2enconf {fpm}
a2ensite blog
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```

On `client`, `firefox http://{blog}/`: the installer, then the post, then **Settings → Permalinks → Post
name → Save**.
""": """
**Indice 3.** Sur `cms`, `systemctl enable --now mariadb`, puis dans `mariadb` :

```sql
{sql}```

les fichiers :

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php
mkdir -p {root}/wp-content/uploads
chown www-data:www-data {root}/wp-content/uploads
```

dans `{root}/wp-config.php`, ces trois lignes, et un long texte aléatoire à vous dans chacune des huit
clés :

```php
define( 'DB_NAME', '{wp_db}' );
define( 'DB_USER', '{wp_user}' );
define( 'DB_PASSWORD', '{wp_pw}' );
```

le fichier `/etc/apache2/sites-available/blog.conf` :

```apache
{conf}```

le fichier `{root}/.htaccess` :

```apache
{htaccess}```

puis :

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event proxy_fcgi setenvif rewrite
a2enconf {fpm}
a2ensite blog
systemctl enable {fpm} apache2
systemctl restart {fpm} apache2
```

Sur `client`, `firefox http://{blog}/` : l'installateur, puis l'article, puis **Settings → Permalinks →
Post name → Save**.
""",
    """
**Solution** (Apache and PHP-FPM). `systemctl enable --now mariadb`, then in `mariadb`:

```sql
{sql}
```

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php    # DB_NAME, DB_USER, DB_PASSWORD, the keys
mkdir -p {root}/wp-content/uploads && chown www-data:www-data {root}/wp-content/uploads
```

```apache
{conf}
```

`systemctl enable --now {fpm}`, `systemctl restart apache2`, then the installer in `firefox`
(`http://{blog}/`), a new post, and **Settings → Permalinks → Post name → Save** (which flushes the rewrite
rules). WordPress cannot write `.htaccess` in a directory owned by root: it prints the rules to copy,

```apache
{htaccess}
```

With nginx (Apache stopped, no `.htaccess`):

```nginx
{nginx}
```

nginx runs as `nginx`, and the socket of Debian's pool belongs to `www-data`: the blog would answer **502**
(section @@ref:nginx-php@@). In `{fpm_conf}/pool.d/www.conf`, set `listen.owner = nginx` and
`listen.group = nginx`, then `systemctl enable {fpm} nginx`, `systemctl restart {fpm} nginx`.
""": """
**Solution** (Apache et PHP-FPM). `systemctl enable --now mariadb`, puis dans `mariadb` :

```sql
{sql}
```

```
cp -a /usr/share/wordpress {root}
rm {root}/wp-config.php {root}/.htaccess
cp {root}/wp-config-sample.php {root}/wp-config.php    # DB_NAME, DB_USER, DB_PASSWORD, the keys
mkdir -p {root}/wp-content/uploads && chown www-data:www-data {root}/wp-content/uploads
```

```apache
{conf}
```

`systemctl enable --now {fpm}`, `systemctl restart apache2`, puis l'installeur dans `firefox`
(`http://{blog}/`), un nouvel article, et **Réglages → Permaliens → Titre de la publication → Enregistrer** (ce
qui vide les règles de réécriture). WordPress ne peut pas écrire `.htaccess` dans un répertoire qui appartient à
root : il affiche les règles à copier,

```apache
{htaccess}
```

Avec nginx (Apache arrêté, pas de `.htaccess`) :

```nginx
{nginx}
```

nginx tourne sous `nginx`, et la socket du pool de Debian appartient à `www-data` : le blog répondrait **502**
(section @@ref:nginx-php@@). Dans `{fpm_conf}/pool.d/www.conf`, mettez `listen.owner = nginx` et
`listen.group = nginx`, puis `systemctl enable {fpm} nginx`, `systemctl restart {fpm} nginx`.
""",
    "{wp_user}@localhost reaches the database {wp_db}": "{wp_user}@localhost atteint la base {wp_db}",
    "{wp_user} has rights on {wp_db} only": "{wp_user} n'a de droits que sur {wp_db}",
    "siteurl and home are http://{blog}": "siteurl et home valent http://{blog}",
    "the title of the blog": "le titre du blog",
    "http://{blog}/ shows the blog": "http://{blog}/ affiche le blog",
    "the administrator {admin} logs in": "l'administrateur {admin} se connecte",
    "{admin} is an administrator": "{admin} est administrateur",
    "the post is published": "l'article est publié",
    "the post is on the home page": "l'article est sur la page d'accueil",
    "permalinks Post name": "permaliens Titre de la publication",
    "the post answers at /{slug}/": "l'article répond à /{slug}/",
    "MariaDB of cms is running and enabled at boot": "MariaDB de cms tourne et est activé au boot",
    "Bonus — HTTPS on Apache": "Bonus — HTTPS sur Apache",
    "Bonus: HTTPS on Apache": "Bonus : HTTPS sur Apache",
    """
Section @@ref:https@@. `www.{a1}.test` on HTTPS, on `apache`. The certificate and its key, signed by
WebNest's authority, are in `{ssl}/` (`www.{a1}.test.crt`, `www.{a1}.test.key`; the authority: `ca.crt`,
also on `client`).

1. A virtual host on port 443 serves `/var/www/{a1}/` with this certificate.
2. It sends `Strict-Transport-Security` with a `max-age` of at least one year (31536000 s).
3. It speaks HTTP/2.

Keep the HTTP site of part 2 as it is: no redirect to HTTPS.
""": """
Section @@ref:https@@. `www.{a1}.test` en HTTPS, sur `apache`. Le certificat et sa clé, signés par l'autorité de
WebNest, sont dans `{ssl}/` (`www.{a1}.test.crt`, `www.{a1}.test.key` ; l'autorité : `ca.crt`, aussi sur
`client`).

1. Un hôte virtuel sur le port 443 sert `/var/www/{a1}/` avec ce certificat.
2. Il envoie `Strict-Transport-Security` avec un `max-age` d'au moins un an (31536000 s).
3. Il parle HTTP/2.

Gardez le site HTTP de la partie 2 tel quel : pas de redirection vers HTTPS.
""",
    """
**Hint 1.** Section @@ref:https@@: the whole virtual host is there, and the list under it says which
module each line needs, and which MPM HTTP/2 refuses. Changing the MPM is in section @@ref:php@@.
""": """
**Indice 1.** Section @@ref:https@@ : l'hôte virtuel complet y est, et la liste qui le suit dit de quel
module chaque ligne a besoin, et quel MPM HTTP/2 refuse. Le changement de MPM est dans la section
@@ref:php@@.
""",
    """
**Hint 2.**

- A new file for this site: do not touch the one of port 80, which must go on answering without a
  redirect.
- `Invalid command 'SSLEngine'` or `'Header'` in `apache2ctl configtest`: the module of this directive
  is not enabled.
- `curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` from `client` must say
  `using HTTP/2`. If not, `error.log` says `The mpm module (prefork.c) is not supported by mod_http2`.
- `unable to get local issuer certificate` is not a fault of the server: `--cacert` was forgotten.
""": """
**Indice 2.**

- Un nouveau fichier pour ce site : ne touchez pas à celui du port 80, qui doit continuer à répondre
  sans redirection.
- `Invalid command 'SSLEngine'` ou `'Header'` dans `apache2ctl configtest` : le module de cette
  directive n'est pas activé.
- `curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` depuis `client` doit dire
  `using HTTP/2`. Sinon, `error.log` dit `The mpm module (prefork.c) is not supported by mod_http2`.
- `unable to get local issuer certificate` n'est pas une faute du serveur : vous avez oublié `--cacert`.
""",
    """
**Hint 3.** On `apache`, the file `/etc/apache2/sites-available/{a1}-ssl.conf`:

```apache
{conf}```

then (the first command and `mpm_event` change nothing if part 4 is done):

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event ssl http2 headers
a2ensite {a1}-ssl
systemctl enable apache2
systemctl restart apache2
```
""": """
**Indice 3.** Sur `apache`, le fichier `/etc/apache2/sites-available/{a1}-ssl.conf` :

```apache
{conf}```

puis (la première commande et `mpm_event` ne changent rien si la partie 4 est faite) :

```
a2dismod php8.4 mpm_prefork
a2enmod mpm_event ssl http2 headers
a2ensite {a1}-ssl
systemctl enable apache2
systemctl restart apache2
```
""",
    """
**Solution.** HTTP/2 needs the MPM `event` (part 4: mod_php disabled): `a2enmod ssl http2 headers`, then

```apache
{conf}
```

`a2ensite {a1}-ssl`, `systemctl restart apache2`. Test from `client`:
`curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` (`using HTTP/2`, the
`strict-transport-security` header).
""": """
**Solution.** HTTP/2 a besoin du MPM `event` (partie 4 : mod_php désactivé) : `a2enmod ssl http2 headers`, puis

```apache
{conf}
```

`a2ensite {a1}-ssl`, `systemctl restart apache2`. Test depuis `client` :
`curl -sv --cacert {ssl}/ca.crt --http2 https://www.{a1}.test/ -o /dev/null` (`using HTTP/2`, l'en-tête
`strict-transport-security`).
""",
    "https://www.{a1}.test/ with the certificate of the CA": "https://www.{a1}.test/ avec le certificat de l'autorité",
    "HSTS for at least one year": "HSTS pour au moins un an",
    "HTTP/2": "HTTP/2",
    "Bonus — WordPress hardening": "Bonus — durcissement de WordPress",
    "Bonus: WordPress hardening": "Bonus : durcissement de WordPress",
    """
Section @@ref:hardening@@. On `cms`, once the blog of part 8 works:

1. `/xmlrpc.php` is refused (403 or 404).
2. No editing of PHP files from the administration: the plugin editor must answer 403 to the administrator.
3. `wp-config.php` (passwords, keys) is not readable by the other users of the machine; the site keeps
   working.
4. Nothing under `wp-content/uploads/` is ever run as PHP (the evaluation drops a test script there).
""": """
Section @@ref:hardening@@. Sur `cms`, une fois que le blog de la partie 8 fonctionne :

1. `/xmlrpc.php` est refusé (403 ou 404).
2. Pas de modification des fichiers PHP depuis l'administration : l'éditeur d'extensions doit répondre 403 à
   l'administrateur.
3. `wp-config.php` (mots de passe, clés) n'est pas lisible par les autres utilisateurs de la machine ; le site
   continue de fonctionner.
4. Rien sous `wp-content/uploads/` n'est jamais exécuté comme du PHP (l'évaluation y dépose un script de test).
""",
    """
**Hint 1.** Section @@ref:hardening@@: the line for `wp-config.php` and the two blocks of Apache are
under the table, the forms for nginx after them; the table gives the mode and the group of
`wp-config.php`.
""": """
**Indice 1.** Section @@ref:hardening@@ : la ligne pour `wp-config.php` et les deux blocs d'Apache sont
sous le tableau, les formes pour nginx après eux ; le tableau donne le mode et le groupe de
`wp-config.php`.
""",
    """
**Hint 2.**

- Look at the blog again after each step: with mode 600 and root as owner, PHP cannot read
  `wp-config.php` any more and the whole site answers 500 (`Failed opening required` in the log). The
  group is what lets it in.
- `curl -i -X POST http://{blog}/xmlrpc.php` answers 200 before, 403 after.
- For the uploads, make the test yourself: a small `.php` file in `{root}/wp-content/uploads/`, asked
  with `curl`, must be refused, not run. Remove it afterwards.
- Put these rules in the configuration of the server, not in a `.htaccess` of `uploads/`: PHP can write
  in this directory, so an attacker could change them.
""": """
**Indice 2.**

- Regardez de nouveau le blog après chaque étape : avec le mode 600 et root comme propriétaire, PHP ne
  peut plus lire `wp-config.php` et tout le site répond 500 (`Failed opening required` dans le journal).
  C'est le groupe qui le laisse entrer.
- `curl -i -X POST http://{blog}/xmlrpc.php` répond 200 avant, 403 après.
- Pour les fichiers envoyés, faites le test vous-même : un petit fichier `.php` dans
  `{root}/wp-content/uploads/`, demandé avec `curl`, doit être refusé, pas exécuté. Supprimez-le
  ensuite.
- Mettez ces règles dans la configuration du serveur, pas dans un `.htaccess` de `uploads/` : PHP peut
  écrire dans ce répertoire, un attaquant pourrait donc les changer.
""",
    """
**Hint 3.** On `cms`, in `{root}/wp-config.php`, before the comment `That's all, stop editing!`:

```php
define( 'DISALLOW_FILE_EDIT', true );
```

with Apache, the file `/etc/apache2/conf-available/blog-hardening.conf`:

```apache
{conf}```

then:

```
chown root:www-data {root}/wp-config.php
chmod 640 {root}/wp-config.php
a2enconf blog-hardening
systemctl reload apache2
```
""": """
**Indice 3.** Sur `cms`, dans `{root}/wp-config.php`, avant le commentaire `That's all, stop editing!` :

```php
define( 'DISALLOW_FILE_EDIT', true );
```

avec Apache, le fichier `/etc/apache2/conf-available/blog-hardening.conf` :

```apache
{conf}```

puis :

```
chown root:www-data {root}/wp-config.php
chmod 640 {root}/wp-config.php
a2enconf blog-hardening
systemctl reload apache2
```
""",
    """
**Solution.** In `wp-config.php`, before *That's all, stop editing!*:
`define( 'DISALLOW_FILE_EDIT', true );` (PHP's opcache sees the change after 2 s). Then
`chown root:www-data {root}/wp-config.php; chmod 640 {root}/wp-config.php` (the PHP processes run as
`www-data`), and with Apache:

```apache
{conf}
```

`a2enconf blog-hardening`, `systemctl reload apache2`. With nginx: `location = /xmlrpc.php {{ deny all; }}`
and `location ^~ /wp-content/uploads/ {{ location ~ \\.php$ {{ deny all; }} }}`.
""": """
**Solution.** Dans `wp-config.php`, avant *That's all, stop editing!* :
`define( 'DISALLOW_FILE_EDIT', true );` (l'opcache de PHP voit la modification au bout de 2 s). Puis
`chown root:www-data {root}/wp-config.php; chmod 640 {root}/wp-config.php` (les processus PHP tournent sous
`www-data`), et avec Apache :

```apache
{conf}
```

`a2enconf blog-hardening`, `systemctl reload apache2`. Avec nginx : `location = /xmlrpc.php {{ deny all; }}`
et `location ^~ /wp-content/uploads/ {{ location ~ \\.php$ {{ deny all; }} }}`.
""",
    "xmlrpc.php refused": "xmlrpc.php refusé",
    "no file editor in the administration": "pas d'éditeur de fichiers dans l'administration",
    "wp-config.php not readable by the others": "wp-config.php illisible par les autres",
    "no PHP run under wp-content/uploads": "pas de PHP exécuté sous wp-content/uploads",
}}
