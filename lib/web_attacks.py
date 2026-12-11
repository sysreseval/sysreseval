#!/usr/bin/env python3
"""Helpers for the web application security lab (``lab/sre/_DRAFT_misc/web-attacks.py``).

Three things live here:

- a small, **deliberately vulnerable** PHP application on MariaDB (an online bookshop), served by the
  lab's ``initial`` state and reachable only inside the lab.  It carries, on purpose, a recon leak, an
  SQL injection, a reflected and a stored XSS, a path traversal and a command injection — the subjects
  the students attack;
- the **victim bot**: a tiny loop that drives ``firefox-esr --headless`` to browse the comments page
  as the logged-in administrator, so that a stored XSS fires in a real browser carrying an admin
  session cookie (the student steals it);
- the **grader's helpers**: HTTP requests reuse :func:`http_proxy.http_request` / :class:`HttpReply`;
  this module adds the attack payloads, the ModSecurity / OWASP CRS parsers, and the security-header
  and cookie-flag readers.

The application is for a controlled teaching lab on a closed network; it is never exposed outside.
"""
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

# ---------------------------------------------------------------------------
# where the application lives on a machine
# ---------------------------------------------------------------------------

DOCROOT = "/var/www/shop"
BACKEND_DOCROOT = "/var/www/backend"          # the copy the WAF protects, bound to 127.0.0.1:8080
SECRET_DIR = "/var/secret"
FLAG_FILE = f"{SECRET_DIR}/flag"
TOKEN_FILE = f"{SECRET_DIR}/token"
APP_VHOST = "/etc/apache2/sites-available/shop.conf"
BACKEND_VHOST = "/etc/apache2/sites-available/backend.conf"
WAF_VHOST = "/etc/apache2/sites-available/waf.conf"
MODSEC_CONF = "/etc/modsecurity/modsecurity.conf"
MODSEC_RECOMMENDED = "/etc/modsecurity/modsecurity.conf-recommended"
CRS_SETUP = "/etc/modsecurity/crs/crs-setup.conf"
CRS_LOAD = "/usr/share/modsecurity-crs/owasp-crs.load"
MODSEC_AUDIT_LOG = "/var/log/apache2/modsec_audit.log"
BOT_SCRIPT = "/usr/local/sbin/xss-bot"
BOT_PROFILE = "/var/lib/xss-bot/profile"
BACKEND_PORT = 8080

# the endpoints of the application (paths under the docroot)
EP_HOME = "/index.php"
EP_BOOK = "/book.php"            # SQL injection (integer context, UNION)
EP_SEARCH = "/search.php"        # reflected XSS
EP_COMMENTS = "/comments.php"    # stored XSS
EP_ADMIN = "/admin.php"          # per-instance secret, needs the admin session cookie
EP_LOGIN = "/login.php"          # the login throttled in part 7
EP_VIEW = "/view.php"            # path traversal
EP_TOOLS = "/tools.php"          # command injection
EP_BOTLOGIN = "/botlogin.php"    # sets the admin cookie, only for the victim bot's address
COOKIE = "shop_session"          # the session cookie, set without HttpOnly on purpose


# ---------------------------------------------------------------------------
# the specification of one application instance
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AppSpec:
    """Everything that differs between two application instances.  ``books`` is a list of
    ``(id, title, author, price_cents)``; ``users`` a list of ``(name, password)`` for the login.

    The secrets of part 3 (``admin_secret`` and ``admin_token``) live in a **separate** schema
    (``vault``) that the SQL-injectable ``shop`` user cannot read, so only the stolen admin cookie
    reaches them; the SQL injection of part 2 reaches ``api_key`` in ``novashop.secrets`` alone.
    """
    server_name: str
    version: str                 # leaked in the home page and an X-App-Version header (recon)
    admin_path: str              # the path disallowed in robots.txt (recon)
    listing_file: str            # the file shown by the /uploads directory listing (recon)
    db_name: str
    db_user: str
    db_pass: str                 # leaked by config.php.bak (recon)
    vault_user: str              # the read-only account of the admin vault (not in config.php.bak)
    vault_pass: str
    api_key: str                 # in the `secrets` table, extracted by the SQL injection (part 2)
    admin_secret: str            # shown by /admin.php to an admin session (part 3)
    admin_token: str             # the admin session cookie the bot carries and the student steals
    traversal_flag: str          # the contents of /var/secret/flag (part 4)
    cmdi_token: str              # the contents of /var/secret/token (part 4)
    victim_ip: str = ""          # the only address /botlogin.php trusts
    books: Tuple = ()
    users: Tuple = ()

    @property
    def columns(self) -> int:
        """The number of columns the book query returns (the UNION the students build needs it)."""
        return 4


# ---------------------------------------------------------------------------
# the PHP sources (token replacement, never str.format: PHP is full of braces)
# ---------------------------------------------------------------------------

_CONFIG_PHP = """<?php
// Novashop configuration.  Do not leave backups of this file in the web root.
define('DB_HOST', '127.0.0.1');
define('DB_NAME', '@@DB_NAME@@');
define('DB_USER', '@@DB_USER@@');
define('DB_PASS', '@@DB_PASS@@');
define('APP_VERSION', '@@VERSION@@');
"""

_VAULT_PHP = """<?php
// Credentials of the read-only admin vault.  Keep this file out of any backup.
define('VLT_NAME', 'vault');
define('VLT_USER', '@@VLT_USER@@');
define('VLT_PASS', '@@VLT_PASS@@');
"""

_DB_PHP = """<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/vault.php';
function db() {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
                       DB_USER, DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);
    }
    return $pdo;
}
function vault() {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('mysql:host=' . DB_HOST . ';dbname=' . VLT_NAME . ';charset=utf8mb4',
                       VLT_USER, VLT_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);
    }
    return $pdo;
}
function admin_secret_for($token) {
    if (empty($token)) return null;
    $st = vault()->prepare('SELECT secret FROM admin WHERE token = ?');
    $st->execute([$token]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return $row ? $row['secret'] : null;
}
function layout($title, $body) {
    header('X-App-Version: ' . APP_VERSION);
    echo "<!doctype html>\\n<html lang=\\"en\\"><head><meta charset=\\"utf-8\\">";
    echo "<title>" . htmlspecialchars($title) . " - Novashop</title></head><body>";
    echo "<h1>Novashop</h1>\\n" . $body;
    echo "\\n<!-- Novashop " . APP_VERSION . " -->\\n</body></html>\\n";
}
"""

_INDEX_PHP = """<?php
require_once __DIR__ . '/db.php';
$rows = db()->query('SELECT id, title, author FROM books ORDER BY id');
$body = "<p>Welcome to the Novashop online bookshop.</p><ul>";
if ($rows) foreach ($rows as $r) {
    $body .= "<li><a href=\\"book.php?id=" . (int)$r['id'] . "\\">"
           . htmlspecialchars($r['title']) . "</a> &mdash; " . htmlspecialchars($r['author']) . "</li>";
}
$body .= "</ul><p><a href=\\"search.php\\">Search</a> | <a href=\\"comments.php\\">Reviews</a> | "
       . "<a href=\\"login.php\\">Sign in</a></p>";
layout('Home', $body);
"""

# book.php: the id is concatenated straight into the query (integer-context SQL injection).
_BOOK_PHP = """<?php
require_once __DIR__ . '/db.php';
$id = isset($_GET['id']) ? $_GET['id'] : '1';
$sql = "SELECT id, title, author, price FROM books WHERE id = " . $id;
$rows = db()->query($sql);
$body = "";
if ($rows) foreach ($rows as $r) {
    $body .= "<h2>" . htmlspecialchars($r['title']) . "</h2>";
    $body .= "<p>by " . htmlspecialchars($r['author']) . " &mdash; "
           . htmlspecialchars((string)$r['price']) . " cents</p>";
}
if ($body === "") $body = "<p>No such book.</p>";
layout('Book', $body);
"""

# search.php: the query string is echoed without escaping (reflected XSS).
_SEARCH_PHP = """<?php
require_once __DIR__ . '/db.php';
$q = isset($_GET['q']) ? $_GET['q'] : '';
$body = "<form><input name=\\"q\\" value=\\"" . $q . "\\"><button>Search</button></form>";
$body .= "<p>Results for " . $q . ":</p><ul>";
if ($q !== '') {
    $st = db()->prepare("SELECT id, title FROM books WHERE title LIKE ?");
    $st->execute(['%' . $q . '%']);
    foreach ($st as $r) {
        $body .= "<li><a href=\\"book.php?id=" . (int)$r['id'] . "\\">" . htmlspecialchars($r['title']) . "</a></li>";
    }
}
$body .= "</ul>";
layout('Search', $body);
"""

# comments.php: a stored review is shown back without escaping (stored XSS).
_COMMENTS_PHP = """<?php
require_once __DIR__ . '/db.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = isset($_POST['name']) ? $_POST['name'] : 'anon';
    $body = isset($_POST['body']) ? $_POST['body'] : '';
    $st = db()->prepare('INSERT INTO comments (name, body) VALUES (?, ?)');
    $st->execute([$name, $body]);
    header('Location: comments.php');
    exit;
}
$out = "<form method=\\"post\\"><input name=\\"name\\" placeholder=\\"name\\">"
     . "<input name=\\"body\\" placeholder=\\"review\\"><button>Post</button></form><hr>";
$rows = db()->query('SELECT name, body FROM comments ORDER BY id DESC LIMIT 50');
if ($rows) foreach ($rows as $r) {
    $out .= "<div class=\\"review\\"><b>" . htmlspecialchars($r['name']) . "</b>: " . $r['body'] . "</div>\\n";
}
layout('Reviews', $out);
"""

# admin.php: the per-instance secret, shown only to a request carrying the admin session cookie
# (checked against the vault, which the SQL-injectable `shop` user cannot read).
_ADMIN_PHP = """<?php
require_once __DIR__ . '/db.php';
$secret = admin_secret_for($_COOKIE['@@COOKIE@@'] ?? '');
if ($secret === null) {
    http_response_code(403);
    layout('Admin', '<p>Administrators only.</p>');
    exit;
}
layout('Admin dashboard', "<p>Dashboard token: <code>" . htmlspecialchars($secret) . "</code></p>");
"""

# login.php: the session cookie is set without HttpOnly on purpose (part 3 / part 7).
_LOGIN_PHP = """<?php
require_once __DIR__ . '/db.php';
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = isset($_POST['user']) ? $_POST['user'] : '';
    $pass = isset($_POST['pass']) ? $_POST['pass'] : '';
    $st = db()->prepare('SELECT username, is_admin FROM users WHERE username = ? AND password = ?');
    $st->execute([$user, $pass]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $token = bin2hex(random_bytes(16));
        $ins = db()->prepare('INSERT INTO sessions (token, username, is_admin) VALUES (?, ?, ?)');
        $ins->execute([$token, $row['username'], (int)$row['is_admin']]);
        setcookie('@@COOKIE@@', $token, ['path' => '/']);   // no HttpOnly, no SameSite: part 7 adds them
        // a 200 (not a redirect) so the Set-Cookie stays in headers_out, where mod_headers can edit it
        layout('Signed in', '<p>Welcome back, ' . htmlspecialchars($row['username']) . '.</p>');
        exit;
    }
    http_response_code(401);
    $msg = '<p>Wrong credentials.</p>';
}
$body = $msg . "<form method=\\"post\\"><input name=\\"user\\" placeholder=\\"user\\">"
      . "<input name=\\"pass\\" type=\\"password\\" placeholder=\\"password\\"><button>Sign in</button></form>";
layout('Sign in', $body);
"""

# view.php: no sanitisation of the page name (path traversal).
_VIEW_PHP = """<?php
$page = isset($_GET['page']) ? $_GET['page'] : 'about.txt';
$path = __DIR__ . '/pages/' . $page;
header('Content-Type: text/plain; charset=utf-8');
readfile($path);
"""

# tools.php: the host is passed straight to a shell (command injection).
_TOOLS_PHP = """<?php
$host = isset($_GET['host']) ? $_GET['host'] : '';
header('Content-Type: text/plain; charset=utf-8');
if ($host !== '') {
    system('ping -c 1 -W 1 ' . $host);
}
"""

# botlogin.php: gives the admin session cookie to the victim bot (by its address) only.  The token
# is read from the vault, never written in any file of the web root.
_BOTLOGIN_PHP = """<?php
require_once __DIR__ . '/db.php';
if (($_SERVER['REMOTE_ADDR'] ?? '') === '@@VICTIM_IP@@') {
    $st = vault()->query('SELECT token FROM admin LIMIT 1');
    $row = $st ? $st->fetch(PDO::FETCH_ASSOC) : null;
    if ($row) {
        setcookie('@@COOKIE@@', $row['token'], ['path' => '/']);
        echo "ok\\n";
        exit;
    }
}
http_response_code(403);
echo "no\\n";
"""

_ABOUT_TXT = "Novashop, your friendly neighbourhood bookshop.\n"


def _fill(template: str, mapping: Dict[str, str]) -> str:
    for key, value in mapping.items():
        template = template.replace(f"@@{key}@@", value)
    return template


def php_files(spec: AppSpec) -> Dict[str, str]:
    """The PHP files of one application instance, keyed by their path under the docroot.

    ``config.php.bak`` is the leaked backup of the configuration (Apache serves ``.bak`` as plain
    text), ``robots.txt`` disallows the per-instance admin path, ``uploads/<listing_file>`` is the
    file a directory listing reveals, ``pages/about.txt`` the legitimate target of ``view.php``.
    """
    m = {"DB_NAME": spec.db_name, "DB_USER": spec.db_user, "DB_PASS": spec.db_pass,
         "VLT_USER": spec.vault_user, "VLT_PASS": spec.vault_pass,
         "VERSION": spec.version, "COOKIE": COOKIE, "VICTIM_IP": spec.victim_ip}
    config = _fill(_CONFIG_PHP, m)
    robots = f"User-agent: *\nDisallow: /uploads/\nDisallow: /{spec.admin_path}/\n"
    return {
        "config.php": config,
        "config.php.bak": config,                       # the careless backup (part 1): shop creds only
        "vault.php": _fill(_VAULT_PHP, m),              # the vault creds, never backed up
        "db.php": _fill(_DB_PHP, m),
        "index.php": _fill(_INDEX_PHP, m),
        "book.php": _fill(_BOOK_PHP, m),
        "search.php": _fill(_SEARCH_PHP, m),
        "comments.php": _fill(_COMMENTS_PHP, m),
        "admin.php": _fill(_ADMIN_PHP, m),
        "login.php": _fill(_LOGIN_PHP, m),
        "view.php": _fill(_VIEW_PHP, m),
        "tools.php": _fill(_TOOLS_PHP, m),
        "botlogin.php": _fill(_BOTLOGIN_PHP, m),
        "robots.txt": robots,
        "pages/about.txt": _ABOUT_TXT,
        f"uploads/{spec.listing_file}": "internal newsletter draft - do not publish\n",
    }


def schema_sql(spec: AppSpec) -> str:
    """The full database setup of one instance, run as root (``mariadb < schema.sql``): the two
    schemas, the two accounts and the seed.

    ``novashop`` (the ``shop`` account, reachable by the SQL injection) holds books, users, comments,
    sessions and ``secrets`` (the API key of part 2).  ``vault`` (a separate account ``shop`` has no
    privilege on) holds the admin token and the admin dashboard secret of part 3, so the injection
    cannot reach them.  This file is written root-only (mode 600): the web user never reads it.
    """
    def q(value: str) -> str:
        return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"

    lines = [
        "SET NAMES utf8mb4;",
        f"CREATE DATABASE IF NOT EXISTS {spec.db_name};",
        "CREATE DATABASE IF NOT EXISTS vault;",
        f"CREATE USER IF NOT EXISTS '{spec.db_user}'@'127.0.0.1' IDENTIFIED BY {q(spec.db_pass)};",
        f"GRANT ALL ON {spec.db_name}.* TO '{spec.db_user}'@'127.0.0.1';",
        f"CREATE USER IF NOT EXISTS '{spec.vault_user}'@'127.0.0.1' IDENTIFIED BY {q(spec.vault_pass)};",
        f"GRANT SELECT ON vault.* TO '{spec.vault_user}'@'127.0.0.1';",
        "FLUSH PRIVILEGES;",
        f"USE {spec.db_name};",
        "CREATE TABLE books (id INT PRIMARY KEY, title VARCHAR(200), author VARCHAR(120), price INT);",
        "CREATE TABLE users (username VARCHAR(64) PRIMARY KEY, password VARCHAR(128), is_admin TINYINT DEFAULT 0);",
        "CREATE TABLE comments (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120), body TEXT);",
        "CREATE TABLE sessions (token VARCHAR(64) PRIMARY KEY, username VARCHAR(64), is_admin TINYINT DEFAULT 0);",
        "CREATE TABLE secrets (name VARCHAR(64) PRIMARY KEY, value VARCHAR(200));",
    ]
    for bid, title, author, price in spec.books:
        lines.append(f"INSERT INTO books VALUES ({int(bid)}, {q(title)}, {q(author)}, {int(price)});")
    for name, password in spec.users:
        admin = 1 if name == "admin" else 0
        lines.append(f"INSERT INTO users VALUES ({q(name)}, {q(password)}, {admin});")
    lines.append(f"INSERT INTO secrets VALUES ('api', {q(spec.api_key)});")
    lines.append("INSERT INTO comments (name, body) VALUES ('store', 'Great shop, fast delivery!');")
    lines.append("USE vault;")
    lines.append("CREATE TABLE admin (token VARCHAR(64) PRIMARY KEY, secret VARCHAR(200));")
    lines.append(f"INSERT INTO admin VALUES ({q(spec.admin_token)}, {q(spec.admin_secret)});")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# the Apache virtual hosts
# ---------------------------------------------------------------------------


def app_vhost(server_name: str, docroot: str = DOCROOT, port: int = 80, listen: str = "") -> str:
    """The vhost that serves the vulnerable application: ``Options +Indexes`` on ``/uploads`` (the
    directory listing of part 1), and PHP through the image's mod_php.  *listen* (e.g.
    ``127.0.0.1``) binds the backend copy to the loopback."""
    bind = f"{listen}:{port}" if listen else f"*:{port}"
    return (
        f"<VirtualHost {bind}>\n"
        f"    ServerName {server_name}\n"
        f"    DocumentRoot {docroot}\n"
        f"    <Directory {docroot}>\n"
        f"        Options -Indexes\n"
        f"        AllowOverride None\n"
        f"        Require all granted\n"
        f"    </Directory>\n"
        f"    <Directory {docroot}/uploads>\n"
        f"        Options +Indexes\n"
        f"    </Directory>\n"
        f"    ErrorLog /var/log/apache2/{server_name}_error.log\n"
        f"    CustomLog /var/log/apache2/{server_name}_access.log combined\n"
        f"</VirtualHost>\n"
    )


def waf_proxy_vhost(server_name: str, backend_port: int = BACKEND_PORT) -> str:
    """The skeleton reverse-proxy vhost of ``waf``, given at start **without** ModSecurity: the
    students enable and configure the WAF here (parts 5 and 6)."""
    return (
        f"<VirtualHost *:80>\n"
        f"    ServerName {server_name}\n"
        f"    ProxyPreserveHost On\n"
        f"    ProxyPass / http://127.0.0.1:{backend_port}/\n"
        f"    ProxyPassReverse / http://127.0.0.1:{backend_port}/\n"
        f"    # Students add the ModSecurity directives here (part 5).\n"
        f"    ErrorLog /var/log/apache2/waf_error.log\n"
        f"    CustomLog /var/log/apache2/waf_access.log combined\n"
        f"</VirtualHost>\n"
    )


# ---------------------------------------------------------------------------
# the victim bot (headless firefox)
# ---------------------------------------------------------------------------


def bot_script(server_name: str, interval: int = 45) -> str:
    """A shell loop that drives ``firefox-esr --headless`` to fetch ``botlogin.php`` (which gives it
    the admin cookie) then ``comments.php`` (where a stored XSS fires in a browser carrying that
    cookie).  The grading never depends on it: part 3 is graded on the stored markup and on the
    admin secret the student reports."""
    return (
        "#!/bin/sh\n"
        f"URL='http://{server_name}'\n"
        f"PROFILE='{BOT_PROFILE}'\n"
        "mkdir -p \"$PROFILE\"\n"
        "fox() {\n"
        "    timeout 25 firefox-esr --headless --no-remote --profile \"$PROFILE\" \"$1\" >/dev/null 2>&1\n"
        "    pkill -f firefox-esr >/dev/null 2>&1\n"
        "    sleep 2\n"
        "}\n"
        "while true; do\n"
        "    fox \"$URL/botlogin.php\"\n"
        "    fox \"$URL/comments.php\"\n"
        f"    sleep {int(interval)}\n"
        "done\n"
    )


# ---------------------------------------------------------------------------
# the grader: attack payloads and probes (HTTP through http_proxy.http_request)
# ---------------------------------------------------------------------------


def sqli_union_url(base_path: str, columns: int, table: str, column: str) -> str:
    """A URL whose ``id`` is a UNION injection reading ``column`` from ``table`` into the book
    query of *columns* columns (column 2 of the book query is shown as the title)."""
    selects = []
    for i in range(1, columns + 1):
        selects.append(column if i == 2 else str(i))
    payload = f"0 UNION SELECT {','.join(selects)} FROM {table}-- -"
    return f"{base_path}?id={quote(payload)}"


# a clear SQL injection and a clear XSS, for "is this blocked by the WAF?" (parts 5, 6)
SQLI_PROBE = "0 UNION SELECT 1,2,3,4-- -"
XSS_PROBE = "<script>alert(1)</script>"


def sqli_probe_url(base_path: str = EP_BOOK) -> str:
    return f"{base_path}?id={quote(SQLI_PROBE)}"


def xss_probe_url(base_path: str = EP_SEARCH) -> str:
    return f"{base_path}?q={quote(XSS_PROBE)}"


def traversal_url(base_path: str = EP_VIEW, target: str = FLAG_FILE) -> str:
    """A path-traversal URL reading an absolute file through ``view.php`` (``pages/`` + ``../`` up to
    the root, then the absolute target)."""
    return f"{base_path}?page={quote('../../../../../..' + target)}"


def cmdi_url(base_path: str = EP_TOOLS, read: str = TOKEN_FILE) -> str:
    """A command-injection URL that pings localhost and then prints a file."""
    return f"{base_path}?host={quote('127.0.0.1; cat ' + read)}"


def modsec_blocked(reply) -> bool:
    """Whether the WAF blocked the request: ModSecurity in blocking mode answers 403 (the CRS
    default ``SecDefaultAction ... status:403``)."""
    return reply is not None and reply.code == 403


def reflects(reply, needle: str) -> bool:
    """Whether *needle* appears **unescaped** in the body (a successful reflected / stored XSS)."""
    return reply is not None and reply.body is not None and needle in reply.body


# --- ModSecurity / CRS configuration readers ------------------------------

_ENGINE_RE = re.compile(r"(?mi)^\s*SecRuleEngine\s+(On|Off|DetectionOnly)\b")
_INCLUDE_RE = re.compile(r"(?mi)^\s*Include(?:Optional)?\s+(\S+)")


def sec_engine_state(conf_text: str) -> Optional[str]:
    """The last effective ``SecRuleEngine`` value (``On`` / ``Off`` / ``DetectionOnly``), or
    ``None`` when the directive is absent."""
    matches = _ENGINE_RE.findall(conf_text or "")
    return matches[-1] if matches else None


def crs_included(conf_text: str) -> bool:
    """Whether the configuration pulls in the OWASP CRS (``Include .../owasp-crs.load`` or the CRS
    rules directory or the ``crs-setup.conf``)."""
    for target in _INCLUDE_RE.findall(conf_text or ""):
        if "crs" in target.lower() or "modsecurity-crs" in target.lower():
            return True
    return False


_PARANOIA_RE = re.compile(r"(?mi)setvar:?'?tx\.(?:blocking_)?paranoia_level=(\d)")


def paranoia_level(conf_text: str) -> Optional[int]:
    """The paranoia level set by ``setvar:'tx.blocking_paranoia_level=N'`` (CRS 3.x), else
    ``None`` (the CRS default, 1)."""
    found = _PARANOIA_RE.findall(conf_text or "")
    return int(found[-1]) if found else None


# --- the ModSecurity audit log --------------------------------------------

_RULE_ID_RE = re.compile(r'\[id "(\d+)"\]')


def audit_rule_ids(audit_text: str) -> List[str]:
    """Every rule id that fired, read from the ModSecurity audit log (section H holds the
    ``[id "..."]`` of each matched rule)."""
    return _RULE_ID_RE.findall(audit_text or "")


def audit_tail_cmd(path: str = MODSEC_AUDIT_LOG, lines: int = 200) -> str:
    return f"tail -n {int(lines)} {path} 2>/dev/null || true"


# --- security headers and cookie flags ------------------------------------

SECURITY_HEADERS = ("content-security-policy", "x-frame-options", "x-content-type-options",
                    "referrer-policy")


def header_present(reply, name: str) -> bool:
    return reply is not None and bool(reply.header(name))


def nosniff(reply) -> bool:
    return header_present(reply, "x-content-type-options") and \
        "nosniff" in reply.header("x-content-type-options").lower()


def set_cookie_flags(reply, cookie: str = COOKIE) -> Dict[str, bool]:
    """Whether the ``Set-Cookie`` of *cookie* carries ``HttpOnly`` and ``SameSite``."""
    for value in (reply.header_values("Set-Cookie") if reply else []):
        if value.split("=", 1)[0].strip().lower() == cookie.lower():
            low = value.lower()
            return {"httponly": "httponly" in low, "samesite": "samesite=" in low}
    return {"httponly": False, "samesite": False}


# --- the login-rate-limit probe -------------------------------------------


def login_attempts_cmd(server_name: str, connect_ip: str, attempts: int = 8, source: str = "") -> str:
    """Fire *attempts* wrong logins in a row from one address and print each status code, so the
    grader can see from which attempt the WAF throttles (429)."""
    src = f"--interface {source} " if source else ""
    return (
        "for i in $(seq 1 %d); do "
        "curl -s -o /dev/null -w '%%{http_code}\\n' --max-time 5 %s"
        "--connect-to '::%s:' --data 'user=admin&pass=wrong%s' 'http://%s%s'; "
        "done" % (int(attempts), src, connect_ip, "x", server_name, EP_LOGIN)
    )


def parse_status_lines(out: str) -> List[int]:
    return [int(x) for x in re.findall(r"\b(\d{3})\b", out or "")]
