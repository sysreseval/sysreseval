#!/usr/bin/env python3
"""Web application security 2: access control and sessions.

The students act as the security analyst of **Novashop** again, but this time on the flaws a web
application firewall cannot see — every request looks ordinary, and the fix is in the code:

- **broken object-level access control** (part 1): reading another customer's order by changing its
  number, and an invoice by its "encoded" reference;
- **broken function-level access control** (part 2): a staff page only *hidden* from the menu, and a
  "staff" role trusted from a client cookie;
- **cross-site request forgery** (part 3): a page in the victim's browser transfers the victim's gift
  card; the fix is a token and ``SameSite``;
- **server-side request forgery** (part 4): the cover-preview tool is made to fetch an internal page
  and a local file; the fix is an allow-list and an egress rule;
- **unrestricted file upload** (part 5): a script is uploaded and run; the fix refuses non-images,
  lets the server name the file, and runs nothing in the upload directory;
- **session fixation** (part 6): the attacker fixes the support agent's session on a chosen id; the
  fix ignores the id in the URL, renews it at login, and destroys it at logout;
- **bonus**: find the attack of part 1 in an access log and write a small detector.

Every part is **attack then repair**.  The attack reveals a per-instance secret the student types in
the form; the repair is done on a copy the student can edit and is graded behaviourally by a hidden
client, which replays the attack on the repaired site and checks that normal use still works.

Machines (two networks, ``lan`` and the internal ``back``):

- ``attacker``: the student's station (curl, python3, firefox-esr; on the host's screen), where the
  attack pages and the bonus detector are written;
- ``prod``: the live shop (no shell): the six sites with the real secrets.  The student attacks it;
- ``dev``: the student's copy of five sites (parts 1, 2, 3, 5, 6), with other data, where the student
  repairs and the grader probes;
- ``covers``: part 4's site (attack and repair), with an interface on ``back``;
- ``stock`` (``back`` only): the internal service the SSRF reaches; ``partner``: the image CDN (with a
  careless open redirect);
- ``support`` (no shell): the help desk, whose signed-in agent opens the links the student submits —
  the real logged-in victim of parts 3 and 6;
- ``probe`` (hidden): the grader's HTTP client.

States: ``initial`` builds everything; one ``solve_partN`` per part applies that part's repair on
``dev``/``covers`` (the attack value comes from the form's cheat answers); ``solve_bonus_alert`` writes
the detector; ``final`` applies them all.  The grader never depends on the agent's browser: the solve
states apply the repairs and the typed values are the drawn secrets.

Helpers: ``lib/web_access.py`` (the sites, the repairs, the schema, the config, the bonus reference),
``lib/web_access_probe.py`` (the grader's flows, on ``probe``), ``lib/support_desk.py`` (the agent's
browser, on ``support``), ``lib/program_check.py`` (the bonus detector), ``lib/http_proxy.py``.

English first, its French in ``_TRANSLATIONS['fr']``.
"""
import secrets as secrets_mod
from dataclasses import dataclass, field
from ipaddress import IPv4Interface

import program_check as pc
import support_desk as sd
import web_access as wa
from http_proxy import http_request
from ips import random_ipv4networks
from net_config import set_net_config_entry
from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor, make_tr,
                         no_tr, sre_state)
from SRE.params import sre_docker_image
from utils import random_password

default_language = "en"
tr = make_tr(default_language)

title = tr("Web application security 2: access control and sessions",
           fr="Sécurité des applications web 2 : contrôle d'accès et sessions")
lab_version = "1.0"

shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
# the Kathara export would reveal the grader's hidden machines (support, probe)
export_kathara_project = False

IMAGE = sre_docker_image("web13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
CLIENT = {"image": IMAGE}

# the machines and their host byte on lan / back
LAN = {"attacker": 10, "prod": 20, "dev": 30, "covers": 40, "support": 50, "probe": 60, "partner": 70}
BACK = {"covers": 1, "stock": 2}
MACHINES = tuple(LAN) + ("stock",)
# the five sites that have a prod copy (attacked) and a dev copy (repaired, probed)
DEV_PARTS = ("orders", "backoffice", "account", "photos", "members")
# where each part's repair is graded, and the host part of its dev/covers site
REPAIR_ON = {"orders": "dev", "backoffice": "dev", "account": "dev", "photos": "dev", "members": "dev",
             "covers": "covers"}

BONUS_LOG = "/root/orders-access.log"


def _code(prefix):
    return f"{prefix}-" + secrets_mod.token_hex(4).upper()


def _make_secrets():
    """The per-copy secrets of the shop (a different set for prod and for dev)."""
    return {
        "order_code": _code("ORD"),
        "door_code": str(secrets_mod.randbelow(9000) + 1000),
        "staff_hidden": _code("RPT"),
        "staff_cookie": _code("CFG"),
        "gift_code": "GIFT-" + secrets_mod.token_hex(5).upper(),
        "stock_code": _code("STK"),
        "meta_key": "mk_" + secrets_mod.token_hex(8),
        "photo_key": "pk_" + secrets_mod.token_hex(8),
        "loyalty_number": str(secrets_mod.randbelow(900000) + 100000),
    }


@dataclass(slots=True)
class Data(Data0):
    prod: dict = field(default_factory=dict)
    dev: dict = field(default_factory=dict)
    passwords: dict = field(default_factory=dict)
    student_order: int = 0
    victim_order: int = 0
    bonus: dict = field(default_factory=dict)

    @classmethod
    def generate(cls):
        d = cls()
        lan, back = random_ipv4networks([24, 24], from_private_network=True)
        d.nets.lan, d.nets.back = lan, back
        for name, off in LAN.items():
            setattr(d.ips, name, IPv4Interface((int(lan.network_address) + off, 24)))
        setattr(d.ips, "covers_back", IPv4Interface((int(back.network_address) + BACK["covers"], 24)))
        setattr(d.ips, "stock", IPv4Interface((int(back.network_address) + BACK["stock"], 24)))
        d.passwords = {k: random_password(14) for k in ("student", "victim", "staff", "agent")}
        d.student_order = secrets_mod.randbelow(400) + 4100
        d.victim_order = d.student_order + secrets_mod.randbelow(30) + 5
        d.prod = _make_secrets()
        d.dev = _make_secrets()
        # a door code is one of 9000 values: drawn once for each site, the two were the same in one
        # project of 9000, and a value typed for prod could then be read on dev without the attack
        while any(d.dev[k] == d.prod[k] for k in d.prod):
            d.dev = _make_secrets()
        # the bonus access log: the attacker walks the order numbers; two customers read their own
        attacker_ip = f"203.0.113.{secrets_mod.randbelow(200) + 20}"
        normal_ips = [f"198.51.100.{secrets_mod.randbelow(90) + 10}" for _ in range(2)]
        n_read = secrets_mod.randbelow(5) + 8          # 8..12 distinct orders walked
        threshold = secrets_mod.randbelow(2) + 4       # 4 or 5
        order_ids = [d.student_order + i for i in range(n_read)]
        d.bonus = {"attacker_ip": attacker_ip, "normal_ips": normal_ips, "threshold": threshold,
                   "order_ids": order_ids, "orders_read": n_read}
        return d


class NetScheme(NetScheme0):
    _machine_specs = {
        "attacker": {**CLIENT, "weight": 2, "bridged": True, "x11_host": True, "color": "lightgreen"},
        "prod": {**INIT, "weight": 40, "allow_connection": False, "color": "lightpink"},
        "dev": {**INIT, "weight": 40, "color": "lightyellow"},
        "covers": {**INIT, "weight": 25, "color": "lightyellow"},
        "support": {**CLIENT, "weight": 8, "allow_connection": False, "color": "lightgrey"},
        "partner": {**CLIENT, "weight": 2, "allow_connection": False, "color": "white"},
        "stock": {**CLIENT, "weight": 2, "allow_connection": False, "color": "white"},
        "probe": {**CLIENT, "weight": 1, "hidden": True, "color": "white"},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"},
                      "back": {"mode": "switch", "color": "orange"}}
    _topology = {"lan": {m: 0 for m in LAN}, "back": {"covers": 1, "stock": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._course()

    # -- addresses and names -------------------------------------------------

    def ip(self, machine):
        return str(getattr(self.data.ips, machine).ip)

    def _spec(self, copy):
        """An :class:`web_access.AppSpec` for the prod or dev copy of the shop."""
        s = getattr(self.data, copy)
        p = self.data.passwords
        return wa.AppSpec(student_pass=p["student"], victim_pass=p["victim"], staff_pass=p["staff"],
                          agent_pass=p["agent"], stock_ip=self.ip("stock"), partner_ip=self.ip("partner"),
                          victim_order=self.data.victim_order, student_order=self.data.student_order, **s)

    def _hosts_file(self):
        lines = ["127.0.0.1\tlocalhost"]
        for part in wa.SITES:
            lines.append(f"{self.ip('prod')}\t{wa.host(part)}")
            if part in DEV_PARTS:
                lines.append(f"{self.ip('dev')}\t{wa.host(part, dev=True)}")
        lines.append(f"{self.ip('covers')}\t{wa.host('covers', dev=True)}")
        lines.append(f"{self.ip('partner')}\t{wa.PARTNER_HOST}")
        for m in LAN:
            lines.append(f"{self.ip(m)}\t{m}")
        return "\n".join(lines) + "\n"

    # -- installing a site ---------------------------------------------------

    def _write_site(self, machine, part, dev, desk_ip=""):
        spec = self._spec("dev" if dev else "prod")
        root = wa.docroot(part)
        for rel, content in wa.site_php(part, spec, dev=dev, desk_ip=desk_ip).items():
            self.file(machine, f"{root}/{rel}", content)
        self.cmd(machine, f"mkdir -p {root} && chown -R www-data:www-data {root} && chmod -R a+rX {root}")
        if part == "backoffice":
            self.file(machine, wa.secret_file(part), spec.staff_hidden + "\n", owner="www-data:www-data")
        if part == "photos":
            self.cmd(machine, f"useradd --system --no-create-home --shell /usr/sbin/nologin {wa.PHOTOS_USER} "
                              f"2>/dev/null; mkdir -p {root}/{wa.UPLOAD_SUBDIR} {wa.secret_dir(part)}")
            self.cmd(machine, f"chown {wa.PHOTOS_USER}:{wa.PHOTOS_USER} {root}/{wa.UPLOAD_SUBDIR}")
            self.file(machine, wa.secret_file(part), spec.photo_key + "\n", permissions=0o644)
            self.file(machine, f"{wa.FPM_POOL_DIR}/photos.conf", wa.photos_fpm_pool())

    def _enable_sites(self, machine, parts, dev):
        for part in parts:
            if part == "photos":
                self.file(machine, f"{wa.APACHE_SITES}/photos.conf", wa.photos_vhost(dev=dev))
            else:
                self.file(machine, f"{wa.APACHE_SITES}/{wa.SITES[part]}.conf", wa.site_vhost(part, dev=dev))
            self.cmd(machine, f"a2ensite {wa.SITES[part]} >/dev/null 2>&1")

    def _setup_shop(self, machine, dev):
        parts = DEV_PARTS
        self.file(machine, "/root/schema.sql",
                  wa.schema_sql([(p, self._spec("dev" if dev else "prod"), dev) for p in parts]),
                  permissions=0o600)
        self.cmd(machine, "systemctl enable --now mariadb && sleep 1")
        self.cmd(machine, "mariadb < /root/schema.sql")
        desk_ip = self.ip("support")
        for part in parts:
            self._write_site(machine, part, dev, desk_ip=desk_ip)
        self.cmd(machine, "a2enmod proxy_fcgi setenvif headers >/dev/null 2>&1; "
                          "a2dissite 000-default >/dev/null 2>&1")
        self._enable_sites(machine, parts, dev)
        self.cmd(machine, "systemctl enable --now php8.4-fpm && systemctl enable --now apache2 && "
                          "apache2ctl -k graceful 2>/dev/null || true")

    def _setup_covers(self):
        self._write_site("covers", "covers", dev=False)
        self.file("covers", wa.COVERS_KEY_FILE, self.data.prod["meta_key"] + "\n", owner="www-data:www-data")
        self.file("covers", f"{wa.APACHE_SITES}/covers.conf", wa.site_vhost("covers", dev=True))
        self.cmd("covers", "a2dissite 000-default >/dev/null 2>&1; a2ensite covers >/dev/null 2>&1; "
                           "systemctl enable --now apache2 && apache2ctl -k graceful 2>/dev/null || true")

    # -- states --------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        for m in LAN:
            set_net_config_entry(net_scheme=self, machine_name=m,
                                 nc_entry=[([getattr(self.data.ips, m)], [])])
            self.file(m, "/etc/hosts", self._hosts_file())
        # covers also on back; stock on back only
        set_net_config_entry(net_scheme=self, machine_name="covers",
                             nc_entry=[([self.data.ips.covers], []), ([self.data.ips.covers_back], [])])
        set_net_config_entry(net_scheme=self, machine_name="stock",
                             nc_entry=[([self.data.ips.stock], [])])
        self.file("covers", "/etc/hosts", self._hosts_file())
        self.file("stock", "/etc/hosts", self._hosts_file())

        self._setup_shop("prod", dev=False)
        self._setup_shop("dev", dev=True)
        self._setup_covers()

        # the internal stock service and the partner CDN
        self.file("stock", "/usr/local/sbin/stock-server", wa.stock_server(self.data.prod["stock_code"]),
                  permissions=0o755)
        self.cmd("stock", "setsid -f /usr/local/sbin/stock-server >/var/log/stock.log 2>&1 < /dev/null")
        self.file("partner", "/usr/local/sbin/partner-server", wa.partner_server(), permissions=0o755)
        self.cmd("partner", "setsid -f /usr/local/sbin/partner-server >/var/log/partner.log 2>&1 < /dev/null")

        # the help desk: its agent signs in on prod's account and members sites
        login_urls = [f"http://{wa.host('account')}/desk-login.php",
                      f"http://{wa.host('members')}/desk-login.php"]
        sd.install_desk(self, "support", login_urls)

        # the grader's probe tool on the hidden probe machine
        wa.install_probe(self, "probe")

        # the bonus access log on attacker
        b = self.data.bonus
        log = wa.sample_access_log(b["attacker_ip"], b["normal_ips"], b["order_ids"])
        self.file("attacker", BONUS_LOG, log, permissions=0o644)

    # -- the repairs (one helper per part) -----------------------------------

    def _apply_fix(self, machine, part, dev):
        spec = self._spec("dev" if dev else "prod")
        root = wa.docroot(part)
        for rel, content in wa.fixed_files(part, spec, dev=dev).items():
            self.file(machine, f"{root}/{rel}", content, owner="www-data:www-data")
        self.cmd(machine, "apache2ctl -k graceful 2>/dev/null || systemctl reload apache2 || true")

    def _solve_part1(self):
        self._apply_fix("dev", "orders", dev=True)

    def _solve_part2(self):
        self._apply_fix("dev", "backoffice", dev=True)

    def _solve_part3(self):
        self._apply_fix("dev", "account", dev=True)

    def _solve_part4(self):
        self._apply_fix("covers", "covers", dev=False)
        # the egress rule: the web user of covers may reach the partner CDN only
        self.file("covers", "/etc/nftables-covers.nft",
                  wa.covers_egress_nft(self.ip("partner")), permissions=0o644)
        self.cmd("covers", "nft -f /etc/nftables-covers.nft")

    def _solve_part5(self):
        self._apply_fix("dev", "photos", dev=True)
        # the uploads directory must run nothing: the fixed vhost says so
        self.file("dev", f"{wa.APACHE_SITES}/photos.conf", wa.photos_vhost(dev=True, noexec=True))
        self.cmd("dev", "apache2ctl -k graceful 2>/dev/null || systemctl reload apache2 || true")

    def _solve_part6(self):
        self._apply_fix("dev", "members", dev=True)

    def _solve_bonus(self):
        self.file("attacker", wa.IDOR_ALERT_PATH, wa.IDOR_ALERT_REFERENCE, permissions=0o755)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (owner checks on dev, the form)",
                                                  fr="Partie 1 : solution (contrôles du propriétaire sur dev, le formulaire)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (server-side role on dev, the form)",
                                                  fr="Partie 2 : solution (rôle côté serveur sur dev, le formulaire)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (CSRF token and SameSite on dev, the form)",
                                                  fr="Partie 3 : solution (jeton CSRF et SameSite sur dev, le formulaire)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the allow-list and the egress rule on covers, the form)",
                                                  fr="Partie 4 : solution (la liste d'autorisation et la règle de sortie sur covers, le formulaire)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (safe uploads on dev, the form)",
                                                  fr="Partie 5 : solution (téléversements sûrs sur dev, le formulaire)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (no fixation on dev, the form)",
                                                  fr="Partie 6 : solution (pas de fixation sur dev, le formulaire)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the idor-alert detector on attacker)",
                                                  fr="Bonus : solution (le détecteur idor-alert sur attacker)"))
    def solve_bonus_alert(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()

    # -- the course ----------------------------------------------------------

    def _course(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Authentication, sessions and authorisation"), tag="authz")
            + tr("""
Three ideas are easy to confuse. **Authentication** is *who you are* (a login).  A **session** keeps
you logged in: the server stores your state and hands your browser a **session cookie** (`PHPSESSID`
in PHP) that names it.  **Authorisation** is *what you may do* — and it must be decided **on the
server**, from the session, for **every** request.  Most access-control flaws come from checking
authorisation in the wrong place, or not at all.
""")
            + info_subtitle(tr("Broken access control"), tag="bac")
            + tr("""
The most common web flaw.  Two shapes:

- **object level** (IDOR): a request names an object by a number or reference (`order.php?id=42`) and
  the server returns it **without checking it belongs to you**.  Changing the number reads someone
  else's data.  An "encoded" reference (base64 of the id) is **not** a control — it is only obscure.
- **function level**: an action or a page is protected only by **hiding** it (no link in the menu),
  or by a decision the **client** controls (a `role=staff` cookie, a hidden form field).  The client
  controls all of that.

The cure is always the same: the server checks, for each request, that **this session's user** owns
the object (`WHERE id = ? AND owner = ?`) or holds the role (read from the account, not a cookie).
""")
            + info_subtitle(tr("Cross-site request forgery (CSRF)"), tag="csrf")
            + tr("""
A browser attaches your cookies to **every** request to a site, including one triggered by **another**
site.  So a page you visit can make your browser send a state-changing request to a site where you are
logged in — a transfer, a password change — and it goes through on your session.  Defences:

- a **CSRF token**: a secret value tied to the session, put in every form and checked on the server; a
  cross-site page cannot read it.
- **`SameSite`** on the session cookie (`Strict` or `Lax`): the browser then does not send the cookie
  on a cross-site request.  Modern browsers default to `Lax`, but set it explicitly and keep the token.
- a state change is a **POST** (or needs the token), never a plain `GET`.
""")
            + info_subtitle(tr("Server-side request forgery (SSRF)"), tag="ssrf")
            + tr("""
When the server fetches a URL the user gives (a "preview this image" feature), an attacker points it
at something the server can reach but the attacker cannot: an **internal service**, the **loopback**,
a cloud metadata endpoint, or a local file with **`file://`**.  Following **redirects** blindly lets a
careless partner URL bounce the request inward.  Defences: an **allow-list** of the exact hosts and
schemes permitted (never a block-list), **no redirects followed**, and — in depth — an **egress
firewall** so the web user can open connections only where it should.
""")
            + info_subtitle(tr("Unrestricted file upload"), tag="upload")
            + tr("""
If an upload keeps the attacker's name and extension and lands under the document root, a `.php` file
is **executed** when requested — the attacker runs code on the server.  Trusting the `Content-Type`
the client sends is no better.  Defences: read the **real type from the content** (`getimagesize`),
let the **server choose the name** (with a safe extension), store uploads **outside the document
root** or in a directory where the web server **runs nothing** (`SetHandler none`, `engine off`), and
confine the site with its own user and `open_basedir`.
""")
            + info_subtitle(tr("Sessions: fixation and logout"), tag="sessions")
            + tr("""
**Session fixation**: if the application takes the session id from the URL (`?sid=...`) or keeps the
same id across login, an attacker who sets a victim's id to a value **the attacker knows** becomes the
victim once the victim logs in.  Defences: never adopt an id from the URL; **regenerate the id at
login** (`session_regenerate_id(true)`); and **destroy the session on the server at logout**
(`session_destroy()`), not only clear the cookie on the client.
""")
            + info_subtitle(tr("Reading an attack in a log"), tag="logs")
            + tr("""
An IDOR enumeration leaves a trail: one address requesting many different object numbers in a short
time.  An Apache **combined** access-log line is
`IP - - [date] "GET /order.php?id=42 HTTP/1.1" 200 480 "-" "agent"`.  Counting the **distinct** ids
per source address separates a customer reading their own order from someone walking the numbers.
""")
            + info_subtitle(tr("Fixing and checking PHP"), tag="fix")
            + tr("""
You repair the copy on `dev` (and `covers`).  Edit the files under `/var/www/<site>/` with an editor
(`mg`, `nano`), check syntax with `php -l <file>`, and reload Apache (`apache2ctl -k graceful`).  A
prepared statement binds a value apart from the query (`WHERE id = ? AND owner = ?`).  `curl -v` and
`curl -b/-c` (a cookie jar) replay a request the way the grader does.
""")
        )


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


def _norm(value):
    return (value or "").strip()


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        ns = self.net_scheme
        dev_ip, covers_ip = ns.ip("dev"), ns.ip("covers")
        p = d.passwords
        # shared placeholders for the hint texts (no drawn secret is ever among them)
        hkw = dict(student=wa.CUST_STUDENT, staff=wa.STAFF_USER, agent=wa.AGENT_USER,
                   prod="prod", dev="dev", covers="covers", support=ns.ip("support"),
                   attacker=ns.ip("attacker"), partner=wa.PARTNER_HOST, stock=ns.ip("stock"),
                   log=BONUS_LOG, idor=wa.IDOR_ALERT_PATH)

        # ---- run every probe unconditionally (two-pass grade: no short-circuits) --------------
        def facts(part, machine_ip, vhost_part, sec):
            spec = {"ip": machine_ip, "host": wa.host(vhost_part, dev=True),
                    "student": wa.CUST_STUDENT, "student_pass": p["student"],
                    "victim": wa.CUST_VICTIM, "victim_pass": p["victim"],
                    "staff": wa.STAFF_USER, "staff_pass": p["staff"],
                    "recipient": wa.CUST_VICTIM,
                    "student_order": d.student_order, "victim_order": d.victim_order,
                    "partner_host": wa.PARTNER_HOST, "stock_ip": ns.ip("stock")}
            spec.update({k: sec[k] for k in ("order_code", "door_code", "staff_hidden", "staff_cookie",
                                             "gift_code", "stock_code", "meta_key", "photo_key",
                                             "loyalty_number")})
            out, _ = self.test("probe", wa.probe_cmd(part, spec), step=1, timeout=40, allow_error=True)
            return wa.parse_probe(out)

        # parts 1,2,3,5,6 are repaired and probed on dev (its own secrets); part 4 on covers, which
        # carries the prod secrets (its stock service and local key hold the prod values)
        f1 = facts("orders", dev_ip, "orders", d.dev)
        f2 = facts("backoffice", dev_ip, "backoffice", d.dev)
        f3 = facts("account", dev_ip, "account", d.dev)
        f4 = facts("covers", covers_ip, "covers", d.prod)
        f5 = facts("photos", dev_ip, "photos", d.dev)
        f6 = facts("members", dev_ip, "members", d.dev)

        # part 4 egress (nftables): from covers, the web user reaches partner but not stock
        eg_stock, eg_stock_code = self.test(
            "covers", f"runuser -u www-data -- curl -s -o /dev/null -w '%{{http_code}}' --max-time 4 "
                      f"http://{ns.ip('stock')}/secret 2>/dev/null || echo 000", step=1, allow_error=True)
        eg_partner, _ = self.test(
            "covers", f"runuser -u www-data -- curl -s -o /dev/null -w '%{{http_code}}' --max-time 4 "
                      f"http://{wa.PARTNER_HOST}/cover.png 2>/dev/null || echo 000", step=1, allow_error=True)
        egress_ok = ("000" in (eg_stock or "")) and ("200" in (eg_partner or ""))

        # part 5 dir_no_exec: a planted .php under dev's uploads must not run.  Planted at step 1,
        # fetched at step 2, so the plant has run before the fetch (steps run in order).
        nonce = "sreprobe" + str(d.student_order) + str(d.victim_order)
        plant = f"{wa.docroot('photos')}/{wa.UPLOAD_SUBDIR}/{nonce}.php"
        # the token 777 appears only if the file is executed; its source holds "7*111", not "777"
        self.test("dev", f"printf '<?php echo 7*111;' > {plant} && chmod 644 {plant}", step=1, allow_error=True)
        planted = http_request(self, "probe", f"http://{wa.host('photos', dev=True)}/{wa.UPLOAD_SUBDIR}/{nonce}.php",
                               connect_ip=dev_ip, connect_port=80, step=2)
        # positive evidence the directory runs nothing: the PHP is served as source (or refused),
        # and never executed (no "777").  An empty answer alone does not score.
        dir_no_exec = ("777" not in (planted.body or "")) and \
            ("<?php" in (planted.body or "") or planted.code == 403)

        # the bonus detector, run on attacker on hidden logs
        bonus_out, _ = self.test("attacker", pc.check_cmd(_bonus_files(d), _bonus_cases(d), timeout=10),
                                 step=1, timeout=40, allow_error=True)
        bonus_runs = pc.parse_runs(bonus_out)

        # ---- the session sheet ----------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="d9c69ff4ece875e3",
            description=tr("""
Read the **Information** tab first: it is the course.  The machines of **your** instance:

| machine | address | role |
|---------|---------|------|
| `attacker` | {attacker} | your station (`curl`, `python3`, `firefox-esr`); write your attack pages and the bonus detector here |
| `prod` | {prod} | the live shop (no shell), with the real secrets — your target |
| `dev` | {dev} | your copy of five sites, where you **repair** (parts 1, 2, 3, 5, 6) |
| `covers` | {covers} | part 4's site (attack and repair) |
| `support` | {support} | the help desk: paste a link and the signed-in agent opens it (parts 3 and 6) |

Your shop account is **`{student}`**, password `{spass}`.  Each site answers on its own name, e.g.
`http://orders.shop.test/` on `prod` and `http://orders.dev.test/` on `dev`; the names resolve on
every machine.  Reach a site by name with `curl` (or your browser on `attacker`).  Parts 1 to 6 each
grade a **typed value you find by attacking `prod`** and a **repair you do on `dev`/`covers`**, which a
hidden client checks by replaying the attack and confirming normal use still works.

The repair never closes the attack (you attack `prod`, you repair `dev`/`covers`), so the order does
not matter; the parts are independent.
""").format(attacker=ns.ip("attacker"), prod=ns.ip("prod"), dev=dev_ip, covers=covers_ip,
            support=ns.ip("support"), student=wa.CUST_STUDENT, spass=p["student"])
            + instructor(tr("""
**For the instructor.** `prod` holds the real per-instance secrets; `dev` and `covers` carry different
ones and are where the grader probes the repair.  The hidden `support` runs a headless-Firefox agent
signed in on `prod` (parts 3 and 6); `probe` is the grader's HTTP client.  Each `solve_partN` applies
that part's repair on `dev`/`covers` and the form's cheat answers supply the drawn attack value;
`final` applies them all.  The grader never needs the browser.  Drawn values — order code `{oc}`, door
`{door}`, report `{rpt}`, settings `{cfg}`, gift `{gift}`, stock `{stk}`, meta `{mk}`, photo `{pk}`,
loyalty `{loy}`; attacker address `{aip}`, {n} orders read, threshold {thr}.
""").format(oc=d.prod["order_code"], door=d.prod["door_code"], rpt=d.prod["staff_hidden"],
            cfg=d.prod["staff_cookie"], gift=d.prod["gift_code"], stk=d.prod["stock_code"],
            mk=d.prod["meta_key"], pk=d.prod["photo_key"], loy=d.prod["loyalty_number"],
            aip=d.bonus["attacker_ip"], n=d.bonus["orders_read"], thr=d.bonus["threshold"])),
        )

        # ---- part 1: broken object-level access control --------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Broken object-level access control"))
        a1 = {"order_code": d.prod["order_code"], "door_code": d.prod["door_code"]}
        q1 = self.question_form(
            section=self.section(0), title=tr("Read another customer's order, then add the owner check"),
            hash="1f0dd76ec0a40e6d",
            description=tr("""
Section @@ref:bac@@.  On **`prod`**, sign in as `{student}` and open your order.  The order page is
`order.php?id=N`.

1. **Attack.** Change the number to read **another customer's** order (ids are near yours).  Report
   the **reorder code** in its note, and the **delivery door code** its invoice shows
   (`invoice.php?ref=...`, the reference is the base64 of the id).
2. **Repair** the same site on **`dev`** (`/var/www/orders/`): `order.php`, `invoice.php` and
   `cancel.php` must each serve or act on an order **only when it belongs to the signed-in user**, and
   a cancellation must be a `POST`.  Your own order must still work.
""").format(student=wa.CUST_STUDENT)
            + hint(tr("""
**Hint 1.** Section @@ref:bac@@ explains object-level access control and why an id or an "encoded"
reference is not a control.  The order and invoice pages are under `/var/www/orders/` on `{dev}`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- read your own order's id on `prod`, then try the ids just above and below it; the other customer's
  note holds the reorder code.
- the invoice reference is `base64` of the id: `invoice.php?ref=$(printf %s <id> | base64)`.
- the fix adds an owner condition to the database query; test by reading your own order (works) and a
  foreign one (now "no such order").
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** In `/var/www/orders/order.php` and `invoice.php` on `{dev}`, select with both conditions
and bind the user:

```
$st = db()->prepare('SELECT ... FROM orders WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
```

In `cancel.php`, refuse anything but `POST` and add `AND owner = ?` to the `UPDATE`.  Reload with
`apache2ctl -k graceful`.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** The other customer's order (#{vo}) note holds **`{oc}`**; its invoice shows door code
**`{door}`**.  On `dev`, `order.php` and `invoice.php` query `WHERE id = ? AND owner = ?` binding
`current_user()`, and `cancel.php` is `POST`-only with the same owner condition (what `solve_part1`
writes).
""").format(vo=d.victim_order, oc=d.prod["order_code"], door=d.prod["door_code"]))
            + tr("""
**Answers.**

- the reorder code in the other customer's order: @@{order_code:.+}@@
- the delivery door code on its invoice: @@{door_code:.+}@@
""")
            + hint(tr("""
**Hint 1.** Both values are read by attacking `prod`: the reorder code is in the other order's note,
the door code on that order's invoice page.  They are not given here.
""")),
            cheat_answers={"final": a1, "solve_part1": a1},
        )
        own_ok = f1.flag("own_ok")
        foreign_blocked = f1.flag("foreign_blocked")
        self.add_grade_element(title=no_tr("p1_order_code"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("order_code", "")) == d.prod["order_code"]),
                               description=tr("the reorder code read from another customer's order"))
        self.add_grade_element(title=no_tr("p1_door_code"), max_grade=3, grade_part=part1,
                               grade=3 * int(_norm(q1.get("door_code", "")) == d.prod["door_code"]),
                               description=tr("the door code read from another customer's invoice"))
        self.add_grade_element(title=no_tr("p1_order_owner"), max_grade=4, grade_part=part1,
                               grade=4 * int(foreign_blocked),
                               description=tr("a foreign order is refused after the repair"))
        self.add_grade_element(title=no_tr("p1_invoice_owner"), max_grade=3, grade_part=part1,
                               grade=3 * int(f1.flag("invoice_blocked") and foreign_blocked),
                               description=tr("a foreign invoice is refused after the repair"))
        self.add_grade_element(title=no_tr("p1_cancel_owner"), max_grade=2, grade_part=part1,
                               grade=2 * int(f1.flag("cancel_blocked") and foreign_blocked),
                               description=tr("a foreign order cannot be cancelled after the repair"))
        self.add_grade_element(title=no_tr("p1_own_ok"), max_grade=3, grade_part=part1,
                               grade=3 * int(own_ok and foreign_blocked),
                               description=tr("your own order still works after the repair"))

        # ---- part 2: broken function-level access control ------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Broken function-level access control"))
        a2 = {"report_code": d.prod["staff_hidden"], "settings_code": d.prod["staff_cookie"]}
        q2 = self.question_form(
            section=self.section(0), title=tr("Reach the staff pages, then check the role on the server"),
            hash="69e50d8b39acf1de",
            description=tr("""
Section @@ref:bac@@.  On **`prod`**'s back office (`http://back.shop.test/`), sign in as the customer
`{student}`.  The staff links are hidden from you, and the settings page trusts a cookie.

1. **Attack.** Open `reports.php` directly (it is only hidden from the menu) and report its **report
   access code**.  Then set the cookie `role=staff` (`curl -b 'role=staff'`) and open `settings.php`;
   report its **maintenance code**.
2. **Repair** the same site on **`dev`** (`/var/www/backoffice/`): the staff pages must check the role
   **on the server**, from the account, not from a cookie or by hiding the link.  A real staff account
   must still reach them.
""").format(student=wa.CUST_STUDENT)
            + hint(tr("""
**Hint 1.** Section @@ref:bac@@ describes function-level access control: hiding a link and trusting a
client cookie are not controls.  The pages are under `/var/www/backoffice/` on `{dev}`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- `reports.php` has no check at all — request it directly as any signed-in user.
- `settings.php` shows its code when the request carries `role=staff`: `curl -b '{c}=...; role=staff'`
  (reuse your session cookie and add the role one).
- the fix decides staff from the **database** (`is_staff` of the account), in every staff page.
""").format(c="PHPSESSID", **hkw), level=2)
            + hint(tr("""
**Hint 3.** In `/var/www/backoffice/` on `{dev}`, read the role from the account and refuse otherwise,
e.g. a helper in `lib.php`:

```
function is_staff() {{
    $st = db()->prepare('SELECT is_staff FROM users WHERE username = ?');
    $st->execute([current_user()]);
    return (bool)$st->fetchColumn();
}}
```

and begin `reports.php` and `settings.php` with `if (!is_staff()) {{ http_response_code(403); exit; }}`.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** `reports.php` shows **`{rpt}`** to any signed-in user; `settings.php` with `role=staff`
shows **`{cfg}`**.  The fix reads `is_staff` from the account in every staff page and ignores the
cookie (what `solve_part2` writes); the staff account still reaches them.
""").format(rpt=d.prod["staff_hidden"], cfg=d.prod["staff_cookie"]))
            + tr("""
**Answers.**

- the report access code from the hidden page: @@{report_code:.+}@@
- the maintenance code behind the role cookie: @@{settings_code:.+}@@
""")
            + hint(tr("""
**Hint 1.** Both codes are read by attacking `prod`: one on `reports.php`, one on `settings.php` with
the forged cookie.  They are not given here.
""")),
            cheat_answers={"final": a2, "solve_part2": a2},
        )
        customer_blocked = f2.flag("customer_blocked")
        self.add_grade_element(title=no_tr("p2_report_code"), max_grade=2, grade_part=part2,
                               grade=2 * int(_norm(q2.get("report_code", "")) == d.prod["staff_hidden"]),
                               description=tr("the code from the unlinked staff report page"))
        self.add_grade_element(title=no_tr("p2_settings_code"), max_grade=2, grade_part=part2,
                               grade=2 * int(_norm(q2.get("settings_code", "")) == d.prod["staff_cookie"]),
                               description=tr("the code behind the role cookie"))
        self.add_grade_element(title=no_tr("p2_customer_blocked"), max_grade=4, grade_part=part2,
                               grade=4 * int(customer_blocked),
                               description=tr("the staff report is refused to a signed-in customer"))
        self.add_grade_element(title=no_tr("p2_cookie_ignored"), max_grade=4, grade_part=part2,
                               grade=4 * int(f2.flag("cookie_ignored")),
                               description=tr("a forged role cookie no longer grants the settings page"))
        self.add_grade_element(title=no_tr("p2_staff_ok"), max_grade=2, grade_part=part2,
                               grade=2 * int(f2.flag("staff_ok") and customer_blocked),
                               description=tr("a real staff account still reaches the pages"))

        # ---- part 3: cross-site request forgery ----------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Cross-site request forgery"))
        a3 = {"gift_code": d.prod["gift_code"]}
        q3 = self.question_form(
            section=self.section(0), title=tr("Make the agent transfer their gift card, then stop CSRF"),
            hash="8bc376baa171aab8",
            description=tr("""
Section @@ref:csrf@@.  On **`prod`**'s account site (`http://account.shop.test/`), `transfer.php`
moves the signed-in user's gift card to a named recipient, with no token.  A support agent is signed in
there; paste a link to the help desk at `http://{support}/` and the agent opens it.

1. **Attack.** On `attacker`, write a page that, when loaded, auto-submits a cross-site transfer of the
   victim's gift card to **`{student}`** (your account).  Submit that page's URL to the help desk, wait
   for the agent, then sign in as `{student}` on `prod`'s account site and report the **gift card
   code** you received.
2. **Repair** the same site on **`dev`** (`/var/www/account/`): a transfer must need a **CSRF token**
   tied to the session and be a **POST**; the session cookie must carry **`SameSite`**.  The normal
   transfer form must still work.
""").format(student=wa.CUST_STUDENT, support=ns.ip("support"))
            + hint(tr("""
**Hint 1.** Section @@ref:csrf@@ explains the token and the `SameSite` attribute, and why a plain
cross-site `GET`/`POST` rides your cookie.  Serve your page from `attacker` with
`python3 -m http.server 8000`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- the attack page is a form with `action="http://account.shop.test/transfer.php"` and a hidden
  `to={student}`, auto-submitted by a tiny script on load.
- submit its URL (`http://{attacker}:8000/...`) at `http://{support}/`; the agent opens it within a
  minute and the transfer runs on the agent's session.
- then read your gift card: sign in as `{student}` on `http://account.shop.test/`.
- the fix adds a hidden token to the form and checks it in `transfer.php`; set `SameSite=Strict` on the
  session cookie with `session_set_cookie_params`.
""").format(**hkw), level=2)
            + hint(tr("""
**Hint 3.** On `attacker`, the page:

```
<form id=f method=POST action="http://account.shop.test/transfer.php">
<input name=to value="{student}"></form>
<script>document.getElementById('f').submit()</script>
```

On `dev` in `/var/www/account/`: a `csrf_token()` helper storing a random token in the session, the
token in the form of `index.php`, and in `transfer.php`
`if ($_SERVER['REQUEST_METHOD']!=='POST' || !hash_equals($_SESSION['csrf']??'', $_POST['csrf']??''))`
refuse with 403.  In `begin_session()`, `session_set_cookie_params(['samesite'=>'Strict','path'=>'/'])`
before `session_start()`.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** The agent's gift card is **`{gift}`**; the auto-submitting page transfers it to
`{student}`, who then reads it.  On `dev`, `transfer.php` requires a POST with this session's CSRF
token, and `begin_session()` marks the cookie `SameSite=Strict` (what `solve_part3` writes); the
tokened form still works.
""").format(gift=d.prod["gift_code"], student=wa.CUST_STUDENT))
            + tr("""
**Answers.**

- the gift card code the agent transferred to you: @@{gift_code:.+}@@
""")
            + hint(tr("""
**Hint 1.** The gift card code is read on your own account on `prod` **after** the agent's browser
performs the transfer; it is not given here.
""")),
            cheat_answers={"final": a3, "solve_part3": a3},
        )
        tokenless_blocked = f3.flag("tokenless_blocked")
        self.add_grade_element(title=no_tr("p3_gift_code"), max_grade=6, grade_part=part3,
                               grade=6 * int(_norm(q3.get("gift_code", "")) == d.prod["gift_code"]),
                               description=tr("the gift card code the CSRF transferred"))
        self.add_grade_element(title=no_tr("p3_token_required"), max_grade=3, grade_part=part3,
                               grade=3 * int(tokenless_blocked),
                               description=tr("a transfer without the token is refused"))
        self.add_grade_element(title=no_tr("p3_get_refused"), max_grade=2, grade_part=part3,
                               grade=2 * int(f3.flag("get_blocked")),
                               description=tr("a transfer by GET is refused"))
        self.add_grade_element(title=no_tr("p3_cross_token"), max_grade=2, grade_part=part3,
                               grade=2 * int(f3.flag("crosstoken_blocked")),
                               description=tr("a token that is not this session's is refused"))
        self.add_grade_element(title=no_tr("p3_samesite"), max_grade=2, grade_part=part3,
                               grade=2 * int(f3.flag("samesite_set")),
                               description=tr("the session cookie carries SameSite"))
        self.add_grade_element(title=no_tr("p3_legit_ok"), max_grade=3, grade_part=part3,
                               grade=3 * int(f3.flag("legit_ok") and tokenless_blocked),
                               description=tr("the normal transfer still works"))

        # ---- part 4: server-side request forgery ---------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Server-side request forgery"))
        a4 = {"stock_code": d.prod["stock_code"], "meta_key": d.prod["meta_key"]}
        q4 = self.question_form(
            section=self.section(0), title=tr("Reach the internal service, then allow-list the fetch"),
            hash="01e735a2bfd57ee3",
            description=tr("""
Section @@ref:ssrf@@.  On **`covers`** (`http://covers.dev.test/`), the cover preview fetches a URL you
give (`fetch.php?url=...`).  An internal stock service lives at `http://{stock}/` (reachable only from
`covers`), and the partner CDN is `http://{partner}/` — which carelessly offers an open redirect at
`/r?u=...`.

1. **Attack.** Make `fetch.php` return the **restock access code** on `http://{stock}/secret`, and the
   **meta key** of the local file `{keyfile}` (use `file://`).  Report both.
2. **Repair** `covers` (`/var/www/covers/fetch.php`): fetch **only** `http://{partner}/...` — an
   allow-list, no `file://`, no loopback, **no redirects followed**.  Add an nftables **egress rule**
   so the web user of `covers` can open connections only to `{partner}`.  A real partner fetch must
   still work.
""").format(stock=ns.ip("stock"), partner=wa.PARTNER_HOST, keyfile=wa.COVERS_KEY_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:ssrf@@ explains the allow-list, redirects and the egress firewall.  The
fetch is `/var/www/covers/fetch.php` on `{covers}`; the internal service is at `http://{stock}/`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- read the stock code: `fetch.php?url=http://{stock}/secret`; the meta key:
  `fetch.php?url=file://{keyfile}`.
- the open redirect bounces inward: `fetch.php?url=http://{partner}/r?u=http://{stock}/secret` leaks
  the stock code **only** while the fetch follows redirects.
- the fix parses the URL, allows the scheme `http`/`https` and the host `{partner}` alone, and sets
  `follow_location => 0`.  The egress rule drops output from the web user except to `{partner}`.
""").format(keyfile=wa.COVERS_KEY_FILE, **hkw), level=2)
            + hint(tr("""
**Hint 3.** In `/var/www/covers/fetch.php` on `{covers}`:

```
$p = parse_url($url);
if (!$p || !in_array($p['scheme']??'', ['http','https'], true) || ($p['host']??'') !== '{partner}') {{
    http_response_code(403); echo "refused\\n"; exit;
}}
$ctx = stream_context_create(['http'=>['follow_location'=>0,'max_redirects'=>0,'timeout'=>4]]);
```

Egress (`nft -f`): a table whose output chain accepts `meta skuid "www-data" ip daddr {pip}`, the
loopback and DNS, and drops the rest from `www-data`.
""").format(pip=ns.ip("partner"), **hkw), level=3)
            + instructor(tr("""
**Solution.** `fetch.php?url=http://{stock}/secret` returns **`{stk}`**; `url=file://{keyfile}`
returns **`{mk}`**.  The fix allow-lists `{partner}` only, refuses `file://` and the loopback, follows
no redirect, and an nftables egress rule lets the web user reach `{partner}` alone (what `solve_part4`
writes); the partner fetch still works.
""").format(stock=ns.ip("stock"), keyfile=wa.COVERS_KEY_FILE, stk=d.prod["stock_code"],
            mk=d.prod["meta_key"], partner=wa.PARTNER_HOST))
            + tr("""
**Answers.**

- the restock access code on the internal service: @@{stock_code:.+}@@
- the meta key of the local file read with file://: @@{meta_key:.+}@@
""")
            + hint(tr("""
**Hint 1.** Both values come from attacking `covers`: the stock code through the internal service, the
meta key through `file://`.  They are not given here.
""")),
            cheat_answers={"final": a4, "solve_part4": a4},
        )
        file_blocked = f4.flag("file_blocked")
        self.add_grade_element(title=no_tr("p4_stock_code"), max_grade=3, grade_part=part4,
                               grade=3 * int(_norm(q4.get("stock_code", "")) == d.prod["stock_code"]),
                               description=tr("the internal stock code read by SSRF"))
        self.add_grade_element(title=no_tr("p4_meta_key"), max_grade=3, grade_part=part4,
                               grade=3 * int(_norm(q4.get("meta_key", "")) == d.prod["meta_key"]),
                               description=tr("the local key read with file://"))
        self.add_grade_element(title=no_tr("p4_file_blocked"), max_grade=2, grade_part=part4,
                               grade=2 * int(file_blocked),
                               description=tr("file:// is refused after the repair"))
        self.add_grade_element(title=no_tr("p4_internal_blocked"), max_grade=3, grade_part=part4,
                               grade=3 * int(f4.flag("stock_app_blocked") and f4.flag("loopback_blocked")),
                               description=tr("the internal service and the loopback are refused"))
        self.add_grade_element(title=no_tr("p4_redirect"), max_grade=3, grade_part=part4,
                               grade=3 * int(f4.flag("redirect_not_followed")),
                               description=tr("a redirect to the internal service is not followed"))
        self.add_grade_element(title=no_tr("p4_egress"), max_grade=2, grade_part=part4,
                               grade=2 * int(egress_ok),
                               description=tr("the egress rule lets the web user reach the partner only"))
        self.add_grade_element(title=no_tr("p4_partner_ok"), max_grade=2, grade_part=part4,
                               grade=2 * int(f4.flag("partner_ok") and file_blocked),
                               description=tr("a real partner fetch still works"))

        # ---- part 5: unrestricted file upload ------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Unrestricted file upload"))
        a5 = {"photo_key": d.prod["photo_key"]}
        q5 = self.question_form(
            section=self.section(0), title=tr("Run an uploaded script, then make uploads safe"),
            hash="3d0575d142a98d44",
            description=tr("""
Section @@ref:upload@@.  On **`prod`**'s photo site (`http://photos.shop.test/`), sign in as
`{student}` and upload a photo.  The upload keeps your name and runs under the document root.

1. **Attack.** Upload a small PHP script that prints the key file `{keyfile}`, then request it under
   `uploads/`.  Report the **photo key** it prints.
2. **Repair** the same site on **`dev`** (`/var/www/photos/`): refuse non-images (read the real type
   from the content), let the **server** choose a safe name, and make the `uploads/` directory **run
   nothing**.  A real PNG and a real JPEG must still be shown.
""").format(student=wa.CUST_STUDENT, keyfile=wa.secret_file("photos"))
            + hint(tr("""
**Hint 1.** Section @@ref:upload@@ explains why a kept name under the document root is dangerous and
how to store uploads safely.  The upload code is `/var/www/photos/index.php` on `{dev}`; the Apache
site is `photos.conf`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- the attack: a file `shell.php` with `<?php readfile('{keyfile}');` uploaded, then requested at
  `http://photos.shop.test/uploads/shell.php`.
- the fix reads the type with `getimagesize()` and refuses anything but an image; it names the file
  itself with the extension of the detected type.
- to run nothing in `uploads/`, add a `<Directory .../uploads> SetHandler none` block (and
  `php_admin_flag engine off`) to the site, and reload Apache.
""").format(keyfile=wa.secret_file("photos"), **hkw), level=2)
            + hint(tr("""
**Hint 3.** In `/var/www/photos/index.php` on `{dev}`:

```
$info = @getimagesize($_FILES['photo']['tmp_name']);
$ext = ['image/png'=>'png','image/jpeg'=>'jpg','image/gif'=>'gif'][$info['mime']??''] ?? null;
if ($ext) {{ $name = bin2hex(random_bytes(8)).'.'.$ext; move_uploaded_file(..., $dir.'/'.$name); }}
else {{ $msg = 'Not an image.'; }}
```

In `/etc/apache2/sites-available/photos.conf`, inside the vhost:

```
<Directory /var/www/photos/uploads>
    php_admin_flag engine off
    SetHandler none
</Directory>
```
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** The uploaded `shell.php` prints **`{pk}`**.  On `dev`, `index.php` accepts only files
`getimagesize()` recognises and names them itself, and `photos.conf` turns execution off in
`uploads/` (what `solve_part5` writes); real images are still shown.
""").format(pk=d.prod["photo_key"]))
            + tr("""
**Answers.**

- the photo key an uploaded script reads: @@{photo_key:.+}@@
""")
            + hint(tr("""
**Hint 1.** The photo key is printed by the script you upload to `prod`; it is not given here.
""")),
            cheat_answers={"final": a5, "solve_part5": a5},
        )
        php_refused = f5.flag("php_refused")
        self.add_grade_element(title=no_tr("p5_photo_key"), max_grade=5, grade_part=part5,
                               grade=5 * int(_norm(q5.get("photo_key", "")) == d.prod["photo_key"]),
                               description=tr("the key an uploaded script read"))
        self.add_grade_element(title=no_tr("p5_php_refused"), max_grade=3, grade_part=part5,
                               grade=3 * int(php_refused),
                               description=tr("an uploaded PHP script no longer runs"))
        self.add_grade_element(title=no_tr("p5_content_type"), max_grade=3, grade_part=part5,
                               grade=3 * int(f5.flag("content_checked")),
                               description=tr("the real type is read from the content"))
        self.add_grade_element(title=no_tr("p5_dir_noexec"), max_grade=3, grade_part=part5,
                               grade=3 * int(dir_no_exec),
                               description=tr("the uploads directory runs nothing"))
        self.add_grade_element(title=no_tr("p5_png_ok"), max_grade=2, grade_part=part5,
                               grade=2 * int(f5.flag("png_ok") and f5.flag("jpeg_ok") and php_refused),
                               description=tr("a real PNG and JPEG are still shown"))

        # ---- part 6: session fixation --------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Session fixation"))
        a6 = {"loyalty_number": d.prod["loyalty_number"]}
        q6 = self.question_form(
            section=self.section(0), title=tr("Fix the agent's session, then stop fixation"),
            hash="b1a13b86a9de20cc",
            description=tr("""
Section @@ref:sessions@@.  On **`prod`**'s members site (`http://members.shop.test/`), `welcome.php`
takes the session id from `?sid=...`.  The support agent signs in there through the help desk.

1. **Attack.** Choose a session id `S`, and submit to the help desk at `http://{support}/` the link
   `http://members.shop.test/welcome.php?sid=S`.  The agent adopts `S` and signs in on it.  Then read
   the agent's card with your chosen id: `curl -b '{c}=S' http://members.shop.test/me.php`.  Report the
   **loyalty number**.
2. **Repair** the same site on **`dev`** (`/var/www/members/`): never take the id from the URL,
   **regenerate** it at login, and **destroy** the session on the server at logout.  A normal sign-in
   must still work.
""").format(support=ns.ip("support"), c="PHPSESSID")
            + hint(tr("""
**Hint 1.** Section @@ref:sessions@@ explains fixation and the three defences.  The members pages are
under `/var/www/members/` on `{dev}`.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- pick any id, e.g. `S=sremember123`; the link is `welcome.php?sid=S`; submit it at
  `http://{support}/` and wait for the agent.
- then `curl -b '{c}=sremember123' http://members.shop.test/me.php` prints the agent's card.
- the fix removes the `session_id($_GET['sid'])` lines, calls `session_regenerate_id(true)` at login
  and `session_destroy()` at logout.
""").format(c="PHPSESSID", **hkw), level=2)
            + hint(tr("""
**Hint 3.** In `/var/www/members/` on `{dev}`: delete every
`if (isset($_GET['sid'])) session_id($_GET['sid']);`; in `login.php` add `session_regenerate_id(true);`
right before setting `$_SESSION['user']`; in `logout.php` add `$_SESSION = []; session_destroy();`.
Reload Apache.
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** With the fixed id `S`, the agent signs in on `S`, and `me.php` with cookie `S` shows the
agent's loyalty number **`{loy}`**.  On `dev`, the pages ignore `?sid`, regenerate the id at login and
destroy the session at logout (what `solve_part6` writes); a normal sign-in still works.
""").format(loy=d.prod["loyalty_number"]))
            + tr("""
**Answers.**

- the agent's loyalty number: @@{loyalty_number:.+}@@
""")
            + hint(tr("""
**Hint 1.** The loyalty number is read from the agent's fixed session on `prod`; it is not given here.
""")),
            cheat_answers={"final": a6, "solve_part6": a6},
        )
        sid_ignored = f6.flag("sid_ignored")
        login_ok = f6.flag("login_ok")
        self.add_grade_element(title=no_tr("p6_loyalty"), max_grade=5, grade_part=part6,
                               grade=5 * int(_norm(q6.get("loyalty_number", "")) == d.prod["loyalty_number"]),
                               description=tr("the loyalty number read from the fixed session"))
        self.add_grade_element(title=no_tr("p6_sid_ignored"), max_grade=3, grade_part=part6,
                               grade=3 * int(sid_ignored),
                               description=tr("a session id in the URL is ignored"))
        self.add_grade_element(title=no_tr("p6_regenerated"), max_grade=3, grade_part=part6,
                               grade=3 * int(f6.flag("id_regenerated")),
                               description=tr("the session id is renewed at login"))
        self.add_grade_element(title=no_tr("p6_logout"), max_grade=2, grade_part=part6,
                               grade=2 * int(f6.flag("logout_server")),
                               description=tr("logout destroys the session on the server"))
        self.add_grade_element(title=no_tr("p6_login_ok"), max_grade=3, grade_part=part6,
                               grade=3 * int(login_ok and (sid_ignored or f6.flag("id_regenerated"))),
                               description=tr("a normal sign-in still works after the repair"))

        # ---- bonus: spot the IDOR enumeration in a log ---------------------------------------
        bonus = self.add_grade_part(no_tr("bonus_alert"), tr("Bonus — Spot the attack in a log"))
        ab = {"attacker_ip": d.bonus["attacker_ip"], "orders_read": str(d.bonus["orders_read"])}
        bonus_pass = _bonus_passed(d, bonus_runs)
        qb = self.question_form(
            section=self.section(0), title=tr("Find the enumeration and write a detector"),
            hash="dcd375bfd42dd79c",
            description=tr("""
Section @@ref:logs@@.  An access log of part 1's attack is on `attacker` at `{log}` (Apache combined
format).

1. Read it and report the **source address** that walked the order numbers and **how many distinct
   orders** it read.
2. Write `{idor}` (any language, executable): it reads an access log on standard input and a threshold
   as its first argument, and prints — one per line — every source address that read **more than** the
   threshold distinct `GET /order.php?id=N`.  The grader runs it on other logs.
""").format(log=BONUS_LOG, idor=wa.IDOR_ALERT_PATH)
            + hint(tr("""
**Hint 1.** Section @@ref:logs@@ shows the combined log line and the idea: count the **distinct** ids
per source address.  Read `{log}` with `grep`/`awk`/`sort -u`, or write the detector straight away.
""").format(**hkw))
            + hint(tr("""
**Hint 2.**

- by hand: `grep order.php {log}`, keep the ids per address, count the distinct ones; the walker stands
  out.
- the detector reads stdin, takes the threshold as `$1`, matches `GET /order.php?id=N`, counts distinct
  ids per address, prints those above the threshold (sorted). Test it: `{idor} {thr} < {log}`.
""").format(thr=d.bonus["threshold"], **hkw), level=2)
            + hint(tr("""
**Hint 3.** A detector in awk:

```
#!/usr/bin/awk -f
# idor-alert THRESHOLD  (threshold passed as -v t=THRESHOLD, or read ARGV)
$6 ~ /"GET/ && $7 ~ /\\/order\\.php\\?id=/ {{
    ip=$1; sub(/.*id=/,"",$7); sub(/&.*/,"",$7); seen[ip","$7]=1
}}
END {{ for (k in seen) {{ split(k,a,","); n[a[1]]++ }}
      for (ip in n) if (n[ip] > t) print ip }}
```

(or the Python the solution writes).  Make it executable (`chmod +x {idor}`).
""").format(**hkw), level=3)
            + instructor(tr("""
**Solution.** In the log, **`{aip}`** read **{n}** distinct orders (the customers read one or two of
their own).  `solve_bonus_alert` writes a Python `{idor}` that counts distinct `order.php?id` per
address and prints those above the threshold.
""").format(aip=d.bonus["attacker_ip"], n=d.bonus["orders_read"], idor=wa.IDOR_ALERT_PATH))
            + tr("""
**Answers.**

- the source address that walked the order numbers: @@{attacker_ip:.+}@@
- how many distinct orders it read: @@{orders_read:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** Both values are read in the log `{log}` on `attacker`: the address with by far the most
distinct `order.php?id` values, and that count.
""").format(**hkw)),
            cheat_answers={"final": ab, "solve_bonus_alert": ab},
        )
        self.add_grade_element(title=no_tr("bonus_log_ip"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(_norm(qb.get("attacker_ip", "")) == d.bonus["attacker_ip"]),
                               description=tr("the attacker's address, read in the log"))
        self.add_grade_element(title=no_tr("bonus_log_count"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(_norm(qb.get("orders_read", "")) == str(d.bonus["orders_read"])),
                               description=tr("how many distinct orders it read"))
        self.add_grade_element(title=no_tr("bonus_detector"), max_grade=4, grade_part=bonus, bonus=True,
                               grade=4 * int(bonus_pass),
                               description=tr("idor-alert flags the enumerators on hidden logs"))


# ---------------------------------------------------------------------------
# the bonus detector's hidden cases (program_check)
# ---------------------------------------------------------------------------

def _bonus_cases_data(d):
    """Three hidden (log, threshold) inputs with their reference answers, drawn from the instance."""
    import random
    rng = random.Random(f"{d.bonus['attacker_ip']}:{d.student_order}:idor")
    cases = []
    for i in range(3):
        aip = f"203.0.113.{rng.randrange(20, 230)}"
        normals = [f"198.51.100.{rng.randrange(10, 200)}" for _ in range(rng.randrange(2, 4))]
        n_read = rng.randrange(7, 14)
        thr = rng.choice([4, 5])
        base = rng.randrange(5000, 9000)
        ids = [base + k for k in range(n_read)]
        log = wa.sample_access_log(aip, normals, ids)
        cases.append((f"case{i}", log, thr))
    return cases


def _bonus_files(d):
    files = {}
    for key, log, _thr in _bonus_cases_data(d):
        files[f"{key}.log"] = log
    return files


def _bonus_cases(d):
    cases = []
    for key, log, thr in _bonus_cases_data(d):
        cases.append(pc.ProgramCase(key=key, command=f"{wa.IDOR_ALERT_PATH} {thr}", expected="",
                                    ordered=False, status=None, stdin=f"{key}.log"))
    return cases


def _bonus_expected(d):
    out = {}
    for key, log, thr in _bonus_cases_data(d):
        out[key] = "\n".join(wa.idor_alert_reference(log, thr))
    return out


def _bonus_passed(d, runs):
    expected = _bonus_expected(d)
    cases = {c.key: c for c in _bonus_cases(d)}
    if not runs:
        return False
    for key, want in expected.items():
        run = runs.get(key)
        if run is None or not pc.same_output(run.out, want, ordered=False):
            return False
    return True


_TRANSLATIONS = {'fr': {
    "Web application security 2: access control and sessions": "Sécurité des applications web 2 : contrôle d'accès et sessions",
    "Part 1: solution (owner checks on dev, the form)": "Partie 1 : solution (contrôles du propriétaire sur dev, le formulaire)",
    "Part 2: solution (server-side role on dev, the form)": "Partie 2 : solution (rôle côté serveur sur dev, le formulaire)",
    "Part 3: solution (CSRF token and SameSite on dev, the form)": "Partie 3 : solution (jeton CSRF et SameSite sur dev, le formulaire)",
    "Part 4: solution (the allow-list and the egress rule on covers, the form)": "Partie 4 : solution (la liste d'autorisation et la règle de sortie sur covers, le formulaire)",
    "Part 5: solution (safe uploads on dev, the form)": "Partie 5 : solution (téléversements sûrs sur dev, le formulaire)",
    "Part 6: solution (no fixation on dev, the form)": "Partie 6 : solution (pas de fixation sur dev, le formulaire)",
    "Bonus: solution (the idor-alert detector on attacker)": "Bonus : solution (le détecteur idor-alert sur attacker)",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "**Contents**\n": """**Sommaire**
""",
    "Authentication, sessions and authorisation": "Authentification, sessions et autorisation",
    """
Three ideas are easy to confuse. **Authentication** is *who you are* (a login).  A **session** keeps
you logged in: the server stores your state and hands your browser a **session cookie** (`PHPSESSID`
in PHP) that names it.  **Authorisation** is *what you may do* — and it must be decided **on the
server**, from the session, for **every** request.  Most access-control flaws come from checking
authorisation in the wrong place, or not at all.
""": """
Trois notions se confondent facilement. L'**authentification** répond à *qui vous êtes* (une
connexion). Une **session** vous garde connecté : le serveur conserve votre état et remet à votre
navigateur un **cookie de session** (`PHPSESSID` en PHP) qui la nomme. L'**autorisation** répond à
*ce que vous avez le droit de faire* — et elle doit être décidée **sur le serveur**, à partir de la
session, pour **chaque** requête. La plupart des failles de contrôle d'accès viennent d'une
autorisation vérifiée au mauvais endroit, ou pas du tout.
""",
    "Broken access control": "Contrôle d'accès défaillant",
    """
The most common web flaw.  Two shapes:

- **object level** (IDOR): a request names an object by a number or reference (`order.php?id=42`) and
  the server returns it **without checking it belongs to you**.  Changing the number reads someone
  else's data.  An "encoded" reference (base64 of the id) is **not** a control — it is only obscure.
- **function level**: an action or a page is protected only by **hiding** it (no link in the menu),
  or by a decision the **client** controls (a `role=staff` cookie, a hidden form field).  The client
  controls all of that.

The cure is always the same: the server checks, for each request, that **this session's user** owns
the object (`WHERE id = ? AND owner = ?`) or holds the role (read from the account, not a cookie).
""": """
La faille web la plus répandue. Deux formes :

- **au niveau des objets** (IDOR) : une requête désigne un objet par un numéro ou une référence
  (`order.php?id=42`) et le serveur le renvoie **sans vérifier qu'il vous appartient**. Changer le
  numéro permet de lire les données d'autrui. Une référence « encodée » (le base64 de l'id) n'est
  **pas** un contrôle — elle n'est qu'obscure.
- **au niveau des fonctions** : une action ou une page n'est protégée que par le fait de la
  **cacher** (aucun lien dans le menu), ou par une décision que le **client** contrôle (un cookie
  `role=staff`, un champ de formulaire caché). Tout cela, c'est le client qui le contrôle.

Le remède est toujours le même : le serveur vérifie, pour chaque requête, que **l'utilisateur de
cette session** est propriétaire de l'objet (`WHERE id = ? AND owner = ?`) ou détient le rôle (lu
depuis le compte, pas depuis un cookie).
""",
    "Cross-site request forgery (CSRF)": "Falsification de requête intersites (CSRF)",
    """
A browser attaches your cookies to **every** request to a site, including one triggered by **another**
site.  So a page you visit can make your browser send a state-changing request to a site where you are
logged in — a transfer, a password change — and it goes through on your session.  Defences:

- a **CSRF token**: a secret value tied to the session, put in every form and checked on the server; a
  cross-site page cannot read it.
- **`SameSite`** on the session cookie (`Strict` or `Lax`): the browser then does not send the cookie
  on a cross-site request.  Modern browsers default to `Lax`, but set it explicitly and keep the token.
- a state change is a **POST** (or needs the token), never a plain `GET`.
""": """
Un navigateur joint vos cookies à **chaque** requête vers un site, y compris une requête déclenchée
par un **autre** site. Une page que vous visitez peut donc faire envoyer par votre navigateur une
requête qui change un état vers un site où vous êtes connecté — un virement, un changement de mot de
passe — et elle aboutit sur votre session. Défenses :

- un **jeton CSRF** : une valeur secrète liée à la session, placée dans chaque formulaire et vérifiée
  sur le serveur ; une page intersites ne peut pas le lire.
- **`SameSite`** sur le cookie de session (`Strict` ou `Lax`) : le navigateur n'envoie alors pas le
  cookie sur une requête intersites. Les navigateurs modernes prennent `Lax` par défaut, mais
  positionnez-le explicitement et gardez le jeton.
- un changement d'état est un **POST** (ou exige le jeton), jamais un simple `GET`.
""",
    "Server-side request forgery (SSRF)": "Falsification de requête côté serveur (SSRF)",
    """
When the server fetches a URL the user gives (a "preview this image" feature), an attacker points it
at something the server can reach but the attacker cannot: an **internal service**, the **loopback**,
a cloud metadata endpoint, or a local file with **`file://`**.  Following **redirects** blindly lets a
careless partner URL bounce the request inward.  Defences: an **allow-list** of the exact hosts and
schemes permitted (never a block-list), **no redirects followed**, and — in depth — an **egress
firewall** so the web user can open connections only where it should.
""": """
Quand le serveur récupère une URL donnée par l'utilisateur (une fonction « prévisualiser cette
image »), un attaquant la pointe vers quelque chose que le serveur peut atteindre mais pas lui : un
**service interne**, la **boucle locale**, un point d'accès aux métadonnées d'un cloud, ou un fichier
local avec **`file://`**. Suivre les **redirections** aveuglément permet à une URL de partenaire
négligente de renvoyer la requête vers l'intérieur. Défenses : une **liste d'autorisation** des hôtes
et schémas exactement permis (jamais une liste de blocage), **aucune redirection suivie**, et — en
profondeur — un **pare-feu de sortie** pour que l'utilisateur web ne puisse ouvrir des connexions que
là où il le doit.
""",
    "Unrestricted file upload": "Téléversement de fichier sans restriction",
    """
If an upload keeps the attacker's name and extension and lands under the document root, a `.php` file
is **executed** when requested — the attacker runs code on the server.  Trusting the `Content-Type`
the client sends is no better.  Defences: read the **real type from the content** (`getimagesize`),
let the **server choose the name** (with a safe extension), store uploads **outside the document
root** or in a directory where the web server **runs nothing** (`SetHandler none`, `engine off`), and
confine the site with its own user and `open_basedir`.
""": """
Si un téléversement garde le nom et l'extension de l'attaquant et atterrit sous la racine des
documents, un fichier `.php` est **exécuté** lorsqu'il est demandé — l'attaquant exécute du code sur
le serveur. Se fier au `Content-Type` envoyé par le client ne vaut pas mieux. Défenses : lire le
**vrai type à partir du contenu** (`getimagesize`), laisser le **serveur choisir le nom** (avec une
extension sûre), stocker les téléversements **hors de la racine des documents** ou dans un répertoire
où le serveur web **n'exécute rien** (`SetHandler none`, `engine off`), et confiner le site avec son
propre utilisateur et `open_basedir`.
""",
    "Sessions: fixation and logout": "Sessions : fixation et déconnexion",
    """
**Session fixation**: if the application takes the session id from the URL (`?sid=...`) or keeps the
same id across login, an attacker who sets a victim's id to a value **the attacker knows** becomes the
victim once the victim logs in.  Defences: never adopt an id from the URL; **regenerate the id at
login** (`session_regenerate_id(true)`); and **destroy the session on the server at logout**
(`session_destroy()`), not only clear the cookie on the client.
""": """
**Fixation de session** : si l'application prend l'identifiant de session dans l'URL (`?sid=...`) ou
garde le même identifiant à la connexion, un attaquant qui fixe l'identifiant d'une victime à une
valeur **qu'il connaît** devient la victime dès que celle-ci se connecte. Défenses : ne jamais
adopter un identifiant venu de l'URL ; **régénérer l'identifiant à la connexion**
(`session_regenerate_id(true)`) ; et **détruire la session sur le serveur à la déconnexion**
(`session_destroy()`), pas seulement effacer le cookie côté client.
""",
    "Reading an attack in a log": "Lire une attaque dans un journal",
    """
An IDOR enumeration leaves a trail: one address requesting many different object numbers in a short
time.  An Apache **combined** access-log line is
`IP - - [date] "GET /order.php?id=42 HTTP/1.1" 200 480 "-" "agent"`.  Counting the **distinct** ids
per source address separates a customer reading their own order from someone walking the numbers.
""": """
Une énumération IDOR laisse une trace : une même adresse demande en peu de temps de nombreux numéros
d'objets différents. Une ligne de journal d'accès Apache au format **combined** ressemble à
`IP - - [date] "GET /order.php?id=42 HTTP/1.1" 200 480 "-" "agent"`. Compter les identifiants
**distincts** par adresse source distingue un client qui lit sa propre commande de quelqu'un qui
parcourt les numéros.
""",
    "Fixing and checking PHP": "Corriger et vérifier le PHP",
    """
You repair the copy on `dev` (and `covers`).  Edit the files under `/var/www/<site>/` with an editor
(`mg`, `nano`), check syntax with `php -l <file>`, and reload Apache (`apache2ctl -k graceful`).  A
prepared statement binds a value apart from the query (`WHERE id = ? AND owner = ?`).  `curl -v` and
`curl -b/-c` (a cookie jar) replay a request the way the grader does.
""": """
Vous réparez la copie sur `dev` (et `covers`). Éditez les fichiers sous `/var/www/<site>/` avec un
éditeur (`mg`, `nano`), vérifiez la syntaxe avec `php -l <file>`, et rechargez Apache
(`apache2ctl -k graceful`). Une requête préparée lie une valeur à part de la requête
(`WHERE id = ? AND owner = ?`). `curl -v` et `curl -b/-c` (un fichier de cookies) rejouent une requête
de la même façon que le correcteur.
""",
    "How the lab works": "Comment fonctionne le TP",
    """
Read the **Information** tab first: it is the course.  The machines of **your** instance:

| machine | address | role |
|---------|---------|------|
| `attacker` | {attacker} | your station (`curl`, `python3`, `firefox-esr`); write your attack pages and the bonus detector here |
| `prod` | {prod} | the live shop (no shell), with the real secrets — your target |
| `dev` | {dev} | your copy of five sites, where you **repair** (parts 1, 2, 3, 5, 6) |
| `covers` | {covers} | part 4's site (attack and repair) |
| `support` | {support} | the help desk: paste a link and the signed-in agent opens it (parts 3 and 6) |

Your shop account is **`{student}`**, password `{spass}`.  Each site answers on its own name, e.g.
`http://orders.shop.test/` on `prod` and `http://orders.dev.test/` on `dev`; the names resolve on
every machine.  Reach a site by name with `curl` (or your browser on `attacker`).  Parts 1 to 6 each
grade a **typed value you find by attacking `prod`** and a **repair you do on `dev`/`covers`**, which a
hidden client checks by replaying the attack and confirming normal use still works.

The repair never closes the attack (you attack `prod`, you repair `dev`/`covers`), so the order does
not matter; the parts are independent.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours. Les machines de **votre** instance :

| machine | adresse | rôle |
|---------|---------|------|
| `attacker` | {attacker} | votre station (`curl`, `python3`, `firefox-esr`) ; écrivez-y vos pages d'attaque et le détecteur du bonus |
| `prod` | {prod} | la boutique en production (sans shell), avec les vrais secrets — votre cible |
| `dev` | {dev} | votre copie de cinq sites, où vous **réparez** (parties 1, 2, 3, 5, 6) |
| `covers` | {covers} | le site de la partie 4 (attaque et réparation) |
| `support` | {support} | le service d'assistance : collez un lien et l'agent connecté l'ouvre (parties 3 et 6) |

Votre compte client est **`{student}`**, mot de passe `{spass}`. Chaque site répond sur son propre
nom, p. ex. `http://orders.shop.test/` sur `prod` et `http://orders.dev.test/` sur `dev` ; les noms
se résolvent sur toutes les machines. Atteignez un site par son nom avec `curl` (ou votre navigateur
sur `attacker`). Les parties 1 à 6 évaluent chacune une **valeur à saisir que vous trouvez en
attaquant `prod`** et une **réparation que vous faites sur `dev`/`covers`**, qu'un client caché
vérifie en rejouant l'attaque et en confirmant que l'usage normal fonctionne toujours.

La réparation ne ferme jamais l'attaque (vous attaquez `prod`, vous réparez `dev`/`covers`), donc
l'ordre n'importe pas ; les parties sont indépendantes.
""",
    """
**For the instructor.** `prod` holds the real per-instance secrets; `dev` and `covers` carry different
ones and are where the grader probes the repair.  The hidden `support` runs a headless-Firefox agent
signed in on `prod` (parts 3 and 6); `probe` is the grader's HTTP client.  Each `solve_partN` applies
that part's repair on `dev`/`covers` and the form's cheat answers supply the drawn attack value;
`final` applies them all.  The grader never needs the browser.  Drawn values — order code `{oc}`, door
`{door}`, report `{rpt}`, settings `{cfg}`, gift `{gift}`, stock `{stk}`, meta `{mk}`, photo `{pk}`,
loyalty `{loy}`; attacker address `{aip}`, {n} orders read, threshold {thr}.
""": """
**Pour l'enseignant.** `prod` détient les vrais secrets propres à l'instance ; `dev` et `covers` en
portent d'autres et c'est là que le correcteur sonde la réparation. Le `support` caché fait tourner
un agent Firefox sans affichage connecté sur `prod` (parties 3 et 6) ; `probe` est le client HTTP du
correcteur. Chaque `solve_partN` applique la réparation de cette partie sur `dev`/`covers` et les
réponses de triche du formulaire fournissent la valeur d'attaque tirée ; `final` les applique
toutes. Le correcteur n'a jamais besoin du navigateur. Valeurs tirées — code de commande `{oc}`,
porte `{door}`, rapport `{rpt}`, réglages `{cfg}`, carte cadeau `{gift}`, stock `{stk}`, méta `{mk}`,
photo `{pk}`, fidélité `{loy}` ; adresse de l'attaquant `{aip}`, {n} commandes lues, seuil {thr}.
""",
    "Part 1 — Broken object-level access control": "Partie 1 — Contrôle d'accès défaillant au niveau des objets",
    "Read another customer's order, then add the owner check": "Lire la commande d'un autre client, puis ajouter le contrôle du propriétaire",
    """
Section @@ref:bac@@.  On **`prod`**, sign in as `{student}` and open your order.  The order page is
`order.php?id=N`.

1. **Attack.** Change the number to read **another customer's** order (ids are near yours).  Report
   the **reorder code** in its note, and the **delivery door code** its invoice shows
   (`invoice.php?ref=...`, the reference is the base64 of the id).
2. **Repair** the same site on **`dev`** (`/var/www/orders/`): `order.php`, `invoice.php` and
   `cancel.php` must each serve or act on an order **only when it belongs to the signed-in user**, and
   a cancellation must be a `POST`.  Your own order must still work.
""": """
Section @@ref:bac@@. Sur **`prod`**, connectez-vous en tant que `{student}` et ouvrez votre commande.
La page de commande est `order.php?id=N`.

1. **Attaque.** Changez le numéro pour lire la commande d'**un autre client** (les identifiants sont
   proches du vôtre). Reportez le **code de réassort** inscrit dans sa note, et le **code de la
   porte de livraison** qu'affiche sa facture (`invoice.php?ref=...`, la référence est le base64 de
   l'identifiant).
2. **Réparez** le même site sur **`dev`** (`/var/www/orders/`) : `order.php`, `invoice.php` et
   `cancel.php` ne doivent chacun servir une commande ou agir sur elle **que lorsqu'elle appartient à
   l'utilisateur connecté**, et une annulation doit être un `POST`. Votre propre commande doit
   toujours fonctionner.
""",
    """
**Hint 1.** Section @@ref:bac@@ explains object-level access control and why an id or an "encoded"
reference is not a control.  The order and invoice pages are under `/var/www/orders/` on `{dev}`.
""": """
**Indice 1.** La section @@ref:bac@@ explique le contrôle d'accès au niveau des objets et pourquoi un
identifiant ou une référence « encodée » n'est pas un contrôle. Les pages de commande et de facture
sont sous `/var/www/orders/` sur `{dev}`.
""",
    """
**Hint 2.**

- read your own order's id on `prod`, then try the ids just above and below it; the other customer's
  note holds the reorder code.
- the invoice reference is `base64` of the id: `invoice.php?ref=$(printf %s <id> | base64)`.
- the fix adds an owner condition to the database query; test by reading your own order (works) and a
  foreign one (now "no such order").
""": """
**Indice 2.**

- lisez l'identifiant de votre propre commande sur `prod`, puis essayez les identifiants juste
  au-dessus et au-dessous ; la note de l'autre client contient le code de réassort.
- la référence de la facture est le `base64` de l'identifiant : `invoice.php?ref=$(printf %s <id> | base64)`.
- le correctif ajoute une condition de propriétaire à la requête de base de données ; testez en
  lisant votre propre commande (elle marche) et une commande étrangère (désormais « No such order »).
""",
    """
**Hint 3.** In `/var/www/orders/order.php` and `invoice.php` on `{dev}`, select with both conditions
and bind the user:

```
$st = db()->prepare('SELECT ... FROM orders WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
```

In `cancel.php`, refuse anything but `POST` and add `AND owner = ?` to the `UPDATE`.  Reload with
`apache2ctl -k graceful`.
""": """
**Indice 3.** Dans `/var/www/orders/order.php` et `invoice.php` sur `{dev}`, sélectionnez avec les
deux conditions et liez l'utilisateur :

```
$st = db()->prepare('SELECT ... FROM orders WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
```

Dans `cancel.php`, refusez tout sauf `POST` et ajoutez `AND owner = ?` à l'`UPDATE`. Rechargez avec
`apache2ctl -k graceful`.
""",
    """
**Solution.** The other customer's order (#{vo}) note holds **`{oc}`**; its invoice shows door code
**`{door}`**.  On `dev`, `order.php` and `invoice.php` query `WHERE id = ? AND owner = ?` binding
`current_user()`, and `cancel.php` is `POST`-only with the same owner condition (what `solve_part1`
writes).
""": """
**Solution.** La note de la commande de l'autre client (n° {vo}) contient **`{oc}`** ; sa facture
affiche le code de porte **`{door}`**. Sur `dev`, `order.php` et `invoice.php` interrogent
`WHERE id = ? AND owner = ?` en liant `current_user()`, et `cancel.php` n'accepte que `POST` avec la
même condition de propriétaire (ce qu'écrit `solve_part1`).
""",
    """
**Answers.**

- the reorder code in the other customer's order: @@{order_code:.+}@@
- the delivery door code on its invoice: @@{door_code:.+}@@
""": """
**Réponses.**

- le code de réassort dans la commande de l'autre client : @@{order_code:.+}@@
- le code de la porte de livraison sur sa facture : @@{door_code:.+}@@
""",
    """
**Hint 1.** Both values are read by attacking `prod`: the reorder code is in the other order's note,
the door code on that order's invoice page.  They are not given here.
""": """
**Indice 1.** Les deux valeurs se lisent en attaquant `prod` : le code de réassort est dans la note
de l'autre commande, le code de porte sur la page de facture de cette commande. Ils ne sont pas
donnés ici.
""",
    "the reorder code read from another customer's order": "le code de réassort lu dans la commande d'un autre client",
    "the door code read from another customer's invoice": "le code de porte lu sur la facture d'un autre client",
    "a foreign order is refused after the repair": "une commande étrangère est refusée après la réparation",
    "a foreign invoice is refused after the repair": "une facture étrangère est refusée après la réparation",
    "a foreign order cannot be cancelled after the repair": "une commande étrangère ne peut pas être annulée après la réparation",
    "your own order still works after the repair": "votre propre commande fonctionne toujours après la réparation",
    "Part 2 — Broken function-level access control": "Partie 2 — Contrôle d'accès défaillant au niveau des fonctions",
    "Reach the staff pages, then check the role on the server": "Atteindre les pages du personnel, puis vérifier le rôle sur le serveur",
    """
Section @@ref:bac@@.  On **`prod`**'s back office (`http://back.shop.test/`), sign in as the customer
`{student}`.  The staff links are hidden from you, and the settings page trusts a cookie.

1. **Attack.** Open `reports.php` directly (it is only hidden from the menu) and report its **report
   access code**.  Then set the cookie `role=staff` (`curl -b 'role=staff'`) and open `settings.php`;
   report its **maintenance code**.
2. **Repair** the same site on **`dev`** (`/var/www/backoffice/`): the staff pages must check the role
   **on the server**, from the account, not from a cookie or by hiding the link.  A real staff account
   must still reach them.
""": """
Section @@ref:bac@@. Dans l'arrière-boutique de **`prod`** (`http://back.shop.test/`),
connectez-vous en tant que client `{student}`. Les liens du personnel vous sont cachés, et la page de
réglages fait confiance à un cookie.

1. **Attaque.** Ouvrez directement `reports.php` (elle est seulement cachée du menu) et reportez son
   **code d'accès aux rapports**. Puis posez le cookie `role=staff` (`curl -b 'role=staff'`) et
   ouvrez `settings.php` ; reportez son **code de maintenance**.
2. **Réparez** le même site sur **`dev`** (`/var/www/backoffice/`) : les pages du personnel doivent
   vérifier le rôle **sur le serveur**, à partir du compte, pas à partir d'un cookie ni en cachant le
   lien. Un vrai compte du personnel doit toujours pouvoir y accéder.
""",
    """
**Hint 1.** Section @@ref:bac@@ describes function-level access control: hiding a link and trusting a
client cookie are not controls.  The pages are under `/var/www/backoffice/` on `{dev}`.
""": """
**Indice 1.** La section @@ref:bac@@ décrit le contrôle d'accès au niveau des fonctions : cacher un
lien et faire confiance à un cookie du client ne sont pas des contrôles. Les pages sont sous
`/var/www/backoffice/` sur `{dev}`.
""",
    """
**Hint 2.**

- `reports.php` has no check at all — request it directly as any signed-in user.
- `settings.php` shows its code when the request carries `role=staff`: `curl -b '{c}=...; role=staff'`
  (reuse your session cookie and add the role one).
- the fix decides staff from the **database** (`is_staff` of the account), in every staff page.
""": """
**Indice 2.**

- `reports.php` n'a aucun contrôle — demandez-la directement en tant qu'utilisateur connecté
  quelconque.
- `settings.php` affiche son code quand la requête porte `role=staff` : `curl -b '{c}=...; role=staff'`
  (réutilisez votre cookie de session et ajoutez celui du rôle).
- le correctif décide du rôle de personnel à partir de la **base de données** (`is_staff` du compte),
  dans chaque page du personnel.
""",
    """
**Hint 3.** In `/var/www/backoffice/` on `{dev}`, read the role from the account and refuse otherwise,
e.g. a helper in `lib.php`:

```
function is_staff() {{
    $st = db()->prepare('SELECT is_staff FROM users WHERE username = ?');
    $st->execute([current_user()]);
    return (bool)$st->fetchColumn();
}}
```

and begin `reports.php` and `settings.php` with `if (!is_staff()) {{ http_response_code(403); exit; }}`.
""": """
**Indice 3.** Dans `/var/www/backoffice/` sur `{dev}`, lisez le rôle depuis le compte et refusez
sinon, p. ex. une fonction utilitaire dans `lib.php` :

```
function is_staff() {{
    $st = db()->prepare('SELECT is_staff FROM users WHERE username = ?');
    $st->execute([current_user()]);
    return (bool)$st->fetchColumn();
}}
```

et commencez `reports.php` et `settings.php` par `if (!is_staff()) {{ http_response_code(403); exit; }}`.
""",
    """
**Solution.** `reports.php` shows **`{rpt}`** to any signed-in user; `settings.php` with `role=staff`
shows **`{cfg}`**.  The fix reads `is_staff` from the account in every staff page and ignores the
cookie (what `solve_part2` writes); the staff account still reaches them.
""": """
**Solution.** `reports.php` montre **`{rpt}`** à tout utilisateur connecté ; `settings.php` avec
`role=staff` montre **`{cfg}`**. Le correctif lit `is_staff` depuis le compte dans chaque page du
personnel et ignore le cookie (ce qu'écrit `solve_part2`) ; le compte du personnel y accède toujours.
""",
    """
**Answers.**

- the report access code from the hidden page: @@{report_code:.+}@@
- the maintenance code behind the role cookie: @@{settings_code:.+}@@
""": """
**Réponses.**

- le code d'accès aux rapports de la page cachée : @@{report_code:.+}@@
- le code de maintenance derrière le cookie de rôle : @@{settings_code:.+}@@
""",
    """
**Hint 1.** Both codes are read by attacking `prod`: one on `reports.php`, one on `settings.php` with
the forged cookie.  They are not given here.
""": """
**Indice 1.** Les deux codes se lisent en attaquant `prod` : l'un sur `reports.php`, l'autre sur
`settings.php` avec le cookie falsifié. Ils ne sont pas donnés ici.
""",
    "the code from the unlinked staff report page": "le code de la page de rapports du personnel cachée du menu",
    "the code behind the role cookie": "le code derrière le cookie de rôle",
    "the staff report is refused to a signed-in customer": "le rapport du personnel est refusé à un client connecté",
    "a forged role cookie no longer grants the settings page": "un cookie de rôle falsifié ne donne plus accès à la page de réglages",
    "a real staff account still reaches the pages": "un vrai compte du personnel atteint toujours les pages",
    "Part 3 — Cross-site request forgery": "Partie 3 — Falsification de requête intersites",
    "Make the agent transfer their gift card, then stop CSRF": "Faire que l'agent transfère sa carte cadeau, puis arrêter le CSRF",
    """
Section @@ref:csrf@@.  On **`prod`**'s account site (`http://account.shop.test/`), `transfer.php`
moves the signed-in user's gift card to a named recipient, with no token.  A support agent is signed in
there; paste a link to the help desk at `http://{support}/` and the agent opens it.

1. **Attack.** On `attacker`, write a page that, when loaded, auto-submits a cross-site transfer of the
   victim's gift card to **`{student}`** (your account).  Submit that page's URL to the help desk, wait
   for the agent, then sign in as `{student}` on `prod`'s account site and report the **gift card
   code** you received.
2. **Repair** the same site on **`dev`** (`/var/www/account/`): a transfer must need a **CSRF token**
   tied to the session and be a **POST**; the session cookie must carry **`SameSite`**.  The normal
   transfer form must still work.
""": """
Section @@ref:csrf@@. Sur le site de compte de **`prod`** (`http://account.shop.test/`),
`transfer.php` déplace la carte cadeau de l'utilisateur connecté vers un destinataire nommé, sans
jeton. Un agent d'assistance y est connecté ; collez un lien au service d'assistance sur
`http://{support}/` et l'agent l'ouvre.

1. **Attaque.** Sur `attacker`, écrivez une page qui, une fois chargée, soumet automatiquement un
   transfert intersites de la carte cadeau de la victime vers **`{student}`** (votre compte).
   Soumettez l'URL de cette page au service d'assistance, attendez l'agent, puis connectez-vous en
   tant que `{student}` sur le site de compte de `prod` et reportez le **code de carte cadeau** que
   vous avez reçu.
2. **Réparez** le même site sur **`dev`** (`/var/www/account/`) : un transfert doit exiger un **jeton
   CSRF** lié à la session et être un **POST** ; le cookie de session doit porter **`SameSite`**. Le
   formulaire de transfert normal doit toujours fonctionner.
""",
    """
**Hint 1.** Section @@ref:csrf@@ explains the token and the `SameSite` attribute, and why a plain
cross-site `GET`/`POST` rides your cookie.  Serve your page from `attacker` with
`python3 -m http.server 8000`.
""": """
**Indice 1.** La section @@ref:csrf@@ explique le jeton et l'attribut `SameSite`, et pourquoi un
simple `GET`/`POST` intersites profite de votre cookie. Servez votre page depuis `attacker` avec
`python3 -m http.server 8000`.
""",
    """
**Hint 2.**

- the attack page is a form with `action="http://account.shop.test/transfer.php"` and a hidden
  `to={student}`, auto-submitted by a tiny script on load.
- submit its URL (`http://{attacker}:8000/...`) at `http://{support}/`; the agent opens it within a
  minute and the transfer runs on the agent's session.
- then read your gift card: sign in as `{student}` on `http://account.shop.test/`.
- the fix adds a hidden token to the form and checks it in `transfer.php`; set `SameSite=Strict` on the
  session cookie with `session_set_cookie_params`.
""": """
**Indice 2.**

- la page d'attaque est un formulaire avec `action="http://account.shop.test/transfer.php"` et un
  champ caché `to={student}`, soumis automatiquement par un petit script au chargement.
- soumettez son URL (`http://{attacker}:8000/...`) sur `http://{support}/` ; l'agent l'ouvre en moins
  d'une minute et le transfert s'exécute sur la session de l'agent.
- lisez ensuite votre carte cadeau : connectez-vous en tant que `{student}` sur
  `http://account.shop.test/`.
- le correctif ajoute un jeton caché au formulaire et le vérifie dans `transfer.php` ; posez
  `SameSite=Strict` sur le cookie de session avec `session_set_cookie_params`.
""",
    """
**Hint 3.** On `attacker`, the page:

```
<form id=f method=POST action="http://account.shop.test/transfer.php">
<input name=to value="{student}"></form>
<script>document.getElementById('f').submit()</script>
```

On `dev` in `/var/www/account/`: a `csrf_token()` helper storing a random token in the session, the
token in the form of `index.php`, and in `transfer.php`
`if ($_SERVER['REQUEST_METHOD']!=='POST' || !hash_equals($_SESSION['csrf']??'', $_POST['csrf']??''))`
refuse with 403.  In `begin_session()`, `session_set_cookie_params(['samesite'=>'Strict','path'=>'/'])`
before `session_start()`.
""": """
**Indice 3.** Sur `attacker`, la page :

```
<form id=f method=POST action="http://account.shop.test/transfer.php">
<input name=to value="{student}"></form>
<script>document.getElementById('f').submit()</script>
```

Sur `dev` dans `/var/www/account/` : une fonction utilitaire `csrf_token()` qui stocke un jeton
aléatoire dans la session, le jeton dans le formulaire d'`index.php`, et dans `transfer.php`
`if ($_SERVER['REQUEST_METHOD']!=='POST' || !hash_equals($_SESSION['csrf']??'', $_POST['csrf']??''))`
refusez avec un 403. Dans `begin_session()`, `session_set_cookie_params(['samesite'=>'Strict','path'=>'/'])`
avant `session_start()`.
""",
    """
**Solution.** The agent's gift card is **`{gift}`**; the auto-submitting page transfers it to
`{student}`, who then reads it.  On `dev`, `transfer.php` requires a POST with this session's CSRF
token, and `begin_session()` marks the cookie `SameSite=Strict` (what `solve_part3` writes); the
tokened form still works.
""": """
**Solution.** La carte cadeau de l'agent est **`{gift}`** ; la page à soumission automatique la
transfère à `{student}`, qui la lit ensuite. Sur `dev`, `transfer.php` exige un POST avec le jeton
CSRF de cette session, et `begin_session()` marque le cookie `SameSite=Strict` (ce qu'écrit
`solve_part3`) ; le formulaire muni du jeton fonctionne toujours.
""",
    """
**Answers.**

- the gift card code the agent transferred to you: @@{gift_code:.+}@@
""": """
**Réponses.**

- le code de carte cadeau que l'agent vous a transféré : @@{gift_code:.+}@@
""",
    """
**Hint 1.** The gift card code is read on your own account on `prod` **after** the agent's browser
performs the transfer; it is not given here.
""": """
**Indice 1.** Le code de carte cadeau se lit sur votre propre compte sur `prod` **après** que le
navigateur de l'agent a effectué le transfert ; il n'est pas donné ici.
""",
    "the gift card code the CSRF transferred": "le code de carte cadeau que le CSRF a transféré",
    "a transfer without the token is refused": "un transfert sans le jeton est refusé",
    "a transfer by GET is refused": "un transfert par GET est refusé",
    "a token that is not this session's is refused": "un jeton qui n'est pas celui de cette session est refusé",
    "the session cookie carries SameSite": "le cookie de session porte SameSite",
    "the normal transfer still works": "le transfert normal fonctionne toujours",
    "Part 4 — Server-side request forgery": "Partie 4 — Falsification de requête côté serveur",
    "Reach the internal service, then allow-list the fetch": "Atteindre le service interne, puis restreindre la récupération par liste d'autorisation",
    """
Section @@ref:ssrf@@.  On **`covers`** (`http://covers.dev.test/`), the cover preview fetches a URL you
give (`fetch.php?url=...`).  An internal stock service lives at `http://{stock}/` (reachable only from
`covers`), and the partner CDN is `http://{partner}/` — which carelessly offers an open redirect at
`/r?u=...`.

1. **Attack.** Make `fetch.php` return the **restock access code** on `http://{stock}/secret`, and the
   **meta key** of the local file `{keyfile}` (use `file://`).  Report both.
2. **Repair** `covers` (`/var/www/covers/fetch.php`): fetch **only** `http://{partner}/...` — an
   allow-list, no `file://`, no loopback, **no redirects followed**.  Add an nftables **egress rule**
   so the web user of `covers` can open connections only to `{partner}`.  A real partner fetch must
   still work.
""": """
Section @@ref:ssrf@@. Sur **`covers`** (`http://covers.dev.test/`), la prévisualisation de couverture
récupère une URL que vous donnez (`fetch.php?url=...`). Un service de stock interne vit sur
`http://{stock}/` (atteignable seulement depuis `covers`), et le CDN partenaire est
`http://{partner}/` — qui offre négligemment une redirection ouverte sur `/r?u=...`.

1. **Attaque.** Faites renvoyer par `fetch.php` le **code d'accès au réapprovisionnement** sur
   `http://{stock}/secret`, et la **clé méta** du fichier local `{keyfile}` (utilisez `file://`).
   Reportez les deux.
2. **Réparez** `covers` (`/var/www/covers/fetch.php`) : ne récupérez **que** `http://{partner}/...` —
   une liste d'autorisation, pas de `file://`, pas de boucle locale, **aucune redirection suivie**.
   Ajoutez une **règle de sortie** nftables pour que l'utilisateur web de `covers` ne puisse ouvrir
   des connexions que vers `{partner}`. Une vraie récupération chez le partenaire doit toujours
   fonctionner.
""",
    """
**Hint 1.** Section @@ref:ssrf@@ explains the allow-list, redirects and the egress firewall.  The
fetch is `/var/www/covers/fetch.php` on `{covers}`; the internal service is at `http://{stock}/`.
""": """
**Indice 1.** La section @@ref:ssrf@@ explique la liste d'autorisation, les redirections et le
pare-feu de sortie. La récupération est `/var/www/covers/fetch.php` sur `{covers}` ; le service
interne est sur `http://{stock}/`.
""",
    """
**Hint 2.**

- read the stock code: `fetch.php?url=http://{stock}/secret`; the meta key:
  `fetch.php?url=file://{keyfile}`.
- the open redirect bounces inward: `fetch.php?url=http://{partner}/r?u=http://{stock}/secret` leaks
  the stock code **only** while the fetch follows redirects.
- the fix parses the URL, allows the scheme `http`/`https` and the host `{partner}` alone, and sets
  `follow_location => 0`.  The egress rule drops output from the web user except to `{partner}`.
""": """
**Indice 2.**

- lisez le code de stock : `fetch.php?url=http://{stock}/secret` ; la clé méta :
  `fetch.php?url=file://{keyfile}`.
- la redirection ouverte renvoie vers l'intérieur : `fetch.php?url=http://{partner}/r?u=http://{stock}/secret`
  divulgue le code de stock **seulement** tant que la récupération suit les redirections.
- le correctif analyse l'URL, n'autorise que le schéma `http`/`https` et le seul hôte `{partner}`, et
  pose `follow_location => 0`. La règle de sortie rejette le trafic sortant de l'utilisateur web sauf
  vers `{partner}`.
""",
    """
**Hint 3.** In `/var/www/covers/fetch.php` on `{covers}`:

```
$p = parse_url($url);
if (!$p || !in_array($p['scheme']??'', ['http','https'], true) || ($p['host']??'') !== '{partner}') {{
    http_response_code(403); echo "refused\\n"; exit;
}}
$ctx = stream_context_create(['http'=>['follow_location'=>0,'max_redirects'=>0,'timeout'=>4]]);
```

Egress (`nft -f`): a table whose output chain accepts `meta skuid "www-data" ip daddr {pip}`, the
loopback and DNS, and drops the rest from `www-data`.
""": """
**Indice 3.** Dans `/var/www/covers/fetch.php` sur `{covers}` :

```
$p = parse_url($url);
if (!$p || !in_array($p['scheme']??'', ['http','https'], true) || ($p['host']??'') !== '{partner}') {{
    http_response_code(403); echo "refused\\n"; exit;
}}
$ctx = stream_context_create(['http'=>['follow_location'=>0,'max_redirects'=>0,'timeout'=>4]]);
```

Sortie (`nft -f`) : une table dont la chaîne output accepte `meta skuid "www-data" ip daddr {pip}`,
la boucle locale et le DNS, et rejette le reste venant de `www-data`.
""",
    """
**Solution.** `fetch.php?url=http://{stock}/secret` returns **`{stk}`**; `url=file://{keyfile}`
returns **`{mk}`**.  The fix allow-lists `{partner}` only, refuses `file://` and the loopback, follows
no redirect, and an nftables egress rule lets the web user reach `{partner}` alone (what `solve_part4`
writes); the partner fetch still works.
""": """
**Solution.** `fetch.php?url=http://{stock}/secret` renvoie **`{stk}`** ; `url=file://{keyfile}`
renvoie **`{mk}`**. Le correctif n'autorise que `{partner}`, refuse `file://` et la boucle locale, ne
suit aucune redirection, et une règle de sortie nftables ne laisse l'utilisateur web atteindre que
`{partner}` (ce qu'écrit `solve_part4`) ; la récupération chez le partenaire fonctionne toujours.
""",
    """
**Answers.**

- the restock access code on the internal service: @@{stock_code:.+}@@
- the meta key of the local file read with file://: @@{meta_key:.+}@@
""": """
**Réponses.**

- le code d'accès au réapprovisionnement sur le service interne : @@{stock_code:.+}@@
- la clé méta du fichier local lu avec file:// : @@{meta_key:.+}@@
""",
    """
**Hint 1.** Both values come from attacking `covers`: the stock code through the internal service, the
meta key through `file://`.  They are not given here.
""": """
**Indice 1.** Les deux valeurs viennent de l'attaque de `covers` : le code de stock via le service
interne, la clé méta via `file://`. Ils ne sont pas donnés ici.
""",
    "the internal stock code read by SSRF": "le code de stock interne lu par SSRF",
    "the local key read with file://": "la clé locale lue avec file://",
    "file:// is refused after the repair": "file:// est refusé après la réparation",
    "the internal service and the loopback are refused": "le service interne et la boucle locale sont refusés",
    "a redirect to the internal service is not followed": "une redirection vers le service interne n'est pas suivie",
    "the egress rule lets the web user reach the partner only": "la règle de sortie ne laisse l'utilisateur web atteindre que le partenaire",
    "a real partner fetch still works": "une vraie récupération chez le partenaire fonctionne toujours",
    "Part 5 — Unrestricted file upload": "Partie 5 — Téléversement de fichier sans restriction",
    "Run an uploaded script, then make uploads safe": "Exécuter un script téléversé, puis sécuriser les téléversements",
    """
Section @@ref:upload@@.  On **`prod`**'s photo site (`http://photos.shop.test/`), sign in as
`{student}` and upload a photo.  The upload keeps your name and runs under the document root.

1. **Attack.** Upload a small PHP script that prints the key file `{keyfile}`, then request it under
   `uploads/`.  Report the **photo key** it prints.
2. **Repair** the same site on **`dev`** (`/var/www/photos/`): refuse non-images (read the real type
   from the content), let the **server** choose a safe name, and make the `uploads/` directory **run
   nothing**.  A real PNG and a real JPEG must still be shown.
""": """
Section @@ref:upload@@. Sur le site de photos de **`prod`** (`http://photos.shop.test/`),
connectez-vous en tant que `{student}` et téléversez une photo. Le téléversement garde votre nom et
atterrit sous la racine des documents.

1. **Attaque.** Téléversez un petit script PHP qui affiche le fichier de clé `{keyfile}`, puis
   demandez-le sous `uploads/`. Reportez la **clé photo** qu'il affiche.
2. **Réparez** le même site sur **`dev`** (`/var/www/photos/`) : refusez les non-images (lisez le
   vrai type à partir du contenu), laissez le **serveur** choisir un nom sûr, et faites que le
   répertoire `uploads/` **n'exécute rien**. Un vrai PNG et un vrai JPEG doivent toujours s'afficher.
""",
    """
**Hint 1.** Section @@ref:upload@@ explains why a kept name under the document root is dangerous and
how to store uploads safely.  The upload code is `/var/www/photos/index.php` on `{dev}`; the Apache
site is `photos.conf`.
""": """
**Indice 1.** La section @@ref:upload@@ explique pourquoi un nom conservé sous la racine des
documents est dangereux et comment stocker les téléversements en sécurité. Le code de téléversement
est `/var/www/photos/index.php` sur `{dev}` ; le site Apache est `photos.conf`.
""",
    """
**Hint 2.**

- the attack: a file `shell.php` with `<?php readfile('{keyfile}');` uploaded, then requested at
  `http://photos.shop.test/uploads/shell.php`.
- the fix reads the type with `getimagesize()` and refuses anything but an image; it names the file
  itself with the extension of the detected type.
- to run nothing in `uploads/`, add a `<Directory .../uploads> SetHandler none` block (and
  `php_admin_flag engine off`) to the site, and reload Apache.
""": """
**Indice 2.**

- l'attaque : un fichier `shell.php` contenant `<?php readfile('{keyfile}');` téléversé, puis demandé
  à `http://photos.shop.test/uploads/shell.php`.
- le correctif lit le type avec `getimagesize()` et refuse tout ce qui n'est pas une image ; il nomme
  lui-même le fichier avec l'extension du type détecté.
- pour n'exécuter rien dans `uploads/`, ajoutez un bloc `<Directory .../uploads> SetHandler none` (et
  `php_admin_flag engine off`) au site, et rechargez Apache.
""",
    """
**Hint 3.** In `/var/www/photos/index.php` on `{dev}`:

```
$info = @getimagesize($_FILES['photo']['tmp_name']);
$ext = ['image/png'=>'png','image/jpeg'=>'jpg','image/gif'=>'gif'][$info['mime']??''] ?? null;
if ($ext) {{ $name = bin2hex(random_bytes(8)).'.'.$ext; move_uploaded_file(..., $dir.'/'.$name); }}
else {{ $msg = 'Not an image.'; }}
```

In `/etc/apache2/sites-available/photos.conf`, inside the vhost:

```
<Directory /var/www/photos/uploads>
    php_admin_flag engine off
    SetHandler none
</Directory>
```
""": """
**Indice 3.** Dans `/var/www/photos/index.php` sur `{dev}` :

```
$info = @getimagesize($_FILES['photo']['tmp_name']);
$ext = ['image/png'=>'png','image/jpeg'=>'jpg','image/gif'=>'gif'][$info['mime']??''] ?? null;
if ($ext) {{ $name = bin2hex(random_bytes(8)).'.'.$ext; move_uploaded_file(..., $dir.'/'.$name); }}
else {{ $msg = 'Not an image.'; }}
```

Dans `/etc/apache2/sites-available/photos.conf`, à l'intérieur de l'hôte virtuel :

```
<Directory /var/www/photos/uploads>
    php_admin_flag engine off
    SetHandler none
</Directory>
```
""",
    """
**Solution.** The uploaded `shell.php` prints **`{pk}`**.  On `dev`, `index.php` accepts only files
`getimagesize()` recognises and names them itself, and `photos.conf` turns execution off in
`uploads/` (what `solve_part5` writes); real images are still shown.
""": """
**Solution.** Le `shell.php` téléversé affiche **`{pk}`**. Sur `dev`, `index.php` n'accepte que les
fichiers que `getimagesize()` reconnaît et les nomme lui-même, et `photos.conf` désactive l'exécution
dans `uploads/` (ce qu'écrit `solve_part5`) ; les vraies images s'affichent toujours.
""",
    """
**Answers.**

- the photo key an uploaded script reads: @@{photo_key:.+}@@
""": """
**Réponses.**

- la clé photo que lit un script téléversé : @@{photo_key:.+}@@
""",
    """
**Hint 1.** The photo key is printed by the script you upload to `prod`; it is not given here.
""": """
**Indice 1.** La clé photo est affichée par le script que vous téléversez sur `prod` ; elle n'est pas
donnée ici.
""",
    "the key an uploaded script read": "la clé qu'a lue un script téléversé",
    "an uploaded PHP script no longer runs": "un script PHP téléversé ne s'exécute plus",
    "the real type is read from the content": "le vrai type est lu à partir du contenu",
    "the uploads directory runs nothing": "le répertoire des téléversements n'exécute rien",
    "a real PNG and JPEG are still shown": "un vrai PNG et un vrai JPEG s'affichent toujours",
    "Part 6 — Session fixation": "Partie 6 — Fixation de session",
    "Fix the agent's session, then stop fixation": "Fixer la session de l'agent, puis arrêter la fixation",
    """
Section @@ref:sessions@@.  On **`prod`**'s members site (`http://members.shop.test/`), `welcome.php`
takes the session id from `?sid=...`.  The support agent signs in there through the help desk.

1. **Attack.** Choose a session id `S`, and submit to the help desk at `http://{support}/` the link
   `http://members.shop.test/welcome.php?sid=S`.  The agent adopts `S` and signs in on it.  Then read
   the agent's card with your chosen id: `curl -b '{c}=S' http://members.shop.test/me.php`.  Report the
   **loyalty number**.
2. **Repair** the same site on **`dev`** (`/var/www/members/`): never take the id from the URL,
   **regenerate** it at login, and **destroy** the session on the server at logout.  A normal sign-in
   must still work.
""": """
Section @@ref:sessions@@. Sur le site des membres de **`prod`** (`http://members.shop.test/`),
`welcome.php` prend l'identifiant de session dans `?sid=...`. L'agent d'assistance s'y connecte par
le service d'assistance.

1. **Attaque.** Choisissez un identifiant de session `S`, et soumettez au service d'assistance sur
   `http://{support}/` le lien `http://members.shop.test/welcome.php?sid=S`. L'agent adopte `S` et
   s'y connecte. Lisez ensuite la carte de l'agent avec l'identifiant que vous avez choisi :
   `curl -b '{c}=S' http://members.shop.test/me.php`. Reportez le **numéro de fidélité**.
2. **Réparez** le même site sur **`dev`** (`/var/www/members/`) : ne prenez jamais l'identifiant dans
   l'URL, **régénérez**-le à la connexion, et **détruisez** la session sur le serveur à la
   déconnexion. Une connexion normale doit toujours fonctionner.
""",
    """
**Hint 1.** Section @@ref:sessions@@ explains fixation and the three defences.  The members pages are
under `/var/www/members/` on `{dev}`.
""": """
**Indice 1.** La section @@ref:sessions@@ explique la fixation et les trois défenses. Les pages des
membres sont sous `/var/www/members/` sur `{dev}`.
""",
    """
**Hint 2.**

- pick any id, e.g. `S=sremember123`; the link is `welcome.php?sid=S`; submit it at
  `http://{support}/` and wait for the agent.
- then `curl -b '{c}=sremember123' http://members.shop.test/me.php` prints the agent's card.
- the fix removes the `session_id($_GET['sid'])` lines, calls `session_regenerate_id(true)` at login
  and `session_destroy()` at logout.
""": """
**Indice 2.**

- choisissez un identifiant quelconque, p. ex. `S=sremember123` ; le lien est `welcome.php?sid=S` ;
  soumettez-le sur `http://{support}/` et attendez l'agent.
- ensuite `curl -b '{c}=sremember123' http://members.shop.test/me.php` affiche la carte de l'agent.
- le correctif supprime les lignes `session_id($_GET['sid'])`, appelle `session_regenerate_id(true)`
  à la connexion et `session_destroy()` à la déconnexion.
""",
    """
**Hint 3.** In `/var/www/members/` on `{dev}`: delete every
`if (isset($_GET['sid'])) session_id($_GET['sid']);`; in `login.php` add `session_regenerate_id(true);`
right before setting `$_SESSION['user']`; in `logout.php` add `$_SESSION = []; session_destroy();`.
Reload Apache.
""": """
**Indice 3.** Dans `/var/www/members/` sur `{dev}` : supprimez chaque
`if (isset($_GET['sid'])) session_id($_GET['sid']);` ; dans `login.php` ajoutez
`session_regenerate_id(true);` juste avant de poser `$_SESSION['user']` ; dans `logout.php` ajoutez
`$_SESSION = []; session_destroy();`. Rechargez Apache.
""",
    """
**Solution.** With the fixed id `S`, the agent signs in on `S`, and `me.php` with cookie `S` shows the
agent's loyalty number **`{loy}`**.  On `dev`, the pages ignore `?sid`, regenerate the id at login and
destroy the session at logout (what `solve_part6` writes); a normal sign-in still works.
""": """
**Solution.** Avec l'identifiant fixé `S`, l'agent se connecte sur `S`, et `me.php` avec le cookie
`S` montre le numéro de fidélité de l'agent **`{loy}`**. Sur `dev`, les pages ignorent `?sid`,
régénèrent l'identifiant à la connexion et détruisent la session à la déconnexion (ce qu'écrit
`solve_part6`) ; une connexion normale fonctionne toujours.
""",
    """
**Answers.**

- the agent's loyalty number: @@{loyalty_number:.+}@@
""": """
**Réponses.**

- le numéro de fidélité de l'agent : @@{loyalty_number:.+}@@
""",
    """
**Hint 1.** The loyalty number is read from the agent's fixed session on `prod`; it is not given here.
""": """
**Indice 1.** Le numéro de fidélité se lit dans la session fixée de l'agent sur `prod` ; il n'est pas
donné ici.
""",
    "the loyalty number read from the fixed session": "le numéro de fidélité lu dans la session fixée",
    "a session id in the URL is ignored": "un identifiant de session dans l'URL est ignoré",
    "the session id is renewed at login": "l'identifiant de session est renouvelé à la connexion",
    "logout destroys the session on the server": "la déconnexion détruit la session sur le serveur",
    "a normal sign-in still works after the repair": "une connexion normale fonctionne toujours après la réparation",
    "Bonus — Spot the attack in a log": "Bonus — Repérer l'attaque dans un journal",
    "Find the enumeration and write a detector": "Trouver l'énumération et écrire un détecteur",
    """
Section @@ref:logs@@.  An access log of part 1's attack is on `attacker` at `{log}` (Apache combined
format).

1. Read it and report the **source address** that walked the order numbers and **how many distinct
   orders** it read.
2. Write `{idor}` (any language, executable): it reads an access log on standard input and a threshold
   as its first argument, and prints — one per line — every source address that read **more than** the
   threshold distinct `GET /order.php?id=N`.  The grader runs it on other logs.
""": """
Section @@ref:logs@@. Un journal d'accès de l'attaque de la partie 1 est sur `attacker` à `{log}`
(format combined d'Apache).

1. Lisez-le et reportez l'**adresse source** qui a parcouru les numéros de commande et **combien de
   commandes distinctes** elle a lues.
2. Écrivez `{idor}` (dans n'importe quel langage, exécutable) : il lit un journal d'accès sur
   l'entrée standard et un seuil comme premier argument, et affiche — une par ligne — chaque adresse
   source ayant lu un nombre de `GET /order.php?id=N` distincts **supérieur au** seuil. Le correcteur
   l'exécute sur d'autres journaux.
""",
    """
**Hint 1.** Section @@ref:logs@@ shows the combined log line and the idea: count the **distinct** ids
per source address.  Read `{log}` with `grep`/`awk`/`sort -u`, or write the detector straight away.
""": """
**Indice 1.** La section @@ref:logs@@ montre la ligne de journal combined et l'idée : compter les
identifiants **distincts** par adresse source. Lisez `{log}` avec `grep`/`awk`/`sort -u`, ou écrivez
directement le détecteur.
""",
    """
**Hint 2.**

- by hand: `grep order.php {log}`, keep the ids per address, count the distinct ones; the walker stands
  out.
- the detector reads stdin, takes the threshold as `$1`, matches `GET /order.php?id=N`, counts distinct
  ids per address, prints those above the threshold (sorted). Test it: `{idor} {thr} < {log}`.
""": """
**Indice 2.**

- à la main : `grep order.php {log}`, gardez les identifiants par adresse, comptez les distincts ;
  celui qui parcourt les numéros se détache.
- le détecteur lit stdin, prend le seuil comme `$1`, repère `GET /order.php?id=N`, compte les
  identifiants distincts par adresse, affiche ceux au-dessus du seuil (triés). Testez-le :
  `{idor} {thr} < {log}`.
""",
    """
**Hint 3.** A detector in awk:

```
#!/usr/bin/awk -f
# idor-alert THRESHOLD  (threshold passed as -v t=THRESHOLD, or read ARGV)
$6 ~ /"GET/ && $7 ~ /\\/order\\.php\\?id=/ {{
    ip=$1; sub(/.*id=/,"",$7); sub(/&.*/,"",$7); seen[ip","$7]=1
}}
END {{ for (k in seen) {{ split(k,a,","); n[a[1]]++ }}
      for (ip in n) if (n[ip] > t) print ip }}
```

(or the Python the solution writes).  Make it executable (`chmod +x {idor}`).
""": """
**Indice 3.** Un détecteur en awk :

```
#!/usr/bin/awk -f
# idor-alert SEUIL  (seuil passé par -v t=SEUIL, ou lu dans ARGV)
$6 ~ /"GET/ && $7 ~ /\\/order\\.php\\?id=/ {{
    ip=$1; sub(/.*id=/,"",$7); sub(/&.*/,"",$7); seen[ip","$7]=1
}}
END {{ for (k in seen) {{ split(k,a,","); n[a[1]]++ }}
      for (ip in n) if (n[ip] > t) print ip }}
```

(ou le Python qu'écrit la solution). Rendez-le exécutable (`chmod +x {idor}`).
""",
    """
**Solution.** In the log, **`{aip}`** read **{n}** distinct orders (the customers read one or two of
their own).  `solve_bonus_alert` writes a Python `{idor}` that counts distinct `order.php?id` per
address and prints those above the threshold.
""": """
**Solution.** Dans le journal, **`{aip}`** a lu **{n}** commandes distinctes (les clients en lisent
une ou deux des leurs). `solve_bonus_alert` écrit un `{idor}` en Python qui compte les `order.php?id`
distincts par adresse et affiche ceux au-dessus du seuil.
""",
    """
**Answers.**

- the source address that walked the order numbers: @@{attacker_ip:.+}@@
- how many distinct orders it read: @@{orders_read:[0-9]+}@@
""": """
**Réponses.**

- l'adresse source qui a parcouru les numéros de commande : @@{attacker_ip:.+}@@
- combien de commandes distinctes elle a lues : @@{orders_read:[0-9]+}@@
""",
    """
**Hint 1.** Both values are read in the log `{log}` on `attacker`: the address with by far the most
distinct `order.php?id` values, and that count.
""": """
**Indice 1.** Les deux valeurs se lisent dans le journal `{log}` sur `attacker` : l'adresse qui a de
loin le plus de valeurs `order.php?id` distinctes, et ce nombre.
""",
    "the attacker's address, read in the log": "l'adresse de l'attaquant, lue dans le journal",
    "how many distinct orders it read": "combien de commandes distinctes elle a lues",
    "idor-alert flags the enumerators on hidden logs": "idor-alert signale les énumérateurs sur des journaux cachés",
}}
