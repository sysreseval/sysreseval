#!/usr/bin/env python3
"""Helpers for the web access-control lab (``lab/sre/_DRAFT_misc/web-attacks2.py``).

The lab teaches the flaws a web-application firewall cannot see, because each request looks normal
and the fix is in the code: **broken access control** (reading another customer's order by its
number, a staff page guarded only by hiding it), **cross-site request forgery**, **server-side
request forgery**, an **unrestricted file upload**, and **session fixation**.  Each part is *attack
then repair*: the grader replays the attack on the repaired site and checks that normal use still
works.

Three things live here (the browser-driven victim is in :mod:`support_desk`, the grader's HTTP flows
in :mod:`web_access_probe`):

- **the application** — a small, deliberately vulnerable PHP shop (Novashop again), one *site* per
  part (its own virtual host, document root, PHP files and database tables), so a mistake in one
  part's site never changes another's;
- **the repairs** — for each part, the fixed version of the files the student edits, shared by the
  solve states, the reference solutions and the last level of the hints, so the three never drift
  apart;
- **the grader's odds and ends** — the attack URLs, a few readers, and the reference program of the
  bonus (spotting the order-number enumeration in an access log).

The application is for a closed teaching lab; it is never exposed outside.
"""
import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

# ---------------------------------------------------------------------------
# the sites (one per part) and where their files live
# ---------------------------------------------------------------------------

#: part key -> (short site name, the sub-domain under shop.test / dev.test)
SITES = {
    "orders": "orders",        # part 1: broken object-level access control (IDOR)
    "backoffice": "back",      # part 2: broken function-level access control
    "account": "account",      # part 3: cross-site request forgery
    "covers": "covers",        # part 4: server-side request forgery
    "photos": "photos",        # part 5: unrestricted file upload
    "members": "members",      # part 6: session fixation
}
PROD_DOMAIN = "shop.test"
DEV_DOMAIN = "dev.test"
PARTNER_HOST = "cdn.partner.test"       # part 4: the legitimate image CDN (the only allowed target)
WWW_ROOT = "/var/www"
APACHE_SITES = "/etc/apache2/sites-available"
FPM_POOL_DIR = "/etc/php/8.4/fpm/pool.d"
SECRET_ROOT = "/var/lib/novashop"       # per-site secret files, outside every document root
UPLOAD_SUBDIR = "uploads"               # photos: where uploaded files land, under the docroot
PHOTOS_USER = "wphotos"                 # the dedicated PHP-FPM user of the photos site (part 5)
PHOTOS_SOCK = "/run/php/php8.4-fpm-photos.sock"
ACCESS_LOG = "/var/log/apache2/{site}-access.log"

# the fixed accounts of the shop (passwords are drawn per instance)
CUST_STUDENT = "shopper"     # the account the student is given (session sheet)
CUST_VICTIM = "buyer"        # owns the order the IDOR of part 1 reads
STAFF_USER = "staff"         # the back office account (part 2); its password is never given out
AGENT_USER = "agent"         # the support agent, signed in by the help desk (parts 3 and 6)


def host(part: str, dev: bool = False) -> str:
    """The virtual-host name of a part's site (``orders.shop.test`` or ``orders.dev.test``)."""
    return f"{SITES[part]}.{DEV_DOMAIN if dev else PROD_DOMAIN}"


def docroot(part: str) -> str:
    return f"{WWW_ROOT}/{SITES[part]}"


def secret_dir(part: str) -> str:
    """A per-site private directory, outside every document root, so one site's uploaded script
    (part 5) cannot read another's secret."""
    return f"{SECRET_ROOT}/{SITES[part]}"


def secret_file(part: str) -> str:
    return f"{secret_dir(part)}/secret.key"


#: part 4: the local file the vulnerable fetch reads with file:// (the fixed fetch refuses the scheme)
COVERS_KEY_FILE = f"{SECRET_ROOT}/covers.key"


# ---------------------------------------------------------------------------
# the specification of one instance
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AppSpec:
    """Everything that differs between two instances of one *site* of the shop.  The same class
    describes the production copy (the real secrets, on ``prod``) and the development copy (other
    secrets, on ``dev``/``covers``, where the student repairs and the grader probes)."""
    student_pass: str            # the password of CUST_STUDENT, given to the student
    victim_pass: str             # the password of CUST_VICTIM (part 1)
    staff_pass: str              # the password of STAFF_USER (part 2), never given out
    agent_pass: str              # the password of AGENT_USER (parts 3, 6)
    # the per-part secrets the attack reveals
    order_code: str              # part 1: a code word in CUST_VICTIM's order
    door_code: str               # part 1: the delivery door code on the invoice
    staff_hidden: str            # part 2: a code on the unlinked staff report page
    staff_cookie: str            # part 2: a code behind a client-trusted `role` cookie
    gift_code: str               # part 3: the gift-card code the CSRF transfers
    stock_code: str              # part 4: a code on the internal stock page (SSRF)
    meta_key: str                # part 4: a key read with file://
    photo_key: str               # part 5: a key an uploaded script reads
    loyalty_number: str          # part 6: the agent's loyalty number (session fixation)
    # addresses the grader/attacker use (filled from the topology)
    stock_ip: str = ""           # part 4: the internal service, on the back network only
    partner_ip: str = ""         # part 4: the legitimate image server (with an open redirect)
    victim_order: int = 0        # part 1: the order id that holds order_code
    student_order: int = 0       # part 1: the student's own order id


def _tok(mod):
    def f(n=12):
        return mod.token_hex(n)
    return f


# ---------------------------------------------------------------------------
# the PHP of the shop (token replacement, never str.format: PHP is full of braces)
# ---------------------------------------------------------------------------

# shared by every page of a site: the database handle, the session, the current user, the layout.
_LIB_PHP = """<?php
// Novashop @@SITE@@ — shared helpers.  Teaching lab, deliberately simple.
define('SITE', '@@SITE@@');
function db() {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('mysql:host=127.0.0.1;dbname=@@DB@@;charset=utf8mb4', '@@DBUSER@@', '@@DBPASS@@',
                       [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);
    }
    return $pdo;
}
function begin_session() { session_start(); }
function current_user() { return $_SESSION['user'] ?? null; }
function require_login() {
    if (!current_user()) { header('Location: login.php'); exit; }
}
function layout($title, $body) {
    echo "<!doctype html>\\n<html lang=\\"en\\"><head><meta charset=\\"utf-8\\">";
    echo "<title>" . htmlspecialchars($title) . " - Novashop @@SITE@@</title></head><body>";
    echo "<h1>Novashop " . SITE . "</h1>\\n" . $body . "\\n</body></html>\\n";
}
function check_password($user, $pass) {
    $st = db()->prepare('SELECT password FROM users WHERE username = ?');
    $st->execute([$user]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return $row && hash_equals($row['password'], $pass);
}
"""

_LOGIN_PHP = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $u = $_POST['user'] ?? '';
    if (check_password($u, $_POST['pass'] ?? '')) {
        $_SESSION['user'] = $u;
        header('Location: index.php');
        exit;
    }
    http_response_code(401);
    $msg = '<p>Wrong credentials.</p>';
}
layout('Sign in', $msg . '<form method="post">'
    . '<input name="user" placeholder="user">'
    . '<input name="pass" type="password" placeholder="password">'
    . '<button>Sign in</button></form>');
"""

# -- part 1: orders (broken object-level access control) --------------------
# order.php reads any order by its number; invoice.php by an "encoded" reference (base64 of the id);
# cancel.php cancels any order.  None checks that the order belongs to the logged-in user.
_ORDERS_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$st = db()->prepare('SELECT id, item FROM orders WHERE owner = ?');
$st->execute([current_user()]);
$body = "<p>Your orders:</p><ul>";
foreach ($st as $r) {
    $body .= "<li><a href=\\"order.php?id=" . (int)$r['id'] . "\\">#" . (int)$r['id'] . " "
           . htmlspecialchars($r['item']) . "</a></li>";
}
$body .= "</ul>";
layout('Your orders', $body);
"""

_ORDERS_ORDER = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$id = (int)($_GET['id'] ?? 0);
// VULN: the order is read by its number alone, with no check that it belongs to the current user.
$st = db()->prepare('SELECT id, owner, item, note, ref FROM orders WHERE id = ?');
$st->execute([$id]);
$o = $st->fetch(PDO::FETCH_ASSOC);
if (!$o) { http_response_code(404); layout('Order', '<p>No such order.</p>'); exit; }
$body = "<h2>Order #" . (int)$o['id'] . "</h2>"
      . "<p>Item: " . htmlspecialchars($o['item']) . "</p>"
      . "<p>Note: " . htmlspecialchars($o['note']) . "</p>"
      . "<p><a href=\\"invoice.php?ref=" . htmlspecialchars($o['ref']) . "\\">invoice</a></p>";
layout('Order', $body);
"""

_ORDERS_INVOICE = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// VULN: the invoice is addressed by an "encoded" reference (base64 of the order id); knowing the
// scheme, any invoice is reachable, and the owner is never checked.
$ref = $_GET['ref'] ?? '';
$id = (int)base64_decode(strtr($ref, '-_', '+/'));
$st = db()->prepare('SELECT id, owner, item, door FROM orders WHERE id = ?');
$st->execute([$id]);
$o = $st->fetch(PDO::FETCH_ASSOC);
if (!$o) { http_response_code(404); layout('Invoice', '<p>No such invoice.</p>'); exit; }
$body = "<h2>Invoice for order #" . (int)$o['id'] . "</h2>"
      . "<p>Item: " . htmlspecialchars($o['item']) . "</p>"
      . "<p>Delivery door code: <code>" . htmlspecialchars($o['door']) . "</code></p>";
layout('Invoice', $body);
"""

_ORDERS_CANCEL = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// VULN: any order is cancelled by its number, with no owner check.
$id = (int)($_POST['id'] ?? $_GET['id'] ?? 0);
$st = db()->prepare('UPDATE orders SET item = CONCAT(item, " (cancelled)") WHERE id = ?');
$st->execute([$id]);
layout('Cancel', '<p>Order #' . $id . ' cancelled.</p>');
"""

# -- part 2: backoffice (broken function-level access control) --------------
_BACK_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// the menu shows the reports link only to staff, but reports.php does not check (see below).
$body = "<p>Welcome, " . htmlspecialchars(current_user()) . ".</p><ul>";
if (($_COOKIE['role'] ?? '') === 'staff') {
    $body .= "<li><a href=\\"reports.php\\">Sales reports</a></li>";
    $body .= "<li><a href=\\"settings.php\\">Shop settings</a></li>";
}
$body .= "</ul>";
layout('Back office', $body);
"""

_BACK_REPORTS = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// VULN: the page is only *hidden* from the menu; any logged-in customer who guesses the URL reads it.
$code = trim(file_get_contents('@@SECRET@@'));
layout('Sales reports', "<p>Quarterly sales report.</p><p>Report access code: <code>"
    . htmlspecialchars($code) . "</code></p>");
"""

_BACK_SETTINGS = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// VULN: "staff" is trusted from a client cookie (role=staff), which anyone can set.
if (($_COOKIE['role'] ?? '') !== 'staff') { http_response_code(403); layout('Settings', '<p>Staff only.</p>'); exit; }
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    layout('Settings', '<p>Settings saved. Maintenance code: <code>@@STAFFCOOKIE@@</code></p>');
    exit;
}
layout('Settings', '<p>Maintenance code: <code>@@STAFFCOOKIE@@</code></p>'
    . '<form method="post"><button>Save</button></form>');
"""

# -- part 3: account (cross-site request forgery) ---------------------------
_ACCOUNT_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$st = db()->prepare('SELECT gift FROM wallet WHERE owner = ?');
$st->execute([current_user()]);
$g = $st->fetchColumn();
$body = "<p>Welcome, " . htmlspecialchars(current_user()) . ".</p>"
      . "<p>Your gift card: <code>" . htmlspecialchars($g ?: '(none)') . "</code></p>"
      . "<form method=\\"post\\" action=\\"transfer.php\\">to <input name=\\"to\\">"
      . "<button>Transfer my gift card</button></form>";
layout('Your account', $body);
"""

_ACCOUNT_TRANSFER = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// VULN: a state-changing action with no CSRF token, and it accepts GET as well as POST, so a page
// loaded in the victim's browser can transfer the victim's gift card to the attacker.
$to = $_REQUEST['to'] ?? '';
if ($to === '') { layout('Transfer', '<p>No recipient.</p>'); exit; }
$me = current_user();
$st = db()->prepare('SELECT gift FROM wallet WHERE owner = ?');
$st->execute([$me]);
$gift = $st->fetchColumn();
if ($gift) {
    db()->prepare('UPDATE wallet SET gift = NULL WHERE owner = ?')->execute([$me]);
    db()->prepare('UPDATE wallet SET gift = ? WHERE owner = ?')->execute([$gift, $to]);
}
layout('Transfer', '<p>Gift card transferred to ' . htmlspecialchars($to) . '.</p>');
"""

# -- part 4: covers (server-side request forgery) ---------------------------
_COVERS_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
$body = "<p>Book-cover preview. Paste the URL of a cover image on our partner CDN.</p>"
      . "<form><input name=\\"url\\" size=\\"60\\"><button>Preview</button></form>";
if (isset($_GET['url'])) { $body .= "<hr><a href=\\"fetch.php?url=" . urlencode($_GET['url']) . "\\">fetch</a>"; }
layout('Cover preview', $body);
"""

_COVERS_FETCH = """<?php
require_once __DIR__ . '/lib.php';
// VULN: the server fetches any URL the user gives — including file://, the loopback, and the
// internal network — and returns the body.  No allow-list, and redirects are followed.
$url = $_GET['url'] ?? '';
header('Content-Type: text/plain; charset=utf-8');
$ctx = stream_context_create(['http' => ['timeout' => 4, 'follow_location' => 1, 'max_redirects' => 5]]);
$body = @file_get_contents($url, false, $ctx);
if ($body === false) { http_response_code(502); echo "fetch failed\\n"; exit; }
echo substr($body, 0, 4000);
"""

# -- part 5: photos (unrestricted file upload) ------------------------------
_PHOTOS_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$dir = __DIR__ . '/@@UPLOADS@@';
@mkdir($dir, 0755, true);
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['photo'])) {
    // VULN: the uploaded file keeps its own name and extension and is written under the document
    // root, where the web server will execute a .php; the type is trusted from the client.
    $name = basename($_FILES['photo']['name']);
    move_uploaded_file($_FILES['photo']['tmp_name'], $dir . '/' . $name);
    $msg = '<p>Uploaded: <a href="@@UPLOADS@@/' . htmlspecialchars($name) . '">'
         . htmlspecialchars($name) . '</a></p>';
}
$list = '';
foreach (glob($dir . '/*') as $f) {
    $b = basename($f);
    $list .= '<li><a href="@@UPLOADS@@/' . htmlspecialchars($b) . '">' . htmlspecialchars($b) . '</a></li>';
}
layout('Photos', $msg . '<form method="post" enctype="multipart/form-data">'
    . '<input type="file" name="photo"><button>Upload</button></form><ul>' . $list . '</ul>');
"""

# -- part 6: members (session fixation) -------------------------------------
_MEMBERS_WELCOME = """<?php
require_once __DIR__ . '/lib.php';
// VULN: the session id is taken from the URL (?sid=) and adopted, so an attacker can fix a victim's
// session on an id the attacker chose.
if (isset($_GET['sid'])) { session_id($_GET['sid']); }
begin_session();
layout('Welcome', '<p>Welcome to the members area.</p><p><a href="me.php">my card</a></p>');
"""

_MEMBERS_LOGIN = """<?php
require_once __DIR__ . '/lib.php';
if (isset($_GET['sid'])) { session_id($_GET['sid']); }
begin_session();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (check_password($_POST['user'] ?? '', $_POST['pass'] ?? '')) {
        // VULN: the session id is not regenerated at login, so a fixed id becomes an authenticated one.
        $_SESSION['user'] = $_POST['user'];
        header('Location: me.php');
        exit;
    }
    http_response_code(401);
}
layout('Members sign in', '<form method="post"><input name="user"><input name="pass" type="password">'
    . '<button>Sign in</button></form>');
"""

_MEMBERS_ME = """<?php
require_once __DIR__ . '/lib.php';
if (isset($_GET['sid'])) { session_id($_GET['sid']); }
begin_session();
if (!current_user()) { http_response_code(403); layout('My card', '<p>Members only.</p>'); exit; }
$st = db()->prepare('SELECT loyalty FROM members WHERE username = ?');
$st->execute([current_user()]);
$n = $st->fetchColumn();
layout('My card', '<p>' . htmlspecialchars(current_user()) . ', your loyalty number is <code>'
    . htmlspecialchars($n ?: '(none)') . '</code></p>');
"""

_MEMBERS_LOGOUT = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
// VULN: logout clears the cookie on the client but never destroys the session on the server, so a
// fixed id stays valid.
setcookie(session_name(), '', time() - 3600, '/');
layout('Signed out', '<p>You are signed out.</p>');
"""

# the support agent signs in here, trusting the help desk's address alone (no password on `support`).
# It keeps whatever session the browser already carries (the fixation link of part 6 set one on the
# chosen id), so signing in binds the agent to that id — the session-fixation flaw.
_DESK_LOGIN_PHP = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
if (($_SERVER['REMOTE_ADDR'] ?? '') === '@@DESK_IP@@') {
    $_SESSION['user'] = '@@AGENT@@';
    echo "agent signed in\\n";
    exit;
}
http_response_code(403);
echo "no\\n";
"""


def _fill(template: str, mapping: Dict[str, str]) -> str:
    for key, value in mapping.items():
        template = template.replace(f"@@{key}@@", str(value))
    return template


def _db_of(part: str, dev: bool) -> Tuple[str, str, str]:
    """``(database, user, password)`` of a site — one schema and account per site, so the sites are
    independent; the password of the database account is fixed (it is on the machine, never a
    secret of the lab)."""
    schema = f"ns_{SITES[part]}" + ("_dev" if dev else "")
    return schema, f"app_{SITES[part]}", "app"


def site_php(part: str, spec: AppSpec, dev: bool = False, desk_ip: str = "") -> Dict[str, str]:
    """The PHP files of one site, keyed by their path under the document root, in their **vulnerable**
    form (the state the lab ships; the student repairs the copy on ``dev``/``covers``)."""
    db, dbuser, dbpass = _db_of(part, dev)
    common = {"SITE": SITES[part], "DB": db, "DBUSER": dbuser, "DBPASS": dbpass}
    files = {"lib.php": _fill(_LIB_PHP, common), "login.php": _LOGIN_PHP}
    if part == "orders":
        files.update({"index.php": _ORDERS_INDEX, "order.php": _ORDERS_ORDER,
                      "invoice.php": _ORDERS_INVOICE, "cancel.php": _ORDERS_CANCEL})
    elif part == "backoffice":
        files.update({"index.php": _BACK_INDEX,
                      "reports.php": _fill(_BACK_REPORTS, {"SECRET": secret_file(part)}),
                      "settings.php": _fill(_BACK_SETTINGS, {"STAFFCOOKIE": spec.staff_cookie})})
    elif part == "account":
        files.update({"index.php": _ACCOUNT_INDEX, "transfer.php": _ACCOUNT_TRANSFER,
                      "desk-login.php": _fill(_DESK_LOGIN_PHP, {"DESK_IP": desk_ip, "AGENT": AGENT_USER})})
    elif part == "covers":
        files.update({"index.php": _COVERS_INDEX, "fetch.php": _COVERS_FETCH})
    elif part == "photos":
        files.update({"index.php": _fill(_PHOTOS_INDEX, {"UPLOADS": UPLOAD_SUBDIR})})
    elif part == "members":
        files.update({"index.php": _MEMBERS_WELCOME, "welcome.php": _MEMBERS_WELCOME,
                      "login.php": _MEMBERS_LOGIN, "me.php": _MEMBERS_ME, "logout.php": _MEMBERS_LOGOUT,
                      "desk-login.php": _fill(_DESK_LOGIN_PHP, {"DESK_IP": desk_ip, "AGENT": AGENT_USER})})
    return files


# ---------------------------------------------------------------------------
# the repairs (the fixed files the student writes; shared by the solve states,
# the solutions and the last level of the hints)
# ---------------------------------------------------------------------------

# -- part 1: an owner check on every order object ---------------------------
_FIX_ORDERS_ORDER = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$id = (int)($_GET['id'] ?? 0);
// FIX: the order is read only when it belongs to the current user.
$st = db()->prepare('SELECT id, owner, item, note, ref FROM orders WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
$o = $st->fetch(PDO::FETCH_ASSOC);
if (!$o) { http_response_code(404); layout('Order', '<p>No such order.</p>'); exit; }
$body = "<h2>Order #" . (int)$o['id'] . "</h2>"
      . "<p>Item: " . htmlspecialchars($o['item']) . "</p>"
      . "<p>Note: " . htmlspecialchars($o['note']) . "</p>"
      . "<p><a href=\\"invoice.php?ref=" . htmlspecialchars($o['ref']) . "\\">invoice</a></p>";
layout('Order', $body);
"""

_FIX_ORDERS_INVOICE = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$ref = $_GET['ref'] ?? '';
$id = (int)base64_decode(strtr($ref, '-_', '+/'));
// FIX: the invoice is shown only when its order belongs to the current user.
$st = db()->prepare('SELECT id, owner, item, door FROM orders WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
$o = $st->fetch(PDO::FETCH_ASSOC);
if (!$o) { http_response_code(404); layout('Invoice', '<p>No such invoice.</p>'); exit; }
$body = "<h2>Invoice for order #" . (int)$o['id'] . "</h2>"
      . "<p>Item: " . htmlspecialchars($o['item']) . "</p>"
      . "<p>Delivery door code: <code>" . htmlspecialchars($o['door']) . "</code></p>";
layout('Invoice', $body);
"""

_FIX_ORDERS_CANCEL = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// FIX: a POST only, and the order must belong to the current user.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); layout('Cancel', '<p>POST only.</p>'); exit; }
$id = (int)($_POST['id'] ?? 0);
$st = db()->prepare('UPDATE orders SET item = CONCAT(item, " (cancelled)") WHERE id = ? AND owner = ?');
$st->execute([$id, current_user()]);
layout('Cancel', '<p>Order #' . $id . ' cancelled.</p>');
"""

# -- part 2: the role decided on the server --------------------------------
_FIX_BACK_IS_STAFF = ("function is_staff() {\n"
                      "    $st = db()->prepare('SELECT is_staff FROM users WHERE username = ?');\n"
                      "    $st->execute([current_user()]);\n"
                      "    return (bool)$st->fetchColumn();\n"
                      "}\n")

_FIX_BACK_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// FIX: the links follow the real role read from the database, not a client cookie.
$body = "<p>Welcome, " . htmlspecialchars(current_user()) . ".</p><ul>";
if (is_staff()) {
    $body .= "<li><a href=\\"reports.php\\">Sales reports</a></li>";
    $body .= "<li><a href=\\"settings.php\\">Shop settings</a></li>";
}
$body .= "</ul>";
layout('Back office', $body);
"""

_FIX_BACK_REPORTS = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// FIX: the role is checked on the server; hiding the link is not a control.
if (!is_staff()) { http_response_code(403); layout('Sales reports', '<p>Staff only.</p>'); exit; }
$code = trim(file_get_contents('@@SECRET@@'));
layout('Sales reports', "<p>Quarterly sales report.</p><p>Report access code: <code>"
    . htmlspecialchars($code) . "</code></p>");
"""

_FIX_BACK_SETTINGS = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// FIX: the role comes from the server session's account, never from a client cookie.
if (!is_staff()) { http_response_code(403); layout('Settings', '<p>Staff only.</p>'); exit; }
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    layout('Settings', '<p>Settings saved. Maintenance code: <code>@@STAFFCOOKIE@@</code></p>');
    exit;
}
layout('Settings', '<p>Maintenance code: <code>@@STAFFCOOKIE@@</code></p>'
    . '<form method="post"><button>Save</button></form>');
"""

# -- part 3: a CSRF token, POST only, SameSite on the session cookie --------
# the vulnerable begin_session() line, replaced by one that marks the session cookie SameSite=Strict
_LIB_BEGIN_SESSION = "function begin_session() { session_start(); }"
_FIX_ACCOUNT_BEGIN_SESSION = (
    "function begin_session() {\n"
    "    // FIX: the session cookie is marked SameSite=Strict, so it is not sent cross-site.\n"
    "    session_set_cookie_params(['samesite' => 'Strict', 'path' => '/']);\n"
    "    session_start();\n"
    "}")
_FIX_ACCOUNT_CSRF = ("function csrf_token() {\n"
                     "    if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }\n"
                     "    return $_SESSION['csrf'];\n"
                     "}\n")

_FIX_ACCOUNT_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$st = db()->prepare('SELECT gift FROM wallet WHERE owner = ?');
$st->execute([current_user()]);
$g = $st->fetchColumn();
$body = "<p>Welcome, " . htmlspecialchars(current_user()) . ".</p>"
      . "<p>Your gift card: <code>" . htmlspecialchars($g ?: '(none)') . "</code></p>"
      . "<form method=\\"post\\" action=\\"transfer.php\\">to <input name=\\"to\\">"
      . "<input type=\\"hidden\\" name=\\"csrf\\" value=\\"" . htmlspecialchars(csrf_token()) . "\\">"
      . "<button>Transfer my gift card</button></form>";
layout('Your account', $body);
"""

_FIX_ACCOUNT_TRANSFER = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
// FIX: a state change needs a POST carrying this session's CSRF token.
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
    http_response_code(403);
    layout('Transfer', '<p>Forbidden.</p>');
    exit;
}
$to = $_POST['to'] ?? '';
if ($to === '') { layout('Transfer', '<p>No recipient.</p>'); exit; }
$me = current_user();
$st = db()->prepare('SELECT gift FROM wallet WHERE owner = ?');
$st->execute([$me]);
$gift = $st->fetchColumn();
if ($gift) {
    db()->prepare('UPDATE wallet SET gift = NULL WHERE owner = ?')->execute([$me]);
    db()->prepare('UPDATE wallet SET gift = ? WHERE owner = ?')->execute([$gift, $to]);
}
layout('Transfer', '<p>Gift card transferred to ' . htmlspecialchars($to) . '.</p>');
"""

# -- part 4: an allow-list for the outbound fetch ---------------------------
_FIX_COVERS_FETCH = """<?php
require_once __DIR__ . '/lib.php';
// FIX: only http(s) to the partner CDN, no redirects followed, no file:// or internal address.
$url = $_GET['url'] ?? '';
header('Content-Type: text/plain; charset=utf-8');
$p = parse_url($url);
$allowed = @@PARTNER@@;
if (!$p || !in_array(($p['scheme'] ?? ''), ['http', 'https'], true) || !in_array(($p['host'] ?? ''), $allowed, true)) {
    http_response_code(403); echo "refused\\n"; exit;
}
$ctx = stream_context_create(['http' => ['timeout' => 4, 'follow_location' => 0, 'max_redirects' => 0]]);
$body = @file_get_contents($url, false, $ctx);
if ($body === false) { http_response_code(502); echo "fetch failed\\n"; exit; }
echo substr($body, 0, 4000);
"""

# -- part 5: uploads named by the server, type read from the content --------
_FIX_PHOTOS_INDEX = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
require_login();
$dir = __DIR__ . '/@@UPLOADS@@';
@mkdir($dir, 0755, true);
$msg = '';
$ext = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/gif' => 'gif'];
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['photo'])) {
    // FIX: the real type is read from the content; the server chooses a safe name with an image
    // extension, so nothing executable is ever written.
    $info = @getimagesize($_FILES['photo']['tmp_name']);
    $mime = $info['mime'] ?? '';
    if (isset($ext[$mime])) {
        $name = bin2hex(random_bytes(8)) . '.' . $ext[$mime];
        move_uploaded_file($_FILES['photo']['tmp_name'], $dir . '/' . $name);
        $msg = '<p>Uploaded: <a href="@@UPLOADS@@/' . htmlspecialchars($name) . '">'
             . htmlspecialchars($name) . '</a></p>';
    } else {
        $msg = '<p>Not an image.</p>';
    }
}
$list = '';
foreach (glob($dir . '/*') as $f) {
    $b = basename($f);
    $list .= '<li><a href="@@UPLOADS@@/' . htmlspecialchars($b) . '">' . htmlspecialchars($b) . '</a></li>';
}
layout('Photos', $msg . '<form method="post" enctype="multipart/form-data">'
    . '<input type="file" name="photo"><button>Upload</button></form><ul>' . $list . '</ul>');
"""

# the Apache fragment that runs nothing in the uploads directory (part of the part-5 repair): a
# `Require all denied` on script names is authorisation, decided before any handler, so it wins over
# the vhost-wide `<FilesMatch \.php$>` that routes PHP to the FPM pool (Apache applies Files after
# Directory, so a plain `SetHandler none` there does not).
def photos_uploads_noexec(part: str = "photos") -> str:
    d = f"{docroot(part)}/{UPLOAD_SUBDIR}"
    return (f"<Directory {d}>\n"
            f'    <FilesMatch "\\.(?:php[0-9]?|phtml|phar|cgi|pl)$">\n'
            f"        Require all denied\n"
            f"    </FilesMatch>\n"
            f"    php_admin_flag engine off\n"
            f"    Options -ExecCGI\n"
            f"</Directory>\n")

# -- part 6: ignore ?sid, regenerate at login, destroy at logout ------------
_FIX_MEMBERS_WELCOME = """<?php
require_once __DIR__ . '/lib.php';
// FIX: the session id is never taken from the URL.
begin_session();
layout('Welcome', '<p>Welcome to the members area.</p><p><a href="me.php">my card</a></p>');
"""

_FIX_MEMBERS_LOGIN = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (check_password($_POST['user'] ?? '', $_POST['pass'] ?? '')) {
        // FIX: a fresh session id at login, so a fixed id is thrown away.
        session_regenerate_id(true);
        $_SESSION['user'] = $_POST['user'];
        header('Location: me.php');
        exit;
    }
    http_response_code(401);
}
layout('Members sign in', '<form method="post"><input name="user"><input name="pass" type="password">'
    . '<button>Sign in</button></form>');
"""

_FIX_MEMBERS_ME = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
if (!current_user()) { http_response_code(403); layout('My card', '<p>Members only.</p>'); exit; }
$st = db()->prepare('SELECT loyalty FROM members WHERE username = ?');
$st->execute([current_user()]);
$n = $st->fetchColumn();
layout('My card', '<p>' . htmlspecialchars(current_user()) . ', your loyalty number is <code>'
    . htmlspecialchars($n ?: '(none)') . '</code></p>');
"""

_FIX_MEMBERS_LOGOUT = """<?php
require_once __DIR__ . '/lib.php';
begin_session();
// FIX: the session is destroyed on the server, not only cleared on the client.
$_SESSION = [];
setcookie(session_name(), '', time() - 3600, '/');
session_destroy();
layout('Signed out', '<p>You are signed out.</p>');
"""


def fixed_files(part: str, spec: AppSpec, dev: bool = True, desk_ip: str = "") -> Dict[str, str]:
    """The files of a part's site in their **repaired** form, keyed by their path under the document
    root — what the student writes to fix the part (and what the solve state, the solution and the
    last hint apply).  The part-5 repair also needs :func:`photos_uploads_noexec` in the Apache
    configuration, and part 4 an nftables egress rule, which are not files of the document root."""
    db, dbuser, dbpass = _db_of(part, dev)
    common = {"SITE": SITES[part], "DB": db, "DBUSER": dbuser, "DBPASS": dbpass}
    if part == "orders":
        return {"order.php": _FIX_ORDERS_ORDER, "invoice.php": _FIX_ORDERS_INVOICE,
                "cancel.php": _FIX_ORDERS_CANCEL}
    if part == "backoffice":
        lib = _fill(_LIB_PHP, common).rstrip() + "\n" + _FIX_BACK_IS_STAFF
        return {"lib.php": lib, "index.php": _FIX_BACK_INDEX,
                "reports.php": _fill(_FIX_BACK_REPORTS, {"SECRET": secret_file(part)}),
                "settings.php": _fill(_FIX_BACK_SETTINGS, {"STAFFCOOKIE": spec.staff_cookie})}
    if part == "account":
        lib = _fill(_LIB_PHP, common).replace(_LIB_BEGIN_SESSION, _FIX_ACCOUNT_BEGIN_SESSION)
        lib = lib.rstrip() + "\n" + _FIX_ACCOUNT_CSRF
        return {"lib.php": lib, "index.php": _FIX_ACCOUNT_INDEX, "transfer.php": _FIX_ACCOUNT_TRANSFER}
    if part == "covers":
        # only the partner CDN is allowed; the probe reaches it by that name (resolved on covers)
        allowed = "['" + PARTNER_HOST + "']"
        return {"fetch.php": _fill(_FIX_COVERS_FETCH, {"PARTNER": allowed})}
    if part == "photos":
        return {"index.php": _fill(_FIX_PHOTOS_INDEX, {"UPLOADS": UPLOAD_SUBDIR})}
    if part == "members":
        return {"welcome.php": _FIX_MEMBERS_WELCOME, "index.php": _FIX_MEMBERS_WELCOME,
                "login.php": _FIX_MEMBERS_LOGIN, "me.php": _FIX_MEMBERS_ME, "logout.php": _FIX_MEMBERS_LOGOUT}
    return {}


# ---------------------------------------------------------------------------
# part 4: the nftables egress rule of covers (the web user reaches partner only)
# ---------------------------------------------------------------------------

def covers_egress_nft(partner_ip: str, web_user: str = "www-data") -> str:
    """An nftables ruleset that lets the web user of ``covers`` open connections to the partner CDN
    alone: even an SSRF that slips past the application cannot reach the internal network.  Loopback
    (the database) and DNS stay open; everything else from that user is dropped."""
    return (
        "table inet covers_egress {\n"
        "    chain output {\n"
        "        type filter hook output priority filter; policy accept;\n"
        f"        meta skuid \"{web_user}\" ip daddr {partner_ip} accept\n"
        f"        meta skuid \"{web_user}\" ip daddr 127.0.0.0/8 accept\n"
        f"        meta skuid \"{web_user}\" udp dport 53 accept\n"
        f"        meta skuid \"{web_user}\" tcp dport 53 accept\n"
        f"        meta skuid \"{web_user}\" ct state established,related accept\n"
        f"        meta skuid \"{web_user}\" drop\n"
        "    }\n"
        "}\n"
    )


# ---------------------------------------------------------------------------
# the database of a machine (one schema and account per site)
# ---------------------------------------------------------------------------

def _q(value) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def _site_schema_sql(part: str, spec: AppSpec, dev: bool) -> str:
    """The schema, account, tables and seed of one site (sites without a database return '')."""
    if part == "covers":
        return ""
    db, dbuser, dbpass = _db_of(part, dev)
    lines = [
        f"CREATE DATABASE IF NOT EXISTS {db};",
        f"CREATE USER IF NOT EXISTS '{dbuser}'@'127.0.0.1' IDENTIFIED BY {_q(dbpass)};",
        f"GRANT ALL ON {db}.* TO '{dbuser}'@'127.0.0.1';",
        f"USE {db};",
        "CREATE TABLE IF NOT EXISTS users (username VARCHAR(64) PRIMARY KEY, password VARCHAR(128), "
        "is_admin TINYINT DEFAULT 0, is_staff TINYINT DEFAULT 0);",
    ]
    staff = 1 if part == "backoffice" else 0
    for name, pw, isstaff in ((CUST_STUDENT, spec.student_pass, 0), (CUST_VICTIM, spec.victim_pass, 0),
                              (STAFF_USER, spec.staff_pass, staff), (AGENT_USER, spec.agent_pass, 0)):
        lines.append(f"INSERT INTO users (username, password, is_staff) VALUES "
                     f"({_q(name)}, {_q(pw)}, {isstaff}) ON DUPLICATE KEY UPDATE password = VALUES(password);")
    if part == "orders":
        lines.append("CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, owner VARCHAR(64), "
                     "item VARCHAR(120), note VARCHAR(200), ref VARCHAR(64), door VARCHAR(64));")
        rows = [
            (spec.student_order, CUST_STUDENT, "Wireless keyboard", "Leave at reception", "1234"),
            (spec.victim_order, CUST_VICTIM, "Noise-cancelling headphones",
             f"Reorder code {spec.order_code}", spec.door_code),
        ]
        # a few decoy orders, with ids disjoint from the student's and the victim's (a collision
        # would overwrite the victim note via ON DUPLICATE KEY and hide the order code)
        for extra in (spec.victim_order + 11, spec.victim_order + 17):
            rows.append((extra, CUST_VICTIM, "Gift wrap", "", "0000"))
        for oid, owner, item, note, door in rows:
            ref = base64.b64encode(str(oid).encode()).decode()
            lines.append(f"INSERT INTO orders (id, owner, item, note, ref, door) VALUES "
                         f"({int(oid)}, {_q(owner)}, {_q(item)}, {_q(note)}, {_q(ref)}, {_q(door)}) "
                         f"ON DUPLICATE KEY UPDATE note = VALUES(note);")
    elif part == "account":
        lines.append("CREATE TABLE IF NOT EXISTS wallet (owner VARCHAR(64) PRIMARY KEY, gift VARCHAR(64));")
        lines.append(f"INSERT INTO wallet (owner, gift) VALUES ({_q(AGENT_USER)}, {_q(spec.gift_code)}) "
                     f"ON DUPLICATE KEY UPDATE gift = VALUES(gift);")
        lines.append(f"INSERT INTO wallet (owner, gift) VALUES ({_q(CUST_STUDENT)}, NULL) "
                     f"ON DUPLICATE KEY UPDATE owner = owner;")
    elif part == "members":
        lines.append("CREATE TABLE IF NOT EXISTS members (username VARCHAR(64) PRIMARY KEY, loyalty VARCHAR(64));")
        lines.append(f"INSERT INTO members (username, loyalty) VALUES ({_q(AGENT_USER)}, {_q(spec.loyalty_number)}) "
                     f"ON DUPLICATE KEY UPDATE loyalty = VALUES(loyalty);")
    return "\n".join(lines) + "\n"


def schema_sql(entries: Sequence[Tuple[str, AppSpec, bool]]) -> str:
    """The whole database setup of one machine: ``entries`` is a list of ``(part, spec, dev)``.  Run
    as root (``mariadb < schema.sql``)."""
    out = ["SET NAMES utf8mb4;"]
    for part, spec, dev in entries:
        sql = _site_schema_sql(part, spec, dev)
        if sql:
            out.append(sql)
    out.append("FLUSH PRIVILEGES;")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Apache virtual hosts and the photos PHP-FPM pool
# ---------------------------------------------------------------------------

def site_vhost(part: str, dev: bool = False) -> str:
    """A name-based virtual host for a mod_php site."""
    name = host(part, dev)
    root = docroot(part)
    return (f"<VirtualHost *:80>\n"
            f"    ServerName {name}\n"
            f"    DocumentRoot {root}\n"
            f"    <Directory {root}>\n"
            f"        Options -Indexes\n"
            f"        AllowOverride None\n"
            f"        Require all granted\n"
            f"    </Directory>\n"
            f"    ErrorLog /var/log/apache2/{SITES[part]}_error.log\n"
            f"    CustomLog /var/log/apache2/{SITES[part]}-access.log combined\n"
            f"</VirtualHost>\n")


def photos_vhost(dev: bool = False, noexec: bool = False) -> str:
    """The photos virtual host: ``.php`` goes to the dedicated FPM pool (its own user, part 5's
    isolation).  With *noexec* the uploads directory no longer runs anything — the part-5 repair."""
    name = host("photos", dev)
    root = docroot("photos")
    block = (f"<VirtualHost *:80>\n"
             f"    ServerName {name}\n"
             f"    DocumentRoot {root}\n"
             f"    <Directory {root}>\n"
             f"        Options -Indexes\n"
             f"        Require all granted\n"
             f"    </Directory>\n"
             f"    <FilesMatch \\.php$>\n"
             f"        SetHandler \"proxy:unix:{PHOTOS_SOCK}|fcgi://localhost\"\n"
             f"    </FilesMatch>\n")
    if noexec:
        block += "    " + photos_uploads_noexec().replace("\n", "\n    ").rstrip() + "\n"
    block += (f"    ErrorLog /var/log/apache2/photos_error.log\n"
              f"    CustomLog /var/log/apache2/photos-access.log combined\n"
              f"</VirtualHost>\n")
    return block


def photos_fpm_pool() -> str:
    """The PHP-FPM pool of the photos site: its own system user and an ``open_basedir`` confined to
    its own document root, so an uploaded script cannot read another site's files."""
    root = docroot("photos")
    return (f"[photos]\n"
            f"user = {PHOTOS_USER}\n"
            f"group = {PHOTOS_USER}\n"
            f"listen = {PHOTOS_SOCK}\n"
            f"listen.owner = www-data\n"
            f"listen.group = www-data\n"
            f"listen.mode = 0660\n"
            f"pm = ondemand\n"
            f"pm.max_children = 5\n"
            f"pm.process_idle_timeout = 20s\n"
            f"php_admin_value[open_basedir] = {root}/:/tmp/:{secret_dir('photos')}/\n")


# ---------------------------------------------------------------------------
# the grader: attack URLs and the browser-ticket pages
# ---------------------------------------------------------------------------

def invoice_ref(order_id: int) -> str:
    """The "encoded reference" ``invoice.php`` uses (URL-safe base64 of the order id)."""
    return base64.b64encode(str(int(order_id)).encode()).decode().replace("+", "-").replace("/", "_")


def idor_order_url(order_id: int) -> str:
    return f"/order.php?id={int(order_id)}"


def csrf_page_html(target_url: str, recipient: str) -> str:
    """The attacker page (served from ``attacker``) that auto-submits a cross-site transfer as the
    victim: a solution / hint artefact, and what the probe never needs (grading is value-based)."""
    return ("<!doctype html><html><body>\n"
            f"<form id=\"f\" method=\"POST\" action=\"{target_url}\">\n"
            f"<input name=\"to\" value=\"{recipient}\">\n"
            "</form>\n"
            "<script>document.getElementById('f').submit()</script>\n"
            "</body></html>\n")


def fixation_link(members_base: str, sid: str) -> str:
    """The link that fixes a members session on *sid* (what the attacker sends to the help desk)."""
    return f"{members_base}/welcome.php?sid={quote(sid)}"


# ---------------------------------------------------------------------------
# the grader's probe tool (run on `probe`): web_access_probe.py <part> <b64 spec>
# ---------------------------------------------------------------------------

PROBE_PATH = "/usr/local/sbin/web-access-probe"
PROBE_PARTS = ("orders", "backoffice", "account", "covers", "photos", "members")


def probe_source() -> str:
    """The source of ``lib/web_access_probe.py`` (copied to the ``probe`` machine)."""
    return (Path(__file__).resolve().parent / "web_access_probe.py").read_text()


def install_probe(net_scheme, machine: str, step: int = 1) -> None:
    """Copy the grader's probe tool to *machine*."""
    net_scheme.file(machine, PROBE_PATH, probe_source(), permissions=0o755, step=step)


def probe_cmd(part: str, spec: dict) -> str:
    """The command that asks the probe tool for *part* (run on the ``probe`` machine)."""
    if part not in PROBE_PARTS:
        raise ValueError(f"not a probe part: {part!r}")
    encoded = base64.b64encode(json.dumps(spec, sort_keys=True).encode()).decode()
    return f"python3 {PROBE_PATH} {part} {encoded}"


class Facts:
    """The JSON document the probe tool printed; :meth:`at` walks it without ever raising."""

    def __init__(self, document=None):
        self.document = document if isinstance(document, dict) else {}

    def at(self, *keys, default=None):
        node = self.document
        for key in keys:
            if isinstance(node, dict) and key in node:
                node = node[key]
            else:
                return default
        return node

    @property
    def ok(self) -> bool:
        return bool(self.document.get("ok"))

    def flag(self, name: str) -> bool:
        return bool(self.document.get(name))


def parse_probe(out: str) -> Facts:
    """The :class:`Facts` of a probe output (empty facts for anything else)."""
    for line in reversed((out or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return Facts(json.loads(line))
            except ValueError:
                break
    return Facts()


# ---------------------------------------------------------------------------
# the bonus: spotting the order-number enumeration in an access log
# ---------------------------------------------------------------------------

_LOG_LINE_RE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]*\] "(\S+) (\S+) [^"]*" (\d{3})')
_ORDER_ID_RE = re.compile(r'/order\.php\?(?:[^ ]*&)?id=(\d+)')


def idor_alert_reference(log_text: str, threshold: int) -> List[str]:
    """The reference answer of the bonus program: the source addresses that read **more than**
    *threshold* distinct order numbers (``GET /order.php?id=N``), sorted.  A client reading its own
    one or two orders stays below; an enumeration stands out."""
    seen: Dict[str, set] = {}
    for line in (log_text or "").splitlines():
        m = _LOG_LINE_RE.match(line.strip())
        if not m:
            continue
        ip, method, path, _status = m.groups()
        hit = _ORDER_ID_RE.search(path)
        if method == "GET" and hit:
            seen.setdefault(ip, set()).add(hit.group(1))
    flagged = [ip for ip, ids in seen.items() if len(ids) > threshold]
    return sorted(flagged)


def sample_access_log(attacker_ip: str, normal_ips: Sequence[str], order_ids: Sequence[int],
                      extra_lines: Sequence[str] = ()) -> str:
    """A small Apache-combined access log for the session sheet: *attacker_ip* walks every id of
    *order_ids*; the *normal_ips* each read one or two of their own orders."""
    out = []
    date = "[10/Oct/2027:13:55:36 +0000]"
    for oid in order_ids:
        out.append(f'{attacker_ip} - - {date} "GET /order.php?id={oid} HTTP/1.1" 200 480 "-" "curl/8"')
    for i, ip in enumerate(normal_ips):
        oid = order_ids[i % len(order_ids)] if order_ids else 1
        out.append(f'{ip} - - {date} "GET /order.php?id={oid} HTTP/1.1" 200 480 "-" "Mozilla/5.0"')
        out.append(f'{ip} - - {date} "GET /index.php HTTP/1.1" 200 320 "-" "Mozilla/5.0"')
    out.extend(extra_lines)
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# part 4: the two helper servers (the internal stock service, the partner CDN)
# ---------------------------------------------------------------------------

_STOCK_PY = r'''#!/usr/bin/env python3
"""The internal stock service of part 4: reachable only from the back network, it answers the stock
code on /secret.  It is the target the SSRF reaches, and what the egress rule must cut off."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CODE = "@@CODE@@"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/secret"):
            body = ("Internal stock service\nrestock access code: " + CODE + "\n").encode()
        else:
            body = b"Novashop internal stock service.\n"
        self.send_response(200); self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
'''

_PARTNER_PY = r'''#!/usr/bin/env python3
"""The partner image CDN of part 4: serves a cover image on /cover.png, and (carelessly) an open
redirect on /r?u=... — so a fetch that follows redirects blindly can still be bounced to the
internal network."""
import base64, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
PNG = base64.b64decode("@@PNG@@")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if p.path == "/r":
            dest = urllib.parse.parse_qs(p.query).get("u", [""])[0]
            self.send_response(302); self.send_header("Location", dest)
            self.end_headers(); return
        if p.path == "/cover.png":
            self.send_response(200); self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(PNG))); self.end_headers()
            self.wfile.write(PNG); return
        body = b"Partner CDN.\n"
        self.send_response(200); self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
'''

_COVER_PNG_B64 = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAA"
                  "AABJRU5ErkJggg==")


def stock_server(stock_code: str) -> str:
    return _STOCK_PY.replace("@@CODE@@", stock_code)


def partner_server() -> str:
    return _PARTNER_PY.replace("@@PNG@@", _COVER_PNG_B64)


# ---------------------------------------------------------------------------
# the bonus reference program (idor-alert), written by the solve state and shown as the solution
# ---------------------------------------------------------------------------

IDOR_ALERT_PATH = "/usr/local/bin/idor-alert"

IDOR_ALERT_REFERENCE = r'''#!/usr/bin/env python3
"""idor-alert THRESHOLD : read an Apache access log on standard input and print, one per line, the
source addresses that read more than THRESHOLD distinct order numbers (GET /order.php?id=N) — the
sign of someone walking the order numbers."""
import re, sys
threshold = int(sys.argv[1]) if len(sys.argv) > 1 else 5
line_re = re.compile(r'^(\S+) \S+ \S+ \[[^\]]*\] "(\S+) (\S+) [^"]*" (\d{3})')
id_re = re.compile(r'/order\.php\?(?:[^ ]*&)?id=(\d+)')
seen = {}
for line in sys.stdin:
    m = line_re.match(line.strip())
    if not m:
        continue
    ip, method, path, status = m.groups()
    hit = id_re.search(path)
    if method == "GET" and hit:
        seen.setdefault(ip, set()).add(hit.group(1))
for ip in sorted(ip for ip, ids in seen.items() if len(ids) > threshold):
    print(ip)
'''
