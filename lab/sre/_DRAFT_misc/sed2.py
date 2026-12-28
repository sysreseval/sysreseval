"""sed 2: substitutions and in-place editing.

The second of three labs on sed (``sed1.py``: addresses and commands; ``sed3.py``: hold space, multi-line and
scripts). The students write sed scripts on three machines on the Debian 13 base image (GNU sed 4.9), each
machine holding the data of one part where it would live on a real server:

- ``app`` (part 1, the ``s`` command: groups, ``g``, the number flag, back-references in the regex):
  ``/var/log/app/billing.log``, ``/var/log/app/auth.log`` and ``/srv/export/customers.csv``:
  ``iso-dates.sed``, ``mask.sed``, ``nth.sed``;
- ``web`` (part 2, regular expressions: whole words, ``\\U``, greedy matching, the ``p`` flag):
  ``/srv/www/intranet/index.html``, ``/etc/app/settings.conf`` and ``/var/log/nginx/access.log``:
  ``domain.sed``, ``env.sed``, ``requests.sed``;
- ``gateway`` (part 3, editing files in place with ``-i``; and the bonus, changing case): the configuration it
  deploys, in ``/srv/config`` (``sshd_config``, ``hosts``, ``sites/*.conf``), and ``/srv/www/titles.txt``:
  ``sshd.sed``, ``hosts.sed``, ``sites.sed``; bonus ``slug.sed``, ``title-case.sed``.

The scripts go in ``/home/admin/sed`` of their machine. ``sed-check`` (``/usr/local/bin``, written by ``initial``)
runs them on the data of the machine (the scripts of part 3 on copies, ``sshd.sed`` and ``hosts.sed`` twice in a
row as the grader does) and compares their output with the expected one, written in ``/home/admin/sed/expected``;
the data hold the cases of the questions, so that it shows the classic mistakes.

Grading: the data of the machines are never graded. At each evaluation one test per machine writes **hidden
inputs** of the same formats (two per script, drawn from ``Data.seed``, with the edge cases each question
names) into a temporary directory (``lib/program_check.py``), runs every script on both with the command line
of its question and a timeout, and compares the output, exactly, with a Python reference of the lab. The
scripts of part 3 run with ``sed -i``, and the file is printed afterwards; ``sshd.sed`` and ``hosts.sed`` run
twice in a row on their second input (the second run must change nothing); ``sites.sed`` runs with
``-i.bak`` on a directory of files, all of them printed afterwards, the backups included. A script gets its
points when both outputs are right, half when one is. Values drawn per instance: the field of ``nth.sed``, the
two domains of ``domain.sed``, the SSH port, the host and its address of ``hosts.sed``, the port of
``sites.sed``.

Points: part 1 = 10, part 2 = 10, part 3 = 10, bonus 4 (30 + 4). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference scripts, shown to the instructor at the end of each question.
"""

import random
import re
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from ipaddress import IPv4Network
from typing import Callable, Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import CheckEntry, ProgramCase, cases_passed, check_cmd, check_script, parse_runs
from sysadmin import LOGIN_SHELL, lock_root_password

default_language = "en"
tr = make_tr(default_language)

title = tr("sed 2: substitutions and in-place editing", fr="sed 2 : substitutions et modification sur place")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("app", "web", "gateway")
SED_DIR = "/home/admin/sed"
OLD_SED_DIR = "/root/sed"  # where the students of the projects started before 2026-12-28 write, as root
EXPECTED_DIR = f"{SED_DIR}/expected"
OWNER = "admin:admin"
CHECK = "/usr/local/bin/sed-check"
HOSTS = "/etc/hosts"
BILLING_LOG = "/var/log/app/billing.log"
AUTH_LOG = "/var/log/app/auth.log"
CUSTOMERS = "/srv/export/customers.csv"
INDEX = "/srv/www/intranet/index.html"
SETTINGS = "/etc/app/settings.conf"
ACCESS_LOG = "/var/log/nginx/access.log"
CONFIG_DIR = "/srv/config"
SSHD_CONFIG = f"{CONFIG_DIR}/sshd_config"
CONFIG_HOSTS = f"{CONFIG_DIR}/hosts"
SITES_DIR = f"{CONFIG_DIR}/sites"
TITLES = "/srv/www/titles.txt"
CHECK_TIMEOUT = 120  # one test per machine: every script twice, 5 s at most each

SITES_MARK = "# port changed by sed"

WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble",
         "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit", "thistle", "tundra",
         "walnut", "willow", "yarrow", "zephyr")
NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "wendy", "yann")
HOST_KINDS = ("nas", "files", "print", "backup", "mirror", "ldap", "vpn", "proxy")


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _date(rnd) -> date:
    return date(2025, 1, 1) + timedelta(days=rnd.randint(0, 700))


def _dmy(day: date) -> str:
    return f"{day:%d/%m/%Y}"


# ---------------------------------------------------------------------------
# part 1: the application server
# ---------------------------------------------------------------------------


def billing_text(rnd, count: int) -> str:
    """A billing log whose lines hold dates DD/MM/YYYY: two adjacent dates separated by a comma, dates at the
    start and at the end of a line, several on a line, and things that are no date: a longer number
    (123/45/67890, 12/03/20261), a date glued to a letter (x12/03/2026), a date of one-digit day and month."""
    lines = []
    for n in range(count):
        a, b = _date(rnd), _date(rnd)
        invoice = rnd.randint(1000, 9999)
        lines.append(rnd.choice((
            f"invoice {invoice} issued {_dmy(a)} for {rnd.choice(NAMES)}, due {_dmy(b)}",
            f"{_dmy(a)} payment of invoice {invoice} received",
            f"reminder sent for invoice {invoice} (due {_dmy(a)})",
            f"invoice {invoice} cancelled",
        )))
    a, b, c = _date(rnd), _date(rnd), _date(rnd)
    specials = [f"billing period {_dmy(a)},{_dmy(b)} closed",
                f"export {rnd.randint(10, 99)}/{rnd.randint(10, 99)}/{rnd.randint(10000, 99999)} done "
                f"on {_dmy(c)}",
                f"batch x{_dmy(a)} and {_dmy(b)}{rnd.randint(0, 9)} skipped",
                f"legacy date {a.day % 9 + 1}/{a.month % 9 + 1}/{a.year} kept",
                f"{_dmy(b)} report generated, next report {_dmy(c)}"]
    for line in specials:
        lines.insert(rnd.randint(0, len(lines)), line)
    return "\n".join(lines) + "\n"


def hidden_billing(d, i: int) -> str:
    return billing_text(_rnd(d, f"hidden:billing:{i}"), 4 if i == 1 else 6)


_DATE_RE = re.compile(r"(?<![A-Za-z0-9_])([0-9]{2})/([0-9]{2})/([0-9]{4})(?![A-Za-z0-9_])")


def ref_iso_dates(text: str, d=None) -> str:
    return _DATE_RE.sub(r"\3-\2-\1", text)


def _secret(rnd) -> str:
    return "".join(rnd.choice("abcdefghkmnpqrstuvwxyzABCDEFGH23456789!&=%") for _ in range(rnd.randint(6, 12)))


def _card(rnd, sep: str) -> str:
    return sep.join(f"{rnd.randint(1000, 9999)}" for _ in range(4))


def auth_text(rnd, count: int) -> str:
    """An application log with secrets: password=VALUE (two on a line, an empty value, a value with & and =, a
    value followed by a tab), keys that only end with password (mypassword=, old_password=), card numbers in groups of four separated
    by dashes or by spaces (two on a line), and numbers that are no card number (mixed separators, a group of
    five digits)."""
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330))
    lines = []

    def stamp():
        nonlocal t
        t += timedelta(seconds=rnd.randint(5, 900))
        return f"{t:%Y-%m-%dT%H:%M:%S}"

    for _ in range(count):
        lines.append(rnd.choice((
            f"{stamp()} login user={rnd.choice(NAMES)} password={_secret(rnd)} from 198.51.100.{rnd.randint(2, 254)}",
            f"{stamp()} order {rnd.randint(10000, 99999)} paid with card {_card(rnd, rnd.choice('- '))} ok",
            f"{stamp()} logout user={rnd.choice(NAMES)}",
        )))
    specials = [
        f"{stamp()} reset user={rnd.choice(NAMES)} password={_secret(rnd)} password={_secret(rnd)}",
        f"{stamp()} login user={rnd.choice(NAMES)} password= refused",
        f"{stamp()} config mypassword={_secret(rnd)} old_password={_secret(rnd)}",
        f"{stamp()} cards {_card(rnd, '-')} and {_card(rnd, ' ')} merged",
        f"{stamp()} reference {rnd.randint(1000, 9999)}-{rnd.randint(1000, 9999)} {rnd.randint(1000, 9999)}-"
        f"{rnd.randint(1000, 9999)} kept",
        f"{stamp()} ticket {rnd.randint(10000, 99999)}-{_card(rnd, '-')[5:]} kept",
        f"{stamp()} api key reset password=a&b={rnd.randint(1, 9)}x",
        f"{stamp()} login user={rnd.choice(NAMES)} password={_secret(rnd)}\tfrom 203.0.113.{rnd.randint(2, 254)}",
    ]
    for line in specials:
        lines.insert(rnd.randint(0, len(lines)), line)
    lines.sort()  # by time
    return "\n".join(lines) + "\n"


def hidden_auth(d, i: int) -> str:
    return auth_text(_rnd(d, f"hidden:auth:{i}"), 4 if i == 1 else 6)


_PASSWORD_RE = re.compile(r"(?<![A-Za-z0-9_])password=[^ \t]*")
_CARD_RE = re.compile(r"(?<![A-Za-z0-9_])[0-9]{4}([- ])[0-9]{4}\1[0-9]{4}\1([0-9]{4})(?![A-Za-z0-9_])")


def ref_mask(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():  # as sed: one line at a time
        line = _PASSWORD_RE.sub("password=********", line)
        out.append(_CARD_RE.sub(lambda m: "XXXX{0}XXXX{0}XXXX{0}{1}".format(m.group(1), m.group(2)), line))
    return "".join(line + "\n" for line in out)


CSV_HEADER = "id,name,email,phone,city,plan"


def customers_text(rnd, d, count: int) -> str:
    """A CSV export without quotes: empty fields, among them the field N itself and the fields before it."""
    rows = [CSV_HEADER]
    for k in range(count):
        name = rnd.choice(NAMES)
        rows.append(",".join([str(rnd.randint(100, 999)), name.title(), f"{name}@{rnd.choice(WORDS)}.example.net",
                              f"+33 1 {rnd.randint(10, 99)} {rnd.randint(10, 99)} {rnd.randint(10, 99)}",
                              rnd.choice(("Paris", "Lyon", "Lille", "Nantes", "Brest")),
                              rnd.choice(("basic", "pro", "team"))]))
    special = rows[1].split(",")
    special[d.field - 1] = ""
    rows.insert(2, ",".join(special))
    special = rows[3].split(",")
    for k in range(d.field - 1):  # the fields before the field N, the first one included
        special[k] = ""
    rows.insert(4, ",".join(special))
    return "\n".join(rows) + "\n"


def hidden_customers(d, i: int) -> str:
    return customers_text(_rnd(d, f"hidden:customers:{i}"), d, 4 if i == 1 else 6)


def ref_nth(text: str, d) -> str:
    lines = text.splitlines()
    out = [lines[0]]
    for line in lines[1:]:
        fields = line.split(",")
        fields[d.field - 1] = "REDACTED"
        out.append(",".join(fields))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# part 2: the web server
# ---------------------------------------------------------------------------


def index_text(rnd, d, count: int) -> str:
    """A page and its links: the old domain in host names, mail addresses and URLs, and names that only look
    like it: the dots taken as any character (OLDxcom), another name ending with it (myOLD), a name followed by
    more letters (OLD + "munity"), the old domain in capitals."""
    old, word = d.old_domain, d.old_domain.split(".")[0]
    lines = ["<!DOCTYPE html>", "<html><head><title>Intranet</title></head><body>", "<ul>"]
    for _ in range(count):
        lines.append(rnd.choice((
            f'<li><a href="https://www.{old}/{rnd.choice(WORDS)}">{rnd.choice(WORDS)}</a></li>',
            f'<li>Mail: <a href="mailto:{rnd.choice(NAMES)}@{old}">{rnd.choice(NAMES)}</a></li>',
            f'<li><a href="https://{rnd.choice(("wiki", "git", "docs"))}.{old}/">tools</a></li>',
        )))
    specials = [
        f"<li>Both sites: https://{old}/ and https://files.{old}/ (old links)</li>",
        f"<li>Partner: https://my{old}/ and https://{word}x{old[len(word) + 1:].replace('.', 'x', 1)}/</li>",
        f"<li>Community: https://{old}munity.net/</li>",
        f"<li>Written in capitals: {old.upper()}</li>",
        f"<li>Archive: ftp://archive.{old}:2121/{rnd.choice(WORDS)}.tar.gz</li>",
    ]
    for line in specials:
        lines.insert(rnd.randint(3, len(lines)), line)
    return "\n".join(lines + ["</ul>", "</body></html>"]) + "\n"


def hidden_index(d, i: int) -> str:
    return index_text(_rnd(d, f"hidden:index:{i}"), d, 4 if i == 1 else 6)


def ref_domain(text: str, d) -> str:
    pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(d.old_domain) + r"(?![A-Za-z0-9_])")
    return pattern.sub(d.new_domain, text)


SETTING_KEYS = ("db_host", "db_port", "db2_host", "cache_ttl", "motd", "api_url", "log_level", "data_dir",
                "admin_email", "max_upload_mb", "session_secret", "smtp_relay")


def settings_text(rnd, count: int) -> str:
    """A flat configuration: settings name = value with or without blanks around =, values holding = (URL
    parameters) and spaces, comment lines (# and ;), empty lines and lines of blanks."""
    keys = rnd.sample(SETTING_KEYS, count)
    lines = ["# settings of the application", ""]
    for n, key in enumerate(keys):
        value = rnd.choice((str(rnd.randint(2, 9000)), f"{rnd.choice(WORDS)}.example.net",
                            f"/var/lib/{rnd.choice(WORDS)}"))
        lines.append(f"{key} = {value}" if n % 3 else f"{key}={value}")
    specials = [f"api_query = https://api.example.net/v1?key={rnd.randint(100, 999)}&mode=full",
                f"banner = Welcome to {rnd.choice(WORDS)}, have a nice day", "; legacy settings", "   ",
                f"#{rnd.choice(SETTING_KEYS)} = {rnd.randint(1, 9)}"]
    for line in specials:
        lines.insert(rnd.randint(2, len(lines)), line)
    return "\n".join(lines) + "\n"


def hidden_settings(d, i: int) -> str:
    return settings_text(_rnd(d, f"hidden:settings:{i}"), 5 if i == 1 else 7)


_SETTING_RE = re.compile(r"([a-z][a-z0-9_]*)[ \t]*=[ \t]*(.*)")


def ref_env(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith(("#", ";")):
            continue
        m = _SETTING_RE.fullmatch(line)
        out.append(f'{m.group(1).upper()}="{m.group(2)}"' if m else line)
    return "".join(x + "\n" for x in out)


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
PATHS = ("/", "/index.html", "/news/", "/api/items?page=2&size=50", "/login", "/static/app.js", "/robots.txt",
         "/search?q=sed+awk", "/admin/", "/feed.xml")
AGENTS = ('"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"', '"curl/8.14.1"',
          '"Wget/1.25.0"')


def access_text(rnd, count: int) -> str:
    """An access log of nginx: requests of several methods, paths with query strings, and lines without a
    request of the form METHOD PATH HTTP/x (a "-" request, a request without version, binary garbage)."""
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330))
    lines = []

    def line(request: str, status: int) -> str:
        nonlocal t
        t += timedelta(seconds=rnd.randint(1, 300))
        stamp = f"{t:%d}/{MONTHS[t.month - 1]}/{t:%Y}:{t:%H:%M:%S} +0000"
        return (f'198.51.100.{rnd.randint(2, 254)} - {rnd.choice(("-", rnd.choice(NAMES)))} [{stamp}] '
                f'"{request}" {status} {rnd.randint(0, 9000)} "-" {rnd.choice(AGENTS)}')

    for _ in range(count):
        method = rnd.choice(("GET", "GET", "GET", "POST", "HEAD", "PUT", "DELETE"))
        lines.append(line(f"{method} {rnd.choice(PATHS)} HTTP/{rnd.choice(('1.1', '1.0', '2.0'))}",
                          rnd.choice((200, 200, 301, 304, 404, 500))))
    specials = [line("-", 400), line("GET /index.html", 200), line("\\x16\\x03\\x01\\x02\\x00\\x01", 400)]
    for s in specials:
        lines.insert(rnd.randint(0, len(lines)), s)
    return "\n".join(lines) + "\n"


def hidden_access(d, i: int) -> str:
    return access_text(_rnd(d, f"hidden:access:{i}"), 6 if i == 1 else 8)


_REQUEST_RE = re.compile(r'[^ ]+ [^ ]+ [^ ]+ \[[^\]]+\] "([A-Z]+) ([^ ]+) HTTP/[0-9.]+" ([0-9]{3}) .*')


def ref_requests(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        m = _REQUEST_RE.fullmatch(line)
        if m:
            out.append(f"{m.group(1)} {m.group(2)} {m.group(3)}\n")
    return "".join(out)


# ---------------------------------------------------------------------------
# part 3 and bonus: the configuration the gateway deploys
# ---------------------------------------------------------------------------

SSHD_HEAD = ("# This is the sshd server system-wide configuration file.  See", "# sshd_config(5) for more information.",
             "", "Include /etc/ssh/sshd_config.d/*.conf", "")
SSHD_COMMENTED = ("#AddressFamily any", "#ListenAddress 0.0.0.0", "#SyslogFacility AUTH", "#LogLevel INFO", "",
                  "# Authentication:", "", "#LoginGraceTime 2m", "#StrictModes yes", "#MaxAuthTries 6",
                  "#PubkeyAuthentication yes", "#PermitEmptyPasswords no", "KbdInteractiveAuthentication no",
                  "UsePAM yes", "#AllowAgentForwarding yes", "#AllowTcpForwarding yes", "#GatewayPorts no",
                  "X11Forwarding yes", "PrintMotd no", "AcceptEnv LANG LC_*",
                  "Subsystem\tsftp\t/usr/lib/openssh/sftp-server")


def sshd_text(rnd, d, variant: int) -> str:
    """An sshd_config, the commented example #Match User anoncvs before its Match blocks. Variant 1: the Debian
    defaults, commented (#Port 22, #PermitRootLogin prohibit-password, #PasswordAuthentication yes), an active
    permitrootlogin in lower case, then one block written "match" in lower case that sets PasswordAuthentication
    yes. Variant 2: Port 22 active after its commented default, "# PermitRootLogin" with a blank after #, a
    PermitRootLogin indented by a tab, PasswordAuthentication yes active, a PermitRootLogin line after the
    #Match comment (a range from an unanchored /Match/ leaves it), two Match blocks. Variant 3 (the sample of
    sed-check): the settings of both, the line after #Match, the first block in lower case, two blocks."""
    lines = list(SSHD_HEAD)
    body = list(SSHD_COMMENTED)
    lower = f"permitrootlogin {rnd.choice(('yes', 'without-password'))}"
    if variant == 1:
        settings = ["#Port 22", "#PermitRootLogin prohibit-password", "#PasswordAuthentication yes", lower]
    else:
        settings = ["#Port 22", "Port 22", "# PermitRootLogin yes", "\tPermitRootLogin yes",
                    "PasswordAuthentication yes", "#PasswordAuthentication no"] + ([lower] if variant == 3 else [])
    positions = sorted(rnd.sample(range(len(body)), len(settings)))
    for offset, (pos, line) in enumerate(zip(positions, settings)):
        body.insert(pos + offset, line)
    lines += body + ["", "# Example of overriding settings on a per-user basis", "#Match User anoncvs",
                     "#\tX11Forwarding no", ""]
    if variant != 1:
        lines += [f"PermitRootLogin {rnd.choice(('yes', 'prohibit-password'))}"]
    lines += [f"{'Match' if variant == 2 else 'match'} User {rnd.choice(NAMES)}", "\tPasswordAuthentication yes",
              "\tPermitRootLogin yes", f"\tForceCommand /usr/local/bin/{rnd.choice(WORDS)}"]
    if variant != 1:
        lines += ["Match Address 198.51.100.0/24", "    PasswordAuthentication yes", "    Port 22"]
    return "\n".join(lines) + "\n"


def hidden_sshd(d, i: int) -> str:
    return sshd_text(_rnd(d, f"hidden:sshd:{i}"), d, i)


SSHD_SETTINGS = ("Port", "PermitRootLogin", "PasswordAuthentication")


def ref_sshd(text: str, d) -> str:
    out, before_match = [], True
    values = {"Port": str(d.ssh_port), "PermitRootLogin": "no", "PasswordAuthentication": "no"}
    for line in text.splitlines():
        if line.lower().startswith("match"):
            before_match = False
        if before_match:
            for keyword in SSHD_SETTINGS:
                if re.match(r"[#\t ]*" + keyword + r"[\t ]", line, re.IGNORECASE):
                    line = f"{keyword} {values[keyword]}"
                    break
        out.append(line)
    return "\n".join(out) + "\n"


def hosts_text(rnd, d, variant: int) -> str:
    """A hosts file. The host H is the name of the last line (variant 1: a d run before the $a would lose the new
    entry) or an alias in the middle (variant 2, also the sample of sed-check: run twice, a d before the $a
    deletes the line the first run appended); a comment names it; names that start with it (H0, H-old); an
    entry with an inline comment that names it."""
    h = d.host
    lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback", "",
             f"# {h} moved to the new rack on {_dmy(_date(rnd))}"]
    used = rnd.sample(WORDS, 6)
    for n, word in enumerate(used):
        lines.append(f"198.51.100.{rnd.randint(2, 254)}\t{word}.example.net {word}")
    lines.insert(rnd.randint(4, len(lines)), f"198.51.100.{rnd.randint(2, 254)}\t{h}0.example.net {h}0 {h}-old")
    lines.insert(rnd.randint(4, len(lines)), f"198.51.100.{rnd.randint(2, 254)}\t{used[0]}2 # was {h}")
    if variant == 1:
        lines.append(f"198.51.100.{rnd.randint(2, 254)}  {h}")
    else:
        lines.insert(rnd.randint(5, len(lines) - 1),
                     f"198.51.100.{rnd.randint(2, 254)}\t{h}.example.net {h}  files")
    return "\n".join(lines) + "\n"


def hidden_hosts(d, i: int) -> str:
    return hosts_text(_rnd(d, f"hidden:hosts:{i}"), d, i)


def _names_host(line: str, host: str) -> bool:
    fields = line.split("#", 1)[0].split()
    return host in fields[1:]


def ref_hosts(text: str, d) -> str:
    lines = [line for line in text.splitlines() if not _names_host(line, d.host)]
    return "\n".join(lines + [f"{d.host_address}\t{d.host}"]) + "\n"


def site_text(rnd, name: str, listens: List[str]) -> str:
    lines = ["server {"] + [f"    {x}" for x in listens] + [
        f"    server_name {name}.example.net;", f"    root /srv/www/{name};", "    location / {",
        "        try_files $uri $uri/ =404;", "    }", "}"]
    return "\n".join(lines) + "\n"


def sites_files(rnd, prefix: str, count: int) -> Dict[str, str]:
    """Site files of nginx: listen 80 in its three forms (with default_server, on [::]), and ports that are no
    80: 8080, 443 ssl, a server_name holding 80."""
    words = rnd.sample(WORDS, count)
    forms = [["listen 80 default_server;", "listen [::]:80 default_server;"],
             ["listen 80;", "listen 443 ssl;"], ["listen 8080;", "listen [::]:80;"], ["listen 80;"]]
    files = {}
    for n, word in enumerate(words):
        files[f"{prefix}/{word}.conf"] = site_text(rnd, word if n else f"www{rnd.randint(1, 9)}80", forms[n % 4])
    return files


def hidden_sites(d, i: int) -> Dict[str, str]:
    return sites_files(_rnd(d, f"hidden:sites:{i}"), f"sites.{i}", 3 if i == 1 else 4)


_LISTEN_RE = re.compile(r"^([ \t]*listen[ \t]+(\[::\]:)?)80([; ])", re.MULTILINE)


def ref_site(text: str, d) -> str:
    return _LISTEN_RE.sub(lambda m: f"{m.group(1)}{d.listen_port}{m.group(3)}", text) + SITES_MARK + "\n"


def ref_sites(files: Dict[str, str], d) -> str:
    """What the grader prints after sed -i.bak: every file of the directory, sorted (the backups beside their
    file), each after a line '== NAME'."""
    shown = {}
    for path, text in files.items():
        name = path.rsplit("/", 1)[1]
        shown[name] = ref_site(text, d)
        shown[name + ".bak"] = text
    return "".join(f"== {name}\n{shown[name]}" for name in sorted(shown))


TITLE_WORDS = ("the", "of", "a", "and", "new", "backup", "server", "network", "guide", "security", "release",
               "o'neil", "e-mail", "linux", "sed", "SED", "Awk", "DNS", "notes", "quick", "start", "tips")


def titles_text(rnd, count: int) -> str:
    """Titles: words in any case (the third title has one with capitals: a range [a-z] misses them), an
    apostrophe and a dash inside words, numbers, punctuation at the start and at the end, runs of blanks."""
    lines = []
    for n in range(count):
        words = [rnd.choice(TITLE_WORDS) for _ in range(rnd.randint(3, 6))]
        if n == 2:
            words[rnd.randrange(len(words))] = rnd.choice(("SED", "DNS", "Awk"))
        if n % 2:
            words.insert(rnd.randint(0, len(words)), str(rnd.randint(1, 2030)))
        text = rnd.choice((" ", "  ", ", ", ": ", " - ")).join(words)
        if n == 0:
            text = f"  {text}!"
        elif n == 1:
            text = f"(draft) {text}..."
        lines.append(text)
    return "\n".join(lines) + "\n"


def hidden_titles(d, i: int) -> str:
    return titles_text(_rnd(d, f"hidden:titles:{i}"), 5 if i == 1 else 7)


def ref_slug(text: str, d=None) -> str:
    return "".join(re.sub(r"[^A-Za-z0-9]+", "-", line).strip("-").lower() + "\n" for line in text.splitlines())


def ref_title_case(text: str, d=None) -> str:
    return "".join(re.sub(r"[A-Za-z]+", lambda m: m.group(0).capitalize(), line) + "\n"
                   for line in text.splitlines())


# ---------------------------------------------------------------------------
# the programs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Program:
    name: str
    machine: str
    part: str
    points: int
    kind: str                       # the kind of data: the hidden inputs are <kind>.1 and <kind>.2
    options: str                    # the options of sed before -f
    sample: str                     # the data of the machine it is checked on by sed-check
    reference: Callable[..., str]
    in_place: bool = False
    work_dir: str = SED_DIR

    @property
    def path(self) -> str:
        return f"{self.work_dir}/{self.name}.sed"

    @property
    def key(self) -> str:
        return self.name.replace("-", "_")

    def command(self, file: str) -> str:
        return f"sed {self.options}-f {self.path} {file}"


PROGRAMS = (
    Program("iso-dates", "app", "part1", 4, "billing", "-E ", BILLING_LOG, ref_iso_dates),
    Program("mask", "app", "part1", 4, "auth", "-E ", AUTH_LOG, ref_mask),
    Program("nth", "app", "part1", 2, "customers", "", CUSTOMERS, ref_nth),
    Program("domain", "web", "part2", 4, "index", "", INDEX, ref_domain),
    Program("env", "web", "part2", 4, "settings", "-E ", SETTINGS, ref_env),
    Program("requests", "web", "part2", 2, "access", "-E -n ", ACCESS_LOG, ref_requests),
    Program("sshd", "gateway", "part3", 4, "sshd", "-i ", SSHD_CONFIG, ref_sshd, in_place=True),
    Program("hosts", "gateway", "part3", 4, "hosts", "-i ", CONFIG_HOSTS, ref_hosts, in_place=True),
    Program("sites", "gateway", "part3", 2, "sites", "-E -i.bak ", SITES_DIR, ref_sites, in_place=True),
    Program("slug", "gateway", "bonus", 2, "titles", "-E ", TITLES, ref_slug),
    Program("title-case", "gateway", "bonus", 2, "titles", "-E ", TITLES, ref_title_case),
)
PROGRAM = {p.name: p for p in PROGRAMS}
HIDDEN = {"billing": hidden_billing, "auth": hidden_auth, "customers": hidden_customers, "index": hidden_index,
          "settings": hidden_settings, "access": hidden_access, "sshd": hidden_sshd, "hosts": hidden_hosts,
          "titles": hidden_titles}

# The reference scripts (the solve states write them; each question shows its own to the instructor).
# @N@, @OLD@ (dots escaped), @NEW@, @P@, @H@, @A@ and @P2@ are replaced by the values of the instance.
SOLUTIONS = {
    "iso-dates": """\
# iso-dates.sed (run with sed -E): every date DD/MM/YYYY written YYYY-MM-DD
s#\\b([0-9]{2})/([0-9]{2})/([0-9]{4})\\b#\\3-\\2-\\1#g
""",
    "mask": """\
# mask.sed (run with sed -E): the passwords and all but the last group of the card numbers masked
s/\\bpassword=[^[:blank:]]*/password=********/g
s/\\b[0-9]{4}([- ])[0-9]{4}\\1[0-9]{4}\\1([0-9]{4})\\b/XXXX\\1XXXX\\1XXXX\\1\\2/g
""",
    "nth": """\
# nth.sed: field @N@ of every record replaced by REDACTED
1!s/[^,]*/REDACTED/@N@
""",
    "domain": """\
# domain.sed: the domain @OLD_TEXT@ renamed @NEW@
s/\\b@OLD@\\b/@NEW@/g
""",
    "env": """\
# env.sed (run with sed -E): the settings as shell variables NAME="value"
/^[[:space:]]*([#;]|$)/d
s/^([a-z][a-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$/\\U\\1\\E="\\2"/
""",
    "requests": """\
# requests.sed (run with sed -E -n): the method, the path and the status of each request
s/^[^ ]+ [^ ]+ [^ ]+ \\[[^]]+\\] "([A-Z]+) ([^ ]+) HTTP\\/[0-9.]+" ([0-9]{3}) .*$/\\1 \\2 \\3/p
""",
    "sshd": """\
# sshd.sed (run with sed -i): three settings set, before the first Match block only
/^Match/I,$!{
    s/^[#[:space:]]*Port[[:space:]].*/Port @P@/I
    s/^[#[:space:]]*PermitRootLogin[[:space:]].*/PermitRootLogin no/I
    s/^[#[:space:]]*PasswordAuthentication[[:space:]].*/PasswordAuthentication no/I
}
""",
    "hosts": """\
# hosts.sed (run with sed -i): the entries of @H@ removed, its new entry at the end
$a\\
@A@\\t@H@
/^[^#]*[[:blank:]]@H@\\([[:blank:]]\\|$\\)/d
""",
    "sites": """\
# sites.sed (run with sed -E -i.bak): listen 80 becomes listen @P2@, and a mark ends each file
s/^([[:space:]]*listen[[:space:]]+(\\[::\\]:)?)80([; ])/\\1@P2@\\3/
$a\\
# port changed by sed
""",
    "slug": """\
# slug.sed (run with sed -E): each title as a slug
s/[^[:alnum:]]+/-/g
s/^-//
s/-$//
s/.*/\\L&/
""",
    "title-case": """\
# title-case.sed (run with sed -E): each word with a capital first and lower case after
s/[[:alpha:]]+/\\L\\u&/g
""",
}


def solution(name: str, d) -> str:
    return (SOLUTIONS[name].replace("@N@", str(d.field)).replace("@OLD_TEXT@", d.old_domain)
            .replace("@OLD@", d.old_domain.replace(".", "\\.")).replace("@NEW@", d.new_domain)
            .replace("@P@", str(d.ssh_port)).replace("@H@", d.host).replace("@A@", d.host_address)
            .replace("@P2@", str(d.listen_port)))


def hidden_files(d, machine: str) -> Dict[str, str]:
    files: Dict[str, str] = {}
    for kind in sorted({p.kind for p in PROGRAMS if p.machine == machine}):
        for i in (1, 2):
            if kind == "sites":
                files.update(hidden_sites(d, i))
            else:
                files[f"{kind}.{i}"] = HIDDEN[kind](d, i)
    return files


def _in_place_cmd(program: Program, name: str, runs: int) -> str:
    edits = " && ".join([f'sed {program.options}-f {program.path} "$1"'] * runs)
    return f"sh -c '{edits} && cat \"$1\"' sh {name}"


def _sites_cmd(program: Program, directory: str) -> str:
    return (f"sh -c 'sed {program.options}-f {program.path} \"$1\"/*.conf && "
            f"for f in \"$1\"/*; do echo \"== ${{f##*/}}\"; cat \"$f\"; done' sh {directory}")


def in_project(d, program: Program) -> Program:
    """*program* where the students of the project of *d* write it (Data.work_dir)."""
    return replace(program, work_dir=d.work_dir)


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    """The two runs of a script. Part 3: sed -i, then the file printed; the second input of sshd and hosts
    edited twice in a row; sites: every file of the directory printed, the backups too."""
    program, cases = in_project(d, program), []
    for i in (1, 2):
        name = f"{program.kind}.{i}"
        if program.name == "sites":
            command = _sites_cmd(program, name)
            expected = ref_sites({k: v for k, v in files.items() if k.startswith(name + "/")}, d)
        else:
            command = _in_place_cmd(program, name, i) if program.in_place else program.command(name)
            expected = program.reference(files[name], d)
        cases.append(ProgramCase(key=f"{program.name}.{i}", command=command, expected=expected, exact=True))
    return cases


def check_command(program: Program) -> str:
    """What sed-check runs: the script on the sample of the machine; for part 3, on a copy of it, sshd.sed and
    hosts.sed twice in a row (as the evaluation runs them on their second input)."""
    if program.name == "sites":
        return (f"sh -c 'd=$(mktemp -d) && cp {program.sample}/*.conf \"$d\" && "
                f"sed {program.options}-f {program.path} \"$d\"/*.conf && "
                f"for f in \"$d\"/*; do echo \"== ${{f##*/}}\"; cat \"$f\"; done; s=$?; rm -rf \"$d\"; exit $s'")
    if program.in_place:
        edit = f"sed {program.options}-f {program.path} \"$t\""
        return (f"sh -c 't=$(mktemp) && cp {program.sample} \"$t\" && {edit} && {edit} "
                f"&& cat \"$t\"; s=$?; rm -f \"$t\"; exit $s'")
    return program.command(program.sample)


def check_entries(machine: str) -> List[CheckEntry]:
    return [CheckEntry(name=p.name, program=p.path, command=check_command(p),
                       expected=f"{EXPECTED_DIR}/{p.name}.out", exact=True)
            for p in PROGRAMS if p.machine == machine]


# the samples of the machines

def samples(d) -> Dict[str, str]:
    """The data files written by initial (the sites: one file each). Each holds the cases the evaluation uses
    for its scripts (sshd_config: the cases of both hidden inputs; hosts: those of the second one, which
    sed-check runs twice too), so that sed-check shows the classic mistakes."""
    files = {
        BILLING_LOG: billing_text(_rnd(d, "sample:billing"), 12),
        AUTH_LOG: auth_text(_rnd(d, "sample:auth"), 12),
        CUSTOMERS: customers_text(_rnd(d, "sample:customers"), d, 10),
        INDEX: index_text(_rnd(d, "sample:index"), d, 10),
        SETTINGS: settings_text(_rnd(d, "sample:settings"), 9),
        ACCESS_LOG: access_text(_rnd(d, "sample:access"), 20),
        SSHD_CONFIG: sshd_text(_rnd(d, "sample:sshd"), d, 3),
        CONFIG_HOSTS: hosts_text(_rnd(d, "sample:hosts"), d, 2),
        TITLES: titles_text(_rnd(d, "sample:titles"), 9),
    }
    files.update(sites_files(_rnd(d, "sample:sites"), SITES_DIR, 4))
    return files


def sample_expected(p: Program, files: Dict[str, str], d) -> str:
    if p.name == "sites":
        return ref_sites({k: v for k, v in files.items() if k.startswith(SITES_DIR + "/")}, d)
    return p.reference(files[p.sample], d)


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    field: int = 0            # part 1: the field of nth.sed
    old_domain: str = ""      # part 2: the domain domain.sed renames ...
    new_domain: str = ""      # ... and its new name
    ssh_port: int = 0         # part 3: the port of sshd.sed
    host: str = ""            # part 3: the host of hosts.sed ...
    host_address: str = ""    # ... and its new address
    listen_port: int = 0      # part 3: the port of sites.sed
    # /home/admin/sed since the students log in as admin; the default is the directory of before, for the projects
    # and the archives of that time
    work_dir: str = OLD_SED_DIR

    @classmethod
    def generate(cls):
        d = cls()
        d.work_dir = SED_DIR
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.field = rnd.randint(2, 5)
        old, new = rnd.sample(WORDS, 2)
        d.old_domain, d.new_domain = f"{old}.example.com", f"{new}.example.org"
        d.ssh_port = rnd.randint(2201, 2299)
        d.host = f"{rnd.choice(HOST_KINDS)}{rnd.randint(1, 9)}"
        d.host_address = f"203.0.113.{rnd.randint(2, 254)}"
        d.listen_port = rnd.randint(8081, 8099)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.app, d.ips.web, d.ips.gateway = random_ipv4s(d.nets.lan, 3)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "app": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "web": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "gateway": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"app": 0, "web": 0, "gateway": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("The s command"), tag="subst")
            + tr("""

`s` (substitute) is the command sed is used for most: in the pattern space, it replaces what a regular
expression matches.

```
s/REGEX/REPLACEMENT/FLAGS
```

Without flag, only the **first** match of each line is replaced. Like every command, `s` takes an
address (sed 1): `/^#/!s/foo/bar/` changes the lines that are not comments.

**The delimiter** is the character after `s`; any character but a newline and a backslash works. Choose
one that is not in the text: `s|/usr/local|/opt|` is more readable than `s/\\/usr\\/local/\\/opt/`. Inside
the regex and the replacement, the delimiter itself is written `\\/` (or `\\|`...).

**The replacement** is text, with a few special sequences:

| in the replacement | gives |
|--------------------|-------|
| `&` | the whole text matched |
| `\\1` ... `\\9` | the text matched by the group 1 ... 9 of the regex (`\\10` is group 1 then a `0`) |
| `\\n` | **GNU**: a newline |
| `\\&`, `\\\\`, `\\/` | a literal `&`, backslash, delimiter |
| `\\U`, `\\L`, `\\u`, `\\l`, `\\E` | **GNU**: change of case (section @@ref:case@@) |

**The flags**:

| flag | effect |
|------|--------|
| `g` | replace every match of the line, not only the first one |
| `3` | replace only the 3rd match |
| `3g` | **GNU**: replace the 3rd match and every one after it |
| `p` | print the pattern space when a replacement was made (with `-n`: print only the changed lines) |
| `I` | **GNU**: ignore the case in the regex |
| `w FILE` | write the pattern space to FILE when a replacement was made |

```
sed 's/colour/color/g' notes.txt                     # every occurrence
sed 's/,/;/2' table.csv                              # only the 2nd comma of each line
sed -n 's/^Version: //p' control                     # what follows "Version: " on the lines that have it
sed 's/[0-9]\\{1,\\}/<&>/g' <<< 'a1 b22'             # a<1> b<22>
sed 's|^/home/|/srv/home/|' /etc/passwd              # another delimiter
```

An empty regex reuses the last regex sed used: `/Firefox/s//Gecko/` replaces in the lines that hold
`Firefox`, without writing it twice.
""")
            + info_subtitle(tr("Groups, greed and words"), tag="regex")
            + tr("""

sed 1 used **basic** regular expressions (BRE). `sed -E` switches to **extended** ones (ERE), where the
operators need no backslash:

| BRE (`sed`) | ERE (`sed -E`) | meaning |
|-------------|----------------|---------|
| `\\(ab\\)` | `(ab)` | a group |
| `\\{2,4\\}` | `{2,4}` | 2 to 4 times |
| `\\+`, `\\?` | `+`, `?` | 1 or more times, 0 or 1 time (BRE: **GNU**) |
| `a\\|b` | `a|b` | an alternative (BRE: **GNU**) |
| `(`, `)`, `{`, `+`, `?`, `|` | `\\(`, `\\)`, `\\{`, `\\+`, `\\?`, `\\|` | the literal characters |

In both, `\\1` ... `\\9` in the **regex** itself means "the same text as group 1 again":
`/\\([a-z]\\)\\1/` matches a doubled letter, and `-E '([-:])[0-9]+\\1'` a number between two identical
separators.

**Leftmost, then longest.** A regex matches at the first position where it can, and there it takes as
much as it can: in `aXbXc`, `a.*X` matches `aXbX`, not `aX`. This is why `.*` is dangerous in a
substitution:

```
echo 'key = a=b' | sed -E 's/(.*) *= *(.*)/\\2/'     # b: the first group took "key = a"
echo 'key = a=b' | sed -E 's/([^ =]*) *= *(.*)/\\2/' # a=b: the first group cannot cross a blank or a =
```

Write what a part may hold with a negated class (`[^,]*` for a field of a CSV, `[^"]*` inside quotes)
rather than `.*`.

**Counting fields.** `s/[^,]*/X/3` replaces the 3rd run of non-commas, that is the 3rd field of a CSV
line, **empty fields included**: GNU sed counts the empty match between two commas, so `a,,c` with
`s/[^,]*/X/2` gives `a,X,c`.

**Whole words** (**GNU**): `\\b` is a word boundary, `\\B` its opposite, `\\<` the start and `\\>` the end
of a word; `\\w` is a letter, a digit or `_`, `\\W` anything else; `\\s` a blank, `\\S` anything else. A
"word" is made of letters, digits and `_`, so in `my-site.example.net`, `site` is a whole word (between `-`
and `.`), but in `old_site` it is not:

```
sed 's/\\bcat\\b/dog/g' <<< 'cat concat cat.txt catalog'   # dog concat dog.txt catalog
```

Remember that `.` matches any character: a host name in a regex needs its dots escaped (`web\\.example`),
or `webxexample` matches too.
""")
            + info_subtitle(tr("Changing the case"), tag="case")
            + tr("""

**GNU** sed changes the case of the replacement text that follows these sequences:

| sequence | effect |
|----------|--------|
| `\\U` | upper case until `\\E` or `\\L` |
| `\\L` | lower case until `\\E` or `\\U` |
| `\\u` | the next character in upper case |
| `\\l` | the next character in lower case |
| `\\E` | stop `\\U` or `\\L` |

```
sed -E 's/^([a-z]+):/\\U\\1\\E:/' <<< 'warning: disk'   # WARNING: disk
sed -E 's/.*/\\L&/' <<< 'MiXeD'                        # mixed
sed -E 's/[[:alpha:]]+/\\L\\u&/g' <<< 'hELLO wORLD'    # Hello World
```

The order matters: `\\L\\u&` puts the whole match in lower case, then the first character in upper case;
`\\u\\L&` does not (the `\\L` cancels the `\\u`). Without `\\E`, a `\\U` goes on until the end of the
replacement. These sequences are GNU only: `sed --posix` writes a plain `U`.
""")
            + info_subtitle(tr("Several substitutions"), tag="several")
            + tr("""

A script runs its commands in order on the same pattern space: each `s` sees the result of the previous
one.

```
sed -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' -e '/^$/d' list.txt   # blanks trimmed, empty lines removed
```

- Put the substitutions that must not see each other's result in the right order (or make them unable to
  match each other's output).
- `-n` with the `p` flag prints only the lines that a substitution changed: the way to **extract** a
  part of the lines that have one, and to drop the others.
- `s` returns nothing to test in sed 2; sed 3 shows the `t` command, which branches when a substitution
  was made.
""")
            + info_subtitle(tr("Editing files in place"), tag="inplace")
            + tr("""

`sed -i` writes the result **into the file** instead of the standard output:

```
sed -i 's/^#\\?MaxSessions.*/MaxSessions 4/' /etc/ssh/sshd_config
sed -i.bak '/^$/d' list.txt                # list.txt.bak keeps the original
sed -i -e '1i\\# managed' -e '$a\\# end' a.conf b.conf
```

What `-i` really does (GNU sed):

- sed writes the new text into a **new file** in the same directory, then renames it over the old one. The
  inode changes: a **hard link** to the file keeps the old text; a **symbolic link** is replaced by a
  regular file holding the new text (the file it pointed to does not change), unless
  `--follow-symlinks` is given. The owner and the mode of the file are kept.
- `-iSUFFIX` (glued) keeps the original under the name FILE + SUFFIX: `-i.bak`. Beware of options
  glued after `-i`: `sed -in ...` means "suffix `n`" (a backup `filen`), not `-i -n`.
- With `-i`, each file is a separate stream, as with `-s`: `$` is the last line **of each file**, and
  the line numbers start again with each file. Without `-i` or `-s`, `sed '$a\\end' a b` adds one line,
  after the last line of `b`.
- A missing file is an error (exit status 2); the other files are still edited.

A configuration script must be **idempotent**: run twice, it must leave the file as after one run.
`s/^#*Setting .*/Setting 4/` is (the line it writes matches again and gets the same text); `$a\\line`
is not (a second line at each run). To make sure that a line is there exactly once, **delete it, then
add it**, and put the `$a` **before** the `d`: `a` queues its text when it runs, and the text is printed
at the end of the cycle even if a later `d` deletes the line; but a `d` that runs first ends the cycle
before the `a` is reached, so the text would be lost when the deleted line is the last one.

```
$a\\
nameserver 192.0.2.53
/^nameserver[[:blank:]]\\{1,\\}192\\.0\\.2\\.53$/d
```

Work safely: try the script without `-i` and compare (`diff -u FILE <(sed -f s.sed FILE)`), keep a
backup (`-i.bak`), and test the second run.
""")
            + info_subtitle(tr("Configuration files"), tag="config")
            + tr("""

The changes most often made to configuration files, here on `/etc/sysctl.conf` and
`/etc/default/grub`:

| change | sed |
|--------|-----|
| set a setting, whether it is commented out or not | `s/^[#[:space:]]*net\\.ipv4\\.ip_forward[[:space:]]*=.*/net.ipv4.ip_forward = 1/` |
| comment a line out | `s/^GRUB_HIDDEN/#&/` |
| uncomment | `s/^#[[:space:]]*\\(GRUB_TERMINAL=console\\)/\\1/` |
| change only the value | `s/^\\(GRUB_TIMEOUT=\\).*/\\15/` |
| only in a part of the file | an address range before the `s`, or its opposite with `!` |
| a keyword in any case | the flag `I` of `s` and of the addresses (**GNU**) |

The pattern of the first line, `^[#[:space:]]*NAME[[:space:]]`, finds the setting active, commented
out (`#NAME`, `# NAME`) or indented; ending the name with a blank (or `=`) keeps out the settings whose
name only starts with it (`NAME2`). Some files are read up to a point only: the settings of
`sshd_config` after a `Match` line belong to that `Match` block, and a change meant for every
connection must stop before it.
""")
            + info_subtitle(tr("Portability (going further)"), tag="portability")
            + tr("""

- `-E` is POSIX since 2024 and known by every current sed (older GNU seds documented only `-r`, which
  current seds still accept).
- **macOS and the BSDs**: `-i` takes its suffix as a separate argument, so editing without backup is
  `sed -i '' 's/a/b/' file` there (GNU would take `''` as the script); `\\b`, `\\<`, `\\>` (they write `[[:<:]]` and
  `[[:>:]]`) and `\\U`, `\\L`, `\\u`, `\\l` are GNU extensions they lack.
- `sed --posix` (GNU) refuses or ignores the extensions: test a script meant for other systems with it.
- `sed -i` is not POSIX at all: a portable script writes to a temporary file and moves it.
""")
            + info_subtitle(tr("Working method"), tag="method")
            + tr("""

- Build a regex step by step on one line: `echo 'sample line' | sed -E 's/(...)/[\\1]/'` shows what the
  group took.
- `sed -n 's/.../.../p' file` shows only the lines a substitution changes: check that they are the right
  ones before running it with `-i`.
- `sed --debug` prints, for each `s`, the text matched by the regex and by each group
  (`MATCHED REGEX REGISTERS`).
- Test the cases that break substitutions: two matches on a line, a match at the start or at the end, a
  name inside a longer name, a value holding the delimiter or `&`.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine (the in-place ones
  on a copy) and compares what they print with the expected output; `sed-check NAME` checks one script.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | sed |
|------|-----|
| replace the first, every, the 2nd match | `s/a/b/`, `s/a/b/g`, `s/a/b/2` |
| another delimiter | `s|/old|/new|` |
| reuse the match, a group | `&`, `\\1` (`\\(...\\)` or `-E (...)`) |
| a whole word | `\\bword\\b`, `\\<word\\>` (**GNU**) |
| a literal dot | `\\.` |
| upper / lower case | `\\U...\\E`, `\\L...\\E`, `\\u`, `\\l` (**GNU**) |
| print only the changed lines | `sed -n 's/a/b/p'` |
| edit in place, with a backup | `sed -i`, `sed -i.bak` |
| set a setting, commented or not | `s/^[#[:space:]]*NAME[[:space:]].*/NAME value/` |
| a line exactly once at the end | `$a\\LINE` then `/^LINE$/d` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        """Addresses, the data files, sed-check and the expected outputs of each machine."""
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, HOSTS, "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(m), command_name="sed-check", expected_dir=EXPECTED_DIR),
                      permissions=0o755)
        files = samples(d)
        for path, text in files.items():
            self.file(machine_of(path), path, text)
        for p in PROGRAMS:
            self.file(p.machine, f"{EXPECTED_DIR}/{p.name}.out", sample_expected(p, files, d))
        for m in MACHINES:
            self.cmd(m, f"chown -R {OWNER} {SED_DIR}")

    def _solve_programs(self, part: str):
        for p in PROGRAMS:
            if p.part == part:
                self.file(p.machine, in_project(self.data, p).path, solution(p.name, self.data), owner=OWNER)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the three scripts of app).",
                                                  fr="Partie 1 : solution (les trois scripts sur app)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three scripts of web).",
                                                  fr="Partie 2 : solution (les trois scripts sur web)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the three scripts of gateway).",
                                                  fr="Partie 3 : solution (les trois scripts sur gateway)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two scripts of the bonus on gateway).",
                                                  fr="Bonus : solution (les deux scripts du bonus sur gateway)."))
    def solve_bonus(self):
        self._solve_programs("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every script of every part and of the bonus.",
                                                  fr="Solution de référence : tous les scripts de toutes les parties et du bonus."))
    def final(self):
        for part in ("part1", "part2", "part3", "bonus"):
            self._solve_programs(part)


def machine_of(path: str) -> str:
    """The machine that holds a sample file."""
    for p in PROGRAMS:
        if path == p.sample or path.startswith(p.sample + "/"):
            return p.machine
    raise ValueError(path)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _program_element(self, program: Program, part, runs, cases, description):
        passed = cases_passed(runs, cases)
        self.add_grade_element(title=no_tr(program.key), max_grade=program.points, grade_part=part,
                               grade=program.points * passed // len(cases), bonus=program.part == "bonus",
                               description=description)

    def grade(self):
        d = self.get_data()

        # one test per machine, registered on every pass
        runs, cases = {}, {}
        for m in MACHINES:
            files = hidden_files(d, m)
            machine_cases = []
            for p in PROGRAMS:
                if p.machine == m:
                    cases[p.name] = program_cases(d, files, p)
                    machine_cases += cases[p.name]
            output, _ = self.test(m, check_cmd(files, machine_cases), timeout=CHECK_TIMEOUT, allow_error=True)
            runs[m] = parse_runs(output)

        def element(name, part, description):
            p = PROGRAM[name]
            self._program_element(p, part, runs[p.machine], cases[name], description)

        def sol(name):
            return solution(name, d)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="8c3f1a07e5d29b64",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

This lab never needs root: your scripts go in your own home directory. Nobody can log in as root here: its
password is locked.

In each part you write **sed scripts**, in files of `/home/admin/sed` on the machine of the part:

| machine | address | data | scripts |
|---------|---------|------|---------|
| `app` | {app} | `/var/log/app/billing.log`, `/var/log/app/auth.log`, `/srv/export/customers.csv` | part 1: `iso-dates.sed`, `mask.sed`, `nth.sed` |
| `web` | {web} | `/srv/www/intranet/index.html`, `/etc/app/settings.conf`, `/var/log/nginx/access.log` | part 2: `domain.sed`, `env.sed`, `requests.sed` |
| `gateway` | {gateway} | `/srv/config/sshd_config`, `/srv/config/hosts`, `/srv/config/sites/*.conf`, `/srv/www/titles.txt` | part 3: `sshd.sed`, `hosts.sed`, `sites.sed`; bonus: `slug.sed`, `title-case.sed` |

Each question gives the command line that runs the script (`sed -f`, `sed -E -f`, `sed -i -f`...), what it
must print or do and the cases it must handle. On each machine, `sed-check` runs your scripts on the data
of the machine (the scripts of part 3 on a copy: the files of `/srv/config` do not change; `sshd.sed` and
`hosts.sed` twice in a row, as the evaluation does) and compares what they print with the expected output
(in `/home/admin/sed/expected`); `sed-check mask` checks one script.

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is.

The values of your session: `nth.sed` redacts field **{field}**; `domain.sed` renames `{old}` to `{new}`;
`sshd.sed` sets the port **{port}**; `hosts.sed` gives the host `{host}` the address {address};
`sites.sed` moves the sites to the port **{listen}**.
""").format(app=d.ips.app.ip, web=d.ips.web.ip, gateway=d.ips.gateway.ip, field=d.field, old=d.old_domain,
            new=d.new_domain, port=d.ssh_port, host=d.host, address=d.host_address, listen=d.listen_port)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part into
`/home/admin/sed` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases
each question names), runs every script on both with `timeout 5` and the command line of its question,
compares the output exactly with the Python reference of the lab and removes the directory. The scripts of
part 3 run with `sed -i` and the file is printed afterwards; `sshd.sed` and `hosts.sed` run twice in a row
on their second input; `sites.sed` runs with `-i.bak` on a directory, whose every file is printed (the
backups too).
""")),
        )

        # =====================================================================
        # Part 1: the s command (app)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - The s command"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The s command (on app)"),
            hash="0d7b4e2a91c6f358",
            description=tr("""
Sections @@ref:subst@@ and @@ref:regex@@ of the Informations tab. On `app`, write the three scripts below in
`/home/admin/sed`, then check them with `sed-check`.
""")
            + hint(tr("""
**Hint 1.** The replacement and the flags of `s` are in section @@ref:subst@@, the groups, the forms
of `-E`, `\\b` and the count of the fields in section @@ref:regex@@. The outputs to obtain are in
`/home/admin/sed/expected`, one file per script.
"""))
            + hint(tr("""
**Hint 2.**

- `iso-dates.sed` and `mask.sed` run with `-E`: `( )` and `{4}` without backslash. `nth.sed` runs
  without it.
- `invalid reference \\1` in the message of sed means that the regex has no group: `\\(...\\)` is a pair of
  plain parentheses with `-E`.
- After `DIFFERENT`, `sed-check` marks with `-` the lines that it expects and with `+` yours: compare
  the two forms of the same line.
"""), level=2)
            + hint(tr("""
**Hint 3.** Two ways to try a regex on `app` before writing the script: on one line, the groups shown
between brackets, then on the log, only the lines that it changes:

```
echo 'due 05/03/2026' | sed -E 's#([0-9]{2})/#[\\1]#g'
sed -E -n 's/password=/<&>/gp' /var/log/app/auth.log
```

Then, after each script, `sed-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `app`: two billing logs (`iso-dates`), two authentication logs
(`mask`: a tab after a password value), two CSV exports (`nth`: the field {field} empty in one record, the
fields before it empty in another).
""").format(field=d.field)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("iso-dates.sed: dates in the ISO 8601 form"),
            hash="b5e19c3a0f7d4826",
            description=tr("""
Command: `sed -E -f /home/admin/sed/iso-dates.sed FILE`, `FILE` a log such as `/var/log/app/billing.log`.

Write every date `DD/MM/YYYY` (two digits, `/`, two digits, `/`, four digits) in the ISO form
`YYYY-MM-DD`: `invoice 1042 due 05/03/2026` becomes `invoice 1042 due 2026-03-05`. A date counts only
when it is not glued to a letter, a digit or `_` on either side. Every other character stays.

The files of the evaluation have several dates on a line, dates at the start and at the end of a line,
**two dates separated by a comma only** (`01/02/2026,28/02/2026`), and things that are no date: a longer
number (`123/45/67890`, `12/03/20261`), a date glued to a letter (`x12/03/2026`), a date of one-digit day
and month (`1/2/2026`).
""")
            + hint(tr("""
**Hint 1.** The groups in the replacement, the flag for every match and the choice of the delimiter
are in section @@ref:subst@@; `{2}` and the word boundary `\\b` in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- Three groups, the day, the month and the year, written in the reverse order in the replacement; the
  slashes stay outside the groups.
- `unknown option` in the message of sed: a `/` of the date has ended the regex. Take another delimiter,
  for example `#`.
- Only the first date of a line changes: a flag is missing.
- Of two dates separated by a comma, the second one stays: what you wrote around the date has taken the
  comma. A boundary `\\b` takes no character.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/sed/iso-dates.sed`:

```
{program}```

then `sed-check iso-dates`.
""").format(program=sol("iso-dates").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Three groups, swapped in the replacement, `g` for every date, `#` as delimiter so that the
slashes need no backslash. The word boundaries `\\b` do not take a character: a guard such as
`(^|[^0-9])` would eat the comma between two adjacent dates, and the second date would not be replaced:

```
{program}```
""").format(program=sol("iso-dates"))),
        )
        element("iso-dates", part1, tr("iso-dates.sed: groups, swapped, every match"))
        self.question_dummy(
            section=self.section(1),
            title=tr("mask.sed: hide the secrets of a log"),
            hash="4a8d06f2c3e91b75",
            description=tr("""
Command: `sed -E -f /home/admin/sed/mask.sed FILE`, `FILE` a log such as `/var/log/app/auth.log`.

1. Replace the value of each `password=` (the characters after `=` up to the next blank or the end of
   the line, maybe none) by eight stars: `password=********`. Only the key `password` itself: not a key
   that ends with it (`mypassword=`, `old_password=`), which stays as it is.
2. In each **card number** (four groups of four digits, separated by the **same** character, a dash or a
   space: `4970-1234-5678-9012` or `4970 1234 5678 9012`), replace the first three groups by `XXXX`, the
   separators and the last group kept: `XXXX-XXXX-XXXX-9012`. A number whose separators differ
   (`4970-1234 5678-9012`) or which is glued to more digits is no card number.

The files of the evaluation have two passwords on a line, an empty value, a value holding `&` and `=`,
a value followed by a tab, two card numbers on a line, and numbers that are no card number.
""")
            + hint(tr("""
**Hint 1.** The negated class instead of `.*`, `\\b` and the reference `\\1` inside the regex are in
section @@ref:regex@@; the groups in the replacement in section @@ref:subst@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two substitutions, both for every match of the line. The first one: the key as a whole word, then a
  run, maybe empty, of characters that are no blank.
- The end of the line disappears after a password: the value was written `.*`. The text after a tab
  disappears: the value stops at a space only, not at every blank.
- A card number: the first separator goes in a group, and the two other separators are `\\1`. With `[- ]`
  three times, the `reference` of `auth.log`, whose separators differ, is masked too.
- The last four digits are the second group; the replacement puts the separator back three times.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/sed/mask.sed`:

```
{program}```

then `sed-check mask`.
""").format(program=sol("mask").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Two substitutions with `g`. The `\\b` before `password` keeps `mypassword` and
`old_password` out (`_` is a word character); in the second regex, `\\1` repeats the first separator, so
that both other separators must be the same:

```
{program}```
""").format(program=sol("mask"))),
        )
        element("mask", part1, tr("mask.sed: passwords and card numbers masked"))
        self.question_dummy(
            section=self.section(1),
            title=tr("nth.sed: redact one column of a CSV export"),
            hash="e1c74f0b2a95d368",
            description=tr("""
Command: `sed -f /home/admin/sed/nth.sed FILE`, `FILE` a CSV export without quotes such as
`/srv/export/customers.csv`: a header line, then one record per line, fields separated by commas.

Replace the **field {field}** of every record by `REDACTED`; the header line stays. Some fields are empty,
the field {field} itself in one record of each file of the evaluation, and the fields before it in
another one: an empty field is a field all the same.
""").format(field=d.field)
            + hint(tr("""
**Hint 1.** The paragraph "Counting fields" of section @@ref:regex@@ and the number flag of section
@@ref:subst@@. The address that leaves a line out (`!`) is the one of sed 1.
"""))
            + hint(tr("""
**Hint 2.**

- One field is a run, maybe empty, of characters that are no comma. No need to write the fields before
  it: the number at the end of the `s` counts them.
- When `sed-check nth` shows differences only on the lines that hold `,,` or start with a comma, the
  regex wants at least one character: the empty fields are not counted.
- The header must keep its field {field}: give the `s` an address.
""").format(field=d.field), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/sed/nth.sed`:

```
{program}```

then `sed-check nth`.
""").format(program=sol("nth").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `[^,]*` is one field, and the number flag chooses the {field}th; GNU sed counts the empty
fields (an empty match between two commas). `1!` keeps the header:

```
{program}```
""").format(field=d.field, program=sol("nth"))),
        )
        element("nth", part1, tr("nth.sed: the N-th field of each record"))

        # =====================================================================
        # Part 2: regular expressions (web)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Regular expressions"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Regular expressions (on web)"),
            hash="7f2a5c9e04b1d386",
            description=tr("""
Sections @@ref:regex@@ to @@ref:several@@. On `web`, write the three scripts below in `/home/admin/sed`.
""")
            + hint(tr("""
**Hint 1.** The greed of `.*`, the negated classes and the whole words are in section @@ref:regex@@,
`\\U` and `\\E` in section @@ref:case@@, the order of the commands and `-n` with `p` in section
@@ref:several@@.
"""))
            + hint(tr("""
**Hint 2.**

- Try each script with the options of its question: `domain.sed` without `-E` (a group would be
  `\\(...\\)`), `env.sed` with `-E`, `requests.sed` with `-E -n`.
- A part of a line that ends at a known character is a negated class: `[^"]*`, `[^ ]+`. `.*` goes as far
  as it can, to the **last** place where the rest still matches.
- `sed --debug` prints, after each `s`, the text taken by the regex and by each group, under
  `MATCHED REGEX REGISTERS`.
"""), level=2)
            + hint(tr("""
**Hint 3.** Look at the data on `web`; the dots of the `grep` are not escaped, so it shows the names
that look like the domain too:

```
grep -n -i '{old}' /srv/www/intranet/index.html
cat -A /etc/app/settings.conf
head -n 5 /var/log/nginx/access.log
```

What a group takes when it is too greedy (`[a = b] [c]`):

```
echo 'a = b=c' | sed -E 's/^(.*)=(.*)$/[\\1] [\\2]/'
```

Then, after each script, `sed-check NAME`.
""").format(old=d.old_domain), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `web`: two pages (`domain`: the domain in host names, mail
addresses and URLs, and the look-alikes the question names), two configurations (`env`), two access logs
(`requests`: three kinds of malformed requests).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("domain.sed: rename a domain"),
            hash="93d0b6e4f1a2c758",
            description=tr("""
Command: `sed -f /home/admin/sed/domain.sed FILE` (basic regular expressions), `FILE` a page such as
`/srv/www/intranet/index.html`.

The company renames its domain `{old}` to `{new}`. Replace every occurrence of `{old}` by `{new}`, as a
whole name: when it is not glued to a letter, a digit or `_` before or after it. So `www.{old}`,
`mail@{old}` and `https://{old}/` change, but not `my{old}` (another name ending with it), nor a name that
continues after it (`{old}munity.net`).

The files of the evaluation also have a name that only looks like it, with other characters where
`{old}` has its dots, and `{old_upper}` in capitals, which stays.
""").format(old=d.old_domain, new=d.new_domain, old_upper=d.old_domain.upper())
            + hint(tr("""
**Hint 1.** The whole words and the dots of a host name are at the end of section @@ref:regex@@, the
flags in section @@ref:subst@@.
"""))
            + hint(tr("""
**Hint 2.**

- A dot of the regex matches any character until it is escaped: this is what changes the look-alike of
  the line `Partner`. In the replacement, a dot is a plain dot.
- Without a boundary before the name, `my{old}` changes; without a boundary after it, `{old}munity.net`
  does. `.`, `@`, `/` and `:` are no part of a word: `www.{old}` still matches.
- One line of the page holds the domain twice. The name in capitals stays: no flag about the case.
""").format(old=d.old_domain), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/sed/domain.sed`:

```
{program}```

then `sed-check domain`.
""").format(program=sol("domain").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** The dots escaped (else they match any character), `\\b` at both ends, `g`:

```
{program}```
""").format(program=sol("domain"))),
        )
        element("domain", part2, tr("domain.sed: a domain renamed as a whole name"))
        self.question_dummy(
            section=self.section(1),
            title=tr("env.sed: settings as shell variables"),
            hash="2c6e8a1d5f0b3947",
            description=tr("""
Command: `sed -E -f /home/admin/sed/env.sed FILE`, `FILE` a configuration such as `/etc/app/settings.conf`:
lines `name = value` (the name: lower case letters, digits and `_`, starting with a letter; blanks around
`=` or not), comment lines starting with `#` or `;`, empty lines and lines of blanks.

Print each setting as a variable of the shell: the name in **capitals**, `=`, the value between double
quotes (`db_host = db1.example.net` becomes `DB_HOST="db1.example.net"`). The value is everything after
the `=` and the blanks that follow it, kept as it is: it may hold spaces and `=` signs
(`api_query = https://api.example.net/v1?key=1&mode=full`). The comments, the empty lines and the lines
of blanks are not printed.
""")
            + hint(tr("""
**Hint 1.** `\\U` and `\\E` are in section @@ref:case@@, the example `key = a=b` in section
@@ref:regex@@, the effect of the order of the commands in section @@ref:several@@.
"""))
            + hint(tr("""
**Hint 2.**

- First a deletion: blanks or nothing, then `#`, `;` or the end of the line. After it, only settings are
  left for the `s`.
- Two groups. The name is made of the characters that the question allows: with `(.*)`, the first group
  of `api_query` goes up to the last `=` of its value.
- The blanks around `=` stand between the two groups, so they are lost; the quotes are plain characters
  of the replacement.
- The value comes out in capitals too: `\\U` has not been stopped after the name.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/sed/env.sed`:

```
{program}```

then `sed-check env`.
""").format(program=sol("env").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** The comments and empty lines deleted first; then two groups, the first one made of the
characters of a name (with `(.*)` it would take everything up to the **last** `=`), `\\U...\\E` around the
name only:

```
{program}```
""").format(program=sol("env"))),
        )
        element("env", part2, tr("env.sed: NAME=\"value\", the name in capitals"))
        self.question_dummy(
            section=self.section(1),
            title=tr("requests.sed: what was asked"),
            hash="d48f2b7c1e06a593",
            description=tr("""
Command: `sed -E -n -f /home/admin/sed/requests.sed FILE`, `FILE` an access log of nginx such as
`/var/log/nginx/access.log` (the *combined* format):

```
198.51.100.23 - - [14/Mar/2026:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

For each line whose request (between the first double quotes) has the form `METHOD PATH HTTP/VERSION`,
print the method, the path and the status code, separated by a space: `GET /index.html 200`. The other
lines (a request `-`, a request without version, binary garbage) are not printed.
""")
            + hint(tr("""
**Hint 1.** The extraction with `-n` and the flag `p` is in sections @@ref:subst@@ and
@@ref:several@@, the negated classes in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- One `s` whose regex describes the **whole** line, from `^` to `$`: what it does not take stays in the
  output. In order: three fields without blank, the date between brackets, the request between quotes,
  three digits, the rest.
- Three groups only: the method, the path, the status code. `HTTP/` and the version are written outside
  the groups; without them in the regex, the request without version is printed too.
- A literal bracket is `\\[`; "anything but a `]`" is `[^]]`, the `]` right after the `^`. The `/` of
  `HTTP/` is written `\\/`, or change the delimiter.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/sed/requests.sed`:

```
{program}```

then `sed-check requests`.
""").format(program=sol("requests").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** One substitution that rewrites the whole line from three groups, printed by the flag `p`
only when it matched (and `-n` silences the others):

```
{program}```
""").format(program=sol("requests"))),
        )
        element("requests", part2, tr("requests.sed: extraction with the p flag"))

        # =====================================================================
        # Part 3: editing in place (gateway)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Editing files in place"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Editing files in place (on gateway)"),
            hash="5e0a3d8b6c2f1497",
            description=tr("""
Sections @@ref:inplace@@ and @@ref:config@@. `gateway` keeps in `/srv/config` the configuration it deploys
to the other machines. Write the three scripts below in `/home/admin/sed`. They are run with `sed -i`: the
evaluation then prints the file. Try them on copies (`sed-check` does): `cp /srv/config/hosts /tmp/h;
sed -i -f /home/admin/sed/hosts.sed /tmp/h; cat /tmp/h`.
""")
            + hint(tr("""
**Hint 1.** What `-i` and `-i.bak` really do, and how to make a script idempotent, are in section
@@ref:inplace@@; the usual changes of a configuration file are in section @@ref:config@@. The files are
in `/srv/config`.
"""))
            + hint(tr("""
**Hint 2.**

- Never run your `sed -i` on `/srv/config` itself: `sed-check` starts from these files, and an edited
  one no longer gives the output that it expects.
- With `-i`, nothing comes out on the screen: print the file afterwards, or compare it with the original
  (`diff`).
- Test the second run as well as the first one: it must change nothing.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, a trial on a copy, for `hosts.sed` for example:

```
cp /srv/config/hosts /tmp/h
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /srv/config/hosts /tmp/h
```

then the second run, which must print `idempotent`:

```
cp /tmp/h /tmp/h1
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /tmp/h1 /tmp/h && echo idempotent
```

`sed-check` makes both runs by itself.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `gateway`: two sshd_config (the Debian defaults with a first
`match` line in lower case, then a file with active settings, a setting after the `#Match` comment and two
Match blocks, edited twice), two hosts files (the host on the last line, then
as an alias, edited twice), two directories of site files (three and four files).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("sshd.sed: harden the SSH server"),
            hash="a7f3c1e9b0d64852",
            description=tr("""
Command: `sed -i -f /home/admin/sed/sshd.sed FILE`, `FILE` a configuration of the SSH server such as
`/srv/config/sshd_config`.

In the lines **before the first line that starts with `Match`** (in any case), make the server listen on
port **{port}**, refuse root logins and password logins:

- each line that sets `Port` becomes `Port {port}`;
- each line that sets `PermitRootLogin` becomes `PermitRootLogin no`;
- each line that sets `PasswordAuthentication` becomes `PasswordAuthentication no`.

A line "sets" a keyword when it is the keyword followed by a blank and a value, maybe commented out (`#`
and blanks before the keyword: `#Port 22`, `# PermitRootLogin yes`) or indented. The keywords of
sshd may be written in any case (`permitrootlogin yes`); other keywords that hold these words
(`#GatewayPorts no`, `#PermitEmptyPasswords no`) stay. The lines from the first `Match` on do not
change (a `#Match` comment is no `Match` line, even when settings follow it). Run twice, the script
changes nothing more: the evaluation runs it twice in a row on its second file.
""").format(port=d.ssh_port)
            + hint(tr("""
**Hint 1.** The table and the last paragraph of section @@ref:config@@: a setting commented out or
not, a change limited to a part of the file, a keyword in any case. The flag `I` is in section
@@ref:subst@@.
"""))
            + hint(tr("""
**Hint 2.**

- The part to leave alone is a range, from the first `Match` line to the last line of the file; with
  `!`, a block runs on every other line. In the block, one `s` per keyword.
- The `I` is needed in four places: on the address of the range (one block starts with `match`) and on
  each `s` (`permitrootlogin`).
- The range must start at the beginning of a line: else it starts at the comment `#Match User anoncvs`,
  and the setting that follows this comment does not change.
- Before the keyword, `#` and blanks, tabs included; right after it, a blank. The `s` takes the whole
  line (`.*`) and writes it again: a second run gives the same line.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, in `/home/admin/sed/sshd.sed`:

```
{program}```

then `sed-check sshd`.
""").format(program=sol("sshd").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A block for every line out of the range from the first `Match` to the end; in it, one
substitution per keyword, which writes the whole line (so a second run writes the same line):

```
{program}```
""").format(program=sol("sshd"))),
        )
        element("sshd", part3, tr("sshd.sed: three settings, before Match, idempotent"))
        self.question_dummy(
            section=self.section(1),
            title=tr("hosts.sed: move a host"),
            hash="16b9e4d2f5a03c87",
            description=tr("""
Command: `sed -i -f /home/admin/sed/hosts.sed FILE`, `FILE` a hosts file such as `/srv/config/hosts`: an
address, then the names of the machine, separated by blanks; comments start with `#`, also at the end of
an entry.

The host `{host}` moves to the address {address}:

- delete every entry line that names `{host}` (as one of its names, a field between blanks or at the end
  of the line; a comment that names it does not count);
- add the line `{address}`, a **tab**, `{host}` at the end of the file.

Names that start with `{host}` (`{host}0`, `{host}-old`) are other hosts. In the first file of the
evaluation, the last line is an entry of `{host}`. Run twice, the script gives the same file: the
evaluation runs it twice in a row on its second file.
""").format(host=d.host, address=d.host_address)
            + hint(tr("""
**Hint 1.** A line that must be there exactly once, deleted then added: the paragraph on idempotency
of section @@ref:inplace@@, with an example on `nameserver`. The alternative `\\|` and the negated class
are in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- The order of the two commands matters: a `d` that comes first and deletes the last line ends the
  cycle, and the new line is not added. It is also what a second run does: it deletes the line that the
  first one has added.
- The address of the `d` describes the line from its start: characters that are no `#`, a blank, the
  name, then a blank **or** the end of the line. `\\b{host}\\b` also deletes `{host}-old` and the
  comments: a dash ends a word.
- In the text of `a`, `\\t` is a tab: `cat -A` must show `{address}^I{host}$` on the last line.
""").format(host=d.host, address=d.host_address), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, in `/home/admin/sed/hosts.sed`:

```
{program}```

then `sed-check hosts`.
""").format(program=sol("hosts").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Delete, then add, with the `$a` **first**: when the last line is deleted, a `d` that ran
before would end the cycle and the `a` would never run. The address allows no `#` before the name, which
must be followed by a blank or the end of the line; `\\t` in the text of `a` is a tab (GNU):

```
{program}```
""").format(program=sol("hosts"))),
        )
        element("hosts", part3, tr("hosts.sed: delete then append, $a first"))
        self.question_dummy(
            section=self.section(1),
            title=tr("sites.sed: move the sites to another port"),
            hash="c2d58f1a7e3b9064",
            description=tr("""
Command: `sed -E -i.bak -f /home/admin/sed/sites.sed DIR/*.conf`: the script edits **several files** of sites
of nginx at once (such as `/srv/config/sites/*.conf`), each one keeping its original as `NAME.bak`.

- Every `listen` directive on port 80 (`listen 80;`, `listen 80 default_server;`, `listen [::]:80;`)
  moves to port **{listen}**; other ports (`listen 8080;`, `listen 443 ssl;`) and other directives stay.
- Each file ends with the line `{mark}`.

The evaluation prints every file of the directory afterwards, the backups too.
""").format(listen=d.listen_port, mark=SITES_MARK)
            + hint(tr("""
**Hint 1.** Several files edited at once, their backups and the last line of each one are in section
@@ref:inplace@@; the groups with `-E` in section @@ref:regex@@, their use in the replacement in section
@@ref:subst@@.
"""))
            + hint(tr("""
**Hint 2.**

- What stands around the 80 is kept by groups: before it, `listen`, the blanks and maybe `[::]:`; after
  it, a `;` or a space. Without this last character, `8080` changes too.
- `\\1{listen}` is right: a reference has one digit, so this is the group 1 followed by the port.
- The brackets of `[::]` are literal characters: `\\[::\\]`. Two groups may be nested: their numbers
  follow the order of the opening parentheses.
- The mark is added by the command `a` on the last line: with `-i`, each file has its own last line. The
  option makes the backups, the script does nothing about them.
""").format(listen=d.listen_port), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, in `/home/admin/sed/sites.sed`:

```
{program}```

then `sed-check sites`.
""").format(program=sol("sites").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** The `80` must be followed by `;` or a blank (else `8080` would match); with `-i`, each file
is a stream of its own, so `$a` adds the mark to each file:

```
{program}```
""").format(program=sol("sites"))),
        )
        element("sites", part3, tr("sites.sed: several files, -i.bak, $ of each file"))

        # =====================================================================
        # Bonus (gateway)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Changing the case"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: changing the case (on gateway)"),
            hash="f60e2b9d4c71a385",
            description=tr("""
Section @@ref:case@@. Two scripts for the titles of the pages of the site, one title per line (such as
`/srv/www/titles.txt`), run with `sed -E -f /home/admin/sed/NAME.sed FILE`:

1. `slug.sed`: the **slug** of each title, the form used in URLs: in lower case, every run of
   characters that are not ASCII letters or digits replaced by one `-`, without `-` at the start or at
   the end: `  Quick start: sed & awk!` becomes `quick-start-sed-awk`.
2. `title-case.sed`: each **word** (a run of letters) with its first letter in capitals and the others in
   lower case: `hELLO o'neil, e-mail` becomes `Hello O'Neil, E-Mail`. Everything else stays.
""")
            + hint(tr("""
**Hint 1.** The table and the last paragraph of section @@ref:case@@ (the order of the sequences
matters); several `s` one after the other are in section @@ref:several@@.
"""))
            + hint(tr("""
**Hint 2.**

- `slug.sed`: first every run of other characters becomes one `-` (`+` in the regex, `g` as flag), which
  may leave a dash at the start and one at the end: remove each of them with its own `s`. The lower case
  comes last, on the whole line.
- `title-case.sed`: a word is a run of letters, small **and** capital: with `[a-z]+`, `SED` stays as it
  is. The apostrophe and the dash are no letters, so `O'Neil` and `E-Mail` come out by themselves.
- Every word comes out entirely in lower case: the two sequences are in the wrong order.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, in `/home/admin/sed/slug.sed`:

```
{slug}```

and in `/home/admin/sed/title-case.sed`:

```
{title_case}```

then `sed-check slug title-case`.
""").format(slug=sol("slug").partition("\n")[2], title_case=sol("title-case").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `slug.sed`: the runs replaced, the ends trimmed, then everything in lower case:

```
{slug}```

`title-case.sed`: `\\L` then `\\u` (in the other order, `\\L` cancels `\\u`):

```
{title_case}```
""").format(slug=sol("slug"), title_case=sol("title-case"))),
        )
        element("slug", bonus, tr("slug.sed: \\L and runs of other characters"))
        element("title-case", bonus, tr("title-case.sed: \\L\\u on each word"))


_TRANSLATIONS = {'fr': {
    "sed 2: substitutions and in-place editing": "sed 2 : substitutions et modification sur place",
    "**Contents**\n": """**Sommaire**
""",
    "The s command": "La commande s",
    """

`s` (substitute) is the command sed is used for most: in the pattern space, it replaces what a regular
expression matches.

```
s/REGEX/REPLACEMENT/FLAGS
```

Without flag, only the **first** match of each line is replaced. Like every command, `s` takes an
address (sed 1): `/^#/!s/foo/bar/` changes the lines that are not comments.

**The delimiter** is the character after `s`; any character but a newline and a backslash works. Choose
one that is not in the text: `s|/usr/local|/opt|` is more readable than `s/\\/usr\\/local/\\/opt/`. Inside
the regex and the replacement, the delimiter itself is written `\\/` (or `\\|`...).

**The replacement** is text, with a few special sequences:

| in the replacement | gives |
|--------------------|-------|
| `&` | the whole text matched |
| `\\1` ... `\\9` | the text matched by the group 1 ... 9 of the regex (`\\10` is group 1 then a `0`) |
| `\\n` | **GNU**: a newline |
| `\\&`, `\\\\`, `\\/` | a literal `&`, backslash, delimiter |
| `\\U`, `\\L`, `\\u`, `\\l`, `\\E` | **GNU**: change of case (section @@ref:case@@) |

**The flags**:

| flag | effect |
|------|--------|
| `g` | replace every match of the line, not only the first one |
| `3` | replace only the 3rd match |
| `3g` | **GNU**: replace the 3rd match and every one after it |
| `p` | print the pattern space when a replacement was made (with `-n`: print only the changed lines) |
| `I` | **GNU**: ignore the case in the regex |
| `w FILE` | write the pattern space to FILE when a replacement was made |

```
sed 's/colour/color/g' notes.txt                     # every occurrence
sed 's/,/;/2' table.csv                              # only the 2nd comma of each line
sed -n 's/^Version: //p' control                     # what follows "Version: " on the lines that have it
sed 's/[0-9]\\{1,\\}/<&>/g' <<< 'a1 b22'             # a<1> b<22>
sed 's|^/home/|/srv/home/|' /etc/passwd              # another delimiter
```

An empty regex reuses the last regex sed used: `/Firefox/s//Gecko/` replaces in the lines that hold
`Firefox`, without writing it twice.
""": """

`s` (*substitute*, substituer) est la commande pour laquelle on se sert le plus de sed : dans l'espace de
travail (« pattern space »), elle remplace le texte qui correspond à une expression régulière.

```
s/REGEX/REMPLACEMENT/DRAPEAUX
```

Sans drapeau, seule la **première** correspondance de chaque ligne est remplacée. Comme toute commande, `s`
accepte une adresse (TP sed 1) : `/^#/!s/foo/bar/` modifie les lignes qui ne sont pas des commentaires.

**Le délimiteur** est le caractère qui suit `s` ; tout caractère convient, sauf le saut de ligne et la barre
oblique inverse. Choisissez-en un qui n'apparaît pas dans le texte : `s|/usr/local|/opt|` est plus lisible que
`s/\\/usr\\/local/\\/opt/`. Dans l'expression régulière et dans le remplacement, le délimiteur lui-même s'écrit
`\\/` (ou `\\|`...).

**Le remplacement** est du texte, avec quelques séquences spéciales :

| dans le remplacement | donne |
|--------------------|-------|
| `&` | tout le texte qui correspond |
| `\\1` ... `\\9` | le texte qui correspond au groupe 1 ... 9 de l'expression régulière (`\\10` est le groupe 1 suivi d'un `0`) |
| `\\n` | **GNU** : un saut de ligne |
| `\\&`, `\\\\`, `\\/` | le caractère `&`, la barre oblique inverse, le délimiteur, pris littéralement |
| `\\U`, `\\L`, `\\u`, `\\l`, `\\E` | **GNU** : changement de casse (section @@ref:case@@) |

**Les drapeaux** :

| drapeau | effet |
|------|--------|
| `g` | remplace toutes les correspondances de la ligne, pas seulement la première |
| `3` | remplace seulement la 3e correspondance |
| `3g` | **GNU** : remplace la 3e correspondance et toutes celles qui la suivent |
| `p` | affiche l'espace de travail quand un remplacement a eu lieu (avec `-n` : n'affiche que les lignes modifiées) |
| `I` | **GNU** : ignore la casse dans l'expression régulière |
| `w FICHIER` | écrit l'espace de travail dans FICHIER quand un remplacement a eu lieu |

```
sed 's/colour/color/g' notes.txt                     # toutes les occurrences
sed 's/,/;/2' table.csv                              # seulement la 2e virgule de chaque ligne
sed -n 's/^Version: //p' control                     # ce qui suit "Version: " sur les lignes qui le contiennent
sed 's/[0-9]\\{1,\\}/<&>/g' <<< 'a1 b22'             # a<1> b<22>
sed 's|^/home/|/srv/home/|' /etc/passwd              # un autre délimiteur
```

Une expression régulière vide reprend la dernière expression régulière qu'a utilisée sed : `/Firefox/s//Gecko/`
fait le remplacement dans les lignes qui contiennent `Firefox`, sans l'écrire deux fois.
""",
    "Groups, greed and words": "Groupes, gourmandise et mots",
    """

sed 1 used **basic** regular expressions (BRE). `sed -E` switches to **extended** ones (ERE), where the
operators need no backslash:

| BRE (`sed`) | ERE (`sed -E`) | meaning |
|-------------|----------------|---------|
| `\\(ab\\)` | `(ab)` | a group |
| `\\{2,4\\}` | `{2,4}` | 2 to 4 times |
| `\\+`, `\\?` | `+`, `?` | 1 or more times, 0 or 1 time (BRE: **GNU**) |
| `a\\|b` | `a|b` | an alternative (BRE: **GNU**) |
| `(`, `)`, `{`, `+`, `?`, `|` | `\\(`, `\\)`, `\\{`, `\\+`, `\\?`, `\\|` | the literal characters |

In both, `\\1` ... `\\9` in the **regex** itself means "the same text as group 1 again":
`/\\([a-z]\\)\\1/` matches a doubled letter, and `-E '([-:])[0-9]+\\1'` a number between two identical
separators.

**Leftmost, then longest.** A regex matches at the first position where it can, and there it takes as
much as it can: in `aXbXc`, `a.*X` matches `aXbX`, not `aX`. This is why `.*` is dangerous in a
substitution:

```
echo 'key = a=b' | sed -E 's/(.*) *= *(.*)/\\2/'     # b: the first group took "key = a"
echo 'key = a=b' | sed -E 's/([^ =]*) *= *(.*)/\\2/' # a=b: the first group cannot cross a blank or a =
```

Write what a part may hold with a negated class (`[^,]*` for a field of a CSV, `[^"]*` inside quotes)
rather than `.*`.

**Counting fields.** `s/[^,]*/X/3` replaces the 3rd run of non-commas, that is the 3rd field of a CSV
line, **empty fields included**: GNU sed counts the empty match between two commas, so `a,,c` with
`s/[^,]*/X/2` gives `a,X,c`.

**Whole words** (**GNU**): `\\b` is a word boundary, `\\B` its opposite, `\\<` the start and `\\>` the end
of a word; `\\w` is a letter, a digit or `_`, `\\W` anything else; `\\s` a blank, `\\S` anything else. A
"word" is made of letters, digits and `_`, so in `my-site.example.net`, `site` is a whole word (between `-`
and `.`), but in `old_site` it is not:

```
sed 's/\\bcat\\b/dog/g' <<< 'cat concat cat.txt catalog'   # dog concat dog.txt catalog
```

Remember that `.` matches any character: a host name in a regex needs its dots escaped (`web\\.example`),
or `webxexample` matches too.
""": """

Le TP sed 1 utilisait les expressions régulières **basiques** (BRE). `sed -E` passe aux expressions
**étendues** (ERE), où les opérateurs n'ont pas besoin de barre oblique inverse :

| BRE (`sed`) | ERE (`sed -E`) | signification |
|-------------|----------------|---------|
| `\\(ab\\)` | `(ab)` | un groupe |
| `\\{2,4\\}` | `{2,4}` | de 2 à 4 fois |
| `\\+`, `\\?` | `+`, `?` | 1 fois ou plus, 0 ou 1 fois (BRE : **GNU**) |
| `a\\|b` | `a|b` | une alternative (BRE : **GNU**) |
| `(`, `)`, `{`, `+`, `?`, `|` | `\\(`, `\\)`, `\\{`, `\\+`, `\\?`, `\\|` | les caractères littéraux |

Dans les deux, `\\1` ... `\\9` dans l'**expression régulière** elle-même signifie « de nouveau le même texte que
le groupe 1 » : `/\\([a-z]\\)\\1/` correspond à une lettre doublée, et `-E '([-:])[0-9]+\\1'` à un nombre placé
entre deux séparateurs identiques.

**Le plus à gauche, puis le plus long.** Une expression régulière trouve sa correspondance à la première
position où elle le peut, et là elle prend autant de texte qu'elle le peut : dans `aXbXc`, `a.*X` correspond à
`aXbX`, pas à `aX`. Voilà pourquoi `.*` est dangereux dans une substitution :

```
echo 'key = a=b' | sed -E 's/(.*) *= *(.*)/\\2/'     # b : le premier groupe a pris "key = a"
echo 'key = a=b' | sed -E 's/([^ =]*) *= *(.*)/\\2/' # a=b : le premier groupe ne peut franchir ni un blanc ni un =
```

Décrivez ce qu'une partie peut contenir avec une classe de caractères niée (`[^,]*` pour un champ d'un CSV,
`[^"]*` entre guillemets) plutôt qu'avec `.*`.

**Compter les champs.** `s/[^,]*/X/3` remplace la 3e suite de caractères autres que la virgule, c'est-à-dire
le 3e champ d'une ligne CSV, **champs vides compris** : GNU sed compte la correspondance vide entre deux
virgules, si bien que `a,,c` avec `s/[^,]*/X/2` donne `a,X,c`.

**Mots entiers** (**GNU**) : `\\b` est une limite de mot, `\\B` son contraire, `\\<` le début et `\\>` la fin
d'un mot ; `\\w` est une lettre, un chiffre ou `_`, `\\W` tout autre caractère ; `\\s` un blanc, `\\S` tout autre
caractère. Un « mot » est fait de lettres, de chiffres et de `_` : dans `my-site.example.net`, `site` est donc
un mot entier (entre `-` et `.`), mais pas dans `old_site` :

```
sed 's/\\bcat\\b/dog/g' <<< 'cat concat cat.txt catalog'   # dog concat dog.txt catalog
```

N'oubliez pas que `.` correspond à n'importe quel caractère : dans une expression régulière, les points d'un
nom d'hôte doivent être échappés (`web\\.example`), sinon `webxexample` correspond aussi.
""",
    "Changing the case": "Changer la casse",
    """

**GNU** sed changes the case of the replacement text that follows these sequences:

| sequence | effect |
|----------|--------|
| `\\U` | upper case until `\\E` or `\\L` |
| `\\L` | lower case until `\\E` or `\\U` |
| `\\u` | the next character in upper case |
| `\\l` | the next character in lower case |
| `\\E` | stop `\\U` or `\\L` |

```
sed -E 's/^([a-z]+):/\\U\\1\\E:/' <<< 'warning: disk'   # WARNING: disk
sed -E 's/.*/\\L&/' <<< 'MiXeD'                        # mixed
sed -E 's/[[:alpha:]]+/\\L\\u&/g' <<< 'hELLO wORLD'    # Hello World
```

The order matters: `\\L\\u&` puts the whole match in lower case, then the first character in upper case;
`\\u\\L&` does not (the `\\L` cancels the `\\u`). Without `\\E`, a `\\U` goes on until the end of the
replacement. These sequences are GNU only: `sed --posix` writes a plain `U`.
""": """

**GNU** sed change la casse du texte de remplacement qui suit ces séquences :

| séquence | effet |
|----------|--------|
| `\\U` | en majuscules jusqu'à `\\E` ou `\\L` |
| `\\L` | en minuscules jusqu'à `\\E` ou `\\U` |
| `\\u` | le caractère suivant en majuscule |
| `\\l` | le caractère suivant en minuscule |
| `\\E` | arrête `\\U` ou `\\L` |

```
sed -E 's/^([a-z]+):/\\U\\1\\E:/' <<< 'warning: disk'   # WARNING: disk
sed -E 's/.*/\\L&/' <<< 'MiXeD'                        # mixed
sed -E 's/[[:alpha:]]+/\\L\\u&/g' <<< 'hELLO wORLD'    # Hello World
```

L'ordre compte : `\\L\\u&` met toute la correspondance en minuscules, puis le premier caractère en majuscule ;
`\\u\\L&` non (le `\\L` annule le `\\u`). Sans `\\E`, un `\\U` s'applique jusqu'à la fin du remplacement. Ces
séquences n'existent que dans GNU sed : `sed --posix` écrit un simple `U`.
""",
    "Several substitutions": "Plusieurs substitutions",
    """

A script runs its commands in order on the same pattern space: each `s` sees the result of the previous
one.

```
sed -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' -e '/^$/d' list.txt   # blanks trimmed, empty lines removed
```

- Put the substitutions that must not see each other's result in the right order (or make them unable to
  match each other's output).
- `-n` with the `p` flag prints only the lines that a substitution changed: the way to **extract** a
  part of the lines that have one, and to drop the others.
- `s` returns nothing to test in sed 2; sed 3 shows the `t` command, which branches when a substitution
  was made.
""": """

Un script exécute ses commandes dans l'ordre sur le même espace de travail : chaque `s` voit le résultat de
la précédente.

```
sed -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' -e '/^$/d' list.txt   # blancs retirés aux deux bouts, lignes vides supprimées
```

- Placez dans le bon ordre les substitutions qui ne doivent pas voir le résultat l'une de l'autre (ou faites
  en sorte qu'aucune ne puisse correspondre à ce qu'écrit l'autre).
- `-n` avec le drapeau `p` n'affiche que les lignes qu'une substitution a modifiées : c'est la façon
  d'**extraire** un morceau des lignes qui en contiennent un, et d'écarter les autres.
- Dans ce TP sed 2, `s` ne renvoie rien que l'on puisse tester ; le TP sed 3 présente la commande `t`, qui
  fait un branchement quand une substitution a eu lieu.
""",
    "Editing files in place": "Modifier des fichiers sur place",
    """

`sed -i` writes the result **into the file** instead of the standard output:

```
sed -i 's/^#\\?MaxSessions.*/MaxSessions 4/' /etc/ssh/sshd_config
sed -i.bak '/^$/d' list.txt                # list.txt.bak keeps the original
sed -i -e '1i\\# managed' -e '$a\\# end' a.conf b.conf
```

What `-i` really does (GNU sed):

- sed writes the new text into a **new file** in the same directory, then renames it over the old one. The
  inode changes: a **hard link** to the file keeps the old text; a **symbolic link** is replaced by a
  regular file holding the new text (the file it pointed to does not change), unless
  `--follow-symlinks` is given. The owner and the mode of the file are kept.
- `-iSUFFIX` (glued) keeps the original under the name FILE + SUFFIX: `-i.bak`. Beware of options
  glued after `-i`: `sed -in ...` means "suffix `n`" (a backup `filen`), not `-i -n`.
- With `-i`, each file is a separate stream, as with `-s`: `$` is the last line **of each file**, and
  the line numbers start again with each file. Without `-i` or `-s`, `sed '$a\\end' a b` adds one line,
  after the last line of `b`.
- A missing file is an error (exit status 2); the other files are still edited.

A configuration script must be **idempotent**: run twice, it must leave the file as after one run.
`s/^#*Setting .*/Setting 4/` is (the line it writes matches again and gets the same text); `$a\\line`
is not (a second line at each run). To make sure that a line is there exactly once, **delete it, then
add it**, and put the `$a` **before** the `d`: `a` queues its text when it runs, and the text is printed
at the end of the cycle even if a later `d` deletes the line; but a `d` that runs first ends the cycle
before the `a` is reached, so the text would be lost when the deleted line is the last one.

```
$a\\
nameserver 192.0.2.53
/^nameserver[[:blank:]]\\{1,\\}192\\.0\\.2\\.53$/d
```

Work safely: try the script without `-i` and compare (`diff -u FILE <(sed -f s.sed FILE)`), keep a
backup (`-i.bak`), and test the second run.
""": """

`sed -i` écrit le résultat **dans le fichier** au lieu de la sortie standard :

```
sed -i 's/^#\\?MaxSessions.*/MaxSessions 4/' /etc/ssh/sshd_config
sed -i.bak '/^$/d' list.txt                # list.txt.bak garde l'original
sed -i -e '1i\\# managed' -e '$a\\# end' a.conf b.conf
```

Ce que fait réellement `-i` (GNU sed) :

- sed écrit le nouveau texte dans un **nouveau fichier** du même répertoire, puis le renomme à la place de
  l'ancien. L'inode change : un **lien physique** vers le fichier garde l'ancien texte ; un **lien
  symbolique** est remplacé par un fichier ordinaire qui contient le nouveau texte (le fichier vers lequel il
  pointait ne change pas), sauf si `--follow-symlinks` est donné. Le propriétaire et le mode du fichier sont
  conservés.
- `-iSUFFIXE` (collé) garde l'original sous le nom FICHIER + SUFFIXE : `-i.bak`. Attention aux options
  collées après `-i` : `sed -in ...` signifie « suffixe `n` » (une sauvegarde `fichiern`), pas `-i -n`.
- Avec `-i`, chaque fichier est un flux séparé, comme avec `-s` : `$` est la dernière ligne **de chaque
  fichier**, et la numérotation des lignes recommence à chaque fichier. Sans `-i` ni `-s`, `sed '$a\\end' a b`
  ajoute une seule ligne, après la dernière ligne de `b`.
- Un fichier absent est une erreur (code de retour 2) ; les autres fichiers sont tout de même modifiés.

Un script de configuration doit être **idempotent** : lancé deux fois, il doit laisser le fichier tel qu'après
une seule exécution. `s/^#*Setting .*/Setting 4/` l'est (la ligne qu'il écrit correspond de nouveau et reçoit
le même texte) ; `$a\\line` ne l'est pas (une ligne de plus à chaque exécution). Pour qu'une ligne soit présente
exactement une fois, **supprimez-la, puis ajoutez-la**, et placez le `$a` **avant** le `d` : `a` met son texte
en attente quand il s'exécute, et ce texte est affiché à la fin du cycle même si un `d` exécuté ensuite
supprime la ligne ; mais un `d` exécuté d'abord termine le cycle avant que le `a` ne soit atteint, et le texte
serait perdu quand la ligne supprimée est la dernière.

```
$a\\
nameserver 192.0.2.53
/^nameserver[[:blank:]]\\{1,\\}192\\.0\\.2\\.53$/d
```

Travaillez prudemment : essayez le script sans `-i` et comparez (`diff -u FICHIER <(sed -f s.sed FICHIER)`),
gardez une sauvegarde (`-i.bak`) et testez la deuxième exécution.
""",
    "Configuration files": "Fichiers de configuration",
    """

The changes most often made to configuration files, here on `/etc/sysctl.conf` and
`/etc/default/grub`:

| change | sed |
|--------|-----|
| set a setting, whether it is commented out or not | `s/^[#[:space:]]*net\\.ipv4\\.ip_forward[[:space:]]*=.*/net.ipv4.ip_forward = 1/` |
| comment a line out | `s/^GRUB_HIDDEN/#&/` |
| uncomment | `s/^#[[:space:]]*\\(GRUB_TERMINAL=console\\)/\\1/` |
| change only the value | `s/^\\(GRUB_TIMEOUT=\\).*/\\15/` |
| only in a part of the file | an address range before the `s`, or its opposite with `!` |
| a keyword in any case | the flag `I` of `s` and of the addresses (**GNU**) |

The pattern of the first line, `^[#[:space:]]*NAME[[:space:]]`, finds the setting active, commented
out (`#NAME`, `# NAME`) or indented; ending the name with a blank (or `=`) keeps out the settings whose
name only starts with it (`NAME2`). Some files are read up to a point only: the settings of
`sshd_config` after a `Match` line belong to that `Match` block, and a change meant for every
connection must stop before it.
""": """

Les modifications les plus fréquentes des fichiers de configuration, ici sur `/etc/sysctl.conf` et
`/etc/default/grub` :

| modification | sed |
|--------|-----|
| fixer un paramètre, qu'il soit commenté ou non | `s/^[#[:space:]]*net\\.ipv4\\.ip_forward[[:space:]]*=.*/net.ipv4.ip_forward = 1/` |
| commenter une ligne | `s/^GRUB_HIDDEN/#&/` |
| décommenter | `s/^#[[:space:]]*\\(GRUB_TERMINAL=console\\)/\\1/` |
| changer seulement la valeur | `s/^\\(GRUB_TIMEOUT=\\).*/\\15/` |
| seulement dans une partie du fichier | une plage d'adresses avant le `s`, ou son contraire avec `!` |
| un mot-clé dans n'importe quelle casse | le drapeau `I` de `s` et des adresses (**GNU**) |

Le motif de la première ligne, `^[#[:space:]]*NOM[[:space:]]`, trouve le paramètre actif, commenté (`#NOM`,
`# NOM`) ou indenté ; terminer le nom par un blanc (ou par `=`) écarte les paramètres dont le nom ne fait que
commencer par lui (`NOM2`). Certains fichiers ne sont lus que jusqu'à un certain point : les paramètres de
`sshd_config` placés après une ligne `Match` appartiennent à ce bloc `Match`, et une modification destinée à
toutes les connexions doit s'arrêter avant.
""",
    "Portability (going further)": "Portabilité (pour aller plus loin)",
    """

- `-E` is POSIX since 2024 and known by every current sed (older GNU seds documented only `-r`, which
  current seds still accept).
- **macOS and the BSDs**: `-i` takes its suffix as a separate argument, so editing without backup is
  `sed -i '' 's/a/b/' file` there (GNU would take `''` as the script); `\\b`, `\\<`, `\\>` (they write `[[:<:]]` and
  `[[:>:]]`) and `\\U`, `\\L`, `\\u`, `\\l` are GNU extensions they lack.
- `sed --posix` (GNU) refuses or ignores the extensions: test a script meant for other systems with it.
- `sed -i` is not POSIX at all: a portable script writes to a temporary file and moves it.
""": """

- `-E` est POSIX depuis 2024 et reconnu par tous les sed actuels (les anciens sed GNU ne documentaient que `-r`, que
  les sed actuels acceptent encore).
- **macOS et les BSD** : `-i` y prend son suffixe comme un argument séparé, si bien qu'une modification sans
  sauvegarde s'y écrit `sed -i '' 's/a/b/' fichier` (GNU prendrait `''` pour le script) ; `\\b`, `\\<`, `\\>` (ils écrivent
  `[[:<:]]` et `[[:>:]]`) et `\\U`, `\\L`, `\\u`, `\\l` sont des extensions GNU qui leur manquent.
- `sed --posix` (GNU) refuse ou ignore les extensions : testez avec lui un script destiné à d'autres systèmes.
- `sed -i` n'est pas du tout POSIX : un script portable écrit dans un fichier temporaire, puis le déplace.
""",
    "Working method": "Méthode de travail",
    """

- Build a regex step by step on one line: `echo 'sample line' | sed -E 's/(...)/[\\1]/'` shows what the
  group took.
- `sed -n 's/.../.../p' file` shows only the lines a substitution changes: check that they are the right
  ones before running it with `-i`.
- `sed --debug` prints, for each `s`, the text matched by the regex and by each group
  (`MATCHED REGEX REGISTERS`).
- Test the cases that break substitutions: two matches on a line, a match at the start or at the end, a
  name inside a longer name, a value holding the delimiter or `&`.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine (the in-place ones
  on a copy) and compares what they print with the expected output; `sed-check NAME` checks one script.
""": """

- Construisez une expression régulière pas à pas sur une seule ligne :
  `echo 'sample line' | sed -E 's/(...)/[\\1]/'` montre ce qu'a pris le groupe.
- `sed -n 's/.../.../p' fichier` ne montre que les lignes que modifie une substitution : vérifiez que ce sont
  les bonnes avant de la lancer avec `-i`.
- `sed --debug` affiche, pour chaque `s`, le texte qui correspond à l'expression régulière et à chaque groupe
  (`MATCHED REGEX REGISTERS`).
- Testez les cas qui cassent les substitutions : deux correspondances sur une ligne, une correspondance au
  début ou à la fin, un nom à l'intérieur d'un nom plus long, une valeur qui contient le délimiteur ou `&`.
- Sur les machines de ce TP, `sed-check` lance vos scripts sur les données de la machine (ceux qui modifient
  sur place, sur une copie) et compare ce qu'ils affichent avec la sortie attendue ; `sed-check NOM` vérifie un
  seul script.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | sed |
|------|-----|
| replace the first, every, the 2nd match | `s/a/b/`, `s/a/b/g`, `s/a/b/2` |
| another delimiter | `s|/old|/new|` |
| reuse the match, a group | `&`, `\\1` (`\\(...\\)` or `-E (...)`) |
| a whole word | `\\bword\\b`, `\\<word\\>` (**GNU**) |
| a literal dot | `\\.` |
| upper / lower case | `\\U...\\E`, `\\L...\\E`, `\\u`, `\\l` (**GNU**) |
| print only the changed lines | `sed -n 's/a/b/p'` |
| edit in place, with a backup | `sed -i`, `sed -i.bak` |
| set a setting, commented or not | `s/^[#[:space:]]*NAME[[:space:]].*/NAME value/` |
| a line exactly once at the end | `$a\\LINE` then `/^LINE$/d` |
""": """

| but | sed |
|------|-----|
| remplacer la première correspondance, toutes, la 2e | `s/a/b/`, `s/a/b/g`, `s/a/b/2` |
| un autre délimiteur | `s|/old|/new|` |
| réutiliser la correspondance, un groupe | `&`, `\\1` (`\\(...\\)` ou `-E (...)`) |
| un mot entier | `\\bmot\\b`, `\\<mot\\>` (**GNU**) |
| un point littéral | `\\.` |
| majuscules / minuscules | `\\U...\\E`, `\\L...\\E`, `\\u`, `\\l` (**GNU**) |
| n'afficher que les lignes modifiées | `sed -n 's/a/b/p'` |
| modifier sur place, avec une sauvegarde | `sed -i`, `sed -i.bak` |
| fixer un paramètre, commenté ou non | `s/^[#[:space:]]*NOM[[:space:]].*/NOM valeur/` |
| une ligne exactement une fois à la fin | `$a\\LIGNE` puis `/^LIGNE$/d` |
""",
    "Part 1: solution (the three scripts of app).": "Partie 1 : solution (les trois scripts sur app).",
    "Part 2: solution (the three scripts of web).": "Partie 2 : solution (les trois scripts sur web).",
    "Part 3: solution (the three scripts of gateway).": "Partie 3 : solution (les trois scripts sur gateway).",
    "Bonus: solution (the two scripts of the bonus on gateway).": "Bonus : solution (les deux scripts du bonus sur gateway).",
    "Reference solution: every script of every part and of the bonus.": "Solution de référence : tous les scripts de toutes les parties et du bonus.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

This lab never needs root: your scripts go in your own home directory. Nobody can log in as root here: its
password is locked.

In each part you write **sed scripts**, in files of `/home/admin/sed` on the machine of the part:

| machine | address | data | scripts |
|---------|---------|------|---------|
| `app` | {app} | `/var/log/app/billing.log`, `/var/log/app/auth.log`, `/srv/export/customers.csv` | part 1: `iso-dates.sed`, `mask.sed`, `nth.sed` |
| `web` | {web} | `/srv/www/intranet/index.html`, `/etc/app/settings.conf`, `/var/log/nginx/access.log` | part 2: `domain.sed`, `env.sed`, `requests.sed` |
| `gateway` | {gateway} | `/srv/config/sshd_config`, `/srv/config/hosts`, `/srv/config/sites/*.conf`, `/srv/www/titles.txt` | part 3: `sshd.sed`, `hosts.sed`, `sites.sed`; bonus: `slug.sed`, `title-case.sed` |

Each question gives the command line that runs the script (`sed -f`, `sed -E -f`, `sed -i -f`...), what it
must print or do and the cases it must handle. On each machine, `sed-check` runs your scripts on the data
of the machine (the scripts of part 3 on a copy: the files of `/srv/config` do not change; `sshd.sed` and
`hosts.sed` twice in a row, as the evaluation does) and compares what they print with the expected output
(in `/home/admin/sed/expected`); `sed-check mask` checks one script.

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is.

The values of your session: `nth.sed` redacts field **{field}**; `domain.sed` renames `{old}` to `{new}`;
`sshd.sed` sets the port **{port}**; `hosts.sed` gives the host `{host}` the address {address};
`sites.sed` moves the sites to the port **{listen}**.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Ce TP n'a jamais besoin de root : vos scripts vont dans votre répertoire personnel. Personne ne peut se
connecter en root ici : son mot de passe est verrouillé.

Dans chaque partie, vous écrivez des **scripts sed**, dans des fichiers de `/home/admin/sed` sur la machine de la
partie :

| machine | adresse | données | scripts |
|---------|---------|------|---------|
| `app` | {app} | `/var/log/app/billing.log`, `/var/log/app/auth.log`, `/srv/export/customers.csv` | partie 1 : `iso-dates.sed`, `mask.sed`, `nth.sed` |
| `web` | {web} | `/srv/www/intranet/index.html`, `/etc/app/settings.conf`, `/var/log/nginx/access.log` | partie 2 : `domain.sed`, `env.sed`, `requests.sed` |
| `gateway` | {gateway} | `/srv/config/sshd_config`, `/srv/config/hosts`, `/srv/config/sites/*.conf`, `/srv/www/titles.txt` | partie 3 : `sshd.sed`, `hosts.sed`, `sites.sed` ; bonus : `slug.sed`, `title-case.sed` |

Chaque question donne la ligne de commande qui lance le script (`sed -f`, `sed -E -f`, `sed -i -f`...), ce
qu'il doit afficher ou faire et les cas qu'il doit traiter. Sur chaque machine, `sed-check` lance vos scripts
sur les données de la machine (les scripts de la partie 3 sur une copie : les fichiers de `/srv/config` ne
changent pas ; `sshd.sed` et `hosts.sed` deux fois de suite, comme le fait l'évaluation) et compare ce qu'ils
affichent avec la sortie attendue (dans `/home/admin/sed/expected`) ; `sed-check mask` vérifie un seul script.

L'évaluation n'utilise pas ces données : elle lance chaque script sur **deux autres fichiers du même format**,
écrits pour l'évaluation et supprimés ensuite, qui contiennent les cas que cite la question. La sortie est
comparée **exactement**, ligne par ligne : les lignes vides et les blancs comptent. Un script obtient ses
points quand les deux sorties sont justes, la moitié quand une seule l'est.

Les valeurs de votre instance : `nth.sed` caviarde le champ **{field}** ; `domain.sed` renomme `{old}` en
`{new}` ; `sshd.sed` fixe le port **{port}** ; `hosts.sed` donne à l'hôte `{host}` l'adresse {address} ;
`sites.sed` déplace les sites vers le port **{listen}**.
""",
    """
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part into
`/home/admin/sed` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases
each question names), runs every script on both with `timeout 5` and the command line of its question,
compares the output exactly with the Python reference of the lab and removes the directory. The scripts of
part 3 run with `sed -i` and the file is printed afterwards; `sshd.sed` and `hosts.sed` run twice in a row
on their second input; `sites.sed` runs with `-i.bak` on a directory, whose every file is printed (the
backups too).
""": """
**Pour l'enseignant.** Chaque question se termine par son script de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les scripts d'une partie dans
`/home/admin/sed` de sa machine, `final` tous les scripts. Chaque évaluation lance un test par machine : il écrit,
pour chaque script, deux fichiers cachés de l'évaluation dans `/tmp/sre-check.XXXXXX` (tirés des données du
projet, avec les cas que cite chaque question), lance chaque script sur les deux avec `timeout 5` et la ligne
de commande de sa question, compare exactement la sortie avec la référence Python du TP et supprime le
répertoire. Les scripts de la partie 3 sont lancés avec `sed -i`, et le fichier est affiché ensuite ;
`sshd.sed` et `hosts.sed` sont lancés deux fois de suite sur leur deuxième fichier ; `sites.sed` est lancé
avec `-i.bak` sur un répertoire, dont chaque fichier est affiché (les sauvegardes aussi).
""",
    "Part 1 - The s command": "Partie 1 - La commande s",
    "The s command (on app)": "La commande s (sur app)",
    """
Sections @@ref:subst@@ and @@ref:regex@@ of the Informations tab. On `app`, write the three scripts below in
`/home/admin/sed`, then check them with `sed-check`.
""": """
Sections @@ref:subst@@ et @@ref:regex@@ de l'onglet Informations. Sur `app`, écrivez les trois scripts
ci-dessous dans `/home/admin/sed`, puis vérifiez-les avec `sed-check`.
""",
    """
**Hint 1.** The replacement and the flags of `s` are in section @@ref:subst@@, the groups, the forms
of `-E`, `\\b` and the count of the fields in section @@ref:regex@@. The outputs to obtain are in
`/home/admin/sed/expected`, one file per script.
""": """
**Indice 1.** Le remplacement et les drapeaux de `s` sont dans la section @@ref:subst@@, les groupes,
les formes de `-E`, `\\b` et le compte des champs dans la section @@ref:regex@@. Les sorties à obtenir
sont dans `/home/admin/sed/expected`, un fichier par script.
""",
    """
**Hint 2.**

- `iso-dates.sed` and `mask.sed` run with `-E`: `( )` and `{4}` without backslash. `nth.sed` runs
  without it.
- `invalid reference \\1` in the message of sed means that the regex has no group: `\\(...\\)` is a pair of
  plain parentheses with `-E`.
- After `DIFFERENT`, `sed-check` marks with `-` the lines that it expects and with `+` yours: compare
  the two forms of the same line.
""": """
**Indice 2.**

- `iso-dates.sed` et `mask.sed` sont lancés avec `-E` : `( )` et `{4}` sans barre oblique inverse.
  `nth.sed` est lancé sans.
- `invalid reference \\1` dans le message de sed veut dire que l'expression n'a pas de groupe : `\\(...\\)`
  est une paire de parenthèses ordinaires avec `-E`.
- Après `DIFFERENT`, `sed-check` marque par `-` les lignes qu'il attend et par `+` les vôtres : comparez
  les deux formes d'une même ligne.
""",
    """
**Hint 3.** Two ways to try a regex on `app` before writing the script: on one line, the groups shown
between brackets, then on the log, only the lines that it changes:

```
echo 'due 05/03/2026' | sed -E 's#([0-9]{2})/#[\\1]#g'
sed -E -n 's/password=/<&>/gp' /var/log/app/auth.log
```

Then, after each script, `sed-check NAME`.
""": """
**Indice 3.** Deux manières d'essayer une expression sur `app` avant d'écrire le script : sur une ligne,
les groupes montrés entre crochets, puis sur le journal, seulement les lignes qu'elle change :

```
echo 'due 05/03/2026' | sed -E 's#([0-9]{2})/#[\\1]#g'
sed -E -n 's/password=/<&>/gp' /var/log/app/auth.log
```

Ensuite, après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `app`: two billing logs (`iso-dates`), two authentication logs
(`mask`: a tab after a password value), two CSV exports (`nth`: the field {field} empty in one record, the
fields before it empty in another).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `app` : deux journaux de facturation
(`iso-dates`), deux journaux d'authentification (`mask` : une tabulation après une valeur de mot de passe),
deux exports CSV (`nth` : le champ {field} vide dans un enregistrement, les champs qui le précèdent vides dans
un autre).
""",
    "iso-dates.sed: dates in the ISO 8601 form": "iso-dates.sed : des dates sous la forme ISO 8601",
    """
Command: `sed -E -f /home/admin/sed/iso-dates.sed FILE`, `FILE` a log such as `/var/log/app/billing.log`.

Write every date `DD/MM/YYYY` (two digits, `/`, two digits, `/`, four digits) in the ISO form
`YYYY-MM-DD`: `invoice 1042 due 05/03/2026` becomes `invoice 1042 due 2026-03-05`. A date counts only
when it is not glued to a letter, a digit or `_` on either side. Every other character stays.

The files of the evaluation have several dates on a line, dates at the start and at the end of a line,
**two dates separated by a comma only** (`01/02/2026,28/02/2026`), and things that are no date: a longer
number (`123/45/67890`, `12/03/20261`), a date glued to a letter (`x12/03/2026`), a date of one-digit day
and month (`1/2/2026`).
""": """
Commande : `sed -E -f /home/admin/sed/iso-dates.sed FICHIER`, `FICHIER` étant un journal comme
`/var/log/app/billing.log`.

Réécrivez chaque date `DD/MM/YYYY` (deux chiffres, `/`, deux chiffres, `/`, quatre chiffres) sous la forme ISO
`YYYY-MM-DD` : `invoice 1042 due 05/03/2026` devient `invoice 1042 due 2026-03-05`. Une date ne compte que si
elle n'est collée ni à une lettre, ni à un chiffre, ni à `_`, d'un côté comme de l'autre. Tous les autres
caractères restent.

Les fichiers de l'évaluation contiennent plusieurs dates sur une ligne, des dates au début et à la fin d'une
ligne, **deux dates séparées seulement par une virgule** (`01/02/2026,28/02/2026`), et des choses qui ne sont
pas des dates : un nombre plus long (`123/45/67890`, `12/03/20261`), une date collée à une lettre
(`x12/03/2026`), une date dont le jour et le mois n'ont qu'un chiffre (`1/2/2026`).
""",
    """
**Hint 1.** The groups in the replacement, the flag for every match and the choice of the delimiter
are in section @@ref:subst@@; `{2}` and the word boundary `\\b` in section @@ref:regex@@.
""": """
**Indice 1.** Les groupes dans le remplacement, le drapeau pour toutes les correspondances et le choix
du délimiteur sont dans la section @@ref:subst@@ ; `{2}` et la limite de mot `\\b` dans la section
@@ref:regex@@.
""",
    """
**Hint 2.**

- Three groups, the day, the month and the year, written in the reverse order in the replacement; the
  slashes stay outside the groups.
- `unknown option` in the message of sed: a `/` of the date has ended the regex. Take another delimiter,
  for example `#`.
- Only the first date of a line changes: a flag is missing.
- Of two dates separated by a comma, the second one stays: what you wrote around the date has taken the
  comma. A boundary `\\b` takes no character.
""": """
**Indice 2.**

- Trois groupes, le jour, le mois et l'année, écrits dans l'ordre inverse dans le remplacement ; les
  barres obliques restent hors des groupes.
- `unknown option` dans le message de sed : un `/` de la date a terminé l'expression. Prenez un autre
  délimiteur, par exemple `#`.
- Seule la première date d'une ligne change : il manque un drapeau.
- De deux dates séparées par une virgule, la seconde reste : ce que vous avez écrit autour de la date a
  pris la virgule. Une limite `\\b` ne prend aucun caractère.
""",
    """
**Hint 3.** On `app`, in `/home/admin/sed/iso-dates.sed`:

```
{program}```

then `sed-check iso-dates`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/sed/iso-dates.sed` :

```
{program}```

puis `sed-check iso-dates`.
""",
    """
**Solution.** Three groups, swapped in the replacement, `g` for every date, `#` as delimiter so that the
slashes need no backslash. The word boundaries `\\b` do not take a character: a guard such as
`(^|[^0-9])` would eat the comma between two adjacent dates, and the second date would not be replaced:

```
{program}```
""": """
**Solution.** Trois groupes, permutés dans le remplacement, `g` pour toutes les dates, `#` comme délimiteur
pour que les barres obliques n'aient pas besoin de barre oblique inverse. Les limites de mot `\\b` ne prennent
aucun caractère : une garde telle que `(^|[^0-9])` mangerait la virgule entre deux dates voisines, et la
seconde date ne serait pas remplacée :

```
{program}```
""",
    "iso-dates.sed: groups, swapped, every match": "iso-dates.sed : groupes permutés, toutes les correspondances",
    "mask.sed: hide the secrets of a log": "mask.sed : cacher les secrets d'un journal",
    """
Command: `sed -E -f /home/admin/sed/mask.sed FILE`, `FILE` a log such as `/var/log/app/auth.log`.

1. Replace the value of each `password=` (the characters after `=` up to the next blank or the end of
   the line, maybe none) by eight stars: `password=********`. Only the key `password` itself: not a key
   that ends with it (`mypassword=`, `old_password=`), which stays as it is.
2. In each **card number** (four groups of four digits, separated by the **same** character, a dash or a
   space: `4970-1234-5678-9012` or `4970 1234 5678 9012`), replace the first three groups by `XXXX`, the
   separators and the last group kept: `XXXX-XXXX-XXXX-9012`. A number whose separators differ
   (`4970-1234 5678-9012`) or which is glued to more digits is no card number.

The files of the evaluation have two passwords on a line, an empty value, a value holding `&` and `=`,
a value followed by a tab, two card numbers on a line, and numbers that are no card number.
""": """
Commande : `sed -E -f /home/admin/sed/mask.sed FICHIER`, `FICHIER` étant un journal comme `/var/log/app/auth.log`.

1. Remplacez la valeur de chaque `password=` (les caractères qui suivent le `=` jusqu'au blanc suivant ou
   jusqu'à la fin de la ligne, éventuellement aucun) par huit astérisques : `password=********`. Seulement la
   clé `password` elle-même : pas une clé qui se termine par ce mot (`mypassword=`, `old_password=`), qui
   reste telle quelle.
2. Dans chaque **numéro de carte** (quatre groupes de quatre chiffres, séparés par le **même** caractère, un
   tiret ou une espace : `4970-1234-5678-9012` ou `4970 1234 5678 9012`), remplacez les trois premiers groupes
   par `XXXX`, en gardant les séparateurs et le dernier groupe : `XXXX-XXXX-XXXX-9012`. Un nombre dont les
   séparateurs diffèrent (`4970-1234 5678-9012`) ou qui est collé à d'autres chiffres n'est pas un numéro de
   carte.

Les fichiers de l'évaluation contiennent deux mots de passe sur une ligne, une valeur vide, une valeur qui
contient `&` et `=`, une valeur suivie d'une tabulation, deux numéros de carte sur une ligne, et des nombres qui
ne sont pas des numéros de carte.
""",
    """
**Hint 1.** The negated class instead of `.*`, `\\b` and the reference `\\1` inside the regex are in
section @@ref:regex@@; the groups in the replacement in section @@ref:subst@@.
""": """
**Indice 1.** La classe niée à la place de `.*`, `\\b` et la référence `\\1` dans l'expression elle-même
sont dans la section @@ref:regex@@ ; les groupes dans le remplacement, dans la section @@ref:subst@@.
""",
    """
**Hint 2.**

- Two substitutions, both for every match of the line. The first one: the key as a whole word, then a
  run, maybe empty, of characters that are no blank.
- The end of the line disappears after a password: the value was written `.*`. The text after a tab
  disappears: the value stops at a space only, not at every blank.
- A card number: the first separator goes in a group, and the two other separators are `\\1`. With `[- ]`
  three times, the `reference` of `auth.log`, whose separators differ, is masked too.
- The last four digits are the second group; the replacement puts the separator back three times.
""": """
**Indice 2.**

- Deux substitutions, toutes deux pour chaque correspondance de la ligne. La première : la clé en mot
  entier, puis une suite, éventuellement vide, de caractères qui ne sont pas des blancs.
- La fin de la ligne disparaît après un mot de passe : la valeur est écrite `.*`. Le texte après une
  tabulation disparaît : la valeur ne s'arrête qu'à une espace, pas à n'importe quel blanc.
- Un numéro de carte : le premier séparateur va dans un groupe, et les deux autres séparateurs sont
  `\\1`. Avec trois fois `[- ]`, la `reference` de `auth.log`, dont les séparateurs diffèrent, est
  masquée aussi.
- Les quatre derniers chiffres sont le deuxième groupe ; le remplacement remet le séparateur trois fois.
""",
    """
**Hint 3.** On `app`, in `/home/admin/sed/mask.sed`:

```
{program}```

then `sed-check mask`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/sed/mask.sed` :

```
{program}```

puis `sed-check mask`.
""",
    """
**Solution.** Two substitutions with `g`. The `\\b` before `password` keeps `mypassword` and
`old_password` out (`_` is a word character); in the second regex, `\\1` repeats the first separator, so
that both other separators must be the same:

```
{program}```
""": """
**Solution.** Deux substitutions avec `g`. Le `\\b` placé avant `password` écarte `mypassword` et
`old_password` (`_` est un caractère de mot) ; dans la seconde expression régulière, `\\1` répète le premier
séparateur, de sorte que les deux autres séparateurs doivent être identiques à lui :

```
{program}```
""",
    "mask.sed: passwords and card numbers masked": "mask.sed : mots de passe et numéros de carte masqués",
    "nth.sed: redact one column of a CSV export": "nth.sed : caviarder une colonne d'un export CSV",
    """
Command: `sed -f /home/admin/sed/nth.sed FILE`, `FILE` a CSV export without quotes such as
`/srv/export/customers.csv`: a header line, then one record per line, fields separated by commas.

Replace the **field {field}** of every record by `REDACTED`; the header line stays. Some fields are empty,
the field {field} itself in one record of each file of the evaluation, and the fields before it in
another one: an empty field is a field all the same.
""": """
Commande : `sed -f /home/admin/sed/nth.sed FICHIER`, `FICHIER` étant un export CSV sans guillemets comme
`/srv/export/customers.csv` : une ligne d'en-tête, puis un enregistrement par ligne, les champs séparés par
des virgules.

Remplacez le **champ {field}** de chaque enregistrement par `REDACTED` ; la ligne d'en-tête reste. Certains
champs sont vides, le champ {field} lui-même dans un enregistrement de chaque fichier de l'évaluation, et les
champs qui le précèdent dans un autre : un champ vide n'en est pas moins un champ.
""",
    """
**Hint 1.** The paragraph "Counting fields" of section @@ref:regex@@ and the number flag of section
@@ref:subst@@. The address that leaves a line out (`!`) is the one of sed 1.
""": """
**Indice 1.** Le paragraphe sur le compte des champs de la section @@ref:regex@@ et le drapeau numérique
de la section @@ref:subst@@. L'adresse qui laisse une ligne de côté (`!`) est celle du TP sed 1.
""",
    """
**Hint 2.**

- One field is a run, maybe empty, of characters that are no comma. No need to write the fields before
  it: the number at the end of the `s` counts them.
- When `sed-check nth` shows differences only on the lines that hold `,,` or start with a comma, the
  regex wants at least one character: the empty fields are not counted.
- The header must keep its field {field}: give the `s` an address.
""": """
**Indice 2.**

- Un champ est une suite, éventuellement vide, de caractères qui ne sont pas des virgules. Inutile
  d'écrire les champs qui le précèdent : le nombre à la fin du `s` les compte.
- Quand `sed-check nth` ne montre des différences que sur les lignes qui contiennent `,,` ou commencent
  par une virgule, l'expression veut au moins un caractère : les champs vides ne sont pas comptés.
- L'en-tête doit garder son champ {field} : donnez une adresse au `s`.
""",
    """
**Hint 3.** On `app`, in `/home/admin/sed/nth.sed`:

```
{program}```

then `sed-check nth`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/sed/nth.sed` :

```
{program}```

puis `sed-check nth`.
""",
    """
**Solution.** `[^,]*` is one field, and the number flag chooses the {field}th; GNU sed counts the empty
fields (an empty match between two commas). `1!` keeps the header:

```
{program}```
""": """
**Solution.** `[^,]*` est un champ, et le drapeau numérique choisit le {field}e ; GNU sed compte les champs
vides (une correspondance vide entre deux virgules). `1!` épargne la ligne d'en-tête :

```
{program}```
""",
    "nth.sed: the N-th field of each record": "nth.sed : le N-ième champ de chaque enregistrement",
    "Part 2 - Regular expressions": "Partie 2 - Expressions régulières",
    "Regular expressions (on web)": "Expressions régulières (sur web)",
    """
Sections @@ref:regex@@ to @@ref:several@@. On `web`, write the three scripts below in `/home/admin/sed`.
""": """
Sections @@ref:regex@@ à @@ref:several@@. Sur `web`, écrivez les trois scripts ci-dessous dans `/home/admin/sed`.
""",
    """
**Hint 1.** The greed of `.*`, the negated classes and the whole words are in section @@ref:regex@@,
`\\U` and `\\E` in section @@ref:case@@, the order of the commands and `-n` with `p` in section
@@ref:several@@.
""": """
**Indice 1.** La gourmandise de `.*`, les classes niées et les mots entiers sont dans la section
@@ref:regex@@, `\\U` et `\\E` dans la section @@ref:case@@, l'ordre des commandes et `-n` avec `p` dans la
section @@ref:several@@.
""",
    """
**Hint 2.**

- Try each script with the options of its question: `domain.sed` without `-E` (a group would be
  `\\(...\\)`), `env.sed` with `-E`, `requests.sed` with `-E -n`.
- A part of a line that ends at a known character is a negated class: `[^"]*`, `[^ ]+`. `.*` goes as far
  as it can, to the **last** place where the rest still matches.
- `sed --debug` prints, after each `s`, the text taken by the regex and by each group, under
  `MATCHED REGEX REGISTERS`.
""": """
**Indice 2.**

- Essayez chaque script avec les options de sa question : `domain.sed` sans `-E` (un groupe s'y écrirait
  `\\(...\\)`), `env.sed` avec `-E`, `requests.sed` avec `-E -n`.
- Une partie de ligne qui se termine à un caractère connu est une classe niée : `[^"]*`, `[^ ]+`. `.*`
  va aussi loin que possible, jusqu'au **dernier** endroit où la suite correspond encore.
- `sed --debug` affiche, après chaque `s`, le texte pris par l'expression et par chaque groupe, sous
  `MATCHED REGEX REGISTERS`.
""",
    """
**Hint 3.** Look at the data on `web`; the dots of the `grep` are not escaped, so it shows the names
that look like the domain too:

```
grep -n -i '{old}' /srv/www/intranet/index.html
cat -A /etc/app/settings.conf
head -n 5 /var/log/nginx/access.log
```

What a group takes when it is too greedy (`[a = b] [c]`):

```
echo 'a = b=c' | sed -E 's/^(.*)=(.*)$/[\\1] [\\2]/'
```

Then, after each script, `sed-check NAME`.
""": """
**Indice 3.** Regardez les données sur `web` ; les points du `grep` ne sont pas échappés, il montre donc
aussi les noms qui ressemblent au domaine :

```
grep -n -i '{old}' /srv/www/intranet/index.html
cat -A /etc/app/settings.conf
head -n 5 /var/log/nginx/access.log
```

Ce que prend un groupe trop gourmand (`[a = b] [c]`) :

```
echo 'a = b=c' | sed -E 's/^(.*)=(.*)$/[\\1] [\\2]/'
```

Ensuite, après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `web`: two pages (`domain`: the domain in host names, mail
addresses and URLs, and the look-alikes the question names), two configurations (`env`), two access logs
(`requests`: three kinds of malformed requests).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `web` : deux pages (`domain` : le domaine dans
des noms d'hôte, des adresses de courriel et des URL, et les noms ressemblants que cite la question), deux
configurations (`env`), deux journaux d'accès (`requests` : trois sortes de requêtes mal formées).
""",
    "domain.sed: rename a domain": "domain.sed : renommer un domaine",
    """
Command: `sed -f /home/admin/sed/domain.sed FILE` (basic regular expressions), `FILE` a page such as
`/srv/www/intranet/index.html`.

The company renames its domain `{old}` to `{new}`. Replace every occurrence of `{old}` by `{new}`, as a
whole name: when it is not glued to a letter, a digit or `_` before or after it. So `www.{old}`,
`mail@{old}` and `https://{old}/` change, but not `my{old}` (another name ending with it), nor a name that
continues after it (`{old}munity.net`).

The files of the evaluation also have a name that only looks like it, with other characters where
`{old}` has its dots, and `{old_upper}` in capitals, which stays.
""": """
Commande : `sed -f /home/admin/sed/domain.sed FICHIER` (expressions régulières basiques), `FICHIER` étant une page
comme `/srv/www/intranet/index.html`.

L'entreprise renomme son domaine `{old}` en `{new}`. Remplacez chaque occurrence de `{old}` par `{new}`, comme
nom entier : quand il n'est collé ni à une lettre, ni à un chiffre, ni à `_`, avant ou après lui. Ainsi
`www.{old}`, `mail@{old}` et `https://{old}/` changent, mais pas `my{old}` (un autre nom, qui se termine par
lui), ni un nom qui se prolonge après lui (`{old}munity.net`).

Les fichiers de l'évaluation contiennent aussi un nom qui ne fait que lui ressembler, avec d'autres caractères
à la place des points de `{old}`, et `{old_upper}` en majuscules, qui reste.
""",
    """
**Hint 1.** The whole words and the dots of a host name are at the end of section @@ref:regex@@, the
flags in section @@ref:subst@@.
""": """
**Indice 1.** Les mots entiers et les points d'un nom d'hôte sont à la fin de la section @@ref:regex@@,
les drapeaux dans la section @@ref:subst@@.
""",
    """
**Hint 2.**

- A dot of the regex matches any character until it is escaped: this is what changes the look-alike of
  the line `Partner`. In the replacement, a dot is a plain dot.
- Without a boundary before the name, `my{old}` changes; without a boundary after it, `{old}munity.net`
  does. `.`, `@`, `/` and `:` are no part of a word: `www.{old}` still matches.
- One line of the page holds the domain twice. The name in capitals stays: no flag about the case.
""": """
**Indice 2.**

- Un point de l'expression correspond à n'importe quel caractère tant qu'il n'est pas échappé : c'est ce
  qui change le nom ressemblant de la ligne `Partner`. Dans le remplacement, un point est un point
  ordinaire.
- Sans limite avant le nom, `my{old}` change ; sans limite après, c'est `{old}munity.net`. `.`, `@`, `/`
  et `:` ne font pas partie d'un mot : `www.{old}` correspond toujours.
- Une ligne de la page contient deux fois le domaine. Le nom en capitales reste : aucun drapeau sur la
  casse.
""",
    """
**Hint 3.** On `web`, in `/home/admin/sed/domain.sed`:

```
{program}```

then `sed-check domain`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/sed/domain.sed` :

```
{program}```

puis `sed-check domain`.
""",
    """
**Solution.** The dots escaped (else they match any character), `\\b` at both ends, `g`:

```
{program}```
""": """
**Solution.** Les points échappés (sinon ils correspondent à n'importe quel caractère), `\\b` aux deux bouts,
`g` :

```
{program}```
""",
    "domain.sed: a domain renamed as a whole name": "domain.sed : un domaine renommé comme nom entier",
    "env.sed: settings as shell variables": "env.sed : des paramètres en variables du shell",
    """
Command: `sed -E -f /home/admin/sed/env.sed FILE`, `FILE` a configuration such as `/etc/app/settings.conf`:
lines `name = value` (the name: lower case letters, digits and `_`, starting with a letter; blanks around
`=` or not), comment lines starting with `#` or `;`, empty lines and lines of blanks.

Print each setting as a variable of the shell: the name in **capitals**, `=`, the value between double
quotes (`db_host = db1.example.net` becomes `DB_HOST="db1.example.net"`). The value is everything after
the `=` and the blanks that follow it, kept as it is: it may hold spaces and `=` signs
(`api_query = https://api.example.net/v1?key=1&mode=full`). The comments, the empty lines and the lines
of blanks are not printed.
""": """
Commande : `sed -E -f /home/admin/sed/env.sed FICHIER`, `FICHIER` étant une configuration comme
`/etc/app/settings.conf` : des lignes `nom = valeur` (le nom : lettres minuscules, chiffres et `_`, en
commençant par une lettre ; des blancs autour du `=` ou non), des lignes de commentaire qui commencent par `#`
ou `;`, des lignes vides et des lignes de blancs.

Affichez chaque paramètre comme une variable du shell : le nom en **majuscules**, `=`, la valeur entre guillemets
doubles (`db_host = db1.example.net` devient `DB_HOST="db1.example.net"`). La valeur est tout ce qui suit le
`=` et les blancs qui le suivent, gardé tel quel : elle peut contenir des espaces et des signes `=`
(`api_query = https://api.example.net/v1?key=1&mode=full`). Les commentaires, les lignes vides et les lignes
de blancs ne sont pas affichés.
""",
    """
**Hint 1.** `\\U` and `\\E` are in section @@ref:case@@, the example `key = a=b` in section
@@ref:regex@@, the effect of the order of the commands in section @@ref:several@@.
""": """
**Indice 1.** `\\U` et `\\E` sont dans la section @@ref:case@@, l'exemple `key = a=b` dans la section
@@ref:regex@@, l'effet de l'ordre des commandes dans la section @@ref:several@@.
""",
    """
**Hint 2.**

- First a deletion: blanks or nothing, then `#`, `;` or the end of the line. After it, only settings are
  left for the `s`.
- Two groups. The name is made of the characters that the question allows: with `(.*)`, the first group
  of `api_query` goes up to the last `=` of its value.
- The blanks around `=` stand between the two groups, so they are lost; the quotes are plain characters
  of the replacement.
- The value comes out in capitals too: `\\U` has not been stopped after the name.
""": """
**Indice 2.**

- D'abord une suppression : des blancs ou rien, puis `#`, `;` ou la fin de la ligne. Après elle, il ne
  reste que des paramètres pour le `s`.
- Deux groupes. Le nom est formé des caractères que la question permet : avec `(.*)`, le premier groupe
  de `api_query` va jusqu'au dernier `=` de sa valeur.
- Les blancs autour de `=` sont entre les deux groupes, ils sont donc perdus ; les guillemets sont des
  caractères ordinaires du remplacement.
- La valeur sort elle aussi en capitales : `\\U` n'a pas été arrêté après le nom.
""",
    """
**Hint 3.** On `web`, in `/home/admin/sed/env.sed`:

```
{program}```

then `sed-check env`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/sed/env.sed` :

```
{program}```

puis `sed-check env`.
""",
    """
**Solution.** The comments and empty lines deleted first; then two groups, the first one made of the
characters of a name (with `(.*)` it would take everything up to the **last** `=`), `\\U...\\E` around the
name only:

```
{program}```
""": """
**Solution.** D'abord, les commentaires et les lignes vides supprimés ; puis deux groupes, le premier fait des
caractères d'un nom (avec `(.*)`, il prendrait tout jusqu'au **dernier** `=`), et `\\U...\\E` autour du nom
seulement :

```
{program}```
""",
    "env.sed: NAME=\"value\", the name in capitals": "env.sed : NAME=\"value\", le nom en majuscules",
    "requests.sed: what was asked": "requests.sed : ce qui a été demandé",
    """
Command: `sed -E -n -f /home/admin/sed/requests.sed FILE`, `FILE` an access log of nginx such as
`/var/log/nginx/access.log` (the *combined* format):

```
198.51.100.23 - - [14/Mar/2026:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

For each line whose request (between the first double quotes) has the form `METHOD PATH HTTP/VERSION`,
print the method, the path and the status code, separated by a space: `GET /index.html 200`. The other
lines (a request `-`, a request without version, binary garbage) are not printed.
""": """
Commande : `sed -E -n -f /home/admin/sed/requests.sed FICHIER`, `FICHIER` étant un journal d'accès de nginx comme
`/var/log/nginx/access.log` (le format *combined*) :

```
198.51.100.23 - - [14/Mar/2026:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

Pour chaque ligne dont la requête (entre les premiers guillemets doubles) a la forme
`MÉTHODE CHEMIN HTTP/VERSION`, affichez la méthode, le chemin et le code de statut, séparés par une espace :
`GET /index.html 200`. Les autres lignes (une requête `-`, une requête sans version, des octets binaires sans
signification) ne sont pas affichées.
""",
    """
**Hint 1.** The extraction with `-n` and the flag `p` is in sections @@ref:subst@@ and
@@ref:several@@, the negated classes in section @@ref:regex@@.
""": """
**Indice 1.** L'extraction avec `-n` et le drapeau `p` est dans les sections @@ref:subst@@ et
@@ref:several@@, les classes niées dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- One `s` whose regex describes the **whole** line, from `^` to `$`: what it does not take stays in the
  output. In order: three fields without blank, the date between brackets, the request between quotes,
  three digits, the rest.
- Three groups only: the method, the path, the status code. `HTTP/` and the version are written outside
  the groups; without them in the regex, the request without version is printed too.
- A literal bracket is `\\[`; "anything but a `]`" is `[^]]`, the `]` right after the `^`. The `/` of
  `HTTP/` is written `\\/`, or change the delimiter.
""": """
**Indice 2.**

- Un seul `s` dont l'expression décrit la ligne **entière**, de `^` à `$` : ce qu'elle ne prend pas
  reste dans la sortie. Dans l'ordre : trois champs sans blanc, la date entre crochets, la requête entre
  guillemets, trois chiffres, le reste.
- Trois groupes seulement : la méthode, le chemin, le code de statut. `HTTP/` et la version s'écrivent
  hors des groupes ; s'ils manquent dans l'expression, la requête sans version s'affiche aussi.
- Un crochet littéral est `\\[` ; « tout sauf un `]` » est `[^]]`, le `]` juste après le `^`. Le `/` de
  `HTTP/` s'écrit `\\/`, ou changez de délimiteur.
""",
    """
**Hint 3.** On `web`, in `/home/admin/sed/requests.sed`:

```
{program}```

then `sed-check requests`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/sed/requests.sed` :

```
{program}```

puis `sed-check requests`.
""",
    """
**Solution.** One substitution that rewrites the whole line from three groups, printed by the flag `p`
only when it matched (and `-n` silences the others):

```
{program}```
""": """
**Solution.** Une seule substitution, qui réécrit toute la ligne à partir de trois groupes ; le drapeau `p`
n'affiche la ligne que si la substitution a trouvé une correspondance (et `-n` fait taire les autres) :

```
{program}```
""",
    "requests.sed: extraction with the p flag": "requests.sed : extraction avec le drapeau p",
    "Part 3 - Editing files in place": "Partie 3 - Modifier des fichiers sur place",
    "Editing files in place (on gateway)": "Modifier des fichiers sur place (sur gateway)",
    """
Sections @@ref:inplace@@ and @@ref:config@@. `gateway` keeps in `/srv/config` the configuration it deploys
to the other machines. Write the three scripts below in `/home/admin/sed`. They are run with `sed -i`: the
evaluation then prints the file. Try them on copies (`sed-check` does): `cp /srv/config/hosts /tmp/h;
sed -i -f /home/admin/sed/hosts.sed /tmp/h; cat /tmp/h`.
""": """
Sections @@ref:inplace@@ et @@ref:config@@. `gateway` conserve dans `/srv/config` la configuration qu'il
déploie sur les autres machines. Écrivez les trois scripts ci-dessous dans `/home/admin/sed`. Ils sont lancés avec
`sed -i` : l'évaluation affiche ensuite le fichier. Essayez-les sur des copies (c'est ce que fait
`sed-check`) : `cp /srv/config/hosts /tmp/h; sed -i -f /home/admin/sed/hosts.sed /tmp/h; cat /tmp/h`.
""",
    """
**Hint 1.** What `-i` and `-i.bak` really do, and how to make a script idempotent, are in section
@@ref:inplace@@; the usual changes of a configuration file are in section @@ref:config@@. The files are
in `/srv/config`.
""": """
**Indice 1.** Ce que font vraiment `-i` et `-i.bak`, et la manière de rendre un script idempotent, sont
dans la section @@ref:inplace@@ ; les modifications courantes d'un fichier de configuration sont dans la
section @@ref:config@@. Les fichiers sont dans `/srv/config`.
""",
    """
**Hint 2.**

- Never run your `sed -i` on `/srv/config` itself: `sed-check` starts from these files, and an edited
  one no longer gives the output that it expects.
- With `-i`, nothing comes out on the screen: print the file afterwards, or compare it with the original
  (`diff`).
- Test the second run as well as the first one: it must change nothing.
""": """
**Indice 2.**

- Ne lancez jamais votre `sed -i` sur `/srv/config` même : `sed-check` part de ces fichiers, et un
  fichier modifié ne donne plus la sortie qu'il attend.
- Avec `-i`, rien ne sort à l'écran : affichez le fichier ensuite, ou comparez-le à l'original (`diff`).
- Testez la deuxième exécution autant que la première : elle ne doit rien changer.
""",
    """
**Hint 3.** On `gateway`, a trial on a copy, for `hosts.sed` for example:

```
cp /srv/config/hosts /tmp/h
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /srv/config/hosts /tmp/h
```

then the second run, which must print `idempotent`:

```
cp /tmp/h /tmp/h1
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /tmp/h1 /tmp/h && echo idempotent
```

`sed-check` makes both runs by itself.
""": """
**Indice 3.** Sur `gateway`, un essai sur une copie, pour `hosts.sed` par exemple :

```
cp /srv/config/hosts /tmp/h
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /srv/config/hosts /tmp/h
```

puis la deuxième exécution, qui doit afficher `idempotent` :

```
cp /tmp/h /tmp/h1
sed -i -f /home/admin/sed/hosts.sed /tmp/h
diff /tmp/h1 /tmp/h && echo idempotent
```

`sed-check` fait de lui-même les deux exécutions.
""",
    """
**For the instructor.** The hidden inputs of `gateway`: two sshd_config (the Debian defaults with a first
`match` line in lower case, then a file with active settings, a setting after the `#Match` comment and two
Match blocks, edited twice), two hosts files (the host on the last line, then
as an alias, edited twice), two directories of site files (three and four files).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `gateway` : deux sshd_config (les valeurs par
défaut de Debian avec une première ligne `match` en minuscules, puis un fichier avec des paramètres actifs, un
paramètre après le commentaire `#Match` et deux blocs Match, modifié deux fois), deux
fichiers hosts (l'hôte sur la dernière ligne, puis comme alias, modifié deux fois), deux répertoires de
fichiers de sites (de trois et de quatre fichiers).
""",
    "sshd.sed: harden the SSH server": "sshd.sed : durcir le serveur SSH",
    """
Command: `sed -i -f /home/admin/sed/sshd.sed FILE`, `FILE` a configuration of the SSH server such as
`/srv/config/sshd_config`.

In the lines **before the first line that starts with `Match`** (in any case), make the server listen on
port **{port}**, refuse root logins and password logins:

- each line that sets `Port` becomes `Port {port}`;
- each line that sets `PermitRootLogin` becomes `PermitRootLogin no`;
- each line that sets `PasswordAuthentication` becomes `PasswordAuthentication no`.

A line "sets" a keyword when it is the keyword followed by a blank and a value, maybe commented out (`#`
and blanks before the keyword: `#Port 22`, `# PermitRootLogin yes`) or indented. The keywords of
sshd may be written in any case (`permitrootlogin yes`); other keywords that hold these words
(`#GatewayPorts no`, `#PermitEmptyPasswords no`) stay. The lines from the first `Match` on do not
change (a `#Match` comment is no `Match` line, even when settings follow it). Run twice, the script
changes nothing more: the evaluation runs it twice in a row on its second file.
""": """
Commande : `sed -i -f /home/admin/sed/sshd.sed FICHIER`, `FICHIER` étant une configuration du serveur SSH comme
`/srv/config/sshd_config`.

Dans les lignes **qui précèdent la première ligne commençant par `Match`** (dans n'importe quelle casse),
faites en sorte que le serveur écoute sur le port **{port}** et refuse les connexions de root et les
connexions par mot de passe :

- chaque ligne qui fixe `Port` devient `Port {port}` ;
- chaque ligne qui fixe `PermitRootLogin` devient `PermitRootLogin no` ;
- chaque ligne qui fixe `PasswordAuthentication` devient `PasswordAuthentication no`.

Une ligne « fixe » un mot-clé quand elle est faite de ce mot-clé suivi d'un blanc et d'une valeur,
éventuellement commentée (`#` et des blancs avant le mot-clé : `#Port 22`, `# PermitRootLogin yes`) ou
indentée. Les mots-clés de sshd peuvent s'écrire dans n'importe quelle casse (`permitrootlogin yes`) ; les
autres mots-clés qui contiennent ces mots (`#GatewayPorts no`, `#PermitEmptyPasswords no`) restent. Les lignes
à partir du premier `Match` ne changent pas (un commentaire `#Match` n'est pas une ligne `Match`, même quand
des paramètres le suivent). Lancé deux fois, le script ne change plus rien : l'évaluation le lance deux fois de
suite sur son deuxième fichier.
""",
    """
**Hint 1.** The table and the last paragraph of section @@ref:config@@: a setting commented out or
not, a change limited to a part of the file, a keyword in any case. The flag `I` is in section
@@ref:subst@@.
""": """
**Indice 1.** Le tableau et le dernier paragraphe de la section @@ref:config@@ : un paramètre commenté
ou non, une modification limitée à une partie du fichier, un mot-clé dans n'importe quelle casse. Le
drapeau `I` est dans la section @@ref:subst@@.
""",
    """
**Hint 2.**

- The part to leave alone is a range, from the first `Match` line to the last line of the file; with
  `!`, a block runs on every other line. In the block, one `s` per keyword.
- The `I` is needed in four places: on the address of the range (one block starts with `match`) and on
  each `s` (`permitrootlogin`).
- The range must start at the beginning of a line: else it starts at the comment `#Match User anoncvs`,
  and the setting that follows this comment does not change.
- Before the keyword, `#` and blanks, tabs included; right after it, a blank. The `s` takes the whole
  line (`.*`) and writes it again: a second run gives the same line.
""": """
**Indice 2.**

- La partie à laisser telle quelle est une plage, de la première ligne `Match` à la dernière ligne du
  fichier ; avec `!`, un bloc s'exécute sur toutes les autres lignes. Dans le bloc, un `s` par mot-clé.
- Le `I` est nécessaire à quatre endroits : sur l'adresse de la plage (un bloc commence par `match`) et
  sur chaque `s` (`permitrootlogin`).
- La plage doit commencer au début d'une ligne : sinon elle commence au commentaire
  `#Match User anoncvs`, et le réglage qui suit ce commentaire ne change pas.
- Avant le mot-clé, des `#` et des blancs, tabulations comprises ; juste après, un blanc. Le `s` prend
  toute la ligne (`.*`) et la réécrit : une deuxième exécution donne la même ligne.
""",
    """
**Hint 3.** On `gateway`, in `/home/admin/sed/sshd.sed`:

```
{program}```

then `sed-check sshd`.
""": """
**Indice 3.** Sur `gateway`, dans `/home/admin/sed/sshd.sed` :

```
{program}```

puis `sed-check sshd`.
""",
    """
**Solution.** A block for every line out of the range from the first `Match` to the end; in it, one
substitution per keyword, which writes the whole line (so a second run writes the same line):

```
{program}```
""": """
**Solution.** Un bloc pour chaque ligne hors de la plage qui va du premier `Match` à la fin ; dans ce bloc,
une substitution par mot-clé, qui écrit la ligne entière (une deuxième exécution écrit donc la même ligne) :

```
{program}```
""",
    "sshd.sed: three settings, before Match, idempotent": "sshd.sed : trois paramètres, avant Match, idempotent",
    "hosts.sed: move a host": "hosts.sed : déplacer un hôte",
    """
Command: `sed -i -f /home/admin/sed/hosts.sed FILE`, `FILE` a hosts file such as `/srv/config/hosts`: an
address, then the names of the machine, separated by blanks; comments start with `#`, also at the end of
an entry.

The host `{host}` moves to the address {address}:

- delete every entry line that names `{host}` (as one of its names, a field between blanks or at the end
  of the line; a comment that names it does not count);
- add the line `{address}`, a **tab**, `{host}` at the end of the file.

Names that start with `{host}` (`{host}0`, `{host}-old`) are other hosts. In the first file of the
evaluation, the last line is an entry of `{host}`. Run twice, the script gives the same file: the
evaluation runs it twice in a row on its second file.
""": """
Commande : `sed -i -f /home/admin/sed/hosts.sed FICHIER`, `FICHIER` étant un fichier hosts comme
`/srv/config/hosts` : une adresse, puis les noms de la machine, séparés par des blancs ; les commentaires
commencent par `#`, y compris à la fin d'une entrée.

L'hôte `{host}` passe à l'adresse {address} :

- supprimez chaque ligne d'entrée qui nomme `{host}` (comme l'un de ses noms, un champ entre des blancs ou en
  fin de ligne ; un commentaire qui le nomme ne compte pas) ;
- ajoutez à la fin du fichier la ligne `{address}`, une **tabulation**, `{host}`.

Les noms qui commencent par `{host}` (`{host}0`, `{host}-old`) sont d'autres hôtes. Dans le premier fichier de
l'évaluation, la dernière ligne est une entrée de `{host}`. Lancé deux fois, le script donne le même fichier :
l'évaluation le lance deux fois de suite sur son deuxième fichier.
""",
    """
**Hint 1.** A line that must be there exactly once, deleted then added: the paragraph on idempotency
of section @@ref:inplace@@, with an example on `nameserver`. The alternative `\\|` and the negated class
are in section @@ref:regex@@.
""": """
**Indice 1.** Une ligne qui doit être là exactement une fois, supprimée puis ajoutée : le paragraphe sur
l'idempotence de la section @@ref:inplace@@, avec un exemple sur `nameserver`. L'alternative `\\|` et la
classe niée sont dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- The order of the two commands matters: a `d` that comes first and deletes the last line ends the
  cycle, and the new line is not added. It is also what a second run does: it deletes the line that the
  first one has added.
- The address of the `d` describes the line from its start: characters that are no `#`, a blank, the
  name, then a blank **or** the end of the line. `\\b{host}\\b` also deletes `{host}-old` and the
  comments: a dash ends a word.
- In the text of `a`, `\\t` is a tab: `cat -A` must show `{address}^I{host}$` on the last line.
""": """
**Indice 2.**

- L'ordre des deux commandes compte : un `d` qui vient en premier et supprime la dernière ligne termine
  le cycle, et la nouvelle ligne n'est pas ajoutée. C'est aussi ce que fait une deuxième exécution :
  elle supprime la ligne que la première a ajoutée.
- L'adresse du `d` décrit la ligne depuis son début : des caractères qui ne sont pas `#`, un blanc, le
  nom, puis un blanc **ou** la fin de la ligne. `\\b{host}\\b` supprime aussi `{host}-old` et les
  commentaires : un tiret termine un mot.
- Dans le texte de `a`, `\\t` est une tabulation : `cat -A` doit montrer `{address}^I{host}$` sur la
  dernière ligne.
""",
    """
**Hint 3.** On `gateway`, in `/home/admin/sed/hosts.sed`:

```
{program}```

then `sed-check hosts`.
""": """
**Indice 3.** Sur `gateway`, dans `/home/admin/sed/hosts.sed` :

```
{program}```

puis `sed-check hosts`.
""",
    """
**Solution.** Delete, then add, with the `$a` **first**: when the last line is deleted, a `d` that ran
before would end the cycle and the `a` would never run. The address allows no `#` before the name, which
must be followed by a blank or the end of the line; `\\t` in the text of `a` is a tab (GNU):

```
{program}```
""": """
**Solution.** Supprimer, puis ajouter, avec le `$a` **en premier** : quand la dernière ligne est supprimée, un
`d` exécuté avant lui terminerait le cycle, et le `a` ne s'exécuterait jamais. L'adresse n'admet pas de `#`
avant le nom, qui doit être suivi d'un blanc ou de la fin de la ligne ; `\\t` dans le texte de `a` est une
tabulation (GNU) :

```
{program}```
""",
    "hosts.sed: delete then append, $a first": "hosts.sed : supprimer puis ajouter, $a en premier",
    "sites.sed: move the sites to another port": "sites.sed : déplacer les sites vers un autre port",
    """
Command: `sed -E -i.bak -f /home/admin/sed/sites.sed DIR/*.conf`: the script edits **several files** of sites
of nginx at once (such as `/srv/config/sites/*.conf`), each one keeping its original as `NAME.bak`.

- Every `listen` directive on port 80 (`listen 80;`, `listen 80 default_server;`, `listen [::]:80;`)
  moves to port **{listen}**; other ports (`listen 8080;`, `listen 443 ssl;`) and other directives stay.
- Each file ends with the line `{mark}`.

The evaluation prints every file of the directory afterwards, the backups too.
""": """
Commande : `sed -E -i.bak -f /home/admin/sed/sites.sed RÉP/*.conf` : le script modifie **plusieurs fichiers** de
sites de nginx d'un coup (comme `/srv/config/sites/*.conf`), chacun gardant son original sous le nom
`NOM.bak`.

- Chaque directive `listen` sur le port 80 (`listen 80;`, `listen 80 default_server;`, `listen [::]:80;`)
  passe au port **{listen}** ; les autres ports (`listen 8080;`, `listen 443 ssl;`) et les autres directives
  restent.
- Chaque fichier se termine par la ligne `{mark}`.

L'évaluation affiche ensuite chaque fichier du répertoire, les sauvegardes aussi.
""",
    """
**Hint 1.** Several files edited at once, their backups and the last line of each one are in section
@@ref:inplace@@; the groups with `-E` in section @@ref:regex@@, their use in the replacement in section
@@ref:subst@@.
""": """
**Indice 1.** Plusieurs fichiers modifiés à la fois, leurs sauvegardes et la dernière ligne de chacun
sont dans la section @@ref:inplace@@ ; les groupes avec `-E` dans la section @@ref:regex@@, leur emploi
dans le remplacement dans la section @@ref:subst@@.
""",
    """
**Hint 2.**

- What stands around the 80 is kept by groups: before it, `listen`, the blanks and maybe `[::]:`; after
  it, a `;` or a space. Without this last character, `8080` changes too.
- `\\1{listen}` is right: a reference has one digit, so this is the group 1 followed by the port.
- The brackets of `[::]` are literal characters: `\\[::\\]`. Two groups may be nested: their numbers
  follow the order of the opening parentheses.
- The mark is added by the command `a` on the last line: with `-i`, each file has its own last line. The
  option makes the backups, the script does nothing about them.
""": """
**Indice 2.**

- Ce qui entoure le 80 est gardé par des groupes : avant, `listen`, les blancs et peut-être `[::]:` ;
  après, un `;` ou une espace. Sans ce dernier caractère, `8080` change aussi.
- `\\1{listen}` est juste : une référence a un seul chiffre, c'est donc le groupe 1 suivi du port.
- Les crochets de `[::]` sont des caractères littéraux : `\\[::\\]`. Deux groupes peuvent être imbriqués :
  leurs numéros suivent l'ordre des parenthèses ouvrantes.
- La marque s'ajoute par la commande `a` sur la dernière ligne : avec `-i`, chaque fichier a la sienne.
  C'est l'option qui fait les sauvegardes, le script ne s'en occupe pas.
""",
    """
**Hint 3.** On `gateway`, in `/home/admin/sed/sites.sed`:

```
{program}```

then `sed-check sites`.
""": """
**Indice 3.** Sur `gateway`, dans `/home/admin/sed/sites.sed` :

```
{program}```

puis `sed-check sites`.
""",
    """
**Solution.** The `80` must be followed by `;` or a blank (else `8080` would match); with `-i`, each file
is a stream of its own, so `$a` adds the mark to each file:

```
{program}```
""": """
**Solution.** Le `80` doit être suivi de `;` ou d'un blanc (sinon `8080` correspondrait) ; avec `-i`, chaque
fichier est un flux à part, donc `$a` ajoute la marque à chaque fichier :

```
{program}```
""",
    "sites.sed: several files, -i.bak, $ of each file": "sites.sed : plusieurs fichiers, -i.bak, $ de chaque fichier",
    "Bonus - Changing the case": "Bonus - Changer la casse",
    "Bonus: changing the case (on gateway)": "Bonus : changer la casse (sur gateway)",
    """
Section @@ref:case@@. Two scripts for the titles of the pages of the site, one title per line (such as
`/srv/www/titles.txt`), run with `sed -E -f /home/admin/sed/NAME.sed FILE`:

1. `slug.sed`: the **slug** of each title, the form used in URLs: in lower case, every run of
   characters that are not ASCII letters or digits replaced by one `-`, without `-` at the start or at
   the end: `  Quick start: sed & awk!` becomes `quick-start-sed-awk`.
2. `title-case.sed`: each **word** (a run of letters) with its first letter in capitals and the others in
   lower case: `hELLO o'neil, e-mail` becomes `Hello O'Neil, E-Mail`. Everything else stays.
""": """
Section @@ref:case@@. Deux scripts pour les titres des pages du site, un titre par ligne (comme
`/srv/www/titles.txt`), lancés par `sed -E -f /home/admin/sed/NOM.sed FICHIER` :

1. `slug.sed` : le **slug** de chaque titre, la forme utilisée dans les URL : en minuscules, chaque suite de
   caractères qui ne sont ni des lettres ASCII ni des chiffres remplacée par un seul `-`, sans `-` au début ni
   à la fin : `  Quick start: sed & awk!` devient `quick-start-sed-awk`.
2. `title-case.sed` : chaque **mot** (une suite de lettres) avec sa première lettre en majuscule et les autres
   en minuscules : `hELLO o'neil, e-mail` devient `Hello O'Neil, E-Mail`. Tout le reste ne change pas.
""",
    """
**Hint 1.** The table and the last paragraph of section @@ref:case@@ (the order of the sequences
matters); several `s` one after the other are in section @@ref:several@@.
""": """
**Indice 1.** Le tableau et le dernier paragraphe de la section @@ref:case@@ (l'ordre des séquences
compte) ; plusieurs `s` à la suite sont dans la section @@ref:several@@.
""",
    """
**Hint 2.**

- `slug.sed`: first every run of other characters becomes one `-` (`+` in the regex, `g` as flag), which
  may leave a dash at the start and one at the end: remove each of them with its own `s`. The lower case
  comes last, on the whole line.
- `title-case.sed`: a word is a run of letters, small **and** capital: with `[a-z]+`, `SED` stays as it
  is. The apostrophe and the dash are no letters, so `O'Neil` and `E-Mail` come out by themselves.
- Every word comes out entirely in lower case: the two sequences are in the wrong order.
""": """
**Indice 2.**

- `slug.sed` : d'abord, chaque suite d'autres caractères devient un seul `-` (`+` dans l'expression, `g`
  comme drapeau), ce qui peut laisser un tiret au début et un à la fin : supprimez chacun par son propre
  `s`. Les minuscules viennent en dernier, sur toute la ligne.
- `title-case.sed` : un mot est une suite de lettres, minuscules **et** majuscules : avec `[a-z]+`,
  `SED` reste tel quel. L'apostrophe et le tiret ne sont pas des lettres : `O'Neil` et `E-Mail` viennent
  donc d'eux-mêmes.
- Tous les mots sortent entièrement en minuscules : les deux séquences sont dans le mauvais ordre.
""",
    """
**Hint 3.** On `gateway`, in `/home/admin/sed/slug.sed`:

```
{slug}```

and in `/home/admin/sed/title-case.sed`:

```
{title_case}```

then `sed-check slug title-case`.
""": """
**Indice 3.** Sur `gateway`, dans `/home/admin/sed/slug.sed` :

```
{slug}```

et dans `/home/admin/sed/title-case.sed` :

```
{title_case}```

puis `sed-check slug title-case`.
""",
    """
**Solution.** `slug.sed`: the runs replaced, the ends trimmed, then everything in lower case:

```
{slug}```

`title-case.sed`: `\\L` then `\\u` (in the other order, `\\L` cancels `\\u`):

```
{title_case}```
""": """
**Solution.** `slug.sed` : les suites remplacées, les bouts retirés, puis tout en minuscules :

```
{slug}```

`title-case.sed` : `\\L` puis `\\u` (dans l'autre ordre, `\\L` annule `\\u`) :

```
{title_case}```
""",
    "slug.sed: \\L and runs of other characters": "slug.sed : \\L et suites d'autres caractères",
    "title-case.sed: \\L\\u on each word": "title-case.sed : \\L\\u sur chaque mot",
}}
