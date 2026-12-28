"""awk 2: strings, several files and scripts.

The second of two labs on awk (the first, ``awk1.py``: fields, patterns, computing, arrays). The students write
awk programs on three machines on the Debian 13 base image (gawk 5.2.1 is ``awk`` there), each holding the data of
one part where they would live on real servers:

- ``app`` (part 1, strings and regular expressions): the access log of a shop (``/var/log/shop/access.log``),
  its INI configuration (``/etc/shop/shop.ini``) and its application log (``/var/log/shop/app.log``):
  ``iso-dates.awk``, ``ini.awk``, ``mask.awk``;
- ``admin`` (part 2, several files, parameters and records of several lines; one program of the bonus): an
  inventory of addresses and a firewall log, the ``df -P`` outputs of several servers, an LDIF export of the
  directory, a CSV of assets with quoted fields: ``drops-by-name.awk``, ``over.awk`` (``-v limit=N``),
  ``ldif.awk``; bonus ``assets.awk`` (FPAT);
- ``bastion`` (part 3, a complete awk script; the other program of the bonus): ``/var/log/auth.log`` (OpenSSH 10;
  ``auth.log.1``, an older log without accepted login and with the status 0, which awk-check gives ``ssh-report``
  as ``ssh-report-rotated``), ``/var/log/vpn/sessions.log``: the executable awk script
  ``/usr/local/bin/ssh-report`` (a report and an exit status); bonus ``sessions.awk`` (mktime, sorted traversal).

The programs go in ``/home/admin/awk`` of their machine (``ssh-report`` in ``/usr/local/bin``). ``awk-check``
(``/usr/local/bin``, written by ``initial``) runs them on the data of the machine and compares their output with
the expected one (``/home/admin/awk/expected``).

Grading: the data of the machines are never graded. At each evaluation one test per machine writes **hidden
inputs** of the same formats (drawn from ``Data.seed``, with the edge cases each question names) into a temporary
directory (``lib/program_check.py``), runs every program with a timeout and compares the output with a Python
reference of the lab. A program gets its points when both of its runs are right, half when one is. ``over.awk``
runs on three ``df`` files in a sub-directory, with two limits. ``ssh-report``: the report on two logs (run with
``awk -f``; the second one has no accepted login), the exit status on each (counted where the report is right),
and one run by its name (shebang and execute bit), the three on a terminal: without ``close()`` the sorted lines
come last there, while a file holds them in the right order. Values drawn per
instance: the two keys ``mask.awk`` hides, the failure limit of ``ssh-report``.

Points: part 1 = 10, part 2 = 12, part 3 = 10, bonus 4 (32 + 4). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference programs, shown to the instructor at the end of each question.
"""

import csv
import io
import random
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from ipaddress import IPv4Network
from typing import Callable, Dict, List, Tuple

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import CheckEntry, ProgramCase, case_ok, cases_passed, check_cmd, check_script, parse_runs
from sysadmin import LOGIN_SHELL, lock_root_password

default_language = "en"
tr = make_tr(default_language)

title = tr("awk 2: strings, several files and scripts", fr="awk 2 : chaînes, plusieurs fichiers et scripts")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("app", "admin", "bastion")
AWK_DIR = "/home/admin/awk"
OLD_AWK_DIR = "/root/awk"  # where the students of the projects started before 2026-12-28 write, as root
EXPECTED_DIR = f"{AWK_DIR}/expected"
OWNER = "admin:admin"
CHECK = "/usr/local/bin/awk-check"
REPORT = "/usr/local/bin/ssh-report"
SHOP_ACCESS = "/var/log/shop/access.log"
SHOP_INI = "/etc/shop/shop.ini"
APP_LOG = "/var/log/shop/app.log"
INVENTORY = "/srv/inventory/hosts.txt"
DROPS_LOG = "/var/log/firewall/drops.log"
DF_DIR = "/srv/inventory/df"
LDIF = "/var/backups/ldap/people.ldif"
ASSETS = "/srv/inventory/assets.csv"
AUTH_LOG = "/var/log/auth.log"
AUTH_LOG_OLD = "/var/log/auth.log.1"
SESSIONS_LOG = "/var/log/vpn/sessions.log"
SAMPLE_LIMIT = 80   # the limit awk-check gives over.awk
CHECK_TIMEOUT = 120

NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "wendy", "yann")
SURNAMES = ("Martin", "Bernard", "Petit", "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Lefebvre", "Michel",
            "Garcia", "Roux", "Fournier", "Girard")
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble",
         "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit", "thistle", "tundra",
         "walnut", "willow", "yarrow", "zephyr")
SECRET_KEYS = ("password", "token", "api_key", "secret")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _address(rnd) -> str:
    return f"{rnd.choice(('192.0.2', '198.51.100', '203.0.113'))}.{rnd.randint(2, 254)}"


def _addresses(rnd, count: int) -> List[str]:
    out = set()
    while len(out) < count:
        out.add(_address(rnd))
    out = sorted(out)
    rnd.shuffle(out)
    return out


def _token(rnd, n: int) -> str:
    return "".join(rnd.choice(ALNUM) for _ in range(n))


# ---------------------------------------------------------------------------
# part 1 (app): the access log of the shop, its INI file, its application log
# ---------------------------------------------------------------------------

SHOP_PATHS = ("/", "/cart", "/checkout", "/account", "/admin", "/search?q={w}", "/product/{w}", "/category/{w}")
AGENTS = ("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "curl/8.14.1",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_5) AppleWebKit/605.1.15 Safari/605.1.15")


def shop_access_text(rnd, per_month: Tuple[int, int]) -> str:
    """A year of requests to the shop: every month has requests, the days and hours have one or two
    digits written on two."""
    year = rnd.choice((2025, 2026))
    stamps = []
    for month in range(1, 13):
        for _ in range(rnd.randint(*per_month)):
            stamps.append(datetime(year, month, rnd.randint(1, 28), rnd.randint(0, 23), rnd.randint(0, 59),
                                   rnd.randint(0, 59)))
    lines = []
    for t in sorted(stamps):
        path = rnd.choice(SHOP_PATHS).replace("{w}", rnd.choice(WORDS))
        status, size = (200, rnd.randint(900, 40000)) if rnd.random() < 0.85 else (404, rnd.randint(150, 200))
        stamp = f"{t:%d}/{MONTHS[t.month - 1]}/{t:%Y}:{t:%H:%M:%S} +0000"
        lines.append(f'{_address(rnd)} - - [{stamp}] "GET {path} HTTP/1.1" {status} {size} "-" '
                     f'"{rnd.choice(AGENTS)}"\n')
    return "".join(lines)


def hidden_access(d, i: int) -> str:
    return shop_access_text(_rnd(d, f"hidden:access:{i}"), (1, 3))


def ref_iso_dates(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        f = line.split()
        day, month, rest = f[3][1:].split("/")
        year, hh, mm, ss = rest.split(":")
        out.append(f"{year}-{MONTHS.index(month) + 1:02d}-{day} {hh}:{mm}:{ss} {f[6]}\n")
    return "".join(out)


def ini_text(rnd, d) -> str:
    """An INI file with every case of ini.awk: blanks around the keys, the values and '=', an indented key, ';' and
    '#' comments (one indented), empty lines and a line of blanks, '=' inside a value, an empty value, keys before
    the first section, a section name with blanks inside its brackets."""
    word = rnd.choice(WORDS)
    db_host = f"{rnd.choice(WORDS)}.example.net"
    lines = [
        f"; configuration of the {word} shop",
        f"name = The {word.title()} shop",
        f"currency={rnd.choice(('EUR', 'USD', 'GBP'))}",
        "",
        "[database]",
        f"host = {db_host}",
        f"   port = {rnd.choice((3306, 3307, 5432))}",
        f"user={word}",
        f"password = {_token(rnd, 12)}",
        f"dsn = mysql:host={db_host};port=3306;dbname={word}",
        "   ",
        "# the cache of the pages",
        f"[ {rnd.choice(('cache', 'sessions'))} ]",
        f"backend = {rnd.choice(('redis', 'memcached'))}",
        f"ttl= {rnd.randint(60, 900)}",
        f"\tservers = 10.0.{rnd.randint(1, 9)}.5:6379, 10.0.{rnd.randint(1, 9)}.6:6379",
        "",
        "    ; the outgoing mail",
        "[mail]",
        f"from = {word}@example.org",
        "relay =",
        f"subject_prefix = [{word.title()}]",
    ]
    extra = [f"{w} = {rnd.randint(1, 99)}" for w in rnd.sample(("timeout", "retries", "workers", "max_items"), 2)]
    position = rnd.choice((5, 13, 18))
    lines[position + 1:position + 1] = extra
    return "\n".join(lines) + "\n"


def hidden_ini(d, i: int) -> str:
    return ini_text(_rnd(d, f"hidden:ini:{i}"), d)


def ref_ini(text: str, d=None) -> str:
    out, section = [], ""
    for line in text.splitlines():
        s = line.strip(" \t")
        if not s or s[0] in ";#":
            continue
        if s.startswith("["):
            section = s[1:].rstrip(" \t")
            section = (section[:-1] if section.endswith("]") else section).strip(" \t")
            continue
        i = line.index("=")
        key, value = line[:i].strip(" \t"), line[i + 1:].strip(" \t")
        out.append(f"{section + '.' if section else ''}{key}={value}\n")
    return "".join(out)


APP_ACTIONS = ("login", "logout", "order", "refund", "export", "password-change")


def app_log_text(rnd, d, count: int) -> str:
    """The application log: the two keys of the instance (alone, together, twice on a line, at the end of a line),
    other keys that stay, e-mail addresses (one inside angle brackets)."""
    k1, k2 = d.keys
    start = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330), hours=8)
    lines = []
    for n in range(count):
        t = start + timedelta(seconds=n * rnd.randint(20, 400))
        user = rnd.choice(NAMES)
        mail = f"{user}.{rnd.choice(SURNAMES).lower()}@{rnd.choice(('example.org', 'example.net', 'mail.example.com'))}"
        kind = n % 6
        if kind == 0:
            msg = f"user={user} action=login {k1}={_token(rnd, 10)} from={_address(rnd)}"
        elif kind == 1:
            msg = f"user={user} action=export {k2}={_token(rnd, 24)} rows={rnd.randint(1, 900)}"
        elif kind == 2:
            msg = f"user={user} action=password-change {k1}={_token(rnd, 8)} {k1}={_token(rnd, 8)} mail={mail}"
        elif kind == 3:
            msg = f"order={rnd.randint(1000, 9999)} confirmation sent to {mail} session={_token(rnd, 6)}"
        elif kind == 4:
            msg = f"user={user} action={rnd.choice(APP_ACTIONS)} {k2}={_token(rnd, 16)} {k1}={_token(rnd, 9)}"
        else:
            msg = f"mail to <{mail}> refused, user={user} {k2}={_token(rnd, 12)}"
        level = rnd.choice(("INFO", "INFO", "WARN", "DEBUG"))
        lines.append(f"{t:%Y-%m-%dT%H:%M:%S} {level} {msg}\n")
    return "".join(lines)


def hidden_app(d, i: int) -> str:
    return app_log_text(_rnd(d, f"hidden:app:{i}"), d, 12 if i == 1 else 18)


def ref_mask(text: str, d) -> str:
    out = []
    for line in text.splitlines():
        for key in d.keys:
            line = re.sub(rf"{key}=[^ ]*", f"{key}=***", line)
        out.append(re.sub(r"[A-Za-z0-9._%+-]+@", "***@", line) + "\n")
    return "".join(out)


# ---------------------------------------------------------------------------
# part 2 (admin): the inventory and the firewall log, df outputs, LDIF, assets
# ---------------------------------------------------------------------------

HOST_NAMES = ("web1", "web2", "db1", "db2", "backup", "mail", "proxy", "build", "monitor", "nas", "printer3",
              "laptop-ops")
TEAMS = ("team-web", "team-data", "team-ops", "team-desk")


def inventory_and_drops(rnd, hosts: int, unknown: int, drops: int) -> Tuple[str, str]:
    """hosts.txt (address name owner; comments, an empty line, a machine with two addresses, an address that
    never drops) and the firewall log (SRC= at two places, unknown sources)."""
    names = rnd.sample(HOST_NAMES, hosts)
    addresses = _addresses(rnd, hosts + 1 + unknown)
    rows = [(addresses[k], names[k]) for k in range(hosts)] + [(addresses[hosts], names[0])]  # names[0] twice
    inventory = ["# address        name       owner"]
    for k, (address, name) in enumerate(rows):
        if k == hosts // 2:
            inventory += ["", "# the second room"]
        sep = rnd.choice((" ", "\t", "    "))
        inventory.append(f"{address}{sep}{name}{sep}{rnd.choice(TEAMS)}")
    silent = rows[1][0]  # an address of the inventory that never drops
    sources = [a for a, _ in rows if a != silent] + addresses[hosts + 1:]
    start = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330), hours=rnd.randint(0, 20))
    lines = []
    for n in range(drops):
        source = sources[n] if n < len(sources) else rnd.choice(sources)
        t = start + timedelta(seconds=n * rnd.randint(3, 90))
        dst = f"10.{rnd.randint(0, 9)}.{rnd.randint(0, 9)}.{rnd.randint(2, 250)}"
        mac = f"MAC=52:54:00:{rnd.randint(16, 255):02x}:{rnd.randint(16, 255):02x}:{rnd.randint(16, 255):02x} " \
            if n == 0 or rnd.random() < 0.4 else ""  # SRC= is not always the fifth word
        proto, dpt = rnd.choice((("TCP", 22), ("TCP", 3389), ("TCP", 445), ("UDP", 161), ("TCP", 23)))
        lines.append(f"{t:%Y-%m-%dT%H:%M:%S} DROP IN=eth0 OUT= {mac}SRC={source} DST={dst} LEN={rnd.randint(40, 80)} "
                     f"PROTO={proto} SPT={rnd.randint(1024, 65535)} DPT={dpt}\n")
    return "\n".join(inventory) + "\n", "".join(lines)


def hidden_inventory(d, i: int) -> Tuple[str, str]:
    rnd = _rnd(d, f"hidden:drops:{i}")
    return inventory_and_drops(rnd, 5 if i == 1 else 6, 2, 22 if i == 1 else 30)


def ref_drops_by_name(hosts_txt: str, drops: str, d=None) -> str:
    names = {}
    for line in hosts_txt.splitlines():
        f = line.split()
        if f and not f[0].startswith("#"):
            names[f[0]] = f[1]
    counts: Dict[str, int] = {}
    for line in drops.splitlines():
        source = next(tok[4:] for tok in line.split() if tok.startswith("SRC="))
        who = names.get(source, source)
        counts[who] = counts.get(who, 0) + 1
    return "".join(f"{w} {n}\n" for w, n in counts.items())


DF_HEADER = "Filesystem     1024-blocks     Used Available Capacity Mounted on"
MOUNTS = ("/var", "/home", "/srv", "/var/lib/mysql", "/backup", "/opt", "/tmp", "/var/log")


def df_text(rnd, uses: List[int]) -> str:
    """The output of df -P: the root first, then file systems of the given uses (%)."""
    rows = []
    mounts = ["/"] + rnd.sample(MOUNTS, len(uses) - 1)
    for k, (mount, use) in enumerate(zip(mounts, uses)):
        size = rnd.randint(2, 900) * 1048576 // 4
        used = size * use // 100
        device = "tmpfs" if mount == "/tmp" else f"/dev/{rnd.choice(('sda', 'sdb', 'vda', 'nvme0n1p'))}{k + 1}"
        rows.append(f"{device:<14} {size:>11} {used:>8} {size - used:>9} {use:>8}% {mount}")
    return DF_HEADER + "\n" + "\n".join(rows) + "\n"


def hidden_df(d) -> Tuple[Dict[str, str], Tuple[int, int]]:
    """Three servers (files df/<server>.txt) and the two limits of the evaluation: uses of exactly each limit,
    100 %, uses of one digit (a string comparison gets them wrong), and a few between."""
    rnd = _rnd(d, "hidden:df")
    low, high = rnd.randint(70, 84), rnd.randint(86, 95)
    pool = [low, high, 100, rnd.randint(1, 9), rnd.randint(1, 9), rnd.randint(low + 1, high - 1),
            rnd.randint(10, low - 1), rnd.randint(10, low - 1), rnd.randint(high + 1, 99), rnd.randint(10, 60)]
    rnd.shuffle(pool)
    servers = rnd.sample(HOST_NAMES[:9], 3)
    cut = sorted(rnd.sample(range(2, len(pool) - 1), 2))
    groups = [pool[:cut[0]], pool[cut[0]:cut[1]], pool[cut[1]:]]
    return {f"df/{s}.txt": df_text(rnd, g) for s, g in zip(servers, groups)}, (low, high)


def ref_over(files: List[Tuple[str, str]], limit: int) -> str:
    out = []
    for name, text in files:
        server = name.rsplit("/", 1)[-1]
        server = server[:-4] if server.endswith(".txt") else server
        for line in text.splitlines()[1:]:
            f = line.split()
            if int(f[4].rstrip("%")) >= limit:
                out.append(f"{server} {f[5]} {f[4]}\n")
    return "".join(out)


def ldif_text(rnd, people: int) -> str:
    """An LDIF export: the version line, organisational units, people (posixAccount, attributes in any order,
    uidNumber next to uid, some without mail), contacts without posixAccount, groups with memberUid; one to three
    empty lines between the entries, comments."""
    base = "dc=example,dc=org"
    users = rnd.sample(NAMES, people)
    entries = [[f"dn: ou=people,{base}", "objectClass: organizationalUnit", "ou: people"],
               [f"dn: ou=groups,{base}", "objectClass: organizationalUnit", "ou: groups"]]
    for k, user in enumerate(users):
        surname = rnd.choice(SURNAMES)
        attributes = [f"cn: {user.title()} {surname}", f"sn: {surname}", f"uid: {user}",
                      f"uidNumber: {2001 + k}", f"gidNumber: {2001 + k}", f"homeDirectory: /home/{user}",
                      "objectClass: inetOrgPerson", "objectClass: posixAccount"]
        if k % 3 != 1:
            attributes.append(f"mail: {user}.{surname.lower()}@example.org")
        rnd.shuffle(attributes)
        uid, number = attributes.index(f"uid: {user}"), attributes.index(f"uidNumber: {2001 + k}")
        if (k == 0 and number > uid) or (k == 1 and number < uid):  # uidNumber before uid, then after
            attributes[uid], attributes[number] = attributes[number], attributes[uid]
        entry = [f"dn: uid={user},ou=people,{base}"] + attributes
        if k == 0 or rnd.random() < 0.4:
            entry.insert(0, f"# {user}, people, example.org")
        entries.append(entry)
    for name in rnd.sample(("printer", "supplier", "auditor"), 2):
        entries.append([f"dn: cn={name},ou=people,{base}", "objectClass: inetOrgPerson", f"cn: {name}",
                        f"sn: {name}", f"mail: {name}@partner.example.com"])
    entries.append([f"dn: cn=staff,ou=groups,{base}", "objectClass: posixGroup", "cn: staff", "gidNumber: 3000"]
                   + [f"memberUid: {u}" for u in users[:3]])
    rnd.shuffle(entries[2:])
    text = "version: 1\n"
    for k, entry in enumerate(entries):
        text += "\n" * (3 if k == 2 else rnd.choice((1, 1, 2, 3))) + "\n".join(entry) + "\n"
    return text


def hidden_ldif(d, i: int) -> str:
    return ldif_text(_rnd(d, f"hidden:ldif:{i}"), 4 if i == 1 else 6)


def ref_ldif(text: str, d=None) -> str:
    out = []
    for record in re.split(r"\n{2,}", text.strip("\n")):
        lines = record.split("\n")
        uid = next((x[5:] for x in reversed(lines) if x.startswith("uid: ")), "")
        mail = next((x[6:] for x in reversed(lines) if x.startswith("mail: ")), "-")
        if "objectClass: posixAccount" in lines:
            out.append(f"{uid} {mail}\n")
    return "".join(out)


VENDORS = ("Dell, Inc.", "Cisco Systems, Inc.", "Lenovo", "Hewlett Packard Enterprise", "Synology", "APC")
MODELS = ("PowerEdge R650", "Catalyst 9200", "ThinkSystem SR630", "ProLiant DL360", "DS923+", "Smart-UPS 1500")
LOCATIONS = ("Room 3, rack 2", "Room 1, rack 4", "Storage", "Room 2", "Room 3, rack 1", "Office B, desk 12")


def _csv_field(value: str) -> str:
    return f'"{value}"' if "," in value else value


def assets_text(rnd, count: int) -> str:
    """A CSV of assets: quoted fields with commas (vendor, location), empty fields (model, purchase date)."""
    lines = ["tag,vendor,model,location,purchased"]
    tags = rnd.sample(range(1000, 9999), count)
    for k, tag in enumerate(tags):
        model = "" if k % 4 == 2 else rnd.choice(MODELS)
        bought = "" if k % 5 == 3 else f"20{rnd.randint(19, 26)}-{rnd.randint(1, 12):02d}-{rnd.randint(1, 28):02d}"
        location = LOCATIONS[k % len(LOCATIONS)] if k < len(LOCATIONS) else rnd.choice(LOCATIONS)
        lines.append(",".join(_csv_field(v) for v in (f"A-{tag}", rnd.choice(VENDORS), model, location, bought)))
    return "\n".join(lines) + "\n"


def hidden_assets(d, i: int) -> str:
    return assets_text(_rnd(d, f"hidden:assets:{i}"), 8 if i == 1 else 11)


def ref_assets(text: str, d=None) -> str:
    rows = list(csv.reader(io.StringIO(text)))[1:]
    return "".join(f"{r[0]} {r[3]}\n" for r in rows)


# ---------------------------------------------------------------------------
# part 3 (bastion): auth.log; bonus: the VPN sessions
# ---------------------------------------------------------------------------

VALID_USERS = ("root", "alice", "bob", "deploy", "backup")
INVALID_USERS = ("admin1", "test", "oracle", "ubuntu", "pi", "guest", "postgres", "user")


def _syslog(t: datetime, rnd, process: str, message: str) -> str:
    return f"{t:%Y-%m-%dT%H:%M:%S}.{rnd.randint(0, 999999):06d}+00:00 bastion {process}: {message}\n"


def auth_text(rnd, limit: int, top: int, addresses: int, accepted: bool = True) -> str:
    """An auth.log of OpenSSH 10 (sshd-session): failed logins per address all different (the first has *top*),
    some for invalid users (with their 'Invalid user' line; every name drawn used, one of them twice), accepted
    logins (publickey with the key after, and password; none when not *accepted*), and lines of pam, cron, sudo,
    logind that must not count."""
    counts = [top] + sorted(rnd.sample(range(1, top), min(addresses - 1, top - 1)), reverse=True)
    sources = _addresses(rnd, len(counts))
    events = []
    start = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330), hours=rnd.randint(0, 12))

    def when():
        return start + timedelta(seconds=rnd.randint(0, 6 * 3600))

    invalid_names = rnd.sample(INVALID_USERS, rnd.randint(2, 4))
    for a, (address, n) in enumerate(zip(sources, counts)):
        for k in range(n):
            pid, port, t = rnd.randint(1000, 60000), rnd.randint(1024, 65535), when()
            process = f"sshd-session[{pid}]"
            if a == 0 and k < len(invalid_names):     # every invalid name, from the first address
                name = invalid_names[k]
            elif a == 1 and k == 0:                   # the first name again: counted once
                name = invalid_names[0]
            else:
                name = rnd.choice(invalid_names) if rnd.random() < 0.45 else None
            if name:
                events.append((t, process, f"Invalid user {name} from {address} port {port}"))
                events.append((t + timedelta(seconds=2), process,
                               f"Failed password for invalid user {name} from {address} port {port} ssh2"))
                who = name
            else:
                who = rnd.choice(VALID_USERS)
                events.append((t, process, f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
                                           f"tty=ssh ruser= rhost={address}  user={who}"))
                events.append((t + timedelta(seconds=2), process,
                               f"Failed password for {who} from {address} port {port} ssh2"))
            events.append((t + timedelta(seconds=3), process,
                           f"Connection closed by authenticating user {who} {address} port {port} [preauth]"))
    logins = rnd.randint(2, 6)
    for k in range(logins if accepted else 0):
        pid, user, t = rnd.randint(1000, 60000), rnd.choice(("alice", "bob", "deploy")), when()
        client = f"10.{rnd.randint(0, 9)}.{rnd.randint(0, 9)}.{rnd.randint(2, 250)}"
        process = f"sshd-session[{pid}]"
        if k == 0 or (k > 1 and rnd.random() < 0.6):  # a publickey login (the key after ssh2), then a password one
            events.append((t, process, f"Accepted publickey for {user} from {client} port {rnd.randint(1024, 65535)} "
                                       f"ssh2: ED25519 SHA256:{_token(rnd, 43)}"))
        else:
            events.append((t, process, f"Accepted password for {user} from {client} port {rnd.randint(1024, 65535)} "
                                       f"ssh2"))
        events.append((t, process, f"pam_unix(sshd:session): session opened for user {user}(uid="
                                   f"{rnd.randint(1000, 1003)}) by {user}(uid=0)"))
        events.append((t, "systemd-logind[512]", f"New session {rnd.randint(2, 90)} of user {user}."))
    for _ in range(rnd.randint(3, 6)):
        events.append((when(), f"CRON[{rnd.randint(1000, 60000)}]",
                       "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"))
    events.append((when(), "sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"))
    events.sort(key=lambda e: e[0])
    return "".join(_syslog(t, rnd, process, message) for t, process, message in events)


def hidden_auth(d, i: int) -> str:
    """Log 1: an address with exactly LIMIT failures (exit status 1); log 2: the most failures LIMIT - 1 (0) and
    no accepted login (a count printed without + 0 is empty there)."""
    rnd = _rnd(d, f"hidden:auth:{i}")
    return auth_text(rnd, d.fail_limit, d.fail_limit if i == 1 else d.fail_limit - 1, rnd.randint(3, 5),
                     accepted=(i == 1))


def report_of(text: str, d) -> Tuple[str, int]:
    """(the output of ssh-report, its exit status) for an auth.log."""
    failed: Counter = Counter()
    invalid, accepted = set(), 0
    for line in text.splitlines():
        f = line.split()
        if " Failed password for " in line:
            failed[f[-4]] += 1
            if f[-8] == "invalid":
                invalid.add(f[-6])
        elif re.search(r" Accepted (password|publickey) for ", line):
            accepted += 1
    rows = "".join(f"{a} {n}\n" for a, n in sorted(failed.items(), key=lambda x: (-x[1], x[0])))
    output = f"failed logins by address\n{rows}accepted logins {accepted}\ninvalid users {len(invalid)}\n"
    return output, int(max(failed.values(), default=0) >= d.fail_limit)


def ref_report(text: str, d) -> str:
    return report_of(text, d)[0]


def sessions_text(rnd, users: int, sessions: int) -> str:
    """VPN sessions in January (no change of time): the sessions of a user follow one another, one of them
    across midnight; the last session of the last user is still open at the end, one more user has only an open
    session, and a disconnection comes without its connection."""
    names = rnd.sample(NAMES, users + 1)
    start = datetime(2026, 1, rnd.randint(5, 20), 7, 0, 0)
    events = []
    per_user = [sessions // users + (1 if u < sessions % users else 0) for u in range(users)]
    for u, user in enumerate(names[:users]):
        t = start + timedelta(minutes=rnd.randint(0, 120))
        for k in range(per_user[u]):
            if u == 0 and k == 1:  # across midnight
                begin = datetime(t.year, t.month, t.day, 22, rnd.randint(0, 59), rnd.randint(0, 59))
                begin += timedelta(days=1) if begin <= t else timedelta(0)
                length = timedelta(hours=rnd.randint(2, 5), minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))
            else:
                begin = t + timedelta(minutes=rnd.randint(5, 300), seconds=rnd.randint(0, 59))
                length = timedelta(hours=rnd.randint(0, 6), minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))
            events.append((begin, f"connect {user} {_address(rnd)}"))
            if not (u == users - 1 and k == per_user[u] - 1):
                events.append((begin + length, f"disconnect {user}"))
            t = begin + length
    events.append((start + timedelta(hours=1), f"connect {names[-1]} {_address(rnd)}"))   # only an open session
    events.append((start - timedelta(minutes=10), f"disconnect {names[0]}"))            # its connect is not here
    events.sort(key=lambda e: e[0])
    return "".join(f"{t:%Y-%m-%d %H:%M:%S} {text}\n" for t, text in events)


def hidden_sessions(d, i: int) -> str:
    rnd = _rnd(d, f"hidden:sessions:{i}")
    return sessions_text(rnd, 3 if i == 1 else 4, 7 if i == 1 else 10)


def ref_sessions(text: str, d=None) -> str:
    since: Dict[str, datetime] = {}
    total: Dict[str, int] = {}
    for line in text.splitlines():
        date, time, what, user = line.split()[:4]
        t = datetime.fromisoformat(f"{date} {time}")
        if what == "connect":
            since[user] = t
        elif what == "disconnect" and user in since:
            total[user] = total.get(user, 0) + int((t - since.pop(user)).total_seconds())
    return "".join(f"{u} {s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}\n" for u, s in sorted(total.items()))


# ---------------------------------------------------------------------------
# the programs and their cases
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Program:
    name: str
    machine: str
    part: str
    points: int
    sample_command: str     # what awk-check runs on the data of the machine
    sample_reference: Callable[..., str]
    ordered: bool = True
    work_dir: str = AWK_DIR

    @property
    def path(self) -> str:
        return REPORT if self.name == "ssh-report" else f"{self.work_dir}/{self.name}.awk"

    @property
    def key(self) -> str:
        return self.name.replace("-", "_")


def _awk(name: str, *files: str, work_dir: str = AWK_DIR) -> str:
    return f"awk -f {work_dir}/{name}.awk " + " ".join(files)


def _sample_df(d) -> List[Tuple[str, str]]:
    return sorted(sample_df(d).items())


PROGRAMS = (
    Program("iso-dates", "app", "part1", 4, _awk("iso-dates", SHOP_ACCESS), lambda d, s: ref_iso_dates(s[SHOP_ACCESS])),
    Program("ini", "app", "part1", 4, _awk("ini", SHOP_INI), lambda d, s: ref_ini(s[SHOP_INI])),
    Program("mask", "app", "part1", 2, _awk("mask", APP_LOG), lambda d, s: ref_mask(s[APP_LOG], d)),
    Program("drops-by-name", "admin", "part2", 4, _awk("drops-by-name", INVENTORY, DROPS_LOG),
            lambda d, s: ref_drops_by_name(s[INVENTORY], s[DROPS_LOG]), ordered=False),
    Program("over", "admin", "part2", 4, f"awk -v limit={SAMPLE_LIMIT} -f {AWK_DIR}/over.awk {DF_DIR}/*.txt",
            lambda d, s: ref_over(_sample_df(d), SAMPLE_LIMIT)),
    Program("ldif", "admin", "part2", 4, _awk("ldif", LDIF), lambda d, s: ref_ldif(s[LDIF])),
    Program("ssh-report", "bastion", "part3", 10, f"ssh-report {AUTH_LOG}", lambda d, s: ref_report(s[AUTH_LOG], d)),
    Program("assets", "admin", "bonus", 2, _awk("assets", ASSETS), lambda d, s: ref_assets(s[ASSETS])),
    Program("sessions", "bastion", "bonus", 2, _awk("sessions", SESSIONS_LOG),
            lambda d, s: ref_sessions(s[SESSIONS_LOG])),
)
PROGRAM = {p.name: p for p in PROGRAMS}
# awk-check runs these programs on a second sample of their machine, by name: (its name in awk-check, program,
# sample); ssh-report only, on an older auth.log whose report is the other case (no accepted login, status 0)
EXTRA_CHECKS = (("ssh-report-rotated", "ssh-report", AUTH_LOG_OLD),)


def hidden_files(d, machine: str) -> Dict[str, str]:
    files: Dict[str, str] = {}
    if machine == "app":
        for i in (1, 2):
            files[f"access.{i}"] = hidden_access(d, i)
            files[f"ini.{i}"] = hidden_ini(d, i)
            files[f"app.{i}"] = hidden_app(d, i)
    elif machine == "admin":
        for i in (1, 2):
            files[f"hosts.{i}"], files[f"drops.{i}"] = hidden_inventory(d, i)
            files[f"people.{i}"] = hidden_ldif(d, i)
            files[f"assets.{i}"] = hidden_assets(d, i)
        files.update(hidden_df(d)[0])
    else:
        for i in (1, 2):
            files[f"auth.{i}"] = hidden_auth(d, i)
            files[f"sessions.{i}"] = hidden_sessions(d, i)
    return files


def in_project(d, program: Program) -> Program:
    """*program* where the students of the project of *d* write it (Data.work_dir)."""
    return replace(program, work_dir=d.work_dir)


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    """The runs of a program at an evaluation (ssh-report: the two reports, run with awk -f whatever their exit
    status; its run by name is by_name_case())."""
    name, cases = program.name, []
    for i in (1, 2):
        key = f"{name}.{i}"
        if name == "iso-dates":
            cases.append(ProgramCase(key, _awk(name, f"access.{i}", work_dir=d.work_dir),
                                     ref_iso_dates(files[f"access.{i}"])))
        elif name == "ini":
            cases.append(ProgramCase(key, _awk(name, f"ini.{i}", work_dir=d.work_dir), ref_ini(files[f"ini.{i}"])))
        elif name == "mask":
            cases.append(ProgramCase(key, _awk(name, f"app.{i}", work_dir=d.work_dir), ref_mask(files[f"app.{i}"], d)))
        elif name == "drops-by-name":
            cases.append(ProgramCase(key, _awk(name, f"hosts.{i}", f"drops.{i}", work_dir=d.work_dir),
                                     ref_drops_by_name(files[f"hosts.{i}"], files[f"drops.{i}"]), ordered=False))
        elif name == "over":
            df_files = sorted((n, t) for n, t in files.items() if n.startswith("df/"))
            limit = hidden_df(d)[1][i - 1]
            cases.append(ProgramCase(key, f"awk -v limit={limit} -f {d.work_dir}/over.awk "
                                          + " ".join(n for n, _ in df_files), ref_over(df_files, limit)))
        elif name == "ldif":
            cases.append(ProgramCase(key, _awk(name, f"people.{i}", work_dir=d.work_dir),
                                     ref_ldif(files[f"people.{i}"])))
        elif name == "ssh-report":
            cases.append(ProgramCase(key, f"awk -f {REPORT} auth.{i}", ref_report(files[f"auth.{i}"], d),
                                     status=None, terminal=True))
        elif name == "assets":
            cases.append(ProgramCase(key, _awk(name, f"assets.{i}", work_dir=d.work_dir),
                                     ref_assets(files[f"assets.{i}"])))
        elif name == "sessions":
            cases.append(ProgramCase(key, _awk(name, f"sessions.{i}", work_dir=d.work_dir),
                                     ref_sessions(files[f"sessions.{i}"])))
    return cases


def by_name_case(d, files: Dict[str, str]) -> ProgramCase:
    output, status = report_of(files["auth.1"], d)
    return ProgramCase("ssh-report.name", "ssh-report auth.1", output, status=status, terminal=True)


def machine_cases(d, machine: str):
    files = hidden_files(d, machine)
    cases = {p.name: program_cases(d, files, p) for p in PROGRAMS if p.machine == machine}
    extra = [by_name_case(d, files)] if machine == "bastion" else []
    return files, cases, [c for cs in cases.values() for c in cs] + extra


# The reference programs (written by the solve states; each question shows its own to the instructor).
# @KEY1@, @KEY2@ and @LIMIT@ are replaced by the values of the instance.
SOLUTIONS = {
    "iso-dates": """\
# iso-dates.awk: the date of each request in ISO 8601, then the path
BEGIN {
    n = split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ")
    for (i = 1; i <= n; i++)
        month[names[i]] = sprintf("%02d", i)
}
{
    split($4, t, /[\\[\\/:]/)        # [14/Mar/2025:06:15:02 -> "", 14, Mar, 2025, 06, 15, 02
    printf "%s-%s-%s %s:%s:%s %s\\n", t[4], month[t[3]], t[2], t[5], t[6], t[7], $7
}
""",
    "ini": """\
# ini.awk: the settings of an INI file as section.key=value
/^[ \\t]*([;#]|$)/ { next }       # comments, empty lines, lines of blanks
/^[ \\t]*\\[/ {                     # a section: the name between the brackets, blanks removed
    section = $0
    gsub(/^[ \\t]*\\[[ \\t]*|[ \\t]*\\][ \\t]*$/, "", section)
    next
}
{
    i = index($0, "=")              # the first "=": a value may hold others
    key = substr($0, 1, i - 1)
    value = substr($0, i + 1)
    gsub(/^[ \\t]+|[ \\t]+$/, "", key)
    gsub(/^[ \\t]+|[ \\t]+$/, "", value)
    print (section == "" ? "" : section ".") key "=" value
}
""",
    "mask": """\
# mask.awk: the values of @KEY1@ and @KEY2@, and the e-mail addresses, hidden
{
    gsub(/@KEY1@=[^ ]*/, "@KEY1@=***")
    gsub(/@KEY2@=[^ ]*/, "@KEY2@=***")
    gsub(/[A-Za-z0-9._%+-]+@/, "***@")
    print
}
""",
    "drops-by-name": """\
# drops-by-name.awk: the drops of each source, named from the inventory (awk -f ... hosts.txt drops.log)
NR == FNR {                       # the first file: the inventory
    if (NF > 0 && $1 !~ /^#/)
        name[$1] = $2
    next
}
{
    for (i = 1; i <= NF; i++)
        if ($i ~ /^SRC=/)
            source = substr($i, 5)
    drops[(source in name) ? name[source] : source]++
}
END {
    for (who in drops)
        print who, drops[who]
}
""",
    "over": """\
# over.awk: the file systems used at limit % or more (awk -v limit=N -f over.awk FILE...)
FNR == 1 {                        # the header of each file: the name of its server
    server = FILENAME
    sub(/.*\\//, "", server)
    sub(/\\.txt$/, "", server)
    next
}
$5 + 0 >= limit { print server, $6, $5 }
""",
    "ldif": """\
# ldif.awk: uid and mail of the posixAccount entries (one record per entry)
BEGIN { RS = ""; FS = "\\n" }
{
    account = 0
    uid = ""
    mail = "-"
    for (i = 1; i <= NF; i++)
        if ($i == "objectClass: posixAccount")
            account = 1
        else if ($i ~ /^uid: /)
            uid = substr($i, 6)
        else if ($i ~ /^mail: /)
            mail = substr($i, 7)
    if (account)
        print uid, mail
}
""",
    "ssh-report": """\
#!/usr/bin/awk -f
# ssh-report: the failed and accepted SSH logins of an auth.log;
# exit status 1 when an address reached @LIMIT@ failed logins
/ Failed password for / {
    failed[$(NF - 3)]++                      # ... from ADDRESS port N ssh2
    if ($(NF - 7) == "invalid")              # ... for invalid user NAME from ...
        invalid[$(NF - 5)] = 1
}
/ Accepted (password|publickey) for / { accepted++ }
END {
    print "failed logins by address"
    for (address in failed) {
        print address, failed[address] | "sort -k2,2nr"
        if (failed[address] > worst)
            worst = failed[address]
    }
    close("sort -k2,2nr")                    # the sorted lines before what follows
    print "accepted logins", accepted + 0
    print "invalid users", length(invalid)
    exit (worst >= @LIMIT@)
}
""",
    "assets": """\
# assets.awk: tag and location of each asset of a CSV with quoted fields (gawk: FPAT)
BEGIN { FPAT = "([^,]*)|(\\"[^\\"]*\\")" }   # a field: no comma, or between quotes
NR > 1 {
    location = $4
    gsub(/^"|"$/, "", location)
    print $1, location
}
""",
    "sessions": """\
# sessions.awk: the time each user was connected (gawk: mktime, gensub, sorted_in)
function seconds(date, time) {
    return mktime(gensub(/[-:]/, " ", "g", date " " time))
}
$3 == "connect" { since[$4] = seconds($1, $2) }
$3 == "disconnect" && ($4 in since) {
    total[$4] += seconds($1, $2) - since[$4]
    delete since[$4]
}
END {
    PROCINFO["sorted_in"] = "@ind_str_asc"
    for (user in total)
        printf "%s %d:%02d:%02d\\n", user, total[user] / 3600, total[user] % 3600 / 60, total[user] % 60
}
""",
}


def solution(name: str, d) -> str:
    return (SOLUTIONS[name].replace("@KEY1@", d.keys[0]).replace("@KEY2@", d.keys[1])
            .replace("@LIMIT@", str(d.fail_limit)))


# ---------------------------------------------------------------------------
# the samples of the machines
# ---------------------------------------------------------------------------


def sample_df(d) -> Dict[str, str]:
    rnd = _rnd(d, "sample:df")
    servers = rnd.sample(HOST_NAMES[:9], 4)
    out = {}
    for k, server in enumerate(servers):
        uses = [rnd.randint(5, 99) for _ in range(rnd.randint(3, 6))]
        uses[-1] = (SAMPLE_LIMIT, 9, 100, uses[-1])[k]  # the cases of the question, for awk-check too
        out[f"{DF_DIR}/{server}.txt"] = df_text(rnd, uses)
    return out


def samples(d) -> Dict[str, str]:
    """Every data file written by initial, by path."""
    rnd = _rnd(d, "sample:inventory")
    inventory, drops = inventory_and_drops(rnd, 9, 4, 160)
    files = {
        SHOP_ACCESS: shop_access_text(_rnd(d, "sample:access"), (15, 35)),
        SHOP_INI: ini_text(_rnd(d, "sample:ini"), d),
        APP_LOG: app_log_text(_rnd(d, "sample:app"), d, 60),
        INVENTORY: inventory,
        DROPS_LOG: drops,
        LDIF: ldif_text(_rnd(d, "sample:ldif"), 9),
        ASSETS: assets_text(_rnd(d, "sample:assets"), 24),
        AUTH_LOG: auth_text(_rnd(d, "sample:auth"), d.fail_limit, d.fail_limit + 31, 9),
        AUTH_LOG_OLD: auth_text(_rnd(d, "sample:auth-old"), d.fail_limit, d.fail_limit - 1, 5, accepted=False),
        SESSIONS_LOG: sessions_text(_rnd(d, "sample:sessions"), 5, 30),
    }
    files.update(sample_df(d))
    return files


def machine_of(path: str) -> str:
    if path in (SHOP_ACCESS, SHOP_INI, APP_LOG):
        return "app"
    if path in (AUTH_LOG, AUTH_LOG_OLD, SESSIONS_LOG):
        return "bastion"
    return "admin"


def check_entries(d, machine: str) -> List[CheckEntry]:
    """The programs of *machine* in awk-check, ssh-report followed by its run on the older log (EXTRA_CHECKS)."""
    data = samples(d)
    entries = []
    for p in PROGRAMS:
        if p.machine != machine:
            continue
        entries.append(CheckEntry(name=p.name, program=p.path, command=p.sample_command,
                                  expected=f"{EXPECTED_DIR}/{p.name}.out", ordered=p.ordered,
                                  status=report_of(data[AUTH_LOG], d)[1] if p.name == "ssh-report" else 0,
                                  terminal=p.name == "ssh-report"))
        entries += [CheckEntry(name=name, program=p.path, command=f"ssh-report {sample}",
                               expected=f"{EXPECTED_DIR}/{name}.out", ordered=p.ordered,
                               status=report_of(data[sample], d)[1], terminal=True)
                    for name, program, sample in EXTRA_CHECKS if program == p.name]
    return entries


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    keys: List[str] = field(default_factory=list)   # part 1: the two keys whose values mask.awk hides
    fail_limit: int = 0                             # part 3: ssh-report exits 1 from this number of failures
    # /home/admin/awk since the students log in as admin; the default is the directory of before, for the projects
    # and the archives of that time
    work_dir: str = OLD_AWK_DIR

    @classmethod
    def generate(cls):
        d = cls()
        d.work_dir = AWK_DIR
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.keys = rnd.sample(SECRET_KEYS, 2)
        d.fail_limit = rnd.randint(5, 12)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.app, d.ips.admin, d.ips.bastion = random_ipv4s(d.nets.lan, 3)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "app": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "admin": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "bastion": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"app": 0, "admin": 0, "bastion": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What awk 1 gave"), tag="reminder")
            + tr("""

This lab follows *awk 1* (fields, patterns, computing, arrays). In short:

| idea | awk |
|------|-----|
| a rule | `pattern { action }`, run on each record (line) whose pattern is true |
| records and fields | `$0`, `$1`... `$NF`, `NF`, `NR`; separators `FS` (`-F`) and `OFS` |
| before, after | `BEGIN { ... }`, `END { ... }` |
| skip, stop | `next`, `exit` |
| numbers and strings | a field that looks like a number compares as one; `"85%" + 0` is 85 |
| output | `print a, b`, `printf "%-10s %5.1f\\n", a, b` |
| arrays | `count[$1]++`, `for (k in count)` (no order), `(k in a)`, `!seen[k]++` |
| sorted output | `print ... | "sort -k2,2nr"` then `close("sort -k2,2nr")` |

This lab adds what real files need: cutting and changing text inside a field, reading several files
together, parameters, records of several lines, and programs that run as commands.
""")
            + info_subtitle(tr("String functions"), tag="strings")
            + tr("""

| function | gives |
|----------|-------|
| `length(s)` | the number of characters of `s` (`length` alone: of `$0`) |
| `substr(s, i, n)` | the `n` characters of `s` from position `i` (positions start at 1); `substr(s, i)`: up to the end |
| `index(s, t)` | the position of the first `t` in `s`, 0 if there is none |
| `split(s, a, sep)` | cuts `s` at each `sep` (a string or a regex) into `a[1]`, `a[2]`...; returns the number of pieces |
| `sub(re, repl, target)` | replaces the first match of `re` in `target` (a variable or a field; `$0` when it is left out); returns 1 or 0 |
| `gsub(re, repl, target)` | the same for every match; returns their number |
| `match(s, re)` | the position of the first match (0 if none), and sets `RSTART` and `RLENGTH` |
| `tolower(s)`, `toupper(s)` | `s` in small, in capital letters |
| `sprintf(fmt, ...)` | the text `printf` would print |

```
echo 'Content-Length: 4096' | awk '{ i = index($0, ":"); print substr($0, i + 2) }'   # 4096
echo '2025-03-14' | awk '{ split($1, d, "-"); print d[3] "/" d[2] "/" d[1] }'           # 14/03/2025
echo 'a.b.c' | awk '{ n = gsub(/\\./, "/"); print n, $0 }'                               # 2 a/b/c
echo 'size=120k' | awk '{ match($0, /[0-9]+/); print substr($0, RSTART, RLENGTH) }'      # 120
```

`sub()` and `gsub()` change their target in place: on `$0` they cut the fields again, on a field they
rebuild `$0`. In the replacement, `&` stands for the text matched (`gsub(/[0-9]+/, "<&>")` puts each
number between `<>`); write `\\\\&` for a real `&`. To change a copy and keep the original, work on a
variable: `v = $3; gsub(/x/, "y", v)`.
""")
            + info_subtitle(tr("Regular expressions in awk"), tag="regex")
            + tr("""

awk uses extended regular expressions (ERE), as `grep -E`:

| syntax | matches |
|--------|---------|
| `.` | any character |
| `[abc]`, `[a-z0-9_]`, `[^,]` | one character of a set, of ranges, out of a set |
| `[[:digit:]]`, `[[:alpha:]]`, `[[:space:]]` | the classes of POSIX (inside a bracket expression) |
| `x*`, `x+`, `x?`, `x{2,4}` | `x` repeated: 0 or more, 1 or more, 0 or 1, 2 to 4 times |
| `^`, `$` | the start, the end of the text tested |
| `(ab|cd)` | one alternative or the other |
| `\\.`, `\\[`, `\\/`, `\\\\` | a dot, a bracket, a slash, a backslash themselves |

- Inside a bracket expression most characters lose their meaning: `[.]` is a dot, and `[\\[\\/:]` is an
  opening bracket, a slash or a colon (the backslashes are there for the `/` and `[`).
- A match is the **leftmost and longest**: `/a.*b/` takes the text from the first `a` to the last `b`.
- A regex may be a **string** (`$0 ~ "^" prefix`, `split(s, a, ":+")`): it is read twice, as a string then
  as a regex, so a backslash is written twice: `"a\\\\.b"` is the regex `a\\.b`. With one backslash gawk warns
  (`` escape sequence `\\.' treated as plain `.' ``) and the dot matches any character.
- `sub()` and `gsub()` have no back-references (`\\1`): keep a part with `match()` and `substr()`, or use
  `gensub()` of gawk (section @@ref:gawk@@).
""")
            + info_subtitle(tr("Cutting structured lines"), tag="parsing")
            + tr("""

Real lines hold structure inside their fields; four techniques cover most of it.

- **Several separators at once**: `split()` with a bracket expression. A syslog date
  `2025-03-14T06:15:02` cuts at `-`, `T` and `:`: `split($1, t, /[-T:]/)` gives `t[1]` = 2025 ... `t[6]` = 02.
- **A table built in `BEGIN`**: names to numbers, codes to labels. `split()` fills it from one string:

```
BEGIN {
    n = split("Mon Tue Wed Thu Fri Sat Sun", day, " ")      # day[1] = "Mon" ... day[7] = "Sun"
    for (i = 1; i <= n; i++) number[day[i]] = i            # number["Wed"] = 3
}
```

- **`key=value` text**: `index()` finds the first `=`, `substr()` takes what is before and after (a value
  may hold other `=`), `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` removes the blanks at both ends. A word of the form
  `KEY=value` somewhere in a line: loop over the fields, `if ($i ~ /^KEY=/) v = substr($i, 5)`.
- **A state kept from line to line**: a line that opens a block sets a variable, the lines after it read
  it. In `/etc/network/interfaces`, each `iface` line names the interface its `address` lines belong to:

```
$1 == "iface" { iface = $2 }
$1 == "address" { print iface, $2 }
```
""")
            + info_subtitle(tr("Several files"), tag="files")
            + tr("""

awk reads its files one after the other, as one stream: `NR` counts the records of all of them, `FNR`
restarts at 1 with each file, and `FILENAME` is the name of the current one, as given on the command
line (with its directory: `sub(/.*\\//, "", name)` keeps the last part).

- `FNR == 1` is true on the first line of each file: the place to skip a header or to note the file.
- `NR == FNR` is true only while the **first** file is read: the classic way to load a table from it, then
  use it on the next files. The name of the primary group of each account:

```
awk -F: 'NR == FNR { group[$3] = $1; next } { print $1, group[$4] }' /etc/group /etc/passwd
```

  (`next` keeps the lines of the first file away from the other rules.) A key the table does not have:
  `($4 in group) ? group[$4] : $4` prints the number itself.
- `ARGV[1]`... `ARGV[ARGC - 1]` are the arguments (`ARGV[0]` is `awk`); a `-` reads the standard input
  there.
""")
            + info_subtitle(tr("Parameters"), tag="params")
            + tr("""

- `awk -v name=value 'program' file`: the variable is set before `BEGIN`. The escapes of the value are
  read (`-v sep='\\t'` gives a tab), and a value that looks like a number compares as one, like a field.
- `awk 'program' name=value file`: an assignment among the files is made when awk reaches it, after
  `BEGIN`; useful to change `FS` between two files (`FS=: /etc/passwd FS=, data.csv`).
- `ENVIRON["HOME"]` is a variable of the environment.
- **Never put a shell variable inside the program text**: `awk "\\$3 > $limit"` breaks on the quoting, and
  a value such as `0 || system("rm ...")` becomes code. Give it as data:

```
limit=90
df -P | awk -v limit="$limit" 'NR > 1 && $5 + 0 >= limit { print $6, $5 }'
```

  (`$5` holds `93%`, a string; `$5 + 0` is the number.)
""")
            + info_subtitle(tr("Records of several lines"), tag="records")
            + tr("""

`RS` decides what a record is. `RS = ""` is the **paragraph mode**: records are separated by one or more
**empty** lines (a line of blanks is not empty), the empty lines at the start of the file are skipped, and,
with the default `FS` or a single character, a newline separates the fields too (not with a regex of several
characters, such as `FS = ",+"`); with `FS = "\\n"` each line is a field and nothing else is:

```
# /proc/cpuinfo has one block per processor, its lines "name<TAB>: value"
awk 'BEGIN { RS = ""; FS = "\\n" } { for (i = 1; i <= NF; i++) if ($i ~ /^model name/) print NR, $i }' /proc/cpuinfo
```

Other values: one character (`RS = ";"`), and with gawk a regex (`RS = "\\n---\\n"`, the text that ended
the record is then in `RT`). `ORS` is what `print` writes after a record.
""")
            + info_subtitle(tr("awk scripts"), tag="scripts")
            + tr("""

A program file becomes a command with a **shebang** and the execute bit:

```
#!/usr/bin/awk -f
# count-users: the users of an /etc/passwd-like file
BEGIN { FS = ":" }
{ n++ }
END { print n, "users" }
```

`chmod +x count-users` then `./count-users /etc/passwd`: the kernel runs `/usr/bin/awk -f ./count-users
/etc/passwd`. The options awk reads before the first file still work after the name of the script:
`./count-users -v min=1000 /etc/passwd` sets `min` before `BEGIN`. A parameter may also come as a
`name=value` argument (set when awk reaches it, after `BEGIN`) or from `ENVIRON`.

- **Functions**: `function name(a, b,    i, tmp) { ... return x }`. Only arrays are passed by reference.
  Variables are global, except the parameters: the custom is to declare the local variables as extra
  parameters, after a few spaces, and to call the function without them.
- **Exit status**: `exit n` (in `END` too, which then ends the program); a test of a monitoring script
  ends with `exit (worst >= limit)`.
- **Errors** go to the error output: `print "no such file" > "/dev/stderr"`.
- **Output to files and commands**: `print > "out.txt"` empties the file at its first use in the run, then
  adds (`>>` always adds); `print | "sort"` writes into one command per command string. gawk empties its own
  output before it starts a command, so a header printed before comes first; the command's output comes
  when its input closes: at `close("sort")` or at the end of awk. `close()` is what puts it at a known place.
- **Reading more**: `getline line < "file"` reads the next line of a file into `line` and returns 1, 0 at
  the end, -1 on an error (test `> 0`, else a missing file makes an endless loop); `"date +%s" | getline now`
  reads the output of a command. `system("cmd")` runs a command and returns its exit status.
""")
            + info_subtitle(tr("gawk extensions"), tag="gawk")
            + tr("""

gawk adds functions that mawk and the BSD awk do not all have (check with `awk --version` before
relying on them):

| gawk | does |
|------|------|
| `systime()` | the time now, in seconds since 1970 |
| `mktime("2025 03 14 06 15 02")` | the seconds of a date of the **local time** (an interval across a change of time, in March or October, gains or loses an hour) |
| `strftime("%Y-%m-%d %H:%M", t)` | a date written in a format |
| `gensub(re, repl, "g", s)` | returns `s` changed, with back-references `\\\\1`... in `repl` |
| `PROCINFO["sorted_in"] = "@ind_str_asc"` | `for (k in a)` by index as text (`@ind_num_asc`, `@val_num_desc`...) |
| `asort(a)`, `asorti(a, b)` | sort the values of `a`, its indexes into `b` |
| `FPAT = "..."` | a regex of what a **field** is, instead of what separates fields |
| `IGNORECASE = 1` | regexes and comparisons without case |
| `--lint`, `--debug` | warnings, a step-by-step debugger |

`FPAT` reads a CSV whose fields may be quoted and hold commas (`"Paris, France"`): a field is either text
without a comma, or text between quotes:

```
awk 'BEGIN { FPAT = "([^,]*)|(\\"[^\\"]*\\")" } { print $2 }' contacts.csv     # "Paris, France", quotes kept
```

gawk 5.3 reads CSV itself with `--csv`; Debian 13 has gawk 5.2.1, which refuses that option.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | awk |
|------|-----|
| a part of a field | `substr($4, 2, 11)`, `split($4, t, /[\\/:]/)` |
| the value after `=` | `substr($0, index($0, "=") + 1)` |
| replace, remove | `gsub(/re/, "new")`, `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` |
| a table of names | `split("a b c", t, " ")` in `BEGIN`, then a loop |
| a table from a first file | `NR == FNR { t[$1] = $2; next }` |
| the file being read | `FILENAME`, `FNR == 1` |
| a parameter | `awk -v limit=90 ...`, then `limit` |
| one record per block | `BEGIN { RS = ""; FS = "\\n" }` |
| a command | `#!/usr/bin/awk -f` and `chmod +x` |
| a status, an error | `exit (n > 0)`, `print "..." > "/dev/stderr"` |
| dates, sorted loops, CSV (gawk) | `mktime()`, `strftime()`, `PROCINFO["sorted_in"]`, `FPAT` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        """The addresses, the data files of each machine, awk-check and the expected outputs."""
        d = self.data
        data = samples(d)
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(d, m), expected_dir=EXPECTED_DIR), permissions=0o755)
        for path, text in data.items():
            self.file(machine_of(path), path, text)
        for p in PROGRAMS:
            self.file(p.machine, f"{EXPECTED_DIR}/{p.name}.out", p.sample_reference(d, data))
        for name, program, sample in EXTRA_CHECKS:
            self.file(PROGRAM[program].machine, f"{EXPECTED_DIR}/{name}.out", report_of(data[sample], d)[0])
        for m in MACHINES:
            self.cmd(m, f"chown -R {OWNER} {AWK_DIR}")

    def _solve_programs(self, part: str):
        for p in PROGRAMS:
            if p.part == part:
                command = p.name == "ssh-report"  # in /usr/local/bin, root's
                self.file(p.machine, in_project(self.data, p).path, solution(p.name, self.data),
                          permissions=0o755 if command else 0o644, owner="root:root" if command else OWNER)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the three programs of app).",
                                                  fr="Partie 1 : solution (les trois programmes de la machine app)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three programs of admin).",
                                                  fr="Partie 2 : solution (les trois programmes de la machine admin)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the script ssh-report of bastion).",
                                                  fr="Partie 3 : solution (le script ssh-report de la machine bastion)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (assets.awk on admin, sessions.awk on bastion).",
                                                  fr="Bonus : solution (assets.awk sur admin, sessions.awk sur bastion)."))
    def solve_bonus(self):
        self._solve_programs("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every program of every part and of the bonus.",
                                                  fr="Solution de référence : tous les programmes de toutes les parties et du bonus."))
    def final(self):
        for part in ("part1", "part2", "part3", "bonus"):
            self._solve_programs(part)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        d = self.get_data()

        # one test per machine, registered on every pass
        runs, cases, by_name = {}, {}, None
        for m in MACHINES:
            files, machine_program_cases, all_cases = machine_cases(d, m)
            cases.update(machine_program_cases)
            if m == "bastion":
                by_name = all_cases[-1]
            output, _ = self.test(m, check_cmd(files, all_cases), timeout=CHECK_TIMEOUT, allow_error=True)
            runs[m] = parse_runs(output)

        def element(name, part, description):
            p = PROGRAM[name]
            passed = cases_passed(runs[p.machine], cases[name])
            self.add_grade_element(title=no_tr(p.key), max_grade=p.points, grade_part=part,
                                   grade=p.points * passed // len(cases[name]), bonus=p.part == "bonus",
                                   description=description)

        def sol(name):
            return solution(name, d)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="6e1f0a93c7b25d48",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab, which follows *awk 1*. Open a
terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Only part 3 needs root here, to write a script in `/usr/local/bin`. Nobody can log in as root here: its
password is locked. (One of the machines is called `admin` too: the account `admin` exists on the three
machines.)

In each part you write **awk programs**, in files of `/home/admin/awk` on the machine of the part (the script of
part 3 in `/usr/local/bin`):

| machine | address | data | programs |
|---------|---------|------|----------|
| `app` | {app} | `/var/log/shop/access.log`, `/etc/shop/shop.ini`, `/var/log/shop/app.log` | part 1: `iso-dates.awk`, `ini.awk`, `mask.awk` |
| `admin` | {admin} | `/srv/inventory/hosts.txt`, `/var/log/firewall/drops.log`, `/srv/inventory/df/*.txt`, `/var/backups/ldap/people.ldif`, `/srv/inventory/assets.csv` | part 2: `drops-by-name.awk`, `over.awk`, `ldif.awk`; bonus: `assets.awk` |
| `bastion` | {bastion} | `/var/log/auth.log`, `/var/log/auth.log.1`, `/var/log/vpn/sessions.log` | part 3: `/usr/local/bin/ssh-report`; bonus: `sessions.awk` |

Each question gives the command line of the program, the exact output it must print and the cases it
must handle. On each machine, `awk-check` runs your programs on the data of the machine and compares
what they print with the expected output (in `/home/admin/awk/expected`); `awk-check ini` checks one
program.

The evaluation does not use these data: it runs each program on **other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. A
program gets its points when both of its runs are right, half of them when one is.

The values of your session: `mask.awk` hides the values of `{key1}` and `{key2}`; `ssh-report` ends
with the status 1 from **{limit}** failed logins of one address.
""").format(app=d.ips.app.ip, admin=d.ips.admin.ip, bastion=d.ips.bastion.ip, key1=d.keys[0], key2=d.keys[1],
            limit=d.fail_limit)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference program, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the programs of one part, `final`
all of them. Each evaluation runs one test per machine: it writes the hidden inputs into
`/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases each question names), runs
every program twice with `timeout 5`, compares the output with the Python reference of the lab (in any
order for `drops-by-name`) and removes the directory. `over.awk` is run on three `df` files of a
sub-directory `df/`, once with each of two limits; `ssh-report` twice with `awk -f` (the report, then the
status; the second log has no accepted login and the status 0) and once by its name, in a terminal (the
command `script`): without `close()` the sorted lines come last there, not in a file.
""")),
        )

        # =====================================================================
        # Part 1: strings and regular expressions (app)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Strings and regular expressions"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Strings and regular expressions (on app)"),
            hash="a0d47e9c2f61b385",
            description=tr("""
Sections @@ref:strings@@ to @@ref:parsing@@ of the Informations tab. On `app`, a shop writes its access
log, reads an INI configuration and logs what its users do. Write the three programs below in
`/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`.
""")
            + hint(tr("""
**Hint 1.** The functions that cut and change a string are in the table of section @@ref:strings@@,
the regular expressions in section @@ref:regex@@, and the four techniques to cut a line (several
separators, a table, `key=value`, a state kept from line to line) in section @@ref:parsing@@.
"""))
            + hint(tr("""
**Hint 2.**

- `sub()` and `gsub()` change their target in place and return a **number**: `v = gsub(/x/, "y", v)`
  puts this number in `v`.
- Between the slashes of a regular expression, `/` and `[` themselves are written `\\/` and `\\[`.
- Try each function on the data of the machine, on the command line, before you put it in the program:
  print the pieces one by one.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, the pieces the first two programs work on (the date and the path; the text
before the first `=`):

```
awk '{ n = split($4, t, /[\\[\\/:]/); print n, t[2], t[3], t[4], t[5], $7 }' /var/log/shop/access.log | head -n 3
awk '{ i = index($0, "="); if (i > 0) print i, substr($0, 1, i - 1) }' /etc/shop/shop.ini
grep -n '@' /var/log/shop/app.log | head -n 3
```

Once the programs are in their files, `awk-check` checks the three of them.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `app`: two access logs of a whole year (every month), two INI
files with every case of the question, two application logs (12 and 18 lines).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("iso-dates.awk: dates in ISO 8601"),
            hash="3c8b52f0e7a914d6",
            description=tr("""
`FILE` is an access log in the *combined* format, such as `/var/log/shop/access.log`:

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /cart HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

For each line, print its date in the ISO 8601 form `YYYY-MM-DD HH:MM:SS`, a space, then the path
requested, in the order of the file:

```
2025-03-14 06:15:02 /cart
```

The files of the evaluation cover the twelve months of a year.
""")
            + hint(tr("""
**Hint 1.** Cutting at several separators at once and the table built in `BEGIN` are the first two
techniques of section @@ref:parsing@@; `split()` and `sprintf()` are in the table of section
@@ref:strings@@.
"""))
            + hint(tr("""
**Hint 2.**

- `$4` starts with `[`: if you cut there too, the first piece is empty and the day is the second one.
- `split()` gives a number → name table, and you need name → number: the loop of the course turns it
  round. An empty month (`2025--14`) means that you look for a name in the first of the two tables.
- The month has two digits: `2025-3-14` means that the number went into the table without
  `sprintf("%02d", …)`.
- The day and the time already have two digits: copy them as they are.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/awk/iso-dates.awk`:

```
{program}```

then `awk-check iso-dates`.
""").format(program=sol("iso-dates")), level=3)
            + instructor(tr("""
**Solution.** A table of the months built in `BEGIN`, and one `split()` of `$4` at `[`, `/` and `:`:

```
{program}```
""").format(program=sol("iso-dates"))),
        )
        element("iso-dates", part1, tr("iso-dates.awk: dates in ISO 8601"))
        self.question_dummy(
            section=self.section(1),
            title=tr("ini.awk: an INI file, flat"),
            hash="f5e2a83b09d6c471",
            description=tr("""
`FILE` is an INI file such as `/etc/shop/shop.ini`: lines `key = value`, grouped under section lines
`[name]`; comment lines start with `;` or `#`. Print each setting as `section.key=value`, in the order of
the file; a setting before the first section has no section: `key=value`.

```
[database]
  port = 3306
```

gives `database.port=3306`. Rules:

- the blanks (spaces, tabs) around the key, around `=` and at both ends of the value do not count, and a
  section name is what is between the brackets, without blanks around it (`[ cache ]` is `cache`);
- the value is everything after the **first** `=` (it may hold other `=`), and it may be empty;
- comments may be indented; empty lines and lines of blanks are skipped.
""")
            + hint(tr("""
**Hint 1.** The `key=value` text (`index()`, `substr()`, the blanks removed at both ends) and the
state kept from line to line are the last two techniques of section @@ref:parsing@@; the bracket
expressions, `^` and `$` are in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- The order of the rules matters: comments and empty lines first (`next`), then the section lines
  (`next`), then what is left, the settings.
- A setting cut short, such as `database.dsn=mysql:host`: `=` was used as a separator. Look for the
  first one with `index()`.
- A line such as `.currency=EUR`: the dot is printed although no section was met yet. Print the section
  **and** its dot, or neither.
- Remove the blanks at both ends only: those inside a value (`name`) stay. And a section line has its
  `[` as first character that is not a blank: `subject_prefix` holds one too.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/awk/ini.awk`:

```
{program}```

then `awk-check ini`.
""").format(program=sol("ini")), level=3)
            + instructor(tr("""
**Solution.** Comments and empty lines first, then the sections (a variable read by the lines after), then
`index()` and `substr()` around the first `=`, `gsub()` for the blanks:

```
{program}```
""").format(program=sol("ini"))),
        )
        element("ini", part1, tr("ini.awk: the settings of an INI file"))
        self.question_dummy(
            section=self.section(1),
            title=tr("mask.awk: secrets out of a log"),
            hash="7d90c4e1b8a3f25e",
            description=tr("""
`FILE` is a log of the application such as `/var/log/shop/app.log`, whose lines hold words
`name=value`:

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=Xq7rT2 mail=zoe.roux@example.org
```

Print every line, with the value of every word `{key1}=...` and `{key2}=...` replaced by `***` (the value
ends at the next space, or at the end of the line), and the part before `@` of every e-mail address
(letters, digits and `. _ % + -`) replaced by `***`:

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=*** mail=***@example.org
```

The other words stay. A line may hold both keys, a key twice, or a key at its end.
""").format(key1=d.keys[0], key2=d.keys[1])
            + hint(tr("""
**Hint 1.** `gsub()` is in section @@ref:strings@@; a set of characters and its opposite, and why a
match takes as much text as it can, are in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- The second value of a line stays readable: `sub()` replaces one match only, `gsub()` all of them.
- The end of the line disappears after `***`: `.*` goes on to the end. The value is a run of characters
  other than a space.
- The word `{key}=` must still be there: write it again in the replacement.
- `***@example.org` without `mail=`, or without the `<` in front of an address: the text before `@` was
  described as anything but a space. List the characters of the question between brackets, `-` last.
""").format(key=d.keys[0]), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in `/home/admin/awk/mask.awk`:

```
{program}```

then `awk-check mask`.
""").format(program=sol("mask")), level=3)
            + instructor(tr("""
**Solution.** One `gsub()` per key, then one for the addresses:

```
{program}```
""").format(program=sol("mask"))),
        )
        element("mask", part1, tr("mask.awk: secrets and addresses hidden"))

        # =====================================================================
        # Part 2: several files, parameters, records of several lines (admin)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Several files, parameters and records"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Several files, parameters and records (on admin)"),
            hash="2b6f8d1a4e07c953",
            description=tr("""
Sections @@ref:files@@ to @@ref:records@@. On `admin`, the administrators keep an inventory of the
addresses, the log of the firewall, the outputs of `df -P` collected on the servers and an export of
the directory. Write the three programs below in `/home/admin/awk`.
""")
            + hint(tr("""
**Hint 1.** `FNR`, `FILENAME` and the table loaded from a first file are in section @@ref:files@@,
`-v` in section @@ref:params@@, the paragraph mode in section @@ref:records@@.
"""))
            + hint(tr("""
**Hint 2.**

- When a program does something else than you expect, first look at what awk reads: `NR`, `FNR`,
  `FILENAME`, `NF` and `$1` of each record.
- The order of the files on the command line counts: the inventory is read before the log.
- `awk-check` also names `assets` on `admin`: it is a program of the bonus.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `admin`, what awk reads in the files of `over.awk` (the numbers of the lines), then in
the one of `ldif.awk` (one record per entry, one field per line):

```
awk '{ print NR, FNR, FILENAME, $1 }' /srv/inventory/df/*.txt
awk 'BEGIN { RS = ""; FS = "\\n" } { print NR, NF, $1 }' /var/backups/ldap/people.ldif
```

Once the programs are in their files:

```
awk-check drops-by-name over ldif
```
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `admin`: two pairs inventory + firewall log, three `df` files
in `df/` run with two limits drawn for the project, two LDIF exports.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("drops-by-name.awk: an inventory and a log"),
            hash="c19e7b05d3f2a648",
            description=tr("""
Command: `awk -f /home/admin/awk/drops-by-name.awk INVENTORY LOG`. `INVENTORY` is in the format of
`/srv/inventory/hosts.txt`: lines `address name owner`, comment lines starting with `#`, empty lines.
`LOG` is in the format of `/var/log/firewall/drops.log`, one dropped packet per line:

```
2025-03-14T06:15:02 DROP IN=eth0 OUT= SRC=192.0.2.7 DST=10.1.2.3 LEN=60 PROTO=TCP SPT=51234 DPT=22
```

Print, for each source (`SRC=`), its number of dropped packets, under the **name** the inventory gives
its address, or under the address itself when the inventory does not know it; one line `name count` per
name or address, in any order:

```
web1 12
203.0.113.9 4
```

`SRC=` is not always the fifth word (a `MAC=` word may come before it). A machine may have two addresses
in the inventory: its drops are counted together. An address of the inventory that dropped nothing is not
printed.
""")
            + hint(tr("""
**Hint 1.** `NR == FNR` and what to do with a key the table does not have are in section
@@ref:files@@; finding a word `KEY=value` anywhere in a line is in section @@ref:parsing@@.
"""))
            + hint(tr("""
**Hint 2.**

- A line of output made of a number only has two causes: the lines of the inventory also reached the
  rule of the log (end the rule of the first file with `next`), or `name[source]` was read for an
  address the inventory does not know (test `(source in name)` first).
- Pieces of MAC addresses (`52:54:00:…`) in your output: `$5` is not always `SRC=…`. Look for the word
  in a loop over the fields.
- Count under the **name**, not under the address: a machine with two addresses would give two lines.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `admin`, in `/home/admin/awk/drops-by-name.awk`:

```
{program}```

then `awk-check drops-by-name`.
""").format(program=sol("drops-by-name")), level=3)
            + instructor(tr("""
**Solution.** The inventory loaded while `NR == FNR`, then the word `SRC=...` found by a loop over the
fields:

```
{program}```
""").format(program=sol("drops-by-name"))),
        )
        element("drops-by-name", part2, tr("drops-by-name.awk: drops per machine, two files"))
        self.question_dummy(
            section=self.section(1),
            title=tr("over.awk: the full file systems of several servers"),
            hash="e83a6f2d0c5b1974",
            description=tr("""
Command: `awk -v limit=N -f /home/admin/awk/over.awk FILE...`. Each `FILE` is the output of `df -P` on one
server, named after it, such as `/srv/inventory/df/web1.txt` for `web1`: a header line, then one file
system per line (the fifth field is the use, such as `93%`, the sixth the mount point).

Print, file after file, the file systems used at `N` % **or more**: the name of the server (the name of
the file without its directory and without `.txt`), the mount point and the use, separated by a space:

```
web1 /var 93%
```

The evaluation gives the files with a directory (`df/web1.txt`), and runs the program with two limits.
The files have uses of exactly the limit, of 100 %, and of one digit (compare numbers, not strings).
`awk-check` runs it with `-v limit=80` on `/srv/inventory/df/*.txt`.
""")
            + hint(tr("""
**Hint 1.** `FNR == 1`, `FILENAME` and the way to remove its directory are in section @@ref:files@@;
`-v limit=…` and the use read as a number are in the last example of section @@ref:params@@.
"""))
            + hint(tr("""
**Hint 2.**

- `9%` in your output, or `100%` missing: the use is compared as text, because of its `%`. Make a number
  of it before you compare.
- A line that ends with `Mounted Capacity` is a header: `NR > 1` skips the one of the first file only,
  and each file has its own line 1.
- A use of exactly `N` % counts.
- Copy `FILENAME` into a variable, then two `sub()`: one for what comes before the last `/`, one for
  `.txt` at the end (the dot is written `\\.`).
"""), level=2)
            + hint(tr("""
**Hint 3.** On `admin`, in `/home/admin/awk/over.awk`:

```
{program}```

then `awk-check over`.
""").format(program=sol("over")), level=3)
            + instructor(tr("""
**Solution.** `FNR == 1` skips each header and notes its server; `$5 + 0` is the use as a number (`93%`
alone is a string, and `"9%" >= 80` compares text):

```
{program}```
""").format(program=sol("over"))),
        )
        element("over", part2, tr("over.awk: a parameter and several files"))
        self.question_dummy(
            section=self.section(1),
            title=tr("ldif.awk: entries of a directory"),
            hash="5a2c9e7f1b04d836",
            description=tr("""
Command: `awk -f /home/admin/awk/ldif.awk FILE`, `FILE` an LDIF export such as
`/var/backups/ldap/people.ldif`: one entry per block of lines `attribute: value`, the blocks separated by
one or more empty lines:

```
dn: uid=zoe,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: zoe
uidNumber: 2042
mail: zoe.roux@example.org
```

For each entry with the line `objectClass: posixAccount`, print its `uid` and its `mail`, separated by a
space, or `-` for an entry without `mail`: `zoe zoe.roux@example.org`. In the order of the file.

The attributes come in any order, `uidNumber` may come before `uid`, some entries have no `mail`, some
are not accounts (groups with `memberUid` lines, contacts without `posixAccount`), and some blocks start
with a comment line.
""")
            + hint(tr("""
**Hint 1.** The paragraph mode, where each line of the entry is a field, and the loop over these
fields are in section @@ref:records@@; `^` is in section @@ref:regex@@, `substr()` in section
@@ref:strings@@.
"""))
            + hint(tr("""
**Hint 2.**

- An entry shows the `mail` of the one before it: the variables keep their value from one record to the
  next. Give them their starting value (`-` for the mail) at the start of each record.
- `mber: 2001` in place of a login: `/^uid/` is also true for `uidNumber: 2001`. Write the regular
  expression up to the space after the colon.
- The attributes come in any order: print **after** the loop, once every line of the entry has been
  read.
- A contact has a `mail` but no `posixAccount`: note in a variable that the line was met, and test it at
  the end.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `admin`, in `/home/admin/awk/ldif.awk`:

```
{program}```

then `awk-check ldif`.
""").format(program=sol("ldif")), level=3)
            + instructor(tr("""
**Solution.** The paragraph mode makes each entry one record, and `FS = "\\n"` one field per line; the
regexes are anchored with the space after the colon (`/^uid/` would take `uidNumber`):

```
{program}```
""").format(program=sol("ldif"))),
        )
        element("ldif", part2, tr("ldif.awk: records of several lines"))

        # =====================================================================
        # Part 3: a complete awk script (bastion)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - A complete awk script"))
        self.question_dummy(
            section=self.section(0),
            title=tr("ssh-report: a script for the bastion"),
            hash="9f4d1c6b3a8e0257",
            description=tr("""
Section @@ref:scripts@@. On `bastion`, the SSH server writes `/var/log/auth.log`. Write the awk script
`/usr/local/bin/ssh-report`, a **command**: `ssh-report FILE` (shebang, execute bit).

A **failed login** is a line holding `Failed password for USER from ADDRESS port N ssh2`, or `Failed password
for invalid user USER from ADDRESS port N ssh2` for an account that does not exist:

```
2025-03-14T06:15:02.418230+00:00 bastion sshd-session[4242]: Failed password for invalid user test from 203.0.113.9 port 51234 ssh2
```

An **accepted login** is a line holding `Accepted password for` or `Accepted publickey for` (the key may
follow `ssh2`). The other lines (`Invalid user`, `pam_unix`, `Connection closed`, cron, sudo...) do not
count. Print exactly:

```
failed logins by address
203.0.113.9 42
198.51.100.7 5
accepted logins 3
invalid users 2
```

- the failed logins of each address, the most first (no two addresses have the same number);
- the number of accepted logins (`0` when there is none);
- the number of **different** user names of the failed logins of invalid users.

The script ends with the exit status **1** when an address has {limit} failed logins **or more**, else
**0**. The evaluation runs it in a terminal, on two logs with `awk -f /usr/local/bin/ssh-report LOG` (the
report: 6 points; its exit status: 2 points, counted for a log whose report is right), then once as
`ssh-report LOG` (2 points). One of the two logs has no accepted login and no address at the limit.
`awk-check` runs it by its name, in a terminal too, on `/var/log/auth.log` (`ssh-report`) and on the older
log `/var/log/auth.log.1` (`ssh-report-rotated`: no accepted login, no address at the limit).
""").format(limit=d.fail_limit)
            + hint(tr("""
**Hint 1.** The shebang, the execute bit, `exit` in `END` and `close()` are in section
@@ref:scripts@@; `$NF`, the counts per value and the sorted output are in the table of section
@@ref:reminder@@.
"""))
            + hint(tr("""
**Hint 2.**

- `grep 'Failed password' {log} | head -n 3`: the start of the line differs between the two forms of a
  failure, its end does not. Count the fields from the last one, `$NF`.
- `accepted logins` with nothing after it (`ssh-report-rotated`): a variable never set is empty; add 0
  to it.
- `accepted logins` comes before the addresses, in your terminal and in `awk-check` (into a file, the same
  program looks right): the sorted lines come out when `sort` ends. End it with `close()`, with exactly the
  same string as after the `|`.
- `exit status …` in `awk-check` is looked at before the report. `0 (expected 1)`: the `exit` of `END`
  is missing or wrong. `127` with `Permission denied`: the execute bit is missing. `2` with
  `Syntax error`: line 1 is not the shebang, and the shell reads the program.
""").format(log=AUTH_LOG), level=2)
            + hint(tr("""
**Hint 3.** On `bastion`, in a root shell (`sudo -i`), in `{report}`:

```
{program}```

then:

```
chmod +x {report}
ssh-report {log}; echo $?
awk-check ssh-report ssh-report-rotated
```
""").format(program=sol("ssh-report"), report=REPORT, log=AUTH_LOG), level=3)
            + instructor(tr("""
**Solution.** The address is the fourth field from the end in both forms of failure, the invalid name the
sixth; the sorted lines go through `sort` and `close()` puts them before the last two lines. In a
root shell, then `chmod +x /usr/local/bin/ssh-report`:

```
{program}```
""").format(program=sol("ssh-report"))),
        )
        p = PROGRAM["ssh-report"]
        report_cases = cases["ssh-report"]
        bastion_runs = runs["bastion"]
        reports_right = cases_passed(bastion_runs, report_cases)
        statuses_right = sum(1 for i, c in enumerate(report_cases, 1)
                             if case_ok(bastion_runs, c)
                             and bastion_runs[c.key].status == report_of(hidden_auth(d, i), d)[1])
        self.add_grade_element(title=no_tr("report"), max_grade=6, grade_part=part3, grade=3 * reports_right,
                               description=tr("ssh-report: the report of two logs"))
        self.add_grade_element(title=no_tr("exit_status"), max_grade=2, grade_part=part3, grade=statuses_right,
                               description=tr("ssh-report: the exit status of two logs"))
        self.add_grade_element(title=no_tr("run_by_name"), max_grade=2, grade_part=part3,
                               grade=2 * int(case_ok(bastion_runs, by_name)),
                               description=tr("ssh-report: run as a command (shebang, execute bit)"))
        assert p.points == 10

        # =====================================================================
        # Bonus: gawk (admin, bastion)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - gawk extensions"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: two programs for gawk"),
            hash="0e7b3d5f9c2a6184",
            description=tr("""
Section @@ref:gawk@@. Two programs that need gawk, run as `awk -f /home/admin/awk/NAME.awk FILE`.

1. On `admin`, `assets.awk`: `FILE` is a CSV such as `/srv/inventory/assets.csv`, a header line
   `tag,vendor,model,location,purchased`, then one asset per line; a field that holds a comma is between
   double quotes (`"Room 3, rack 2"`), and a field may be empty. Print the tag and the location of each
   asset, separated by a space, the location without its quotes: `A-1042 Room 3, rack 2`.
2. On `bastion`, `sessions.awk`: `FILE` is a log of VPN sessions such as `/var/log/vpn/sessions.log`, lines
   `DATE TIME connect USER ADDRESS` and `DATE TIME disconnect USER`. Print, for each user, the total time of
   their sessions as `user H:MM:SS` (hours without zero in front), sorted by user name: `zoe 3:07:45`. A
   session goes from a `connect` to the next `disconnect` of the same user, maybe the next day; a session
   still open at the end of the file does not count, nor a `disconnect` without its `connect` in the file;
   a user without a closed session is not printed.
""")
            + hint(tr("""
**Hint 1.** `FPAT`, `mktime()`, `gensub()` and `PROCINFO["sorted_in"]` are in section @@ref:gawk@@, a
function of your own in section @@ref:scripts@@.
"""))
            + hint(tr("""
**Hint 2.**

- `assets.awk`: a location that is a model or a date means that the columns moved: `FS = ","` also cuts
  inside the quotes, and a `FPAT` written with `[^,]+` skips the empty fields. `FPAT` keeps the quotes:
  remove them at both ends of the field.
- `sessions.awk`: `mktime()` wants six numbers separated by spaces; it returns -1 for any other text.
  Replace the `-` and the `:` first.
- A user with hundreds of thousands of hours: a `disconnect` without its `connect` was counted from
  1970. Test that the user is in the array of the open sessions, and take them out of it after the
  count.
- Hours, minutes and seconds come from the total by divisions and remainders; `%02d` for the last two.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `admin`, in `/home/admin/awk/assets.awk`, then `awk-check assets`:

```
{assets}```

On `bastion`, in `/home/admin/awk/sessions.awk`, then `awk-check sessions`:

```
{sessions}```
""").format(assets=sol("assets"), sessions=sol("sessions")), level=3)
            + instructor(tr("""
**Solution.** `FPAT` describes a field: text without comma, or text between quotes:

```
{assets}```

`mktime()` gives seconds of the dates (the log has no change of time), `PROCINFO["sorted_in"]` the order
of the names:

```
{sessions}```
""").format(assets=sol("assets"), sessions=sol("sessions"))),
        )
        element("assets", bonus, tr("assets.awk: a CSV with quoted fields"))
        element("sessions", bonus, tr("sessions.awk: connected time per user"))


_TRANSLATIONS = {'fr': {
    "awk 2: strings, several files and scripts": "awk 2 : chaînes, plusieurs fichiers et scripts",
    "**Contents**\n": """**Sommaire**
""",
    "What awk 1 gave": "Ce qu'a apporté awk 1",
    """

This lab follows *awk 1* (fields, patterns, computing, arrays). In short:

| idea | awk |
|------|-----|
| a rule | `pattern { action }`, run on each record (line) whose pattern is true |
| records and fields | `$0`, `$1`... `$NF`, `NF`, `NR`; separators `FS` (`-F`) and `OFS` |
| before, after | `BEGIN { ... }`, `END { ... }` |
| skip, stop | `next`, `exit` |
| numbers and strings | a field that looks like a number compares as one; `"85%" + 0` is 85 |
| output | `print a, b`, `printf "%-10s %5.1f\\n", a, b` |
| arrays | `count[$1]++`, `for (k in count)` (no order), `(k in a)`, `!seen[k]++` |
| sorted output | `print ... | "sort -k2,2nr"` then `close("sort -k2,2nr")` |

This lab adds what real files need: cutting and changing text inside a field, reading several files
together, parameters, records of several lines, and programs that run as commands.
""": """

Ce TP fait suite à *awk 1* (champs, motifs, calculs, tableaux). En bref :

| idée | awk |
|------|-----|
| une règle | `motif { action }`, exécutée sur chaque enregistrement (ligne) dont le motif est vrai |
| enregistrements et champs | `$0`, `$1`... `$NF`, `NF`, `NR` ; séparateurs `FS` (`-F`) et `OFS` |
| avant, après | `BEGIN { ... }`, `END { ... }` |
| passer, arrêter | `next`, `exit` |
| nombres et chaînes | un champ qui ressemble à un nombre se compare comme un nombre ; `"85%" + 0` vaut 85 |
| affichage | `print a, b`, `printf "%-10s %5.1f\\n", a, b` |
| tableaux | `count[$1]++`, `for (k in count)` (sans ordre), `(k in a)`, `!seen[k]++` |
| sortie triée | `print ... | "sort -k2,2nr"` puis `close("sort -k2,2nr")` |

Ce TP ajoute ce dont les vrais fichiers ont besoin : découper et modifier du texte à l'intérieur d'un champ,
lire plusieurs fichiers ensemble, des paramètres, des enregistrements de plusieurs lignes, et des programmes
qui se lancent comme des commandes.
""",
    "String functions": "Fonctions de chaîne",
    """

| function | gives |
|----------|-------|
| `length(s)` | the number of characters of `s` (`length` alone: of `$0`) |
| `substr(s, i, n)` | the `n` characters of `s` from position `i` (positions start at 1); `substr(s, i)`: up to the end |
| `index(s, t)` | the position of the first `t` in `s`, 0 if there is none |
| `split(s, a, sep)` | cuts `s` at each `sep` (a string or a regex) into `a[1]`, `a[2]`...; returns the number of pieces |
| `sub(re, repl, target)` | replaces the first match of `re` in `target` (a variable or a field; `$0` when it is left out); returns 1 or 0 |
| `gsub(re, repl, target)` | the same for every match; returns their number |
| `match(s, re)` | the position of the first match (0 if none), and sets `RSTART` and `RLENGTH` |
| `tolower(s)`, `toupper(s)` | `s` in small, in capital letters |
| `sprintf(fmt, ...)` | the text `printf` would print |

```
echo 'Content-Length: 4096' | awk '{ i = index($0, ":"); print substr($0, i + 2) }'   # 4096
echo '2025-03-14' | awk '{ split($1, d, "-"); print d[3] "/" d[2] "/" d[1] }'           # 14/03/2025
echo 'a.b.c' | awk '{ n = gsub(/\\./, "/"); print n, $0 }'                               # 2 a/b/c
echo 'size=120k' | awk '{ match($0, /[0-9]+/); print substr($0, RSTART, RLENGTH) }'      # 120
```

`sub()` and `gsub()` change their target in place: on `$0` they cut the fields again, on a field they
rebuild `$0`. In the replacement, `&` stands for the text matched (`gsub(/[0-9]+/, "<&>")` puts each
number between `<>`); write `\\\\&` for a real `&`. To change a copy and keep the original, work on a
variable: `v = $3; gsub(/x/, "y", v)`.
""": """

| fonction | donne |
|----------|-------|
| `length(s)` | le nombre de caractères de `s` (`length` seul : de `$0`) |
| `substr(s, i, n)` | les `n` caractères de `s` à partir de la position `i` (les positions commencent à 1) ; `substr(s, i)` : jusqu'à la fin |
| `index(s, t)` | la position du premier `t` dans `s`, 0 s'il n'y en a pas |
| `split(s, a, sep)` | découpe `s` à chaque `sep` (une chaîne ou une expression régulière) dans `a[1]`, `a[2]`... ; renvoie le nombre de morceaux |
| `sub(re, repl, target)` | remplace la première correspondance de `re` dans `target` (une variable ou un champ ; `$0` s'il est omis) ; renvoie 1 ou 0 |
| `gsub(re, repl, target)` | la même chose pour chaque correspondance ; renvoie leur nombre |
| `match(s, re)` | la position de la première correspondance (0 s'il n'y en a pas), et fixe `RSTART` et `RLENGTH` |
| `tolower(s)`, `toupper(s)` | `s` en minuscules, en majuscules |
| `sprintf(fmt, ...)` | le texte que `printf` afficherait |

```
echo 'Content-Length: 4096' | awk '{ i = index($0, ":"); print substr($0, i + 2) }'   # 4096
echo '2025-03-14' | awk '{ split($1, d, "-"); print d[3] "/" d[2] "/" d[1] }'           # 14/03/2025
echo 'a.b.c' | awk '{ n = gsub(/\\./, "/"); print n, $0 }'                               # 2 a/b/c
echo 'size=120k' | awk '{ match($0, /[0-9]+/); print substr($0, RSTART, RLENGTH) }'      # 120
```

`sub()` et `gsub()` modifient leur cible sur place : sur `$0` elles redécoupent les champs, sur un champ
elles reconstruisent `$0`. Dans le remplacement, `&` représente le texte trouvé (`gsub(/[0-9]+/, "<&>")`
met chaque nombre entre `<>`) ; écrivez `\\\\&` pour un vrai `&`. Pour modifier une copie et garder
l'original, travaillez sur une variable : `v = $3; gsub(/x/, "y", v)`.
""",
    "Regular expressions in awk": "Expressions régulières en awk",
    """

awk uses extended regular expressions (ERE), as `grep -E`:

| syntax | matches |
|--------|---------|
| `.` | any character |
| `[abc]`, `[a-z0-9_]`, `[^,]` | one character of a set, of ranges, out of a set |
| `[[:digit:]]`, `[[:alpha:]]`, `[[:space:]]` | the classes of POSIX (inside a bracket expression) |
| `x*`, `x+`, `x?`, `x{2,4}` | `x` repeated: 0 or more, 1 or more, 0 or 1, 2 to 4 times |
| `^`, `$` | the start, the end of the text tested |
| `(ab|cd)` | one alternative or the other |
| `\\.`, `\\[`, `\\/`, `\\\\` | a dot, a bracket, a slash, a backslash themselves |

- Inside a bracket expression most characters lose their meaning: `[.]` is a dot, and `[\\[\\/:]` is an
  opening bracket, a slash or a colon (the backslashes are there for the `/` and `[`).
- A match is the **leftmost and longest**: `/a.*b/` takes the text from the first `a` to the last `b`.
- A regex may be a **string** (`$0 ~ "^" prefix`, `split(s, a, ":+")`): it is read twice, as a string then
  as a regex, so a backslash is written twice: `"a\\\\.b"` is the regex `a\\.b`. With one backslash gawk warns
  (`` escape sequence `\\.' treated as plain `.' ``) and the dot matches any character.
- `sub()` and `gsub()` have no back-references (`\\1`): keep a part with `match()` and `substr()`, or use
  `gensub()` of gawk (section @@ref:gawk@@).
""": """

awk utilise les expressions régulières étendues (ERE), comme `grep -E` :

| syntaxe | correspond à |
|--------|---------|
| `.` | n'importe quel caractère |
| `[abc]`, `[a-z0-9_]`, `[^,]` | un caractère d'un ensemble, d'intervalles, hors d'un ensemble |
| `[[:digit:]]`, `[[:alpha:]]`, `[[:space:]]` | les classes POSIX (à l'intérieur d'une expression entre crochets) |
| `x*`, `x+`, `x?`, `x{2,4}` | `x` répété : 0 fois ou plus, 1 fois ou plus, 0 ou 1 fois, de 2 à 4 fois |
| `^`, `$` | le début, la fin du texte testé |
| `(ab|cd)` | l'une ou l'autre des alternatives |
| `\\.`, `\\[`, `\\/`, `\\\\` | un vrai point, un vrai crochet, une vraie barre oblique, une vraie barre oblique inverse |

- À l'intérieur d'une expression entre crochets, la plupart des caractères perdent leur sens : `[.]` est un
  point, et `[\\[\\/:]` est un crochet ouvrant, une barre oblique ou un deux-points (les barres obliques
  inverses sont là pour le `/` et le `[`).
- Une correspondance est la **plus à gauche et la plus longue** : `/a.*b/` prend le texte du premier `a`
  jusqu'au dernier `b`.
- Une expression régulière peut être une **chaîne** (`$0 ~ "^" prefix`, `split(s, a, ":+")`) : elle est lue
  deux fois, comme chaîne puis comme expression régulière, donc une barre oblique inverse s'écrit deux fois :
  `"a\\\\.b"` est l'expression régulière `a\\.b`. Avec une seule barre oblique inverse, gawk avertit
  (`` escape sequence `\\.' treated as plain `.' ``) et le point correspond à n'importe quel caractère.
- `sub()` et `gsub()` n'ont pas de références arrière (`\\1`) : gardez une partie avec `match()` et
  `substr()`, ou utilisez `gensub()` de gawk (section @@ref:gawk@@).
""",
    "Cutting structured lines": "Découper des lignes structurées",
    """

Real lines hold structure inside their fields; four techniques cover most of it.

- **Several separators at once**: `split()` with a bracket expression. A syslog date
  `2025-03-14T06:15:02` cuts at `-`, `T` and `:`: `split($1, t, /[-T:]/)` gives `t[1]` = 2025 ... `t[6]` = 02.
- **A table built in `BEGIN`**: names to numbers, codes to labels. `split()` fills it from one string:

```
BEGIN {
    n = split("Mon Tue Wed Thu Fri Sat Sun", day, " ")      # day[1] = "Mon" ... day[7] = "Sun"
    for (i = 1; i <= n; i++) number[day[i]] = i            # number["Wed"] = 3
}
```

- **`key=value` text**: `index()` finds the first `=`, `substr()` takes what is before and after (a value
  may hold other `=`), `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` removes the blanks at both ends. A word of the form
  `KEY=value` somewhere in a line: loop over the fields, `if ($i ~ /^KEY=/) v = substr($i, 5)`.
- **A state kept from line to line**: a line that opens a block sets a variable, the lines after it read
  it. In `/etc/network/interfaces`, each `iface` line names the interface its `address` lines belong to:

```
$1 == "iface" { iface = $2 }
$1 == "address" { print iface, $2 }
```
""": """

Les vraies lignes ont une structure à l'intérieur de leurs champs ; quatre techniques en couvrent l'essentiel.

- **Plusieurs séparateurs à la fois** : `split()` avec une expression entre crochets. Une date syslog
  `2025-03-14T06:15:02` se découpe sur `-`, `T` et `:` : `split($1, t, /[-T:]/)` donne `t[1]` = 2025 ...
  `t[6]` = 02.
- **Une table construite dans `BEGIN`** : des noms vers des nombres, des codes vers des libellés. `split()`
  la remplit à partir d'une seule chaîne :

```
BEGIN {
    n = split("Mon Tue Wed Thu Fri Sat Sun", day, " ")      # day[1] = "Mon" ... day[7] = "Sun"
    for (i = 1; i <= n; i++) number[day[i]] = i            # number["Wed"] = 3
}
```

- **Du texte `clé=valeur`** : `index()` trouve le premier `=`, `substr()` prend ce qui est avant et après
  (une valeur peut contenir d'autres `=`), `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` retire les blancs aux deux
  bouts. Un mot de la forme `KEY=value` quelque part dans une ligne : bouclez sur les champs,
  `if ($i ~ /^KEY=/) v = substr($i, 5)`.
- **Un état conservé d'une ligne à l'autre** : une ligne qui ouvre un bloc fixe une variable, les lignes
  suivantes la lisent. Dans `/etc/network/interfaces`, chaque ligne `iface` nomme l'interface à laquelle
  appartiennent ses lignes `address` :

```
$1 == "iface" { iface = $2 }
$1 == "address" { print iface, $2 }
```
""",
    "Several files": "Plusieurs fichiers",
    """

awk reads its files one after the other, as one stream: `NR` counts the records of all of them, `FNR`
restarts at 1 with each file, and `FILENAME` is the name of the current one, as given on the command
line (with its directory: `sub(/.*\\//, "", name)` keeps the last part).

- `FNR == 1` is true on the first line of each file: the place to skip a header or to note the file.
- `NR == FNR` is true only while the **first** file is read: the classic way to load a table from it, then
  use it on the next files. The name of the primary group of each account:

```
awk -F: 'NR == FNR { group[$3] = $1; next } { print $1, group[$4] }' /etc/group /etc/passwd
```

  (`next` keeps the lines of the first file away from the other rules.) A key the table does not have:
  `($4 in group) ? group[$4] : $4` prints the number itself.
- `ARGV[1]`... `ARGV[ARGC - 1]` are the arguments (`ARGV[0]` is `awk`); a `-` reads the standard input
  there.
""": """

awk lit ses fichiers l'un après l'autre, comme un seul flux : `NR` compte les enregistrements de tous les
fichiers, `FNR` repart à 1 à chaque fichier, et `FILENAME` est le nom du fichier courant, tel qu'il est
donné sur la ligne de commande (avec son répertoire : `sub(/.*\\//, "", name)` en garde la dernière partie).

- `FNR == 1` est vrai sur la première ligne de chaque fichier : c'est là qu'on saute un en-tête ou qu'on
  note le fichier.
- `NR == FNR` n'est vrai que pendant la lecture du **premier** fichier : c'est la façon classique d'y
  charger une table, puis de s'en servir sur les fichiers suivants. Le nom du groupe principal de chaque
  compte :

```
awk -F: 'NR == FNR { group[$3] = $1; next } { print $1, group[$4] }' /etc/group /etc/passwd
```

  (`next` tient les lignes du premier fichier à l'écart des autres règles.) Pour une clé que la table n'a
  pas, `($4 in group) ? group[$4] : $4` affiche le nombre lui-même.
- `ARGV[1]`... `ARGV[ARGC - 1]` sont les arguments (`ARGV[0]` est `awk`) ; un `-` à cette place lit
  l'entrée standard.
""",
    "Parameters": "Paramètres",
    """

- `awk -v name=value 'program' file`: the variable is set before `BEGIN`. The escapes of the value are
  read (`-v sep='\\t'` gives a tab), and a value that looks like a number compares as one, like a field.
- `awk 'program' name=value file`: an assignment among the files is made when awk reaches it, after
  `BEGIN`; useful to change `FS` between two files (`FS=: /etc/passwd FS=, data.csv`).
- `ENVIRON["HOME"]` is a variable of the environment.
- **Never put a shell variable inside the program text**: `awk "\\$3 > $limit"` breaks on the quoting, and
  a value such as `0 || system("rm ...")` becomes code. Give it as data:

```
limit=90
df -P | awk -v limit="$limit" 'NR > 1 && $5 + 0 >= limit { print $6, $5 }'
```

  (`$5` holds `93%`, a string; `$5 + 0` is the number.)
""": """

- `awk -v nom=valeur 'programme' fichier` : la variable est fixée avant `BEGIN`. Les séquences
  d'échappement de la valeur sont interprétées (`-v sep='\\t'` donne une tabulation), et une valeur qui
  ressemble à un nombre se compare comme un nombre, comme un champ.
- `awk 'programme' nom=valeur fichier` : une affectation placée parmi les fichiers est faite quand awk
  l'atteint, après `BEGIN` ; c'est utile pour changer `FS` entre deux fichiers
  (`FS=: /etc/passwd FS=, data.csv`).
- `ENVIRON["HOME"]` est une variable d'environnement.
- **Ne mettez jamais une variable du shell dans le texte du programme** : `awk "\\$3 > $limit"` est fragile
  à cause des guillemets, et une valeur comme `0 || system("rm ...")` devient du code. Passez-la comme une
  donnée :

```
limit=90
df -P | awk -v limit="$limit" 'NR > 1 && $5 + 0 >= limit { print $6, $5 }'
```

  (`$5` contient `93%`, une chaîne ; `$5 + 0` est le nombre.)
""",
    "Records of several lines": "Enregistrements de plusieurs lignes",
    """

`RS` decides what a record is. `RS = ""` is the **paragraph mode**: records are separated by one or more
**empty** lines (a line of blanks is not empty), the empty lines at the start of the file are skipped, and,
with the default `FS` or a single character, a newline separates the fields too (not with a regex of several
characters, such as `FS = ",+"`); with `FS = "\\n"` each line is a field and nothing else is:

```
# /proc/cpuinfo has one block per processor, its lines "name<TAB>: value"
awk 'BEGIN { RS = ""; FS = "\\n" } { for (i = 1; i <= NF; i++) if ($i ~ /^model name/) print NR, $i }' /proc/cpuinfo
```

Other values: one character (`RS = ";"`), and with gawk a regex (`RS = "\\n---\\n"`, the text that ended
the record is then in `RT`). `ORS` is what `print` writes after a record.
""": """

`RS` décide de ce qu'est un enregistrement. `RS = ""` est le **mode paragraphe** : les enregistrements sont
séparés par une ou plusieurs lignes **vides** (une ligne de blancs n'est pas vide), les lignes vides du
début du fichier sont sautées, et, avec le `FS` par défaut ou un seul caractère, un saut de ligne sépare
aussi les champs (pas avec une expression régulière de plusieurs caractères, comme `FS = ",+"`) ; avec
`FS = "\\n"`, chaque ligne est un champ, et rien d'autre n'en est un :

```
# /proc/cpuinfo a un bloc par processeur, aux lignes "nom<TAB>: valeur"
awk 'BEGIN { RS = ""; FS = "\\n" } { for (i = 1; i <= NF; i++) if ($i ~ /^model name/) print NR, $i }' /proc/cpuinfo
```

Autres valeurs : un caractère (`RS = ";"`), et avec gawk une expression régulière (`RS = "\\n---\\n"`, le
texte qui a terminé l'enregistrement est alors dans `RT`). `ORS` est ce que `print` écrit après un
enregistrement.
""",
    "awk scripts": "Scripts awk",
    """

A program file becomes a command with a **shebang** and the execute bit:

```
#!/usr/bin/awk -f
# count-users: the users of an /etc/passwd-like file
BEGIN { FS = ":" }
{ n++ }
END { print n, "users" }
```

`chmod +x count-users` then `./count-users /etc/passwd`: the kernel runs `/usr/bin/awk -f ./count-users
/etc/passwd`. The options awk reads before the first file still work after the name of the script:
`./count-users -v min=1000 /etc/passwd` sets `min` before `BEGIN`. A parameter may also come as a
`name=value` argument (set when awk reaches it, after `BEGIN`) or from `ENVIRON`.

- **Functions**: `function name(a, b,    i, tmp) { ... return x }`. Only arrays are passed by reference.
  Variables are global, except the parameters: the custom is to declare the local variables as extra
  parameters, after a few spaces, and to call the function without them.
- **Exit status**: `exit n` (in `END` too, which then ends the program); a test of a monitoring script
  ends with `exit (worst >= limit)`.
- **Errors** go to the error output: `print "no such file" > "/dev/stderr"`.
- **Output to files and commands**: `print > "out.txt"` empties the file at its first use in the run, then
  adds (`>>` always adds); `print | "sort"` writes into one command per command string. gawk empties its own
  output before it starts a command, so a header printed before comes first; the command's output comes
  when its input closes: at `close("sort")` or at the end of awk. `close()` is what puts it at a known place.
- **Reading more**: `getline line < "file"` reads the next line of a file into `line` and returns 1, 0 at
  the end, -1 on an error (test `> 0`, else a missing file makes an endless loop); `"date +%s" | getline now`
  reads the output of a command. `system("cmd")` runs a command and returns its exit status.
""": """

Un fichier de programme devient une commande avec un **shebang** et le droit d'exécution :

```
#!/usr/bin/awk -f
# count-users : les utilisateurs d'un fichier du type /etc/passwd
BEGIN { FS = ":" }
{ n++ }
END { print n, "users" }
```

`chmod +x count-users` puis `./count-users /etc/passwd` : le noyau lance `/usr/bin/awk -f ./count-users
/etc/passwd`. Les options qu'awk lit avant le premier fichier marchent encore après le nom du script :
`./count-users -v min=1000 /etc/passwd` fixe `min` avant `BEGIN`. Un paramètre peut aussi arriver comme
argument `nom=valeur` (affecté quand awk l'atteint, après `BEGIN`) ou par `ENVIRON`.

- **Fonctions** : `function name(a, b,    i, tmp) { ... return x }`. Seuls les tableaux sont passés par
  référence. Les variables sont globales, sauf les paramètres : l'usage est de déclarer les variables
  locales comme paramètres supplémentaires, après quelques espaces, et d'appeler la fonction sans eux.
- **Code de retour** : `exit n` (dans `END` aussi, qui termine alors le programme) ; un test de supervision
  se termine par `exit (worst >= limit)`.
- **Les erreurs** vont sur la sortie d'erreur : `print "no such file" > "/dev/stderr"`.
- **Écrire dans des fichiers et des commandes** : `print > "out.txt"` vide le fichier à sa première
  utilisation dans l'exécution, puis ajoute (`>>` ajoute toujours) ; `print | "sort"` écrit dans une seule
  commande par chaîne de commande. gawk vide le tampon de sa propre sortie avant de lancer une commande,
  donc un en-tête affiché avant apparaît en premier ; la sortie de la commande arrive quand son entrée se
  ferme : à `close("sort")` ou à la fin d'awk. C'est `close()` qui la place à un endroit connu.
- **Lire davantage** : `getline line < "file"` lit la ligne suivante d'un fichier dans `line` et renvoie 1,
  0 à la fin, -1 en cas d'erreur (testez `> 0`, sinon un fichier absent donne une boucle sans fin) ;
  `"date +%s" | getline now` lit la sortie d'une commande. `system("cmd")` lance une commande et renvoie son
  code de retour.
""",
    "gawk extensions": "Extensions de gawk",
    """

gawk adds functions that mawk and the BSD awk do not all have (check with `awk --version` before
relying on them):

| gawk | does |
|------|------|
| `systime()` | the time now, in seconds since 1970 |
| `mktime("2025 03 14 06 15 02")` | the seconds of a date of the **local time** (an interval across a change of time, in March or October, gains or loses an hour) |
| `strftime("%Y-%m-%d %H:%M", t)` | a date written in a format |
| `gensub(re, repl, "g", s)` | returns `s` changed, with back-references `\\\\1`... in `repl` |
| `PROCINFO["sorted_in"] = "@ind_str_asc"` | `for (k in a)` by index as text (`@ind_num_asc`, `@val_num_desc`...) |
| `asort(a)`, `asorti(a, b)` | sort the values of `a`, its indexes into `b` |
| `FPAT = "..."` | a regex of what a **field** is, instead of what separates fields |
| `IGNORECASE = 1` | regexes and comparisons without case |
| `--lint`, `--debug` | warnings, a step-by-step debugger |

`FPAT` reads a CSV whose fields may be quoted and hold commas (`"Paris, France"`): a field is either text
without a comma, or text between quotes:

```
awk 'BEGIN { FPAT = "([^,]*)|(\\"[^\\"]*\\")" } { print $2 }' contacts.csv     # "Paris, France", quotes kept
```

gawk 5.3 reads CSV itself with `--csv`; Debian 13 has gawk 5.2.1, which refuses that option.
""": """

gawk ajoute des fonctions que mawk et l'awk BSD n'ont pas toutes (vérifiez avec `awk --version` avant de
compter dessus) :

| gawk | fait |
|------|------|
| `systime()` | l'heure actuelle, en secondes depuis 1970 |
| `mktime("2025 03 14 06 15 02")` | les secondes d'une date en **heure locale** (un intervalle qui traverse un changement d'heure, en mars ou en octobre, gagne ou perd une heure) |
| `strftime("%Y-%m-%d %H:%M", t)` | une date écrite dans un format |
| `gensub(re, repl, "g", s)` | renvoie `s` modifiée, avec des références arrière `\\\\1`... dans `repl` |
| `PROCINFO["sorted_in"] = "@ind_str_asc"` | `for (k in a)` par indice pris comme texte (`@ind_num_asc`, `@val_num_desc`...) |
| `asort(a)`, `asorti(a, b)` | trient les valeurs de `a`, ses indices dans `b` |
| `FPAT = "..."` | une expression régulière de ce qu'est un **champ**, au lieu de ce qui sépare les champs |
| `IGNORECASE = 1` | expressions régulières et comparaisons sans tenir compte de la casse |
| `--lint`, `--debug` | des avertissements, un débogueur pas à pas |

`FPAT` lit un CSV dont les champs peuvent être entre guillemets et contenir des virgules (`"Paris, France"`) :
un champ est soit du texte sans virgule, soit du texte entre guillemets :

```
awk 'BEGIN { FPAT = "([^,]*)|(\\"[^\\"]*\\")" } { print $2 }' contacts.csv     # "Paris, France", guillemets gardés
```

gawk 5.3 lit le CSV lui-même avec `--csv` ; Debian 13 a gawk 5.2.1, qui refuse cette option.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | awk |
|------|-----|
| a part of a field | `substr($4, 2, 11)`, `split($4, t, /[\\/:]/)` |
| the value after `=` | `substr($0, index($0, "=") + 1)` |
| replace, remove | `gsub(/re/, "new")`, `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` |
| a table of names | `split("a b c", t, " ")` in `BEGIN`, then a loop |
| a table from a first file | `NR == FNR { t[$1] = $2; next }` |
| the file being read | `FILENAME`, `FNR == 1` |
| a parameter | `awk -v limit=90 ...`, then `limit` |
| one record per block | `BEGIN { RS = ""; FS = "\\n" }` |
| a command | `#!/usr/bin/awk -f` and `chmod +x` |
| a status, an error | `exit (n > 0)`, `print "..." > "/dev/stderr"` |
| dates, sorted loops, CSV (gawk) | `mktime()`, `strftime()`, `PROCINFO["sorted_in"]`, `FPAT` |
""": """

| objectif | awk |
|------|-----|
| une partie d'un champ | `substr($4, 2, 11)`, `split($4, t, /[\\/:]/)` |
| la valeur après `=` | `substr($0, index($0, "=") + 1)` |
| remplacer, supprimer | `gsub(/re/, "new")`, `gsub(/^[ \\t]+|[ \\t]+$/, "", v)` |
| une table de noms | `split("a b c", t, " ")` dans `BEGIN`, puis une boucle |
| une table depuis un premier fichier | `NR == FNR { t[$1] = $2; next }` |
| le fichier en cours de lecture | `FILENAME`, `FNR == 1` |
| un paramètre | `awk -v limit=90 ...`, puis `limit` |
| un enregistrement par bloc | `BEGIN { RS = ""; FS = "\\n" }` |
| une commande | `#!/usr/bin/awk -f` et `chmod +x` |
| un code de retour, une erreur | `exit (n > 0)`, `print "..." > "/dev/stderr"` |
| dates, boucles triées, CSV (gawk) | `mktime()`, `strftime()`, `PROCINFO["sorted_in"]`, `FPAT` |
""",
    "Part 1: solution (the three programs of app).": "Partie 1 : solution (les trois programmes de la machine app).",
    "Part 2: solution (the three programs of admin).": "Partie 2 : solution (les trois programmes de la machine admin).",
    "Part 3: solution (the script ssh-report of bastion).": "Partie 3 : solution (le script ssh-report de la machine bastion).",
    "Bonus: solution (assets.awk on admin, sessions.awk on bastion).": "Bonus : solution (assets.awk sur admin, sessions.awk sur bastion).",
    "Reference solution: every program of every part and of the bonus.": "Solution de référence : tous les programmes de toutes les parties et du bonus.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab, which follows *awk 1*. Open a
terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Only part 3 needs root here, to write a script in `/usr/local/bin`. Nobody can log in as root here: its
password is locked. (One of the machines is called `admin` too: the account `admin` exists on the three
machines.)

In each part you write **awk programs**, in files of `/home/admin/awk` on the machine of the part (the script of
part 3 in `/usr/local/bin`):

| machine | address | data | programs |
|---------|---------|------|----------|
| `app` | {app} | `/var/log/shop/access.log`, `/etc/shop/shop.ini`, `/var/log/shop/app.log` | part 1: `iso-dates.awk`, `ini.awk`, `mask.awk` |
| `admin` | {admin} | `/srv/inventory/hosts.txt`, `/var/log/firewall/drops.log`, `/srv/inventory/df/*.txt`, `/var/backups/ldap/people.ldif`, `/srv/inventory/assets.csv` | part 2: `drops-by-name.awk`, `over.awk`, `ldif.awk`; bonus: `assets.awk` |
| `bastion` | {bastion} | `/var/log/auth.log`, `/var/log/auth.log.1`, `/var/log/vpn/sessions.log` | part 3: `/usr/local/bin/ssh-report`; bonus: `sessions.awk` |

Each question gives the command line of the program, the exact output it must print and the cases it
must handle. On each machine, `awk-check` runs your programs on the data of the machine and compares
what they print with the expected output (in `/home/admin/awk/expected`); `awk-check ini` checks one
program.

The evaluation does not use these data: it runs each program on **other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. A
program gets its points when both of its runs are right, half of them when one is.

The values of your session: `mask.awk` hides the values of `{key1}` and `{key2}`; `ssh-report` ends
with the status 1 from **{limit}** failed logins of one address.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP, qui fait suite à *awk 1*. Ouvrez un
terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Seule la partie 3 a besoin de root ici, pour écrire un script dans `/usr/local/bin`. Personne ne peut se
connecter en root ici : son mot de passe est verrouillé. (Une des machines s'appelle aussi `admin` : le
compte `admin` existe sur les trois machines.)

Dans chaque partie, vous écrivez des **programmes awk**, dans des fichiers de `/home/admin/awk` sur la machine de
la partie (le script de la partie 3 dans `/usr/local/bin`) :

| machine | adresse | données | programmes |
|---------|---------|------|----------|
| `app` | {app} | `/var/log/shop/access.log`, `/etc/shop/shop.ini`, `/var/log/shop/app.log` | partie 1 : `iso-dates.awk`, `ini.awk`, `mask.awk` |
| `admin` | {admin} | `/srv/inventory/hosts.txt`, `/var/log/firewall/drops.log`, `/srv/inventory/df/*.txt`, `/var/backups/ldap/people.ldif`, `/srv/inventory/assets.csv` | partie 2 : `drops-by-name.awk`, `over.awk`, `ldif.awk` ; bonus : `assets.awk` |
| `bastion` | {bastion} | `/var/log/auth.log`, `/var/log/auth.log.1`, `/var/log/vpn/sessions.log` | partie 3 : `/usr/local/bin/ssh-report` ; bonus : `sessions.awk` |

Chaque question donne la ligne de commande du programme, la sortie exacte qu'il doit afficher et les cas
qu'il doit traiter. Sur chaque machine, `awk-check` lance vos programmes sur les données de la machine et
compare ce qu'ils affichent avec la sortie attendue (dans `/home/admin/awk/expected`) ; `awk-check ini` vérifie
un seul programme.

L'évaluation n'utilise pas ces données : elle lance chaque programme sur **d'autres fichiers du même
format**, écrits pour l'évaluation et supprimés ensuite, qui contiennent les cas que cite la question. Un
programme obtient ses points quand ses deux exécutions sont justes, la moitié quand une seule l'est.

Les valeurs de votre instance : `mask.awk` masque les valeurs de `{key1}` et de `{key2}` ; `ssh-report` se
termine avec le code de retour 1 à partir de **{limit}** connexions échouées d'une même adresse.
""",
    """
**For the instructor.** Each question ends with its reference program, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the programs of one part, `final`
all of them. Each evaluation runs one test per machine: it writes the hidden inputs into
`/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases each question names), runs
every program twice with `timeout 5`, compares the output with the Python reference of the lab (in any
order for `drops-by-name`) and removes the directory. `over.awk` is run on three `df` files of a
sub-directory `df/`, once with each of two limits; `ssh-report` twice with `awk -f` (the report, then the
status; the second log has no accepted login and the status 0) and once by its name, in a terminal (the
command `script`): without `close()` the sorted lines come last there, not in a file.
""": """
**Pour l'enseignant.** Chaque question se termine par son programme de référence, écrit pour les valeurs de
ce projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les programmes d'une partie,
`final` tous les programmes. Chaque évaluation lance un test par machine : il écrit les entrées cachées dans
`/tmp/sre-check.XXXXXX` (tirées des données du projet, avec les cas que cite chaque question), lance chaque
programme deux fois avec `timeout 5`, compare la sortie avec la référence Python du TP (dans n'importe quel
ordre pour `drops-by-name`) et supprime le répertoire. `over.awk` est lancé sur trois fichiers `df` d'un
sous-répertoire `df/`, une fois avec chacun de deux seuils ; `ssh-report` deux fois avec `awk -f` (le
rapport, puis le code de retour ; le deuxième journal n'a aucune connexion acceptée et le code de retour 0) et
une fois par son nom, dans un terminal (la commande `script`) : sans `close()`, les lignes triées y viennent
en dernier, pas dans un fichier.
""",
    "Part 1 - Strings and regular expressions": "Partie 1 - Chaînes et expressions régulières",
    "Strings and regular expressions (on app)": "Chaînes et expressions régulières (sur app)",
    """
Sections @@ref:strings@@ to @@ref:parsing@@ of the Informations tab. On `app`, a shop writes its access
log, reads an INI configuration and logs what its users do. Write the three programs below in
`/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`.
""": """
Sections @@ref:strings@@ à @@ref:parsing@@ de l'onglet Informations. Sur `app`, une boutique écrit son
journal d'accès, lit une configuration INI et journalise ce que font ses utilisateurs. Écrivez les trois
programmes ci-dessous dans `/home/admin/awk` ; chacun est lancé par `awk -f /home/admin/awk/NOM.awk FICHIER`.
""",
    """
**Hint 1.** The functions that cut and change a string are in the table of section @@ref:strings@@,
the regular expressions in section @@ref:regex@@, and the four techniques to cut a line (several
separators, a table, `key=value`, a state kept from line to line) in section @@ref:parsing@@.
""": """
**Indice 1.** Les fonctions qui découpent et modifient une chaîne sont dans le tableau de la section
@@ref:strings@@, les expressions régulières dans la section @@ref:regex@@, et les quatre techniques pour
découper une ligne (plusieurs séparateurs, une table, `key=value`, un état gardé de ligne en ligne) dans
la section @@ref:parsing@@.
""",
    """
**Hint 2.**

- `sub()` and `gsub()` change their target in place and return a **number**: `v = gsub(/x/, "y", v)`
  puts this number in `v`.
- Between the slashes of a regular expression, `/` and `[` themselves are written `\\/` and `\\[`.
- Try each function on the data of the machine, on the command line, before you put it in the program:
  print the pieces one by one.
""": """
**Indice 2.**

- `sub()` et `gsub()` modifient leur cible sur place et renvoient un **nombre** :
  `v = gsub(/x/, "y", v)` met ce nombre dans `v`.
- Entre les barres obliques d'une expression régulière, `/` et `[` eux-mêmes s'écrivent `\\/` et `\\[`.
- Essayez chaque fonction sur les données de la machine, sur la ligne de commande, avant de la mettre
  dans le programme : affichez les morceaux un par un.
""",
    """
**Hint 3.** On `app`, the pieces the first two programs work on (the date and the path; the text
before the first `=`):

```
awk '{ n = split($4, t, /[\\[\\/:]/); print n, t[2], t[3], t[4], t[5], $7 }' /var/log/shop/access.log | head -n 3
awk '{ i = index($0, "="); if (i > 0) print i, substr($0, 1, i - 1) }' /etc/shop/shop.ini
grep -n '@' /var/log/shop/app.log | head -n 3
```

Once the programs are in their files, `awk-check` checks the three of them.
""": """
**Indice 3.** Sur `app`, les morceaux sur lesquels travaillent les deux premiers programmes (la date et
le chemin ; le texte avant le premier `=`) :

```
awk '{ n = split($4, t, /[\\[\\/:]/); print n, t[2], t[3], t[4], t[5], $7 }' /var/log/shop/access.log | head -n 3
awk '{ i = index($0, "="); if (i > 0) print i, substr($0, 1, i - 1) }' /etc/shop/shop.ini
grep -n '@' /var/log/shop/app.log | head -n 3
```

Une fois les programmes dans leurs fichiers, `awk-check` vérifie les trois.
""",
    """
**For the instructor.** The hidden inputs of `app`: two access logs of a whole year (every month), two INI
files with every case of the question, two application logs (12 and 18 lines).
""": """
**Pour l'enseignant.** Les entrées cachées de `app` : deux journaux d'accès d'une année entière (tous les
mois), deux fichiers INI avec tous les cas de la question, deux journaux de l'application (12 et 18 lignes).
""",
    "iso-dates.awk: dates in ISO 8601": "iso-dates.awk : des dates en ISO 8601",
    """
`FILE` is an access log in the *combined* format, such as `/var/log/shop/access.log`:

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /cart HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

For each line, print its date in the ISO 8601 form `YYYY-MM-DD HH:MM:SS`, a space, then the path
requested, in the order of the file:

```
2025-03-14 06:15:02 /cart
```

The files of the evaluation cover the twelve months of a year.
""": """
`FICHIER` est un journal d'accès au format *combined*, comme `/var/log/shop/access.log` :

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /cart HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

Pour chaque ligne, affichez sa date sous la forme ISO 8601 `YYYY-MM-DD HH:MM:SS`, une espace, puis le chemin
demandé, dans l'ordre du fichier :

```
2025-03-14 06:15:02 /cart
```

Les fichiers de l'évaluation couvrent les douze mois d'une année.
""",
    """
**Hint 1.** Cutting at several separators at once and the table built in `BEGIN` are the first two
techniques of section @@ref:parsing@@; `split()` and `sprintf()` are in the table of section
@@ref:strings@@.
""": """
**Indice 1.** Découper à plusieurs séparateurs à la fois et construire une table dans `BEGIN` sont les
deux premières techniques de la section @@ref:parsing@@ ; `split()` et `sprintf()` sont dans le tableau
de la section @@ref:strings@@.
""",
    """
**Hint 2.**

- `$4` starts with `[`: if you cut there too, the first piece is empty and the day is the second one.
- `split()` gives a number → name table, and you need name → number: the loop of the course turns it
  round. An empty month (`2025--14`) means that you look for a name in the first of the two tables.
- The month has two digits: `2025-3-14` means that the number went into the table without
  `sprintf("%02d", …)`.
- The day and the time already have two digits: copy them as they are.
""": """
**Indice 2.**

- `$4` commence par `[` : si vous découpez là aussi, le premier morceau est vide et le jour est le
  deuxième.
- `split()` donne une table numéro → nom, et il vous faut nom → numéro : la boucle du cours la retourne.
  Un mois vide (`2025--14`) veut dire que vous cherchez un nom dans la première des deux tables.
- Le mois a deux chiffres : `2025-3-14` veut dire que le numéro est entré dans la table sans
  `sprintf("%02d", …)`.
- Le jour et l'heure ont déjà deux chiffres : recopiez-les tels quels.
""",
    """
**Hint 3.** On `app`, in `/home/admin/awk/iso-dates.awk`:

```
{program}```

then `awk-check iso-dates`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/awk/iso-dates.awk` :

```
{program}```

puis `awk-check iso-dates`.
""",
    """
**Solution.** A table of the months built in `BEGIN`, and one `split()` of `$4` at `[`, `/` and `:`:

```
{program}```
""": """
**Solution.** Une table des mois construite dans `BEGIN`, et un seul `split()` de `$4` sur `[`, `/` et `:` :

```
{program}```
""",
    "ini.awk: an INI file, flat": "ini.awk : un fichier INI mis à plat",
    """
`FILE` is an INI file such as `/etc/shop/shop.ini`: lines `key = value`, grouped under section lines
`[name]`; comment lines start with `;` or `#`. Print each setting as `section.key=value`, in the order of
the file; a setting before the first section has no section: `key=value`.

```
[database]
  port = 3306
```

gives `database.port=3306`. Rules:

- the blanks (spaces, tabs) around the key, around `=` and at both ends of the value do not count, and a
  section name is what is between the brackets, without blanks around it (`[ cache ]` is `cache`);
- the value is everything after the **first** `=` (it may hold other `=`), and it may be empty;
- comments may be indented; empty lines and lines of blanks are skipped.
""": """
`FICHIER` est un fichier INI comme `/etc/shop/shop.ini` : des lignes `clé = valeur`, groupées sous des
lignes de section `[nom]` ; les lignes de commentaire commencent par `;` ou `#`. Affichez chaque réglage
sous la forme `section.clé=valeur`, dans l'ordre du fichier ; un réglage placé avant la première section n'a
pas de section : `clé=valeur`.

```
[database]
  port = 3306
```

donne `database.port=3306`. Règles :

- les blancs (espaces, tabulations) autour de la clé, autour de `=` et aux deux bouts de la valeur ne
  comptent pas, et un nom de section est ce qui se trouve entre les crochets, sans les blancs qui l'entourent
  (`[ cache ]` donne `cache`) ;
- la valeur est tout ce qui suit le **premier** `=` (elle peut contenir d'autres `=`), et elle peut être
  vide ;
- les commentaires peuvent être indentés ; les lignes vides et les lignes de blancs sont ignorées.
""",
    """
**Hint 1.** The `key=value` text (`index()`, `substr()`, the blanks removed at both ends) and the
state kept from line to line are the last two techniques of section @@ref:parsing@@; the bracket
expressions, `^` and `$` are in section @@ref:regex@@.
""": """
**Indice 1.** Le texte `key=value` (`index()`, `substr()`, les blancs retirés aux deux bouts) et l'état
gardé de ligne en ligne sont les deux dernières techniques de la section @@ref:parsing@@ ; les
expressions entre crochets, `^` et `$` sont dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- The order of the rules matters: comments and empty lines first (`next`), then the section lines
  (`next`), then what is left, the settings.
- A setting cut short, such as `database.dsn=mysql:host`: `=` was used as a separator. Look for the
  first one with `index()`.
- A line such as `.currency=EUR`: the dot is printed although no section was met yet. Print the section
  **and** its dot, or neither.
- Remove the blanks at both ends only: those inside a value (`name`) stay. And a section line has its
  `[` as first character that is not a blank: `subject_prefix` holds one too.
""": """
**Indice 2.**

- L'ordre des règles compte : d'abord les commentaires et les lignes vides (`next`), puis les lignes de
  section (`next`), puis ce qui reste, les réglages.
- Un réglage coupé trop court, comme `database.dsn=mysql:host` : `=` a servi de séparateur. Cherchez le
  premier avec `index()`.
- Une ligne comme `.currency=EUR` : le point est affiché alors qu'aucune section n'a encore été
  rencontrée. Affichez la section **et** son point, ou aucun des deux.
- Ne retirez les blancs qu'aux deux bouts : ceux de l'intérieur d'une valeur (`name`) restent. Et une
  ligne de section a son `[` comme premier caractère non blanc : `subject_prefix` en contient un aussi.
""",
    """
**Hint 3.** On `app`, in `/home/admin/awk/ini.awk`:

```
{program}```

then `awk-check ini`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/awk/ini.awk` :

```
{program}```

puis `awk-check ini`.
""",
    """
**Solution.** Comments and empty lines first, then the sections (a variable read by the lines after), then
`index()` and `substr()` around the first `=`, `gsub()` for the blanks:

```
{program}```
""": """
**Solution.** D'abord les commentaires et les lignes vides, puis les sections (une variable lue par les
lignes suivantes), puis `index()` et `substr()` autour du premier `=`, `gsub()` pour les blancs :

```
{program}```
""",
    "ini.awk: the settings of an INI file": "ini.awk : les réglages d'un fichier INI",
    "mask.awk: secrets out of a log": "mask.awk : masquer les secrets d'un journal",
    """
`FILE` is a log of the application such as `/var/log/shop/app.log`, whose lines hold words
`name=value`:

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=Xq7rT2 mail=zoe.roux@example.org
```

Print every line, with the value of every word `{key1}=...` and `{key2}=...` replaced by `***` (the value
ends at the next space, or at the end of the line), and the part before `@` of every e-mail address
(letters, digits and `. _ % + -`) replaced by `***`:

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=*** mail=***@example.org
```

The other words stay. A line may hold both keys, a key twice, or a key at its end.
""": """
`FICHIER` est un journal de l'application comme `/var/log/shop/app.log`, dont les lignes contiennent des
mots `nom=valeur` :

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=Xq7rT2 mail=zoe.roux@example.org
```

Affichez chaque ligne, avec la valeur de chaque mot `{key1}=...` et `{key2}=...` remplacée par `***` (la
valeur se termine à l'espace suivante ou à la fin de la ligne), et la partie avant `@` de chaque adresse
e-mail (lettres, chiffres et `. _ % + -`) remplacée par `***` :

```
2025-03-14T06:15:02 INFO user=zoe action=login {key1}=*** mail=***@example.org
```

Les autres mots restent tels quels. Une ligne peut contenir les deux clés, deux fois la même clé, ou une
clé à sa fin.
""",
    """
**Hint 1.** `gsub()` is in section @@ref:strings@@; a set of characters and its opposite, and why a
match takes as much text as it can, are in section @@ref:regex@@.
""": """
**Indice 1.** `gsub()` est dans la section @@ref:strings@@ ; un ensemble de caractères et son contraire,
et la raison pour laquelle une correspondance prend autant de texte que possible, sont dans la section
@@ref:regex@@.
""",
    """
**Hint 2.**

- The second value of a line stays readable: `sub()` replaces one match only, `gsub()` all of them.
- The end of the line disappears after `***`: `.*` goes on to the end. The value is a run of characters
  other than a space.
- The word `{key}=` must still be there: write it again in the replacement.
- `***@example.org` without `mail=`, or without the `<` in front of an address: the text before `@` was
  described as anything but a space. List the characters of the question between brackets, `-` last.
""": """
**Indice 2.**

- La seconde valeur d'une ligne reste lisible : `sub()` ne remplace qu'une correspondance, `gsub()` les
  remplace toutes.
- La fin de la ligne disparaît après `***` : `.*` va jusqu'au bout. La valeur est une suite de
  caractères autres qu'une espace.
- Le mot `{key}=` doit rester : écrivez-le à nouveau dans le texte de remplacement.
- `***@example.org` sans `mail=`, ou sans le `<` qui précède une adresse : le texte avant `@` a été
  décrit comme tout sauf une espace. Énumérez entre crochets les caractères de la question, `-` en
  dernier.
""",
    """
**Hint 3.** On `app`, in `/home/admin/awk/mask.awk`:

```
{program}```

then `awk-check mask`.
""": """
**Indice 3.** Sur `app`, dans `/home/admin/awk/mask.awk` :

```
{program}```

puis `awk-check mask`.
""",
    """
**Solution.** One `gsub()` per key, then one for the addresses:

```
{program}```
""": """
**Solution.** Un `gsub()` par clé, puis un pour les adresses :

```
{program}```
""",
    "mask.awk: secrets and addresses hidden": "mask.awk : secrets et adresses masqués",
    "Part 2 - Several files, parameters and records": "Partie 2 - Plusieurs fichiers, paramètres et enregistrements",
    "Several files, parameters and records (on admin)": "Plusieurs fichiers, paramètres et enregistrements (sur admin)",
    """
Sections @@ref:files@@ to @@ref:records@@. On `admin`, the administrators keep an inventory of the
addresses, the log of the firewall, the outputs of `df -P` collected on the servers and an export of
the directory. Write the three programs below in `/home/admin/awk`.
""": """
Sections @@ref:files@@ à @@ref:records@@. Sur `admin`, les administrateurs tiennent un inventaire des
adresses, le journal du pare-feu, les sorties de `df -P` collectées sur les serveurs et un export de
l'annuaire. Écrivez les trois programmes ci-dessous dans `/home/admin/awk`.
""",
    """
**Hint 1.** `FNR`, `FILENAME` and the table loaded from a first file are in section @@ref:files@@,
`-v` in section @@ref:params@@, the paragraph mode in section @@ref:records@@.
""": """
**Indice 1.** `FNR`, `FILENAME` et la table chargée depuis un premier fichier sont dans la section
@@ref:files@@, `-v` dans la section @@ref:params@@, le mode paragraphe dans la section @@ref:records@@.
""",
    """
**Hint 2.**

- When a program does something else than you expect, first look at what awk reads: `NR`, `FNR`,
  `FILENAME`, `NF` and `$1` of each record.
- The order of the files on the command line counts: the inventory is read before the log.
- `awk-check` also names `assets` on `admin`: it is a program of the bonus.
""": """
**Indice 2.**

- Quand un programme fait autre chose que prévu, regardez d'abord ce qu'awk lit : `NR`, `FNR`,
  `FILENAME`, `NF` et `$1` de chaque enregistrement.
- L'ordre des fichiers sur la ligne de commande compte : l'inventaire est lu avant le journal.
- `awk-check` nomme aussi `assets` sur `admin` : c'est un programme du bonus.
""",
    """
**Hint 3.** On `admin`, what awk reads in the files of `over.awk` (the numbers of the lines), then in
the one of `ldif.awk` (one record per entry, one field per line):

```
awk '{ print NR, FNR, FILENAME, $1 }' /srv/inventory/df/*.txt
awk 'BEGIN { RS = ""; FS = "\\n" } { print NR, NF, $1 }' /var/backups/ldap/people.ldif
```

Once the programs are in their files:

```
awk-check drops-by-name over ldif
```
""": """
**Indice 3.** Sur `admin`, ce qu'awk lit dans les fichiers de `over.awk` (les numéros des lignes), puis
dans celui de `ldif.awk` (un enregistrement par entrée, un champ par ligne) :

```
awk '{ print NR, FNR, FILENAME, $1 }' /srv/inventory/df/*.txt
awk 'BEGIN { RS = ""; FS = "\\n" } { print NR, NF, $1 }' /var/backups/ldap/people.ldif
```

Une fois les programmes dans leurs fichiers :

```
awk-check drops-by-name over ldif
```
""",
    """
**For the instructor.** The hidden inputs of `admin`: two pairs inventory + firewall log, three `df` files
in `df/` run with two limits drawn for the project, two LDIF exports.
""": """
**Pour l'enseignant.** Les entrées cachées de `admin` : deux paires inventaire + journal du pare-feu, trois
fichiers `df` dans `df/` traités avec deux seuils tirés pour le projet, deux exports LDIF.
""",
    "drops-by-name.awk: an inventory and a log": "drops-by-name.awk : un inventaire et un journal",
    """
Command: `awk -f /home/admin/awk/drops-by-name.awk INVENTORY LOG`. `INVENTORY` is in the format of
`/srv/inventory/hosts.txt`: lines `address name owner`, comment lines starting with `#`, empty lines.
`LOG` is in the format of `/var/log/firewall/drops.log`, one dropped packet per line:

```
2025-03-14T06:15:02 DROP IN=eth0 OUT= SRC=192.0.2.7 DST=10.1.2.3 LEN=60 PROTO=TCP SPT=51234 DPT=22
```

Print, for each source (`SRC=`), its number of dropped packets, under the **name** the inventory gives
its address, or under the address itself when the inventory does not know it; one line `name count` per
name or address, in any order:

```
web1 12
203.0.113.9 4
```

`SRC=` is not always the fifth word (a `MAC=` word may come before it). A machine may have two addresses
in the inventory: its drops are counted together. An address of the inventory that dropped nothing is not
printed.
""": """
Commande : `awk -f /home/admin/awk/drops-by-name.awk INVENTAIRE JOURNAL`. `INVENTAIRE` est au format de
`/srv/inventory/hosts.txt` : des lignes `adresse nom propriétaire`, des lignes de commentaire commençant par
`#`, des lignes vides. `JOURNAL` est au format de `/var/log/firewall/drops.log`, un paquet jeté par ligne :

```
2025-03-14T06:15:02 DROP IN=eth0 OUT= SRC=192.0.2.7 DST=10.1.2.3 LEN=60 PROTO=TCP SPT=51234 DPT=22
```

Affichez, pour chaque source (`SRC=`), son nombre de paquets jetés, sous le **nom** que l'inventaire donne à
son adresse, ou sous l'adresse elle-même quand l'inventaire ne la connaît pas ; une ligne `nom nombre` par
nom ou adresse, dans n'importe quel ordre :

```
web1 12
203.0.113.9 4
```

`SRC=` n'est pas toujours le cinquième mot (un mot `MAC=` peut le précéder). Une machine peut avoir deux
adresses dans l'inventaire : ses paquets jetés sont comptés ensemble. Une adresse de l'inventaire dont aucun
paquet n'a été jeté n'est pas affichée.
""",
    """
**Hint 1.** `NR == FNR` and what to do with a key the table does not have are in section
@@ref:files@@; finding a word `KEY=value` anywhere in a line is in section @@ref:parsing@@.
""": """
**Indice 1.** `NR == FNR` et ce qu'il faut faire d'une clé absente de la table sont dans la section
@@ref:files@@ ; trouver un mot `KEY=value` n'importe où dans une ligne est dans la section
@@ref:parsing@@.
""",
    """
**Hint 2.**

- A line of output made of a number only has two causes: the lines of the inventory also reached the
  rule of the log (end the rule of the first file with `next`), or `name[source]` was read for an
  address the inventory does not know (test `(source in name)` first).
- Pieces of MAC addresses (`52:54:00:…`) in your output: `$5` is not always `SRC=…`. Look for the word
  in a loop over the fields.
- Count under the **name**, not under the address: a machine with two addresses would give two lines.
""": """
**Indice 2.**

- Une ligne de sortie faite d'un nombre seul a deux causes : les lignes de l'inventaire sont arrivées
  aussi à la règle du journal (terminez la règle du premier fichier par `next`), ou `name[source]` a été
  lu pour une adresse que l'inventaire ne connaît pas (testez d'abord `(source in name)`).
- Des morceaux d'adresses MAC (`52:54:00:…`) dans votre sortie : `$5` n'est pas toujours `SRC=…`.
  Cherchez le mot dans une boucle sur les champs.
- Comptez sous le **nom**, pas sous l'adresse : une machine qui a deux adresses donnerait deux lignes.
""",
    """
**Hint 3.** On `admin`, in `/home/admin/awk/drops-by-name.awk`:

```
{program}```

then `awk-check drops-by-name`.
""": """
**Indice 3.** Sur `admin`, dans `/home/admin/awk/drops-by-name.awk` :

```
{program}```

puis `awk-check drops-by-name`.
""",
    """
**Solution.** The inventory loaded while `NR == FNR`, then the word `SRC=...` found by a loop over the
fields:

```
{program}```
""": """
**Solution.** L'inventaire chargé tant que `NR == FNR`, puis le mot `SRC=...` trouvé par une boucle sur les
champs :

```
{program}```
""",
    "drops-by-name.awk: drops per machine, two files": "drops-by-name.awk : paquets jetés par machine, deux fichiers",
    "over.awk: the full file systems of several servers": "over.awk : les systèmes de fichiers pleins de plusieurs serveurs",
    """
Command: `awk -v limit=N -f /home/admin/awk/over.awk FILE...`. Each `FILE` is the output of `df -P` on one
server, named after it, such as `/srv/inventory/df/web1.txt` for `web1`: a header line, then one file
system per line (the fifth field is the use, such as `93%`, the sixth the mount point).

Print, file after file, the file systems used at `N` % **or more**: the name of the server (the name of
the file without its directory and without `.txt`), the mount point and the use, separated by a space:

```
web1 /var 93%
```

The evaluation gives the files with a directory (`df/web1.txt`), and runs the program with two limits.
The files have uses of exactly the limit, of 100 %, and of one digit (compare numbers, not strings).
`awk-check` runs it with `-v limit=80` on `/srv/inventory/df/*.txt`.
""": """
Commande : `awk -v limit=N -f /home/admin/awk/over.awk FICHIER...`. Chaque `FICHIER` est la sortie de `df -P`
sur un serveur, et porte son nom, comme `/srv/inventory/df/web1.txt` pour `web1` : une ligne d'en-tête,
puis un système de fichiers par ligne (le cinquième champ est le taux d'occupation, comme `93%`, le sixième
le point de montage).

Affichez, fichier après fichier, les systèmes de fichiers occupés à `N` % **ou plus** : le nom du serveur
(le nom du fichier sans son répertoire et sans `.txt`), le point de montage et le taux d'occupation, séparés
par une espace :

```
web1 /var 93%
```

L'évaluation donne les fichiers avec un répertoire (`df/web1.txt`), et lance le programme avec deux seuils.
Les fichiers ont des taux d'occupation égaux exactement au seuil, de 100 % et d'un seul chiffre (comparez
des nombres, pas des chaînes). `awk-check` le lance avec `-v limit=80` sur `/srv/inventory/df/*.txt`.
""",
    """
**Hint 1.** `FNR == 1`, `FILENAME` and the way to remove its directory are in section @@ref:files@@;
`-v limit=…` and the use read as a number are in the last example of section @@ref:params@@.
""": """
**Indice 1.** `FNR == 1`, `FILENAME` et la façon d'en retirer le répertoire sont dans la section
@@ref:files@@ ; `-v limit=…` et l'utilisation lue comme un nombre sont dans le dernier exemple de la
section @@ref:params@@.
""",
    """
**Hint 2.**

- `9%` in your output, or `100%` missing: the use is compared as text, because of its `%`. Make a number
  of it before you compare.
- A line that ends with `Mounted Capacity` is a header: `NR > 1` skips the one of the first file only,
  and each file has its own line 1.
- A use of exactly `N` % counts.
- Copy `FILENAME` into a variable, then two `sub()`: one for what comes before the last `/`, one for
  `.txt` at the end (the dot is written `\\.`).
""": """
**Indice 2.**

- `9%` dans votre sortie, ou `100%` absent : l'utilisation est comparée comme du texte, à cause de son
  `%`. Faites-en un nombre avant de comparer.
- Une ligne qui se termine par `Mounted Capacity` est un en-tête : `NR > 1` ne saute que celui du
  premier fichier, et chaque fichier a sa propre ligne 1.
- Une utilisation d'exactement `N` % compte.
- Copiez `FILENAME` dans une variable, puis deux `sub()` : un pour ce qui précède le dernier `/`, un
  pour `.txt` à la fin (le point s'écrit `\\.`).
""",
    """
**Hint 3.** On `admin`, in `/home/admin/awk/over.awk`:

```
{program}```

then `awk-check over`.
""": """
**Indice 3.** Sur `admin`, dans `/home/admin/awk/over.awk` :

```
{program}```

puis `awk-check over`.
""",
    """
**Solution.** `FNR == 1` skips each header and notes its server; `$5 + 0` is the use as a number (`93%`
alone is a string, and `"9%" >= 80` compares text):

```
{program}```
""": """
**Solution.** `FNR == 1` saute chaque en-tête et note son serveur ; `$5 + 0` est le taux d'occupation comme
nombre (`93%` seul est une chaîne, et `"9%" >= 80` compare du texte) :

```
{program}```
""",
    "over.awk: a parameter and several files": "over.awk : un paramètre et plusieurs fichiers",
    "ldif.awk: entries of a directory": "ldif.awk : les entrées d'un annuaire",
    """
Command: `awk -f /home/admin/awk/ldif.awk FILE`, `FILE` an LDIF export such as
`/var/backups/ldap/people.ldif`: one entry per block of lines `attribute: value`, the blocks separated by
one or more empty lines:

```
dn: uid=zoe,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: zoe
uidNumber: 2042
mail: zoe.roux@example.org
```

For each entry with the line `objectClass: posixAccount`, print its `uid` and its `mail`, separated by a
space, or `-` for an entry without `mail`: `zoe zoe.roux@example.org`. In the order of the file.

The attributes come in any order, `uidNumber` may come before `uid`, some entries have no `mail`, some
are not accounts (groups with `memberUid` lines, contacts without `posixAccount`), and some blocks start
with a comment line.
""": """
Commande : `awk -f /home/admin/awk/ldif.awk FICHIER`, où `FICHIER` est un export LDIF comme
`/var/backups/ldap/people.ldif` : une entrée par bloc de lignes `attribut: valeur`, les blocs étant séparés
par une ou plusieurs lignes vides :

```
dn: uid=zoe,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: zoe
uidNumber: 2042
mail: zoe.roux@example.org
```

Pour chaque entrée qui a la ligne `objectClass: posixAccount`, affichez son `uid` et son `mail`, séparés par
une espace, ou `-` pour une entrée sans `mail` : `zoe zoe.roux@example.org`. Dans l'ordre du fichier.

Les attributs viennent dans n'importe quel ordre, `uidNumber` peut précéder `uid`, certaines entrées n'ont
pas de `mail`, certaines ne sont pas des comptes (des groupes avec des lignes `memberUid`, des contacts sans
`posixAccount`), et certains blocs commencent par une ligne de commentaire.
""",
    """
**Hint 1.** The paragraph mode, where each line of the entry is a field, and the loop over these
fields are in section @@ref:records@@; `^` is in section @@ref:regex@@, `substr()` in section
@@ref:strings@@.
""": """
**Indice 1.** Le mode paragraphe, où chaque ligne de l'entrée est un champ, et la boucle sur ces champs
sont dans la section @@ref:records@@ ; `^` est dans la section @@ref:regex@@, `substr()` dans la section
@@ref:strings@@.
""",
    """
**Hint 2.**

- An entry shows the `mail` of the one before it: the variables keep their value from one record to the
  next. Give them their starting value (`-` for the mail) at the start of each record.
- `mber: 2001` in place of a login: `/^uid/` is also true for `uidNumber: 2001`. Write the regular
  expression up to the space after the colon.
- The attributes come in any order: print **after** the loop, once every line of the entry has been
  read.
- A contact has a `mail` but no `posixAccount`: note in a variable that the line was met, and test it at
  the end.
""": """
**Indice 2.**

- Une entrée affiche le `mail` de la précédente : les variables gardent leur valeur d'un enregistrement
  au suivant. Donnez-leur leur valeur de départ (`-` pour l'adresse) au début de chaque enregistrement.
- `mber: 2001` à la place d'un nom : `/^uid/` est vraie aussi pour `uidNumber: 2001`. Écrivez
  l'expression régulière jusqu'à l'espace qui suit le deux-points.
- Les attributs viennent dans n'importe quel ordre : affichez **après** la boucle, une fois toutes les
  lignes de l'entrée lues.
- Un contact a un `mail` mais pas de `posixAccount` : notez dans une variable que la ligne a été vue, et
  testez-la à la fin.
""",
    """
**Hint 3.** On `admin`, in `/home/admin/awk/ldif.awk`:

```
{program}```

then `awk-check ldif`.
""": """
**Indice 3.** Sur `admin`, dans `/home/admin/awk/ldif.awk` :

```
{program}```

puis `awk-check ldif`.
""",
    """
**Solution.** The paragraph mode makes each entry one record, and `FS = "\\n"` one field per line; the
regexes are anchored with the space after the colon (`/^uid/` would take `uidNumber`):

```
{program}```
""": """
**Solution.** Le mode paragraphe fait de chaque entrée un enregistrement, et `FS = "\\n"` un champ par ligne ;
les expressions régulières sont ancrées avec l'espace après le deux-points (`/^uid/` prendrait aussi
`uidNumber`) :

```
{program}```
""",
    "ldif.awk: records of several lines": "ldif.awk : des enregistrements de plusieurs lignes",
    "Part 3 - A complete awk script": "Partie 3 - Un script awk complet",
    "ssh-report: a script for the bastion": "ssh-report : un script pour le bastion",
    """
Section @@ref:scripts@@. On `bastion`, the SSH server writes `/var/log/auth.log`. Write the awk script
`/usr/local/bin/ssh-report`, a **command**: `ssh-report FILE` (shebang, execute bit).

A **failed login** is a line holding `Failed password for USER from ADDRESS port N ssh2`, or `Failed password
for invalid user USER from ADDRESS port N ssh2` for an account that does not exist:

```
2025-03-14T06:15:02.418230+00:00 bastion sshd-session[4242]: Failed password for invalid user test from 203.0.113.9 port 51234 ssh2
```

An **accepted login** is a line holding `Accepted password for` or `Accepted publickey for` (the key may
follow `ssh2`). The other lines (`Invalid user`, `pam_unix`, `Connection closed`, cron, sudo...) do not
count. Print exactly:

```
failed logins by address
203.0.113.9 42
198.51.100.7 5
accepted logins 3
invalid users 2
```

- the failed logins of each address, the most first (no two addresses have the same number);
- the number of accepted logins (`0` when there is none);
- the number of **different** user names of the failed logins of invalid users.

The script ends with the exit status **1** when an address has {limit} failed logins **or more**, else
**0**. The evaluation runs it in a terminal, on two logs with `awk -f /usr/local/bin/ssh-report LOG` (the
report: 6 points; its exit status: 2 points, counted for a log whose report is right), then once as
`ssh-report LOG` (2 points). One of the two logs has no accepted login and no address at the limit.
`awk-check` runs it by its name, in a terminal too, on `/var/log/auth.log` (`ssh-report`) and on the older
log `/var/log/auth.log.1` (`ssh-report-rotated`: no accepted login, no address at the limit).
""": """
Section @@ref:scripts@@. Sur `bastion`, le serveur SSH écrit `/var/log/auth.log`. Écrivez le script awk
`/usr/local/bin/ssh-report`, une **commande** : `ssh-report FICHIER` (shebang, droit d'exécution).

Une **connexion échouée** est une ligne qui contient `Failed password for UTILISATEUR from ADRESSE port N ssh2`,
ou `Failed password for invalid user UTILISATEUR from ADRESSE port N ssh2` pour un compte qui n'existe pas :

```
2025-03-14T06:15:02.418230+00:00 bastion sshd-session[4242]: Failed password for invalid user test from 203.0.113.9 port 51234 ssh2
```

Une **connexion acceptée** est une ligne qui contient `Accepted password for` ou `Accepted publickey for`
(la clé peut suivre `ssh2`). Les autres lignes (`Invalid user`, `pam_unix`, `Connection closed`, cron,
sudo...) ne comptent pas. Affichez exactement :

```
failed logins by address
203.0.113.9 42
198.51.100.7 5
accepted logins 3
invalid users 2
```

- le nombre de connexions échouées de chaque adresse, par ordre décroissant (deux adresses n'ont jamais le
  même nombre) ;
- le nombre de connexions acceptées (`0` s'il n'y en a aucune) ;
- le nombre de noms d'utilisateur **différents** des connexions échouées d'utilisateurs invalides.

Le script se termine avec le code de retour **1** quand une adresse a {limit} connexions échouées **ou
plus**, sinon **0**. L'évaluation le lance dans un terminal, sur deux journaux par
`awk -f /usr/local/bin/ssh-report JOURNAL` (le rapport : 6 points ; son code de retour : 2 points, comptés
pour un journal dont le rapport est juste), puis une fois par `ssh-report JOURNAL` (2 points). L'un des deux
journaux n'a aucune connexion acceptée et aucune adresse à la limite. `awk-check` le lance par son nom, dans un
terminal aussi, sur `/var/log/auth.log` (`ssh-report`) et sur l'ancien journal `/var/log/auth.log.1`
(`ssh-report-rotated` : aucune connexion acceptée, aucune adresse à la limite).
""",
    """
**Hint 1.** The shebang, the execute bit, `exit` in `END` and `close()` are in section
@@ref:scripts@@; `$NF`, the counts per value and the sorted output are in the table of section
@@ref:reminder@@.
""": """
**Indice 1.** Le shebang, le droit d'exécution, `exit` dans `END` et `close()` sont dans la section
@@ref:scripts@@ ; `$NF`, les comptes par valeur et la sortie triée sont dans le tableau de la section
@@ref:reminder@@.
""",
    """
**Hint 2.**

- `grep 'Failed password' {log} | head -n 3`: the start of the line differs between the two forms of a
  failure, its end does not. Count the fields from the last one, `$NF`.
- `accepted logins` with nothing after it (`ssh-report-rotated`): a variable never set is empty; add 0
  to it.
- `accepted logins` comes before the addresses, in your terminal and in `awk-check` (into a file, the same
  program looks right): the sorted lines come out when `sort` ends. End it with `close()`, with exactly the
  same string as after the `|`.
- `exit status …` in `awk-check` is looked at before the report. `0 (expected 1)`: the `exit` of `END`
  is missing or wrong. `127` with `Permission denied`: the execute bit is missing. `2` with
  `Syntax error`: line 1 is not the shebang, and the shell reads the program.
""": """
**Indice 2.**

- `grep 'Failed password' {log} | head -n 3` : le début de la ligne diffère entre les deux formes d'un
  échec, pas sa fin. Comptez les champs à partir du dernier, `$NF`.
- `accepted logins` sans rien derrière (`ssh-report-rotated`) : une variable jamais affectée est vide ;
  ajoutez-lui 0.
- `accepted logins` vient avant les adresses, dans votre terminal et dans `awk-check` (dans un fichier, le
  même programme semble juste) : les lignes triées sortent quand `sort` se termine. Terminez-le avec
  `close()`, avec exactement la même chaîne qu'après le `|`.
- `exit status …` dans `awk-check` est regardé avant le rapport. `0 (expected 1)` : l'`exit` de `END`
  manque ou est faux. `127` avec `Permission denied` : il manque le droit d'exécution. `2` avec
  `Syntax error` : la ligne 1 n'est pas le shebang, et c'est le shell qui lit le programme.
""",
    """
**Hint 3.** On `bastion`, in a root shell (`sudo -i`), in `{report}`:

```
{program}```

then:

```
chmod +x {report}
ssh-report {log}; echo $?
awk-check ssh-report ssh-report-rotated
```
""": """
**Indice 3.** Sur `bastion`, dans un shell root (`sudo -i`), dans `{report}` :

```
{program}```

puis :

```
chmod +x {report}
ssh-report {log}; echo $?
awk-check ssh-report ssh-report-rotated
```
""",
    """
**Solution.** The address is the fourth field from the end in both forms of failure, the invalid name the
sixth; the sorted lines go through `sort` and `close()` puts them before the last two lines. In a
root shell, then `chmod +x /usr/local/bin/ssh-report`:

```
{program}```
""": """
**Solution.** L'adresse est le quatrième champ en partant de la fin dans les deux formes d'échec, le nom
invalide le sixième ; les lignes triées passent par `sort`, et `close()` les place avant les deux dernières
lignes. Dans un shell root, puis `chmod +x /usr/local/bin/ssh-report` :

```
{program}```
""",
    "ssh-report: the report of two logs": "ssh-report : le rapport de deux journaux",
    "ssh-report: the exit status of two logs": "ssh-report : le code de retour sur deux journaux",
    "ssh-report: run as a command (shebang, execute bit)": "ssh-report : lancé comme une commande (shebang, droit d'exécution)",
    "Bonus - gawk extensions": "Bonus - Extensions de gawk",
    "Bonus: two programs for gawk": "Bonus : deux programmes pour gawk",
    """
Section @@ref:gawk@@. Two programs that need gawk, run as `awk -f /home/admin/awk/NAME.awk FILE`.

1. On `admin`, `assets.awk`: `FILE` is a CSV such as `/srv/inventory/assets.csv`, a header line
   `tag,vendor,model,location,purchased`, then one asset per line; a field that holds a comma is between
   double quotes (`"Room 3, rack 2"`), and a field may be empty. Print the tag and the location of each
   asset, separated by a space, the location without its quotes: `A-1042 Room 3, rack 2`.
2. On `bastion`, `sessions.awk`: `FILE` is a log of VPN sessions such as `/var/log/vpn/sessions.log`, lines
   `DATE TIME connect USER ADDRESS` and `DATE TIME disconnect USER`. Print, for each user, the total time of
   their sessions as `user H:MM:SS` (hours without zero in front), sorted by user name: `zoe 3:07:45`. A
   session goes from a `connect` to the next `disconnect` of the same user, maybe the next day; a session
   still open at the end of the file does not count, nor a `disconnect` without its `connect` in the file;
   a user without a closed session is not printed.
""": """
Section @@ref:gawk@@. Deux programmes qui ont besoin de gawk, lancés par `awk -f /home/admin/awk/NOM.awk FICHIER`.

1. Sur `admin`, `assets.awk` : `FICHIER` est un CSV comme `/srv/inventory/assets.csv`, avec une ligne
   d'en-tête `tag,vendor,model,location,purchased`, puis un équipement par ligne ; un champ qui contient une
   virgule est entre guillemets doubles (`"Room 3, rack 2"`), et un champ peut être vide. Affichez
   l'étiquette (`tag`) et l'emplacement (`location`) de chaque équipement, séparés par une espace,
   l'emplacement sans ses guillemets : `A-1042 Room 3, rack 2`.
2. Sur `bastion`, `sessions.awk` : `FICHIER` est un journal de sessions VPN comme
   `/var/log/vpn/sessions.log`, avec des lignes `DATE HEURE connect UTILISATEUR ADRESSE` et
   `DATE HEURE disconnect UTILISATEUR`. Affichez, pour chaque utilisateur, la durée totale de ses sessions
   sous la forme `utilisateur H:MM:SS` (les heures sans zéro devant), les utilisateurs triés par nom :
   `zoe 3:07:45`. Une session va d'un `connect` au `disconnect` suivant du même utilisateur, éventuellement
   le lendemain ; une session encore ouverte à la fin du fichier ne compte pas, pas plus qu'un `disconnect`
   sans son `connect` dans le fichier ; un utilisateur sans session fermée n'est pas affiché.
""",
    """
**Hint 1.** `FPAT`, `mktime()`, `gensub()` and `PROCINFO["sorted_in"]` are in section @@ref:gawk@@, a
function of your own in section @@ref:scripts@@.
""": """
**Indice 1.** `FPAT`, `mktime()`, `gensub()` et `PROCINFO["sorted_in"]` sont dans la section
@@ref:gawk@@, une fonction à vous dans la section @@ref:scripts@@.
""",
    """
**Hint 2.**

- `assets.awk`: a location that is a model or a date means that the columns moved: `FS = ","` also cuts
  inside the quotes, and a `FPAT` written with `[^,]+` skips the empty fields. `FPAT` keeps the quotes:
  remove them at both ends of the field.
- `sessions.awk`: `mktime()` wants six numbers separated by spaces; it returns -1 for any other text.
  Replace the `-` and the `:` first.
- A user with hundreds of thousands of hours: a `disconnect` without its `connect` was counted from
  1970. Test that the user is in the array of the open sessions, and take them out of it after the
  count.
- Hours, minutes and seconds come from the total by divisions and remainders; `%02d` for the last two.
""": """
**Indice 2.**

- `assets.awk` : un emplacement qui est un modèle ou une date veut dire que les colonnes se sont
  décalées : `FS = ","` coupe aussi à l'intérieur des guillemets, et un `FPAT` écrit avec `[^,]+` saute
  les champs vides. `FPAT` garde les guillemets : retirez-les aux deux bouts du champ.
- `sessions.awk` : `mktime()` veut six nombres séparés par des espaces ; elle renvoie -1 pour tout autre
  texte. Remplacez d'abord les `-` et les `:`.
- Un utilisateur avec des centaines de milliers d'heures : un `disconnect` sans son `connect` a été
  compté depuis 1970. Testez que l'utilisateur est dans le tableau des sessions ouvertes, et retirez-le
  après le compte.
- Les heures, les minutes et les secondes se tirent du total par des divisions et des restes ; `%02d`
  pour les deux dernières.
""",
    """
**Hint 3.** On `admin`, in `/home/admin/awk/assets.awk`, then `awk-check assets`:

```
{assets}```

On `bastion`, in `/home/admin/awk/sessions.awk`, then `awk-check sessions`:

```
{sessions}```
""": """
**Indice 3.** Sur `admin`, dans `/home/admin/awk/assets.awk`, puis `awk-check assets` :

```
{assets}```

Sur `bastion`, dans `/home/admin/awk/sessions.awk`, puis `awk-check sessions` :

```
{sessions}```
""",
    """
**Solution.** `FPAT` describes a field: text without comma, or text between quotes:

```
{assets}```

`mktime()` gives seconds of the dates (the log has no change of time), `PROCINFO["sorted_in"]` the order
of the names:

```
{sessions}```
""": """
**Solution.** `FPAT` décrit un champ : du texte sans virgule, ou du texte entre guillemets :

```
{assets}```

`mktime()` donne les secondes des dates (le journal ne traverse aucun changement d'heure),
`PROCINFO["sorted_in"]` l'ordre des noms :

```
{sessions}```
""",
    "assets.awk: a CSV with quoted fields": "assets.awk : un CSV aux champs entre guillemets",
    "sessions.awk: connected time per user": "sessions.awk : temps de connexion par utilisateur",
}}
