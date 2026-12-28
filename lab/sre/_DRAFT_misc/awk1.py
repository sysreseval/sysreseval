"""awk 1: fields, patterns, computing and arrays.

The first of two labs on awk (the second, ``awk2.py``: strings, several files, scripts, gawk). The students write
awk programs on three machines on the Debian 13 base image (gawk 5.2.1 is ``awk`` there), each machine holding
the data of one part where it would live on a real server:

- ``server`` (part 1, records, fields and patterns): ``/etc/passwd`` (accounts created at start around the
  limits of the UIDs of people), ``/etc/hosts`` (comments, blank lines, tabs, aliases, IPv6) and
  ``/var/log/jobs.log`` (a scheduler log): ``humans.awk``, ``logins.awk``, ``hosts.awk``, ``job.awk``;
- ``sensors`` (part 2, computing and printf): ``/var/lib/sensors/readings.csv`` (and ``freezer.csv``, a cold
  store, which awk-check gives ``stats.awk`` as ``stats-freezer``): ``stats.awk``, ``alerts.awk``,
  ``fahrenheit.awk``;
- ``web`` (part 3, associative arrays, and the bonus, sorting): ``/var/log/nginx/access.log``:
  ``per-client.awk``, ``bytes-per-status.awk``, ``top-page.awk``, ``daily-visitors.awk``; bonus
  ``top-clients.awk``, ``hourly.awk``.

The programs go in ``/home/admin/awk`` of their machine. ``awk-check`` (``/usr/local/bin``, written by ``initial``)
runs them on the data of the machine and compares their output with the expected one, written in
``/home/admin/awk/expected`` (for ``server``, computed from its real ``/etc/passwd``, read back by the multi-pass
``initial``). The samples hold the cases the questions name, so that awk-check shows the classic mistakes (a
reading of exactly HOT, a DRY humidity, a humidity of one digit, every temperature above zero in
``readings.csv`` and below zero in ``freezer.csv``, counts of three and two digits among the most active clients,
the shells ``/sbin/nologin`` and ``/bin/false``, UIDs 999 and 1000).

Grading: the data of the machines are never graded. At each evaluation one test per machine writes **hidden
inputs** of the same formats (two per kind of data, drawn from ``Data.seed``, with the edge cases each question
names, by construction) into a temporary directory (``lib/program_check.py``), runs every program on both with
``awk -f`` and a timeout, and compares the output with a Python reference of the lab. A program gets its points when both
outputs are right, half when one is. Values drawn per instance: the job of part 1, the two thresholds of part
2, the number of clients of the bonus.

Points: part 1 = 8, part 2 = 8, part 3 = 10, bonus 4 (26 + 4). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference programs, shown to the instructor at the end of each question.
"""

import random
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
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

title = tr("awk 1: fields, patterns, computing and arrays", fr="awk 1 : champs, motifs, calculs et tableaux")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("server", "sensors", "web")
AWK_DIR = "/home/admin/awk"
OLD_AWK_DIR = "/root/awk"  # where the students of the projects started before 2026-12-28 write, as root
EXPECTED_DIR = f"{AWK_DIR}/expected"
OWNER = "admin:admin"
CHECK = "/usr/local/bin/awk-check"
PASSWD = "/etc/passwd"
HOSTS = "/etc/hosts"
JOBS_LOG = "/var/log/jobs.log"
READINGS = "/var/lib/sensors/readings.csv"
FREEZER = "/var/lib/sensors/freezer.csv"
ACCESS_LOG = "/var/log/nginx/access.log"
CHECK_TIMEOUT = 120  # one test per machine: every program twice, 5 s at most each

NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "wendy", "yann")
SURNAMES = ("Martin", "Bernard", "Petit", "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Lefebvre", "Michel",
            "Garcia", "Roux", "Fournier", "Girard")
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble",
         "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit", "thistle", "tundra",
         "walnut", "willow", "yarrow", "zephyr")
JOB_KINDS = ("sync", "backup", "export", "index")
OTHER_JOBS = ("rotate-logs", "purge-cache", "update-geoip", "report-daily", "scan-uploads", "vacuum-db")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")
UID_MIN, UID_MAX = 1000, 60000


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


# ---------------------------------------------------------------------------
# part 1: passwd, hosts, the jobs log
# ---------------------------------------------------------------------------

# (login, uid, gid, gecos, home, shell) of a Debian 13 system
SYSTEM_ACCOUNTS = (
    ("daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"),
    ("bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"),
    ("sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"),
    ("sync", 4, 65534, "sync", "/bin", "/bin/sync"),
    ("games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin"),
    ("man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"),
    ("mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"),
    ("uucp", 10, 10, "uucp", "/var/spool/uucp", "/sbin/nologin"),
    ("www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"),
    ("backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin"),
    ("_apt", 42, 65534, "", "/nonexistent", "/usr/sbin/nologin"),
    ("messagebus", 100, 101, "", "/nonexistent", "/usr/sbin/nologin"),
    ("sshd", 101, 65534, "", "/run/sshd", "/usr/sbin/nologin"),
    ("ftp", 102, 104, "ftp daemon,,,", "/srv/ftp", "/bin/false"),
    ("systemd-network", 998, 998, "systemd Network Management", "/", "/usr/sbin/nologin"),
)
PEOPLE_SHELLS = ("/bin/bash", "/bin/bash", "/bin/sh", "/usr/bin/zsh", "/usr/sbin/nologin")


def _passwd_line(login, uid, gid, gecos, home, shell) -> str:
    return f"{login}:x:{uid}:{gid}:{gecos}:{home}:{shell}"


def _person(rnd, login, uid, shell=None):
    gecos = f"{login.title()} {rnd.choice(SURNAMES)},,," if rnd.random() < 0.7 else ""
    home = f"/home/{login}" if rnd.random() < 0.85 else f"/srv/{login}"
    return (login, uid, uid, gecos, home, rnd.choice(PEOPLE_SHELLS) if shell is None else shell)


def hidden_passwd(d, i: int) -> str:
    """A passwd file of the evaluation: the limits of the UIDs of people (999, 1000, 60000 or 59999, 60001,
    65534), the three refused shells, an empty shell, comments with spaces."""
    rnd = _rnd(d, f"hidden:passwd:{i}")
    accounts = [("root", 0, 0, "root", "/root", "/bin/bash")]
    always = [a for a in SYSTEM_ACCOUNTS if a[0] in ("sync", "uucp", "ftp")]  # /bin/sync, /sbin/nologin, /bin/false
    others = [a for a in SYSTEM_ACCOUNTS if a not in always]
    accounts += sorted(always + rnd.sample(others, 7), key=lambda a: a[1])
    accounts.append(("_chrony", 999, 999, "Chrony daemon,,,", "/var/lib/chrony", "/usr/sbin/nologin"))
    logins = rnd.sample(NAMES, 6)
    people = [_person(rnd, logins[0], 1000, "/bin/bash")]
    people += [_person(rnd, login, uid) for login, uid in zip(logins[1:4], rnd.sample(range(1001, 5000), 3))]
    people.append(_person(rnd, logins[4], 60000 if i == 1 else 59999, "/bin/sh"))
    people.append(_person(rnd, logins[5], rnd.randint(1001, 5000), ""))          # an empty shell
    people.append(("mirror", 60001, 60001, "Mirror of the archive", "/srv/mirror", "/bin/sh"))
    rnd.shuffle(people)
    accounts += people
    if i == 2:  # a system account with an empty shell: logins prints it, humans does not
        accounts.insert(3, ("lpadmin", 120, 120, "", "/var/spool/lp", ""))
    accounts.append(("nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"))
    return "".join(_passwd_line(*a) + "\n" for a in accounts)


def ref_humans(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[2].isdigit() and UID_MIN <= int(f[2]) <= UID_MAX:
            out.append(f"{f[0]} {f[5]}\n")
    return "".join(out)


def ref_logins(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[6] not in NOLOGIN:
            out.append(f"{f[0]} {f[6] or '/bin/sh'}\n")
    return "".join(out)


ROLES = ("www", "mail", "db", "ntp", "backup", "monitor", "ldap", "proxy", "git", "dns")
SEPARATORS = (" ", "  ", "\t", "\t\t", "    ", " \t")


def _hosts_entries(rnd, count: int, ipv6: bool, indent: bool) -> List[str]:
    lines = []
    blocks = rnd.sample(("servers", "printers", "storage", "network", "lab"), 3)
    used_addresses = set()
    words = rnd.sample(WORDS, count)
    for n, word in enumerate(words):
        if n % 4 == 0:  # a block: a line of blanks (or an empty one), an indented comment first
            block = blocks[(n // 4) % len(blocks)]
            lines.append(" \t " if n == 0 else rnd.choice(("", "   ", "\t")))
            lines.append(("   # " if n == 0 else rnd.choice(("# ", "#", "   # ", "\t# ")))
                         + f"{block} of the {rnd.choice(WORDS)} site")
        while True:
            if ipv6 and rnd.random() < 0.25:
                address = f"2001:db8:{rnd.randint(1, 0xffff):x}::{rnd.randint(1, 0xfff):x}"
            else:
                address = f"{rnd.choice(('192.0.2', '198.51.100', '203.0.113'))}.{rnd.randint(1, 254)}"
            if address not in used_addresses:
                used_addresses.add(address)
                break
        short = f"{word}{rnd.randint(1, 9)}"
        names = [f"{short}.example.net"]
        aliases = [short] + rnd.sample(ROLES, 3)
        names += aliases[:0 if n == 0 else rnd.choice((0, 1, 1, 2, 3))]  # the first one without alias
        sep = [rnd.choice(SEPARATORS) for _ in names]
        lead = rnd.choice(("  ", "\t")) if indent and n == count // 2 else ""
        lines.append(lead + address + "".join(s + name for s, name in zip(sep, names)))
    return lines


def hosts_text(rnd, count: int, own=(), ipv6=True, indent=False) -> str:
    """An /etc/hosts: localhost, *own* (address, name) entries, the IPv6 block, then *count* entries of an
    inventory in commented blocks, separated by spaces or tabs, some without alias."""
    lines = ["127.0.0.1\tlocalhost"]
    lines += [f"{address}\t{name}" for address, name in own]
    lines += ["", "# The following lines are desirable for IPv6 capable hosts",
              "::1     localhost ip6-localhost ip6-loopback", "ff02::1 ip6-allnodes", "ff02::2 ip6-allrouters"]
    lines += _hosts_entries(rnd, count, ipv6, indent)
    lines.append("")
    return "\n".join(lines) + "\n"


def hidden_hosts(d, i: int) -> str:
    rnd = _rnd(d, f"hidden:hosts:{i}")
    return hosts_text(rnd, 9 if i == 1 else 11, ipv6=True, indent=(i == 2))


def ref_hosts(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        f = line.split()
        if f and not f[0].startswith("#"):
            out.append(f"{f[1]} {f[0]} {len(f) - 2}\n")
    return "".join(out)


JOB_MESSAGES = ("copied {n} files", "{n} files unchanged", "sent {n} MB to {w}.example.net", "{n} warnings",
                "checked {n} records", "removed {n} old entries", "lock taken on /var/lock/{w}")


def _job_run(rnd, name: str, start: datetime, minutes: int) -> List[tuple]:
    events = [(start, f"job {name} started")]
    t = start
    for _ in range(rnd.randint(2, 4)):
        t += timedelta(seconds=rnd.randint(40, max(41, minutes * 60 // 5)))
        message = rnd.choice(JOB_MESSAGES).replace("{n}", str(rnd.randint(2, 9000))).replace("{w}", rnd.choice(WORDS))
        events.append((t, f"job {name}: {message}"))
    end = max(t + timedelta(seconds=rnd.randint(20, 90)), start + timedelta(minutes=minutes))
    events.append((end, f"job {name} finished status={rnd.choice((0, 0, 0, 1))}"))
    return events


def jobs_text(rnd, job: str, nights: List[datetime]) -> str:
    """The log of the nightly jobs: *job* runs once a night; another job finishes while it runs, and the job
    ``<job>-check`` runs before it."""
    events = []
    for night in nights:
        start = night + timedelta(hours=1, minutes=rnd.randint(0, 50), seconds=rnd.randint(0, 59))
        events += _job_run(rnd, job, start, rnd.randint(12, 25))
        overlapping, later, earlier = rnd.sample(OTHER_JOBS, 3)
        events += _job_run(rnd, overlapping, start - timedelta(minutes=rnd.randint(2, 4)), rnd.randint(6, 10))
        events += _job_run(rnd, later, start + timedelta(minutes=rnd.randint(40, 60)), rnd.randint(3, 9))
        events += _job_run(rnd, earlier, start - timedelta(minutes=rnd.randint(50, 58)), rnd.randint(3, 9))
        events += _job_run(rnd, f"{job}-check", start - timedelta(minutes=rnd.randint(30, 40)), rnd.randint(2, 4))
    events.sort(key=lambda e: e[0])
    return "".join(f"{t:%Y-%m-%d %H:%M:%S} {text}\n" for t, text in events)


def _nights(rnd, count: int) -> List[datetime]:
    first = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330))
    return [first + timedelta(days=k) for k in range(count)]


def hidden_jobs(d, i: int) -> str:
    rnd = _rnd(d, f"hidden:jobs:{i}")
    return jobs_text(rnd, d.job, _nights(rnd, i))


def ref_job(text: str, d) -> str:
    out, inside = [], False
    for line in text.splitlines():
        f = line.split()
        mine = len(f) >= 5 and f[2] == "job" and f[3] == d.job
        if not inside and mine and f[4] == "started":
            inside = True
        if inside:
            out.append(line + "\n")
            if mine and f[4] == "finished":
                inside = False
    return "".join(out)


# ---------------------------------------------------------------------------
# part 2: the readings of the sensors
# ---------------------------------------------------------------------------

READINGS_HEADER = "time,sensor,celsius,humidity"
SENSORS = {  # name: (lowest, highest) temperature in tenths of a degree
    "rack-a1": (190, 360), "rack-b4": (200, 370), "ups-room": (180, 300), "cold-room": (20, 90),
    "roof": (-120, 160),
}


def _celsius(tenths: int) -> str:
    return f"{tenths / 10:.1f}"


def readings_text(rows) -> str:
    return READINGS_HEADER + "\n" + "".join(f"{t:%Y-%m-%dT%H:%M:%S},{s},{c},{h}\n" for t, s, c, h in rows)


def sample_readings(d) -> str:
    """The readings of the sensors (awk-check): a spring day, every temperature above zero, with the cases of the
    questions: a temperature of exactly HOT, 9.5 and 4.0, a humidity of exactly DRY and one of a single digit
    (both with a temperature below HOT)."""
    rnd = _rnd(d, "sample:readings")
    start = _nights(rnd, 1)[0] + timedelta(hours=6)
    rows = []
    for k in range(48):
        t = start + timedelta(minutes=15 * k)
        for sensor, (low, high) in SENSORS.items():
            rows.append([t, sensor, _celsius(rnd.randint(max(low, 5), high)), rnd.randint(12, 85)])
    cases = [("rack-a1", f"{d.hot}.0", 50), ("cold-room", "9.5", 60), ("cold-room", "4.0", 55),
             ("ups-room", _celsius(rnd.randint(180, 260)), d.dry), ("roof", _celsius(rnd.randint(5, 160)),
                                                                    rnd.randint(3, 9))]
    names = list(SENSORS)
    for slot, (sensor, celsius, humidity) in zip(rnd.sample(range(48), len(cases)), cases):
        rows[slot * len(names) + names.index(sensor)][2:] = [celsius, humidity]
    return readings_text(rows)


def sample_freezer(d) -> str:
    """The readings of a cold store (awk-check stats-freezer): every temperature below zero."""
    rnd = _rnd(d, "sample:freezer")
    start = _nights(rnd, 1)[0] + timedelta(hours=6)
    return readings_text([(start + timedelta(minutes=30 * k), "freezer", _celsius(-rnd.randint(150, 250)),
                           rnd.randint(30, 60)) for k in range(24)])


def hidden_readings(d, i: int) -> str:
    """Reading 1: every temperature above zero (a minimum started at 0 gets it wrong), every sensor, a temperature
    of exactly HOT, a humidity of exactly DRY and one of a single digit, 9.5 and 4.0 (a string comparison with HOT
    or DRY gets them wrong), values above HOT and below DRY.  Reading 2: a cold store and the roof in winter, every
    temperature below zero (a maximum started at 0 gets it wrong), some humidities below DRY, one of them of a
    single digit, and one of exactly DRY."""
    rnd = _rnd(d, f"hidden:readings:{i}")
    start = _nights(rnd, 1)[0] + timedelta(hours=rnd.randint(0, 12))
    rows = []
    if i == 1:
        values = [(_celsius(rnd.randint(max(low, 5), high)), rnd.randint(d.dry + 1, 85))
                  for low, high in rnd.choices(list(SENSORS.values()), k=14)]
        values += [(f"{d.hot}.0", 50), ("9.5", 60), ("4.0", 55), (_celsius(10 * d.hot + rnd.randint(1, 30)), 40),
                   (_celsius(rnd.randint(150, 250)), d.dry), (_celsius(rnd.randint(150, 250)), d.dry - 3),
                   (_celsius(rnd.randint(150, 250)), rnd.randint(3, 9))]
        rnd.shuffle(values)
        sensors = list(SENSORS)
        for k, (c, h) in enumerate(values):
            rows.append((start + timedelta(minutes=5 * k), rnd.choice(sensors), c, h))
    else:
        for k in range(16):
            if k % 4:
                humidity = rnd.randint(d.dry + 1, 90)
            else:
                humidity = rnd.randint(3, 9) if k == 0 else rnd.randint(5, d.dry - 1)
            rows.append((start + timedelta(minutes=10 * k), rnd.choice(("freezer", "roof")),
                         _celsius(-rnd.randint(5, 250)), humidity))
        rows.append((start + timedelta(minutes=170), "roof", _celsius(-rnd.randint(5, 60)), d.dry))
    return readings_text(rows)


def _readings(text: str):
    for line in text.splitlines()[1:]:
        t, s, c, h = line.split(",")
        yield t, s, c, h


def ref_stats(text: str, d=None) -> str:
    values = [float(c) for _, _, c, _ in _readings(text)]
    total = 0.0
    for v in values:
        total += v
    return (f"readings {len(values)}\nmin {min(values):.1f}\nmax {max(values):.1f}\n"
            f"average {total / len(values):.1f}\n")


def ref_alerts(text: str, d) -> str:
    return "".join(f"{t} {s:<10} {float(c):6.1f} {int(h):3d}%\n" for t, s, c, h in _readings(text)
                   if float(c) > d.hot or int(h) < d.dry)


def ref_fahrenheit(text: str, d=None) -> str:
    lines = text.splitlines()
    out = [lines[0] + ",fahrenheit\n"]
    for line in lines[1:]:
        c = float(line.split(",")[2])
        out.append(f"{line},{c * 9 / 5 + 32:.1f}\n")
    return "".join(out)


# ---------------------------------------------------------------------------
# part 3 and bonus: the access log of the web server
# ---------------------------------------------------------------------------

STATIC = ("/css/site.css", "/js/app.js", "/img/logo.png", "/img/banner.jpg", "/favicon.ico")
PAGES = ("/", "/index.html", "/about.html", "/contact.html", "/news.html", "/login", "/robots.txt",
         "/api/items", "/search?q=kestrel", "/wp-login.php")
AGENTS = ("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36",
          "curl/8.14.1", "Wget/1.25.0", "Googlebot/2.1 (+http://www.google.com/bot.html)")


def _client_addresses(rnd, count: int) -> List[str]:
    out = set()
    while len(out) < count:
        out.add(f"{rnd.choice(('192.0.2', '198.51.100', '203.0.113'))}.{rnd.randint(2, 254)}")
    return sorted(out)


def _response(rnd, path: str):
    if path == "/wp-login.php":
        return 404, str(rnd.randint(150, 200))
    if path in STATIC:
        return (304, "-") if rnd.random() < 0.3 else (200, str(rnd.randint(800, 90000)))
    if path == "/login":
        return rnd.choice(((200, str(rnd.randint(1500, 2500))), (302, "0")))
    if path == "/api/items":
        return (500, str(rnd.randint(200, 400))) if rnd.random() < 0.15 else (200, str(rnd.randint(300, 6000)))
    return (404, str(rnd.randint(150, 200))) if rnd.random() < 0.05 else (200, str(rnd.randint(2000, 30000)))


def top_counts(rnd, top_n: int, low: int) -> List[int]:
    """The requests of the top_n + 1 most active clients, decreasing and all different (no tie for the bonus):
    the first has one digit more than the others (*low*, a power of 10, to 1.4 times it; the others from 3 tenths
    of it to *low* - 1), so that a sort of the text (sort -r) puts it after them."""
    return [rnd.randint(low, low * 14 // 10)] + sorted(rnd.sample(range(max(3, low * 3 // 10), low), top_n),
                                                       reverse=True)


def access_text(rnd, tops: List[int], others: int, days: int) -> str:
    """A combined access log: the clients of *tops* (decreasing) have these numbers of requests, *others* clients
    fewer, one path leads, at least one ``304 -`` per log, every day has requests, and the hours 03 and 04 have
    none."""
    addresses = _client_addresses(rnd, len(tops) + others)
    rnd.shuffle(addresses)
    counts = tops + [rnd.randint(1, tops[-1] - 1) for _ in range(others)]
    clients = [a for a, n in zip(addresses, counts) for _ in range(n)]
    total = len(clients)
    paths = list(STATIC + PAGES)
    top_path = rnd.choice(paths)
    lead = total // 4 + rnd.randint(1, 3)
    while True:
        rest = rnd.choices([p for p in paths if p != top_path], k=total - lead)
        if max(Counter(rest).values()) < lead:
            break
    requested = rest + [top_path] * lead
    rnd.shuffle(clients)
    rnd.shuffle(requested)
    first = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330))
    hours = [h for h in range(24) if h not in (3, 4)]
    stamps = []
    for k in range(total):
        day = k % days if k < days else rnd.randrange(days)
        stamps.append(first + timedelta(days=day, hours=rnd.choice(hours), minutes=rnd.randint(0, 59),
                                        seconds=rnd.randint(0, 59)))
    responses = [_response(rnd, p) for p in requested]
    if not any(r == (304, "-") for r in responses):
        k = next(k for k, p in enumerate(requested) if p in STATIC) if any(p in STATIC for p in requested) else 0
        responses[k] = (304, "-")
    lines = []
    for t, ip, path, (status, size) in sorted(zip(stamps, clients, requested, responses)):
        method = "POST" if path == "/login" and status == 302 else "GET"
        user = rnd.choice(NAMES) if path == "/api/items" and rnd.random() < 0.3 else "-"
        referer = "-" if rnd.random() < 0.5 else f"https://www.example.org{rnd.choice(PAGES[:6])}"
        stamp = f"{t:%d}/{MONTHS[t.month - 1]}/{t:%Y}:{t:%H:%M:%S} +0000"
        lines.append(f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" '
                     f'"{rnd.choice(AGENTS)}"\n')
    return "".join(lines)


def sample_access(d) -> str:
    rnd = _rnd(d, "sample:access")
    return access_text(rnd, top_counts(rnd, d.top_n, 100), 25, 3)


def hidden_access(d, i: int) -> str:
    rnd = _rnd(d, f"hidden:access:{i}")
    return access_text(rnd, top_counts(rnd, d.top_n, 10), rnd.randint(3, 5), 2 if i == 1 else 3)


def _requests(text: str):
    for line in text.splitlines():
        yield line.split()


def ref_per_client(text: str, d=None) -> str:
    counts = Counter(f[0] for f in _requests(text))
    return "".join(f"{a} {n}\n" for a, n in counts.items())


def ref_bytes_per_status(text: str, d=None) -> str:
    totals: Dict[str, int] = {}
    for f in _requests(text):
        totals[f[8]] = totals.get(f[8], 0) + (0 if f[9] == "-" else int(f[9]))
    return "".join(f"{s} {n}\n" for s, n in totals.items())


def ref_top_page(text: str, d=None) -> str:
    path, n = Counter(f[6] for f in _requests(text)).most_common(1)[0]
    return f"{n} {path}\n"


def ref_daily_visitors(text: str, d=None) -> str:
    seen: Dict[str, set] = {}
    for f in _requests(text):
        seen.setdefault(f[3][1:12], set()).add(f[0])
    return "".join(f"{day} {len(a)}\n" for day, a in seen.items())


def ref_top_clients(text: str, d) -> str:
    counts = Counter(f[0] for f in _requests(text))
    ranked = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:d.top_n]
    return "".join(f"{n} {a}\n" for a, n in ranked)


def ref_hourly(text: str, d=None) -> str:
    counts = Counter(f[3][13:15] for f in _requests(text))
    return "".join(f"{h:02d} {counts.get(f'{h:02d}', 0)}\n" for h in range(24))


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
    sample: str                     # the data of the machine it is checked on by awk-check
    reference: Callable[..., str]
    ordered: bool = True
    work_dir: str = AWK_DIR

    @property
    def path(self) -> str:
        return f"{self.work_dir}/{self.name}.awk"

    @property
    def key(self) -> str:
        return self.name.replace("-", "_")


PROGRAMS = (
    Program("humans", "server", "part1", 2, "passwd", PASSWD, ref_humans),
    Program("logins", "server", "part1", 2, "passwd", PASSWD, ref_logins),
    Program("hosts", "server", "part1", 2, "hosts", HOSTS, ref_hosts),
    Program("job", "server", "part1", 2, "jobs", JOBS_LOG, ref_job),
    Program("stats", "sensors", "part2", 4, "readings", READINGS, ref_stats),
    Program("alerts", "sensors", "part2", 2, "readings", READINGS, ref_alerts),
    Program("fahrenheit", "sensors", "part2", 2, "readings", READINGS, ref_fahrenheit),
    Program("per-client", "web", "part3", 2, "access", ACCESS_LOG, ref_per_client, ordered=False),
    Program("bytes-per-status", "web", "part3", 2, "access", ACCESS_LOG, ref_bytes_per_status, ordered=False),
    Program("top-page", "web", "part3", 2, "access", ACCESS_LOG, ref_top_page),
    Program("daily-visitors", "web", "part3", 4, "access", ACCESS_LOG, ref_daily_visitors, ordered=False),
    Program("top-clients", "web", "bonus", 2, "access", ACCESS_LOG, ref_top_clients),
    Program("hourly", "web", "bonus", 2, "access", ACCESS_LOG, ref_hourly),
)
PROGRAM = {p.name: p for p in PROGRAMS}
# awk-check runs these programs on a second sample of their machine: (its name in awk-check, program, sample)
EXTRA_CHECKS = (("stats-freezer", "stats", FREEZER),)
HIDDEN = {"passwd": hidden_passwd, "hosts": hidden_hosts, "jobs": hidden_jobs, "readings": hidden_readings,
          "access": hidden_access}

# The reference programs (the solve states write them; each question shows its own to the instructor).
# @JOB@, @HOT@, @DRY@ and @N@ are replaced by the values of the instance.
SOLUTIONS = {
    "humans": """\
# humans.awk: the accounts of people (UID 1000 to 60000)
BEGIN { FS = ":" }
$3 >= 1000 && $3 <= 60000 { print $1, $6 }
""",
    "logins": """\
# logins.awk: the accounts that can open a session, and their shell
BEGIN { FS = ":" }
$7 == "/usr/sbin/nologin" || $7 == "/sbin/nologin" || $7 == "/bin/false" { next }
{
    shell = $7
    if (shell == "")
        shell = "/bin/sh"
    print $1, shell
}
""",
    "hosts": """\
# hosts.awk: name, address and number of aliases of each entry
NF == 0 || $1 ~ /^#/ { next }
{ print $2, $1, NF - 2 }
""",
    "job": """\
# job.awk: every run of the job @JOB@, from its start to its end
$3 == "job" && $4 == "@JOB@" && $5 == "started", $3 == "job" && $4 == "@JOB@" && $5 == "finished"
""",
    "stats": """\
# stats.awk: number of readings, lowest, highest and average temperature
BEGIN { FS = "," }
NR > 1 {
    n++
    sum += $3
    if (n == 1 || $3 < min)
        min = $3
    if (n == 1 || $3 > max)
        max = $3
}
END { printf "readings %d\\nmin %.1f\\nmax %.1f\\naverage %.1f\\n", n, min, max, sum / n }
""",
    "alerts": """\
# alerts.awk: the readings above @HOT@ degrees or below @DRY@ % of humidity
BEGIN { FS = "," }
NR > 1 && ($3 > @HOT@ || $4 < @DRY@) { printf "%s %-10s %6.1f %3d%%\\n", $1, $2, $3, $4 }
""",
    "fahrenheit": """\
# fahrenheit.awk: the readings with the temperature in degrees Fahrenheit
BEGIN { FS = OFS = "," }
NR == 1 { $5 = "fahrenheit"; print; next }
{ $5 = sprintf("%.1f", $3 * 9 / 5 + 32); print }
""",
    "per-client": """\
# per-client.awk: the number of requests of each client
{ requests[$1]++ }
END {
    for (address in requests)
        print address, requests[address]
}
""",
    "bytes-per-status": """\
# bytes-per-status.awk: the bytes sent per status code ("-" counts as 0)
{ bytes[$9] += $10 }
END {
    for (status in bytes)
        print status, bytes[status]
}
""",
    "top-page": """\
# top-page.awk: the path requested most often
{ requests[$7]++ }
END {
    for (path in requests)
        if (requests[path] > most) {
            most = requests[path]
            top = path
        }
    print most, top
}
""",
    "daily-visitors": """\
# daily-visitors.awk: the number of different clients of each day
{ day = substr($4, 2, 11) }
!seen[day, $1]++ { visitors[day]++ }
END {
    for (day in visitors)
        print day, visitors[day]
}
""",
    "top-clients": """\
# top-clients.awk: the @N@ most active clients, most active first
{ requests[$1]++ }
END {
    for (address in requests)
        print requests[address], address | "sort -k1,1nr | head -n @N@"
}
""",
    "hourly": """\
# hourly.awk: the requests of each hour of the day, 00 to 23
{ requests[substr($4, 14, 2)]++ }
END {
    for (h = 0; h < 24; h++) {
        hour = sprintf("%02d", h)
        print hour, requests[hour] + 0
    }
}
""",
}


def solution(name: str, d) -> str:
    return (SOLUTIONS[name].replace("@JOB@", d.job).replace("@HOT@", str(d.hot)).replace("@DRY@", str(d.dry))
            .replace("@N@", str(d.top_n)))


def hidden_files(d, machine: str) -> Dict[str, str]:
    kinds = sorted({p.kind for p in PROGRAMS if p.machine == machine})
    return {f"{kind}.{i}": HIDDEN[kind](d, i) for kind in kinds for i in (1, 2)}


def in_project(d, program: Program) -> Program:
    """*program* where the students of the project of *d* write it (Data.work_dir)."""
    return replace(program, work_dir=d.work_dir)


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    program = in_project(d, program)
    return [ProgramCase(key=f"{program.name}.{i}", command=f"awk -f {program.path} {program.kind}.{i}",
                        expected=program.reference(files[f"{program.kind}.{i}"], d), ordered=program.ordered)
            for i in (1, 2)]


def check_entries(machine: str) -> List[CheckEntry]:
    """The programs of *machine* in awk-check, each followed by its runs on a second sample (EXTRA_CHECKS)."""
    entries = []
    for p in PROGRAMS:
        if p.machine == machine:
            runs = [(p.name, p.sample)] + [(name, sample) for name, program, sample in EXTRA_CHECKS
                                           if program == p.name]
            entries += [CheckEntry(name=name, program=p.path, command=f"awk -f {p.path} {sample}",
                                   expected=f"{EXPECTED_DIR}/{name}.out", ordered=p.ordered) for name, sample in runs]
    return entries


# the samples of the machines (server: /etc/passwd is the real one, read back by initial)

def server_accounts(d):
    """(login, uid, shell) of the accounts created on server: people around the limits of the UIDs, one of them
    without a shell field, one with a refused shell; useradd -r gives the system account its UID.  The image
    (base13 1.38) has UID 999 (dnsmasq), 1000 (etudiant), 65534 and the shells /bin/false and /bin/sync already;
    the system account gets /sbin/nologin."""
    return [(login, uid, shell) for login, uid, shell in zip(d.users, d.uids, d.shells)] + [
        ("mirror", 60000, "/bin/sh"), ("archive", 60001, "/bin/sh")]


def sample_hosts(d) -> str:
    rnd = _rnd(d, "sample:hosts")
    own = [(getattr(d.ips, m).ip, m) for m in MACHINES]
    return hosts_text(rnd, 16, own=own, ipv6=True, indent=True)


def sample_jobs(d) -> str:
    rnd = _rnd(d, "sample:jobs")
    return jobs_text(rnd, d.job, _nights(rnd, 3))


def samples(d) -> Dict[str, str]:
    """The data files written by initial (all but /etc/passwd)."""
    return {HOSTS: sample_hosts(d), JOBS_LOG: sample_jobs(d), READINGS: sample_readings(d),
            FREEZER: sample_freezer(d), ACCESS_LOG: sample_access(d)}


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    users: List[str] = field(default_factory=list)   # the people created on server
    uids: List[int] = field(default_factory=list)
    shells: List[str] = field(default_factory=list)   # "" = an empty shell field
    job: str = ""                                     # part 1: the job of job.awk
    hot: int = 0                                      # part 2: alert above this temperature
    dry: int = 0                                      # part 2: alert below this humidity
    top_n: int = 0                                    # bonus: the number of clients of top-clients.awk
    # /home/admin/awk since the students log in as admin; the default is the directory of before, for the projects
    # and the archives of that time
    work_dir: str = OLD_AWK_DIR

    @classmethod
    def generate(cls):
        d = cls()
        d.work_dir = AWK_DIR
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.users = rnd.sample(NAMES, 5)
        d.uids = sorted(rnd.sample(range(2001, 2999), 5))
        d.shells = ["/bin/bash", "/bin/bash", "/bin/sh", "/usr/sbin/nologin", ""]
        rnd.shuffle(d.shells)
        d.job = f"{rnd.choice(JOB_KINDS)}-{rnd.choice(WORDS)}"
        d.hot = rnd.randint(27, 32)
        d.dry = rnd.randint(18, 25)
        d.top_n = rnd.randint(3, 5)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.server, d.ips.sensors, d.ips.web = random_ipv4s(d.nets.lan, 3)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "server": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "sensors": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "web": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"server": 0, "sensors": 0, "web": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("awk, gawk and mawk"), tag="awk")
            + tr("""

awk reads text **one record at a time** (a line, by default), cuts each record into **fields**, and
runs on it the **rules** of its program. A rule is a **pattern** followed by an **action** between
braces:

```
pattern { action }
```

For each record, every rule whose pattern is true runs its action, in the order of the program. The
program is given on the command line between single quotes, or in a file read with `-f`:

```
awk '$3 > 100 { print $1 }' file1 file2       # the files are read one after the other
ps -eo user,pid,rss | awk 'NR > 1 { print $1 }'   # without a file: the standard input
awk -f prog.awk file                          # the program in a file
```

The single quotes keep the shell away from the `$` and the spaces of the program. In a program file,
`#` starts a comment, and a rule may span several lines (a newline is allowed after `{`, `&&`, `||`
and `,`).

Several implementations exist: **mawk** (small and fast, the `awk` of Debian when nothing else is
installed), **gawk** (GNU awk, the most complete; Debian 13 has gawk 5.2.1) and the "one true awk" of
the BSDs and macOS. On Debian `awk` is a link managed by `update-alternatives`, and installing gawk
makes it the `awk`: `awk --version` tells which one runs (gawk, on the machines of this lab). This
course is POSIX awk, which all of them run, unless it says **gawk**.

One difference bites: gawk reads and writes numbers with a dot whatever the language of the system,
while mawk follows the locale (`LC_NUMERIC`): in a French locale it reads `12.5` as 12 and prints
`9,0`. A script meant for any machine runs `LC_ALL=C awk ...`.
""")
            + info_subtitle(tr("Records and fields"), tag="fields")
            + tr("""

| variable | meaning |
|----------|---------|
| `$0` | the whole record (the current line) |
| `$1`, `$2`... | the fields; `$NF` is the last one, `$(NF-1)` the one before |
| `NF` | the number of fields of the record |
| `NR` | the number of the record, counted over all the files |
| `FNR` | the number of the record in the current file |
| `FILENAME` | the name of the current file |
| `FS` | the field separator (set it with `-F` on the command line) |
| `OFS` | what `print` writes between its arguments (a space) |

By default the fields are separated by **runs of blanks** (spaces and tabs), and the blanks at the
beginning and at the end of the line are ignored: `"  a   b<TAB>c "` has three fields. Any other
single-character separator is taken literally, and two separators in a row make an **empty field**:
with `-F:`, `a::c:` has four fields, the second and the fourth empty.

```
awk -F: '{ print $1, $3 }' /etc/group            # the name and the GID of each group
awk -F, 'NR > 1 { print $2 }' table.csv          # the 2nd column of a simple CSV, header line skipped
awk -F'\\t' '{ print $NF }' file.tsv              # the last column of a tab-separated file
awk 'BEGIN { FS = ":" } { print $1 }' /etc/group  # FS set in the program: the same as -F:
```

A separator of several characters is a regular expression: `-F'[,;]'` cuts at each comma and at each
semicolon.

Assigning a field rebuilds `$0` with `OFS` between the fields (`$1 = $1` rebuilds it without changing
anything else: a way to change the separator); assigning a field beyond `NF` adds fields:

```
echo 'a b c' | awk '{ $2 = "X"; print }'                         # a X c
echo 'a b c' | awk '{ $5 = "e"; print; print NF }'               # a b c  e (the 4th field empty), then 5
awk 'BEGIN { FS = ":"; OFS = " | " } { $1 = $1; print }' /etc/group   # root | x | 0 |
```

The records are lines because the record separator `RS` is a newline (the lab awk 2 changes it); `print` ends
what it writes with `ORS`, a newline too.
""")
            + info_subtitle(tr("Patterns and actions"), tag="patterns")
            + tr("""

| pattern | the action runs |
|---------|-----------------|
| (none) | for every record |
| `BEGIN` | once, before the first record is read |
| `END` | once, after the last record |
| `/regex/` | when the record matches the regular expression |
| `$3 ~ /regex/`, `$3 !~ /regex/` | when the field matches it (does not match it) |
| an expression: `$3 > 100`, `NF == 0`, `$1 == "root"` | when it is true: a number other than 0, a string other than `""` |
| `p1 && p2`, `p1 || p2`, `!p` | when both are true, when one is, when it is false |
| `start, end` | from a record where `start` is true to the next record where `end` is true, both included, then again at the next `start` (a **range**) |

A rule without a pattern runs on every record; a rule without an action prints the record (as
`{ print }`, which is `{ print $0 }`):

```
awk 'NF == 0' notes.txt                           # the empty lines (or made of blanks)
awk '!/^#/' /etc/fstab                            # the lines that do not start with #
awk '$1 == "Port"' /etc/ssh/sshd_config           # the line of the Port directive
awk '/^-----BEGIN/, /^-----END/' bundle.pem       # every certificate of a bundle, its two marks included
```

In an action, `next` ends the work on the current record and goes to the next one (`/^#/ { next }`
first in a program skips the comments for every later rule); `exit` stops reading: the `END` rules still
run, and `exit 3` makes 3 the exit status of awk.

An action is a list of **statements**, one per line or separated by `;`; braces group several statements
where one is expected:

| statement | runs |
|-----------|------|
| `if (condition) s1 else s2` | `s1` when the condition is true, else `s2` (the `else` part may be left out) |
| `while (condition) s` | `s` again and again, as long as the condition is true |
| `for (i = 1; i <= NF; i++) s` | `s` once per value of a counter: a start, a test before each turn, a step after it (here every field) |
| `for (k in a) s` | `s` for each index of an array (section @@ref:arrays@@) |

```
{
    if ($3 > 100) {             # two statements: braces
        big++
        print "big:", $1
    } else
        small++
    for (i = 1; i <= NF; i++)   # every field of the record
        if ($i ~ /^[0-9]+$/)
            numbers++
}
```

The **regular expressions** are extended ones (as `grep -E`): `.` any character, `*` `+` `?` the
previous item repeated, `^` and `$` the start and the end of the text tested, `[0-9]` a character of a
set, `[^,]` a character out of it, `(ab|cd)` an alternative, `\\.` a literal dot, `\\/` a slash inside
`/.../`. A regex matches **anywhere** in the text tested: `/root/` is true for `chroot`; anchor it
(`$1 ~ /^root$/`) or compare the field (`$1 == "root"`).

In a range, the end pattern is tested from the start record on: make both patterns precise, else
another record ends the range too early, or another one starts it too soon.
""")
            + info_subtitle(tr("Variables, numbers and strings"), tag="values")
            + tr("""

- A variable needs no declaration. Until it is set it is the empty string **and** the number 0:
  `n++` starts at 1, `sum += $2` starts from 0, `list = list " " $1` starts from `""`.
- Numbers are floating-point numbers: `7 / 2` is 3.5, `int(7 / 2)` is 3; `%` is the remainder, `^`
  the power.
- **Concatenation** is writing things side by side: `$1 "-" $2`. So `print $1 $2` glues the two fields,
  while `print $1, $2` puts `OFS` between them.
- Three functions take a string apart: `length(s)` is its number of characters; `substr(s, i, n)` is the
  `n` characters of `s` from position `i` (the first character is at position 1), `substr(s, i)` everything
  from `i` on; `split(s, a, sep)` cuts `s` at each `sep` into `a[1]`, `a[2]`... and returns the number of
  pieces:

```
echo 'Mar 14 06:15:02 web1' | awk '{ print substr($3, 1, 2), length($4) }'    # 06 4
echo '2025-03-14' | awk '{ n = split($1, d, "-"); print n, d[2] }'           # 3 03
```

- A string used as a number gives the number it starts with: `"85%" + 0` is 85, `"12abc" + 0` is 12,
  and `"abc" + 0` or `"-" + 0` is 0.
- A **comparison** is numeric when both sides are numbers, and a field that looks like a number (a
  *numeric string*) counts as a number. Otherwise the two sides are compared as **strings**, character
  by character. So `$3 > 100` is numeric, but `$3 > "100"` compares text, and `"9.5" > "100"` is true
  (`9` comes after `1`). Never quote a number you compare:

```
echo '9.5 10' | awk '{ print ($1 < $2), ($1 < "10") }'      # 1 0
```

- `x == ""` is true for a variable never set: a way to know that a value is the first one.
""")
            + info_subtitle(tr("Printing"), tag="printing")
            + tr("""

`print a, b` writes its arguments separated by `OFS` and ends with `ORS` (a newline); `print` alone
writes `$0`. A number with a fractional part is printed with 6 significant digits (`OFMT`, `%.6g`), an
integer as an integer.

`printf format, values...` writes the values in a format, like the `printf` of C and of the shell. It
adds **no newline**: write `\\n`.

| in the format | prints |
|---------------|--------|
| `%s` | a string |
| `%d` | an integer (the fractional part is cut) |
| `%.2f` | a number with 2 decimals, rounded |
| `%5d`, `%8.1f` | right-aligned in 5, 8 characters |
| `%-12s` | left-aligned in 12 characters |
| `%05d` | padded with zeros: `00042` |
| `%%` | a `%` sign |

```
awk 'BEGIN { printf "%-8s|%7.2f|%3d%%\\n", "load", 3.14159, 7 }'     # load    |   3.14|  7%
```

`sprintf(format, values...)` returns the text instead of writing it: `label = sprintf("%03d", n)` gives
`007` for 7.
""")
            + info_subtitle(tr("Computing over a file"), tag="computing")
            + tr("""

The rules of the records build the results, the `END` rule prints them:

```
# load.csv: time,host,load (a header line, then one measure per line)
awk -F, 'NR > 1 { n++; sum += $3 } END { if (n > 0) printf "%d measures, average %.2f\\n", n, sum / n }' load.csv
```

- The **header** of a file is its record 1: `NR > 1` skips it, `FNR > 1` the header of every file.
  Forgotten, it is one more value: its text counts as 0.
- An average divides by a count: make sure it is not 0.
- A **minimum** or a **maximum** starts from the **first value**, not from 0: started at 0, the maximum of
  values that are all below zero stays 0, and the minimum of positive values is 0. Count the values and
  take the first one as it comes:

```
NR > 1 {
    n++
    if (n == 1 || $3 > highest) { highest = $3; when = $1 }   # the first value, or a higher one
}
END { print "highest load", highest, "at", when }
```

- `printf` gives the number of decimals of the result: computations themselves keep every digit.
""")
            + info_subtitle(tr("Associative arrays"), tag="arrays")
            + tr("""

An awk array is a table indexed by **strings** (a number used as index is turned into a string): it
needs no declaration and grows by use, which makes counting and summing per value one line:

```
# the number of processes of each user
ps -eo user= | awk '{ count[$1]++ } END { for (u in count) print u, count[u] }'
# the memory (RSS, in KiB) used by each command, in MiB
ps -eo comm=,rss= | awk '{ kb[$1] += $2 } END { for (c in kb) printf "%s %.1f\\n", c, kb[c] / 1024 }'
```

- `a[k]++`, `a[k] += x`: an element that does not exist yet starts at 0 (or `""`);
- `for (k in a)` gives every index once, **in no defined order** (with gawk the order looks random): sort
  the output when the order matters (section @@ref:sorting@@);
- `(k in a)` tests an index without creating it; merely reading `a[k]` creates the element, empty;
- `delete a[k]` removes an element, `delete a` all of them; `length(a)` is their number (gawk, mawk);
- an index may be **a pair**: `a[x, y]` is the element of index `x SUBSEP y` (`SUBSEP` is a character that
  never appears in text, `"\\034"`); `split(k, part, SUBSEP)` cuts such an index back into `part[1]` and
  `part[2]`.

`!seen[k]++` is true only the first time `k` is met (`seen[k]` is 0 then, and the `++` comes after the
test): the classic way to count **different** values, or to keep the first of identical lines
(`awk '!seen[$0]++' file`). The different ports each source address tried, in a firewall log whose lines
are `time source destination port`:

```
!seen[$2, $4]++ { ports[$2]++ }
END { for (s in ports) print s, ports[s] }
```
""")
            + info_subtitle(tr("Sorting the output"), tag="sorting")
            + tr("""

Since `for (k in a)` follows no order, sort what awk prints:

- outside awk, with `sort` after a pipe: `awk '...' file | sort -k2,2nr | head -n 5` (`-k2,2nr`: on the
  2nd field, numerically, decreasing; a second key, such as `-k1,1`, breaks the ties);
- inside awk, by printing **into a command**: `print ... | "sort -k2,2nr"`. Every `print` to the same
  command string writes into one `sort` process; sort prints when its input ends, at the end of awk or
  at `close("sort -k2,2nr")`. Close it before printing anything that must come after:

```
END {
    for (u in count) print u, count[u] | "sort -k2,2nr"
    close("sort -k2,2nr")
    print "total", NR
}
```

- when the indexes are known, a counted loop walks them in order, missing ones included: for the months of a year,
  `for (m = 1; m <= 12; m++) print m, total[m] + 0` (`+ 0` prints 0 for a month without value);
- **gawk**: `PROCINFO["sorted_in"] = "@val_num_desc"` before a `for (k in a)` makes it walk the elements by
  decreasing values (`"@ind_str_asc"`: by index, as text; `"@ind_num_asc"`: by index, as numbers).
""")
            + info_subtitle(tr("Working method"), tag="method")
            + tr("""

- Build a program step by step: first print the fields you need (`{ print $4, $7 }`) and check that they
  are the right ones, then add the pattern, then the computation.
- Keep programs in files and run them with `awk -f`: no quoting problem, room for comments.
- Try the cases that break programs: an empty file, a value below zero, a line with fewer fields, two
  equal values.
- On the machines of this lab, `awk-check` runs your programs on the data of the machine and compares
  what they print with the expected output; `awk-check name` checks one program. By hand:
  `awk -f prog.awk data > mine.out; diff mine.out expected.out`.
- `awk --lint -f prog.awk data` (gawk) warns about suspicious constructions; to follow a program, print
  to the error output: `print "debug:", NR, $3 > "/dev/stderr"`.
- An awk that seems to wait is reading its standard input: the name of the file is missing.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | awk |
|------|-----|
| some columns | `{ print $1, $3 }` |
| another separator | `-F:` or `BEGIN { FS = ":" }`, and `OFS` for the output |
| the last field | `$NF` |
| skip a header, empty lines, comments | `NR > 1`, `NF == 0 { next }`, `/^#/ { next }` |
| lines between two marks | `/start/, /end/` |
| a condition on a field | `$3 > 100`, `$7 == "/bin/sh"`, `$2 ~ /^web/` |
| tests and loops | `if (...) ... else ...`, `while (...)`, `for (i = 1; i <= NF; i++)` |
| a part of a string | `substr($3, 1, 2)`, `split($1, d, "-")`, `length($1)` |
| count, sum, average | `n++`, `s += $3`, `END { print s / n }` |
| a minimum, a maximum | `if (n == 1 || $3 > max) max = $3` |
| formatted output | `printf "%-10s %6.1f\\n", $1, $2` |
| count per value | `c[$1]++` then `END { for (k in c) print k, c[k] }` |
| different values | `!seen[$1]++` |
| sorted output | `... | "sort -k2,2nr"` and `close()`, or `| sort` after awk |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False, multi_pass=True)
    def initial(self):
        """Step 1: addresses, the accounts of server, the data files, awk-check and the expected outputs of
        sensors and web; step 2: /etc/passwd of server read back; step 3: the expected outputs of server
        computed from it."""
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            if m != "server":
                self.file(m, HOSTS, "127.0.0.1\tlocalhost\n"
                          + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(m), expected_dir=EXPECTED_DIR), permissions=0o755)
        for login, uid, shell in server_accounts(d):
            self.cmd("server", f"useradd -m -u {uid} -s {shell or '/bin/sh'} {login}")
            if not shell:
                self.cmd("server", f"usermod -s '' {login}")
        self.cmd("server", "useradd -r -M -s /sbin/nologin scanner")
        data = samples(d)
        machine_of = {p.sample: p.machine for p in PROGRAMS} | {s: PROGRAM[p].machine for _, p, s in EXTRA_CHECKS}
        for path, text in data.items():
            self.file(machine_of[path], path, text)
        for p in PROGRAMS:
            if p.sample != PASSWD:
                self.file(p.machine, f"{EXPECTED_DIR}/{p.name}.out", p.reference(data[p.sample], d))
        for name, program, sample in EXTRA_CHECKS:
            p = PROGRAM[program]
            self.file(p.machine, f"{EXPECTED_DIR}/{name}.out", p.reference(data[sample], d))
        passwd, _ = self.cmd("server", f"cat {PASSWD}", step=2)
        for p in PROGRAMS:
            if p.sample == PASSWD:
                self.file("server", f"{EXPECTED_DIR}/{p.name}.out", p.reference(passwd, d), step=3)
        for m in MACHINES:  # server: after the files of its step 3
            self.cmd(m, f"chown -R {OWNER} {AWK_DIR}", step=3 if m == "server" else 1)

    def _solve_programs(self, part: str):
        for p in PROGRAMS:
            if p.part == part:
                self.file(p.machine, in_project(self.data, p).path, solution(p.name, self.data), owner=OWNER)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four programs of server).",
                                                  fr="Partie 1 : solution (les quatre programmes de la machine server)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three programs of sensors).",
                                                  fr="Partie 2 : solution (les trois programmes de la machine sensors)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the four programs of web).",
                                                  fr="Partie 3 : solution (les quatre programmes de la machine web)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two sorted reports of web).",
                                                  fr="Bonus : solution (les deux rapports triés de la machine web)."))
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
            hash="3a7c1e5d9b20f846",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

This lab never needs root: your programs go in your own home directory. Nobody can log in as root here: its
password is locked.

In each part you write **awk programs**, in files of `/home/admin/awk` on the machine of the part:

| machine | address | data | programs |
|---------|---------|------|----------|
| `server` | {server} | `/etc/passwd`, `/etc/hosts`, `/var/log/jobs.log` | part 1: `humans.awk`, `logins.awk`, `hosts.awk`, `job.awk` |
| `sensors` | {sensors} | `/var/lib/sensors/readings.csv`, `/var/lib/sensors/freezer.csv` | part 2: `stats.awk`, `alerts.awk`, `fahrenheit.awk` |
| `web` | {web} | `/var/log/nginx/access.log` | part 3: `per-client.awk`, `bytes-per-status.awk`, `top-page.awk`, `daily-visitors.awk`; bonus: `top-clients.awk`, `hourly.awk` |

Each question gives the command line of the program, the exact output it must print and the cases it
must handle. On each machine, `awk-check` runs your programs on the data of the machine and compares
what they print with the expected output (in `/home/admin/awk/expected`); `awk-check humans` checks one
program.

The evaluation does not use these data: it runs each program on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. A
program gets its points when both outputs are right, half of them when one is. Write what the question
describes, not a program that only fits the data of the machine.

The values of your session: the job of `job.awk` is `{job}`; the thresholds of `alerts.awk` are
{hot} °C and {dry} %; `top-clients.awk` keeps the {n} most active clients.
""").format(server=d.ips.server.ip, sensors=d.ips.sensors.ip, web=d.ips.web.ip, job=d.job, hot=d.hot,
            dry=d.dry, n=d.top_n)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference program, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the programs of one part into
`/home/admin/awk` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per kind of data into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the
cases each question names), runs every program on both with `timeout 5 awk -f`, compares the output with
the Python reference of the lab (in any order for `per-client`, `bytes-per-status` and
`daily-visitors`) and removes the directory. `initial` reads `/etc/passwd` of `server` back to write the
expected outputs that `awk-check` uses for `humans` and `logins`.
""")),
        )

        # =====================================================================
        # Part 1: records, fields and patterns (server)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Records, fields and patterns"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Records, fields and patterns (on server)"),
            hash="b51e07c2d84a9f13",
            description=tr("""
Sections @@ref:fields@@ and @@ref:patterns@@ of the Informations tab. On `server`, write the four
programs below in `/home/admin/awk`, then check them with `awk-check`. The data of `server` are its own
`/etc/passwd`, `/etc/hosts` and `/var/log/jobs.log`.
""")
            + hint(tr("""
**Hint 1.** How a program is written in a file and run with `-f` is in section @@ref:awk@@; the
separator in section @@ref:fields@@; the tests, `next` and the ranges in section @@ref:patterns@@; how
to build a program step by step in section @@ref:method@@.
"""))
            + hint(tr("""
**Hint 2.**

- The file holds the rules only: neither the word `awk`, nor the single quotes
  (`invalid char ''' in expression`), nor the name of the data file.
- The command lines of the questions have no `-F`: the separator of `/etc/passwd` is set in the program,
  in a `BEGIN` rule.
- Read what `awk-check` prints: `missing (write …)` names the file it looks for; under `DIFFERENT`, the
  lines with `-` are expected and not in your output, the lines with `+` are yours and not expected.
"""), level=2)
            + hint(tr("""
**Hint 3.** The frame of a program (a rule you do not need is left out):

```
BEGIN { FS = ":" }
$1 == "root" { print $1, $7 }
END { print NR, "lines read" }
```

On `server`, look at a program on the data of the machine, then check it:

```
awk -f /home/admin/awk/humans.awk /etc/passwd
awk -f /home/admin/awk/hosts.awk /etc/hosts
awk-check
```
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `server`: two passwd files (`humans`, `logins`), two hosts
files (`hosts`), two job logs (`job`: one night, then two nights).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("humans.awk: the accounts of people"),
            hash="0c9d4e2a71b5f368",
            description=tr("""
Command: `awk -f /home/admin/awk/humans.awk FILE`, where `FILE` has the format of `/etc/passwd`: seven fields
separated by `:`, the third one the UID, the sixth one the home directory.

Print the login and the home directory, separated by a space, of every account whose UID is between
{low} and {high}, both included (the accounts of people on Debian: `UID_MIN` and `UID_MAX` of
`/etc/login.defs`), in the order of the file:

```
zoe /home/zoe
```

The files of the evaluation have accounts of UID 999, 1000, 60000 or 59999, 60001 and 65534
(`nobody`), and comments (fifth field) with spaces.
""").format(low=UID_MIN, high=UID_MAX)
            + hint(tr("""
**Hint 1.** `FS` is in the table of section @@ref:fields@@, a condition made of two tests in the first
table of section @@ref:patterns@@, and the way awk compares a field with a number in section
@@ref:values@@.
"""))
            + hint(tr("""
**Hint 2.**

- Nothing is printed: the separator is not set in the program, and `$3` is not the UID.
- `bin`, `sys` and other accounts with a small UID are printed: a limit is between quotes, and the UIDs
  are compared as text.
- The login and the directory are glued together: the comma of `print` is missing.
- On `server`, the account `mirror` has the UID 60000 and `archive` the UID 60001: the first one must be
  in your output, the second one not.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/awk/humans.awk`:

```
{program}```

then `awk-check humans`.
""").format(program=sol("humans")), level=3)
            + instructor(tr("""
**Solution.** The separator is set in the program (the grader passes no `-F`); the third field is a
numeric string, compared as a number:

```
{program}```
""").format(program=sol("humans"))),
        )
        element("humans", part1, tr("humans.awk: the accounts of people"))
        self.question_dummy(
            section=self.section(1),
            title=tr("logins.awk: who can open a session"),
            hash="d2f86b03a9c4e157",
            description=tr("""
Command: `awk -f /home/admin/awk/logins.awk FILE`, `FILE` in the format of `/etc/passwd` (the seventh field is
the shell).

Print the login and the shell, separated by a space, of every account that can open a session: its
shell is none of `/usr/sbin/nologin`, `/sbin/nologin` and `/bin/false`. An **empty** shell field means
`/bin/sh` (the system uses it then): print `/bin/sh` for such an account. In the order of the file:

```
root /bin/bash
```

The files of the evaluation have the three refused shells, other shells such as `/bin/sync`, and empty
shell fields.
""")
            + hint(tr("""
**Hint 1.** Comparing a field with a string, `||` and `next` are in section @@ref:patterns@@; the
empty field between two separators in section @@ref:fields@@, and the test of an empty value in section
@@ref:values@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two rules are enough: the first one drops the refused accounts with `next`, the second one prints the
  others.
- `/usr/sbin/nologin` and `/sbin/nologin` are two different strings: `$7 == "/usr/sbin/nologin"` alone
  lets the account `scanner` through.
- `awk -F: '$7 == ""' /etc/passwd` shows the account of `server` whose shell is empty. If `awk-check`
  expects `/bin/sh` for it and you print its login alone, the empty field is not replaced: copy `$7`
  into a variable, then change the variable when it is empty.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/awk/logins.awk`:

```
{program}```

then `awk-check logins`.
""").format(program=sol("logins")), level=3)
            + instructor(tr("""
**Solution.** The refused shells are skipped first with `next`; an empty `$7` is replaced in a variable
(`$7 !~ /nologin$|^\\/bin\\/false$/` is another way to write the test):

```
{program}```
""").format(program=sol("logins"))),
        )
        element("logins", part1, tr("logins.awk: the accounts that can open a session"))
        self.question_dummy(
            section=self.section(1),
            title=tr("hosts.awk: the entries of a hosts file"),
            hash="7e40a1c9f2d385b6",
            description=tr("""
Command: `awk -f /home/admin/awk/hosts.awk FILE`, `FILE` in the format of `/etc/hosts`: an address, the
canonical name of the machine, then any number of aliases, separated by spaces or tabs. Comment lines
start with `#`, maybe after blanks, and some lines are empty or made of blanks only.

For each entry, print its name, its address and its number of aliases, separated by a space, in the
order of the file:

```
mail.example.com 192.0.2.25 2
```

The files of the evaluation have tabs and runs of spaces between the fields, an entry indented by
blanks, indented comments, lines of blanks, IPv6 entries and entries without alias.
""")
            + hint(tr("""
**Hint 1.** What the default separator does with the blanks, and `NF`, are in section @@ref:fields@@;
the test of a field with a regular expression, `^` and `next` in section @@ref:patterns@@.
"""))
            + hint(tr("""
**Hint 2.**

- Do not set `FS`: the default separator already accepts tabs, runs of spaces and blanks at the start of
  the line.
- A line such as `servers # 4` in your output is an indented comment: `/^#/` looks at the first
  character of the line, blanks included. Test the first **field**.
- A line that holds only `-2` is a line without any field: skip the lines whose `NF` is 0.
- The aliases are what is left of the fields once the address and the name are taken away: no loop is
  needed.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/awk/hosts.awk`:

```
{program}```

then `awk-check hosts`.
""").format(program=sol("hosts")), level=3)
            + instructor(tr("""
**Solution.** With the default separator the blanks around and between the fields do not count, so an
indented comment has `#` at the start of `$1`, and a line of blanks has no field:

```
{program}```
""").format(program=sol("hosts"))),
        )
        element("hosts", part1, tr("hosts.awk: the entries of a hosts file"))
        self.question_dummy(
            section=self.section(1),
            title=tr("job.awk: the runs of a job"),
            hash="5f2b8c07e1a49d36",
            description=tr("""
Command: `awk -f /home/admin/awk/job.awk FILE`, `FILE` in the format of `/var/log/jobs.log`: lines
`DATE TIME job NAME started`, `DATE TIME job NAME: message` and `DATE TIME job NAME finished status=N`.

Print, as they are, every line from the line where the job `{job}` starts to the line where it finishes,
both included, for every run of the job in the file. Other jobs write to the same log, also while
`{job}` runs, and one of them is called `{job}-check`.

The files of the evaluation have one run of `{job}`, then two; another job finishes while `{job}` runs,
and `{job}-check` runs before it.
""").format(job=d.job)
            + hint(tr("""
**Hint 1.** The pattern `start, end` (a range) is in the first table of section @@ref:patterns@@, and
what makes it start too soon or end too early in the last paragraph of the same section.
"""))
            + hint(tr("""
**Hint 2.**

- Number the fields of a line of the log: the word `job` is `$3`, the name of the job `$4`, `started` or
  `finished` `$5`.
- Compare `$4` with `==`: the regular expression `/{job}/` is also true for the lines of `{job}-check`,
  and `awk-check` then shows lines of this other job with `+`.
- The end of the range must name the job as well: with `/finished/` alone the range stops at the end of
  another job, and the last lines of `{job}` are missing (`-`).
- A range starts again by itself at the next `started`: no `exit`, and no counter of runs.
""").format(job=d.job), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/awk/job.awk`, a single rule, without an action:

```
{program}```

then `awk-check job`.
""").format(program=sol("job")), level=3)
            + instructor(tr("""
**Solution.** A range whose two patterns compare the fields (a regex such as `/{job}/` would also start
at `{job}-check`, and `/finished/` would end at the end of the other job):

```
{program}```
""").format(job=d.job, program=sol("job"))),
        )
        element("job", part1, tr("job.awk: the runs of a job"))

        # =====================================================================
        # Part 2: computing and printf (sensors)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Computing and printf"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Computing and printf (on sensors)"),
            hash="e9a3d6f0b2c71584",
            description=tr("""
Sections @@ref:values@@ to @@ref:computing@@. On `sensors`, the collector of the sensors of a data centre
writes `/var/lib/sensors/readings.csv`: a header line `time,sensor,celsius,humidity`, then one reading per
line, such as `2025-03-14T06:15:00,rack-a1,24.5,41` (a temperature in degrees Celsius with one decimal,
a relative humidity in %). A cold store writes `/var/lib/sensors/freezer.csv` in the same format. Write the
three programs below in `/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`.
""")
            + hint(tr("""
**Hint 1.** Numbers and comparisons are in section @@ref:values@@, the formats of `printf` in the
table of section @@ref:printing@@, the header line, the average, the minimum and the maximum in section
@@ref:computing@@.
"""))
            + hint(tr("""
**Hint 2.**

- The separator is the comma, set in the program: `$1` is the time, `$2` the sensor, `$3` the
  temperature, `$4` the humidity.
- Each program must treat the header apart: `stats.awk` and `alerts.awk` skip it, `fahrenheit.awk` keeps
  and completes it.
- `awk-check` alone gives four lines on `sensors`, for three programs: `stats.awk` is checked on both
  files.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sensors`, start from this command, which cuts the columns and skips the header, then
replace its action by the one of each question:

```
awk 'BEGIN { FS = "," } NR > 1 { print $1, $2, $3, $4 }' /var/lib/sensors/readings.csv | head -n 3
```

Once a program is in its file:

```
awk -f /home/admin/awk/stats.awk /var/lib/sensors/readings.csv
awk-check
```
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `sensors`: one file of every sensor whose temperatures are
all above zero (it catches a minimum started at 0), with the limit values, 9.5 / 4.0 and a humidity of one
digit; one file whose temperatures are all below zero (it catches a maximum started at 0), with a humidity of
one digit too.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("stats.awk: the statistics of the readings"),
            hash="41c8f5a29e7d0b63",
            description=tr("""
Print the number of readings, the lowest and the highest temperature, and the average temperature
(one decimal for the three temperatures), exactly in this form:

```
readings 120
min -3.5
max 31.2
average 18.4
```

The header line is not a reading. One file of the evaluation has every temperature above zero, the other
every temperature below zero. `awk-check` runs the program on both files of `sensors`: `readings.csv`
(`stats`) and `freezer.csv` (`stats-freezer`).
""")
            + hint(tr("""
**Hint 1.** The count, the sum and the average are in the first example of section @@ref:computing@@,
a maximum that starts from the first value in its second one; the format of a number with one decimal is
in section @@ref:printing@@.
"""))
            + hint(tr("""
**Hint 2.**

- `min 0.0` for `stats`, or `max 0.0` for `stats-freezer`: the variable started at 0. The first reading
  must replace it, whatever its value.
- `max 0.0` for `stats` too, with one reading too many: the header was taken as a reading.
- Count the readings in a variable of your own: in `END`, `NR` also counts the header.
- `printf` adds no newline: end each of the four lines with `\\n`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sensors`, in `/home/admin/awk/stats.awk`:

```
{program}```

then `awk-check stats stats-freezer`.
""").format(program=sol("stats")), level=3)
            + instructor(tr("""
**Solution.** The first reading starts the minimum and the maximum; `printf` rounds the three values:

```
{program}```
""").format(program=sol("stats"))),
        )
        element("stats", part2, tr("stats.awk: count, minimum, maximum, average"))
        self.question_dummy(
            section=self.section(1),
            title=tr("alerts.awk: the readings out of range"),
            hash="a6e2071d5cb39f84",
            description=tr("""
Print the readings whose temperature is **above {hot}** °C or whose humidity is **below {dry}** %
(strictly: {hot}.0 °C or {dry} % is no alert), in the order of the file, in aligned columns: the time,
the sensor left-aligned in 10 characters, the temperature right-aligned in 6 characters with one decimal,
the humidity right-aligned in 3 characters followed by `%`, one space between the columns:

```
2025-03-14T06:15:00 roof        -12.5  14%
```

The files of the evaluation have temperatures of exactly {hot}.0, humidities of exactly {dry} and of one
digit, and temperatures such as 9.5 and 4.0 (compare numbers, not strings).
""").format(hot=d.hot, dry=d.dry)
            + hint(tr("""
**Hint 1.** The widths, the alignment and the `%` sign of `printf` are in the table of section
@@ref:printing@@, the comparison of numbers and of strings in section @@ref:values@@, `&&` and `||` in
section @@ref:patterns@@.
"""))
            + hint(tr("""
**Hint 2.**

- Alerts at 9.5 or 4.0 °C with a normal humidity: the threshold is between quotes (`$3 > "{hot}"`
  compares text).
- A line that starts with `time sensor` is the header: a text compared with a number is compared as
  text. Skip record 1 with `NR > 1 &&` in front of the two tests joined by `||`, which go between
  parentheses.
- Build the format column by column, with one space between two columns: `%s` for the time, then a width
  for each of the three others (`-` before the width aligns on the left).
""").format(hot=d.hot), level=2)
            + hint(tr("""
**Hint 3.** On `sensors`, in `/home/admin/awk/alerts.awk`:

```
{program}```

then `awk-check alerts`.
""").format(program=sol("alerts")), level=3)
            + instructor(tr("""
**Solution.** The constants of the test are not quoted, so the comparisons are numeric; `%-10s`, `%6.1f`
and `%3d%%` give the columns:

```
{program}```
""").format(program=sol("alerts"))),
        )
        element("alerts", part2, tr("alerts.awk: the readings out of range, aligned"))
        self.question_dummy(
            section=self.section(1),
            title=tr("fahrenheit.awk: a column more"),
            hash="9b07e4c3f1a2d685",
            description=tr("""
Print the file with a fifth column, `fahrenheit`: the temperature in degrees Fahrenheit (°C × 9 / 5 +
32) with one decimal. The header line gets the name of the column, every other line its value; the
separator stays the comma:

```
time,sensor,celsius,humidity,fahrenheit
2025-03-14T06:15:00,roof,-12.5,14,9.5
```
""")
            + hint(tr("""
**Hint 1.** What happens to the line when a field beyond the last one is assigned is at the end of
section @@ref:fields@@, with the role of `OFS`; `sprintf`, which rounds without printing, is at the end
of section @@ref:printing@@.
"""))
            + hint(tr("""
**Hint 2.**

- Assign `$5`, then `print` alone: there is no need to write the five columns again.
- The commas have become spaces: `FS` is set, but not `OFS`.
- The header ends with `32.0`: its text counted as 0 in the formula. Give it a rule of its own, that
  ends with `next`.
- Values with two decimals, or without any: the result went into `$5` without `sprintf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `sensors`, in `/home/admin/awk/fahrenheit.awk`:

```
{program}```

then `awk-check fahrenheit`.
""").format(program=sol("fahrenheit")), level=3)
            + instructor(tr("""
**Solution.** `OFS` must be a comma too, since assigning `$5` rebuilds the line with it:

```
{program}```
""").format(program=sol("fahrenheit"))),
        )
        element("fahrenheit", part2, tr("fahrenheit.awk: a computed column"))

        # =====================================================================
        # Part 3: associative arrays (web)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Associative arrays"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Associative arrays (on web)"),
            hash="c3f19a6e0d7b2845",
            description=tr("""
Section @@ref:arrays@@ (and `substr()`, section @@ref:values@@). On `web`, nginx writes
`/var/log/nginx/access.log` in the *combined* format:

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

With the default separator, `$1` is the address of the client, `$4` the date (`[14/Mar/2025:06:15:02`),
`$7` the path requested, `$9` the status code and `$10` the number of bytes sent (`-` when nothing was
sent). Write the four programs below in `/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`. The
lines of their output may come **in any order**, except for `top-page.awk`, which prints one line.
""")
            + hint(tr("""
**Hint 1.** Counting and summing per value, the loop on the indexes and `!seen[k]++` are in section
@@ref:arrays@@; `substr()` is with the functions on strings of section @@ref:values@@.
"""))
            + hint(tr("""
**Hint 2.**

- The rule of the lines only fills the array; the results are printed in `END`, once the whole log has
  been read. Printed for each line, they are running totals: one line of output per request.
- The index is what you want one line for (an address, a status, a path, a day); the value is what you
  count or add.
- Do not sort anything here: `awk-check` and the evaluation accept any order.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, look at the fields first, then at a complete count, here the requests of each
method (`$6`, with the quote that precedes it in the log):

```
awk '{ print $1, $4, $7, $9, $10 }' /var/log/nginx/access.log | head -n 3
awk '{ count[$6]++ } END { for (m in count) print m, count[m] }' /var/log/nginx/access.log
```

The four programs also fill an array line after line, then go over it in `END`; `awk-check` checks them.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `web`: two access logs of two and three days (about 60
requests each), one path clearly in the lead, `304 -` responses, no request in the hours 03 and 04, the
most active clients without tie (the bonus).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("per-client.awk: the requests of each client"),
            hash="62d0b9e84f1c7a35",
            description=tr("""
Print each client address with its number of requests, separated by a space, one line per address:

```
192.0.2.7 42
```
""")
            + hint(tr("""
**Hint 1.** The first example of section @@ref:arrays@@ counts the processes of each user: the count
of the requests of each client has the same shape.
"""))
            + hint(tr("""
**Hint 2.**

- Which field is the client, and what must be added to its element at each line? The element needs no
  initial value.
- In `END`, the loop gives the **index** (the address); the number is the element of the array at this
  index.
- The numbers of your output must add up to the number of lines of the log, given by
  `wc -l /var/log/nginx/access.log`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/awk/per-client.awk`:

```
{program}```

then `awk-check per-client`.
""").format(program=sol("per-client")), level=3)
            + instructor(tr("""
**Solution.**

```
{program}```
""").format(program=sol("per-client"))),
        )
        element("per-client", part3, tr("per-client.awk: requests per client"))
        self.question_dummy(
            section=self.section(1),
            title=tr("bytes-per-status.awk: the bytes of each status"),
            hash="f48a2c6d0e9b1573",
            description=tr("""
Print each status code with the total number of bytes sent with it, separated by a space:

```
200 1530412
```

A `-` counts as 0 bytes: a status whose responses all sent `-` (such as `304`) is printed with `0`.
""")
            + hint(tr("""
**Hint 1.** The second example of section @@ref:arrays@@ adds the memory of each command; what `-` is
worth in an addition is in section @@ref:values@@.
"""))
            + hint(tr("""
**Hint 2.**

- One status per element, and `+=` with the number of bytes: `++` would count the requests.
- The line `304 0` is missing: a test such as `$10 != "-"` keeps the element from being created. No test
  is needed.
- To see the lines concerned: `awk '$10 == "-"' /var/log/nginx/access.log | head -n 3`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/awk/bytes-per-status.awk`:

```
{program}```

then `awk-check bytes-per-status`.
""").format(program=sol("bytes-per-status")), level=3)
            + instructor(tr("""
**Solution.** `-` is 0 when added: no test is needed, and the element exists, at 0, for a status that
sent nothing:

```
{program}```
""").format(program=sol("bytes-per-status"))),
        )
        element("bytes-per-status", part3, tr("bytes-per-status.awk: bytes per status code"))
        self.question_dummy(
            section=self.section(1),
            title=tr("top-page.awk: the most requested path"),
            hash="1d7e5b3a9c0f6248",
            description=tr("""
Print the number of requests of the path requested most often, then the path, separated by a space
(one path leads: there is no tie):

```
57 /index.html
```
""")
            + hint(tr("""
**Hint 1.** The count per value is in section @@ref:arrays@@, the search of a maximum in section
@@ref:computing@@: here it goes over the elements of the array, in `END`. The `if` and its braces are in
section @@ref:patterns@@.
"""))
            + hint(tr("""
**Hint 2.**

- When a count is larger than the largest one so far, keep **two** things: the count and its path.
- The right number with a wrong path: the `if` has no braces, and only its first statement depends on
  the test.
- Several lines of output: the `print` is in the loop. It goes after it.
- To compare: `awk '{ print $7 }' /var/log/nginx/access.log | sort | uniq -c | sort -nr | head -n 3`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/awk/top-page.awk`:

```
{program}```

then `awk-check top-page`.
""").format(program=sol("top-page")), level=3)
            + instructor(tr("""
**Solution.** The counts, then the largest one in `END` (`most` starts at 0, and every count is at least
1):

```
{program}```
""").format(program=sol("top-page"))),
        )
        element("top-page", part3, tr("top-page.awk: the most requested path"))
        self.question_dummy(
            section=self.section(1),
            title=tr("daily-visitors.awk: the visitors of each day"),
            hash="8a5c3e1f07b9d264",
            description=tr("""
Print each day, as the log writes it, with its number of **different** client addresses (its visitors),
separated by a space:

```
14/Mar/2025 17
```

A client that comes back the same day counts once; a client that comes on two days counts on both.
""")
            + hint(tr("""
**Hint 1.** `substr()` cuts the day out of the date (section @@ref:values@@); counting different
values, with an index made of a pair, is the last example of section @@ref:arrays@@.
"""))
            + hint(tr("""
**Hint 2.**

- `$4` starts with `[`: check the day on its own,
  `awk '{ print substr($4, 2, 11) }' /var/log/nginx/access.log | uniq -c` must give one line per day.
- Two arrays: one remembers the pairs already met, the other one counts the visitors of each day.
- Numbers as large as those of `uniq -c`: you count the requests, not the clients.
- The first day right, the others much too small or missing: the pairs are reduced to the address, and a
  client that comes back another day is not counted again.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/awk/daily-visitors.awk`:

```
{program}```

then `awk-check daily-visitors`.
""").format(program=sol("daily-visitors")), level=3)
            + instructor(tr("""
**Solution.** The day is the characters 2 to 12 of `$4`; a pair (day, address) counts the first time it
is met:

```
{program}```
""").format(program=sol("daily-visitors"))),
        )
        element("daily-visitors", part3, tr("daily-visitors.awk: different clients per day"))

        # =====================================================================
        # Bonus: sorted reports (web)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Sorted reports"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: sorted reports (on web)"),
            hash="b70f2d4c8e6a1359",
            description=tr("""
Section @@ref:sorting@@. Two more programs on the access log of `web`, run as
`awk -f /home/admin/awk/NAME.awk FILE`; here the order of the lines counts.

1. `top-clients.awk`: the **{n}** most active clients, most active first: the number of requests, then
   the address, separated by a space (there is no tie among them; their numbers of requests have one or
   two digits: sort them as numbers): `42 192.0.2.7`.
2. `hourly.awk`: for each hour of the day from `00` to `23`, in this order, the hour on two digits and
   the number of requests made during that hour, all days together; an hour without request is printed
   with 0: `07 12`.
""").format(n=d.top_n)
            + hint(tr("""
**Hint 1.** `print` into a command and the loop on indexes known in advance are in section
@@ref:sorting@@; the hour is cut out of `$4` by `substr()` (section @@ref:values@@) and written on two
digits by `sprintf` (section @@ref:printing@@).
"""))
            + hint(tr("""
**Hint 2.**

- `top-clients.awk`: sort on the first field, numerically, decreasing. With `sort -r` alone the most
  active client is not the first one: `9` comes after `1` in a text. `head` goes in the same command
  string, after a `|`.
- `hourly.awk`: the hours `00` to `09` all at 0 mean that the loop reads `requests[7]` where the log
  gave `requests["07"]`: turn the counter into two digits before you use it as an index.
- `awk-check hourly` expects `03 0` and you print `03` alone: the element is empty, `+ 0` makes a number
  of it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in `/home/admin/awk/top-clients.awk`:

```
{top}```

and in `/home/admin/awk/hourly.awk`:

```
{hourly}```

then `awk-check top-clients hourly`.
""").format(top=sol("top-clients"), hourly=sol("hourly")), level=3)
            + instructor(tr("""
**Solution.** `top-clients.awk` prints into one `sort` (no `close()` needed: nothing comes after):

```
{top}```

`hourly.awk` walks the 24 hours in a counted loop; the index is the hour on two digits, as `substr()`
cuts it from the date:

```
{hourly}```
""").format(top=sol("top-clients"), hourly=sol("hourly"))),
        )
        element("top-clients", bonus, tr("top-clients.awk: the most active clients, sorted"))
        element("hourly", bonus, tr("hourly.awk: the requests of each hour, in order"))


_TRANSLATIONS = {'fr': {
    "awk 1: fields, patterns, computing and arrays": "awk 1 : champs, motifs, calculs et tableaux",
    "**Contents**\n": """**Sommaire**
""",
    "awk, gawk and mawk": "awk, gawk et mawk",
    """

awk reads text **one record at a time** (a line, by default), cuts each record into **fields**, and
runs on it the **rules** of its program. A rule is a **pattern** followed by an **action** between
braces:

```
pattern { action }
```

For each record, every rule whose pattern is true runs its action, in the order of the program. The
program is given on the command line between single quotes, or in a file read with `-f`:

```
awk '$3 > 100 { print $1 }' file1 file2       # the files are read one after the other
ps -eo user,pid,rss | awk 'NR > 1 { print $1 }'   # without a file: the standard input
awk -f prog.awk file                          # the program in a file
```

The single quotes keep the shell away from the `$` and the spaces of the program. In a program file,
`#` starts a comment, and a rule may span several lines (a newline is allowed after `{`, `&&`, `||`
and `,`).

Several implementations exist: **mawk** (small and fast, the `awk` of Debian when nothing else is
installed), **gawk** (GNU awk, the most complete; Debian 13 has gawk 5.2.1) and the "one true awk" of
the BSDs and macOS. On Debian `awk` is a link managed by `update-alternatives`, and installing gawk
makes it the `awk`: `awk --version` tells which one runs (gawk, on the machines of this lab). This
course is POSIX awk, which all of them run, unless it says **gawk**.

One difference bites: gawk reads and writes numbers with a dot whatever the language of the system,
while mawk follows the locale (`LC_NUMERIC`): in a French locale it reads `12.5` as 12 and prints
`9,0`. A script meant for any machine runs `LC_ALL=C awk ...`.
""": """

awk lit du texte **un enregistrement à la fois** (une ligne, par défaut), découpe chaque enregistrement en
**champs** et lui applique les **règles** de son programme. Une règle est un **motif** suivi d'une **action**
entre accolades :

```
motif { action }
```

Pour chaque enregistrement, chaque règle dont le motif est vrai exécute son action, dans l'ordre du programme. Le
programme est donné sur la ligne de commande entre apostrophes, ou dans un fichier lu avec `-f` :

```
awk '$3 > 100 { print $1 }' fichier1 fichier2   # les fichiers sont lus l'un après l'autre
ps -eo user,pid,rss | awk 'NR > 1 { print $1 }'   # sans fichier : l'entrée standard
awk -f prog.awk fichier                         # le programme dans un fichier
```

Les apostrophes tiennent le shell à l'écart des `$` et des espaces du programme. Dans un fichier de programme, `#`
commence un commentaire, et une règle peut s'étendre sur plusieurs lignes (un saut de ligne est permis après `{`,
`&&`, `||` et `,`).

Il en existe plusieurs implémentations : **mawk** (petit et rapide, l'`awk` de Debian quand rien d'autre n'est
installé), **gawk** (GNU awk, le plus complet ; Debian 13 a gawk 5.2.1) et le « one true awk » des BSD et de
macOS. Sous Debian, `awk` est un lien géré par `update-alternatives`, et installer gawk en fait l'`awk` :
`awk --version` indique lequel s'exécute (gawk, sur les machines de ce TP). Ce cours traite de l'awk POSIX, que
tous exécutent, sauf quand il précise **gawk**.

Une différence piège souvent : gawk lit et écrit les nombres avec un point quelle que soit la langue du système,
alors que mawk suit la locale (`LC_NUMERIC`) : dans une locale française, il lit `12.5` comme 12 et affiche
`9,0`. Un script destiné à n'importe quelle machine lance `LC_ALL=C awk ...`.
""",
    "Records and fields": "Enregistrements et champs",
    """

| variable | meaning |
|----------|---------|
| `$0` | the whole record (the current line) |
| `$1`, `$2`... | the fields; `$NF` is the last one, `$(NF-1)` the one before |
| `NF` | the number of fields of the record |
| `NR` | the number of the record, counted over all the files |
| `FNR` | the number of the record in the current file |
| `FILENAME` | the name of the current file |
| `FS` | the field separator (set it with `-F` on the command line) |
| `OFS` | what `print` writes between its arguments (a space) |

By default the fields are separated by **runs of blanks** (spaces and tabs), and the blanks at the
beginning and at the end of the line are ignored: `"  a   b<TAB>c "` has three fields. Any other
single-character separator is taken literally, and two separators in a row make an **empty field**:
with `-F:`, `a::c:` has four fields, the second and the fourth empty.

```
awk -F: '{ print $1, $3 }' /etc/group            # the name and the GID of each group
awk -F, 'NR > 1 { print $2 }' table.csv          # the 2nd column of a simple CSV, header line skipped
awk -F'\\t' '{ print $NF }' file.tsv              # the last column of a tab-separated file
awk 'BEGIN { FS = ":" } { print $1 }' /etc/group  # FS set in the program: the same as -F:
```

A separator of several characters is a regular expression: `-F'[,;]'` cuts at each comma and at each
semicolon.

Assigning a field rebuilds `$0` with `OFS` between the fields (`$1 = $1` rebuilds it without changing
anything else: a way to change the separator); assigning a field beyond `NF` adds fields:

```
echo 'a b c' | awk '{ $2 = "X"; print }'                         # a X c
echo 'a b c' | awk '{ $5 = "e"; print; print NF }'               # a b c  e (the 4th field empty), then 5
awk 'BEGIN { FS = ":"; OFS = " | " } { $1 = $1; print }' /etc/group   # root | x | 0 |
```

The records are lines because the record separator `RS` is a newline (the lab awk 2 changes it); `print` ends
what it writes with `ORS`, a newline too.
""": """

| variable | signification |
|----------|---------|
| `$0` | l'enregistrement entier (la ligne courante) |
| `$1`, `$2`... | les champs ; `$NF` est le dernier, `$(NF-1)` l'avant-dernier |
| `NF` | le nombre de champs de l'enregistrement |
| `NR` | le numéro de l'enregistrement, compté sur l'ensemble des fichiers |
| `FNR` | le numéro de l'enregistrement dans le fichier courant |
| `FILENAME` | le nom du fichier courant |
| `FS` | le séparateur de champs (fixez-le avec `-F` sur la ligne de commande) |
| `OFS` | ce que `print` écrit entre ses arguments (une espace) |

Par défaut, les champs sont séparés par des **suites de blancs** (espaces et tabulations), et les blancs du début
et de la fin de la ligne sont ignorés : `"  a   b<TAB>c "` a trois champs. Tout autre séparateur d'un seul
caractère est pris littéralement, et deux séparateurs à la suite forment un **champ vide** : avec `-F:`, `a::c:` a
quatre champs, le deuxième et le quatrième vides.

```
awk -F: '{ print $1, $3 }' /etc/group            # le nom et le GID de chaque groupe
awk -F, 'NR > 1 { print $2 }' table.csv          # la 2e colonne d'un CSV simple, ligne d'en-tête sautée
awk -F'\\t' '{ print $NF }' fichier.tsv           # la dernière colonne d'un fichier séparé par des tabulations
awk 'BEGIN { FS = ":" } { print $1 }' /etc/group  # FS fixé dans le programme : comme -F:
```

Un séparateur de plusieurs caractères est une expression régulière : `-F'[,;]'` coupe à chaque virgule et à
chaque point-virgule.

Affecter un champ reconstruit `$0` avec `OFS` entre les champs (`$1 = $1` le reconstruit sans rien changer
d'autre : une façon de changer le séparateur) ; affecter un champ au-delà de `NF` ajoute des champs :

```
echo 'a b c' | awk '{ $2 = "X"; print }'                         # a X c
echo 'a b c' | awk '{ $5 = "e"; print; print NF }'               # a b c  e (le 4e champ vide), puis 5
awk 'BEGIN { FS = ":"; OFS = " | " } { $1 = $1; print }' /etc/group   # root | x | 0 |
```

Les enregistrements sont des lignes parce que le séparateur d'enregistrements `RS` est un saut de ligne (le TP
awk 2 le change) ; `print` termine ce qu'il écrit par `ORS`, un saut de ligne lui aussi.
""",
    "Patterns and actions": "Motifs et actions",
    """

| pattern | the action runs |
|---------|-----------------|
| (none) | for every record |
| `BEGIN` | once, before the first record is read |
| `END` | once, after the last record |
| `/regex/` | when the record matches the regular expression |
| `$3 ~ /regex/`, `$3 !~ /regex/` | when the field matches it (does not match it) |
| an expression: `$3 > 100`, `NF == 0`, `$1 == "root"` | when it is true: a number other than 0, a string other than `""` |
| `p1 && p2`, `p1 || p2`, `!p` | when both are true, when one is, when it is false |
| `start, end` | from a record where `start` is true to the next record where `end` is true, both included, then again at the next `start` (a **range**) |

A rule without a pattern runs on every record; a rule without an action prints the record (as
`{ print }`, which is `{ print $0 }`):

```
awk 'NF == 0' notes.txt                           # the empty lines (or made of blanks)
awk '!/^#/' /etc/fstab                            # the lines that do not start with #
awk '$1 == "Port"' /etc/ssh/sshd_config           # the line of the Port directive
awk '/^-----BEGIN/, /^-----END/' bundle.pem       # every certificate of a bundle, its two marks included
```

In an action, `next` ends the work on the current record and goes to the next one (`/^#/ { next }`
first in a program skips the comments for every later rule); `exit` stops reading: the `END` rules still
run, and `exit 3` makes 3 the exit status of awk.

An action is a list of **statements**, one per line or separated by `;`; braces group several statements
where one is expected:

| statement | runs |
|-----------|------|
| `if (condition) s1 else s2` | `s1` when the condition is true, else `s2` (the `else` part may be left out) |
| `while (condition) s` | `s` again and again, as long as the condition is true |
| `for (i = 1; i <= NF; i++) s` | `s` once per value of a counter: a start, a test before each turn, a step after it (here every field) |
| `for (k in a) s` | `s` for each index of an array (section @@ref:arrays@@) |

```
{
    if ($3 > 100) {             # two statements: braces
        big++
        print "big:", $1
    } else
        small++
    for (i = 1; i <= NF; i++)   # every field of the record
        if ($i ~ /^[0-9]+$/)
            numbers++
}
```

The **regular expressions** are extended ones (as `grep -E`): `.` any character, `*` `+` `?` the
previous item repeated, `^` and `$` the start and the end of the text tested, `[0-9]` a character of a
set, `[^,]` a character out of it, `(ab|cd)` an alternative, `\\.` a literal dot, `\\/` a slash inside
`/.../`. A regex matches **anywhere** in the text tested: `/root/` is true for `chroot`; anchor it
(`$1 ~ /^root$/`) or compare the field (`$1 == "root"`).

In a range, the end pattern is tested from the start record on: make both patterns precise, else
another record ends the range too early, or another one starts it too soon.
""": """

| motif | l'action s'exécute |
|---------|-----------------|
| (aucun) | pour chaque enregistrement |
| `BEGIN` | une fois, avant la lecture du premier enregistrement |
| `END` | une fois, après le dernier enregistrement |
| `/regex/` | quand l'enregistrement correspond à l'expression régulière |
| `$3 ~ /regex/`, `$3 !~ /regex/` | quand le champ y correspond (n'y correspond pas) |
| une expression : `$3 > 100`, `NF == 0`, `$1 == "root"` | quand elle est vraie : un nombre autre que 0, une chaîne autre que `""` |
| `p1 && p2`, `p1 || p2`, `!p` | quand les deux sont vrais, quand l'un l'est, quand il est faux |
| `début, fin` | d'un enregistrement où `début` est vrai jusqu'au prochain enregistrement où `fin` est vrai, tous deux compris, puis de nouveau au `début` suivant (un **intervalle**) |

Une règle sans motif s'exécute sur chaque enregistrement ; une règle sans action affiche l'enregistrement (comme
`{ print }`, qui est `{ print $0 }`) :

```
awk 'NF == 0' notes.txt                           # les lignes vides (ou faites de blancs)
awk '!/^#/' /etc/fstab                            # les lignes qui ne commencent pas par #
awk '$1 == "Port"' /etc/ssh/sshd_config           # la ligne de la directive Port
awk '/^-----BEGIN/, /^-----END/' bundle.pem       # chaque certificat d'un bundle, ses deux lignes de délimitation comprises
```

Dans une action, `next` termine le travail sur l'enregistrement courant et passe au suivant (`/^#/ { next }` en
tête d'un programme saute les commentaires pour toutes les règles suivantes) ; `exit` arrête la lecture : les
règles `END` s'exécutent quand même, et `exit 3` fait de 3 le code de retour d'awk.

Une action est une liste d'**instructions**, une par ligne ou séparées par `;` ; des accolades regroupent
plusieurs instructions là où une seule est attendue :

| instruction | exécute |
|-------------|---------|
| `if (condition) s1 else s2` | `s1` quand la condition est vraie, sinon `s2` (la partie `else` peut manquer) |
| `while (condition) s` | `s` encore et encore, tant que la condition est vraie |
| `for (i = 1; i <= NF; i++) s` | `s` une fois par valeur d'un compteur : un départ, un test avant chaque tour, un pas après lui (ici, chaque champ) |
| `for (k in a) s` | `s` pour chaque indice d'un tableau (section @@ref:arrays@@) |

```
{
    if ($3 > 100) {             # deux instructions : des accolades
        big++
        print "big:", $1
    } else
        small++
    for (i = 1; i <= NF; i++)   # chaque champ de l'enregistrement
        if ($i ~ /^[0-9]+$/)
            numbers++
}
```

Les **expressions régulières** sont étendues (comme avec `grep -E`) : `.` n'importe quel caractère, `*` `+` `?`
l'élément précédent répété, `^` et `$` le début et la fin du texte testé, `[0-9]` un caractère d'un ensemble,
`[^,]` un caractère hors de l'ensemble, `(ab|cd)` une alternative, `\\.` un point littéral, `\\/` une barre oblique
dans `/.../`. Une expression régulière correspond **n'importe où** dans le texte testé : `/root/` est vraie pour
`chroot` ; ancrez-la (`$1 ~ /^root$/`) ou comparez le champ (`$1 == "root"`).

Dans un intervalle, le motif de fin est testé dès l'enregistrement de début : rendez les deux motifs précis, sinon
un autre enregistrement termine l'intervalle trop tôt, ou un autre encore le fait commencer trop tôt.
""",
    "Variables, numbers and strings": "Variables, nombres et chaînes",
    """

- A variable needs no declaration. Until it is set it is the empty string **and** the number 0:
  `n++` starts at 1, `sum += $2` starts from 0, `list = list " " $1` starts from `""`.
- Numbers are floating-point numbers: `7 / 2` is 3.5, `int(7 / 2)` is 3; `%` is the remainder, `^`
  the power.
- **Concatenation** is writing things side by side: `$1 "-" $2`. So `print $1 $2` glues the two fields,
  while `print $1, $2` puts `OFS` between them.
- Three functions take a string apart: `length(s)` is its number of characters; `substr(s, i, n)` is the
  `n` characters of `s` from position `i` (the first character is at position 1), `substr(s, i)` everything
  from `i` on; `split(s, a, sep)` cuts `s` at each `sep` into `a[1]`, `a[2]`... and returns the number of
  pieces:

```
echo 'Mar 14 06:15:02 web1' | awk '{ print substr($3, 1, 2), length($4) }'    # 06 4
echo '2025-03-14' | awk '{ n = split($1, d, "-"); print n, d[2] }'           # 3 03
```

- A string used as a number gives the number it starts with: `"85%" + 0` is 85, `"12abc" + 0` is 12,
  and `"abc" + 0` or `"-" + 0` is 0.
- A **comparison** is numeric when both sides are numbers, and a field that looks like a number (a
  *numeric string*) counts as a number. Otherwise the two sides are compared as **strings**, character
  by character. So `$3 > 100` is numeric, but `$3 > "100"` compares text, and `"9.5" > "100"` is true
  (`9` comes after `1`). Never quote a number you compare:

```
echo '9.5 10' | awk '{ print ($1 < $2), ($1 < "10") }'      # 1 0
```

- `x == ""` is true for a variable never set: a way to know that a value is the first one.
""": """

- Une variable ne se déclare pas. Tant qu'elle n'a pas reçu de valeur, elle vaut la chaîne vide **et** le nombre 0 :
  `n++` commence à 1, `sum += $2` part de 0, `list = list " " $1` part de `""`.
- Les nombres sont des nombres à virgule flottante : `7 / 2` vaut 3.5, `int(7 / 2)` vaut 3 ; `%` est le reste,
  `^` la puissance.
- La **concaténation** consiste à écrire des éléments côte à côte : `$1 "-" $2`. Ainsi `print $1 $2` colle les
  deux champs, alors que `print $1, $2` met `OFS` entre eux.
- Trois fonctions découpent une chaîne : `length(s)` donne son nombre de caractères ; `substr(s, i, n)` les `n`
  caractères de `s` à partir de la position `i` (le premier caractère est en position 1), `substr(s, i)` tout ce
  qui suit à partir de `i` ; `split(s, a, sep)` coupe `s` à chaque `sep` dans `a[1]`, `a[2]`... et renvoie le
  nombre de morceaux :

```
echo 'Mar 14 06:15:02 web1' | awk '{ print substr($3, 1, 2), length($4) }'    # 06 4
echo '2025-03-14' | awk '{ n = split($1, d, "-"); print n, d[2] }'           # 3 03
```

- Une chaîne utilisée comme nombre donne le nombre par lequel elle commence : `"85%" + 0` vaut 85, `"12abc" + 0`
  vaut 12, et `"abc" + 0` ou `"-" + 0` vaut 0.
- Une **comparaison** est numérique quand les deux côtés sont des nombres, et un champ qui ressemble à un nombre
  (une *chaîne numérique*) compte comme un nombre. Sinon, les deux côtés sont comparés comme des **chaînes**,
  caractère par caractère. Ainsi `$3 > 100` est numérique, mais `$3 > "100"` compare du texte, et `"9.5" > "100"`
  est vrai (`9` vient après `1`). Ne mettez jamais entre guillemets un nombre que vous comparez :

```
echo '9.5 10' | awk '{ print ($1 < $2), ($1 < "10") }'      # 1 0
```

- `x == ""` est vrai pour une variable qui n'a jamais reçu de valeur : une façon de savoir qu'une valeur est la
  première.
""",
    "Printing": "Afficher",
    """

`print a, b` writes its arguments separated by `OFS` and ends with `ORS` (a newline); `print` alone
writes `$0`. A number with a fractional part is printed with 6 significant digits (`OFMT`, `%.6g`), an
integer as an integer.

`printf format, values...` writes the values in a format, like the `printf` of C and of the shell. It
adds **no newline**: write `\\n`.

| in the format | prints |
|---------------|--------|
| `%s` | a string |
| `%d` | an integer (the fractional part is cut) |
| `%.2f` | a number with 2 decimals, rounded |
| `%5d`, `%8.1f` | right-aligned in 5, 8 characters |
| `%-12s` | left-aligned in 12 characters |
| `%05d` | padded with zeros: `00042` |
| `%%` | a `%` sign |

```
awk 'BEGIN { printf "%-8s|%7.2f|%3d%%\\n", "load", 3.14159, 7 }'     # load    |   3.14|  7%
```

`sprintf(format, values...)` returns the text instead of writing it: `label = sprintf("%03d", n)` gives
`007` for 7.
""": """

`print a, b` écrit ses arguments séparés par `OFS` et termine par `ORS` (un saut de ligne) ; `print` seul écrit
`$0`. Un nombre qui a une partie décimale est affiché avec 6 chiffres significatifs (`OFMT`, `%.6g`), un entier
comme un entier.

`printf format, valeurs...` écrit les valeurs selon un format, comme le `printf` du C et du shell. Il n'ajoute
**aucun saut de ligne** : écrivez `\\n`.

| dans le format | affiche |
|---------------|--------|
| `%s` | une chaîne |
| `%d` | un entier (la partie décimale est coupée) |
| `%.2f` | un nombre avec 2 décimales, arrondi |
| `%5d`, `%8.1f` | aligné à droite sur 5, 8 caractères |
| `%-12s` | aligné à gauche sur 12 caractères |
| `%05d` | complété par des zéros : `00042` |
| `%%` | un signe `%` |

```
awk 'BEGIN { printf "%-8s|%7.2f|%3d%%\\n", "load", 3.14159, 7 }'     # load    |   3.14|  7%
```

`sprintf(format, valeurs...)` renvoie le texte au lieu de l'écrire : `label = sprintf("%03d", n)` donne `007`
pour 7.
""",
    "Computing over a file": "Calculer sur un fichier",
    """

The rules of the records build the results, the `END` rule prints them:

```
# load.csv: time,host,load (a header line, then one measure per line)
awk -F, 'NR > 1 { n++; sum += $3 } END { if (n > 0) printf "%d measures, average %.2f\\n", n, sum / n }' load.csv
```

- The **header** of a file is its record 1: `NR > 1` skips it, `FNR > 1` the header of every file.
  Forgotten, it is one more value: its text counts as 0.
- An average divides by a count: make sure it is not 0.
- A **minimum** or a **maximum** starts from the **first value**, not from 0: started at 0, the maximum of
  values that are all below zero stays 0, and the minimum of positive values is 0. Count the values and
  take the first one as it comes:

```
NR > 1 {
    n++
    if (n == 1 || $3 > highest) { highest = $3; when = $1 }   # the first value, or a higher one
}
END { print "highest load", highest, "at", when }
```

- `printf` gives the number of decimals of the result: computations themselves keep every digit.
""": """

Les règles des enregistrements construisent les résultats, la règle `END` les affiche :

```
# load.csv : time,host,load (une ligne d'en-tête, puis une mesure par ligne)
awk -F, 'NR > 1 { n++; sum += $3 } END { if (n > 0) printf "%d measures, average %.2f\\n", n, sum / n }' load.csv
```

- L'**en-tête** d'un fichier est son enregistrement 1 : `NR > 1` le saute, `FNR > 1` saute celui de
  chaque fichier. Oublié, il fait une valeur de plus : son texte compte comme 0.
- Une moyenne divise par un nombre de valeurs : assurez-vous qu'il n'est pas nul.
- Un **minimum** ou un **maximum** part de la **première valeur**, pas de 0 : parti de 0, le maximum de valeurs
  toutes inférieures à zéro reste 0, et le minimum de valeurs positives vaut 0. Comptez les valeurs et prenez la
  première telle qu'elle vient :

```
NR > 1 {
    n++
    if (n == 1 || $3 > highest) { highest = $3; when = $1 }   # la première valeur, ou une plus haute
}
END { print "highest load", highest, "at", when }
```

- `printf` fixe le nombre de décimales du résultat : les calculs eux-mêmes gardent tous les chiffres.
""",
    "Associative arrays": "Tableaux associatifs",
    """

An awk array is a table indexed by **strings** (a number used as index is turned into a string): it
needs no declaration and grows by use, which makes counting and summing per value one line:

```
# the number of processes of each user
ps -eo user= | awk '{ count[$1]++ } END { for (u in count) print u, count[u] }'
# the memory (RSS, in KiB) used by each command, in MiB
ps -eo comm=,rss= | awk '{ kb[$1] += $2 } END { for (c in kb) printf "%s %.1f\\n", c, kb[c] / 1024 }'
```

- `a[k]++`, `a[k] += x`: an element that does not exist yet starts at 0 (or `""`);
- `for (k in a)` gives every index once, **in no defined order** (with gawk the order looks random): sort
  the output when the order matters (section @@ref:sorting@@);
- `(k in a)` tests an index without creating it; merely reading `a[k]` creates the element, empty;
- `delete a[k]` removes an element, `delete a` all of them; `length(a)` is their number (gawk, mawk);
- an index may be **a pair**: `a[x, y]` is the element of index `x SUBSEP y` (`SUBSEP` is a character that
  never appears in text, `"\\034"`); `split(k, part, SUBSEP)` cuts such an index back into `part[1]` and
  `part[2]`.

`!seen[k]++` is true only the first time `k` is met (`seen[k]` is 0 then, and the `++` comes after the
test): the classic way to count **different** values, or to keep the first of identical lines
(`awk '!seen[$0]++' file`). The different ports each source address tried, in a firewall log whose lines
are `time source destination port`:

```
!seen[$2, $4]++ { ports[$2]++ }
END { for (s in ports) print s, ports[s] }
```
""": """

Un tableau awk est une table indexée par des **chaînes** (un nombre utilisé comme indice est converti en
chaîne) : il ne se déclare pas et grandit à l'usage, ce qui fait tenir en une ligne un comptage ou une somme par
valeur :

```
# le nombre de processus de chaque utilisateur
ps -eo user= | awk '{ count[$1]++ } END { for (u in count) print u, count[u] }'
# la mémoire (RSS, en Kio) utilisée par chaque commande, en Mio
ps -eo comm=,rss= | awk '{ kb[$1] += $2 } END { for (c in kb) printf "%s %.1f\\n", c, kb[c] / 1024 }'
```

- `a[k]++`, `a[k] += x` : un élément qui n'existe pas encore part de 0 (ou de `""`) ;
- `for (k in a)` donne chaque indice une fois, **dans un ordre non défini** (avec gawk, l'ordre semble
  aléatoire) : triez la sortie quand l'ordre compte (section @@ref:sorting@@) ;
- `(k in a)` teste un indice sans le créer ; lire `a[k]`, en revanche, suffit à créer l'élément, vide ;
- `delete a[k]` supprime un élément, `delete a` tous les éléments ; `length(a)` est leur nombre (gawk, mawk) ;
- un indice peut être **une paire** : `a[x, y]` est l'élément d'indice `x SUBSEP y` (`SUBSEP` est un caractère
  qui n'apparaît jamais dans du texte, `"\\034"`) ; `split(k, part, SUBSEP)` redécoupe un tel indice en `part[1]`
  et `part[2]`.

`!seen[k]++` n'est vrai que la première fois que `k` est rencontré (`seen[k]` vaut alors 0, et le `++` vient
après le test) : la façon classique de compter des valeurs **différentes**, ou de garder la première de lignes
identiques (`awk '!seen[$0]++' fichier`). Les ports différents essayés par chaque adresse source, dans un journal
de pare-feu dont les lignes sont `heure source destination port` :

```
!seen[$2, $4]++ { ports[$2]++ }
END { for (s in ports) print s, ports[s] }
```
""",
    "Sorting the output": "Trier la sortie",
    """

Since `for (k in a)` follows no order, sort what awk prints:

- outside awk, with `sort` after a pipe: `awk '...' file | sort -k2,2nr | head -n 5` (`-k2,2nr`: on the
  2nd field, numerically, decreasing; a second key, such as `-k1,1`, breaks the ties);
- inside awk, by printing **into a command**: `print ... | "sort -k2,2nr"`. Every `print` to the same
  command string writes into one `sort` process; sort prints when its input ends, at the end of awk or
  at `close("sort -k2,2nr")`. Close it before printing anything that must come after:

```
END {
    for (u in count) print u, count[u] | "sort -k2,2nr"
    close("sort -k2,2nr")
    print "total", NR
}
```

- when the indexes are known, a counted loop walks them in order, missing ones included: for the months of a year,
  `for (m = 1; m <= 12; m++) print m, total[m] + 0` (`+ 0` prints 0 for a month without value);
- **gawk**: `PROCINFO["sorted_in"] = "@val_num_desc"` before a `for (k in a)` makes it walk the elements by
  decreasing values (`"@ind_str_asc"`: by index, as text; `"@ind_num_asc"`: by index, as numbers).
""": """

Comme `for (k in a)` ne suit aucun ordre, triez ce qu'awk affiche :

- hors d'awk, avec `sort` après un tube : `awk '...' fichier | sort -k2,2nr | head -n 5` (`-k2,2nr` : sur le
  2e champ, numériquement, en ordre décroissant ; une seconde clé, comme `-k1,1`, départage les ex aequo) ;
- dans awk, en affichant **dans une commande** : `print ... | "sort -k2,2nr"`. Tous les `print` vers la même
  chaîne de commande écrivent dans un seul processus `sort` ; sort affiche quand son entrée se termine, à la fin
  d'awk ou au `close("sort -k2,2nr")`. Fermez-le avant d'afficher ce qui doit venir après :

```
END {
    for (u in count) print u, count[u] | "sort -k2,2nr"
    close("sort -k2,2nr")
    print "total", NR
}
```

- une boucle à compteur parcourt des indices connus dans leur ordre, y compris ceux qui manquent : pour les mois
  d'une année, `for (m = 1; m <= 12; m++) print m, total[m] + 0` (`+ 0` affiche 0 pour un mois sans valeur) ;
- **gawk** : `PROCINFO["sorted_in"] = "@val_num_desc"` avant un `for (k in a)` lui fait parcourir les éléments par
  valeurs décroissantes (`"@ind_str_asc"` : par indice, comme du texte ; `"@ind_num_asc"` : par indice, comme des
  nombres).
""",
    "Working method": "Méthode de travail",
    """

- Build a program step by step: first print the fields you need (`{ print $4, $7 }`) and check that they
  are the right ones, then add the pattern, then the computation.
- Keep programs in files and run them with `awk -f`: no quoting problem, room for comments.
- Try the cases that break programs: an empty file, a value below zero, a line with fewer fields, two
  equal values.
- On the machines of this lab, `awk-check` runs your programs on the data of the machine and compares
  what they print with the expected output; `awk-check name` checks one program. By hand:
  `awk -f prog.awk data > mine.out; diff mine.out expected.out`.
- `awk --lint -f prog.awk data` (gawk) warns about suspicious constructions; to follow a program, print
  to the error output: `print "debug:", NR, $3 > "/dev/stderr"`.
- An awk that seems to wait is reading its standard input: the name of the file is missing.
""": """

- Construisez un programme pas à pas : affichez d'abord les champs dont vous avez besoin (`{ print $4, $7 }`) et
  vérifiez que ce sont les bons, puis ajoutez le motif, puis le calcul.
- Gardez les programmes dans des fichiers et lancez-les avec `awk -f` : pas de problème de guillemets, et de la
  place pour des commentaires.
- Essayez les cas qui cassent les programmes : un fichier vide, une valeur inférieure à zéro, une ligne avec moins
  de champs, deux valeurs égales.
- Sur les machines de ce TP, `awk-check` lance vos programmes sur les données de la machine et compare ce qu'ils
  affichent avec la sortie attendue ; `awk-check nom` vérifie un seul programme. À la main :
  `awk -f prog.awk data > mine.out; diff mine.out expected.out`.
- `awk --lint -f prog.awk data` (gawk) signale les constructions suspectes ; pour suivre un programme, affichez
  sur la sortie d'erreur : `print "debug:", NR, $3 > "/dev/stderr"`.
- Un awk qui semble attendre lit son entrée standard : il manque le nom du fichier.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | awk |
|------|-----|
| some columns | `{ print $1, $3 }` |
| another separator | `-F:` or `BEGIN { FS = ":" }`, and `OFS` for the output |
| the last field | `$NF` |
| skip a header, empty lines, comments | `NR > 1`, `NF == 0 { next }`, `/^#/ { next }` |
| lines between two marks | `/start/, /end/` |
| a condition on a field | `$3 > 100`, `$7 == "/bin/sh"`, `$2 ~ /^web/` |
| tests and loops | `if (...) ... else ...`, `while (...)`, `for (i = 1; i <= NF; i++)` |
| a part of a string | `substr($3, 1, 2)`, `split($1, d, "-")`, `length($1)` |
| count, sum, average | `n++`, `s += $3`, `END { print s / n }` |
| a minimum, a maximum | `if (n == 1 || $3 > max) max = $3` |
| formatted output | `printf "%-10s %6.1f\\n", $1, $2` |
| count per value | `c[$1]++` then `END { for (k in c) print k, c[k] }` |
| different values | `!seen[$1]++` |
| sorted output | `... | "sort -k2,2nr"` and `close()`, or `| sort` after awk |
""": """

| but | awk |
|------|-----|
| quelques colonnes | `{ print $1, $3 }` |
| un autre séparateur | `-F:` ou `BEGIN { FS = ":" }`, et `OFS` pour la sortie |
| le dernier champ | `$NF` |
| sauter un en-tête, les lignes vides, les commentaires | `NR > 1`, `NF == 0 { next }`, `/^#/ { next }` |
| les lignes entre deux marques | `/start/, /end/` |
| une condition sur un champ | `$3 > 100`, `$7 == "/bin/sh"`, `$2 ~ /^web/` |
| des tests et des boucles | `if (...) ... else ...`, `while (...)`, `for (i = 1; i <= NF; i++)` |
| une partie d'une chaîne | `substr($3, 1, 2)`, `split($1, d, "-")`, `length($1)` |
| compter, additionner, faire une moyenne | `n++`, `s += $3`, `END { print s / n }` |
| un minimum, un maximum | `if (n == 1 || $3 > max) max = $3` |
| une sortie formatée | `printf "%-10s %6.1f\\n", $1, $2` |
| compter par valeur | `c[$1]++` puis `END { for (k in c) print k, c[k] }` |
| les valeurs différentes | `!seen[$1]++` |
| une sortie triée | `... | "sort -k2,2nr"` et `close()`, ou `| sort` après awk |
""",
    "Part 1: solution (the four programs of server).": "Partie 1 : solution (les quatre programmes de la machine server).",
    "Part 2: solution (the three programs of sensors).": "Partie 2 : solution (les trois programmes de la machine sensors).",
    "Part 3: solution (the four programs of web).": "Partie 3 : solution (les quatre programmes de la machine web).",
    "Bonus: solution (the two sorted reports of web).": "Bonus : solution (les deux rapports triés de la machine web).",
    "Reference solution: every program of every part and of the bonus.": "Solution de référence : tous les programmes de toutes les parties et du bonus.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

This lab never needs root: your programs go in your own home directory. Nobody can log in as root here: its
password is locked.

In each part you write **awk programs**, in files of `/home/admin/awk` on the machine of the part:

| machine | address | data | programs |
|---------|---------|------|----------|
| `server` | {server} | `/etc/passwd`, `/etc/hosts`, `/var/log/jobs.log` | part 1: `humans.awk`, `logins.awk`, `hosts.awk`, `job.awk` |
| `sensors` | {sensors} | `/var/lib/sensors/readings.csv`, `/var/lib/sensors/freezer.csv` | part 2: `stats.awk`, `alerts.awk`, `fahrenheit.awk` |
| `web` | {web} | `/var/log/nginx/access.log` | part 3: `per-client.awk`, `bytes-per-status.awk`, `top-page.awk`, `daily-visitors.awk`; bonus: `top-clients.awk`, `hourly.awk` |

Each question gives the command line of the program, the exact output it must print and the cases it
must handle. On each machine, `awk-check` runs your programs on the data of the machine and compares
what they print with the expected output (in `/home/admin/awk/expected`); `awk-check humans` checks one
program.

The evaluation does not use these data: it runs each program on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. A
program gets its points when both outputs are right, half of them when one is. Write what the question
describes, not a program that only fits the data of the machine.

The values of your session: the job of `job.awk` is `{job}`; the thresholds of `alerts.awk` are
{hot} °C and {dry} %; `top-clients.awk` keeps the {n} most active clients.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Ce TP n'a jamais besoin de root : vos programmes vont dans votre répertoire personnel. Personne ne peut se
connecter en root ici : son mot de passe est verrouillé.

Dans chaque partie, vous écrivez des **programmes awk**, dans des fichiers de `/home/admin/awk` sur la machine de
la partie :

| machine | adresse | données | programmes |
|---------|---------|------|----------|
| `server` | {server} | `/etc/passwd`, `/etc/hosts`, `/var/log/jobs.log` | partie 1 : `humans.awk`, `logins.awk`, `hosts.awk`, `job.awk` |
| `sensors` | {sensors} | `/var/lib/sensors/readings.csv`, `/var/lib/sensors/freezer.csv` | partie 2 : `stats.awk`, `alerts.awk`, `fahrenheit.awk` |
| `web` | {web} | `/var/log/nginx/access.log` | partie 3 : `per-client.awk`, `bytes-per-status.awk`, `top-page.awk`, `daily-visitors.awk` ; bonus : `top-clients.awk`, `hourly.awk` |

Chaque question donne la ligne de commande du programme, la sortie exacte qu'il doit afficher et les cas qu'il
doit traiter. Sur chaque machine, `awk-check` lance vos programmes sur les données de la machine et compare ce
qu'ils affichent avec la sortie attendue (dans `/home/admin/awk/expected`) ; `awk-check humans` vérifie un seul
programme.

L'évaluation n'utilise pas ces données : elle lance chaque programme sur **deux autres fichiers du même format**,
écrits pour l'évaluation et supprimés ensuite, qui contiennent les cas que nomme la question. Un programme obtient
ses points quand les deux sorties sont justes, la moitié quand une seule l'est. Écrivez ce que décrit la question,
pas un programme qui ne convient qu'aux données de la machine.

Les valeurs de votre instance : la tâche suivie par `job.awk` est `{job}` ; les seuils d'`alerts.awk` sont
{hot} °C et {dry} % ; `top-clients.awk` garde les {n} clients les plus actifs.
""",
    """
**For the instructor.** Each question ends with its reference program, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the programs of one part into
`/home/admin/awk` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per kind of data into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the
cases each question names), runs every program on both with `timeout 5 awk -f`, compares the output with
the Python reference of the lab (in any order for `per-client`, `bytes-per-status` and
`daily-visitors`) and removes the directory. `initial` reads `/etc/passwd` of `server` back to write the
expected outputs that `awk-check` uses for `humans` and `logins`.
""": """
**Pour l'enseignant.** Chaque question se termine par son programme de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les programmes d'une partie dans
`/home/admin/awk` de sa machine, `final` les écrit tous. Chaque évaluation lance un test par machine : il écrit deux
entrées cachées par type de données dans `/tmp/sre-check.XXXXXX` (tirées des données du projet, avec les cas que
nomme chaque question), lance chaque programme sur les deux avec `timeout 5 awk -f`, compare la sortie avec la
référence Python du TP (dans n'importe quel ordre pour `per-client`, `bytes-per-status` et `daily-visitors`) et
supprime le répertoire. `initial` relit le `/etc/passwd` de `server` pour écrire les sorties attendues
qu'`awk-check` utilise pour `humans` et `logins`.
""",
    "Part 1 - Records, fields and patterns": "Partie 1 - Enregistrements, champs et motifs",
    "Records, fields and patterns (on server)": "Enregistrements, champs et motifs (sur server)",
    """
Sections @@ref:fields@@ and @@ref:patterns@@ of the Informations tab. On `server`, write the four
programs below in `/home/admin/awk`, then check them with `awk-check`. The data of `server` are its own
`/etc/passwd`, `/etc/hosts` and `/var/log/jobs.log`.
""": """
Sections @@ref:fields@@ et @@ref:patterns@@ de l'onglet Informations. Sur `server`, écrivez les quatre
programmes ci-dessous dans `/home/admin/awk`, puis vérifiez-les avec `awk-check`. Les données de `server` sont ses
propres `/etc/passwd`, `/etc/hosts` et `/var/log/jobs.log`.
""",
    """
**Hint 1.** How a program is written in a file and run with `-f` is in section @@ref:awk@@; the
separator in section @@ref:fields@@; the tests, `next` and the ranges in section @@ref:patterns@@; how
to build a program step by step in section @@ref:method@@.
""": """
**Indice 1.** La façon d'écrire un programme dans un fichier et de le lancer avec `-f` est dans la
section @@ref:awk@@ ; le séparateur dans la section @@ref:fields@@ ; les tests, `next` et les
intervalles dans la section @@ref:patterns@@ ; la construction d'un programme pas à pas dans la section
@@ref:method@@.
""",
    """
**Hint 2.**

- The file holds the rules only: neither the word `awk`, nor the single quotes
  (`invalid char ''' in expression`), nor the name of the data file.
- The command lines of the questions have no `-F`: the separator of `/etc/passwd` is set in the program,
  in a `BEGIN` rule.
- Read what `awk-check` prints: `missing (write …)` names the file it looks for; under `DIFFERENT`, the
  lines with `-` are expected and not in your output, the lines with `+` are yours and not expected.
""": """
**Indice 2.**

- Le fichier ne contient que les règles : ni le mot `awk`, ni les apostrophes
  (`invalid char ''' in expression`), ni le nom du fichier de données.
- Les lignes de commande des questions n'ont pas de `-F` : le séparateur de `/etc/passwd` se fixe dans
  le programme, dans une règle `BEGIN`.
- Lisez ce qu'affiche `awk-check` : `missing (write …)` donne le nom du fichier cherché ; sous
  `DIFFERENT`, les lignes en `-` sont attendues et absentes de votre sortie, les lignes en `+` sont de
  vous et ne sont pas attendues.
""",
    """
**Hint 3.** The frame of a program (a rule you do not need is left out):

```
BEGIN { FS = ":" }
$1 == "root" { print $1, $7 }
END { print NR, "lines read" }
```

On `server`, look at a program on the data of the machine, then check it:

```
awk -f /home/admin/awk/humans.awk /etc/passwd
awk -f /home/admin/awk/hosts.awk /etc/hosts
awk-check
```
""": """
**Indice 3.** L'ossature d'un programme (une règle inutile ne s'écrit pas) :

```
BEGIN { FS = ":" }
$1 == "root" { print $1, $7 }
END { print NR, "lines read" }
```

Sur `server`, regardez un programme sur les données de la machine, puis vérifiez-le :

```
awk -f /home/admin/awk/humans.awk /etc/passwd
awk -f /home/admin/awk/hosts.awk /etc/hosts
awk-check
```
""",
    """
**For the instructor.** The hidden inputs of `server`: two passwd files (`humans`, `logins`), two hosts
files (`hosts`), two job logs (`job`: one night, then two nights).
""": """
**Pour l'enseignant.** Les entrées cachées de `server` : deux fichiers passwd (`humans`, `logins`), deux fichiers
hosts (`hosts`), deux journaux de tâches (`job` : une nuit, puis deux nuits).
""",
    "humans.awk: the accounts of people": "humans.awk : les comptes des personnes",
    """
Command: `awk -f /home/admin/awk/humans.awk FILE`, where `FILE` has the format of `/etc/passwd`: seven fields
separated by `:`, the third one the UID, the sixth one the home directory.

Print the login and the home directory, separated by a space, of every account whose UID is between
{low} and {high}, both included (the accounts of people on Debian: `UID_MIN` and `UID_MAX` of
`/etc/login.defs`), in the order of the file:

```
zoe /home/zoe
```

The files of the evaluation have accounts of UID 999, 1000, 60000 or 59999, 60001 and 65534
(`nobody`), and comments (fifth field) with spaces.
""": """
Commande : `awk -f /home/admin/awk/humans.awk FICHIER`, où `FICHIER` a le format de `/etc/passwd` : sept champs
séparés par `:`, le troisième étant l'UID, le sixième le répertoire personnel.

Affichez l'identifiant et le répertoire personnel, séparés par une espace, de chaque compte dont l'UID est compris
entre {low} et {high}, bornes incluses (les comptes des personnes sous Debian : `UID_MIN` et `UID_MAX` de
`/etc/login.defs`), dans l'ordre du fichier :

```
zoe /home/zoe
```

Les fichiers de l'évaluation ont des comptes d'UID 999, 1000, 60000 ou 59999, 60001 et 65534 (`nobody`), et des
commentaires (cinquième champ) contenant des espaces.
""",
    """
**Hint 1.** `FS` is in the table of section @@ref:fields@@, a condition made of two tests in the first
table of section @@ref:patterns@@, and the way awk compares a field with a number in section
@@ref:values@@.
""": """
**Indice 1.** `FS` est dans le tableau de la section @@ref:fields@@, une condition faite de deux tests
dans le premier tableau de la section @@ref:patterns@@, et la façon dont awk compare un champ à un
nombre dans la section @@ref:values@@.
""",
    """
**Hint 2.**

- Nothing is printed: the separator is not set in the program, and `$3` is not the UID.
- `bin`, `sys` and other accounts with a small UID are printed: a limit is between quotes, and the UIDs
  are compared as text.
- The login and the directory are glued together: the comma of `print` is missing.
- On `server`, the account `mirror` has the UID 60000 and `archive` the UID 60001: the first one must be
  in your output, the second one not.
""": """
**Indice 2.**

- Rien ne s'affiche : le séparateur n'est pas fixé dans le programme, et `$3` n'est pas l'UID.
- `bin`, `sys` et d'autres comptes de petit UID s'affichent : une limite est entre guillemets, et les
  UID sont comparés comme du texte.
- Le nom et le répertoire sont collés : il manque la virgule de `print`.
- Sur `server`, le compte `mirror` a l'UID 60000 et `archive` l'UID 60001 : le premier doit être dans
  votre sortie, pas le second.
""",
    """
**Hint 3.** On `server`, in `/home/admin/awk/humans.awk`:

```
{program}```

then `awk-check humans`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/awk/humans.awk` :

```
{program}```

puis `awk-check humans`.
""",
    """
**Solution.** The separator is set in the program (the grader passes no `-F`); the third field is a
numeric string, compared as a number:

```
{program}```
""": """
**Solution.** Le séparateur est fixé dans le programme (l'évaluation ne passe pas de `-F`) ; le troisième champ
est une chaîne numérique, comparée comme un nombre :

```
{program}```
""",
    "logins.awk: who can open a session": "logins.awk : qui peut ouvrir une session",
    """
Command: `awk -f /home/admin/awk/logins.awk FILE`, `FILE` in the format of `/etc/passwd` (the seventh field is
the shell).

Print the login and the shell, separated by a space, of every account that can open a session: its
shell is none of `/usr/sbin/nologin`, `/sbin/nologin` and `/bin/false`. An **empty** shell field means
`/bin/sh` (the system uses it then): print `/bin/sh` for such an account. In the order of the file:

```
root /bin/bash
```

The files of the evaluation have the three refused shells, other shells such as `/bin/sync`, and empty
shell fields.
""": """
Commande : `awk -f /home/admin/awk/logins.awk FICHIER`, `FICHIER` au format de `/etc/passwd` (le septième champ est le
shell).

Affichez l'identifiant et le shell, séparés par une espace, de chaque compte qui peut ouvrir une session : son
shell n'est ni `/usr/sbin/nologin`, ni `/sbin/nologin`, ni `/bin/false`. Un champ de shell **vide** signifie
`/bin/sh` (le système l'utilise alors) : affichez `/bin/sh` pour un tel compte. Dans l'ordre du fichier :

```
root /bin/bash
```

Les fichiers de l'évaluation ont les trois shells refusés, d'autres shells comme `/bin/sync`, et des champs de
shell vides.
""",
    """
**Hint 1.** Comparing a field with a string, `||` and `next` are in section @@ref:patterns@@; the
empty field between two separators in section @@ref:fields@@, and the test of an empty value in section
@@ref:values@@.
""": """
**Indice 1.** La comparaison d'un champ à une chaîne, `||` et `next` sont dans la section
@@ref:patterns@@ ; le champ vide entre deux séparateurs dans la section @@ref:fields@@, et le test d'une
valeur vide dans la section @@ref:values@@.
""",
    """
**Hint 2.**

- Two rules are enough: the first one drops the refused accounts with `next`, the second one prints the
  others.
- `/usr/sbin/nologin` and `/sbin/nologin` are two different strings: `$7 == "/usr/sbin/nologin"` alone
  lets the account `scanner` through.
- `awk -F: '$7 == ""' /etc/passwd` shows the account of `server` whose shell is empty. If `awk-check`
  expects `/bin/sh` for it and you print its login alone, the empty field is not replaced: copy `$7`
  into a variable, then change the variable when it is empty.
""": """
**Indice 2.**

- Deux règles suffisent : la première écarte les comptes refusés avec `next`, la seconde affiche les
  autres.
- `/usr/sbin/nologin` et `/sbin/nologin` sont deux chaînes différentes : `$7 == "/usr/sbin/nologin"`
  seul laisse passer le compte `scanner`.
- `awk -F: '$7 == ""' /etc/passwd` montre le compte de `server` dont le shell est vide. Si `awk-check`
  attend `/bin/sh` pour lui et que vous n'affichez que son nom, le champ vide n'est pas remplacé :
  copiez `$7` dans une variable, puis changez la variable quand elle est vide.
""",
    """
**Hint 3.** On `server`, in `/home/admin/awk/logins.awk`:

```
{program}```

then `awk-check logins`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/awk/logins.awk` :

```
{program}```

puis `awk-check logins`.
""",
    """
**Solution.** The refused shells are skipped first with `next`; an empty `$7` is replaced in a variable
(`$7 !~ /nologin$|^\\/bin\\/false$/` is another way to write the test):

```
{program}```
""": """
**Solution.** Les shells refusés sont d'abord sautés avec `next` ; un `$7` vide est remplacé dans une variable
(`$7 !~ /nologin$|^\\/bin\\/false$/` est une autre façon d'écrire le test) :

```
{program}```
""",
    "logins.awk: the accounts that can open a session": "logins.awk : les comptes qui peuvent ouvrir une session",
    "hosts.awk: the entries of a hosts file": "hosts.awk : les entrées d'un fichier hosts",
    """
Command: `awk -f /home/admin/awk/hosts.awk FILE`, `FILE` in the format of `/etc/hosts`: an address, the
canonical name of the machine, then any number of aliases, separated by spaces or tabs. Comment lines
start with `#`, maybe after blanks, and some lines are empty or made of blanks only.

For each entry, print its name, its address and its number of aliases, separated by a space, in the
order of the file:

```
mail.example.com 192.0.2.25 2
```

The files of the evaluation have tabs and runs of spaces between the fields, an entry indented by
blanks, indented comments, lines of blanks, IPv6 entries and entries without alias.
""": """
Commande : `awk -f /home/admin/awk/hosts.awk FICHIER`, `FICHIER` au format de `/etc/hosts` : une adresse, le nom
canonique de la machine, puis un nombre quelconque d'alias, séparés par des espaces ou des tabulations. Les lignes
de commentaire commencent par `#`, éventuellement après des blancs, et certaines lignes sont vides ou faites
uniquement de blancs.

Pour chaque entrée, affichez son nom, son adresse et son nombre d'alias, séparés par une espace, dans l'ordre du
fichier :

```
mail.example.com 192.0.2.25 2
```

Les fichiers de l'évaluation ont des tabulations et des suites d'espaces entre les champs, une entrée indentée
par des blancs, des commentaires indentés, des lignes de blancs, des entrées IPv6 et des entrées sans alias.
""",
    """
**Hint 1.** What the default separator does with the blanks, and `NF`, are in section @@ref:fields@@;
the test of a field with a regular expression, `^` and `next` in section @@ref:patterns@@.
""": """
**Indice 1.** Ce que le séparateur par défaut fait des blancs, et `NF`, sont dans la section
@@ref:fields@@ ; le test d'un champ par une expression régulière, `^` et `next` dans la section
@@ref:patterns@@.
""",
    """
**Hint 2.**

- Do not set `FS`: the default separator already accepts tabs, runs of spaces and blanks at the start of
  the line.
- A line such as `servers # 4` in your output is an indented comment: `/^#/` looks at the first
  character of the line, blanks included. Test the first **field**.
- A line that holds only `-2` is a line without any field: skip the lines whose `NF` is 0.
- The aliases are what is left of the fields once the address and the name are taken away: no loop is
  needed.
""": """
**Indice 2.**

- Ne fixez pas `FS` : le séparateur par défaut accepte déjà les tabulations, les suites d'espaces et les
  blancs du début de la ligne.
- Une ligne comme `servers # 4` dans votre sortie est un commentaire indenté : `/^#/` regarde le premier
  caractère de la ligne, blancs compris. Testez le premier **champ**.
- Une ligne qui ne contient que `-2` est une ligne sans aucun champ : sautez les lignes dont `NF` vaut
  0.
- Les alias sont ce qui reste des champs une fois l'adresse et le nom retirés : aucune boucle n'est
  nécessaire.
""",
    """
**Hint 3.** On `server`, in `/home/admin/awk/hosts.awk`:

```
{program}```

then `awk-check hosts`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/awk/hosts.awk` :

```
{program}```

puis `awk-check hosts`.
""",
    """
**Solution.** With the default separator the blanks around and between the fields do not count, so an
indented comment has `#` at the start of `$1`, and a line of blanks has no field:

```
{program}```
""": """
**Solution.** Avec le séparateur par défaut, les blancs autour des champs et entre eux ne comptent pas, si bien
qu'un commentaire indenté a `#` au début de `$1` et qu'une ligne de blancs n'a aucun champ :

```
{program}```
""",
    "job.awk: the runs of a job": "job.awk : les exécutions d'une tâche",
    """
Command: `awk -f /home/admin/awk/job.awk FILE`, `FILE` in the format of `/var/log/jobs.log`: lines
`DATE TIME job NAME started`, `DATE TIME job NAME: message` and `DATE TIME job NAME finished status=N`.

Print, as they are, every line from the line where the job `{job}` starts to the line where it finishes,
both included, for every run of the job in the file. Other jobs write to the same log, also while
`{job}` runs, and one of them is called `{job}-check`.

The files of the evaluation have one run of `{job}`, then two; another job finishes while `{job}` runs,
and `{job}-check` runs before it.
""": """
Commande : `awk -f /home/admin/awk/job.awk FICHIER`, `FICHIER` au format de `/var/log/jobs.log` : des lignes
`DATE HEURE job NOM started`, `DATE HEURE job NOM: message` et `DATE HEURE job NOM finished status=N`.

Affichez, telles quelles, toutes les lignes depuis celle où la tâche `{job}` démarre jusqu'à celle où elle se
termine, toutes deux comprises, pour chaque exécution de la tâche dans le fichier. D'autres tâches écrivent dans
le même journal, y compris pendant que `{job}` s'exécute, et l'une d'elles s'appelle `{job}-check`.

Les fichiers de l'évaluation ont une exécution de `{job}`, puis deux ; une autre tâche se termine pendant que
`{job}` s'exécute, et `{job}-check` s'exécute avant `{job}`.
""",
    """
**Hint 1.** The pattern `start, end` (a range) is in the first table of section @@ref:patterns@@, and
what makes it start too soon or end too early in the last paragraph of the same section.
""": """
**Indice 1.** Le motif `début, fin` (un intervalle) est dans le premier tableau de la section
@@ref:patterns@@, et ce qui le fait commencer trop tôt ou finir trop tôt dans le dernier paragraphe de
la même section.
""",
    """
**Hint 2.**

- Number the fields of a line of the log: the word `job` is `$3`, the name of the job `$4`, `started` or
  `finished` `$5`.
- Compare `$4` with `==`: the regular expression `/{job}/` is also true for the lines of `{job}-check`,
  and `awk-check` then shows lines of this other job with `+`.
- The end of the range must name the job as well: with `/finished/` alone the range stops at the end of
  another job, and the last lines of `{job}` are missing (`-`).
- A range starts again by itself at the next `started`: no `exit`, and no counter of runs.
""": """
**Indice 2.**

- Numérotez les champs d'une ligne du journal : le mot `job` est `$3`, le nom de la tâche `$4`,
  `started` ou `finished` `$5`.
- Comparez `$4` avec `==` : l'expression régulière `/{job}/` est vraie aussi pour les lignes de
  `{job}-check`, et `awk-check` montre alors des lignes de cette autre tâche en `+`.
- La fin de l'intervalle doit elle aussi nommer la tâche : avec `/finished/` seul, l'intervalle s'arrête
  à la fin d'une autre tâche, et les dernières lignes de `{job}` manquent (`-`).
- Un intervalle recommence de lui-même au `started` suivant : ni `exit`, ni compteur d'exécutions.
""",
    """
**Hint 3.** On `server`, in `/home/admin/awk/job.awk`, a single rule, without an action:

```
{program}```

then `awk-check job`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/awk/job.awk`, une seule règle, sans action :

```
{program}```

puis `awk-check job`.
""",
    """
**Solution.** A range whose two patterns compare the fields (a regex such as `/{job}/` would also start
at `{job}-check`, and `/finished/` would end at the end of the other job):

```
{program}```
""": """
**Solution.** Un intervalle dont les deux motifs comparent les champs (une expression régulière comme `/{job}/`
démarrerait aussi à `{job}-check`, et `/finished/` s'arrêterait à la fin de l'autre tâche) :

```
{program}```
""",
    "Part 2 - Computing and printf": "Partie 2 - Calculs et printf",
    "Computing and printf (on sensors)": "Calculs et printf (sur sensors)",
    """
Sections @@ref:values@@ to @@ref:computing@@. On `sensors`, the collector of the sensors of a data centre
writes `/var/lib/sensors/readings.csv`: a header line `time,sensor,celsius,humidity`, then one reading per
line, such as `2025-03-14T06:15:00,rack-a1,24.5,41` (a temperature in degrees Celsius with one decimal,
a relative humidity in %). A cold store writes `/var/lib/sensors/freezer.csv` in the same format. Write the
three programs below in `/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`.
""": """
Sections @@ref:values@@ à @@ref:computing@@. Sur `sensors`, le collecteur des capteurs d'un centre de données
écrit `/var/lib/sensors/readings.csv` : une ligne d'en-tête `time,sensor,celsius,humidity`, puis un relevé par
ligne, comme `2025-03-14T06:15:00,rack-a1,24.5,41` (une température en degrés Celsius avec une décimale, une
humidité relative en %). Une chambre froide écrit `/var/lib/sensors/freezer.csv` au même format. Écrivez les
trois programmes ci-dessous dans `/home/admin/awk` ; chacun est lancé par `awk -f /home/admin/awk/NOM.awk FICHIER`.
""",
    """
**Hint 1.** Numbers and comparisons are in section @@ref:values@@, the formats of `printf` in the
table of section @@ref:printing@@, the header line, the average, the minimum and the maximum in section
@@ref:computing@@.
""": """
**Indice 1.** Les nombres et les comparaisons sont dans la section @@ref:values@@, les formats de
`printf` dans le tableau de la section @@ref:printing@@, la ligne d'en-tête, la moyenne, le minimum et
le maximum dans la section @@ref:computing@@.
""",
    """
**Hint 2.**

- The separator is the comma, set in the program: `$1` is the time, `$2` the sensor, `$3` the
  temperature, `$4` the humidity.
- Each program must treat the header apart: `stats.awk` and `alerts.awk` skip it, `fahrenheit.awk` keeps
  and completes it.
- `awk-check` alone gives four lines on `sensors`, for three programs: `stats.awk` is checked on both
  files.
""": """
**Indice 2.**

- Le séparateur est la virgule, fixée dans le programme : `$1` est l'horodatage, `$2` le capteur, `$3`
  la température, `$4` l'humidité.
- Chaque programme doit traiter l'en-tête à part : `stats.awk` et `alerts.awk` le sautent,
  `fahrenheit.awk` le garde et le complète.
- `awk-check` seul donne quatre lignes sur `sensors`, pour trois programmes : `stats.awk` est vérifié
  sur les deux fichiers.
""",
    """
**Hint 3.** On `sensors`, start from this command, which cuts the columns and skips the header, then
replace its action by the one of each question:

```
awk 'BEGIN { FS = "," } NR > 1 { print $1, $2, $3, $4 }' /var/lib/sensors/readings.csv | head -n 3
```

Once a program is in its file:

```
awk -f /home/admin/awk/stats.awk /var/lib/sensors/readings.csv
awk-check
```
""": """
**Indice 3.** Sur `sensors`, partez de cette commande, qui découpe les colonnes et saute l'en-tête, puis
remplacez son action par celle de chaque question :

```
awk 'BEGIN { FS = "," } NR > 1 { print $1, $2, $3, $4 }' /var/lib/sensors/readings.csv | head -n 3
```

Une fois un programme dans son fichier :

```
awk -f /home/admin/awk/stats.awk /var/lib/sensors/readings.csv
awk-check
```
""",
    """
**For the instructor.** The hidden inputs of `sensors`: one file of every sensor whose temperatures are
all above zero (it catches a minimum started at 0), with the limit values, 9.5 / 4.0 and a humidity of one
digit; one file whose temperatures are all below zero (it catches a maximum started at 0), with a humidity of
one digit too.
""": """
**Pour l'enseignant.** Les entrées cachées de `sensors` : un fichier avec tous les capteurs, dont les
températures sont toutes supérieures à zéro (le piège du minimum parti de 0), avec les valeurs limites, 9.5 / 4.0
et une humidité d'un seul chiffre ; un fichier dont les températures sont toutes inférieures à zéro (le piège du
maximum parti de 0), avec lui aussi une humidité d'un seul chiffre.
""",
    "stats.awk: the statistics of the readings": "stats.awk : les statistiques des relevés",
    """
Print the number of readings, the lowest and the highest temperature, and the average temperature
(one decimal for the three temperatures), exactly in this form:

```
readings 120
min -3.5
max 31.2
average 18.4
```

The header line is not a reading. One file of the evaluation has every temperature above zero, the other
every temperature below zero. `awk-check` runs the program on both files of `sensors`: `readings.csv`
(`stats`) and `freezer.csv` (`stats-freezer`).
""": """
Affichez le nombre de relevés, la température la plus basse et la plus haute, et la température moyenne (une
décimale pour les trois températures), exactement sous cette forme :

```
readings 120
min -3.5
max 31.2
average 18.4
```

La ligne d'en-tête n'est pas un relevé. Un fichier de l'évaluation a toutes ses températures supérieures à zéro,
l'autre toutes ses températures inférieures à zéro. `awk-check` lance le programme sur les deux fichiers de
`sensors` : `readings.csv` (`stats`) et `freezer.csv` (`stats-freezer`).
""",
    """
**Hint 1.** The count, the sum and the average are in the first example of section @@ref:computing@@,
a maximum that starts from the first value in its second one; the format of a number with one decimal is
in section @@ref:printing@@.
""": """
**Indice 1.** Le compte, la somme et la moyenne sont dans le premier exemple de la section
@@ref:computing@@, un maximum qui part de la première valeur dans le second ; le format d'un nombre à
une décimale est dans la section @@ref:printing@@.
""",
    """
**Hint 2.**

- `min 0.0` for `stats`, or `max 0.0` for `stats-freezer`: the variable started at 0. The first reading
  must replace it, whatever its value.
- `max 0.0` for `stats` too, with one reading too many: the header was taken as a reading.
- Count the readings in a variable of your own: in `END`, `NR` also counts the header.
- `printf` adds no newline: end each of the four lines with `\\n`.
""": """
**Indice 2.**

- `min 0.0` pour `stats`, ou `max 0.0` pour `stats-freezer` : la variable est partie de 0. Le premier
  relevé doit la remplacer, quelle que soit sa valeur.
- `max 0.0` pour `stats` aussi, avec un relevé de trop : l'en-tête a été pris pour un relevé.
- Comptez les relevés dans une variable à vous : dans `END`, `NR` compte aussi l'en-tête.
- `printf` n'ajoute pas de saut de ligne : terminez chacune des quatre lignes par `\\n`.
""",
    """
**Hint 3.** On `sensors`, in `/home/admin/awk/stats.awk`:

```
{program}```

then `awk-check stats stats-freezer`.
""": """
**Indice 3.** Sur `sensors`, dans `/home/admin/awk/stats.awk` :

```
{program}```

puis `awk-check stats stats-freezer`.
""",
    """
**Solution.** The first reading starts the minimum and the maximum; `printf` rounds the three values:

```
{program}```
""": """
**Solution.** Le premier relevé initialise le minimum et le maximum ; `printf` arrondit les trois valeurs :

```
{program}```
""",
    "stats.awk: count, minimum, maximum, average": "stats.awk : nombre, minimum, maximum, moyenne",
    "alerts.awk: the readings out of range": "alerts.awk : les relevés hors limites",
    """
Print the readings whose temperature is **above {hot}** °C or whose humidity is **below {dry}** %
(strictly: {hot}.0 °C or {dry} % is no alert), in the order of the file, in aligned columns: the time,
the sensor left-aligned in 10 characters, the temperature right-aligned in 6 characters with one decimal,
the humidity right-aligned in 3 characters followed by `%`, one space between the columns:

```
2025-03-14T06:15:00 roof        -12.5  14%
```

The files of the evaluation have temperatures of exactly {hot}.0, humidities of exactly {dry} and of one
digit, and temperatures such as 9.5 and 4.0 (compare numbers, not strings).
""": """
Affichez les relevés dont la température est **supérieure à {hot}** °C ou dont l'humidité est **inférieure à
{dry}** % (strictement : {hot}.0 °C ou {dry} % ne donne pas d'alerte), dans l'ordre du fichier, en colonnes
alignées : l'horodatage, le capteur aligné à gauche sur 10 caractères, la température alignée à droite sur 6
caractères avec une décimale, l'humidité alignée à droite sur 3 caractères suivie de `%`, une espace entre les
colonnes :

```
2025-03-14T06:15:00 roof        -12.5  14%
```

Les fichiers de l'évaluation ont des températures d'exactement {hot}.0, des humidités d'exactement {dry} et d'un
seul chiffre, et des températures comme 9.5 et 4.0 (comparez des nombres, pas des chaînes).
""",
    """
**Hint 1.** The widths, the alignment and the `%` sign of `printf` are in the table of section
@@ref:printing@@, the comparison of numbers and of strings in section @@ref:values@@, `&&` and `||` in
section @@ref:patterns@@.
""": """
**Indice 1.** Les largeurs, l'alignement et le signe `%` de `printf` sont dans le tableau de la section
@@ref:printing@@, la comparaison des nombres et des chaînes dans la section @@ref:values@@, `&&` et `||`
dans la section @@ref:patterns@@.
""",
    """
**Hint 2.**

- Alerts at 9.5 or 4.0 °C with a normal humidity: the threshold is between quotes (`$3 > "{hot}"`
  compares text).
- A line that starts with `time sensor` is the header: a text compared with a number is compared as
  text. Skip record 1 with `NR > 1 &&` in front of the two tests joined by `||`, which go between
  parentheses.
- Build the format column by column, with one space between two columns: `%s` for the time, then a width
  for each of the three others (`-` before the width aligns on the left).
""": """
**Indice 2.**

- Des alertes à 9.5 ou 4.0 °C avec une humidité normale : le seuil est entre guillemets (`$3 > "{hot}"`
  compare du texte).
- Une ligne qui commence par `time sensor` est l'en-tête : un texte comparé à un nombre l'est comme du
  texte. Sautez l'enregistrement 1 avec `NR > 1 &&` devant les deux tests reliés par `||`, qui vont
  entre parenthèses.
- Construisez le format colonne par colonne, avec une espace entre deux colonnes : `%s` pour
  l'horodatage, puis une largeur pour chacune des trois autres (`-` devant la largeur aligne à gauche).
""",
    """
**Hint 3.** On `sensors`, in `/home/admin/awk/alerts.awk`:

```
{program}```

then `awk-check alerts`.
""": """
**Indice 3.** Sur `sensors`, dans `/home/admin/awk/alerts.awk` :

```
{program}```

puis `awk-check alerts`.
""",
    """
**Solution.** The constants of the test are not quoted, so the comparisons are numeric; `%-10s`, `%6.1f`
and `%3d%%` give the columns:

```
{program}```
""": """
**Solution.** Les constantes du test ne sont pas entre guillemets, donc les comparaisons sont numériques ;
`%-10s`, `%6.1f` et `%3d%%` donnent les colonnes :

```
{program}```
""",
    "alerts.awk: the readings out of range, aligned": "alerts.awk : les relevés hors limites, alignés",
    "fahrenheit.awk: a column more": "fahrenheit.awk : une colonne de plus",
    """
Print the file with a fifth column, `fahrenheit`: the temperature in degrees Fahrenheit (°C × 9 / 5 +
32) with one decimal. The header line gets the name of the column, every other line its value; the
separator stays the comma:

```
time,sensor,celsius,humidity,fahrenheit
2025-03-14T06:15:00,roof,-12.5,14,9.5
```
""": """
Affichez le fichier avec une cinquième colonne, `fahrenheit` : la température en degrés Fahrenheit (°C × 9 / 5 +
32) avec une décimale. La ligne d'en-tête reçoit le nom de la colonne, chaque autre ligne sa valeur ; le
séparateur reste la virgule :

```
time,sensor,celsius,humidity,fahrenheit
2025-03-14T06:15:00,roof,-12.5,14,9.5
```
""",
    """
**Hint 1.** What happens to the line when a field beyond the last one is assigned is at the end of
section @@ref:fields@@, with the role of `OFS`; `sprintf`, which rounds without printing, is at the end
of section @@ref:printing@@.
""": """
**Indice 1.** Ce que devient la ligne quand on affecte un champ au-delà du dernier est à la fin de la
section @@ref:fields@@, avec le rôle d'`OFS` ; `sprintf`, qui arrondit sans afficher, est à la fin de la
section @@ref:printing@@.
""",
    """
**Hint 2.**

- Assign `$5`, then `print` alone: there is no need to write the five columns again.
- The commas have become spaces: `FS` is set, but not `OFS`.
- The header ends with `32.0`: its text counted as 0 in the formula. Give it a rule of its own, that
  ends with `next`.
- Values with two decimals, or without any: the result went into `$5` without `sprintf`.
""": """
**Indice 2.**

- Affectez `$5`, puis `print` seul : inutile d'écrire à nouveau les cinq colonnes.
- Les virgules sont devenues des espaces : `FS` est fixé, mais pas `OFS`.
- L'en-tête se termine par `32.0` : son texte a compté pour 0 dans la formule. Donnez-lui une règle à
  lui, qui se termine par `next`.
- Des valeurs à deux décimales, ou sans décimale : le résultat est allé dans `$5` sans `sprintf`.
""",
    """
**Hint 3.** On `sensors`, in `/home/admin/awk/fahrenheit.awk`:

```
{program}```

then `awk-check fahrenheit`.
""": """
**Indice 3.** Sur `sensors`, dans `/home/admin/awk/fahrenheit.awk` :

```
{program}```

puis `awk-check fahrenheit`.
""",
    """
**Solution.** `OFS` must be a comma too, since assigning `$5` rebuilds the line with it:

```
{program}```
""": """
**Solution.** `OFS` doit lui aussi être une virgule, puisque l'affectation de `$5` reconstruit la ligne avec lui :

```
{program}```
""",
    "fahrenheit.awk: a computed column": "fahrenheit.awk : une colonne calculée",
    "Part 3 - Associative arrays": "Partie 3 - Tableaux associatifs",
    "Associative arrays (on web)": "Tableaux associatifs (sur web)",
    """
Section @@ref:arrays@@ (and `substr()`, section @@ref:values@@). On `web`, nginx writes
`/var/log/nginx/access.log` in the *combined* format:

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

With the default separator, `$1` is the address of the client, `$4` the date (`[14/Mar/2025:06:15:02`),
`$7` the path requested, `$9` the status code and `$10` the number of bytes sent (`-` when nothing was
sent). Write the four programs below in `/home/admin/awk`; each is run as `awk -f /home/admin/awk/NAME.awk FILE`. The
lines of their output may come **in any order**, except for `top-page.awk`, which prints one line.
""": """
Section @@ref:arrays@@ (et `substr()`, section @@ref:values@@). Sur `web`, nginx écrit
`/var/log/nginx/access.log` au format *combined* :

```
198.51.100.23 - - [14/Mar/2025:06:15:02 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.14.1"
```

Avec le séparateur par défaut, `$1` est l'adresse du client, `$4` la date (`[14/Mar/2025:06:15:02`), `$7` le
chemin demandé, `$9` le code d'état et `$10` le nombre d'octets envoyés (`-` quand rien n'a été envoyé). Écrivez
les quatre programmes ci-dessous dans `/home/admin/awk` ; chacun est lancé par
`awk -f /home/admin/awk/NOM.awk FICHIER`. Les lignes de leur sortie peuvent venir **dans n'importe quel
ordre**, sauf pour `top-page.awk`, qui affiche une seule ligne.
""",
    """
**Hint 1.** Counting and summing per value, the loop on the indexes and `!seen[k]++` are in section
@@ref:arrays@@; `substr()` is with the functions on strings of section @@ref:values@@.
""": """
**Indice 1.** Compter et additionner par valeur, la boucle sur les indices et `!seen[k]++` sont dans la
section @@ref:arrays@@ ; `substr()` est avec les fonctions sur les chaînes de la section @@ref:values@@.
""",
    """
**Hint 2.**

- The rule of the lines only fills the array; the results are printed in `END`, once the whole log has
  been read. Printed for each line, they are running totals: one line of output per request.
- The index is what you want one line for (an address, a status, a path, a day); the value is what you
  count or add.
- Do not sort anything here: `awk-check` and the evaluation accept any order.
""": """
**Indice 2.**

- La règle des lignes ne fait que remplir le tableau ; les résultats s'affichent dans `END`, une fois
  tout le journal lu. Affichés à chaque ligne, ce sont des totaux provisoires : une ligne de sortie par
  requête.
- L'indice est ce pour quoi vous voulez une ligne (une adresse, un code d'état, un chemin, un jour) ; la
  valeur est ce que vous comptez ou additionnez.
- Ne triez rien ici : `awk-check` et l'évaluation acceptent n'importe quel ordre.
""",
    """
**Hint 3.** On `web`, look at the fields first, then at a complete count, here the requests of each
method (`$6`, with the quote that precedes it in the log):

```
awk '{ print $1, $4, $7, $9, $10 }' /var/log/nginx/access.log | head -n 3
awk '{ count[$6]++ } END { for (m in count) print m, count[m] }' /var/log/nginx/access.log
```

The four programs also fill an array line after line, then go over it in `END`; `awk-check` checks them.
""": """
**Indice 3.** Sur `web`, regardez d'abord les champs, puis un comptage complet, ici les requêtes de
chaque méthode (`$6`, avec le guillemet qui la précède dans le journal) :

```
awk '{ print $1, $4, $7, $9, $10 }' /var/log/nginx/access.log | head -n 3
awk '{ count[$6]++ } END { for (m in count) print m, count[m] }' /var/log/nginx/access.log
```

Les quatre programmes remplissent eux aussi un tableau ligne après ligne, puis le parcourent dans
`END` ; `awk-check` les vérifie.
""",
    """
**For the instructor.** The hidden inputs of `web`: two access logs of two and three days (about 60
requests each), one path clearly in the lead, `304 -` responses, no request in the hours 03 and 04, the
most active clients without tie (the bonus).
""": """
**Pour l'enseignant.** Les entrées cachées de `web` : deux journaux d'accès de deux et trois jours (environ 60
requêtes chacun), un chemin nettement en tête, des réponses `304 -`, aucune requête aux heures 03 et 04, les clients
les plus actifs sans ex aequo (le bonus).
""",
    "per-client.awk: the requests of each client": "per-client.awk : les requêtes de chaque client",
    """
Print each client address with its number of requests, separated by a space, one line per address:

```
192.0.2.7 42
```
""": """
Affichez chaque adresse de client avec son nombre de requêtes, séparés par une espace, une ligne par adresse :

```
192.0.2.7 42
```
""",
    """
**Hint 1.** The first example of section @@ref:arrays@@ counts the processes of each user: the count
of the requests of each client has the same shape.
""": """
**Indice 1.** Le premier exemple de la section @@ref:arrays@@ compte les processus de chaque
utilisateur : le compte des requêtes de chaque client a la même forme.
""",
    """
**Hint 2.**

- Which field is the client, and what must be added to its element at each line? The element needs no
  initial value.
- In `END`, the loop gives the **index** (the address); the number is the element of the array at this
  index.
- The numbers of your output must add up to the number of lines of the log, given by
  `wc -l /var/log/nginx/access.log`.
""": """
**Indice 2.**

- Quel champ est le client, et que faut-il ajouter à son élément à chaque ligne ? L'élément n'a pas
  besoin de valeur initiale.
- Dans `END`, la boucle donne l'**indice** (l'adresse) ; le nombre est l'élément du tableau à cet
  indice.
- Les nombres de votre sortie doivent avoir pour somme le nombre de lignes du journal, donné par
  `wc -l /var/log/nginx/access.log`.
""",
    """
**Hint 3.** On `web`, in `/home/admin/awk/per-client.awk`:

```
{program}```

then `awk-check per-client`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/awk/per-client.awk` :

```
{program}```

puis `awk-check per-client`.
""",
    """
**Solution.**

```
{program}```
""": """
**Solution.** Sur `web` :

```
{program}```
""",
    "per-client.awk: requests per client": "per-client.awk : requêtes par client",
    "bytes-per-status.awk: the bytes of each status": "bytes-per-status.awk : les octets de chaque code d'état",
    """
Print each status code with the total number of bytes sent with it, separated by a space:

```
200 1530412
```

A `-` counts as 0 bytes: a status whose responses all sent `-` (such as `304`) is printed with `0`.
""": """
Affichez chaque code d'état avec le nombre total d'octets envoyés avec lui, séparés par une espace :

```
200 1530412
```

Un `-` compte pour 0 octet : un code dont toutes les réponses ont envoyé `-` (comme `304`) est affiché avec `0`.
""",
    """
**Hint 1.** The second example of section @@ref:arrays@@ adds the memory of each command; what `-` is
worth in an addition is in section @@ref:values@@.
""": """
**Indice 1.** Le second exemple de la section @@ref:arrays@@ additionne la mémoire de chaque commande ;
ce que vaut `-` dans une addition est dans la section @@ref:values@@.
""",
    """
**Hint 2.**

- One status per element, and `+=` with the number of bytes: `++` would count the requests.
- The line `304 0` is missing: a test such as `$10 != "-"` keeps the element from being created. No test
  is needed.
- To see the lines concerned: `awk '$10 == "-"' /var/log/nginx/access.log | head -n 3`.
""": """
**Indice 2.**

- Un code d'état par élément, et `+=` avec le nombre d'octets : `++` compterait les requêtes.
- La ligne `304 0` manque : un test comme `$10 != "-"` empêche l'élément d'être créé. Aucun test n'est
  nécessaire.
- Pour voir les lignes concernées : `awk '$10 == "-"' /var/log/nginx/access.log | head -n 3`.
""",
    """
**Hint 3.** On `web`, in `/home/admin/awk/bytes-per-status.awk`:

```
{program}```

then `awk-check bytes-per-status`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/awk/bytes-per-status.awk` :

```
{program}```

puis `awk-check bytes-per-status`.
""",
    """
**Solution.** `-` is 0 when added: no test is needed, and the element exists, at 0, for a status that
sent nothing:

```
{program}```
""": """
**Solution.** `-` vaut 0 dans une addition : aucun test n'est nécessaire, et l'élément existe, à 0, pour un code
qui n'a rien envoyé :

```
{program}```
""",
    "bytes-per-status.awk: bytes per status code": "bytes-per-status.awk : octets par code d'état",
    "top-page.awk: the most requested path": "top-page.awk : le chemin le plus demandé",
    """
Print the number of requests of the path requested most often, then the path, separated by a space
(one path leads: there is no tie):

```
57 /index.html
```
""": """
Affichez le nombre de requêtes du chemin le plus souvent demandé, puis le chemin, séparés par une espace (un seul
chemin est en tête : il n'y a pas d'ex aequo) :

```
57 /index.html
```
""",
    """
**Hint 1.** The count per value is in section @@ref:arrays@@, the search of a maximum in section
@@ref:computing@@: here it goes over the elements of the array, in `END`. The `if` and its braces are in
section @@ref:patterns@@.
""": """
**Indice 1.** Le compte par valeur est dans la section @@ref:arrays@@, la recherche d'un maximum dans la
section @@ref:computing@@ : elle parcourt ici les éléments du tableau, dans `END`. Le `if` et ses
accolades sont dans la section @@ref:patterns@@.
""",
    """
**Hint 2.**

- When a count is larger than the largest one so far, keep **two** things: the count and its path.
- The right number with a wrong path: the `if` has no braces, and only its first statement depends on
  the test.
- Several lines of output: the `print` is in the loop. It goes after it.
- To compare: `awk '{ print $7 }' /var/log/nginx/access.log | sort | uniq -c | sort -nr | head -n 3`.
""": """
**Indice 2.**

- Quand un compte dépasse le plus grand trouvé jusque-là, gardez **deux** choses : le compte et son
  chemin.
- Le bon nombre avec un mauvais chemin : le `if` n'a pas d'accolades, et seule sa première instruction
  dépend du test.
- Plusieurs lignes de sortie : le `print` est dans la boucle. Sa place est après elle.
- Pour comparer : `awk '{ print $7 }' /var/log/nginx/access.log | sort | uniq -c | sort -nr | head -n
  3`.
""",
    """
**Hint 3.** On `web`, in `/home/admin/awk/top-page.awk`:

```
{program}```

then `awk-check top-page`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/awk/top-page.awk` :

```
{program}```

puis `awk-check top-page`.
""",
    """
**Solution.** The counts, then the largest one in `END` (`most` starts at 0, and every count is at least
1):

```
{program}```
""": """
**Solution.** Les comptes, puis le plus grand dans `END` (`most` part de 0, et chaque compte vaut au moins 1) :

```
{program}```
""",
    "daily-visitors.awk: the visitors of each day": "daily-visitors.awk : les visiteurs de chaque jour",
    """
Print each day, as the log writes it, with its number of **different** client addresses (its visitors),
separated by a space:

```
14/Mar/2025 17
```

A client that comes back the same day counts once; a client that comes on two days counts on both.
""": """
Affichez chaque jour, tel que le journal l'écrit, avec son nombre d'adresses de client **différentes** (ses
visiteurs), séparés par une espace :

```
14/Mar/2025 17
```

Un client qui revient le même jour compte une fois ; un client qui vient deux jours différents compte pour chacun
des deux.
""",
    """
**Hint 1.** `substr()` cuts the day out of the date (section @@ref:values@@); counting different
values, with an index made of a pair, is the last example of section @@ref:arrays@@.
""": """
**Indice 1.** `substr()` découpe le jour dans la date (section @@ref:values@@) ; compter des valeurs
différentes, avec un indice formé d'une paire, est le dernier exemple de la section @@ref:arrays@@.
""",
    """
**Hint 2.**

- `$4` starts with `[`: check the day on its own,
  `awk '{ print substr($4, 2, 11) }' /var/log/nginx/access.log | uniq -c` must give one line per day.
- Two arrays: one remembers the pairs already met, the other one counts the visitors of each day.
- Numbers as large as those of `uniq -c`: you count the requests, not the clients.
- The first day right, the others much too small or missing: the pairs are reduced to the address, and a
  client that comes back another day is not counted again.
""": """
**Indice 2.**

- `$4` commence par `[` : vérifiez le jour seul,
  `awk '{ print substr($4, 2, 11) }' /var/log/nginx/access.log | uniq -c` doit donner une ligne par
  jour.
- Deux tableaux : l'un retient les paires déjà rencontrées, l'autre compte les visiteurs de chaque jour.
- Des nombres aussi grands que ceux de `uniq -c` : vous comptez les requêtes, pas les clients.
- Le premier jour juste, les autres beaucoup trop petits ou absents : les paires sont réduites à
  l'adresse, et un client qui revient un autre jour n'est pas compté à nouveau.
""",
    """
**Hint 3.** On `web`, in `/home/admin/awk/daily-visitors.awk`:

```
{program}```

then `awk-check daily-visitors`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/awk/daily-visitors.awk` :

```
{program}```

puis `awk-check daily-visitors`.
""",
    """
**Solution.** The day is the characters 2 to 12 of `$4`; a pair (day, address) counts the first time it
is met:

```
{program}```
""": """
**Solution.** Le jour est formé des caractères 2 à 12 de `$4` ; une paire (jour, adresse) compte la première fois
qu'elle est rencontrée :

```
{program}```
""",
    "daily-visitors.awk: different clients per day": "daily-visitors.awk : clients différents par jour",
    "Bonus - Sorted reports": "Bonus - Rapports triés",
    "Bonus: sorted reports (on web)": "Bonus : rapports triés (sur web)",
    """
Section @@ref:sorting@@. Two more programs on the access log of `web`, run as
`awk -f /home/admin/awk/NAME.awk FILE`; here the order of the lines counts.

1. `top-clients.awk`: the **{n}** most active clients, most active first: the number of requests, then
   the address, separated by a space (there is no tie among them; their numbers of requests have one or
   two digits: sort them as numbers): `42 192.0.2.7`.
2. `hourly.awk`: for each hour of the day from `00` to `23`, in this order, the hour on two digits and
   the number of requests made during that hour, all days together; an hour without request is printed
   with 0: `07 12`.
""": """
Section @@ref:sorting@@. Deux programmes de plus sur le journal d'accès de `web`, lancés par
`awk -f /home/admin/awk/NOM.awk FICHIER` ; ici, l'ordre des lignes compte.

1. `top-clients.awk` : les **{n}** clients les plus actifs, le plus actif en premier : le nombre de requêtes, puis
   l'adresse, séparés par une espace (il n'y a pas d'ex aequo entre eux ; leurs nombres de requêtes ont un ou
   deux chiffres : triez-les comme des nombres) : `42 192.0.2.7`.
2. `hourly.awk` : pour chaque heure de la journée de `00` à `23`, dans cet ordre, l'heure sur deux chiffres et le
   nombre de requêtes faites pendant cette heure, tous jours confondus ; une heure sans requête est affichée avec
   0 : `07 12`.
""",
    """
**Hint 1.** `print` into a command and the loop on indexes known in advance are in section
@@ref:sorting@@; the hour is cut out of `$4` by `substr()` (section @@ref:values@@) and written on two
digits by `sprintf` (section @@ref:printing@@).
""": """
**Indice 1.** `print` vers une commande et la boucle sur des indices connus d'avance sont dans la
section @@ref:sorting@@ ; l'heure se découpe dans `$4` avec `substr()` (section @@ref:values@@) et
s'écrit sur deux chiffres avec `sprintf` (section @@ref:printing@@).
""",
    """
**Hint 2.**

- `top-clients.awk`: sort on the first field, numerically, decreasing. With `sort -r` alone the most
  active client is not the first one: `9` comes after `1` in a text. `head` goes in the same command
  string, after a `|`.
- `hourly.awk`: the hours `00` to `09` all at 0 mean that the loop reads `requests[7]` where the log
  gave `requests["07"]`: turn the counter into two digits before you use it as an index.
- `awk-check hourly` expects `03 0` and you print `03` alone: the element is empty, `+ 0` makes a number
  of it.
""": """
**Indice 2.**

- `top-clients.awk` : triez sur le premier champ, numériquement, en ordre décroissant. Avec `sort -r`
  seul, le client le plus actif n'est pas le premier : `9` vient après `1` dans un texte. `head` va dans
  la même chaîne de commande, après un `|`.
- `hourly.awk` : les heures `00` à `09` toutes à 0 veulent dire que la boucle lit `requests[7]` là où le
  journal a donné `requests["07"]` : mettez le compteur sur deux chiffres avant de vous en servir comme
  indice.
- `awk-check hourly` attend `03 0` et vous affichez `03` seul : l'élément est vide, `+ 0` en fait un
  nombre.
""",
    """
**Hint 3.** On `web`, in `/home/admin/awk/top-clients.awk`:

```
{top}```

and in `/home/admin/awk/hourly.awk`:

```
{hourly}```

then `awk-check top-clients hourly`.
""": """
**Indice 3.** Sur `web`, dans `/home/admin/awk/top-clients.awk` :

```
{top}```

et dans `/home/admin/awk/hourly.awk` :

```
{hourly}```

puis `awk-check top-clients hourly`.
""",
    """
**Solution.** `top-clients.awk` prints into one `sort` (no `close()` needed: nothing comes after):

```
{top}```

`hourly.awk` walks the 24 hours in a counted loop; the index is the hour on two digits, as `substr()`
cuts it from the date:

```
{hourly}```
""": """
**Solution.** `top-clients.awk` affiche dans un seul `sort` (pas besoin de `close()` : rien ne vient après) :

```
{top}```

`hourly.awk` parcourt les 24 heures dans une boucle à compteur ; l'indice est l'heure sur deux chiffres, telle que
`substr()` la découpe dans la date :

```
{hourly}```
""",
    "top-clients.awk: the most active clients, sorted": "top-clients.awk : les clients les plus actifs, triés",
    "hourly.awk: the requests of each hour, in order": "hourly.awk : les requêtes de chaque heure, dans l'ordre",
}}
